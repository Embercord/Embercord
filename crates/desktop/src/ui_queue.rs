//! Cross-thread UI requests are consumed only from verified native render callbacks.
//! One pending open request is enough; repeated commands coalesce without a worker or polling.

use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

static READY: AtomicBool = AtomicBool::new(false);
static LINK_SETTINGS: AtomicBool = AtomicBool::new(false);
static MODAL_OPEN: Mutex<Option<ModalOpenRequest>> = Mutex::new(None);

/// Owned option-free command work, never a native UI pointer or retained callback closure.
/// The plugin's command lifecycle owns the generation; the queue does not invent another epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ModalOpenRequest {
    NotificationRules { generation: u64 },
}
impl ModalOpenRequest {
    fn plugin(self) -> &'static str {
        match self {
            Self::NotificationRules { .. } => "NotificationRules",
        }
    }
    fn generation(self) -> u64 {
        match self {
            Self::NotificationRules { generation } => generation,
        }
    }
}

fn queue_modal_open(
    pending: &Mutex<Option<ModalOpenRequest>>,
    ready: bool,
    request: ModalOpenRequest,
) -> Result<(), String> {
    if !ready || request.generation() == 0 {
        return Err("Native UI hooks or command lifecycle are unavailable.".into());
    }
    let mut pending = pending
        .lock()
        .map_err(|_| "Native modal request queue is unavailable.")?;
    // A producer that captured an old start generation may arrive after a newer request.
    // Coalescing must preserve the newer owned work rather than replace it with cancelled work.
    if pending.as_ref().is_some_and(|current| {
        current.plugin() == request.plugin() && current.generation() > request.generation()
    }) {
        return Ok(());
    }
    *pending = Some(request);
    Ok(())
}

/// Called by the option-free command callback. The verified UI drain performs the modal open
/// after native command cleanup; repeated requests coalesce without capturing Window/App.
pub(crate) fn open_notification_rules(generation: u64) -> Result<(), String> {
    queue_modal_open(
        &MODAL_OPEN,
        READY.load(Ordering::Acquire),
        ModalOpenRequest::NotificationRules { generation },
    )?;
    crate::refresh::redraw();
    Ok(())
}

fn drain_modal_open(
    pending: &Mutex<Option<ModalOpenRequest>>,
    enabled: impl FnOnce(&str) -> bool,
    current_generation: impl FnOnce(ModalOpenRequest) -> Option<u64>,
    open: impl FnOnce(ModalOpenRequest) -> Result<(), String>,
) -> Result<(), String> {
    let request = pending
        .lock()
        .map_err(|_| "Native modal request queue is unavailable.")?
        .take();
    let Some(request) = request else {
        return Ok(());
    };
    // Taking consumes cancelled work even when disabled or restarted. No queue/config borrow
    // survives into native modal creation, and a later re-enable cannot revive an old request.
    if enabled(request.plugin()) && current_generation(request) == Some(request.generation()) {
        open(request)?;
    }
    Ok(())
}

pub fn ready() {
    READY.store(true, Ordering::Release);
}

pub fn open_link_inspector() -> Result<(), String> {
    if !READY.load(Ordering::Acquire) {
        return Err("Native UI hooks are unavailable.".into());
    }
    LINK_SETTINGS.store(true, Ordering::Release);
    crate::refresh::redraw();
    Ok(())
}

fn drain_link_settings(pending: &AtomicBool, enabled: impl FnOnce() -> bool, open: impl FnOnce()) {
    // Admission and execution are separate native callbacks. An import or disable can publish
    // newer effective preferences before this drain; consume stale command work without opening
    // the disabled plugin. Direct settings-cog access does not use this command queue.
    if pending.swap(false, Ordering::AcqRel) && enabled() {
        open();
    }
}

pub(crate) fn route_deadlines(
    due: Vec<crate::shared_ui_timer::DeadlineToken>,
    mut updater: impl FnMut(crate::shared_ui_timer::DeadlineToken),
) {
    for token in due {
        if token.consumer() == crate::shared_ui_timer::Consumer::Updater {
            updater(token);
        }
    }
}

/// Call only on GPUI's main thread, after the original root/settings renderer returns.
/// # Safety
/// Window/App are current verified native UI callback borrows; neither is retained.
pub unsafe fn drain(
    window: *mut std::ffi::c_void,
    app: *mut std::ffi::c_void,
    workspace_render: bool,
) {
    #[cfg(target_arch = "x86_64")]
    let _ = std::panic::catch_unwind(|| unsafe {
        crate::update_account::observe(window, app, workspace_render)
    });
    #[cfg(not(target_arch = "x86_64"))]
    let _ = workspace_render;
    #[cfg(all(windows, target_arch = "x86_64"))]
    let _ = std::panic::catch_unwind(|| unsafe {
        crate::game_activity_toggle::native::after_settings_change(window, app)
    });
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    crate::message_cache_observation::flush();
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    crate::gateway_dispatch_observation::flush();
    #[cfg(all(windows, target_arch = "x86_64"))]
    let _ = std::panic::catch_unwind(|| crate::relationship_notifier::native::drain(window, app));
    let schedule = crate::update_ui::drain();
    let due = crate::shared_ui_deadlines::take_due();
    if schedule || !due.is_empty() {
        let now = std::time::Instant::now();
        route_deadlines(due, |token| crate::update_ui::background_due(token, now));
        // SAFETY: this is the verified, process-pinned post-render UI thread.
        // Both the scheduler borrow and the updater lock end before returning.
        let _ = unsafe {
            crate::shared_ui_deadlines::with_scheduler(|scheduler| {
                crate::update_ui::refresh_background_schedule(scheduler, now)
            })
        };
    }
    #[cfg(target_arch = "x86_64")]
    crate::settings_official_runtime::refresh_updater(app);
    // A failed plugin restart changes the cached Plugins banner. Notify its owner once; a
    // Settings page in another window repaints from a later drain or its own next render.
    #[cfg(all(windows, target_arch = "x86_64"))]
    if crate::update_restart::relaunch_result_unseen()
        && crate::modal::notify_settings(window, app).is_some()
    {
        crate::update_restart::relaunch_result_shown();
    }
    #[cfg(target_arch = "x86_64")]
    crate::gpui::notification_log_panel::drain(window, app);
    crate::draft_workspace::drain();
    let opened = std::panic::catch_unwind(|| unsafe { crate::draft_runtime::drain(window, app) });
    match opened {
        Ok(results) => {
            for result in results {
                if let Err(error) = result {
                    log::warn!("native DraftWorkspace open failed: {error}");
                }
            }
        }
        Err(_) => log::warn!("native DraftWorkspace open failed"),
    }
    let inserted =
        std::panic::catch_unwind(|| unsafe { crate::composer_service::drain(window, app) });
    match inserted {
        Ok(results) => {
            for result in results {
                if let Err(error) = result {
                    log::warn!("native queued insertion failed: {error}");
                }
            }
        }
        Err(_) => log::warn!("native queued insertion failed"),
    }
    drain_link_settings(
        &LINK_SETTINGS,
        || crate::config::effective_enable_snapshot().enabled("LinkInspector"),
        crate::link_inspector::open_settings,
    );
    let opened = std::panic::catch_unwind(|| {
        drain_modal_open(
            &MODAL_OPEN,
            |plugin| crate::config::effective_enable_snapshot().enabled(plugin),
            |request| match request {
                ModalOpenRequest::NotificationRules { .. } => {
                    crate::notification_rules_command::current_generation()
                }
            },
            |request| match request {
                ModalOpenRequest::NotificationRules { .. } => {
                    crate::notification_rules_settings::open()
                        .then_some(())
                        .ok_or_else(|| "Native Notification Rules modal is unavailable.".into())
                }
            },
        )
    });
    match opened {
        Ok(Ok(())) => {}
        Ok(Err(reason)) => log::warn!("native local modal open failed: {reason}"),
        Err(_) => log::warn!("native local modal open failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn owned_modal_requests_recheck_plugin_generation_and_consume_stale_work() {
        let pending = Mutex::new(None);
        let enabled = Cell::new(true);
        let current = Cell::new(Some(1));
        let opens = Cell::new(0);
        let request = |generation| ModalOpenRequest::NotificationRules { generation };
        assert!(queue_modal_open(&pending, false, request(1)).is_err());
        assert!(queue_modal_open(&pending, true, request(0)).is_err());
        assert!(pending.lock().unwrap().is_none());
        let drain = || {
            drain_modal_open(
                &pending,
                |plugin| {
                    assert_eq!(plugin, "NotificationRules");
                    enabled.get()
                },
                |_| current.get(),
                |request| {
                    assert_eq!(request.plugin(), "NotificationRules");
                    assert!(
                        pending.try_lock().is_ok(),
                        "effect must run outside the queue lock"
                    );
                    opens.set(opens.get() + 1);
                    Ok(())
                },
            )
            .unwrap()
        };
        queue_modal_open(&pending, true, request(1)).unwrap();
        enabled.set(false);
        drain();
        enabled.set(true);
        drain();
        assert_eq!(opens.get(), 0, "disabled work cannot revive");
        queue_modal_open(&pending, true, request(1)).unwrap();
        current.set(None);
        drain();
        current.set(Some(2));
        drain();
        assert_eq!(opens.get(), 0, "stopped work cannot revive");
        queue_modal_open(&pending, true, request(1)).unwrap();
        drain();
        assert_eq!(
            opens.get(),
            0,
            "a restarted plugin rejects its old generation"
        );
        queue_modal_open(&pending, true, request(2)).unwrap();
        queue_modal_open(&pending, true, request(2)).unwrap();
        queue_modal_open(&pending, true, request(1)).unwrap();
        assert_eq!(
            *pending.lock().unwrap(),
            Some(request(2)),
            "a late cancelled producer cannot displace fresh work"
        );
        drain();
        drain();
        assert_eq!(
            opens.get(),
            1,
            "fresh repeated commands coalesce to one open"
        );
        queue_modal_open(&pending, true, request(2)).unwrap();
        assert!(
            drain_modal_open(
                &pending,
                |_| true,
                |_| Some(2),
                |_| Err("fixture UI unavailable".into())
            )
            .is_err()
        );
        assert!(
            pending.lock().unwrap().is_none(),
            "failed opens are consumed without retry"
        );
    }

    #[test]
    fn queued_command_disablement_consumes_stale_open_without_reviving_it() {
        // Model a command admitted while enabled, then an import/disable committed before the
        // next UI drain. Only local state/callbacks are used: no native UI, profile or redraw.
        let pending = AtomicBool::new(true);
        let enabled = Cell::new(false);
        let opens = Cell::new(0);
        let drain = || {
            drain_link_settings(&pending, || enabled.get(), || opens.set(opens.get() + 1));
        };
        drain();
        assert_eq!(opens.get(), 0);
        assert!(!pending.load(Ordering::Acquire));

        enabled.set(true);
        drain();
        assert_eq!(opens.get(), 0, "re-enabling cannot revive consumed work");

        pending.store(true, Ordering::Release);
        drain();
        drain();
        assert_eq!(opens.get(), 1, "fresh enabled command opens exactly once");
    }
}
