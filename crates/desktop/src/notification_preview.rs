//! Drive the shared dispatcher, queue and renderer for one authenticated Workspace.
use super::{
    DISMISS_ALERT, Mode, Owner, Prepared, RawDiv, clock, config, current_owner, redraw_owner,
    relationship_notifier,
};
use crate::{
    gpui::{self, RcFnVtbl},
    input,
    native_ready_image::MOTION,
    notification_log_record as recorder,
    notification_queue::{Id, Update},
    notification_renderer::{Card, Event, EventKind, Renderer},
    notification_service::{Service, SharedAction},
    relationship_notifier::OpenProfile,
};
use embercord_features::notifications::{
    Delivery, Facts, LogSubmission, Notification, Permission, Position, Settings,
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    ffi::c_void,
    num::NonZeroU64,
    ptr,
};

// Give the guarded observer time to check hover and focus before expiry.
// This synthetic setting never overwrites the user's shared timeout.
const TRIAL_MS: f64 = 15_000.0;
const FACTS: Facts = Facts {
    focused: true,
    native_available: false,
    permission: Permission::Denied,
};

fn saved_settings(profile: &embercord_core::Profile) -> Option<Settings> {
    let settings = crate::notification_settings::shared(profile).ok()?;
    (settings.timeout_ms.is_finite() && settings.timeout_ms >= 0.0).then_some(settings)
}

fn presentation(mode: Mode, profile: &embercord_core::Profile) -> Option<Settings> {
    match mode {
        Mode::Notice => None,
        Mode::Saved => saved_settings(profile),
        Mode::Alert(position) | Mode::Timed(position) => Some(Settings {
            position,
            timeout_ms: if matches!(mode, Mode::Timed(_)) {
                TRIAL_MS
            } else {
                Settings::default().timeout_ms
            },
            ..Settings::default()
        }),
    }
}

#[derive(Default)]
struct Alerts {
    started: bool,
    record: bool,
    service: Service,
    log_owners: VecDeque<Option<recorder::Scope>>,
    timed: bool,
    settings: Settings,
    owner: Option<Owner>,
    token: u64,
    hovered: bool,
    renderer: Renderer,
}

impl Alerts {
    fn clear(&mut self) {
        // Accepted log jobs still belong to their original private storage owner.
        *self.service.queue_mut() = Default::default();
        self.renderer = Renderer::default();
        self.owner = None;
        self.hovered = false;
    }

    fn observe(
        &mut self,
        owner: Option<Owner>,
        settings: Settings,
        inputs: impl FnOnce() -> Vec<Notification<OpenProfile>>,
    ) -> bool {
        if self.owner != owner {
            self.clear();
            self.owner = owner;
        }
        if owner.is_none() {
            return false;
        }
        // The current Workspace observation supplies one committed snapshot
        // for the active card and for any successor displayed on this frame.
        self.settings = settings;
        if !self.started {
            self.started = true;
            for mut intent in inputs() {
                if intent.on_click.is_some()
                    || intent.on_close.is_some()
                    || intent.rich_body.is_some()
                    || intent.data.image.is_some()
                    || intent.data.color.is_some()
                {
                    continue;
                }
                // Preserve the source click policy. A saved timeout of zero
                // pauses a nonpermanent item until the setting changes.
                intent.permanent = !self.timed;
                intent.no_persist |= !self.record;
                let report = self.service.dispatch_relationship(intent, settings, FACTS);
                if matches!(report.log, LogSubmission::Accepted) {
                    self.log_owners.push_back(recorder::Scope::preview());
                }
                // Log failures do not retract an already accepted delivery.
                if (!self.record && !matches!(report.log, LogSubmission::Skipped))
                    || !matches!(report.delivery, Delivery::InAppQueued)
                {
                    *self.service.queue_mut() = Default::default();
                    return false;
                }
            }
        }
        self.present_next()
    }

    fn observe_live(&mut self, owner: Owner, settings: Settings) -> bool {
        if self.owner.is_some() && self.owner != Some(owner) {
            self.clear();
        }
        self.owner = Some(owner);
        self.settings = settings;
        self.present_next()
    }

    fn present_next(&mut self) -> bool {
        if self.renderer.card().is_some() {
            return true;
        }
        let Some(token) = self.token.checked_add(1) else {
            return false;
        };
        // A newly admitted item is paused until its first visible frame.
        let Some(frame) = self
            .service
            .queue_mut()
            .display_next(self.settings, false, 0.0)
        else {
            return false;
        };
        let id = frame.id.clone();
        if Card::from_queue(self.service.queue(), frame)
            .and_then(|card| self.renderer.present(card))
            .is_err()
        {
            // No renderer acquired this item. Close only its exact queue entry.
            let _ = self.service.queue_mut().close(&id, |_| Err(()), |_| Ok(()));
            return false;
        }
        self.token = token;
        true
    }

    /// Only the owner of the presented card may apply a deadline. An old
    /// clock event never authorizes a close, even after rapid replacement.
    fn advance(&mut self, owner: Owner, token: u64, focused: bool, now: f64) -> bool {
        let Some(card) = self.current_card(owner, token) else {
            return false;
        };
        if card.permanent {
            return true;
        }
        let settings = self.settings;
        let id = card.frame.id.clone();
        match self
            .service
            .queue_mut()
            .update(&id, settings, self.hovered, focused, now)
        {
            Some(Update::Present(frame)) => self.renderer.update_frame(frame).is_ok(),
            Some(Update::Dismiss(due)) if due == id => {
                if !self.activate(owner, token, EventKind::Close) || !self.present_next() {
                    return false;
                }
                // The successor was admitted paused. Present it at full
                // width on the same frame that consumed the old deadline.
                let Some(next) = self.renderer.card().map(|card| card.frame.id.clone()) else {
                    return false;
                };
                match self
                    .service
                    .queue_mut()
                    .update(&next, settings, false, focused, now)
                {
                    Some(Update::Present(frame)) => self.renderer.update_frame(frame).is_ok(),
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn current_card(&self, owner: Owner, token: u64) -> Option<&Card> {
        if self.owner != Some(owner) || token != self.token {
            return None;
        }
        self.renderer.card()
    }

    fn set_hovered(&mut self, owner: Owner, token: u64, hovered: bool) -> bool {
        if self.hovered == hovered || self.current_card(owner, token).is_none() {
            return false;
        }
        self.hovered = hovered;
        true
    }

    fn activate(&mut self, owner: Owner, token: u64, kind: EventKind) -> bool {
        self.activate_with(owner, token, kind, false)
    }

    fn activate_with(&mut self, owner: Owner, token: u64, kind: EventKind, opened: bool) -> bool {
        let Some(card) = self.current_card(owner, token) else {
            return false;
        };
        self.renderer.request(Event {
            id: card.frame.id.clone(),
            kind,
        });
        let Some(Event { id, kind }) = self.renderer.take_event() else {
            return false;
        };
        let renderer = &mut self.renderer;
        let dismiss = |id: &Id| renderer.dismiss(id).map_err(|_| ());
        let dismissed = match kind {
            EventKind::Click => self.service.queue_mut().click(
                &id,
                |action| {
                    (opened && matches!(action, SharedAction::OpenProfile(_)))
                        .then_some(())
                        .ok_or(())
                },
                dismiss,
            ),
            EventKind::Close => self.service.queue_mut().close(&id, |_| Err(()), dismiss),
        }
        .unwrap_or(false);
        if dismissed {
            self.hovered = false;
        }
        dismissed
    }
}

thread_local! {
    static ALERTS: RefCell<Alerts> = RefCell::new(Alerts::default());
    // A window handle is only a comparison key for focus/leave signals.
    // It never grants Workspace access or authorizes a dismissal.
    static CLIENT: Cell<Option<isize>> = const { Cell::new(None) };
}

pub(super) fn clear() {
    ALERTS.with(|state| {
        if let Ok(mut state) = state.try_borrow_mut() {
            state.clear();
        }
    });
    stop();
}

pub(super) fn publish(
    account: NonZeroU64,
    profile: &embercord_core::Profile,
    replaced: bool,
    notifications: Vec<Notification<OpenProfile>>,
) {
    if replaced {
        clear();
    }
    let Some(settings) = saved_settings(profile) else {
        return;
    };
    let scope = recorder::Scope::account(account);
    ALERTS.with(|state| {
        let Ok(mut state) = state.try_borrow_mut() else {
            return;
        };
        state.timed = true;
        for mut intent in notifications {
            intent.no_persist |= scope.is_none();
            let report = state.service.dispatch_relationship(intent, settings, FACTS);
            if matches!(report.log, LogSubmission::Accepted) {
                state.log_owners.push_back(scope.clone());
            }
        }
        if !recorder::busy() {
            submit_next(&mut state);
        }
    });
}

pub(super) fn observe_live(owner: Owner) -> bool {
    let settings = config::policy_snapshot()
        .ok()
        .and_then(|profile| saved_settings(&profile));
    let active = settings.is_some_and(|settings| {
        ALERTS.with(|state| {
            state
                .try_borrow_mut()
                .is_ok_and(|mut state| state.observe_live(owner, settings))
        })
    });
    if !active || settings.is_some_and(|s| s.timeout_ms == 0.0) {
        stop();
    }
    active
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn observe(owner: Option<Owner>, mode: Mode) -> bool {
    let profile = config::policy_snapshot().ok();
    let settings = profile
        .as_deref()
        .and_then(|profile| presentation(mode, profile));
    let timed = matches!(mode, Mode::Timed(_) | Mode::Saved);
    let active = ALERTS.with(|state| {
        state.try_borrow_mut().is_ok_and(|mut state| {
            state.timed = timed;
            let (Some(settings), Some(profile)) = (settings, profile.as_deref()) else {
                return state.observe(None, Settings::default(), Vec::new);
            };
            let first = owner.is_some() && !state.started;
            if first {
                state.record = mode == Mode::Saved && recorder::enabled();
            }
            let visible = state.observe(owner, settings, || {
                relationship_notifier::preview_notifications(profile)
            });
            if first && state.record {
                submit_next(&mut state);
            }
            visible
        })
    });
    if timed && (!active || settings.is_some_and(|s| s.timeout_ms == 0.0)) {
        stop();
    }
    active
}

fn submit_next(state: &mut Alerts) {
    while let Some(job) = state.service.take_log_job() {
        match recorder::start(job, state.log_owners.pop_front().flatten()) {
            Ok(()) => break,
            Err(failure) => {
                let _ = state.service.complete_log(failure);
            }
        }
    }
}

/// Only the UI drain owns the provider and advances its finite batch. An
/// already-accepted job is independent of the current card and its dismissal.
pub(crate) fn finish_alert_log() -> bool {
    ALERTS.with(|state| {
        let Ok(mut state) = state.try_borrow_mut() else {
            return false;
        };
        let Some(completion) = recorder::take() else {
            return false;
        };
        let _ = state.service.complete_log(completion);
        submit_next(&mut state);
        !recorder::busy()
    })
}

fn stop() {
    clock::schedule(None);
    if CLIENT.take().is_some() {
        input::reconcile_current_thread();
    }
}

pub(crate) fn alert_active() -> bool {
    CLIENT.get().is_some()
}

fn pause(window: Option<u64>) {
    let paused = ALERTS.with(|state| {
        let Ok(mut state) = state.try_borrow_mut() else {
            return false;
        };
        let Some(owner) = state.owner else {
            return false;
        };
        if window.is_some_and(|id| id != owner.window) {
            return false;
        }
        state.hovered = false;
        let token = state.token;
        state.advance(owner, token, false, clock::elapsed_ms())
    });
    if paused {
        clock::schedule(None);
    }
}

pub(crate) fn covered(window: *mut c_void) {
    if CLIENT.get().is_some()
        && let Some(id) = crate::composer_lifecycle::window_key(window)
    {
        pause(Some(id));
    }
}

pub(crate) fn alert_focus(client: isize, active: bool) {
    if CLIENT.get() == Some(client) {
        if !active {
            pause(None);
        }
        crate::refresh::redraw();
    }
}

fn pointer_refresh(
    client: Option<isize>,
    window: isize,
    left_client: bool,
    hovered: &mut bool,
) -> bool {
    if client != Some(window) || !*hovered {
        return false;
    }
    // Inside the client, only the next authenticated paint can decide
    // whether the pointer has actually crossed the card boundary.
    if left_client {
        *hovered = false;
    }
    true
}

pub(crate) fn alert_pointer(window: isize, left_client: bool) {
    let client = CLIENT.get();
    if client != Some(window)
        || !ALERTS.with(|state| {
            state.try_borrow_mut().is_ok_and(|mut state| {
                pointer_refresh(client, window, left_client, &mut state.hovered)
            })
        })
    {
        return;
    }
    if left_client {
        crate::refresh::redraw();
    } else {
        // A paused Workspace may otherwise reuse a cached card indefinitely.
        // Coalesce this burst of actual client movement into one fresh frame
        // after input dispatch. A stationary hover never schedules another.
        clock::schedule(Some(16.0));
    }
}

pub(super) fn dismiss(owner: Owner, token: u64) -> bool {
    ALERTS.with(|state| {
        state.try_borrow_mut().is_ok_and(|mut state| {
            state
                .current_card(owner, token)
                .is_some_and(|card| !super::alert_covered(owner, card.frame.position))
                && state.activate(owner, token, EventKind::Close)
        })
    })
}

pub(super) fn render(
    owner: Owner,
    divs: &Prepared,
    notice_visible: bool,
) -> Option<(RawDiv, Position)> {
    let (dynamic, has_timeout, covered) = ALERTS.with(|state| {
        let state = state.try_borrow().ok()?;
        (state.owner == Some(owner) && state.renderer.card().is_some()).then_some((
            state.timed,
            state.timed && state.settings.timeout_ms > 0.0,
            notice_visible && state.settings.position == Position::TopRight,
        ))
    })?;
    if covered {
        pause(Some(owner.window));
        return None;
    }
    let timed = has_timeout && input::owned_mouse_move_available();
    let focused = if timed {
        let foreground = input::foreground_client_size().map(|(root, _)| root);
        if CLIENT.get().is_none() && foreground.is_some() {
            CLIENT.set(foreground);
            if !input::reconcile_current_thread() {
                stop();
            }
        }
        foreground.is_some() && foreground == CLIENT.get() && input::window_probe_attached()
    } else {
        false
    };
    // Drop the UI state borrow before entering any native constructor.
    let visible = ALERTS.with(|state| {
        let mut state = state.try_borrow_mut().ok()?;
        (state.owner == Some(owner)).then_some(())?;
        let token = state.token;
        if dynamic && !state.advance(owner, token, focused, clock::elapsed_ms()) {
            return None;
        }
        Some((state.renderer.card()?.clone(), state.token, state.hovered))
    });
    let Some((card, token, hovered)) = visible else {
        if timed {
            stop();
        }
        return None;
    };
    let rendered = card.render_plain(divs, &DISMISS_ALERT, token, |card, body| {
        if !bind_pointer_dismissal(card, body, token) {
            return false;
        }
        if timed {
            // SAFETY: the renderer still owns this complete Div. The shared
            // preflight verified MOTION and the marker owns only its scalar token.
            return unsafe { input::bind_mouse_phase_owned(card, MOTION, &HOVER_MARKER, token) };
        }
        true
    });
    if timed {
        if rendered.is_none() {
            pause(Some(owner.window));
        } else {
            clock::schedule(
                (focused && !hovered).then_some(card.frame.timeout_ms - card.frame.elapsed_ms),
            );
        }
    }
    rendered.map(|div| (div, card.frame.position))
}

static HOVER_MARKER: RcFnVtbl = RcFnVtbl {
    drop_in_place: discard_token as *const c_void,
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: ignore_motion as *const c_void,
    call_mut: ignore_motion as *const c_void,
    call: ignore_motion as *const c_void,
    extra: ptr::null(),
};

// The listener marks the card for pre-drain paint. Motion dispatch has no effect.
unsafe extern "C" fn ignore_motion(
    _: *const u64,
    _: *const c_void,
    _: u8,
    _: *const c_void,
    _: *const c_void,
    _: *mut c_void,
) {
}

/// Observe the fresh hitbox of the alert carrying our exact token marker.
/// # Safety
/// The verified native pre-drain paint still owns this Div's Interactivity,
/// Hitbox and Window. None of these borrows may escape the call.
pub(crate) unsafe fn paint(
    interactivity: *const u8,
    hitbox: *const u8,
    window: *const c_void,
    app: *mut c_void,
) {
    if !alert_active()
        || interactivity.is_null()
        || hitbox.is_null()
        || window.is_null()
        || !input::owned_mouse_move_available()
    {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let Some(current_token) = ALERTS.with(|state| {
            let state = state.try_borrow().ok()?;
            state.renderer.card().map(|_| state.token)
        }) else {
            return;
        };
        // SAFETY: this pre-drain callback supplies the same verified vector
        // used to move the private token Box into this Div.
        let Ok(Some(token)) = (unsafe {
            input::owned_mouse_phase_payload::<u64>(interactivity as usize, MOTION, &HOVER_MARKER)
        }) else {
            return;
        };
        if token != current_token || crate::modal::has_open_panel() {
            return;
        }
        let Some((owner, _)) = current_owner(window.cast_mut(), app) else {
            return;
        };
        // SAFETY: the painter supplied the matching live Hitbox and Window.
        let hovered = unsafe { input::mouse_hitbox_hovered(hitbox.cast(), window) };
        let changed = ALERTS.with(|state| {
            state.try_borrow_mut().is_ok_and(|mut state| {
                if !state.set_hovered(owner, token, hovered) {
                    return false;
                }
                // Reset immediately. Even a leave before the next render
                // must start a full new interval, never inherit an old one.
                state.advance(owner, token, false, clock::elapsed_ms())
            })
        });
        if changed {
            clock::schedule(None);
            crate::refresh::redraw();
        }
    });
}

static SECONDARY: RcFnVtbl = RcFnVtbl {
    drop_in_place: discard_token as *const c_void,
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: secondary_pressed as *const c_void,
    call_mut: secondary_pressed as *const c_void,
    call: secondary_pressed as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn discard_token(_: *mut u64) {}

fn accepts_secondary_press(
    phase: u8,
    hovered: impl FnOnce() -> bool,
    secondary: impl FnOnce() -> bool,
) -> bool {
    phase == 1 && hovered() && secondary()
}

unsafe extern "C" fn secondary_pressed(
    token: *const u64,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    app: *mut c_void,
) {
    if token.is_null() || app.is_null() || !input::secondary_mouse_down_available() {
        return;
    }
    // SAFETY: this Box listener owns a u64 and receives the verified live mouse-down arguments.
    let _ = std::panic::catch_unwind(|| unsafe {
        if accepts_secondary_press(
            phase,
            || input::mouse_hitbox_hovered(hitbox, window),
            || input::secondary_press_position(event).is_some(),
        ) {
            dismiss_from_pointer(
                token.read_unaligned(),
                EventKind::Close,
                window.cast_mut(),
                app,
            );
        }
    });
}

static BODY_CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: body_clicked as *const c_void,
    call_mut: body_clicked as *const c_void,
    call: body_clicked as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn body_clicked(
    token: *const u64,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if token.is_null() || window.is_null() || app.is_null() {
        return;
    }
    // SAFETY: the Rc and completed-click listener hold these arguments through dispatch.
    let _ = std::panic::catch_unwind(|| unsafe {
        if input::completed_click(event).is_some() {
            dismiss_from_pointer(token.read_unaligned(), EventKind::Click, window, app);
        }
    });
}

/// # Safety
/// Window and App are live for the current native input dispatch.
unsafe fn dismiss_from_pointer(token: u64, kind: EventKind, window: *mut c_void, app: *mut c_void) {
    if crate::modal::has_open_panel() {
        return;
    }
    let Some((owner, session)) = current_owner(window, app) else {
        return;
    };
    let Some(action) = ALERTS.with(|state| {
        let state = state.try_borrow().ok()?;
        let card = state.current_card(owner, token)?;
        if super::alert_covered(owner, card.frame.position) {
            return None;
        }
        if kind == EventKind::Click
            && let Some(SharedAction::OpenProfile(action)) =
                state.service.queue().click_action(&card.frame.id)
        {
            return Some(Some(action.clone()));
        }
        Some(None)
    }) else {
        return;
    };
    // Drop the queue borrow before invoking native profile navigation, which can redraw.
    let opened = match action {
        Some(action) => {
            let Some(session) = session else {
                return;
            };
            if !relationship_notifier::open_presentation_profile(&session, &action, window, app) {
                return;
            }
            true
        }
        None => false,
    };
    let dismissed = ALERTS.with(|state| {
        state
            .try_borrow_mut()
            .is_ok_and(|mut state| state.activate_with(owner, token, kind, opened))
    });
    if opened || dismissed {
        unsafe {
            input::prevent_default(window);
            input::stop_propagation(app);
        }
        redraw_owner(owner, window, app);
    }
}

fn bind_pointer_dismissal(card: &mut RawDiv, body: Option<&mut RawDiv>, token: u64) -> bool {
    // SAFETY: these are complete Divs still owned by the renderer. The native
    // listeners take ownership of their matching scalar Box or Rc payload.
    unsafe {
        if input::secondary_mouse_down_available()
            && !input::bind_mouse_down_owned(card, &SECONDARY, token)
        {
            return false;
        }
        if let Some(body) = body
            && input::clicks_ready()
        {
            // A new card cannot inherit a completed-click target from the old card.
            let id = format!("embercord-alert-body-{token}");
            return input::bind_click_payload_in_place(body, &id, &BODY_CLICK, || {
                gpui::alloc_rc_u64(token)
            });
        }
    }
    true
}

#[cfg(all(test, feature = "native-development-hooks"))]
mod tests {
    use super::*;
    use embercord_features::notifications::Position;

    fn owner(generation: u64) -> Owner {
        Owner {
            window: 12,
            workspace: [7, 9],
            scope: super::super::Scope::Live(generation),
        }
    }

    fn inputs() -> Vec<Notification<OpenProfile>> {
        relationship_notifier::preview_notifications(&embercord_core::Profile::default())
    }

    #[test]
    fn recording_preview_commits_synthetic_alerts_once_without_gating_display() {
        use crate::notification_log::LogStore;
        use embercord_features::{
            notification_log_codec,
            notifications::{LogCompletion, LogIdentity},
        };
        use std::io;
        #[derive(Default)]
        struct Local(Option<Vec<u8>>);
        impl LogStore for Local {
            fn update<T>(
                &mut self,
                update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
            ) -> io::Result<T> {
                let (after, result) = update(self.0.as_deref())?;
                self.0 = Some(after);
                Ok(result)
            }
        }
        for (record, limit, count) in [(false, 25., 0), (true, 0., 0), (true, 25., 2)] {
            let mut alerts = Alerts {
                record,
                timed: true,
                ..Default::default()
            };
            let settings = Settings {
                log_limit: limit,
                ..Default::default()
            };
            assert!(alerts.observe(Some(owner(1)), settings, inputs));
            assert!(alerts.observe(Some(owner(1)), settings, || panic!("duplicate admission")));
            assert!(
                alerts
                    .renderer
                    .card()
                    .unwrap()
                    .body_text
                    .ends_with("Group One.")
            );
            let mut store = Local::default();
            for index in 0..count {
                let job = alerts.service.take_log_job().unwrap();
                assert!(job.is_append() && alerts.service.take_log_job().is_none());
                let result = job.execute_with(&mut store, &mut || {
                    Ok(LogIdentity {
                        timestamp_ms: index,
                        id: format!("local-{index}"),
                    })
                });
                assert_eq!(
                    alerts.service.complete_log(result),
                    Some(Ok(LogCompletion::NotifyObservers))
                );
            }
            assert!(alerts.service.take_log_job().is_none());
            if count == 0 {
                assert!(store.0.is_none());
            } else {
                let entries = notification_log_codec::decode(store.0.as_deref().unwrap()).unwrap();
                assert_eq!(entries.len(), 2);
                for (entry, suffix) in entries.iter().zip(["Group Two.", "Group One."]) {
                    assert!(String::from_utf16_lossy(&entry.data.body).ends_with(suffix));
                }
            }
        }
    }

    #[test]
    fn only_a_current_close_advances_the_real_notification_queue() {
        let mut state = Alerts::default();
        let same = owner(1);
        let edge = Settings::default();
        assert!(!state.observe(None, edge, || panic!("too early")));
        assert!(state.observe(Some(same), edge, inputs));
        let first = state.token;
        let card = state.renderer.card().unwrap();
        assert_eq!(card.frame.position, edge.position);
        assert!(
            card.permanent && card.no_persist && card.dismiss_on_click && !card.frame.show_progress
        );
        assert!(card.body_text.ends_with("Group One."));
        let id = card.frame.id.clone();
        assert!(state.observe(Some(same), edge, || panic!("duplicate admission")));
        assert_eq!(state.renderer.card().unwrap().frame.id, id);
        assert!(!state.activate(Owner { window: 15, ..same }, first, EventKind::Close));
        assert!(!state.activate(owner(2), first, EventKind::Close));
        assert!(state.activate(same, first, EventKind::Close));
        assert!(state.service.queue().view(&id).is_none());
        assert!(!state.activate(same, first, EventKind::Close));
        assert!(state.observe(Some(same), edge, || panic!("unexpected new batch")));
        assert!(!state.activate(same, first, EventKind::Close));
        assert!(
            state
                .renderer
                .card()
                .unwrap()
                .body_text
                .ends_with("Group Two.")
        );
        assert!(state.activate(same, state.token, EventKind::Close));
        assert!(!state.observe(Some(same), edge, inputs));
    }

    #[test]
    fn account_change_drops_visible_and_pending_alerts_without_replay() {
        let mut state = Alerts::default();
        let edge = Settings {
            position: Position::TopRight,
            ..Settings::default()
        };
        assert!(state.observe(Some(owner(1)), edge, inputs));
        let token = state.token;
        assert_eq!(state.renderer.card().unwrap().frame.position, edge.position);
        assert!(!state.observe(Some(owner(2)), edge, || panic!("owner changed")));
        assert!(!state.activate(owner(1), token, EventKind::Close));
        assert!(!state.activate(owner(2), token, EventKind::Close));
        assert!(!state.observe(Some(owner(1)), edge, inputs));
    }

    #[test]
    fn secondary_press_requires_hovered_capture_and_verified_button() {
        assert!(accepts_secondary_press(1, || true, || true));
        assert!(!accepts_secondary_press(
            0,
            || panic!("bubble must not check hitbox"),
            || panic!("bubble must not inspect event"),
        ));
        assert!(!accepts_secondary_press(
            1,
            || false,
            || panic!("outside card must not inspect event"),
        ));
        assert!(!accepts_secondary_press(1, || true, || false));
    }

    #[test]
    fn pointer_dismissal_checks_body_policy_owner_and_exact_token() {
        let mut state = Alerts::default();
        let same = owner(1);
        let edge = Settings {
            position: Position::TopRight,
            ..Settings::default()
        };
        let mut batch = inputs();
        batch[0].dismiss_on_click = false;
        assert!(state.observe(Some(same), edge, || batch));
        let first = state.token;
        assert!(!state.activate(same, first, EventKind::Click));
        assert!(!state.activate(owner(2), first, EventKind::Close));
        assert!(state.activate(same, first, EventKind::Close));

        assert!(state.observe(Some(same), edge, || panic!("unexpected new batch")));
        let second = state.token;
        assert!(!state.activate(same, first, EventKind::Click));
        assert!(!state.activate(same, first, EventKind::Close));
        assert!(!state.activate(owner(2), second, EventKind::Click));
        assert!(state.activate(same, second, EventKind::Click));
        assert!(!state.activate(same, second, EventKind::Close));
        assert!(!state.observe(Some(same), edge, || panic!("unexpected new batch")));
    }

    #[test]
    fn alert_hover_changes_once_per_boundary_for_the_current_owner_and_token() {
        let mut state = Alerts::default();
        let same = owner(1);
        let edge = Settings {
            position: Position::TopRight,
            ..Settings::default()
        };
        assert!(!state.set_hovered(same, 0, true));
        assert!(state.observe(Some(same), edge, inputs));
        let first = state.token;

        assert!(!state.set_hovered(same, first, false));
        assert!(state.set_hovered(same, first, true));
        assert!(!state.set_hovered(same, first, true));
        assert!(!state.set_hovered(owner(2), first, false));
        assert!(!state.set_hovered(Owner { window: 15, ..same }, first, false));
        assert!(!state.set_hovered(same, first + 1, false));
        assert!(state.set_hovered(same, first, false));
        assert!(!state.set_hovered(same, first, false));

        assert!(state.set_hovered(same, first, true));
        assert!(state.activate(same, first, EventKind::Close));
        assert!(!state.set_hovered(same, first, true));
        assert!(state.observe(Some(same), edge, || panic!("unexpected new batch")));
        let second = state.token;
        assert!(!state.set_hovered(same, first, true));
        assert!(!state.set_hovered(same, second, false));
        assert!(state.set_hovered(same, second, true));
        assert!(!state.observe(Some(owner(2)), edge, || panic!("owner changed")));
        assert!(!state.hovered);
    }

    #[test]
    fn client_moves_only_request_fresh_hover_evidence_and_never_clear_the_card() {
        let mut hovered = true;
        assert!(!pointer_refresh(None, 3, true, &mut hovered));
        assert!(!pointer_refresh(Some(2), 3, true, &mut hovered));
        assert!(hovered);
        assert!(pointer_refresh(Some(3), 3, false, &mut hovered));
        assert!(hovered);
        assert!(pointer_refresh(Some(3), 3, true, &mut hovered));
        assert!(!hovered);
        assert!(!pointer_refresh(Some(3), 3, false, &mut hovered));
        assert!(!pointer_refresh(Some(3), 3, true, &mut hovered));
    }

    #[test]
    fn timed_alert_resets_on_hover_and_blur_and_never_uses_an_old_deadline() {
        let mut state = Alerts {
            timed: true,
            ..Default::default()
        };
        let same = owner(1);
        let settings = presentation(
            Mode::Timed(Position::TopRight),
            &embercord_core::Profile::default(),
        )
        .unwrap();
        assert!(state.observe(Some(same), settings, inputs));
        let first = state.token;
        let elapsed = |s: &Alerts| s.renderer.card().unwrap().frame.elapsed_ms;
        assert!(state.advance(same, first, true, 80_000.0));
        assert_eq!(elapsed(&state), 0.0);
        assert!(state.advance(same, first, true, 87_500.0));
        assert_eq!(state.renderer.card().unwrap().frame.remaining_fraction, 0.5);
        assert!(state.set_hovered(same, first, true));
        assert!(state.advance(same, first, true, 88_000.0));
        assert!(state.advance(same, first, true, 120_000.0));
        assert_eq!(elapsed(&state), 0.0);
        assert!(state.set_hovered(same, first, false));
        assert!(state.advance(same, first, true, 121_000.0));
        assert!(state.advance(same, first, true, 135_999.0));
        assert_eq!(elapsed(&state), TRIAL_MS - 1.0);
        assert!(state.advance(same, first, false, 136_000.0));
        assert!(state.advance(same, first, true, 178_000.0));
        assert_eq!(elapsed(&state), 0.0);
        let old = state.renderer.card().unwrap().frame.clone();
        assert!(!state.advance(owner(2), first, true, 200_000.0));
        assert!(state.advance(same, first, true, 193_000.0));
        let second = state.token;
        assert_ne!(second, first);
        assert_eq!(elapsed(&state), 0.0);
        assert!(state.renderer.update_frame(old).is_err());
        assert!(!state.advance(same, first, true, 250_000.0));
        assert!(state.advance(same, second, true, 207_999.0));
        assert_eq!(elapsed(&state), TRIAL_MS - 1.0);
        assert!(!state.advance(same, second, true, 208_000.0));
        assert!(state.renderer.card().is_none());
    }

    #[test]
    fn saved_alert_moves_without_replay_and_applies_the_current_timeout_to_both_items() {
        use crate::notification_settings::{set_position, set_timeout};
        let mut profile = embercord_core::Profile::default();
        let mut alerts = Alerts {
            timed: true,
            ..Default::default()
        };
        let same = owner(1);
        let saved = |p: &embercord_core::Profile| presentation(Mode::Saved, p).unwrap();
        assert!(set_timeout(&mut profile, 0.0));
        assert!(alerts.observe(Some(same), saved(&profile), inputs));
        let token = alerts.token;
        assert!(alerts.advance(same, token, true, 80_000.0));
        let first = alerts.renderer.card().unwrap();
        let id = first.frame.id.clone();
        assert!(!first.permanent && !first.frame.show_progress);
        assert_eq!(first.frame.position, Position::BottomRight);

        assert!(set_timeout(&mut profile, 2_500.0));
        assert!(alerts.observe(Some(same), saved(&profile), || panic!(
            "duplicate admission"
        )));
        assert!(alerts.advance(same, token, true, 90_000.0));
        assert!(set_position(&mut profile, Position::TopRight));
        assert!(alerts.observe(Some(same), saved(&profile), || panic!(
            "duplicate admission"
        )));
        assert!(alerts.advance(same, token, true, 91_250.0));
        let moved = alerts.renderer.card().unwrap();
        assert_eq!(moved.frame.id, id);
        assert_eq!(moved.frame.position, Position::TopRight);
        assert_eq!(moved.frame.remaining_fraction, 0.5);

        assert!(alerts.advance(same, token, true, 92_500.0));
        assert_ne!(alerts.token, token);
        let next = alerts.renderer.card().unwrap();
        assert_ne!(next.frame.id, id);
        assert_eq!(next.frame.timeout_ms, 2_500.0);
        assert_eq!(next.frame.position, Position::TopRight);
        assert_eq!(next.frame.remaining_fraction, 1.0);
        assert!(!alerts.advance(same, token, true, 95_000.0));
        assert!(!alerts.advance(same, alerts.token, true, 95_000.0));
        assert!(alerts.renderer.card().is_none());
    }

    #[test]
    fn card_trial_never_accepts_actions_or_full_images() {
        let mut state = Alerts::default();
        let mut batch = inputs();
        assert_eq!(batch.len(), 2);
        let mut policy =
            embercord_features::relationship_notifier::RelationshipNotifier::<u8, u8>::new(
                Default::default(),
            );
        let session = std::rc::Rc::new(policy.start(1));
        batch[0].on_close = Some(OpenProfile::new(&session, std::num::NonZeroU64::MIN));
        batch[1].data.image = Some("unavailable".into());
        assert!(!state.observe(Some(owner(1)), Settings::default(), || batch));
        assert!(state.renderer.card().is_none());
    }

    #[test]
    fn unavailable_icon_preserves_group_text_and_next_card() {
        let mut state = Alerts::default();
        let mut batch = inputs();
        batch[0].data.icon = Some("https://example.invalid/icon".into());
        let first = batch[0].data.clone();
        let second = batch[1].data.clone();
        let settings = Settings::default();
        let owner = owner(1);
        assert!(state.observe(Some(owner), settings, || batch));
        let token = state.token;
        let card = state.current_card(owner, token).unwrap();
        assert_eq!(card.data, first);
        assert_eq!(card.body_text, String::from_utf16_lossy(&first.body));
        assert!(state.activate(owner, token, EventKind::Close));
        assert!(state.observe(Some(owner), settings, Vec::new));
        assert!(!state.activate(owner, token, EventKind::Close));
        assert_eq!(state.current_card(owner, state.token).unwrap().data, second);
    }
}
