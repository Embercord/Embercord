//! Caller-driven shared in-app notification FIFO. No renderer, native handle, timer or worker.
//! Source: api/Notifications/Notifications.tsx and NotificationComponent.tsx; shared policy stays
//! in embercord-features. A validated UI owner must consume these presentation/dismiss actions.
use embercord_features::notifications::{
    self, DisplayData, LogRequest, NativeNotification, Notification, Position, Provider,
    ProviderError, Settings,
};
use std::{collections::VecDeque, sync::Arc};

/// Local callback ownership only. Holding an old ID prevents address reuse from matching a newer
/// item; it is never persisted, sent, or tied to a plugin's running generation.
#[derive(Clone)]
pub struct Id(Arc<()>);
impl PartialEq for Id {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Id {}
impl std::fmt::Debug for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NotificationId")
    }
}
struct Item<Action, Rich> {
    id: Id,
    notification: Notification<Action, Rich>,
}
struct Visible<Action, Rich> {
    item: Item<Action, Rich>,
    timeout_ms: f64,
    position: Position,
    hovered: bool,
    focused: bool,
    start_ms: f64,
    elapsed_ms: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    pub id: Id,
    pub timeout_ms: f64,
    pub position: Position,
    pub elapsed_ms: f64,
    /// Source progress remains unbounded if the caller's wall clock moves backwards.
    pub remaining_fraction: f64,
    pub show_progress: bool,
}
pub struct View<'a, Rich> {
    pub data: &'a DisplayData,
    pub rich_body: Option<&'a Rich>,
    pub permanent: bool,
    pub no_persist: bool,
    pub dismiss_on_click: bool,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Update {
    Present(Frame),
    /// A due timeout is a request to call close, never evidence of a successful dismissal.
    Dismiss(Id),
}

/// One service owner can retain this queue across plugin stop. No cap, dedupe, fallback or retry
/// scheduler is added. Only a successful captured close + UI dismissal releases the visible item.
pub struct Queue<Action, Rich = ()> {
    pending: VecDeque<Item<Action, Rich>>,
    visible: Option<Visible<Action, Rich>>,
}
impl<Action, Rich> Default for Queue<Action, Rich> {
    fn default() -> Self {
        Self {
            pending: VecDeque::new(),
            visible: None,
        }
    }
}
fn same_number(a: f64, b: f64) -> bool {
    // React dependency comparison uses Object.is: NaN is stable, signed zero is distinct.
    (a.is_nan() && b.is_nan()) || a.to_bits() == b.to_bits()
}
impl<Action, Rich> Visible<Action, Rich> {
    fn frame(&self) -> Frame {
        Frame {
            id: self.item.id.clone(),
            timeout_ms: self.timeout_ms,
            position: self.position,
            elapsed_ms: self.elapsed_ms,
            remaining_fraction: 1.0 - self.elapsed_ms / self.timeout_ms,
            show_progress: self.timeout_ms != 0.0 && !self.item.notification.permanent,
        }
    }
}
impl<Action, Rich> Queue<Action, Rich> {
    pub fn enqueue(&mut self, notification: Notification<Action, Rich>) -> Id {
        let id = Id(Arc::new(()));
        self.pending.push_back(Item {
            id: id.clone(),
            notification,
        });
        id
    }
    /// Ask the validated UI owner to display the next item. Read actual shared settings here,
    /// rather than retaining the dispatch-time snapshot. Rendering failure must use close too,
    /// matching the source ErrorBoundary; this method itself makes no display/readiness claim.
    pub fn display_next(
        &mut self,
        settings: Settings,
        focused: bool,
        now_ms: f64,
    ) -> Option<Frame> {
        if self.visible.is_some() {
            return None;
        }
        let item = self.pending.pop_front()?;
        self.visible = Some(Visible {
            item,
            timeout_ms: settings.timeout_ms,
            position: settings.position,
            hovered: false,
            focused,
            start_ms: now_ms,
            elapsed_ms: 0.0,
        });
        Some(self.visible.as_ref()?.frame())
    }
    pub fn view(&self, id: &Id) -> Option<View<'_, Rich>> {
        let visible = self
            .visible
            .as_ref()
            .filter(|visible| visible.item.id == *id)?;
        let notification = &visible.item.notification;
        Some(View {
            data: &notification.data,
            rich_body: notification.rich_body.as_ref(),
            permanent: notification.permanent,
            no_persist: notification.no_persist,
            dismiss_on_click: notification.dismiss_on_click,
        })
    }
    pub(crate) fn click_action(&self, id: &Id) -> Option<&Action> {
        let visible = self.visible.as_ref().filter(|item| item.item.id == *id)?;
        visible.item.notification.on_click.as_ref()
    }
    /// Called only by the existing UI owner's events/clock. Hover/focus/timeout changes reset the
    /// start; paused time resets elapsed to zero. Position changes do not restart the timeout.
    pub fn update(
        &mut self,
        id: &Id,
        settings: Settings,
        hovered: bool,
        focused: bool,
        now_ms: f64,
    ) -> Option<Update> {
        let visible = self
            .visible
            .as_mut()
            .filter(|visible| visible.item.id == *id)?;
        if !same_number(visible.timeout_ms, settings.timeout_ms)
            || visible.hovered != hovered
            || visible.focused != focused
        {
            visible.start_ms = now_ms;
        }
        visible.timeout_ms = settings.timeout_ms;
        visible.position = settings.position;
        visible.hovered = hovered;
        visible.focused = focused;
        if notifications::in_app_timeout_runs(
            settings.timeout_ms,
            hovered,
            focused,
            visible.item.notification.permanent,
        ) {
            let elapsed = now_ms - visible.start_ms;
            if elapsed >= settings.timeout_ms {
                return Some(Update::Dismiss(visible.item.id.clone()));
            }
            visible.elapsed_ms = elapsed;
        } else {
            visible.elapsed_ms = 0.0;
        }
        Some(Update::Present(visible.frame()))
    }
    /// The captured click runs first, regardless of current plugin enablement. Failure skips
    /// auto-close. A non-dismissing click leaves the current queue item owned and visible.
    pub fn click<E>(
        &mut self,
        id: &Id,
        mut invoke: impl FnMut(&Action) -> Result<(), E>,
        dismiss: impl FnOnce(&Id) -> Result<(), E>,
    ) -> Result<bool, E> {
        let Some(visible) = self
            .visible
            .as_ref()
            .filter(|visible| visible.item.id == *id)
        else {
            return Ok(false);
        };
        if !notifications::in_app_click(&visible.item.notification, &mut invoke)? {
            return Ok(false);
        }
        self.close(id, invoke, dismiss)
    }
    /// Close button, context menu, timeout and rendering-error paths share this operation.
    /// Invoke onClose before clearing the rendered item; neither callback nor renderer failure
    /// advances the FIFO. The caller separately asks display_next with fresh settings afterward.
    pub fn close<E>(
        &mut self,
        id: &Id,
        invoke: impl FnOnce(&Action) -> Result<(), E>,
        dismiss: impl FnOnce(&Id) -> Result<(), E>,
    ) -> Result<bool, E> {
        let Some(visible) = self
            .visible
            .as_ref()
            .filter(|visible| visible.item.id == *id)
        else {
            return Ok(false);
        };
        notifications::in_app_close(&visible.item.notification, invoke)?;
        dismiss(id)?;
        self.visible = None;
        Ok(true)
    }
}

/// Combine an existing log/native provider with the shared FIFO. Queue admission owns the whole
/// payload; log completion and native permission/delivery remain with their actual provider.
pub struct Adapter<'a, Action, Rich, Other> {
    pub queue: &'a mut Queue<Action, Rich>,
    pub other: &'a mut Other,
}
impl<Action, Rich, Other: Provider<Action, Rich>> Provider<Action, Rich>
    for Adapter<'_, Action, Rich, Other>
{
    type Error = Other::Error;
    fn submit_log(&mut self, request: LogRequest) -> Result<(), ProviderError<Self::Error>> {
        self.other.submit_log(request)
    }
    fn submit_native(
        &mut self,
        notification: NativeNotification<Action>,
    ) -> Result<(), ProviderError<Self::Error>> {
        self.other.submit_native(notification)
    }
    fn enqueue(
        &mut self,
        notification: Notification<Action, Rich>,
    ) -> Result<(), ProviderError<Self::Error>> {
        self.queue.enqueue(notification);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Other {
        log: Vec<LogRequest>,
    }
    impl Provider<&'static str, &'static str> for Other {
        type Error = &'static str;
        fn submit_log(&mut self, request: LogRequest) -> Result<(), ProviderError<Self::Error>> {
            self.log.push(request);
            Ok(())
        }
        fn submit_native(
            &mut self,
            _: NativeNotification<&'static str>,
        ) -> Result<(), ProviderError<Self::Error>> {
            Err(ProviderError::Unavailable)
        }
        fn enqueue(
            &mut self,
            _: Notification<&'static str, &'static str>,
        ) -> Result<(), ProviderError<Self::Error>> {
            panic!("the adapter must own in-app queue admission")
        }
    }
    fn item(title: &str) -> Notification<&'static str, &'static str> {
        let mut item = Notification::plain(title.into(), vec![0xd83d]);
        item.on_click = Some("captured click");
        item.on_close = Some("captured close");
        item.rich_body = Some("rich body");
        item.data.icon = Some("icon".into());
        item.data.image = Some("image".into());
        item.data.color = Some("color".into());
        item
    }
    fn frame(update: Option<Update>) -> Frame {
        let Some(Update::Present(frame)) = update else {
            panic!("expected a presentation update")
        };
        frame
    }
    #[test]
    fn shared_dispatch_fifo_preserves_payload_fresh_settings_and_successful_close_order() {
        let mut queue = Queue::default();
        let mut other = Other::default();
        let settings = Settings::default();
        let facts = notifications::Facts {
            focused: true,
            native_available: false,
            permission: notifications::Permission::Default,
        };
        let mut first = item("first");
        first.no_persist = true;
        {
            let mut adapter = Adapter {
                queue: &mut queue,
                other: &mut other,
            };
            assert!(matches!(
                notifications::dispatch(first, settings, facts, &mut adapter).delivery,
                notifications::Delivery::InAppQueued
            ));
            assert!(matches!(
                notifications::dispatch(item("second"), settings, facts, &mut adapter).delivery,
                notifications::Delivery::InAppQueued
            ));
        }
        assert_eq!(other.log.len(), 1);
        assert_eq!(other.log[0].data.title, "second");
        let fresh = Settings {
            timeout_ms: 100.0,
            position: Position::TopRight,
            ..settings
        };
        let first = queue.display_next(fresh, true, 0.0).unwrap();
        assert_eq!(
            (first.timeout_ms, first.position),
            (100.0, Position::TopRight)
        );
        assert!(queue.display_next(settings, true, 0.0).is_none());
        let view = queue.view(&first.id).unwrap();
        assert_eq!(view.data.title, "first");
        assert_eq!(view.data.body, [0xd83d]);
        assert_eq!(
            (
                view.data.icon.as_deref(),
                view.data.image.as_deref(),
                view.data.color.as_deref()
            ),
            (Some("icon"), Some("image"), Some("color"))
        );
        assert_eq!(view.rich_body, Some(&"rich body"));
        assert!(view.no_persist);

        assert_eq!(
            queue.click(
                &first.id,
                |_| Err("click failed"),
                |_| panic!("no dismissal after failed click")
            ),
            Err("click failed")
        );
        assert!(queue.view(&first.id).is_some());
        let mut calls = Vec::new();
        assert_eq!(
            queue.click(
                &first.id,
                |action| {
                    calls.push(*action);
                    if *action == "captured close" {
                        Err("close failed")
                    } else {
                        Ok(())
                    }
                },
                |_| panic!("failed close cannot dismiss")
            ),
            Err("close failed")
        );
        assert_eq!(calls, ["captured click", "captured close"]);
        assert!(queue.display_next(settings, true, 0.0).is_none());
        assert_eq!(
            queue.close(&first.id, |_| Ok(()), |_| Err("renderer failed")),
            Err("renderer failed")
        );
        assert!(queue.view(&first.id).is_some());
        assert_eq!(
            queue.close(&first.id, |_| Ok::<_, ()>(()), |_| Ok(())),
            Ok(true)
        );
        let second = queue.display_next(settings, true, 500.0).unwrap();
        assert_ne!(first.id, second.id);
        assert_eq!(queue.view(&second.id).unwrap().data.title, "second");
        assert_eq!(second.timeout_ms, settings.timeout_ms);
        assert_eq!(
            queue.close(
                &first.id,
                |_| panic!("stale close"),
                |_| panic!("stale dismissal")
            ),
            Ok::<_, ()>(false)
        );
        assert!(queue.view(&second.id).is_some());
    }
    #[test]
    fn caller_driven_timeout_restarts_on_hover_focus_or_setting_changes_and_respects_permanence() {
        let mut queue = Queue::default();
        queue.enqueue(item("timed"));
        let settings = Settings {
            timeout_ms: 100.0,
            ..Settings::default()
        };
        let id = queue.display_next(settings, true, 0.0).unwrap().id;
        assert_eq!(
            frame(queue.update(&id, settings, false, true, 80.0)).elapsed_ms,
            80.0
        );
        assert_eq!(
            frame(queue.update(&id, settings, true, true, 90.0)).elapsed_ms,
            0.0
        );
        assert_eq!(
            frame(queue.update(&id, settings, false, true, 1000.0)).elapsed_ms,
            0.0
        );
        assert_eq!(
            frame(queue.update(&id, settings, false, true, 1099.0)).elapsed_ms,
            99.0
        );
        assert_eq!(
            frame(queue.update(&id, settings, false, false, 1100.0)).elapsed_ms,
            0.0
        );
        assert_eq!(
            frame(queue.update(&id, settings, false, true, 2000.0)).elapsed_ms,
            0.0
        );
        let fresh = Settings {
            timeout_ms: 200.0,
            position: Position::TopRight,
            ..settings
        };
        assert_eq!(
            frame(queue.update(&id, fresh, false, true, 2050.0)).elapsed_ms,
            0.0
        );
        let moved = Settings {
            position: Position::BottomRight,
            ..fresh
        };
        assert_eq!(
            frame(queue.update(&id, moved, false, true, 2249.0)).elapsed_ms,
            199.0
        );
        assert_eq!(
            queue.update(&id, moved, false, true, 2250.0),
            Some(Update::Dismiss(id.clone()))
        );
        assert!(queue.view(&id).is_some()); // A due action never releases ownership by itself.
        queue.close(&id, |_| Ok::<_, ()>(()), |_| Ok(())).unwrap();
        let mut permanent = item("permanent");
        permanent.permanent = true;
        permanent.dismiss_on_click = false;
        queue.enqueue(permanent);
        let id = queue.display_next(settings, true, 0.0).unwrap().id;
        let present = frame(queue.update(&id, settings, false, true, 10000.0));
        assert!(!present.show_progress);
        assert_eq!(present.elapsed_ms, 0.0);
        assert_eq!(
            queue.click(&id, |_| Ok::<_, ()>(()), |_| panic!("non-dismissing click")),
            Ok(false)
        );
        assert!(queue.view(&id).unwrap().permanent);
    }
}
