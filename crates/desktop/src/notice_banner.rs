//! Shared Workspace presentation for accepted removals, updates, and isolated preview fixtures.
#[cfg(feature = "native-development-hooks")]
use crate::{command_runtime, composer_lifecycle};
use crate::{
    config,
    gpui::{self, BtnSize, BtnVariant, RawDiv, gpui_px},
    message_logger_ui::MenuOwner,
    native_div_owner::Prepared,
    notification_renderer::PlainCard,
    refresh,
    relationship_notifier::{self, OpenProfile, Session, presentation},
    update_ui::{self, NoticeAction},
};
use embercord_core::Profile;
use embercord_features::notifications::{Notification, Position};
use std::{cell::RefCell, collections::VecDeque, ffi::c_void, ptr, sync::LazyLock};

#[path = "notification_preview.rs"]
mod alerts;
#[path = "notification_clock.rs"]
mod clock;

pub(crate) use alerts::{
    alert_active, alert_focus, alert_pointer, finish_alert_log, paint as paint_alert,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Notice,
    Alert(Position),
    Timed(Position),
    Saved,
}

fn mode(notice: bool, alert: Option<&str>) -> Option<Mode> {
    match (notice, alert) {
        (true, None) => Some(Mode::Notice),
        (false, Some("top-right")) => Some(Mode::Alert(Position::TopRight)),
        (false, Some("bottom-right")) => Some(Mode::Alert(Position::BottomRight)),
        (false, Some("timed-bottom-right")) => Some(Mode::Timed(Position::BottomRight)),
        (false, Some("timed-top-right")) => Some(Mode::Timed(Position::TopRight)),
        (false, Some("saved")) => Some(Mode::Saved),
        _ => None,
    }
}

static PREVIEW: LazyLock<Option<Mode>> = LazyLock::new(preview_mode);

#[cfg(not(feature = "native-development-hooks"))]
fn preview_mode() -> Option<Mode> {
    None
}

#[cfg(feature = "native-development-hooks")]
fn preview_mode() -> Option<Mode> {
    let notice = std::env::var_os("EMBERCORD_OFFICIAL_RELATIONSHIP_NOTICE_PREVIEW")
        .is_some_and(|v| v == "1");
    let alert = std::env::var_os("EMBERCORD_OFFICIAL_RELATIONSHIP_ALERT_PREVIEW");
    let mode = mode(notice, alert.as_deref().map(|s| s.to_str().unwrap_or("")))?;
    if crate::message_logger_background::requested()
        || crate::message_logger_fixture::watch_requested()
    {
        return None;
    }
    let tag = std::env::var("EMBERCORD_OFFICIAL_DISPOSABLE_PROFILE").ok()?;
    // data_directory validates all three launch flags and the owned fixture
    // marker. A build without the private fixture feature must refuse as well.
    embercord_core::data_directory()
        .ok()?
        .ends_with(format!("guarded-ui-{tag}"))
        .then_some(mode)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Live(u64),
    Preview(MenuOwner),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    window: u64,
    workspace: [u32; 2],
    scope: Scope,
}

#[cfg(feature = "native-development-hooks")]
fn preview_owner(window: *mut c_void) -> Option<Owner> {
    if !command_runtime::ready() || !command_runtime::no_send_guard_status().0 {
        return None;
    }
    let owner = crate::message_logger_ui::conversation_route()?.owner;
    Some(Owner {
        window: composer_lifecycle::window_key(window)?,
        workspace: owner.workspace,
        scope: Scope::Preview(owner),
    })
}

#[cfg(not(feature = "native-development-hooks"))]
fn preview_owner(_: *mut c_void) -> Option<Owner> {
    None
}

fn current_owner(window: *mut c_void, app: *mut c_void) -> Option<(Owner, Option<Session>)> {
    if PREVIEW.is_some() {
        return preview_owner(window).map(|owner| (owner, None));
    }
    let (session, epoch) = LIVE.with(|state| {
        let state = state.try_borrow().ok()?;
        Some((state.session.clone()?, state.epoch))
    })?;
    let (current, workspace) = relationship_notifier::active_presentation_session(window, app)?;
    if !presentation::matches(&session, &current) {
        return None;
    }
    let window = crate::message_click_runtime::official_window_key(window)?;
    Some((
        Owner {
            window,
            workspace,
            scope: Scope::Live(epoch),
        },
        Some(session),
    ))
}

fn redraw_owner(owner: Owner, window: *mut c_void, app: *mut c_void) {
    if crate::modal::notify_owner(window, app, owner.workspace).is_none() {
        refresh::redraw();
    }
}

struct Notice {
    id: u64,
    body: String,
    button: &'static str,
}

#[derive(Default)]
struct Queue {
    owner: Option<Owner>,
    next_id: u64,
    items: VecDeque<Notice>,
}

impl Queue {
    fn bind(&mut self, owner: Option<Owner>) {
        if self.owner != owner {
            self.items.clear();
            self.owner = owner;
        }
    }

    fn enqueue(&mut self, owner: Owner, body: String, button: &'static str) -> bool {
        // Only the two text/OK preview intents are supported here. Never evict
        // a current notice in order to admit another.
        if self.owner != Some(owner) || self.items.len() >= 2 {
            return false;
        }
        self.push(body, button)
    }

    fn bind_live(&mut self, owner: Owner) {
        if self.owner.is_some() {
            self.bind(Some(owner));
        } else {
            // Accepted events can arrive before the first matching Workspace frame.
            self.owner = Some(owner);
        }
    }

    fn push(&mut self, body: String, button: &'static str) -> bool {
        if button != "OK" {
            return false;
        }
        let Some(id) = self.next_id.checked_add(1) else {
            return false;
        };
        self.next_id = id;
        self.items.push_back(Notice { id, body, button });
        true
    }

    fn dismiss(&mut self, owner: Owner, id: u64) -> bool {
        if self.owner != Some(owner) || self.items.front().is_none_or(|item| item.id != id) {
            return false;
        }
        self.items.pop_front();
        true
    }
}

#[derive(Default)]
struct Live {
    session: Option<Session>,
    epoch: u64,
    queue: Queue,
}

impl Live {
    fn replace(&mut self, session: &Session) -> Option<bool> {
        if self
            .session
            .as_ref()
            .is_some_and(|active| presentation::matches(active, session))
        {
            return Some(false);
        }
        self.epoch = self.epoch.checked_add(1)?;
        self.session = Some(session.clone());
        self.queue.bind(None);
        self.queue.items.clear();
        Some(true)
    }
}

#[derive(Default)]
struct Preview {
    started: bool,
    queue: Queue,
}

#[derive(Default)]
struct UpdateMount {
    token: u64,
    binding: Option<([u32; 2], u64)>,
}

impl UpdateMount {
    fn bind(&mut self, workspace: [u32; 2], notice: u64) -> Option<u64> {
        if self.binding != Some((workspace, notice)) {
            self.token = self.token.checked_add(1)?;
            self.binding = Some((workspace, notice));
        }
        Some(self.token)
    }

    fn notice(&self, workspace: [u32; 2], token: u64) -> Option<u64> {
        let (owner, notice) = self.binding?;
        (owner == workspace && token == self.token).then_some(notice)
    }
}

thread_local! {
    static STATE: RefCell<Preview> = RefCell::new(Preview::default());
    static LIVE: RefCell<Live> = RefCell::new(Live::default());
    static UPDATE_MOUNT: RefCell<UpdateMount> = RefCell::new(UpdateMount::default());
}

pub(super) fn covered(window: *mut c_void) {
    UPDATE_MOUNT.with_borrow_mut(|mount| mount.binding = None);
    alerts::covered(window);
}

pub(crate) fn publish_relationship(
    session: &Session,
    profile: &Profile,
    notices: Vec<(String, &'static str)>,
    notifications: Vec<Notification<OpenProfile>>,
) {
    if PREVIEW.is_some() || (notices.is_empty() && notifications.is_empty()) {
        return;
    }
    let replaced = LIVE.with(|state| {
        let mut state = state.try_borrow_mut().ok()?;
        let replaced = state.replace(session)?;
        for (body, button) in notices {
            state.queue.push(body, button);
        }
        Some(replaced)
    });
    if let Some(replaced) = replaced {
        alerts::publish(
            presentation::account(session),
            profile,
            replaced,
            notifications,
        );
        refresh::redraw();
    }
}

pub(crate) fn clear_relationship() {
    if PREVIEW.is_some() {
        return;
    }
    let cleared = LIVE.with(|state| {
        let Ok(mut state) = state.try_borrow_mut() else {
            return false;
        };
        let active = state.session.take().is_some();
        state.queue.bind(None);
        state.queue.items.clear();
        active
    });
    if cleared {
        alerts::clear();
        refresh::redraw();
    }
}

/// Called in the authenticated Workspace render. The synthetic trial starts once.
pub(super) fn observe(window: *mut c_void, app: *mut c_void) -> bool {
    let owner = current_owner(window, app).map(|(owner, _)| owner);
    if let Some(mode) = *PREVIEW {
        return observe_preview(owner, mode);
    }
    let update = update_ui::notice().is_some() && rendered_update_workspace(window, app).is_some();
    let relationship = owner.is_some_and(|owner| {
        let notice = LIVE.with(|state| {
            let Ok(mut state) = state.try_borrow_mut() else {
                return false;
            };
            state.queue.bind_live(owner);
            !state.queue.items.is_empty()
        });
        let alert = alerts::observe_live(owner);
        notice || alert
    });
    update || relationship
}

#[cfg(not(feature = "native-development-hooks"))]
fn observe_preview(_: Option<Owner>, _: Mode) -> bool {
    false
}

#[cfg(feature = "native-development-hooks")]
fn observe_preview(owner: Option<Owner>, mode: Mode) -> bool {
    if mode != Mode::Notice {
        return alerts::observe(owner, mode);
    }
    STATE.with(|state| {
        let Ok(mut state) = state.try_borrow_mut() else {
            return false;
        };
        state.queue.bind(owner);
        if let Some(owner) = owner
            && !state.started
        {
            state.started = true;
            for (body, button) in relationship_notifier::preview_notices(&config::snapshot()) {
                state.queue.enqueue(owner, body, button);
            }
        }
        !state.queue.items.is_empty()
    })
}

static DISMISS: gpui::RcFnVtbl = gpui::RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: dismissed as *const c_void,
    call_mut: dismissed as *const c_void,
    call: dismissed as *const c_void,
    extra: ptr::null(),
};

static DISMISS_ALERT: gpui::RcFnVtbl = gpui::RcFnVtbl {
    call_once: dismissed_alert as *const c_void,
    call_mut: dismissed_alert as *const c_void,
    call: dismissed_alert as *const c_void,
    ..DISMISS
};

static ACTIVATE_UPDATE: gpui::RcFnVtbl = gpui::RcFnVtbl {
    call_once: activate_update as *const c_void,
    call_mut: activate_update as *const c_void,
    call: activate_update as *const c_void,
    ..DISMISS
};

static CLICK_UPDATE_BODY: gpui::RcFnVtbl = gpui::RcFnVtbl {
    call_once: click_update_body as *const c_void,
    call_mut: click_update_body as *const c_void,
    call: click_update_body as *const c_void,
    ..DISMISS
};

static DISMISS_UPDATE: gpui::RcFnVtbl = gpui::RcFnVtbl {
    call_once: dismiss_update as *const c_void,
    call_mut: dismiss_update as *const c_void,
    call: dismiss_update as *const c_void,
    ..DISMISS
};

fn rendered_update_workspace(window: *mut c_void, app: *mut c_void) -> Option<[u32; 2]> {
    // SAFETY: the active render context verifies this Window and the full Workspace identity.
    // Copy its identity without looking up the Workspace object already leased for rendering.
    unsafe {
        crate::workspace_route::with_current_render_context(window, app, |context| {
            let owner = (*context).weak;
            Ok([owner.lo, owner.hi])
        })
    }
    .ok()
}

fn update_workspace(window: *mut c_void, app: *mut c_void) -> Option<[u32; 2]> {
    if window.is_null() || app.is_null() {
        return None;
    }
    // SAFETY: verified Workspace render or native button dispatch. Copy only its entity identity.
    unsafe {
        crate::workspace_route::with_current_owner(window, app, |owner| {
            let identity = owner.as_raw();
            Ok([identity.lo, identity.hi])
        })
    }
    .ok()
}

fn activate_notice(notice: update_ui::Notice) -> bool {
    match notice.action {
        Some(NoticeAction::Download) => update_ui::download_from_notice(notice.id),
        Some(NoticeAction::Restart) => update_ui::restart(notice.id),
        None => false,
    }
}

unsafe extern "C" fn activate_update(
    token: *const u64,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    update_button(token, window, app, activate_notice);
}

unsafe extern "C" fn click_update_body(
    token: *const u64,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    // SAFETY: this listener receives the event from the validated completed-click binding.
    if unsafe { crate::input::completed_click(event) }.is_some()
        && update_button(token, window, app, activate_notice)
    {
        // SAFETY: a successful action verified this callback's live Workspace Window and App.
        unsafe {
            crate::input::prevent_default(window);
            crate::input::stop_propagation(app);
        }
    }
}

unsafe extern "C" fn dismiss_update(
    token: *const u64,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    update_button(token, window, app, |notice| update_ui::dismiss(notice.id));
}

fn update_button(
    token: *const u64,
    window: *mut c_void,
    app: *mut c_void,
    action: impl FnOnce(update_ui::Notice) -> bool,
) -> bool {
    if token.is_null() || super::has_overlay() {
        return false;
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let workspace = update_workspace(window, app)?;
        // SAFETY: the native control owns this scalar and supplied the live Workspace Window/App.
        let token = unsafe { token.read_unaligned() };
        let id = UPDATE_MOUNT.with_borrow(|mount| mount.notice(workspace, token))?;
        unsafe { crate::update_account::observe(window, app, true) };
        let notice = update_ui::notice().filter(|notice| notice.id == id)?;
        let changed = action(notice);
        if changed {
            UPDATE_MOUNT.with_borrow_mut(|mount| mount.binding = None);
            crate::modal::notify_owner(window, app, workspace);
        }
        Some(changed)
    }))
    .ok()
    .flatten()
    .unwrap_or(false)
}

unsafe extern "C" fn dismissed_alert(
    token: *const u64,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    dismiss_from_button(token, window, app, true);
}

unsafe extern "C" fn dismissed(
    token: *const u64,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    dismiss_from_button(token, window, app, false);
}

fn dismiss_from_button(token: *const u64, window: *mut c_void, app: *mut c_void, alert: bool) {
    if token.is_null() || crate::modal::has_open_panel() {
        return;
    }
    // SAFETY: GPUI owns the u64 callback payload for this call.
    let id = unsafe { token.read_unaligned() };
    let _ = std::panic::catch_unwind(|| {
        let Some((owner, _)) = current_owner(window, app) else {
            return;
        };
        let changed = if alert {
            alerts::dismiss(owner, id)
        } else {
            match *PREVIEW {
                Some(Mode::Notice) => STATE.with(|state| {
                    state
                        .try_borrow_mut()
                        .is_ok_and(|mut state| state.queue.dismiss(owner, id))
                }),
                None => LIVE.with(|state| {
                    state
                        .try_borrow_mut()
                        .is_ok_and(|mut state| state.queue.dismiss(owner, id))
                }),
                _ => false,
            }
        };
        if changed {
            redraw_owner(owner, window, app);
        }
    });
}

fn alert_covered(owner: Owner, position: Position) -> bool {
    position == Position::TopRight
        && LIVE.with(|state| {
            state.try_borrow().is_ok_and(|state| {
                state.queue.owner == Some(owner) && !state.queue.items.is_empty()
            })
        })
}

pub(super) fn render(window: *mut c_void, app: *mut c_void) -> [Option<RawDiv>; 3] {
    let Some(divs) = crate::message_events::current_div_owner() else {
        return [None, None, None];
    };
    let owner = current_owner(window, app).map(|(owner, _)| owner);
    let relationship = owner.and_then(|owner| match *PREVIEW {
        Some(Mode::Notice) => {
            STATE.with(|state| notice_text(&state.try_borrow().ok()?.queue, owner))
        }
        None => LIVE.with(|state| notice_text(&state.try_borrow().ok()?.queue, owner)),
        _ => None,
    });
    let notice = relationship.and_then(|(id, body, action)| {
        banner(
            divs,
            id,
            &body,
            &[
                ("embercord-notice-ok", action, BtnVariant::Primary, &DISMISS),
                (
                    "embercord-notice-close",
                    "Close",
                    BtnVariant::Secondary,
                    &DISMISS,
                ),
            ],
        )
    });
    let alert = owner.and_then(|owner| match *PREVIEW {
        Some(Mode::Notice) => None,
        // The notice spans the upper toolbar gap. Pause an upper card
        // until that shared space is free so both dismissal targets stay reachable.
        _ => alerts::render(owner, divs, notice.is_some()),
    });
    let update = (|| {
        let offer = update_ui::notice().filter(|_| PREVIEW.is_none())?;
        let position = update_position(notice.is_some(), alert.as_ref().map(|(_, pos)| *pos))?;
        let workspace = rendered_update_workspace(window, app)?;
        let token = UPDATE_MOUNT.with_borrow_mut(|mount| mount.bind(workspace, offer.id))?;
        update_card(divs, offer, position, token)
    })();
    if update.is_none() {
        UPDATE_MOUNT.with_borrow_mut(|mount| mount.binding = None);
    }
    [notice, alert.map(|(div, _)| div), update]
}

fn notice_text(queue: &Queue, owner: Owner) -> Option<(u64, String, &'static str)> {
    (queue.owner == Some(owner)).then_some(())?;
    let item = queue.items.front()?;
    Some((item.id, item.body.clone(), item.button))
}

fn update_position(notice: bool, alert: Option<Position>) -> Option<Position> {
    match (notice, alert) {
        (false, Some(Position::BottomRight)) => Some(Position::TopRight),
        (true, Some(Position::BottomRight)) => None,
        _ => Some(Position::BottomRight),
    }
}

fn update_card(
    divs: &Prepared,
    notice: update_ui::Notice,
    position: Position,
    token: u64,
) -> Option<RawDiv> {
    const ID: &str = "embercord-update-notice";
    let action = notice.action.map(|action| {
        let label = match action {
            NoticeAction::Download => "Download update",
            NoticeAction::Restart => "Restart Discord",
        };
        (label, &ACTIVATE_UPDATE)
    });
    PlainCard {
        id_prefix: ID,
        title: "Embercord",
        body: &notice.body,
        position,
        progress: 0.0,
        clickable_body: action.is_some(),
        action,
    }
    .render(divs, &DISMISS_UPDATE, token, |_, body| {
        if let Some(body) = body
            && crate::input::clicks_ready()
        {
            // SAFETY: the renderer still owns the complete Div and GPUI takes the scalar Rc.
            unsafe {
                crate::input::bind_click_payload_in_place(
                    body,
                    &format!("{ID}-body-{token}"),
                    &CLICK_UPDATE_BODY,
                    || gpui::alloc_rc_u64(token),
                );
            }
        }
        true
    })
}
fn banner(
    divs: &Prepared,
    id: u64,
    body: &str,
    buttons: &[(&str, &str, BtnVariant, &gpui::RcFnVtbl)],
) -> Option<RawDiv> {
    // SAFETY: only complete Divs from the current GPUI constructors or
    // consuming movers are armed. Each refusal drops the remaining trees.
    let owned = |div| unsafe { divs.from_constructed(div) };
    let mut row = owned(gpui::h_row(12.0, true)?);
    // SAFETY: in-place styling leaves the complete Div owned by the guard.
    gpui::style_div(unsafe { row.as_mut() }, |s| {
        s.set(s.at.position, 1);
        s.length(
            s.at.inset[0],
            gpui_px(crate::notification_renderer::WORKSPACE_TOP),
        );
        s.length(s.at.inset[1], gpui_px(12.0));
        s.length(s.at.inset[3], gpui_px(80.0));
        s.lengths(&s.at.padding, gpui_px(8.0));
        s.lengths(&s.at.corner_radii, gpui_px(8.0));
        s.solid_background([0.64, 0.53, 0.33, 1.0]);
    });
    let mut label = owned(gpui::label(body, 14.0)?);
    // SAFETY: styling only.
    gpui::style_div(unsafe { label.as_mut() }, |s| {
        s.length(s.at.min_size[0], gpui_px(0.0));
        s.hsla(s.at.text_color, [0.0, 0.0, 1.0, 1.0]);
        crate::native_controls::wrap_text(s, false);
    });
    row = owned(gpui::push_div(row.into_raw(), label.into_raw()));
    let mut actions = owned(gpui::h_row(8.0, false)?);
    for &(name, label, style, callback) in buttons {
        let button = gpui::build_raw_button(name, label, style, BtnSize::Small, callback, id)?;
        actions = owned(gpui::push_raw_button(actions.into_raw(), button));
    }
    Some(gpui::push_div(row.into_raw(), actions.into_raw()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_card_uses_the_open_corner_without_covering_relationship_controls() {
        assert_eq!(update_position(false, None), Some(Position::BottomRight));
        assert_eq!(update_position(true, None), Some(Position::BottomRight));
        assert_eq!(
            update_position(false, Some(Position::BottomRight)),
            Some(Position::TopRight)
        );
        assert_eq!(update_position(true, Some(Position::BottomRight)), None);
        assert_eq!(
            update_position(false, Some(Position::TopRight)),
            Some(Position::BottomRight)
        );
    }

    #[test]
    fn update_card_keeps_one_binding_on_redraw_and_rejects_stale_clicks() {
        let mut mount = UpdateMount::default();
        let workspace = [7, 9];
        let replacement = [8, 9];
        let first = mount.bind(workspace, 3).unwrap();
        assert_eq!(mount.bind(workspace, 3), Some(first));
        assert_eq!(mount.notice(workspace, first), Some(3));
        assert_eq!(mount.notice(replacement, first), None);

        let second = mount.bind(replacement, 3).unwrap();
        assert_ne!(second, first);
        assert_eq!(mount.notice(workspace, first), None);
        assert_eq!(mount.notice(replacement, second), Some(3));
        mount.binding = None;
        assert_eq!(mount.notice(replacement, second), None);
        let reopened = mount.bind(replacement, 3).unwrap();
        assert_ne!(reopened, second);
        assert_eq!(mount.notice(replacement, second), None);
        let next = mount.bind(replacement, 4).unwrap();
        assert_eq!(mount.notice(replacement, reopened), None);
        assert_eq!(mount.notice(replacement, next), Some(4));
    }

    #[test]
    fn notice_and_alert_trials_are_separate_and_explicit() {
        assert_eq!(mode(false, None), None);
        assert_eq!(mode(true, None), Some(Mode::Notice));
        assert_eq!(mode(true, Some("top-right")), None);
        assert_eq!(mode(false, Some("1")), None);
        assert_eq!(mode(true, Some("timed-bottom-right")), None);
        assert_eq!(mode(true, Some("saved")), None);
        assert_eq!(mode(false, Some("saved")), Some(Mode::Saved));
        assert_eq!(
            mode(false, Some("timed-top-right")),
            Some(Mode::Timed(Position::TopRight))
        );
        assert_eq!(
            mode(false, Some("timed-bottom-right")),
            Some(Mode::Timed(Position::BottomRight))
        );
        assert_eq!(
            mode(false, Some("top-right")),
            Some(Mode::Alert(Position::TopRight))
        );
        assert_eq!(
            mode(false, Some("bottom-right")),
            Some(Mode::Alert(Position::BottomRight))
        );
    }

    fn owner(generation: u64) -> Owner {
        Owner {
            window: 12,
            workspace: [7, 9],
            scope: Scope::Live(generation),
        }
    }

    #[test]
    fn only_a_current_dismissal_moves_the_queue() {
        let mut queue = Queue::default();
        let same = owner(1);
        assert!(!queue.enqueue(same, "early".into(), "OK"));
        queue.bind(Some(same));
        assert!(queue.enqueue(same, "first".into(), "OK"));
        assert!(queue.enqueue(same, "second".into(), "OK"));
        assert!(!queue.enqueue(same, "third".into(), "OK"));
        let first = queue.items[0].id;
        let second = queue.items[1].id;
        queue.bind(Some(same));
        assert!(!queue.dismiss(same, second));
        assert!(!queue.dismiss(Owner { window: 13, ..same }, first));
        assert!(!queue.dismiss(owner(2), first));
        assert_eq!(queue.items[0].body, "first");
        assert!(queue.dismiss(same, first));
        assert!(!queue.dismiss(same, first));
        assert_eq!(queue.items[0].body, "second");
        assert!(queue.dismiss(same, second));
        assert!(queue.items.is_empty());
    }

    #[test]
    fn losing_the_workspace_forgets_contents_without_reusing_callback_ids() {
        let mut queue = Queue::default();
        let old = owner(5);
        let fresh = owner(6);
        queue.bind(Some(old));
        assert!(queue.enqueue(old, "old".into(), "OK"));
        let id = queue.items[0].id;
        queue.bind(Some(fresh));
        assert!(queue.items.is_empty());
        assert!(!queue.enqueue(old, "late".into(), "OK"));
        assert!(queue.enqueue(fresh, "new".into(), "OK"));
        assert!(!queue.dismiss(fresh, id));
        assert!(!queue.dismiss(old, id));
        queue.bind(None);
        assert!(queue.items.is_empty());
    }

    #[test]
    fn live_notice_waits_for_its_workspace_and_expires_on_replacement() {
        let mut queue = Queue::default();
        let first = owner(1);
        let second = owner(2);
        assert!(queue.push("First removal".into(), "OK"));
        let id = queue.items[0].id;
        assert!(!queue.dismiss(first, id));
        queue.bind_live(first);
        assert_eq!(
            notice_text(&queue, first).map(|request| request.0),
            Some(id)
        );
        queue.bind_live(second);
        assert!(notice_text(&queue, first).is_none());
        assert!(notice_text(&queue, second).is_none());
        assert!(!queue.dismiss(second, id));
    }
}
