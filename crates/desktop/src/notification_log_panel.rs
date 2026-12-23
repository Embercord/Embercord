//! Native log view for the current authenticated account or the disposable preview.
//! Each opening owns one snapshot. No URL, icon, action or identifier is rendered.
use super::{BtnSize, BtnVariant, Builder, RawDiv, RcFnVtbl, SYMBOLS, W_FULL, paragraph};
use crate::{
    message_click_runtime::official_window_key as window_key, native_entities::OwnedStrong,
    notification_log_record::Scope, settings_official_runtime::SettingsOwner,
};
use crate::{modal, notification_log_preview as reader, plugin_settings, refresh};
use embercord_features::notifications::LogEntry;
use std::{cell::RefCell, ffi::c_void, ptr, rc::Rc};

const PAGE: usize = 3;
const NEWER: u64 = 0;
const OLDER: u64 = 1;
const SETTINGS: u64 = 2;

struct Panel {
    modal: u64,
    owner: Option<Rc<Host>>,
    generation: u32,
    first: usize,
    cursor: Option<u64>,
    snapshot: Option<Result<Vec<LogEntry>, ()>>,
    reload_after_read: bool,
    root: Option<isize>,
    focused: bool,
    tab_dirty: bool,
    pending_tab: Option<bool>,
}

impl Panel {
    fn new(modal: u64) -> Self {
        Self {
            modal,
            owner: None,
            generation: plugin_settings::next_generation(),
            first: 0,
            cursor: None,
            snapshot: None,
            reload_after_read: false,
            root: None,
            focused: false,
            tab_dirty: false,
            pending_tab: None,
        }
    }

    fn request(&mut self) {
        let Some(scope) = self.owner.as_ref().map(|host| host.scope.clone()) else {
            return;
        };
        // A quick reopen can race a read from the previous opening. Its
        // completion will start this request once the shared slot is free.
        if !crate::notification_log_record::busy()
            && !reader::busy()
            && !reader::start(self.modal, scope)
        {
            self.snapshot = Some(Err(()));
        }
    }

    fn receive(
        &mut self,
        active: Option<u64>,
        source: u64,
        rows: Result<Vec<LogEntry>, ()>,
    ) -> bool {
        if self.snapshot.is_some() {
            return false;
        }
        if active != Some(self.modal) {
            self.snapshot = Some(Err(()));
            return false;
        }
        if source != self.modal {
            self.reload_after_read = false;
            return true;
        }
        if std::mem::take(&mut self.reload_after_read) {
            return true;
        }
        if let Ok(rows) = &rows {
            let last_page = rows.len().saturating_sub(1) / PAGE * PAGE;
            self.first = self.first.min(last_page);
        }
        self.snapshot = Some(rows);
        if let Some(reverse) = self.pending_tab.take() {
            self.select_tab(reverse);
        }
        false
    }

    fn tab_root(&self, active: Option<u64>) -> Option<isize> {
        (self.focused && active == Some(self.modal))
            .then_some(self.root)
            .flatten()
    }

    fn select_tab(&mut self, reverse: bool) {
        if self.snapshot.is_none() {
            self.pending_tab = Some(reverse);
            return;
        }
        self.navigate(if reverse {
            modal::PopupKey::Up
        } else {
            modal::PopupKey::Down
        });
        self.tab_dirty = true;
    }

    fn token(&self, action: u64) -> u64 {
        (u64::from(self.generation) << 2) | action
    }

    fn navigate(&mut self, key: modal::PopupKey) -> Option<u64> {
        let rows = self.snapshot.as_ref()?.as_ref().ok()?;
        if matches!(key, modal::PopupKey::Confirm) {
            return self.cursor.map(|action| self.token(action));
        }
        let first = if self.first == 0 {
            if rows.len() > PAGE { OLDER } else { SETTINGS }
        } else {
            NEWER
        };
        let has_older = self.first + PAGE < rows.len();
        self.cursor = Some(match key {
            modal::PopupKey::Up => match self.cursor {
                Some(SETTINGS) if has_older => OLDER,
                Some(SETTINGS | OLDER) if first == NEWER => NEWER,
                _ => SETTINGS,
            },
            modal::PopupKey::Down => match self.cursor {
                Some(NEWER) if has_older => OLDER,
                Some(NEWER | OLDER) => SETTINGS,
                _ => first,
            },
            modal::PopupKey::Confirm => unreachable!(),
        });
        None
    }

    fn activate(&mut self, active: Option<u64>, token: u64) -> Option<u64> {
        if active != Some(self.modal) || token >> 2 != u64::from(self.generation) {
            return None;
        }
        let rows = self.snapshot.as_ref()?.as_ref().ok()?;
        let action = token & 3;
        match action {
            NEWER if self.first >= PAGE => self.first -= PAGE,
            OLDER if self.first + PAGE < rows.len() => self.first += PAGE,
            SETTINGS => (),
            _ => return None,
        }
        // A retired page must not advance twice or open settings after replacement.
        self.generation = plugin_settings::next_generation();
        self.cursor = None;
        Some(action)
    }
}

struct Host {
    user: SettingsOwner,
    window: u64,
    token: u64,
    scope: Scope,
}

thread_local! {
    static PANEL: RefCell<Option<Panel>> = const { RefCell::new(None) };
    static HOST: RefCell<Option<Rc<Host>>> = const { RefCell::new(None) };
}

/// # Safety
/// The typed Main page builder supplies the live Window, App and strong UserSettings.
pub(crate) unsafe fn offer(user: &OwnedStrong, window: *mut c_void, app: *mut c_void) {
    let (Some(key), Some(scope)) = (window_key(window), reader::scope(window, app)) else {
        HOST.set(None);
        return;
    };
    if HOST.with_borrow(|slot| {
        slot.as_ref()
            .is_some_and(|h| h.window == key && h.scope == scope && h.user.matches(user))
    }) {
        return;
    }
    // SAFETY: the PageArea caller proved the matching strong owner and App.
    HOST.set(unsafe { SettingsOwner::retain(user, app) }.map(|user| {
        Rc::new(Host {
            user,
            window: key,
            token: u64::from(plugin_settings::next_generation()),
            scope,
        })
    }));
}

static OPEN: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: open as *const c_void,
    call_mut: open as *const c_void,
    call: open as *const c_void,
    extra: ptr::null(),
};

pub(super) fn button(window: *mut c_void) -> Option<super::RawButton> {
    let owner = HOST.with_borrow(Clone::clone)?;
    if window_key(window) != Some(owner.window) {
        return None;
    }
    super::build_raw_button(
        "embercord-notification-log",
        "Notification Log",
        BtnVariant::Secondary,
        BtnSize::Small,
        &OPEN,
        owner.token,
    )
}

unsafe extern "C" fn open(
    payload: *const u64,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        if payload.is_null() {
            return;
        }
        // SAFETY: the button owns this scalar for the duration of its callback.
        let token = unsafe { payload.read_unaligned() };
        let Some(host) = HOST.with_borrow(Clone::clone) else {
            return;
        };
        if token == host.token && owns_scope(&host, window, app) && host.user.live() {
            open_owned(host, app);
        }
    });
}

fn open_owned(owner: Rc<Host>, app: *mut c_void) {
    if modal::has_open_panel() || PANEL.with_borrow(Option::is_some) {
        return;
    }
    modal::open_with_width("Notification Log", render, closed, 680.0);
    if let Some(id) = modal::active_id() {
        let mut panel = Panel::new(id);
        panel.root = crate::input::foreground_host();
        panel.owner = Some(Rc::clone(&owner));
        panel.request();
        PANEL.set(Some(panel));
        // A platform redraw alone can reuse the cached Settings view.
        // Invalidate the verified owner once the opening is ready to render.
        let _ = owner.user.notify(app);
    }
}

/// UI render only. A covered Settings page can remain live for an arbitrary
/// duration. Only a failed upgrade of its retained owner ends this opening.
pub(crate) fn expired(window: *mut c_void, app: *mut c_void) -> Option<u64> {
    let (id, host) = PANEL.with_borrow(|state| {
        let panel = state.as_ref()?;
        Some((panel.modal, panel.owner.clone()?))
    })?;
    if window_key(window) != Some(host.window)
        || (host.user.live() && owns_scope(&host, window, app))
    {
        return None;
    }
    HOST.with_borrow_mut(|current| {
        if current.as_ref().is_some_and(|h| Rc::ptr_eq(h, &host)) {
            *current = None;
        }
    });
    Some(id)
}

fn owns_scope(host: &Host, window: *mut c_void, app: *mut c_void) -> bool {
    window_key(window) == Some(host.window)
        && reader::scope(window, app).as_ref() == Some(&host.scope)
}

pub(crate) fn settings_child(id: u64) -> bool {
    super::notification_panel::owns(id)
}

fn closed() {
    PANEL.set(None);
}

pub(crate) fn owns(id: u64) -> bool {
    PANEL.with(|state| {
        state
            .try_borrow()
            .is_ok_and(|s| s.as_ref().is_some_and(|p| p.modal == id))
    })
}

pub(crate) fn owns_window(id: u64, window: *mut c_void) -> bool {
    PANEL.with(|state| {
        state.try_borrow().is_ok_and(|panel| {
            panel
                .as_ref()
                .filter(|p| p.modal == id)
                .and_then(|p| p.owner.as_ref())
                .is_some_and(|host| window_key(window) == Some(host.window))
        })
    })
}

pub(crate) fn navigate(id: u64, key: modal::PopupKey, window: *mut c_void, app: *mut c_void) {
    if modal::active_id() != Some(id) || !owns_current_scope(window, app) {
        return;
    }
    let token =
        PANEL.with_borrow_mut(|state| state.as_mut().filter(|p| p.modal == id)?.navigate(key));
    if let Some(token) = token {
        activate(token, window, app);
    } else {
        let _ = notify(window, app);
        refresh::redraw();
    }
}

/// Only arm after Settings has built this exact focus scope. The log
/// never receives Tab while another window or a nested form owns focus.
pub(crate) fn mounted(window: *mut c_void, focused: Option<u64>) {
    PANEL.with_borrow_mut(|state| {
        if let Some(panel) = state.as_mut()
            && let Some(host) = panel.owner.as_ref()
            && window_key(window) == Some(host.window)
        {
            panel.focused = focused == Some(panel.modal);
        }
    });
}

/// Reconcile the shared UI bus before the first Settings frame is built.
/// Actual navigation additionally requires a successful focused mount.
pub(crate) fn has_log_window() -> bool {
    PANEL.with(|state| {
        state
            .try_borrow()
            .map_or(true, |s| s.as_ref().is_some_and(|p| p.root.is_some()))
    })
}

pub(crate) fn tab_owner() -> Option<isize> {
    PANEL.with(|state| {
        state
            .try_borrow()
            .ok()?
            .as_ref()?
            .tab_root(modal::active_id())
    })
}

pub(crate) fn traverse(root: isize, reverse: bool) -> bool {
    PANEL.with(|state| {
        let Ok(mut state) = state.try_borrow_mut() else {
            return false;
        };
        let Some(panel) = state.as_mut() else {
            return false;
        };
        if panel.tab_root(modal::active_id()) != Some(root) {
            return false;
        }
        panel.select_tab(reverse);
        true
    })
}

pub(crate) fn drain(window: *mut c_void, app: *mut c_void) {
    // Defer native view notification to the next verified UI borrow. No
    // native pointers cross into the thread's message queue callback.
    let dirty = PANEL.with_borrow_mut(|state| {
        state.as_mut().is_some_and(|panel| {
            panel
                .owner
                .as_ref()
                .is_some_and(|host| window_key(window) == Some(host.window))
                && std::mem::take(&mut panel.tab_dirty)
        })
    });
    if dirty {
        let _ = notify(window, app);
    }
    if modal::finish_alert_log() {
        // A log opened during the initial batch must read after both
        // commits, even when the last append failed.
        PANEL.with_borrow_mut(|state| {
            if let Some(panel) = state
                .as_mut()
                .filter(|panel| Some(panel.modal) == modal::active_id())
            {
                panel.generation = plugin_settings::next_generation();
                panel.cursor = None;
                panel.snapshot = None;
                panel.reload_after_read = reader::busy();
                panel.request();
                refresh::redraw();
            }
        });
    }
    let Some((source, result)) = reader::take() else {
        return;
    };
    PANEL.with_borrow_mut(|state| {
        let Some(panel) = state.as_mut() else { return };
        if panel.receive(modal::active_id(), source, result) {
            panel.request();
        }
        refresh::redraw();
    });
}

static CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: click as *const c_void,
    call_mut: click as *const c_void,
    call: click as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn click(
    payload: *const u64,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        if payload.is_null() || !owns_current_scope(window, app) {
            return;
        }
        // SAFETY: build_raw_button owns this u64 throughout the callback.
        let token = unsafe { payload.read_unaligned() };
        activate(token, window, app);
    });
}

fn activate(token: u64, window: *mut c_void, app: *mut c_void) {
    let active = modal::active_id();
    let Some(action) = PANEL.with_borrow_mut(|state| state.as_mut()?.activate(active, token))
    else {
        return;
    };
    let _ = notify(window, app);
    match action {
        SETTINGS => super::notification_panel::open_from_log(),
        _ => refresh::redraw(),
    }
}

/// Invalidate the current log's UserSettings, including while its settings child is on top.
pub(crate) fn notify(window: *mut c_void, app: *mut c_void) -> Option<()> {
    let active = modal::active_id()?;
    let owner = PANEL.with_borrow(|state| {
        let panel = state.as_ref()?;
        if panel.modal != active && !settings_child(active) {
            return None;
        }
        panel.owner.clone()
    })?;
    if !owns_scope(&owner, window, app) {
        return None;
    }
    owner.user.notify(app)
}

/// Repaint the Settings owner offered by the Main tab in this window, for any modal.
pub(crate) fn notify_host(window: *mut c_void, app: *mut c_void) -> Option<()> {
    let host = HOST.with_borrow(Clone::clone)?;
    if window_key(window) != Some(host.window) {
        return None;
    }
    host.user.notify(app)
}

fn owns_current_scope(window: *mut c_void, app: *mut c_void) -> bool {
    let owner = PANEL.with_borrow(|state| state.as_ref()?.owner.clone());
    owner.is_some_and(|owner| owns_scope(&owner, window, app))
}

fn render(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let b = Builder {
        sym: SYMBOLS.get()?,
    };
    if !owns_current_scope(window, app) {
        return Some(paragraph(&b, "", "Notification Log unavailable."));
    }
    PANEL.with_borrow(|state| {
        let panel = state
            .as_ref()
            .filter(|p| Some(p.modal) == modal::active_id())?;
        let rows = match &panel.snapshot {
            None => return Some(paragraph(&b, "", "Loading notifications…")),
            Some(Err(())) => {
                return Some(paragraph(&b, "", "Could not read the notification log."));
            }
            Some(Ok(rows)) => rows,
        };
        let mut root = b.v_stack(12.0);
        b.style_div(&mut root, |s| s.length(s.at.size[0], W_FULL));
        let end = (panel.first + PAGE).min(rows.len());
        let mut buttons = b.h_row(8.0, false);
        for (available, action, id, label) in [
            (panel.first > 0, NEWER, "embercord-log-newer", "Newer"),
            (end < rows.len(), OLDER, "embercord-log-older", "Older"),
            (
                true,
                SETTINGS,
                "embercord-log-settings",
                "Notification Settings",
            ),
        ] {
            if available
                && let Some(button) = super::build_raw_button(
                    id,
                    label,
                    if panel.cursor == Some(action) {
                        BtnVariant::Primary
                    } else {
                        BtnVariant::Secondary
                    },
                    BtnSize::Small,
                    &CLICK,
                    panel.token(action),
                )
            {
                buttons = super::push_raw_button(buttons, button);
            }
        }
        root = b.push_div(root, buttons);
        if rows.is_empty() {
            return Some(b.push_div(root, paragraph(&b, "", "No notifications yet")));
        }
        root = b.push_div(
            root,
            paragraph(
                &b,
                "",
                &format!("{}–{} of {}", panel.first + 1, end, rows.len()),
            ),
        );
        for entry in &rows[panel.first..end] {
            let mut card = b.card(4.0, 12.0, 8.0, 0.2);
            b.style_div(&mut card, |s| s.length(s.at.size[0], W_FULL));
            let body = String::from_utf16_lossy(&entry.data.body);
            card = b.push_div(card, paragraph(&b, &entry.data.title, &body));
            let when = crate::message_logger_ui::timestamp(entry.identity.timestamp_ms);
            card = b.push_div(card, b.label(&when, 12.0));
            root = b.push_div(root, card);
        }
        Some(root)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_log_tab_requires_the_mounted_foreground_owner_and_current_modal() {
        let mut panel = Panel::new(4);
        panel.root = Some(3);
        assert_eq!(panel.tab_root(Some(4)), None);
        panel.focused = true;
        assert_eq!(panel.tab_root(Some(5)), None);
        assert_eq!(panel.tab_root(None), None);
        assert_eq!(panel.tab_root(Some(4)), Some(3));
        panel.select_tab(true);
        assert_eq!(panel.pending_tab, Some(true));
        assert!(!panel.receive(Some(4), 4, Ok(vec![])));
        assert_eq!(panel.cursor, Some(SETTINGS));
        assert!(panel.tab_dirty);
        panel.root = None;
        assert_eq!(panel.tab_root(Some(4)), None);
        panel.focused = false;
        assert_eq!(panel.tab_root(Some(4)), None);
    }

    #[test]
    fn notification_log_traverses_only_visible_controls_in_both_directions() {
        use modal::PopupKey::{Confirm, Down, Up};

        let mut panel = Panel::new(1);
        panel.navigate(Down);
        assert_eq!(panel.cursor, None);
        let entries = (1..=7)
            .map(|id| {
                serde_json::json!({
                    "id": id.to_string(), "timestamp": id, "title": "Alert", "body": "Example"
                })
            })
            .collect::<Vec<_>>();
        let rows = embercord_features::notification_log_codec::decode(
            &serde_json::to_vec(&entries).unwrap(),
        )
        .unwrap();
        assert!(!panel.receive(Some(1), 1, Ok(rows)));
        let cycle = |panel: &mut Panel, expected: &[u64]| {
            for key in [Down, Up] {
                panel.cursor = None;
                for i in 0..=expected.len() {
                    let index = match key {
                        Down => i % expected.len(),
                        Up => expected.len() - 1 - i % expected.len(),
                        Confirm => unreachable!(),
                    };
                    panel.navigate(key);
                    assert_eq!(panel.navigate(Confirm), Some(panel.token(expected[index])));
                }
            }
        };
        cycle(&mut panel, &[OLDER, SETTINGS]);
        assert_eq!(panel.activate(Some(1), panel.token(OLDER)), Some(OLDER));
        cycle(&mut panel, &[NEWER, OLDER, SETTINGS]);
        let settings = panel.navigate(Confirm).unwrap();
        assert_eq!(panel.activate(Some(1), settings), Some(SETTINGS));
        assert_eq!(panel.activate(Some(1), settings), None);
        assert_eq!(panel.cursor, None);
        cycle(&mut panel, &[NEWER, OLDER, SETTINGS]);
        assert_eq!(panel.activate(Some(1), panel.token(OLDER)), Some(OLDER));
        cycle(&mut panel, &[NEWER, SETTINGS]);
        let mut empty = Panel::new(2);
        assert!(!empty.receive(Some(2), 2, Ok(Vec::new())));
        cycle(&mut empty, &[SETTINGS]);
    }

    #[test]
    fn notification_log_panel_reopens_during_a_read_and_rejects_retired_pages() {
        let mut old = Panel::new(1);
        let mut current = Panel::new(2);
        let stale = old.token(SETTINGS);
        assert!(current.receive(Some(2), 1, Ok(vec![])));
        assert!(current.snapshot.is_none());
        assert!(!old.receive(Some(2), 1, Ok(vec![])));
        assert_eq!(old.snapshot, Some(Err(())));
        let rows = embercord_features::notification_log_codec::decode(
            br#"[
            {"id":"a","timestamp":4,"title":"A","body":"One"},
            {"id":"b","timestamp":3,"title":"B","body":"Two"},
            {"id":"c","timestamp":2,"title":"C","body":"Three"},
            {"id":"d","timestamp":1,"title":"D","body":"Four"}
        ]"#,
        )
        .unwrap();
        assert!(!current.receive(Some(2), 2, Ok(rows)));
        use modal::PopupKey::{Confirm, Down, Up};
        assert_eq!(current.navigate(Confirm), None);
        current.navigate(Down);
        assert_eq!(current.navigate(Confirm), Some(current.token(OLDER)));
        current.navigate(Up);
        assert_eq!(current.navigate(Confirm), Some(current.token(SETTINGS)));
        current.navigate(Up);
        assert_eq!(current.cursor, Some(OLDER));
        assert_eq!(current.activate(Some(2), stale), None);
        let older = current.token(OLDER);
        assert_eq!(current.activate(None, older), None);
        assert_eq!(current.activate(Some(2), older), Some(OLDER));
        assert_eq!(current.first, 3);
        assert_eq!(current.navigate(Confirm), None);
        current.navigate(Down);
        assert_eq!(current.cursor, Some(NEWER));
        current.navigate(Down);
        assert_eq!(current.cursor, Some(SETTINGS));
        assert_eq!(current.activate(Some(2), older), None);
        assert_eq!(current.activate(Some(2), current.token(OLDER)), None);
        assert_eq!(current.activate(Some(2), current.token(NEWER)), Some(NEWER));
        assert_eq!(current.first, 0);
        assert_eq!(current.activate(Some(2), current.token(NEWER)), None);
        assert_eq!(
            current.activate(Some(2), current.token(SETTINGS)),
            Some(SETTINGS)
        );
    }
}
