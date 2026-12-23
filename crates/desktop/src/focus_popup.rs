//! Action listeners for an owned popup inside the existing native focus trap.
//! Plain keys are resolved by Phoenix and never observed by the global input bus.
use super::{ActionEntry, Handle, RcFnVtbl, SCOPES, SYMBOLS, bindings, noop};
use crate::gpui::notification_log_panel as log;
use crate::message_logger_ui as history;
use crate::{focus_keymap_official::ActionBinding, modal::PopupKey};
use std::{
    ffi::c_void,
    ptr,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

pub(super) type Prepared = [ActionBinding; 3];
static KEYS: OnceLock<Prepared> = OnceLock::new();
#[cfg(feature = "native-development-hooks")]
static REGISTERED: AtomicBool = AtomicBool::new(false);
static LOG_REGISTERED: AtomicBool = AtomicBool::new(false);
static HISTORY_REGISTERED: AtomicBool = AtomicBool::new(false);

pub(super) fn activate_key() -> Option<ActionBinding> {
    Some(KEYS.get()?[2].clone())
}

pub(super) fn install(keys: Prepared) {
    let _ = KEYS.set(keys);
}

fn route(active: super::super::Active) -> Option<(&'static str, &'static AtomicBool)> {
    #[cfg(feature = "native-development-hooks")]
    if active.popup.is_some() {
        return Some((crate::focus_escape::POPUP, &REGISTERED));
    }
    if log::owns(active.id) {
        return Some((crate::focus_escape::NOTIFICATION_LOG, &LOG_REGISTERED));
    }
    history::history_panel(active.id).then_some((crate::focus_escape::HISTORY, &HISTORY_REGISTERED))
}

pub(super) fn prepare(app: *mut c_void) -> bool {
    let Some((context, flag)) = super::super::active().and_then(route) else {
        return true;
    };
    KEYS.get()
        .is_none_or(|keys| bindings::register_popup(app, flag, keys, context))
}

const fn listener<const INDEX: usize>() -> RcFnVtbl {
    RcFnVtbl {
        drop_in_place: noop as *const c_void,
        size: 0,
        align: 1,
        call_once: dispatch::<INDEX> as *const c_void,
        call_mut: dispatch::<INDEX> as *const c_void,
        call: dispatch::<INDEX> as *const c_void,
        extra: ptr::null(),
    }
}
static HANDLERS: [RcFnVtbl; 3] = [listener::<0>(), listener::<1>(), listener::<2>()];

pub(super) fn actions(id: u64) -> Option<(&'static str, [ActionEntry; 3])> {
    let active = super::super::active()?;
    if active.id != id || !crate::focus_escape::active() {
        return None;
    }
    let (context, flag) = route(active)?;
    if !flag.load(Ordering::Acquire) {
        return None;
    }
    let keys = KEYS.get()?;
    Some((
        context,
        std::array::from_fn(|i| ActionEntry {
            id: keys[i].type_id,
            data: ptr::dangling_mut::<u8>(),
            vtable: &HANDLERS[i],
        }),
    ))
}

/// # Safety
/// The Settings renderer supplies this frame's live Window and App.
pub(crate) unsafe fn focused_log(window: *mut c_void, app: *mut c_void) -> Option<u64> {
    if !LOG_REGISTERED.load(Ordering::Acquire) {
        return None;
    }
    let id = crate::modal::active_id()?;
    // A nested form is active instead of the log. Another Window cannot own
    // this same focused slot and handle map.
    (log::owns_window(id, window) && unsafe { focused(SYMBOLS.get()?, id, window, app) })
        .then_some(id)
}

unsafe fn focused(s: &super::Symbols, id: u64, window: *mut c_void, app: *mut c_void) -> bool {
    let Some(expected) = SCOPES.with_borrow(|scopes| {
        scopes
            .get(&id)
            .map(|scope| [scope.handle.0[0], scope.handle.0[1]])
    }) else {
        return false;
    };
    let mut current = Handle([0; 4]);
    // SAFETY: both native input callbacks supply the current Window and App.
    // Release the returned owned reference before navigation or redraw.
    unsafe { (s.focused)(&raw mut current, window, app) };
    if current.0[3] & 0xff == 2 {
        current.0 = [0; 4];
        return false;
    }
    current.0[..2] == expected
}

unsafe extern "C" fn dispatch<const INDEX: usize>(
    _: *const u8,
    _: *const c_void,
    _: *const c_void,
    phase: u8,
    window: *mut c_void,
    app: *mut u8,
) {
    if phase != 0 || window.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let Some(s) = SYMBOLS.get() else { return };
        let Some(active) = super::super::active() else {
            return;
        };
        let Some((context, flag)) = route(active) else {
            return;
        };
        if !flag.load(Ordering::Acquire) || (context == crate::focus_escape::HISTORY && INDEX > 1) {
            return;
        }
        if !unsafe { focused(s, active.id, window, app.cast()) } {
            return;
        }
        let key = match INDEX {
            0 => PopupKey::Up,
            1 => PopupKey::Down,
            2 => PopupKey::Confirm,
            _ => return,
        };
        // SAFETY: only the focused popup consumes its own Bubble action.
        unsafe {
            app.add(s.propagate).write(0);
            crate::input::prevent_default(window);
        }
        if context == crate::focus_escape::HISTORY {
            history::step_revision(active.id, key);
            return;
        }
        #[cfg(feature = "native-development-hooks")]
        if let Some(popup) = active.popup {
            (popup.navigate)(active.id, key, window, app.cast());
            return;
        }
        if log::owns(active.id) {
            log::navigate(active.id, key, window, app.cast());
        }
    });
}
