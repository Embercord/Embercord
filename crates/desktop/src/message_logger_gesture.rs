//! A retained row can be rebuilt between the two native pointer events.
//! Pair the events by the scoped record, never the transient Div or its index.
use super::{gpui::RcFnVtbl, input, live_menu::Record};
use crate::{
    message_click_diagnostics::{Stage, record},
    message_click_runtime as clicks,
};
use std::{cell::Cell, ffi::c_void, ptr};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    client: isize,
    window: u64,
    row: Record,
}

#[derive(Clone, Copy)]
struct Press<T> {
    owner: T,
    position: [f32; 2],
    held: bool,
}

impl<T: Eq> Press<T> {
    fn completes(&self, owner: T, position: [f32; 2], held: bool) -> bool {
        self.owner == owner
            && self.held == held
            && self
                .position
                .into_iter()
                .zip(position)
                .all(|(a, b)| (a - b).abs() <= 4.0)
    }
}

thread_local! {
    static PRESS: Cell<Option<Press<Owner>>> = const { Cell::new(None) };
}

pub(super) fn cancel() {
    PRESS.set(None);
}

fn owner(row: Record, window: *mut c_void) -> Option<Owner> {
    Some(Owner {
        client: input::foreground_host()?,
        window: clicks::official_window_key(window)?,
        row,
    })
}

pub(super) fn down(row: Record, position: [f32; 2], window: *mut c_void) {
    cancel();
    if let Some(owner) = owner(row, window) {
        PRESS.set(Some(Press {
            owner,
            position,
            held: clicks::retained_press_held(),
        }));
    }
}

pub(super) fn moved(row: Record, inside: bool) {
    if !inside && PRESS.get().is_some_and(|press| press.owner.row == row) {
        cancel();
    }
}

pub(super) fn bind(card: &mut super::gpui::RawDiv, row: Record) -> bool {
    let Some(native) = super::NATIVE.get() else {
        return false;
    };
    // SAFETY: mouse_up_vector verifies the native release vector, callback
    // arguments and event type against the release half of the stock click.
    unsafe { input::bind_mouse_phase_owned(card, native.mouse_up, &UP, row) }
}

static UP: RcFnVtbl = RcFnVtbl {
    drop_in_place: discard as *const c_void,
    size: size_of::<Record>(),
    align: align_of::<Record>(),
    call_once: release as *const c_void,
    call_mut: release as *const c_void,
    call: release as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn discard(_: *mut Record) {}

unsafe extern "C" fn release(
    payload: *const Record,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if phase != 1 || payload.is_null() || hitbox.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| unsafe {
        let row = payload.read();
        let Some(press) = PRESS.get().filter(|p| p.owner.row == row) else {
            return;
        };
        // Consume before any calls that can reenter UI dispatch. Ignore sibling
        // callbacks and never fall through to a second completed-click listener.
        cancel();
        record(Stage::RetainedClickEntered);
        if crate::modal::has_open_panel() || !input::mouse_hitbox_hovered(hitbox, window) {
            record(Stage::RetainedClickBlocked);
            return;
        }
        let Some(owner) = owner(row, window) else {
            return;
        };
        let Some(position) = input::primary_release_position(event) else {
            return;
        };
        if !press.completes(owner, position, clicks::retained_press_held()) {
            record(Stage::RetainedClickInvalid);
            return;
        }
        super::live::complete_shortcut(row, window, app);
    });
}

#[test]
fn paired_release_needs_original_record_client_position_and_unbroken_hold() {
    let original = (5, 2, 7);
    let press = Press {
        owner: original,
        position: [90.0, 28.0],
        held: true,
    };
    assert!(press.completes(original, [92.0, 26.0], true));
    assert!(!press.completes(original, [90.0, 28.0], false));
    for other in [(6, 2, 7), (5, 3, 7), (5, 2, 8)] {
        assert!(!press.completes(other, [90.0, 28.0], true));
    }
    assert!(!press.completes(original, [95.0, 28.0], true));
    assert!(!press.completes(original, [90.0, f32::NAN], true));
    assert!(
        !Press {
            held: false,
            ..press
        }
        .completes(original, [90.0, 28.0], true)
    );
}
