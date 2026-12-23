//! One UI-thread deadline armed by a visible animation read. A callback can
//! request one redraw, and only the next render may arm another deadline.

use std::{cell::Cell, ffi::c_void, ptr, time::Instant};
use windows_sys::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};

#[derive(Clone, Copy)]
struct Wake {
    id: usize,
    generation: u64,
    view: u64,
    deadline: Instant,
    live: bool,
}

thread_local! {
    static WAKE: Cell<Option<Wake>> = const { Cell::new(None) };
}

pub(super) fn schedule(generation: u64, now: Instant, deadline: Instant) {
    let Some(view) = crate::modal::active_id() else {
        return;
    };
    WAKE.with(|slot| {
        if let Some(wake) = slot.get() {
            if wake.live
                && wake.generation == generation
                && wake.view == view
                && wake.deadline <= deadline
            {
                return;
            }
            if !retire(slot, wake) {
                return;
            }
        }
        let ms = deadline
            .saturating_duration_since(now)
            .as_micros()
            .div_ceil(1_000);
        let ms = ms.clamp(1, 10_000) as u32;
        // SAFETY: this render runs on the modal's UI thread. The fresh
        // null-HWND timer owns no Phoenix state, pointer, or callback data.
        let id = unsafe { SetTimer(ptr::null_mut(), 0, ms, Some(fired)) };
        if id != 0 {
            slot.set(Some(Wake {
                id,
                generation,
                view,
                deadline,
                live: true,
            }));
        }
    });
}

pub(super) fn clear(generation: u64) {
    WAKE.with(|slot| {
        if let Some(wake) = slot.get().filter(|wake| wake.generation <= generation) {
            retire(slot, wake);
        }
    });
}

fn retire(slot: &Cell<Option<Wake>>, mut wake: Wake) -> bool {
    // SAFETY: the stored ID belongs to this UI thread's exact null-HWND timer.
    let killed = unsafe { KillTimer(ptr::null_mut(), wake.id) } != 0;
    wake.live = false;
    slot.set((!killed).then_some(wake));
    killed
}

unsafe extern "system" fn fired(_: *mut c_void, _: u32, id: usize, _: u32) {
    let _ = std::panic::catch_unwind(|| {
        WAKE.with(|slot| {
            let Some(wake) = slot.get().filter(|wake| wake.id == id) else {
                return;
            };
            retire(slot, wake);
            if wake.live && crate::modal::active_id() == Some(wake.view) {
                crate::refresh::redraw();
            }
        });
    });
}
