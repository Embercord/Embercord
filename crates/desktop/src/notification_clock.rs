//! Finite progress animation on the existing UI thread. A wake can only
//! request one redraw. Only the authenticated render compares a deadline
//! or advances the visible notification.
use std::{cell::Cell, ffi::c_void, ptr, time::Instant};
use windows_sys::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};

// Bound animation work to 20 frames/s. A hovered card may request a single
// hitbox refresh on movement. A stationary hover never animates.
const FRAME_MS: u32 = 50;

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum Wake {
    #[default]
    Idle,
    Armed(usize),
    Retiring {
        id: usize,
        wake_requested: bool,
    },
}

impl Wake {
    fn schedule(
        &mut self,
        delay: Option<u32>,
        arm: impl FnOnce(u32) -> usize,
        kill: impl FnOnce(usize) -> bool,
    ) {
        match (*self, delay) {
            (Self::Idle, Some(ms)) => {
                let id = arm(ms);
                if id != 0 {
                    *self = Self::Armed(id);
                }
            }
            (Self::Armed(id), None) => {
                self.retire(id, false, kill);
            }
            (Self::Retiring { id, .. }, delay) => {
                // Only the retiring timer can retry cancellation. Keep the
                // latest redraw demand for when that exact timer is gone.
                *self = Self::Retiring {
                    id,
                    wake_requested: delay.is_some(),
                };
            }
            // A redraw before a wake must not push the pending wake later.
            _ => {}
        }
    }

    fn retire(
        &mut self,
        id: usize,
        wake_requested: bool,
        kill: impl FnOnce(usize) -> bool,
    ) -> bool {
        let killed = kill(id);
        *self = if killed {
            Self::Idle
        } else {
            Self::Retiring { id, wake_requested }
        };
        killed
    }

    fn fired(&mut self, id: usize, kill: impl FnOnce(usize) -> bool) -> bool {
        match *self {
            Self::Armed(current) if id == current => {
                self.retire(id, false, kill);
                true
            }
            Self::Retiring {
                id: current,
                wake_requested,
            } if id == current => self.retire(id, wake_requested, kill) && wake_requested,
            _ => false,
        }
    }
}

thread_local! {
    static WAKE: Cell<Wake> = const { Cell::new(Wake::Idle) };
    static START: Instant = Instant::now();
}

pub(super) fn elapsed_ms() -> f64 {
    START.with(|start| start.elapsed().as_secs_f64() * 1000.0)
}

fn cancel(id: usize) -> bool {
    // SAFETY: this is our exact thread timer with no associated HWND.
    unsafe { KillTimer(ptr::null_mut(), id) != 0 }
}

pub(super) fn schedule(remaining: Option<f64>) {
    let delay = remaining
        .filter(|ms| ms.is_finite() && *ms > 0.0)
        .map(|ms| (ms.ceil() as u32).min(FRAME_MS));
    let mut wake = WAKE.get();
    wake.schedule(
        delay,
        |ms| {
            // SAFETY: create a fresh timer on this rendering thread. Its
            // callback retains no Window, queue reference, item or listener.
            unsafe { SetTimer(ptr::null_mut(), 0, ms, Some(fired)) }
        },
        cancel,
    );
    WAKE.set(wake);
}

unsafe extern "system" fn fired(_: *mut c_void, _: u32, id: usize, _: u32) {
    let _ = std::panic::catch_unwind(|| {
        let mut wake = WAKE.get();
        let redraw = wake.fired(id, cancel);
        WAKE.set(wake);
        if redraw {
            crate::refresh::redraw();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_frame_one_wake_and_no_work_after_pause() {
        let mut wake = Wake::Idle;
        wake.schedule(Some(50), |_| 31, |_| unreachable!());
        wake.schedule(Some(50), |_| unreachable!(), |_| unreachable!());
        assert!(!wake.fired(30, |_| unreachable!()));
        assert!(wake.fired(31, |id| id == 31));
        assert!(!wake.fired(31, |_| unreachable!()));
        wake.schedule(
            Some(11),
            |ms| {
                assert_eq!(ms, 11);
                32
            },
            |_| unreachable!(),
        );
        wake.schedule(None, |_| unreachable!(), |id| id == 32);
        assert!(!wake.fired(32, |_| unreachable!()));
        assert_eq!(wake, Wake::Idle);
    }

    #[test]
    fn failed_cancellation_never_replaces_a_live_timer_or_repeats_a_frame() {
        let mut wake = Wake::Idle;
        wake.schedule(Some(50), |_| 0, |_| unreachable!());
        assert_eq!(wake, Wake::Idle);
        wake.schedule(Some(50), |_| 7, |_| unreachable!());
        assert!(wake.fired(7, |_| false));
        assert!(!wake.fired(7, |id| id == 7));
        assert!(!wake.fired(7, |_| unreachable!()));
        assert_eq!(wake, Wake::Idle);
    }

    #[test]
    fn retirement_resumes_a_requested_frame_once_after_repeated_failures() {
        let mut wake = Wake::Idle;
        wake.schedule(Some(50), |_| 7, |_| unreachable!());
        assert!(wake.fired(7, |_| false));

        wake.schedule(Some(50), |_| unreachable!(), |_| unreachable!());
        assert!(!wake.fired(8, |_| unreachable!()));
        for _ in 0..2 {
            assert!(!wake.fired(7, |id| {
                assert_eq!(id, 7);
                false
            }));
        }
        assert!(wake.fired(7, |id| id == 7));
        assert!(!wake.fired(7, |_| unreachable!()));
        assert_eq!(wake, Wake::Idle);
    }

    #[test]
    fn retirement_discards_a_requested_frame_when_paused_again() {
        let mut wake = Wake::Idle;
        wake.schedule(Some(50), |_| 7, |_| unreachable!());
        wake.schedule(
            None,
            |_| unreachable!(),
            |id| {
                assert_eq!(id, 7);
                false
            },
        );

        wake.schedule(Some(16), |_| unreachable!(), |_| unreachable!());
        wake.schedule(None, |_| unreachable!(), |_| unreachable!());
        assert!(!wake.fired(7, |id| id == 7));
        assert!(!wake.fired(7, |_| unreachable!()));
        assert_eq!(wake, Wake::Idle);
    }
}
