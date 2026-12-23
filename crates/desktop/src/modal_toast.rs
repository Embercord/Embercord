//! Confirmation text and its single timer belong to the same native UI message loop.
use crate::refresh;
use std::{
    cell::RefCell,
    ffi::c_void,
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};

const DISPLAY: Duration = Duration::from_secs(3);

#[derive(Default)]
enum Toast {
    #[default]
    Empty,
    Visible {
        timer: usize,
        expires: Instant,
        text: String,
    },
    Retiring {
        timer: usize,
        retry_on_draw: bool,
    },
}

thread_local! {
    static TOAST: RefCell<Toast> = const { RefCell::new(Toast::Empty) };
}

impl Toast {
    fn show(&mut self, text: &str, now: Instant, arm: impl FnOnce(usize) -> usize) -> bool {
        let current = match self {
            Self::Empty => 0,
            Self::Visible { timer, .. } => *timer,
            // Never replace an ID whose cancellation is in doubt.
            Self::Retiring { .. } => return false,
        };
        let timer = arm(current);
        if timer == 0 {
            return false;
        }
        *self = Self::Visible {
            timer,
            expires: now + DISPLAY,
            text: text.to_owned(),
        };
        true
    }

    fn wake(
        &mut self,
        id: usize,
        now: Instant,
        kill: impl FnOnce(usize) -> bool,
        rearm: impl FnOnce(usize, Duration) -> usize,
    ) -> bool {
        let hide = match self {
            Self::Visible { timer, expires, .. } if *timer == id => {
                // A queued callback may predate replacement. Even the current timer
                // can wake just before our deadline. Waiting another full period
                // would leave a three-second confirmation visible for six seconds.
                if now < *expires {
                    let updated = rearm(id, *expires - now);
                    if updated != 0 {
                        *timer = updated;
                    }
                    return false;
                }
                true
            }
            Self::Retiring { timer, .. } if *timer == id => false,
            _ => return false,
        };
        *self = Self::Retiring {
            timer: id,
            retry_on_draw: hide,
        };
        if kill(id) {
            *self = Self::Empty;
        }
        hide
    }

    fn retry(&mut self, on_draw: bool, kill: impl FnOnce(usize) -> bool) {
        if let Self::Retiring {
            timer,
            retry_on_draw,
        } = self
        {
            // One opportunity on the expiry redraw. Further retries come from the
            // exact surviving timer or an explicit new confirmation, never every frame.
            if on_draw && !*retry_on_draw {
                return;
            }
            *retry_on_draw = false;
            if kill(*timer) {
                *self = Self::Empty;
            }
        }
    }
}

fn cancel(timer: usize) -> bool {
    // SAFETY: this is the exact ID returned to this UI thread for a null HWND.
    unsafe { KillTimer(ptr::null_mut(), timer) != 0 }
}

fn arm(current: usize, delay: Duration) -> usize {
    // Both callers supply at most DISPLAY. Round up fractional milliseconds.
    let ms = delay.as_nanos().div_ceil(1_000_000) as u32;
    // SAFETY: zero creates a thread timer. An owned, live ID resets the same timer.
    unsafe { SetTimer(ptr::null_mut(), current, ms, Some(expired)) }
}

pub(crate) fn success_toast(text: &str) {
    let shown = TOAST.with(|state| {
        let Ok(mut toast) = state.try_borrow_mut() else {
            return false;
        };
        toast.retry(false, cancel);
        toast.show(text, Instant::now(), |current| arm(current, DISPLAY))
    });
    if shown {
        refresh::redraw();
    }
}

unsafe extern "system" fn expired(_: *mut c_void, _: u32, id: usize, _: u32) {
    let _ = std::panic::catch_unwind(|| {
        let changed = TOAST.with(|state| {
            state
                .try_borrow_mut()
                .is_ok_and(|mut toast| toast.wake(id, Instant::now(), cancel, arm))
        });
        if changed {
            refresh::redraw();
        }
    });
}

pub(super) fn after_render() -> bool {
    TOAST.with(|state| {
        let Ok(mut toast) = state.try_borrow_mut() else {
            return false;
        };
        toast.retry(true, cancel);
        matches!(*toast, Toast::Visible { .. })
    })
}

pub(crate) fn toast_text() -> Option<String> {
    TOAST.with(|state| match &*state.try_borrow().ok()? {
        Toast::Visible { text, .. } => Some(text.clone()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unexpected_arm(_: usize, _: Duration) -> usize {
        panic!("unexpected timer reset")
    }

    #[test]
    fn early_wake_preserves_deadline_and_resets_only_the_remaining_time() {
        let start = Instant::now();
        let mut toast = Toast::Empty;
        assert!(toast.show("saved", start, |_| 17));
        let due = start + DISPLAY;
        let early = Duration::from_micros(4500);
        for (result, expected) in [(0, 17), (18, 18)] {
            assert!(!toast.wake(
                17,
                due - early,
                |_| panic!("early"),
                |id, remaining| {
                    assert_eq!((id, remaining), (17, early));
                    result
                }
            ));
            assert!(matches!(toast, Toast::Visible { timer, expires, .. }
                if timer == expected && expires == due));
        }
        assert!(!toast.wake(17, due, |_| panic!("old ID"), unexpected_arm));
        assert!(toast.wake(18, due, |id| id == 18, unexpected_arm));
        assert!(matches!(toast, Toast::Empty));
    }

    #[test]
    fn replacing_an_active_toast_resets_its_own_timer_and_ignores_stale_wakes() {
        let start = Instant::now();
        let mut toast = Toast::Empty;
        assert!(!toast.show("not armed", start, |_| 0));
        assert!(toast.show("first", start, |id| {
            assert_eq!(id, 0);
            7
        }));
        let second = start + Duration::from_secs(2);
        assert!(toast.show("second", second, |id| {
            assert_eq!(id, 7);
            id
        }));
        assert!(!toast.show("failed", second, |_| 0));
        assert!(!toast.wake(
            7,
            start + DISPLAY,
            |_| panic!("early"),
            |id, delay| {
                assert_eq!(delay, Duration::from_secs(2));
                id
            }
        ));
        assert!(!toast.wake(9, second + DISPLAY, |_| panic!("other ID"), unexpected_arm));
        assert!(matches!(&toast, Toast::Visible { text, .. } if text == "second"));
        assert!(toast.wake(7, second + DISPLAY, |id| id == 7, unexpected_arm));
        assert!(!toast.wake(7, second + DISPLAY, |_| panic!("retired"), unexpected_arm));
        assert!(matches!(toast, Toast::Empty));
    }

    #[test]
    fn expiry_redraw_can_finish_cleanup_without_another_timer_message() {
        let now = Instant::now();
        let mut toast = Toast::Empty;
        assert!(toast.show("first", now, |_| 41));
        toast.retry(true, |_| panic!("still visible"));
        assert!(toast.wake(41, now + DISPLAY, |_| false, unexpected_arm));
        toast.retry(true, |id| id == 41);
        assert!(matches!(toast, Toast::Empty));
        assert!(!toast.wake(
            41,
            now + DISPLAY,
            |_| panic!("already retired"),
            unexpected_arm
        ));
    }

    #[test]
    fn failed_expiry_hides_once_and_retries_only_the_owned_id_without_a_modal() {
        let now = Instant::now();
        for render in [false, true] {
            let mut toast = Toast::Empty;
            assert!(toast.show("first", now, |_| 11));
            let due = now + DISPLAY;
            let mut attempts = Vec::new();
            assert!(toast.wake(
                11,
                due,
                |id| {
                    attempts.push(id);
                    false
                },
                unexpected_arm
            ));
            assert!(matches!(toast, Toast::Retiring { .. }));
            assert!(!toast.show("new", due, |_| panic!("unresolved timer")));
            assert!(!toast.wake(12, due, |_| panic!("unrelated timer"), unexpected_arm));
            if render {
                toast.retry(true, |id| {
                    attempts.push(id);
                    false
                });
                toast.retry(true, |_| panic!("per-frame retry"));
            }
            assert!(!toast.wake(
                11,
                due + DISPLAY,
                |id| {
                    attempts.push(id);
                    true
                },
                unexpected_arm
            ));
            assert_eq!(attempts, vec![11; if render { 3 } else { 2 }]);
            assert!(matches!(toast, Toast::Empty));
            assert!(toast.show("next", due + DISPLAY, |id| {
                assert_eq!(id, 0);
                11
            }));
            assert!(!toast.wake(
                11,
                due + DISPLAY,
                |_| panic!("reused ID"),
                |id, delay| {
                    assert_eq!(delay, DISPLAY);
                    id
                }
            ));
        }
    }
}
