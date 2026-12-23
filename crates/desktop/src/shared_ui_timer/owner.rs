//! Lifetime owner for the shared native deadline timer on the verified UI thread.

use crate::shared_ui_timer::{
    BackendError, Consumer, DeadlineToken, Error, OwnerToken, Scheduler, TimerBackend,
};
use std::{
    cell::RefCell,
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};

/// Lends deadline operations without lending the native backend or replaceable scheduler.
pub(crate) trait DeadlineScheduler {
    fn begin(&mut self, consumer: Consumer, now: Instant) -> Result<OwnerToken, Error>;
    fn schedule_at(
        &mut self,
        owner: OwnerToken,
        deadline: Instant,
        now: Instant,
    ) -> Result<DeadlineToken, Error>;
    fn stop(&mut self, owner: OwnerToken, now: Instant) -> Result<bool, Error>;
    fn refresh(&mut self, now: Instant) -> Result<(), Error>;
}

impl<B: TimerBackend> DeadlineScheduler for Scheduler<B> {
    fn begin(&mut self, consumer: Consumer, now: Instant) -> Result<OwnerToken, Error> {
        Scheduler::begin(self, consumer, now)
    }

    fn schedule_at(
        &mut self,
        owner: OwnerToken,
        deadline: Instant,
        now: Instant,
    ) -> Result<DeadlineToken, Error> {
        Scheduler::schedule_at(self, owner, deadline, now)
    }

    fn stop(&mut self, owner: OwnerToken, now: Instant) -> Result<bool, Error> {
        Scheduler::stop(self, owner, now)
    }

    fn refresh(&mut self, now: Instant) -> Result<(), Error> {
        Scheduler::refresh(self, now)
    }
}

struct Owner<B: TimerBackend> {
    scheduler: Scheduler<B>,
    poisoned: bool,
}

impl<B: TimerBackend> Owner<B> {
    fn new(backend: B) -> Self {
        Self {
            scheduler: Scheduler::new(backend),
            poisoned: false,
        }
    }

    fn use_scheduler<R>(
        &mut self,
        operation: impl FnOnce(&mut dyn DeadlineScheduler) -> R,
    ) -> Option<R> {
        if self.poisoned {
            let _ = self.scheduler.teardown();
            return None;
        }
        match catch_unwind(AssertUnwindSafe(|| operation(&mut self.scheduler))) {
            Ok(result) => Some(result),
            Err(payload) => {
                self.poisoned = true;
                // Withhold all partially published deadlines. Failed cleanup keeps the
                // exact ID inside this owner for a later drain or timer callback.
                let _ = self.scheduler.teardown();
                // A custom panic payload's destructor can itself panic.
                std::mem::forget(payload);
                None
            }
        }
    }

    fn wake(&mut self, id: usize, now: Instant) -> bool {
        let queued = self.scheduler.queued_count();
        let _ = self.scheduler.on_timer(id, now);
        self.scheduler.queued_count() > queued
    }
}

struct NativeTimer;

#[cfg(test)]
thread_local! {
    // Codegen units may emit separate copies of the same Rust function.
    // Compare the queued callback with the exact value given to SetTimer.
    static REGISTERED_TIMER: std::cell::Cell<Option<(usize, usize)>> =
        const { std::cell::Cell::new(None) };
}

impl TimerBackend for NativeTimer {
    fn set_timer(&mut self, milliseconds: u32) -> Result<usize, BackendError> {
        let callback: unsafe extern "system" fn(*mut c_void, u32, usize, u32) = fired;
        // SAFETY: admission is limited to the verified process-pinned UI thread.
        // A null HWND with ID zero requests a thread-owned timer and fresh OS ID.
        let id = unsafe { SetTimer(ptr::null_mut(), 0, milliseconds, Some(callback)) };
        if id == 0 {
            Err(BackendError::SetFailed)
        } else {
            #[cfg(test)]
            REGISTERED_TIMER.set(Some((id, callback as usize)));
            Ok(id)
        }
    }

    fn kill_timer(&mut self, id: usize) -> Result<(), BackendError> {
        // SAFETY: Scheduler passes its exact recorded ID on this same UI thread.
        if unsafe { KillTimer(ptr::null_mut(), id) } == 0 {
            Err(BackendError::KillFailed)
        } else {
            Ok(())
        }
    }
}

// Claim the original verified drain thread once. A reused OS thread ID cannot take over.
static CLAIMED: AtomicBool = AtomicBool::new(false);
thread_local! {
    // The scheduler cannot be taken from this slot. Drop can only run at thread or
    // process exit, when Windows also destroys that thread's null-HWND timers.
    static OWNER: RefCell<Option<Owner<NativeTimer>>> = const { RefCell::new(None) };
}

/// Only the verified post-render UI drain may lend deadline operations. Nested drains
/// or other threads return no access. Creating the owner by itself arms no timer.
///
/// # Safety
/// The caller must be on the verified UI message-loop thread, in a runtime whose
/// callback code stays mapped for the lifetime of that thread.
pub(crate) unsafe fn with_scheduler<R>(
    operation: impl FnOnce(&mut dyn DeadlineScheduler) -> R,
) -> Option<R> {
    OWNER
        .try_with(|slot| {
            let mut slot = slot.try_borrow_mut().ok()?;
            if slot.is_none() {
                CLAIMED
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .ok()?;
                *slot = Some(Owner::new(NativeTimer));
            }
            slot.as_mut()?.use_scheduler(operation)
        })
        .ok()
        .flatten()
}

/// Take owned tokens outside the scheduler borrow before calling any consumer.
pub(crate) fn take_due() -> Vec<DeadlineToken> {
    if !CLAIMED.load(Ordering::Acquire) {
        return Vec::new();
    }
    OWNER
        .try_with(|slot| {
            let mut slot = slot.try_borrow_mut().ok()?;
            Some(slot.as_mut()?.scheduler.drain_due())
        })
        .ok()
        .flatten()
        .unwrap_or_default()
}

unsafe extern "system" fn fired(_: *mut c_void, _: u32, id: usize, _: u32) {
    if let Err(payload) = catch_unwind(|| {
        let redraw = OWNER
            .try_with(|slot| {
                let mut slot = slot.try_borrow_mut().ok()?;
                Some(slot.as_mut()?.wake(id, Instant::now()))
            })
            .ok()
            .flatten()
            .unwrap_or_default();
        if redraw {
            crate::refresh::redraw();
        }
    }) {
        std::mem::forget(payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{rc::Rc, time::Duration};

    #[test]
    fn windows_thread_wake_reaches_the_ui_queue_once_without_settings() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, WM_TIMER,
        };
        let now = Instant::now();
        // SAFETY: this test owns the thread message loop. Callback code is
        // linked into the test executable for the lifetime of this thread.
        let token = unsafe {
            with_scheduler(|scheduler| {
                let owner = scheduler.begin(Consumer::Updater, now).unwrap();
                scheduler
                    .schedule_at(owner, now + Duration::from_millis(20), now)
                    .unwrap()
            })
        }
        .unwrap();
        assert!(take_due().is_empty());
        let mut recorded = Vec::new();
        while now.elapsed() < Duration::from_secs(3) && recorded.is_empty() {
            let mut msg = MSG::default();
            // SAFETY: examine only timers on this isolated test thread.
            if unsafe { PeekMessageW(&mut msg, ptr::null_mut(), WM_TIMER, WM_TIMER, PM_REMOVE) }
                == 0
            {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            assert!(msg.hwnd.is_null());
            assert_eq!(msg.message, WM_TIMER);
            assert_eq!(REGISTERED_TIMER.get(), Some((msg.wParam, msg.lParam as usize)));
            // SAFETY: only our own thread timer callback can reach dispatch.
            unsafe { DispatchMessageW(&msg) };
            crate::ui_queue::route_deadlines(take_due(), |t| recorded.push(t));
        }
        crate::ui_queue::route_deadlines(take_due(), |t| recorded.push(t));
        assert_eq!(recorded, [token]);
    }

    struct FakeTimer {
        next: usize,
        fail_kill_once: bool,
        kill_attempts: Rc<RefCell<Vec<usize>>>,
    }

    impl TimerBackend for FakeTimer {
        fn set_timer(&mut self, _: u32) -> Result<usize, BackendError> {
            self.next += 1;
            Ok(self.next)
        }

        fn kill_timer(&mut self, id: usize) -> Result<(), BackendError> {
            self.kill_attempts.borrow_mut().push(id);
            if std::mem::take(&mut self.fail_kill_once) {
                Err(BackendError::KillFailed)
            } else {
                Ok(())
            }
        }
    }

    fn owner_with_failed_kill() -> (Owner<FakeTimer>, Rc<RefCell<Vec<usize>>>) {
        let kill_attempts = Rc::new(RefCell::new(Vec::new()));
        let owner = Owner::new(FakeTimer {
            next: 0,
            fail_kill_once: true,
            kill_attempts: Rc::clone(&kill_attempts),
        });
        (owner, kill_attempts)
    }

    #[test]
    fn wake_retries_failed_cancellation_and_dispatches_only_the_fresh_deadline() {
        let (mut owner, kills) = owner_with_failed_kill();
        let start = Instant::now();
        let first = start + Duration::from_millis(10);
        let token = owner
            .use_scheduler(|scheduler| {
                let owner = scheduler.begin(Consumer::Updater, start).unwrap();
                scheduler.schedule_at(owner, first, start).unwrap()
            })
            .unwrap();
        assert!(!owner.wake(1, start));
        assert_eq!(
            owner.use_scheduler(|scheduler| scheduler.stop(token.owner(), start)),
            Some(Err(Error::Backend(BackendError::KillFailed)))
        );
        assert!(!owner.wake(2, first));
        assert_eq!(*kills.borrow(), [1]);
        assert!(!owner.wake(1, first));
        assert_eq!(*kills.borrow(), [1, 1]);
        assert!(owner.scheduler.drain_due().is_empty());

        let second = first + Duration::from_millis(10);
        let fresh = owner
            .use_scheduler(|scheduler| {
                let owner = scheduler.begin(Consumer::Updater, first).unwrap();
                scheduler.schedule_at(owner, second, first).unwrap()
            })
            .unwrap();
        assert_ne!(fresh.owner(), token.owner());
        assert!(!owner.wake(1, second));
        assert!(!owner.wake(2, first));
        assert!(owner.wake(2, second));
        assert!(!owner.wake(2, second));
        assert_eq!(owner.scheduler.drain_due(), [fresh]);
        assert!(owner.scheduler.drain_due().is_empty());
        assert_eq!(*kills.borrow(), [1, 1, 2]);
    }

    #[test]
    fn panicking_drain_revokes_tokens_and_keeps_failed_cleanup_owned() {
        let (mut owner, kills) = owner_with_failed_kill();
        let start = Instant::now();
        let due = start + Duration::from_millis(10);
        assert!(
            owner
                .use_scheduler::<()>(|scheduler| {
                    let owner = scheduler.begin(Consumer::Updater, start).unwrap();
                    scheduler.schedule_at(owner, due, start).unwrap();
                    panic!("fixture drain failed");
                })
                .is_none()
        );
        assert_eq!(*kills.borrow(), [1]);
        assert!(owner.scheduler.drain_due().is_empty());
        assert!(!owner.wake(1, due));
        assert_eq!(*kills.borrow(), [1, 1]);
        assert!(owner.scheduler.drain_due().is_empty());
        assert!(owner.use_scheduler(|_| true).is_none());
    }
}
