//! One owned result for one user-initiated task. This does not start threads or call any UI API.
use std::sync::{
    Mutex, PoisonError,
    atomic::{AtomicBool, Ordering},
};

pub struct TaskSlot<T> {
    active: AtomicBool,
    result: Mutex<Option<T>>,
}

impl<T> TaskSlot<T> {
    pub const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            result: Mutex::new(None),
        }
    }
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
    pub fn try_start(&self) -> bool {
        self.active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    /// Only for startup failure before the accepted task has produced a result.
    pub fn abort_start(&self) {
        self.active.store(false, Ordering::Release);
    }
    /// One producer owns an accepted task; queued results keep the task active until consumed.
    pub fn complete(&self, result: T) {
        *self.result.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
    }
    pub fn take(&self) -> Option<T> {
        let mut slot = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        let result = slot.take();
        if result.is_some() {
            self.active.store(false, Ordering::Release);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_clears_pending_only_when_consumed_and_allows_another_picker() {
        let slot = TaskSlot::new();
        assert!(slot.try_start());
        assert!(!slot.try_start());
        assert_eq!(slot.take(), None::<Option<Vec<u8>>>);
        assert!(slot.is_active()); // An unrelated frame must not clear an in-flight dialog.
        slot.complete(None::<Vec<u8>>); // Cancelled: no selected/imported/exported bytes.
        assert!(slot.is_active() && !slot.try_start());
        assert_eq!(slot.take(), Some(None));
        assert!(!slot.is_active());
        assert!(slot.try_start());
        slot.complete(Some(vec![1, 2, 3]));
        assert_eq!(slot.take(), Some(Some(vec![1, 2, 3])));
        assert!(!slot.is_active());
    }

    #[test]
    fn failed_start_and_owned_worker_error_do_not_leave_picker_busy() {
        let slot = std::sync::Arc::new(TaskSlot::<Result<Vec<u8>, &'static str>>::new());
        assert!(slot.try_start());
        slot.abort_start();
        assert!(!slot.is_active() && slot.try_start());
        let worker_slot = std::sync::Arc::clone(&slot);
        // Pure handoff only: no COM/dialog/GPUI call, process launch or private file access.
        std::thread::spawn(move || worker_slot.complete(Err("synthetic failure")))
            .join()
            .unwrap();
        assert_eq!(slot.take(), Some(Err("synthetic failure")));
        assert!(!slot.is_active() && slot.try_start());
        slot.complete(Ok(b"synthetic settings".to_vec()));
        assert_eq!(slot.take(), Some(Ok(b"synthetic settings".to_vec())));
    }
}
