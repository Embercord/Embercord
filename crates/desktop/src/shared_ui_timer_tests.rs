use super::*;
use std::{cell::RefCell, collections::BTreeSet, rc::Rc};

#[derive(Clone, Debug, Eq, PartialEq)]
enum Call {
    Set(u32),
    Kill(usize),
}
#[derive(Default)]
struct Os {
    calls: Vec<Call>,
    active: BTreeSet<usize>,
    next: usize,
    reuse: Option<usize>,
    set_error: Option<BackendError>,
    kill_error: Option<BackendError>,
    maximum_active: usize,
}
struct Fake(Rc<RefCell<Os>>);
impl TimerBackend for Fake {
    fn set_timer(&mut self, milliseconds: u32) -> Result<usize, BackendError> {
        let mut os = self.0.borrow_mut();
        os.calls.push(Call::Set(milliseconds));
        if let Some(error) = os.set_error {
            return Err(error);
        }
        os.next += 1;
        let id = os.reuse.take().unwrap_or(os.next);
        assert!(os.active.insert(id));
        os.maximum_active = os.maximum_active.max(os.active.len());
        Ok(id)
    }
    fn kill_timer(&mut self, id: usize) -> Result<(), BackendError> {
        let mut os = self.0.borrow_mut();
        os.calls.push(Call::Kill(id));
        if let Some(error) = os.kill_error {
            return Err(error);
        }
        assert!(os.active.remove(&id));
        Ok(())
    }
}
fn fixture() -> (Scheduler<Fake>, Rc<RefCell<Os>>) {
    let os = Rc::new(RefCell::new(Os::default()));
    (Scheduler::new(Fake(os.clone())), os)
}

#[test]
fn earliest_deadline_coalesces_three_consumers_and_rejects_stale_work() {
    let now = Instant::now();
    let (mut scheduler, os) = fixture();
    let rules = scheduler.begin(Consumer::NotificationRules, now).unwrap();
    let voice = scheduler.begin(Consumer::VoiceSessionToolkit, now).unwrap();
    let calls = scheduler.begin(Consumer::MultiCallCompanion, now).unwrap();
    let last = scheduler
        .schedule_after(rules, now, Duration::from_millis(30))
        .unwrap();
    let first = scheduler
        .schedule_after(voice, now, Duration::from_millis(10))
        .unwrap();
    let middle = scheduler
        .schedule_after(calls, now, Duration::from_millis(20))
        .unwrap();
    assert_eq!(
        os.borrow().calls,
        [Call::Set(30), Call::Kill(1), Call::Set(10)]
    );
    scheduler
        .on_timer(2, now + Duration::from_millis(9))
        .unwrap();
    assert!(scheduler.drain_due().is_empty());
    scheduler
        .on_timer(2, now + Duration::from_millis(10))
        .unwrap();
    assert_eq!(scheduler.drain_due(), [first]);
    assert_eq!(first.owner(), voice);
    assert_eq!(first.consumer(), Consumer::VoiceSessionToolkit);
    scheduler
        .on_timer(2, now + Duration::from_millis(100))
        .unwrap();
    assert!(scheduler.drain_due().is_empty());
    scheduler
        .on_timer(3, now + Duration::from_millis(20))
        .unwrap();
    assert_eq!(scheduler.drain_due(), [middle]);
    scheduler
        .on_timer(4, now + Duration::from_millis(30))
        .unwrap();
    // Replace the owner before draining: queued tokens cannot cross a stop/restart boundary.
    let next = scheduler
        .begin(Consumer::NotificationRules, now + Duration::from_millis(30))
        .unwrap();
    assert_ne!(next, rules);
    assert!(scheduler.drain_due().is_empty());
    assert_eq!(scheduler.cancel(last, now), Ok(false));
    assert_eq!(scheduler.stop(rules, now), Ok(false));
    assert_eq!(
        scheduler.schedule_after(rules, now, Duration::ZERO),
        Err(Error::StaleOwner)
    );
    let due = scheduler.schedule_after(next, now, Duration::ZERO).unwrap();
    assert_eq!(scheduler.cancel(due, now), Ok(true));
    assert!(scheduler.drain_due().is_empty());
    assert_eq!(os.borrow().maximum_active, 1);
    assert!(os.borrow().active.is_empty());
}

#[test]
fn conversion_rounds_up_chunks_without_early_delivery_and_rejects_overflow() {
    let now = Instant::now();
    let (mut scheduler, os) = fixture();
    let owner = scheduler.begin(Consumer::NotificationRules, now).unwrap();
    let short = scheduler
        .schedule_after(owner, now, Duration::from_nanos(1))
        .unwrap();
    assert_eq!(os.borrow().calls, [Call::Set(1)]);
    scheduler.on_timer(1, now).unwrap();
    assert!(scheduler.drain_due().is_empty());
    scheduler
        .on_timer(1, now + Duration::from_millis(1))
        .unwrap();
    assert_eq!(scheduler.drain_due(), [short]);

    let long = Duration::from_millis(u64::from(MAX_TIMER_MS) + 7);
    let token = scheduler.schedule_after(owner, now, long).unwrap();
    assert_eq!(os.borrow().calls.last(), Some(&Call::Set(MAX_TIMER_MS)));
    scheduler
        .on_timer(2, now + Duration::from_millis(u64::from(MAX_TIMER_MS)))
        .unwrap();
    assert!(scheduler.drain_due().is_empty());
    assert_eq!(os.borrow().calls.last(), Some(&Call::Set(7)));
    scheduler.on_timer(3, now + long).unwrap();
    assert_eq!(scheduler.drain_due(), [token]);

    let overdue_now = now + long + Duration::from_millis(1);
    let count = os.borrow().calls.len();
    let overdue = scheduler.schedule_at(owner, now, overdue_now).unwrap();
    assert_eq!(scheduler.drain_due(), [overdue]);
    assert_eq!(os.borrow().calls.len(), count);
    let retained = scheduler
        .schedule_after(owner, overdue_now, Duration::from_millis(5))
        .unwrap();
    let count = os.borrow().calls.len();
    assert_eq!(
        scheduler.schedule_after(owner, overdue_now, Duration::MAX),
        Err(Error::DeadlineOverflow)
    );
    assert_eq!(os.borrow().calls.len(), count);
    scheduler
        .on_timer(4, overdue_now + Duration::from_millis(5))
        .unwrap();
    assert_eq!(scheduler.drain_due(), [retained]);
    assert_eq!(os.borrow().maximum_active, 1);
}

#[test]
fn os_failures_roll_back_admission_but_cannot_revive_cancelled_owners() {
    let now = Instant::now();
    let (mut scheduler, os) = fixture();
    let owner = scheduler.begin(Consumer::VoiceSessionToolkit, now).unwrap();
    let retained = scheduler
        .schedule_after(owner, now, Duration::from_millis(20))
        .unwrap();
    os.borrow_mut().set_error = Some(BackendError::SetFailed);
    assert_eq!(
        scheduler.schedule_after(owner, now, Duration::from_millis(10)),
        Err(Error::Backend(BackendError::SetFailed))
    );
    assert!(os.borrow().active.is_empty());
    assert!(scheduler.drain_due().is_empty());
    os.borrow_mut().set_error = None;
    scheduler.refresh(now + Duration::from_millis(5)).unwrap();
    assert_eq!(os.borrow().calls.last(), Some(&Call::Set(15)));
    scheduler
        .on_timer(2, now + Duration::from_millis(20))
        .unwrap();
    assert_eq!(scheduler.drain_due(), [retained]);

    let token = scheduler
        .schedule_after(owner, now, Duration::from_millis(30))
        .unwrap();
    os.borrow_mut().kill_error = Some(BackendError::KillFailed);
    assert_eq!(
        scheduler.begin(Consumer::VoiceSessionToolkit, now),
        Err(Error::Backend(BackendError::KillFailed))
    );
    // Failed replacement left the old owner registered; explicit cancellation is irrevocable.
    assert_eq!(
        scheduler.cancel(token, now),
        Err(Error::Backend(BackendError::KillFailed))
    );
    assert_eq!(
        scheduler.stop(owner, now),
        Err(Error::Backend(BackendError::KillFailed))
    );
    assert_eq!(
        scheduler.on_timer(3, now + Duration::from_millis(40)),
        Err(Error::Backend(BackendError::KillFailed))
    );
    assert!(scheduler.drain_due().is_empty());
    assert_eq!(
        scheduler.schedule_after(owner, now, Duration::ZERO),
        Err(Error::StaleOwner)
    );
    os.borrow_mut().kill_error = None;
    scheduler.refresh(now + Duration::from_millis(40)).unwrap();
    assert!(os.borrow().active.is_empty());
    let next = scheduler
        .begin(
            Consumer::VoiceSessionToolkit,
            now + Duration::from_millis(40),
        )
        .unwrap();
    os.borrow_mut().reuse = Some(3);
    let fresh = scheduler
        .schedule_after(
            next,
            now + Duration::from_millis(40),
            Duration::from_millis(10),
        )
        .unwrap();
    scheduler
        .on_timer(3, now + Duration::from_millis(41))
        .unwrap();
    assert!(scheduler.drain_due().is_empty());
    scheduler
        .on_timer(3, now + Duration::from_millis(50))
        .unwrap();
    assert_eq!(scheduler.drain_due(), [fresh]);
    scheduler
        .on_timer(3, now + Duration::from_millis(51))
        .unwrap();
    assert!(scheduler.drain_due().is_empty());
    assert_eq!(os.borrow().maximum_active, 1);
}
