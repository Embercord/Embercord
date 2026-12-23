//! One caller-owned UI-message-loop deadline scheduler for shared deadline consumers.
//! No timer, thread, hook, startup registration or native capability is created by this module's
//! existence. Source ownership follows modal/composer_service: no App/Window pointer is retained.
//! A verified UI owner supplies one Scheduler and routes its timer ID here, then drains owned due
//! tokens at the existing verified UI boundary. The native owner is separate from this model.

use std::{
    collections::{BTreeMap, VecDeque},
    marker::PhantomData,
    rc::Rc,
    time::{Duration, Instant},
};

pub const MAX_TIMER_MS: u32 = i32::MAX as u32;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Consumer {
    NotificationRules,
    VoiceSessionToolkit,
    MultiCallCompanion,
    Updater,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerToken {
    consumer: Consumer,
    generation: u64,
}
impl OwnerToken {
    pub fn consumer(self) -> Consumer {
        self.consumer
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeadlineToken {
    owner: OwnerToken,
    sequence: u64,
}
impl DeadlineToken {
    pub fn owner(self) -> OwnerToken {
        self.owner
    }
    pub fn consumer(self) -> Consumer {
        self.owner.consumer
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendError {
    Unavailable,
    WrongThread,
    SetFailed,
    KillFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    StaleOwner,
    DeadlineOverflow,
    SequenceExhausted,
    Backend(BackendError),
}

/// Native seam: create one null-HWND UI-thread timer, or kill its exact returned ID. The timer
/// callback carries only an OS ID and must not invoke plugin/domain/provider/native UI methods.
/// Backends return nonzero IDs and must not silently report a failed KillTimer as successful.
pub trait TimerBackend {
    fn set_timer(&mut self, milliseconds: u32) -> Result<usize, BackendError>;
    fn kill_timer(&mut self, id: usize) -> Result<(), BackendError>;
}

/// Safe dormant choice before the actual UI-thread owner and callback publication are proved.
pub struct Unavailable;
impl TimerBackend for Unavailable {
    fn set_timer(&mut self, _: u32) -> Result<usize, BackendError> {
        Err(BackendError::Unavailable)
    }
    fn kill_timer(&mut self, _: usize) -> Result<(), BackendError> {
        Err(BackendError::Unavailable)
    }
}

#[derive(Clone, Copy)]
struct Registration {
    token: DeadlineToken,
    deadline: Option<Instant>,
}
#[derive(Clone, Copy)]
struct Slot {
    owner: OwnerToken,
    registration: Option<Registration>,
}
#[derive(Clone, Copy)]
struct Armed {
    id: usize,
    target: Instant,
    wake_at: Instant,
}

pub struct Scheduler<B: TimerBackend> {
    backend: B,
    slots: BTreeMap<Consumer, Slot>,
    due: VecDeque<DeadlineToken>,
    sequence: u64,
    armed: Option<Armed>,
    // Null-HWND timers belong to the calling UI message loop. Even a Send fake backend does not
    // make an established Scheduler movable to a different thread through safe Rust.
    _ui_thread: PhantomData<Rc<()>>,
}

impl<B: TimerBackend> Scheduler<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            slots: BTreeMap::new(),
            due: VecDeque::new(),
            sequence: 0,
            armed: None,
            _ui_thread: PhantomData,
        }
    }

    fn next_sequence(&mut self) -> Result<u64, Error> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        Ok(self.sequence)
    }

    /// Replace the named consumer's prior owner with a fresh generation. The old registration is
    /// restored if native rearming fails; no unreturned owner token remains active after an error.
    pub fn begin(&mut self, consumer: Consumer, now: Instant) -> Result<OwnerToken, Error> {
        let owner = OwnerToken {
            consumer,
            generation: self.next_sequence()?,
        };
        let old = self.slots.insert(
            consumer,
            Slot {
                owner,
                registration: None,
            },
        );
        if let Err(error) = self.reconcile(now) {
            self.restore_slot(consumer, old);
            return Err(error);
        }
        self.due.retain(|queued| queued.consumer() != consumer);
        Ok(owner)
    }

    pub fn schedule_after(
        &mut self,
        owner: OwnerToken,
        now: Instant,
        delay: Duration,
    ) -> Result<DeadlineToken, Error> {
        let deadline = now.checked_add(delay).ok_or(Error::DeadlineOverflow)?;
        self.schedule_at(owner, deadline, now)
    }

    /// One cadence registration per consumer. Replacement invalidates both armed and already
    /// queued old tokens. Checked time arithmetic completes before replacing the current token.
    /// A failed arm restores the previous registration; callers may refresh to repair wake coverage
    /// after a successful old-timer kill followed by a failed new-timer creation.
    pub fn schedule_at(
        &mut self,
        owner: OwnerToken,
        deadline: Instant,
        now: Instant,
    ) -> Result<DeadlineToken, Error> {
        let old = self
            .slots
            .get(&owner.consumer)
            .copied()
            .filter(|slot| slot.owner == owner)
            .ok_or(Error::StaleOwner)?;
        let token = DeadlineToken {
            owner,
            sequence: self.next_sequence()?,
        };
        self.slots.insert(
            owner.consumer,
            Slot {
                owner,
                registration: Some(Registration {
                    token,
                    deadline: (deadline > now).then_some(deadline),
                }),
            },
        );
        if deadline <= now {
            self.due.push_back(token);
        }
        if let Err(error) = self.reconcile(now) {
            self.slots.insert(owner.consumer, old);
            self.due.retain(|queued| *queued != token);
            return Err(error);
        }
        self.due
            .retain(|queued| queued.owner != owner || *queued == token);
        Ok(token)
    }

    /// Cancellation is irrevocable even when OS cleanup fails. A surviving stale WM_TIMER cannot
    /// revive the token; the error asks the UI owner to retry cleanup/refresh, not retry delivery.
    pub fn cancel(&mut self, token: DeadlineToken, now: Instant) -> Result<bool, Error> {
        let Some(slot) = self.slots.get_mut(&token.consumer()) else {
            return Ok(false);
        };
        if slot.owner != token.owner
            || !slot
                .registration
                .is_some_and(|registration| registration.token == token)
        {
            return Ok(false);
        }
        slot.registration = None;
        self.due.retain(|queued| *queued != token);
        self.reconcile(now)?;
        Ok(true)
    }

    pub fn stop(&mut self, owner: OwnerToken, now: Instant) -> Result<bool, Error> {
        if !self
            .slots
            .get(&owner.consumer)
            .is_some_and(|slot| slot.owner == owner)
        {
            return Ok(false);
        }
        self.slots.remove(&owner.consumer);
        self.due.retain(|queued| queued.owner != owner);
        self.reconcile(now)?;
        Ok(true)
    }

    /// Clear all tokens before stopping the one OS timer. Never reset token sequence on teardown.
    pub fn teardown(&mut self) -> Result<(), Error> {
        self.slots.clear();
        self.due.clear();
        self.kill_armed()
    }

    /// Route only this Scheduler's OS ID on its owning UI thread. Early/stale/reused-ID callbacks
    /// cannot publish a registration before its exact monotonic deadline. Long deadlines use native
    /// maximum-sized wake chunks while retaining the complete original Instant.
    pub fn on_timer(&mut self, id: usize, now: Instant) -> Result<(), Error> {
        let Some(armed) = self.armed else {
            return Ok(());
        };
        if armed.id != id || now < armed.wake_at {
            return Ok(());
        }
        let killed = self.kill_armed();
        self.collect_due(now);
        killed?;
        self.reconcile(now)
    }

    /// Caller-driven repair/drain path when actual UI wake publication is not yet available.
    /// This does no polling and creates no worker; the established UI owner decides when to call.
    pub fn refresh(&mut self, now: Instant) -> Result<(), Error> {
        self.collect_due(now);
        self.reconcile(now)
    }

    /// Owned tokens only. New registration/stop/generation changes invalidate undrained stale work.
    /// Consumers still compare the returned token to their own outstanding token before dispatch.
    pub fn drain_due(&mut self) -> Vec<DeadlineToken> {
        let mut due = Vec::new();
        while let Some(token) = self.due.pop_front() {
            let Some(slot) = self.slots.get_mut(&token.consumer()) else {
                continue;
            };
            if slot.owner == token.owner
                && slot.registration.is_some_and(|registration| {
                    registration.token == token && registration.deadline.is_none()
                })
            {
                slot.registration = None;
                due.push(token);
            }
        }
        due
    }

    pub(crate) fn queued_count(&self) -> usize {
        self.due.len()
    }

    fn restore_slot(&mut self, consumer: Consumer, old: Option<Slot>) {
        if let Some(old) = old {
            self.slots.insert(consumer, old);
        } else {
            self.slots.remove(&consumer);
        }
    }

    fn collect_due(&mut self, now: Instant) {
        let mut due = Vec::new();
        for slot in self.slots.values_mut() {
            if let Some(registration) = &mut slot.registration
                && registration
                    .deadline
                    .is_some_and(|deadline| deadline <= now)
            {
                due.push((
                    registration.deadline.unwrap(),
                    registration.token.sequence,
                    registration.token,
                ));
                registration.deadline = None;
            }
        }
        due.sort_by_key(|(deadline, sequence, _)| (*deadline, *sequence));
        self.due.extend(due.into_iter().map(|(_, _, token)| token));
    }

    fn kill_armed(&mut self) -> Result<(), Error> {
        if let Some(armed) = self.armed {
            self.backend.kill_timer(armed.id).map_err(Error::Backend)?;
            self.armed = None;
        }
        Ok(())
    }

    fn reconcile(&mut self, now: Instant) -> Result<(), Error> {
        let target = self
            .slots
            .values()
            .filter_map(|slot| {
                slot.registration
                    .and_then(|registration| registration.deadline)
            })
            .min();
        let Some(target) = target else {
            return self.kill_armed();
        };
        if self
            .armed
            .is_some_and(|armed| armed.target == target && armed.wake_at > now)
        {
            return Ok(());
        }
        let remaining = target.checked_duration_since(now).unwrap_or_default();
        let millis = remaining
            .as_millis()
            .saturating_add(u128::from(remaining.subsec_nanos() % 1_000_000 != 0));
        let millis = millis.clamp(1, u128::from(MAX_TIMER_MS)) as u32;
        let wake_at = now
            .checked_add(Duration::from_millis(u64::from(millis)))
            .ok_or(Error::DeadlineOverflow)?;
        self.kill_armed()?;
        let id = self.backend.set_timer(millis).map_err(Error::Backend)?;
        if id == 0 {
            return Err(Error::Backend(BackendError::SetFailed));
        }
        self.armed = Some(Armed {
            id,
            target,
            wake_at,
        });
        Ok(())
    }
}

impl<B: TimerBackend> Drop for Scheduler<B> {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

#[cfg(test)]
mod unavailable_tests {
    use super::*;

    #[test]
    fn unavailable_backend_cannot_register_timer_or_leave_due_work_after_failed_arm() {
        let now = Instant::now();
        let mut scheduler = Scheduler::new(Unavailable);
        let owner = scheduler.begin(Consumer::NotificationRules, now).unwrap();
        assert_eq!(
            scheduler.schedule_after(owner, now, Duration::from_secs(30)),
            Err(Error::Backend(BackendError::Unavailable))
        );
        assert!(scheduler.armed.is_none());
        scheduler.refresh(now + Duration::from_secs(60)).unwrap();
        assert!(scheduler.drain_due().is_empty());
        scheduler.teardown().unwrap();
    }
}

#[cfg(test)]
#[path = "shared_ui_timer_tests.rs"]
mod tests;
