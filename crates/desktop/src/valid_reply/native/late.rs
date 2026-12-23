//! When Phoenix finishes loading the original after a verified miss, a
//! prepared reply can remain unchanged. Observe the actual native row during
//! the UI draw. Only a fresh hit on the original placeholder in that frame
//! permits a single recheck. An observation never supplies message content.

use super::{Binding, Owner, Reference};
use crate::valid_reply::Route;
use std::{
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, ThreadId},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Retry {
    pub binding: Binding,
    pub owner: Owner,
    pub route: Route,
}

#[derive(Clone, Copy)]
struct Watch {
    ui: ThreadId,
    retry: Retry,
    hit: Option<u64>,
    seen: bool,
}

// Phoenix may prepare the new row away from the UI thread. Only signal
// ownership-safe identities. UI callbacks alone arm and consume a watch.
pub(super) struct Arrival {
    active: AtomicBool,
    watch: Mutex<Option<Watch>>,
}

pub(super) static ARRIVAL: Arrival = Arrival::new();

impl Arrival {
    const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            watch: Mutex::new(None),
        }
    }

    fn current(&self) -> Option<MutexGuard<'_, Option<Watch>>> {
        self.active.load(Ordering::Acquire).then(|| {
            self.watch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        })
    }

    pub(super) fn arm(&self, retry: Retry) {
        let mut slot = self
            .watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(Watch {
            ui: thread::current().id(),
            retry,
            hit: None,
            seen: false,
        });
        self.active.store(true, Ordering::Release);
    }

    pub(super) fn leave(&self, binding: Binding) {
        self.sample(binding, false, 0);
    }

    pub(super) fn sample(&self, binding: Binding, inside: bool, epoch: u64) {
        let Some(mut slot) = self.current() else {
            return;
        };
        let Some(watch) = slot
            .as_mut()
            .filter(|w| w.ui == thread::current().id() && w.retry.binding == binding)
        else {
            return;
        };
        if inside {
            watch.hit = Some(epoch);
        } else {
            *slot = None;
            self.active.store(false, Ordering::Release);
        }
    }

    pub(super) fn observe(&self, identity: impl FnOnce() -> Option<Reference>) {
        // Do not touch borrowed native data unless a missing original is
        // wanted. Release all native reads before acquiring the watch lock.
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let Some(target) = identity() else {
            return;
        };
        if let Some(mut slot) = self.current()
            && let Some(watch) = slot.as_mut()
            && target == watch.retry.binding.current.key.reference
        {
            watch.seen = true;
        }
    }

    pub(super) fn finish(&self, epoch: u64) -> Option<Retry> {
        let mut slot = self.current()?;
        let watch = slot.as_ref().filter(|w| w.ui == thread::current().id())?;
        let hovered = watch.hit == Some(epoch);
        if hovered && !watch.seen {
            return None;
        }
        // A missing frame, navigation or leaving the quote retires the
        // request even in the absence of another pointer event.
        self.active.store(false, Ordering::Release);
        slot.take().filter(|_| hovered).map(|w| w.retry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::valid_reply::{
        cache::QuoteState,
        lane::{Current, Lane},
        render::Key,
    };
    use std::num::NonZeroU64;

    fn start() -> (Lane, Retry, Arrival) {
        let n = |value| NonZeroU64::new(value).unwrap();
        let owner = Owner {
            window: 12,
            workspace: [1, 2],
            channel: n(4),
        };
        let key = Key {
            base: Reference {
                channel: owner.channel,
                message: n(30),
            },
            reference: Reference {
                channel: owner.channel,
                message: n(10),
            },
        };
        let current = Current { account: n(1), key };
        let mut lane = Lane::new(true);
        let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
        assert!(!lane.sample_hitbox(binding, false));
        assert!(lane.sample_hitbox(binding, true));
        let read = lane.enter(binding, owner).unwrap();
        let route = read.request.preview().view.route;
        assert!(!lane.settle(binding, read, Some(owner), None));
        let retry = Retry {
            binding,
            owner,
            route,
        };
        let arrival = Arrival::new();
        arrival.arm(retry);
        (lane, retry, arrival)
    }

    #[test]
    fn background_preparation_only_signals_the_original_ui_owner() {
        let (_, retry, arrival) = start();
        arrival.sample(retry.binding, true, 4);
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    arrival.observe(|| Some(retry.binding.current.key.reference));
                    assert!(arrival.finish(4).is_none());
                    arrival.leave(retry.binding);
                })
                .join()
                .unwrap();
        });
        assert_eq!(arrival.finish(4), Some(retry));
        assert!(arrival.finish(4).is_none());
    }

    #[test]
    fn exact_arrival_while_hovered_rechecks_once_and_redraws_only_that_reply() {
        let (mut lane, retry, arrival) = start();
        let b = retry.binding;
        let key = b.current.key;
        let mut other_channel = key.reference;
        other_channel.channel = NonZeroU64::new(8).unwrap();
        arrival.observe(|| Some(other_channel));
        arrival.observe(|| Some(key.base));
        arrival.sample(b, true, 1);
        assert!(arrival.finish(1).is_none());
        for epoch in 2..6 {
            arrival.sample(b, true, epoch);
            assert!(arrival.finish(epoch).is_none());
        }
        arrival.observe(|| Some(key.reference));
        arrival.sample(b, true, 6);
        let ready = arrival.finish(6).unwrap();
        assert_eq!(ready, retry);
        assert!(arrival.finish(6).is_none());
        arrival.observe(|| panic!("unwatched row should not be read"));
        assert!(lane.publication(b.current).is_none());
        assert!(lane.resume(b, ready.owner, ready.route));
        let read = lane.enter(b, ready.owner).unwrap();
        assert!(lane.settle(b, read, Some(ready.owner), Some(super::super::Source::Ring)));
        assert!(lane.take_rebuild(key, QuoteState::Unloaded));
        assert!(!lane.take_rebuild(key, QuoteState::Unloaded));
    }

    #[test]
    fn departure_or_unpainted_frame_drops_the_watch() {
        for reason in 0..3 {
            let (_, retry, arrival) = start();
            let b = retry.binding;
            arrival.sample(b, true, 7);
            arrival.observe(|| Some(b.current.key.reference));
            match reason {
                0 => arrival.leave(b),
                1 => arrival.sample(b, false, 7),
                _ => assert!(arrival.finish(8).is_none()),
            }
            assert!(arrival.finish(7).is_none());
        }
    }

    #[test]
    fn stale_owner_unmounted_and_already_resolved_replies_cannot_retry() {
        for reason in 0..4 {
            let (mut lane, retry, arrival) = start();
            let b = retry.binding;
            let mut owner = retry.owner;
            match reason {
                0 => owner.window += 1,
                1 => lane.unmount(b.current.key.base),
                2 => {
                    lane.observe(b.current, QuoteState::Loaded);
                }
                _ => lane.leave(b),
            }
            assert!(!lane.resume(b, owner, retry.route));
            assert!(lane.publication(b.current).is_none());
            arrival.leave(b);
        }
    }
}
