//! The UI lane holds identities only. A second quote is a candidate for an
//! exact lookup, never a retained Message, and must be read again before use.
use super::{
    AroundItem, AroundRead, AroundResponse, DesktopReply, Reference, ReplyCache, Route,
    UnloadedPreview, View, cache::QuoteState, render::Key,
};
use std::{collections::VecDeque, num::NonZeroU64};

const CAPACITY: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Current {
    pub account: NonZeroU64,
    pub key: Key,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Binding {
    pub current: Current,
    generation: NonZeroU64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Owner {
    pub window: u64,
    pub workspace: [u32; 2],
    pub channel: NonZeroU64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Source {
    Ring,
    Quote(Reference),
    ConfirmedUnavailable,
}

struct Row {
    binding: Binding,
    state: QuoteState,
    entered: bool,
    hovered: Option<bool>,
    publication: Option<Source>,
    derived: bool,
    needs_rebuild: bool,
}

pub(super) struct Lane {
    next: u64,
    rows: VecDeque<Row>,
    replies: DesktopReply,
    active: Option<(Owner, Route)>,
}

impl Lane {
    pub fn new(enabled: bool) -> Self {
        Self {
            next: 0,
            rows: VecDeque::new(),
            replies: DesktopReply::new(enabled),
            active: None,
        }
    }

    pub fn observe(&mut self, current: Current, state: QuoteState) -> Option<Binding> {
        if self
            .active
            .is_some_and(|(_, route)| route.account_session != current.account)
        {
            self.active = None;
            self.replies.bind_route(None);
        }
        self.rows
            .retain(|row| row.binding.current.account == current.account);
        self.refresh_dependents(
            current.key.base,
            (state == QuoteState::Loaded).then_some(current.key.reference),
        );
        let id = current.key.base.message;
        if let Some(index) = self
            .rows
            .iter()
            .position(|r| r.binding.current.key.base.message == id)
        {
            let mut previous = self.rows.remove(index)?;
            if previous.binding.current == current && previous.state == state {
                // Native rendering has taken over, or a previous hint no
                // longer matched. Do not retain it across this transition.
                previous.publication = None;
                previous.derived = false;
                previous.needs_rebuild = false;
                let binding = previous.binding;
                self.rows.push_back(previous);
                return Some(binding);
            }
        }
        self.next = self.next.checked_add(1)?;
        let binding = Binding {
            current,
            generation: NonZeroU64::new(self.next)?,
        };
        if self.rows.len() == CAPACITY {
            self.rows.pop_front();
        }
        self.rows.push_back(Row {
            binding,
            state,
            entered: false,
            hovered: None,
            publication: None,
            derived: false,
            needs_rebuild: false,
        });
        Some(binding)
    }

    /// Only after the renderer has successfully revalidated and cloned this
    /// exact quote. Keep the identity hint for subsequent frame rebuilds.
    pub fn rendered(&mut self, current: Current) {
        if let Some(row) = self
            .rows
            .iter_mut()
            .find(|row| row.binding.current == current)
        {
            row.state = if row.publication == Some(Source::ConfirmedUnavailable) {
                QuoteState::Deleted
            } else {
                QuoteState::Loaded
            };
            row.derived = true;
            row.needs_rebuild = false;
            row.entered = false;
        }
    }

    /// A sibling quote can be edited, rebound or removed independently
    /// of the reply which borrowed its target. Revalidate that one derived
    /// row on its next native draw. Never treat a derived copy as a donor.
    fn refresh_dependents(&mut self, donor: Reference, retained: Option<Reference>) {
        for row in &mut self.rows {
            let key = row.binding.current.key;
            if key.base == donor || row.publication != Some(Source::Quote(donor)) {
                continue;
            }
            if retained != Some(key.reference) {
                row.publication = None;
            }
            row.needs_rebuild = row.derived || row.publication.is_some();
        }
    }

    pub fn unmount(&mut self, base: Reference) {
        self.rows.retain(|r| r.binding.current.key.base != base);
        self.refresh_dependents(base, None);
    }

    pub fn unloaded(&self, id: NonZeroU64) -> Option<Binding> {
        self.rows
            .iter()
            .rev()
            .find(|r| r.binding.current.key.base.message == id && r.state == QuoteState::Unloaded)
            .map(|r| r.binding)
    }

    pub fn publication(&self, current: Current) -> Option<Source> {
        self.rows
            .iter()
            .find(|r| r.binding.current == current)?
            .publication
    }

    /// A native model may outlive its prepared preview. A successful read
    /// makes only that exact cached pair stale, once. This grants no
    /// access to data. The renderer must revalidate the account and source.
    pub fn take_rebuild(&mut self, key: Key, state: QuoteState) -> bool {
        if key.base.channel != key.reference.channel {
            return false;
        }
        self.rows.iter_mut().any(|row| {
            row.binding.current.key == key
                && (row.derived || row.publication.is_some())
                && (state != QuoteState::Deleted
                    || row.publication == Some(Source::ConfirmedUnavailable))
                && std::mem::take(&mut row.needs_rebuild)
        })
    }

    // A row rendered under a stationary pointer cannot initiate a lookup.
    // Wait for this live binding to go from outside to inside. The frame
    // completion will recheck ownership before reserving any read.
    pub fn sample_hitbox(&mut self, binding: Binding, inside: bool) -> bool {
        let Some(row) = self
            .rows
            .iter_mut()
            .find(|r| r.binding == binding && r.state == QuoteState::Unloaded)
        else {
            return false;
        };
        let previous = row.hovered.replace(inside);
        if !inside {
            row.entered = false;
        }
        previous == Some(false) && inside && !row.entered
    }

    pub fn hit_current(&self, binding: Binding) -> bool {
        self.rows.iter().any(|r| {
            r.binding == binding
                && r.state == QuoteState::Unloaded
                && r.hovered == Some(true)
                && !r.entered
        })
    }

    pub fn leave(&mut self, binding: Binding) {
        if let Some(row) = self.rows.iter_mut().find(|row| row.binding == binding) {
            row.entered = false;
        }
    }

    /// Reopen only an unresolved hover on the original verified route.
    /// The caller checks the live window and account under a fresh lease.
    pub fn resume(&mut self, binding: Binding, owner: Owner, route: Route) -> bool {
        if self.active != Some((owner, route)) || route.account_session != binding.current.account {
            return false;
        }
        let Some(row) = self.rows.iter_mut().find(|r| r.binding == binding) else {
            return false;
        };
        if !row.entered
            || row.hovered != Some(true)
            || row.publication.is_some()
            || row.state != QuoteState::Unloaded
        {
            return false;
        }
        row.entered = false;
        true
    }

    pub fn can_enter(&self, binding: Binding) -> bool {
        self.rows
            .iter()
            .any(|row| row.binding == binding && row.state == QuoteState::Unloaded && !row.entered)
    }

    /// The visible conversation owns a route. Each prepared reply within
    /// that route has a separate generation. A different hover in the
    /// same view must not revoke the previous request's publication.
    pub fn enter(&mut self, binding: Binding, owner: Owner) -> Option<AroundRead> {
        if owner.channel != binding.current.key.base.channel
            || owner.channel != binding.current.key.reference.channel
        {
            return None;
        }
        let row = self.rows.iter_mut().find(|r| r.binding == binding)?;
        if row.state != QuoteState::Unloaded || row.entered {
            return None;
        }
        let account_session = binding.current.account;
        let route = match self.active {
            Some((prior, route)) if prior == owner && route.account_session == account_session => {
                route
            }
            _ => {
                self.next = self.next.checked_add(1)?;
                let route = Route {
                    account_session,
                    route_generation: NonZeroU64::new(self.next)?,
                };
                self.replies.bind_route(Some(route));
                self.active = Some((owner, route));
                route
            }
        };
        row.entered = true;
        let preview = UnloadedPreview {
            view: View {
                route,
                generation: binding.generation,
            },
            reference: binding.current.key.reference,
        };
        let mut read = None;
        let _ = self.replies.hover(Some(preview), |r| {
            read = Some(r);
            Ok::<_, ()>(())
        });
        read
    }

    pub fn candidates(&self, binding: Binding) -> Vec<Reference> {
        self.rows
            .iter()
            .rev()
            .filter_map(|row| {
                let candidate = row.binding.current;
                (candidate.account == binding.current.account
                    && row.state == QuoteState::Loaded
                    && !row.derived
                    && candidate.key.base != binding.current.key.base
                    && candidate.key.base.channel == binding.current.key.base.channel
                    && candidate.key.reference == binding.current.key.reference)
                    .then_some(candidate.key.base)
            })
            .take(8)
            .collect()
    }

    pub fn settle(
        &mut self,
        binding: Binding,
        read: AroundRead,
        live: Option<Owner>,
        found: Option<Source>,
    ) -> bool {
        let response = match found {
            Some(Source::ConfirmedUnavailable) => {
                AroundResponse::ConfirmedUnavailable(binding.current.key.reference)
            }
            Some(message) => AroundResponse::Items(vec![Some(AroundItem {
                reference: binding.current.key.reference,
                message,
            })]),
            None => AroundResponse::Unavailable,
        };
        self.settle_response(binding, read, live, response)
    }

    pub(super) fn settle_response(
        &mut self,
        binding: Binding,
        read: AroundRead,
        live: Option<Owner>,
        response: AroundResponse<Source>,
    ) -> bool {
        let preview = read.request.preview();
        // A window can disappear or lose its channel without another hover.
        // One failed owner check retires all pending publications from that
        // route. A late cancellation must never retire its replacement.
        if self
            .active
            .is_some_and(|(owner, route)| route == preview.view.route && live != Some(owner))
        {
            self.active = None;
            self.replies.bind_route(None);
            for row in &mut self.rows {
                row.entered = false;
                row.hovered = None;
            }
        }
        let current = self.unloaded(binding.current.key.base.message) == Some(binding);
        let still_here = current
            && self
                .active
                .is_some_and(|(_, route)| route == preview.view.route)
            && preview.view.generation == binding.generation
            && preview.view.route.account_session == binding.current.account
            && preview.reference == binding.current.key.reference;
        let mut publication = Write {
            binding,
            rows: &mut self.rows,
            redraw: false,
        };
        self.replies
            .complete(
                &read.request,
                response,
                |_| still_here.then_some(preview),
                &mut publication,
            )
            .unwrap_or(false)
            && publication.redraw
    }
}

struct Write<'a> {
    binding: Binding,
    rows: &'a mut VecDeque<Row>,
    redraw: bool,
}
impl Write<'_> {
    fn publish(&mut self, reference: Reference, message: Source) -> Result<(), ()> {
        if self.binding.current.key.reference != reference {
            return Err(());
        }
        let row = self
            .rows
            .iter_mut()
            .find(|r| r.binding == self.binding)
            .ok_or(())?;
        row.publication = Some(message);
        row.needs_rebuild = true;
        Ok(())
    }
}
impl ReplyCache<Source> for Write<'_> {
    type Error = ();
    fn store_loaded(&mut self, reference: Reference, message: Source) -> Result<(), ()> {
        if message == Source::ConfirmedUnavailable {
            return Err(());
        }
        self.publish(reference, message)
    }
    fn store_unavailable_preview(&mut self, reference: Reference) -> Result<bool, Self::Error> {
        self.publish(reference, Source::ConfirmedUnavailable)?;
        Ok(true)
    }
    fn redraw_preview(&mut self, _: UnloadedPreview) {
        self.redraw = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }
    fn owner() -> Owner {
        Owner {
            window: 10,
            workspace: [1, 2],
            channel: n(4),
        }
    }
    fn row(account: u64, base: u64, reference: u64) -> Current {
        let key = |id| Reference {
            channel: n(4),
            message: n(id),
        };
        Current {
            account: n(account),
            key: Key {
                base: key(base),
                reference: key(reference),
            },
        }
    }

    #[test]
    fn only_a_published_exact_quote_invalidates_a_cached_model_once() {
        for source in [Source::Ring, Source::Quote(row(1, 30, 10).key.base)] {
            let mut lane = Lane::new(true);
            let current = row(1, 30, 10);
            let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
            let read = lane.enter(binding, owner()).unwrap();
            assert!(!lane.take_rebuild(current.key, QuoteState::Unloaded));
            assert!(lane.settle(binding, read, Some(owner()), Some(source)));
            assert!(!lane.take_rebuild(row(1, 31, 10).key, QuoteState::Unloaded));
            assert!(!lane.take_rebuild(row(1, 30, 11).key, QuoteState::Unloaded));
            assert!(!lane.take_rebuild(current.key, QuoteState::Deleted));
            assert!(lane.take_rebuild(current.key, QuoteState::Unloaded));
            assert!(!lane.take_rebuild(current.key, QuoteState::Unloaded));
            assert_eq!(lane.publication(current), Some(source));
            lane.rendered(current);
            assert!(!lane.take_rebuild(current.key, QuoteState::Loaded));
        }
    }

    #[test]
    fn replacement_or_rebuild_cancels_the_old_invalidation() {
        for next in [row(1, 30, 11), row(2, 30, 10), row(1, 30, 10)] {
            let mut lane = Lane::new(true);
            let current = row(1, 30, 10);
            let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
            let read = lane.enter(binding, owner()).unwrap();
            assert!(lane.settle(binding, read, Some(owner()), Some(Source::Ring)));
            lane.observe(next, QuoteState::Unloaded);
            assert!(!lane.take_rebuild(current.key, QuoteState::Unloaded));
            assert!(lane.publication(current).is_none());
        }
    }

    #[test]
    fn only_a_current_explicit_negative_can_refresh_the_unavailable_preview() {
        let mut lane = Lane::new(true);
        let current = row(1, 30, 10);
        let sibling = row(1, 31, 10);
        lane.observe(sibling, QuoteState::Unloaded);
        let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
        let read = lane.enter(binding, owner()).unwrap();
        assert!(!lane.settle(binding, read, Some(owner()), None));
        assert_eq!(lane.publication(current), None);
        lane.leave(binding);
        let read = lane.enter(binding, owner()).unwrap();
        assert!(lane.settle(
            binding,
            read,
            Some(owner()),
            Some(Source::ConfirmedUnavailable)
        ));
        assert_eq!(
            lane.publication(current),
            Some(Source::ConfirmedUnavailable)
        );
        assert_eq!(lane.publication(sibling), None);
        assert!(lane.take_rebuild(current.key, QuoteState::Deleted));
        lane.rendered(current);
        assert!(lane.unloaded(n(30)).is_none());
        assert!(lane.unloaded(n(31)).is_some());
        assert!(lane.candidates(lane.unloaded(n(31)).unwrap()).is_empty());
        lane.observe(current, QuoteState::Loaded);
        assert_eq!(lane.publication(current), None);
        let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
        let read = lane.enter(binding, owner()).unwrap();
        lane.observe(row(1, 30, 12), QuoteState::Unloaded);
        assert!(!lane.settle(
            binding,
            read,
            Some(owner()),
            Some(Source::ConfirmedUnavailable)
        ));
    }

    #[test]
    fn unrelated_first_result_never_invalidates_or_overwrites_the_displayed_quote() {
        let mut lane = Lane::new(true);
        let current = row(1, 30, 10);
        let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
        let read = lane.enter(binding, owner()).unwrap();
        let item = |reference| {
            Some(AroundItem {
                reference,
                message: Source::Ring,
            })
        };
        let response =
            AroundResponse::Items(vec![item(current.key.base), item(current.key.reference)]);
        assert!(!lane.settle_response(binding, read, Some(owner()), response));
        assert!(lane.publication(current).is_none());
        assert!(!lane.take_rebuild(current.key, QuoteState::Unloaded));
        assert!(lane.enter(binding, owner()).is_none());
        lane.leave(binding);
        assert!(lane.enter(binding, owner()).is_some());
    }

    #[test]
    fn edited_or_retired_sibling_revalidates_its_derived_preview_only() {
        for change in [Some(QuoteState::Loaded), Some(QuoteState::Deleted), None] {
            let mut lane = Lane::new(true);
            let sibling = row(1, 20, 10);
            let current = row(1, 30, 10);
            let other = row(1, 40, 10);
            lane.observe(sibling, QuoteState::Loaded);
            let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
            let next = lane.observe(other, QuoteState::Unloaded).unwrap();
            let read = lane.enter(binding, owner()).unwrap();
            let hint = Source::Quote(sibling.key.base);
            assert!(lane.settle(binding, read, Some(owner()), Some(hint)));
            assert!(lane.take_rebuild(current.key, QuoteState::Unloaded));
            lane.rendered(current);
            assert_eq!(lane.candidates(next), vec![sibling.key.base]);
            if let Some(state) = change {
                lane.observe(sibling, state);
            } else {
                lane.unmount(sibling.key.base);
            }
            assert!(!lane.take_rebuild(other.key, QuoteState::Unloaded));
            assert!(lane.take_rebuild(current.key, QuoteState::Unloaded));
            assert!(!lane.take_rebuild(current.key, QuoteState::Unloaded));
            if change == Some(QuoteState::Loaded) {
                assert_eq!(lane.publication(current), Some(hint));
                lane.rendered(current);
                assert_eq!(lane.candidates(next), vec![sibling.key.base]);
            } else {
                assert_eq!(lane.publication(current), None);
                assert!(lane.candidates(next).is_empty());
                lane.observe(current, QuoteState::Unloaded);
                assert!(lane.candidates(next).is_empty());
                assert!(lane.unloaded(current.key.base.message).is_some());
            }
        }
    }

    #[test]
    fn closing_or_leaving_without_a_second_hover_retires_all_pending_results() {
        for live in [
            None,
            Some(Owner {
                window: 12,
                ..owner()
            }),
            Some(Owner {
                workspace: [2, 5],
                ..owner()
            }),
            Some(Owner {
                channel: n(8),
                ..owner()
            }),
        ] {
            let mut lane = Lane::new(true);
            let first = row(1, 30, 10);
            let second = row(1, 31, 11);
            let left = lane.observe(first, QuoteState::Unloaded).unwrap();
            let right = lane.observe(second, QuoteState::Unloaded).unwrap();
            let a = lane.enter(left, owner()).unwrap();
            let b = lane.enter(right, owner()).unwrap();
            // The context changed after the last pointer event.
            assert!(!lane.settle(left, a, live, Some(Source::Ring)));
            // Even a return to the same channel cannot restore earlier reads.
            assert!(!lane.settle(right, b, Some(owner()), Some(Source::ConfirmedUnavailable)));
            for item in [first, second] {
                assert_eq!(lane.publication(item), None);
                assert!(!lane.take_rebuild(item.key, QuoteState::Unloaded));
            }
            let retry = lane.enter(left, owner()).unwrap();
            assert!(lane.settle(left, retry, Some(owner()), Some(Source::Ring)));
        }
    }

    #[test]
    fn cancelled_old_read_cannot_revoke_a_new_window() {
        let mut lane = Lane::new(true);
        let left = lane.observe(row(1, 30, 10), QuoteState::Unloaded).unwrap();
        let right = lane.observe(row(1, 31, 11), QuoteState::Unloaded).unwrap();
        let changed = Owner {
            window: 12,
            ..owner()
        };
        let a = lane.enter(left, owner()).unwrap();
        let b = lane.enter(right, changed).unwrap();
        assert!(!lane.settle(left, a, None, None));
        assert!(lane.settle(right, b, Some(changed), Some(Source::Ring)));
    }

    #[test]
    fn changing_window_workspace_or_channel_retires_the_previous_view() {
        for changed in [
            Owner {
                window: 11,
                ..owner()
            },
            Owner {
                workspace: [1, 3],
                ..owner()
            },
            Owner {
                channel: n(9),
                ..owner()
            },
        ] {
            let mut lane = Lane::new(true);
            let first = row(1, 30, 10);
            let mut second = row(1, 31, 11);
            second.key.base.channel = changed.channel;
            second.key.reference.channel = changed.channel;
            let left = lane.observe(first, QuoteState::Unloaded).unwrap();
            let right = lane.observe(second, QuoteState::Unloaded).unwrap();
            let a = lane.enter(left, owner()).unwrap();
            lane.leave(left);
            let b = lane.enter(right, changed).unwrap();
            assert_ne!(
                a.request.preview().view.route,
                b.request.preview().view.route
            );
            assert!(lane.settle(right, b, Some(changed), Some(Source::Ring)));
            assert!(!lane.settle(left, a, None, Some(Source::Ring)));
            assert_eq!(lane.publication(first), None);
            assert_eq!(lane.publication(second), Some(Source::Ring));
        }
    }

    #[test]
    fn overlapping_reads_in_one_channel_can_complete_in_reverse_order() {
        let mut lane = Lane::new(true);
        let first = row(1, 30, 10);
        let second = row(1, 31, 11);
        let left = lane.observe(first, QuoteState::Unloaded).unwrap();
        let right = lane.observe(second, QuoteState::Unloaded).unwrap();
        let a = lane.enter(left, owner()).unwrap();
        lane.leave(left);
        let b = lane.enter(right, owner()).unwrap();
        assert!(lane.settle(right, b, Some(owner()), Some(Source::Ring)));
        assert!(lane.settle(left, a, Some(owner()), Some(Source::Ring)));
        assert!(lane.take_rebuild(first.key, QuoteState::Unloaded));
        assert!(lane.take_rebuild(second.key, QuoteState::Unloaded));
    }

    #[test]
    fn overlapping_reads_of_one_reference_deduplicate_without_retiring_the_first() {
        let mut lane = Lane::new(true);
        let first = row(1, 30, 10);
        let second = row(1, 31, 10);
        let left = lane.observe(first, QuoteState::Unloaded).unwrap();
        let right = lane.observe(second, QuoteState::Unloaded).unwrap();
        let a = lane.enter(left, owner()).unwrap();
        lane.leave(left);
        assert!(lane.enter(right, owner()).is_none());
        assert!(lane.settle(left, a, Some(owner()), Some(Source::Ring)));
        assert!(lane.take_rebuild(first.key, QuoteState::Unloaded));
        assert!(lane.publication(second).is_none());
        lane.leave(right);
        assert!(lane.enter(right, owner()).is_some());
    }

    #[test]
    fn paint_requires_entry_and_revalidates_ownership_after_draw() {
        let mut lane = Lane::new(true);
        let current = row(1, 30, 10);
        let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
        assert!(!lane.sample_hitbox(binding, true));
        assert!(!lane.sample_hitbox(binding, true));
        assert!(!lane.sample_hitbox(binding, false));
        assert!(lane.sample_hitbox(binding, true));
        assert!(lane.hit_current(binding));
        let read = lane.enter(binding, owner()).unwrap();
        assert!(!lane.hit_current(binding));
        assert!(!lane.settle(binding, read, Some(owner()), None));
        assert!(!lane.sample_hitbox(binding, true));
        assert!(!lane.sample_hitbox(binding, false));
        assert!(lane.sample_hitbox(binding, true));
        lane.observe(row(1, 30, 11), QuoteState::Unloaded);
        assert!(!lane.hit_current(binding));
        assert!(lane.enter(binding, owner()).is_none());
    }

    #[test]
    fn exact_sibling_only_on_enter_and_before_redraw() {
        let mut lane = Lane::new(true);
        let source = row(1, 21, 10);
        let unloaded = row(1, 30, 10);
        lane.observe(source, QuoteState::Loaded);
        lane.observe(row(1, 22, 11), QuoteState::Loaded);
        lane.observe(row(1, 23, 10), QuoteState::Deleted);
        assert!(lane.unloaded(n(23)).is_none());
        let binding = lane.observe(unloaded, QuoteState::Unloaded).unwrap();
        assert_eq!(lane.candidates(binding), vec![source.key.base]);
        assert_eq!(lane.publication(unloaded), None);
        let read = lane.enter(binding, owner()).unwrap();
        assert_eq!((read.limit, read.retries), (1, 2));
        assert!(lane.enter(binding, owner()).is_none());
        let found = Source::Quote(source.key.base);
        assert!(lane.settle(binding, read, Some(owner()), Some(found)));
        assert_eq!(lane.publication(unloaded), Some(found));
        assert_eq!(lane.publication(source), None);
        for _ in 0..3 {
            lane.rendered(unloaded);
            assert_eq!(lane.publication(unloaded), Some(found));
            assert!(lane.unloaded(n(30)).is_none());
            assert!(lane.enter(binding, owner()).is_none());
        }
        lane.observe(unloaded, QuoteState::Deleted);
        assert!(lane.publication(unloaded).is_none());
        assert!(lane.unloaded(n(30)).is_none());
    }

    #[test]
    fn a_miss_retries_on_reentry_and_never_resurrects_a_replaced_quote() {
        let mut lane = Lane::new(true);
        let row = row(1, 30, 10);
        let binding = lane.observe(row, QuoteState::Unloaded).unwrap();
        let read = lane.enter(binding, owner()).unwrap();
        assert!(!lane.settle(binding, read, Some(owner()), None));
        assert!(lane.enter(binding, owner()).is_none());
        lane.leave(binding);
        let read = lane.enter(binding, owner()).unwrap();
        lane.unmount(row.key.base);
        let next = lane.observe(row, QuoteState::Unloaded).unwrap();
        assert_ne!(binding, next);
        assert!(!lane.settle(binding, read, Some(owner()), Some(Source::Ring)));
        assert_eq!(lane.publication(row), None);
        assert!(lane.enter(next, owner()).is_some());
    }

    #[test]
    fn disabled_and_stale_bindings_never_read() {
        let current = row(1, 30, 10);
        let mut lane = Lane::new(false);
        let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
        assert!(lane.enter(binding, owner()).is_none());
        let mut lane = Lane::new(true);
        let binding = lane.observe(current, QuoteState::Unloaded).unwrap();
        lane.observe(row(2, 30, 10), QuoteState::Unloaded);
        assert!(lane.enter(binding, owner()).is_none());
        assert_eq!(lane.publication(current), None);
    }
}
