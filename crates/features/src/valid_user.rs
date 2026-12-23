//! Behavior port of Vencord ValidUser (2023, Vendicated and contributors, GPL-3.0-or-later).
//! See docs/VALID_USER_CONTRACT.md for provenance and the native mention, cache and profile paths.

use crate::valid_reply::{Route, View};
use std::{collections::VecDeque, num::NonZeroU64, sync::Arc, time::Duration};

#[path = "valid_user/profile.rs"]
mod profile;
pub use profile::{Badge, ProfileFields, Projection, RawProfile, project_profile};

pub const ID: &str = "ValidUser";
pub const WAITING_CAPACITY: usize = 5;
pub const LOOKUP_PAUSE: Duration = Duration::from_millis(300);
pub const DEFAULT_BACKOFF: Duration = Duration::from_millis(1_000);

/// Inspect only the first parsed fallback text node. The adapter resolves the exact token
/// through the native user-ID decoder before admitting a lookup.
pub fn mention_token(text: &str) -> Option<&str> {
    for (opening, prefix) in text.match_indices("<@") {
        let start = opening + prefix.len();
        let start = start + usize::from(text.as_bytes().get(start) == Some(&b'!'));
        let digits = text.as_bytes()[start..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        let end = start + digits;
        if digits != 0 && text.as_bytes().get(end) == Some(&b'>') {
            return Some(&text[start..end]);
        }
    }
    None
}

/// An unresolved mention in a particular live view. A stock redraw preserves its context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mention {
    pub view: View,
    pub channel: Option<NonZeroU64>,
    pub user: NonZeroU64,
}

#[derive(Clone)]
pub struct Request(Arc<Mention>);

impl Request {
    pub fn mention(&self) -> Mention {
        *self.0
    }
}

pub enum Admission {
    Ignored,
    Cached(Mention),
    Queued,
}

pub enum Work {
    Idle,
    WakeAt(Duration),
    /// Recheck UserStore and view ownership before delegating to the authorized stock read.
    CheckCache(Request),
}

pub struct FoundUser<U> {
    pub id: NonZeroU64,
    pub record: U,
    pub raw_profile: RawProfile,
}

pub enum StockUser<U> {
    Cached,
    Found(FoundUser<U>),
    Denied,
    Unavailable,
    RateLimited { retry_after: Option<Duration> },
}

pub trait UserCache<U> {
    type Error;

    fn user_cached(&mut self, id: NonZeroU64) -> bool;
    fn store_user(&mut self, id: NonZeroU64, user: U) -> Result<(), Self::Error>;

    /// Run the stock local slot initialization for this user synchronously in the
    /// validated UI callback. Issue no profile request. An ineligible or absent
    /// slot may remain absent without error.
    fn initialize_local_profile_slot(&mut self, id: NonZeroU64) -> Result<(), Self::Error>;

    /// Reread the exact stored user. Return only set, numeric flag names, in host order.
    /// None means the user is unavailable.
    fn stored_flags(&mut self, id: NonZeroU64) -> Result<Option<Vec<String>>, Self::Error>;

    /// Apply exposed fields to an existing, currently visible profile slot.
    /// A missing slot is a successful no-op.
    fn update_existing_profile(
        &mut self,
        id: NonZeroU64,
        projection: Projection,
    ) -> Result<(), Self::Error>;

    fn redraw_mention(&mut self, mention: Mention);
}

pub struct Publication<U> {
    mention: Mention,
    loaded: Option<FoundUser<U>>,
}

/// Cache-hit path for an immediate hover. The UI supplies a freshly verified unresolved mention
/// while the plugin and its originating account, route and view remain current.
pub fn redraw_cached<U, C: UserCache<U>>(
    mention: Mention,
    current: Option<Mention>,
    cache: &mut C,
) -> bool {
    if current != Some(mention) || !cache.user_cached(mention.user) {
        return false;
    }
    cache.redraw_mention(mention);
    true
}

impl<U> Publication<U> {
    /// Apply in one authorized UI callback after releasing the queue borrow.
    pub fn publish<C: UserCache<U>>(
        self,
        current: Option<Mention>,
        cache: &mut C,
    ) -> Result<bool, C::Error> {
        let Some(user) = self.loaded else {
            return Ok(redraw_cached(self.mention, current, cache));
        };
        if current != Some(self.mention) {
            return Ok(false);
        }
        let id = self.mention.user;
        cache.store_user(id, user.record)?;
        cache.initialize_local_profile_slot(id)?;
        let Some(flags) = cache.stored_flags(id)? else {
            return Ok(false);
        };
        let projection = project_profile(user.raw_profile, flags.iter().map(String::as_str));
        cache.update_existing_profile(id, projection)?;
        cache.redraw_mention(self.mention);
        Ok(true)
    }
}

struct Queued {
    request: Request,
    retry: Option<Retry>,
}

struct Retry {
    delay: Duration,
    earliest: Duration,
}

struct Active {
    request: Request,
    phase: Phase,
}

enum Phase {
    Reading { current: bool },
    Backoff { until: Duration },
}

pub struct Lookups {
    enabled: bool,
    route: Option<Route>,
    waiting: VecDeque<Queued>,
    active: Option<Active>,
    ready_at: Duration,
    // One account-scoped floor covers discarded retries without retaining their user IDs.
    retained_backoff: Option<(NonZeroU64, Duration)>,
}

impl Lookups {
    pub fn start(enabled_at_startup: bool) -> Self {
        Self {
            enabled: enabled_at_startup,
            route: None,
            waiting: VecDeque::new(),
            active: None,
            ready_at: Duration::ZERO,
            retained_backoff: None,
        }
    }

    pub fn bind_route(&mut self, route: Option<Route>) {
        if self.route != route {
            self.release_where(|_| true);
            if let Some(route) = route
                && self
                    .retained_backoff
                    .is_some_and(|(account, _)| account != route.account_session)
            {
                self.retained_backoff = None;
            }
            self.route = route;
        }
    }

    pub fn release_view(&mut self, view: View) {
        self.release_where(|mention| mention.view == view);
    }

    pub fn stop(&mut self) {
        self.enabled = false;
        self.bind_route(None);
        self.retained_backoff = None;
    }

    fn release_where(&mut self, matches: impl Fn(Mention) -> bool) {
        let mut discarded_until = Duration::ZERO;
        self.waiting.retain(|entry| {
            let removed = matches(entry.request.mention());
            if removed && let Some(retry) = &entry.retry {
                discarded_until = discarded_until.max(retry.earliest);
            }
            !removed
        });
        if let Some(active) = &mut self.active
            && matches(active.request.mention())
        {
            match &mut active.phase {
                // Keep the serial slot until the host reports settlement or confirmed cancellation.
                Phase::Reading { current } => *current = false,
                Phase::Backoff { until } => {
                    discarded_until = discarded_until.max(*until);
                    self.active = None;
                }
            }
        }
        if let Some(route) = self.route
            && discarded_until > Duration::ZERO
        {
            self.retain_backoff(route.account_session, discarded_until);
        }
    }

    /// Check startup activation and the current route before decoding a hover target.
    pub fn accepts_hover(&self, view: View) -> bool {
        self.enabled && self.route == Some(view.route)
    }

    pub fn hover(
        &mut self,
        mention: Mention,
        user_cached: impl FnOnce(NonZeroU64) -> bool,
    ) -> Admission {
        if !self.accepts_hover(mention.view) || self.pending(mention.user) {
            return Admission::Ignored;
        }
        if user_cached(mention.user) {
            return Admission::Cached(mention);
        }
        self.prepend(mention, None);
        Admission::Queued
    }

    fn pending(&self, user: NonZeroU64) -> bool {
        self.active.as_ref().is_some_and(|active| {
            // A retired view loses publication eligibility, but its same-account read
            // still reserves the user until settlement.
            active.request.0.user == user
                && self.route.is_some_and(|route| {
                    active.request.0.view.route.account_session == route.account_session
                })
        }) || self
            .waiting
            .iter()
            .any(|entry| entry.request.0.user == user)
    }

    fn prepend(&mut self, mention: Mention, retry: Option<Retry>) {
        if self.waiting.len() == WAITING_CAPACITY
            && let Some(evicted) = self.waiting.pop_back()
            && let Some(retry) = evicted.retry
        {
            self.retain_backoff(evicted.request.0.view.route.account_session, retry.earliest);
        }
        self.waiting.push_front(Queued {
            request: Request(Arc::new(mention)),
            retry,
        });
    }

    fn retain_backoff(&mut self, account: NonZeroU64, until: Duration) {
        if self
            .retained_backoff
            .is_none_or(|(owner, existing)| owner != account || until > existing)
        {
            self.retained_backoff = Some((account, until));
        }
    }

    /// Drive on a hover, read completion or scheduled wake with the shared monotonic clock.
    /// A WakeAt is a deadline for the caller's event scheduler.
    pub fn advance(&mut self, now: Duration) -> Work {
        if self.retained_backoff.is_some_and(|(_, until)| until <= now) {
            self.retained_backoff = None;
        }
        let retained_until = self
            .retained_backoff
            .map_or(Duration::ZERO, |(_, until)| until);
        if let Some(active) = &mut self.active {
            return match active.phase {
                Phase::Reading { .. } => Work::Idle,
                Phase::Backoff { until } if now < until.max(retained_until) => {
                    Work::WakeAt(until.max(retained_until))
                }
                Phase::Backoff { .. } => {
                    active.phase = Phase::Reading { current: true };
                    Work::CheckCache(active.request.clone())
                }
            };
        }

        let ready_at = self.ready_at.max(retained_until);
        if now < ready_at {
            return self
                .waiting
                .front()
                .map_or(Work::Idle, |_| Work::WakeAt(ready_at));
        }
        let Some(Queued { request, retry }) = self.waiting.pop_front() else {
            return Work::Idle;
        };
        let until = retry.map_or(now, |retry| now.saturating_add(retry.delay));
        let (phase, work) = if until > now {
            (Phase::Backoff { until }, Work::WakeAt(until))
        } else {
            (
                Phase::Reading { current: true },
                Work::CheckCache(request.clone()),
            )
        };
        self.active = Some(Active { request, phase });
        work
    }

    pub fn complete<U>(
        &mut self,
        request: &Request,
        result: StockUser<U>,
        now: Duration,
    ) -> Option<Publication<U>> {
        let Some(Active {
            request: active,
            phase: Phase::Reading { current },
        }) = &self.active
        else {
            return None;
        };
        if !Arc::ptr_eq(&active.0, &request.0) {
            return None;
        }
        let current = *current;
        self.active = None;
        self.ready_at = now.saturating_add(LOOKUP_PAUSE);
        let mention = request.mention();
        if let StockUser::RateLimited { retry_after } = result {
            let delay = retry_after.unwrap_or(DEFAULT_BACKOFF);
            let earliest = self.ready_at.saturating_add(delay);
            let account = mention.view.route.account_session;
            if current {
                // The retry holds the ID while queued. An eviction leaves a deadline for the
                // account, so ordinary waiters keep their bounded latest-first queue.
                self.prepend(mention, Some(Retry { delay, earliest }));
            } else if self.enabled
                && self
                    .route
                    .is_none_or(|route| route.account_session == account)
            {
                self.retain_backoff(account, earliest);
            }
            return None;
        }
        if !current {
            return None;
        }
        match result {
            StockUser::Cached => Some(Publication {
                mention,
                loaded: None,
            }),
            StockUser::Found(user) if user.id == mention.user => Some(Publication {
                mention,
                loaded: Some(user),
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "valid_user/tests.rs"]
mod tests;
