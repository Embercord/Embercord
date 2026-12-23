//! UI-lane bridge for ValidUser's unresolved mention workflow.
//! The caller owns native mention decoding, current-view evidence, and the approved read/cache path.

use embercord_features::{
    valid_reply::{Route, View},
    valid_user::{
        Admission, Lookups, Mention, Request, StockUser, UserCache, Work, mention_token,
        redraw_cached,
    },
};
use std::{num::NonZeroU64, time::Duration};

pub(crate) struct FallbackMention<'a> {
    pub view: View,
    pub channel: Option<NonZeroU64>,
    pub first_text: Option<&'a str>,
}

pub(crate) struct DesktopUser {
    lookups: Lookups,
}

impl DesktopUser {
    pub fn new(enabled_at_startup: bool) -> Self {
        Self {
            lookups: Lookups::start(enabled_at_startup),
        }
    }

    pub fn bind_route(&mut self, route: Option<Route>) {
        self.lookups.bind_route(route);
    }

    pub fn release_view(&mut self, view: View) {
        self.lookups.release_view(view);
    }

    pub fn stop(&mut self) {
        self.lookups.stop();
    }

    /// For an authenticated unresolved fallback hover, supply text only if the
    /// first parsed child carries it. Decode the first token with the host's local ID decoder.
    pub fn hover_fallback<U, C: UserCache<U>>(
        &mut self,
        fallback: FallbackMention<'_>,
        decode_user_id: impl FnOnce(&str) -> Option<NonZeroU64>,
        current_unresolved: impl FnOnce(View) -> Option<Mention>,
        cache: &mut C,
    ) -> bool {
        if !self.lookups.accepts_hover(fallback.view) {
            return false;
        }
        let Some(user) = fallback
            .first_text
            .and_then(mention_token)
            .and_then(decode_user_id)
        else {
            return false;
        };
        self.hover(
            Some(Mention {
                view: fallback.view,
                channel: fallback.channel,
                user,
            }),
            current_unresolved,
            cache,
        )
    }

    /// The hover owner supplies Some for a trusted unresolved mention with its original context.
    /// Returns true for an admitted lookup or a stock redraw from the cache.
    pub fn hover<U, C: UserCache<U>>(
        &mut self,
        unresolved: Option<Mention>,
        current_unresolved: impl FnOnce(View) -> Option<Mention>,
        cache: &mut C,
    ) -> bool {
        let Some(mention) = unresolved else {
            return false;
        };
        match self.lookups.hover(mention, |id| cache.user_cached(id)) {
            Admission::Queued => true,
            Admission::Cached(cached) => {
                redraw_cached(cached, current_unresolved(cached.view), cache)
            }
            Admission::Ignored => false,
        }
    }

    /// Drive after hover, lifecycle changes, read settlement or an already scheduled wake.
    /// Some(deadline) delegates the next wake to the caller's monotonic event scheduler.
    /// The approved read adapter uses the request's user ID and returns true when it accepts the
    /// read. The reservation carries local mention context through UI-lane completion or cancellation.
    pub fn drive<U, C: UserCache<U>>(
        &mut self,
        now: Duration,
        mut current_unresolved: impl FnMut(View) -> Option<Mention>,
        cache: &mut C,
        mut start_read: impl FnMut(Request) -> bool,
    ) -> Result<Option<Duration>, C::Error> {
        loop {
            let request = match self.lookups.advance(now) {
                Work::Idle => return Ok(None),
                Work::WakeAt(deadline) => return Ok(Some(deadline)),
                Work::CheckCache(request) => request,
            };
            let mention = request.mention();
            let result = if current_unresolved(mention.view) != Some(mention) {
                StockUser::Unavailable
            } else if cache.user_cached(mention.user) {
                StockUser::Cached
            } else if start_read(request.clone()) {
                return Ok(None);
            } else {
                StockUser::Unavailable
            };
            self.complete(&request, result, now, &mut current_unresolved, cache)?;
        }
    }

    /// Settle on the same UI lane as route and view lifecycle events, then re-read the live
    /// unresolved mention before publishing. The caller drives the queue again after settlement.
    pub fn complete<U, C: UserCache<U>>(
        &mut self,
        request: &Request,
        result: StockUser<U>,
        now: Duration,
        current_unresolved: impl FnOnce(View) -> Option<Mention>,
        cache: &mut C,
    ) -> Result<bool, C::Error> {
        let Some(publication) = self.lookups.complete(request, result, now) else {
            return Ok(false);
        };
        publication.publish(current_unresolved(request.mention().view), cache)
    }
}

#[cfg(test)]
mod tests;
