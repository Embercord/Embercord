//! UI-lane bridge for ValidReply's stock unloaded-quote workflow.
//! The caller supplies authoritative row and route facts and an approved read and cache adapter.

use embercord_features::valid_reply::{
    AROUND_LIMIT, HOST_RETRIES, Lookups, Reference, ReplyCache, Request, Route, StockReply,
    UnloadedPreview, View,
};

#[cfg(target_arch = "x86_64")]
pub(crate) mod cache;
#[cfg(target_arch = "x86_64")]
pub(crate) mod render;
#[cfg(target_arch = "x86_64")]
mod lane;
#[cfg(target_arch = "x86_64")]
pub(crate) mod native;
#[cfg(target_arch = "x86_64")]
mod quote;

pub(crate) struct AroundRead {
    pub request: Request,
    pub limit: u8,
    pub retries: u8,
}

pub(crate) struct AroundItem<M> {
    pub reference: Reference,
    pub message: M,
}

pub(crate) enum AroundResponse<M> {
    /// An absent or unreadable item keeps its position in the response.
    Items(Vec<Option<AroundItem<M>>>),
    /// A separate stock confirmation scoped to this reference's preview.
    ConfirmedUnavailable(Reference),
    Denied,
    Unavailable,
}

pub(crate) struct DesktopReply {
    lookups: Lookups,
}

impl DesktopReply {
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

    /// The hover owner supplies Some only for a trusted stock unloaded quote.
    /// The read adapter keeps the reservation with its result and posts completion to the UI
    /// event loop, including Unavailable for confirmed cancellation after navigation.
    /// Return an error if it cannot start the read.
    pub fn hover<E>(
        &mut self,
        unloaded: Option<UnloadedPreview>,
        start_read: impl FnOnce(AroundRead) -> Result<(), E>,
    ) -> Result<bool, E> {
        let Some(request) = unloaded.and_then(|preview| self.lookups.hover(preview)) else {
            return Ok(false);
        };
        let started = start_read(AroundRead {
            request: request.clone(),
            limit: AROUND_LIMIT,
            retries: HOST_RETRIES,
        });
        if started.is_err() {
            self.lookups.cancel(&request);
        }
        started.map(|()| true)
    }

    /// Settle once on the same UI lane as route and view lifecycle events. Resolve the current
    /// unloaded row afresh from its owner before any cache write.
    pub fn complete<M, C: ReplyCache<M>>(
        &mut self,
        request: &Request,
        response: AroundResponse<M>,
        current_unloaded: impl FnOnce(View) -> Option<UnloadedPreview>,
        cache: &mut C,
    ) -> Result<bool, C::Error> {
        let result = match response {
            AroundResponse::Items(items) => match items.into_iter().next().flatten() {
                Some(AroundItem { reference, message }) => StockReply::Found { reference, message },
                None => StockReply::Empty,
            },
            AroundResponse::ConfirmedUnavailable(reference) => {
                StockReply::ConfirmedUnavailable { reference }
            }
            AroundResponse::Denied => StockReply::Denied,
            AroundResponse::Unavailable => StockReply::Unavailable,
        };
        let Some(publication) = self.lookups.complete(request, result) else {
            return Ok(false);
        };
        publication.publish(current_unloaded(request.preview().view), cache)
    }
}

#[cfg(test)]
mod tests;
