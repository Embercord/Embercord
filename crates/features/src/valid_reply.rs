//! Behavior port of Vencord ValidReply (2024, Vendicated and contributors, GPL-3.0-or-later).
//! See docs/VALID_REPLY_CONTRACT.md for provenance and the reference-cache boundary.

use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc};

pub const ID: &str = "ValidReply";
pub const AROUND_LIMIT: u8 = 1;
pub const HOST_RETRIES: u8 = 2;

/// Generations issued by the authenticated account and native route owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub account_session: NonZeroU64,
    pub route_generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    pub route: Route,
    pub generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference {
    pub channel: NonZeroU64,
    pub message: NonZeroU64,
}

/// Construct only from the actual stock unloaded quote and its current reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnloadedPreview {
    pub view: View,
    pub reference: Reference,
}

#[derive(Clone)]
pub struct Request(Arc<UnloadedPreview>);

impl Request {
    pub fn preview(&self) -> UnloadedPreview {
        *self.0
    }

    pub fn reference(&self) -> Reference {
        self.0.reference
    }
}

/// The adapter reads only the first item for a host-approved message result.
pub enum StockReply<M> {
    Found {
        reference: Reference,
        message: M,
    },
    /// The approved stock read confirmed this exact reference as unavailable.
    /// Keep denied, empty, neighboring and transport results and delete feed events outside it.
    ConfirmedUnavailable {
        reference: Reference,
    },
    Empty,
    Denied,
    Unavailable,
}

pub trait ReplyCache<M> {
    type Error;

    fn store_loaded(&mut self, reference: Reference, message: M) -> Result<(), Self::Error>;

    /// Write only the reference-cache state used by the stock quote. Return true after committing
    /// that state. Providers with no validated cache transition leave the preview unchanged.
    fn store_unavailable_preview(&mut self, _reference: Reference) -> Result<bool, Self::Error> {
        Ok(false)
    }
    fn redraw_preview(&mut self, preview: UnloadedPreview);
}

pub struct Publication<M> {
    preview: UnloadedPreview,
    update: PreviewUpdate<M>,
}

enum PreviewUpdate<M> {
    Loaded(M),
    Unavailable,
}

impl<M> Publication<M> {
    /// Apply on the UI owner after the registry borrow ends. Supply a freshly validated unloaded
    /// preview only while the activation and originating view are current.
    pub fn publish<C: ReplyCache<M>>(
        self,
        current: Option<UnloadedPreview>,
        cache: &mut C,
    ) -> Result<bool, C::Error> {
        if current != Some(self.preview) {
            return Ok(false);
        }
        match self.update {
            PreviewUpdate::Loaded(message) => {
                cache.store_loaded(self.preview.reference, message)?
            }
            PreviewUpdate::Unavailable => {
                if !cache.store_unavailable_preview(self.preview.reference)? {
                    return Ok(false);
                }
            }
        }
        cache.redraw_preview(self.preview);
        Ok(true)
    }
}

pub struct Lookups {
    active: bool,
    route: Option<Route>,
    pending: BTreeMap<NonZeroU64, Pending>,
}

struct Pending {
    request: Request,
    can_publish: bool,
}

impl Lookups {
    pub fn start(enabled_at_startup: bool) -> Self {
        Self {
            active: enabled_at_startup,
            route: None,
            pending: BTreeMap::new(),
        }
    }

    /// Retire the old route's publication eligibility. Same-account reads continue to
    /// reserve their message IDs until settlement, including after closing a route.
    pub fn bind_route(&mut self, route: Option<Route>) {
        if self.route != route {
            self.pending.retain(|_, pending| {
                pending.can_publish = false;
                route.is_none_or(|next| {
                    next.account_session == pending.request.preview().view.route.account_session
                })
            });
            self.route = route;
        }
    }

    pub fn release_view(&mut self, view: View) {
        for pending in self
            .pending
            .values_mut()
            .filter(|pending| pending.request.preview().view == view)
        {
            pending.can_publish = false;
        }
    }

    pub fn stop(&mut self) {
        self.active = false;
        self.route = None;
        self.pending.clear();
    }

    /// Admits only unloaded-preview hover. The source deduplicates on the message ID alone.
    /// After reserving, the adapter may initiate the ordinary approved read outside the registry.
    pub fn hover(&mut self, preview: UnloadedPreview) -> Option<Request> {
        if !self.active || self.route != Some(preview.view.route) {
            return None;
        }
        let std::collections::btree_map::Entry::Vacant(slot) =
            self.pending.entry(preview.reference.message)
        else {
            return None;
        };
        let request = Request(Arc::new(preview));
        slot.insert(Pending {
            request: request.clone(),
            can_publish: true,
        });
        Some(request)
    }

    /// Release a refused read start or a confirmed cancellation.
    pub fn cancel(&mut self, request: &Request) -> bool {
        self.take_pending(request).is_some()
    }

    fn take_pending(&mut self, request: &Request) -> Option<Pending> {
        let std::collections::btree_map::Entry::Occupied(slot) =
            self.pending.entry(request.reference().message)
        else {
            return None;
        };
        if !Arc::ptr_eq(&slot.get().request.0, &request.0) {
            return None;
        }
        Some(slot.remove())
    }

    /// Both loaded and stock-confirmed unavailable must match the pending reference.
    /// The unavailable branch has only a preview-cache effect. Vencord's neighbor-based deletion
    /// inference and message-delete feed dispatch are outside this transition.
    pub fn complete<M>(
        &mut self,
        request: &Request,
        reply: StockReply<M>,
    ) -> Option<Publication<M>> {
        if !self.take_pending(request)?.can_publish {
            return None;
        }
        let update = match reply {
            StockReply::Found { reference, message } if reference == request.reference() => {
                PreviewUpdate::Loaded(message)
            }
            StockReply::ConfirmedUnavailable { reference } if reference == request.reference() => {
                PreviewUpdate::Unavailable
            }
            _ => return None,
        };
        Some(Publication {
            preview: request.preview(),
            update,
        })
    }
}

#[cfg(test)]
#[path = "valid_reply/tests.rs"]
mod tests;
