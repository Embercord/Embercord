//! Single-image modal sizing from Vencord DynamicImageModalAPI (2024
//! Vendicated and contributors, GPL-3.0-or-later).
//! The native adapter owns each verified parent, viewer, and media resource.

use std::{num::NonZeroU32, sync::Arc};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Dimensions {
    pub(crate) width: NonZeroU32,
    pub(crate) height: NonZeroU32,
}

impl Dimensions {
    pub(crate) fn new(width: u32, height: u32) -> Option<Self> {
        Some(Self {
            width: NonZeroU32::new(width)?,
            height: NonZeroU32::new(height)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RequestedSize {
    Width(NonZeroU32),
    Height(NonZeroU32),
    Exact(Dimensions),
}

impl RequestedSize {
    pub(crate) fn new(width: Option<u32>, height: Option<u32>) -> Option<Self> {
        match (
            width.and_then(NonZeroU32::new),
            height.and_then(NonZeroU32::new),
        ) {
            (Some(width), Some(height)) => Some(Self::Exact(Dimensions { width, height })),
            (Some(width), None) => Some(Self::Width(width)),
            (None, Some(height)) => Some(Self::Height(height)),
            (None, None) => None,
        }
    }

    fn resolve(self, intrinsic: Dimensions) -> Option<Dimensions> {
        match self {
            Self::Width(width) => Some(Dimensions {
                width,
                height: proportional(width, intrinsic.height, intrinsic.width)?,
            }),
            Self::Height(height) => Some(Dimensions {
                width: proportional(height, intrinsic.width, intrinsic.height)?,
                height,
            }),
            Self::Exact(size) => Some(size),
        }
    }
}

fn proportional(
    fixed: NonZeroU32,
    intrinsic_other: NonZeroU32,
    intrinsic_fixed: NonZeroU32,
) -> Option<NonZeroU32> {
    let numerator = u64::from(fixed.get()) * u64::from(intrinsic_other.get());
    let denominator = u64::from(intrinsic_fixed.get());
    // Round to the nearest whole pixel while keeping a nonempty image.
    let pixels = ((numerator + denominator / 2) / denominator).max(1);
    NonZeroU32::new(u32::try_from(pixels).ok()?)
}

pub(crate) struct ImageItem<T> {
    pub(crate) source: T,
    pub(crate) original: Option<T>,
    pub(crate) size: RequestedSize,
}

impl<T> ImageItem<T> {
    pub(crate) fn original_source(&self) -> &T {
        self.original.as_ref().unwrap_or(&self.source)
    }
}

/// A verified native parent mount generation. Scope each service to one Window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Parent {
    pub(crate) window: u64,
    pub(crate) generation: u64,
}

impl Parent {
    pub(crate) fn follows(self, last: Option<Self>) -> bool {
        self.window != 0
            && self.generation != 0
            && last
                .is_none_or(|last| self.window == last.window && self.generation > last.generation)
    }
}

/// A child retains its own identity, even after its service is dropped.
#[derive(Clone, Debug)]
pub(crate) struct Ticket(Arc<()>);

impl PartialEq for Ticket {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Ticket {}

pub(crate) struct OpenImage<T> {
    pub(crate) ticket: Ticket,
    pub(crate) image: ImageItem<T>,
    pub(crate) replaces: Option<Ticket>,
}

struct ActiveImage {
    ticket: Ticket,
    pending_size: Option<RequestedSize>,
}

#[derive(Default)]
pub(crate) struct DynamicImageModal {
    last_parent: Option<Parent>,
    mounted: bool,
    current: Option<ActiveImage>,
}

impl DynamicImageModal {
    fn mounted_parent(&self) -> Option<Parent> {
        self.last_parent.filter(|_| self.mounted)
    }

    pub(crate) fn can_mount_parent(&self, parent: Parent) -> bool {
        parent.follows(self.last_parent)
    }

    /// Returns the exact child to dismiss if a fresh parent replaces it.
    pub(crate) fn mount_parent(&mut self, parent: Parent) -> Option<Ticket> {
        if !self.can_mount_parent(parent) {
            return None;
        }
        self.last_parent = Some(parent);
        self.mounted = true;
        self.current.take().map(|active| active.ticket)
    }

    /// Ignore stale parent unmount notifications.
    pub(crate) fn unmount_parent(&mut self, parent: Parent) -> Option<Ticket> {
        if self.mounted_parent() != Some(parent) {
            return None;
        }
        self.mounted = false;
        self.current.take().map(|active| active.ticket)
    }

    /// Transfer the owned media to the native viewer while tracking only
    /// its lifetime and pending dimensions here.
    pub(crate) fn open<T>(&mut self, parent: Parent, image: ImageItem<T>) -> Option<OpenImage<T>> {
        if self.mounted_parent() != Some(parent) {
            return None;
        }
        let ticket = Ticket(Arc::new(()));
        let pending_size = match image.size {
            RequestedSize::Exact(_) => None,
            partial => Some(partial),
        };
        let replaces = self.current.replace(ActiveImage {
            ticket: ticket.clone(),
            pending_size,
        });
        Some(OpenImage {
            ticket,
            image,
            replaces: replaces.map(|active| active.ticket),
        })
    }

    /// Publish the first valid intrinsic resolution for the current owned
    /// image. An explicit size is already available in the opening request.
    pub(crate) fn image_ready(
        &mut self,
        ticket: &Ticket,
        intrinsic: Dimensions,
    ) -> Option<Dimensions> {
        let current = self
            .current
            .as_mut()
            .filter(|current| &current.ticket == ticket)?;
        let size = current.pending_size?.resolve(intrinsic)?;
        current.pending_size = None;
        Some(size)
    }

    /// Acknowledge native dismissal and return the still-mounted opener.
    pub(crate) fn image_closed(&mut self, ticket: &Ticket) -> Option<Parent> {
        if &self.current.as_ref()?.ticket != ticket {
            return None;
        }
        self.current = None;
        self.mounted_parent()
    }
}

#[cfg(test)]
#[path = "dynamic_image_modal/tests.rs"]
mod tests;
