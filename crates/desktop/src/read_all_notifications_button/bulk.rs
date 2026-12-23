//! Phoenix's stock channel acknowledgement projection for Read All.

use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store::{BorrowedArcRef, CachedChannel, Lease},
    native_entities::RawContext,
    reference_scan::ReferenceScan,
};
use embercord_features::read_all_notifications_button::{BulkAck, CHANNEL_READ_STATE, Context};
use std::{collections::BTreeSet, ffi::c_void, mem::MaybeUninit, num::NonZeroU64};

mod locate;
mod submit;

#[repr(C)]
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct ChannelMessage {
    channel: u64,
    message: u64,
}

// Current Phoenix native Vec with an owned allocation and 16-byte plain elements.
#[repr(C)]
struct NativePairs {
    capacity: usize,
    data: *const ChannelMessage,
    len: usize,
}

type Project = unsafe extern "C" fn(*mut NativePairs, *const c_void, *const NonZeroU64, usize);
type DropPairs = unsafe extern "C" fn(*mut NativePairs);
crate::fn_ptr_addr!(Project, project_addr);
crate::fn_ptr_addr!(DropPairs, drop_pairs_addr);

struct OwnedPairs {
    value: NativePairs,
    drop_pairs: DropPairs,
}

impl Drop for OwnedPairs {
    fn drop(&mut self) {
        // The value was initialized by Phoenix, which also owns its allocator.
        unsafe { (self.drop_pairs)(&raw mut self.value) };
    }
}

pub(crate) struct PreparedBatch {
    channels: Vec<NonZeroU64>,
}

impl PreparedBatch {
    pub(crate) fn channels(&self) -> &[NonZeroU64] {
        &self.channels
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StockReadAction {
    #[serde(with = "project_addr")]
    project: Project,
    #[serde(with = "drop_pairs_addr")]
    drop_pairs: DropPairs,
    owner: submit::Owner,
    #[cfg(not(feature = "native-development-hooks"))]
    scheduler: submit::Scheduler,
}

impl StockReadAction {
    /// Validate the read-only projection and its stock action callers. This calls no host code.
    pub(crate) fn locate(scan: &ReferenceScan<'_, '_>) -> Option<Self> {
        let locations = locate::channel_action(scan)?;
        Some(Self {
            // These are the exact projection and paired vector cleanup from the stock caller.
            project: unsafe { std::mem::transmute::<usize, Project>(locations.project) },
            drop_pairs: unsafe { std::mem::transmute::<usize, DropPairs>(locations.drop_pairs) },
            owner: submit::Owner::new(&locations),
            #[cfg(not(feature = "native-development-hooks"))]
            scheduler: submit::Scheduler::new(&locations),
        })
    }

    /// # Safety
    /// `context` is the current live Workspace on the UI thread, and `arc` is a
    /// retained Store from that Workspace. The caller has released its cache lease.
    pub(crate) unsafe fn owns_context(
        &self,
        context: *mut RawContext,
        arc: &BorrowedArcRef<'_>,
    ) -> bool {
        unsafe { self.owner.current(context, arc) }.is_some()
    }

    /// # Safety
    /// This is the enabled button's current Workspace on the UI thread. The caller
    /// has just checked the account and generation and finished its cache lease.
    /// `arc` retains the Store from that same Workspace. A true result means
    /// Phoenix accepted the async action for execution.
    #[cfg(not(feature = "native-development-hooks"))]
    pub(crate) unsafe fn submit(
        &self,
        context: *mut RawContext,
        arc: &BorrowedArcRef<'_>,
        batch: PreparedBatch,
    ) -> bool {
        let Some(owner) = (unsafe { self.owner.current(context, arc) }) else {
            return false;
        };
        unsafe { self.scheduler.enqueue(owner, arc, batch) }
    }

    /// Validate one complete collection against the stock channel projection. A native
    /// concrete pair must agree with the captured last message even when Phoenix's
    /// reread is newer. Stock omits channels whose captured last message is null.
    /// A disagreement refuses the complete batch before it can reach a native action.
    ///
    /// The caller checks the authenticated account and registration against this same
    /// clean cache lease. Only owned channel IDs may leave this check.
    pub(crate) fn capture(&self, lease: &Lease<'_>, request: &BulkAck) -> Option<PreparedBatch> {
        let (channels, expected) = captured_channels(request)?;
        if !channels.iter().all(|channel| {
            matches!(
                lease.cached_channel(channel.get()),
                Some(CachedChannel::Cached { id, guild: Some(_) }) if id == channel.get()
            )
        }) {
            return None;
        }

        let mut output = MaybeUninit::<NativePairs>::uninit();
        // Stock uses exactly this State base under a shared Store guard and writes an owned
        // Vec. It neither mutates the Store nor retains its State or the input slice.
        let native = unsafe {
            (self.project)(
                output.as_mut_ptr(),
                lease.source_state(),
                channels.as_ptr(),
                channels.len(),
            );
            OwnedPairs {
                value: output.assume_init(),
                drop_pairs: self.drop_pairs,
            }
        };
        // The constructor and checked drop agree about the allocation and length.
        let pairs = &native.value;
        if pairs.len > pairs.capacity || pairs.len != expected.len() {
            return None;
        }
        if pairs.len != 0 {
            if pairs.data.is_null() || !pairs.data.is_aligned() {
                return None;
            }
            let actual = unsafe { std::slice::from_raw_parts(pairs.data, pairs.len) };
            if !matches_projection(&expected, actual) {
                return None;
            }
        }

        Some(PreparedBatch { channels })
    }
}

fn captured_channels(request: &BulkAck) -> Option<(Vec<NonZeroU64>, BTreeSet<ChannelMessage>)> {
    if request.context != Context::App {
        return None;
    }
    let mut channels = Vec::new();
    channels.try_reserve_exact(request.channels.len()).ok()?;
    let mut expected = BTreeSet::new();
    for ack in &request.channels {
        if ack.read_state_type != CHANNEL_READ_STATE {
            return None;
        }
        channels.push(ack.channel_id);
        if let Some(message) = ack.message_id {
            expected.insert(ChannelMessage {
                channel: ack.channel_id.get(),
                message: message.get(),
            });
        }
    }
    Some((channels, expected))
}

fn matches_projection(expected: &BTreeSet<ChannelMessage>, actual: &[ChannelMessage]) -> bool {
    expected.len() == actual.len() && actual.iter().copied().collect::<BTreeSet<_>>() == *expected
}

#[cfg(test)]
mod tests;
