//! Read-only reply projection for the current Phoenix Message and scoped Store.

use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

use embercord_features::valid_reply::Reference;

use crate::{
    message_actions::official_store::{CachedChannel, Lease, MessageState, messages},
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};

const MESSAGE_ID: usize = 0x1e8;
const CHANNEL_ID: usize = 0x1f0;
const REPLY_STATE: usize = 0x60;
const MESSAGE_REFERENCE: usize = 0x218;
const MESSAGE_KIND: usize = 0x2ab;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QuoteState {
    Unloaded,
    Loaded,
    Deleted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Quote {
    pub reference: Reference,
    pub state: QuoteState,
}

/// Constrains the layout to the stock quote renderer and exact canonical Store member.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Projection(());

pub(super) fn renderer(scan: &ReferenceScan<'_, '_>) -> Option<usize> {
    // The fallback receives the current State, original Message and local Option<Message>.
    let mut candidates = scan
        .find_bytes_iter(b"\x48\x8d\x7d\xb0\x48\x89\xf9\x4c\x89\xe2\x49\x89\xf0\xe8")
        .filter_map(|site| {
            let start = scan.function_containing(site)?;
            (start.checked_add(0x5a)? == site).then_some(start)
        });
    candidates.next().filter(|_| candidates.next().is_none())
}

impl Projection {
    #[cfg(test)]
    pub(super) fn synthetic() -> Self {
        Self(())
    }

    pub(crate) fn locate(
        scan: &ReferenceScan<'_, '_>,
        messages: &messages::Metadata,
    ) -> Option<Self> {
        let renderer = renderer(scan)?;
        pinned(
            scan,
            renderer,
            0x1405,
            "98d4aad148d65db1a952f0defc9046f110c5c3bebb1916a464737e9a2c659d8c",
        )?;
        let fallback = pinned_call(
            scan,
            renderer,
            0x67,
            0x137,
            "91285d0b9f0db18620e96cc98100419b04292503d9a98f20531cb6d581c252b8",
        )?;
        pinned_call(
            scan,
            renderer,
            0x108,
            0x73,
            "1a03b6091be10f2c6b6b5b93b71d6c6e835c2a33ca26aa1e6ae722d6b9c0e657",
        )?;
        pinned_call(
            scan,
            renderer,
            0x12d,
            0xc1,
            "93429d5a86c4e8aa5c411f07c2f7804a4840f91daf30bd7bb4f30571ea86b71d",
        )?;
        // The native fallback borrows the exact same immutable Store member. Its two
        // Message clones and owned loaded-arm constructor belong to the stock render.
        if (messages.bytes, messages.message_id, messages.channel_id)
            != (0x2b0, MESSAGE_ID, CHANNEL_ID)
            || call(scan, fallback, 0x8e)? != messages.lookup
            || call(scan, fallback, 0xac)? != messages.clone
            || call(scan, fallback, 0xb9)? != messages.clone
        {
            return None;
        }
        pinned_call(
            scan,
            fallback,
            0xc3,
            0x6a,
            "dffcea4c7afc19605459b91179cc1c89194c3b861dfcbdca0171bec71b1dde1f",
        )?;

        // The selector's two negative niches are jump-table indexes 0 (unloaded) and
        // 1 (deleted). Its owned loaded path uses index 2. Verify the table and both
        // distinct label keys, which lie outside the pinned executable bodies.
        let table = rip_lea(scan, renderer.checked_add(0x1aa)?)?;
        for (index, arm) in [0x5fa, 0x79a, 0x665, 0x722].into_iter().enumerate() {
            let slot = table.checked_add(index * 4)?;
            let relative = i32::from_le_bytes(scan.read(slot, 4)?.try_into().ok()?);
            if table.checked_add_signed(relative as isize)? != renderer.checked_add(arm)? {
                return None;
            }
        }
        for (offset, key) in [
            (0x63c, b"REPLY_QUOTE_MESSAGE_NOT_LOADED".as_slice()),
            (0x7dc, b"REPLY_QUOTE_MESSAGE_DELETED".as_slice()),
        ] {
            let text = rip_lea(scan, renderer.checked_add(offset)?)?;
            if scan.read(text, key.len())? != key {
                return None;
            }
        }
        Some(Self(()))
    }

    /// Project the original Message before Phoenix's temporary positive cache substitution.
    /// The hover owner independently proves the current native quote and actual UI branch.
    ///
    /// # Safety
    /// `message` must be a live, initialized Message from this profile, borrowed on the UI
    /// lane for the entire call. Its native reference shares that borrow.
    pub(crate) unsafe fn inspect_original(
        &self,
        message: *const u8,
        base: Reference,
    ) -> Option<Quote> {
        if message.is_null()
            || unsafe { identity(message) } != Some(base)
            || (unsafe { message.add(MESSAGE_KIND).read() } | 4) != 0x17
        {
            return None;
        }
        let reference = unsafe {
            message
                .add(MESSAGE_REFERENCE)
                .cast::<*const u8>()
                .read_unaligned()
        };
        if reference.is_null()
            || (unsafe { reference.add(0x60).read() } == 1
                && unsafe { reference.add(0x61).read() } != 0)
            || unsafe { reference.cast::<u32>().read_unaligned() } != 1
        {
            return None;
        }
        let reference = Reference {
            channel: match unsafe { reference.add(0x10).read() } {
                0 => base.channel,
                1 => unsafe { snowflake(reference, 0x18) }?,
                _ => return None,
            },
            message: unsafe { snowflake(reference, 8) }?,
        };
        let state = match unsafe { message.add(REPLY_STATE).cast::<u64>().read_unaligned() } {
            0 | 2 => QuoteState::Unloaded,
            1 => QuoteState::Loaded,
            3 => QuoteState::Deleted,
            _ => return None,
        };
        Some(Quote { reference, state })
    }

    /// `base.channel` must already be authorized by the current UI owner.
    pub(crate) fn inspect(&self, lease: &Lease<'_>, base: Reference) -> Option<Quote> {
        let channel = base.channel.get();
        if !matches!(lease.cached_channel(channel)?, CachedChannel::Cached { id, .. } if id == channel)
        {
            return None;
        }
        // The clean Store guard owns the canonical Message and its nested payloads.
        // Only copied identity and quote state leave the guard.
        unsafe {
            lease.with_message(channel, base.message.get(), |message, canonical| {
                if canonical.state != MessageState::Sent {
                    return None;
                }
                self.inspect_original(message, base)
            })
        }
    }

    /// Revalidate the still-unloaded reference and its exact, sent same-channel cache member
    /// under one read. The caller releases its borrow before redrawing through the stock UI.
    pub(crate) fn cached_target(
        &self,
        lease: &Lease<'_>,
        base: Reference,
        expected: Reference,
    ) -> Option<Reference> {
        if base.channel != expected.channel
            || self.inspect(lease, base)?
                != (Quote {
                    reference: expected,
                    state: QuoteState::Unloaded,
                })
        {
            return None;
        }
        let target = lease.message(expected.channel.get(), expected.message.get())?;
        (target.state == MessageState::Sent).then_some(expected)
    }
}

fn rip_lea(scan: &ReferenceScan<'_, '_>, address: usize) -> Option<usize> {
    let bytes = scan.read(address, 7)?;
    let relative = i32::from_le_bytes(bytes[3..].try_into().ok()?);
    address
        .checked_add(7)?
        .checked_add_signed(relative as isize)
}

pub(super) unsafe fn identity(message: *const u8) -> Option<Reference> {
    Some(Reference {
        channel: unsafe { snowflake(message, CHANNEL_ID) }?,
        message: unsafe { snowflake(message, MESSAGE_ID) }?,
    })
}

unsafe fn snowflake(record: *const u8, offset: usize) -> Option<NonZeroU64> {
    NonZeroU64::new(unsafe { record.add(offset).cast::<u64>().read_unaligned() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_reference_is_scoped_and_distinguishes_unloaded_from_deleted() {
        let base = Reference {
            channel: NonZeroU64::new(37).unwrap(),
            message: NonZeroU64::new(50).unwrap(),
        };
        let mut message = [0u8; 0x2b0];
        let mut reference = [0u8; 0x68];
        let projection = Projection(());
        message[MESSAGE_KIND] = 19;
        message[CHANNEL_ID..CHANNEL_ID + 8].copy_from_slice(&37u64.to_le_bytes());
        message[MESSAGE_ID..MESSAGE_ID + 8].copy_from_slice(&50u64.to_le_bytes());
        reference[0] = 1;
        reference[8..16].copy_from_slice(&40u64.to_le_bytes());
        let inspect = |msg: &mut [u8], r: &[u8]| unsafe {
            // The borrowed fixture outlives every nested field inspection.
            msg.as_mut_ptr()
                .add(MESSAGE_REFERENCE)
                .cast::<*const u8>()
                .write_unaligned(r.as_ptr());
            projection.inspect_original(msg.as_ptr(), base)
        };
        for (tag, state) in [
            (0, QuoteState::Unloaded),
            (1, QuoteState::Loaded),
            (2, QuoteState::Unloaded),
            (3, QuoteState::Deleted),
        ] {
            message[REPLY_STATE] = tag;
            let quote = inspect(&mut message, &reference).unwrap();
            assert_eq!(quote.state, state);
            assert_eq!(quote.reference.channel, base.channel);
            assert_eq!(quote.reference.message.get(), 40);
        }
        message[REPLY_STATE] = 4;
        assert!(inspect(&mut message, &reference).is_none());
        message[REPLY_STATE] = 0;
        reference[0x10] = 1;
        assert!(inspect(&mut message, &reference).is_none());
        reference[0x18] = 91;
        assert_eq!(
            inspect(&mut message, &reference)
                .unwrap()
                .reference
                .channel
                .get(),
            91
        );
        reference[0x60] = 1;
        reference[0x61] = 1;
        assert!(inspect(&mut message, &reference).is_none());
        reference[0x61] = 0;
        message[MESSAGE_ID] = 51;
        assert!(inspect(&mut message, &reference).is_none());
    }
}
