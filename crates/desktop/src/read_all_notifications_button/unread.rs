//! Read-only channel state for the scoped Read All collector.

use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store::{Lease, Metadata},
    reference_scan::ReferenceScan,
};
use std::{ffi::c_void, num::NonZeroU64};

#[path = "unread/locate.rs"]
mod locate;

type ChannelLookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
type HasUnread = unsafe extern "C" fn(*const c_void, u64) -> u8;
type HasVocalUnread = unsafe extern "C" fn(*const c_void, *const u8, u64, usize) -> u8;
type Clock = unsafe extern "C" fn() -> u64;
crate::fn_ptr_addr!(ChannelLookup, channel_lookup_addr);
crate::fn_ptr_addr!(HasUnread, has_unread_addr);
crate::fn_ptr_addr!(HasVocalUnread, has_vocal_unread_addr);
crate::fn_ptr_addr!(Clock, clock_addr);

pub(super) struct ChannelUnread {
    pub(super) unread: bool,
    pub(super) last_message_id: Option<NonZeroU64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    #[serde(with = "channel_lookup_addr")]
    channel_lookup: ChannelLookup,
    #[serde(with = "has_unread_addr")]
    has_unread: HasUnread,
    #[serde(with = "has_vocal_unread_addr")]
    has_vocal_unread: HasVocalUnread,
    #[serde(with = "clock_addr")]
    clock: Clock,
    last_message: usize,
}

impl Prepared {
    pub(super) fn locate(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Result<Self, String> {
        let entries =
            locate::current(scan, store).ok_or("Read All channel read state profile changed")?;

        // SAFETY: the validator joins both entry points to the exact Store profile and
        // checks the original callers and return representations. Preparation invokes none.
        Ok(unsafe {
            Self {
                channel_lookup: std::mem::transmute::<usize, ChannelLookup>(store.channel_lookup),
                has_unread: std::mem::transmute::<usize, HasUnread>(entries.unread),
                has_vocal_unread: std::mem::transmute::<usize, HasVocalUnread>(
                    entries.vocal_unread,
                ),
                clock: std::mem::transmute::<usize, Clock>(entries.clock),
                last_message: entries.last_message,
            }
        })
    }

    pub(super) fn read(
        &self,
        lease: &Lease<'_>,
        guild: NonZeroU64,
        channel: NonZeroU64,
    ) -> Result<ChannelUnread, &'static str> {
        // SAFETY: this is the same immutable State and channel map from the verified
        // native callers. Both native calls borrow the live lease synchronously.
        let state = unsafe { lease.source_state_for_channel_lookup(self.channel_lookup as usize) }
            .ok_or("Read All Store profile mismatch")?;
        let channel_id = channel.get();
        let pointer = unsafe {
            (self.channel_lookup)(state.cast::<u8>().add(locate::CHANNELS).cast(), &channel_id)
        };
        if pointer.is_null()
            || unsafe { channel_identity(pointer) } != Some((guild.get(), channel_id))
        {
            return Err("Read All channel identity mismatch");
        }
        // SAFETY: the stock getter reads the full Channel kind word. Voice and stage
        // text use the read-only voice branch also used by the stock ack preparer.
        let kind = unsafe {
            pointer
                .add(locate::CHANNEL_KIND)
                .cast::<u16>()
                .read_unaligned()
        };
        let indicator = unsafe {
            match kind {
                2 | 13 => (self.has_vocal_unread)(state, pointer, (self.clock)(), 0),
                _ => (self.has_unread)(state, channel_id),
            }
        };
        let unread = match indicator {
            0 => false,
            1 => true,
            _ => return Err("Read All unread indicator changed"),
        };
        if !unread {
            // The collector reads the last ID only for a channel with unread state.
            return Ok(ChannelUnread {
                unread,
                last_message_id: None,
            });
        }

        let tag: u64;
        let payload: u64;
        // SAFETY: the stock acknowledgement preparer passes State and Channel in
        // RCX/RDX and receives the two-word Rust option in RAX/RDX. Both borrowed
        // inputs remain live through the call. Reserve the Win64 home space.
        unsafe {
            std::arch::asm!(
                "sub rsp, 32",
                "call r11",
                "add rsp, 32",
                in("r11") self.last_message,
                in("rcx") state,
                inlateout("rdx") pointer as u64 => payload,
                lateout("rax") tag,
                clobber_abi("C"),
            );
        }
        Ok(ChannelUnread {
            unread,
            last_message_id: decode_last_message(tag, payload)?,
        })
    }
}

/// Read the guild payload only from the active Some variant.
unsafe fn channel_identity(channel: *const u8) -> Option<(u64, u64)> {
    let guild_tag = unsafe {
        channel
            .add(locate::GUILD_TAG)
            .cast::<u64>()
            .read_unaligned()
    };
    if guild_tag != 1 {
        return None;
    }
    let id = unsafe {
        channel
            .add(locate::CHANNEL_ID)
            .cast::<u64>()
            .read_unaligned()
    };
    let guild = unsafe { channel.add(locate::GUILD_ID).cast::<u64>().read_unaligned() };
    Some((guild, id))
}

fn decode_last_message(tag: u64, payload: u64) -> Result<Option<NonZeroU64>, &'static str> {
    match tag {
        0 => Ok(None),
        1 => NonZeroU64::new(payload)
            .map(Some)
            .ok_or("Read All last-message snowflake is zero"),
        _ => Err("Read All last-message option changed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_null_last_message_from_an_invalid_result() {
        assert_eq!(decode_last_message(0, u64::MAX), Ok(None));
        assert_eq!(decode_last_message(1, 17), Ok(NonZeroU64::new(17)));
        assert!(decode_last_message(1, 0).is_err());
        assert!(decode_last_message(2, 17).is_err());
    }
}
