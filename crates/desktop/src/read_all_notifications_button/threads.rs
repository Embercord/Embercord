//! Read active joined-thread membership through the verified guild Store lease.
use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store::{Lease, Metadata},
    native_layout_read::{call, pinned, read, word},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use phoenix_hook::x86;
use std::{ffi::c_void, num::NonZeroU64};

const CHANNELS: usize = 0x3af0;
const MEMBERSHIPS: usize = 0xa090;
const CHANNEL_ID: usize = 0x58;
const GUILD_TAG: usize = 0;
const GUILD_ID: usize = 8;
const KIND: usize = 0xbc;
const CHANNEL_DETAILS: usize = 0x98;
const THREAD_METADATA: usize = 0x28;
const ARCHIVED: usize = 0x18;

type Lookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
crate::fn_ptr_addr!(Lookup, lookup_addr);
type Contains = unsafe extern "C" fn(*const c_void, *const u64) -> bool;
crate::fn_ptr_addr!(Contains, contains_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    #[serde(with = "lookup_addr")]
    channels: Lookup,
    #[serde(with = "contains_addr")]
    contains_member: Contains,
}

pub(super) fn locate(
    scan: &ReferenceScan<'_, '_>,
    metadata: &Metadata,
) -> Result<Prepared, String> {
    verify(scan, metadata)
        .or_else(|| verify_102170(scan, metadata))
        .ok_or_else(|| "official Read All thread layout changed".into())
}

fn verify(scan: &ReferenceScan<'_, '_>, metadata: &Metadata) -> Option<Prepared> {
    let base = scan.pdata?.0;
    let address = |rva| base.checked_add(rva);
    let channels = address(0xcc552e0)?;
    if metadata.channel_lookup != channels
        || metadata.channels != CHANNELS
        || metadata.channel_id != CHANNEL_ID
        || metadata.guild_tag != GUILD_TAG
        || metadata.guild_id != GUILD_ID
    {
        return None;
    }
    pinned(
        scan,
        channels,
        0x33,
        "c69d063c8ad7f14bd2bcdaef3b99b1558d250e82523f3665234d683d0c18923c",
    )?;

    // Thread List Sync calls the immutable membership lookup on State+0xa090,
    // and classifies cached thread kinds at Channel+0xbc.
    let sync = address(0x11e7c110)?;
    pinned(
        scan,
        sync,
        0x3728,
        "312dcefe5acbed69fff199e8eb77f9e0c8f3e32fa53e3af89425c0c8efe4b384",
    )?;
    if scan.read(address(0x1a4cf100)?, 16)? != b"THREAD_LIST_SYNC"
        || call(scan, sync, 0x8f4)? != address(0xbc8a8b0)?
        || call(scan, sync, 0x3629)? != channels
    {
        return None;
    }
    let contains = address(0xbc8a8b0)?;
    pinned(
        scan,
        contains,
        0xfb,
        "4e1dbf32898d1eddb51dadb432a481b2a2e2bfd7dd5a1ba4526ef343f80c00a5",
    )?;
    for (offset, rva, len, digest) in [
        (
            0x38,
            0xbfcd6b0,
            0x14,
            "557adc86f15482944a4a5104b7228c712ea514e1ae9f8d3e026d41d0046fe535",
        ),
        (
            0xa0,
            0x12a8bb0,
            0xa,
            "0ac53eb0c2bad6f6d0185adcb372088a33895708457b6942899cd4a3f30df9f5",
        ),
    ] {
        let target = address(rva)?;
        if call(scan, contains, offset)? != target || sha256(scan.read(target, len)?) != digest {
            return None;
        }
    }

    // The stock notification predicate reads the archive half of the same
    // membership query. The named serializer independently confirms its byte.
    pinned(
        scan,
        address(0xcd07780)?,
        0x204,
        "f162878a9a98b63f267b6b529eb7b2de24efe1bd8805ba82932d5915545fb736",
    )?;
    pinned(
        scan,
        address(0x11e5e5d0)?,
        0x183,
        "e9e7064636064c6f467d892db40f1d1a57d1506a2b9eb2c0d5ca298a3a02f048",
    )?;
    if scan.read(address(0x1a4d0874)?, 8)? != b"archived" {
        return None;
    }

    // SAFETY: the matching Store metadata and pinned stock call sites prove
    // each borrowed lookup's argument layout and return type.
    Some(unsafe {
        Prepared {
            channels: std::mem::transmute::<usize, Lookup>(channels),
            contains_member: std::mem::transmute::<usize, Contains>(contains),
        }
    })
}

/// Phoenix 2.0.102170 keeps every 101989 body size, call offset and field
/// operand here. The membership lookup and both leaves keep their RVAs; the
/// rest moved. Find each body from a Store-proven getter, never a fixed RVA.
const SYNC_102170: &str = "e994edc3b8644dd99c92ba1608f3763866fb42838b46a7d524dc85b9fb691b58";
const CONTAINS: &str = "4e1dbf32898d1eddb51dadb432a481b2a2e2bfd7dd5a1ba4526ef343f80c00a5";
/// The hash leaf loads its relocated multiplier through a rip operand.
const HASH_102170: &str = "9639059b29d4310edb05585a2d487d69e49914ab90bb24c3947e35caa417a05e";
const EQUAL: &str = "0ac53eb0c2bad6f6d0185adcb372088a33895708457b6942899cd4a3f30df9f5";
const UNREAD_AT_TIME: &str = "6e12f9e0921d16f3119a4fed87f5b5e570ac77b70c0d56f4ce7e24b374f677df";
const PREDICATE_102170: &str = "574334bb687fac664d61cc4ffed213cb3ae172e786759d554d153d3a0fc827ce";
const ARCHIVED_102170: &str = "4386307b836a3d369b32e34808db9d8adee379140cc659b7275c3916202776fe";

fn unique(found: impl IntoIterator<Item = usize>) -> Option<usize> {
    let mut found: Vec<_> = found.into_iter().collect();
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

fn verify_102170(scan: &ReferenceScan<'_, '_>, metadata: &Metadata) -> Option<Prepared> {
    let channels = metadata.channel_lookup;
    if metadata.channels != CHANNELS
        || metadata.channel_id != CHANNEL_ID
        || metadata.guild_tag != GUILD_TAG
        || metadata.guild_id != GUILD_ID
    {
        return None;
    }
    pinned(
        scan,
        channels,
        0x33,
        "c69d063c8ad7f14bd2bcdaef3b99b1558d250e82523f3665234d683d0c18923c",
    )?;

    // Thread List Sync is the unique pinned caller of the guild getter at
    // +0x28c1. Its event-name compare loads THREAD_LIST_SYNC at +0x8cf.
    let sync = unique(
        scan.code_refs(metadata.guild_lookup..metadata.guild_lookup + 1)
            .into_iter()
            .map(|reference| reference.function)
            .filter(|&function| {
                call(scan, function, 0x28c1) == Some(metadata.guild_lookup)
                    && pinned(scan, function, 0x3728, SYNC_102170).is_some()
            }),
    )?;
    let name = x86::disasm(scan.read(sync + 0x8cf, 8)?, sync + 0x8cf, 1);
    let name = name.first()?;
    if !name.text.starts_with("pcmpeqb ")
        || scan.read(name.target?, 16)? != b"THREAD_LIST_SYNC"
        || call(scan, sync, 0x3629)? != channels
    {
        return None;
    }
    let contains = call(scan, sync, 0x8f4)?;
    pinned(scan, contains, 0xfb, CONTAINS)?;
    for (offset, len, digest) in [(0x38, 0x14, HASH_102170), (0xa0, 0xa, EQUAL)] {
        let target = call(scan, contains, offset)?;
        if sha256(scan.read(target, len)?) != digest {
            return None;
        }
    }

    // The stock notification predicate is the unread-at-time selector's
    // callee at +0xf2. That selector is the unique pinned +0x24 caller of
    // the channel getter's own index.
    let index = call(scan, channels, 8)?;
    let selector = unique(
        scan.code_refs(index..index + 1)
            .into_iter()
            .filter(|reference| {
                reference.line.addr == reference.function + 0x24
                    && pinned(scan, reference.function, 0x21e, UNREAD_AT_TIME).is_some()
            })
            .map(|reference| reference.function),
    )?;
    pinned(scan, call(scan, selector, 0xf2)?, 0x204, PREDICATE_102170)?;
    // The named serializer is the unique pinned body loading "archived" at +0x3c.
    unique(scan.find_bytes(b"archived").into_iter().flat_map(|key| {
        scan.code_refs(key..key + 1)
            .into_iter()
            .filter(|reference| {
                reference.line.addr == reference.function + 0x3c
                    && reference.line.text.starts_with("lea ")
                    && pinned(scan, reference.function, 0x183, ARCHIVED_102170).is_some()
            })
            .map(|reference| reference.function)
    }))?;

    // SAFETY: the matching Store metadata and pinned stock call sites prove
    // each borrowed lookup's argument layout and return type.
    Some(unsafe {
        Prepared {
            channels: std::mem::transmute::<usize, Lookup>(channels),
            contains_member: std::mem::transmute::<usize, Contains>(contains),
        }
    })
}

impl Prepared {
    pub(super) fn active_joined(
        &self,
        lease: &Lease<'_>,
        guild: NonZeroU64,
        id: NonZeroU64,
    ) -> Option<bool> {
        // SAFETY: both verified getters use only the immutable State held by
        // this matching lease. The caller receives a copied scalar.
        let state = unsafe { lease.source_state_for_channel_lookup(self.channels as usize)? };
        let id = id.get();
        // Most guild threads need no metadata access. The caller has already
        // checked the channel and guild and supplies only thread kinds.
        let memberships = (state as usize).checked_add(MEMBERSHIPS)? as *const c_void;
        if !unsafe { (self.contains_member)(memberships, &id) } {
            return Some(false);
        }
        let channels = (state as usize).checked_add(CHANNELS)? as *const c_void;
        let channel = unsafe { (self.channels)(channels, &id) } as usize;
        if word(channel, CHANNEL_ID)? != id
            || word(channel, GUILD_TAG)? != 1
            || word(channel, GUILD_ID)? != guild.get()
        {
            return None;
        }
        let kind = u16::from_le_bytes(read(channel, KIND)?);
        if !matches!(kind, 10..=12 | 19) {
            return Some(false);
        }

        let details = usize::try_from(word(channel, CHANNEL_DETAILS)?).ok()?;
        let metadata = usize::try_from(word(details, THREAD_METADATA)?).ok()?;
        match read(metadata, ARCHIVED)? {
            [0] => Some(true),
            [1] => Some(false),
            _ => None,
        }
    }
}
