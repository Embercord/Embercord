//! Relationship membership is copied in the order observed in the native cache.
//! The stock settings UI sorts its own row collection after reading this cache.

use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store::{Lease, Metadata},
    native_layout_read::{call, pinned},
    reference_scan::ReferenceScan,
};
use embercord_features::server_info::RelationshipKind;
use phoenix_hook::x86;
use std::{collections::BTreeSet, ffi::c_void, num::NonZeroU64};

const CONTROL: usize = 0xbf78;
const BUCKET_MASK: usize = 0xbf80;
const ITEM_COUNT: usize = 0xbf90;
const BUCKET_BYTES: usize = 0x80;
const USER_ID: usize = 0x58;
const TAG: usize = 0x7b;
const USER_IGNORED: usize = 0x7a;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reader {
    #[serde(with = "presence_opt_addr")]
    presence: Option<Presence>,
}

type Presence = unsafe extern "C" fn(*const c_void, u64) -> u8;
crate::fn_ptr_opt_addr!(Presence, presence_opt_addr);

impl Reader {
    pub(super) fn locate(
        scan: &ReferenceScan<'_, '_>,
        store: &Metadata,
        user: Option<usize>,
    ) -> Option<Self> {
        // Start at the restricted-accounts renderer. It renders separate blocked
        // and ignored groups from a typed projection of the same official State.
        const HEADER: &[u8] = b"restricted-headerYou\xe2\x80\x99re in control.";
        let mut renderers = scan.find_bytes(HEADER).into_iter().flat_map(|label| {
            scan.code_refs(label..label + 1)
                .into_iter()
                .map(|reference| reference.function)
        });
        let renderer = renderers.next()?;
        if renderers.next().is_some() {
            return None;
        }
        pinned(
            scan,
            renderer,
            0x5de8,
            "615d3fda932a1ea3a21ec8b4428915cbf86d3d4157a8ada23a3a1d3972e8b3e9",
        )?;
        let query = call(scan, renderer, 0xb5)?;
        pinned(
            scan,
            query,
            0xad,
            "eebf6c21d2cdd49a15349789136c8bf5a925479a0b651dd2bef820b9c4009b99",
        )?;
        let snapshot = call(scan, query, 0x80)?;
        pinned(
            scan,
            snapshot,
            0x860,
            "7fe147a9d1c194a19d0118b5fe7811a40a6183bd5b72699041f849fb776712c9",
        )?;
        if call(scan, snapshot, 0x36)? != store.read_wrapper || store.state_offset != 0x10 {
            return None;
        }
        let select = call(scan, snapshot, 0x607)?;
        if call(scan, snapshot, 0x61e)? != select {
            return None;
        }
        pinned(
            scan,
            select,
            0xe4,
            "992041a4f23c983cb58cfe300536feb117aab24b5c839148092808a5fc0aebaf",
        )?;
        let enumerate = call(scan, select, 0x8c)?;
        pinned(
            scan,
            enumerate,
            0x164,
            "b052abc1e58d94240e9418e54a5c83eebd7a0fe139ee072a6f433a4647e0d975",
        )?;
        let predicate = call(scan, enumerate, 0x6a)?;
        let body = crate::native_layout_read::checked_body(
            scan,
            predicate,
            0x84,
            "942078b90248a3d1d7a597afc7d275ec041120d4267c6374caf00dab8bbb96f4",
        )?;
        let table = body
            .iter()
            .find(|line| line.addr == predicate + 0x13)?
            .target?;
        // Selector arms 1, 4 and 5 are all friends, blocked and ignored.
        // Match the exact destinations and the two leaf predicates as well.
        for (index, offset) in [(1, 0x68), (4, 0x45), (5, 0x74)] {
            let relative = i32::from_le_bytes(scan.read(table + index * 4, 4)?.try_into().ok()?);
            if table.checked_add_signed(relative as isize)? != predicate + offset {
                return None;
            }
        }
        let blocked = body
            .iter()
            .find(|line| line.addr == predicate + 0x49)?
            .target?;
        let ignored = body
            .iter()
            .find(|line| line.addr == predicate + 0x78)?
            .target?;
        if scan.read(blocked, 8)? != [0x80, 0x79, 0x73, 2, 0x0f, 0x94, 0xc0, 0xc3]
            || scan.read(ignored, 11)?
                != [
                    0x80, 0x79, 0x73, 2, 0x0f, 0x95, 0xc0, 0x22, 0x41, 0x72, 0xc3,
                ]
        {
            return None;
        }
        Some(Self {
            presence: user.and_then(|user| locate_presence(scan, store, predicate, user)),
        })
    }

    /// The relation selector and native status formatter use the same immutable
    /// getter on the supplied clean State. Leave invisible and unavailable states
    /// to the source model's offline fallback.
    pub(super) unsafe fn status(&self, lease: &Lease<'_>, id: NonZeroU64) -> Option<&'static str> {
        let read = self.presence?;
        let value = unsafe { read(lease.source_state(), id.get()) };
        match value {
            0 => Some("online"),
            1 => Some("idle"),
            2 => Some("dnd"),
            _ => None,
        }
    }

    /// The caller holds the same clean immutable native State used by the stock
    /// selector. The occupied control bytes prove which bucket fields may be read.
    pub(super) unsafe fn ids(
        &self,
        lease: &Lease<'_>,
        kind: RelationshipKind,
    ) -> Option<Vec<NonZeroU64>> {
        let state = unsafe { lease.source_state() }.cast::<u8>();
        let count = unsafe { state.add(ITEM_COUNT).cast::<usize>().read_unaligned() };
        if count == 0 {
            return Some(Vec::new());
        }
        let mask = unsafe { state.add(BUCKET_MASK).cast::<usize>().read_unaligned() };
        let buckets = mask.checked_add(1)?;
        if !buckets.is_power_of_two() || count > buckets || buckets > 1 << 20 {
            return None;
        }
        let control = unsafe { state.add(CONTROL).cast::<*const u8>().read_unaligned() };
        if !control.addr().is_multiple_of(16) || control.addr() < buckets * BUCKET_BYTES {
            return None;
        }

        let mut seen = BTreeSet::new();
        let mut ids = Vec::new();
        let mut occupied = 0;
        for index in 0..buckets {
            if unsafe { control.add(index).read() } & 0x80 != 0 {
                continue;
            }
            occupied += 1;
            if occupied > count {
                return None;
            }
            let bucket = unsafe { control.sub((index + 1) * BUCKET_BYTES) };
            let tag = unsafe { bucket.add(TAG).read() };
            let related = match kind {
                RelationshipKind::Friends => tag == 1,
                RelationshipKind::Blocked => tag == 2,
                RelationshipKind::Ignored => {
                    tag != 2 && unsafe { bucket.add(USER_IGNORED).read() } == 1
                }
            };
            if related {
                let id =
                    NonZeroU64::new(unsafe { bucket.add(USER_ID).cast::<u64>().read_unaligned() })?;
                if unsafe { bucket.cast::<u64>().read_unaligned() } != id.get() || !seen.insert(id)
                {
                    return None;
                }
                ids.push(id);
            }
        }
        (occupied == count).then_some(ids)
    }
}

fn locate_presence(
    scan: &ReferenceScan<'_, '_>,
    store: &Metadata,
    predicate: usize,
    user: usize,
) -> Option<Presence> {
    let read = call(scan, predicate, 0x34)?;
    pinned(
        scan,
        read,
        0x15b,
        "43aa5b09d336da8048b7a43f75e6cbab851846dee7301b123c823853eb49a512",
    )?;
    // Both map helpers and the User fallback must match the established cache
    // operations before the getter can be called within the lease.
    if call(scan, read, 0x48)? != call(scan, store.guild_lookup, 0x3a)?
        || call(scan, read, 0xb6)? != call(scan, store.guild_lookup, 0xa8)?
        || call(scan, read, 0xf7)? != call(scan, user, 8)?
    {
        return None;
    }

    // The native formatter writes these exact enum variants into `user_status`.
    // Its non-self branch must be a tail jump to the same getter as the selector.
    const STATUS_LABELS: &[u8] = b"online-desktoponline-mobileidledndinvisibleoffline";
    let mut formatters = scan
        .find_bytes(STATUS_LABELS)
        .into_iter()
        .flat_map(|label| {
            scan.code_refs(label + 27..label + 28)
                .into_iter()
                .map(|reference| reference.function)
        });
    let formatter = formatters.next()?;
    if formatters.next().is_some() {
        return None;
    }
    let format = crate::native_layout_read::checked_body(
        scan,
        formatter,
        0x1eb5,
        "1495dfb5631fa021b80a1e91f98e9f927af1f6d43972c5c99695a748c986e071",
    )?;
    let select = call(scan, formatter, 0x136f)?;
    let tail = x86::disasm(scan.read(select, 0x1f)?, select, usize::MAX);
    if tail.first()?.text != "cmp dword ptr [rcx+3870h],2"
        || tail.get(1)?.target != Some(read)
        || tail.last()?.target != Some(read)
        || !tail.last()?.text.starts_with("jmp ")
    {
        return None;
    }
    let table = format
        .iter()
        .find(|line| line.addr == formatter + 0x13f9)?
        .target?;
    let labels: &[&[u8]] = &[
        b"online-mobile",
        b"idle",
        b"dnd",
        b"invisible",
        b"offline",
        b"unknown",
    ];
    for (index, label) in labels.iter().enumerate() {
        let relative = i32::from_le_bytes(scan.read(table + index * 4, 4)?.try_into().ok()?);
        let arm = table.checked_add_signed(relative as isize)?;
        let load = arm + if index == 0 { 9 } else { 0 };
        let label_at = format.iter().find(|line| line.addr == load)?.target?;
        if scan.read(label_at, label.len())? != *label {
            return None;
        }
    }

    // SAFETY: the two independent native consumers and full immutable getter,
    // including its cache-only helper graph, prove this State/Snowflake ABI.
    Some(unsafe { std::mem::transmute::<usize, Presence>(read) })
}
