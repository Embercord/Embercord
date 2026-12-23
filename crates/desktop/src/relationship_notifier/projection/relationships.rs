//! The official relationship table, including pending and blocked relations.
use serde::{Deserialize, Serialize};
use super::{Id, visit_table};
use crate::{
    message_actions::official_store::Metadata,
    native_layout_read::{call, checked_body, pinned},
    reference_scan::ReferenceScan,
};
use embercord_features::relationship_notifier::Relationship;
use std::collections::BTreeMap;

const TABLE: usize = 0xbf78;
const STRIDE: usize = 0x80;
const USER_ID: usize = 0x58;
const TAG: usize = 0x7b;
const LABELS: &[u8] = b"FriendFRIENDIncoming Friend RequestFRIENDS_REQUEST_STATUS_INCOMINGOutgoing Friend RequestFRIENDS_REQUEST_STATUS_OUTGOING";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reader(());

impl Reader {
    pub(super) fn locate(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Option<Self> {
        // The profile uses the same canonical User/relationship tables as the
        // Server Info selector. Its native switch labels both pending directions.
        let mut renderers = scan.find_bytes_iter(LABELS).flat_map(|label| {
            let incoming = label + b"FriendFRIEND".len();
            scan.code_refs(incoming..incoming + 1)
                .into_iter()
                .filter_map(move |reference| {
                    let start = reference.function;
                    (reference.line.addr == start.checked_add(0x1bd)?).then_some((start, label))
                })
        });
        let (renderer, label) = renderers.next()?;
        if renderers.next().is_some() || call(scan, renderer, 0x82)? != store.read_wrapper {
            return None;
        }
        let body = checked_body(
            scan,
            renderer,
            0x6bf,
            "efe3d7ba4cc79d629f6a0919086e0a6a3588a4818e305b621c1e0037ea0d7e65",
        )?;
        let target = |offset| {
            body.iter()
                .find(|line| line.addr == renderer + offset)?
                .target
        };
        let table = target(0x13d)?;
        for (index, arm) in [0x14d, 0x4ee, 0x1bd, 0x225].into_iter().enumerate() {
            let displacement =
                i32::from_le_bytes(scan.read(table + index * 4, 4)?.try_into().ok()?);
            if table.checked_add_signed(displacement as isize)? != renderer + arm {
                return None;
            }
        }
        if target(0x14d)? != label
            || target(0x1bd)? != label + b"FriendFRIEND".len()
            || target(0x225)?
                != label
                    + b"FriendFRIENDIncoming Friend RequestFRIENDS_REQUEST_STATUS_INCOMING".len()
        {
            return None;
        }
        let kind_for_profile = call(scan, renderer, 0xa1)?;
        pinned(
            scan,
            kind_for_profile,
            0x144,
            "9d47014383568eb9dd1f439c23e5f135ab2ef41e661875b5af4496be690f3b51",
        )?;
        let lookup = call(scan, kind_for_profile, 0x5b)?;
        pinned(
            scan,
            lookup,
            0x124,
            "57ac6af25039d2f908a3e89fdbd1a0276376d70d7fcbeae0c822419aadd33c05",
        )?;
        if call(scan, lookup, 0x4a)? != call(scan, store.guild_lookup, 0x3a)?
            || call(scan, lookup, 0xb8)? != call(scan, store.guild_lookup, 0xa8)?
        {
            return None;
        }
        Some(Self(()))
    }

    /// State comes from the same clean Store profile used by the stock profile lookup.
    pub(super) unsafe fn read(&self, state: *const u8) -> Option<BTreeMap<Id, Relationship>> {
        super::super::mark(26);
        let mut result = BTreeMap::new();
        unsafe {
            visit_table(state.add(TABLE), STRIDE, |bucket| {
                let raw_id = bucket.cast::<u64>().read_unaligned();
                if raw_id == 0 || bucket.add(USER_ID).cast::<u64>().read_unaligned() != raw_id {
                    super::super::mark(27);
                    return None;
                }
                let id = Id::new(raw_id)?;
                let kind = match bucket.add(TAG).read() {
                    1 => Relationship::Friend,
                    2 => Relationship::Blocked,
                    3 => Relationship::IncomingRequest,
                    4 => Relationship::OutgoingRequest,
                    _ => Relationship::Other,
                };
                if result.insert(id, kind).is_some() {
                    super::super::mark(28);
                    return None;
                }
                Some(())
            })?;
        }
        Some(result)
    }
}
