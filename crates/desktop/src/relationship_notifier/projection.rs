//! Owned current-account data copied under one clean official Store lease.
use serde::{Deserialize, Serialize};
use super::AccountSnapshot;
use crate::{
    message_actions::official_store::{Lease, Prepared as Store},
    message_policy_official::AccountReader,
    reference_scan::ReferenceScan,
    server_info::people::People,
};
use embercord_features::relationship_notifier::{DisplayName, Relationship};
use std::{collections::BTreeMap, ffi::c_void, num::NonZeroU64 as Id};

#[path = "projection/groups.rs"]
mod groups;
#[path = "projection/guilds.rs"]
mod guilds;
#[path = "projection/relationships.rs"]
mod relationships;

pub(crate) struct Current {
    pub(crate) snapshot: AccountSnapshot,
    pub(crate) users: BTreeMap<Id, DisplayName>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    account: AccountReader,
    owner_lookup: usize,
    people: People,
    groups: groups::Reader,
    guilds: guilds::Reader,
    relationships: relationships::Reader,
}

impl Prepared {
    pub(crate) fn prepare(
        scan: &ReferenceScan<'_, '_>,
        store: &Store,
        account: AccountReader,
    ) -> Result<Self, String> {
        let metadata = store.metadata();
        if (metadata.state_offset, metadata.pending_offset) != (0x10, 0xbd90)
            || account.state_layout() != (0x3870, 0x3898, 2)
        {
            return Err("RelationshipNotifier clean Store or account layout changed".into());
        }
        let people = People::locate(scan, metadata)?;
        if !people.supports_account_users() {
            return Err("RelationshipNotifier stock User lookup unavailable".into());
        }
        Ok(Self {
            account,
            owner_lookup: metadata.channel_lookup,
            people,
            groups: groups::Reader::locate(scan, metadata)
                .ok_or("RelationshipNotifier private channel layout changed")?,
            guilds: guilds::Reader::locate(scan, store)?,
            relationships: relationships::Reader::locate(scan, metadata)
                .ok_or("RelationshipNotifier relationship membership layout changed")?,
        })
    }

    /// Call from a verified readiness or accepted event boundary. The clean lease refuses
    /// a pending READY publication and all collections below are read from the same State.
    pub(crate) fn read(&self, lease: &Lease<'_>, expected_account: Id) -> Option<Current> {
        super::mark(20);
        let state = self.state(lease, expected_account)?;
        super::mark(21);
        // SAFETY: this validated State and each of its child allocations are owned
        // by the same live read guard. Only owned projections leave these readers.
        let relationships = unsafe { self.relationships.read(state) }?;
        super::mark(22);
        let groups = unsafe {
            self.groups.read(state, |recipient| {
                self.people.account_user(lease, recipient)?.username
            })
        }?;
        super::mark(23);
        let (guilds, unavailable_guilds) =
            unsafe { self.guilds.read(lease, state, expected_account) }?;
        super::mark(24);
        let users = relationships
            .iter()
            .filter(|&(_, kind)| {
                matches!(kind, Relationship::Friend | Relationship::IncomingRequest)
            })
            .filter_map(|(&id, _)| Some((id, self.cached_user(lease, id)?)))
            .collect();
        super::mark(25);
        Some(Current {
            snapshot: AccountSnapshot {
                account: expected_account,
                groups,
                guilds,
                unavailable_guilds,
                relationships,
            },
            users,
        })
    }

    /// A removed relationship or previous checkpoint may reference a User still in
    /// the cache. An absent User leaves the existing policy's resolution unavailable.
    pub(crate) fn user(
        &self,
        lease: &Lease<'_>,
        expected_account: Id,
        user: Id,
    ) -> Option<DisplayName> {
        self.state(lease, expected_account)?;
        self.cached_user(lease, user)
    }

    fn cached_user(&self, lease: &Lease<'_>, user: Id) -> Option<DisplayName> {
        let facts = self.people.account_user(lease, user)?;
        Some(DisplayName {
            name: facts.display_name,
            icon: facts.avatar,
        })
    }

    fn state(&self, lease: &Lease<'_>, expected: Id) -> Option<*const u8> {
        // SAFETY: both readers are proved for this exact lease profile at preparation.
        let state = unsafe { lease.source_state_for_channel_lookup(self.owner_lookup)? };
        (unsafe { self.account.read(state) }? == expected).then_some(state.cast())
    }
}

type Lookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
crate::fn_ptr_addr!(Lookup, lookup_addr);

const MAX_BUCKETS: usize = 1 << 16;

/// Visit each occupied bucket of a source-proved native RawTable. Both table
/// and bucket fields remain borrowed inside the caller's clean Store lease.
unsafe fn visit_table(
    table: *const u8,
    stride: usize,
    mut visit: impl FnMut(*const u8) -> Option<()>,
) -> Option<()> {
    let count = unsafe { word(table, 0x18) };
    if count == 0 {
        return Some(());
    }
    let buckets = unsafe { word(table, 8) }.checked_add(1)?;
    if !buckets.is_power_of_two() || count > buckets || buckets > MAX_BUCKETS {
        super::mark(48);
        return None;
    }
    let control = unsafe { table.cast::<*const u8>().read_unaligned() };
    if !control.addr().is_multiple_of(16)
        || control.addr() < buckets.checked_mul(stride)?
        || control.addr().checked_add(buckets).is_none()
    {
        super::mark(48);
        return None;
    }
    let mut occupied = 0;
    for (index, &tag) in unsafe { std::slice::from_raw_parts(control, buckets) }
        .iter()
        .enumerate()
    {
        if tag & 0x80 == 0 {
            occupied += 1;
            if occupied > count {
                super::mark(48);
                return None;
            }
            visit(unsafe { control.sub((index + 1) * stride) })?;
        }
    }
    if occupied != count {
        super::mark(48);
        return None;
    }
    Some(())
}

unsafe fn word(owner: *const u8, offset: usize) -> usize {
    unsafe { owner.add(offset).cast::<usize>().read_unaligned() }
}
