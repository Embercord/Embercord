//! Read Spotify availability from the signed-in Workspace's clean native Store lease.
//! The stock Connections switch has a separate Settings-owned action lifetime.

use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store::{Lease, Metadata},
    native_layout_read::{read, word},
    reference_scan::ReferenceScan,
};
use embercord_features::game_activity_toggle::{AccountProvider, ConnectedAccount};

#[cfg(not(feature = "native-development-hooks"))]
mod action;
mod locate;
#[cfg(not(feature = "native-development-hooks"))]
pub(super) use action::PreparedAction;

const CONNECTIONS: usize = 0xa350;
const RECORD_BYTES: usize = 0xc8;
const MAX_CONNECTIONS: usize = 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    channel_lookup: usize,
    #[cfg(not(feature = "native-development-hooks"))]
    stock_card: usize,
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, cache: &Metadata) -> Option<Prepared> {
    let _stock_card = locate::validate(scan, cache)?;
    Some(Prepared {
        channel_lookup: cache.channel_lookup,
        #[cfg(not(feature = "native-development-hooks"))]
        stock_card: _stock_card,
    })
}

impl Prepared {
    /// Outer None is unavailable. Some(None) means zero or multiple eligible Spotify links.
    /// The caller acquires this lease for the current Workspace and retains no subscriber here.
    pub(super) fn accounts(&self, lease: &Lease<'_>) -> Option<Option<[ConnectedAccount; 1]>> {
        self.with_spotify_row(lease, |_, show_activity| {
            [ConnectedAccount {
                provider: AccountProvider::Spotify,
                key: (),
                revoked: false,
                show_activity,
            }]
        })
    }

    fn with_spotify_row<T>(
        &self,
        lease: &Lease<'_>,
        use_row: impl FnOnce(usize, bool) -> T,
    ) -> Option<Option<T>> {
        // SAFETY: prepare checks that the original connection reader borrows this exact State
        // representation. The callback can clone a source-proved field while the lease is alive.
        let state = unsafe { lease.source_state_for_channel_lookup(self.channel_lookup)? };
        Some(spotify_row(state as usize)?.map(|(row, checked)| use_row(row, checked)))
    }
}

fn address(owner: usize, offset: usize) -> Option<usize> {
    usize::try_from(word(owner, offset)?).ok()
}

fn spotify_row(state: usize) -> Option<Option<(usize, bool)>> {
    let connections = state.checked_add(CONNECTIONS)?;
    // The host's cache getter requires both tracked values and the readiness byte. An
    // absent Vec niche is also unknown. Only a present Vec can establish no connection.
    if word(connections, 0x80)? == 0
        || word(connections, 0xd8)? == 0
        || read::<1>(address(connections, 0x78)?, 0)? != [1]
    {
        return None;
    }
    let vector = address(connections, 0xd0)?;
    let capacity = address(vector, 0)?;
    let count = address(vector, 0x10)?;
    if capacity == usize::MAX || count > capacity || count > MAX_CONNECTIONS {
        return None;
    }
    if count == 0 {
        return Some(None);
    }
    let rows = address(vector, 8)?;
    if rows == 0 || !rows.is_multiple_of(8) {
        return None;
    }
    rows.checked_add(count.checked_mul(RECORD_BYTES)?)?;

    let mut selected = None;
    for index in 0..count {
        let row = rows.checked_add(index.checked_mul(RECORD_BYTES)?)?;
        if word(row, 0x40)? != 7 || read::<7>(address(row, 0x38)?, 0)? != *b"spotify" {
            continue;
        }
        match read::<1>(row, 0xc1)? {
            [1] => continue,
            [0] => (),
            _ => return None,
        }
        if selected.is_some() {
            return Some(None);
        }
        let show_activity = match read::<1>(row, 0xc3)? {
            [0] => false,
            [1] => true,
            _ => return None,
        };
        selected = Some((row, show_activity));
    }
    Some(selected)
}

#[cfg(test)]
mod tests;
