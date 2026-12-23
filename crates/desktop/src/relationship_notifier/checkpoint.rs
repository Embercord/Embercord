//! The minimal previous snapshot for a verified current account.

use super::{
    AccountCheckpoint, AccountSnapshot, DisplayName, Notification, Observer, OpenProfile, Profile,
    Relationship, Session, UserFacts, deliver_with_profiles,
};
use embercord_core::plugin_data::PluginData;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io, num::NonZeroU64};

const VERSION: u8 = 1;
const MAX_BYTES: usize = 4 * 1024 * 1024;

/// Read and replace one private record atomically. The callback validates the previous bytes
/// before any replacement and errors leave those bytes intact.
pub(crate) trait Store {
    fn update<T>(
        &mut self,
        key: &str,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T>;
}

impl Store for PluginData {
    fn update<T>(
        &mut self,
        key: &str,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T> {
        self.update_bytes_bounded(key, MAX_BYTES, update)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Status {
    Skipped,
    Committed,
    InvalidRecord,
    InvalidSnapshot,
    StorageUnavailable,
}

impl Observer {
    /// Begin the verified owner with `begin` before the first comparison. Pass `None` until the
    /// current stores have a complete snapshot. The caller must serialize this operation with the
    /// session and its accepted events. A real store transaction must run outside native callbacks.
    pub(crate) fn compare_checkpoint(
        &mut self,
        session: &Session,
        complete: Option<(u64, AccountSnapshot)>,
        profile: &Profile,
        store: &mut impl Store,
        resolve_user: impl FnMut(&Session, NonZeroU64) -> Option<UserFacts>,
        notice: impl FnMut(String, &'static str),
        notification: impl FnMut(Notification<OpenProfile>),
    ) -> Status {
        let Some((order, snapshot)) = complete else {
            return Status::Skipped;
        };
        let Some(current) = self.accept_snapshot(session, order, snapshot) else {
            return Status::Skipped;
        };
        // A rejected current projection cannot seed policy. Invalid data from the
        // bounded store below concerns the previous record.
        let bytes = match serde_json::to_vec(&Record::from_snapshot(&current)) {
            Ok(bytes) if bytes.len() <= MAX_BYTES => bytes,
            _ => return Status::InvalidSnapshot,
        };
        let (previous, status) = match replace(store, current.account, bytes) {
            Ok(previous) => (previous, Status::Committed),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                (None, Status::InvalidRecord)
            }
            // Keep the accepted baseline until a later snapshot can be committed. The
            // input's order is already consumed, so retry with a fresh observation.
            Err(_) => return Status::StorageUnavailable,
        };
        let deliveries =
            self.compare_accepted(session, order, current, previous, profile, resolve_user);
        deliver_with_profiles(session, deliveries, notice, notification);
        status
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    account: NonZeroU64,
    groups: Vec<DisplayRecord>,
    guilds: Vec<DisplayRecord>,
    friends: Vec<NonZeroU64>,
    incoming_requests: Vec<NonZeroU64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisplayRecord {
    id: NonZeroU64,
    name: String,
    icon: Option<String>,
}

impl Record {
    fn from_snapshot(snapshot: &AccountCheckpoint) -> Self {
        let mut friends = Vec::new();
        let mut incoming_requests = Vec::new();
        for (&id, kind) in &snapshot.relationships {
            match kind {
                Relationship::Friend => friends.push(id),
                Relationship::IncomingRequest => incoming_requests.push(id),
                _ => {}
            }
        }
        Self {
            version: VERSION,
            account: snapshot.account,
            groups: displays(&snapshot.groups),
            guilds: displays(&snapshot.guilds),
            friends,
            incoming_requests,
        }
    }

    fn into_snapshot(self, account: NonZeroU64) -> io::Result<AccountCheckpoint> {
        if self.version != VERSION || self.account != account {
            return Err(invalid_record());
        }
        let mut snapshot = AccountCheckpoint::new(account);
        snapshot.groups = index_displays(self.groups)?;
        snapshot.guilds = index_displays(self.guilds)?;
        for (ids, kind) in [
            (self.friends, Relationship::Friend),
            (self.incoming_requests, Relationship::IncomingRequest),
        ] {
            for id in ids {
                if snapshot.relationships.insert(id, kind).is_some() {
                    return Err(invalid_record());
                }
            }
        }
        Ok(snapshot)
    }
}

fn displays(entries: &BTreeMap<NonZeroU64, DisplayName>) -> Vec<DisplayRecord> {
    entries
        .iter()
        .map(|(&id, display)| DisplayRecord {
            id,
            name: display.name.clone(),
            icon: display.icon.clone(),
        })
        .collect()
}

fn index_displays(entries: Vec<DisplayRecord>) -> io::Result<BTreeMap<NonZeroU64, DisplayName>> {
    let mut displays = BTreeMap::new();
    for DisplayRecord { id, name, icon } in entries {
        if displays.insert(id, DisplayName { name, icon }).is_some() {
            return Err(invalid_record());
        }
    }
    Ok(displays)
}

/// Run only on an owned background job. Keep a last known guild display
/// across unavailable placeholders, without treating an outage as a departure.
pub(super) fn commit(
    store: &mut impl Store,
    current: &mut AccountCheckpoint,
) -> io::Result<Option<AccountCheckpoint>> {
    let account = current.account;
    let key = format!("relationship-notifier-checkpoint-{account}");
    store.update(&key, |bytes| {
        let previous = bytes.map(|b| decode(b, account)).transpose()?;
        if let Some(old) = &previous {
            for id in &current.unavailable_guilds {
                if let Some(display) = old.guilds.get(id) {
                    current.guilds.entry(*id).or_insert_with(|| display.clone());
                }
            }
        }
        let bytes = serde_json::to_vec(&Record::from_snapshot(current))?;
        if bytes.len() > MAX_BYTES {
            return Err(invalid_record());
        }
        Ok((bytes, previous))
    })
}

/// Check the actual owner-scoped record on the first write of a session.
/// Never include its key or any display data in the diagnostic result.
pub(super) fn round_trip(store: &PluginData, current: &AccountCheckpoint) -> bool {
    let key = format!("relationship-notifier-checkpoint-{}", current.account);
    store
        .get_bytes_bounded(&key, MAX_BYTES)
        .ok()
        .flatten()
        .is_some_and(|bytes| {
            decode(&bytes, current.account).is_ok()
                && serde_json::to_vec(&Record::from_snapshot(current))
                    .is_ok_and(|expected| bytes == expected)
        })
}

fn replace(
    store: &mut impl Store,
    account: NonZeroU64,
    bytes: Vec<u8>,
) -> io::Result<Option<AccountCheckpoint>> {
    let key = format!("relationship-notifier-checkpoint-{account}");
    store.update(&key, |previous| {
        let previous = previous.map(|bytes| decode(bytes, account)).transpose()?;
        Ok((bytes, previous))
    })
}

fn decode(bytes: &[u8], account: NonZeroU64) -> io::Result<AccountCheckpoint> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid_record());
    }
    serde_json::from_slice::<Record>(bytes)
        .map_err(|_| invalid_record())?
        .into_snapshot(account)
}

fn invalid_record() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid relationship checkpoint",
    )
}
