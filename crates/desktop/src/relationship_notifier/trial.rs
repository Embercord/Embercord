//! Isolated, no-send demonstration. Require the actual signed account projection
//! to succeed, then replace its contents before writing any disposable data.
use super::{events::Change, lifecycle::Batch, *};
use embercord_core::plugin_data::PluginData;
use std::{io, num::NonZeroU64 as Id};

use std::sync::atomic::{AtomicU64, Ordering};
static STEPS: AtomicU64 = AtomicU64::new(0);
static SAVED: AtomicU64 = AtomicU64::new(0);
pub(super) fn mark(bit: u8) {
    STEPS.fetch_or(1u64 << bit, Ordering::Relaxed);
}
/// Only a stage set. Never include event bodies, keys, IDs or counts.
pub(super) fn flush() {
    let bits = STEPS.load(Ordering::Relaxed);
    if bits != 0
        && SAVED.swap(bits, Ordering::Relaxed) != bits
        && ready()
        && let Ok(dir) = embercord_core::data_directory()
    {
        let steps: Vec<u8> = (0..64).filter(|n| bits & (1u64 << n) != 0).collect();
        if let Ok(bytes) = serde_json::to_vec(&steps) {
            let _ = std::fs::write(dir.join("relationship-stages.json"), bytes);
        }
    }
}

pub(super) fn requested() -> bool {
    std::env::var("EMBERCORD_OFFICIAL_RELATIONSHIP_TRIAL").as_deref() == Ok("1")
        && std::env::var_os("EMBERCORD_OFFICIAL_DISPOSABLE_PROFILE").is_some()
        && crate::config::active_profile(ID).is_some()
}
pub(super) fn ready() -> bool {
    requested()
        && crate::command_runtime::ready()
        && crate::command_runtime::no_send_guard_status().0
}
pub(super) fn store() -> io::Result<PluginData> {
    if !ready() {
        return Err(io::Error::other("Guarded relationship session unavailable"));
    }
    let tag = std::env::var("EMBERCORD_OFFICIAL_DISPOSABLE_PROFILE")
        .map_err(|_| io::Error::other("Missing isolated profile"))?;
    PluginData::open_fixture(&tag)
}
pub(super) fn substitute(store: &mut PluginData, batch: &mut Batch, first: bool) -> io::Result<()> {
    let account = batch.current.account;
    batch.current = AccountCheckpoint::new(account);
    batch.changes.clear();
    batch.users.clear();
    if first {
        let group = Id::new(21).unwrap();
        let server = Id::new(22).unwrap();
        let display = |name: &str| DisplayName {
            name: name.to_string(),
            icon: None,
        };
        let mut seed = AccountCheckpoint::new(account);
        seed.groups.insert(group, display("Embercord Test Group"));
        seed.guilds.insert(server, display("Embercord Test Server"));
        seed.relationships.insert(account, Relationship::Friend);
        checkpoint::commit(store, &mut seed)?;
        batch
            .users
            .insert(account, display("Embercord Test (your profile)"));
        batch.changes = vec![
            Change::Login,
            Change::Removed(account, Some(Relationship::Friend)),
            Change::Group(group),
            Change::Group(group),
        ];
        // The server is absent on reconnect with no preceding live removal.
    }
    Ok(())
}
