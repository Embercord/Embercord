//! Guarded local click receipt. Only aggregate flags leave the callback.
//! This feature has no path to stock acknowledgement submission.
use super::{BulkAck, policy};
use serde::Serialize;
use std::sync::{Mutex, OnceLock};

pub(super) fn requested() -> bool {
    std::env::var("EMBERCORD_OFFICIAL_READ_ALL_RECORDER").as_deref() == Ok("1")
}
#[derive(Default, Serialize)]
struct Receipt {
    ready: bool,
    rail: bool,
    owner: bool,
    captured: bool,
    nonempty: u32,
    empty: u32,
    null_message: bool,
    clicks: u32,
    rejected: u32,
    failure: Option<&'static str>,
}

impl Receipt {
    fn save(&self) -> Option<()> {
        let path = embercord_core::data_directory()
            .ok()?
            .join("read-all-receipt.json");
        std::fs::write(path, serde_json::to_vec(self).ok()?).ok()
    }
}
static DATA: OnceLock<Mutex<Receipt>> = OnceLock::new();
pub(super) fn begin() -> Result<(), String> {
    if !crate::command_runtime::no_send_guard_status().0 {
        return Err("Read All recording requires the no-send guard".into());
    }
    let initial = Receipt {
        ready: true,
        ..Receipt::default()
    };
    initial.save().ok_or("Read All recorder unavailable")?;
    DATA.set(Mutex::new(initial))
        .map_err(|_| "Read All recorder already started".into())
}
pub(super) fn render(owner: bool) {
    if let Some(data) = DATA.get()
        && let Ok(mut r) = data.lock()
        && (!r.rail || (!r.owner && owner))
    {
        r.rail = true;
        r.owner |= owner;
        let _ = r.save();
    }
}
pub(super) fn stage(name: &'static str) {
    if let Some(data) = DATA.get()
        && let Ok(mut r) = data.lock()
    {
        r.failure = Some(name);
    }
}
pub(super) fn record(request: &BulkAck) -> Option<()> {
    if !crate::command_runtime::no_send_guard_status().0
        || request.context != policy::Context::App
        || request
            .channels
            .iter()
            .any(|entry| entry.read_state_type != policy::CHANNEL_READ_STATE)
    {
        return None;
    }
    let mut r = DATA.get()?.lock().ok()?;
    r.captured = true;
    if request.channels.is_empty() {
        r.empty = r.empty.saturating_add(1);
    } else {
        r.nonempty = r.nonempty.saturating_add(1);
    }
    r.null_message |= request
        .channels
        .iter()
        .any(|entry| entry.message_id.is_none());
    Some(())
}
pub(super) fn outcome(result: Option<()>) {
    if let Some(data) = DATA.get()
        && let Ok(mut r) = data.lock()
    {
        if result.is_some() {
            r.clicks = r.clicks.saturating_add(1);
            r.failure = None;
        } else {
            r.rejected = r.rejected.saturating_add(1);
        }
        let _ = r.save();
    }
}
