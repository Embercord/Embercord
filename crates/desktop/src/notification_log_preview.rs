//! One finite read for the log modal's authenticated storage owner.
use crate::{backup_task::TaskSlot, notification_log_record::Scope};
use embercord_core::platform_settings::MAX_DOCUMENT_BYTES;
use embercord_features::{notification_log_codec, notifications::LogEntry};
use std::ffi::c_void;

const PREVIEW_FLAG: &str = "EMBERCORD_OFFICIAL_RELATIONSHIP_LOG_PREVIEW";
const FIXTURE_TAG: &str = "EMBERCORD_OFFICIAL_DISPOSABLE_PROFILE";

type LogResult = Result<Vec<LogEntry>, ()>;
static TASK: TaskSlot<(u64, LogResult)> = TaskSlot::new();

pub(crate) fn requested() -> bool {
    std::env::var_os(PREVIEW_FLAG).is_some_and(|value| value == "1")
        && std::env::var_os(FIXTURE_TAG).is_some()
}

pub(crate) fn preview_enabled() -> bool {
    cfg!(feature = "native-development-hooks")
        && requested()
        && crate::command_runtime::ready()
        && crate::command_runtime::no_send_guard_status().0
}

pub(crate) fn scope(window: *mut c_void, app: *mut c_void) -> Option<Scope> {
    if requested() {
        return Scope::preview();
    }
    Scope::account(crate::relationship_notifier::notification_log_account(
        window, app,
    )?)
}

/// A result occupies the slot until the current modal owner takes it.
pub(crate) fn start(modal_id: u64, scope: Scope) -> bool {
    if modal_id == 0 || !TASK.try_start() {
        return false;
    }
    let started = std::thread::Builder::new()
        .name("embercord-notification-log-preview".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(|| read(&scope)).unwrap_or(Err(()));
            TASK.complete((modal_id, result));
            crate::refresh::redraw();
        });
    match started {
        Ok(thread) => {
            drop(thread);
            true
        }
        Err(_) => {
            TASK.abort_start();
            false
        }
    }
}

pub(crate) fn take() -> Option<(u64, LogResult)> {
    TASK.is_active().then(|| TASK.take()).flatten()
}

pub(crate) fn busy() -> bool {
    TASK.is_active()
}

fn read(scope: &Scope) -> LogResult {
    let (data, key) = scope.store().map_err(|_| ())?;
    let bytes = data
        .get_bytes_bounded(&key, MAX_DOCUMENT_BYTES)
        .map_err(|_| ())?;
    decode_log(bytes.as_deref())
}

fn decode_log(bytes: Option<&[u8]>) -> LogResult {
    match bytes {
        Some(bytes) => notification_log_codec::decode(bytes).map_err(|_| ()),
        None => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_log_preview_preserves_stored_order_and_lone_surrogate() {
        let bytes = br#"[
            {"title":"First","body":"\ud800a","timestamp":10,"id":"fixture-first"},
            {"title":"Second","body":"b","timestamp":42,"id":"fixture-second"}
        ]"#;
        let entries = decode_log(Some(bytes)).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].identity.id, "fixture-first");
        assert_eq!(entries[0].data.body, [0xd800, b'a' as u16]);
        assert_eq!(entries[1].identity.id, "fixture-second");
        assert_eq!(entries[1].data.body, [b'b' as u16]);
    }

    #[test]
    fn notification_log_preview_distinguishes_absent_empty_and_malformed() {
        assert_eq!(decode_log(None), Ok(Vec::new()));
        assert_eq!(decode_log(Some(b"[]")), Ok(Vec::new()));
        assert_eq!(decode_log(Some(b"")), Err(()));
        assert_eq!(decode_log(Some(b"[{}]")), Err(()));
    }
}
