//! Read-only startup diagnostics for one launch.
//!
//! Every value here is a local observation of this launch: a version string,
//! a clock reading or a bounded journal counter. Nothing authenticates, gates
//! or retains native process state, and a missing value never fails startup.
//! The measurement harness records the launch request and the window timing
//! externally; this module supplies the app-side half of the same report.

use std::{
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const JOURNAL_FILE: &str = "launch-journal.json";
const JOURNAL_MAX_BYTES: u64 = 256;
// Windows FILETIME epoch offset: 100-nanosecond ticks between 1601-01-01 and
// 1970-01-01 (11644473600 seconds).
const FILETIME_EPOCH_DELTA: u64 = 116_444_736_000_000_000;

static FIRST_FRAME: AtomicU64 = AtomicU64::new(0);

fn now_unix_us() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_micros()).ok())
}

/// The host Phoenix version from one installation directory name: the official
/// convention keeps the executable in a `phoenix-<version>` directory. Bounded
/// and fail-closed; no install-state metadata or full-file hash is read here.
fn version_from_directory_name(name: &str) -> Option<String> {
    let version = name.strip_prefix("phoenix-")?;
    if version.is_empty()
        || version.len() > 32
        || !version.bytes().all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return None;
    }
    Some(version.to_owned())
}

pub(crate) fn discord_version() -> Option<String> {
    let executable = std::env::current_exe().ok()?;
    let directory = executable.parent()?;
    version_from_directory_name(directory.file_name()?.to_str()?)
}

/// The process creation time as Unix microseconds. The launcher starts the
/// suspended host shortly after the launch request, so this is the app-side
/// anchor for the launch; the harness records the launch request itself.
pub(crate) fn process_started_unix_us() -> Option<u64> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetProcessTimes, GetCurrentProcess},
    };
    // SAFETY: the current process handle is valid for the process lifetime and
    // the four output FILETIME values are fully written by the call.
    unsafe {
        let mut creation = std::mem::zeroed::<FILETIME>();
        let mut exit = std::mem::zeroed::<FILETIME>();
        let mut kernel = std::mem::zeroed::<FILETIME>();
        let mut user = std::mem::zeroed::<FILETIME>();
        if GetProcessTimes(
            GetCurrentProcess(),
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        ) == 0
        {
            return None;
        }
        let ticks =
            (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
        ticks
            .checked_sub(FILETIME_EPOCH_DELTA)?
            .checked_div(10)
    }
}

/// Record the first verified native frame observation for this launch. The
/// health capability only observes frames on a pending launch; ordinary
/// launches leave this unset and the harness measures the window externally.
pub(crate) fn note_first_frame() {
    if FIRST_FRAME.load(Ordering::Relaxed) != 0 {
        return;
    }
    if let Some(now) = now_unix_us() {
        let _ = FIRST_FRAME.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
    }
}

pub(crate) fn first_frame_unix_us() -> Option<u64> {
    match FIRST_FRAME.load(Ordering::Relaxed) {
        0 => None,
        value => Some(value),
    }
}

fn journal_path() -> Option<std::path::PathBuf> {
    Some(embercord_core::data_directory().ok()?.join(JOURNAL_FILE))
}

/// One bounded launch journal entry: the number of launches recorded for this
/// data directory. Best effort in both directions — a missing, damaged or
/// oversized journal neither fails nor blocks the launch.
fn read_journal_at(path: Option<&Path>) -> Option<u64> {
    let path = path?;
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > JOURNAL_MAX_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    if value.get("schema")?.as_u64()? != 1 {
        return None;
    }
    value.get("launches")?.as_u64()
}

/// Pure launch-kind classification. A launch carrying a pending update commit
/// is a post-update launch; otherwise the journal count decides first versus
/// subsequent.
fn classify(previous: Option<u64>, post_update: bool) -> &'static str {
    if post_update {
        "post_update"
    } else if previous.unwrap_or(0) == 0 {
        "first"
    } else {
        "subsequent"
    }
}

/// Classify this launch and record it in the journal. The write is best
/// effort; a failed journal never changes the reported kind or count.
pub(crate) fn record_launch(post_update: bool) -> (&'static str, u64) {
    let path = journal_path();
    let previous = read_journal_at(path.as_deref());
    let kind = classify(previous, post_update);
    let count = previous.unwrap_or(0).saturating_add(1);
    if let Some(path) = path {
        let record = serde_json::json!({"schema": 1, "launches": count});
        if let Ok(bytes) = serde_json::to_vec(&record) {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(path, bytes);
        }
    }
    (kind, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_version_requires_the_official_directory_convention() {
        assert_eq!(
            version_from_directory_name("phoenix-2.0.101989").as_deref(),
            Some("2.0.101989")
        );
        assert_eq!(version_from_directory_name("Discord"), None);
        assert_eq!(version_from_directory_name("phoenix-"), None);
        assert_eq!(version_from_directory_name("phoenix-2.0.101989-beta"), None);
        assert_eq!(
            version_from_directory_name(&format!("phoenix-{}", "1".repeat(33))),
            None
        );
    }

    #[test]
    fn the_process_start_anchor_is_a_plausible_unix_time() {
        let started = process_started_unix_us().expect("the process creation time");
        // After 2020-01-01 and before 2100, in microseconds.
        assert!(started > 1_577_836_800_000_000);
        assert!(started < 4_102_444_800_000_000);
    }

    #[test]
    fn the_first_frame_observation_is_recorded_once() {
        note_first_frame();
        let first = first_frame_unix_us();
        note_first_frame();
        assert_eq!(first, first_frame_unix_us());
        assert!(first.is_some());
    }

    #[test]
    fn the_launch_kind_covers_first_subsequent_and_post_update() {
        assert_eq!(classify(None, false), "first");
        assert_eq!(classify(Some(0), false), "first");
        assert_eq!(classify(Some(1), false), "subsequent");
        assert_eq!(classify(Some(7), false), "subsequent");
        // A pending update commit wins regardless of the journal count.
        assert_eq!(classify(None, true), "post_update");
        assert_eq!(classify(Some(7), true), "post_update");
    }

    #[test]
    fn a_damaged_journal_is_never_a_startup_failure() {
        // A missing data directory (offline tools) yields no journal read and
        // a first-launch classification without panicking.
        assert_eq!(read_journal_at(None), None);
        assert_eq!(read_journal_at(Some(Path::new("/definitely/missing/journal.json"))), None);
    }
}