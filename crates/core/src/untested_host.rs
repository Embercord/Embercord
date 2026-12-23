//! Startup guard for Discord builds that the signed release does not list as tested.
//!
//! An untested host is allowed to run Embercord. Each feature still attaches only when its own
//! locator validates. This guard stops a crash or restart loop: every untested start is recorded
//! as pending before launch and settled by the launcher once startup health is confirmed. A start
//! that never settles (crash, hang, killed launcher, power loss) or that fails counts as a failed
//! start. After `MAX_FAILED_STARTS` failures in a row for the same release and Discord executable,
//! the launcher opens plain Discord until either of them changes.

use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

/// Child-only marker set by the launcher for an untested host. The launcher always strips an
/// inherited copy, so the runtime only sees it when the launcher decided the host is untested.
/// The value names the start (`release_id:phoenix_sha256`) so the runtime can settle it.
pub const ENV_KEY: &str = "EMBERCORD_HOST_UNTESTED";
/// Short status for Setup and other UI surfaces.
pub const NOTICE: &str = "Not tested with this Discord version \u{2014} some features may be off.";
/// Prefix for the runtime's in-app warning; the runtime appends the features that stayed off.
pub const RUNTIME_NOTICE: &str = "This Discord version isn't tested yet. Some features are off";
/// Per-plugin notice for a feature that did not attach on an untested host.
pub const FEATURE_NOTICE: &str =
    "This Discord version isn't tested yet, so this feature is off. Your setting is saved.";
/// Consecutive failed untested starts before plain Discord is used instead.
pub const MAX_FAILED_STARTS: u32 = 2;
pub const FILE: &str = "untested-host.json";
const MAX_BYTES: u64 = 16 * 1024;
const MAX_REASON: usize = 512;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: u32,
    release_id: String,
    phoenix_sha256: String,
    /// A start was launched and has not been settled yet.
    pending: bool,
    failures: u32,
    reason: Option<String>,
    /// The user was told once that this combination now opens plain Discord.
    notified: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    /// Launch Embercord; the start is recorded as pending.
    Attempt,
    /// Open plain Discord. `notify` is true only the first time for this combination.
    PlainDiscord { reason: String, notify: bool },
}

pub fn encode_key(release_id: &str, phoenix_sha256: &str) -> String {
    format!("{release_id}:{phoenix_sha256}")
}

/// Accepts only two lowercase 64-digit hex identifiers, as the launcher writes them.
pub fn decode_key(value: &str) -> Option<(&str, &str)> {
    let (release_id, phoenix_sha256) = value.split_once(':')?;
    let hex = |v: &str| {
        v.len() == 64
            && v.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    };
    (hex(release_id) && hex(phoenix_sha256)).then_some((release_id, phoenix_sha256))
}

pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE)
}

fn load(path: &Path, release_id: &str, phoenix_sha256: &str) -> State {
    let fresh = || State {
        schema: 1,
        release_id: release_id.to_owned(),
        phoenix_sha256: phoenix_sha256.to_owned(),
        ..State::default()
    };
    let Ok(meta) = fs::metadata(path) else {
        return fresh();
    };
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return fresh();
    }
    match fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<State>(&bytes).ok())
    {
        Some(state)
            if state.schema == 1
                && state.release_id == release_id
                && state.phoenix_sha256 == phoenix_sha256 =>
        {
            state
        }
        // A different release or Discord build starts over with a clean record.
        _ => fresh(),
    }
}

fn store(path: &Path, state: &State) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(state).map_err(io::Error::other)?;
    // Launcher and runtime may settle the same start; never share a temporary file.
    let next = path.with_extension(format!("json.{}.next", std::process::id()));
    {
        let mut file = fs::File::create(&next)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    fs::rename(&next, path).inspect_err(|_| {
        let _ = fs::remove_file(&next);
    })
}

fn bounded(reason: &str) -> String {
    reason.chars().take(MAX_REASON).collect()
}

/// Call before launching Embercord on an untested host. Records the start as pending.
/// If the record cannot be written, the guard cannot protect the next start, so it refuses.
pub fn begin(data_dir: &Path, release_id: &str, phoenix_sha256: &str) -> Decision {
    let path = path(data_dir);
    let mut state = load(&path, release_id, phoenix_sha256);
    if state.pending {
        // The previous start never reported back: treat it as a crash or hang.
        state.pending = false;
        state.failures = state.failures.saturating_add(1);
        state.reason =
            Some("Discord closed or stopped responding before Embercord finished starting.".into());
    }
    if state.failures >= MAX_FAILED_STARTS {
        let notify = !state.notified;
        state.notified = true;
        let reason = state
            .reason
            .clone()
            .unwrap_or_else(|| "Embercord did not start on this Discord version.".into());
        let _ = store(&path, &state);
        return Decision::PlainDiscord { reason, notify };
    }
    state.pending = true;
    match store(&path, &state) {
        Ok(()) => Decision::Attempt,
        Err(_) => Decision::PlainDiscord {
            reason: "Embercord could not record its startup check for this Discord version.".into(),
            notify: true,
        },
    }
}

/// Startup health was confirmed: clear the failure count for this combination.
pub fn healthy(data_dir: &Path, release_id: &str, phoenix_sha256: &str) -> io::Result<()> {
    let path = path(data_dir);
    let mut state = load(&path, release_id, phoenix_sha256);
    state.pending = false;
    state.failures = 0;
    state.reason = None;
    state.notified = false;
    store(&path, &state)
}

/// The start failed before health. Returns true once plain Discord will be used next time.
pub fn failed(
    data_dir: &Path,
    release_id: &str,
    phoenix_sha256: &str,
    reason: &str,
) -> io::Result<bool> {
    let path = path(data_dir);
    let mut state = load(&path, release_id, phoenix_sha256);
    state.pending = false;
    state.failures = state.failures.saturating_add(1);
    state.reason = Some(bounded(reason));
    store(&path, &state)?;
    Ok(state.failures >= MAX_FAILED_STARTS)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(
                format!(
                    "embercord-untested-{name}-{}-{:?}",
                    std::process::id(),
                    std::time::SystemTime::now()
                )
                .replace([':', ' ', '{', '}', ','], "-"),
            );
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    const R: &str = "release";
    const P: &str = "phoenix";

    fn plain(decision: Decision) -> (String, bool) {
        match decision {
            Decision::PlainDiscord { reason, notify } => (reason, notify),
            Decision::Attempt => panic!("expected plain Discord"),
        }
    }

    #[test]
    fn start_keys_round_trip_and_reject_anything_else() {
        let (r, p) = ("a".repeat(64), "b".repeat(64));
        assert_eq!(
            decode_key(&encode_key(&r, &p)),
            Some((r.as_str(), p.as_str()))
        );
        for bad in [
            "1".to_owned(),
            "a:b".to_owned(),
            format!("{r}:{}", "B".repeat(64)),
            format!("{r}:{p}:x"),
        ] {
            assert_eq!(decode_key(&bad), None);
        }
    }

    #[test]
    fn a_start_settled_later_by_the_runtime_is_not_a_failure() {
        let t = Temp::new("late");
        // Launcher timed out and left Discord running; the runtime reached health afterwards.
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
        healthy(&t.0, R, P).unwrap();
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
        healthy(&t.0, R, P).unwrap();
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
    }

    #[test]
    fn healthy_starts_never_trip_the_guard() {
        let t = Temp::new("healthy");
        for _ in 0..5 {
            assert_eq!(begin(&t.0, R, P), Decision::Attempt);
            healthy(&t.0, R, P).unwrap();
        }
    }

    #[test]
    fn crash_before_health_falls_back_to_plain_discord_and_stops_retrying() {
        let t = Temp::new("crash");
        // First start crashes before the launcher can settle it (no report at all).
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
        // Second start: the unsettled first one counts as one failure; one retry is allowed.
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
        // That retry also never settles: plain Discord from now on, notified once.
        let (reason, notify) = plain(begin(&t.0, R, P));
        assert!(reason.contains("before Embercord finished starting"));
        assert!(notify);
        for _ in 0..10 {
            let (_, notify) = plain(begin(&t.0, R, P));
            assert!(!notify);
        }
    }

    #[test]
    fn reported_failures_count_and_a_success_resets_them() {
        let t = Temp::new("reported");
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
        assert!(!failed(&t.0, R, P, "exit 0xEC03").unwrap());
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
        healthy(&t.0, R, P).unwrap();
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
        assert!(!failed(&t.0, R, P, "exit 0xEC03").unwrap());
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
        assert!(failed(&t.0, R, P, "exit 0xEC03").unwrap());
        let (reason, notify) = plain(begin(&t.0, R, P));
        assert_eq!((reason.as_str(), notify), ("exit 0xEC03", true));
    }

    #[test]
    fn a_new_release_or_discord_build_gets_a_fresh_attempt() {
        let t = Temp::new("fresh");
        for _ in 0..3 {
            let _ = begin(&t.0, R, P);
        }
        assert!(matches!(begin(&t.0, R, P), Decision::PlainDiscord { .. }));
        assert_eq!(begin(&t.0, "other release", P), Decision::Attempt);
        assert_eq!(begin(&t.0, R, "updated phoenix"), Decision::Attempt);
    }

    #[test]
    fn damaged_records_start_over_and_unwritable_records_refuse() {
        let t = Temp::new("damaged");
        fs::write(path(&t.0), b"{").unwrap();
        assert_eq!(begin(&t.0, R, P), Decision::Attempt);
        // A directory in place of the record cannot be replaced: the guard refuses to run blind.
        let blocked = Temp::new("blocked");
        fs::create_dir_all(path(&blocked.0)).unwrap();
        fs::write(path(&blocked.0).join("keep"), b"x").unwrap();
        assert!(matches!(
            begin(&blocked.0, R, P),
            Decision::PlainDiscord { notify: true, .. }
        ));
    }
}
