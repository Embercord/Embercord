//! Native veto for a cooperating optional-report sender. No addresses, request
//! bodies or user data cross the interface. Consult the current committed profile
//! on every attempt, including when a preference changed without a plugin restart.
use super::Context;
use embercord_features::no_track::{BadgeProperties, Options, delivery::Submission};
use embercord_plugin_api::privacy::OptionalReport;
use std::{ffi::c_void, sync::atomic::Ordering};

fn permits(options: Options, kind: u32) -> bool {
    use OptionalReport as R;
    let event = |name: &'static [u8], outgoing: bool| Submission::Analytics {
        name,
        properties: BadgeProperties {
            context: if outgoing { Some(b"stream") } else { None },
            participant_type: None,
        },
    };
    let report = match kind {
        k if k == R::Analytics as u32 => Submission::IndivisibleAnalytics,
        k if k == R::GameLaunch as u32 => event(b"launch_game", false),
        k if k == R::GameHeartbeat as u32 => event(b"running_game_heartbeat", false),
        k if k == R::OutgoingStreamJoin as u32 => event(b"media_session_joined", true),
        k if k == R::OutgoingStreamStart as u32 => event(b"video_stream_started", true),
        k if k == R::OutgoingStreamEnd as u32 => event(b"video_stream_ended", true),
        k if k == R::Metrics as u32 => Submission::Metrics,
        k if k == R::Crash as u32 => Submission::CrashReport,
        k if k == R::Sentry as u32 => Submission::Sentry,
        _ => Submission::Unclassified,
    };
    options.permits(report)
}

/// # Safety
/// The plugin must pass back its original, process-lifetime host context.
pub(super) unsafe extern "C" fn check(context: *mut c_void, kind: u32) -> u32 {
    if context.is_null() || !context.cast::<Context>().is_aligned() {
        return 0;
    }
    // SAFETY: the host pins this allocation and only shares immutable references.
    let context = unsafe { &*context.cast::<Context>() };
    let allowed = std::panic::catch_unwind(|| {
        if !context.reports_active.load(Ordering::Acquire) {
            return false;
        }
        let Ok(profile) = crate::config::policy_snapshot() else {
            return false;
        };
        profile
            .plugins
            .get(&context.package)
            .is_some_and(|p| p.requested_enabled)
            && crate::privacy_science::saved_options(&profile)
                .is_ok_and(|options| permits(options, kind))
            && context.reports_active.load(Ordering::Acquire)
    });
    u32::from(allowed.unwrap_or(false))
}

#[cfg(test)]
pub(super) fn test_sender(module: *mut c_void, profile: &embercord_core::Profile) {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::Mutex,
        time::Duration,
    };
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
    type Run = unsafe extern "C" fn(extern "C" fn(u32) -> u32) -> u32;
    static RECEIVER: Mutex<Option<TcpStream>> = Mutex::new(None);
    static REVOKE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    extern "C" fn deliver(marker: u32) -> u32 {
        std::panic::catch_unwind(|| {
            if REVOKE.swap(false, Ordering::AcqRel) {
                let mut changed = (*crate::config::policy_snapshot().unwrap()).clone();
                changed
                    .preference_or_insert("NoTrack", true)
                    .settings
                    .insert("allowBadgeTracking".into(), false.into());
                crate::config::publish(changed);
                return 0; // A failed attempt. The DLL must recheck the queued records.
            }
            let mut socket = RECEIVER.lock().unwrap();
            u32::from(
                socket
                    .as_mut()
                    .unwrap()
                    .write_all(&marker.to_le_bytes())
                    .is_ok(),
            )
        })
        .unwrap_or(0)
    }
    // SAFETY: the isolated lifecycle harness pins the known example DLL for this test.
    let run: Run = unsafe {
        std::mem::transmute(
            GetProcAddress(module, c"embercord_example_reports".as_ptr().cast()).unwrap(),
        )
    };
    let verify =
        |label: &str, block: bool, badges: serde_json::Value, retry: bool, expected: &[u32]| {
            let mut saved = profile.clone();
            let prefs = &mut saved.preference_or_insert("NoTrack", true).settings;
            prefs.insert("disableAnalytics".into(), block.into());
            prefs.insert("allowBadgeTracking".into(), badges);
            crate::config::publish(saved);
            let server = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let stream =
                TcpStream::connect_timeout(&server.local_addr().unwrap(), Duration::from_secs(3))
                    .unwrap();
            let (mut receive, _) = server.accept().unwrap();
            receive
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            *RECEIVER.lock().unwrap() = Some(stream);
            REVOKE.store(retry, Ordering::Release);
            // SAFETY: fixed primitive ABI, synchronous callback, nine synthetic markers only.
            let cancelled = unsafe { run(deliver) };
            drop(RECEIVER.lock().unwrap().take());
            let mut bytes = Vec::new();
            receive.read_to_end(&mut bytes).unwrap();
            assert!(!REVOKE.load(Ordering::Acquire), "retry path not reached");
            assert_eq!(
                bytes,
                expected
                    .iter()
                    .flat_map(|k| k.to_le_bytes())
                    .collect::<Vec<_>>(),
                "{label}"
            );
            assert_eq!(cancelled as usize, 9 - expected.len(), "{label}");
            eprintln!(
                "DLL -> loopback {label}: {} delivered, {cancelled} cancelled",
                expected.len()
            );
        };
    verify(
        "badge exception",
        true,
        true.into(),
        false,
        &[2, 3, 4, 5, 6],
    );
    verify("full blocking", true, false.into(), false, &[]);
    verify(
        "blocking off",
        false,
        false.into(),
        false,
        &[1, 2, 3, 4, 5, 6],
    );
    verify("invalid preference", false, "invalid".into(), false, &[]);
    verify("revoked before retry", true, true.into(), true, &[]);
    crate::config::publish(profile.clone());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_reports_match_saved_choices_and_deny_unknown_ids() {
        for disable_analytics in [false, true] {
            for allow_badge_tracking in [false, true] {
                let options = Options {
                    disable_analytics,
                    allow_badge_tracking,
                };
                assert_eq!(permits(options, 1), !disable_analytics);
                for kind in 2..=6 {
                    assert_eq!(
                        permits(options, kind),
                        !disable_analytics || allow_badge_tracking
                    );
                }
                for kind in [0, 7, 8, 9, 10, u32::MAX] {
                    assert!(!permits(options, kind));
                }
            }
        }
    }
}
