//! A single signed channel check after a host update, before starting Discord.
//! A missing, invalid or manual preference never authorizes an automatic download.
use embercord_core::{
    bootstrap_support,
    phoenix_installation::Installation,
    platform_settings::UpdatePreferences,
    release_manifest::HostContext,
    release_transaction::{DownloadOptions, StageOutcome, UpdateTrigger},
    release_update::{self, UpdateOutcome},
    runtime_selection,
};
use std::{
    path::Path,
    sync::atomic::AtomicBool,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub fn automatic() -> bool {
    super::pending_launch::fresh_update_preferences().is_some_and(|p| p.auto_update)
}

fn intent(
    automatic: bool,
    preference: Option<UpdatePreferences>,
) -> Option<(UpdateTrigger, UpdatePreferences)> {
    if automatic {
        return preference
            .filter(|p| p.auto_update)
            .map(|p| (UpdateTrigger::Automatic, p));
    }
    Some((
        UpdateTrigger::Manual,
        UpdatePreferences {
            auto_update: false,
            auto_update_notification: false,
        },
    ))
}

pub fn stage(root: &Path, installation: &Installation, automatic: bool) -> bool {
    let Some(source) = release_update::production_source() else {
        return false;
    };
    let Some((trigger, preferences)) =
        intent(automatic, super::pending_launch::fresh_update_preferences())
    else {
        return false;
    };
    if installation.verify_unchanged().is_err() {
        return false;
    }
    let Ok(identity) = runtime_selection::inspect_phoenix(installation.runtime_path()) else {
        return false;
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return false;
    };
    let support = bootstrap_support::compiled();
    let host = HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: identity.build_id(),
        phoenix_executable_sha256: identity.executable_sha256(),
        now: now.as_secs(),
        development_build: env!("CARGO_PKG_VERSION").ends_with("-dev"),
        installed: None,
    };
    let options = DownloadOptions {
        trigger,
        preferences,
        max_total_bytes: 256 << 20,
        total_timeout: Duration::from_secs(if automatic { 12 } else { 60 }),
        cancelled: &AtomicBool::new(false),
    };
    matches!(
        release_update::check_and_stage_for_next_launch(root, Some(source), &host, &options),
        Ok(UpdateOutcome::Staged(
            StageOutcome::PendingNextLaunch { .. }
        ))
    )
}

#[test]
fn opt_out_or_unreadable_preferences_never_authorize_a_background_check() {
    use embercord_core::platform_settings::UpdateMode;
    for mode in [None, Some(UpdateMode::Manual), Some(UpdateMode::NotifyOnly)] {
        assert!(intent(true, mode.map(UpdateMode::release_preferences)).is_none());
    }
    assert!(matches!(
        intent(true, Some(UpdateMode::Automatic.release_preferences())),
        Some((UpdateTrigger::Automatic, _))
    ));
    assert!(matches!(
        intent(false, None),
        Some((UpdateTrigger::Manual, _))
    ));
}

#[test]
fn pause_buttons_only_check_or_open_plain_discord_when_explicitly_chosen() {
    use super::windows::pause_decision;
    use windows_sys::Win32::UI::WindowsAndMessaging::{IDCANCEL, IDNO, IDOK, IDYES};

    // The first notice offers a signed check, plain Discord, or exit. After a
    // failed check, the follow-up only offers plain Discord or exit.
    for (checked, button, expected) in [
        (false, IDYES, Some(true)),
        (false, IDNO, Some(false)),
        (false, IDCANCEL, None),
        (true, IDYES, Some(false)),
        (true, IDNO, None),
        (true, IDCANCEL, None),
        (false, IDOK, None),
        (true, IDOK, None),
    ] {
        assert_eq!(pause_decision(checked, button), expected);
    }
}
