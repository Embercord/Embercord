use embercord_core::{
    Profile,
    backups::{self, ExportScope, ImportKind},
    import_vencord_bytes,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "embercord-backups-{}-{nonce}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // The fixture creates only flat files and one empty failure-target directory.
        let _ = fs::remove_dir(self.path("blocked.json"));
        for entry in fs::read_dir(&self.0).into_iter().flatten().flatten() {
            let _ = fs::remove_file(entry.path());
        }
        let _ = fs::remove_dir(&self.0);
    }
}

fn private_profile() -> Profile {
    let mut profile = Profile::default();
    import_vencord_bytes(br#"{"settings":{"autoUpdate":false,"unknownGlobal":null,"plugins":{"Unknown":{"enabled":false,"privateOption":{"unknown":[false,null]}}}},"quickCss":"/* synthetic */\r\n","futureBackup":0}"#, &mut profile).unwrap();
    profile
        .extra
        .insert("futureProfile".into(), json!({"private": "synthetic-only"}));
    profile
}

#[test]
fn all_export_scopes_have_exact_private_or_shareable_contents() {
    let profile = private_profile();
    let private = backups::export_bytes(&profile, ExportScope::PrivateSettings).unwrap();
    let restored = backups::prepare_import(&Profile::default(), &private).unwrap();
    assert_eq!(restored.kind, ImportKind::PrivateSettings);
    assert_eq!(restored.profile, profile);
    let source: Value = serde_json::from_slice(
        &backups::export_bytes(&profile, ExportScope::VencordCompatible).unwrap(),
    )
    .unwrap();
    assert_eq!(source["settings"]["autoUpdate"], false);
    assert_eq!(source["quickCss"], "/* synthetic */\r\n");
    assert_eq!(
        source["settings"]["plugins"]["Unknown"]["privateOption"],
        json!({"unknown":[false,null]})
    );
    assert!(!source.as_object().unwrap().contains_key("futureProfile"));
    let shared: Value = serde_json::from_slice(
        &backups::export_bytes(&profile, ExportScope::ShareableSwitches).unwrap(),
    )
    .unwrap();
    assert_eq!(
        shared,
        json!({
            "embercord_backup_format":"private-settings-v1",
            "profile":{"schema_version":1,"plugins":{"Unknown":{"requested_enabled":false,"settings":{}}}}
        })
    );
}

#[test]
fn private_restore_replaces_while_source_import_merges_matching_values() {
    let current = private_profile();
    let mut replacement = Profile::default();
    import_vencord_bytes(
        br#"{"plugins":{"Other":{"enabled":true}},"autoUpdate":true}"#,
        &mut replacement,
    )
    .unwrap();
    let prepared =
        backups::prepare_import(&current, &replacement.to_private_bytes().unwrap()).unwrap();
    assert_eq!(prepared.kind, ImportKind::PrivateSettings);
    assert_eq!(prepared.profile, replacement);
    assert!(!prepared.profile.plugins.contains_key("Unknown"));
    let prepared = backups::prepare_import(
        &current,
        br#"{"settings":{"autoUpdate":true,"plugins":{"Other":{"enabled":true}}},"quickCss":""}"#,
    )
    .unwrap();
    assert_eq!(prepared.kind, ImportKind::VencordSettings);
    assert!(
        prepared.profile.plugins.contains_key("Unknown")
            && prepared.profile.plugins.contains_key("Other")
    );
    assert_eq!(prepared.profile.platform.quick_css(), "");
    let prepared =
        backups::prepare_import(&current, br#"{"autoUpdate":true,"plugins":{}}"#).unwrap();
    assert_eq!(prepared.kind, ImportKind::VencordBareSettings);
    assert_eq!(
        prepared.profile.platform.quick_css(),
        current.platform.quick_css()
    );
}

#[test]
fn no_track_merge_keeps_explicit_privacy_choices_missing_from_older_sources() {
    let mut profile = private_profile();
    import_vencord_bytes(
        br#"{"plugins":{"NoTrack":{"disableAnalytics":true,"allowBadgeTracking":false}}}"#,
        &mut profile,
    )
    .unwrap();
    for incoming in [
        br#"{"plugins":{"NoTrack":{"enabled":true}}}"#.as_slice(),
        br#"{"settings":{"plugins":{"NoTrack":{"disableAnalytics":null,"allowBadgeTracking":null}}},"quickCss":""}"#,
    ] {
        let saved = backups::prepare_import(&profile, incoming).unwrap().profile;
        let settings = &saved.plugins["NoTrack"].settings;
        assert_eq!(settings["disableAnalytics"], true);
        assert_eq!(settings["allowBadgeTracking"], false);
        assert_eq!(saved.plugins["Unknown"], profile.plugins["Unknown"]);
    }
    import_vencord_bytes(
        br#"{"plugins":{"NoTrack":{"disableAnalytics":false,"allowBadgeTracking":true}}}"#,
        &mut profile,
    )
    .unwrap();
    let exported = backups::export_bytes(&profile, ExportScope::VencordCompatible).unwrap();
    let restored = backups::prepare_import(&Profile::default(), &exported)
        .unwrap()
        .profile;
    assert_eq!(
        restored.plugins["NoTrack"].settings["disableAnalytics"],
        false
    );
    assert_eq!(
        restored.plugins["NoTrack"].settings["allowBadgeTracking"],
        true
    );
}

#[test]
fn no_track_private_round_trip_keeps_choices_out_of_shareable_exports() {
    let fixture = Fixture::new();
    let live = fixture.path("profile.json");
    let mut current = Profile::default();
    current.save(&live).unwrap();
    let mut public = None;
    for block in [true, false] {
        for badges in [true, false] {
            let mut profile = Profile::default();
            let pref = profile.preference_or_insert("NoTrack", true);
            pref.settings
                .insert("disableAnalytics".into(), block.into());
            pref.settings
                .insert("allowBadgeTracking".into(), badges.into());
            // Switch-only backups deliberately omit every option. The output must
            // be identical no matter which combination of privacy choices is saved.
            let shared = backups::export_bytes(&profile, ExportScope::ShareableSwitches).unwrap();
            let expected = public.get_or_insert_with(|| shared.clone());
            assert_eq!(expected, &shared);
            let restored = backups::prepare_import(&Profile::default(), &shared).unwrap();
            assert!(restored.profile.plugins["NoTrack"].settings.is_empty());
            for scope in [ExportScope::PrivateSettings, ExportScope::VencordCompatible] {
                let exported = backups::export_bytes(&profile, scope).unwrap();
                let previous = current.preference_or_insert("NoTrack", true);
                previous
                    .settings
                    .insert("disableAnalytics".into(), (!block).into());
                previous
                    .settings
                    .insert("allowBadgeTracking".into(), (!badges).into());
                current.save(&live).unwrap();
                current = backups::commit_import(&current, &exported, &live)
                    .unwrap()
                    .profile;
                let reloaded = Profile::load_existing(&live).unwrap();
                assert_eq!(current, reloaded);
                assert_eq!(reloaded.plugins["NoTrack"], profile.plugins["NoTrack"]);
            }
        }
    }
}

#[test]
fn successful_file_export_and_import_round_trip_preserve_every_current_profile_field() {
    let fixture = Fixture::new();
    let profile = private_profile();
    let backup = fixture.path("backup.json");
    let live = fixture.path("profile.json");
    Profile::default().save(&live).unwrap();
    backups::ensure_export_destination(&backup, &live).unwrap();
    backups::write_export(
        &backup,
        &backups::export_bytes(&profile, ExportScope::PrivateSettings).unwrap(),
    )
    .unwrap();
    let selected = backups::read_import(&backup).unwrap();
    let prepared = backups::commit_import(&Profile::default(), &selected, &live).unwrap();
    assert_eq!(prepared.profile, profile);
    assert_eq!(Profile::load(&live).unwrap(), profile);
}

#[test]
fn malformed_import_failed_commit_and_failed_export_preserve_existing_files_and_snapshot() {
    let fixture = Fixture::new();
    let current = private_profile();
    let live = fixture.path("profile.json");
    current.save(&live).unwrap();
    let before = fs::read(&live).unwrap();
    assert!(
        backups::commit_import(&current, br#"{"settings":{},"quickCss":null}"#, &live).is_err()
    );
    assert_eq!(fs::read(&live).unwrap(), before);
    fs::create_dir(fixture.path("blocked.json")).unwrap();
    assert!(
        backups::commit_import(
            &current,
            &Profile::default().to_private_bytes().unwrap(),
            &fixture.path("blocked.json")
        )
        .is_err()
    );
    assert_eq!(current, private_profile());
    let backup = fixture.path("backup.json");
    fs::write(&backup, b"existing backup").unwrap();
    assert!(backups::write_export(&backup, b"invalid JSON").is_err());
    assert_eq!(fs::read(&backup).unwrap(), b"existing backup");
    assert!(
        backups::write_export(
            &fixture.path("blocked.json"),
            &current.to_private_bytes().unwrap()
        )
        .is_err()
    );
    assert!(fs::read_dir(&fixture.0).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")
    }));
    assert_eq!(fs::read(&live).unwrap(), before);
}

#[test]
fn active_profile_alias_is_rejected_and_oversized_input_is_bounded() {
    let fixture = Fixture::new();
    let live = fixture.path("profile.json");
    Profile::default().save(&live).unwrap();
    assert!(backups::ensure_export_destination(&live, &live).is_err());
    assert!(
        backups::ensure_export_destination(&fixture.0.join(".").join("profile.json"), &live)
            .is_err()
    );
    let oversized = fixture.path("oversized.json");
    fs::write(
        &oversized,
        vec![b' '; embercord_core::platform_settings::MAX_DOCUMENT_BYTES + 1],
    )
    .unwrap();
    assert!(backups::read_import(&oversized).is_err());
}

#[test]
fn import_revision_rejects_preexisting_stale_memory_and_changes_during_dialog() {
    let fixture = Fixture::new();
    let path = fixture.path("profile.json");
    let original = private_profile();
    original.save(&path).unwrap();
    assert!(backups::capture_import_revision(&Profile::default(), &path).is_err());
    let revision = backups::capture_import_revision(&original, &path).unwrap();
    let mut edited = original.clone();
    edited
        .platform
        .settings_mut()
        .insert("newEdit".into(), json!({"keep": false}));
    let source = br#"{"settings":{"autoUpdate":true},"quickCss":"replacement"}"#;
    let error = backups::commit_import_if_unchanged(&edited, source, &path, &revision)
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(Profile::load(&path).unwrap(), original);
    assert_eq!(edited.platform.settings()["newEdit"], json!({"keep":false}));
    edited.save(&path).unwrap();
    let error = backups::commit_import_if_unchanged(&original, source, &path, &revision)
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(Profile::load(&path).unwrap(), edited);
    assert!(fs::read_dir(&fixture.0).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")
    }));
}

#[test]
fn import_revision_tracks_file_creation_deletion_and_is_not_reusable_after_commit() {
    let fixture = Fixture::new();
    let path = fixture.path("profile.json");
    let current = Profile::default();
    let revision = backups::capture_import_revision(&current, &path).unwrap();
    let newer = private_profile();
    newer.save(&path).unwrap();
    let source = current.to_private_bytes().unwrap();
    assert_eq!(
        backups::commit_import_if_unchanged(&current, &source, &path, &revision)
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(Profile::load(&path).unwrap(), newer);
    let revision = backups::capture_import_revision(&newer, &path).unwrap();
    fs::remove_file(&path).unwrap();
    assert_eq!(
        backups::commit_import_if_unchanged(&newer, &source, &path, &revision)
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!path.exists());
    newer.save(&path).unwrap();
    let revision = backups::capture_import_revision(&newer, &path).unwrap();
    let committed = backups::commit_import_if_unchanged(&newer, &source, &path, &revision).unwrap();
    assert_eq!(committed.profile, current);
    assert_eq!(
        backups::commit_import_if_unchanged(&committed.profile, &source, &path, &revision)
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(Profile::load(&path).unwrap(), current);
}

#[test]
fn profile_file_lock_serializes_cross_process_save_and_guarded_import() {
    use std::io::{BufRead, Read, Write};
    // The same test executable supplies a transient second process; no runtime helper/service.
    if let Some(path) = std::env::var_os("EMBERCORD_TEST_PROFILE_LOCK") {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.try_lock().unwrap();
        println!("EMBERCORD_TEST_LOCK_HELD");
        std::io::stdout().flush().unwrap();
        let mut signal = [0u8; 1];
        std::io::stdin().read_exact(&mut signal).unwrap();
        return;
    }
    let fixture = Fixture::new();
    let path = fixture.path("profile.json");
    let original = private_profile();
    original.save(&path).unwrap();
    let revision = backups::capture_import_revision(&original, &path).unwrap();
    let before = fs::read(&path).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "profile_file_lock_serializes_cross_process_save_and_guarded_import",
            "--nocapture",
        ])
        .env(
            "EMBERCORD_TEST_PROFILE_LOCK",
            fixture.path(".profile.json.embercord-lock"),
        )
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut held = false;
    for _ in 0..8 {
        let mut line = String::new();
        if output.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if line.trim() == "EMBERCORD_TEST_LOCK_HELD" {
            held = true;
            break;
        }
    }
    assert!(held);
    let replacement = Profile::default();
    assert_eq!(
        replacement.save(&path).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let error = backups::commit_import_if_unchanged(
        &original,
        &replacement.to_private_bytes().unwrap(),
        &path,
        &revision,
    )
    .err()
    .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(fs::read(&path).unwrap(), before);
    child.stdin.take().unwrap().write_all(b"x").unwrap();
    assert!(child.wait().unwrap().success());
    backups::commit_import_if_unchanged(
        &original,
        &replacement.to_private_bytes().unwrap(),
        &path,
        &revision,
    )
    .unwrap();
    assert_eq!(Profile::load(&path).unwrap(), replacement);
}

#[test]
fn busy_preference_commit_restores_enabled_options_and_globals_then_retry_commits() {
    let fixture = Fixture::new();
    let path = fixture.path("profile.json");
    let original = private_profile();
    original.save(&path).unwrap();
    let mut committed = original.clone();
    let mut pending = original.clone();
    pending
        .plugins
        .get_mut("Unknown")
        .unwrap()
        .requested_enabled = true;
    pending
        .plugins
        .get_mut("Unknown")
        .unwrap()
        .settings
        .insert("changedOption".into(), json!(false));
    pending
        .platform
        .settings_mut()
        .insert("autoUpdate".into(), json!(true));
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.path(".profile.json.embercord-lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let error = backups::commit_preference_change(&mut pending, &mut committed, &path).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(pending, original);
    assert_eq!(committed, original);
    assert_eq!(Profile::load(&path).unwrap(), original);
    drop(lock);
    pending
        .plugins
        .get_mut("Unknown")
        .unwrap()
        .requested_enabled = true;
    backups::commit_preference_change(&mut pending, &mut committed, &path).unwrap();
    assert!(committed.plugins["Unknown"].requested_enabled);
    assert_eq!(pending, committed);
    assert_eq!(Profile::load(&path).unwrap(), committed);
    let mut external = committed.clone();
    external
        .extra
        .insert("externalNewer".into(), json!({"preserve":true}));
    external.save(&path).unwrap();
    pending
        .plugins
        .get_mut("Unknown")
        .unwrap()
        .requested_enabled = false;
    assert_eq!(
        backups::commit_preference_change(&mut pending, &mut committed, &path)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(pending, committed);
    assert_eq!(Profile::load(&path).unwrap(), external);
}

#[cfg(windows)]
#[test]
fn locked_existing_backup_cannot_be_truncated_and_retry_succeeds_after_unlock() {
    use std::os::windows::fs::OpenOptionsExt;
    let fixture = Fixture::new();
    let destination = fixture.path("backup.json");
    fs::write(&destination, b"old backup").unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&destination)
        .unwrap();
    assert!(
        backups::write_export(
            &destination,
            &Profile::default().to_private_bytes().unwrap()
        )
        .is_err()
    );
    drop(lock);
    assert_eq!(fs::read(&destination).unwrap(), b"old backup");
    backups::write_export(
        &destination,
        &Profile::default().to_private_bytes().unwrap(),
    )
    .unwrap();
    assert_eq!(
        Profile::from_private_bytes(&fs::read(destination).unwrap()).unwrap(),
        Profile::default()
    );
}
