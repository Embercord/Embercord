use embercord_core::{Profile, import_vencord_bytes};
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
            "embercord-platform-{}-{nonce}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn profile(&self) -> PathBuf {
        self.0.join("profile.json")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for name in [
            "profile.json",
            "profile.json.tmp",
            ".profile.json.embercord-lock",
        ] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn old_private_profile_loads_without_default_materialization_and_retains_future_root_keys() {
    let fixture = Fixture::new();
    let original = json!({"schema_version":1,"plugins":{"ShowAllRoles":{"requested_enabled":false,"settings":{"x":null}}},
        "futurePrivate":{"opaque":[0,false,null]}});
    let bytes = serde_json::to_vec(&original).unwrap();
    fs::write(fixture.profile(), &bytes).unwrap();
    let profile = Profile::load(&fixture.profile()).unwrap();
    assert_eq!(fs::read(fixture.profile()).unwrap(), bytes);
    assert!(profile.platform.is_empty());
    assert_eq!(profile.extra["futurePrivate"], original["futurePrivate"]);
    assert!(!profile.plugins["AlwaysExpandRoles"].requested_enabled);
    profile.save(&fixture.profile()).unwrap();
    let saved: Value = serde_json::from_slice(&fs::read(fixture.profile()).unwrap()).unwrap();
    assert!(!saved.as_object().unwrap().contains_key("platform"));
    assert_eq!(Profile::load(&fixture.profile()).unwrap(), profile);
}

#[test]
fn backup_import_save_reload_and_export_have_one_canonical_plugin_map() {
    let fixture = Fixture::new();
    let source = json!({"settings":{"autoUpdate":false,"useQuickCss":null,
        "notifications":{"timeout":1234.5,"future":false},"futureGlobal":{"n":null},
        "plugins":{"ShowAllRoles":{"enabled":false,"privateFuture":{"x":[false,null]}},"Unknown":{"enabled":true,"key":"synthetic-only"}}},
        "quickCss":"/* synthetic ü */\r\n:root { --text: '✓'; }\n", "futureBackup":{"x":1},
        "plugins":{"futureMetadata":true}});
    let mut profile = Profile::default();
    import_vencord_bytes(&serde_json::to_vec(&source).unwrap(), &mut profile).unwrap();
    assert!(!profile.platform.settings().contains_key("plugins"));
    assert!(!profile.plugins["AlwaysExpandRoles"].requested_enabled);
    assert_eq!(profile.platform.settings()["useQuickCss"], Value::Null);
    assert_eq!(
        profile.platform.quick_css(),
        source["quickCss"].as_str().unwrap()
    );
    profile.save(&fixture.profile()).unwrap();
    let reloaded = Profile::load(&fixture.profile()).unwrap();
    assert_eq!(reloaded, profile);
    let exported: Value =
        serde_json::from_slice(&reloaded.vencord_backup_bytes().unwrap()).unwrap();
    assert_eq!(
        exported["settings"]["futureGlobal"],
        source["settings"]["futureGlobal"]
    );
    assert_eq!(exported["quickCss"], source["quickCss"]);
    assert_eq!(exported["futureBackup"], source["futureBackup"]);
    assert_eq!(exported["plugins"], source["plugins"]);
    assert_eq!(
        exported["settings"]["plugins"]["AlwaysExpandRoles"]["enabled"],
        false
    );
    let mut restored = Profile::default();
    import_vencord_bytes(&reloaded.vencord_backup_bytes().unwrap(), &mut restored).unwrap();
    assert_eq!(restored, reloaded);
}

#[test]
fn bare_import_preserves_css_and_unknown_siblings_but_explicit_backup_empty_css_clears() {
    let mut profile = Profile::default();
    import_vencord_bytes(br#"{"settings":{"autoUpdate":true,"unknown":1,"plugins":{"Unknown":{"enabled":false}}},"quickCss":"old CSS"}"#, &mut profile).unwrap();
    import_vencord_bytes(br#"{"autoUpdate":false,"notifications":null,"plugins":{"ShowAllRoles":{"enabled":false}}}"#, &mut profile).unwrap();
    assert!(!profile.platform.globals().unwrap().effective().auto_update);
    assert_eq!(profile.platform.settings()["unknown"], 1);
    assert_eq!(profile.platform.settings()["notifications"], Value::Null);
    assert_eq!(profile.platform.quick_css(), "old CSS");
    assert!(profile.plugins.contains_key("Unknown"));
    import_vencord_bytes(br#"{"settings":{},"quickCss":""}"#, &mut profile).unwrap();
    assert_eq!(profile.platform.quick_css(), "");
}

#[test]
fn failed_import_and_save_leave_caller_and_existing_private_file_unchanged() {
    let fixture = Fixture::new();
    let mut profile = Profile::default();
    import_vencord_bytes(
        br#"{"autoUpdate":false,"plugins":{"ShowAllRoles":{"enabled":false}}}"#,
        &mut profile,
    )
    .unwrap();
    profile.save(&fixture.profile()).unwrap();
    let before = profile.clone();
    let bytes = fs::read(fixture.profile()).unwrap();
    for invalid in [
        br#"{"settings":{"plugins":[]},"quickCss":"new"}"#.as_slice(),
        br#"{"settings":{},"quickCss":null}"#,
        br#"{"plugins":{},"constructor":"synthetic"}"#,
    ] {
        assert!(import_vencord_bytes(invalid, &mut profile).is_err());
        assert_eq!(profile, before);
    }
    profile
        .platform
        .settings_mut()
        .insert("constructor".into(), json!("synthetic"));
    assert!(profile.save(&fixture.profile()).is_err());
    assert_eq!(fs::read(fixture.profile()).unwrap(), bytes);
    assert!(!fixture.0.join("profile.json.tmp").exists());
    let mut collision = before.clone();
    collision
        .extra
        .insert("plugins".into(), json!({"Divergent": {}}));
    assert!(collision.save(&fixture.profile()).is_err());
    assert_eq!(fs::read(fixture.profile()).unwrap(), bytes);
    let mut duplicate = before;
    duplicate
        .platform
        .settings_mut()
        .insert("plugins".into(), json!({}));
    let unchanged = duplicate.clone();
    assert!(import_vencord_bytes(br#"{"autoUpdate":true}"#, &mut duplicate).is_err());
    assert_eq!(duplicate, unchanged);
}

#[test]
fn shareable_export_omits_globals_css_backup_extensions_and_plugin_private_values() {
    let mut profile = Profile::default();
    import_vencord_bytes(br#"{"settings":{"privateGlobal":"GLOBAL_SYNTHETIC","plugins":{"Unknown":{"enabled":false,"privateOption":"OPTION_SYNTHETIC"}}},"quickCss":"CSS_SYNTHETIC","futureBackup":"EXTRA_SYNTHETIC"}"#, &mut profile).unwrap();
    profile
        .extra
        .insert("privateRoot".into(), json!("ROOT_SYNTHETIC"));
    let shared = serde_json::to_value(profile.shareable_preferences()).unwrap();
    assert_eq!(
        shared,
        json!({"schema_version":1,"plugins":{"Unknown":{"requested_enabled":false,"settings":{}}}})
    );
}

#[test]
fn private_load_rejects_future_schema_and_duplicate_plugin_storage_without_rewriting() {
    let fixture = Fixture::new();
    for value in [
        json!({"schema_version":2,"plugins":{}}),
        json!({"schema_version":1,"plugins":{},"platform":{"schema_version":2,"settings":{},"quick_css":""}}),
        json!({"schema_version":1,"plugins":{},"platform":{"schema_version":1,"settings":{"plugins":{"Unknown":{"enabled":true}}},"quick_css":""}}),
    ] {
        let bytes = serde_json::to_vec(&value).unwrap();
        fs::write(fixture.profile(), &bytes).unwrap();
        assert!(Profile::load(&fixture.profile()).is_err());
        assert_eq!(fs::read(fixture.profile()).unwrap(), bytes);
    }
}

#[test]
fn deep_unknown_values_never_produce_a_successful_import_that_cannot_reload() {
    let fixture = Fixture::new();
    let mut rejected = false;
    for depth in 112..126 {
        let mut value = json!(false);
        for _ in 0..depth {
            value = json!({"nested": value});
        }
        let source = serde_json::to_vec(&json!({"plugins":{},"future":value})).unwrap();
        let mut profile = Profile::default();
        if import_vencord_bytes(&source, &mut profile).is_ok() {
            profile.save(&fixture.profile()).unwrap();
            assert_eq!(Profile::load(&fixture.profile()).unwrap(), profile);
        } else {
            rejected = true;
            assert_eq!(profile, Profile::default());
        }
    }
    assert!(rejected);
}
