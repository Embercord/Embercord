use embercord_core::{Preference, Profile, import_vencord};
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
        let path = std::env::temp_dir().join(format!(
            "embercord-migrations-{}-{nonce}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn write(&self, name: &str, value: Value) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        path
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Fixtures create files only; never recursively delete a computed tree.
        for entry in fs::read_dir(&self.0).into_iter().flatten().flatten() {
            let _ = fs::remove_file(entry.path());
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn import_normalizes_raw_names_before_preference_conversion() {
    let fixture = Fixture::new();
    let path = fixture.write(
        "vencord.json",
        json!({"plugins":{
            "ShowAllRoles":{"enabled":false,"nested":{"keep":[null,false,1]}},
            "ExpressionCloner":{"enabled":false,"first":true},
            "EmoteCloner":{"enabled":true,"second":true}
        }}),
    );
    let mut profile = Profile::default();
    import_vencord(&path, &mut profile).unwrap();
    assert!(!profile.plugins["AlwaysExpandRoles"].requested_enabled);
    assert_eq!(
        profile.plugins["AlwaysExpandRoles"].settings["nested"],
        json!({"keep":[null,false,1]})
    );
    assert!(!profile.plugins.contains_key("ShowAllRoles"));
    assert!(!profile.plugins["ExpressionManager"].requested_enabled);
    assert!(!profile.plugins.contains_key("ExpressionCloner"));
    assert!(profile.plugins.contains_key("EmoteCloner"));
}

#[test]
fn import_keeps_canonical_false_and_does_not_fall_back_for_null_or_scalar() {
    let fixture = Fixture::new();
    for canonical in [
        json!({"enabled":false,"option":null}),
        Value::Null,
        json!(false),
    ] {
        let path = fixture.write(
            "vencord.json",
            json!({"plugins":{
                "AlwaysExpandRoles":canonical,"ShowAllRoles":{"enabled":true}
            }}),
        );
        let mut profile = Profile::default();
        import_vencord(&path, &mut profile).unwrap();
        // Invalid entries are skipped by the typed importer, but presence still
        // prevents promoting the legacy entry into this canonical name.
        if canonical.is_object() {
            assert!(!profile.plugins["AlwaysExpandRoles"].requested_enabled);
            assert_eq!(
                profile.plugins["AlwaysExpandRoles"].settings["option"],
                Value::Null
            );
        } else {
            assert!(!profile.plugins.contains_key("AlwaysExpandRoles"));
        }
        assert!(profile.plugins["ShowAllRoles"].requested_enabled);
    }
}

#[test]
fn native_import_incoming_legacy_entry_beats_saved_canonical_entry() {
    let fixture = Fixture::new();
    let path = fixture.write(
        "vencord.json",
        json!({"plugins":{"ShowAllRoles":{"enabled":true,"source":"incoming"}}}),
    );
    let mut profile: Profile = serde_json::from_value(json!({"schema_version":1,"plugins":{
        "AlwaysExpandRoles":{"requested_enabled":false,"settings":{"source":"saved"}},
        "MessageTags":{"requested_enabled":false,"settings":{}}
    }}))
    .unwrap();
    import_vencord(&path, &mut profile).unwrap();
    assert!(profile.plugins["AlwaysExpandRoles"].requested_enabled);
    assert_eq!(
        profile.plugins["AlwaysExpandRoles"].settings["source"],
        json!("incoming")
    );
    assert!(profile.plugins.contains_key("CustomCommands"));
    assert!(!profile.plugins.contains_key("MessageTags"));
}

#[test]
fn load_normalizes_without_writing_and_save_round_trip_preserves_false() {
    let fixture = Fixture::new();
    let path = fixture.write(
        "profile.json",
        json!({"schema_version":1,"plugins":{
            "ShowAllRoles":{"requested_enabled":false,"settings":{"option":null}}
        }}),
    );
    let before = fs::read(&path).unwrap();
    let profile = Profile::load(&path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!profile.plugins["AlwaysExpandRoles"].requested_enabled);
    assert!(!profile.plugins.contains_key("ShowAllRoles"));
    profile.save(&path).unwrap();
    let loaded = Profile::load(&path).unwrap();
    assert_eq!(
        loaded.plugins["AlwaysExpandRoles"].settings["option"],
        Value::Null
    );
    assert!(!loaded.plugins["AlwaysExpandRoles"].requested_enabled);
    let path = fixture.write(
        "both.json",
        json!({"schema_version":1,"plugins":{
            "AlwaysExpandRoles":{"requested_enabled":false,"settings":{}},
            "ShowAllRoles":{"requested_enabled":true,"settings":{}}
        }}),
    );
    let loaded = Profile::load(&path).unwrap();
    assert!(!loaded.plugins["AlwaysExpandRoles"].requested_enabled);
    assert!(loaded.plugins["ShowAllRoles"].requested_enabled);
}

#[test]
fn invalid_import_does_not_partially_normalize_saved_preferences() {
    let fixture = Fixture::new();
    let path = fixture.write("invalid.json", json!({"plugins":null}));
    let mut profile = Profile::default();
    profile
        .plugins
        .insert("ShowAllRoles".into(), Preference::default());
    assert!(import_vencord(&path, &mut profile).is_err());
    assert!(profile.plugins.contains_key("ShowAllRoles"));
    assert!(!profile.plugins.contains_key("AlwaysExpandRoles"));
}

#[test]
fn absent_required_preference_uses_lazy_default_but_explicit_false_is_preserved() {
    let mut plugin = embercord_core::catalog()
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    plugin.required = true;
    plugin.enabled_by_default = false;
    assert!(plugin.requested_enabled(None));
    assert!(!plugin.requested_enabled(Some(&Preference::default())));
    plugin.required = false;
    assert!(!plugin.requested_enabled(None));
}
