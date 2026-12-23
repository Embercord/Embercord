//! Plugin catalog and private preferences. No client ABI or loader dependency.

use serde::{Deserialize, Serialize};
pub mod backups;
pub mod bootstrap_handoff;
pub mod bootstrap_auth;
pub mod bootstrap_install;
pub mod bootstrap_support;
pub mod catalog_activation;
pub mod bootstrap_upgrade;
pub mod commands;
mod compatibility_plan;
mod experimental;
pub mod install;
pub mod launch_commit;
pub mod launch_health;
pub mod migrations;
pub mod packages;
pub mod phoenix_installation;
pub mod platform_settings;
pub mod plugin_data;
pub mod plugin_policy;
pub mod release_auth;
pub mod release_feed;
pub mod release_manifest;
pub mod release_store;
pub mod release_transaction;
pub mod release_transport;
pub mod release_update;
#[cfg(windows)]
pub mod restart;
pub mod runtime_selection;
pub mod untested_host;
pub mod update_cooldown;
#[cfg(windows)]
pub mod shortcut_journal;
pub use experimental::{experimental_catalog, experimental_startup_catalog};
use std::{
    collections::BTreeMap,
    fs, io,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OptionSchema {
    pub key: String,
    pub kind: String,
    pub description: String,
    pub sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub default_known: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    /// Inclusive NumberSetting bounds recovered from public source, never inferred from defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<OptionChoice>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<f64>,
    #[serde(default = "default_true")]
    pub stick_to_markers: bool,
    #[serde(default)]
    pub multiline: bool,
    #[serde(default)]
    pub restart_needed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub disabled: bool,
    /// Source predicates/validators that still require a dedicated native implementation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native_rules: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for OptionSchema {
    fn default() -> Self {
        Self {
            key: String::new(),
            kind: String::new(),
            description: String::new(),
            sensitive: false,
            display_name: None,
            default_known: false,
            default: None,
            min: None,
            max: None,
            choices: Vec::new(),
            markers: Vec::new(),
            stick_to_markers: true,
            multiline: false,
            restart_needed: false,
            placeholder: None,
            hidden: false,
            disabled: false,
            native_rules: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OptionChoice {
    pub label: String,
    pub value: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Plugin {
    pub id: String,
    pub description: String,
    pub origin: String,
    pub source: Option<String>,
    pub dependencies: Vec<String>,
    /// Declarative PluginManager API inference runs once during startup, not hot dependency start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub startup_api_requirements: Vec<String>,
    pub options: Vec<OptionSchema>,
    pub status: String,
    pub native_module: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub has_settings: bool,
    #[serde(default)]
    pub enabled_by_default: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search_terms: Vec<String>,
}

impl Plugin {
    pub fn requested_enabled(&self, preference: Option<&Preference>) -> bool {
        plugin_policy::validate_activation(self).is_ok()
            && preference.map_or(self.required || self.enabled_by_default, |saved| {
                saved.requested_enabled
            })
    }
}

pub fn catalog() -> Result<Vec<Plugin>, serde_json::Error> {
    plugin_policy::catalog()
}

/// Full provenance inventory, including explicit exclusions. Never use as an activation list.
pub fn full_catalog() -> Result<Vec<Plugin>, serde_json::Error> {
    serde_json::from_str(include_str!("../../../catalog/plugins.json"))
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct Preference {
    pub requested_enabled: bool,
    #[serde(default)]
    pub settings: BTreeMap<String, serde_json::Value>,
    /// Private fields written by newer versions survive load, edits and saves.
    #[serde(default, flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct Profile {
    pub schema_version: u32,
    #[serde(default)]
    pub plugins: BTreeMap<String, Preference>,
    #[serde(
        default,
        skip_serializing_if = "platform_settings::PlatformSettings::is_empty"
    )]
    pub platform: platform_settings::PlatformSettings,
    #[serde(default, flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            schema_version: 1,
            plugins: BTreeMap::new(),
            platform: platform_settings::PlatformSettings::default(),
            extra: BTreeMap::new(),
        }
    }
}

pub fn data_directory() -> io::Result<PathBuf> {
    let root = std::env::var_os("APPDATA")
        .map(|path| PathBuf::from(path).join("Embercord"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "APPDATA is unavailable"))?;
    #[cfg(all(windows, feature = "official-ui-fixture"))]
    if let Some(tag) = std::env::var_os("EMBERCORD_OFFICIAL_DISPOSABLE_PROFILE") {
        let guarded = [
            "EMBERCORD_OFFICIAL_UI_TRIAL",
            "EMBERCORD_RUN_OFFICIAL_UI_ACCEPTANCE",
            "EMBERCORD_COMMAND_NO_SEND",
        ]
        .iter()
        .all(|key| std::env::var_os(key).is_some_and(|value| value == "1"));
        return private_fixture_directory(&root, tag.to_str().unwrap_or_default(), guarded);
    }
    Ok(root)
}

/// Keep all Embercord test writes separate from the personal profile without
/// changing the host's APPDATA. An invalid opt-in must never fall back to it.
#[cfg(all(windows, feature = "official-ui-fixture"))]
fn private_fixture_directory(root: &Path, tag: &str, guarded: bool) -> io::Result<PathBuf> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "Invalid guarded UI fixture");
    if !guarded || !(1..=48).contains(&tag.len()) || !tag.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(invalid());
    }
    let dir = root.join(format!("guarded-ui-{tag}"));
    let marker = dir.join("OWNED_FIXTURE");
    shortcut_journal::plain(&marker)?;
    if shortcut_journal::read_optional(&marker, 64)?.as_deref()
        != Some(b"Embercord isolated settings trial")
    {
        return Err(invalid());
    }
    Ok(dir)
}

#[cfg(all(test, windows, feature = "official-ui-fixture"))]
#[test]
fn private_ui_fixture_requires_a_guard_and_an_owned_child_directory() {
    let root = std::env::temp_dir().join(format!(
        "embercord-ui-root-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let dir = root.join("guarded-ui-Proof1");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&dir).unwrap();
    let marker = dir.join("OWNED_FIXTURE");
    assert!(private_fixture_directory(&root, "Proof1", true).is_err());
    std::fs::write(&marker, b"wrong").unwrap();
    assert!(private_fixture_directory(&root, "Proof1", true).is_err());
    std::fs::write(&marker, b"Embercord isolated settings trial").unwrap();
    assert!(private_fixture_directory(&root, "Proof1", false).is_err());
    for rejected in ["", "../Proof1", "Proof1.", "Proof1/x", "Proof1:stream"] {
        assert!(private_fixture_directory(&root, rejected, true).is_err());
    }
    assert_eq!(
        private_fixture_directory(&root, "Proof1", true).unwrap(),
        dir
    );
    std::fs::remove_file(marker).unwrap();
    std::fs::remove_dir(dir).unwrap();
    std::fs::remove_dir(root).unwrap();
}

pub fn import_vencord(path: &Path, profile: &mut Profile) -> io::Result<()> {
    import_vencord_bytes(&read_settings_bytes(path)?, profile)
}

/// Stage a source import entirely in memory; malformed input never partially changes a profile.
pub fn import_vencord_bytes(bytes: &[u8], profile: &mut Profile) -> io::Result<()> {
    let mut source =
        platform_settings::VencordDocument::from_bytes(bytes).map_err(invalid_settings)?;
    let mut plugins: BTreeMap<_, _> = match source.settings.remove("plugins") {
        Some(serde_json::Value::Object(plugins)) => plugins.into_iter().collect(),
        None => BTreeMap::new(),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vencord plugin map must be an object",
            ));
        }
    };
    let mut staged = profile.clone();
    // Normalize the two inputs independently before the incoming-wins merge.
    // A canonical saved entry must not suppress an incoming legacy entry.
    let catalog =
        migrations::catalog().map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    migrations::apply(&mut plugins, &catalog.migrations);
    migrations::apply(&mut staged.plugins, &catalog.migrations);
    for (id, value) in &plugins {
        let Some(settings) = value.as_object() else {
            continue;
        };
        let mut preference = Preference {
            requested_enabled: settings
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            settings: settings
                .iter()
                .filter(|(key, _)| *key != "enabled")
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            // Source settings cannot represent native preference extensions. A matching
            // source import replaces source values without erasing those private fields.
            extra: staged
                .plugins
                .get(id)
                .map(|preference| preference.extra.clone())
                .unwrap_or_default(),
        };
        // A source merge can come from an older NoTrack with no badge option.
        // Missing and null carry no choice. Never re-enable tracking by omission.
        // An explicit incoming boolean wins, and a private restore still replaces.
        if id == "NoTrack"
            && let Some(previous) = staged.plugins.get(id)
        {
            for key in [
                "disableAnalytics",
                "allowBadgeTracking",
                "disableMetrics",
                "disableCrashReporting",
            ] {
                if preference.settings.get(key).is_none_or(serde_json::Value::is_null)
                    && let Some(saved) = previous.settings.get(key).and_then(serde_json::Value::as_bool)
                {
                    preference.settings.insert(key.into(), saved.into());
                }
            }
        }
        staged.plugins.insert(id.clone(), preference);
    }
    staged.platform.settings_mut().extend(source.settings);
    if let Some(css) = source.quick_css {
        staged.platform.set_quick_css(css);
    }
    staged
        .platform
        .backup_extra_mut()
        .extend(source.backup_extra);
    // Validate complete staged data and its size before committing any caller-visible state.
    staged.validate_private_shape()?;
    platform_settings::encode(&staged).map_err(invalid_settings)?;
    *profile = staged;
    Ok(())
}

fn invalid_settings(error: platform_settings::SettingsError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn read_settings_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take((platform_settings::MAX_DOCUMENT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > platform_settings::MAX_DOCUMENT_BYTES {
        return Err(invalid_settings(platform_settings::SettingsError::TooLarge));
    }
    Ok(bytes)
}

impl Profile {
    fn validate_private_shape(&self) -> io::Result<()> {
        if self.schema_version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported Embercord profile version",
            ));
        }
        if self.platform.settings().contains_key("plugins") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "profile has a duplicate plugin map in platform settings",
            ));
        }
        if self.plugins.values().any(|preference| {
            preference
                .extra
                .keys()
                .any(|key| matches!(key.as_str(), "requested_enabled" | "settings"))
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "preference extension collides with a reserved field",
            ));
        }
        if self
            .extra
            .keys()
            .any(|key| matches!(key.as_str(), "schema_version" | "plugins" | "platform"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "profile extension collides with a reserved field",
            ));
        }
        Ok(())
    }
    pub fn preference_or_default(&self, id: &str, enabled_by_default: bool) -> Preference {
        self.plugins.get(id).cloned().unwrap_or_else(|| Preference {
            requested_enabled: enabled_by_default,
            ..Preference::default()
        })
    }

    pub fn preference_or_insert(&mut self, id: &str, enabled_by_default: bool) -> &mut Preference {
        self.plugins
            .entry(id.to_owned())
            .or_insert_with(|| Preference {
                requested_enabled: enabled_by_default,
                ..Preference::default()
            })
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        match Self::load_existing(path) {
            Ok(profile) => Ok(profile),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err),
        }
    }

    /// Read an actual saved profile. Missing files remain errors so display defaults cannot
    /// authorize update traffic or next-launch policy. Uses the same bounded, strict decoder.
    pub fn load_existing(path: &Path) -> io::Result<Self> {
        Self::from_private_bytes(&read_settings_bytes(path)?)
    }

    pub fn from_private_bytes(bytes: &[u8]) -> io::Result<Self> {
        let object = platform_settings::parse_object(bytes).map_err(invalid_settings)?;
        let mut profile: Self = serde_json::from_value(serde_json::Value::Object(object))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Embercord profile"))?;
        profile.validate_private_shape()?;
        migrations::migrate(&mut profile.plugins)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(profile)
    }

    pub fn to_private_bytes(&self) -> io::Result<Vec<u8>> {
        self.validate_private_shape()?;
        platform_settings::encode(self).map_err(invalid_settings)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let bytes = self.to_private_bytes()?;
        backups::save_profile_bytes(path, &bytes)
    }

    /// Shareable exports contain preferences only. Plugin settings can contain account IDs or secrets.
    pub fn shareable_preferences(&self) -> Self {
        Self {
            schema_version: 1,
            plugins: self
                .plugins
                .iter()
                .map(|(id, pref)| {
                    (
                        id.clone(),
                        Preference {
                            requested_enabled: pref.requested_enabled,
                            settings: BTreeMap::new(),
                            extra: BTreeMap::new(),
                        },
                    )
                })
                .collect(),
            platform: platform_settings::PlatformSettings::default(),
            extra: BTreeMap::new(),
        }
    }

    /// Private source-format backup. This includes settings and CSS, never local theme file bytes
    /// or a plugin DataStore. The separate shareable_preferences export remains switches only.
    pub fn vencord_backup_bytes(&self) -> Result<Vec<u8>, platform_settings::SettingsError> {
        let mut platform = self.platform.clone();
        let plugins = self
            .plugins
            .iter()
            .map(|(id, preference)| {
                let mut settings: serde_json::Map<_, _> =
                    preference.settings.clone().into_iter().collect();
                settings.insert("enabled".into(), preference.requested_enabled.into());
                (id.clone(), serde_json::Value::Object(settings))
            })
            .collect();
        platform
            .settings_mut()
            .insert("plugins".into(), serde_json::Value::Object(plugins));
        platform.to_vencord_backup().to_bytes()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Filter {
    #[default]
    All,
    Enabled,
    Disabled,
    Custom,
    MissingSource,
}

pub fn matches(
    plugin: &Plugin,
    preference: Option<&Preference>,
    query: &str,
    filter: Filter,
) -> bool {
    let requested = plugin.requested_enabled(preference);
    let selected = match filter {
        Filter::All => true,
        Filter::Enabled => requested,
        Filter::Disabled => !requested,
        Filter::Custom => plugin.origin == "custom" || plugin.origin == "custom-native",
        Filter::MissingSource => plugin.source.is_none(),
    };
    selected
        && (query.is_empty()
            || plugin.id.to_lowercase().contains(query)
            || plugin.description.to_lowercase().contains(query))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_extensions_survive_private_restore_source_merge_and_edits() {
        let bytes = br#"{"schema_version":1,"plugins":{"ShowAllRoles":{"requested_enabled":false,"settings":{"unknown":[null,false]},"future":{"private":[null,false,"keep"]},"futureNull":null}}}"#;
        let profile = Profile::from_private_bytes(bytes).unwrap();
        let extensions = profile.plugins["AlwaysExpandRoles"].extra.clone();
        assert_eq!(extensions["futureNull"], serde_json::Value::Null);
        assert_eq!(
            extensions["future"],
            serde_json::json!({"private":[null,false,"keep"]})
        );
        let encoded = profile.to_private_bytes().unwrap();
        let mut restored = backups::prepare_import(&Profile::default(), &encoded)
            .unwrap()
            .profile;
        assert_eq!(restored, profile);

        import_vencord_bytes(
            br#"{"plugins":{"ShowAllRoles":{"enabled":true,"unknown":false}}}"#,
            &mut restored,
        )
        .unwrap();
        assert!(restored.plugins["AlwaysExpandRoles"].requested_enabled);
        assert_eq!(
            restored.plugins["AlwaysExpandRoles"].settings["unknown"],
            false
        );
        assert_eq!(restored.plugins["AlwaysExpandRoles"].extra, extensions);
        restored
            .preference_or_insert("AlwaysExpandRoles", true)
            .requested_enabled = false;
        let reloaded = Profile::from_private_bytes(&restored.to_private_bytes().unwrap()).unwrap();
        assert_eq!(reloaded, restored);
        assert!(!reloaded.plugins["AlwaysExpandRoles"].requested_enabled);
        assert!(
            reloaded.shareable_preferences().plugins["AlwaysExpandRoles"]
                .extra
                .is_empty()
        );
    }

    #[test]
    fn preference_extensions_cannot_replace_known_fields() {
        for key in ["requested_enabled", "settings"] {
            let mut profile = Profile::default();
            profile
                .preference_or_insert("Example", false)
                .extra
                .insert(key.into(), serde_json::json!({"unexpected":true}));
            assert_eq!(
                profile.to_private_bytes().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        // Serde keeps the canonical fields out of the flattened extension map.
        let preference: Preference =
            serde_json::from_slice(br#"{"requested_enabled":false,"settings":{},"future":null}"#)
                .unwrap();
        assert_eq!(preference.extra.len(), 1);
        assert!(preference.extra.contains_key("future"));
        assert!(
            serde_json::from_slice::<Preference>(
                br#"{"requested_enabled":false,"requested_enabled":true,"settings":{}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn existing_profile_read_never_turns_missing_or_invalid_settings_into_update_consent() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "embercord-existing-profile-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("profile.json");
        assert_eq!(
            Profile::load_existing(&path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(
            Profile::load(&path)
                .unwrap()
                .platform
                .update_preferences()
                .unwrap()
                .auto_update
        );
        assert!(!path.exists());

        let mut profile = Profile::default();
        profile.platform.set_auto_update(false);
        let bytes = profile.to_private_bytes().unwrap();
        fs::write(&path, &bytes).unwrap();
        assert!(
            !Profile::load_existing(&path)
                .unwrap()
                .platform
                .update_preferences()
                .unwrap()
                .auto_update
        );
        assert_eq!(fs::read(&path).unwrap(), bytes);
        fs::write(&path, b"{").unwrap();
        assert_eq!(
            Profile::load_existing(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn default_enabled_survives_first_setting_edit_and_never_overrides_explicit_false() {
        let mut profile = Profile::default();
        assert!(
            profile
                .preference_or_default("Example", true)
                .requested_enabled
        );
        assert!(profile.plugins.is_empty());
        profile
            .preference_or_insert("Example", true)
            .settings
            .insert("warn".into(), false.into());
        assert!(profile.plugins["Example"].requested_enabled);
        profile
            .plugins
            .get_mut("Example")
            .unwrap()
            .requested_enabled = false;
        profile
            .preference_or_insert("Example", true)
            .settings
            .insert("warn".into(), true.into());
        assert!(
            !profile
                .preference_or_default("Example", true)
                .requested_enabled
        );
        assert_eq!(profile.plugins["Example"].settings["warn"], true);
        assert!(
            !profile
                .preference_or_default("NativePackage", false)
                .requested_enabled
        );
    }

    #[test]
    fn catalog_is_unique_and_includes_custom_and_disabled_plugins() {
        let catalog = catalog().unwrap();
        let unique: std::collections::BTreeSet<_> = catalog.iter().map(|p| &p.id).collect();
        assert_eq!(unique.len(), catalog.len());
        assert!(catalog.len() >= 194);
        assert_eq!(
            full_catalog()
                .unwrap()
                .iter()
                .filter(|p| p.origin == "custom")
                .count(),
            5
        );
        let included_custom = catalog
            .iter()
            .filter(|plugin| plugin.origin == "custom")
            .map(|plugin| plugin.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(included_custom, ["LinkInspector"]);
        assert!(catalog.iter().any(|p| p.id == "MessageClickActions"));
        assert!(catalog.iter().any(|p| p.id == "LinkInspector"));
    }

    #[test]
    fn requested_enabled_does_not_claim_a_working_port() {
        let plugin = catalog()
            .unwrap()
            .into_iter()
            .find(|p| p.id == "MessageClickActions")
            .unwrap();
        let preference = Preference {
            requested_enabled: true,
            ..Preference::default()
        };
        assert!(matches(
            &plugin,
            Some(&preference),
            "click",
            Filter::Enabled
        ));
        assert!(!matches(
            &plugin,
            Some(&preference),
            "click",
            Filter::Disabled
        ));
        assert_ne!(plugin.status, "verified");
    }

    #[test]
    fn shareable_profile_never_contains_private_settings() {
        let mut profile = Profile::default();
        profile.plugins.insert(
            "test".into(),
            Preference {
                requested_enabled: true,
                settings: BTreeMap::from([
                    ("apiToken".into(), "private".into()),
                    ("watchedUserIds".into(), "123456789".into()),
                ]),
                extra: BTreeMap::from([("futurePrivateValue".into(), "private".into())]),
            },
        );
        let text = serde_json::to_string(&profile.shareable_preferences()).unwrap();
        assert!(!text.contains("private"));
        assert!(!text.contains("123456789"));
        assert!(text.contains("requested_enabled\":true"));
    }
}
