//! Private platform data and the Vencord backup codec, independent of files and native UI.
//!
//! Raw JSON is authoritative: a typed view never rewrites unknown or null values. This module
//! performs no migration/merge policy, file IO, authentication, theme application or networking.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::{error::Error, fmt};

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
/// Leave room below serde_json's parser stack limit, including a containing Profile envelope.
pub const MAX_NESTING_DEPTH: usize = 120;
const UPDATE_MODE_KEY: &str = "embercord_update_mode";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsError {
    TooLarge,
    TooDeep,
    InvalidJson,
    ExpectedObject(&'static str),
    ExpectedString(&'static str),
    UnsupportedVersion,
    UnsafeKey,
    InvalidGlobals,
    InvalidUpdateMode,
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never include document values or serde's potentially sensitive diagnostics.
        f.write_str(match self {
            Self::TooLarge => "settings document exceeds the size limit",
            Self::TooDeep => "settings nesting exceeds the depth limit",
            Self::InvalidJson => "invalid settings JSON",
            Self::ExpectedObject(name) => return write!(f, "{name} must be an object"),
            Self::ExpectedString(name) => return write!(f, "{name} must be a string"),
            Self::UnsupportedVersion => "unsupported platform settings schema version",
            Self::UnsafeKey => "settings contain an unsafe object key",
            Self::InvalidGlobals => "a known global setting has an unsupported value type",
            Self::InvalidUpdateMode => "unsupported Embercord update mode",
        })
    }
}

impl Error for SettingsError {}

/// Missing, explicit JSON null and a concrete value remain distinct in the stored view.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Stored<T> {
    #[default]
    Missing,
    Null,
    Value(T),
}

impl<T: Clone> Stored<T> {
    /// Vencord's mergeDefaults uses ??=: null and missing resolve to the source default.
    /// Resolution does not change the authoritative JSON or materialize defaults on disk.
    pub fn resolve(&self, default: T) -> T {
        match self {
            Self::Value(value) => value.clone(),
            Self::Missing | Self::Null => default,
        }
    }
}

impl<T> Stored<T> {
    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }

    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Value(value) => Some(value),
            Self::Missing | Self::Null => None,
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Stored<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::<T>::deserialize(deserializer).map(|value| match value {
            Some(value) => Self::Value(value),
            None => Self::Null,
        })
    }
}

impl<T: Serialize> Serialize for Stored<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Value(value) => value.serialize(serializer),
            Self::Missing | Self::Null => serializer.serialize_none(),
        }
    }
}

macro_rules! settings_view {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
        #[serde(default, rename_all = "camelCase")]
        pub struct $name {
            $(#[serde(skip_serializing_if = "Stored::is_missing")]
            pub $field: Stored<$ty>,)*
        }
    };
}

settings_view!(Globals {
    auto_update: bool,
    auto_update_notification: bool,
    use_quick_css: bool,
    eager_patches: bool,
    enabled_themes: Vec<String>,
    enable_react_devtools: bool,
    theme_links: Vec<String>,
    frameless: bool,
    transparent: bool,
    win_ctrl_q: bool,
    macos_vibrancy_style: String,
    windows_material: String,
    disable_min_size: bool,
    native_title_bar: bool,
    ui_elements: UiElements,
    notifications: Notifications,
    cloud: Cloud,
});

settings_view!(Notifications {
    timeout: f64,
    position: String,
    use_native: String,
    log_limit: u64,
});

settings_view!(Cloud {
    authenticated: bool,
    url: String,
    settings_sync: bool,
    settings_sync_version: u64,
});

settings_view!(UiElements {
    message_popover_buttons: Map<String, Value>,
    chat_bar_buttons: Map<String, Value>,
});

/// Source-compatible updater preferences. These are retained settings only; they do not start an
/// updater or notification service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdatePreferences {
    pub auto_update: bool,
    pub auto_update_notification: bool,
}

/// Installation-wide Embercord updater policy, stored independently of Vencord settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UpdateMode {
    #[default]
    Manual,
    NotifyOnly,
    Automatic,
}

impl UpdateMode {
    /// Permissions for automatic staging, pending launch and completion notices.
    pub fn release_preferences(self) -> UpdatePreferences {
        let automatic = self == Self::Automatic;
        UpdatePreferences {
            auto_update: automatic,
            auto_update_notification: automatic,
        }
    }
}

/// Defaults are a read-only typed projection; they never assert a feature is available.
#[derive(Clone, Debug, PartialEq)]
pub struct EffectiveGlobals {
    pub auto_update: bool,
    pub auto_update_notification: bool,
    pub use_quick_css: bool,
    pub eager_patches: bool,
    pub enabled_themes: Vec<String>,
    pub enable_react_devtools: bool,
    pub theme_links: Vec<String>,
    pub frameless: bool,
    pub transparent: bool,
    pub win_ctrl_q: bool,
    pub macos_vibrancy_style: Option<String>,
    pub windows_material: String,
    pub disable_min_size: bool,
    pub native_title_bar: bool,
    pub message_popover_buttons: Map<String, Value>,
    pub chat_bar_buttons: Map<String, Value>,
    pub notification_timeout: f64,
    pub notification_position: String,
    pub notification_native: String,
    pub notification_log_limit: u64,
    pub cloud_authenticated: bool,
    pub cloud_url: String,
    pub cloud_settings_sync: bool,
    pub cloud_settings_sync_version: u64,
}

impl Globals {
    pub fn effective(&self) -> EffectiveGlobals {
        let notifications = self.notifications.resolve(Notifications::default());
        let cloud = self.cloud.resolve(Cloud::default());
        let ui = self.ui_elements.resolve(UiElements::default());
        EffectiveGlobals {
            auto_update: self.auto_update.resolve(true),
            auto_update_notification: self.auto_update_notification.resolve(true),
            use_quick_css: self.use_quick_css.resolve(true),
            eager_patches: self.eager_patches.resolve(false),
            enabled_themes: self.enabled_themes.resolve(Vec::new()),
            enable_react_devtools: self.enable_react_devtools.resolve(false),
            theme_links: self.theme_links.resolve(Vec::new()),
            frameless: self.frameless.resolve(false),
            transparent: self.transparent.resolve(false),
            win_ctrl_q: self.win_ctrl_q.resolve(false),
            macos_vibrancy_style: self.macos_vibrancy_style.value().cloned(),
            windows_material: self.windows_material.resolve("none".into()),
            disable_min_size: self.disable_min_size.resolve(false),
            native_title_bar: self.native_title_bar.resolve(false),
            message_popover_buttons: ui.message_popover_buttons.resolve(Map::new()),
            chat_bar_buttons: ui.chat_bar_buttons.resolve(Map::new()),
            notification_timeout: notifications.timeout.resolve(5000.0),
            notification_position: notifications.position.resolve("bottom-right".into()),
            notification_native: notifications.use_native.resolve("not-focused".into()),
            notification_log_limit: notifications.log_limit.resolve(50),
            cloud_authenticated: cloud.authenticated.resolve(false),
            cloud_url: cloud.url.resolve("https://api.vencord.dev/".into()),
            cloud_settings_sync: cloud.settings_sync.resolve(false),
            cloud_settings_sync_version: cloud.settings_sync_version.resolve(0),
        }
    }
}

/// Source backup shape. Additional root keys are retained, not applied as global preferences.
#[derive(Clone, PartialEq, Serialize)]
pub struct VencordBackup {
    settings: Map<String, Value>,
    #[serde(rename = "quickCss")]
    quick_css: String,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl fmt::Debug for VencordBackup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VencordBackup")
            .field("setting_count", &self.settings.len())
            .field("quick_css_bytes", &self.quick_css.len())
            .field("extra_key_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

impl VencordBackup {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SettingsError> {
        let mut root = parse_object(bytes)?;
        let settings = take_object(&mut root, "settings")?;
        let quick_css = take_string(&mut root, "quickCss")?;
        Ok(Self {
            settings,
            quick_css,
            extra: root,
        })
    }

    pub fn settings(&self) -> &Map<String, Value> {
        &self.settings
    }
    pub fn quick_css(&self) -> &str {
        &self.quick_css
    }
    pub fn extra(&self) -> &Map<String, Value> {
        &self.extra
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, SettingsError> {
        encode(self)
    }
}

/// Schema-v1 private envelope. Includes raw data only; it contains no authentication logic.
/// It can contain private imported values and must never be used as a public shareable export.
#[derive(Clone, PartialEq, Serialize)]
pub struct PlatformSettings {
    schema_version: u32,
    settings: Map<String, Value>,
    quick_css: String,
    #[serde(skip_serializing_if = "Map::is_empty")]
    vencord_backup_extra: Map<String, Value>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl fmt::Debug for PlatformSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformSettings")
            .field("schema_version", &self.schema_version)
            .field("setting_count", &self.settings.len())
            .field("quick_css_bytes", &self.quick_css.len())
            .field("extra_key_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

impl Default for PlatformSettings {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            settings: Map::new(),
            quick_css: String::new(),
            vencord_backup_extra: Map::new(),
            extra: Map::new(),
        }
    }
}

impl PlatformSettings {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SettingsError> {
        Self::from_object(parse_object(bytes)?)
    }

    fn from_object(mut root: Map<String, Value>) -> Result<Self, SettingsError> {
        if root.remove("schema_version").and_then(|v| v.as_u64()) != Some(u64::from(SCHEMA_VERSION))
        {
            return Err(SettingsError::UnsupportedVersion);
        }
        let settings = take_object(&mut root, "settings")?;
        let quick_css = take_string(&mut root, "quick_css")?;
        let vencord_backup_extra = if root.contains_key("vencord_backup_extra") {
            take_object(&mut root, "vencord_backup_extra")?
        } else {
            Map::new()
        };
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            settings,
            quick_css,
            vencord_backup_extra,
            extra: root,
        })
    }

    pub fn from_vencord_backup(backup: VencordBackup) -> Self {
        Self {
            settings: backup.settings,
            quick_css: backup.quick_css,
            vencord_backup_extra: backup.extra,
            ..Self::default()
        }
    }

    pub fn to_vencord_backup(&self) -> VencordBackup {
        VencordBackup {
            settings: self.settings.clone(),
            quick_css: self.quick_css.clone(),
            extra: self.vencord_backup_extra.clone(),
        }
    }

    /// Construct from a bare renderer-settings object, with explicitly supplied CSS.
    /// Callers decide how to merge/migrate plugin entries; this codec never merges them.
    pub fn new(settings: Map<String, Value>, quick_css: String) -> Result<Self, SettingsError> {
        let result = Self {
            settings,
            quick_css,
            ..Self::default()
        };
        result.to_bytes()?;
        Ok(result)
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }
    pub fn settings(&self) -> &Map<String, Value> {
        &self.settings
    }
    pub fn settings_mut(&mut self) -> &mut Map<String, Value> {
        &mut self.settings
    }
    pub fn quick_css(&self) -> &str {
        &self.quick_css
    }
    pub fn set_quick_css(&mut self, css: String) {
        self.quick_css = css;
    }
    pub fn extra(&self) -> &Map<String, Value> {
        &self.extra
    }

    pub fn backup_extra_mut(&mut self) -> &mut Map<String, Value> {
        &mut self.vencord_backup_extra
    }

    pub fn is_empty(&self) -> bool {
        self.settings.is_empty()
            && self.quick_css.is_empty()
            && self.vencord_backup_extra.is_empty()
            && self.extra.is_empty()
    }

    /// Unsupported typed values do not invalidate or discard the raw envelope.
    /// Strings remain strings so newer enum choices can be preserved for a future adapter.
    pub fn globals(&self) -> Result<Globals, SettingsError> {
        serde_json::from_value(Value::Object(self.settings.clone()))
            .map_err(|_| SettingsError::InvalidGlobals)
    }

    /// Missing mode defaults to Manual. Unsupported values remain in the private envelope.
    pub fn update_mode(&self) -> Result<UpdateMode, SettingsError> {
        let Some(value) = self.extra.get(UPDATE_MODE_KEY) else {
            return Ok(UpdateMode::default());
        };
        match value.as_str() {
            Some("manual") => Ok(UpdateMode::Manual),
            Some("notify_only") => Ok(UpdateMode::NotifyOnly),
            Some("automatic") => Ok(UpdateMode::Automatic),
            _ => Err(SettingsError::InvalidUpdateMode),
        }
    }

    pub fn set_update_mode(&mut self, mode: UpdateMode) {
        let value = match mode {
            UpdateMode::Manual => "manual",
            UpdateMode::NotifyOnly => "notify_only",
            UpdateMode::Automatic => "automatic",
        };
        self.extra.insert(UPDATE_MODE_KEY.into(), value.into());
    }

    /// Read only Vencord's two updater preferences, resolving absent and null values to true.
    /// Other settings are not decoded, so unrelated future values cannot block this view.
    pub fn update_preferences(&self) -> Result<UpdatePreferences, SettingsError> {
        let mut selected = Map::new();
        for key in ["autoUpdate", "autoUpdateNotification"] {
            if let Some(value) = self.settings.get(key) {
                selected.insert(key.to_owned(), value.clone());
            }
        }
        let globals: Globals = serde_json::from_value(Value::Object(selected))
            .map_err(|_| SettingsError::InvalidGlobals)?;
        Ok(UpdatePreferences {
            auto_update: globals.auto_update.resolve(true),
            auto_update_notification: globals.auto_update_notification.resolve(true),
        })
    }

    /// Store both updater preferences using their exact Vencord keys, preserving every other key.
    pub fn set_update_preferences(&mut self, preferences: UpdatePreferences) {
        self.settings
            .insert("autoUpdate".into(), Value::Bool(preferences.auto_update));
        self.settings.insert(
            "autoUpdateNotification".into(),
            Value::Bool(preferences.auto_update_notification),
        );
    }

    /// Store one updater preference without materializing or rewriting its sibling key.
    pub fn set_auto_update(&mut self, enabled: bool) {
        self.settings
            .insert("autoUpdate".into(), Value::Bool(enabled));
    }

    /// Store one updater preference without materializing or rewriting its sibling key.
    pub fn set_auto_update_notification(&mut self, enabled: bool) {
        self.settings
            .insert("autoUpdateNotification".into(), Value::Bool(enabled));
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, SettingsError> {
        encode(self)
    }
}

impl<'de> Deserialize<'de> for PlatformSettings {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        check_keys(&value).map_err(serde::de::Error::custom)?;
        let Value::Object(object) = value else {
            return Err(serde::de::Error::custom(SettingsError::ExpectedObject(
                "platform",
            )));
        };
        Self::from_object(object).map_err(serde::de::Error::custom)
    }
}

/// A source renderer settings file or the source backup envelope. Missing CSS in a bare file
/// means preserve the destination's CSS; an explicit empty backup string means clear it.
pub struct VencordDocument {
    pub settings: Map<String, Value>,
    pub quick_css: Option<String>,
    pub backup_extra: Map<String, Value>,
}

impl VencordDocument {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SettingsError> {
        let mut root = parse_object(bytes)?;
        if (root.contains_key("settings") && root.contains_key("quickCss"))
            || (!root.contains_key("plugins")
                && (root.contains_key("settings") || root.contains_key("quickCss")))
        {
            let settings = take_object(&mut root, "settings")?;
            let quick_css = take_string(&mut root, "quickCss")?;
            Ok(Self {
                settings,
                quick_css: Some(quick_css),
                backup_extra: root,
            })
        } else {
            Ok(Self {
                settings: root,
                quick_css: None,
                backup_extra: Map::new(),
            })
        }
    }
}

pub(crate) fn parse_object(bytes: &[u8]) -> Result<Map<String, Value>, SettingsError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(SettingsError::TooLarge);
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let value: Value = serde_json::from_slice(bytes).map_err(|_| SettingsError::InvalidJson)?;
    check_keys(&value)?;
    value
        .as_object()
        .cloned()
        .ok_or(SettingsError::ExpectedObject("document"))
}

fn check_keys(value: &Value) -> Result<(), SettingsError> {
    check_keys_at(value, 0)
}

fn check_keys_at(value: &Value, depth: usize) -> Result<(), SettingsError> {
    if depth >= MAX_NESTING_DEPTH {
        return Err(SettingsError::TooDeep);
    }
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                if matches!(key.as_str(), "__proto__" | "constructor" | "prototype") {
                    return Err(SettingsError::UnsafeKey);
                }
                check_keys_at(value, depth + 1)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                check_keys_at(value, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn take_object(
    root: &mut Map<String, Value>,
    key: &'static str,
) -> Result<Map<String, Value>, SettingsError> {
    match root.remove(key) {
        Some(Value::Object(value)) => Ok(value),
        _ => Err(SettingsError::ExpectedObject(key)),
    }
}

fn take_string(root: &mut Map<String, Value>, key: &'static str) -> Result<String, SettingsError> {
    match root.remove(key) {
        Some(Value::String(value)) => Ok(value),
        _ => Err(SettingsError::ExpectedString(key)),
    }
}

pub(crate) fn encode(value: &impl Serialize) -> Result<Vec<u8>, SettingsError> {
    let value = serde_json::to_value(value).map_err(|_| SettingsError::InvalidJson)?;
    check_keys(&value)?;
    let bytes = serde_json::to_vec_pretty(&value).map_err(|_| SettingsError::InvalidJson)?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(SettingsError::TooLarge);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn source_backup_round_trip_preserves_unknown_and_private_data_without_default_writes() {
        let input = json!({"settings": {
            "autoUpdate": false, "futureGlobal": {"nested": [null, false, 0, "text"]},
            "notifications": {"timeout": 0, "futureNested": {"value": 9}},
            "plugins": {"UnknownDisabled": {"enabled": false, "futureOption": [1, {"x": null}]}},
            "themeLinks": ["@dark https://example.com/a.css", "https://example.com/b.css"]
        }, "quickCss": "/* synthetic ü */\r\n:root { --test: \"✓\"; }\n", "futureBackup": [3, null]});
        let backup = VencordBackup::from_bytes(&serde_json::to_vec(&input).unwrap()).unwrap();
        let envelope = PlatformSettings::from_vencord_backup(backup);
        let original = envelope.settings().clone();
        let effective = envelope.globals().unwrap().effective();
        assert!(!effective.auto_update);
        assert_eq!(effective.notification_timeout, 0.0);
        assert!(effective.auto_update_notification && effective.use_quick_css);
        assert_eq!(envelope.settings(), &original);
        assert!(!envelope.settings().contains_key("useQuickCss"));
        let loaded = PlatformSettings::from_bytes(&envelope.to_bytes().unwrap()).unwrap();
        assert_eq!(loaded, envelope);
        let exported: Value =
            serde_json::from_slice(&loaded.to_vencord_backup().to_bytes().unwrap()).unwrap();
        assert_eq!(exported, input);
    }

    #[test]
    fn absent_null_false_and_zero_are_distinct_while_resolution_matches_source_nullish_defaults() {
        let raw = json!({"autoUpdate": false, "useQuickCss": null,
            "notifications": {"timeout": 0, "logLimit": null},
            "cloud": {"authenticated": false, "settingsSync": null}, "uiElements": null});
        let platform =
            PlatformSettings::new(raw.as_object().unwrap().clone(), String::new()).unwrap();
        let view = platform.globals().unwrap();
        assert_eq!(view.auto_update, Stored::Value(false));
        assert_eq!(view.auto_update_notification, Stored::Missing);
        assert_eq!(view.use_quick_css, Stored::Null);
        let effective = view.effective();
        assert!(
            !effective.auto_update && effective.auto_update_notification && effective.use_quick_css
        );
        assert_eq!(effective.notification_timeout, 0.0);
        assert_eq!(effective.notification_log_limit, 50);
        assert!(!effective.cloud_authenticated && !effective.cloud_settings_sync);
        assert_eq!(platform.settings(), raw.as_object().unwrap());
        let serialized = serde_json::to_value(view).unwrap();
        assert_eq!(serialized["useQuickCss"], Value::Null);
        assert!(
            !serialized
                .as_object()
                .unwrap()
                .contains_key("autoUpdateNotification")
        );
    }

    #[test]
    fn source_defaults_and_future_enum_strings_do_not_assert_native_availability() {
        let defaults = Globals::default().effective();
        assert!(
            defaults.auto_update && defaults.auto_update_notification && defaults.use_quick_css
        );
        assert_eq!(
            (
                defaults.notification_timeout,
                defaults.notification_log_limit
            ),
            (5000.0, 50)
        );
        assert_eq!(defaults.notification_position, "bottom-right");
        assert_eq!(defaults.notification_native, "not-focused");
        assert_eq!(defaults.cloud_url, "https://api.vencord.dev/");
        assert_eq!(defaults.macos_vibrancy_style, None);
        let raw = json!({"windowsMaterial": "future-material", "notifications": {"useNative": "future-style"}});
        let platform =
            PlatformSettings::new(raw.as_object().unwrap().clone(), String::new()).unwrap();
        assert_eq!(
            platform.globals().unwrap().effective().windows_material,
            "future-material"
        );
    }

    #[test]
    fn invalid_typed_global_can_still_be_backed_up_without_value_in_diagnostics() {
        let raw = json!({"autoUpdate": "SYNTHETIC_PRIVATE_VALUE", "unknown": {"x": 2}});
        let platform =
            PlatformSettings::new(raw.as_object().unwrap().clone(), String::new()).unwrap();
        let error = platform.globals().unwrap_err();
        assert_eq!(error, SettingsError::InvalidGlobals);
        assert!(!error.to_string().contains("SYNTHETIC_PRIVATE_VALUE"));
        assert!(!format!("{platform:?}").contains("SYNTHETIC_PRIVATE_VALUE"));
        assert!(!format!("{:?}", platform.to_vencord_backup()).contains("SYNTHETIC_PRIVATE_VALUE"));
        assert_eq!(
            PlatformSettings::from_bytes(&platform.to_bytes().unwrap()).unwrap(),
            platform
        );
    }

    #[test]
    fn updater_preferences_default_opt_out_and_preserve_invalid_imports_and_unknown_settings() {
        let mut platform = PlatformSettings::default();
        assert_eq!(
            platform.update_preferences().unwrap(),
            UpdatePreferences {
                auto_update: true,
                auto_update_notification: true,
            }
        );
        let mut null_defaults = PlatformSettings::new(
            json!({"autoUpdate": null, "autoUpdateNotification": null})
                .as_object()
                .unwrap()
                .clone(),
            String::new(),
        )
        .unwrap();
        assert_eq!(
            null_defaults.update_preferences().unwrap(),
            UpdatePreferences {
                auto_update: true,
                auto_update_notification: true,
            }
        );
        null_defaults.set_auto_update(false);
        assert_eq!(null_defaults.settings()["autoUpdate"], Value::Bool(false));
        assert_eq!(
            null_defaults.settings()["autoUpdateNotification"],
            Value::Null
        );
        platform.set_auto_update_notification(false);
        assert!(!platform.settings().contains_key("autoUpdate"));
        assert_eq!(
            platform.settings()["autoUpdateNotification"],
            Value::Bool(false)
        );

        let imported = json!({
            "autoUpdate": false,
            "autoUpdateNotification": true,
            "futureSetting": {"keep": [null, false]},
        });
        platform =
            PlatformSettings::new(imported.as_object().unwrap().clone(), String::new()).unwrap();
        assert_eq!(
            platform.update_preferences().unwrap(),
            UpdatePreferences {
                auto_update: false,
                auto_update_notification: true,
            }
        );
        platform.set_update_preferences(UpdatePreferences {
            auto_update: false,
            auto_update_notification: false,
        });
        assert_eq!(platform.settings()["autoUpdate"], Value::Bool(false));
        assert_eq!(
            platform.settings()["autoUpdateNotification"],
            Value::Bool(false)
        );
        assert_eq!(
            platform.settings()["futureSetting"],
            imported["futureSetting"]
        );
        let saved = PlatformSettings::from_bytes(&platform.to_bytes().unwrap()).unwrap();
        assert_eq!(
            saved.update_preferences().unwrap(),
            UpdatePreferences {
                auto_update: false,
                auto_update_notification: false,
            }
        );

        let invalid = PlatformSettings::new(
            json!({"autoUpdate": "unsupported", "autoUpdateNotification": false})
                .as_object()
                .unwrap()
                .clone(),
            String::new(),
        )
        .unwrap();
        assert_eq!(
            invalid.update_preferences(),
            Err(SettingsError::InvalidGlobals)
        );
        let round_trip = PlatformSettings::from_bytes(&invalid.to_bytes().unwrap()).unwrap();
        assert_eq!(round_trip.settings()["autoUpdate"], "unsupported");
        assert_eq!(round_trip.settings()["autoUpdateNotification"], false);
    }

    #[test]
    fn embercord_update_mode_saves_privately_and_ignores_vencord_updater_flags() {
        assert_eq!(
            PlatformSettings::default().update_mode(),
            Ok(UpdateMode::Manual)
        );
        let input =
            br#"{"settings":{"autoUpdate":true,"autoUpdateNotification":true},"quickCss":""}"#;
        let backup = VencordBackup::from_bytes(input).unwrap();
        let mut profile = crate::Profile {
            platform: PlatformSettings::from_vencord_backup(backup.clone()),
            ..crate::Profile::default()
        };
        assert_eq!(profile.platform.update_mode(), Ok(UpdateMode::Manual));
        assert!(!profile.platform.extra().contains_key(UPDATE_MODE_KEY));

        for (mode, allows_automatic) in [
            (UpdateMode::Manual, false),
            (UpdateMode::NotifyOnly, false),
            (UpdateMode::Automatic, true),
        ] {
            profile.platform.set_update_mode(mode);
            let saved = profile.to_private_bytes().unwrap();
            let loaded = crate::Profile::from_private_bytes(&saved).unwrap();
            let loaded_mode = loaded.platform.update_mode().unwrap();
            assert_eq!(loaded_mode, mode);
            assert_eq!(
                loaded_mode.release_preferences(),
                UpdatePreferences {
                    auto_update: allows_automatic,
                    auto_update_notification: allows_automatic,
                }
            );
            assert_eq!(loaded.platform.to_vencord_backup(), backup);
        }
    }

    #[test]
    fn unsupported_embercord_update_mode_fails_closed_and_survives_private_round_trip() {
        for value in [json!(null), json!(true), json!("future_update_mode")] {
            let mut raw = json!({"schema_version": 1, "settings": {}, "quick_css": ""});
            raw[UPDATE_MODE_KEY] = value.clone();
            let platform =
                PlatformSettings::from_bytes(&serde_json::to_vec(&raw).unwrap()).unwrap();
            assert_eq!(
                platform.update_mode(),
                Err(SettingsError::InvalidUpdateMode)
            );
            let round_trip = PlatformSettings::from_bytes(&platform.to_bytes().unwrap()).unwrap();
            assert_eq!(round_trip.extra()[UPDATE_MODE_KEY], value);
            assert_eq!(
                round_trip.update_mode(),
                Err(SettingsError::InvalidUpdateMode)
            );
        }
    }

    #[test]
    fn changing_one_global_keeps_unrecognized_siblings_and_fractional_timeout() {
        let raw = json!({"autoUpdate": true, "notifications": {"timeout": 1234.5,
            "future": [false, null]}, "unknown": {"private": "synthetic-only"}});
        let mut platform =
            PlatformSettings::new(raw.as_object().unwrap().clone(), String::new()).unwrap();
        platform
            .settings_mut()
            .insert("autoUpdate".into(), Value::Bool(false));
        platform.set_quick_css("/* new synthetic CSS */\n".into());
        let restored = PlatformSettings::from_bytes(&platform.to_bytes().unwrap()).unwrap();
        assert!(!restored.globals().unwrap().effective().auto_update);
        assert_eq!(
            restored.globals().unwrap().effective().notification_timeout,
            1234.5
        );
        assert_eq!(restored.settings()["notifications"], raw["notifications"]);
        assert_eq!(restored.settings()["unknown"], raw["unknown"]);
        assert_eq!(restored.quick_css(), "/* new synthetic CSS */\n");
    }

    #[test]
    fn private_version_and_unknown_envelope_keys_are_validated_without_losing_extensions() {
        let input =
            br#"{"schema_version":1,"settings":{},"quick_css":"","futureEnvelope":{"n":null}}"#;
        let platform = PlatformSettings::from_bytes(input).unwrap();
        assert_eq!(platform.extra()["futureEnvelope"], json!({"n": null}));
        assert_eq!(
            PlatformSettings::from_bytes(&platform.to_bytes().unwrap()).unwrap(),
            platform
        );
        for version in [
            json!(null),
            json!(0),
            json!(2),
            json!(1.5),
            json!("1"),
            json!(true),
        ] {
            let input = json!({"schema_version": version, "settings": {}, "quick_css": ""});
            assert_eq!(
                PlatformSettings::from_bytes(&serde_json::to_vec(&input).unwrap()),
                Err(SettingsError::UnsupportedVersion)
            );
        }
    }

    #[test]
    fn source_backup_rejects_malformed_shape_unsafe_keys_and_oversize_before_use() {
        for input in [
            r#"{}"#,
            r#"{"settings":[],"quickCss":""}"#,
            r#"{"settings":{},"quickCss":null}"#,
            r#"{"settings":{},"quickCss":false}"#,
            r#"{"settings":null,"quickCss":""}"#,
            "[",
        ] {
            assert!(VencordBackup::from_bytes(input.as_bytes()).is_err());
        }
        for key in ["__proto__", "constructor", "prototype"] {
            let mut nested = Map::new();
            nested.insert(key.into(), json!({"x": 1}));
            let input = json!({"settings": {"unknown": [Value::Object(nested)]}, "quickCss": ""});
            assert_eq!(
                VencordBackup::from_bytes(&serde_json::to_vec(&input).unwrap()),
                Err(SettingsError::UnsafeKey)
            );
        }
        assert_eq!(
            VencordBackup::from_bytes(&vec![b' '; MAX_DOCUMENT_BYTES + 1]),
            Err(SettingsError::TooLarge)
        );
        let mut bom = vec![0xef, 0xbb, 0xbf];
        bom.extend_from_slice(br#"{"settings":{},"quickCss":""}"#);
        assert!(VencordBackup::from_bytes(&bom).is_ok());
    }
}
