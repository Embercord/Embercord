//! Notification settings on the existing Profile. The caller supplies one published snapshot
//! or a pending edit from the profile owner.
//!
//! Global mergeDefaults uses nullish defaults; plugin SettingsStore defaults only missing keys.
//! Explicit null or malformed plugin values can make that plugin's projection unavailable.
//! Shared numeric limits retain fractions and negatives for the downstream policy.

use embercord_core::{Preference, Profile};
use embercord_features::{notification_rules, notifications, voice_session_toolkit};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ProfileUnavailable,
    UnsupportedGlobal(&'static str),
    UnsupportedPluginOptions(&'static str),
}

#[derive(Clone, Debug, PartialEq)]
pub struct PluginOptions<T> {
    /// Saved/source-default request only. Native hook/provider admission is a separate decision.
    pub requested_enabled: bool,
    pub options: T,
}

pub struct Snapshot {
    pub shared: notifications::Settings,
    /// An unsupported option in one plugin does not erase the other's settings or shared policy.
    pub rules: Result<PluginOptions<notification_rules::Options>, Error>,
    pub voice: Result<PluginOptions<voice_session_toolkit::Options>, Error>,
}

/// Acquire one Arc from the established config publication and release its read scope before
/// projection or any provider callback. Failed profile provenance never authorizes defaults.
#[cfg(windows)]
pub fn fresh() -> Result<Snapshot, Error> {
    let profile = crate::config::policy_snapshot().map_err(|_| Error::ProfileUnavailable)?;
    from_profile(&profile)
}

/// Caller-owned synthetic/profile snapshot entry, also used by the fresh published projection.
pub fn from_profile(profile: &Profile) -> Result<Snapshot, Error> {
    Ok(Snapshot {
        shared: shared(profile)?,
        rules: rules_options(profile.plugins.get("NotificationRules")),
        voice: voice_options(profile.plugins.get("VoiceSessionToolkit")),
    })
}

/// Project the shared notification settings independently of either plugin's options.
pub(crate) fn shared(profile: &Profile) -> Result<notifications::Settings, Error> {
    let fields = match profile.platform.settings().get("notifications") {
        None | Some(Value::Null) => None,
        Some(Value::Object(fields)) => Some(fields),
        Some(_) => return Err(Error::UnsupportedGlobal("notifications")),
    };
    let field = |key| fields.and_then(|fields| fields.get(key));
    let numeric = |key, fallback| match field(key) {
        None | Some(Value::Null) => Ok(fallback),
        Some(Value::Number(number)) => number.as_f64().ok_or(Error::UnsupportedGlobal(key)),
        Some(_) => Err(Error::UnsupportedGlobal(key)),
    };
    // Source uses strict equality rather than an exhaustive enum switch. Future/non-string
    // concrete choices follow those same comparisons; null/missing were merged with defaults.
    let native_mode = match field("useNative") {
        None | Some(Value::Null) => notifications::NativeMode::NotFocused,
        Some(Value::String(value)) if value == "always" => notifications::NativeMode::Always,
        Some(Value::String(value)) if value == "not-focused" => {
            notifications::NativeMode::NotFocused
        }
        Some(_) => notifications::NativeMode::Other,
    };
    let position = match field("position") {
        None | Some(Value::Null) => notifications::Position::BottomRight,
        Some(Value::String(value)) if value == "bottom-right" => {
            notifications::Position::BottomRight
        }
        Some(_) => notifications::Position::TopRight,
    };
    Ok(notifications::Settings {
        native_mode,
        log_limit: numeric("logLimit", 50.0)?,
        timeout_ms: numeric("timeout", 5000.0)?,
        position,
    })
}

/// Whether the saved profile supports editing the shared notification controls.
pub(crate) fn controls_available(profile: &Profile) -> bool {
    control_settings(profile).is_some()
}

pub(crate) fn set_style(profile: &mut Profile, value: &str) -> bool {
    if !matches!(value, "not-focused" | "always" | "never") || !controls_available(profile) {
        return false;
    }
    // Routing treats future styles like "never". The select compares the saved choice.
    let selected = profile
        .platform
        .settings()
        .get("notifications")
        .and_then(|fields| fields.get("useNative"))
        .and_then(Value::as_str)
        .unwrap_or("not-focused");
    if selected == value {
        return false;
    }
    set_value(profile, "useNative", value.into())
}

pub(crate) fn set_log_limit(profile: &mut Profile, value: u64) -> bool {
    let Some(settings) = control_settings(profile) else {
        return false;
    };
    if !matches!(value, 0 | 25 | 50 | 75 | 100 | 200) || settings.log_limit == value as f64 {
        return false;
    }
    set_value(profile, "logLimit", value.into())
}

/// Whether the caller can offer the shared in-app position and timeout controls.
pub(crate) fn editable(profile: &Profile) -> bool {
    editable_settings(profile).is_some()
}

pub(crate) fn set_position(profile: &mut Profile, value: notifications::Position) -> bool {
    let Some(settings) = editable_settings(profile) else {
        return false;
    };
    if settings.position == value {
        return false;
    }
    let position = match value {
        notifications::Position::TopRight => "top-right",
        notifications::Position::BottomRight => "bottom-right",
    };
    set_value(profile, "position", position.into())
}

pub(crate) fn set_timeout(profile: &mut Profile, ms: f64) -> bool {
    let Some(settings) = editable_settings(profile) else {
        return false;
    };
    if settings.timeout_ms == ms || !(0.0..=20_000.0).contains(&ms) {
        return false;
    }
    set_value(profile, "timeout", ms.into())
}

fn editable_settings(profile: &Profile) -> Option<notifications::Settings> {
    let settings = control_settings(profile)?;
    (settings.native_mode != notifications::NativeMode::Always).then_some(settings)
}

fn control_settings(profile: &Profile) -> Option<notifications::Settings> {
    if let Some(raw) = profile.platform.settings().get("notifications") {
        let fields = raw.as_object()?;
        if ["position", "useNative"]
            .into_iter()
            .any(|key| !matches!(fields.get(key), None | Some(Value::Null | Value::String(_))))
        {
            return None;
        }
    }
    shared(profile).ok()
}

fn set_value(profile: &mut Profile, key: &str, value: Value) -> bool {
    let notifications = profile
        .platform
        .settings_mut()
        .entry("notifications")
        .or_insert_with(|| Value::Object(Default::default()));
    let Some(fields) = notifications.as_object_mut() else {
        return false;
    };
    fields.insert(key.into(), value);
    true
}

fn rules_options(
    preference: Option<&Preference>,
) -> Result<PluginOptions<notification_rules::Options>, Error> {
    let Some(preference) = preference else {
        return Ok(PluginOptions {
            requested_enabled: true,
            options: notification_rules::Options::default(),
        });
    };
    let saved = Value::Object(
        preference
            .settings
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    );
    let options = serde_json::from_value(saved)
        .map_err(|_| Error::UnsupportedPluginOptions("NotificationRules"))?;
    Ok(PluginOptions {
        requested_enabled: preference.requested_enabled,
        options,
    })
}

fn voice_options(
    preference: Option<&Preference>,
) -> Result<PluginOptions<voice_session_toolkit::Options>, Error> {
    let Some(preference) = preference else {
        return Ok(PluginOptions {
            requested_enabled: true,
            options: voice_session_toolkit::Options::default(),
        });
    };
    let unsupported = || Error::UnsupportedPluginOptions("VoiceSessionToolkit");
    let boolean = |key, default| match preference.settings.get(key) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(unsupported()),
    };
    let numeric = |key, default| match preference.settings.get(key) {
        None => Ok(default),
        Some(Value::Number(value)) => value.as_f64().ok_or_else(unsupported),
        Some(_) => Err(unsupported()),
    };
    let defaults = voice_session_toolkit::Options::default();
    Ok(PluginOptions {
        requested_enabled: preference.requested_enabled,
        options: voice_session_toolkit::Options {
            track_participants: boolean("trackParticipants", defaults.track_participants)?,
            notify_when_session_ends: boolean(
                "notifyWhenSessionEnds",
                defaults.notify_when_session_ends,
            )?,
            long_session_reminder_minutes: numeric(
                "longSessionReminderMinutes",
                defaults.long_session_reminder_minutes,
            )?,
            history_limit: numeric("historyLimit", defaults.history_limit)?,
            summary_event_limit: numeric("summaryEventLimit", defaults.summary_event_limit)?,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_core::platform_settings::PlatformSettings;
    use serde_json::json;

    #[test]
    fn fresh_projection_keeps_raw_values_and_source_defaults_without_narrowing_limits() {
        let mut profile = Profile::default();
        profile.platform = PlatformSettings::new(json!({
            "notifications": {"timeout": null, "position": "future", "useNative": "future", "logLimit": 1.5, "future": {"keep": null}},
            "autoUpdate": {"futureUnsupported": true}
        }).as_object().unwrap().clone(), String::new()).unwrap();
        let rules = profile.preference_or_insert("NotificationRules", false);
        rules
            .settings
            .insert("watchedUserIds".into(), json!("opaque"));
        rules
            .settings
            .insert("future".into(), json!({"keep": null}));
        let before = profile.clone();
        let snapshot = from_profile(&profile).unwrap();
        assert_eq!(snapshot.shared.log_limit, 1.5);
        assert_eq!(snapshot.shared.timeout_ms, 5000.0);
        assert_eq!(
            snapshot.shared.native_mode,
            notifications::NativeMode::Other
        );
        assert_eq!(snapshot.shared.position, notifications::Position::TopRight);
        let rules = snapshot.rules.unwrap();
        assert!(!rules.requested_enabled);
        assert_eq!(rules.options.watched_user_ids, "opaque");
        assert_eq!(rules.options.extra["future"], json!({"keep": null}));
        assert_eq!(
            snapshot.voice.unwrap().options,
            voice_session_toolkit::Options::default()
        );
        assert_eq!(profile, before);

        // A later supplied snapshot is projected afresh; no old dispatch settings are cached.
        profile
            .platform
            .settings_mut()
            .get_mut("notifications")
            .unwrap()["logLimit"] = json!(-2);
        profile
            .platform
            .settings_mut()
            .get_mut("notifications")
            .unwrap()["timeout"] = json!(0);
        profile
            .platform
            .settings_mut()
            .get_mut("notifications")
            .unwrap()["useNative"] = json!("always");
        let changed = from_profile(&profile).unwrap();
        assert_eq!(changed.shared.log_limit, -2.0);
        assert_eq!(changed.shared.timeout_ms, 0.0);
        assert_eq!(
            changed.shared.native_mode,
            notifications::NativeMode::Always
        );
        profile
            .plugins
            .get_mut("NotificationRules")
            .unwrap()
            .settings
            .insert("keywords".into(), Value::Null);
        let snapshot = from_profile(&profile).unwrap();
        assert_eq!(
            snapshot.rules,
            Err(Error::UnsupportedPluginOptions("NotificationRules"))
        );
        assert!(snapshot.voice.is_ok());
        assert!(profile.plugins["NotificationRules"].settings["keywords"].is_null());

        profile
            .platform
            .settings_mut()
            .get_mut("notifications")
            .unwrap()["logLimit"] = json!("200");
        let unsupported = profile.clone();
        assert!(matches!(
            from_profile(&profile),
            Err(Error::UnsupportedGlobal("logLimit"))
        ));
        assert_eq!(profile, unsupported);

        let defaults = from_profile(&Profile::default()).unwrap();
        assert_eq!(defaults.shared.log_limit, 50.0);
        assert_eq!(
            defaults.shared.native_mode,
            notifications::NativeMode::NotFocused
        );
        assert!(defaults.rules.unwrap().requested_enabled);
    }

    #[test]
    fn notification_edits_round_trip_and_preserve_unrelated_values() {
        use notifications::Position::{BottomRight, TopRight};

        let mut profile = Profile::default();
        profile.platform = PlatformSettings::new(
            json!({
                "notifications": {
                    "position": "future-position",
                    "timeout": 30_000.25,
                    "useNative": "future-style",
                    "logLimit": -2.25,
                    "futureOption": {"keep": [1, null]}
                },
                "futureGlobal": {"keep": true}
            })
            .as_object()
            .unwrap()
            .clone(),
            "/* retained QuickCSS */".into(),
        )
        .unwrap();
        let initial = profile.clone();
        assert!(editable(&profile));
        assert_eq!(shared(&profile).unwrap().position, TopRight);
        assert!(!set_position(&mut profile, TopRight));
        assert_eq!(profile, initial);

        assert!(set_position(&mut profile, BottomRight));
        assert_eq!(shared(&profile).unwrap().timeout_ms, 30_000.25);
        assert!(!set_position(&mut profile, BottomRight));
        assert!(set_timeout(&mut profile, 1_234.125));
        assert!(!set_timeout(&mut profile, 1_234.125));

        let mut expected = initial;
        let fields = expected
            .platform
            .settings_mut()
            .get_mut("notifications")
            .unwrap();
        fields["position"] = json!("bottom-right");
        fields["timeout"] = json!(1_234.125);
        assert_eq!(profile, expected);

        let reopened = Profile::from_private_bytes(&profile.to_private_bytes().unwrap()).unwrap();
        assert_eq!(reopened, expected);
        let projected = shared(&reopened).unwrap();
        assert_eq!(projected.position, BottomRight);
        assert_eq!(projected.timeout_ms, 1_234.125);
        assert_eq!(projected.log_limit, -2.25);
        assert_eq!(projected.native_mode, notifications::NativeMode::Other);
    }

    #[test]
    fn notification_edits_avoid_default_writes_and_bound_new_timeout_values() {
        let mut profile = Profile::default();
        assert!(editable(&profile));
        assert!(!set_position(
            &mut profile,
            notifications::Position::BottomRight
        ));
        assert!(!set_timeout(&mut profile, 5_000.0));
        for value in [-0.01, 20_000.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(!set_timeout(&mut profile, value));
        }
        assert!(!profile.platform.settings().contains_key("notifications"));

        assert!(set_timeout(&mut profile, 0.0));
        assert_eq!(shared(&profile).unwrap().timeout_ms, 0.0);
        assert!(set_timeout(&mut profile, 20_000.0));
        assert_eq!(shared(&profile).unwrap().timeout_ms, 20_000.0);
    }

    #[test]
    fn notification_edits_refuse_malformed_and_native_only_settings() {
        for raw in [
            Value::Null,
            json!([null]),
            json!("invalid branch"),
            json!({"useNative": "always", "future": {"keep": true}}),
            json!({"timeout": "5000"}),
            json!({"logLimit": "50"}),
            json!({"position": true}),
            json!({"useNative": 3}),
        ] {
            let mut profile = Profile::default();
            profile
                .platform
                .settings_mut()
                .insert("notifications".into(), raw);
            let before = profile.clone();
            assert!(!editable(&profile));
            assert!(!set_position(
                &mut profile,
                notifications::Position::TopRight
            ));
            assert!(!set_timeout(&mut profile, 1_000.0));
            assert_eq!(profile, before);
        }
    }

    #[test]
    fn notification_style_and_log_limit_round_trip_as_explicit_source_choices() {
        let mut profile = Profile::default();
        profile.platform = PlatformSettings::new(
            json!({
                "notifications": {
                    "useNative": "future-style",
                    "logLimit": -1.25,
                    "position": "top-right",
                    "timeout": 1_234.125,
                    "futureOption": {"keep": [1, null]}
                },
                "futureGlobal": {"keep": true}
            })
            .as_object()
            .unwrap()
            .clone(),
            "/* retained QuickCSS */".into(),
        )
        .unwrap();
        let initial = profile.clone();
        assert!(controls_available(&profile));
        assert_eq!(
            shared(&profile).unwrap().native_mode,
            notifications::NativeMode::Other
        );
        assert!(!set_style(&mut profile, "future-style"));
        assert_eq!(profile, initial);

        assert!(set_log_limit(&mut profile, 200));
        assert!(!set_log_limit(&mut profile, 200));
        assert_eq!(
            profile.platform.settings()["notifications"]["useNative"],
            json!("future-style")
        );
        assert!(set_style(&mut profile, "never"));
        assert!(!set_style(&mut profile, "never"));

        let mut expected = initial;
        let fields = expected
            .platform
            .settings_mut()
            .get_mut("notifications")
            .unwrap();
        fields["useNative"] = json!("never");
        fields["logLimit"] = json!(200);
        assert_eq!(profile, expected);
        let reopened = Profile::from_private_bytes(&profile.to_private_bytes().unwrap()).unwrap();
        assert_eq!(reopened, expected);
        assert_eq!(shared(&reopened).unwrap().log_limit, 200.0);
    }

    #[test]
    fn notification_style_and_log_limit_remain_editable_in_desktop_only_mode() {
        let mut profile = Profile::default();
        assert!(controls_available(&profile));
        assert!(!set_style(&mut profile, "not-focused"));
        assert!(!set_log_limit(&mut profile, 50));
        assert!(!profile.platform.settings().contains_key("notifications"));

        assert!(set_style(&mut profile, "always"));
        assert!(!set_style(&mut profile, "always"));
        assert!(controls_available(&profile));
        assert!(!editable(&profile));
        assert!(!set_position(
            &mut profile,
            notifications::Position::TopRight
        ));
        assert!(!set_timeout(&mut profile, 1_000.0));
        for marker in [0, 25, 50, 75, 100, 200] {
            assert!(set_log_limit(&mut profile, marker));
            assert_eq!(
                profile.platform.settings()["notifications"]["logLimit"].as_u64(),
                Some(marker)
            );
        }
        assert!(set_style(&mut profile, "not-focused"));
        assert!(editable(&profile));
    }

    #[test]
    fn notification_style_and_log_limit_refuse_malformed_profiles_and_unlisted_choices() {
        let mut profile = Profile::default();
        let initial = profile.clone();
        for style in ["", "Always", "desktop", "unknown"] {
            assert!(!set_style(&mut profile, style));
        }
        for limit in [1, 26, 150, 201, u64::MAX] {
            assert!(!set_log_limit(&mut profile, limit));
        }
        assert_eq!(profile, initial);

        for raw in [
            Value::Null,
            json!([null]),
            json!({"useNative": 3}),
            json!({"position": []}),
            json!({"logLimit": "50"}),
            json!({"timeout": false}),
        ] {
            profile
                .platform
                .settings_mut()
                .insert("notifications".into(), raw);
            let before = profile.clone();
            assert!(!controls_available(&profile));
            assert!(!set_style(&mut profile, "never"));
            assert!(!set_log_limit(&mut profile, 25));
            assert_eq!(profile, before);
        }
    }
}
