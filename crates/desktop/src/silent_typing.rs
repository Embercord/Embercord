//! Connects the SilentTyping policy to the shared, committed profile.

use embercord_core::Profile;
use embercord_features::silent_typing::{ID, Options, PRIVACY_KEY, PrivacyChange, Session};

#[path = "silent_typing/command.rs"]
pub(crate) mod command;
#[path = "silent_typing/preview.rs"]
mod preview;

pub(crate) use preview::register_requested;

fn requested_enabled(profile: &Profile) -> bool {
    profile
        .plugins
        .get(ID)
        .is_some_and(|preference| preference.requested_enabled)
}

/// Capture only at startup. The caller supplies the authorized startup profile snapshot.
pub(crate) fn start_session(profile: &Profile) -> Session {
    Session::start(requested_enabled(profile))
}

pub(crate) fn restart_required(session: &Session, committed: &Profile) -> bool {
    session.active() != requested_enabled(committed)
}

pub(crate) fn options(profile: &Profile) -> Options<'_> {
    let defaults = Options::default();
    let Some(preference) = profile.plugins.get(ID) else {
        return defaults;
    };
    let settings = &preference.settings;
    let boolean = |key| settings.get(key).and_then(|value| value.as_bool());
    Options {
        show_icon: boolean("showIcon").unwrap_or(defaults.show_icon),
        context_menu: boolean("contextMenu").unwrap_or(defaults.context_menu),
        is_enabled: boolean(PRIVACY_KEY).unwrap_or(defaults.is_enabled),
        show_typing_in: settings
            .get("showTypingIn")
            .and_then(|value| value.as_str())
            .unwrap_or(defaults.show_typing_in),
    }
}

/// Apply inside the shared preference transaction to its pending edit. The caller saves and
/// publishes through the existing settings path before returning success to the feature.
pub(crate) fn stage_privacy_change(pending: &mut Profile, change: PrivacyChange) -> bool {
    let value = change.resolve(options(pending).is_enabled);
    pending
        .preference_or_insert(ID, false)
        .settings
        .insert(PRIVACY_KEY.to_owned(), value.into());
    value
}

fn save_privacy_enabled(value: bool) -> bool {
    crate::gpui::set_plugin_setting(ID, PRIVACY_KEY, value.into())
}

/// Pass the original channel through to the stock operation once when the policy allows it.
/// The caller obtains the committed profile before entering the stock operation.
pub(crate) fn try_start<T>(
    session: &Session,
    committed: &Profile,
    channel_id: &str,
    stock_start: impl FnOnce(&str) -> T,
) -> Option<T> {
    session
        .allow_start(options(committed), channel_id)
        .then(|| stock_start(channel_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::silent_typing::ChangeError;

    #[derive(Default)]
    struct RecordingComposer {
        starts: Vec<String>,
    }

    impl RecordingComposer {
        fn start(&mut self, session: &Session, profile: &Profile, channel: &str) -> Option<usize> {
            try_start(session, profile, channel, |channel| {
                self.starts.push(channel.to_owned());
                self.starts.len()
            })
        }
    }

    #[derive(Default)]
    struct LocalSettings {
        committed: Profile,
        reject: bool,
    }

    impl LocalSettings {
        fn save(&mut self, change: PrivacyChange) -> Result<bool, &'static str> {
            let mut pending = self.committed.clone();
            let staged = stage_privacy_change(&mut pending, change);
            if self.reject {
                return Err("synthetic save rejected");
            }
            self.committed = pending;
            Ok(staged)
        }
    }

    #[test]
    fn disconnected_composer_uses_committed_options_and_startup_activation() {
        let mut settings = LocalSettings::default();
        let mut composer = RecordingComposer::default();
        let off = start_session(&settings.committed);

        assert!(!off.active());
        assert_eq!(composer.start(&off, &settings.committed, "100"), Some(1));

        settings.committed.preference_or_insert(ID, true);
        assert!(restart_required(&off, &settings.committed));
        assert_eq!(composer.start(&off, &settings.committed, "100"), Some(2));

        let active = start_session(&settings.committed);
        assert!(!restart_required(&active, &settings.committed));
        assert_eq!(composer.start(&active, &settings.committed, "100"), None);
        settings
            .committed
            .preference_or_insert(ID, true)
            .settings
            .insert("showTypingIn".into(), " 31009, 808 ".into());
        assert_eq!(composer.start(&active, &settings.committed, "100"), Some(3));
        assert_eq!(composer.start(&active, &settings.committed, "200"), None);

        settings.reject = true;
        assert_eq!(
            active.change_privacy(PrivacyChange::Toggle, |change| settings.save(change)),
            Err(ChangeError::Save("synthetic save rejected"))
        );
        assert!(options(&settings.committed).is_enabled);
        assert_eq!(composer.start(&active, &settings.committed, "200"), None);

        settings.reject = false;
        assert_eq!(
            active.change_privacy(PrivacyChange::Toggle, |change| settings.save(change)),
            Ok(false)
        );
        assert!(!restart_required(&active, &settings.committed));
        assert_eq!(options(&settings.committed).show_typing_in, " 31009, 808 ");
        assert_eq!(composer.start(&active, &settings.committed, "200"), Some(4));

        assert_eq!(
            active.change_privacy(PrivacyChange::Set(true), |change| settings.save(change)),
            Ok(true)
        );
        settings
            .committed
            .preference_or_insert(ID, true)
            .requested_enabled = false;
        assert!(restart_required(&active, &settings.committed));
        assert_eq!(composer.start(&active, &settings.committed, "200"), None);
        let restarted = start_session(&settings.committed);
        assert!(!restart_required(&restarted, &settings.committed));
        assert_eq!(
            composer.start(&restarted, &settings.committed, "200"),
            Some(5)
        );
        assert_eq!(composer.starts, ["100", "100", "100", "200", "200"]);
    }

    #[test]
    fn only_source_json_types_override_policy_defaults() {
        let mut committed = Profile::default();
        let settings = &mut committed.preference_or_insert(ID, true).settings;
        settings.insert("showIcon".into(), "true".into());
        settings.insert("contextMenu".into(), "false".into());
        settings.insert(PRIVACY_KEY.into(), "false".into());
        settings.insert("showTypingIn".into(), 5.into());
        let decoded = options(&committed);
        assert!(!decoded.show_icon);
        assert!(decoded.context_menu);
        assert!(decoded.is_enabled);
        assert_eq!(decoded.show_typing_in, "");

        let settings = &mut committed.preference_or_insert(ID, true).settings;
        settings.insert("showIcon".into(), true.into());
        settings.insert("contextMenu".into(), false.into());
        settings.insert(PRIVACY_KEY.into(), false.into());
        settings.insert("showTypingIn".into(), "005".into());
        let decoded = options(&committed);
        assert!(decoded.show_icon);
        assert!(!decoded.context_menu);
        assert!(!decoded.is_enabled);
        assert_eq!(decoded.show_typing_in, "005");
    }
}
