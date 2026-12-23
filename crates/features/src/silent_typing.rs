//! Behavior port of Vencord SilentTyping (2022, Vendicated and contributors, GPL-3.0-or-later).
//! See docs/SILENT_TYPING_CONTRACT.md for source provenance and native adapter boundaries.

pub const ID: &str = "SilentTyping";
pub const PRIVACY_KEY: &str = "isEnabled";
pub const TEXTAREA_MENU_ID: &str = "textarea-context";
pub const TEXTAREA_CHECKBOX_ID: &str = "vc-silent-typing";
pub const TEXTAREA_CHECKBOX_LABEL: &str = "Enable Silent Typing";
pub const SUBMIT_ITEM_ID: &str = "submit-button";
pub const COMMAND_NAME: &str = "silenttype";
pub const COMMAND_DESCRIPTION: &str = "Toggle whether you're hiding that you're typing or not.";
pub const COMMAND_VALUE_NAME: &str = "value";
pub const COMMAND_VALUE_DESCRIPTION: &str =
    "Whether to hide or not that you're typing (default is toggle)";

#[derive(Clone, Copy)]
pub struct Options<'a> {
    pub show_icon: bool,
    pub context_menu: bool,
    pub is_enabled: bool,
    pub show_typing_in: &'a str,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            show_icon: false,
            context_menu: true,
            is_enabled: true,
            show_typing_in: "",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Button {
    pub label: &'static str,
    pub danger_strike: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivacyChange {
    Toggle,
    Set(bool),
}

impl PrivacyChange {
    /// Resolve within the shared profile transaction using its latest committed value.
    pub fn resolve(self, current: bool) -> bool {
        match self {
            Self::Toggle => !current,
            Self::Set(value) => value,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ChangeError<E> {
    Inactive,
    Save(E),
}

/// Process-local policy. Shared adapters own registrations and supply the latest saved options
/// on each call.
pub struct Session {
    active: bool,
}

impl Session {
    /// Capture the effective plugin activation at startup for the lifetime of the registration.
    pub fn start(enabled_at_startup: bool) -> Self {
        Self {
            active: enabled_at_startup,
        }
    }

    pub fn active(&self) -> bool {
        self.active
    }

    /// Withdraw this policy when its owner tears down the registrations. Saved options survive.
    pub fn stop(&mut self) {
        self.active = false;
    }

    /// Use only at the validated local start boundary. The host owns delivery and stop handling.
    pub fn allow_start(&self, options: Options<'_>, channel_id: &str) -> bool {
        // Source String.includes uses a raw, case-sensitive substring, even across delimiters.
        !self.active || !options.is_enabled || options.show_typing_in.contains(channel_id)
    }

    /// The shared provider applies host-row, enabled-composer and global visibility conditions.
    pub fn composer_button(&self, options: Options<'_>, is_main_chat: bool) -> Option<Button> {
        (self.active && options.show_icon && is_main_chat).then_some(Button {
            label: if options.is_enabled {
                "Disable Silent Typing"
            } else {
                TEXTAREA_CHECKBOX_LABEL
            },
            danger_strike: options.is_enabled,
        })
    }

    /// The shared textarea menu locates the anchor recursively and inserts in its group.
    pub fn textarea_checked(&self, options: Options<'_>, anchor_id: Option<&str>) -> Option<bool> {
        (self.active && options.context_menu && anchor_id == Some(SUBMIT_ITEM_ID))
            .then_some(options.is_enabled)
    }

    /// The delegate saves and publishes through the shared profile path and returns the
    /// committed value. Build-time button and menu state must never supply the toggle value.
    pub fn change_privacy<E>(
        &self,
        change: PrivacyChange,
        commit: impl FnOnce(PrivacyChange) -> Result<bool, E>,
    ) -> Result<bool, ChangeError<E>> {
        if !self.active {
            return Err(ChangeError::Inactive);
        }
        commit(change).map_err(ChangeError::Save)
    }

    /// Handle a recognized local submission. The adapter supplies a validated optional BOOLEAN
    /// and displays the successful acknowledgement in the invoking channel.
    pub fn run_command<E>(
        &self,
        value: Option<bool>,
        commit: impl FnOnce(PrivacyChange) -> Result<bool, E>,
    ) -> Result<&'static str, ChangeError<E>> {
        let change = value.map_or(PrivacyChange::Toggle, PrivacyChange::Set);
        self.change_privacy(change, commit).map(|enabled| {
            if enabled {
                "Silent typing enabled!"
            } else {
                "Silent typing disabled!"
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingHost {
        starts: Vec<&'static str>,
        stops: Vec<&'static str>,
    }

    impl RecordingHost {
        fn start(&mut self, policy: &Session, options: Options<'_>, channel: &'static str) {
            if policy.allow_start(options, channel) {
                self.starts.push(channel);
            }
        }

        fn stop(&mut self, channel: &'static str) {
            self.stops.push(channel);
        }
    }

    #[test]
    fn stock_pass_through_and_active_filter_keep_original_channel() {
        let mut host = RecordingHost::default();
        let active = Session::start(true);
        host.start(&Session::start(false), Options::default(), "100");
        host.start(&active, Options::default(), "200");
        let mut options = Options {
            show_typing_in: " 31009, 808 ",
            ..Options::default()
        };
        host.start(&active, options, "100");
        host.start(&active, options, "200");
        options.is_enabled = false;
        host.start(&active, options, "200");
        host.stop("200");
        assert_eq!(host.starts, ["100", "100", "200"]);
        assert_eq!(host.stops, ["200"]);
    }

    #[test]
    fn exceptions_use_the_literal_case_sensitive_substring() {
        let active = Session::start(true);
        let options = Options {
            show_typing_in: " 1009 ,ABC,999 ",
            ..Options::default()
        };
        for channel in ["", "100", "9 ,ABC", " 1009 ", "ABC"] {
            assert!(active.allow_start(options, channel), "{channel:?}");
        }
        for channel in ["0100", "1009,ABC", "abc", "777"] {
            assert!(!active.allow_start(options, channel), "{channel:?}");
        }
        assert!(active.allow_start(Options::default(), ""));
    }

    #[test]
    fn composer_and_textarea_project_live_options_independently() {
        let active = Session::start(true);
        let mut options = Options::default();
        assert_eq!(active.composer_button(options, true), None);
        assert_eq!(
            active.textarea_checked(options, Some(SUBMIT_ITEM_ID)),
            Some(true)
        );
        assert_eq!(
            active.textarea_checked(options, Some("prefix-submit-button")),
            None
        );
        assert_eq!(active.textarea_checked(options, None), None);

        options.show_icon = true;
        options.context_menu = false;
        assert_eq!(active.composer_button(options, false), None);
        assert_eq!(
            active.composer_button(options, true),
            Some(Button {
                label: "Disable Silent Typing",
                danger_strike: true,
            })
        );
        assert_eq!(active.textarea_checked(options, Some(SUBMIT_ITEM_ID)), None);

        // A click rendered while suppression was on runs after a settings edit turned it off.
        options.is_enabled = false;
        let committed = active.change_privacy(PrivacyChange::Toggle, |change| {
            Ok::<_, ()>(change.resolve(options.is_enabled))
        });
        assert_eq!(committed, Ok(true));
        assert!(active.allow_start(options, "200"));
        options.is_enabled = committed.unwrap();
        assert!(!active.allow_start(options, "200"));

        options.is_enabled = false;
        options.context_menu = true;
        assert_eq!(
            active.composer_button(options, true),
            Some(Button {
                label: "Enable Silent Typing",
                danger_strike: false,
            })
        );
        assert_eq!(
            active.textarea_checked(options, Some(SUBMIT_ITEM_ID)),
            Some(false)
        );
    }

    #[test]
    fn command_commits_toggle_and_explicit_boolean_values() {
        let active = Session::start(true);
        let mut stored = true;
        let mut attempts = Vec::new();
        for (argument, expected) in [
            (None, false),
            (Some(false), false),
            (Some(true), true),
            (None, false),
        ] {
            let acknowledgement = active
                .run_command(argument, |change| {
                    attempts.push(change);
                    stored = change.resolve(stored);
                    Ok::<_, ()>(stored)
                })
                .unwrap();
            assert_eq!(stored, expected);
            assert_eq!(
                acknowledgement,
                if expected {
                    "Silent typing enabled!"
                } else {
                    "Silent typing disabled!"
                }
            );
        }
        assert_eq!(
            attempts,
            [
                PrivacyChange::Toggle,
                PrivacyChange::Set(false),
                PrivacyChange::Set(true),
                PrivacyChange::Toggle,
            ]
        );
    }

    #[test]
    fn save_failure_has_no_success_acknowledgement() {
        let active = Session::start(true);
        let options = Options::default();
        let result = active.run_command(Some(false), |change| {
            assert!(!change.resolve(options.is_enabled));
            Err("save rejected")
        });
        assert_eq!(result, Err(ChangeError::Save("save rejected")));
        assert!(!active.allow_start(options, "200"));
        assert_eq!(
            active.textarea_checked(options, Some(SUBMIT_ITEM_ID)),
            Some(true)
        );
    }

    #[test]
    fn teardown_withdraws_policy_and_rejects_stale_control_actions() {
        let options = Options {
            show_icon: true,
            ..Options::default()
        };
        let mut requested_enabled = true;
        let mut session = Session::start(requested_enabled);
        requested_enabled = false;
        assert!(session.active());
        assert!(!session.allow_start(options, "200"));
        assert!(session.composer_button(options, true).is_some());

        session.stop();
        session.stop();
        let restarted = Session::start(requested_enabled);
        for inactive in [session, restarted] {
            assert!(!inactive.active());
            assert!(inactive.allow_start(options, "200"));
            assert_eq!(inactive.composer_button(options, true), None);
            assert_eq!(
                inactive.textarea_checked(options, Some(SUBMIT_ITEM_ID)),
                None
            );
            let commit = |_| -> Result<bool, ()> { panic!("inactive controls must not save") };
            assert_eq!(
                inactive.change_privacy(PrivacyChange::Toggle, commit),
                Err(ChangeError::Inactive)
            );
            assert_eq!(
                inactive.run_command(Some(false), commit),
                Err(ChangeError::Inactive)
            );
        }
    }
}
