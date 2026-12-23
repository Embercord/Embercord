//! Keep NoTrack choices accessible independently of the optional plugin catalog.
//! A requested trial, a prepared plan and an installed callback are not proof of coverage.

use super::{Action, App, Builder, Profile, RawDiv, UpdaterProfile, paragraph, plugin_option_row};
use crate::privacy_science::saved_options;
use crate::privacy_startup::{self, Coverage};
use crate::privacy_startup::saved_reporting;
use embercord_features::no_track::{Options, Reporting};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Choice {
    Analytics,
    Badges,
    Metrics,
    CrashReports,
}

#[derive(Clone, Copy)]
struct Saved {
    policy: Options,
    reporting: Reporting,
}

fn saved(profile: &Profile) -> Option<Saved> {
    Some(Saved {
        policy: saved_options(profile).ok()?,
        reporting: saved_reporting(profile).ok()?,
    })
}

impl Choice {
    fn key(self) -> &'static str {
        match self {
            Self::Analytics => "disableAnalytics",
            Self::Badges => "allowBadgeTracking",
            Self::Metrics => "disableMetrics",
            Self::CrashReports => "disableCrashReporting",
        }
    }

    fn checked(self, saved: Saved) -> bool {
        match self {
            Self::Analytics => saved.policy.disable_analytics,
            Self::Badges => saved.policy.allow_badge_tracking,
            Self::Metrics => saved.reporting.disable_metrics,
            Self::CrashReports => saved.reporting.disable_crash_reports,
        }
    }

    fn enabled(self, saved: Saved) -> bool {
        self != Self::Badges || saved.policy.disable_analytics
    }

    pub(super) fn edit(self, profile: &mut Profile, checked: bool) -> bool {
        // Recheck at dispatch. A badge switch from an older frame may now be disabled.
        let Some(saved) = saved(profile) else {
            return false;
        };
        if !self.enabled(saved) || self.checked(saved) == checked {
            return false;
        }
        profile
            .preference_or_insert("NoTrack", true)
            .settings
            .insert(self.key().into(), checked.into());
        true
    }
}

fn badge_help(policy: Options) -> &'static str {
    if !policy.disable_analytics {
        "Your badge preference is saved while analytics blocking is off."
    } else if policy.blocks_all_analytics() {
        "Full blocking stops progress on badges that depend on game and streaming activity."
    } else {
        "Allow game and outgoing stream events when they can be separated. Blocking a whole batch also stops badge progress from those events."
    }
}

pub(super) fn card(b: &Builder, app: &App) -> RawDiv {
    let mut panel = b.card(12.0, 16.0, 8.0, 0.2);
    let status = match privacy_startup::coverage() {
        Coverage::Active => "NoTrack is active for the choices below. Restart Discord to apply changes.",
        Coverage::Partial => {
            "NoTrack is partly active: some blocks do not match this Discord version yet and stay off until Embercord is updated. Restart Discord to apply changes."
        }
        Coverage::Off => "All NoTrack blocking is off. Restart Discord to apply changes.",
        Coverage::TrialUnverified => {
            "Experimental filtering is unverified. Discord may still send analytics, metrics and crash reports. Restart to apply saved changes."
        }
        Coverage::Unavailable => {
            "NoTrack does not match this Discord version yet and stays off until Embercord is updated. Discord may still send analytics, metrics and crash reports. Your choices are saved."
        }
    };
    panel = b.push_div(panel, paragraph(b, "Privacy · NoTrack", status));
    if app.updater_profile == UpdaterProfile::Unavailable {
        return b.push_div(
            panel,
            paragraph(b, "", "Saved preferences are unavailable."),
        );
    }
    let Some(saved) = saved(&app.committed_profile) else {
        return b.push_div(
            panel,
            paragraph(
                b,
                "",
                "An imported privacy value is invalid. Your saved settings have been preserved.",
            ),
        );
    };
    for (choice, title, help) in [
        (
            Choice::Analytics,
            "Block Discord analytics",
            "The badge exception below only applies when analytics blocking is on.",
        ),
        (
            Choice::Badges,
            "Allow badge progress when possible",
            badge_help(saved.policy),
        ),
        (
            Choice::Metrics,
            "Block Discord metrics",
            "Performance and usage telemetry. Independent of the analytics choices.",
        ),
        (
            Choice::CrashReports,
            "Block crash reports",
            "Crash and error reports. Independent of the analytics choices.",
        ),
    ] {
        let control = b.switch_row_state(
            &format!("embercord-privacy-{}", choice.key()),
            "",
            None,
            choice.checked(saved),
            !app.writable || !choice.enabled(saved),
            Action::Privacy(choice),
        );
        if let Some(row) = plugin_option_row(title, help, control) {
            panel = b.push_div(panel, row);
        }
    }
    panel
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        gpui::{APP, register_action, switch_callback},
        privacy_science::startup_options,
    };
    use std::{fs, ptr};

    fn toggle(choice: Choice, checked: bool) {
        let action = register_action(Action::Privacy(choice));
        // SAFETY: switch_callback uses only this registered scalar, which lives through the call.
        unsafe { switch_callback(&action, checked.into(), ptr::null_mut(), ptr::null_mut()) };
    }

    #[test]
    fn badge_warning_tracks_the_saved_choice_without_claiming_live_coverage() {
        let mut policy = Options::default();
        assert!(badge_help(policy).contains("whole batch"));
        assert!(badge_help(policy).contains("stops badge progress"));
        policy.allow_badge_tracking = false;
        assert!(badge_help(policy).contains("Full blocking stops progress"));
        policy.disable_analytics = false;
        assert!(badge_help(policy).contains("blocking is off"));
    }

    #[test]
    fn badge_opt_out_survives_restart_and_a_disabled_switch() {
        crate::plugin_settings::private_restart::isolated(
            "gpui::privacy::tests::badge_opt_out_survives_restart_and_a_disabled_switch",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                let opted_out = Options {
                    allow_badge_tracking: false,
                    ..Options::default()
                };
                if !restarted {
                    assert!(!path.exists());
                    assert_eq!(
                        saved_options(&APP.lock().unwrap().profile).unwrap(),
                        Options::default()
                    );
                    assert!(!path.exists());
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    let blocker = fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(path.with_file_name(".profile.json.embercord-lock"))
                        .unwrap();
                    blocker.try_lock().unwrap();
                    toggle(Choice::Badges, false);
                    assert!(!path.exists());
                    assert_eq!(
                        saved_options(&APP.lock().unwrap().profile).unwrap(),
                        Options::default()
                    );
                    drop(blocker);
                    toggle(Choice::Badges, false);
                    assert_eq!(startup_options().unwrap(), opted_out);
                    toggle(Choice::Analytics, false);
                    assert!(!startup_options().unwrap().disable_analytics);
                    let before = fs::read(&path).unwrap();
                    toggle(Choice::Badges, true);
                    assert_eq!(fs::read(&path).unwrap(), before);
                    toggle(Choice::Analytics, true);
                }
                let saved = Profile::load_existing(&path).unwrap();
                assert_eq!(saved_options(&saved).unwrap(), opted_out);
                assert_eq!(
                    saved_options(&APP.lock().unwrap().committed_profile).unwrap(),
                    opted_out
                );
                assert_eq!(startup_options().unwrap(), opted_out);
                assert!(!crate::update_ui::view().active);
                assert!(
                    !startup_options()
                        .unwrap()
                        .allows_analytics(b"launch_game", || unreachable!())
                );
            },
        );
    }

    #[test]
    fn metrics_and_crash_choices_default_on_and_save_independently() {
        let mut profile = Profile::default();
        assert_eq!(saved_reporting(&profile).unwrap(), Reporting::default());
        assert!(!Choice::Metrics.edit(&mut profile, true));
        assert!(Choice::Metrics.edit(&mut profile, false));
        assert!(Choice::Analytics.edit(&mut profile, false));
        // Metrics and crash reports stay editable while analytics blocking is off.
        assert!(Choice::CrashReports.edit(&mut profile, false));
        let reporting = saved_reporting(&profile).unwrap();
        assert!(!reporting.disable_metrics && !reporting.disable_crash_reports);
        assert!(!saved_options(&profile).unwrap().disable_analytics);
        profile
            .plugins
            .get_mut("NoTrack")
            .unwrap()
            .settings
            .insert("disableMetrics".into(), "invalid".into());
        assert!(saved_reporting(&profile).is_err());
        assert!(!Choice::CrashReports.edit(&mut profile, true));
    }

    #[test]
    fn imported_options_are_preserved_on_unrelated_edits_and_invalid_values() {
        let mut profile = Profile::default();
        profile.preference_or_insert("NoF1", false);
        let pref = profile.preference_or_insert("NoTrack", false);
        pref.settings.insert("custom".into(), 17.into());
        pref.settings
            .insert("disableAnalytics".into(), false.into());
        pref.settings
            .insert("allowBadgeTracking".into(), false.into());
        assert!(!Choice::Badges.edit(&mut profile, true));
        assert!(Choice::Analytics.edit(&mut profile, true));
        let pref = &profile.plugins["NoTrack"];
        assert!(!pref.requested_enabled);
        assert_eq!(pref.settings["custom"], 17);
        assert_eq!(pref.settings["allowBadgeTracking"], false);
        assert!(!profile.plugins["NoF1"].requested_enabled);
        profile
            .plugins
            .get_mut("NoTrack")
            .unwrap()
            .settings
            .insert("allowBadgeTracking".into(), "invalid".into());
        let before = serde_json::to_value(&profile).unwrap();
        assert!(!Choice::Analytics.edit(&mut profile, false));
        assert!(!Choice::Badges.edit(&mut profile, true));
        assert_eq!(serde_json::to_value(&profile).unwrap(), before);
    }
}
