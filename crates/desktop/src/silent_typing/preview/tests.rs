use super::*;
use embercord_core::Profile;
use embercord_features::silent_typing::PRIVACY_KEY;

const GENERATION: u64 = 5;

#[test]
fn preview_updates_tooltip_and_strike_without_saving_privacy() {
    let mut profile = Profile::default();
    let settings = &mut profile.preference_or_insert(ID, true).settings;
    settings.insert("showIcon".into(), true.into());
    settings.insert(PRIVACY_KEY.into(), false.into());
    let committed = profile.clone();
    let mut preview = Preview::default();
    let render = |preview: &mut Preview| {
        preview
            .button(Some(GENERATION), GENERATION, options(&profile), true)
            .unwrap()
    };

    let initial = render(&mut preview);
    assert!(!initial.danger_strike);
    assert_eq!(caption(initial), "Enable Silent Typing (preview only)");
    assert!(preview.toggle(Some(GENERATION)));
    let toggled = render(&mut preview);
    assert!(toggled.danger_strike);
    assert_eq!(caption(toggled), "Disable Silent Typing (preview only)");
    assert!(preview.toggle(Some(GENERATION)));
    assert_eq!(render(&mut preview), initial);
    assert_eq!(profile, committed);
}

#[test]
fn preview_rebases_when_committed_privacy_changes_on_the_same_registration() {
    let mut profile = Profile::default();
    let settings = &mut profile.preference_or_insert(ID, true).settings;
    settings.insert("showIcon".into(), true.into());
    settings.insert(PRIVACY_KEY.into(), true.into());
    let mut preview = Preview::default();
    let render = |preview: &mut Preview, profile: &Profile| {
        preview
            .button(Some(GENERATION), GENERATION, options(profile), true)
            .unwrap()
    };

    let crossed = render(&mut preview, &profile);
    assert!(crossed.danger_strike);
    assert!(preview.toggle(Some(GENERATION)));
    let plain = render(&mut preview, &profile);
    assert!(!plain.danger_strike);
    assert_eq!(caption(plain), "Enable Silent Typing (preview only)");

    let settings = &mut profile.preference_or_insert(ID, true).settings;
    settings.insert("contextMenu".into(), false.into());
    settings.insert(PRIVACY_KEY.into(), true.into());
    assert_eq!(render(&mut preview, &profile), plain);

    profile
        .preference_or_insert(ID, true)
        .settings
        .insert(PRIVACY_KEY.into(), false.into());
    assert_eq!(render(&mut preview, &profile), plain);

    // The first commit matched the preview visually, but still changed its baseline.
    profile
        .preference_or_insert(ID, true)
        .settings
        .insert(PRIVACY_KEY.into(), true.into());
    let updated = render(&mut preview, &profile);
    assert_eq!(updated, crossed);
    assert_eq!(caption(updated), "Disable Silent Typing (preview only)");

    assert!(preview.toggle(Some(GENERATION)));
    assert_eq!(render(&mut preview, &profile), plain);
}

#[test]
fn preview_requires_saved_icon_visibility_main_composer_and_live_registration() {
    let mut preview = Preview::default();
    let mut options = Options::default();
    assert_eq!(
        preview.button(Some(GENERATION), GENERATION, options, true),
        None
    );

    options.show_icon = true;
    assert_eq!(
        preview.button(Some(GENERATION), GENERATION, options, false),
        None
    );
    assert_eq!(preview.button(None, GENERATION, options, true), None);
    assert!(!preview.toggle(Some(GENERATION)));
    assert!(
        preview
            .button(Some(GENERATION), GENERATION, options, true)
            .is_some()
    );
    options.show_icon = false;
    assert_eq!(preview.button(None, GENERATION, options, true), None);
    assert!(!preview.toggle(None));
    options.show_icon = true;
    assert!(
        preview
            .button(Some(GENERATION), GENERATION, options, true)
            .unwrap()
            .danger_strike
    );
}

#[test]
fn replaced_generation_rejects_stale_render_and_seeds_from_committed_state() {
    let mut preview = Preview::default();
    let options = Options {
        show_icon: true,
        ..Options::default()
    };
    let next = GENERATION + 1;

    assert!(
        preview
            .button(Some(GENERATION), GENERATION, options, true)
            .unwrap()
            .danger_strike
    );
    assert!(preview.toggle(Some(GENERATION)));
    assert!(!preview.toggle(Some(next)));
    assert_eq!(preview.button(Some(next), GENERATION, options, true), None);
    assert!(
        preview
            .button(Some(next), next, options, true)
            .unwrap()
            .danger_strike
    );
    assert!(!preview.toggle(Some(GENERATION)));
    assert!(preview.toggle(Some(next)));
    assert!(
        !preview
            .button(Some(next), next, options, true)
            .unwrap()
            .danger_strike
    );
}

fn saved_icon(is_enabled: bool) -> Profile {
    let mut profile = Profile::default();
    let settings = &mut profile.preference_or_insert(ID, true).settings;
    settings.insert("showIcon".into(), true.into());
    settings.insert(PRIVACY_KEY.into(), is_enabled.into());
    profile
}

#[test]
fn save_changes_the_preview_only_after_the_committed_value_changes() {
    let mut profile = saved_icon(false);
    let before = profile.clone();
    let mut preview = Preview::default();
    let active = Some(GENERATION);
    let first = preview
        .button(active, GENERATION, options(&profile), true)
        .unwrap();
    let shown = preview.shown.unwrap();

    assert!(
        !shown.save_toggle(active, first.danger_strike, options(&profile), |value| {
            assert!(value);
            false
        })
    );
    assert_eq!(profile, before);
    assert_eq!(
        preview.button(active, GENERATION, options(&profile), true),
        Some(first)
    );

    let committed = profile.clone();
    assert!(
        shown.save_toggle(active, first.danger_strike, options(&committed), |value| {
            super::super::stage_privacy_change(&mut profile, PrivacyChange::Set(value));
            true
        })
    );
    let next = preview
        .button(active, GENERATION, options(&profile), true)
        .unwrap();
    assert!(next.danger_strike);
    assert_eq!(caption(next), "Disable Silent Typing (preview only)");
    let mut expected = before;
    expected
        .preference_or_insert(ID, true)
        .settings
        .insert(PRIVACY_KEY.into(), true.into());
    assert_eq!(profile, expected);
}

#[test]
fn saved_click_refuses_stale_value_even_after_a_same_generation_redraw() {
    let old = saved_icon(false);
    let current = saved_icon(true);
    let mut preview = Preview::default();
    let active = Some(GENERATION);
    let old_button = preview
        .button(active, GENERATION, options(&old), true)
        .unwrap();
    let refuse = |_| panic!("a stale button must not write");

    assert!(!preview.shown.unwrap().save_toggle(
        active,
        old_button.danger_strike,
        options(&current),
        refuse,
    ));
    let current_button = preview
        .button(active, GENERATION, options(&current), true)
        .unwrap();
    let shown = preview.shown.unwrap();
    assert!(!shown.save_toggle(active, old_button.danger_strike, options(&current), refuse));
    assert!(shown.save_toggle(
        active,
        current_button.danger_strike,
        options(&current),
        |value| {
            assert!(!value);
            true
        }
    ));
}

#[test]
fn saved_click_requires_the_visible_live_registration() {
    let mut preview = Preview::default();
    let visible = Options {
        show_icon: true,
        ..Options::default()
    };
    let hidden = Options {
        show_icon: false,
        ..visible
    };
    let active = Some(GENERATION);
    let button = preview.button(active, GENERATION, visible, true).unwrap();
    let shown = preview.shown.unwrap();

    for (generation, committed) in [
        (None, visible),
        (Some(GENERATION + 1), visible),
        (active, hidden),
    ] {
        assert!(
            !shown.save_toggle(generation, button.danger_strike, committed, |_| {
                panic!("an inactive or hidden button must not write")
            })
        );
    }
}

#[test]
fn saved_composer_preview_uses_the_local_writer_across_restart() {
    use crate::{gpui, plugin_settings::private_restart};
    use std::fs;

    private_restart::isolated(
        "silent_typing::preview::tests::saved_composer_preview_uses_the_local_writer_across_restart",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            let mut expected = saved_icon(restarted);
            let preference = expected.plugins.get_mut(ID).unwrap();
            preference.requested_enabled = false;
            preference
                .settings
                .insert("showTypingIn".into(), "123,456".into());
            if !restarted {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                expected.save(&path).unwrap();
            }
            let committed = config::policy_snapshot().unwrap();
            assert_eq!(*committed, expected);
            assert!(!super::super::start_session(&committed).active());

            // Register only a local test entry. No native renderer, button event or guard is run.
            fn no_native_render(_: composer_ui::RenderContext) -> Option<RawAnyElement> {
                None
            }
            let register = || composer_ui::subscribe(ID, || true, no_native_render).unwrap();
            register();
            let generation = composer_ui::active_generation(ID).unwrap();
            let mut preview = Preview::default();
            let button = preview
                .button(Some(generation), generation, options(&committed), true)
                .unwrap();
            let shown = preview.shown.unwrap();
            if !restarted {
                assert_eq!(caption(button), "Enable Silent Typing (preview only)");
                assert!(commit_shown_toggle(shown, button.danger_strike));
                super::super::stage_privacy_change(&mut expected, PrivacyChange::Set(true));
                assert_eq!(*config::policy_snapshot().unwrap(), expected);
                assert_eq!(Profile::load_existing(&path).unwrap(), expected);
                assert!(!commit_shown_toggle(shown, button.danger_strike));
                assert_eq!(Profile::load_existing(&path).unwrap(), expected);
                return;
            }

            assert_eq!(caption(button), "Disable Silent Typing (preview only)");
            assert!(gpui::set_chat_button_visible(ID, false));
            let hidden = fs::read(&path).unwrap();
            assert_eq!(composer_ui::active_generation(ID), None);
            assert!(!commit_shown_toggle(shown, button.danger_strike));
            assert_eq!(fs::read(&path).unwrap(), hidden);

            assert!(gpui::set_chat_button_visible(ID, true));
            assert!(composer_ui::unsubscribe(ID));
            register();
            let retired = fs::read(&path).unwrap();
            assert_ne!(composer_ui::active_generation(ID).unwrap(), generation);
            assert!(!commit_shown_toggle(shown, button.danger_strike));
            assert_eq!(fs::read(&path).unwrap(), retired);
            assert!(composer_ui::unsubscribe(ID));

            super::super::command::verify_settings_acknowledgement(&path);
        },
    );
}
