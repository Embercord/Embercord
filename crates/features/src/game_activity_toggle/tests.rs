use std::cell::RefCell;

use super::*;
use crate::user_settings::tests::FakeProvider;

fn installed_inputs() -> SurfaceInputs {
    SurfaceInputs {
        plugin_enabled: true,
        ..SurfaceInputs::default()
    }
}

fn account<K>(
    provider: AccountProvider,
    key: K,
    revoked: bool,
    show_activity: bool,
) -> ConnectedAccount<K> {
    ConnectedAccount {
        provider,
        key,
        revoked,
        show_activity,
    }
}

#[test]
fn panel_tracks_external_game_state_and_both_icon_treatments() {
    let provider = Rc::new(FakeProvider::default());
    let redraws = Rc::new(Cell::new(0));
    let mut inputs = installed_inputs();
    inputs.nameplate_present = true;
    let control =
        GameActivityToggle::mount(provider.clone(), PanelAttachment::Attached, inputs, None, {
            let redraws = redraws.clone();
            move || redraws.set(redraws.get() + 1)
        })
        .unwrap();

    assert_eq!(
        control.panel().unwrap(),
        PanelSwitch {
            tooltip: "Enable Game Activity",
            role: "switch",
            aria_checked: true,
            red_glow: true,
            plated: true,
            icon_size_px: 20,
            icon_tint: IconTint::Danger,
            slash: Some(SlashStyle::Current),
            can_open_spotify: false,
        }
    );

    inputs.options.old_icon = true;
    control.update_surfaces(inputs);
    let legacy = control.panel().unwrap();
    assert_eq!(legacy.slash, Some(SlashStyle::Legacy));
    assert_eq!(legacy.icon_tint, IconTint::CurrentColor);
    assert_eq!(redraws.get(), 1);

    provider.set_externally(true);
    let sharing = control.panel().unwrap();
    assert_eq!(sharing.tooltip, "Disable Game Activity");
    assert!(!sharing.aria_checked);
    assert!(!sharing.red_glow);
    assert_eq!(sharing.slash, None);
    assert_eq!(sharing.icon_tint, IconTint::CurrentColor);
    assert_eq!(redraws.get(), 2);

    control.activate_game(Surface::ProfileBar, |_| {}).unwrap();
    provider.apply_next();
    provider.finish_next(Ok(()));
    assert_eq!(*provider.writes.borrow(), [(true, false)]);
    assert_eq!(control.panel(), Some(sharing));
    provider.notify(Ok(false));
    assert_eq!(control.panel(), Some(legacy));
}

#[test]
fn toolbox_choice_moves_the_action_and_falls_back_without_rewriting_options() {
    let provider = Rc::new(FakeProvider::default());
    provider.set_externally(true);
    let mut inputs = installed_inputs();
    inputs.options.location = Location::Toolbox;
    inputs.toolbox_enabled = true;
    let control = GameActivityToggle::mount(
        provider.clone(),
        PanelAttachment::Attached,
        inputs,
        None,
        || {},
    )
    .unwrap();

    assert!(inputs.location_selector_visible());
    assert!(control.panel().is_none());
    assert_eq!(
        control.toolbox().unwrap(),
        ToolboxCheckbox {
            id: "game-activity-toggle-toolbox",
            label: "Enable Game Activity",
            checked: true,
        }
    );
    let direct = control.toolbox_group(5).unwrap();
    assert_eq!(direct.plugin, "GameActivityToggle");
    assert_eq!(direct.key, "GameActivityToggle-group");
    assert_eq!(direct.placement, ToolboxPlacement::MainMenu);
    assert_eq!(
        control.toolbox_group(6),
        Some(ToolboxGroup {
            placement: ToolboxPlacement::PluginSubmenu {
                id: "GameActivityToggle-menu"
            },
            ..direct
        })
    );
    // Reading the contribution and letting it go models dismissal without activation.
    assert_eq!(provider.pending_count(), 0);
    assert!(provider.writes.borrow().is_empty());
    assert_eq!(
        control.activate_game(Surface::ProfileBar, |_| panic!("hidden switch")),
        Err(UpdateError::Cancelled)
    );
    provider.set_externally(false);
    assert!(!control.toolbox().unwrap().checked);
    control.activate_game(Surface::Toolbox, |_| {}).unwrap();
    provider.apply_next();
    provider.finish_next(Ok(()));
    assert_eq!(*provider.writes.borrow(), [(false, true)]);

    inputs.toolbox_enabled = false;
    control.update_surfaces(inputs);
    assert!(!inputs.location_selector_visible());
    assert!(control.toolbox().is_none());
    assert!(control.toolbox_group(6).is_none());
    assert!(control.panel().is_some());
    assert_eq!(
        control.activate_game(Surface::Toolbox, |_| panic!("hidden checkbox")),
        Err(UpdateError::Cancelled)
    );

    inputs.toolbox_enabled = true;
    control.update_surfaces(inputs);
    assert!(control.panel().is_none());
    assert!(control.toolbox().is_some());
    assert_eq!(inputs.options.location, Location::Toolbox);
    assert_eq!(*provider.writes.borrow(), [(false, true)]);
}

#[test]
fn panel_attachment_follows_startup_and_toolbox_uses_current_enablement() {
    assert!(!ENABLED_BY_DEFAULT);
    let mut inputs = SurfaceInputs::default();
    let provider = Rc::new(FakeProvider::default());
    let control = GameActivityToggle::mount(
        provider.clone(),
        PanelAttachment::Absent,
        inputs,
        None,
        || {},
    )
    .unwrap();
    assert!(control.panel().is_none());
    assert!(control.toolbox().is_none());

    inputs.plugin_enabled = true;
    control.update_surfaces(inputs);
    assert!(control.panel().is_none());

    drop(control);
    let control =
        GameActivityToggle::mount(provider, PanelAttachment::Attached, inputs, None, || {})
            .unwrap();
    assert!(control.panel().is_some());

    inputs.plugin_enabled = false;
    control.update_surfaces(inputs);
    assert!(control.panel().is_some());

    inputs.options.location = Location::Toolbox;
    inputs.toolbox_enabled = true;
    control.update_surfaces(inputs);
    assert!(control.panel().is_none());
    assert!(control.toolbox().is_none());
    inputs.plugin_enabled = true;
    control.update_surfaces(inputs);
    assert!(control.toolbox().is_some());
}

#[test]
fn only_one_non_revoked_spotify_account_offers_a_popout() {
    let provider = Rc::new(FakeProvider::default());
    let control = GameActivityToggle::mount(
        provider.clone(),
        PanelAttachment::Attached,
        installed_inputs(),
        None,
        || {},
    )
    .unwrap();
    assert!(!control.panel().unwrap().can_open_spotify);
    assert!(control.open_spotify().is_none());

    let revoked = || account(AccountProvider::Spotify, (), true, true);
    let other = || account(AccountProvider::Other, (), false, true);
    let spotify = || account(AccountProvider::Spotify, (), false, true);
    control.observe_connected_accounts(Some(&[revoked(), other()]));
    assert!(control.open_spotify().is_none());

    control.observe_connected_accounts(Some(&[revoked(), spotify(), other()]));
    assert!(control.panel().unwrap().can_open_spotify);
    let menu = control.open_spotify().unwrap();
    assert_eq!(
        control.spotify_menu(&menu).unwrap(),
        SpotifyMenuView {
            menu_id: "vc-gameActivityToggle-menu",
            checkbox_id: "vc-toggle-spotify",
            label: "Share Spotify Activity",
            // The first mount had no eligible accounts, so the checkbox retains its false seed.
            checked: false,
        }
    );

    control.observe_connected_accounts(Some(&[spotify(), spotify(), other()]));
    assert!(control.panel().is_some());
    assert!(!control.panel().unwrap().can_open_spotify);
    assert!(control.spotify_menu(&menu).is_none());
    assert!(control.open_spotify().is_none());
    control.observe_connected_accounts(None);
    assert!(control.open_spotify().is_none());
    assert!(provider.writes.borrow().is_empty());
}

#[test]
fn spotify_uses_the_current_key_keeps_its_local_checkbox_and_has_its_own_sink() {
    let provider = Rc::new(FakeProvider::default());
    let control = GameActivityToggle::mount(
        provider.clone(),
        PanelAttachment::Attached,
        installed_inputs(),
        Some(&[account(AccountProvider::Spotify, (), false, true)]),
        || {},
    )
    .unwrap();
    let menu = control.open_spotify().unwrap();
    assert!(control.spotify_menu(&menu).unwrap().checked);

    let spotify_writes = RefCell::new(Vec::new());
    let record = |kind, key: &&'static str, value| {
        spotify_writes.borrow_mut().push((kind, *key, value));
        Ok(())
    };
    control.dismiss_spotify(&menu);
    let current = [
        account(AccountProvider::Spotify, "revoked-fixture", true, true),
        account(
            AccountProvider::Spotify,
            "replacement-fixture",
            false,
            false,
        ),
        account(AccountProvider::Other, "other-fixture", false, true),
    ];
    assert_eq!(
        control.activate_spotify(&menu, &current, record),
        Err(SpotifyError::Cancelled)
    );
    assert!(spotify_writes.borrow().is_empty());
    assert!(provider.writes.borrow().is_empty());

    control.observe_connected_accounts(Some(&[account(
        AccountProvider::Spotify,
        (),
        false,
        false,
    )]));
    let menu = control.open_spotify().unwrap();
    assert!(control.spotify_menu(&menu).unwrap().checked);
    assert_eq!(
        control.activate_spotify(&menu, &current, |_, _, _| Err(SpotifyError::Rejected)),
        Err(SpotifyError::Rejected)
    );
    assert!(control.spotify_menu(&menu).unwrap().checked);
    assert_eq!(
        control.activate_spotify(&menu, &current[..1], record),
        Err(SpotifyError::Unavailable)
    );
    assert!(control.spotify_menu(&menu).unwrap().checked);
    control.activate_spotify(&menu, &current, record).unwrap();
    assert_eq!(
        *spotify_writes.borrow(),
        [(AccountProvider::Spotify, "replacement-fixture", false)]
    );
    assert!(!control.spotify_menu(&menu).unwrap().checked);
    assert_eq!(provider.pending_count(), 0);
    assert!(provider.writes.borrow().is_empty());

    control.activate_game(Surface::ProfileBar, |_| {}).unwrap();
    provider.apply_next();
    provider.finish_next(Ok(()));
    assert_eq!(*provider.writes.borrow(), [(false, true)]);
    assert_eq!(spotify_writes.borrow().len(), 1);
    control.dismiss_spotify(&menu);
    assert_eq!(provider.pending_count(), 0);
    assert_eq!(spotify_writes.borrow().len(), 1);
    assert_eq!(provider.writes.borrow().len(), 1);
}

#[test]
fn relocation_and_host_invalidation_close_old_spotify_callbacks() {
    let provider = Rc::new(FakeProvider::default());
    let mut inputs = installed_inputs();
    let accounts = [account(AccountProvider::Spotify, (), false, false)];
    let control = GameActivityToggle::mount(
        provider.clone(),
        PanelAttachment::Attached,
        inputs,
        Some(&accounts),
        || {},
    )
    .unwrap();
    let first = control.open_spotify().unwrap();

    inputs.options.location = Location::Toolbox;
    inputs.toolbox_enabled = true;
    control.update_surfaces(inputs);
    assert!(control.spotify_menu(&first).is_none());
    assert!(control.open_spotify().is_none());

    inputs.toolbox_enabled = false;
    control.update_surfaces(inputs);
    let second = control.open_spotify().unwrap();
    assert!(control.spotify_menu(&first).is_none());
    assert!(control.spotify_menu(&second).is_some());
    provider.notify(Err(SettingUnavailable::Unavailable));
    assert!(control.panel().is_none());
    assert!(control.toolbox().is_none());
    assert!(control.spotify_menu(&second).is_none());

    assert_eq!(
        control.activate_spotify(&second, &accounts, |_, _, _| panic!("stale Spotify action")),
        Err(SpotifyError::Cancelled)
    );
    assert_eq!(
        control.activate_game(Surface::ProfileBar, |_| panic!("stale game action")),
        Err(UpdateError::Cancelled)
    );
}
