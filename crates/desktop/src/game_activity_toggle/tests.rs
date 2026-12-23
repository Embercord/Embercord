use super::*;
use embercord_features::{
    game_activity_toggle::{IconTint, SlashStyle, ToolboxPlacement},
    user_settings::{Observation, ShowCurrentGameUpdate},
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Weak,
};

type Observer = Rc<dyn Fn(Observation)>;
type ListenerSlot = RefCell<Option<Observer>>;

#[derive(Default)]
struct RecordingProvider {
    current: Cell<bool>,
    read_error: Cell<Option<SettingUnavailable>>,
    listener: Rc<ListenerSlot>,
    queued: RefCell<VecDeque<ShowCurrentGameUpdate>>,
    writes: RefCell<Vec<(bool, bool)>>,
}

struct Subscription(Weak<ListenerSlot>);

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(slot) = self.0.upgrade() {
            slot.take();
        }
    }
}

impl ShowCurrentGameProvider for RecordingProvider {
    type Subscription = Subscription;

    fn observe(
        &self,
        on_change: Rc<dyn Fn(Observation)>,
    ) -> Result<(bool, Subscription), SettingUnavailable> {
        if let Some(error) = self.read_error.get() {
            return Err(error);
        }
        assert!(self.listener.replace(Some(on_change)).is_none());
        Ok((
            self.current.get(),
            Subscription(Rc::downgrade(&self.listener)),
        ))
    }

    fn update(&self, request: ShowCurrentGameUpdate) {
        self.queued.borrow_mut().push_back(request);
    }
}

impl RecordingProvider {
    fn change(&self, value: bool) {
        self.current.set(value);
        let listener = self.listener.borrow().clone();
        if let Some(listener) = listener {
            listener(Ok(value));
        }
    }

    fn apply_next(&self) {
        let request = self.queued.borrow_mut().pop_front().unwrap();
        let old = self.current.get();
        request.apply(old, |value, complete| {
            self.writes.borrow_mut().push((old, value));
            self.change(value);
            complete(Ok(()));
        });
    }
}

fn committed(location: &str, old_icon: bool, requested: bool) -> Profile {
    let mut profile = Profile::default();
    let game = profile
        .plugins
        .entry("GameActivityToggle".into())
        .or_default();
    game.requested_enabled = requested;
    game.settings
        .insert("location".into(), Value::String(location.into()));
    game.settings
        .insert("oldIcon".into(), Value::Bool(old_icon));
    // The fixture deliberately lets saved Toolbox state disagree with native availability.
    profile
        .plugins
        .entry("VencordToolbox".into())
        .or_default()
        .requested_enabled = requested;
    profile
}

#[test]
fn committed_options_and_host_facts_drive_the_shared_panel_and_toolbox() {
    let provider = Rc::new(RecordingProvider::default());
    let redraws = Rc::new(Cell::new(0));
    let mut toggle = DesktopToggle::new(PanelAttachment::Attached, {
        let redraws = redraws.clone();
        move || redraws.set(redraws.get() + 1)
    });
    let owner = toggle.replace_owner(Some(provider.clone())).unwrap();

    let mut host = HostSurfaces::default();
    assert_eq!(
        toggle.refresh(&owner, Some(&Profile::default()), host, None),
        Ok(true)
    );
    let panel = toggle.panel(&owner).unwrap();
    assert!(!panel.plated);
    assert_eq!(panel.tooltip, "Enable Game Activity");
    assert_eq!(panel.slash, Some(SlashStyle::Current));
    assert_eq!(panel.icon_tint, IconTint::Danger);
    assert_eq!(redraws.get(), 1);

    let toolbox_prefs = committed("TOOLBOX", true, true);
    host.nameplate_present = true;
    assert_eq!(
        toggle.refresh(&owner, Some(&toolbox_prefs), host, None),
        Ok(true)
    );
    assert!(toggle.toolbox(&owner).is_none());
    let fallback = toggle.panel(&owner).unwrap();
    assert!(fallback.plated);
    assert!(fallback.aria_checked);
    assert_eq!(fallback.slash, Some(SlashStyle::Legacy));
    assert_eq!(fallback.icon_tint, IconTint::CurrentColor);
    assert_eq!(redraws.get(), 2);

    host.toolbox_available = true;
    assert_eq!(
        toggle.refresh(&owner, Some(&toolbox_prefs), host, None),
        Ok(true)
    );
    assert!(toggle.panel(&owner).is_none());
    assert!(toggle.toolbox(&owner).is_none());

    host.game_activity_enabled = true;
    let requested_off = committed("TOOLBOX", true, false);
    assert_eq!(
        toggle.refresh(&owner, Some(&requested_off), host, None),
        Ok(true)
    );
    let checkbox = toggle.toolbox(&owner).unwrap();
    assert_eq!(checkbox.label, "Enable Game Activity");
    assert!(!checkbox.checked);
    let direct = toggle.toolbox_group(&owner, 5).unwrap();
    let nested = toggle.toolbox_group(&owner, 6).unwrap();
    assert_eq!(direct.placement, ToolboxPlacement::MainMenu);
    assert_eq!(
        nested.placement,
        ToolboxPlacement::PluginSubmenu {
            id: "GameActivityToggle-menu"
        }
    );
    assert_eq!(direct.checkbox, nested.checkbox);
    assert!(toggle.panel(&owner).is_none());
    assert!(provider.writes.borrow().is_empty());

    provider.change(true);
    assert!(toggle.toolbox(&owner).unwrap().checked);
    assert_eq!(toggle.activate(&owner, Surface::Toolbox, |_| {}), Ok(()));
    assert!(provider.writes.borrow().is_empty());
    provider.apply_next();
    assert_eq!(*provider.writes.borrow(), [(true, false)]);
    assert!(!toggle.toolbox(&owner).unwrap().checked);

    host.toolbox_available = false;
    assert_eq!(
        toggle.refresh(&owner, Some(&requested_off), host, None),
        Ok(true)
    );
    assert_eq!(toggle.panel(&owner), Some(fallback));
    assert_eq!(
        requested_off.plugins["GameActivityToggle"].settings["location"],
        Value::String("TOOLBOX".into())
    );
    let panel_prefs = committed("PANEL", false, false);
    host.toolbox_available = true;
    host.nameplate_present = false;
    assert_eq!(
        toggle.refresh(&owner, Some(&panel_prefs), host, None),
        Ok(true)
    );
    assert!(!toggle.panel(&owner).unwrap().plated);
    assert_eq!(
        toggle.panel(&owner).unwrap().slash,
        Some(SlashStyle::Current)
    );
    assert!(toggle.toolbox(&owner).is_none());
}

#[test]
fn startup_attachment_stays_fixed_across_commits_and_owner_changes() {
    let mut toggle = DesktopToggle::new(PanelAttachment::Absent, || {});
    let prefs = committed("PANEL", false, true);
    let mut host = HostSurfaces {
        game_activity_enabled: true,
        ..HostSurfaces::default()
    };
    let first = toggle
        .replace_owner(Some(Rc::new(RecordingProvider::default())))
        .unwrap();
    assert_eq!(toggle.refresh(&first, Some(&prefs), host, None), Ok(true));
    assert!(toggle.panel(&first).is_none());

    let saved_toolbox = committed("TOOLBOX", false, true);
    host.toolbox_available = true;
    assert_eq!(
        toggle.refresh(&first, Some(&saved_toolbox), host, None),
        Ok(true)
    );
    assert!(toggle.toolbox(&first).is_some());
    let second = toggle
        .replace_owner(Some(Rc::new(RecordingProvider::default())))
        .unwrap();
    assert_eq!(toggle.refresh(&second, Some(&prefs), host, None), Ok(true));
    assert!(toggle.panel(&second).is_none());
    assert!(toggle.toolbox(&second).is_none());

    let mut restarted = DesktopToggle::new(PanelAttachment::Attached, || {});
    let after_startup = restarted
        .replace_owner(Some(Rc::new(RecordingProvider::default())))
        .unwrap();
    assert_eq!(
        restarted.refresh(&after_startup, Some(&prefs), host, None),
        Ok(true)
    );
    assert!(restarted.panel(&after_startup).is_some());
}

#[test]
fn owner_change_removes_the_panel_and_retires_old_events_and_actions() {
    let provider = Rc::new(RecordingProvider::default());
    let redraws = Rc::new(Cell::new(0));
    let mut toggle = DesktopToggle::new(PanelAttachment::Attached, {
        let redraws = redraws.clone();
        move || redraws.set(redraws.get() + 1)
    });
    let previous = toggle.replace_owner(Some(provider.clone())).unwrap();
    let profile = committed("PANEL", true, false);
    let host = HostSurfaces::default();
    assert_eq!(
        toggle.refresh(&previous, Some(&profile), host, None),
        Ok(true)
    );
    assert!(toggle.panel(&previous).is_some());
    let stale_observer = provider.listener.borrow().clone().unwrap();
    assert_eq!(
        toggle.activate(&previous, Surface::ProfileBar, |_| panic!(
            "retired completion"
        )),
        Ok(())
    );

    assert!(toggle.replace_owner(None).is_none());
    assert!(toggle.panel(&previous).is_none());
    assert!(provider.listener.borrow().is_none());
    assert_eq!(redraws.get(), 2);
    assert_eq!(
        toggle.refresh(&previous, Some(&profile), host, None),
        Ok(false)
    );
    stale_observer(Ok(true));
    provider.apply_next();
    assert!(provider.writes.borrow().is_empty());
    assert_eq!(redraws.get(), 2);

    let replacement = Rc::new(RecordingProvider::default());
    replacement.current.set(true);
    let current = toggle.replace_owner(Some(replacement.clone())).unwrap();
    assert!(toggle.panel(&current).is_none());
    assert_eq!(
        toggle.refresh(&current, Some(&profile), host, None),
        Ok(true)
    );
    assert_eq!(
        toggle.panel(&current).unwrap().tooltip,
        "Disable Game Activity"
    );
    assert!(toggle.panel(&previous).is_none());
    assert_eq!(
        toggle.activate(&previous, Surface::ProfileBar, |_| {}),
        Err(UpdateError::Cancelled)
    );
    assert_eq!(toggle.refresh(&previous, None, host, None), Ok(false));
    assert!(replacement.queued.borrow().is_empty());
    assert_eq!(redraws.get(), 3);
}

#[test]
fn missing_or_unsupported_committed_values_hide_the_control_and_can_recover() {
    let provider = Rc::new(RecordingProvider::default());
    let mut toggle = DesktopToggle::new(PanelAttachment::Attached, || {});
    let owner = toggle.replace_owner(Some(provider.clone())).unwrap();
    let host = HostSurfaces::default();

    assert_eq!(
        toggle.refresh(&owner, None, host, None),
        Err(RefreshError::ProfileUnavailable)
    );
    assert!(provider.listener.borrow().is_none());
    let mut partial = committed("PANEL", false, false);
    partial
        .plugins
        .get_mut("GameActivityToggle")
        .unwrap()
        .settings
        .insert("oldIcon".into(), Value::Null);
    assert_eq!(
        toggle.refresh(&owner, Some(&partial), host, None),
        Err(RefreshError::InvalidOption("oldIcon"))
    );
    assert!(provider.listener.borrow().is_none());

    provider.read_error.set(Some(SettingUnavailable::NotFound));
    let valid = Profile::default();
    assert_eq!(
        toggle.refresh(&owner, Some(&valid), host, None),
        Err(RefreshError::SettingUnavailable(
            SettingUnavailable::NotFound
        ))
    );
    assert!(toggle.panel(&owner).is_none());
    provider.read_error.set(None);
    assert_eq!(toggle.refresh(&owner, Some(&valid), host, None), Ok(true));
    assert!(toggle.panel(&owner).is_some());

    let unsupported = committed("FUTURE_LOCATION", false, false);
    assert_eq!(
        toggle.refresh(&owner, Some(&unsupported), host, None),
        Err(RefreshError::InvalidOption("location"))
    );
    assert!(toggle.panel(&owner).is_none());
    assert!(provider.listener.borrow().is_none());
    assert_eq!(toggle.refresh(&owner, Some(&valid), host, None), Ok(true));
    assert!(toggle.panel(&owner).is_some());
}

fn spotify_account<K>(key: K, show_activity: bool) -> ConnectedAccount<K> {
    ConnectedAccount {
        provider: AccountProvider::Spotify,
        key,
        revoked: false,
        show_activity,
    }
}

#[test]
fn spotify_seeds_on_mount_then_uses_the_current_key_with_its_own_sink() {
    let provider = Rc::new(RecordingProvider::default());
    let mut toggle = DesktopToggle::new(PanelAttachment::Attached, || {});
    let owner = toggle.replace_owner(Some(provider.clone())).unwrap();
    let profile = committed("PANEL", false, true);
    let host = HostSurfaces {
        game_activity_enabled: true,
        ..HostSurfaces::default()
    };
    let observed = [
        ConnectedAccount {
            revoked: true,
            ..spotify_account((), false)
        },
        spotify_account((), true),
        ConnectedAccount {
            provider: AccountProvider::Other,
            ..spotify_account((), false)
        },
    ];
    assert_eq!(
        toggle.refresh(&owner, Some(&profile), host, Some(&observed)),
        Ok(true)
    );
    assert!(toggle.panel(&owner).unwrap().can_open_spotify);
    let writes = RefCell::new(Vec::new());
    let menu = toggle.open_spotify(&owner).unwrap();
    assert_eq!(
        toggle.spotify_menu(&owner, &menu),
        Some(SpotifyMenuView {
            menu_id: "vc-gameActivityToggle-menu",
            checkbox_id: "vc-toggle-spotify",
            label: "Share Spotify Activity",
            checked: true,
        })
    );
    assert!(writes.borrow().is_empty());

    assert_eq!(
        toggle.refresh(
            &owner,
            Some(&profile),
            host,
            Some(&[spotify_account((), false)])
        ),
        Ok(true)
    );
    assert!(toggle.spotify_menu(&owner, &menu).unwrap().checked);
    let current = [spotify_account("replacement fixture", false)];
    let record = |kind, key: &&'static str, value| {
        writes.borrow_mut().push((kind, *key, value));
        Ok(())
    };
    assert_eq!(
        toggle.activate_spotify(&owner, &menu, None, record),
        Err(SpotifyError::Unavailable)
    );
    assert!(toggle.spotify_menu(&owner, &menu).unwrap().checked);
    assert_eq!(
        toggle.activate_spotify(&owner, &menu, Some(&current), |_, _, _| Err(
            SpotifyError::Rejected
        )),
        Err(SpotifyError::Rejected)
    );
    assert!(toggle.spotify_menu(&owner, &menu).unwrap().checked);
    assert_eq!(
        toggle.activate_spotify(&owner, &menu, Some(&current), record),
        Ok(())
    );
    assert_eq!(
        *writes.borrow(),
        [(AccountProvider::Spotify, "replacement fixture", false)]
    );
    assert!(!toggle.spotify_menu(&owner, &menu).unwrap().checked);

    toggle.dismiss_spotify(&owner, &menu);
    assert!(toggle.spotify_menu(&owner, &menu).is_none());
    assert_eq!(
        toggle.activate_spotify(&owner, &menu, Some(&current), record),
        Err(SpotifyError::Cancelled)
    );
    assert_eq!(writes.borrow().len(), 1);
    assert!(provider.queued.borrow().is_empty());
    assert!(provider.writes.borrow().is_empty());
}

#[test]
fn stale_dismissal_leaves_the_new_menu_and_surface_withdrawal_revokes_it() {
    let provider = Rc::new(RecordingProvider::default());
    let replacement = Rc::new(RecordingProvider::default());
    let mut toggle = DesktopToggle::new(PanelAttachment::Attached, || {});
    let first = toggle.replace_owner(Some(provider.clone())).unwrap();
    let profile = committed("PANEL", false, true);
    let host = HostSurfaces {
        game_activity_enabled: true,
        toolbox_available: true,
        ..HostSurfaces::default()
    };
    let observed = [spotify_account((), true)];
    assert_eq!(
        toggle.refresh(&first, Some(&profile), host, Some(&observed)),
        Ok(true)
    );
    let old = toggle.open_spotify(&first).unwrap();
    let owner = toggle.replace_owner(Some(replacement.clone())).unwrap();
    assert_eq!(
        toggle.refresh(&owner, Some(&profile), host, Some(&observed)),
        Ok(true)
    );
    let current = toggle.open_spotify(&owner).unwrap();

    toggle.dismiss_spotify(&first, &current);
    toggle.dismiss_spotify(&owner, &old);
    assert!(toggle.spotify_menu(&owner, &current).is_some());
    assert_eq!(toggle.refresh(&first, None, host, None), Ok(false));
    assert_eq!(
        toggle.activate_spotify(&first, &current, Some(&observed), |_, _, _| panic!(
            "retired owner"
        )),
        Err(SpotifyError::Cancelled)
    );

    assert_eq!(toggle.refresh(&owner, Some(&profile), host, None), Ok(true));
    assert!(toggle.panel(&owner).is_some());
    assert!(toggle.spotify_menu(&owner, &current).is_none());
    assert!(toggle.open_spotify(&owner).is_none());
    assert_eq!(
        toggle.refresh(&owner, Some(&profile), host, Some(&observed)),
        Ok(true)
    );
    let current = toggle.open_spotify(&owner).unwrap();
    let toolbox = committed("TOOLBOX", false, true);
    assert_eq!(
        toggle.refresh(&owner, Some(&toolbox), host, Some(&observed)),
        Ok(true)
    );
    assert!(toggle.toolbox_group(&owner, 5).is_some());
    assert!(toggle.open_spotify(&owner).is_none());
    assert_eq!(
        toggle.activate_spotify(&owner, &current, Some(&observed), |_, _, _| panic!(
            "hidden profile bar"
        )),
        Err(SpotifyError::Cancelled)
    );
    assert!(provider.writes.borrow().is_empty());
    assert!(replacement.writes.borrow().is_empty());
}
