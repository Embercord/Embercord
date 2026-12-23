//! An event-loop binding for the profile bar and its Toolbox contribution.
//! No native references survive a render or activation.
use super::{DesktopToggle, HostSurfaces, Owner};
use embercord_core::Profile;
use embercord_features::{
    game_activity_toggle::{
        ConnectedAccount, PanelAttachment, PanelSwitch, SpotifyError, SpotifyMenu, SpotifyMenuView,
        Surface, ToolboxCheckbox,
    },
    user_settings::{
        Observation, SettingUnavailable, ShowCurrentGameProvider, ShowCurrentGameUpdate,
        UpdateError,
    },
};
use std::{
    cell::{Cell, RefCell},
    num::NonZeroU64,
    rc::{Rc, Weak},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Identity {
    pub window: u64,
    pub workspace: [u32; 2],
    pub account: NonZeroU64,
}

pub(super) struct Snapshot {
    pub id: Identity,
    pub sharing: bool,
    pub accounts: Option<[ConnectedAccount; 1]>,
}

type Listener = dyn Fn(Observation);

/// The rendered control owns the subscription and the callback has only
/// a weak reference back to it. The renderer pushes fresh Store observations.
struct Provider {
    current: Cell<bool>,
    listener: RefCell<Option<Weak<Listener>>>,
    pending: RefCell<Option<ShowCurrentGameUpdate>>,
}

impl ShowCurrentGameProvider for Provider {
    type Subscription = Rc<Listener>;
    fn observe(
        &self,
        listen: Rc<Listener>,
    ) -> Result<(bool, Self::Subscription), SettingUnavailable> {
        self.listener.replace(Some(Rc::downgrade(&listen)));
        Ok((self.current.get(), listen))
    }
    fn update(&self, request: ShowCurrentGameUpdate) {
        if let Some(old) = self.pending.replace(Some(request)) {
            old.reject(UpdateError::Cancelled);
        }
    }
}

struct Mounted {
    id: Identity,
    owner: Owner,
    host: Rc<Provider>,
    toggle: DesktopToggle<Provider>,
    surface: Option<Surface>,
    generation: u64,
}
impl Mounted {
    fn new(snapshot: &Snapshot) -> Self {
        let host = Rc::new(Provider {
            current: Cell::new(snapshot.sharing),
            listener: RefCell::new(None),
            pending: RefCell::new(None),
        });
        // Refresh runs in the owning render. The action callback schedules
        // a native notification after releasing all host and model borrows.
        let mut toggle = DesktopToggle::new(PanelAttachment::Attached, || {});
        let owner = toggle
            .replace_owner(Some(host.clone()))
            .expect("provided setting owner");
        Self {
            id: snapshot.id,
            owner,
            host,
            toggle,
            surface: None,
            generation: 0,
        }
    }
}

#[derive(Default)]
pub(super) struct Binding {
    serial: u64,
    current: Option<Mounted>,
}

#[derive(Clone, Copy)]
pub(super) struct Frame {
    pub key: u64,
    pub panel: Option<PanelSwitch>,
    pub toolbox: Option<ToolboxCheckbox>,
}

impl Binding {
    pub fn retire(&mut self) {
        self.current = None;
    }
    pub fn sync(
        &mut self,
        snapshot: &Snapshot,
        profile: &Profile,
        surfaces: HostSurfaces,
    ) -> Option<Frame> {
        if self.current.as_ref().is_none_or(|m| m.id != snapshot.id) {
            self.current = Some(Mounted::new(snapshot));
        }
        let m = self.current.as_mut()?;
        if m.host.current.replace(snapshot.sharing) != snapshot.sharing
            && let Some(listener) = m.host.listener.borrow().as_ref().and_then(Weak::upgrade)
        {
            listener(Ok(snapshot.sharing));
        }
        let accounts = snapshot.accounts.as_ref().map(|a| a.as_slice());
        if m.toggle
            .refresh(&m.owner, Some(profile), surfaces, accounts)
            != Ok(true)
        {
            self.retire();
            return None;
        }
        let panel = m.toggle.panel(&m.owner);
        let toolbox = m.toggle.toolbox_group(&m.owner, 1).map(|g| g.checkbox);
        let surface = match (panel, toolbox) {
            (Some(_), None) => Some(Surface::ProfileBar),
            (None, Some(_)) => Some(Surface::Toolbox),
            _ => None,
        };
        if surface != m.surface {
            self.serial = self.serial.checked_add(1)?;
            m.generation = self.serial;
            m.surface = surface;
        }
        surface?;
        Some(Frame {
            key: m.generation,
            panel,
            toolbox,
        })
    }
    fn target(&self, key: u64, from: Surface) -> Option<&Mounted> {
        self.current
            .as_ref()
            .filter(|m| m.generation == key && m.surface == Some(from))
    }
    pub fn is_toolbox(&self, key: u64) -> bool {
        self.target(key, Surface::Toolbox).is_some()
    }
    pub fn request(&self, key: u64, from: Surface) -> Option<ShowCurrentGameUpdate> {
        let m = self.target(key, from)?;
        m.toggle.activate(&m.owner, from, |_| {}).ok()?;
        m.host.pending.take()
    }
    pub fn open_spotify(&self, key: u64) -> Option<(SpotifyMenu, SpotifyMenuView)> {
        let m = self.target(key, Surface::ProfileBar)?;
        let menu = m.toggle.open_spotify(&m.owner)?;
        let view = m.toggle.spotify_menu(&m.owner, &menu)?;
        Some((menu, view))
    }
    pub fn spotify(
        &self,
        key: u64,
        menu: &SpotifyMenu,
        snapshot: &Snapshot,
        dispatch: impl FnOnce(bool) -> Result<(), SpotifyError>,
    ) -> Result<(), SpotifyError> {
        let m = self
            .target(key, Surface::ProfileBar)
            .filter(|m| m.id == snapshot.id)
            .ok_or(SpotifyError::Cancelled)?;
        let accounts = snapshot.accounts.as_ref().map(|a| a.as_slice());
        let result = m
            .toggle
            .activate_spotify(&m.owner, menu, accounts, |_, _, next| dispatch(next));
        m.toggle.dismiss_spotify(&m.owner, menu);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::game_activity_toggle::AccountProvider;
    #[test]
    fn spotify_checkbox_only_changes_on_accepted_current_menu_action() {
        let mut state = Binding::default();
        let mut snapshot = Snapshot {
            id: Identity {
                window: 10,
                workspace: [20, 30],
                account: NonZeroU64::new(40).unwrap(),
            },
            sharing: true,
            accounts: Some([ConnectedAccount {
                key: (),
                provider: AccountProvider::Spotify,
                revoked: false,
                show_activity: false,
            }]),
        };
        let profile = Profile::default();
        let surfaces = HostSurfaces {
            game_activity_enabled: true,
            ..Default::default()
        };
        let key = state.sync(&snapshot, &profile, surfaces).unwrap().key;
        let (old, first) = state.open_spotify(key).unwrap();
        assert!(!first.checked);
        let (menu, _) = state.open_spotify(key).unwrap();
        assert_eq!(
            state.spotify(key, &old, &snapshot, |_| panic!("retired popup")),
            Err(SpotifyError::Cancelled)
        );
        assert_eq!(
            state.spotify(key, &menu, &snapshot, |_| Err(SpotifyError::Rejected)),
            Err(SpotifyError::Rejected)
        );
        let (menu, retry) = state.open_spotify(key).unwrap();
        assert!(!retry.checked);
        let mut recorded = Vec::new();
        state
            .spotify(key, &menu, &snapshot, |next| {
                recorded.push(next);
                Ok(())
            })
            .unwrap();
        assert_eq!(recorded, [true]);
        assert_eq!(
            state.spotify(key, &menu, &snapshot, |_| panic!("duplicate")),
            Err(SpotifyError::Cancelled)
        );
        let (menu, accepted) = state.open_spotify(key).unwrap();
        assert!(accepted.checked);
        snapshot.accounts = None;
        let current = state.sync(&snapshot, &profile, surfaces).unwrap();
        assert!(!current.panel.unwrap().can_open_spotify);
        assert!(state.open_spotify(key).is_none());
        assert_eq!(
            state.spotify(key, &menu, &snapshot, |_| panic!("no longer eligible")),
            Err(SpotifyError::Cancelled)
        );
    }

    #[test]
    fn game_activity_rechecks_setting_and_retires_stale_panel_and_menu_actions() {
        let mut state = Binding::default();
        let mut s = Snapshot {
            id: Identity {
                window: 1,
                workspace: [2, 3],
                account: NonZeroU64::new(4).unwrap(),
            },
            sharing: false,
            accounts: Some([ConnectedAccount {
                key: (),
                provider: AccountProvider::Spotify,
                revoked: false,
                show_activity: true,
            }]),
        };
        let mut profile = Profile::default();
        let mut flags = HostSurfaces {
            game_activity_enabled: true,
            ..Default::default()
        };
        let first = state.sync(&s, &profile, flags).unwrap();
        assert_eq!(first.panel.unwrap().tooltip, "Enable Game Activity");
        let (menu, view) = state.open_spotify(first.key).unwrap();
        assert!(view.checked);
        s.sharing = true;
        let next = state.sync(&s, &profile, flags).unwrap();
        assert_eq!(first.key, next.key);
        assert_eq!(next.panel.unwrap().tooltip, "Disable Game Activity");
        let request = state.request(first.key, Surface::ProfileBar).unwrap();
        let mut captured = None;
        request.apply(s.sharing, |value, done| {
            captured = Some(value);
            done(Ok(()));
        });
        assert_eq!(captured, Some(false));
        profile
            .preference_or_insert("GameActivityToggle", true)
            .settings
            .insert("location".into(), "TOOLBOX".into());
        flags.toolbox_available = true;
        let bar = state.sync(&s, &profile, flags).unwrap();
        assert!(bar.toolbox.unwrap().checked);
        assert!(state.request(first.key, Surface::ProfileBar).is_none());
        assert_eq!(
            state.spotify(first.key, &menu, &s, |_| panic!()),
            Err(SpotifyError::Cancelled)
        );
        let queued = state.request(bar.key, Surface::Toolbox).unwrap();
        s.id.workspace[1] += 1;
        let replacement = state.sync(&s, &profile, flags).unwrap();
        assert_ne!(replacement.key, bar.key);
        queued.apply(true, |_, _| panic!("stale owner dispatched"));
        state.retire();
        assert!(state.request(replacement.key, Surface::Toolbox).is_none());
    }
}
