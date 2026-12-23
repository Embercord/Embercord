//! Connects committed desktop preferences to the shared GameActivityToggle model.
//! The caller owns native surface attachment and supplies verified owner and availability events.

mod binding;
mod connections;
mod display;
mod icon;
pub(crate) mod native;
mod panel;
#[cfg(feature = "native-development-hooks")]
mod recorder;
mod title_bar;
mod visibility;

use embercord_core::Profile;
use embercord_features::{
    game_activity_toggle::{
        AccountProvider, ConnectedAccount, GameActivityToggle, Location, Options, PanelAttachment,
        PanelSwitch, SpotifyError, SpotifyMenu, SpotifyMenuView, Surface, SurfaceInputs,
        ToolboxCheckbox, ToolboxGroup,
    },
    user_settings::{SettingUnavailable, ShowCurrentGameProvider, UpdateError, UpdateResult},
};
use serde_json::Value;
use std::rc::Rc;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct HostSurfaces {
    /// Effective enablement consulted by the Toolbox contribution.
    pub game_activity_enabled: bool,
    /// Whether an effectively enabled Toolbox can host this action.
    pub toolbox_available: bool,
    pub nameplate_present: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RefreshError {
    ProfileUnavailable,
    InvalidOption(&'static str),
    SettingUnavailable(SettingUnavailable),
}

fn committed_options(profile: &Profile) -> Result<Options, RefreshError> {
    let saved = profile.plugins.get("GameActivityToggle");
    let field = |key| saved.and_then(|preference| preference.settings.get(key));
    let defaults = Options::default();
    let old_icon = match field("oldIcon") {
        None => defaults.old_icon,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err(RefreshError::InvalidOption("oldIcon")),
    };
    let location = match field("location") {
        None => defaults.location,
        Some(Value::String(value)) if value == "PANEL" => Location::Panel,
        Some(Value::String(value)) if value == "TOOLBOX" => Location::Toolbox,
        Some(_) => return Err(RefreshError::InvalidOption("location")),
    };
    Ok(Options { old_icon, location })
}

#[derive(Clone)]
pub(crate) struct Owner(Rc<()>);

struct Binding<P: ShowCurrentGameProvider> {
    owner: Owner,
    provider: Rc<P>,
    control: Option<GameActivityToggle<P>>,
}

/// One desktop surface on its UI event loop. Startup attachment lasts for this adapter's life.
/// The redraw callback schedules invalidation on that event loop.
pub(crate) struct DesktopToggle<P: ShowCurrentGameProvider> {
    panel_attachment: PanelAttachment,
    binding: Option<Binding<P>>,
    redraw: Rc<dyn Fn()>,
}

impl<P: ShowCurrentGameProvider> DesktopToggle<P> {
    pub fn new(panel_attachment: PanelAttachment, redraw: impl Fn() + 'static) -> Self {
        Self {
            panel_attachment,
            binding: None,
            redraw: Rc::new(redraw),
        }
    }

    /// Retire the previous control and its setting subscription on the verified owner event.
    /// Pass None while the owner or its setting provider is unavailable.
    pub fn replace_owner(&mut self, provider: Option<Rc<P>>) -> Option<Owner> {
        let had_control = self
            .binding
            .take()
            .is_some_and(|binding| binding.control.is_some());
        self.binding = provider.map(|provider| Binding {
            owner: Owner(Rc::new(())),
            provider,
            control: None,
        });
        if had_control {
            (self.redraw)();
        }
        self.binding.as_ref().map(|binding| binding.owner.clone())
    }

    /// Apply a committed snapshot and current host facts. Supply account metadata only when
    /// observation and action routing are available for this owner. Events for a retired owner
    /// leave the replacement untouched.
    pub fn refresh(
        &mut self,
        owner: &Owner,
        profile: Option<&Profile>,
        host: HostSurfaces,
        accounts: Option<&[ConnectedAccount]>,
    ) -> Result<bool, RefreshError> {
        let Some(binding) = self
            .binding
            .as_mut()
            .filter(|binding| Rc::ptr_eq(&binding.owner.0, &owner.0))
        else {
            return Ok(false);
        };
        let options = profile
            .ok_or(RefreshError::ProfileUnavailable)
            .and_then(committed_options);
        let options = match options {
            Ok(options) => options,
            Err(error) => {
                if binding.control.take().is_some() {
                    (self.redraw)();
                }
                return Err(error);
            }
        };
        let inputs = SurfaceInputs {
            options,
            plugin_enabled: host.game_activity_enabled,
            toolbox_enabled: host.toolbox_available,
            nameplate_present: host.nameplate_present,
        };
        if let Some(control) = &binding.control {
            control.update_surfaces(inputs);
            control.observe_connected_accounts(accounts);
        } else {
            let redraw = self.redraw.clone();
            binding.control = Some(
                GameActivityToggle::mount(
                    binding.provider.clone(),
                    self.panel_attachment,
                    inputs,
                    accounts,
                    move || redraw(),
                )
                .map_err(RefreshError::SettingUnavailable)?,
            );
            (self.redraw)();
        }
        Ok(true)
    }

    pub fn panel(&self, owner: &Owner) -> Option<PanelSwitch> {
        self.control(owner)?.panel()
    }

    pub fn toolbox(&self, owner: &Owner) -> Option<ToolboxCheckbox> {
        self.control(owner)?.toolbox()
    }

    pub fn toolbox_group(
        &self,
        owner: &Owner,
        contributing_plugins: usize,
    ) -> Option<ToolboxGroup> {
        self.control(owner)?.toolbox_group(contributing_plugins)
    }

    pub fn activate(
        &self,
        owner: &Owner,
        from: Surface,
        complete: impl FnOnce(UpdateResult) + 'static,
    ) -> Result<(), UpdateError> {
        self.control(owner)
            .ok_or(UpdateError::Cancelled)?
            .activate_game(from, complete)
    }

    /// A right-click can only open the profile bar's Spotify popout. Its token belongs to
    /// this mount and opening, independent of the game setting's toggle action.
    pub fn open_spotify(&self, owner: &Owner) -> Option<SpotifyMenu> {
        self.control(owner)?.open_spotify()
    }

    pub fn spotify_menu(&self, owner: &Owner, menu: &SpotifyMenu) -> Option<SpotifyMenuView> {
        self.control(owner)?.spotify_menu(menu)
    }

    pub fn dismiss_spotify(&self, owner: &Owner, menu: &SpotifyMenu) {
        if let Some(control) = self.control(owner) {
            control.dismiss_spotify(menu);
        }
    }

    /// The caller borrows fresh action keys from the same verified owner for this event only.
    pub fn activate_spotify<K>(
        &self,
        owner: &Owner,
        menu: &SpotifyMenu,
        current_accounts: Option<&[ConnectedAccount<K>]>,
        dispatch: impl FnOnce(AccountProvider, &K, bool) -> Result<(), SpotifyError>,
    ) -> Result<(), SpotifyError> {
        self.control(owner)
            .ok_or(SpotifyError::Cancelled)?
            .activate_spotify(menu, current_accounts.unwrap_or_default(), dispatch)
    }

    fn control(&self, owner: &Owner) -> Option<&GameActivityToggle<P>> {
        self.binding
            .as_ref()
            .filter(|binding| Rc::ptr_eq(&binding.owner.0, &owner.0))?
            .control
            .as_ref()
    }
}

#[cfg(test)]
mod tests;
