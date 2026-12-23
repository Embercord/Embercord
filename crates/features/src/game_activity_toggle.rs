//! GameActivityToggle behavior from Vencord, copyright (c) 2023 Vendicated and contributors.
//! GPL-3.0-or-later. Native placement, drawing and persistence belong to the owning adapter.

use std::{cell::Cell, rc::Rc};

use crate::user_settings::{
    Observation, SettingUnavailable, ShowCurrentGame, ShowCurrentGameProvider, UpdateError,
    UpdateResult,
};

mod spotify;

use spotify::SpotifyPanel;
pub use spotify::{AccountProvider, ConnectedAccount, SpotifyError, SpotifyMenu, SpotifyMenuView};

pub const ENABLED_BY_DEFAULT: bool = false;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Location {
    #[default]
    Panel,
    Toolbox,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Options {
    pub old_icon: bool,
    pub location: Location,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    ProfileBar,
    Toolbox,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PanelAttachment {
    Absent,
    Attached,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SurfaceInputs {
    pub options: Options,
    /// Effective enablement consulted by the Toolbox on each render.
    pub plugin_enabled: bool,
    pub toolbox_enabled: bool,
    pub nameplate_present: bool,
}

impl SurfaceInputs {
    pub fn location_selector_visible(self) -> bool {
        self.toolbox_enabled
    }

    fn shows(self, panel_attachment: PanelAttachment, surface: Surface) -> bool {
        let in_toolbox = self.toolbox_enabled && self.options.location == Location::Toolbox;
        match surface {
            Surface::ProfileBar => panel_attachment == PanelAttachment::Attached && !in_toolbox,
            Surface::Toolbox => self.plugin_enabled && in_toolbox,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IconTint {
    CurrentColor,
    Danger,
}

/// The renderer masks the controller and draws the danger-colored slash of the indicated style.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlashStyle {
    Current,
    Legacy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PanelSwitch {
    pub tooltip: &'static str,
    pub role: &'static str,
    pub aria_checked: bool,
    pub red_glow: bool,
    pub plated: bool,
    pub icon_size_px: u8,
    pub icon_tint: IconTint,
    pub slash: Option<SlashStyle>,
    pub can_open_spotify: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ToolboxCheckbox {
    pub id: &'static str,
    pub label: &'static str,
    pub checked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToolboxPlacement {
    MainMenu,
    /// The submenu's own action opens settings for the group's plugin.
    PluginSubmenu {
        id: &'static str,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ToolboxGroup {
    pub plugin: &'static str,
    pub key: &'static str,
    pub placement: ToolboxPlacement,
    pub checkbox: ToolboxCheckbox,
}

struct ViewState {
    observed: Cell<Observation>,
    panel_attachment: PanelAttachment,
    inputs: Cell<SurfaceInputs>,
    spotify: SpotifyPanel,
    redraw: Box<dyn Fn()>,
}

/// Own this on the profile bar's event loop. Drop it before changing host owners.
/// The adapter requests a redraw after remounting and forwards options and account-store events.
pub struct GameActivityToggle<P: ShowCurrentGameProvider> {
    setting: ShowCurrentGame<P>,
    state: Rc<ViewState>,
}

impl<P: ShowCurrentGameProvider> GameActivityToggle<P> {
    /// Pass account metadata when both the connected-account observer and Spotify action are ready.
    /// The initial account snapshot seeds the checkbox for the lifetime of this mount.
    /// Panel attachment is fixed by startup and can change on remount.
    pub fn mount(
        provider: Rc<P>,
        panel_attachment: PanelAttachment,
        inputs: SurfaceInputs,
        accounts: Option<&[ConnectedAccount]>,
        redraw: impl Fn() + 'static,
    ) -> Result<Self, SettingUnavailable> {
        let state = Rc::new(ViewState {
            observed: Cell::new(Err(SettingUnavailable::Unavailable)),
            panel_attachment,
            inputs: Cell::new(inputs),
            spotify: SpotifyPanel::new(accounts.unwrap_or_default()),
            redraw: Box::new(redraw),
        });
        let weak_state = Rc::downgrade(&state);
        let (setting, initial) = ShowCurrentGame::observe(provider, move |observation| {
            if let Some(state) = weak_state.upgrade() {
                state.observed.set(observation);
                if observation.is_err() {
                    state.spotify.close();
                }
                (state.redraw)();
            }
        })?;
        state.observed.set(Ok(initial));
        Ok(Self { setting, state })
    }

    pub fn update_surfaces(&self, inputs: SurfaceInputs) {
        if self.state.inputs.replace(inputs) == inputs {
            return;
        }
        if !inputs.shows(self.state.panel_attachment, Surface::ProfileBar) {
            self.state.spotify.close();
        }
        (self.state.redraw)();
    }

    pub fn observe_connected_accounts(&self, accounts: Option<&[ConnectedAccount]>) {
        if self.state.spotify.observe(accounts.unwrap_or_default()) {
            (self.state.redraw)();
        }
    }

    /// The profile-bar adapter places this beside Mute and Deafen.
    pub fn panel(&self) -> Option<PanelSwitch> {
        let sharing = self.observed_on(Surface::ProfileBar)?;
        let inputs = self.state.inputs.get();
        let slash = if sharing {
            None
        } else if inputs.options.old_icon {
            Some(SlashStyle::Legacy)
        } else {
            Some(SlashStyle::Current)
        };
        Some(PanelSwitch {
            tooltip: if sharing {
                "Disable Game Activity"
            } else {
                "Enable Game Activity"
            },
            role: "switch",
            aria_checked: !sharing,
            red_glow: !sharing,
            plated: inputs.nameplate_present,
            icon_size_px: 20,
            icon_tint: if slash == Some(SlashStyle::Current) {
                IconTint::Danger
            } else {
                IconTint::CurrentColor
            },
            slash,
            can_open_spotify: self.state.spotify.available(),
        })
    }

    pub fn toolbox(&self) -> Option<ToolboxCheckbox> {
        Some(ToolboxCheckbox {
            id: "game-activity-toggle-toolbox",
            label: "Enable Game Activity",
            checked: self.observed_on(Surface::Toolbox)?,
        })
    }

    /// Count all enabled plugins with a nonempty custom contribution, including this group.
    /// The source threshold applies to plugin groups, regardless of their number of items.
    pub fn toolbox_group(&self, contributing_plugins: usize) -> Option<ToolboxGroup> {
        Some(ToolboxGroup {
            plugin: "GameActivityToggle",
            key: "GameActivityToggle-group",
            placement: if contributing_plugins <= 5 {
                ToolboxPlacement::MainMenu
            } else {
                ToolboxPlacement::PluginSubmenu {
                    id: "GameActivityToggle-menu",
                }
            },
            checkbox: self.toolbox()?,
        })
    }

    pub fn activate_game(
        &self,
        from: Surface,
        complete: impl FnOnce(UpdateResult) + 'static,
    ) -> Result<(), UpdateError> {
        if self.observed_on(from).is_none() {
            return Err(UpdateError::Cancelled);
        }
        self.setting.toggle_action().activate(complete)
    }

    /// Right-click opens the Spotify popout above and left-aligned to the panel button.
    pub fn open_spotify(&self) -> Option<SpotifyMenu> {
        self.observed_on(Surface::ProfileBar)?;
        self.state.spotify.open()
    }

    pub fn spotify_menu(&self, menu: &SpotifyMenu) -> Option<SpotifyMenuView> {
        self.state.spotify.view(menu)
    }

    pub fn dismiss_spotify(&self, menu: &SpotifyMenu) {
        self.state.spotify.dismiss(menu);
    }

    /// Read the current owner-scoped account snapshot for this activation and dispatch immediately.
    /// On successful dispatch, flip the checkbox before any asynchronous result.
    pub fn activate_spotify<K>(
        &self,
        menu: &SpotifyMenu,
        current_accounts: &[ConnectedAccount<K>],
        dispatch: impl FnOnce(AccountProvider, &K, bool) -> Result<(), SpotifyError>,
    ) -> Result<(), SpotifyError> {
        self.state
            .spotify
            .activate(menu, current_accounts, dispatch)?;
        (self.state.redraw)();
        Ok(())
    }

    fn observed_on(&self, surface: Surface) -> Option<bool> {
        if self
            .state
            .inputs
            .get()
            .shows(self.state.panel_attachment, surface)
        {
            self.state.observed.get().ok()
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests;
