//! PinDMs edits to the private Embercord profile.
//! The caller owns the verified account session and commits the staged profile through GPUI.

use embercord_core::Profile;
use embercord_features::pin_dms::{Category, PinDms, Session, settings};
use std::num::NonZeroU64;

#[cfg(test)]
mod choice;
mod editor;
#[cfg(target_arch = "x86_64")]
pub(crate) mod header;
#[cfg(target_arch = "x86_64")]
mod header_actions;
mod index;
#[cfg(all(windows, target_arch = "x86_64"))]
mod navigation;
#[cfg(all(windows, target_arch = "x86_64"))]
mod order;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) mod popup;
#[cfg(all(windows, target_arch = "x86_64"))]
mod rows;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) mod sidebar;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) mod submenu;

pub(crate) mod menu;
#[cfg(all(test, windows, target_arch = "x86_64"))]
mod sidebar_contract;
mod swatches;
pub(crate) mod trial;

pub(crate) const ID: &str = "PinDMs";

/// The source installs DM menu contributions at startup. A later disable
/// revokes existing callbacks through the committed profile immediately.
pub(crate) fn startup_enabled() -> bool {
    startup_enabled_for(crate::config::StartupChecks::DEFAULT)
}

pub(crate) fn startup_enabled_for(checks: crate::config::StartupChecks) -> bool {
    // The file-only all-services preflight must validate the sidebar even
    // when the guarded conversation menu owns its disposable pin actions.
    // Profile startup keeps the trial isolated from the saved pin editor.
    if checks.all() {
        return true;
    }
    #[cfg(feature = "native-development-hooks")]
    if crate::context_menu::official::conversation::requested() {
        return false;
    }
    crate::config::active_profile(ID).is_some()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EditError {
    PreferenceUnavailable,
    Settings(settings::SettingsError),
}

/// Read only the current authenticated account's categories from a committed profile snapshot.
pub(crate) fn read_account(
    profile: &Profile,
    account: NonZeroU64,
) -> Result<Vec<Category>, settings::SettingsError> {
    let Some(preference) = profile.plugins.get(ID) else {
        return Ok(Vec::new());
    };
    settings::read_account(&preference.settings, &account.to_string())
}

/// Stage the local edit within the settings owner's pending profile. The settings owner
/// publishes only after its ordinary commit succeeds. The menu must retain the session from
/// when it captured the prior categories.
pub(crate) fn stage_categories(
    pending: &mut Profile,
    pins: &PinDms<String>,
    session: &Session,
    before: &[Category],
) -> Result<bool, EditError> {
    let preference = pending
        .plugins
        .get_mut(ID)
        .ok_or(EditError::PreferenceUnavailable)?;
    pins.write_account_settings(session, &mut preference.settings, before)
        .map_err(EditError::Settings)
}

#[cfg(test)]
mod tests;
