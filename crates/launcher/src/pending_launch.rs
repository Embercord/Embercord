//! One next-launch offer or recovery, using only the existing authenticated transaction APIs.
//! Called after the launch mutex and no-running-client check; no retry loop or adjacent fallback.

use embercord_core::{
    Profile,
    platform_settings::UpdatePreferences,
    release_auth::Keyring,
    release_store::{self, PendingHealthToken, ReleaseStore},
    release_transaction,
    runtime_selection::{self, BootstrapSupport, Selection},
};
use std::{fmt, path::Path, ptr};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};

pub struct Selected {
    pub selection: Selection,
    pub health: Option<PendingHealthToken>,
}

#[derive(Debug)]
pub enum Error {
    Selection(runtime_selection::Error),
    Store(release_store::Error),
    Random,
    BootstrapUpgradeRequired,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Selection(error) => error.fmt(f),
            Self::Store(error) => error.fmt(f),
            Self::Random => f.write_str("could not create a fresh pending-launch attempt"),
            Self::BootstrapUpgradeRequired => {
                f.write_str("run current Embercord Setup and choose Repair before applying updates")
            }
        }
    }
}

fn attempt_id() -> Result<[u8; 32], Error> {
    let mut attempt = [0u8; 32];
    // SAFETY: the system RNG fills exactly this owned buffer; no provider handle is supplied.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            attempt.as_mut_ptr(),
            attempt.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 || attempt.iter().all(|&byte| byte == 0) {
        return Err(Error::Random);
    }
    Ok(attempt)
}

pub fn recover(root: &Path, keys: &Keyring) -> Result<(), Error> {
    ReleaseStore::open(root)
        .map_err(Error::Store)?
        .recover(keys)
        .map(|_| ())
        .map_err(Error::Store)
}

pub(super) fn fresh_update_preferences() -> Option<UpdatePreferences> {
    let directory = embercord_core::data_directory().ok()?;
    let profile = Profile::load_existing(&directory.join("profile.json")).ok()?;
    Some(profile.platform.update_mode().ok()?.release_preferences())
}

pub fn select(
    root: &Path,
    phoenix: &Path,
    keys: &Keyring,
    support: &BootstrapSupport,
) -> Result<Selected, Error> {
    match runtime_selection::select_for_launch(root, phoenix, keys, support) {
        Ok(selection) => {
            return Ok(Selected {
                selection,
                health: None,
            });
        }
        Err(runtime_selection::Error::RecoveryRequired) if keys.is_configured() => {}
        Err(error) => return Err(Error::Selection(error)),
    }
    if support.version < release_store::POLICY_BOOTSTRAP_MINIMUM {
        return Err(Error::BootstrapUpgradeRequired);
    }
    // Read only for a configured pending transaction, after proving no live client owns launch.
    // Missing or invalid profile data cannot authorize automatic activation.
    let preferences = fresh_update_preferences();
    // Offer before recovery: recovery would otherwise roll back an untried pending candidate.
    match release_transaction::prepare_next_launch(root, keys, attempt_id()?, preferences) {
        Ok((permit, health)) => {
            if let Ok(selection) =
                runtime_selection::select_pending(root, phoenix, keys, support, permit)
            {
                return Ok(Selected {
                    selection,
                    health: Some(health),
                });
            }
            // The offer is consumed and no child exists. Recover the authenticated previous state.
        }
        Err(release_store::Error::Busy) => return Err(Error::Store(release_store::Error::Busy)),
        Err(release_store::Error::PolicyWithheld) => {
            // Core already restored the authenticated healthy predecessor and retained the exact
            // never-offered candidate for a later explicit manual action. Do not recover/pin it.
            let selection = runtime_selection::select_for_launch(root, phoenix, keys, support)
                .map_err(Error::Selection)?;
            return Ok(Selected {
                selection,
                health: None,
            });
        }
        Err(_) => {
            // Already offered, interrupted preparation, or invalid pending state: recover decides
            // whether it can safely restore the signed predecessor. Unknown state still fails shut.
        }
    }
    recover(root, keys)?;
    let selection =
        runtime_selection::select_for_launch(root, phoenix, keys, support).map_err(Error::Selection)?;
    Ok(Selected {
        selection,
        health: None,
    })
}
