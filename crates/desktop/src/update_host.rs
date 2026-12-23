//! Optional installed updater identity. Pre-entry capture stores only local launcher support and
//! this runtime's module handle. Authenticated release/path inspection is lazy and off the UI thread.

use embercord_core::{
    bootstrap_handoff,
    release_auth::Keyring,
    runtime_selection::{self, BootstrapSupport, RunningRelease, RunningReleaseError},
};
use std::{
    ffi::{OsString, c_void},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    sync::OnceLock,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;

static SUPPORT: OnceLock<Option<BootstrapSupport>> = OnceLock::new();
static MODULE: OnceLock<usize> = OnceLock::new();

#[derive(Debug)]
pub enum HostUnavailable {
    UnconfiguredSource,
    SupportNotCaptured,
    MissingBootstrapSupport,
    CurrentExecutableUnavailable,
    RuntimeModuleNotCaptured,
    RuntimeModuleUnavailable,
    Release(RunningReleaseError),
}

/// Store DllMain's actual runtime module handle without resolving a path or reading any file.
/// # Safety
/// `module` must identify this runtime and remain mapped for the process lifetime. Never supply a
/// handle selected by name, profile data or another module's address.
pub unsafe fn capture_runtime_module(module: *mut c_void) -> bool {
    !module.is_null() && MODULE.set(module as usize).is_ok()
}

/// Call once during owned runtime initialization, before relying on mutable inherited environment
/// state. Missing, non-Unicode, oversized or invalid handoff data stays unavailable; no guessed
/// launcher/runtime version is substituted. This reads no profile, file, image or network data.
/// Repeated calls return the original capture, and failure must never prevent client startup.
pub fn capture_bootstrap_support() -> bool {
    SUPPORT
        .get_or_init(|| {
            std::env::var(bootstrap_handoff::ENV_KEY)
                .ok()
                .and_then(|encoded| bootstrap_handoff::decode(&encoded).ok())
        })
        .is_some()
}

/// Resolve the exact loaded runtime path, then use the core healthy selector once for signed
/// root/release validation and guarded Phoenix inspection. This returns no shared store lock.
/// Empty trust exits before any module-path, executable-path, filesystem or image operation.
///
/// Invoke only off UI after an explicit source exists. Adjacent development builds stay pinned.
/// Pending/recovery state is not cached: a later explicit task may retry after the parent's health
/// commit. This function never offers a launch, recovers state, reads profiles or contacts a server.
pub fn installed_release(keys: &Keyring) -> Result<RunningRelease, HostUnavailable> {
    if !keys.is_configured() {
        return Err(HostUnavailable::UnconfiguredSource);
    }
    let support = SUPPORT
        .get()
        .ok_or(HostUnavailable::SupportNotCaptured)?
        .as_ref()
        .ok_or(HostUnavailable::MissingBootstrapSupport)?;
    let runtime = runtime_module_path()?;
    let executable =
        std::env::current_exe().map_err(|_| HostUnavailable::CurrentExecutableUnavailable)?;
    runtime_selection::identify_running_release(&runtime, &executable, keys, support)
        .map_err(HostUnavailable::Release)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn account_binding_enabled() -> bool {
    !cfg!(feature = "native-development-hooks")
        && !env!("CARGO_PKG_VERSION").ends_with("-dev")
        && embercord_core::release_update::production_source()
            .is_some_and(|source| source.keys.is_configured())
}

/// Existing initialization thread, after normal startup or the parent's settled health commit.
/// Reuse the same proof for installed display, account binding and startup catalog reconciliation.
pub(crate) fn initialize() -> Option<RunningRelease> {
    if cfg!(feature = "native-development-hooks") || env!("CARGO_PKG_VERSION").ends_with("-dev") {
        return None;
    }
    let source = embercord_core::release_update::production_source()?;
    let release = installed_release(source.keys).ok()?;
    crate::update_ui::publish_installed_release(release.release());
    #[cfg(target_arch = "x86_64")]
    if crate::update_account::register_installation(&release).is_err() {
        log::warn!("Private updater account namespace unavailable");
    }
    Some(release)
}

pub(crate) fn runtime_module_path() -> Result<PathBuf, HostUnavailable> {
    let module = *MODULE
        .get()
        .ok_or(HostUnavailable::RuntimeModuleNotCaptured)?;
    let mut path = vec![0u16; 32_768];
    // SAFETY: startup captured this runtime's process-lifetime module handle. The bounded buffer
    // is writable, and a truncated or failed result is never accepted as a path.
    let length =
        unsafe { GetModuleFileNameW(module as _, path.as_mut_ptr(), path.len() as u32) } as usize;
    if length == 0 || length >= path.len() {
        return Err(HostUnavailable::RuntimeModuleUnavailable);
    }
    Ok(PathBuf::from(OsString::from_wide(&path[..length])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfigured_source_does_not_capture_environment_or_inspect_current_executable() {
        assert!(matches!(
            installed_release(&Keyring::unconfigured()),
            Err(HostUnavailable::UnconfiguredSource)
        ));
        assert!(SUPPORT.get().is_none());
        assert!(MODULE.get().is_none());
    }
}
