//! Additional ownership and process checks for the manually clicked signed Setup test.
use super::{Keyring, ReleaseRef, Window, bootstrap_support, find_window, runtime_selection};
use embercord_core::{install, shortcut_journal};
use std::{
    ffi::OsString,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
            TH32CS_SNAPMODULE,
        },
        Threading::WaitForSingleObject,
    },
};

const MARKER: &[u8] = b"official Setup public-artifact fixture";

fn owned_root(root: &Path) -> Result<PathBuf, String> {
    let describe = |error: std::io::Error| error.to_string();
    shortcut_journal::plain(root).map_err(describe)?;
    let root = root.canonicalize().map_err(describe)?;
    let run = root
        .parent()
        .ok_or("Missing Setup fixture run directory.")?;
    let base = run
        .parent()
        .ok_or("Missing Setup fixture base directory.")?;
    if !root.ends_with("Embercord")
        || !base.ends_with("target/official-ui-acceptance")
        || !run
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.strip_prefix("ec-setup-")
                    .and_then(|name| name.split_once('-'))
                    .is_some_and(|(pid, time)| {
                        [pid, time].iter().all(|part| {
                            !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_hexdigit())
                        })
                    })
            })
    {
        return Err("Interactive restart requires an owned retained Setup fixture.".into());
    }
    let marker = run.join("OWNED_FIXTURE");
    shortcut_journal::plain(&marker).map_err(describe)?;
    if shortcut_journal::read_optional(&marker, MARKER.len())
        .map_err(describe)?
        .as_deref()
        != Some(MARKER)
        || install::default_root()
            .map_err(describe)?
            .canonicalize()
            .is_ok_and(|default| default == root)
    {
        return Err("Interactive restart requires an isolated Setup ownership marker.".into());
    }
    Ok(root)
}

#[derive(Clone)]
pub(in crate::installer_ui) struct Fixture {
    pub(super) root: PathBuf,
    source: PathBuf,
    previous_runtime: PathBuf,
    previous_pid: u32,
}

impl Fixture {
    pub(in crate::installer_ui) fn new(
        root: &Path,
        source: &Path,
        phoenix: &Path,
        previous_pid: u32,
    ) -> Result<Self, String> {
        let root = owned_root(root)?;
        let source = owned_root(source)?;
        if root == source || previous_pid == 0 {
            return Err("Interactive restart requires separate signed fixtures and an exact old Discord PID.".into());
        }
        let keys = Keyring::production();
        let verified = runtime_selection::verify_installed(
            &source,
            phoenix,
            &keys,
            &bootstrap_support::compiled(),
        )
        .map_err(|error| error.to_string())?;
        let previous_runtime = verified.runtime_path().to_owned();
        Ok(Self {
            root,
            source,
            previous_runtime,
            previous_pid,
        })
    }

    pub(super) fn verify_roots(&self) -> Result<(), String> {
        if owned_root(&self.root)? != self.root || owned_root(&self.source)? != self.source {
            return Err("The Setup fixture paths changed.".into());
        }
        Ok(())
    }

    pub(super) fn verify_predecessor_window(&self, window: &Window) -> Result<(), String> {
        shortcut_journal::plain(&self.previous_runtime).map_err(|error| error.to_string())?;
        if window.pid != self.previous_pid || !loads_runtime(window, &self.previous_runtime)? {
            return Err(
                "The visible Discord process was not launched by the signed predecessor fixture."
                    .into(),
            );
        }
        Ok(())
    }

    pub(in crate::installer_ui) fn verify_relaunch(
        &self,
        phoenix: &Path,
        release: &ReleaseRef,
    ) -> Result<u32, String> {
        self.verify_roots()?;
        let keys = Keyring::production();
        let support = bootstrap_support::compiled();
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Some(window) = find_window(phoenix)?
                && window.pid != self.previous_pid
                && let Ok(active) =
                    runtime_selection::verify_installed(&self.root, phoenix, &keys, &support)
            {
                if active.release() != Some(release) {
                    return Err("The replacement did not activate the exact signed release.".into());
                }
                if loads_runtime(&window, active.runtime_path())? {
                    return Ok(window.pid);
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err("The replacement did not load the signed release and complete startup in time.".into())
    }
}

fn loads_runtime(window: &Window, runtime: &Path) -> Result<bool, String> {
    let expected = runtime.canonicalize().map_err(|error| error.to_string())?;
    if unsafe { WaitForSingleObject(window.process.as_raw_handle(), 0) } != WAIT_TIMEOUT {
        return Ok(false);
    }
    // The test only reads the signed module path from the existing window's process.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, window.pid) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    let mut found = unsafe { Module32FirstW(snapshot.as_raw_handle(), &raw mut entry) };
    while found != 0 {
        if let Some(end) = entry.szExePath.iter().position(|unit| *unit == 0) {
            let path = PathBuf::from(OsString::from_wide(&entry.szExePath[..end]));
            if path.canonicalize().is_ok_and(|path| path == expected) {
                return Ok(
                    unsafe { WaitForSingleObject(window.process.as_raw_handle(), 0) }
                        == WAIT_TIMEOUT,
                );
            }
        }
        found = unsafe { Module32NextW(snapshot.as_raw_handle(), &raw mut entry) };
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
        Ok(false)
    } else {
        Err(error.to_string())
    }
}
