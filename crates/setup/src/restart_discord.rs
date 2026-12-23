//! Closes and reopens Discord around installer actions. Setup asks Discord to quit normally and
//! ends the verified process only if it can't accept that request or stays open.
use embercord_core::{
    bootstrap_install, bootstrap_support, install,
    phoenix_installation::{self, Distribution, Installation},
    release_auth::{Keyring, MAX_ENVELOPE_BYTES},
    release_manifest::HostContext,
    release_store::{ReleaseRef, ReleaseStore},
    restart::{EXIT_MS, request_normal_quit},
    runtime_selection,
};
use std::{
    ffi::OsString,
    fs::File,
    io::Read,
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread::{self, JoinHandle},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    },
    UI::WindowsAndMessaging::{
        EnumWindows, GW_OWNER, GetClassNameW, GetWindow, GetWindowThreadProcessId,
    },
};

#[cfg(test)]
#[path = "restart_fixture.rs"]
mod fixture;
#[cfg(test)]
pub(super) use fixture::Fixture;

pub(super) const MANUAL: &str =
    "Close Discord from its tray menu, then open it again using your Embercord shortcut.";

pub(super) struct Staged {
    pub phoenix: PathBuf,
    pub release: ReleaseRef,
    pub generation: u64,
    #[cfg(test)]
    pub fixture: Option<Fixture>,
}

pub(super) struct Offer {
    staged: Staged,
    window: Window,
}

struct Window {
    hwnd: usize,
    pid: u32,
    process: OwnedHandle,
}

pub(super) struct Job<T> {
    result: Receiver<Result<T, String>>,
    worker: JoinHandle<()>,
}

impl<T: Send + 'static> Job<T> {
    pub fn spawn(
        ctx: &eframe::egui::Context,
        work: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<Self, String> {
        let (send, result) = mpsc::channel();
        let ctx = ctx.clone();
        let worker = thread::Builder::new()
            .name("Embercord restart check".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
                    .unwrap_or_else(|_| {
                        Err("Discord restart could not be completed safely.".into())
                    });
                let _ = send.send(result);
                ctx.request_repaint();
            })
            .map_err(|error| error.to_string())?;
        Ok(Self { result, worker })
    }

    pub fn poll(&self) -> Option<Result<T, String>> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                Some(Err("The restart check ended unexpectedly.".into()))
            }
        }
    }

    pub fn join(self) {
        let _ = self.worker.join();
    }
}

impl Staged {
    /// Also used immediately before closing and again before creating the launcher.
    fn verify(&self) -> Result<(Installation, PathBuf, File), String> {
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            fixture.verify_roots()?;
            return self.verify_at(fixture.root.clone());
        }
        self.verify_at(install::default_root().map_err(|error| error.to_string())?)
    }

    fn verify_at(&self, root: PathBuf) -> Result<(Installation, PathBuf, File), String> {
        let phoenix = phoenix_installation::resolve_default().map_err(|error| error.to_string())?;
        if phoenix.distribution() != Distribution::OfficialPhoenix
            || phoenix.runtime_path() != self.phoenix
        {
            return Err("The selected official Discord installation changed.".into());
        }
        phoenix
            .verify_unchanged()
            .map_err(|error| error.to_string())?;
        if !install::has_versioned_layout(&root).map_err(|error| error.to_string())? {
            return Err("The staged Embercord installation is unavailable.".into());
        }
        let keys = Keyring::production();
        if !keys.is_configured() {
            return Err("The Experimental signing trust is unavailable.".into());
        }
        // Hold the exact launcher file from before verification through spawn.
        let launcher = root.join("Embercord.exe");
        let mut file = File::options()
            .read(true)
            .share_mode(1)
            .open(&launcher)
            .map_err(|error| error.to_string())?;
        if file.metadata().map_err(|error| error.to_string())?.len() != crate::LAUNCHER.len() as u64
        {
            return Err(
                "The installed Embercord launcher differs from this Setup’s launcher.".into(),
            );
        }
        let mut actual = Vec::new();
        (&mut file)
            .take(crate::LAUNCHER.len() as u64 + 1)
            .read_to_end(&mut actual)
            .map_err(|error| error.to_string())?;
        if actual != crate::LAUNCHER
            || !bootstrap_install::verify_bootstrap(&root)
                .map_err(|error| error.to_string())?
                .is_empty()
        {
            return Err("The installed Embercord launcher could not be verified.".into());
        }
        let store = ReleaseStore::open(&root).map_err(|error| error.to_string())?;
        let pending = store
            .pending_release(&keys)
            .map_err(|error| error.to_string())?;
        if pending.generation() != self.generation || pending.release() != &self.release {
            return Err("The pending Embercord release changed.".into());
        }
        let support = bootstrap_support::compiled();
        let identity = runtime_selection::inspect_phoenix(phoenix.runtime_path())
            .map_err(|error| error.to_string())?;
        // The store authenticated the release ID above. Match this explicit envelope to the
        // same release digest before using it as authority for the current host executable.
        let envelope = root
            .join("releases")
            .join(&pending.release().metadata.release_id)
            .join("manifest.envelope.json");
        let mut bytes = Vec::new();
        File::open(envelope)
            .and_then(|file| {
                file.take(MAX_ENVELOPE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(|error| error.to_string())?;
        let manifest = keys.verify(&bytes).map_err(|error| error.to_string())?;
        if manifest.manifest_sha256() != self.release.manifest_sha256 {
            return Err("The pending Embercord manifest changed.".into());
        }
        manifest
            .check_installed_compatibility(&HostContext {
                bootstrap: support.version,
                protocol: support.protocol,
                channel: support.channel,
                platform: "windows-x86_64",
                runtime_abi: support.runtime_abi,
                package_abi: support.package_abi,
                catalog_schema: support.catalog_schema,
                settings_schema: support.settings_schema,
                phoenix_build_id: identity.build_id(),
                phoenix_executable_sha256: identity.executable_sha256(),
                now: 0,
                development_build: false,
                installed: None,
            })
            .map_err(|error| error.to_string())?;
        Ok((phoenix, launcher, file))
    }

    pub fn check(self) -> Result<Option<Offer>, String> {
        let (phoenix, _, _) = self.verify()?;
        self.offer_for(&phoenix)
    }

    fn offer_for(self, phoenix: &Installation) -> Result<Option<Offer>, String> {
        let window = find_window(phoenix.runtime_path())?;
        match window {
            // Minimized or tray-hidden Discord is closed the same way; see close_window.
            Some(window) => {
                #[cfg(test)]
                if let Some(fixture) = &self.fixture {
                    fixture.verify_predecessor_window(&window)?;
                }
                Ok(Some(Offer { staged: self, window }))
            }
            None => Ok(None),
        }
    }
}

/// The isolated acceptance test may observe and drop the offer. It has no
/// button, never dispatches a close request and never starts another process.
#[cfg(test)]
pub(crate) fn check_signed_test_offer(
    root: &Path,
    phoenix: &Path,
    release: &ReleaseRef,
    generation: u64,
    intact: bool,
) {
    let mut staged = Staged {
        phoenix: phoenix.to_owned(),
        release: release.clone(),
        generation,
        fixture: None,
    };
    if !intact {
        assert!(staged.verify_at(root.to_owned()).is_err());
        return;
    }
    staged.generation = generation.wrapping_add(1);
    assert!(staged.verify_at(root.to_owned()).is_err());
    staged.generation = generation;
    let (checked_host, launcher, _file) = staged.verify_at(root.to_owned()).unwrap();
    assert_eq!(launcher, root.join("Embercord.exe"));
    if std::env::var("EMBERCORD_TEST_VISIBLE_RESTART_OFFER").as_deref() == Ok("observe") {
        let offer = staged.offer_for(&checked_host).unwrap().expect("visible Discord required");
        let window = offer.window;
        drop(offer.staged);
        // SAFETY: this test owns a live process handle. A zero wait is read-only.
        assert_eq!(unsafe { WaitForSingleObject(window.process.as_raw_handle(), 0) }, WAIT_TIMEOUT);
        assert!(visible(window.hwnd as HWND));
        assert_eq!(main_window_pid(window.hwnd as HWND), Some(window.pid));
        println!("Signed restart offer verified and dismissed. Discord remained open.");
    }
}

// The only producer of an Offer is the successful, signed stage check.
// Keep the click path independent of UI polling and consume each offer once.
fn request_then_relaunch<T>(
    revalidate: impl FnOnce() -> Result<T, String>,
    request_close: impl FnOnce(T) -> Result<(), String>,
    wait_for_exit: impl FnOnce() -> bool,
    launch_if_unchanged: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let checked = revalidate()?;
    request_close(checked)?;
    if !wait_for_exit() {
        return Err("Discord stayed open after the close request.".into());
    }
    launch_if_unchanged()
}

impl Offer {
    fn verify_click(&self) -> Result<File, String> {
        let wanted = &self.window;
        let (phoenix, _, launcher_guard) = self.staged.verify()?;
        let window = find_window(phoenix.runtime_path())?
            .filter(|window| window.pid == wanted.pid && window.hwnd == wanted.hwnd)
            .ok_or("Discord’s main window changed.")?;
        let hwnd = window.hwnd as HWND;
        if main_window_pid(hwnd) != Some(wanted.pid) {
            return Err("Discord’s main window changed.".into());
        }
        #[cfg(test)]
        if let Some(fixture) = &self.staged.fixture {
            fixture.verify_predecessor_window(&window)?;
        }
        Ok(launcher_guard)
    }

    pub fn restart(self) -> Result<(), String> {
        let wanted = &self.window;
        request_then_relaunch(
            || {
                // SAFETY: The offer owns the process handle it reviewed.
                if unsafe { WaitForSingleObject(wanted.process.as_raw_handle(), 0) } != WAIT_TIMEOUT
                {
                    return Err("The reviewed Discord instance already exited.".into());
                }
                Ok(())
            },
            |()| close_window(wanted, || self.verify_click().map(drop)),
            // close_window has already waited for the verified process to exit.
            || true,
            || {
                let (phoenix, launcher, _guard) = self.staged.verify()?;
                if find_window(phoenix.runtime_path())?.is_some() {
                    return Err("Discord is already running.".into());
                }
                // The installed launcher serializes discovery and creation under its launch mutex.
                Command::new(launcher)
                    .creation_flags(0x08000000) // CREATE_NO_WINDOW
                    .spawn()
                    .map_err(|error| format!("The Embercord launcher could not start. {error}"))?;
                Ok(())
            },
        )
    }
}

#[test]
fn refused_close_failed_identity_and_timeout_cannot_spawn_or_retry() {
    use std::cell::RefCell;
    for stop in 0..=4 {
        let observed = RefCell::new(Vec::new());
        let mark = |n| {
            observed.borrow_mut().push(n);
            if n == stop {
                Err(format!("stopped at {n}"))
            } else {
                Ok(())
            }
        };
        let result =
            request_then_relaunch(|| mark(0), |()| mark(1), || mark(2).is_ok(), || mark(3));
        assert_eq!(result.is_ok(), stop == 4);
        assert_eq!(observed.into_inner(), (0..=stop.min(3)).collect::<Vec<_>>());
    }
}

/// Ask the verified Discord process to quit normally. If its window can't take the request
/// (minimized to the tray, for example) or it stays open past EXIT_MS, end that same process.
/// `revalidate` runs before either request and must still accept the reviewed window.
fn close_window(
    window: &Window,
    mut revalidate: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let exited = |ms| {
        // SAFETY: The window owns a live process handle opened with SYNCHRONIZE.
        unsafe { WaitForSingleObject(window.process.as_raw_handle(), ms) == WAIT_OBJECT_0 }
    };
    let mut checked = None;
    let requested = request_normal_quit(
        window.hwnd as HWND,
        window.pid,
        window.process.as_handle(),
        || {
            let result = revalidate();
            let ok = result.is_ok();
            checked = Some(result);
            ok
        },
    );
    match checked {
        Some(result) => result?,
        None => revalidate()?,
    }
    if requested && exited(EXIT_MS) {
        return Ok(());
    }
    if exited(0) {
        return Ok(());
    }
    // The held handle keeps this PID from being reused, so the new handle names the same
    // process that was verified above.
    let process = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, window.pid) };
    if process.is_null() {
        return Err("Discord stayed open and could not be closed.".into());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    // SAFETY: Both handles are live; the exit code is informational.
    unsafe { TerminateProcess(process.as_raw_handle(), 0) };
    if exited(EXIT_MS) {
        Ok(())
    } else {
        Err("Discord stayed open and could not be closed.".into())
    }
}

/// Close the Discord that runs `phoenix`, before an action that replaces files it uses.
/// Returns false when Discord wasn't running, so the caller doesn't start it afterwards.
pub(super) fn close_for_action(phoenix: &Path) -> Result<bool, String> {
    let Some(window) = find_window(phoenix)? else {
        return Ok(false);
    };
    close_window(&window, || {
        find_window(phoenix)?
            .filter(|current| current.pid == window.pid && current.hwnd == window.hwnd)
            .map(drop)
            .ok_or_else(|| "Discord’s main window changed.".into())
    })?;
    Ok(true)
}

/// Start Discord again after an action closed it: through the Embercord launcher after
/// Install or Repair, or the stock Discord executable after Uninstall.
pub(super) fn start_after_action(program: &Path) -> Result<(), String> {
    let mut command = Command::new(program);
    if let Some(directory) = program.parent() {
        command.current_dir(directory);
    }
    command
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .spawn()
        .map(drop)
        .map_err(|error| format!("Discord could not start again. {error}"))
}

#[cfg(test)]
fn visible(hwnd: HWND) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsIconic, IsWindowVisible};
    unsafe { IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 }
}

fn main_window_pid(hwnd: HWND) -> Option<u32> {
    let mut name = [0; 32];
    let mut pid = 0;
    unsafe {
        let len = GetClassNameW(hwnd, name.as_mut_ptr(), name.len() as i32);
        (len > 0
            && name[..len as usize]
                .iter()
                .copied()
                .eq("Zed::Window".encode_utf16())
            && GetWindow(hwnd, GW_OWNER).is_null()
            && GetWindowThreadProcessId(hwnd, &raw mut pid) != 0)
            .then_some(pid)
    }
}

fn find_window(expected: &Path) -> Result<Option<Window>, String> {
    unsafe extern "system" fn collect(hwnd: HWND, data: LPARAM) -> i32 {
        if let Some(pid) = main_window_pid(hwnd) {
            unsafe { &mut *(data as *mut Vec<(usize, u32)>) }.push((hwnd as usize, pid));
        }
        1
    }
    let mut windows: Vec<(usize, u32)> = Vec::new();
    if unsafe { EnumWindows(Some(collect), (&raw mut windows) as LPARAM) } == 0 {
        return Err("Discord’s main window could not be inspected.".into());
    }
    let expected = expected.canonicalize().map_err(|error| error.to_string())?;
    let mut found = None;
    for (hwnd, pid) in windows {
        let process = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if process.is_null() {
            return Err("A candidate’s executable could not be verified.".into());
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let mut image = vec![0; 32768];
        let mut len = image.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(process.as_raw_handle(), 0, image.as_mut_ptr(), &raw mut len)
        } == 0
        {
            return Err("A candidate’s executable could not be verified.".into());
        }
        let image = PathBuf::from(OsString::from_wide(&image[..len as usize]));
        if image.canonicalize().map_err(|error| error.to_string())? != expected {
            continue;
        }
        if found.is_some() {
            return Err("More than one Discord main window was found.".into());
        }
        found = Some(Window { hwnd, pid, process });
    }
    Ok(found)
}
