//! Single-use confirmation between the app and its own launcher. Neither an event nor a
//! command-line argument grants authority to close a process or to change release state.
use crate::{
    Profile, bootstrap_install, bootstrap_support, install,
    phoenix_installation::{Distribution, Installation},
    release_auth::Keyring,
    release_manifest::HostContext,
    release_store::ReleaseStore,
    runtime_selection,
};
use std::{
    fs::File,
    io::{self, Read},
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_SUCCESS, FILETIME, GetLastError, HWND, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    System::RemoteDesktop::ProcessIdToSessionId,
    System::RestartManager::{
        CCH_RM_SESSION_KEY, RM_INVALID_TS_SESSION, RM_PROCESS_INFO, RM_UNIQUE_PROCESS,
        RmEndSession, RmGetList, RmMainWindow, RmRebootReasonNone, RmRegisterResources, RmShutdown,
        RmStartSession, RmStatusRunning,
    },
    System::Threading::{
        CreateEventW, EVENT_MODIFY_STATE, GetProcessId, GetProcessTimes, OpenEventW,
        SYNCHRONIZATION_SYNCHRONIZE, SetEvent, WaitForSingleObject,
    },
    UI::WindowsAndMessaging::{GetWindowThreadProcessId, IsIconic, IsWindowVisible},
};

pub const FLAG: &str = "--wait-for-update-exit";
pub const LAUNCHER: &str = "EMBERCORD_RESTART_LAUNCHER_SHA256";
pub const READY_MS: u32 = 12_000;
pub const EXIT_MS: u32 = 8_000;

/// Request one unforced Restart Manager shutdown for a verified, user-approved instance.
/// The caller supplies its held process handle and rechecks its authorization and single
/// window before dispatch. A successful request still requires waiting for actual exit.
pub fn request_normal_quit(
    hwnd: HWND,
    pid: u32,
    process: BorrowedHandle<'_>,
    revalidate: impl FnOnce() -> bool,
) -> bool {
    let caller_pid = std::process::id();
    if pid == caller_pid || !visible_process(hwnd, pid, process) {
        return false;
    }
    let mut desktop_session = RM_INVALID_TS_SESSION as u32;
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: The process handle is borrowed for the call and all output pointers are writable.
    if unsafe {
        ProcessIdToSessionId(caller_pid, &raw mut desktop_session) == 0
            || GetProcessTimes(
                process.as_raw_handle(),
                &raw mut creation,
                &raw mut exit,
                &raw mut kernel,
                &raw mut user,
            ) == 0
    } || desktop_session == RM_INVALID_TS_SESSION as u32
        || (creation.dwLowDateTime == 0 && creation.dwHighDateTime == 0)
    {
        return false;
    }
    let target = RM_UNIQUE_PROCESS {
        dwProcessId: pid,
        ProcessStartTime: creation,
    };
    let Some(session) = ShutdownSession::start() else {
        return false;
    };
    // SAFETY: Register only this process instance. Both path and service arrays are empty.
    if unsafe { RmRegisterResources(session.0, 0, ptr::null(), 1, &target, 0, ptr::null()) }
        != ERROR_SUCCESS
        || !revalidate()
        || !session.only_affects(&target, desktop_session)
        || !visible_process(hwnd, pid, process)
    {
        return false;
    }
    // SAFETY: The session is live and reports exactly the verified process. Zero flags
    // request normal shutdown, with no force flag or callback.
    unsafe { RmShutdown(session.0, 0, None) == ERROR_SUCCESS }
}

fn visible_process(hwnd: HWND, pid: u32, process: BorrowedHandle<'_>) -> bool {
    if hwnd.is_null() || pid == 0 {
        return false;
    }
    let mut window_pid = 0;
    // SAFETY: The process handle is kept live by the caller and the PID output is writable.
    unsafe {
        GetProcessId(process.as_raw_handle()) == pid
            && GetWindowThreadProcessId(hwnd, &raw mut window_pid) != 0
            && window_pid == pid
            && IsWindowVisible(hwnd) != 0
            && IsIconic(hwnd) == 0
            && WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_TIMEOUT
    }
}

struct ShutdownSession(u32);

impl ShutdownSession {
    fn start() -> Option<Self> {
        let mut handle = 0;
        let mut key = [0; CCH_RM_SESSION_KEY as usize + 1];
        // SAFETY: Windows receives an output handle and a session-key buffer with room for NUL.
        let status = unsafe { RmStartSession(&raw mut handle, 0, key.as_mut_ptr()) };
        (status == ERROR_SUCCESS).then(|| Self(handle))
    }

    fn only_affects(&self, target: &RM_UNIQUE_PROCESS, desktop_session: u32) -> bool {
        let mut needed = 0;
        let mut written = 1;
        let mut reboot = RmRebootReasonNone as u32;
        let mut affected = RM_PROCESS_INFO::default();
        // SAFETY: The output buffer holds exactly the one entry advertised by `written`.
        // ERROR_MORE_DATA or any other error rejects the request without a second query.
        let status = unsafe {
            RmGetList(
                self.0,
                &raw mut needed,
                &raw mut written,
                &raw mut affected,
                &raw mut reboot,
            )
        };
        status == ERROR_SUCCESS
            && only_expected_app(needed, written, reboot, &affected, target, desktop_session)
    }
}

impl Drop for ShutdownSession {
    fn drop(&mut self) {
        // SAFETY: Only a successful RmStartSession creates an owned session.
        unsafe { RmEndSession(self.0) };
    }
}

fn only_expected_app(
    needed: u32,
    written: u32,
    reboot: u32,
    app: &RM_PROCESS_INFO,
    target: &RM_UNIQUE_PROCESS,
    desktop_session: u32,
) -> bool {
    needed == 1
        && written == 1
        && reboot == RmRebootReasonNone as u32
        && app.Process.dwProcessId == target.dwProcessId
        && app.Process.ProcessStartTime.dwLowDateTime == target.ProcessStartTime.dwLowDateTime
        && app.Process.ProcessStartTime.dwHighDateTime == target.ProcessStartTime.dwHighDateTime
        && app.TSSessionId == desktop_session
        && app.ApplicationType == RmMainWindow
        && app.AppStatus == RmStatusRunning as u32
        && app.strServiceShortName[0] == 0
}

/// The launcher supplies its current digest at startup. This local continuity check is
/// independent of publisher verification of the signed runtime and the pending update.
pub fn digest(file: &File) -> io::Result<String> {
    let mut bytes = Vec::new();
    const CAP: u64 = 64 * 1024 * 1024;
    file.take(CAP + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > CAP {
        return Err(io::Error::other("unexpected launcher length"));
    }
    Ok(install::sha256(&bytes))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub pid: u32,
    pub generation: u64,
    pub manifest: String,
    pub previous: String,
}

impl Request {
    /// Bind one user action to its current window, release, generation and process.
    /// The receiver must also authenticate the pipe's server as the live Discord parent.
    pub fn click_frame(&self, hwnd: HWND) -> Vec<u8> {
        format!("restart/1 {} {:x}\n", self.encode(), hwnd as usize).into_bytes()
    }

    pub fn encode(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.pid, self.generation, self.manifest, self.previous
        )
    }

    pub fn parse(arg: &str) -> Option<Self> {
        if arg.len() > 162 {
            return None;
        }
        let mut fields = arg.split('.');
        let pid = fields.next()?.parse().ok()?;
        let generation = fields.next()?.parse().ok()?;
        let mut hex = || {
            let field = fields.next()?;
            (field.len() == 64
                && field
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .then(|| field.to_owned())
        };
        let request = Self {
            pid,
            generation,
            manifest: hex()?,
            previous: hex()?,
        };
        (pid != 0 && generation != 0 && request.encode() == arg).then_some(request)
    }

    /// The caller holds its own verified installation. No paths or links are accepted from IPC.
    pub fn valid_for(&self, root: &Path, installation: &Installation) -> bool {
        let keys = Keyring::production();
        if !keys.is_configured()
            || installation.distribution() != Distribution::OfficialPhoenix
            || installation.verify_unchanged().is_err()
            || !bootstrap_install::verify_bootstrap(root).is_ok_and(|bad| bad.is_empty())
        {
            return false;
        }
        let Ok(identity) = runtime_selection::inspect_phoenix(installation.runtime_path()) else {
            return false;
        };
        let support = bootstrap_support::compiled();
        let host = HostContext {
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
        };
        let policy = crate::data_directory()
            .ok()
            .and_then(|dir| Profile::load_existing(&dir.join("profile.json")).ok())
            .and_then(|profile| profile.platform.update_mode().ok())
            .map(|mode| mode.release_preferences());
        ReleaseStore::open_existing(root)
            .and_then(|store| {
                // A staged update restarts into that update. With nothing staged or pending,
                // the same handoff only reopens the active release.
                store
                    .check_restart(
                        &keys,
                        &host,
                        self.generation,
                        &self.manifest,
                        &self.previous,
                        policy,
                    )
                    .or_else(|_| {
                        store.check_relaunch(
                            &keys,
                            &host,
                            self.generation,
                            &self.manifest,
                            &self.previous,
                        )
                    })
            })
            .is_ok()
    }
}

/// Bind a same-release restart to this process and the active release under `root`.
/// `running` is the release id of the loaded runtime. Nothing may be staged or pending.
pub fn relaunch_request(root: &Path, keys: &Keyring, running: &str) -> Option<Request> {
    let (generation, manifest, previous) = ReleaseStore::open_existing(root)
        .and_then(|store| store.idle_current(keys))
        .ok()?;
    let request = Request {
        pid: std::process::id(),
        generation,
        manifest,
        previous,
    };
    (request.previous == running && Request::parse(&request.encode()).as_ref() == Some(&request))
        .then_some(request)
}

/// Refuse pre-existing events. Only the current desktop session can open the pair.
/// The parent signals "posted" only after sending its click over the private
/// child input pipe. The event by itself never authorizes a shutdown.
pub struct Signals {
    pub ready: Signal,
    pub posted: Signal,
}
pub struct Signal(OwnedHandle);

impl Signals {
    pub fn create(request: &Request) -> Option<Self> {
        Self::pair(request, true)
    }
    pub fn open(request: &Request) -> Option<Self> {
        Self::pair(request, false)
    }
    fn pair(request: &Request, create: bool) -> Option<Self> {
        let signal = |kind: &str, send: bool| {
            let name: Vec<_> = format!("Local\\Embercord.Restart.{}.{}", request.encode(), kind)
                .encode_utf16()
                .chain(Some(0))
                .collect();
            // SAFETY: the name is bounded and terminated, and handles are never inherited.
            let (handle, existed) = unsafe {
                if create {
                    let h = CreateEventW(ptr::null(), 0, 0, name.as_ptr());
                    (h, !h.is_null() && GetLastError() == ERROR_ALREADY_EXISTS)
                } else {
                    let access = if send {
                        EVENT_MODIFY_STATE
                    } else {
                        SYNCHRONIZATION_SYNCHRONIZE
                    };
                    (OpenEventW(access, 0, name.as_ptr()), false)
                }
            };
            if handle.is_null() {
                return None;
            }
            // SAFETY: exactly one owner for each successful open/create result.
            let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
            (!existed).then_some(Signal(owned))
        };
        Some(Self {
            ready: signal("ready", true)?,
            posted: signal("posted", false)?,
        })
    }
}
impl Signal {
    pub fn signal(&self) -> bool {
        // SAFETY: this live event is owned for the duration of the call.
        unsafe { SetEvent(self.0.as_raw_handle()) != 0 }
    }
    pub fn wait(&self, timeout_ms: u32) -> bool {
        // SAFETY: no borrowed handles are closed during the bounded wait.
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), timeout_ms) == WAIT_OBJECT_0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::RestartManager::{
        RmOtherWindow, RmRebootReasonSessionMismatch, RmService, RmStatusShutdownMasked,
    };

    #[test]
    fn shutdown_requires_one_running_main_window_for_the_exact_process() {
        let target = RM_UNIQUE_PROCESS {
            dwProcessId: 42,
            ProcessStartTime: FILETIME {
                dwLowDateTime: 123,
                dwHighDateTime: 456,
            },
        };
        let desktop_session = 3;
        let expected = RM_PROCESS_INFO {
            Process: target,
            ApplicationType: RmMainWindow,
            AppStatus: RmStatusRunning as u32,
            TSSessionId: desktop_session,
            ..RM_PROCESS_INFO::default()
        };
        let accepts = |needed, written, reboot, app: &RM_PROCESS_INFO| {
            only_expected_app(needed, written, reboot, app, &target, desktop_session)
        };
        assert!(accepts(1, 1, 0, &expected));
        for (needed, written, reboot) in [
            (0, 0, 0),
            (2, 1, 0),
            (1, 0, 0),
            (1, 2, 0),
            (1, 1, RmRebootReasonSessionMismatch as u32),
        ] {
            assert!(!accepts(needed, written, reboot, &expected));
        }

        let mut wrong_pid = expected;
        wrong_pid.Process.dwProcessId += 1;
        let mut wrong_creation_low = expected;
        wrong_creation_low.Process.ProcessStartTime.dwLowDateTime += 1;
        let mut wrong_creation_high = expected;
        wrong_creation_high.Process.ProcessStartTime.dwHighDateTime += 1;
        let mut service_name = expected;
        service_name.strServiceShortName[0] = b'S' as u16;
        for unexpected in [
            wrong_pid,
            wrong_creation_low,
            wrong_creation_high,
            service_name,
            RM_PROCESS_INFO {
                ApplicationType: RmService,
                ..expected
            },
            RM_PROCESS_INFO {
                ApplicationType: RmOtherWindow,
                ..expected
            },
            RM_PROCESS_INFO {
                TSSessionId: desktop_session + 1,
                ..expected
            },
            RM_PROCESS_INFO {
                AppStatus: (RmStatusRunning | RmStatusShutdownMasked) as u32,
                ..expected
            },
        ] {
            assert!(!accepts(1, 1, 0, &unexpected));
        }
    }

    #[test]
    fn exact_restart_needs_both_sides_and_cannot_reuse_events() {
        let request = Request {
            pid: std::process::id(),
            generation: 42,
            manifest: "a".repeat(64),
            previous: "b".repeat(64),
        };
        let arg = request.encode();
        assert_eq!(Request::parse(&arg).unwrap(), request);
        for bad in [
            format!("{arg}."),
            format!("0{arg}"),
            arg.to_uppercase(),
            arg.replace(".42.", ".0."),
            "x".repeat(256),
        ] {
            assert!(Request::parse(&bad).is_none());
        }
        assert!(Signals::open(&request).is_none());
        let client = Signals::create(&request).unwrap();
        assert!(Signals::create(&request).is_none());
        let launcher = Signals::open(&request).unwrap();
        assert!(!client.ready.wait(0));
        assert!(launcher.ready.signal());
        assert!(client.ready.wait(0));
        assert!(!client.ready.wait(0));
        assert!(!launcher.posted.wait(0));
        assert!(client.posted.signal());
        assert!(launcher.posted.wait(0));
        assert!(!launcher.posted.wait(0));
        drop(client);
        drop(launcher);
        assert!(Signals::open(&request).is_none());
    }
}
