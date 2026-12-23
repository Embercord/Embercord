#![cfg_attr(windows, windows_subsystem = "windows")]

use std::{env, path::PathBuf};

fn main() {
    #[cfg(windows)]
    if env::args_os().nth(1).is_some_and(|s| s == embercord_core::restart::FLAG) {
        // A failed handoff returns to the running app. Never forward these arguments
        // to Discord, display an extra dialog or fall through to an ordinary launch.
        if !windows::wait_for_update_exit(env::args_os().skip(2).collect()) {
            std::process::exit(1);
        }
        return;
    }
    if let Err(err) = run() {
        #[cfg(windows)]
        windows::alert(&err);
        #[cfg(not(windows))]
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn merge_vencord_profile(
    mut current: embercord_core::Profile,
    source: &std::path::Path,
    path: &std::path::Path,
) -> std::io::Result<()> {
    // The running client may have saved a privacy choice while the CLI was
    // reading a backup. Use the same revision check and file lock as the UI.
    let mut pending = current.clone();
    embercord_core::import_vencord(source, &mut pending)?;
    embercord_core::backups::commit_preference_change(&mut pending, &mut current, path)
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.first().is_some_and(|a| a == "--import-vencord") {
        let source = args
            .get(1)
            .map(PathBuf::from)
            .ok_or("provide the Vencord settings JSON path")?;
        let root = embercord_core::data_directory().map_err(|e| e.to_string())?;
        let path = root.join("profile.json");
        let current = embercord_core::Profile::load(&path).map_err(|e| e.to_string())?;
        return merge_vencord_profile(current, &source, &path).map_err(|e| e.to_string());
    }
    #[cfg(windows)]
    {
        windows::launch(&args)
    }
    #[cfg(not(windows))]
    {
        Err("This Embercord build targets Windows x64.".into())
    }
}

/// Win32 command line quoting, including empty arguments, quotes and trailing backslashes.
fn quote(argument: &[u16]) -> Vec<u16> {
    let mut out = vec![34];
    let mut slashes = 0;
    for &unit in argument {
        if unit == 92 {
            slashes += 1;
            continue;
        }
        if unit == 34 {
            out.extend(std::iter::repeat_n(92, slashes * 2 + 1));
        } else {
            out.extend(std::iter::repeat_n(92, slashes));
        }
        slashes = 0;
        out.push(unit);
    }
    out.extend(std::iter::repeat_n(92, slashes * 2));
    out.push(34);
    out
}

#[cfg(windows)]
mod child_commit;
#[cfg(windows)]
mod child_environment;
#[cfg(windows)]
mod child_health;
#[cfg(windows)]
mod compatibility_update;
#[cfg(windows)]
mod instance_ipc;
#[cfg(all(test, windows))]
mod launch_acceptance;
#[cfg(all(test, windows))]
mod official_launch_acceptance;
#[cfg(windows)]
mod pending_launch;

#[cfg(windows)]
mod windows {
    use super::quote;
    use embercord_core::{
        phoenix_installation::{self, Distribution, Installation},
        runtime_selection::SelectedFrom,
    };
    use std::{
        ffi::{OsStr, OsString, c_void},
        mem::size_of,
        os::windows::ffi::OsStrExt,
        path::{Path, PathBuf},
        ptr,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_BAD_LENGTH,
            ERROR_NO_MORE_FILES, GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE, WAIT_ABANDONED,
            WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        System::{
            Diagnostics::{
                Debug::WriteProcessMemory,
                ToolHelp::{
                    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
                    PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPMODULE,
                    TH32CS_SNAPPROCESS,
                },
            },
            LibraryLoader::{GetModuleHandleW, GetProcAddress},
            Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx},
            Threading::{
                CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateEventW, CreateMutexW,
                CreateProcessW, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
                GetExitCodeProcess, OpenProcess, PROCESS_INFORMATION,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
                QueueUserAPC, ReleaseMutex, ResumeThread, STARTUPINFOEXW, STARTUPINFOW,
                TerminateProcess, WaitForMultipleObjects, WaitForSingleObject,
            },
        },
        UI::WindowsAndMessaging::{
            EnumWindows, FLASHW_TRAY, FLASHWINFO, FlashWindowEx, GW_OWNER, GetClassNameW,
            GetWindow, GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, MB_ICONERROR,
            MB_ICONWARNING, MessageBoxW, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindowAsync,
        },
    };

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(self.0) };
            }
        }
    }
    fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
        text.as_ref().encode_wide().chain(Some(0)).collect()
    }
    pub fn alert(text: &str) {
        unsafe {
            MessageBoxW(
                ptr::null_mut(),
                wide(text).as_ptr(),
                wide("Embercord").as_ptr(),
                MB_ICONERROR,
            );
        }
    }
    fn error(context: &str) -> String {
        format!("{context}: {}", std::io::Error::last_os_error())
    }

    fn startup_remaining_ms(deadline: Instant) -> Option<u32> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .map(|remaining| remaining.as_millis().max(1).min(u32::MAX as u128) as u32)
    }

    fn bootstrap_support() -> embercord_core::runtime_selection::BootstrapSupport {
        embercord_core::bootstrap_support::compiled()
    }

    const MODULE_SNAPSHOT_ATTEMPTS: usize = 8;
    fn module_snapshot<T>(
        deadline: Instant,
        mut snapshot: impl FnMut() -> Result<T, u32>,
        mut pause: impl FnMut(Duration),
    ) -> Result<T, String> {
        // Microsoft documents ERROR_BAD_LENGTH while the loader changes its module list:
        // https://learn.microsoft.com/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot
        // Bound that transient retry to eight attempts / at most seven 10ms pauses, all inside
        // the ORIGINAL startup deadline. Other errors and stable absence are never retried.
        for attempt in 0..MODULE_SNAPSHOT_ATTEMPTS {
            if startup_remaining_ms(deadline).is_none() {
                return Err("The startup deadline expired while verifying the selected runtime module; Phoenix was left running.".into());
            }
            match snapshot() {
                Ok(snapshot) => return Ok(snapshot),
                Err(code) if code == ERROR_BAD_LENGTH && attempt + 1 < MODULE_SNAPSHOT_ATTEMPTS => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    pause(remaining.min(Duration::from_millis(10)));
                }
                Err(code) => {
                    return Err(format!(
                        "Could not verify the selected runtime module: {}",
                        std::io::Error::from_raw_os_error(code as i32)
                    ));
                }
            }
        }
        unreachable!("every final attempt returns")
    }

    fn module_enumeration_end(code: u32) -> Result<bool, String> {
        if code == ERROR_NO_MORE_FILES {
            Ok(false)
        } else {
            Err(format!(
                "Selected runtime module enumeration did not finish safely: {}",
                std::io::Error::from_raw_os_error(code as i32)
            ))
        }
    }

    fn loaded_runtime(process_id: u32, runtime: &Path, deadline: Instant) -> Result<bool, String> {
        use std::os::windows::ffi::OsStringExt;
        // One completed read-only snapshot after the completion APC, with only the documented
        // bounded transient loader-race retry. No module-absence polling or remote calls.
        let snapshot = module_snapshot(
            deadline,
            || {
                let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, process_id) };
                if handle == INVALID_HANDLE_VALUE {
                    Err(unsafe { GetLastError() })
                } else {
                    Ok(Handle(handle))
                }
            },
            std::thread::sleep,
        )?;
        let expected = runtime.canonicalize().map_err(|e| e.to_string())?;
        let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
        let mut valid = if unsafe { Module32FirstW(snapshot.0, &raw mut entry) } != 0 {
            true
        } else {
            module_enumeration_end(unsafe { GetLastError() })?
        };
        while valid {
            if startup_remaining_ms(deadline).is_none() {
                return Err("The startup deadline expired while verifying the selected runtime module; Phoenix was left running.".into());
            }
            let length = entry
                .szExePath
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(entry.szExePath.len());
            let path = PathBuf::from(OsString::from_wide(&entry.szExePath[..length]));
            if path.canonicalize().is_ok_and(|path| path == expected) {
                return Ok(true);
            }
            valid = if unsafe { Module32NextW(snapshot.0, &raw mut entry) } != 0 {
                true
            } else {
                module_enumeration_end(unsafe { GetLastError() })?
            };
        }
        Ok(false)
    }

    // Serialize launcher discovery/create only. Retained until the suspended child is resumed;
    // subsequent launches see that exact process even while its first window is not ready.
    struct LaunchLock(Handle);
    impl LaunchLock {
        fn acquire() -> Result<Self, String> {
            let handle = Handle(unsafe {
                CreateMutexW(
                    ptr::null(),
                    0,
                    wide("Local\\Embercord.PhoenixLaunch").as_ptr(),
                )
            });
            if handle.0.is_null() {
                return Err(error("Could not coordinate Phoenix startup"));
            }
            match unsafe { WaitForSingleObject(handle.0, 0) } {
                WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(handle)),
                WAIT_TIMEOUT => Err(
                    "Phoenix startup is already being handled. Try the shortcut again shortly."
                        .into(),
                ),
                _ => Err(error("Could not coordinate Phoenix startup")),
            }
        }
    }
    impl Drop for LaunchLock {
        fn drop(&mut self) {
            unsafe { ReleaseMutex(self.0.0) };
        }
    }
    struct Running {
        pid: u32,
        process: Handle,
    }
    fn next_process(snapshot: HANDLE, entry: &mut PROCESSENTRY32W) -> Result<bool, String> {
        unsafe {
            if Process32NextW(snapshot, entry) != 0 {
                return Ok(true);
            }
            if GetLastError() == ERROR_NO_MORE_FILES {
                return Ok(false);
            }
        }
        Err(error("Phoenix process enumeration did not finish safely"))
    }
    fn process_alive(process: HANDLE) -> Result<bool, String> {
        match unsafe { WaitForSingleObject(process, 0) } {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 => Ok(false),
            _ => Err(error("Could not verify existing Discord process state")),
        }
    }
    /// The caller holds a query/synchronize handle. A Toolhelp entry can outlive its process;
    /// only a signalled process handle proves that an unidentified entry cannot compete.
    /// Live query/path failures and failed waits remain strict errors, with no launch fallback.
    fn running_image(process: HANDLE) -> Result<Option<PathBuf>, String> {
        use std::os::windows::ffi::OsStringExt;
        if !process_alive(process)? {
            return Ok(None);
        }
        let mut path = vec![0u16; 32768];
        let mut length = path.len() as u32;
        if unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &raw mut length) }
            == 0
        {
            return if !process_alive(process)? {
                Ok(None)
            } else {
                Err("An existing Discord executable could not be identified safely. No competing client was started.".into())
            };
        }
        if length == 0 || length as usize > path.len() {
            return Err(
                "An existing Discord executable path was invalid. No competing client was started."
                    .into(),
            );
        }
        let actual = PathBuf::from(OsString::from_wide(&path[..length as usize]));
        match actual.canonicalize() {
            Ok(actual) => Ok(Some(actual)),
            Err(_) if !process_alive(process)? => Ok(None),
            Err(_) => Err("Could not resolve an existing Discord executable.".into()),
        }
    }

    #[cfg(test)]
    mod process_scan_tests {
        use super::*;
        use std::{
            io::Result,
            os::windows::{io::AsRawHandle, process::CommandExt},
            process::{Command, Stdio},
        };

        #[test]
        fn runtime_snapshot_retries_only_bad_length_within_fixed_budget() {
            let deadline = Instant::now() + Duration::from_secs(60);
            let (mut calls, mut pauses) = (0, 0);
            let value = module_snapshot(
                deadline,
                || {
                    calls += 1;
                    if calls == 1 {
                        Err(ERROR_BAD_LENGTH)
                    } else {
                        Ok(7)
                    }
                },
                |duration| {
                    assert!(duration <= Duration::from_millis(10));
                    pauses += 1;
                },
            );
            assert_eq!(value.unwrap(), 7);
            assert_eq!((calls, pauses), (2, 1));
            calls = 0;
            assert!(
                module_snapshot::<()>(
                    deadline,
                    || {
                        calls += 1;
                        Err(ERROR_BAD_LENGTH)
                    },
                    |_| {}
                )
                .is_err()
            );
            assert_eq!(calls, MODULE_SNAPSHOT_ATTEMPTS);
            calls = 0;
            assert!(
                module_snapshot::<()>(
                    deadline,
                    || {
                        calls += 1;
                        Err(5)
                    },
                    |_| panic!("non-transient error paused")
                )
                .is_err()
            );
            assert_eq!(calls, 1);
            assert!(
                module_snapshot::<()>(
                    Instant::now(),
                    || panic!("expired deadline took a snapshot"),
                    |_| panic!("expired deadline paused")
                )
                .is_err()
            );
            assert!(!module_enumeration_end(ERROR_NO_MORE_FILES).unwrap());
            assert!(module_enumeration_end(5).is_err());
            assert!(module_enumeration_end(ERROR_BAD_LENGTH).is_err());
        }

        #[test]
        fn held_process_identity_distinguishes_running_from_confirmed_exit() -> Result<()> {
            let executable = std::env::current_exe()?;
            assert_eq!(
                running_image(unsafe { GetCurrentProcess() }).unwrap(),
                Some(executable.canonicalize()?),
            );
            // The existing test harness's --list path exits without running a test or app code.
            let mut child = Command::new(executable)
                .arg("--list")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(0x08000000) // CREATE_NO_WINDOW
                .spawn()?;
            let process = child.as_raw_handle().cast();
            assert_eq!(
                unsafe { WaitForSingleObject(process, 10000) },
                WAIT_OBJECT_0
            );
            assert_eq!(running_image(process).unwrap(), None);
            assert!(child.wait()?.success());
            // Invalid/uninspectable handles must never be reinterpreted as an exited process.
            assert!(running_image(ptr::null_mut()).is_err());
            Ok(())
        }

        #[test]
        fn fresh_scan_is_bounded_and_only_retries_unidentified_entries() {
            let mut calls = 0;
            let result = scan_with_one_refresh(|| {
                calls += 1;
                if calls == 1 {
                    Err(ScanFailure::UnidentifiedEntry)
                } else {
                    Ok(None)
                }
            });
            assert!(result.unwrap().is_none());
            assert_eq!(calls, 2);
            let mut calls = 0;
            let result = scan_with_one_refresh(|| {
                calls += 1;
                Err(ScanFailure::UnidentifiedEntry)
            });
            assert!(
                result
                    .err()
                    .unwrap()
                    .contains("could not be identified safely")
            );
            assert_eq!(calls, 2);
            let mut calls = 0;
            let result = scan_with_one_refresh(|| {
                calls += 1;
                Err(ScanFailure::Fatal("fixture fatal scan".into()))
            });
            assert_eq!(result.err().unwrap(), "fixture fatal scan");
            assert_eq!(calls, 1);
        }

        #[test]
        fn official_launch_policy_refuses_retained_versions_and_unmanifested_runtime() {
            let root = r"C:\PublicFixture\Discord";
            let selected = r"C:\PublicFixture\Discord\phoenix-2.0.101321\Discord.exe";
            assert_eq!(
                process_relation(Path::new(selected), selected, Some(root)),
                ProcessRelation::Selected
            );
            assert_eq!(
                process_relation(
                    Path::new(r"C:\PublicFixture\Discord\phoenix-2.0.100000\Discord.exe"),
                    selected,
                    Some(root)
                ),
                ProcessRelation::RetainedOfficial
            );
            for other in [
                r"C:\PublicFixture\Discord\app-1.0.9273\Discord.exe",
                r"C:\Other\Discord\phoenix-2.0.100000\Discord.exe",
            ] {
                assert_eq!(
                    process_relation(Path::new(other), selected, Some(root)),
                    ProcessRelation::Other
                );
            }
            let args = [
                "--temporary-sunbird-gate",
                "discord://example",
                "--temporary-sunbird-gate",
            ]
            .map(OsString::from);
            let (gate, client) = launch_arguments(&args, Distribution::OfficialPhoenix);
            assert!(!gate);
            assert_eq!(client, [OsString::from("discord://example")]);
            let (gate, client) = launch_arguments(&args[..2], Distribution::LegacyPhoenix);
            assert!(gate);
            assert_eq!(client, [OsString::from("discord://example")]);
            assert!(
                require_runtime_policy(Distribution::OfficialPhoenix, SelectedFrom::LegacyAdjacent)
                    .is_err()
            );
            assert!(
                require_runtime_policy(Distribution::LegacyPhoenix, SelectedFrom::LegacyAdjacent)
                    .is_ok()
            );
            for selected in [
                SelectedFrom::Active,
                SelectedFrom::PendingHealth,
                SelectedFrom::Previous {
                    current_failure: embercord_core::runtime_selection::Failure::Compatibility,
                },
            ] {
                assert!(require_runtime_policy(Distribution::OfficialPhoenix, selected).is_ok());
            }
        }
    }
    #[derive(Debug, PartialEq, Eq)]
    enum ProcessRelation {
        Selected,
        RetainedOfficial,
        Other,
    }
    fn process_relation(
        actual: &Path,
        expected: &str,
        official_root: Option<&str>,
    ) -> ProcessRelation {
        if actual
            .to_str()
            .is_some_and(|path| path.eq_ignore_ascii_case(expected))
        {
            return ProcessRelation::Selected;
        }
        let parent = actual.parent();
        let retained = actual
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("Discord.exe"))
            && parent
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.get(..8)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("phoenix-"))
                        && name.len() > 8
                })
            && parent
                .and_then(Path::parent)
                .and_then(Path::to_str)
                .zip(official_root)
                .is_some_and(|(root, expected)| root.eq_ignore_ascii_case(expected));
        if retained {
            ProcessRelation::RetainedOfficial
        } else {
            ProcessRelation::Other
        }
    }
    fn running(installation: &Installation) -> Result<Option<Running>, String> {
        let expected = installation
            .runtime_path()
            .canonicalize()
            .map_err(|_| "Could not resolve Phoenix's executable.")?;
        let expected = expected
            .to_str()
            .ok_or("Phoenix executable path cannot be compared safely.")?;
        let official_root = if installation.distribution() == Distribution::OfficialPhoenix {
            Some(
                installation
                    .install_root()
                    .canonicalize()
                    .map_err(|_| "Could not resolve Phoenix's installation root.")?,
            )
        } else {
            None
        };
        let official_root = official_root
            .as_ref()
            .map(|root| {
                root.to_str()
                    .ok_or("Phoenix installation root cannot be compared safely.")
            })
            .transpose()?;
        scan_with_one_refresh(|| running_once(expected, official_root))
    }

    enum ScanFailure {
        UnidentifiedEntry,
        Fatal(String),
    }
    impl From<String> for ScanFailure {
        fn from(message: String) -> Self {
            Self::Fatal(message)
        }
    }
    impl From<&str> for ScanFailure {
        fn from(message: &str) -> Self {
            Self::Fatal(message.into())
        }
    }
    impl ScanFailure {
        fn message(self) -> String {
            match self {
                Self::UnidentifiedEntry => "An existing Discord process could not be identified safely. No competing client was started.".into(),
                Self::Fatal(message) => message,
            }
        }
    }
    /// Only a failed OpenProcess permits one complete fresh snapshot. No entry or held handle
    /// from the failed scan is retained; persistent unidentified entries still refuse startup.
    fn scan_with_one_refresh(
        mut scan: impl FnMut() -> Result<Option<Running>, ScanFailure>,
    ) -> Result<Option<Running>, String> {
        let result = match scan() {
            Err(ScanFailure::UnidentifiedEntry) => scan(),
            other => other,
        };
        result.map_err(ScanFailure::message)
    }
    fn running_once(
        expected: &str,
        official_root: Option<&str>,
    ) -> Result<Option<Running>, ScanFailure> {
        unsafe {
            let snapshot = Handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
            if snapshot.0 == INVALID_HANDLE_VALUE {
                return Err(error("Could not enumerate existing Phoenix processes").into());
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut valid = Process32FirstW(snapshot.0, &raw mut entry) != 0;
            if !valid {
                return Err(error("Could not enumerate existing Phoenix processes").into());
            }
            let mut found = None;
            while valid {
                let length = entry
                    .szExeFile
                    .iter()
                    .position(|u| *u == 0)
                    .unwrap_or(entry.szExeFile.len());
                if String::from_utf16(&entry.szExeFile[..length])
                    .is_ok_and(|name| name.eq_ignore_ascii_case("Discord.exe"))
                {
                    let process = Handle(OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        0,
                        entry.th32ProcessID,
                    ));
                    if process.0.is_null() {
                        return Err(ScanFailure::UnidentifiedEntry);
                    }
                    let Some(actual) = running_image(process.0)? else {
                        valid = next_process(snapshot.0, &mut entry)?;
                        continue;
                    };
                    let relation = process_relation(&actual, expected, official_root);
                    if relation != ProcessRelation::Other {
                        match WaitForSingleObject(process.0, 0) {
                            WAIT_TIMEOUT => {}
                            WAIT_OBJECT_0 => {
                                valid = next_process(snapshot.0, &mut entry)?;
                                continue;
                            }
                            _ => {
                                return Err(error(
                                    "Could not verify existing Phoenix process state",
                                )
                                .into());
                            }
                        }
                        if relation == ProcessRelation::RetainedOfficial {
                            return Err("A different retained Phoenix version is running. Close it normally before starting the selected version. No competing client was started.".into());
                        }
                        if found.is_some() {
                            return Err("More than one Phoenix process is running. No instance was changed.".into());
                        }
                        found = Some(Running {
                            pid: entry.th32ProcessID,
                            process,
                        });
                    }
                }
                valid = next_process(snapshot.0, &mut entry)?;
            }
            Ok(found)
        }
    }
    fn owned_window(hwnd: HWND, pid: u32) -> bool {
        unsafe {
            let mut owner = 0;
            let mut class = [0u16; 32];
            let length = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
            IsWindow(hwnd) != 0
                && GetWindowThreadProcessId(hwnd, &raw mut owner) != 0
                && owner == pid
                && length > 0
                && class[..length as usize]
                    .iter()
                    .copied()
                    .eq("Zed::Window".encode_utf16())
                && GetWindow(hwnd, GW_OWNER).is_null()
        }
    }
    struct Windows {
        pid: u32,
        hwnd: HWND,
        count: u8,
    }
    unsafe extern "system" fn collect_window(hwnd: HWND, data: isize) -> i32 {
        // EnumWindows is synchronous; this pointer belongs to the live stack frame below.
        let windows = unsafe { &mut *(data as *mut Windows) };
        if owned_window(hwnd, windows.pid) {
            windows.count = windows.count.saturating_add(1);
            windows.hwnd = hwnd;
        }
        1
    }
    fn activate(existing: &Running) -> Result<HWND, String> {
        unsafe {
            if WaitForSingleObject(existing.process.0, 0) != WAIT_TIMEOUT {
                return Err("Phoenix exited during activation. Try the shortcut again.".into());
            }
            let mut windows = Windows {
                pid: existing.pid,
                hwnd: ptr::null_mut(),
                count: 0,
            };
            if EnumWindows(Some(collect_window), (&raw mut windows) as isize) == 0 {
                return Err(error("Could not find Phoenix's existing window"));
            }
            if windows.count == 0 {
                return Err("Phoenix is starting or shutting down. No second client was started; try the shortcut again shortly.".into());
            }
            if windows.count != 1 || !owned_window(windows.hwnd, existing.pid) {
                return Err("Phoenix's main window could not be identified uniquely. No instance was changed.".into());
            }
            if IsIconic(windows.hwnd) != 0 {
                ShowWindowAsync(windows.hwnd, SW_RESTORE);
            } else if IsWindowVisible(windows.hwnd) == 0 {
                ShowWindowAsync(windows.hwnd, SW_SHOW);
            }
            // User-initiated shortcuts normally have foreground permission. Windows can refuse;
            // request bounded taskbar attention instead of stealing input or showing an error modal.
            if SetForegroundWindow(windows.hwnd) == 0 {
                FlashWindowEx(&FLASHWINFO {
                    cbSize: size_of::<FLASHWINFO>() as u32,
                    hwnd: windows.hwnd,
                    dwFlags: FLASHW_TRAY,
                    uCount: 3,
                    dwTimeout: 0,
                });
            }
            Ok(windows.hwnd)
        }
    }

    fn restart_window(pid: u32) -> Option<HWND> {
        let mut windows = Windows { pid, hwnd: ptr::null_mut(), count: 0 };
        // SAFETY: EnumWindows uses the stack-owned collection only during this call.
        unsafe {
            (EnumWindows(Some(collect_window), (&raw mut windows) as isize) != 0
                && windows.count == 1
                && owned_window(windows.hwnd, pid)
                && IsWindowVisible(windows.hwnd) != 0
                && IsIconic(windows.hwnd) == 0)
                .then_some(windows.hwnd)
        }
    }

    /// This process must have been started by the verified running client.
    fn spawned_by(pid: u32) -> bool {
        // SAFETY: owned snapshot, a correctly sized local entry and no retained pointers.
        unsafe {
            let snapshot = Handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
            if snapshot.0 == INVALID_HANDLE_VALUE {
                return false;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut valid = Process32FirstW(snapshot.0, &raw mut entry) != 0;
            while valid {
                if entry.th32ProcessID == std::process::id() {
                    return pid != 0 && entry.th32ParentProcessID == pid;
                }
                valid = next_process(snapshot.0, &mut entry).unwrap_or(false);
            }
            false
        }
    }

    /// A named event wakes the launcher, but only the direct parent can send a
    /// matching approval on its inherited private pipe. Never wait for new input.
    fn consume_click(pid: u32, expected: &[u8]) -> bool {
        use std::{io::Read, os::windows::io::AsRawHandle};
        use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, PeekNamedPipe};
        if expected.is_empty() || expected.len() > 256 || !spawned_by(pid) {
            return false;
        }
        let mut input = std::io::stdin().lock();
        let pipe = input.as_raw_handle();
        let mut server = 0;
        let mut available = 0;
        // SAFETY: the lock keeps this inherited pipe open, with two local u32 outputs.
        if pipe.is_null() || pipe == INVALID_HANDLE_VALUE || unsafe {
            GetNamedPipeServerProcessId(pipe, &raw mut server) == 0
                || server != pid
                || PeekNamedPipe(pipe, ptr::null_mut(), 0, ptr::null_mut(),
                    &raw mut available, ptr::null_mut()) == 0
                || available as usize != expected.len()
        } {
            return false;
        }
        let mut bytes = [0; 256];
        let frame = &mut bytes[..expected.len()];
        input.read_exact(frame).is_ok() && frame == expected
    }

    #[test]
    fn click_pipe_rejects_other_parents_and_consumed_frames() {
        use std::io::Write;
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        let marker = "EMBERCORD_TEST_CLICK_PIPE_PARENT";
        if let Ok(value) = std::env::var(marker) {
            let pid = value.parse::<u32>().unwrap();
            assert!(!consume_click(std::process::id(), b"approved"));
            assert!(consume_click(pid, b"approved"));
            assert!(!consume_click(pid, b"approved"));
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .env(marker, std::process::id().to_string())
            .arg("click_pipe_rejects_other_parents_and_consumed_frames")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(b"approved").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
    }

    fn acknowledged_exit(
        events: &embercord_core::restart::Signals,
        existing: &Handle,
        ready_ms: u32,
        exit_ms: u32,
        approved_quit: impl FnOnce() -> bool,
    ) -> bool {
        events.ready.signal()
            && events.posted.wait(ready_ms)
            && approved_quit()
            // SAFETY: the live guard refers to the original instance, never a recycled PID.
            && unsafe { WaitForSingleObject(existing.0, exit_ms) } == WAIT_OBJECT_0
    }

    #[test]
    fn restart_wait_requires_both_close_confirmation_and_exit_in_time() {
        use embercord_core::restart::{Request, Signals};
        use windows_sys::Win32::System::Threading::SetEvent;
        for (index, posted, exited) in [(0, false, false), (1, true, false), (2, false, true), (3, true, true)] {
            let request = Request {
                pid: std::process::id(), generation: 100 + index,
                manifest: "a".repeat(64), previous: "b".repeat(64),
            };
            let client = Signals::create(&request).unwrap();
            let launcher = Signals::open(&request).unwrap();
            // An unnamed event models the held process becoming signalled. No app is opened.
            let process = Handle(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) });
            assert!(!process.0.is_null());
            if posted { assert!(client.posted.signal()); }
            if exited { assert_ne!(unsafe { SetEvent(process.0) }, 0); }
            assert_eq!(acknowledged_exit(&launcher, &process, 1, 1, || true), posted && exited);
            assert!(client.ready.wait(0));
            assert!(!client.ready.wait(0));
        }
    }

    /// Only our live, verified parent can complete a restart from the in-client button.
    pub fn wait_for_update_exit(args: Vec<OsString>) -> bool {
        use embercord_core::restart::{EXIT_MS, READY_MS, Request, Signals};
        let [arg] = args.as_slice() else { return false };
        let Some(request) = arg.to_str().and_then(Request::parse) else { return false };
        let Some(events) = Signals::open(&request) else { return false };
        let Ok(installation) = phoenix_installation::resolve_default() else { return false };
        let Ok(root) = launcher_folder(installation.distribution()) else { return false };
        let Ok(Some(existing)) = running(&installation) else { return false };
        if existing.pid != request.pid
            || !request.valid_for(&root, &installation)
            || !matches!(process_alive(existing.process.0), Ok(true))
            || !acknowledged_exit(&events, &existing.process, READY_MS, EXIT_MS, || {
                use std::os::windows::io::BorrowedHandle;
                let Some(hwnd) = restart_window(existing.pid) else { return false };
                if !consume_click(existing.pid, &request.click_frame(hwnd)) {
                    return false;
                }
                // SAFETY: the original, identity-checked process stays held until the exit wait.
                let held = unsafe { BorrowedHandle::borrow_raw(existing.process.0) };
                embercord_core::restart::request_normal_quit(hwnd, existing.pid, held, || {
                    request.valid_for(&root, &installation)
                        && matches!(running(&installation), Ok(Some(only)) if only.pid == existing.pid)
                        && restart_window(existing.pid) == Some(hwnd)
                })
            })
        {
            return false;
        }
        let Ok(_lock) = LaunchLock::acquire() else { return false };
        if !matches!(running(&installation), Ok(None)) || !request.valid_for(&root, &installation) {
            return false;
        }
        // Same-thread recursive acquisition is supported by the ordinary launch mutex.
        launch_with_source(&[], installation, || {
            Ok((root, embercord_core::release_auth::Keyring::production()))
        }).is_ok()
    }

    fn launcher_folder(distribution: Distribution) -> Result<PathBuf, String> {
        let executable = std::env::current_exe().map_err(|error| error.to_string())?;
        let root = executable.parent().ok_or("launcher has no folder")?;
        embercord_core::runtime_selection::resolve_launcher_root(root).map_err(|error| {
            selection_notice(distribution, super::pending_launch::Error::Selection(error))
        })
    }

    pub fn launch(arguments: &[OsString]) -> Result<(), String> {
        let installation = match phoenix_installation::resolve_default() {
            Ok(installation) => installation,
            // Discord is set to another build (Electron, stock or with a mod that patches its
            // files). Embercord stays installed and unchanged and starts again once Discord is
            // back on Phoenix. Until then this shortcut opens Discord exactly as its own would.
            Err(phoenix_installation::Error::WrongDistribution) => return open_selected_discord(),
            Err(error) => return Err(format!("Could not select the official Phoenix installation: {error}. Refresh Discord's installation before starting Embercord.")),
        };
        let distribution = installation.distribution();
        launch_with_source(arguments, installation, || {
            let folder = launcher_folder(distribution)?;
            Ok((folder, embercord_core::release_auth::Keyring::production()))
        })
    }

    /// Test-only local fixture source; never part of the shipped launcher's trust configuration.
    #[cfg(test)]
    fn fixture_installation() -> Result<Installation, String> {
        let local = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unavailable")?;
        let target = PathBuf::from(local).join("DiscordPhoenix/app/Discord.exe");
        phoenix_installation::resolve_explicit(&target).map_err(|error| error.to_string())
    }

    #[cfg(test)]
    pub(super) fn require_fixture_idle() -> Result<(), String> {
        if running(&fixture_installation()?)?.is_some() {
            return Err("Local acceptance requires Phoenix to be fully closed.".into());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn launch_fixture(
        arguments: &[OsString],
        folder: PathBuf,
        keys: embercord_core::release_auth::Keyring,
    ) -> Result<(), String> {
        require_fixture_idle()?;
        // Recheck under the ordinary launch mutex, before activation, forwarding or fixture use.
        // Win32 mutexes permit same-thread recursive acquisition by launch_with_source below.
        let _idle_guard = LaunchLock::acquire()?;
        require_fixture_idle()?;
        launch_with_source(arguments, fixture_installation()?, || Ok((folder, keys)))
    }

    /// Official acceptance only. Staging runs after an idle check under the ordinary mutex;
    /// neither activation/forwarding nor a legacy/adjacent runtime fallback is permitted here.
    #[cfg(test)]
    pub(super) fn launch_official_fixture<T>(
        prepare: impl FnOnce(
            &Installation,
        )
            -> Result<(PathBuf, embercord_core::release_auth::Keyring, T), String>,
    ) -> Result<T, String> {
        if std::env::var("EMBERCORD_RUN_OFFICIAL_UI_ACCEPTANCE").as_deref() != Ok("1")
            || std::env::var("EMBERCORD_OFFICIAL_UI_TRIAL").as_deref() != Ok("1")
        {
            return Err(
                "Official UI acceptance requires both explicit launch and trial opt-ins.".into(),
            );
        }
        let _idle_guard = LaunchLock::acquire()?;
        let installation =
            phoenix_installation::resolve_default().map_err(|error| error.to_string())?;
        if installation.distribution() != Distribution::OfficialPhoenix {
            return Err(
                "Official UI acceptance requires the selected official Phoenix installation."
                    .into(),
            );
        }
        let require_idle = || -> Result<(), String> {
            installation
                .verify_unchanged()
                .map_err(|error| error.to_string())?;
            if running(&installation)?.is_some() {
                return Err("Official UI acceptance requires Phoenix to be fully closed; no client was activated or replaced.".into());
            }
            Ok(())
        };
        require_idle()?;
        let (folder, keys, value) = prepare(&installation)?;
        require_idle()?;
        // Recursive acquisition is supported by Win32 mutexes. Preserve every ordinary launch,
        // retained-version, manifest, compatibility, health and commit check below.
        launch_with_source(&[], installation, || Ok((folder, keys)))?;
        Ok(value)
    }

    fn launch_arguments(
        arguments: &[OsString],
        distribution: Distribution,
    ) -> (bool, Vec<OsString>) {
        if distribution == Distribution::OfficialPhoenix {
            // Old owned shortcuts may retain this flag. Official access must not load a gate or
            // leak the obsolete launcher-only flag to Discord or its native argument handoff.
            return (
                false,
                arguments
                    .iter()
                    .filter(|arg| *arg != "--temporary-sunbird-gate")
                    .cloned()
                    .collect(),
            );
        }
        let temporary_gate = arguments
            .first()
            .is_some_and(|arg| arg == "--temporary-sunbird-gate");
        (
            temporary_gate,
            arguments[usize::from(temporary_gate)..].to_vec(),
        )
    }

    fn require_runtime_policy(
        distribution: Distribution,
        selected_from: SelectedFrom,
    ) -> Result<(), String> {
        if distribution == Distribution::OfficialPhoenix
            && selected_from == SelectedFrom::LegacyAdjacent
        {
            return Err("Official Phoenix requires an authenticated compatible Embercord release. An adjacent unmanifested embercord.dll cannot be used safely; official-client compatibility is not ready in this installation. Run Embercord Setup when a compatible release is available.".into());
        }
        Ok(())
    }

    pub(super) fn selection_notice(
        distribution: Distribution,
        error: super::pending_launch::Error,
    ) -> String {
        use super::pending_launch::Error::Selection;
        use embercord_core::runtime_selection::{Error, Failure};
        match error {
            Selection(Error::NoCompatibleRelease {
                current: Failure::Compatibility,
                previous: None | Some(Failure::Compatibility),
            }) if distribution == Distribution::OfficialPhoenix => {
                "The installed Embercord releases do not support this version of Discord Phoenix.\n\nYou can open Discord on its own. Run Embercord Setup when a compatible release is available.".to_owned()
            }
            Selection(Error::MissingAdjacentRuntime) if distribution == Distribution::OfficialPhoenix =>
                "Official Phoenix requires an authenticated compatible Embercord release. No supported runtime is installed; official-client compatibility is not ready in this installation.".to_owned(),
            Selection(Error::MissingAdjacentRuntime) =>
                "embercord.dll is missing. Run Embercord Setup and choose Repair.".to_owned(),
            Selection(Error::PartialVersionedStore) =>
                "Embercord could not find a complete installation. Open the shortcut created by Setup. If you moved or renamed the Embercord folder, restore it or run Setup and choose Repair.".to_owned(),
            other => format!("{other}. The versioned installation was not bypassed. Run Embercord Setup and choose Repair."),
        }
    }

    fn offer_plain_discord(
        distribution: Distribution,
        error: &super::pending_launch::Error,
    ) -> bool {
        use embercord_core::runtime_selection::{Error, Failure};
        distribution == Distribution::OfficialPhoenix
            && matches!(
                error,
                super::pending_launch::Error::Selection(Error::NoCompatibleRelease {
                    current: Failure::Compatibility,
                    previous: None | Some(Failure::Compatibility),
                })
            )
    }

    fn pause_choice(installation: &Installation, checked: bool) -> Result<Option<bool>, String> {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_YESNO, MB_YESNOCANCEL};
        let version = installation.version().unwrap_or("current");
        let detail = if checked {
            "No compatible signed update could be applied. Your settings are saved.\n\nOpen Discord without Embercord for this session?"
        } else {
            "Your settings are saved. Check for and install a compatible signed Experimental update?\n\nChoose No to open Discord without Embercord, or Cancel to exit."
        };
        let message = format!("Embercord is paused for Discord {version}.\n\n{detail}");
        // SAFETY: the UTF-16 buffers live for the duration of this modal call.
        let choice = unsafe {
            MessageBoxW(
                ptr::null_mut(),
                wide(message).as_ptr(),
                wide("Embercord · Discord update").as_ptr(),
                (if checked { MB_YESNO } else { MB_YESNOCANCEL }) | MB_ICONWARNING,
            )
        };
        if choice == 0 {
            return Err(error("Could not display the Discord update notice"));
        }
        Ok(pause_decision(checked, choice))
    }

    pub(super) fn pause_decision(checked: bool, choice: i32) -> Option<bool> {
        use windows_sys::Win32::UI::WindowsAndMessaging::{IDNO, IDYES};
        match (checked, choice) {
            (false, IDYES) => Some(true),
            (true, IDYES) | (false, IDNO) => Some(false),
            _ => None,
        }
    }
    fn open_plain_discord(installation: &Installation) -> Result<(), String> {
        // The user may leave the prompt open during another host update.
        installation.verify_unchanged().map_err(|e| e.to_string())?;
        if let Some(existing) = running(installation)? {
            activate(&existing)?;
            return Ok(());
        }
        // Direct start of the selected stock client. Do not recurse via a redirected
        // shortcut, pass through a launch URI or create any Embercord startup state.
        std::process::Command::new(installation.runtime_path())
            .current_dir(
                installation
                    .runtime_path()
                    .parent()
                    .ok_or("Discord folder is missing")?,
            )
            .spawn()
            .map_err(|e| format!("Could not open Discord: {e}"))?;
        Ok(())
    }

    #[test]
    fn official_compatibility_notice_keeps_other_failures_distinct() {
        use embercord_core::runtime_selection::{Error, Failure};
        let notice = |current, previous| {
            let failure = super::pending_launch::Error::Selection(Error::NoCompatibleRelease {
                current,
                previous,
            });
            let notice = selection_notice(Distribution::OfficialPhoenix, failure);
            let error = super::pending_launch::Error::Selection(Error::NoCompatibleRelease {
                current,
                previous,
            });
            assert_eq!(
                offer_plain_discord(Distribution::OfficialPhoenix, &error),
                notice.contains("open Discord on its own")
            );
            notice
        };
        for prior in [None, Some(Failure::Compatibility)] {
            let unsupported = notice(Failure::Compatibility, prior);
            assert!(unsupported.contains("open Discord on its own"));
            assert!(unsupported.contains("when a compatible release is available"));
            assert!(!unsupported.contains("Repair"));
        }
        for issue in [
            Failure::Authentication,
            Failure::Integrity,
            Failure::Filesystem,
        ] {
            assert!(notice(issue, None).contains("Repair"));
            assert!(notice(Failure::Compatibility, Some(issue)).contains("Repair"));
        }
    }

    fn exit_notice(code: Option<u32>, otherwise: String) -> String {
        use embercord_core::catalog_activation::{PACKAGE_COLLISION, PACKAGE_COLLISION_EXIT};
        match code {
            Some(PACKAGE_COLLISION_EXIT) => PACKAGE_COLLISION.to_owned(),
            _ => otherwise,
        }
    }

    /// Identifies one untested start: the selected release and the exact Discord executable.
    struct UntestedGuard {
        data_dir: Option<PathBuf>,
        release_id: String,
        phoenix_sha256: String,
    }

    fn untested_guard(
        selection: &embercord_core::runtime_selection::Selection,
    ) -> Option<UntestedGuard> {
        if selection.host_tested() {
            return None;
        }
        Some(UntestedGuard {
            // Without a data folder the guard cannot record starts; begin() then refuses.
            data_dir: embercord_core::data_directory().ok(),
            release_id: selection.release()?.metadata.release_id.clone(),
            phoenix_sha256: selection.phoenix_executable_sha256()?.to_owned(),
        })
    }

    impl UntestedGuard {
        fn encoded(&self) -> String {
            embercord_core::untested_host::encode_key(&self.release_id, &self.phoenix_sha256)
        }

        fn begin(&self) -> embercord_core::untested_host::Decision {
            match &self.data_dir {
                Some(dir) => embercord_core::untested_host::begin(dir, &self.release_id, &self.phoenix_sha256),
                None => embercord_core::untested_host::Decision::PlainDiscord {
                    reason: "Embercord could not find its data folder to record its startup check.".into(),
                    notify: true,
                },
            }
        }

        fn healthy(&self) {
            if let Some(dir) = &self.data_dir {
                let _ = embercord_core::untested_host::healthy(dir, &self.release_id, &self.phoenix_sha256);
            }
        }

        fn failed(&self, reason: &str) -> bool {
            self.data_dir.as_ref().is_none_or(|dir| {
                embercord_core::untested_host::failed(dir, &self.release_id, &self.phoenix_sha256, reason)
                    .unwrap_or(true)
            })
        }

        /// The Embercord child exited before health on an untested host. Record it and open plain
        /// Discord for this session instead of showing an error or trying again.
        fn exited(&self, process: &Handle, target: &Path, what: &str) -> Result<(), String> {
            let mut code = 0;
            let read = unsafe { GetExitCodeProcess(process.0, &mut code) } != 0;
            let reason = if read {
                format!("{what} (exit code 0x{code:X}).")
            } else {
                format!("{what}.")
            };
            let _ = self.failed(&reason);
            open_plain_discord_path(target)
        }
    }

    fn untested_fallback_notice(reason: &str) {
        let message = format!(
            "Embercord could not start on this Discord version, so Discord is opening without it.\n\n{reason}\n\nThis Discord version isn't tested yet. Embercord will try again after Discord or Embercord updates. Your settings are saved."
        );
        // SAFETY: the UTF-16 buffers live for the duration of this modal call.
        unsafe {
            MessageBoxW(
                ptr::null_mut(),
                wide(message).as_ptr(),
                wide("Embercord \u{b7} Discord version not tested").as_ptr(),
                MB_ICONWARNING,
            );
        }
    }

    /// Open whatever Discord build is selected through Discord's own starter. Nothing of
    /// Embercord is loaded, staged or changed.
    fn open_selected_discord() -> Result<(), String> {
        let local = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unavailable")?;
        let starter = phoenix_installation::official_starter(std::path::Path::new(&local))
            .map_err(|error| format!("Discord is not set to Phoenix, and Discord's own starter could not be opened: {error}."))?;
        open_plain_discord_path(&starter)
    }

    /// Start stock Discord directly after an Embercord child already exited.
    fn open_plain_discord_path(target: &Path) -> Result<(), String> {
        std::process::Command::new(target)
            .current_dir(target.parent().ok_or("Discord folder is missing")?)
            .spawn()
            .map_err(|e| format!("Could not open Discord: {e}"))?;
        Ok(())
    }

    fn exited_before_start(process: &Handle, otherwise: String) -> String {
        // Only this launcher's child, after a signalled process wait. A
        // stale status file from another launch must not affect this result.
        let mut code = 0;
        let read = unsafe { GetExitCodeProcess(process.0, &mut code) };
        exit_notice((read != 0).then_some(code), otherwise)
    }

    #[test]
    fn catalog_collision_uses_a_specific_notice_only_for_the_exact_child_exit() {
        use embercord_core::catalog_activation::PACKAGE_COLLISION_EXIT;
        let notice = exit_notice(Some(PACKAGE_COLLISION_EXIT), "fallback".into());
        assert!(notice.contains("same ID"));
        assert!(notice.contains("previous compatible release"));
        for code in [None, Some(0), Some(0xEC03), Some(1)] {
            assert_eq!(exit_notice(code, "fallback".into()), "fallback");
        }
    }

    // The Windows module snapshot has a 260-unit path field, including
    // the terminator. Check before consuming a pending first launch.
    fn check_install_path(folder: &Path) -> Result<(), String> {
        let runtime = folder.join("releases").join("0".repeat(64)).join("embercord.dll");
        if runtime.as_os_str().encode_wide().count() >= 260 {
            return Err("The Embercord installation path is too long for Windows to verify. Use Setup in the default location or a shorter path. Your settings are saved.".into());
        }
        Ok(())
    }

    #[test]
    fn installed_path_reserves_the_terminator_and_counts_utf16() {
        let base = Path::new("C:/").join("Embercord/releases").join("0".repeat(64)).join("embercord.dll");
        let room = 259 - base.as_os_str().encode_wide().count() - 1;
        let folder = |n: usize| Path::new("C:/").join("a".repeat(n)).join("Embercord");
        assert!(check_install_path(&folder(room)).is_ok());
        assert!(check_install_path(&folder(room + 1)).is_err());
        let wide = Path::new("C:/").join(format!("{}🦀", "a".repeat(room - 1))).join("Embercord");
        assert!(check_install_path(&wide).is_err());
        let error = super::pending_launch::Error::Selection(
            embercord_core::runtime_selection::Error::PartialVersionedStore,
        );
        let message = selection_notice(Distribution::OfficialPhoenix, error);
        assert!(message.contains("renamed") && !message.contains("PartialVersionedStore"));
    }

    fn launch_with_source(
        arguments: &[OsString],
        installation: Installation,
        source: impl FnOnce() -> Result<(PathBuf, embercord_core::release_auth::Keyring), String>,
    ) -> Result<(), String> {
        let local = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unavailable")?;
        let target = installation.runtime_path().to_path_buf();
        let distribution = installation.distribution();
        let (temporary_gate, client_args) = launch_arguments(arguments, distribution);
        let _launch_lock = LaunchLock::acquire()?;
        installation
            .verify_unchanged()
            .map_err(|error| error.to_string())?;
        if let Some(existing) = running(&installation)? {
            let hwnd = activate(&existing)?;
            if !client_args.is_empty() {
                super::instance_ipc::forward(
                    &target,
                    installation.data_root(),
                    existing.pid,
                    &client_args,
                    || unsafe {
                        WaitForSingleObject(existing.process.0, 0) == WAIT_TIMEOUT
                            && owned_window(hwnd, existing.pid)
                    },
                )?;
            }
            return Ok(());
        }
        let (folder, keys) = source()?;
        if distribution == Distribution::OfficialPhoenix && folder.join("active-release.json").exists() {
            check_install_path(&folder)?;
        }
        let support = bootstrap_support();
        let selected = match super::pending_launch::select(&folder, &target, &keys, &support) {
            Ok(selected) => selected,
            Err(error) if keys.is_configured() && offer_plain_discord(distribution, &error) => {
                let automatic = super::compatibility_update::automatic();
                if !automatic {
                    match pause_choice(&installation, false)? {
                        None => return Ok(()),
                        Some(false) => return open_plain_discord(&installation),
                        Some(true) => {}
                    }
                }
                installation.verify_unchanged().map_err(|e| e.to_string())?;
                if let Some(existing) = running(&installation)? {
                    activate(&existing)?;
                    return Ok(());
                }
                if !super::compatibility_update::stage(&folder, &installation, automatic) {
                    return if pause_choice(&installation, true)? == Some(false) {
                        open_plain_discord(&installation)
                    } else {
                        Ok(())
                    };
                }
                installation.verify_unchanged().map_err(|e| e.to_string())?;
                if let Some(existing) = running(&installation)? {
                    activate(&existing)?;
                    return Ok(());
                }
                // One normal selection after staging. Never recursively launch or retry.
                super::pending_launch::select(&folder, &target, &keys, &support)
                    .map_err(|error| selection_notice(distribution, error))?
            }
            Err(error) => return Err(selection_notice(distribution, error)),
        };
        let selection = selected.selection;
        require_runtime_policy(distribution, selection.selected_from())?;
        let health_token = selected.health;
        // A Discord build the signed release does not list is allowed. Arm the crash-loop guard:
        // each untested start must reach startup health, or later starts open plain Discord.
        let untested = untested_guard(&selection);
        if let Some(guard) = &untested
            && let embercord_core::untested_host::Decision::PlainDiscord { reason, notify } =
                guard.begin()
        {
            drop(selection);
            if notify {
                untested_fallback_notice(&reason);
            }
            return open_plain_discord(&installation);
        }
        let commit_event = health_token
            .as_ref()
            .map(super::child_commit::ChildCommit::new)
            .transpose()
            .map_err(|_| "Could not prepare pending runtime commit handoff.".to_owned())?;
        // An unacknowledged offer survives setup/launch failure. A later launch first establishes
        // no running client, then recovers it; never roll back beneath an unconfirmed live child.
        let mut health_event = (health_token.is_some() || untested.is_some())
            .then(super::child_health::ChildHealth::new)
            .transpose()
            .map_err(|_| "Could not prepare pending runtime health handoff.".to_owned())?;
        let versioned = selection.release().is_some();
        let runtime = selection.runtime_path().to_path_buf();
        if let embercord_core::runtime_selection::SelectedFrom::Previous { current_failure } =
            selection.selected_from()
        {
            unsafe {
                MessageBoxW(ptr::null_mut(), wide(format!(
                "The active Embercord release failed {current_failure:?} verification. Starting the previous authenticated compatible release. Run Embercord Setup and choose Repair."
            )).as_ptr(), wide("Embercord runtime recovery").as_ptr(), MB_ICONWARNING);
            }
        }
        let mut dlls = Vec::new();
        if temporary_gate {
            let gate = PathBuf::from(&local).join("Sunbird/phoenix.dll");
            if !gate.is_file() {
                return Err("The optional temporary Sunbird gate DLL is not installed.".into());
            }
            dlls.push(gate);
        }
        dlls.push(runtime);
        let mut command = quote(&target.as_os_str().encode_wide().collect::<Vec<_>>());
        for arg in client_args {
            let arg: Vec<u16> = arg.encode_wide().collect();
            if arg.contains(&0) {
                return Err("An argument contains a NUL character.".into());
            }
            command.push(32);
            command.extend(quote(&arg));
        }
        command.push(0);
        let directory = wide(target.parent().ok_or("Phoenix has no application folder")?);
        let environment = super::child_environment::for_child(
            &support,
            temporary_gate,
            health_event.as_ref().map(|event| event.descriptor_handle()),
            commit_event.as_ref().map(|event| event.encoded()),
            untested.as_ref().map(UntestedGuard::encoded).as_deref(),
        )
        .map_err(|_| "Could not prepare the child environment.".to_owned())?;
        installation
            .verify_unchanged()
            .map_err(|error| format!("Phoenix installation changed before launch: {error}"))?;
        unsafe {
            let mut startup: STARTUPINFOEXW = std::mem::zeroed();
            let inherit_health = health_event.is_some();
            startup.StartupInfo.cb = if inherit_health {
                size_of::<STARTUPINFOEXW>()
            } else {
                size_of::<STARTUPINFOW>()
            } as u32;
            startup.lpAttributeList = health_event
                .as_ref()
                .map_or(ptr::null_mut(), |event| event.attributes());
            let mut info: PROCESS_INFORMATION = std::mem::zeroed();
            if CreateProcessW(
                wide(&target).as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                i32::from(inherit_health),
                CREATE_SUSPENDED
                    | CREATE_UNICODE_ENVIRONMENT
                    | if inherit_health {
                        EXTENDED_STARTUPINFO_PRESENT
                    } else {
                        0
                    },
                environment.as_ptr().cast(),
                directory.as_ptr(),
                &startup.StartupInfo,
                &raw mut info,
            ) == 0
            {
                return Err(error("Could not start Phoenix"));
            }
            if let Some(event) = &mut health_event {
                event.created(); // Child now owns the only inherited signalling capability.
            }
            let process = Handle(info.hProcess);
            let thread = Handle(info.hThread);
            let mut completion = None;
            let inject = || -> Result<(), String> {
                let module = GetModuleHandleW(wide("kernel32.dll").as_ptr());
                let address = GetProcAddress(module, c"LoadLibraryW".as_ptr().cast())
                    .ok_or("LoadLibraryW is unavailable")?;
                for dll in dlls {
                    let path = wide(&dll);
                    let size = path.len() * size_of::<u16>();
                    let remote = VirtualAllocEx(
                        process.0,
                        ptr::null(),
                        size,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_READWRITE,
                    );
                    if remote.is_null() {
                        return Err(error("Could not allocate the runtime path"));
                    }
                    let mut written = 0;
                    if WriteProcessMemory(
                        process.0,
                        remote,
                        path.as_ptr().cast::<c_void>(),
                        size,
                        &raw mut written,
                    ) == 0
                        || written != size
                    {
                        return Err(error("Could not write the runtime path"));
                    }
                    let callback = std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        unsafe extern "system" fn(usize),
                    >(address);
                    if QueueUserAPC(Some(callback), thread.0, remote as usize) == 0 {
                        return Err(error("Could not schedule the runtime loader"));
                    }
                }
                if versioned {
                    let event = Handle(CreateEventW(ptr::null(), 1, 0, ptr::null()));
                    if event.0.is_null() {
                        return Err(error("Could not create the runtime completion event"));
                    }
                    let mut child_event = ptr::null_mut();
                    if DuplicateHandle(
                        GetCurrentProcess(),
                        event.0,
                        process.0,
                        &raw mut child_event,
                        0,
                        0,
                        DUPLICATE_SAME_ACCESS,
                    ) == 0
                    {
                        return Err(error("Could not transfer the runtime completion event"));
                    }
                    // APCs execute in queue order on this same suspended main thread. Signal only
                    // after both existing LoadLibraryW calls return, then close the child's event.
                    // No executable stub, helper thread, profile write or health acknowledgement.
                    for name in [c"SetEvent", c"CloseHandle"] {
                        let function = GetProcAddress(module, name.as_ptr().cast())
                            .ok_or("The runtime completion function is unavailable")?;
                        let callback = std::mem::transmute::<
                            unsafe extern "system" fn() -> isize,
                            unsafe extern "system" fn(usize),
                        >(function);
                        if QueueUserAPC(Some(callback), thread.0, child_event as usize) == 0 {
                            return Err(error("Could not schedule runtime completion"));
                        }
                    }
                    completion = Some(event);
                }
                Ok(())
            };
            if let Err(err) = inject() {
                // This process was created suspended by this launcher and has never run application code.
                TerminateProcess(process.0, 1);
                return Err(err);
            }
            let deadline = Instant::now() + Duration::from_secs(60);
            if ResumeThread(thread.0) == u32::MAX {
                TerminateProcess(process.0, 1);
                return Err(error("Could not resume Phoenix"));
            }
            // Exact executable identity remains guarded by runtime selection while startup is
            // checked. Public launcher metadata is no longer needed once this child is resumed.
            drop(installation);
            if let Some(completion) = completion {
                let handles = [completion.0, process.0];
                let waited = startup_remaining_ms(deadline).map_or(WAIT_TIMEOUT, |timeout| {
                    WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout)
                });
                match waited {
                    WAIT_OBJECT_0 => {}
                    WAIT_TIMEOUT => return Err("Runtime loading was not confirmed within 60 seconds. Phoenix may still be starting; it was left running.".into()),
                    value if value == WAIT_OBJECT_0 + 1 => {
                        if health_token.is_some() {
                            drop(selection);
                            super::pending_launch::recover(&folder, &keys)
                                .map_err(|error| format!("Phoenix exited and pending recovery failed: {error}"))?;
                        }
                        if let Some(guard) = &untested {
                            return guard.exited(&process, &target, "Discord closed while Embercord was loading");
                        }
                        return Err(exited_before_start(
                            &process,
                            "Phoenix exited before runtime loading completed.".into(),
                        ));
                    }
                    _ => return Err(error("Could not confirm runtime loading; Phoenix was left running")),
                }
                let mapped = loaded_runtime(info.dwProcessId, selection.runtime_path(), deadline);
                if !matches!(mapped, Ok(true)) {
                    let exited = WaitForSingleObject(process.0, 0) == WAIT_OBJECT_0;
                    if health_token.is_some() && exited {
                        drop(selection);
                        super::pending_launch::recover(&folder, &keys).map_err(|error| {
                            format!("Phoenix exited and pending recovery failed: {error}")
                        })?;
                    }
                    if exited && let Some(guard) = &untested {
                        return guard.exited(&process, &target, "Discord closed while Embercord was loading");
                    }
                    let message = mapped.err().unwrap_or_else(|| "The authenticated selected runtime was not mapped after its loader returned. Phoenix was left running if still active.".into());
                    return Err(if exited {
                        exited_before_start(&process, message)
                    } else {
                        message
                    });
                }
            }
            if let Some(event) = &health_event {
                let handles = [event.wait_handle(), process.0];
                let waited = startup_remaining_ms(deadline).map_or(WAIT_TIMEOUT, |timeout| {
                    WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout)
                });
                let exited = match waited {
                    WAIT_OBJECT_0 => match WaitForSingleObject(process.0, 0) {
                        WAIT_TIMEOUT => false,
                        WAIT_OBJECT_0 => true,
                        _ => return Err(error("Could not verify the healthy child process; pending state was kept")),
                    },
                    value if value == WAIT_OBJECT_0 + 1 => true,
                    WAIT_TIMEOUT if health_token.is_none() && untested.is_some() => {
                        // Discord may only be slow or start hidden; leave it running. The start
                        // stays pending: the runtime settles it once health is reached, and an
                        // unsettled start counts as a failure next time (crash, hang, kill).
                        return Ok(());
                    }
                    WAIT_TIMEOUT => return Err("Pending runtime health was not confirmed within the startup deadline. Phoenix was left running and the update remains pending.".into()),
                    _ => return Err(error("Could not confirm pending runtime health; Phoenix was left running")),
                };
                if exited && health_token.is_none() {
                    if let Some(guard) = &untested {
                        drop(selection);
                        return guard.exited(&process, &target, "Discord closed before Embercord finished starting");
                    }
                }
                if exited {
                    drop(selection);
                    super::pending_launch::recover(&folder, &keys).map_err(|error| {
                        format!("Phoenix exited and pending recovery failed: {error}")
                    })?;
                    if let Some(guard) = &untested {
                        return guard.exited(&process, &target, "Discord closed before Embercord finished starting");
                    }
                    return Err(exited_before_start(
                        &process,
                        "Phoenix exited before pending runtime health was confirmed. The pending transaction was recovered.".into(),
                    ));
                }
            }
        }
        // Successful versioned startup keeps guards through loader/path proof. Pending releases
        // additionally require the exact child's health event before releasing the shared lock.
        drop(selection);
        if let Some(guard) = &untested {
            // Health was confirmed for this exact child; reset the untested failure count.
            guard.healthy();
        }
        if let Some(token) = health_token {
            let mut store =
                embercord_core::release_store::ReleaseStore::open(&folder).map_err(|error| {
                    format!(
                        "Runtime initialized, but update health could not be committed: {error}"
                    )
                })?;
            store.acknowledge_health(&keys, token).map_err(|error| {
                format!("Runtime initialized, but update health could not be committed: {error}")
            })?;
            // The child may read settled state only after the writer guard has been released.
            drop(store);
            if let Some(event) = &commit_event {
                event.signal().map_err(|_| {
                    "Update health was committed, but the child could not be notified.".to_owned()
                })?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::quote;
    fn q(value: &str) -> String {
        String::from_utf16(&quote(&value.encode_utf16().collect::<Vec<_>>())).unwrap()
    }
    #[test]
    fn import_cannot_undo_a_concurrent_badge_opt_out() {
        use embercord_core::{Profile, backups};
        use std::{fs, time::SystemTime};

        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "embercord-privacy-import-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("profile.json");
        let source = root.join("older.json");
        fs::write(&source, br#"{"plugins":{"NoTrack":{"enabled":true}}}"#).unwrap();

        let stale = Profile::load(&path).unwrap();
        let mut opted_out = stale.clone();
        opted_out
            .preference_or_insert("NoTrack", true)
            .settings
            .insert("allowBadgeTracking".into(), false.into());
        opted_out.save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let result = super::merge_vencord_profile(stale, &source, &path);
        let after = fs::read(&path).unwrap();
        fs::remove_dir_all(&root).unwrap();

        assert!(result.as_ref().is_err_and(backups::profile_changed));
        assert_eq!(after, before);
    }

    #[test]
    fn windows_arguments_keep_spaces_quotes_and_trailing_slashes() {
        assert_eq!(q(""), "\"\"");
        assert_eq!(q("plain"), "\"plain\"");
        assert_eq!(q("a b"), "\"a b\"");
        assert_eq!(q("a\"b"), "\"a\\\"b\"");
        assert_eq!(q("C:\\a b\\"), "\"C:\\a b\\\\\"");
    }
}
