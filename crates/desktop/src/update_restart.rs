//! Only an explicit click may hand off the staged release. Send that approval
//! directly to our verified launcher. Neither a CLI flag nor an event is consent.
use crate::{update_task::ActiveUpdateScope, update_ui};
use embercord_core::{
    bootstrap_install, phoenix_installation,
    release_store::ReleaseRef,
    restart::{self, EXIT_MS, READY_MS, Request, Signals},
    runtime_selection,
};
use std::{
    fs::File,
    io::Write,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle, process::CommandExt},
    process::{Command, Stdio},
    ptr,
    sync::{
        Mutex, Once, PoisonError,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};
use windows_sys::Win32::{
    Foundation::{HWND, WAIT_TIMEOUT},
    System::Threading::{CREATE_NO_WINDOW, WaitForSingleObject},
    UI::WindowsAndMessaging::{
        EnumWindows, GW_OWNER, GetClassNameW, GetWindow, GetWindowThreadProcessId, IsIconic,
        IsWindowVisible,
    },
};

/// The launcher hash this process may hand a restart to: captured from the launcher, then
/// replaced only after a signed in-app launcher update succeeded.
static LAUNCHER: Mutex<Option<String>> = Mutex::new(None);
static CAPTURED: Once = Once::new();
const IDLE: u8 = 0;
const REQUESTED: u8 = 1;
const FAILED: u8 = 2;
static JOB: AtomicU8 = AtomicU8::new(IDLE);
static RELAUNCH_FAILED: AtomicBool = AtomicBool::new(false);
/// A relaunch result the cached Settings page has not been told about yet.
static RELAUNCH_UNSEEN: AtomicBool = AtomicBool::new(false);
/// Poll the launcher's ready signal in slices so an early exit fails at once.
const READY_SLICE_MS: u32 = 200;

fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn capture() {
    CAPTURED.call_once(|| {
        *LAUNCHER.lock().unwrap_or_else(PoisonError::into_inner) = std::env::var(restart::LAUNCHER)
            .ok()
            .filter(|s| valid_digest(s));
    });
}

/// The signed launcher with this hash replaced the one this process was started by.
pub(crate) fn launcher_replaced(sha256: &str) {
    if valid_digest(sha256) {
        *LAUNCHER.lock().unwrap_or_else(PoisonError::into_inner) = Some(sha256.to_owned());
    }
}

pub fn take_failure() -> bool {
    JOB.compare_exchange(FAILED, IDLE, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

pub fn start(release: ReleaseRef, generation: u64, scope: ActiveUpdateScope) -> bool {
    if JOB
        .compare_exchange(IDLE, REQUESTED, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    let started = std::thread::Builder::new()
        .name("Embercord restart".into())
        .spawn(move || {
            // A successful restart exits this process. Returning here means Discord
            // stayed open, so release the request and expose manual instructions.
            let _ = std::panic::catch_unwind(|| run(&release, generation, &scope));
            JOB.store(FAILED, Ordering::Release);
            crate::refresh::redraw();
        });
    if started.is_err() {
        JOB.store(IDLE, Ordering::Release);
    }
    started.is_ok()
}

/// One click on a settings restart banner: reopen the active release through the same
/// verified launcher handoff. The launcher refuses it while an update is staged or pending.
pub fn relaunch() -> bool {
    if JOB
        .compare_exchange(IDLE, REQUESTED, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    RELAUNCH_FAILED.store(false, Ordering::Release);
    let started = std::thread::Builder::new()
        .name("Embercord restart".into())
        .spawn(|| {
            // A successful restart exits this process. Returning here means Discord stayed open.
            let _ = std::panic::catch_unwind(run_relaunch);
            RELAUNCH_FAILED.store(true, Ordering::Release);
            JOB.store(IDLE, Ordering::Release);
            // Like the update restart, the UI queue drain repaints the owning Settings view.
            RELAUNCH_UNSEEN.store(true, Ordering::Release);
            crate::refresh::redraw();
        });
    if started.is_err() {
        JOB.store(IDLE, Ordering::Release);
        RELAUNCH_FAILED.store(true, Ordering::Release);
        RELAUNCH_UNSEEN.store(true, Ordering::Release);
    }
    started.is_ok()
}

/// The UI queue drain notifies the cached Settings page until it has repainted.
pub fn relaunch_result_unseen() -> bool {
    RELAUNCH_UNSEEN.load(Ordering::Acquire)
}

/// A Settings render already shows the current result.
pub fn relaunch_result_shown() {
    RELAUNCH_UNSEEN.store(false, Ordering::Release);
}

/// Either kind of restart is waiting for the launcher.
pub fn in_progress() -> bool {
    JOB.load(Ordering::Acquire) == REQUESTED
}

/// The last settings restart left Discord open.
pub fn relaunch_failed() -> bool {
    RELAUNCH_FAILED.load(Ordering::Acquire)
}

fn run_relaunch() -> Option<()> {
    let keys = embercord_core::release_update::production_source()?.keys;
    let window = sole_window()?;
    let module = crate::update_host::runtime_module_path().ok()?;
    let (root, previous) = runtime_selection::versioned_runtime_location(&module).ok()?;
    let request = restart::relaunch_request(root, keys, previous)?;
    handoff(root, &request, window, || true)
}

fn run(release: &ReleaseRef, generation: u64, scope: &ActiveUpdateScope) -> Option<()> {
    let authorized = || update_ui::restart_authorized(release, generation, scope);
    if !authorized() {
        return None;
    }
    let window = sole_window()?;
    let module = crate::update_host::runtime_module_path().ok()?;
    let (root, previous) = runtime_selection::versioned_runtime_location(&module).ok()?;
    if root != scope.release_root() {
        return None;
    }
    let request = Request {
        pid: std::process::id(),
        generation,
        manifest: release.manifest_sha256.clone(),
        previous: previous.to_owned(),
    };
    handoff(root, &request, window, authorized)
}

fn handoff(
    root: &std::path::Path,
    request: &Request,
    window: HWND,
    authorized: impl Fn() -> bool,
) -> Option<()> {
    let expected = LAUNCHER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()?;
    let launcher = root.join("Embercord.exe");
    // Disallow replacement from the first check until the waiting launcher has started.
    let locked = File::options()
        .read(true)
        .share_mode(1)
        .open(&launcher)
        .ok()?;
    if restart::digest(&locked).ok()? != expected
        || !bootstrap_install::verify_bootstrap(root).ok()?.is_empty()
    {
        return None;
    }
    let installation = phoenix_installation::resolve_default().ok()?;
    if installation.runtime_path().canonicalize().ok()?
        != std::env::current_exe().ok()?.canonicalize().ok()?
    {
        return None;
    }
    let signals = Signals::create(request)?;
    let mut child = Command::new(&launcher)
        .current_dir(root)
        .stdin(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .arg(restart::FLAG)
        .arg(request.encode())
        .spawn()
        .ok()?;
    drop(locked);
    // An older launcher can exit without ever signalling ready. Fail as soon as it has gone.
    let ready = wait_ready(
        |slice| signals.ready.wait(slice),
        || !matches!(child.try_wait(), Ok(None)),
        READY_MS,
        READY_SLICE_MS,
    );
    if !ready
        || child.try_wait().ok()?.is_some()
        || !request.valid_for(root, &installation)
        || sole_window()? != window
        || !authorized()
        || child.try_wait().ok()?.is_some()
    {
        return None;
    }
    let mut pipe = child.stdin.take()?;
    if !post_once(
        || own_visible_window(window) && authorized(),
        || pipe.write_all(&request.click_frame(window)).is_ok(),
        || signals.posted.signal(),
    ) {
        return None;
    }
    // Keep the private pipe open while the launcher checks its origin and
    // consumes the approval. If Discord stays open, the worker
    // reports the failure and the launcher times out without starting Discord.
    let _timeout =
        unsafe { WaitForSingleObject(child.as_raw_handle(), EXIT_MS + 2_000) } == WAIT_TIMEOUT;
    drop(pipe);
    None
}

/// Wait up to `total` ms for `ready`, in `slice` ms steps, giving up once `exited`.
fn wait_ready(
    mut ready: impl FnMut(u32) -> bool,
    mut exited: impl FnMut() -> bool,
    total: u32,
    slice: u32,
) -> bool {
    let slice = slice.max(1);
    let mut waited = 0u32;
    loop {
        let step = slice.min(total.saturating_sub(waited));
        if ready(step) {
            return true;
        }
        waited = waited.saturating_add(step);
        if waited >= total || exited() {
            return false;
        }
    }
}

fn post_once(
    eligible: impl FnOnce() -> bool,
    post: impl FnOnce() -> bool,
    confirm: impl FnOnce() -> bool,
) -> bool {
    eligible() && post() && confirm()
}

fn own_visible_window(hwnd: HWND) -> bool {
    let mut pid = 0;
    let mut name = [0; 32];
    // SAFETY: all buffers are scoped to this call. Recheck ownership before delivery.
    unsafe {
        GetWindowThreadProcessId(hwnd, &raw mut pid) != 0
            && pid == std::process::id()
            && IsWindowVisible(hwnd) != 0
            && IsIconic(hwnd) == 0
            && GetWindow(hwnd, GW_OWNER).is_null()
            && {
                let n = GetClassNameW(hwnd, name.as_mut_ptr(), name.len() as i32);
                n > 0
                    && name[..n as usize]
                        .iter()
                        .copied()
                        .eq("Zed::Window".encode_utf16())
            }
    }
}

fn sole_window() -> Option<HWND> {
    unsafe extern "system" fn collect(hwnd: HWND, data: isize) -> i32 {
        if own_visible_window(hwnd) {
            // SAFETY: EnumWindows runs synchronously on the calling thread.
            let found = unsafe { &mut *(data as *mut HWND) };
            if !found.is_null() {
                return 0;
            }
            *found = hwnd;
        }
        1
    }
    let mut found: HWND = ptr::null_mut();
    let ok = unsafe { EnumWindows(Some(collect), (&raw mut found) as isize) };
    (ok != 0 && !found.is_null()).then_some(found)
}

#[test]
fn no_restart_signal_when_window_changes_or_click_delivery_fails() {
    use std::cell::Cell;
    for failed in 0..=3 {
        let calls = Cell::new(0);
        let step = || {
            let at = calls.get();
            calls.set(at + 1);
            at != failed
        };
        assert_eq!(post_once(step, step, step), failed == 3);
        assert_eq!(calls.get(), (failed + 1).min(3));
    }
}

#[test]
fn ready_wait_stops_when_the_launcher_exits_first() {
    use std::cell::Cell;
    let waited = Cell::new(0u32);
    let ready = |ms: u32| {
        waited.set(waited.get() + ms);
        false
    };
    // Exits after the second slice: no more waiting.
    let checks = Cell::new(0);
    let exited = || {
        checks.set(checks.get() + 1);
        checks.get() >= 2
    };
    assert!(!wait_ready(ready, exited, READY_MS, READY_SLICE_MS));
    assert_eq!(waited.get(), 2 * READY_SLICE_MS);

    // Never exits and never ready: the full bound, never more.
    waited.set(0);
    assert!(!wait_ready(ready, || false, 1_000, 300));
    assert_eq!(waited.get(), 1_000);

    // Ready in the third slice wins even if the launcher has exited since.
    let calls = Cell::new(0);
    let ready = |_| {
        calls.set(calls.get() + 1);
        calls.get() == 3
    };
    assert!(wait_ready(ready, || false, READY_MS, READY_SLICE_MS));
    assert_eq!(calls.get(), 3);
}
