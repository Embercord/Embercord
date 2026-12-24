//! Shared native Windows input events. No polling, keyboard logs or user text capture.
use serde::{Deserialize, Serialize};
use crate::input_locators::{self, MouseLayout};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::image::Image;
use std::{
    cell::Cell,
    ffi::c_void,
    sync::{Mutex, OnceLock, PoisonError},
};
#[cfg(target_arch="x86_64")]
#[path = "input_primary.rs"]
pub(crate) mod primary;
#[path = "input_motion.rs"]
pub(crate) mod motion;
#[cfg(target_arch = "x86_64")]
#[path = "input_paint.rs"]
pub(crate) mod paint;
#[path = "input_mouse_down_locators.rs"]
mod mouse_down_owned_locators;

pub(crate) fn verify_owned_hover(
    scan: &ReferenceScan<'_, '_>,
    base: &phoenix_sigs::desktop::Gpui,
    div: &phoenix_sigs::desktop::DivLayout,
    dismiss: phoenix_sigs::desktop::Dismiss,
) -> Result<(), String> {
    motion::prepare(scan)?;
    if motion::MOTION == dismiss.mouse_down_listeners
        || motion::MOTION + 24 > div.interactivity_size
        || div.interactivity != 8
        || div.size != 0x88
    {
        return Err("The native move vector does not fit the reply Div".into());
    }
    mouse_down_owned_locators::locate(scan, base, div, dismiss)?;
    Ok(())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    BackspaceDown,
    BackspaceUp,
    FocusLost,
}
pub type Observer = fn(Event);
#[derive(Clone, Copy)]
struct Subscription {
    id: &'static str,
    generation: u64,
    enabled: fn() -> bool,
    observer: Observer,
}
struct Consumers {
    slots: [Option<Subscription>; 32],
    generation: u64,
}
static OBSERVERS: Mutex<Consumers> = Mutex::new(Consumers {
    slots: [None; 32],
    generation: 0,
});
static MOUSE: OnceLock<MouseLayout> = OnceLock::new();
#[cfg(target_arch = "x86_64")]
static POINTER: OnceLock<fn(WindowPointer)> = OnceLock::new();
thread_local! {static HOOK:Cell<(isize,isize)>=const{Cell::new((0,0))};}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MouseDown {
    pub count: u32,
    pub primary: bool,
    pub ctrl: bool,
    pub shift: bool,
}
/// A completed primary mouse click emitted by native GPUI after its cancellation rules.
/// This distinct type prevents message subscribers from accepting mouse-down previews.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletedClick {
    pub count: u32,
    pub ctrl: bool,
    pub shift: bool,
}
#[repr(C)]
struct WindowMessage {
    lparam: isize,
    wparam: usize,
    message: u32,
    window: isize,
}
#[repr(C)]
struct QueuedMessage {
    window: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    point: [i32; 2],
    private: u32,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
}
#[link(name = "user32")]
unsafe extern "system" {
    fn SetWindowsHookExW(
        kind: i32,
        callback: unsafe extern "system" fn(i32, usize, isize) -> isize,
        module: isize,
        thread: u32,
    ) -> isize;
    fn UnhookWindowsHookEx(hook: isize) -> i32;
    fn CallNextHookEx(hook: isize, code: i32, wparam: usize, lparam: isize) -> isize;
    fn GetAncestor(window: isize, flags: u32) -> isize;
    fn GetForegroundWindow() -> isize;
    #[cfg(target_arch = "x86_64")]
    fn GetKeyState(key: i32) -> i16;
    fn GetClientRect(window: isize, rect: *mut [i32; 4]) -> i32;
    fn GetDpiForWindow(window: isize) -> u32;
    fn GetClassNameW(window: isize, name: *mut u16, capacity: i32) -> i32;
    fn GetWindowThreadProcessId(window: isize, process: *mut u32) -> u32;
    #[cfg(target_arch = "x86_64")]
    fn GetCapture() -> isize;
    #[cfg(target_arch = "x86_64")]
    fn ScreenToClient(window: isize, point: *mut [i32; 2]) -> i32;
    #[cfg(target_arch = "x86_64")]
    fn SystemParametersInfoW(action: u32, param: u32, value: *mut u32, flags: u32) -> i32;
    #[cfg(target_arch = "x86_64")]
    fn GetWindowLongPtrW(window: isize, index: i32) -> isize;
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    mouse: MouseLayout,
}
impl Prepared {
    pub fn mouse(&self) -> MouseLayout {
        self.mouse
    }
}
pub fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    prepare_scanned(&ReferenceScan::legacy(image))
}
pub fn prepare_scanned(image: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    Ok(Prepared {
        mouse: input_locators::mouse_scanned(image)?,
    })
}
pub fn install(image: &Image<'_>) -> Result<(), String> {
    attach_prepared(prepare(image)?)
}
pub fn attach_prepared(prepared: Prepared) -> Result<(), String> {
    let _ = MOUSE.set(prepared.mouse);
    Ok(())
}
pub fn subscribe(
    id: &'static str,
    enabled: fn() -> bool,
    observer: Observer,
) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 || id.trim() != id || id.chars().any(char::is_control) {
        return Err("invalid input consumer ID".into());
    }
    let mut consumers = OBSERVERS.lock().unwrap_or_else(PoisonError::into_inner);
    let slot = consumers
        .slots
        .iter()
        .position(|slot| slot.is_some_and(|entry| entry.id == id))
        .or_else(|| consumers.slots.iter().position(Option::is_none))
        .ok_or("input consumer limit reached")?;
    let generation = consumers
        .generation
        .checked_add(1)
        .ok_or("input consumer generation exhausted")?;
    consumers.generation = generation;
    consumers.slots[slot] = Some(Subscription {
        id,
        generation,
        enabled,
        observer,
    });
    drop(consumers);
    reconcile_if_attached();
    crate::refresh::redraw();
    Ok(())
}
pub fn unsubscribe(id: &str) -> bool {
    let mut consumers = OBSERVERS.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(slot) = consumers
        .slots
        .iter_mut()
        .find(|slot| slot.is_some_and(|entry| entry.id == id))
    else {
        return false;
    };
    *slot = None;
    drop(consumers);
    // A cross-thread removal requests a native frame; that owning thread reconciles its TLS
    // handles at render or its next hook callback. Never unhook another thread's handles here.
    reconcile_if_attached();
    crate::refresh::redraw();
    true
}
fn reconcile_if_attached() {
    if HOOK.with(|slot| slot.get() != (0, 0)) {
        let _ = reconcile_current_thread();
    }
}
fn detach_current_thread() -> bool {
    HOOK.with(|slot| {
        let (mut focus, mut keys) = slot.get();
        // SAFETY: these handles belong to this thread's shared bus. Keep failed removals for a
        // later retry; an already-running native callback still forwards its original arguments.
        unsafe {
            if focus != 0 && UnhookWindowsHookEx(focus) != 0 {
                focus = 0;
            }
            if keys != 0 && UnhookWindowsHookEx(keys) != 0 {
                keys = 0;
            }
        }
        slot.set((focus, keys));
        focus == 0 && keys == 0
    })
}
/// Reconcile only on the native GPUI thread established by the caller's live render/callback.
/// Consumers own their key state; attaching/removing this bus never samples or synthesizes it.
pub fn reconcile_current_thread() -> bool {
    let has_consumers = OBSERVERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .slots
        .iter()
        .any(Option::is_some);
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let has_consumers = has_consumers
        || crate::message_logger_rows::window_probe_requested()
        || crate::message_logger_rows::menu_open();
    #[cfg(all(windows, target_arch = "x86_64"))]
    let has_consumers = has_consumers
        || crate::modal::alert_active()
        || crate::gpui::notification_log_panel::has_log_window()
        || crate::plugin_settings::zoom_keyboard::is_open()
        || image_zoom_observer().is_some();
    if !has_consumers {
        return detach_current_thread();
    }
    HOOK.with(|slot| {
        let (focus, keys) = slot.get();
        if focus != 0 && keys != 0 {
            return true;
        }
        if (focus != 0 || keys != 0) && !detach_current_thread() {
            return false;
        }
        // SAFETY: thread-local hooks in this process need no remote DLL/module injection.
        unsafe {
            let thread = GetCurrentThreadId();
            let focus = SetWindowsHookExW(4, window_message, 0, thread);
            if focus == 0 {
                return false;
            }
            slot.set((focus, 0));
            let keys = SetWindowsHookExW(3, queued_message, 0, thread);
            if keys == 0 {
                let _ = detach_current_thread();
                return false;
            }
            slot.set((focus, keys));
            true
        }
    })
}
#[cfg(target_arch = "x86_64")]
pub(crate) fn window_probe_attached() -> bool {
    HOOK.with(|slot| {
        let (sent, queued) = slot.get();
        sent != 0 && queued != 0
    })
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Default, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CaptureOwner {
    #[default]
    None,
    PhoenixWindow,
    OtherWindow,
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn fixture_capture_owner() -> CaptureOwner {
    // SAFETY: this diagnostic runs on the input thread. The HWND stays local.
    let window = unsafe { GetCapture() };
    if window == 0 {
        CaptureOwner::None
    } else if host_root(window).is_some() {
        CaptureOwner::PhoenixWindow
    } else {
        CaptureOwner::OtherWindow
    }
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
fn observe_fixture_window_message(window: isize, message: u32, queued_at: Option<u32>) {
    use crate::message_logger_rows::{self, WindowInput};
    if !matches!(message, 0x0201..=0x0203 | 0x00a1..=0x00a3 | 0x0215 | 0x001f)
        || window == 0
        || !message_logger_rows::window_probe_requested()
    {
        return;
    }
    let host = host_root(window).is_some();
    let input = match (queued_at, message, host) {
        (Some(at), 0x0201 | 0x0203, true) => WindowInput::QueuedPress(Some(at)),
        (Some(_), 0x0201 | 0x0203 | 0x00a1 | 0x00a3, _) => WindowInput::QueuedPress(None),
        (Some(_), 0x0202, true) => WindowInput::QueuedLeftUp,
        (Some(_), 0x0202, false) => WindowInput::QueuedOtherLeftUp,
        (Some(_), 0x00a2, true) => WindowInput::QueuedNonclientLeftUp,
        (Some(_), 0x00a2, false) => WindowInput::QueuedOtherNonclientLeftUp,
        (None, 0x0202, true) => WindowInput::DeliveredLeftUp,
        (None, 0x0215, true) => WindowInput::CaptureChanged,
        (None, 0x001f, true) => WindowInput::CancelMode,
        _ => return,
    };
    message_logger_rows::observe_window_input(input, queued_at);
}

/// Compatibility entry for existing native modal render callbacks.
pub fn attach_current_thread() -> bool {
    reconcile_current_thread()
}
fn current(subscription: Subscription) -> bool {
    OBSERVERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .slots
        .iter()
        .flatten()
        .any(|entry| entry.id == subscription.id && entry.generation == subscription.generation)
}
fn emit(event: Event) {
    #[cfg(target_arch="x86_64")]
    if event == Event::FocusLost { primary::clear(); }
    let observers = OBSERVERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .slots;
    for subscription in observers.into_iter().flatten() {
        if current(subscription)
            && std::panic::catch_unwind(subscription.enabled).unwrap_or(false)
            && current(subscription)
        {
            let _ = std::panic::catch_unwind(|| (subscription.observer)(event));
        }
    }
}
fn host_root(window: isize) -> Option<isize> {
    if window == 0 {
        return None;
    }
    // SAFETY: Win32 validates HWNDs; GA_ROOT follows child ancestry, not owned top-level dialogs.
    let root = unsafe { GetAncestor(window, 2) };
    let mut class = [0u16; 32];
    // SAFETY: the bounded UTF-16 buffer is writable for the supplied capacity.
    let length = unsafe { GetClassNameW(root, class.as_mut_ptr(), class.len() as i32) };
    let name = class.get(..usize::try_from(length).ok()?)?;
    name.iter()
        .copied()
        .eq("Zed::Window".encode_utf16())
        .then_some(root)
}

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
pub(crate) enum PointerAction {
    Press([i16; 2]),
    Release([i16; 2]),
    Move {
        point: [i16; 2],
        primary_down: bool,
    },
    Wheel {
        point: [i16; 2],
        primary_down: bool,
        delta_y: f64,
        shift: bool,
    },
    CaptureEnded,
    Cancel,
}

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
pub(crate) struct WindowPointer {
    pub window: isize,
    pub action: PointerAction,
    pub queued: bool,
}

/// Register ImageZoom's observer. Reconcile the input bus on the owning UI thread.
#[cfg(target_arch = "x86_64")]
pub(crate) fn observe_pointer(observer: fn(WindowPointer)) -> Result<(), String> {
    POINTER
        .set(observer)
        .map_err(|_| "native pointer observation already registered".into())
}

#[cfg(target_arch = "x86_64")]
fn image_zoom_observer() -> Option<fn(WindowPointer)> {
    let observer = *POINTER.get()?;
    crate::config::active_profile("ImageZoom")?;
    Some(observer)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn matches_platform_window(window: isize, owner: usize) -> bool {
    if host_root(window) != Some(window)
        || unsafe { GetWindowThreadProcessId(window, std::ptr::null_mut()) }
            != unsafe { GetCurrentThreadId() }
    {
        return false;
    }
    let holder = unsafe { GetWindowLongPtrW(window, -21) } as usize;
    crate::native_layout_read::word(holder, 0) == Some(owner as u64)
}

#[cfg(target_arch = "x86_64")]
fn vertical_wheel(
    wparam: usize,
    screen: [i16; 2],
    project: impl FnOnce([i32; 2]) -> Option<([i32; 2], u32)>,
) -> Option<PointerAction> {
    let rotation = (wparam >> 16) as i16;
    if rotation == 0 {
        return None;
    }
    let ([x, y], lines) = project(screen.map(i32::from))?;
    // Vencord consumes the DOM delta. Match Chromium's Windows line and page
    // units, retaining fractional detents and reversing the Win32 up direction.
    let per_tick = match lines {
        0 => return None,
        u32::MAX => 1.0,
        n => f64::from(n) * 100.0 / 3.0,
    };
    Some(PointerAction::Wheel {
        point: [x.try_into().ok()?, y.try_into().ok()?],
        primary_down: wparam & 1 != 0,
        delta_y: -f64::from(rotation) / 120.0 * per_tick,
        shift: wparam & 4 != 0,
    })
}

#[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
fn observe_retained_pointer(window: isize, message: u32, lparam: isize) {
    if matches!(message, 0x0200 | 0x02a3 | 0x020a) {
        crate::message_logger_rows::pointer_changed(message == 0x02a3);
    }
    if matches!(message, 0x0204 | 0x0207 | 0x020a | 0x020b) {
        crate::message_logger_rows::cancel_retained_press();
    }
    if matches!(message, 0x0200 | 0x02a3) && crate::message_logger_rows::menu_open() {
        // Only the active foreground client can supply popup hover. This is
        // decorative only. A click still requires the native completed event.
        let position = [lparam as i16, (lparam >> 16) as i16];
        let point = (message == 0x0200 && foreground_host() == Some(window))
            .then(|| unsafe { GetDpiForWindow(window) })
            .filter(|&dpi| dpi > 0)
            .map(|dpi| position.map(|x| f32::from(x) * 96.0 / dpi as f32));
        crate::message_logger_rows::menu_motion(window, point);
    }
}

#[cfg(target_arch = "x86_64")]
fn observe_client_pointer(window: isize, message: u32, wparam: usize, lparam: isize, queued: bool) {
    let Some(observer) = image_zoom_observer() else {
        return;
    };
    let position = [lparam as i16, (lparam >> 16) as i16];
    let window = if queued && message == 0x020a {
        // SAFETY: GetCapture only reports this thread's capture owner. The
        // overlay has its own HWND, but wheel positions are in screen pixels.
        let captured = unsafe { GetCapture() };
        let Some(owner) = crate::image_zoom_observation::wheel_target(window, captured) else {
            return;
        };
        owner
    } else {
        window
    };
    let action = match message {
        // Only a dequeued client move can advance an already captured gesture.
        // Ignore the duplicate sent dispatch and keep signed client coordinates.
        0x0200 if queued => PointerAction::Move {
            point: position,
            primary_down: wparam & 1 != 0,
        },
        0x0201 => PointerAction::Press(position),
        0x0202 => PointerAction::Release(position),
        0x020a if queued && window != 0 => {
            let Some(wheel) = vertical_wheel(wparam, position, |mut point| {
                let mut lines = 0;
                // SAFETY: this thread must own capture. Both output buffers
                // are live for these read-only synchronous Win32 calls.
                unsafe {
                    if GetCapture() != window
                        || ScreenToClient(window, &mut point) == 0
                        || SystemParametersInfoW(0x0068, 0, &mut lines, 0) == 0
                    {
                        return None;
                    }
                }
                Some((point, lines))
            }) else {
                return;
            };
            wheel
        }
        // A nonclient primary event cannot complete a client gesture.
        0x00a1..=0x00a3 | 0x0203 => PointerAction::Cancel,
        _ => return,
    };
    observer(WindowPointer {
        window,
        action,
        queued,
    });
}
fn loses_host_focus(message: &WindowMessage) -> bool {
    let deactivated = match message.message {
        0x001c => message.wparam == 0,          // WM_ACTIVATEAPP
        0x0006 => message.wparam & 0xffff == 0, // WM_ACTIVATE / WA_INACTIVE
        0x0008 => true,                         // WM_KILLFOCUS
        _ => return false,
    };
    if !deactivated {
        return false;
    }
    let Some(root) = host_root(message.window) else {
        return false;
    };
    if message.message != 0x0008 {
        return message.window == root;
    }
    // A focus change between child HWNDs is not WindowStore losing window focus. A null
    // successor can also be a transient child transfer; root deactivation covers actual blur.
    // SAFETY: these read-only Win32 queries validate their handles and do not change focus.
    let next_root = unsafe {
        let next = if message.wparam == 0 {
            GetForegroundWindow()
        } else {
            message.wparam as isize
        };
        GetAncestor(next, 2)
    };
    next_root != 0 && next_root != root
}
pub(crate) fn foreground_host() -> Option<isize> {
    let root = host_root(unsafe { GetForegroundWindow() })?;
    (unsafe { GetWindowThreadProcessId(root, std::ptr::null_mut()) }
        == unsafe { GetCurrentThreadId() })
    .then_some(root)
}

fn foreground_key_root(message: &QueuedMessage) -> Option<isize> {
    let root = host_root(message.window)?;
    // Native owned dialogs can use the same UI thread but are not the client document. A
    // background host can also retain queued key messages after losing focus. Neither should
    // change consumer key state. This checks an actual key event, never enable-time key state.
    // SAFETY: Win32 validates the HWNDs; a null process output requests only the owning thread ID.
    (foreground_host() == Some(root)).then_some(root)
}

// A transient menu can have its own top-level Phoenix window on the same thread.
// Only the key's own document can lose its hold. A real foreground change still
// cancels the hold even if an unrelated window dispatches the first blur.
thread_local! { static BACKSPACE_OWNER: Cell<Option<isize>> = const { Cell::new(None) }; }

fn cancels_hold(owner: Option<isize>, blurred: Option<isize>, foreground: Option<isize>) -> bool {
    owner.is_none() || owner == blurred || owner != foreground
}

pub(crate) fn backspace_owner_is_current() -> bool {
    BACKSPACE_OWNER
        .get()
        .is_some_and(|root| foreground_host() == Some(root))
}

/// A subscription gap can hide the key-up. A new listener must see a
/// fresh press before a held shortcut is eligible, even in the same window.
pub(crate) fn retire_backspace_owner() {
    BACKSPACE_OWNER.set(None);
}

#[test]
fn restarting_a_listener_cannot_reuse_a_hold_with_an_unobserved_release() {
    BACKSPACE_OWNER.set(Some(7));
    retire_backspace_owner();
    assert_eq!(BACKSPACE_OWNER.get(), None);
    assert!(!backspace_owner_is_current());
}

#[test]
fn losing_an_unrelated_window_preserves_only_the_current_document_hold() {
    assert!(!cancels_hold(Some(1), Some(2), Some(1)));
    assert!(cancels_hold(Some(1), Some(1), Some(1)));
    assert!(cancels_hold(Some(1), Some(2), Some(3)));
    assert!(cancels_hold(Some(1), Some(2), None));
    assert!(cancels_hold(None, Some(2), Some(1)));
}
unsafe extern "system" fn window_message(code: i32, wparam: usize, lparam: isize) -> isize {
    if code >= 0 && lparam != 0 {
        let _ = std::panic::catch_unwind(|| {
            reconcile_if_attached();
            // SAFETY: WH_CALLWNDPROC supplies this immutable CWPSTRUCT for the callback duration.
            let message = unsafe { &*(lparam as *const WindowMessage) };
            #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
            observe_fixture_window_message(message.window, message.message, None);
            let lost_focus = loses_host_focus(message);
            #[cfg(all(windows, target_arch = "x86_64"))]
            if lost_focus || matches!(message.message, 0x0006 | 0x001c | 0x0007) {
                if let Some(root) = host_root(message.window) {
                    // This is a focus transition on the existing shared bus.
                    // The receiving Workspace rechecks foreground on draw.
                    crate::modal::alert_focus(root, !lost_focus);
                }
            }
            #[cfg(target_arch = "x86_64")]
            observe_client_pointer(
                message.window,
                message.message,
                message.wparam,
                message.lparam,
                false,
            );
            #[cfg(target_arch = "x86_64")]
            if (lost_focus
                || matches!(
                    message.message,
                    0x0002 | 0x0005 | 0x001f | 0x0082 | 0x0215 | 0x02e0
                ))
                && let Some(observer) = image_zoom_observer()
            {
                observer(WindowPointer {
                    window: message.window,
                    action: if message.message == 0x0215 && message.lparam == 0 {
                        PointerAction::CaptureEnded
                    } else {
                        PointerAction::Cancel
                    },
                    queued: false,
                });
            }
            if lost_focus
                && cancels_hold(
                    BACKSPACE_OWNER.get(),
                    host_root(message.window),
                    foreground_host(),
                )
            {
                BACKSPACE_OWNER.set(None);
                emit(Event::FocusLost);
            }
        });
    }
    // SAFETY: every event is forwarded intact, including negative hook codes.
    unsafe { CallNextHookEx(0, code, wparam, lparam) }
}
// Tab is an early Settings traversal command. Handle just that command
// on the thread that rendered the foreground log, before TranslateMessage
// moves the focus to a control beneath it. Never read or translate text.
#[cfg(target_arch = "x86_64")]
fn log_traversal(message: &QueuedMessage) -> bool {
    use crate::gpui::notification_log_panel as log;
    const WM_KEYDOWN: u32 = 0x0100;
    const VK_TAB: usize = 0x09;
    if message.message != WM_KEYDOWN || message.wparam != VK_TAB {
        return false;
    }
    let Some(root) = log::tab_owner() else { return false };
    if message.window != root || foreground_key_root(message) != Some(root) {
        return false;
    }
    // SAFETY: read queue-synchronous modifier flags for this Tab only.
    let pressed = |key| unsafe { GetKeyState(key) < 0 };
    if [0x11, 0x12, 0x5b, 0x5c].into_iter().any(pressed) {
        return false; // Ctrl, Alt, either Windows key.
    }
    log::traverse(root, pressed(0x10))
}

// The Settings host processes Tab before ordinary GPUI actions. Reuse this
// queue callback only for the current foreground Image Zoom panel.
#[cfg(target_arch = "x86_64")]
fn image_zoom_settings_key(message: &QueuedMessage) -> bool {
    use crate::plugin_settings::zoom_keyboard::{self, Key};
    if message.message != 0x0100 || !zoom_keyboard::is_open() {
        return false;
    }
    let Some(root) = foreground_key_root(message).filter(|&root| message.window == root) else {
        return false;
    };
    // SAFETY: queue-synchronous modifier flags for this command only.
    let pressed = |key| unsafe { GetKeyState(key) < 0 };
    if [0x11, 0x12, 0x5b, 0x5c].into_iter().any(pressed) {
        return false;
    }
    let key = match (message.wparam, pressed(0x10)) {
        (0x09, reverse) => Key::Tab { reverse },
        (0x1b, false) => Key::Escape,
        (0x0d | 0x20, false) => Key::Activate,
        (0x25 | 0x28, false) => Key::Adjust { increasing: false },
        (0x26 | 0x27, false) => Key::Adjust { increasing: true },
        _ => return false,
    };
    zoom_keyboard::key(root, key)
}

unsafe extern "system" fn queued_message(code: i32, wparam: usize, lparam: isize) -> isize {
    if code == 0 && wparam == 1 && lparam != 0 {
        let _ = std::panic::catch_unwind(|| {
            reconcile_if_attached();
            // SAFETY: WH_GETMESSAGE lends the retrieved MSG for PM_REMOVE.
            let message = unsafe { &mut *(lparam as *mut QueuedMessage) };
            #[cfg(target_arch = "x86_64")]
            if image_zoom_settings_key(message) || log_traversal(message) {
                // WM_NULL prevents default dispatch of the command consumed by the modal.
                message.message = 0;
                message.wparam = 0;
                message.lparam = 0;
                crate::refresh::redraw();
                return;
            }
            #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
            observe_fixture_window_message(message.window, message.message, Some(message.time));
            #[cfg(all(windows, target_arch = "x86_64"))]
            if matches!(message.message, 0x0200 | 0x02a3) {
                crate::modal::alert_pointer(message.window, message.message == 0x02a3);
            }
            #[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
            observe_retained_pointer(message.window, message.message, message.lparam);
            #[cfg(target_arch = "x86_64")]
            observe_client_pointer(
                message.window,
                message.message,
                message.wparam,
                message.lparam,
                true,
            );
            if message.wparam == 8
                && matches!(message.message, 0x0100 | 0x0101 | 0x0104 | 0x0105)
                && let Some(root) = foreground_key_root(message)
            {
                let down = matches!(message.message, 0x0100 | 0x0104);
                BACKSPACE_OWNER.set(down.then_some(root));
                emit(if down {
                    Event::BackspaceDown
                } else {
                    Event::BackspaceUp
                });
            }
        });
    }
    // SAFETY: forward the original callback parameters after any handled Tab.
    unsafe { CallNextHookEx(0, code, wparam, lparam) }
}
fn decode(bytes: &[u8], layout: MouseLayout) -> Option<MouseDown> {
    if bytes.len() < layout.bytes {
        return None;
    }
    let count = u64::from_le_bytes(
        bytes
            .get(layout.click_count..layout.click_count + 8)?
            .try_into()
            .ok()?,
    );
    let ctrl = *bytes.get(layout.control)?;
    let shift = *bytes.get(layout.shift)?;
    if ctrl > 1 || shift > 1 {
        return None;
    }
    Some(MouseDown {
        count: u32::try_from(count).ok()?,
        primary: *bytes.get(layout.button)? == 2,
        ctrl: ctrl != 0,
        shift: shift != 0,
    })
}
/// # Safety
/// `event` must point to the live MouseDownEvent supplied to a verified native GPUI listener.
pub unsafe fn mouse_down(event: *const c_void) -> Option<MouseDown> {
    let layout = *MOUSE.get()?;
    if event.is_null() {
        return None;
    }
    // SAFETY: the caller's native event has the validated layout/size for this installed binary.
    decode(
        unsafe { std::slice::from_raw_parts(event.cast::<u8>(), layout.bytes) },
        layout,
    )
}
#[cfg(target_arch = "x86_64")]
pub(crate) fn secondary_button(scan: &ReferenceScan<'_, '_>) -> Option<()> {
    const SWITCH: &[u8] =
        b"\x41\x8d\x86\x00\xfe\xff\xff\x3d\xb1\x00\x00\x00\x0f\x87\xc8\x0e\x00\x00\x48\x8d\x0d";
    // Current Windows dispatch keeps the message number in R15D instead of
    // R14D. Select the corresponding complete WindowProc and mouse handler
    // together, never a mixture of the two layouts.
    const CURRENT: &[u8] =
        b"\x41\x8d\x87\x00\xfe\xff\xff\x3d\xb1\x00\x00\x00\x0f\x87\x77\x0d\x00\x00\x48\x8d\x0d";
    // 2.0.102170 keeps the current layout's sizes, switch and branch offsets.
    // Only relocated call and data displacements change both bodies. The
    // WindowProc selects the pair, and the mouse handler must match the same build.
    const CURRENT_BUILDS: [(&str, &str); 2] = [
        (
            "e02431ea3928412f4867cc13c49854710f146f06d5486f63c3641703f4b03626",
            "fc6da07f9471d419f91e9da34128ef08328bccc638fcb494cd1cb8b975e3be7d",
        ),
        (
            "cf46b2ce24d218133cf1e3cdb2a73747fdf5e8ab39c4f9cdc39e9b338514097c",
            "b47a5e9101ed8d9b5924921477e364881a0dcddd4d8fa8c7980f68af1577625c",
        ),
    ];
    let (hit, extent, builds): (_, _, &[(&str, &str)]) = match (
        scan.find_bytes(SWITCH).as_slice(),
        scan.find_bytes(CURRENT).as_slice(),
    ) {
        ([hit], []) => (
            *hit,
            13246,
            &[(
                "497592300bb07b658755331e863ed1e5c690070ae90827829e750fd25a29ba82",
                "3c8c65d15c88a1f120a942c0c5e8871f6ed44abbf47210a7e603bf62a304b96b",
            )],
        ),
        ([], [hit]) => (*hit, 0x2aaa, &CURRENT_BUILDS),
        _ => return None,
    };
    let start = scan.function_containing(hit)?;
    let (window_proc, mouse_hash) = builds.iter().find_map(|&(window_hash, mouse_hash)| {
        crate::native_layout_read::checked_body(scan, start, extent, window_hash)
            .map(|body| (body, mouse_hash))
    })?;
    let table = window_proc
        .iter()
        .find(|line| line.addr == hit + 0x12)?
        .target?;
    // The verified switch subtracts WM_MOUSEMOVE (0x0200) and uses relative i32 entries.
    let entry = table.checked_add((0x0204 - 0x0200) * 4)?;
    let jump = i32::from_le_bytes(scan.read(entry, 4)?.try_into().ok()?);
    let branch = table.checked_add_signed(jump as isize)?;
    if scan.read(branch + 0x0e, 3)? != b"\x41\xb0\x03" {
        return None;
    }
    let handler = window_proc
        .iter()
        .find(|line| line.addr == branch + 0x14 && line.len == 5)?
        .target?;
    crate::native_layout_read::checked_body(scan, handler, 594, mouse_hash)?;
    Some(())
}

/// Return the native logical position of a verified secondary mouse-down event.
/// The caller must first verify the secondary button mapping with secondary_button.
pub(crate) unsafe fn secondary_press_position(event: *const c_void) -> Option<[f32; 2]> {
    let layout = *MOUSE.get()?;
    if event.is_null() || unsafe { event.cast::<u8>().add(layout.button).read() } != 3 {
        return None;
    }
    unsafe { press_position(event) }
}

/// # Safety
/// An active GPUI mouse-down listener lends its verified event for this call.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn primary_press_position(event: *const c_void) -> Option<[f32; 2]> {
    unsafe { mouse_down(event) }?.primary.then_some(())?;
    unsafe { press_position(event) }
}

/// # Safety
/// Caller verifies a native MouseUpEvent from the very same release
/// dispatch as decode_click. The two event layouts share the primary
/// button and logical position. Never substitute the release count.
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) unsafe fn primary_release_position(event: *const c_void) -> Option<[f32; 2]> {
    let layout = *MOUSE.get()?;
    if event.is_null() || unsafe { event.cast::<u8>().add(layout.button).read() } != 2 {
        return None;
    }
    unsafe { press_position(event) }
}

unsafe fn press_position(event: *const c_void) -> Option<[f32; 2]> {
    let layout = *MOUSE.get()?;
    if event.is_null() || layout.position.checked_add(8)? > layout.bytes {
        return None;
    }
    let event = event.cast::<u8>();
    let point = unsafe {
        event
            .add(layout.position)
            .cast::<[f32; 2]>()
            .read_unaligned()
    };
    point
        .iter()
        .all(|coordinate| coordinate.is_finite())
        .then_some(point)
}

/// Client dimensions in logical pixels, only for the current host UI thread.
pub(crate) fn foreground_client_size() -> Option<(isize, [f32; 2])> {
    let root = foreground_host()?;
    let mut rect = [0; 4];
    if unsafe { GetClientRect(root, &raw mut rect) } == 0 {
        return None;
    }
    let dpi = unsafe { GetDpiForWindow(root) };
    let width = rect[2].checked_sub(rect[0])?;
    let height = rect[3].checked_sub(rect[1])?;
    if dpi == 0 || width <= 0 || height <= 0 {
        return None;
    }
    let scale = 96.0 / dpi as f32;
    Some((root, [width as f32 * scale, height as f32 * scale]))
}
/// Shared native Box mouse-down callbacks; completed clicks use a distinct Rc callback ABI.
type PushMouseDown = unsafe extern "C" fn(*mut c_void, *mut u8, *const crate::gpui::RcFnVtbl);
type HitboxHovered = unsafe extern "C" fn(*const c_void, *const c_void) -> bool;
crate::fn_ptr_addr!(PushMouseDown, push_mouse_down_addr);
crate::fn_ptr_addr!(HitboxHovered, hitbox_hovered_addr);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MouseDownSymbols {
    #[serde(with = "push_mouse_down_addr")]
    push: PushMouseDown,
    #[serde(with = "hitbox_hovered_addr")]
    hovered: HitboxHovered,
    interactivity: usize,
    listeners: usize,
    owned: Option<mouse_down_owned_locators::Proof>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MouseDownPreflight(MouseDownSymbols);
static MOUSE_DOWN: OnceLock<MouseDownSymbols> = OnceLock::new();
pub fn preflight_mouse_down(
    image: &Image<'_>,
    div: &phoenix_sigs::desktop::DivLayout,
    dismiss: phoenix_sigs::desktop::Dismiss,
    checks: crate::config::StartupChecks,
) -> Result<MouseDownPreflight, String> {
    if div
        .interactivity
        .checked_add(size_of::<usize>())
        .is_none_or(|end| end > div.size)
        || dismiss
            .mouse_down_listeners
            .checked_add(24)
            .is_none_or(|end| end > div.interactivity_size)
        || !image.is_function(dismiss.listener_push)
        || !image.is_function(dismiss.hitbox_is_hovered)
    {
        return Err("native mouse-down ownership/layout exceeds validated storage".into());
    }
    // SAFETY: shared Dismiss discovery proves the Box fat-pointer mover and hover ABI.
    Ok(MouseDownPreflight(unsafe {
        MouseDownSymbols {
            push: std::mem::transmute::<usize, PushMouseDown>(dismiss.listener_push),
            hovered: std::mem::transmute::<usize, HitboxHovered>(dismiss.hitbox_is_hovered),
            interactivity: div.interactivity,
            listeners: dismiss.mouse_down_listeners,
            // gpui::locate publishes its immutable builders before modal preparation calls
            // this preflight. Failure only removes the optional captured Box capability.
            owned: owned_mouse_down_requested(checks)
                .then(|| {
                    crate::gpui::native_builders().and_then(|gpui| {
                        mouse_down_owned_locators::locate(image, gpui, div, dismiss).ok()
                    })
                })
                .flatten(),
        }
    }))
}
fn owned_mouse_down_requested(checks: crate::config::StartupChecks) -> bool {
    #[cfg(target_arch = "x86_64")]
    if checks.all() || crate::valid_reply::native::requested() {
        return true;
    }
    // Game Activity Toggle binds its button press, and Relationship Notifier dismisses a card
    // with a right click, through the owned mouse-down. Each requests it for itself, so the
    // plugin also works when it is the only one enabled (it used to depend on Pin DMs).
    #[cfg(target_arch = "x86_64")]
    if crate::game_activity_toggle::native::requested()
        || crate::relationship_notifier::native::requested()
    {
        return true;
    }
    if crate::pin_dms::startup_enabled_for(checks) {
        return true;
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        false
    }
    #[cfg(feature = "native-development-hooks")]
    {
        #[cfg(target_arch = "x86_64")]
        if crate::message_logger_rows::live_menu_requested() {
            return true;
        }
        crate::composer_lifecycle::observation::requested()
    }
}
pub fn install_mouse_down(prepared: MouseDownPreflight) {
    let _ = MOUSE_DOWN.set(prepared.0);
}
/// Append a zero-sized Box listener to an owned Div, without installing an input hook.
///
/// # Safety
/// `div` must be an owned native Div during construction. `vtable` must describe an actual
/// size-zero/align-one stateless callback with static code and a no-op destructor. Its six
/// arguments are closure data, MouseDownEvent, phase (Bubble=0/Capture=1), Hitbox, Window, App.
/// This does not prove descendant Bubble delivery or confer receiver priority.
pub unsafe fn bind_mouse_down_stateless(
    div: &mut crate::gpui::RawDiv,
    vtable: &'static crate::gpui::RcFnVtbl,
) -> bool {
    let Some(s) = MOUSE_DOWN.get() else {
        return false;
    };
    unsafe { bind_stateless_phase_listener(div, s, s.listeners, vtable) }
}

/// # Safety
/// The caller must prove this exact offset is a native Interactivity mouse phase Box vector.
/// The callback must obey the same storage and six-argument phase ABI as the down listener,
/// with the second argument borrowing the event for that vector.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn bind_mouse_phase_stateless(
    div: &mut crate::gpui::RawDiv,
    listeners: usize,
    vtable: &'static crate::gpui::RcFnVtbl,
) -> bool {
    let Some(s) = phase_symbols(listeners) else {
        return false;
    };
    unsafe { bind_stateless_phase_listener(div, s, listeners, vtable) }
}

fn phase_symbols(listeners: usize) -> Option<&'static MouseDownSymbols> {
    let s = MOUSE_DOWN.get()?;
    let layout = crate::gpui::layout()?;
    if listeners == s.listeners
        || !listeners.is_multiple_of(align_of::<usize>())
        || listeners
            .checked_add(24)
            .is_none_or(|end| end > layout.div.interactivity_size)
    {
        return None;
    }
    Some(s)
}

/// # Safety
/// Same owned Box and callback requirements as `bind_mouse_down_owned`.
/// The caller must additionally prove the phase vector and its callback ABI.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn bind_mouse_phase_owned<T: 'static>(
    div: &mut crate::gpui::RawDiv,
    listeners: usize,
    vtable: &'static crate::gpui::RcFnVtbl,
    payload: T,
) -> bool {
    let Some(s) = phase_symbols(listeners).filter(|s| s.owned.is_some()) else {
        return false;
    };
    unsafe { bind_mouse_owned_with(div, s, listeners, vtable, payload, crate::gpui::alloc_bytes) }
}

unsafe fn bind_stateless_phase_listener(
    div: &mut crate::gpui::RawDiv,
    s: &MouseDownSymbols,
    listeners: usize,
    vtable: &'static crate::gpui::RcFnVtbl,
) -> bool {
    if vtable.size != 0 || vtable.align != 1 {
        return false;
    }
    // SAFETY: validated owned Interactivity and additive Box mover. A zero-sized, align-one
    // Box uses an aligned non-null dangling pointer and requires no allocation.
    unsafe {
        let interactivity = div
            .as_mut_ptr()
            .add(s.interactivity)
            .cast::<*mut u8>()
            .read_unaligned();
        if interactivity.is_null() {
            return false;
        }
        (s.push)(
            interactivity.add(listeners).cast(),
            std::ptr::dangling_mut::<u8>(),
            vtable,
        );
    }
    true
}
/// Transfer a nonzero Rust payload into an owned native Box mouse-down listener.
/// The outer allocation uses the host allocator, with no Rc header. Native Box drop first
/// destroys the payload fields through `drop_in_place`, then frees its size/alignment once.
///
/// # Safety
/// `div` must be an owned native Div during construction. `vtable` must describe `T`, with
/// a field-only destructor (never freeing the outer allocation) and the same six-argument
/// callback ABI as `bind_mouse_down_stateless`. The destructor must not unwind. Payloads must
/// own their Rust data and must not retain borrowed Rust or native data, including Window/App.
pub unsafe fn bind_mouse_down_owned<T: 'static>(
    div: &mut crate::gpui::RawDiv,
    vtable: &'static crate::gpui::RcFnVtbl,
    payload: T,
) -> bool {
    let Some(s) = MOUSE_DOWN.get() else {
        return false;
    };
    if s.owned.is_none() {
        return false;
    }
    // SAFETY: caller supplies the owned Div and the matching Box callback ABI.
    unsafe {
        bind_mouse_owned_with(
            div,
            s,
            s.listeners,
            vtable,
            payload,
            crate::gpui::alloc_bytes,
        )
    }
}
pub fn owned_mouse_down_available() -> bool {
    MOUSE_DOWN.get().is_some_and(|s| s.owned.is_some())
}

/// Only a prepared consumer can attest the secondary button mapping.
#[cfg(target_arch = "x86_64")]
pub(crate) fn secondary_mouse_down_available() -> bool {
    let verified = crate::relationship_notifier::native::attached();
    #[cfg(feature = "native-development-hooks")]
    let verified = verified || crate::message_logger_rows::secondary_button_verified();
    MOUSE.get().is_some() && owned_mouse_down_available() && verified
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn owned_mouse_move_available() -> bool {
    let verified = paint::attached();
    #[cfg(feature = "native-development-hooks")]
    let verified = verified || crate::message_logger_rows::move_listener_verified();
    verified && phase_symbols(motion::MOTION).is_some_and(|s| s.owned.is_some())
}

/// Copy one private owned payload while this Interactivity is freshly borrowed by prepaint.
/// Absence is distinct from malformed/duplicate storage, which invalidates a candidate.
/// # Safety
/// `interactivity` is the live object from the validated native Div prepaint. `vtable` is
/// this module's process-pinned Box vtable for `T`; `T` contains owned compare-only scalars.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn owned_mouse_down_payload<T: Copy>(
    interactivity: usize,
    vtable: &'static crate::gpui::RcFnVtbl,
) -> Result<Option<T>, ()> {
    let s = MOUSE_DOWN.get().filter(|s| s.owned.is_some()).ok_or(())?;
    unsafe { owned_mouse_payload(interactivity, s.listeners, vtable) }
}

/// # Safety
/// The live pre-drain Interactivity, phase vector and exact vtable must be
/// those verified by the caller of bind_mouse_phase_owned for this T.
pub(crate) unsafe fn owned_mouse_phase_payload<T: Copy>(
    interactivity: usize,
    listeners: usize,
    vtable: &'static crate::gpui::RcFnVtbl,
) -> Result<Option<T>, ()> {
    phase_symbols(listeners)
        .filter(|s| s.owned.is_some())
        .ok_or(())?;
    unsafe { owned_mouse_payload(interactivity, listeners, vtable) }
}

unsafe fn owned_mouse_payload<T: Copy>(
    interactivity: usize,
    listeners: usize,
    vtable: &'static crate::gpui::RcFnVtbl,
) -> Result<Option<T>, ()> {
    if interactivity == 0
        || size_of::<T>() == 0
        || vtable.size != size_of::<T>()
        || vtable.align != align_of::<T>()
    {
        return Err(());
    }
    let vector = interactivity.checked_add(listeners).ok_or(())?;
    vector.checked_add(24).ok_or(())?;
    // The shared preflight bounds this Vec to the same live Interactivity span.
    let capacity = unsafe { (vector as *const usize).read_unaligned() };
    let data = unsafe { ((vector + 8) as *const usize).read_unaligned() };
    let length = unsafe { ((vector + 16) as *const usize).read_unaligned() };
    const LIMIT: usize = 64; // Operational bound, not a native maximum.
    if length > capacity || capacity > isize::MAX as usize / 16 || length > LIMIT {
        return Err(());
    }
    if length == 0 {
        return Ok(None);
    }
    if data == 0 || data % align_of::<usize>() != 0 {
        return Err(());
    }
    data.checked_add(length.checked_mul(16).ok_or(())?)
        .ok_or(())?;
    let mut found = None;
    for index in 0..length {
        let slot = data + index * 16;
        let actual = unsafe { ((slot + 8) as *const usize).read_unaligned() };
        if actual != std::ptr::from_ref(vtable) as usize {
            continue;
        }
        if found.is_some() {
            return Err(());
        }
        let payload = unsafe { (slot as *const usize).read_unaligned() };
        if payload == 0 || payload % align_of::<T>() != 0 {
            return Err(());
        }
        payload.checked_add(size_of::<T>()).ok_or(())?;
        // Exact private vtable identity and the existing Box lifetime proof establish T.
        found = Some(unsafe { (payload as *const T).read_unaligned() });
    }
    Ok(found)
}

unsafe fn bind_mouse_owned_with<T: 'static>(
    div: &mut crate::gpui::RawDiv,
    s: &MouseDownSymbols,
    listeners: usize,
    vtable: &'static crate::gpui::RcFnVtbl,
    payload: T,
    allocate: impl FnOnce(usize, usize) -> Option<*mut u8>,
) -> bool {
    // SAFETY: prepared metadata and caller's owned Div establish the pointer field.
    let interactivity = unsafe {
        div.as_mut_ptr()
            .add(s.interactivity)
            .cast::<*mut u8>()
            .read_unaligned()
    };
    unsafe { push_owned(interactivity, s, listeners, vtable, payload, allocate) }
}

/// # Safety
/// Called only before the verified painter consumes this live Interactivity.
/// The vtable is private to T and must implement the stock move callback ABI.
pub(crate) unsafe fn bind_move_before_prepaint<T: Copy + 'static>(
    owner: *mut u8,
    vtable: &'static crate::gpui::RcFnVtbl,
    payload: T,
) -> bool {
    let Some(s) = phase_symbols(motion::MOTION).filter(|s| s.owned.is_some()) else {
        return false;
    };
    match unsafe { owned_mouse_payload::<T>(owner as usize, motion::MOTION, vtable) } {
        Ok(None) => unsafe {
            push_owned(
                owner,
                s,
                motion::MOTION,
                vtable,
                payload,
                crate::gpui::alloc_bytes,
            )
        },
        _ => false,
    }
}

unsafe fn push_owned<T: 'static>(
    interactivity: *mut u8,
    s: &MouseDownSymbols,
    listeners: usize,
    vtable: &'static crate::gpui::RcFnVtbl,
    payload: T,
    allocate: impl FnOnce(usize, usize) -> Option<*mut u8>,
) -> bool {
    // Match the concrete payload before calling the allocator. The prepared offsets already
    // bound the listener Vec to native Interactivity; this also refuses absent owned storage.
    if size_of::<T>() == 0
        || vtable.size != size_of::<T>()
        || vtable.align != align_of::<T>()
        || vtable.drop_in_place.is_null()
        || vtable.call_once.is_null()
        || vtable.call_mut.is_null()
        || vtable.call.is_null()
        || !vtable.extra.is_null()
    {
        return false;
    }
    if interactivity.is_null() {
        return false;
    }
    let Some(allocation) = allocate(vtable.align, vtable.size) else {
        return false;
    };
    // SAFETY: the host allocator supplies exactly T's layout. There are no fallible steps
    // after this move: the established Box mover consumes the allocation exactly once.
    unsafe {
        allocation.cast::<T>().write(payload);
        (s.push)(interactivity.add(listeners).cast(), allocation, vtable);
    }
    true
}
#[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
pub(crate) fn mouse_hitbox_available() -> bool {
    MOUSE_DOWN.get().is_some()
}

/// # Safety
/// Arguments must be the fresh matching Hitbox and Window supplied to a native input
/// callback or borrowed by the verified Div paint that installs that callback.
pub unsafe fn mouse_hitbox_hovered(hitbox: *const c_void, window: *const c_void) -> bool {
    if hitbox.is_null() || window.is_null() {
        return false;
    }
    MOUSE_DOWN
        .get()
        .is_some_and(|s| unsafe { (s.hovered)(hitbox, window) })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn viewer_pointer_requires_registration_and_enablement() {
        use crate::plugin_settings::private_restart;
        use embercord_core::Profile;

        thread_local! {
            static SEEN: Cell<Option<WindowPointer>> = const { Cell::new(None) };
        }
        fn record(event: WindowPointer) {
            assert!(SEEN.replace(Some(event)).is_none());
        }

        private_restart::isolated(
            "input::tests::viewer_pointer_requires_registration_and_enablement",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    let mut profile = Profile::default();
                    profile.preference_or_insert("ImageZoom", true);
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    profile.save(&path).unwrap();
                }

                assert!(image_zoom_observer().is_none());
                observe_pointer(record).unwrap();
                assert_eq!(image_zoom_observer().is_some(), !restarted);
                // Exercise the common decoder without installing hooks or sending window input.
                observe_client_pointer(7, 0x0201, 1, (20 << 16) | 0xfff0, true);
                let event = SEEN.take();
                if restarted {
                    assert!(event.is_none());
                } else {
                    let event = event.unwrap();
                    assert_eq!(event.window, 7);
                    assert!(event.queued);
                    assert!(matches!(event.action, PointerAction::Press([-16, 20])));

                    let mut profile = Profile::load_existing(&path).unwrap();
                    profile.plugins.get_mut("ImageZoom").unwrap().requested_enabled = false;
                    profile.save(&path).unwrap();
                }
            },
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn viewer_wheel_keeps_signed_coordinates_detents_and_modifiers() {
        for (rotation, flags, lines, expected) in [
            (120i16, 5usize, 3u32, -100.0),
            (-60, 1, 6, 100.0),
            (30, 4, u32::MAX, -0.25),
        ] {
            let wparam = (usize::from(rotation as u16) << 16) | flags;
            let Some(PointerAction::Wheel {
                point,
                primary_down,
                delta_y,
                shift,
            }) = vertical_wheel(wparam, [-1600, -21], |screen| {
                assert_eq!(screen, [-1600, -21]);
                Some(([320, -1], lines))
            })
            else {
                panic!("missing wheel event")
            };
            assert_eq!(point, [320, -1]);
            assert_eq!(delta_y, expected);
            assert_eq!(primary_down, flags & 1 != 0);
            assert_eq!(shift, flags & 4 != 0);
        }
        assert!(vertical_wheel(5, [0; 2], |_| panic!("no detent")).is_none());
        for result in [None, Some(([0; 2], 0)), Some(([32768, 0], 3))] {
            assert!(vertical_wheel(120 << 16, [0; 2], |_| result).is_none());
        }
    }
    #[test]
    fn owned_mouse_down_transfers_and_drops_once_after_preconditions() {
        use crate::gpui::{RawDiv, RcFnVtbl};
        use std::{alloc::Layout, rc::Rc};

        struct Payload([u64; 3], Rc<Cell<usize>>);
        impl Drop for Payload {
            fn drop(&mut self) {
                self.1.set(self.1.get() + 1);
            }
        }
        unsafe extern "C" fn drop_payload(data: *mut u8) {
            // Only destroy fields. The simulated native Box owner frees the outer storage below.
            unsafe { std::ptr::drop_in_place(data.cast::<Payload>()) };
        }
        unsafe extern "C" fn callback(
            _: *const u8,
            _: *const c_void,
            _: u8,
            _: *const c_void,
            _: *mut c_void,
            _: *mut c_void,
        ) {
        }
        static VTABLE: RcFnVtbl = RcFnVtbl {
            drop_in_place: drop_payload as *const c_void,
            size: size_of::<Payload>(),
            align: align_of::<Payload>(),
            call_once: callback as *const c_void,
            call_mut: callback as *const c_void,
            call: callback as *const c_void,
            extra: std::ptr::null(),
        };
        static WRONG_LAYOUT: RcFnVtbl = RcFnVtbl {
            size: size_of::<Payload>() + 1,
            ..VTABLE
        };
        struct Slot {
            data: *mut u8,
            vtable: *const RcFnVtbl,
            transfers: usize,
        }
        unsafe extern "C" fn push(
            destination: *mut c_void,
            data: *mut u8,
            vtable: *const RcFnVtbl,
        ) {
            let slot = unsafe { &mut *destination.cast::<Slot>() };
            slot.data = data;
            slot.vtable = vtable;
            slot.transfers += 1;
        }
        unsafe extern "C" fn hovered(_: *const c_void, _: *const c_void) -> bool {
            false
        }
        let symbols = MouseDownSymbols {
            push,
            hovered,
            interactivity: 0,
            listeners: 0,
            owned: None,
        };
        let mut slot = Slot {
            data: std::ptr::null_mut(),
            vtable: std::ptr::null(),
            transfers: 0,
        };
        let mut div = RawDiv::zeroed();
        let drops = Rc::new(Cell::new(0));
        let allocations = Cell::new(0);
        // Simulate only the allocator and Box mover, without calling any native host function.
        let allocate = |align, size| {
            allocations.set(allocations.get() + 1);
            let layout = Layout::from_size_align(size, align).unwrap();
            let data = unsafe { std::alloc::alloc(layout) };
            assert!(!data.is_null());
            Some(data)
        };
        let payload = || Payload([7, 11, 13], Rc::clone(&drops));
        unsafe {
            div.as_mut_ptr().cast::<*mut Slot>().write(&mut slot);
            assert!(!bind_mouse_owned_with(
                &mut div,
                &symbols,
                symbols.listeners,
                &WRONG_LAYOUT,
                payload(),
                allocate,
            ));
            let mut missing = RawDiv::zeroed();
            assert!(!bind_mouse_owned_with(
                &mut missing,
                &symbols,
                symbols.listeners,
                &VTABLE,
                payload(),
                allocate,
            ));
            assert_eq!((allocations.get(), slot.transfers, drops.get()), (0, 0, 2));
            assert!(bind_mouse_owned_with(
                &mut div,
                &symbols,
                symbols.listeners,
                &VTABLE,
                payload(),
                allocate,
            ));
            assert_eq!((allocations.get(), slot.transfers, drops.get()), (1, 1, 2));
            assert_eq!((*slot.data.cast::<Payload>()).0, [7, 11, 13]);
            let vtable = &*slot.vtable;
            let destroy: unsafe extern "C" fn(*mut u8) = std::mem::transmute(vtable.drop_in_place);
            destroy(slot.data);
            assert_eq!(drops.get(), 3);
            assert_eq!(Rc::strong_count(&drops), 1);
            // Mirrors native Box: the owner, not drop_in_place, frees the exact outer layout once.
            std::alloc::dealloc(
                slot.data,
                Layout::from_size_align(vtable.size, vtable.align).unwrap(),
            );
        }
    }
    #[test]
    fn decodes_native_click_without_confusing_position_and_count() {
        let l = MouseLayout {
            position: 0,
            click_count: 8,
            button: 16,
            control: 17,
            alt: 18,
            shift: 19,
            platform: 20,
            function: 21,
            first_mouse: 22,
            bytes: 24,
        };
        let mut b = [0; 24];
        b[..8].copy_from_slice(&123f64.to_le_bytes());
        b[8..16].copy_from_slice(&2u64.to_le_bytes());
        b[16] = 2;
        b[17] = 1;
        b[19] = 1;
        assert_eq!(
            decode(&b, l),
            Some(MouseDown {
                count: 2,
                primary: true,
                ctrl: true,
                shift: true
            })
        );
        b[16] = 3;
        assert!(!decode(&b, l).unwrap().primary);
        b[19] = 2;
        assert_eq!(decode(&b, l), None);
        assert_eq!(decode(&b[..20], l), None);
    }
}

crate::fn_ptr_addr!(PushFat, push_fat_addr);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClickSymbols {
    layout: input_locators::ClickLayout,
    interactivity: usize,
    #[serde(with = "push_fat_addr")]
    push: PushFat,
    id: input_locators::ElementIdLayout,
    propagate: usize,
    default_prevented: usize,
}
type PushFat =
    unsafe extern "C" fn(*mut c_void, *mut crate::gpui::RcInner, *const crate::gpui::RcFnVtbl);
static CLICKS: OnceLock<ClickSymbols> = OnceLock::new();

/// Inspect only the active name variant of a borrowed GPUI ElementId.
/// The callback may compare the name but cannot retain its bytes.
/// # Safety
/// The painter or the complete Div owner must lend a live Interactivity
/// for the full call. The native ElementId must still be initialized.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) unsafe fn named_element<T>(
    interactivity: *const u8,
    compare: impl FnOnce(&[u8]) -> T,
) -> Option<T> {
    let layout = CLICKS.get()?.id;
    if interactivity.is_null() {
        return None;
    }
    // SAFETY: preflight bounds the slot and SharedString within the two
    // initialized owners. Inactive variants need not have a string.
    unsafe { inspect_element_id(interactivity.add(layout.offset), layout, compare) }
}

/// Append one completed-click handler to an already named element. Preserve
/// the ID, tooltip, phase listeners, and any preexisting click behavior.
/// # Safety
/// The caller has exclusive use of a complete Div's Interactivity before
/// prepaint. The static vtable must accept the Copy payload as a GPUI Fn
/// with the same four arguments as bind_click_payload_in_place.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) unsafe fn bind_named_click<T: Copy + 'static>(
    owner: *mut u8,
    matches: impl FnOnce(&[u8]) -> bool,
    vtable: &'static crate::gpui::RcFnVtbl,
    payload: T,
) -> bool {
    let Some(s) = CLICKS.get() else { return false };
    if owner.is_null()
        || size_of::<T>() == 0
        || align_of::<T>() > align_of::<usize>()
        || vtable.size != size_of::<T>()
        || vtable.align != align_of::<T>()
        || vtable.call.is_null()
        || !vtable.drop_in_place.is_null()
    {
        return false;
    }
    // SAFETY: this is the validated completed-click Vec before paint.
    // Check its initialized length before allocating any host-owned Rc.
    let list = unsafe { owner.add(s.layout.listeners) };
    if !unsafe { vacant_named_slot(owner.add(s.id.offset), s.id, list, matches) } {
        return false;
    }
    let Some(rc) = crate::gpui::alloc_bytes(align_of::<usize>(), 16 + size_of::<T>()) else {
        return false;
    };
    // SAFETY: the two counts and Copy payload fit the host allocation,
    // and the validated Rc mover consumes it exactly once.
    unsafe {
        rc.cast::<usize>().write(1);
        rc.add(8).cast::<usize>().write(1);
        rc.add(16).cast::<T>().write(payload);
        (s.push)(list.cast(), rc.cast(), vtable);
    }
    true
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn vacant_named_slot(
    id: *const u8,
    layout: input_locators::ElementIdLayout,
    list: *const u8,
    matches: impl FnOnce(&[u8]) -> bool,
) -> bool {
    unsafe {
        list.add(16).cast::<usize>().read_unaligned() == 0
            && inspect_element_id(id, layout, matches) == Some(true)
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn inspect_element_id<T>(
    id: *const u8,
    layout: input_locators::ElementIdLayout,
    compare: impl FnOnce(&[u8]) -> T,
) -> Option<T> {
    if unsafe { id.read() } != layout.name_tag {
        return None;
    }
    let name = unsafe { crate::native_shared_string::read(id.add(layout.shared)) }?;
    Some(compare(name.as_bytes()))
}

#[cfg(all(test, feature = "native-development-hooks", target_arch = "x86_64"))]
#[test]
fn borrowed_element_names_ignore_inactive_storage() {
    let layout = input_locators::ElementIdLayout {
        offset: 0,
        name_tag: 3,
        shared: 8,
        bytes: 40,
    };
    let mut slot = std::mem::MaybeUninit::<[u8; 40]>::uninit();
    let id = slot.as_mut_ptr().cast::<u8>();
    // Only the active fields are initialized. Never construct an owned ID.
    unsafe {
        for tag in [0xff, 0, 1, 2, 4] {
            id.write(tag);
            assert_eq!(inspect_element_id(id, layout, |_| true), None);
        }
        id.write(layout.name_tag);
        id.add(8).write(8);
        std::ptr::copy_nonoverlapping(b"edited-1".as_ptr(), id.add(9), 8);
        let mut list = [0usize; 3];
        let vacant = |list: &[usize; 3], expected: &[u8]| {
            vacant_named_slot(id, layout, list.as_ptr().cast(), |s| s == expected)
        };
        assert!(vacant(&list, b"edited-1"));
        assert!(!vacant(&list, b"edited-2"));
        list[2] = 1;
        assert!(!vacant(&list, b"edited-1"));
        assert_eq!(
            inspect_element_id(id, layout, |s| s == b"edited-1"),
            Some(true)
        );
        id.add(8).write(0x20);
        assert_eq!(inspect_element_id(id, layout, |_| true), None);
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClickPreflight(ClickSymbols);
pub fn preflight_clicks(
    image: &ReferenceScan<'_, '_>,
    accessor: usize,
    div: &phoenix_sigs::desktop::DivLayout,
    push: usize,
    id: usize,
    propagate: usize,
    mouse: MouseLayout,
) -> Result<ClickPreflight, String> {
    let layout = input_locators::clicks_scanned(image, accessor, div.interactivity_size, mouse)?;
    let default_prevented = input_locators::default_prevented(image, propagate)?;
    let element_id =
        input_locators::element_id(image, id, accessor, div.size, div.interactivity_size)?;
    if layout.up + mouse.bytes > layout.bytes
        || layout.down + mouse.bytes > layout.bytes
        || layout.marker >= layout.bytes
        || layout.listeners + 24 > div.interactivity_size
        || element_id.offset + element_id.bytes > div.interactivity_size
        || element_id.shared + size_of::<crate::gpui::SharedString>() > element_id.bytes
        || element_id.name_tag == 0xff
    {
        return Err("native click ownership/layout exceeds validated storage".into());
    }
    if !image.is_function(push) || !image.is_function(id) {
        return Err("native click builders did not validate".into());
    }
    // SAFETY: push is the independently validated Vec<fat-pointer> mover; it neither clones nor
    // drops the moved value, and the native click Vec owns the same 16-byte native Rc trait object.
    let symbols = {
        ClickSymbols {
            layout,
            interactivity: div.interactivity,
            push: unsafe { std::mem::transmute::<usize, PushFat>(push) },
            id: element_id,
            propagate,
            default_prevented,
        }
    };
    Ok(ClickPreflight(symbols))
}
pub fn install_clicks(prepared: ClickPreflight) {
    let _ = CLICKS.set(prepared.0);
}
/// Bind a native completed primary-click listener. Native GPUI owns drag cancellation and Rc drop.
/// `id` must remain stable for the lifetime of this element identity (for example, its message ID).
pub fn bind_click(
    div: crate::gpui::RawDiv,
    id: &str,
    token: u64,
    vtable: &'static crate::gpui::RcFnVtbl,
) -> Option<crate::gpui::RawDiv> {
    // SAFETY: this native Rc is initialized by the host allocator and its payload matches vtable.
    unsafe { bind_click_payload(div, id, vtable, || crate::gpui::alloc_rc_u64(token)) }
}
pub fn clicks_ready() -> bool {
    CLICKS.get().is_some()
}
/// Give a fresh Div an owned native ElementId without installing an input listener.
pub fn identified_div(mut div: crate::gpui::RawDiv, id: &str) -> Option<crate::gpui::RawDiv> {
    identify_div_in_place(&mut div, id).then_some(div)
}

/// Keep the caller's native owner armed if the fresh Div cannot accept an ID.
pub(crate) fn identify_div_in_place(div: &mut crate::gpui::RawDiv, id: &str) -> bool {
    let Some(s) = CLICKS.get() else {
        return false;
    };
    // SAFETY: the same locator-validated fresh Interactivity/ElementId used by bind_click_payload.
    unsafe {
        let interactivity = div
            .as_mut_ptr()
            .add(s.interactivity)
            .cast::<*mut u8>()
            .read_unaligned();
        if interactivity.is_null() || interactivity.add(s.id.offset).read() != 0xff {
            return false;
        }
        let native_id = interactivity.add(s.id.offset);
        native_id.write_bytes(0, s.id.bytes);
        native_id.write(s.id.name_tag);
        native_id
            .add(s.id.shared)
            .cast::<crate::gpui::SharedString>()
            .write_unaligned(crate::gpui::SharedString::from_str(id));
    }
    true
}
/// Transfer an owned native Rc callback to this Div's completed-click listener list.
/// The factory is called only after the Div and listener storage have validated.
/// # Safety
/// `allocate` must return a host-allocated Rc header (strong=weak=1) immediately followed by
/// a fully initialized payload matching `vtable`. Native GPUI takes ownership on success.
pub unsafe fn bind_click_payload(
    mut div: crate::gpui::RawDiv,
    id: &str,
    vtable: &'static crate::gpui::RcFnVtbl,
    allocate: impl FnOnce() -> Option<*mut crate::gpui::RcInner>,
) -> Option<crate::gpui::RawDiv> {
    unsafe { bind_click_payload_in_place(&mut div, id, vtable, allocate) }.then_some(div)
}
/// Bind while the caller retains ownership of the complete constructed Div. On refusal the
/// caller still owns its storage and can run the matching native destructor.
/// # Safety
/// `div` is a complete native Div from the published builders. The callback factory has the
/// same host-Rc/payload contract as `bind_click_payload`; success transfers it to the Div.
pub(crate) unsafe fn bind_click_payload_in_place(
    div: &mut crate::gpui::RawDiv,
    id: &str,
    vtable: &'static crate::gpui::RcFnVtbl,
    allocate: impl FnOnce() -> Option<*mut crate::gpui::RcInner>,
) -> bool {
    let Some(s) = CLICKS.get() else {
        return false;
    };
    // SAFETY: independently validated offsets point to the owned Interactivity and click Vec;
    // the host owns this Rc allocation after push and dispatches its four-argument Fn callback.
    unsafe {
        let interactivity = div
            .as_mut_ptr()
            .add(s.interactivity)
            .cast::<*mut u8>()
            .read_unaligned();
        if interactivity.is_null() || interactivity.add(s.id.offset).read() != 0xff {
            return false;
        }
        let Some(callback) = allocate() else {
            return false;
        };
        let native_id = interactivity.add(s.id.offset);
        native_id.write_bytes(0, s.id.bytes);
        native_id.write(s.id.name_tag);
        native_id
            .add(s.id.shared)
            .cast::<crate::gpui::SharedString>()
            .write_unaligned(crate::gpui::SharedString::from_str(id));
        (s.push)(
            interactivity.add(s.layout.listeners).cast(),
            callback,
            vtable,
        );
    }
    true
}
fn decode_click(
    bytes: &[u8],
    layout: input_locators::ClickLayout,
    mouse: MouseLayout,
) -> Option<CompletedClick> {
    if bytes.len() < layout.bytes || *bytes.get(layout.marker)? > 1 {
        return None;
    }
    let down = decode(bytes.get(layout.down..layout.down + mouse.bytes)?, mouse)?;
    let up = decode(bytes.get(layout.up..layout.up + mouse.bytes)?, mouse)?;
    (down.primary && up.primary).then_some(CompletedClick {
        count: down.count,
        ctrl: up.ctrl,
        shift: up.shift,
    })
}
/// Decode a scoped copy made by the stock channel handler. Its absent
/// variant initializes only the marker. Never interpret that as a click.
#[cfg(target_arch = "x86_64")]
pub(crate) fn scoped_primary_click(event: &[u8; 48]) -> Option<CompletedClick> {
    let layout = CLICKS.get()?.layout;
    if (layout.up, layout.down, layout.marker, layout.bytes) != (0, 24, 46, 48) {
        return None;
    }
    decode_click(event, layout, *MOUSE.get()?)
}

/// # Safety
/// `event` must be the live ClickEvent supplied by our verified native completed-click binding.
pub unsafe fn completed_click(event: *const c_void) -> Option<CompletedClick> {
    if event.is_null() {
        return None;
    }
    let layout = CLICKS.get()?.layout;
    let mouse = *MOUSE.get()?;
    // SAFETY: native callback and validated mouse/ClickEvent layouts establish these initialized bytes.
    decode_click(
        unsafe { std::slice::from_raw_parts(event.cast::<u8>(), layout.bytes) },
        layout,
        mouse,
    )
}
/// # Safety
/// `app` must be the live App supplied to a native GPUI input callback.
pub unsafe fn stop_propagation(app: *mut c_void) {
    if app.is_null() {
        return;
    }
    if let Some(s) = CLICKS.get() {
        // SAFETY: the App propagation field was independently located from native backdrop dispatch.
        unsafe { app.cast::<u8>().add(s.propagate).write(0) };
    }
}
#[cfg(test)]
mod completed_tests {
    use super::*;
    #[test]
    fn completed_click_uses_down_count_and_up_modifiers() {
        let mouse = MouseLayout {
            position: 0,
            click_count: 8,
            button: 16,
            control: 17,
            alt: 18,
            shift: 19,
            platform: 20,
            function: 21,
            first_mouse: 22,
            bytes: 24,
        };
        let layout = input_locators::ClickLayout {
            up: 0,
            down: 24,
            marker: 46,
            bytes: 48,
            listeners: 0,
        };
        let mut event = [0u8; 48];
        event[8..16].copy_from_slice(&1u64.to_le_bytes());
        event[32..40].copy_from_slice(&2u64.to_le_bytes());
        event[16] = 2;
        event[40] = 2;
        event[19] = 1;
        assert_eq!(
            decode_click(&event, layout, mouse),
            Some(CompletedClick {
                count: 2,
                ctrl: false,
                shift: true
            })
        );
        event[46] = 2;
        assert_eq!(decode_click(&event, layout, mouse), None);
        event[46] = 0;
        event[16] = 3;
        assert_eq!(decode_click(&event, layout, mouse), None);
    }
}

/// Prevent this native event's default behavior without stopping propagation to other listeners.
/// # Safety
/// `window` must be the live Window supplied to a native GPUI input callback.
pub unsafe fn prevent_default(window: *mut c_void) {
    if window.is_null() {
        return;
    }
    if let Some(s) = CLICKS.get() {
        // SAFETY: native Window dispatch reset/result and native keyboard activation independently
        // validated this byte as default_prevented, distinct from App.propagate_event.
        unsafe { window.cast::<u8>().add(s.default_prevented).write(1) };
    }
}

