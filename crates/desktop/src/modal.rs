//! Native Mana modal service adapted from Sunbird (MIT); see THIRD_PARTY_NOTICES.md.
//! One shared overlay hook owns all native feature dialogs.
use crate::{
    gpui::{self, RawAnyElement, RawDiv, RcFnVtbl, Scratch, SharedString, W_FULL, gpui_px},
    reference_scan::ReferenceScan,
    refresh,
};
use phoenix_hook::image::Image;
use phoenix_sigs::desktop::{self, ModalLayout, layout};
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    mem::MaybeUninit,
    ptr,
    sync::{
        Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

#[path = "focus.rs"]
mod focus;
#[cfg(target_arch = "x86_64")]
use focus::focused_log;
#[cfg(target_arch = "x86_64")]
pub(crate) use focus::zoom_gear::{
    focus as focus_image_zoom_gear, live as image_zoom_gear_live,
    notify as notify_image_zoom_settings, offer as offer_image_zoom_gear,
    wrap as wrap_image_zoom_gear,
};
#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "notice_banner.rs"]
mod notice_banner;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use notice_banner::{
    alert_active, alert_focus, alert_pointer, clear_relationship, finish_alert_log, paint_alert,
    publish_relationship,
};
#[path = "modal_options.rs"]
mod options;
#[path = "modal_toast.rs"]
mod toast;
pub(crate) use toast::{success_toast, toast_text};
type Modal = Scratch<{ layout::SCRATCH_CAP }>;
#[repr(C)]
struct Elements {
    cap: usize,
    ptr: *mut RawAnyElement,
    len: usize,
}
type Overlay = unsafe extern "C" fn(
    *mut Elements,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> *mut Elements;
type OverlayWithFlag = unsafe extern "C" fn(
    *mut Elements,
    *mut c_void,
    *mut c_void,
    u8,
    *mut c_void,
    *mut c_void,
) -> *mut Elements;
enum OverlayOriginal {
    Legacy(Overlay),
    WithFlag(OverlayWithFlag),
}
type Settings = unsafe extern "C" fn(
    *mut RawAnyElement,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> *mut RawAnyElement;
type New = unsafe extern "C" fn(*mut Modal, *const SharedString) -> *mut Modal;
type Child = unsafe extern "C" fn(*mut Modal, *mut Modal, *mut RawDiv) -> *mut Modal;
type Into = unsafe extern "C" fn(*mut RawAnyElement, *mut Modal) -> *mut RawAnyElement;
type Push = unsafe extern "C" fn(*mut Elements, *mut RawAnyElement);
type DivId = unsafe extern "C" fn(*mut RawDiv, *mut RawDiv, *const u8, usize) -> *mut RawDiv;
struct Symbols {
    new: New,
    child: Child,
    into: Into,
    push: Push,
    layout: ModalLayout,
    propagate: usize,
    width: usize,
    div_id: DivId,
}
// SAFETY: immutable function pointers and validated offsets into the current process.
unsafe impl Send for Symbols {}
unsafe impl Sync for Symbols {}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
static ORIGINAL: OnceLock<OverlayOriginal> = OnceLock::new();
static SETTINGS: OnceLock<Settings> = OnceLock::new();
pub type Render = fn(*mut c_void, *mut c_void) -> Option<RawDiv>;
#[derive(Clone, Copy)]
struct Active {
    id: u64,
    title: &'static str,
    render: Render,
    closed: fn(),
    width: Option<f32>,
    #[cfg(feature = "native-development-hooks")]
    initial_field: Option<&'static str>,
    #[cfg(feature = "native-development-hooks")]
    popup: Option<Popup>,
}

#[cfg(feature = "native-development-hooks")]
#[derive(Clone, Copy)]
struct Popup {
    origin: [f32; 2],
    width: f32,
    navigate: fn(u64, PopupKey, *mut c_void, *mut c_void),
}

#[cfg(any(feature = "native-development-hooks", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub(crate) enum PopupKey {
    Up,
    Down,
    Confirm,
}
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

type Notify = unsafe extern "C" fn(*mut crate::native_entities::RawContext);
static NOTIFY: OnceLock<Notify> = OnceLock::new();
#[derive(Clone, Copy)]
struct Mounted {
    panel: u64,
    window: u64,
    workspace: [u32; 2],
}
thread_local! {
    static MOUNTED: std::cell::Cell<Option<Mounted>> = const {std::cell::Cell::new(None)};
}

/// # Safety
/// Supply only the generic Context::notify verified by Commands preflight.
pub(crate) unsafe fn register_notify(notify: usize) {
    if notify != 0 {
        let _ = NOTIFY.set(unsafe { std::mem::transmute::<usize, Notify>(notify) });
    }
}

/// Queue GPUI invalidation from an input callback after all Store leases end.
/// The owner check uses this dispatch's Window and App. Neither is retained.
pub(crate) fn notify_owner(
    window: *mut c_void,
    app: *mut c_void,
    workspace: [u32; 2],
) -> Option<()> {
    #[cfg(target_arch = "x86_64")]
    if !window.is_null() && !app.is_null() {
        return unsafe {
            crate::workspace_route::notify_workspace(window, app, workspace, *NOTIFY.get()?)
        };
    }
    None
}

/// A sidebar commit can land in the overlay after the list has already
/// measured this frame. Notify its current Workspace once for the next pass.
/// # Safety
/// Caller is in the verified Workspace render and holds no Store lease.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn notify_after_commit(window: *mut c_void, app: *mut c_void) {
    if let Some(notify) = NOTIFY.get() {
        // SAFETY: use only the live context on this render stack. No retained
        // addresses and no nested call to the renderer or entity update.
        let _ = unsafe {
            crate::workspace_route::with_current_render_context(window, app, |cx| {
                notify(cx);
                Ok(())
            })
        };
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn remember_workspace(window: *mut c_void, app: *mut c_void) {
    MOUNTED.set((|| {
        let panel = active_id()?;
        let key = crate::message_click_runtime::official_window_key(window)?;
        // SAFETY: this is called only inside the original Workspace overlay
        // render. The context is borrowed synchronously for its identity.
        let workspace = unsafe {
            crate::workspace_route::with_current_render_context(window, app, |cx| {
                Ok([(*cx).weak.lo, (*cx).weak.hi])
            })
        }
        .ok()?;
        Some(Mounted {
            panel,
            window: key,
            workspace,
        })
    })());
}

fn matching_owner(
    mounted: Mounted,
    id: Option<u64>,
    window: Option<u64>,
    settings: bool,
) -> Option<[u32; 2]> {
    (!settings && id == Some(mounted.panel) && window == Some(mounted.window))
        .then_some(mounted.workspace)
}

pub(crate) fn notify_input(window: *mut c_void, app: *mut c_void) -> Option<()> {
    #[cfg(target_arch = "x86_64")]
    {
        if IN_SETTINGS.load(Ordering::Acquire) {
            return crate::gpui::notification_log_panel::notify(window, app)
                .or_else(|| notify_settings(window, app));
        }
        if crate::server_info::panel_open() {
            return crate::server_info::native::notify_event(window, app);
        }
        let owner = matching_owner(
            MOUNTED.get()?,
            active_id(),
            crate::message_click_runtime::official_window_key(window),
            IN_SETTINGS.load(Ordering::Acquire),
        )?;
        return notify_owner(window, app, owner);
    }
    #[cfg(not(target_arch = "x86_64"))]
    None
}

/// The Settings page is a cached view: a platform redraw alone reuses its last frame, so a
/// modal opened or closed from a Settings click stays unpainted until some other input.
/// Notify the live UserSettings owner retained by the Plugins or Main tab of this window.
pub(crate) fn notify_settings(window: *mut c_void, app: *mut c_void) -> Option<()> {
    #[cfg(target_arch = "x86_64")]
    {
        if window.is_null() || app.is_null() {
            return None;
        }
        return notify_image_zoom_settings(window, app)
            .or_else(|| crate::gpui::notification_log_panel::notify_host(window, app));
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (window, app);
        None
    }
}

#[test]
fn pin_dms_modal_redraw_requires_the_current_workspace_panel() {
    let owner = Mounted {
        panel: 12,
        window: 1,
        workspace: [3, 7],
    };
    assert_eq!(
        matching_owner(owner, Some(12), Some(1), false),
        Some([3, 7])
    );
    for (id, window, settings) in [(12, 1, true), (11, 1, false), (12, 2, false)] {
        assert_eq!(
            matching_owner(owner, Some(id), Some(window), settings),
            None
        );
    }
    assert!(matching_owner(owner, None, Some(1), false).is_none());
}
static NEXT_MODAL: AtomicU64 = AtomicU64::new(1);
static HISTORY: Mutex<Vec<Active>> = Mutex::new(Vec::new());
pub fn available() -> bool {
    SYMBOLS.get().is_some()
}
fn has_overlay() -> bool {
    // Both post-render paths reach this even after the last modal closes.
    toast::after_render() || active().is_some()
}
static IN_SETTINGS: AtomicBool = AtomicBool::new(false);
static SETTINGS_AT: AtomicU64 = AtomicU64::new(0);
static RECHECK: AtomicBool = AtomicBool::new(false);
static PRESS_IN_CARD: AtomicBool = AtomicBool::new(false);
fn epoch() -> u64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    u64::try_from(
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}
pub fn open(title: &'static str, render: Render, closed: fn()) {
    open_options(title, render, closed, None);
}
/// Display a non-dimming, dismissible native overlay at a verified client position.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn open_popup(
    origin: [f32; 2],
    width: f32,
    render: Render,
    closed: fn(),
    navigate: fn(u64, PopupKey, *mut c_void, *mut c_void),
) -> u64 {
    install_active(Active {
        id: NEXT_MODAL.fetch_add(1, Ordering::Relaxed),
        title: "",
        render,
        closed,
        width: None,
        initial_field: None,
        popup: Some(Popup {
            origin,
            width,
            navigate,
        }),
    })
}
/// Give a native scrollable Div a stable identity using the existing modal locator's builder.
pub fn identified_div(mut div: RawDiv, id: &'static str) -> Option<RawDiv> {
    let symbols = SYMBOLS.get()?;
    let mut out = RawDiv::zeroed();
    // SAFETY: this is the validated four-argument Div::id mover. Static text outlives its native ID.
    unsafe { (symbols.div_id)(&raw mut out, &raw mut div, id.as_ptr(), id.len()) };
    Some(out)
}
/// Choose a native size class for forms, leaving content height to Phoenix.
pub fn open_with_width(title: &'static str, render: Render, closed: fn(), width: f32) {
    open_options(title, render, closed, Some(width.clamp(320.0, 1600.0)));
}
/// The panel render must bind the named field to the current panel ID before focus.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn open_with_initial_field(
    title: &'static str,
    render: Render,
    closed: fn(),
    width: f32,
    key: &'static str,
) {
    install_active(Active {
        id: NEXT_MODAL.fetch_add(1, Ordering::Relaxed),
        title,
        render,
        closed,
        width: Some(width.clamp(320.0, 1600.0)),
        initial_field: Some(key),
        popup: None,
    });
}
fn open_options(title: &'static str, render: Render, closed: fn(), width: Option<f32>) {
    install_active(Active {
        id: NEXT_MODAL.fetch_add(1, Ordering::Relaxed),
        title,
        render,
        closed,
        width,
        #[cfg(feature = "native-development-hooks")]
        initial_field: None,
        #[cfg(feature = "native-development-hooks")]
        popup: None,
    });
}
fn install_active(active: Active) -> u64 {
    let previous = ACTIVE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .replace(active);
    if let Some(previous) = previous {
        HISTORY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(previous);
    }
    refresh::redraw();
    active.id
}
pub fn close() {
    close_top(true);
}
// Enqueue the change before close() drops the panel's owner identity. GPUI
// consumes the notification after input dispatch, with the new stack in place.
fn close_from_input(window: *mut c_void, app: *mut c_void) {
    let _ = notify_input(window, app);
    #[cfg(target_arch = "x86_64")]
    if crate::plugin_settings::zoom_keyboard::owns_window(window) {
        // This was opened from the gear's owned focus anchor. Restore it
        // synchronously in the matching native window and discard the generic return.
        close_top(false);
        focus_image_zoom_gear(window, app);
        let _ = notify_image_zoom_settings(window, app);
        return;
    }
    close();
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn close_from_settings_keys(window: *mut c_void, app: *mut c_void) {
    close_from_input(window, app);
}
fn close_top(restore: bool) {
    let previous = HISTORY.lock().unwrap_or_else(PoisonError::into_inner).pop();
    let closed = std::mem::replace(
        &mut *ACTIVE.lock().unwrap_or_else(PoisonError::into_inner),
        previous,
    );
    if previous.is_none() {
        IN_SETTINGS.store(false, Ordering::Release);
    }
    if let Some(closed) = closed {
        focus::release(closed.id, restore);
        (closed.closed)();
    }
    refresh::redraw();
}

#[cfg(target_arch = "x86_64")]
fn retire_expired_log(window: *mut c_void, app: *mut c_void) {
    use crate::gpui::notification_log_panel as log;
    if !IN_SETTINGS.load(Ordering::Acquire) {
        return;
    }
    let Some(root) = log::expired(window, app) else {
        return;
    };
    let Some(top) = active_id() else { return };
    if top != root {
        let parent = HISTORY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .map(|p| p.id);
        if !log::settings_child(top) || parent != Some(root) {
            return;
        }
        close_top(false);
    }
    // Both previous focus handles belong to the retired Settings screen.
    // Drop them without focusing an invisible control or an unrelated modal.
    if active_id() == Some(root) {
        close_top(false);
    }
}
fn active() -> Option<Active> {
    *ACTIVE.lock().unwrap_or_else(PoisonError::into_inner)
}
/// Compare-only identity of this panel instance, independent of title or render callback.
pub(crate) fn active_id() -> Option<u64> {
    active().map(|panel| panel.id)
}
pub(crate) fn has_open_panel() -> bool {
    active().is_some()
}
static CLOSE: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: closed as *const c_void,
    call_mut: closed as *const c_void,
    call: closed as *const c_void,
    extra: ptr::null(),
};
// Modal::on_close passes (payload, Window, App), without a click event.
unsafe extern "C" fn closed(panel: *const u64, window: *mut c_void, app: *mut c_void) {
    if panel.is_null() {
        return;
    }
    // SAFETY: this is the u64 payload in the callback Rc built below.
    // Copy before closing, as a close can release the original listener.
    let id = unsafe { *panel };
    let _ = std::panic::catch_unwind(|| {
        // This UI-thread callback must identify its child before popping
        // history or scheduling focus restoration on the parent.
        if id != 0 && active_id() == Some(id) {
            close_from_input(window, app);
        }
    });
}
unsafe extern "C" fn noop(_: *mut u8) {}
static SCRIM: RcFnVtbl = RcFnVtbl {
    drop_in_place: noop as *const c_void,
    size: 0,
    align: 1,
    call_once: scrim_press as *const c_void,
    call_mut: scrim_press as *const c_void,
    call: scrim_press as *const c_void,
    extra: ptr::null(),
};
static CARD: RcFnVtbl = RcFnVtbl {
    drop_in_place: noop as *const c_void,
    size: 0,
    align: 1,
    call_once: card_press as *const c_void,
    call_mut: card_press as *const c_void,
    call: card_press as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn scrim_press(
    _: *const u8,
    _: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    app: *mut u8,
) {
    let _ = std::panic::catch_unwind(|| {
        if phase == 1 {
            PRESS_IN_CARD.store(false, Ordering::Relaxed);
            return;
        }
        let Some(s) = SYMBOLS.get() else {
            return;
        };
        // SAFETY: GPUI's live dispatch arguments and validated App propagation offset.
        unsafe {
            if phase != 0 || app.is_null() || !crate::input::mouse_hitbox_hovered(hitbox, window) {
                return;
            }
            app.add(s.propagate).write(0);
        }
        if !PRESS_IN_CARD.swap(false, Ordering::Relaxed) {
            close_from_input(window.cast_mut(), app.cast());
        }
    });
}
unsafe extern "C" fn card_press(
    _: *const u8,
    _: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    _: *mut u8,
) {
    if phase == 0 && SYMBOLS.get().is_some() {
        // SAFETY: GPUI provides live hitbox and window references during dispatch.
        if unsafe { crate::input::mouse_hitbox_hovered(hitbox, window) } {
            PRESS_IN_CARD.store(true, Ordering::Relaxed);
        }
    }
}
fn listener(div: &mut RawDiv, vtable: &'static RcFnVtbl) {
    // SAFETY: owned modal Div; CARD/SCRIM are stateless, align-one, six-argument callbacks.
    let _ = unsafe { crate::input::bind_mouse_down_stateless(div, vtable) };
}
/// Standalone startup entry. The shared startup owner instead prepares all modules with one scan.
pub fn install(image: &Image<'static>) -> Result<(), String> {
    let mouse = crate::input::prepare(image)?.mouse();
    let prepared = {
        let scan = ReferenceScan::new(image);
        prepare_scanned(&scan, mouse)?
    }; // Drop all immutable image indexes before the first hook write.
    attach_prepared(image, prepared)
}
/// Owned read-only discovery result. No image/index, native App or Window borrow escapes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    modal: desktop::Modal,
    settings: usize,
    width: usize,
    div: desktop::DivLayout,
    prologue: desktop::Prologue,
    focus: focus::Prepared,
    clicks: crate::input::ClickPreflight,
    mouse_down: crate::input::MouseDownPreflight,
}
impl Prepared {
    #[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
    pub(crate) fn refresh_mouse(&mut self, scan: &ReferenceScan<'_, '_>) -> Result<(), String> {
        self.mouse_down = crate::input::preflight_mouse_down(
            scan,
            &self.div,
            self.modal.dismiss,
            crate::config::StartupChecks::Profile,
        )?;
        Ok(())
    }

    pub(crate) fn dismiss_metadata(&self) -> desktop::Dismiss {
        self.modal.dismiss
    }
    pub(crate) fn focus_metadata(&self) -> (usize, usize, crate::focus_locators::FocusState) {
        self.focus.metadata()
    }
}
pub(crate) fn prepare_scanned(
    image: &ReferenceScan<'_, '_>,
    mouse: crate::input_locators::MouseLayout,
) -> Result<Prepared, String> {
    let address = gpui::div_into_any_addr().ok_or("native Div conversion unavailable")?;
    let gpui_layout = gpui::layout().ok_or("native widget layouts unavailable")?;
    if !gpui::supports_push_any() {
        return Err("native AnyElement child unavailable".into());
    }
    prepare_native(image, mouse, address, gpui_layout.div)
}
// Pure preparation is shared with the opt-in file-only integration fixture. It never needs
// to publish fake global builder pointers or call native code to validate the complete plan.
pub(crate) fn prepare_native(
    image: &ReferenceScan<'_, '_>,
    mouse: crate::input_locators::MouseLayout,
    address: usize,
    div: desktop::DivLayout,
) -> Result<Prepared, String> {
    prepare_for(
        image,
        mouse,
        address,
        div,
        crate::config::StartupChecks::DEFAULT,
    )
}

pub(crate) fn prepare_for(
    image: &ReferenceScan<'_, '_>,
    mouse: crate::input_locators::MouseLayout,
    address: usize,
    div: desktop::DivLayout,
    checks: crate::config::StartupChecks,
) -> Result<Prepared, String> {
    let m = desktop::modal(image, address, &div)?;
    let settings = desktop::settings_layer(image)?;
    let mouse_down = crate::input::preflight_mouse_down(image, &div, m.dismiss, checks)?;
    let width = options::width_scanned(image, m.modal_new, m.layout.scale, m.layout.size)?;
    let focus = focus::preflight(
        image,
        settings,
        address,
        &div,
        m.dismiss.propagate_event,
        checks,
    )?;
    let clicks = crate::input::preflight_clicks(
        image,
        focus.interactivity_accessor(),
        &div,
        m.dismiss.listener_push,
        m.div_id,
        m.dismiss.propagate_event,
        mouse,
    )?;
    let prologue = desktop::Prologues::of(phoenix_hook::x86::Abi::of(image)).frame;
    if !prologue.at(image, m.overlay_render) || !prologue.at(image, settings) {
        return Err("native modal attachment prologue changed".into());
    }
    Ok(Prepared {
        modal: m,
        settings,
        width,
        div,
        prologue,
        focus,
        clicks,
        mouse_down,
    })
}
/// Attach only after the startup owner drops its immutable scan, before native entry.
/// Every locator and buffer check was completed by prepare_scanned; this path never rescans.
pub(crate) fn attach_prepared(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let Prepared {
        modal: m,
        settings,
        width,
        div,
        prologue: pro,
        focus,
        clicks,
        mouse_down,
    } = prepared;
    focus::install(image, &div, m.dismiss.propagate_event, focus)?;
    crate::input::install_clicks(clicks);
    crate::input::install_mouse_down(mouse_down);
    refresh::set_validation_offset(m.window_validation_offset);
    // SAFETY: all builder ABIs and field offsets are validated by the binary locators.
    let s = unsafe {
        Symbols {
            width,
            div_id: std::mem::transmute::<usize, DivId>(m.div_id),
            new: std::mem::transmute::<usize, New>(m.modal_new),
            child: std::mem::transmute::<usize, Child>(m.modal_child_div),
            into: std::mem::transmute::<usize, Into>(m.modal_into_any),
            push: std::mem::transmute::<usize, Push>(m.vec_push_any),
            layout: m.layout,
            propagate: m.dismiss.propagate_event,
        }
    };
    let _ = SYMBOLS.set(s);
    // SAFETY: installed before application entry; each detour matches the locator-verified ABI.
    unsafe {
        let original = image
            .hook_entry(
                m.overlay_render,
                pro.pattern,
                pro.len,
                match m.overlay_abi {
                    desktop::OverlayAbi::Legacy => overlay as *const () as usize,
                    desktop::OverlayAbi::WithFlag => overlay_with_flag as *const () as usize,
                },
            )
            .map_err(|e| e.to_string())?;
        let _ = ORIGINAL.set(match m.overlay_abi {
            desktop::OverlayAbi::Legacy => {
                OverlayOriginal::Legacy(std::mem::transmute::<usize, Overlay>(original))
            }
            desktop::OverlayAbi::WithFlag => {
                OverlayOriginal::WithFlag(std::mem::transmute::<usize, OverlayWithFlag>(original))
            }
        });
        let original = image
            .hook_entry(
                settings,
                pro.pattern,
                pro.len,
                settings_layer as *const () as usize,
            )
            .map_err(|e| e.to_string())?;
        let _ = SETTINGS.set(std::mem::transmute::<usize, Settings>(original));
    }
    crate::ui_queue::ready();
    Ok(())
}
unsafe extern "C" fn overlay(
    out: *mut Elements,
    workspace: *mut c_void,
    arg: *mut c_void,
    window: *mut c_void,
    cx: *mut c_void,
) -> *mut Elements {
    let Some(original) = ORIGINAL.get() else {
        return out;
    };
    before_overlay(window, cx);
    // SAFETY: native arguments forwarded unchanged to original.
    let Some(result) =
        (unsafe { forward_overlay(original, out, workspace, arg, None, window, cx) })
    else {
        return out;
    };
    unsafe { after_overlay(result, out, workspace, window, cx) }
}

unsafe extern "C" fn overlay_with_flag(
    out: *mut Elements,
    workspace: *mut c_void,
    arg: *mut c_void,
    flag: u8,
    window: *mut c_void,
    cx: *mut c_void,
) -> *mut Elements {
    let Some(original) = ORIGINAL.get() else {
        return out;
    };
    before_overlay(window, cx);
    // SAFETY: the discovered six-argument ABI includes this untouched flag.
    let Some(result) =
        (unsafe { forward_overlay(original, out, workspace, arg, Some(flag), window, cx) })
    else {
        return out;
    };
    unsafe { after_overlay(result, out, workspace, window, cx) }
}

/// Register row listeners before the native renderer creates this frame's message elements.
/// The consumer snapshots configuration and installs thread input only; it acquires no native
/// model/Store lease and receives no borrowed App pointer here.
fn before_overlay(window: *mut c_void, cx: *mut c_void) {
    if !window.is_null() && !cx.is_null() {
        crate::message_click_runtime::reconcile_ui();
        let _ = crate::input::attach_current_thread();
    }
}

unsafe fn forward_overlay(
    original: &OverlayOriginal,
    out: *mut Elements,
    workspace: *mut c_void,
    arg: *mut c_void,
    flag: Option<u8>,
    window: *mut c_void,
    cx: *mut c_void,
) -> Option<*mut Elements> {
    match (original, flag) {
        (OverlayOriginal::Legacy(f), None) => Some(unsafe { f(out, workspace, arg, window, cx) }),
        (OverlayOriginal::WithFlag(f), Some(flag)) => {
            Some(unsafe { f(out, workspace, arg, flag, window, cx) })
        }
        _ => None,
    }
}

unsafe fn after_overlay(
    result: *mut Elements,
    out: *mut Elements,
    workspace: *mut c_void,
    window: *mut c_void,
    cx: *mut c_void,
) -> *mut Elements {
    #[cfg(all(windows, target_arch = "x86_64"))]
    let mut show_notice = false;
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    let show_notice = false;
    if crate::startup_health::needs_frame()
        && !out.is_null()
        && result == out
        && !workspace.is_null()
        && !window.is_null()
        && !cx.is_null()
    {
        // The original validated Workspace renderer returned. Verify its live current owner in
        // the same borrowed render scope before accepting application progress for this attempt.
        let app = unsafe { *cx.cast::<*mut c_void>() };
        if !app.is_null() {
            let current = unsafe {
                crate::workspace_route::during_render(workspace, window, cx, || {
                    crate::workspace_route::verify_current_render_owner(window, app).is_ok()
                })
            };
            if current {
                crate::startup_health::verified_frame();
            }
        }
    }
    if !window.is_null() && !cx.is_null() {
        // SAFETY: this native render receives Context<T>, whose first field is the live App.
        let app = unsafe { *cx.cast::<*mut c_void>() };
        #[cfg(all(windows, target_arch = "x86_64"))]
        if !app.is_null() && result == out && !out.is_null() && !workspace.is_null() {
            let _ = std::panic::catch_unwind(|| {
                retire_expired_log(window, app);
                if crate::plugin_settings::zoom_keyboard::expired(window) {
                    close_top(false);
                }
            });
        }
        focus::restore(window, app);
        // The Workspace borrow is available only after the native owned result was returned.
        unsafe {
            if !out.is_null() && result == out {
                crate::workspace_route::during_render(workspace, window, cx, || {
                    let _ = std::panic::catch_unwind(|| crate::pin_dms::menu::observe(window, app));
                    #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
                    if crate::message_logger_background::has_session()
                        || crate::message_logger_ui::panel_open()
                    {
                        let _ = std::panic::catch_unwind(|| {
                            crate::message_logger_ui::observe(window, app);
                        });
                    }
                    #[cfg(all(
                        feature = "native-development-hooks",
                        windows,
                        target_arch = "x86_64"
                    ))]
                    {
                        let _ = std::panic::catch_unwind(|| {
                            crate::message_logger_fixture::drain(window, app);
                            crate::message_logger_ui::observe(window, app);
                        });
                    }
                    #[cfg(target_arch = "x86_64")]
                    {
                        let _ = std::panic::catch_unwind(|| {
                            crate::relationship_notifier::native::observe(window, app);
                        });
                    }
                    crate::ui_queue::drain(window, app, true);
                    #[cfg(target_arch = "x86_64")]
                    {
                        show_notice =
                            std::panic::catch_unwind(|| notice_banner::observe(window, app))
                                .unwrap_or(false);
                    }
                });
            } else {
                crate::ui_queue::drain(window, app, false);
            }
        };
        #[cfg(target_arch = "x86_64")]
        if crate::plugin_settings::zoom_keyboard::is_open() {
            // The Settings page can be cached on a platform redraw.
            let _ = std::panic::catch_unwind(|| {
                crate::plugin_settings::zoom_keyboard::drain(window, app);
            });
        }
    }
    let has_dialog_or_toast = has_overlay();
    #[cfg(all(windows, target_arch = "x86_64"))]
    if has_dialog_or_toast {
        notice_banner::covered(window);
    }
    if !has_dialog_or_toast {
        IN_SETTINGS.store(false, Ordering::Release);
        if !show_notice {
            return result;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if crate::plugin_settings::zoom_keyboard::is_open() {
        return result;
    }
    if out.is_null() || cx.is_null() || IN_SETTINGS.load(Ordering::Acquire) {
        return result;
    }
    let at = SETTINGS_AT.load(Ordering::Acquire);
    if at != 0 && epoch().saturating_sub(at) < 500 {
        if !RECHECK.swap(true, Ordering::AcqRel) {
            let _ = std::thread::Builder::new()
                .name("embercord-modal-redraw".into())
                .spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(600));
                    RECHECK.store(false, Ordering::Release);
                    refresh::redraw();
                });
        }
        return result;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: GPUI Context begins with its live App pointer.
        let app = unsafe { *cx.cast::<*mut c_void>() };
        let render = || build(window, app);
        #[cfg(target_arch = "x86_64")]
        let render = || {
            if result == out && active_id().is_some() {
                // SAFETY: the matching native Workspace renderer initialized out above.
                unsafe {
                    crate::workspace_route::during_render(workspace, window, cx, || {
                        remember_workspace(window, app);
                        render()
                    })
                }
            } else {
                render()
            }
        };
        // Resolve the consuming mover before building a native tree.
        let Some(s) = SYMBOLS.get() else {
            return;
        };
        let publish = |div| {
            let mut any = MaybeUninit::<RawAnyElement>::uninit();
            gpui::write_any(div, any.as_mut_ptr());
            // SAFETY: the initialized AnyElement moves into the returned native vector.
            unsafe {
                let mut any = any.assume_init();
                (s.push)(out, &raw mut any);
            }
        };
        #[cfg(target_arch = "x86_64")]
        if !has_dialog_or_toast && show_notice {
            // SAFETY: the original Workspace render and owner check succeeded above.
            unsafe {
                crate::workspace_route::during_render(workspace, window, cx, || {
                    for div in notice_banner::render(window, app).into_iter().flatten() {
                        publish(div);
                    }
                })
            }
        } else if let Some(div) = render() {
            publish(div);
        }
        #[cfg(not(target_arch = "x86_64"))]
        if let Some(div) = render() {
            publish(div);
        }
    });
    result
}
unsafe extern "C" fn settings_layer(
    out: *mut RawAnyElement,
    layer: *mut c_void,
    window: *mut c_void,
    cx: *mut c_void,
) -> *mut RawAnyElement {
    let Some(original) = SETTINGS.get() else {
        return out;
    };
    // SAFETY: native arguments forwarded unchanged to original.
    let result = unsafe { original(out, layer, window, cx) };
    if !window.is_null() && !cx.is_null() {
        // SAFETY: this native render receives Context<T>, whose first field is the live App.
        focus::restore(window, unsafe { *cx.cast::<*mut c_void>() });
        let _ = crate::input::attach_current_thread();
        // SAFETY: original render returned; this live Context owns the current App borrow.
        unsafe { crate::ui_queue::drain(window, *cx.cast::<*mut c_void>(), false) };
        #[cfg(target_arch = "x86_64")]
        if crate::plugin_settings::zoom_keyboard::is_open() {
            // SAFETY: this Settings render still owns the live context.
            crate::plugin_settings::zoom_keyboard::drain(window, unsafe {
                *cx.cast::<*mut c_void>()
            });
        }
    }
    SETTINGS_AT.store(epoch().max(1), Ordering::Release);
    #[cfg(all(windows, target_arch = "x86_64"))]
    notice_banner::covered(window);
    if !has_overlay() {
        IN_SETTINGS.store(false, Ordering::Release);
        return result;
    }
    if out.is_null() || cx.is_null() {
        return result;
    }
    IN_SETTINGS.store(true, Ordering::Release);
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: native GPUI Context begins with App.
        let app = unsafe { *cx.cast::<*mut c_void>() };
        #[cfg(target_arch = "x86_64")]
        if crate::plugin_settings::zoom_keyboard::is_open()
            && !crate::plugin_settings::zoom_keyboard::owns_window(window)
        {
            return;
        }
        let Some(scrim) = build(window, app) else {
            return;
        };
        let Some(mut wrapper) = gpui::raw_div() else {
            return;
        };
        gpui::style_div(&mut wrapper, |s| {
            s.set(s.at.position, 1);
            s.lengths(&s.at.inset, gpui_px(0.0));
            s.lengths(&s.at.size, W_FULL);
        });
        // SAFETY: the original returned one initialized element; wrapper takes ownership, then replaces it.
        let mut native = unsafe { ptr::read(out) };
        if !gpui::push_any(&mut wrapper, &mut native) {
            unsafe { ptr::write(out, native) };
            return;
        }
        gpui::write_any(gpui::push_div(wrapper, scrim), out);
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: this Settings frame owns the live Window and App. Only
            // the modal identity is published to the UI thread's Tab handler.
            let focused = unsafe { focused_log(window, app) };
            gpui::notification_log_panel::mounted(window, focused);
        }
    });
    result
}
fn build(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    // Register the scoped native key binding before constructing any host-owned modal widgets.
    // A busy keymap borrow fails closed without leaving an unconsumed native tree behind.
    let active = active();
    if active.is_some() && !focus::prepare(app) {
        return None;
    }
    let mut wrapper = gpui::raw_div()?;
    gpui::style_div(&mut wrapper, |s| {
        s.set(s.at.position, 1);
        s.lengths(&s.at.inset, gpui_px(0.0));
        s.lengths(&s.at.size, W_FULL);
    });
    if let Some(active) = active {
        let scrim = build_active(active, window, app)?;
        let mut scope = focus::wrap(
            active.id,
            scrim,
            window,
            app,
            #[cfg(feature = "native-development-hooks")]
            active.initial_field,
        )?;
        if !gpui::push_any(&mut wrapper, &mut scope) {
            return None;
        }
    }
    if let Some(toast) = toast_text() {
        let mut row = gpui::h_row(0.0, true)?;
        gpui::style_div(&mut row, |s| {
            s.set(s.at.position, 1);
            s.length(s.at.inset[0], gpui_px(24.0));
            s.length(s.at.inset[1], gpui_px(24.0));
            s.length(s.at.inset[3], gpui_px(24.0));
        });
        // Bound long feedback to the viewport while keeping short cards on the right.
        row = gpui::push_div(row, gpui::raw_div()?);
        let mut card = gpui::card(4.0, 12.0, 8.0, 0.8)?;
        gpui::style_div(&mut card, |s| {
            s.length(s.at.min_size[0], gpui_px(0.0));
            s.solid_background([0.42, 0.55, 0.20, 1.0]);
            s.hsla(s.at.border_color, [0.42, 0.60, 0.50, 1.0]);
        });
        let mut label = gpui::label(&format!("✓\u{00a0}{toast}"), 14.0)?;
        gpui::style_div(&mut label, |s| {
            s.length(s.at.min_size[0], gpui_px(0.0));
            s.hsla(s.at.text_color, [0.0, 0.0, 1.0, 1.0]);
            crate::native_controls::wrap_text(s, false);
        });
        card = gpui::push_div(card, label);
        wrapper = gpui::push_div(wrapper, gpui::push_div(row, card));
    }
    Some(wrapper)
}
fn build_active(active: Active, window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    #[cfg(feature = "native-development-hooks")]
    if let Some(popup) = active.popup {
        let mut card = (active.render)(window, app)?;
        gpui::style_div(&mut card, |style| {
            style.set(style.at.position, 1);
            style.length(style.at.inset[3], gpui_px(popup.origin[0]));
            style.length(style.at.inset[0], gpui_px(popup.origin[1]));
            style.length(style.at.size[0], gpui_px(popup.width));
        });
        let mut scrim = gpui::raw_div()?;
        gpui::style_div(&mut scrim, |style| {
            style.set(style.at.position, 1);
            style.lengths(&style.at.inset, gpui_px(0.0));
            style.lengths(&style.at.size, W_FULL);
            style.set(style.at.display, 1);
        });
        listener(&mut scrim, &SCRIM);
        listener(&mut card, &CARD);
        return Some(gpui::push_div(scrim, card));
    }
    build_modal(active, window, app)
}

fn build_modal(active: Active, window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let s = SYMBOLS.get()?;
    let mut body = (active.render)(window, app)?;
    let mut modal = Modal::zeroed();
    let title = SharedString::from_static(active.title);
    // SAFETY: the native Modal builder fits its locator-validated scratch buffer.
    unsafe {
        (s.new)(&raw mut modal, &raw const title);
    }
    // Let Phoenix size short forms to their contents. Forcing the largest
    // preset on small editors leaves their fields a whole window apart.
    let preset = match active.width {
        Some(w) if w <= 500.0 => 1u8,
        Some(w) if w <= 680.0 => 2u8,
        _ => 3u8,
    };
    modal.put(s.layout.scale, preset);
    if let Some(width) = active.width.filter(|_| preset == 3) {
        modal.put(s.width, 1u32);
        modal.put(s.width + 4, width);
    }
    modal.put(s.layout.on_close, gpui::alloc_rc_u64(active.id)?);
    modal.put(s.layout.on_close + 8, &raw const CLOSE);
    let mut any = unsafe {
        let mut next = Modal::zeroed();
        (s.child)(&raw mut next, &raw mut modal, &raw mut body);
        let mut any = MaybeUninit::<RawAnyElement>::uninit();
        (s.into)(any.as_mut_ptr(), &raw mut next);
        any.assume_init()
    };
    let mut scrim = gpui::raw_div()?;
    gpui::style_div(&mut scrim, |s| {
        s.set(s.at.position, 1);
        s.lengths(&s.at.inset, gpui_px(0.0));
        s.lengths(&s.at.size, W_FULL);
        s.set(s.at.display, 1);
        s.set(s.at.align_items, 4);
        s.set(s.at.justify_content, 4);
        s.solid_background([0.0, 0.0, 0.0, 0.68]);
    });
    let mut card = gpui::raw_div()?;
    gpui::style_div(&mut card, |s| s.set(s.at.display, 1));
    if !gpui::push_any(&mut card, &mut any) {
        return None;
    }
    listener(&mut scrim, &SCRIM);
    listener(&mut card, &CARD);
    Some(gpui::push_div(scrim, card))
}

#[cfg(test)]
mod abi_tests {
    use super::*;

    #[test]
    fn native_close_only_dismisses_the_original_live_child() {
        // Other tests also exercise the process-wide native panel stack.
        const CHILD: &str = "EMBERCORD_TEST_NATIVE_CLOSE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "modal::abi_tests::native_close_only_dismisses_the_original_live_child",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout)
            );
            assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
            return;
        }
        let open_panel = |title| {
            open(title, |_, _| None, || {});
            active_id().unwrap()
        };
        let dispatch = |panel: u64| {
            // SAFETY: pass the same u64 payload type as the native Rc.
            unsafe { closed(&panel, ptr::null_mut(), ptr::null_mut()) };
        };
        let parent = open_panel("Server Info");
        let first = open_panel("Banner");
        dispatch(first);
        assert_eq!(active_id(), Some(parent));
        let next = open_panel("Banner");
        for old in [first, parent, 0] {
            dispatch(old);
            assert_eq!(active_id(), Some(next));
        }
        dispatch(next);
        dispatch(next);
        assert_eq!(active_id(), Some(parent));
        dispatch(parent);
        assert_eq!(active_id(), None);
    }

    unsafe extern "C" fn modern(
        out: *mut Elements,
        workspace: *mut c_void,
        arg: *mut c_void,
        flag: u8,
        window: *mut c_void,
        cx: *mut c_void,
    ) -> *mut Elements {
        if workspace as usize != 0x11 || arg as usize != 0x22 {
            return ptr::null_mut();
        }
        unsafe {
            *out = Elements {
                cap: usize::from(flag),
                ptr: window.cast(),
                len: cx as usize,
            };
        }
        out
    }
    unsafe extern "C" fn legacy(
        out: *mut Elements,
        workspace: *mut c_void,
        arg: *mut c_void,
        window: *mut c_void,
        cx: *mut c_void,
    ) -> *mut Elements {
        unsafe { modern(out, workspace, arg, 0, window, cx) }
    }

    #[test]
    fn forwards_flag_and_context_arguments_without_crossing_abis() {
        let mut output = Elements {
            cap: 0,
            ptr: ptr::null_mut(),
            len: 0,
        };
        let out = &raw mut output;
        let ws = 0x11usize as *mut c_void;
        let arg = 0x22usize as *mut c_void;
        let window = 0x33usize as *mut c_void;
        let cx = 0x44usize as *mut c_void;
        let current = OverlayOriginal::WithFlag(modern);
        assert_eq!(
            unsafe { forward_overlay(&current, out, ws, arg, Some(0x5a), window, cx) },
            Some(out)
        );
        assert_eq!(
            (output.cap, output.ptr as usize, output.len),
            (0x5a, 0x33, 0x44)
        );
        assert!(unsafe { forward_overlay(&current, out, ws, arg, None, window, cx) }.is_none());
        let old = OverlayOriginal::Legacy(legacy);
        assert_eq!(
            unsafe { forward_overlay(&old, out, ws, arg, None, window, cx) },
            Some(out)
        );
        assert_eq!(
            (output.cap, output.ptr as usize, output.len),
            (0, 0x33, 0x44)
        );
        assert!(unsafe { forward_overlay(&old, out, ws, arg, Some(1), window, cx) }.is_none());
    }
}
