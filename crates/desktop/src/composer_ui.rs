//! Shared native main-composer contributions; startup hook installation is explicit.
//! A tooltip is the host's own Clickable/Tooltip composition, not an accessibility label.
#[path = "composer_ui_official.rs"]
pub(crate) mod official;
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
#[path = "composer_controls_observation.rs"]
pub(crate) mod official_observation;
use serde::{Deserialize, Serialize};
use crate::{
    composer_ui_locators::{self, TooltipClickable, tooltip_official::TooltipDiv},
    gpui::{self, RawAnyElement, RawDiv, Scratch, SharedString},
    reference_scan::ReferenceScan,
};
use phoenix_sigs::desktop::{Gpui, GpuiLayout};
use std::{
    cell::RefCell,
    ffi::c_void,
    mem::MaybeUninit,
    ptr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

type RenderNative = unsafe extern "C" fn(
    *mut RawAnyElement,
    *mut u8,
    u64,
    *const u8,
    *mut c_void,
    *mut c_void,
) -> *mut RawAnyElement;
type MoveRow = unsafe extern "C" fn(*mut RawDiv, *mut RawDiv, u8, *mut u8) -> *mut RawDiv;
struct Hooks {
    render: RenderNative,
    first: MoveRow,
    controls: MoveRow,
}
static HOOKS: OnceLock<Hooks> = OnceLock::new();
static INSTALLED: AtomicBool = AtomicBool::new(false);
// Saturating development delivery/association counters. Once the shared container is available,
// these controls retain diagnostics but no longer produce main-group bumps.
#[cfg(feature = "native-development-hooks")]
static BUTTON_DOWN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static BUTTON_OWNER_MATCHED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static BUTTON_OWNER_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static BUTTON_GROUP_BUMPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) fn observed_button_owner_counts() -> [u64; 3] {
    #[cfg(feature = "native-development-hooks")]
    {
        return [
            BUTTON_OWNER_MATCHED.load(Ordering::Relaxed),
            BUTTON_OWNER_REFUSED.load(Ordering::Relaxed),
            BUTTON_GROUP_BUMPED.load(Ordering::Relaxed),
        ];
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        [0, 0, 0]
    }
}
pub(crate) fn observed_button_down_count() -> u64 {
    #[cfg(feature = "native-development-hooks")]
    {
        return BUTTON_DOWN.load(Ordering::Relaxed);
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        0
    }
}
pub(crate) fn observed_button_owned_capture_available() -> bool {
    #[cfg(feature = "native-development-hooks")]
    {
        return crate::input::owned_mouse_down_available();
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        false
    }
}
#[cfg(feature = "native-development-hooks")]
unsafe extern "C" fn stateless_button_down_drop(_: *mut u8) {}
#[cfg(feature = "native-development-hooks")]
static STATELESS_BUTTON_DOWN_LISTENER: gpui::RcFnVtbl = gpui::RcFnVtbl {
    drop_in_place: stateless_button_down_drop as *const c_void,
    size: 0,
    align: 1,
    call_once: stateless_button_down_observed as *const c_void,
    call_mut: stateless_button_down_observed as *const c_void,
    call: stateless_button_down_observed as *const c_void,
    extra: ptr::null(),
};
#[cfg(feature = "native-development-hooks")]
unsafe extern "C" fn stateless_button_down_observed(
    _: *const u8,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        if phase == 0
            && !app.is_null()
            && unsafe { crate::input::mouse_hitbox_hovered(hitbox, window) }
            && unsafe { crate::input::mouse_down(event) }.is_some_and(|event| event.primary)
        {
            let _ = BUTTON_DOWN.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_add(1))
            });
        }
    });
}
// Installed only when immutable preflight proves this exact Vec's nonzero Box cleanup.
#[cfg(feature = "native-development-hooks")]
struct ButtonDownPayload {
    // Existing registry insertion identity, distinct from its replacement generation.
    control: u64,
    generation: u64,
    channel: u64,
    model: Option<crate::composer_lifecycle::receiver::ButtonModelIdentity>,
}
#[cfg(feature = "native-development-hooks")]
unsafe extern "C" fn button_down_drop(payload: *mut u8) {
    // Destroy Rust fields only. Native Box drop frees the host allocation by vtable layout.
    unsafe { ptr::drop_in_place(payload.cast::<ButtonDownPayload>()) };
}
#[cfg(feature = "native-development-hooks")]
static BUTTON_DOWN_LISTENER: gpui::RcFnVtbl = gpui::RcFnVtbl {
    drop_in_place: button_down_drop as *const c_void,
    size: size_of::<ButtonDownPayload>(),
    align: align_of::<ButtonDownPayload>(),
    call_once: button_down_observed as *const c_void,
    call_mut: button_down_observed as *const c_void,
    call: button_down_observed as *const c_void,
    extra: ptr::null(),
};
#[cfg(feature = "native-development-hooks")]
unsafe extern "C" fn button_down_observed(
    payload: *const ButtonDownPayload,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if payload.is_null() || window.is_null() || app.is_null() || phase != 0 {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let payload = unsafe { &*payload };
        let mouse = unsafe { crate::input::mouse_down(event) };
        if unsafe { crate::input::mouse_hitbox_hovered(hitbox, window) } && mouse.is_some() {
            let current = || {
                payload.channel != 0
                    && current_control(payload.control, payload.generation).is_some_and(permitted)
            };
            // Ancestor source mouse-down handling accepts every button; activation remains the
            // separate native completed-click path. Preserve this primary-only delivery counter.
            if current() && mouse.is_some_and(|mouse| mouse.primary) {
                let _ = BUTTON_DOWN.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_add(1))
                });
            }
            // Only Rust-owned identity scalars survive construction. The fresh native projection
            // holds no registry lock; registration/visibility is rechecked after its leases end.
            if let Some((matched, bumped)) = unsafe {
                crate::composer_lifecycle::observation::handle_button_owner(
                    payload.model,
                    payload.channel,
                    window,
                    app,
                    payload.control,
                    payload.generation,
                    current,
                )
            } {
                let counter = if matched {
                    &BUTTON_OWNER_MATCHED
                } else {
                    &BUTTON_OWNER_REFUSED
                };
                let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_add(1))
                });
                if bumped {
                    let _ = BUTTON_GROUP_BUMPED.fetch_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |n| Some(n.saturating_add(1)),
                    );
                }
            }
        }
    });
}
#[derive(Clone, Copy)]
struct Frame {
    owner: *mut u8,
    channel: u64,
    window: *mut c_void,
    app: *mut c_void,
    disabled: Option<bool>,
}
thread_local! {static FRAME:RefCell<Option<Frame>>=const {RefCell::new(None)};}
struct FrameGuard(Option<Frame>);
impl Drop for FrameGuard {
    fn drop(&mut self) {
        FRAME.with(|frame| {
            frame.replace(self.0.take());
        });
    }
}

/// Borrowed only during synchronous widget construction. Factories must not retain Window/App.
#[derive(Clone, Copy)]
pub struct RenderContext {
    pub id: &'static str,
    pub generation: u64,
    pub channel: u64,
    pub window: *mut c_void,
    pub app: *mut c_void,
}
pub type Factory = unsafe fn(RenderContext) -> Option<RawAnyElement>;
#[derive(Clone, Copy)]
struct Contribution {
    id: &'static str,
    generation: u64,
    order: u64,
    registered: fn() -> bool,
    enabled: fn() -> bool,
    render: Factory,
}
struct Registry {
    generation: u64,
    slots: [Option<Contribution>; 32],
}
static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    generation: 0,
    slots: [None; 32],
});

pub fn available() -> bool {
    INSTALLED.load(Ordering::Acquire) && tooltip_available() && gpui::document_button_available()
}

/// Visibility settings can outlive a stop and re-registration under the same name.
/// Hidden controls still need a working switch, so check registration without
/// evaluating the visibility predicate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegisteredButton {
    pub id: &'static str,
    pub generation: u64,
}

impl RegisteredButton {
    pub fn is_current(self) -> bool {
        current(self.id, self.generation).is_some_and(registered)
    }
}

// Settings lists a hidden control while the plugin is active. Evaluate the
// lifecycle predicate outside the registry lock and recheck retained tokens.
fn registered(entry: Contribution) -> bool {
    std::panic::catch_unwind(|| (entry.registered)()).unwrap_or(false)
        && current(entry.id, entry.generation).is_some()
}

pub(crate) fn registered_buttons() -> Vec<RegisteredButton> {
    let mut entries = REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .slots
        .iter()
        .flatten()
        .copied()
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry.order);
    entries
        .into_iter()
        .filter(|entry| registered(*entry))
        .map(|entry| RegisteredButton {
            id: entry.id,
            generation: entry.generation,
        })
        .collect()
}

pub fn subscribe(id: &'static str, enabled: fn() -> bool, render: Factory) -> Result<(), String> {
    subscribe_while(id, || true, enabled, render)
}

pub(crate) fn subscribe_while(
    id: &'static str,
    registered: fn() -> bool,
    enabled: fn() -> bool,
    render: Factory,
) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 || id.trim() != id || id.chars().any(char::is_control) {
        return Err("Invalid composer contribution ID".into());
    }
    let mut registry = REGISTRY
        .lock()
        .map_err(|_| "Composer contribution registry unavailable")?;
    let index = registry
        .slots
        .iter()
        .position(|entry| entry.is_some_and(|entry| entry.id == id))
        .or_else(|| registry.slots.iter().position(Option::is_none))
        .ok_or("Composer contribution limit reached")?;
    let generation = registry
        .generation
        .checked_add(1)
        .ok_or("Composer contribution generation exhausted")?;
    let order = registry.slots[index].map_or(generation, |entry| entry.order);
    registry.generation = generation;
    registry.slots[index] = Some(Contribution {
        id,
        generation,
        order,
        registered,
        enabled,
        render,
    });
    drop(registry);
    crate::refresh::redraw();
    Ok(())
}
pub fn unsubscribe(id: &str) -> bool {
    let Ok(mut registry) = REGISTRY.lock() else {
        return false;
    };
    let Some(index) = registry
        .slots
        .iter()
        .position(|entry| entry.is_some_and(|entry| entry.id == id))
    else {
        return false;
    };
    registry.slots[index] = None;
    drop(registry);
    crate::refresh::redraw();
    true
}
impl Registry {
    fn retire_generation(&mut self, id: &str) {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|entry| entry.is_some_and(|e| e.id == id))
        else {
            return;
        };
        let Some(next) = self.generation.checked_add(1) else {
            *slot = None;
            return;
        };
        self.generation = next;
        if let Some(entry) = slot {
            entry.generation = next;
        }
    }
}

/// Called in publication order. Never call a predicate or redraw under either lock.
/// Keep the original position but invalidate retained clicks, panels and queued deliveries.
pub(crate) fn retire_generation(id: &str) {
    REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retire_generation(id);
}

#[test]
fn disabling_a_button_retires_its_old_clicks_without_reordering_the_toolbar() {
    let mut registry = Registry {
        generation: 3,
        slots: [None; 32],
    };
    let entry = Contribution {
        id: "calendar",
        generation: 1,
        order: 1,
        registered: || true,
        enabled: || true,
        render: |_| None,
    };
    registry.slots[0] = Some(entry);
    registry.slots[1] = Some(Contribution {
        id: "other",
        generation: 3,
        order: 2,
        ..entry
    });
    registry.retire_generation("calendar");
    assert_eq!(registry.slots[0].unwrap().generation, 4);
    assert_eq!(registry.slots[0].unwrap().order, 1);
    assert_eq!(registry.slots[1].unwrap().generation, 3);
    registry.retire_generation("absent");
    assert_eq!(registry.generation, 4);
    registry.generation = u64::MAX;
    registry.retire_generation("calendar");
    assert!(registry.slots[0].is_none());
}

fn current(id: &str, generation: u64) -> Option<Contribution> {
    REGISTRY
        .lock()
        .ok()?
        .slots
        .iter()
        .flatten()
        .find(|entry| entry.id == id && entry.generation == generation)
        .copied()
}

/// Recheck visibility and activation after releasing the registry lock. A
/// stopped and re-registered button always receives a different generation.
pub(crate) fn active_generation(id: &str) -> Option<u64> {
    let entry = REGISTRY
        .lock()
        .ok()?
        .slots
        .iter()
        .flatten()
        .find(|entry| entry.id == id)
        .copied()?;
    permitted(entry).then_some(entry.generation)
}
#[cfg(feature = "native-development-hooks")]
fn current_control(control: u64, generation: u64) -> Option<Contribution> {
    REGISTRY
        .lock()
        .ok()?
        .slots
        .iter()
        .flatten()
        .find(|entry| entry.order == control && entry.generation == generation)
        .copied()
}
/// The registry lock ends before visibility and enabled predicates run. Used again after the
/// root's fresh native owner leases, when consuming this event's owned-child receipt.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn current_owned_control(control: u64, generation: u64) -> bool {
    current_control(control, generation).is_some_and(permitted)
}
fn permitted(entry: Contribution) -> bool {
    registered(entry)
        && global_button_visible(entry.id)
        && std::panic::catch_unwind(|| (entry.enabled)()).unwrap_or(false)
        && current(entry.id, entry.generation).is_some()
}

/// Startup-only writes, after the shared scanner has been dropped. A partial failure leaves only
/// exact native forwarding wrappers; availability is published after all three call patches pass.
pub unsafe fn attach_row_hooks(image: &phoenix_hook::image::Image<'static>) -> Result<(), String> {
    let metadata = ROW.get().ok_or("Composer row metadata unavailable")?;
    if HOOKS.get().is_some() {
        return Err("Composer row hooks already attached".into());
    }
    let hooks = unsafe {
        Hooks {
            render: std::mem::transmute::<usize, RenderNative>(metadata.row.composer_render),
            first: std::mem::transmute::<usize, MoveRow>(metadata.row.row_builder),
            controls: std::mem::transmute::<usize, MoveRow>(metadata.row.controls_builder),
        }
    };
    HOOKS
        .set(hooks)
        .map_err(|_| "Composer row hooks already attached")?;
    unsafe {
        image
            .hook_call(
                metadata.row.composer_call,
                &[],
                rendered as *const () as usize,
            )
            .map_err(|error| error.to_string())?;
        image
            .hook_call(
                metadata.row.row_call,
                &[],
                first_control as *const () as usize,
            )
            .map_err(|error| error.to_string())?;
        image
            .hook_call(
                metadata.row.controls_call,
                &[],
                controls_finished as *const () as usize,
            )
            .map_err(|error| error.to_string())?;
    }
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}
unsafe extern "C" fn rendered(
    out: *mut RawAnyElement,
    owner: *mut u8,
    channel: u64,
    props: *const u8,
    window: *mut c_void,
    context: *mut c_void,
) -> *mut RawAnyElement {
    let Some(hooks) = HOOKS.get() else { return out };
    if !INSTALLED.load(Ordering::Acquire) {
        return unsafe { (hooks.render)(out, owner, channel, props, window, context) };
    }
    let app = if context.is_null() {
        ptr::null_mut()
    } else {
        unsafe { (*context.cast::<crate::native_entities::RawContext>()).app }
    };
    let saved = FRAME.with(|frame| {
        frame.replace(Some(Frame {
            owner,
            channel,
            window,
            app,
            disabled: None,
        }))
    });
    let _guard = FrameGuard(saved);
    unsafe { (hooks.render)(out, owner, channel, props, window, context) }
}
unsafe extern "C" fn first_control(
    out: *mut RawDiv,
    previous: *mut RawDiv,
    show: u8,
    environment: *mut u8,
) -> *mut RawDiv {
    let Some(hooks) = HOOKS.get() else { return out };
    if INSTALLED.load(Ordering::Acquire) && !environment.is_null() {
        let _ = std::panic::catch_unwind(|| {
            let pointer = unsafe { environment.add(8).cast::<*const u8>().read_unaligned() };
            if !pointer.is_null() {
                let value = unsafe { pointer.read() };
                FRAME.with(|frame| {
                    if let Some(frame) = frame.borrow_mut().as_mut() {
                        frame.disabled = match value {
                            0 => Some(false),
                            1 => Some(true),
                            _ => None,
                        };
                    }
                });
            }
        });
    }
    unsafe { (hooks.first)(out, previous, show, environment) }
}
unsafe extern "C" fn controls_finished(
    out: *mut RawDiv,
    previous: *mut RawDiv,
    show: u8,
    environment: *mut u8,
) -> *mut RawDiv {
    let Some(hooks) = HOOKS.get() else { return out };
    let returned = unsafe { (hooks.controls)(out, previous, show, environment) };
    if !INSTALLED.load(Ordering::Acquire) || out.is_null() {
        return returned;
    }
    let _ = std::panic::catch_unwind(|| unsafe { contribute(out) });
    returned
}
unsafe fn contribute(out: *mut RawDiv) {
    let Some(frame) = FRAME.with(|frame| *frame.borrow()) else {
        return;
    };
    if frame.disabled != Some(false)
        || frame.channel == 0
        || frame.owner.is_null()
        || frame.window.is_null()
        || frame.app.is_null()
        || unsafe { is_main_owner(frame.owner) } != Some(true)
    {
        return;
    }
    // Independent ChannelMessage identity: never derive an opening channel from sidebar/focus.
    if unsafe { frame.owner.cast::<u32>().read_unaligned() } != 1
        || unsafe { frame.owner.add(8).cast::<u64>().read_unaligned() } != frame.channel
    {
        return;
    }
    let Some(metadata) = ROW.get() else { return };
    let mut row = RawDiv::zeroed();
    // Move only the decoded native Div extent; never form an oversized Scratch reference into
    // the caller's smaller stack object. Always restore it before returning to native code.
    unsafe {
        ptr::copy_nonoverlapping(out.cast::<u8>(), row.as_mut_ptr(), metadata.div_size);
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if unsafe { controls_nonempty(&mut row) } != Some(true) {
            return;
        }
        render_controls(frame, |mut element| {
            if unsafe { prepend_control(&mut row, &mut element) }.is_err() {
                // Preserve ownership if precondition validation rejected an unconsumed element.
                if unsafe { ptr::read_unaligned((&raw const element).cast::<usize>()) } != 0 {
                    gpui::push_any(&mut row, &mut element);
                }
                INSTALLED.store(false, Ordering::Release);
                return false;
            }
            true
        });
    }));
    unsafe {
        ptr::copy_nonoverlapping(row.as_mut_ptr(), out.cast::<u8>(), metadata.div_size);
    }
}

fn render_controls(frame: Frame, mut prepend: impl FnMut(RawAnyElement) -> bool) {
    let Ok(registry) = REGISTRY.lock() else {
        return;
    };
    let mut entries = registry.slots;
    drop(registry);
    entries.sort_by_key(|entry| entry.map_or(u64::MAX, |entry| entry.order));
    // Repeated prepend preserves source Map insertion order without a retained element list.
    for entry in entries.into_iter().rev().flatten() {
        if !permitted(entry) {
            continue;
        }
        let context = RenderContext {
            id: entry.id,
            generation: entry.generation,
            channel: frame.channel,
            window: frame.window,
            app: frame.app,
        };
        if let Some(element) = std::panic::catch_unwind(|| unsafe { (entry.render)(context) })
            .ok()
            .flatten()
            && !prepend(element)
        {
            return;
        }
    }
}

pub type Click = unsafe fn(u64, *mut c_void, *mut c_void);
struct ClickPayload {
    id: &'static str,
    generation: u64,
    channel: u64,
    click: Click,
}
static CLICK: gpui::RcFnVtbl = gpui::RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<ClickPayload>(),
    align: align_of::<ClickPayload>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn clicked(
    payload: *const ClickPayload,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if payload.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let payload = unsafe { &*payload };
        if let Some(entry) =
            current(payload.id, payload.generation).filter(|entry| permitted(*entry))
        {
            if current(entry.id, entry.generation).is_some() {
                unsafe { (payload.click)(payload.channel, window, app) };
            }
        }
    });
}

/// Shared source-like chat control: native compact Document button, actual hover tooltip and an
/// owned opening channel. Window/App are supplied afresh by the native click callback.
pub unsafe fn document_button(
    context: RenderContext,
    button_id: &'static str,
    tooltip_id: &'static str,
    caption: &str,
    click: Click,
) -> Option<RawAnyElement> {
    unsafe {
        contribution_button(
            context,
            button_id,
            tooltip_id,
            caption,
            click,
            gpui::ChatIcon::Document,
            false,
        )
    }
}

/// # Safety
/// Called only during synchronous native construction with the current render context.
pub(crate) unsafe fn calendar_button(
    context: RenderContext,
    button_id: &'static str,
    tooltip_id: &'static str,
    caption: &'static str,
    click: Click,
) -> Option<RawAnyElement> {
    unsafe {
        contribution_button(
            context,
            button_id,
            tooltip_id,
            caption,
            click,
            gpui::ChatIcon::Calendar,
            false,
        )
    }
}

/// # Safety
/// Called only during synchronous native construction with the current render context.
#[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
pub(crate) unsafe fn keyboard_button(
    context: RenderContext,
    button_id: &'static str,
    tooltip_id: &'static str,
    caption: &'static str,
    click: Click,
    silent: bool,
) -> Option<RawAnyElement> {
    unsafe {
        contribution_button(
            context,
            button_id,
            tooltip_id,
            caption,
            click,
            gpui::ChatIcon::Keyboard,
            silent,
        )
    }
}

// The image is a transparent source, not a button size. Center it within
// the native control without changing the toolbar's layout or hit targets.
#[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
fn keyboard_strike() -> &'static [u8] {
    static STRIKE: OnceLock<[u8; 24 * 24 * 4]> = OnceLock::new();
    STRIKE.get_or_init(|| {
        let mut pixels = [0; 24 * 24 * 4];
        for (index, px) in pixels.chunks_exact_mut(4).enumerate() {
            let (x, y) = ((index % 24) as i32, (index / 24) as i32);
            if (x - y).abs() <= 17 {
                let alpha = match (x + y - 23).abs() {
                    0 => 255,
                    1 => 212,
                    2 => 20,
                    _ => continue,
                };
                px.copy_from_slice(&[80, 70, 242, alpha]);
            }
        }
        pixels
    })
}

#[cfg(all(test, feature = "native-development-hooks", target_arch = "x86_64"))]
#[test]
fn keyboard_strike_leaves_the_keyboard_and_corners_visible() {
    let pixels = keyboard_strike();
    assert_eq!(pixels.len(), 24 * 24 * 4);
    let alpha = |x: usize, y: usize| pixels[(y * 24 + x) * 4 + 3];
    assert_eq!(alpha(0, 0), 0);
    assert_eq!(alpha(23, 0), 0);
    assert_eq!(alpha(12, 11), 255);
    assert_eq!(alpha(5, 18), 255);
    assert_eq!(alpha(12, 6), 0);
}

unsafe fn contribution_button(
    context: RenderContext,
    button_id: &'static str,
    tooltip_id: &'static str,
    caption: &str,
    click: Click,
    icon: gpui::ChatIcon,
    strike: bool,
) -> Option<RawAnyElement> {
    if !tooltip_available() {
        return None;
    }
    #[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
    let overlay = if strike {
        let owner = crate::message_events::current_div_owner()?;
        let mut overlay = unsafe { owner.from_constructed(gpui::raw_div()?) };
        gpui::style_div(unsafe { overlay.as_mut() }, |s| {
            s.set(s.at.position, 1);
            s.lengths(&s.at.inset, gpui::gpui_px(0.0));
            s.lengths(&s.at.size, gpui::W_FULL);
            s.set(s.at.display, 1);
            s.set(s.at.align_items, 4);
            s.set(s.at.justify_content, 4);
        });
        if !unsafe {
            crate::native_ready_image::append_pixels(overlay.as_mut(), 24, keyboard_strike())
        } {
            return None;
        }
        Some(overlay)
    } else {
        None
    };
    #[cfg(not(all(feature = "native-development-hooks", target_arch = "x86_64")))]
    debug_assert!(!strike);
    let mut container = gpui::h_row(0.0, false)?;
    #[cfg(feature = "native-development-hooks")]
    if crate::composer_lifecycle::observation::requested() {
        let bound = if crate::input::owned_mouse_down_available() {
            let entry = current(context.id, context.generation)?;
            // Read from the existing render borrow; never reacquire the current Workspace/pane
            // while this owner is borrowed. Only compare-only model identity scalars escape.
            // Missing construction evidence refuses association without suppressing the button.
            let model = FRAME
                .with(|frame| *frame.borrow())
                .filter(|frame| {
                    frame.channel == context.channel
                        && frame.window == context.window
                        && frame.app == context.app
                })
                .and_then(|frame| unsafe {
                    crate::composer_lifecycle::observation::button_model_identity(frame.owner)
                });
            // SAFETY: preflight proves Box cleanup; the payload owns identity scalars only.
            unsafe {
                crate::input::bind_mouse_down_owned(
                    &mut container,
                    &BUTTON_DOWN_LISTENER,
                    ButtonDownPayload {
                        control: entry.order,
                        generation: context.generation,
                        channel: context.channel,
                        model,
                    },
                )
            }
        } else {
            // SAFETY: retain accepted stateless observation when owned cleanup is unavailable.
            unsafe {
                crate::input::bind_mouse_down_stateless(
                    &mut container,
                    &STATELESS_BUTTON_DOWN_LISTENER,
                )
            }
        };
        if !bound {
            return None;
        }
    }
    let button = unsafe {
        let allocate = || {
            let allocation =
                gpui::alloc_bytes(align_of::<ClickPayload>(), 16 + size_of::<ClickPayload>())?;
            allocation.cast::<usize>().write(1);
            allocation.add(8).cast::<usize>().write(1);
            allocation
                .add(16)
                .cast::<ClickPayload>()
                .write(ClickPayload {
                    id: context.id,
                    generation: context.generation,
                    channel: context.channel,
                    click,
                });
            Some(allocation.cast())
        };
        gpui::build_chat_button_payload(icon, button_id, caption, &raw const CLICK, allocate)
    }?;
    container = gpui::push_raw_button(container, button);
    #[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
    if let Some(overlay) = overlay {
        container = gpui::push_div(container, overlay.into_raw());
    }
    unsafe { tooltip_div(tooltip_id, caption, &mut container) }
}

type Clickable = Scratch<4096>;
type NewFn =
    unsafe extern "C" fn(*mut Clickable, *const u8, usize, *const SharedString) -> *mut Clickable;
type CaptionFn =
    unsafe extern "C" fn(*mut Clickable, *mut Clickable, *const SharedString) -> *mut Clickable;
type IntoFn = unsafe extern "C" fn(*mut RawAnyElement, *mut Clickable) -> *mut RawAnyElement;

#[derive(Serialize, Deserialize)]
pub(crate) enum PreparedTooltip {
    Legacy(TooltipClickable),
    Official(TooltipDiv),
}
pub struct PreparedChildren(composer_ui_locators::ElementChildren);
pub struct PreparedRow(RowMetadata);
impl PreparedRow {
    pub fn metadata(&self) -> RowMetadata {
        self.0
    }
}
#[derive(Clone, Copy)]
pub struct RowMetadata {
    pub row: composer_ui_locators::ComposerRow,
    pub placement: composer_ui_locators::Placement,
    pub children: composer_ui_locators::ElementChildren,
    pub disabled: Option<composer_ui_locators::disabled::Disabled>,
    pub div_size: usize,
}
struct LegacyTooltip {
    new: NewFn,
    caption: CaptionFn,
    into: IntoFn,
    div_offset: usize,
    div_size: usize,
}
type IdentifyDiv = unsafe extern "C" fn(*mut RawDiv, *mut RawDiv, *const u8, usize) -> *mut RawDiv;
type TriggerResult = Scratch<0xd0>;
type WithCaption = unsafe extern "C" fn(
    *mut TriggerResult,
    *mut RawDiv,
    *mut SharedString,
    f32,
) -> *mut TriggerResult;
type DropTooltipMetadata = unsafe extern "C" fn(*mut TriggerResult);
type IntoIdentified = unsafe extern "C" fn(*mut RawAnyElement, *mut RawDiv) -> *mut RawAnyElement;
struct OfficialTooltip {
    identify: IdentifyDiv,
    with_caption: WithCaption,
    drop_metadata: DropTooltipMetadata,
    into_any: IntoIdentified,
}
enum Tooltip {
    Legacy(LegacyTooltip),
    Official(OfficialTooltip),
}
static TOOLTIP: OnceLock<Tooltip> = OnceLock::new();
static CHILDREN: OnceLock<composer_ui_locators::ElementChildren> = OnceLock::new();
static ROW: OnceLock<RowMetadata> = OnceLock::new();

/// Resolve the independent placement and native-row membership capabilities once in preflight.
pub fn prepare_row_scanned(
    scan: &ReferenceScan<'_, '_>,
    composer: &crate::command_locators::ComposerSubmit,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<PreparedRow, String> {
    let row = composer_ui_locators::locate(scan, composer, gpui, layout)?;
    let placement = composer_ui_locators::locate_placement(scan, &row)?;
    let children = composer_ui_locators::locate_children(scan, gpui, layout)?;
    // This independent insertion capability must not gate the validated row hooks,
    // whose disabled control visibility reads the host's live environment directly.
    let disabled = composer_ui_locators::disabled::locate(scan, &row).ok();
    Ok(PreparedRow(RowMetadata {
        row,
        placement,
        children,
        disabled,
        div_size: layout.div.size,
    }))
}

/// Pure metadata publication after the scanner is dropped. This does not install a row hook or
/// assert that a retained pane entity is mounted or subscribed to INSERT_TEXT.
pub fn publish_row_metadata(prepared: PreparedRow) -> Result<(), String> {
    ROW.set(prepared.0)
        .map_err(|_| "Composer row metadata already published".into())
}

pub fn row_metadata() -> Option<RowMetadata> {
    ROW.get().copied()
}

/// A borrowed owner from the actual compositor render; no pointer is cached by this service.
pub unsafe fn is_main_owner(owner: *const u8) -> Option<bool> {
    if owner.is_null() {
        return None;
    }
    let metadata = ROW.get()?;
    let value = unsafe { owner.add(metadata.placement.owner_field).read() };
    Some(value == metadata.placement.main)
}

pub fn prepare_children_scanned(
    scan: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<PreparedChildren, String> {
    composer_ui_locators::locate_children(scan, gpui, layout).map(PreparedChildren)
}

pub fn attach_children(prepared: PreparedChildren) -> Result<(), String> {
    CHILDREN
        .set(prepared.0)
        .map_err(|_| "Native element children already attached".into())
}

/// Source injection skips an empty native button list. No configuration approximation is used.
/// `row` must be the live initialized native controls Div, on its render thread.
pub unsafe fn controls_nonempty(row: &mut RawDiv) -> Option<bool> {
    unsafe { children_state(row) }.map(|(_, len, _)| len != 0)
}

unsafe fn children_state(row: &mut RawDiv) -> Option<(*mut u8, usize, usize)> {
    let at = CHILDREN
        .get()
        .or_else(|| ROW.get().map(|metadata| &metadata.children))?;
    // SAFETY: the exact SmallVec layout comes from the native push's inline/spilled branches.
    let base = unsafe { row.as_mut_ptr().add(at.field) };
    let capacity = unsafe {
        base.add(at.capacity_or_inline_len)
            .cast::<usize>()
            .read_unaligned()
    };
    let (data, len) = if capacity <= at.inline_capacity {
        (base, capacity)
    } else {
        let len = unsafe { base.add(at.heap_len).cast::<usize>().read_unaligned() };
        if len > capacity || capacity > 4096 {
            return None;
        }
        let data = unsafe { base.cast::<usize>().read_unaligned() };
        if data == 0 || data % align_of::<usize>() != 0 {
            return None;
        }
        (data as *mut u8, len)
    };
    // The main composer owns a short controls list; reject an unexpected/corrupt value.
    (len <= 64).then_some((data, len, at.stride))
}

/// Prepend through the host's own append/reserve, then move initialized native elements in-place.
/// The caller must check controls_nonempty before building `child`. On success child is consumed.
/// An impossible post-append ABI/state error reports ownership transfer explicitly; do not retry
/// that child. Native values always remain owned by the row even in that error case.
pub unsafe fn prepend_control(row: &mut RawDiv, child: &mut RawAnyElement) -> Result<(), String> {
    let (_, len, stride) = unsafe { children_state(row) }
        .filter(|(_, len, _)| *len > 0 && *len < 64)
        .ok_or("Native controls row is empty or unavailable")?;
    if unsafe { ptr::read_unaligned((child as *mut RawAnyElement).cast::<usize>()) } == 0 {
        return Err("Native control element is empty".into());
    }
    if !gpui::push_any(row, child) {
        return Err("Native control append unavailable".into());
    }
    // Host now owns the element. Clear this raw move buffer before any post-append check.
    unsafe {
        ptr::write_bytes(
            (child as *mut RawAnyElement).cast::<u8>(),
            0,
            size_of::<RawAnyElement>(),
        )
    };
    let (data, new_len, new_stride) =
        unsafe { children_state(row) }.ok_or("Native controls changed after ownership transfer")?;
    if new_len != len + 1 || new_stride != stride {
        return Err("Native controls count changed after ownership transfer".into());
    }
    let mut last = MaybeUninit::<RawAnyElement>::uninit();
    unsafe {
        ptr::copy_nonoverlapping(
            data.add(len * stride),
            last.as_mut_ptr().cast::<u8>(),
            stride,
        );
        ptr::copy(data, data.add(stride), len * stride);
        ptr::copy_nonoverlapping(last.as_ptr().cast::<u8>(), data, stride);
    }
    Ok(())
}

/// Resolve during the shared read-only preflight; no host writes, widgets or hooks.
pub(crate) fn prepare_tooltip_scanned(
    scan: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<PreparedTooltip, String> {
    composer_ui_locators::locate_tooltip(scan, gpui, layout).map(PreparedTooltip::Legacy)
}

pub(crate) fn prepare_official_tooltip_scanned(
    scan: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<PreparedTooltip, String> {
    composer_ui_locators::tooltip_official::locate_tooltip_div(scan, gpui, layout)
        .map(PreparedTooltip::Official)
}

/// Publish only after the read-only scanner has been dropped.
pub(crate) unsafe fn attach_tooltip(prepared: PreparedTooltip) -> Result<(), String> {
    // SAFETY: the prepared locator proved these exact native constructor/mover ABIs.
    let value = unsafe {
        match prepared {
            PreparedTooltip::Legacy(at) => Tooltip::Legacy(LegacyTooltip {
                new: std::mem::transmute::<usize, NewFn>(at.constructor),
                caption: std::mem::transmute::<usize, CaptionFn>(at.caption),
                into: std::mem::transmute::<usize, IntoFn>(at.into_any),
                div_offset: at.div_offset,
                div_size: at.div_size,
            }),
            PreparedTooltip::Official(at) => Tooltip::Official(OfficialTooltip {
                identify: std::mem::transmute::<usize, IdentifyDiv>(at.identify),
                with_caption: std::mem::transmute::<usize, WithCaption>(at.with_caption),
                drop_metadata: std::mem::transmute::<usize, DropTooltipMetadata>(at.drop_metadata),
                into_any: std::mem::transmute::<usize, IntoIdentified>(at.into_any),
            }),
        }
    };
    TOOLTIP
        .set(value)
        .map_err(|_| "Native tooltip already attached".into())
}

pub fn tooltip_available() -> bool {
    TOOLTIP.get().is_some() && gpui::supports_push_any()
}

/// Source ChatButtons visibility: only the literal Boolean false hides a registered button.
/// Read the committed raw projection so unrelated unknown globals need not deserialize first.
pub fn global_button_visible(id: &str) -> bool {
    button_visible_in(&crate::config::snapshot(), id)
}

pub(crate) fn button_visible_in(profile: &embercord_core::Profile, id: &str) -> bool {
    profile
        .platform
        .settings()
        .get("uiElements")
        .and_then(|value| value.get("chatBarButtons"))
        .and_then(|value| value.get(id))
        .and_then(|value| value.get("enabled"))
        .and_then(serde_json::Value::as_bool)
        != Some(false)
}

/// Wrap an existing native control without retaining Window/App or adding another click listener.
/// On None the caller still owns `child`; on Some it was transferred into the native element.
/// IDs must be a bounded static set, just like the native constructor's borrowed string IDs.
pub unsafe fn tooltip_div(
    id: &'static str,
    caption: &str,
    child: &mut RawDiv,
) -> Option<RawAnyElement> {
    let native = TOOLTIP.get()?;
    if !gpui::supports_push_any() || id.is_empty() || caption.is_empty() {
        return None;
    }
    match native {
        Tooltip::Legacy(native) => unsafe { legacy_tooltip(native, id, caption, child) },
        Tooltip::Official(native) => unsafe { official_tooltip(native, id, caption, child) },
    }
}

unsafe fn legacy_tooltip(
    native: &LegacyTooltip,
    id: &'static str,
    caption: &str,
    child: &mut RawDiv,
) -> Option<RawAnyElement> {
    let label = SharedString::from_str(caption);
    let mut clickable = Clickable::zeroed();
    // SAFETY: native constructor owns the label and constructs its embedded Div.
    unsafe { (native.new)(&raw mut clickable, id.as_ptr(), id.len(), &raw const label) };
    let mut base = RawDiv::zeroed();
    // SAFETY: the constructor-to-renderer proof identifies this initialized Div and its exact size.
    // Move its bytes into the existing GPUI child builder, then move the result back exactly once.
    unsafe {
        ptr::copy_nonoverlapping(
            clickable.as_mut_ptr().add(native.div_offset),
            base.as_mut_ptr(),
            native.div_size,
        );
    }
    let child = std::mem::replace(child, RawDiv::zeroed());
    let mut base = gpui::push_div(base, child);
    unsafe {
        ptr::copy_nonoverlapping(
            base.as_mut_ptr(),
            clickable.as_mut_ptr().add(native.div_offset),
            native.div_size,
        );
    }
    let caption = SharedString::from_str(caption);
    let mut with_tooltip = Clickable::zeroed();
    let mut out = MaybeUninit::<RawAnyElement>::uninit();
    // SAFETY: the host tooltip method consumes both native values and owns all tooltip timers,
    // target references and caption content. The typed converter owns the complete Clickable.
    unsafe {
        (native.caption)(
            &raw mut with_tooltip,
            &raw mut clickable,
            &raw const caption,
        );
        (native.into)(out.as_mut_ptr(), &raw mut with_tooltip);
        Some(out.assume_init())
    }
}

unsafe fn official_tooltip(
    native: &OfficialTooltip,
    id: &'static str,
    caption: &str,
    child: &mut RawDiv,
) -> Option<RawAnyElement> {
    let mut label = SharedString::from_str(caption);
    let mut input = std::mem::replace(child, RawDiv::zeroed());
    let mut identified = RawDiv::zeroed();
    let mut result = TriggerResult::zeroed();
    let mut decorated = RawDiv::zeroed();
    let mut out = MaybeUninit::<RawAnyElement>::uninit();
    // SAFETY: this is the native ownership sequence for an identified tooltip trigger. The
    // native result owns the moved Div from +0x48 onwards. Its prefix has a separate destructor.
    unsafe {
        (native.identify)(&raw mut identified, &raw mut input, id.as_ptr(), id.len());
        (native.with_caption)(&raw mut result, &raw mut identified, &raw mut label, 8.0);
        ptr::copy_nonoverlapping(result.as_mut_ptr().add(0x48), decorated.as_mut_ptr(), 0x88);
        (native.drop_metadata)(&raw mut result);
        (native.into_any)(out.as_mut_ptr(), &raw mut decorated);
        Some(out.assume_init())
    }
}
