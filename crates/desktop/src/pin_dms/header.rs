use serde::{Deserialize, Serialize};
use super::swatches::rgb_to_hsla;
use crate::{
    gpui::{self, BtnSize, BtnVariant, RcFnVtbl, RcInner, gpui_px},
    input, native_controls,
    native_div_owner::{OwnedDiv, Prepared},
};
use std::{ffi::c_void, ptr};

/// The registered proof belongs to this process's signed mouse mapping.
/// Losing it must never turn a primary click into a context action.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Secondary(());
static SECONDARY: std::sync::OnceLock<Secondary> = std::sync::OnceLock::new();
impl Secondary {
    pub(crate) fn prepare(scan: &crate::reference_scan::ReferenceScan<'_, '_>) -> Option<Self> {
        input::secondary_button(scan)?;
        Some(Self(()))
    }

    pub(crate) fn register(self) {
        let _ = SECONDARY.set(self);
    }
}

static MENU: RcFnVtbl = RcFnVtbl {
    drop_in_place: release as *const c_void,
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: context as *const c_void,
    call_mut: context as *const c_void,
    call: context as *const c_void,
    extra: ptr::null(),
};

// The input owner releases the Box itself. The payload is a scalar key.
unsafe extern "C" fn release(_: *mut u64) {}

unsafe extern "C" fn context(
    key: *const u64,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    app: *mut c_void,
) {
    if phase != 1
        || SECONDARY.get().is_none()
        || key.is_null()
        || app.is_null()
        || window.is_null()
        || hitbox.is_null()
    {
        return;
    }
    // SAFETY: the owned mouse listener lends the current hitbox, Window and
    // App for this call only. A primary press continues to the normal button.
    let _ = std::panic::catch_unwind(|| unsafe {
        if crate::modal::has_open_panel() || !input::mouse_hitbox_hovered(hitbox, window) {
            return;
        }
        let Some(point) = input::secondary_press_position(event) else {
            return;
        };
        if super::header_actions::secondary(key.read(), window.cast_mut(), app, point) {
            input::stop_propagation(app);
            input::prevent_default(window.cast_mut());
        }
    });
}

use super::index::HEADER_HEIGHT;
const CHEVRON_SIZE: f32 = 16.0;
const INSET: f32 = 16.0;
const CHIP: f32 = 10.0;
const GAP: f32 = 8.0;

pub(crate) struct Header<'a> {
    pub name: &'a str,
    pub color: u32,
    pub collapsed: bool,
    /// Stable, nonprivate identifier from the caller's bounded row slots.
    pub element_id: &'a str,
}

pub(crate) type Activate = fn(u64, *mut c_void, *mut c_void);

#[derive(Clone, Copy)]
struct Action {
    key: u64,
    activate: Activate,
}

#[repr(C)]
struct NativeAction {
    strong: usize,
    weak: usize,
    action: Action,
}

fn allocate(action: Action) -> Option<*mut RcInner> {
    let owned = gpui::alloc_bytes(align_of::<NativeAction>(), size_of::<NativeAction>())?
        .cast::<NativeAction>();
    // SAFETY: this is the same host Rc layout as the completed-click and
    // Button builders require, with a Copy payload and no field destructor.
    unsafe {
        owned.write(NativeAction {
            strong: 1,
            weak: 1,
            action,
        });
    }
    Some(owned.cast())
}

type NativeClick = unsafe extern "C" fn(*const Action, *const c_void, *mut c_void, *mut c_void);

const fn listener(handler: NativeClick) -> RcFnVtbl {
    RcFnVtbl {
        drop_in_place: ptr::null(),
        size: size_of::<Action>(),
        align: align_of::<Action>(),
        call_once: handler as *const c_void,
        call_mut: handler as *const c_void,
        call: handler as *const c_void,
        extra: ptr::null(),
    }
}

static TOGGLE_CLICK: RcFnVtbl = listener(toggle_clicked);

unsafe fn deliver(action: *const Action, window: *mut c_void, app: *mut c_void) {
    if action.is_null() || window.is_null() || app.is_null() {
        return;
    }
    // SAFETY: the native listener owns the initialized capture for this call.
    let action = unsafe { action.read() };
    (action.activate)(action.key, window, app);
}

unsafe extern "C" fn toggle_clicked(
    action: *const Action,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    // The native Button also invokes this callback for keyboard activation.
    let _ = std::panic::catch_unwind(|| unsafe { deliver(action, window, app) });
}

/// Build a native category header for the current sidebar draw. The caller
/// must recheck the supplied action key and live Window/App before changing a
/// category. The callbacks retain only the action key and function.
///
/// # Safety
/// Call during the verified native sidebar render on the UI thread, with its
/// matching complete Div owner.
pub(crate) unsafe fn render<'a>(
    divs: &'a Prepared,
    header: Header<'_>,
    key: u64,
    activate: Activate,
) -> Option<OwnedDiv<'a>> {
    if header.name.is_empty()
        || header.color > 0xff_ffff
        || header.element_id.is_empty()
        || !input::clicks_ready()
        || SECONDARY.get().is_none()
        || !input::owned_mouse_down_available()
    {
        return None;
    }

    // SAFETY: each builder below returns one complete native Div on the UI
    // thread. Retain its paired cleanup until the consuming append succeeds.
    let mut row = unsafe { divs.from_constructed(gpui::h_row(GAP, true)?) };
    if !input::identify_div_in_place(unsafe { row.as_mut() }, header.element_id) {
        return None;
    }
    // SAFETY: the header owns this newly built Div and the listener's
    // captured data is one opaque key. No category name is interned.
    if !unsafe { input::bind_mouse_down_owned(row.as_mut(), &MENU, key) } {
        return None;
    }
    gpui::style_div(unsafe { row.as_mut() }, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
        style.length(style.at.padding[3], gpui_px(INSET));
        style.length(style.at.padding[1], gpui_px(INSET));
        style.length(style.at.size[1], gpui_px(HEADER_HEIGHT));
        style.length(style.at.font_size, gpui_px(CHEVRON_SIZE));
    });

    // Phoenix's Mana TextBlock may supply its own foreground. Keep the saved
    // category color visible in a separate chip, including on narrow sidebars.
    let mut chip = unsafe { divs.from_constructed(gpui::raw_div()?) };
    gpui::style_div(unsafe { chip.as_mut() }, |style| {
        style.lengths(&style.at.size, gpui_px(CHIP));
        style.lengths(&style.at.min_size, gpui_px(CHIP));
        style.lengths(&style.at.corner_radii, gpui_px(CHIP / 2.0));
        style.solid_background(rgb_to_hsla(header.color));
    });
    // Give both hit targets a native Button. A plain clickable Div could
    // save the change yet leave the list stale until the pointer moved.
    // The title container clips long labels without shrinking the arrow.
    let mut title = unsafe { divs.from_constructed(gpui::h_row(0.0, false)?) };
    let mut clipped = false;
    gpui::style_div(unsafe { title.as_mut() }, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
        style.length(style.at.min_size[0], gpui_px(0.0));
        style.length(style.at.size[1], gpui_px(HEADER_HEIGHT));
        style.line_clamp(1);
        clipped = native_controls::wrap_text(style, true);
    });
    if !clipped {
        return None;
    }
    let action = Action { key, activate };
    let name = unsafe {
        gpui::private_secondary_button(
            "embercord-pin-dms-header-name",
            header.name,
            &raw const TOGGLE_CLICK,
            || allocate(action),
        )
    }?;
    // Attach now so the Div releases the first button if the second fails.
    let title = unsafe { divs.from_constructed(gpui::push_raw_button(title.into_raw(), name)) };
    let chevron = if header.collapsed { "›" } else { "⌄" };
    // The Button is a sibling of the name's click target. Its own native focus
    // and hover remain visible, and one click cannot toggle through both paths.
    let button = unsafe {
        gpui::build_raw_button_payload_state(
            "embercord-pin-dms-header-chevron",
            chevron,
            BtnVariant::Secondary,
            BtnSize::Small,
            &raw const TOGGLE_CLICK,
            || allocate(action),
            false,
        )
    }?;
    let row = gpui::push_div(row.into_raw(), chip.into_raw());
    let row = gpui::push_div(row, title.into_raw());
    Some(unsafe { divs.from_constructed(gpui::push_raw_button(row, button)) })
}
