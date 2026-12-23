use super::super::header::Activate;
use crate::gpui::{self, BtnSize, BtnVariant, RawAnyElement, RcFnVtbl, RcInner, W_FULL, gpui_px};
use std::{ffi::c_void, panic::catch_unwind, ptr};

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

static TOGGLE: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Action>(),
    align: align_of::<Action>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn clicked(
    action: *const Action,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if action.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = catch_unwind(|| {
        // SAFETY: the native Button owns this initialized Rc payload. Its
        // callback supplies the current Window and App on keyboard and click.
        let Action { key, activate } = unsafe { action.read() };
        activate(key, window, app);
    });
}

fn allocate(action: Action) -> Option<*mut RcInner> {
    let payload = gpui::alloc_bytes(align_of::<NativeAction>(), size_of::<NativeAction>())?
        .cast::<NativeAction>();
    // SAFETY: allocation matches the host Rc header and the Copy payload's
    // size/alignment as declared by TOGGLE. The complete Button takes ownership.
    unsafe {
        payload.write(NativeAction {
            strong: 1,
            weak: 1,
            action,
        });
    }
    Some(payload.cast())
}

/// The stock header retains its original localized label and Create Message
/// control. A sibling Button can toggle the ordinary section without taking
/// focus or activation from those controls.
///
/// # Safety
/// `output` holds the complete, initialized stock header AnyElement for this draw.
pub(super) unsafe fn wrap(
    output: *mut RawAnyElement,
    key: u64,
    height: f32,
    collapsed: bool,
    activate: Activate,
) {
    if !gpui::supports_push_any() {
        return;
    }
    let Some(divs) = crate::message_events::current_div_owner() else {
        return;
    };
    let Some(row) = gpui::h_row(8.0, true) else {
        return;
    };
    // SAFETY: these are freshly constructed Divs and the current owner pairs
    // each of them with the verified cleanup until the consuming append.
    let mut row = unsafe { divs.from_constructed(row) };
    let Some(stock) = gpui::raw_div() else {
        return;
    };
    let mut stock = unsafe { divs.from_constructed(stock) };
    let Some(toggle) = gpui::raw_div() else {
        return;
    };
    let mut toggle = unsafe { divs.from_constructed(toggle) };
    gpui::style_div(unsafe { row.as_mut() }, |style| {
        style.length(style.at.size[0], W_FULL);
        style.length(style.at.size[1], gpui_px(height));
        style.length(style.at.padding[1], gpui_px(16.0));
    });
    gpui::style_div(unsafe { toggle.as_mut() }, |style| {
        // Align with the title below the stock divider, alongside the plus.
        style.length(style.at.padding[0], gpui_px((height - 32.0).max(0.0)));
    });
    gpui::style_div(unsafe { stock.as_mut() }, |style| {
        style.length(style.at.size[0], W_FULL);
        style.length(style.at.min_size[0], gpui_px(0.0));
    });
    let label = if collapsed { "›" } else { "⌄" };
    let button = unsafe {
        gpui::build_raw_button_payload_state(
            "embercord-pin-dms-ordinary-chevron",
            label,
            BtnVariant::Secondary,
            BtnSize::Small,
            &TOGGLE,
            || allocate(Action { key, activate }),
            false,
        )
    };
    let Some(button) = button else {
        return;
    };
    let toggle = unsafe { divs.from_constructed(gpui::push_raw_button(toggle.into_raw(), button)) };
    // SAFETY: move the complete stock child only once after building the toggle.
    // If the append cannot run, the native output still owns the original header.
    if gpui::push_any(unsafe { stock.as_mut() }, unsafe { &mut *output }) {
        let row = gpui::push_div(row.into_raw(), stock.into_raw());
        gpui::write_any(gpui::push_div(row, toggle.into_raw()), output);
    }
}
