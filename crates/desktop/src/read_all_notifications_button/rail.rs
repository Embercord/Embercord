//! The stock guild rail's measured row immediately before its guild list.
use serde::{Deserialize, Serialize};
use crate::{
    gpui::{self, RawAnyElement, RawDiv, W_FULL},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::desktop::Gpui;
use std::{ffi::c_void, panic::catch_unwind, sync::OnceLock};

mod locate;

pub(super) type RenderAbove = unsafe fn(window: usize, app: usize) -> Option<RawDiv>;

type RenderRow = unsafe extern "C" fn(
    *mut RawAnyElement,
    *const u8,
    usize,
    u32,
    u8,
    *mut c_void,
    *mut c_void,
    *const *mut c_void,
) -> *mut RawAnyElement;

struct Binding {
    original: RenderRow,
    render: RenderAbove,
}

static BINDING: OnceLock<Binding> = OnceLock::new();

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    site: usize,
    original: usize,
    call: [u8; 5],
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, builders: &Gpui) -> Result<Prepared, String> {
    if builders.div_push_any.is_none() || size_of::<RawAnyElement>() != 0x20 {
        return Err("native rail GPUI ownership unavailable".into());
    }
    locate::find(scan).ok_or_else(|| "native guild rail Above path did not validate".into())
}

impl Prepared {
    pub(super) fn attach(self, image: &Image<'static>, render: RenderAbove) -> Result<(), String> {
        if image.read(self.site, self.call.len()) != Some(self.call.as_slice())
            || x86::call_target(image, &self.call, self.site) != Some((5, self.original))
        {
            return Err("native guild rail draw changed before attachment".into());
        }

        // SAFETY: the located call supplies this ABI, including the borrowed Window
        // and the typed Context with App at offset zero. Publish before patching.
        let original = unsafe { std::mem::transmute::<usize, RenderRow>(self.original) };
        BINDING
            .set(Binding { original, render })
            .map_err(|_| "native guild rail draw already prepared")?;
        // SAFETY: the startup caller keeps the client suspended during attachment.
        let previous = unsafe { image.hook_call(self.site, &[], render_row as *const () as usize) }
            .map_err(|error| error.to_string())?;
        if previous != self.original {
            return Err("native guild rail draw changed during attachment".into());
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn render_row(
    output: *mut RawAnyElement,
    rail: *const u8,
    index: usize,
    flags: u32,
    preview: u8,
    owned: *mut c_void,
    window: *mut c_void,
    context: *const *mut c_void,
) -> *mut RawAnyElement {
    let binding = BINDING
        .get()
        .expect("native guild rail bindings published before attachment");
    // SAFETY: pass the stock renderer's full ABI and retain its stock output until
    // we have an owned contribution and a native receiver for both children.
    let original =
        unsafe { (binding.original)(output, rail, index, flags, preview, owned, window, context) };
    if original != output || output.is_null() || window.is_null() || context.is_null() {
        return original;
    }

    // SAFETY: this exact call holds the rail borrow used to render the stock row.
    if !unsafe { is_separator(rail, index) } || !gpui::supports_push_any() {
        return original;
    }
    let Some(div_owner) = crate::message_events::current_div_owner() else {
        return original;
    };
    // SAFETY: the verified typed Context starts with the current App pointer.
    let app = unsafe { context.read() };
    if app.is_null() {
        return original;
    }

    let addition = catch_unwind(|| unsafe { (binding.render)(window as usize, app as usize) });
    let Ok(Some(addition)) = addition else {
        return original;
    };
    // SAFETY: the callback transfers one fully constructed Div for this UI thread.
    let addition = unsafe { div_owner.from_constructed(addition) };
    let Some(stack) = gpui::v_stack(0.0) else {
        return original;
    };
    let mut stack = gpui::push_div(stack, addition.into_raw());
    gpui::style_div(&mut stack, |style| style.length(style.at.size[0], W_FULL));

    // SAFETY: the stock renderer initialized the caller's AnyElement. Its own
    // child moves into the measured stack once. The replacement occupies the
    // same output slot, so the virtual list keeps its stock indices and keys.
    let mut stack = unsafe { div_owner.from_constructed(stack) };
    if gpui::push_any(unsafe { stack.as_mut() }, unsafe { &mut *output }) {
        gpui::write_any(stack.into_raw(), output);
    }
    original
}

const ITEMS_PTR: usize = 0x380;
const ITEMS_LEN: usize = 0x388;
const ITEM_SIZE: usize = 0x10;
const SEPARATOR: u32 = 9;

/// The pinned stock renderer reads the same Vec fields and trusts the borrow.
/// It compares the row index before reading the tag at the start of the item.
unsafe fn is_separator(rail: *const u8, index: usize) -> bool {
    if rail.is_null() {
        return false;
    }
    let len = unsafe { rail.add(ITEMS_LEN).cast::<usize>().read_unaligned() };
    let Some(offset) = index.checked_mul(ITEM_SIZE).filter(|_| index < len) else {
        return false;
    };
    let items = unsafe { rail.add(ITEMS_PTR).cast::<*const u8>().read_unaligned() };
    !items.is_null() && unsafe { items.add(offset).cast::<u32>().read_unaligned() == SEPARATOR }
}
