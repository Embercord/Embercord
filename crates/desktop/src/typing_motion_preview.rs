//! Opt-in local fixture for the official ordinary typing dots.
use super::TypingMotion;
use crate::gpui::{self, RawAnyElement, RawDiv};
use phoenix_hook::image::Image;
use std::{ffi::c_void, mem::MaybeUninit, sync::OnceLock};

#[repr(C)]
struct Props {
    id: u64,
    rgba: u32,
    diameter: f32,
    opacity: f32,
    padding: u32,
}
const _: () = assert!(size_of::<Props>() == 24);

type Factory = unsafe extern "C" fn(
    *mut RawAnyElement,
    *const Props,
    *mut c_void,
    *mut c_void,
) -> *mut RawAnyElement;
static FACTORY: OnceLock<Factory> = OnceLock::new();

pub(super) fn prepare(image: &Image<'_>, found: &TypingMotion) -> Result<Option<usize>, String> {
    if std::env::var("EMBERCORD_OFFICIAL_TYPING_PREVIEW").as_deref() != Ok("1") {
        return Ok(None);
    }
    super::typing_motion_locators::preview_factory(image, found)
        .map(Some)
        .ok_or_else(|| "Official typing preview factory did not validate".into())
}

pub(super) fn publish(address: usize) -> Result<(), String> {
    // SAFETY: the official locator tied this factory to the native ordinary renderer and
    // validated scalar props, sret, and its arena AnyElement conversion.
    let factory = unsafe { std::mem::transmute::<usize, Factory>(address) };
    FACTORY
        .set(factory)
        .map_err(|_| "Official typing preview already initialized".into())
}

pub(crate) fn render(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let factory = FACTORY.get()?;
    if window.is_null() || app.is_null() || gpui::native_builders()?.div_push_any.is_none() {
        return None;
    }
    let mut row = gpui::h_row(12.0, false)?;
    row = gpui::push_div(row, gpui::label("Local typing preview", 14.0)?);
    let props = Props {
        id: 0,
        rgba: 0x94a3b8ff,
        diameter: 7.0,
        opacity: 1.0,
        padding: 0,
    };
    let mut element = MaybeUninit::<RawAnyElement>::uninit();
    let output = element.as_mut_ptr();
    // SAFETY: this is the current native Settings draw. The factory uses the current GPUI
    // arena and receives initialized display scalars, without message or typing state.
    if unsafe { factory(output, &props, window, app) } != output {
        return None;
    }
    let mut element = unsafe { element.assume_init() };
    gpui::push_any(&mut row, &mut element).then_some(row)
}
