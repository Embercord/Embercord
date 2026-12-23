//! Native mask-method binding prepared for synthetic-field verification only.
//! No sensitive editor uses this module until clipboard/accessibility checks pass.
use crate::native_entities::RawContext;
use phoenix_hook::image::Image;
use std::{ffi::c_void, sync::OnceLock};
#[path = "masked_field_locators.rs"]
mod locators;
type SetMasked = unsafe extern "C" fn(*mut c_void, u8, *mut c_void, *mut RawContext);
static SET_MASKED: OnceLock<SetMasked> = OnceLock::new();
pub fn install(image: &Image<'static>) -> Result<(), String> {
    let found = locators::locate(image)?;
    // SAFETY: locator follows the existing FieldState getter/type check, four-argument
    // setter, retaining callback and native masking implementation as one complete chain.
    let setter = unsafe { std::mem::transmute::<usize, SetMasked>(found.set_masked) };
    let _ = SET_MASKED.set(setter);
    Ok(())
}
/// # Safety
/// Call only while this FieldState is synchronously leased on GPUI's main thread.
/// Context must be its live shared WeakContext, and the field must be single-line.
/// Run before returning its first widget to prevent any initial plaintext rendering.
pub unsafe fn set_masked(
    field: *mut c_void,
    window: *mut c_void,
    context: *mut RawContext,
) -> Option<()> {
    let setter = SET_MASKED.get()?;
    if field.is_null() || context.is_null() || unsafe { (*context).app.is_null() } {
        return None;
    }
    // Native method owns all buffer transformations/selection remapping and notifications.
    unsafe { setter(field, 1, window, context) };
    Some(())
}
