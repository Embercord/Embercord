//! Preference-controlled initial role expansion; native measurement and click
//! handling remain owned by Phoenix. Installation is explicit and optional.
use serde::{Deserialize, Serialize};
use crate::always_expand_roles_locators::{self, Roles};
use phoenix_hook::image::Image;
use std::{
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

type Initialize = unsafe extern "C" fn(*mut u8, *mut c_void, *mut c_void, *mut c_void);
struct Symbols {
    original: Initialize,
    expanded: usize,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
static INSTALLED: AtomicBool = AtomicBool::new(false);
pub fn available() -> bool {
    INSTALLED.load(Ordering::Acquire)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    found: Roles,
}

/// Discover without publishing state or modifying the native image.
pub(crate) fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    Ok(Prepared {
        found: always_expand_roles_locators::locate(image)?,
    })
}

pub(crate) fn prepare_scanned(
    scan: &crate::reference_scan::ReferenceScan<'_, '_>,
) -> Result<Prepared, String> {
    Ok(Prepared {
        found: always_expand_roles_locators::locate_scanned(scan)?,
    })
}

pub fn install(image: &Image<'static>) -> Result<Roles, String> {
    attach_prepared(image, prepare(image)?)
}

/// Attach during suspended pre-entry startup, after shared discovery is dropped.
pub(crate) fn attach_prepared(image: &Image<'static>, prepared: Prepared) -> Result<Roles, String> {
    let Prepared { found } = prepared;
    if SYMBOLS.get().is_some() {
        return Err("AlwaysExpandRoles already installed".into());
    }
    // SAFETY: locator validates this exact constructor-only call and its four
    // register arguments, plus absence of incoming stack argument reads.
    let original = unsafe { std::mem::transmute::<usize, Initialize>(found.initialize) };
    SYMBOLS
        .set(Symbols {
            original,
            expanded: found.expanded,
        })
        .map_err(|_| "AlwaysExpandRoles already installed")?;
    // SAFETY: caller must install during the existing startup hook phase, with
    // no client thread executing this constructor call while it is patched.
    unsafe {
        image.hook_call(
            found.initialize_call,
            &[],
            initialized as *const () as usize,
        )
    }
    .map_err(|error| error.to_string())?;
    INSTALLED.store(true, Ordering::Release);
    Ok(found)
}

unsafe extern "C" fn initialized(
    view: *mut u8,
    props: *mut c_void,
    window: *mut c_void,
    context: *mut c_void,
) {
    let Some(symbols) = SYMBOLS.get() else {
        return;
    };
    unsafe {
        initialize_with(symbols, view, props, window, context, || {
            std::panic::catch_unwind(|| {
                crate::config::preference("AlwaysExpandRoles").requested_enabled
            })
            .unwrap_or(false)
        })
    };
}

unsafe fn initialize_with(
    symbols: &Symbols,
    view: *mut u8,
    props: *mut c_void,
    window: *mut c_void,
    context: *mut c_void,
    enabled: impl FnOnce() -> bool,
) {
    // SAFETY: all native arguments and ownership are forwarded unchanged. The
    // helper returns unit; the original caller does not consume a return value.
    unsafe { (symbols.original)(view, props, window, context) };
    // SAFETY: this call occurs once for a completed fresh view, immediately
    // before the constructor's full move. The locator proves this native bool.
    unsafe { apply_initial(view, symbols.expanded, enabled()) };
}

unsafe fn apply_initial(view: *mut u8, offset: usize, enabled: bool) {
    if enabled && !view.is_null() {
        unsafe { view.add(offset).write(1) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_native_arguments_and_applies_default_after_native_setup() {
        #[derive(Default)]
        struct Call {
            count: usize,
            args: [usize; 4],
        }
        unsafe extern "C" fn original(
            view: *mut u8,
            props: *mut c_void,
            window: *mut c_void,
            context: *mut c_void,
        ) {
            let record = unsafe { &mut *context.cast::<Call>() };
            record.count += 1;
            record.args = [
                view as usize,
                props as usize,
                window as usize,
                context as usize,
            ];
            unsafe { view.add(13).write(0) };
        }
        let symbols = Symbols {
            original,
            expanded: 13,
        };
        let mut state = [0xa5u8; 32];
        let mut props = 17u64;
        let mut window = 31u64;
        let mut record = Call::default();
        let view = state.as_mut_ptr();
        let props = (&raw mut props).cast();
        let window = (&raw mut window).cast();
        let context = (&raw mut record).cast();
        unsafe { initialize_with(&symbols, view, props, window, context, || false) };
        assert_eq!(state[13], 0);
        unsafe { initialize_with(&symbols, view, props, window, context, || true) };
        assert_eq!(record.count, 2);
        assert_eq!(
            record.args,
            [
                view as usize,
                props as usize,
                window as usize,
                context as usize
            ]
        );
        assert_eq!(state[13], 1);
        assert!(
            state
                .iter()
                .enumerate()
                .all(|(index, value)| index == 13 || *value == 0xa5)
        );
        // A native manual collapse can subsequently clear the bool. There is
        // no render hook or lifetime cache that continually forces it back.
        state[13] = 0;
        assert_eq!(state[13], 0);
        unsafe { apply_initial(std::ptr::null_mut(), 13, true) };
    }
}

