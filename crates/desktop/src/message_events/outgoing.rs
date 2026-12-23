//! Single content-only extension at the ordinary UI's parsed text continuation.
//! No editor access and no way for a plugin to initiate a submission.
use super::{
    ordinary::{self, Capture, Continue, Prepared},
    parsed,
};
use crate::commands::{CloneString, NativeString};
use phoenix_hook::image::Image;
use std::{
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Copy)]
struct Strings {
    clone: CloneString,
    release: unsafe extern "C" fn(*mut NativeString),
}

struct Host {
    next: Continue,
    strings: Strings,
}

static HOST: OnceLock<Host> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);

pub(crate) fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

pub(crate) fn attach(image: &Image<'static>, plan: Prepared) -> Result<(), String> {
    if !crate::command_runtime::ready() {
        return Err("Ordinary text requires the validated command service".into());
    }
    let call = image
        .read(plan.call, 5)
        .ok_or("Ordinary text call is unavailable")?;
    if phoenix_hook::x86::call_target(image, call, plan.call) != Some((5, plan.target)) {
        return Err("Ordinary text continuation changed before attachment".into());
    }
    // SAFETY: the composer, normalized text, capture constructor, compact String
    // clone and the capture's own String destructor were proved on this image.
    let host = unsafe {
        Host {
            next: std::mem::transmute::<usize, Continue>(plan.target),
            strings: Strings {
                clone: std::mem::transmute::<usize, CloneString>(plan.clone_string),
                release: std::mem::transmute::<usize, unsafe extern "C" fn(*mut NativeString)>(
                    plan.drop_string,
                ),
            },
        }
    };
    HOST.set(host)
        .map_err(|_| "Ordinary text was already prepared")?;
    // SAFETY: one validated call during suspended startup. The four original
    // arguments and return value are forwarded to the one original target.
    let previous = unsafe { image.hook_call(plan.call, &[], on_text as *const () as usize) }
        .map_err(|e| e.to_string())?;
    if previous != plan.target {
        return Err("Ordinary text continuation changed during startup".into());
    }
    READY.store(true, Ordering::Release);
    Ok(())
}

unsafe extern "C" fn on_text(
    out: *mut c_void,
    context: *mut c_void,
    capture: *mut Capture,
    site: *const c_void,
) -> *mut c_void {
    let host = HOST
        .get()
        .expect("ordinary text callback published before startup");
    // SAFETY: only the validated call borrows this capture. Its native owner
    // consumes it on either success or failure. Do not access it after next.
    unsafe { dispatch(host, out, context, capture, site) }
}

// The upstream normalizer counts UTF-16 units. The capture no longer
// carries its limit. A value above the base limit is proof that Phoenix
// already admitted the larger tier. Never make a short message exceed
// a limit that has not been established for this operation.
fn fits_admitted_limit(original: &str, replacement: &str) -> bool {
    let count = replacement.encode_utf16().count();
    count <= 2_000 || (count <= 4_000 && original.encode_utf16().count() > 2_000)
}

#[test]
fn respects_utf16_size_after_timestamp_expansion() {
    let base = "\u{1f4c5}".repeat(1_000);
    let larger = format!("{base}x");
    assert!(fits_admitted_limit("ok", &base));
    assert!(!fits_admitted_limit(&base, &larger));
    assert!(fits_admitted_limit(&larger, &base.repeat(2)));
    assert!(!fits_admitted_limit(&larger, &larger.repeat(2)));
}

unsafe fn dispatch(
    host: &Host,
    out: *mut c_void,
    context: *mut c_void,
    capture: *mut Capture,
    site: *const c_void,
) -> *mut c_void {
    let _ = std::panic::catch_unwind(|| {
        if capture.is_null() || !capture.is_aligned() || unsafe { ordinary::channel(capture) } == 0
        {
            return;
        }
        // SAFETY: only the initialized ordinary text field is projected. All
        // other fields, including attachment and reply state, stay opaque.
        let content = unsafe { &mut *ordinary::content(capture) };
        let Some(next) = parsed::replacement_for(|| unsafe { content.text() }) else {
            return;
        };
        if !unsafe { content.text() }.is_some_and(|input| fits_admitted_limit(input, &next)) {
            return;
        }
        // SAFETY: no borrowed text survives conversion. Both owners are
        // allocated and released by the same native String implementation.
        unsafe { content.assign(host.strings.clone, host.strings.release, &next) };
    });
    // Forward exactly once, including inactive, rejected and panicking listeners.
    unsafe { (host.next)(out, context, capture, site) }
}

#[cfg(any(test, feature = "native-development-hooks"))]
pub(crate) mod recorder;
