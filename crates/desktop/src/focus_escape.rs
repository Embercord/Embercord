//! Official-client Escape ownership for our native modal tree. A valued native context
//! identifies that tree without activating Phoenix's MhEscapeRoute component observers.
use serde::{Deserialize, Serialize};
use crate::{
    focus_escape_locators::KeyEventLayout, focus_locators::OfficialEscape, gpui::RawDiv,
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use phoenix_sigs::desktop::DivLayout;
use std::{
    ffi::c_void,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

const SCOPE: &str = "embercord-modal";
const IDENTIFIER: &str = "EmbercordModal";
const OWNS_ESCAPE: &str = "OwnsEscape";
pub(crate) const POPUP: &str = "EmbercordPopup";
#[cfg(target_arch = "x86_64")]
pub(crate) const NOTIFICATION_LOG: &str = "EmbercordNotificationLog";
#[cfg(target_arch = "x86_64")]
pub(crate) const HISTORY: &str = "EmbercordMessageHistory";
#[repr(C, align(8))]
struct Context([usize; 3]);
type New = unsafe extern "C" fn(*mut Context, *const u8, usize) -> *mut Context;
type Identifier = unsafe extern "C" fn(*mut Context, *const u8, usize);
type Apply = unsafe extern "C" fn(*mut RawDiv, *mut RawDiv, *mut Context) -> *mut RawDiv;
type HasScope = unsafe extern "C" fn(*const u8, usize, *mut c_void) -> u8;
type Marker = unsafe extern "C" fn(*const u8) -> u8;
type Router = unsafe extern "C" fn(*const u8, *mut c_void, *mut c_void) -> u8;
struct Routing {
    has_scope: HasScope,
    marker: Marker,
    key: KeyEventLayout,
}
struct Symbols {
    new: New,
    identifier: Identifier,
    apply: Apply,
    route: Routing,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    metadata: OfficialEscape,
    calls: Vec<usize>,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
static ORIGINAL: OnceLock<Router> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);
// Opt-in public development evidence only. Counts are router callbacks, not keypresses.
// The initial reset plus at most 31 plain-Escape observations write one latest-state file.
const MAX_DIAGNOSTIC_WRITES: usize = 32;
#[derive(Default)]
struct RouteCounts {
    plain: usize,
    marker_present: usize,
    owned_scope_present: usize,
    bypass: usize,
    forward: usize,
    writes: usize,
}
static DIAGNOSTICS: OnceLock<Option<Mutex<RouteCounts>>> = OnceLock::new();

fn write_diagnostic(counts: &mut RouteCounts) {
    counts.writes += 1;
    // No event/key/context data, IDs, pointers, titles or text are retained.
    let value = serde_json::json!({
        "schema":1,"env_enabled":true,"plain_count":counts.plain,
        "marker_present_count":counts.marker_present,
        "owned_scope_present_count":counts.owned_scope_present,
        "bypass_count":counts.bypass,"forward_count":counts.forward,
        "writes":counts.writes,"write_limit":MAX_DIAGNOSTIC_WRITES,
    });
    if let Ok(dir) = embercord_core::data_directory()
        && std::fs::create_dir_all(&dir).is_ok()
        && let Ok(bytes) = serde_json::to_vec(&value)
    {
        let _ = std::fs::write(dir.join("escape-route-diagnostic.json"), bytes);
    }
}
fn diagnostic_available() -> bool {
    DIAGNOSTICS
        .get()
        .and_then(Option::as_ref)
        .and_then(|state| state.lock().ok())
        .is_some_and(|counts| counts.writes < MAX_DIAGNOSTIC_WRITES)
}
fn diagnostic(marker: bool, owned_scope: bool, bypass: bool) {
    let Some(state) = DIAGNOSTICS.get().and_then(Option::as_ref) else {
        return;
    };
    let Ok(mut counts) = state.lock() else { return };
    if counts.writes >= MAX_DIAGNOSTIC_WRITES {
        return;
    }
    counts.plain += 1;
    counts.marker_present += usize::from(marker);
    counts.owned_scope_present += usize::from(owned_scope);
    counts.bypass += usize::from(bypass);
    counts.forward += usize::from(!bypass);
    write_diagnostic(&mut counts);
}

pub(crate) fn preflight(
    scan: &ReferenceScan<'_, '_>,
    metadata: &OfficialEscape,
    div: &DivLayout,
) -> Result<Prepared, String> {
    let c = &metadata.context;
    if c.context_bytes != size_of::<Context>()
        || c.interactivity_context
            .checked_add(c.context_bytes)
            .is_none_or(|end| end > div.interactivity_size)
        || [
            c.new,
            c.add_identifier,
            c.apply_to_div,
            c.has_scope,
            metadata.route.marker_precheck,
            metadata.route.router,
        ]
        .iter()
        .any(|at| !scan.is_function(*at))
    {
        return Err("native owned Escape scope exceeds verified storage or ABI".into());
    }
    // Reuse ordinary call-site hooks: the router's native frame/unwind table remain intact.
    // Require a complete group of decoded, AL-tested direct callers with no raw pointers.
    if !scan
        .find_bytes(&metadata.route.router.to_le_bytes())
        .is_empty()
    {
        return Err("native Escape router has a raw pointer reference".into());
    }
    let mut calls = Vec::new();
    for r in scan.code_refs(metadata.route.router..metadata.route.router + 1) {
        if r.line.target != Some(metadata.route.router) {
            continue;
        }
        if r.line.len != 5
            || !r.line.text.starts_with("call ")
            || scan.read(r.line.addr, 1) != Some(&[0xe8])
        {
            return Err("native Escape router has an unsupported caller".into());
        }
        calls.push(r.line.addr);
    }
    calls.sort_unstable();
    calls.dedup();
    if !crate::focus_escape_locators::router_call_group(scan, &metadata.route, &calls) {
        return Err("native Escape router caller group changed".into());
    }
    Ok(Prepared {
        metadata: metadata.clone(),
        calls,
    })
}
pub(crate) fn install(
    image: &Image<'static>,
    prepared: Prepared,
    propagate: usize,
) -> Result<(), String> {
    let Prepared { metadata: m, calls } = prepared;
    if m.route.app_propagate != propagate {
        return Err("native Escape propagation owners disagree".into());
    }
    if ORIGINAL.get().is_some() {
        return Err("native owned Escape route already installed".into());
    }
    // SAFETY: immutable discovery proves these signatures and the consuming context transfer.
    let s = unsafe {
        Symbols {
            new: std::mem::transmute::<usize, New>(m.context.new),
            identifier: std::mem::transmute::<usize, Identifier>(m.context.add_identifier),
            apply: std::mem::transmute::<usize, Apply>(m.context.apply_to_div),
            route: Routing {
                has_scope: std::mem::transmute::<usize, HasScope>(m.context.has_scope),
                marker: std::mem::transmute::<usize, Marker>(m.route.marker_precheck),
                key: m.route.key_event,
            },
        }
    };
    SYMBOLS
        .set(s)
        .map_err(|_| "native Escape context already installed")?;
    ORIGINAL
        .set(unsafe { std::mem::transmute::<usize, Router>(m.route.router) })
        .map_err(|_| "native Escape original already installed")?;
    for site in calls {
        // SAFETY: caller holds suspended pre-entry startup. Each five-byte direct call and its
        // three-argument/AL-result ABI were verified. The native entry is never overwritten.
        let target = unsafe { image.hook_call(site, &[], route as *const () as usize) }
            .map_err(|e| e.to_string())?;
        if target != m.route.router {
            return Err("native Escape call target changed".into());
        }
    }
    let diagnostics = crate::settings::modal_diagnostics_requested().then(|| {
        let mut counts = RouteCounts::default();
        write_diagnostic(&mut counts);
        Mutex::new(counts)
    });
    let _ = DIAGNOSTICS.set(diagnostics);
    READY.store(true, Ordering::Release);
    Ok(())
}
pub(crate) fn active() -> bool {
    READY.load(Ordering::Acquire)
}

/// Called only with two distinct, owned native Div buffers during the live render.
pub(crate) unsafe fn apply_context(
    out: *mut RawDiv,
    source: *mut RawDiv,
    extra: Option<&'static str>,
) -> Option<()> {
    let s = SYMBOLS.get().filter(|_| active())?;
    unsafe { apply_context_with(s.new, s.identifier, s.apply, out, source, extra) }
}
unsafe fn apply_context_with(
    new: New,
    identifier: Identifier,
    apply: Apply,
    out: *mut RawDiv,
    source: *mut RawDiv,
    extra: Option<&'static str>,
) -> Option<()> {
    if out.is_null() || source.is_null() || out == source {
        return None;
    }
    let mut context = Context([0; 3]);
    // SAFETY: constructor owns/copies the static scope value. The identifier appender owns
    // its value too. Apply consumes both the complete24-byte context and source Div once;
    // raw scratch deliberately has no competing Rust Drop.
    unsafe {
        new(&raw mut context, SCOPE.as_ptr(), SCOPE.len());
        identifier(&raw mut context, IDENTIFIER.as_ptr(), IDENTIFIER.len());
        // The earlier native root observer recognizes OwnsEscape and leaves propagation
        // unchanged, allowing our scoped Cancel listener to run. This is not MhEscapeRoute.
        identifier(&raw mut context, OWNS_ESCAPE.as_ptr(), OWNS_ESCAPE.len());
        if let Some(extra) = extra {
            identifier(&raw mut context, extra.as_ptr(), extra.len());
        }
        apply(out, source, &raw mut context);
    }
    Some(())
}
unsafe fn plain_escape(event: *const u8, layout: &KeyEventLayout) -> bool {
    if event.is_null() {
        return false;
    }
    // SAFETY: this borrowed native event and every offset/mask are verified against the
    // original plain-Escape precheck. No key, event or Window pointer escapes this call.
    unsafe {
        if event
            .add(layout.key_length)
            .cast::<usize>()
            .read_unaligned()
            != 6
        {
            return false;
        }
        let key = event
            .add(layout.key_pointer)
            .cast::<*const u8>()
            .read_unaligned();
        !key.is_null()
            && std::slice::from_raw_parts(key, 6) == b"escape"
            && event.add(layout.modifiers).cast::<u32>().read_unaligned() & layout.modifier_mask
                == 0
            && event.add(layout.final_modifier).read() == 0
    }
}
unsafe fn forward(
    s: &Routing,
    original: Router,
    event: *const u8,
    window: *mut c_void,
    app: *mut c_void,
) -> u8 {
    // A real native marker always retains its normal component routing. Our root never
    // fabricates that marker. Only our unique valued scope skips the passive fallback;
    // GPUI continues normally and resolves the scoped Cancel binding by native depth/order.
    let plain = !window.is_null() && unsafe { plain_escape(event, &s.key) };
    let observe = plain && diagnostic_available();
    let marker = plain && unsafe { (s.marker)(event) } != 0;
    // SAFETY: this is the same locator-proved read-only current-context query and live
    // Window as the ownership branch. Diagnostics additionally observe it on the marker
    // branch; they neither alter the contexts nor retain any native pointer. Extra queries
    // stop with the write budget. With diagnostics off, native short-circuiting is unchanged.
    let owned = plain
        && (!marker || observe)
        && unsafe { (s.has_scope)(SCOPE.as_ptr(), SCOPE.len(), window) } != 0;
    let bypass = plain && !marker && owned;
    if observe {
        diagnostic(marker, owned, bypass);
    }
    if bypass {
        1
    } else {
        unsafe { original(event, window, app) }
    }
}
unsafe extern "C" fn route(event: *const u8, window: *mut c_void, app: *mut c_void) -> u8 {
    let Some(original) = ORIGINAL.get().copied() else {
        return 0;
    };
    if let Some(s) = SYMBOLS.get().filter(|_| active()) {
        unsafe { forward(&s.route, original, event, window, app) }
    } else {
        unsafe { original(event, window, app) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    unsafe extern "C" fn new_context(
        out: *mut Context,
        name: *const u8,
        len: usize,
    ) -> *mut Context {
        let valid = unsafe { std::slice::from_raw_parts(name, len) } == b"embercord-modal";
        unsafe { out.write(Context([usize::from(valid), 0, 0])) };
        out
    }
    unsafe extern "C" fn add_identifier(context: *mut Context, name: *const u8, len: usize) {
        let name = unsafe { std::slice::from_raw_parts(name, len) };
        let context = unsafe { &mut *context };
        context.0[1] |= match name {
            b"EmbercordModal" if context.0[2] == 0 => 1,
            b"OwnsEscape" if context.0[2] == 1 => 2,
            b"EmbercordPopup" if context.0[2] == 2 => 4,
            b"EmbercordNotificationLog" if context.0[2] == 2 => 16,
            _ => 8,
        };
        context.0[2] += 1;
    }
    unsafe extern "C" fn consume_context(
        out: *mut RawDiv,
        source: *mut RawDiv,
        context: *mut Context,
    ) -> *mut RawDiv {
        let context = unsafe { &mut *context };
        unsafe {
            let bytes = (*out).as_mut_ptr();
            for (index, word) in context.0.iter().enumerate() {
                bytes.add(index).write(*word as u8);
            }
            bytes.add(3).write((*source).as_mut_ptr().read());
            (*source).as_mut_ptr().write(0);
        }
        context.0 = [0; 3];
        out
    }
    #[test]
    fn owned_context_appends_both_identifiers_before_consuming_apply() {
        let mut out = RawDiv::zeroed();
        let mut source = RawDiv::zeroed();
        unsafe { source.as_mut_ptr().write(0x5a) };
        assert_eq!(
            unsafe {
                apply_context_with(
                    new_context,
                    add_identifier,
                    consume_context,
                    &raw mut out,
                    &raw mut source,
                    None,
                )
            },
            Some(())
        );
        assert_eq!(
            unsafe { std::slice::from_raw_parts(out.as_mut_ptr(), 4) },
            &[1, 3, 2, 0x5a]
        );
        assert_eq!(unsafe { source.as_mut_ptr().read() }, 0);
        unsafe {
            apply_context_with(
                new_context,
                add_identifier,
                consume_context,
                &raw mut out,
                &raw mut source,
                Some(POPUP),
            )
            .unwrap();
            assert_eq!(std::slice::from_raw_parts(out.as_mut_ptr(), 3), &[1, 7, 3]);
            #[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
            {
                apply_context_with(
                    new_context,
                    add_identifier,
                    consume_context,
                    &raw mut out,
                    &raw mut source,
                    Some(NOTIFICATION_LOG),
                )
                .unwrap();
                assert_eq!(std::slice::from_raw_parts(out.as_mut_ptr(), 3), &[1, 19, 3]);
            }
        }
    }
    #[repr(C)]
    struct Event {
        bytes: [u8; 64],
        marker: u8,
    }
    struct Window {
        owned: bool,
        queries: usize,
        calls: usize,
        event: usize,
        app: usize,
        valid_scope: bool,
    }
    unsafe extern "C" fn marker(event: *const u8) -> u8 {
        unsafe { (*event.cast::<Event>()).marker }
    }
    unsafe extern "C" fn scope(name: *const u8, len: usize, window: *mut c_void) -> u8 {
        let w = unsafe { &mut *window.cast::<Window>() };
        w.queries += 1;
        w.valid_scope = unsafe { std::slice::from_raw_parts(name, len) } == SCOPE.as_bytes();
        u8::from(w.owned)
    }
    unsafe extern "C" fn original(event: *const u8, window: *mut c_void, app: *mut c_void) -> u8 {
        let w = unsafe { &mut *window.cast::<Window>() };
        w.calls += 1;
        w.event = event as usize;
        w.app = app as usize;
        0xa5
    }
    #[test]
    fn scoped_escape_preserves_other_routes_and_forwards_the_native_abi() {
        let layout = KeyEventLayout {
            key_pointer: 8,
            key_length: 16,
            modifiers: 48,
            modifier_mask: 1,
            final_modifier: 52,
        };
        let s = Routing {
            has_scope: scope,
            marker,
            key: layout,
        };
        for (owned, native_marker, modifiers, key, expected, calls, queries) in [
            (true, 0, 0, b"escape", 1, 0, 1),
            (true, 1, 0, b"escape", 0xa5, 1, 0),
            (false, 0, 0, b"escape", 0xa5, 1, 1),
            (true, 0, 1, b"escape", 0xa5, 1, 0),
            (true, 0, 0, b"enter!", 0xa5, 1, 0),
        ] {
            let mut event = Event {
                bytes: [0; 64],
                marker: native_marker,
            };
            event.bytes[8..16].copy_from_slice(&(key.as_ptr() as usize).to_ne_bytes());
            event.bytes[16..24].copy_from_slice(&6usize.to_ne_bytes());
            event.bytes[48..52].copy_from_slice(&(modifiers as u32).to_ne_bytes());
            let mut w = Window {
                owned,
                queries: 0,
                calls: 0,
                event: 0,
                app: 0,
                valid_scope: false,
            };
            let app = std::ptr::dangling_mut::<u8>().cast();
            let input = event.bytes.as_ptr();
            let result = unsafe { forward(&s, original, input, (&raw mut w).cast(), app) };
            assert_eq!(result, expected);
            assert_eq!(w.calls, calls);
            assert_eq!(w.queries, queries);
            if queries != 0 {
                assert!(w.valid_scope);
            }
            if calls != 0 {
                assert_eq!(w.event, input as usize);
                assert_eq!(w.app, app as usize);
            }
        }
    }
}
