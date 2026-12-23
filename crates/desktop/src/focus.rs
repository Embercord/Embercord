//! True native GPUI focus scopes for modal dialogs, using the same FocusTrap as Phoenix settings.
use serde::{Deserialize, Serialize};
use crate::gpui::{self, RawAnyElement, RawDiv, RcFnVtbl, Scratch};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::image::Image;
use phoenix_sigs::desktop::{DivLayout, layout};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    ffi::c_void,
    mem::MaybeUninit,
    ptr,
    sync::{
        Mutex, OnceLock, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};
#[path = "focus_bindings.rs"]
mod bindings;
#[cfg(target_arch = "x86_64")]
#[path = "focus_popup.rs"]
mod popup;
#[cfg(target_arch = "x86_64")]
#[path = "focus_zoom_gear.rs"]
pub(super) mod zoom_gear;
use crate::focus_locators as locators;
#[cfg(target_arch = "x86_64")]
pub(crate) use popup::focused_log;
#[repr(C, align(8))]
struct Handle([u64; 4]);
#[repr(C)]
struct NativeString {
    cap: usize,
    ptr: *mut u8,
    len: usize,
}
type Trap = Scratch<{ layout::SCRATCH_CAP }>;
type NewHandle = unsafe extern "C" fn(*mut Handle, *mut c_void) -> *mut Handle;
type NewTrap =
    unsafe extern "C" fn(*mut Trap, *mut RawDiv, *mut NativeString, *const Handle) -> *mut Trap;
type IntoAny = unsafe extern "C" fn(*mut RawAnyElement, *mut Trap) -> *mut RawAnyElement;
type SlotDrop = unsafe extern "C" fn(*mut Handle);
type ArcDrop = unsafe extern "C" fn(*mut *const u8);
type Focus = unsafe extern "C" fn(*mut c_void, *const Handle, *mut c_void);
type Focused = unsafe extern "C" fn(*mut Handle, *mut c_void, *mut c_void) -> *mut Handle;
type Blur = unsafe extern "C" fn(*mut c_void, *mut c_void);
type KeyContext = unsafe extern "C" fn(*mut RawDiv, *mut RawDiv, *const u8, usize) -> *mut RawDiv;
type RegisterAction =
    unsafe extern "C" fn(*mut c_void, *const [u64; 2], *mut c_void, *const RcFnVtbl);
struct Symbols {
    new_handle: NewHandle,
    new_trap: NewTrap,
    into_any: IntoAny,
    slot_drop: SlotDrop,
    arc_drop: ArcDrop,
    actions: usize,
    interactivity: usize,
    propagate: usize,
    ids: Vec<[u64; 2]>,
    cancel_id: [u64; 2],
    focus: Focus,
    focused: Focused,
    blur: Blur,
    key_context: KeyContext,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
static DIAGNOSTICS: OnceLock<bool> = OnceLock::new();
static DIAGNOSTIC_CALLS: AtomicUsize = AtomicUsize::new(0);
static DIAGNOSTIC_REGISTRATIONS: AtomicUsize = AtomicUsize::new(0);
static DIAGNOSTIC_CANCEL_REGISTRATIONS: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_REGISTRATION: OnceLock<RegisterAction> = OnceLock::new();
static DIAGNOSTIC_STATE: OnceLock<Mutex<serde_json::Value>> = OnceLock::new();
struct Scope {
    handle: Handle,
    boundary: Option<Handle>,
    previous: Option<Handle>,
    diagnostic_checks: u8,
}
thread_local! {
    static SCOPES:RefCell<BTreeMap<u64,Scope>>=const{RefCell::new(BTreeMap::new())};
    static RESTORE:RefCell<Vec<Option<Handle>>>=const{RefCell::new(Vec::new())};
}
impl Drop for Handle {
    fn drop(&mut self) {
        let Some(s) = SYMBOLS.get() else {
            return;
        };
        if self.0[1] == 0 {
            return;
        }
        // SAFETY: retained native FocusHandle owns one focus-slot reference and one host Arc reference.
        unsafe {
            (s.slot_drop)(self);
            let mut map = self.0[1] as *const u8;
            let count = &*map.cast::<AtomicUsize>();
            if count.fetch_sub(1, Ordering::Release) == 1 {
                std::sync::atomic::fence(Ordering::Acquire);
                (s.arc_drop)(&raw mut map);
            }
        }
        self.0 = [0; 4];
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    focus: locators::Symbols,
    binding: bindings::Prepared,
    escape: Option<crate::focus_escape::Prepared>,
    #[cfg(target_arch = "x86_64")]
    popup: Option<popup::Prepared>,
}
impl Prepared {
    pub(super) fn metadata(&self) -> (usize, usize, locators::FocusState) {
        (self.focus.focus, self.focus.clone_focus, self.focus.state)
    }
    pub(super) fn interactivity_accessor(&self) -> usize {
        self.focus.interactivity_accessor
    }
}
pub(super) fn preflight(
    image: &ReferenceScan<'_, '_>,
    settings: usize,
    into_any: usize,
    div: &DivLayout,
    propagate: usize,
    checks: crate::config::StartupChecks,
) -> Result<Prepared, String> {
    let f = locators::locate_scanned(image, settings, into_any, div.size)?;
    if f.official_escape
        .as_ref()
        .is_some_and(|s| s.route.app_propagate != propagate)
    {
        return Err("native focus and mouse propagation owners disagree".into());
    }
    if f.trap_bytes > layout::SCRATCH_CAP || f.actions + 24 > div.interactivity_size {
        return Err("native focus scope exceeds validated buffers".into());
    }
    // The clone address is independently decoded to cross-check native FocusHandle ownership.
    if !image.is_function(f.clone_focus) {
        return Err("native focus clone is not a function".into());
    }
    let binding = bindings::preflight(
        image,
        f.cancel_id,
        f.official_escape.as_ref().map(|s| &s.keys),
    )?;
    #[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
    let wants_navigation = checks.all()
        || crate::message_logger_rows::live_menu_requested()
        || crate::notification_log_preview::requested()
        || crate::relationship_notifier::native::requested();
    #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
    let wants_navigation = checks.all()
        || crate::config::active_profile("MessageLogger").is_some()
        || crate::relationship_notifier::native::requested();
    #[cfg(target_arch = "x86_64")]
    let popup = if (wants_navigation || crate::config::plugin_in_scope("ImageZoom"))
        && let Some(official) = f.official_escape.as_ref()
    {
        let keys = crate::focus_keymap_official::popup_bindings(image, &official.keys);
        if wants_navigation && (checks.all() || cfg!(feature = "native-development-hooks")) {
            Some(keys?)
        } else {
            // Missing optional actions leave the native buttons usable.
            keys.map_err(|error| log::warn!("Settings navigation actions unavailable: {error}"))
                .ok()
        }
    } else {
        None
    };
    let escape = f
        .official_escape
        .as_ref()
        .map(|s| crate::focus_escape::preflight(image, s, div))
        .transpose()?;
    Ok(Prepared {
        focus: f,
        binding,
        escape,
        #[cfg(target_arch = "x86_64")]
        popup,
    })
}
pub(super) fn install(
    image: &Image<'static>,
    div: &DivLayout,
    propagate: usize,
    prepared: Prepared,
) -> Result<(), String> {
    let f = prepared.focus;
    if let Some(escape) = prepared.escape {
        crate::focus_escape::install(image, escape, propagate)?;
    }
    bindings::install(prepared.binding);
    #[cfg(target_arch = "x86_64")]
    if let Some(keys) = prepared.popup {
        popup::install(keys);
    }
    let _ = DIAGNOSTICS.set(crate::settings::modal_diagnostics_requested());
    // SAFETY: every signature and ownership/layout relation is derived and cross-checked by locators.
    let s = unsafe {
        Symbols {
            new_handle: std::mem::transmute::<usize, NewHandle>(f.new_focus),
            new_trap: std::mem::transmute::<usize, NewTrap>(f.new),
            into_any: std::mem::transmute::<usize, IntoAny>(f.into_any),
            slot_drop: std::mem::transmute::<usize, SlotDrop>(f.slot_drop),
            arc_drop: std::mem::transmute::<usize, ArcDrop>(f.arc_drop),
            actions: f.actions,
            interactivity: div.interactivity,
            propagate,
            ids: f
                .dismiss_ids
                .into_iter()
                .filter(|id| *id == f.cancel_id)
                .collect(),
            cancel_id: f.cancel_id,
            focus: std::mem::transmute::<usize, Focus>(f.focus),
            focused: std::mem::transmute::<usize, Focused>(f.focused),
            blur: std::mem::transmute::<usize, Blur>(f.blur),
            key_context: std::mem::transmute::<usize, KeyContext>(f.key_context),
        }
    };
    let _ = SYMBOLS.set(s);
    if DIAGNOSTICS.get() == Some(&true) {
        const HEAD: phoenix_hook::pattern::Pattern = phoenix_hook::pattern::Pattern::new(
            "55 41 57 41 56 56 57 53 48 83 EC ?? 48 8D 6C 24 ??",
        );
        // SAFETY: locator follows the real action-vector transfer and validates this four-argument
        // registration ABI. Initialization runs before native application threads are released.
        let original = unsafe {
            image.hook_entry(
                f.action_registration,
                HEAD,
                17,
                register_action as *const () as usize,
            )
        }
        .map_err(|e| e.to_string())?;
        let _ = ORIGINAL_REGISTRATION
            .set(unsafe { std::mem::transmute::<usize, RegisterAction>(original) });
    }
    // Temporary bounded development marker: always records whether the opt-in reached this DLL,
    // even when false. It contains no user information and will be removed after focus validation.
    diagnostic_update(
        "installed",
        serde_json::json!({"env_enabled":DIAGNOSTICS.get().copied().unwrap_or(false),"dialog_binding_verified":true,"owns_escape_verified":true,"escape_only_binding_verified":true,"registration_hook":ORIGINAL_REGISTRATION.get().is_some()}),
    );
    Ok(())
}
unsafe extern "C" fn register_action(
    window: *mut c_void,
    id: *const [u64; 2],
    data: *mut c_void,
    vtable: *const RcFnVtbl,
) {
    let Some(original) = ORIGINAL_REGISTRATION.get() else {
        return;
    };
    // SAFETY: the complete native registration arguments are forwarded exactly; native owns data.
    unsafe { original(window, id, data, vtable) };
    if !std::ptr::eq(vtable, &raw const DISMISS) {
        return;
    }
    let count = DIAGNOSTIC_REGISTRATIONS.fetch_add(1, Ordering::Relaxed);
    if count >= 32 {
        return;
    }
    let cancel = SYMBOLS
        .get()
        .is_some_and(|s| !id.is_null() && unsafe { id.read_unaligned() } == s.cancel_id);
    if cancel {
        DIAGNOSTIC_CANCEL_REGISTRATIONS.fetch_add(1, Ordering::Relaxed);
    }
    diagnostic_update(
        "listener_registered",
        serde_json::json!({"registered_count":count+1,"registered_cancel":cancel,"registered_cancel_count":DIAGNOSTIC_CANCEL_REGISTRATIONS.load(Ordering::Relaxed)}),
    );
}
unsafe extern "C" fn noop(_: *mut u8) {}
static DISMISS: RcFnVtbl = RcFnVtbl {
    drop_in_place: noop as *const c_void,
    size: 0,
    align: 1,
    call_once: dismiss as *const c_void,
    call_mut: dismiss as *const c_void,
    call: dismiss as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn dismiss(
    _: *const u8,
    _: *const c_void,
    _: *const c_void,
    phase: u8,
    window: *mut c_void,
    app: *mut u8,
) {
    action(phase, window, app, true);
}
fn action(phase: u8, window: *mut c_void, app: *mut u8, close: bool) {
    diagnostic(phase, app, false);
    if phase != 0 || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        if let Some(s) = SYMBOLS.get() {
            // SAFETY: called by the native typed action dispatcher with live App and validated propagation field.
            unsafe {
                app.add(s.propagate).write(0);
                crate::input::prevent_default(window);
            }
            if close {
                super::close_from_input(window, app.cast());
                diagnostic(phase, app, true);
            }
        }
    });
}
fn diagnostic(phase: u8, app: *mut u8, closed: bool) {
    if DIAGNOSTICS.get() != Some(&true) {
        return;
    }
    let call = DIAGNOSTIC_CALLS.fetch_add(1, Ordering::Relaxed);
    if call >= 32 {
        return;
    }
    let Some(s) = SYMBOLS.get() else { return };
    let propagation = if app.is_null() {
        None
    } else {
        // SAFETY: called only with the same live App and validated field as the native handler.
        Some(unsafe { app.add(s.propagate).read() })
    };
    diagnostic_update(
        if closed {
            "callback_closed"
        } else {
            "callback_enter"
        },
        serde_json::json!({"callback_count":call+1,"phase":phase,"propagation":propagation,"closed":closed}),
    );
}
fn diagnostic_update(stage: &str, fields: serde_json::Value) {
    let state=DIAGNOSTIC_STATE.get_or_init(||Mutex::new(serde_json::json!({"schema":2,"callback_count":0,"scope_count":0,"render_focus_checks":0,"restores":0,"registered_count":0})));
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(object) = state.as_object_mut() {
        object.insert("stage".into(), stage.into());
        if let Some(fields) = fields.as_object() {
            for (key, value) in fields {
                object.insert(key.clone(), value.clone());
            }
        }
    }
    // One latest-state file, not a history. No keyboard codes/input, IDs, titles, addresses or text.
    if let Ok(dir) = embercord_core::data_directory()
        && std::fs::create_dir_all(&dir).is_ok()
        && let Ok(bytes) = serde_json::to_vec(&*state)
    {
        let _ = std::fs::write(dir.join("modal-diagnostic.json"), bytes);
    }
}
fn focus_diagnostic(id: u64, window: *mut c_void, app: *mut c_void, new: bool) {
    if DIAGNOSTICS.get() != Some(&true) {
        return;
    }
    let Some(s) = SYMBOLS.get() else { return };
    let check = SCOPES.with(|scopes| {
        let mut scopes = scopes.borrow_mut();
        let count = scopes.len();
        let scope = scopes.get_mut(&id)?;
        if scope.diagnostic_checks >= 8 {
            return None;
        }
        scope.diagnostic_checks += 1;
        Some((
            scope.handle.0[0],
            scope.previous.is_some(),
            scope.diagnostic_checks,
            count,
        ))
    });
    let Some((key, previous, checks, count)) = check else {
        return;
    };
    let mut current = Handle([0; 4]);
    // SAFETY: same live render Window/App as scope activation; returned handle is dropped normally.
    unsafe { (s.focused)(&raw mut current, window, app) };
    let some = if (current.0[3] & 0xff) == 2 {
        current.0 = [0; 4];
        false
    } else {
        true
    };
    diagnostic_update(
        if new { "scope_created" } else { "scope_render" },
        serde_json::json!({
        "scope_count":count,"previous_focused":previous,"focused_some":some,"focused_matches_modal":some&&current.0[0]==key,"render_focus_checks":checks}),
    );
}
#[repr(C)]
struct ActionEntry {
    id: [u64; 2],
    data: *mut u8,
    vtable: *const RcFnVtbl,
}
fn write_actions(
    div: &mut RawDiv,
    s: &Symbols,
    dismiss_ids: &[[u64; 2]],
    extra: &[ActionEntry],
) -> Option<()> {
    // SAFETY: newly constructed native Div contains the locator-validated boxed Interactivity.
    unsafe {
        let interactivity = div
            .as_mut_ptr()
            .add(s.interactivity)
            .cast::<*mut u8>()
            .read_unaligned();
        if interactivity.is_null() {
            return None;
        }
        let vector = interactivity.add(s.actions).cast::<usize>();
        if vector.read_unaligned() != 0 || vector.add(2).read_unaligned() != 0 {
            return None;
        }
        let count = dismiss_ids.len() + extra.len();
        let allocation =
            gpui::alloc_bytes(align_of::<ActionEntry>(), count * size_of::<ActionEntry>())?;
        let entries = allocation.cast::<ActionEntry>();
        for (index, id) in dismiss_ids.iter().enumerate() {
            entries.add(index).write(ActionEntry {
                id: *id,
                data: ptr::dangling_mut::<u8>(),
                vtable: &raw const DISMISS,
            });
        }
        ptr::copy_nonoverlapping(extra.as_ptr(), entries.add(dismiss_ids.len()), extra.len());
        vector.write_unaligned(count);
        vector.add(1).write_unaligned(allocation as usize);
        vector.add(2).write_unaligned(count);
    }
    Some(())
}
/// Prepare the scoped binding before constructing host-owned widgets, with this render's live App.
pub fn prepare(app: *mut c_void) -> bool {
    #[cfg(target_arch = "x86_64")]
    if !popup::prepare(app) {
        return false;
    }
    bindings::ensure(app)
}

/// Wrap a live modal tree in its own native focus scope. Called only during GPUI render.
pub fn wrap(
    id: u64,
    mut div: RawDiv,
    window: *mut c_void,
    app: *mut c_void,
    #[cfg(feature = "native-development-hooks")] initial_field: Option<&'static str>,
) -> Option<RawAnyElement> {
    if app.is_null() || window.is_null() {
        return None;
    }
    let s = SYMBOLS.get()?;
    let new = !SCOPES.with(|scopes| scopes.borrow().contains_key(&id));
    if new {
        let mut previous = Handle([0; 4]);
        let mut handle = Handle([0; 4]);
        #[cfg(not(target_arch = "x86_64"))]
        let boundary = None;
        // Only a fieldless navigation panel gets an inner focus handle.
        // Nested dialogs keep their own traversal and initial field.
        #[cfg(not(feature = "native-development-hooks"))]
        let initial_field: Option<&'static str> = None;
        #[cfg(target_arch = "x86_64")]
        let navigable = initial_field.is_none()
            && (crate::gpui::notification_log_panel::owns(id)
                || crate::message_logger_ui::history_panel(id));
        #[cfg(target_arch = "x86_64")]
        let boundary = if navigable {
            let mut parent = Handle([0; 4]);
            // SAFETY: the live App supplies a second independently owned handle.
            unsafe { (s.new_handle)(&raw mut parent, app) };
            Some(parent)
        } else {
            None
        };
        // SAFETY: live UI render supplies Window/App. Window::focused returns an owned native
        // Option<FocusHandle> (the tab-stop bool's niche value2 is None), retained until restoration.
        unsafe {
            (s.focused)(&raw mut previous, window, app);
            (s.new_handle)(&raw mut handle, app)
        };
        let previous = if (previous.0[3] & 0xff) == 2 {
            previous.0 = [0; 4];
            None
        } else {
            Some(previous)
        };
        // SAFETY: focus this real handle once, allowing child text fields to retain focus on later
        // renders. This is Window::focus itself, including keystroke clearing and generation update.
        unsafe { (s.focus)(window, &raw const handle, app) };
        SCOPES.with(|scopes| {
            scopes.borrow_mut().insert(
                id,
                Scope {
                    handle,
                    boundary,
                    previous,
                    diagnostic_checks: 0,
                },
            )
        });
    }
    focus_diagnostic(id, window, app, new);
    #[cfg(feature = "native-development-hooks")]
    if new && let Some(key) = initial_field {
        // Capture the return handle first. The exact current child may take focus
        // once, and subsequent redraws never steal focus from another control.
        // SAFETY: this modal's completed body supplies the current Window and App.
        let _ =
            unsafe { crate::composer_lifecycle::isolated_field::focus_input(key, id, window, app) };
    }
    let mut scoped = RawDiv::zeroed();
    #[cfg(target_arch = "x86_64")]
    let actions = popup::actions(id);
    #[cfg(target_arch = "x86_64")]
    let (context, extra): (_, &[ActionEntry]) = match &actions {
        Some((name, entries)) => (Some(*name), entries),
        None => (None, &[]),
    };
    #[cfg(not(target_arch = "x86_64"))]
    let (context, extra): (Option<&'static str>, &[ActionEntry]) = (None, &[]);
    if crate::focus_escape::active() {
        // The current client uses a valued, owned scope and a narrow native fallback router.
        // Never fabricate MhEscapeRoute: it can activate an existing native component's handler.
        unsafe { crate::focus_escape::apply_context(&raw mut scoped, &raw mut div, context) }?;
    } else {
        // SAFETY: legacy owns an Escape-only binding; OwnsEscape exempts its pre-key dismiss path.
        unsafe {
            (s.key_context)(
                &raw mut scoped,
                &raw mut div,
                bindings::CONTEXT.as_ptr(),
                bindings::CONTEXT.len(),
            )
        };
    }
    div = scoped;
    write_actions(&mut div, s, &s.ids, extra)?;
    SCOPES.with_borrow(|scopes| {
        let scope = scopes.get(&id)?;
        let mut content = trap(s, div, &format!("embercord-modal-{id}"), &scope.handle)?;
        let Some(boundary) = &scope.boundary else {
            return Some(content);
        };
        let mut parent = gpui::raw_div()?;
        gpui::style_div(&mut parent, |style| {
            style.set(style.at.position, 1);
            style.lengths(&style.at.inset, gpui::gpui_px(0.0));
            style.lengths(&style.at.size, gpui::W_FULL);
        });
        if !gpui::push_any(&mut parent, &mut content) {
            return None;
        }
        trap(s, parent, &format!("embercord-boundary-{id}"), boundary)
    })
}

fn trap(s: &Symbols, mut div: RawDiv, name: &str, handle: &Handle) -> Option<RawAnyElement> {
    let allocation = gpui::alloc_bytes(1, name.len())?;
    // SAFETY: host allocation has exactly enough bytes for the String consumed by FocusTrap::new.
    unsafe {
        ptr::copy_nonoverlapping(name.as_ptr(), allocation, name.len());
    }
    let mut name = NativeString {
        cap: name.len(),
        ptr: allocation,
        len: name.len(),
    };
    let mut trap = Trap::zeroed();
    let mut out = MaybeUninit::<RawAnyElement>::uninit();
    // SAFETY: the native constructor consumes Div/String, clones the retained FocusHandle,
    // and the native AnyElement conversion takes ownership of the complete validated trap.
    unsafe {
        (s.new_trap)(&raw mut trap, &raw mut div, &raw mut name, handle);
        (s.into_any)(out.as_mut_ptr(), &raw mut trap);
        Some(out.assume_init())
    }
}
pub fn release(id: u64, restore: bool) {
    if let Some(scope) = SCOPES.with(|scopes| scopes.borrow_mut().remove(&id)) {
        if restore {
            RESTORE.with(|pending| pending.borrow_mut().push(scope.previous));
        }
        if DIAGNOSTICS.get() == Some(&true) {
            diagnostic_update(
                "scope_released",
                serde_json::json!({"scope_count":SCOPES.with(|s|s.borrow().len())}),
            );
        }
    }
}
/// Restore only with a live native render's Window/App. No native context pointers are saved.
pub fn restore(window: *mut c_void, app: *mut c_void) {
    if window.is_null() || app.is_null() {
        return;
    }
    let Some(s) = SYMBOLS.get() else { return };
    let pending = RESTORE.with(|queue| std::mem::take(&mut *queue.borrow_mut()));
    for previous in pending {
        // SAFETY: previous is an owned native handle retained across the modal lifetime. The native
        // Window::blur path handles a modal opened when no element originally had focus.
        unsafe {
            if let Some(previous) = previous {
                (s.focus)(window, &raw const previous, app)
            } else {
                (s.blur)(window, app)
            }
        };
        if DIAGNOSTICS.get() == Some(&true) {
            diagnostic_update("focus_restored", serde_json::json!({"restored":true}));
        }
    }
}

#[cfg(test)]
mod offline_tests {
    #[test]
    #[ignore = "opt-in file-only runtime preflight; set EMBERCORD_OFFLINE_PHOENIX to the official executable"]
    fn official_runtime_preflight_without_native_calls() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit offline image path");
        let bytes = std::fs::read(&path).expect("read image only");
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).expect("parse image");
        let scan = crate::reference_scan::ReferenceScan::new(file.image());
        let builders = phoenix_sigs::desktop::gpui(&scan).expect("native builder metadata");
        let div = phoenix_sigs::desktop::gpui_layouts(&scan, &builders)
            .expect("native layouts")
            .div;
        assert!(builders.div_push_any.is_some());
        let mouse = crate::input::prepare_scanned(&scan)
            .expect("input metadata")
            .mouse();
        let prepared = crate::modal::prepare_native(&scan, mouse, builders.div_into_any, div)
            .expect("assembled modal, input, focus, binding and call-site plan");
        assert!(prepared.focus.focus.official_escape.is_some());
        assert!(prepared.focus.escape.is_some());
        // Prepared metadata is dropped normally. No install, native constructor, callback,
        // mapped-process read, hook, UI, profile or account operation is invoked.
    }
}
