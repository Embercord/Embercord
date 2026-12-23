//! Native FieldState bindings, adapted from Sunbird (see third-party notices).

use serde::{Deserialize, Serialize};
use crate::gpui::{RawAnyElement, RcFnVtbl, Scratch, SharedString};
use crate::native_entities::{Downgrade, RawEntity as Entity, WeakContext, WeakDrop};
use phoenix_hook::image::Image;
use phoenix_sigs::desktop::{self, FieldLayout, layout};
use std::{
    cell::Cell,
    cell::RefCell,
    collections::BTreeMap,
    ffi::c_void,
    mem::MaybeUninit,
    ptr, slice,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

#[path = "field_events.rs"]
mod events;
#[cfg(feature = "native-development-hooks")]
pub(crate) mod isolated_editor;
type Changed = unsafe extern "C" fn(*mut c_void, *mut c_void);
static ORIGINAL_CHANGE: OnceLock<Changed> = OnceLock::new();
type ChangeListener = fn(&str);
#[derive(Clone, Copy)]
enum WatchCallback {
    Plain(ChangeListener),
    Token(u64, fn(u64, &str)),
}
thread_local! {
    static WATCHERS:RefCell<BTreeMap<usize,(WatchCallback,String)>>=const{RefCell::new(BTreeMap::new())};
    static SETTING_VALUE:Cell<bool>=const{Cell::new(false)};
}

type New = unsafe extern "C" fn(*mut Entity, *mut c_void, *mut c_void) -> *mut Entity;
type Get = unsafe extern "C" fn(*mut c_void, u32, u32) -> *mut c_void;
type Text =
    unsafe extern "C" fn(*mut SharedString, *const c_void, *const c_void) -> *mut SharedString;
type Set = unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut c_void, *mut c_void);
type SetShared = unsafe extern "C" fn(*mut c_void, *mut SharedString, *mut c_void);
type StringFrom = unsafe extern "C" fn(*mut SharedString, *const u8, usize) -> *mut SharedString;
type Placeholder = unsafe extern "C" fn(*mut c_void, *mut c_void, *const u8, usize) -> *mut c_void;

enum Setter {
    Legacy(Set),
    Shared { set: SetShared, from: StringFrom },
}
type Update = unsafe extern "C" fn(
    *mut c_void,
    *const Entity,
    *const u8,
    usize,
    *mut c_void,
    *const RcFnVtbl,
);
type DropArc = unsafe extern "C" fn(*mut *const u8);
type Field = Scratch<{ layout::SCRATCH_CAP }>;
type Widget = unsafe extern "C" fn(*mut Field, *const Entity) -> *mut Field;
type IntoAny = unsafe extern "C" fn(*mut RawAnyElement, *mut Field) -> *mut RawAnyElement;

struct Symbols {
    new: New,
    new_multiline: New,
    get: Get,
    downgrade: Downgrade,
    weak_drop: WeakDrop,
    text: Text,
    set: Setter,
    placeholder: Option<Placeholder>,
    update: Update,
    drop_arc: DropArc,
    widget: Widget,
    area: Widget,
    area_into_any: IntoAny,
    into_any: IntoAny,
    layout: FieldLayout,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
struct OwnedField {
    entity: Entity,
    #[cfg(feature = "native-development-hooks")]
    observer: Option<u64>,
    // Comparison-only native WeakEntity bytes. FIELDS retains the corresponding strong Entity
    // for this entire lifetime, so its full generational identity cannot expire or be reused.
    weak_identity: Option<Entity>,
}
thread_local! { static FIELDS: RefCell<BTreeMap<String, OwnedField>> = const { RefCell::new(BTreeMap::new()) }; }

#[cfg(feature = "native-development-hooks")]
pub(crate) fn panel_identity(key: &str, panel: u64) -> Option<Entity> {
    if panel == 0 || crate::modal::active_id() != Some(panel) {
        return None;
    }
    bound_identity(key, panel)
}

#[cfg(feature = "native-development-hooks")]
fn bound_identity(key: &str, panel: u64) -> Option<Entity> {
    FIELDS.with(|fields| {
        let fields = fields.try_borrow().ok()?;
        let field = fields.get(key)?;
        (field.observer == Some(panel)).then_some(field.weak_identity)?
    })
}

/// Exact Embercord-created FieldState ownership, never a generic native TextInput classification.
/// Both sides are full native WeakEntity identities, including generation, map and type words.
pub(crate) fn owns_native_state(state: &Entity) -> bool {
    #[cfg(feature = "native-development-hooks")]
    if isolated_editor::owns(state) {
        return true;
    }
    FIELDS.with(|fields| {
        fields.try_borrow().is_ok_and(|fields| {
            fields.values().any(|field| {
                field.weak_identity.as_ref().is_some_and(|owned| {
                    owned.lo == state.lo && owned.hi == state.hi && owned.rest == state.rest
                })
            })
        })
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    fields: desktop::TextFields,
    change: usize,
}
#[cfg(all(test, feature = "native-development-hooks"))]
impl Prepared {
    pub(crate) fn require_picker_field(&self, update: usize, downgrade: usize, weak_drop: usize) {
        let fields = &self.fields;
        assert!(fields.set_shared_string && fields.shared_string_from.is_some());
        assert_eq!(fields.update_entity_dyn, update, "FieldState update");
        assert_eq!(fields.entity_downgrade, downgrade, "FieldState downgrade");
        assert_eq!(fields.weak_drop, weak_drop, "FieldState weak release");
        assert_eq!(fields.layout.weak_ptr, 8, "FieldState weak owner");
    }
}

/// Resolve symbols without publishing state or changing the host image.
pub fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    let tf = desktop::text_fields(image)?;
    let change = events::locate(image, tf.text_get)?;
    Ok(Prepared { fields: tf, change })
}

pub fn install(image: &Image<'static>) -> Result<(), String> {
    attach_prepared(image, prepare(image)?)
}

/// Attach only after the startup's immutable image scans have been dropped.
pub fn attach_prepared(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let Prepared { fields: tf, change } = prepared;
    // SAFETY: all function signatures and field offsets were cross-validated by the locator.
    let s = unsafe {
        Symbols {
            new: std::mem::transmute::<usize, New>(tf.cx_new_single),
            new_multiline: std::mem::transmute::<usize, New>(tf.cx_new_multiline),
            get: std::mem::transmute::<usize, Get>(tf.entity_map_get),
            downgrade: std::mem::transmute::<usize, Downgrade>(tf.entity_downgrade),
            weak_drop: std::mem::transmute::<usize, WeakDrop>(tf.weak_drop),
            text: std::mem::transmute::<usize, Text>(tf.text_get),
            set: if tf.set_shared_string {
                Setter::Shared {
                    set: std::mem::transmute::<usize, SetShared>(tf.set_value),
                    from: std::mem::transmute::<usize, StringFrom>(
                        tf.shared_string_from
                            .ok_or("official SharedString constructor missing")?,
                    ),
                }
            } else {
                Setter::Legacy(std::mem::transmute::<usize, Set>(tf.set_value))
            },
            placeholder: tf
                .placeholder_builder
                .map(|method| std::mem::transmute::<usize, Placeholder>(method)),
            update: std::mem::transmute::<usize, Update>(tf.update_entity_dyn),
            drop_arc: std::mem::transmute::<usize, DropArc>(tf.arc_drop_slow),
            widget: std::mem::transmute::<usize, Widget>(tf.text_input_new),
            area: std::mem::transmute::<usize, Widget>(tf.text_area_new),
            area_into_any: std::mem::transmute::<usize, IntoAny>(tf.text_area_into_any),
            into_any: std::mem::transmute::<usize, IntoAny>(tf.text_input_into_any),
            layout: tf.layout,
        }
    };
    let _ = SYMBOLS.set(s);
    // SAFETY: the locator validates this function's two-reference native ABI and movable prologue.
    let original = unsafe {
        image.hook_entry(
            change,
            events::HEAD,
            events::HEAD_BYTES,
            changed as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    // SAFETY: trampoline retains the locator-validated native ABI.
    let _ = ORIGINAL_CHANGE.set(unsafe { std::mem::transmute::<usize, Changed>(original) });
    Ok(())
}

unsafe fn field_input(
    key: &str,
    initial: &str,
    placeholder: &'static str,
    multiline: bool,
    autosize: bool,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<RawAnyElement> {
    let s = SYMBOLS.get()?;
    if window.is_null() || app.is_null() {
        return None;
    }
    let entity = FIELDS.with(|fields| {
        let mut fields = fields.borrow_mut();
        if let Some(field) = fields.get(key) {
            return Some(field.entity);
        }
        if fields.len() >= 256 {
            return None;
        }
        // SAFETY: only called during a render on the GPUI main thread with the live App and Window.
        let entity = unsafe {
            let mut entity = MaybeUninit::<Entity>::uninit();
            (if multiline { s.new_multiline } else { s.new })(entity.as_mut_ptr(), app, window);
            let entity = entity.assume_init();
            // A native update lease supplies exclusive FieldState ownership to the
            // consuming RichText builder. Legacy initialization uses the same lease.
            initialize_placeholder(s, app, &entity, placeholder);
            entity
        };
        // The existing validated native downgrade supplies the exact weak representation used
        // by FieldState's subscription capture. Retain no extra weak reference: these bytes are
        // only compared while FIELDS keeps this constructor's strong Entity alive.
        let weak_identity = unsafe {
            WeakContext::new(&entity, app, s.downgrade, s.weak_drop, s.layout.weak_ptr)
                .map(|mut context| (*context.as_mut_ptr()).weak)
        };
        fields.insert(
            key.to_owned(),
            OwnedField {
                entity,
                #[cfg(feature = "native-development-hooks")]
                observer: None,
                weak_identity,
            },
        );
        // SAFETY: initialization runs synchronously while the new entity is alive.
        let _ = unsafe { set_entity(app, &entity, initial) };
        Some(entity)
    })?;
    let mut field = Field::zeroed();
    let mut out = MaybeUninit::<RawAnyElement>::uninit();
    // SAFETY: native constructor clones the retained entity and moves its widget into out.
    unsafe {
        (if multiline { s.area } else { s.widget })(&raw mut field, &entity);
        if multiline
            && !autosize
            && let Some(rows) = s.layout.text_area_rows
        {
            field.put(rows, [1u8, 4u8]);
            field.put(rows + 2, [1u8, 8u8]);
        }
        (if multiline {
            s.area_into_any
        } else {
            s.into_any
        })(out.as_mut_ptr(), &raw mut field);
        Some(out.assume_init())
    }
}

#[repr(C)]
struct PlaceholderEnvironment {
    symbols: *const Symbols,
    text: &'static str,
}
static PLACEHOLDER_VTABLE: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<PlaceholderEnvironment>(),
    align: align_of::<PlaceholderEnvironment>(),
    call_once: placeholder_callback as *const c_void,
    call_mut: placeholder_callback as *const c_void,
    call: placeholder_callback as *const c_void,
    extra: ptr::null(),
};

unsafe fn initialize_placeholder(
    s: &Symbols,
    app: *mut c_void,
    entity: &Entity,
    text: &'static str,
) {
    let mut environment = PlaceholderEnvironment { symbols: s, text };
    // SAFETY: update invokes the callback synchronously with a unique lease of this
    // newly created entity. The stack environment is never retained by native code.
    unsafe {
        (s.update)(
            app,
            entity,
            b"FieldState".as_ptr(),
            10,
            (&raw mut environment).cast(),
            &PLACEHOLDER_VTABLE,
        );
    }
}

unsafe extern "C" fn placeholder_callback(
    environment: *mut PlaceholderEnvironment,
    field: *mut c_void,
    _: *const c_void,
    _: *mut c_void,
) {
    if environment.is_null() || field.is_null() {
        return;
    }
    // SAFETY: update_entity_dyn grants an exclusive, synchronous FieldState lease.
    unsafe {
        let env = &*environment;
        let s = &*env.symbols;
        if let Some(method) = s.placeholder {
            let Some(size) = s.layout.state_size else {
                return;
            };
            let mut moved = Field::zeroed();
            // Move the native representation out once, without cloning/dropping its
            // owned entities or RichText. Native builder consumes this distinct scratch
            // value and constructs its result directly in the vacated entity storage.
            // Neither memory region aliases; scratch has no Rust/native destructor.
            ptr::copy_nonoverlapping(field.cast::<u8>(), (&raw mut moved).cast::<u8>(), size);
            method(
                field,
                (&raw mut moved).cast(),
                env.text.as_ptr(),
                env.text.len(),
            );
        } else {
            for offset in s.layout.placeholders {
                field
                    .cast::<u8>()
                    .add(offset)
                    .cast::<SharedString>()
                    .write_unaligned(SharedString::from_static(env.text));
            }
        }
    }
}

pub unsafe fn value(key: &str, app: *mut c_void) -> Option<String> {
    let s = SYMBOLS.get()?;
    if app.is_null() {
        return None;
    }
    let entity = FIELDS.with(|fields| fields.borrow().get(key).map(|field| field.entity))?;
    // SAFETY: called synchronously on GPUI's main thread from a native button callback.
    unsafe {
        let field = (s.get)(
            app.cast::<u8>().add(s.layout.app_entities).cast(),
            entity.lo,
            entity.hi,
        );
        if field.is_null() {
            return None;
        }
        read_field(s, field, app)
    }
}

#[repr(C)]
struct SetEnvironment {
    entity: *const Entity,
    text: *const u8,
    len: usize,
    symbols: *const Symbols,
    applied: Option<bool>,
}
static SET_VTABLE: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<SetEnvironment>(),
    align: align_of::<SetEnvironment>(),
    call_once: set_callback as *const c_void,
    call_mut: set_callback as *const c_void,
    call: set_callback as *const c_void,
    extra: ptr::null(),
};

unsafe fn set_entity(app: *mut c_void, entity: &Entity, text: &str) -> Option<bool> {
    let s = SYMBOLS.get()?;
    let mut environment = SetEnvironment {
        entity,
        text: text.as_ptr(),
        len: text.len(),
        symbols: s,
        applied: None,
    };
    let was_setting = SETTING_VALUE.replace(true);
    // SAFETY: update leases the FieldState, runs the callback synchronously, and ends the lease.
    unsafe {
        (s.update)(
            app,
            entity,
            b"FieldState".as_ptr(),
            10,
            (&raw mut environment).cast(),
            &SET_VTABLE,
        )
    };
    SETTING_VALUE.set(was_setting);
    environment.applied
}

unsafe extern "C" fn set_callback(
    environment: *mut SetEnvironment,
    field: *mut c_void,
    _: *const c_void,
    app: *mut c_void,
) {
    if environment.is_null() || field.is_null() || app.is_null() {
        return;
    }
    // SAFETY: all pointers are synchronous arguments supplied by App::update_entity_dyn.
    unsafe {
        let env = &mut *environment;
        let s = &*env.symbols;
        let Some(mut cx) = WeakContext::new(
            &*env.entity,
            app,
            s.downgrade,
            s.weak_drop,
            s.layout.weak_ptr,
        ) else {
            return;
        };
        let text = if env.len == 0 {
            ptr::dangling()
        } else {
            env.text
        };
        match s.set {
            Setter::Legacy(set) => set(
                field,
                text,
                env.len,
                ptr::null_mut(),
                cx.as_mut_ptr().cast(),
            ),
            Setter::Shared { set, from } => {
                // Construct a native owned string; a tag18 borrowed view could escape
                // into FieldState after the caller's temporary &str has expired.
                let mut value = MaybeUninit::<SharedString>::uninit();
                from(value.as_mut_ptr(), text, env.len);
                set(field, value.as_mut_ptr(), cx.as_mut_ptr().cast());
                // The native setter consumes the value, including its Arc reference.
            }
        }
        // Read through this already leased FieldState after the synchronous setter. Rebase from
        // actual native text, never an assumed successful write; programmatic changes stay silent.
        if let Some(actual) = read_field(s, field, app) {
            rebase_last(field as usize, &actual);
            let requested = slice::from_raw_parts(env.text, env.len);
            env.applied = Some(actual.as_bytes() == requested);
        }
    }
}

/// # Safety
/// Call only on GPUI's thread with its live Window and App.
pub unsafe fn input(
    key: &str,
    initial: &str,
    placeholder: &'static str,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<RawAnyElement> {
    // SAFETY: the caller supplies the live native context.
    unsafe { field_input(key, initial, placeholder, false, false, window, app) }
}
/// # Safety
/// Call only on GPUI's thread with its live Window and App.
pub unsafe fn multiline_input(
    key: &str,
    initial: &str,
    placeholder: &'static str,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<RawAnyElement> {
    // SAFETY: the caller supplies the live native context.
    unsafe { field_input(key, initial, placeholder, true, false, window, app) }
}
/// A multiline native field using the constructor's intrinsic row sizing, without fixed row limits.
/// # Safety
/// Call only on GPUI's thread with its live Window and App.
pub unsafe fn multiline_input_autosize(
    key: &str,
    initial: &str,
    placeholder: &'static str,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<RawAnyElement> {
    // SAFETY: the caller supplies the live native context; constructor keeps both row Options None.
    unsafe { field_input(key, initial, placeholder, true, true, window, app) }
}
pub fn autosize_available() -> bool {
    SYMBOLS.get().is_some()
}
/// # Safety
/// Call on GPUI's main thread with its live App, outside a FieldState lease.
pub unsafe fn set_value(key: &str, text: &str, app: *mut c_void) {
    // SAFETY: same public caller contract; the checked result is optional for legacy callers.
    let _ = unsafe { set_value_checked(key, text, app) };
}
/// Returns whether the native post-set value equals the requested text; does not emit observers.
/// # Safety
/// Call on GPUI's main thread with its live App, outside a FieldState lease.
pub unsafe fn set_value_checked(key: &str, text: &str, app: *mut c_void) -> Option<bool> {
    if app.is_null() {
        return None;
    }
    let entity = FIELDS.with(|fields| fields.borrow().get(key).map(|field| field.entity))?;
    // SAFETY: retained entity is valid and the caller holds the live App.
    unsafe { set_entity(app, &entity, text) }
}

fn rebase_last(field: usize, actual: &str) {
    WATCHERS.with(|watchers| {
        if let Some((_, last)) = watchers.borrow_mut().get_mut(&field) {
            actual.clone_into(last);
        }
    });
}
fn changed_callback(field: usize, text: &str) -> Option<WatchCallback> {
    WATCHERS.with(|watchers| {
        let mut watchers = watchers.borrow_mut();
        let (callback, last) = watchers.get_mut(&field)?;
        if *last == text {
            return None;
        }
        text.clone_into(last);
        Some(*callback)
    })
}

unsafe fn read_field(s: &Symbols, field: *mut c_void, app: *mut c_void) -> Option<String> {
    // SAFETY: caller holds the live native FieldState and App during this synchronous read.
    unsafe {
        let mut text = MaybeUninit::<SharedString>::uninit();
        (s.text)(text.as_mut_ptr(), field, app);
        let (result, arc) = {
            // Native inline strings may leave explicit Rust padding/inactive fields uninitialized.
            let view = crate::native_shared_string::read(text.as_ptr().cast())?;
            (view.copy_text(), view.arc)
        };
        if let Some(arc) = arc {
            let count = &*arc.pointer.cast::<AtomicUsize>();
            if count.fetch_sub(1, Ordering::Release) == 1 {
                std::sync::atomic::fence(Ordering::Acquire);
                // Preserve the ORIGINAL pointer+length pair for native Arc<str> slow drop.
                // A standalone local pointer would lose the initialized length word.
                (s.drop_arc)(arc.slot.cast_mut());
            }
        }
        Some(result)
    }
}

/// Observes native text changes for one keyed field. Its initial/programmatic value is not emitted.
/// # Safety
/// Must run on GPUI's main thread with a live App and outside a FieldState lease.
pub unsafe fn observe(key: &str, callback: ChangeListener, app: *mut c_void) -> Option<()> {
    let s = SYMBOLS.get()?;
    if app.is_null() {
        return None;
    }
    let entity = FIELDS.with(|fields| fields.borrow().get(key).map(|field| field.entity))?;
    // SAFETY: retained entity and live App supplied by the caller.
    let field = unsafe {
        (s.get)(
            app.cast::<u8>().add(s.layout.app_entities).cast(),
            entity.lo,
            entity.hi,
        )
    };
    if field.is_null() {
        return None;
    }
    // SAFETY: native FieldState belongs to the retained entity and is live during render.
    let initial = unsafe { read_field(s, field, app) }?;
    WATCHERS.with(|watchers| {
        watchers
            .borrow_mut()
            .entry(field as usize)
            .or_insert((WatchCallback::Plain(callback), initial));
    });
    Some(())
}

/// Rebinds a reusable field to a current owner token without emitting its initial value.
/// Repeated renders with the same token preserve duplicate-change suppression.
/// # Safety
/// Must run on GPUI's main thread with a live App and outside a FieldState lease.
pub unsafe fn observe_with_token(
    key: &str,
    token: u64,
    callback: fn(u64, &str),
    app: *mut c_void,
) -> Option<()> {
    let s = SYMBOLS.get()?;
    if app.is_null() {
        return None;
    }
    let entity = FIELDS.with(|fields| fields.borrow().get(key).map(|field| field.entity))?;
    // SAFETY: retained entity and live App supplied by the caller.
    let field = unsafe {
        (s.get)(
            app.cast::<u8>().add(s.layout.app_entities).cast(),
            entity.lo,
            entity.hi,
        )
    };
    if field.is_null() {
        return None;
    }
    // SAFETY: field is live during this synchronous native render.
    let initial = unsafe { read_field(s, field, app) }?;
    WATCHERS.with(|watchers| {
        let mut watchers = watchers.borrow_mut();
        if let Some((WatchCallback::Token(previous, current), _)) =
            watchers.get_mut(&(field as usize))
            && *previous == token
        {
            *current = callback;
            return;
        }
        watchers.insert(
            field as usize,
            (WatchCallback::Token(token, callback), initial),
        );
    });
    #[cfg(feature = "native-development-hooks")]
    FIELDS.with_borrow_mut(|fields| {
        if let Some(held) = fields.get_mut(key).filter(|held| held.entity == entity) {
            held.observer = Some(token);
        }
    });
    Some(())
}

#[cfg(all(test, feature = "native-development-hooks"))]
#[test]
fn field_focus_requires_the_current_binding_of_the_exact_control() {
    let field = Entity {
        lo: 1,
        hi: 2,
        rest: [3, 4, 5],
    };
    let key = "test-modal-focus";
    FIELDS.with_borrow_mut(|fields| {
        fields.insert(
            key.into(),
            OwnedField {
                entity: field,
                weak_identity: Some(field),
                observer: Some(7),
            },
        );
    });
    assert!(bound_identity("another-input", 7).is_none());
    assert!(bound_identity(key, 6).is_none());
    assert!(bound_identity(key, 7) == Some(field));
    FIELDS.with_borrow_mut(|fields| fields.get_mut(key).unwrap().observer = Some(8));
    assert!(bound_identity(key, 7).is_none());
    assert!(bound_identity(key, 8) == Some(field));
    FIELDS.with_borrow_mut(|fields| fields.get_mut(key).unwrap().weak_identity = None);
    assert!(bound_identity(key, 8).is_none());
    FIELDS.with_borrow_mut(|fields| fields.remove(key));
}
unsafe extern "C" fn changed(field: *mut c_void, cx: *mut c_void) {
    let Some(original) = ORIGINAL_CHANGE.get() else {
        return;
    };
    // SAFETY: all arguments are forwarded to the exact original native FieldState emitter.
    unsafe { original(field, cx) };
    if field.is_null() || cx.is_null() || SETTING_VALUE.get() {
        return;
    }
    let watched = WATCHERS.with(|watchers| watchers.borrow().contains_key(&(field as usize)));
    if !watched {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let Some(s) = SYMBOLS.get() else {
            return;
        };
        // SAFETY: the emitter's Context begins with the live App, and FieldState is still leased
        // by its caller. Read through the direct reference, never through EntityMap again.
        let app = unsafe { *cx.cast::<*mut c_void>() };
        if app.is_null() {
            return;
        }
        let Some(text) = (unsafe { read_field(s, field, app) }) else {
            return;
        };
        let callback = changed_callback(field as usize, &text);
        if let Some(callback) = callback {
            match callback {
                WatchCallback::Plain(callback) => callback(&text),
                WatchCallback::Token(token, callback) => callback(token, &text),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    fn observe_text(_: u64, _: &str) {}
    #[test]
    fn programmatic_rollback_rebases_rejected_text_so_same_user_retry_emits() {
        const FIELD: usize = 17;
        WATCHERS.with(|watchers| {
            watchers.borrow_mut().insert(
                FIELD,
                (WatchCallback::Token(9, observe_text), "committed".into()),
            );
        });
        assert!(matches!(
            changed_callback(FIELD, "rejected"),
            Some(WatchCallback::Token(9, _))
        ));
        assert!(changed_callback(FIELD, "rejected").is_none());
        rebase_last(FIELD, "committed");
        assert!(changed_callback(FIELD, "committed").is_none());
        assert!(matches!(
            changed_callback(FIELD, "rejected"),
            Some(WatchCallback::Token(9, _))
        ));
        WATCHERS.with(|watchers| {
            watchers.borrow_mut().remove(&FIELD);
        });
    }
    #[test]
    fn failed_programmatic_set_uses_actual_text_not_requested_baseline() {
        const FIELD: usize = 19;
        WATCHERS.with(|watchers| {
            watchers.borrow_mut().insert(
                FIELD,
                (WatchCallback::Token(12, observe_text), "old".into()),
            );
        });
        // The setter requested "new" but the native read still returned "old".
        rebase_last(FIELD, "old");
        assert!(changed_callback(FIELD, "old").is_none());
        assert!(matches!(
            changed_callback(FIELD, "new"),
            Some(WatchCallback::Token(12, _))
        ));
        WATCHERS.with(|watchers| {
            watchers.borrow_mut().remove(&FIELD);
        });
    }
}

