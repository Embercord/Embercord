//! Native subscription lifetime observer. It does not publish an insertion capability.
//! Receiver membership/disabled/provider-priority parity must be reviewed separately before use.
use serde::{Deserialize, Serialize};
use crate::{
    composer_lifecycle_locators::{self, Lifecycle},
    message_action_locators::Symbols,
    native_entities::{Downgrade, OwnedStrong, RawEntity, WeakDrop},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
#[cfg(feature = "native-development-hooks")]
pub(crate) mod isolated_field;
#[path = "composer_mounted.rs"]
pub(crate) mod mounted;
#[path = "composer_observation.rs"]
pub(crate) mod observation;
#[path = "composer_official_runtime.rs"]
pub(crate) mod official;
#[path = "composer_priority.rs"]
mod priority;
#[path = "composer_receiver.rs"]
pub(crate) mod receiver;
#[path = "composer_search.rs"]
mod search;
#[path = "composer_secondary.rs"]
mod secondary;
#[cfg(feature = "native-development-hooks")]
pub(crate) mod typing_isolation;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    symbols: Lifecycle,
    domains: composer_lifecycle_locators::domains::Domains,
    search: composer_lifecycle_locators::search::Search,
    #[cfg(feature = "native-development-hooks")]
    field_update: usize,
}
impl Prepared {
    pub(crate) fn window_id_metadata(&self) -> usize {
        self.symbols.window_id
    }
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    actions: &Symbols,
    edit: &composer_lifecycle_locators::EditorSubscription,
) -> Result<Prepared, String> {
    prepare_from_facts(
        scan,
        composer_lifecycle_locators::LifecycleFacts {
            weak_drop: actions.weak_drop,
            update: actions.update,
            downgrade: actions.downgrade,
            upgrade: actions.upgrade,
        },
        edit,
    )
}
pub(crate) fn prepare_from_facts(
    scan: &ReferenceScan<'_, '_>,
    facts: composer_lifecycle_locators::LifecycleFacts,
    edit: &composer_lifecycle_locators::EditorSubscription,
) -> Result<Prepared, String> {
    let symbols = composer_lifecycle_locators::locate_from_facts(scan, facts, edit)?;
    let domains = composer_lifecycle_locators::domains::locate(scan, &symbols, edit, facts.update)?;
    let search =
        composer_lifecycle_locators::search::locate(scan, &symbols, domains.field_state_table)?;
    Ok(Prepared {
        symbols,
        domains,
        search,
        #[cfg(feature = "native-development-hooks")]
        field_update: facts.update,
    })
}
struct NativeWeak {
    raw: RawEntity,
    drop: WeakDrop,
}
impl Drop for NativeWeak {
    fn drop(&mut self) {
        unsafe { (self.drop)((&raw mut self.raw).cast::<u8>().add(8).cast()) }
    }
}
struct Captured {
    data: usize,
    drop: usize,
    owner: Option<u64>,
    model: NativeWeak,
    active: AtomicBool,
    class: Class,
    table_index: usize,
    field_state: Option<NativeWeak>,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Class {
    Ordinary,
    NativeField,
    Search,
    Unknown,
}
struct Table {
    original: usize,
    copied: Box<[usize; 5]>,
    drop: usize,
    owner_offset: Option<usize>,
    class: Class,
    index: usize,
}
struct State {
    symbols: Lifecycle,
    tables: Vec<Table>,
    captures: Mutex<Vec<Arc<Captured>>>,
    fault: AtomicBool,
    #[cfg(feature = "native-development-hooks")]
    field_update: usize,
    #[cfg(feature = "native-development-hooks")]
    field_state_type: Option<[u64; 2]>,
}
static STATE: OnceLock<State> = OnceLock::new();
#[unsafe(no_mangle)]
static EMBERCORD_COMPOSER_SUBSCRIBE: AtomicUsize = AtomicUsize::new(0);
static READY: AtomicBool = AtomicBool::new(false);

// Observe only before native consumption, then tail-delegate the untouched four-argument frame.
// This preserves the native two-register RAX/RDX subscription result without Rust aggregate ABI.
core::arch::global_asm!(
    ".text",
    ".globl embercord_composer_subscribe",
    ".p2align 4",
    ".seh_proc embercord_composer_subscribe",
    "embercord_composer_subscribe:",
    "sub rsp,0x48",
    ".seh_stackalloc 0x48",
    ".seh_endprologue",
    "mov [rsp+0x20],rcx",
    "mov [rsp+0x28],rdx",
    "mov [rsp+0x30],r8",
    "mov [rsp+0x38],r9",
    "call embercord_observe_composer_subscription",
    "mov rcx,[rsp+0x20]",
    "mov rdx,[rsp+0x28]",
    "mov r8,[rsp+0x30]",
    "mov r9,[rsp+0x38]",
    "add rsp,0x48",
    "jmp qword ptr [rip+EMBERCORD_COMPOSER_SUBSCRIBE]",
    ".seh_endproc",
);
unsafe extern "C" {
    fn embercord_composer_subscribe();
}

/// Install only in the suspended pre-entry phase, with the shared scan already released. This
/// publishes the observer, NOT composer_service::publish_inserter or any Draft command/button.
/// # Safety
/// Application execution remains suspended throughout attachment. DLL/tables stay process-pinned.
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    Prepared {
        symbols,
        domains,
        search: search_metadata,
        #[cfg(feature = "native-development-hooks")]
        field_update,
    }: Prepared,
) -> Result<(), String> {
    if STATE.get().is_some() {
        return Err("Native composer observer already initialized".into());
    }
    if symbols.callbacks.len() > 32 {
        return Err("Composer diagnostic callback domain exceeds 32 tables".into());
    }
    let tables = symbols
        .callbacks
        .iter()
        .enumerate()
        .map(|(index, c)| {
            let mut copied = Box::new(c.words);
            copied[0] = drop_subscription_capture as *const () as usize;
            Table {
                original: c.table,
                copied,
                drop: c.words[0],
                owner_offset: c.owner_weak,
                index,
                class: if domains.ordinary.contains(&c.table) {
                    Class::Ordinary
                } else if c.table == search_metadata.guild_table {
                    Class::Search
                } else if domains.native_fields.contains(&c.table) {
                    Class::NativeField
                } else {
                    Class::Unknown
                },
            }
        })
        .collect();
    let entry = symbols.subscribe;
    let subscription_profile = symbols.subscription_profile;
    search::attach(search_metadata, symbols.weak_clone, symbols.weak_drop)?;
    STATE
        .set(State {
            symbols,
            tables,
            captures: Mutex::new(Vec::new()),
            fault: AtomicBool::new(false),
            #[cfg(feature = "native-development-hooks")]
            field_update,
            #[cfg(feature = "native-development-hooks")]
            field_state_type: domains.field_state_type,
        })
        .map_err(|_| "Native composer observer already initialized")?;
    let original = unsafe {
        image.hook_entry(
            entry,
            // Both profiles include complete pushes/sub/LEA/sentinel instructions. Discovery
            // validates the exact frame and the untouched four-input/two-register-result ABI.
            subscription_profile.hook_prefix(),
            subscription_profile.displaced(),
            embercord_composer_subscribe as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    EMBERCORD_COMPOSER_SUBSCRIBE.store(original, Ordering::Release);
    READY.store(true, Ordering::Release);
    Ok(())
}
pub(crate) fn ready() -> bool {
    READY.load(Ordering::Acquire)
}
pub(crate) fn classification_ready() -> bool {
    ready()
        && STATE
            .get()
            .is_some_and(|s| !s.fault.load(Ordering::Acquire))
}

/// Copy the generational Window identity from the validated native Window field.
/// The caller supplies the Window of the current UI-thread callback.
pub(crate) fn window_key(window: *mut c_void) -> Option<u64> {
    let state = STATE.get().filter(|_| classification_ready())?;
    read_window_key(state, window)
}

fn read_window_key(state: &State, window: *mut c_void) -> Option<u64> {
    WindowIdentity::new(&state.symbols).read(window)
}

/// The Window generation belongs to the validated host layout. A private
/// menu may use it without registering an editor subscription.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowIdentity(usize);

impl WindowIdentity {
    pub(crate) fn new(lifecycle: &Lifecycle) -> Self {
        Self(lifecycle.window_id)
    }

    pub(crate) fn read(self, window: *mut c_void) -> Option<u64> {
        if window.is_null() {
            return None;
        }
        word((window as usize).checked_add(self.0)?).map(|key| key as u64)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Evidence {
    ProvedOrdinary,
    /// Positive native field-family evidence; source ChatInput eligibility is still unknown.
    NativeField,
    /// Exact authoritative search control subscription; retained membership remains separate.
    KnownSearch,
    /// Exact Embercord-created FieldState owner; its plain control has no INSERT_TEXT receiver.
    OwnedNativeField,
    /// Exact current CreateThread title FieldState; its source title is a plain input.
    CreationTitleField,
    /// Exact typed current CreateThread body plus active retained-model callback evidence.
    /// Source mode only; disabled state, membership and provider order remain independent.
    CreationBody,
    Unknown,
}
impl Evidence {
    pub(crate) fn is_known_ineligible(self) -> bool {
        matches!(
            self,
            Self::KnownSearch | Self::OwnedNativeField | Self::CreationTitleField
        )
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ModelEvidence {
    pub class: Evidence,
    pub callback_bits: u32,
    pub healthy: bool,
    /// Both searches exclude draft insertion. Only the exact HeaderSearch
    /// subscription can own message filters. Never infer it from FieldState.
    #[cfg(feature = "native-development-hooks")]
    pub header_search: bool,
}
/// Owned evidence only. This does not resolve order, focus, applicability or insertion priority.
pub(crate) fn evidence(model: &RawEntity) -> Evidence {
    model_evidence(model).class
}
#[cfg(feature = "native-development-hooks")]
pub(crate) fn matches_app_model(app: *mut c_void, model: &RawEntity) -> bool {
    let Some(state) = STATE.get().filter(|_| classification_ready()) else {
        return false;
    };
    !app.is_null()
        && model.lo != 0
        && !matches!(model.rest[0], 0 | u64::MAX)
        && model.rest[1..] == state.symbols.model_type
        && (app as usize)
            .checked_add(state.symbols.entity_map_weak)
            .and_then(word)
            == Some(model.rest[0] as usize)
}

/// Opt-in diagnostics may serialize only these finite table indices/classes, never native keys.
pub(crate) fn model_evidence(model: &RawEntity) -> ModelEvidence {
    model_evidence_with_creation(model, None, None)
}
/// The caller supplies the independently validated current creation title/body's complete
/// WeakEntity identities only for this synchronous completed-frame scan. Obtain them through the
/// validated native downgrade; do not assume strong/weak byte equivalence. Borrowed identities
/// are neither stored nor retained by this function. A body also needs an active exact capture.
/// Missing/mismatched parent evidence leaves a native field source-unknown; this does not
/// classify other FieldState controls or establish receiver membership, order or priority.
pub(crate) fn model_evidence_with_creation(
    model: &RawEntity,
    creation_title: Option<&RawEntity>,
    creation_body: Option<&RawEntity>,
) -> ModelEvidence {
    let Some(state) = STATE
        .get()
        .filter(|s| ready() && !s.fault.load(Ordering::Acquire))
    else {
        return ModelEvidence {
            class: Evidence::Unknown,
            callback_bits: 0,
            healthy: false,
            #[cfg(feature = "native-development-hooks")]
            header_search: false,
        };
    };
    let captures = state
        .captures
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut native_field = false;
    let mut ordinary = false;
    let mut known_search = false;
    #[cfg(feature = "native-development-hooks")]
    let mut header_count = 0usize;
    let mut owned_native_field = false;
    let mut creation_title_field = false;
    let mut callback_bits = 0u32;
    for capture in captures.iter().filter(|c| {
        c.active.load(Ordering::Acquire)
            && c.model.raw.lo == model.lo
            && c.model.raw.hi == model.hi
            && c.model.raw.rest == model.rest
    }) {
        callback_bits |= 1u32 << capture.table_index;
        ordinary |= capture.class == Class::Ordinary;
        native_field |= capture.class == Class::NativeField;
        #[cfg(feature = "native-development-hooks")]
        if capture.class == Class::Search {
            header_count += 1;
        }
        known_search |= capture.class == Class::Search
            || capture
                .field_state
                .as_ref()
                .is_some_and(|s| search::matches(&s.raw));
        owned_native_field |= capture
            .field_state
            .as_ref()
            .is_some_and(|s| crate::fields::owns_native_state(&s.raw));
        creation_title_field |= creation_title_matches(
            capture.class,
            capture.field_state.as_ref().map(|s| &s.raw),
            creation_title,
        );
    }
    let creation_body =
        callback_bits != 0 && creation_body.is_some_and(|body| same_identity(model, body));
    ModelEvidence {
        class: if creation_body && (known_search || owned_native_field || creation_title_field) {
            Evidence::Unknown
        } else if creation_body {
            Evidence::CreationBody
        } else if ordinary {
            Evidence::ProvedOrdinary
        } else if known_search && search::healthy() {
            Evidence::KnownSearch
        } else if owned_native_field {
            Evidence::OwnedNativeField
        } else if creation_title_field {
            Evidence::CreationTitleField
        } else if native_field {
            Evidence::NativeField
        } else {
            Evidence::Unknown
        },
        callback_bits,
        healthy: true,
        #[cfg(feature = "native-development-hooks")]
        header_search: header_count == 1
            && !native_field
            && !ordinary
            && !creation_body
            && !owned_native_field
            && !creation_title_field
            && search::healthy(),
    }
}
// This pure comparison is reached only for active callbacks of the exact current model above.
// Compare the complete Entity identity: key, generation, owner map and both TypeId words.
fn creation_title_matches(
    class: Class,
    field: Option<&RawEntity>,
    title: Option<&RawEntity>,
) -> bool {
    let (Some(field), Some(title)) = (field, title) else {
        return false;
    };
    class == Class::NativeField && same_identity(field, title)
}
fn same_identity(a: &RawEntity, b: &RawEntity) -> bool {
    a.lo != 0
        && a.rest[0] != 0
        && a.rest[0] != u64::MAX
        && a.lo == b.lo
        && a.hi == b.hi
        && a.rest == b.rest
}
fn word(address: usize) -> Option<usize> {
    let bytes = x86::read_memory(address, 8)?;
    Some(usize::from_le_bytes(bytes.try_into().ok()?))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn embercord_observe_composer_subscription(
    app: *mut c_void,
    lo: u32,
    hi: u32,
    blob: *mut u8,
) {
    let result = std::panic::catch_unwind(|| unsafe { observe(app, lo, hi, blob) });
    if result.is_err()
        && let Some(state) = STATE.get()
    {
        state.fault.store(true, Ordering::Release);
    }
}
unsafe fn observe(app: *mut c_void, lo: u32, hi: u32, blob: *mut u8) {
    let Some(state) = STATE.get().filter(|_| ready()) else {
        return;
    };
    let Some(bytes) = x86::read_memory(blob as usize, 32) else {
        return;
    };
    if bytes.len() != 32 {
        state.fault.store(true, Ordering::Release);
        return;
    }
    let w: Vec<_> = bytes
        .chunks_exact(8)
        .map(|b| usize::from_le_bytes(b.try_into().unwrap()))
        .collect();
    unsafe { search::observe(lo, hi, blob, &w) };
    if [w[0] as u64, w[1] as u64] != state.symbols.event_type {
        return;
    }
    let Some(table) = state.tables.iter().find(|t| t.original == w[3]) else {
        if !state.symbols.callbacks.iter().any(|c| c.table == w[3]) {
            state.fault.store(true, Ordering::Release);
        }
        return;
    };
    let Some(map) =
        word(app as usize + state.symbols.entity_map_weak).filter(|p| *p != 0 && *p != usize::MAX)
    else {
        state.fault.store(true, Ordering::Release);
        return;
    };
    // Native factory proof supplies this exact shared-map Weak representation. Model identity is
    // the original emitter key, not an allocation address. No strong Entity is kept alive here.
    let borrowed = RawEntity {
        lo,
        hi,
        rest: [
            map as u64,
            state.symbols.model_type[0],
            state.symbols.model_type[1],
        ],
    };
    if table.class == Class::Search {
        let captured_model = w[2]
            .checked_add(32)
            .and_then(|p| unsafe { search::retain_at(p) });
        if !captured_model.as_ref().is_some_and(|m| {
            m.raw.lo == borrowed.lo && m.raw.hi == borrowed.hi && m.raw.rest == borrowed.rest
        }) {
            state.fault.store(true, Ordering::Release);
            return;
        }
    }
    let mut raw = RawEntity::default();
    let retain: Downgrade = unsafe { std::mem::transmute(state.symbols.weak_clone) };
    unsafe { retain(&raw mut raw, &borrowed) };
    let native = NativeWeak {
        raw,
        drop: unsafe { std::mem::transmute(state.symbols.weak_drop) },
    };
    let owner = table
        .owner_offset
        .and_then(|offset| word(w[2].checked_add(offset)?))
        .map(|value| value as u64);
    let record = Arc::new(Captured {
        data: w[2],
        drop: table.drop,
        owner,
        model: native,
        active: AtomicBool::new(true),
        class: table.class,
        table_index: table.index,
        field_state: if search::field_table() == Some(table.original) {
            unsafe { search::retain_at(w[2].checked_add(32).unwrap_or(0)) }
        } else {
            None
        },
    });
    let mut captures = state
        .captures
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if captures.len() >= 256 || captures.iter().any(|r| r.data == w[2]) {
        state.fault.store(true, Ordering::Release);
        drop(captures);
        drop(record);
        return;
    }
    captures.push(record);
    // The finite per-type copy survives all instances. Native Box drop may read size/alignment
    // AFTER invoking the drop slot. Every invoke slot and native data/layout remains unchanged.
    unsafe {
        blob.add(24)
            .cast::<usize>()
            .write_unaligned(table.copied.as_ptr() as usize)
    };
}
unsafe extern "C" fn drop_subscription_capture(data: *mut c_void) {
    let Some(state) = STATE.get() else { return };
    let record = {
        let mut captures = state
            .captures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        captures
            .iter()
            .position(|r| r.data == data as usize)
            .map(|i| captures.remove(i))
    };
    let Some(record) = record else {
        state.fault.store(true, Ordering::Release);
        return;
    };
    record.active.store(false, Ordering::Release);
    let original = record.drop;
    drop(record); // release our own weak reference BEFORE original capture destruction; no lock.
    let original: unsafe extern "C" fn(*mut c_void) = unsafe { std::mem::transmute(original) };
    unsafe { original(data) };
}
/// Lease the last native candidate in this Window at execution time. This is deliberately not an
/// insertion service: source receiver membership/disabled/provider priority are separate gates.
/// # Safety
/// Current Window/App UI-thread borrows only, with no native model or Embercord UI lock held.
pub(crate) unsafe fn last_candidate(
    window: *mut c_void,
    app: *mut c_void,
) -> Result<OwnedStrong, String> {
    let state = STATE
        .get()
        .filter(|_| ready())
        .ok_or("Native composer observer is unavailable")?;
    if state.fault.load(Ordering::Acquire) {
        return Err("Native composer subscription scope changed".into());
    }
    let window_key = read_window_key(state, window).ok_or("Current Window key is unavailable")?;
    let map = word(app as usize + state.symbols.entity_map_weak)
        .ok_or("Current native entity map is unavailable")?;
    let records = state
        .captures
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    type Lookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u64;
    let lookup: Lookup = unsafe { std::mem::transmute(state.symbols.window_lookup) };
    for record in records.iter().rev() {
        if record.model.raw.rest[0] != map as u64 || !record.active.load(Ordering::Acquire) {
            continue;
        }
        let Some(owner) = record.owner else {
            return Err("Last native RichText observer has unknown Window scope".into());
        };
        let key = unsafe {
            lookup(
                (app as usize + state.symbols.window_map) as *const c_void,
                &owner,
            )
        };
        if key.is_null() {
            return Err("Last native RichText observer has no proven live Window scope".into());
        }
        if unsafe { key.read_unaligned() } != window_key {
            continue;
        }
        if record.class != Class::Ordinary {
            return Err("Last native RichText observer is not a proven chat input".into());
        }
        let upgrade = unsafe { std::mem::transmute(state.symbols.upgrade) };
        let drop = unsafe { std::mem::transmute(state.symbols.strong_drop) };
        if let Some(entity) =
            unsafe { OwnedStrong::upgrade((&raw const record.model.raw).cast(), upgrade, drop) }
        {
            if record.active.load(Ordering::Acquire) {
                return Ok(entity);
            }
        }
    }
    Err("No live native chat-input candidate is available".into())
}

#[cfg(test)]
mod tests {
    use super::{Class, creation_title_matches};
    use crate::native_entities::RawEntity;

    #[test]
    fn creation_title_requires_exact_field_identity_and_callback_class() {
        let title = RawEntity {
            lo: 7,
            hi: 11,
            rest: [13, 17, 19],
        };
        assert!(creation_title_matches(
            Class::NativeField,
            Some(&title),
            Some(&title),
        ));
        for class in [Class::Unknown, Class::Ordinary, Class::Search] {
            assert!(!creation_title_matches(class, Some(&title), Some(&title)));
        }
        assert!(!creation_title_matches(
            Class::NativeField,
            None,
            Some(&title)
        ));
        assert!(!creation_title_matches(
            Class::NativeField,
            Some(&title),
            None
        ));
        for changed in 0..5 {
            let mut other = title;
            match changed {
                0 => other.lo += 1,
                1 => other.hi += 1,
                word => other.rest[word - 2] += 1,
            }
            assert!(!creation_title_matches(
                Class::NativeField,
                Some(&other),
                Some(&title),
            ));
        }
        for invalid in [
            RawEntity::default(),
            RawEntity {
                rest: [0, 17, 19],
                ..title
            },
            RawEntity {
                rest: [u64::MAX, 17, 19],
                ..title
            },
        ] {
            assert!(!creation_title_matches(
                Class::NativeField,
                Some(&invalid),
                Some(&invalid),
            ));
        }
    }
}
