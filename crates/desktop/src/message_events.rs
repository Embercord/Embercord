//! Shared native MessageRow render hook for completed clicks and scoped snapshots.
//! Callback contexts use the host's proven Entity clone/drop glue, never borrowed row storage.
pub(crate) mod ordinary;
pub(crate) mod outgoing;
pub(crate) mod parsed;

use serde::{Deserialize, Serialize};
use crate::{
    gpui::{self, RawAnyElement, RawDiv, RcFnVtbl},
    input::{self, CompletedClick},
    message_click_diagnostics::{Stage, record},
    message_event_locators, native_div_owner,
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use phoenix_sigs::desktop;
use std::{
    ffi::c_void,
    mem::{ManuallyDrop, MaybeUninit},
    ptr,
    sync::{Mutex, OnceLock, PoisonError},
};

/// The native two-Entity callback context. Its representation is deliberately opaque to plugins.
#[repr(C, align(8))]
pub struct Context64([MaybeUninit<u8>; 64]);
impl Context64 {
    pub fn as_ptr(&self) -> *const c_void {
        (self as *const Self).cast()
    }
}
type CloneContext = unsafe extern "C" fn(*mut Context64, *const Context64) -> *mut Context64;
type CloneEntity = unsafe extern "C" fn(*mut u8, *const u8) -> *mut u8;

#[derive(Clone, Copy)]
enum ContextCopy {
    Whole(CloneContext),
    Pair(CloneEntity),
}
impl ContextCopy {
    /// Source and output are disjoint, aligned, and in the same live UI
    /// lease. Each native entity clone handles its own empty weak reference.
    unsafe fn retain(self, out: *mut Context64, source: *const Context64) {
        match self {
            Self::Whole(copy) => unsafe {
                copy(out, source);
            },
            Self::Pair(copy) => unsafe {
                copy(out.cast(), source.cast());
                copy(out.cast::<u8>().add(32), source.cast::<u8>().add(32));
            },
        }
    }
}
type DropContext = unsafe extern "C" fn(*mut Context64);
type Render = unsafe extern "C" fn(
    *mut RawAnyElement,
    *const c_void,
    usize,
    usize,
    u64,
    f32,
    u64,
    u64,
    u64,
    u64,
    u64,
) -> *mut RawAnyElement;
type ConvertRow = unsafe extern "C" fn(*mut RawAnyElement, *mut RawDiv) -> *mut RawAnyElement;
#[derive(Clone, Copy)]
enum Original {
    Legacy(Render),
    Current(ConvertRow),
}
struct CurrentFields {
    owner_message_id: usize,
    #[cfg(all(windows, target_arch = "x86_64"))]
    owner_channel_id: usize,
    service_context: message_event_locators::ServiceContext,
    conversion: message_event_locators::RowConversion,
}
struct Symbols {
    original: Original,
    message_id: usize,
    context_offset: usize,
    clone_context: ContextCopy,
    drop_context: DropContext,
    current: Option<(CurrentFields, native_div_owner::Prepared)>,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
pub fn ready() -> bool {
    SYMBOLS.get().is_some()
}
pub type Observer = unsafe fn(&Context64, u64, CompletedClick, *mut c_void, *mut c_void);
pub type Enabled = fn() -> bool;
const MAX_CONSUMERS: usize = 32;
#[derive(Clone, Copy)]
struct Consumer {
    id: &'static str,
    generation: u64,
    enabled: Enabled,
    observer: Observer,
}
struct Registry {
    slots: [Option<Consumer>; MAX_CONSUMERS],
    generation: u64,
}
impl Registry {
    const fn new() -> Self {
        Self {
            slots: [None; MAX_CONSUMERS],
            generation: 0,
        }
    }
    fn subscribe(
        &mut self,
        id: &'static str,
        enabled: Enabled,
        observer: Observer,
    ) -> Result<(), String> {
        if id.is_empty() || id.len() > 128 || id.trim() != id || id.chars().any(char::is_control) {
            return Err("invalid message-event consumer ID".into());
        }
        let index = self
            .slots
            .iter()
            .position(|slot| slot.is_some_and(|consumer| consumer.id == id))
            .or_else(|| self.slots.iter().position(Option::is_none))
            .ok_or("message-event consumer capacity reached")?;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or("message-event consumer generation exhausted")?;
        self.generation = generation;
        self.slots[index] = Some(Consumer {
            id,
            generation,
            enabled,
            observer,
        });
        Ok(())
    }
    fn unsubscribe(&mut self, id: &str) -> bool {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_some_and(|consumer| consumer.id == id))
        else {
            return false;
        };
        *slot = None;
        true
    }
    fn current(&self, consumer: Consumer) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|current| current.id == consumer.id && current.generation == consumer.generation)
    }
}
static OBSERVERS: Mutex<Registry> = Mutex::new(Registry::new());
/// Register or replace one stable consumer. The gate is checked for every completed click,
/// including payloads rendered before disable/removal. No registry lock is held in plugin code.
pub fn subscribe(id: &'static str, enabled: Enabled, observer: Observer) -> Result<(), String> {
    OBSERVERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .subscribe(id, enabled, observer)
}
/// Remove future deliveries; a callback already executing is allowed to finish synchronously.
pub fn unsubscribe(id: &str) -> bool {
    OBSERVERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .unsubscribe(id)
}
fn dispatch(registry: &Mutex<Registry>, mut invoke: impl FnMut(Observer)) {
    let snapshot = registry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .slots;
    for consumer in snapshot.into_iter().flatten() {
        let current = || {
            registry
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .current(consumer)
        };
        // Gates may re-enter subscriptions too. Recheck after the gate, and between observers,
        // so removal/replacement during this dispatch cannot deliver an obsolete callback.
        if current() && (consumer.enabled)() && current() {
            invoke(consumer.observer);
        }
    }
}
struct OwnedContext(Context64, DropContext);
impl Drop for OwnedContext {
    fn drop(&mut self) {
        // SAFETY: this owner retains the exact paired destructor selected before its native clone.
        unsafe { (self.1)(&raw mut self.0) };
    }
}
#[repr(C)]
struct Payload {
    context: Context64,
    message_id: u64,
}
static CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: drop_payload as *const c_void,
    size: size_of::<Payload>(),
    align: align_of::<Payload>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn drop_payload(data: *mut Payload) {
    if let Some(s) = SYMBOLS.get() {
        // SAFETY: native Rc invokes drop once on its initialized72-byte callback payload.
        unsafe { (s.drop_context)(&raw mut (*data).context) };
    }
}
unsafe extern "C" fn clicked(
    data: *const Payload,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    record(Stage::ClickEntry);
    if data.is_null() || window.is_null() || app.is_null() {
        record(Stage::ClickInvalid);
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: this callback was installed only on the validated native ClickEvent vector.
        let Some(click) = (unsafe { input::completed_click(event) }) else {
            record(Stage::ClickInvalid);
            return;
        };
        record(Stage::ClickParsed);
        // SAFETY: native Rc keeps this context alive through the complete synchronous dispatch.
        let payload = unsafe { &*data };
        dispatch(&OBSERVERS, |observer| {
            // SAFETY: live borrowed native callback context, Window and App are forwarded intact.
            unsafe { observer(&payload.context, payload.message_id, click, window, app) };
        });
    });
}
/// Owned locator output only; the immutable scan is dropped before entry attachment.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    source: PreparedSource,
}
#[derive(Serialize, Deserialize)]
enum PreparedSource {
    Legacy {
        found: message_event_locators::Symbols,
        prologue: desktop::Prologue,
    },
    Current {
        found: message_event_locators::Current,
        owner: native_div_owner::Prepared,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        logger_rows: Option<crate::message_logger_rows::Prepared>,
    },
}
/// Legacy discovery never authorizes the current eight-word renderer.
pub fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    let found = message_event_locators::locate(image)?;
    let prologue = desktop::Prologues::of(phoenix_hook::x86::Abi::of(image)).row;
    if !prologue.at(image, found.row) {
        return Err("native message row attachment prologue changed".into());
    }
    Ok(Prepared {
        source: PreparedSource::Legacy { found, prologue },
    })
}
/// Current source preparation joins the shared row's native conversion call, actual RowCx
/// clone/drop and the Reply consumer's full map/type and Message scalar metadata.
/// No native code is invoked, patched or published here.
pub(crate) fn prepare_current_scanned(
    scan: &ReferenceScan<'_, '_>,
    gpui: &desktop::Gpui,
    div: &desktop::DivLayout,
    menu: &crate::context_menu_official_locators::Metadata,
    reply: &crate::message_actions::official_locators::Metadata,
) -> Result<Prepared, String> {
    let owner = native_div_owner::prepare_scanned(scan, gpui, div)?;
    let found = message_event_locators::current::locate_scanned(
        scan,
        gpui,
        div,
        menu,
        reply,
        owner.metadata().div_drop,
    )?;
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let logger_rows = crate::message_logger_rows::prepare(
        scan,
        found.any_identity,
        gpui.div_child_div,
        found.conversion.call,
    )?;
    Ok(Prepared {
        source: PreparedSource::Current {
            found,
            owner,
            #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
            logger_rows,
        },
    })
}
pub fn install(image: &Image<'static>) -> Result<(), String> {
    attach_prepared(image, prepare(image)?)
}
/// Attach the single selected profile only during suspended pre-entry startup. All source/index
/// sessions must already be dropped; the exact mapped image remains loaded for process lifetime.
pub fn attach_prepared(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if SYMBOLS.get().is_some() {
        return Err("native message row events already installed".into());
    }
    if !input::clicks_ready() || !gpui::supports_push_any() {
        return Err("native completed-click bindings unavailable".into());
    }
    let symbols = match prepared.source {
        PreparedSource::Legacy { found, prologue } => {
            // SAFETY: legacy locator and its independent exact legacy ABI are both required.
            let original = unsafe {
                image.hook_entry(
                    found.row,
                    prologue.pattern,
                    prologue.len,
                    render as *const () as usize,
                )
            }
            .map_err(|e| e.to_string())?;
            Symbols {
                // SAFETY: the legacy-only renderer contract is unchanged.
                original: Original::Legacy(unsafe {
                    std::mem::transmute::<usize, Render>(original)
                }),
                message_id: found.message_id,
                context_offset: found.context_offset,
                // SAFETY: paired ownership functions validated by the selected source profile.
                clone_context: ContextCopy::Whole(unsafe {
                    std::mem::transmute::<usize, CloneContext>(found.clone_context)
                }),
                drop_context: unsafe {
                    std::mem::transmute::<usize, DropContext>(found.drop_context)
                },
                current: None,
            }
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        PreparedSource::Current { .. } => {
            return Err("current message rows require Windows x64".into());
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        PreparedSource::Current {
            found,
            owner,
            #[cfg(feature = "native-development-hooks")]
            logger_rows,
        } => {
            let call = found.conversion.call;
            if image
                .read(call, 5)
                .and_then(|bytes| phoenix_hook::x86::call_target(image, bytes, call))
                != Some((5, found.conversion.target))
            {
                return Err("native row conversion call changed before attachment".into());
            }
            // SAFETY: this exact suspended-startup call has only the out and owned Div arguments.
            // R8 carries the validated native frame only to converted_current. The original does
            // not consume R8. Its constructor and ownership rules are unchanged by this call hook.
            let original = unsafe {
                image.hook_call(
                    call,
                    &[0x49, 0x89, 0xe8],
                    converted_current as *const () as usize,
                )
            }
            .map_err(|e| e.to_string())?;
            if original != found.conversion.target {
                return Err("native row conversion target changed during attachment".into());
            }
            #[cfg(feature = "native-development-hooks")]
            crate::message_click_diagnostics::selection::menu::arm_chat_row(image, call + 5);
            #[cfg(feature = "native-development-hooks")]
            crate::message_click_diagnostics::selection::menu::arm_oldest_row(image, call + 5);
            #[cfg(feature = "native-development-hooks")]
            if let Some(rows) = logger_rows {
                crate::message_logger_rows::attach(image, rows)?;
            }
            Symbols {
                // SAFETY: the source-verified owned Div conversion takes two pointer arguments.
                original: Original::Current(unsafe {
                    std::mem::transmute::<usize, ConvertRow>(original)
                }),
                message_id: found.message_id,
                context_offset: found.context_offset,
                clone_context: match found.clone_context {
                    message_event_locators::ContextCloner::Whole(f) => {
                        ContextCopy::Whole(unsafe { std::mem::transmute::<usize, CloneContext>(f) })
                    }
                    message_event_locators::ContextCloner::Pair(f) => {
                        ContextCopy::Pair(unsafe { std::mem::transmute::<usize, CloneEntity>(f) })
                    }
                },
                drop_context: unsafe {
                    std::mem::transmute::<usize, DropContext>(found.drop_context)
                },
                current: Some((
                    CurrentFields {
                        owner_message_id: found.owner_message_id,
                        #[cfg(all(windows, target_arch = "x86_64"))]
                        owner_channel_id: found.owner_channel_id,
                        service_context: found.service_context,
                        conversion: found.conversion,
                    },
                    owner,
                )),
            }
        }
    };
    let _ = SYMBOLS.set(symbols);
    Ok(())
}
pub(crate) fn current_div_owner() -> Option<&'static native_div_owner::Prepared> {
    SYMBOLS.get()?.current.as_ref().map(|(_, owner)| owner)
}
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn render(
    out: *mut RawAnyElement,
    row: *const c_void,
    a2: usize,
    a3: usize,
    s0: u64,
    s1: f32,
    s2: u64,
    s3: u64,
    s4: u64,
    s5: u64,
    s6: u64,
) -> *mut RawAnyElement {
    let Some(s) = SYMBOLS.get() else { return out };
    let Original::Legacy(original) = s.original else {
        return out;
    };
    let wanted = !OBSERVERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .slots
        .iter()
        .all(Option::is_none);
    let retained = if wanted && !row.is_null() && s0 != 0 && !out.is_null() {
        // SAFETY: RDX is live MessageRow; the fifth argument borrows its native render context.
        // The locator derives the Context64 field from that argument's native clone paths.
        // R9 is unrelated 32-byte render data and must never be treated as an Entity context.
        // Clone before forwarding; native message ID is copied, never logged.
        unsafe {
            let id = row
                .cast::<u8>()
                .add(s.message_id)
                .cast::<u64>()
                .read_unaligned();
            if id == 0 {
                None
            } else {
                // Native clone/drop own the representation. A sibling weak context may contain
                // inactive bytes; moving this storage never asserts an initialized u64 aggregate.
                let mut context = Context64([MaybeUninit::uninit(); 64]);
                let source = (s0 as *const u8).add(s.context_offset).cast::<Context64>();
                s.clone_context.retain(&raw mut context, source);
                Some((OwnedContext(context, s.drop_context), id))
            }
        }
    } else {
        None
    };
    // SAFETY: forward the original eleven arguments verbatim, including all stack payload bits.
    let result = unsafe { original(out, row, a2, a3, s0, s1, s2, s3, s4, s5, s6) };
    if let Some((context, id)) = retained {
        let _ = std::panic::catch_unwind(|| {
            let Some(div) = gpui::raw_div() else { return };
            let stable = format!("embercord-message-events-{id}");
            // SAFETY: factory allocates host Rc header and transfers one owned native Context64.
            let Some(mut div) = (unsafe {
                input::bind_click_payload(div, &stable, &CLICK, || {
                    let allocation =
                        gpui::alloc_bytes(align_of::<usize>(), 16 + size_of::<Payload>())?;
                    allocation.cast::<usize>().write(1);
                    allocation.add(8).cast::<usize>().write(1);
                    let context = ManuallyDrop::new(context);
                    let payload = Payload {
                        context: ptr::read(&context.0),
                        message_id: id,
                    };
                    allocation.add(16).cast::<Payload>().write(payload);
                    Some(allocation.cast())
                })
            }) else {
                return;
            };
            // SAFETY: push consumes the original AnyElement only after the replacement wrapper is
            // ready; all fallible adapter lookups have already succeeded during installation.
            if gpui::push_any(&mut div, unsafe { &mut *out }) {
                gpui::write_any(div, out)
            }
        });
    }
    result
}

#[derive(Clone, Copy)]
struct CurrentArguments {
    out: *mut RawAnyElement,
    div: *mut RawDiv,
    frame: *const u8,
}
unsafe fn convert_with_context(
    original: ConvertRow,
    a: CurrentArguments,
    retain: impl FnOnce() -> Option<(OwnedContext, u64)>,
) -> (*mut RawAnyElement, Option<(OwnedContext, u64)>) {
    // The source borrows end before the original takes ownership of the native Div.
    let retained = retain();
    (unsafe { original(a.out, a.div) }, retained)
}
struct CurrentRow {
    context: *const u8,
    id: u64,
    #[cfg(all(windows, target_arch = "x86_64"))]
    message_owner: *const u8,
}

unsafe fn current_row(a: CurrentArguments, fields: &CurrentFields) -> Option<CurrentRow> {
    if a.out.is_null() {
        return None;
    }
    unsafe { row_in_frame(a.frame, fields) }
}

unsafe fn row_in_frame(native_frame: *const u8, fields: &CurrentFields) -> Option<CurrentRow> {
    if native_frame.is_null() {
        return None;
    }
    // SAFETY: the exact native core establishes the normalized props or field aliases and borrows
    // service32. This call runs before the normal frame cleanup. The frame never escapes.
    unsafe {
        let frame = &fields.conversion;
        let service = native_frame
            .add(frame.service)
            .cast::<*const u8>()
            .read_unaligned();
        if service.is_null() {
            record(Stage::RowServiceIdentityMismatch);
            return None;
        }
        let at = &fields.service_context;
        // Check both complete source identities before following the type-erased Arc owner.
        if service.add(0x10).cast::<usize>().read_unaligned() != at.trait_vtable
            || service.add(0x18).cast::<usize>().read_unaligned() != at.method_table
        {
            record(Stage::RowServiceIdentityMismatch);
            return None;
        }
        let owner = service
            .add(at.owner_offset)
            .cast::<*const u8>()
            .read_unaligned();
        if owner.is_null() {
            record(Stage::RowServiceIdentityMismatch);
            return None;
        }
        let row_cx = owner.add(at.payload_offset);
        let (id_field, owner_field) = match frame.identity {
            message_event_locators::RowIdentity::Aliases {
                id_field,
                owner_field,
            } => (
                native_frame
                    .add(id_field)
                    .cast::<*const u64>()
                    .read_unaligned(),
                native_frame
                    .add(owner_field)
                    .cast::<*const *const u8>()
                    .read_unaligned(),
            ),
            message_event_locators::RowIdentity::Props {
                pointer,
                id_field,
                owner_field,
            } => {
                let props = native_frame
                    .add(pointer)
                    .cast::<*const u8>()
                    .read_unaligned();
                if props.is_null() {
                    record(Stage::RowMessageIdentityMismatch);
                    return None;
                }
                (
                    props.add(id_field).cast::<u64>(),
                    props.add(owner_field).cast::<*const u8>(),
                )
            }
        };
        if id_field.is_null() || owner_field.is_null() {
            record(Stage::RowMessageIdentityMismatch);
            return None;
        }
        let id = id_field.read_unaligned();
        let owner = owner_field.read_unaligned();
        if id == 0
            || owner.is_null()
            || owner
                .add(fields.owner_message_id)
                .cast::<u64>()
                .read_unaligned()
                != id
        {
            record(Stage::RowMessageIdentityMismatch);
            return None;
        }
        Some(CurrentRow {
            context: row_cx,
            id,
            #[cfg(all(windows, target_arch = "x86_64"))]
            message_owner: owner,
        })
    }
}

/// # Safety
/// The earlier signed body join in the same live ordinary row-renderer frame.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) unsafe fn row_identity_in_frame(
    frame: *const u8,
) -> Option<(
    embercord_features::message_logger::MessageKey,
    crate::native_entities::RawEntity,
)> {
    let symbols = SYMBOLS.get()?;
    let (fields, _) = symbols.current.as_ref()?;
    let row = unsafe { row_in_frame(frame, fields) }?;
    let key = unsafe { row.key(fields) }?;
    let pane = unsafe { row.context.add(symbols.context_offset) };
    if unsafe { pane.cast::<u32>().read_unaligned() } == 0 {
        return None;
    }
    Some((key, unsafe {
        pane.cast::<crate::native_entities::RawEntity>()
            .read_unaligned()
    }))
}
impl CurrentRow {
    unsafe fn retain(
        &self,
        context_offset: usize,
        clone: ContextCopy,
        drop: DropContext,
    ) -> (OwnedContext, u64) {
        let mut context = Context64([MaybeUninit::uninit(); 64]);
        // SAFETY: the source Context belongs to the validated service receiver for this frame.
        unsafe { clone.retain(&raw mut context, self.context.add(context_offset).cast()) };
        (OwnedContext(context, drop), self.id)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    unsafe fn key(
        &self,
        fields: &CurrentFields,
    ) -> Option<embercord_features::message_logger::MessageKey> {
        // SAFETY: this exact native row owns the independently verified Message Arc.
        let channel = unsafe {
            self.message_owner
                .add(fields.owner_channel_id)
                .cast::<u64>()
                .read_unaligned()
        };
        embercord_features::message_logger::MessageKey::new(channel, self.id)
    }

    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    unsafe fn capture(
        &self,
        fields: &CurrentFields,
    ) -> Option<(
        embercord_features::message_logger::MessageKey,
        String,
        crate::message_logger_fixture::AttachmentProbe,
    )> {
        use crate::message_logger_fixture::{AttachmentProbe, Stage, mark, requested};
        mark(Stage::RowValidated);
        let key = unsafe { self.key(fields) }?;
        mark(Stage::CandidateKey);
        if !requested(key) {
            return None;
        }
        mark(Stage::KeyMatched);
        if !crate::message::official_ready() {
            mark(Stage::ReaderUnavailable);
            return None;
        }
        // SAFETY: the locator joined the Arc payload at +0x10 to the official Message layout.
        let message = unsafe { self.message_owner.add(0x10) };
        let Some(content) = (unsafe { crate::message::content(message, self.id) }) else {
            mark(Stage::CopyRefused);
            return None;
        };
        mark(Stage::ContentCopied);
        let attachment_probe = if crate::command_runtime::no_send_guard_status().0
            && crate::message_logger_fixture::boundary_scope(key).is_some()
        {
            unsafe {
                crate::gateway_dispatch_observation::fixture_attachment_snapshot(message, key)
            }
        } else {
            AttachmentProbe::Unavailable
        };
        Some((key, content, attachment_probe))
    }
}

#[cfg(test)]
unsafe fn retain_current(
    a: CurrentArguments,
    fields: &CurrentFields,
    context_offset: usize,
    clone: CloneContext,
    drop: DropContext,
) -> Option<(OwnedContext, u64)> {
    let row = unsafe { current_row(a, fields) }?;
    Some(unsafe { row.retain(context_offset, ContextCopy::Whole(clone), drop) })
}

unsafe extern "C" fn converted_current(
    out: *mut RawAnyElement,
    div: *mut RawDiv,
    frame: *const u8,
) -> *mut RawAnyElement {
    record(Stage::RowEntry);
    let Some(s) = SYMBOLS.get() else { return out };
    let Original::Current(original) = s.original else {
        return out;
    };
    let Some((fields, owner)) = &s.current else {
        return out;
    };
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let _ = std::panic::catch_unwind(
        crate::message_click_diagnostics::selection::menu::observe_chat_row,
    );
    let args = CurrentArguments { out, div, frame };
    let wanted = OBSERVERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .slots
        .iter()
        .any(Option::is_some);
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let capture = crate::message_logger_fixture::row_conversion();
    #[cfg(not(all(feature = "native-development-hooks", windows, target_arch = "x86_64")))]
    let capture = false;
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let present = crate::message_logger_rows::observing();
    #[cfg(not(all(feature = "native-development-hooks", windows, target_arch = "x86_64")))]
    let present = false;
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let mut snapshot = None;
    // SAFETY: the validated call transfers the owned Div to the original exactly once.
    let (result, retained) = unsafe {
        convert_with_context(original, args, || {
            if !wanted && !capture && !present {
                return None;
            }
            if wanted {
                record(Stage::RowWanted);
            }
            let row = current_row(args, fields)?;
            #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
            if present && let Some(key) = row.key(fields) {
                crate::message_logger_rows::observe(key, row.context.add(s.context_offset));
            }
            #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
            if capture {
                snapshot = std::panic::catch_unwind(|| row.capture(fields))
                    .ok()
                    .flatten();
            }
            wanted.then(|| row.retain(s.context_offset, s.clone_context, s.drop_context))
        })
    };
    if retained.is_some() {
        record(Stage::RowRetained);
    }
    if result != out {
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        if snapshot.is_some() {
            use crate::message_logger_fixture::{Stage, mark};
            mark(Stage::OutputMismatch);
        }
        record(Stage::RowOutputMismatch);
        return result;
    }
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if let Some((key, content, attachment_probe)) = snapshot {
        let _ = std::panic::catch_unwind(|| {
            crate::message_logger_fixture::stage_snapshot(key, content, attachment_probe)
        });
    }
    if let Some((context, id)) = retained {
        let wrapped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(div) = gpui::raw_div() else { return };
            // SAFETY: validated native constructor returned one complete initialized owned Div.
            let mut div = unsafe { owner.from_constructed(div) };
            record(Stage::RowDivReady);
            let stable = format!("embercord-message-events-{id}");
            // SAFETY: borrowed binding preserves the armed Div on refusal; native Rc owns the
            // complete payload only after successful insertion in its verified click listener Vec.
            if !unsafe {
                input::bind_click_payload_in_place(div.as_mut(), &stable, &CLICK, || {
                    let allocation =
                        gpui::alloc_bytes(align_of::<usize>(), 16 + size_of::<Payload>())?;
                    allocation.cast::<usize>().write(1);
                    allocation.add(8).cast::<usize>().write(1);
                    let context = ManuallyDrop::new(context);
                    allocation.add(16).cast::<Payload>().write(Payload {
                        context: ptr::read(&context.0),
                        message_id: id,
                    });
                    Some(allocation.cast())
                })
            } {
                record(Stage::RowBindingFailed);
                return;
            }
            record(Stage::RowBound);
            // SAFETY: exact source AnyElement ownership joined to native GPUI children; all
            // fallible preparation is complete. A refusal leaves original out and Div owned.
            if gpui::push_any(unsafe { div.as_mut() }, unsafe { &mut *out }) {
                // Conversion consumes the wrapper including its original child and click owner.
                gpui::write_any(div.into_raw(), out);
                record(Stage::RowWrapped);
            }
        }));
        if wrapped.is_err() {
            record(Stage::RowPanic);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_context_preserves_native_callback_storage() {
        assert_eq!(size_of::<Context64>(), 64);
        assert_eq!(align_of::<Context64>(), 8);
        assert_eq!(size_of::<Payload>(), 72);
        assert_eq!(align_of::<Payload>(), 8);
    }

    #[derive(Default)]
    struct ForwardTrace {
        originals: usize,
        clones: usize,
        drops: usize,
        pointers: [usize; 2],
        dropped_head: u32,
    }
    thread_local! { static TRACE:std::cell::RefCell<ForwardTrace>=std::cell::RefCell::new(ForwardTrace::default()); }
    unsafe extern "C" fn fixture_clone(
        out: *mut Context64,
        source: *const Context64,
    ) -> *mut Context64 {
        TRACE.with(|t| t.borrow_mut().clones += 1);
        // Copies opaque storage without assuming its inactive bytes are initialized.
        unsafe { ptr::copy_nonoverlapping(source, out, 1) };
        out
    }
    unsafe extern "C" fn fixture_drop(context: *mut Context64) {
        let head = unsafe { context.cast::<u32>().read() };
        TRACE.with(|t| {
            let mut t = t.borrow_mut();
            t.drops += 1;
            t.dropped_head = head;
        });
    }
    unsafe extern "C" fn fixture_original(
        out: *mut RawAnyElement,
        div: *mut RawDiv,
    ) -> *mut RawAnyElement {
        TRACE.with(|t| {
            let mut t = t.borrow_mut();
            t.originals += 1;
            t.pointers = [out as usize, div as usize];
        });
        // The fixture uses this argument to invalidate the source after the native call begins.
        let row = unsafe { &mut *div.cast::<FixtureRow>() };
        unsafe { (&raw mut row.context).cast::<u32>().write(99) };
        out
    }
    #[repr(C)]
    struct FixtureRow {
        header: [usize; 2],
        context: Context64,
    }
    #[repr(C)]
    struct FixtureFrame {
        id_field: *const u64,
        owner_field: *const *const u8,
        service: *const u8,
    }
    fn fixture_fields() -> CurrentFields {
        CurrentFields {
            owner_message_id: 0,
            #[cfg(all(windows, target_arch = "x86_64"))]
            owner_channel_id: 0,
            service_context: message_event_locators::ServiceContext {
                trait_vtable: 0x55,
                method_table: 0x66,
                owner_offset: 8,
                payload_offset: 16,
            },
            conversion: message_event_locators::RowConversion {
                call: 0,
                target: 0,
                identity: message_event_locators::RowIdentity::Aliases {
                    id_field: std::mem::offset_of!(FixtureFrame, id_field),
                    owner_field: std::mem::offset_of!(FixtureFrame, owner_field),
                },
                service: std::mem::offset_of!(FixtureFrame, service),
            },
        }
    }

    #[test]
    fn current_props_require_matching_identity_and_retain_both_entities() {
        #[repr(C)]
        struct Props {
            owner: *const u8,
            id: u64,
        }
        #[repr(C)]
        struct Frame {
            props: *const Props,
            service: *const u8,
        }
        unsafe extern "C" fn copy(out: *mut u8, src: *const u8) -> *mut u8 {
            unsafe { std::ptr::copy_nonoverlapping(src, out, 32) };
            out
        }
        let message = 71u64;
        let mut props = Props {
            owner: std::ptr::from_ref(&message).cast(),
            id: message,
        };
        let row = FixtureRow {
            header: [1, 1],
            context: Context64(std::array::from_fn(|i| MaybeUninit::new(i as u8))),
        };
        let service = [0usize, std::ptr::from_ref(&row) as usize, 0x55, 0x66];
        let mut frame = Frame {
            props: std::ptr::from_mut(&mut props),
            service: service.as_ptr().cast(),
        };
        let mut fields = fixture_fields();
        fields.conversion.identity = message_event_locators::RowIdentity::Props {
            pointer: std::mem::offset_of!(Frame, props),
            id_field: std::mem::offset_of!(Props, id),
            owner_field: std::mem::offset_of!(Props, owner),
        };
        fields.conversion.service = std::mem::offset_of!(Frame, service);
        let read =
            |frame: &Frame| unsafe { row_in_frame(std::ptr::from_ref(frame).cast(), &fields) };
        let current = read(&frame).expect("retained current message");
        assert_eq!(current.id, message);
        let (retained, _) = unsafe { current.retain(0, ContextCopy::Pair(copy), fixture_drop) };
        for (i, b) in retained.0.0.iter().enumerate() {
            assert_eq!(unsafe { b.assume_init() }, i as u8);
        }
        drop(retained);
        props.id = 72;
        assert!(read(&frame).is_none());
        frame.props = ptr::null();
        assert!(read(&frame).is_none());
    }
    #[test]
    fn current_retains_the_normalized_message_before_one_native_conversion() {
        TRACE.with(|t| *t.borrow_mut() = ForwardTrace::default());
        let message = 23u64;
        let owner = (&raw const message).cast::<u8>();
        let mut row = FixtureRow {
            header: [1, 1],
            context: Context64([MaybeUninit::uninit(); 64]),
        };
        unsafe { (&raw mut row.context).cast::<u32>().write(7) };
        let service = [0usize, (&raw mut row) as usize, 0x55, 0x66];
        let frame = FixtureFrame {
            id_field: &message,
            owner_field: &owner,
            service: service.as_ptr().cast(),
        };
        let mut out = MaybeUninit::<RawAnyElement>::uninit();
        let args = CurrentArguments {
            out: out.as_mut_ptr(),
            div: (&raw mut row).cast(),
            frame: (&raw const frame).cast(),
        };
        let fields = fixture_fields();
        let (result, retained) = unsafe {
            convert_with_context(fixture_original, args, || {
                retain_current(args, &fields, 0, fixture_clone, fixture_drop)
            })
        };
        let retained = retained.expect("matched canonical Message ID");
        assert_eq!(result, args.out);
        assert_eq!(retained.1, 23);
        assert_eq!(unsafe { retained.0.0.as_ptr().cast::<u32>().read() }, 7);
        assert_eq!(unsafe { row.context.as_ptr().cast::<u32>().read() }, 99);
        drop(retained);
        TRACE.with(|t| {
            let t = t.borrow();
            assert_eq!(
                (t.originals, t.clones, t.drops, t.dropped_head),
                (1, 1, 1, 7)
            );
            assert_eq!(t.pointers, [args.out as usize, args.div as usize]);
        });
    }
    #[test]
    fn current_mismatched_message_still_converts_and_retained_owner_cleans_on_unwind() {
        TRACE.with(|t| *t.borrow_mut() = ForwardTrace::default());
        let other_id = 29u64;
        let message = 23u64;
        let owner = (&raw const message).cast::<u8>();
        let mut row = FixtureRow {
            header: [1, 1],
            context: Context64([MaybeUninit::uninit(); 64]),
        };
        unsafe { (&raw mut row.context).cast::<u32>().write(11) };
        let service = [0usize, (&raw mut row) as usize, 0x55, 0x66];
        let mut frame = FixtureFrame {
            id_field: &other_id,
            owner_field: &owner,
            service: service.as_ptr().cast(),
        };
        let mut out = MaybeUninit::<RawAnyElement>::uninit();
        let args = CurrentArguments {
            out: out.as_mut_ptr(),
            div: (&raw mut row).cast(),
            frame: (&raw mut frame).cast(),
        };
        let fields = fixture_fields();
        let (_, retained) = unsafe {
            convert_with_context(fixture_original, args, || {
                retain_current(args, &fields, 0, fixture_clone, fixture_drop)
            })
        };
        assert!(retained.is_none());
        TRACE.with(|t| {
            let t = t.borrow();
            assert_eq!((t.originals, t.clones, t.drops), (1, 0, 0));
        });
        frame.id_field = &message;
        unsafe { (&raw mut row.context).cast::<u32>().write(11) };
        let retained = unsafe { retain_current(args, &fields, 0, fixture_clone, fixture_drop) }
            .expect("matched canonical Message ID");
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let _owner = retained;
                panic!("fixture wrapper refusal")
            }))
            .is_err()
        );
        TRACE.with(|t| {
            let t = t.borrow();
            assert_eq!(
                (t.originals, t.clones, t.drops, t.dropped_head),
                (1, 1, 1, 11)
            );
        });
    }
    #[test]
    fn current_service_identity_refuses_before_following_opaque_owner() {
        TRACE.with(|t| *t.borrow_mut() = ForwardTrace::default());
        let fields = fixture_fields();
        let mut out = MaybeUninit::<RawAnyElement>::uninit();
        let mut service = [0usize, 1, 0x55, 0x66];
        let frame = FixtureFrame {
            id_field: ptr::dangling(),
            owner_field: ptr::dangling(),
            service: service.as_mut_ptr().cast(),
        };
        let args = CurrentArguments {
            out: out.as_mut_ptr(),
            div: ptr::null_mut(),
            frame: (&raw const frame).cast(),
        };
        for (index, displaced) in [(2, 0usize), (3, 0usize), (1, 0usize)] {
            let previous = std::mem::replace(&mut service[index], displaced);
            assert!(
                unsafe { retain_current(args, &fields, 0, fixture_clone, fixture_drop) }.is_none()
            );
            service[index] = previous;
        }
        TRACE.with(|t| assert_eq!((t.borrow().clones, t.borrow().drops), (0, 0)));
    }

    fn enabled() -> bool {
        true
    }
    fn disabled() -> bool {
        false
    }
    unsafe fn first(_: &Context64, _: u64, _: CompletedClick, _: *mut c_void, _: *mut c_void) {}
    unsafe fn second(_: &Context64, _: u64, _: CompletedClick, _: *mut c_void, _: *mut c_void) {}

    #[test]
    fn stable_ids_replace_without_growth_and_registry_is_bounded() {
        let mut registry = Registry::new();
        for index in 0..MAX_CONSUMERS {
            let id = Box::leak(format!("consumer-{index}").into_boxed_str());
            registry.subscribe(id, enabled, first).unwrap();
        }
        assert!(registry.subscribe("overflow", enabled, first).is_err());
        registry.subscribe("consumer-0", enabled, second).unwrap();
        assert_eq!(registry.slots.iter().flatten().count(), MAX_CONSUMERS);
        assert!(registry.unsubscribe("consumer-0"));
        assert!(!registry.unsubscribe("consumer-0"));
        registry.subscribe("replacement", enabled, first).unwrap();
        assert!(registry.subscribe("", enabled, first).is_err());
    }

    #[test]
    fn dispatch_allows_reentrant_removal_and_skips_replaced_pending_observers() {
        let registry = Mutex::new(Registry::new());
        {
            let mut list = registry.lock().unwrap();
            list.subscribe("first", enabled, first).unwrap();
            list.subscribe("second", enabled, second).unwrap();
        }
        let mut delivered = 0;
        dispatch(&registry, |observer| {
            assert!(std::ptr::fn_addr_eq(observer, first as Observer));
            delivered += 1;
            let mut list = registry.try_lock().expect("callback must run outside lock");
            assert!(list.unsubscribe("first"));
            assert!(list.unsubscribe("second"));
            list.subscribe("second", enabled, first).unwrap();
        });
        assert_eq!(delivered, 1);
        dispatch(&registry, |_| delivered += 1);
        assert_eq!(delivered, 2);
    }

    #[test]
    fn disabled_or_removed_consumer_cannot_receive_later_payload_dispatch() {
        let registry = Mutex::new(Registry::new());
        registry
            .lock()
            .unwrap()
            .subscribe("plugin", enabled, first)
            .unwrap();
        let mut delivered = 0;
        dispatch(&registry, |_| delivered += 1);
        registry
            .lock()
            .unwrap()
            .subscribe("plugin", disabled, first)
            .unwrap();
        dispatch(&registry, |_| delivered += 1);
        assert!(registry.lock().unwrap().unsubscribe("plugin"));
        dispatch(&registry, |_| delivered += 1);
        assert_eq!(delivered, 1);
    }
}

