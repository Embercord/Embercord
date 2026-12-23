//! Typed official message menu adapter and optional verified DM menu contributions.
//! Native code owns inputs once, output items, callback Rc counts and allocation free.
use serde::{Deserialize, Serialize};
use super::{Callback, Contribution, Label, MessageMenuContext, RawMenuVec, drop_callback};
#[path = "context_menu_conversation.rs"]
pub(crate) mod conversation;
#[cfg(target_arch = "x86_64")]
#[path = "context_menu/official/image_zoom.rs"]
mod image_zoom;
#[cfg(target_arch = "x86_64")]
#[path = "context_menu_official_server.rs"]
pub(crate) mod server;
use crate::{
    context_menu_official_locators as locators,
    gpui::{self, RcFnVtbl},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    marker::PhantomData,
    mem::MaybeUninit,
    ptr,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

type Build = unsafe extern "C" fn(
    *mut RawMenuVec,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    f32,
    u8,
    u8,
    *mut c_void,
) -> *mut RawMenuVec;
type SettingsBuild = unsafe extern "C" fn(
    *mut RawMenuVec,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    f32,
    *mut c_void,
    *mut c_void,
) -> *mut RawMenuVec;
type Grow = unsafe extern "C" fn(*mut RawMenuVec);
enum Builder {
    Flags(Build),
    Settings(SettingsBuild),
}
enum Insert {
    Push(Push),
    Grow(Grow),
}
type Props = unsafe extern "C" fn(*mut u8, *const LabelSlot, u8, u8) -> *mut u8;
type LabelNew = unsafe extern "C" fn(*mut LabelSlot, *const u8, usize) -> *mut LabelSlot;
type LabelDrop = unsafe extern "C" fn(*mut LabelSlot);
crate::fn_ptr_addr!(LabelDrop, label_drop_addr);
type WithId = unsafe extern "C" fn(*mut Item, *mut Item, *const u8, usize) -> *mut Item;
type Push = unsafe extern "C" fn(*mut RawMenuVec, *mut Item);
type ItemDrop = unsafe extern "C" fn(*mut Item);
type RcDrop = unsafe extern "C" fn(*mut RcPair);

/// Native constructors may copy inactive enum bytes/padding into this slot.
/// Never assume the complete foreign Item is initialized, even after starting
/// with zeroed storage. Rust moves only MaybeUninit; native functions own fields.
#[repr(C, align(16))]
struct Item(MaybeUninit<[u8; phoenix_sigs::desktop::layout::SCRATCH_CAP]>);
impl Item {
    fn zeroed() -> Self {
        Self(MaybeUninit::zeroed())
    }
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr().cast()
    }
    fn put<T>(&mut self, offset: usize, value: T) {
        assert!(offset + size_of::<T>() <= phoenix_sigs::desktop::layout::SCRATCH_CAP);
        // SAFETY: this writes one initialized active field in bounded raw storage;
        // no reference or fully initialized byte slice covers the foreign Item.
        unsafe {
            self.as_mut_ptr()
                .add(offset)
                .cast::<T>()
                .write_unaligned(value)
        };
    }
}

#[repr(C)]
struct RcPair {
    pointer: *mut u8,
    vtable: *const RcFnVtbl,
}
/// Native strings include inactive/padding bytes. Never assume a native result
/// initializes a complete Rust SharedString/byte array; move only opaque storage.
#[repr(C, align(8))]
struct LabelSlot(MaybeUninit<[u8; 24]>);
impl Default for LabelSlot {
    fn default() -> Self {
        Self(MaybeUninit::uninit())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedLabel {
    #[serde(skip)]
    raw: LabelSlot,
    #[serde(with = "label_drop_addr")]
    drop: LabelDrop,
    owned: bool,
}
impl OwnedLabel {
    unsafe fn new(new: LabelNew, drop: LabelDrop, label: &str) -> Self {
        let mut raw = LabelSlot(MaybeUninit::uninit());
        // SAFETY: proven sret constructor borrows UTF8 and returns an owned inline,
        // static or Arc string, copying source bytes before this call returns.
        unsafe { new(&raw mut raw, label.as_ptr(), label.len()) };
        Self {
            raw,
            drop,
            owned: true,
        }
    }
    fn from_static(drop: LabelDrop, tag: u8, label: &'static str) -> Self {
        let mut raw = LabelSlot(MaybeUninit::zeroed());
        let at = raw.0.as_mut_ptr().cast::<u8>();
        // SAFETY: initialized active fields of the proven static-string variant.
        unsafe {
            at.write(tag);
            at.add(8).cast::<*const u8>().write(label.as_ptr());
            at.add(16).cast::<usize>().write(label.len());
        }
        Self {
            raw,
            drop,
            owned: true,
        }
    }
    unsafe fn move_to_props(&mut self, props: Props, out: *mut u8) {
        // SAFETY: source-proven leaf copies the24-byte string without cloning its
        // Arc. Props owns it on return, and its paired label drop releases it.
        unsafe { props(out, &raw const self.raw, 0, 0) };
        self.owned = false;
    }
}
impl Drop for OwnedLabel {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: complete owned native string not transferred into props.
            unsafe { (self.drop)(&raw mut self.raw) };
        }
    }
}
struct Symbols {
    original: Builder,
    props: Props,
    with_id: WithId,
    push: Insert,
    item_drop: ItemDrop,
    rc_drop: RcDrop,
    label_new: LabelNew,
    label_drop: LabelDrop,
    static_string_tag: u8,
    selected: locators::SelectedMessage,
    item_bytes: usize,
    props_offset: usize,
    handler_tag_offset: usize,
    handler_offset: usize,
    action_tag: u64,
    context_app: usize,
    danger_verified: bool,
}
// SAFETY: immutable validated native addresses/layout only. Owned callbacks run on native UI.
unsafe impl Send for Symbols {}
unsafe impl Sync for Symbols {}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    address: usize,
    bytes: [u8; 5],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    conversation: Option<conversation::Prepared>,
    #[cfg(target_arch = "x86_64")]
    server: Option<server::Prepared>,
    #[cfg(target_arch = "x86_64")]
    image_zoom: Option<image_zoom::Prepared>,
    boundary: locators::Metadata,
    contribution: locators::ContributionMetadata,
    calls: [Call; 2],
    labels: locators::OwnedLabel,
}
impl Prepared {
    #[cfg(test)]
    pub(crate) fn conversation_verified(&self) -> bool {
        self.conversation.is_some()
    }
    pub(crate) fn metadata(&self) -> (&locators::Metadata, &locators::ContributionMetadata) {
        (&self.boundary, &self.contribution)
    }
    pub(crate) fn label_metadata(&self) -> locators::OwnedLabel {
        self.labels
    }
}
pub(crate) fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    prepare_scanned(&ReferenceScan::new(image))
}
pub(crate) fn prepare_scanned(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    prepare_for(scan, crate::config::StartupChecks::DEFAULT)
}
pub(crate) fn prepare_for(
    scan: &ReferenceScan<'_, '_>,
    checks: crate::config::StartupChecks,
) -> Result<Prepared, String> {
    let boundary = locators::locate_scanned(scan)?;
    let compatible = boundary.callers.iter().all(|c| {
        matches!(
            (
                c.controls,
                boundary.insertion,
                boundary.item_bytes,
                boundary.input_bytes
            ),
            (
                locators::ControlStores::Flags(_, _),
                locators::Insertion::Push(_),
                0x210,
                0xc0
            ) | (
                locators::ControlStores::Settings(_),
                locators::Insertion::Grow(_),
                0x220,
                0xd0
            )
        )
    });
    if !compatible {
        return Err("incompatible native menu layout".into());
    }
    let contribution = locators::locate_contribution_scanned(scan, &boundary)?;
    let labels = locators::locate_owned_label_scanned(scan, &contribution.action)?;
    let a = &contribution.action;
    // The full locator checked constructor, moved labels/IDs, native drop/free and
    // the same UI map/queue/Context dispatch. This local guard bounds Rust scratch.
    if boundary.item_bytes > phoenix_sigs::desktop::layout::SCRATCH_CAP
        || a.props_offset + a.props_bytes > boundary.item_bytes
        || a.handler_offset + 16 > boundary.item_bytes
        || a.handler_tag_offset + 8 > boundary.item_bytes
        || contribution.ui.fn_slot != 0x28
        || contribution.ui.context_app_offset != 0
        || align_of::<Callback>() != 8
        || labels.bytes != size_of::<LabelSlot>()
        || labels.static_tag != 0x18
    {
        return Err("official menu contribution representation is incompatible".into());
    }
    let mut calls = Vec::new();
    for caller in &boundary.callers {
        let bytes: [u8; 5] = scan
            .read(caller.call, 5)
            .and_then(|b| b.try_into().ok())
            .ok_or("official menu call bytes unavailable")?;
        if bytes[0] != 0xe8
            || x86::call_target(scan, &bytes, caller.call) != Some((5, boundary.build))
            || scan.function_containing(caller.call) != Some(caller.function)
        {
            return Err("official menu direct caller changed".into());
        }
        calls.push(Call {
            address: caller.call,
            bytes,
        });
    }
    let calls: [Call; 2] = calls
        .try_into()
        .map_err(|_| "official menu needs both direct callers")?;
    if calls[0].address == calls[1].address {
        return Err("official menu callers overlap".into());
    }
    Ok(Prepared {
        #[cfg(target_arch = "x86_64")]
        server: (checks.all() || crate::server_info::native::requested())
            .then(|| server::prepare(scan, (&boundary, &contribution)))
            .transpose()?,
        #[cfg(target_arch = "x86_64")]
        image_zoom: Some(
            image_zoom::prepare(scan, &boundary, &contribution)
                .ok_or("ImageZoom image menu unavailable")?,
        ),
        conversation: conversation::prepare(scan, checks, (&boundary, &contribution))?,
        boundary,
        contribution,
        calls,
        labels,
    })
}
pub(super) fn claimed() -> bool {
    SYMBOLS.get().is_some()
}
pub(crate) fn available() -> bool {
    READY.load(Ordering::Acquire)
}

/// Patch the two checked direct calls, leaving the chkstk builder entry intact.
/// A partial failure leaves exact native forwarding wrappers; contributions are
/// published only after both patches pass. Retry requires a fresh process.
///
/// # Safety
/// `image` is the live validated image, and the caller excludes all execution
/// and writers of both sites throughout startup attachment. All metadata was
/// prepared against pristine code before other hooks. GPUI allocation must be
/// installed before contributions can be materialized (otherwise they are dropped).
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    if super::SYMBOLS.get().is_some() || claimed() {
        return Err("a shared message menu adapter already owns this surface".into());
    }
    let Prepared {
        conversation,
        #[cfg(target_arch = "x86_64")]
        server,
        #[cfg(target_arch = "x86_64")]
        image_zoom,
        boundary,
        contribution,
        calls,
        labels,
    } = prepared;
    for call in &calls {
        if image.read(call.address, 5) != Some(call.bytes.as_slice()) {
            return Err("official menu call changed after preparation".into());
        }
    }
    // SAFETY: the distinct official locator proved these exact function ABIs.
    let s = unsafe {
        Symbols {
            original: match boundary.insertion {
                locators::Insertion::Push(_) => {
                    Builder::Flags(std::mem::transmute::<usize, Build>(boundary.build))
                }
                locators::Insertion::Grow(_) => {
                    Builder::Settings(std::mem::transmute::<usize, SettingsBuild>(boundary.build))
                }
            },
            props: std::mem::transmute::<usize, Props>(contribution.action.props_new),
            with_id: std::mem::transmute::<usize, WithId>(contribution.action.with_id),
            push: match boundary.insertion {
                locators::Insertion::Push(f) => Insert::Push(std::mem::transmute::<usize, Push>(f)),
                locators::Insertion::Grow(f) => Insert::Grow(std::mem::transmute::<usize, Grow>(f)),
            },
            item_drop: std::mem::transmute::<usize, ItemDrop>(contribution.action.item_drop),
            rc_drop: std::mem::transmute::<usize, RcDrop>(contribution.action.rc_drop),
            label_new: std::mem::transmute::<usize, LabelNew>(labels.from_utf8),
            label_drop: std::mem::transmute::<usize, LabelDrop>(labels.drop),
            static_string_tag: labels.static_tag,
            selected: contribution.selected,
            item_bytes: boundary.item_bytes,
            props_offset: contribution.action.props_offset,
            handler_tag_offset: contribution.action.handler_tag_offset,
            handler_offset: contribution.action.handler_offset,
            action_tag: contribution.action.action_tag,
            context_app: contribution.ui.context_app_offset,
            // Both the ordinary DM and guarded paths require verify_user_menu,
            // which checks the Action2 danger projection against Leave Group.
            danger_verified: conversation.is_some(),
        }
    };
    SYMBOLS
        .set(s)
        .map_err(|_| "official menu adapter already claimed")?;
    let entry = match boundary.insertion {
        locators::Insertion::Push(_) => render as *const () as usize,
        locators::Insertion::Grow(_) => render_settings as *const () as usize,
    };
    for call in calls {
        // SAFETY: startup quiescence is the caller's contract; no prefix changes args.
        let target =
            unsafe { image.hook_call(call.address, &[], entry) }.map_err(|e| e.to_string())?;
        if target != boundary.build {
            return Err("official menu builder call target changed".into());
        }
    }
    if let Some(prepared) = conversation {
        let trial = prepared.is_trial();
        // An optional DM path may refuse this build, or partially attach forwarding
        // wrappers. Keep the separately verified message menu available.
        if let Err(error) = unsafe { conversation::attach(image, prepared) } {
            if trial {
                return Err(error);
            }
            log::warn!("Private conversation menus unavailable: {error}");
        }
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(prepared) = server {
        // SAFETY: shared MenuItem callback and allocation owners were published above.
        unsafe { server::attach(image, prepared) }?;
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(prepared) = image_zoom {
        // SAFETY: this separate stock image caller uses the same item owner.
        unsafe { image_zoom::attach(image, prepared) }?;
    }
    READY.store(true, Ordering::Release);
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    crate::message_click_diagnostics::selection::menu::arm(
        image,
        calls.map(|call| call.address + call.bytes.len()),
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum Controls {
    Flags(u8, u8),
    Settings(*mut c_void),
}
#[derive(Clone, Copy)]
struct Arguments {
    out: *mut RawMenuVec,
    input: *mut c_void,
    context: *mut c_void,
    route: *mut c_void,
    scale: f32,
    controls: Controls,
    app: *mut c_void,
}
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn render(
    out: *mut RawMenuVec,
    input: *mut c_void,
    context: *mut c_void,
    route: *mut c_void,
    scale: f32,
    first_flag: u8,
    second_flag: u8,
    app: *mut c_void,
) -> *mut RawMenuVec {
    let Some(s) = SYMBOLS.get() else { return out };
    // SAFETY: this wrapper is reached only from the two validated native calls.
    unsafe {
        dispatch(
            s,
            Arguments {
                out,
                input,
                context,
                route,
                scale,
                controls: Controls::Flags(first_flag, second_flag),
                app,
            },
            available(),
            super::contributions,
        )
    }
}
unsafe extern "C" fn render_settings(
    out: *mut RawMenuVec,
    input: *mut c_void,
    context: *mut c_void,
    route: *mut c_void,
    scale: f32,
    settings: *mut c_void,
    app: *mut c_void,
) -> *mut RawMenuVec {
    let Some(s) = SYMBOLS.get() else {
        return out;
    };
    // SAFETY: the two current callers pass an opaque pointer after scale.
    // Forward it without reading it or borrowing the previous flag layout.
    unsafe {
        dispatch(
            s,
            Arguments {
                out,
                input,
                context,
                route,
                scale,
                controls: Controls::Settings(settings),
                app,
            },
            available(),
            super::contributions,
        )
    }
}
unsafe fn selected<'a>(
    layout: &locators::SelectedMessage,
    input: *mut c_void,
) -> Option<MessageMenuContext<'a>> {
    if input.is_null() {
        return None;
    }
    // SAFETY: the caller holds the verified native input and its owned live Message
    // before original runs; every offset is independently locator-validated.
    unsafe {
        let input = input.cast::<u8>();
        let message = input
            .add(layout.owner_offset)
            .cast::<*const u8>()
            .read_unaligned();
        if message.is_null() {
            return None;
        }
        let id = input
            .add(layout.input_id_offset)
            .cast::<u64>()
            .read_unaligned();
        if id == 0
            || message
                .add(layout.message_id_offset)
                .cast::<u64>()
                .read_unaligned()
                != id
        {
            return None;
        }
        let channel = message
            .add(layout.channel_id_offset)
            .cast::<u64>()
            .read_unaligned();
        if channel == 0 {
            return None;
        }
        Some(MessageMenuContext {
            message,
            retained: None,
            id,
            channel: Some(channel),
            content_available: crate::message::official_ready(),
            _borrow: PhantomData,
        })
    }
}
unsafe fn dispatch(
    s: &Symbols,
    args: Arguments,
    enabled: bool,
    collect: impl FnOnce(&MessageMenuContext<'_>) -> Vec<Contribution>,
) -> *mut RawMenuVec {
    let contributions = if enabled {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: the borrowed input is inspected synchronously before consumption.
            unsafe { selected(&s.selected, args.input) }.map_or_else(Vec::new, |context| {
                #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
                crate::message_click_diagnostics::selection::menu::observe();
                collect(&context)
            })
        }))
        .unwrap_or_default()
    } else {
        Vec::new()
    };
    // SAFETY: each entry has its own signature. Native original consumes
    // both owned inputs exactly once. No pointer from them escapes.
    let result = unsafe {
        match (&s.original, args.controls) {
            (Builder::Flags(f), Controls::Flags(first, second)) => f(
                args.out,
                args.input,
                args.context,
                args.route,
                args.scale,
                first,
                second,
                args.app,
            ),
            (Builder::Settings(f), Controls::Settings(settings)) => f(
                args.out,
                args.input,
                args.context,
                args.route,
                args.scale,
                settings,
                args.app,
            ),
            _ => std::process::abort(), // impossible for paired prepare/attach
        }
    };
    if result == args.out && !args.out.is_null() && enabled {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: original returned its initialized owned native Vec.
            unsafe { append(s, args.out, contributions) };
        }));
    }
    result
}

static CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: drop_callback as *const c_void,
    size: size_of::<Callback>(),
    align: align_of::<Callback>(),
    call_once: clicked_once as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};
unsafe fn invoke_context(
    data: *const Callback,
    window: *mut c_void,
    context: *mut c_void,
    app_offset: usize,
) {
    if data.is_null() || context.is_null() {
        return;
    }
    // SAFETY: the proven native UI callback supplies a live Context with App* at
    // this validated offset. The model (second callback arg) is deliberately unused.
    let app = unsafe {
        context
            .cast::<u8>()
            .add(app_offset)
            .cast::<*mut c_void>()
            .read_unaligned()
    };
    unsafe { invoke_action(data, window, app) };
}
unsafe fn invoke_action(data: *const Callback, window: *mut c_void, app: *mut c_void) {
    if data.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: Rc owns the payload for this synchronous UI callback.
        unsafe { ((*data).action)(window, app) };
    }));
}
unsafe extern "C" fn clicked(
    data: *const Callback,
    _: *const c_void,
    window: *mut c_void,
    context: *mut c_void,
) {
    let Some(s) = SYMBOLS.get() else { return };
    // SAFETY: native UI derives data from the same Rc/vtable, and retains Context.
    unsafe { invoke_context(data, window, context, s.context_app) };
}
unsafe extern "C" fn clicked_once(
    data: *mut Callback,
    model: *const c_void,
    window: *mut c_void,
    context: *mut c_void,
) {
    // SAFETY: owned FnOnce consumes the payload; native Rc owns allocation free.
    unsafe {
        clicked(data, model, window, context);
        if !data.is_null() {
            drop_callback(data);
        }
    }
}
struct OwnedRc<'a> {
    pair: RcPair,
    drop: RcDrop,
    owned: bool,
    _symbols: PhantomData<&'a Symbols>,
}
impl Drop for OwnedRc<'_> {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: initialized host Rc, not transferred into an initialized item.
            unsafe { (self.drop)(&raw mut self.pair) };
        }
    }
}
struct OwnedItem {
    raw: Item,
    drop: ItemDrop,
    owned: bool,
}
impl OwnedItem {
    fn transfer(&mut self) -> *mut Item {
        self.owned = false;
        &raw mut self.raw
    }
}
impl Drop for OwnedItem {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: complete initialized native item not consumed by another owner.
            unsafe { (self.drop)(&raw mut self.raw) };
        }
    }
}
unsafe fn insert(how: &Insert, out: *mut RawMenuVec, item: &mut OwnedItem, bytes: usize) -> bool {
    match how {
        Insert::Push(push) => {
            // SAFETY: the old native push takes ownership of the complete item.
            unsafe { push(out, item.transfer()) };
        }
        Insert::Grow(grow) => {
            if bytes != 0x220 {
                return false;
            }
            // SAFETY: current native Vec is uniquely owned by the returning
            // menu builder. A full buffer grows without consuming the item.
            let state = unsafe { &mut *out };
            if state.len > state.cap || state.cap > isize::MAX as usize / bytes {
                return false;
            }
            if state.len == state.cap {
                unsafe { grow(state) };
            }
            if state.len >= state.cap
                || state.cap > isize::MAX as usize / bytes
                || state.ptr.is_null()
                || !(state.ptr as usize).is_multiple_of(8)
            {
                return false;
            }
            // SAFETY: host guarantees one spare aligned slot. Copy inactive
            // enum bytes as MaybeUninit, then publish the new length once.
            unsafe {
                let target = state.ptr.cast::<MaybeUninit<u8>>().add(state.len * bytes);
                ptr::copy_nonoverlapping(item.transfer().cast::<MaybeUninit<u8>>(), target, bytes);
            }
            state.len += 1;
        }
    }
    true
}

use crate::pin_dms::submenu;
static PIN_SUBMENU: OnceLock<submenu::Prepared> = OnceLock::new();

pub(crate) fn register_pin_submenu(verified: submenu::Prepared) -> Result<(), String> {
    PIN_SUBMENU
        .set(verified)
        .map_err(|_| "PinDMs submenu already registered".into())
}

/// Called only after the direct or group anchor was verified in this Vec.
/// The child callback owns its factory. Native menu teardown retires its Rc.
unsafe fn append_pin_submenu(
    s: &Symbols,
    out: *mut RawMenuVec,
    factory: impl Fn() -> Vec<Contribution> + 'static,
) -> bool {
    let Some(child) = PIN_SUBMENU.get() else {
        return false;
    };
    if s.item_bytes != 0x220 {
        return false;
    }
    let mut label = OwnedLabel::from_static(s.label_drop, s.static_string_tag, "Pin DMs");
    let mut item = OwnedItem {
        raw: Item::zeroed(),
        drop: s.item_drop,
        owned: false,
    };
    if !unsafe { child.write_parent_fields(item.raw.as_mut_ptr(), factory) } {
        return false;
    }
    unsafe { label.move_to_props(s.props, item.raw.as_mut_ptr().add(submenu::PROPS_OFFSET)) };
    item.owned = true;
    let mut next = OwnedItem {
        raw: Item::zeroed(),
        drop: s.item_drop,
        owned: false,
    };
    let id = b"pin-dms";
    unsafe { (s.with_id)(&raw mut next.raw, item.transfer(), id.as_ptr(), id.len()) };
    next.owned = true;
    unsafe { insert(&s.push, out, &mut next, s.item_bytes) }
}

/// Build an owned native child Vec. Callers must drop the initialized prefix
/// on failure. The empty representation is valid even before the first push.
/// # Safety
/// Require exclusive uninitialized output storage from the verified native
/// presenter or child builder on this client UI thread.
pub(crate) unsafe fn pin_dm_submenu_children(
    out: *mut RawMenuVec,
    children: Vec<Contribution>,
) -> bool {
    unsafe { workspace_items(out, children, true) }
}

/// Construct items for the shared Workspace popup. PinDMs alone needs
/// separators, destructive styling and the post-action profile commit.
/// # Safety
/// The caller owns an initialized empty native menu Vec on this UI thread.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn workspace_popup_children(
    out: *mut RawMenuVec,
    children: Vec<Contribution>,
) -> bool {
    unsafe { workspace_items(out, children, false) }
}

unsafe fn workspace_items(out: *mut RawMenuVec, children: Vec<Contribution>, pins: bool) -> bool {
    if out.is_null() || !out.is_aligned() {
        return false;
    }
    unsafe {
        out.write(RawMenuVec {
            cap: 0,
            ptr: ptr::dangling_mut::<u64>().cast(),
            len: 0,
        })
    };
    let Some(s) = SYMBOLS.get() else { return false };
    if s.item_bytes != 0x220
        || children.is_empty()
        || (pins && (PIN_SUBMENU.get().is_none() || !s.danger_verified))
    {
        return false;
    }
    for child in children {
        if !pins && child.danger {
            return false;
        }
        if pins && matches!(child.id, "pin-dms-target-0" | "pin-dms-category-delete") {
            // The same versioned item destructor treats tag 4 as a unit.
            let mut separator = OwnedItem {
                raw: Item::zeroed(),
                drop: s.item_drop,
                owned: true,
            };
            separator.raw.put(0, 4u64);
            if !unsafe { insert(&s.push, out, &mut separator, s.item_bytes) } {
                return false;
            }
        }
        let before = unsafe { (*out).len };
        unsafe {
            append_with(
                s,
                out,
                vec![child],
                if pins { &PIN_CLICK } else { &CLICK },
                0,
            )
        };
        if unsafe { (*out).len } != before + 1 {
            return false;
        }
    }
    true
}

unsafe fn append(s: &Symbols, out: *mut RawMenuVec, contributions: Vec<Contribution>) {
    unsafe { append_with(s, out, contributions, &CLICK, 0) }
}

// Only the checked private submenu and category popup borrow their action's
// model. The same Rc payload, ownership and FnOnce teardown apply to both.
static PIN_CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: drop_callback as *const c_void,
    size: size_of::<Callback>(),
    align: align_of::<Callback>(),
    call_once: pin_clicked_once as *const c_void,
    call_mut: pin_clicked as *const c_void,
    call: pin_clicked as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn pin_clicked(
    data: *const Callback,
    model: *const c_void,
    window: *mut c_void,
    context: *mut c_void,
) {
    unsafe { clicked(data, model, window, context) };
    if !data.is_null() && !window.is_null() && !context.is_null() {
        // SAFETY: the same verified Action2 update still lends the model and
        // its Context. The action only staged a request using owned data.
        let _ = std::panic::catch_unwind(|| unsafe {
            crate::pin_dms::menu::finish_action(model, window, context.cast())
        });
    }
}

unsafe extern "C" fn pin_clicked_once(
    data: *mut Callback,
    model: *const c_void,
    window: *mut c_void,
    context: *mut c_void,
) {
    unsafe {
        pin_clicked(data, model, window, context);
        if !data.is_null() {
            drop_callback(data);
        }
    }
}

unsafe fn append_with(
    s: &Symbols,
    out: *mut RawMenuVec,
    contributions: Vec<Contribution>,
    click: &'static RcFnVtbl,
    handler_tag: u64,
) {
    // SAFETY: original initialized this Vec; refuse inconsistent bookkeeping before native push.
    let out_state = unsafe { &*out };
    if out_state.len > out_state.cap
        || out_state.cap > isize::MAX as usize / s.item_bytes
        || out_state.ptr.is_null()
        || out_state.ptr as usize % 8 != 0
    {
        return;
    }
    for contribution in contributions {
        let Some(allocation) = gpui::alloc_bytes(8, 16 + size_of::<Callback>()) else {
            continue;
        };
        // SAFETY: host allocation has two counters and one initialized Rust payload.
        unsafe {
            allocation.cast::<usize>().write(1);
            allocation.add(8).cast::<usize>().write(1);
            allocation.add(16).cast::<Callback>().write(Callback {
                action: contribution.action,
            });
        }
        let mut rc = OwnedRc {
            pair: RcPair {
                pointer: allocation,
                vtable: click,
            },
            drop: s.rc_drop,
            owned: true,
            _symbols: PhantomData,
        };
        // All owned labels are temporary/native-owned; this path never invokes
        // the process-lifetime Rust interner. Genuine static labels stay static.
        let mut label = match &contribution.label {
            Label::Static(text) => OwnedLabel::from_static(s.label_drop, s.static_string_tag, text),
            Label::Owned(text) => unsafe { OwnedLabel::new(s.label_new, s.label_drop, text) },
        };
        let mut item = OwnedItem {
            raw: Item::zeroed(),
            drop: s.item_drop,
            owned: false,
        };
        // SAFETY: props_new moves the host label once; scratch bounds were checked.
        unsafe { label.move_to_props(s.props, item.raw.as_mut_ptr().add(s.props_offset)) };
        item.raw.put(0, s.action_tag);
        item.raw.put(s.handler_tag_offset, handler_tag);
        item.raw.put(s.handler_offset, allocation);
        item.raw.put(s.handler_offset + 8, click as *const RcFnVtbl);
        item.owned = true;
        rc.owned = false; // initialized item now owns the Rc.
        let mut next = OwnedItem {
            raw: Item::zeroed(),
            drop: s.item_drop,
            owned: false,
        };
        // SAFETY: both functions consume initialized native Items by move. Guards
        // are disarmed at transfer, never running a second destructor on moved bytes.
        unsafe {
            (s.with_id)(
                &raw mut next.raw,
                item.transfer(),
                contribution.id.as_ptr(),
                contribution.id.len(),
            )
        };
        next.owned = true;
        #[cfg(target_arch = "x86_64")]
        if let Some((layout, checked)) = contribution.check {
            // SAFETY: with_id just returned an owned native Action2. If its
            // default presentation changed, drop the entire uninserted item.
            if contribution.danger
                || !unsafe { layout.apply(next.raw.as_mut_ptr(), s.item_bytes, checked) }
            {
                return;
            }
        }
        if contribution.danger && s.danger_verified {
            // SAFETY: conversation preparation established the shared Action2
            // props projection, tag, setter and size. The item still owns its
            // initialized fields and has not been moved into the native Vec.
            unsafe { conversation::style_danger(next.raw.as_mut_ptr(), s.item_bytes) };
        }
        // SAFETY: the prepared layout and insertion operation were verified together.
        if !unsafe { insert(&s.push, out, &mut next, s.item_bytes) } {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, mem::ManuallyDrop, rc::Rc};
    #[repr(C)]
    struct Message {
        id: u64,
        channel: u64,
        drops: Rc<Cell<usize>>,
    }
    impl Drop for Message {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }
    #[repr(C)]
    struct Input {
        owner: *mut Message,
        id: u64,
        calls: usize,
        forwarded: Option<(usize, usize, u32, u8, u8, usize)>,
    }
    unsafe extern "C" fn original(
        out: *mut RawMenuVec,
        input: *mut c_void,
        context: *mut c_void,
        route: *mut c_void,
        scale: f32,
        first: u8,
        second: u8,
        app: *mut c_void,
    ) -> *mut RawMenuVec {
        // SAFETY: this fake original consumes the one Rust-owned test payload only.
        let input = unsafe { &mut *input.cast::<Input>() };
        input.calls += 1;
        input.forwarded = Some((
            context as usize,
            route as usize,
            scale.to_bits(),
            first,
            second,
            app as usize,
        ));
        unsafe {
            drop(Box::from_raw(input.owner));
        }
        input.owner = ptr::null_mut();
        out
    }
    unsafe extern "C" fn props(out: *mut u8, _: *const LabelSlot, _: u8, _: u8) -> *mut u8 {
        out
    }
    unsafe extern "C" fn with_id(
        out: *mut Item,
        _: *mut Item,
        _: *const u8,
        _: usize,
    ) -> *mut Item {
        out
    }
    unsafe extern "C" fn push(_: *mut RawMenuVec, _: *mut Item) {}
    unsafe extern "C" fn item_drop(_: *mut Item) {}
    unsafe extern "C" fn rc_drop(_: *mut RcPair) {}
    static LABEL_RELEASES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static LABEL_BUILDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    unsafe extern "C" fn label_new(
        out: *mut LabelSlot,
        text: *const u8,
        len: usize,
    ) -> *mut LabelSlot {
        // SAFETY: this fixture borrows the test's UTF8 and returns its own Rust allocation;
        // no native string allocator/constructor is called.
        let copied = unsafe { std::slice::from_raw_parts(text, len) }.to_vec();
        let payload = Box::into_raw(Box::new(copied));
        let raw = out.cast::<u8>();
        unsafe {
            raw.write(0x19);
            raw.add(8).cast::<*mut Vec<u8>>().write(payload);
            raw.add(16).cast::<usize>().write(len);
        }
        LABEL_BUILDS.fetch_add(1, Ordering::Relaxed);
        out
    }
    unsafe extern "C" fn label_drop(label: *mut LabelSlot) {
        let raw = label.cast::<u8>();
        // SAFETY: only the fixture constructor/static constructor supplies these active fields.
        if unsafe { raw.read() } == 0x19 {
            let payload = unsafe { raw.add(8).cast::<*mut Vec<u8>>().read() };
            unsafe {
                drop(Box::from_raw(payload));
            }
            LABEL_RELEASES.fetch_add(1, Ordering::Relaxed);
        }
    }
    unsafe extern "C" fn consuming_props(
        out: *mut u8,
        label: *const LabelSlot,
        _: u8,
        _: u8,
    ) -> *mut u8 {
        // SAFETY: move opaque MaybeUninit storage, never a fully initialized byte view.
        unsafe {
            ptr::copy_nonoverlapping(label, out.add(0x90).cast::<LabelSlot>(), 1);
        }
        out
    }
    #[test]
    fn owned_label_releases_on_rollback_and_transfers_once_into_props() {
        LABEL_RELEASES.store(0, Ordering::Relaxed);
        LABEL_BUILDS.store(0, Ordering::Relaxed);
        let source = String::from("temporary dynamic menu label");
        let label = unsafe { OwnedLabel::new(label_new, label_drop, &source) };
        drop(source);
        let pointer = unsafe {
            label
                .raw
                .0
                .as_ptr()
                .cast::<u8>()
                .add(8)
                .cast::<*const Vec<u8>>()
                .read()
        };
        assert_eq!(
            unsafe { &*pointer }.as_slice(),
            b"temporary dynamic menu label"
        );
        drop(label);
        assert_eq!(LABEL_RELEASES.load(Ordering::Relaxed), 1);
        let mut props = MaybeUninit::<[u8; 0x1e0]>::uninit();
        {
            let mut label = unsafe { OwnedLabel::new(label_new, label_drop, "transferred label") };
            unsafe {
                label.move_to_props(consuming_props, props.as_mut_ptr().cast());
            }
        }
        assert_eq!(LABEL_RELEASES.load(Ordering::Relaxed), 1);
        unsafe {
            label_drop(props.as_mut_ptr().cast::<u8>().add(0x90).cast());
        }
        assert_eq!(LABEL_RELEASES.load(Ordering::Relaxed), 2);
        drop(OwnedLabel::from_static(label_drop, 0x18, "static label"));
        assert_eq!(LABEL_BUILDS.load(Ordering::Relaxed), 2);
        assert_eq!(LABEL_RELEASES.load(Ordering::Relaxed), 2);
    }
    #[test]
    fn selected_ids_are_copied_before_one_exact_typed_original_call() {
        let drops = Rc::new(Cell::new(0));
        let mut input = Input {
            owner: Box::into_raw(Box::new(Message {
                id: 41,
                channel: 43,
                drops: drops.clone(),
            })),
            id: 41,
            calls: 0,
            forwarded: None,
        };
        let mut out = RawMenuVec {
            cap: 0,
            ptr: 8usize as *mut c_void,
            len: 0,
        };
        let s = Symbols {
            original: Builder::Flags(original),
            props,
            with_id,
            push: Insert::Push(push),
            item_drop,
            rc_drop,
            label_new,
            label_drop,
            static_string_tag: 0x18,
            selected: locators::SelectedMessage {
                owner_offset: 0,
                input_id_offset: 8,
                message_id_offset: 0,
                channel_id_offset: 8,
                message_bytes: size_of::<Message>(),
                owner_clone: None,
                message_clone: 0,
                owner_drop: 0,
                message_drop: 0,
                owner_free: 0,
                debug_fields: 0,
                serialized_fields: 0,
            },
            item_bytes: 0x210,
            props_offset: 0x20,
            handler_tag_offset: 8,
            handler_offset: 16,
            action_tag: 2,
            context_app: 0,
            danger_verified: false,
        };
        let args = Arguments {
            out: &raw mut out,
            input: (&raw mut input).cast(),
            context: 11usize as *mut c_void,
            route: 13usize as *mut c_void,
            scale: f32::from_bits(0xc0234567),
            controls: Controls::Flags(0x81, 0xe3),
            app: 17usize as *mut c_void,
        };
        let observed = Cell::new(None);
        let result = unsafe {
            dispatch(&s, args, true, |context| {
                assert_eq!(drops.get(), 0);
                assert!(context.content().is_none());
                observed.set(Some((context.message_id(), context.channel_id())));
                Vec::new()
            })
        };
        assert_eq!(observed.get(), Some((41, Some(43))));
        assert_eq!(result, &raw mut out);
        assert_eq!(input.calls, 1);
        assert_eq!(drops.get(), 1);
        assert_eq!(input.forwarded, Some((11, 13, 0xc0234567, 0x81, 0xe3, 17)));

        unsafe extern "C" fn current(
            out: *mut RawMenuVec,
            input: *mut c_void,
            context: *mut c_void,
            route: *mut c_void,
            scale: f32,
            settings: *mut c_void,
            app: *mut c_void,
        ) -> *mut RawMenuVec {
            // SAFETY: this mock receives a test-owned seven-word recording buffer.
            unsafe {
                *input.cast::<[usize; 6]>() = [
                    context as usize,
                    route as usize,
                    scale.to_bits() as usize,
                    settings as usize,
                    app as usize,
                    out as usize,
                ]
            };
            out
        }
        let mut recorded = [0usize; 6];
        let current_symbols = Symbols {
            original: Builder::Settings(current),
            ..s
        };
        let args = Arguments {
            input: (&raw mut recorded).cast(),
            controls: Controls::Settings(0x1234_5678usize as *mut c_void),
            ..args
        };
        // SAFETY: only the typed mock above runs with valid test storage.
        let result = unsafe { dispatch(&current_symbols, args, false, |_| panic!()) };
        assert_eq!(result, &raw mut out);
        assert_eq!(
            recorded,
            [11, 13, 0xc0234567, 0x1234_5678, 17, &raw mut out as usize]
        );
    }

    #[test]
    fn inline_menu_move_preserves_the_previous_item_and_consumes_only_after_growth() {
        unsafe extern "C" fn grow(v: *mut RawMenuVec) {
            // SAFETY: the fixture has storage for two full aligned items.
            unsafe { (*v).cap = 2 };
        }
        unsafe extern "C" fn unchanged(_: *mut RawMenuVec) {}
        let mut bytes = [0xababababababababu64; 2 * 0x220 / 8 + 1];
        let mut v = RawMenuVec {
            cap: 1,
            len: 1,
            ptr: bytes.as_mut_ptr().cast(),
        };
        let mut item = OwnedItem {
            raw: Item::zeroed(),
            drop: item_drop,
            owned: true,
        };
        item.raw.put(0, 2u64);
        item.raw.put(0x218, 99u64);
        // SAFETY: this is an initialized mock item with no owned payloads.
        unsafe {
            assert!(!insert(
                &Insert::Grow(unchanged),
                &raw mut v,
                &mut item,
                0x220
            ));
            assert!(item.owned);
            assert_eq!(v.len, 1);
            assert!(!insert(&Insert::Grow(grow), &raw mut v, &mut item, 0x210));
            assert!(insert(&Insert::Grow(grow), &raw mut v, &mut item, 0x220));
        }
        assert!(!item.owned);
        assert_eq!((v.len, v.cap), (2, 2));
        assert!(bytes[..0x220 / 8].iter().all(|&b| b == 0xabababababababab));
        assert_eq!(bytes[0x220 / 8], 2);
        assert_eq!(bytes[2 * 0x220 / 8 - 1], 99);
        assert_eq!(bytes[2 * 0x220 / 8], 0xabababababababab);
    }
    #[test]
    fn borrowed_native_context_unwraps_app_and_payload_drops_once() {
        struct Marker(Rc<Cell<usize>>);
        impl Drop for Marker {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let drops = Rc::new(Cell::new(0));
        let marker = Marker(drops.clone());
        let observed = Rc::new(Cell::new(None));
        let action_observed = observed.clone();
        let mut callback = ManuallyDrop::new(Callback {
            action: Box::new(move |window, app| {
                let _ = &marker;
                action_observed.set(Some((window as usize, app as usize)));
            }),
        });
        let mut context = [23usize as *mut c_void, ptr::null_mut()];
        unsafe {
            invoke_context(
                &*callback,
                19usize as *mut c_void,
                context.as_mut_ptr().cast(),
                0,
            )
        };
        assert_eq!(observed.get(), Some((19, 23)));
        assert_eq!(drops.get(), 0);
        unsafe { drop_callback(&raw mut *callback) };
        assert_eq!(drops.get(), 1);
    }
}

