//! Synchronous current-window navigation facts. No render-history cache or retained UI pointers.
use serde::{Deserialize, Serialize};
use crate::{
    native_entities::{
        Downgrade, OwnedStrong, RawContext, RawEntity, StrongDrop, WeakContext, WeakDrop,
    },
    command_runtime::official_locators::{Build, Digest},
    reference_scan::ReferenceScan,
};
use std::{cell::Cell, ffi::c_void, sync::OnceLock};
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
#[path = "workspace_route_diagnostics.rs"]
pub(crate) mod diagnostics;
#[path = "workspace_route_locators.rs"]
mod locators;
#[path = "workspace_route_primary_official.rs"]
mod primary_official;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Place {
    Home,
    Guild(u64),
    Unsupported(u64),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Page {
    Unspecified,
    Channel(u64),
    Unsupported(u64),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Facts {
    /// Native owner identity, not a pointer or a remembered/last-rendered selection.
    pub workspace: [u32; 2],
    pub place: Place,
    /// Authoritative current mode on this Workspace, independent of the underlying Place.
    /// Favorites may retain a Home or Guild place; consumers must inspect this first.
    pub favorites: bool,
    pub page: Page,
    /// Preserve native temporary navigation separately from the primary place/page.
    /// Its other variants are deliberately not reinterpreted as source selection.
    pub overlay_discriminant: Option<u64>,
}
pub struct Workspace<'scope> {
    object: *const u8,
    entity: &'scope RawEntity,
    facts: Facts,
}
impl Workspace<'_> {
    /// Borrowed only for the with_current closure; never retain or mutate this native view.
    pub fn object(&self) -> *const u8 {
        self.object
    }
    pub fn as_raw(&self) -> &RawEntity {
        self.entity
    }
    pub fn facts(&self) -> Facts {
        self.facts
    }
}
pub struct Prepared(locators::Route);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreparedOwner(locators::Owner);

impl PreparedOwner {
    pub(crate) fn entity_operations(&self) -> (usize, usize) {
        (self.0.entity_clone, self.0.entity_drop)
    }
}
static SYMBOLS: OnceLock<locators::Route> = OnceLock::new();
static OWNER: OnceLock<locators::Owner> = OnceLock::new();
static OFFICIAL_PRIMARY: OnceLock<PreparedOfficialPrimary> = OnceLock::new();
#[derive(Clone, Copy)]
struct RenderBorrow {
    object: usize,
    window: usize,
    app: usize,
    context: usize,
    identity: RawEntity,
}
thread_local! { static RENDER:Cell<Option<RenderBorrow>>=const{Cell::new(None)}; }
struct RestoreRender(Option<RenderBorrow>);
impl Drop for RestoreRender {
    fn drop(&mut self) {
        RENDER.set(self.0);
    }
}
/// Borrow only the actual arguments of the validated Workspace::render_overlays hook.
/// # Safety
/// `object`, `window`, and `context` must be that callback's original Workspace/Window/Context
/// arguments for its separately validated legacy or WithFlag ABI, after its original call
/// returns. Context is Context<Workspace>. No pointer is
/// retained beyond run(); nested scopes and Rust unwinding restore the prior scope.
pub unsafe fn during_render<R>(
    object: *mut c_void,
    window: *mut c_void,
    context: *mut c_void,
    run: impl FnOnce() -> R,
) -> R {
    if OWNER.get().is_none() || object.is_null() || window.is_null() || context.is_null() {
        return run();
    }
    let Ok(raw) = bytes(context as usize, size_of::<RawContext>()) else {
        return run();
    };
    // SAFETY: the source-proven Context consists of App8 and initialized retained WeakEntity32.
    // This is a borrowed FFI view with no destructor or ownership transfer.
    let raw = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast::<RawContext>()) };
    let app = raw.app as usize;
    let identity = raw.weak;
    if app == 0 || identity.lo == 0 {
        return run();
    }
    let previous = RENDER.replace(Some(RenderBorrow {
        object: object as usize,
        window: window as usize,
        app,
        context: context as usize,
        identity,
    }));
    let _restore = RestoreRender(previous);
    run()
}
pub fn prepare_scanned(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    locators::locate_scanned(scan).map(Prepared)
}
pub(crate) fn prepare_owner_scanned(scan: &ReferenceScan<'_, '_>) -> Result<PreparedOwner, String> {
    locators::owner_scanned(scan).map(PreparedOwner)
}

crate::fn_ptr_addr!(Downgrade, downgrade_addr);
crate::fn_ptr_addr!(WeakDrop, weak_drop_addr);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreparedOfficialPrimary {
    route: primary_official::Primary,
    #[serde(with = "downgrade_addr")]
    downgrade: Downgrade,
    #[serde(with = "weak_drop_addr")]
    weak_drop: WeakDrop,
    weak_pointer: usize,
}

pub(crate) fn prepare_official_primary(
    scan: &ReferenceScan<'_, '_>,
    owner: &PreparedOwner,
    entity: &crate::settings_entity_locators::Metadata,
) -> Result<PreparedOfficialPrimary, String> {
    if entity.entity_size != size_of::<RawEntity>()
        || entity.context_size != size_of::<RawContext>()
        || entity.strong_drop != owner.0.entity_drop
        || entity.weak_pointer_offset != std::mem::offset_of!(RawEntity, rest)
    {
        return Err("Official Workspace Context owner layout changed".into());
    }
    Ok(PreparedOfficialPrimary {
        route: primary_official::prepare(scan)?,
        // SAFETY: the generic native downgrade copies the complete entity identity and
        // retains the associated weak map. The prepared drop releases that same slot.
        downgrade: unsafe { std::mem::transmute::<usize, Downgrade>(entity.downgrade) },
        weak_drop: unsafe { std::mem::transmute::<usize, WeakDrop>(entity.weak_drop) },
        weak_pointer: entity.weak_pointer_offset,
    })
}

pub(crate) fn publish_official_primary(prepared: PreparedOfficialPrimary) -> Result<(), String> {
    OFFICIAL_PRIMARY
        .set(prepared)
        .map_err(|_| "Official Workspace primary provider already published".into())
}
/// Publish only current-window/active-Workspace ownership, without claiming native route facts.
pub(crate) fn publish_owner(prepared: PreparedOwner) -> Result<(), String> {
    if let Some(existing) = OWNER.get() {
        return if existing == &prepared.0 {
            Ok(())
        } else {
            Err("current Workspace owner metadata disagrees with publication".into())
        };
    }
    OWNER
        .set(prepared.0)
        .map_err(|_| "current Workspace owner already published".into())
}
/// Publish only owned immutable addresses after the shared image index is dropped.
pub fn publish(prepared: Prepared) -> Result<(), String> {
    publish_owner(PreparedOwner(prepared.0.owner))?;
    SYMBOLS
        .set(prepared.0)
        .map_err(|_| "current Workspace service already published".into())
}
pub fn available() -> bool {
    SYMBOLS.get().is_some()
}
/// Independently located typed readers must agree with this service before reusing its ABI.
pub(crate) fn entity_abi_matches(app_map: usize, lookup: usize, type_method: usize) -> bool {
    OWNER.get().is_some_and(|s| {
        s.app_map == app_map && s.entity_read == lookup && s.type_method == type_method
    })
}
type WindowApp = unsafe extern "C" fn(*mut RawEntity, *const c_void, *mut c_void) -> *mut RawEntity;
type CloneEntity = unsafe extern "C" fn(*mut RawEntity, *const RawEntity) -> *mut RawEntity;
type NativeType = unsafe extern "C" fn(*mut [u64; 2], *const c_void) -> *mut [u64; 2];
fn bytes(at: usize, len: usize) -> Result<Vec<u8>, String> {
    phoenix_hook::x86::read_memory(at, len)
        .filter(|v| v.len() == len)
        .ok_or_else(|| "current Workspace native value is unavailable".into())
}
fn word(at: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(bytes(at, 8)?.try_into().unwrap()))
}
fn offset(at: usize, delta: usize) -> Result<usize, String> {
    at.checked_add(delta)
        .ok_or_else(|| "current Workspace address overflow".into())
}

// Rust's native tuple return uses RAX/RDX; Win64 C would return a two-word struct indirectly.
// This bridge only copies that borrowed result. It owns no Entity and retains no UI pointer.
std::arch::global_asm!(
    ".text",
    ".globl embercord_workspace_read_pair",
    ".seh_proc embercord_workspace_read_pair",
    "embercord_workspace_read_pair:",
    "push rsi",
    ".seh_pushreg rsi",
    "sub rsp,32",
    ".seh_stackalloc 32",
    ".seh_endprologue",
    "mov rsi,rcx",
    "mov rax,rdx",
    "mov rcx,r8",
    "mov edx,[r9]",
    "mov r8d,[r9+4]",
    "call rax",
    "mov [rsi],rax",
    "mov [rsi+8],rdx",
    "add rsp,32",
    "pop rsi",
    "ret",
    ".seh_endproc",
);
unsafe extern "C" {
    fn embercord_workspace_read_pair(
        out: *mut [usize; 2],
        target: usize,
        map: usize,
        id: *const RawEntity,
    );
}
/// Read only while the callback's exclusive live App remains valid. No returned borrow escapes.
unsafe fn typed_pointer(
    s: &locators::Owner,
    entity: &RawEntity,
    app: usize,
    expected: [u64; 2],
) -> Result<usize, String> {
    let map = offset(app, s.app_map)?;
    if word(offset(map, s.map_busy)?)? != 0 {
        return Err("current Workspace Entity map is already borrowed".into());
    }
    let mut pair = [0usize; 2];
    // SAFETY: preflight proves the native three-argument map lookup, two-register return and
    // discriminator/generation checks. The owner guard outlives the copied scalar facts.
    unsafe { embercord_workspace_read_pair(&raw mut pair, s.entity_read, map, entity) };
    if pair[0] == 0 || pair[1] == 0 {
        return Err("current Workspace owner is temporarily unavailable".into());
    }
    let method = word(offset(pair[1], s.type_method)?)? as usize;
    if method == 0 {
        return Err("current Workspace native TypeId is unavailable".into());
    }
    let mut actual = [0u64; 2];
    // SAFETY: this exact native vtable method/indirect TypeId ABI is shared by both validated
    // typed readers; it receives the borrowed native object and initializes sixteen bytes.
    unsafe {
        std::mem::transmute::<usize, NativeType>(method)(&raw mut actual, pair[0] as *const c_void)
    };
    if actual != expected {
        return Err("current Workspace owner has an unsupported native type".into());
    }
    Ok(pair[0])
}
/// Synchronous read scope for an independently retained native Entity. The supplied owner
/// stays alive until the closure returns, including on errors/unwind. This reuses the current
/// Workspace service's validated map/generation/actual-TypeId ABI and never calls a native
/// panic-capable typed reader.
/// # Safety
/// Same native UI-thread/live-App/exclusive-map requirements as with_current(). The Entity
/// must belong to that App's owner map. The closure may copy scalars or retain child Entities
/// with a validated pair, but must not return/retain the object/App pointer or mutate native
/// state. `expected` must come from a positive immutable-image typed-reader proof.
pub(crate) unsafe fn with_typed_entity<R>(
    owner: &OwnedStrong,
    app: *mut c_void,
    expected: [u64; 2],
    project: impl FnOnce(*const u8, &RawEntity) -> Result<R, String>,
) -> Result<R, String> {
    let s = OWNER
        .get()
        .ok_or("current Workspace owner service is unavailable")?;
    let raw = owner.as_raw();
    if app.is_null() || raw.lo == 0 || raw.rest[0] == 0 || raw.rest[1..] != expected {
        return Err("typed Entity identity/type is unsupported".into());
    }
    let pointer = unsafe { typed_pointer(s, raw, app as usize, expected) }?;
    project(pointer as *const u8, raw)
}

/// Copy the two source-proved editor flags from a live render owner's retained RichText entity.
/// # Safety
/// The entity comes from that current typed ChatPane's initialized main editor field, which
/// owns it for this entire UI-thread read. `fields` must come from the matching native profile.
pub(crate) unsafe fn composer_blocked(
    entity: &RawEntity,
    app: *mut c_void,
    model_type: [u64; 2],
    fields: [usize; 2],
) -> Option<bool> {
    if entity.lo == 0 || entity.rest[1..] != model_type || app.is_null() {
        return None;
    }
    let owner = OWNER.get()?;
    let pointer = unsafe { typed_pointer(owner, entity, app as usize, model_type) }.ok()?;
    let first = bytes(pointer.checked_add(fields[0])?, 1).ok()?[0];
    let second = bytes(pointer.checked_add(fields[1])?, 1).ok()?[0];
    (first <= 1 && second <= 1).then_some(first != 0 || second != 0)
}
/// # Safety
/// Must be called synchronously on the native UI thread with its current live Window/App.
/// Neither pointer is retained; native owners are released before this function returns.
/// No Embercord mutex or native Entity-map mutable borrow may be held by the caller.
pub unsafe fn current(window: *mut c_void, app: *mut c_void) -> Result<Facts, String> {
    unsafe { with_current(window, app, |workspace| Ok(workspace.facts())) }
}
// Shared authoritative owner traversal. Both health and route projection use one native lookup
// and the same paired strong guards; no owner or object borrow is cached between render calls.
unsafe fn active_workspace_owner(
    s: &locators::Owner,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<OwnedStrong, String> {
    if window.is_null() || app.is_null() {
        return Err("current Workspace needs live UI context".into());
    }
    let handle = offset(window as usize, s.window_handle)?;
    // Validate readability before forwarding the borrowed live handle to its original native
    // per-window map. This is not the foreground window or a saved render-time observation.
    let _ = bytes(handle, 40)?;
    let entity_drop = unsafe { std::mem::transmute::<usize, StrongDrop>(s.entity_drop) };
    let mut raw = RawEntity::default();
    unsafe {
        std::mem::transmute::<usize, WindowApp>(s.window_app)(
            &raw mut raw,
            handle as *const c_void,
            app,
        )
    };
    let owner = unsafe { OwnedStrong::from_raw(raw, entity_drop) }
        .ok_or("current window has no DiscordApp owner")?;
    let app_ptr = unsafe { typed_pointer(s, owner.as_raw(), app as usize, s.app_type) }?;
    let variant = word(offset(app_ptr, s.active_tag)?)?;
    if variant != s.workspace_variant {
        return Err(format!(
            "current window has unsupported application state {variant}"
        ));
    }
    let raw = bytes(offset(app_ptr, s.workspace_entity)?, size_of::<RawEntity>())?;
    let borrowed = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast::<RawEntity>()) };
    if borrowed.lo == 0 || borrowed.rest[1..] != s.workspace_type {
        return Err("current window has no supported active Workspace".into());
    }
    let mut retained = RawEntity::default();
    unsafe {
        std::mem::transmute::<usize, CloneEntity>(s.entity_clone)(&raw mut retained, &borrowed)
    };
    let workspace = unsafe { OwnedStrong::from_raw(retained, entity_drop) }
        .ok_or("current Workspace owner expired")?;
    // Release the parent owner before the next native map call, matching native scoped reads.
    drop(owner);
    Ok(workspace)
}
/// Check a caller's live Workspace Context while its object is already
/// leased for a native update. Looking up that object again would conflict
/// with the update. Only the parent DiscordApp and retained identity are
/// needed. Neither the parent nor its child is borrowed after return.
///
/// # Safety
/// The stock UI callback must lend its original Window and typed Workspace
/// Context together, outside any entity-map operation or Store read.
pub(crate) unsafe fn is_active_workspace_context(
    window: *mut c_void,
    context: *mut RawContext,
) -> bool {
    let (Some(s), Some(context)) = (OWNER.get(), unsafe { context.as_ref() }) else {
        return false;
    };
    unsafe { active_workspace_owner(s, window, context.app) }
        .is_ok_and(|owner| *owner.as_raw() == context.weak)
}

fn render_matches(render: RenderBorrow, window: usize, app: usize, owner: &RawEntity) -> bool {
    render.object != 0 && render.window == window && render.app == app && render.identity == *owner
}

/// Verify only after the exact original native Workspace overlay renderer returned its sret.
/// The caller must establish that result/out contract before entering during_render(). This
/// matches the complete retained Context identity against this Window's authoritative active
/// Workspace, without claiming native Place/page/Favorites facts or retaining borrowed UI data.
/// # Safety
/// Same UI-thread/live Window/App requirements as current(), inside the actual overlay scope.
pub(crate) unsafe fn verify_current_render_owner(
    window: *mut c_void,
    app: *mut c_void,
) -> Result<(), String> {
    let s = OWNER
        .get()
        .ok_or("current Workspace owner service is unavailable")?;
    let render = RENDER
        .get()
        .ok_or("current Workspace render scope is unavailable")?;
    if render.window != window as usize || render.app != app as usize {
        return Err("current Workspace render Window/App differ".into());
    }
    // SAFETY: this exact scope lends live Window/App; the guard retains current Workspace below.
    let workspace = unsafe { active_workspace_owner(s, window, app) }?;
    if !render_matches(render, window as usize, app as usize, workspace.as_raw()) {
        return Err(
            "current Workspace render Context owner differs from active Window owner".into(),
        );
    }
    Ok(())
}

/// Notify exactly the mounted Workspace after an input event has changed an overlay.
/// A Windows paint alone can present the previous cached view indefinitely.
///
/// # Safety
/// Caller has the live input Window and exclusive App, outside render, with no
/// Store or map lease. The callback must be the validated generic Context::notify.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn notify_workspace(
    window: *mut c_void,
    app: *mut c_void,
    expected: [u32; 2],
    notify: unsafe extern "C" fn(*mut RawContext),
) -> Option<()> {
    if RENDER.get().is_some() {
        return None;
    }
    let primary = OFFICIAL_PRIMARY.get()?;
    // SAFETY: resolve the current owner from this dispatch, never from a saved pointer.
    let workspace = unsafe { active_workspace_owner(OWNER.get()?, window, app) }.ok()?;
    let owner = workspace.as_raw();
    if [owner.lo, owner.hi] != expected {
        return None;
    }
    // SAFETY: the retained owner and its checked downgrade/drop pair outlive the call.
    let mut context = unsafe {
        WeakContext::new(owner, app, primary.downgrade, primary.weak_drop, primary.weak_pointer)
    }?;
    if context.entity() != owner {
        return None;
    }
    // SAFETY: no entity object was borrowed. Only queue a change on the live App.
    unsafe { notify(context.as_mut_ptr()) };
    Some(())
}

/// Resolve the current logged-in workspace without assuming a selected conversation.
/// Used by server-rail actions that also exist on Friends and the home screen.
///
/// # Safety
/// The live UI callback must lend its current Window and App outside any entity-map
/// or Store borrow. Only synchronous projections may use this Context.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn with_account_workspace<R>(
    window: *mut c_void,
    app: *mut c_void,
    project: impl FnOnce([u32; 2], *mut RawContext) -> Option<R>,
) -> Option<R> {
    let primary = OFFICIAL_PRIMARY.get()?;
    // SAFETY: this retains the active Workspace without borrowing its entity object.
    let workspace = unsafe { active_workspace_owner(OWNER.get()?, window, app) }.ok()?;
    let owner = workspace.as_raw();
    let mut context = unsafe {
        WeakContext::new(owner, app, primary.downgrade, primary.weak_drop, primary.weak_pointer)
    }?;
    if context.entity() != owner {
        return None;
    }
    project([owner.lo, owner.hi], context.as_mut_ptr())
}

/// Borrow the original current overlay Context; a composer or another window cannot substitute.
/// # Safety
/// Only from the original Workspace overlay's synchronous UI callback. The projection must
/// release everything it takes from this scope before returning and never update this Workspace.
pub(crate) unsafe fn with_current_render_context<R>(
    window: *mut c_void,
    app: *mut c_void,
    project: impl FnOnce(*mut RawContext) -> Result<R, String>,
) -> Result<R, String> {
    unsafe { verify_current_render_owner(window, app) }?;
    let render = RENDER
        .get()
        .ok_or("Current Workspace render scope is unavailable")?;
    project(render.context as *mut RawContext)
}

#[derive(Clone, Copy)]
pub(crate) struct OfficialSelection {
    pub workspace: [u32; 2],
    pub channel: Option<u64>,
    pub guild: Option<u64>,
}

/// Read the primary selection while a native action already leases its model.
/// Looking that model up again through the App would conflict with the lease.
/// # Safety
/// The typed native update lends its paired model, Window and Context on the
/// UI thread. The caller has verified the full active identity with
/// is_active_workspace_context on this dispatch.
pub(crate) unsafe fn action_selection(
    model: *const c_void,
    context: *mut RawContext,
) -> Option<OfficialSelection> {
    if model.is_null() {
        return None;
    }
    let owner = unsafe { (*context).weak };
    let primary = OFFICIAL_PRIMARY.get()?;
    let route = unsafe { primary.route.selected(model.cast(), context) }.ok()?;
    Some(OfficialSelection {
        workspace: [owner.lo, owner.hi],
        channel: route.channel,
        guild: route.guild,
    })
}

/// Resolve the current verified primary route synchronously, including independent
/// command/About callbacks that are outside Workspace rendering.
/// # Safety
/// Current live UI-thread Window/exclusive App. No entity-map or native Store mutation lease.
pub(crate) unsafe fn official_selection(
    window: *mut c_void,
    app: *mut c_void,
) -> Result<OfficialSelection, String> {
    unsafe { with_official_context(window, app, |selection, _| Ok(selection)) }
}

/// # Safety
/// Same live UI and owner requirements as official_selection. Read-only projections
/// must release every native lease before returning.
pub(crate) unsafe fn with_official_context<R>(
    window: *mut c_void,
    app: *mut c_void,
    project: impl FnOnce(OfficialSelection, *mut RawContext) -> Result<R, String>,
) -> Result<R, String> {
    let primary = OFFICIAL_PRIMARY
        .get()
        .ok_or("Official Workspace primary navigation is unavailable")?;
    let s = OWNER
        .get()
        .ok_or("Current Workspace owner is unavailable")?;
    let workspace = unsafe { active_workspace_owner(s, window, app) }?;
    let owner = workspace.as_raw();
    let selection = |route: primary_official::Selected| OfficialSelection {
        workspace: [owner.lo, owner.hi],
        channel: route.channel,
        guild: route.guild,
    };
    if let Some(render) = RENDER
        .get()
        .filter(|&r| render_matches(r, window as usize, app as usize, owner))
    {
        let context = render.context as *mut RawContext;
        let route = unsafe { primary.route.selected(render.object as *const u8, context) }?;
        return project(selection(route), context);
    }
    let object = unsafe { typed_pointer(s, owner, app as usize, s.workspace_type) }?;
    let mut context = unsafe {
        WeakContext::new(
            owner,
            app,
            primary.downgrade,
            primary.weak_drop,
            primary.weak_pointer,
        )
    }
    .ok_or("Current Workspace Context is unavailable")?;
    if context.entity() != owner {
        return Err("Current Workspace Context owner changed".into());
    }
    let context = context.as_mut_ptr();
    let route = unsafe { primary.route.selected(object as *const u8, context) }?;
    project(selection(route), context)
}

/// A retained current-window Workspace borrow without any Place/Page/Favorites projection.
/// It deliberately cannot be converted into `Workspace`, whose Facts require the full route.
pub(crate) struct OwnerWorkspace<'scope> {
    object: *const u8,
    entity: &'scope RawEntity,
}
impl OwnerWorkspace<'_> {
    /// Opaque borrowed storage. Reading requires an independently validated current profile.
    pub(crate) fn object(&self) -> *const u8 {
        self.object
    }
    pub(crate) fn as_raw(&self) -> &RawEntity {
        self.entity
    }
}

/// Read only the independently proved current-window owner, even when full route facts are
/// unavailable. The owner remains retained through the higher-ranked callback and unwinding.
/// # Safety
/// UI thread with the original live Window/exclusive App. The callback may copy independently
/// proved initialized scalar fields only; it must not retain object/App pointers or references,
/// invoke native/GPUI code, acquire a Store lease, mutate navigation or execute an action.
pub(crate) unsafe fn with_current_owner<R>(
    window: *mut c_void,
    app: *mut c_void,
    project: impl for<'scope> FnOnce(OwnerWorkspace<'scope>) -> Result<R, String>,
) -> Result<R, String> {
    let s = OWNER
        .get()
        .ok_or("current Workspace owner service is unavailable")?;
    // Both native owner lookups finish before the callback receives its opaque read scope.
    let workspace = unsafe { active_workspace_owner(s, window, app) }?;
    let pointer = unsafe { typed_pointer(s, workspace.as_raw(), app as usize, s.workspace_type) }?;
    project(OwnerWorkspace {
        object: pointer as *const u8,
        entity: workspace.as_raw(),
    })
}

/// Retain a typed child proven by a scalar projection of the current Workspace.
/// The Workspace owns the borrowed slot throughout the projection and native clone.
/// # Safety
/// Same live UI-thread/Window/App requirements as `with_current_owner`. The projection
/// may return only the initialized Entity from a slot owned by this Workspace.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn retain_current_child<T>(
    window: *mut c_void,
    app: *mut c_void,
    expected: [u64; 2],
    project: impl FnOnce(*const u8) -> Result<Option<(RawEntity, T)>, String>,
) -> Result<Option<(OwnedStrong, T)>, String> {
    let s = OWNER
        .get()
        .ok_or("Current Workspace owner is unavailable")?;
    let workspace = unsafe { active_workspace_owner(s, window, app) }?;
    let owner = workspace.as_raw();
    let object = unsafe { typed_pointer(s, owner, app as usize, s.workspace_type) }?;
    let Some((child, context)) = project(object as *const u8)? else {
        return Ok(None);
    };
    if child.lo == 0 || child.rest[0] != owner.rest[0] || child.rest[1..] != expected {
        return Err("Workspace child has an unsupported owner or type".into());
    }
    let mut retained = RawEntity::default();
    unsafe { std::mem::transmute::<usize, CloneEntity>(s.entity_clone)(&raw mut retained, &child) };
    let retained = unsafe {
        OwnedStrong::from_raw(
            retained,
            std::mem::transmute::<usize, StrongDrop>(s.entity_drop),
        )
    }
    .ok_or("Workspace child expired")?;
    if retained.as_raw() != &child {
        return Err("Workspace child identity changed".into());
    }
    Ok(Some((retained, context)))
}

/// Exact compact PanesModel constructor and its pinned calls, indexed by [`Build`].
const PRIMARY_CONSTRUCTOR: Digest = [
    "b7ef0fe3d608dbcfb743f6d3d7da1e84590a39d3b725bdd65074bcdf218456d6",
    "29845bffe53e73483b996989c0425f84f16b524743dfda388d3f45a4a8630349",
];
const PRIMARY_ENTITY: Digest = [
    "6c4012166baf7a1125a6efe80b62a119f6b7932112f7da1c8542d3139acccebf",
    "f91b10886fa00f8c7a61cf1214694cd50119d6f2dcf105910a2454de50c489a7",
];
const PRIMARY_WRAP: Digest = [
    "d0284912aea16230269f34cf94d03612e1b74bf6633f23a20c2399432a007fde",
    "cabee2586d71d90b9ba78b014d755f2a997ebb0d81db1fc90399a18b67098797",
];
const PRIMARY_TAIL: Digest = [
    "43fd1f866bdd6405f117da3c65c40cbca7cabb9a8a8667b4ccfe289094a280ce",
    "43fd1f866bdd6405f117da3c65c40cbca7cabb9a8a8667b4ccfe289094a280ce",
];

/// A checked primary PanesModel slot. It carries no native owner and reads only while
/// the active Workspace is retained by the existing current-window owner traversal.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OfficialPrimaryPane {
    model_pointer: usize,
    model_table: usize,
    panes_table: usize,
    primary_table: usize,
}

impl OfficialPrimaryPane {
    pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Self, String> {
        use phoenix_hook::x86;
        let model = crate::selected_channel_official_locators::locate_scanned(scan)?;
        fn checked_body(
            scan: &ReferenceScan<'_, '_>,
            entry: usize,
            digest: &str,
        ) -> Option<Vec<x86::Line>> {
            let (start, end) = scan.function_bounds(entry)?;
            let size = end.checked_sub(start)?;
            if start != entry || size > 0x200 || !scan.is_code(start) {
                return None;
            }
            let bytes = scan.read(start, size)?;
            (embercord_core::install::sha256(bytes) == digest)
                .then(|| x86::disasm(bytes, start, usize::MAX))
        }
        let error = "Official Workspace primary pane ownership changed";
        if model.model_bytes != 0xd0 || model.model_alignment != 8 {
            return Err(error.into());
        }
        // The current factory constructs an Entity32 first, wraps it in an
        // Arc48 and places the matching erased vtable inline in the PanesModel.
        // Verify the actual producer and both moves before borrowing Arc+10h.
        // The constructor body selects the signed build. Every call it makes must match
        // that same build; 2.0.102170 only relocated the embedded addresses.
        if let Some((build, constructor)) = Build::ALL.into_iter().find_map(|build| {
            crate::native_layout_read::checked_body(
                scan,
                model.model_constructor,
                0x247,
                PRIMARY_CONSTRUCTOR[build as usize],
            )
            .map(|constructor| (build, constructor))
        }) {
            use crate::native_layout_read::pinned_call;
            let make = |offset, extent, hash: Digest| {
                pinned_call(scan, model.model_constructor, offset, extent, hash[build as usize])
                    .ok_or(error)
            };
            make(0x4c, 0x2b7, PRIMARY_ENTITY)?;
            make(0x54, 0x76, PRIMARY_WRAP)?;
            make(0x92, 0x249, PRIMARY_TAIL)?;
            let primary_table = constructor
                .windows(4)
                .find_map(|w| {
                    (w[0].text == "lea rdx,[rbp-60h]"
                        && w[1].text == "mov [rdx],rax"
                        && w[2].text.starts_with("lea rax,[")
                        && w[3].text == "mov [rdx+8],rax")
                        .then_some(w[2].target)
                        .flatten()
                })
                .ok_or(error)?;
            let drop = scan.read_usize(primary_table).ok_or(error)?;
            let base = scan.pdata.ok_or(error)?.0;
            if scan.read_usize(primary_table + 8) != Some(size_of::<RawEntity>())
                || scan.read_usize(primary_table + 16) != Some(align_of::<RawEntity>())
                || drop != base + 0x752e0
                || scan.read(drop, 5) != Some(&[0xe9, 0x56, 0x24, 0xf9, 0xff])
            {
                return Err(error.into());
            }
            return Ok(Self {
                model_pointer: model.workspace_model_data,
                model_table: model.workspace_model_vtable,
                panes_table: model.model_vtable,
                primary_table,
            });
        }
        let constructor = checked_body(
            scan,
            model.model_constructor,
            "2a2bc1c3aa49959c1ba5f404978ec27de06a7994be38d8778b706c19605fc069",
        )
        .ok_or(error)?;
        // The native constructor wraps its primary factory's retained Entity, then copies the
        // returned Arc/table to the first two words of the concrete PanesModel.
        let index = constructor
            .windows(4)
            .position(|code| {
                code[0].text.starts_with("call ")
                    && code[1].text == "lea r8,[rbp-60h]"
                    && code[2].text == "mov [r8],rax"
                    && code[3].text == "mov [r8+8],rdx"
            })
            .ok_or(error)?;
        let wrapper = checked_body(
            scan,
            constructor[index].target.ok_or(error)?,
            "101ce1c24660edeffe74bae6f3b08d2c42193532a8b3b504333fbfcbf188024f",
        )
        .ok_or(error)?;
        let allocator = wrapper
            .iter()
            .find(|line| line.text.starts_with("call "))
            .and_then(|line| line.target)
            .ok_or(error)?;
        checked_body(
            scan,
            allocator,
            "6982db80c66a4bf2d80d7bf3c606cc78203cba4649763575f896f0ad451d0ce2",
        )
        .ok_or(error)?;
        let primary_table = wrapper
            .iter()
            .find(|line| line.text.starts_with("lea rdx,["))
            .and_then(|line| line.target)
            .ok_or(error)?;
        if scan.read_usize(primary_table + 8) != Some(size_of::<RawEntity>())
            || scan.read_usize(primary_table + 16) != Some(align_of::<RawEntity>())
        {
            return Err(error.into());
        }
        Ok(Self {
            model_pointer: model.workspace_model_data,
            model_table: model.workspace_model_vtable,
            panes_table: model.model_vtable,
            primary_table,
        })
    }

    fn entity(&self, workspace: usize) -> Result<RawEntity, String> {
        let changed = "Official Workspace primary pane is unavailable";
        if word(offset(workspace, self.model_table)?)? as usize != self.panes_table {
            return Err(changed.into());
        }
        let panes = word(offset(workspace, self.model_pointer)?)? as usize;
        if panes == 0 || word(offset(panes, 8)?)? as usize != self.primary_table {
            return Err(changed.into());
        }
        let arc = word(panes)? as usize;
        if arc == 0 {
            return Err(changed.into());
        }
        let entity = offset(arc, 0x10)?;
        if bytes(entity, 4)? == [0; 4] {
            return Err(changed.into());
        }
        let raw = bytes(entity, size_of::<RawEntity>())?;
        // The exact primary factory stores a complete Entity in this Arc payload.
        Ok(unsafe { std::ptr::read_unaligned(raw.as_ptr().cast::<RawEntity>()) })
    }

    /// Project the primary identity while the Workspace itself is being rendered.
    /// Reading the same object via the entity map would require a second lease.
    /// # Safety
    /// Only during the original Workspace overlay, with its live Window/App.
    pub(crate) unsafe fn primary_in_render(
        &self,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Option<RawEntity> {
        unsafe { verify_current_render_owner(window, app) }.ok()?;
        self.entity(RENDER.get()?.object).ok()
    }

    /// # Safety
    /// The original typed ChatPane render lends live Window/App and its own initialized
    /// entity identity on the UI thread. The actor is borrowed only for this comparison.
    pub(crate) unsafe fn matches(
        &self,
        window: *mut c_void,
        app: *mut c_void,
        actor: &RawEntity,
    ) -> bool {
        unsafe {
            with_current_owner(window, app, |workspace| {
                self.entity(workspace.object() as usize)
                    .map(|primary| primary == *actor)
            })
        }
        .unwrap_or(false)
    }

    /// Compare a slot and generation in the currently authenticated Workspace.
    /// # Safety
    /// Only inside a synchronous UI input callback, outside any entity lease.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) unsafe fn matches_primary_key(
        &self,
        window: *mut c_void,
        app: *mut c_void,
        expected: [u32; 2],
    ) -> bool {
        unsafe {
            with_current_owner(window, app, |workspace| {
                let primary = self.entity(workspace.object() as usize)?;
                let owner = workspace.as_raw();
                Ok(primary.rest[0] == owner.rest[0] && [primary.lo, primary.hi] == expected)
            })
        }
        .unwrap_or(false)
    }

    /// Obtain one independent primary owner while the Workspace still retains its PanesModel.
    /// # Safety
    /// Use the original live Window/exclusive App on the UI thread, outside any entity lease.
    pub(crate) unsafe fn retain_current(
        &self,
        window: *mut c_void,
        app: *mut c_void,
        selection: OfficialSelection,
        pane_type: [u64; 2],
    ) -> Result<OwnedStrong, String> {
        let s = OWNER
            .get()
            .ok_or("Current Workspace owner is unavailable")?;
        let workspace = unsafe { active_workspace_owner(s, window, app) }?;
        let owner = workspace.as_raw();
        if [owner.lo, owner.hi] != selection.workspace {
            return Err("The official Workspace changed".into());
        }
        let view = unsafe { typed_pointer(s, owner, app as usize, s.workspace_type) }?;
        let pane = self.entity(view)?;
        if pane.rest[0] != owner.rest[0] || pane.rest[1..] != pane_type {
            return Err("Current primary pane has an unsupported owner or type".into());
        }
        let mut retained = RawEntity::default();
        // This is the generic strong clone/drop pair already used for the retained Workspace.
        unsafe {
            std::mem::transmute::<usize, CloneEntity>(s.entity_clone)(&raw mut retained, &pane)
        };
        let retained = unsafe {
            OwnedStrong::from_raw(
                retained,
                std::mem::transmute::<usize, StrongDrop>(s.entity_drop),
            )
        }
        .ok_or("Current primary ChatPane expired")?;
        if retained.as_raw() != &pane {
            return Err("Current primary ChatPane identity changed".into());
        }
        Ok(retained)
    }
}

/// Read an authoritative current Workspace inside one native owner scope.
/// # Safety
/// Same live UI-thread requirements as current(). The closure may copy scalar facts or retain
/// child Entities using their validated clone/drop pair, but cannot retain any view/App pointer,
/// mutate Workspace, or invoke an action until this owner scope has ended.
pub unsafe fn with_current<R>(
    window: *mut c_void,
    app: *mut c_void,
    project: impl for<'scope> FnOnce(Workspace<'scope>) -> Result<R, String>,
) -> Result<R, String> {
    let s = SYMBOLS
        .get()
        .ok_or("current Workspace route facts are unavailable")?;
    // SAFETY: caller supplies exclusive live Window/App; this guard bounds all later projections.
    let workspace = unsafe { active_workspace_owner(&s.owner, window, app) }?;
    let scoped = RENDER
        .get()
        .filter(|&r| render_matches(r, window as usize, app as usize, workspace.as_raw()));
    // The original overlay ABI independently proves its live object type. The scope is
    // usable only if the native current-window owner lookup identifies this same Entity.
    // A different/popout/old Workspace never becomes a substitute for current selection.
    let ptr = if let Some(render) = scoped {
        render.object
    } else {
        unsafe { typed_pointer(s, workspace.as_raw(), app as usize, s.workspace_type) }?
    };
    let favorites = match bytes(offset(ptr, s.favorites_flag)?, 1)?[0] {
        0 => false,
        1 => true,
        _ => return Err("current Workspace Favorites mode is invalid".into()),
    };
    let place = match word(ptr)? {
        0 => Place::Home,
        1 => {
            let id = word(offset(ptr, 8)?)?;
            if id == 0 {
                return Err("current Workspace guild is invalid".into());
            }
            Place::Guild(id)
        }
        other => Place::Unsupported(other),
    };
    let page = match word(offset(ptr, s.page_tag)?)? {
        0 => Page::Unspecified,
        1 => {
            let id = word(offset(ptr, s.page_id)?)?;
            if id == 0 {
                return Err("current Workspace channel is invalid".into());
            }
            Page::Channel(id)
        }
        other => Page::Unsupported(other),
    };
    let overlay = word(offset(ptr, s.overlay_tag)?)?;
    let facts = Facts {
        workspace: [workspace.as_raw().lo, workspace.as_raw().hi],
        place,
        favorites,
        page,
        overlay_discriminant: (overlay != u64::MAX).then_some(overlay),
    };
    project(Workspace {
        object: ptr as *const u8,
        entity: workspace.as_raw(),
        facts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verified_render_requires_the_complete_current_window_owner() {
        let owner = RawEntity {
            lo: 7,
            hi: 11,
            rest: [19, 23, 29],
        };
        let render = RenderBorrow {
            object: 1,
            window: 2,
            app: 3,
            context: 4,
            identity: owner,
        };
        assert!(render_matches(render, 2, 3, &owner));
        // Same slot/generation cannot substitute a different retained map or native type.
        let mut other = owner;
        other.rest[0] += 1;
        assert!(!render_matches(render, 2, 3, &other));
        other = owner;
        other.rest[2] += 1;
        assert!(!render_matches(render, 2, 3, &other));
        assert!(!render_matches(render, 4, 3, &owner));
        assert!(!render_matches(render, 2, 4, &owner));
    }
}


#[cfg(test)]
mod signed_primary_pane {
    use super::*;
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn signed_official_primary_pane() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let pane = OfficialPrimaryPane::prepare(&scan).expect("primary PanesModel slot changed");
        assert_eq!(scan.read_usize(pane.primary_table + 8), Some(size_of::<RawEntity>()));
    }
}
