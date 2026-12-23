//! Owned official-settings callbacks and per-entity virtual routes. No hooks are installed here.
//! Publication and every native operation belong to the GPUI UI thread.
use serde::{Deserialize, Serialize};
use crate::{
    gpui,
    native_entities::{
        Downgrade, OwnedStrong, RawContext, RawEntity, StrongDrop, Upgrade, WeakContext, WeakDrop,
    },
    settings_entity_locators::{Metadata, RenderContext},
    settings_owner_routes::Owners,
    sidebar::Tab,
};
use std::{cell::RefCell, ffi::c_void, marker::PhantomData, mem::ManuallyDrop, ptr, rc::Rc};

type Click = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
type Inner = unsafe extern "C" fn(*mut Environment, *mut c_void, *const c_void, *mut c_void);
type Notify = unsafe extern "C" fn(*mut RawContext);
type Update = unsafe extern "C" fn(
    *mut c_void,
    *const RawEntity,
    *const u8,
    usize,
    *mut Environment,
    *const UpdateVtable,
);
type BoxDrop = unsafe extern "C" fn(*mut RawCallback);

#[repr(C)]
struct ClickVtable {
    drop: unsafe extern "C" fn(*mut c_void),
    size: usize,
    align: usize,
    once: Click,
    mut_call: Click,
    call: Click,
}
#[repr(C)]
struct UpdateVtable {
    drop: Option<unsafe extern "C" fn(*mut c_void)>,
    size: usize,
    align: usize,
    once: Inner,
    mut_call: Inner,
}

#[derive(Clone, Copy)]
struct Bridge {
    downgrade: Downgrade,
    weak_drop: WeakDrop,
    weak_pointer: usize,
    upgrade: Upgrade,
    strong_drop: StrongDrop,
    update: Update,
    notify: Notify,
    box_drop: BoxDrop,
    type_getter_offset: usize,
    settings_type_getter: usize,
    page_offset: usize,
}
struct Controller {
    bridge: Bridge,
    owners: Owners,
}
thread_local! { static CONTROLLER: RefCell<Option<Controller>> = const { RefCell::new(None) }; }

/// Discovery results only. Preparing this value neither retains native entities nor publishes state.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    metadata: Metadata,
    context: RenderContext,
    page_offset: usize,
}

pub(crate) fn prepare(
    metadata: Metadata,
    context: RenderContext,
    page_offset: usize,
) -> Result<Prepared, String> {
    if metadata.entity_size != size_of::<RawEntity>()
        || metadata.context_size != size_of::<RawContext>()
        || metadata.weak_pointer_offset != 8
        || metadata.type_getter_offset != 0x18
        || context.argument != 6
        || context.app_offset != 0
        || context.weak_entity_offset != 8
        || page_offset == 0
        || page_offset > 0x10000
        || [
            metadata.downgrade,
            metadata.weak_drop,
            metadata.upgrade,
            metadata.strong_drop,
            metadata.update,
            metadata.notify,
            metadata.outer.box_drop,
            metadata.settings_type_getter,
        ]
        .contains(&0)
    {
        return Err("official settings callback ownership/layout proof is incomplete".into());
    }
    Ok(Prepared {
        metadata,
        context,
        page_offset,
    })
}

/// Publish on the GPUI UI thread only after all official settings hooks are ready for one commit.
/// No hook is installed and no native function is called by this operation.
/// # Safety
/// All addresses/layouts must be successful current-image locator results. The native image and
/// this module must outlive the controller, all native callbacks, and all retained owners.
pub(crate) unsafe fn publish(prepared: Prepared) -> Result<(), String> {
    CONTROLLER.with(|slot| {
        let mut slot = slot
            .try_borrow_mut()
            .map_err(|_| "official settings controller is busy")?;
        if slot.is_some() {
            return Err("official settings controller is already published".into());
        }
        let m = prepared.metadata;
        // SAFETY: publication requires the current-image function and ownership proofs above.
        let controller = unsafe {
            Controller {
                owners: Owners::from_validated(&m, &prepared.context)?,
                bridge: Bridge {
                    downgrade: std::mem::transmute::<usize, Downgrade>(m.downgrade),
                    weak_drop: std::mem::transmute::<usize, WeakDrop>(m.weak_drop),
                    weak_pointer: m.weak_pointer_offset,
                    upgrade: std::mem::transmute::<usize, Upgrade>(m.upgrade),
                    strong_drop: std::mem::transmute::<usize, StrongDrop>(m.strong_drop),
                    update: std::mem::transmute::<usize, Update>(m.update),
                    notify: std::mem::transmute::<usize, Notify>(m.notify),
                    box_drop: std::mem::transmute::<usize, BoxDrop>(m.outer.box_drop),
                    type_getter_offset: m.type_getter_offset,
                    settings_type_getter: m.settings_type_getter,
                    page_offset: prepared.page_offset,
                },
            }
        };
        *slot = Some(controller);
        Ok(())
    })
}

fn bridge() -> Option<Bridge> {
    CONTROLLER.with(|slot| {
        slot.try_borrow()
            .ok()?
            .as_ref()
            .map(|controller| controller.bridge)
    })
}

/// Retain only the generation-checked identity of a rendering Settings entity.
/// No child or settings data is read through this handle.
#[cfg(target_arch = "x86_64")]
pub(crate) struct SettingsOwner {
    app_key: usize,
    user: WeakContext,
    bridge: Bridge,
}

#[cfg(target_arch = "x86_64")]
impl SettingsOwner {
    /// # Safety
    /// Called inside a verified Settings render, with its own live App and
    /// strong owner. The published bridge uses the same native entity map.
    pub(crate) unsafe fn retain(user: &OwnedStrong, app: *mut c_void) -> Option<Self> {
        let b = bridge()?;
        let user = unsafe {
            WeakContext::new(user.as_raw(), app, b.downgrade, b.weak_drop, b.weak_pointer)
        }?;
        Some(Self { user, bridge: b, app_key: app as usize })
    }

    /// Enqueue a repaint of the owning Settings view.
    /// No route change, entity lease or synthetic input is required.
    pub(crate) fn notify(&self, app: *mut c_void) -> Option<()> {
        if app.is_null() || app as usize != self.app_key || !self.live() {
            return None;
        }
        let mut borrowed = RawContext { app, weak: *self.user.entity() };
        // SAFETY: this UI-only handle retains the matching WeakEntity. As in
        // revoke_and_notify the native notifier synchronously reads its ID.
        unsafe { (self.bridge.notify)(&raw mut borrowed) };
        Some(())
    }

    pub(crate) fn matches(&self, user: &OwnedStrong) -> bool {
        self.user.entity() == user.as_raw()
    }

    fn entity(&self) -> &RawEntity {
        self.user.entity()
    }

    pub(crate) fn live(&self) -> bool {
        // SAFETY: this non-Send handle owns the native weak reference. As in
        // Owners::prune, upgrade only tests liveness and never leases Self.
        unsafe {
            OwnedStrong::upgrade(
                (self.user.entity() as *const RawEntity).cast(),
                self.bridge.upgrade,
                self.bridge.strong_drop,
            )
        }
        .is_some()
    }
}

#[cfg(target_arch = "x86_64")]
struct MountedUpdater {
    window: u64,
    page: u8,
    host: SettingsOwner,
    user: Option<SettingsOwner>,
    rendered: std::cell::Cell<u64>,
    notified: std::cell::Cell<Option<u64>>,
}

#[cfg(target_arch = "x86_64")]
thread_local! {
    static MOUNTED_UPDATERS: RefCell<Vec<Rc<MountedUpdater>>> = const { RefCell::new(Vec::new()) };
}

#[cfg(target_arch = "x86_64")]
fn mounted_updater(window: u64, app: *mut c_void) -> Option<Rc<MountedUpdater>> {
    MOUNTED_UPDATERS.with_borrow(|views| {
        views
            .iter()
            .find(|view| view.window == window && view.host.app_key == app as usize)
            .cloned()
    })
}

/// HostState owns the selection. The scrolled page is drawn by UserSettings,
/// while a direct section is drawn by HostState itself. Keep both identities
/// when they differ and acknowledge only the revision sampled before rendering.
#[cfg(target_arch = "x86_64")]
pub(crate) fn updater_rendered(
    window: *mut c_void,
    app: *mut c_void,
    host: &RawEntity,
    user: Option<&RawEntity>,
    page: u8,
    revision: u64,
    retain: impl FnOnce() -> Option<(SettingsOwner, Option<SettingsOwner>)>,
) {
    if let Some(window) = crate::message_click_runtime::official_window_key(window) {
        record_updater_render(window, app, host, user, page, revision, retain);
    }
}

#[cfg(target_arch = "x86_64")]
fn record_updater_render(
    window: u64,
    app: *mut c_void,
    host: &RawEntity,
    user: Option<&RawEntity>,
    page: u8,
    revision: u64,
    retain: impl FnOnce() -> Option<(SettingsOwner, Option<SettingsOwner>)>,
) {
    if let Some(view) = mounted_updater(window, app)
        && view.host.entity() == host
        && view.user.as_ref().map(SettingsOwner::entity) == user
        && view.page == page
    {
        view.rendered.set(revision);
        view.notified.set(None);
        return;
    }
    let owners = retain();
    MOUNTED_UPDATERS.with_borrow_mut(|views| {
        views.retain(|view| {
            (view.window != window || view.host.app_key != app as usize)
                && view.host.live()
                && view.user.as_ref().is_none_or(SettingsOwner::live)
        });
        let Some((host, user)) = owners else {
            return;
        };
        views.push(Rc::new(MountedUpdater {
            window,
            page,
            host,
            user,
            rendered: std::cell::Cell::new(revision),
            notified: std::cell::Cell::new(None),
        }));
    });
}

/// A Settings renderer supplies a borrowed Context rather than a strong HostState.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn retain_updater_context(context: &RawContext) -> Option<SettingsOwner> {
    let b = bridge()?;
    // SAFETY: the verified Settings Context lends its weak HostState and matching App.
    let host =
        unsafe { OwnedStrong::upgrade((&raw const context.weak).cast(), b.upgrade, b.strong_drop) }?;
    // SAFETY: the live render provides this HostState's matching App and map.
    unsafe { SettingsOwner::retain(&host, context.app) }
}

/// A Workspace or a different window of the same App may drain a result.
/// Notify the matching live render owners without changing navigation or scroll.
#[cfg(target_arch = "x86_64")]
pub(crate) fn refresh_updater(app: *mut c_void) {
    refresh_updater_views(app, crate::update_ui::view_revision());
}

#[cfg(target_arch = "x86_64")]
fn refresh_updater_views(app: *mut c_void, revision: u64) {
    let dirty = MOUNTED_UPDATERS.with_borrow(|views| {
        views
            .iter()
            .filter(|view| {
                view.host.app_key == app as usize
                    && view.rendered.get() != revision
                    && view.notified.get() != Some(revision)
            })
            .cloned()
            .collect::<Vec<_>>()
    });
    for view in dirty {
        if !mounted_updater(view.window, app).is_some_and(|current| Rc::ptr_eq(&current, &view))
            || view.rendered.get() == revision
            || view.notified.get() == Some(revision)
        {
            continue;
        }
        let selected = CONTROLLER.with(|slot| {
            let controller = slot.try_borrow().ok()?;
            Some(controller.as_ref()?.owners.matches_selection(
                view.host.entity(), view.page, Tab::Updater,
            ))
        });
        let Some(selected) = selected else {
            continue; // A busy controller leaves the revision pending.
        };
        if selected && (view.user.is_none() || view.host.live()) {
            // A notification can reenter. Deduplicate it separately from
            // the next real render, outside both registry borrows.
            view.notified.set(Some(revision));
            if view.user.as_ref().unwrap_or(&view.host).notify(app).is_some() {
                continue;
            }
        }
        // A replaced or expired page must not accumulate work on later frames.
        MOUNTED_UPDATERS.with_borrow_mut(|views| views.retain(|other| !Rc::ptr_eq(other, &view)));
    }
}

/// A borrow of the live section Context; this query retains no additional native reference.
pub(crate) fn selected(context: &RawContext, native_page: u8) -> Option<Tab> {
    selected_entity(&context.weak, native_page)
}
/// Query through the full identity of a currently borrowed strong/weak Entity; no retain occurs.
pub(crate) fn selected_entity(entity: &RawEntity, native_page: u8) -> Option<Tab> {
    CONTROLLER.with(|slot| {
        slot.try_borrow_mut()
            .ok()?
            .as_mut()?
            .owners
            .selected_entity(entity, native_page)
    })
}
/// Consume only after the matching owned Scroller/handle has been validated. No native calls
/// occur while this short controller borrow is held; queries/redraws never rearm the flag.
pub(crate) fn take_scroll_reset(entity: &RawEntity, native_page: u8, tab: Tab) -> bool {
    CONTROLLER.with(|slot| {
        slot.try_borrow_mut()
            .ok()
            .and_then(|mut slot| {
                slot.as_mut().map(|controller| {
                    controller
                        .owners
                        .take_scroll_reset(entity, native_page, tab)
                })
            })
            .unwrap_or(false)
    })
}
/// Revoke the virtual route on every validated native navigation attempt, including the same page.
pub(crate) fn native_navigation(context: &RawContext) {
    native_navigation_entity(&context.weak);
}
/// Borrowed strong and weak representations carry the same full entity identity.
/// This observation retains no native handle and never treats the borrow as an owner.
pub(crate) fn native_navigation_entity(entity: &RawEntity) {
    CONTROLLER.with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            if let Some(controller) = slot.as_mut() {
                controller.owners.native_navigation_entity(entity);
            }
        }
    });
}
/// Revoke an incomplete virtual route and request native rendering without holding registry borrows.
/// # Safety
/// Context is the live locator-validated HostState Context on its native UI thread. The notifier
/// reads its App/EntityId synchronously and never consumes or retains the borrowed weak bytes.
pub(crate) unsafe fn revoke_and_notify(context: &RawContext) {
    let b = bridge();
    native_navigation(context);
    if let Some(b) = b {
        // This is a borrowed FFI view, not another weak owner; RawContext has no Drop.
        let mut borrowed = RawContext {
            app: context.app,
            weak: context.weak,
        };
        // SAFETY: the source-proven notifier reads the Context then notifies App with its EntityId.
        unsafe { (b.notify)(&raw mut borrowed) };
    }
    crate::refresh::redraw();
}
/// Event-driven cleanup; callers need not run this on every frame or schedule a worker.
/// # Safety
/// The published controller's native image remains live on this GPUI UI thread.
pub(crate) unsafe fn prune() {
    CONTROLLER.with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            if let Some(controller) = slot.as_mut() {
                // SAFETY: this operation is confined to the controller's native UI thread.
                unsafe { controller.owners.prune() };
            }
        }
    });
}

struct Capture {
    owner: WeakContext,
    app: *mut c_void,
    tab: Tab,
}
/// Exact native Box<dyn Fn(Window, App)> fat representation. Moving it transfers one owner.
#[repr(C)]
pub(crate) struct RawCallback {
    pub data: *mut c_void,
    pub vtable: *const c_void,
}
/// Before transfer, failure or cancellation drops fields and frees storage through native Box glue.
pub(crate) struct OwnedCallback {
    raw: RawCallback,
    box_drop: BoxDrop,
    _ui_thread: PhantomData<Rc<()>>,
}
impl OwnedCallback {
    pub fn as_raw(&self) -> &RawCallback {
        &self.raw
    }
    /// The caller must put this owner into exactly one validated native Item callback field pair.
    /// If later insertion fails, native Item/Box drop glue must consume that same owner once.
    pub fn into_raw(self) -> RawCallback {
        let owned = ManuallyDrop::new(self);
        // SAFETY: ManuallyDrop prevents the previous owner from releasing this transferred pair.
        unsafe { ptr::read(&owned.raw) }
    }
}
impl Drop for OwnedCallback {
    fn drop(&mut self) {
        // SAFETY: the pair owns one host allocation; validated native Box drop invokes our field
        // destructor and deallocates with size/alignment from CLICK_VTABLE, exactly once.
        unsafe { (self.box_drop)(&raw mut self.raw) };
    }
}

/// Retain a row callback from a live strong settings Entity. Allocation uses GPUI's validated
/// host allocator, and both pre-transfer rollback and native ownership use the paired native free.
/// # Safety
/// UI thread only. Entity and App must be the same live owner proved by the settings renderer.
/// The GPUI host allocator must already be published from this same validated image.
pub(crate) unsafe fn callback(
    entity: &RawEntity,
    app: *mut c_void,
    tab: Tab,
) -> Option<OwnedCallback> {
    let b = bridge()?;
    if app.is_null() || entity.lo == 0 {
        return None;
    }
    // Retain before allocation so a missing allocator leaves no native allocation to roll back.
    // SAFETY: caller provides a live strong Entity and its matching App on the UI thread.
    let owner = unsafe { WeakContext::new(entity, app, b.downgrade, b.weak_drop, b.weak_pointer) }?;
    let capture = Capture { owner, app, tab };
    let data = gpui::alloc_bytes(align_of::<Capture>(), size_of::<Capture>())?.cast::<Capture>();
    // SAFETY: the validated native allocator returned this exact nonzero layout. No fallible
    // operation remains between initialization and the RAII owner taking responsibility.
    unsafe { data.write(capture) };
    Some(OwnedCallback {
        raw: RawCallback {
            data: data.cast(),
            vtable: (&raw const CLICK_VTABLE).cast(),
        },
        box_drop: b.box_drop,
        _ui_thread: PhantomData,
    })
}

/// Build from a borrowed section Context by first obtaining an owned strong Entity. It never
/// treats borrowed WeakEntity bytes as a strong constructor input.
/// # Safety
/// Context is the live locator-validated sixth section argument on the GPUI UI thread.
pub(crate) unsafe fn callback_from_context(
    context: &RawContext,
    tab: Tab,
) -> Option<OwnedCallback> {
    let b = bridge()?;
    // SAFETY: Context owns the native weak reference throughout this synchronous upgrade.
    let strong = unsafe {
        OwnedStrong::upgrade((&raw const context.weak).cast(), b.upgrade, b.strong_drop)
    }?;
    // SAFETY: the successful upgrade owns this exact Entity until callback retention completes.
    unsafe { callback(strong.as_raw(), context.app, tab) }
}

struct Environment {
    bridge: Bridge,
    entity: *const RawEntity,
    app: *mut c_void,
    tab: Tab,
    applied: bool,
}

unsafe extern "C" fn click(data: *mut c_void, _window: *mut c_void, app: *mut c_void) {
    if data.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: only CLICK_VTABLE points to this function, with an initialized live Capture.
        let capture = unsafe { &*data.cast::<Capture>() };
        if capture.app != app {
            return;
        }
        let Some(b) = bridge() else { return };
        // No TLS borrow survives a native call. Upgrade proves liveness/generation before update.
        // SAFETY: capture retains the exact settings WeakEntity and this image's function pair.
        let Some(strong) = (unsafe {
            OwnedStrong::upgrade(
                (capture.owner.entity() as *const RawEntity).cast(),
                b.upgrade,
                b.strong_drop,
            )
        }) else {
            return;
        };
        let mut environment = Environment {
            bridge: b,
            entity: strong.as_raw(),
            app,
            tab: capture.tab,
            applied: false,
        };
        const DIAGNOSTIC: &[u8] = b"EmbercordSettings";
        // SAFETY: App matches capture creation; the strong guard outlives the synchronous native
        // updater and its borrowed environment. The vtable's +20 slot accepts all four arguments.
        unsafe {
            (b.update)(
                app,
                strong.as_raw(),
                DIAGNOSTIC.as_ptr(),
                DIAGNOSTIC.len(),
                &raw mut environment,
                &UPDATE_VTABLE,
            )
        };
    }));
}

unsafe extern "C" fn update_inner(
    environment: *mut Environment,
    native_self: *mut c_void,
    metadata: *const c_void,
    app: *mut c_void,
) {
    if environment.is_null() || native_self.is_null() || metadata.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: the native updater calls this synchronously with our stack Environment and its
        // exclusive Self lease plus entity metadata. These borrows never escape this invocation.
        let environment = unsafe { &mut *environment };
        let b = environment.bridge;
        if environment.app != app || environment.entity.is_null() {
            return;
        }
        // Compare the validated TypeId getter's address. No Rust TypeId/u128 return ABI is invoked.
        // SAFETY: metadata is the native updater's entity vtable; locator proves the +18 slot.
        let getter = unsafe {
            metadata
                .cast::<u8>()
                .add(b.type_getter_offset)
                .cast::<usize>()
                .read_unaligned()
        };
        if getter != b.settings_type_getter {
            return;
        }
        // SAFETY: section and shared-setter discovery prove this field in the typed settings Self.
        let native_page = unsafe { native_self.cast::<u8>().add(b.page_offset).read() };
        // SAFETY: the synchronous update retains the strong Entity and its matching live App.
        let Some(mut context) = (unsafe {
            WeakContext::new(
                &*environment.entity,
                app,
                b.downgrade,
                b.weak_drop,
                b.weak_pointer,
            )
        }) else {
            return;
        };
        let activated = CONTROLLER.with(|slot| {
            let Ok(mut slot) = slot.try_borrow_mut() else {
                return false;
            };
            let Some(controller) = slot.as_mut() else {
                return false;
            };
            // SAFETY: activation retains only owned sidecar state for this strong settings Entity.
            unsafe {
                controller
                    .owners
                    .activate(&*environment.entity, app, native_page, environment.tab)
            }
        });
        if !activated {
            return;
        }
        #[cfg(all(target_arch = "x86_64", feature = "native-development-hooks"))]
        crate::settings_official::render_diagnostics::record(
            crate::settings_official::render_diagnostics::Event::VirtualActivation,
            Some(native_page),
        );
        // Release the TLS borrow before native notification can queue/flush further UI work.
        // SAFETY: Context owns the exact weak identity and its validated notifier takes Context*.
        unsafe { (b.notify)(context.as_mut_ptr()) };
        #[cfg(all(target_arch = "x86_64", feature = "native-development-hooks"))]
        crate::settings_official::render_diagnostics::record(
            crate::settings_official::render_diagnostics::Event::ActivationNotified,
            Some(native_page),
        );
        environment.applied = true;
    }));
}

unsafe extern "C" fn drop_capture(data: *mut c_void) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: native Box drop consumes initialized Capture fields once; it frees storage after
        // returning. Rust must not deallocate this native-host allocation.
        unsafe { ptr::drop_in_place(data.cast::<Capture>()) };
    }));
}
unsafe extern "C" fn click_once(data: *mut c_void, window: *mut c_void, app: *mut c_void) {
    // SAFETY: the proven native FnOnce dispatcher owns this capture, invokes then frees storage.
    // Both functions contain Rust panics; fields are dropped once even when activation refuses.
    unsafe {
        click(data, window, app);
        drop_capture(data);
    }
}
static CLICK_VTABLE: ClickVtable = ClickVtable {
    drop: drop_capture,
    size: size_of::<Capture>(),
    align: align_of::<Capture>(),
    once: click_once,
    mut_call: click,
    call: click,
};
static UPDATE_VTABLE: UpdateVtable = UpdateVtable {
    drop: None,
    size: size_of::<Environment>(),
    align: align_of::<Environment>(),
    once: update_inner,
    mut_call: update_inner,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_entity_locators::OuterInvocation;
    use std::cell::Cell;

    struct Counts {
        weak: Cell<usize>,
        strong: Cell<usize>,
        live: Cell<bool>,
        updates: Cell<usize>,
        notifications: Cell<usize>,
        notified_owner: Cell<u32>,
        selected_on_notify: Cell<Option<Tab>>,
    }
    #[repr(C)]
    struct Model {
        untouched: u64,
        page: u8,
    }
    struct App {
        counts: Counts,
        model: Model,
        metadata: [usize; 4],
    }
    unsafe fn counts(entity: &RawEntity) -> &Counts {
        // SAFETY: synthetic Entity map identity points to the test's live counter owner.
        unsafe { &*(entity.rest[0] as *const Counts) }
    }
    unsafe extern "C" fn downgrade(
        out: *mut RawEntity,
        source: *const RawEntity,
    ) -> *mut RawEntity {
        // SAFETY: this test's owner is live for every paired retaining call.
        unsafe {
            let raw = *source;
            let c = counts(&raw);
            c.weak.set(c.weak.get() + 1);
            out.write(raw);
        }
        out
    }
    unsafe extern "C" fn weak_drop(slot: *mut c_void) {
        // SAFETY: WeakContext passes the address of the synthetic map owner word.
        unsafe {
            let c = &*(*slot.cast::<usize>() as *const Counts);
            c.weak.set(c.weak.get() - 1);
        }
    }
    unsafe extern "C" fn upgrade(out: *mut RawEntity, source: *const c_void) -> *mut RawEntity {
        // SAFETY: the capture or Context retains this test-only weak owner.
        unsafe {
            let raw = *source.cast::<RawEntity>();
            let c = counts(&raw);
            if c.live.get() {
                c.strong.set(c.strong.get() + 1);
                out.write(raw);
            } else {
                out.write(RawEntity::default());
            }
        }
        out
    }
    unsafe extern "C" fn strong_drop(entity: *mut RawEntity) {
        // SAFETY: each successful synthetic upgrade owns one matching strong increment.
        unsafe {
            let c = counts(&*entity);
            c.strong.set(c.strong.get() - 1);
        }
    }
    fn type_getter_address_only() {
        unreachable!("TypeId getter must never be invoked")
    }
    unsafe extern "C" fn box_drop_unreached(_: *mut RawCallback) {
        unreachable!("mock uses stack capture storage")
    }
    unsafe extern "C" fn update(
        app: *mut c_void,
        _entity: *const RawEntity,
        _name: *const u8,
        _len: usize,
        environment: *mut Environment,
        vtable: *const UpdateVtable,
    ) {
        // SAFETY: the mock mirrors only the proven synchronous four-argument inner invocation.
        unsafe {
            let app = &mut *app.cast::<App>();
            app.counts.updates.set(app.counts.updates.get() + 1);
            ((*vtable).mut_call)(
                environment,
                (&raw mut app.model).cast(),
                app.metadata.as_ptr().cast(),
                (app as *mut App).cast(),
            );
        }
    }
    unsafe extern "C" fn notify(context: *mut RawContext) {
        // SAFETY: the inner callback constructs this retained Context from the same synthetic App.
        unsafe {
            let context = &*context;
            let app = &*context.app.cast::<App>();
            app.counts
                .notifications
                .set(app.counts.notifications.get() + 1);
            app.counts.notified_owner.set(context.weak.lo);
            // This reentry succeeds only after the controller's mutable TLS borrow was released.
            app.counts
                .selected_on_notify
                .set(selected(context, app.model.page));
        }
    }
    fn metadata() -> Metadata {
        Metadata {
            downgrade: downgrade as *const () as usize,
            weak_drop: weak_drop as *const () as usize,
            weak_pointer_offset: 8,
            upgrade: upgrade as *const () as usize,
            strong_drop: strong_drop as *const () as usize,
            update: update as *const () as usize,
            notify: notify as *const () as usize,
            settings_type: [11, 22],
            settings_type_getter: type_getter_address_only as *const () as usize,
            type_getter_offset: 0x18,
            weak_entity_offset: 0x38,
            entity_size: size_of::<RawEntity>(),
            context_size: size_of::<RawContext>(),
            outer: OuterInvocation {
                item_converter: 1,
                row_constructor: 1,
                wrapper_vtable: 1,
                mut_call: 1,
                shared_call: 1,
                once: 1,
                once_dispatch: 1,
                box_drop: box_drop_unreached as *const () as usize,
                box_free: 1,
            },
            update_dispatch: 1,
            update_invoke: 1,
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn updater_view_refresh_targets_the_live_renderer_once_per_visual_change() {
        struct ClearOwners;
        impl Drop for ClearOwners {
            fn drop(&mut self) {
                drop(MOUNTED_UPDATERS.take());
                drop(CONTROLLER.take());
            }
        }
        let mut app = App {
            counts: Counts {
                weak: Cell::new(0),
                strong: Cell::new(0),
                live: Cell::new(true),
                updates: Cell::new(0),
                notifications: Cell::new(0),
                notified_owner: Cell::new(0),
                selected_on_notify: Cell::new(None),
            },
            model: Model {
                untouched: 0,
                page: 27,
            },
            metadata: [0; 4],
        };
        let entity = RawEntity {
            lo: 7,
            hi: 3,
            rest: [(&raw const app.counts) as usize as u64, 11, 22],
        };
        let context = RawContext {
            app: (&raw mut app).cast(),
            weak: entity,
        };
        let render = RenderContext {
            argument: 6,
            stack_offset: 0x678,
            app_offset: 0,
            weak_entity_offset: 8,
            entity_getter: 1,
        };
        let _clear = ClearOwners;
        // SAFETY: all native functions for this test model the live synthetic App and entity.
        unsafe {
            publish(prepare(metadata(), render, std::mem::offset_of!(Model, page)).unwrap())
                .unwrap();
        }
        let select = |tab| {
            CONTROLLER.with_borrow_mut(|controller| {
                // SAFETY: the retained identity and App both belong to this synthetic fixture.
                assert!(unsafe {
                    controller
                        .as_mut()
                        .unwrap()
                        .owners
                        .activate(&entity, context.app, 27, tab)
                });
            });
        };
        select(Tab::Updater);
        assert!(take_scroll_reset(&entity, 27, Tab::Updater));
        record_updater_render(1, context.app, &entity, None, 27, 4, || {
            // SAFETY: the context borrows this fixture's current HostState.
            Some((unsafe { retain_updater_context(&context) }?, None))
        });

        refresh_updater_views(context.app, 4); // This state was rendered already.
        refresh_updater_views(ptr::dangling_mut(), 5);
        assert_eq!(app.counts.notifications.get(), 0);
        refresh_updater_views(context.app, 5); // Any window of this App may drain.
        refresh_updater_views(context.app, 5); // A second drain does not notify twice.
        assert_eq!(app.counts.notifications.get(), 1);
        assert_eq!(app.counts.notified_owner.get(), entity.lo);
        assert_eq!(mounted_updater(1, context.app).unwrap().rendered.get(), 4);
        assert_eq!(app.counts.selected_on_notify.get(), Some(Tab::Updater));
        assert!(!take_scroll_reset(&entity, 27, Tab::Updater));

        record_updater_render(1, context.app, &entity, None, 27, 5, || {
            panic!("a new revision reuses the same retained HostState")
        });
        let mount_page = |id, revision| {
            let user = RawContext {
                app: context.app,
                weak: RawEntity { lo: id, ..entity },
            };
            record_updater_render(1, context.app, &entity, Some(&user.weak), 27, revision, || {
                // SAFETY: both mock owners belong to this live fixture.
                unsafe {
                    Some((
                        retain_updater_context(&context)?,
                        Some(retain_updater_context(&user)?),
                    ))
                }
            });
        };
        mount_page(8, 5);
        // A busy route table cannot acknowledge a revision. The next drain retries.
        CONTROLLER.with_borrow_mut(|_| refresh_updater_views(context.app, 7));
        assert_eq!(app.counts.notifications.get(), 1);
        refresh_updater_views(context.app, 7); // Coalesce download progress and completion.
        assert_eq!(app.counts.notifications.get(), 2);
        assert_eq!(app.counts.notified_owner.get(), 8);
        assert!(!take_scroll_reset(&entity, 27, Tab::Updater));
        mount_page(9, 7); // Same host, different rendering UserSettings.
        refresh_updater_views(context.app, 8);
        assert_eq!(app.counts.notifications.get(), 3);
        assert_eq!(app.counts.notified_owner.get(), 9);
        select(Tab::Plugins);
        refresh_updater_views(context.app, 9);
        assert_eq!(app.counts.notifications.get(), 3);
        assert!(mounted_updater(1, context.app).is_none());
        select(Tab::Updater);
        mount_page(10, 9);
        app.counts.live.set(false);
        refresh_updater_views(context.app, 10);
        assert_eq!(app.counts.notifications.get(), 3);
        assert!(mounted_updater(1, context.app).is_none());

        native_navigation(&context);
        drop(MOUNTED_UPDATERS.take());
        assert_eq!((app.counts.weak.get(), app.counts.strong.get()), (0, 0));
    }

    #[test]
    fn owned_click_preserves_native_page_and_balances_borrowed_once_and_expired_paths() {
        assert_eq!(size_of::<RawCallback>(), 16);
        assert_eq!(std::mem::offset_of!(ClickVtable, once), 24);
        assert_eq!(std::mem::offset_of!(ClickVtable, mut_call), 32);
        assert_eq!(std::mem::offset_of!(UpdateVtable, mut_call), 32);
        let mut app = App {
            counts: Counts {
                weak: Cell::new(0),
                strong: Cell::new(0),
                live: Cell::new(true),
                updates: Cell::new(0),
                notifications: Cell::new(0),
                notified_owner: Cell::new(0),
                selected_on_notify: Cell::new(None),
            },
            model: Model {
                untouched: 0x1020304050607080,
                page: 27,
            },
            metadata: [0, 0, 0, type_getter_address_only as *const () as usize],
        };
        let raw_app = (&raw mut app).cast();
        let entity = RawEntity {
            lo: 7,
            hi: 3,
            rest: [(&raw const app.counts) as usize as u64, 11, 22],
        };
        let context = RawContext {
            app: raw_app,
            weak: entity,
        };
        let render = RenderContext {
            argument: 6,
            stack_offset: 0x678,
            app_offset: 0,
            weak_entity_offset: 8,
            entity_getter: 1,
        };
        // SAFETY: test-scoped function pairs model ownership only and never invoke host code.
        unsafe {
            publish(prepare(metadata(), render, std::mem::offset_of!(Model, page)).unwrap())
                .unwrap();
        }
        // SAFETY: create one synthetic retained WeakEntity for the manually managed test capture.
        let weak = unsafe { WeakContext::new(&entity, raw_app, downgrade, weak_drop, 8) }.unwrap();
        let mut capture = ManuallyDrop::new(Capture {
            owner: weak,
            app: raw_app,
            tab: Tab::Plugins,
        });
        let data = (&raw mut *capture).cast();
        // SAFETY: borrowed calls leave fields initialized. Native Window is unused and never saved.
        unsafe {
            click(data, ptr::dangling_mut(), raw_app);
            click(data, ptr::dangling_mut(), raw_app);
        }
        assert_eq!(selected(&context, 27), Some(Tab::Plugins));
        assert_eq!(app.counts.selected_on_notify.get(), Some(Tab::Plugins));
        assert_eq!((app.counts.weak.get(), app.counts.strong.get()), (2, 0));
        native_navigation(&context);
        app.metadata[3] = 0; // A different native entity type must not activate or notify.
        // SAFETY: the same retained capture stays live while the typed update refuses.
        unsafe {
            click(data, ptr::dangling_mut(), raw_app);
        }
        assert_eq!(selected(&context, 27), None);
        assert_eq!(app.counts.notifications.get(), 2);
        app.metadata[3] = type_getter_address_only as *const () as usize;
        // SAFETY: FnOnce consumes Capture fields; ManuallyDrop prevents a second Rust field drop.
        unsafe {
            click_once(data, ptr::dangling_mut(), raw_app);
        }
        assert_eq!(selected(&context, 27), Some(Tab::Plugins));
        assert_eq!((app.counts.weak.get(), app.counts.strong.get()), (1, 0));
        native_navigation(&context);
        // SAFETY: a second retained capture is created while live, then expires before invocation.
        let weak = unsafe { WeakContext::new(&entity, raw_app, downgrade, weak_drop, 8) }.unwrap();
        let mut expired = ManuallyDrop::new(Capture {
            owner: weak,
            app: raw_app,
            tab: Tab::Themes,
        });
        app.counts.live.set(false);
        // SAFETY: failed optional upgrade owns no strong reference; FnOnce still drops weak fields.
        unsafe {
            click_once((&raw mut *expired).cast(), ptr::dangling_mut(), raw_app);
        }
        assert_eq!((app.counts.weak.get(), app.counts.strong.get()), (0, 0));
        assert_eq!(
            (app.model.untouched, app.model.page),
            (0x1020304050607080, 27)
        );
        assert_eq!(
            (app.counts.updates.get(), app.counts.notifications.get()),
            (4, 3)
        );
        CONTROLLER.with(|slot| *slot.borrow_mut() = None);
    }
}
