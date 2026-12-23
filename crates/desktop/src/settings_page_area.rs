//! Owner-scoped fresh PageArea policy preserving the existing native PageScroller tree.
//! Native code owns cache bookkeeping; page bytes stay intact and virtual content keeps native styling.
use serde::{Deserialize, Serialize};
use crate::{
    gpui::{self, RawAnyElement},
    native_entities::{OwnedStrong, RawContext, RawEntity, StrongDrop, Upgrade},
    reference_scan::ReferenceScan,
    settings_entity_locators, settings_official_runtime,
    settings_page_area_locators::{self, Metadata},
    settings_title_locators,
    sidebar::Tab,
    sidebar_official_locators::Sidebar,
};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

type Original = unsafe extern "C" fn(
    *mut RawAnyElement,
    *mut c_void,
    *mut c_void,
    *mut RawContext,
) -> *mut RawAnyElement;
type CloneEntity = unsafe extern "C" fn(*mut RawEntity, *const RawEntity) -> *mut RawEntity;
type Policy = unsafe extern "C" fn(*const u8, u8, *mut c_void) -> u8;
type Wrapper = unsafe extern "C" fn(
    *mut RawAnyElement,
    *mut RawAnyElement,
    u8,
    *mut c_void,
    *mut c_void,
) -> *mut RawAnyElement;
type Getter = unsafe extern "C" fn(*mut c_void) -> *const u8;
type RawStyle = gpui::Scratch<0x280>;
type RawView = gpui::Scratch<0x380>;
type StyleNew = unsafe extern "C" fn(*mut RawStyle) -> *mut RawStyle;
type SizeFull = unsafe extern "C" fn(*mut RawStyle, *mut RawStyle) -> *mut RawStyle;
type ViewNew = unsafe extern "C" fn(*mut RawView, *mut RawEntity, *mut RawStyle) -> *mut RawView;
type ApplyStyle = unsafe extern "C" fn(*mut RawView, *mut RawView, *mut RawStyle) -> *mut RawView;
#[derive(Clone, Copy)]
enum ViewBuilder {
    Constructor(ViewNew),
    Inline(settings_page_area_locators::InlineView, ApplyStyle),
}
type SetOffset = unsafe extern "C" fn(*const usize, f32, f32);
type IntoAny = unsafe extern "C" fn(*mut RawAnyElement, *mut RawView) -> *mut RawAnyElement;
struct Bindings {
    metadata: Metadata,
    upgrade: Upgrade,
    clone: CloneEntity,
    drop: StrongDrop,
    original: Original,
    policy: Policy,
    wrapper: Wrapper,
    getter: Getter,
    inner: Original,
    style_new: StyleNew,
    size_full: SizeFull,
    view_new: ViewBuilder,
    into_any: IntoAny,
    set_offset: SetOffset,
}
static BINDINGS: OnceLock<Bindings> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    metadata: Metadata,
    caller: Vec<u8>,
    render: Vec<u8>,
    policy_call: [u8; 6],
    scroller_validation: Vec<(usize, Vec<u8>)>,
}

pub(crate) fn prepare_scanned(
    s: &ReferenceScan<'_, '_>,
    title: &settings_title_locators::Metadata,
    entity: &settings_entity_locators::Metadata,
    sidebar: &Sidebar,
) -> Result<Prepared, String> {
    let metadata = settings_page_area_locators::locate_scanned(s, title, entity, sidebar)?;
    if size_of::<RawAnyElement>() != 32
        || size_of::<RawContext>() != 40
        || size_of::<RawEntity>() != 32
        || size_of::<RawView>() != 0x380
        || size_of::<RawStyle>() != 0x280
    {
        return Err("official PageArea Rust representation changed".into());
    }
    let code = |at| {
        let (_, end) = s
            .function_bounds(at)
            .ok_or("official PageArea unwind bounds")?;
        s.read(at, end - at)
            .map(<[u8]>::to_vec)
            .ok_or("official PageArea body unavailable")
    };
    let scroller_validation = metadata
        .scroller
        .validation
        .iter()
        .map(|&(at, len)| {
            s.read(at, len)
                .map(|b| (at, b.to_vec()))
                .ok_or("Scroller validation bytes")
        })
        .collect::<Result<_, _>>()?;
    Ok(Prepared {
        scroller_validation,
        caller: code(metadata.caller)?,
        render: code(metadata.render)?,
        policy_call: s
            .read(metadata.policy_call, 6)
            .and_then(|b| b.try_into().ok())
            .ok_or("official PageArea policy bytes")?,
        metadata,
    })
}
/// Same suspended transaction as controller/navigation publication. Publishes before the first
/// patch, commits READY only after exact target verification. A failure must stop startup.
/// # Safety
/// Current image and this DLL remain mapped; exclude all execution/writers for the transaction.
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    let m = &prepared.metadata;
    if prepared
        .scroller_validation
        .iter()
        .any(|(at, bytes)| image.read(*at, bytes.len()) != Some(bytes.as_slice()))
        || image.read(m.scroller.inner_call, 5).is_none_or(|b| {
            b[0] != 0xe8
                || x86::call_target(image, b, m.scroller.inner_call)
                    != Some((5, m.scroller.inner_render))
        })
        || BINDINGS.get().is_some()
        || image.read(m.caller, prepared.caller.len()) != Some(prepared.caller.as_slice())
        || image.read(m.render, prepared.render.len()) != Some(prepared.render.as_slice())
        || image.read(m.policy_call, 6) != Some(&prepared.policy_call)
        || image.read(m.call, 5).is_none_or(|b| {
            b[0] != 0xe8 || x86::call_target(image, b, m.call) != Some((5, m.render))
        })
    {
        return Err("official PageArea publication/caller changed".into());
    }
    let dispatcher = image
        .read_usize(m.policy_dispatch)
        .filter(|&p| crate::native_code::executable_pointer(p))
        .ok_or("official PageArea policy CFG dispatcher unavailable")?;
    // SAFETY: all functions and the exact four-argument caller were proved without native calls.
    let bindings = unsafe {
        Bindings {
            upgrade: std::mem::transmute::<usize, Upgrade>(m.upgrade),
            clone: std::mem::transmute::<usize, CloneEntity>(m.entity_clone),
            drop: std::mem::transmute::<usize, StrongDrop>(m.strong_drop),
            original: std::mem::transmute::<usize, Original>(m.render),
            policy: std::mem::transmute::<usize, Policy>(m.policy),
            wrapper: std::mem::transmute::<usize, Wrapper>(m.wrapper),
            getter: std::mem::transmute::<usize, Getter>(m.wrapper_getter),
            inner: std::mem::transmute::<usize, Original>(m.scroller.inner_render),
            style_new: std::mem::transmute::<usize, StyleNew>(m.scroller.style_new),
            size_full: std::mem::transmute::<usize, SizeFull>(m.scroller.size_full),
            view_new: match m.scroller.inline {
                Some(info) => ViewBuilder::Inline(
                    info,
                    std::mem::transmute::<usize, ApplyStyle>(m.scroller.view_new),
                ),
                None => ViewBuilder::Constructor(std::mem::transmute::<usize, ViewNew>(
                    m.scroller.view_new,
                )),
            },
            into_any: std::mem::transmute::<usize, IntoAny>(m.scroller.into_any),
            set_offset: std::mem::transmute::<usize, SetOffset>(m.scroller.reset_offset),
            metadata: prepared.metadata,
        }
    };
    BINDINGS
        .set(bindings)
        .map_err(|_| "official PageArea publication raced")?;
    let m = &BINDINGS.get().unwrap().metadata;
    // SAFETY: sole proven E8; the native four arguments and sret result are forwarded unchanged.
    let original = unsafe { image.hook_call(m.call, &[], render as *const () as usize) }
        .map_err(|e| e.to_string())?;
    if original != m.render {
        return Err("official PageArea render target changed".into());
    }
    // RAX carries the actual method. Unexpected frame descriptors tail-forward the untouched
    // CFG dispatcher with native args/stack/RAX intact; only volatile R11/flags are changed.
    let mut prefix = vec![0x49, 0xbb];
    prefix.extend(m.policy.to_le_bytes());
    prefix.extend([0x4c, 0x39, 0xd8, 0x74, 14, 0xff, 0x25, 0, 0, 0, 0]);
    prefix.extend(dispatcher.to_le_bytes());
    let original = unsafe {
        image.hook_indirect_call_checked(
            m.policy_call,
            m.policy_dispatch,
            dispatcher,
            &prefix,
            policy as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    if original != dispatcher {
        return Err("official PageArea policy dispatcher changed".into());
    }
    let original =
        unsafe { image.hook_call(m.scroller.inner_call, &[], inner as *const () as usize) }
            .map_err(|e| e.to_string())?;
    if original != m.scroller.inner_render {
        return Err("Scroller child original changed".into());
    }
    READY.store(true, Ordering::Release);
    Ok(())
}

unsafe fn service_current(b: &Bindings, app: *mut c_void) -> bool {
    // SAFETY: immutable source-proved service getter; never cast or call a CFG dispatcher.
    let table = unsafe { (b.getter)(app) };
    table as usize == b.metadata.wrapper_table
        && !table.is_null()
        && unsafe { table.add(0x18).cast::<usize>().read_unaligned() } == b.metadata.wrapper
        && unsafe { table.add(0x20).cast::<usize>().read_unaligned() }
            == b.metadata.scroller.root_wrapper
        && unsafe { table.add(0x10).cast::<usize>().read_unaligned() }
            == b.metadata.scroller.reset_service
}
unsafe fn owned_policy(
    b: &Bindings,
    capture: *const u8,
    page: u8,
    selected: impl FnOnce(&RawEntity, u8) -> Option<Tab>,
) -> bool {
    if capture.is_null() {
        return false;
    }
    // SAFETY: same retained capture/HostState weak field already proved for the title props.
    let Some(owner) = (unsafe {
        OwnedStrong::upgrade(
            capture.add(b.metadata.policy_weak_offset).cast(),
            b.upgrade,
            b.drop,
        )
    }) else {
        return false;
    };
    owner.as_raw().rest[1..] == b.metadata.host_type && selected(owner.as_raw(), page).is_some()
}
unsafe extern "C" fn policy(capture: *const u8, page: u8, app: *mut c_void) -> u8 {
    let b = BINDINGS.get().expect("PageArea policy original published");
    let virtual_route = READY.load(Ordering::Acquire)
        && !app.is_null()
        && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            service_current(b, app)
                && owned_policy(b, capture, page, settings_official_runtime::selected_entity)
        }))
        .unwrap_or(false);
    if virtual_route {
        1
    } else {
        // SAFETY: exact native capture/page/App and original AL result; native cache untouched.
        unsafe { (b.policy)(capture, page, app) }
    }
}

trait ReadOwners {
    fn child(&mut self, b: &Bindings, user: &OwnedStrong, app: *mut c_void) -> Option<OwnedStrong>;
    fn page(&mut self, b: &Bindings, host: &OwnedStrong, app: *mut c_void) -> Option<u8>;
    fn scroller(&mut self, _: &Bindings, _: &OwnedStrong, _: *mut c_void) -> Option<OwnedStrong> {
        None
    }
}
struct NativeRead;
impl ReadOwners for NativeRead {
    fn child(&mut self, b: &Bindings, user: &OwnedStrong, app: *mut c_void) -> Option<OwnedStrong> {
        // SAFETY: optional upgrade owns UserSettings; this independently proved type and field
        // supply a nonoptional strong HostState. Retain it before the parent read scope ends.
        unsafe {
            crate::workspace_route::with_typed_entity(
                user,
                app,
                b.metadata.user_type,
                |object, _| {
                    let raw = object
                        .add(b.metadata.host_field)
                        .cast::<RawEntity>()
                        .read_unaligned();
                    if raw.lo == 0 || raw.rest[1..] != b.metadata.host_type {
                        return Err("unsupported HostState child".into());
                    }
                    let mut retained = RawEntity::default();
                    (b.clone)(&raw mut retained, &raw);
                    OwnedStrong::from_raw(retained, b.drop).ok_or("HostState child expired".into())
                },
            )
            .ok()
        }
    }
    fn scroller(
        &mut self,
        b: &Bindings,
        user: &OwnedStrong,
        app: *mut c_void,
    ) -> Option<OwnedStrong> {
        // Each read returns owned guards only. None is tested before touching bundle payload.
        unsafe {
            let scroller = crate::workspace_route::with_typed_entity(
                user,
                app,
                b.metadata.user_type,
                |object, _| {
                    if object
                        .add(b.metadata.scroller.bundle)
                        .cast::<u32>()
                        .read_unaligned()
                        == 0
                    {
                        return Err("no native page bundle".into());
                    }
                    retain_field(
                        b,
                        object.add(b.metadata.scroller.entity_field),
                        b.metadata.scroller.scroller_type,
                    )
                },
            )
            .ok()?;
            let content = crate::workspace_route::with_typed_entity(
                &scroller,
                app,
                b.metadata.scroller.scroller_type,
                |object, _| retain_field(b, object, b.metadata.scroller.content_type),
            )
            .ok()?;
            let belongs = crate::workspace_route::with_typed_entity(
                &content,
                app,
                b.metadata.scroller.content_type,
                |object, _| {
                    let owner = OwnedStrong::upgrade(object.cast(), b.upgrade, b.drop)
                        .ok_or("PageContent UserSettings expired")?;
                    Ok(owner.as_raw() == user.as_raw())
                },
            )
            .ok()?;
            belongs.then_some(scroller)
        }
    }
    fn page(&mut self, b: &Bindings, host: &OwnedStrong, app: *mut c_void) -> Option<u8> {
        // SAFETY: retained child and shared owner-only map/type ABI; no object borrow escapes.
        unsafe {
            crate::workspace_route::with_typed_entity(
                host,
                app,
                b.metadata.host_type,
                |object, _| Ok(object.add(b.metadata.page_offset).read()),
            )
            .ok()
        }
    }
}
unsafe fn retain_field(
    b: &Bindings,
    field: *const u8,
    expected: [u64; 2],
) -> Result<OwnedStrong, String> {
    // Only initialized native strong fields reached through a proven active owner/type are read.
    let raw = unsafe { field.cast::<RawEntity>().read_unaligned() };
    if raw.lo == 0 || raw.rest[1..] != expected {
        return Err("native retained child type changed".into());
    }
    let mut retained = RawEntity::default();
    unsafe { (b.clone)(&raw mut retained, &raw) };
    unsafe { OwnedStrong::from_raw(retained, b.drop) }.ok_or("native retained child expired".into())
}
struct Selection {
    _user: OwnedStrong,
    host: OwnedStrong,
    tab: Tab,
    page: u8,
}
unsafe fn selection(
    b: &Bindings,
    reader: &mut impl ReadOwners,
    object: *mut c_void,
    app: *mut c_void,
    selected: impl FnOnce(&RawEntity, u8) -> Option<Tab>,
) -> Option<Selection> {
    if object.is_null() || app.is_null() {
        return None;
    }
    // SAFETY: source PageArea renderer upgrades its initialized Weak<UserSettings> at Self zero.
    let user = unsafe { OwnedStrong::upgrade(object, b.upgrade, b.drop) }?;
    if user.as_raw().rest[1..] != b.metadata.user_type {
        return None;
    }
    let host = reader.child(b, &user, app)?;
    let page = reader.page(b, &host, app)?;
    let tab = selected(host.as_raw(), page)?;
    Some(Selection {
        _user: user,
        host,
        tab,
        page,
    })
}
fn build_selected(selection: Option<Selection>, build: impl FnOnce(&Selection) -> bool) -> bool {
    // Both owners stay alive through widget construction. Native read scopes ended before here;
    // only owned output/callbacks survive, never a borrowed UserSettings/HostState pointer.
    selection.is_some_and(|selection| {
        let _keep_host = &selection.host;
        build(&selection)
    })
}
fn reset_scroller(
    b: &Bindings,
    scroller: &OwnedStrong,
    selected: &Selection,
    app: *mut c_void,
) -> bool {
    // The native setter only borrows its Rc<RefCell> offset state; it has no successful-path
    // callbacks/App/model operations. The initialized handle field is borrowed only within this
    // immutable model read and never escapes. All model leases end before View/GPUI construction.
    unsafe {
        crate::workspace_route::with_typed_entity(
            scroller,
            app,
            b.metadata.scroller.scroller_type,
            |object, _| {
                let handle = object.add(b.metadata.scroller.handle_field).cast::<usize>();
                if handle.read_unaligned() == 0 {
                    return Err("native Scroller handle absent".into());
                }
                let pending = settings_official_runtime::take_scroll_reset(
                    selected.host.as_raw(),
                    selected.page,
                    selected.tab,
                );
                if pending {
                    (b.set_offset)(handle, 0.0, 0.0);
                }
                Ok(())
            },
        )
        .is_ok()
    }
}
fn build_scroller(
    b: &Bindings,
    scroller: OwnedStrong,
    out: *mut RawAnyElement,
    window: *mut c_void,
    app: *mut c_void,
) -> bool {
    let mut initial = RawStyle::zeroed();
    let mut full = RawStyle::zeroed();
    let mut view = RawView::zeroed();
    let mut child = std::mem::MaybeUninit::<RawAnyElement>::uninit();
    // SAFETY: exact native None-gated branch, with Scroller-specific View/element functions.
    // The guard transfers its one strong owner into View380; native conversion/drop owns it next.
    unsafe {
        (b.style_new)(&raw mut initial);
        (b.size_full)(&raw mut full, &raw mut initial);
        let mut raw = scroller.into_raw();
        match b.view_new {
            ViewBuilder::Constructor(new) => {
                new(&raw mut view, &raw mut raw, &raw mut full);
            }
            ViewBuilder::Inline(info, apply) => {
                // Mirror the complete inline initializer. The first Entity word is the
                // View id. Both optional styles start inactive. The native move consumes
                // the initialized View and installs the full style before thunk publication.
                let mut input = RawView::zeroed();
                input.put(0x10, 2_u64);
                input.put(0x290, 2_u64);
                input.put(0x330, info.name);
                input.put(0x338, 0x51_u64);
                input.put(0x340, raw);
                input.put(0x360, u64::from(raw.lo) | (u64::from(raw.hi) << 32));
                apply(&raw mut view, &raw mut input, &raw mut full);
                view.put(0x368, info.thunk);
            }
        }
        (b.into_any)(child.as_mut_ptr(), &raw mut view);
        (b.wrapper)(out, child.as_mut_ptr(), 0, window, app);
    }
    true
}
unsafe extern "C" fn inner(
    out: *mut RawAnyElement,
    object: *mut c_void,
    window: *mut c_void,
    context: *mut RawContext,
) -> *mut RawAnyElement {
    use crate::settings_official::render_diagnostics::{Event, record};
    let b = BINDINGS.get().expect("Scroller child original published");
    let rendered = READY.load(Ordering::Acquire)
        && !out.is_null()
        && !object.is_null()
        && !window.is_null()
        && !context.is_null()
        && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let app = unsafe { (*context).app };
            if app.is_null() || !unsafe { service_current(b, app) } {
                return false;
            }
            // Native typed callback already holds UserSettings' exclusive lease. Retain the matching
            // Context owner and read its initialized strong child directly; never reacquire that lease.
            let Some(user) = (unsafe {
                OwnedStrong::upgrade((&raw const (*context).weak).cast(), b.upgrade, b.drop)
            }) else {
                return false;
            };
            if user.as_raw().rest[1..] != b.metadata.user_type {
                return false;
            }
            // Observe replacement shells even when the new page is not Plugins.
            unsafe { crate::composer_lifecycle::official::observe_settings(window, &user) };
            let Ok(host) = (unsafe {
                retain_field(
                    b,
                    object.cast::<u8>().add(b.metadata.host_field),
                    b.metadata.host_type,
                )
            }) else {
                return false;
            };
            let Some(page) = NativeRead.page(b, &host, app) else {
                return false;
            };
            let Some(tab) = settings_official_runtime::selected_entity(host.as_raw(), page) else {
                return false;
            };
            record(Event::SelectedRoute, Some(page));
            #[cfg(target_arch = "x86_64")]
            if tab == crate::sidebar::Tab::Main {
                // SAFETY: this callback holds the verified UserSettings owner
                // and its current App throughout construction of the Main tab.
                unsafe { gpui::notification_log_panel::offer(&user, window, app) };
            }
            #[cfg(target_arch = "x86_64")]
            if tab == crate::sidebar::Tab::Plugins {
                // SAFETY: this callback holds the verified UserSettings owner.
                unsafe { crate::modal::offer_image_zoom_gear(&user, window, app) };
            }
            #[cfg(target_arch = "x86_64")]
            let revision = crate::update_ui::view_revision();
            let rendered = gpui::render_tab_for(tab, out, window, app);
            #[cfg(target_arch = "x86_64")]
            if rendered && tab == Tab::Updater {
                settings_official_runtime::updater_rendered(
                    window,
                    app,
                    host.as_raw(),
                    Some(user.as_raw()),
                    page,
                    revision,
                    // SAFETY: this render holds both owners and their matching App.
                    || unsafe {
                        use settings_official_runtime::SettingsOwner;
                        let host = SettingsOwner::retain(&host, app)?;
                        let user = SettingsOwner::retain(&user, app)?;
                        Some((host, Some(user)))
                    },
                );
            }
            record(
                if rendered {
                    Event::GpuiTrue
                } else {
                    Event::GpuiFalse
                },
                None,
            );
            rendered
        }))
        .unwrap_or_else(|_| {
            record(Event::GpuiPanic, None);
            false
        });
    if rendered {
        out
    } else {
        unsafe { (b.inner)(out, object, window, context) }
    }
}
unsafe extern "C" fn render(
    out: *mut RawAnyElement,
    object: *mut c_void,
    window: *mut c_void,
    context: *mut RawContext,
) -> *mut RawAnyElement {
    use crate::settings_official::render_diagnostics::{Event, record};
    let b = BINDINGS
        .get()
        .expect("PageArea original published before patch");
    if READY.load(Ordering::Acquire)
        && !out.is_null()
        && !object.is_null()
        && !window.is_null()
        && !context.is_null()
    {
        let rendered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: exact four-argument native PageArea call; Context is a borrowed App+Weak32.
            let app = unsafe { (*context).app };
            if app.is_null() || !unsafe { service_current(b, app) } {
                return false;
            }
            let selected = unsafe {
                selection(
                    b,
                    &mut NativeRead,
                    object,
                    app,
                    settings_official_runtime::selected_entity,
                )
            };
            build_selected(selected, |selected| {
                let Some(scroller) = NativeRead.scroller(b, &selected._user, app) else {
                    return false;
                };
                if !reset_scroller(b, &scroller, selected, app) {
                    return false;
                }
                // The native Scroller -> PageContent tree invokes inner only after all of these
                // typed-read scopes finish. Existing native scroll/measurement callbacks survive.
                build_scroller(b, scroller, out, window, app)
            })
        }))
        .unwrap_or(false);
        if rendered {
            return out;
        }
    }
    record(Event::NativeFallback, None);
    // SAFETY: no native child was consumed/mutated on refusal. Preserve native cache/layout path.
    unsafe { (b.original)(out, object, window, context) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Counts {
        live: Cell<usize>,
        drops: Cell<usize>,
        wrappers: Cell<usize>,
        views: Cell<usize>,
    }
    unsafe extern "C" fn drop_owner(raw: *mut RawEntity) {
        let counts = unsafe { &*((*raw).rest[0] as *const Counts) };
        counts.live.set(counts.live.get() - 1);
        counts.drops.set(counts.drops.get() + 1);
    }
    unsafe extern "C" fn upgrade(out: *mut RawEntity, input: *const c_void) -> *mut RawEntity {
        let raw = unsafe { *input.cast::<RawEntity>() };
        let c = unsafe { &*(raw.rest[0] as *const Counts) };
        c.live.set(c.live.get() + 1);
        unsafe { out.write(raw) };
        out
    }
    unsafe extern "C" fn clone_entity(
        out: *mut RawEntity,
        input: *const RawEntity,
    ) -> *mut RawEntity {
        unsafe { upgrade(out, input.cast()) }
    }
    unsafe extern "C" fn original(
        out: *mut RawAnyElement,
        _: *mut c_void,
        _: *mut c_void,
        _: *mut RawContext,
    ) -> *mut RawAnyElement {
        out
    }
    unsafe extern "C" fn policy_original(_: *const u8, _: u8, _: *mut c_void) -> u8 {
        0
    }
    unsafe extern "C" fn wrapper_original(
        out: *mut RawAnyElement,
        child: *mut RawAnyElement,
        mode: u8,
        _: *mut c_void,
        app: *mut c_void,
    ) -> *mut RawAnyElement {
        let counts = unsafe { &*app.cast::<Counts>() };
        assert_eq!(mode, 0);
        assert_eq!(counts.live.get(), 3);
        counts.wrappers.set(counts.wrappers.get() + 1);
        unsafe { std::ptr::copy_nonoverlapping(child.cast::<u8>(), out.cast::<u8>(), 32) };
        out
    }
    unsafe extern "C" fn getter_original(_: *mut c_void) -> *const u8 {
        std::ptr::null()
    }
    unsafe extern "C" fn style_new(out: *mut RawStyle) -> *mut RawStyle {
        out
    }
    unsafe extern "C" fn size_full(out: *mut RawStyle, _: *mut RawStyle) -> *mut RawStyle {
        out
    }
    unsafe extern "C" fn view_new(
        out: *mut RawView,
        raw: *mut RawEntity,
        _: *mut RawStyle,
    ) -> *mut RawView {
        let raw = unsafe { *raw };
        let c = unsafe { &*(raw.rest[0] as *const Counts) };
        c.views.set(c.views.get() + 1);
        unsafe {
            out.cast::<u8>()
                .add(0x340)
                .cast::<RawEntity>()
                .write_unaligned(raw)
        };
        out
    }
    unsafe extern "C" fn apply_style(
        out: *mut RawView,
        input: *mut RawView,
        _: *mut RawStyle,
    ) -> *mut RawView {
        let field =
            |at: usize| unsafe { input.cast::<u8>().add(at).cast::<u64>().read_unaligned() };
        assert_eq!((field(0), field(0x10), field(0x290)), (0, 2, 2));
        assert_eq!((field(0x330), field(0x338)), (123, 0x51));
        assert_eq!(
            (field(0x340), field(0x360)),
            (3 + (4u64 << 32), 3 + (4u64 << 32))
        );
        assert_eq!((field(0x368), field(0x370), field(0x378)), (0, 0, 0));
        unsafe { out.write(input.read()) };
        out
    }
    unsafe extern "C" fn inline_any(
        out: *mut RawAnyElement,
        view: *mut RawView,
    ) -> *mut RawAnyElement {
        assert_eq!(
            unsafe {
                view.cast::<u8>()
                    .add(0x368)
                    .cast::<usize>()
                    .read_unaligned()
            },
            456
        );
        unsafe { into_any(out, view) }
    }
    unsafe extern "C" fn into_any(
        out: *mut RawAnyElement,
        view: *mut RawView,
    ) -> *mut RawAnyElement {
        unsafe {
            out.cast::<RawEntity>().write_unaligned(
                view.cast::<u8>()
                    .add(0x340)
                    .cast::<RawEntity>()
                    .read_unaligned(),
            )
        };
        out
    }
    unsafe extern "C" fn mock_offset(_: *const usize, _: f32, _: f32) {}
    struct Reader {
        child: RawEntity,
        reading: Cell<bool>,
    }
    impl ReadOwners for Reader {
        fn child(&mut self, b: &Bindings, _: &OwnedStrong, _: *mut c_void) -> Option<OwnedStrong> {
            self.reading.set(true);
            let mut out = RawEntity::default();
            unsafe { (b.clone)(&raw mut out, &self.child) };
            self.reading.set(false);
            unsafe { OwnedStrong::from_raw(out, b.drop) }
        }
        fn page(&mut self, _: &Bindings, _: &OwnedStrong, _: *mut c_void) -> Option<u8> {
            Some(8)
        }
    }
    #[test]
    fn retained_owners_end_read_scopes_before_build_and_drop_on_native_fallback() {
        let counts = Counts {
            live: Cell::new(0),
            drops: Cell::new(0),
            wrappers: Cell::new(0),
            views: Cell::new(0),
        };
        let user_type = [1, 2];
        let host_type = [3, 4];
        let user = RawEntity {
            lo: 1,
            hi: 2,
            rest: [&counts as *const _ as u64, user_type[0], user_type[1]],
        };
        let child = RawEntity {
            lo: 3,
            hi: 4,
            rest: [&counts as *const _ as u64, host_type[0], host_type[1]],
        };
        let mut b = Bindings {
            metadata: Metadata {
                call: 0,
                render: 0,
                caller: 0,
                user_type: user_type.map(|v| v as u64),
                host_type: host_type.map(|v| v as u64),
                page_area_type: [5, 6],
                host_field: 0x50,
                host_field_witness: 0,
                page_offset: 0x65c,
                entity_clone: 0,
                clone_output_witness: 0,
                upgrade: 0,
                strong_drop: 0,
                policy: 0,
                policy_call: 0,
                policy_dispatch: 0,
                policy_weak_offset: 0,
                wrapper: 0,
                wrapper_getter: 0,
                wrapper_table: 0,
                scroller: settings_page_area_locators::Scroller {
                    bundle: 0x120,
                    entity_field: 0x180,
                    bundle_witness: 0,
                    scroller_type: [7, 8],
                    content_type: [9, 10],
                    style_new: 0,
                    size_full: 0,
                    view_new: 0,
                    inline: None,
                    into_any: 0,
                    inner_call: 0,
                    inner_render: 0,
                    root_wrapper: 0,
                    reset_offset: 0,
                    reset_service: 0,
                    handle_field: 0x30,
                    reset_witness: 0,
                    validation: Vec::new(),
                },
            },
            upgrade,
            clone: clone_entity,
            drop: drop_owner,
            original,
            policy: policy_original,
            wrapper: wrapper_original,
            getter: getter_original,
            inner: original,
            style_new,
            size_full,
            view_new: ViewBuilder::Constructor(view_new),
            into_any,
            set_offset: mock_offset,
        };
        let mut reader = Reader {
            child,
            reading: Cell::new(false),
        };
        let app = std::ptr::dangling_mut::<u8>().cast();
        let pick = unsafe {
            selection(
                &b,
                &mut reader,
                (&raw const user).cast_mut().cast(),
                app,
                |owner, page| {
                    assert_eq!(owner.lo, 3);
                    assert_eq!(page, 8);
                    Some(Tab::Main)
                },
            )
        };
        assert!(build_selected(pick, |selected| {
            assert_eq!(selected.tab, Tab::Main);
            assert!(!reader.reading.get());
            assert_eq!(counts.live.get(), 2);
            let mut retained = RawEntity::default();
            unsafe { (b.clone)(&raw mut retained, &child) };
            let scroller = unsafe { OwnedStrong::from_raw(retained, b.drop) }.unwrap();
            let mut out = std::mem::MaybeUninit::<RawAnyElement>::uninit();
            assert!(build_scroller(
                &b,
                scroller,
                out.as_mut_ptr(),
                app,
                (&raw const counts).cast_mut().cast()
            ));
            assert_eq!(
                (counts.live.get(), counts.views.get(), counts.wrappers.get()),
                (3, 1, 1)
            );
            // Simulate the returned native View's one final Entity drop.
            unsafe { drop_owner(out.as_mut_ptr().cast()) };
            true
        }));
        assert_eq!((counts.live.get(), counts.drops.get()), (0, 3));
        let native = unsafe {
            selection(
                &b,
                &mut reader,
                (&raw const user).cast_mut().cast(),
                app,
                |_, _| None,
            )
        };
        assert!(!build_selected(native, |_| panic!(
            "native route must forward without building"
        )));
        assert_eq!((counts.live.get(), counts.drops.get()), (0, 5));
        let refusal = unsafe {
            selection(
                &b,
                &mut reader,
                (&raw const user).cast_mut().cast(),
                app,
                |_, _| Some(Tab::Main),
            )
        };
        assert!(!build_selected(refusal, |_| false));
        assert_eq!((counts.live.get(), counts.drops.get()), (0, 7));
        assert_eq!(counts.wrappers.get(), 1);
        assert!(unsafe {
            owned_policy(&b, (&raw const child).cast(), 8, |_, page| {
                assert_eq!(page, 8);
                Some(Tab::Main)
            })
        });
        assert!(!unsafe { owned_policy(&b, (&raw const child).cast(), 8, |_, _| None) });
        assert_eq!((counts.live.get(), counts.drops.get()), (0, 9));

        b.view_new = ViewBuilder::Inline(
            settings_page_area_locators::InlineView {
                name: 123,
                thunk: 456,
            },
            apply_style,
        );
        b.into_any = inline_any;
        let owners = unsafe {
            selection(
                &b,
                &mut reader,
                (&raw const user).cast_mut().cast(),
                app,
                |_, _| Some(Tab::Main),
            )
        }
        .unwrap();
        let mut retained = RawEntity::default();
        unsafe { (b.clone)(&raw mut retained, &child) };
        let scroller = unsafe { OwnedStrong::from_raw(retained, b.drop) }.unwrap();
        let mut out = std::mem::MaybeUninit::<RawAnyElement>::uninit();
        assert!(build_scroller(
            &b,
            scroller,
            out.as_mut_ptr(),
            app,
            (&raw const counts).cast_mut().cast()
        ));
        assert_eq!((counts.live.get(), counts.wrappers.get()), (3, 2));
        unsafe { drop_owner(out.as_mut_ptr().cast()) };
        drop(owners);
        assert_eq!((counts.live.get(), counts.drops.get()), (0, 12));
    }
}
