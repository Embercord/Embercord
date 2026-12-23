//! Shared official ordinary Reply projection. Preparation only; no startup hooks.
//! Native Message owners are dropped before the clean cached Store guard begins.
use serde::{Deserialize, Serialize};
use crate::{
    context_menu_official_locators::{ContributionMetadata, Metadata as MenuMetadata},
    message_actions::{official_locators as locators, official_store},
    native_entities::{RawContext, RawEntity},
    no_reply_mention::ReplyStore,
    reference_scan::ReferenceScan,
};
use locators::{
    Facts, FactsLayout, MessageStorage, ReplyAbi, SnapshotAbi, SnapshotDrop, SnapshotGetter,
    ViewAppSnapshotGetter,
};
crate::fn_ptr_addr!(locators::SnapshotDrop, snapshot_drop_addr);
crate::fn_ptr_addr!(locators::SnapshotGetter, snapshot_getter_addr);
crate::fn_ptr_addr!(locators::ViewAppSnapshotGetter, view_app_snapshot_getter_addr);
use phoenix_hook::x86;
use std::{ffi::c_void, marker::PhantomData, rc::Rc};
#[derive(Clone, Copy, Serialize, Deserialize)]
enum GetSnapshot {
    #[serde(with = "snapshot_getter_addr")]
    Tuple(SnapshotGetter),
    #[serde(with = "view_app_snapshot_getter_addr")]
    ViewApp(ViewAppSnapshotGetter),
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotApi {
    get: GetSnapshot,
    #[serde(with = "snapshot_drop_addr")]
    drop: SnapshotDrop,
    layout: FactsLayout,
    expected_type: [u64; 2],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    metadata: locators::Metadata,
    snapshot: SnapshotApi,
    cache: official_store::Prepared,
}
impl Prepared {
    pub fn metadata(&self) -> &locators::Metadata {
        &self.metadata
    }
    pub fn cache_metadata(&self) -> &official_store::Metadata {
        self.cache.metadata()
    }
    /// Use only the genuine ordinary call's already-leased typed UI tuple. No
    /// second entity update or retained native pointer is constructed.
    /// # Safety
    /// UI thread only. View/Window/Context must come from the original ordinary
    /// Reply call under its enclosing exclusive ChatPane lease. No extra
    /// Store/UI lease may be held by the caller.
    pub unsafe fn with_policy<R>(
        &self,
        view: *mut c_void,
        window: *mut c_void,
        context: *mut c_void,
        message_id: u64,
        policy: impl FnOnce(Facts, &dyn ReplyStore) -> R,
    ) -> Option<R> {
        // SAFETY: the native call origin plus complete Context/type/channel guards
        // bind this tuple. This copies/drops Message before entering any Store read.
        unsafe {
            snapshot_then(
                self.snapshot,
                [view, window, context],
                message_id,
                |facts, triple| {
                    self.cache
                        .with_borrowed(triple, |store| policy(facts, store))
                },
            )
        }
    }
}
struct OwnedSnapshot {
    raw: MessageStorage,
    drop: SnapshotDrop,
    _ui: PhantomData<Rc<()>>,
}
impl Drop for OwnedSnapshot {
    fn drop(&mut self) {
        unsafe { (self.drop)(self.raw.as_mut_ptr()) }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    app: *mut c_void,
    weak: RawEntity,
    channel: u64,
}
unsafe fn identity(triple: &[*mut c_void; 3], expected: [u64; 2]) -> Option<Identity> {
    if triple.iter().any(|p| p.is_null()) {
        return None;
    }
    let view = triple[0].cast::<u8>();
    let context = triple[2].cast::<RawContext>();
    // SAFETY: this is the already-borrowed Context created by the native typed
    // closure. RawEntity contains initialized key/map/type scalar fields only;
    // copying it retains/drops nothing and it never escapes this synchronous call.
    let app = unsafe { std::ptr::addr_of!((*context).app).read_unaligned() };
    let weak_pointer = unsafe { std::ptr::addr_of!((*context).weak) };
    if unsafe { weak_pointer.cast::<u32>().read_unaligned() } == 0 {
        return None;
    }
    let weak = unsafe { weak_pointer.read_unaligned() };
    if app.is_null()
        || weak.lo == 0
        || weak.rest[0] == 0
        || weak.rest[0] == u64::MAX
        || weak.rest[1..] != expected
    {
        return None;
    }
    if unsafe { view.cast::<u32>().read_unaligned() } != 1 {
        return None;
    }
    let channel = unsafe { view.add(8).cast::<u64>().read_unaligned() };
    (channel != 0).then_some(Identity { app, weak, channel })
}
unsafe fn snapshot_then<R>(
    api: SnapshotApi,
    triple: [*mut c_void; 3],
    message_id: u64,
    read: impl FnOnce(Facts, &[*mut c_void; 3]) -> Option<R>,
) -> Option<R> {
    let before = unsafe { identity(&triple, api.expected_type) }?;
    let mut raw = MessageStorage::uninit();
    // SAFETY: both verified getters use this View and its typed Context
    // and initialize either owned Some(Message2b0) or only the None tag2.
    unsafe {
        match api.get {
            GetSnapshot::Tuple(get) => get(raw.as_mut_ptr(), &triple, message_id),
            GetSnapshot::ViewApp(get) => get(raw.as_mut_ptr(), triple[0], message_id, before.app),
        }
    };
    if unsafe { raw.as_ptr().cast::<u32>().read_unaligned() } == 2 {
        return None;
    }
    let snapshot = OwnedSnapshot {
        raw,
        drop: api.drop,
        _ui: PhantomData,
    };
    let facts = unsafe { snapshot.raw.project(&api.layout, message_id) }?;
    if facts.channel_id != before.channel
        || unsafe { identity(&triple, api.expected_type) } != Some(before)
    {
        return None;
    }
    drop(snapshot);
    read(facts, &triple)
}
pub fn prepare_scanned(
    scan: &ReferenceScan<'_, '_>,
    menu: &MenuMetadata,
    contribution: &ContributionMetadata,
) -> Result<Prepared, String> {
    let metadata = locators::locate_scanned(scan, menu, contribution)?;
    validate_context_binding(scan, &metadata)?;
    let cache = official_store::prepare_scanned(scan, &metadata)?;
    // SAFETY: the shared locator proves exact native owned-output and drop ABIs.
    let snapshot = unsafe {
        SnapshotApi {
            get: match metadata.snapshot.abi {
                SnapshotAbi::Tuple => {
                    GetSnapshot::Tuple(std::mem::transmute::<usize, SnapshotGetter>(
                        metadata.snapshot.getter,
                    ))
                }
                SnapshotAbi::ViewApp => {
                    GetSnapshot::ViewApp(std::mem::transmute::<usize, ViewAppSnapshotGetter>(
                        metadata.snapshot.getter,
                    ))
                }
            },
            drop: std::mem::transmute::<usize, SnapshotDrop>(metadata.snapshot.drop),
            layout: metadata.facts,
            expected_type: metadata.chat_pane_type,
        }
    };
    Ok(Prepared {
        metadata,
        snapshot,
        cache,
    })
}
fn validate_context_binding(
    s: &ReferenceScan<'_, '_>,
    m: &locators::Metadata,
) -> Result<(), String> {
    let (a, b) = s
        .function_bounds(m.update_closure)
        .ok_or("official Reply Context closure unavailable")?;
    if a != m.update_closure
        || b - a > 0x100
        || size_of::<RawEntity>() != 32
        || size_of::<RawContext>() != 40
        || std::mem::offset_of!(RawContext, weak) != 8
    {
        return Err("official Reply Context layout changed".into());
    }
    let lines = x86::disasm(
        s.read(a, b - a)
            .ok_or("official Reply Context body unavailable")?,
        a,
        usize::MAX,
    );
    let clone = lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .find(|&f| s.is_code(f))
        .ok_or("official Reply Context weak clone absent")?;
    let code = x86::disasm(
        s.read(clone, 48)
            .ok_or("official Reply Context weak clone unavailable")?,
        clone,
        14,
    );
    for text in [
        "movsd xmm0,[rdx]",
        "mov rax,[rdx+8]",
        "lock inc qword ptr [rax+8]",
        "movlps [rcx],xmm0",
        "movups xmm0,[rdx+10h]",
        "movups [rcx+10h],xmm0",
        "mov [rcx+8],rax",
    ] {
        if !code.iter().any(|l| l.text == text) {
            return Err("official Reply Context identity/type clone changed".into());
        }
    }
    let app_binding = match m.abi {
        ReplyAbi::Explicit => "mov [r12-8],r14",
        ReplyAbi::Tuple => "mov [r15-8],rbx",
    };
    if clone != m.context.weak_clone || !lines.iter().any(|l| l.text == app_binding) {
        return Err("official Reply Context App binding changed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    #[repr(C)]
    struct View {
        tag: u64,
        channel: u64,
        fixture: *const Fixture,
    }
    struct Fixture {
        view: View,
        context: RawContext,
        author: [u8; 0x40],
        id: Cell<u64>,
        some: Cell<bool>,
        events: RefCell<Vec<&'static str>>,
    }
    impl Fixture {
        fn new() -> Box<Self> {
            let mut f = Box::new(Self {
                view: View {
                    tag: 1,
                    channel: 19,
                    fixture: std::ptr::null(),
                },
                context: RawContext {
                    app: std::ptr::null_mut(),
                    weak: RawEntity {
                        lo: 1,
                        hi: 2,
                        rest: [0, 7, 11],
                    },
                },
                author: [0; 0x40],
                id: Cell::new(17),
                some: Cell::new(true),
                events: RefCell::new(Vec::new()),
            });
            let p = &raw const *f;
            f.view.fixture = p;
            f.context.app = p.cast_mut().cast();
            f.context.weak.rest[0] = p as u64;
            unsafe {
                f.author
                    .as_mut_ptr()
                    .cast::<*const Fixture>()
                    .write_unaligned(p);
                f.author
                    .as_mut_ptr()
                    .add(0x38)
                    .cast::<u64>()
                    .write_unaligned(23);
            }
            f
        }
        fn triple(&mut self) -> [*mut c_void; 3] {
            [
                (&raw mut self.view).cast(),
                (&raw mut self.view).cast(),
                (&raw mut self.context).cast(),
            ]
        }
        fn api() -> SnapshotApi {
            SnapshotApi {
                get: GetSnapshot::Tuple(get),
                drop: drop_message,
                layout: FactsLayout {
                    message_id: 0x1e8,
                    channel_id: 0x1f0,
                    author_owner: 0x1d0,
                    author_id: 0x38,
                    debug_user: 0,
                    serialized_user: 0,
                    author_field_witness: 0,
                    author_id_witness: 0,
                },
                expected_type: [7, 11],
            }
        }
    }
    unsafe extern "C" fn get(
        out: *mut MessageStorage,
        triple: *const [*mut c_void; 3],
        _: u64,
    ) -> *mut MessageStorage {
        let view = unsafe { &*(*triple)[0].cast::<View>() };
        unsafe { emit_snapshot(out, &*view.fixture) }
    }
    unsafe extern "C" fn get_view_app(
        out: *mut MessageStorage,
        view: *mut c_void,
        id: u64,
        app: *mut c_void,
    ) -> *mut MessageStorage {
        let view = unsafe { &*view.cast::<View>() };
        let fixture = unsafe { &*view.fixture };
        // Check arguments after returning from the mock native ABI.
        let event = if std::ptr::eq(view.fixture, app.cast::<Fixture>()) && id == 17 {
            "current-snapshot"
        } else {
            "snapshot-arguments-mismatch"
        };
        fixture.events.borrow_mut().push(event);
        unsafe { emit_snapshot(out, fixture) }
    }
    unsafe fn emit_snapshot(out: *mut MessageStorage, f: &Fixture) -> *mut MessageStorage {
        f.events.borrow_mut().push("snapshot");
        let p = out.cast::<u8>();
        if f.some.get() {
            unsafe {
                p.cast::<u32>().write_unaligned(0);
                p.add(0x1e8).cast::<u64>().write_unaligned(f.id.get());
                p.add(0x1f0).cast::<u64>().write_unaligned(19);
                p.add(0x1d0)
                    .cast::<*const u8>()
                    .write_unaligned(f.author.as_ptr());
            }
        } else {
            unsafe { p.cast::<u64>().write_unaligned(2) }
        }
        out
    }
    unsafe extern "C" fn drop_message(message: *mut MessageStorage) {
        let p = unsafe {
            message
                .cast::<u8>()
                .add(0x1d0)
                .cast::<*const u8>()
                .read_unaligned()
        };
        let f = unsafe { &*p.cast::<*const Fixture>().read_unaligned() };
        f.events.borrow_mut().push("drop-snapshot");
    }
    struct Store<'a>(&'a Fixture);
    impl Drop for Store<'_> {
        fn drop(&mut self) {
            self.0.events.borrow_mut().push("drop-cache")
        }
    }
    #[test]
    fn current_snapshot_passes_view_id_and_typed_context_app() {
        let mut f = Fixture::new();
        let triple = f.triple();
        let api = SnapshotApi {
            get: GetSnapshot::ViewApp(get_view_app),
            ..Fixture::api()
        };
        let result = unsafe {
            snapshot_then(api, triple, 17, |facts, _| {
                f.events.borrow_mut().push("policy");
                Some(facts.author_id)
            })
        };
        assert_eq!(result, Some(23));
        assert_eq!(
            &*f.events.borrow(),
            &["current-snapshot", "snapshot", "drop-snapshot", "policy"]
        );
        f.events.borrow_mut().clear();
        f.some.set(false);
        assert_eq!(
            unsafe { snapshot_then(api, triple, 17, |_, _| Some(())) },
            None
        );
        assert_eq!(&*f.events.borrow(), &["current-snapshot", "snapshot"]);
    }
    #[test]
    fn snapshot_lifetime_and_context_refusal() {
        let mut f = Fixture::new();
        let triple = f.triple();
        let api = Fixture::api();
        let out = unsafe {
            snapshot_then(api, triple, 17, |facts, _| {
                f.events.borrow_mut().push("cache");
                let _cache = Store(&f);
                assert_eq!(
                    facts,
                    Facts {
                        message_id: 17,
                        channel_id: 19,
                        author_id: 23
                    }
                );
                Some(false)
            })
        };
        assert_eq!(out, Some(false));
        assert_eq!(
            &*f.events.borrow(),
            &["snapshot", "drop-snapshot", "cache", "drop-cache"]
        );
        f.events.borrow_mut().clear();
        f.id.set(18);
        assert_eq!(
            unsafe {
                snapshot_then(api, triple, 17, |_, _| {
                    f.events.borrow_mut().push("cache");
                    Some(1)
                })
            },
            None
        );
        assert_eq!(&*f.events.borrow(), &["snapshot", "drop-snapshot"]);
        f.events.borrow_mut().clear();
        f.some.set(false);
        assert_eq!(
            unsafe { snapshot_then(api, triple, 17, |_, _| Some(1)) },
            None
        );
        assert_eq!(&*f.events.borrow(), &["snapshot"]);
        f.events.borrow_mut().clear();
        f.some.set(true);
        f.id.set(17);
        f.context.weak.rest[2] = 12;
        let triple = f.triple();
        assert_eq!(
            unsafe { snapshot_then(api, triple, 17, |_, _| Some(1)) },
            None
        );
        assert!(f.events.borrow().is_empty());
        f.context.weak.rest[2] = 11;
        let triple = f.triple();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            snapshot_then::<()>(api, triple, 17, |_, _| {
                f.events.borrow_mut().push("cache");
                let _cache = Store(&f);
                panic!("fixture policy failure")
            })
        }));
        assert!(result.is_err());
        assert_eq!(
            &*f.events.borrow(),
            &["snapshot", "drop-snapshot", "cache", "drop-cache"]
        );
    }
}

