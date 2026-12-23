//! Frame-only clean cached Store reads from an actual native Settings Context.
//! No publication, synthetic Context, Reply tuple, detached capture, scheduler or account action.
use crate::{
    message_actions::official_store::{CachedChannel, Metadata as Cache},
    native_entities::{RawContext, RawEntity},
    reference_scan::ReferenceScan,
};
use std::{ffi::c_void, marker::PhantomData, mem::MaybeUninit, rc::Rc};
#[path = "settings_store_locators.rs"]
mod locators;

/// Only the later source-proved Settings hook may construct this borrowed capability. Keeping
/// this frame does not retain App or authorize use after that native callback returns.
pub(crate) struct NativeSettingsFrame<'a> {
    context: &'a RawContext,
    owner: &'a RawEntity,
    window: *mut c_void,
    _ui: PhantomData<Rc<()>>,
}
impl<'a> NativeSettingsFrame<'a> {
    /// # Safety
    /// Both values are the actual current HostState/UserSettings Context and complete owner
    /// identity proved by the native Settings callback's typed frame. The callback remains live,
    /// on the UI thread, with exclusive App. `window` is that SAME callback's actual Window;
    /// none of these arguments may be reconstructed from App/IDs or foreground-window state.
    pub(crate) unsafe fn from_native_callback(
        context: &'a RawContext,
        owner: &'a RawEntity,
        window: *mut c_void,
    ) -> Self {
        Self {
            context,
            owner,
            window,
            _ui: PhantomData,
        }
    }
    pub(crate) fn matches_types(&self, types: [[u64; 2]; 2]) -> bool {
        let actual = &self.context.weak;
        !self.window.is_null()
            && !self.context.app.is_null()
            && actual == self.owner
            && actual.lo != 0
            && actual.rest[0] != 0
            && actual.rest[0] != u64::MAX
            && types.iter().any(|expected| actual.rest[1..] == *expected)
    }
    /// Borrowed native arguments only for this actual frame. Consumers may copy scalars inside
    /// a validated owner scope, but must never retain these pointers or fabricate a new Context.
    pub(crate) fn window_app(&self) -> (*mut c_void, *mut c_void) {
        (self.window, self.context.app)
    }
}
#[repr(C, align(8))]
struct Node([MaybeUninit<u8>; 0x38], PhantomData<Rc<()>>);
#[repr(C, align(16))]
struct Guard([MaybeUninit<u8>; 32], PhantomData<Rc<()>>);
type Lookup = unsafe extern "C" fn(*const RawContext) -> *const u8;
type CloneNode = unsafe extern "C" fn(*mut Node, *const u8) -> *mut Node;
type DropNode = unsafe extern "C" fn(*mut Node);
type TryRead = unsafe extern "C" fn(*mut Guard, *mut u8, *const c_void) -> *mut Guard;
type DropRead = unsafe extern "C" fn(*mut Guard);
type ChannelLookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
struct Symbols {
    metadata: locators::Metadata,
    cache: Cache,
    lookup: Lookup,
    clone_node: CloneNode,
    drop_node: DropNode,
    try_read: TryRead,
    drop_read: DropRead,
    channel: ChannelLookup,
}
pub(crate) struct Prepared(Symbols);
pub(crate) fn prepare_scanned(
    s: &ReferenceScan<'_, '_>,
    section: usize,
    cache: &Cache,
) -> Result<Prepared, String> {
    let m = locators::locate_scanned(s, section, cache)?;
    // SAFETY: strict source proofs join complete native signatures and ownership, without
    // invoking any of these functions during preparation. Ordinary Store reads are not cast.
    Ok(Prepared(unsafe {
        Symbols {
            metadata: m,
            cache: *cache,
            lookup: std::mem::transmute::<usize, Lookup>(m.lookup),
            clone_node: std::mem::transmute::<usize, CloneNode>(m.clone_node),
            drop_node: std::mem::transmute::<usize, DropNode>(m.drop_node),
            try_read: std::mem::transmute::<usize, TryRead>(cache.try_read),
            drop_read: std::mem::transmute::<usize, DropRead>(cache.read_drop),
            channel: std::mem::transmute::<usize, ChannelLookup>(cache.channel_lookup),
        }
    }))
}
struct NodeOwner {
    raw: Node,
    drop: DropNode,
}
impl Drop for NodeOwner {
    fn drop(&mut self) {
        unsafe { (self.drop)(&raw mut self.raw) }
    }
}
struct ReadOwner {
    raw: Guard,
    drop: DropRead,
}
impl Drop for ReadOwner {
    fn drop(&mut self) {
        unsafe { (self.drop)(&raw mut self.raw) }
    }
}
impl Prepared {
    pub(crate) fn metadata(&self) -> &locators::Metadata {
        &self.0.metadata
    }
    pub(crate) fn settings_types(&self) -> [[u64; 2]; 2] {
        [self.0.metadata.host_type, self.0.metadata.user_type]
    }
    fn accepts_frame(&self, frame: &NativeSettingsFrame<'_>) -> bool {
        frame.matches_types(self.settings_types())
    }
    /// Render-time MultiCallCompanion target from one actual native Settings frame. Selection
    /// copies only the current text-channel scalar under its separate Workspace owner scope;
    /// that scope has ended before the same frame can acquire a clean cached Store read.
    /// Outer None is unavailable/refused, Some(None) is a known missing target. Only owned text
    /// escapes; this does not arm a watch, navigate, publish state or retain native frame pointers.
    /// # Safety
    /// `frame` is the current source-proved Settings callback's actual Context/owner/Window.
    /// Hold no additional model/Store lease or caller-acquired owner scope. The native typed
    /// Settings Self lease is permitted; no entity Context may be reconstructed from App or IDs.
    pub(crate) unsafe fn copy_multicall_current_url_from_frame(
        &self,
        selected: &crate::selected_channel_official::Prepared,
        frame: NativeSettingsFrame<'_>,
    ) -> Option<Option<String>> {
        unsafe {
            self.copy_multicall_with_selected(frame, |frame| selected.copy_current_text_id(frame))
        }
    }
    // Keep the sequential boundary shared with the synthetic owner-scope fixture. The selector
    // returns an owned scalar, never a borrow, and its error must not become a known empty ID.
    unsafe fn copy_multicall_with_selected<E>(
        &self,
        frame: NativeSettingsFrame<'_>,
        select: impl FnOnce(&NativeSettingsFrame<'_>) -> Result<Option<u64>, E>,
    ) -> Option<Option<String>> {
        if !self.accepts_frame(&frame) {
            return None;
        }
        let selected = select(&frame).ok()?;
        unsafe { self.copy_multicall_current_url(frame, selected) }
    }
    /// MultiCallCompanion's render-time Open current target, copied before any GPUI building.
    /// The caller supplies the separately proved current text-channel scalar; never substitute
    /// a voice channel, render-history value or guessed Workspace route. Outer None means the
    /// source/read is unavailable; Some(None) means known no selection or no cached Channel.
    /// The result owns every byte and can safely enter the later panel/render callback.
    /// # Safety
    /// Same actual native Settings-frame and pure projection requirements as with_settings_context.
    pub(crate) unsafe fn copy_multicall_current_url(
        &self,
        frame: NativeSettingsFrame<'_>,
        selected_text_id: Option<u64>,
    ) -> Option<Option<String>> {
        if !self.accepts_frame(&frame) {
            return None;
        }
        let Some(id) = selected_text_id else {
            return Some(None);
        };
        if id == 0 {
            return None;
        }
        unsafe {
            self.with_settings_context(frame, |read| match read.channel(id)? {
                CachedChannel::NotCached => Some(None),
                CachedChannel::Cached { id, guild } => {
                    let channel = embercord_features::multi_call_companion::Channel {
                        id: id.to_string(),
                        guild_id: guild.map(|id| id.to_string()),
                        name: None,
                    };
                    Some(
                        embercord_features::multi_call_companion::current_channel_url(Some(
                            &channel,
                        )),
                    )
                }
            })
        }?
    }
    /// The frame is consumed synchronously. An owned native node bounds the Store allocation;
    /// the clean guard always drops before that node, including early return and Rust unwinding.
    /// # Safety
    /// Same live native-frame contract as NativeSettingsFrame. Hold no other Store lease or
    /// additional caller-acquired entity scope. The native Settings frame's existing typed
    /// Self lease is permitted by the independently proved native context-clone callers; this
    /// path never reacquires that entity. The projection must not invoke GPUI, App/model updates,
    /// network/account actions, nested Store access or retain borrowed native pointers.
    pub(crate) unsafe fn with_settings_context<R>(
        &self,
        frame: NativeSettingsFrame<'_>,
        read: impl for<'a> FnOnce(&CachedRead<'a>) -> R,
    ) -> Option<R> {
        let s = &self.0;
        let m = &s.metadata;
        let c = &s.cache;
        // Check COMPLETE identity and the concrete native TypeId before even attempting the
        // native context lookup. Matching layout or a nonzero weak ID alone is insufficient.
        if !self.accepts_frame(&frame) {
            return None;
        }
        let borrowed = unsafe { (s.lookup)(frame.context) };
        if borrowed.is_null() {
            return None;
        }
        let mut node = Node([MaybeUninit::uninit(); 0x38], PhantomData);
        unsafe { (s.clone_node)(&raw mut node, borrowed) };
        let owner = NodeOwner {
            raw: node,
            drop: s.drop_node,
        };
        // Only source-initialized active Store Arc storage is projected from the opaque node.
        let store = unsafe {
            owner
                .raw
                .0
                .as_ptr()
                .cast::<u8>()
                .add(m.node_store)
                .cast::<*mut u8>()
                .read_unaligned()
        };
        if store.is_null() {
            return None;
        }
        let state_owner = unsafe { store.add(c.owner_state).cast::<*mut u8>().read_unaligned() };
        if state_owner.is_null() {
            return None;
        }
        let lock = unsafe { state_owner.add(c.lock_offset) };
        let mut guard = Guard([MaybeUninit::uninit(); 32], PhantomData);
        unsafe { (s.try_read)(&raw mut guard, lock, c.location as *const c_void) };
        let mode = unsafe { guard.0.as_ptr().cast::<u8>().add(c.none_offset).read() };
        // Native None initializes ONLY its niche byte; no first-word read or guard drop.
        if mode == c.none {
            return None;
        }
        // No ownership interpretation is available for any unproved representation.
        if mode != 0 {
            return None;
        }
        let guard = ReadOwner {
            raw: guard,
            drop: s.drop_read,
        };
        let actual = unsafe { guard.raw.0.as_ptr().cast::<*const u8>().read_unaligned() };
        if actual != lock {
            return None;
        }
        let lease = CachedRead {
            state: unsafe { actual.add(c.state_offset) },
            symbols: s,
            _guard: PhantomData,
        };
        let copied = read(&lease);
        drop(guard);
        drop(owner);
        Some(copied)
    }
}
/// Pure cached projections only. No raw Store, App, native guard or native pointer is exposed.
/// User/channel names, current-user IDs and voice facts remain unavailable until separately proved.
pub(crate) struct CachedRead<'a> {
    state: *const u8,
    symbols: &'a Symbols,
    _guard: PhantomData<&'a ReadOwner>,
}
impl CachedRead<'_> {
    pub(crate) fn channel(&self, id: u64) -> Option<CachedChannel> {
        let s = self.symbols;
        let c = &s.cache;
        unsafe {
            let value = (s.channel)(self.state.add(c.channels).cast(), &id);
            if value.is_null() {
                return Some(CachedChannel::NotCached);
            }
            let guild = match value.add(c.guild_tag).cast::<u64>().read_unaligned() {
                0 => None,
                1 => {
                    let guild = value.add(c.guild_id).cast::<u64>().read_unaligned();
                    if guild == 0 {
                        return None;
                    }
                    Some(guild)
                }
                _ => return None,
            };
            let id = value.add(c.channel_id).cast::<u64>().read_unaligned();
            (id != 0).then_some(CachedChannel::Cached { id, guild })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    struct Fixture {
        store: Box<[MaybeUninit<u8>; 0x7b8]>,
        inner: Box<[MaybeUninit<u8>; 0x30]>,
        channel: [MaybeUninit<u8>; 0x60],
        identity: RawEntity,
        present: Cell<bool>,
        clean: Cell<bool>,
        workspace_live: Cell<bool>,
        store_during_workspace: Cell<bool>,
        events: RefCell<Vec<&'static str>>,
    }
    impl Fixture {
        fn new() -> Box<Self> {
            let mut f = Box::new(Self {
                store: Box::new([MaybeUninit::uninit(); 0x7b8]),
                inner: Box::new([MaybeUninit::uninit(); 0x30]),
                channel: [MaybeUninit::uninit(); 0x60],
                identity: RawEntity {
                    lo: 1,
                    hi: 2,
                    rest: [3, 7, 8],
                },
                present: Cell::new(true),
                clean: Cell::new(true),
                workspace_live: Cell::new(false),
                store_during_workspace: Cell::new(false),
                events: RefCell::new(Vec::new()),
            });
            let p = &raw const *f;
            unsafe {
                let store = f.store.as_mut_ptr().cast::<u8>();
                let inner = f.inner.as_mut_ptr().cast::<u8>();
                store.cast::<*const Fixture>().write_unaligned(p);
                store.add(0x7b0).cast::<*mut u8>().write_unaligned(inner);
                inner.add(0x10).cast::<*const Fixture>().write_unaligned(p);
                inner.add(0x20).cast::<*const Fixture>().write_unaligned(p);
                f.channel.as_mut_ptr().cast::<u64>().write_unaligned(0);
                f.channel
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(0x58)
                    .cast::<u64>()
                    .write_unaligned(17);
            }
            f
        }
        fn context(&self) -> RawContext {
            RawContext {
                app: (self as *const Self).cast_mut().cast(),
                weak: self.identity,
            }
        }
        fn prepared(&self) -> Prepared {
            let mut metadata: locators::Metadata = unsafe { std::mem::zeroed() };
            metadata.host_type = [7, 8];
            metadata.user_type = [9, 10];
            metadata.node_bytes = 0x38;
            metadata.node_store = 0x20;
            let mut cache: Cache = unsafe { std::mem::zeroed() };
            cache.owner_state = 0x7b0;
            cache.lock_offset = 0x10;
            cache.state_offset = 0x10;
            cache.none_offset = 24;
            cache.none = 0xff;
            cache.channel_id = 0x58;
            cache.guild_id = 8;
            Prepared(Symbols {
                metadata,
                cache,
                lookup,
                clone_node,
                drop_node,
                try_read,
                drop_read,
                channel,
            })
        }
    }
    unsafe fn fixture_word<'a>(p: *const u8) -> &'a Fixture {
        unsafe { &*p.cast::<*const Fixture>().read_unaligned() }
    }
    unsafe extern "C" fn lookup(context: *const RawContext) -> *const u8 {
        let f = unsafe { &*(*context).app.cast::<Fixture>() };
        if f.workspace_live.get() {
            f.store_during_workspace.set(true);
        }
        f.events.borrow_mut().push("lookup");
        if f.present.get() {
            (f as *const Fixture).cast()
        } else {
            std::ptr::null()
        }
    }
    unsafe extern "C" fn clone_node(out: *mut Node, borrowed: *const u8) -> *mut Node {
        let f = unsafe { &*borrowed.cast::<Fixture>() };
        f.events.borrow_mut().push("clone-node");
        unsafe {
            out.cast::<u8>()
                .add(0x20)
                .cast::<*const u8>()
                .write_unaligned(f.store.as_ptr().cast())
        };
        out
    }
    unsafe extern "C" fn drop_node(node: *mut Node) {
        let store = unsafe {
            node.cast::<u8>()
                .add(0x20)
                .cast::<*const u8>()
                .read_unaligned()
        };
        unsafe { fixture_word(store) }
            .events
            .borrow_mut()
            .push("drop-node");
    }
    unsafe extern "C" fn try_read(out: *mut Guard, lock: *mut u8, _: *const c_void) -> *mut Guard {
        let f = unsafe { fixture_word(lock) };
        f.events.borrow_mut().push("try-clean");
        unsafe {
            if f.clean.get() {
                out.cast::<*mut u8>().write_unaligned(lock);
                out.cast::<u8>().add(24).write(0)
            } else {
                out.cast::<u8>().add(24).write(0xff)
            }
        };
        out
    }
    unsafe extern "C" fn drop_read(guard: *mut Guard) {
        let lock = unsafe { guard.cast::<*const u8>().read_unaligned() };
        unsafe { fixture_word(lock) }
            .events
            .borrow_mut()
            .push("drop-read");
    }
    unsafe extern "C" fn channel(map: *const c_void, id: *const u64) -> *const u8 {
        let f = unsafe { fixture_word(map.cast()) };
        if unsafe { *id } == 17 {
            f.channel.as_ptr().cast()
        } else {
            std::ptr::null()
        }
    }
    #[test]
    fn combined_frame_projection_propagates_unavailable_and_ends_workspace_before_store() {
        struct WorkspaceScope<'a>(&'a Fixture);
        impl Drop for WorkspaceScope<'_> {
            fn drop(&mut self) {
                self.0.workspace_live.set(false);
                self.0.events.borrow_mut().push("drop-workspace");
            }
        }
        let f = Fixture::new();
        let prepared = f.prepared();
        let context = f.context();
        let frame = || unsafe {
            NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app)
        };
        assert_eq!(
            unsafe {
                prepared
                    .copy_multicall_with_selected(frame(), |_| Err::<Option<u64>, _>("unavailable"))
            },
            None
        );
        assert!(f.events.borrow().is_empty());

        let select = |_: &NativeSettingsFrame<'_>| {
            f.workspace_live.set(true);
            f.events.borrow_mut().push("workspace");
            let _scope = WorkspaceScope(&f);
            Ok::<_, ()>(Some(17))
        };
        let copied = unsafe { prepared.copy_multicall_with_selected(frame(), select) };
        assert_eq!(
            copied,
            Some(Some("https://discord.com/channels/@me/17".into()))
        );
        assert_eq!(
            &*f.events.borrow(),
            &[
                "workspace",
                "drop-workspace",
                "lookup",
                "clone-node",
                "try-clean",
                "drop-read",
                "drop-node"
            ]
        );
        assert!(!f.store_during_workspace.get());
        assert!(!f.workspace_live.get());

        f.events.borrow_mut().clear();
        f.present.set(false);
        assert_eq!(
            unsafe { prepared.copy_multicall_with_selected(frame(), select) },
            None
        );
        assert_eq!(
            &*f.events.borrow(),
            &["workspace", "drop-workspace", "lookup"]
        );
        assert!(!f.store_during_workspace.get());
        assert_eq!(
            copied,
            Some(Some("https://discord.com/channels/@me/17".into()))
        );
    }
    #[test]
    fn concrete_identity_refuses_before_lookup_and_none_never_owns_a_guard() {
        let f = Fixture::new();
        let p = f.prepared();
        let mut context = f.context();
        context.weak.rest[1] = 99;
        let wrong = context.weak;
        assert_eq!(
            unsafe {
                p.with_settings_context(
                    NativeSettingsFrame::from_native_callback(&context, &wrong, context.app),
                    |_| 1,
                )
            },
            None
        );
        assert!(f.events.borrow().is_empty());
        context = f.context();
        let mut stale = f.identity;
        stale.hi += 1;
        assert_eq!(
            unsafe {
                p.with_settings_context(
                    NativeSettingsFrame::from_native_callback(&context, &stale, context.app),
                    |_| 1,
                )
            },
            None
        );
        assert!(f.events.borrow().is_empty());
        f.present.set(false);
        assert_eq!(
            unsafe {
                p.with_settings_context(
                    NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                    |_| 1,
                )
            },
            None
        );
        assert_eq!(&*f.events.borrow(), &["lookup"]);
        f.present.set(true);
        f.clean.set(false);
        f.events.borrow_mut().clear();
        assert_eq!(
            unsafe {
                p.with_settings_context::<()>(
                    NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                    |_| panic!("None must not project"),
                )
            },
            None
        );
        assert_eq!(
            &*f.events.borrow(),
            &["lookup", "clone-node", "try-clean", "drop-node"]
        );
    }
    #[test]
    fn multicall_current_target_is_copied_after_the_guard_and_node_are_released() {
        let mut f = Fixture::new();
        let prepared = f.prepared();
        let context = f.context();
        let snapshot = unsafe {
            prepared.copy_multicall_current_url(
                NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                Some(17),
            )
        };
        assert_eq!(
            snapshot,
            Some(Some("https://discord.com/channels/@me/17".into()))
        );
        assert_eq!(
            &*f.events.borrow(),
            &[
                "lookup",
                "clone-node",
                "try-clean",
                "drop-read",
                "drop-node"
            ]
        );
        unsafe {
            f.channel.as_mut_ptr().cast::<u64>().write_unaligned(1);
            f.channel
                .as_mut_ptr()
                .cast::<u8>()
                .add(8)
                .cast::<u64>()
                .write_unaligned(19);
        }
        assert_eq!(
            unsafe {
                prepared.copy_multicall_current_url(
                    NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                    Some(17),
                )
            },
            Some(Some("https://discord.com/channels/19/17".into()))
        );
        assert_eq!(
            snapshot,
            Some(Some("https://discord.com/channels/@me/17".into()))
        );
        assert_eq!(
            unsafe {
                prepared.copy_multicall_current_url(
                    NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                    Some(99),
                )
            },
            Some(None)
        );
        f.events.borrow_mut().clear();
        assert_eq!(
            unsafe {
                prepared.copy_multicall_current_url(
                    NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                    None,
                )
            },
            Some(None)
        );
        assert!(f.events.borrow().is_empty());
        assert_eq!(
            unsafe {
                prepared.copy_multicall_current_url(
                    NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                    Some(0),
                )
            },
            None
        );
        assert!(f.events.borrow().is_empty());
        f.clean.set(false);
        assert_eq!(
            unsafe {
                prepared.copy_multicall_current_url(
                    NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                    Some(17),
                )
            },
            None
        );
        assert_eq!(
            &*f.events.borrow(),
            &["lookup", "clone-node", "try-clean", "drop-node"]
        );
    }

    #[test]
    fn cached_records_are_owned_and_clean_guard_drops_before_node_on_success_and_unwind() {
        let mut f = Fixture::new();
        let p = f.prepared();
        let context = f.context();
        let copied = unsafe {
            p.with_settings_context(
                NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                |read| (read.channel(17), read.channel(99)),
            )
        }
        .unwrap();
        assert_eq!(
            copied,
            (
                Some(CachedChannel::Cached {
                    id: 17,
                    guild: None
                }),
                Some(CachedChannel::NotCached)
            )
        );
        assert_eq!(
            &*f.events.borrow(),
            &[
                "lookup",
                "clone-node",
                "try-clean",
                "drop-read",
                "drop-node"
            ]
        );
        // The absent guild payload was intentionally uninitialized; only a Some tag reads it.
        unsafe {
            f.channel.as_mut_ptr().cast::<u64>().write_unaligned(1);
            f.channel
                .as_mut_ptr()
                .cast::<u8>()
                .add(8)
                .cast::<u64>()
                .write_unaligned(19)
        };
        f.events.borrow_mut().clear();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            p.with_settings_context::<()>(
                NativeSettingsFrame::from_native_callback(&context, &f.identity, context.app),
                |read| {
                    assert_eq!(
                        read.channel(17),
                        Some(CachedChannel::Cached {
                            id: 17,
                            guild: Some(19)
                        })
                    );
                    panic!("synthetic projection unwind");
                },
            )
        }));
        assert!(result.is_err());
        assert_eq!(
            &*f.events.borrow(),
            &[
                "lookup",
                "clone-node",
                "try-clean",
                "drop-read",
                "drop-node"
            ]
        );
        assert_eq!(
            copied.0,
            Some(CachedChannel::Cached {
                id: 17,
                guild: None
            })
        );
    }
}
