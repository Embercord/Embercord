//! Shared synchronous native ChatPane lease for message features.
//! This module performs no account actions: callers must establish feature policy separately.
#[path = "message_actions_official_locators.rs"]
pub(crate) mod official_locators;
#[path = "message_actions_official_store.rs"]
pub(crate) mod official_store;
#[path = "message_actions_official_reply.rs"]
pub(crate) mod official_reply;
#[path = "message_actions_official_scope.rs"]
pub(crate) mod official_scope;
#[path = "message_actions_official.rs"]
pub(crate) mod official;
use crate::native_entities::{
    Downgrade, OwnedStrong, RawContext as Context, RawEntity as Entity, StrongDrop, Upgrade,
    WeakContext, WeakDrop,
};
use crate::{gpui::RcFnVtbl, message_action_locators, message_events::Context64};
use embercord_features::message_click_actions as click_policy;
use message_action_locators::SourcePolicy;
#[path = "composer_channel_locators.rs"]
mod channel_projection;
use channel_projection::GuildChannels;
use channel_projection::canonical::CanonicalGuildChannels;
#[path = "favorites_projection.rs"]
mod favorites_projection;
#[path = "guild_member_pending_locators.rs"]
mod pending_members;
pub use favorites_projection::FavoriteChannel;
use phoenix_hook::image::Image;
use std::{ffi::c_void, marker::PhantomData, ptr, sync::OnceLock};
#[path = "message_operations.rs"]
pub mod operations;
type Update = unsafe extern "C" fn(
    *mut c_void,
    *const Entity,
    *const u8,
    usize,
    *mut c_void,
    *const RcFnVtbl,
);
type TypeId = unsafe extern "C" fn(*mut [u64; 2], *mut c_void) -> *mut [u64; 2];
type StoreGet = unsafe extern "C" fn(*const [*mut c_void; 3]) -> *mut u8;
type StoreDrop = unsafe extern "C" fn(*mut *mut u8);
type StoreRead =
    unsafe extern "C" fn(*mut [u64; 4], *const *mut u8, *const c_void) -> *mut [u64; 4];
type ReadDrop = unsafe extern "C" fn(*mut [u64; 4]);
type Permissions = unsafe extern "C" fn(*const c_void, u64) -> u64;
type ChannelLookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
type CanonicalCollect =
    unsafe extern "C" fn(*mut [usize; 3], *const c_void, u64) -> *mut [usize; 3];
type CanonicalDrop = unsafe extern "C" fn(*mut [usize; 3]);
type StateRead = unsafe extern "C" fn(*mut u8, *const c_void) -> *const u8;
type MessageLookup = unsafe extern "C" fn(*const c_void, u64, u64) -> *const u8;
type MessageStatus = unsafe extern "C" fn(*const c_void, *const u8) -> u8;
#[derive(Clone, Copy)]
struct StoreApi {
    get: StoreGet,
    drop: StoreDrop,
    read: StoreRead,
    release: ReadDrop,
    location: usize,
}
struct NativeRead {
    native: [u64; 4],
    release: ReadDrop,
}
impl Drop for NativeRead {
    fn drop(&mut self) {
        // SAFETY: exactly one native read lease was initialized and remains owned by this guard.
        unsafe { (self.release)(&raw mut self.native) };
    }
}
fn with_native_store<R>(
    api: StoreApi,
    triple: [*mut c_void; 3],
    read: impl FnOnce(&NativeRead) -> R,
) -> Option<R> {
    // SAFETY: validated native getter receives the live synchronous View/Window/Context tuple.
    let store = unsafe { (api.get)(&triple) };
    if store.is_null() {
        return None;
    }
    struct OwnedStore(*mut u8, StoreDrop);
    impl Drop for OwnedStore {
        fn drop(&mut self) {
            // SAFETY: getter retained one native strong reference; this guard releases it once.
            unsafe { (self.1)(&raw mut self.0) }
        }
    }
    let owner = OwnedStore(store, api.drop);
    let mut native = [0; 4];
    // SAFETY: the native read constructor initializes this32-byte lease using its original Location.
    unsafe {
        (api.read)(
            &raw mut native,
            &raw const store,
            api.location as *const c_void,
        )
    };
    let lease = NativeRead {
        native,
        release: api.release,
    };
    let result = read(&lease);
    drop(lease);
    drop(owner);
    Some(result)
}

#[cfg(test)]
mod store_lifetime_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    struct Fixture {
        available: bool,
        borrowed: Cell<bool>,
        events: RefCell<Vec<&'static str>>,
    }
    unsafe extern "C" fn get(triple: *const [*mut c_void; 3]) -> *mut u8 {
        let fixture = unsafe { &*((*triple)[0].cast::<Fixture>()) };
        fixture.events.borrow_mut().push("get");
        if fixture.available {
            unsafe { (*triple)[0].cast() }
        } else {
            ptr::null_mut()
        }
    }
    unsafe extern "C" fn drop_store(store: *mut *mut u8) {
        let fixture = unsafe { &*((*store).cast::<Fixture>()) };
        assert!(!fixture.borrowed.get());
        fixture.events.borrow_mut().push("drop-store");
    }
    unsafe extern "C" fn read(
        out: *mut [u64; 4],
        store: *const *mut u8,
        _: *const c_void,
    ) -> *mut [u64; 4] {
        let fixture = unsafe { &*((*store).cast::<Fixture>()) };
        assert!(!fixture.borrowed.replace(true));
        fixture.events.borrow_mut().push("read");
        unsafe { out.write([*store as u64, 0, 0, 0]) };
        out
    }
    unsafe extern "C" fn release(lease: *mut [u64; 4]) {
        let fixture = unsafe { &*((*lease)[0] as *const Fixture) };
        assert!(fixture.borrowed.replace(false));
        fixture.events.borrow_mut().push("release-read");
    }
    fn run<R>(fixture: &Fixture, policy: impl FnOnce() -> R) -> Option<R> {
        with_native_store(
            StoreApi {
                get,
                drop: drop_store,
                read,
                release,
                location: 0,
            },
            [
                ptr::from_ref(fixture).cast_mut().cast(),
                ptr::null_mut(),
                ptr::null_mut(),
            ],
            |_| {
                assert!(fixture.borrowed.get());
                fixture.events.borrow_mut().push("policy");
                policy()
            },
        )
    }
    fn fixture(available: bool) -> Fixture {
        Fixture {
            available,
            borrowed: Cell::new(false),
            events: RefCell::new(Vec::new()),
        }
    }
    #[test]
    fn policy_releases_read_before_owner_and_before_native_dispatch() {
        let f = fixture(true);
        assert_eq!(run(&f, || 41), Some(41));
        assert!(!f.borrowed.get());
        f.events.borrow_mut().push("dispatch");
        assert_eq!(
            *f.events.borrow(),
            [
                "get",
                "read",
                "policy",
                "release-read",
                "drop-store",
                "dispatch"
            ]
        );
    }
    #[test]
    fn policy_unwind_releases_read_and_owner_exactly_once() {
        let f = fixture(true);
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run(&f, || panic!("synthetic policy failure"))
        }));
        assert!(failure.is_err());
        assert!(!f.borrowed.get());
        assert_eq!(
            *f.events.borrow(),
            ["get", "read", "policy", "release-read", "drop-store"]
        );
    }
    #[test]
    fn missing_store_never_borrows_runs_policy_or_drops_unowned_data() {
        let f = fixture(false);
        assert_eq!(run(&f, || panic!("unavailable Store policy")), None::<()>);
        assert_eq!(*f.events.borrow(), ["get"]);
    }
}
struct Symbols {
    operations: operations::Functions,
    upgrade: Upgrade,
    strong_drop: StrongDrop,
    downgrade: Downgrade,
    weak_drop: WeakDrop,
    update: Update,
    expected_type: [u64; 2],
    message_lookup: MessageLookup,
    message_status: MessageStatus,
    message_id: usize,
    message_channel: usize,
    store_get: StoreGet,
    store_accessor: Option<usize>,
    guild_channels: Option<GuildChannels>,
    canonical_guild_channels: Option<CanonicalGuildChannels>,
    favorite_channels: Option<favorites_projection::Projection>,
    store_drop: StoreDrop,
    store_read: StoreRead,
    read_drop: ReadDrop,
    location: usize,
    permissions: Permissions,
    channel_lookup: ChannelLookup,
    guild_lookup: ChannelLookup,
    member_lookup: ChannelLookup,
    policy: message_action_locators::Policy,
    roles: message_action_locators::Roles,
    pending_member: Option<pending_members::Metadata>,
    editing: message_action_locators::Editing,
    editing_read: StateRead,
    source_policy: SourcePolicy,
    ordinary_reply: message_action_locators::OrdinaryReply,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
/// A callback may borrow its profile snapshot. Native Store data stays inside this invocation.
pub type MentionPolicy<'a> =
    dyn for<'s> Fn(&LiveMessageFacts, &StoreLease<'s>, bool) -> Option<bool> + 'a;

// Public Discord MessageTypeSets.REPLYABLE, witnessed in two independent public bundle bodies.
// Provenance is recorded in docs/MESSAGE_CLICK_NEXT.md. Unknown future message types fail closed.
const REPLYABLE: &[u16] = &[
    0, 7, 19, 20, 23, 24, 25, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 45, 46, 69,
];
/// All three pointers remain borrowed exclusively for this native update callback. They cannot be
/// cached, moved to another thread or used after the callback returns.
pub struct ChatPane<'a> {
    view: *mut c_void,
    window: *mut c_void,
    context: *mut Context,
    _lease: PhantomData<&'a mut c_void>,
}
impl ChatPane<'_> {
    fn triple(&self) -> [*mut c_void; 3] {
        [self.view, self.window, self.context.cast()]
    }
    pub fn view(&self) -> *mut c_void {
        self.view
    }
    pub fn window(&self) -> *mut c_void {
        self.window
    }
    pub fn context(&self) -> *mut c_void {
        self.context.cast()
    }
    pub fn app(&self) -> *mut c_void {
        // SAFETY: ChatPane exists only while its stack-owned native Context remains live.
        unsafe { (*self.context).app }
    }
    /// Query the live inline editor for this ChatPane's current channel. The host's shared-state
    /// RefCell is borrowed immutably and released before any subsequent feature action.
    pub fn is_editing(&self, message_id: u64) -> Option<bool> {
        self.editing_message()
            .map(|editing| editing == Some(message_id))
    }
    /// Copy any live inline-editor identity under the same native read guard. Outer None means
    /// unavailable; Some(None) proves no editor. No message/model pointer leaves this read.
    pub fn editing_message(&self) -> Option<Option<u64>> {
        self.with_editing_state(|state, s| {
            // SAFETY: the immutable native Editing borrow is held throughout this closure.
            unsafe {
                Some(
                    (state.add(s.editing.present).cast::<u32>().read_unaligned() != 0)
                        .then(|| state.add(s.editing.message).cast::<u64>().read_unaligned()),
                )
            }
        })
    }
    /// Retain this pane's exact current inline editor. Outer None means unavailable;
    /// Some(None) proves the native absent niche. Only an independently owned editor
    /// leaves the immutable Editing borrow; this does not select an insertion receiver.
    pub fn editing_editor(&self) -> Option<Option<OwnedStrong>> {
        self.with_editing_state(|state, s| {
            let e = &s.editing;
            if e.message.checked_add(size_of::<u64>())? != e.present {
                return None;
            }
            // SAFETY: the tuple and complete Entity32 layout come from the edit publication,
            // destructor and independent finalization reader. Do not read uninitialized payload
            // bytes in the zero-low-key None niche. The typed Context uses the same owner map.
            unsafe {
                let editor = state.add(e.present).cast::<Entity>();
                if editor.cast::<u32>().read_unaligned() == 0 {
                    return Some(None);
                }
                let borrowed = editor.read_unaligned();
                let owner_map = (*self.context).weak.rest[0];
                s.operations.clone_editor(&borrowed, owner_map).map(Some)
            }
        })
    }
    /// Both projections use the host's same short immutable borrow. This private
    /// callback must return copied scalars or an independent owned value only.
    fn with_editing_state<R>(
        &self,
        read: impl FnOnce(*const u8, &Symbols) -> Option<R>,
    ) -> Option<R> {
        let s = SYMBOLS.get()?;
        let e = &s.editing;
        // SAFETY: metadata derives this Arc/RefCell path from both native edit assignment and the
        // independent native editor query. ChatPane remains exclusively leased on the UI thread.
        unsafe {
            let shared = self
                .view
                .cast::<u8>()
                .add(e.shared)
                .cast::<*mut u8>()
                .read_unaligned();
            if shared.is_null() {
                return None;
            }
            let flag = shared.add(e.header).cast::<usize>();
            // Avoid the host's borrow-conflict panic across FFI; this is exactly its read guard.
            if flag.read() >= isize::MAX as usize {
                return None;
            }
            let state = (s.editing_read)(flag.cast(), e.location as *const c_void);
            struct Read(*mut usize);
            impl Drop for Read {
                fn drop(&mut self) {
                    // SAFETY: one native immutable RefCell borrow was acquired above. Its paired
                    // caller releases it with this non-atomic decrement on the same UI thread.
                    unsafe { self.0.write(self.0.read() - 1) };
                }
            }
            let guard = Read(flag);
            if state.is_null() {
                return None;
            }
            let result = read(state, s);
            drop(guard);
            result
        }
    }
    /// Copy live Store facts. A rendered animation snapshot is never sufficient membership.
    pub fn facts(&mut self, message_id: u64) -> Option<crate::message::Facts> {
        self.message(message_id).map(|message| message.facts)
    }
    /// Current channel membership and delivery copied under a native Store read lease.
    pub fn message(&mut self, message_id: u64) -> Option<LiveMessageFacts> {
        // SAFETY: the independent action-dispatcher locator verifies ChatPane variant1 and its
        // channel field+8 before this service can initialize. This is the leased native View.
        let channel = unsafe {
            let view = self.view.cast::<u8>();
            if view.cast::<u32>().read_unaligned() != 1 {
                return None;
            }
            view.add(8).cast::<u64>().read_unaligned()
        };
        self.with_store(|store| store.message(channel, message_id))
            .flatten()
    }
    /// Read Store only while holding its native immutable lease. The lease is released before
    /// returning, so a caller can subsequently perform an authorized action without deadlocking it.
    pub fn with_store<R>(&mut self, read: impl FnOnce(&StoreLease<'_>) -> R) -> Option<R> {
        let s = SYMBOLS.get()?;
        with_native_store(
            StoreApi {
                get: s.store_get,
                drop: s.store_drop,
                read: s.store_read,
                release: s.read_drop,
                location: s.location,
            },
            self.triple(),
            |native| {
                let lease = StoreLease {
                    native: &native.native,
                    symbols: s,
                    _lease: PhantomData,
                };
                read(&lease)
            },
        )
    }
    /// Source policy runs under the operation's existing Store lease. Editor state is a separate
    /// short immutable borrow, released before that lease and before any native dispatch.
    pub fn perform_click(
        &mut self,
        message_id: u64,
        state: &click_policy::State,
        options: click_policy::Options,
        click: click_policy::Click,
        mention_policy: Option<&MentionPolicy<'_>>,
    ) -> Result<operations::OperationResult, operations::OperationError> {
        let editing = self.is_editing(message_id);
        self.perform(message_id, |live, store| {
            let facts = ClickFacts::project(live, store, editing);
            let mention_known = std::cell::Cell::new(true);
            let mention = |shift| match mention_policy.and_then(|policy| policy(live, store, shift))
            {
                Some(value) => value,
                None => {
                    mention_known.set(false);
                    false
                }
            };
            let action = state.click(
                options,
                facts.message,
                facts.channel,
                click,
                mention_policy.map(|_| &mention as &dyn Fn(bool) -> bool),
            );
            // Unknown role/mention facts block only a reply, never an independent delete/edit.
            action.filter(|action| {
                !matches!(action, click_policy::Action::Reply { .. }) || mention_known.get()
            })
        })
    }
}
pub struct StoreLease<'a> {
    native: &'a [u64; 4],
    symbols: &'static Symbols,
    _lease: PhantomData<&'a mut c_void>,
}
/// Borrow the existing immutable state guard directly from a retained client StoreArcRef. This
/// avoids reacquiring a ChatPane or constructing a second Window context for read-only projections.
/// # Safety
/// `store` is the exact live StoreArcRef borrowed by local_bot::with_store(expected_accessor,...).
/// Its enclosing owner outlives this entire call. Run synchronously on its native owning thread,
/// without another Store/UI lock; return owned projections only, never a native pointer/reference.
pub unsafe fn with_store_read<R>(
    expected_accessor: usize,
    store: *const std::ffi::c_void,
    read: impl for<'s> FnOnce(&StoreLease<'s>) -> R,
) -> Result<R, String> {
    let s = SYMBOLS
        .get()
        .ok_or("Native state read service is unavailable")?;
    if store.is_null()
        || s.store_accessor != Some(expected_accessor)
        || !crate::local_bot::store_available(expected_accessor)
    {
        return Err("Native StoreArcRef read identity is unavailable".into());
    }
    let mut native = [0; 4];
    // SAFETY: prepare proves that the original Store getter clones this exact accessor's Arc,
    // and its existing Store::read wrapper takes &Arc with the paired32-byte read guard ABI.
    unsafe { (s.store_read)(&raw mut native, store.cast(), s.location as *const c_void) };
    let guard = NativeRead {
        native,
        release: s.read_drop,
    };
    let lease = StoreLease {
        native: &guard.native,
        symbols: s,
        _lease: PhantomData,
    };
    let owned = read(&lease);
    drop(guard);
    Ok(owned)
}
pub fn ordered_channels_available(expected_accessor: usize) -> bool {
    SYMBOLS.get().is_some_and(|s| {
        s.guild_channels.is_some()
            && s.store_accessor == Some(expected_accessor)
            && crate::local_bot::store_available(expected_accessor)
    })
}
pub fn canonical_channels_available(expected_accessor: usize) -> bool {
    SYMBOLS.get().is_some_and(|s| {
        s.canonical_guild_channels.is_some()
            && s.store_accessor == Some(expected_accessor)
            && crate::local_bot::store_available(expected_accessor)
    })
}
pub fn favorites_available(expected_accessor: usize) -> bool {
    SYMBOLS.get().is_some_and(|s| {
        s.favorite_channels.is_some()
            && s.store_accessor == Some(expected_accessor)
            && crate::local_bot::store_available(expected_accessor)
    })
}
/// Read the raw remembered Favorites scalar; present values bypass all channel eligibility.
/// # Safety
/// `store` is borrowed by local_bot::with_store(expected_accessor,...) on its owning thread.
/// The enclosing owner outlives this call; no native Store/cache/UI lock may already be held.
pub unsafe fn favorite_remembered(
    expected_accessor: usize,
    store: *const c_void,
) -> Result<Option<u64>, String> {
    let s = SYMBOLS
        .get()
        .ok_or("Native state read service is unavailable")?;
    if store.is_null() || !favorites_available(expected_accessor) {
        return Err("Native Favorites StoreArcRef read identity is unavailable".into());
    }
    let projection = s
        .favorite_channels
        .ok_or("Native Favorites projection is unavailable")?;
    // SAFETY: matching service identity plus caller's retained StoreArcRef establish the raw getter.
    unsafe { projection.remembered(store) }
}
pub struct ChannelFacts {
    pub self_user: Option<u64>,
    pub guild: Option<u64>,
    /// Canonical native ChannelType, from the same independently validated channel record.
    pub kind: u16,
    pub permissions: u64,
}
/// Scalar projection in the native guild vector's original order. This is not a claim that the
/// vector matches another client's cache insertion order, nor a selected-channel provider.
pub struct OrderedChannel {
    pub id: u64,
    pub kind: u16,
    pub position: i32,
    pub can_view: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Sent,
    Sending,
    Failed,
}
impl Delivery {
    fn decode(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Sent),
            1 => Some(Self::Sending),
            2 => Some(Self::Failed),
            _ => None,
        }
    }
}
/// Owned projections only. Removed messages are None; native animation ghosts are not logger data.
pub struct LiveMessageFacts {
    pub channel_id: u64,
    pub facts: crate::message::Facts,
    pub delivery: Delivery,
}
/// The caller holds the native immutable Store lease throughout lookup, status and serialization.
/// No pointer is returned, retained, cloned, or dropped: the live Store owns this borrowed Message.
unsafe fn copy_live_message(
    state: *const c_void,
    channel_id: u64,
    message_id: u64,
    lookup: MessageLookup,
    status: MessageStatus,
    identity: (usize, usize),
    decode: impl FnOnce(*const u8, u64) -> Option<crate::message::Facts>,
) -> Option<LiveMessageFacts> {
    // SAFETY: both read-only signatures and the identity offsets are independently validated.
    let message = unsafe { lookup(state, channel_id, message_id) };
    if message.is_null() {
        return None;
    }
    // SAFETY: the lookup's nonnull return borrows this native Message for the enclosing Store lease.
    if unsafe { message.add(identity.0).cast::<u64>().read_unaligned() } != message_id
        || unsafe { message.add(identity.1).cast::<u64>().read_unaligned() } != channel_id
    {
        return None;
    }
    // Membership is established first; the status getter's missing-message zero is never consulted
    // for a removed or stale rendered row. The same immutable lease prevents changes between reads.
    let delivery = Delivery::decode(unsafe { status(state, message) })?;
    Some(LiveMessageFacts {
        channel_id,
        facts: decode(message, message_id)?,
        delivery,
    })
}
impl StoreLease<'_> {
    /// Owned Favorites collection facts under this same immutable canonical-cache lease.
    /// Applies no selected-channel policy; native tie ordering is not source insertion order.
    pub fn favorite_channels(&self) -> Option<Vec<FavoriteChannel>> {
        // SAFETY: optional preflight matches Favorites' cache borrow to Store::read exactly.
        unsafe { self.symbols.favorite_channels?.copy(self.as_ptr()) }
    }
    /// Copy every canonical guild row under this immutable lease using the native owned collector.
    /// No eligibility filtering or ordering policy is applied; missing canonical IDs fail closed.
    pub fn canonical_guild_channels(&self, guild_id: u64) -> Option<Vec<OrderedChannel>> {
        let s = self.symbols;
        let layout = s.canonical_guild_channels?;
        if guild_id == 0 || guild_id == 373 {
            return None;
        }
        struct NativeIds {
            record: [usize; 3],
            release: CanonicalDrop,
        }
        impl Drop for NativeIds {
            fn drop(&mut self) {
                // SAFETY: exactly the native Vec returned by the UI-paired collector, once only.
                unsafe { (self.release)(&raw mut self.record) }
            }
        }
        // SAFETY: optional preflight ties the entire collector to canonical lookup and the exact
        // native output ABI/drop. This synchronous immutable lease outlives all native accesses.
        unsafe {
            let collect = std::mem::transmute::<usize, CanonicalCollect>(layout.collect);
            let release = std::mem::transmute::<usize, CanonicalDrop>(layout.drop);
            let mut record = [0; 3];
            collect(&raw mut record, self.as_ptr(), guild_id);
            let ids = NativeIds { record, release };
            let [capacity, pointer, length] = ids.record;
            if length > capacity || length > 16384 || pointer == 0 || pointer % 8 != 0 {
                return None;
            }
            let mut rows = Vec::new();
            rows.try_reserve_exact(length).ok()?;
            let state = self.as_ptr().cast::<u8>();
            for i in 0..length {
                let id = (pointer as *const u64).add(i).read();
                let channel = (s.channel_lookup)(state.add(s.policy.channels).cast(), &id);
                if channel.is_null()
                    || channel.add(layout.id).cast::<u64>().read_unaligned() != id
                    || self.guild_of(channel)? != Some(guild_id)
                {
                    return None;
                }
                rows.push(OrderedChannel {
                    id,
                    kind: channel
                        .add(s.source_policy.channel_type)
                        .cast::<u16>()
                        .read_unaligned(),
                    position: channel.add(layout.position).cast::<i32>().read_unaligned(),
                    can_view: (s.permissions)(self.as_ptr(), id) & 0x400 != 0,
                });
            }
            Some(rows)
        }
    }
    /// Copy current guild-channel scalars under this existing immutable lease, without sorting or
    /// reacquiring a UI context. Missing guilds are empty; unproved layout/bounds are unavailable.
    pub fn ordered_channels(&self, guild_id: u64) -> Option<Vec<OrderedChannel>> {
        let s = self.symbols;
        let layout = s.guild_channels?;
        if guild_id == 0 {
            return None;
        }
        // SAFETY: optional preflight proves this exact guild lookup's value-relative vector
        // offsets against the original default-channel iterator and canonical channel lookup.
        unsafe {
            let state = self.as_ptr().cast::<u8>();
            let guild = (s.guild_lookup)(state.add(s.roles.guilds).cast(), &guild_id);
            if guild.is_null() {
                return Some(Vec::new());
            }
            let length = guild.add(layout.length).cast::<usize>().read_unaligned();
            if length > 16384 {
                return None;
            }
            let pointer = guild
                .add(layout.pointer)
                .cast::<*const u8>()
                .read_unaligned();
            if length != 0 && pointer.is_null() {
                return None;
            }
            let mut rows = Vec::new();
            rows.try_reserve_exact(length).ok()?;
            for i in 0..length {
                let id = pointer
                    .add(i * layout.stride + layout.id)
                    .cast::<u64>()
                    .read_unaligned();
                let channel = (s.channel_lookup)(state.add(s.policy.channels).cast(), &id);
                if channel.is_null() {
                    continue;
                }
                if channel
                    .add(layout.channel_id)
                    .cast::<u64>()
                    .read_unaligned()
                    != id
                    || self.guild_of(channel)? != Some(guild_id)
                {
                    return None;
                }
                rows.push(OrderedChannel {
                    id,
                    kind: channel
                        .add(s.source_policy.channel_type)
                        .cast::<u16>()
                        .read_unaligned(),
                    position: channel.add(layout.position).cast::<i32>().read_unaligned(),
                    can_view: (s.permissions)(self.as_ptr(), id) & 0x400 != 0,
                });
            }
            Some(rows)
        }
    }
    /// Copy facts from an actual current message-ring member under this immutable native lease.
    /// Missing/removed messages and unrecognized delivery tags fail closed as None.
    pub fn message(&self, channel_id: u64, message_id: u64) -> Option<LiveMessageFacts> {
        let s = self.symbols;
        // SAFETY: StoreLease owns the immutable native read through the complete synchronous copy.
        unsafe {
            copy_live_message(
                self.as_ptr(),
                channel_id,
                message_id,
                s.message_lookup,
                s.message_status,
                (s.message_id, s.message_channel),
                |message, id| crate::message::facts(message, id),
            )
        }
    }
    /// Borrowed native StoreState; valid only until this read closure returns.
    pub fn as_ptr(&self) -> *const c_void {
        // Native Store::read and its caller both establish data starts16 bytes after the lock header.
        (self.native[0] as *const u8).wrapping_add(16).cast()
    }
    pub fn channel(&self, channel_id: u64) -> Option<ChannelFacts> {
        let s = self.symbols;
        let state = self.as_ptr().cast::<u8>();
        // SAFETY: the live immutable Store lease and native channel lookup relationship validate
        // this map. Permission lookup itself uses the same native map and channel ID.
        unsafe {
            let channel = (s.channel_lookup)(state.add(s.policy.channels).cast(), &channel_id);
            if channel.is_null() {
                return None;
            }
            let guild = self.guild_of(channel)?;
            let auth = state.add(s.policy.auth_tag).cast::<u32>().read_unaligned();
            let self_user = match auth {
                0 | 1 => {
                    let id = state.add(s.policy.self_id).cast::<u64>().read_unaligned();
                    (id != 0).then_some(id)
                }
                2 => None,
                _ => return None,
            };
            Some(ChannelFacts {
                self_user,
                guild,
                kind: channel
                    .add(s.source_policy.channel_type)
                    .cast::<u16>()
                    .read_unaligned(),
                permissions: (s.permissions)(self.as_ptr(), channel_id),
            })
        }
    }
    /// NoReplyMention's optional ChannelStore lookup. Missing channels and known private channels
    /// have no guild; invalid/unrecognized native layout remains unknown. No auth or permissions
    /// are queried, and no message eligibility is imposed by this projection.
    pub fn guild(&self, channel_id: u64) -> Option<Option<u64>> {
        let s = self.symbols;
        // SAFETY: same scoped native map/lookup as channel(), under this immutable Store lease.
        unsafe {
            let channel = (s.channel_lookup)(
                self.as_ptr().cast::<u8>().add(s.policy.channels).cast(),
                &channel_id,
            );
            self.guild_of(channel)
        }
    }
    /// # Safety
    /// `channel` must be null or the native channel lookup's borrowed result for this Store lease.
    unsafe fn guild_of(&self, channel: *const u8) -> Option<Option<u64>> {
        if channel.is_null() {
            return Some(None);
        }
        let s = self.symbols;
        // SAFETY: enum fields/canonical kind are independently validated by the permission getter.
        unsafe {
            let kind = channel
                .add(s.source_policy.channel_type)
                .cast::<u16>()
                .read_unaligned();
            if kind < 32 && s.source_policy.private_types & (1 << kind) != 0 {
                Some(None)
            } else if channel.cast::<u32>().read_unaligned() == s.policy.guild_tag {
                let guild = channel
                    .add(s.policy.guild_id)
                    .cast::<u64>()
                    .read_unaligned();
                (guild != 0).then_some(Some(guild))
            } else {
                None
            }
        }
    }
    /// Read current explicit member-role IDs from the actual native guild/member cache.
    /// This intentionally bypasses Phoenix's current-user role-preview simulation.
    pub fn roles(&self, guild_id: u64, user_id: u64) -> Option<Vec<String>> {
        let s = self.symbols;
        let r = &s.roles;
        // SAFETY: both native indexed-map lookups are paired by the original cached-member
        // reader. Their returned data and role vector remain borrowed under this Store lease.
        unsafe {
            let guild =
                (s.guild_lookup)(self.as_ptr().cast::<u8>().add(r.guilds).cast(), &guild_id);
            if guild.is_null() {
                return Some(Vec::new());
            }
            let member = (s.member_lookup)(guild.add(r.members).cast(), &user_id);
            if member.is_null() {
                return Some(Vec::new());
            }
            let pointer = member.add(r.pointer).cast::<*const u64>().read_unaligned();
            let length = member.add(r.length).cast::<usize>().read_unaligned();
            if length > isize::MAX as usize / size_of::<u64>() {
                return None;
            }
            if length == 0 {
                return Some(Vec::new());
            }
            if pointer.is_null() || !pointer.is_aligned() {
                return None;
            }
            Some(
                std::slice::from_raw_parts(pointer, length)
                    .iter()
                    .map(u64::to_string)
                    .collect(),
            )
        }
    }
}
impl StoreLease<'_> {
    /// Source optional member?.isPending. Known absence is false; unsupported metadata/encoding
    /// remains unavailable. The cached record and its byte stay under this immutable Store lease.
    pub fn pending_member(&self, guild_id: u64, user_id: u64) -> Option<bool> {
        let metadata = self.symbols.pending_member?;
        let s = self.symbols;
        let r = &s.roles;
        unsafe {
            let guild =
                (s.guild_lookup)(self.as_ptr().cast::<u8>().add(r.guilds).cast(), &guild_id);
            if guild.is_null() {
                return Some(false);
            }
            let member = (s.member_lookup)(guild.add(r.members).cast(), &user_id);
            if member.is_null() {
                return Some(false);
            }
            match member.add(metadata.pending).read() {
                0 => Some(false),
                value if value == metadata.truth => Some(true),
                value if value == metadata.none => Some(false),
                _ => None,
            }
        }
    }
}
/// Owned source-model inputs; each unknown is made conservative only for its own predicate.
struct ClickFacts {
    message: click_policy::Message,
    channel: click_policy::Channel,
}
impl ClickFacts {
    fn project(live: &LiveMessageFacts, store: &StoreLease<'_>, editing: Option<bool>) -> Self {
        let channel = store.channel(live.channel_id);
        let self_user = channel.as_ref().and_then(|channel| channel.self_user);
        let source = &store.symbols.source_policy;
        Self {
            message: click_policy::Message {
                is_me: self_user.is_some_and(|id| id == live.facts.author),
                is_self_invoked_user_app: self_user
                    .is_some_and(|id| live.facts.user_app_owner == Some(id)),
                // Applicability: this is a current live Store ring member, not a retained logger
                // row. No MessageLogger owner is exposed by this adapter. DeletedGhost is excluded
                // by membership lookup; it is never interpreted as the source's `msg.deleted`.
                deleted: false,
                sent: live.delivery == Delivery::Sent,
                editing: editing.unwrap_or(true),
                // An unknown current user cannot accidentally turn an own-message edit into reply.
                replyable: self_user.is_some() && REPLYABLE.contains(&live.facts.kind),
                ephemeral: live.facts.flags & source.ephemeral != 0,
            },
            channel: click_policy::Channel {
                is_guild: channel
                    .as_ref()
                    .is_none_or(|channel| channel.guild.is_some()),
                can_send_messages: channel
                    .as_ref()
                    .is_some_and(|channel| channel.permissions & source.send != 0),
                can_manage_messages: channel
                    .as_ref()
                    .is_some_and(|channel| channel.permissions & source.manage != 0),
            },
        }
    }
}
pub(crate) struct Prepared(Symbols);
/// Owned immutable projection for the strict native composer scope; no second locator scan.
#[derive(Clone, Copy)]
pub(crate) struct ComposerFacts {
    pub upgrade: usize,
    pub weak_clone: usize,
    pub weak_drop: usize,
    pub strong_drop: usize,
    pub pane_type: [u64; 2],
    pub channel_lookup: usize,
    pub channels: usize,
    pub channel_type: usize,
    pub send: u64,
}
impl Prepared {
    pub(crate) fn prepare_composer_lifecycle(
        &self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    ) -> Result<crate::composer_lifecycle::Prepared, String> {
        let s = &self.0;
        let edit = s
            .operations
            .subscription_metadata()
            .ok_or("Native editor subscription metadata unavailable")?;
        crate::composer_lifecycle::prepare_from_facts(
            scan,
            crate::composer_lifecycle_locators::LifecycleFacts {
                weak_drop: s.weak_drop as usize,
                update: s.update as usize,
                downgrade: s.downgrade as usize,
                upgrade: s.upgrade as usize,
            },
            &edit,
        )
    }
    pub(crate) fn ordinary_reply(&self) -> message_action_locators::OrdinaryReply {
        self.0.ordinary_reply
    }
    pub(crate) fn composer_facts(&self) -> ComposerFacts {
        let s = &self.0;
        ComposerFacts {
            upgrade: s.upgrade as usize,
            weak_clone: s.downgrade as usize,
            weak_drop: s.weak_drop as usize,
            strong_drop: s.strong_drop as usize,
            pane_type: s.expected_type,
            channel_lookup: s.channel_lookup as usize,
            channels: s.policy.channels,
            channel_type: s.source_policy.channel_type,
            send: s.source_policy.send,
        }
    }
}
pub fn ready() -> bool {
    SYMBOLS.get().is_some()
}
pub(crate) fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    prepare_scanned(&crate::reference_scan::ReferenceScan::legacy(image))
}
pub(crate) fn prepare_scanned(
    image: &crate::reference_scan::ReferenceScan<'_, '_>,
) -> Result<Prepared, String> {
    let found = message_action_locators::locate_scanned(image)?;
    let operations = operations::Functions::locate_scanned(image, &found)?;
    let source_policy = SourcePolicy::locate_scanned(image, &found.policy)?;
    // Failure of the independent optional field proof must not disable ordinary message features.
    let pending_member = pending_members::locate(image, &found.roles).ok();
    let guild_channels = channel_projection::locate(image, &found, &source_policy);
    let canonical_guild_channels =
        channel_projection::canonical::locate(image, &found, guild_channels.as_ref());
    let favorite_channels = canonical_guild_channels.and_then(|canonical| {
        favorites_projection::locate(image, &found, &source_policy, canonical.id)
    });
    // Optional cross-service proof: native StoreGet forwards a ClientContext to its accessor,
    // reads the Arc from that returned slot and retains it. A local_bot lease of the very same
    // accessor therefore supplies the exact &Arc representation expected by Store::read.
    let store_accessor = image
        .function_bounds(found.store.get)
        .and_then(|(a, b)| {
            image
                .read(a, b - a)
                .map(|v| phoenix_hook::x86::disasm(v, a, usize::MAX))
        })
        .and_then(|lines| {
            let mut matches = lines
                .windows(4)
                .filter_map(|w| {
                    (w[0].text == "mov rcx,rax"
                        && w[1].text.starts_with("call ")
                        && w[2].text == "mov rax,[rax]"
                        && w[3].text == "lock inc qword ptr [rax]")
                        .then_some(w[1].target)
                        .flatten()
                        .filter(|&f| image.read(f, 5) == Some(&[0x48, 0x8d, 0x41, 0x20, 0xc3]))
                })
                .collect::<Vec<_>>();
            matches.sort_unstable();
            matches.dedup();
            match matches.as_slice() {
                [one] => Some(*one),
                _ => None,
            }
        });
    if found.messages.message_id.saturating_add(8) > found.store.message_size
        || found.messages.channel_id.saturating_add(8) > found.store.message_size
    {
        return Err("native live Message identity exceeds its validated layout".into());
    }
    // SAFETY: paired native Entity/Context ownership and update ABI are cross-checked against three
    // independent builtin actions. No hook or action is installed/invoked by this initialization.
    let s = unsafe {
        Symbols {
            operations,
            upgrade: std::mem::transmute::<usize, Upgrade>(found.upgrade),
            strong_drop: std::mem::transmute::<usize, StrongDrop>(found.strong_drop),
            downgrade: std::mem::transmute::<usize, Downgrade>(found.downgrade),
            weak_drop: std::mem::transmute::<usize, WeakDrop>(found.weak_drop),
            update: std::mem::transmute::<usize, Update>(found.update),
            expected_type: found.chat_pane_type,
            message_lookup: std::mem::transmute::<usize, MessageLookup>(found.messages.lookup),
            message_status: std::mem::transmute::<usize, MessageStatus>(found.messages.status),
            message_id: found.messages.message_id,
            message_channel: found.messages.channel_id,
            store_get: std::mem::transmute::<usize, StoreGet>(found.store.get),
            store_accessor,
            guild_channels,
            canonical_guild_channels,
            favorite_channels,
            store_drop: std::mem::transmute::<usize, StoreDrop>(found.store.drop),
            store_read: std::mem::transmute::<usize, StoreRead>(found.store.read),
            read_drop: std::mem::transmute::<usize, ReadDrop>(found.store.read_drop),
            location: found.store.location,
            permissions: std::mem::transmute::<usize, Permissions>(found.policy.permissions),
            channel_lookup: std::mem::transmute::<usize, ChannelLookup>(
                found.policy.channel_lookup,
            ),
            guild_lookup: std::mem::transmute::<usize, ChannelLookup>(found.roles.guild_lookup),
            member_lookup: std::mem::transmute::<usize, ChannelLookup>(found.roles.member_lookup),
            policy: found.policy,
            roles: found.roles,
            pending_member,
            editing_read: std::mem::transmute::<usize, StateRead>(found.editing.read),
            editing: found.editing,
            source_policy,
            ordinary_reply: found.ordinary_reply,
        }
    };
    Ok(Prepared(s))
}
/// Publication only: discovery is finished and the ephemeral startup scan can already be dropped.
pub(crate) fn attach_prepared(prepared: Prepared) -> Result<(), String> {
    SYMBOLS
        .set(prepared.0)
        .map_err(|_| "native message actions already published".into())
}
pub fn install(image: &Image<'_>) -> Result<(), String> {
    attach_prepared(prepare(image)?)
}
#[repr(C)]
struct Environment<F, R> {
    entity: *const Entity,
    window: *mut c_void,
    handler: Option<F>,
    result: Option<R>,
}
/// Reuse the host's existing exclusive ChatPane lease at the validated ordinary-reply callsite.
/// Unlike with_chat_pane this never upgrades an Entity or re-enters App::update_entity_dyn.
/// # Safety
/// All pointers must be the original six-argument ordinary-reply call's View/Window/Context on the
/// native UI thread. The caller must retain that native lease throughout this synchronous closure.
/// Neither the borrowed tuple nor pointers obtained from it may escape into retained/async state.
pub unsafe fn with_borrowed_chat_pane<R>(
    view: *mut c_void,
    window: *mut c_void,
    context: *mut c_void,
    handler: impl FnOnce(&mut ChatPane<'_>) -> R,
) -> Option<R> {
    SYMBOLS.get()?;
    if view.is_null() || window.is_null() || context.is_null() {
        return None;
    }
    let context = context.cast::<Context>();
    // SAFETY: the caller supplies the already-leased typed ChatPane/Context pair, never row props.
    if unsafe { view.cast::<u32>().read_unaligned() } != 1 || unsafe { (*context).app.is_null() } {
        return None;
    }
    let mut pane = ChatPane {
        view,
        window,
        context,
        _lease: PhantomData,
    };
    Some(handler(&mut pane))
}
impl<F, R> Environment<F, R>
where
    F: FnOnce(&mut ChatPane<'_>) -> R,
{
    const VTABLE: RcFnVtbl = RcFnVtbl {
        drop_in_place: ptr::null(),
        size: size_of::<Self>(),
        align: align_of::<Self>(),
        call_once: callback::<F, R> as *const c_void,
        call_mut: callback::<F, R> as *const c_void,
        call: callback::<F, R> as *const c_void,
        extra: ptr::null(),
    };
}
/// Enter the live ChatPane through the native App entity lease, then restore it before returning.
/// # Safety
/// Window/App must be the live main-thread native GPUI callback arguments. Context64 must be the
/// borrowed owned callback context retained by message_events for that event, never row storage.
pub unsafe fn with_chat_pane<R, F>(
    context: &Context64,
    window: *mut c_void,
    app: *mut c_void,
    handler: F,
) -> Option<R>
where
    F: FnOnce(&mut ChatPane<'_>) -> R,
{
    if window.is_null() || app.is_null() {
        return None;
    }
    let s = SYMBOLS.get()?;
    // SAFETY: native Context64 starts with the same WeakEntity used by builtin message menu actions.
    let entity = unsafe { OwnedStrong::upgrade(context.as_ptr(), s.upgrade, s.strong_drop) }?;
    // SAFETY: this guard retains the exact native owner until the synchronous typed update ends.
    unsafe { with_chat_pane_entity(entity.as_raw(), window, app, handler) }
}
/// Enter an already retained ChatPane owner through the same validated typed update callback.
/// # Safety
/// The caller must retain this exact native Entity until return, on the UI thread with live
/// Window/App. No existing mutable ChatPane/Entity-map lease or Embercord mutex may be held.
/// The handler cannot retain native View/Context pointers or invoke work after their scope ends.
pub unsafe fn with_chat_pane_entity<R, F>(
    entity: &Entity,
    window: *mut c_void,
    app: *mut c_void,
    handler: F,
) -> Option<R>
where
    F: FnOnce(&mut ChatPane<'_>) -> R,
{
    if window.is_null() || app.is_null() || entity.lo == 0 {
        return None;
    }
    let s = SYMBOLS.get()?;
    let mut environment = Environment {
        entity,
        window,
        handler: Some(handler),
        result: None,
    };
    // SAFETY: App::update_entity_dyn synchronously leases this owned Entity. Its callback validates
    // ChatPaneView TypeId before interpreting state or constructing the proper native Context.
    unsafe {
        (s.update)(
            app,
            entity,
            b"ChatPaneView".as_ptr(),
            12,
            (&raw mut environment).cast(),
            &Environment::<F, R>::VTABLE,
        )
    };
    environment.result
}

#[cfg(test)]
mod live_message_tests {
    use super::*;
    use std::cell::Cell;
    #[repr(C)]
    struct Message {
        id: u64,
        channel: u64,
        delivery: u8,
    }
    struct State {
        message: Option<Message>,
        status_calls: Cell<usize>,
    }
    unsafe extern "C" fn lookup(state: *const c_void, _: u64, _: u64) -> *const u8 {
        // SAFETY: tests pass only a live local State, never native memory.
        unsafe {
            (*state.cast::<State>())
                .message
                .as_ref()
                .map_or(ptr::null(), |v| ptr::from_ref(v).cast())
        }
    }
    unsafe extern "C" fn status(state: *const c_void, message: *const u8) -> u8 {
        // SAFETY: lookup above returns the same local State's borrowed Message.
        unsafe {
            let state = &*state.cast::<State>();
            state.status_calls.set(state.status_calls.get() + 1);
            (*message.cast::<Message>()).delivery
        }
    }
    fn copy(state: &State, decoded: &Cell<usize>) -> Option<LiveMessageFacts> {
        // SAFETY: local ABI-compatible fake accessors use only State and Message throughout this call.
        unsafe {
            copy_live_message(
                ptr::from_ref(state).cast(),
                7,
                11,
                lookup,
                status,
                (0, 8),
                |_, _| {
                    decoded.set(decoded.get() + 1);
                    Some(crate::message::Facts {
                        author: 3,
                        guild: None,
                        kind: 0,
                        flags: 0,
                        user_app_owner: None,
                    })
                },
            )
        }
    }
    #[test]
    fn missing_live_member_never_uses_absent_sent_fallback_or_snapshot() {
        let state = State {
            message: None,
            status_calls: Cell::new(0),
        };
        let decoded = Cell::new(0);
        assert!(copy(&state, &decoded).is_none());
        assert_eq!((state.status_calls.get(), decoded.get()), (0, 0));
    }
    #[test]
    fn identity_mismatch_and_unknown_delivery_fail_before_projection() {
        for (id, channel, delivery, status_calls) in [
            (12, 7, 0, 0),
            (11, 8, 0, 0),
            (11, 7, 3, 1),
            (11, 7, u8::MAX, 1),
        ] {
            let state = State {
                message: Some(Message {
                    id,
                    channel,
                    delivery,
                }),
                status_calls: Cell::new(0),
            };
            let decoded = Cell::new(0);
            assert!(copy(&state, &decoded).is_none());
            assert_eq!(state.status_calls.get(), status_calls);
            assert_eq!(decoded.get(), 0);
        }
    }
    #[test]
    fn live_delivery_is_copied_once_with_no_retained_message_pointer() {
        for (code, delivery) in [
            (0, Delivery::Sent),
            (1, Delivery::Sending),
            (2, Delivery::Failed),
        ] {
            let state = State {
                message: Some(Message {
                    id: 11,
                    channel: 7,
                    delivery: code,
                }),
                status_calls: Cell::new(0),
            };
            let decoded = Cell::new(0);
            let result = copy(&state, &decoded).unwrap();
            assert_eq!(result.delivery, delivery);
            assert_eq!((state.status_calls.get(), decoded.get()), (1, 1));
            drop(state);
            assert_eq!(result.facts.author, 3);
        }
    }
}
unsafe extern "C" fn callback<F, R>(
    environment: *mut Environment<F, R>,
    view: *mut c_void,
    type_info: *const usize,
    app: *mut c_void,
) where
    F: FnOnce(&mut ChatPane<'_>) -> R,
{
    if environment.is_null() || view.is_null() || type_info.is_null() || app.is_null() {
        return;
    }
    let Some(s) = SYMBOLS.get() else { return };
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: native entity update supplies a valid Any vtable. Its TypeId method uses the exact
        // sret ABI checked in each builtin typed callback; the underlying state remains leased.
        let matches = unsafe {
            let function = type_info.add(3).read_unaligned();
            let get = std::mem::transmute::<usize, TypeId>(function);
            let mut actual = [0; 2];
            get(&raw mut actual, view);
            actual == s.expected_type
        };
        if !matches {
            return;
        }
        // SAFETY: the stack callback environment and owned strong Entity outlive this entire update.
        let env = unsafe { &mut *environment };
        // SAFETY: downgrade retains a native Weak reference, matching the original typed callback.
        let Some(mut context) =
            (unsafe { WeakContext::new(&*env.entity, app, s.downgrade, s.weak_drop, 8) })
        else {
            return;
        };
        let mut pane = ChatPane {
            view,
            window: env.window,
            context: context.as_mut_ptr(),
            _lease: PhantomData,
        };
        // The scoped closure may capture message ID/options and returns owned Rust data. It is
        // called at most once and cannot borrow the native pane beyond this synchronous update.
        if let Some(handler) = env.handler.take() {
            env.result = Some(handler(&mut pane));
        }
    }));
}
