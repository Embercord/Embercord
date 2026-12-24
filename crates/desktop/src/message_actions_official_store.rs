//! Shared official cached Reply policy reads. No hooks or startup publication.
//! Uses the host's clean try-read guard; never finishes queued READY application.
use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_locators::Metadata as ReplyMetadata, no_reply_mention::ReplyStore,
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Line};
use std::{ffi::c_void, marker::PhantomData, mem::MaybeUninit, rc::Rc};
#[path = "message_store_official_locators.rs"]
pub mod messages;
#[path = "message_store_official_pending.rs"]
mod pending;
#[path = "message_store_current.rs"]
mod current;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Metadata {
    pub owner_get: usize,
    pub owner_drop: usize,
    pub read_wrapper: usize,
    pub try_read: usize,
    pub read_drop: usize,
    pub tracker_try: usize,
    pub tracker_drop: usize,
    pub raw_try: usize,
    pub location: usize,
    pub owner_state: usize,
    pub lock_offset: usize,
    pub state_offset: usize,
    pub guard_bytes: usize,
    pub none_offset: usize,
    pub none: u8,
    pub pending_offset: usize,
    pub pending_witness: usize,
    pub channel_lookup: usize,
    pub channels: usize,
    pub channel_id: usize,
    pub guild_tag: usize,
    pub guild_id: usize,
    pub channel_debug: usize,
    pub channel_json: usize,
    pub guild_lookup: usize,
    pub guilds: usize,
    pub member_lookup: usize,
    pub members: usize,
    pub roles_pointer: usize,
    pub roles_length: usize,
    pub member_serializer: usize,
    pub roles_witness: usize,
}
type OwnerGet = unsafe extern "C" fn(*const [*mut c_void; 3]) -> *mut u8;
pub(crate) type OwnerDrop = unsafe extern "C" fn(*mut *mut u8);
#[repr(C, align(16))]
struct GuardStorage([MaybeUninit<u8>; 32], PhantomData<Rc<()>>);
impl GuardStorage {
    fn uninit() -> Self {
        Self([MaybeUninit::uninit(); 32], PhantomData)
    }
    fn ptr(&self) -> *const u8 {
        self.0.as_ptr().cast()
    }
}
type TryRead = unsafe extern "C" fn(*mut GuardStorage, *mut u8, *const c_void) -> *mut GuardStorage;
type GuardDrop = unsafe extern "C" fn(*mut GuardStorage);
type Lookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
crate::fn_ptr_addr!(OwnerGet, owner_get_addr);
crate::fn_ptr_addr!(OwnerDrop, owner_drop_addr);
crate::fn_ptr_addr!(TryRead, try_read_addr);
crate::fn_ptr_addr!(GuardDrop, guard_drop_addr);
crate::fn_ptr_addr!(Lookup, lookup_addr);

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChannelContextReader {
    #[serde(with = "lookup_addr")]
    lookup: Lookup,
    channels: usize,
    id: usize,
    guild_tag: usize,
    guild_id: usize,
    parent_tag: usize,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl ChannelContextReader {
    /// # Safety
    /// The caller holds the exact native State from the verified gateway
    /// invoker or the same prepared Store's clean Lease. This is the
    /// immutable channel map lookup also used by Lease::cached_channel.
    pub(crate) unsafe fn read(
        &self,
        state: *const c_void,
        id: u64,
    ) -> Option<embercord_features::message_logger::ChannelContext> {
        use embercord_features::message_logger::{ChannelContext, OptionalSnowflake};
        if state.is_null() || id == 0 {
            return None;
        }
        // The channel lookup takes the canonical channel map and returns a borrowed record.
        let channel = unsafe { (self.lookup)(state.cast::<u8>().add(self.channels).cast(), &id) };
        if channel.is_null() || unsafe { channel.add(self.id).cast::<u64>().read_unaligned() } != id
        {
            return None;
        }
        let read_optional = |tag: usize, payload: usize| match unsafe {
            channel.add(tag).cast::<u64>().read_unaligned()
        } {
            0 => OptionalSnowflake::Null,
            1 => unsafe {
                std::num::NonZeroU64::new(channel.add(payload).cast::<u64>().read_unaligned())
            }
            .map_or(OptionalSnowflake::Missing, OptionalSnowflake::Id),
            _ => OptionalSnowflake::Missing,
        };
        Some(ChannelContext {
            parent: read_optional(self.parent_tag, self.parent_tag + 8),
            guild: read_optional(self.guild_tag, self.guild_id),
        })
    }
}

type MessageLookup = unsafe extern "C" fn(*const c_void, u64, u64) -> *const u8;
type MessageStatus = unsafe extern "C" fn(*const c_void, *const u8) -> u8;
crate::fn_ptr_addr!(MessageLookup, message_lookup_addr);
crate::fn_ptr_addr!(MessageStatus, message_status_addr);
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MessageReader {
    metadata: messages::Metadata,
    #[serde(with = "message_lookup_addr")]
    lookup: MessageLookup,
    #[serde(with = "message_status_addr")]
    status: MessageStatus,
}

#[repr(u8)]
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) enum MessageReadError {
    InvalidInput = 1,
    NotCached,
    IdentityMismatch,
    #[cfg(all(windows, target_arch = "x86_64"))]
    ContentProfileUnavailable,
    #[cfg(all(windows, target_arch = "x86_64"))]
    UnreadableContent,
    #[cfg(all(windows, target_arch = "x86_64"))]
    Panicked,
}

impl MessageReader {
    /// The caller holds a synchronous native borrow of this exact State and must not
    /// keep the returned pointer after the borrow ends or through a native mutation.
    unsafe fn member(
        &self,
        state: *const c_void,
        channel: u64,
        id: u64,
    ) -> Result<*const u8, MessageReadError> {
        if state.is_null() || channel == 0 || id == 0 {
            return Err(MessageReadError::InvalidInput);
        }
        let pointer = unsafe { (self.lookup)(state, channel, id) };
        if pointer.is_null() {
            return Err(MessageReadError::NotCached);
        }
        let m = &self.metadata;
        let actual_id = unsafe { pointer.add(m.message_id).cast::<u64>().read_unaligned() };
        let actual_channel = unsafe { pointer.add(m.channel_id).cast::<u64>().read_unaligned() };
        (actual_id == id && actual_channel == channel)
            .then_some(pointer)
            .ok_or(MessageReadError::IdentityMismatch)
    }

    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    /// Only for a native dispatch caller proved to lend the same exclusive State type.
    /// Copy the content synchronously so no native reference survives the callback.
    pub(crate) unsafe fn copy_content(
        &self,
        state: *const c_void,
        channel: u64,
        id: u64,
    ) -> Result<String, MessageReadError> {
        let message = unsafe { self.member(state, channel, id) }?;
        if !crate::message::official_ready() {
            return Err(MessageReadError::ContentProfileUnavailable);
        }
        unsafe { crate::message::content(message, id) }.ok_or(MessageReadError::UnreadableContent)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    /// Only for a native dispatch caller proved to lend the same exclusive State type.
    /// The projection must return owned data and leave native State unchanged.
    pub(crate) unsafe fn with_canonical_message<R>(
        &self,
        state: *const c_void,
        channel: u64,
        id: u64,
        project: impl FnOnce(*const u8) -> R,
    ) -> Result<R, MessageReadError> {
        let message = unsafe { self.member(state, channel, id) }?;
        Ok(project(message))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Symbols {
    metadata: Metadata,
    #[serde(with = "owner_get_addr")]
    get: OwnerGet,
    #[serde(with = "owner_drop_addr")]
    release: OwnerDrop,
    #[serde(with = "try_read_addr")]
    try_read: TryRead,
    #[serde(with = "guard_drop_addr")]
    drop_read: GuardDrop,
    #[serde(with = "lookup_addr")]
    channel: Lookup,
    #[serde(with = "lookup_addr")]
    guild: Lookup,
    #[serde(with = "lookup_addr")]
    member: Lookup,
    pending_member: Option<pending::MemberLayout>,
    messages: Option<MessageReader>,
}
/// Preparation only casts independently validated native entries; it invokes none.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared(Symbols);
impl Prepared {
    pub fn metadata(&self) -> &Metadata {
        &self.0.metadata
    }
    pub fn message_metadata(&self) -> Option<&messages::Metadata> {
        self.0.messages.as_ref().map(|m| &m.metadata)
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn message_reader(&self) -> Option<MessageReader> {
        self.0.messages
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn channel_context_reader(
        &self,
        scan: &ReferenceScan<'_, '_>,
    ) -> Result<ChannelContextReader, String> {
        let m = self.metadata();
        Ok(ChannelContextReader {
            lookup: self.0.channel,
            channels: m.channels,
            id: m.channel_id,
            guild_tag: m.guild_tag,
            guild_id: m.guild_id,
            parent_tag: channel_parent_tag(scan, m)?,
        })
    }
    /// Retain the current native Store Arc without acquiring its clean State read guard.
    /// The current per-channel Draft getter accepts this borrowed eight-byte Arc slot and
    /// manages its own native reads. A clean State pointer is not a substitute for this slot.
    /// # Safety
    /// The triple is this live UI callback's already-leased typed View/Window/Context. Hold
    /// no additional Store/model lease or Embercord mutex. The projection must use only a
    /// separately proved Arc-ref consumer, copy owned output, and retain no native pointers.
    pub(crate) unsafe fn with_owned_store<R>(
        &self,
        triple: &[*mut c_void; 3],
        read: impl for<'a> FnOnce(&BorrowedArcRef<'a>) -> R,
    ) -> Option<R> {
        if triple.iter().any(|p| p.is_null()) {
            return None;
        }
        let pointer = unsafe { (self.0.get)(triple) };
        unsafe { with_retained_store(pointer, self.0.release, read) }
    }
    /// Borrow the native UI tuple synchronously; copy only owned projections.
    /// # Safety
    /// UI thread only. The caller owns the live leased View/Window/typed Context
    /// tuple proved by the official Reply metadata. No other Store read/write or
    /// entity update may be held by the caller. Native pointers must not escape.
    pub unsafe fn with_borrowed<R>(
        &self,
        triple: &[*mut c_void; 3],
        read: impl for<'a> FnOnce(&Lease<'a>) -> R,
    ) -> Option<R> {
        unsafe { self.with_owned_store(triple, |arc| self.with_arc_read(arc, read)) }?
    }

    /// # Safety
    /// The scoped Arc must come from this same validated Store profile. No native read,
    /// write or model lease may be held. Return only owned projections on the UI thread.
    pub(crate) unsafe fn with_arc_read<R>(
        &self,
        arc: &BorrowedArcRef<'_>,
        read: impl for<'a> FnOnce(&Lease<'a>) -> R,
    ) -> Option<R> {
        let s = &self.0;
        let m = &s.metadata;
        let pointer = *arc.slot;
        // SAFETY: getter returns the same retained Store allocation used by native
        // read callers; its state allocation remains live until owner is released.
        let state_owner = unsafe {
            pointer
                .add(m.owner_state)
                .cast::<*mut u8>()
                .read_unaligned()
        };
        if state_owner.is_null() {
            return None;
        }
        let lock = unsafe { state_owner.add(m.lock_offset) };
        let mut raw = GuardStorage::uninit();
        // SAFETY: this native wrapper attempts one API try-read and refuses pending
        // READY work. It initializes either the opaque Some32 or only None byte24.
        unsafe { (s.try_read)(&raw mut raw, lock, m.location as *const c_void) };
        let mode = unsafe { raw.ptr().add(m.none_offset).read() };
        if mode == m.none {
            return None;
        }
        let guard = ReadGuard {
            raw,
            release: s.drop_read,
        };
        // SAFETY: only Some initializes its first word. Its paired drop owns both
        // the shared count and tracker, including on an early projection refusal.
        let actual = unsafe { guard.raw.ptr().cast::<*const u8>().read_unaligned() };
        if mode != 0 || actual != lock {
            return None;
        }
        let lease = Lease {
            state: unsafe { actual.add(m.state_offset) },
            symbols: s,
            _guard: PhantomData,
        };
        let result = read(&lease);
        drop(guard);
        Some(result)
    }
}
/// A borrowed native Arc<Store> slot, not the Arc payload and not a leased Store State.
/// Its owner remains retained only throughout with_retained_store's synchronous projection.
pub(crate) struct BorrowedArcRef<'a> {
    slot: &'a *mut u8,
    _ui: PhantomData<Rc<()>>,
}
/// Own one native retained Store Arc during a synchronous UI projection.
/// # Safety
/// `pointer` is null or the actual result of a validated native retaining owner getter;
/// `release` takes this same kind of Arc slot. The callback must retain no native pointers.
pub(crate) unsafe fn with_retained_store<R>(
    pointer: *mut u8,
    release: OwnerDrop,
    read: impl for<'a> FnOnce(&BorrowedArcRef<'a>) -> R,
) -> Option<R> {
    if pointer.is_null() {
        return None;
    }
    let owner = Owner {
        pointer,
        release,
        _ui: PhantomData,
    };
    let borrowed = BorrowedArcRef {
        slot: &owner.pointer,
        _ui: PhantomData,
    };
    Some(read(&borrowed))
}
impl BorrowedArcRef<'_> {
    /// Only a separately source-proved native Arc-ref consumer may interpret this pointer.
    pub(crate) fn as_ptr(&self) -> *const c_void {
        std::ptr::from_ref(self.slot).cast()
    }
}
struct Owner {
    pointer: *mut u8,
    release: OwnerDrop,
    _ui: PhantomData<Rc<()>>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe { (self.release)(&raw mut self.pointer) }
    }
}
struct ReadGuard {
    raw: GuardStorage,
    release: GuardDrop,
}
impl Drop for ReadGuard {
    fn drop(&mut self) {
        unsafe { (self.release)(&raw mut self.raw) }
    }
}
/// Valid only while the matching native guard remains held. Methods return owned
/// IDs/strings; neither the Store pointer nor any borrowed native data is exposed.
pub struct Lease<'a> {
    state: *const u8,
    symbols: &'a Symbols,
    _guard: PhantomData<&'a ReadGuard>,
}
/// A missing cache record is distinct from an existing direct-message channel. Consumers such
/// as Open current need an actual Channel before constructing a URL; Reply policy does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CachedChannel {
    NotCached,
    Cached { id: u64, guild: Option<u64> },
}

/// The channel belongs to the clicked menu, regardless of the current view.
/// A forum post or thread is checked under its own ID, never its parent's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MenuChannel {
    Private(std::num::NonZeroU64),
    Guild(std::num::NonZeroU64),
}

impl MenuChannel {
    pub(crate) fn id(self) -> std::num::NonZeroU64 {
        match self {
            Self::Private(id) | Self::Guild(id) => id,
        }
    }

    pub(crate) fn matches(self, cached: Option<CachedChannel>) -> bool {
        match self {
            Self::Private(target) => {
                cached
                    == Some(CachedChannel::Cached {
                        id: target.get(),
                        guild: None,
                    })
            }
            Self::Guild(target) => matches!(
                cached,
                Some(CachedChannel::Cached { id, guild: Some(guild) })
                    if id == target.get() && guild != 0
            ),
        }
    }
}

/// Only the Sent predicate is source-proved for the first Reply/Edit consumer.
/// Other codes remain opaque and cannot authorize an edit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageState {
    Sent,
    Other(u8),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalMessage {
    pub id: u64,
    pub channel: u64,
    pub state: MessageState,
}
impl Lease<'_> {
    /// Borrow the exact State base held by this clean immutable native guard.
    /// # Safety
    /// Only an independently proved native read compatible with this shared State
    /// lease may use the pointer. Neither the pointer nor borrowed data may escape;
    /// return owned projections and finish the guard before Reply/Edit dispatch.
    pub(crate) unsafe fn source_state(&self) -> *const c_void {
        self.state.cast()
    }
    /// # Safety
    /// Same requirements as source_state. The caller also proves the exact
    /// Channel map layout for its validated, immutable projection.
    #[cfg(target_arch = "x86_64")]
    pub(crate) unsafe fn source_state_for_channel_lookup(
        &self,
        expected_lookup: usize,
    ) -> Option<*const c_void> {
        (self.symbols.metadata.channel_lookup == expected_lookup)
            .then(|| unsafe { self.source_state() })
    }
    /// Project identity/state only from an actual member of this immutable native ring.
    pub fn message(&self, channel: u64, id: u64) -> Option<CanonicalMessage> {
        // SAFETY: the projection copies initialized scalars and retains no native borrow.
        unsafe { self.with_message(channel, id, |_, identity| Some(identity)) }
    }
    /// Inspect or clone this exact borrowed Message while the same clean Store read is held.
    /// # Safety
    /// The callback must return owned data only. It may use the matching native Message clone
    /// into operation-owned storage, but must not mutate Store/UI, invoke a callback or retain
    /// the borrowed pointer. The enclosing guard must end before a Reply/Edit operation.
    pub(crate) unsafe fn with_message<R>(
        &self,
        channel: u64,
        id: u64,
        project: impl FnOnce(*const u8, CanonicalMessage) -> Option<R>,
    ) -> Option<R> {
        let reader = self.symbols.messages.as_ref()?;
        let m = &reader.metadata;
        let pointer = unsafe { reader.member(self.state.cast(), channel, id) }.ok()?;
        // A missing native status returns zero too. Membership and both identities above
        // must succeed before zero may become Sent under the same immutable lease.
        let code = unsafe { (reader.status)(self.state.cast(), pointer) };
        project(
            pointer,
            CanonicalMessage {
                id,
                channel,
                state: if code == m.sent {
                    MessageState::Sent
                } else {
                    MessageState::Other(code)
                },
            },
        )
    }
    /// Outer None refuses an unsupported active representation. This never fetches a missing
    /// record or retains a native pointer; the current clean guard owns every borrowed byte.
    pub fn cached_channel(&self, channel_id: u64) -> Option<CachedChannel> {
        let s = self.symbols;
        let m = &s.metadata;
        // SAFETY: the same bounded cache lookup is already independently validated below.
        // Both serializers separately name id and Option guild_id at these exact fields.
        unsafe {
            let channel = (s.channel)(self.state.add(m.channels).cast(), &channel_id);
            if channel.is_null() {
                return Some(CachedChannel::NotCached);
            }
            let guild = match channel.add(m.guild_tag).cast::<u64>().read_unaligned() {
                0 => None,
                1 => {
                    let id = channel.add(m.guild_id).cast::<u64>().read_unaligned();
                    if id == 0 {
                        return None;
                    }
                    Some(id)
                }
                _ => return None,
            };
            let id = channel.add(m.channel_id).cast::<u64>().read_unaligned();
            (id != 0).then_some(CachedChannel::Cached { id, guild })
        }
    }
}
impl ReplyStore for Lease<'_> {
    fn guild(&self, channel_id: u64) -> Option<Option<u64>> {
        let s = self.symbols;
        let m = &s.metadata;
        // SAFETY: both native lookup and semantic Option fields are independently
        // proved and borrowed only for this native immutable State guard.
        unsafe {
            let channel = (s.channel)(self.state.add(m.channels).cast(), &channel_id);
            if channel.is_null() {
                return Some(None);
            }
            match channel.add(m.guild_tag).cast::<u64>().read_unaligned() {
                0 => Some(None),
                1 => {
                    let id = channel.add(m.guild_id).cast::<u64>().read_unaligned();
                    (id != 0).then_some(Some(id))
                }
                _ => None,
            }
        }
    }
    fn roles(&self, guild_id: u64, user_id: u64) -> Option<Vec<String>> {
        let s = self.symbols;
        let m = &s.metadata;
        // SAFETY: native pointer getters supply dense bounds checks. No effective
        // role/auth overlay helper or cache-miss fetch is called by this service.
        unsafe {
            let guild = (s.guild)(self.state.add(m.guilds).cast(), &guild_id);
            if guild.is_null() {
                return Some(Vec::new());
            }
            let member = (s.member)(guild.add(m.members).cast(), &user_id);
            if member.is_null() {
                return Some(Vec::new());
            }
            let length = member.add(m.roles_length).cast::<usize>().read_unaligned();
            if length == 0 {
                return Some(Vec::new());
            }
            if length > isize::MAX as usize / size_of::<u64>() {
                return None;
            }
            let pointer = member
                .add(m.roles_pointer)
                .cast::<*const u64>()
                .read_unaligned();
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
pub fn prepare_scanned(
    scan: &ReferenceScan<'_, '_>,
    reply: &ReplyMetadata,
) -> Result<Prepared, String> {
    let m = locate_scanned(scan, reply)?;
    // SAFETY: strict discovery validates each complete native signature, its
    // independent caller, cached field base and owned constructor/drop pairing.
    Ok(Prepared(unsafe {
        Symbols {
            metadata: m,
            get: std::mem::transmute::<usize, OwnerGet>(m.owner_get),
            release: std::mem::transmute::<usize, OwnerDrop>(m.owner_drop),
            try_read: std::mem::transmute::<usize, TryRead>(m.try_read),
            drop_read: std::mem::transmute::<usize, GuardDrop>(m.read_drop),
            channel: std::mem::transmute::<usize, Lookup>(m.channel_lookup),
            guild: std::mem::transmute::<usize, Lookup>(m.guild_lookup),
            member: std::mem::transmute::<usize, Lookup>(m.member_lookup),
            pending_member: pending::locate(scan, &m).ok(),
            messages: None,
        }
    }))
}
/// Add canonical Message membership to the independently proved clean cached Store profile.
/// Existing Reply-only consumers keep their original, smaller preparation requirements.
pub fn prepare_messages_scanned(
    scan: &ReferenceScan<'_, '_>,
    menu: &crate::context_menu_official_locators::Metadata,
    reply: &ReplyMetadata,
) -> Result<Prepared, String> {
    let mut prepared = prepare_scanned(scan, reply)?;
    let metadata = messages::locate_scanned(scan, menu, reply, prepared.metadata())?;
    prepared.0.messages = Some(MessageReader {
        metadata,
        // SAFETY: the complete current source profile proves both const-borrow ABIs.
        lookup: unsafe { std::mem::transmute::<usize, MessageLookup>(metadata.lookup) },
        status: unsafe { std::mem::transmute::<usize, MessageStatus>(metadata.status) },
    });
    Ok(prepared)
}
fn fail(s: &str) -> String {
    format!("official Reply cache: {s}")
}
fn has(b: &[Line], s: &str) -> bool {
    b.iter().any(|l| l.text == s)
}
fn need(b: &[Line], xs: &[&str], why: &str) -> Result<(), String> {
    if xs.iter().all(|s| has(b, s)) {
        Ok(())
    } else {
        Err(fail(why))
    }
}
fn one(mut xs: Vec<usize>, why: &str) -> Result<usize, String> {
    xs.sort_unstable();
    xs.dedup();
    match xs.as_slice() {
        [x] => Ok(*x),
        _ => Err(fail(&format!("{why}: {} candidates", xs.len()))),
    }
}
fn body(s: &ReferenceScan<'_, '_>, f: usize, cap: usize) -> Result<Vec<Line>, String> {
    let (a, b) = s
        .function_bounds(f)
        .ok_or_else(|| fail("unwind owner absent"))?;
    if a != f || b <= a || b - a > cap || !s.is_code(f) {
        return Err(fail("function ownership/size changed"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("body absent"))?,
        a,
        usize::MAX,
    ))
}
fn leaf(
    s: &ReferenceScan<'_, '_>,
    f: usize,
    bytes: usize,
    count: usize,
) -> Result<Vec<Line>, String> {
    if !s.is_code(f) {
        return Err(fail("derived leaf is not code"));
    }
    Ok(x86::disasm(
        s.read(f, bytes).ok_or_else(|| fail("leaf absent"))?,
        f,
        count,
    ))
}
fn direct(s: &ReferenceScan<'_, '_>, b: &[Line]) -> Vec<usize> {
    b.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .filter(|&t| s.is_code(t))
        .collect()
}
fn after(b: &[Line], setup: &str, op: &str) -> Result<usize, String> {
    one(
        b.windows(2)
            .filter_map(|w| {
                (w[0].text == setup && w[1].text.starts_with(op))
                    .then_some(w[1].target)
                    .flatten()
            })
            .collect(),
        setup,
    )
}
fn field<'a>(
    s: &ReferenceScan<'_, '_>,
    b: &'a [Line],
    key: &[u8],
    len: &str,
) -> Result<&'a [Line], String> {
    let found = b
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            (l.text.starts_with("lea rdx,[")
                && l.target.is_some_and(|p| s.read(p, key.len()) == Some(key))
                && b[i..b.len().min(i + 6)]
                    .iter()
                    .any(|l| l.text == format!("mov r8d,{len}")))
            .then_some(i)
        })
        .collect::<Vec<_>>();
    let [i] = found.as_slice() else {
        return Err(fail("semantic field absent/ambiguous"));
    };
    Ok(&b[i.saturating_sub(8)..b.len().min(i + 7)])
}
fn location(s: &ReferenceScan<'_, '_>, p: usize) -> bool {
    s.read_usize(p)
        .zip(s.read_usize(p + 8))
        .is_some_and(|(path, len)| {
            (32..=512).contains(&len)
                && s.read(path, len)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .is_some_and(|v| {
                        v.replace('\\', "/")
                            .ends_with("discord-desktop-app-api/src/chat.rs")
                    })
                && s.read_u32(p + 16).is_some_and(|n| (1..=10000).contains(&n))
                && s.read_u32(p + 20).is_some_and(|n| (1..=1000).contains(&n))
        })
}

pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    reply: &ReplyMetadata,
) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 || s.pointer_width != 8 {
        return Err(fail("requires Win64"));
    }
    if reply.abi == crate::message_actions::official_locators::ReplyAbi::Tuple {
        return current::locate(s, reply);
    }
    let d = body(s, reply.dispatcher, 0x1000)?;
    let calls = direct(s, &d);
    let owner_get = *calls
        .first()
        .ok_or_else(|| fail("Store owner getter absent"))?;
    need(
        &body(s, owner_get, 0x80)?,
        &[
            "mov rcx,[rcx+10h]",
            "mov rax,[rax]",
            "lock inc qword ptr [rax]",
        ],
        "typed Store owner clone",
    )?;
    let owner_drop = one(
        calls
            .iter()
            .copied()
            .filter(|&f| {
                leaf(s, f, 16, 5).is_ok_and(|b| {
                    has(&b, "mov rax,[rcx]")
                        && has(&b, "lock dec qword ptr [rax]")
                        && has(&b, "ret")
                })
            })
            .collect(),
        "normal Store owner release",
    )?;
    let read_wrapper = one(
        calls
            .iter()
            .copied()
            .filter(|&f| {
                leaf(s, f, 24, 4).is_ok_and(|b| {
                    b.len() == 4
                        && b[0].text == "mov rax,[rdx]"
                        && b[1].text == "mov rdx,[rax+7B0h]"
                        && b[2].text == "add rdx,10h"
                        && b[3].text.starts_with("jmp ")
                })
            })
            .collect(),
        "same typed Store read wrapper",
    )?;
    let ri = d
        .iter()
        .position(|l| l.text.starts_with("call ") && l.target == Some(read_wrapper))
        .ok_or_else(|| fail("native read caller absent"))?;
    let location = one(
        d[ri.saturating_sub(6)..ri]
            .iter()
            .filter(|l| l.text.starts_with("lea r8,["))
            .filter_map(|l| l.target)
            .filter(|&p| location(s, p))
            .collect(),
        "original typed read Location",
    )?;
    let rb = leaf(s, read_wrapper, 24, 4)?;
    let entry = rb[3].target.ok_or_else(|| fail("read entry absent"))?;
    let r = body(s, entry, 0x200)?;
    need(
        &r,
        &[
            "cmp qword ptr [rsi+5830h],0",
            "mov [rdi],rsi",
            "mov [rdi+18h],rax",
            "movups [rdi+8],xmm0",
        ],
        "same32-byte Store guard and pending boundary",
    )?;
    let read_drop = after(&r, "mov rcx,r15", "call ")?;
    let rd = body(s, read_drop, 0x200)?;
    need(
        &rd,
        &[
            "mov rcx,[rcx]",
            "mov rax,0FFFFFFFFFFFFFFF0h",
            "lock xadd [rcx],rax",
            "cmp rax,12h",
            "mov r9,[rcx+8]",
            "mov r10,[rcx+10h]",
            "movzx r11d,byte ptr [rcx+18h]",
        ],
        "complete guard lock and TLS tracker release",
    )?;
    let mut tries = Vec::new();
    for reference in s.code_refs(read_drop..read_drop + 1) {
        let Ok(b) = body(s, reference.function, 0x200) else {
            continue;
        };
        if has(&b, "cmp qword ptr [rdi+5830h],0")
            && has(&b, "mov byte ptr [rsi+18h],0FFh")
            && has(&b, "cmp byte ptr [rbp-48h],0FFh")
        {
            tries.push(reference.function)
        }
    }
    let try_read = one(tries, "native clean try-read constructor")?;
    let t = body(s, try_read, 0x200)?;
    need(
        &t,
        &[
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov [rbp-18h],rdx",
            "mov byte ptr [rbp-10h],0",
            "mov [rbp-20h],r8",
            "lea rcx,[rax+10h]",
            "lock cmpxchg [rdi],rcx",
            "cmp qword ptr [rdi+5830h],0",
            "mov [rsi+10h],rdx",
            "mov [rsi+18h],rdx",
            "mov [rsi],rax",
            "mov [rsi+8],rcx",
        ],
        "clean optional native guard32 ABI",
    )?;
    let tc = direct(s, &t);
    if tc.len() != 4 || tc[1] != read_drop {
        return Err(fail("try-read failure/pending ownership changed"));
    }
    let tracker_try = tc[0];
    let raw_try = tc[2];
    let tracker_drop = tc[3];
    let tr = body(s, tracker_try, 0x200)?;
    need(
        &tr,
        &[
            "cmp byte ptr [rcx+r9+10h],2",
            "mov al,0FFh",
            "movups [rsi],xmm0",
            "mov [rsi+10h],al",
            "mov [rsi+11h],eax",
            "mov [rsi+14h],ecx",
        ],
        "native fallible tracking24 and exclusive reborrow refusal",
    )?;
    let pending_index = t
        .iter()
        .position(|l| l.text == "cmp qword ptr [rdi+5830h],0")
        .ok_or_else(|| fail("pending check absent"))?;
    let pending_witness = t[pending_index].addr;
    // Check actual conditional edges: None on pending via paired drop, Some only
    // after the locked pending test. No native READY apply callee is reachable.
    let pending_jump = t[pending_index + 1..]
        .iter()
        .take(6)
        .find(|l| l.text.starts_with("je "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("clean pending branch absent"))?;
    let some = t
        .iter()
        .position(|l| l.addr == pending_jump)
        .ok_or_else(|| fail("pending branch leaves constructor"))?;
    need(
        &t[pending_index + 1..some],
        &["mov byte ptr [rsi+18h],0FFh", "lea rcx,[rbp-20h]"],
        "pending refuses before opaque Some transfer",
    )?;
    if !t[pending_index + 1..some]
        .iter()
        .any(|l| l.text.starts_with("call ") && l.target == Some(read_drop))
    {
        return Err(fail("pending guard not released"));
    }
    need(
        &body(s, tracker_drop, 0x200)?,
        &[
            "mov r9,[rcx]",
            "mov r10,[rcx+8]",
            "movzx r11d,byte ptr [rcx+10h]",
        ],
        "failed try releases tracking only",
    )?;
    need(
        &t,
        &["mov rcx,rdi", "mov dl,1", "test al,al", "lea rcx,[rbp-40h]"],
        "native nonblocking try and tracker rollback",
    )?;
    let raw = body(s, raw_try, 0x80)?;
    need(
        &raw,
        &[
            "test al,8",
            "cmp rax,10h",
            "and r8b,dl",
            "lea r9,[rax+10h]",
            "lock cmpxchg [rcx],r9",
            "mov eax,r8d",
            "ret",
        ],
        "native raw try shared lock",
    )?;
    if direct(s, &raw).len() != 1 || raw.iter().any(|l| l.text.starts_with("call qword")) {
        return Err(fail("raw try gained waiting/service callbacks"));
    }
    let native_callers = s
        .code_refs(try_read..try_read + 1)
        .into_iter()
        .filter(|reference| reference.line.text.starts_with("call "))
        .filter_map(|reference| body(s, reference.function, 0x600).ok())
        .filter(|b| {
            has(b, "add rdx,10h")
                && (has(b, "mov rdx,[rdx+7B0h]")
                    || has(b, "mov rdx,[rdi+7B0h]")
                    || has(b, "mov rdx,[r14+7B0h]"))
                && (has(b, "cmp byte ptr [rbp+8],0FFh")
                    || has(b, "cmp byte ptr [rbp-38h],0FFh")
                    || has(b, "cmp r15b,0FFh"))
        })
        .count();
    if native_callers < 2 {
        return Err(fail("independent typed try-read callers unavailable"));
    }
    let channel_lookup = after(&d, "lea rdx,[rbp+548h]", "call ")?;
    // This argument setup occurs on several common action branches; require all
    // candidates to name the same map lookup rather than selecting one by order.
    let ch = body(s, channel_lookup, 0x200)?;
    need(&d, &["lea rcx,[r15+3C60h]"], "channel map lock/data base")?;
    need(
        &ch,
        &[
            "cmp qword ptr [rcx+30h],0",
            "lea rcx,[rcx+rcx*2]",
            "shl rcx,6",
            "add rcx,[rsi+8]",
            "xor ecx,ecx",
            "mov rax,rcx",
        ],
        "borrowed Channel dense lookup and null miss",
    )?;
    let (channel_debug, channel_json) = channel_schema(s)?;
    let mut guilds = Vec::new();
    for reference in s.code_refs(channel_lookup..channel_lookup + 1) {
        let Ok(b) = body(s, reference.function, 0x200) else {
            continue;
        };
        if has(&b, "cmp dword ptr [rax],1")
            && has(&b, "mov rax,[rax+8]")
            && has(&b, "lea rcx,[rdi+0AA48h]")
        {
            guilds.push(after(&b, "lea rcx,[rdi+0AA48h]", "call ")?)
        }
    }
    let guild_lookup = one(guilds, "same optional channel guild cache getter")?;
    let g = body(s, guild_lookup, 0x200)?;
    need(
        &g,
        &[
            "cmp qword ptr [rcx+18h],0",
            "imul rax,r14,3C0h",
            "add rsi,0FFFFFFFFFFFFFC48h",
            "xor esi,esi",
            "mov rax,rsi",
        ],
        "borrowed Guild cache pointer and null miss",
    )?;
    let mut members = Vec::new();
    for reference in s.code_refs(guild_lookup..guild_lookup + 1) {
        let Ok(b) = body(s, reference.function, 0x100) else {
            continue;
        };
        if has(&b, "add rcx,0AA48h")
            && has(&b, "add rax,288h")
            && has(&b, "mov rsi,[rax+38h]")
            && has(&b, "mov rdx,[rax+40h]")
            && has(&b, "mov esi,8")
            && has(&b, "xor edx,edx")
        {
            members.push(after(&b, "mov rcx,rax", "call ")?)
        }
    }
    let member_lookup = one(members, "explicit cached member pointer getter")?;
    let mm = body(s, member_lookup, 0x80)?;
    need(
        &mm,
        &[
            "cmp rax,1",
            "mov rax,[rsi+10h]",
            "cmp rdx,rax",
            "imul rax,rdx,0F0h",
            "add rax,[rsi+8]",
            "xor eax,eax",
        ],
        "Member pointer optional index bounds",
    )?;
    let index = *direct(s, &mm)
        .first()
        .ok_or_else(|| fail("Member index lookup absent"))?;
    let mi = body(s, index, 0x200)?;
    need(
        &mi,
        &[
            "imul r14,rcx,0F0h",
            "cmp r10,[rdi+r14+0E8h]",
            "mov eax,1",
            "xor eax,eax",
            "mov rdx,rcx",
        ],
        "Member User-ID key and optional index",
    )?;
    verify_lookup_leaves(s, &ch, &g, &mm, &mi)?;
    let (member_serializer, roles_witness) = member_schema(s)?;
    Ok(Metadata {
        owner_get,
        owner_drop,
        read_wrapper,
        try_read,
        read_drop,
        tracker_try,
        tracker_drop,
        raw_try,
        location,
        owner_state: 0x7b0,
        lock_offset: 0x10,
        state_offset: 0x10,
        guard_bytes: 32,
        none_offset: 24,
        none: 0xff,
        pending_offset: 0x5830,
        pending_witness,
        channel_lookup,
        channels: 0x3c50,
        channel_id: 0x58,
        guild_tag: 0,
        guild_id: 8,
        channel_debug,
        channel_json,
        guild_lookup,
        guilds: 0xaa48,
        member_lookup,
        members: 0x288,
        roles_pointer: 0x38,
        roles_length: 0x40,
        member_serializer,
        roles_witness,
    })
}
fn channel_schema(s: &ReferenceScan<'_, '_>) -> Result<(usize, usize), String> {
    let mut debug = Vec::new();
    let mut json = Vec::new();
    for key in s.find_bytes(b"guild_id") {
        for r in s.code_refs(key..key + 8) {
            if !r.line.text.starts_with("lea rdx,[") {
                continue;
            }
            let Ok(b) = body(s, r.function, 0x1000) else {
                continue;
            };
            if has(&b, "mov rdi,[rdi]")
                && has(&b, "lea r9,[rdi+0BCh]")
                && has(&b, "lea r9,[rdi+58h]")
                && field(s, &b, b"guild_id", "8").is_ok_and(|f| has(f, "mov r9,rdi"))
                && field(s, &b, b"id", "2").is_ok_and(|f| has(f, "lea r9,[rdi+58h]"))
                && b.iter().any(|l| {
                    l.text.starts_with("lea r8,[")
                        && l.target.is_some_and(|p| s.read(p, 7) == Some(b"Channel"))
                })
            {
                debug.push(r.function)
            }
            if has(&b, "mov rsi,rcx")
                && has(&b, "lea r9,[rsi+0BCh]")
                && has(&b, "lea r9,[rsi+58h]")
                && field(s, &b, b"id", "2").is_ok_and(|f| has(f, "lea r9,[rsi+58h]"))
            {
                let Ok(f) = field(s, &b, b"guild_id", "8") else {
                    continue;
                };
                if !has(f, "mov r9,rsi") {
                    continue;
                }
                let helper = after(f, "mov r9,rsi", "call ")?;
                let opt = body(s, helper, 0x200)?;
                if has(&opt, "mov r14,[rbx]")
                    && has(&opt, "mov rbx,[rbx+8]")
                    && has(&opt, "cmp r14,1")
                    && has(&opt, "mov r8d,4")
                {
                    json.push(r.function)
                }
            }
        }
    }
    Ok((
        one(debug, "semantic Channel debug Option guild_id")?,
        one(json, "semantic Channel JSON Option guild_id")?,
    ))
}

/// Proof that the cached Channel uses the complete Discord wire type.
/// The constructor is separate from the shared Reply policy so an unrelated
/// host change cannot affect startup with VoiceChatDoubleClick disabled.
#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChannelType(());

#[cfg(all(windows, target_arch = "x86_64"))]
impl ChannelType {
    const OFFSET: usize = 0xbc;

    pub(crate) fn locate(scan: &ReferenceScan<'_, '_>) -> Result<Self, String> {
        let (debug, json) = channel_schema(scan)?;
        let d = body(scan, debug, 0x1000)?;
        let j = body(scan, json, 0x1000)?;
        let kind = field(scan, &d, b"kind", "4")?;
        let wire = field(scan, &j, b"type", "4")?;
        let key = |line: &Line, name: &[u8]| {
            line.text.starts_with("lea rdx,[")
                && line
                    .target
                    .is_some_and(|p| scan.read(p, name.len()) == Some(name))
        };
        let debug_offset = format!("lea r9,[rdi+0{:X}h]", Self::OFFSET);
        let wire_offset = format!("lea r9,[rsi+0{:X}h]", Self::OFFSET);
        if !kind.windows(7).any(|w| {
            w[0].text == debug_offset
                && w[1].text.starts_with("lea rax,[")
                && w[2].text == "mov [rsp+20h],rax"
                && key(&w[3], b"kind")
                && w[4].text == "mov r8d,4"
                && w[5].text == "mov rcx,rsi"
                && w[6].text.starts_with("call ")
        }) {
            return Err(fail("Channel kind field changed"));
        }
        let writer = one(
            wire.windows(5)
                .filter_map(|w| {
                    (w[0].text == wire_offset
                        && key(&w[1], b"type")
                        && w[2].text == "lea rcx,[rsp+30h]"
                        && w[3].text == "mov r8d,4"
                        && w[4].text.starts_with("call "))
                    .then_some(w[4].target)
                    .flatten()
                })
                .collect(),
            "Channel wire type writer",
        )?;
        // The signed serializer loads a word from its fourth argument and
        // passes that value directly to the decimal writer. No enum mapping.
        // 2.0.102170 relocates the same body; both are complete pins.
        [
            "e13d9695e00ae9f884bf33a7ef715a4bd00c38721f948de6ea2e19800f04aaa7",
            "b021f6797ede4f0b7fc7d68c446c42ccc916468c25ffd1dd68520bcae8a251b7",
        ]
        .into_iter()
        .find_map(|digest| crate::native_layout_read::pinned(scan, writer, 0xbd, digest))
        .ok_or_else(|| fail("Channel wire type representation changed"))?;
        Ok(Self(()))
    }

    /// The outer None rejects invalid ownership. A cache miss is a
    /// distinct outcome used by the stock unknown-mention continuation.
    pub(crate) fn read(self, lease: &Lease<'_>, id: u64) -> Option<Option<u16>> {
        if id == 0 {
            return None;
        }
        let m = &lease.symbols.metadata;
        // SAFETY: the same clean shared Store lease owns both the lookup
        // and the exact Channel. Only a copied scalar leaves this scope.
        unsafe {
            let channel = (lease.symbols.channel)(lease.state.add(m.channels).cast(), &id);
            if channel.is_null() {
                return Some(None);
            }
            if channel.add(m.channel_id).cast::<u64>().read_unaligned() != id {
                return None;
            }
            Some(Some(
                channel.add(Self::OFFSET).cast::<u16>().read_unaligned(),
            ))
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn channel_parent_tag(s: &ReferenceScan<'_, '_>, m: &Metadata) -> Result<usize, String> {
    let json = body(s, m.channel_json, 0x1000)?;
    let debug = body(s, m.channel_debug, 0x1000)?;
    let guild = field(s, &json, b"guild_id", "8")?;
    let helper = after(guild, "mov r9,rsi", "call ")?;
    let parent = one(
        field(s, &json, b"parent_id", "9")?
            .windows(5)
            .filter_map(|w| {
                let offset = w[0].text.strip_prefix("lea r9,[rsi+")?.strip_suffix("h]")?;
                let offset = usize::from_str_radix(offset, 16).ok()?;
                (w[1].text.starts_with("lea rdx,[")
                    && w[1]
                        .target
                        .is_some_and(|target| s.read(target, 9) == Some(b"parent_id"))
                    && w[2].text == "lea rcx,[rsp+30h]"
                    && w[3].text == "mov r8d,9"
                    && w[4].text.starts_with("call ")
                    && w[4].target == Some(helper))
                .then_some(offset)
            })
            .collect(),
        "same initialized Option<Snowflake> serializer for Channel parent_id",
    )?;
    // Both independent serializers project the parent from the same Channel, and JSON
    // uses the already proved tagged Option helper for both parent_id and guild_id.
    if parent <= m.guild_id
        || parent % 8 != 0
        || parent.checked_add(16).is_none_or(|end| end > 0xc0)
        || !has(
            field(s, &debug, b"parent_id", "9")?,
            &format!("lea r9,[rdi+{parent:X}h]"),
        )
    {
        return Err(fail("independent Channel parent_id witness changed"));
    }
    Ok(parent)
}
fn member_schema(s: &ReferenceScan<'_, '_>) -> Result<(usize, usize), String> {
    const FIELDS:&[u8]=b"Memberuseruser_idnickavatarrolesjoined_atpremium_sincedeafmutependingcommunication_disabled_until";
    let off = FIELDS
        .windows(5)
        .position(|w| w == b"roles")
        .ok_or_else(|| fail("roles label absent"))?;
    let mut found = Vec::new();
    for label in s.find_bytes(FIELDS) {
        for r in s.code_refs(label + off..label + off + 5) {
            if !r.line.text.starts_with("lea rdx,[") {
                continue;
            }
            let Ok(b) = body(s, r.function, 0x1000) else {
                continue;
            };
            if !has(&b, "mov rdi,rdx") {
                continue;
            }
            let f = field(s, &b, b"roles", "5")?;
            if has(f, "lea r9,[rdi+30h]") {
                for l in f {
                    if l.text == "lea r9,[rdi+30h]" {
                        found.push((r.function, l.addr))
                    }
                }
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [(f, w)] => Ok((*f, *w)),
        _ => Err(fail("semantic cached Member roles absent/ambiguous")),
    }
}

fn verify_lookup_leaves(
    s: &ReferenceScan<'_, '_>,
    channel: &[Line],
    guild: &[Line],
    member: &[Line],
    index: &[Line],
) -> Result<(), String> {
    for b in [channel, guild, member, index] {
        if b.iter().any(|l| l.text.starts_with("call qword")) {
            return Err(fail("cache getter gained indirect service dispatch"));
        }
    }
    let c = direct(s, channel);
    let g = direct(s, guild);
    let m = direct(s, member);
    let i = direct(s, index);
    if c.len() != 3
        || g.len() != 2
        || m.len() != 2
        || i.len() != 2
        || g[0] != i[0]
        || c[2] != i[1]
        || m[1] != i[1]
    {
        return Err(fail("cache lookup hash/equality/bounds-only graph changed"));
    }
    let h = leaf(s, c[0], 32, 6)?;
    need(
        &h,
        &[
            "mov rax,[rdx]",
            "xor rax,[rcx]",
            "mul qword ptr [rcx]",
            "xor rax,rdx",
            "ret",
        ],
        "Channel Snowflake hash leaf",
    )?;
    if h.len() != 6 || h.last().is_none_or(|l| l.text != "ret") {
        return Err(fail("Channel key hash gained nonlocal effects"));
    }
    let eq = leaf(s, c[1], 16, 4)?;
    if eq
        .iter()
        .map(|l| l.text.as_str())
        .ne(["mov rax,[rcx]", "cmp rax,[rdx]", "sete al", "ret"])
    {
        return Err(fail("native key equality changed"));
    }
    let match_key = leaf(s, g[1], 40, 9)?;
    need(
        &match_key,
        &["imul rdx,3C0h", "add rdx,0FFFFFFFFFFFFFC40h"],
        "Guild bucket key shape",
    )?;
    if match_key.len() != 9
        || !match_key[8].text.starts_with("jmp ")
        || match_key[8].target != Some(c[1])
    {
        return Err(fail("Guild equality gained service effects"));
    }
    let hash = body(s, g[0], 0x80)?;
    let hc = direct(s, &hash);
    if hc.len() != 1 || hash.iter().any(|l| l.text.starts_with("call qword")) {
        return Err(fail("Guild/Member hash gained service dispatch"));
    }
    let all = leaf(s, hc[0], 256, 80)?;
    let end = all
        .iter()
        .position(|l| l.text == "ret")
        .ok_or_else(|| fail("Snowflake hash writer return absent"))?;
    let writer = &all[..=end];
    need(
        writer,
        &["mov r9,[rcx]", "mov [r8],r9", "mov [r8+20h],cl"],
        "pure native Snowflake hash writer",
    )?;
    if writer.iter().any(|l| {
        l.text.starts_with("call ")
            || l.text == "syscall"
            || l.text == "sysenter"
            || l.text.starts_with("int ")
            || (l.text.starts_with('j')
                && l.target
                    .is_none_or(|t| t < writer[0].addr || t > writer[end].addr))
    }) {
        return Err(fail("Snowflake hash writer gained nonlocal effects"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    struct Fixture {
        owner: Box<[MaybeUninit<u8>; 0x7b8]>,
        inner: Box<[MaybeUninit<u8>; 0xb030]>,
        channel: [MaybeUninit<u8>; 0xc0],
        guild: [MaybeUninit<u8>; 0x290],
        member: [MaybeUninit<u8>; 0xe0],
        message: [MaybeUninit<u8>; 0x2b0],
        role_ids: Vec<u64>,
        available: Cell<bool>,
        guild_cached: Cell<bool>,
        member_cached: Cell<bool>,
        message_cached: Cell<bool>,
        message_status: Cell<u8>,
        events: RefCell<Vec<&'static str>>,
    }
    impl Fixture {
        fn new() -> Box<Self> {
            let mut f = Box::new(Self {
                owner: Box::new([MaybeUninit::uninit(); 0x7b8]),
                inner: Box::new([MaybeUninit::uninit(); 0xb030]),
                channel: [MaybeUninit::uninit(); 0xc0],
                guild: [MaybeUninit::uninit(); 0x290],
                member: [MaybeUninit::uninit(); 0xe0],
                message: [MaybeUninit::uninit(); 0x2b0],
                role_ids: vec![29, 31],
                available: Cell::new(true),
                guild_cached: Cell::new(true),
                member_cached: Cell::new(true),
                message_cached: Cell::new(true),
                message_status: Cell::new(0),
                events: RefCell::new(Vec::new()),
            });
            let p = &raw const *f;
            let owner = f.owner.as_mut_ptr().cast::<u8>();
            let inner = f.inner.as_mut_ptr().cast::<u8>();
            let state = unsafe { inner.add(0x20) };
            // Only the fields used by these stub native boundaries/projections are initialized.
            unsafe {
                owner.cast::<*const Fixture>().write_unaligned(p);
                owner.add(0x7b0).cast::<*mut u8>().write_unaligned(inner);
                inner.add(0x10).cast::<*const Fixture>().write_unaligned(p);
                state
                    .add(0x3c50)
                    .cast::<*const Fixture>()
                    .write_unaligned(p);
                state
                    .add(0xaa48)
                    .cast::<*const Fixture>()
                    .write_unaligned(p);
                f.channel.as_mut_ptr().cast::<u64>().write_unaligned(0);
                f.channel
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(0x58)
                    .cast::<u64>()
                    .write_unaligned(17);
                f.guild
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(0x288)
                    .cast::<*const Fixture>()
                    .write_unaligned(p);
                f.member
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(0x38)
                    .cast::<*const u64>()
                    .write_unaligned(f.role_ids.as_ptr());
                f.member
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(0x40)
                    .cast::<usize>()
                    .write_unaligned(f.role_ids.len());
                let message = f.message.as_mut_ptr().cast::<u8>();
                message.add(0x1e8).cast::<u64>().write_unaligned(41);
                message.add(0x1f0).cast::<u64>().write_unaligned(17);
            }
            f
        }
        fn prepared(&self) -> Prepared {
            // Metadata consists solely of integer scalar fields. Stub function pointers
            // below replace native code; no Discord entry can execute in this fixture.
            let mut m: Metadata = unsafe { std::mem::zeroed() };
            m.owner_state = 0x7b0;
            m.lock_offset = 0x10;
            m.state_offset = 0x10;
            m.guard_bytes = 32;
            m.none_offset = 24;
            m.none = 0xff;
            m.channels = 0x3c50;
            m.channel_id = 0x58;
            m.guild_id = 8;
            m.guilds = 0xaa48;
            m.members = 0x288;
            m.roles_pointer = 0x38;
            m.roles_length = 0x40;
            Prepared(Symbols {
                metadata: m,
                get: stub_get,
                release: stub_owner_drop,
                try_read: stub_try,
                drop_read: stub_read_drop,
                channel: stub_channel,
                guild: stub_guild,
                member: stub_member,
                pending_member: None,
                messages: None,
            })
        }
        fn triple(&self) -> [*mut c_void; 3] {
            [self as *const Self as *mut c_void; 3]
        }
        fn message_prepared(&self) -> Prepared {
            let mut p = self.prepared();
            let mut metadata: messages::Metadata = unsafe { std::mem::zeroed() };
            metadata.message_id = 0x1e8;
            metadata.channel_id = 0x1f0;
            p.0.messages = Some(MessageReader {
                metadata,
                lookup: stub_message,
                status: stub_message_status,
            });
            p
        }
    }
    unsafe fn from_word<'a>(p: *const u8) -> &'a Fixture {
        unsafe { &*p.cast::<*const Fixture>().read_unaligned() }
    }
    unsafe extern "C" fn stub_get(triple: *const [*mut c_void; 3]) -> *mut u8 {
        let f = unsafe { &*(*triple)[0].cast::<Fixture>() };
        f.events.borrow_mut().push("get");
        f.owner.as_ptr() as *mut u8
    }
    unsafe extern "C" fn stub_owner_drop(owner: *mut *mut u8) {
        let f = unsafe { from_word(*owner) };
        f.events.borrow_mut().push("drop-owner");
    }
    unsafe extern "C" fn stub_try(
        out: *mut GuardStorage,
        lock: *mut u8,
        _: *const c_void,
    ) -> *mut GuardStorage {
        let f = unsafe { from_word(lock) };
        f.events.borrow_mut().push("try");
        let p = out.cast::<u8>();
        if f.available.get() {
            unsafe {
                p.cast::<*mut u8>().write_unaligned(lock);
                p.add(24).write(0);
            }
        } else {
            unsafe { p.add(24).write(0xff) }
        }
        out
    }
    unsafe extern "C" fn stub_read_drop(guard: *mut GuardStorage) {
        let lock = unsafe { guard.cast::<*const u8>().read_unaligned() };
        let f = unsafe { from_word(lock) };
        f.events.borrow_mut().push("drop-read");
    }
    unsafe extern "C" fn stub_channel(map: *const c_void, id: *const u64) -> *const u8 {
        let f = unsafe { from_word(map.cast()) };
        if unsafe { *id } == 17 {
            f.channel.as_ptr().cast()
        } else {
            std::ptr::null()
        }
    }
    unsafe extern "C" fn stub_guild(map: *const c_void, id: *const u64) -> *const u8 {
        let f = unsafe { from_word(map.cast()) };
        if f.guild_cached.get() && unsafe { *id } == 19 {
            f.guild.as_ptr().cast()
        } else {
            std::ptr::null()
        }
    }
    unsafe extern "C" fn stub_member(map: *const c_void, id: *const u64) -> *const u8 {
        let f = unsafe { from_word(map.cast()) };
        if f.member_cached.get() && unsafe { *id } == 23 {
            f.member.as_ptr().cast()
        } else {
            std::ptr::null()
        }
    }
    unsafe extern "C" fn stub_message(state: *const c_void, _channel: u64, _id: u64) -> *const u8 {
        let f = unsafe { from_word(state.cast::<u8>().add(0x3c50)) };
        f.events.borrow_mut().push("lookup-message");
        if f.message_cached.get() {
            f.message.as_ptr().cast()
        } else {
            std::ptr::null()
        }
    }
    unsafe extern "C" fn stub_message_status(state: *const c_void, _message: *const u8) -> u8 {
        let f = unsafe { from_word(state.cast::<u8>().add(0x3c50)) };
        f.events.borrow_mut().push("status");
        f.message_status.get()
    }
    #[test]
    fn owned_store_lends_arc_slot_without_state_read_and_releases_after_projection() {
        let f = Fixture::new();
        let p = f.prepared();
        f.available.set(false);
        let copied = unsafe {
            p.with_owned_store(&f.triple(), |store| {
                f.events.borrow_mut().push("project-owned");
                assert_eq!(
                    store.as_ptr().cast::<*mut u8>().read(),
                    f.owner.as_ptr() as *mut u8
                );
                String::from("owned draft projection")
            })
        };
        assert_eq!(copied.as_deref(), Some("owned draft projection"));
        assert_eq!(&*f.events.borrow(), &["get", "project-owned", "drop-owner"]);
        f.events.borrow_mut().clear();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            p.with_owned_store::<()>(&f.triple(), |_| {
                f.events.borrow_mut().push("project-panic");
                panic!("synthetic owned projection failure");
            })
        }));
        assert!(failed.is_err());
        assert_eq!(&*f.events.borrow(), &["get", "project-panic", "drop-owner"]);
        f.events.borrow_mut().clear();
        let mut missing = f.triple();
        missing[2] = std::ptr::null_mut();
        assert!(unsafe { p.with_owned_store(&missing, |_| ()) }.is_none());
        assert!(f.events.borrow().is_empty());
    }
    #[test]
    fn canonical_membership_and_identity_precede_status_and_other_codes_stay_opaque() {
        let f = Fixture::new();
        let p = f.message_prepared();
        let triple = f.triple();
        f.message_cached.set(false);
        assert_eq!(
            unsafe { p.with_borrowed(&triple, |l| l.message(17, 41)) },
            Some(None)
        );
        assert_eq!(
            &*f.events.borrow(),
            &["get", "try", "lookup-message", "drop-read", "drop-owner"]
        );
        f.message_cached.set(true);
        f.events.borrow_mut().clear();
        assert_eq!(
            unsafe { p.with_borrowed(&triple, |l| l.message(19, 41)) },
            Some(None)
        );
        assert!(!f.events.borrow().contains(&"status"));
        f.events.borrow_mut().clear();
        assert_eq!(
            unsafe { p.with_borrowed(&triple, |l| l.message(17, 41)) },
            Some(Some(CanonicalMessage {
                id: 41,
                channel: 17,
                state: MessageState::Sent
            }))
        );
        assert_eq!(
            &*f.events.borrow(),
            &[
                "get",
                "try",
                "lookup-message",
                "status",
                "drop-read",
                "drop-owner"
            ]
        );
        f.message_status.set(7);
        assert_eq!(
            unsafe { p.with_borrowed(&triple, |l| l.message(17, 41)) },
            Some(Some(CanonicalMessage {
                id: 41,
                channel: 17,
                state: MessageState::Other(7)
            }))
        );
    }
    #[test]
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn channel_context_reads_only_active_parent_payloads_for_the_exact_channel() {
        use embercord_features::message_logger::OptionalSnowflake::{Id, Missing, Null};
        let mut f = Fixture::new();
        let state = unsafe { f.inner.as_ptr().add(0x20).cast() };
        let channel = f.channel.as_mut_ptr().cast::<u8>();
        let reader = ChannelContextReader {
            lookup: stub_channel,
            channels: 0x3c50,
            id: 0x58,
            guild_tag: 0,
            guild_id: 8,
            parent_tag: 0x10,
        };
        unsafe {
            channel.add(0x10).cast::<u64>().write_unaligned(0);
            let dm = reader.read(state, 17).unwrap();
            assert!(dm.parent == Null && dm.guild == Null);
            assert!(reader.read(state, 99).is_none());
            channel.add(0x10).cast::<u64>().write_unaligned(2);
            assert!(reader.read(state, 17).unwrap().parent == Missing);
            channel.add(0x18).cast::<u64>().write_unaligned(31);
            channel.add(0x10).cast::<u64>().write_unaligned(1);
            assert!(matches!(reader.read(state, 17).unwrap().parent, Id(id) if id.get() == 31));
            channel.add(0x58).cast::<u64>().write_unaligned(18);
            assert!(reader.read(state, 17).is_none());
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn voice_chat_double_click_channel_type_requires_exact_member_and_full_word() {
        let mut f = Fixture::new();
        let p = f.prepared();
        let reader = ChannelType(());
        for value in [2u16, 13, 0, 0x102, 0x10d, u16::MAX] {
            unsafe {
                f.channel
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(ChannelType::OFFSET)
                    .cast::<u16>()
                    .write_unaligned(value);
                assert_eq!(
                    p.with_borrowed(&f.triple(), |lease| (
                        reader.read(lease, 17),
                        reader.read(lease, 99),
                        reader.read(lease, 0)
                    )),
                    Some((Some(Some(value)), Some(None), None))
                );
            }
        }
        unsafe {
            f.channel
                .as_mut_ptr()
                .cast::<u8>()
                .add(0x58)
                .cast::<u64>()
                .write_unaligned(19);
            assert_eq!(
                p.with_borrowed(&f.triple(), |lease| reader.read(lease, 17)),
                Some(None)
            );
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    #[ignore = "file-only Channel schema check with EMBERCORD_OFFLINE_PHOENIX"]
    fn official_voice_channel_kind() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let image = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(image.image());
        ChannelType::locate(&scan).expect("same kind and numeric wire type");
    }

    #[test]
    fn cached_channel_distinguishes_absence_from_dm_and_copies_only_active_fields() {
        let mut f = Fixture::new();
        let prepared = f.prepared();
        let triple = f.triple();
        let copied = unsafe {
            prepared.with_borrowed(&triple, |lease| {
                (lease.cached_channel(99), lease.cached_channel(17))
            })
        }
        .unwrap();
        assert_eq!(
            copied,
            (
                Some(CachedChannel::NotCached),
                Some(CachedChannel::Cached {
                    id: 17,
                    guild: None
                }),
            )
        );
        // A DM's absent guild payload was never initialized. Set it only for active Some.
        unsafe {
            let channel = f.channel.as_mut_ptr().cast::<u8>();
            channel.cast::<u64>().write_unaligned(1);
            channel.add(8).cast::<u64>().write_unaligned(19);
        }
        assert_eq!(
            unsafe { prepared.with_borrowed(&triple, |lease| lease.cached_channel(17)) },
            Some(Some(CachedChannel::Cached {
                id: 17,
                guild: Some(19)
            }))
        );
        unsafe {
            f.channel.as_mut_ptr().cast::<u64>().write_unaligned(2);
        }
        f.events.borrow_mut().clear();
        assert_eq!(
            unsafe { prepared.with_borrowed(&triple, |lease| lease.cached_channel(17)) },
            Some(None)
        );
        assert_eq!(
            &*f.events.borrow(),
            &["get", "try", "drop-read", "drop-owner"]
        );
        assert_eq!(
            copied.1,
            Some(CachedChannel::Cached {
                id: 17,
                guild: None
            })
        );
    }

    #[test]
    fn pending_member_requires_current_parent_self_and_known_cached_option() {
        let mut f = Fixture::new();
        let mut p = f.prepared();
        let read = |f: &Fixture, p: &Prepared, parent, guild, user| unsafe {
            p.with_borrowed(&f.triple(), |s| s.pending_member(parent, guild, user))
                .unwrap()
        };
        assert_eq!(read(&f, &p, 17, 19, 23), None);
        p.0.pending_member = Some(pending::MemberLayout {
            auth: 0x3740,
            user: 0x3768,
            pending: 0xdf,
        });
        assert_eq!(read(&f, &p, 17, 19, 23), None); // DM, no guild payload.
        unsafe {
            let c = f.channel.as_mut_ptr().cast::<u8>();
            c.cast::<u64>().write_unaligned(1);
            c.add(8).cast::<u64>().write_unaligned(19);
            let state = f.inner.as_mut_ptr().cast::<u8>().add(0x20);
            state.add(0x3740).cast::<u32>().write_unaligned(2);
        }
        assert_eq!(read(&f, &p, 17, 19, 23), None); // No active user payload.
        unsafe {
            let state = f.inner.as_mut_ptr().cast::<u8>().add(0x20);
            state.add(0x3740).cast::<u32>().write_unaligned(0);
            state.add(0x3768).cast::<u64>().write_unaligned(23);
        }
        for (byte, expected) in [
            (0, Some(false)),
            (1, Some(true)),
            (2, Some(false)),
            (3, None),
        ] {
            f.member[0xdf].write(byte);
            assert_eq!(read(&f, &p, 17, 19, 23), expected);
        }
        f.member[0xdf].write(0);
        assert_eq!(read(&f, &p, 18, 19, 23), None);
        assert_eq!(read(&f, &p, 17, 20, 23), None);
        assert_eq!(read(&f, &p, 17, 19, 24), None);
        f.guild_cached.set(false);
        assert_eq!(read(&f, &p, 17, 19, 23), None);
        f.guild_cached.set(true);
        f.member_cached.set(false);
        assert_eq!(read(&f, &p, 17, 19, 23), None);
        f.member_cached.set(true);
        unsafe {
            let state = f.inner.as_mut_ptr().cast::<u8>().add(0x20);
            state.add(0x3768).cast::<u64>().write_unaligned(24);
        };
        assert_eq!(read(&f, &p, 17, 19, 23), None);
    }
    #[test]
    fn clean_guard_owns_only_some_and_copies_cached_reply_fields() {
        assert_eq!(size_of::<GuardStorage>(), 32);
        assert_eq!(align_of::<GuardStorage>(), 16);
        let mut f = Fixture::new();
        let prepared = f.prepared();
        let triple = f.triple();
        // None guild initializes only its discriminant; its inactive payload is opaque.
        assert_eq!(
            unsafe { prepared.with_borrowed(&triple, |s| s.guild(17)) },
            Some(Some(None))
        );
        assert_eq!(
            &*f.events.borrow(),
            &["get", "try", "drop-read", "drop-owner"]
        );
        unsafe {
            let c = f.channel.as_mut_ptr().cast::<u8>();
            c.cast::<u64>().write_unaligned(1);
            c.add(8).cast::<u64>().write_unaligned(19);
        }
        f.events.borrow_mut().clear();
        let copied = unsafe {
            prepared.with_borrowed(&triple, |s| {
                f.events.borrow_mut().push("copy");
                (s.guild(17), s.roles(19, 23))
            })
        }
        .unwrap();
        assert_eq!(
            copied,
            (Some(Some(19)), Some(vec!["29".into(), "31".into()]))
        );
        f.role_ids[0] = 99;
        assert_eq!(copied.1.unwrap(), vec!["29", "31"]);
        assert_eq!(
            &*f.events.borrow(),
            &["get", "try", "copy", "drop-read", "drop-owner"]
        );
        f.member_cached.set(false);
        assert_eq!(
            unsafe { prepared.with_borrowed(&triple, |s| s.roles(19, 23)) },
            Some(Some(Vec::new()))
        );
        f.guild_cached.set(false);
        assert_eq!(
            unsafe { prepared.with_borrowed(&triple, |s| s.roles(19, 23)) },
            Some(Some(Vec::new()))
        );
        f.events.borrow_mut().clear();
        f.available.set(false);
        // The stub initializes only None byte24. No first-word read, guard drop or
        // projection callback is permitted on this path; the Store owner still drops.
        assert_eq!(unsafe { prepared.with_borrowed(&triple, |_| 17) }, None);
        assert_eq!(&*f.events.borrow(), &["get", "try", "drop-owner"]);
    }
}

#[cfg(target_arch = "x86_64")]
#[path = "message_actions_official_store/guild.rs"]
mod guild;

