//! Synchronous owned MCA policy projections under the existing clean official Store lease.
//! Permission coverage is limited to warm, untimed, version-current native cache entries.
use serde::{Deserialize, Serialize};
use crate::{
    message_actions::{
        official_locators::Metadata as ReplyMetadata,
        official_store::{CachedChannel, Lease, Metadata as CacheMetadata},
    },
    message_policy_official_locators::{self as locators, CachedPermissions, Metadata},
    reference_scan::ReferenceScan,
};
use std::{
    ffi::c_void,
    sync::atomic::{AtomicU8, Ordering},
};
type CacheLookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
type UnlockSlow = unsafe extern "C" fn(*mut u8, u32);
crate::fn_ptr_addr!(CacheLookup, cache_lookup_addr);
crate::fn_ptr_addr!(UnlockSlow, unlock_slow_addr);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionReader {
    metadata: CachedPermissions,
    #[serde(with = "cache_lookup_addr")]
    lookup: CacheLookup,
    #[serde(with = "unlock_slow_addr")]
    unlock: UnlockSlow,
}
struct CacheGuard<'a> {
    mutex: &'a AtomicU8,
    unlock: UnlockSlow,
}
impl Drop for CacheGuard<'_> {
    fn drop(&mut self) {
        // Native unlock preserves a newly parked waiter: the slow path owns wake/fair handoff.
        if self
            .mutex
            .compare_exchange(1, 0, Ordering::Release, Ordering::Relaxed)
            .is_err()
        {
            unsafe { (self.unlock)(self.mutex.as_ptr(), 0) };
        }
    }
}
impl PermissionReader {
    unsafe fn copy(&self, state: *const u8, channel: u64) -> Option<bool> {
        unsafe { self.copy_masked(state, channel, 1u64 << self.metadata.send_bit) }
    }

    unsafe fn copy_masked(&self, state: *const u8, channel: u64, mask: u64) -> Option<bool> {
        if state.is_null() || channel == 0 || mask == 0 {
            return None;
        }
        let m = &self.metadata;
        // Only the native feature gate's direct true branch is covered. Its override/TLS
        // branch stays unknown instead of calling any thread identity or provider machinery.
        if unsafe { state.add(m.cache_feature).cast::<u64>().read_unaligned() } == 0
            || unsafe { state.add(m.cache_override).read() } != 0
        {
            return None;
        }
        // This is the exact native interior cache mutex, independent of the enclosing Store read.
        let mutex = unsafe { &*state.add(m.mutex).cast::<AtomicU8>() };
        mutex
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        let _guard = CacheGuard {
            mutex,
            unlock: self.unlock,
        };
        // No domain callback runs while this guard is owned. Lookup has only native scalar
        // hash/equality leaves, and returns a borrowed value for this exact canonical channel key.
        let value = unsafe { (self.lookup)(state.add(m.table).cast(), &channel) };
        if value.is_null() {
            return None;
        }
        // Tag zero is the native untimed construction. Timed/unknown tags never read expiry.
        if unsafe { value.cast::<u32>().read_unaligned() } != 0 {
            return None;
        }
        let version = unsafe { state.add(m.version).cast::<u64>().read_unaligned() };
        if unsafe { value.add(m.value_version).cast::<u64>().read_unaligned() } != version {
            return None;
        }
        let bits = unsafe {
            value
                .add(m.value_permissions)
                .cast::<u64>()
                .read_unaligned()
        };
        Some(bits & mask != 0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelPolicy {
    pub self_user: u64,
    pub guild: Option<u64>,
    /// Unknown on cold/timed/stale/contended entries; refuses BOTH guild edit and reply.
    pub can_send_messages: Option<bool>,
}
#[cfg(feature = "native-development-hooks")]
pub(crate) struct ThreadPolicyFacts {
    pub(crate) can_create_threads: Option<bool>,
    pub(crate) pending_member: Option<bool>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPrepared {
    metadata: Metadata,
    permissions: Option<PermissionReader>,
}
impl PolicyPrepared {
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }
    pub(crate) fn account(&self, lease: &Lease<'_>) -> Option<std::num::NonZeroU64> {
        // SAFETY: this is the native clean read guard for the validated State.
        unsafe { copy_self(&self.metadata, lease.source_state().cast()) }
            .and_then(std::num::NonZeroU64::new)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn account_reader(&self) -> AccountReader {
        AccountReader(self.metadata)
    }
    pub fn copy(&self, lease: &Lease<'_>, channel: u64) -> Option<ChannelPolicy> {
        let guild = match lease.cached_channel(channel)? {
            CachedChannel::Cached { id, guild } if id == channel && id != 0 => guild,
            _ => return None,
        };
        // SAFETY: this exact Lease holds the validated clean native shared State borrow;
        // metadata independently binds both scalar fields to its native current-user comparison.
        let self_user = unsafe { copy_self(&self.metadata, lease.source_state().cast()) }?;
        let can_send_messages = if guild.is_some() {
            self.permissions
                .as_ref()
                .and_then(|reader| unsafe { reader.copy(lease.source_state().cast(), channel) })
        } else {
            None
        };
        Some(ChannelPolicy {
            self_user,
            guild,
            can_send_messages,
        })
    }

    /// Only a version-current permission hit for the authenticated current guild channel.
    pub(crate) fn can_manage_messages(
        &self,
        lease: &Lease<'_>,
        channel: u64,
        guild: u64,
    ) -> Option<bool> {
        if lease.cached_channel(channel)?
            != (CachedChannel::Cached {
                id: channel,
                guild: Some(guild),
            })
        {
            return None;
        }
        let reader = self.permissions.as_ref()?;
        // SAFETY: the same clean Store guard lends the canonical State to the permission cache.
        unsafe {
            reader.copy_masked(
                lease.source_state().cast(),
                channel,
                reader.metadata.manage_messages?,
            )
        }
    }

    #[cfg(feature = "native-development-hooks")]
    pub(crate) fn thread_facts(
        &self,
        lease: &Lease<'_>,
        parent: u64,
        guild: u64,
    ) -> Option<ThreadPolicyFacts> {
        if lease.cached_channel(parent)?
            != (CachedChannel::Cached {
                id: parent,
                guild: Some(guild),
            })
        {
            return None;
        }
        // The current clean guard owns this opaque native State for the whole projection.
        let state = unsafe { lease.source_state().cast() };
        let self_user = unsafe { copy_self(&self.metadata, state) }?;
        let can_create_threads = self.permissions.as_ref().and_then(|reader| {
            let mask = reader.metadata.create_threads?;
            unsafe { reader.copy_masked(state, parent, mask) }
        });
        Some(ThreadPolicyFacts {
            can_create_threads,
            pending_member: lease.pending_member(parent, guild, self_user),
        })
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) struct AccountReader(Metadata);

#[cfg(all(windows, target_arch = "x86_64"))]
impl AccountReader {
    pub(crate) fn state_layout(&self) -> (usize, usize, u32) {
        (self.0.auth_tag, self.0.self_user, self.0.auth_none)
    }

    /// # Safety
    /// The caller holds a clean read or exclusive invocation borrow of the exact State.
    pub(crate) unsafe fn is_signed_out(&self, state: *const std::ffi::c_void) -> bool {
        !state.is_null()
            && unsafe {
                state
                    .cast::<u8>()
                    .add(self.0.auth_tag)
                    .cast::<u32>()
                    .read_unaligned()
            } == self.0.auth_none
    }

    /// # Safety
    /// The caller holds a clean read or exclusive invocation borrow of the exact
    /// locator-validated State. No references into native storage are returned.
    pub(crate) unsafe fn read(
        &self,
        state: *const std::ffi::c_void,
    ) -> Option<std::num::NonZeroU64> {
        unsafe { copy_self(&self.0, state.cast()) }.and_then(std::num::NonZeroU64::new)
    }
}
/// Native identity/channel and optional warm untimed permission hits. Cold/timed/busy stay unknown.
pub fn prepare_scanned(
    s: &ReferenceScan<'_, '_>,
    cache: &CacheMetadata,
    reply: &ReplyMetadata,
) -> Result<PolicyPrepared, String> {
    let metadata = locators::prepare_scanned(s, cache, reply)?;
    let permissions = metadata
        .cached_permissions
        .map(|metadata| PermissionReader {
            lookup: unsafe { std::mem::transmute::<usize, CacheLookup>(metadata.lookup) },
            unlock: unsafe { std::mem::transmute::<usize, UnlockSlow>(metadata.unlock_slow) },
            metadata,
        });
    Ok(PolicyPrepared {
        metadata,
        permissions,
    })
}
unsafe fn copy_self(metadata: &Metadata, state: *const u8) -> Option<u64> {
    if state.is_null()
        || unsafe { state.add(metadata.auth_tag).cast::<u32>().read_unaligned() }
            == metadata.auth_none
    {
        return None;
    }
    // Native Some initializes this scalar. None above reads no inactive user payload/padding.
    let id = unsafe { state.add(metadata.self_user).cast::<u64>().read_unaligned() };
    (id != 0).then_some(id)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{
        mem::MaybeUninit,
        sync::atomic::{AtomicBool, AtomicUsize},
    };
    #[repr(C)]
    struct Fixture {
        mutex: AtomicU8,
        padding: [u8; 7],
        key: u64,
        version: u64,
        value: [MaybeUninit<u8>; 40],
        feature: u64,
        override_flag: u8,
        slow_calls: AtomicUsize,
        add_waiter: AtomicBool,
    }
    unsafe extern "C" fn lookup(table: *const c_void, key: *const u64) -> *const u8 {
        let fixture = unsafe { &*table.cast::<u8>().sub(8).cast::<Fixture>() };
        if unsafe { key.read() } != fixture.key {
            return std::ptr::null();
        }
        if fixture.add_waiter.load(Ordering::Relaxed) {
            fixture.mutex.store(3, Ordering::Relaxed);
        }
        fixture.value.as_ptr().cast()
    }
    unsafe extern "C" fn unlock(mutex: *mut u8, fair: u32) {
        assert_eq!(fair, 0);
        let fixture = unsafe { &*mutex.cast::<Fixture>() };
        fixture.slow_calls.fetch_add(1, Ordering::Relaxed);
        fixture.mutex.store(0, Ordering::Release);
    }
    fn fixture() -> (Fixture, PermissionReader) {
        let mut f = Fixture {
            mutex: AtomicU8::new(0),
            padding: [0; 7],
            key: 17,
            version: 9,
            value: [MaybeUninit::uninit(); 40],
            feature: 1,
            override_flag: 0,
            slow_calls: AtomicUsize::new(0),
            add_waiter: AtomicBool::new(false),
        };
        unsafe {
            let value = f.value.as_mut_ptr().cast::<u8>();
            value.cast::<u32>().write_unaligned(0);
            value.add(0x18).cast::<u64>().write_unaligned(9);
            value.add(0x20).cast::<u64>().write_unaligned(1 << 11);
        }
        let reader = PermissionReader {
            metadata: CachedPermissions {
                query_witness: 0,
                mutex: 0,
                table: 8,
                version: 16,
                cache_feature: std::mem::offset_of!(Fixture, feature),
                cache_override: std::mem::offset_of!(Fixture, override_flag),
                lookup: 0,
                unlock_slow: 0,
                value_version: 0x18,
                value_permissions: 0x20,
                send_bit: 11,
                manage_messages: Some(1 << 13),
                #[cfg(feature = "native-development-hooks")]
                create_threads: None,
            },
            lookup,
            unlock,
        };
        (f, reader)
    }
    pub(crate) fn recorded_manage(channel: u64, granted: bool, stale: bool) -> Option<bool> {
        let (mut f, reader) = fixture();
        let mask = reader.metadata.manage_messages?;
        if stale {
            f.version += 1;
        }
        // The default fixture grants Send Messages only. Flip the Manage Messages bit
        // independently and check the same versioned lookup used by the click consumer.
        let observed = unsafe {
            if granted {
                f.value
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(reader.metadata.value_permissions)
                    .cast::<u64>()
                    .write_unaligned(mask);
            }
            reader.copy_masked((&f as *const Fixture).cast(), channel, mask)
        };
        assert_eq!(f.mutex.load(Ordering::Relaxed), 0);
        observed
    }

    #[test]
    fn cached_permission_refuses_wrong_key_timed_unknown_stale_busy_and_balances_every_owner() {
        let (mut f, reader) = fixture();
        let copy = |f: &Fixture, key| unsafe { reader.copy((f as *const Fixture).cast(), key) };
        assert_eq!(copy(&f, 17), Some(true));
        unsafe {
            f.value
                .as_mut_ptr()
                .cast::<u8>()
                .add(0x20)
                .cast::<u64>()
                .write_unaligned(1 << 13)
        };
        assert_eq!(copy(&f, 17), Some(false));
        assert_eq!(
            unsafe {
                reader.copy_masked(
                    (&f as *const Fixture).cast(),
                    17,
                    reader.metadata.manage_messages.unwrap(),
                )
            },
            Some(true),
        );
        assert_eq!(copy(&f, 18), None);
        assert_eq!(f.mutex.load(Ordering::Relaxed), 0);
        for tag in [1, 2, u32::MAX] {
            unsafe { f.value.as_mut_ptr().cast::<u32>().write_unaligned(tag) };
            assert_eq!(copy(&f, 17), None);
            assert_eq!(f.mutex.load(Ordering::Relaxed), 0);
        }
        unsafe { f.value.as_mut_ptr().cast::<u32>().write_unaligned(0) };
        f.version = 10;
        assert_eq!(copy(&f, 17), None);
        assert_eq!(f.mutex.load(Ordering::Relaxed), 0);
        f.version = 9;
        f.mutex.store(3, Ordering::Relaxed);
        assert_eq!(copy(&f, 17), None);
        assert_eq!(f.mutex.load(Ordering::Relaxed), 3);
        assert_eq!(f.slow_calls.load(Ordering::Relaxed), 0);
        f.mutex.store(0, Ordering::Relaxed);
        f.add_waiter.store(true, Ordering::Relaxed);
        assert_eq!(copy(&f, 17), Some(false));
        assert_eq!(f.mutex.load(Ordering::Relaxed), 0);
        assert_eq!(f.slow_calls.load(Ordering::Relaxed), 1);
        // Even a miss after successful acquisition releases ownership.
        assert_eq!(copy(&f, 18), None);
        assert_eq!(f.mutex.load(Ordering::Relaxed), 0);
        f.feature = 0;
        assert_eq!(copy(&f, 17), None);
        f.feature = 1;
        f.override_flag = 1;
        assert_eq!(copy(&f, 17), None);
        assert_eq!(copy(&f, 0), None);
        assert_eq!(unsafe { reader.copy(std::ptr::null(), 17) }, None);
    }
    #[test]
    fn identity_uses_only_initialized_scalars_and_none_never_reads_inactive_user() {
        let metadata = Metadata {
            auth_tag: 0,
            auth_none: 2,
            self_user: 0x28,
            ordinary_dispatcher: 0,
            own_user_witness: 0,
            flags: 0,
            flags_auth_witness: 0,
            cached_permissions: None,
        };
        let mut state = [MaybeUninit::<u8>::uninit(); 0x30];
        let raw = state.as_mut_ptr().cast::<u8>();
        unsafe { raw.cast::<u32>().write_unaligned(2) };
        assert_eq!(unsafe { copy_self(&metadata, raw) }, None);
        unsafe {
            raw.cast::<u32>().write_unaligned(0);
            raw.add(0x28).cast::<u64>().write_unaligned(17);
        }
        assert_eq!(unsafe { copy_self(&metadata, raw) }, Some(17));
        unsafe { raw.add(0x28).cast::<u64>().write_unaligned(0) };
        assert_eq!(unsafe { copy_self(&metadata, raw) }, None);
        assert_eq!(unsafe { copy_self(&metadata, std::ptr::null()) }, None);
    }
}
