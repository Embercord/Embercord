//! Execute the stock Connections activity task from an explicit Workspace menu action.

use serde::{Deserialize, Serialize};
use super::{Prepared, address, word};
use crate::{
    composer_draft::WorkspacePrepared, message_actions::official_store::BorrowedArcRef,
    message_click_runtime as messages, native_entities::RawContext, reference_scan::ReferenceScan,
};
use embercord_features::game_activity_toggle::SpotifyError;
use std::{
    ffi::c_void,
    mem::{ManuallyDrop, MaybeUninit, offset_of, size_of},
    num::NonZeroU64,
    sync::atomic::{AtomicUsize, Ordering},
};

mod evidence;

#[repr(C)]
struct NativeString {
    capacity: usize,
    data: *mut u8,
    len: usize,
}

#[repr(C)]
struct NativeAction {
    provider: NativeString,
    key: NativeString,
    store: *mut u8,
    future: [MaybeUninit<u8>; 0x10],
    change: u32,
    initial: u8,
    padding: [MaybeUninit<u8>; 3],
}

const _: () = {
    assert!(size_of::<NativeString>() == 0x18);
    assert!(offset_of!(NativeAction, store) == 0x30);
    assert!(offset_of!(NativeAction, change) == 0x48);
    assert!(offset_of!(NativeAction, initial) == 0x4c);
    assert!(size_of::<NativeAction>() == 0x50);
};

type CloneString =
    unsafe extern "C" fn(*mut NativeString, *const NativeString) -> *mut NativeString;
type DropString = unsafe extern "C" fn(*mut NativeString);
type Activity = unsafe extern "C" fn(u8) -> u32;
type Lookup = unsafe extern "C" fn(*mut RawContext) -> *const u8;
type Spawn = unsafe extern "C" fn(*const u8, *mut NativeAction) -> *mut c_void;
type DropReceiver = unsafe extern "C" fn(*mut *mut c_void);
crate::fn_ptr_addr!(CloneString, clone_string_addr);
crate::fn_ptr_addr!(DropString, drop_string_addr);
crate::fn_ptr_addr!(Activity, activity_addr);
crate::fn_ptr_addr!(Lookup, lookup_addr);
crate::fn_ptr_addr!(Spawn, spawn_addr);
crate::fn_ptr_addr!(DropReceiver, drop_receiver_addr);

struct OwnedString {
    value: NativeString,
    drop_string: DropString,
}

impl OwnedString {
    fn into_native(self) -> NativeString {
        let owned = ManuallyDrop::new(self);
        // SAFETY: native ownership moves into the host task once and must never drop here.
        unsafe { std::ptr::read(&owned.value) }
    }
}

impl Drop for OwnedString {
    fn drop(&mut self) {
        // SAFETY: the clone and this cleanup were validated against the same stock task.
        unsafe { (self.drop_string)(&raw mut self.value) };
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct PreparedAction {
    #[serde(with = "clone_string_addr")]
    clone_string: CloneString,
    #[serde(with = "drop_string_addr")]
    drop_string: DropString,
    #[serde(with = "activity_addr")]
    activity: Activity,
    #[serde(with = "lookup_addr")]
    workspace: Lookup,
    #[serde(with = "spawn_addr")]
    spawn: Spawn,
    #[serde(with = "drop_receiver_addr")]
    drop_receiver: DropReceiver,
}

impl PreparedAction {
    pub(in super::super) fn prepare(
        scan: &ReferenceScan<'_, '_>,
        connections: &Prepared,
    ) -> Option<Self> {
        let p = evidence::locate(scan, connections.stock_card)?;
        // SAFETY: preparation validates the complete host argument and ownership paths.
        Some(unsafe {
            Self {
                clone_string: std::mem::transmute::<usize, CloneString>(p.clone_string),
                drop_string: std::mem::transmute::<usize, DropString>(p.drop_string),
                activity: std::mem::transmute::<usize, Activity>(p.activity),
                workspace: std::mem::transmute::<usize, Lookup>(p.workspace),
                spawn: std::mem::transmute::<usize, Spawn>(p.spawn),
                drop_receiver: std::mem::transmute::<usize, DropReceiver>(p.drop_receiver),
            }
        })
    }

    /// # Safety
    /// Use only for the current controller's explicit Spotify menu activation. `window` and
    /// `app` are this activation's live native Window/App. Supply the verified window key,
    /// Workspace generation and account from the current menu. Hold no other native lease.
    #[allow(clippy::too_many_arguments)]
    pub(in super::super) unsafe fn submit(
        &self,
        connections: &Prepared,
        workspace: &WorkspacePrepared,
        window: *mut c_void,
        app: *mut c_void,
        expected_window: u64,
        expected_workspace: [u32; 2],
        expected_account: NonZeroU64,
        value: bool,
    ) -> Result<(), SpotifyError> {
        if cfg!(test) || window.is_null() || app.is_null() {
            return Err(SpotifyError::Unavailable);
        }
        if messages::official_window_key(window) != Some(expected_window) {
            return Err(SpotifyError::Cancelled);
        }
        // SAFETY: this native activation retains the active Workspace for the whole callback.
        unsafe {
            crate::workspace_route::with_account_workspace(window, app, |current, context| {
                if current != expected_workspace {
                    return Some(Err(SpotifyError::Cancelled));
                }
                workspace.with_store(context, |arc| {
                    self.submit_with_store(connections, context, arc, expected_account, value)
                        .ok_or(SpotifyError::Unavailable)
                })
            })
        }
        .unwrap_or(Err(SpotifyError::Unavailable))
    }

    unsafe fn submit_with_store(
        &self,
        connections: &Prepared,
        context: *mut RawContext,
        arc: &BorrowedArcRef<'_>,
        expected_account: NonZeroU64,
        value: bool,
    ) -> Option<()> {
        // Copy the two original native strings only when current eligibility is unique.
        // The shared lease ends before the host's executor may run the operation.
        let (provider, key) = unsafe {
            messages::with_account_messages(arc, |account, lease| {
                (account == expected_account).then_some(())?;
                connections.with_spotify_row(lease, |row, _| {
                    Some((self.clone_at(row.checked_add(0x30)?)?, self.clone_at(row)?))
                })??
            })
        }?;

        // Resolve the same retained Workspace after releasing the Store guard. The original
        // launcher uses only the common desktop runtime handle at offset zero. Require the
        // identical Store as the activation read before handing off any owned input.
        let owner = unsafe { (self.workspace)(context) };
        let store = unsafe { arc.as_ptr().cast::<*mut u8>().read() };
        if owner.is_null()
            || store.is_null()
            || address(owner as usize, 0x20)? != store as usize
            || word(owner as usize, 0)? > 1
            || address(owner as usize, 8)? == 0
            || unsafe { messages::official_account(arc) }?? != expected_account
        {
            return None;
        }
        // The same native arc is already retained for this scope. Move one new strong
        // count into the stock future, as the original Settings action does.
        let strong = unsafe { &*store.cast::<AtomicUsize>() };
        strong
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count != 0 && count < isize::MAX as usize).then_some(count.saturating_add(1))
            })
            .ok()?;
        let mut action = NativeAction {
            provider: provider.into_native(),
            key: key.into_native(),
            store,
            future: [MaybeUninit::uninit(); 0x10],
            change: unsafe { (self.activity)(u8::from(value)) },
            initial: 0,
            padding: [MaybeUninit::uninit(); 3],
        };
        // The original scheduler moves the action into its independently owned task. Its
        // receiver observes completion only. Dropping that receiver cannot stop the action.
        let mut receiver = unsafe { (self.spawn)(owner, &raw mut action) };
        if receiver.is_null() {
            return None;
        }
        unsafe { (self.drop_receiver)(&raw mut receiver) };
        Some(())
    }

    unsafe fn clone_at(&self, source: usize) -> Option<OwnedString> {
        let capacity = address(source, 0)?;
        let data = address(source, 8)?;
        let len = address(source, 0x10)?;
        if len == 0 || len > capacity || len > isize::MAX as usize || data == 0 {
            return None;
        }
        let mut value = MaybeUninit::uninit();
        // SAFETY: both String fields are initialized on this active row under the current
        // lease. The native clone fills an owned 24-byte value using the native allocator.
        unsafe { (self.clone_string)(value.as_mut_ptr(), source as *const NativeString) };
        Some(OwnedString {
            value: unsafe { value.assume_init() },
            drop_string: self.drop_string,
        })
    }
}
