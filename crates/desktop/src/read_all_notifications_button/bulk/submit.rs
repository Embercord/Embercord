//! Owns the call boundary that the normal Workspace channel menu and Inbox share.
use serde::{Deserialize, Serialize};
use super::locate::Locations;
use crate::{message_actions::official_store::BorrowedArcRef, native_entities::RawContext};
use std::ffi::c_void;

type WorkspaceConnection = unsafe extern "C" fn(u32, u32, *mut c_void) -> *const u8;
type ConnectionIdentity = unsafe extern "C" fn(*const c_void) -> u64;
type ActiveConnection = unsafe extern "C" fn(u64, u64, *mut c_void) -> *const u8;
crate::fn_ptr_addr!(WorkspaceConnection, workspace_connection_addr);
crate::fn_ptr_addr!(ConnectionIdentity, connection_identity_addr);
crate::fn_ptr_addr!(ActiveConnection, active_connection_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Owner {
    #[serde(with = "workspace_connection_addr")]
    workspace: WorkspaceConnection,
    #[serde(with = "connection_identity_addr")]
    identity: ConnectionIdentity,
    #[serde(with = "active_connection_addr")]
    active: ActiveConnection,
}

pub(super) struct Connection {
    app: *mut c_void,
    key: u64,
    identity: u64,
}

impl Owner {
    pub(super) fn new(p: &Locations) -> Self {
        // The channel menu uses these same operands and the same App to resolve its owner.
        unsafe {
            Self {
                workspace: std::mem::transmute::<usize, WorkspaceConnection>(p.workspace),
                identity: std::mem::transmute::<usize, ConnectionIdentity>(p.identity),
                active: std::mem::transmute::<usize, ActiveConnection>(p.active),
            }
        }
    }

    /// # Safety
    /// `context` is this callback's live typed Workspace with no outstanding cache lease.
    pub(super) unsafe fn current(
        &self,
        context: *mut RawContext,
        arc: &BorrowedArcRef<'_>,
    ) -> Option<Connection> {
        let context = unsafe { context.as_ref() }?;
        if context.app.is_null() {
            return None;
        }
        // The nullable lookup is the success path of the stock channel menu's Workspace getter.
        let workspace = unsafe { (self.workspace)(context.weak.lo, context.weak.hi, context.app) };
        if workspace.is_null() {
            return None;
        }
        let (slot, key) = unsafe {
            (
                workspace.add(0x20).cast::<*mut c_void>(),
                workspace.add(0x30).cast::<u64>().read_unaligned(),
            )
        };
        if unsafe { slot.read() != arc.as_ptr().cast::<*mut c_void>().read() } {
            return None;
        }

        let identity = unsafe { (self.identity)(slot.cast()) };
        let active = unsafe { (self.active)(key, identity, context.app) };
        if active.is_null()
            || unsafe { active.add(0x20).cast::<*mut c_void>().read() != slot.read() }
        {
            return None;
        }
        Some(Connection {
            app: context.app,
            key,
            identity,
        })
    }
}

#[cfg(not(feature = "native-development-hooks"))]
mod native {
    use super::*;
    use crate::read_all_notifications_button::bulk::PreparedBatch;
    use std::{
        mem::{MaybeUninit, offset_of, size_of, size_of_val},
        num::NonZeroU64,
        ptr::{self, NonNull},
        sync::atomic::{AtomicUsize, Ordering},
    };

    #[cfg(test)]
    mod tests;

    #[repr(C)]
    struct NativeIds {
        cap: usize,
        data: *mut NonZeroU64,
        len: usize,
    }

    #[repr(C)]
    struct CountedRead {
        guard: *mut c_void,
        channels: NativeIds,
        store: *mut c_void,
        // The scheduler owns the inactive regions after transfer. Only the two
        // initial future discriminants are used before it initializes those regions.
        inner_state: [u8; 0x1a8],
        inner_marker: u8,
        outer_state: [u8; 0x1df],
        outer_marker: u8,
        padding: [u8; 7],
    }

    type Task = [MaybeUninit<u64>; 16];
    type Allocate = unsafe extern "C" fn(usize, usize) -> *mut NonZeroU64;
    type DropIds = unsafe extern "C" fn(*mut NativeIds);
    type Count = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type Dispatch =
        unsafe extern "C" fn(*mut Task, u64, u64, *mut c_void, *mut CountedRead, *const c_void);
    type Finish = unsafe extern "C" fn(*mut Task, u64, u64, *mut c_void, *const c_void);
    crate::fn_ptr_addr!(Allocate, allocate_addr);
    crate::fn_ptr_addr!(DropIds, drop_ids_addr);
    crate::fn_ptr_addr!(Count, count_addr);
    crate::fn_ptr_addr!(Dispatch, dispatch_addr);
    crate::fn_ptr_addr!(Finish, finish_addr);

    const _: () = {
        assert!(offset_of!(CountedRead, channels) == 8);
        assert!(offset_of!(CountedRead, store) == 0x20);
        assert!(offset_of!(CountedRead, inner_marker) == 0x1d0);
        assert!(offset_of!(CountedRead, outer_marker) == 0x3b0);
        assert!(size_of::<CountedRead>() == 0x3b8);
    };

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(in super::super) struct Scheduler {
        #[serde(with = "allocate_addr")]
        allocate: Allocate,
        #[serde(with = "drop_ids_addr")]
        drop_ids: DropIds,
        #[serde(with = "count_addr")]
        count: Count,
        #[serde(with = "dispatch_addr")]
        dispatch: Dispatch,
        #[serde(with = "finish_addr")]
        finish: Finish,
        dispatch_location: usize,
        finish_location: usize,
    }

    impl Scheduler {
        pub(in super::super) fn new(p: &Locations) -> Self {
            // The stock caller, counted future and vector destructor establish these shapes.
            unsafe {
                Self {
                    allocate: std::mem::transmute::<usize, Allocate>(p.allocate),
                    drop_ids: std::mem::transmute::<usize, DropIds>(p.drop_ids),
                    count: std::mem::transmute::<usize, Count>(p.count),
                    dispatch: std::mem::transmute::<usize, Dispatch>(p.dispatch),
                    finish: std::mem::transmute::<usize, Finish>(p.finish),
                    dispatch_location: p.dispatch_location,
                    finish_location: p.finish_location,
                }
            }
        }

        /// # Safety
        /// Active Workspace connection and matching retained Store, with no outstanding lease.
        pub(in super::super) unsafe fn enqueue(
            &self,
            owner: Connection,
            arc: &BorrowedArcRef<'_>,
            batch: PreparedBatch,
        ) -> bool {
            let channels = batch.channels();
            let data = if channels.is_empty() {
                NonNull::<NonZeroU64>::dangling().as_ptr()
            } else {
                let data = unsafe { (self.allocate)(size_of_val(channels), 8) };
                if data.is_null() {
                    return false;
                }
                unsafe { ptr::copy_nonoverlapping(channels.as_ptr(), data, channels.len()) };
                data
            };
            let mut ids = NativeIds {
                cap: channels.len(),
                data,
                len: channels.len(),
            };
            let store = unsafe { arc.as_ptr().cast::<*mut c_void>().read() };
            // The ordinary caller clones this exact non-null Store Arc with lock inc. The
            // retained Arc keeps the atomic strong count live until its clone is transferred.
            let strong = unsafe { &*store.cast::<AtomicUsize>() };
            if strong
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    (count != 0 && count < isize::MAX as usize).then_some(count.saturating_add(1))
                })
                .is_err()
            {
                unsafe { (self.drop_ids)(&raw mut ids) };
                return false;
            }
            let guard = unsafe { (self.count)(arc.as_ptr()) };
            let mut future = CountedRead {
                guard,
                channels: ids,
                store,
                inner_state: [0; 0x1a8],
                inner_marker: 0,
                outer_state: [0; 0x1df],
                outer_marker: 0,
                padding: [0; 7],
            };
            let mut task = MaybeUninit::<Task>::uninit();
            // The stock dispatch consumes the future on both branches. The stock completion
            // wrapper then consumes the task result. Phoenix owns every async poll and drop.
            unsafe {
                (self.dispatch)(
                    task.as_mut_ptr(),
                    owner.key,
                    owner.identity,
                    owner.app,
                    &raw mut future,
                    self.dispatch_location as *const c_void,
                );
                let accepted = task.as_ptr().cast::<u32>().read() == 0x22;
                (self.finish)(
                    task.as_mut_ptr(),
                    owner.key,
                    owner.identity,
                    owner.app,
                    self.finish_location as *const c_void,
                );
                accepted
            }
        }
    }
}

#[cfg(not(feature = "native-development-hooks"))]
pub(super) use native::Scheduler;
