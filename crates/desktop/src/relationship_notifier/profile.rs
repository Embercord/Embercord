//! Open the stock Friends profile modal for a notification's resolved user.

use serde::{Deserialize, Serialize};
use crate::{native_entities::RawEntity, reference_scan::ReferenceScan, workspace_route};
use std::{ffi::c_void, num::NonZeroU64};

#[path = "profile/locate.rs"]
mod locate;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    bridge: usize,
    workspace_type: [u64; 2],
    lookup: usize,
    modal: usize,
}

pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    locate::find(scan)
}

type Lookup = unsafe extern "C" fn(*mut c_void) -> usize;
type Open = unsafe extern "C" fn(*const RawEntity, *mut c_void, *mut c_void, *const u64);

impl Prepared {
    /// Returns true when the native action was dispatched. Phoenix owns the
    /// profile request, rendering and dismissal. No UI arguments are saved.
    ///
    /// # Safety
    /// Use the original input Window and exclusive App on the UI thread, outside
    /// rendering and all Store and Entity borrows. The caller must have resolved
    /// the click against this active account, session and Workspace.
    pub(crate) unsafe fn open(
        &self,
        window: *mut c_void,
        app: *mut c_void,
        workspace: [u32; 2],
        user: NonZeroU64,
    ) -> bool {
        if window.is_null() || app.is_null() || workspace[0] == 0 {
            return false;
        }
        // The native updater expects an available, correctly typed entity.
        // Finish the read before requesting a mutable Workspace update.
        let available = unsafe {
            workspace_route::with_current_owner(window, app, |owner| {
                let entity = owner.as_raw();
                Ok([entity.lo, entity.hi] == workspace && entity.rest[1..] == self.workspace_type)
            })
        };
        if available.ok() != Some(true) {
            return false;
        }

        // SAFETY: this is the dispatcher's read-only lookup on the live App.
        // Reject an absent registration or a different host implementation.
        let lookup = unsafe { std::mem::transmute::<usize, Lookup>(self.lookup) };
        if unsafe { lookup(app) } != self.modal {
            return false;
        }

        // SAFETY: the owner service retains the Workspace and its WeakEntity
        // through the stock synchronous bridge. Phoenix upgrades the weak owner,
        // creates its own typed Context and drops both temporary owners.
        unsafe {
            workspace_route::with_account_workspace(window, app, |identity, context| {
                let weak = &(*context).weak;
                if identity != workspace || weak.rest[1..] != self.workspace_type {
                    return None;
                }
                let open = std::mem::transmute::<usize, Open>(self.bridge);
                open(weak, window, app, &user.get());
                Some(true)
            })
        }
        .unwrap_or(false)
    }
}
