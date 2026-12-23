//! Shared anchored context menus for verified Workspace controls.
use serde::{Deserialize, Serialize};
use crate::{
    context_menu::{self, Contribution, RawMenuVec},
    gpui::{self, RcFnVtbl, SharedString},
    native_entities::{RawContext, RawEntity},
    reference_scan::ReferenceScan,
    workspace_route,
};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::OnceLock,
};

#[path = "popup/locate.rs"]
mod locate;

const WORKSPACE: &[u8] = b"discord_desktop_workspace::workspace::Workspace";

/// The verified item builder always initializes a stock Vec in the given slot.
/// On refusal, the paired native drop can still release the output.
pub(crate) type Fill = unsafe fn(*mut RawMenuVec, Vec<Contribution>) -> bool;

type Update = unsafe extern "C" fn(
    *mut c_void,
    *const RawEntity,
    *const u8,
    usize,
    *mut Request,
    *const RcFnVtbl,
);
type DropVec = unsafe extern "C" fn(*mut RawMenuVec);
type OwnVec = unsafe extern "C" fn(*mut RawMenuVec) -> *mut c_void;
type Present = unsafe extern "C" fn(
    *mut c_void,
    *mut NativeVec,
    f32,
    f32,
    *mut DirectItems,
    *mut SharedString,
    *mut RawContext,
);

#[repr(C)]
struct NativeVec {
    capacity: usize,
    data: *mut u8,
    len: usize,
}

/// Stock direct-Vec variant of the menu source. Its second word owns the Rc.
#[repr(C)]
struct DirectItems {
    factory: *mut c_void,
    items: *mut c_void,
}

struct OwnedItems {
    raw: NativeVec,
    drop: DropVec,
}

impl OwnedItems {
    fn new(drop: DropVec) -> Self {
        Self {
            raw: NativeVec {
                capacity: 0,
                data: ptr::dangling_mut::<u64>().cast(),
                len: 0,
            },
            drop,
        }
    }

    fn as_ptr(&mut self) -> *mut RawMenuVec {
        (&raw mut self.raw).cast()
    }

    /// # Safety
    /// The caller verified the native constructor consumes one complete Vec.
    unsafe fn into_direct(self, own: OwnVec) -> DirectItems {
        let mut owned = std::mem::ManuallyDrop::new(self);
        let items = unsafe { own(owned.as_ptr()) };
        DirectItems {
            factory: ptr::null_mut(),
            items,
        }
    }
}

impl Drop for OwnedItems {
    fn drop(&mut self) {
        // SAFETY: the matched drop releases the native Vec and initialized items.
        unsafe { (self.drop)(self.as_ptr()) }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    update: usize,
    drop_vec: usize,
    own_vec: usize,
    present: usize,
    workspace_type: [u64; 2],
}

struct Binding {
    update: Update,
    drop_vec: DropVec,
    own_vec: OwnVec,
    present: Present,
    workspace_type: [u64; 2],
}

static BINDING: OnceLock<Binding> = OnceLock::new();

pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    if size_of::<NativeVec>() != size_of::<RawMenuVec>()
        || align_of::<NativeVec>() != align_of::<RawMenuVec>()
        || size_of::<RawContext>() != 0x28
        || size_of::<SharedString>() != 0x18
    {
        return None;
    }
    locate::find(scan)
}

impl Prepared {
    pub(crate) fn register(self) {
        // SAFETY: the locator joins the originating Workspace lease, anchored
        // presenter, direct-Vec constructor and exact Vec cleanup on this image.
        let binding = unsafe {
            Binding {
                update: std::mem::transmute::<usize, Update>(self.update),
                drop_vec: std::mem::transmute::<usize, DropVec>(self.drop_vec),
                own_vec: std::mem::transmute::<usize, OwnVec>(self.own_vec),
                present: std::mem::transmute::<usize, Present>(self.present),
                workspace_type: self.workspace_type,
            }
        };
        let _ = BINDING.set(binding);
    }
}

pub(crate) struct Menu {
    pub id: &'static [u8],
    pub title: &'static str,
    pub fill: Fill,
}

struct Request {
    native: &'static Binding,
    context: *mut RawContext,
    origin: [f32; 2],
    menu: Menu,
    children: Vec<Contribution>,
    opened: bool,
}

static LEASE: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Request>(),
    align: align_of::<Request>(),
    call_once: present as *const c_void,
    call_mut: present as *const c_void,
    call: present as *const c_void,
    extra: ptr::null(),
};

/// # Safety
/// Caller lends its live Window and exclusive App outside any Store borrow.
/// The Workspace identity and anchor must come from the same UI callback.
pub(crate) unsafe fn open(
    window: *mut c_void,
    app: *mut c_void,
    workspace_id: [u32; 2],
    position: [f32; 2],
    menu: Menu,
    children: Vec<Contribution>,
) -> bool {
    if window.is_null()
        || app.is_null()
        || !position.into_iter().all(f32::is_finite)
        || menu.id.is_empty()
        || menu.title.is_empty()
        || children.is_empty()
        || !context_menu::official::available()
    {
        return false;
    }
    let Some(native) = BINDING.get() else {
        return false;
    };
    // Check that the Workspace entity is available with its actual type before
    // using the stock updater, which assumes a mounted, unleased entity.
    let available = unsafe {
        workspace_route::with_current_owner(window, app, |owner| {
            let entity = owner.as_raw();
            Ok([entity.lo, entity.hi] == workspace_id && entity.rest[1..] == native.workspace_type)
        })
    };
    if available.ok() != Some(true) {
        return false;
    }
    // SAFETY: the active owner service retains the originating Window's exact
    // Workspace and its Context through the synchronous update. The native
    // update uses the retained identity fields to take and restore its lease.
    unsafe {
        workspace_route::with_account_workspace(window, app, |identity, context| {
            let entity = (*context).weak;
            if identity != workspace_id || entity.rest[1..] != native.workspace_type {
                return None;
            }
            let mut request = Request {
                native,
                context,
                origin: position,
                menu,
                children,
                opened: false,
            };
            (native.update)(
                app,
                &entity,
                WORKSPACE.as_ptr(),
                WORKSPACE.len(),
                &mut request,
                &LEASE,
            );
            Some(request.opened)
        })
    }
    .unwrap_or(false)
}

unsafe extern "C" fn present(
    request: *mut Request,
    workspace: *mut c_void,
    _: *const c_void,
    app: *mut c_void,
) {
    if request.is_null() || workspace.is_null() || app.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        // SAFETY: the generic update lends exactly this Workspace, App and stack request.
        let request = &mut *request;
        if (*request.context).app != app || request.children.is_empty() {
            return;
        }
        let mut children = OwnedItems::new(request.native.drop_vec);
        if !(request.menu.fill)(children.as_ptr(), std::mem::take(&mut request.children))
            || children.raw.len == 0
        {
            return;
        }
        let Some(data) = gpui::alloc_bytes(1, request.menu.id.len()) else {
            return;
        };
        ptr::copy_nonoverlapping(request.menu.id.as_ptr(), data, request.menu.id.len());
        let mut id = NativeVec {
            capacity: request.menu.id.len(),
            data,
            len: request.menu.id.len(),
        };
        let mut title = SharedString::from_static(request.menu.title);
        let mut items = children.into_direct(request.native.own_vec);
        // SAFETY: the stock presenter takes the native String, title and direct
        // item owner exactly once, and borrows Workspace/Context through return.
        (request.native.present)(
            workspace,
            &mut id,
            request.origin[0],
            request.origin[1],
            &mut items,
            &mut title,
            request.context,
        );
        request.opened = true;
    }));
}

