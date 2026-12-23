//! Native child of the stock private conversation context menu.
use serde::{Deserialize, Serialize};
use crate::{
    context_menu::{Contribution, RawMenuVec, official},
    gpui::{self, RcFnVtbl},
    native_layout_read::word,
};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
};

mod proof;

pub(crate) const PROPS_OFFSET: usize = 0x30;
const ITEM_BYTES: usize = 0x220;
const SUBMENU: u64 = 0;
const NO_SECONDARY_ACTION: u64 = 2;

type VecDrop = unsafe extern "C" fn(*mut RawMenuVec);
type Factory = Box<dyn Fn() -> Vec<Contribution>>;
crate::fn_ptr_addr!(VecDrop, vec_drop_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    #[serde(with = "vec_drop_addr")]
    vec_drop: VecDrop,
}

struct Child {
    factory: Factory,
    vec_drop: VecDrop,
}

#[repr(C)]
struct NativeOwner {
    strong: usize,
    weak: usize,
    child: Child,
}

static CHILD: RcFnVtbl = RcFnVtbl {
    drop_in_place: release as *const c_void,
    size: size_of::<Child>(),
    align: align_of::<Child>(),
    call_once: build_once as *const c_void,
    call_mut: build as *const c_void,
    call: build as *const c_void,
    extra: ptr::null(),
};

impl Prepared {
    /// Initialize the parent item's header and transfer ownership of its child factory.
    ///
    /// # Safety
    /// The caller lends writable, aligned scratch for an empty native Item. On
    /// success it must finish the props at PROPS_OFFSET, then transfer or drop
    /// the item through the shared native owner.
    pub(crate) unsafe fn write_parent_fields(
        &self,
        item: *mut u8,
        factory: impl Fn() -> Vec<Contribution> + 'static,
    ) -> bool {
        if item.is_null() || !item.cast::<u64>().is_aligned() {
            return false;
        }
        let Some(owner) = gpui::alloc_bytes(align_of::<NativeOwner>(), size_of::<NativeOwner>())
            .map(|allocation| allocation.cast::<NativeOwner>())
        else {
            return false;
        };
        // SAFETY: the aligned host allocation and the stock tagged Item
        // header have the layouts proved for the native submenu/drop path.
        unsafe {
            owner.write(NativeOwner {
                strong: 1,
                weak: 1,
                child: Child {
                    factory: Box::new(factory),
                    vec_drop: self.vec_drop,
                },
            });
            item.cast::<u64>().write(SUBMENU);
            item.add(8).cast::<*mut NativeOwner>().write(owner);
            item.add(0x10)
                .cast::<*const RcFnVtbl>()
                .write(&raw const CHILD);
            item.add(0x18).cast::<u64>().write(NO_SECONDARY_ACTION);
        }
        true
    }
}

unsafe extern "C" fn release(child: *mut Child) {
    // SAFETY: the native Rc calls this once for a live payload and frees the
    // storage itself. The consuming FnOnce also releases its moved payload.
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe { child.drop_in_place() }));
}

unsafe fn empty(out: *mut RawMenuVec) {
    // The verified native Vec uses capacity/data/length and alignment 8.
    const _: () = assert!(size_of::<RawMenuVec>() == size_of::<[usize; 3]>());
    const _: () = assert!(align_of::<RawMenuVec>() == align_of::<[usize; 3]>());
    unsafe { out.cast::<[usize; 3]>().write([0, 8, 0]) };
}

unsafe extern "C" fn build(
    out: *mut RawMenuVec,
    child: *const Child,
    workspace: *const c_void,
    context: *mut c_void,
) -> *mut RawMenuVec {
    if out.is_null() {
        return out;
    }
    // SAFETY: native child dispatch lends uninitialized out storage and its
    // live typed Workspace/Context. Initialize an empty Vec on every path.
    unsafe { empty(out) };
    if child.is_null()
        || workspace.is_null()
        || word(context as usize, 0).is_none_or(|app| app == 0)
    {
        return out;
    }
    // SAFETY: the native child dispatcher retains the Rc through the call.
    let child = unsafe { &*child };
    let complete = catch_unwind(AssertUnwindSafe(|| {
        let actions = (child.factory)();
        // SAFETY: out is the verified, solely owned initialized child Vec.
        unsafe { official::pin_dm_submenu_children(out, actions) }
    }))
    .unwrap_or(false);
    if !complete {
        // The vector may contain successfully appended rows. Release every
        // initialized Item and restore the empty native representation.
        unsafe {
            (child.vec_drop)(out);
            empty(out);
        }
    }
    out
}

unsafe extern "C" fn build_once(
    out: *mut RawMenuVec,
    child: *mut Child,
    workspace: *const c_void,
    context: *mut c_void,
) -> *mut RawMenuVec {
    // SAFETY: FnOnce consumes the payload after the same synchronous work.
    unsafe {
        build(out, child, workspace, context);
        if !child.is_null() {
            release(child);
        }
    }
    out
}

