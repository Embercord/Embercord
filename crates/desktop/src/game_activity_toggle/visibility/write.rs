//! Stock `ActivityPrivacyPage::write_synced` action for setting 0x16.

use serde::{Deserialize, Serialize};
use super::locate::{ACTIVITY_PRIVACY_PAGE, lea, table_target};
use crate::{
    message_actions::official_store::BorrowedArcRef,
    native_layout_read::{pinned, pinned_call},
    reference_scan::ReferenceScan,
};

#[cfg(not(feature = "native-development-hooks"))]
use {
    super::locate::ACTIVITY_PRIVACY,
    std::{ffi::c_void, mem::MaybeUninit},
};

#[cfg(not(feature = "native-development-hooks"))]
#[repr(C, align(8))]
struct NativeResult([MaybeUninit<u64>; 16]);

#[cfg(not(feature = "native-development-hooks"))]
type Set = unsafe extern "C" fn(*mut NativeResult, *const c_void, u8, u8) -> *mut NativeResult;
#[cfg(not(feature = "native-development-hooks"))]
type DropError = unsafe extern "C" fn(*mut NativeResult);
#[cfg(not(feature = "native-development-hooks"))]
crate::fn_ptr_addr!(Set, set_addr);
#[cfg(not(feature = "native-development-hooks"))]
crate::fn_ptr_addr!(DropError, drop_error_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    #[cfg(not(feature = "native-development-hooks"))]
    #[serde(with = "set_addr")]
    set: Set,
    #[cfg(not(feature = "native-development-hooks"))]
    #[serde(with = "drop_error_addr")]
    drop_error: DropError,
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let (_set, _drop_error) = locate(scan)?;
    Some(Prepared {
        // SAFETY: prepare matches the exact caller, action argument transport,
        // borrowed Store, result layout, and paired native destructor.
        #[cfg(not(feature = "native-development-hooks"))]
        set: unsafe { std::mem::transmute::<usize, Set>(_set) },
        #[cfg(not(feature = "native-development-hooks"))]
        drop_error: unsafe { std::mem::transmute::<usize, DropError>(_drop_error) },
    })
}

impl Prepared {
    #[cfg(not(feature = "native-development-hooks"))]
    pub(super) unsafe fn dispatch(&self, arc: &BorrowedArcRef<'_>, value: bool) -> bool {
        let mut result = NativeResult([MaybeUninit::uninit(); 16]);
        // SAFETY: the live caller owns the current Store, with its read released.
        // The native setter borrows the Arc slot and always initializes the tag.
        unsafe {
            (self.set)(
                &raw mut result,
                arc.as_ptr(),
                ACTIVITY_PRIVACY,
                u8::from(value),
            )
        };
        let tag = unsafe { result.0.as_ptr().cast::<i32>().read() };
        if tag == -1 {
            return true;
        }
        // Every other native result contains the corresponding error variant.
        unsafe { (self.drop_error)(&raw mut result) };
        false
    }

    #[cfg(feature = "native-development-hooks")]
    pub(super) unsafe fn dispatch(&self, _: &BorrowedArcRef<'_>, _: bool) -> bool {
        false
    }
}

fn locate(scan: &ReferenceScan<'_, '_>) -> Option<(usize, usize)> {
    // ActivityMsg tag 2 transports the new bool and setting key through the
    // stock activity privacy page's owning write_synced call.
    let handler = source(
        scan,
        12,
        0x1d7,
        0x3b6,
        "6f73d732ef30e932002cd3bff5bdbaae608d9d1e7b4e86b4f4c8b9dbd660e66c",
    )?;
    if table_target(scan, lea(scan, handler, 0x3c)?, 1)? != handler.checked_add(0x18d)? {
        return None;
    }
    let write_synced = pinned_call(
        scan,
        handler,
        0x1fc,
        0xc2,
        "3c92ed4e98196f774ea0b53f9b1382c978f701698f4c30dcfaa37bfa791bca71",
    )?;
    let spawn = pinned_call(
        scan,
        write_synced,
        0x85,
        0x145,
        "39a8aba083c1715fbd64835c12f990a1d574d4d4526e6a5c42ef5d7ab490815c",
    )?;
    let future = pinned_call(
        scan,
        spawn,
        0x7d,
        0x82,
        "a17368f7674bf748fc8b531ebf73798fa62699f55d395efe4b01dda063bee0fc",
    )?;
    let poll = source(
        scan,
        43,
        0xaf,
        0xc9,
        "75489d4447ac67330466e171b07203cbdb8d9a02c5d4721247c2ff89be9abff5",
    )?;
    if scan.read_usize(lea(scan, future, 0x43)?.checked_add(0x18)?)? != poll {
        return None;
    }
    // The future lends its retained Arc slot to this native operation, then
    // copies the 128-byte result. Calling the operation does not borrow the
    // ActivityPrivacyPage or transfer ownership of the Arc.
    let set = pinned_call(
        scan,
        poll,
        0x42,
        0x102,
        "f11450786e8da4ffc87239f95d1f917bf0a4bc67fec3a29491e369e2fbe33a36",
    )?;
    let apply = pinned_call(
        scan,
        set,
        0x7a,
        0xc58,
        "3b108e758668a52c6021f2e9662d03c4f848aee4fea97a7a5e710dd164a870a8",
    )?;
    if table_target(scan, lea(scan, apply, 0x50)?, 0)? != apply.checked_add(0x60)? {
        return None;
    }
    // Setting 0x16 edits StatusSettings with the same discriminant and bool
    // byte observed by the reader. The library then uses its normal settings
    // update and presence synchronization paths.
    pinned(
        scan,
        lea(scan, apply, 0x89)?,
        0x52,
        "52f58ecb00f1c99ce5084294fe3d0cc9d0a5b3fb75c2fd0abce5a246b833cfd9",
    )?;
    pinned_call(
        scan,
        apply,
        0xf8,
        0x16d,
        "192934faf76f3d291c101d99efa41925494eccaf3c77e4295ae72897ba8e1344",
    )?;
    pinned_call(
        scan,
        apply,
        0x10d,
        0x5ec,
        "975b6b034b21f4aee49c58e34876d5b498fce2c4fcabaaaa60618ed3ebe0307c",
    )?;
    // This branch either moves the presence operation's native error verbatim
    // to the caller, or cleans up its ignored error using this destructor.
    let drop_error = pinned_call(
        scan,
        apply,
        0x13c,
        0x28d,
        "2423271c0181b6fadbbbd4a688b5994b22e8c95f332002520e78dcceb030a3c3",
    )?;
    Some((set, drop_error))
}

fn source(
    scan: &ReferenceScan<'_, '_>,
    column: u32,
    offset: usize,
    length: usize,
    digest: &str,
) -> Option<usize> {
    let mut references = scan
        .source_code_refs(ACTIVITY_PRIVACY_PAGE, 576, column)
        .into_iter()
        .filter_map(|reference| {
            let function = reference.function;
            (function.checked_add(offset)? == reference.line.addr).then_some(function)
        })
        .filter(|&address| pinned(scan, address, length, digest).is_some());
    let result = references.next()?;
    references.next().is_none().then_some(result)
}
