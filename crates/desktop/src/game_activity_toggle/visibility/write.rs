//! Stock `ActivityPrivacyPage::write_synced` action for setting 0x16.

use serde::{Deserialize, Serialize};
use super::locate::{ACTIVITY_PRIVACY_PAGE, lea, table_target};
use crate::{
    command_runtime::official_locators::{Build, Digest},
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

/// Exact bodies indexed by [`Build`]. Every size, call offset and data check
/// is shared; 2.0.102170 only relocated the embedded addresses.
const HANDLER: Digest = [
    "6f73d732ef30e932002cd3bff5bdbaae608d9d1e7b4e86b4f4c8b9dbd660e66c",
    "1b3ccfee34e3331b4a85ab1e815b0c04af087b85003cdc67301d776c917dfe8e",
];
const WRITE_SYNCED: Digest = [
    "3c92ed4e98196f774ea0b53f9b1382c978f701698f4c30dcfaa37bfa791bca71",
    "9313a201c4a072ed8433417be19e9adcbdd39de9f381a1b243f1d76bced92148",
];
const SPAWN: Digest = [
    "39a8aba083c1715fbd64835c12f990a1d574d4d4526e6a5c42ef5d7ab490815c",
    "a0e5a20a29cfc7870633285c5070f411d20fd6624cfe15319caa3d073d571f74",
];
const FUTURE: Digest = [
    "a17368f7674bf748fc8b531ebf73798fa62699f55d395efe4b01dda063bee0fc",
    "9400ec5c8604cd0ffc83be9426ed38d0cbe95edd7a6c58b27f8e07ebbdf45933",
];
const POLL: Digest = [
    "75489d4447ac67330466e171b07203cbdb8d9a02c5d4721247c2ff89be9abff5",
    "b0b141b2afdeb917a6d91532b39b86403ec2cfe020d0a0c625bee0a52e92b562",
];
const SET: Digest = [
    "f11450786e8da4ffc87239f95d1f917bf0a4bc67fec3a29491e369e2fbe33a36",
    "abd352153051f85a73f4987ca1b99bef9130af8eeeaf049f395d5ffd601a3e1f",
];
const APPLY: Digest = [
    "3b108e758668a52c6021f2e9662d03c4f848aee4fea97a7a5e710dd164a870a8",
    "a7070cb468778846f66366ce4dff788b55543a6ead8213be1ac060ca04edce3f",
];
const STATUS_EDIT: Digest = [
    "52f58ecb00f1c99ce5084294fe3d0cc9d0a5b3fb75c2fd0abce5a246b833cfd9",
    "9da8932383cca5c8cbd75c4d7a831c9baf05ab5945496188aeaddf468761a577",
];
const SETTINGS_UPDATE: Digest = [
    "192934faf76f3d291c101d99efa41925494eccaf3c77e4295ae72897ba8e1344",
    "66e942ac291c217d456d679205533e666a766a6167559a4f43be5a198471da59",
];
const PRESENCE_SYNC: Digest = [
    "975b6b034b21f4aee49c58e34876d5b498fce2c4fcabaaaa60618ed3ebe0307c",
    "63238a72dd0adac60bab5f71f53530379898f4b1d7591bd2257e735956087fdb",
];
const DROP_ERROR: Digest = [
    "2423271c0181b6fadbbbd4a688b5994b22e8c95f332002520e78dcceb030a3c3",
    "1c9dc20a817f10c23f1e6b5b51d491a5007d1448337d3bca87ffd72ff5aaadcd",
];

fn locate(scan: &ReferenceScan<'_, '_>) -> Option<(usize, usize)> {
    // ActivityMsg tag 2 transports the new bool and setting key through the
    // stock activity privacy page's owning write_synced call.
    // The source-anchored handler names the signed build for every later body.
    let (handler, build) = Build::ALL.into_iter().find_map(|build| {
        source(scan, 12, 0x1d7, 0x3b6, HANDLER[build as usize]).map(|at| (at, build))
    })?;
    if table_target(scan, lea(scan, handler, 0x3c)?, 1)? != handler.checked_add(0x18d)? {
        return None;
    }
    let write_synced = pinned_call(
        scan,
        handler,
        0x1fc,
        0xc2,
        WRITE_SYNCED[build as usize],
    )?;
    let spawn = pinned_call(
        scan,
        write_synced,
        0x85,
        0x145,
        SPAWN[build as usize],
    )?;
    let future = pinned_call(
        scan,
        spawn,
        0x7d,
        0x82,
        FUTURE[build as usize],
    )?;
    let poll = source(
        scan,
        43,
        0xaf,
        0xc9,
        POLL[build as usize],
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
        SET[build as usize],
    )?;
    let apply = pinned_call(
        scan,
        set,
        0x7a,
        0xc58,
        APPLY[build as usize],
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
        STATUS_EDIT[build as usize],
    )?;
    pinned_call(
        scan,
        apply,
        0xf8,
        0x16d,
        SETTINGS_UPDATE[build as usize],
    )?;
    pinned_call(
        scan,
        apply,
        0x10d,
        0x5ec,
        PRESENCE_SYNC[build as usize],
    )?;
    // This branch either moves the presence operation's native error verbatim
    // to the caller, or cleans up its ignored error using this destructor.
    let drop_error = pinned_call(
        scan,
        apply,
        0x13c,
        0x28d,
        DROP_ERROR[build as usize],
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
