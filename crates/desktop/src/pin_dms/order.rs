//! Selection for the same private-sidebar update that consumes the stock DM order.
use serde::{Deserialize, Serialize};
use crate::{
    native_layout_read::{call, pinned, pinned_call, word},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::Abi;
use std::{collections::BTreeSet, ffi::c_void, mem::MaybeUninit, num::NonZeroU64};

const ROW: &[u8] = b"dm-item";
const ORDER: &[u8] = b"discord_desktop_shared::selectors::Model<libdiscord::selector_router::Of<libdiscord_channels::selectors::DmListOrder>>";
const PRIVATE_CHANNEL: u64 = 7;

#[repr(C, align(8))]
struct Navigation([MaybeUninit<u8>; 0x118]);

type ReadNavigation =
    unsafe extern "C" fn(*mut Navigation, *const c_void, *mut c_void) -> *mut Navigation;
crate::fn_ptr_addr!(ReadNavigation, read_navigation_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    update: usize,
    #[serde(with = "read_navigation_addr")]
    navigation: ReadNavigation,
    classify: usize,
}

// The stock classifier consumes the owned Navigation and returns its tag in
// RAX and the initialized private channel (tag 7 only) in RDX.
std::arch::global_asm!(
    ".text",
    ".globl embercord_pin_dms_selection",
    ".seh_proc embercord_pin_dms_selection",
    "embercord_pin_dms_selection:",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov [rsp+0x20], r8",
    "mov rax, rcx",
    "mov rcx, rdx",
    "call rax",
    "cmp rax, {private_channel}",
    "jne 2f",
    "mov r8, [rsp+0x20]",
    "mov [r8], rdx",
    "2:",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    private_channel = const PRIVATE_CHANNEL,
);

unsafe extern "C" {
    fn embercord_pin_dms_selection(
        classify: usize,
        navigation: *mut Navigation,
        channel: *mut u64,
    ) -> u64;
}

fn owners(scan: &ReferenceScan<'_, '_>, text: &[u8]) -> BTreeSet<usize> {
    scan.find_bytes_iter(text)
        .flat_map(|at| scan.code_refs(at..at + 1))
        .map(|reference| reference.function)
        .collect()
}

fn unique<T>(items: impl IntoIterator<Item = T>) -> Option<T> {
    let mut items = items.into_iter();
    let first = items.next()?;
    items.next().is_none().then_some(first)
}

/// Exact (row, update, read, read first, read second, classify) bodies per
/// Phoenix build. 2.0.102170 keeps every 101989 size, call offset and the
/// Navigation layout. Only relocated call and data displacements differ.
const BUILDS: [[&str; 6]; 2] = [
    // 2.0.101989
    [
        "3475bb6d293bba17597c8b7d0fd117a579935364b2731ffb455f4b70019934cb",
        "09cd99f87f58fc3a66cf7a6e0f6fb489739e3767c61f1c4ed710e85d82595276",
        "e797f444d3000b1ac7830e9ed4bae3fd8a01cd0dc6a3a9926b44c396bb347537",
        "fe3573f1fad35507af339d184d2f3cc06a128bd0af45b41b1ab98bd2e1adf30d",
        "952ed729714bb72e8a8d9086eaa75f3c0600da7223a333475945f31dd171d57b",
        "784cdf601fa4abf4956c6d70bc55e0d1185cd0a2e4317dd43bc869f6f97eff30",
    ],
    // 2.0.102170
    [
        "94a69e0de9e349112e53c8c49e403c1c7dc1aa8ff789670ccb74b77d0d773704",
        "9c8ed4c227406fb26c1df3701c3a2a50bc72f50ad34935d45404aaf3140daebf",
        "4524c7f6f3d7391f4883afee2f0fb6c6dad6ac053063aafb0c2d76ad3da8f488",
        "c1eac33d7697d1a95af74a946fcb5bfb9981b32926a83a9ae8ed47d373df0afc",
        "cd09c0d30faec323fa1ce1b915ce2a456ca54b7acfb1e41084549ff60d6fdc48",
        "ec7d3a4ceaed8ee7af65980df9e38afeb8761f423461f809be0459324b674dc8",
    ],
];

impl Prepared {
    pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Self> {
        if Abi::of(scan) != Abi::Win64 {
            return None;
        }
        let row = unique(owners(scan, ROW))?;
        // The row body selects the build. Later bodies use the same profile.
        let [_, update_digest, read_digest, first_digest, second_digest, classify_digest] = BUILDS
            .into_iter()
            .find(|digests| pinned(scan, row, 2244, digests[0]).is_some())?;
        let order = call(scan, row, 0x14c)?;
        if !owners(scan, ORDER).contains(&order) {
            return None;
        }

        // The row and update both use DmListOrder. The update also classifies
        // Navigation for a scroll request on the same Workspace and Context.
        let candidates = scan
            .code_refs(order..order + 1)
            .into_iter()
            .map(|reference| reference.function)
            .collect::<BTreeSet<_>>();
        let update = unique(candidates.into_iter().filter(|&candidate| {
            pinned(scan, candidate, 3013, update_digest).is_some()
                && [0x374, 0x3b4, 0x5bd]
                    .into_iter()
                    .all(|offset| call(scan, candidate, offset) == Some(order))
        }))?;
        let read = pinned_call(scan, update, 0x6ad, 91, read_digest)?;
        pinned_call(scan, read, 0x1d, 287, first_digest)?;
        pinned_call(scan, read, 0x46, 400, second_digest)?;
        let classify = pinned_call(scan, update, 0x6be, 627, classify_digest)?;

        Some(Self {
            update,
            // SAFETY: the validated caller supplies this exact out/Workspace/Context ABI.
            navigation: unsafe { std::mem::transmute::<usize, ReadNavigation>(read) },
            classify,
        })
    }

    pub(super) fn update_owner(&self) -> usize {
        self.update
    }

    /// The outer Option is unavailable, the inner Option is the stock private selection.
    ///
    /// # Safety
    /// The private-list update lends its exact current Workspace and Context on
    /// the UI thread. Call outside other App entity-map and Store borrows, after
    /// copying any stock buffers the caller will use.
    pub(super) unsafe fn selected(
        &self,
        workspace: usize,
        context: usize,
    ) -> Option<Option<NonZeroU64>> {
        let app = usize::try_from(word(context, 0)?).ok()?;
        // The underlying typed route readers share the App entity map's native
        // empty-borrow requirement. It resides at App+0x28 with the flag at +0x48.
        if workspace == 0 || word(app, 0x28 + 0x48)? != 0 {
            return None;
        }
        let mut navigation = Navigation([MaybeUninit::uninit(); 0x118]);
        // SAFETY: this is the read and consuming classification pair from the
        // stock update. No reference or native ownership leaves this call.
        unsafe {
            let navigation = &raw mut navigation;
            let out = (self.navigation)(
                navigation,
                workspace as *const c_void,
                context as *mut c_void,
            );
            if out != navigation {
                return None;
            }
            let mut channel = 0;
            let tag = embercord_pin_dms_selection(self.classify, out, &raw mut channel);
            selection(tag, channel)
        }
    }
}

fn selection(tag: u64, channel: u64) -> Option<Option<NonZeroU64>> {
    match tag {
        PRIVATE_CHANNEL => NonZeroU64::new(channel).map(Some),
        0..=6 | u64::MAX => Some(None),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_valid_private_route_reads_the_channel() {
        assert_eq!(selection(PRIVATE_CHANNEL, 19), Some(NonZeroU64::new(19)));
        assert_eq!(selection(PRIVATE_CHANNEL, 0), None);
        for tag in [0, 1, 2, 3, 4, 5, 6, u64::MAX] {
            assert_eq!(selection(tag, 19), Some(None));
        }
        assert_eq!(selection(8, 19), None);
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn stock_update_owns_selection() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        assert!(Prepared::prepare(&scan).is_some());
    }
}

