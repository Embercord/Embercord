use serde::{Deserialize, Serialize};
use super::unread::Unread;
use crate::{native_layout_read as native, reference_scan::ReferenceScan};
use phoenix_hook::{image::Image, x86};
use std::{
    cell::Cell,
    collections::{BTreeSet, HashSet},
    num::NonZeroU64,
    panic::catch_unwind,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

const PRIVATE_BRANCH: usize = 0x19e;
const BUILD_ORDER: usize = 0x66e;
const STOCK_LIMIT: usize = 65_536;

#[derive(Clone, Copy)]
pub(crate) struct NavigationRequest {
    pub(crate) workspace: usize,
    pub(crate) app: usize,
}

type Lookup = fn(NavigationRequest, &[NonZeroU64]) -> Option<Vec<NonZeroU64>>;
type Navigate = unsafe extern "C" fn(usize, i32, usize, usize, usize);
type Build = unsafe extern "C" fn(usize, usize, usize, *const u64, usize) -> usize;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Keyboard {
    navigate: (usize, usize),
    build: (usize, usize),
    unread: Unread,
}

/// Exact bodies per Phoenix build, in `BUILDS` order. 2.0.102170 keeps every
/// 101989 size, call offset and direction immediate. Only relocated call and
/// data displacements change these digests.
struct Profile {
    private: &'static str,
    owner: &'static str,
    previous: &'static str,
    next: &'static str,
    order: &'static str,
    build: &'static str,
    collect: &'static str,
}

const BUILDS: [Profile; 2] = [
    // 2.0.101989
    Profile {
        private: "9040092c899bb50472727b94c2d5bc74324a13c2d268e20002b8f04ae563dd25",
        owner: "adbfa4ede4c1d89236e9931d16191dc5e548fade8a7065fb18db6b73653043df",
        previous: "90d020b4de44ccd14d71f127463bf0e4984881d24d60d337106f999e46ec7cbc",
        next: "e0d5ae00d8af046ae3298feadd76b1888923b9e5e7a11e0310802aae574b17a5",
        order: "3f838d41d7deabd3a23b50019e994cbeadb3f973051a6a04f8cefc9f5b60f6a9",
        build: "26326ad397e02444df0428ca4c16d66ff6d7f28196cfc760f3e117f438b50f46",
        collect: "eb6c2fdc0422c0debd7430c0770b91d1af088bcc80dad974dfe041b048a835ee",
    },
    // 2.0.102170
    Profile {
        private: "7c97bb7ed4fb284cc5e9c0eaae55b68536be88b67f26cf8e84d9eb4bc1bc5e3f",
        owner: "a4daa39240af8005f074fb5d429fb29f326ded2ec4f560b4bfcfcb18c79cfb75",
        previous: "ebc7ff210891239a73ceeeb4d285e2ab098531241da27822c6d478bb3cf702a7",
        next: "9e2ecc00d7484873c7d321a7e9c56ddf4f1875bd8885c1908a903fb3ec4f4847",
        order: "e2545e3f412c8de4a41f2ec6570a9c8cf2e8c5a6240ef8132aacf0f05476dbbf",
        build: "26326ad397e02444df0428ca4c16d66ff6d7f28196cfc760f3e117f438b50f46",
        collect: "48ff7d72a2ff300e9b8264c347221612218786a3b59aee6b1d03f89635eba95f",
    },
];

fn unique<T: Ord + Copy>(owners: BTreeSet<T>) -> Option<T> {
    (owners.len() == 1).then(|| *owners.first().unwrap())
}

impl Keyboard {
    pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Self> {
        // The private branch selects the build. Every later body uses the same profile.
        let (private, build_index) = unique(
            scan.find_bytes_iter(b"navigateToChannel")
                .flat_map(|at| scan.code_refs(at..at + 1))
                .map(|r| r.function)
                .flat_map(|start| {
                    BUILDS.iter().enumerate().filter_map(move |(index, profile)| {
                        native::pinned(scan, start, 2935, profile.private)?;
                        Some((start, index))
                    })
                })
                .collect(),
        )?;
        let profile = &BUILDS[build_index];
        let owner = unique(
            scan.code_refs(private..private + 1)
                .into_iter()
                .map(|r| r.function)
                .filter(|&start| native::call(scan, start, PRIVATE_BRANCH) == Some(private))
                .collect(),
        )?;
        native::pinned(scan, owner, 2475, profile.owner)?;
        // Both normal channel directions converge on the same workspace handler.
        let directions = scan
            .code_refs(owner..owner + 1)
            .into_iter()
            .map(|r| r.function)
            .filter(|&start| native::call(scan, start, 0x80) == Some(owner))
            .filter_map(|start| {
                let code = scan.read(start + 0x78, 5)?;
                native::pinned(
                    scan,
                    start,
                    186,
                    match code {
                        [0xba, 0xff, 0xff, 0xff, 0xff] => profile.previous,
                        [0xba, 1, 0, 0, 0] => profile.next,
                        _ => return None,
                    },
                )?;
                Some(code[1])
            })
            .collect::<BTreeSet<_>>();
        if directions != BTreeSet::from([1, 255]) {
            return None;
        }
        native::pinned_call(scan, private, 0x63f, 191, profile.order)?;
        let build = native::pinned_call(scan, private, BUILD_ORDER, 340, profile.build)?;
        // This collector copies the incoming slice's IDs into an owned native vector before return.
        native::pinned_call(scan, build, 0xc0, 247, profile.collect)?;
        Some(Self {
            navigate: (owner + PRIVATE_BRANCH, private),
            build: (private + BUILD_ORDER, build),
            unread: Unread::prepare(scan, build_index)?,
        })
    }

    /// SAFETY: Attach only during suspended startup with this exact live UI image.
    pub(crate) unsafe fn attach(
        self,
        image: &Image<'static>,
        lookup: Lookup,
    ) -> Result<(), String> {
        let error = "PinDMs private keyboard mapping changed";
        for (site, target) in [self.navigate, self.build] {
            if image
                .read(site, 5)
                .and_then(|code| x86::call_target(image, code, site))
                != Some((5, target))
            {
                return Err(error.into());
            }
        }
        // SAFETY: Pinned callers and callees establish these Win64 argument and result layouts.
        let (navigate, build) = unsafe {
            (
                std::mem::transmute::<usize, Navigate>(self.navigate.1),
                std::mem::transmute::<usize, Build>(self.build.1),
            )
        };
        KEYBOARD
            .set(Bindings {
                navigate,
                build,
                lookup,
            })
            .map_err(|_| error)?;
        // SAFETY: Startup excludes other executors of both validated calls. Install the
        // builder first so a partial attachment uses the original order without a private scope.
        unsafe {
            image
                .hook_call(self.build.0, &[], build_order as *const () as usize)
                .map_err(|err| err.to_string())?;
            image
                .hook_call(self.navigate.0, &[], navigate_private as *const () as usize)
                .map_err(|err| err.to_string())?;
            self.unread.attach(image)?;
        }
        ACTIVE.store(true, Ordering::Release);
        Ok(())
    }
}

struct Bindings {
    navigate: Navigate,
    build: Build,
    lookup: Lookup,
}

static KEYBOARD: OnceLock<Bindings> = OnceLock::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);

thread_local! {
    static REQUEST: Cell<Option<NavigationRequest>> = const { Cell::new(None) };
}

struct RestoreRequest(Option<NavigationRequest>);

impl Drop for RestoreRequest {
    fn drop(&mut self) {
        let _ = REQUEST.try_with(|current| current.set(self.0));
    }
}

unsafe extern "C" fn navigate_private(
    workspace: usize,
    delta: i32,
    route: usize,
    window: usize,
    context: usize,
) {
    let bindings = KEYBOARD
        .get()
        .expect("PinDMs keyboard published before attachment");
    let request = if matches!(delta, -1 | 1) {
        request(workspace, context)
    } else {
        None
    };
    let _scope = REQUEST
        .try_with(|current| RestoreRequest(current.replace(request)))
        .ok();
    // SAFETY: Pass the original typed workspace, direction and leased arguments through unchanged.
    unsafe { (bindings.navigate)(workspace, delta, route, window, context) };
}

unsafe extern "C" fn build_order(
    out: usize,
    shortcuts_start: usize,
    shortcuts_end: usize,
    ids: *const u64,
    len: usize,
) -> usize {
    let bindings = KEYBOARD
        .get()
        .expect("PinDMs keyboard published before attachment");
    let projected = REQUEST
        .try_with(Cell::get)
        .ok()
        .flatten()
        .and_then(|request| project_order(request, ids, len));
    let (ptr, len) = projected
        .as_ref()
        .map_or((ids, len), |values| (values.as_ptr().cast(), values.len()));
    // SAFETY: Both ID sources consist of initialized native u64 IDs. The collector consumes
    // the borrowed slice synchronously into its own storage. Shortcuts stay with the host.
    unsafe { (bindings.build)(out, shortcuts_start, shortcuts_end, ptr, len) }
}

pub(super) fn request(workspace: usize, context: usize) -> Option<NavigationRequest> {
    let app = usize::try_from(native::word(context, 0)?).ok()?;
    (app != 0 && workspace != 0).then_some(NavigationRequest { workspace, app })
}

pub(super) fn project_order(
    request: NavigationRequest,
    ids: *const u64,
    len: usize,
) -> Option<Vec<NonZeroU64>> {
    if !ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    catch_unwind(|| {
        let stock = read_order(ids, len)?;
        let projected = (KEYBOARD.get()?.lookup)(request, &stock)?;
        is_projected_order(&stock, &projected).then_some(projected)
    })
    .ok()
    .flatten()
}

fn read_order(ids: *const u64, len: usize) -> Option<Vec<NonZeroU64>> {
    if ids.is_null() || !ids.is_aligned() || len == 0 || len > STOCK_LIMIT {
        return None;
    }
    let byte_len = len.checked_mul(size_of::<u64>())?;
    let bytes = x86::read_memory(ids as usize, byte_len)?;
    if bytes.len() != byte_len {
        return None;
    }
    bytes
        .chunks_exact(8)
        .map(|id| NonZeroU64::new(u64::from_le_bytes(id.try_into().ok()?)))
        .collect()
}

fn is_projected_order(stock: &[NonZeroU64], projected: &[NonZeroU64]) -> bool {
    if projected.len() > stock.len() || stock == projected {
        return false;
    }
    let mut remaining: HashSet<_> = stock.iter().copied().collect();
    remaining.len() == stock.len() && projected.iter().all(|id| remaining.remove(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_keyboard_order_requires_unique_current_stock_ids() {
        let [a, b, c, missing] = [1, 2, 3, 4].map(|id| NonZeroU64::new(id).unwrap());
        assert!(is_projected_order(&[a, b, c], &[c, a]));
        assert!(is_projected_order(&[a, b, c], &[]));
        assert!(!is_projected_order(&[a, b, c], &[a, b, c]));
        assert!(!is_projected_order(&[a, b, c], &[c, c]));
        assert!(!is_projected_order(&[a, b, c], &[c, missing]));
        assert!(!is_projected_order(&[a, b, b], &[a, b]));
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn pin_dms_private_keyboard_mapping_offline() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        assert!(Keyboard::prepare(&scan).is_some());
    }
}

