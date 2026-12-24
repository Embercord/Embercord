//! The guild header popover uses a different item and selection ABI.
use serde::{Deserialize, Serialize};
use super::{Call, RawMenuVec, SYMBOLS, enabled, placement, valid_storage};
use crate::{
    native_layout_read::{call, pinned, pinned_call, word},
    reference_scan::ReferenceScan,
};
use embercord_features::server_info::{MenuSurface, menu_item};
use phoenix_hook::{image::Image, x86};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    ffi::c_void,
    mem::{MaybeUninit, transmute},
    num::NonZeroU64,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

const POPUP_OWNER: usize = 0x3d25b90;
const POPUP: usize = 0x3cdc84b;
const MODEL: usize = 0x122ce5b0;
const CONVERT: usize = 0x12321a07;
const HANDLER: usize = 0x3cf7080;
const SELECT: usize = 0x122f722d;
const NEW_ITEM: usize = 0xda88359;
const GROW: usize = 0x6fc4450;
const ITEM_BYTES: usize = 0x4b0;
const ID_OFFSET: usize = 0x1a0;
const ICON_OFFSET: usize = 0x496;
const ACTION: u64 = u64::MAX;
const NO_SELECTION: u64 = u64::MAX;
type Item = MaybeUninit<[u8; ITEM_BYTES]>;

// Each exact body includes its ownership transfer and active field projection.
#[rustfmt::skip]
const WITNESSES: &[(usize, usize, &str)] = &[
    (0x3c55760, 0x83, "7c40468f4fca596b89776226001531594ddc4d9a0f217e138a3307372a03cee5"),
    (POPUP_OWNER, 0x31f, "214fe46a64167fe28d5862e4908a1e8ef9c040a904c94026bfc3c2dfb5bca8f8"),
    (0xb73e760, 0x39, "4a1ef0362be857ce7cf87942ba5c1c389ca89e4156706afda82b1675b83de7e7"),
    (POPUP, 0x44e, "5e4d6e7ac068b4fa2e9ba1f689f4fddc693ae7adf89569f173563bdd56297224"),
    (0x15323a, 0x53, "6111555e29524d0c2887686ea47d65704ea50f23ed01c0d19fd51df9022a730a"),
    (0x122f9e81, 0x63c, "a47dc99eee419d3d3f5f889fbda1294fe5f79946b29b271b4139df885f01245b"),
    (MODEL, 0x281, "45b66d95bcd0c8fb40aa72b1511f7657f988532f6d2c54022e3fd06680df76be"),
    (CONVERT, 0xa4, "d27792bef1d2e0792e2345a152088201506371afbce92412408be098f62441b5"),
    (0x1227db49, 0x107, "ced59dc9988766d1e8ba4a408f8ca682f9389c5e03435ec20ce7c786d5a3d061"),
    (0x122f96f0, 0x4cf, "37f844db0f220191d5a7254d21c4dff902d8f14f0d7e45aa99b2d54015660320"),
    (NEW_ITEM, 0x17d, "07e794e38cc7a318bd8b10a0dcdad6399d47b951c1ffc3905cee8ac3c383be0c"),
    (0xdce5663, 0x71, "d197221597115919e010ef4521b9eb1b96284ed915b64f15f4e55b453e7d9ac7"),
    (0xdce5550, 0x113, "8d18be17a191912716d1864029cf8b23a86f66656c96a217e060d55c8cc83487"),
    (GROW, 0x36, "489569afeaff1ba11d7385330ccae4e058a60f812bed0f1c7d2f6d9e03b69937"),
    (HANDLER, 0x243, "8bf7383030d2b01eaca0c210078c09797a288294223724644c6eeec1d647457a"),
    (SELECT, 0x18d, "b575632a0f82bc6a87a8b88fa17851b3ac4a31cf4d0eed465d7500031eb949bc"),
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    calls: [Call; 3],
    original: [usize; 3],
    new_item: usize,
    grow: usize,
    icon: u16,
}

// Phoenix 2.0.102170 keeps the popover owner, popup, handler and Vec growth
// at the same RVAs and sizes with relocated fingerprints. The item builders
// and the model moved; they are reached through calls and table loads inside
// the pinned bodies, never through new constants.
#[rustfmt::skip]
const WITNESSES_102170: &[(usize, usize, &str)] = &[
    (0x3c55760, 0x83, "4d705a1e04fa197743234eb0d2ada0f60163fb0cb5d1ec0254b1e211e6969b27"),
    (POPUP_OWNER, 0x31f, "ab4b1c44f49442560d43f6a49ea75c7717bc9620ee5389e631bd8e1da0c1e69a"),
    (0xb73e760, 0x39, "4a1ef0362be857ce7cf87942ba5c1c389ca89e4156706afda82b1675b83de7e7"),
    (POPUP, 0x44e, "4e412bf893b3e0feba89b98bbf4b2488d28b7404766f171a5b8fdf9d886a7532"),
    (0x15323a, 0x53, "7bc89b7960a3a15aba1c7ff2140f6c2b67c709ab6078ef257eaea846b83c8f4e"),
    (GROW, 0x36, "9fbc73715b8d7657085c5e77a70edcf0d606100cc8334da67cfa270faa3ab72c"),
    (HANDLER, 0x243, "05c879f0403ad63a297bf1855d9f0c90c11ab353e97e04b822cdfc074d9bef13"),
];
const ITEMS_102170: &str = "62582f697e0826a30a7922bf501e4dbaad98da5fc8b930d66fc3a9d6e9b12fc7";
const MODEL_102170: &str = "8edcbdb513967a45b6a4e7aa1478d845921960ce708356da0cad251a05ad4417";
const CONVERT_102170: &str = "17169762d8dda827adbc594d5401c2419c8c4b73b35c899b0def235b4ace9762";
const CONVERT_INNER_102170: &str = "7c7eea6a27ec5a7ebc9a91fa671b66b2089057f217be1d5029609bf72f8740fc";
const LIST_102170: &str = "261143297037eeccf8be370b66a69ebb9d946dd0a0f05a40cc5fe7d82b0c14a5";
const NEW_ITEM_102170: &str = "0047df819652c915181a1c0cc5e5cafa6c2625ea542a8e5bb7d27a39e37e1dc3";
const LABEL_102170: &str = "12a4c8034e67c267e5e0974dfa075a92da2ecec736ed8d5cdf0e39d6f792dcec";
const LABEL_INNER_102170: &str = "c4fa3149f008f52f259211370cfe747876b3679da3d398af6f23b51a7be666a8";
const SELECT_102170: &str = "d8c239879853c00c53381a4e2c122ff05f5ba4fff2f7795b065417ad8974fb4f";

/// Owners already proven by the server menu locator for 2.0.102170: the
/// pinned header item builder, its privacy item and the privacy ID string.
pub(super) struct Owners102170 {
    pub(super) builder: usize,
    pub(super) privacy_item: usize,
    pub(super) privacy_id: usize,
}

/// The popover functions every build resolves before hooking.
struct Sites {
    popup_owner: usize,
    popup: usize,
    model: usize,
    convert: usize,
    handler: usize,
    select: usize,
    new_item: usize,
    grow: usize,
}

fn sites_101989(scan: &ReferenceScan<'_, '_>, at: impl Fn(usize) -> usize) -> Option<Sites> {
    for &(rva, bytes, digest) in WITNESSES {
        pinned(scan, at(rva), bytes, digest)?;
    }
    // The chevron supplies Window in the fifth argument to POPUP_OWNER. Its
    // stock Window predicate reads the +0x3958 handle, as does the modal host.
    for (owner, offset, target) in [
        (0x3c55760, 0x6a, POPUP_OWNER),
        (POPUP_OWNER, 0x151, 0xb73e760),
        (POPUP, 0x187, 0x15323a),
        (POPUP, 0x211, 0x122f9e81),
        (CONVERT, 0x78, 0x1227db49),
        (0x1227db49, 0xa4, 0x122f96f0),
        (0x122f96f0, 0x278, NEW_ITEM),
        (NEW_ITEM, 0x1e, 0xdce5663),
        (0xdce5663, 0x1c, 0xdce5550),
    ] {
        if call(scan, at(owner), offset)? != at(target) {
            return None;
        }
    }
    if scan.read(at(0x146351e0), 12)? != b"guild-header"
        || scan.read(at(0x1a534a8a), 7)? != b"privacy"
        || scan.read_usize(at(0x14637b58) + 40)? != at(HANDLER)
        || scan.read_usize(at(0x1a536520) + 40)? != at(MODEL)
    {
        return None;
    }
    Some(Sites {
        popup_owner: at(POPUP_OWNER),
        popup: at(POPUP),
        model: at(MODEL),
        convert: at(CONVERT),
        handler: at(HANDLER),
        select: at(SELECT),
        new_item: at(NEW_ITEM),
        grow: at(GROW),
    })
}

fn lea(scan: &ReferenceScan<'_, '_>, site: usize) -> Option<usize> {
    let line = x86::disasm(scan.read(site, 7)?, site, 1).pop()?;
    line.target
        .filter(|_| line.len == 7 && line.text.starts_with("lea "))
}

fn sites_102170(
    scan: &ReferenceScan<'_, '_>,
    at: impl Fn(usize) -> usize,
    owners: &Owners102170,
) -> Option<Sites> {
    for &(rva, bytes, digest) in WITNESSES_102170 {
        pinned(scan, at(rva), bytes, digest)?;
    }
    for (owner, offset, target) in [
        (0x3c55760, 0x6a, POPUP_OWNER),
        (POPUP_OWNER, 0x151, 0xb73e760),
        (POPUP, 0x187, 0x15323a),
    ] {
        if call(scan, at(owner), offset)? != at(target) {
            return None;
        }
    }
    // Same call joins as 2.0.101989, followed from the pinned popup.
    let items = pinned_call(scan, at(POPUP), 0x211, 0x63c, ITEMS_102170)?;
    let model_table = lea(scan, items + 0x2db)?;
    let model = scan.read_usize(model_table + 40)?;
    pinned(scan, model, 0x281, MODEL_102170)?;
    let convert = pinned_call(scan, model, 0x209, 0xa4, CONVERT_102170)?;
    let inner = pinned_call(scan, convert, 0x78, 0x107, CONVERT_INNER_102170)?;
    let list = pinned_call(scan, inner, 0xa4, 0x4cf, LIST_102170)?;
    let new_item = pinned_call(scan, list, 0x278, 0x17d, NEW_ITEM_102170)?;
    let label = pinned_call(scan, new_item, 0x1e, 0x71, LABEL_102170)?;
    pinned_call(scan, label, 0x1c, 0x113, LABEL_INNER_102170)?;
    let select = pinned_call(scan, at(HANDLER), 0x5c, 0x18d, SELECT_102170)?;
    let handler_table = lea(scan, at(POPUP) + 0x19b)?;
    let header = lea(scan, at(POPUP_OWNER) + 0x65)?;
    // The popover rows use the header menu's own item constructor and the
    // same Vec growth as the pinned header builder.
    if new_item != owners.privacy_item
        || call(scan, owners.builder, 0x12c)? != at(GROW)
        || scan.read(header, 12)? != b"guild-header"
        || scan.read(owners.privacy_id, 7)? != b"privacy"
        || scan.read_usize(handler_table + 40)? != at(HANDLER)
    {
        return None;
    }
    Some(Sites {
        popup_owner: at(POPUP_OWNER),
        popup: at(POPUP),
        model,
        convert,
        handler: at(HANDLER),
        select,
        new_item,
        grow: at(GROW),
    })
}

/// `newer` carries the 2.0.102170 owners when the server locator picked that
/// build from its anchor; otherwise only the 2.0.101989 set is tried.
pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    base: usize,
    icon: u16,
    newer: Option<&Owners102170>,
) -> Option<Prepared> {
    let at = |rva| base + rva;
    let sites = match newer {
        Some(owners) => sites_102170(scan, at, owners)?,
        None => sites_101989(scan, at)?,
    };
    let mut calls = [Call {
        address: 0,
        bytes: [0; 5],
    }; 3];
    let mut original = [0; 3];
    for (index, (owner, offset, target)) in [
        (sites.popup_owner, 0x1cf, sites.popup),
        (sites.model, 0x209, sites.convert),
        (sites.handler, 0x5c, sites.select),
    ]
    .into_iter()
    .enumerate()
    {
        let address = owner + offset;
        if call(scan, owner, offset)? != target {
            return None;
        }
        calls[index] = Call {
            address,
            bytes: scan.read(address, 5)?.try_into().ok()?,
        };
        original[index] = target;
    }
    Some(Prepared {
        calls,
        original,
        new_item: sites.new_item,
        grow: sites.grow,
        icon,
    })
}

type Popup = unsafe extern "C" fn(*mut c_void, *mut c_void, *const u8) -> *mut c_void;
type Convert = unsafe extern "C" fn(*mut RawMenuVec, *const u8) -> *mut RawMenuVec;
type Select =
    unsafe extern "C" fn(*mut u64, u64, *const u8, usize, u64, u64, *mut c_void) -> *mut u64;
type NewItem =
    unsafe extern "C" fn(*mut Item, *const u8, usize, *const super::super::LabelSlot) -> *mut Item;
type Grow = unsafe extern "C" fn(*mut RawMenuVec);

struct Native {
    popup: Popup,
    convert: Convert,
    select: Select,
    new_item: NewItem,
    grow: Grow,
    icon: u16,
}

static NATIVE: OnceLock<Native> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Context(u64, u64, NonZeroU64);

// The native selection owns the source context pair and guild by value.
// The same context appearing in two Window generations is ambiguous.
thread_local! {
    static WINDOWS: RefCell<BTreeMap<Context, Option<NonZeroU64>>> = const {
        RefCell::new(BTreeMap::new())
    };
}

pub(super) unsafe fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if prepared
        .calls
        .iter()
        .any(|site| image.read(site.address, 5) != Some(site.bytes.as_slice()))
    {
        return Err("server header popover changed after preparation".into());
    }
    let [native_popup, convert, select] = prepared.original;
    NATIVE
        .set(Native {
            popup: unsafe { transmute::<usize, Popup>(native_popup) },
            convert: unsafe { transmute::<usize, Convert>(convert) },
            select: unsafe { transmute::<usize, Select>(select) },
            new_item: unsafe { transmute::<usize, NewItem>(prepared.new_item) },
            grow: unsafe { transmute::<usize, Grow>(prepared.grow) },
            icon: prepared.icon,
        })
        .map_err(|_| "server header popover already attached")?;
    // At this exact call the original three arguments are unchanged. RBX
    // still holds the native Window passed to its stock predicate. MOV
    // R9,RBX supplies that Window as the bridge's fourth argument.
    let window_in_r9: &[u8] = &[0x49, 0x89, 0xd9];
    for ((site, original), (prefix, replacement)) in
        prepared.calls.into_iter().zip(prepared.original).zip([
            (window_in_r9, popup as *const () as usize),
            (&[], convert_items as *const () as usize),
            (&[], select_item as *const () as usize),
        ])
    {
        let target = unsafe { image.hook_call(site.address, prefix, replacement) }
            .map_err(|error| error.to_string())?;
        if target != original {
            return Err("server header popover target changed".into());
        }
    }
    READY.store(true, Ordering::Release);
    Ok(())
}

unsafe extern "C" fn popup(
    out: *mut c_void,
    app: *mut c_void,
    packet: *const u8,
    window: *mut c_void,
) -> *mut c_void {
    let Some(native) = NATIVE.get() else {
        return out;
    };
    if READY.load(Ordering::Acquire) {
        let _ = std::panic::catch_unwind(|| {
            if !enabled() {
                return;
            }
            let Some(scope) = word(packet as usize, 16) else {
                return;
            };
            let (Some(first), Some(second), Some(guild), Some(key)) = (
                word(scope as usize, 0),
                word(scope as usize, 8),
                word(packet as usize, 8)
                    .and_then(|guild| word(guild as usize, 0))
                    .and_then(NonZeroU64::new),
                crate::message_click_runtime::official_window_key(window).and_then(NonZeroU64::new),
            ) else {
                return;
            };
            WINDOWS.with_borrow_mut(|windows| {
                windows
                    .entry(Context(first, second, guild))
                    .and_modify(|previous| {
                        if *previous != Some(key) {
                            *previous = None;
                        }
                    })
                    .or_insert(Some(key));
            });
        });
    }
    unsafe { (native.popup)(out, app, packet) }
}

unsafe extern "C" fn convert_items(out: *mut RawMenuVec, args: *const u8) -> *mut RawMenuVec {
    let Some(native) = NATIVE.get() else {
        return out;
    };
    let result = unsafe { (native.convert)(out, args) };
    if READY.load(Ordering::Acquire) && result == out && !out.is_null() {
        let _ = std::panic::catch_unwind(|| {
            if enabled() {
                let guild = word(args as usize, 24)
                    .and_then(|guild| word(guild as usize, 0))
                    .and_then(NonZeroU64::new)
                    .filter(|&guild| {
                        WINDOWS.with_borrow(|windows| {
                            windows
                                .iter()
                                .any(|(scope, key)| scope.2 == guild && key.is_some())
                        })
                    });
                if let Some(item) = menu_item(MenuSurface::GuildHeader, true, guild) {
                    unsafe { extend(&mut *out, native, item.id, item.label) };
                }
            }
        });
    }
    result
}

unsafe fn extend(menu: &mut RawMenuVec, native: &Native, id: &'static str, text: &'static str) {
    let Some(shared) = SYMBOLS.get() else { return };
    if menu.len == 0 || !valid_storage(menu, ITEM_BYTES) {
        return;
    }
    let before = menu.len;
    let items = unsafe { std::slice::from_raw_parts(menu.ptr.cast::<Item>(), before) };
    let Some(index) = placement(
        items,
        id,
        |item| unsafe { item.as_ptr().cast::<u64>().read_unaligned() },
        |item, tag, expected| {
            tag == ACTION
                && unsafe {
                    let slot = item.as_ptr().cast::<u8>().add(ID_OFFSET);
                    usize::from(slot.read()) == expected.len()
                        && std::slice::from_raw_parts(slot.add(1), expected.len()) == expected
                }
        },
    ) else {
        return;
    };
    if menu.len == menu.cap {
        unsafe { (native.grow)(menu) };
    }
    if !valid_storage(menu, ITEM_BYTES) || menu.len != before || menu.cap <= before {
        return;
    }

    let mut label =
        super::super::OwnedLabel::from_static(shared.label_drop, shared.static_string_tag, text);
    // This constructor consumes the label into a normal actionable descriptor.
    // Initialize spare capacity and publish it before moving opaque item slots.
    let slot = unsafe { menu.ptr.cast::<Item>().add(before) };
    unsafe {
        (native.new_item)(slot, id.as_ptr(), id.len(), &raw const label.raw);
        slot.cast::<u8>()
            .add(ICON_OFFSET)
            .cast::<u16>()
            .write_unaligned(native.icon);
    }
    label.owned = false;
    menu.len += 1;
    let items = unsafe { std::slice::from_raw_parts_mut(menu.ptr.cast::<Item>(), menu.len) };
    items[index..].rotate_right(1);
}

unsafe extern "C" fn select_item(
    out: *mut u64,
    guild: u64,
    id: *const u8,
    len: usize,
    first: u64,
    second: u64,
    app: *mut c_void,
) -> *mut u64 {
    let Some(native) = NATIVE.get() else {
        return out;
    };
    let item = menu_item(MenuSurface::GuildHeader, true, NonZeroU64::new(guild));
    if READY.load(Ordering::Acquire)
        && !out.is_null()
        && !id.is_null()
        && let Some(item) = item
        && item.id.len() == len
        && unsafe { std::slice::from_raw_parts(id, len) } == item.id.as_bytes()
    {
        // The native handler sees the same empty result as an unknown row ID
        // and skips its normal dispatch. The popover retains its own dismissal.
        unsafe { out.write_unaligned(NO_SELECTION) };
        let _ = std::panic::catch_unwind(|| {
            if enabled()
                && let Some(key) = WINDOWS.with_borrow(|windows| {
                    windows
                        .get(&Context(first, second, item.guild))
                        .copied()
                        .flatten()
                })
            {
                crate::server_info::native::open_in(item.guild, key.get());
            }
        });
        return out;
    }
    unsafe { (native.select)(out, guild, id, len, first, second, app) }
}
