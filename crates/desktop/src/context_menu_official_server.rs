//! Adds Server Info to the verified guild context menu and header popover.
use serde::{Deserialize, Serialize};
use super::{Call, Contribution, RawMenuVec, SYMBOLS, append, locators};
use crate::reference_scan::ReferenceScan;
use embercord_features::server_info::{MenuSurface, menu_item};
use phoenix_hook::image::Image;
use std::{ffi::c_void, mem::MaybeUninit, num::NonZeroU64, sync::OnceLock};

#[path = "context_menu_official_server/chevron.rs"]
mod chevron;
#[path = "context_menu_official_server/locate.rs"]
mod locate;

const ITEM_BYTES: usize = 0x220;
const ACTION: u64 = 2;
const ACTION_WITH_VIEW: u64 = 1;
const SEPARATOR: u64 = 4;
type Item = MaybeUninit<[u8; ITEM_BYTES]>;

type Open = fn(NonZeroU64, *mut c_void, *mut c_void);
static OPEN: OnceLock<Open> = OnceLock::new();

pub(crate) fn register(open: Open) -> bool {
    OPEN.set(open).is_ok()
        || OPEN
            .get()
            .is_some_and(|&existing| std::ptr::fn_addr_eq(existing, open))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    header_call: Call,
    header_converter: usize,

    header_capture_table: usize,
    chevron: Option<chevron::Prepared>,
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    menu: (&locators::Metadata, &locators::ContributionMetadata),
) -> Result<Prepared, String> {
    locate::prepare(scan, menu).ok_or_else(|| "official server menu layout changed".into())
}

type ConvertHeader = unsafe extern "C" fn(
    *mut RawMenuVec,
    *mut RawMenuVec,
    *const u8,
    usize,
    usize,
    usize,
) -> *mut RawMenuVec;
struct Symbols {
    header: ConvertHeader,
    header_capture_table: usize,
}
static NATIVE: OnceLock<Symbols> = OnceLock::new();

/// The startup owner has verified `image` and excluded execution and other patchers.
pub(super) unsafe fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let site = prepared.header_call;
    if SYMBOLS.get().is_none()
        || image.read(site.address, 5) != Some(site.bytes.as_slice())
        || image.read_usize(prepared.header_capture_table) != Some(0)
    {
        return Err("official server menu changed after preparation".into());
    }
    let original =
        unsafe { std::mem::transmute::<usize, ConvertHeader>(prepared.header_converter) };
    NATIVE
        .set(Symbols {
            header: original,
            header_capture_table: prepared.header_capture_table,
        })
        .map_err(|_| "official server menu already attached")?;
    let target = unsafe { image.hook_call(site.address, &[], header as *const () as usize) }
        .map_err(|error| error.to_string())?;
    if target != prepared.header_converter {
        return Err("official server menu converter changed".into());
    }
    if let Some(chevron) = prepared.chevron {
        unsafe { chevron::attach(image, chevron) }?;
    }
    Ok(())
}

unsafe extern "C" fn header(
    out: *mut RawMenuVec,
    input: *mut RawMenuVec,
    guild_capture: *const u8,
    guild_capture_table: usize,
    other_capture: usize,
    other_capture_table: usize,
) -> *mut RawMenuVec {
    let Some(native) = NATIVE.get() else {
        return out;
    };
    // The pinned caller builds this Rc from the same by-value guild snowflake
    // used to build the stock menu. The converter consumes both capture pairs.
    let guild = if guild_capture_table == native.header_capture_table && !guild_capture.is_null() {
        NonZeroU64::new(unsafe { guild_capture.add(0x10).cast::<u64>().read_unaligned() })
    } else {
        None
    };
    let result = unsafe {
        (native.header)(
            out,
            input,
            guild_capture,
            guild_capture_table,
            other_capture,
            other_capture_table,
        )
    };
    if result == out && !out.is_null() {
        if let Some(guild) = guild {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                extend(out, guild);
            }));
        }
    }
    result
}

fn enabled() -> bool {
    crate::config::active_profile("ServerInfo").is_some()
}

fn valid_storage(menu: &RawMenuVec, item_bytes: usize) -> bool {
    menu.len <= menu.cap
        && menu.cap <= isize::MAX as usize / item_bytes
        && !menu.ptr.is_null()
        && menu.ptr.cast::<u64>().is_aligned()
}

unsafe fn tag(item: &Item) -> u64 {
    // Every constructed native enum initializes its discriminant.
    unsafe { item.as_ptr().cast::<u64>().read_unaligned() }
}

unsafe fn id_eq(item: &Item, tag: u64, expected: &[u8]) -> bool {
    let props = match tag {
        ACTION => 0x20,
        ACTION_WITH_VIEW => 0x30,
        _ => return false,
    };
    // The host descriptor conversion assigns the ID as an inline SharedString
    // at props+0xa8. Both supported IDs fit in that variant.
    unsafe {
        let slot = item.as_ptr().cast::<u8>().add(props + 0xa8);
        usize::from(slot.read()) == expected.len()
            && std::slice::from_raw_parts(slot.add(1), expected.len()) == expected
    }
}

fn placement<T>(
    items: &[T],
    id: &str,
    tag: impl Fn(&T) -> u64,
    id_eq: impl Fn(&T, u64, &[u8]) -> bool,
) -> Option<usize> {
    let mut group = None;
    for (index, item) in items.iter().enumerate() {
        let tag = tag(item);
        if id_eq(item, tag, id.as_bytes()) {
            return None;
        }
        if id_eq(item, tag, b"privacy") && group.replace(index).is_some() {
            return None;
        }
    }
    let first = group? + 1;
    let after = items[first..]
        .iter()
        .position(|item| tag(item) == SEPARATOR)
        .map_or(items.len(), |index| first + index);
    Some(after)
}

unsafe fn extend(out: *mut RawMenuVec, guild: NonZeroU64) {
    let (Some(symbols), Some(&open)) = (SYMBOLS.get(), OPEN.get()) else {
        return;
    };
    let state = unsafe { &*out };
    if !enabled() || state.len == 0 || !valid_storage(state, ITEM_BYTES) {
        return;
    }
    let before = state.len;
    let items = unsafe { std::slice::from_raw_parts(state.ptr.cast::<Item>(), before) };
    let Some(item) = menu_item(MenuSurface::GuildContext, true, Some(guild)) else {
        return;
    };
    let Some(index) = placement(
        items,
        item.id,
        |item| unsafe { tag(item) },
        |item, tag, id| unsafe { id_eq(item, tag, id) },
    ) else {
        return;
    };
    let action = Contribution::action_static(item.id, item.label, move |window, app| {
        if enabled() {
            open(guild, window, app);
        }
    });
    unsafe { append(symbols, out, vec![action]) };
    let state = unsafe { &mut *out };
    if state.len != before + 1 || !valid_storage(state, ITEM_BYTES) {
        return;
    }
    // Append may grow the Vec. Reacquire its new buffer and move the callback
    // together with its complete item, including all opaque inactive fields.
    let items = unsafe { std::slice::from_raw_parts_mut(state.ptr.cast::<Item>(), state.len) };
    items[index..].rotate_right(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(tag: u64, id: &[u8]) -> Item {
        let mut bytes = [0; ITEM_BYTES];
        bytes[..8].copy_from_slice(&tag.to_le_bytes());
        let props = if tag == ACTION_WITH_VIEW { 0x30 } else { 0x20 };
        let slot = props + 0xa8;
        bytes[slot] = id.len().try_into().unwrap();
        bytes[slot + 1..slot + 1 + id.len()].copy_from_slice(id);
        MaybeUninit::new(bytes)
    }

    #[test]
    fn placement_preserves_trailing_stock_items_and_requires_unique_privacy() {
        let rows = [
            item(ACTION, b"settings"),
            item(ACTION_WITH_VIEW, b"privacy"),
            item(ACTION, b"change-identity"),
            item(SEPARATOR, b""),
            item(ACTION, b"report-guild"),
        ];
        let id = "vc-server-info";
        let find = |items: &[Item]| {
            placement(
                items,
                id,
                |item| unsafe { tag(item) },
                |item, tag, id| unsafe { id_eq(item, tag, id) },
            )
        };
        assert_eq!(find(&rows), Some(3));
        assert_eq!(find(&rows[..3]), Some(3));
        assert_eq!(find(&rows[2..]), None);

        for duplicate in [b"privacy".as_slice(), id.as_bytes()] {
            let mut rows = rows.to_vec();
            rows.push(item(ACTION, duplicate));
            assert_eq!(find(&rows), None);
        }
    }
}
