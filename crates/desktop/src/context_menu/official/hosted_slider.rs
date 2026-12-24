//! Stock hosted slider row and popup ownership on Phoenix 2.0.101989.
use serde::{Deserialize, Serialize};
use super::{PLUGIN, Tail, lea, valid};
use crate::{
    context_menu::official::locators::{ContributionMetadata, Insertion, Metadata},
    context_menu::official::{Item, LabelSlot, OwnedItem, OwnedLabel, RawMenuVec, SYMBOLS, insert},
    gpui::{self, RcFnVtbl},
    native_controls::{MenuSlider, MenuSliderFormat, image_zoom_menu_slider},
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    mem::MaybeUninit,
    ptr,
    sync::OnceLock,
    time::{Duration, Instant},
};
use windows_sys::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};

const STOCK_SLIDER: &[u8] = b"User VolumeUSER_VOLUMEuser-volume";
const HOSTED_ITEM: u64 = 6;
const ROW_BYTES: usize = 0xe8;
const DEBOUNCE_MS: u32 = 100;

struct OptionSpec {
    id: &'static str,
    label: &'static str,
    key: &'static str,
    ends: [f64; 2],
    default: f64,
    format: MenuSliderFormat,
}

const OPTIONS: [OptionSpec; 3] = [
    OptionSpec {
        id: "imagezoom-zoom",
        label: "Zoom",
        key: "zoom",
        ends: [1., 50.],
        default: 2.,
        format: MenuSliderFormat::Multiplier,
    },
    OptionSpec {
        id: "imagezoom-size",
        label: "Lens Size",
        key: "size",
        ends: [50., 1000.],
        default: 100.,
        format: MenuSliderFormat::Number,
    },
    OptionSpec {
        id: "imagezoom-speed",
        label: "Zoom Speed",
        key: "zoomSpeed",
        ends: [0.1, 5.],
        default: 0.5,
        format: MenuSliderFormat::Multiplier,
    },
];

#[repr(C, align(8))]
struct Row(MaybeUninit<[u8; ROW_BYTES]>);
type MakeRow = unsafe extern "C" fn(*mut Row, *const LabelSlot, *mut c_void) -> *mut Row;

struct Native {
    make_row: MakeRow,
    separator: [u8; ROW_BYTES],
}
static NATIVE: OnceLock<Native> = OnceLock::new();

#[repr(C)]
struct Capture {
    token: u64,
    slider: MenuSlider,
}
#[repr(C)]
struct Owner {
    strong: usize,
    weak: usize,
    capture: Capture,
}

unsafe extern "C" fn drop_factory(data: *mut Capture) {
    // The popup owns the Rc allocation and invokes this once for the payload.
    unsafe { ptr::drop_in_place(data) };
}

static RENDER: RcFnVtbl = RcFnVtbl {
    drop_in_place: drop_factory as *const c_void,
    size: size_of::<Capture>(),
    align: align_of::<Capture>(),
    call_once: render as *const c_void,
    call_mut: render as *const c_void,
    call: render as *const c_void,
    extra: ptr::null(),
};

#[derive(Clone, Copy)]
struct Edit {
    timer: usize,
    due: Instant,
    value: f64,
}

thread_local! {
    static OPENING: Cell<u64> = const { Cell::new(0) };
    static EDITS: RefCell<[Option<Edit>; OPTIONS.len()]> = const { RefCell::new([None; OPTIONS.len()]) };
}

pub(super) fn install(prepared: Prepared) -> Result<(), &'static str> {
    // SAFETY: prepare verified the stock caller supplies the same row sret,
    // label and owned raw Slider widget consumed by this constructor.
    let make_row = unsafe { std::mem::transmute::<usize, MakeRow>(prepared.make_row) };
    NATIVE
        .set(Native {
            make_row,
            separator: prepared.separator,
        })
        .map_err(|_| "ImageZoom menu slider already initialized")
}

/// SAFETY: the initialized image Vec belongs to the validated popup caller.
pub(super) unsafe fn append_rows(out: *mut RawMenuVec) {
    let Some(symbols) = SYMBOLS.get().filter(|_| NATIVE.get().is_some()) else {
        return;
    };
    let menu = unsafe { &*out };
    if symbols.item_bytes != super::ITEM_BYTES || !valid(menu) {
        return;
    }
    let Some(opening) = OPENING.get().checked_add(1).filter(|n| *n <= u64::MAX >> 2) else {
        return;
    };
    let mut tail = Tail {
        out,
        start: menu.len,
        symbols,
        committed: false,
    };
    for index in 0..OPTIONS.len() {
        let Some(owner) = gpui::alloc_bytes(align_of::<Owner>(), size_of::<Owner>()) else {
            return;
        };
        let mut item = OwnedItem {
            raw: Item::zeroed(),
            drop: symbols.item_drop,
            owned: false,
        };
        // SAFETY: the Rc payload retains its slider binding but never an App.
        unsafe {
            owner.cast::<Owner>().write(Owner {
                strong: 1,
                weak: 1,
                capture: Capture {
                    token: opening << 2 | index as u64,
                    slider: MenuSlider::default(),
                },
            });
        }
        item.raw.put(0, HOSTED_ITEM);
        item.raw.put(8, owner);
        item.raw.put(0x10, &raw const RENDER);
        item.owned = true;
        if !unsafe { insert(&symbols.push, out, &mut item, symbols.item_bytes) } {
            return;
        }
    }
    OPENING.set(opening);
    tail.committed = true;
}

fn option(token: u64) -> Option<(usize, &'static OptionSpec)> {
    let index = usize::try_from(token & 3).ok()?;
    (token >> 2 != 0 && OPENING.get() == token >> 2).then_some((index, OPTIONS.get(index)?))
}

unsafe extern "C" fn render(out: *mut Row, capture: *const Capture, app: *mut c_void) -> *mut Row {
    let Some(native) = NATIVE.get() else {
        return out;
    };
    if out.is_null() || !out.is_aligned() {
        return out;
    }
    // SAFETY: the native projector owns this uninitialized out slot. It can
    // consume the stock separator even if the option or entity is unavailable.
    unsafe { out.write(Row(MaybeUninit::new(native.separator))) };
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (Some(symbols), Some(capture)) = (SYMBOLS.get(), unsafe { capture.as_ref() }) else {
            return;
        };
        let Some((_, option)) = option(capture.token) else {
            return;
        };
        let Some(profile) = crate::config::active_profile(PLUGIN) else {
            return;
        };
        let Some(preference) = profile.plugins.get(PLUGIN) else {
            return;
        };
        let saved = preference
            .settings
            .get(option.key)
            .and_then(|v| v.as_f64())
            .filter(|value| value.is_finite())
            .unwrap_or(option.default);
        // SAFETY: the native renderer lends the live App on the UI thread.
        // The raw widget owns the change callback after it is consumed.
        let Some(widget) = (unsafe {
            image_zoom_menu_slider(
                &capture.slider,
                option.id,
                &option.ends,
                saved,
                option.format,
                capture.token,
                changed,
                app,
            )
        }) else {
            return;
        };
        let label =
            OwnedLabel::from_static(symbols.label_drop, symbols.static_string_tag, option.label);
        // SAFETY: the row constructor takes the widget once. Its stock renderer
        // and teardown use the same raw-slider ABI as the widget factory.
        unsafe { widget.transfer(|raw| (native.make_row)(out, &raw const label.raw, raw)) };
    }));
    out
}

fn changed(token: u64, value: f32) {
    let Some((index, option)) = option(token) else {
        return;
    };
    let value = f64::from(value);
    if !value.is_finite()
        || !(option.ends[0]..=option.ends[1]).contains(&value)
        || crate::config::active_profile(PLUGIN).is_none()
    {
        return;
    }
    let pending = EDITS.with_borrow(|edits| edits[index]);
    // The stock widget callback and the post-update watcher may report
    // the same value. A duplicate must not restart the trailing timer.
    if pending.is_some_and(|edit| edit.value == value) {
        return;
    }
    let previous = pending.map_or(0, |edit| edit.timer);
    let due = Instant::now() + Duration::from_millis(u64::from(DEBOUNCE_MS));
    // SAFETY: the live Slider dispatch uses the owning UI thread. The timer
    // retains only an OS ID and a scalar value in that thread, never a UI borrow.
    let timer = unsafe { SetTimer(ptr::null_mut(), previous, DEBOUNCE_MS, Some(save_edit)) };
    if timer != 0 {
        EDITS.with_borrow_mut(|edits| edits[index] = Some(Edit { timer, due, value }));
    }
}

unsafe extern "system" fn save_edit(_: *mut c_void, _: u32, timer: usize, _: u32) {
    let _ = std::panic::catch_unwind(|| {
        let due = EDITS.with_borrow_mut(|edits| {
            let (index, slot) = edits
                .iter_mut()
                .enumerate()
                .find(|(_, edit)| edit.is_some_and(|e| e.timer == timer))?;
            // A timer message queued before rearming cannot save early.
            if slot.as_ref()?.due > Instant::now() {
                return None;
            }
            // SAFETY: the matching slot owns this exact thread-local timer ID.
            if unsafe { KillTimer(ptr::null_mut(), timer) } == 0 {
                return None;
            }
            Some((index, slot.take()?.value))
        });
        if let Some((index, value)) = due
            && crate::config::active_profile(PLUGIN).is_some()
            && let Err(error) =
                crate::gpui::try_set_plugin_setting(PLUGIN, OPTIONS[index].key, value.into())
        {
            log::warn!("Could not save ImageZoom menu setting: {error}");
        }
    });
}

mod row_bytes {
    use super::ROW_BYTES;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8; ROW_BYTES], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; ROW_BYTES], D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .try_into()
            .map_err(|_: Vec<u8>| serde::de::Error::custom("separator requires 232 bytes"))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    make_row: usize,
    #[serde(with = "row_bytes")]
    separator: [u8; ROW_BYTES],
}

/// 2.0.102170 bodies of the same functions, keyed by the 2.0.101989 digest
/// they replace. Every size, offset and data check is unchanged.
const PHOENIX_102170: &[(&str, &str)] = &[
    (
        "fd75ceaf97a6aefde4aea1923037b02858bb98fd9b738d07b17e60ed76d46032",
        "c5c3da9b2f0d43f451b1668f16cde0435c3e99e1e9ba1339115ade183ff6757e",
    ), // project
    (
        "fe3b251da31b3da2e79c5c782bf88bac07f004bfbe62b55df8967b75303907a9",
        "3a4eb23d7f8b31e8f76b446ab54934c9b0ce5e4dfeda4cd0c8689b4a3b62dd6c",
    ), // stock slider
    (
        "bca948c740f6fdf65bfdc603a303c65b7493dee5910ede9df7c5de2c33082c0d",
        "de1ac62a85cd6950d990120715a8deca3211f7997fef4a73b257f2894c103f63",
    ), // builder
    (
        "6111555e29524d0c2887686ea47d65704ea50f23ed01c0d19fd51df9022a730a",
        "7bc89b7960a3a15aba1c7ff2140f6c2b67c709ab6078ef257eaea846b83c8f4e",
    ), // factory Rc
    (
        "445098d270249cdcc312bf55edf5855fc8a4ad22c6140c2920b38ce3487dfa7a",
        "c8a34232f567ed41ddf5b6d1f75a175f073b63e862da9a5d118b849e17b60b1b",
    ), // make row
    (
        "96dcfd2f9a7206b705eecc507e169138cfdb1451911bed497a27e775ab352fe2",
        "608b20c3bd1625cc867c2a6aa2784b4ccc4ccc2d4ca877b2c0bf5305ed7fd1fd",
    ), // widget Rc
    (
        "acc86c1a9927381b10b672530839b4ca76fc85955c0729df7e31c8da36c8d29c",
        "ccfa190ed64f302162b016a41b95ab0c21d3e6e7050a92c2b537f8abe97b4a80",
    ), // row Vec
    (
        "a2a487bec780e94ec8c39d4ef5917582530e51cd6e3647abb5f6a98e7b0f3daa",
        "2ca21a7eebae077afa63fd97873f407cb7eff830252dc87ba0f0cc6a36b403c4",
    ), // item drop
    (
        "df0ace3214b0733c9c6a2ad47c30ae9a6eb0a5d396e11c9c7d0ec4fb18b70d04",
        "af237dd34a564dce2b3dd2feb57d6fa5de17c45290227cd256650f016e420cc7",
    ), // Rc last owner
];
const PROJECT: &str = "fd75ceaf97a6aefde4aea1923037b02858bb98fd9b738d07b17e60ed76d46032";

fn pick(profile: &[(&str, &'static str)], digest: &'static str) -> &'static str {
    profile
        .iter()
        .find_map(|&(old, new)| (old == digest).then_some(new))
        .unwrap_or(digest)
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    site: usize,
    shared: &Metadata,
    contribution: &ContributionMetadata,
) -> Option<Prepared> {
    let owner = site.checked_sub(0x5d7)?;
    let popup = call(scan, owner, 0x60f)?;
    // The popup projection names the build.
    let p: &[(&str, &str)] = match call(scan, popup, 0x115) {
        Some(project)
            if pinned(scan, project, 0x28c1, pick(PHOENIX_102170, PROJECT)).is_some() =>
        {
            PHOENIX_102170
        },
        _ => &[],
    };
    let project = pinned_call(
        scan,
        popup,
        0x115,
        0x28c1,
        pick(p, PROJECT),
    )?;
    let variants = lea(scan, project + 0x4a)?;
    if branch(scan, variants, HOSTED_ITEM as usize - 2)? != project + 0xf3
        || branch(scan, variants, 2)? != project + 0x15d
    {
        return None;
    }
    // The hosted branch passes an 0xe8-byte sret, the Rc payload, and the
    // live App to its Fn slot. The separator is a pointer-free fallback.
    let separator: [u8; ROW_BYTES] = scan
        .read(lea(scan, project + 0x15d)?, ROW_BYTES)?
        .try_into()
        .ok()?;
    if separator.iter().enumerate().any(|(index, &byte)| {
        byte != match index {
            0x18 => 2,
            0x38 => 0x1b,
            0x70 | 0xe0 => 0xff,
            _ => 0,
        }
    }) {
        return None;
    }
    let stock = locate_stock_slider(scan, p)?;
    let renderer = unique_ref(
        scan,
        stock,
        0x22,
        0x30,
        "58cd4eaa3f34d865d0f32d9d5391cebb759a7bc82e6c2e58f9ace32971b9a522",
    )?;
    if call(scan, renderer, 0x22)? != stock {
        return None;
    }
    let table = renderer_table(scan, renderer)?;
    let builder = unique_ref(
        scan,
        table,
        0xb91,
        0x1293,
        pick(p, "bca948c740f6fdf65bfdc603a303c65b7493dee5910ede9df7c5de2c33082c0d"),
    )?;
    if scan.read(builder + 0xb9f, 11)? != b"\x48\xc7\x85\xd0\x01\x00\x00\x06\x00\x00\x00"
        || !matches!(shared.insertion, Insertion::Grow(grow) if call(scan, builder, 0xbc1) == Some(grow))
    {
        return None;
    }
    // The two-count Rc owns the render factory. The shared item's last
    // owner invokes the vtable destructor before releasing the allocation.
    pinned_call(
        scan,
        builder,
        0xb84,
        0x53,
        pick(p, "6111555e29524d0c2887686ea47d65704ea50f23ed01c0d19fd51df9022a730a"),
    )?;
    verify_drop(scan, p, contribution.action.item_drop)?;
    let make_row = pinned_call(
        scan,
        stock,
        0x3e5,
        0x236,
        pick(p, "445098d270249cdcc312bf55edf5855fc8a4ad22c6140c2920b38ce3487dfa7a"),
    )?;
    // The row consumes a 0x398-byte widget before the popup moves its
    // projected 0xe8-byte rows into a separate owned Vec.
    pinned_call(
        scan,
        make_row,
        0x9c,
        0x5d,
        pick(p, "96dcfd2f9a7206b705eecc507e169138cfdb1451911bed497a27e775ab352fe2"),
    )?;
    pinned_call(
        scan,
        popup,
        0x288,
        0x154,
        pick(p, "acc86c1a9927381b10b672530839b4ca76fc85955c0729df7e31c8da36c8d29c"),
    )?;
    Some(Prepared {
        make_row,
        separator,
    })
}

fn locate_stock_slider(
    scan: &ReferenceScan<'_, '_>,
    p: &[(&str, &'static str)],
) -> Option<usize> {
    let mut candidates = scan.find_bytes_iter(STOCK_SLIDER).filter_map(|literal| {
        unique_ref(
            scan,
            literal,
            0x26d,
            0x437,
            pick(p, "fe3b251da31b3da2e79c5c782bf88bac07f004bfbe62b55df8967b75303907a9"),
        )
    });
    let stock = candidates.next()?;
    candidates.next().is_none().then_some(stock)
}

fn unique_ref(
    scan: &ReferenceScan<'_, '_>,
    target: usize,
    offset: usize,
    len: usize,
    digest: &str,
) -> Option<usize> {
    let references = scan.code_refs(target..target + 1);
    let mut candidates = references.iter().filter_map(|reference| {
        let body = reference.function;
        (reference.line.addr == body + offset).then_some(())?;
        pinned(scan, body, len, digest)?;
        Some(body)
    });
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate)
}

fn renderer_table(scan: &ReferenceScan<'_, '_>, renderer: usize) -> Option<usize> {
    let bytes = renderer.to_le_bytes();
    let mut tables = scan.find_bytes_iter(&bytes).filter_map(|slot| {
        let table = slot.checked_sub(0x28)?;
        (scan.read_usize(table)? == 0
            && scan.read_usize(table + 8)? == 0x18
            && scan.read_usize(table + 16)? == 8
            && scan.read_usize(table + 0x18)? == renderer
            && scan.read_usize(table + 0x20)? == renderer)
            .then_some(table)
    });
    let table = tables.next()?;
    tables.next().is_none().then_some(table)
}

fn verify_drop(
    scan: &ReferenceScan<'_, '_>,
    p: &[(&str, &'static str)],
    item: usize,
) -> Option<()> {
    pinned(
        scan,
        item,
        0xc4,
        pick(p, "a2a487bec780e94ec8c39d4ef5917582530e51cd6e3647abb5f6a98e7b0f3daa"),
    )?;
    let jump = item + 0xbf;
    let bytes = scan.read(jump, 5)?.strip_prefix(b"\xe9")?;
    let last = (jump + 5).checked_add_signed(i32::from_le_bytes(bytes.try_into().ok()?) as isize)?;
    pinned(
        scan,
        last,
        0x5a,
        pick(p, "df0ace3214b0733c9c6a2ad47c30ae9a6eb0a5d396e11c9c7d0ec4fb18b70d04"),
    )
}

fn branch(scan: &ReferenceScan<'_, '_>, table: usize, index: usize) -> Option<usize> {
    let displacement = i32::from_le_bytes(scan.read(table + 4 * index, 4)?.try_into().ok()?);
    table.checked_add_signed(displacement as isize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_current_opening_selects_a_slider_and_its_source_range() {
        OPENING.set(2);
        assert!(option(4).is_none());
        assert!(option(11).is_none());
        let (_, zoom) = option(8).unwrap();
        assert_eq!((zoom.key, zoom.ends, zoom.default), ("zoom", [1., 50.], 2.));
        let (_, size) = option(9).unwrap();
        assert_eq!(
            (size.key, size.ends, size.default),
            ("size", [50., 1000.], 100.)
        );
        let (_, speed) = option(10).unwrap();
        assert_eq!(
            (speed.key, speed.ends, speed.default),
            ("zoomSpeed", [0.1, 5.], 0.5)
        );
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn signed_image_popup_projects_the_stock_owned_slider_row() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let menu = super::super::super::prepare_scanned(&scan).unwrap();
        let (shared, contribution) = menu.metadata();
        let image = menu.image_zoom.as_ref().unwrap();
        let hosted = prepare(&scan, image.site.address, shared, contribution).unwrap();
        assert!(scan.is_code(hosted.make_row));
        assert_eq!(hosted.separator[0x38], 0x1b);
    }
}
