//! Join the selected viewer image to its ready GPUI paint in the same draw.
use serde::{Deserialize, Serialize};
use super::{direct, pinned};
use crate::{
    native_call_observer::{self, Arguments},
    native_layout_read::pinned_call,
    native_paint::{self, Layout},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{
    cell::Cell,
    sync::{
        OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};

const OVERLAY: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-gpui/src\\components\\image_loading_overlay.rs";
const VIEWER: &[u8] = b"media-viewer";
const MEDIA: &[u8] = b"media-viewer-media";
const IMG: &[u8] = b"img";

pub(super) fn requested() -> bool {
    std::env::var_os("EMBERCORD_OFFICIAL_IMAGE_VIEWER_PAINT_PROBE")
        .is_some_and(|value| value == "1")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    overlay_site: usize,
    overlay_target: usize,
    live_return: usize,
    shared: native_paint::ImageCall,
    names: [usize; 3],
}

fn literal(scan: &ReferenceScan<'_, '_>, lea: usize, op: &[u8], text: &[u8]) -> Option<usize> {
    let bytes = scan.read(lea, 7)?.strip_prefix(op)?;
    let pointer =
        (lea + 7).checked_add_signed(i32::from_le_bytes(bytes.try_into().ok()?) as isize)?;
    (scan.read(pointer, text.len())? == text).then_some(pointer)
}

fn div_name(
    scan: &ReferenceScan<'_, '_>,
    lea: usize,
    setter: usize,
    text: &[u8],
    layout: Layout,
    current: &str,
) -> Option<(usize, usize)> {
    let pointer = literal(scan, lea, b"\x4c\x8d\x05", text)?;
    let len = u8::try_from(text.len()).ok()?;
    let digest = match layout {
        Layout::Legacy => {
            if scan.read(setter - 4, 4)? != [0x6a, len, 0x41, 0x59] {
                return None;
            }
            "b6bb018dceb0147b1cbe57e595a7353776424dcbc154aaad23382468bd941060"
        }
        Layout::Current => {
            if scan.read(setter - 6, 6)? != [0x41, 0xb9, len, 0, 0, 0] {
                return None;
            }
            current
        }
    };
    let target = pinned(scan, direct(scan, setter)?, 0x8e, digest)?;
    Some((pointer, target))
}

/// Body digests of the current viewer paint route. 2.0.102170 moved this
/// code without changing any length or call offset; only bodies holding
/// relocated references differ. One build's set is used for the whole route.
struct Digests {
    setter: &'static str,
    overlay: &'static str,
    into_any: &'static str,
    constructor: &'static str,
    img_new: &'static str,
    img_source: &'static str,
    live: &'static str,
    entry: &'static str,
    paint: &'static str,
    push_id: &'static str,
    paint_image: &'static str,
}

const CURRENT: [Digests; 2] = [
    // Official Phoenix 2.0.101989.
    Digests {
        setter: "91b9c0004eca2d4af8fbb252e3e2ef2a2b9fc9240da478f815daf38823bca553",
        overlay: "10215912e5fa433848f4ee2a2563accf10584b6305fcdee2177d1248fc7acb13",
        into_any: "1e774b9dd5311b6fed22aa8c6dd951661c71813f179556d9637369a6a9af5732",
        constructor: "152e92f5741f97ef2ce077b9bc1a9922729f8feca64af9e2b1ced9a7382d8113",
        img_new: "4afb009748f0181b65c27f4070d2d32943c121977a0a80b355a1c94d25f8e8f5",
        img_source: "11b5dc75e168ba6cbbe70ff000b30151ec56975df59cd46439bb9bacfa6fc5f2",
        live: "f85ed8fbed278899c51e6418080022bd5aa263c85a0b3c4c7c33b859b5269079",
        entry: "52d73f98f0ff0e19f7fc0b28ec6d46af3985e00e1e7178b4367fab59904950d4",
        paint: "44f83d4b92dae0b52be6554c9bfc726c1dcf049f4a326d7964c00f0ae9052c77",
        push_id: "0577f1bd82829e5ae206cdddb8ef5c393283f26f6c8378195feb0c6422691b2c",
        paint_image: "40ac885dfc0cb0821f31353af7dc5b7a62c23186a8444e3267bb95989a1bef31",
    },
    // Official Phoenix 2.0.102170.
    Digests {
        setter: "235add5719f382a4010e0cccdf0aeef24ae782703b76529e5f1ac27f3f28e91d",
        overlay: "6aabbc1be51894e1c052809662378b88f02caba5762156a48840b65446e7463b",
        into_any: "956260aeeb1a6be71d666007e382dd556a9714e64d922167209f324807e83864",
        constructor: "b3718ce147943d04f4e3e71fb33a5c5059011513ab6b5ada2c784fd79dbcec7f",
        img_new: "8a2b8e859713fceea641921a56222eb0f17253a73617a7819d8e8bb294d88928",
        img_source: "fe29a8b82bf357114bb57efd5ba0a29a0a0bf7baed12391b39f3239673bb85e5",
        live: "3cd523fbd73b78ce08613e7951760701b428cb3158d2a07d82e92659f773fcbf",
        entry: "52d73f98f0ff0e19f7fc0b28ec6d46af3985e00e1e7178b4367fab59904950d4",
        paint: "dced0c4d01911fd6b0f6f4b7783c1e58b67930a76afd701fc6351086aed65728",
        push_id: "0577f1bd82829e5ae206cdddb8ef5c393283f26f6c8378195feb0c6422691b2c",
        paint_image: "5aa7561257bf0178571138ea45581acc1b58b783f078c9f0c02dd15a68e906b8",
    },
];

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, root: usize, media: usize) -> Option<Prepared> {
    let mut found = std::iter::once(prepare_legacy(scan, root, media))
        .chain(CURRENT.iter().map(|d| prepare_current(scan, root, media, d)))
        .flatten();
    let prepared = found.next()?;
    found.next().is_none().then_some(prepared)
}

fn prepare_legacy(scan: &ReferenceScan<'_, '_>, root: usize, media: usize) -> Option<Prepared> {
    let (viewer, viewer_setter) =
        div_name(scan, root + 0x1367, root + 0x1380, VIEWER, Layout::Legacy, "")?;
    let (child, media_setter) =
        div_name(scan, media + 0x6bb, media + 0x6d4, MEDIA, Layout::Legacy, "")?;
    if viewer_setter != media_setter {
        return None;
    }
    let references = scan.source_code_refs(OVERLAY, 695, 21);
    let [reference] = references.as_slice() else {
        return None;
    };
    let overlay = pinned(
        scan,
        reference.function,
        0x34ed,
        "3835cd5cd511d6784010c080ca773cca0e44840b01ecf310644b1907cef8ff45",
    )?;
    let img = literal(scan, overlay + 0x14ab, b"\x48\x8d\x05", IMG)?;
    let overlay_site = overlay + 0x1508;
    let overlay_target = pinned(
        scan,
        direct(scan, overlay_site)?,
        0x1d9,
        "c93d4ca6878f8943794a3b85e59efc7b37eeb4969742051acba1c6bb4bbf899d",
    )?;
    let live_return = live_return(
        scan,
        overlay,
        "4fa2a44f727bff826ebfaffd2fee5582e175a3466987db7fffccc04334947840",
    )?;
    Some(Prepared {
        overlay_site,
        overlay_target,
        live_return,
        shared: native_paint::image_call(scan)?,
        names: [img, child, viewer],
    })
}

fn prepare_current(
    scan: &ReferenceScan<'_, '_>,
    root: usize,
    media: usize,
    d: &Digests,
) -> Option<Prepared> {
    let (viewer, viewer_setter) =
        div_name(scan, root + 0x1417, root + 0x1432, VIEWER, Layout::Current, d.setter)?;
    let (child, media_setter) =
        div_name(scan, media + 0x9d5, media + 0x9f0, MEDIA, Layout::Current, d.setter)?;
    if viewer_setter != media_setter {
        return None;
    }
    let references = scan.source_code_refs(OVERLAY, 697, 21);
    let [reference] = references.as_slice() else {
        return None;
    };
    let overlay = pinned(
        scan,
        reference.function,
        0x3687,
        d.overlay,
    )?;
    if reference.line.addr != overlay + 0x2fbc {
        return None;
    }
    let img = literal(scan, overlay + 0x14ac, b"\x48\x8d\x05", IMG)?;
    let overlay_site = overlay + 0x1509;
    let overlay_target = pinned_call(
        scan,
        overlay,
        0x1509,
        0x1d2,
        d.into_any,
    )?;
    verify_named_img(scan, overlay_target, d)?;
    // The pinned current Img paint and this constructor share the same
    // inline ImgSource. Both source variants must preserve its identity.
    let constructor = pinned_call(
        scan,
        overlay,
        0x131f,
        0xbc,
        d.constructor,
    )?;
    pinned_call(
        scan,
        constructor,
        0x6b,
        0x94,
        d.img_new,
    )?;
    pinned_call(
        scan,
        constructor,
        0x7f,
        0xe6,
        d.img_source,
    )?;
    let live_return = live_return(
        scan,
        overlay,
        d.live,
    )?;
    Some(Prepared {
        overlay_site,
        overlay_target,
        live_return,
        shared: native_paint::current_image_call(scan)?,
        names: [img, child, viewer],
    })
}

fn verify_named_img(scan: &ReferenceScan<'_, '_>, into_any: usize, d: &Digests) -> Option<()> {
    // The named Img conversion publishes the typed paint entry in its vtable.
    // That entry pushes the Img ID into the Window's two inline stacks.
    let lea = into_any + 0x112;
    let bytes = scan.read(lea, 7)?.strip_prefix(b"\x48\x8d\x05")?;
    let table = (lea + 7).checked_add_signed(i32::from_le_bytes(bytes.try_into().ok()?) as isize)?;
    if scan.read_usize(table + 8)? != 0x5f8 || scan.read_usize(table + 0x10)? != 8 {
        return None;
    }
    let entry = pinned(
        scan,
        scan.read_usize(table + 0x30)?,
        0x5a,
        d.entry,
    )?;
    let paint = pinned_call(
        scan,
        entry,
        0x25,
        0x2c2,
        d.paint,
    )?;
    pinned_call(
        scan,
        paint,
        0xf0,
        0x32,
        d.push_id,
    )?;
    pinned_call(
        scan,
        paint,
        0x12b,
        0x1ae,
        d.paint_image,
    )
    .map(drop)
}

fn live_return(scan: &ReferenceScan<'_, '_>, overlay: usize, digest: &str) -> Option<usize> {
    let callers = scan.code_refs(overlay..overlay + 1);
    let mut live = callers.iter().filter(|reference| {
        reference.line.addr == reference.function + 0x82
            && pinned(scan, reference.function, 0x52e, digest).is_some()
    });
    let live_call = live.next()?.line.addr;
    if live.next().is_some() || direct(scan, live_call)? != overlay {
        return None;
    }
    live_call.checked_add(5)
}

static PROBE: OnceLock<Prepared> = OnceLock::new();
const BUILD_WINDOW: u8 = 1;
const OVERLAY_CALL: u8 = 2;
const OVERLAY_READY: u8 = 4;
const WINDOW_PAINT: u8 = 8;
const SAME_OWNER: u8 = 16;
const NAMED_PATH: u8 = 32;
const VISIBLE: u8 = 64;
static CHECKS: AtomicU8 = AtomicU8::new(0);

// One-time, boolean-only development evidence. No values from the viewer,
// image, coordinates or user identity can be written to this file.
#[cfg(feature = "native-development-hooks")]
pub(super) fn note(flags: u32) {
    use std::sync::atomic::AtomicU32;
    static SEEN: AtomicU32 = AtomicU32::new(0);
    let prior = SEEN.fetch_or(flags, Ordering::Relaxed);
    if flags & !prior != 0
        && super::enabled()
        && let Ok(directory) = embercord_core::data_directory()
    {
        let _ = std::fs::write(
            directory.join("image-zoom-stages.txt"),
            (prior | flags).to_string(),
        );
    }
}

#[cfg(not(feature = "native-development-hooks"))]
pub(super) fn note(_: u32) {}

#[derive(Clone, Copy)]
struct Pending {
    window: usize,
    source: Source,
    // Same-draw scalar identity only. No source or URL is followed.
    identity: Option<[u64; 2]>,
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
enum Source {
    Direct(usize, u64),
    Deferred,
}

// The current layout keeps the discriminant and the source's first
// identity word in the named Img. Require the exact inline name before
// comparing either word. Never follow a source address between callbacks.
fn source_identity(img: usize, name: usize) -> Option<[u64; 2]> {
    if img == 0
        || !img.is_multiple_of(8)
        || !native_paint::is_inline_name(img.checked_add(0x3c8)?, name, IMG.len())
    {
        return None;
    }
    let kind = native_paint::word(img, 0x4f8)?;
    let owner = native_paint::word(img, 0x500)?;
    (kind != u64::MAX && owner != 0).then_some([kind, owner])
}

impl Pending {
    fn exact_raster(&self, painted: impl FnOnce() -> Option<[u64; 2]>) -> bool {
        match self.source {
            // accepts() already checked both halves of a direct image.
            Source::Direct(..) => true,
            Source::Deferred => self.identity.is_some_and(|id| Some(id) == painted()),
        }
    }

    fn accepts(self, window: usize, owner: usize, image: u64) -> bool {
        self.window == window
            && match self.source {
                Source::Direct(expected, id) => (expected, id) == (owner, image),
                Source::Deferred => owner != 0 && owner.is_multiple_of(8),
            }
    }
}

thread_local! {
    // Addresses are identity scalars only. Each observer borrows its own
    // native arguments and never follows a pointer from a previous call.
    static WINDOW: Cell<Option<usize>> = const { Cell::new(None) };
    static PENDING: Cell<Option<Pending>> = const { Cell::new(None) };
}

pub(super) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let error = "official image viewer paint observation refused";
    let Prepared {
        overlay_site,
        overlay_target,
        shared,
        ..
    } = prepared;
    if image
        .read(overlay_site, 5)
        .and_then(|bytes| x86::call_target(image, bytes, overlay_site))
        != Some((5, overlay_target))
    {
        return Err(error.into());
    }
    PROBE.set(prepared).map_err(|_| error)?;
    // SAFETY: this signed conversion borrows the active overlay's stack and
    // leaves native ownership of the image and the element unchanged.
    let entry = unsafe { native_call_observer::configure(13, overlay_target, observe_overlay) }?;
    if unsafe { image.hook_call(overlay_site, &[], entry) }.map_err(|_| error)? != overlay_target {
        return Err(error.into());
    }
    native_paint::observe_image(
        image,
        shared,
        native_paint::ImageConsumer::Viewer,
        observe_paint,
    )
}

pub(super) fn active() -> bool {
    PROBE.get().is_some()
        && (CHECKS.load(Ordering::Relaxed) & VISIBLE == 0 || super::pointer::active())
}

pub(super) fn layout() -> Option<Layout> {
    Some(PROBE.get()?.shared.layout)
}

pub(super) fn clear_draw_witness() {
    WINDOW.set(None);
    PENDING.set(None);
}

// The complete 101989 layout and media functions are pinned at preflight.
// The layout frame starts at the return slot + 8. Its RBP is another 0x80
// bytes up. The copied item starts at RBP - 0x38. Compare the very bytes
// used by layout to the selected item before using its media rectangle.
const LAYOUT_BASE: usize = 0xf00 + 8 + 0x80;

fn linked_layout_matches(stack: usize, presentation: u8, kind: u8) -> bool {
    presentation > 1
        && kind >= 3
        && native_paint::read::<2>(stack, LAYOUT_BASE + 0x2b9) == Some([presentation, kind])
        && native_paint::read::<2>(stack, 8 + 0x80 - 0x38 + 0x2f1) == Some([presentation, kind])
}

pub(super) fn linked_rect(stack: usize) -> Option<super::press::Bounds> {
    // At +0x6ba the second layout stores x, y, width and height in the
    // argument passed through the capability to the selected renderer.
    super::press::Bounds::read(stack, LAYOUT_BASE + 0x3a0)
}

#[test]
fn linked_layout_checks_both_selected_item_copies_and_the_render_argument() {
    let mut stack = [0u8; 0x1400];
    let address = stack.as_ptr() as usize;
    stack[0x1241..0x1243].copy_from_slice(&[2, 3]);
    assert!(!linked_layout_matches(address, 2, 3));
    stack[0x341..0x343].copy_from_slice(&[2, 3]);
    assert!(linked_layout_matches(address, 2, 3));
    assert!(!linked_layout_matches(address, 3, 3));
    assert!(!linked_layout_matches(address, 2, 4));
    assert!(linked_rect(address).is_none());
    for (i, v) in [320f32, 40., 640., 640.].into_iter().enumerate() {
        let start = 0x1328 + i * 4;
        stack[start..start + 4].copy_from_slice(&v.to_le_bytes());
    }
    std::hint::black_box(&stack);
    let bounds = linked_rect(address).unwrap();
    assert_eq!(bounds.origin, [320., 40.]);
    assert_eq!(bounds.size, [640., 640.]);
}

pub(super) fn building(args: &Arguments, key_offset: usize, first_viewer_branch: bool) {
    PENDING.set(None);
    let window = super::viewer_window(args).filter(|window| *window != 0);
    let current = super::current_viewer();
    // matches_viewer already proved one of the two calls to the same
    // image capability. A linked fitted image can use the second call.
    // Keep the older layout on its original route only.
    let still = if current || first_viewer_branch {
        super::selected_image(super::viewer_borrow(args, current), current).and_then(|image| {
            if image.linked() == first_viewer_branch {
                return Err("The viewer changed image layout.");
            }
            if image.linked() && !linked_layout_matches(args.rsp, image.presentation, image.kind) {
                return Err("The viewer changed the displayed media item.");
            }
            Ok(image)
        })
    } else {
        Err("Return the viewer to fit size to use the lens.")
    };
    WINDOW.set(window.filter(|_| still.is_ok()));
    super::pointer::selected(window, still, args, key_offset, !first_viewer_branch);
}

pub(super) fn build_checks() -> u8 {
    if WINDOW.get().is_some() {
        BUILD_WINDOW
    } else {
        0
    }
}

fn mark(checks: u8) {
    let previous = CHECKS.load(Ordering::Relaxed);
    let combined = previous | checks;
    if combined != previous && super::record(combined, combined & VISIBLE != 0) {
        CHECKS.store(combined, Ordering::Relaxed);
    }
}

unsafe fn observe_overlay(args: &Arguments) {
    let (Some(probe), Some(window)) = (PROBE.get(), WINDOW.get()) else {
        return;
    };
    let (parent, window_arg, output, input) = match probe.shared.layout {
        Layout::Legacy => (0x1be0, 0x1c20, 0x19b8, 0x1158),
        // The current overlay allocates 0x1d68 after eight register saves.
        // Its caller saves Window in the eighth argument slot.
        // The named conversion receives the copy at RBP + 0x12d0.
        // Only the unnamed branch receives the original at RBP - 0x38.
        Layout::Current => (0x1db0, 0x1df0, 0xcc8, 0x88 + 0x12d0),
    };
    if !active()
        || !super::enabled()
        || super::word(args.rsp, 0) != Some(probe.overlay_site + 5)
        || super::word(args.rsp, parent) != Some(probe.live_return)
        || args.rsp.checked_add(output) != Some(args.rcx)
        || args.rsp.checked_add(input) != Some(args.rdx)
        || super::word(args.rsp, window_arg) != Some(window)
    {
        return;
    }
    mark(BUILD_WINDOW | OVERLAY_CALL);
    #[cfg(feature = "native-development-hooks")]
    if matches!(probe.shared.layout, Layout::Current) {
        let stack = args.rsp;
        let owner = super::word(stack, 0x1c50);
        note(
            1 | ((native_paint::read::<1>(stack, 0x1ca0) == Some([2])) as u32) << 1
                | ((super::word(stack, 0x18d8) == Some(3)) as u32) << 2
                | (native_paint::read::<1>(stack, 0x1bdc).is_some_and(|b| b[0] <= 1) as u32) << 3
                | (owner.is_some_and(|o| o != 0 && o.is_multiple_of(8)) as u32) << 4
                | ((owner == super::word(stack, 0x18e0)) as u32) << 5,
        );
    }
    let layout = probe.shared.layout;
    // The pinned converter copies the named Img, including its inline ID.
    // A direct Render must match its original Arc. The other branch supplies
    // an unresolved source and cannot identify the decoded image until paint.
    let source = if let Some(owner) = overlay_owner(layout, args.rsp) {
        layout.image_id(owner).map(|id| Source::Direct(owner, id))
    } else if layout == Layout::Current
        && deferred_source(args.rsp)
        && args
            .rdx
            .checked_add(0x3c8)
            .is_some_and(|id| native_paint::is_inline_name(id, probe.names[0], IMG.len()))
    {
        Some(Source::Deferred)
    } else {
        None
    };
    let Some(source) = source else {
        super::pointer::reject_paint(window);
        return;
    };
    let identity = (layout == Layout::Current
        && source == Source::Deferred
        && super::pointer::drawing_nearest())
    .then(|| source_identity(args.rdx, probe.names[0]))
    .flatten();
    if PENDING
        .replace(Some(Pending {
            window,
            source,
            identity,
        }))
        .is_some()
    {
        super::pointer::reject_paint(window);
        return;
    }
    match source {
        Source::Direct(owner, image) => {
            super::pointer::ready(window, owner, image);
            mark(OVERLAY_READY);
        }
        Source::Deferred => {
            note(1 << 18);
            super::pointer::deferred(window);
        }
    }
}

// Both the fallback and lazily created source pass through +0x131f.
// Never downgrade a mismatched direct Render into a deferred match.
fn deferred_source(stack: usize) -> bool {
    native_paint::read::<1>(stack, 0x1ca0).is_some_and(|tag| tag != [2])
        && native_paint::read::<1>(stack, 0x1bdc).is_some_and(|b| b[0] <= 1)
        && super::word(stack, 0x18d8).is_some_and(|tag| tag != 3 && tag != usize::MAX)
}

#[test]
fn deferred_images_require_the_same_window_and_cannot_replace_a_direct_source() {
    let mut stack = [0usize; 0x1d00 / 8];
    let base = stack.as_ptr() as usize;
    stack[0x18d8 / 8] = 1;
    assert!(deferred_source(base));
    stack[0x1ca0 / 8] = 2;
    assert!(!deferred_source(base));
    stack[0x1ca0 / 8] = 1;
    for tag in [3, usize::MAX] {
        stack[0x18d8 / 8] = tag;
        assert!(!deferred_source(base));
    }
    std::hint::black_box(&stack);
    let waiting = Pending {
        window: 4,
        source: Source::Deferred,
        identity: None,
    };
    assert!(!waiting.exact_raster(|| panic!()));
    let matched = Pending {
        identity: Some([1, 123]),
        ..waiting
    };
    assert!(!matched.exact_raster(|| Some([1, 124])));
    assert!(matched.exact_raster(|| Some([1, 123])));
    assert!(waiting.accepts(4, 8, 1));
    assert!(!waiting.accepts(3, 8, 1));
    assert!(!waiting.accepts(4, 0, 1));
    let known = Pending {
        window: 4,
        source: Source::Direct(8, 1),
        identity: None,
    };
    assert!(known.exact_raster(|| panic!()));
    assert!(known.accepts(4, 8, 1));
    assert!(!known.accepts(4, 16, 1));
    assert!(!known.accepts(4, 8, 2));
}

fn overlay_owner(layout: Layout, stack: usize) -> Option<usize> {
    let (original, copy) = match layout {
        Layout::Legacy => {
            if super::word(stack, 0x1978)? != usize::MAX
                || native_paint::read::<1>(stack, 0x1ad4)? != [0]
            {
                return None;
            }
            (0x1a40, 0x1a70)
        }
        Layout::Current => {
            // The ready branch at +0x117b copies its Arc into ImgSource::Render
            // before considering any fallback. +0x1b78 is only inspected by
            // the other branch. +0x1bdc controls an optional aspect ratio:
            // both choices copy the same source into the named image.
            if native_paint::read::<1>(stack, 0x1ca0)? != [2]
                || super::word(stack, 0x18d8)? != 3
                || native_paint::read::<1>(stack, 0x1bdc)?[0] > 1
            {
                return None;
            }
            (0x1c50, 0x18e0)
        }
    };
    let owner = super::word(stack, original)?;
    (owner != 0 && owner.is_multiple_of(8) && super::word(stack, copy)? == owner).then_some(owner)
}

#[test]
fn ready_image_keeps_its_owner_with_a_size_and_unused_fallback() {
    let mut stack = [0usize; 0x1d00 / 8];
    let base = stack.as_ptr() as usize;
    stack[0x1ca0 / 8] = 2;
    stack[0x18d8 / 8] = 3;
    stack[0x1c50 / 8] = 0x280;
    stack[0x18e0 / 8] = 0x280;
    stack[0x1b78 / 8] = 1;
    for aspect in [0, 1] {
        stack[0x1bd8 / 8] = aspect << 32;
        assert_eq!(overlay_owner(Layout::Current, base), Some(0x280));
    }
    for offset in [0x1ca0, 0x18d8, 0x1c50, 0x18e0] {
        stack[offset / 8] ^= 8;
        assert_eq!(overlay_owner(Layout::Current, base), None);
        stack[offset / 8] ^= 8;
    }
    stack[0x1bd8 / 8] = 2usize << 32;
    assert_eq!(overlay_owner(Layout::Current, base), None);
}

fn named_path(probe: &Prepared, window: usize, require_img: bool) -> Option<()> {
    let layout = probe.shared.layout;
    let mut names = probe
        .names
        .into_iter()
        .zip([IMG.len(), MEDIA.len(), VIEWER.len()])
        .skip(usize::from(!require_img))
        .peekable();
    for index in (0..layout.element_depth(window)?).rev() {
        let element = layout.element_at(window, index)?;
        let Some(&(text, len)) = names.peek() else {
            return Some(());
        };
        if native_paint::is_inline_name(element, text, len) {
            names.next();
        }
    }
    names.peek().is_none().then_some(())
}

unsafe fn observe_paint(args: &Arguments) {
    let Some(probe) = PROBE.get() else {
        return;
    };
    if !active() || !super::enabled() {
        return;
    }
    let window = args.rcx;
    let selected = WINDOW.get() == Some(window);
    let drawing = super::pointer::tracking_draw(window, selected);
    if !selected && !drawing {
        return;
    }
    if selected {
        mark(BUILD_WINDOW | WINDOW_PAINT);
    }

    #[cfg(feature = "native-development-hooks")]
    if selected {
        let layout = probe.shared.layout;
        let mut flags = 0;
        if let Some(depth) = layout.element_depth(window) {
            flags |= 1 << 6;
            for index in 0..depth {
                if let Some(el) = layout.element_at(window, index) {
                    for (n, (name, len)) in probe
                        .names
                        .into_iter()
                        .zip([IMG.len(), MEDIA.len(), VIEWER.len()])
                        .enumerate()
                    {
                        flags |= (native_paint::is_inline_name(el, name, len) as u32) << (7 + n);
                    }
                }
            }
        }
        if let Some(frame) = native_paint::ready_image(args) {
            flags |= (1 << 10) | ((frame.is_single_frame() as u32) << 11);
        }
        note(flags);
    }
    let named = named_path(probe, window, true).is_some();
    // A provider can paint a moving Img below media-viewer-media without
    // building the loading overlay. Never let a different child take a
    // pending named source or register a static preview for this route.
    if !named
        && (probe.shared.layout != Layout::Current
            || !drawing
            || PENDING.get().is_some()
            || named_path(probe, window, false).is_none()
            || !native_paint::ready_image(args)
                .is_some_and(|frame| frame.valid_viewer_frame() && !frame.is_single_frame()))
    {
        return;
    }

    note(1 << 12);
    // Never consume a deferred source on another image painted in this
    // window. The three ordered names and selected viewer precede the join.
    let pending = selected.then(|| PENDING.take()).flatten();
    if let Some(frame) = native_paint::ready_image(args)
        && frame.valid_viewer_frame()
        && let Some(image) = probe.shared.layout.image_id(frame.owner)
        && match pending {
            Some(pending) => pending.accepts(window, frame.owner, image),
            None => {
                drawing
                    && !frame.is_single_frame()
                    && super::pointer::animation_repaint(window, frame.owner, image, selected)
            }
        }
    {
        if pending.is_some_and(|pending| pending.source == Source::Deferred) {
            super::pointer::ready(window, frame.owner, image);
        }
        mark(OVERLAY_READY | SAME_OWNER | NAMED_PATH);
        if let Some(region) = probe
            .shared
            .layout
            .visible_region(window, args.rdx, args.r8)
        {
            mark(VISIBLE);
            if !drawing {
                WINDOW.set(None);
                return;
            }
            let animation_index = (!frame.is_single_frame()).then_some(frame.index);
            super::pointer::painted(
                window,
                region,
                args.rdx,
                args.r8,
                frame.owner,
                image,
                animation_index,
            );
            // The pinned current Img caller keeps its element in RDI through
            // Window::paint_image. The ready raster is borrowed only here.
            if probe.shared.layout == Layout::Current
                && super::pointer::drawing_nearest()
                && crate::native_ready_image::available()
                && animation_index.is_none()
                && pending
                    .is_some_and(|p| p.exact_raster(|| source_identity(args.rdi, probe.names[0])))
            {
                // SAFETY: the named source, current presentation and borrowed
                // Arc are joined above. Also recheck the admitted prior frame.
                unsafe { super::pointer::sample_nearest(window, &frame, image) };
            }
            return;
        }
    }

    // Seeing this element paint rules out a purely cached draw. An unjoined,
    // replaced or clipped-out image cannot borrow the previous image's frame.
    if drawing {
        super::pointer::reject_paint(window);
    }
}
