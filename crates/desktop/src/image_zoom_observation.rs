//! Selected media, paint and pointer ownership in the official viewer.
mod composed;
pub(crate) use composed::wheel_target;
mod continuity;
mod paint;
mod pointer;
mod press;
mod raster;
mod viewport;

use serde::{Deserialize, Serialize};
use crate::{
    native_call_observer::{self, Arguments},
    native_paint,
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use phoenix_hook::{image::Image, x86};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};

const VIEW: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-media-viewer/src\\view.rs";
const MEDIA: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-media-viewer/src\\viewer\\view.rs";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    site: usize,
    target: usize,
    capability_return: usize,
    viewer_returns: [usize; 2],
    typed_return: usize,
    root: usize,
    layout_returns: Option<[usize; 2]>,
    paint: Option<paint::Prepared>,
    pointer: Option<pointer::Prepared>,
    media: usize,
    render_adapter: usize,
}

fn pinned(scan: &ReferenceScan<'_, '_>, start: usize, len: usize, digest: &str) -> Option<usize> {
    (scan.function_bounds(start) == Some((start, start.checked_add(len)?))
        && sha256(scan.read(start, len)?) == digest)
        .then_some(start)
}

fn direct(scan: &ReferenceScan<'_, '_>, site: usize) -> Option<usize> {
    let bytes = scan.read(site, 5)?;
    let (len, target) = x86::call_target(scan, bytes, site)?;
    (bytes[0] == 0xe8 && len == 5 && scan.is_code(target)).then_some(target)
}

/// Body digests of the current viewer route. 2.0.102170 moved this code
/// without changing any length or call offset; only bodies holding relocated
/// references differ. One build's set is used for the whole route.
struct Digests {
    root: &'static str,
    adapter: &'static str,
    layout: &'static str,
    direct_adapter: &'static str,
    capability: &'static str,
    lookup: &'static str,
    lookup_body: &'static str,
    selected: &'static str,
}

const CURRENT: [Digests; 2] = [
    // Official Phoenix 2.0.101989.
    Digests {
        root: "eaabe238a3042e0eb5f59ead5ecfa980dd0dfcbf59494abcb07b6e8029696bf0",
        adapter: "2bfa09ec74aea61572e2898fd5462299aedbe50ff016dee07494b6cc3ee02301",
        layout: "194865f24472f4e6d0618cc550184ac22b33b1b989369e73a18a446ade4d6ba9",
        direct_adapter: "024c98f0f2096e846e85184fc9a8ba37024e93d4d4da76cd310f48623d85a98f",
        capability: "55570b5131eb36682c5cc59074f59b4d2f676b3b9038884bee814eb99b10ddc2",
        lookup: "664a5bd66fad9fd019d1c9d3e97a0f19b32754b62ddb7b716f8bb52fd8926657",
        lookup_body: "43c5ace82ccddc7daa488007ee6b4622b66d5afc98fed05f26b071b9ebef2d46",
        selected: "75d65d42f05578d79df4bc2f9dc23a41cc4769a7b6628b71a154e272cbb1e4ec",
    },
    // Official Phoenix 2.0.102170.
    Digests {
        root: "3c8b915bfe21f686904bbf15724f7e2be54adda3c38136e697ecf3fab01ca423",
        adapter: "dc6eb5c95098c97dde4a7fd77b589d606d5715e1ebd9eff656e918d80de97986",
        layout: "c94106eaa52e2d2933e05eb373904acfad5791481660e1eac953929ecf1df93d",
        direct_adapter: "f20e51305952cdf40c2c9f50c17bda276db7f93f5222040af74cc02cca08d27c",
        capability: "2d05c600fb9d1348da1a89fef7d244200d011cd5d6e1e90e2d85371e44bf1c09",
        lookup: "664a5bd66fad9fd019d1c9d3e97a0f19b32754b62ddb7b716f8bb52fd8926657",
        lookup_body: "7294fa2958e01fb5f524ba41e4abdcffca6ce943272ef120fa5ed79ffe90bb88",
        selected: "f7518c0306e3f472c7e8cf29e2df9f971eb812ce5ccf420e84c1c9d9d6b8224d",
    },
];

fn locate_current(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let mut found = CURRENT.iter().filter_map(|d| locate_current_build(scan, d));
    let prepared = found.next()?;
    found.next().is_none().then_some(prepared)
}

fn locate_current_build(scan: &ReferenceScan<'_, '_>, d: &Digests) -> Option<Prepared> {
    use crate::native_layout_read::pinned_call;
    let roots = scan.source_code_refs(VIEW, 1203, 9);
    let [anchor] = roots.as_slice() else {
        return None;
    };
    let root = pinned(
        scan,
        anchor.function,
        0x202b,
        d.root,
    )?;
    let callers = scan.code_refs(root..root + 1);
    let [typed] = callers.as_slice() else {
        return None;
    };
    let adapter = pinned(
        scan,
        typed.function,
        0x104,
        d.adapter,
    )?;
    if anchor.line.addr != root + 0x13b5
        || typed.line.addr != adapter + 0x90
        || direct(scan, adapter + 0x90)? != root
    {
        return None;
    }
    let layout = pinned_call(
        scan,
        root,
        0x8f5,
        0x929,
        d.layout,
    )?;
    // GPUI can redraw the media subtree without rebuilding the viewer root.
    // The second typed adapter owns its own context and has a shorter stack.
    let callers = scan.code_refs(layout..layout + 1);
    let [first, second] = callers.as_slice() else {
        return None;
    };
    let other = if first.line.addr == root + 0x8f5 {
        second
    } else if second.line.addr == root + 0x8f5 {
        first
    } else {
        return None;
    };
    let direct_adapter = pinned(
        scan,
        other.function,
        0x104,
        d.direct_adapter,
    )?;
    let viewer_type = |at: usize| {
        let cmp = scan.read(at, 8)?.strip_prefix(b"\x66\x0f\x74\x05")?;
        (at + 8).checked_add_signed(i32::from_le_bytes(cmp.try_into().ok()?) as isize)
    };
    if other.line.addr != direct_adapter + 0x9a
        || direct(scan, other.line.addr)? != layout
        || direct(scan, direct_adapter + 0x7f)? != direct(scan, adapter + 0x79)?
        || viewer_type(direct_adapter + 0x5d)? != viewer_type(adapter + 0x57)?
    {
        return None;
    }
    let capability = pinned_call(
        scan,
        layout,
        0x5f2,
        0xd9,
        d.capability,
    )?;
    if direct(scan, layout + 0x70e)? != capability {
        return None;
    }
    let lookup = pinned_call(
        scan,
        capability,
        0x3f,
        0x30,
        d.lookup,
    )?;
    pinned_call(
        scan,
        lookup,
        0x1b,
        0x79,
        d.lookup_body,
    )?;
    let source = crate::selected_image_viewer::locate(scan)?;
    if source.selection_offset != 0x4f8 || !source.omitted_motion {
        return None;
    }
    let media = scan.function_containing(source.site)?;
    // The fitted branch calls the selected-item getter before resolving its
    // image. Observe that borrow, leaving the URL resolver to FixImagesQuality.
    let site = media + 0x279;
    let target = pinned_call(
        scan,
        media,
        0x279,
        0x45,
        d.selected,
    )?;
    (source.site == media + 0x2cd
        && direct(scan, media + 0x105)? == target
        && scan.read(site - 3, 3)? == b"\x48\x89\xf9")
        .then_some(Prepared {
            site,
            target,
            root,
            capability_return: capability + 0xa3,
            viewer_returns: [layout + 0x5f7, layout + 0x713],
            layout_returns: Some([root + 0x8fa, direct_adapter + 0x9f]),
            typed_return: adapter + 0x95,
            paint: None,
            pointer: None,
            media,
            render_adapter: adapter,
        })
}

fn locate_previous(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let roots = scan.source_code_refs(VIEW, 1262, 9);
    let [root] = roots.as_slice() else {
        return None;
    };
    let root = pinned(
        scan,
        root.function,
        0x1dbb,
        "82ebcb59160249f8b80ad52dd6a7d5e1539d92ac4c295d162b00576a2d0142d3",
    )?;
    let callers = scan.code_refs(root..root + 1);
    let [typed] = callers.as_slice() else {
        return None;
    };
    let adapter = pinned(
        scan,
        typed.function,
        0xf3,
        "743abac6834710726d128d8940a9f11c984482c4e96f5f20202ed30be10d50da",
    )?;
    let typed_call = adapter + 0x89;
    if typed.line.addr != typed_call || direct(scan, typed_call)? != root {
        return None;
    }

    let first = root + 0x94a;
    let second = root + 0x9cb;
    let capability = pinned(
        scan,
        direct(scan, first)?,
        0xd4,
        "d1a46e45413d19e82d90bcf488a96663b74f6bd18d32e6c191a314798b4da3ab",
    )?;
    if direct(scan, second)? != capability {
        return None;
    }
    let lookup = pinned(
        scan,
        direct(scan, capability + 0x3f)?,
        0x30,
        "4e019476881e68c026e1c1f653711427167725ffb393c27528e00ea11890405c",
    )?;
    pinned(
        scan,
        direct(scan, lookup + 0x1b)?,
        0x75,
        "933a6851e03fb2dacd752e0cd843934d31e770371c1d9607a3629a922a31b6cf",
    )?;

    let media = scan.source_code_refs(MEDIA, 1405, 17);
    let [media] = media.as_slice() else {
        return None;
    };
    let media = pinned(
        scan,
        media.function,
        0x1340,
        "4e49163999aa255b205e5108b6d72d154f8aa63f7a06bfe7dd7a628b232a57f1",
    )?;
    pinned(
        scan,
        direct(scan, media + 0xfd)?,
        0x3b,
        "899c483e5c17e986e68424044705f5c80f4cbf0c192bf7b939cab1dc01dd58eb",
    )?;
    let site = media + 0x25a;
    let target = pinned(
        scan,
        direct(scan, site)?,
        0xe1,
        "7febff320c4d2aa27ddb85246f0fdfdb96e8c9a2f914fd1b764c892ee4b89001",
    )?;
    Some(Prepared {
        site,
        target,
        capability_return: capability + 0xa3,
        viewer_returns: [first + 5, second + 5],
        typed_return: typed_call + 5,
        layout_returns: None,
        root,
        paint: None,
        pointer: None,
        media,
        render_adapter: adapter,
    })
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn prepare_normal(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    let mut prepared = locate_current(scan).ok_or("ImageZoom viewer unavailable")?;
    prepared.paint = Some(
        paint::prepare(scan, prepared.root, prepared.media)
            .ok_or("ImageZoom image paint unavailable")?,
    );
    prepared.pointer = Some(pointer::prepare(
        scan,
        prepared.render_adapter,
        prepared.media,
    )?);
    Ok(prepared)
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn attached() -> bool {
    PROBE.get().is_some()
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn viewer_status() -> Option<&'static str> {
    pointer::viewer_status()
}

fn enabled() -> bool {
    #[cfg(feature = "native-development-hooks")]
    {
        crate::command_runtime::no_send_guard_status().0
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        crate::config::active_profile("ImageZoom").is_some()
    }
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Option<Prepared>, String> {
    if !std::env::var_os("EMBERCORD_OFFICIAL_IMAGE_VIEWER_PROBE").is_some_and(|value| value == "1")
    {
        return Ok(None);
    }
    if !crate::settings_official::no_send_trial_requested() {
        return Err("official image viewer probe requires a no-send trial".into());
    }
    let mut prepared = match (locate_current(scan), locate_previous(scan)) {
        (Some(route), None) | (None, Some(route)) => route,
        _ => return Err("official image viewer route changed".into()),
    };
    if paint::requested() {
        prepared.paint = Some(
            paint::prepare(scan, prepared.root, prepared.media)
                .ok_or("official image viewer paint route changed")?,
        );
    }
    if pointer::requested() {
        if prepared.paint.is_none() {
            return Err(
                "official viewer pointer observation requires the ready paint probe".into(),
            );
        }
        prepared.pointer = Some(pointer::prepare(
            scan,
            prepared.render_adapter,
            prepared.media,
        )?);
    }
    Ok(Some(prepared))
}

static PROBE: OnceLock<Prepared> = OnceLock::new();
static RECORDED: AtomicBool = AtomicBool::new(false);

pub(crate) fn attach(image: &Image<'static>, mut prepared: Prepared) -> Result<(), String> {
    let error = "official image viewer observation refused";
    let Prepared { site, target, .. } = prepared;
    if image
        .read(site, 5)
        .and_then(|bytes| x86::call_target(image, bytes, site))
        != Some((5, target))
    {
        return Err(error.into());
    }
    if let Some(paint) = prepared.paint.take() {
        paint::attach(image, paint)?;
    }
    if let Some(pointer) = prepared.pointer.take() {
        pointer::attach(image, pointer)?;
    }
    PROBE.set(prepared).map_err(|_| error)?;
    // SAFETY: the signed leaf call and complete borrow chain were verified in
    // preflight. The bridge preserves native arguments and forwards unchanged.
    let observer = unsafe { native_call_observer::configure(12, target, observe) }?;
    if unsafe { image.hook_call(site, &[], observer) }.map_err(|_| error)? != target {
        return Err(error.into());
    }
    Ok(())
}

pub(crate) fn begin_draw(window: usize, outer: bool) {
    paint::clear_draw_witness();
    #[cfg(feature = "native-development-hooks")]
    if outer && PROBE.get().is_some() && enabled() {
        note_admission(Admission::AwaitingViewer);
    }
    pointer::begin_draw(window, outer);
}

pub(crate) fn end_draw(window: usize) {
    paint::clear_draw_witness();
    pointer::end_draw(window);
}

fn word(base: usize, offset: usize) -> Option<usize> {
    let address = base.checked_add(offset)?;
    address.checked_add(8)?;
    Some(usize::from_le_bytes(
        x86::read_memory(address, 8)?.try_into().ok()?,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Still {
    presentation: u8,
    kind: u8,
    // The provider decides where an image comes from. It need not be
    // eligible for a quality override to display a verified fitted frame.
    provider: (u8, u32),
    paired: bool,
    selection: usize,
    count: usize,
    items: usize,
}

impl Still {
    fn linked(self) -> bool {
        self.presentation > 1
    }
}

fn current_viewer() -> bool {
    PROBE.get().is_some_and(|p| p.layout_returns.is_some())
}

fn viewer_window(args: &Arguments) -> Option<usize> {
    word(args.rsp, if current_viewer() { 0xe18 } else { 0xde8 })
}

fn unobscured_still(viewer: usize) -> Option<Still> {
    unobscured_item(viewer, current_viewer())
}

fn unobscured_item(viewer: usize, current: bool) -> Option<Still> {
    selected_image(viewer, current).ok()
}

fn selected_image(viewer: usize, current: bool) -> Result<Still, &'static str> {
    const INACTIVE: &str = "The viewer no longer has a current image.";
    let selection = word(viewer, if current { 0x4f8 } else { 0x4a8 }).ok_or(INACTIVE)?;
    let count = word(viewer, 0x220).ok_or(INACTIVE)?;
    let items = word(viewer, 0x218).ok_or(INACTIVE)?;
    if selection >= count || items == 0 || !items.is_multiple_of(8) {
        return Err(INACTIVE);
    }
    let item = items
        .checked_add(selection.checked_mul(0x2f8).ok_or(INACTIVE)?)
        .ok_or(INACTIVE)?;
    // These are the media kind and presentation tests, independent of
    // the provider's choice of original, alternate or paired source.
    let [kind] = native_paint::read::<1>(item, 0x2f2).ok_or(INACTIVE)?;
    if kind < 3 {
        return Err("The viewer is playing media outside the image surface.");
    }
    // The pinned layout at +0x500 dispatches on the copied byte. Zero
    // calls +0x5f2, one takes a different path, and the remaining values
    // call +0x70e. Keep the exact discriminant across press and release.
    let [presentation] = native_paint::read::<1>(item, 0x2f1).ok_or(INACTIVE)?;
    if presentation == 1 || (!current && presentation != 0) {
        return Err("This image has an unsupported presentation mode.");
    }
    let mut image = Still {
        presentation,
        kind,
        provider: (0, 0),
        paired: false,
        selection,
        count,
        items,
    };
    if current {
        // The native image resolver also accepts providers 2 and 4.
        // Never follow a source pointer. Compare only the route through
        // press and release. A linked surface never supplies raw pixels.
        let route = match word(viewer, 0x398).ok_or(INACTIVE)? {
            0x8000_0000_0000_0002 => 2,
            0x8000_0000_0000_0004 => 4,
            _ => 0,
        };
        let tag = u32::from_le_bytes(native_paint::read(item, 0x10).ok_or(INACTIVE)?);
        if tag > 4 {
            return Err("The image source type is unsupported.");
        }
        image.provider = (route, tag);
        image.paired = match native_paint::read::<1>(item, 0x2e8).ok_or(INACTIVE)? {
            [0] => false,
            [1] => true,
            _ => return Err("The image has an unsupported motion source."),
        };
    }
    Ok(image)
}

// Development-only labels. Never persist addresses, image data, keys or source text.
// Keep this separate from the positive paint receipt so a failure cannot admit input.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Admission {
    AwaitingViewer,
    ImageCall,
    Capability,
    LayoutBranch,
    LayoutOwner,
    TypedViewer,
    Context,
    Window,
    ViewerBorrow,
    Selection,
    Items,
    Matched,
}

#[cfg(not(feature = "native-development-hooks"))]
fn note_admission(_: Admission) {}

#[cfg(feature = "native-development-hooks")]
fn note_admission(stage: Admission) {
    use std::sync::atomic::AtomicU8;
    static LAST: AtomicU8 = AtomicU8::new(u8::MAX);
    let next = stage as u8;
    if LAST.load(Ordering::Relaxed) == next
        || (stage == Admission::AwaitingViewer && LAST.load(Ordering::Relaxed) != u8::MAX)
    {
        return;
    }
    if let Ok(directory) = embercord_core::data_directory()
        && let Ok(data) = serde_json::to_vec(&serde_json::json!({"stage": stage}))
        && std::fs::write(directory.join("image-zoom-admission.json"), data).is_ok()
    {
        LAST.store(next, Ordering::Relaxed);
    }
}

// Return the verified viewer key slot for exactly this render activation.
fn matches_viewer(probe: &Prepared, args: &Arguments) -> Result<usize, Admission> {
    // Each hop includes the return slot. On 101989 the prologues
    // reserve de0, 120, 620 and 11d0 bytes respectively. Check the
    // enclosing frames before using the borrowed context or viewer.
    let current = probe.layout_returns.is_some();
    let (cap, branch) = if current {
        (0xde0, 0xf00)
    } else {
        (0xdb0, 0xed0)
    };
    if word(args.rsp, 0) != Some(probe.site + 5) {
        return Err(Admission::ImageCall);
    }
    if word(args.rsp, cap) != Some(probe.capability_return) {
        return Err(Admission::Capability);
    }
    if !word(args.rsp, branch).is_some_and(|at| probe.viewer_returns.contains(&at)) {
        return Err(Admission::LayoutBranch);
    }
    let key = if let Some([root, direct]) = probe.layout_returns {
        // Both adapters borrow the same Viewer type and pass the same Window.
        // Never consult a viewer-root frame during the shorter subtree render.
        let offset = match word(args.rsp, 0x1520) {
            Some(at) if at == root => {
                if word(args.rsp, 0x26f0) != Some(probe.typed_return) {
                    return Err(Admission::TypedViewer);
                }
                0x27a0
            }
            Some(at) if at == direct => 0x1558,
            _ => return Err(Admission::LayoutOwner),
        };
        let context = args.rsp.checked_add(offset).ok_or(Admission::Context)?;
        if word(args.rsp, 0xe20) != Some(context) {
            return Err(Admission::Context);
        }
        let window = word(args.rsp, 0xe18).ok_or(Admission::Window)?;
        if window == 0 || Some(window) != word(args.rsp, 0x1420) {
            return Err(Admission::Window);
        }
        offset + 8
    } else {
        if word(args.rsp, 0x1900) != Some(probe.typed_return) {
            return Err(Admission::TypedViewer);
        }
        0x19b8
    };
    let viewer = viewer_borrow(args, current);
    if viewer == 0 || !viewer.is_multiple_of(8) {
        return Err(Admission::ViewerBorrow);
    }
    let selection =
        word(viewer, if current { 0x4f8 } else { 0x4a8 }).ok_or(Admission::Selection)?;
    let count = word(viewer, 0x220).ok_or(Admission::Selection)?;
    if selection >= count {
        return Err(Admission::Selection);
    }
    let items = word(viewer, 0x218).ok_or(Admission::Items)?;
    if items == 0 || !items.is_multiple_of(8) {
        return Err(Admission::Items);
    }
    Ok(key)
}

fn viewer_borrow(args: &Arguments, current: bool) -> usize {
    if current { args.rcx } else { args.rdx }
}

unsafe fn observe(args: &Arguments) {
    let Some(probe) = PROBE.get() else {
        return;
    };
    let paint = paint::active();
    if (RECORDED.load(Ordering::Relaxed) && !paint) || !enabled() {
        return;
    }
    let key_offset = match matches_viewer(probe, args) {
        Ok(offset) => offset,
        Err(stage) => {
            note_admission(stage);
            return;
        }
    };
    note_admission(Admission::Matched);
    if paint {
        paint::building(
            args,
            key_offset,
            word(args.rsp, if current_viewer() { 0xf00 } else { 0xed0 })
                == Some(probe.viewer_returns[0]),
        );
    }
    if RECORDED.swap(true, Ordering::Relaxed) {
        return;
    }
    if !record(paint::build_checks(), false) {
        RECORDED.store(false, Ordering::Relaxed);
    }
}

#[cfg(not(feature = "native-development-hooks"))]
fn record(_: u8, _: bool) -> bool {
    true
}

#[cfg(feature = "native-development-hooks")]
fn record(paint_checks: u8, visible_viewer_paint: bool) -> bool {
    let receipt = format!(
        "{{\"typed_viewer\":true,\"selected_still_builder\":true,\"paint_checks\":{paint_checks},\"visible_viewer_paint\":{visible_viewer_paint}}}\n",
    );
    embercord_core::data_directory()
        .ok()
        .is_some_and(|directory| {
            std::fs::write(directory.join("image-zoom-viewer-probe.json"), receipt).is_ok()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_viewer_requires_the_same_layout_window_context_and_selected_image() {
        let probe = Prepared {
            site: 0x100,
            target: 0x200,
            capability_return: 3,
            viewer_returns: [4, 5],
            typed_return: 6,
            layout_returns: Some([7, 8]),
            paint: None,
            pointer: None,
            media: 0,
            render_adapter: 0,
            root: 0,
        };
        let mut frame = vec![0usize; 0x2800 / 8];
        let mut viewer = vec![0usize; 0x500 / 8];
        let item = [0usize; 0x2f8 / 8];
        let stack = frame.as_ptr() as usize;
        let args = Arguments {
            rcx: viewer.as_ptr() as usize,
            rdx: 0,
            rsp: stack,
            rax: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            xmm: [[0; 2]; 6],
            rsi: 0,
            r15: 0,
            rdi: 0,
        };
        frame[0] = probe.site + 5;
        frame[0xde0 / 8] = 3;
        frame[0xf00 / 8] = 4;
        frame[0x1520 / 8] = 7;
        frame[0x26f0 / 8] = 6;
        frame[0xe18 / 8] = 0x500;
        frame[0x1420 / 8] = 0x500;
        frame[0xe20 / 8] = stack + 0x27a0;
        viewer[0x218 / 8] = item.as_ptr() as usize;
        viewer[0x220 / 8] = 1;
        viewer[0x4a8 / 8] = usize::MAX; // older selection must be ignored
        assert_eq!(matches_viewer(&probe, &args), Ok(0x27a8));
        frame[0xf00 / 8] = 5;
        assert_eq!(matches_viewer(&probe, &args), Ok(0x27a8));
        frame[0x1520 / 8] = 8;
        frame[0x26f0 / 8] = 0;
        assert_eq!(matches_viewer(&probe, &args), Err(Admission::Context));
        frame[0xe20 / 8] = stack + 0x1558;
        assert_eq!(matches_viewer(&probe, &args), Ok(0x1560));
        frame[0x1420 / 8] = 0;
        assert_eq!(matches_viewer(&probe, &args), Err(Admission::Window));
        frame[0x1420 / 8] = 0x500;
        frame[0x1520 / 8] = 7;
        frame[0x26f0 / 8] = 6;
        assert_eq!(matches_viewer(&probe, &args), Err(Admission::Context));
        frame[0xe20 / 8] = stack + 0x27a0;
        for (offset, expected) in [
            (0, Admission::ImageCall),
            (0xde0, Admission::Capability),
            (0xf00, Admission::LayoutBranch),
            (0x1520, Admission::LayoutOwner),
            (0x26f0, Admission::TypedViewer),
            (0xe18, Admission::Window),
            (0x1420, Admission::Window),
            (0xe20, Admission::Context),
        ] {
            frame[offset / 8] ^= 0x10;
            assert_eq!(
                matches_viewer(&probe, &args),
                Err(expected),
                "changed {offset:x}"
            );
            frame[offset / 8] ^= 0x10;
        }
        viewer[0x4f8 / 8] = 1;
        assert_eq!(matches_viewer(&probe, &args), Err(Admission::Selection));
        viewer[0x4f8 / 8] = 0;
        viewer[0x218 / 8] = 0;
        assert_eq!(matches_viewer(&probe, &args), Err(Admission::Items));
        frame[0xde0 / 8] = 0;
        let failure = matches_viewer(&probe, &args).unwrap_err();
        assert_eq!(serde_json::to_string(&failure).unwrap(), r#""capability""#);
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 101989 file"]
    fn signed_current_viewer_and_requested_lens_components() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let data = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &data).unwrap();
        let scan = ReferenceScan::new(file.image());
        let probe = locate_current(&scan).expect("current viewer route");
        assert!(locate_previous(&scan).is_none());
        eprintln!("Current selected still and layout verified");
        if paint::requested() {
            paint::prepare(&scan, probe.root, probe.media).expect("current still paint");
            eprintln!("Current image owner and paint verified");
        }
        if pointer::requested() {
            assert!(paint::requested());
            pointer::prepare(&scan, probe.render_adapter, probe.media)
                .expect("current pointer and press");
            eprintln!("Current pointer and press verified");
        }
    }
}
