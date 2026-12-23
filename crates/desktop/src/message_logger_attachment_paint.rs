//! Verifies that a scoped ready owner reaches the stock image paint call.
use serde::{Deserialize, Serialize};
use super::{Current, element_name, pinned, pinned_call, read, rip, word};
use crate::{
    message_logger_fixture::{self, AttachmentReadyStage},
    message_logger_ui,
    native_call_observer::Arguments,
    native_paint,
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::{cell::Cell, sync::OnceLock};

const PARENT: &[u8] = b"{}-img";
const COMPONENT: &[u8; 0x41] = b"mana_gpui::components::image_loading_overlay::ImageLoadingOverlay";
const PICTURE: &[u8] = b"picture";

pub(super) fn requested() -> bool {
    std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_PAINT_PROBE")
        .is_some_and(|value| value == "1")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    paint: native_paint::ImageCall,
    parent_format: usize,
    component: usize,
    picture: usize,
}

pub(super) fn prepare(
    s: &ReferenceScan<'_, '_>,
    tile: usize,
    overlay_table: usize,
    request: usize,
    typed_layout: usize,
    overlay: usize,
) -> Option<Prepared> {
    let parent = pinned_call(
        s,
        tile,
        0x410,
        0x9c,
        "37ec99e6e4870aea6fdfda39e40623e17c956a1e281ad95a8e3fdc9f22b77a63",
    )?;
    pinned_call(
        s,
        tile,
        0x42c,
        0x9e,
        "eecbd8f43e138b525503d646c1abee93fa1d38a5bfc1a3df7752101cf21a1838",
    )?;
    let parent_format = rip(s, parent + 0x23, b"\x48\x8d\x0d")?;
    let component = rip(s, request + 0x107, b"\x48\x8d\x15")?;
    let picture = rip(s, overlay + 0x3022, b"\x4c\x8d\x05")?;
    if s.read(parent_format, PARENT.len())? != PARENT
        || s.read(component, COMPONENT.len())? != COMPONENT
        || s.read(picture, PICTURE.len())? != PICTURE
    {
        return None;
    }
    let push = pinned_call(
        s,
        typed_layout,
        0x64,
        0x1ae,
        "c7213c9c2a1ab038d1cc438bad73cb0c5312b6d7ced4e6d5250900b0260b83ec",
    )?;
    let paint_thunk = s.read_usize(overlay_table + 0x30)?;
    pinned(
        s,
        paint_thunk,
        0x2a,
        "9e9c3883ce7735517aa8d937c77e7b126cb861205f8a07baaae23d357995e8cd",
    )?;
    let prepaint = pinned_call(
        s,
        paint_thunk,
        0x16,
        0x2f4,
        "874ff0b7df511f90d4a07f54fc8d9a2a45b5341b38111ca0f82225bd0e5ca5c0",
    )?;
    let component_paint = pinned_call(
        s,
        prepaint,
        0x21a,
        0x142,
        "56c644fc374c75e0ef26efc5a5c70b39f1ccc253bb704949d133885d9298d6fd",
    )?;
    if rip(s, component_paint + 0x7a, b"\xe8")? != push {
        return None;
    }
    Some(Prepared {
        paint: native_paint::image_call(s)?,
        parent_format,
        component,
        picture,
    })
}

static PROBE: OnceLock<Prepared> = OnceLock::new();

pub(super) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let paint = prepared.paint;
    PROBE
        .set(prepared)
        .map_err(|_| "native attachment paint observation refused")?;
    native_paint::observe_image(
        image,
        paint,
        native_paint::ImageConsumer::AttachmentHistory,
        observe,
    )
}

pub(super) fn enabled() -> bool {
    PROBE.get().is_some()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Marker {
    window_identity: usize,
    parent: u64,
    component_depth: usize,
    component_hash: u64,
}

#[derive(Clone, Copy)]
struct Candidate {
    row: Current,
    marker: Marker,
    image: u64,
}

thread_local! {
    static CANDIDATE: Cell<Option<Candidate>> = const { Cell::new(None) };
}

fn is_component(element: usize, component: usize, paint: bool) -> bool {
    if native_paint::is_inline_name(element, component, COMPONENT.len()) {
        return true;
    }
    // The paint wrapper stores an owned component name. The caller also
    // compares the native cumulative hash instead of opening that string.
    paint
        && read::<1>(element, 0) == Some([2])
        && read::<1>(element, 8) == Some([0x19])
        && word(element, 0x18) == Some(COMPONENT.len() as u64)
}

fn parent(probe: &Prepared, window: usize, paint: bool) -> Option<Marker> {
    let mut component_depth = native_paint::element_depth(window)? - 1;
    let mut component = native_paint::element_at(window, component_depth)?;
    if paint && native_paint::is_inline_name(component, probe.picture, PICTURE.len()) {
        component_depth = component_depth.checked_sub(1)?;
        component = native_paint::element_at(window, component_depth)?;
    }
    if !is_component(component, probe.component, paint) {
        return None;
    }
    Some(Marker {
        window_identity: window,
        parent: element_name(
            native_paint::element_at(window, component_depth.checked_sub(1)?)?,
            probe.parent_format,
            PARENT.len(),
        )?,
        component_depth,
        component_hash: word(window, 0x3ed8 + component_depth * 8)?,
    })
}

pub(super) fn marker(window: usize) -> Option<Marker> {
    parent(PROBE.get()?, window, false)
}

pub(super) fn ready(row: Current, marker: Marker, image: u64) {
    CANDIDATE.set(Some(Candidate { row, marker, image }));
    message_logger_fixture::attachment_ready_step(AttachmentReadyStage::PaintParent);
}

pub(super) fn invalidate(row: Current) {
    if CANDIDATE.get().is_some_and(|candidate| {
        candidate.row.scope != row.scope || candidate.row.message == row.message
    }) {
        CANDIDATE.set(None);
    }
}

unsafe fn observe(args: &Arguments) {
    let (Some(probe), Some(candidate)) = (PROBE.get(), CANDIDATE.get()) else {
        return;
    };
    if !crate::command_runtime::no_send_guard_status().0
        || message_logger_fixture::attachment_paint_observed()
        || message_logger_ui::retained_scope() != Some(candidate.row.scope)
        || !super::CURRENT.with_borrow(|rows| rows.contains(&candidate.row))
        || args.rcx != candidate.marker.window_identity
        || parent(probe, args.rcx, true) != Some(candidate.marker)
    {
        return;
    }
    if !native_paint::ready_image(args)
        .is_some_and(|frame| frame.index == 0 && word(frame.owner, 0x100) == Some(candidate.image))
    {
        return;
    }
    message_logger_fixture::attachment_ready_step(AttachmentReadyStage::MatchingPaint);
    if native_paint::visibly_overlaps(args.rcx, args.rdx, args.r8).is_some() {
        message_logger_fixture::attachment_ready_step(AttachmentReadyStage::PaintClip);
        CANDIDATE.set(None);
    }
}
