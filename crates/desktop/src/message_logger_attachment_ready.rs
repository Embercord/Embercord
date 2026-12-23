//! Read-only identity witness for one ordinary attachment's ready native image.
#[path = "message_logger_attachment_paint.rs"]
mod paint;

use serde::{Deserialize, Serialize};
use crate::{
    message_logger_attachment_media::{is_unclassified_first_attachment, pinned, pinned_call},
    message_logger_fixture::{self, AttachmentReadyStage},
    message_logger_ui::{self, Scope},
    native_call_observer::{self, Arguments},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use phoenix_hook::{image::Image, x86};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    num::NonZeroU64,
    sync::OnceLock,
};

const TILES: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat-attachments/src\\tiles.rs";
const OVERLAY: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-gpui/src\\components\\image_loading_overlay.rs";
const IMG: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui-pre/src\\elements\\img.rs";
const NAME: &[u8] = b"media-image-{}-{}";
const IMAGE_BUILDER: &[u8] = b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xec\x38\x06\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00";
const CANDIDATES: usize = 8;

pub(super) fn requested() -> bool {
    std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_READY_PROBE")
        .is_some_and(|value| value == "1")
}

pub(super) fn paint_requested() -> bool {
    requested() && paint::requested()
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    site: usize,
    target: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    calls: [Call; 3],
    format: usize,
    paint: Option<paint::Prepared>,
}

fn rip(s: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8]) -> Option<usize> {
    let len = opcode.len() + 4;
    let bytes = s.read(at, len)?.strip_prefix(opcode)?;
    at.checked_add(len)?
        .checked_add_signed(i32::from_le_bytes(bytes.try_into().ok()?) as isize)
}

fn source(
    s: &ReferenceScan<'_, '_>,
    path: &[u8],
    line: (u32, u32),
    offset: usize,
    len: usize,
    digest: &str,
) -> Option<usize> {
    let refs = s.source_code_refs(path, line.0, line.1);
    let [reference] = refs.as_slice() else {
        return None;
    };
    let start = reference.function;
    (reference.line.addr == start.checked_add(offset)?).then_some(())?;
    pinned(s, start, len, digest)?;
    Some(start)
}

fn locate(s: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    if s.pointer_width != 8 {
        return None;
    }
    let mut builders = s.find_bytes_iter(IMAGE_BUILDER).filter(|&builder| {
        pinned(
            s,
            builder,
            0x8b1,
            "f4a24c5de0a5204d30264f981760828161ce210c22e130ae7064ab204a1f5fe7",
        )
        .is_some()
    });
    let builder = builders.next()?;
    if builders.next().is_some() {
        return None;
    }
    let format = rip(s, builder + 0x1d6, b"\x48\x8d\x15")?;
    if s.read(format, NAME.len())? != NAME || s.is_code(format) {
        return None;
    }
    pinned_call(
        s,
        builder,
        0x1eb,
        0xa9,
        "ffefce933ba08b3368087940a19d2fe5492d97106f5934845cfca080cfd197b3",
    )?;
    let after_name = pinned_call(
        s,
        builder,
        0x214,
        0x44,
        "73cc3531c564a20958a462c1ce172b3f0fc889be466f18d43ed1b5c220494666",
    )?;
    pinned_call(
        s,
        builder,
        0x56b,
        0x5d,
        "0f1c214c2358a769758fd863050f681ce9bdc7b6e0b6176de179b62976238a7c",
    )?;
    let tile = source(
        s,
        TILES,
        (1167, 9),
        0x3ee,
        0x58d,
        "048f7674c48ef85858a290bd601745137ddb9836b7dc2b724d81743bcde1e3a0",
    )?;
    let tile_table = rip(s, builder + 0x5b2, b"\x48\x8d\x05")?;
    if s.read_usize(tile_table + 8)? != 0x168
        || s.read_usize(tile_table + 16)? != 8
        || s.read_usize(tile_table + 0x20)? != tile
        || s.read_usize(tile_table + 0x28)? != tile
    {
        return None;
    }
    pinned_call(
        s,
        tile,
        0x12b,
        0x1a7,
        "996e4de50f47c5696f14c7429d134ff6dadc2ff0ee361f821541da8af7f81d0b",
    )?;
    let props = pinned_call(
        s,
        tile,
        0x168,
        0xb2,
        "c678c2f98802896a553b645078d1fe2eaa3015a0d01b8efa0463a916e01fa2d3",
    )?;
    let move_name = rip(s, props + 0x17, b"\xe8")?;
    if !s.is_code(move_name)
        || sha256(s.read(move_name, 0x40)?)
            != "cd42966edc2d3379c33c1b177bcd61b7c9a090212122f494074d0f1aa174569e"
    {
        return None;
    }

    // The tile passes the owned props into ImageLoadingOverlay. Its ordinary
    // layout publishes the typed render callback which keeps the same name.
    let child = pinned_call(
        s,
        tile,
        0x53f,
        0x6a,
        "285c07d0e883f08cfdc43e04c55f7fb3087940998b0f4d23101a66eee4990cee",
    )?;
    let initialize = pinned_call(
        s,
        child,
        0x2d,
        0x8e,
        "6728a1ebe3c70efec779f145c2f8201ca2b47b2f128a854a0d3babf88af43a4e",
    )?;
    let erase = pinned_call(
        s,
        initialize,
        0x7d,
        0x1d2,
        "f40215d7bf702808d32f46e255e1f5cb443df3e6351eed961fd124baf9d41960",
    )?;
    let overlay_table = rip(s, erase + 0x112, b"\x48\x8d\x05")?;
    if s.read_usize(overlay_table + 8)? != 0x4d8 || s.read_usize(overlay_table + 16)? != 8 {
        return None;
    }
    let layout = rip(s, s.read_usize(overlay_table + 0x20)?, b"\xe9")?;
    pinned(
        s,
        layout,
        0x260,
        "11985dd3be076098a332ce8e64068ee395573edd925d580f0188e2480f103af4",
    )?;
    let request = pinned_call(
        s,
        layout,
        0x120,
        0x1a6,
        "fb742d6f8e51422128f9c8874070d6ccc5e78e5ec92fb6022aedf7b08659e836",
    )?;
    let typed_layout = pinned_call(
        s,
        request,
        0x117,
        0x14c,
        "1221a01dac72f9ff2c49039045b20a281233d1d38f6c2fcc3d570d6c3dea0454",
    )?;
    let render_table = rip(s, request + 0xed, b"\x48\x8d\x05")?;
    if s.read_usize(render_table + 8)? != 8 || s.read_usize(render_table + 16)? != 8 {
        return None;
    }
    let render = s.read_usize(render_table + 0x20)?;
    pinned(
        s,
        render,
        0x82,
        "5ebca8d5ec858c6a9014407a063e15843251e2384fe996279329800660c9fb9e",
    )?;
    let dispatch = pinned_call(
        s,
        render,
        0x54,
        0xa53,
        "f16c3a7d5f79a4cbbee799168d5187ed6348addf2b1cad346fcbff6a206e9558",
    )?;
    let overlay = source(
        s,
        OVERLAY,
        (416, 14),
        0xc49,
        0x34ed,
        "3835cd5cd511d6784010c080ca773cca0e44840b01ecf310644b1907cef8ff45",
    )?;
    if rip(s, dispatch + 0x33e, b"\xe8")? != overlay {
        return None;
    }
    let lookup = pinned_call(
        s,
        overlay,
        0x185,
        0x89,
        "29c4ae75b1111377edcb563fa36592577651c91049bc9edefde09fc114efc2f3",
    )?;
    let current = pinned_call(
        s,
        lookup,
        0x3d,
        0x5d,
        "b17c1a774fa40f1eb9f48070077b668377ff6f9dab5099f0c19f2504cbbeabb9",
    )?;
    if rip(s, lookup + 0x71, b"\xe8")? != current {
        return None;
    }
    pinned_call(
        s,
        current,
        0x19,
        0x1e4,
        "50d4f68b6a7917644210ae5a6e721972e438814c8946a85042f7dcd270cf506a",
    )?;
    pinned_call(
        s,
        current,
        0x4e,
        0x1c,
        "6bafc0b1d738c4b080d282a7e7f5905441ff2866b2eb6f35414ab917698f4198",
    )?;
    let after_lookup = pinned_call(
        s,
        overlay,
        0x38e,
        0x16f,
        "52461bf928b43eeb7f0c42440de868d0d86f9f097e1451a55cb27aa952b6b272",
    )?;
    Some(Prepared {
        calls: [
            Call {
                site: builder + 0x214,
                target: after_name,
            },
            Call {
                site: overlay + 0x185,
                target: lookup,
            },
            Call {
                site: overlay + 0x38e,
                target: after_lookup,
            },
        ],
        format,
        paint: if paint::requested() {
            Some(paint::prepare(
                s,
                tile,
                overlay_table,
                request,
                typed_layout,
                overlay,
            )?)
        } else {
            None
        },
    })
}

pub(super) fn prepare(s: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    locate(s).ok_or_else(|| "native attachment ready-owner observation changed".into())
}

static PROBE: OnceLock<Prepared> = OnceLock::new();

pub(super) fn attach(image: &Image<'static>, mut prepared: Prepared) -> Result<(), String> {
    let error = "native attachment ready-owner observation refused";
    let calls = prepared.calls;
    for call in &calls {
        if image
            .read(call.site, 5)
            .and_then(|bytes| x86::call_target(image, bytes, call.site))
            != Some((5, call.target))
        {
            return Err(error.into());
        }
    }
    if let Some(paint) = prepared.paint.take() {
        paint::attach(image, paint)?;
    }
    PROBE.set(prepared).map_err(|_| error)?;
    let observers: [native_call_observer::Observer; 3] =
        [observe_tile, observe_lookup, observe_ready];
    for (index, (call, observer)) in calls.into_iter().zip(observers).enumerate() {
        // SAFETY: the signed callsites and the scoped synchronous reads are verified.
        let entry = unsafe { native_call_observer::configure(8 + index, call.target, observer) }?;
        if unsafe { image.hook_call(call.site, &[], entry) }.map_err(|_| error)? != call.target {
            return Err(error.into());
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Current {
    scope: Scope,
    message: u64,
    attachment: NonZeroU64,
    name: Option<u64>,
}

#[derive(Clone, Copy)]
struct Lookup {
    row: Current,
    stack: usize,
    paint: Option<paint::Marker>,
}

thread_local! {
    static CURRENT: RefCell<VecDeque<Current>> = const { RefCell::new(VecDeque::new()) };
    // Both calls use the same fixed native frame. The second follows the
    // original lookup after all optional dimension callbacks have rejoined.
    static LOOKUP: Cell<Option<Lookup>> = const { Cell::new(None) };
}

pub(super) fn active() -> bool {
    PROBE.get().is_some()
        && if paint::enabled() {
            !message_logger_fixture::attachment_paint_observed()
        } else {
            !message_logger_fixture::attachment_ready_observed()
        }
}

pub(super) fn invalidate(scope: Scope, message: u64) {
    CURRENT.with_borrow_mut(|rows| rows.retain(|row| row.scope == scope && row.message != message));
}

pub(super) fn published(scope: Scope, message: u64, attachment: NonZeroU64) {
    CURRENT.with_borrow_mut(|rows| {
        rows.retain(|row| row.scope == scope && row.message != message);
        if rows.len() == CANDIDATES {
            rows.pop_front();
        }
        rows.push_back(Current {
            scope,
            message,
            attachment,
            name: None,
        });
    });
    message_logger_fixture::attachment_ready_step(AttachmentReadyStage::Projection);
}

fn read<const N: usize>(owner: usize, offset: usize) -> Option<[u8; N]> {
    if owner == 0 {
        return None;
    }
    let start = owner.checked_add(offset)?;
    start.checked_add(N)?;
    x86::read_memory(start, N)?.try_into().ok()
}

fn word(owner: usize, offset: usize) -> Option<u64> {
    read(owner, offset).map(u64::from_le_bytes)
}

fn element_name(address: usize, format: usize, length: usize) -> Option<u64> {
    if read::<1>(address, 0)? != [5]
        || read::<1>(address, 0x10)? != [0x18]
        || word(address, 0x18)? != format as u64
        || word(address, 0x20)? != length as u64
    {
        return None;
    }
    word(address, 8)
}

fn observing(step: usize, args: &Arguments) -> Option<(&'static Prepared, Scope)> {
    let probe = PROBE.get()?;
    if !crate::command_runtime::no_send_guard_status().0
        || !active()
        || word(args.rsp, 0)? != (probe.calls[step].site + 5) as u64
    {
        return None;
    }
    Some((probe, message_logger_ui::retained_scope()?))
}

unsafe fn observe_tile(args: &Arguments) {
    let Some((probe, scope)) = observing(0, args) else {
        return;
    };
    // At this verified call, rsi is the complete borrowed Media and r15 is
    // the message scalar. The current frame just initialized the image name.
    if args.rsp.checked_add(0x4b0) != Some(args.rcx) || word(args.rsp, 0x5c0) != Some(0) {
        return;
    }
    let named = args
        .rsp
        .checked_add(0x470)
        .and_then(|at| element_name(at, probe.format, NAME.len()));
    let joined = CURRENT.with_borrow_mut(|rows| {
        let Some(row) = rows
            .iter_mut()
            .find(|row| row.scope == scope && row.message == args.r15 as u64)
        else {
            return false;
        };
        if !is_unclassified_first_attachment(args.rsi, row.attachment) {
            return false;
        }
        row.name = named;
        named.is_some()
    });
    if joined {
        message_logger_fixture::attachment_ready_step(AttachmentReadyStage::NamedTile);
    }
}

unsafe fn observe_lookup(args: &Arguments) {
    LOOKUP.set(None);
    let Some((probe, scope)) = observing(1, args) else {
        return;
    };
    let Some(named) = args
        .rcx
        .checked_add(0x40)
        .and_then(|at| element_name(at, probe.format, NAME.len()))
    else {
        return;
    };
    // The exact same named identity is owned by the synchronous overlay props.
    let current = CURRENT.with_borrow(|rows| {
        let mut matches = rows
            .iter()
            .filter(|row| row.scope == scope && row.name == Some(named));
        let first = *matches.next()?;
        matches.next().is_none().then_some(first)
    });
    if let Some(current) = current {
        paint::invalidate(current);
        LOOKUP.set(Some(Lookup {
            row: current,
            stack: args.rsp,
            paint: paint::marker(args.r8),
        }));
        message_logger_fixture::attachment_ready_step(AttachmentReadyStage::OverlayLookup);
    }
}

unsafe fn observe_ready(args: &Arguments) {
    let Some(lookup) = LOOKUP.take() else {
        return;
    };
    let Some((_, scope)) = observing(2, args) else {
        return;
    };
    if lookup.row.scope != scope
        || lookup.stack != args.rsp
        || args.rcx == 0
        || word(args.rsp, 0x1c28) != Some(args.rcx as u64)
        || !CURRENT.with_borrow(|rows| rows.contains(&lookup.row))
    {
        return;
    }
    // The pinned lookup result is still owned by this frame. Both copies
    // precede fallback selection and the primary owner's release.
    let Some(owner) = word(args.rsp, 0x1a70).filter(|owner| *owner != 0 && owner.is_multiple_of(8))
    else {
        return;
    };
    if word(args.rsp, 0x1a40) != Some(owner) {
        return;
    }
    let Some(payload) = (owner as usize).checked_add(0x10) else {
        return;
    };
    message_logger_fixture::attachment_ready_step(AttachmentReadyStage::ReadyOwner);
    // Inspect only the payload's discriminants and count. The trial never
    // follows the frame's pointers or reads any media bytes.
    if word(payload, 0) == Some(0) && read::<4>(payload, 8) == Some([0; 4]) {
        message_logger_fixture::attachment_ready_step(AttachmentReadyStage::CpuFrame);
    } else {
        return;
    }
    if word(payload, 0xf8) == Some(1) {
        message_logger_fixture::attachment_ready_step(AttachmentReadyStage::InlineFrame);
        if let Some(marker) = lookup.paint
            && let Some(id) = word(payload, 0xf0)
        {
            paint::ready(lookup.row, marker, id);
        } else if !paint::enabled() {
            CURRENT.with_borrow_mut(VecDeque::clear);
        }
    }
}
