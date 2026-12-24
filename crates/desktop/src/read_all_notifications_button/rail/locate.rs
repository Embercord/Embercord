//! Phoenix 2.0.101989 and 2.0.102170 native rail ownership and Above placement.
use super::Prepared;
use crate::{
    native_layout_read::{call, pinned},
    reference_scan::ReferenceScan,
};

const RAIL_SOURCE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-guild-rail/src\\rail.rs";
const SOURCE_BYTES: &[u8] = b"rail-list";
const BUILD_LIST: usize = 0x1b68;
const BUILD_ROWS: usize = 0x2d8;
const SELECTED_ROW_DRAW: usize = 0x1a9;

/// Exact bodies per Phoenix build. 2.0.102170 keeps every 101989 size, call,
/// rip operand and jump table offset, and the same rail.rs Locations.
/// Only relocated call and data displacements change these digests.
struct Profile {
    outer: &'static str,
    rows: &'static str,
    list: &'static str,
    render_item: &'static str,
    update: &'static str,
    draw: &'static str,
}

const BUILDS: [Profile; 2] = [
    // 2.0.101989
    Profile {
        outer: "49dc6ee802faedb3fa2ad640e3363266bdd1992a99bb4bcb11d0a165da812ca0",
        rows: "934864951f64a73cf01e54037689c56512e7b71b415f627753a80b39006864c6",
        list: "44ea60b4e1dbc8c25ffe1679446cd14c5ab50083a628d8483d6e2e2b5932003b",
        render_item: "0eb270367a8104f9301235b275aa473577b4b66b8a861863ba9a8d60ca665c36",
        update: "cf14e89c8f146078cbd88cda3b5a8664d36af3677f526f13dcc29ad2baee3d1b",
        draw: "43ab3a6fa2453ef1c46abe0ee4d61376b9e41d230ddb955c03034478879f826a",
    },
    // 2.0.102170
    Profile {
        outer: "d6cdfc259ab2b26a9c42376d43887934960989371119c46c98d939049f32efd5",
        rows: "9b2247eb3fcdbb6d9b153f083cd46b800f514ce8252a486e7ab04fabe79e3882",
        list: "ccf01f073491102d4602807586133b025742783d1b093af4d8a3af120a8b223b",
        render_item: "1f9f401054fe07f8621e4bdbaad269e0a6738f99ab9c37107d950eecca055571",
        update: "91d04b265ed6d1836d06e08c89b2cd37a6e7a5e5749a8404993bdd1c54f3ba04",
        draw: "26c50099ab553c9c3ff0314978c54cd03930b4d423aece1b017512c8d65d92f4",
    },
];

pub(super) fn find(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let mut prepared = None;
    for label in scan.find_bytes_iter(SOURCE_BYTES) {
        for reference in scan.code_refs(label..label.checked_add(1)?) {
            let outer = reference.function;
            if reference.line.addr.checked_sub(outer) != Some(0x1b4d) {
                continue;
            }
            // The outer RailView body selects the build for every later body.
            let Some(profile) = BUILDS
                .iter()
                .find(|profile| pinned(scan, outer, 0x419d, profile.outer).is_some())
            else {
                continue;
            };
            if prepared.replace(verify(scan, outer, label, profile)?).is_some() {
                return None;
            }
        }
    }
    prepared
}

fn verify(
    scan: &ReferenceScan<'_, '_>,
    outer: usize,
    label: usize,
    profile: &Profile,
) -> Option<Prepared> {
    if rip(scan, outer + 0x1b4d, b"\x48\x8d\x15")? != label
        || !source(scan, outer + 0x1f61, 1506, 21)?
    {
        return None;
    }

    // RailView builds the indexed row model and the real rail-list element.
    let rows = call(scan, outer, BUILD_ROWS)?;
    pinned(
        scan,
        rows,
        0x6a13,
        profile.rows,
    )?;
    let home = rip(scan, rows + 0x377c, b"\x48\x8d\x35")?;
    let separator = rip(scan, rows + 0x4de8, b"\x48\x8d\x0d")?;
    if scan.read(home, 4)? != b"home"
        || scan.read(separator, 9)? != b"separator"
        || scan.read_u32(rows + 0x4dda)? != super::SEPARATOR
    {
        return None;
    }

    let list = call(scan, outer, BUILD_LIST)?;
    pinned(
        scan,
        list,
        0x1c9,
        profile.list,
    )?;
    let rows_vtable = rip(scan, list + 0xc2, b"\x48\x8d\x3d")?;
    let render_item = scan.read_usize(rows_vtable + 0x20)?;
    pinned(
        scan,
        render_item,
        0xdc,
        profile.render_item,
    )?;

    // This callback passes the item index, native Window and App during the rail
    // model's ordinary entity update. In the update closure, tag 9 reaches the
    // stock renderer and its AnyElement returns into the virtual list's item slot.
    let update_vtable = rip(scan, render_item + 0x56, b"\x48\x8d\x05")?;
    let update = scan.read_usize(update_vtable + 0x20)?;
    pinned(
        scan,
        update,
        0x1706,
        profile.update,
    )?;
    let dispatch = rip(scan, update + 0xf4, b"\x48\x8d\x0d")?;
    if table_target(scan, dispatch, super::SEPARATOR)? != update + 0x176
        || !source(scan, update + 0x60e, 1812, 20)?
    {
        return None;
    }

    let draw = call(scan, update, SELECTED_ROW_DRAW)?;
    pinned(
        scan,
        draw,
        0x54cc,
        profile.draw,
    )?;
    let dispatch = rip(scan, draw + 0x180, b"\x48\x8d\x0d")?;
    if table_target(scan, dispatch, super::SEPARATOR)? != draw + 0x8d4
        || rip(scan, draw + 0x38a6, b"\x48\x8d\x15")? != separator
        || !source(scan, draw + 0x8db, 2224, 37)?
    {
        return None;
    }

    let site = update + SELECTED_ROW_DRAW;
    Some(Prepared {
        site,
        original: draw,
        call: scan.read(site, 5)?.try_into().ok()?,
    })
}

fn source(scan: &ReferenceScan<'_, '_>, at: usize, line: u32, column: u32) -> Option<bool> {
    let location = rip(scan, at, b"\x48\x8d\x15")?;
    let path = scan.read_usize(location)?;
    Some(
        scan.read_usize(location + 8)? == RAIL_SOURCE.len()
            && scan.read_u32(location + 16)? == line
            && scan.read_u32(location + 20)? == column
            && scan.read(path, RAIL_SOURCE.len())? == RAIL_SOURCE,
    )
}

fn rip(scan: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8]) -> Option<usize> {
    if scan.read(at, opcode.len())? != opcode {
        return None;
    }
    let field = at.checked_add(opcode.len())?;
    field
        .checked_add(4)?
        .checked_add_signed(relative(scan, field)?)
}

fn table_target(scan: &ReferenceScan<'_, '_>, at: usize, tag: u32) -> Option<usize> {
    let field = at.checked_add(usize::try_from(tag).ok()?.checked_mul(4)?)?;
    at.checked_add_signed(relative(scan, field)?)
}

fn relative(scan: &ReferenceScan<'_, '_>, at: usize) -> Option<isize> {
    Some(i32::from_le_bytes(scan.read(at, 4)?.try_into().ok()?) as isize)
}
