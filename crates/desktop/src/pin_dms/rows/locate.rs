use super::Prepared;
use crate::{
    native_layout_read::{call, pinned},
    reference_scan::ReferenceScan,
};

const CONTAINER_LABEL: &[u8] = b"dm-list-box";
const ROW_LABEL: &[u8] = b"dm-item";
const HEADER_LABEL: &[u8] = b"dm-header";
const CHANNEL_LIST: &[u8] = b"discord_desktop_workspace::channel_list::ChannelListModel";
const WORKSPACE: &[u8] = b"discord_desktop_workspace::workspace::Workspace";
const ORDER: &[u8] = b"discord_desktop_shared::selectors::Model<libdiscord::selector_router::Of<libdiscord_channels::selectors::DmListOrder>>";

/// Exact bodies per Phoenix build. 2.0.102170 keeps every 101989 size, call
/// offset, vtable layout and literal operand. Only relocated call and data
/// displacements change these digests.
struct Profile {
    container: &'static str,
    list: &'static str,
    callback: &'static str,
    workspace_update: &'static str,
    list_update: &'static str,
    draw: &'static str,
    row: &'static str,
    top_items: &'static str,
    indexed_item: &'static str,
    order: &'static str,
}

const BUILDS: [Profile; 2] = [
    // 2.0.101989
    Profile {
        container: "916bd8a82f2a9b9b74f0b59a79fc5515d417e50e63cab33fe37ce2379093c580",
        list: "3bf329259698d7fcb4405887f8bcc4a23f04b3fec0804ad5ee42fc2ab93acbe2",
        callback: "4509bfd8e25a72d67c6850660f3637435adddb547ec688098e24ae2f04dee8e7",
        workspace_update: "e728cc2101ecc491f5ad3b41071ead85739fb5fa58dbdcb03cec3ce56e8928b9",
        list_update: "cdb28d91b8e8449c8e527e0ec98d9cbafd429c794cb141fb4664406996e65665",
        draw: "2fb4d1b1935e098357dadcd42d37ce0936092de153b38cd1c5f2cc1ba202c5ff",
        row: "3475bb6d293bba17597c8b7d0fd117a579935364b2731ffb455f4b70019934cb",
        top_items: "c44cca844bb2296f4dd5da66b68d46661ab81be72182f0d1ebcc26d94e3f1c51",
        indexed_item: "a6c24b8994b3945fa94cb096df47749cca71e3eaaebd9e7d3a06c4bf3a1fc09f",
        order: "3f838d41d7deabd3a23b50019e994cbeadb3f973051a6a04f8cefc9f5b60f6a9",
    },
    // 2.0.102170
    Profile {
        container: "3704e689820eeadad10febd094cb3bcfe356733adea2d9cfaf3d47fab5549e20",
        list: "53967d5c06be63969028dd8ee61be73e6c131a23785ce893df6b8e43d8c56826",
        callback: "4a677fc01e065ec1d15b4e78029a59867a69b23ec518303771093ccd0a334696",
        workspace_update: "fd1c30a160a66f8fe1ff9da61f8cfec5b2dee297ea1c52e6387d4cb13171f3d2",
        list_update: "03da1a2e8e989fc1918610792781d4567886152d7ad849edcc013c853ca48bc1",
        draw: "eda39958b4be9c878cf312334cc2e3f38d0880eae1229bf88f1e5da5ff4ffd3a",
        row: "94a69e0de9e349112e53c8c49e403c1c7dc1aa8ff789670ccb74b77d0d773704",
        top_items: "3785ca43fc25aa73541f19e6837f07f3a4aac37fa5f82261496639c2a5e1dd73",
        indexed_item: "b15005ff584a9df030b97d9445c76b268bd558234fcd995e9a22b79bf6ea03c3",
        order: "e2545e3f412c8de4a41f2ec6570a9c8cf2e8c5a6240ef8132aacf0f05476dbbf",
    },
];

pub(super) fn find(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let mut found = None;
    for label in scan.find_bytes_iter(CONTAINER_LABEL) {
        for r in scan.code_refs(label..label.checked_add(1)?) {
            let container = r.function;
            if r.line.addr.checked_sub(container) != Some(0x3ab)
                || rip(scan, container + 0x3ab, b"\x4c\x8d\x05") != Some(label)
            {
                continue;
            }
            let Some(prepared) = verify(scan, container) else {
                continue;
            };
            if found.replace(prepared).is_some() {
                return None;
            }
        }
    }
    found
}

fn verify(scan: &ReferenceScan<'_, '_>, container: usize) -> Option<Prepared> {
    // The container body selects the build. Later bodies use the same profile.
    let profile = BUILDS
        .iter()
        .find(|profile| pinned(scan, container, 0x62a, profile.container).is_some())?;
    literal(scan, container + 0x183, b"\x48\x8d\x15", b"dm-scrollbar")?;
    literal(scan, container + 0x1db, b"\x48\x8d\x15", b"dm-jump-section")?;
    literal(scan, container + 0x2ed, b"\x48\x8d\x15", b"dm-list")?;

    // The container passes the current Context and the captured shortcut Vec,
    // conditional shortcut, and initial-list inputs to this list constructor.
    let list = call(scan, container, 0x308)?;
    pinned(scan, list, 0x1c3, profile.list)?;
    let callback_vtable = rip(scan, list + 0xbb, b"\x48\x8d\x35")?;
    let callback = call_mut(scan, callback_vtable, 0x48)?;
    pinned(scan, callback, 0xda, profile.callback)?;
    literal(scan, callback + 0x67, b"\x4c\x8d\x05", WORKSPACE)?;
    let workspace_vtable = rip(scan, callback + 0x56, b"\x48\x8d\x05")?;
    let workspace_update = call_mut(scan, workspace_vtable, 0x18)?;
    pinned(scan, workspace_update, 0x121, profile.workspace_update)?;
    let list_update = call(scan, workspace_update, 0xb7)?;
    pinned(scan, list_update, 0xd2, profile.list_update)?;
    let draw = call(scan, list_update, 0x70)?;
    pinned(scan, draw, 0x1d1, profile.draw)?;
    literal(scan, draw + 0x7b, b"\x4c\x8d\x05", CHANNEL_LIST)?;

    // This call is after the typed ChannelListModel borrow and before its release.
    // Workspace and list view match the container's two borrows. The requested
    // ordinal comes from the virtual list before any use by the stock renderer.
    let row = call(scan, draw, 0xc8)?;
    pinned(scan, row, 0x8c4, profile.row)?;
    literal(scan, row + 0x490, b"\x48\x8d\x05", b"dm-top-item")?;
    literal(scan, row + 0x704, b"\x48\x8d\x0d", ROW_LABEL)?;
    if call(scan, row, 0x86)? != call(scan, container, 0x15a)?
        || call(scan, row, 0xc6)? != call(scan, container, 0xff)?
    {
        return None;
    }

    // The last top item is the localized header. Ordinary private rows use the
    // same view's cached top count and the account's typed DmListOrder selector.
    let top_items = call(scan, row, 0x2b4)?;
    pinned(scan, top_items, 0x1bd6, profile.top_items)?;
    literal(scan, top_items + 0xd4c, b"\x48\x8d\x05", HEADER_LABEL)?;
    let indexed_item = call(scan, row, 0x16a)?;
    pinned(scan, indexed_item, 0x9b, profile.indexed_item)?;
    let order = call(scan, indexed_item, 0x6d)?;
    pinned(scan, order, 0xbf, profile.order)?;
    literal(scan, order + 0xa6, b"\x4c\x8d\x05", ORDER)?;
    let site = draw + 0xc8;
    Some(Prepared {
        site,
        original: row,
        call: scan.read(site, 5)?.try_into().ok()?,
    })
}

fn call_mut(scan: &ReferenceScan<'_, '_>, vtable: usize, capture_size: usize) -> Option<usize> {
    if scan.read_usize(vtable + 8)? != capture_size || scan.read_usize(vtable + 0x10)? != 8 {
        return None;
    }
    scan.read_usize(vtable + 0x20)
}

fn literal(scan: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8], text: &[u8]) -> Option<()> {
    let target = rip(scan, at, opcode)?;
    (scan.read(target, text.len())? == text).then_some(())
}

fn rip(scan: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8]) -> Option<usize> {
    if scan.read(at, opcode.len())? != opcode {
        return None;
    }
    let field = at.checked_add(opcode.len())?;
    let delta = i32::from_le_bytes(scan.read(field, 4)?.try_into().ok()?);
    field.checked_add(4)?.checked_add_signed(delta as isize)
}
