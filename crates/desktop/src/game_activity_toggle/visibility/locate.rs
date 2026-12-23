//! Stock Phoenix 2.0.101989 Win64 Activity Privacy switch witnesses.

use crate::{
    message_actions::official_store::Metadata,
    native_layout_read::{call, pinned},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86;

pub(super) const ACTIVITY_PRIVACY_PAGE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-user-settings-view/src\\activity_privacy\\mod.rs";
const SETTING_ID: &[u8] = b"activity_privacy_setting";
const SETTING_LABEL: &[u8] = b"Share my activity";
const WIDGET_ID: &[u8] = b"ap-share";
// The Activity Privacy builder adds its displacement to the first word of
// the read guard (the lock). Lease::source_state already skips the lock.
const GUARD_SETTINGS: usize = 0x6808;
const GUARD_STATE: usize = 0x10;
pub(super) const STATE_SETTINGS: usize = GUARD_SETTINGS - GUARD_STATE;
pub(super) const ACTIVITY_PRIVACY: u8 = 0x16;

pub(super) fn lea(scan: &ReferenceScan<'_, '_>, base: usize, offset: usize) -> Option<usize> {
    let at = base.checked_add(offset)?;
    let line = x86::disasm(scan.read(at, 7)?, at, 1).pop()?;
    (line.len == 7 && line.text.starts_with("lea ")).then_some(line.target?)
}

pub(super) fn table_target(
    scan: &ReferenceScan<'_, '_>,
    table: usize,
    index: usize,
) -> Option<usize> {
    let entry = table.checked_add(index.checked_mul(4)?)?;
    let displacement = i32::from_le_bytes(scan.read(entry, 4)?.try_into().ok()?);
    let target = table.checked_add_signed(displacement as isize)?;
    scan.is_code(target).then_some(target)
}

pub(super) fn setting_value(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Option<usize> {
    if x86::Abi::of(scan) != x86::Abi::Win64
        || scan.pointer_width != 8
        || store.state_offset != GUARD_STATE
    {
        return None;
    }

    // The global Share my activity switch passes setting 0x16 to its builder.
    // Its two neighbors are different switches. Reject their builder calls even
    // though all three share the same ActivityPrivacyPage implementation.
    let mut pages = scan.find_bytes(SETTING_ID).into_iter().flat_map(|id| {
        scan.code_refs(id..id + SETTING_ID.len())
            .into_iter()
            .filter_map(move |reference| {
                let page = reference.function;
                (page.checked_add(0x4ff) == Some(reference.line.addr)
                    && reference.line.target == Some(id))
                .then_some(page)
            })
    });
    let page = pages.next()?;
    if pages.next().is_some() {
        return None;
    }
    pinned(
        scan,
        page,
        0x16f8,
        "0a46f373a8cb0b636bbcbbccd1acbc55c69f17142d2c3e88d49f6bf6749e159a",
    )?;
    if scan.read(lea(scan, page, 0x416)?, SETTING_LABEL.len())? != SETTING_LABEL
        || scan.read(lea(scan, page, 0x506)?, WIDGET_ID.len())? != WIDGET_ID
        || scan.read(page.checked_add(0x4f1)?, 5)? != [0xc6, 0x44, 0x24, 0x38, ACTIVITY_PRIVACY]
    {
        return None;
    }
    let builder = call(scan, page, 0x516)?;
    pinned(
        scan,
        builder,
        0x12c,
        "e1a89261608754fff87b27bd4c75de163e076d01dcd11d8b718b548290d0a1d9",
    )?;
    let sites = scan.source_code_refs(ACTIVITY_PRIVACY_PAGE, 290, 39);
    if !sites.iter().any(|reference| {
        reference.function == builder && builder.checked_add(0x3e) == Some(reference.line.addr)
    }) || call(scan, builder, 0x4c)? != store.read_wrapper
    {
        return None;
    }

    // The builder releases its State read after calling this predicate, then
    // passes the result to the native switch as its checked value. Prove the
    // selected jump-table branch and its complete path through the return.
    // mov ecx, displacement / add rcx, [guard]. Reject changes to either
    // the base or the field rather than interpreting a nearby setting.
    if scan.read(builder.checked_add(0x59)?, 1)? != [0xb9]
        || scan.read(builder.checked_add(0x5a)?, 4)? != (GUARD_SETTINGS as u32).to_le_bytes()
        || scan.read(builder.checked_add(0x5e)?, 4)? != [0x48, 0x03, 0x4d, 0xe0]
    {
        return None;
    }
    let value = call(scan, builder, 0x65)?;
    if scan.read(value, 0x21)?
        != b"\x44\x8a\x81\x0a\x06\x00\x00\x48\x8b\x81\x38\x03\x00\x00\x0f\xb6\xd2\x4c\x8d\x0d\x15\xae\x84\x09\x49\x63\x14\x91\x4c\x01\xca\xff\xe2"
    {
        return None;
    }
    let table = lea(scan, value, 0x11)?;
    let branch = table_target(scan, table, usize::from(ACTIVITY_PRIVACY))?;
    if scan.read(branch, 0x13)?
        != b"\x83\xb9\x70\x01\x00\x00\x02\x0f\x94\xc2\x80\xb9\x00\x02\x00\x00\x00\xeb\x77"
    {
        return None;
    }
    let tail = branch.checked_add(0x8a)?;
    let end = tail.checked_add(0xd9)?;
    (scan.is_code(tail)
        && scan.read(tail, 10)? == b"\x0f\x95\xc0\x08\xd0\xe9\xcf\x00\x00\x00"
        && scan.is_code(end)
        && scan.read(end, 3)? == b"\x24\x01\xc3")
        .then_some(value)
}
