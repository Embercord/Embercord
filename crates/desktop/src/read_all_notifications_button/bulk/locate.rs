//! Stock channel-bulk action evidence for Phoenix 2.0.101989 Win64.
use crate::{native_layout_read::pinned, reference_scan::ReferenceScan};
use phoenix_hook::x86;

const INBOX_VIEW: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-inbox-view/src\\notification_center.rs";
const CHANNEL_MENU: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-channel-list/src\\channel_menu.rs";
const WORKSPACE: &[u8] = b"discord_desktop_workspace::workspace::Workspace";

pub(super) struct Locations {
    pub(super) project: usize,
    pub(super) drop_pairs: usize,
    pub(super) workspace: usize,
    pub(super) identity: usize,
    pub(super) active: usize,
    pub(super) dispatch: usize,
    pub(super) finish: usize,
    pub(super) dispatch_location: usize,
    pub(super) finish_location: usize,
    pub(super) count: usize,
    pub(super) allocate: usize,
    pub(super) drop_ids: usize,
}

fn pinned_call(
    scan: &ReferenceScan<'_, '_>,
    caller: usize,
    offset: usize,
    bytes: usize,
    digest: &str,
) -> Option<usize> {
    let target = crate::native_layout_read::call(scan, caller, offset)?;
    pinned(scan, target, bytes, digest)?;
    Some(target)
}

fn source(
    scan: &ReferenceScan<'_, '_>,
    path: &[u8],
    line: (u32, u32),
    offset: usize,
    bytes: usize,
    digest: &str,
) -> Option<(usize, usize)> {
    let mut entries = scan
        .source_code_refs(path, line.0, line.1)
        .into_iter()
        .filter(|reference| {
            reference.function.checked_add(offset) == Some(reference.line.addr)
                && pinned(scan, reference.function, bytes, digest).is_some()
        });
    let reference = entries.next()?;
    entries
        .next()
        .is_none()
        .then_some((reference.function, reference.line.target?))
}

fn lea(scan: &ReferenceScan<'_, '_>, base: usize, offset: usize) -> Option<usize> {
    rip_operand(scan, base, offset, "lea ")
}

fn rip_operand(
    scan: &ReferenceScan<'_, '_>,
    base: usize,
    offset: usize,
    mnemonic: &str,
) -> Option<usize> {
    let at = base.checked_add(offset)?;
    let line = x86::disasm(scan.read(at, 7)?, at, 1).pop()?;
    (line.len == 7 && line.text.starts_with(mnemonic)).then_some(line.target?)
}

fn jump(scan: &ReferenceScan<'_, '_>, base: usize, offset: usize) -> Option<usize> {
    let at = base.checked_add(offset)?;
    let code = scan.read(at, 5)?;
    let target = x86::jump_target(scan, code, at)?;
    (code[0] == 0xe9 && scan.is_code(target)).then_some(target)
}

pub(super) fn channel_action(scan: &ReferenceScan<'_, '_>) -> Option<Locations> {
    // NotificationCenterView::update retains its Store, starts the counted read action,
    // and hands the result to the common GPUI completion wrapper.
    let (entry, dispatch_location) = source(
        scan,
        INBOX_VIEW,
        (2734, 17),
        0x570,
        0x976,
        "d27b15b4c07dfef2dff19c502ae41d41dbe214f34d8c11d7d70adf50164f1d67",
    )?;
    let (finish_entry, finish_location) = source(
        scan,
        INBOX_VIEW,
        (2734, 47),
        0x59b,
        0x976,
        "d27b15b4c07dfef2dff19c502ae41d41dbe214f34d8c11d7d70adf50164f1d67",
    )?;
    if finish_entry != entry {
        return None;
    }
    let finish = pinned_call(
        scan,
        entry,
        0x5b4,
        0x15d,
        "5c9c33a0797cadfbfa28d10146508da14dbbe0e8817bf2339860bb019587dbb1",
    )?;
    let count = pinned_call(
        scan,
        entry,
        0x536,
        0x64,
        "3525ab713eea9b6f8ac4660ae8c141b38245a7cfeedfa6c61f79dee233e3e5da",
    )?;
    let start = pinned_call(
        scan,
        entry,
        0x58e,
        0x141,
        "3ed395773c24251868197e9dfa867257535d2a92d74211635239ef413723fc79",
    )?;
    // The successful dispatch admits a task and writes tag 0x22. The inactive
    // account branch writes its distinct tag 7 through the native error builder.
    let task = pinned_call(
        scan,
        start,
        0xd3,
        0x17a,
        "81bba165ad4951770b7d6af8e497b38d3b052d91838691c66fa3182d2d4c1a17",
    )?;
    let schedule = pinned_call(
        scan,
        task,
        0x14d,
        0xa2,
        "f29371b27a40800358c9fbad9844268ea39f2ec53dcaacd3f9fdbe03d7d0604b",
    )?;
    pinned_call(
        scan,
        schedule,
        0x7d,
        0xbc,
        "d774cfc2f79b619458ba26473ae9c8b25e479c9a643ec342c2b9521a9a49f728",
    )?;
    let inactive = pinned_call(
        scan,
        start,
        0x109,
        0xed,
        "f23367c47d7e37eb9c16293e2083ca4ec107a7c667156f0ec93718a3141bbb89",
    )?;
    pinned_call(
        scan,
        inactive,
        0xc9,
        0x104,
        "59dfe5e9cf91d6a3db5a382f2ea23f962390d6ef110b47788265b79da519e17c",
    )?;
    let boxed = pinned_call(
        scan,
        start,
        0x88,
        0xa6,
        "461ec5541d23fb58adf742054040d049b1e60c6c00bfaee3d416d7ab7910df15",
    )?;
    let allocate = pinned_call(
        scan,
        boxed,
        0x42,
        0x5d,
        "96dcfd2f9a7206b705eecc507e169138cfdb1451911bed497a27e775ab352fe2",
    )?;
    let table = lea(scan, boxed, 0x63)?;
    if scan.is_code(table)
        || scan.read_usize(table.checked_add(8)?)? != 0x3b8
        || scan.read_usize(table.checked_add(16)?)? != 8
    {
        return None;
    }
    let boxed_drop = scan.read_usize(table)?;
    pinned(
        scan,
        boxed_drop,
        0x6a,
        "7abefb41b3a8463589c6cb419e0450ba58ee7e2134f152c7494610101ce1c58f",
    )?;
    let inner_drop = pinned_call(
        scan,
        boxed_drop,
        0x2d,
        0x81,
        "9ba6c9305fed3f029379774e35bd249b21d7c47a9f48d969a0557ba5c2c52ed7",
    )?;
    let drop_ids = jump(scan, inner_drop, 0x75)?;
    pinned(
        scan,
        drop_ids,
        0x2a,
        "73989ce41a57dd36445e82ead3390328cf2843a6c68b1c499680ca2aca90ffec",
    )?;
    let raw_vec_drop = jump(scan, drop_ids, 0x25)?;
    if scan.read(raw_vec_drop, 11)? != b"\xba\x08\x00\x00\x00\x41\xb8\x08\x00\x00\x00" {
        return None;
    }
    let vec_free = jump(scan, raw_vec_drop, 0xb)?;
    pinned(
        scan,
        vec_free,
        0x4e,
        "cc0a0fd85f8257ecd062548b129268864a1387b3f79154413d468009568b43a7",
    )?;
    let free = jump(scan, vec_free, 0x44)?;
    pinned(
        scan,
        free,
        0x34,
        "620bb6c8f541832442eb3cdc954c26efb43b20a0354aec38797d3a1fbd2d1f7e",
    )?;
    if rip_operand(scan, allocate, 0xc, "mov ")? != rip_operand(scan, free, 0x1a, "mov ")? {
        return None;
    }
    let action = scan.read_usize(table.checked_add(24)?)?;
    pinned(
        scan,
        action,
        0x43f,
        "7682ce983e8cc5d080d52b8b391baa0cf7e987737e08c716682f08fbf98db0a9",
    )?;

    // Read-only cache projection, then transfer its native Vec and the original borrowed
    // channel slice to the stock counted future. The inner route applies native read
    // state, queues the resulting bulk action, and releases the counted future and Vec.
    let project = pinned_call(
        scan,
        action,
        0x1e2,
        0x11b,
        "49e8e8bbf6689ab837c59075e1469fe58cabab78adf7bc9af584a89828fc1b59",
    )?;
    let pairs = pinned_call(
        scan,
        project,
        0x38,
        0x154,
        "834ca8d81a02f641a8eca7f16dcc6f4b7add220ce29e0d502e39d76d3ccbd6dc",
    )?;
    pinned_call(
        scan,
        pairs,
        0xaa,
        0x162,
        "9b0f80505d3cc7af37c0ce966ffff646547f702b02b5b29457d8b0b931062955",
    )?;
    pinned_call(
        scan,
        action,
        0x24b,
        0xd5,
        "a3c5e7d5957987aa52859be2c2687af459531ccf0c13914bbef61a001982c902",
    )?;
    let run = pinned_call(
        scan,
        action,
        0x2a6,
        0x257,
        "2d55c848e01b86d2ffa6082b139aed38b5f4e610d808e58db45cabf17f41aa74",
    )?;
    pinned_call(
        scan,
        run,
        0x161,
        0x13e,
        "ff456aeba5e8a2227af9d38c27e6ecfc763c5fa58830fdb1bd4e958524d54e40",
    )?;
    pinned_call(
        scan,
        run,
        0x1af,
        0x1e3,
        "42b9685e7110a60d314aa678f4872ab3322fa9eec46a9523f5d3345f23aa2a69",
    )?;
    let drop_pairs = pinned_call(
        scan,
        run,
        0x1d1,
        0x2a,
        "9f59c514c09b6a0f16f0469cb2b3ff6524d9e6e1bbcf2f93787fa13d92639fc7",
    )?;
    // Workspace channel-menu actions share the same counted guard and common completion
    // wrapper. They derive its account connection from the live Workspace Context.
    let (menu, _) = source(
        scan,
        CHANNEL_MENU,
        (1603, 17),
        0xb0,
        0x122,
        "5b8b2d54ccabcea5280d770416c48942e021a00a1b22efe4bcfc967b5d5d0098",
    )?;
    let call = crate::native_layout_read::call;
    if call(scan, menu, 0x51)? != count || call(scan, menu, 0x10a)? != finish {
        return None;
    }
    let key = pinned_call(
        scan,
        menu,
        0x88,
        0x15,
        "14eefd19473418d0ba70ab93ed3497ca36df589171e439a04aaabad667902c22",
    )?;
    if call(scan, menu, 0xe1)? != key {
        return None;
    }
    let checked = pinned_call(
        scan,
        key,
        4,
        0x7c,
        "85d83ebdad651b06d6dd622db44d85db42e16fb3e4a23c0076c0350780fe114d",
    )?;
    if scan.read(lea(scan, checked, 0x21)?, WORKSPACE.len())? != WORKSPACE {
        return None;
    }
    let workspace = pinned_call(
        scan,
        checked,
        0x17,
        0x24e,
        "9e88907cf7f69d7c58f9db174af2e5417ff545436667bf206d19617f44b8051b",
    )?;
    let pair = jump(scan, key, 0x10)?;
    pinned(
        scan,
        pair,
        0x1e,
        "70c4efadf691281304d8b2fa4b630e7ae27f32e7e241d0766b6e8d986e13225c",
    )?;
    let identity = call(scan, pair, 0xd)?;
    const IDENTITY_PREFIX: &[u8] = b"\xb8\xb0\x0e\x00\x00\x48\x03\x01\x48\x89\xc1";
    if scan.read(identity, IDENTITY_PREFIX.len())? != IDENTITY_PREFIX
        || scan.read(jump(scan, identity, 0xb)?, 4)? != b"\x48\x8b\x01\xc3"
    {
        return None;
    }
    let active = pinned_call(
        scan,
        start,
        0x50,
        0x55,
        "dc32a34e2fd054e0932b474e317a45f8988d10127ab4334feaa95b2842b3ff29",
    )?;
    if call(scan, active, 0x35)? != identity {
        return None;
    }
    Some(Locations {
        project,
        drop_pairs,
        workspace,
        identity,
        active,
        dispatch: start,
        finish,
        dispatch_location,
        finish_location,
        count,
        allocate,
        drop_ids,
    })
}
