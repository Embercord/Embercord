//! Pinned native user panel and voice row on Phoenix 2.0.101989.
use super::Prepared;
use crate::{
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86;

const PANEL_CARD: &[u8] = b"user-panels-card";
const PANEL_SOURCE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-workspace/src\\frame_regions\\user_panel.rs";
const PANEL_CARD_ID: usize = 0x4a36;
const CONVERT_ROW_CHILDREN: usize = 0x6b95;

pub(super) fn find(scan: &ReferenceScan<'_, '_>, into_any: usize) -> Option<Prepared> {
    let mut matched = None;
    for label in scan.find_bytes_iter(PANEL_CARD) {
        for reference in scan.code_refs(label..label.checked_add(1)?) {
            let outer = reference.function;
            if reference.line.addr.checked_sub(outer) != Some(PANEL_CARD_ID)
                || pinned(
                    scan,
                    outer,
                    0x5864,
                    "882dcd41fd806a3df00d6cbcd0760f290c9e3ba3979f40732e11c494d3a6180e",
                )
                .is_none()
            {
                continue;
            }
            if matched
                .replace(verify(scan, outer, label, into_any)?)
                .is_some()
            {
                return None;
            }
        }
    }
    matched
}

fn verify(
    scan: &ReferenceScan<'_, '_>,
    outer: usize,
    label: usize,
    into_any: usize,
) -> Option<Prepared> {
    let source = label + 0x10;
    if rip(scan, outer + PANEL_CARD_ID, b"\x48\x8d\x0d")? != label
        || scan.read_usize(source + 8)? != PANEL_SOURCE.len()
        || scan.read_u32(source + 16)? != 605
        || scan.read_u32(source + 20)? != 5
        || scan.read(scan.read_usize(source)?, PANEL_SOURCE.len())? != PANEL_SOURCE
    {
        return None;
    }

    let panel = pinned_call(
        scan,
        outer,
        0x495b,
        0x1dc,
        "e66057a84eaf5ee3a18fd751a6eb77f7182baccaa240e7d51c4e92954e812636",
    )?;
    verify_voice_row(scan, panel)?;

    // The workspace supplies Window and App as the sixth and seventh arguments
    // of the panel card converter. The pinned Window witness reads its handle
    // at +0x3958. The same App goes to the Mana window-theme/global lookup.
    pinned_call(
        scan,
        outer,
        0x26e1,
        0xd4,
        "27278f816e065ac9e6d9da954049f1e2a36140759bfdb71c531be901d847dd24",
    )?;
    let theme = pinned_call(
        scan,
        panel,
        0x9b,
        0x16f,
        "ffaf59db65891eb53709f34a024a63ab87c56e94b699d54836a51f73ff728918",
    )?;
    pinned_call(
        scan,
        theme,
        0x3e,
        0x162,
        "b9e17aef2603c1abfb64c2c5acf0cfb0f944907e4c356d551465775a8f21532a",
    )?;

    // Trace the converted panel card into the recursive Leyline Div renderer.
    // These wrappers forward its live Window and App unchanged.
    let card = pinned_call(
        scan,
        outer,
        0x4a6d,
        0x10e,
        "1f12d87a31d61cc4972552654c56cb7c39954e654559be6806d51817a23a9b6d",
    )?;
    let boxed = pinned_call(
        scan,
        card,
        0xf9,
        0x523,
        "92ce2c70386f84f5ce6991caff937ab08df228c399416d329ad71274836008bb",
    )?;
    let dispatch = pinned_call(
        scan,
        boxed,
        0x323,
        0x7d8,
        "684cf0b3d5eb777119f9f35db5aa4db3a1a583434339220a638e4ca3152341fd",
    )?;
    let div = pinned_call(
        scan,
        dispatch,
        0x3f6,
        0x3aa2,
        "e3bbcfb5d64ed105aeac25c967627d02e84b5b30d5efe5961ed4cda65098bea7",
    )?;
    let plain = pinned_call(
        scan,
        div,
        0x249d,
        0xbdf,
        "b7618e78c396717f21f8c976ce94ed9116c0ff7f9e5bd99b3eca9a19703150ff",
    )?;

    // Use the fast renderer solely as a witness for the shared boxed
    // child dispatcher and the native GPUI child collection operations.
    let child = pinned_call(
        scan,
        plain,
        0x592,
        0x239,
        "c1427b70f43d9ad1e9bdcd5dca6af476273ff3e3baf397906b63abe4b3759e18",
    )?;
    if call(scan, plain, 0x9ae)? != child || call(scan, child, 0x16a)? != div {
        return None;
    }
    pinned_call(
        scan,
        child,
        0xf7,
        0x486,
        "545d92f518eacab29570ca03d005fe71d3424c03ffef49d8feb20e035e8d4998",
    )?;
    let extend = pinned_call(
        scan,
        div,
        0x251d,
        0x121,
        "af79b823002e524dcbf179fc9beaa467d2ea9d30a7851253f3f7ed0af5234c57",
    )?;
    pinned_call(
        scan,
        extend,
        0xb1,
        0x2ac,
        "9b23b8984abd58f207982fa885dc29ea9ce91d5769e11cf02f048325ce337a7a",
    )?;
    let append = pinned_call(
        scan,
        div,
        0x2ab0,
        0x1ed,
        "716bda6cbda11e36329e5ed996db97a975c05d92480c5f5a11f713bca85df86e",
    )?;

    // The classified forms pass the row itself, its Leyline child vector,
    // a separate GPUI output SmallVec, Window and App. They either keep the
    // batch flat or wrap its children for layout before merging it.
    let classify = pinned_call(
        scan,
        div,
        0x10ef,
        0x4d7b,
        "1d97f725ca1f308a17fdcd7ad523f6dd51c743e12f75c279fa38060646dbe3c2",
    )?;
    let alternate = pinned_call(
        scan,
        div,
        0x1813,
        0x2e1,
        "4a8a6dcdb6e2804b97187dd0de1a8de05e6d5b485b16139a616e5a3fa42a40bd",
    )?;
    let create = pinned_call(
        scan,
        div,
        0xd49,
        0x131,
        "c0e4174ee0c854360c58bd2201f62774112386b573df5b3555a687e2ff2ff9ac",
    )?;
    if call(scan, alternate, 0x179)? != create
        || call(scan, alternate, 0x1ba)? != classify
        || call(scan, alternate, 0x261)? != extend
        || call(scan, classify, 0x95a)? != child
    {
        return None;
    }

    // id() clears mask 4 at Div +0xfc. A present ID with this bit clear
    // rejects the recursive fast path, so the buttons row reaches the full
    // renderer. Both a unique Rc and a shared Rc (cloned Div data) take
    // this same route. Its single-child shortcut excludes a three-item row.
    let eligible = pinned_call(
        scan,
        dispatch,
        0x1f3,
        0xb4,
        "57e6fd0baed2854b5878cbfafb74751b66c73ffac05c6ce741bcaf2eb8978cd5",
    )?;
    let full = pinned_call(
        scan,
        child,
        0xed,
        0x9a1d,
        "19a9644a96bf23b623fc6d47f84764b238527a29112b3cb00569b2b4da64c4fa",
    )?;
    let shared = pinned_call(
        scan,
        child,
        0x129,
        0x93,
        "7dba4c48bfb9f4097911a17ed3ade1a3ab54054854612104c84fea4b143ab0b6",
    )?;
    pinned_call(
        scan,
        shared,
        0x4c,
        0x617,
        "2786f1f742811e0afa5446a9dbea7f222ec1d2d7b7585e6220439b52cae77f6f",
    )?;
    let single = pinned_call(
        scan,
        full,
        0x9b,
        0x154,
        "7b529536f51ce8897c93f8028b9e435b1c45d546ab570f407fc22ca67e9f5b13",
    )?;
    if call(scan, eligible, 0x93)? != eligible
        || call(scan, shared, 0x68)? != full
        || call(scan, child, 0xbd)? != single
        || call(scan, full, 0x16a)? != div
        || call(scan, full, 0x6a21)? != create
        || call(scan, full, CONVERT_ROW_CHILDREN)? != classify
    {
        return None;
    }

    // The full renderer takes the SmallVec out of Div +0xb0 before
    // classification. It passes the same Div data as argument one, the
    // detached vector as two, the new GPUI batch as five, and the original
    // Window and App as eight and nine.
    let address = full.checked_add(CONVERT_ROW_CHILDREN)?;
    Some(Prepared {
        address,
        original: classify,
        bytes: scan.read(address, 5)?.try_into().ok()?,
        append,
        into_any,
    })
}

fn verify_voice_row(scan: &ReferenceScan<'_, '_>, panel: usize) -> Option<()> {
    let region = pinned_call(
        scan,
        panel,
        0x172,
        0x3cf,
        "765a63b50da9eabf431af62f1c5471da7cfa743e65038fc251402191f847d2ed",
    )?;
    literal(
        scan,
        region + 0xe8,
        b"\x48\x8d\x15",
        b"user-panelsUser status and settingsUSER_ACCOUNT_REGION_A11Y_LABEL",
    )?;
    let row = pinned_call(
        scan,
        panel,
        0x158,
        0x1b0f,
        "6d29ce96be14efeda17ef124c8a12ca8b3d2ef0d390a16dd550dd54d500c9934",
    )?;
    literal(scan, row + 0x182b, b"\x48\x8d\x15", super::ROW_ID)?;
    let voice = pinned_call(
        scan,
        row,
        0x18b1,
        0x18f9,
        "de6231d02165c2f52b4336d785250c14e61bceba285ff3cb77a46a0919c28497",
    )?;
    if call(scan, row, 0x18ea)? != voice {
        return None;
    }
    literal(scan, voice + 0x2ab, b"\x4c\x8d\x3d", super::MUTE_ID)?;
    literal(scan, voice + 0x2b2, b"\x48\x8d\x05", b"user-panel-mute")?;
    literal(scan, voice + 0x105, b"\x4c\x8d\x3d", super::DEAFEN_ID)?;
    literal(scan, voice + 0x10c, b"\x48\x8d\x05", b"user-panel-deafen")?;

    // The two voice nodes and Settings are transferred to this exact row.
    let add = pinned_call(
        scan,
        row,
        0x18c4,
        0x6b,
        "660335722c489655029463c0dc007d6703b21f03be7eea3d5c99e6e5f4ed0275",
    )?;
    if call(scan, row, 0x18fd)? != add || call(scan, row, 0x1996)? != add {
        return None;
    }
    pinned_call(
        scan,
        add,
        0x57,
        0x106,
        "dce6c893a63a236da3a922a5da9f32776150b5f7e241d9b81a6be750a31074f8",
    )?;

    // Both the row and its voice children have the same inline ID encoding:
    // present string tag at byte zero, byte length at +8, bytes at +9.
    let id = pinned_call(
        scan,
        row,
        0x183b,
        0x8a,
        "91aac659c896339c276bdccc173df325a890e38f9c4132f34266bf209a7e1b1b",
    )?;
    if call(scan, voice, 0x150c)? != id {
        return None;
    }
    let string = pinned_call(
        scan,
        id,
        0x20,
        0x71,
        "d197221597115919e010ef4521b9eb1b96284ed915b64f15f4e55b453e7d9ac7",
    )?;
    pinned_call(
        scan,
        string,
        0x1c,
        0x113,
        "8d18be17a191912716d1864029cf8b23a86f66656c96a217e060d55c8cc83487",
    )?;
    let copy = call(scan, id, 0x46)?;
    let data = x86::jump_target(scan, scan.read(copy, 5)?, copy)?;
    pinned(
        scan,
        data,
        0xbb,
        "2b7a2cb905cd4eb6ac2211ed67982636592659c3d1a60ca4a6dde539a1f8d557",
    )
}

fn literal(scan: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8], text: &[u8]) -> Option<()> {
    (scan.read(rip(scan, at, opcode)?, text.len())? == text).then_some(())
}

fn rip(scan: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8]) -> Option<usize> {
    if scan.read(at, opcode.len())? != opcode {
        return None;
    }
    let field = at.checked_add(opcode.len())?;
    let displacement = i32::from_le_bytes(scan.read(field, 4)?.try_into().ok()?);
    field
        .checked_add(4)?
        .checked_add_signed(displacement as isize)
}
