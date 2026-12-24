//! Pinned native user panel and voice row on Phoenix 2.0.101989 and 2.0.102170.
use super::Prepared;
use crate::{
    command_runtime::official_locators::{Build, Digest},
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86;

const PANEL_CARD: &[u8] = b"user-panels-card";
const PANEL_SOURCE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-workspace/src\\frame_regions\\user_panel.rs";
const PANEL_CARD_ID: usize = 0x4a36;
const CONVERT_ROW_CHILDREN: usize = 0x6b95;

/// Exact bodies indexed by [`Build`]. Every size, call offset, literal and
/// source check is shared; 2.0.102170 only relocated the embedded addresses.
const OUTER: Digest = [
    "882dcd41fd806a3df00d6cbcd0760f290c9e3ba3979f40732e11c494d3a6180e",
    "25f49e620cca38651a05d7b715f4442c25b6016ef186bad955386e251ec54c07",
];
const PANEL: Digest = [
    "e66057a84eaf5ee3a18fd751a6eb77f7182baccaa240e7d51c4e92954e812636",
    "c77dbcfb5868a15b4ae9116f66ea2a512ac089b01d3269c9477d3b1d18ac8373",
];
const REGION: Digest = [
    "765a63b50da9eabf431af62f1c5471da7cfa743e65038fc251402191f847d2ed",
    "b352dd38220df6d23c8eb4412b6ecfba3dba27fae2da6235af256a9687cddbf0",
];
const ROW: Digest = [
    "6d29ce96be14efeda17ef124c8a12ca8b3d2ef0d390a16dd550dd54d500c9934",
    "13ddd2b8b555692b7b53ae84108834c38d590d3f58ae76f6fcc4e474578f1dec",
];
const VOICE: Digest = [
    "de6231d02165c2f52b4336d785250c14e61bceba285ff3cb77a46a0919c28497",
    "35ca15ce4750e113789ffdf8516e9acdabeabaa369d9a8d2ee060ff121af731d",
];
const ADD: Digest = [
    "660335722c489655029463c0dc007d6703b21f03be7eea3d5c99e6e5f4ed0275",
    "ac579f032cbd6804adbf81a9989f62f535d6d3e317087e782d90e6762fab5595",
];
const ADD_INNER: Digest = [
    "dce6c893a63a236da3a922a5da9f32776150b5f7e241d9b81a6be750a31074f8",
    "70fa172a42c22b5835d7e4acf43d1dfcd515a9062313e5a22598df1223374ce9",
];
const ID: Digest = [
    "91aac659c896339c276bdccc173df325a890e38f9c4132f34266bf209a7e1b1b",
    "ebe7c2121c44c93eada76641171eb90654f8b986b0634e15000ff1bc96505ead",
];
const STRING: Digest = [
    "d197221597115919e010ef4521b9eb1b96284ed915b64f15f4e55b453e7d9ac7",
    "12a4c8034e67c267e5e0974dfa075a92da2ecec736ed8d5cdf0e39d6f792dcec",
];
const STRING_INNER: Digest = [
    "8d18be17a191912716d1864029cf8b23a86f66656c96a217e060d55c8cc83487",
    "c4fa3149f008f52f259211370cfe747876b3679da3d398af6f23b51a7be666a8",
];
const COPY_DATA: Digest = [
    "2b7a2cb905cd4eb6ac2211ed67982636592659c3d1a60ca4a6dde539a1f8d557",
    "71049f0ef4bc666dd689017383934d55d6340a71198c2cb0f83b7b274cf719be",
];
const WINDOW: Digest = [
    "27278f816e065ac9e6d9da954049f1e2a36140759bfdb71c531be901d847dd24",
    "c6d0673122eba318190747ac194285d2665482c8edc725589c45ecfbffc83af5",
];
const THEME: Digest = [
    "ffaf59db65891eb53709f34a024a63ab87c56e94b699d54836a51f73ff728918",
    "47922e5d29d054b19026a0c318545543d8f00869f60102ab70ed682578dd6d84",
];
const THEME_GLOBAL: Digest = [
    "b9e17aef2603c1abfb64c2c5acf0cfb0f944907e4c356d551465775a8f21532a",
    "4213be9b692ebe97d49512a22c9caebdeefed804fe84d15293d73c841554ea9f",
];
const CARD: Digest = [
    "1f12d87a31d61cc4972552654c56cb7c39954e654559be6806d51817a23a9b6d",
    "0717fd651a1af2352ff7796c4449e47be472504d1a808d1560b53cd40df1426c",
];
const BOXED: Digest = [
    "92ce2c70386f84f5ce6991caff937ab08df228c399416d329ad71274836008bb",
    "b765ad7acbfb3c723f77bcb19204dda6b34eb4d47c7d5808b04900dadb19cec3",
];
const DISPATCH: Digest = [
    "684cf0b3d5eb777119f9f35db5aa4db3a1a583434339220a638e4ca3152341fd",
    "672ca1e1b01632fa7fc606751288ebb684521ba3d789138de183734583c0a158",
];
const DIV: Digest = [
    "e3bbcfb5d64ed105aeac25c967627d02e84b5b30d5efe5961ed4cda65098bea7",
    "f0d7c08425771d27e23ad4fb1b8835e23e92bf580637faee723a065fd0e46c96",
];
const PLAIN: Digest = [
    "b7618e78c396717f21f8c976ce94ed9116c0ff7f9e5bd99b3eca9a19703150ff",
    "c4b83da8b36c19b2370787d11278b899dd8cdc77b93571c65365289feef1de7f",
];
const CHILD: Digest = [
    "c1427b70f43d9ad1e9bdcd5dca6af476273ff3e3baf397906b63abe4b3759e18",
    "c1427b70f43d9ad1e9bdcd5dca6af476273ff3e3baf397906b63abe4b3759e18",
];
const CHILD_INNER: Digest = [
    "545d92f518eacab29570ca03d005fe71d3424c03ffef49d8feb20e035e8d4998",
    "a26acb9fbe445d66206c4212a451a93d4cb31f8bc39fd55831c4e114eec28f4f",
];
const EXTEND: Digest = [
    "af79b823002e524dcbf179fc9beaa467d2ea9d30a7851253f3f7ed0af5234c57",
    "dbef13ffa315a055425c2faf4c2da523e85a742a01a535ed181735a7fb4a679b",
];
const EXTEND_INNER: Digest = [
    "9b23b8984abd58f207982fa885dc29ea9ce91d5769e11cf02f048325ce337a7a",
    "c8b1b726a4867b3f28dc709a709bc300d35b641db0ff42f4afe6c8a5995a401f",
];
const APPEND: Digest = [
    "716bda6cbda11e36329e5ed996db97a975c05d92480c5f5a11f713bca85df86e",
    "7061027928376ea99bf2bc9df9129bd28e8b1c3af05d801e38c6891f6661db38",
];
const CLASSIFY: Digest = [
    "1d97f725ca1f308a17fdcd7ad523f6dd51c743e12f75c279fa38060646dbe3c2",
    "b6ac6c09986fd788b0c2c64178f27e21a8cc51f5f0c3bfb81912d8c1b515eb2d",
];
const ALTERNATE: Digest = [
    "4a8a6dcdb6e2804b97187dd0de1a8de05e6d5b485b16139a616e5a3fa42a40bd",
    "e63fd3e04e8f749531037073b4db1fd4e9401d7b371d35c48102dd8ad0621bae",
];
const CREATE: Digest = [
    "c0e4174ee0c854360c58bd2201f62774112386b573df5b3555a687e2ff2ff9ac",
    "654156417a910be8bb9b78831d1331bf56833a13fb455d887d2421b09b714e41",
];
const ELIGIBLE: Digest = [
    "57e6fd0baed2854b5878cbfafb74751b66c73ffac05c6ce741bcaf2eb8978cd5",
    "57e6fd0baed2854b5878cbfafb74751b66c73ffac05c6ce741bcaf2eb8978cd5",
];
const FULL: Digest = [
    "19a9644a96bf23b623fc6d47f84764b238527a29112b3cb00569b2b4da64c4fa",
    "117d70160dbca180b50e388167f7791e5c2799789203d028d1a72a51301c26d2",
];
const SHARED: Digest = [
    "7dba4c48bfb9f4097911a17ed3ade1a3ab54054854612104c84fea4b143ab0b6",
    "7dba4c48bfb9f4097911a17ed3ade1a3ab54054854612104c84fea4b143ab0b6",
];
const SHARED_INNER: Digest = [
    "2786f1f742811e0afa5446a9dbea7f222ec1d2d7b7585e6220439b52cae77f6f",
    "c0860941abf728bd45a43e7096a88c57ea80168b2f8d9e00dd9af4497fa1cfbf",
];
const SINGLE: Digest = [
    "7b529536f51ce8897c93f8028b9e435b1c45d546ab570f407fc22ca67e9f5b13",
    "d6cadc38610c6de4f909364215daf98295b97b57c8f102b90664cbd969db8144",
];

pub(super) fn find(scan: &ReferenceScan<'_, '_>, into_any: usize) -> Option<Prepared> {
    let mut matched = None;
    for label in scan.find_bytes_iter(PANEL_CARD) {
        for reference in scan.code_refs(label..label.checked_add(1)?) {
            let outer = reference.function;
            if reference.line.addr.checked_sub(outer) != Some(PANEL_CARD_ID) {
                continue;
            }
            // The label-anchored outer body names the signed build.
            let Some(build) = Build::ALL
                .into_iter()
                .find(|&build| pinned(scan, outer, 0x5864, OUTER[build as usize]).is_some())
            else {
                continue;
            };
            if matched
                .replace(verify(scan, build, outer, label, into_any)?)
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
    build: Build,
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
        PANEL[build as usize],
    )?;
    verify_voice_row(scan, build, panel)?;

    // The workspace supplies Window and App as the sixth and seventh arguments
    // of the panel card converter. The pinned Window witness reads its handle
    // at +0x3958. The same App goes to the Mana window-theme/global lookup.
    pinned_call(
        scan,
        outer,
        0x26e1,
        0xd4,
        WINDOW[build as usize],
    )?;
    let theme = pinned_call(
        scan,
        panel,
        0x9b,
        0x16f,
        THEME[build as usize],
    )?;
    pinned_call(
        scan,
        theme,
        0x3e,
        0x162,
        THEME_GLOBAL[build as usize],
    )?;

    // Trace the converted panel card into the recursive Leyline Div renderer.
    // These wrappers forward its live Window and App unchanged.
    let card = pinned_call(
        scan,
        outer,
        0x4a6d,
        0x10e,
        CARD[build as usize],
    )?;
    let boxed = pinned_call(
        scan,
        card,
        0xf9,
        0x523,
        BOXED[build as usize],
    )?;
    let dispatch = pinned_call(
        scan,
        boxed,
        0x323,
        0x7d8,
        DISPATCH[build as usize],
    )?;
    let div = pinned_call(
        scan,
        dispatch,
        0x3f6,
        0x3aa2,
        DIV[build as usize],
    )?;
    let plain = pinned_call(
        scan,
        div,
        0x249d,
        0xbdf,
        PLAIN[build as usize],
    )?;

    // Use the fast renderer solely as a witness for the shared boxed
    // child dispatcher and the native GPUI child collection operations.
    let child = pinned_call(
        scan,
        plain,
        0x592,
        0x239,
        CHILD[build as usize],
    )?;
    if call(scan, plain, 0x9ae)? != child || call(scan, child, 0x16a)? != div {
        return None;
    }
    pinned_call(
        scan,
        child,
        0xf7,
        0x486,
        CHILD_INNER[build as usize],
    )?;
    let extend = pinned_call(
        scan,
        div,
        0x251d,
        0x121,
        EXTEND[build as usize],
    )?;
    pinned_call(
        scan,
        extend,
        0xb1,
        0x2ac,
        EXTEND_INNER[build as usize],
    )?;
    let append = pinned_call(
        scan,
        div,
        0x2ab0,
        0x1ed,
        APPEND[build as usize],
    )?;

    // The classified forms pass the row itself, its Leyline child vector,
    // a separate GPUI output SmallVec, Window and App. They either keep the
    // batch flat or wrap its children for layout before merging it.
    let classify = pinned_call(
        scan,
        div,
        0x10ef,
        0x4d7b,
        CLASSIFY[build as usize],
    )?;
    let alternate = pinned_call(
        scan,
        div,
        0x1813,
        0x2e1,
        ALTERNATE[build as usize],
    )?;
    let create = pinned_call(
        scan,
        div,
        0xd49,
        0x131,
        CREATE[build as usize],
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
        ELIGIBLE[build as usize],
    )?;
    let full = pinned_call(
        scan,
        child,
        0xed,
        0x9a1d,
        FULL[build as usize],
    )?;
    let shared = pinned_call(
        scan,
        child,
        0x129,
        0x93,
        SHARED[build as usize],
    )?;
    pinned_call(
        scan,
        shared,
        0x4c,
        0x617,
        SHARED_INNER[build as usize],
    )?;
    let single = pinned_call(
        scan,
        full,
        0x9b,
        0x154,
        SINGLE[build as usize],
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

fn verify_voice_row(scan: &ReferenceScan<'_, '_>, build: Build, panel: usize) -> Option<()> {
    let region = pinned_call(
        scan,
        panel,
        0x172,
        0x3cf,
        REGION[build as usize],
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
        ROW[build as usize],
    )?;
    literal(scan, row + 0x182b, b"\x48\x8d\x15", super::ROW_ID)?;
    let voice = pinned_call(
        scan,
        row,
        0x18b1,
        0x18f9,
        VOICE[build as usize],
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
        ADD[build as usize],
    )?;
    if call(scan, row, 0x18fd)? != add || call(scan, row, 0x1996)? != add {
        return None;
    }
    pinned_call(
        scan,
        add,
        0x57,
        0x106,
        ADD_INNER[build as usize],
    )?;

    // Both the row and its voice children have the same inline ID encoding:
    // present string tag at byte zero, byte length at +8, bytes at +9.
    let id = pinned_call(
        scan,
        row,
        0x183b,
        0x8a,
        ID[build as usize],
    )?;
    if call(scan, voice, 0x150c)? != id {
        return None;
    }
    let string = pinned_call(
        scan,
        id,
        0x20,
        0x71,
        STRING[build as usize],
    )?;
    pinned_call(
        scan,
        string,
        0x1c,
        0x113,
        STRING_INNER[build as usize],
    )?;
    let copy = call(scan, id, 0x46)?;
    let data = x86::jump_target(scan, scan.read(copy, 5)?, copy)?;
    pinned(
        scan,
        data,
        0xbb,
        COPY_DATA[build as usize],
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
