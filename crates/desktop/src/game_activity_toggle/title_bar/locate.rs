//! The native workspace title-bar controls on Phoenix 2.0.101989 and 2.0.102170.
use super::Prepared;
use crate::{
    command_runtime::official_locators::{Build, Digest},
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86;

const TITLE_BAR: &[u8] = b"title-bar\0";
const SOURCE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-title-bar/src/title_bar.rs";
const TITLE_BAR_ID: usize = 0x3161;
const WITH_INBOX: usize = 0x3af9;
const WITH_HELP: usize = 0x3b62;

/// Exact bodies indexed by [`Build`]. Every size, call offset, literal and
/// source check is shared; 2.0.102170 only relocated the embedded addresses.
const OUTER: Digest = [
    "1b37fcf27ba8b7a383f31d308340879ecda6a80149d0d704810cfe682071fc14",
    "982eaa97ee6888ca3d0c42c71574ee18edc7267fab31bc3235e9c6d15671b8d0",
];
const INBOX: Digest = [
    "32f61b883bebb290b8cb6e20d3dfd217578024e99de4b46436d0ef2c05a03539",
    "84256e11f2de2721f7ab63c079a15b40dd783c33eeb067b070b36787cf7bec86",
];
const INBOX_CHILD: Digest = [
    "0234031f3aad911ea780c7a30ce82ea590d9c779e49d72b6405882e234ec69bd",
    "3d688f197453436f449dd6f246727ce2041a50e0fc5c6f689411131cba8b7abd",
];
const HELP: Digest = [
    "ef6141ad284dfd9257384e196655765745ae452ac0a2ee02579b8624ec140d5a",
    "8255a288c0c6780653ed88bf9bed3b88f2cce5d0ac409bd9bbb603779aa2111a",
];
const HELP_CHILD: Digest = [
    "1979ca6ee1e0ed8d4637b55e4972dd7f8b59750b8879ab28b698a1d49d2d0f46",
    "5e8457f505f263d13115e663a38c41c0d51003ae5233e1f59607cf4054e091c0",
];
const PUSH: Digest = [
    "716bda6cbda11e36329e5ed996db97a975c05d92480c5f5a11f713bca85df86e",
    "7061027928376ea99bf2bc9df9129bd28e8b1c3af05d801e38c6891f6661db38",
];
const INBOX_BUTTON: Digest = [
    "aa983d3362732845d34ec8f32d67ef0830c74aea02965229ccb6f8d146fe4f4f",
    "03f870b4f7349c5d14aca70ebf04cf235a7963690960ccff02e5b22e9ee1c322",
];
const HELP_BUTTON: Digest = [
    "70cbf564e0c26afbde82cbf836ce503d949949b57ce44dcbd7421feab01ce79f",
    "5e79460f23600399c8de2e9aad37c0dc043a003cfff876e7f9af1469bd0853ad",
];
const SETTER: Digest = [
    "85d7acb95a5ef9f24ef4c95dbe33be4dc44e313ceb4c58b1b4cf6d33dd8b2ace",
    "632a93aa6a79bd25b5da739dff014bc9fd0e8419ddc8603efbbc40e3bb7da6da",
];
const DIV: Digest = [
    "d22bbf19e9546dee55c8238ce27904f9ef3cdcdd4f95408861c2386ee9b493db",
    "304b788b5b9ec3ac1179f0ba8e1849c226cb6cdc0f81ee8b8853303bffd5e5c0",
];
const ACCESSOR: Digest = [
    "4b3a4af553bd1966d045c1e8a0d08d50ca06dae2fe01419ef41d24092b409524",
    "f8f6273db166982c7bd56b6e369bd848d9fd420948a1c9dab080b0e9c8a7221d",
];

pub(super) fn find(scan: &ReferenceScan<'_, '_>, into_any: usize) -> Option<Prepared> {
    let mut matched = None;
    for label in scan.find_bytes_iter(TITLE_BAR) {
        for reference in scan.code_refs(label..label.checked_add(1)?) {
            let outer = reference.function;
            if reference.line.addr.checked_sub(outer) != Some(TITLE_BAR_ID) {
                continue;
            }
            // The label-anchored owner body names the signed build.
            let Some(build) = Build::ALL
                .into_iter()
                .find(|&build| pinned(scan, outer, 0x3e2d, OUTER[build as usize]).is_some())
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
    // The pinned owner reads the Window key from its fourth argument and
    // stores that same pointer at capture +0x38. The fifth argument is the
    // Workspace Context, captured at +0x20, whose first field is App.
    let window_key = b"\x8b\x88\x58\x39\x00\x00\x89\x8d\xe0\x13\x00\x00\x8b\x80\x5c\x39\x00\x00";
    if rip(scan, outer + TITLE_BAR_ID, b"\x48\x8d\x15")? != label
        || scan.read(outer + 0x4d3, window_key.len())? != window_key
        || !source_at(scan, label + 0x10, 1500, 13)?
    {
        return None;
    }

    // Both conditional controls move the same 0x88-byte row into their
    // normal return slots. Their internal append thunks must agree.
    let inbox = call(scan, outer, WITH_INBOX)?;
    pinned(
        scan,
        inbox,
        0x3f6,
        INBOX[build as usize],
    )?;
    if !literal(
        scan,
        inbox + 0x1a3,
        b"\x48\x8d\x0d",
        b"title-bar-inboxinbox-target",
    )? || !source(scan, inbox + 0x321, b"\x4c\x8d\x05", 1565, 32)?
    {
        return None;
    }
    let inbox_child = call(scan, inbox, 0x37e)?;
    pinned(
        scan,
        inbox_child,
        0x61,
        INBOX_CHILD[build as usize],
    )?;
    let append = call(scan, inbox_child, 0x3f)?;

    let help = call(scan, outer, WITH_HELP)?;
    pinned(
        scan,
        help,
        0x231,
        HELP[build as usize],
    )?;
    if !literal(scan, help + 0x6d, b"\x4c\x8d\x05", b"help-linkHelpHELPhelp")?
        || !source(scan, help + 0x52, b"\x48\x8d\x15", 1577, 25)?
    {
        return None;
    }
    let help_child = call(scan, help, 0x208)?;
    pinned(
        scan,
        help_child,
        0x61,
        HELP_CHILD[build as usize],
    )?;
    if call(scan, help_child, 0x3f)? != append || scan.read(append, 4)? != b"\x48\x83\xc1\x40" {
        return None;
    }
    let push = x86::jump_target(scan, scan.read(append + 4, 5)?, append + 4)?;
    pinned(
        scan,
        push,
        0x1ed,
        PUSH[build as usize],
    )?;

    let site = outer + WITH_INBOX;
    Some(Prepared {
        site,
        original: inbox,
        call: scan.read(site, 5)?.try_into().ok()?,
        append,
        occlude: occlude_div(scan, build, inbox, help)?,
        into_any,
    })
}

fn occlude_div(scan: &ReferenceScan<'_, '_>, build: Build, inbox: usize, help: usize) -> Option<usize> {
    // Both title controls set HitboxBehavior::BlockMouse on the Div
    // embedded in their 0x2d8-byte control. Follow the common setter
    // to the Div's own Interactivity accessor.
    let inbox_button = pinned_call(
        scan,
        inbox,
        0x148,
        0xb7,
        INBOX_BUTTON[build as usize],
    )?;
    let help_button = pinned_call(
        scan,
        help,
        0x1b3,
        0xaa,
        HELP_BUTTON[build as usize],
    )?;
    let setter = pinned_call(
        scan,
        help_button,
        0x7f,
        0x46,
        SETTER[build as usize],
    )?;
    let embedded = call(scan, setter, 0x1d)?;
    if call(scan, inbox_button, 0x8b)? != setter
        || scan.read(embedded, 7)? != b"\x48\x81\xc1\xd0\x01\0\0"
    {
        return None;
    }

    // Use the native 0x88-byte Div specialization on our outer container.
    // It must set the same byte to 1, use the same accessor and move the
    // result through the same native copy as the stock controls.
    let store_and_size = b"\xc6\x80\xef\x04\0\0\x01\x41\xb8\x88\0\0\0";
    let mut stores = scan.find_bytes_iter(store_and_size);
    let div = stores.next()?.checked_sub(0x23)?;
    pinned(
        scan,
        div,
        0x46,
        DIV[build as usize],
    )?;
    let accessor = pinned_call(
        scan,
        div,
        0x1d,
        0x35,
        ACCESSOR[build as usize],
    )?;
    let jump = embedded.checked_add(7)?;
    (stores.next().is_none()
        && x86::jump_target(scan, scan.read(jump, 5)?, jump)? == accessor
        && scan.read(setter + 0x23, 7)? == &store_and_size[..7]
        && call(scan, setter, 0x37)? == call(scan, div, 0x37)?)
    .then_some(div)
}

fn literal(scan: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8], text: &[u8]) -> Option<bool> {
    Some(scan.read(rip(scan, at, opcode)?, text.len())? == text)
}

fn source(
    scan: &ReferenceScan<'_, '_>,
    at: usize,
    opcode: &[u8],
    line: u32,
    column: u32,
) -> Option<bool> {
    source_at(scan, rip(scan, at, opcode)?, line, column)
}

fn source_at(
    scan: &ReferenceScan<'_, '_>,
    location: usize,
    line: u32,
    column: u32,
) -> Option<bool> {
    Some(
        scan.read_usize(location + 8)? == SOURCE.len()
            && scan.read_u32(location + 16)? == line
            && scan.read_u32(location + 20)? == column
            && scan.read(scan.read_usize(location)?, SOURCE.len())? == SOURCE,
    )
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
