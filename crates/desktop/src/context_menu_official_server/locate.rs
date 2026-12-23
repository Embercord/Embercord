//! Signed Phoenix 2.0.101989 server-menu conversion and target witnesses.
use super::*;
use crate::native_layout_read::{call, pinned};
use embercord_core::install::sha256;
use phoenix_hook::x86;

const HEADER_OWNER: usize = 0x3c7483a;
const HEADER_BUILDER: usize = 0x122eef57;
const HEADER_CONVERT: usize = 0x3c3356a;
const DESCRIPTOR_CONVERT: usize = 0x3c2aea3;
const CAPTURE: usize = 0x150f74;
const CAPTURE_TABLE: usize = 0x1462b4c8;

// Function fingerprints cover the reviewed Win64 argument flow, branches,
// ownership transfers and return shapes. Externally referenced data is checked
// separately. An unknown layout contributes nothing.
#[rustfmt::skip]
const WITNESSES: &[(usize, usize, &str)] = &[
    (HEADER_OWNER, 0xe6, "e297292fabbf7982a2c78fdfceca824453634f9f927469b25f232b04543ff377"),
    (HEADER_BUILDER, 0x1841, "a3d72bd13ce2698c8a2c51d835df4ee581feab5ead89e9d71156c1604d737939"),
    (HEADER_CONVERT, 0x91, "3d73ed7170c6e1022722fb4d8a2fde0961e674f0cdfddc7c7b29dd37c44631ba"),
    (DESCRIPTOR_CONVERT, 0xb6b, "0b1120dd18585103193e3c4819d86978ecee75b6d4fb4f773cd9e7586e07170d"),
    (CAPTURE, 0x48, "1116e2d0fd2a85b39a92d70388102761ad3a201644a366db98a0cb890d5b2c0e"),
    (0xda88359, 0x17d, "07e794e38cc7a318bd8b10a0dcdad6399d47b951c1ffc3905cee8ac3c383be0c"), // privacy item ID and owned label
    (0x3c50970, 0x35, "6658840a81d643d2fc3350867a317c8b50f3c516bb7a1e4c571b83df7ca4a427"),
    (0x3c6a5a0, 0x5b, "fbe9b8b6a012137e020021c35d87de700a6954c0dff41031516b3e95c5e3f9b7"),
    (0x8d4bc09, 0xae, "1371f1b3239fc8b4840ee8203f81a3f45ff715ef5dc59cd109d7309effef8bdb"), // Vec post-processing
    (0x8c19d42, 0x2b6, "b128778ab988e8f53fb309ab81a57f9f6759e563b910531f5a16cfde600b35f9"), // shared Vec drop
    (0x3d3cbfc, 0xff5, "40ee993889da10a484f8515e7c810fc33c806ba46f34f549dd3c9ad6daab4741"), // guild-header-menu control
    (0x3c435c8, 0x9a, "4bb1667ab3c739f30432e153f7e91b6624f8cf05b44e08ed939a0b949f386fde"), // context-menu wrapper
    (0x3c439f3, 0x2d9, "9de4c9ecaa6007328b7a157b41113de6a2c6199cd98a9a4098beae88dc78e4b1"), // pointer listener
    (0x3bf5887, 0xb6, "a90d1f7460f3cf037d2ec75ab84b9bd3107eef55d37eb227a1b50198b35fbb5b"), // register listener
    (0x3c68ba0, 0xbb, "5ee3a9a3e2f63426dd9ee729fc3c07c0a336ec68776f38b962c30e3d3a1fa35f"), // pointer dispatch
    (0x3c4ef25, 0x13c, "c64821a389158035014ae342d233e96fbffae3984f33dc814873d9d1824af9cf"), // open guild context menu
    (0x3ca736f, 0x121, "736135578e7f915c578ca1981dae2777e4feb0a4b0396ea9704ce8e5126b49de"), // workspace update bridge
    (0x3cef720, 0x156, "3a5c4561bf78ebe330233c2d82e55ff414526267528dd7cf3161e06ef96dc804"), // workspace update
    (0x3cca675, 0xbe, "14f297e480e7a05763240f40436bf5f1457fd3bd60e537f2452264b55b69496f"), // stock popup owner
];

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    (menu, contribution): (&locators::Metadata, &locators::ContributionMetadata),
) -> Option<Prepared> {
    let (base, _, _) = scan.pdata?;
    base.checked_add(0x1a54_0000)?;
    let at = |rva| base + rva;
    let action = &contribution.action;
    if x86::Abi::of(scan) != x86::Abi::Win64
        || scan.pointer_width != 8
        || menu.item_bytes != ITEM_BYTES
        || !matches!(menu.insertion, locators::Insertion::Grow(grow) if grow == at(0x8a33990))
        || action.action_tag != ACTION
        || action.props_offset != 0x20
        || action.props_bytes != 0x1f0
        || action.item_drop != at(0x8bc0ef5)
        || contribution.ui.context_app_offset != 0
        || WITNESSES
            .iter()
            .any(|&(rva, bytes, digest)| pinned(scan, at(rva), bytes, digest).is_none())
    {
        return None;
    }
    let owner = at(HEADER_OWNER);
    let builder = at(HEADER_BUILDER);
    let converter = at(HEADER_CONVERT);
    let site = owner + 0xbf;
    let table = at(CAPTURE_TABLE);
    let read = |rva, expected: &[u8]| scan.read(at(rva), expected.len()) == Some(expected);
    if call(scan, owner, 0x5b)? != builder
        || call(scan, owner, 0x68)? != at(CAPTURE)
        || call(scan, owner, 0xbf)? != converter
        || call(scan, converter, 0x5c)? != at(DESCRIPTOR_CONVERT)
        || call(scan, at(DESCRIPTOR_CONVERT), 0x1b0)? != action.props_new
        || call(scan, builder, 0xe89)? != at(0xda88359)
        || call(scan, at(0x8c19d42), 0x145)? != action.item_drop
        || !read(0x1a534cb1, b"Privacy SettingsPRIVACY_SETTINGS")
        || !read(0x1a534a8a, b"privacy")
        || !read(0x14639398, b"guild-header-menu")
        || scan.read_usize(table)? != 0
        || scan.read_usize(table + 8)? != 8
        || scan.read_usize(table + 16)? != 8
    {
        return None;
    }
    for (caller, offset, callee) in [
        (0x3d3cbfc, 0x552, 0x3c435c8),
        (0x3c435c8, 0x87, 0x3c439f3),
        (0x3c439f3, 0x187, 0x3bf5887),
        (0x3c68ba0, 0x99, 0x3c4ef25),
        (0x3c4ef25, 0x10f, 0x3ca736f),
        (0x3cef720, 0x117, 0x3cca675),
        (0x3c50970, 0x1b, HEADER_OWNER),
        (0x3c6a5a0, 0x2c, HEADER_OWNER),
    ] {
        if call(scan, at(caller), offset)? != at(callee) {
            return None;
        }
    }
    for (slot, target) in [
        (0x14622f10, 0x3c68ba0),
        (0x14633da0, 0x3cef720),
        (0x14625530, 0x3c6a5a0),
        (0x14625538, 0x3c50970),
    ] {
        if scan.read_usize(at(slot))? != at(target) {
            return None;
        }
    }

    Some(Prepared {
        header_call: Call {
            address: site,
            bytes: scan.read(site, 5)?.try_into().ok()?,
        },
        header_converter: converter,
        header_capture_table: table,
        chevron: info_icon(scan, base).and_then(|icon| chevron::prepare(scan, base, icon)),
    })
}

fn info_icon(scan: &ReferenceScan<'_, '_>, base: usize) -> Option<u16> {
    // The shared hosted icon accessor multiplies its u16 discriminant by
    // eighty and projects the same descriptor's SVG path.
    let accessor = base + 0xd3af9db;
    let bytes = scan.read(accessor, 0x1f)?;
    if sha256(bytes) != "89fa4dfd3798162d8d95355f22dd9f81f6c5ad2ff0f5d18f5d27c35e51d03716" {
        return None;
    }
    let table = x86::disasm(bytes, accessor, 8).get(3)?.target?;
    let icon = 123u16;
    let entry = table + usize::from(icon) * 80;
    let name = b"CircleInformation";
    let path = b"icons/CircleInformation.svg";
    let asset = scan.read_usize(entry + 16)?;
    (scan.read_usize(entry + 8)? == name.len()
        && scan.read(scan.read_usize(entry)?, name.len())? == name
        && scan.read_usize(asset + 32)? == path.len()
        && scan.read(scan.read_usize(asset + 24)?, path.len())? == path)
        .then_some(icon)
}
