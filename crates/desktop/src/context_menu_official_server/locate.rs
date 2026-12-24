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

// Phoenix 2.0.102170 keeps these bodies at the same RVAs and sizes; only
// relocated bodies differ. The header builder and the privacy item moved, so
// they are reached through the pinned owner. Data owners moved too and are
// read from instructions inside the pinned bodies.
#[rustfmt::skip]
const WITNESSES_102170: &[(usize, usize, &str)] = &[
    (HEADER_OWNER, 0xe6, "841a16fbacad052e836c76efb89203fe8ac811641c8b1aa6cd7045af0c05fa20"),
    (HEADER_CONVERT, 0x91, "3d73ed7170c6e1022722fb4d8a2fde0961e674f0cdfddc7c7b29dd37c44631ba"),
    (DESCRIPTOR_CONVERT, 0xb6b, "01d2bff009e562d1855dd50d90fd2760bfb92a3919c67e58b0bf819a8d7445a8"),
    (CAPTURE, 0x48, "e055e671eecdb8d484e46a2aad5ae3f8a79904afad84418514ed0c9e54721b75"),
    (0x3c50970, 0x35, "6658840a81d643d2fc3350867a317c8b50f3c516bb7a1e4c571b83df7ca4a427"),
    (0x3c6a5a0, 0x5b, "fbe9b8b6a012137e020021c35d87de700a6954c0dff41031516b3e95c5e3f9b7"),
    (0x8d4bc09, 0xae, "3e65715532bf54043d5f4f820d250644360018a1dcaa1d7f507c5ba4ce7b90ab"), // Vec post-processing
    (0x8c19d42, 0x2b6, "ad8b546c143f5e66485ef43630ed03fa5fd9106b561f75b6641e0b065a70e4f2"), // shared Vec drop
    (0x3d3cbfc, 0xff5, "879c7bb98c50975ea38e1293abe18b3c245edc8d114f7d6a882e8a6df912b120"), // guild-header-menu control
    (0x3c435c8, 0x9a, "48e79aede47791931c24fb74a06a0fd78fe0d3f4af07cc4b17c361cb94ec25eb"), // context-menu wrapper
    (0x3c439f3, 0x2d9, "da91585df10325ec439b2aac0079c86811a8a6b62874a40ec679fcf4bb58016c"), // pointer listener
    (0x3bf5887, 0xb6, "ae091006b6e28d4b382d0d4fd07e4a4e164f22190f6313e8920ed08dacba7d18"), // register listener
    (0x3c68ba0, 0xbb, "5ee3a9a3e2f63426dd9ee729fc3c07c0a336ec68776f38b962c30e3d3a1fa35f"), // pointer dispatch
    (0x3c4ef25, 0x13c, "d0953dbe6dff3bba3ec24f6541d54d586bd9ec61709a572da607b9bf47272215"), // open guild context menu
    (0x3ca736f, 0x121, "56e41be8adfb087fe8db5ded043703d364045c4e119e4fa6c031290cf29f9571"), // workspace update bridge
    (0x3cef720, 0x156, "cdb04db1347dbaf7bd87fc41dca2e26115a2e0286ff38892319140d7ccb62292"), // workspace update
    (0x3cca675, 0xbe, "24c519d8615af9d3799330e6e7242e1ca9b6d7ca457976345b2aef8b34cc6c9e"), // stock popup owner
];
const BUILDER_102170: &str = "22266200fc5b00b06fc6d3b559dc012da4c0bd27da8bc6b7d086ba0c4def2b0b";
const PRIVACY_ITEM_102170: &str = "0047df819652c915181a1c0cc5e5cafa6c2625ea542a8e5bb7d27a39e37e1dc3";

/// Code and data owners that moved between the signed builds.
struct Owners {
    builder: usize,
    privacy_item: usize,
    capture_table: usize,
    privacy_label: usize,
    privacy_id: usize,
    header_menu: usize,
    /// Pointer dispatch, workspace update and both stock popup slots.
    slots: [(usize, usize); 4],
}

fn owners_101989(at: impl Fn(usize) -> usize) -> Owners {
    Owners {
        builder: at(HEADER_BUILDER),
        privacy_item: at(0xda88359),
        capture_table: at(CAPTURE_TABLE),
        privacy_label: at(0x1a534cb1),
        privacy_id: at(0x1a534a8a),
        header_menu: at(0x14639398),
        slots: [
            (at(0x14622f10), 0x3c68ba0),
            (at(0x14633da0), 0x3cef720),
            (at(0x14625530), 0x3c6a5a0),
            (at(0x14625538), 0x3c50970),
        ],
    }
}

fn owners_102170(scan: &ReferenceScan<'_, '_>, at: impl Fn(usize) -> usize) -> Option<Owners> {
    let lea = |site: usize| {
        let line = x86::disasm(scan.read(site, 7)?, site, 1).pop()?;
        line.target
            .filter(|_| line.len == 7 && line.text.starts_with("lea "))
    };
    let owner = at(HEADER_OWNER);
    let builder = call(scan, owner, 0x5b)?;
    pinned(scan, builder, 0x1841, BUILDER_102170)?;
    let privacy_item = call(scan, builder, 0xe89)?;
    pinned(scan, privacy_item, 0x17d, PRIVACY_ITEM_102170)?;
    let dispatch = lea(at(0x3bf5887) + 0x4c)?;
    let update = lea(at(0x3ca736f) + 0x8a)?;
    let popup = lea(at(0x3cca675) + 0x4d)?;
    Some(Owners {
        builder,
        privacy_item,
        capture_table: lea(owner + 0x76)?,
        privacy_label: lea(builder + 0xe08)?,
        privacy_id: lea(builder + 0xe6e)?,
        header_menu: lea(at(0x3d3cbfc) + 0x4fd)?,
        slots: [
            (dispatch + 0x18, 0x3c68ba0),
            (update + 0x20, 0x3cef720),
            (popup + 0x18, 0x3c6a5a0),
            (popup + 0x20, 0x3c50970),
        ],
    })
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    (menu, contribution): (&locators::Metadata, &locators::ContributionMetadata),
) -> Option<Prepared> {
    let (base, _, _) = scan.pdata?;
    base.checked_add(0x1a54_0000)?;
    let at = |rva| base + rva;
    let action = &contribution.action;
    // The header owner names the build. Every other body is pinned below.
    let newer = pinned(
        scan,
        at(HEADER_OWNER),
        0xe6,
        "841a16fbacad052e836c76efb89203fe8ac811641c8b1aa6cd7045af0c05fa20",
    )
    .is_some();
    let (witnesses, owners) = if newer {
        (WITNESSES_102170, owners_102170(scan, at)?)
    } else {
        (WITNESSES, owners_101989(at))
    };
    if x86::Abi::of(scan) != x86::Abi::Win64
        || scan.pointer_width != 8
        || menu.item_bytes != ITEM_BYTES
        || !matches!(menu.insertion, locators::Insertion::Grow(grow) if grow == at(0x8a33990))
        || action.action_tag != ACTION
        || action.props_offset != 0x20
        || action.props_bytes != 0x1f0
        || action.item_drop != at(0x8bc0ef5)
        || contribution.ui.context_app_offset != 0
        || witnesses
            .iter()
            .any(|&(rva, bytes, digest)| pinned(scan, at(rva), bytes, digest).is_none())
    {
        return None;
    }
    let owner = at(HEADER_OWNER);
    let builder = owners.builder;
    let converter = at(HEADER_CONVERT);
    let site = owner + 0xbf;
    let table = owners.capture_table;
    let read = |at: usize, expected: &[u8]| scan.read(at, expected.len()) == Some(expected);
    if call(scan, owner, 0x5b)? != builder
        || call(scan, owner, 0x68)? != at(CAPTURE)
        || call(scan, owner, 0xbf)? != converter
        || call(scan, converter, 0x5c)? != at(DESCRIPTOR_CONVERT)
        || call(scan, at(DESCRIPTOR_CONVERT), 0x1b0)? != action.props_new
        || call(scan, builder, 0xe89)? != owners.privacy_item
        || call(scan, at(0x8c19d42), 0x145)? != action.item_drop
        || !read(owners.privacy_label, b"Privacy SettingsPRIVACY_SETTINGS")
        || !read(owners.privacy_id, b"privacy")
        || !read(owners.header_menu, b"guild-header-menu")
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
    for (slot, target) in owners.slots {
        if scan.read_usize(slot)? != at(target) {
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
        chevron: info_icon(scan, base, newer).and_then(|icon| {
            let owners = newer.then(|| chevron::Owners102170 {
                builder: owners.builder,
                privacy_item: owners.privacy_item,
                privacy_id: owners.privacy_id,
            });
            chevron::prepare(scan, base, icon, owners.as_ref())
        }),
    })
}

const ICON_GETTER_101989: &str = "89fa4dfd3798162d8d95355f22dd9f81f6c5ad2ff0f5d18f5d27c35e51d03716";
const ICON_GETTER_102170: &str = "f8c4f56a9b0a0384116b61f9e73caff6d92e9d249a8f5e81afd6a720559c1166";

fn info_icon(scan: &ReferenceScan<'_, '_>, base: usize, newer: bool) -> Option<u16> {
    // The shared hosted icon accessor multiplies its u16 discriminant by
    // eighty and projects the same descriptor's SVG path.
    let exact = |accessor: usize, digest: &str| {
        scan.read(accessor, 0x1f)
            .filter(|bytes| sha256(bytes) == digest)
            .map(|_| accessor)
    };
    let accessor = if newer {
        // The leaf moved; re-find it from its exact opening and require one
        // fingerprinted match: movzx eax,cx; lea rax,[rax+rax*4]; shl eax,4;
        // lea rcx,[rip+...].
        let opening = [
            0x0f, 0xb7, 0xc1, 0x48, 0x8d, 0x04, 0x80, 0xc1, 0xe0, 0x04, 0x48, 0x8d, 0x0d,
        ];
        let mut found = scan
            .find_bytes(&opening)
            .into_iter()
            .filter(|&at| scan.is_code(at))
            .filter_map(|at| exact(at, ICON_GETTER_102170))
            .collect::<Vec<_>>();
        found.sort_unstable();
        found.dedup();
        let [accessor] = found.as_slice() else {
            return None;
        };
        *accessor
    } else {
        exact(base + 0xd3af9db, ICON_GETTER_101989)?
    };
    let bytes = scan.read(accessor, 0x1f)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.102170 file"]
    fn signed_102170_server_header_chevron_prepares_without_running_phoenix() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let base = scan.pdata.unwrap().0;
        assert_eq!(info_icon(&scan, base, true), Some(123));
        assert_eq!(info_icon(&scan, base, false), None);
        let menu = locators::locate_scanned(&scan).unwrap();
        let contribution = locators::locate_contribution_scanned(&scan, &menu).unwrap();
        let prepared = prepare(&scan, (&menu, &contribution)).unwrap();
        assert!(prepared.chevron.is_some(), "server header chevron");
        // The 2.0.101989 set must not accept this image.
        assert!(super::chevron::prepare(&scan, base, 123, None).is_none());
    }
}
