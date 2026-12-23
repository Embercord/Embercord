//! File-only check for the stock desktop DM list rather than a menu, search result
//! or individual recipient label. Does not read client state or call the host.
use crate::reference_scan::ReferenceScan;
use std::collections::BTreeSet;

const ORDER: &[u8] = b"discord_desktop_shared::selectors::Model<libdiscord::selector_router::Of<libdiscord_channels::selectors::DmListOrder>>";
const ROW: &[u8] = b"discord_desktop_private_channels::ui::sidebar::dm_row_view::DmRowView";

fn owners(scan: &ReferenceScan<'_, '_>, name: &[u8]) -> BTreeSet<usize> {
    scan.find_bytes_iter(name)
        .flat_map(|at| scan.code_refs(at..at + 1))
        .map(|r| r.function)
        .collect()
}

#[test]
#[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
fn ordinary_private_list() {
    let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
    let scan = ReferenceScan::new(file.image());
    assert!(
        super::header::Secondary::prepare(&scan).is_some(),
        "header secondary press mapping"
    );
    super::sidebar::prepare(&scan).expect("private list, measurement and selection");
    let unique = |label: &[u8]| {
        let entries = owners(&scan, label);
        assert_eq!(entries.len(), 1, "{}", String::from_utf8_lossy(label));
        *entries.first().unwrap()
    };
    let container = unique(b"dm-list-box");
    let row = unique(b"dm-item");
    assert_eq!(container, unique(b"dm-jump-section"));
    assert_eq!(container, unique(b"dm-scrollbar"));
    assert_eq!(row, unique(b"dm-top-item"));
    assert_ne!(container, row);
    let used_by = |owner: usize| {
        scan.code_refs(owner..owner + 1)
            .into_iter()
            .map(|r| r.function)
            .collect::<BTreeSet<_>>()
    };
    let linked = |entries: &BTreeSet<usize>, caller: usize| -> BTreeSet<_> {
        entries
            .iter()
            .copied()
            .filter(|&e| used_by(e).contains(&caller))
            .collect()
    };
    let rows = linked(&owners(&scan, ROW), row);
    let order = linked(&owners(&scan, ORDER), row);
    // Current Phoenix passes the "dm-list" literal to the constructor. The
    // constructor no longer embeds the label. Follow its callback vtable all
    // the way to this same item renderer, rather than looking for a second literal.
    assert!(owners(&scan, b"dm-list").contains(&container));
    let list = crate::native_layout_read::call(&scan, container, 0x308).unwrap();
    assert!(super::rows::prepare(&scan).is_some());
    assert_eq!(rows.len(), 1, "typed conversation row");
    assert_eq!(order.len(), 1, "private order selector");
    assert_ne!(list, container);
    let order = *order.first().unwrap();
    let view = *rows.first().unwrap();

    // The container and the deferred item builder use the same two helpers.
    // These are static call relationships only. A matching list instance
    // and current measurements still need independent verification.
    let top_items =
        crate::native_layout_read::call(&scan, container, 0xff).expect("top group builder");
    assert_eq!(
        crate::native_layout_read::call(&scan, row, 0xc6),
        Some(top_items)
    );
    let model = crate::native_layout_read::call(&scan, container, 0x15a).expect("list model read");
    assert_ne!(model, top_items);
    for at in [0x86, 0x18b, 0x2f7, 0x337] {
        assert_eq!(crate::native_layout_read::call(&scan, row, at), Some(model));
    }
    assert_eq!(
        crate::native_layout_read::call(&scan, row, 0x14c),
        Some(order)
    );
    assert!(used_by(view).contains(&row));
    // A type name may also occur in diagnostics. Require exactly one
    // use of each typed helper in the identified UI function.
    for (owner, child) in [(row, order), (row, view), (container, list)] {
        let uses = scan
            .code_refs(child..child + 1)
            .into_iter()
            .filter(|r| r.function == owner)
            .count();
        assert_eq!(uses, 1);
    }
}
