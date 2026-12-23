//! File-only relationship checks for the stock guild menus. These run
//! without a native call, an open server or any account data.
use crate::reference_scan::ReferenceScan;
use std::collections::{BTreeMap, BTreeSet};

const ROOT: &str =
    "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-";
fn owners(scan: &ReferenceScan<'_, '_>, file: &str) -> BTreeMap<usize, BTreeSet<(u32, u32)>> {
    let path = format!("{ROOT}{file}");
    let mut entries = BTreeMap::<usize, BTreeSet<_>>::new();
    for at in scan.find_bytes(path.as_bytes()) {
        for location in scan.find_bytes(&at.to_le_bytes()) {
            if scan.read_usize(location + 8) != Some(path.len()) {
                continue;
            }
            let (Some(row @ 1..=10000), Some(column @ 1..=1000)) =
                (scan.read_u32(location + 16), scan.read_u32(location + 20))
            else {
                continue;
            };
            for r in scan.code_refs(location..location + 1) {
                if r.line.text.starts_with("lea ") {
                    entries.entry(r.function).or_default().insert((row, column));
                }
            }
        }
    }
    entries
}

#[test]
#[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed application file"]
fn signed_server_menus() {
    let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
    let scan = ReferenceScan::new(file.image());
    let rail = owners(&scan, r"guild-rail/src\rail\menus.rs");
    let header = owners(&scan, r"channel-list-view/src\guild_menu.rs");
    let server = owners(&scan, r"channel-list-view/src\server_menu.rs");
    let privacy = owners(&scan, r"channel-list-view/src\server_menu\privacy.rs");
    let copy = owners(
        &scan,
        r"channel-list-view/src\server_menu\copy_server_info.rs",
    );
    assert!(!rail.is_empty() && !header.is_empty() && !server.is_empty());

    // The existing Copy Server Info action belongs to the guild menu.
    // It is neither the privacy action nor our new modal action.
    assert_eq!(copy.len(), 1);
    let copy = *copy.keys().next().unwrap();
    let parents = |entry| {
        scan.code_refs(entry..entry + 1)
            .into_iter()
            .map(|r| r.function)
            .collect::<BTreeSet<_>>()
    };
    let linked: Vec<_> = parents(copy)
        .into_iter()
        .filter(|owner| header.contains_key(owner))
        .collect();
    // There are two callers. The header's builder at line 473 is one of
    // them, not an unambiguous indication of which surface was opened.
    assert_eq!(linked.len(), 2);
    assert!(
        linked
            .iter()
            .any(|owner| header[owner].iter().any(|&(line, _)| line == 473))
    );
    assert!(linked.iter().all(|owner| !privacy.contains_key(owner)));
    assert!(!privacy.contains_key(&copy));
    // Both sides of the privacy UI have a caller. The file relationship
    // alone does not identify a clicked guild or a writable item group.
    for line in [60, 243] {
        assert!(privacy.iter().any(|(&owner, rows)| {
            rows.iter().any(|&(row, _)| row == line) && !parents(owner).is_empty()
        }));
    }
}
