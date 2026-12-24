//! Read-only witness for the ordinary chat tile's native image construction.

use crate::{native_layout_read, reference_scan::ReferenceScan};
use embercord_core::install::sha256;

const ATTACHMENT_TILES: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat-attachments/src\\tiles.rs";
const TIMELINE_TILES: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat-timeline-view/src\\row_attachments\\tiles.rs";

struct TileLayout {
    path: &'static [u8],
    ordinary_row: u32,
    secondary_row: u32,
    secondary_call: usize,
    ordinary: &'static str,
    secondary: (usize, &'static str),
    constructor: &'static str,
    builder: &'static str,
    fit: &'static str,
    copy_source: &'static str,
}

const LAYOUTS: [TileLayout; 3] = [
    TileLayout {
        path: ATTACHMENT_TILES,
        ordinary_row: 1167,
        secondary_row: 1316,
        secondary_call: 0x188,
        ordinary: "ab5d55b64b69ca1ea16848402ff308b8c84278eac16e09772baf6a462e1b62db",
        secondary: (
            0x11ca,
            "7754c9520f0120cceb0ca4db2256365ee018aee1db2cdaabf02737df32f5dc76",
        ),
        constructor: "ab9ca8e8765e6ff319767d238d2d7bb90959d8b3f08abd5dfa3562be7a95d24e",
        builder: "f5aa1e71b7e227e3415a755f10f4d5be57934a6156542087df1966a0bdb5624d",
        fit: "f27b0f4c6a97bc346817bb377803205806a628eb69b2c75f3d1ea6e7b267256b",
        copy_source: "4f92624be334d465990c35c7457f3e8267cc2bd308e2515ad2cea02703d05756",
    },
    TileLayout {
        path: TIMELINE_TILES,
        ordinary_row: 1528,
        secondary_row: 1695,
        secondary_call: 0x187,
        ordinary: "6799a9b1c1e52db0ec1e087e219fef2d22eb6a9b392b348d9e44073948fdc5d0",
        secondary: (
            0x11c6,
            "9141380e3906bc514a504fd7376e70cb1021050eee624c1319482571f56ae91d",
        ),
        constructor: "d93370376f1c2746d48c43948f358eb4ea0fcf13e253e1f84bc95bfec8fd5e9e",
        builder: "76533976fd529b6c00735b4df9b0ec82c6c5289902089d1d488645d287e8d748",
        fit: "c039334fc2a8df3a8747c212c2e96fd52080bf526f9b4b351a8693b6f83f1c0f",
        copy_source: "dc177b129047c41b810acb6d66912b2a9e8884d4dbc6f001149d22daa2d1014a",
    },
    // Phoenix 2.0.102170: the same timeline rows, lengths and call offsets,
    // with bodies holding relocated references re-pinned.
    TileLayout {
        path: TIMELINE_TILES,
        ordinary_row: 1528,
        secondary_row: 1695,
        secondary_call: 0x187,
        ordinary: "cbb3984fa6181d449d81021298e53d0b0474560f22908dce829232557b33ac83",
        secondary: (
            0x11c6,
            "828b47f2e761750bd6b6d2e254cbb61068be74c3e0e06be566ef19c71747a141",
        ),
        constructor: "237953bc3096382a29d7a2dcc56e5954b3e8b911d1fa0a8b2fbfe621c56c36b1",
        builder: "0390ff952972c796c59a95c998bb93f2b64ac60e714cf7803eebc4990ab0be28",
        fit: "560bd0965b40d036c312d7adbb23bda356c367201e3925457256d886668506e0",
        copy_source: "9ac9b970653bad6f10b274d048c49d425198dea33751a7864d53e717416bb43b",
    },
];

/// The constructor receives the tile's borrowed source bytes in RDX and their
/// length in R8. Its sixth argument selects the aspect-ratio fit calculation.
/// The native builder owns the new source. This witness supplies neither
/// attachment identity nor motion eligibility for an override.
#[derive(Debug)]
pub(super) struct OrdinaryCall {
    pub(super) site: usize,
    pub(super) constructor: usize,
}

pub(super) fn locate(scan: &ReferenceScan<'_, '_>) -> Option<OrdinaryCall> {
    let mut verified = LAYOUTS
        .iter()
        .filter_map(|layout| locate_layout(scan, layout));
    let found = verified.next()?;
    verified.next().is_none().then_some(found)
}

fn locate_layout(scan: &ReferenceScan<'_, '_>, layout: &TileLayout) -> Option<OrdinaryCall> {
    let ordinary = scan.source_code_refs(layout.path, layout.ordinary_row, 9);
    let [ordinary] = ordinary.as_slice() else {
        return None;
    };
    let secondary = scan.source_code_refs(layout.path, layout.secondary_row, 13);
    let [secondary] = secondary.as_slice() else {
        return None;
    };
    let root = ordinary.function;
    let sibling = secondary.function;
    native_layout_read::pinned(scan, root, 0xa14, layout.ordinary)?;
    native_layout_read::pinned(scan, sibling, layout.secondary.0, layout.secondary.1)?;

    // Both renderers call the same constructor. The ordinary renderer's prior
    // call borrows a span from one of the compact native string encodings.
    let span = native_layout_read::call(scan, root, 0x82)?;
    if sha256(scan.read(span, 0x38)?)
        != "b6a93cc4a40ba35265879e3508af80fa1aa91e87cf898dbf54d6a89164153198"
    {
        return None;
    }
    let site = root.checked_add(0xd5)?;
    let constructor = native_layout_read::call(scan, root, 0xd5)?;
    if native_layout_read::call(scan, sibling, layout.secondary_call)? != constructor {
        return None;
    }
    native_layout_read::pinned(scan, constructor, 0x87, layout.constructor)?;

    // The builder applies the fit calculation, then copies the supplied span
    // into the same owned source variant on both size branches.
    let builder = native_layout_read::pinned_call(scan, constructor, 0x44, 0x24a, layout.builder)?;
    native_layout_read::pinned_call(scan, builder, 0x89, 0x162, layout.fit)?;
    let copy_source =
        native_layout_read::pinned_call(scan, builder, 0x100, 0x51, layout.copy_source)?;
    if native_layout_read::call(scan, builder, 0x1d9)? != copy_source {
        return None;
    }

    Some(OrdinaryCall { site, constructor })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn signed_ordinary_tile_constructor() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let verified = locate(&scan).expect("ordinary tile construction witness changed");
        assert_eq!(
            native_layout_read::call(&scan, verified.site, 0),
            Some(verified.constructor)
        );
    }
}
