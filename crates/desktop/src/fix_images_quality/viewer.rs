//! Read-only witness for the selected viewer item's ordinary image construction.

use serde::{Deserialize, Serialize};
use crate::{native_layout_read, reference_scan::ReferenceScan};
use phoenix_hook::x86;

const VIEW: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-media-viewer/src\\viewer\\view.rs";
const OPEN: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-media-viewer/src\\viewer\\open.rs";

/// A verified viewer render call before the image dispatcher consults its
/// providers. RDX is the borrowed Viewer, R8 the byte pointer, and R9 the length.
/// The caller must separately prove it has the live Viewer and the same item.
/// Both layouts publish the item vector at Viewer + 0x218 (count + 0x220),
/// with 0x2f8-byte items. The selected item's owned string is at + 0x40.
/// The consumer checks the item tag at + 0x10, alternate media at + 0x2f2,
/// and presentation state at + 0x2f1. The source span does not carry a freeze decision.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ViewerSource {
    pub(super) site: usize,
    pub(super) target: usize,
    pub(super) selection_offset: usize,
    /// With the current item control byte at +0x2e8 verified zero, the
    /// ordinary constructor omits a motion choice and its secondary source.
    pub(super) omitted_motion: bool,
}

/// Body digests of the current viewer layout. 2.0.102170 moved this code
/// without changing any length or call offset; only bodies holding relocated
/// references differ. One build's set is used for the whole route.
struct Digests {
    open: &'static str,
    render: &'static str,
    selected: &'static str,
    frame: &'static str,
    size: &'static str,
    selected_size: &'static str,
    size_item: &'static str,
    dispatch: &'static str,
    alternate_owner: &'static str,
    ordinary: &'static str,
    ordinary_lookup: &'static str,
    copy_source: &'static str,
    from_url: &'static str,
    copy_url: &'static str,
    copy_url_bytes: &'static str,
    url_metadata: &'static str,
    setter: &'static str,
    set_option: &'static str,
    into_image: &'static str,
    url_arm: &'static str,
    lazy_source: &'static str,
    wrapper: &'static str,
    resolver: &'static str,
    mode: &'static str,
    alternate: &'static str,
    normalize: &'static str,
    normalized: &'static str,
}

const CURRENT: [Digests; 2] = [
    // Official Phoenix 2.0.101989.
    Digests {
        open: "f525efce9a30de5233bd7a0aa19f2cbceb36ed4e69ab3ce07c3db8ebdc119c61",
        render: "8426044f2c7447163f94d562436023b2902a3fc7225e7de788f5791456ffe8d7",
        selected: "75d65d42f05578d79df4bc2f9dc23a41cc4769a7b6628b71a154e272cbb1e4ec",
        frame: "51902b458638cca0ba2e0161dc24791603f9159dda72475a83c4409539d50bc1",
        size: "2b1933524741ce4376c91741d880d308f119384963b154e96615e325fa616932",
        selected_size: "5c74e90947d030722799c5ceff05634d428124a966d52a60edb58189090affb9",
        size_item: "fe641a2a5062895f70769157c935a46e210e379a4eba04af6bdb206cf37dfdbe",
        dispatch: "62fb6542aed040f8c72de95ac1440b87dcdc0d859a3766dbf46c0d6b15a86d22",
        alternate_owner: "627fab702c15f01eb7121113cc77681abe94f90ae6b25634b4a616de64ba9bf9",
        ordinary: "a6b5109e1c85d0e27e78ae2cf2746a7ab97c01ff505bb0f86013b1f1aff281f1",
        ordinary_lookup: "e6c5412bf3ccd5419a6e8b181bf4b1ded6d214b3605a17a4690ab6eb26504bd5",
        copy_source: "405c78e716d477697ce8ad39c60a9a0ed181c6b405203ecf3c32b53f5e89a582",
        from_url: "848bef2c2981c2b9de15120889b0da1f08ef5b8fcab91e2324caefc60ee994af",
        copy_url: "dc177b129047c41b810acb6d66912b2a9e8884d4dbc6f001149d22daa2d1014a",
        copy_url_bytes: "d197221597115919e010ef4521b9eb1b96284ed915b64f15f4e55b453e7d9ac7",
        url_metadata: "a03696f6719ef245330305fc9822b15d62d6fd3e00c244b8eaa7e87051db696c",
        setter: "cee7a7b0c1ffd23c0222dd6271d78cdb0d29503701fec25a63148b597789da2f",
        set_option: "b6a5c6d2e7deecea0da1913f0d5b388af33afe60dc130b468aa3115434cf718b",
        into_image: "9f7c8c7060d34e11989972cf95ccb161c8f1774c0478c5684647add9a1613af9",
        url_arm: "60ed9fbb0a6ffcd27a960f4ac2f49e713924b029462596ccc6d1f4032d76d494",
        lazy_source: "e6717d495ad7ae0b4bd2ad697e72c5a3101462077c9e36e37e07bb86f7d19164",
        wrapper: "ecad20319fa2ee2aa66ee0645957224f1ee07848cefd415db11c5e10f2864521",
        resolver: "4c70dd30155501642778f8e10ee3fdb85d02ce6c7419fe1bc7f08ba372f5a8b8",
        mode: "92af077dfaa92f55dacc028841237fb4e4d5817a914be533f64fe0b69ed51a64",
        alternate: "8ad7b2ab6af9179c4bec74190bfafd03090bc150d4ac75dff79068fc241f3dad",
        normalize: "09b606a859ba2b3f57aed948aab608395a40eab521fb8f39f653dcef689ac9bc",
        normalized: "64cc7a0cf58ee9e79316ef29671e7e8c1b718e1cf49ebca01ef137a1144987ee",
    },
    // Official Phoenix 2.0.102170.
    Digests {
        open: "6bcbae38cb88edf53e16cfaf8a7a6bc0d589dcb57374af07d67fe01301484e6c",
        render: "46b58eed99fa7b0ddb1e85d9840097d57cdb27e9a386598b899b60c72dd49ef1",
        selected: "f7518c0306e3f472c7e8cf29e2df9f971eb812ce5ccf420e84c1c9d9d6b8224d",
        frame: "1aa6fab585c86602536f12e54f8cb785d03607877ca3b7a41f9787c33784c4cc",
        size: "d150b49fa271cf076a1e958f2220b8a35744001dffc715a2c00ee531354bde9a",
        selected_size: "b2595f3b10214adab6875407b9322094fea4d7c4a367ae7f1a37b2a274845fd5",
        size_item: "2167c32b1967e0574b632d32efe8ee3fbab16e161ca34f57b34034da0eb437b9",
        dispatch: "62fb6542aed040f8c72de95ac1440b87dcdc0d859a3766dbf46c0d6b15a86d22",
        alternate_owner: "627fab702c15f01eb7121113cc77681abe94f90ae6b25634b4a616de64ba9bf9",
        ordinary: "7606c7c3f69a80f3e871c7133b852faf29b0711f497e86d32f5612926616698f",
        ordinary_lookup: "0daf6a6d07fbbde0006e108b4a05a72eb90c658a9566c12ca6091c7452725f6f",
        copy_source: "cc197399e93faca63a8ff5b8e844880f5d5c7b8c7b31dd0a3d499568e407a765",
        from_url: "d44f5695dfcfabdfde697241e1ab659f4f43ceff11a2b71caf058a72d9372f7a",
        copy_url: "9ac9b970653bad6f10b274d048c49d425198dea33751a7864d53e717416bb43b",
        copy_url_bytes: "12a4c8034e67c267e5e0974dfa075a92da2ecec736ed8d5cdf0e39d6f792dcec",
        url_metadata: "610b026c3b74254f1dfe29761816f9af1074e5e7f5d30fd98e179524d2286c2a",
        setter: "cee7a7b0c1ffd23c0222dd6271d78cdb0d29503701fec25a63148b597789da2f",
        set_option: "8bbe7f7d7d36d34b4cd4b3d3d9c032f352e3748caf14e7fee04614012f331331",
        into_image: "65eff6a2ed888408f0f4be7fbd8ba72cb220c95ec449bc4a6211f467ab654602",
        url_arm: "c10e908e2819b5fcb15a625627d5c0da9ccb53c5afffe55c115e568b1b4e0cb4",
        lazy_source: "ccd161187f69db5db05e16b8a989a5cb4ba6c18260ece65b9a1d3d81c21c4291",
        wrapper: "ecad20319fa2ee2aa66ee0645957224f1ee07848cefd415db11c5e10f2864521",
        resolver: "fbfb8f289e2a6f419d29d743c7ca8850439067042b194a0dc0340055b4c921ec",
        mode: "b91de5a6646b24f4f16e0076e4428351efea3bf27a4c19264bf22d6f9ba45b54",
        alternate: "c325164c7ff8f1f6e4b9758a9c099ce866c6bfd1ce6e84329b0faef3d3b6e6eb",
        normalize: "1a2d2e58bd94e3e5e9cf03072e1755b0cca3810f792ceda88c449f82b37b35e4",
        normalized: "0edc78deb2372cce85a32657877ae293c769ff42ba4b0504298171f28071dbab",
    },
];

pub(super) fn locate(scan: &ReferenceScan<'_, '_>) -> Option<ViewerSource> {
    let open = unique_root(scan, OPEN, 224, 38)?;
    let mut found = std::iter::once(locate_101652(scan, open))
        .chain(CURRENT.iter().map(|d| locate_current(scan, open, d)))
        .flatten();
    let source = found.next()?;
    found.next().is_none().then_some(source)
}

fn unique_root(scan: &ReferenceScan<'_, '_>, path: &[u8], row: u32, column: u32) -> Option<usize> {
    let refs = scan.source_code_refs(path, row, column);
    let [reference] = refs.as_slice() else {
        return None;
    };
    Some(reference.function)
}

fn locate_101652(scan: &ReferenceScan<'_, '_>, open: usize) -> Option<ViewerSource> {
    use native_layout_read::{call, pinned, pinned_call};

    let render = unique_root(scan, VIEW, 1405, 17)?;
    pinned(
        scan,
        open,
        0x757,
        "590643e53bec782f68bb07a5dc345a2225599a6833f18f6ee73fcf7fe89b8b85",
    )?;
    pinned(
        scan,
        render,
        0x18b8,
        "41993c94736b583191763c792eaba4767e837fb47e9a1e21f9b38e3b1a9f7bcb",
    )?;
    pinned_call(
        scan,
        render,
        0x126,
        0x10dc,
        "7c006f84e932c89e7c30a37c9048d288d250569f31c25b7c69ebab824932797b",
    )?;

    let media_kind = pinned_call(
        scan,
        render,
        0x136,
        0x56,
        "586577296b853f4f1a85e3e7e181dc5128304837f1dee829b53f4c72ba6c619e",
    )?;
    verify_kind_check(scan, call(scan, media_kind, 0x29)?)?;
    let size_route = pinned_call(
        scan,
        render,
        0x25f,
        0x3f,
        "b49c2041e2aede218e86b1279f694ed0d140be1b27d88ccd730c798d25fcd2d1",
    )?;
    let size = jump_target(scan, size_route + 0x29)?;
    pinned(
        scan,
        size,
        0xb1,
        "d07f43309ea25e46cc6ba02caa8a4ff008bee9dff52e5e232361a113860e135a",
    )?;
    let selected_size = pinned_call(
        scan,
        size,
        0x35,
        0x176,
        "cbd368063f4146da2430c78bcfd8cb989c3b5a629c1e3a74e24ef46b133aafaf",
    )?;
    pinned_call(
        scan,
        selected_size,
        0x2f,
        0x6c,
        "e753654b439413294607b838508f23429748bb3314f3eccd69f5f1f548974466",
    )?;

    let dispatch = pinned_call(
        scan,
        render,
        0x294,
        0x14e,
        "ca2327939ae4ae04aab963b7194d7776aa39599908a932274dc9a732d0145613",
    )?;
    let ordinary = pinned_call(
        scan,
        dispatch,
        0x11e,
        0xe4,
        "0169b1f3020ec0e1b9784950e3e4cf5b1e782ad150b30a2e44981726ca1a39b2",
    )?;
    pinned_call(
        scan,
        ordinary,
        0x96,
        0x128,
        "a23e1bd7ffc9d4d3aedac5696a008ccadcf7f963f91b859d1056f8a5e02d218d",
    )?;
    Some(ViewerSource {
        site: render + 0x294,
        target: dispatch,
        selection_offset: 0x4b8,
        omitted_motion: false,
    })
}

fn locate_current(
    scan: &ReferenceScan<'_, '_>,
    open: usize,
    d: &Digests,
) -> Option<ViewerSource> {
    use native_layout_read::{call, pinned, pinned_call};

    let render = unique_root(scan, VIEW, 1475, 17)?;
    pinned(
        scan,
        open,
        0x757,
        d.open,
    )?;
    pinned(
        scan,
        render,
        0x197a,
        d.render,
    )?;
    let selected = pinned_call(
        scan,
        render,
        0x105,
        0x45,
        d.selected,
    )?;
    let selection_reader = call(scan, selected, 0xf)?;
    if scan.read(selection_reader, 5)? != b"\x48\x8b\x41\x08\xc3" {
        return None;
    }
    pinned_call(
        scan,
        render,
        0x119,
        0x10dc,
        d.frame,
    )?;
    verify_kind_check(scan, call(scan, render, 0x139)?)?;
    let size = pinned_call(
        scan,
        render,
        0x293,
        0xb1,
        d.size,
    )?;
    let selected_size = pinned_call(
        scan,
        size,
        0x35,
        0x176,
        d.selected_size,
    )?;
    pinned_call(
        scan,
        selected_size,
        0x2f,
        0x6c,
        d.size_item,
    )?;

    let dispatch = pinned_call(
        scan,
        render,
        0x2cd,
        0xe1,
        d.dispatch,
    )?;
    // Both provider decisions use the same borrowed source. The first
    // chooses an alternate owner for tags 2 and 4, before ordinary lookup.
    pinned_call(
        scan,
        dispatch,
        0x7d,
        0x50,
        d.alternate_owner,
    )?;
    if call(scan, dispatch, 0x42)? != selected {
        return None;
    }
    let ordinary = pinned_call(
        scan,
        dispatch,
        0xbf,
        0xe4,
        d.ordinary,
    )?;
    pinned_call(
        scan,
        ordinary,
        0x66,
        0x206,
        d.ordinary_lookup,
    )?;
    let copy_source = pinned_call(
        scan,
        ordinary,
        0x96,
        0x128,
        d.copy_source,
    )?;
    Some(ViewerSource {
        site: render + 0x2cd,
        target: dispatch,
        selection_offset: 0x4f8,
        omitted_motion: verify_omitted_motion(scan, ordinary, copy_source, d).is_some(),
    })
}

fn verify_omitted_motion(
    scan: &ReferenceScan<'_, '_>,
    ordinary: usize,
    copy_source: usize,
    d: &Digests,
) -> Option<()> {
    use native_layout_read::pinned_call;

    // The pinned copy_source skips the secondary source when the item control
    // is zero. Its first source has the plain URL tag, default mode and a
    // constant setter, with no viewer-provided motion argument.
    let from_url = pinned_call(
        scan,
        copy_source,
        0x74,
        0x2e,
        d.from_url,
    )?;
    let copy_url = pinned_call(
        scan,
        from_url,
        0x10,
        0x51,
        d.copy_url,
    )?;
    pinned_call(
        scan,
        copy_url,
        0x29,
        0x71,
        d.copy_url_bytes,
    )?;
    pinned_call(
        scan,
        from_url,
        0x22,
        0xbc,
        d.url_metadata,
    )?;
    let setter = pinned_call(
        scan,
        copy_source,
        0x7e,
        0x35,
        d.setter,
    )?;
    pinned_call(
        scan,
        setter,
        0x1d,
        0x14e,
        d.set_option,
    )?;

    // The default image options select arm zero in both native tables. The
    // resulting lazy source leaves both alternate URLs empty and sets mode zero.
    let into_image = pinned_call(
        scan,
        ordinary,
        0xaf,
        0x22e,
        d.into_image,
    )?;
    let url_arm = pinned_call(
        scan,
        into_image,
        0x12f,
        0x96b,
        d.url_arm,
    )?;
    verify_default_arm(scan, url_arm, 0x39, 0x6e)?;
    verify_default_arm(scan, url_arm, 0xb5, 0x33e)?;
    let lazy_source = pinned_call(
        scan,
        url_arm,
        0x580,
        0x11e,
        d.lazy_source,
    )?;
    let table = rip_destination(scan, lazy_source + 0xeb)?;
    verify_default_source(scan, table, d)
}

fn verify_default_source(scan: &ReferenceScan<'_, '_>, table: usize, d: &Digests) -> Option<()> {
    use native_layout_read::{call, pinned, pinned_call};

    let wrapper = scan.read_usize(table.checked_add(0x18)?)?;
    let resolver = scan.read_usize(table.checked_add(0x20)?)?;
    pinned(
        scan,
        wrapper,
        0x33,
        d.wrapper,
    )?;
    if call(scan, wrapper, 0x1a)? != resolver {
        return None;
    }
    pinned(
        scan,
        resolver,
        0x2ac,
        d.resolver,
    )?;

    // Mode zero short-circuits the mode predicate. The empty alternate enters
    // the shared normalization path with a null mode-dependent callback. The
    // host's generic normalization callback remains a separate input.
    let mode = pinned_call(
        scan,
        resolver,
        0x43,
        0x26,
        d.mode,
    )?;
    let mode_predicate = call(scan, mode, 4)?;
    let zero_is_off =
        b"\x0f\xb6\xc9\xb0\x01\x8d\x51\xff\x83\xfa\x02\x72\x06\x85\xc9\x75\x03\x31\xc0\xc3";
    if scan.read(mode_predicate, zero_is_off.len())? != zero_is_off {
        return None;
    }
    let alternate = pinned_call(
        scan,
        resolver,
        0x24e,
        0xce,
        d.alternate,
    )?;
    let normalize = pinned_call(
        scan,
        alternate,
        0x3d,
        0x85,
        d.normalize,
    )?;
    if call(scan, normalize, 0x21)? != mode {
        return None;
    }
    pinned_call(
        scan,
        normalize,
        0x75,
        0x121,
        d.normalized,
    )?;
    Some(())
}

fn verify_default_arm(
    scan: &ReferenceScan<'_, '_>,
    owner: usize,
    table_load: usize,
    first_arm: usize,
) -> Option<()> {
    let table = rip_destination(scan, owner.checked_add(table_load)?)?;
    let displacement = i32::from_le_bytes(scan.read(table, 4)?.try_into().ok()?) as isize;
    (table.checked_add_signed(displacement)? == owner.checked_add(first_arm)?).then_some(())
}

fn rip_destination(scan: &ReferenceScan<'_, '_>, site: usize) -> Option<usize> {
    let line = x86::disasm(scan.read(site, 7)?, site, 1).pop()?;
    line.target
        .filter(|_| line.len == 7 && line.text.starts_with("lea "))
}

fn jump_target(scan: &ReferenceScan<'_, '_>, site: usize) -> Option<usize> {
    let bytes = scan.read(site, 5)?;
    if bytes[0] != 0xe9 {
        return None;
    }
    let line = x86::disasm(bytes, site, 1).pop()?;
    line.target
        .filter(|&target| line.len == 5 && scan.is_code(target))
}

fn verify_kind_check(scan: &ReferenceScan<'_, '_>, at: usize) -> Option<()> {
    // The alternate media predicate returns item.kind < 3.
    let predicate = b"\x80\xb9\xf2\x02\x00\x00\x03\x0f\x92\xc0\xc3";
    (scan.read(at, predicate.len())? == predicate).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn signed_selected_viewer_source() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let source = locate(&scan).expect("ordinary viewer source construction changed");
        assert_eq!(
            native_layout_read::call(&scan, source.site, 0),
            Some(source.target)
        );
        assert!(matches!(source.selection_offset, 0x4b8 | 0x4f8));
        assert_eq!(source.omitted_motion, source.selection_offset == 0x4f8);
    }
}
