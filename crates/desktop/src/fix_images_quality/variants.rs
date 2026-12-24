//! File proof of the derived attachment URLs used by the stock chat tile.

use crate::{
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;

pub(super) struct Variants {
    /// The one URL used by the tile when the optional pair is absent.
    pub(super) primary: usize,
    /// The first tile URL when the pair is present.
    pub(super) still: usize,
    /// The optional motion URL returned separately from the first tile URL.
    pub(super) motion: usize,
    /// Optional pair sentinel at `still`.
    pub(super) absent: u64,
    /// Discriminant within the optional pair and the verified still/motion tag.
    pub(super) pair_tag: usize,
    pub(super) still_motion_tag: u8,
    /// Byte recording which paired URL was copied into `primary`.
    /// The chat tile chooses `still` for a present pair regardless of this byte.
    pub(super) primary_motion: usize,
    pub(super) tile_select_call: usize,
    /// Call to the image constructor with no motion argument. A current
    /// absent-pair witness is still required to identify an ordinary single.
    pub(super) single_call: Option<usize>,
}

// The selector starts identically on both signed builds. Confirm its whole body
// and the normal tile caller before using it as a layout witness.
const SELECTOR_HEAD: &[u8] = b"\x55\x56\x57\x53\x48\x81\xec\x98\x00\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00\
    \x48\xc7\x45\x10\xfe\xff\xff\xff\x48\x89\xd7\x48\x89\xce\x48\x83\x7a\x50\xff\x0f\x84\x99\x00\x00\x00";

type Body = (usize, &'static str);
type Call = (usize, usize, &'static str);

struct Profile {
    preparation: Body,
    format_still: Call,
    format_motion: usize,
    format_single: usize,
    build_pair: Call,
    derive_pair: Call,
    derive_single: Call,
    selector: Body,
    select_in_tile: Call,
    single_call: Option<usize>,
}

const PROFILES: [Profile; 3] = [
    // Official Phoenix 2.0.101652.
    Profile {
        preparation: (
            0x2771,
            "97d1b9feb731a95fb10a3cbaaf3c8259a086f227d3925c2361552c7fd52c26d4",
        ),
        format_still: (
            0xe1c,
            0xb03,
            "0da78e7fba65b7176a8a507273ffcd7a8dcb3b2a9b77a41116dce1c613324ff3",
        ),
        format_motion: 0x1118,
        format_single: 0x12a0,
        build_pair: (
            0x1138,
            0x9c,
            "d0d273346cd1cd85d73c59938109b7748afd5cbe0ba7322ac5defe268c488dbc",
        ),
        derive_pair: (
            0x1154,
            0xf0,
            "23ee7cba82e1ccc4a9a3b7460c15234168ca8ccf9de84b3e748350763eaf2d41",
        ),
        derive_single: (
            0x12b6,
            0xdc,
            "f3d5147416e0365fe1338e59eeffe2fcc0507002a4fc619d2db4dec815c5fb5a",
        ),
        selector: (
            0x115,
            "6b106bd401b4a9426d311dc7aefc755442fe476f7f82f6272db479ca4e76a2eb",
        ),
        select_in_tile: (
            0x9ff,
            0x4166,
            "8c0a20f45376420605ad5de5d5f442b091a54fe08f28e03c1eadd3d7ac9c09fd",
        ),
        single_call: None,
    },
    // Official Phoenix 2.0.101989.
    Profile {
        preparation: (
            0x299d,
            "a8a5669796489c389cbe2ae2403f4695d28056c268ad225989ee403d051fa9ea",
        ),
        format_still: (
            0xfff,
            0x99e,
            "7bbcb4de7f3f1f9881290027410f3b1d89de3fd7d5a24d8c6c176a05d96f57d4",
        ),
        format_motion: 0x1255,
        format_single: 0x142d,
        build_pair: (
            0x1275,
            0x9c,
            "05c7867de90727cb9f39a9b329f1c6f8cfb75d060ba340ab03fbe70159135144",
        ),
        derive_pair: (
            0x1291,
            0xf0,
            "d7a1fa8001008f143bcf9aa637a086037de258e1fcae7a21480f11838d8cb379",
        ),
        derive_single: (
            0x1443,
            0xdc,
            "ad6b66de91c8451d7062df2ec5110982520b86e658d1eab356769fd8a4530fb8",
        ),
        selector: (
            0x115,
            "20afd8fce871ed76ae0d3dab80a8670cac6e3ca670fcc7744795828039562a22",
        ),
        select_in_tile: (
            0xa69,
            0x4f8f,
            "9f769ad83f109f927ebe60d3426f535128dcf8d83dbd41bb9fd4b757712123a6",
        ),
        single_call: Some(0x210c),
    },
    // Official Phoenix 2.0.102170. Same offsets and lengths as 2.0.101989;
    // bodies holding relocated references are re-pinned.
    Profile {
        preparation: (
            0x299d,
            "b5951fd2898be25333075d35f1d29846a21cd2fa33ba188ad51253143397a6fa",
        ),
        format_still: (
            0xfff,
            0x99e,
            "cdb7417b6bd37f51c98650d464157ebe1749154d937b5f21cdd4883c3257417c",
        ),
        format_motion: 0x1255,
        format_single: 0x142d,
        build_pair: (
            0x1275,
            0x9c,
            "05c7867de90727cb9f39a9b329f1c6f8cfb75d060ba340ab03fbe70159135144",
        ),
        derive_pair: (
            0x1291,
            0xf0,
            "3dc471f4a2a8ca2c37a5a94e9d102703441f86700459f5068ebfae7ff5aecdc7",
        ),
        derive_single: (
            0x1443,
            0xdc,
            "ad6b66de91c8451d7062df2ec5110982520b86e658d1eab356769fd8a4530fb8",
        ),
        selector: (
            0x115,
            "a118e7b2067ace23581b325c33223991682e3fd7260ebb038f96403bfa5a8f6a",
        ),
        select_in_tile: (
            0xa69,
            0x4f8f,
            "9da37e8696e21d481bdeaf02600f5cef56ef8c5a90debf5f475dacb62f7300f7",
        ),
        single_call: Some(0x210c),
    },
];

fn verify_call(
    scan: &ReferenceScan<'_, '_>,
    caller: usize,
    (at, len, digest): Call,
) -> Option<usize> {
    pinned_call(scan, caller, at, len, digest)
}

fn verify_single_call(scan: &ReferenceScan<'_, '_>, tile: usize, offset: usize) -> Option<usize> {
    // Load the selector's optional URL tag and branch on 0xff to the arm
    // that prepares the primary URL at [rbp+21e0h]. Empty alternate URLs can
    // also join this arm. The call alone therefore does not prove absence.
    const NO_ALTERNATE: &[u8] =
        b"\x0f\xb6\x85\x70\x20\x00\x00\x3d\xff\x00\x00\x00\x0f\x84\xf5\x04\x00\x00";
    let branch = tile.checked_add(0x1bb7)?;
    if scan.read(branch, NO_ALTERNATE.len())? != NO_ALTERNATE {
        return None;
    }

    // XMM2/XMM3 are geometry, RCX is output, and RDX is the primary URL.
    const ARGUMENTS: &[u8] = b"\xf3\x0f\x10\x95\x74\x23\x00\x00\xf3\x0f\x10\x9d\x70\x23\x00\x00\
        \xc6\x85\x2d\x24\x00\x00\x01\x48\x8d\x8d\x90\x20\x00\x00\x48\x8d\x95\xe0\x21\x00\x00";
    let site = tile.checked_add(offset)?;
    let arguments = site.checked_sub(ARGUMENTS.len())?;
    if scan.read(arguments, ARGUMENTS.len())? != ARGUMENTS {
        return None;
    }

    // This leaf forwards the URL into image properties and reads no stack
    // arguments. It has no unwind record. Verify its entire body through RET
    // and the trailing alignment bytes from the decoded direct call target.
    const LEAF_DIGEST: &str = "fb3c3d4f859dd8147ddf9ea4f1e45bf5838890dd75486b74dbc7c098166b4957";
    let leaf = call(scan, tile, offset)?;
    let bytes = scan.read(leaf, 0x80)?;
    (sha256(&bytes[..0x7d]) == LEAF_DIGEST && bytes[0x7d..] == [0xcc; 3]).then_some(site)
}

/// `media` is the derived attachment preparation entry from the ordinary
/// chat timeline's signed route. The returned offsets describe that layout.
pub(super) fn locate(scan: &ReferenceScan<'_, '_>, media: usize) -> Option<Variants> {
    let profile = PROFILES.iter().find(|profile| {
        let (len, digest) = profile.preparation;
        pinned(scan, media, len, digest).is_some()
    })?;

    // The pinned formatter fallback arms pass 0/1 as argument seven for the
    // still/motion URLs. The pair constructor moves them to +0/+0x30 under tag 2.
    // The derived pair is stored at +0x50. The single-source constructor marks
    // that pair absent and puts its only owned URL at +0x20.
    let formatter = verify_call(scan, media, profile.format_still)?;
    if call(scan, media, profile.format_motion)? != formatter
        || call(scan, media, profile.format_single)? != formatter
    {
        return None;
    }
    verify_call(scan, media, profile.build_pair)?;
    verify_call(scan, media, profile.derive_pair)?;
    verify_call(scan, media, profile.derive_single)?;

    let entries = scan.find_bytes(SELECTOR_HEAD);
    let [selector] = entries.as_slice() else {
        return None;
    };
    let (len, digest) = profile.selector;
    pinned(scan, *selector, len, digest)?;
    let (offset, len, digest) = profile.select_in_tile;
    let sites: Vec<_> = scan
        .code_refs(*selector..selector.checked_add(1)?)
        .into_iter()
        .filter_map(|reference| {
            let tile = reference.function;
            let site = tile.checked_add(offset)?;
            if reference.line.addr != site || call(scan, tile, offset)? != *selector {
                return None;
            }
            pinned(scan, tile, len, digest)?;
            Some((tile, site))
        })
        .collect();
    let [(tile, tile_select_call)] = sites.as_slice() else {
        return None;
    };
    let single_call = match profile.single_call {
        Some(offset) => Some(verify_single_call(scan, *tile, offset)?),
        None => None,
    };

    Some(Variants {
        primary: 0x20,
        still: 0x50,
        motion: 0x80,
        absent: u64::MAX,
        pair_tag: 0xb0,
        still_motion_tag: 2,
        primary_motion: 0x2cd,
        tile_select_call: *tile_select_call,
        single_call,
    })
}
