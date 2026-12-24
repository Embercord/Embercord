//! Phoenix 2.0.101989 and 2.0.102170 Win64. Resolve the original Store and Connections view evidence.

use crate::{
    command_runtime::official_locators::{Build, Digest},
    message_actions::official_store::Metadata,
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use phoenix_hook::x86::{self, Abi};

/// Exact bodies indexed by [`Build`]. Every size, call offset, selector and
/// layout check is shared; 2.0.102170 only relocated the embedded addresses.
const STOCK_CARD: Digest = [
    "ee9319d211b1f2c3e7b46c7327d8c90632203913f730f76edb6e24d4c4a1b116",
    "2d78d2a42bc509afdbb8802a20013b8b664e83c91b38486e68d9ab16981c36d8",
];
const CARD_BUILD: Digest = [
    "0d652308678876635abf288377e2122b553faf2ed9960fbcd43b107d6e5c401d",
    "b9aa396178c5110ee1b8d67783190a5c8af549fce4c32b93139da5e30097e4ae",
];
const OPERATION: Digest = [
    "fdf545ff64e0eb87cd498ce7f7991504e938f5ff7230ac9b3e875e7b831d360c",
    "b818a7e53a5bd64b0116f91848aaf4b1665be49bff17f7edda5948ebf32c9dca",
];
const STOCK_READ: Digest = [
    "5f173229047e90e9d00ebceaf8a3286d79ad0147fee7e0f8f91a5fce49c7c43e",
    "047a60958720e908c7c1b5e4eebcc91a61afd35cd586b339daab6805c022d1c3",
];

pub(super) fn validate(scan: &ReferenceScan<'_, '_>, cache: &Metadata) -> Option<usize> {
    if Abi::of(scan) != Abi::Win64
        || scan.pointer_width != 8
        || (cache.owner_state, cache.lock_offset, cache.state_offset) != (0x7e8, 0x10, 0x10)
        || !scan.is_code(cache.channel_lookup)
        || scan.read(cache.read_wrapper, 14)?
            != b"\x48\x8b\x02\x48\x8b\x90\xe8\x07\0\0\x48\x83\xc2\x10"
    {
        return None;
    }

    // The Settings switch reads the checked byte at card +0xf3. Card construction
    // embeds the connection row at +0x30 and uses row +0xc1 for the revoked branch.
    let caption = b"DISPLAY_ACTIVITYactivity";
    // The caption-anchored card body names the signed build for every later body.
    let (stock_card, build) = unique(scan.find_bytes(caption).into_iter().flat_map(|at| {
        scan.code_refs(at..at + 1)
            .into_iter()
            .filter_map(|reference| {
                let start = reference.function;
                (start.checked_add(0x74c)? == reference.line.addr).then_some(())?;
                let build = Build::ALL.into_iter().find(|&build| {
                    pinned(scan, start, 0x416a, STOCK_CARD[build as usize]).is_some()
                })?;
                Some((start, build))
            })
    }))?;
    body(
        scan,
        b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xec\x58\x02\0\0\x48\x8d\xac\x24\x80\0\0\0\x48\xc7\x85\xd0",
        0x574,
        CARD_BUILD[build as usize],
    )?;

    // The stock connected-account operation reads a 0xc8-byte row vector and compares
    // its +0x38 pointer and +0x40 length as the provider. Both reads use the same
    // selector and source. Only its read path is used here as layout evidence.
    let operation = body(
        scan,
        b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xec\x38\x05\0\0\x48\x8d\xac\x24\x80\0\0\0\x0f\x29\xb5\xa0",
        0xccc,
        OPERATION[build as usize],
    )?;
    let stock_read = pinned_call(
        scan,
        operation,
        0xcb,
        0x1a3,
        STOCK_READ[build as usize],
    )?;
    let selector = lea_r8(scan, operation, 0xb4)?;
    if call(scan, operation, 0x7df)? != stock_read
        || lea_r8(scan, operation, 0x7ce)? != selector
        || scan.read(selector, 16)? != b"\0\0\0\0\0\0\0\0\x02\0\0\0\0\0\0\0"
    {
        return None;
    }
    let member = scan.read_usize(selector.checked_add(0x10)?)?;
    if !scan.is_code(member) || scan.read(member, 8)? != b"\x48\x8d\x81\x50\xa3\0\0\xc3" {
        return None;
    }

    // Match the exact lock used by the shared cache. The stock helper blocks on the
    // reader, so use only its proven State/field access under Embercord's clean try-read.
    let wrapper_jump = cache.read_wrapper.checked_add(14)?;
    let wrapper_code = scan.read(wrapper_jump, 5)?;
    if wrapper_code[0] != 0xe9
        || x86::jump_target(scan, wrapper_code, wrapper_jump)? != call(scan, stock_read, 0x3a)?
    {
        return None;
    }
    let get_vec = call(scan, stock_read, 0x57)?;
    (sha256(scan.read(get_vec, 0x34)?)
        == "7946f6ac23add1cc4d07aabbc2dcdf57395d42584e91faf7322bf61544428d14")
        .then_some(stock_card)
}

pub(super) fn body(
    scan: &ReferenceScan<'_, '_>,
    anchor: &[u8],
    len: usize,
    digest: &str,
) -> Option<usize> {
    unique(
        scan.find_bytes_iter(anchor)
            .filter(|&at| pinned(scan, at, len, digest).is_some()),
    )
}

fn lea_r8(scan: &ReferenceScan<'_, '_>, base: usize, offset: usize) -> Option<usize> {
    let at = base.checked_add(offset)?;
    let displacement = scan.read(at, 7)?.strip_prefix(b"\x4c\x8d\x05")?;
    at.checked_add(7)?
        .checked_add_signed(i32::from_le_bytes(displacement.try_into().ok()?) as isize)
}

fn unique<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}
