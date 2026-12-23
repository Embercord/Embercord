//! Shared checks for the existing verified UI layouts.
use crate::reference_scan::ReferenceScan;
use embercord_core::install::sha256;
use phoenix_hook::{image::Image, x86};

pub(crate) fn read<const N: usize>(owner: usize, offset: usize) -> Option<[u8; N]> {
    if owner == 0 {
        return None;
    }
    let address = owner.checked_add(offset)?;
    address.checked_add(N)?;
    x86::read_memory(address, N)?.try_into().ok()
}

pub(crate) fn word(owner: usize, offset: usize) -> Option<u64> {
    read(owner, offset).map(u64::from_le_bytes)
}

pub(super) fn pinned(
    s: &ReferenceScan<'_, '_>,
    start: usize,
    len: usize,
    digest: &str,
) -> Option<()> {
    let end = start.checked_add(len)?;
    (s.function_bounds(start) == Some((start, end)) && sha256(s.read(start, len)?) == digest)
        .then_some(())
}

pub(crate) fn call(s: &ReferenceScan<'_, '_>, start: usize, offset: usize) -> Option<usize> {
    let at = start.checked_add(offset)?;
    let (len, target) = x86::call_target(s, s.read(at, 5)?, at)?;
    (len == 5 && s.is_code(target)).then_some(target)
}

pub(super) fn pinned_call(
    s: &ReferenceScan<'_, '_>,
    caller: usize,
    offset: usize,
    len: usize,
    digest: &str,
) -> Option<usize> {
    let target = call(s, caller, offset)?;
    pinned(s, target, len, digest)?;
    Some(target)
}

pub(super) fn call_at(image: &Image<'_>, site: usize) -> Option<usize> {
    let code = image.read(site, 5)?;
    if code[0] != 0xe8 {
        return None;
    }
    x86::call_target(image, code, site).map(|(_, target)| target)
}

pub(crate) fn checked_body(
    image: &Image<'_>,
    start: usize,
    bytes: usize,
    digest: &str,
) -> Option<Vec<x86::Line>> {
    let (a, b) = image.function_bounds(start)?;
    if a != start || b.checked_sub(a)? != bytes || !image.is_code(a) {
        return None;
    }
    let code = image.read(a, bytes)?;
    (embercord_core::install::sha256(code) == digest).then(|| x86::disasm(code, a, usize::MAX))
}
