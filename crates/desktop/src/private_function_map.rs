//! Persistent, reusable map of Discord's private executable functions.
//!
//! One bounded on-disk record per host image identity. The record holds the
//! validated cross-reference index that locating and hooking consume during
//! the read-only preparation phase, so a repeat launch loads it instead of
//! decoding the whole image again. The record carries image identity and RVAs
//! only — no account, process, preference or message state.
//!
//! Fail closed everywhere: a missing, stale, corrupt, truncated, oversized or
//! unreadable record, an unavailable identity or an absent path is a cold
//! rebuild that behaves exactly like the original transient scan. Every
//! indexed hit is still revalidated against the live image by the query path,
//! and the owning scan session still drops before the first hook write.

use super::{Entry, MAX_INDEX_BYTES};
use phoenix_hook::image::Image;
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const MAGIC: [u8; 6] = *b"ECFMAP";
const REVISION: u32 = 1;
const HEADER_BYTES: usize = 78;
const CHECKSUM_BYTES: usize = 64;
const CODEVIEW_TYPE: u32 = 2;
const MAX_SECTIONS: usize = 96;
const MAX_DEBUG_DIRECTORY_BYTES: usize = 4096 * 28;
const SPOT_CHECKS: usize = 256;
const MAX_MAP_BYTES: usize = HEADER_BYTES + MAX_INDEX_BYTES + CHECKSUM_BYTES + 8;

/// The production record under the private data directory. `None` without
/// APPDATA; offline tools and tests pass their own bounded path.
pub(crate) fn record_path() -> Option<PathBuf> {
    Some(
        embercord_core::data_directory()
            .ok()?
            .join("function-map")
            .join("map.bin"),
    )
}

/// The CodeView PDB identity of the host executable. A PDB GUID changes with
/// every link, so it identifies the exact build without hashing the whole
/// file; the file length additionally rejects a same-GUID in-place swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub guid: [u8; 16],
    pub age: u32,
    pub file_bytes: u64,
}

pub(crate) fn identity(image: &Image<'_>) -> Option<Identity> {
    let mut file = File::open(&image.path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let file_bytes = metadata.len();
    let dos = read_at(&mut file, 0, 64)?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes(dos[0x3c..0x40].try_into().ok()?) as usize;
    let nt = read_at(&mut file, lfanew, 24)?;
    if &nt[0..4] != b"PE\0\0" {
        return None;
    }
    let sections = u16::from_le_bytes(nt[6..8].try_into().ok()?) as usize;
    if sections == 0 || sections > MAX_SECTIONS {
        return None;
    }
    let optional_size = u16::from_le_bytes(nt[20..22].try_into().ok()?) as usize;
    // PE32+ only: the runtime requires an x64 image, and the debug directory
    // is data directory index 6 at optional-header offset 112 + 6 * 8.
    if optional_size < 168 {
        return None;
    }
    let optional = read_at(&mut file, lfanew + 24, optional_size)?;
    if u16::from_le_bytes(optional[0..2].try_into().ok()?) != 0x020B {
        return None;
    }
    let debug_rva = u32::from_le_bytes(optional.get(160..164)?.try_into().ok()?) as usize;
    let debug_size = u32::from_le_bytes(optional.get(164..168)?.try_into().ok()?) as usize;
    if debug_rva == 0 || debug_size == 0 || debug_size > MAX_DEBUG_DIRECTORY_BYTES {
        return None;
    }
    let table = read_at(&mut file, lfanew + 24 + optional_size, sections * 40)?;
    let section_offset = table.chunks_exact(40).find_map(|header| {
        let virtual_size = u32::from_le_bytes(header[8..12].try_into().ok()?) as usize;
        let virtual_address = u32::from_le_bytes(header[12..16].try_into().ok()?) as usize;
        let raw_size = u32::from_le_bytes(header[16..20].try_into().ok()?) as usize;
        let raw_pointer = u32::from_le_bytes(header[20..24].try_into().ok()?) as usize;
        let span = virtual_size.max(raw_size);
        (debug_rva >= virtual_address && debug_rva - virtual_address < span)
            .then_some(raw_pointer + (debug_rva - virtual_address))
    })?;
    let directory = read_at(&mut file, section_offset, debug_size)?;
    for entry in directory.chunks_exact(28) {
        if u32::from_le_bytes(entry[12..16].try_into().ok()?) != CODEVIEW_TYPE {
            continue;
        }
        let data_size = u32::from_le_bytes(entry[16..20].try_into().ok()?) as usize;
        // The debug directory carries the CodeView record at its raw pointer,
        // matching the launcher's PE identity read.
        let data_offset = u32::from_le_bytes(entry[24..28].try_into().ok()?) as usize;
        if data_size < 24 {
            continue;
        }
        let record = read_at(&mut file, data_offset, 24)?;
        if &record[0..4] != b"RSDS" {
            continue;
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&record[4..20]);
        return Some(Identity {
            guid,
            age: u32::from_le_bytes(record[20..24].try_into().ok()?),
            file_bytes,
        });
    }
    None
}

fn read_at(file: &mut File, offset: usize, len: usize) -> Option<Vec<u8>> {
    let mut buffer = vec![0u8; len];
    file.seek(SeekFrom::Start(offset as u64)).ok()?;
    file.read_exact(&mut buffer).ok()?;
    Some(buffer)
}

/// A validated warm record: the exact image base and sorted entry payload the
/// query path consumes, plus the recorded construction statistics.
pub(crate) struct Loaded {
    pub base: usize,
    pub payload: Vec<u8>,
    pub functions: u64,
    pub decoded_bytes: u64,
}

/// Why a record was not reused. Every reason is a cold rebuild, never an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cold {
    NoIdentity,
    Absent,
    Unreadable,
    Oversized,
    Unsupported,
    Stale,
    Corrupt,
}

fn field<const N: usize>(record: &[u8], at: usize) -> Option<[u8; N]> {
    record.get(at..at + N)?.try_into().ok()
}

fn u32_at(record: &[u8], at: usize) -> Option<u32> {
    field(record, at).map(u32::from_le_bytes)
}

fn u64_at(record: &[u8], at: usize) -> Option<u64> {
    field(record, at).map(u64::from_le_bytes)
}

fn read_record(path: &Path) -> Result<Vec<u8>, Cold> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(Cold::Absent),
        Err(_) => return Err(Cold::Unreadable),
    };
    let metadata = file.metadata().map_err(|_| Cold::Unreadable)?;
    if !metadata.is_file() || metadata.len() > MAX_MAP_BYTES as u64 {
        return Err(Cold::Oversized);
    }
    // Include one growth-detection byte beyond the observed file size.
    let limit = metadata.len().checked_add(1).ok_or(Cold::Unreadable)?;
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| Cold::Unreadable)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(Cold::Corrupt);
    }
    Ok(bytes)
}

fn parse(record: &[u8], expected: &Identity, live_base: usize) -> Result<Loaded, Cold> {
    if record.len() < HEADER_BYTES + CHECKSUM_BYTES || record[..MAGIC.len()] != MAGIC {
        return Err(Cold::Corrupt);
    }
    if u32_at(record, 6).ok_or(Cold::Corrupt)? != REVISION {
        return Err(Cold::Stale);
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&field::<16>(record, 10).ok_or(Cold::Corrupt)?);
    let stored = Identity {
        guid,
        age: u32_at(record, 26).ok_or(Cold::Corrupt)?,
        file_bytes: u64_at(record, 30).ok_or(Cold::Corrupt)?,
    };
    if &stored != expected {
        return Err(Cold::Stale);
    }
    let base = u64_at(record, 38).ok_or(Cold::Corrupt)?;
    // The payload contains only image-relative offsets. The recorded base is
    // provenance, never an address to use in this process. Check the original
    // record before applying the existing live-image spot and per-hit checks.
    if base == 0 || base % 4096 != 0 || live_base == 0 || live_base % 4096 != 0 {
        return Err(Cold::Stale);
    }
    let entry_count = u64_at(record, 46).ok_or(Cold::Corrupt)?;
    let functions = u64_at(record, 54).ok_or(Cold::Corrupt)?;
    let decoded_bytes = u64_at(record, 62).ok_or(Cold::Corrupt)?;
    let payload_bytes = u64_at(record, 70).ok_or(Cold::Corrupt)?;
    if payload_bytes % 8 != 0 || payload_bytes / 8 != entry_count {
        return Err(Cold::Corrupt);
    }
    if entry_count as usize > MAX_INDEX_BYTES / std::mem::size_of::<Entry>() {
        return Err(Cold::Oversized);
    }
    let payload_end = HEADER_BYTES.checked_add(payload_bytes as usize).ok_or(Cold::Corrupt)?;
    if record.len() != payload_end + CHECKSUM_BYTES {
        return Err(Cold::Corrupt);
    }
    let checksum = std::str::from_utf8(&record[payload_end..]).map_err(|_| Cold::Corrupt)?;
    if checksum != embercord_core::install::sha256(&record[..payload_end]).as_str() {
        return Err(Cold::Corrupt);
    }
    Ok(Loaded {
        base: live_base,
        payload: record[HEADER_BYTES..payload_end].to_vec(),
        functions,
        decoded_bytes,
    })
}

/// One sampled entry still holds against the live image: its raw field window
/// reproduces the recorded target and the field stays inside a native function.
fn entry_holds(image: &Image<'_>, base: usize, payload: &[u8], at: usize) -> bool {
    let Some(target) = u32_at(payload, at) else {
        return false;
    };
    let Some(field) = u32_at(payload, at + 4) else {
        return false;
    };
    let (Some(field), Some(target)) = (
        base.checked_add(field as usize),
        base.checked_add(target as usize),
    ) else {
        return false;
    };
    let Some(raw) = image.read(field, 4) else {
        return false;
    };
    let Ok(displacement) = raw.try_into() else {
        return false;
    };
    (field + 4).checked_add_signed(i32::from_le_bytes(displacement) as isize) == Some(target)
        && image.function_bounds(field).is_some()
}

/// Sampled proof that a stored record still describes this exact image. The
/// first entry, an even spread and the final entry are always included.
fn spot_check(image: &Image<'_>, base: usize, payload: &[u8]) -> bool {
    let count = payload.len() / 8;
    if count == 0 {
        return true;
    }
    let step = (count / SPOT_CHECKS).max(1);
    let mut index = 0usize;
    while index < count {
        if !entry_holds(image, base, payload, index * 8) {
            return false;
        }
        index += step;
    }
    (count - 1).is_multiple_of(step) || entry_holds(image, base, payload, (count - 1) * 8)
}

/// Load and validate the record for this image. Every rejection is a cold
/// rebuild; the record itself is never modified here.
pub(crate) fn load(image: &Image<'_>, path: &Path) -> Result<Loaded, Cold> {
    let Some(expected) = identity(image) else {
        return Err(Cold::NoIdentity);
    };
    let Some((live_base, _, _)) = image.pdata else {
        return Err(Cold::Unsupported);
    };
    if image.pointer_width != 8 {
        return Err(Cold::Unsupported);
    }
    let record = read_record(path)?;
    let loaded = parse(&record, &expected, live_base)?;
    if !spot_check(image, loaded.base, &loaded.payload) {
        return Err(Cold::Corrupt);
    }
    Ok(loaded)
}

fn temporary_path(path: &Path) -> PathBuf {
    // A process-suffixed name keeps two simultaneous cold launches from
    // interleaving inside one shared temporary file.
    let mut temporary = path.as_os_str().to_os_string();
    temporary.push(format!(".{}.tmp", std::process::id()));
    PathBuf::from(temporary)
}

fn write_record(path: &Path, record: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::File::create(path)?;
    file.write_all(record)?;
    file.flush()
}

/// Serialize and atomically replace the record for this image identity.
/// Best effort: a failure leaves the transient index in place and the next
/// launch simply retries. `payload` is the caller's sorted entry byte image.
pub(crate) fn store(
    image: &Image<'_>,
    path: &Path,
    base: usize,
    payload: &[u8],
    functions: u64,
    decoded_bytes: u64,
) -> bool {
    let Some(expected) = identity(image) else {
        return false;
    };
    if payload.is_empty() || !payload.len().is_multiple_of(8) || payload.len() > MAX_INDEX_BYTES {
        return false;
    }
    let mut record = Vec::with_capacity(HEADER_BYTES + payload.len() + CHECKSUM_BYTES);
    record.extend_from_slice(&MAGIC);
    record.extend_from_slice(&REVISION.to_le_bytes());
    record.extend_from_slice(&expected.guid);
    record.extend_from_slice(&expected.age.to_le_bytes());
    record.extend_from_slice(&expected.file_bytes.to_le_bytes());
    record.extend_from_slice(&(base as u64).to_le_bytes());
    record.extend_from_slice(&((payload.len() / 8) as u64).to_le_bytes());
    record.extend_from_slice(&functions.to_le_bytes());
    record.extend_from_slice(&decoded_bytes.to_le_bytes());
    record.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    record.extend_from_slice(payload);
    debug_assert_eq!(record.len(), HEADER_BYTES + payload.len());
    let checksum = embercord_core::install::sha256(&record);
    record.extend_from_slice(checksum.as_bytes());
    let temporary = temporary_path(path);
    if let Err(error) = write_record(&temporary, &record) {
        log::debug!("private function map record unwritable: {error}");
        return false;
    }
    match fs::rename(&temporary, path) {
        Ok(()) => true,
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            log::debug!("private function map record not replaced: {error}");
            false
        }
    }
}