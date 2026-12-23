//! Persistent, bounded record of one prepared service-plan value.
//!
//! One generic serde payload per host image identity, stored beside the
//! cross-reference map record in the same function-map directory. The record
//! carries image identity, the image base, the caller's variant digest and
//! per-point body digests only — no account, process, preference or message
//! state.
//!
//! Fail closed everywhere: a missing, stale, corrupt, truncated, oversized or
//! unreadable record, an unavailable identity, an absent path, or a point
//! whose live body no longer matches its stored digest is a cold rebuild that
//! behaves exactly like the transient preparation. The owning session still
//! drops before the first hook write.

use crate::reference_scan::private_function_map::{Identity, identity};
use phoenix_hook::image::Image;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MAGIC: [u8; 6] = *b"ECFSPR";
const REVISION: u32 = 2;
const HEADER_BYTES: usize = 90;
const CHECKSUM_BYTES: usize = 64;
const VARIANT_BYTES: usize = 32;
// sha256 lowercase hex, exactly as embercord_core::install::sha256 emits.
const DIGEST_BYTES: usize = 64;
const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
// The current official plan carries 515 distinct function starts; the cap
// leaves headroom for future services without bounding the stored file.
pub(crate) const MAX_POINTS: usize = 1024;
// One point entry is (address, body length, sha256 hex digest of the body).
const POINT_BYTES: usize = 16 + DIGEST_BYTES;
const MAX_RECORD_BYTES: usize =
    HEADER_BYTES + MAX_PAYLOAD_BYTES + MAX_POINTS * POINT_BYTES + CHECKSUM_BYTES;

/// The production record under the private data directory, beside the
/// cross-reference map. `None` without APPDATA; offline tools and tests pass
/// their own bounded path.
pub(crate) fn record_path() -> Option<PathBuf> {
    Some(
        embercord_core::data_directory()
            .ok()?
            .join("function-map")
            .join("prepared.bin"),
    )
}

/// One revalidation anchor: a live function body the caller pins at store
/// time. The module stores each body's sha256 hex digest and re-checks it
/// against the live image on load.
pub(crate) struct Point {
    pub address: usize,
    pub body_len: usize,
}

/// A validated warm record: the exact image base and the deserialized value.
#[derive(Debug, PartialEq)]
pub(crate) struct Loaded<T> {
    pub base: usize,
    pub point_count: usize,
    pub value: T,
}

/// Why a record was not reused. Every reason is a cold rebuild, never an
/// error. `InvalidPoint` is a stored point whose live body no longer matches
/// its digest or bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cold {
    NoIdentity,
    Absent,
    Unreadable,
    Oversized,
    Unsupported,
    Stale,
    Corrupt,
    InvalidPoint,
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
    if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES as u64 {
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

/// The validated record parts before payload deserialization: the image base,
/// the payload bytes and the raw point section.
struct Parsed<'r> {
    base: usize,
    payload: &'r [u8],
    points: &'r [u8],
}

fn parse<'r>(
    record: &'r [u8],
    expected: &Identity,
    live_base: usize,
    variant: &[u8; VARIANT_BYTES],
) -> Result<Parsed<'r>, Cold> {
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
    if base != live_base as u64 {
        return Err(Cold::Stale);
    }
    if field::<VARIANT_BYTES>(record, 46).ok_or(Cold::Corrupt)? != *variant {
        return Err(Cold::Stale);
    }
    let payload_bytes = u64_at(record, 78).ok_or(Cold::Corrupt)?;
    let point_count = u32_at(record, 86).ok_or(Cold::Corrupt)?;
    if payload_bytes > MAX_PAYLOAD_BYTES as u64 || point_count as usize > MAX_POINTS {
        return Err(Cold::Oversized);
    }
    let payload_end = HEADER_BYTES
        .checked_add(payload_bytes as usize)
        .ok_or(Cold::Corrupt)?;
    let points_end = payload_end
        .checked_add(point_count as usize * POINT_BYTES)
        .ok_or(Cold::Corrupt)?;
    if record.len() != points_end + CHECKSUM_BYTES {
        return Err(Cold::Corrupt);
    }
    let checksum = std::str::from_utf8(&record[points_end..]).map_err(|_| Cold::Corrupt)?;
    if checksum != embercord_core::install::sha256(&record[..points_end]).as_str() {
        return Err(Cold::Corrupt);
    }
    Ok(Parsed {
        base: base as usize,
        payload: &record[HEADER_BYTES..payload_end],
        points: &record[payload_end..points_end],
    })
}

/// Revalidation anchors for a stored plan: every distinct function start in
/// the serialized plan that the live image still unwinds. The walk is
/// deterministic (serde_json maps iterate in key order), bounded by the
/// record's point cap, and covers the hook targets and layout anchors that
/// attachment consumes. A point whose live body later differs fails closed.
pub(crate) fn validation_points(
    image: &Image<'_>,
    value: &serde_json::Value,
    base: usize,
) -> Vec<Point> {
    fn walk(
        value: &serde_json::Value,
        image: &Image<'_>,
        base: usize,
        points: &mut Vec<Point>,
        seen: &mut Vec<usize>,
    ) {
        match value {
            serde_json::Value::Object(map) => {
                for value in map.values() {
                    walk(value, image, base, points, seen);
                }
            }
            serde_json::Value::Array(items) => {
                for value in items {
                    walk(value, image, base, points, seen);
                }
            }
            serde_json::Value::Number(number) => {
                let Some(address) = number
                    .as_u64()
                    .and_then(|value| usize::try_from(value).ok())
                else {
                    return;
                };
                if address < base
                    || seen.contains(&address)
                    || points.len() >= MAX_POINTS
                    || !image.is_code(address)
                {
                    return;
                }
                let Some((start, end)) = image.function_bounds(address) else {
                    return;
                };
                if start != address || end <= address {
                    return;
                }
                seen.push(address);
                points.push(Point {
                    address,
                    body_len: end - address,
                });
            }
            _ => {}
        }
    }
    let mut points: Vec<Point> = Vec::new();
    let mut seen: Vec<usize> = Vec::new();
    walk(value, image, base, &mut points, &mut seen);
    points
}

/// Load and validate the record for this image and variant. Every rejection
/// is a cold rebuild; the record itself is never modified here.
pub(crate) fn load<T: Serialize + DeserializeOwned>(
    image: &Image<'_>,
    path: &Path,
    variant: &[u8; VARIANT_BYTES],
) -> Result<Loaded<T>, Cold> {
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
    let parsed = parse(&record, &expected, live_base, variant)?;
    // Reconstruct the expected manifest from plain data before decoding
    // typed runtime values. An omitted or substituted observation fails
    // even if the outer record checksum is internally consistent.
    let payload: serde_json::Value =
        serde_json::from_slice(parsed.payload).map_err(|_| Cold::Corrupt)?;
    let required = validation_points(image, &payload, live_base);
    if required.is_empty()
        || required.len() >= MAX_POINTS
        || required.len() != parsed.points.len() / POINT_BYTES
    {
        return Err(Cold::InvalidPoint);
    }
    // Every pinned body must still hold: executable, unwound, readable and
    // byte-identical to the digest computed at store time.
    for (chunk, expected) in parsed.points.chunks_exact(POINT_BYTES).zip(&required) {
        let address = u64_at(chunk, 0).ok_or(Cold::Corrupt)? as usize;
        let body_len = u64_at(chunk, 8).ok_or(Cold::Corrupt)? as usize;
        let digest = field::<DIGEST_BYTES>(chunk, 16).ok_or(Cold::Corrupt)?;
        if address != expected.address
            || body_len != expected.body_len
            || body_len == 0
            || !image.is_code(address)
            || image.function_bounds(address)
                != Some((
                    address,
                    address.checked_add(body_len).ok_or(Cold::InvalidPoint)?,
                ))
        {
            return Err(Cold::InvalidPoint);
        }
        let Some(body) = image.read(address, body_len) else {
            return Err(Cold::InvalidPoint);
        };
        if embercord_core::install::sha256(body).as_bytes() != &digest[..] {
            return Err(Cold::InvalidPoint);
        }
    }
    let value = serde_json::from_slice(parsed.payload).map_err(|_| Cold::Corrupt)?;
    Ok(Loaded {
        base: parsed.base,
        point_count: parsed.points.len() / POINT_BYTES,
        value,
    })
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
/// Best effort: `false` on any failure leaves the previous record (or none)
/// in place and the next launch simply retries. A point whose body is
/// unreadable fails the whole store — fail closed.
pub(crate) fn store<T: Serialize>(
    image: &Image<'_>,
    path: &Path,
    variant: &[u8; VARIANT_BYTES],
    value: &T,
    points: &[Point],
) -> bool {
    let Some(expected) = identity(image) else {
        return false;
    };
    let Some((live_base, _, _)) = image.pdata else {
        return false;
    };
    if image.pointer_width != 8 {
        return false;
    }
    if points.is_empty() || points.len() >= MAX_POINTS {
        return false;
    }
    let Ok(payload) = serde_json::to_vec(value) else {
        log::debug!("prepared record value not serializable");
        return false;
    };
    if payload.len() > MAX_PAYLOAD_BYTES {
        log::debug!("prepared record payload exceeds {MAX_PAYLOAD_BYTES} bytes");
        return false;
    }
    let mut digests = Vec::with_capacity(points.len());
    for point in points {
        let Some(body) = image.read(point.address, point.body_len) else {
            log::debug!(
                "prepared record point body unreadable at {:#x}",
                point.address
            );
            return false;
        };
        digests.push(embercord_core::install::sha256(body));
    }
    let mut record = Vec::with_capacity(
        HEADER_BYTES + payload.len() + points.len() * POINT_BYTES + CHECKSUM_BYTES,
    );
    record.extend_from_slice(&MAGIC);
    record.extend_from_slice(&REVISION.to_le_bytes());
    record.extend_from_slice(&expected.guid);
    record.extend_from_slice(&expected.age.to_le_bytes());
    record.extend_from_slice(&expected.file_bytes.to_le_bytes());
    record.extend_from_slice(&(live_base as u64).to_le_bytes());
    record.extend_from_slice(variant);
    record.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    record.extend_from_slice(&(points.len() as u32).to_le_bytes());
    record.extend_from_slice(&payload);
    debug_assert_eq!(record.len(), HEADER_BYTES + payload.len());
    for (point, digest) in points.iter().zip(&digests) {
        record.extend_from_slice(&(point.address as u64).to_le_bytes());
        record.extend_from_slice(&(point.body_len as u64).to_le_bytes());
        record.extend_from_slice(digest.as_bytes());
    }
    let checksum = embercord_core::install::sha256(&record);
    record.extend_from_slice(checksum.as_bytes());
    let temporary = temporary_path(path);
    if let Err(error) = write_record(&temporary, &record) {
        log::debug!("prepared record unwritable: {error}");
        return false;
    }
    match fs::rename(&temporary, path) {
        Ok(()) => true,
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            log::debug!("prepared record not replaced: {error}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use serde::{Deserialize, Serialize};
    use std::borrow::Cow;

    const VARIANT: [u8; 32] = [0x5A; 32];
    const OTHER_VARIANT: [u8; 32] = [0xA5; 32];

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    #[serde(deny_unknown_fields)]
    struct Dummy {
        address: usize,
        note: String,
        bytes: Vec<u8>,
    }

    /// One bounded temporary directory per test, removed at the start and end.
    fn map_test_dir(name: &str) -> std::path::PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "embercord-prepared-{name}-{}-{unique}",
            std::process::id()
        ))
    }

    /// A minimal x64 PE host file carrying one CodeView RSDS record, so the
    /// identity parser has an explicit bounded fixture instead of a real image.
    fn write_identity_file(path: &std::path::Path, guid: [u8; 16], age: u32) {
        let mut file = vec![0u8; 0x258];
        file[0..2].copy_from_slice(b"MZ");
        file[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        file[0x40..0x44].copy_from_slice(b"PE\0\0");
        file[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        file[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        file[0x54..0x56].copy_from_slice(&192u16.to_le_bytes());
        file[0x58..0x5a].copy_from_slice(&0x020Bu16.to_le_bytes());
        file[0xf8..0xfc].copy_from_slice(&0x1000u32.to_le_bytes());
        file[0xfc..0x100].copy_from_slice(&28u32.to_le_bytes());
        file[0x120..0x124].copy_from_slice(&0x100u32.to_le_bytes());
        file[0x124..0x128].copy_from_slice(&0x1000u32.to_le_bytes());
        file[0x128..0x12c].copy_from_slice(&0x100u32.to_le_bytes());
        file[0x12c..0x130].copy_from_slice(&0x200u32.to_le_bytes());
        file[0x20c..0x210].copy_from_slice(&2u32.to_le_bytes());
        file[0x210..0x214].copy_from_slice(&24u32.to_le_bytes());
        file[0x214..0x218].copy_from_slice(&0x240u32.to_le_bytes());
        file[0x218..0x21c].copy_from_slice(&0x240u32.to_le_bytes());
        file[0x240..0x244].copy_from_slice(b"RSDS");
        file[0x244..0x254].copy_from_slice(&guid);
        file[0x254..0x258].copy_from_slice(&age.to_le_bytes());
        std::fs::write(path, file).unwrap();
    }

    /// A small hand-built image: one executable segment holding the recorded
    /// point body and a one-entry `.pdata` table giving it exact bounds.
    fn fixture() -> Image<'static> {
        fixture_with_path("synthetic")
    }

    fn fixture_with_path(path: &str) -> Image<'static> {
        let base = 0x140000000usize;
        let low = base + 0x1000;
        let mut table = vec![0u8; 12];
        table[..4].copy_from_slice(&0x1000u32.to_le_bytes());
        table[4..8].copy_from_slice(&0x1010u32.to_le_bytes());
        Image {
            path: path.into(),
            build_id: None,
            segments: vec![
                Segment {
                    addr: low,
                    bytes: Cow::Owned(vec![0xCC; 64]),
                    executable: true,
                    writable: false,
                },
                Segment {
                    addr: base + 0x3000,
                    bytes: Cow::Owned(table),
                    executable: false,
                    writable: false,
                },
            ],
            eh_frame_hdr: None,
            arm_exidx: None,
            pdata: Some((base, base + 0x3000, 12)),
            pointer_width: 8,
        }
    }

    const POINT: Point = Point {
        address: 0x140001000,
        body_len: 16,
    };

    fn dummy() -> Dummy {
        Dummy {
            address: POINT.address,
            note: "plan".to_string(),
            bytes: vec![1, 2, 3],
        }
    }

    #[test]
    fn stored_record_roundtrips_its_value_and_base() {
        let dir = map_test_dir("roundtrip");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0xAB; 16], 7);
        let record = dir.join("function-map").join("prepared.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        let value = dummy();
        assert!(store(&image, &record, &VARIANT, &value, &[POINT]));
        let loaded = load::<Dummy>(&image, &record, &VARIANT).unwrap();
        assert_eq!(loaded.base, 0x140000000);
        assert_eq!(loaded.point_count, 1);
        assert_eq!(loaded.value, value);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_plan_with_absolute_values_never_crosses_base_addresses() {
        let dir = map_test_dir("base-change");
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0xAB; 16], 7);
        let path = dir.join("prepared.bin");
        let mut image = fixture_with_path(host.to_str().unwrap());
        assert!(store(&image, &path, &VARIANT, &dummy(), &[POINT]));
        let (base, table, len) = image.pdata.unwrap();
        image.pdata = Some((base + 0x10000, table + 0x10000, len));
        assert_eq!(load::<Dummy>(&image, &path, &VARIANT), Err(Cold::Stale));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn revalidation_manifest_must_match_the_payload() {
        let dir = map_test_dir("point-coverage");
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0xAB; 16], 7);
        let path = dir.join("prepared.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        assert!(!store(&image, &path, &VARIANT, &dummy(), &[]));
        assert!(store(&image, &path, &VARIANT, &dummy(), &[POINT, POINT]));
        assert_eq!(
            load::<Dummy>(&image, &path, &VARIANT),
            Err(Cold::InvalidPoint)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rewritten_identity_file_makes_the_record_stale() {
        let dir = map_test_dir("identity");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0xAB; 16], 7);
        let record = dir.join("prepared.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        assert!(store(&image, &record, &VARIANT, &dummy(), &[POINT]));
        // A changed host identity invalidates the record.
        write_identity_file(&host, [0xCD; 16], 8);
        assert_eq!(load::<Dummy>(&image, &record, &VARIANT), Err(Cold::Stale));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_different_variant_makes_the_record_stale() {
        let dir = map_test_dir("variant");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0x11; 16], 1);
        let record = dir.join("prepared.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        assert!(store(&image, &record, &VARIANT, &dummy(), &[POINT]));
        assert!(load::<Dummy>(&image, &record, &VARIANT).is_ok());
        assert_eq!(
            load::<Dummy>(&image, &record, &OTHER_VARIANT),
            Err(Cold::Stale)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_flipped_payload_byte_fails_the_record_checksum() {
        let dir = map_test_dir("corrupt");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0x22; 16], 1);
        let record = dir.join("prepared.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        assert!(store(&image, &record, &VARIANT, &dummy(), &[POINT]));
        // One flipped payload byte breaks the record checksum.
        let mut bytes = std::fs::read(&record).unwrap();
        bytes[HEADER_BYTES] ^= 0xFF;
        std::fs::write(&record, bytes).unwrap();
        assert_eq!(load::<Dummy>(&image, &record, &VARIANT), Err(Cold::Corrupt));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_truncated_record_is_corrupt() {
        let dir = map_test_dir("truncated");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0x33; 16], 1);
        let record = dir.join("prepared.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        assert!(store(&image, &record, &VARIANT, &dummy(), &[POINT]));
        // A truncated record cannot carry the checksum.
        let full = std::fs::read(&record).unwrap();
        std::fs::write(&record, &full[..full.len() - CHECKSUM_BYTES + 1]).unwrap();
        assert_eq!(load::<Dummy>(&image, &record, &VARIANT), Err(Cold::Corrupt));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_future_revision_is_stale() {
        let dir = map_test_dir("revision");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0x44; 16], 1);
        let record = dir.join("prepared.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        assert!(store(&image, &record, &VARIANT, &dummy(), &[POINT]));
        // A future revision is stale even when the bytes agree.
        let mut bytes = std::fs::read(&record).unwrap();
        bytes[6..10].copy_from_slice(&(REVISION + 1).to_le_bytes());
        std::fs::write(&record, bytes).unwrap();
        assert_eq!(load::<Dummy>(&image, &record, &VARIANT), Err(Cold::Stale));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mutated_point_body_is_an_invalid_point() {
        let dir = map_test_dir("mutation");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0x55; 16], 1);
        let record = dir.join("prepared.bin");
        let mut image = fixture_with_path(host.to_str().unwrap());
        assert!(store(&image, &record, &VARIANT, &dummy(), &[POINT]));
        assert!(load::<Dummy>(&image, &record, &VARIANT).is_ok());
        // Change one byte of the recorded body; the stored digest no longer
        // holds against the live image.
        image.segments[0].bytes.to_mut()[0] ^= 0x01;
        assert_eq!(
            load::<Dummy>(&image, &record, &VARIANT),
            Err(Cold::InvalidPoint)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_identity_is_a_cold_rebuild_and_stores_nothing() {
        let dir = map_test_dir("no-identity");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("prepared.bin");
        let image = fixture();
        assert_eq!(
            load::<Dummy>(&image, &record, &VARIANT),
            Err(Cold::NoIdentity)
        );
        assert!(!store(&image, &record, &VARIANT, &dummy(), &[POINT]));
        assert!(!record.exists(), "no identity stores nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_record_file_is_absent() {
        let dir = map_test_dir("absent");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0x66; 16], 1);
        let record = dir.join("function-map").join("prepared.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        assert_eq!(load::<Dummy>(&image, &record, &VARIANT), Err(Cold::Absent));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_oversized_payload_is_neither_stored_nor_loaded() {
        let dir = map_test_dir("oversized");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0x77; 16], 1);
        let record = dir.join("prepared.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        let big = Dummy {
            address: POINT.address,
            note: "x".repeat(MAX_PAYLOAD_BYTES + 1),
            bytes: Vec::new(),
        };
        assert!(!store(&image, &record, &VARIANT, &big, &[POINT]));
        assert!(!record.exists());
        // A file beyond the derived record cap is oversized before parsing.
        let oversized = dir.join("oversized.bin");
        std::fs::write(&oversized, vec![0u8; MAX_RECORD_BYTES + 1]).unwrap();
        assert_eq!(
            load::<Dummy>(&image, &oversized, &VARIANT),
            Err(Cold::Oversized)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
