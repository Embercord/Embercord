//! Scoped immutable-image xref index. Drop before installing hooks; the session is never
//! global. Compact actual-instruction references preserve the original all-offset RIP-window
//! semantics. [`ReferenceScan::persistent`] may additionally reuse one bounded on-disk record
//! of the same index across launches; the record carries identity and RVAs only and drops
//! with the session before the first hook write.
#[path = "string_records.rs"]
pub(crate) mod string_records;
#[path = "private_function_map.rs"]
pub(crate) mod private_function_map;
#[path = "text_ranges.rs"]
mod text_ranges;
#[allow(unused_imports)] // Offline tools include this module without the production record path.
pub(crate) use private_function_map::record_path;
type TextSpans = Option<Vec<Vec<Range<usize>>>>;
use iced_x86::{Decoder, DecoderOptions, Instruction};
use phoenix_hook::{image::Image, x86};
use std::{
    cell::RefCell,
    ops::{Deref, Range},
    path::Path,
    time::Instant,
};

const MAX_INDEX_BYTES: usize = 128 * 1024 * 1024;
const FIRST_BLOCK: usize = 65536;

// Grow geometrically, bounded by the same retained-memory ceiling. Fixed
// 64K increments copied over 3 GiB for an eight-million-row table on Windows.
// Fall back to the smaller allocation when a large reservation fails.
fn grow_table<T>(rows: &mut Vec<T>, max_bytes: usize) -> Option<()> {
    let remaining = max_bytes.checked_div(size_of::<T>())?.checked_sub(rows.len())?;
    if remaining == 0 {
        return None;
    }
    let small = FIRST_BLOCK.min(remaining);
    let additional = rows.len().max(small).min(remaining);
    if rows.try_reserve_exact(additional).is_err() {
        if additional == small {
            return None;
        }
        rows.try_reserve_exact(small).ok()?;
    }
    Some(())
}

const MAX_RAW_ENTRIES: usize = 8192;
const MAX_RAW_QUERIES: usize = 32;
const MAX_DECODED_BODIES: usize = 64;
const MAX_DECODED_BODY_BYTES: usize = 8 * 1024 * 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    target: u32,
    field: u32,
}

/// The record payload is the exact sorted entry byte image: one little-endian
/// `(target_rva, field_rva)` pair per entry.
fn payload_from_entries(entries: &[Entry]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(entries.len() * std::mem::size_of::<Entry>());
    for entry in entries {
        payload.extend_from_slice(&entry.target.to_le_bytes());
        payload.extend_from_slice(&entry.field.to_le_bytes());
    }
    payload
}

fn entries_from_payload(payload: &[u8]) -> Option<Vec<Entry>> {
    if !payload.len().is_multiple_of(std::mem::size_of::<Entry>()) {
        return None;
    }
    let mut entries = Vec::with_capacity(payload.len() / std::mem::size_of::<Entry>());
    for chunk in payload.chunks_exact(std::mem::size_of::<Entry>()) {
        let target = u32::from_le_bytes(chunk[..4].try_into().ok()?);
        let field = u32::from_le_bytes(chunk[4..].try_into().ok()?);
        entries.push(Entry { target, field });
    }
    Some(entries)
}
#[derive(Clone, Copy, Debug)]
pub struct Stats {
    pub build_micros: u128,
    pub entries: usize,
    pub retained_bytes: usize,
    pub decoded_functions: usize,
    pub decoded_bytes: usize,
    pub indexed: bool,
    pub cached_bodies: usize,
    pub cached_body_bytes: usize,
    pub body_cache_hits: usize,
    pub body_cache_misses: usize,
    pub body_cache_stale: usize,
    /// `"off"` for [`Self::legacy`]/[`Self::new`]; `"warm"` when a validated
    /// record supplied the index; `"cold"`/`"cold-unpersisted"` for a fresh
    /// build through [`Self::persistent`]; `"none"` without an index.
    pub map: &'static str,
}
type RawReferences = Vec<(usize, usize)>;
type RawCache = Vec<(Range<usize>, RawReferences)>;
struct DecodedBody {
    bounds: (usize, usize),
    bytes: Vec<u8>,
    lines: Vec<x86::Line>,
    retained_bytes: usize,
}
#[derive(Default)]
struct DecodedBodies {
    entries: Vec<DecodedBody>,
    retained_bytes: usize,
    hits: usize,
    misses: usize,
    stale: usize,
}
impl DecodedBodies {
    fn remove(&mut self, index: usize) {
        self.retained_bytes -= self.entries.remove(index).retained_bytes;
    }
}
pub struct ReferenceScan<'a, 'data> {
    image: &'a Image<'data>,
    base: usize,
    index: Option<Vec<Entry>>,
    stats: Stats,
    raw: RefCell<RawCache>,
    strings: RefCell<string_records::Cache>,
    text: std::cell::OnceCell<TextSpans>,
    cache_raw: bool,
    bodies: RefCell<DecodedBodies>,
}
impl<'a, 'data> Deref for ReferenceScan<'a, 'data> {
    type Target = Image<'data>;
    fn deref(&self) -> &Self::Target {
        self.image
    }
}
impl<'a, 'data> ReferenceScan<'a, 'data> {
    pub fn legacy(image: &'a Image<'data>) -> Self {
        Self {
            image,
            base: 0,
            index: None,
            stats: Stats {
                build_micros: 0,
                entries: 0,
                retained_bytes: 0,
                decoded_functions: 0,
                decoded_bytes: 0,
                indexed: false,
                cached_bodies: 0,
                cached_body_bytes: 0,
                body_cache_hits: 0,
                body_cache_misses: 0,
                body_cache_stale: 0,
                map: "off",
            },
            raw: RefCell::new(Vec::new()),
            strings: RefCell::default(),
            text: Default::default(),
            cache_raw: false,
            bodies: RefCell::new(DecodedBodies::default()),
        }
    }
    pub fn new(image: &'a Image<'data>) -> Self {
        let start = Instant::now();
        let mut result = Self::legacy(image);
        result.cache_raw = true;
        if let Some((base, index, functions, bytes)) = Self::build(image) {
            result.base = base;
            result.stats.entries = index.len();
            result.stats.retained_bytes = index.capacity() * std::mem::size_of::<Entry>();
            result.stats.decoded_functions = functions;
            result.stats.decoded_bytes = bytes;
            result.stats.indexed = true;
            result.index = Some(index);
        }
        result.stats.build_micros = start.elapsed().as_micros();
        result
    }
    /// Load-or-build construction against the persistent private function map.
    /// A validated record for this exact image identity replaces the index
    /// build; a cold build persists its fresh index for the next launch when a
    /// path is supplied. Every other behavior matches [`Self::new`], including
    /// the pre-hook drop and the original raw-window query semantics.
    pub fn persistent(image: &'a Image<'data>, path: Option<&Path>) -> Self {
        let start = Instant::now();
        let mut result = Self::legacy(image);
        result.cache_raw = true;
        let mut map = "none";
        if let Some(path) = path {
            match private_function_map::load(image, path) {
                Ok(loaded) => {
                    if let Some(entries) = entries_from_payload(&loaded.payload) {
                        result.base = loaded.base;
                        result.stats.entries = entries.len();
                        result.stats.retained_bytes =
                            entries.capacity() * std::mem::size_of::<Entry>();
                        result.stats.decoded_functions = loaded.functions as usize;
                        result.stats.decoded_bytes = loaded.decoded_bytes as usize;
                        result.stats.indexed = true;
                        result.index = Some(entries);
                        map = "warm";
                    }
                }
                Err(cold) => log::debug!("private function map not reused: {cold:?}"),
            }
        }
        if result.index.is_none() {
            if let Some((base, index, functions, bytes)) = Self::build(image) {
                result.base = base;
                result.stats.entries = index.len();
                result.stats.retained_bytes = index.capacity() * std::mem::size_of::<Entry>();
                result.stats.decoded_functions = functions;
                result.stats.decoded_bytes = bytes;
                result.stats.indexed = true;
                map = "cold";
                if let Some(path) = path {
                    let payload = payload_from_entries(&index);
                    if !private_function_map::store(
                        image,
                        path,
                        base,
                        &payload,
                        functions as u64,
                        bytes as u64,
                    ) {
                        map = "cold-unpersisted";
                    }
                }
                result.index = Some(index);
            }
        }
        result.stats.map = map;
        result.stats.build_micros = start.elapsed().as_micros();
        result
    }
    pub fn stats(&self) -> Stats {
        let bodies = self.bodies.borrow();
        Stats {
            cached_bodies: bodies.entries.len(),
            cached_body_bytes: bodies.retained_bytes,
            body_cache_hits: bodies.hits,
            body_cache_misses: bodies.misses,
            body_cache_stale: bodies.stale,
            ..self.stats
        }
    }

    /// Called only after the indexed hit's live displacement and current unwind bounds checks.
    /// Full current body bytes, not a hash or just the displacement, authorize every cache reuse.
    fn body_line(&self, bounds: (usize, usize), code: &[u8], field: usize) -> Option<x86::Line> {
        let selected = |lines: &[x86::Line]| {
            lines
                .iter()
                .find(|line| (line.addr..line.addr + line.len).contains(&field))
                .map(|line| x86::Line {
                    addr: line.addr,
                    len: line.len,
                    text: line.text.clone(),
                    target: line.target,
                })
        };
        let mut cache = self.bodies.borrow_mut();
        if let Some(index) = cache.entries.iter().position(|body| body.bounds == bounds) {
            if cache.entries[index].bytes == code {
                cache.hits += 1;
                return selected(&cache.entries[index].lines);
            }
            cache.stale += 1;
            cache.remove(index);
        }
        cache.misses += 1;
        // Oversized or uncacheable bodies retain the original uncached disassembly behavior.
        let uncached = || {
            x86::disasm(code, bounds.0, usize::MAX)
                .into_iter()
                .find(|line| (line.addr..line.addr + line.len).contains(&field))
        };
        if code.len() > MAX_DECODED_BODY_BYTES {
            return uncached();
        }
        if cache.entries.capacity() == 0 {
            if cache.entries.try_reserve_exact(MAX_DECODED_BODIES).is_err() {
                return uncached();
            }
            cache.retained_bytes = cache.entries.capacity() * std::mem::size_of::<DecodedBody>();
            if cache.retained_bytes > MAX_DECODED_BODY_BYTES {
                cache.entries = Vec::new();
                cache.retained_bytes = 0;
                return uncached();
            }
        }
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(code.len()).is_err() {
            return uncached();
        }
        bytes.extend_from_slice(code);
        // Decode this exact snapshot, never pair old decoded lines with a later body snapshot.
        let lines = x86::disasm(&bytes, bounds.0, usize::MAX);
        let retained_bytes = lines
            .capacity()
            .checked_mul(std::mem::size_of::<x86::Line>())
            .and_then(|size| size.checked_add(bytes.capacity()))
            .and_then(|size| {
                lines
                    .iter()
                    .try_fold(size, |total, line| total.checked_add(line.text.capacity()))
            });
        let table_bytes = cache.entries.capacity() * std::mem::size_of::<DecodedBody>();
        let Some(retained_bytes) =
            retained_bytes.filter(|bytes| *bytes <= MAX_DECODED_BODY_BYTES - table_bytes)
        else {
            return lines
                .into_iter()
                .find(|line| (line.addr..line.addr + line.len).contains(&field));
        };
        while cache.entries.len() == MAX_DECODED_BODIES
            || cache.retained_bytes > MAX_DECODED_BODY_BYTES - retained_bytes
        {
            cache.remove(0);
        }
        let line = selected(&lines);
        cache.retained_bytes += retained_bytes;
        cache.entries.push(DecodedBody {
            bounds,
            bytes,
            lines,
            retained_bytes,
        });
        line
    }

    fn build(image: &Image<'_>) -> Option<(usize, Vec<Entry>, usize, usize)> {
        if image.pointer_width != 8 {
            return None;
        }
        let (base, pdata, len) = image.pdata?;
        let table = image.read(pdata, len)?;
        if !len.is_multiple_of(12) || len > 32 * 1024 * 1024 {
            return None;
        }
        // Image::read chooses the first containing segment, while raw RIP scanning visits every
        // executable segment. Preserve duplicate/noise cardinality by falling back on overlap.
        if image.segments.len() > 1024 {
            return None;
        }
        let mut ranges = image
            .segments
            .iter()
            .filter(|s| !s.bytes.is_empty())
            .map(|s| Some((s.addr, s.addr.checked_add(s.bytes.len())?)))
            .collect::<Option<Vec<_>>>()?;
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[1].0 < pair[0].1) {
            return None;
        }
        // The legacy binary search can have unusual winners on malformed unsorted tables; do not
        // approximate them by enumerating starts. Such images use the exact original scanner.
        let mut last_begin = None;
        for item in table.chunks_exact(12) {
            let begin = u32::from_le_bytes(item[..4].try_into().ok()?);
            if last_begin.is_some_and(|last| begin < last) {
                return None;
            }
            last_begin = Some(begin);
        }
        let mut entries = Vec::new();
        let mut functions = 0usize;
        let mut bytes = 0usize;
        let decode_limit = image
            .segments
            .iter()
            .filter(|s| s.executable)
            .map(|s| s.bytes.len())
            .sum::<usize>()
            .saturating_mul(2)
            .min(1024 * 1024 * 1024);
        let mut previous = None;
        for item in table.chunks_exact(12) {
            let begin = u32::from_le_bytes(item[..4].try_into().ok()?);
            let end = u32::from_le_bytes(item[4..8].try_into().ok()?);
            if begin >= end {
                continue;
            }
            let start = base.checked_add(begin as usize)?;
            let end_addr = base.checked_add(end as usize)?;
            // Same winning unwind bounds as the original function-relative decoder, including
            // duplicate/overlapping records. Non-executable bytes never produced raw RIP hits.
            if previous == Some((start, end_addr))
                || !image.is_code(start)
                || image.function_bounds(start) != Some((start, end_addr))
            {
                continue;
            }
            previous = Some((start, end_addr));
            let Some(code) = image.read(start, end_addr - start) else {
                continue;
            };
            functions += 1;
            bytes = bytes.checked_add(code.len())?;
            if bytes > decode_limit {
                return None;
            }
            let mut decoder = Decoder::with_ip(64, code, start as u64, DecoderOptions::NONE);
            let mut instruction = Instruction::default();
            while decoder.can_decode() {
                decoder.decode_out(&mut instruction);
                if instruction.is_invalid() {
                    break;
                }
                let target = if instruction.is_ip_rel_memory_operand() {
                    instruction.ip_rel_memory_address()
                } else {
                    instruction.near_branch_target()
                };
                if target == 0 {
                    continue;
                }
                let Ok(target) = usize::try_from(target) else {
                    continue;
                };
                let Some(relative) = target.checked_sub(base).and_then(|v| u32::try_from(v).ok())
                else {
                    continue;
                };
                let ip = usize::try_from(instruction.ip()).ok()?;
                for field in ip..ip + instruction.len() {
                    let Some(raw) = image.read(field, 4) else {
                        continue;
                    };
                    let displacement = i32::from_le_bytes(raw.try_into().ok()?);
                    if (field + 4).checked_add_signed(displacement as isize) != Some(target)
                        || image.function_bounds(field) != Some((start, end_addr))
                    {
                        continue;
                    }
                    if entries.len() == entries.capacity() {
                        grow_table(&mut entries, MAX_INDEX_BYTES)?;
                    }
                    entries.push(Entry {
                        target: relative,
                        field: u32::try_from(field - base).ok()?,
                    });
                }
            }
        }
        entries.sort_unstable_by_key(|e| (e.target, e.field));
        Some((base, entries, functions, bytes))
    }

    /// Confirm indexed hits by the exact original live-read/function-disassembly procedure. A scan
    /// session must not outlive image mutations; the runtime drops it before the first hook write.
    pub fn code_refs(&self, targets: Range<usize>) -> Vec<x86::CodeRef> {
        if targets.contains(&0) {
            return x86::code_refs(self.image, targets);
        }
        let Some(index) = &self.index else {
            return x86::code_refs(self.image, targets);
        };
        let Some(start) = targets
            .start
            .checked_sub(self.base)
            .and_then(|v| u32::try_from(v).ok())
        else {
            return x86::code_refs(self.image, targets);
        };
        let Some(end) = targets
            .end
            .checked_sub(self.base)
            .and_then(|v| u32::try_from(v).ok())
        else {
            return x86::code_refs(self.image, targets);
        };
        if start >= end {
            return Vec::new();
        }
        let first = index.partition_point(|e| e.target < start);
        let last = index.partition_point(|e| e.target < end);
        if last - first > MAX_RAW_ENTRIES {
            return x86::code_refs(self.image, targets);
        }
        let mut matches = index[first..last].iter().collect::<Vec<_>>();
        // Original rip_refs returns segment/address order, not target order.
        matches.sort_unstable_by_key(|e| {
            let field = self.base + e.field as usize;
            (
                self.image
                    .segments
                    .iter()
                    .position(|s| s.contains(field))
                    .unwrap_or(usize::MAX),
                e.field,
            )
        });
        matches
            .into_iter()
            .filter_map(|entry| {
                let field = self.base + entry.field as usize;
                let target = self.base + entry.target as usize;
                let raw = self.image.read(field, 4)?;
                let rel = i32::from_le_bytes(raw.try_into().ok()?);
                if (field + 4).checked_add_signed(rel as isize) != Some(target) {
                    return None;
                }
                let (start, end) = self.image.function_bounds(field)?;
                let line =
                    self.body_line((start, end), self.image.read(start, end - start)?, field)?;
                (line.target == Some(target)).then_some(x86::CodeRef {
                    function: start,
                    line,
                })
            })
            .collect()
    }
    pub(crate) fn find_bytes(&self, text: &[u8]) -> Vec<usize> {
        if !self.cache_raw || !text_ranges::eligible(text) {
            return self.image.find_bytes(text);
        }
        let Some(spans) = self.text.get_or_init(|| {
            // Limit the temporary text index, even on highly fragmented data.
            // Exceeding either cap leaves the original full search in place.
            let mut left = 65536usize;
            if self.image.segments.len() > 4096 {
                return None;
            }
            let mut regions = Vec::new();
            for seg in &self.image.segments {
                let found = text_ranges::ranges(&seg.bytes, left)?;
                left -= found.len();
                regions.push(found);
            }
            Some(regions)
        }) else {
            return self.image.find_bytes(text);
        };
        let finder = memchr::memmem::Finder::new(text);
        let mut results = Vec::new();
        for (seg, spans) in self.image.segments.iter().zip(spans) {
            for span in spans {
                let base = seg.addr + span.start;
                results.extend(
                    finder
                        .find_iter(&seg.bytes[span.clone()])
                        .map(|off| base + off),
                );
            }
        }
        results
    }

    pub(crate) fn string_records(&self, text: &[u8]) -> Vec<usize> {
        if self.cache_raw {
            self.strings.borrow_mut().get_or_find(text, || {
                string_records::from_names(self.image, text, self.find_bytes(text))
            })
        } else {
            string_records::records(self.image, text)
        }
    }

    pub fn literal_loads(&self, at: usize) -> Vec<x86::CodeRef> {
        let mut loads = self.code_refs(at.saturating_sub(512)..at + 1);
        let nearest = loads.iter().filter_map(|l| l.line.target).max();
        loads.retain(|l| l.line.target == nearest);
        loads
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn source_code_refs(&self, path: &[u8], row: u32, column: u32) -> Vec<x86::CodeRef> {
        let mut references = Vec::new();
        for location in self.string_records(path) {
            if self.read_usize(location + 8) == Some(path.len())
                && self.read_u32(location + 16) == Some(row)
                && self.read_u32(location + 20) == Some(column)
            {
                references.extend(
                    self.code_refs(location..location + 1)
                        .into_iter()
                        .filter(|reference| reference.line.text.starts_with("lea ")),
                );
            }
        }
        references
    }

    /// Raw noisy displacement queries retain all original noise; only identical queries memoize.
    pub fn rip_refs(&self, targets: Range<usize>) -> RawReferences {
        if self.cache_raw
            && let Some((_, hits)) = self.raw.borrow().iter().find(|(r, _)| *r == targets)
        {
            return hits.clone();
        }
        let hits = self.image.rip_refs(targets.clone());
        if self.cache_raw && hits.len() <= MAX_RAW_ENTRIES {
            let mut cache = self.raw.borrow_mut();
            let total: usize = cache.iter().map(|(_, hits)| hits.len()).sum();
            if cache.len() < MAX_RAW_QUERIES && total + hits.len() <= MAX_RAW_ENTRIES {
                cache.push((targets, hits.clone()));
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use std::borrow::Cow;
    #[test]
    fn bounded_table_grows_geometrically_and_keeps_every_row() {
        let count = FIRST_BLOCK * 5 + 3;
        let budget = count * size_of::<u64>() + 1;
        let mut rows = Vec::new();
        let mut allocations = 0;
        for i in 0..count {
            if rows.len() == rows.capacity() {
                grow_table(&mut rows, budget).unwrap();
                allocations += 1;
                assert!(rows.capacity() <= count);
            }
            rows.push(i as u64);
        }
        assert_eq!(allocations, 4);
        assert!(grow_table(&mut rows, budget).is_none());
        assert!(rows.iter().copied().eq(0..count as u64));
        assert!(grow_table::<u64>(&mut Vec::new(), 7).is_none());
        assert!(grow_table::<()>(&mut Vec::new(), 1).is_none());
    }

    fn fixture() -> Image<'static> {
        fixture_with_path("synthetic")
    }
    fn fixture_with_path(path: &str) -> Image<'static> {
        let base = 0x140000000usize;
        let low = base + 0x1000;
        let high = base + 0x5000;
        let target = base + 0x3080;
        let lea = |ip: usize, target: usize| {
            let mut b = vec![0x48, 0x8d, 0x05];
            b.extend_from_slice(&((target as isize - (ip + 7) as isize) as i32).to_le_bytes());
            b
        };
        let mut code = vec![0xcc; 80];
        code[..7].copy_from_slice(&lea(low, target));
        code[7] = 0xe8;
        code[8..12].copy_from_slice(&((low + 64) as i64 - (low + 12) as i64).to_le_bytes()[..4]);
        code[12] = 0xc3;
        code[32..34].copy_from_slice(&[0xc7, 0x05]);
        code[34..38]
            .copy_from_slice(&((target + 8) as i64 - (low + 32 + 10) as i64).to_le_bytes()[..4]);
        code[38..42].copy_from_slice(&1u32.to_le_bytes());
        code[42] = 0xc3;
        code[64..71].copy_from_slice(&lea(low + 64, target + 8));
        code[71] = 0xc3;
        let mut upper = vec![0xcc; 16];
        upper[..7].copy_from_slice(&lea(high, target));
        upper[7] = 0xc3;
        let mut data = vec![0u8; 256];
        for (i, (start, end)) in [
            (0x1000u32, 0x1010u32),
            (0x1020, 0x1030),
            (0x1040, 0x1050),
            (0x5000, 0x5010),
        ]
        .into_iter()
        .enumerate()
        {
            data[i * 12..i * 12 + 4].copy_from_slice(&start.to_le_bytes());
            data[i * 12 + 4..i * 12 + 8].copy_from_slice(&end.to_le_bytes());
        }
        Image {
            path: path.into(),
            build_id: None,
            segments: vec![
                Segment {
                    addr: high,
                    bytes: Cow::Owned(upper),
                    executable: true,
                    writable: false,
                },
                Segment {
                    addr: low,
                    bytes: Cow::Owned(code),
                    executable: true,
                    writable: false,
                },
                Segment {
                    addr: base + 0x3000,
                    bytes: Cow::Owned(data),
                    executable: false,
                    writable: false,
                },
            ],
            eh_frame_hdr: None,
            arm_exidx: None,
            pdata: Some((base, base + 0x3000, 48)),
            pointer_width: 8,
        }
    }
    fn tuple(refs: Vec<x86::CodeRef>) -> Vec<(usize, usize, usize, String, Option<usize>)> {
        refs.into_iter()
            .map(|r| {
                (
                    r.function,
                    r.line.addr,
                    r.line.len,
                    r.line.text,
                    r.line.target,
                )
            })
            .collect()
    }
    #[test]
    fn compact_index_preserves_raw_window_noise_semantics_order_and_literal_nearest_start() {
        let image = fixture();
        let scan = ReferenceScan::new(&image);
        assert!(scan.stats().indexed);
        assert_eq!(std::mem::size_of::<Entry>(), 8);
        for range in [
            0x140003080..0x140003081,
            0x140003088..0x140003089,
            0x140003000..0x140003100,
            0x140001040..0x140001041,
        ] {
            assert_eq!(
                tuple(scan.code_refs(range.clone())),
                tuple(x86::code_refs(&image, range))
            );
        }
        let refs = scan.code_refs(0x140003088..0x140003089);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].function, 0x140001040); // immediate-after-RIP remains excluded
        assert_eq!(
            tuple(scan.literal_loads(0x14000308a)),
            tuple(x86::literal_loads(&image, 0x14000308a))
        );
        assert_eq!(
            scan.rip_refs(0x140003080..0x140003090),
            image.rip_refs(0x140003080..0x140003090)
        );
        assert_eq!(
            scan.rip_refs(0x140003080..0x140003090),
            image.rip_refs(0x140003080..0x140003090)
        );
        let range = 0x140003080..0x140003081;
        let original = tuple(scan.code_refs(range.clone()));
        let before = scan.stats();
        assert_eq!(tuple(scan.code_refs(range.clone())), original);
        assert!(scan.stats().body_cache_hits > before.body_cache_hits);
        assert!(before.cached_bodies <= MAX_DECODED_BODIES);
        assert!(before.cached_body_bytes <= MAX_DECODED_BODY_BYTES);
        let cache = scan.bodies.borrow();
        assert_eq!(
            cache.retained_bytes,
            cache.entries.capacity() * std::mem::size_of::<DecodedBody>()
                + cache
                    .entries
                    .iter()
                    .map(|body| body.bytes.capacity()
                        + body.lines.capacity() * std::mem::size_of::<x86::Line>()
                        + body
                            .lines
                            .iter()
                            .map(|line| line.text.capacity())
                            .sum::<usize>())
                    .sum::<usize>()
        );
        drop(cache);
        // Transfer warm entries into an independent image rather than mutate borrowed bytes.
        // Same bounds, target and rel32; only the LEA destination changes from RAX to RCX.
        let mut changed = fixture();
        changed.segments[0].bytes.to_mut()[2] = 0x0d;
        let changed_scan = ReferenceScan::new(&changed);
        *changed_scan.bodies.borrow_mut() = scan.bodies.replace(DecodedBodies::default());
        let expected = tuple(x86::code_refs(&changed, range.clone()));
        assert_ne!(expected, original);
        assert_eq!(tuple(changed_scan.code_refs(range)), expected);
        assert_eq!(changed_scan.stats().body_cache_stale, 1);
    }
    #[test]
    fn index_preserves_windows_crossing_unwind_body_end() {
        for split_segment in [false, true] {
            let mut image = fixture();
            let start = image.segments[0].addr;
            let target = start + 6;
            // Both the CALL's rel32 and the zero window one byte later reach the same target.
            // That second window extends one byte past this five-byte unwind body.
            image.segments[0].bytes.to_mut()[..6].copy_from_slice(&[0xe8, 1, 0, 0, 0, 0]);
            image.segments[2].bytes.to_mut()[40..44].copy_from_slice(&0x5005u32.to_le_bytes());
            if split_segment {
                let tail = image.segments[0].bytes.to_mut().split_off(5);
                image.segments.push(Segment {
                    addr: start + 5,
                    bytes: Cow::Owned(tail),
                    executable: true,
                    writable: false,
                });
            }

            let scan = ReferenceScan::new(&image);
            assert!(scan.stats().indexed);
            let range = target..target + 1;
            let legacy = tuple(x86::code_refs(&image, range.clone()));
            assert_eq!(legacy.len(), if split_segment { 1 } else { 2 });
            assert!(legacy.iter().all(|reference| reference.1 == start));
            assert_eq!(tuple(scan.code_refs(range)), legacy);
        }
    }

    #[test]
    fn rebuilt_index_observes_mutations_and_unsupported_image_falls_back_to_original() {
        let mut image = fixture();
        let original = tuple(ReferenceScan::new(&image).code_refs(0x140003080..0x140003081));
        image.segments[0].bytes.to_mut()[0] = 0xc3;
        let updated = tuple(ReferenceScan::new(&image).code_refs(0x140003080..0x140003081));
        assert_ne!(updated, original);
        assert_eq!(
            updated,
            tuple(x86::code_refs(&image, 0x140003080..0x140003081))
        );
        image.pointer_width = 4;
        let fallback = ReferenceScan::new(&image);
        assert!(!fallback.stats().indexed);
        assert_eq!(
            tuple(fallback.code_refs(0x140003080..0x140003081)),
            tuple(x86::code_refs(&image, 0x140003080..0x140003081))
        );
    }
    #[test]
    fn overlapping_segments_unsorted_or_partial_pdata_use_exact_original_fallback() {
        for mutation in 0..3 {
            let mut image = fixture();
            match mutation {
                0 => {
                    let s = &image.segments[0];
                    image.segments.push(Segment {
                        addr: s.addr,
                        bytes: Cow::Owned(s.bytes.to_vec()),
                        executable: true,
                        writable: false,
                    });
                }
                1 => image.segments[2].bytes.to_mut()[12..16]
                    .copy_from_slice(&0x6000u32.to_le_bytes()),
                _ => image.pdata.as_mut().unwrap().2 -= 1,
            }
            let scan = ReferenceScan::new(&image);
            assert!(!scan.stats().indexed);
            let range = 0x140003080..0x140003090;
            assert_eq!(
                tuple(scan.code_refs(range.clone())),
                tuple(x86::code_refs(&image, range))
            );
        }
    }
    #[test]
    fn sorted_overlapping_unwind_invalid_decode_and_outside_targets_preserve_legacy_results() {
        let mut image = fixture();
        // The first function overlaps the second; field-level native bounds choose its owner.
        image.segments[2].bytes.to_mut()[4..8].copy_from_slice(&0x1030u32.to_le_bytes());
        image.segments[1].bytes.to_mut()[15] = 0x0f;
        let scan = ReferenceScan::new(&image);
        assert!(scan.stats().indexed);
        for range in [0x140003080..0x140003090, 0..1, usize::MAX - 1..usize::MAX] {
            assert_eq!(
                tuple(scan.code_refs(range.clone())),
                tuple(x86::code_refs(&image, range))
            );
        }
        let mut image = fixture();
        image.segments[1].bytes.to_mut()[0] = 0x62;
        image.segments[2].bytes.to_mut()[4..8].copy_from_slice(&0x1001u32.to_le_bytes());
        let scan = ReferenceScan::new(&image);
        assert!(scan.stats().indexed);
        let range = 0x140003080..0x140003090;
        assert_eq!(
            tuple(scan.code_refs(range.clone())),
            tuple(x86::code_refs(&image, range))
        );
        let mut image = fixture();
        image.segments[1].bytes.to_mut().truncate(6);
        let scan = ReferenceScan::new(&image);
        let range = 0x140003080..0x140003090;
        assert_eq!(
            tuple(scan.code_refs(range.clone())),
            tuple(x86::code_refs(&image, range))
        );
    }

    /// One bounded temporary directory per test, removed at the end.
    fn map_test_dir(name: &str) -> std::path::PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("embercord-map-{name}-{}-{unique}", std::process::id()))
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

    #[test]
    fn persistent_map_warms_from_its_stored_record_and_preserves_query_results() {
        let dir = map_test_dir("roundtrip");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0xAB; 16], 7);
        let record = dir.join("function-map").join("map.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        let cold = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(cold.stats().map, "cold");
        assert!(cold.stats().indexed);
        assert!(record.is_file(), "the cold build must persist its record");
        let warm = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(warm.stats().map, "warm");
        assert!(warm.stats().indexed);
        assert_eq!(warm.stats().entries, cold.stats().entries);
        for range in [
            0x140003080..0x140003081,
            0x140003088..0x140003089,
            0x140003000..0x140003100,
            0x140001040..0x140001041,
        ] {
            assert_eq!(
                tuple(cold.code_refs(range.clone())),
                tuple(warm.code_refs(range))
            );
        }
        // A changed host identity invalidates the record and rebuilds it.
        write_identity_file(&host, [0xCD; 16], 8);
        let stale = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(stale.stats().map, "cold");
        let restored = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(restored.stats().map, "warm");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_host_relative_map_is_revalidated_at_another_base() {
        let dir = map_test_dir("relative-map");
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0xAB; 16], 7);
        let record = dir.join("map.bin");
        let old = fixture_with_path(host.to_str().unwrap());
        assert_eq!(ReferenceScan::persistent(&old, Some(&record)).stats().map, "cold");
        let original = std::fs::read(&record).unwrap();
        let mut image = fixture_with_path(host.to_str().unwrap());
        let delta = 0x400000;
        for segment in &mut image.segments {
            segment.addr += delta;
        }
        let (base, table, len) = image.pdata.unwrap();
        image.pdata = Some((base + delta, table + delta, len));
        let warm = ReferenceScan::persistent(&image, Some(&record));
        let cold = ReferenceScan::new(&image);
        assert_eq!(warm.stats().map, "warm");
        let range = (base + delta + 0x3080)..(base + delta + 0x3081);
        let expected = tuple(cold.code_refs(range.clone()));
        assert!(!expected.is_empty());
        assert_eq!(tuple(warm.code_refs(range)), expected);
        assert_eq!(std::fs::read(&record).unwrap(), original);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_truncated_and_revised_records_are_always_cold_rebuilds() {
        let dir = map_test_dir("validation");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0x11; 16], 1);
        let record = dir.join("map.bin");
        let image = fixture_with_path(host.to_str().unwrap());
        let first = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(first.stats().map, "cold");
        // One flipped payload byte breaks the record checksum.
        let mut bytes = std::fs::read(&record).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xFF;
        std::fs::write(&record, bytes).unwrap();
        let corrupt = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(corrupt.stats().map, "cold");
        // A truncated record cannot carry the checksum.
        let full = std::fs::read(&record).unwrap();
        std::fs::write(&record, &full[..full.len() - 16]).unwrap();
        let truncated = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(truncated.stats().map, "cold");
        // A damaged, unaligned base is never accepted.
        let mut bytes = std::fs::read(&record).unwrap();
        bytes[38..46].copy_from_slice(&(0x140000008u64).to_le_bytes());
        std::fs::write(&record, bytes).unwrap();
        let wrong_base = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(wrong_base.stats().map, "cold");
        // A future revision is stale even when the bytes agree.
        let mut bytes = std::fs::read(&record).unwrap();
        bytes[6..10].copy_from_slice(&2u32.to_le_bytes());
        std::fs::write(&record, bytes).unwrap();
        let revised = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(revised.stats().map, "cold");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mutated_image_fails_the_sampled_record_validation() {
        let dir = map_test_dir("mutation");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("Discord.exe");
        write_identity_file(&host, [0x22; 16], 1);
        let record = dir.join("map.bin");
        let mut image = fixture_with_path(host.to_str().unwrap());
        let first = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(first.stats().map, "cold");
        let warm = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(warm.stats().map, "warm");
        // Change one byte of a recorded displacement window; the entry no
        // longer holds against the live image.
        image.segments[0].bytes.to_mut()[3] ^= 0x01;
        let mutated = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(mutated.stats().map, "cold");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_identity_or_path_keeps_the_original_transient_behavior() {
        let dir = map_test_dir("identity");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("map.bin");
        let image = fixture();
        let scan = ReferenceScan::persistent(&image, Some(&record));
        assert_eq!(scan.stats().map, "cold-unpersisted");
        assert!(scan.stats().indexed);
        assert!(!record.exists(), "no identity stores nothing");
        let bare = ReferenceScan::persistent(&image, None);
        assert_eq!(bare.stats().map, "cold");
        let fresh = ReferenceScan::new(&image);
        let range = 0x140003080..0x140003081;
        assert_eq!(
            tuple(scan.code_refs(range.clone())),
            tuple(fresh.code_refs(range.clone()))
        );
        assert_eq!(
            tuple(bare.code_refs(range.clone())),
            tuple(fresh.code_refs(range))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
