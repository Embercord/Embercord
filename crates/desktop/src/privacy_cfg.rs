//! Admission of the two owned explicit-Sentry assembly entries before factory publication.
//! No foreign process handle, policy/protection change, callback invocation or slot write.
//!
//! Contracts: Microsoft SetProcessValidCallTargets / CFG PE metadata, and Windows SDK 26100
//! winnt.h CFG_CALL_TARGET_{VALID,PROCESSED}. A failed/partial admission is never undone by
//! invalidating targets: their previous CFG validity is unknown. The startup owner fails closed.
//! https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-setprocessvalidcalltargets
//! https://learn.microsoft.com/windows/win32/secbp/pe-metadata
#![cfg(all(windows, target_arch = "x86_64"))]

use phoenix_hook::x86;
use std::{collections::BTreeMap, ffi::c_void, mem::MaybeUninit};
use windows_sys::Win32::{
    Foundation::GetLastError,
    System::{
        Memory::{
            CFG_CALL_TARGET_INFO, MEM_COMMIT, MEM_IMAGE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE,
            PAGE_EXECUTE_READ, PAGE_GUARD, PAGE_NOACCESS, SetProcessValidCallTargets, VirtualQuery,
        },
        Threading::{GetCurrentProcess, GetProcessMitigationPolicy, ProcessControlFlowGuardPolicy},
    },
};

type Result<T> = std::result::Result<T, String>;
const VALID: usize = 1;
const PROCESSED: usize = 2;
const CFG_ENABLED: u32 = 1;
const CFG_STRICT: u32 = 4;
const GUARD_CF: u16 = 0x4000;
const CF_INSTRUMENTED_AND_TABLE: u32 = 0x500;
const SECTION_EXECUTE: u32 = 0x2000_0000;
const SECTION_WRITE: u32 = 0x8000_0000;

unsafe extern "C" {
    static __ImageBase: u8;
    fn embercord_sentry_explicit_async();
    fn embercord_sentry_explicit_blocking();
    static EMBERCORD_SENTRY_EXPLICIT_READY: u8;
    static EMBERCORD_SENTRY_EXPLICIT_DROP: u8;
    static EMBERCORD_SENTRY_EXPLICIT_ASYNC_ALLOC: u8;
    static EMBERCORD_SENTRY_EXPLICIT_BLOCKING_ALLOC: u8;
    static EMBERCORD_SENTRY_EXPLICIT_ASYNC_TABLE: u8;
    static EMBERCORD_SENTRY_EXPLICIT_BLOCKING_TABLE: u8;
    static EMBERCORD_SENTRY_EXPLICIT_ASYNC_CONSTRUCTED: u8;
    static EMBERCORD_SENTRY_EXPLICIT_BLOCKING_CONSTRUCTED: u8;
}

// GetSystemInfo is a read-only current-system query. Keep its SDK layout local instead of
// adding a workspace-wide windows-sys feature solely for the page-size field.
#[repr(C)]
struct SystemInfo {
    architecture: u32,
    page_size: u32,
    minimum_address: *mut c_void,
    maximum_address: *mut c_void,
    processor_mask: usize,
    processors: u32,
    processor_type: u32,
    allocation_granularity: u32,
    processor_level: u16,
    processor_revision: u16,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemInfo(info: *mut SystemInfo);
}

fn need(condition: bool, reason: &str) -> Result<()> {
    condition
        .then_some(())
        .ok_or_else(|| format!("explicit Sentry CFG: {reason}"))
}
fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(at..at + 2)
            .and_then(|b| b.try_into().ok())
            .ok_or("explicit Sentry CFG: truncated PE word")?,
    ))
}
fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .ok_or("explicit Sentry CFG: truncated PE dword")?,
    ))
}
fn usize_at(bytes: &[u8], at: usize) -> Result<usize> {
    Ok(usize::from_le_bytes(
        bytes
            .get(at..at + 8)
            .and_then(|b| b.try_into().ok())
            .ok_or("explicit Sentry CFG: truncated PE pointer")?,
    ))
}
fn copied(address: usize, bytes: usize) -> Result<Vec<u8>> {
    address
        .checked_add(bytes)
        .ok_or("explicit Sentry CFG: read overflow")?;
    x86::read_memory(address, bytes)
        .filter(|b| b.len() == bytes)
        .ok_or_else(|| "explicit Sentry CFG: owned module read failed".into())
}

#[derive(Clone, Copy, Debug)]
struct Mapping {
    base: usize,
    end: usize,
    allocation: usize,
    committed_image: bool,
    executable_readonly: bool,
}
trait AdmissionApi {
    fn mapping(&mut self, address: usize) -> Result<Mapping>;
    fn policy(&mut self) -> Result<u32>;
    fn page_size(&mut self) -> Result<usize>;
    fn register(
        &mut self,
        base: usize,
        size: usize,
        targets: &mut [CFG_CALL_TARGET_INFO],
    ) -> Result<()>;
}
struct CurrentProcess;
impl AdmissionApi for CurrentProcess {
    fn mapping(&mut self, address: usize) -> Result<Mapping> {
        let mut info = MaybeUninit::<MEMORY_BASIC_INFORMATION>::uninit();
        // SAFETY: this reads the current process mapping and fully initializes info on success.
        let bytes = unsafe {
            VirtualQuery(
                address as *const c_void,
                info.as_mut_ptr(),
                size_of_val(&info),
            )
        };
        need(bytes == size_of_val(&info), "mapping query failed")?;
        let info = unsafe { info.assume_init() };
        let base = info.BaseAddress as usize;
        Ok(Mapping {
            base,
            end: base
                .checked_add(info.RegionSize)
                .ok_or("explicit Sentry CFG: mapping overflow")?,
            allocation: info.AllocationBase as usize,
            committed_image: info.State == MEM_COMMIT
                && info.Type == MEM_IMAGE
                && info.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0,
            executable_readonly: matches!(info.Protect & 0xff, PAGE_EXECUTE | PAGE_EXECUTE_READ),
        })
    }
    fn policy(&mut self) -> Result<u32> {
        // SDK PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY is one DWORD union. No policy is set.
        let mut flags = 0_u32;
        let ok = unsafe {
            GetProcessMitigationPolicy(
                GetCurrentProcess(),
                ProcessControlFlowGuardPolicy,
                (&raw mut flags).cast(),
                size_of_val(&flags),
            )
        };
        need(ok != 0, "current-process policy query failed")?;
        Ok(flags)
    }
    fn page_size(&mut self) -> Result<usize> {
        let mut info = MaybeUninit::<SystemInfo>::uninit();
        // SAFETY: SDK GetSystemInfo writes this complete native SYSTEM_INFO layout.
        unsafe { GetSystemInfo(info.as_mut_ptr()) };
        Ok(unsafe { info.assume_init() }.page_size as usize)
    }
    fn register(
        &mut self,
        base: usize,
        size: usize,
        targets: &mut [CFG_CALL_TARGET_INFO],
    ) -> Result<()> {
        // SAFETY: admission validated these exact owned entry offsets and executable pages.
        // Only the current-process pseudo-handle is used; no other process can be selected.
        let ok = unsafe {
            SetProcessValidCallTargets(
                GetCurrentProcess(),
                base as *const c_void,
                size,
                targets.len() as u32,
                targets.as_mut_ptr(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "explicit Sentry CFG: target admission failed ({})",
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Section {
    start: usize,
    end: usize,
    flags: u32,
}
struct OwnImage {
    base: usize,
    bytes: usize,
    cfg_image: bool,
    sections: Vec<Section>,
    pdata: (usize, usize),
    load_config: (usize, usize),
}
impl OwnImage {
    fn inspect(api: &mut impl AdmissionApi, base: usize) -> Result<Self> {
        let header = api.mapping(base)?;
        need(
            header.base == base && header.allocation == base && header.committed_image,
            "image headers do not belong to this module",
        )?;
        let dos = copied(base, 64)?;
        need(dos.starts_with(b"MZ"), "owned DOS header changed")?;
        let pe = u32_at(&dos, 0x3c)? as usize;
        need(
            pe.checked_add(264)
                .and_then(|n| base.checked_add(n))
                .is_some_and(|end| end <= header.end),
            "owned PE header extent",
        )?;
        let nt = copied(base + pe, 264)?;
        need(
            nt.starts_with(b"PE\0\0")
                && u16_at(&nt, 4)? == 0x8664
                && u16_at(&nt, 24)? == 0x20b
                && u16_at(&nt, 20)? >= 240,
            "owned image is not PE64 AMD64",
        )?;
        let bytes = u32_at(&nt, 24 + 56)? as usize;
        let headers = u32_at(&nt, 24 + 60)? as usize;
        need(
            bytes != 0
                && base.checked_add(bytes).is_some()
                && headers <= bytes
                && base + headers <= header.end
                && u32_at(&nt, 24 + 108)? >= 11,
            "owned image bounds/directories changed",
        )?;
        let section_at = pe + 24 + u16_at(&nt, 20)? as usize;
        let count = u16_at(&nt, 6)? as usize;
        need(
            count != 0
                && section_at
                    .checked_add(count * 40)
                    .is_some_and(|end| end <= headers),
            "owned section table bounds",
        )?;
        let raw = copied(base + section_at, count * 40)?;
        let mut sections = Vec::new();
        for entry in raw.chunks_exact(40) {
            let start = u32_at(entry, 12)? as usize;
            let length = (u32_at(entry, 8)? as usize).max(u32_at(entry, 16)? as usize);
            let end = start
                .checked_add(length)
                .filter(|end| *end <= bytes)
                .ok_or("explicit Sentry CFG: owned section overflow")?;
            sections.push(Section {
                start,
                end,
                flags: u32_at(entry, 36)?,
            });
        }
        let directory = |index: usize| -> Result<(usize, usize)> {
            Ok((
                u32_at(&nt, 24 + 112 + index * 8)? as usize,
                u32_at(&nt, 24 + 116 + index * 8)? as usize,
            ))
        };
        Ok(Self {
            base,
            bytes,
            cfg_image: u16_at(&nt, 24 + 70)? & GUARD_CF != 0,
            sections,
            pdata: directory(3)?,
            load_config: directory(10)?,
        })
    }
    fn read(&self, rva: usize, bytes: usize) -> Result<Vec<u8>> {
        need(
            rva.checked_add(bytes).is_some_and(|end| end <= self.bytes),
            "owned RVA bounds",
        )?;
        copied(self.base + rva, bytes)
    }
    fn readonly_section(&self, rva: usize, bytes: usize, code: bool) -> bool {
        self.sections.iter().any(|s| {
            s.start <= rva
                && rva.checked_add(bytes).is_some_and(|end| end <= s.end)
                && s.flags & SECTION_WRITE == 0
                && (s.flags & SECTION_EXECUTE != 0) == code
        })
    }
    fn entries(&self, symbols: &Symbols) -> Result<Proof> {
        let (rva, bytes) = self.pdata;
        need(
            bytes != 0 && bytes % 12 == 0 && self.readonly_section(rva, bytes, false),
            "owned exception directory changed",
        )?;
        let pdata = self.read(rva, bytes)?;
        let mut entries = [Entry {
            address: 0,
            bytes: 0,
            compiled_valid: false,
        }; 2];
        for index in 0..2 {
            let entry = symbols.entries[index];
            let entry_rva = entry
                .checked_sub(self.base)
                .ok_or("explicit Sentry CFG: foreign entry")?;
            let found: Vec<_> = pdata
                .chunks_exact(12)
                .filter(|row| u32_at(row, 0).ok() == Some(entry_rva as u32))
                .collect();
            need(
                entry_rva <= u32::MAX as usize && found.len() == 1,
                "exact owned entry unwind record missing",
            )?;
            let end = u32_at(found[0], 4)? as usize;
            let unwind = u32_at(found[0], 8)? as usize;
            let length = end
                .checked_sub(entry_rva)
                .ok_or("explicit Sentry CFG: entry extent")?;
            need(
                length
                    == if cfg!(feature = "native-development-hooks") {
                        0x58
                    } else {
                        0x50
                    }
                    && self.readonly_section(entry_rva, length, true)
                    && self.readonly_section(unwind, 6, false),
                "owned entry code/unwind mapping changed",
            )?;
            need(
                self.read(unwind, 6)? == [1, 4, 1, 0, 4, 0x42],
                "owned entry SEH shape changed",
            )?;
            check_entry(&self.read(entry_rva, length)?, index, symbols)?;
            entries[index] = Entry {
                address: entry,
                bytes: length,
                compiled_valid: false,
            };
        }
        let metadata_valid = self.gfid_entries(&mut entries)?;
        Ok(Proof {
            base: self.base,
            end: self.base + self.bytes,
            metadata_valid,
            entries,
        })
    }
    fn gfid_entries(&self, entries: &mut [Entry; 2]) -> Result<bool> {
        let (rva, bytes) = self.load_config;
        if rva == 0 && bytes == 0 {
            return Ok(false);
        }
        need(
            bytes >= 4 && self.readonly_section(rva, bytes, false),
            "owned load config mapping changed",
        )?;
        let config = self.read(rva, bytes)?;
        let size = u32_at(&config, 0)? as usize;
        need(size <= bytes, "owned load config extent changed")?;
        if size < 148 {
            return Ok(false);
        }
        let flags = u32_at(&config, 144)?;
        if !self.cfg_image || flags & CF_INSTRUMENTED_AND_TABLE != CF_INSTRUMENTED_AND_TABLE {
            return Ok(false);
        }
        let table = usize_at(&config, 128)?;
        let count = usize_at(&config, 136)?;
        if table == 0 && count == 0 {
            return Ok(true);
        }
        let stride = 4 + (flags >> 28) as usize;
        let length = count
            .checked_mul(stride)
            .ok_or("explicit Sentry CFG: GFID extent overflow")?;
        let rva = table
            .checked_sub(self.base)
            .ok_or("explicit Sentry CFG: foreign GFID table")?;
        need(
            count != 0 && self.readonly_section(rva, length, false),
            "owned GFID table bounds changed",
        )?;
        let table = self.read(rva, length)?;
        mark_compiler_gfids(&table, stride, self.base, self.bytes, entries)?;
        Ok(true)
    }
}

fn mark_compiler_gfids(
    table: &[u8],
    stride: usize,
    base: usize,
    bytes: usize,
    entries: &mut [Entry; 2],
) -> Result<()> {
    need(
        (4..=19).contains(&stride) && table.len() % stride == 0,
        "owned GFID stride changed",
    )?;
    let mut previous = None;
    for row in table.chunks_exact(stride) {
        let rva = u32_at(row, 0)? as usize;
        need(
            rva < bytes && previous.is_none_or(|p| p < rva),
            "owned GFID table is not sorted/unique",
        )?;
        previous = Some(rva);
        for entry in entries
            .iter_mut()
            .filter(|e| e.address.checked_sub(base) == Some(rva))
        {
            // Explicit compiler suppression must not become a dynamic-admission fallback.
            need(
                stride == 4 || row[4] & 3 == 0,
                "owned entry is compiler-suppressed",
            )?;
            entry.compiled_valid = true;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Symbols {
    entries: [usize; 2],
    ready: usize,
    drop_options: usize,
    allocators: [usize; 2],
    tables: [usize; 2],
    counters: [usize; 2],
}
fn symbols() -> Symbols {
    Symbols {
        entries: [
            embercord_sentry_explicit_async as *const () as usize,
            embercord_sentry_explicit_blocking as *const () as usize,
        ],
        ready: &raw const EMBERCORD_SENTRY_EXPLICIT_READY as usize,
        drop_options: &raw const EMBERCORD_SENTRY_EXPLICIT_DROP as usize,
        allocators: [
            &raw const EMBERCORD_SENTRY_EXPLICIT_ASYNC_ALLOC as usize,
            &raw const EMBERCORD_SENTRY_EXPLICIT_BLOCKING_ALLOC as usize,
        ],
        tables: [
            &raw const EMBERCORD_SENTRY_EXPLICIT_ASYNC_TABLE as usize,
            &raw const EMBERCORD_SENTRY_EXPLICIT_BLOCKING_TABLE as usize,
        ],
        counters: [
            &raw const EMBERCORD_SENTRY_EXPLICIT_ASYNC_CONSTRUCTED as usize,
            &raw const EMBERCORD_SENTRY_EXPLICIT_BLOCKING_CONSTRUCTED as usize,
        ],
    }
}
fn check_entry(bytes: &[u8], index: usize, symbols: &Symbols) -> Result<()> {
    let code = x86::disasm(bytes, symbols.entries[index], usize::MAX);
    let counter = cfg!(feature = "native-development-hooks");
    let expected = [
        "sub rsp,28h",
        "@ready",
        "@not-ready",
        "mov rcx,rdx",
        "@drop",
        "mov ecx,8",
        "mov edx,10h",
        "@allocate",
        "test rax,rax",
        "@null",
        "mov qword ptr [rax],1",
        "mov qword ptr [rax+8],1",
        "@counter",
        "@table",
        "add rsp,28h",
        "ret",
        "mov ecx,7",
        "int 29h",
        "ud2",
    ];
    let expected: Vec<_> = expected
        .into_iter()
        .filter(|s| counter || *s != "@counter")
        .collect();
    need(
        code.len() == expected.len()
            && code
                .last()
                .is_some_and(|l| l.addr + l.len == symbols.entries[index] + bytes.len()),
        "owned entry instruction extent changed",
    )?;
    let fail = code[code.len() - 3].addr;
    for (line, expected) in code.iter().zip(expected) {
        let target =
            |prefix: &str, address| line.text.starts_with(prefix) && line.target == Some(address);
        let matches = match expected {
            "@ready" => target("cmp qword ptr [", symbols.ready) && line.text.ends_with("],1"),
            "@not-ready" => target("jne ", fail),
            "@drop" => target("call qword ptr [", symbols.drop_options),
            "@allocate" => target("call qword ptr [", symbols.allocators[index]),
            "@null" => target("je ", fail),
            "@counter" => target("lock inc qword ptr [", symbols.counters[index]),
            "@table" => target("mov rdx,[", symbols.tables[index]),
            text => line.text == text,
        };
        need(matches, "owned entry instruction/global identity changed")?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Entry {
    address: usize,
    bytes: usize,
    compiled_valid: bool,
}
struct Proof {
    base: usize,
    end: usize,
    metadata_valid: bool,
    entries: [Entry; 2],
}
fn admit_with(api: &mut impl AdmissionApi, proof: &Proof) -> Result<()> {
    need(
        proof.entries[0].address != proof.entries[1].address,
        "entries are not distinct",
    )?;
    let mut mappings = Vec::new();
    for entry in proof.entries {
        need(
            entry.address % 16 == 0
                && proof.base <= entry.address
                && entry
                    .address
                    .checked_add(entry.bytes)
                    .is_some_and(|end| end <= proof.end),
            "entry is not aligned inside this module",
        )?;
        let map = api.mapping(entry.address)?;
        need(
            map.allocation == proof.base
                && map.committed_image
                && map.executable_readonly
                && map.base <= entry.address
                && entry
                    .address
                    .checked_add(entry.bytes)
                    .is_some_and(|end| end <= map.end),
            "entry executable mapping/ownership changed",
        )?;
        mappings.push(map);
    }
    let policy = api.policy()?;
    need(
        policy & CFG_STRICT == 0 || proof.metadata_valid,
        "StrictMode requires a CFG-compatible owned image",
    )?;
    if policy & CFG_ENABLED == 0 {
        return Ok(());
    } // The registration API fails when CFG is off.
    if proof.entries.iter().all(|e| e.compiled_valid) {
        return Ok(());
    }
    let page_size = api.page_size()?;
    need(
        page_size >= 16 && page_size.is_power_of_two(),
        "system page size unavailable",
    )?;
    let mut pages: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (entry, mapping) in proof.entries.iter().zip(mappings) {
        if entry.compiled_valid {
            continue;
        }
        let page = entry.address & !(page_size - 1);
        need(
            page >= mapping.base
                && page
                    .checked_add(page_size)
                    .is_some_and(|end| end <= mapping.end),
            "entry executable page extent changed",
        )?;
        pages.entry(page).or_default().push(entry.address - page);
    }
    for (base, mut offsets) in pages {
        offsets.sort_unstable();
        let mut targets: Vec<_> = offsets
            .iter()
            .map(|offset| CFG_CALL_TARGET_INFO {
                Offset: *offset,
                Flags: VALID,
            })
            .collect();
        api.register(base, page_size, &mut targets)?;
        need(
            targets.iter().zip(offsets).all(|(info, offset)| {
                info.Offset == offset && info.Flags & (VALID | PROCESSED) == (VALID | PROCESSED)
            }),
            "not every exact target was processed",
        )?;
    }
    Ok(())
}

/// Admit only the two actual assembly symbols in this retained module. Does not publish the
/// shim, write a factory slot, disable CFG, change protections, or call either entry.
///
/// # Safety
/// Suspended pre-entry installation only. This module and its immutable headers/code/SEH metadata
/// must stay loaded, and concurrent code/mapping writers must be excluded. Call this before
/// explicit-shim publication and either factory-slot write; any error aborts the requested startup.
pub(crate) unsafe fn admit_explicit_entries(entries: [usize; 2]) -> Result<()> {
    let symbols = symbols();
    need(
        entries == symbols.entries,
        "only the two explicit shim symbols may be admitted",
    )?;
    let mut api = CurrentProcess;
    let image = OwnImage::inspect(&mut api, &raw const __ImageBase as usize)?;
    let proof = image.entries(&symbols)?;
    admit_with(&mut api, &proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mock {
        calls: Vec<&'static str>,
        registrations: Vec<(usize, usize, Vec<(usize, usize)>)>,
        policy: std::result::Result<u32, &'static str>,
        fail_call: Option<usize>,
        processed: bool,
        foreign_mapping: bool,
    }
    impl Mock {
        fn new(policy: u32) -> Self {
            Self {
                calls: Vec::new(),
                registrations: Vec::new(),
                policy: Ok(policy),
                fail_call: None,
                processed: true,
                foreign_mapping: false,
            }
        }
    }
    impl AdmissionApi for Mock {
        fn mapping(&mut self, _: usize) -> Result<Mapping> {
            self.calls.push("mapping");
            Ok(Mapping {
                base: 0x1000,
                end: 0x5000,
                allocation: if self.foreign_mapping { 0x9000 } else { 0x1000 },
                committed_image: true,
                executable_readonly: true,
            })
        }
        fn policy(&mut self) -> Result<u32> {
            self.calls.push("policy");
            self.policy.map_err(str::to_owned)
        }
        fn page_size(&mut self) -> Result<usize> {
            self.calls.push("page_size");
            Ok(0x1000)
        }
        fn register(
            &mut self,
            base: usize,
            size: usize,
            targets: &mut [CFG_CALL_TARGET_INFO],
        ) -> Result<()> {
            self.calls.push("register");
            self.registrations.push((
                base,
                size,
                targets.iter().map(|i| (i.Offset, i.Flags)).collect(),
            ));
            if self.fail_call == Some(self.registrations.len()) {
                return Err("synthetic admission failure".into());
            }
            if self.processed {
                for target in targets {
                    target.Flags |= PROCESSED;
                }
            }
            Ok(())
        }
    }
    fn proof() -> Proof {
        Proof {
            base: 0x1000,
            end: 0x5000,
            metadata_valid: false,
            entries: [
                Entry {
                    address: 0x2080,
                    bytes: 0x50,
                    compiled_valid: false,
                },
                Entry {
                    address: 0x2010,
                    bytes: 0x50,
                    compiled_valid: false,
                },
            ],
        }
    }
    #[test]
    fn exact_owned_targets_are_sorted_admitted_once_and_cfg_off_or_gfids_need_no_registration() {
        let mut api = Mock::new(CFG_ENABLED);
        admit_with(&mut api, &proof()).unwrap();
        assert_eq!(
            api.calls,
            ["mapping", "mapping", "policy", "page_size", "register"]
        );
        assert_eq!(
            api.registrations,
            [(0x2000, 0x1000, vec![(0x10, VALID), (0x80, VALID)])]
        );

        let mut off = Mock::new(0);
        admit_with(&mut off, &proof()).unwrap();
        assert_eq!(off.calls, ["mapping", "mapping", "policy"]);
        let mut compiled = proof();
        compiled.metadata_valid = true;
        compiled
            .entries
            .iter_mut()
            .for_each(|entry| entry.compiled_valid = true);
        let mut api = Mock::new(CFG_ENABLED | CFG_STRICT);
        admit_with(&mut api, &compiled).unwrap();
        assert_eq!(api.calls, ["mapping", "mapping", "policy"]);
    }
    #[test]
    fn failed_or_partial_admission_never_publishes_or_invalidates_targets() {
        let mut proof = proof();
        proof.entries[1].address = 0x3010; // Two pages expose partial-success ordering.
        for failure in 0..5 {
            let mut api = Mock::new(CFG_ENABLED);
            match failure {
                0 => api.policy = Err("synthetic policy failure"),
                1 => api.fail_call = Some(2),
                2 => api.processed = false,
                3 => api.foreign_mapping = true,
                _ => api.policy = Ok(CFG_ENABLED | CFG_STRICT),
            }
            let mut published = false;
            if admit_with(&mut api, &proof).is_ok() {
                published = true;
            }
            assert!(!published);
            assert!(
                api.registrations
                    .iter()
                    .flat_map(|(_, _, targets)| targets)
                    .all(|(_, flags)| *flags == VALID)
            ); // Never send an invalidation/rollback request.
        }
        let mut api = Mock::new(CFG_ENABLED);
        proof.entries[1].address = proof.entries[0].address;
        assert!(admit_with(&mut api, &proof).is_err());
        assert!(api.calls.is_empty());
        proof.entries[1].address += 1;
        assert!(admit_with(&mut api, &proof).is_err());
        assert!(api.registrations.is_empty());
    }
    #[test]
    fn compiler_gfids_require_exact_unsuppressed_entries_and_missing_one_stays_narrow() {
        let table = [0x10, 0x10, 0, 0, 0, 0x80, 0x10, 0, 0, 0];
        let mut compiled = proof();
        mark_compiler_gfids(&table, 5, compiled.base, 0x4000, &mut compiled.entries).unwrap();
        assert!(compiled.entries.iter().all(|e| e.compiled_valid));
        for flag in [1, 2] {
            let mut suppressed = table;
            suppressed[4] = flag;
            assert!(
                mark_compiler_gfids(&suppressed, 5, 0x1000, 0x4000, &mut proof().entries).is_err()
            );
        }
        let mut unsorted = table;
        unsorted[0] = 0x90;
        assert!(mark_compiler_gfids(&unsorted, 5, 0x1000, 0x4000, &mut proof().entries).is_err());
        let mut mixed = proof();
        mark_compiler_gfids(&table[..5], 5, mixed.base, 0x4000, &mut mixed.entries).unwrap();
        let mut api = Mock::new(CFG_ENABLED);
        admit_with(&mut api, &mixed).unwrap();
        assert_eq!(api.registrations, [(0x2000, 0x1000, vec![(0x80, VALID)])]);
    }
    #[test]
    fn owned_entry_metadata_is_checked_without_registration_or_callback_execution() {
        let mut api = CurrentProcess;
        let symbols = symbols();
        let image = OwnImage::inspect(&mut api, &raw const __ImageBase as usize).unwrap();
        let proof = image.entries(&symbols).unwrap();
        assert_eq!(proof.entries.map(|entry| entry.address), symbols.entries);
        assert!(proof.entries.iter().all(|entry| entry.address % 16 == 0));
        for (index, entry) in proof.entries.iter().enumerate() {
            let code = image.read(entry.address - image.base, entry.bytes).unwrap();
            let mut bad = code.clone();
            bad[0] ^= 1;
            assert!(check_entry(&bad, index, &symbols).is_err());
            let mut wrong_global = symbols;
            wrong_global.tables[index] += 8;
            assert!(check_entry(&code, index, &wrong_global).is_err());
            if cfg!(feature = "native-development-hooks") {
                let mut wrong_counter = symbols;
                wrong_counter.counters[index] += 8;
                assert!(check_entry(&code, index, &wrong_counter).is_err());
            }
        }
        // Deliberately do not call admit_with: this fixture only reads its OWN image/mappings.
    }
}
