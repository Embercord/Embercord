//! Explicit development opt-in for two identified native crash client constructions.
//! Alternate Sentry/native/media transports and already constructed clients remain uncovered.
use serde::{Deserialize, Serialize};
use crate::{
    privacy_crash_locators::{self as locators, CrashClientAbsence},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{mem::MaybeUninit, sync::OnceLock};

// Opaque native storage: only the initialized low32 discriminator is read by Rust.
type Opaque = MaybeUninit<u8>;
type Adapter = unsafe extern "C" fn(*mut Opaque, *mut Opaque) -> *mut Opaque;
type ClientDrop = unsafe extern "C" fn(*mut Opaque);
const OUTPUT_BYTES: usize = 0x18;
const ABSENT_OFFSET: usize = 0x10;
const ABSENT: u32 = 0xffff_fffe;

struct Symbols {
    original: Adapter,
    client_drop: ClientDrop,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();

#[cfg(feature = "native-development-hooks")]
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
#[cfg(feature = "native-development-hooks")]
static CONSTRUCTED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static CONVERTED_TO_ABSENT: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static ALREADY_ABSENT: AtomicU64 = AtomicU64::new(0);

/// Coarse process-lifetime totals, with no transactional snapshot or report data.
#[cfg(feature = "native-development-hooks")]
#[derive(Clone, Copy)]
pub(crate) struct Counters {
    pub constructed: u64,
    pub converted_to_absent: u64,
    pub already_absent: u64,
}
#[cfg(feature = "native-development-hooks")]
pub(crate) fn snapshot_counters() -> Counters {
    Counters {
        constructed: CONSTRUCTED.load(Relaxed),
        converted_to_absent: CONVERTED_TO_ABSENT.load(Relaxed),
        already_absent: ALREADY_ABSENT.load(Relaxed),
    }
}

pub(crate) fn requested() -> bool {
    crate::privacy_startup::trial_gate("EMBERCORD_CRASH_CLIENT_BLOCK")
        && crate::privacy_startup::reporting_choice(|r| r.disable_crash_reports)
}

/// Immutable plans only; no native ownership, borrowed code or reference index is retained.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum Prepared {
    Legacy(LegacyPrepared),
    Official(OfficialPrepared),
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LegacyPrepared {
    found: CrashClientAbsence,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OfficialPrepared {
    found: locators::OfficialGates,
    direct_jump: [u8; 5],
    queue_tag: Vec<u8>,
    witnesses: Vec<CodeWitness>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeWitness {
    region: locators::CodeRegion,
    bounds: Option<(usize, usize)>,
    bytes: Vec<u8>,
}

pub(crate) fn prepare_scanned(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    if !requested() {
        return Err("crash client: development opt-in is absent".into());
    }
    let legacy = (|| {
        let found = locators::locate_scanned(scan)?;
        check_calls(scan, found)?;
        Ok::<_, String>(LegacyPrepared { found })
    })();
    match legacy {
        Ok(prepared) => Ok(Prepared::Legacy(prepared)),
        Err(legacy) => match locators::locate_official_scanned(scan) {
            Ok(found) => prepare_official(scan, found).map(Prepared::Official),
            Err(current) => locators::locate_101989_official(scan)
                .map_err(|new| format!("{legacy}; official {current}; 101989 {new}"))
                .and_then(|found| prepare_official(scan, found))
                .map(Prepared::Official),
        },
    }
}

fn direct_none_jump(site: usize, expected: [u8; 5], target: usize) -> Result<[u8; 5], String> {
    if expected[0] != 0xe8 {
        return Err("crash client: official direct gate is not an ordinary CALL".into());
    }
    let next = site
        .checked_add(5)
        .ok_or("crash client: official JMP overflow")?;
    let from = i64::try_from(next).map_err(|_| "crash client: official JMP source range")?;
    let to = i64::try_from(target).map_err(|_| "crash client: official JMP target range")?;
    let relative =
        i32::try_from(to - from).map_err(|_| "crash client: official JMP rel32 range")?;
    let mut patch = [0xe9, 0, 0, 0, 0];
    patch[1..].copy_from_slice(&relative.to_le_bytes());
    let decoded = x86::disasm(&patch, site, 1);
    if decoded.len() != 1
        || decoded[0].len != 5
        || decoded[0].target != Some(target)
        || !decoded[0].text.starts_with("jmp ")
    {
        return Err("crash client: official native-none jump encoding".into());
    }
    Ok(patch)
}
fn queue_none_tag(expected: &[u8], lazy: u32, absent: u32) -> Result<Vec<u8>, String> {
    // Exactly one proved C7 /0 imm32 store of the owner discriminator at +40h: pre-101989
    // `mov dword ptr [rcx+40h],imm32` (7 bytes), 101989 `mov dword ptr [r8+40h],imm32` (8 bytes).
    let prefix_ok = match expected.len() {
        7 => expected[..3] == [0xc7, 0x41, 0x40],
        8 => expected[..4] == [0x41, 0xc7, 0x40, 0x40],
        _ => false,
    };
    let imm = expected.len().saturating_sub(4);
    if !prefix_ok
        || u32::from_le_bytes(expected[imm..].try_into().unwrap()) != lazy
        || lazy != 0x3b9aca00
        || absent != 0x3b9aca02
    {
        return Err("crash client: official queue no-client discriminator changed".into());
    }
    let mut patch = expected.to_vec();
    patch[imm..].copy_from_slice(&absent.to_le_bytes());
    Ok(patch)
}
fn check_official_sites(image: &Image<'_>, found: &locators::OfficialGates) -> Result<(), String> {
    if image.pointer_width != 8
        || found.direct_body_argument != 0x28
        || image.function_bounds(found.direct_call).map(|p| p.0) != Some(found.direct)
        || image.function_bounds(found.direct_native_none) != image.function_bounds(found.direct)
        || image.function_bounds(found.queue_initializer).map(|p| p.0) != Some(found.queue_worker)
        || image.read(found.direct_call, 5) != Some(found.direct_expected.as_slice())
        || image.read(found.queue_initializer, found.queue_expected.len())
            != Some(found.queue_expected.as_slice())
    {
        return Err("crash client: official native instruction gates changed".into());
    }
    Ok(())
}
fn prepare_official(
    image: &Image<'_>,
    found: locators::OfficialGates,
) -> Result<OfficialPrepared, String> {
    check_official_sites(image, &found)?;
    let direct_jump = direct_none_jump(
        found.direct_call,
        found.direct_expected,
        found.direct_native_none,
    )?;
    let queue_tag = queue_none_tag(
        &found.queue_expected,
        found.queue_lazy_tag,
        found.queue_absent_tag,
    )?;
    let witnesses = found
        .regions
        .iter()
        .map(|region| {
            if region.length == 0
                || region.length >= 0x5000
                || image.is_code(region.address) != region.executable
            {
                return Err("crash client: official code proof region changed".to_owned());
            }
            let bytes = image
                .read(region.address, region.length)
                .ok_or("crash client: official code proof mapping")?
                .to_vec();
            Ok(CodeWitness {
                region: *region,
                bounds: image.function_bounds(region.address),
                bytes,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    if witnesses.is_empty() {
        return Err("crash client: official ownership proof is absent".into());
    }
    Ok(OfficialPrepared {
        found,
        direct_jump,
        queue_tag,
        witnesses,
    })
}

fn check_calls(image: &Image<'_>, found: CrashClientAbsence) -> Result<(), String> {
    if image.pointer_width != 8
        || found.output_bytes != OUTPUT_BYTES
        || found.absent_offset != ABSENT_OFFSET
        || found.absent_discriminant != ABSENT
        || !image.is_function(found.adapter)
        || !image.is_code(found.client_drop)
        || found.sites[0].call == found.sites[1].call
    {
        return Err("crash client: construction metadata changed".into());
    }
    for site in found.sites {
        let (start, end) = image
            .function_bounds(site.call)
            .ok_or("crash client: constructor bounds unavailable")?;
        let bytes = image
            .read(site.call, site.expected.len())
            .ok_or("crash client: construction call unavailable")?;
        if start != site.function
            || site.call.checked_add(5).is_none_or(|next| next > end)
            || bytes != site.expected
            || x86::call_target(image, bytes, site.call).map(|(_, target)| target)
                != Some(found.adapter)
        {
            return Err("crash client: construction call changed".into());
        }
    }
    Ok(())
}

/// # Safety
/// Same live mapped module as preparation, retained for life. Every scan must be dropped.
/// All execution/readers/writers of affected code must be excluded during this suspended,
/// pre-host-entry operation. Both calls must succeed before host entry; an error can leave
/// the first call patched and MUST stop that fresh process. This is not a runtime toggle.
#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn attach_legacy(image: &Image<'static>, found: CrashClientAbsence) -> Result<(), String> {
    if !requested() {
        return Err("crash client: development opt-in is absent".into());
    }
    check_calls(image, found)?;
    for site in found.sites {
        if image
            .read(site.call, 5)
            .is_none_or(|bytes| bytes.as_ptr() as usize != site.call)
        {
            return Err("crash client: construction call is not mapped live code".into());
        }
    }
    // SAFETY: the shared immutable locator proves the complete consuming adapter and the
    // same native owned-client destructor used by both ordinary construction paths.
    let symbols = unsafe {
        Symbols {
            original: std::mem::transmute::<usize, Adapter>(found.adapter),
            client_drop: std::mem::transmute::<usize, ClientDrop>(found.client_drop),
        }
    };
    SYMBOLS
        .set(symbols)
        .map_err(|_| "crash client: already prepared for attachment")?;
    check_calls(image, found)?;
    for site in found.sites {
        // Empty prefix preserves RCX/RDX, the native return site and original caller frame.
        let original =
            unsafe { image.hook_call(site.call, &[], scoped_adapter as *const () as usize) }
                .map_err(|_| "crash client: scoped construction attachment failed")?;
        if original != found.adapter {
            return Err("crash client: attached construction target changed".into());
        }
    }
    Ok(())
}

/// # Safety
/// Same suspended pre-host-entry module as preparation; every scan is released and no code
/// executor/writer is active. Any partial write/attachment error must stop host entry.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    if !requested() {
        return Err("crash client: development opt-in is absent".into());
    }
    match prepared {
        Prepared::Legacy(p) => unsafe { attach_legacy(image, p.found) },
        Prepared::Official(p) => unsafe { attach_official(image, p) },
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn attach_official(
    image: &Image<'static>,
    prepared: OfficialPrepared,
) -> Result<(), String> {
    check_official_sites(image, &prepared.found)?;
    if direct_none_jump(
        prepared.found.direct_call,
        prepared.found.direct_expected,
        prepared.found.direct_native_none,
    )? != prepared.direct_jump
        || queue_none_tag(
            &prepared.found.queue_expected,
            prepared.found.queue_lazy_tag,
            prepared.found.queue_absent_tag,
        )? != prepared.queue_tag
    {
        return Err("crash client: official prepared native gate changed".into());
    }
    // Exact immutable code/table witnesses cover direct live-ins/none return, body cleanup, worker
    // initialization, fresh/retry processor, signed cache range, reset and final destruction.
    for witness in &prepared.witnesses {
        if image.function_bounds(witness.region.address) != witness.bounds
            || image.read(witness.region.address, witness.region.length)
                != Some(witness.bytes.as_slice())
        {
            return Err("crash client: official ownership/live-in witness changed".into());
        }
    }
    let f = &prepared.found;
    for (site, expected) in [
        (f.queue_initializer, f.queue_expected.as_slice()),
        (f.direct_call, f.direct_expected.as_slice()),
    ] {
        if image
            .read(site, expected.len())
            .is_none_or(|b| b != expected || b.as_ptr() as usize != site)
        {
            return Err(
                "crash client: official native gate is not original live mapped code".into(),
            );
        }
    }
    // Neither path creates a Client or error. Queue starts in its native inactive state;
    // the same-frame JMP enters the native body-drop/AX=0,EDX=ESI return with identical live-ins.
    // Native function entries, stack frames, unwind tables and return transport remain native.
    unsafe { image.write_code(f.queue_initializer, &prepared.queue_tag) }
        .map_err(|e| e.to_string())?;
    unsafe { image.write_code(f.direct_call, &prepared.direct_jump) }.map_err(|e| e.to_string())
}

fn fatal() -> ! {
    #[cfg(windows)]
    unsafe {
        // Avoid native crash-report generation on an unexpected development invariant.
        windows_sys::Win32::System::Threading::ExitProcess(0xec04)
    }
    #[cfg(not(windows))]
    std::process::exit(0xec04)
}

/// Native caller supplies distinct valid 24-byte input/output storage. Input is consumed;
/// output padding may remain uninitialized. The native adapter initializes its discriminator.
unsafe fn forward_and_remove(
    original: Adapter,
    client_drop: ClientDrop,
    output: *mut Opaque,
    owned_result: *mut Opaque,
) -> *mut Opaque {
    let out = output as usize;
    let input = owned_result as usize;
    let Some(out_end) = out.checked_add(OUTPUT_BYTES) else {
        fatal()
    };
    let Some(input_end) = input.checked_add(OUTPUT_BYTES) else {
        fatal()
    };
    if out == 0 || input == 0 || !(out_end <= input || input_end <= out) {
        fatal()
    }
    // Exactly once, with the original pointers. Deliberately outside any catch_unwind.
    // Error consumption and successful-client movement remain native operations.
    let returned = unsafe { original(output, owned_result) };
    if returned != output {
        fatal()
    }
    #[cfg(feature = "native-development-hooks")]
    CONSTRUCTED.fetch_add(1, Relaxed);
    // SAFETY: original initialized this u32 on both native branches. No whole struct,
    // client payload, inactive variant or padding is materialized as a Rust value.
    let tag = unsafe { output.add(ABSENT_OFFSET).cast::<u32>().read_unaligned() };
    if tag == ABSENT {
        #[cfg(feature = "native-development-hooks")]
        ALREADY_ABSENT.fetch_add(1, Relaxed);
    } else {
        // SAFETY: native success transfers one owned client into output. Its independently
        // proved ordinary destructor consumes it; setting only the native absence tag makes
        // the caller skip future client destruction while retaining its body/error cleanup.
        unsafe {
            client_drop(output);
            output
                .add(ABSENT_OFFSET)
                .cast::<u32>()
                .write_unaligned(ABSENT);
        }
        #[cfg(feature = "native-development-hooks")]
        CONVERTED_TO_ABSENT.fetch_add(1, Relaxed);
    }
    returned
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe extern "C" fn scoped_adapter(output: *mut Opaque, owned_result: *mut Opaque) -> *mut Opaque {
    let Some(symbols) = SYMBOLS.get() else {
        fatal()
    };
    // No allocation, logging, retained report pointers, or Rust panic-producing operations.
    unsafe { forward_and_remove(symbols.original, symbols.client_drop, output, owned_result) }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Input {
        absent: bool,
        calls: usize,
        drops: usize,
        dropped_present: bool,
    }
    unsafe extern "C" fn original(output: *mut Opaque, input: *mut Opaque) -> *mut Opaque {
        let state = unsafe { &mut *input.cast::<Input>() };
        state.calls += 1;
        if !state.absent {
            // A fake owned handle only; the callback must forward the exact input pointer.
            unsafe { output.cast::<usize>().write_unaligned(input as usize) };
        }
        unsafe {
            output
                .add(ABSENT_OFFSET)
                .cast::<u32>()
                .write_unaligned(if state.absent { ABSENT } else { 7 });
        }
        output
    }
    unsafe extern "C" fn client_drop(output: *mut Opaque) {
        let input = unsafe { output.cast::<usize>().read_unaligned() };
        let state = unsafe { &mut *(input as *mut Input) };
        state.drops += 1;
        state.dropped_present =
            unsafe { output.add(ABSENT_OFFSET).cast::<u32>().read_unaligned() } == 7;
    }

    #[test]
    fn consumes_once_and_drops_only_present_without_reading_uninitialized_padding() {
        for absent in [false, true] {
            let mut input = Input {
                absent,
                calls: 0,
                drops: 0,
                dropped_present: false,
            };
            let mut storage = MaybeUninit::<[u8; OUTPUT_BYTES]>::uninit();
            let output = storage.as_mut_ptr().cast::<Opaque>();
            let returned = unsafe {
                forward_and_remove(original, client_drop, output, (&raw mut input).cast())
            };
            assert_eq!(returned, output);
            assert_eq!(input.calls, 1);
            assert_eq!(input.drops, usize::from(!absent));
            assert_eq!(input.dropped_present, !absent);
            assert_eq!(
                unsafe { output.add(ABSENT_OFFSET).cast::<u32>().read_unaligned() },
                ABSENT
            );
        }
    }
    #[test]
    fn official_gate_encodings_keep_native_instruction_spans_and_absence_target() {
        for (site, target) in [(0x1000usize, 0x1800usize), (0x2000, 0x1800)] {
            let patch = direct_none_jump(site, [0xe8, 0, 0, 0, 0], target).unwrap();
            let decoded = x86::disasm(&patch, site, usize::MAX);
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].len, 5);
            assert_eq!(decoded[0].target, Some(target));
            assert!(decoded[0].text.starts_with("jmp "));
        }
        let mut original = [0xc7, 0x41, 0x40, 0, 0, 0, 0];
        original[3..].copy_from_slice(&0x3b9aca00u32.to_le_bytes());
        let patch = queue_none_tag(&original, 0x3b9aca00, 0x3b9aca02).unwrap();
        let decoded = x86::disasm(&patch, 0x1000, usize::MAX);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].len, 7);
        assert_eq!(decoded[0].text, "mov dword ptr [rcx+40h],3B9ACA02h");
        assert!(queue_none_tag(&original, 0x3b9aca00, 0xfffffffe).is_err());
        // 2.0.101989: the REX.B store hoisted into the worker's caller.
        let hoisted = [0x41, 0xc7, 0x40, 0x40, 0x00, 0xca, 0x9a, 0x3b];
        let patch = queue_none_tag(&hoisted, 0x3b9aca00, 0x3b9aca02).unwrap();
        let decoded = x86::disasm(&patch, 0x1000, usize::MAX);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].len, 8);
        assert_eq!(decoded[0].text, "mov dword ptr [r8+40h],3B9ACA02h");
        // Neither the earlier relaxed RAX form nor a mid-instruction window is accepted.
        let relaxed = [0xc7, 0x40, 0x40, 0x00, 0xca, 0x9a, 0x3b];
        assert!(queue_none_tag(&relaxed, 0x3b9aca00, 0x3b9aca02).is_err());
        assert!(queue_none_tag(&hoisted[1..], 0x3b9aca00, 0x3b9aca02).is_err());
    }
}
