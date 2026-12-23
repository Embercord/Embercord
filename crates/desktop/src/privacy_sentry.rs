//! Development-only native no-op Sentry default and current explicit-options factory selection.
//! Preparation/attachment is not live suppression acceptance, including the identified WER route.
//! Media/alternate transports and already in-flight clients remain unaccepted.
use serde::{Deserialize, Serialize};
use crate::{
    privacy_crash, privacy_sentry_explicit_locators,
    privacy_sentry_locators::{self as locators, SentryAbsence},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{mem::MaybeUninit, sync::OnceLock};

type Opaque = MaybeUninit<u8>;
type NullableCopy = unsafe extern "C" fn(*mut Opaque, *const u8) -> *mut Opaque;
static ORIGINAL: OnceLock<NullableCopy> = OnceLock::new();
static SYNTHESIZE: OnceLock<bool> = OnceLock::new();

#[cfg(feature = "native-development-hooks")]
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
#[cfg(feature = "native-development-hooks")]
static PROJECTIONS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static FORCED_ABSENT: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
#[derive(Clone, Copy)]
pub(crate) struct Counters {
    pub projections: u64,
    pub forced_absent: u64,
    pub explicit_published: bool,
    pub explicit_attached: bool,
    pub explicit_async_constructed: u64,
    pub explicit_blocking_constructed: u64,
}
#[cfg(feature = "native-development-hooks")]
pub(crate) fn snapshot_counters() -> Counters {
    #[cfg(all(windows, target_arch = "x86_64"))]
    let explicit = crate::privacy_sentry_explicit::snapshot_counters();
    Counters {
        projections: PROJECTIONS.load(Relaxed),
        forced_absent: FORCED_ABSENT.load(Relaxed),
        #[cfg(all(windows, target_arch = "x86_64"))]
        explicit_published: explicit.published,
        #[cfg(all(windows, target_arch = "x86_64"))]
        explicit_attached: explicit.attached,
        #[cfg(all(windows, target_arch = "x86_64"))]
        explicit_async_constructed: explicit.async_constructed,
        #[cfg(all(windows, target_arch = "x86_64"))]
        explicit_blocking_constructed: explicit.blocking_constructed,
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        explicit_published: false,
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        explicit_attached: false,
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        explicit_async_constructed: 0,
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        explicit_blocking_constructed: 0,
    }
}

pub(crate) fn requested() -> bool {
    privacy_crash::requested()
}

/// Immutable evidence only; never retains native options or their borrowed pointers.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    found: SentryAbsence,
    explicit: Option<privacy_sentry_explicit_locators::Prepared>,
}
pub(crate) fn prepare_scanned(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    if !requested() {
        return Err("sentry absence: development opt-in is absent".into());
    }
    let found = locators::locate_scanned(scan)?;
    check_call(scan, found)?;
    // 2.0.101989 is identified by the complete absence proof that matched, never by bytes. Its
    // live transport is built through the explicit-options slots, so that coverage is required:
    // any explicit proof failure is an error, never "not needed".
    let explicit = if found.profile == locators::FactoryProfile::Phoenix101989 {
        Some(privacy_sentry_explicit_locators::locate_101989(
            scan, &found,
        )?)
    } else {
        // Both older complete factory profiles prove their allocation prefix. This is their
        // source discriminant, not a version/RVA guess or a fallback after explicit proof failure.
        match scan.read(found.factories[0].absent_entry, 5) {
            Some([0xb9, 8, 0, 0, 0]) => Some(privacy_sentry_explicit_locators::locate_scanned(
                scan, &found,
            )?),
            Some([0xb9, 16, 0, 0, 0]) => None,
            _ => return Err("sentry absence: validated factory profile changed".into()),
        }
    };
    if found.profile == locators::FactoryProfile::Phoenix101989
        && explicit.is_none_or(|e| {
            !matches!(
                e.allocator_abi,
                privacy_sentry_explicit_locators::AllocatorAbi::SizeAlignNullable { .. }
            )
        })
    {
        return Err("sentry absence: 101989 explicit-options coverage is required".into());
    }
    Ok(Prepared { found, explicit })
}
fn check_call(image: &Image<'_>, found: SentryAbsence) -> Result<(), String> {
    let bounds = image
        .function_bounds(found.call)
        .ok_or("sentry absence: getter bounds unavailable")?;
    let bytes = image
        .read(found.call, 5)
        .ok_or("sentry absence: copy call unavailable")?;
    if image.pointer_width != 8
        || bounds.0 != found.getter
        || found.call.checked_add(5).is_none_or(|end| end > bounds.1)
        || found.output_bytes != 0x80
        || found.absent_word != usize::MAX
        || !image.is_function(found.nullable_copy)
        || bytes != found.expected
        || x86::call_target(image, bytes, found.call).map(|(_, t)| t) != Some(found.nullable_copy)
    {
        return Err("sentry absence: prepared copy call changed".into());
    }
    Ok(())
}

/// # Safety
/// Same live mapped module as preparation, retained for life; all scans dropped and execution,
/// readers/writers excluded during suspended pre-entry installation. This and the legacy crash
/// stage must both succeed before host entry. Any error must stop the fresh process; no runtime
/// toggle or existing-client drain is supported.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    if !requested() {
        return Err("sentry absence: development opt-in is absent".into());
    }
    let found = prepared.found;
    check_call(image, found)?;
    if image
        .read(found.call, 5)
        .is_none_or(|b| b.as_ptr() as usize != found.call)
    {
        return Err("sentry absence: copy call is not mapped live code".into());
    }
    // Publish the scoped-copy's original before either explicit slot or the default CALL changes.
    let original = unsafe { std::mem::transmute::<usize, NullableCopy>(found.nullable_copy) };
    ORIGINAL
        .set(original)
        .map_err(|_| "sentry absence: already prepared for attachment")?;
    SYNTHESIZE
        .set(found.synthesize_absence)
        .map_err(|_| "sentry absence: already prepared for attachment")?;
    if let Some(explicit) = prepared.explicit {
        use crate::{privacy_cfg, privacy_sentry_explicit as runtime};
        let slots = runtime::prospective_slots(&explicit).map_err(str::to_owned)?;
        // All ownership/ABI preparation completed before this first possible native mutation.
        // The helper performs one expected-word check before admission and another immediately
        // before the transactional two-slot write. Any later error keeps startup's failure latch.
        explicit_attachment_sequence(
            slots,
            || check_explicit_live(image, &explicit, &found),
            |entries| unsafe { privacy_cfg::admit_explicit_entries(entries) },
            || unsafe { runtime::publish(explicit) }.map_err(str::to_owned),
            |writes| {
                unsafe { image.swap_words_checked(writes) }.map_err(|error| {
                    format!("sentry absence: explicit factory slot swap failed: {error}")
                })
            },
            || unsafe { runtime::mark_attached() }.map_err(str::to_owned),
        )?;
    }
    check_call(image, found)?;
    let attached = unsafe { image.hook_call(found.call, &[], scoped_copy as *const () as usize) }
        .map_err(|_| "sentry absence: scoped copy attachment failed")?;
    if attached != found.nullable_copy {
        return Err("sentry absence: attached target changed".into());
    }
    Ok(())
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn check_explicit_live(
    image: &Image<'_>,
    prepared: &privacy_sentry_explicit_locators::Prepared,
    absence: &SentryAbsence,
) -> Result<(), String> {
    let mapped = |at, bytes| {
        image
            .read(at, bytes)
            .is_some_and(|b| b.as_ptr() as usize == at)
    };
    let oom = match prepared.allocator_abi {
        privacy_sentry_explicit_locators::AllocatorAbi::AlignSizeNonNull => None,
        privacy_sentry_explicit_locators::AllocatorAbi::SizeAlignNullable { oom } => Some(oom),
    };
    if prepared.options_bytes != 0xe0
        || (absence.profile == locators::FactoryProfile::Phoenix101989) != oom.is_some()
        || oom.is_some_and(|at| !(image.is_code(at) && mapped(at, 1)))
        || ![prepared.options_drop, prepared.native_deallocate]
            .into_iter()
            .all(|at| image.is_code(at) && mapped(at, 1))
        || !mapped(prepared.allocator_arena, 1)
        || prepared.factories.iter().enumerate().any(|(index, f)| {
            f.method_slot % 8 != 0
                || f.factory_table.checked_add(0x18) != Some(f.method_slot)
                || !mapped(f.factory_table, 0x28)
                || image.read_usize(f.method_slot) != Some(f.expected_method)
                || f.expected_method != absence.factories[index].real_constructor
                || f.noop_table != absence.factories[index].noop_table
                || ![f.expected_method, f.allocator]
                    .into_iter()
                    .all(|at| image.is_code(at) && mapped(at, 1))
                || !mapped(f.noop_table, 48)
                || [
                    0,
                    0,
                    1,
                    absence.noop_send,
                    absence.noop_complete,
                    absence.noop_complete,
                ]
                .into_iter()
                .enumerate()
                .any(|(i, word)| image.read_usize(f.noop_table + i * 8) != Some(word))
        })
    {
        return Err(
            "sentry absence: explicit factory is not original same-image live metadata".into(),
        );
    }
    Ok(())
}

/// No rollback to a real transport after a requested trial's partial attachment. The suspended
/// startup caller treats every returned error as fatal before resuming the fresh host.
#[cfg(all(windows, target_arch = "x86_64"))]
fn explicit_attachment_sequence(
    slots: [crate::privacy_sentry_explicit::Slot; 2],
    mut recheck: impl FnMut() -> Result<(), String>,
    admit: impl FnOnce([usize; 2]) -> Result<(), String>,
    publish: impl FnOnce() -> Result<[crate::privacy_sentry_explicit::Slot; 2], String>,
    swap: impl FnOnce(&[(usize, usize)]) -> Result<Vec<usize>, String>,
    mark_attached: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    recheck()?;
    admit(slots.map(|slot| slot.replacement))?;
    if publish()? != slots {
        return Err("sentry absence: explicit published slot identity changed".into());
    }
    recheck()?;
    let writes = slots.map(|slot| (slot.address, slot.replacement));
    let previous = swap(&writes)?;
    if previous != slots.map(|slot| slot.expected_method) {
        return Err("sentry absence: explicit factory originals changed during attachment".into());
    }
    mark_attached()
}

fn fatal() -> ! {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Threading::ExitProcess(0xec05)
    }
    #[cfg(not(windows))]
    std::process::exit(0xec05)
}
unsafe fn project_absence(
    original: NullableCopy,
    output: *mut Opaque,
    _borrowed: *const u8,
) -> *mut Opaque {
    if output.is_null() || (output as usize).checked_add(0x80).is_none() {
        fatal()
    }
    #[cfg(feature = "native-development-hooks")]
    PROJECTIONS.fetch_add(1, Relaxed);
    // Exactly once, outside any catch. Input is borrowed and deliberately neither read nor
    // modified; null asks the original native helper to initialize its existing None variant.
    let returned = unsafe { original(output, std::ptr::null()) };
    if returned != output {
        fatal()
    }
    // Only this native-initialized firstword is read; the inactive payload/padding stay opaque.
    if unsafe { output.cast::<usize>().read_unaligned() } != usize::MAX {
        fatal()
    }
    #[cfg(feature = "native-development-hooks")]
    FORCED_ABSENT.fetch_add(1, Relaxed);
    returned
}
/// For a proved copy helper without a null-source branch (2.0.101989 reads the source at once).
/// The native helper is never called: nothing is cloned or allocated, the borrowed input is
/// neither read nor modified, and only the proved absence word is written. The getter tests
/// exactly this word and takes its native absent exit without reading the other bytes.
unsafe fn synthesize_absence(output: *mut Opaque, _borrowed: *const u8) -> *mut Opaque {
    if output.is_null() || (output as usize).checked_add(0x80).is_none() {
        fatal()
    }
    #[cfg(feature = "native-development-hooks")]
    PROJECTIONS.fetch_add(1, Relaxed);
    unsafe { output.cast::<usize>().write_unaligned(usize::MAX) };
    #[cfg(feature = "native-development-hooks")]
    FORCED_ABSENT.fetch_add(1, Relaxed);
    output
}
#[cfg(all(windows, target_arch = "x86_64"))]
unsafe extern "C" fn scoped_copy(output: *mut Opaque, borrowed: *const u8) -> *mut Opaque {
    let (Some(&original), Some(&synthesize)) = (ORIGINAL.get(), SYNTHESIZE.get()) else {
        fatal()
    };
    if synthesize {
        unsafe { synthesize_absence(output, borrowed) }
    } else {
        unsafe { project_absence(original, output, borrowed) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    static SAW_NULL: AtomicBool = AtomicBool::new(false);
    unsafe extern "C" fn native_copy(output: *mut Opaque, borrowed: *const u8) -> *mut Opaque {
        CALLS.fetch_add(1, SeqCst);
        SAW_NULL.store(borrowed.is_null(), SeqCst);
        // Emulate only the proved native null branch; all other output bytes stay uninitialized.
        unsafe { output.cast::<usize>().write_unaligned(usize::MAX) };
        output
    }
    #[test]
    fn native_null_branch_preserves_borrowed_source_and_opaque_padding() {
        let source = [0x6du8; 0x80];
        let before = source;
        let mut storage = MaybeUninit::<[u8; 0x80]>::uninit();
        let output = storage.as_mut_ptr().cast::<Opaque>();
        let returned = unsafe { project_absence(native_copy, output, source.as_ptr()) };
        assert_eq!(returned, output);
        assert_eq!(CALLS.load(SeqCst), 1);
        assert!(SAW_NULL.load(SeqCst));
        assert_eq!(source, before);
        assert_eq!(
            unsafe { output.cast::<usize>().read_unaligned() },
            usize::MAX
        );
    }

    #[test]
    fn helper_without_null_branch_is_never_called_and_only_absence_word_is_written() {
        let source = [0x6du8; 0x80];
        let before = source;
        let mut storage = [0x5au8; 0x80];
        let output = storage.as_mut_ptr().cast::<Opaque>();
        let returned = unsafe { synthesize_absence(output, source.as_ptr()) };
        assert_eq!(returned, output);
        assert_eq!(source, before);
        assert_eq!(storage[..8], usize::MAX.to_ne_bytes());
        assert!(storage[8..].iter().all(|&b| b == 0x5a));
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn explicit_attachment_orders_admission_publication_and_atomic_expected_word_checks() {
        use crate::privacy_sentry_explicit::Slot;
        use std::cell::RefCell;
        let slots = [
            Slot {
                address: 0x1000,
                expected_method: 0x2000,
                replacement: 0x3000,
            },
            Slot {
                address: 0x1008,
                expected_method: 0x2010,
                replacement: 0x3010,
            },
        ];
        // All operations are supplied fakes: no publication globals, native words or CFG APIs.
        for refusal in 0..5 {
            let trace = RefCell::new(Vec::new());
            let mut checks = 0;
            let result = explicit_attachment_sequence(
                slots,
                || {
                    checks += 1;
                    trace.borrow_mut().push("check");
                    if refusal == 2 && checks == 2 {
                        Err("changed slot".into())
                    } else {
                        Ok(())
                    }
                },
                |entries| {
                    assert_eq!(entries, [0x3000, 0x3010]);
                    trace.borrow_mut().push("admit");
                    if refusal == 1 {
                        Err("CFG refused".into())
                    } else {
                        Ok(())
                    }
                },
                || {
                    trace.borrow_mut().push("publish");
                    Ok(slots)
                },
                |writes| {
                    assert_eq!(writes, &[(0x1000, 0x3000), (0x1008, 0x3010)]);
                    trace.borrow_mut().push("swap_both");
                    if refusal == 4 {
                        return Err("swap failed after write attempt".into());
                    }
                    Ok(if refusal == 3 {
                        vec![0x2000, 0x9999]
                    } else {
                        vec![0x2000, 0x2010]
                    })
                },
                || {
                    trace.borrow_mut().push("attached");
                    Ok(())
                },
            );
            assert_eq!(result.is_ok(), refusal == 0);
            assert_eq!(
                &*trace.borrow(),
                match refusal {
                    0 => &[
                        "check",
                        "admit",
                        "publish",
                        "check",
                        "swap_both",
                        "attached"
                    ][..],
                    1 => &["check", "admit"][..],
                    2 => &["check", "admit", "publish", "check"][..],
                    _ => &["check", "admit", "publish", "check", "swap_both"][..],
                }
            );
        }
    }
}

