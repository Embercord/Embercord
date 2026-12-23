//! Native explicit-options Sentry absence entry points. Not attached by this module.
//! Each entry consumes the transferred options using their complete native destructor, then
//! constructs the source-proved native no-op Arc. No Rust frame surrounds either native call.
#![cfg(all(windows, target_arch = "x86_64"))]

use crate::privacy_sentry_explicit_locators::{AllocatorAbi, Prepared};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

static PUBLISHED: OnceLock<Prepared> = OnceLock::new();
static ATTACHED: AtomicBool = AtomicBool::new(false);
const COUNT_CONSTRUCTIONS: usize = cfg!(feature = "native-development-hooks") as usize;

// Published once during suspended pre-entry installation, before either factory slot can
// reference these entries. The assembly's aligned x86-64 readiness load observes these stores;
// no address changes after READY. No Rust initialization/check occurs inside a native callback.
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_READY: AtomicUsize = AtomicUsize::new(0);
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_DROP: AtomicUsize = AtomicUsize::new(0);
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_ASYNC_ALLOC: AtomicUsize = AtomicUsize::new(0);
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_BLOCKING_ALLOC: AtomicUsize = AtomicUsize::new(0);
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_ASYNC_TABLE: AtomicUsize = AtomicUsize::new(0);
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_BLOCKING_TABLE: AtomicUsize = AtomicUsize::new(0);
// 2.0.101989 only: the proved native (size,align) nullable allocator and its (align,size)
// allocation-error handler, used by the adapter below. Published before READY.
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_NATIVE_ALLOC: AtomicUsize = AtomicUsize::new(0);
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_NATIVE_OOM: AtomicUsize = AtomicUsize::new(0);
// Storage exists in both builds for a stable assembly symbol surface. Only explicit
// native-development builds emit the lock increments; no Rust callback frame is introduced.
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_ASYNC_CONSTRUCTED: AtomicU64 = AtomicU64::new(0);
#[used]
#[unsafe(no_mangle)]
static EMBERCORD_SENTRY_EXPLICIT_BLOCKING_CONSTRUCTED: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Counters {
    pub published: bool,
    pub attached: bool,
    pub async_constructed: u64,
    pub blocking_constructed: u64,
}
pub(crate) fn snapshot_counters() -> Counters {
    Counters {
        published: EMBERCORD_SENTRY_EXPLICIT_READY.load(Ordering::Acquire) == 1,
        attached: ATTACHED.load(Ordering::Acquire),
        async_constructed: EMBERCORD_SENTRY_EXPLICIT_ASYNC_CONSTRUCTED.load(Ordering::Relaxed),
        blocking_constructed: EMBERCORD_SENTRY_EXPLICIT_BLOCKING_CONSTRUCTED
            .load(Ordering::Relaxed),
    }
}

// Entry: borrowed factory data in RCX, transferred native owned E0 options in RDX.
// Return: native Rust Arc/table pair in RAX/RDX, with no Windows C aggregate sret.
// Native exceptions traverse this SEH-described assembly frame directly to native code.
// Options are consumed before allocation, so this frame owns no allocation across a native
// allocator exception. A normal allocation return is followed only by scalar stores/return.
core::arch::global_asm!(
    ".text",
    ".globl embercord_sentry_explicit_async",
    ".def embercord_sentry_explicit_async; .scl 2; .type 32; .endef",
    ".p2align 4",
    ".seh_proc embercord_sentry_explicit_async",
    "embercord_sentry_explicit_async:",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "cmp qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_READY], 1",
    "jne 2f",
    "mov rcx, rdx",
    "call qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_DROP]",
    "mov ecx, 8",
    "mov edx, 16",
    "call qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_ASYNC_ALLOC]",
    "test rax, rax",
    "je 2f",
    "mov qword ptr [rax], 1",
    "mov qword ptr [rax + 8], 1",
    ".if {count_constructions}",
    "lock inc qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_ASYNC_CONSTRUCTED]",
    ".endif",
    "mov rdx, qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_ASYNC_TABLE]",
    "add rsp, 0x28",
    "ret",
    "2:",
    "mov ecx, 7",
    "int 0x29",
    "ud2",
    ".seh_endproc",
    ".globl embercord_sentry_explicit_blocking",
    ".def embercord_sentry_explicit_blocking; .scl 2; .type 32; .endef",
    ".p2align 4",
    ".seh_proc embercord_sentry_explicit_blocking",
    "embercord_sentry_explicit_blocking:",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "cmp qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_READY], 1",
    "jne 2f",
    "mov rcx, rdx",
    "call qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_DROP]",
    "mov ecx, 8",
    "mov edx, 16",
    "call qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_BLOCKING_ALLOC]",
    "test rax, rax",
    "je 2f",
    "mov qword ptr [rax], 1",
    "mov qword ptr [rax + 8], 1",
    ".if {count_constructions}",
    "lock inc qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_BLOCKING_CONSTRUCTED]",
    ".endif",
    "mov rdx, qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_BLOCKING_TABLE]",
    "add rsp, 0x28",
    "ret",
    "2:",
    "mov ecx, 7",
    "int 0x29",
    "ud2",
    ".seh_endproc",
    count_constructions = const COUNT_CONSTRUCTIONS,
);

// 2.0.101989 allocation adapter. The two entries above stay byte-identical (their CFG admission
// proves their exact code) and keep calling an (align,size) never-null allocator; on 101989 the
// published per-factory allocator is this adapter. It calls the proved native allocator with
// (size,align) and, exactly as the native factories do, passes a null result to the proved
// native (align,size) allocation-error handler. That handler never returns normally (it may
// unwind through this SEH-described frame); if it ever returned, the process fails fast.
// Arguments are kept only in the caller's own home space; no allocation is owned here.
core::arch::global_asm!(
    ".text",
    ".globl embercord_sentry_explicit_allocate_size_align",
    ".def embercord_sentry_explicit_allocate_size_align; .scl 2; .type 32; .endef",
    ".p2align 4",
    ".seh_proc embercord_sentry_explicit_allocate_size_align",
    "embercord_sentry_explicit_allocate_size_align:",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rsp + 0x30], rcx",
    "mov qword ptr [rsp + 0x38], rdx",
    "mov rax, rcx",
    "mov rcx, rdx",
    "mov rdx, rax",
    "call qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_NATIVE_ALLOC]",
    "test rax, rax",
    "je 2f",
    "add rsp, 0x28",
    "ret",
    "2:",
    "mov rcx, qword ptr [rsp + 0x30]",
    "mov rdx, qword ptr [rsp + 0x38]",
    "call qword ptr [rip + EMBERCORD_SENTRY_EXPLICIT_NATIVE_OOM]",
    "mov ecx, 7",
    "int 0x29",
    "ud2",
    ".seh_endproc",
);

unsafe extern "C" {
    fn embercord_sentry_explicit_async();
    fn embercord_sentry_explicit_blocking();
    fn embercord_sentry_explicit_allocate_size_align();
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Slot {
    pub address: usize,
    pub expected_method: usize,
    pub replacement: usize,
}

/// Describe prospective replacements before CFG admission, without publishing readiness or
/// native metadata. Scalar completeness is not a substitute for the locator's image proof.
pub(crate) fn prospective_slots(prepared: &Prepared) -> Result<[Slot; 2], &'static str> {
    if prepared.options_bytes != 0xe0
        || prepared.options_drop == 0
        || prepared.native_deallocate == 0
        || prepared.allocator_arena == 0
        || prepared.factories.iter().any(|factory| {
            factory.factory_table.checked_add(0x18) != Some(factory.method_slot)
                || factory.factory_table == 0
                || factory.method_slot & 7 != 0
                || factory.expected_method == 0
                || factory.allocator == 0
                || factory.noop_table == 0
        })
        || prepared.factories[0].method_slot == prepared.factories[1].method_slot
        || match prepared.allocator_abi {
            AllocatorAbi::AlignSizeNonNull => false,
            AllocatorAbi::SizeAlignNullable { oom } => {
                oom == 0 || prepared.factories[0].allocator != prepared.factories[1].allocator
            }
        }
    {
        return Err("explicit Sentry absence metadata is incomplete");
    }
    Ok([
        Slot {
            address: prepared.factories[0].method_slot,
            expected_method: prepared.factories[0].expected_method,
            replacement: embercord_sentry_explicit_async as *const () as usize,
        },
        Slot {
            address: prepared.factories[1].method_slot,
            expected_method: prepared.factories[1].expected_method,
            replacement: embercord_sentry_explicit_blocking as *const () as usize,
        },
    ])
}

/// Publish validated immutable addresses after CFG admission and before either slot write.
/// This performs no slot write, protection change, attachment or native call. Publication alone
/// does not mean either source-owned method slot has been replaced.
///
/// # Safety
/// Metadata must describe the same live, retained official image whose complete options drop,
/// allocator, no-op table and final Arc release were validated. All application execution and
/// other installers must be excluded until publication and any separately reviewed slot writes
/// finish. The actual expected slot values/mappings must be rechecked before a later attachment.
/// A partial attachment must stop that fresh process; never restore a real constructor as a
/// recoverable callback fallback after the privacy trial has been requested.
pub(crate) unsafe fn publish(prepared: Prepared) -> Result<[Slot; 2], &'static str> {
    let slots = prospective_slots(&prepared)?;
    PUBLISHED
        .set(prepared)
        .map_err(|_| "explicit Sentry absence is already published")?;
    EMBERCORD_SENTRY_EXPLICIT_DROP.store(prepared.options_drop, Ordering::Relaxed);
    let allocators = match prepared.allocator_abi {
        AllocatorAbi::AlignSizeNonNull => prepared.factories.map(|f| f.allocator),
        AllocatorAbi::SizeAlignNullable { oom } => {
            EMBERCORD_SENTRY_EXPLICIT_NATIVE_ALLOC
                .store(prepared.factories[0].allocator, Ordering::Relaxed);
            EMBERCORD_SENTRY_EXPLICIT_NATIVE_OOM.store(oom, Ordering::Relaxed);
            [embercord_sentry_explicit_allocate_size_align as *const () as usize; 2]
        }
    };
    EMBERCORD_SENTRY_EXPLICIT_ASYNC_ALLOC.store(allocators[0], Ordering::Relaxed);
    EMBERCORD_SENTRY_EXPLICIT_BLOCKING_ALLOC.store(allocators[1], Ordering::Relaxed);
    EMBERCORD_SENTRY_EXPLICIT_ASYNC_TABLE
        .store(prepared.factories[0].noop_table, Ordering::Relaxed);
    EMBERCORD_SENTRY_EXPLICIT_BLOCKING_TABLE
        .store(prepared.factories[1].noop_table, Ordering::Relaxed);
    EMBERCORD_SENTRY_EXPLICIT_READY.store(1, Ordering::Release);
    Ok(slots)
}

/// Record attachment only after both source-owned method slot replacements were verified.
/// # Safety
/// The caller still excludes host execution and has confirmed both live slots contain their
/// exact prospective replacements, including both returned original values. Partial writes or
/// publication alone must never call this; any failure stops the fresh startup.
pub(crate) unsafe fn mark_attached() -> Result<(), &'static str> {
    if EMBERCORD_SENTRY_EXPLICIT_READY.load(Ordering::Acquire) != 1 || PUBLISHED.get().is_none() {
        return Err("explicit Sentry absence is not published");
    }
    ATTACHED
        .compare_exchange(false, true, Ordering::Release, Ordering::Relaxed)
        .map(|_| ())
        .map_err(|_| "explicit Sentry absence is already attached")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy_sentry_explicit_locators::Factory;
    use std::{cell::UnsafeCell, sync::atomic::Ordering::SeqCst};

    struct Storage(UnsafeCell<[usize; 2]>);
    // The single ownership fixture serially controls these mock-only buffers.
    unsafe impl Sync for Storage {}
    static ASYNC_STORAGE: Storage = Storage(UnsafeCell::new([0; 2]));
    static BLOCKING_STORAGE: Storage = Storage(UnsafeCell::new([0; 2]));
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static OBSERVED_OPTIONS: AtomicUsize = AtomicUsize::new(0);
    static ALLOC_ALIGN: AtomicUsize = AtomicUsize::new(0);
    static ALLOC_SIZE: AtomicUsize = AtomicUsize::new(0);
    static TRACE: AtomicUsize = AtomicUsize::new(0);
    static ALLOC_ORDER: AtomicUsize = AtomicUsize::new(0);
    static ASYNC_TABLE: [usize; 6] = [0, 0, 1, 0, 0, 0];
    static BLOCKING_TABLE: [usize; 6] = [0, 0, 1, 1, 1, 1];

    unsafe extern "C" fn options_drop(options: *mut u8) {
        OBSERVED_OPTIONS.store(options as usize, SeqCst);
        DROPS.fetch_add(1, SeqCst);
        TRACE.fetch_add(1, SeqCst);
        unsafe { options.write(0x5a) };
    }
    fn record_allocation(align: usize, size: usize) {
        ALLOC_ALIGN.store(align, SeqCst);
        ALLOC_SIZE.store(size, SeqCst);
        ALLOC_ORDER.store(TRACE.fetch_add(1, SeqCst), SeqCst);
    }
    unsafe extern "C" fn async_allocate(align: usize, size: usize) -> *mut u8 {
        record_allocation(align, size);
        ASYNC_STORAGE.0.get().cast()
    }
    unsafe extern "C" fn blocking_allocate(align: usize, size: usize) -> *mut u8 {
        record_allocation(align, size);
        BLOCKING_STORAGE.0.get().cast()
    }
    unsafe fn call_pair(entry: usize, receiver: usize, options: *mut u8) -> [usize; 2] {
        let allocation: usize;
        let table: usize;
        unsafe {
            std::arch::asm!(
                "sub rsp, 32",
                "call r11",
                "add rsp, 32",
                in("r11") entry,
                in("rcx") receiver,
                inlateout("rdx") options as usize => table,
                lateout("rax") allocation,
                clobber_abi("C"),
            );
        }
        [allocation, table]
    }

    #[test]
    fn native_entries_drop_once_preserve_receiver_and_return_native_pairs() {
        let prepared = Prepared {
            factories: [
                Factory {
                    factory_table: 0x1000,
                    method_slot: 0x1018,
                    expected_method: 0x1111,
                    allocator: async_allocate as *const () as usize,
                    noop_table: ASYNC_TABLE.as_ptr() as usize,
                },
                Factory {
                    factory_table: 0x2000,
                    method_slot: 0x2018,
                    expected_method: 0x2222,
                    allocator: blocking_allocate as *const () as usize,
                    noop_table: BLOCKING_TABLE.as_ptr() as usize,
                },
            ],
            options_drop: options_drop as *const () as usize,
            options_bytes: 0xe0,
            native_deallocate: 1,
            allocator_arena: 1,
            allocator_abi: AllocatorAbi::AlignSizeNonNull,
        };
        let mut invalid = prepared;
        invalid.options_bytes = 0xdf;
        assert!(prospective_slots(&invalid).is_err());
        assert!(unsafe { publish(invalid) }.is_err());
        assert_eq!(EMBERCORD_SENTRY_EXPLICIT_READY.load(SeqCst), 0);
        assert!(unsafe { mark_attached() }.is_err());
        let prospective = prospective_slots(&prepared).unwrap();
        assert_eq!(snapshot_counters(), Counters::default());
        let slots = unsafe { publish(prepared) }.unwrap();
        assert_eq!(slots, prospective);
        assert!(snapshot_counters().published);
        assert!(!snapshot_counters().attached);
        assert!(unsafe { publish(prepared) }.is_err());
        let receiver = [0x6du8; 32];
        for (index, slot) in slots.iter().enumerate() {
            let mut options = [0xa5u8; 0xe0];
            TRACE.store(0, SeqCst);
            let pair = unsafe {
                call_pair(
                    slot.replacement,
                    receiver.as_ptr() as usize,
                    options.as_mut_ptr(),
                )
            };
            let storage = if index == 0 {
                &ASYNC_STORAGE
            } else {
                &BLOCKING_STORAGE
            };
            assert_eq!(
                pair,
                [
                    storage.0.get() as usize,
                    prepared.factories[index].noop_table
                ]
            );
            assert_eq!(unsafe { *storage.0.get() }, [1, 1]);
            assert_eq!(OBSERVED_OPTIONS.load(SeqCst), options.as_ptr() as usize);
            assert_eq!(DROPS.load(SeqCst), index + 1);
            assert_eq!(ALLOC_ALIGN.load(SeqCst), 8);
            assert_eq!(ALLOC_SIZE.load(SeqCst), 16);
            assert_eq!(ALLOC_ORDER.load(SeqCst), 1);
            assert_eq!(TRACE.load(SeqCst), 2);
            assert_eq!(options[0], 0x5a);
            assert_eq!(&options[1..], &[0xa5; 0xdf]);
            assert_eq!(receiver, [0x6d; 32]);
            assert_eq!(slot.address, prepared.factories[index].method_slot);
            assert_eq!(
                slot.expected_method,
                prepared.factories[index].expected_method
            );
        }
        // Native options can contain inactive/uninitialized padding. The shim only forwards
        // their original raw pointer; this mock destructor touches its one initialized byte.
        let mut partial = std::mem::MaybeUninit::<[u8; 0xe0]>::uninit();
        let options = partial.as_mut_ptr().cast::<u8>();
        unsafe { options.write(0xa5) };
        TRACE.store(0, SeqCst);
        let pair = unsafe { call_pair(slots[0].replacement, receiver.as_ptr() as usize, options) };
        assert_eq!(
            pair,
            [
                ASYNC_STORAGE.0.get() as usize,
                prepared.factories[0].noop_table
            ]
        );
        assert_eq!(OBSERVED_OPTIONS.load(SeqCst), options as usize);
        assert_eq!(DROPS.load(SeqCst), 3);
        assert_eq!(unsafe { options.read() }, 0x5a);
        assert_eq!(TRACE.load(SeqCst), 2);
        let counters = snapshot_counters();
        assert!(counters.published);
        assert!(!counters.attached); // No method slot was patched by this fixture.
        assert_eq!(counters.async_constructed, 2 * COUNT_CONSTRUCTIONS as u64);
        assert_eq!(counters.blocking_constructed, COUNT_CONSTRUCTIONS as u64);
    }

    // Read this fixture's own immutable PE metadata; do not invoke a Windows unwind API or
    // manufacture an exception. Both native-call return addresses must be covered by the same
    // version-1 unwind record describing exactly40 bytes of stack allocation.
    #[test]
    fn both_entries_have_native_stack_unwind_records_and_fail_stop_edges() {
        unsafe extern "C" {
            static __ImageBase: u8;
        }
        let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
        let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let pe = u32_at(0x3c);
        assert_eq!(&bytes[pe..pe + 4], b"PE\0\0");
        let optional = pe + 24;
        assert_eq!(u16_at(optional), 0x20b);
        let sections = optional + u16_at(pe + 20);
        let offset = |rva: usize| {
            (0..u16_at(pe + 6))
                .find_map(|index| {
                    let at = sections + index * 40;
                    let start = u32_at(at + 12);
                    let len = u32_at(at + 8).max(u32_at(at + 16));
                    (start <= rva && rva < start + len).then(|| u32_at(at + 20) + rva - start)
                })
                .unwrap()
        };
        let pdata = offset(u32_at(optional + 112 + 3 * 8));
        let pdata_len = u32_at(optional + 116 + 3 * 8);
        let image_base = &raw const __ImageBase as usize;
        for entry in [
            embercord_sentry_explicit_async as *const () as usize,
            embercord_sentry_explicit_blocking as *const () as usize,
        ] {
            let rva = entry - image_base;
            let record = (pdata..pdata + pdata_len)
                .step_by(12)
                .find(|at| u32_at(*at) == rva)
                .unwrap();
            let end = u32_at(record + 4);
            let unwind = offset(u32_at(record + 8));
            assert_eq!(bytes[unwind] & 7, 1);
            assert_eq!(bytes[unwind] >> 3, 0); // No Rust/native exception handler in the shim.
            assert_eq!(bytes[unwind + 1], 4); // sub rsp,0x28 is the complete prologue.
            assert_eq!(bytes[unwind + 2], 1);
            assert_eq!(bytes[unwind + 4], 4);
            assert_eq!(bytes[unwind + 5], 0x42); // UWOP_ALLOC_SMALL:4*8+8=40.
            let code = &bytes[offset(rva)..offset(rva) + end - rva];
            assert_eq!(&code[..4], &[0x48, 0x83, 0xec, 0x28]);
            assert_eq!(
                code.windows(2).filter(|pair| *pair == [0xff, 0x15]).count(),
                2
            );
            assert_eq!(
                code.windows(4)
                    .filter(|bytes| *bytes == [0xf0, 0x48, 0xff, 0x05])
                    .count(),
                COUNT_CONSTRUCTIONS
            );
            assert_eq!(
                &code[code.len() - 9..],
                &[0xb9, 7, 0, 0, 0, 0xcd, 0x29, 0x0f, 0x0b]
            );
        }
    }

    // Read the exact pdata/unwind record and code of one of this binary's own entries.
    fn own_entry_code(entry: usize) -> (Vec<u8>, [u8; 6]) {
        unsafe extern "C" {
            static __ImageBase: u8;
        }
        let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
        let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let pe = u32_at(0x3c);
        assert_eq!(&bytes[pe..pe + 4], b"PE\0\0");
        let optional = pe + 24;
        assert_eq!(u16_at(optional), 0x20b);
        let sections = optional + u16_at(pe + 20);
        let offset = |rva: usize| {
            (0..u16_at(pe + 6))
                .find_map(|index| {
                    let at = sections + index * 40;
                    let start = u32_at(at + 12);
                    let len = u32_at(at + 8).max(u32_at(at + 16));
                    (start <= rva && rva < start + len).then(|| u32_at(at + 20) + rva - start)
                })
                .unwrap()
        };
        let pdata = offset(u32_at(optional + 112 + 3 * 8));
        let pdata_len = u32_at(optional + 116 + 3 * 8);
        let rva = entry - &raw const __ImageBase as usize;
        let record = (pdata..pdata + pdata_len)
            .step_by(12)
            .find(|at| u32_at(*at) == rva)
            .unwrap();
        let end = u32_at(record + 4);
        let unwind = offset(u32_at(record + 8));
        (
            bytes[offset(rva)..offset(rva) + end - rva].to_vec(),
            bytes[unwind..unwind + 6].try_into().unwrap(),
        )
    }

    #[test]
    fn size_align_adapter_has_native_unwind_record_and_fail_stop_tail() {
        let (code, unwind) =
            own_entry_code(embercord_sentry_explicit_allocate_size_align as *const () as usize);
        // Version 1, no handler, 4-byte prologue, one UWOP_ALLOC_SMALL of 40 bytes.
        assert_eq!(unwind, [1, 4, 1, 0, 4, 0x42]);
        assert_eq!(&code[..4], &[0x48, 0x83, 0xec, 0x28]);
        // Home-space saves of (align,size), then the (size,align) swap.
        assert_eq!(
            &code[4..23],
            &[
                0x48, 0x89, 0x4c, 0x24, 0x30, 0x48, 0x89, 0x54, 0x24, 0x38, 0x48, 0x89, 0xc8,
                0x48, 0x89, 0xd1, 0x48, 0x89, 0xc2
            ]
        );
        assert_eq!(
            code.windows(2).filter(|pair| *pair == [0xff, 0x15]).count(),
            2
        );
        assert_eq!(
            &code[code.len() - 9..],
            &[0xb9, 7, 0, 0, 0, 0xcd, 0x29, 0x0f, 0x0b]
        );
    }

    #[test]
    fn size_align_profile_requires_one_shared_allocator_and_native_oom() {
        let factory = |allocator| Factory {
            factory_table: 0x1000,
            method_slot: 0x1018,
            expected_method: 0x1111,
            allocator,
            noop_table: 0x5000,
        };
        let mut prepared = Prepared {
            factories: [factory(0x7000), factory(0x7000)],
            options_drop: 0x6000,
            options_bytes: 0xe0,
            native_deallocate: 1,
            allocator_arena: 1,
            allocator_abi: AllocatorAbi::SizeAlignNullable { oom: 0x8000 },
        };
        prepared.factories[1].factory_table = 0x2000;
        prepared.factories[1].method_slot = 0x2018;
        assert!(prospective_slots(&prepared).is_ok());
        let mut refused = prepared;
        refused.allocator_abi = AllocatorAbi::SizeAlignNullable { oom: 0 };
        assert!(prospective_slots(&refused).is_err());
        let mut refused = prepared;
        refused.factories[1].allocator = 0x7008;
        assert!(prospective_slots(&refused).is_err());
        // Missing serialized ABI means the older never-null (align,size) contract.
        let mut json = serde_json::to_value(prepared).unwrap();
        json.as_object_mut().unwrap().remove("allocator_abi");
        let legacy: Prepared = serde_json::from_value(json).unwrap();
        assert_eq!(legacy.allocator_abi, AllocatorAbi::AlignSizeNonNull);
    }

    const SIZE_ALIGN_CHILD: &str = "EMBERCORD_TEST_SENTRY_EXPLICIT_SIZE_ALIGN_CHILD";
    const NATIVE_OOM_EXIT: i32 = 0x5e;
    static SIZE_ALIGN_ASYNC: Storage = Storage(UnsafeCell::new([0; 2]));
    static SIZE_ALIGN_BLOCKING: Storage = Storage(UnsafeCell::new([0; 2]));
    static NATIVE_CALLS: AtomicUsize = AtomicUsize::new(0);
    static NATIVE_SIZE: AtomicUsize = AtomicUsize::new(0);
    static NATIVE_ALIGN: AtomicUsize = AtomicUsize::new(0);
    static NATIVE_REFUSES: AtomicBool = AtomicBool::new(false);
    unsafe extern "C" fn native_size_align(size: usize, align: usize) -> *mut u8 {
        NATIVE_SIZE.store(size, SeqCst);
        NATIVE_ALIGN.store(align, SeqCst);
        ALLOC_ORDER.store(TRACE.fetch_add(1, SeqCst), SeqCst);
        if NATIVE_REFUSES.load(SeqCst) {
            return std::ptr::null_mut();
        }
        let storage = if NATIVE_CALLS.fetch_add(1, SeqCst) == 0 {
            &SIZE_ALIGN_ASYNC
        } else {
            &SIZE_ALIGN_BLOCKING
        };
        storage.0.get().cast()
    }
    // Like the native handler, this never returns: it reports and ends the child process.
    unsafe extern "C" fn native_oom(align: usize, size: usize) {
        use std::io::Write;
        println!(
            "native-oom align={align} size={size} drops={} order={}",
            DROPS.load(SeqCst),
            ALLOC_ORDER.load(SeqCst)
        );
        std::io::stdout().flush().unwrap();
        std::process::exit(NATIVE_OOM_EXIT);
    }

    // Publication is once per process, so the size/align entries run in a child process that
    // executes only this test. The final call's refused allocation ends that child in the fake
    // native OOM handler; the parent checks the reported arguments and the exit code.
    #[test]
    fn size_align_entries_drop_then_allocate_and_hand_null_to_native_oom() {
        if std::env::var_os(SIZE_ALIGN_CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "privacy_sentry_explicit::tests::size_align_entries_drop_then_allocate_and_hand_null_to_native_oom",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(SIZE_ALIGN_CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.code(),
                Some(NATIVE_OOM_EXIT),
                "{stdout}\n{stderr}"
            );
            assert!(stdout.contains("size-align-entries-ok"), "{stdout}");
            // Options were dropped (third drop) before the refused (size,align) allocation.
            assert!(
                stdout.contains("native-oom align=8 size=16 drops=3 order=1"),
                "{stdout}"
            );
            return;
        }
        let adapter = embercord_sentry_explicit_allocate_size_align as *const () as usize;
        let prepared = Prepared {
            factories: [
                Factory {
                    factory_table: 0x1000,
                    method_slot: 0x1018,
                    expected_method: 0x1111,
                    allocator: native_size_align as *const () as usize,
                    noop_table: ASYNC_TABLE.as_ptr() as usize,
                },
                Factory {
                    factory_table: 0x2000,
                    method_slot: 0x2018,
                    expected_method: 0x2222,
                    allocator: native_size_align as *const () as usize,
                    noop_table: BLOCKING_TABLE.as_ptr() as usize,
                },
            ],
            options_drop: options_drop as *const () as usize,
            options_bytes: 0xe0,
            native_deallocate: 1,
            allocator_arena: 1,
            allocator_abi: AllocatorAbi::SizeAlignNullable {
                oom: native_oom as *const () as usize,
            },
        };
        let mut refused = prepared;
        refused.factories[0].allocator = 0x9999;
        assert!(unsafe { publish(refused) }.is_err());
        assert_eq!(EMBERCORD_SENTRY_EXPLICIT_READY.load(SeqCst), 0);
        let slots = unsafe { publish(prepared) }.unwrap();
        assert_eq!(EMBERCORD_SENTRY_EXPLICIT_ASYNC_ALLOC.load(SeqCst), adapter);
        assert_eq!(EMBERCORD_SENTRY_EXPLICIT_BLOCKING_ALLOC.load(SeqCst), adapter);
        assert_eq!(
            EMBERCORD_SENTRY_EXPLICIT_NATIVE_ALLOC.load(SeqCst),
            native_size_align as *const () as usize
        );
        let receiver = [0x6du8; 32];
        for (index, slot) in slots.iter().enumerate() {
            let mut options = [0xa5u8; 0xe0];
            TRACE.store(0, SeqCst);
            let pair = unsafe {
                call_pair(
                    slot.replacement,
                    receiver.as_ptr() as usize,
                    options.as_mut_ptr(),
                )
            };
            let storage = [&SIZE_ALIGN_ASYNC, &SIZE_ALIGN_BLOCKING][index];
            assert_eq!(
                pair,
                [
                    storage.0.get() as usize,
                    prepared.factories[index].noop_table
                ]
            );
            assert_eq!(unsafe { *storage.0.get() }, [1, 1]);
            assert_eq!(OBSERVED_OPTIONS.load(SeqCst), options.as_ptr() as usize);
            assert_eq!(DROPS.load(SeqCst), index + 1);
            assert_eq!(NATIVE_SIZE.load(SeqCst), 16);
            assert_eq!(NATIVE_ALIGN.load(SeqCst), 8);
            assert_eq!(ALLOC_ORDER.load(SeqCst), 1);
            assert_eq!(TRACE.load(SeqCst), 2);
            assert_eq!(options[0], 0x5a);
            assert_eq!(receiver, [0x6d; 32]);
        }
        assert_eq!(PUBLISHED.get(), Some(&prepared));
        {
            use std::io::Write;
            println!("size-align-entries-ok");
            std::io::stdout().flush().unwrap();
        }
        NATIVE_REFUSES.store(true, SeqCst);
        TRACE.store(0, SeqCst);
        let mut options = [0xa5u8; 0xe0];
        unsafe {
            call_pair(
                slots[1].replacement,
                receiver.as_ptr() as usize,
                options.as_mut_ptr(),
            )
        };
        panic!("native allocation-error handler returned");
    }
}
