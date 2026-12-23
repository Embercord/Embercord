//! Opt-in development batch pruning at the two validated, already-locked caller CALLs.
//! Native disposal submits owned state updates; it does not acknowledge durable deletion.
use crate::{
    privacy_science,
    privacy_science_batch_locators::{self as locators, BuilderAbi, ScienceBatchPrune},
    privacy_science_locators::{EventFields, ScienceProducer},
    privacy_science_properties::Layout,
    reference_scan::ReferenceScan,
};
use embercord_features::no_track::Options;
use phoenix_hook::image::Image;
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::OnceLock,
};

// Both Win64 profiles forward RCX=out, RDX=Q and two opaque borrowed words in R8/R9.
// Legacy additionally forwards entry RSP+28/+30/+38 as word/word/u8.
type Builder =
    unsafe extern "C" fn(*mut c_void, *mut u8, usize, usize, usize, usize, u8) -> *mut c_void;
type CurrentBuilder = unsafe extern "C" fn(*mut c_void, *mut u8, usize, usize) -> *mut c_void;
#[derive(Clone, Copy)]
enum Original {
    Legacy(Builder),
    Current(CurrentBuilder),
}
type Remove<const N: usize = 0xa0> =
    unsafe extern "C" fn(*mut Record<N>, *mut NativeVec, usize) -> *mut Record<N>;
type Collect<const N: usize = 0xa0> = unsafe extern "C" fn(*mut NativeVec, *mut Record<N>);
type Dispose = unsafe extern "C" fn(*mut u8, *mut NativeVec);
type VectorDrop = unsafe extern "C" fn(*mut NativeVec);
type RecordDrop<const N: usize = 0xa0> = unsafe extern "C" fn(*mut Record<N>);

struct Symbols<const N: usize = 0xa0> {
    original: Original,
    activation_tag: usize,
    descriptor: usize,
    remove: Remove<N>,
    collect: Collect<N>,
    dispose: Dispose,
    vector_drop: VectorDrop,
    record_drop: RecordDrop<N>,
    options: Options,
    layout: Layout,
}
enum ProfileSymbols {
    Legacy(Symbols<0xa0>),
    Current(Symbols<0xc0>),
}
static SYMBOLS: OnceLock<ProfileSymbols> = OnceLock::new();

#[cfg(feature = "native-development-hooks")]
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
#[cfg(feature = "native-development-hooks")]
static CALLS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static ROWS_ALLOWED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static ROWS_REJECTED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static NATIVE_EMPTY: AtomicU64 = AtomicU64::new(0);

/// Coarse process-lifetime totals only, without per-event state or atomic snapshot consistency.
#[cfg(feature = "native-development-hooks")]
#[derive(Clone, Copy)]
pub(crate) struct Counters {
    pub calls: u64,
    pub rows_allowed: u64,
    pub rows_rejected: u64,
    pub native_empty: u64,
}
#[cfg(feature = "native-development-hooks")]
pub(crate) fn snapshot_counters() -> Counters {
    Counters {
        calls: CALLS.load(Relaxed),
        rows_allowed: ROWS_ALLOWED.load(Relaxed),
        rows_rejected: ROWS_REJECTED.load(Relaxed),
        native_empty: NATIVE_EMPTY.load(Relaxed),
    }
}

/// Keep a batch-only request visible to startup so an incomplete policy fails
/// preparation instead of silently starting with no filtering.
pub(crate) fn requested() -> bool {
    if crate::privacy_startup::development() {
        std::env::var_os("EMBERCORD_SCIENCE_BATCH_FILTER").as_deref()
            == Some(std::ffi::OsStr::new("1"))
    } else {
        // Older Discord versions batch events after the producer; it follows the same choice.
        crate::privacy_startup::analytics_choice()
    }
}

fn prerequisites_present() -> bool {
    requested() && privacy_science::requested()
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    found: ScienceBatchPrune,
    options: Options,
    layout: Layout,
}

impl Prepared {
    pub(crate) fn saved_policy(&self) -> Options {
        self.options
    }
}

pub(crate) fn prepare_scanned(
    scan: &ReferenceScan<'_, '_>,
    producer: ScienceProducer,
    options: Options,
    layout: Layout,
) -> Result<Prepared, String> {
    if !prerequisites_present() {
        return Err("science batch: development opt-ins are absent".into());
    }
    let found = locators::locate_scanned(scan, producer)?;
    validate_fields(&found.queue)?;
    Ok(Prepared {
        found,
        options,
        layout,
    })
}

/// # Safety
/// Same live image as preparation, with every scan dropped and all executors/writers excluded.
/// Both CALLs must be attached during suspended pre-host-entry startup; any error must prevent
/// host entry (the first CALL may already be patched). The module remains mapped for life.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    if !prerequisites_present() {
        return Err("science batch: development opt-ins are absent".into());
    }
    let Prepared {
        found,
        options,
        layout,
    } = prepared;
    validate_fields(&found.queue)?;
    locators::validate_adapter(image, found)?;
    for route in found.routes {
        if image
            .read(route.builder_call, 5)
            .is_none_or(|b| b.as_ptr() as usize != route.builder_call)
        {
            return Err("science batch: caller is not mapped live code".into());
        }
    }
    // Each entrypoint has exactly the independently validated native argument count.
    unsafe fn symbols<const N: usize>(
        found: ScienceBatchPrune,
        original: Original,
        options: Options,
        layout: Layout,
    ) -> Symbols<N> {
        Symbols {
            original,
            activation_tag: found.queue.activation_tag,
            descriptor: found.queue.descriptor,
            remove: unsafe { std::mem::transmute::<usize, Remove<N>>(found.native_remove) },
            collect: unsafe { std::mem::transmute::<usize, Collect<N>>(found.native_collect) },
            dispose: unsafe { std::mem::transmute::<usize, Dispose>(found.native_dispose) },
            vector_drop: unsafe { std::mem::transmute::<usize, VectorDrop>(found.vector_drop) },
            record_drop: unsafe { std::mem::transmute::<usize, RecordDrop<N>>(found.record_drop) },
            options,
            layout,
        }
    }
    let (symbols, callback) = match found.abi {
        BuilderAbi::LegacySeven => {
            if found.queue.record_stride != 0xa0 {
                return Err("science batch: legacy record size changed".into());
            }
            let original =
                Original::Legacy(unsafe { std::mem::transmute::<usize, Builder>(found.builder) });
            (
                ProfileSymbols::Legacy(unsafe {
                    symbols::<0xa0>(found, original, options, layout)
                }),
                scoped_builder as *const () as usize,
            )
        }
        BuilderAbi::CurrentFour => {
            if found.queue.record_stride != 0xc0 {
                return Err("science batch: current record size changed".into());
            }
            let original = Original::Current(unsafe {
                std::mem::transmute::<usize, CurrentBuilder>(found.builder)
            });
            (
                ProfileSymbols::Current(unsafe {
                    symbols::<0xc0>(found, original, options, layout)
                }),
                scoped_current_builder as *const () as usize,
            )
        }
    };
    SYMBOLS
        .set(symbols)
        .map_err(|_| "science batch: already prepared for attachment")?;
    locators::validate_adapter(image, found)?;
    for route in found.routes {
        // Empty prefix preserves all register and stack arguments, and the original return site.
        let original = unsafe { image.hook_call(route.builder_call, &[], callback) }
            .map_err(|_| "science batch: scoped call attachment failed")?;
        if original != found.builder {
            return Err("science batch: attached target changed".into());
        }
    }
    Ok(())
}

#[repr(C, align(8))]
struct Record<const N: usize = 0xa0>(MaybeUninit<[u8; N]>);
#[repr(C)]
struct NativeVec {
    capacity: usize,
    data: usize,
    length: usize,
}

struct OwnedVec {
    value: NativeVec,
    destroy: VectorDrop,
    owned: bool,
}
impl OwnedVec {
    fn new(destroy: VectorDrop) -> Self {
        Self {
            value: NativeVec {
                capacity: 0,
                data: 8,
                length: 0,
            },
            destroy,
            owned: true,
        }
    }
}
impl Drop for OwnedVec {
    fn drop(&mut self) {
        if self.owned {
            unsafe { (self.destroy)(&raw mut self.value) };
        }
    }
}
struct Detached<const N: usize = 0xa0> {
    value: Record<N>,
    destroy: RecordDrop<N>,
    owned: bool,
}
impl<const N: usize> Drop for Detached<N> {
    fn drop(&mut self) {
        if self.owned {
            unsafe { (self.destroy)(&raw mut self.value) };
        }
    }
}

// A malformed queue cannot safely be handed to the builder, particularly after mutation.
// This explicit development-only invariant path never constructs a success/HTTP result.
fn fatal() -> ! {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Threading::ExitProcess(0xec03)
    }
    #[cfg(not(windows))]
    std::process::abort()
}
fn require(condition: bool) {
    if !condition {
        fatal()
    }
}
fn word(bytes: &[u8], at: usize) -> usize {
    usize::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[cfg(windows)]
fn queue_snapshot(descriptor: usize) -> [usize; 4] {
    use crate::privacy_science_properties::{CurrentProcess, ReadMemory};
    let mut bytes = [0u8; 0x20];
    if descriptor == 0
        || descriptor % 8 != 0
        || CurrentProcess.read_exact(descriptor, &mut bytes).is_err()
    {
        fatal();
    }
    [
        word(&bytes, 0),
        word(&bytes, 8),
        word(&bytes, 0x10),
        word(&bytes, 0x18),
    ]
}

fn validate_fields(queue: &locators::QueueLayout) -> Result<(), String> {
    let fields = EventFields {
        name_offset: queue.name_pointer,
        length_offset: queue.name_length,
        properties_offset: queue.properties,
    };
    if fields != EventFields::INLINE || queue.record_stride < fields.properties_offset + 0x48 {
        return Err("science batch: record does not match the verified event layout".into());
    }
    Ok(())
}

/// Read only the initialized name, length and properties of one detached event.
/// The caller owns a valid record for the duration of this synchronous decision.
/// A missing badge exception requires no data reads.
#[cfg(windows)]
unsafe fn allows_record<const N: usize>(
    options: Options,
    layout: Layout,
    record: &Record<N>,
) -> bool {
    if !options.disable_analytics {
        return true;
    }
    let fields = EventFields::INLINE;
    if !options.allow_badge_tracking || N < fields.properties_offset + 0x48 {
        return false;
    }
    let bytes = record.0.as_ptr().cast::<u8>();
    let name = unsafe {
        bytes
            .add(fields.name_offset)
            .cast::<usize>()
            .read_unaligned()
    };
    let length = unsafe {
        bytes
            .add(fields.length_offset)
            .cast::<usize>()
            .read_unaligned()
    };
    privacy_science::allows_event(
        options,
        layout,
        name as *const u8,
        length,
        bytes.wrapping_add(fields.properties_offset),
    )
    .unwrap_or(false)
}

#[cfg(windows)]
unsafe fn partition<const N: usize>(symbols: &Symbols<N>, state: *mut u8) {
    use crate::privacy_science_properties::{CurrentProcess, ReadMemory};
    require(!state.is_null() && state as usize % 8 == 0);
    let tag_address = (state as usize)
        .checked_add(symbols.activation_tag)
        .unwrap_or_else(|| fatal());
    let mut tag = [0u8; 4];
    if CurrentProcess.read_exact(tag_address, &mut tag).is_err() {
        fatal();
    }
    // This exact native edge returns absent before inspecting queue enum storage.
    if u32::from_le_bytes(tag) != 2 {
        return;
    }
    let descriptor = (state as usize)
        .checked_add(symbols.descriptor)
        .unwrap_or_else(|| fatal());
    let [capacity, data, head, length] = queue_snapshot(descriptor);
    require(
        capacity <= isize::MAX as usize / N && length <= capacity && data != 0 && data % 8 == 0,
    );
    require(if capacity == 0 {
        head == 0
    } else {
        head < capacity
    });
    require(data.checked_add(capacity * N).is_some());
    if length == 0 {
        return;
    }
    let mut accepted = OwnedVec::new(symbols.vector_drop);
    let mut rejected = OwnedVec::new(symbols.vector_drop);
    for removed in 0..length {
        let mut record = Detached {
            value: Record(MaybeUninit::uninit()),
            destroy: symbols.record_drop,
            owned: false,
        };
        // Native front removal advances head and has ring move count zero: total O(N).
        unsafe { (symbols.remove)(&raw mut record.value, descriptor as *mut NativeVec, 0) };
        record.owned = true;
        let bytes = record.value.0.as_ptr().cast::<u8>();
        require(unsafe { bytes.cast::<u32>().read_unaligned() } != 2);
        let [cap, ptr, new_head, len] = queue_snapshot(descriptor);
        require(
            cap == capacity && ptr == data && len == length - removed - 1 && new_head < capacity,
        );
        // Only these proven initialized fields are interpreted. Opaque padding remains
        // MaybeUninit throughout native movement and survivor restoration.
        let allowed = unsafe { allows_record(symbols.options, symbols.layout, &record.value) };
        let destination = if allowed {
            &mut accepted
        } else {
            &mut rejected
        };
        unsafe { (symbols.collect)(&raw mut destination.value, &raw mut record.value) };
        record.owned = false; // Collector consumed the entire record, including its flags.
        #[cfg(feature = "native-development-hooks")]
        if allowed {
            ROWS_ALLOWED.fetch_add(1, Relaxed);
        } else {
            ROWS_REJECTED.fetch_add(1, Relaxed);
        }
        require(accepted.value.length + rejected.value.length == removed + 1);
    }
    let [cap, ptr, restore_head, len] = queue_snapshot(descriptor);
    require(cap == capacity && ptr == data && len == 0 && restore_head < capacity);
    let survivors = accepted.value.length;
    require(survivors <= length && rejected.value.length == length - survivors);
    require(
        accepted.value.length <= accepted.value.capacity
            && accepted.value.data % 8 == 0
            && accepted.value.data != 0
            && accepted.value.capacity <= isize::MAX as usize / N,
    );
    require(accepted.value.data.checked_add(survivors * N).is_some());
    // All validation is complete. No callback, allocation, read or fallible operation occurs
    // until byte ownership is transferred and the original descriptor length is published.
    for index in 0..survivors {
        let physical = (restore_head + index) % capacity;
        unsafe {
            std::ptr::copy_nonoverlapping(
                (accepted.value.data as *const Record<N>).add(index),
                (data as *mut Record<N>).add(physical),
                1,
            )
        };
    }
    accepted.value.length = 0;
    unsafe { ((descriptor + 0x18) as *mut usize).write(survivors) };
    drop(accepted); // Free only the now-empty temporary allocation; queue owns survivors.
    if rejected.value.length != 0 {
        rejected.owned = false;
        unsafe { (symbols.dispose)(state, &raw mut rejected.value) }; // Exact native state-update path.
    }
    // An all-allowed batch submits no unnecessary empty state update; its empty guard frees normally.
}

#[cfg(windows)]
unsafe fn invoke<const N: usize>(
    symbols: &Symbols<N>,
    out: *mut c_void,
    state: *mut u8,
    input: usize,
    time: usize,
    extra: usize,
    extra_length: usize,
    flag: u8,
) -> *mut c_void {
    #[cfg(feature = "native-development-hooks")]
    CALLS.fetch_add(1, Relaxed);
    if symbols.options.disable_analytics {
        if catch_unwind(AssertUnwindSafe(|| unsafe { partition(symbols, state) })).is_err() {
            fatal();
        }
    }
    // Never catch native builder unwinding, substitute its output or repeat its invocation.
    let Original::Legacy(original) = symbols.original else {
        fatal()
    };
    let result = unsafe { original(out, state, input, time, extra, extra_length, flag) };
    #[cfg(feature = "native-development-hooks")]
    {
        use crate::privacy_science_properties::{CurrentProcess, ReadMemory};
        let mut first_word = [0u8; 8];
        // Only after the original returns: its proven output starts with the native -1 sentinel
        // on the empty path. Exact-copy failure affects this optional count, never the result.
        if CurrentProcess
            .read_exact(out as usize, &mut first_word)
            .is_ok()
            && u64::from_le_bytes(first_word) == u64::MAX
        {
            NATIVE_EMPTY.fetch_add(1, Relaxed);
        }
    }
    result
}

#[cfg(windows)]
unsafe extern "C" fn scoped_builder(
    out: *mut c_void,
    state: *mut u8,
    input: usize,
    time: usize,
    extra: usize,
    extra_length: usize,
    flag: u8,
) -> *mut c_void {
    let Some(ProfileSymbols::Legacy(symbols)) = SYMBOLS.get() else {
        fatal()
    };
    unsafe { invoke(symbols, out, state, input, time, extra, extra_length, flag) }
}

#[cfg(windows)]
unsafe fn invoke_current<const N: usize>(
    symbols: &Symbols<N>,
    out: *mut c_void,
    state: *mut u8,
    input: usize,
    time: usize,
) -> *mut c_void {
    #[cfg(feature = "native-development-hooks")]
    CALLS.fetch_add(1, Relaxed);
    if symbols.options.disable_analytics {
        if catch_unwind(AssertUnwindSafe(|| unsafe { partition(symbols, state) })).is_err() {
            fatal();
        }
    }
    let Original::Current(original) = symbols.original else {
        fatal()
    };
    // Native builder executes once, outside the contained Rust partition operation.
    let result = unsafe { original(out, state, input, time) };
    #[cfg(feature = "native-development-hooks")]
    {
        use crate::privacy_science_properties::{CurrentProcess, ReadMemory};
        let mut word = [0u8; 8];
        if CurrentProcess.read_exact(out as usize, &mut word).is_ok()
            && u64::from_le_bytes(word) == u64::MAX
        {
            NATIVE_EMPTY.fetch_add(1, Relaxed);
        }
    }
    result
}
#[cfg(windows)]
unsafe extern "C" fn scoped_current_builder(
    out: *mut c_void,
    state: *mut u8,
    input: usize,
    time: usize,
) -> *mut c_void {
    let Some(ProfileSymbols::Current(symbols)) = SYMBOLS.get() else {
        fatal()
    };
    unsafe { invoke_current(symbols, out, state, input, time) }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::privacy_science_locators::PropertyLayout;
    use std::{
        mem::ManuallyDrop,
        sync::atomic::{AtomicUsize, Ordering::SeqCst},
    };

    static DISPOSED: AtomicUsize = AtomicUsize::new(0);
    static EMPTY_FREES: AtomicUsize = AtomicUsize::new(0);
    static BUILDS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn remove<const N: usize>(
        out: *mut Record<N>,
        descriptor: *mut NativeVec,
        index: usize,
    ) -> *mut Record<N> {
        assert_eq!(index, 0);
        let q = descriptor.cast::<usize>();
        let (cap, data, head, len) = unsafe { (*q, *q.add(1), *q.add(2), *q.add(3)) };
        assert!(len > 0);
        unsafe {
            std::ptr::copy_nonoverlapping((data as *const Record<N>).add(head), out, 1);
            *q.add(2) = (head + 1) % cap;
            *q.add(3) = len - 1;
        }
        out
    }
    unsafe extern "C" fn collect<const N: usize>(target: *mut NativeVec, record: *mut Record<N>) {
        let target = unsafe { &mut *target };
        let mut values = unsafe {
            Vec::from_raw_parts(
                target.data as *mut Record<N>,
                target.length,
                target.capacity,
            )
        };
        values.push(unsafe { std::ptr::read(record) });
        let mut values = ManuallyDrop::new(values);
        *target = NativeVec {
            capacity: values.capacity(),
            data: values.as_mut_ptr() as usize,
            length: values.len(),
        };
    }
    unsafe extern "C" fn record_drop<const N: usize>(record: *mut Record<N>) {
        let marker = unsafe { (*record).0.assume_init_ref()[N - 1] };
        assert!((1..=4).contains(&marker));
        let bit = 1usize << marker;
        assert_eq!(DISPOSED.fetch_or(bit, SeqCst) & bit, 0, "double disposal");
    }
    unsafe extern "C" fn vector_drop<const N: usize>(vector: *mut NativeVec) {
        let vector = unsafe { &mut *vector };
        if vector.length == 0 {
            EMPTY_FREES.fetch_add(1, SeqCst);
        }
        let mut values = unsafe {
            Vec::from_raw_parts(
                vector.data as *mut Record<N>,
                vector.length,
                vector.capacity,
            )
        };
        for record in &mut values {
            unsafe { record_drop::<N>(record) };
        }
    }
    unsafe extern "C" fn dispose<const N: usize>(_state: *mut u8, vector: *mut NativeVec) {
        assert!(matches!(unsafe { (*vector).length }, 2 | 4));
        unsafe { vector_drop::<N>(vector) };
    }
    unsafe extern "C" fn builder(
        out: *mut c_void,
        _state: *mut u8,
        input: usize,
        time: usize,
        extra: usize,
        length: usize,
        flag: u8,
    ) -> *mut c_void {
        assert_eq!(
            (input, time, extra, length, flag),
            (0x11, 0x22, 0x33, 0x44, 0xa5)
        );
        BUILDS.fetch_add(1, SeqCst);
        unsafe { out.cast::<usize>().write(0x5678) };
        out
    }
    // Synthetic entries are backed by the fixture's stack and static byte strings.
    // No saved event or client state is needed to exercise a replayed stream event.
    fn property(key: &'static [u8], text: &'static [u8]) -> [usize; 13] {
        let mut words = [0; 13];
        words[..7].copy_from_slice(&[
            key.len(),
            key.as_ptr() as usize,
            key.len(),
            (1usize << 63) | 3,
            text.len(),
            text.as_ptr() as usize,
            text.len(),
        ]);
        words
    }

    fn record<const N: usize>(
        marker: u8,
        name: &'static [u8],
        entries: &[[usize; 13]],
    ) -> Record<N> {
        let mut value = [marker; N];
        value[..8].copy_from_slice(&0usize.to_le_bytes());
        value[0x30..0x38].copy_from_slice(&(name.as_ptr() as usize).to_le_bytes());
        value[0x38..0x40].copy_from_slice(&name.len().to_le_bytes());
        value[0x40..0x48].copy_from_slice(&entries.len().to_le_bytes());
        value[0x48..0x50].copy_from_slice(&(entries.as_ptr() as usize).to_le_bytes());
        value[0x50..0x58].copy_from_slice(&entries.len().to_le_bytes());
        Record(MaybeUninit::new(value))
    }

    fn fixture<const N: usize>(current: bool, options: Options, stream_event: &'static [u8]) {
        DISPOSED.store(0, SeqCst);
        EMPTY_FREES.store(0, SeqCst);
        BUILDS.store(0, SeqCst);
        let layout = Layout::from_evidence(PropertyLayout {
            map_bytes: 0x48,
            entries_pointer: 8,
            entries_length: 0x10,
            entry_stride: 0x68,
            key_pointer: 8,
            key_length: 0x10,
            value: 0x18,
            null_tag: 1 << 63,
            string_tag: (1 << 63) | 3,
            string_pointer: 0x10,
            string_length: 0x18,
        })
        .unwrap();
        let symbols = Symbols::<N> {
            original: if current {
                Original::Current(current_builder)
            } else {
                Original::Legacy(builder)
            },
            activation_tag: if current { 0x130 } else { 0x138 },
            descriptor: if current { 0x150 } else { 0x148 },
            remove: remove::<N>,
            collect: collect::<N>,
            dispose: dispose::<N>,
            vector_drop: vector_drop::<N>,
            record_drop: record_drop::<N>,
            options,
            layout,
        };
        let stream = [
            property(b"context", b"stream"),
            property(b"participant_type", b"receiver"),
        ];
        let first = record::<N>(1, b"launch_game", &[]);
        let second = record::<N>(2, b"unknown", &[]);
        let third = record::<N>(3, stream_event, &stream[..1]);
        let fourth = record::<N>(4, stream_event, &stream);
        // Keep the oracle independent of the production event filter.
        let (markers, discarded, empty_frees): (&[usize], usize, usize) =
            match (options.disable_analytics, options.allow_badge_tracking) {
                (false, _) => (&[1, 2, 3, 4], 0, 0),
                (true, false) => (&[], 0b11110, 1),
                (true, true) => (&[1, 3], 0b10100, 1),
            };
        let expected =
            [&first, &second, &third, &fourth].map(|record| unsafe { *record.0.assume_init_ref() });
        let mut allocation = [
            fourth,
            Record(MaybeUninit::zeroed()),
            Record(MaybeUninit::zeroed()),
            first,
            second,
            third,
        ];
        // Logical order wraps at the allocation end: 1,2,3,4.
        let descriptor = if current { 0x150 } else { 0x148 };
        let mut state = vec![0usize; (descriptor + 0x20) / 8];
        state[symbols.activation_tag / 8] = 2;
        state[descriptor / 8..].copy_from_slice(&[6, allocation.as_mut_ptr() as usize, 3, 4]);
        let mut output = 0usize;
        let returned = if current {
            assert_eq!(N, 0xc0);
            unsafe {
                invoke_current(
                    &symbols,
                    (&raw mut output).cast(),
                    state.as_mut_ptr().cast(),
                    0x11,
                    0x22,
                )
            }
        } else {
            unsafe {
                invoke(
                    &symbols,
                    (&raw mut output).cast(),
                    state.as_mut_ptr().cast(),
                    0x11,
                    0x22,
                    0x33,
                    0x44,
                    0xa5,
                )
            }
        };
        assert_eq!(returned, (&raw mut output).cast());
        assert_eq!(output, 0x5678);
        assert_eq!(state[descriptor / 8], 6);
        assert_eq!(
            state[(descriptor + 8) / 8],
            allocation.as_mut_ptr() as usize
        );
        assert_eq!(state[(descriptor + 0x18) / 8], markers.len());
        let head = state[(descriptor + 0x10) / 8];
        for (index, &marker) in markers.iter().enumerate() {
            assert_eq!(
                unsafe { allocation[(head + index) % 6].0.assume_init_ref() },
                &expected[marker - 1]
            );
        }
        assert_eq!(DISPOSED.load(SeqCst), discarded);
        assert_eq!(EMPTY_FREES.load(SeqCst), empty_frees);
        assert_eq!(BUILDS.load(SeqCst), 1);
    }
    unsafe extern "C" fn current_builder(
        out: *mut c_void,
        _state: *mut u8,
        input: usize,
        time: usize,
    ) -> *mut c_void {
        assert_eq!((input, time), (0x11, 0x22));
        BUILDS.fetch_add(1, SeqCst);
        unsafe { out.cast::<usize>().write(0x5678) };
        out
    }
    #[test]
    #[ignore = "file-only format check with the explicit official 2.0.101989 fixture"]
    fn phoenix_101989_badge_inputs_agree_for_fresh_and_queued_events() {
        use crate::reference_scan::ReferenceScan;
        use sha2::{Digest, Sha256};
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let data = std::fs::read(&path).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&data)),
            std::env::var("EMBERCORD_EXPECTED_OFFICIAL_HOST_SHA256").unwrap()
        );
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &data).unwrap();
        let scan = ReferenceScan::new(file.image());
        let source = privacy_science::event_source(&scan).unwrap();
        let layout = source.layout().unwrap();
        let privacy_science::EventSource::Inline101989(schema) = source else {
            panic!("expected the inline event format")
        };
        assert_eq!(schema.registrations, [1, 1, 1, 1, 2]);
        // The literal is a file-format witness only, not a live transport observation.
        assert_eq!(memchr::memmem::find_iter(&data, b",\"events\":[").count(), 1);
        use embercord_features::no_track::analytics_json::AnalyticsJson;
        use serde_json::json;
        // Use the smallest initialized event prefix. This test makes no
        // assumption about the queue's ownership or full record stride.
        let sender = [
            property(b"context", b"stream"),
            property(b"participant_type", b"sender"),
        ];
        let receiver = [sender[0], property(b"participant_type", b"receiver")];
        let unrelated = [property(b"context", b"call")];
        use embercord_features::no_track::delivery::{Dispatch, OptionalReport, Submission};
        #[derive(Clone, Copy)]
        struct Sample(usize, Submission<'static>);
        impl OptionalReport for Sample {
            fn submission(&self) -> Submission<'_> {
                self.1
            }
            fn suppressed(&mut self) {} // No waiter on this synthetic record.
        }
        let mut cases = 0;
        let mut delivered = 0;
        for block in [true, false] {
            for badges in [true, false] {
                let mut profile = embercord_core::Profile::default();
                let settings = &mut profile.preference_or_insert("NoTrack", true).settings;
                settings.insert("disableAnalytics".into(), block.into());
                settings.insert("allowBadgeTracking".into(), badges.into());
                let options = privacy_science::saved_options(&profile).unwrap();
                let mut batch = Vec::new();
                let mut expected_batch = Vec::new();
                let mut json_records = Vec::new();
                let mut check = |name: &'static [u8], fields: &[[usize; 13]], props: serde_json::Value, badge: bool| {
                    let event = record::<0x88>(1, name, fields);
                    // SAFETY: this test owns initialized fixed-size records and the
                    // fields and static strings all remain live for both decisions.
                    let (fresh, queued, view) = unsafe {
                        let map = event.0.assume_init_ref()[0x40..].as_ptr();
                        let fresh = privacy_science::allows_event(
                            options,
                            layout,
                            name.as_ptr(),
                            name.len(),
                            map,
                        )
                        .unwrap();
                        let queued = allows_record(options, layout, &event);
                        let view = privacy_science::analytics_view(
                            layout, name.as_ptr(), name.len(), map,
                        ).unwrap();
                        (fresh, queued, view)
                    };
                    let expected = !block || (badges && badge);
                    assert_eq!((fresh, queued), (expected, expected));
                    let json_record = json!({
                        "type": std::str::from_utf8(name).unwrap(),
                        "properties": props,
                        "marker": cases
                    });
                    let bytes = json_record.to_string();
                    let single = options.dispatch_analytics_json(AnalyticsJson::Event(&bytes), |body| {
                        assert_eq!(body.as_ref(), bytes);
                    });
                    assert_eq!(single == Dispatch::Forwarded(()), expected);
                    json_records.push(json_record);
                    let sample = Sample(cases, view);
                    let actual = options.dispatch(sample, |r| r.0);
                    if expected {
                        assert_eq!(actual, Dispatch::Forwarded(cases));
                        expected_batch.push(cases);
                    } else {
                        assert_eq!(actual, Dispatch::Suppressed);
                    }
                    batch.push(sample);
                    cases += 1;
                };
                let outgoing = || json!({"context":"stream","participant_type":"sender"});
                check(b"launch_game", &[], json!({}), true);
                check(b"running_game_heartbeat", &[], json!({}), true);
                check(b"Launch_game", &[], json!({}), false);
                check(b"unrelated", &sender, outgoing(), false);
                for name in [
                    b"media_session_joined".as_slice(),
                    b"video_stream_started",
                    b"video_stream_ended",
                ] {
                    check(name, &sender, outgoing(), true);
                    check(name, &sender[..1], json!({"context":"stream"}), true);
                    check(name, &receiver, json!({"context":"stream","participant_type":"receiver"}), false);
                    check(name, &unrelated, json!({"context":"call"}), false);
                    check(name, &[], json!({}), false);
                }
                delivered += expected_batch.len();
                let actual = options.dispatch_batch(batch, |records| {
                    records.into_iter().map(|r| r.0).collect::<Vec<_>>()
                });
                let envelope = json!({"format":1, "events":json_records}).to_string();
                let from_json = options.dispatch_analytics_json(AnalyticsJson::Batch(&envelope), |body| {
                    let result: serde_json::Value = serde_json::from_str(&body).unwrap();
                    result["events"].as_array().unwrap().iter()
                        .map(|r| r["marker"].as_u64().unwrap() as usize).collect::<Vec<_>>()
                });
                assert_eq!(from_json, actual);
                if expected_batch.is_empty() {
                    assert_eq!(actual, Dispatch::Suppressed);
                } else {
                    assert_eq!(actual, Dispatch::Forwarded(expected_batch));
                }
            }
        }
        assert_eq!(cases, 76);
        assert_eq!(delivered, 46);
        eprintln!("Typed and JSON senders agree: 46 allowed and 30 suppressed each for singles and batches");
        eprintln!("Verified 6 registrations, 76 paired policy decisions, no native submissions");
        drop(scan);
        drop(file);
        // Change only the literals in an in-memory copy, never the installed file.
        for field in [
            b"running_game_heartbeat".as_slice(),
            b"video_stream_ended",
            b",\"properties\":{",
        ] {
            let mut sample = data.clone();
            let indices = memchr::memmem::find_iter(&data, field).collect::<Vec<_>>();
            assert!(!indices.is_empty());
            for pos in indices {
                sample[pos] = b'_';
            }
            let negative = phoenix_sigs::file::BinaryFile::parse(&path, &sample).unwrap();
            let altered = ReferenceScan::new(negative.image());
            assert!(
                crate::privacy_science_locators::event_schema::phoenix_101989(&altered).is_err()
            );
        }
        eprintln!("Three changed event and JSON literal cases rejected");
    }

    #[test]
    fn wrapped_partition_preserves_native_ownership_and_builder_arguments() {
        for disable_analytics in [false, true] {
            for allow_badge_tracking in [false, true] {
                let options = Options {
                    disable_analytics,
                    allow_badge_tracking,
                };
                for name in [
                    b"media_session_joined".as_slice(),
                    b"video_stream_started",
                    b"video_stream_ended",
                ] {
                    fixture::<0xa0>(false, options, name);
                    fixture::<0xc0>(true, options, name);
                }
            }
        }
    }
}
