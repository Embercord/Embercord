//! Local-command Future ABI. Registration/submission hooks remain gated separately.
use std::{
    cell::Cell,
    ffi::c_void,
    mem::{align_of, size_of},
    sync::Mutex,
};
#[derive(Clone, Copy)]
pub struct CommandIdentity<'a> {
    pub name: &'a str,
    pub id: &'a str,
}
#[cfg(test)]
const LOCAL_COMMAND_ID: &str = "embercord:link-inspector";
#[cfg(test)]
const TEST_IDENTITY: CommandIdentity<'static> = CommandIdentity {
    name: "link-inspector",
    id: LOCAL_COMMAND_ID,
};
#[derive(Clone, Copy)]
struct DescriptorRoute {
    template: usize,
    local: usize,
    consumed: bool,
}
thread_local! {
    static DESCRIPTOR_ROUTE: Cell<Option<DescriptorRoute>> = const { Cell::new(None) };
}
struct DescriptorScope;
impl Drop for DescriptorScope {
    fn drop(&mut self) {
        DESCRIPTOR_ROUTE.with(|slot| slot.set(None));
    }
}
/// Prepare one synchronous native ID lookup using the existing native access check and template
/// lookup. A separately validated builder adapter may substitute exactly one descriptor while the
/// lookup runs. No native registration or callback is installed here.
///
/// Callers must still gate every execution path and normalize the produced local object's ID before
/// exposure. The returned boolean distinguishes a builder call from native permission rejection.
pub fn scoped_descriptor_lookup<T>(
    template: usize,
    local: usize,
    lookup: impl FnOnce() -> T,
) -> Result<(T, bool), String> {
    if template == 0 || local == 0 || template == local {
        return Err("distinct native descriptor pointers are required".into());
    }
    let available = DESCRIPTOR_ROUTE.with(|slot| {
        if slot.get().is_some() {
            false
        } else {
            slot.set(Some(DescriptorRoute {
                template,
                local,
                consumed: false,
            }));
            true
        }
    });
    if !available {
        return Err("native local descriptor lookup is already active on this thread".into());
    }
    let scope = DescriptorScope;
    let result = lookup();
    let consumed = DESCRIPTOR_ROUTE.with(|slot| slot.get().is_some_and(|route| route.consumed));
    drop(scope);
    Ok((result, consumed))
}
/// Return the pinned custom descriptor only for the one expected native builder call. Mark it
/// consumed before invoking native code so translation callbacks cannot redirect a nested builder.
pub fn take_local_descriptor(original: usize) -> Option<usize> {
    DESCRIPTOR_ROUTE.with(|slot| {
        let mut route = slot.get()?;
        if route.template != original || route.consumed {
            return None;
        }
        route.consumed = true;
        slot.set(Some(route));
        Some(route.local)
    })
}
pub type NativeDescriptorBuilder =
    unsafe extern "C" fn(*mut u8, usize, usize, usize, u32, u8) -> *mut u8;
/// The compact builder also receives the current Store, and may initialize
/// only the empty discriminant. It never accepts legacy flag arguments.
pub type CompactBuilder = unsafe extern "C" fn(*mut u8, usize, usize, usize, usize) -> *mut u8;

/// # Safety
/// Both pointers describe the same verified compact builder call. A successful
/// return initializes at least the first capacity word of the output.
pub unsafe fn compact_builder_present(output: *mut u8, result: *mut u8) -> Result<bool, String> {
    if output.is_null() || !(output as usize).is_multiple_of(8) || result != output {
        return Err("native compact builder returned unrelated storage".into());
    }
    CommandRecord::Compact.present(unsafe { output.cast::<usize>().read() })
}

/// Forward the native non-optional constructor, substituting only its one scoped descriptor.
/// This never fabricates a command enum or an optional None result.
/// # Safety
/// Original is the validated native six-argument constructor, output its unique native storage,
/// and all descriptor/translation pointers and flag bits belong to its live caller frame.
pub unsafe fn build_native_descriptor(
    original: NativeDescriptorBuilder,
    output: *mut u8,
    descriptor: usize,
    translation_data: usize,
    translation_vtable: usize,
    flags: u32,
    experiment: u8,
) -> *mut u8 {
    let descriptor = take_local_descriptor(descriptor).unwrap_or(descriptor);
    unsafe {
        original(
            output,
            descriptor,
            translation_data,
            translation_vtable,
            flags,
            experiment,
        )
    }
}

#[derive(Clone, Copy)]
pub struct QueryTailLayout {
    pub size: usize,
    pub pointer_offset: usize,
    pub length_offset: usize,
}
/// A command and its query are one ABI. Mixing a short command with
/// a long name result would copy or destroy unrelated bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandRecord {
    Original,
    Compact,
}

impl CommandRecord {
    pub fn from_query(query: QueryTailLayout, help_offset: usize) -> Result<Self, String> {
        let record = query.record()?;
        if record.bytes() != help_offset {
            return Err("native command help string offset changed".into());
        }
        Ok(record)
    }

    fn bytes(self) -> usize {
        match self {
            Self::Original => 0x238,
            Self::Compact => 0xa0,
        }
    }

    pub fn empty(self) -> usize {
        match self {
            Self::Original => 2,
            Self::Compact => usize::MAX,
        }
    }

    fn present(self, word: usize) -> Result<bool, String> {
        if word == self.empty() {
            return Ok(false);
        }
        // The compact layout starts with the owned ID string capacity.
        // In particular a capacity of two is a perfectly valid result.
        match self {
            Self::Original if matches!(word, 0 | 1) => Ok(true),
            Self::Compact if word <= isize::MAX as usize => Ok(true),
            _ => Err("native command result discriminator changed".into()),
        }
    }
}

impl QueryTailLayout {
    fn record(self) -> Result<CommandRecord, String> {
        match (self.size, self.pointer_offset, self.length_offset) {
            (0x268, 0x258, 0x260) => Ok(CommandRecord::Original),
            (0xd0, 0xc0, 0xc8) => Ok(CommandRecord::Compact),
            _ => Err("native command query result layout unavailable".into()),
        }
    }
}

/// Restore a successful native name-query result's borrowed argument tail to the original draft.
/// A temporary template lookup string must never escape through this result. This changes no owned
/// command/options storage and invokes no destructor.
/// # Safety
/// Output is the unique writable result from the validated native name query. Source is the exact
/// live native input borrow supplied to that query's caller and outlives every result consumer.
/// Matched bytes were validated against the local command name. Layout comes from the same image.
pub unsafe fn restore_query_tail(
    layout: QueryTailLayout,
    output: *mut u8,
    source: *const u8,
    length: usize,
    matched_bytes: usize,
) -> Result<bool, String> {
    let record = layout.record()?;
    if output.is_null() || !(output as usize).is_multiple_of(8) {
        return Err("native command query result unavailable".into());
    }
    if !record.present(readable_word(output as usize)?)? {
        return Ok(false);
    }
    if source.is_null() || length > 65536 || matched_bytes > length {
        return Err("native command query source bounds unavailable".into());
    }
    let bytes = phoenix_hook::x86::read_memory(source as usize, length)
        .filter(|bytes| bytes.len() == length)
        .ok_or("native command query source unreadable")?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "native command query source is not UTF-8")?;
    if !text.is_char_boundary(matched_bytes) {
        return Err("native command query tail splits a UTF-8 character".into());
    }
    let tail = (source as usize)
        .checked_add(matched_bytes)
        .ok_or("native command query tail pointer overflow")?;
    unsafe {
        output
            .add(layout.pointer_offset)
            .cast::<usize>()
            .write(tail);
        output
            .add(layout.length_offset)
            .cast::<usize>()
            .write(length - matched_bytes);
    }
    Ok(true)
}
#[repr(C, align(8))]
pub struct NativeValue {
    pub bytes: [u8; 0x48],
}
#[repr(C, align(8))]
pub struct NativePoll {
    pub bytes: [u8; 0x80],
}
#[derive(Clone, Copy)]
pub struct Host {
    pub allocate: unsafe extern "C" fn(usize, usize) -> *mut u8,
    pub drop_captured: unsafe extern "C" fn(*mut NativeValue),
    pub status_value: unsafe extern "C" fn(*mut NativeValue, *const u8) -> *mut NativeValue,
}
#[repr(C)]
pub struct FutureVtable {
    pub drop: unsafe extern "C" fn(*mut c_void),
    pub size: usize,
    pub align: usize,
    pub poll: unsafe extern "C" fn(*mut NativePoll, *mut c_void, *mut c_void) -> *mut NativePoll,
}
/// Native Rust returns this pair in RAX/RDX, not as a Windows C aggregate.
pub struct FutureObject {
    pub data: *mut c_void,
    pub vtable: &'static FutureVtable,
}
/// Raw Rust trait-object return registers, used only after validating the native factory ABI.
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct FactoryPair {
    pub data: usize,
    pub vtable: usize,
}

/// Call a native factory whose Rust pair result is returned in RAX/RDX.
/// A Windows C function returning a two-word struct would add an sret argument and corrupt inputs.
/// # Safety
/// Factory must be a validated native two-argument factory; it takes ownership of captured on
/// success according to that factory's contract. Context and captured must be live valid inputs.
#[cfg(all(target_arch = "x86_64", target_os = "windows"))]
pub unsafe fn call_factory(factory: usize, context: usize, captured: usize) -> FactoryPair {
    let data: usize;
    let vtable: usize;
    unsafe {
        std::arch::asm!(
            "sub rsp, 32",
            "call r11",
            "add rsp, 32",
            in("r11") factory,
            in("rcx") context,
            inlateout("rdx") captured => vtable,
            lateout("rax") data,
            clobber_abi("C"),
        );
    }
    FactoryPair { data, vtable }
}
#[repr(C)]
struct LocalFuture {
    captured: NativeValue,
    host: Host,
    action: Option<Box<dyn FnOnce() -> Result<(), String> + Send>>,
    outcome: Option<u8>,
}
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);
static VTABLE: FutureVtable = FutureVtable {
    drop: drop_future,
    size: size_of::<LocalFuture>(),
    align: align_of::<LocalFuture>(),
    poll,
};
/// Move captured host arguments into a host-allocated Future; construction runs no action.
/// Allocation failure leaves captured ownership unchanged.
/// # Safety
/// Host functions must be validated for Phoenix. Captured is one live owned 0x48-byte Value,
/// relinquished only on success. Native Box must use this vtable's size/alignment and matching host
/// allocator after calling drop. Calls must be serialized per Future.
pub unsafe fn create(
    host: Host,
    captured: *const NativeValue,
    action: impl FnOnce() -> Result<(), String> + Send + 'static,
) -> Result<FutureObject, String> {
    if captured.is_null() {
        return Err("native captured arguments unavailable".into());
    }
    let allocation =
        unsafe { (host.allocate)(size_of::<LocalFuture>(), align_of::<LocalFuture>()) };
    if allocation.is_null() {
        return Err("native local-command allocation failed".into());
    }
    let data = allocation.cast::<LocalFuture>();
    // SAFETY: aligned host allocation; captured Value moves bytewise without Rust allocation transfer.
    unsafe {
        std::ptr::copy_nonoverlapping(captured, &raw mut (*data).captured, 1);
        std::ptr::addr_of_mut!((*data).host).write(host);
        std::ptr::addr_of_mut!((*data).action).write(Some(Box::new(action)));
        std::ptr::addr_of_mut!((*data).outcome).write(None);
    }
    Ok(FutureObject {
        data: data.cast(),
        vtable: &VTABLE,
    })
}
unsafe extern "C" fn poll(
    out: *mut NativePoll,
    data: *mut c_void,
    _: *mut c_void,
) -> *mut NativePoll {
    if out.is_null() || data.is_null() {
        return out;
    }
    // SAFETY: native owner supplies its live LocalFuture and serializes polls.
    let future = unsafe { &mut *data.cast::<LocalFuture>() };
    let outcome = *future.outcome.get_or_insert_with(|| {
        let action = future.action.take();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            action.ok_or("local command action already consumed")?()
        })) {
            Ok(Ok(())) => {
                if let Ok(mut last) = LAST_ERROR.lock() {
                    *last = None;
                }
                1
            }
            result => {
                let reason = match result {
                    Ok(Err(reason)) => reason,
                    _ => "Local native command failed".into(),
                };
                if let Ok(mut last) = LAST_ERROR.lock() {
                    *last = Some(reason);
                }
                0
            }
        }
    });
    // Ready(Ok(native status Value)). Never calls original factory/parser/network/send delegates.
    unsafe {
        out.write(NativePoll { bytes: [0; 0x80] });
        out.cast::<u32>().write(u32::MAX);
        (future.host.status_value)(out.cast::<u8>().add(8).cast::<NativeValue>(), &outcome);
    }
    out
}
unsafe extern "C" fn drop_future(data: *mut c_void) {
    if data.is_null() {
        return;
    }
    // SAFETY: native Box calls drop once, then performs matching host deallocation.
    let future = unsafe { &mut *data.cast::<LocalFuture>() };
    unsafe { (future.host.drop_captured)(&raw mut future.captured) };
    // The opaque native Box owns the outer host allocation; the action's captures use this Rust
    // module's allocator and are destroyed here on cancellation as well as normal completion.
    future.action.take();
}
pub fn last_error() -> Option<String> {
    LAST_ERROR.lock().ok().and_then(|e| e.clone())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static ACTIONS: AtomicUsize = AtomicUsize::new(0);
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static FUTURE_TEST_LOCK: Mutex<()> = Mutex::new(());
    #[test]
    fn descriptor_lookup_scope_is_one_shot_reentrant_safe_and_unwind_cleaned() {
        assert_eq!(take_local_descriptor(1), None);
        assert_eq!(
            scoped_descriptor_lookup(1, 2, || {
                assert_eq!(take_local_descriptor(3), None);
                assert!(scoped_descriptor_lookup(1, 2, || unreachable!()).is_err());
                assert_eq!(take_local_descriptor(1), Some(2));
                assert_eq!(take_local_descriptor(1), None);
                42
            })
            .unwrap(),
            (42, true)
        );
        assert_eq!(take_local_descriptor(1), None);
        assert_eq!(scoped_descriptor_lookup(1, 2, || 7).unwrap(), (7, false));
        assert!(
            std::panic::catch_unwind(|| {
                let _ = scoped_descriptor_lookup(1, 2, || panic!("synthetic lookup interruption"));
            })
            .is_err()
        );
        assert_eq!(
            scoped_descriptor_lookup(1, 2, || take_local_descriptor(1)).unwrap(),
            (Some(2), true)
        );
        assert!(scoped_descriptor_lookup(0, 2, || ()).is_err());
        assert!(scoped_descriptor_lookup(1, 1, || ()).is_err());
    }
    #[test]
    fn descriptor_builder_bridge_preserves_six_argument_native_frame() {
        unsafe extern "C" fn builder(
            output: *mut u8,
            descriptor: usize,
            data: usize,
            vtable: usize,
            flags: u32,
            experiment: u8,
        ) -> *mut u8 {
            assert_eq!(data, 0x33445566778899aa);
            assert_eq!(vtable, 0x445566778899aabb);
            assert_eq!(flags, 0x55667788);
            assert_eq!(experiment, 1);
            unsafe { output.cast::<usize>().write(descriptor) };
            output
        }
        let output = std::cell::UnsafeCell::new([0usize; 0x238 / 8]);
        let pointer = output.get().cast::<u8>();
        let descriptor = || unsafe { pointer.cast::<usize>().read() };
        let run = |descriptor| unsafe {
            build_native_descriptor(
                builder,
                pointer,
                descriptor,
                0x33445566778899aa,
                0x445566778899aabb,
                0x55667788,
                1,
            )
        };
        assert_eq!(
            scoped_descriptor_lookup(0x1000, 0x2000, || {
                assert_eq!(run(0x3000), pointer);
                assert_eq!(descriptor(), 0x3000);
                assert_eq!(run(0x1000), pointer);
                assert_eq!(descriptor(), 0x2000);
                assert_eq!(run(0x1000), pointer);
                assert_eq!(descriptor(), 0x1000);
            })
            .unwrap(),
            ((), true)
        );
        assert_eq!(run(0x1000), pointer);
        assert_eq!(descriptor(), 0x1000);
    }
    #[test]
    fn parsed_query_tail_keeps_original_borrow_after_temporary_template_drops() {
        #[repr(C, align(8))]
        struct Output([u8; 0x268]);
        let layout = QueryTailLayout {
            size: 0x268,
            pointer_offset: 0x258,
            length_offset: 0x260,
        };
        let original = "link-inspector \u{2603}";
        let mut output = Output([0x5a; 0x268]);
        output.0[..8].copy_from_slice(&0usize.to_le_bytes());
        let before = output.0;
        let temporary = format!("me{}", &original[14..]);
        output.0[0x258..0x260].copy_from_slice(&(temporary.as_ptr() as usize + 2).to_le_bytes());
        output.0[0x260..0x268].copy_from_slice(&(temporary.len() - 2).to_le_bytes());
        assert!(
            unsafe {
                restore_query_tail(
                    layout,
                    output.0.as_mut_ptr(),
                    original.as_ptr(),
                    original.len(),
                    14,
                )
            }
            .unwrap()
        );
        drop(temporary);
        assert_eq!(&output.0[..0x258], &before[..0x258]);
        let pointer = usize::from_le_bytes(output.0[0x258..0x260].try_into().unwrap());
        let length = usize::from_le_bytes(output.0[0x260..0x268].try_into().unwrap());
        assert_eq!(pointer, original.as_ptr() as usize + 14);
        assert_eq!(
            phoenix_hook::x86::read_memory(pointer, length).unwrap(),
            original.as_bytes()[14..]
        );
        let before = output.0;
        assert!(
            unsafe {
                restore_query_tail(
                    layout,
                    output.0.as_mut_ptr(),
                    original.as_ptr(),
                    original.len(),
                    16,
                )
            }
            .is_err()
        );
        assert_eq!(output.0, before);
        output.0[..8].copy_from_slice(&2usize.to_le_bytes());
        let before = output.0;
        assert!(
            !unsafe { restore_query_tail(layout, output.0.as_mut_ptr(), std::ptr::null(), 0, 0) }
                .unwrap()
        );
        assert_eq!(output.0, before);
        output.0[..8].copy_from_slice(&0usize.to_le_bytes());
        assert!(
            unsafe {
                restore_query_tail(layout, output.0.as_mut_ptr(), original.as_ptr(), 65537, 0)
            }
            .is_err()
        );
        assert!(
            unsafe {
                restore_query_tail(
                    QueryTailLayout {
                        pointer_offset: 0x268,
                        ..layout
                    },
                    output.0.as_mut_ptr(),
                    original.as_ptr(),
                    original.len(),
                    14,
                )
            }
            .is_err()
        );
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    #[unsafe(naked)]
    unsafe extern "C" fn synthetic_factory(_: usize, _: usize) -> usize {
        std::arch::naked_asm!("mov rax, rcx", "ret");
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    unsafe extern "C" fn synthetic_bridge_c(
        out: *mut FactoryPair,
        context: usize,
        captured: usize,
    ) {
        unsafe {
            out.write(FactoryPair {
                data: context,
                vtable: captured,
            });
        }
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    #[unsafe(naked)]
    unsafe extern "C" fn synthetic_bridge(_: usize, _: usize) -> usize {
        // Entry RSP is 8 mod 16; reserve shadow space + output pair + alignment padding.
        std::arch::naked_asm!(
            "sub rsp, 0x48",
            "mov r8, rdx",
            "mov rdx, rcx",
            "lea rcx, [rsp + 0x20]",
            "call {}",
            "mov rax, [rsp + 0x20]",
            "mov rdx, [rsp + 0x28]",
            "add rsp, 0x48",
            "ret",
            sym synthetic_bridge_c,
        );
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    #[test]
    fn native_factory_pair_uses_register_return_without_c_sret() {
        assert_eq!(
            unsafe { call_factory(synthetic_factory as *const () as usize, 0x1234, 0x5678) },
            FactoryPair {
                data: 0x1234,
                vtable: 0x5678
            }
        );
        assert_eq!(
            unsafe { call_factory(synthetic_bridge as *const () as usize, 0x789a, 0xbcde) },
            FactoryPair {
                data: 0x789a,
                vtable: 0xbcde
            }
        );
    }
    unsafe extern "C" fn allocate(size: usize, align: usize) -> *mut u8 {
        unsafe { std::alloc::alloc(std::alloc::Layout::from_size_align(size, align).unwrap()) }
    }
    unsafe extern "C" fn fail_allocation(_: usize, _: usize) -> *mut u8 {
        std::ptr::null_mut()
    }
    unsafe extern "C" fn drop_capture(value: *mut NativeValue) {
        assert_eq!(unsafe { (*value).bytes[0] }, 0x42);
        DROPS.fetch_add(1, Ordering::SeqCst);
    }
    unsafe extern "C" fn convert(out: *mut NativeValue, outcome: *const u8) -> *mut NativeValue {
        unsafe {
            out.write(NativeValue { bytes: [0; 0x48] });
            (*out).bytes[0] = *outcome;
        }
        out
    }
    fn action() -> Result<(), String> {
        ACTIONS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn fail() -> Result<(), String> {
        Err("synthetic local failure".into())
    }
    unsafe fn destroy(future: FutureObject) {
        unsafe {
            (future.vtable.drop)(future.data);
            std::alloc::dealloc(
                future.data.cast(),
                std::alloc::Layout::from_size_align(future.vtable.size, future.vtable.align)
                    .unwrap(),
            );
        }
    }
    #[test]
    fn capture_ownership_and_consumption_without_send_delegate() {
        let _guard = FUTURE_TEST_LOCK.lock().unwrap();
        let host = Host {
            allocate,
            drop_captured: drop_capture,
            status_value: convert,
        };
        let mut capture = NativeValue { bytes: [0; 0x48] };
        capture.bytes[0] = 0x42;
        let future = unsafe { create(host, &capture, action) }.unwrap();
        assert_eq!(ACTIONS.load(Ordering::SeqCst), 0);
        assert_eq!(DROPS.load(Ordering::SeqCst), 0);
        for _ in 0..2 {
            let mut out = NativePoll {
                bytes: [0xcc; 0x80],
            };
            unsafe { (future.vtable.poll)(&raw mut out, future.data, std::ptr::null_mut()) };
            assert_eq!(&out.bytes[..4], &u32::MAX.to_le_bytes());
            assert_eq!(out.bytes[8], 1);
        }
        assert_eq!(ACTIONS.load(Ordering::SeqCst), 1);
        unsafe { destroy(future) };
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        let failed = Host {
            allocate: fail_allocation,
            ..host
        };
        assert!(unsafe { create(failed, &capture, action) }.is_err());
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        let future = unsafe { create(host, &capture, fail) }.unwrap();
        let mut out = NativePoll { bytes: [0; 0x80] };
        unsafe { (future.vtable.poll)(&raw mut out, future.data, std::ptr::null_mut()) };
        assert_eq!(out.bytes[8], 0);
        assert_eq!(last_error().as_deref(), Some("synthetic local failure"));
        unsafe { destroy(future) };
        assert_eq!(DROPS.load(Ordering::SeqCst), 2);
    }
    #[test]
    fn owned_handler_context_is_dropped_once_on_completion_cancellation_and_allocation_failure() {
        let _test_guard = FUTURE_TEST_LOCK.lock().unwrap();
        use std::sync::Arc;
        struct Guard(Arc<AtomicUsize>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        unsafe extern "C" fn no_capture_drop(_: *mut NativeValue) {}
        let host = Host {
            allocate,
            drop_captured: no_capture_drop,
            status_value: convert,
        };
        let capture = NativeValue { bytes: [0; 0x48] };
        let drops = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let handler = || {
            let guard = Guard(drops.clone());
            let calls = calls.clone();
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                drop(guard);
                Ok(())
            }
        };
        let cancelled = unsafe { create(host, &capture, handler()) }.unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        unsafe { destroy(cancelled) };
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let complete = unsafe { create(host, &capture, handler()) }.unwrap();
        let mut output = NativePoll { bytes: [0; 0x80] };
        for _ in 0..2 {
            unsafe { (complete.vtable.poll)(&raw mut output, complete.data, std::ptr::null_mut()) };
        }
        unsafe { destroy(complete) };
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            unsafe {
                create(
                    Host {
                        allocate: fail_allocation,
                        ..host
                    },
                    &capture,
                    handler(),
                )
            }
            .is_err()
        );
        assert_eq!(drops.load(Ordering::SeqCst), 3);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

/// Read-only lookup ABI, derived from the native captured-argument Value map accessor.
pub type InputLookup =
    unsafe extern "C" fn(*const NativeValue, *const u8, usize) -> *const NativeValue;
/// Read a bounded UTF-8 input from a captured argument map, without taking ownership.
/// # Safety
/// Lookup must be validated native code; captured must address a live native argument Value.
pub unsafe fn input_text(
    captured: *const NativeValue,
    lookup: InputLookup,
) -> Result<Option<String>, String> {
    if captured.is_null() {
        return Ok(None);
    }
    let value = unsafe { lookup(captured, b"input".as_ptr(), 5) };
    if value.is_null() {
        return Ok(None);
    }
    let Some(header) = phoenix_hook::x86::read_memory(value as usize, 32) else {
        return Err("native input Value is unreadable".into());
    };
    if header.len() != 32 {
        return Err("native input Value is truncated".into());
    }
    let word = |offset| u64::from_le_bytes(header[offset..offset + 8].try_into().unwrap());
    if word(0) != 0x8000_0000_0000_0003 {
        return Ok(None);
    }
    let capacity = word(8) as usize;
    let pointer = word(16) as usize;
    let length = word(24) as usize;
    if length > 65536 || capacity < length || pointer == 0 {
        return Err("native command input exceeds validated bounds".into());
    }
    if length == 0 {
        return Ok(Some(String::new()));
    }
    let bytes = phoenix_hook::x86::read_memory(pointer, length)
        .filter(|b| b.len() == length)
        .ok_or("native command text is unreadable")?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "native command text is not UTF-8".into())
}
#[derive(Debug, PartialEq, Eq)]
pub enum InputPlan {
    ExecuteLocal,
}
/// Native factories may receive an already-stripped command or a slash-prefixed legacy input.
/// Only the exact local name is reserved; similar names/ordinary messages are left to Phoenix.
pub fn plan_for(input: &str, enabled: bool, command: &str) -> Option<InputPlan> {
    if !enabled {
        return None;
    }
    let input = input.trim();
    let input = input.strip_prefix('/').unwrap_or(input);
    if command.is_empty()
        || input.len() < command.len()
        || !input.is_char_boundary(command.len())
        || !input[..command.len()].eq_ignore_ascii_case(command)
    {
        return None;
    }
    let args = &input[command.len()..];
    if !args.is_empty() && !args.starts_with(char::is_whitespace) {
        return None;
    }
    // Native empty-option parsing succeeds with an empty argument vector regardless of trailing
    // text. The source zero-parameter handler ignores that text; never send or interpret it.
    Some(InputPlan::ExecuteLocal)
}

/// The composer receives ordinary message text; only slash-prefixed input is local syntax.
/// Unlike run_builtin arguments, a bare command name must remain an ordinary message here.
pub fn composer_plan_for(input: &str, enabled: bool, command: &str) -> Option<InputPlan> {
    let input = input.trim_start();
    input
        .starts_with('/')
        .then(|| plan_for(input, enabled, command))
        .flatten()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Submission {
    Native,
    /// Native pending richtext edits were applied; the native submit action defers this Enter too.
    Deferred,
    Local(Result<(), String>),
}

/// Preserve the native pending-edit barrier before consuming a recognized local draft. The
/// callback must perform the validated native apply/notification sequence, and returns true when
/// native submission itself would stop at that barrier. Ordinary drafts never invoke it here.
pub fn consume_composer_with_pending_for(
    input: &str,
    enabled: bool,
    command: &str,
    pending: impl FnOnce() -> Result<bool, String>,
    open: impl FnOnce() -> Result<(), String>,
    clear: impl FnOnce() -> Result<(), String>,
) -> Submission {
    if composer_plan_for(input, enabled, command).is_none() {
        return Submission::Native;
    }
    match pending() {
        Ok(true) => Submission::Deferred,
        Ok(false) => consume_composer_for(input, enabled, command, open, clear),
        Err(reason) => Submission::Local(Err(reason)),
    }
}

/// A recognized local command is consumed on every outcome, including invalid arguments or an
/// unavailable UI queue. Only unrecognized/disabled commands may enter the native submit delegate.
/// Queue local UI work first; clear the native draft only after the queue accepted that work.
pub fn consume_composer_for(
    input: &str,
    enabled: bool,
    command: &str,
    open: impl FnOnce() -> Result<(), String>,
    clear: impl FnOnce() -> Result<(), String>,
) -> Submission {
    match composer_plan_for(input, enabled, command) {
        None => Submission::Native,
        Some(InputPlan::ExecuteLocal) => Submission::Local(open().and_then(|()| clear())),
    }
}
// Compatibility fixtures exercise one source command without hardcoding it into the adapter.
#[cfg(test)]
fn plan(input: &str, enabled: bool) -> Option<InputPlan> {
    plan_for(input, enabled, TEST_IDENTITY.name)
}
#[cfg(test)]
fn composer_plan(input: &str, enabled: bool) -> Option<InputPlan> {
    composer_plan_for(input, enabled, TEST_IDENTITY.name)
}
#[cfg(test)]
fn consume_composer(
    input: &str,
    enabled: bool,
    open: impl FnOnce() -> Result<(), String>,
    clear: impl FnOnce() -> Result<(), String>,
) -> Submission {
    consume_composer_for(input, enabled, TEST_IDENTITY.name, open, clear)
}
#[cfg(test)]
fn consume_composer_with_pending(
    input: &str,
    enabled: bool,
    pending: impl FnOnce() -> Result<bool, String>,
    open: impl FnOnce() -> Result<(), String>,
    clear: impl FnOnce() -> Result<(), String>,
) -> Submission {
    consume_composer_with_pending_for(input, enabled, TEST_IDENTITY.name, pending, open, clear)
}

#[derive(Clone, Copy)]
pub struct ComposerInput {
    pub entity_offset: usize,
    pub text_pointer_offset: usize,
    pub text_length_offset: usize,
    pub entity_read: unsafe extern "C" fn(*const u8, *mut c_void) -> *const u8,
}

fn readable_word(address: usize) -> Result<usize, String> {
    let bytes = phoenix_hook::x86::read_memory(address, size_of::<usize>())
        .filter(|b| b.len() == size_of::<usize>())
        .ok_or("native composer field is unreadable")?;
    Ok(usize::from_le_bytes(bytes.try_into().unwrap()))
}

/// Copy the current composer UTF-8 string on the UI thread. Nothing is retained from the model.
/// # Safety
/// This must run synchronously within the validated submit callback, with its original self and
/// Context. The typed entity reader and offsets must come from the validated installed image.
/// The host callback may panic for a stale/wrong-type entity, so arbitrary pointers are forbidden.
pub unsafe fn composer_text(
    source: ComposerInput,
    composer: *const u8,
    context: *const c_void,
) -> Result<String, String> {
    if composer.is_null() || context.is_null() {
        return Err("native composer context unavailable".into());
    }
    let app = readable_word(context as usize)?;
    if app == 0 {
        return Err("native composer App unavailable".into());
    }
    let entity = (composer as usize)
        .checked_add(source.entity_offset)
        .ok_or("native composer entity overflow")?;
    // Confirm readable handle bytes before invoking the native typed lookup.
    readable_word(entity)?;
    let model = unsafe { (source.entity_read)(entity as *const u8, app as *mut c_void) } as usize;
    if model == 0 {
        return Err("native composer model unavailable".into());
    }
    let pointer = readable_word(
        model
            .checked_add(source.text_pointer_offset)
            .ok_or("native composer pointer overflow")?,
    )?;
    let length = readable_word(
        model
            .checked_add(source.text_length_offset)
            .ok_or("native composer length overflow")?,
    )?;
    if length > 65536 || (length != 0 && pointer == 0) {
        return Err("native composer text exceeds validated bounds".into());
    }
    if length == 0 {
        return Ok(String::new());
    }
    let bytes = phoenix_hook::x86::read_memory(pointer, length)
        .filter(|b| b.len() == length)
        .ok_or("native composer text is unreadable")?;
    String::from_utf8(bytes).map_err(|_| "native composer text is not UTF-8".into())
}

pub type PendingGetter = unsafe extern "C" fn(
    *mut std::mem::MaybeUninit<usize>,
    *mut c_void,
) -> *mut std::mem::MaybeUninit<usize>;

/// A missing current provider initializes only slot zero. Never follow a
/// pointer from a replacement table or read any inactive tail words.
unsafe fn pending_provider_matches(get: PendingGetter, app: *mut c_void, expected: usize) -> bool {
    let mut slots = [std::mem::MaybeUninit::uninit(); 20];
    let out = slots.as_mut_ptr();
    let result = unsafe { get(out, app) };
    result == out && expected != 0 && unsafe { slots[0].assume_init() } == expected
}
/// Borrowed native UI callbacks. Construct only from one fully validated command surface set.
#[derive(Clone, Copy)]
pub struct ComposerHost<'a> {
    pub identity: CommandIdentity<'a>,
    pub selection: SelectionLayout,
    pub input: ComposerInput,
    pub pending_edits: unsafe extern "C" fn(*const u8, usize, *mut c_void) -> bool,
    pub pending_notify: unsafe extern "C" fn(*mut u8, *mut c_void),
    pub pending_notify_getter: Option<PendingGetter>,
    pub context_notify: unsafe extern "C" fn(*mut c_void),
    pub clear: unsafe extern "C" fn(*mut u8, usize, *mut c_void),
}
#[derive(Clone, Copy)]
pub struct SelectionLayout {
    pub mode_offset: usize,
    pub count_offset: usize,
    pub confirm_offset: usize,
}
/// Match the native common-submit selection barrier before any local action or draft clearing.
/// # Safety
/// Composer is the original native callback's live borrowed object; layout is validated for it.
pub unsafe fn native_selection_pending(
    layout: SelectionLayout,
    composer: *const u8,
) -> Result<bool, String> {
    if composer.is_null()
        || [
            layout.mode_offset,
            layout.count_offset,
            layout.confirm_offset,
        ]
        .iter()
        .any(|offset| *offset > 0x10000)
    {
        return Err("native command selection layout unavailable".into());
    }
    let read = |offset: usize, length| {
        phoenix_hook::x86::read_memory(
            (composer as usize)
                .checked_add(offset)
                .ok_or("native selection pointer overflow")?,
            length,
        )
        .filter(|bytes| bytes.len() == length)
        .ok_or_else(|| String::from("native command selection state unreadable"))
    };
    if u32::from_le_bytes(read(layout.mode_offset, 4)?.try_into().unwrap()) == 2 {
        return Ok(false);
    }
    if usize::from_le_bytes(read(layout.count_offset, 8)?.try_into().unwrap()) == 0 {
        return Ok(false);
    }
    Ok(read(layout.confirm_offset, 1)?[0] != 0)
}

/// Prepare the native submit adapter without installing it. A local action cannot delegate to a
/// message send, and queued richtext edits retain native notify/defer ordering. The clear callback
/// must be separately verified for every affected composer mode before activating this adapter.
/// # Safety
/// All pointers and callbacks are borrowed from the same validated UI-thread composer invocation.
/// They remain live for this synchronous call. Native callbacks must not unwind into Embercord.
/// An outer Err means the callback frame could not be read; it is not a send-authorization result.
pub unsafe fn consume_native_composer(
    host: ComposerHost<'_>,
    composer: *mut u8,
    window: usize,
    context: *mut c_void,
    enabled: bool,
    open: impl FnOnce() -> Result<(), String>,
) -> Result<Submission, String> {
    let input = unsafe { composer_text(host.input, composer, context) }?;
    unsafe { consume_native_composer_input(host, &input, composer, window, context, enabled, open) }
}
/// Same synchronous native composer contract as consume_native_composer, using an already-owned
/// snapshot from that invocation so provider selection and consumption cannot read different text.
/// # Safety
/// Host, composer, Window and Context must be the same validated, live callback invocation that
/// supplied input. No native borrow or reference may escape the synchronous open callback.
pub unsafe fn consume_native_composer_input(
    host: ComposerHost<'_>,
    input: &str,
    composer: *mut u8,
    window: usize,
    context: *mut c_void,
    enabled: bool,
    open: impl FnOnce() -> Result<(), String>,
) -> Result<Submission, String> {
    if composer_plan_for(&input, enabled, host.identity.name).is_some()
        && unsafe { native_selection_pending(host.selection, composer) }?
    {
        return Ok(Submission::Native);
    }
    Ok(consume_composer_with_pending_for(
        &input,
        enabled,
        host.identity.name,
        || {
            let entity = (composer as usize)
                .checked_add(host.input.entity_offset)
                .ok_or("native pending composer entity overflow")?;
            let app = readable_word(context as usize)?;
            if app == 0 {
                return Err("native pending composer App unavailable".into());
            }
            let applied =
                unsafe { (host.pending_edits)(entity as *const u8, window, app as *mut c_void) };
            if applied {
                unsafe {
                    if host.pending_notify_getter.is_none_or(|get| {
                        pending_provider_matches(
                            get,
                            app as *mut c_void,
                            host.pending_notify as usize,
                        )
                    }) {
                        (host.pending_notify)(composer, context);
                    }
                    (host.context_notify)(context);
                }
            }
            Ok(applied)
        },
        open,
        || {
            unsafe { (host.clear)(composer, window, context) };
            Ok(())
        },
    ))
}

#[cfg(test)]
mod composer_tests {
    use super::*;
    #[test]
    fn only_a_matching_pending_provider_can_run() {
        use std::mem::MaybeUninit;
        unsafe extern "C" fn get(
            out: *mut MaybeUninit<usize>,
            app: *mut c_void,
        ) -> *mut MaybeUninit<usize> {
            unsafe { (*out).write(app.cast::<usize>().read()) };
            out
        }
        let mut slot = 0usize;
        let app = std::ptr::from_mut(&mut slot).cast::<c_void>();
        unsafe {
            assert!(!pending_provider_matches(get, app, 0x1000));
            app.cast::<usize>().write(0x2000);
            assert!(!pending_provider_matches(get, app, 0x1000));
            app.cast::<usize>().write(0x1000);
            assert!(pending_provider_matches(get, app, 0x1000));
        }
    }
    unsafe extern "C" fn model(entity: *const u8, app: *mut c_void) -> *const u8 {
        assert_eq!(unsafe { entity.cast::<usize>().read() }, 0x1234);
        app.cast()
    }
    #[test]
    fn native_submit_adapter_preserves_borrowed_arguments_and_callback_order() {
        struct Record {
            calls: Vec<&'static str>,
            pending: bool,
        }
        #[repr(C)]
        struct Context {
            app: *mut usize,
            record: *mut Record,
        }
        unsafe extern "C" fn pending(entity: *const u8, window: usize, app: *mut c_void) -> bool {
            assert_eq!(unsafe { entity.cast::<usize>().read() }, 0x1234);
            assert_eq!(unsafe { app.cast::<usize>().add(2).read() }, 15);
            let record = unsafe { &mut *(window as *mut Record) };
            record.calls.push("pending");
            record.pending
        }
        unsafe extern "C" fn notify(_: *mut u8, context: *mut c_void) {
            unsafe { (*(*context.cast::<Context>()).record).calls.push("notify") };
        }
        unsafe extern "C" fn redraw(context: *mut c_void) {
            unsafe { (*(*context.cast::<Context>()).record).calls.push("redraw") };
        }
        unsafe extern "C" fn clear(_: *mut u8, window: usize, context: *mut c_void) {
            let context = unsafe { &mut *context.cast::<Context>() };
            assert_eq!(window, context.record as usize);
            unsafe {
                (*context.record).calls.push("clear");
                context.app.add(2).write(0);
            }
        }
        let mut composer = [0usize, 0, 0x1234];
        let mut model_words = [0usize, b"/link-inspector".as_ptr() as usize, 15];
        let mut record = Record {
            calls: Vec::new(),
            pending: false,
        };
        let record_ptr = &raw mut record;
        let mut context = Context {
            app: model_words.as_mut_ptr(),
            record: record_ptr,
        };
        let host = ComposerHost {
            selection: SelectionLayout {
                mode_offset: 0,
                count_offset: 8,
                confirm_offset: 4,
            },
            identity: TEST_IDENTITY,
            input: ComposerInput {
                entity_offset: 16,
                text_pointer_offset: 8,
                text_length_offset: 16,
                entity_read: model,
            },
            pending_edits: pending,
            pending_notify: notify,
            pending_notify_getter: None,
            context_notify: redraw,
            clear,
        };
        let composer_pointer = composer.as_mut_ptr();
        let mut submit = |open| unsafe {
            consume_native_composer(
                host,
                composer_pointer.cast(),
                record_ptr as usize,
                (&raw mut context).cast(),
                true,
                open,
            )
        };
        let open: fn() -> Result<(), String> = || Ok(());
        unsafe {
            composer_pointer.write(1usize << 32);
            composer_pointer.add(1).write(1);
        }
        assert_eq!(submit(open).unwrap(), Submission::Native);
        assert!(record.calls.is_empty());
        assert_eq!(model_words[2], 15);
        unsafe {
            composer_pointer.write(0);
            composer_pointer.add(1).write(0);
        }
        assert_eq!(submit(open).unwrap(), Submission::Local(Ok(())));
        assert_eq!(record.calls, ["pending", "clear"]);
        assert_eq!(model_words[2], 0);
        model_words[2] = 15;
        record.calls.clear();
        record.pending = true;
        assert_eq!(submit(open).unwrap(), Submission::Deferred);
        assert_eq!(record.calls, ["pending", "notify", "redraw"]);
        assert_eq!(model_words[2], 15);
        record.calls.clear();
        record.pending = false;
        let fail: fn() -> Result<(), String> = || Err("UI unavailable".into());
        assert_eq!(
            submit(fail).unwrap(),
            Submission::Local(Err("UI unavailable".into()))
        );
        assert_eq!(record.calls, ["pending"]);
        assert_eq!(model_words[2], 15);
        // Missing official clear readiness is checked in open, after the native pending barrier.
        record.calls.clear();
        record.pending = true;
        let probes = std::cell::Cell::new(0);
        let unavailable = || {
            probes.set(probes.get() + 1);
            Err("clear unavailable".into())
        };
        let unavailable_submit = || unsafe {
            consume_native_composer(
                host,
                composer_pointer.cast(),
                record_ptr as usize,
                (&raw mut context).cast(),
                true,
                unavailable,
            )
        };
        let mut unavailable_submit = unavailable_submit;
        assert_eq!(unavailable_submit().unwrap(), Submission::Deferred);
        assert_eq!(probes.get(), 0);
        assert_eq!(record.calls, ["pending", "notify", "redraw"]);
        record.calls.clear();
        record.pending = false;
        assert_eq!(
            unavailable_submit().unwrap(),
            Submission::Local(Err("clear unavailable".into()))
        );
        assert_eq!(probes.get(), 1);
        assert_eq!(record.calls, ["pending"]);
        assert_eq!(model_words[2], 15);
    }
    #[test]
    fn recognized_commands_cannot_fall_back_after_local_failure() {
        use std::cell::RefCell;
        let calls = RefCell::new(Vec::new());
        let open = || {
            calls.borrow_mut().push("open");
            Ok(())
        };
        let clear = || {
            calls.borrow_mut().push("clear");
            Ok(())
        };
        assert_eq!(
            consume_composer("/link-inspector", true, open, clear),
            Submission::Local(Ok(()))
        );
        assert_eq!(*calls.borrow(), ["open", "clear"]);
        calls.borrow_mut().clear();
        assert_eq!(
            consume_composer("/link-inspector", true, || Err("unavailable".into()), clear),
            Submission::Local(Err("unavailable".into()))
        );
        assert!(calls.borrow().is_empty());
        assert_eq!(
            consume_composer("/link-inspector extra", true, open, clear),
            Submission::Local(Ok(()))
        );
        assert_eq!(*calls.borrow(), ["open", "clear"]);
        calls.borrow_mut().clear();
        assert_eq!(
            consume_composer("link-inspector", true, open, clear),
            Submission::Native
        );
        assert_eq!(
            consume_composer("/link-inspector", false, open, clear),
            Submission::Native
        );
        assert_eq!(
            consume_composer("/shrug", true, open, clear),
            Submission::Native
        );
        assert!(calls.borrow().is_empty());
    }
    #[test]
    fn empty_option_command_ignores_unused_tail_and_consumes_all_outcomes() {
        use std::cell::Cell;
        for input in [
            "/link-inspector trailing text",
            "/LINK-INSPECTOR value:false",
            " /link-inspector \u{2603}\nmore",
        ] {
            let opens = Cell::new(0);
            let clears = Cell::new(0);
            assert_eq!(
                consume_composer(
                    input,
                    true,
                    || {
                        opens.set(opens.get() + 1);
                        Ok(())
                    },
                    || {
                        clears.set(clears.get() + 1);
                        Ok(())
                    }
                ),
                Submission::Local(Ok(()))
            );
            assert_eq!((opens.get(), clears.get()), (1, 1));
            assert_eq!(
                consume_composer(
                    input,
                    true,
                    || Err("synthetic unavailable UI".into()),
                    || panic!("failed queue must preserve draft")
                ),
                Submission::Local(Err("synthetic unavailable UI".into()))
            );
        }
        assert_eq!(composer_plan("/link-inspector-extra trailing", true), None);
    }
    #[test]
    fn native_pending_edit_barrier_precedes_local_actions_and_never_sends() {
        assert_eq!(
            consume_composer_with_pending(
                "/link-inspector",
                true,
                || Ok(true),
                || panic!("pending input must not open yet"),
                || panic!("pending input must not clear"),
            ),
            Submission::Deferred,
        );
        assert_eq!(
            consume_composer_with_pending(
                "/link-inspector",
                true,
                || Err("native pending input unavailable".into()),
                || panic!("failed input must not open"),
                || panic!("failed input must not clear"),
            ),
            Submission::Local(Err("native pending input unavailable".into())),
        );
        assert_eq!(
            consume_composer_with_pending(
                "ordinary input",
                true,
                || panic!("ordinary input retains its native pending-edit processing"),
                || panic!("ordinary input retains native submission"),
                || panic!("ordinary input retains native draft clearing"),
            ),
            Submission::Native,
        );
        assert_eq!(
            consume_composer_with_pending(
                "/link-inspector",
                true,
                || Ok(false),
                || Ok(()),
                || Ok(()),
            ),
            Submission::Local(Ok(())),
        );
    }
    #[test]
    fn typed_composer_reads_are_bounded_and_require_explicit_slash() {
        let source = ComposerInput {
            entity_offset: 16,
            text_pointer_offset: 8,
            text_length_offset: 16,
            entity_read: model,
        };
        let composer = [0usize, 0, 0x1234];
        let mut backing = [0usize, b"/link-inspector".as_ptr() as usize, 15];
        let context = [backing.as_mut_ptr() as usize];
        let read =
            || unsafe { composer_text(source, composer.as_ptr().cast(), context.as_ptr().cast()) };
        assert_eq!(read().unwrap(), "/link-inspector");
        assert_eq!(
            composer_plan(&read().unwrap(), true),
            Some(InputPlan::ExecuteLocal)
        );
        assert_eq!(composer_plan("link-inspector", true), None);
        assert_eq!(composer_plan("hello /link-inspector", true), None);
        assert_eq!(composer_plan("/link-inspectorr", true), None);
        assert_eq!(
            composer_plan("/LINK-INSPECTOR", true),
            Some(InputPlan::ExecuteLocal)
        );
        assert_eq!(composer_plan("/link-inspector", false), None);
        assert_eq!(
            composer_plan(" /link-inspector extra", true),
            Some(InputPlan::ExecuteLocal)
        );
        backing[2] = 65537;
        assert!(read().is_err());
        backing[2] = 15;
        backing[1] = 0;
        assert!(read().is_err());
        backing[2] = 0;
        assert_eq!(backing[2], 0);
        assert_eq!(read().unwrap(), "");
        assert!(
            unsafe { composer_text(source, std::ptr::null(), context.as_ptr().cast()) }.is_err()
        );
    }
}
/// Prepare a local Future only for recognized input. Unknown native commands retain their route.
/// # Safety
/// Same ownership contract as create; lookup additionally follows input_text's validated ABI.
pub unsafe fn prepare(
    host: Host,
    captured: *const NativeValue,
    lookup: InputLookup,
    enabled: bool,
    command: &str,
    action: impl FnOnce() -> Result<(), String> + Send + 'static,
) -> Result<Option<FutureObject>, String> {
    let Some(text) = (unsafe { input_text(captured, lookup) })? else {
        return Ok(None);
    };
    let Some(_) = plan_for(&text, enabled, command) else {
        return Ok(None);
    };
    unsafe { create(host, captured, action) }.map(Some)
}
#[cfg(test)]
mod input_tests {
    use super::*;
    unsafe extern "C" fn lookup(
        value: *const NativeValue,
        key: *const u8,
        len: usize,
    ) -> *const NativeValue {
        assert_eq!(unsafe { std::slice::from_raw_parts(key, len) }, b"input");
        value
    }
    fn value(bytes: &[u8]) -> NativeValue {
        let mut value = NativeValue { bytes: [0; 0x48] };
        for (offset, word) in [
            (0, 0x8000_0000_0000_0003),
            (8, bytes.len() as u64),
            (16, bytes.as_ptr() as u64),
            (24, bytes.len() as u64),
        ] {
            value.bytes[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
        }
        value
    }
    #[test]
    fn typed_lookup_and_local_command_routing_are_bounded() {
        let text = b"/link-inspector";
        let mut capture = value(text);
        assert_eq!(
            unsafe { input_text(&capture, lookup) }.unwrap().as_deref(),
            Some("/link-inspector")
        );
        assert_eq!(plan("/link-inspector", true), Some(InputPlan::ExecuteLocal));
        assert_eq!(plan("link-inspector ", true), Some(InputPlan::ExecuteLocal));
        assert_eq!(
            plan("/link-inspector extra", true),
            Some(InputPlan::ExecuteLocal)
        );
        assert_eq!(plan("/link-inspector-extra", true), None);
        assert_eq!(plan("/link-inspector", false), None);
        assert_eq!(plan("ordinary link-inspector text", true), None);
        capture.bytes[24..32].copy_from_slice(&65537u64.to_le_bytes());
        assert!(unsafe { input_text(&capture, lookup) }.is_err());
        let invalid = value(&[255]);
        assert!(unsafe { input_text(&invalid, lookup) }.is_err());
    }
}
/// Native builtin descriptors borrow strings/options for the full process lifetime.
#[repr(C, align(8))]
#[derive(Clone)]
pub struct NativeDescriptor {
    pub bytes: [u8; 0x58],
}
pub struct DescriptorTable {
    records: Box<[NativeDescriptor]>,
    _strings: Vec<Box<str>>,
    local: Vec<LocalDescriptor>,
}
struct LocalDescriptor {
    index: usize,
    name: Box<str>,
    id: Box<str>,
}
pub struct NativeDefinition<'a> {
    pub identity: CommandIdentity<'a>,
    pub description: &'a str,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NativeEnumeration<const WORDS: usize = 8> {
    pub words: [usize; WORDS],
}
pub type NativeCollector<const WORDS: usize = 8> =
    unsafe extern "C" fn(*mut usize, *mut NativeEnumeration<WORDS>) -> *mut usize;
pub type NativeAppender<const WORDS: usize = 8> =
    unsafe extern "C" fn(*mut usize, *mut NativeEnumeration<WORDS>);
/// Collect stock commands once, then append only enabled contiguous local slices. All slices
/// borrow the same process-pinned table: command kind fields are never copied or moved when
/// preferences change. The native fold owns allocation, filtering, construction and Vec growth.
/// # Safety
/// The collector/appender pair and exactly WORDS initialized iterator words must be validated
/// from the same image. Shared runtime dispatch admits only the proved eight-, nine- or ten-word profiles.
/// The appender consumes its private iterator synchronously and appends to the collector's native
/// Vec. Output and borrowed access/translation contexts have the original collector's lifetime.
pub unsafe fn collect_filtered_descriptors<const WORDS: usize>(
    original: NativeCollector<WORDS>,
    append: NativeAppender<WORDS>,
    output: *mut usize,
    iterator: *mut NativeEnumeration<WORDS>,
    expected: (usize, usize),
    table: &DescriptorTable,
    enabled: &[bool],
) -> *mut usize {
    if enabled.len() != table.local.len() || !enabled.iter().any(|value| *value) {
        return unsafe { original(output, iterator) };
    }
    let source = unsafe { iterator.read() };
    if (source.words[0], source.words[1]) != expected {
        return unsafe { original(output, iterator) };
    }
    let mut stock = source;
    stock.words[0] = table.range().0;
    stock.words[1] = table.descriptor_at(table.local[0].index);
    let result = unsafe { original(output, &raw mut stock) };
    if result != output {
        return result;
    }
    let mut cursor = 0;
    while cursor < enabled.len() {
        if !enabled[cursor] {
            cursor += 1;
            continue;
        }
        let first = cursor;
        while cursor < enabled.len() && enabled[cursor] {
            cursor += 1;
        }
        let mut local = source;
        local.words[0] = table.descriptor_at(table.local[first].index);
        local.words[1] = table.descriptor_at(table.local[cursor - 1].index + 1);
        unsafe { append(output, &raw mut local) };
    }
    result
}
/// Prepare the native collection adapter, preserving every access/filter/translation context word.
/// The collector consumes its iterator synchronously and may mutate the private copy's cursor.
/// Only the exact validated source slice is overlaid, after both gates are ready.
/// # Safety
/// Original is the validated native collector. Output is its unique three-word Vec storage and
/// iterator is the original caller's consumed WORDS-word stack environment. The table and all of
/// its borrowed backing data remain pinned for process lifetime once native code can see them.
pub unsafe fn collect_local_descriptors<const WORDS: usize>(
    original: NativeCollector<WORDS>,
    output: *mut usize,
    iterator: *mut NativeEnumeration<WORDS>,
    expected: (usize, usize),
    table: &DescriptorTable,
    interception_ready: bool,
    enabled: bool,
) -> *mut usize {
    if interception_ready && enabled {
        let mut local = unsafe { iterator.read() };
        if (local.words[0], local.words[1]) == expected {
            let (begin, end) = table.range();
            local.words[0] = begin;
            local.words[1] = end;
            return unsafe { original(output, &raw mut local) };
        }
    }
    unsafe { original(output, iterator) }
}
/// Owned native String storage. Only Phoenix constructors/destructors may manage these words.
#[repr(C, align(8))]
pub struct NativeString {
    words: [usize; 3],
}
impl NativeString {
    /// # Safety
    /// The caller has proved a live initialized host String and holds its
    /// storage immutably for the borrow. No native calls may cross this borrow.
    pub(crate) unsafe fn text(&self) -> Option<&str> {
        let [capacity, pointer, length] = self.words;
        if length == 0 {
            return Some("");
        }
        if length > capacity || length > 65536 || capacity > isize::MAX as usize || pointer == 0 {
            return None;
        }
        pointer.checked_add(length)?;
        // SAFETY: the owner and its initialized extent are guaranteed by the caller.
        std::str::from_utf8(unsafe { std::slice::from_raw_parts(pointer as *const u8, length) })
            .ok()
    }

    /// # Safety
    /// The destination is exclusively owned by the UI operation and the clone
    /// and destructor are the matching native pair for this build.
    pub(crate) unsafe fn assign(
        &mut self,
        clone: CloneString,
        release: unsafe extern "C" fn(*mut NativeString),
        text: &str,
    ) {
        let mut next = std::mem::MaybeUninit::<NativeString>::uninit();
        // SAFETY: the host synchronously clones this borrowed UTF-8 into a fresh
        // native allocation. Transfer it before releasing the previous owner.
        unsafe {
            clone_borrowed_string(clone, next.as_mut_ptr(), text.as_ptr(), text.len());
            let mut old = std::mem::replace(self, next.assume_init());
            release(&raw mut old);
        }
    }
}

pub type CloneString =
    unsafe extern "C" fn(*mut NativeString, *const NativeString) -> *mut NativeString;
/// The compact native clone reads the pointer and length from a borrowed
/// three-word source. Only its output is owned and dropped by the host.
/// # Safety
/// Caller holds the input slice through the synchronous clone. The output is
/// writable and the function comes from the same verified compact profile.
pub unsafe fn clone_borrowed_string(
    clone: CloneString,
    out: *mut NativeString,
    bytes: *const u8,
    len: usize,
) -> *mut NativeString {
    let source = NativeString {
        words: [len, bytes as usize, len],
    };
    unsafe { clone(out, &source) }
}
#[derive(Clone, Copy)]
pub struct StringHost {
    pub clone_bytes: unsafe extern "C" fn(*mut NativeString, *const u8, usize) -> *mut NativeString,
    pub drop_string: unsafe extern "C" fn(*mut NativeString),
}
pub type NativeFormatString =
    unsafe extern "C" fn(*mut NativeString, usize, usize) -> *mut NativeString;
#[derive(Clone, Copy)]
pub struct IdFormatHost<'a> {
    pub identity: CommandIdentity<'a>,
    pub original: NativeFormatString,
    pub clone_bytes: unsafe extern "C" fn(*mut NativeString, *const u8, usize) -> *mut NativeString,
    pub template: usize,
    pub local_kind: usize,
}
/// Prepare the descriptor builder's one ID-format call adapter. The custom ID is constructed by
/// the host String allocator directly, before it becomes part of a command object. Other
/// descriptors retain the exact original format call. This avoids both a global numeric formatter
/// hook and an invalid None return from the non-optional descriptor builder. No hook is installed.
/// # Safety
/// This is called only from the validated builder format call. Arguments are its live native
/// fmt-argument pair, output is native String storage, and local_kind is a pinned descriptor field.
pub unsafe fn format_native_command_id(
    host: IdFormatHost<'_>,
    output: *mut NativeString,
    template: usize,
    arguments: usize,
) -> *mut NativeString {
    if host.local_kind != 0 && template == host.template && arguments != 0 && arguments & 1 == 0 {
        // SAFETY: this call site's native argument pair contains two initialized pointer words.
        let value = unsafe { (arguments as *const usize).read_unaligned() };
        if value == host.local_kind {
            return unsafe {
                (host.clone_bytes)(output, host.identity.id.as_ptr(), host.identity.id.len())
            };
        }
    }
    unsafe { (host.original)(output, template, arguments) }
}
#[derive(Clone, Copy)]
pub struct CommandObjectLayout {
    pub record: CommandRecord,
    pub id_offset: usize,
    pub name_offset: usize,
}

impl CommandObjectLayout {
    pub fn validate(self) -> Result<(), String> {
        let max_start = self.record.bytes() - 24;
        if self.id_offset > max_start
            || self.name_offset > max_start
            || !self.id_offset.is_multiple_of(8)
            || !self.name_offset.is_multiple_of(8)
            || self.id_offset.abs_diff(self.name_offset) < 24
            || (self.record == CommandRecord::Compact && self.id_offset != 0)
        {
            return Err("native command object layout unavailable".into());
        }
        Ok(())
    }
}
/// The native Rust trait-object translation context is split into two words in this ABI.
pub type NativeNameQuery =
    unsafe extern "C" fn(*mut u8, usize, u64, *const u8, usize, usize, usize) -> *mut u8;
#[derive(Clone, Copy)]
pub struct QueryContext {
    pub snapshot: usize,
    pub channel: u64,
    pub translation_data: usize,
    pub translation_vtable: usize,
}
pub type CompactNameQuery =
    unsafe extern "C" fn(*mut u8, usize, u64, *const u8, usize, usize, u8, usize, usize);

/// The access context and flag are borrowed only for this native invocation.
/// A local name must go through the same checks as a built-in name.
#[derive(Clone, Copy)]
pub enum QueryCall {
    Original(NativeNameQuery),
    Compact {
        query: CompactNameQuery,
        access: usize,
        flag: u8,
    },
}
impl QueryCall {
    /// Only the original ABI returns a pointer. The compact lookup initializes
    /// the result in place and leaves an unrelated scalar in the return register.
    /// # Safety
    /// The caller must supply the original live context and matching output extent.
    pub unsafe fn invoke(
        self,
        out: *mut u8,
        cx: QueryContext,
        input: *const u8,
        len: usize,
    ) -> Option<*mut u8> {
        match self {
            Self::Original(query) => unsafe {
                Some(query(
                    out,
                    cx.snapshot,
                    cx.channel,
                    input,
                    len,
                    cx.translation_data,
                    cx.translation_vtable,
                ))
            },
            Self::Compact {
                query,
                access,
                flag,
            } => unsafe {
                query(
                    out,
                    cx.snapshot,
                    cx.channel,
                    input,
                    len,
                    access,
                    flag,
                    cx.translation_data,
                    cx.translation_vtable,
                );
                None
            },
        }
    }

    fn record(self) -> CommandRecord {
        match self {
            Self::Original(_) => CommandRecord::Original,
            Self::Compact { .. } => CommandRecord::Compact,
        }
    }
}
#[derive(Clone, Copy)]
pub struct NameQueryHost<'a> {
    pub identity: CommandIdentity<'a>,
    pub query: QueryCall,
    pub drop_command: unsafe extern "C" fn(*mut u8),
    pub strings: StringHost,
    pub command_layout: CommandObjectLayout,
    pub tail_layout: QueryTailLayout,
    pub template_descriptor: usize,
    pub local_descriptor: usize,
}
/// Native ID lookup uses the same seven-argument register/stack ABI as the original name query.
pub type NativeIdLookup = NativeNameQuery;
#[derive(Clone, Copy)]
pub struct IdLookupHost<'a> {
    pub identity: CommandIdentity<'a>,
    pub lookup: NativeIdLookup,
    pub drop_command: unsafe extern "C" fn(*mut u8),
    pub strings: StringHost,
    pub command_layout: CommandObjectLayout,
    pub template_descriptor: usize,
    pub local_descriptor: usize,
}
struct OwnedCommand {
    words: [std::mem::MaybeUninit<usize>; 0x238 / 8],
    drop: unsafe extern "C" fn(*mut u8),
    live: bool,
}
impl Drop for OwnedCommand {
    fn drop(&mut self) {
        if self.live {
            unsafe { (self.drop)(self.words.as_mut_ptr().cast()) };
        }
    }
}
/// Prepare the selected-command ID adapter. The native lookup still applies its existing access
/// check to the validated template, while its one builder call constructs the local descriptor.
/// A distinct local ID is restored before native code observes the result. No hook is installed.
/// # Safety
/// Same descriptor/function/context contract as prepare_native_name_query; output is uniquely
/// writable for the validated command extent. ID is the original caller's live borrowed ID string.
pub unsafe fn prepare_native_id_lookup(
    host: IdLookupHost<'_>,
    context: QueryContext,
    output: *mut u8,
    id: *const u8,
    length: usize,
    enabled: bool,
) -> Result<bool, String> {
    if id.is_null() || length > 256 || output.is_null() {
        return Err("native ID lookup frame unavailable".into());
    }
    let bytes = phoenix_hook::x86::read_memory(id as usize, length)
        .filter(|bytes| bytes.len() == length)
        .ok_or("native command ID unreadable")?;
    if !enabled || bytes != host.identity.id.as_bytes() {
        return Ok(false);
    }
    host.command_layout.validate()?;
    let record = host.command_layout.record;
    unsafe { output.cast::<usize>().write(record.empty()) };
    let mut result = OwnedCommand {
        words: [std::mem::MaybeUninit::uninit(); 0x238 / 8],
        drop: host.drop_command,
        live: false,
    };
    result.words[0].write(record.empty());
    let pointer = result.words.as_mut_ptr().cast::<u8>();
    let (returned, consumed) =
        scoped_descriptor_lookup(host.template_descriptor, host.local_descriptor, || unsafe {
            (host.lookup)(
                pointer,
                context.snapshot,
                context.channel,
                b"-5".as_ptr(),
                2,
                context.translation_data,
                context.translation_vtable,
            )
        })?;
    if !record.present(unsafe { result.words[0].assume_init() })? {
        return Ok(true);
    }
    result.live = true;
    if returned != pointer || !consumed {
        return Err("native ID lookup builder substitution was not confirmed".into());
    }
    if !unsafe {
        assign_command_identity(host.strings, host.command_layout, pointer, host.identity)
    }? {
        return Err("native ID lookup constructed a different command".into());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(
            pointer.cast::<std::mem::MaybeUninit<u8>>(),
            output.cast::<std::mem::MaybeUninit<u8>>(),
            record.bytes(),
        )
    };
    result.live = false;
    Ok(true)
}
struct OwnedQueryResult<'a> {
    words: [std::mem::MaybeUninit<usize>; 0x268 / 8],
    host: NameQueryHost<'a>,
    live: bool,
}
impl Drop for OwnedQueryResult<'_> {
    fn drop(&mut self) {
        if self.live {
            // SAFETY: only a successful validated query marks the native command/String live.
            unsafe {
                let output = self.words.as_mut_ptr().cast::<u8>();
                (self.host.drop_command)(output);
                (self.host.strings.drop_string)(
                    output.add(self.host.command_layout.record.bytes()).cast(),
                );
            }
        }
    }
}
/// Prepare the native name-query adapter without installing a hook. It retains native access
/// checking, constructs owned command/help objects through the original parser, then restores the
/// original draft borrow. On any recognized failure, output remains native None; no send delegate
/// exists here. Successful ownership transfers to the native result consumer exactly once.
/// # Safety
/// Functions/layouts belong to one validated image. Its one-shot descriptor builder adapter must
/// already be installed before invoking this function. Descriptors are pinned for process lifetime.
/// Output is uniquely writable for the validated query extent; the native source borrow outlives its consumers.
/// Context words are borrowed from the original native query invocation. Native callbacks may not unwind.
pub unsafe fn prepare_native_name_query(
    host: NameQueryHost<'_>,
    context: QueryContext,
    output: *mut u8,
    source: *const u8,
    length: usize,
    enabled: bool,
) -> Result<bool, String> {
    if source.is_null() || length > 65536 || output.is_null() {
        return Err("native name-query frame unavailable".into());
    }
    let input = phoenix_hook::x86::read_memory(source as usize, length)
        .filter(|input| input.len() == length)
        .ok_or("native name-query input unreadable")?;
    let input = std::str::from_utf8(&input).map_err(|_| "native name-query input is not UTF-8")?;
    let trimmed = input.trim_start();
    // This native parser receives a command name without the composer's slash prefix.
    if trimmed.starts_with('/') || plan_for(trimmed, enabled, host.identity.name).is_none() {
        return Ok(false);
    }
    let matched = input.len() - trimmed.len() + host.identity.name.len();
    let template_input = format!("me{}", &input[matched..]);
    // SAFETY: None owns no other fields, and is installed before any fallible native work.
    host.command_layout.validate()?;
    let record = host.command_layout.record;
    if host.tail_layout.record()? != record || host.query.record() != record {
        return Err("native command and query layout mismatch".into());
    }
    unsafe { output.cast::<usize>().write(record.empty()) };
    let mut result = OwnedQueryResult {
        words: [std::mem::MaybeUninit::uninit(); 0x268 / 8],
        host,
        live: false,
    };
    result.words[0].write(record.empty());
    let result_pointer = result.words.as_mut_ptr().cast::<u8>();
    let (returned, consumed) =
        scoped_descriptor_lookup(host.template_descriptor, host.local_descriptor, || unsafe {
            host.query.invoke(
                result_pointer,
                context,
                template_input.as_ptr(),
                template_input.len(),
            )
        })?;
    if !record.present(unsafe { result.words[0].assume_init() })? {
        return Ok(true);
    }
    result.live = true;
    if returned.is_some_and(|p| p != result_pointer) || !consumed {
        return Err("native name-query builder substitution was not confirmed".into());
    }
    if !unsafe {
        assign_command_identity(
            host.strings,
            host.command_layout,
            result_pointer,
            host.identity,
        )
    }? {
        return Err("native name-query constructed a different command".into());
    }
    unsafe { restore_query_tail(host.tail_layout, result_pointer, source, length, matched) }?;
    // SAFETY: native command/help ownership moves to its real output. Its tail points into the
    // original native source, never the temporary parser template buffer.
    unsafe {
        std::ptr::copy_nonoverlapping(
            result_pointer.cast::<std::mem::MaybeUninit<u8>>(),
            output.cast::<std::mem::MaybeUninit<u8>>(),
            host.tail_layout.size,
        )
    };
    result.live = false;
    Ok(true)
}
/// Recognize only a namespaced local command in a borrowed native autocomplete row. This performs
/// no action and takes no ownership; native callers still insert text and destroy their own rows.
/// # Safety
/// Row must be the live borrowed argument from the validated selection extension on the UI thread.
pub unsafe fn command_autocomplete_row(
    row: *const u8,
    identity: CommandIdentity<'_>,
) -> Result<bool, String> {
    if row.is_null() {
        return Err("native autocomplete row unavailable".into());
    }
    let bytes = phoenix_hook::x86::read_memory(row as usize, 0x110)
        .filter(|bytes| bytes.len() == 0x110)
        .ok_or("native autocomplete row unreadable")?;
    if usize::from_le_bytes(bytes[..8].try_into().unwrap()) != 8 {
        return Ok(false);
    }
    let name = copied_string(&bytes[0x30..0x48], 128)?;
    let id = copied_string(&bytes[0x18..0x30], 256)?;
    Ok(name == identity.name && id == identity.id)
}
fn copied_string(words: &[u8], limit: usize) -> Result<String, String> {
    let word = |offset| {
        usize::from_le_bytes(
            words[offset..offset + 8]
                .try_into()
                .expect("bounded native String"),
        )
    };
    let capacity = word(0);
    let pointer = word(8);
    let length = word(16);
    if length > limit || capacity < length || capacity > 65536 {
        return Err("native command String bounds changed".into());
    }
    if length == 0 {
        return Ok(String::new());
    }
    let text = phoenix_hook::x86::read_memory(pointer, length)
        .filter(|text| text.len() == length)
        .ok_or("native command String unreadable")?;
    String::from_utf8(text).map_err(|_| "native command String is not UTF-8".into())
}
/// Give a newly constructed local command a distinct ID before any collector can observe it.
/// Reusing a valid builtin descriptor kind otherwise aliases its builtin ID during row selection.
/// This prepares the adapter only; no registration hook currently calls it.
/// # Safety
/// Object is one uniquely owned, writable native command of the checked size returned by the validated
/// descriptor builder. Layout and host functions must come from the same validated image. Neither
/// old nor replacement String storage may be freed with Embercord's allocator.
pub unsafe fn assign_command_identity(
    host: StringHost,
    layout: CommandObjectLayout,
    object: *mut u8,
    identity: CommandIdentity<'_>,
) -> Result<bool, String> {
    layout.validate()?;
    if object.is_null() || !(object as usize).is_multiple_of(8) {
        return Err("native command object layout unavailable".into());
    }
    let name_bytes = phoenix_hook::x86::read_memory(object as usize + layout.name_offset, 24)
        .filter(|bytes| bytes.len() == 24)
        .ok_or("native command name unreadable")?;
    let name = copied_string(&name_bytes, 128)?;
    if name != identity.name {
        return Ok(false);
    }
    let id_bytes = phoenix_hook::x86::read_memory(object as usize + layout.id_offset, 24)
        .filter(|bytes| bytes.len() == 24)
        .ok_or("native command ID unreadable")?;
    let id = copied_string(&id_bytes, 256)?;
    if id == identity.id {
        return Ok(true);
    }
    let mut replacement = std::mem::MaybeUninit::<NativeString>::uninit();
    // SAFETY: native clone creates an owned String with the native allocator. Construct first so
    // the original ID remains live until the replacement is ready. Native OOM follows host policy.
    unsafe {
        (host.clone_bytes)(
            replacement.as_mut_ptr(),
            identity.id.as_ptr(),
            identity.id.len(),
        );
        let destination = object.add(layout.id_offset).cast::<NativeString>();
        (host.drop_string)(destination);
        destination.write(replacement.assume_init());
    }
    Ok(true)
}
#[cfg(test)]
unsafe fn assign_local_identity(
    host: StringHost,
    layout: CommandObjectLayout,
    object: *mut u8,
) -> Result<bool, String> {
    unsafe { assign_command_identity(host, layout, object, TEST_IDENTITY) }
}
#[cfg(test)]
unsafe fn local_autocomplete_row(row: *const u8) -> Result<bool, String> {
    unsafe { command_autocomplete_row(row, TEST_IDENTITY) }
}
impl DescriptorTable {
    /// Clone the original table and append a local descriptor using the validated native 'me' kind.
    /// # Safety
    /// Every borrowed pointer in original must remain valid for the process lifetime. The returned
    /// table must stay pinned for that same lifetime once passed to native collectors. Callers must
    /// install every corresponding local-consumption hook before exposing the appended descriptor;
    /// its native kind is reused only for native layout compatibility and must never execute as 'me'.
    #[cfg(test)]
    pub unsafe fn with_link_inspector(
        original: &[NativeDescriptor],
        interception_ready: bool,
    ) -> Result<Self, String> {
        if !interception_ready {
            return Err("local command consumption is not installed".into());
        }
        unsafe { Self::prepare_link_inspector(original) }
    }
    /// Construct private pinned backing storage before installing hooks. Its full descriptor slice
    /// cannot be published until every corresponding local-consumption hook is ready.
    /// # Safety
    /// Original borrowed pointers remain valid for process lifetime. This table must remain pinned
    /// for process lifetime once any native function receives its private descriptor pointers.
    #[cfg(test)]
    pub unsafe fn prepare_link_inspector(original: &[NativeDescriptor]) -> Result<Self, String> {
        unsafe {
            Self::prepare_commands(
                original,
                &[NativeDefinition {
                    identity: TEST_IDENTITY,
                    description: "Inspect a URL or customize link checks.",
                }],
            )
        }
    }
    /// Prepare option-free descriptors with process-pinned owned strings. Input-mode and command
    /// consumption capabilities are checked by the shared service before publishing this table.
    /// # Safety
    /// Original borrowed pointers remain valid for process lifetime, as must this table once any
    /// native callback observes it. This function never activates or installs an adapter.
    pub unsafe fn prepare_commands(
        original: &[NativeDescriptor],
        definitions: &[NativeDefinition<'_>],
    ) -> Result<Self, String> {
        if original.is_empty() || original.len() > 128 {
            return Err("invalid native descriptor table bounds".into());
        }
        if definitions.is_empty() || definitions.len() > 128 {
            return Err("invalid local descriptor count".into());
        }
        let mut names = std::collections::BTreeSet::new();
        let mut ids = std::collections::BTreeSet::new();
        for definition in definitions {
            let identity = definition.identity;
            if identity.name.is_empty()
                || identity.name.len() > 128
                || identity.name.trim() != identity.name
                || identity.name.starts_with('/')
                || identity.name.chars().any(char::is_control)
                || !identity.id.starts_with("embercord:")
                || identity.id.len() > 256
                || identity.id.chars().any(char::is_control)
                || definition.description.is_empty()
                || definition.description.len() > 4096
                || !names.insert(identity.name.to_ascii_lowercase())
                || !ids.insert(identity.id)
            {
                return Err("invalid or duplicate local command metadata".into());
            }
        }
        let mut template = None;
        for descriptor in original {
            let word = |offset| {
                u64::from_le_bytes(descriptor.bytes[offset..offset + 8].try_into().unwrap())
                    as usize
            };
            let length = word(0x18);
            if length > 64 {
                return Err("native command name exceeds bounds".into());
            }
            let bytes = phoenix_hook::x86::read_memory(word(0x10), length)
                .filter(|b| b.len() == length)
                .ok_or("native command descriptor name unavailable")?;
            if definitions
                .iter()
                .any(|definition| bytes.eq_ignore_ascii_case(definition.identity.name.as_bytes()))
            {
                return Err("native command name already exists".into());
            }
            if bytes == b"me" && descriptor.bytes[0x50] == 1 && descriptor.bytes[0x51] == 5 {
                template = Some(descriptor.clone());
            }
        }
        let template = template.ok_or("validated native descriptor template unavailable")?;
        let mut records = original.to_vec();
        let mut strings: Vec<Box<str>> = Vec::new();
        let mut local = Vec::new();
        for definition in definitions {
            let mut descriptor = template.clone();
            let start = strings.len();
            strings.extend([
                Box::<str>::from(definition.identity.name),
                format!("EMBERCORD_COMMAND_{}", definition.identity.id).into(),
                definition.description.into(),
            ]);
            for (index, offset) in [(start, 0x10), (start + 1, 0x20), (start + 2, 0x30)] {
                descriptor.bytes[offset..offset + 8]
                    .copy_from_slice(&(strings[index].as_ptr() as u64).to_le_bytes());
                descriptor.bytes[offset + 8..offset + 16]
                    .copy_from_slice(&(strings[index].len() as u64).to_le_bytes());
            }
            descriptor.bytes[0x40..0x48].copy_from_slice(&8u64.to_le_bytes());
            descriptor.bytes[0x48..0x50].fill(0);
            local.push(LocalDescriptor {
                index: records.len(),
                name: definition.identity.name.into(),
                id: definition.identity.id.into(),
            });
            records.push(descriptor);
        }
        Ok(Self {
            records: records.into_boxed_slice(),
            _strings: strings,
            local,
        })
    }
    fn range(&self) -> (usize, usize) {
        let start = self.records.as_ptr() as usize;
        (start, start + std::mem::size_of_val(&*self.records))
    }
    pub fn range_if_ready(&self, interception_ready: bool) -> Result<(usize, usize), String> {
        if !interception_ready {
            return Err("local command consumption is not installed".into());
        }
        Ok(self.range())
    }
    pub fn descriptor_for_id(&self, id: &str) -> Option<usize> {
        self.local
            .iter()
            .find(|local| local.id.as_ref() == id)
            .map(|local| &self.records[local.index] as *const NativeDescriptor as usize)
    }
    fn descriptor_at(&self, index: usize) -> usize {
        self.records.as_ptr() as usize + index * std::mem::size_of::<NativeDescriptor>()
    }
    pub fn identity_for_descriptor(&self, descriptor: usize) -> Option<CommandIdentity<'_>> {
        descriptor
            .checked_add(0x51)
            .and_then(|kind| self.identity_for_kind(kind))
    }
    pub fn identity_for_kind(&self, kind: usize) -> Option<CommandIdentity<'_>> {
        self.local
            .iter()
            .find(|local| {
                &self.records[local.index] as *const NativeDescriptor as usize + 0x51 == kind
            })
            .map(|local| CommandIdentity {
                name: &local.name,
                id: &local.id,
            })
    }
    #[cfg(test)]
    pub fn local_descriptor(&self) -> usize {
        self.records
            .last()
            .expect("prepared local descriptor exists") as *const NativeDescriptor as usize
    }
    pub fn kind_for_id(&self, id: &str) -> Option<usize> {
        self.descriptor_for_id(id).map(|pointer| pointer + 0x51)
    }
    #[cfg(test)]
    pub fn local_kind(&self) -> usize {
        self.local_descriptor() + 0x51
    }
}
#[cfg(test)]
mod descriptor_tests {
    use super::*;

    #[test]
    fn compact_string_clone_borrows_a_three_word_source() {
        unsafe extern "C" fn copy(
            out: *mut NativeString,
            source: *const NativeString,
        ) -> *mut NativeString {
            let [capacity, pointer, len] = unsafe { (*source).words };
            assert_eq!(capacity, len);
            assert_eq!(
                unsafe { std::slice::from_raw_parts(pointer as *const u8, len) },
                b"local"
            );
            unsafe { (*out).words = [0, 1, 0] };
            out
        }
        let mut out = NativeString { words: [1, 2, 3] };
        let p = std::ptr::from_mut(&mut out);
        assert_eq!(
            unsafe { clone_borrowed_string(copy, p, b"local".as_ptr(), 5) },
            p
        );
        assert_eq!(out.words, [0, 1, 0]);
    }
    #[test]
    fn compact_query_owns_only_its_short_command_and_original_tail() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static DROPS: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "C" fn clone(
            out: *mut NativeString,
            bytes: *const u8,
            len: usize,
        ) -> *mut NativeString {
            let mut value = unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec();
            let words = [value.capacity(), value.as_mut_ptr() as usize, value.len()];
            std::mem::forget(value);
            unsafe { out.write(NativeString { words }) };
            out
        }
        unsafe extern "C" fn release(value: *mut NativeString) {
            let [cap, ptr, len] = unsafe { (*value).words };
            drop(unsafe { Vec::from_raw_parts(ptr as *mut u8, len, cap) });
            DROPS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe extern "C" fn release_command(out: *mut u8) {
            unsafe {
                release(out.cast());
                release(out.add(24).cast())
            };
        }
        unsafe extern "C" fn query(
            out: *mut u8,
            mode: usize,
            _: u64,
            _: *const u8,
            _: usize,
            access: usize,
            flag: u8,
            data: usize,
            table: usize,
        ) {
            assert_eq!((access, flag, data, table), (0xf00, 0x1, 0xabc, 0xdef));
            unsafe {
                fixture_result(out, mode);
            }
        }
        unsafe extern "C" fn lookup(
            out: *mut u8,
            mode: usize,
            _: u64,
            _: *const u8,
            _: usize,
            data: usize,
            table: usize,
        ) -> *mut u8 {
            assert_eq!((data, table), (0xabc, 0xdef));
            unsafe { fixture_result(out, mode) }
        }
        unsafe fn fixture_result(out: *mut u8, mode: usize) -> *mut u8 {
            if mode == 0 {
                unsafe { out.cast::<usize>().write(usize::MAX) };
                return out;
            }
            if mode != 2 {
                assert_eq!(take_local_descriptor(0x1000), Some(0x2000));
            }
            unsafe {
                // Initialize all synthetic bytes, including any padding in
                // the copied span, before inspecting word-sized canaries.
                out.write_bytes(0, if mode == 3 { 0xa0 } else { 0xd0 });
                clone(out.cast(), b"-5".as_ptr(), 2);
                clone(
                    out.add(24).cast(),
                    TEST_IDENTITY.name.as_ptr(),
                    TEST_IDENTITY.name.len(),
                );
                if mode != 3 {
                    clone(out.add(0xa0).cast(), b"help".as_ptr(), 4);
                    out.add(0xb8).write(0);
                }
            }
            out
        }
        let tail = QueryTailLayout {
            size: 0xd0,
            pointer_offset: 0xc0,
            length_offset: 0xc8,
        };
        let record = CommandRecord::from_query(tail, 0xa0).unwrap();
        assert_eq!(record, CommandRecord::Compact);
        assert!(record.present(2).unwrap());
        assert!(!record.present(usize::MAX).unwrap());
        assert!(record.present(usize::MAX - 1).is_err());
        assert!(CommandRecord::from_query(tail, 0x238).is_err());
        assert!(
            CommandRecord::from_query(
                QueryTailLayout {
                    pointer_offset: 0x258,
                    ..tail
                },
                0xa0
            )
            .is_err()
        );
        let layout = CommandObjectLayout {
            record,
            id_offset: 0,
            name_offset: 24,
        };
        assert!(
            CommandObjectLayout {
                name_offset: 0x90,
                ..layout
            }
            .validate()
            .is_err()
        );
        let host = NameQueryHost {
            identity: TEST_IDENTITY,
            query: QueryCall::Compact {
                query,
                access: 0xf00,
                flag: 1,
            },
            drop_command: release_command,
            strings: StringHost {
                clone_bytes: clone,
                drop_string: release,
            },
            command_layout: layout,
            tail_layout: tail,
            template_descriptor: 0x1000,
            local_descriptor: 0x2000,
        };
        let mut output = [0xaaaa_aaaa_aaaa_aaaausize; 0x268 / 8 + 1];
        let ptr = output.as_mut_ptr().cast::<u8>();
        let context = QueryContext {
            snapshot: 1,
            channel: 0,
            translation_data: 0xabc,
            translation_vtable: 0xdef,
        };
        let input = "link-inspector hello";
        for mode in [0, 2, 1] {
            output.fill(usize::MAX - 1);
            let result = unsafe {
                prepare_native_name_query(
                    host,
                    QueryContext {
                        snapshot: mode,
                        ..context
                    },
                    ptr,
                    input.as_ptr(),
                    input.len(),
                    true,
                )
            };
            assert!(
                output[0xd0 / 8..]
                    .iter()
                    .all(|word| *word == usize::MAX - 1)
            );
            if mode != 1 {
                assert_eq!(output[0], usize::MAX);
                assert_eq!(result.is_err(), mode == 2);
            } else {
                assert!(result.unwrap());
                assert_eq!(
                    output[0xc0 / 8],
                    input.as_ptr() as usize + TEST_IDENTITY.name.len()
                );
                assert_eq!(output[0xc8 / 8], 6);
                unsafe {
                    release_command(ptr);
                    release(ptr.add(0xa0).cast())
                };
            }
        }
        // Three on the failed substitution and four on success including the old ID.
        assert_eq!(DROPS.load(Ordering::SeqCst), 7);
        let id_host = IdLookupHost {
            identity: TEST_IDENTITY,
            lookup,
            drop_command: release_command,
            strings: host.strings,
            command_layout: layout,
            template_descriptor: 0x1000,
            local_descriptor: 0x2000,
        };
        output.fill(usize::MAX - 1);
        assert!(
            unsafe {
                prepare_native_id_lookup(
                    id_host,
                    QueryContext {
                        snapshot: 3,
                        ..context
                    },
                    ptr,
                    TEST_IDENTITY.id.as_ptr(),
                    TEST_IDENTITY.id.len(),
                    true,
                )
            }
            .unwrap()
        );
        assert!(
            output[0xa0 / 8..]
                .iter()
                .all(|word| *word == usize::MAX - 1)
        );
        unsafe { release_command(ptr) };
        assert_eq!(DROPS.load(Ordering::SeqCst), 10);
    }
    #[test]
    fn multiple_command_descriptors_own_strings_and_keep_distinct_id_routes() {
        let mut template = NativeDescriptor { bytes: [0; 0x58] };
        template.bytes[0x10..0x18].copy_from_slice(&(b"me".as_ptr() as u64).to_le_bytes());
        template.bytes[0x18..0x20].copy_from_slice(&2u64.to_le_bytes());
        template.bytes[0x50] = 1;
        template.bytes[0x51] = 5;
        let names = [String::from("example-panel"), String::from("tags list")];
        let descriptions = [String::from("Open panel."), String::from("List tags.")];
        let definitions = [
            NativeDefinition {
                identity: CommandIdentity {
                    name: &names[0],
                    id: "embercord:Example:example-panel",
                },
                description: &descriptions[0],
            },
            NativeDefinition {
                identity: CommandIdentity {
                    name: &names[1],
                    id: "embercord:CustomCommands:tags list",
                },
                description: &descriptions[1],
            },
        ];
        let table = unsafe { DescriptorTable::prepare_commands(&[template.clone()], &definitions) }
            .unwrap();
        drop(names);
        drop(descriptions);
        assert_eq!(table.records.len(), 3);
        let first = table
            .kind_for_id("embercord:Example:example-panel")
            .unwrap();
        let second = table
            .kind_for_id("embercord:CustomCommands:tags list")
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(
            table.identity_for_kind(first).unwrap().name,
            "example-panel"
        );
        assert_eq!(table.identity_for_kind(second).unwrap().name, "tags list");
        assert!(table.identity_for_kind(first + 1).is_none());
        assert!(table.descriptor_for_id("-5").is_none());
        let name_pointer =
            u64::from_le_bytes(table.records[2].bytes[0x10..0x18].try_into().unwrap()) as usize;
        assert_eq!(
            phoenix_hook::x86::read_memory(name_pointer, 9).unwrap(),
            b"tags list"
        );
        let duplicate = [NativeDefinition {
            identity: CommandIdentity {
                name: "me",
                id: "embercord:Example:me",
            },
            description: "Collision",
        }];
        assert!(unsafe { DescriptorTable::prepare_commands(&[template], &duplicate) }.is_err());
        assert_eq!(
            plan_for("/TAGS LIST", true, "tags list"),
            Some(InputPlan::ExecuteLocal)
        );
        assert_eq!(plan_for("/tags listing", true, "tags list"), None);
    }
    #[test]
    fn descriptor_merge_retains_native_records_and_requires_consumption() {
        let mut descriptor = NativeDescriptor { bytes: [0; 0x58] };
        descriptor.bytes[0x10..0x18].copy_from_slice(&(b"me".as_ptr() as u64).to_le_bytes());
        descriptor.bytes[0x18..0x20].copy_from_slice(&2u64.to_le_bytes());
        descriptor.bytes[0x50] = 1;
        descriptor.bytes[0x51] = 5;
        let original = [descriptor.clone()];
        assert!(unsafe { DescriptorTable::with_link_inspector(&original, false) }.is_err());
        let table = unsafe { DescriptorTable::with_link_inspector(&original, true) }.unwrap();
        assert_eq!(table.records.len(), 2);
        assert_eq!(table.records[0].bytes, descriptor.bytes);
        assert_eq!(table.range().1 - table.range().0, 2 * 0x58);
        let custom = &table.records[1];
        let word = |offset| {
            u64::from_le_bytes(custom.bytes[offset..offset + 8].try_into().unwrap()) as usize
        };
        assert_eq!(
            phoenix_hook::x86::read_memory(word(0x10), word(0x18)).unwrap(),
            b"link-inspector"
        );
        assert_eq!(
            phoenix_hook::x86::read_memory(word(0x30), word(0x38)).unwrap(),
            b"Inspect a URL or customize link checks."
        );
        assert_eq!(word(0x48), 0);
        assert_eq!(custom.bytes[0x51], 5);
        let private = unsafe { DescriptorTable::prepare_link_inspector(&original) }.unwrap();
        assert!(private.range_if_ready(false).is_err());
        assert_eq!(private.range_if_ready(true).unwrap(), private.range());
        assert_eq!(private.local_kind(), private.local_descriptor() + 0x51);
        assert_eq!(
            phoenix_hook::x86::read_memory(private.local_kind(), 1).unwrap(),
            [5]
        );
    }
    #[test]
    fn native_collection_overlays_only_ready_matching_iterator_and_preserves_context() {
        unsafe extern "C" fn collect(
            out: *mut usize,
            iterator: *mut NativeEnumeration,
        ) -> *mut usize {
            let iterator = unsafe { &mut *iterator };
            assert_eq!(&iterator.words[2..], &[3, 4, 5, 6, 7, 8]);
            unsafe {
                out.write(iterator.words[0]);
                out.add(1).write(iterator.words[1]);
                out.add(2)
                    .write(iterator as *mut NativeEnumeration as usize);
            }
            iterator.words[0] = iterator.words[1];
            out
        }
        let mut template = NativeDescriptor { bytes: [0; 0x58] };
        template.bytes[0x10..0x18].copy_from_slice(&(b"me".as_ptr() as usize).to_le_bytes());
        template.bytes[0x18..0x20].copy_from_slice(&2usize.to_le_bytes());
        template.bytes[0x50] = 1;
        template.bytes[0x51] = 5;
        let table = unsafe { DescriptorTable::prepare_link_inspector(&[template]) }.unwrap();
        let iterator = std::cell::UnsafeCell::new(NativeEnumeration {
            words: [0x1000, 0x2000, 3, 4, 5, 6, 7, 8],
        });
        let output = std::cell::UnsafeCell::new([0usize; 3]);
        let run = |ready, enabled, expected| unsafe {
            (*iterator.get()).words[0] = 0x1000;
            collect_local_descriptors(
                collect,
                output.get().cast(),
                iterator.get(),
                expected,
                &table,
                ready,
                enabled,
            );
            *output.get()
        };
        for (ready, enabled, expected) in [
            (false, true, (0x1000, 0x2000)),
            (true, false, (0x1000, 0x2000)),
            (true, true, (0x3000, 0x4000)),
        ] {
            let result = run(ready, enabled, expected);
            assert_eq!(&result[..2], &[0x1000, 0x2000]);
            assert_eq!(result[2], iterator.get() as usize);
            assert_eq!(unsafe { (*iterator.get()).words[0] }, 0x2000);
        }
        let result = run(true, true, (0x1000, 0x2000));
        assert_eq!((result[0], result[1]), table.range_if_ready(true).unwrap());
        assert_ne!(result[2], iterator.get() as usize);
        assert_eq!(unsafe { (*iterator.get()).words[0] }, 0x1000);
    }
    #[test]
    fn filtered_collection_preserves_pinned_kinds_and_stock_once_across_provider_changes() {
        fn check<const WORDS: usize>() {
            unsafe extern "C" fn append<const WORDS: usize>(
                out: *mut usize,
                iterator: *mut NativeEnumeration<WORDS>,
            ) {
                let iterator = unsafe { &mut *iterator };
                assert_eq!(&iterator.words[2..8], &[3, 4, 5, 6, 7, 8]);
                if WORDS >= 9 {
                    assert_eq!(iterator.words[8], 0x9abc_def0);
                }
                if WORDS == 10 {
                    assert_eq!(iterator.words[9], 0xdedc_ba98);
                }
                let records = unsafe { &mut *out.cast::<Vec<usize>>() };
                while iterator.words[0] < iterator.words[1] {
                    records.push(iterator.words[0]);
                    iterator.words[0] += 0x58;
                }
            }
            unsafe extern "C" fn collect<const WORDS: usize>(
                out: *mut usize,
                iterator: *mut NativeEnumeration<WORDS>,
            ) -> *mut usize {
                unsafe {
                    out.cast::<Vec<usize>>().write(Vec::new());
                    append::<WORDS>(out, iterator);
                }
                out
            }
            let mut template = NativeDescriptor { bytes: [0; 0x58] };
            template.bytes[0x10..0x18].copy_from_slice(&(b"me".as_ptr() as usize).to_le_bytes());
            template.bytes[0x18..0x20].copy_from_slice(&2usize.to_le_bytes());
            template.bytes[0x50] = 1;
            template.bytes[0x51] = 5;
            let definitions = ["one", "two", "three"].map(|name| NativeDefinition {
                identity: CommandIdentity {
                    name,
                    id: match name {
                        "one" => "embercord:First:one",
                        "two" => "embercord:Second:two",
                        _ => "embercord:Third:three",
                    },
                },
                description: "Open native panel.",
            });
            let table =
                unsafe { DescriptorTable::prepare_commands(&[template], &definitions) }.unwrap();
            let mut source = NativeEnumeration::<WORDS> {
                words: std::array::from_fn(|index| match index {
                    0 => 0x1000,
                    1 => 0x2000,
                    8 => 0x9abc_def0,
                    9 => 0xdedc_ba98,
                    _ => index + 1,
                }),
            };
            let expected_source = source.words;
            let mut run = |enabled: &[bool]| {
                let mut result = std::mem::MaybeUninit::<Vec<usize>>::uninit();
                unsafe {
                    collect_filtered_descriptors(
                        collect::<WORDS>,
                        append::<WORDS>,
                        result.as_mut_ptr().cast(),
                        &raw mut source,
                        (0x1000, 0x2000),
                        &table,
                        enabled,
                    );
                    result.assume_init()
                }
            };
            assert_eq!(
                run(&[true, false, true]),
                [
                    table.range().0,
                    table.descriptor_for_id(definitions[0].identity.id).unwrap(),
                    table.descriptor_for_id(definitions[2].identity.id).unwrap()
                ]
            );
            assert_eq!(
                run(&[false, true, false]),
                [
                    table.range().0,
                    table.descriptor_for_id(definitions[1].identity.id).unwrap()
                ]
            );
            assert_eq!(source.words, expected_source);
            for definition in definitions {
                assert_eq!(
                    table
                        .identity_for_kind(table.kind_for_id(definition.identity.id).unwrap())
                        .unwrap()
                        .id,
                    definition.identity.id
                );
            }
        }
        assert_eq!(size_of::<NativeEnumeration<8>>(), 64);
        assert_eq!(size_of::<NativeEnumeration<9>>(), 72);
        check::<8>();
        check::<9>();
        assert_eq!(size_of::<NativeEnumeration<10>>(), 80);
        check::<10>();
    }
    #[test]
    fn compact_builder_checks_only_the_initialized_discriminator() {
        let mut slot = std::mem::MaybeUninit::<[usize; 20]>::uninit();
        let pointer = slot.as_mut_ptr().cast::<u8>();
        unsafe {
            pointer.cast::<usize>().write(usize::MAX);
            assert!(!compact_builder_present(pointer, pointer).unwrap());
            assert!(compact_builder_present(pointer, pointer.add(8)).is_err());
            pointer.cast::<usize>().write(usize::MAX - 1);
            assert!(compact_builder_present(pointer, pointer).is_err());
            pointer.cast::<usize>().write(2);
            assert!(compact_builder_present(pointer, pointer).unwrap());
        }
    }
    #[test]
    fn id_format_adapter_constructs_private_id_before_publication_and_delegates_others() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
        static TEMPLATE: AtomicUsize = AtomicUsize::new(0);
        static ARGUMENTS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn clone_string(
            out: *mut NativeString,
            bytes: *const u8,
            length: usize,
        ) -> *mut NativeString {
            let mut value = unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec();
            let words = [value.capacity(), value.as_mut_ptr() as usize, value.len()];
            std::mem::forget(value);
            unsafe { out.write(NativeString { words }) };
            out
        }
        unsafe extern "C" fn original(
            out: *mut NativeString,
            template: usize,
            arguments: usize,
        ) -> *mut NativeString {
            ORIGINAL.fetch_add(1, Ordering::SeqCst);
            TEMPLATE.store(template, Ordering::SeqCst);
            ARGUMENTS.store(arguments, Ordering::SeqCst);
            unsafe { clone_string(out, b"native".as_ptr(), 6) }
        }
        let host = IdFormatHost {
            identity: TEST_IDENTITY,
            original,
            clone_bytes: clone_string,
            template: 0x5000,
            local_kind: 0x6000,
        };
        let mut arguments = [0x6000usize, 0x7000];
        let mut output = std::mem::MaybeUninit::<NativeString>::uninit();
        let mut format = |host, template, arguments| {
            assert_eq!(
                unsafe { format_native_command_id(host, output.as_mut_ptr(), template, arguments) },
                output.as_mut_ptr()
            );
            let [capacity, pointer, length] = unsafe { output.assume_init_read().words };
            let value = unsafe { Vec::from_raw_parts(pointer as *mut u8, length, capacity) };
            String::from_utf8(value).unwrap()
        };
        assert_eq!(
            format(host, 0x5000, arguments.as_ptr() as usize),
            LOCAL_COMMAND_ID
        );
        assert_eq!(ORIGINAL.load(Ordering::SeqCst), 0);
        arguments[0] = 0x6001;
        assert_eq!(format(host, 0x5000, arguments.as_ptr() as usize), "native");
        assert_eq!(
            ARGUMENTS.load(Ordering::SeqCst),
            arguments.as_ptr() as usize
        );
        assert_eq!(format(host, 0x5001, arguments.as_ptr() as usize), "native");
        assert_eq!(TEMPLATE.load(Ordering::SeqCst), 0x5001);
        assert_eq!(format(host, 0x5000, 3), "native");
        assert_eq!(ARGUMENTS.load(Ordering::SeqCst), 3);
        assert_eq!(ORIGINAL.load(Ordering::SeqCst), 3);
    }
    #[test]
    fn custom_identity_replaces_only_owned_id_with_matching_native_lifetime() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CLONES: AtomicUsize = AtomicUsize::new(0);
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn clone_string(
            out: *mut NativeString,
            pointer: *const u8,
            length: usize,
        ) -> *mut NativeString {
            CLONES.fetch_add(1, Ordering::SeqCst);
            let mut bytes = unsafe { std::slice::from_raw_parts(pointer, length) }.to_vec();
            let words = [bytes.capacity(), bytes.as_mut_ptr() as usize, bytes.len()];
            std::mem::forget(bytes);
            unsafe { out.write(NativeString { words }) };
            out
        }
        unsafe extern "C" fn drop_string(value: *mut NativeString) {
            DROPS.fetch_add(1, Ordering::SeqCst);
            let [capacity, pointer, length] = unsafe { (*value).words };
            drop(unsafe { Vec::from_raw_parts(pointer as *mut u8, length, capacity) });
        }
        #[repr(C, align(8))]
        struct Object([u8; 0x238]);
        let host = StringHost {
            clone_bytes: clone_string,
            drop_string,
        };
        let layout = CommandObjectLayout {
            record: CommandRecord::Original,
            id_offset: 0x190,
            name_offset: 0x1d8,
        };
        let mut object = Object([0; 0x238]);
        let pointer = object.0.as_mut_ptr();
        unsafe {
            clone_string(pointer.add(0x190).cast(), b"-5".as_ptr(), 2);
            clone_string(pointer.add(0x1d8).cast(), b"link-inspector".as_ptr(), 14);
        }
        let before = object.0;
        CLONES.store(0, Ordering::SeqCst);
        DROPS.store(0, Ordering::SeqCst);
        assert!(unsafe { assign_local_identity(host, layout, pointer) }.unwrap());
        assert_eq!(CLONES.load(Ordering::SeqCst), 1);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        assert_eq!(
            copied_string(&object.0[0x190..0x1a8], 256).unwrap(),
            LOCAL_COMMAND_ID
        );
        assert_eq!(object.0[..0x190], before[..0x190]);
        assert_eq!(object.0[0x1a8..], before[0x1a8..]);
        assert!(unsafe { assign_local_identity(host, layout, pointer) }.unwrap());
        assert_eq!(CLONES.load(Ordering::SeqCst), 1);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        unsafe {
            drop_string(pointer.add(0x190).cast());
            drop_string(pointer.add(0x1d8).cast());
            clone_string(pointer.add(0x190).cast(), b"-5".as_ptr(), 2);
            clone_string(pointer.add(0x1d8).cast(), b"me".as_ptr(), 2);
        }
        let before = object.0;
        let clones = CLONES.load(Ordering::SeqCst);
        let drops = DROPS.load(Ordering::SeqCst);
        assert!(!unsafe { assign_local_identity(host, layout, pointer) }.unwrap());
        assert_eq!(object.0, before);
        assert_eq!(CLONES.load(Ordering::SeqCst), clones);
        assert_eq!(DROPS.load(Ordering::SeqCst), drops);
        assert!(unsafe { assign_local_identity(host, layout, std::ptr::null_mut()) }.is_err());
        assert!(
            unsafe {
                assign_local_identity(
                    host,
                    CommandObjectLayout {
                        id_offset: 0x238,
                        ..layout
                    },
                    pointer,
                )
            }
            .is_err()
        );
        unsafe {
            drop_string(pointer.add(0x190).cast());
            drop_string(pointer.add(0x1d8).cast());
        }
    }
    #[test]
    fn borrowed_command_rows_require_custom_id_and_visible_name() {
        #[repr(C, align(8))]
        struct Row([u8; 0x110]);
        let mut row = Row([0; 0x110]);
        row.0[..8].copy_from_slice(&8usize.to_le_bytes());
        let set = |row: &mut Row, offset: usize, text: &'static str| {
            for (index, word) in [text.len(), text.as_ptr() as usize, text.len()]
                .iter()
                .enumerate()
            {
                row.0[offset + index * 8..offset + index * 8 + 8]
                    .copy_from_slice(&word.to_le_bytes());
            }
        };
        set(&mut row, 0x18, "-5");
        set(&mut row, 0x30, "link-inspector");
        let read = |row: &Row| unsafe { local_autocomplete_row(row.0.as_ptr()) };
        assert!(!read(&row).unwrap());
        set(&mut row, 0x18, LOCAL_COMMAND_ID);
        assert!(read(&row).unwrap());
        set(&mut row, 0x30, "me");
        assert!(!read(&row).unwrap());
        row.0[..8].copy_from_slice(&3usize.to_le_bytes());
        assert!(!read(&row).unwrap());
        row.0[..8].copy_from_slice(&8usize.to_le_bytes());
        row.0[0x40..0x48].copy_from_slice(&65537usize.to_le_bytes());
        assert!(read(&row).is_err());
        assert!(unsafe { local_autocomplete_row(std::ptr::null()) }.is_err());
    }
    #[test]
    fn name_query_adapter_preserves_stack_arguments_borrows_and_failure_cleanup() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static QUERIES: AtomicUsize = AtomicUsize::new(0);
        static STRINGS_DROPPED: AtomicUsize = AtomicUsize::new(0);
        static COMMANDS_DROPPED: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn clone_string(
            out: *mut NativeString,
            bytes: *const u8,
            length: usize,
        ) -> *mut NativeString {
            let mut value = unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec();
            let words = [value.capacity(), value.as_mut_ptr() as usize, value.len()];
            std::mem::forget(value);
            unsafe { out.write(NativeString { words }) };
            out
        }
        unsafe extern "C" fn drop_string(value: *mut NativeString) {
            STRINGS_DROPPED.fetch_add(1, Ordering::SeqCst);
            let [capacity, pointer, length] = unsafe { (*value).words };
            drop(unsafe { Vec::from_raw_parts(pointer as *mut u8, length, capacity) });
        }
        unsafe extern "C" fn drop_command(output: *mut u8) {
            COMMANDS_DROPPED.fetch_add(1, Ordering::SeqCst);
            unsafe {
                drop_string(output.add(0x190).cast());
                drop_string(output.add(0x1d8).cast());
            }
        }
        unsafe extern "C" fn query(
            output: *mut u8,
            snapshot: usize,
            channel: u64,
            input: *const u8,
            length: usize,
            data: usize,
            vtable: usize,
        ) -> *mut u8 {
            QUERIES.fetch_add(1, Ordering::SeqCst);
            assert_eq!(channel, 0x2233445566778899);
            assert_eq!(data, 0x33445566778899aa);
            assert_eq!(vtable, 0x445566778899aabb);
            assert_eq!(
                unsafe { std::slice::from_raw_parts(input, length) },
                "me \u{2603}".as_bytes()
            );
            if snapshot == 0 {
                unsafe { output.cast::<usize>().write(2) };
                return output;
            }
            if snapshot != 2 {
                assert_eq!(take_local_descriptor(0x1000), Some(0x2000));
            }
            unsafe {
                output.cast::<usize>().write(0);
                clone_string(output.add(0x190).cast(), b"-5".as_ptr(), 2);
                let name = if snapshot == 3 {
                    "me"
                } else {
                    "link-inspector"
                };
                clone_string(output.add(0x1d8).cast(), name.as_ptr(), name.len());
                clone_string(output.add(0x238).cast(), b"help".as_ptr(), 4);
                output.add(0x258).cast::<usize>().write(input as usize + 2);
                output.add(0x260).cast::<usize>().write(length - 2);
            }
            output
        }
        unsafe extern "C" fn lookup(
            output: *mut u8,
            snapshot: usize,
            channel: u64,
            id: *const u8,
            length: usize,
            data: usize,
            vtable: usize,
        ) -> *mut u8 {
            QUERIES.fetch_add(1, Ordering::SeqCst);
            assert_eq!(channel, 0x2233445566778899);
            assert_eq!(data, 0x33445566778899aa);
            assert_eq!(vtable, 0x445566778899aabb);
            assert_eq!(unsafe { std::slice::from_raw_parts(id, length) }, b"-5");
            if snapshot == 0 {
                unsafe { output.cast::<usize>().write(2) };
                return output;
            }
            if snapshot != 2 {
                assert_eq!(take_local_descriptor(0x1000), Some(0x2000));
            }
            unsafe {
                output.cast::<usize>().write(0);
                clone_string(output.add(0x190).cast(), b"-5".as_ptr(), 2);
                let name = if snapshot == 3 {
                    "me"
                } else {
                    "link-inspector"
                };
                clone_string(output.add(0x1d8).cast(), name.as_ptr(), name.len());
            }
            output
        }
        let host = NameQueryHost {
            identity: TEST_IDENTITY,
            query: QueryCall::Original(query),
            drop_command,
            strings: StringHost {
                clone_bytes: clone_string,
                drop_string,
            },
            command_layout: CommandObjectLayout {
                record: CommandRecord::Original,
                id_offset: 0x190,
                name_offset: 0x1d8,
            },
            tail_layout: QueryTailLayout {
                size: 0x268,
                pointer_offset: 0x258,
                length_offset: 0x260,
            },
            template_descriptor: 0x1000,
            local_descriptor: 0x2000,
        };
        let context = QueryContext {
            snapshot: 1,
            channel: 0x2233445566778899,
            translation_data: 0x33445566778899aa,
            translation_vtable: 0x445566778899aabb,
        };
        let input = "  LINK-INSPECTOR \u{2603}";
        let mut output = [std::mem::MaybeUninit::<usize>::uninit(); 0x268 / 8];
        let pointer = output.as_mut_ptr().cast::<u8>();
        assert!(
            unsafe {
                prepare_native_name_query(host, context, pointer, input.as_ptr(), input.len(), true)
            }
            .unwrap()
        );
        assert_eq!(unsafe { output[0].assume_init() }, 0);
        assert_eq!(
            unsafe { output[0x258 / 8].assume_init() },
            input.as_ptr() as usize + 16
        );
        assert_eq!(unsafe { output[0x260 / 8].assume_init() }, input.len() - 16);
        assert_eq!(STRINGS_DROPPED.load(Ordering::SeqCst), 1); // Replaced builtin ID only.
        assert_eq!(COMMANDS_DROPPED.load(Ordering::SeqCst), 0); // Native caller now owns it.
        let bytes = phoenix_hook::x86::read_memory(pointer as usize + 0x190, 24).unwrap();
        assert_eq!(copied_string(&bytes, 256).unwrap(), LOCAL_COMMAND_ID);
        unsafe {
            drop_command(pointer);
            drop_string(pointer.add(0x238).cast());
        }
        assert_eq!(STRINGS_DROPPED.load(Ordering::SeqCst), 4);
        for snapshot in [2, 3] {
            output.fill(std::mem::MaybeUninit::new(0x5a));
            let context = QueryContext {
                snapshot,
                ..context
            };
            assert!(
                unsafe {
                    prepare_native_name_query(
                        host,
                        context,
                        pointer,
                        input.as_ptr(),
                        input.len(),
                        true,
                    )
                }
                .is_err()
            );
            assert_eq!(unsafe { output[0].assume_init() }, 2);
            assert!(
                output[1..]
                    .iter()
                    .all(|word| unsafe { word.assume_init() } == 0x5a)
            );
        }
        assert_eq!(COMMANDS_DROPPED.load(Ordering::SeqCst), 3);
        assert_eq!(STRINGS_DROPPED.load(Ordering::SeqCst), 10);
        let denied = QueryContext {
            snapshot: 0,
            ..context
        };
        assert!(
            unsafe {
                prepare_native_name_query(host, denied, pointer, input.as_ptr(), input.len(), true)
            }
            .unwrap()
        );
        assert_eq!(unsafe { output[0].assume_init() }, 2);
        assert_eq!(COMMANDS_DROPPED.load(Ordering::SeqCst), 3);
        let unchanged = output;
        assert!(
            !unsafe {
                prepare_native_name_query(
                    host,
                    context,
                    pointer,
                    input.as_ptr(),
                    input.len(),
                    false,
                )
            }
            .unwrap()
        );
        assert!(
            output
                .iter()
                .zip(&unchanged)
                .all(|(a, b)| unsafe { a.assume_init() == b.assume_init() })
        );
        assert_eq!(QUERIES.load(Ordering::SeqCst), 4);
        let id_host = IdLookupHost {
            identity: TEST_IDENTITY,
            lookup,
            drop_command,
            strings: host.strings,
            command_layout: host.command_layout,
            template_descriptor: host.template_descriptor,
            local_descriptor: host.local_descriptor,
        };
        let mut id_output = [std::mem::MaybeUninit::<usize>::uninit(); 0x238 / 8];
        let id_pointer = id_output.as_mut_ptr().cast::<u8>();
        assert!(
            unsafe {
                prepare_native_id_lookup(
                    id_host,
                    context,
                    id_pointer,
                    LOCAL_COMMAND_ID.as_ptr(),
                    LOCAL_COMMAND_ID.len(),
                    true,
                )
            }
            .unwrap()
        );
        assert_eq!(unsafe { id_output[0].assume_init() }, 0);
        assert_eq!(STRINGS_DROPPED.load(Ordering::SeqCst), 11);
        unsafe { drop_command(id_pointer) };
        assert_eq!(STRINGS_DROPPED.load(Ordering::SeqCst), 13);
        assert_eq!(COMMANDS_DROPPED.load(Ordering::SeqCst), 4);
        for snapshot in [2, 3] {
            id_output.fill(std::mem::MaybeUninit::new(0x5a));
            assert!(
                unsafe {
                    prepare_native_id_lookup(
                        id_host,
                        QueryContext {
                            snapshot,
                            ..context
                        },
                        id_pointer,
                        LOCAL_COMMAND_ID.as_ptr(),
                        LOCAL_COMMAND_ID.len(),
                        true,
                    )
                }
                .is_err()
            );
            assert_eq!(unsafe { id_output[0].assume_init() }, 2);
            assert!(
                id_output[1..]
                    .iter()
                    .all(|word| unsafe { word.assume_init() } == 0x5a)
            );
        }
        assert_eq!(STRINGS_DROPPED.load(Ordering::SeqCst), 17);
        assert_eq!(COMMANDS_DROPPED.load(Ordering::SeqCst), 6);
        assert!(
            unsafe {
                prepare_native_id_lookup(
                    id_host,
                    denied,
                    id_pointer,
                    LOCAL_COMMAND_ID.as_ptr(),
                    LOCAL_COMMAND_ID.len(),
                    true,
                )
            }
            .unwrap()
        );
        assert_eq!(unsafe { id_output[0].assume_init() }, 2);
        let before = id_output;
        assert!(
            !unsafe {
                prepare_native_id_lookup(id_host, context, id_pointer, b"-5".as_ptr(), 2, true)
            }
            .unwrap()
        );
        assert!(
            id_output
                .iter()
                .zip(&before)
                .all(|(a, b)| unsafe { a.assume_init() == b.assume_init() })
        );
        assert_eq!(QUERIES.load(Ordering::SeqCst), 8);
    }
}
