//! Optional App-only effect observer using the checked shared Win64 unwind trampoline.
//! Mechanical support does not establish live/all-Window/source modal acceptance.
#![cfg(all(windows, target_arch = "x86_64"))]
use crate::{
    modal_layers_locators, native_effect_locators as locators, reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, pattern::Pattern};
use std::{
    cell::Cell,
    ffi::c_void,
    panic::AssertUnwindSafe,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_RECORD;

type Census = Vec<crate::modal_presence::Snapshot>;
/// All native guards must drop before returning. The result contains owned scalars only.
pub(crate) type Collect = unsafe fn(*mut c_void) -> Option<Census>;
pub(crate) type Publish = fn(Census);
#[derive(Clone, Copy)]
pub(crate) struct Prepared {
    metadata: locators::Metadata,
}
#[derive(Clone, Copy)]
struct Configuration {
    queue: locators::Queue,
    collect: Collect,
    publish: Publish,
}
static CONFIGURATION: OnceLock<Configuration> = OnceLock::new();
#[unsafe(no_mangle)]
static EMBERCORD_NATIVE_EFFECT_DRAIN: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Idle,
    Original,
    Collecting,
}
#[derive(Clone, Copy, Debug)]
struct Activation {
    app: usize,
    depth: u32,
    cookie: u64,
    next: u64,
    phase: Phase,
    poisoned: bool,
}
impl Activation {
    const EMPTY: Self = Self {
        app: 0,
        depth: 0,
        cookie: 0,
        next: 0,
        phase: Phase::Idle,
        poisoned: false,
    };
    fn clear(self) -> Self {
        Self {
            next: self.next,
            poisoned: self.poisoned,
            ..Self::EMPTY
        }
    }
}
thread_local! { static ACTIVATION: Cell<Activation> = const { Cell::new(Activation::EMPTY) }; }
fn abandon() {
    // No host call, allocation, callback, native pointer access or panic in unwind cleanup.
    let _ = ACTIVATION.try_with(|slot| {
        let current = slot.get();
        slot.set(Activation {
            poisoned: true,
            ..current.clear()
        });
    });
}
fn contained<T>(f: impl FnOnce() -> T) -> Option<T> {
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => Some(value),
        Err(payload) => {
            // A user-defined panic payload's destructor must not unwind across this native ABI.
            std::mem::forget(payload);
            abandon();
            None
        }
    }
}
fn enter(app: *mut c_void) -> u64 {
    if app.is_null() || CONFIGURATION.get().is_none() {
        abandon();
        return 0;
    }
    ACTIVATION
        .try_with(|slot| {
            let mut state = slot.get();
            if state.poisoned {
                return 0;
            }
            // Reentry from either the native original or our collector invalidates the whole attempt.
            // Do not restore an outer App after a nested different-App activation returns.
            if state.depth != 0 || state.phase != Phase::Idle || state.app != 0 {
                abandon();
                return 0;
            }
            let Some(cookie) = state.next.checked_add(1) else {
                abandon();
                return 0;
            };
            state.app = app as usize;
            state.depth = 1;
            state.next = cookie;
            state.cookie = cookie;
            state.phase = Phase::Original;
            slot.set(state);
            cookie
        })
        .unwrap_or(0)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Descriptor {
    capacity: usize,
    pointer: usize,
    head: usize,
    length: usize,
}
fn read_word(app: usize, offset: usize) -> Option<usize> {
    let at = app.checked_add(offset)?;
    let bytes = phoenix_hook::x86::read_memory(at, size_of::<usize>())?;
    Some(usize::from_ne_bytes(bytes.as_slice().try_into().ok()?))
}
fn empty(queue: locators::Queue, app: usize) -> Option<Descriptor> {
    let d = Descriptor {
        capacity: read_word(app, queue.capacity)?,
        pointer: read_word(app, queue.pointer)?,
        head: read_word(app, queue.head)?,
        length: read_word(app, queue.length)?,
    };
    if queue.stride != 64 || d.length != 0 || d.capacity > 4096 {
        return None;
    }
    if d.capacity == 0 {
        if d.head != 0 {
            return None;
        }
    } else if d.head >= d.capacity
        || d.pointer == 0
        || d.pointer % 8 != 0
        || d.pointer
            .checked_add(d.capacity.checked_mul(queue.stride)?)
            .is_none()
    {
        return None;
    }
    Some(d)
}
fn current(app: usize, cookie: u64, phase: Phase) -> bool {
    cookie != 0
        && ACTIVATION
            .try_with(|slot| {
                let s = slot.get();
                !s.poisoned
                    && s.depth == 1
                    && s.app == app
                    && s.cookie == cookie
                    && s.phase == phase
            })
            .unwrap_or(false)
}
fn clear() {
    let _ = ACTIVATION.try_with(|slot| slot.set(slot.get().clear()));
}
fn finish(app: *mut c_void, cookie: u64) {
    let Some(configuration) = CONFIGURATION.get().copied() else {
        abandon();
        return;
    };
    if !current(app as usize, cookie, Phase::Original) {
        abandon();
        return;
    }
    let Some(before) = empty(configuration.queue, app as usize) else {
        abandon();
        return;
    };
    let phase_set = ACTIVATION
        .try_with(|slot| {
            let mut state = slot.get();
            state.phase = Phase::Collecting;
            slot.set(state);
        })
        .is_ok();
    if !phase_set {
        abandon();
        return;
    }
    // SAFETY: this is the original caller's same-thread App borrow, still on this wrapper stack.
    // The concrete collector's contract requires native guards to drop before returning scalars.
    let result = unsafe { (configuration.collect)(app) };
    if !current(app as usize, cookie, Phase::Collecting)
        || empty(configuration.queue, app as usize) != Some(before)
    {
        abandon();
        return;
    }
    // Publication gets no native pointer; no App survives the completed wrapper activation.
    clear();
    if let Some(owned) = result {
        (configuration.publish)(owned);
    }
}
#[unsafe(no_mangle)]
extern "system" fn embercord_native_effects_enter(app: *mut c_void) -> u64 {
    contained(|| enter(app)).unwrap_or(0)
}
#[unsafe(no_mangle)]
extern "system" fn embercord_native_effects_finish(app: *mut c_void, cookie: u64) {
    let _ = contained(|| finish(app, cookie));
}

// Win64 EXCEPTION_DISPOSITION::ExceptionContinueSearch = 1. This is NOT the
// __except-filter EXCEPTION_CONTINUE_SEARCH constant (0). Checked against windows-sys 0.61.2.
const CONTINUE_SEARCH: i32 = 1;
const UNWIND_FLAGS: u32 = 0x2 | 0x4 | 0x20 | 0x40;
#[unsafe(no_mangle)]
unsafe extern "system" fn embercord_native_effects_unwind(
    exception: *const EXCEPTION_RECORD,
    _establisher_frame: usize,
    _context: *mut c_void,
    _dispatcher: *mut c_void,
) -> i32 {
    // SAFETY: Windows supplies a live EXCEPTION_RECORD to a registered language handler.
    if exception.is_null() || unsafe { (*exception).ExceptionFlags } & UNWIND_FLAGS != 0 {
        abandon();
    }
    // Never catch the host exception, edit its context/record, call native code or resume execution.
    CONTINUE_SEARCH
}

core::arch::global_asm!(
    ".text",
    ".globl embercord_native_effects_bridge",
    ".seh_proc embercord_native_effects_bridge",
    "embercord_native_effects_bridge:",
    "sub rsp,0x78",
    ".seh_stackalloc 0x78",
    ".seh_handler embercord_native_effects_unwind,@unwind",
    ".seh_endprologue",
    "mov [rsp+0x20],rcx",
    "mov [rsp+0x28],rdx",
    "mov [rsp+0x30],r8",
    "mov [rsp+0x38],r9",
    "call embercord_native_effects_enter",
    "mov [rsp+0x40],rax",
    "mov rcx,[rsp+0x20]",
    "mov rdx,[rsp+0x28]",
    "mov r8,[rsp+0x30]",
    "mov r9,[rsp+0x38]",
    // Exactly one original invocation; native exceptions never enter catch_unwind.
    "call qword ptr [rip+EMBERCORD_NATIVE_EFFECT_DRAIN]",
    "mov [rsp+0x48],rax",
    "mov [rsp+0x50],rdx",
    "movdqu [rsp+0x60],xmm0",
    "mov rcx,[rsp+0x20]",
    "mov rdx,[rsp+0x40]",
    "call embercord_native_effects_finish",
    "mov rax,[rsp+0x48]",
    "mov rdx,[rsp+0x50]",
    "movdqu xmm0,[rsp+0x60]",
    "add rsp,0x78",
    "ret",
    ".seh_endproc",
);
unsafe extern "system" {
    fn embercord_native_effects_bridge();
}

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    layers: &modal_layers_locators::Metadata,
) -> Result<Prepared, String> {
    let metadata = locators::locate(scan, layers)?;
    if metadata.continuation != locators::Continuation::ClobberR11Verified {
        return Err("Native effect observer requires the R11 continuation proof".into());
    }
    Ok(Prepared { metadata })
}
pub(crate) fn attachment_unavailable() -> Option<&'static str> {
    None
}
/// # Safety
/// Suspended pre-entry only. All callbacks and DLL code must remain process-pinned.
/// Optional observation only; the caller separately decides whether to activate this shared hook.
pub(crate) unsafe fn attach(
    image: &Image<'static>,
    prepared: Prepared,
    collect: Collect,
    publish: Publish,
) -> Result<(), String> {
    if let Some(reason) = attachment_unavailable() {
        return Err(reason.into());
    }
    let m = prepared.metadata;
    if m.signature != locators::Signature::AppRcx
        || m.continuation != locators::Continuation::ClobberR11Verified
        || image.read(m.drain, 19) != Some(m.prologue.as_slice())
    {
        return Err("Native effect observer entry changed".into());
    }
    CONFIGURATION
        .set(Configuration {
            queue: m.queue,
            collect,
            publish,
        })
        .map_err(|_| "Native effect observer already configured")?;
    // SAFETY: pre-entry suspension is guaranteed by the caller; the locator proves whole-prefix
    // instructions and that the checked MOV R11 / JMP R11 continuation cannot consume incoming R11.
    // The shared helper validates/registers/tests its unwind information before patching the entry.
    let original = unsafe {
        image.hook_entry_unwind_checked(
            m.drain,
            Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??"),
            19,
            embercord_native_effects_bridge as *const () as usize,
        )
    }
    .map_err(|e| match e {
        phoenix_hook::Error::Attach { message, .. } => {
            format!("Native effect trampoline: {message}")
        }
        phoenix_hook::Error::CodeWrite(_) => "Native effect entry code write failed".to_owned(),
        _ => "Native effect checked attachment failed".to_owned(),
    })?;
    EMBERCORD_NATIVE_EFFECT_DRAIN.store(original, Ordering::Release);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Diagnostics::Debug::RtlLookupFunctionEntry;
    static PUBLISHED: AtomicUsize = AtomicUsize::new(0);
    #[repr(C)]
    struct Fixture {
        capacity: usize,
        pointer: usize,
        head: usize,
        length: usize,
        calls: usize,
    }
    #[repr(C)]
    #[derive(Default)]
    struct Results {
        rax: u64,
        rdx: u64,
        xmm0: [u64; 2],
    }
    core::arch::global_asm!(
        ".text",
        ".globl embercord_effect_fixture_original",
        "embercord_effect_fixture_original:",
        "inc qword ptr [rcx+0x20]",
        "mov rax,0x1122334455667788",
        "mov rdx,0x8877665544332211",
        "movq xmm0,rax",
        "punpcklqdq xmm0,xmm0",
        "ret",
        ".globl embercord_effect_fixture_probe",
        ".seh_proc embercord_effect_fixture_probe",
        "embercord_effect_fixture_probe:",
        "sub rsp,0x38",
        ".seh_stackalloc 0x38",
        ".seh_endprologue",
        "mov [rsp+0x20],rdx",
        "call embercord_native_effects_bridge",
        "mov r8,[rsp+0x20]",
        "mov [r8],rax",
        "mov [r8+8],rdx",
        "movdqu [r8+0x10],xmm0",
        "add rsp,0x38",
        "ret",
        ".seh_endproc",
    );
    unsafe extern "system" {
        fn embercord_effect_fixture_original();
        fn embercord_effect_fixture_probe(app: *mut c_void, result: *mut Results);
    }
    unsafe fn collect(app: *mut c_void) -> Option<Census> {
        assert_eq!(unsafe { &*app.cast::<Fixture>() }.calls, 1);
        assert!(ACTIVATION.with(|s| s.get().phase == Phase::Collecting));
        Some(Vec::new())
    }
    fn publish(result: Census) {
        assert!(result.is_empty());
        assert!(ACTIVATION.with(|s| s.get().app == 0 && s.get().depth == 0));
        PUBLISHED.fetch_add(1, Ordering::Relaxed);
    }
    #[test]
    fn bridge_forwarding_phase_and_unwind_cleanup() {
        CONFIGURATION
            .set(Configuration {
                queue: locators::Queue {
                    capacity: 0,
                    pointer: 8,
                    head: 16,
                    length: 24,
                    stride: 64,
                },
                collect,
                publish,
            })
            .ok()
            .expect("single fixture configuration");
        EMBERCORD_NATIVE_EFFECT_DRAIN.store(
            embercord_effect_fixture_original as *const () as usize,
            Ordering::Release,
        );
        let mut fixture = Fixture {
            capacity: 0,
            pointer: 0,
            head: 0,
            length: 0,
            calls: 0,
        };
        let app = std::ptr::from_mut(&mut fixture).cast();
        let mut results = Results::default();
        unsafe { embercord_effect_fixture_probe(app, &mut results) };
        assert_eq!(fixture.calls, 1);
        assert_eq!(results.rax, 0x1122334455667788);
        assert_eq!(results.rdx, 0x8877665544332211);
        assert_eq!(results.xmm0, [results.rax; 2]);
        assert_eq!(PUBLISHED.load(Ordering::Relaxed), 1);

        // Inspect this fixture's real loaded PE unwind record; do not raise a native exception.
        let mut base = 0u64;
        let entry = unsafe {
            RtlLookupFunctionEntry(
                embercord_native_effects_bridge as *const () as u64 + 8,
                &mut base,
                std::ptr::null_mut(),
            )
        };
        assert!(!entry.is_null());
        let unwind =
            unsafe { (base as usize + (*entry).Anonymous.UnwindInfoAddress as usize) as *const u8 };
        let flags = unsafe { *unwind } >> 3;
        assert_eq!(
            flags & 0x3,
            0x2,
            "termination-only, no exception search handler"
        );
        let count = unsafe { *unwind.add(2) } as usize;
        let handler_offset = 4 + ((count + 1) & !1) * 2;
        let handler_rva =
            unsafe { std::ptr::read_unaligned(unwind.add(handler_offset).cast::<u32>()) };
        assert_eq!(
            base as usize + handler_rva as usize,
            embercord_native_effects_unwind as *const () as usize
        );

        let outer = enter(app);
        assert_ne!(outer, 0);
        let mut other = Fixture {
            capacity: 0,
            pointer: 0,
            head: 0,
            length: 0,
            calls: 0,
        };
        assert_eq!(enter(std::ptr::from_mut(&mut other).cast()), 0);
        assert!(ACTIVATION.with(|s| s.get().poisoned && s.get().app == 0 && s.get().depth == 0));
        finish(app, outer);
        assert_eq!(PUBLISHED.load(Ordering::Relaxed), 1);
        // Only the fixture resets permanent poison to independently inspect the unwind cleanup.
        ACTIVATION.with(|s| s.set(Activation::EMPTY));
        let cookie = enter(app);
        assert_ne!(cookie, 0);
        let mut record = EXCEPTION_RECORD::default();
        assert_eq!(
            unsafe {
                embercord_native_effects_unwind(
                    &record,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            1
        );
        assert!(current(app as usize, cookie, Phase::Original));
        record.ExceptionFlags = 0x2;
        assert_eq!(
            unsafe {
                embercord_native_effects_unwind(
                    &record,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            1
        );
        assert!(ACTIVATION.with(|s| {
            let a = s.get();
            a.app == 0 && a.depth == 0 && a.cookie == 0 && a.poisoned
        }));
        finish(app, cookie);
        assert_eq!(PUBLISHED.load(Ordering::Relaxed), 1);
        assert!(attachment_unavailable().is_none());
    }
}
