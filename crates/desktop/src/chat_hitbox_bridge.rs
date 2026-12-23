//! Exact Win64 adapters for the diagnostic hitbox observer; no native ownership escapes.
//!
//! Installation must validate each concrete ABI/call site, initialize all originals while the
//! target is suspended, and keep this module and its callbacks process-pinned. ORIGINAL_CHILD_CFG
//! is the common CFG dispatcher returned by the checked call-site hook, never its incoming target.
//! Callbacks must contain panics; invalidation must be allocation-free, borrow-free and nonpanicking
//! even during SEH unwind. No Rust borrow spans an original native invocation.
#![cfg(all(windows, target_arch = "x86_64"))]

use std::{ffi::c_void, sync::atomic::AtomicUsize};
use windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_RECORD;

// Initialized once with Release stores before resuming native execution; never cleared/unloaded.
pub(crate) static ORIGINAL_PREPAINT: AtomicUsize = AtomicUsize::new(0);
pub(crate) static ORIGINAL_CHILD_CFG: AtomicUsize = AtomicUsize::new(0);
pub(crate) static ORIGINAL_PUBLISHER: AtomicUsize = AtomicUsize::new(0);
pub(crate) static ORIGINAL_REPLAY: AtomicUsize = AtomicUsize::new(0);
pub(crate) static ORIGINAL_DEFER: AtomicUsize = AtomicUsize::new(0);
pub(crate) static ORIGINAL_DEFER_CALL: AtomicUsize = AtomicUsize::new(0);
pub(crate) static ORIGINAL_NODE_CREATE: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    fn embercord_hitbox_div_enter(div: *mut c_void, window: *mut c_void, app: *mut c_void) -> u64;
    fn embercord_hitbox_div_exit(cookie: u64);
    fn embercord_hitbox_publisher_enter(
        out: *const c_void,
        window: *mut c_void,
        interactivity: usize,
    ) -> u64;
    fn embercord_hitbox_published(
        cookie: u64,
        out: *const c_void,
        window: *mut c_void,
        interactivity: usize,
    );
    fn embercord_hitbox_invalidate();
    fn embercord_hitbox_invalidate_reason(reason: u32);
    fn embercord_hitbox_barrier_enter(reason: u32) -> u64;
    fn embercord_hitbox_barrier_exit(cookie: u64);
    fn embercord_hitbox_barrier_unwind(cookie: u64);
    fn embercord_hitbox_node_created(tree: *mut c_void, node: usize);
    fn embercord_hitbox_replay_node_created(tree: *mut c_void, old_node: usize, new_node: usize);
    fn embercord_hitbox_replay_enter(
        out: *mut c_void,
        window: *mut c_void,
        ranges: *const c_void,
        storage: *mut c_void,
        mappings: *mut c_void,
    ) -> u64;
    fn embercord_hitbox_replay_exit(
        cookie: u64,
        out: *mut c_void,
        window: *mut c_void,
        mappings: *mut c_void,
    );
    fn embercord_hitbox_replay_unwind(cookie: u64);
}

// Entry addresses only: callers must not invoke these untyped declarations as ordinary functions.
unsafe extern "system" {
    pub(crate) fn embercord_hitbox_div_bridge();
    pub(crate) fn embercord_hitbox_publisher_bridge();
    pub(crate) fn embercord_hitbox_replay_bridge();
    pub(crate) fn embercord_hitbox_defer_bridge();
    pub(crate) fn embercord_hitbox_defer_call_bridge();
    pub(crate) fn embercord_hitbox_unsupported_bridge();
    pub(crate) fn embercord_hitbox_node_bridge();
    pub(crate) fn embercord_hitbox_replay_node_bridge();
}

// Same language-handler contract as native_effects: EXCEPTION_DISPOSITION ContinueSearch is 1,
// distinct from the __except filter constant 0. Read the SDK EXCEPTION_RECORD layout directly.
const CONTINUE_SEARCH: i32 = 1;
const UNWIND_FLAGS: u32 = 0x2 | 0x4 | 0x20 | 0x40;
unsafe extern "system" fn unwind(
    exception: *const EXCEPTION_RECORD,
    _establisher_frame: usize,
    _context: *mut c_void,
    _dispatcher: *mut c_void,
) -> i32 {
    // SAFETY: Windows supplies the live record; the parent invalidator has no native borrows.
    if exception.is_null() || unsafe { (*exception).ExceptionFlags } & UNWIND_FLAGS != 0 {
        unsafe { embercord_hitbox_invalidate() };
    }
    CONTINUE_SEARCH
}

// All three scoped adapters below use this exact fixed-RSP layout. Windows' EstablisherFrame is
// their post-prologue RSP (no frame register); no caller frame or native argument is dereferenced.
const BARRIER_STACK: usize = 0xe8;
const BARRIER_COOKIE: usize = 0xd0;
const BARRIER_ARMED: usize = 0xd8;
// Replay has exactly five arguments: +0x28 is not a sixth outgoing argument. Together with the
// GP/XMM gap and frame padding, these slots retain fresh invocation scalars across the native call.
const REPLAY_OUT: usize = 0x28;
const REPLAY_WINDOW: usize = 0x68;
const REPLAY_MAPPINGS: usize = 0xe0;
const PUBLISHER_OUT: usize = 0x28;
const PUBLISHER_WINDOW: usize = 0x68;
const PUBLISHER_INTERACTIVITY: usize = 0xe0;
unsafe extern "system" fn barrier_unwind(
    exception: *const EXCEPTION_RECORD,
    establisher_frame: usize,
    _context: *mut c_void,
    _dispatcher: *mut c_void,
) -> i32 {
    if exception.is_null() || unsafe { (*exception).ExceptionFlags } & UNWIND_FLAGS != 0 {
        if establisher_frame == 0 {
            unsafe { embercord_hitbox_invalidate() };
        } else {
            // SAFETY: only our fixed-layout .seh_proc entries register this language handler.
            // Disarm first so another cleanup observation cannot pop the same scalar cookie twice.
            let armed = (establisher_frame + BARRIER_ARMED) as *mut usize;
            if unsafe { armed.read_volatile() } != 0 {
                unsafe { armed.write_volatile(0) };
                let cookie = unsafe { ((establisher_frame + BARRIER_COOKIE) as *const u64).read() };
                unsafe { embercord_hitbox_barrier_unwind(cookie) };
            }
        }
    }
    CONTINUE_SEARCH
}

unsafe extern "system" fn replay_unwind_handler(
    exception: *const EXCEPTION_RECORD,
    establisher_frame: usize,
    _context: *mut c_void,
    _dispatcher: *mut c_void,
) -> i32 {
    if exception.is_null() || unsafe { (*exception).ExceptionFlags } & UNWIND_FLAGS != 0 {
        if establisher_frame == 0
            || establisher_frame & 15 != 0
            || establisher_frame.checked_add(BARRIER_STACK).is_none()
        {
            unsafe { embercord_hitbox_invalidate() };
        } else {
            // SAFETY: replay alone registers this handler, with the same fixed cookie/armed slots.
            let armed = (establisher_frame + BARRIER_ARMED) as *mut usize;
            if unsafe { armed.read_volatile() } == 1 {
                unsafe { armed.write_volatile(0) };
                let cookie = unsafe { ((establisher_frame + BARRIER_COOKIE) as *const u64).read() };
                unsafe { embercord_hitbox_replay_unwind(cookie) };
            } else {
                unsafe { embercord_hitbox_invalidate() };
            }
        }
    }
    CONTINUE_SEARCH
}

core::arch::global_asm!(
    r#"
    .text
    .globl embercord_hitbox_div_bridge
    .seh_proc embercord_hitbox_div_bridge
embercord_hitbox_div_bridge:
    sub rsp,0x78
    .seh_stackalloc 0x78
    .seh_handler {unwind},@unwind
    .seh_endprologue
    mov [rsp+0x20],rcx
    mov [rsp+0x28],rdx
    mov [rsp+0x30],r8
    mov [rsp+0x38],r9
    call {div_enter}
    mov [rsp+0x40],rax
    mov rcx,[rsp+0x20]
    mov rdx,[rsp+0x28]
    mov r8,[rsp+0x30]
    mov r9,[rsp+0x38]
    call qword ptr [rip+{prepaint}]
    mov [rsp+0x48],rax
    mov [rsp+0x50],rdx
    movdqu [rsp+0x60],xmm0
    mov rcx,[rsp+0x40]
    call {div_exit}
    mov rax,[rsp+0x48]
    mov rdx,[rsp+0x50]
    movdqu xmm0,[rsp+0x60]
    add rsp,0x78
    ret
    .seh_endproc

    .globl embercord_hitbox_defer_bridge
    .seh_proc embercord_hitbox_defer_bridge
embercord_hitbox_defer_bridge:
    sub rsp,0xc8
    .seh_stackalloc 0xc8
    .seh_endprologue
    mov [rsp+0x20],rax
    mov [rsp+0x28],rcx
    mov [rsp+0x30],rdx
    mov [rsp+0x38],r8
    mov [rsp+0x40],r9
    mov [rsp+0x48],r10
    mov [rsp+0x50],r11
    movdqu [rsp+0x60],xmm0
    movdqu [rsp+0x70],xmm1
    movdqu [rsp+0x80],xmm2
    movdqu [rsp+0x90],xmm3
    movdqu [rsp+0xa0],xmm4
    movdqu [rsp+0xb0],xmm5
    mov ecx,256
    call {invalidate_reason}
    mov rax,[rsp+0x20]
    mov rcx,[rsp+0x28]
    mov rdx,[rsp+0x30]
    mov r8,[rsp+0x38]
    mov r9,[rsp+0x40]
    mov r10,[rsp+0x48]
    mov r11,[rsp+0x50]
    movdqu xmm0,[rsp+0x60]
    movdqu xmm1,[rsp+0x70]
    movdqu xmm2,[rsp+0x80]
    movdqu xmm3,[rsp+0x90]
    movdqu xmm4,[rsp+0xa0]
    movdqu xmm5,[rsp+0xb0]
    add rsp,0xc8
    jmp qword ptr [rip+{defer}]
    .seh_endproc

"#,
    unwind = sym unwind,
    div_enter = sym embercord_hitbox_div_enter,
    div_exit = sym embercord_hitbox_div_exit,
    invalidate_reason = sym embercord_hitbox_invalidate_reason,
    prepaint = sym ORIGINAL_PREPAINT,
    defer = sym ORIGINAL_DEFER,
);

// Scoped calls are restricted to the proved stack-word counts: unsupported CFG calls (0),
// replay (1), and deferred mixed-float calls (2). Both saves include every Win64 volatile GP/XMM
// channel; no incoming RAX CFG target or opaque post-original value crosses a Rust callback live.
core::arch::global_asm!(
    r#"
    .macro hitbox_save_volatile
    mov [rsp+0x30],rax
    mov [rsp+0x38],rcx
    mov [rsp+0x40],rdx
    mov [rsp+0x48],r8
    mov [rsp+0x50],r9
    mov [rsp+0x58],r10
    mov [rsp+0x60],r11
    movdqu [rsp+0x70],xmm0
    movdqu [rsp+0x80],xmm1
    movdqu [rsp+0x90],xmm2
    movdqu [rsp+0xa0],xmm3
    movdqu [rsp+0xb0],xmm4
    movdqu [rsp+0xc0],xmm5
    .endm
    .macro hitbox_restore_volatile
    mov rax,[rsp+0x30]
    mov rcx,[rsp+0x38]
    mov rdx,[rsp+0x40]
    mov r8,[rsp+0x48]
    mov r9,[rsp+0x50]
    mov r10,[rsp+0x58]
    mov r11,[rsp+0x60]
    movdqu xmm0,[rsp+0x70]
    movdqu xmm1,[rsp+0x80]
    movdqu xmm2,[rsp+0x90]
    movdqu xmm3,[rsp+0xa0]
    movdqu xmm4,[rsp+0xb0]
    movdqu xmm5,[rsp+0xc0]
    .endm
    .macro hitbox_scoped_call name,original,reason,stack_words
    .globl \name
    .seh_proc \name
\name:
    sub rsp,{stack}
    .seh_stackalloc {stack}
    .seh_handler {handler},@unwind
    mov qword ptr [rsp+{armed}],0
    .seh_endprologue
    hitbox_save_volatile
    mov ecx,\reason
    call {enter}
    mov [rsp+{cookie}],rax
    mov qword ptr [rsp+{armed}],1
    .if \stack_words >= 1
    mov rax,[rsp+{stack}+0x28]
    mov [rsp+0x20],rax
    .endif
    .if \stack_words >= 2
    mov rax,[rsp+{stack}+0x30]
    mov [rsp+0x28],rax
    .endif
    hitbox_restore_volatile
    call qword ptr [rip+\original]
    hitbox_save_volatile
    mov qword ptr [rsp+{armed}],0
    mov rcx,[rsp+{cookie}]
    call {exit}
    hitbox_restore_volatile
    add rsp,{stack}
    ret
    .seh_endproc
    .endm
    .text
    hitbox_scoped_call embercord_hitbox_unsupported_bridge,{child_cfg},512,0
    hitbox_scoped_call embercord_hitbox_defer_call_bridge,{defer_call},256,2

    .globl embercord_hitbox_publisher_bridge
    .seh_proc embercord_hitbox_publisher_bridge
embercord_hitbox_publisher_bridge:
    sub rsp,{stack}
    .seh_stackalloc {stack}
    .seh_handler {node_handler},@unwind
    .seh_endprologue
    hitbox_save_volatile
    mov [rsp+{publisher_out}],rcx
    mov [rsp+{publisher_window}],rdx
    mov [rsp+{publisher_interactivity}],r15
    mov r8,r15
    call {publisher_enter}
    mov [rsp+{cookie}],rax
    hitbox_restore_volatile
    call qword ptr [rip+{publisher}]
    hitbox_save_volatile
    mov rcx,[rsp+{cookie}]
    mov rdx,[rsp+{publisher_out}]
    mov r8,[rsp+{publisher_window}]
    mov r9,[rsp+{publisher_interactivity}]
    call {published}
    hitbox_restore_volatile
    add rsp,{stack}
    ret
    .seh_endproc

    .globl embercord_hitbox_replay_bridge
    .seh_proc embercord_hitbox_replay_bridge
embercord_hitbox_replay_bridge:
    sub rsp,{stack}
    .seh_stackalloc {stack}
    .seh_handler {replay_handler},@unwind
    mov qword ptr [rsp+{armed}],0
    .seh_endprologue
    hitbox_save_volatile
    mov [rsp+{replay_out}],rcx
    mov [rsp+{replay_window}],rdx
    mov rax,[rsp+{stack}+0x28]
    mov [rsp+{replay_mappings}],rax
    mov [rsp+0x20],rax
    call {replay_enter}
    mov [rsp+{cookie}],rax
    mov qword ptr [rsp+{armed}],1
    mov rax,[rsp+{replay_mappings}]
    mov [rsp+0x20],rax
    hitbox_restore_volatile
    call qword ptr [rip+{replay}]
    hitbox_save_volatile
    mov qword ptr [rsp+{armed}],0
    mov rcx,[rsp+{cookie}]
    mov rdx,[rsp+{replay_out}]
    mov r8,[rsp+{replay_window}]
    mov r9,[rsp+{replay_mappings}]
    call {replay_exit}
    hitbox_restore_volatile
    add rsp,{stack}
    ret
    .seh_endproc

    .globl embercord_hitbox_node_bridge
    .seh_proc embercord_hitbox_node_bridge
embercord_hitbox_node_bridge:
    sub rsp,{stack}
    .seh_stackalloc {stack}
    .seh_handler {node_handler},@unwind
    .seh_endprologue
    hitbox_save_volatile
    mov [rsp+{cookie}],rcx
    call qword ptr [rip+{node_create}]
    hitbox_save_volatile
    mov rcx,[rsp+{cookie}]
    mov rdx,[rsp+0x30]
    call {node_created}
    hitbox_restore_volatile
    add rsp,{stack}
    ret
    .seh_endproc

    .globl embercord_hitbox_replay_node_bridge
    .seh_proc embercord_hitbox_replay_node_bridge
embercord_hitbox_replay_node_bridge:
    sub rsp,{stack}
    .seh_stackalloc {stack}
    .seh_handler {node_handler},@unwind
    .seh_endprologue
    hitbox_save_volatile
    mov [rsp+{cookie}],rcx
    mov [rsp+{armed}],r12
    call qword ptr [rip+{node_create}]
    hitbox_save_volatile
    mov rcx,[rsp+{cookie}]
    mov rdx,[rsp+{armed}]
    mov r8,[rsp+0x30]
    call {replay_node_created}
    hitbox_restore_volatile
    add rsp,{stack}
    ret
    .seh_endproc

    .purgem hitbox_scoped_call
    .purgem hitbox_restore_volatile
    .purgem hitbox_save_volatile
"#,
    stack = const BARRIER_STACK,
    cookie = const BARRIER_COOKIE,
    armed = const BARRIER_ARMED,
    handler = sym barrier_unwind,
    replay_handler = sym replay_unwind_handler,
    node_handler = sym unwind,
    enter = sym embercord_hitbox_barrier_enter,
    exit = sym embercord_hitbox_barrier_exit,
    replay = sym ORIGINAL_REPLAY,
    child_cfg = sym ORIGINAL_CHILD_CFG,
    defer_call = sym ORIGINAL_DEFER_CALL,
    publisher = sym ORIGINAL_PUBLISHER,
    publisher_enter = sym embercord_hitbox_publisher_enter,
    published = sym embercord_hitbox_published,
    publisher_out = const PUBLISHER_OUT,
    publisher_window = const PUBLISHER_WINDOW,
    publisher_interactivity = const PUBLISHER_INTERACTIVITY,
    node_create = sym ORIGINAL_NODE_CREATE,
    node_created = sym embercord_hitbox_node_created,
    replay_node_created = sym embercord_hitbox_replay_node_created,
    replay_enter = sym embercord_hitbox_replay_enter,
    replay_exit = sym embercord_hitbox_replay_exit,
    replay_out = const REPLAY_OUT,
    replay_window = const REPLAY_WINDOW,
    replay_mappings = const REPLAY_MAPPINGS,
);

#[cfg(all(test, feature = "native-development-hooks"))]
mod tests {
    use super::*;
    use std::{mem::offset_of, sync::atomic::Ordering};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, IMAGE_RUNTIME_FUNCTION_ENTRY, RtlLookupFunctionEntry,
    };

    // Same direct Win64 API binding as phoenix_hook's checked unwind helper. The SDK context and
    // runtime-function layouts are reused; enabling the optional Kernel bindings is unnecessary.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn RtlVirtualUnwind(
            kind: u32,
            base: u64,
            pc: u64,
            entry: *const IMAGE_RUNTIME_FUNCTION_ENTRY,
            context: *mut CONTEXT,
            data: *mut *mut c_void,
            frame: *mut u64,
            pointers: *mut c_void,
        ) -> *mut c_void;
    }

    #[repr(C)]
    #[derive(Default)]
    struct Fixture {
        calls: usize,
        cfg_calls: usize,
        cfg_target: usize,
        args: [usize; 4],
        selected: usize,
        old_node: usize,
        target: usize,
        volatile: [usize; 2],
        stack_args: [usize; 2],
        entry_stack: usize,
        expected_stack: usize,
        returned: [u64; 2],
        returned_volatile: [usize; 5],
        returned_xmm: [[u64; 2]; 6],
        xmm: [[u64; 2]; 6],
        input_xmm: [[u64; 2]; 6],
    }
    #[repr(C, align(16))]
    struct CleanupFrame([u64; BARRIER_STACK / 8 + 1]);

    // One local probe supplies both typed arguments and opaque mixed/stack arguments. Its only
    // callees are our bridges and the following in-process fixture leaves, never host code.
    core::arch::global_asm!(
        r#"
        .text
        .globl embercord_hitbox_fixture_guard
embercord_hitbox_fixture_guard:
        inc qword ptr [rcx+{cfg_calls}]
        mov [rcx+{cfg_target}],rax
        jmp rax

        .globl embercord_hitbox_fixture_original
embercord_hitbox_fixture_original:
        inc qword ptr [rcx+{calls}]
        mov [rcx+{args}],rcx
        mov [rcx+{args}+8],rdx
        mov [rcx+{args}+16],r8
        mov [rcx+{args}+24],r9
        mov [rcx+{selected}],r15
        mov [rcx+{old_node}],r12
        mov [rcx+{target}],rax
        mov [rcx+{volatile}],r10
        mov [rcx+{volatile}+8],r11
        movdqu [rcx+{xmm}],xmm0
        movdqu [rcx+{xmm}+16],xmm1
        movdqu [rcx+{xmm}+32],xmm2
        movdqu [rcx+{xmm}+48],xmm3
        movdqu [rcx+{xmm}+64],xmm4
        movdqu [rcx+{xmm}+80],xmm5
        mov [rcx+{entry_stack}],rsp
        mov rax,[rsp+0x28]
        mov [rcx+{stack_args}],rax
        mov rax,[rsp+0x30]
        mov [rcx+{stack_args}+8],rax
        movdqu xmm0,[rcx+{input_xmm}+80]
        movdqu xmm1,[rcx+{input_xmm}+64]
        movdqu xmm2,[rcx+{input_xmm}+48]
        movdqu xmm3,[rcx+{input_xmm}+32]
        movdqu xmm4,[rcx+{input_xmm}+16]
        movdqu xmm5,[rcx+{input_xmm}]
        mov rax,0x1122334455667788
        mov rdx,0x8877665544332211
        mov ecx,0x1111
        mov r8d,0x8888
        mov r9d,0x9999
        mov r10d,0xa0a0
        mov r11d,0xb0b0
        ret

        .globl embercord_hitbox_fixture_probe
        .seh_proc embercord_hitbox_fixture_probe
embercord_hitbox_fixture_probe:
        push r15
        .seh_pushreg r15
        push r12
        .seh_pushreg r12
        sub rsp,0x58
        .seh_stackalloc 0x58
        .seh_endprologue
        mov [rsp+0x30],rcx
        mov [rsp+0x38],rdx
        mov qword ptr [rsp+0x20],0x5555
        mov qword ptr [rsp+0x28],0x6666
        mov rcx,rdx
        mov edx,0x2222
        mov r8d,0x3333
        mov r9d,0x4444
        mov r15d,0x1515
        mov r12d,0x1212
        mov r10d,0xaaaa
        mov r11d,0xbbbb
        movdqu xmm0,[rcx+{input_xmm}]
        movdqu xmm1,[rcx+{input_xmm}+16]
        movdqu xmm2,[rcx+{input_xmm}+32]
        movdqu xmm3,[rcx+{input_xmm}+48]
        movdqu xmm4,[rcx+{input_xmm}+64]
        movdqu xmm5,[rcx+{input_xmm}+80]
        lea rax,[rsp-8]
        mov [rcx+{expected_stack}],rax
        lea rax,[rip+embercord_hitbox_fixture_original]
        call qword ptr [rsp+0x30]
        mov [rsp+0x40],r8
        mov r8,[rsp+0x38]
        mov [r8+{returned}],rax
        mov [r8+{returned}+8],rdx
        mov [r8+{returned_volatile}],rcx
        mov rax,[rsp+0x40]
        mov [r8+{returned_volatile}+8],rax
        mov [r8+{returned_volatile}+16],r9
        mov [r8+{returned_volatile}+24],r10
        mov [r8+{returned_volatile}+32],r11
        movdqu [r8+{returned_xmm}],xmm0
        movdqu [r8+{returned_xmm}+16],xmm1
        movdqu [r8+{returned_xmm}+32],xmm2
        movdqu [r8+{returned_xmm}+48],xmm3
        movdqu [r8+{returned_xmm}+64],xmm4
        movdqu [r8+{returned_xmm}+80],xmm5
        add rsp,0x58
        pop r12
        pop r15
        ret
        .seh_endproc
"#,
        calls = const offset_of!(Fixture, calls),
        cfg_calls = const offset_of!(Fixture, cfg_calls),
        cfg_target = const offset_of!(Fixture, cfg_target),
        args = const offset_of!(Fixture, args),
        selected = const offset_of!(Fixture, selected),
        old_node = const offset_of!(Fixture, old_node),
        target = const offset_of!(Fixture, target),
        volatile = const offset_of!(Fixture, volatile),
        stack_args = const offset_of!(Fixture, stack_args),
        entry_stack = const offset_of!(Fixture, entry_stack),
        expected_stack = const offset_of!(Fixture, expected_stack),
        returned = const offset_of!(Fixture, returned),
        returned_volatile = const offset_of!(Fixture, returned_volatile),
        returned_xmm = const offset_of!(Fixture, returned_xmm),
        xmm = const offset_of!(Fixture, xmm),
        input_xmm = const offset_of!(Fixture, input_xmm),
    );
    unsafe extern "system" {
        fn embercord_hitbox_fixture_original();
        fn embercord_hitbox_fixture_guard();
        fn embercord_hitbox_fixture_probe(bridge: usize, fixture: *mut Fixture);
    }

    struct Restore([usize; 7]);
    impl Drop for Restore {
        fn drop(&mut self) {
            for (slot, original) in [
                &ORIGINAL_PREPAINT,
                &ORIGINAL_CHILD_CFG,
                &ORIGINAL_PUBLISHER,
                &ORIGINAL_REPLAY,
                &ORIGINAL_DEFER,
                &ORIGINAL_DEFER_CALL,
                &ORIGINAL_NODE_CREATE,
            ]
            .into_iter()
            .zip(self.0)
            {
                slot.store(original, Ordering::Release);
            }
        }
    }

    #[test]
    fn exact_forwarding_and_unwind_cleanup() {
        // Default-inert runtime callbacks refuse before touching any supplied native pointer.
        assert!(!crate::chat_hitbox::available());
        assert_eq!(crate::chat_hitbox::barrier_state_for_test(), (0, false));
        let target = embercord_hitbox_fixture_original as *const () as usize;
        let guard = embercord_hitbox_fixture_guard as *const () as usize;
        let _restore = Restore([
            ORIGINAL_PREPAINT.swap(target, Ordering::AcqRel),
            ORIGINAL_CHILD_CFG.swap(guard, Ordering::AcqRel),
            ORIGINAL_PUBLISHER.swap(target, Ordering::AcqRel),
            ORIGINAL_REPLAY.swap(target, Ordering::AcqRel),
            ORIGINAL_DEFER.swap(target, Ordering::AcqRel),
            ORIGINAL_DEFER_CALL.swap(target, Ordering::AcqRel),
            ORIGINAL_NODE_CREATE.swap(target, Ordering::AcqRel),
        ]);
        assert_eq!(
            unsafe { embercord_hitbox_div_enter(1usize as _, 2usize as _, 3usize as _) },
            0
        );
        // bridge, CFG, stack words, complete volatile preservation, tail, integer argument count.
        for (bridge, guarded, stack_words, full, tail, argc) in [
            (
                embercord_hitbox_div_bridge as *const () as usize,
                false,
                0,
                false,
                false,
                3,
            ),
            (
                embercord_hitbox_publisher_bridge as *const () as usize,
                false,
                0,
                true,
                false,
                4,
            ),
            (
                embercord_hitbox_replay_bridge as *const () as usize,
                false,
                1,
                true,
                false,
                4,
            ),
            (
                embercord_hitbox_defer_bridge as *const () as usize,
                false,
                2,
                true,
                true,
                4,
            ),
            (
                embercord_hitbox_unsupported_bridge as *const () as usize,
                true,
                0,
                true,
                false,
                4,
            ),
            (
                embercord_hitbox_defer_call_bridge as *const () as usize,
                false,
                2,
                true,
                false,
                4,
            ),
            (
                embercord_hitbox_node_bridge as *const () as usize,
                false,
                0,
                true,
                false,
                1,
            ),
            (
                embercord_hitbox_replay_node_bridge as *const () as usize,
                false,
                0,
                true,
                false,
                1,
            ),
        ] {
            let mut f = Fixture {
                input_xmm: std::array::from_fn(|i| [0x100 + i as u64, 0x200 + i as u64]),
                ..Fixture::default()
            };
            let self_pointer = std::ptr::from_mut(&mut f) as usize;
            unsafe { embercord_hitbox_fixture_probe(bridge, &mut f) };
            assert_eq!(f.calls, 1);
            assert_eq!(f.cfg_calls, usize::from(guarded));
            assert_eq!(
                &f.args[..argc],
                &[self_pointer, 0x2222, 0x3333, 0x4444][..argc]
            );
            assert_eq!(f.selected, 0x1515);
            assert_eq!(f.old_node, 0x1212);
            assert_eq!(f.returned, [0x1122334455667788, 0x8877665544332211]);
            assert_eq!(f.returned_xmm[0], f.input_xmm[5]);
            if guarded {
                assert_eq!(f.cfg_target, target);
                assert_eq!(f.target, target);
            }
            assert_eq!(
                &f.stack_args[..stack_words],
                &[0x5555, 0x6666][..stack_words]
            );
            if full {
                assert_eq!(f.target, target);
                assert_eq!(f.volatile, [0xaaaa, 0xbbbb]);
                assert_eq!(f.xmm, f.input_xmm);
                assert_eq!(
                    f.returned_volatile,
                    [0x1111, 0x8888, 0x9999, 0xa0a0, 0xb0b0]
                );
                assert_eq!(f.returned_xmm, std::array::from_fn(|i| f.input_xmm[5 - i]));
            }
            if tail {
                assert_eq!(f.entry_stack, f.expected_stack);
            } else if full {
                assert_eq!(f.entry_stack, f.expected_stack - BARRIER_STACK - 8);
            }
            assert_eq!(crate::chat_hitbox::barrier_state_for_test(), (0, false));
        }

        // Inspect every linked handler-bearing PE record without raising a native exception.
        for (bridge, expected_handler) in [
            (
                embercord_hitbox_div_bridge as *const () as usize,
                unwind as *const () as usize,
            ),
            (
                embercord_hitbox_publisher_bridge as *const () as usize,
                unwind as *const () as usize,
            ),
            (
                embercord_hitbox_replay_bridge as *const () as usize,
                replay_unwind_handler as *const () as usize,
            ),
            (
                embercord_hitbox_unsupported_bridge as *const () as usize,
                barrier_unwind as *const () as usize,
            ),
            (
                embercord_hitbox_defer_call_bridge as *const () as usize,
                barrier_unwind as *const () as usize,
            ),
            (
                embercord_hitbox_node_bridge as *const () as usize,
                unwind as *const () as usize,
            ),
            (
                embercord_hitbox_replay_node_bridge as *const () as usize,
                unwind as *const () as usize,
            ),
        ] {
            let mut base = 0u64;
            let entry = unsafe {
                RtlLookupFunctionEntry(bridge as u64 + 8, &mut base, std::ptr::null_mut())
            };
            assert!(!entry.is_null());
            let info = unsafe {
                (base as usize + (*entry).Anonymous.UnwindInfoAddress as usize) as *const u8
            };
            assert_eq!(unsafe { *info } >> 3 & 3, 2, "termination-only handler");
            let count = unsafe { *info.add(2) } as usize;
            let handler_offset = 4 + ((count + 1) & !1) * 2;
            let handler =
                unsafe { std::ptr::read_unaligned(info.add(handler_offset).cast::<u32>()) };
            assert_eq!(base as usize + handler as usize, expected_handler);
            if expected_handler == barrier_unwind as *const () as usize
                || expected_handler == replay_unwind_handler as *const () as usize
                || bridge == embercord_hitbox_node_bridge as *const () as usize
                || bridge == embercord_hitbox_replay_node_bridge as *const () as usize
                || bridge == embercord_hitbox_publisher_bridge as *const () as usize
            {
                // Ask Windows to establish the frame from this actual record and a bounded local
                // stack. This also proves that cookie/armed are relative to the RSP we registered.
                let mut stack = CleanupFrame([0; BARRIER_STACK / 8 + 1]);
                stack.0[BARRIER_STACK / 8] = 0x1234;
                let stack_at = stack.0.as_mut_ptr() as u64;
                let pc = bridge as u64 + unsafe { *info.add(1) } as u64;
                let mut context = CONTEXT {
                    Rsp: stack_at,
                    Rip: pc,
                    ..Default::default()
                };
                let mut data = std::ptr::null_mut();
                let mut frame = 0;
                let found = unsafe {
                    RtlVirtualUnwind(
                        2,
                        base,
                        pc,
                        entry,
                        &mut context,
                        &mut data,
                        &mut frame,
                        std::ptr::null_mut(),
                    )
                };
                assert_eq!(found as usize, expected_handler);
                assert_eq!(frame, stack_at);
                assert_eq!(context.Rsp, stack_at + BARRIER_STACK as u64 + 8);
                assert_eq!(context.Rip, 0x1234);
            }
        }
        // SDK EXCEPTION_UNWINDING (windows-sys SystemServices) is 0x2; that optional module is not
        // enabled by this crate. Match the established native_effects fixture and SDK record type.
        let record = EXCEPTION_RECORD {
            ExceptionFlags: 0x2,
            ..Default::default()
        };
        assert_eq!(
            unsafe { unwind(&record, 0, std::ptr::null_mut(), std::ptr::null_mut()) },
            CONTINUE_SEARCH
        );
        assert!(!crate::chat_hitbox::snapshot().eligible);

        // An inner replay frame unwinds under a live outer barrier. Its armed slot permits exactly
        // one cookie pop; normal exit then balances the outer scope. No receipt reads occur while
        // the native runtime is unconfigured, even when the invocation has no usable mappings.
        let outer = unsafe { embercord_hitbox_barrier_enter(512) };
        let inner = unsafe {
            embercord_hitbox_replay_enter(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_ne!(outer, 0);
        assert_ne!(inner, 0);
        assert_eq!(crate::chat_hitbox::barrier_state_for_test(), (2, false));
        let mut frame = CleanupFrame([0; BARRIER_STACK / 8 + 1]);
        frame.0[BARRIER_COOKIE / 8] = inner;
        frame.0[BARRIER_ARMED / 8] = 1;
        let establisher = frame.0.as_mut_ptr() as usize;
        let search = EXCEPTION_RECORD::default();
        assert_eq!(
            unsafe {
                replay_unwind_handler(
                    &search,
                    establisher,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            CONTINUE_SEARCH
        );
        assert_eq!(frame.0[BARRIER_ARMED / 8], 1);
        assert_eq!(crate::chat_hitbox::barrier_state_for_test(), (2, false));
        for _ in 0..2 {
            assert_eq!(
                unsafe {
                    replay_unwind_handler(
                        &record,
                        establisher,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                },
                CONTINUE_SEARCH
            );
            assert_eq!(frame.0[BARRIER_ARMED / 8], 0);
            assert_eq!(crate::chat_hitbox::barrier_state_for_test(), (1, false));
        }
        unsafe { embercord_hitbox_barrier_exit(outer) };
        assert_eq!(crate::chat_hitbox::barrier_state_for_test(), (0, false));
    }
}
