//! Win64 transport around the shared four-argument dispatcher. Native return values stay
//! in assembly across Rust bookkeeping: no invented scalar/tuple return convention.
use super::{native, scope::Frame};
use crate::composer_lifecycle::receiver::ButtonOwner;
use std::{ffi::c_void, sync::atomic::AtomicUsize};

#[repr(C)]
pub(super) struct Record {
    pub previous: Option<Frame<ButtonOwner>>,
    pub entered: bool,
}
pub(super) static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
const RECORD: usize = 0x70;
// At entry RSP is8 mod16. Keep shadow space, argument saves, native RAX/RDX/XMM0/1,
// and the opaque Rust observation record separate, with aligned call sites.
const FRAME_BYTES: usize = (RECORD + size_of::<Record>() + 15) / 16 * 16 + 8;
const _: () = assert!(align_of::<Record>() <= 16);

core::arch::global_asm!(
    ".text", ".p2align 4", ".globl embercord_mouse_dispatch_entry",
    ".seh_proc embercord_mouse_dispatch_entry",
    "embercord_mouse_dispatch_entry:",
    "sub rsp,{frame}", ".seh_stackalloc {frame}",
    ".seh_handler {unwind},@unwind", ".seh_endprologue",
    "mov [rsp+0x20],rcx", "mov [rsp+0x28],rdx",
    "mov [rsp+0x30],r8", "mov [rsp+0x38],r9",
    "lea rcx,[rsp+{record}]", "call {enter}",
    "mov rcx,[rsp+0x20]", "mov rdx,[rsp+0x28]",
    "mov r8,[rsp+0x30]", "mov r9,[rsp+0x38]",
    // Exactly one native call, outside Rust catch_unwind, with its original four arguments.
    "call qword ptr [rip+{original}]",
    "mov [rsp+0x40],rax", "mov [rsp+0x48],rdx",
    "movdqu [rsp+0x50],xmm0", "movdqu [rsp+0x60],xmm1",
    "lea rcx,[rsp+{record}]", "mov rdx,[rsp+0x20]", "mov r8,[rsp+0x38]",
    "call {finish}",
    "mov rax,[rsp+0x40]", "mov rdx,[rsp+0x48]",
    "movdqu xmm0,[rsp+0x50]", "movdqu xmm1,[rsp+0x60]",
    "add rsp,{frame}", "ret", ".seh_endproc",
    frame = const FRAME_BYTES, record = const RECORD,
    original = sym ORIGINAL, enter = sym native::enter, finish = sym native::finish,
    unwind = sym unwind,
);
unsafe extern "C" {
    fn embercord_mouse_dispatch_entry();
}
pub(super) fn entry() -> usize {
    embercord_mouse_dispatch_entry as *const () as usize
}

unsafe extern "system" fn unwind(
    exception: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_RECORD,
    _frame: usize,
    _context: *mut c_void,
    _dispatcher: *mut c_void,
) -> i32 {
    const UNWIND_FLAGS: u32 = 0x2 | 0x4 | 0x20 | 0x40;
    if exception.is_null() || unsafe { (*exception).ExceptionFlags } & UNWIND_FLAGS != 0 {
        native::abandon();
    }
    // EXCEPTION_DISPOSITION::ExceptionContinueSearch, not the __except filter constant.
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    #[repr(C)]
    #[derive(Default, Debug, Eq, PartialEq)]
    struct Returns {
        rax: usize,
        rdx: usize,
        xmm0: [u64; 2],
        xmm1: [u64; 2],
    }
    core::arch::global_asm!(
        ".text", ".globl embercord_mouse_fixture", "embercord_mouse_fixture:",
        "mov [rcx],rdx", "mov [rcx+8],r8", "mov [rcx+16],r9",
        "mov rax,0x1122334455667788", "mov rdx,0x8877665544332211",
        "pcmpeqd xmm0,xmm0", "pxor xmm1,xmm1", "ret",
        ".globl embercord_mouse_fixture_invoke", ".seh_proc embercord_mouse_fixture_invoke",
        "embercord_mouse_fixture_invoke:", "push rbx", ".seh_pushreg rbx",
        "sub rsp,0x20", ".seh_stackalloc 0x20", ".seh_endprologue",
        // out,window,event,vtable,app -> original four native arguments.
        "mov rbx,rcx", "mov rcx,rdx", "mov rdx,r8", "mov r8,r9", "mov r9,[rsp+0x50]",
        "call {entry}", "mov [rbx],rax", "mov [rbx+8],rdx",
        "movdqu [rbx+16],xmm0", "movdqu [rbx+32],xmm1",
        "add rsp,0x20", "pop rbx", "ret", ".seh_endproc",
        entry = sym embercord_mouse_dispatch_entry,
    );
    unsafe extern "C" {
        fn embercord_mouse_fixture();
        fn embercord_mouse_fixture_invoke(
            out: *mut Returns,
            window: *mut usize,
            event: usize,
            vtable: usize,
            app: usize,
        );
    }
    #[test]
    fn preserves_arguments_and_native_return_channels_across_bookkeeping() {
        ORIGINAL.store(
            embercord_mouse_fixture as *const () as usize,
            Ordering::Release,
        );
        for enabled in [false, true] {
            native::READY.store(enabled, Ordering::Release);
            let mut observed = [0usize; 3];
            let mut result = Returns::default();
            unsafe {
                embercord_mouse_fixture_invoke(&raw mut result, observed.as_mut_ptr(), 11, 22, 33)
            };
            assert_eq!(observed, [11, 22, 33]);
            assert_eq!(
                result,
                Returns {
                    rax: 0x1122334455667788,
                    rdx: 0x8877665544332211,
                    xmm0: [u64::MAX; 2],
                    xmm1: [0; 2]
                }
            );
        }
        native::READY.store(false, Ordering::Release);
        ORIGINAL.store(0, Ordering::Release);
        let images = unsafe { phoenix_hook::image::Image::loaded() };
        assert!(images.iter().any(|image| {
            image
                .function_bounds(entry())
                .is_some_and(|(start, end)| start == entry() && end > start)
        }));
    }
}
