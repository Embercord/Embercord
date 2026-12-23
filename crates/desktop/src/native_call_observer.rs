//! Win64 pre-call observation with an unchanged native return path. No hook is installed here.
#![cfg(all(windows, target_arch = "x86_64"))]
use std::sync::atomic::{AtomicUsize, Ordering};

/// Saved volatile channels and the original incoming RSP, including its caller return address.
/// The observer may borrow native stack arguments at rsp+28h onward only with separate ABI proof.
#[repr(C)]
pub(crate) struct Arguments {
    pub rax: usize,
    pub rcx: usize,
    pub rdx: usize,
    pub r8: usize,
    pub r9: usize,
    pub r10: usize,
    pub r11: usize,
    pub rsp: usize,
    pub xmm: [[u64; 2]; 6],
    pub rsi: usize,
    pub r15: usize,
    pub rdi: usize,
}
// Only our Rust dispatcher calls this pointer. Keep Rust unwind semantics inside its catch;
// an extern-C observer would abort before that outer catch could receive a panic.
pub(crate) type Observer = unsafe fn(&Arguments);
const SLOTS: usize = 21;
static ORIGINALS: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
static OBSERVERS: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];

/// Reserve a slot before any call-site publication. Slots/code must stay pinned after attachment.
/// # Safety
/// Original is the validated direct target of every call sharing this slot. Observer contains its
/// own panics and borrows only arguments separately proved for those native call sites.
pub(crate) unsafe fn configure(
    slot: usize,
    original: usize,
    observer: Observer,
) -> Result<usize, String> {
    let target = ORIGINALS
        .get(slot)
        .ok_or("native call observer slot out of range")?;
    if original == 0 {
        return Err("native call observer original is null".into());
    }
    target
        .compare_exchange(0, original, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| "native call observer slot already reserved")?;
    OBSERVERS[slot].store(observer as *const () as usize, Ordering::Release);
    entry(slot).ok_or_else(|| "native call observer entry is missing".into())
}
unsafe extern "C" fn dispatch(slot: usize, arguments: &Arguments) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(observer) = OBSERVERS
            .get(slot)
            .map(|p| p.load(Ordering::Acquire))
            .filter(|&p| p != 0)
        else {
            return;
        };
        // SAFETY: configure publishes a typed observer before this bridge can be installed.
        unsafe { std::mem::transmute::<usize, Observer>(observer)(arguments) };
    }));
}

// Entry RSP is 8mod16. The d8h frame contains 20h shadow + b8h Arguments.
// Every native stack argument and return address stays at its original address. Once the
// frame is removed, a tail jump gives the native callee exactly its original caller/unwind path.
// No native result passes through Rust or through another bridge frame.
const FRAME: usize = 0xd8;
const _: () = assert!(size_of::<Arguments>() == 0xb8);
core::arch::global_asm!(r#"
    .text
    .macro embercord_call_observer name,slot
    .p2align 4
    .globl \name
    .seh_proc \name
\name:
    sub rsp,0xd8
    .seh_stackalloc 0xd8
    .seh_endprologue
    mov [rsp+0x20],rax
    mov [rsp+0x28],rcx
    mov [rsp+0x30],rdx
    mov [rsp+0x38],r8
    mov [rsp+0x40],r9
    mov [rsp+0x48],r10
    mov [rsp+0x50],r11
    lea rax,[rsp+0xd8]
    mov [rsp+0x58],rax
    movdqu [rsp+0x60],xmm0
    movdqu [rsp+0x70],xmm1
    movdqu [rsp+0x80],xmm2
    movdqu [rsp+0x90],xmm3
    movdqu [rsp+0xa0],xmm4
    movdqu [rsp+0xb0],xmm5
    mov [rsp+0xc0],rsi
    mov [rsp+0xc8],r15
    mov [rsp+0xd0],rdi
    mov ecx,\slot
    lea rdx,[rsp+0x20]
    call {dispatch}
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
    add rsp,0xd8
    jmp qword ptr [rip+{originals}+8*\slot]
    .seh_endproc
    .endm
    embercord_call_observer embercord_call_observer_0,0
    embercord_call_observer embercord_call_observer_1,1
    embercord_call_observer embercord_call_observer_2,2
    embercord_call_observer embercord_call_observer_3,3
    embercord_call_observer embercord_call_observer_4,4
    embercord_call_observer embercord_call_observer_5,5
    embercord_call_observer embercord_call_observer_6,6
    embercord_call_observer embercord_call_observer_7,7
    embercord_call_observer embercord_call_observer_8,8
    embercord_call_observer embercord_call_observer_9,9
    embercord_call_observer embercord_call_observer_10,10
    embercord_call_observer embercord_call_observer_11,11
    embercord_call_observer embercord_call_observer_12,12
    embercord_call_observer embercord_call_observer_13,13
    embercord_call_observer embercord_call_observer_14,14
    embercord_call_observer embercord_call_observer_15,15
    embercord_call_observer embercord_call_observer_16,16
    embercord_call_observer embercord_call_observer_17,17
    embercord_call_observer embercord_call_observer_18,18
    embercord_call_observer embercord_call_observer_19,19
    embercord_call_observer embercord_call_observer_20,20
    .purgem embercord_call_observer
"#, dispatch=sym dispatch, originals=sym ORIGINALS);
unsafe extern "C" {
    fn embercord_call_observer_0();
    fn embercord_call_observer_1();
    fn embercord_call_observer_2();
    fn embercord_call_observer_3();
    fn embercord_call_observer_4();
    fn embercord_call_observer_5();
    fn embercord_call_observer_6();
    fn embercord_call_observer_7();
    fn embercord_call_observer_8();
    fn embercord_call_observer_9();
    fn embercord_call_observer_10();
    fn embercord_call_observer_11();
    fn embercord_call_observer_12();
    fn embercord_call_observer_13();
    fn embercord_call_observer_14();
    fn embercord_call_observer_15();
    fn embercord_call_observer_16();
    fn embercord_call_observer_17();
    fn embercord_call_observer_18();
    fn embercord_call_observer_19();
    fn embercord_call_observer_20();
}
pub(crate) fn entry(slot: usize) -> Option<usize> {
    [
        embercord_call_observer_0 as *const () as usize,
        embercord_call_observer_1 as *const () as usize,
        embercord_call_observer_2 as *const () as usize,
        embercord_call_observer_3 as *const () as usize,
        embercord_call_observer_4 as *const () as usize,
        embercord_call_observer_5 as *const () as usize,
        embercord_call_observer_6 as *const () as usize,
        embercord_call_observer_7 as *const () as usize,
        embercord_call_observer_8 as *const () as usize,
        embercord_call_observer_9 as *const () as usize,
        embercord_call_observer_10 as *const () as usize,
        embercord_call_observer_11 as *const () as usize,
        embercord_call_observer_12 as *const () as usize,
        embercord_call_observer_13 as *const () as usize,
        embercord_call_observer_14 as *const () as usize,
        embercord_call_observer_15 as *const () as usize,
        embercord_call_observer_16 as *const () as usize,
        embercord_call_observer_17 as *const () as usize,
        embercord_call_observer_18 as *const () as usize,
        embercord_call_observer_19 as *const () as usize,
        embercord_call_observer_20 as *const () as usize,
    ]
    .get(slot)
    .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    static OBSERVED: AtomicUsize = AtomicUsize::new(0);
    static OBSERVED_RSI: AtomicUsize = AtomicUsize::new(0);
    static OBSERVED_R15: AtomicUsize = AtomicUsize::new(0);
    #[repr(C)]
    #[derive(Default)]
    struct Seen {
        gp: [usize; 7],
        stack: [usize; 2],
        xmm: [[u64; 2]; 6],
        alignment: usize,
        rsi: usize,
        r15: usize,
    }
    #[repr(C)]
    #[derive(Default, Debug, PartialEq, Eq)]
    struct Returned {
        rax: usize,
        rdx: usize,
        xmm0: [u64; 2],
        xmm1: [u64; 2],
    }
    unsafe fn observe(a: &Arguments) {
        let _ = a.xmm[0];
        OBSERVED.fetch_add(1, Ordering::Relaxed);
        OBSERVED_RSI.store(a.rsi, Ordering::Relaxed);
        OBSERVED_R15.store(a.r15, Ordering::Relaxed);
        // Force volatile destruction inside the observation; the native callee must see originals.
        unsafe { clobber() };
        panic!("synthetic observer panic must remain inside dispatch");
    }
    core::arch::global_asm!(r#"
    .text
    .globl embercord_call_observer_fixture
embercord_call_observer_fixture:
    mov [rcx],rax
    mov [rcx+8],rcx
    mov [rcx+16],rdx
    mov [rcx+24],r8
    mov [rcx+32],r9
    mov [rcx+40],r10
    mov [rcx+48],r11
    mov rax,[rsp+0x28]
    mov [rcx+56],rax
    mov rax,[rsp+0x30]
    mov [rcx+64],rax
    movdqu [rcx+72],xmm0
    movdqu [rcx+88],xmm1
    movdqu [rcx+104],xmm2
    movdqu [rcx+120],xmm3
    movdqu [rcx+136],xmm4
    movdqu [rcx+152],xmm5
    mov rax,rsp
    and rax,15
    mov [rcx+168],rax
    mov [rcx+176],rsi
    mov [rcx+184],r15
    mov rax,0x1122334455667788
    mov rdx,0x8877665544332211
    pcmpeqd xmm0,xmm0
    pxor xmm1,xmm1
    ret
    .globl embercord_call_observer_clobber
embercord_call_observer_clobber:
    xor eax,eax
    xor ecx,ecx
    xor edx,edx
    xor r8d,r8d
    xor r9d,r9d
    xor r10d,r10d
    xor r11d,r11d
    pxor xmm0,xmm0
    pxor xmm1,xmm1
    pxor xmm2,xmm2
    pxor xmm3,xmm3
    pxor xmm4,xmm4
    pxor xmm5,xmm5
    ret
    .globl embercord_call_observer_invoke
    .seh_proc embercord_call_observer_invoke
embercord_call_observer_invoke:
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    push r15
    .seh_pushreg r15
    sub rsp,0x30
    .seh_stackalloc 0x30
    .seh_endprologue
    mov rbx,rcx
    mov rcx,rdx
    mov edx,0x22
    mov r8d,0x33
    mov r9d,0x44
    mov r10d,0xb1
    mov r11d,0xc1
    mov esi,0xd1
    mov r15d,0xe1
    mov qword ptr [rsp+0x20],0x55
    mov qword ptr [rsp+0x28],0x66
    pcmpeqd xmm0,xmm0
    pcmpeqd xmm1,xmm1
    pcmpeqd xmm2,xmm2
    pcmpeqd xmm3,xmm3
    pcmpeqd xmm4,xmm4
    pcmpeqd xmm5,xmm5
    mov eax,0xa1
    call {bridge}
    mov [rbx],rax
    mov [rbx+8],rdx
    movdqu [rbx+16],xmm0
    movdqu [rbx+32],xmm1
    add rsp,0x30
    pop r15
    pop rsi
    pop rbx
    ret
    .seh_endproc
"#,bridge=sym embercord_call_observer_7);
    unsafe extern "C" {
        fn embercord_call_observer_fixture();
        #[link_name = "embercord_call_observer_clobber"]
        fn clobber();
        fn embercord_call_observer_invoke(out: *mut Returned, seen: *mut Seen);
    }
    #[test]
    fn preserves_volatile_arguments_native_stack_and_opaque_returns_with_fixed_unwind() {
        // SAFETY: synthetic target/observer stay live for the complete test; no host code is used.
        unsafe {
            configure(
                7,
                embercord_call_observer_fixture as *const () as usize,
                observe,
            )
            .unwrap();
        }
        let mut seen = Seen::default();
        let mut returned = Returned::default();
        unsafe { embercord_call_observer_invoke(&raw mut returned, &raw mut seen) };
        assert_eq!(
            seen.gp,
            [
                0xa1,
                (&raw const seen) as usize,
                0x22,
                0x33,
                0x44,
                0xb1,
                0xc1
            ]
        );
        assert_eq!(seen.stack, [0x55, 0x66]);
        assert_eq!(seen.xmm, [[u64::MAX; 2]; 6]);
        assert_eq!(seen.alignment, 8);
        assert_eq!(seen.rsi, 0xd1);
        assert_eq!(seen.r15, 0xe1);
        assert_eq!(OBSERVED.load(Ordering::Relaxed), 1);
        assert_eq!(OBSERVED_RSI.load(Ordering::Relaxed), 0xd1);
        assert_eq!(OBSERVED_R15.load(Ordering::Relaxed), 0xe1);
        assert_eq!(
            returned,
            Returned {
                rax: 0x1122334455667788,
                rdx: 0x8877665544332211,
                xmm0: [u64::MAX; 2],
                xmm1: [0; 2]
            }
        );
        // The assembler's .seh_proc/.seh_stackalloc must publish real fixed-stack pdata.
        let at = entry(7).unwrap();
        let images = unsafe { phoenix_hook::image::Image::loaded() };
        let image = images
            .iter()
            .find(|i| i.function_bounds(at).is_some_and(|(a, b)| a == at && b > a))
            .expect("observer unwind entry");
        let (base, pdata, len) = image.pdata.unwrap();
        let table = image.read(pdata, len).unwrap();
        let entry = table
            .chunks_exact(12)
            .find(|r| base + u32::from_le_bytes(r[..4].try_into().unwrap()) as usize == at)
            .unwrap();
        let unwind = base + u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let info = image.read(unwind, 8).unwrap();
        assert_eq!(info[0] & 7, 1);
        assert_eq!(info[4], 7);
        assert_eq!(info[5], 1);
        assert_eq!(
            u16::from_le_bytes(info[6..8].try_into().unwrap()) as usize * 8,
            FRAME
        );
    }
}
