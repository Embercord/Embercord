//! Optional owned Favorites rows under the existing immutable canonical-cache lease.
//! This copies facts only: native collection order does not establish source tie order.
use crate::{message_action_locators, reference_scan::ReferenceScan};
use phoenix_hook::x86::{self, Line};
use std::ffi::c_void;
#[path = "favorites_locators.rs"]
mod boundary;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FavoriteChannel {
    pub id: u64,
    /// Native unsigned position; the comparator uses `seta`, not a signed comparison.
    pub position: u32,
    pub category: bool,
    pub kind: u16,
    pub can_view: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Projection {
    layout: boundary::Favorites,
    absent: usize,
    channels: usize,
    channel_id: usize,
    channel_type: usize,
    lookup: usize,
    permissions: usize,
}
fn body(scan: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = scan.function_bounds(at)?;
    (a == at && b - a <= limit).then_some(())?;
    Some(x86::disasm(scan.read(a, b - a)?, a, usize::MAX))
}
fn call(line: &Line) -> Option<usize> {
    line.text
        .starts_with("call ")
        .then_some(line.target)
        .flatten()
}
fn imm(n: usize) -> String {
    if n < 10 {
        return n.to_string();
    }
    let s = format!("{n:X}");
    format!(
        "{}{s}h",
        if s.as_bytes()[0].is_ascii_alphabetic() {
            "0"
        } else {
            ""
        }
    )
}
fn contains(lines: &[Line], expected: &[&str]) -> bool {
    lines
        .windows(expected.len())
        .any(|w| w.iter().zip(expected).all(|(l, e)| l.text == *e))
}
fn shape(lines: &[Line], expected: &str, targets: &[usize]) -> bool {
    let mut calls = targets.iter();
    let expected = expected.lines().collect::<Vec<_>>();
    lines.len() == expected.len()
        && lines.iter().zip(expected).all(|(line, e)| {
            if e == "CALL" {
                return call(line) == calls.next().copied();
            }
            if let Some((op, i)) = e.split_once(" @") {
                return i
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| lines.get(i))
                    .is_some_and(|to| {
                        line.text.starts_with(&format!("{op} ")) && line.target == Some(to.addr)
                    });
            }
            line.text == e
        })
        && calls.next().is_none()
}

/// Optional preflight only. No Store acquisition or native invocation occurs here.
pub(super) fn locate(
    scan: &ReferenceScan<'_, '_>,
    found: &message_action_locators::Symbols,
    source: &message_action_locators::SourcePolicy,
    channel_id: usize,
) -> Option<Projection> {
    let layout = boundary::locate(scan).ok()?;
    if (
        layout.row_stride,
        layout.row_id,
        layout.row_position,
        layout.row_category,
    ) != (0x38, 0x28, 0x30, 0x34)
    {
        return None;
    }
    // Store::read can share a larger unwind extent; decode only its four-instruction shim.
    let read = x86::disasm(scan.read(found.store.read, 32)?, found.store.read, 4);
    if read.len() != 4
        || read[0].text != "mov rax,[rdx]"
        || read[1].text != format!("mov rdx,[rax+{}]", imm(layout.cache_offset))
        || read[2].text != "add rdx,10h"
        || !read[3].text.starts_with("jmp ")
    {
        return None;
    }
    let wrapper = body(scan, layout.selected_channel, 2048)?;
    let i = wrapper.iter().position(|l| l.text == "mov rax,[rcx]")?;
    let w = wrapper.get(i..i + 7)?;
    if w[1].text != read[1].text
        || w[2].text != read[2].text
        || !w[3].text.starts_with("lea r8,[")
        || w[4].text != "lea rcx,[rbp-20h]"
        || call(&w[5]) != read[3].target
        || w[6].text != "mov rbx,[rbp-20h]"
    {
        return None;
    }
    // The public wrapper passes its original StoreArcRef as the sole argument, then forwards
    // the raw RAX/RDX Option pair directly. It does not use a C aggregate return or out pointer.
    let remembered = wrapper.windows(8).any(|w| {
        w[0].text == "mov rcx,rsi"
            && call(&w[1]) == Some(layout.remembered_channel)
            && w[2].text == "nop"
            && w[3].text == "mov r8,rdx"
            && w[4].text == "lea rcx,[rbx+10h]"
            && w[5].text == "mov rdx,rax"
            && call(&w[6]).is_some()
            && w[7].text == "nop"
    });
    let raw = body(scan, layout.remembered_channel, 2048)?;
    if !remembered
        || !contains(&raw, &["mov rsi,[rcx]"])
        || !contains(
            &raw,
            &[
                "mov rax,[rbp-18h]",
                "mov rcx,[rbp-8]",
                "mov rdx,[rax+rcx*8+0B8h]",
                "mov esi,1",
            ],
        )
        || !contains(&raw, &["xor esi,esi"])
        || !contains(
            &raw,
            &[
                "mov rax,rsi",
                "add rsp,0B8h",
                "pop rbx",
                "pop rdi",
                "pop rsi",
                "pop rbp",
                "ret",
            ],
        )
    {
        return None;
    }
    let dispatch = wrapper.windows(3).find_map(|w| {
        (w[0].text == "lea rcx,[rbx+10h]" && w[1].text == "mov rdx,rax")
            .then(|| call(&w[2]))
            .flatten()
    })?;
    let d = body(scan, dispatch, 1024)?;
    let fallback = d.last().filter(|l| l.text.starts_with("jmp "))?.target?;
    let f = body(scan, fallback, 256)?;
    let absent = f.iter().find_map(|l| {
        l.text
            .strip_prefix("cmp byte ptr [rcx+")?
            .strip_suffix("],2")
    })?;
    let absent = usize::from_str_radix(absent.strip_suffix('h')?, 16).ok()?;
    let fc = f.iter().filter_map(call).collect::<Vec<_>>();
    let [collect, iterate, drop] = fc.as_slice() else {
        return None;
    };
    if *collect != layout.collection || *drop != layout.iterator_drop {
        return None;
    }
    // Complete caller proves both the three-word Vec and four-word IntoIter transformation,
    // including the empty native Vec [capacity=0,pointer=8,length=0].
    let expected = r#"push rbp
push rsi
push rdi
sub rsp,70h
lea rbp,[rsp+70h]
mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh
mov rsi,rcx
cmp byte ptr [rcx+ABSENT],2
jne @13
mov eax,8
xor edx,edx
xor ecx,ecx
jmp @21
lea rdx,[rsi+ENTRIES]
mov r8,[rsi+ORDER]
mov r9,[rsi+LENGTH]
lea rcx,[rbp-30h]
CALL
mov rcx,[rbp-30h]
mov rax,[rbp-28h]
mov rdx,[rbp-20h]
imul rdx,38h
add rdx,rax
mov [rbp-30h],rax
mov [rbp-28h],rax
mov [rbp-20h],rcx
mov [rbp-18h],rdx
lea rax,[rbp-10h]
mov [rbp-10h],rsi
mov [rbp-48h],rax
mov [rbp-40h],rax
mov [rbp-38h],rsi
lea rcx,[rbp-30h]
lea rdx,[rbp-48h]
CALL
nop
test rax,rax
je @41
mov rsi,[rax+ID]
mov edi,1
jmp @42
xor edi,edi
lea rcx,[rbp-30h]
CALL
mov rax,rdi
mov rdx,rsi
add rsp,70h
pop rdi
pop rsi
pop rbp
ret"#
        .replace("ABSENT", &imm(absent))
        .replace("ENTRIES", &imm(layout.entries))
        .replace("ORDER", &imm(layout.order_pointer))
        .replace("LENGTH", &imm(layout.order_length))
        .replace("ID", &imm(channel_id));
    if !shape(&f, &expected, &fc) {
        return None;
    }
    let iterator = body(scan, *iterate, 1024)?;
    if !contains(
        &iterator,
        &[&format!("mov ebx,{}", imm(found.policy.channels))],
    ) || !contains(
        &iterator,
        &["mov rcx,[r12]", "add rcx,rbx", "lea rdx,[rbp+8]"],
    ) || !iterator
        .iter()
        .any(|l| call(l) == Some(found.policy.channel_lookup))
        || !contains(
            &iterator,
            &[&format!(
                "movzx eax,word ptr [r14+{}]",
                imm(source.channel_type)
            )],
        )
        || !contains(
            &iterator,
            &[&format!("mov rdx,[r14+{}]", imm(channel_id)), "mov rcx,rdi"],
        )
        || !iterator
            .iter()
            .any(|l| call(l) == Some(found.policy.permissions))
    {
        return None;
    }
    let comparator = body(scan, layout.comparator, 2048)?;
    if !contains(&comparator, &["cmp r9d,r8d", "seta al", "sbb al,0"]) {
        return None;
    }
    let collector = body(scan, layout.collection, 2048)?;
    if !contains(
        &collector,
        &[
            "mov rax,[rbp+30h]",
            "mov [rsi+10h],rax",
            "movups xmm0,[rbp+20h]",
            "movups [rsi],xmm0",
        ],
    ) {
        return None;
    }
    let drop_body = body(scan, layout.iterator_drop, 256)?;
    let drop_calls = drop_body.iter().filter_map(call).collect::<Vec<_>>();
    if drop_calls.len() != 3 {
        return None;
    }
    let expected_drop = r#"push rbp
push rsi
push rdi
push rbx
sub rsp,68h
lea rbp,[rsp+60h]
mov qword ptr [rbp],0FFFFFFFFFFFFFFFEh
mov rdx,[rcx+8]
mov [rbp-20h],rcx
mov rax,[rcx+18h]
mov [rbp-8],rdx
sub rax,rdx
shr rax,3
mov rcx,6DB6DB6DB6DB6DB7h
imul rcx,rax
mov [rbp-10h],rcx
mov qword ptr [rbp-18h],0
nop [rax+rax]
mov rcx,[rbp-18h]
cmp rcx,[rbp-10h]
je @37
imul rax,rcx,38h
inc rcx
mov [rbp-18h],rcx
mov rcx,[rbp-8]
cmp qword ptr [rcx+rax+10h],0FFFFFFFFFFFFFFFFh
je @18
mov rcx,[rbp-8]
add rcx,rax
add rcx,10h
mov [rbp-28h],rcx
CALL
nop
mov rcx,[rbp-28h]
CALL
nop
jmp @18
mov rcx,[rbp-20h]
mov rax,[rcx]
mov rcx,[rcx+10h]
mov [rbp-38h],rcx
mov [rbp-30h],rax
lea rcx,[rbp-38h]
mov edx,8
mov r8d,38h
CALL
nop
add rsp,68h
pop rbx
pop rdi
pop rsi
pop rbp
ret"#;
    if !shape(&drop_body, expected_drop, &drop_calls) {
        return None;
    }
    Some(Projection {
        layout,
        absent,
        channels: found.policy.channels,
        channel_id,
        channel_type: source.channel_type,
        lookup: found.policy.channel_lookup,
        permissions: found.policy.permissions,
    })
}

type Collect =
    unsafe extern "C" fn(*mut [usize; 3], *const u8, *const u64, usize) -> *mut [usize; 3];
type IteratorDrop = unsafe extern "C" fn(*mut [usize; 4]);
type Lookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
type Permissions = unsafe extern "C" fn(*const c_void, u64) -> u64;
#[repr(C)]
struct RawRemembered {
    tag: u64,
    channel: std::mem::MaybeUninit<u64>,
}
unsafe extern "C" {
    // Shared assembly bridge defined once by composer_service. It captures native RAX/RDX;
    // this proved one-argument getter ignores the bridge's optional second native argument.
    fn embercord_composer_remembered(
        out: *mut RawRemembered,
        function: usize,
        store: *const c_void,
        argument: *const u64,
    );
}
impl Projection {
    /// # Safety
    /// `store` is the existing matching local_bot StoreArcRef lease, with no cache lock held.
    pub(super) unsafe fn remembered(&self, store: *const c_void) -> Result<Option<u64>, String> {
        let mut out = RawRemembered {
            tag: 2,
            channel: std::mem::MaybeUninit::uninit(),
        };
        // SAFETY: optional preflight proves StoreArcRef input and native RAX/RDX Option ABI.
        unsafe {
            embercord_composer_remembered(
                &raw mut out,
                self.layout.remembered_channel,
                store,
                std::ptr::null(),
            );
            match out.tag {
                0 => Ok(None),
                // Source returns any present remembered value unchanged, without eligibility.
                1 => Ok(Some(out.channel.assume_init())),
                _ => Err("Native Favorites remembered channel tag changed".into()),
            }
        }
    }
    /// # Safety
    /// `state` is StoreLease::as_ptr(), continuously held on its native owning thread.
    pub(super) unsafe fn copy(&self, state: *const c_void) -> Option<Vec<FavoriteChannel>> {
        struct NativeRows {
            iterator: [usize; 4],
            drop: IteratorDrop,
        }
        impl Drop for NativeRows {
            fn drop(&mut self) {
                // SAFETY: original complete native IntoIter owns every unconsumed string row.
                unsafe { (self.drop)(&raw mut self.iterator) }
            }
        }
        // SAFETY: preflight proves this cache identity, offsets, complete caller ABI and destructor.
        unsafe {
            let cache = state.cast::<u8>();
            if cache.add(self.absent).read() == 2 {
                return Some(Vec::new());
            }
            let order = cache
                .add(self.layout.order_pointer)
                .cast::<*const u64>()
                .read_unaligned();
            let order_length = cache
                .add(self.layout.order_length)
                .cast::<usize>()
                .read_unaligned();
            if order_length > 16384
                || order.is_null()
                || order.addr() % 8 != 0
                || order_length
                    .checked_mul(8)
                    .and_then(|n| order.addr().checked_add(n))
                    .is_none()
            {
                return None;
            }
            let collect = std::mem::transmute::<usize, Collect>(self.layout.collection);
            let release = std::mem::transmute::<usize, IteratorDrop>(self.layout.iterator_drop);
            let mut record = [0; 3];
            collect(
                &raw mut record,
                cache.add(self.layout.entries),
                order,
                order_length,
            );
            let [capacity, pointer, length] = record;
            // The validated constructor returns a native Vec. Establish ownership before any
            // fallible bounds/allocation/copy step, exactly as its original caller does.
            let owned = NativeRows {
                iterator: [
                    pointer,
                    pointer,
                    capacity,
                    pointer.wrapping_add(length.wrapping_mul(self.layout.row_stride)),
                ],
                drop: release,
            };
            if length > capacity
                || length > 16384
                || pointer == 0
                || pointer % 8 != 0
                || capacity
                    .checked_mul(self.layout.row_stride)
                    .is_none_or(|n| n > isize::MAX as usize)
                || length
                    .checked_mul(self.layout.row_stride)
                    .and_then(|n| pointer.checked_add(n))
                    .is_none()
            {
                return None;
            }
            let lookup = std::mem::transmute::<usize, Lookup>(self.lookup);
            let permissions = std::mem::transmute::<usize, Permissions>(self.permissions);
            let mut rows = Vec::new();
            rows.try_reserve_exact(length).ok()?;
            for i in 0..length {
                let row = (pointer as *const u8).add(i * self.layout.row_stride);
                let id = row.add(self.layout.row_id).cast::<u64>().read_unaligned();
                let channel = lookup(cache.add(self.channels).cast(), &id);
                // Source GuildChannelStore explicitly skips favorites absent from ChannelStore.
                if channel.is_null() {
                    continue;
                }
                if channel.add(self.channel_id).cast::<u64>().read_unaligned() != id {
                    return None;
                }
                let category = match row.add(self.layout.row_category).read() {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                rows.push(FavoriteChannel {
                    id,
                    position: row
                        .add(self.layout.row_position)
                        .cast::<u32>()
                        .read_unaligned(),
                    category,
                    kind: channel
                        .add(self.channel_type)
                        .cast::<u16>()
                        .read_unaligned(),
                    can_view: permissions(state, id) & 0x400 != 0,
                });
            }
            drop(owned);
            Some(rows)
        }
    }
}
