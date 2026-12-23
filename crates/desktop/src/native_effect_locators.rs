//! Optional immutable App effect-drain metadata. No live state, hook or absence predicate.
use crate::{modal_layers_locators, reference_scan::ReferenceScan};
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Signature {
    /// Native Win64 entry: App is RCX; no Window argument or result is supplied.
    AppRcx,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Continuation {
    /// Every explicit R11-family read is defined locally at its actual width on every path.
    /// The checked shared trampoline may use MOV R11,imm64 / JMP R11 for its continuation.
    ClobberR11Verified,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Queue {
    pub capacity: usize,
    pub pointer: usize,
    pub head: usize,
    pub length: usize,
    pub stride: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct DeferredCall {
    pub tag: u32,
    pub capture: usize,
    pub vtable: usize,
    pub call_slot: usize,
    pub publisher: usize,
    pub enqueue: usize,
    pub open_vtable: usize,
    pub open_callback: usize,
    pub retry: usize,
    pub dispatch: usize,
    pub call_site: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Metadata {
    pub drain: usize,
    pub signature: Signature,
    pub continuation: Continuation,
    /// Complete instruction prefix; metadata only, never an installed hook.
    pub prologue: [u8; 19],
    pub normal_return: usize,
    /// Earlier empty-queue branch, before native tail calls. Not an acceptance boundary.
    pub empty_branch: usize,
    pub queue: Queue,
    pub deferred: DeferredCall,
    pub update_completion: usize,
    pub update_depth: usize,
    /// A separate direct caller; update depth alone cannot describe all drain activations.
    pub other_caller: usize,
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b.checked_sub(a)? <= limit).then_some(())?;
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn has(c: &[Line], t: &str) -> bool {
    c.iter().any(|l| l.text == t)
}
fn calls(c: &[Line]) -> impl Iterator<Item = usize> + '_ {
    c.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
}
fn refs(s: &ReferenceScan<'_, '_>, at: usize) -> BTreeSet<usize> {
    s.code_refs(at..at + 1)
        .into_iter()
        .map(|r| r.function)
        .collect()
}
fn num(t: &str, p: &str, z: &str) -> Option<usize> {
    let t = t.strip_prefix(p)?.strip_suffix(z)?;
    if let Some(h) = t.strip_suffix('h') {
        usize::from_str_radix(h, 16).ok()
    } else {
        t.parse().ok()
    }
}
fn hex(n: usize) -> String {
    let h = format!("{n:X}");
    if h.as_bytes()[0].is_ascii_alphabetic() {
        format!("0{h}h")
    } else {
        format!("{h}h")
    }
}
fn one<T: Ord>(v: impl IntoIterator<Item = T>, what: &str) -> Result<T, String> {
    let mut v = v.into_iter().collect::<BTreeSet<_>>();
    if v.len() != 1 {
        return Err(format!("Native effects {what}: {} proven paths", v.len()));
    }
    Ok(v.pop_first().unwrap())
}
fn enqueue(s: &ReferenceScan<'_, '_>, at: usize) -> Option<Queue> {
    let c = body(s, at, 512)?;
    if !has(&c, "mov rsi,rcx") || !has(&c, "mov r8,rdx") || !has(&c, "mov eax,[rdx]") {
        return None;
    }
    let capacity = c.iter().find_map(|l| num(&l.text, "mov rcx,[rsi+", "]"))?;
    let length = c.iter().find_map(|l| num(&l.text, "mov rax,[rsi+", "]"))?;
    let head = c.iter().find_map(|l| num(&l.text, "add rax,[rsi+", "]"))?;
    let pointer = c
        .iter()
        .filter_map(|l| num(&l.text, "mov rcx,[rsi+", "]"))
        .find(|&o| o != capacity)?;
    if capacity.checked_add(8) != Some(pointer)
        || pointer.checked_add(8) != Some(head)
        || head.checked_add(8) != Some(length)
        || length > 4096
        || !has(&c, &format!("mov [rsi+{}],rdx", hex(length)))
        || !has(&c, &format!("lea rcx,[rsi+{}]", hex(capacity)))
        || !has(&c, "lea rdx,[rax+1]")
        || !has(&c, "cmp rax,rcx")
        || !has(&c, "cmovae rdx,rcx")
        || !has(&c, "sub rax,rdx")
        || !has(&c, "shl rax,6")
    {
        return None;
    }
    for (offset, xmm) in [
        ("", "xmm0"),
        ("+10h", "xmm1"),
        ("+20h", "xmm2"),
        ("+30h", "xmm3"),
    ] {
        if !has(&c, &format!("movups {xmm},[r8{offset}]"))
            || !has(&c, &format!("movups [rcx+rax{offset}],{xmm}"))
        {
            return None;
        }
    }
    Some(Queue {
        capacity,
        pointer,
        head,
        length,
        stride: 64,
    })
}
#[derive(Clone, Copy)]
struct Publisher {
    at: usize,
    enqueue: usize,
    queue: Queue,
    table: usize,
    callback: usize,
    retry: usize,
}
fn publisher(s: &ReferenceScan<'_, '_>, at: usize, open: usize) -> Option<Publisher> {
    let c = body(s, at, 256)?;
    if !has(&c, "mov rsi,rcx")
        || !has(&c, "mov r8d,0F0h")
        || !has(&c, "mov r8d,0F8h")
        || !has(&c, "mov ecx,0F8h")
    {
        return None;
    }
    let base = c
        .iter()
        .find_map(|l| num(&l.text, "mov dword ptr [rbp+", "],4"))?;
    if !has(&c, &format!("mov [rbp+{}],rdi", hex(base + 8))) {
        return None;
    }
    let table = c.windows(2).find_map(|w| {
        (w[0].text.starts_with("lea rax,[")
            && w[1].text == format!("mov [rbp+{}],rax", hex(base + 16)))
        .then_some(w[0].target?)
    })?;
    if s.read_usize(table + 8) != Some(0xf8)
        || s.read_usize(table + 16) != Some(8)
        || !s.is_code(s.read_usize(table)?)
    {
        return None;
    }
    let callback = s.read_usize(table + 24)?;
    let cc = body(s, callback, 256)?;
    if !has(&cc, "mov rsi,rdx")
        || !has(&cc, "mov r8d,0E8h")
        || !has(&cc, "movzx ecx,byte ptr [rbx+0E8h]")
        || !has(&cc, "mov [rbp+90h],rsi")
    {
        return None;
    }
    let retry = cc.windows(2).find_map(|w| {
        (w[0].text == "mov rdx,rdi" && w[1].text.starts_with("call ")).then_some(w[1].target?)
    })?;
    let retry_code = body(s, retry, 512)?;
    if !has(&retry_code, "mov rsi,rdx")
        || !has(&retry_code, "movups xmm0,[rsi+0C8h]")
        || !has(&retry_code, "mov r8,rbx")
        || !calls(&retry_code).any(|a| a == open)
    {
        return None;
    }
    let (enqueue, queue) = c.windows(3).find_map(|w| {
        if w[0].text != format!("lea rdx,[rbp+{}]", hex(base))
            || w[1].text != "mov rcx,rsi"
            || !w[2].text.starts_with("call ")
        {
            return None;
        }
        let at = w[2].target?;
        Some((at, enqueue(s, at)?))
    })?;
    Some(Publisher {
        at,
        enqueue,
        queue,
        table,
        callback,
        retry,
    })
}
fn completion(s: &ReferenceScan<'_, '_>, at: usize, drain: usize) -> Option<usize> {
    let c = body(s, at, 128)?;
    let depth = c.iter().find_map(|l| num(&l.text, "mov rax,[rcx+", "]"))?;
    let call = c
        .iter()
        .position(|l| l.target == Some(drain) && l.text.starts_with("call "))?;
    if c.get(call.checked_sub(1)?)?.text != "mov rcx,rsi"
        || !has(&c, "mov rsi,rcx")
        || !has(&c, "cmp rax,1")
        || !has(&c, "dec rax")
        || !has(&c, &format!("mov rax,[rsi+{}]", hex(depth)))
        || !has(&c, &format!("mov [rsi+{}],rax", hex(depth)))
    {
        return None;
    }
    // The branch skips both the call and its reload, and reaches the decrement directly.
    let skip = c.iter().find(|l| l.text.starts_with("jne "))?.target?;
    (c.iter().find(|l| l.addr == skip)?.text == "dec rax").then_some(depth)
}
fn other_caller(s: &ReferenceScan<'_, '_>, at: usize, drain: usize) -> bool {
    body(s, at, 2048).is_some_and(|c| {
        has(&c, "mov rsi,rcx")
            && c.windows(4).any(|w| {
                let flag = num(&w[3].text, "mov byte ptr [rsi+", "],1");
                w[0].text == "mov rcx,rsi"
                    && w[1].target == Some(drain)
                    && w[1].text.starts_with("call ")
                    && w[2].text == "nop"
                    && flag.is_some_and(|f| has(&c, &format!("mov byte ptr [rsi+{}],0", hex(f))))
            })
    })
}
/// Strict target-specific definition proof. Calls destroy knowledge; they never establish it.
/// This intentionally accepts only the R11 instruction shapes present in the validated drain.
fn r11_continuation(c: &[Line]) -> bool {
    fn access(text: &str) -> Option<(u8, u8)> {
        let mentions = text
            .split(|ch: char| !ch.is_ascii_alphanumeric())
            .any(|word| matches!(word, "r11" | "r11d" | "r11w" | "r11b"));
        if !mentions {
            return Some((0, 0));
        }
        // Bits describe low 8, remaining low 32, and upper 32. A 32-bit MOV zero-extends.
        if text == "seta r11b" {
            return Some((0, 1));
        }
        if text == "mov r11,[rdi+20h]"
            || text == "mov r11d,[rbp+1F8h]"
            || num(text, "lea r11,[", "]").is_some()
        {
            return Some((0, 7));
        }
        if text == "sbb r11b,0" {
            return Some((1, 1));
        }
        if text == "add r11,rbx" {
            return Some((7, 7));
        }
        if text == "cmp r11d,[r9]" {
            return Some((3, 0));
        }
        if text == "cmp r11b,1" || text == "movzx r8d,r11b" {
            return Some((1, 0));
        }
        if matches!(
            text,
            "cmp [r11+rbx+18h],r10d"
                | "mov [r11],ebx"
                | "mov [r11+18h],r10d"
                | "movsxd r10,[r11+r10*4]"
                | "add r10,r11"
        ) {
            return Some((7, 0));
        }
        None
    }
    crate::register_flow::proves_local_definitions(c, access, Some("jmp r10"))
}
fn consumer(s: &ReferenceScan<'_, '_>, at: usize, p: Publisher) -> Option<Metadata> {
    let c = body(s, at, 32 * 1024)?;
    let prefix = [
        "push rbp",
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,2B8h",
    ];
    if !c
        .iter()
        .take(prefix.len())
        .map(|l| l.text.as_str())
        .eq(prefix)
        || c.get(prefix.len())?.addr != at.checked_add(19)?
        || !has(&c, "mov r13,rcx")
        || !r11_continuation(&c)
    {
        return None;
    }
    let prologue = s.read(at, 19)?.try_into().ok()?;
    let returns = c.iter().filter(|l| l.text == "ret").collect::<Vec<_>>();
    let [normal_return] = returns.as_slice() else {
        return None;
    };
    let normal_return = normal_return.addr;
    let ri = c.iter().position(|l| l.addr == normal_return)?;
    let epilogue = [
        "movaps xmm6,[rbp+220h]",
        "add rsp,2B8h",
        "pop rbx",
        "pop rdi",
        "pop rsi",
        "pop r12",
        "pop r13",
        "pop r14",
        "pop r15",
        "pop rbp",
        "ret",
    ];
    if !c
        .get(ri.checked_sub(epilogue.len() - 1)?..=ri)?
        .iter()
        .map(|l| l.text.as_str())
        .eq(epilogue)
    {
        return None;
    }
    let q = p.queue;
    let pop = c.windows(32).find(|w| {
        w[0].text == format!("mov rcx,[r13+{}]", hex(q.length))
            && w[1].text == "test rcx,rcx"
            && w[2].text.starts_with("je ")
            && w[3].text == format!("mov rdx,[r13+{}]", hex(q.head))
            && w[5].text == format!("mov r8,[r13+{}]", hex(q.capacity))
            && w[9].text == format!("mov rdi,[r13+{}]", hex(q.pointer))
            && w[13].text == format!("mov [r13+{}],rax", hex(q.head))
            && w[14].text == "dec rcx"
            && w[15].text == format!("mov [r13+{}],rcx", hex(q.length))
            && w[16].text == "shl rdx,6"
            && w[17].text == "mov r10d,[rdi+rdx]"
            && w[19].text == "mov rbx,[rdi+rdx+8]"
            && w[20].text == "mov r8,[rdi+rdx+10h]"
            && w[27].text == "inc r10d"
            && w[28].text.starts_with("lea r11,[")
            && w[29].text == "movsxd r10,[r11+r10*4]"
            && w[30].text == "add r10,r11"
            && w[31].text == "jmp r10"
    })?;
    let empty_branch = pop[2].target?;
    if empty_branch >= normal_return || !c.iter().any(|l| l.addr == empty_branch) {
        return None;
    }
    let table = pop[28].target?;
    let delta = i32::from_le_bytes(s.read(table.checked_add(5 * 4)?, 4)?.try_into().ok()?);
    let dispatch = table.checked_add_signed(delta as isize)?;
    let i = c.iter().position(|l| l.addr == dispatch)?;
    let branch = c.get(i..i + 15)?;
    let expected = [
        "mov [rbp+1F8h],r8",
        "mov rax,[r8+18h]",
        "mov [rbp+208h],rbx",
        "mov rcx,rbx",
        "mov rdx,r13",
    ];
    if !branch.iter().take(5).map(|l| l.text.as_str()).eq(expected)
        || !branch[5].text.starts_with("call qword ptr [")
        || !has(branch, "mov rdx,[rax+8]")
        || !has(branch, "mov r8,[rax+10h]")
        || !has(branch, "mov rcx,[rbp+208h]")
    {
        return None;
    }
    let loop_target = branch[14].target?;
    if !branch[14].text.starts_with("jmp ")
        || !branch[10].text.starts_with("je ")
        || branch[10].target != Some(loop_target)
        || !branch[13].text.starts_with("call ")
    {
        return None;
    }
    if loop_target >= pop[0].addr || !c.iter().any(|l| l.addr == loop_target) {
        return None;
    }
    let callers = refs(s, at);
    if callers.len() != 2 {
        return None;
    }
    let (update_completion, update_depth) = callers
        .iter()
        .find_map(|&a| Some((a, completion(s, a, at)?)))?;
    let other_caller = *callers
        .iter()
        .find(|&&a| a != update_completion && other_caller(s, a, at))?;
    Some(Metadata {
        drain: at,
        signature: Signature::AppRcx,
        continuation: Continuation::ClobberR11Verified,
        prologue,
        normal_return,
        empty_branch,
        queue: q,
        deferred: DeferredCall {
            tag: 4,
            capture: 8,
            vtable: 16,
            call_slot: 24,
            publisher: p.at,
            enqueue: p.enqueue,
            open_vtable: p.table,
            open_callback: p.callback,
            retry: p.retry,
            dispatch,
            call_site: branch[5].addr,
        },
        update_completion,
        update_depth,
        other_caller,
    })
}
/// Optional metadata only. Queued effects exclude the currently executing removed effect.
/// A future shared observer must cover nested activations and recheck the queue after return.
pub fn locate(
    s: &ReferenceScan<'_, '_>,
    layers: &modal_layers_locators::Metadata,
) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 {
        return Err("Native effects need Win64 ABI".into());
    }
    let name = b"mana_gpui::components::layers::Layers";
    let opens = s
        .find_bytes(name)
        .into_iter()
        .flat_map(|a| s.code_refs(a..a + name.len()))
        .map(|r| r.function)
        .collect::<BTreeSet<_>>();
    let mut found = Vec::new();
    for open in opens {
        let Some(c) = body(s, open, 1536) else {
            continue;
        };
        if !has(&c, "mov rdi,rcx")
            || !has(&c, "mov ecx,[rax+1868h]")
            || !has(&c, "cmp [rax+186Ch],r8d")
            || !has(&c, "cmp ecx,edx")
            || !calls(&c).any(|a| a == layers.map_lookup)
            || !c.iter().any(|l| {
                l.text.starts_with("pcmpeqb xmm0,[")
                    && l.target.is_some_and(|a| {
                        s.read_usize(a) == Some(layers.layers_type[0] as usize)
                            && s.read_usize(a + 8) == Some(layers.layers_type[1] as usize)
                    })
            })
        {
            continue;
        }
        for publisher_at in calls(&c) {
            let Some(p) = publisher(s, publisher_at, open) else {
                continue;
            };
            let Ok(length) = u32::try_from(p.queue.length) else {
                continue;
            };
            let mut pattern = vec![0x49, 0x8b, 0x8d];
            pattern.extend(length.to_le_bytes());
            let candidates = s
                .find_bytes(&pattern)
                .into_iter()
                .filter_map(|a| s.function_bounds(a).map(|f| f.0))
                .collect::<BTreeSet<_>>();
            found.extend(candidates.into_iter().filter_map(|a| consumer(s, a, p)));
        }
    }
    one(found, "Layers publication / shared consumer")
}
