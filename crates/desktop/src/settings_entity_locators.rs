//! Offline proof of the official settings Entity bridge. Never installs or invokes native code.
//! The caller must first establish that `callback_vtable` belongs to the native settings sidebar.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    pattern::Pattern,
    x86::{self, Abi},
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    /// Strong Entity -> retained WeakEntity (also byte-compatible with weak cloning).
    pub downgrade: usize,
    /// Takes the address of the map-pointer owner slot, not the whole WeakEntity.
    pub weak_drop: usize,
    pub weak_pointer_offset: usize,
    pub upgrade: usize,
    pub strong_drop: usize,
    /// (App, Entity, diagnostic pointer, diagnostic length, environment, vtable).
    pub update: usize,
    /// (Context*), with Context = App pointer followed by retained WeakEntity32.
    pub notify: usize,
    pub settings_type: [u64; 2],
    /// Validated constant TypeId leaf. Compare metadata slot to this address; no ABI cast needed.
    pub settings_type_getter: usize,
    pub type_getter_offset: usize,
    pub weak_entity_offset: usize,
    pub entity_size: usize,
    pub context_size: usize,
    /// Native callback receives (capture, Window, App); update closure receives four args.
    pub outer: OuterInvocation,
    pub update_dispatch: usize,
    pub update_invoke: usize,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OuterInvocation {
    pub item_converter: usize,
    pub row_constructor: usize,
    pub wrapper_vtable: usize,
    pub mut_call: usize,
    pub shared_call: usize,
    pub once: usize,
    pub once_dispatch: usize,
    pub box_drop: usize,
    pub box_free: usize,
}

fn fail(label: &str) -> String {
    format!("settings entity bridge: {label}")
}
fn has(b: &[x86::Line], text: &str) -> bool {
    b.iter().any(|l| l.text == text)
}
fn require(b: &[x86::Line], expected: &[&str], label: &str) -> Result<(), String> {
    if expected.iter().all(|s| has(b, s)) {
        Ok(())
    } else {
        Err(fail(label))
    }
}
fn one(mut values: Vec<usize>, label: &str) -> Result<usize, String> {
    values.sort_unstable();
    values.dedup();
    match values.as_slice() {
        [v] => Ok(*v),
        _ => Err(fail(&format!("{label}: {} candidates", values.len()))),
    }
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, cap: usize) -> Result<Vec<x86::Line>, String> {
    let (a, b) = s
        .function_bounds(at)
        .ok_or_else(|| fail("missing unwind bounds"))?;
    if a != at || b <= a || b - a > cap || !s.is_code(at) {
        return Err(fail("function bounds changed"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("unmapped body"))?,
        a,
        usize::MAX,
    ))
}
fn prefix(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    bytes: usize,
    count: usize,
) -> Result<Vec<x86::Line>, String> {
    if !s.is_code(at) {
        return Err(fail("leaf is not code"));
    }
    Ok(x86::disasm(
        s.read(at, bytes).ok_or_else(|| fail("unmapped leaf"))?,
        at,
        count,
    ))
}
fn calls(b: &[x86::Line]) -> Vec<usize> {
    b.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn terminal(b: &[x86::Line]) -> Option<usize> {
    b.last()
        .filter(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
}
fn adjacent_call(b: &[x86::Line], text: &str) -> Option<usize> {
    b.windows(2).find_map(|p| {
        (p[0].text == text && p[1].text.starts_with("call "))
            .then_some(p[1].target)
            .flatten()
    })
}
fn table_after_store(b: &[x86::Line], store: &str) -> Option<usize> {
    b.windows(2).find_map(|p| {
        (p[0].text.starts_with("lea rax,[") && p[1].text == store)
            .then_some(p[0].target)
            .flatten()
    })
}

/// Requires the strict official-sidebar locator's native callback vtable. Legacy shapes refuse.
pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    callback_vtable: usize,
) -> Result<Metadata, String> {
    if Abi::of(s) != Abi::Win64 || s.pointer_width != 8 {
        return Err(fail("Win64 required"));
    }
    if s.read_usize(callback_vtable + 8) != Some(0x60)
        || s.read_usize(callback_vtable + 16) != Some(8)
    {
        return Err(fail("official capture layout"));
    }
    let callback = s
        .read_usize(callback_vtable + 32)
        .ok_or_else(|| fail("callback slot"))?;
    if s.read_usize(callback_vtable + 40) != Some(callback) {
        return Err(fail("callback trait slots disagree"));
    }
    let click = body(s, callback, 0x1800)?;
    require(
        &click,
        &[
            "mov rsi,r8",
            "mov rdi,rdx",
            "mov rbx,rcx",
            "lea rdx,[rcx+38h]",
            "lea r14,[rbx+58h]",
        ],
        "official click arguments/capture",
    )?;
    let upgrade = adjacent_call(&click, "mov rcx,r12").ok_or_else(|| fail("upgrade call"))?;
    let up = body(s, upgrade, 0x400)?;
    require(
        &up,
        &[
            "mov rsi,rcx",
            "mov r14,[rdx+8]",
            "mov r15d,[rdi+4]",
            "cmp [r14+28h],r15",
            "mov r12d,[rdi]",
            "shl rax,4",
            "cmp [rcx+rax+8],r12d",
            "lock cmpxchg [rcx],rdx",
            "movups xmm0,[rdi+10h]",
            "movups [rsi+10h],xmm0",
            "mov [rsi],r12d",
            "mov [rsi+4],r15d",
            "mov [rsi+8],r14",
            "mov dword ptr [rsi],0",
        ],
        "upgrade generation/index/map ownership",
    )?;
    let generation_failure = up
        .windows(2)
        .find_map(|p| {
            (p[0].text == "cmp [rcx+rax+8],r12d" && p[1].text.starts_with("jne "))
                .then_some(p[1].target)
                .flatten()
        })
        .ok_or_else(|| fail("generation mismatch must reject upgrade"))?;
    if !up
        .iter()
        .any(|l| l.addr == generation_failure && l.text == "mov dword ptr [rsi],0")
    {
        return Err(fail("generation failure must return None"));
    }
    let capture_drop = s
        .read_usize(callback_vtable)
        .ok_or_else(|| fail("capture drop"))?;
    let drop = body(s, capture_drop, 0x100)?;
    let weak_drop =
        adjacent_call(&drop, "add rcx,40h").ok_or_else(|| fail("capture weak owner drop"))?;
    let wd = prefix(s, weak_drop, 0x30, 9)?;
    require(
        &wd,
        &[
            "mov rcx,[rcx]",
            "cmp rcx,0FFFFFFFFFFFFFFFFh",
            "lock dec qword ptr [rcx+8]",
            "mov edx,50h",
            "mov r8d,8",
            "ret",
        ],
        "weak map drop/free",
    )?;
    if wd.len() != 9 || !wd[7].text.starts_with("jmp ") {
        return Err(fail("weak drop leaf changed"));
    }
    if !wd[2].text.starts_with("je ")
        || wd[2].target != Some(wd[8].addr)
        || !wd[4].text.starts_with("jne ")
        || wd[4].target != Some(wd[8].addr)
    {
        return Err(fail("weak drop sentinel/reference guards"));
    }
    let once = s
        .read_usize(callback_vtable + 24)
        .ok_or_else(|| fail("owned callback slot"))?;
    let once_body = body(s, once, 0x100)?;
    if calls(&once_body) != [callback] || terminal(&once_body) != Some(capture_drop) {
        return Err(fail("owned callback drop pairing"));
    }

    let mut updates = Vec::new();
    for candidate in calls(&click) {
        let Ok(b) = body(s, candidate, 0x800) else {
            continue;
        };
        let older = has(&b, "inc qword ptr [rcx+5E8h]") && has(&b, "mov r10,[rbp+70h]");
        let hosted = has(&b, "inc qword ptr [rcx+5F0h]") && has(&b, "mov rcx,[rbp+70h]");
        if older != hosted && has(&b, "mov rax,[rbp+78h]") {
            updates.push(candidate);
        }
    }
    let update = one(updates, "generic updater")?;
    if calls(&click).iter().filter(|&&c| c == update).count() != 3 {
        return Err(fail("three native update environments"));
    }
    let ub = body(s, update, 0x800)?;
    require(
        &ub,
        &[
            "mov eax,[rdx+4]",
            "mov r10d,[rdx]",
            "cmp [r11+rax*8],r10d",
            "mov [rsp+28h],rax",
            "mov rcx,[rbp-18h]",
        ],
        "six-argument updater dataflow",
    )?;
    // Current Windows builds spill argument five through RCX and reload
    // the App before dispatch. Require that complete sequence together.
    let hosted = has(&ub, "inc qword ptr [rcx+5F0h]");
    let update_dispatch = if hosted {
        let sites = ub
            .windows(6)
            .filter_map(|w| {
                (w[0].text == "mov rax,[rbp+78h]"
                    && w[1].text == "mov rcx,[rbp+70h]"
                    && w[2].text == "mov [rsp+28h],rax"
                    && w[3].text == "mov [rsp+20h],rcx"
                    && w[4].text == "mov rcx,[rbp-18h]"
                    && w[5].text.starts_with("call "))
                .then_some(w[5].target)
                .flatten()
            })
            .collect();
        one(sites, "hosted six-argument dispatch")?
    } else {
        adjacent_call(&ub, "mov [rsp+20h],r10").ok_or_else(|| fail("dynamic update dispatch"))?
    };
    let dispatch = body(s, update_dispatch, 0x200)?;
    require(
        &dispatch,
        &[
            "lea rsi,[rcx+28h]",
            "mov edi,[rdx]",
            "mov ebx,[rdx+4]",
            "mov rax,[rbp+78h]",
            "mov rcx,[rbp+70h]",
            "mov rax,[rax+20h]",
            "mov rdx,r14",
            "mov r8,r15",
            "mov r9,r12",
            "mov [rsp+20h],r15",
            "mov edx,edi",
            "mov r8d,ebx",
            "mov r9,r14",
        ],
        "exclusive four-argument callback lease",
    )?;
    let invoke = dispatch
        .windows(5)
        .find_map(|w| {
            (w[0].text == "mov rax,[rax+20h]"
                && w[1].text == "mov rdx,r14"
                && w[2].text == "mov r8,r15"
                && w[3].text == "mov r9,r12"
                && w[4].text.starts_with("call qword ptr ["))
            .then_some(w[4].addr)
        })
        .ok_or_else(|| fail("four-argument closure invocation"))?;

    let mut inner_candidates = Vec::new();
    for l in &click {
        if !l.text.starts_with("lea rax,[") {
            continue;
        }
        let Some(t) = l.target else { continue };
        if s.read_usize(t) != Some(0)
            || s.read_usize(t + 8) != Some(0x18)
            || s.read_usize(t + 16) != Some(8)
        {
            continue;
        }
        let Some(f) = s.read_usize(t + 32) else {
            continue;
        };
        let Ok(b) = body(s, f, 0x400) else { continue };
        if has(&b, "mov r14b,[r12]") && has(&b, "mov rax,[r8+18h]") {
            inner_candidates.push(f);
        }
    }
    let inner = one(inner_candidates, "typed settings closure")?;
    let ib = body(s, inner, 0x400)?;
    require(
        &ib,
        &[
            "mov r14,r9",
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov rdx,[rsi+8]",
            "lea r15,[rbp-48h]",
            "mov rcx,r15",
            "mov [r15-8],r14",
            "lea r8,[rbp-50h]",
            "mov rcx,rdi",
            "mov edx,r14d",
            "lea rcx,[rbp-40h]",
        ],
        "typed settings Context construction",
    )?;
    let downgrade = one(
        calls(&ib)
            .into_iter()
            .filter(|&f| prefix(s, f, 4, 1).is_ok_and(|b| has(&b, "movsd xmm0,[rdx]")))
            .collect(),
        "strong to weak constructor",
    )?;
    if !ib.windows(5).any(|w| {
        w[0].text == "mov rdx,[rsi+8]"
            && w[1].text == "lea r15,[rbp-48h]"
            && w[2].text == "mov rcx,r15"
            && w[3].text.starts_with("call ")
            && w[3].target == Some(downgrade)
            && w[4].text == "mov [r15-8],r14"
    }) {
        return Err(fail("strong Entity used to build Context"));
    }
    let down = prefix(s, downgrade, 0x2a, 13)?;
    require(
        &down,
        &[
            "movsd xmm0,[rdx]",
            "mov rax,[rdx+8]",
            "cmp rax,0FFFFFFFFFFFFFFFFh",
            "lock inc qword ptr [rax+8]",
            "movlps [rcx],xmm0",
            "movups xmm0,[rdx+10h]",
            "movups [rcx+10h],xmm0",
            "mov [rcx+8],rax",
            "mov rax,rcx",
            "ret",
        ],
        "retaining Entity downgrade leaf",
    )?;
    if down.len() != 13
        || down[11].text != "ret"
        || down[12].text != "ud2"
        || !down[3].text.starts_with("je ")
        || down[3].target != Some(down[6].addr)
        || !down[5].text.starts_with("jle ")
        || down[5].target != Some(down[12].addr)
    {
        return Err(fail("downgrade leaf boundary"));
    }
    if !ib.windows(3).any(|w| {
        w[0].text == "lea rcx,[rbp-40h]"
            && w[1].text == "mov byte ptr [rbp-9],1"
            && w[2].text.starts_with("call ")
            && w[2].target == Some(weak_drop)
    }) {
        return Err(fail("Context weak drop pairing"));
    }
    let type_ptr = ib
        .iter()
        .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("settings TypeId witness"))?;
    let settings_type = [
        s.read_usize(type_ptr).ok_or_else(|| fail("TypeId low"))? as u64,
        s.read_usize(type_ptr + 8)
            .ok_or_else(|| fail("TypeId high"))? as u64,
    ];
    if settings_type == [0, 0] {
        return Err(fail("empty settings TypeId"));
    }
    let settings_type_getter = locate_type_getter(s, type_ptr)?;
    let mut notify_candidates = Vec::new();
    for candidate in calls(&ib) {
        let Ok(b) = prefix(s, candidate, 0x12, 5) else {
            continue;
        };
        if b.len() == 5
            && b[0].text == "mov rax,[rcx]"
            && b[1].text == "mov edx,[rcx+8]"
            && b[2].text == "mov r8d,[rcx+0Ch]"
            && b[3].text == "mov rcx,rax"
            && b[4].text.starts_with("jmp ")
            && b[4].target.is_some_and(|t| s.is_code(t))
        {
            notify_candidates.push(candidate);
        }
    }
    if hosted && notify_candidates.is_empty() {
        // The current typed closure inlines Context::notify. Keep the
        // original callable ABI only if a unique leaf unpacks that same
        // App, index and generation and tail-calls the exact same target.
        let targets = ib
            .windows(4)
            .filter_map(|w| {
                (w[0].text == "mov rcx,[rbp-50h]"
                    && w[1].text == "mov edx,[rbp-48h]"
                    && w[2].text == "mov r8d,[rbp-44h]"
                    && w[3].text.starts_with("call "))
                .then_some(w[3].target)
                .flatten()
            })
            .collect();
        let target = one(targets, "inline notification ownership")?;
        if !s.is_code(target) {
            return Err(fail("inline notification call target"));
        }
        let thunk = b"\x48\x8b\x01\x8b\x51\x08\x44\x8b\x41\x0c\x48\x89\xc1\xe9";
        for entry in s.find_bytes_iter(thunk) {
            if let Ok(leaf) = prefix(s, entry, 0x12, 5)
                && leaf.len() == 5
                && terminal(&leaf) == Some(target)
            {
                notify_candidates.push(entry);
            }
        }
    }
    let notify = one(notify_candidates, "Context notification thunk")?;
    let mut strong_candidates = Vec::new();
    for candidate in calls(&click) {
        let Ok(b) = body(s, candidate, 0x80) else {
            continue;
        };
        if has(&b, "add rcx,8") && calls(&b).len() == 1 && terminal(&b) == Some(weak_drop) {
            strong_candidates.push(candidate);
        }
    }
    let strong_drop = one(strong_candidates, "paired strong entity destructor")?;
    let outer = outer_invocation(s, callback_vtable, hosted)?;
    Ok(Metadata {
        downgrade,
        weak_drop,
        weak_pointer_offset: 8,
        upgrade,
        strong_drop,
        update,
        notify,
        settings_type,
        settings_type_getter,
        type_getter_offset: 0x18,
        weak_entity_offset: 0x38,
        entity_size: 32,
        context_size: 40,
        outer,
        update_dispatch,
        update_invoke: invoke,
    })
}

fn locate_type_getter(s: &ReferenceScan<'_, '_>, type_ptr: usize) -> Result<usize, String> {
    let type_bytes = s
        .read(type_ptr, 16)
        .ok_or_else(|| fail("settings TypeId bytes"))?;
    let constants = s.find_bytes(type_bytes);
    if constants.is_empty() || constants.len() > 16 {
        return Err(fail("settings TypeId constant copies"));
    }
    let mut getters = Vec::new();
    // Leaf getters have no unwind record; use raw RIP references, then decode the entire
    // 14-byte leaf and verify its actual constant target instead of trusting noisy xrefs.
    for data in constants {
        for (field, _) in s.rip_refs(data..data + 1) {
            let Some(start) = field.checked_sub(6) else {
                continue;
            };
            let Ok(b) = prefix(s, start, 14, 4) else {
                continue;
            };
            if b.len() == 4
                && b[0].text == "mov rax,rcx"
                && b[1].text.starts_with("movups xmm0,[")
                && b[1].target == Some(data)
                && b[2].text == "movups [rcx],xmm0"
                && b[3].text == "ret"
                && b[3].addr + b[3].len == start + 14
            {
                getters.push(start);
            }
        }
    }
    one(getters, "constant settings TypeId getter")
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenderContext {
    /// One-based native section argument number, counting the output pointer as one.
    pub argument: usize,
    pub stack_offset: usize,
    pub app_offset: usize,
    pub weak_entity_offset: usize,
    /// Native Context::entity getter. Returns an owned strong Entity and panics if dead.
    /// Runtime callers can instead use the validated optional upgrade on Context+weak offset.
    pub entity_getter: usize,
}

/// Bind the separately validated native section renderer to the same settings entity bridge.
pub fn locate_render_context(
    s: &ReferenceScan<'_, '_>,
    section: usize,
    metadata: &Metadata,
) -> Result<RenderContext, String> {
    let b = body(s, section, 0x5000)?;
    let saves = [
        "push rbp", "push r15", "push r14", "push r13", "push r12", "push rsi", "push rdi",
        "push rbx",
    ];
    if !b
        .iter()
        .take(saves.len())
        .map(|l| l.text.as_str())
        .eq(saves)
        || b.get(9).is_none_or(|line| line.text != "lea rbp,[rsp+80h]")
    {
        return Err(fail("section sixth-argument frame"));
    }
    // The verified renderers keep Context in different nonvolatile registers.
    // In each frame the sixth Win64 argument is at entry RSP+30h.
    let (allocation, context_register, fields) = match b[8].text.as_str() {
        "sub rsp,688h" => (
            0x688,
            "r13",
            ["mov r14,[r13]", "mov esi,[r13+8]", "mov edi,[r13+0Ch]"],
        ),
        "sub rsp,2A8h" => (
            0x2a8,
            "r12",
            ["mov rsi,[r12]", "mov r15d,[r12+8]", "mov ebx,[r12+0Ch]"],
        ),
        "sub rsp,298h" => (
            0x298,
            "r15",
            ["mov rdi,[r15]", "mov r14d,[r15+8]", "mov esi,[r15+0Ch]"],
        ),
        _ => return Err(fail("section sixth-argument frame")),
    };
    let stack_offset = allocation + saves.len() * 8 + 0x30 - 0x80;
    let context_load = format!("mov {context_register},[rbp+{stack_offset:X}h]");
    let fifth_offset = stack_offset - 8;
    let fifth_load = format!("mov rcx,[rbp+{fifth_offset:X}h]");
    let head = &b[..b.len().min(35)];
    if head
        .windows(2)
        .filter(|pair| pair[0].text == context_load && pair[1].text == fifth_load)
        .count()
        != 1
    {
        return Err(fail("section fifth/sixth argument provenance"));
    }
    require(head, &fields, "section Context/App/EntityId provenance")?;
    let getter_argument = format!("mov rdx,{context_register}");
    let mut getters = Vec::new();
    for pair in b.windows(2) {
        if pair[0].text != getter_argument || !pair[1].text.starts_with("call ") {
            continue;
        }
        let Some(f) = pair[1].target else { continue };
        let Ok(g) = body(s, f, 0x180) else { continue };
        if calls(&g).contains(&metadata.upgrade) && calls(&g).contains(&metadata.weak_drop) {
            getters.push(f);
        }
    }
    let entity_getter = one(getters, "section Context strong getter")?;
    let g = body(s, entity_getter, 0x180)?;
    require(
        &g,
        &[
            "mov rsi,rcx",
            "mov eax,[rdx+8]",
            "mov ecx,[rdx+0Ch]",
            "mov r8,[rdx+10h]",
            "cmp r8,0FFFFFFFFFFFFFFFFh",
            "lock inc qword ptr [r8+8]",
            "add rdx,18h",
            "movups xmm0,[rdx]",
            "movups [rdx+8],xmm0",
            "mov [rdx-8],eax",
            "mov [rdx-4],ecx",
            "mov [rdx],r8",
            "lea rcx,[rbp-40h]",
            "lea rdx,[rbp-20h]",
            "cmp dword ptr [rbp-40h],0",
            "movups [rsi+10h],xmm1",
            "movups [rsi],xmm0",
        ],
        "Context getter retained weak/strong layout",
    )?;
    if adjacent_call(&g, "lea rdx,[rbp-20h]") != Some(metadata.upgrade)
        || adjacent_call(&g, "lea rcx,[rbp-18h]") != Some(metadata.weak_drop)
    {
        return Err(fail("Context getter ownership pairs disagree"));
    }
    if metadata.weak_pointer_offset != 8
        || metadata.entity_size != 32
        || metadata.context_size != 40
    {
        return Err(fail("Context bridge layout disagreement"));
    }
    Ok(RenderContext {
        argument: 6,
        stack_offset,
        app_offset: 0,
        weak_entity_offset: 8,
        entity_getter,
    })
}

fn inline_callback_release(
    s: &ReferenceScan<'_, '_>,
    dispatch: &[x86::Line],
    drop: usize,
    guard: usize,
) -> Result<usize, String> {
    // The host inlines the vtable size/alignment check in both paths.
    // Once forwards the pair's data pointer as argument one, then releases
    // that allocation. Drop first calls the optional destructor on that data.
    let dropped = body(s, drop, 0x100)?;
    let once = dispatch
        .windows(17)
        .find(|w| {
            w[0].text == "mov rdi,rdx"
                && w[1].text == "mov rsi,rcx"
                && w[2].text == "mov [rbp-10h],rcx"
                && w[3].text == "mov [rbp-8],rdx"
                && w[4].text == "mov rax,[rdx+18h]"
                && w[5].text == "mov rdx,r8"
                && w[6].text == "mov r8,r9"
                && w[7].text.starts_with("call qword ptr [")
                && w[7].target == Some(guard)
                && w[8].text == "nop"
                && w[9].text == "mov rbx,[rdi+8]"
                && w[10].text == "test rbx,rbx"
                && w[11].text.starts_with("je ")
                && w[12].text == "mov r8,[rdi+10h]"
                && w[13].text.starts_with("lea rcx,[")
                && w[13].target.is_some()
                && w[14].text == "mov rdx,rsi"
                && w[15].text == "mov r9,rbx"
                && w[16].text.starts_with("call ")
        })
        .ok_or_else(|| fail("inline owned callback invocation"))?;
    let release = once[16]
        .target
        .filter(|&f| s.is_code(f))
        .ok_or_else(|| fail("inline owned callback deallocation"))?;
    let matched = dropped.windows(19).any(|w| {
        w[0].text == "mov rsi,rcx"
            && w[1].text == "mov rax,[rcx+8]"
            && w[2].text == "mov [rbp-10h],rax"
            && w[3].text == "mov rax,[rax]"
            && w[4].text == "test rax,rax"
            && w[5].text.starts_with("je ")
            && w[5].target == Some(w[10].addr)
            && w[6].text == "mov rcx,[rsi]"
            && w[7].text == "mov [rbp-18h],rcx"
            && w[8].text.starts_with("call qword ptr [")
            && w[8].target == Some(guard)
            && w[9].text == "nop"
            && w[10].text == "mov rax,[rbp-10h]"
            && w[11].text == "mov rdi,[rax+8]"
            && w[12].text == "test rdi,rdi"
            && w[13].text.starts_with("je ")
            && w[14].text == "mov r8,[rax+10h]"
            && w[15].text == "mov rdx,[rsi]"
            && w[16].text.starts_with("lea rcx,[")
            && w[16].target == once[13].target
            && w[17].text == "mov r9,rdi"
            && w[18].text.starts_with("call ")
            && w[18].target == Some(release)
    });
    matched
        .then_some(release)
        .ok_or_else(|| fail("callback pair inline drop/free disagreement"))
}

fn outer_invocation(
    s: &ReferenceScan<'_, '_>,
    callback_vtable: usize,
    hosted: bool,
) -> Result<OuterInvocation, String> {
    // First bind the native callback to the same Item representation consumed below.
    let mut native_rows = Vec::new();
    for r in s.code_refs(callback_vtable..callback_vtable + 1) {
        let Ok(b) = body(s, r.function, 0x400) else {
            continue;
        };
        if table_after_store(&b, "mov [rbx+58h],rax") == Some(callback_vtable)
            && has(&b, "mov [rbx+50h],rax")
            && has(&b, "mov [rbx+0A0h],r14w")
            && has(&b, "mov [rbx+0A2h],r8b")
            && has(&b, "mov [rbx+0A3h],dl")
        {
            native_rows.push(r.function);
        }
    }
    one(native_rows, "native Item callback owner")?;
    // Converter moves the exact fat callback at input Item+50/+58 to a typed row constructor.
    const CONVERT: Pattern = Pattern::new("41 0F 10 46 50 41 B2 01");
    const HOSTED_CONVERT: Pattern = Pattern::new("0F 10 46 50 41 B2 01");
    let mut converters = Vec::new();
    for hit in s.scan(if hosted { HOSTED_CONVERT } else { CONVERT }) {
        let Some((start, _)) = s.function_bounds(hit) else {
            continue;
        };
        let Ok(b) = body(s, start, 0x600) else {
            continue;
        };
        let owner = if hosted { "rsi" } else { "r14" };
        if has(&b, &format!("mov {owner},rdx"))
            && has(&b, &format!("movzx r9d,word ptr [{owner}+0A0h]"))
            && has(&b, &format!("mov al,[{owner}+0A2h]"))
            && has(&b, &format!("mov cl,[{owner}+0A3h]"))
            && (!hosted
                || (has(&b, "mov r10b,[rsi+0A4h]")
                    && b.iter()
                        .any(|l| l.addr == hit && l.text == "movups xmm0,[rsi+50h]")))
            && has(&b, "movups [rsp+30h],xmm0")
            && has(&b, "mov [rsp+28h],cl")
            && has(&b, "mov [rsp+20h],al")
        {
            converters.push(start);
        }
    }
    let item_converter = one(converters, "A8 Item callback converter")?;
    let cv = body(s, item_converter, 0x600)?;
    let row_constructor = cv
        .windows(2)
        .find_map(|p| {
            (p[0].text == "lea rcx,[rbp-40h]" && p[1].text.starts_with("call "))
                .then_some(p[1].target)
                .flatten()
        })
        .ok_or_else(|| fail("converted row constructor"))?;
    let row = body(s, row_constructor, 0x300)?;
    if hosted {
        require(
            &row,
            &[
                "mov r15,[rbp+88h]",
                "mov r12,[rbp+80h]",
                "mov [rsi+0AAh],dl",
                "mov [rsi+0ABh],cl",
            ],
            "hosted row argument slots",
        )?;
        if !row.windows(5).any(|w| {
            w[0].text == "mov ecx,10h"
                && w[1].text == "mov edx,8"
                && w[2].text.starts_with("call ")
                && w[3].text == "test rax,rax"
                && w[4].text.starts_with("je ")
        }) {
            return Err(fail("hosted callback pair allocation"));
        }
    } else {
        require(
            &row,
            &["mov r15,[rbp+0A8h]", "mov r12,[rbp+0A0h]", "push 10h"],
            "row argument slots",
        )?;
    }
    require(
        &row,
        &["mov [rax],r12", "mov [rax+8],r15", "mov [rsi+58h],rax"],
        "boxed original callback pair",
    )?;
    let wrapper_vtable = table_after_store(&row, "mov [rsi+60h],rax")
        .ok_or_else(|| fail("converted callback table"))?;
    if s.read_usize(wrapper_vtable + 8) != Some(16) || s.read_usize(wrapper_vtable + 16) != Some(8)
    {
        return Err(fail("callback pair owner size"));
    }
    let slot = |offset| {
        s.read_usize(wrapper_vtable + offset)
            .ok_or_else(|| fail("converted callback slot"))
    };
    let mut_call = slot(32)?;
    let shared_call = slot(40)?;
    let once = slot(24)?;
    let box_drop = slot(0)?;
    let mut guard = None;
    for (f, offset) in [
        (mut_call, "mov rax,[rax+20h]"),
        (shared_call, "mov rax,[rax+28h]"),
    ] {
        let b = prefix(s, f, 0x15, 5)?;
        if b.len() != 5
            || b[0].text != "mov r9,[rcx]"
            || b[1].text != "mov rax,[rcx+8]"
            || b[2].text != offset
            || b[3].text != "mov rcx,r9"
            || !b[4].text.starts_with("jmp qword ptr [")
        {
            return Err(fail("three-argument original callback forwarding"));
        }
        if let Some(g) = guard {
            if b[4].target != Some(g) {
                return Err(fail("callback dispatch guards disagree"));
            }
        } else {
            guard = b[4].target;
        }
    }
    let ob = prefix(s, once, 0x15, 6)?;
    require(
        &ob,
        &[
            "mov r9,r8",
            "mov r8,rdx",
            "mov rax,[rcx]",
            "mov rdx,[rcx+8]",
            "mov rcx,rax",
        ],
        "owned callback argument forwarding",
    )?;
    let once_dispatch = terminal(&ob).ok_or_else(|| fail("owned callback dispatcher"))?;
    let od = body(s, once_dispatch, 0x100)?;
    let box_free = if hosted {
        inline_callback_release(
            s,
            &od,
            box_drop,
            guard.ok_or_else(|| fail("callback guard"))?,
        )?
    } else {
        require(
            &od,
            &[
                "mov [rbp-18h],rcx",
                "mov [rbp-10h],rdx",
                "mov rax,[rdx+18h]",
                "mov rdx,r8",
                "mov r8,r9",
                "lea rcx,[rbp-18h]",
            ],
            "owned callback three-argument call",
        )?;
        if !od
            .iter()
            .any(|l| l.text.starts_with("call qword ptr [") && l.target == guard)
        {
            return Err(fail("owned callback guard"));
        }
        let box_free = adjacent_call(&od, "lea rcx,[rbp-18h]")
            .ok_or_else(|| fail("owned callback allocation free"))?;
        let bf = prefix(s, box_free, 0x1a, 9)?;
        require(
            &bf,
            &[
                "mov rax,[rcx+8]",
                "mov r8,[rax+8]",
                "test r8,r8",
                "mov rdx,[rax+10h]",
                "mov rcx,[rcx]",
                "ret",
            ],
            "vtable-sized callback allocation free",
        )?;
        let bd = body(s, box_drop, 0x100)?;
        require(
            &bd,
            &[
                "mov rax,[rcx+8]",
                "mov rax,[rax]",
                "test rax,rax",
                "mov rcx,[rcx]",
            ],
            "callback pair drop ownership",
        )?;
        if terminal(&bd) != Some(box_free) {
            return Err(fail("callback drop/free pairing"));
        }
        box_free
    };
    Ok(OuterInvocation {
        item_converter,
        row_constructor,
        wrapper_vtable,
        mut_call,
        shared_call,
        once,
        once_dispatch,
        box_drop,
        box_free,
    })
}

