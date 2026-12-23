//! Immutable typed-Div/owned-child facts. This does not install hooks or authorize input.
use crate::{chat_container_locators, chat_hitbox_frame_locators, reference_scan::ReferenceScan};
use phoenix_hook::x86::{self, Line};
use std::collections::{BTreeMap, BTreeSet};

pub const TYPED_PREFIX: &str = "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 28 03 00 00";
pub const REPLAY_PREFIX: &str = "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 08 02 00 00";
// This helper has a native stack-probe call in its prologue. Its prefix is not a promise
// that ordinary entry-hook/unwind relocation supports it; the installer must prove that.
pub const DEFERRED_PREFIX: &str = "55 41 57 41 56 56 57 53 B8 98 13 00 00 E8 ?? ?? ?? ?? 48 29 C4";

#[derive(Clone, Copy, Debug)]
pub struct ChildCall {
    pub call: usize,
    pub original_return: usize,
    /// hook_call replaces the six-byte FF15 with E8 + NOP; the bridge sees +5.
    pub patched_return: usize,
}
#[derive(Clone, Copy, Debug)]
pub struct Replay {
    /// RCX output, RDX Window, R8 ranges, R9 replay storage; stack argument is opaque.
    pub entry: usize,
    /// Sole incoming stack word at entry RSP+28h, in addition to RCX/RDX/R8/R9.
    /// Return registers have no established semantic type and must be transported opaquely.
    pub stack_arguments: usize,
    pub source_base: usize,
    pub source_length: usize,
    pub pending_capacity: usize,
    pub pending_base: usize,
    pub pending_length: usize,
}
#[derive(Clone, Copy, Debug)]
pub struct Deferred {
    /// RCX Window, RDX supplied AnyElement, XMM2/XMM3 scalar floats.
    /// Two stack arguments are transported opaquely; no semantic signature is claimed.
    pub entry: usize,
    /// Two opaque stack words at entry RSP+28h/+30h, copied unchanged by call barriers.
    pub stack_arguments: usize,
    pub direct_calls: [usize; 5],
    /// Mandatory original E8 in the linear prologue, before SUB RSP and queue work.
    /// A before-tail invalidator forwards this opaque original target without entry relocation.
    pub invalidation_call: usize,
    pub invalidation_target: usize,
    pub queue_capacity: usize,
    pub queue_base: usize,
    pub queue_length: usize,
    pub record_bytes: usize,
    pub element_in_record: usize,
}
#[derive(Clone, Copy, Debug)]
pub struct PaintWrapper {
    pub vtable: usize,
    pub bytes: usize,
}
/// Read only on normal return of the existing typed prepaint scope. Its native own-node
/// creation must have been observed; native prepaint already popped that node from the stack.
#[derive(Clone, Copy, Debug)]
pub struct ReturnedStateMetadata {
    pub phase_tag: usize,
    pub phase_active: u8,
    pub node: usize,
    pub hitbox: usize,
    pub hitbox_niche: usize,
    pub hitbox_absent: u8,
    /// Last displacement byte of the actual returned drawable's own Hitbox store.
    pub hitbox_witness: usize,
}
#[derive(Clone, Copy, Debug)]
pub struct TreeMetadata {
    /// Exact typed-Div E8; RCX is the fresh pending tree, RAX is its new node index.
    pub node_create_call: usize,
    pub node_create_target: usize,
    pub node_pop_call: usize,
    pub node_pop_target: usize,
    /// Native replay helper calls; incoming R12 is its actual old source-node index.
    pub replay_node_calls: [usize; 2],
    pub pending_tree: usize,
    pub completed_tree: usize,
    pub stack_capacity: usize,
    pub stack_base: usize,
    pub stack_length: usize,
    pub nodes_capacity: usize,
    pub nodes_base: usize,
    pub nodes_length: usize,
    pub node_stride: usize,
    pub parent_tag: usize,
    pub parent_index: usize,
    pub replay_node_start: usize,
    pub replay_node_end: usize,
    pub replay_hitbox_start: usize,
    pub replay_hitbox_end: usize,
    pub replay_deferred_start: usize,
    pub replay_deferred_end: usize,
    pub replay_output_source_ranges: usize,
    pub replay_source_ranges_bytes: usize,
    pub replay_output_hitbox_start: usize,
    pub replay_output_node_start: usize,
    pub mapping_capacity: usize,
    pub mapping_base: usize,
    pub mapping_length: usize,
    pub mapping_stride: usize,
    pub mapping_old_start: usize,
    pub mapping_old_end: usize,
    pub mapping_new_start: usize,
    /// Native reported end uses requested count. Runtime must also check actual append delta.
    pub mapping_new_end: usize,
    pub mapping_flag: usize,
    pub completed_mouse_capacity: usize,
    pub completed_mouse_base: usize,
    pub completed_mouse_length: usize,
    pub mouse_stride: usize,
    pub wrappers: [PaintWrapper; 2],
    pub wrapper_original_data: usize,
    pub wrapper_original_vtable: usize,
    pub wrapper_hitbox: usize,
}
#[derive(Clone, Copy, Debug)]
pub struct Metadata {
    pub tree: TreeMetadata,
    pub returned: ReturnedStateMetadata,
    pub root_vtable: usize,
    pub div_vtables: [usize; 2],
    pub prepaint_thunk: usize,
    /// Win64 RCX actual drawable self, RDX Window, R8 App; RAX is opaque.
    pub typed_prepaint: usize,
    pub drawable_bytes: usize,
    pub embedded_div: usize,
    pub interactivity: usize,
    pub prepaint_slot: usize,
    pub children_in_div: usize,
    pub children_tag: usize,
    pub children_heap_base: usize,
    pub children_heap_length: usize,
    pub children_inline_capacity: usize,
    pub entry_bytes: usize,
    pub entry_liveness: usize,
    pub entry_self: usize,
    pub entry_vtable: usize,
    /// Optional arena owner; native direct-owned elements legitimately store zero here.
    /// This is not a liveness condition and must never be required to admit a child.
    pub entry_arena_owner: usize,
    pub div_absence_gates: [usize; 3],
    pub interactivity_absence_gate: usize,
    pub accessibility_gate: usize,
    /// Both native branches bypass all accessibility work at the proved common join.
    pub accessibility_skips: [u8; 2],
    /// Fresh Window byte: any value other than active bypasses the same entire branch.
    pub window_accessibility_gate: usize,
    pub window_accessibility_active: u8,
    pub traversal: usize,
    /// Incoming R15 is the selected entry; RBX is Window+1970 state, never context.
    pub ordinary: ChildCall,
    /// Incoming R15 is the SmallVec; selected receiver/vtable are RCX/RAX-derived.
    pub indexed: ChildCall,
    pub cfg_slot: usize,
    pub unsupported_callbacks: [ChildCall; 3],
    pub unsupported_stack_arguments: usize,
    /// Opaque value observed in the shared slot during this scan, never a hook target.
    /// The Windows loader can replace the file's local stub with an external dispatcher.
    /// Installation must freshly validate/store the live executable dispatcher and compare
    /// every installed hook's returned original target against that same live value.
    pub cfg_observed_target: usize,
    pub publisher: usize,
    pub publisher_call: usize,
    pub publisher_return: usize,
    /// At publisher call: R15 I, RCX output scratch, RDX Window, R8 bounds, R9 behavior.
    pub publisher_behavior: usize,
    pub replay: Replay,
    pub deferred: Deferred,
    pub structural_witness: usize,
}

fn fail(stage: &str) -> String {
    format!("child prepaint {stage}: unsupported or ambiguous structure")
}
fn body(scan: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Result<Vec<Line>, String> {
    let (start, end) = scan
        .function_bounds(at)
        .ok_or_else(|| fail("unwind bounds"))?;
    if start != at || end - start > limit {
        return Err(format!(
            "{} at {at:#x}, bounds {start:#x}..{end:#x}, limit {limit:#x}",
            fail("body bound")
        ));
    }
    let mut lines = x86::disasm(
        scan.read(start, end - start)
            .ok_or_else(|| fail("body bytes"))?,
        start,
        usize::MAX,
    );
    for line in &mut lines {
        for d in ['A', 'B', 'C', 'D', 'E', 'F'] {
            line.text = line.text.replace(&format!("+0{d}"), &format!("+{d}"));
        }
    }
    Ok(lines)
}
fn window_accessibility_operand(text: &str) -> Option<(usize, u8)> {
    let (offset, active) = text.strip_prefix("cmp byte ptr [rsi+")?.split_once("],")?;
    let offset = usize::from_str_radix(offset.strip_suffix('h')?, 16).ok()?;
    let active = active.parse::<u8>().ok()?;
    (offset != 0 && active == 1).then_some((offset, active))
}

fn matches(line: &Line, text: &str) -> bool {
    match text {
        "$call" => line.text.starts_with("call ") && line.target.is_some(),
        "$indirect" => {
            line.text.starts_with("call qword ptr [") && line.len == 6 && line.target.is_some()
        }
        "$lea" => line.text.starts_with("lea rax,[") && line.target.is_some(),
        "$lea_rdx" => line.text.starts_with("lea rdx,[") && line.target.is_some(),
        "$local_r8" => line.text.starts_with("lea r8,[rbp"),
        "$window_accessibility" => window_accessibility_operand(&line.text).is_some(),
        "$je" => line.text.starts_with("je ") && line.target.is_some(),
        "$jb" => line.text.starts_with("jb ") && line.target.is_some(),
        "$jae" => line.text.starts_with("jae ") && line.target.is_some(),
        "$jne" => line.text.starts_with("jne ") && line.target.is_some(),
        "$jmp" => line.text.starts_with("jmp ") && line.target.is_some(),
        _ => line.text == text,
    }
}
fn occurrences(code: &[Line], seq: &[&str]) -> Vec<usize> {
    code.windows(seq.len())
        .enumerate()
        .filter_map(|(i, w)| w.iter().zip(seq).all(|(l, s)| matches(l, s)).then_some(i))
        .collect()
}
fn need(code: &[Line], seq: &[&str], stage: &str) -> Result<usize, String> {
    match occurrences(code, seq).as_slice() {
        [i] => Ok(*i),
        _ => Err(fail(stage)),
    }
}
fn require(code: &[Line], seq: &[&str], stage: &str) -> Result<(), String> {
    need(code, seq, stage).map(|_| ())
}
fn callee(code: &[Line], seq: &[&str], stage: &str) -> Result<usize, String> {
    let i = need(code, seq, stage)?;
    code[i + seq.len() - 1].target.ok_or_else(|| fail(stage))
}
fn same_callees(code: &[Line], seq: &[&str], count: usize, stage: &str) -> Result<usize, String> {
    let sites = occurrences(code, seq);
    if sites.len() != count {
        return Err(fail(stage));
    }
    let target = code[sites[0] + seq.len() - 1]
        .target
        .ok_or_else(|| fail(stage))?;
    if sites
        .iter()
        .any(|i| code[i + seq.len() - 1].target != Some(target))
    {
        return Err(fail(stage));
    }
    Ok(target)
}
fn branch(code: &[Line], from: usize, to: usize, stage: &str) -> Result<(), String> {
    if code[from].target == Some(code[to].addr) {
        Ok(())
    } else {
        Err(fail(stage))
    }
}
fn thunk(scan: &ReferenceScan<'_, '_>, at: usize) -> Result<usize, String> {
    let lines = x86::disasm(scan.read(at, 5).ok_or_else(|| fail("thunk bytes"))?, at, 1);
    match lines.as_slice() {
        [l] if l.len == 5 && l.text.starts_with("jmp ") => {
            l.target.ok_or_else(|| fail("thunk target"))
        }
        _ => Err(fail("tail thunk")),
    }
}
fn child_call(scan: &ReferenceScan<'_, '_>, line: &Line) -> Result<(ChildCall, usize), String> {
    if line.len != 6 || scan.read(line.addr, 2) != Some(&[0xff, 0x15][..]) {
        return Err(fail("exact FF15"));
    }
    let slot = line.target.ok_or_else(|| fail("CFG slot"))?;
    Ok((
        ChildCall {
            call: line.addr,
            original_return: line.addr + 6,
            patched_return: line.addr + 5,
        },
        slot,
    ))
}

// The checked entry hook's continuation uses R11 as scratch. Unwind parsing alone does
// not establish that contract: no reachable continuation path may consume incoming R11.
// Calls retain fallthrough; ABI-clobbered R11 cannot introduce an incoming-value dependency.
fn continuation_r11(code: &[Line], displaced: usize, stage: &str) -> Result<(), String> {
    let start = code.first().ok_or_else(|| fail(stage))?.addr;
    let indices: BTreeMap<_, _> = code.iter().enumerate().map(|(i, l)| (l.addr, i)).collect();
    let continuation = start
        .checked_add(displaced)
        .and_then(|at| indices.get(&at).copied())
        .ok_or_else(|| fail(stage))?;
    let uses_r11 = |text: &str| {
        text.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| matches!(word, "r11" | "r11d" | "r11w" | "r11b"))
    };
    let independent_write = |text: &str| {
        if matches!(text, "xor r11d,r11d" | "xor r11,r11") {
            return true;
        }
        let Some((destination, source)) = text.split_once(',') else {
            return false;
        };
        matches!(destination, "mov r11" | "mov r11d" | "lea r11" | "lea r11d") && !uses_r11(source)
    };
    let mut pending = vec![(continuation, false)];
    let mut visited = BTreeSet::new();
    let mut returned = false;
    while let Some((i, mut defined)) = pending.pop() {
        if !visited.insert((i, defined)) {
            continue;
        }
        if visited.len() > 20000 {
            return Err(fail(stage));
        }
        let line = code.get(i).ok_or_else(|| fail(stage))?;
        if independent_write(&line.text) {
            defined = true;
        } else if !defined && uses_r11(&line.text) {
            return Err(fail(stage));
        }
        if line.text == "ret" {
            returned = true;
            continue;
        }
        if matches!(line.text.as_str(), "ud2" | "int3") {
            continue;
        }
        if line.text.starts_with('j') || line.text.starts_with("loop") {
            let to = line
                .target
                .and_then(|at| indices.get(&at).copied())
                .ok_or_else(|| fail(stage))?;
            pending.push((to, defined));
            if line.text.starts_with("jmp ") {
                continue;
            }
        }
        pending.push((i + 1, defined));
    }
    if returned { Ok(()) } else { Err(fail(stage)) }
}

fn root(
    scan: &ReferenceScan<'_, '_>,
    container: chat_container_locators::Metadata,
) -> Result<(usize, usize, usize, Vec<Line>), String> {
    let convert = body(scan, thunk(scan, container.div_into_any)?, 0x300)?;
    require(
        &convert,
        &["mov rdi,rdx", "mov rsi,rcx"],
        "conversion input",
    )?;
    let at = need(
        &convert,
        &[
            "mov [rsi],rax",
            "mov [rsi+8],rcx",
            "$lea",
            "mov [rsi+10h],rax",
            "mov qword ptr [rsi+18h],0",
        ],
        "direct AnyElement output",
    )?;
    let vtable = convert[at + 2].target.ok_or_else(|| fail("root vtable"))?;
    let allocation = callee(
        &convert,
        &["mov rcx,rsi", "mov rdx,rbx", "$call"],
        "arena conversion",
    )?;
    let code = body(scan, allocation, 0x300)?;
    require(
        &code,
        &[
            "lea rcx,[rbp-60h]",
            "mov r8d,88h",
            "mov rdx,[rbp+138h]",
            "$call",
        ],
        "Div move",
    )?;
    require(
        &code,
        &["mov edx,8", "mov r8d,108h", "mov rcx,rbx", "$call"],
        "arena drawable allocation",
    )?;
    require(
        &code,
        &[
            "lea rcx,[rbp+A7h]",
            "mov r8d,88h",
            "mov rdx,[rbp+138h]",
            "$call",
            "mov byte ptr [rdi],0",
            "mov [rbp+130h],rdi",
            "lea rcx,[rdi+1]",
            "lea rdx,[rbp+28h]",
            "mov r8d,107h",
            "$call",
        ],
        "arena drawable incorporation",
    )?;
    let out = need(
        &code,
        &[
            "mov [rsi],rax",
            "mov [rsi+8],rdx",
            "$lea",
            "mov [rsi+10h],rax",
            "mov [rsi+18h],rcx",
        ],
        "arena AnyElement output",
    )?;
    if code[out + 2].target != Some(vtable)
        || scan.read_usize(vtable + 8) != Some(0x108)
        || scan.read_usize(vtable + 0x10) != Some(8)
    {
        return Err(fail("arena vtable identity/layout"));
    }
    let prepaint_thunk = scan
        .read_usize(vtable + 0x28)
        .ok_or_else(|| fail("vtable prepaint"))?;
    let typed = thunk(scan, prepaint_thunk)?;
    Ok((vtable, prepaint_thunk, typed, body(scan, typed, 0x1000)?))
}

/// Fresh typed entry and exact owned child dispatch metadata only. Every address is obtained
/// from the supplied root conversion, checked direct calls, or the independently proved publisher.
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    container: chat_container_locators::Metadata,
    frame: chat_hitbox_frame_locators::Metadata,
) -> Result<Metadata, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64 || frame.hitbox_stride != 0x30 {
        return Err(fail("Win64 frame"));
    }
    let (root_vtable, prepaint_thunk, typed_prepaint, typed) = root(scan, container)?;
    scan.validate_entry_unwind_plan(
        typed_prepaint,
        phoenix_hook::pattern::Pattern::new(TYPED_PREFIX),
        19,
    )
    .map_err(|_| fail("typed entry unwind prefix"))?;
    continuation_r11(&typed, 19, "typed continuation incoming R11 dependency")?;
    let typed_abi = need(
        &typed,
        &["mov rdi,r8", "mov rsi,rdx"],
        "typed Window/App ABI",
    )?;
    require(
        &typed,
        &["mov r15,rcx", "mov r14,[rcx+88h]"],
        "typed self/Interactivity",
    )?;
    require(&typed, &["lea rbx,[r15+80h]"], "embedded Div")?;
    let access = need(
        &typed,
        &[
            "movzx eax,byte ptr [r14+4E1h]",
            "xor r12d,r12d",
            "cmp eax,0Eh",
            "$je",
            "cmp eax,0FFh",
            "$je",
        ],
        "accessibility skip",
    )?;
    if typed[access + 3].target != typed[access + 5].target {
        return Err(fail("accessibility branch join"));
    }
    let after_access = need(
        &typed,
        &["lea r13,[rsi+1648h]"],
        "accessibility skip destination",
    )?;
    branch(&typed, access + 5, after_access, "accessibility bypass")?;
    let window_skip = need(
        &typed,
        &[
            "xor r12d,r12d",
            "$window_accessibility",
            "movaps xmm6,xmm8",
            "movlhps xmm6,xmm7",
            "$jne",
        ],
        "Window accessibility skip with zero R12d",
    )?;
    branch(
        &typed,
        window_skip + 4,
        after_access,
        "Window accessibility bypass",
    )?;
    if window_skip <= typed_abi + 1
        || typed[typed_abi + 2..window_skip].iter().any(|line| {
            line.text
                .split_whitespace()
                .nth(1)
                .and_then(|operand| operand.split(',').next())
                .is_some_and(|register| matches!(register, "rsi" | "esi" | "si" | "sil"))
        })
    {
        return Err(fail("original Window accessibility receiver"));
    }
    let (window_accessibility_gate, window_accessibility_active) =
        window_accessibility_operand(&typed[window_skip + 1].text)
            .ok_or_else(|| fail("Window accessibility compare operand"))?;
    let absent = need(
        &typed,
        &[
            "mov rax,[r15+88h]",
            "mov rcx,[rax+4C0h]",
            "mov rdx,[rax+4C8h]",
            "mov qword ptr [rax+4C0h],0",
            "test rcx,rcx",
            "$je",
        ],
        "Interactivity callback absence",
    )?;
    let after_callback = need(
        &typed,
        &["mov byte ptr [rbp+227h],1", "mov rcx,rdi", "$call"],
        "Interactivity absence destination",
    )?;
    branch(
        &typed,
        absent + 5,
        after_callback,
        "Interactivity absence branch",
    )?;
    let div = callee(
        &typed,
        &[
            "mov [rsp+38h],rdi",
            "mov [rsp+30h],rsi",
            "lea rax,[rbp+1D0h]",
            "mov [rsp+28h],rax",
            "lea rax,[rbp+140h]",
            "mov [rsp+20h],rax",
            "lea rcx,[rbp+90h]",
            "mov rdx,rbx",
            "$call",
        ],
        "typed Div invocation",
    )?;
    let div = body(scan, div, 0x1000)?;
    require(&div, &["mov rsi,rdx", "mov [rbp],rcx"], "Div self/output")?;
    require(
        &div,
        &["mov [rbp+78h],rsi", "mov rsi,[rsi+10h]"],
        "fresh Div retention",
    )?;
    let early = need(
        &div,
        &[
            "mov rdx,[rdx+20h]",
            "test rdx,rdx",
            "$je",
            "mov rax,[rsi+28h]",
            "mov rax,[rax+18h]",
            "lea rcx,[rbp-28h]",
            "mov r8,rbx",
            "$indirect",
        ],
        "early callback absence",
    )?;
    let empty = need(
        &div,
        &["mov dword ptr [rbp-28h],0"],
        "early callback empty value",
    )?;
    branch(&div, early + 2, empty, "early absence branch")?;
    require(
        &div,
        &[
            "mov rax,[rbp+78h]",
            "mov rcx,[rax]",
            "mov rax,[rax+8]",
            "mov [rbp+B0h],rax",
        ],
        "Div Interactivity retention",
    )?;
    let children = need(
        &div,
        &[
            "mov r8,[rbp+78h]",
            "lea rcx,[r8+10h]",
            "lea rdx,[r8+40h]",
            "add r8,30h",
        ],
        "owned child/callback aggregate",
    )?;
    require(
        &div,
        &["mov [rbp+28h],rdx", "mov [rbp+30h],rcx", "mov [rbp+38h],r8"],
        "child aggregate stores",
    )?;
    let interactivity = callee(
        &div,
        &[
            "lea rax,[rbp+10h]",
            "mov [rsp+48h],rax",
            "mov [rsp+40h],rsi",
            "mov [rsp+38h],rbx",
            "movss [rsp+30h],xmm0",
            "movss [rsp+28h],xmm6",
            "mov rax,[rbp+1E0h]",
            "mov [rsp+20h],rax",
            "mov rsi,[rbp]",
            "mov rcx,rsi",
            "mov rdx,[rbp+B0h]",
            "mov r8,[rbp+8]",
            "$call",
        ],
        "Interactivity input and aggregate",
    )?;
    let interactivity = body(scan, interactivity, 0x500)?;
    require(
        &interactivity,
        &[
            "mov rdi,r8",
            "mov r14,rdx",
            "mov [rbp+50h],rcx",
            "mov rbx,[rbp+E8h]",
        ],
        "Interactivity fresh ABI",
    )?;
    require(
        &interactivity,
        &[
            "mov rax,[rbp+D0h]",
            "mov [rbp+30h],r14",
            "mov rcx,[rbp+F0h]",
            "mov [rbp+38h],rcx",
            "mov [rbp+40h],rax",
            "mov rax,[rbp+F8h]",
            "movups xmm0,[rax]",
            "movups xmm1,[rax+10h]",
            "movups xmm2,[rax+20h]",
            "movups xmm3,[rax+30h]",
            "movaps [rbp-30h],xmm0",
            "movaps [rbp-20h],xmm1",
            "movaps [rbp-10h],xmm2",
            "movaps [rbp],xmm3",
            "movups xmm0,[rax+40h]",
            "movaps [rbp+10h],xmm0",
            "movups xmm0,[rax+50h]",
            "movaps [rbp+20h],xmm0",
        ],
        "Interactivity aggregate copy",
    )?;
    let style = callee(
        &interactivity,
        &[
            "lea r9,[rbp-30h]",
            "mov rcx,[rbp+50h]",
            "mov rdx,rbx",
            "mov r8,rdi",
            "$call",
        ],
        "style wrapper",
    )?;
    let style = body(scan, style, 0x1000)?;
    require(
        &style,
        &["mov rbx,r9", "mov rdi,rdx", "mov rsi,rcx"],
        "style aggregate input",
    )?;
    prove_style_copies(&style)?;
    let enriched = same_callees(
        &style,
        &[
            "lea rcx,[rbp+190h]",
            "lea rdx,[rbp+110h]",
            "$local_r8",
            "mov r9,rdi",
            "$call",
        ],
        3,
        "style downstream paths",
    )?;
    let enriched = body(scan, enriched, 0x700)?;
    require(
        &enriched,
        &[
            "mov rbx,[rdx+60h]",
            "mov [rbp+460h],rdx",
            "mov r15,[rdx+68h]",
        ],
        "enriched Interactivity input",
    )?;
    require(
        &enriched,
        &["mov rcx,r14", "mov rdx,rbx", "xor r8d,r8d", "$call"],
        "dynamic-style disabled ABI",
    )?;
    require(
        &enriched,
        &[
            "mov rcx,[rbp+460h]",
            "mov rax,[rcx+70h]",
            "mov [rbp+3C8h],r14",
            "mov [rbp+3D0h],rax",
            "mov [rbp+3D8h],rbx",
            "mov [rbp+3E0h],r15",
        ],
        "enriched I/Window/App context",
    )?;
    require(
        &enriched,
        &[
            "movups xmm0,[rcx]",
            "movups xmm1,[rcx+10h]",
            "movups xmm2,[rcx+20h]",
            "movups xmm3,[rcx+30h]",
            "movaps [rbp+300h],xmm0",
            "movaps [rbp+310h],xmm1",
            "movaps [rbp+320h],xmm2",
            "movaps [rbp+330h],xmm3",
            "movups xmm0,[rcx+40h]",
            "movaps [rbp+340h],xmm0",
            "movups xmm0,[rcx+50h]",
            "movaps [rbp+350h],xmm0",
        ],
        "enriched owned aggregate preservation",
    )?;
    let clipped = callee(
        &enriched,
        &[
            "lea r8,[rbp-50h]",
            "lea r9,[rbp+300h]",
            "mov rcx,rdi",
            "mov rdx,rsi",
            "$call",
        ],
        "clip wrapper",
    )?;
    let clipped = body(scan, clipped, 0x300)?;
    let positioned = callee(
        &clipped,
        &["mov rcx,rsi", "mov rdx,r9", "mov r8,rdi", "$call"],
        "clip direct context",
    )?;
    let copy_positioned = callee(
        &clipped,
        &[
            "lea rcx,[rbp+140h]",
            "mov rdx,[rbp+1D8h]",
            "mov r8,rdi",
            "$call",
        ],
        "clip retained context",
    )?;
    if positioned != copy_positioned {
        return Err(fail("clip context target"));
    }
    let positioned = body(scan, positioned, 0x700)?;
    require(&positioned, &["mov rax,[rdx+C8h]"], "position I input")?;
    require(
        &positioned,
        &[
            "mov r9,[rdx+D8h]",
            "mov r10,[rdx+E0h]",
            "mov [rbp+158h],r9",
            "mov [rbp+160h],rax",
            "mov [rbp+168h],r10",
            "mov [rbp+170h],rcx",
        ],
        "position I context",
    )?;
    require(
        &positioned,
        &[
            "movups xmm0,[rdx]",
            "movups xmm1,[rdx+10h]",
            "movups xmm2,[rdx+20h]",
            "movups xmm3,[rdx+30h]",
            "movaps [rbp+90h],xmm0",
            "movaps [rbp+A0h],xmm1",
            "movaps [rbp+B0h],xmm2",
            "movaps [rbp+C0h],xmm3",
            "movups xmm0,[rdx+40h]",
            "movaps [rbp+D0h],xmm0",
            "movups xmm0,[rdx+50h]",
            "movaps [rbp+E0h],xmm0",
        ],
        "position owned aggregate preservation",
    )?;
    for (local, tag) in [("lea rdx,[rbp+90h]", "position direct context copy")] {
        if occurrences(
            &positioned,
            &[local, "mov r8d,0E8h", "mov rcx,rbx", "$call"],
        )
        .len()
            != 2
        {
            return Err(fail(tag));
        }
    }
    let publish_body = same_callees(
        &positioned,
        &["mov rcx,rdi", "mov rdx,rbx", "mov r8,rsi", "$call"],
        2,
        "position publication paths",
    )?;
    let publish = body(scan, publish_body, 0x400)?;
    require(
        &publish,
        &[
            "mov rdi,r8",
            "mov rsi,rcx",
            "mov r15,[rdx+C8h]",
            "mov r14,[rdx+D0h]",
        ],
        "publication I/Window ABI",
    )?;
    let site = need(
        &publish,
        &[
            "movzx r9d,byte ptr [r15+4DFh]",
            "mov byte ptr [rbp+D7h],1",
            "lea rcx,[rbp+10h]",
            "lea r8,[rbp-50h]",
            "mov rdx,rdi",
            "$call",
        ],
        "exact Div publication",
    )? + 5;
    if publish[site].target != Some(frame.publisher) {
        return Err(fail("supplied publisher identity"));
    }
    let child = same_callees(
        &publish,
        &[
            "lea rcx,[rbp-50h]",
            "lea rdx,[rbp+10h]",
            "mov r8,rdi",
            "$call",
        ],
        2,
        "publication child paths",
    )?;
    require(
        &publish,
        &[
            "mov rcx,[rbp+C8h]",
            "movups xmm1,[rcx+50h]",
            "movaps [rbp+60h],xmm1",
            "movups xmm1,[rcx+40h]",
            "movaps [rbp+50h],xmm1",
            "movups xmm1,[rcx]",
            "movups xmm2,[rcx+10h]",
            "movups xmm3,[rcx+20h]",
            "movups xmm4,[rcx+30h]",
            "movaps [rbp+40h],xmm4",
            "movaps [rbp+30h],xmm3",
            "movaps [rbp+20h],xmm2",
            "movaps [rbp+10h],xmm1",
        ],
        "publication owned aggregate preservation",
    )?;
    let child = body(scan, child, 0x300)?;
    require(
        &child,
        &["mov rdi,r8", "mov rbx,rdx", "mov rsi,rcx"],
        "child context input",
    )?;
    require(
        &child,
        &[
            "movups xmm1,[rdx+10h]",
            "movups xmm2,[rdx+20h]",
            "movups xmm3,[rdx+30h]",
            "movaps [rbp+10h],xmm3",
            "movaps [rbp],xmm2",
            "movaps [rbp-10h],xmm1",
        ],
        "child owned aggregate copy",
    )?;
    let masked = callee(
        &child,
        &[
            "lea rdx,[rbx+38h]",
            "mov rax,[rbp+8]",
            "lea rcx,[rbp+48h]",
            "mov [rbp-48h],rcx",
            "movups xmm0,[rbp-8]",
            "movaps [rbp-40h],xmm0",
            "mov [rbp-30h],rax",
            "mov [rbp-28h],r15",
            "movups xmm0,[rbx]",
            "movaps [rbp-60h],xmm0",
            "mov rax,[rbx+10h]",
            "mov [rbp-50h],rax",
            "mov byte ptr [rbp+57h],0",
            "lea r8,[rbp-60h]",
            "mov rcx,rdi",
            "$call",
        ],
        "child clip context",
    )?;
    let masked = body(scan, masked, 0x300)?;
    require(
        &masked,
        &["mov rsi,rcx", "cmp dword ptr [rdx],0", "mov [rbp+10h],r8"],
        "child clip input",
    )?;
    let walk = same_callees(
        &masked,
        &["lea rcx,[rbp-30h]", "mov rdx,rsi", "$call"],
        2,
        "child clip traversal paths",
    )?;
    let walk = body(scan, walk, 0x200)?;
    require(
        &walk,
        &[
            "mov rax,[rcx+20h]",
            "mov [rbp-60h],rax",
            "movups xmm0,[rcx+30h]",
            "movups [rbp-58h],xmm0",
        ],
        "SmallVec/selector traversal context",
    )?;
    let post = need(
        &walk,
        &["mov rax,[r9+28h]", "mov rcx,[rax]", "test rcx,rcx", "$je"],
        "post-child absence",
    )?;
    let after_post = need(
        &walk,
        &["mov edx,4", "mov r8d,10h", "mov rcx,r9"],
        "post-child absence destination",
    )?;
    branch(&walk, post + 3, after_post, "post-child absence branch")?;
    let traversal = same_callees(
        &walk,
        &["lea rcx,[rbp-60h]", "mov rdx,rsi", "$call"],
        2,
        "owned traversal",
    )?;
    let traversal_body = body(scan, traversal, 0x600)?;
    let selector = need(
        &traversal_body,
        &["mov rax,[rcx+8]", "mov rdx,[rax]", "test rdx,rdx", "$je"],
        "selector absence",
    )?;
    let ordinary_start = need(
        &traversal_body,
        &[
            "mov r15,[rbx]",
            "cmp qword ptr [r15+40h],3",
            "$jb",
            "mov rax,r15",
            "mov r15,[r15]",
            "add rax,8",
            "mov r12,[rax]",
        ],
        "ordinary SmallVec",
    )?;
    branch(
        &traversal_body,
        selector + 3,
        ordinary_start,
        "selector absence branch",
    )?;
    require(
        &traversal_body,
        &["add r15,20h", "cmp r15,r12"],
        "ordinary entry stride",
    )?;
    require(
        &traversal_body,
        &[
            "lea rax,[r15+40h]",
            "mov r12,[rax]",
            "test r12,r12",
            "$je",
            "shl r12,5",
            "add r12,r15",
            "mov rdi,[rbx+10h]",
        ],
        "ordinary inline length/App",
    )?;
    let ordinary_at = need(
        &traversal_body,
        &[
            "mov ebx,[rsi+1970h]",
            "mov rcx,[r15+8]",
            "mov rax,[r15+10h]",
            "mov rax,[rax+28h]",
            "mov rdx,rsi",
            "mov r8,rdi",
            "$indirect",
        ],
        "ordinary dispatch R15 entry",
    )? + 6;
    require(
        &traversal_body,
        &["mov r15,[rbx]", "lea r12,[r15+40h]", "lea r13,[r15+8]"],
        "indexed R15 SmallVec",
    )?;
    require(
        &traversal_body,
        &[
            "mov r9,[r12]",
            "cmp r9,3",
            "mov r10,r12",
            "cmovae r10,r13",
            "mov r8,[rdx+rcx*8-8]",
            "inc rcx",
            "cmp r8,[r10]",
            "$jae",
            "mov rax,r15",
            "cmp r9,3",
            "$jb",
            "mov rax,[r15]",
            "shl r8,5",
        ],
        "indexed bounds and storage",
    )?;
    let indexed_at = need(
        &traversal_body,
        &[
            "add rax,r8",
            "mov ebx,[rsi+1970h]",
            "mov rcx,[rax+8]",
            "mov rax,[rax+10h]",
            "mov rax,[rax+28h]",
            "mov rdx,rsi",
            "mov r8,rdi",
            "$indirect",
        ],
        "indexed dispatch R15 SmallVec",
    )? + 7;
    let (ordinary, slot) = child_call(scan, &traversal_body[ordinary_at])?;
    let (indexed, indexed_slot) = child_call(scan, &traversal_body[indexed_at])?;
    if slot != indexed_slot || typed[absent + 5].target.is_none() || walk[post + 3].target.is_none()
    {
        return Err(fail("shared CFG dispatch/absence targets"));
    }
    let cfg_observed_target = scan
        .read_usize(slot)
        .filter(|at| *at != 0)
        .ok_or_else(|| fail("observed CFG slot value"))?;
    let unsupported_callbacks = unsupported(scan, &style, slot)?;
    let div_vtables = vtables(scan, prepaint_thunk, root_vtable)?;
    let (replay, deferred) = boundaries(scan, frame)?;
    let tree = tree_metadata(scan, &typed, frame, replay, slot)?;
    let returned = returned_state_metadata(scan, &typed, div_vtables, tree)?;
    Ok(Metadata {
        tree,
        returned,
        root_vtable,
        div_vtables,
        prepaint_thunk,
        typed_prepaint,
        drawable_bytes: 0x108,
        embedded_div: 0x80,
        interactivity: 0x88,
        prepaint_slot: 0x28,
        children_in_div: 0x40,
        children_tag: 0x40,
        children_heap_base: 0,
        children_heap_length: 8,
        children_inline_capacity: 2,
        entry_bytes: 0x20,
        entry_liveness: 0,
        entry_self: 8,
        entry_vtable: 0x10,
        entry_arena_owner: 0x18,
        div_absence_gates: [0x10, 0x20, 0x30],
        interactivity_absence_gate: 0x4c0,
        accessibility_gate: 0x4e1,
        accessibility_skips: [0x0e, 0xff],
        window_accessibility_gate,
        window_accessibility_active,
        traversal,
        ordinary,
        indexed,
        cfg_slot: slot,
        unsupported_callbacks,
        unsupported_stack_arguments: 0,
        cfg_observed_target,
        publisher: frame.publisher,
        publisher_call: publish[site].addr,
        publisher_return: publish[site].addr + publish[site].len,
        publisher_behavior: 0x4df,
        replay,
        deferred,
        structural_witness: div[children + 2].addr + 3,
    })
}

fn returned_state_metadata(
    scan: &ReferenceScan<'_, '_>,
    prepaint: &[Line],
    tables: [usize; 2],
    tree: TreeMetadata,
) -> Result<ReturnedStateMetadata, String> {
    let mut targets = Vec::new();
    for table in tables {
        let entry = scan
            .read_usize(table + 0x30)
            .ok_or_else(|| fail("Div paint vtable slot"))?;
        // Erased Element::paint has three arguments. Its concrete adapter supplies a
        // stack-owned output for the four-argument typed paint, then destroys that result.
        // This is intentionally distinct from the prepaint slot's direct tail thunk.
        let erased = body(scan, entry, 0x100)?;
        let call = need(
            &erased,
            &[
                "sub rsp,88h",
                "mov r9,r8",
                "mov r8,rdx",
                "mov rdx,rcx",
                "lea rcx,[rsp+40h]",
                "$call",
                "mov rax,[rsp+50h]",
                "cmp rax,3",
                "$jb",
                "movups xmm0,[rsp+40h]",
                "mov [rsp+28h],rax",
                "movups [rsp+30h],xmm0",
                "lea rcx,[rsp+28h]",
                "mov edx,8",
                "mov r8d,8",
                "$call",
                "nop",
                "add rsp,88h",
                "ret",
            ],
            "erased paint typed ABI and owned output cleanup",
        )?;
        if call != 0
            || erased.len() != 19
            || erased[call + 8].target != Some(erased[call + 17].addr)
            || erased[call + 5].len != 5
            || scan.read(erased[call + 5].addr, 1) != Some(&[0xe8][..])
        {
            return Err(fail("exact erased paint result lifetime"));
        }
        targets.push(
            erased[call + 5]
                .target
                .ok_or_else(|| fail("erased paint typed target"))?,
        );
    }
    if targets[0] != targets[1] {
        return Err(fail("same family typed paint"));
    }
    // Read-only semantic consumer proof. No paint hook, entry relocation or unwind plan
    // is requested: collection reuses the already checked typed-prepaint return boundary.
    let paint = body(scan, targets[0], 0x600)?;
    // The own node and own Hitbox are fields of the same typed prepaint state, not
    // an inherited stack association or a cache source-parent translation.
    let saved_node = need(
        prepaint,
        &[
            "mov [rbp+218h],r14",
            "movaps [rbp+80h],xmm6",
            "lea rax,[r15+10h]",
        ],
        "own node saved after complete prepaint",
    )?;
    let create = prepaint
        .iter()
        .position(|line| line.addr == tree.node_create_call)
        .ok_or_else(|| fail("paint paired prepaint node creation"))?;
    let writes_r14 = |line: &Line| {
        let mut words = line.text.splitn(2, ' ');
        let operation = words.next().unwrap_or("");
        let destination = words.next().unwrap_or("").split(',').next().unwrap_or("");
        !matches!(operation, "cmp" | "test" | "push")
            && matches!(destination, "r14" | "r14d" | "r14w" | "r14b")
    };
    if prepaint
        .get(create + 1)
        .is_none_or(|line| line.text != "nop")
        || prepaint
            .get(create + 2)
            .is_none_or(|line| line.text != "mov r14,rax")
        || create + 3 > saved_node
        || prepaint[create + 3..saved_node].iter().any(writes_r14)
    {
        return Err(fail("own created node survives until state publication"));
    }
    require(
        prepaint,
        &[
            "mov byte ptr [rcx],3",
            "movzx eax,byte ptr [rbp+225h]",
            "mov [rcx+1],al",
            "mov rax,[rbp+218h]",
            "mov [rcx+8],rax",
        ],
        "own node in active typed state",
    )?;
    let returned_hitbox = need(
        prepaint,
        &[
            "movups xmm0,[rbp+90h]",
            "movups xmm1,[rbp+A0h]",
            "movups xmm2,[rbp+B0h]",
            "movups [rcx+70h],xmm2",
            "movups [rcx+60h],xmm1",
            "movups [rcx+50h],xmm0",
        ],
        "complete Div prepaint own Hitbox state",
    )?;
    let phase = need(
        &paint,
        &[
            "movups xmm0,[rdx]",
            "movups xmm1,[rdx+10h]",
            "movups xmm2,[rdx+20h]",
            "movups xmm3,[rdx+30h]",
            "movaps [rbp-30h],xmm3",
            "movaps [rbp-40h],xmm2",
            "movaps [rbp-50h],xmm1",
            "movaps [rbp-60h],xmm0",
            "mov byte ptr [rdx],0",
            "cmp byte ptr [rbp-60h],3",
            "$jne",
            "mov rbx,r9",
            "mov rdi,r8",
            "mov r12,rdx",
            "mov rsi,rcx",
            "mov r14,[rbp-58h]",
        ],
        "paint four argument ABI and copied active own node",
    )?;
    let copy = need(
        &paint,
        &[
            "movups xmm0,[rdx+50h]",
            "movups xmm1,[rdx+60h]",
            "movups xmm2,[rdx+70h]",
            "movaps [rbp+50h],xmm2",
            "movaps [rbp+40h],xmm1",
            "movaps [rbp+30h],xmm0",
        ],
        "paint same drawable own Hitbox copy",
    )?;
    require(&paint, &["mov rdx,[r12+88h]"], "paint same Interactivity")?;
    let full = need(
        &paint,
        &[
            "lea rax,[r12+80h]",
            "lea rcx,[r12+C0h]",
            "mov [rbp+B0h],rax",
            "mov [rbp+B8h],rcx",
            "lea rax,[rbp+A8h]",
            "mov [rbp+C0h],rax",
            "lea rax,[rbp+A0h]",
            "mov [rbp+C8h],rax",
            "lea rax,[rbp+20h]",
            "mov [rbp+D0h],rax",
            "lea rax,[rbp+30h]",
            "mov [rbp+D8h],rax",
            "mov [rbp+E0h],rbx",
            "lea rdx,[rbp+78h]",
            "lea r8,[rbp+B0h]",
            "mov rcx,rdi",
            "$call",
        ],
        "same drawable full paint own Hitbox argument",
    )? + 16;
    if phase >= copy || copy >= full {
        return Err(fail("same returned state semantic consumer order"));
    }
    let full_paint = body(
        scan,
        paint[full]
            .target
            .ok_or_else(|| fail("full paint target"))?,
        0x500,
    )?;
    require(
        &full_paint,
        &["mov rdi,r8", "mov rsi,rcx"],
        "full paint aggregate/Window",
    )?;
    for local in ["mov [rbp-38h],rdx", "mov [rbp-18h],rdx"] {
        let selection = need(
            &full_paint,
            &[
                "mov rax,[rdi+28h]",
                "xor ecx,ecx",
                "cmp byte ptr [rax+28h],0FFh",
                "cmovne rcx,rax",
                "mov r14,[rdi+8]",
                "mov rdi,[rdi+30h]",
                local,
            ],
            "full paint own Hitbox presence niche",
        )?;
        if full_paint
            .get(selection + 7)
            .is_none_or(|line| !line.text.starts_with("mov [rbp-"))
            || full_paint
                .get(selection + 8)
                .is_none_or(|line| !matches(line, "$je"))
            || full_paint
                .get(selection + 9)
                .is_none_or(|line| line.text != "mov rax,[rax]")
            || full_paint
                .get(selection + 10)
                .is_none_or(|line| line.text != "cmp dword ptr [rsi+19A0h],1")
            || full_paint
                .get(selection + 11)
                .is_none_or(|line| !matches(line, "$jne"))
            || full_paint
                .get(selection + 12)
                .is_none_or(|line| line.text != "mov cl,1")
            || full_paint
                .get(selection + 13)
                .is_none_or(|line| line.text != "cmp [rsi+19A8h],rax")
        {
            return Err(fail("full paint present own Hitbox ID"));
        }
    }
    if occurrences(&full_paint, &["cmp [rsi+19A8h],rax"]).len() != 2
        || occurrences(&full_paint, &["mov [rbx+4DEh],cl"]).len() != 2
    {
        return Err(fail("full paint same own Hitbox hover identity"));
    }
    Ok(ReturnedStateMetadata {
        phase_tag: 0,
        phase_active: 3,
        node: 8,
        hitbox: 0x50,
        hitbox_niche: 0x78,
        hitbox_absent: 0xff,
        hitbox_witness: prepaint[returned_hitbox + 5].addr + prepaint[returned_hitbox + 5].len - 1,
    })
}

fn tree_order(code: &[Line], create: usize, div: usize, pop: usize) -> Result<(), String> {
    let indices: BTreeMap<_, _> = code.iter().enumerate().map(|(i, l)| (l.addr, i)).collect();
    let mut pending = vec![(0, 0u8)];
    let mut visited = BTreeSet::new();
    let mut returned = false;
    while let Some((i, mut stage)) = pending.pop() {
        if !visited.insert((i, stage)) {
            continue;
        }
        if visited.len() > 20000 {
            return Err(fail("typed tree CFG bound"));
        }
        let line = code.get(i).ok_or_else(|| fail("typed tree CFG extent"))?;
        for (marker, before) in [(create, 0), (div, 1), (pop, 2)] {
            if i == marker {
                if stage != before {
                    return Err(fail("typed node create/prepaint/pop order"));
                }
                stage += 1;
            }
        }
        if line.text == "ret" {
            if stage != 3 {
                return Err(fail("typed return bypasses tree scope"));
            }
            returned = true;
            continue;
        }
        if matches!(line.text.as_str(), "ud2" | "int3") {
            continue;
        }
        if line.text.starts_with('j') || line.text.starts_with("loop") {
            let to = line
                .target
                .and_then(|at| indices.get(&at).copied())
                .ok_or_else(|| fail("typed tree unknown branch"))?;
            pending.push((to, stage));
            if line.text.starts_with("jmp ") {
                continue;
            }
        }
        pending.push((i + 1, stage));
    }
    returned
        .then_some(())
        .ok_or_else(|| fail("typed tree normal return"))
}

fn replay_node_indices(code: &[Line], calls: [usize; 2]) -> Result<(), String> {
    let stage = "replay actual old-node R12 cursor";
    let zero = need(code, &["xor r12d,r12d"], stage)?;
    let save = need(code, &["mov [rbp+18h],r12"], stage)?;
    let temporary = need(code, &["lea r12,[rbp-10h]"], stage)?;
    let restore = need(code, &["mov r12,[rbp+18h]"], stage)?;
    let advance = need(
        code,
        &["inc r12", "mov rdx,[rbp-20h]", "sub rdx,0FFFFFFFFFFFFFF80h"],
        stage,
    )?;
    let skip = need(
        code,
        &["add r12,rax", "shl rax,7", "add rdx,rax", "$jmp"],
        stage,
    )?;
    let begin = need(
        code,
        &[
            "mov [rbp-48h],r8",
            "mov rax,r8",
            "mov [rbp-38h],r9",
            "mov dword ptr [rbp-14h],0",
            "sub r9,1",
            "$jb",
            "nop [rax+rax]",
            "test rax,rax",
            "$jne",
            "cmp rdx,[rbp-30h]",
            "$je",
            "mov [rbp-60h],r9",
            "mov [rbp-20h],rdx",
        ],
        stage,
    )?;
    let endpoint = need(
        code,
        &[
            "mov rcx,[rbp-30h]",
            "sub rcx,rdx",
            "shr rcx,7",
            "cmp rax,rcx",
            "$jae",
            "add r12,rax",
            "shl rax,7",
            "add rdx,rax",
            "$jmp",
        ],
        stage,
    )?;
    branch(code, begin + 8, endpoint, stage)?;
    branch(code, endpoint + 8, begin + 11, stage)?;
    let next = need(
        code,
        &[
            "inc r12",
            "mov rdx,[rbp-20h]",
            "sub rdx,0FFFFFFFFFFFFFF80h",
            "mov rax,[rbp]",
            "mov rcx,[rbp+18h]",
            "mov [rcx+10h],rax",
            "movaps xmm0,[rbp-10h]",
            "movups [rcx],xmm0",
            "xor eax,eax",
            "mov r9,[rbp-60h]",
            "sub r9,1",
            "$jae",
        ],
        stage,
    )?;
    branch(code, next + 11, begin + 7, stage)?;
    require(code, &["mov [rbp-20h],rdx"], stage)?;
    require(
        code,
        &["mov rsi,[rbp-20h]", "mov edi,[rsi+70h]", "test r15d,r15d"],
        stage,
    )?;
    let indices: BTreeMap<_, _> = code.iter().enumerate().map(|(i, l)| (l.addr, i)).collect();
    let mut pending = vec![(0, false, false)];
    let mut visited = BTreeSet::new();
    let mut reached = [false; 2];
    while let Some((i, mut current, mut saved)) = pending.pop() {
        if !visited.insert((i, current, saved)) {
            continue;
        }
        if visited.len() > 20000 {
            return Err(fail(stage));
        }
        let line = code.get(i).ok_or_else(|| fail(stage))?;
        if i == zero {
            current = true;
        } else if i == temporary {
            current = false;
        } else if i == restore {
            current = saved;
        } else if i == advance || i == skip {
            if !current {
                return Err(fail(stage));
            }
        } else if line
            .text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.split(',').next())
            .is_some_and(|s| matches!(s, "r12" | "r12d" | "r12w" | "r12b"))
            && !line.text.starts_with("push ")
            && !line.text.starts_with("pop ")
        {
            return Err(fail(stage));
        }
        if i == save {
            saved = current;
        } else if line
            .text
            .split_once(',')
            .is_some_and(|(dst, _)| dst.ends_with("[rbp+18h]"))
        {
            saved = false;
        }
        for (n, call) in calls.iter().enumerate() {
            if line.addr == *call {
                if !current {
                    return Err(fail(stage));
                }
                reached[n] = true;
            }
        }
        if matches!(line.text.as_str(), "ret" | "ud2" | "int3") {
            continue;
        }
        if line.text.starts_with('j') || line.text.starts_with("loop") {
            let to = line
                .target
                .and_then(|at| indices.get(&at).copied())
                .ok_or_else(|| fail(stage))?;
            if (to > advance && to < advance + 3) || (to > skip && to < skip + 4) {
                return Err(fail(stage));
            }
            pending.push((to, current, saved));
            if line.text.starts_with("jmp ") {
                continue;
            }
        }
        pending.push((i + 1, current, saved));
    }
    if reached == [true; 2] {
        Ok(())
    } else {
        Err(fail(stage))
    }
}

fn tree_metadata(
    scan: &ReferenceScan<'_, '_>,
    typed: &[Line],
    frame: chat_hitbox_frame_locators::Metadata,
    replay: Replay,
    cfg_slot: usize,
) -> Result<TreeMetadata, String> {
    let create = need(
        typed,
        &[
            "lea r13,[rsi+1648h]",
            "mov byte ptr [rbp+227h],1",
            "mov rcx,r13",
            "$call",
            "nop",
            "mov r14,rax",
        ],
        "typed current node creation",
    )? + 3;
    let div = need(
        typed,
        &["lea rcx,[rbp+90h]", "mov rdx,rbx", "$call"],
        "typed node complete Div prepaint",
    )? + 2;
    let pop = need(
        typed,
        &[
            "mov byte ptr [rbp+227h],1",
            "mov rcx,r13",
            "$call",
            "nop",
            "test r12b,r12b",
        ],
        "typed current node pop",
    )? + 2;
    tree_order(typed, create, div, pop)?;
    for site in [create, pop] {
        if typed[site].len != 5 || scan.read(typed[site].addr, 1) != Some(&[0xe8][..]) {
            return Err(fail("typed tree exact E8"));
        }
    }
    let node_create_target = typed[create]
        .target
        .ok_or_else(|| fail("node create target"))?;
    let node_pop_target = typed[pop].target.ok_or_else(|| fail("node pop target"))?;
    let node = body(scan, node_create_target, 0x200)?;
    let node_prologue = [
        "push rbp",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,0A8h",
        "lea rbp,[rsp+80h]",
    ];
    if need(&node, &node_prologue, "node one-GP frame")? != 0 {
        return Err(fail("node one-GP frame"));
    }
    let parent = need(
        &node,
        &[
            "mov rsi,rcx",
            "mov rax,[rcx+10h]",
            "test rax,rax",
            "$je",
            "mov rcx,[rsi+8]",
            "mov rax,[rcx+rax*8-8]",
            "mov ecx,1",
            "$jmp",
            "xor ecx,ecx",
            "mov rdi,[rsi+58h]",
        ],
        "node parent from actual stack top",
    )?;
    branch(&node, parent + 3, parent + 8, "empty node parent tag")?;
    branch(&node, parent + 7, parent + 9, "present node parent tag")?;
    require(
        &node,
        &[
            "mov [rbp-60h],rcx",
            "mov [rbp-58h],rax",
            "cmp rdi,[rsi+48h]",
            "$jne",
            "lea rcx,[rsi+48h]",
            "$call",
            "nop",
            "mov rax,[rsi+50h]",
            "mov rcx,rdi",
            "shl rcx,7",
        ],
        "node vector capacity and 128-byte index",
    )?;
    require(
        &node,
        &[
            "movups xmm0,[rbp-60h]",
            "movups xmm1,[rbp-50h]",
            "movups xmm2,[rbp-40h]",
            "movups xmm3,[rbp-30h]",
            "movups [rax+rcx+30h],xmm3",
            "movups [rax+rcx+20h],xmm2",
            "movups [rax+rcx+10h],xmm1",
            "movups [rax+rcx],xmm0",
            "lea rax,[rdi+1]",
            "mov [rsi+58h],rax",
        ],
        "actual node parent record append",
    )?;
    require(
        &node,
        &[
            "mov rbx,[rsi+10h]",
            "cmp rbx,[rsi]",
            "$jne",
            "mov rcx,rsi",
            "$call",
            "mov rax,[rsi+8]",
            "mov [rax+rbx*8],rdi",
            "inc rbx",
            "mov [rsi+10h],rbx",
            "mov rax,rdi",
            "add rsp,0A8h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop rbp",
            "ret",
        ],
        "node index pushed and returned in RAX",
    )?;
    // No other register arguments or incoming stack words are consumed by this exact helper.
    if node.iter().any(|l| {
        l.text.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| {
            matches!(
                w,
                "rdx"
                    | "edx"
                    | "dx"
                    | "dl"
                    | "dh"
                    | "r8"
                    | "r8d"
                    | "r8w"
                    | "r8b"
                    | "r9"
                    | "r9d"
                    | "r9w"
                    | "r9b"
            )
        })
    }) {
        return Err(fail("node create one-GP ABI"));
    }
    for line in &node {
        if let Some((_, rest)) = line.text.split_once("[rbp+") {
            let offset = rest
                .split_once(']')
                .ok_or_else(|| fail("node create stack operand"))?
                .0;
            if usize::from_str_radix(
                offset
                    .strip_suffix('h')
                    .ok_or_else(|| fail("node create stack operand"))?,
                16,
            )
            .map_err(|_| fail("node create stack operand"))?
                > 0x20
            {
                return Err(fail("node create has incoming stack words"));
            }
        }
        if line.text.contains("[rsp") && line.text != "lea rbp,[rsp+80h]" {
            return Err(fail("node create stack alias"));
        }
    }
    let pop_body = body(scan, node_pop_target, 0x200)?;
    require(
        &pop_body,
        &[
            "mov rbx,[rcx+10h]",
            "test rbx,rbx",
            "$je",
            "mov rsi,rcx",
            "mov rax,[rcx+8]",
            "mov rdx,[rcx+58h]",
            "mov rdi,[rax+rbx*8-8]",
            "cmp rdi,rdx",
            "$jae",
            "mov r14,[rsi+50h]",
            "shl rdi,7",
        ],
        "node pop current bounded node",
    )?;
    require(
        &pop_body,
        &[
            "dec rbx",
            "mov [rsi+10h],rbx",
            "add rsp,40h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop rbp",
            "ret",
        ],
        "node stack length pop",
    )?;
    let replay_body = body(scan, replay.entry, 0xc00)?;
    let mapping = callee(
        &replay_body,
        &[
            "lea rdx,[rdi+1648h]",
            "mov r8,[r14+20h]",
            "mov r9,[r14+70h]",
            "lea rax,[rdi+990h]",
            "mov ecx,[rdi+3888h]",
            "mov r10d,[rdi+388Ch]",
            "mov [rsp+38h],r12",
            "mov [rsp+30h],r10d",
            "mov [rsp+28h],ecx",
            "mov [rsp+20h],rax",
            "lea rcx,[rbp+F0h]",
            "$call",
        ],
        "same replay source/current tree and node ranges",
    )?;
    if 0x1648usize.checked_sub(frame.frame_bytes) != Some(0x990)
        || replay.source_base != frame.rendered_hitbox_base
        || replay.source_length != frame.rendered_hitbox_length
    {
        return Err(fail("same exchanged replay frame"));
    }
    require(
        &replay_body,
        &[
            "mov rsi,[rbx+10h]",
            "cmp rsi,[rbx]",
            "$jne",
            "mov rcx,rbx",
            "$call",
            "mov rax,[rbx+8]",
            "lea rcx,[rsi+rsi*4]",
            "mov rdx,[rbp+110h]",
            "mov [rax+rcx*8+20h],rdx",
            "movups xmm0,[rbp+F0h]",
            "movups xmm1,[rbp+100h]",
            "movups [rax+rcx*8+10h],xmm1",
            "movups [rax+rcx*8],xmm0",
            "inc rsi",
            "mov [rbx+10h],rsi",
        ],
        "actual mapping Vec append",
    )?;
    require(
        &replay_body,
        &["mov rax,[rdi+1728h]", "mov [rbp+80h],rax"],
        "actual pending hitbox start snapshot",
    )?;
    require(
        &replay_body,
        &["mov rax,[rdi+16A0h]", "mov [rbp+A0h],rax"],
        "actual pending node start snapshot",
    )?;
    require(
        &replay_body,
        &[
            "lea rdx,[rbp-30h]",
            "mov r8d,0A0h",
            "mov rcx,r15",
            "$call",
            "mov rax,[rbp+80h]",
            "mov [r15+A0h],rax",
            "mov rax,[rbp+88h]",
            "mov [r15+A8h],rax",
            "mov rax,[rbp+90h]",
            "mov [r15+B0h],rax",
            "mov rax,[rbp+98h]",
            "mov [r15+B8h],rax",
            "mov rax,[rbp+A0h]",
            "mov [r15+C0h],rax",
        ],
        "replay source ranges and actual start output",
    )?;
    require(
        &replay_body,
        &[
            "mov rcx,[r14+18h]",
            "mov rdx,[r14+68h]",
            "mov r8,[rdi+AA0h]",
            "cmp rdx,rcx",
        ],
        "replay deferred range refusal fields",
    )?;
    let map = body(scan, mapping, 0x700)?;
    require(
        &map,
        &[
            "mov r14,rdx",
            "mov [rbp-58h],rcx",
            "mov rbx,[rbp+A8h]",
            "mov r15d,[rbp+98h]",
            "mov rax,[rbp+90h]",
            "mov rcx,[rdx+58h]",
            "mov [rbp-40h],rcx",
            "xor r12d,r12d",
            "mov [rbp-50h],r9",
            "sub r9,r8",
            "cmovb r9,r12",
            "mov rdx,[rax+50h]",
            "mov rax,[rax+58h]",
            "shl rax,7",
            "add rax,rdx",
        ],
        "mapping actual old/current node vector lengths",
    )?;
    require(
        &map,
        &[
            "mov rax,[rbp-20h]",
            "cmp byte ptr [rax],0",
            "$je",
            "mov rax,[rbx+8]",
            "mov rcx,[rbp-20h]",
            "mov rcx,[rcx+8]",
            "cmp rcx,[rax+rsi*8-8]",
        ],
        "mapping source parent tag/index",
    )?;
    let recreated = map
        .iter()
        .filter(|l| l.text.starts_with("call ") && l.target == Some(node_create_target))
        .collect::<Vec<_>>();
    if recreated.len() != 2 {
        return Err(fail("mapping actual node recreation"));
    }
    let replay_node_calls = [recreated[0].addr, recreated[1].addr];
    for call in recreated {
        let i = map
            .iter()
            .position(|l| l.addr == call.addr)
            .ok_or_else(|| fail("mapping node call"))?;
        if i == 0
            || map[i - 1].text != "mov rcx,r14"
            || call.len != 5
            || scan.read(call.addr, 1) != Some(&[0xe8][..])
        {
            return Err(fail("mapping destination tree receiver"));
        }
    }
    replay_node_indices(&map, replay_node_calls)?;
    require(
        &map,
        &[
            "mov rcx,[rbp-30h]",
            "sub rcx,rdx",
            "shr rcx,7",
            "cmp rax,rcx",
            "$jae",
        ],
        "mapping source endpoint bound",
    )?;
    require(
        &map,
        &["mov dword ptr [rbp-14h],0"],
        "mapping flag initialization",
    )?;
    require(
        &map,
        &[
            "mov edx,[rbp-14h]",
            "movzx edx,dl",
            "or ecx,eax",
            "mov eax,1",
            "cmove edx,eax",
            "mov [rbp-14h],edx",
        ],
        "mapping boolean effect flag",
    )?;
    require(
        &map,
        &[
            "mov rdx,[rbp-40h]",
            "mov r8,[rbp-38h]",
            "add r8,rdx",
            "mov rax,[rbp-58h]",
            "mov rcx,[rbp-48h]",
            "mov [rax],rcx",
            "mov rcx,[rbp-50h]",
            "mov [rax+8],rcx",
            "mov [rax+10h],rdx",
            "mov [rax+18h],r8",
            "mov ecx,[rbp-14h]",
            "mov [rax+20h],cl",
        ],
        "mapping old and reported new interval output",
    )?;
    let (mouse_capacity, mouse_base, mouse_length, wrappers) =
        paint_wrappers(scan, frame, cfg_slot)?;
    Ok(TreeMetadata {
        node_create_call: typed[create].addr,
        node_create_target,
        node_pop_call: typed[pop].addr,
        node_pop_target,
        replay_node_calls,
        pending_tree: 0x1648,
        completed_tree: 0x990,
        stack_capacity: 0,
        stack_base: 8,
        stack_length: 0x10,
        nodes_capacity: 0x48,
        nodes_base: 0x50,
        nodes_length: 0x58,
        node_stride: 0x80,
        parent_tag: 0,
        parent_index: 8,
        replay_node_start: 0x20,
        replay_node_end: 0x70,
        replay_hitbox_start: 0,
        replay_hitbox_end: 0x50,
        replay_deferred_start: 0x18,
        replay_deferred_end: 0x68,
        replay_output_source_ranges: 0,
        replay_source_ranges_bytes: 0xa0,
        replay_output_hitbox_start: 0xa0,
        replay_output_node_start: 0xc0,
        mapping_capacity: 0,
        mapping_base: 8,
        mapping_length: 0x10,
        mapping_stride: 0x28,
        mapping_old_start: 0,
        mapping_old_end: 8,
        mapping_new_start: 0x10,
        mapping_new_end: 0x18,
        mapping_flag: 0x20,
        completed_mouse_capacity: mouse_capacity,
        completed_mouse_base: mouse_base,
        completed_mouse_length: mouse_length,
        mouse_stride: 0x10,
        wrappers,
        wrapper_original_data: 0,
        wrapper_original_vtable: 8,
        wrapper_hitbox: 0x10,
    })
}

fn paint_wrappers(
    scan: &ReferenceScan<'_, '_>,
    frame: chat_hitbox_frame_locators::Metadata,
    cfg_slot: usize,
) -> Result<(usize, usize, usize, [PaintWrapper; 2]), String> {
    use phoenix_hook::pattern::Pattern;
    let mut paints = Vec::new();
    let anchors = scan.scan(Pattern::new("4C 8D B3 98 01 00 00 4C 8B BB A8 01 00 00"));
    if anchors.len() > 8 {
        return Err(fail("owned paint listener anchor bound"));
    }
    for at in anchors {
        if let Some(entry) = scan.function_containing(at) {
            paints.push(entry);
        }
    }
    paints.sort_unstable();
    paints.dedup();
    let [paint_entry] = paints.as_slice() else {
        return Err(fail("owned Interactivity paint"));
    };
    let paint = body(scan, *paint_entry, 0x2200)?;
    require(
        &paint,
        &["mov rsi,r9", "mov r13,r8", "mov rdi,rdx", "mov rbx,rcx"],
        "paint Window/Hitbox/Interactivity inputs",
    )?;
    let owned_start = need(
        &paint,
        &["lea r14,[rbx+198h]", "mov r15,[rbx+1A8h]"],
        "same owned mouse-down Vec",
    )?;
    let owned_end = need(
        &paint,
        &["lea r14,[rbx+1B0h]", "mov r15,[rbx+1C0h]"],
        "next distinct mouse callback Vec",
    )?;
    let owned = paint
        .get(owned_start..owned_end)
        .ok_or_else(|| fail("owned mouse-down registration extent"))?;
    require(
        &paint,
        &[
            "mov [rbx+1A8h],rax",
            "mov r8,[rbx+1A0h]",
            "mov rcx,rax",
            "shl rcx,4",
            "add rcx,r8",
        ],
        "owned callback drain base and 16-byte stride",
    )?;
    let register = callee(
        owned,
        &[
            "lea rax,[rcx+10h]",
            "mov [rbp+150h],rax",
            "movups xmm0,[rcx]",
            "movaps [rbp+B0h],xmm0",
            "mov [rbp+C0h],r14",
            "movups [rbp+C8h],xmm6",
            "movups [rbp+D8h],xmm7",
            "mov [rbp+E8h],r12b",
            "mov rcx,rsi",
            "mov rdx,r15",
            "$call",
        ],
        "owned Box plus fresh captured Hitbox registration",
    )?;
    require(
        owned,
        &[
            "mov r14,[rdi]",
            "movzx r12d,byte ptr [rdi+28h]",
            "movups xmm6,[rdi+8]",
            "movups xmm7,[rdi+18h]",
            "lea r15,[rbp+B0h]",
        ],
        "original Hitbox copied into wrapper input+10",
    )?;
    let registration = body(scan, register, 0x200)?;
    require(&registration, &["mov rsi,rcx"], "registration fresh Window")?;
    let builder = callee(
        &registration,
        &["mov rcx,rdx", "$call"],
        "owned wrapper builder",
    )?;
    require(
        &registration,
        &[
            "mov [rbp-20h],rax",
            "mov [rbp-28h],rdx",
            "mov rdi,[rsi+1640h]",
            "cmp rdi,[rsi+1630h]",
            "$jne",
            "lea rcx,[rsi+1630h]",
            "$call",
            "nop",
            "mov rax,[rsi+1638h]",
            "mov rcx,rdi",
            "shl rcx,4",
            "mov rdx,[rbp-20h]",
            "mov [rax+rcx],rdx",
            "mov rdx,[rbp-28h]",
            "mov [rax+rcx+8],rdx",
            "inc rdi",
            "mov [rsi+1640h],rdi",
        ],
        "pending Window native wrapper fatptr Vec append",
    )?;
    let build = body(scan, builder, 0x300)?;
    require(&build, &["mov rsi,rcx"], "wrapper input value")?;
    require(
        &build,
        &["mov ecx,40h", "mov edx,8", "$call", "test rax,rax", "$je"],
        "untagged wrapper 64-byte allocation",
    )?;
    let plain = need(
        &build,
        &[
            "movups xmm0,[rsi]",
            "movups xmm1,[rsi+10h]",
            "movups xmm2,[rsi+20h]",
            "movups xmm3,[rsi+30h]",
            "movups [rax+30h],xmm3",
            "movups [rax+20h],xmm2",
            "movups [rax+10h],xmm1",
            "movups [rax],xmm0",
            "$lea_rdx",
            "$jmp",
        ],
        "untagged wrapper owned Box/Hitbox value",
    )? + 8;
    require(
        &build,
        &["mov ecx,48h", "mov edx,8", "$call", "test rax,rax", "$je"],
        "tagged wrapper 72-byte allocation",
    )?;
    let tagged = need(
        &build,
        &[
            "movaps xmm0,[rbp-60h]",
            "movaps xmm1,[rbp-50h]",
            "movaps xmm2,[rbp-40h]",
            "movaps xmm3,[rbp-30h]",
            "movups [rax+30h],xmm3",
            "movups [rax+20h],xmm2",
            "movups [rax+10h],xmm1",
            "movups [rax],xmm0",
            "$lea_rdx",
            "add rsp,80h",
            "pop rdi",
            "pop rsi",
            "pop rbp",
            "ret",
        ],
        "tagged wrapper same 64-byte prefix",
    )? + 8;
    require(
        &build,
        &[
            "movups xmm0,[rsi]",
            "movups xmm1,[rsi+10h]",
            "movups xmm2,[rsi+20h]",
            "movups xmm3,[rsi+30h]",
            "movaps [rbp-60h],xmm0",
            "movaps [rbp-50h],xmm1",
            "movaps [rbp-40h],xmm2",
            "movaps [rbp-30h],xmm3",
        ],
        "tagged wrapper original value retained",
    )?;
    let mut wrappers = Vec::new();
    for (index, bytes) in [(plain, 0x40), (tagged, 0x48)] {
        let table = build[index]
            .target
            .ok_or_else(|| fail("native wrapper table"))?;
        if scan.is_code(table)
            || scan.read_usize(table + 8) != Some(bytes)
            || scan.read_usize(table + 0x10) != Some(8)
            || !scan.read_usize(table).is_some_and(|at| scan.is_code(at))
        {
            return Err(fail("native wrapper table size/alignment/drop"));
        }
        let borrow = scan
            .read_usize(table + 0x20)
            .ok_or_else(|| fail("native wrapper borrow method"))?;
        let code = body(scan, borrow, 0x300)?;
        if occurrences(
            &code,
            &[
                "lea r9,[rdi+10h]",
                "mov rcx,[rdi]",
                "mov rax,[rdi+8]",
                "mov rax,[rax+28h]",
            ],
        )
        .len()
            != 2
        {
            return Err(fail(
                "native wrapper original Box borrow and captured Hitbox",
            ));
        }
        require(
            &code,
            &["mov rsi,rdx", "mov rdi,rcx"],
            "wrapper borrowed data receiver",
        )?;
        if bytes == 0x40 {
            let dispatch = need(
                &code,
                &["mov r8d,ebx", "$indirect", "nop"],
                "untagged borrowed Box CFG call",
            )? + 1;
            if code[dispatch].target != Some(cfg_slot) {
                return Err(fail("untagged wrapper original guard"));
            }
        } else {
            let guards = code
                .iter()
                .filter(|l| l.text.starts_with("mov r10,[") && l.target == Some(cfg_slot))
                .count();
            if guards != 2 {
                return Err(fail("tagged wrapper original guards"));
            }
            require(
                &code,
                &[
                    "mov [rsp+28h],r14",
                    "mov [rsp+20h],r15",
                    "mov rdx,rsi",
                    "mov r8d,ebx",
                    "call r10",
                ],
                "tagged borrowed Box native argument call",
            )?;
            require(
                &code,
                &[
                    "mov [rsp+28h],r14",
                    "mov [rsp+20h],r15",
                    "lea rdx,[rbp-30h]",
                    "mov r8d,ebx",
                    "call r10",
                ],
                "tagged borrowed Box projected argument call",
            )?;
        }
        wrappers.push(PaintWrapper {
            vtable: table,
            bytes,
        });
    }
    if wrappers[0].vtable == wrappers[1].vtable {
        return Err(fail("distinct native wrapper variants"));
    }
    let references = scan.code_refs(frame.hit_test..frame.hit_test + 1);
    if references.len() > 16 {
        return Err(fail("mouse dispatch reference bound"));
    }
    let mut dispatchers = Vec::new();
    for reference in references {
        if !reference.line.text.starts_with("call ")
            || reference.line.target != Some(frame.hit_test)
        {
            continue;
        }
        let Ok(code) = body(scan, reference.function, 0x1000) else {
            continue;
        };
        if occurrences(
            &code,
            &[
                "lea rcx,[rsi+978h]",
                "mov rax,[rsi+988h]",
                "mov [rbp+50h],rax",
                "movdqu xmm0,[rsi+978h]",
                "movdqa [rbp+40h],xmm0",
                "mov qword ptr [rsi+978h],0",
                "mov qword ptr [rsi+980h],8",
                "mov qword ptr [rsi+988h],0",
            ],
        )
        .len()
            != 1
        {
            continue;
        }
        require(&code, &["mov rsi,rcx"], "completed mouse Vec fresh Window")?;
        require(
            &code,
            &[
                "mov r14,[rbp+48h]",
                "mov r15,[rbp+50h]",
                "shl r15,4",
                "add r15,r14",
            ],
            "completed mouse 16-byte entries",
        )?;
        dispatchers.push(reference.function);
    }
    dispatchers.sort_unstable();
    dispatchers.dedup();
    if dispatchers.len() != 1 || 0x1630usize.checked_sub(frame.frame_bytes) != Some(0x978) {
        return Err(fail("same exchanged completed mouse wrapper Vec"));
    }
    let wrappers = wrappers
        .try_into()
        .map_err(|_| fail("two native mouse wrappers"))?;
    Ok((0x978, 0x980, 0x988, wrappers))
}

fn prove_style_copies(style: &[Line]) -> Result<(), String> {
    let copies = style
        .windows(16)
        .filter(|w| {
            let register = if w[0].text == "mov rax,[rbx+70h]" {
                "rax"
            } else if w[0].text == "mov rcx,[rbx+70h]" {
                "rcx"
            } else {
                return false;
            };
            w[1].text == format!("mov [rbp+180h],{register}")
                && w[2].text == "movups xmm0,[rbx+60h]"
                && w[3].text == "movaps [rbp+170h],xmm0"
                && w[4].text == "movups xmm0,[rbx+50h]"
                && w[5].text == "movaps [rbp+160h],xmm0"
                && w[6].text == "movups xmm0,[rbx+40h]"
                && w[7].text == "movaps [rbp+150h],xmm0"
                && matches!(
                    w[8].text.as_str(),
                    "movups xmm0,[rbx]" | "movdqu xmm0,[rbx]"
                )
                && w[9].text == "movups xmm1,[rbx+10h]"
                && w[10].text == "movups xmm2,[rbx+20h]"
                && w[11].text == "movups xmm3,[rbx+30h]"
                && w[12].text == "movaps [rbp+140h],xmm3"
                && w[13].text == "movaps [rbp+130h],xmm2"
                && w[14].text == "movaps [rbp+120h],xmm1"
                && matches!(
                    w[15].text.as_str(),
                    "movaps [rbp+110h],xmm0" | "movdqa [rbp+110h],xmm0"
                )
        })
        .count();
    if copies == 3 {
        Ok(())
    } else {
        Err(fail("style full owned aggregate copies"))
    }
}

// Only the saved replay family: fixed frame, one incoming argument load and known
// outgoing call scratch. This deliberately does not infer an ABI for arbitrary bodies.
fn prove_replay_stack(code: &[Line]) -> Result<(), String> {
    let stage = "replay sole incoming stack argument and return";
    let prologue = [
        "push rbp",
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,208h",
        "lea rbp,[rsp+80h]",
    ];
    if need(code, &prologue, stage)? != 0 {
        return Err(fail(stage));
    }
    let epilogue = [
        "add rsp,208h",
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
    let epilogue_at = need(code, &epilogue, stage)?;
    if code.iter().filter(|l| l.text == "ret").count() != 1 {
        return Err(fail(stage));
    }
    let mut incoming = 0;
    for (index, line) in code.iter().enumerate() {
        if index < prologue.len() || (epilogue_at..epilogue_at + epilogue.len()).contains(&index) {
            continue;
        }
        let text = line.text.as_str();
        // No alternate frame setup, aliases, pushes/pops, or direct incoming RSP reads.
        if text.starts_with("push")
            || text.starts_with("pop")
            || text.starts_with("enter")
            || text.starts_with("leave")
            || text.starts_with("ret")
            || text.starts_with("iret")
        {
            return Err(fail(stage));
        }
        if text.contains("[rsp")
            && !matches!(
                text,
                "mov [rsp+48h],r10d"
                    | "mov [rsp+40h],eax"
                    | "mov [rsp+38h],rcx"
                    | "mov [rsp+30h],r13"
                    | "mov [rsp+28h],r12"
                    | "mov [rsp+20h],r11"
                    | "mov qword ptr [rsp+20h],38h"
                    | "mov qword ptr [rsp+20h],30h"
                    | "mov qword ptr [rsp+20h],58h"
                    | "mov qword ptr [rsp+20h],28h"
                    | "mov qword ptr [rsp+20h],7F0h"
                    | "mov [rsp+38h],r12"
                    | "mov [rsp+30h],r10d"
                    | "mov [rsp+28h],ecx"
                    | "mov [rsp+20h],rax"
            )
        {
            return Err(fail(stage));
        }
        // Strip the one supported memory operand before checking direct register uses.
        let outside = if let Some((before, operand)) = text.split_once('[') {
            let (address, after) = operand.split_once(']').ok_or_else(|| fail(stage))?;
            if let Some(offset) = address.strip_prefix("rbp+") {
                let displacement =
                    usize::from_str_radix(offset.strip_suffix('h').ok_or_else(|| fail(stage))?, 16)
                        .map_err(|_| fail(stage))?;
                // RBP = incoming RSP - 1C8h. Everything at/above that boundary is caller storage.
                if displacement >= 0x1c8 {
                    if text != "mov rbx,[rbp+1F0h]" {
                        return Err(fail(stage));
                    }
                    incoming += 1;
                }
            } else if let Some(offset) = address.strip_prefix("rbp-") {
                usize::from_str_radix(offset.strip_suffix('h').ok_or_else(|| fail(stage))?, 16)
                    .map_err(|_| fail(stage))?;
            } else if address != "rbp" && address.contains("rbp") {
                return Err(fail(stage));
            }
            if address
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| matches!(word, "ebp" | "bp" | "bpl" | "esp" | "sp" | "spl"))
                || (address.contains("rsp") && !address.starts_with("rsp+"))
            {
                return Err(fail(stage));
            }
            format!("{before}{after}")
        } else {
            text.to_owned()
        };
        if outside
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| {
                matches!(
                    word,
                    "rbp" | "ebp" | "bp" | "bpl" | "rsp" | "esp" | "sp" | "spl"
                )
            })
        {
            return Err(fail(stage));
        }
        if text.starts_with('j') || text.starts_with("loop") {
            let target = line.target.ok_or_else(|| fail(stage))?;
            // No second execution of frame setup, or entry into the middle of restoration.
            if target < code[prologue.len()].addr
                || (target > code[epilogue_at].addr
                    && target <= code[epilogue_at + epilogue.len() - 1].addr)
            {
                return Err(fail(stage));
            }
        }
    }
    if incoming != 1 {
        return Err(fail(stage));
    }
    require(
        code,
        &[
            "mov rax,[rbp+B8h]",
            "mov [r15+E0h],rax",
            "mov [r15+E8h],ebx",
        ],
        "replay opaque return transport",
    )?;
    Ok(())
}

fn unsupported(
    scan: &ReferenceScan<'_, '_>,
    style: &[Line],
    slot: usize,
) -> Result<[ChildCall; 3], String> {
    let invoke = need(
        style,
        &[
            "mov rax,[rbp+1C0h]",
            "mov [rbp+230h],rax",
            "mov rax,[rax+18h]",
            "lea rcx,[rbp+190h]",
            "mov [rbp+238h],rdx",
            "$indirect",
        ],
        "unsupported style callback",
    )? + 5;
    let drop_a = need(
        style,
        &[
            "mov rax,[rdx]",
            "test rax,rax",
            "$je",
            "mov rcx,[rbp+230h]",
            "$indirect",
        ],
        "unsupported style drop A",
    )? + 4;
    let drop_b = need(
        style,
        &[
            "mov rax,[rdx]",
            "test rax,rax",
            "$je",
            "mov rcx,[rbp+238h]",
            "$indirect",
        ],
        "unsupported style drop B",
    )? + 4;
    let actual: Vec<_> = style
        .iter()
        .filter(|l| {
            l.text.starts_with("call ") && (l.text.contains("qword ptr") || l.target.is_none())
        })
        .map(|l| l.addr)
        .collect();
    let expected = [style[invoke].addr, style[drop_a].addr, style[drop_b].addr];
    if actual != expected {
        return Err(fail("unknown style indirect boundary"));
    }
    prove_unsupported_abi(style, [invoke, drop_a, drop_b])?;
    let mut calls = Vec::new();
    for at in [invoke, drop_a, drop_b] {
        let (call, guard) = child_call(scan, &style[at])?;
        if guard != slot {
            return Err(fail("unsupported style CFG slot"));
        }
        calls.push(call);
    }
    calls.try_into().map_err(|_| fail("style boundary count"))
}

fn prove_unsupported_abi(code: &[Line], sites: [usize; 3]) -> Result<(), String> {
    let stage = "unsupported callback zero-stack-argument paths";
    let prologue = [
        "push rbp",
        "push r14",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,2D0h",
        "lea rbp,[rsp+80h]",
    ];
    if need(code, &prologue, stage)? != 0 {
        return Err(fail(stage));
    }
    let epilogue = [
        "add rsp,2D0h",
        "pop rbx",
        "pop rdi",
        "pop rsi",
        "pop r14",
        "pop rbp",
        "ret",
    ];
    let epilogue_at = need(code, &epilogue, stage)?;
    let outgoing = need(code, &["mov [rsp+20h],rax"], stage)?;
    let arguments = need(
        code,
        &[
            "mov rdx,[rbp+1B8h]",
            "test rdx,rdx",
            "$je",
            "mov rax,[rbp+1C0h]",
            "mov [rbp+230h],rax",
            "mov rax,[rax+18h]",
            "lea rcx,[rbp+190h]",
            "mov [rbp+238h],rdx",
            "$indirect",
        ],
        "unsupported callback raw register arguments",
    )?;
    if arguments + 8 != sites[0] {
        return Err(fail(stage));
    }
    for (i, line) in code.iter().enumerate() {
        if i < prologue.len() || (epilogue_at..epilogue_at + epilogue.len()).contains(&i) {
            continue;
        }
        let text = line.text.as_str();
        if text.starts_with("push")
            || text.starts_with("pop")
            || text.starts_with("enter")
            || text.starts_with("leave")
            || text.starts_with("ret")
            || text.starts_with("iret")
        {
            return Err(fail(stage));
        }
        if text.contains("rsp") && i != outgoing {
            return Err(fail(stage));
        }
        let outside = if let Some((before, rest)) = text.split_once('[') {
            let (address, after) = rest.split_once(']').ok_or_else(|| fail(stage))?;
            if address
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| matches!(w, "ebp" | "bp" | "bpl" | "esp" | "sp" | "spl"))
            {
                return Err(fail(stage));
            }
            if let Some(offset) = address.strip_prefix("rbp+") {
                let displacement =
                    usize::from_str_radix(offset.strip_suffix('h').ok_or_else(|| fail(stage))?, 16)
                        .map_err(|_| fail(stage))?;
                // Current RSP = entry-2F8; RBP = entry-278. All supported positive fields are local.
                if displacement > 0x248 {
                    return Err(fail(stage));
                }
            } else if let Some(offset) = address.strip_prefix("rbp-") {
                let displacement =
                    usize::from_str_radix(offset.strip_suffix('h').ok_or_else(|| fail(stage))?, 16)
                        .map_err(|_| fail(stage))?;
                // No local aliases the native outgoing argument5 slot at RBP-60.
                if displacement > 0x50 {
                    return Err(fail(stage));
                }
            } else if address != "rbp" && address.contains("rbp") {
                return Err(fail(stage));
            }
            format!("{before}{after}")
        } else {
            text.to_owned()
        };
        if outside
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| {
                matches!(
                    w,
                    "rbp" | "ebp" | "bp" | "bpl" | "rsp" | "esp" | "sp" | "spl"
                )
            })
        {
            return Err(fail(stage));
        }
    }
    let indices: BTreeMap<_, _> = code.iter().enumerate().map(|(i, l)| (l.addr, i)).collect();
    let mut pending = vec![(prologue.len(), false)];
    let mut visited = BTreeSet::new();
    let mut reached = [false; 3];
    while let Some((i, mut prepared)) = pending.pop() {
        if !visited.insert((i, prepared)) {
            continue;
        }
        if visited.len() > 20000 {
            return Err(fail(stage));
        }
        let line = code.get(i).ok_or_else(|| fail(stage))?;
        if i == outgoing {
            prepared = true;
        }
        for (n, site) in sites.iter().enumerate() {
            if i == *site {
                if prepared {
                    return Err(fail(stage));
                }
                reached[n] = true;
            }
        }
        if matches!(line.text.as_str(), "ret" | "ud2" | "int3") {
            continue;
        }
        if line.text.starts_with('j') || line.text.starts_with("loop") {
            let target = line
                .target
                .and_then(|at| indices.get(&at).copied())
                .ok_or_else(|| fail(stage))?;
            if target < prologue.len()
                || (target > epilogue_at && target < epilogue_at + epilogue.len())
            {
                return Err(fail(stage));
            }
            pending.push((target, prepared));
            if line.text.starts_with("jmp ") {
                continue;
            }
        }
        pending.push((i + 1, prepared));
    }
    if reached != [true; 3] {
        return Err(fail(stage));
    }
    let invoke = sites[0];
    if code.get(invoke + 1).map(|l| l.text.as_str()) != Some("nop")
        || code.get(invoke + 2).map(|l| l.text.as_str()) != Some("movdqa xmm0,[rbp+190h]")
        || !code
            .get(invoke + 3)
            .is_some_and(|l| l.text.starts_with("pcmpeqb xmm0,[") && l.target.is_some())
        || code.get(invoke + 4).map(|l| l.text.as_str()) != Some("pmovmskb eax,xmm0")
    {
        return Err(fail("unsupported callback memory output"));
    }
    for (site, local, payload) in [(sites[1], "108", "230"), (sites[2], "230", "238")] {
        let expected = [
            "nop".to_owned(),
            format!("mov rax,[rbp+{local}h]"),
            "mov rdx,[rax+8]".to_owned(),
            "test rdx,rdx".to_owned(),
            format!("mov rcx,[rbp+{payload}h]"),
        ];
        if !code
            .get(site + 1..site + 1 + expected.len())
            .is_some_and(|w| w.iter().zip(&expected).all(|(l, s)| l.text == *s))
        {
            return Err(fail("unsupported destructor opaque return overwrite"));
        }
    }
    Ok(())
}

fn prove_deferred_stack(code: &[Line]) -> Result<(), String> {
    let stage = "deferred two incoming stack words";
    let epilogue = [
        "add rsp,1398h",
        "pop rbx",
        "pop rdi",
        "pop rsi",
        "pop r14",
        "pop r15",
        "pop rbp",
        "ret",
    ];
    let epilogue_at = need(code, &epilogue, stage)?;
    if code.iter().filter(|l| l.text == "ret").count() != 1 {
        return Err(fail(stage));
    }
    let mut words = [0; 2];
    // The separately checked ten-instruction mandatory prefix establishes RBP=entry-1348.
    for (i, line) in code.iter().enumerate() {
        if i < 10 || (epilogue_at..epilogue_at + epilogue.len()).contains(&i) {
            continue;
        }
        let text = line.text.as_str();
        if text.starts_with("push")
            || text.starts_with("pop")
            || text.starts_with("enter")
            || text.starts_with("leave")
            || text.starts_with("ret")
            || text.starts_with("iret")
            || text.contains("rsp")
        {
            return Err(fail(stage));
        }
        let outside = if let Some((before, rest)) = text.split_once('[') {
            let (address, after) = rest.split_once(']').ok_or_else(|| fail(stage))?;
            if address
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| matches!(w, "ebp" | "bp" | "bpl" | "esp" | "sp" | "spl"))
            {
                return Err(fail(stage));
            }
            if let Some(offset) = address.strip_prefix("rbp+") {
                let displacement =
                    usize::from_str_radix(offset.strip_suffix('h').ok_or_else(|| fail(stage))?, 16)
                        .map_err(|_| fail(stage))?;
                if displacement >= 0x1348 {
                    match text {
                        "mov rax,[rbp+1370h]" => words[0] += 1,
                        "mov rdi,[rbp+1378h]" => words[1] += 1,
                        _ => return Err(fail(stage)),
                    }
                }
            } else if let Some(offset) = address.strip_prefix("rbp-") {
                usize::from_str_radix(offset.strip_suffix('h').ok_or_else(|| fail(stage))?, 16)
                    .map_err(|_| fail(stage))?;
            } else if address != "rbp" && address.contains("rbp") {
                return Err(fail(stage));
            }
            format!("{before}{after}")
        } else {
            text.to_owned()
        };
        if outside
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| {
                matches!(
                    w,
                    "rbp" | "ebp" | "bp" | "bpl" | "rsp" | "esp" | "sp" | "spl"
                )
            })
        {
            return Err(fail(stage));
        }
        if text.starts_with('j') || text.starts_with("loop") {
            let target = line.target.ok_or_else(|| fail(stage))?;
            if target < code[10].addr
                || (target > code[epilogue_at].addr
                    && target <= code[epilogue_at + epilogue.len() - 1].addr)
            {
                return Err(fail(stage));
            }
        }
    }
    if words != [1, 1] {
        return Err(fail(stage));
    }
    require(
        code,
        &["mov rdi,[rbp+1378h]", "mov rax,[rbp+1370h]"],
        "deferred raw stack word loads",
    )?;
    require(
        code,
        &["mov [rbp+B00h],rax", "mov [rbp+B08h],r14"],
        "deferred fifth word transport",
    )?;
    require(
        code,
        &[
            "movups xmm0,[rdi]",
            "movaps [rbp+1290h],xmm0",
            "mov eax,[rdi+10h]",
            "mov [rbp+12A0h],eax",
        ],
        "deferred sixth word native 16+4 copy",
    )?;
    Ok(())
}

fn deferred_calls(scan: &ReferenceScan<'_, '_>, entry: usize) -> Result<[usize; 5], String> {
    let mut sites = Vec::new();
    for reference in scan.code_refs(entry..entry + 1) {
        let line = reference.line;
        if !line.text.starts_with("call ") || line.target != Some(entry) {
            continue;
        }
        if line.len != 5 || scan.read(line.addr, 1) != Some(&[0xe8][..]) {
            return Err(fail("deferred direct E8 family"));
        }
        sites.push(line.addr);
    }
    sites.sort_unstable();
    sites.dedup();
    // Reuse the saved small erased-AnyElement wrapper as one concrete ABI witness.
    // The displacement is its proved short instruction extent, not an image address.
    let mut wrappers = 0;
    for site in &sites {
        let Some(start) = site.checked_sub(0x7e) else {
            continue;
        };
        let Some(bytes) = scan.read(start, 0x89) else {
            continue;
        };
        let code = x86::disasm(bytes, start, usize::MAX);
        if code.first().map(|l| l.text.as_str()) != Some("sub rsp,68h") {
            continue;
        }
        let setup = occurrences(
            &code,
            &[
                "mov [rsp+30h],rdx",
                "movups xmm0,[rax+8]",
                "movups [rsp+38h],xmm0",
                "mov rdx,[rax+18h]",
                "mov [rsp+48h],rdx",
                "mov rax,[rax+20h]",
                "mov dword ptr [rsp+54h],0",
                "lea rdx,[rsp+54h]",
                "mov [rsp+28h],rdx",
                "mov [rsp+20h],rax",
                "lea rdx,[rsp+30h]",
                "$call",
                "nop",
                "add rsp,68h",
                "ret",
            ],
        );
        if setup.len() != 1
            || code[setup[0] + 11].addr != *site
            || code[setup[0] + 11].target != Some(entry)
        {
            continue;
        }
        require(
            &code,
            &[
                "mov rcx,[rsp+98h]",
                "mov r8,[rcx+2618h]",
                "test r8,r8",
                "$je",
                "mov r9,[rcx+2610h]",
                "movss xmm2,[r9+r8*8-8]",
                "movss xmm3,[r9+r8*8-4]",
                "$jmp",
                "xorps xmm3,xmm3",
                "xorps xmm2,xmm2",
            ],
            "deferred native wrapper float arguments",
        )?;
        wrappers += 1;
    }
    if wrappers != 1 {
        return Err(fail("deferred concrete two-stack-word caller"));
    }
    sites
        .try_into()
        .map_err(|_| fail("deferred five direct call sites"))
}

fn vtables(scan: &ReferenceScan<'_, '_>, thunk: usize, root: usize) -> Result<[usize; 2], String> {
    let mut tables = Vec::new();
    for pointer in scan.pointers_to(thunk) {
        let Some(table) = pointer.checked_sub(0x28) else {
            continue;
        };
        if scan.read_usize(table + 8) != Some(0x108) || scan.read_usize(table + 0x10) != Some(8) {
            continue;
        }
        let references = scan.code_refs(table..table + 1);
        if references.len() > 16 {
            return Err(fail("Div vtable reference bound"));
        }
        let mut arena_outputs = Vec::new();
        for r in references {
            if r.line.text != format!("lea rax,[{table:X}h]") {
                continue;
            }
            let Ok(code) = body(scan, r.function, 0x300) else {
                continue;
            };
            let out = occurrences(
                &code,
                &[
                    "mov [rsi],rax",
                    "mov [rsi+8],rdx",
                    "$lea",
                    "mov [rsi+10h],rax",
                    "mov [rsi+18h],rcx",
                ],
            );
            if !out.iter().any(|i| code[i + 2].addr == r.line.addr) {
                continue;
            }
            require(
                &code,
                &[
                    "lea rcx,[rbp-60h]",
                    "mov r8d,88h",
                    "mov rdx,[rbp+138h]",
                    "$call",
                ],
                "family Div move",
            )?;
            require(
                &code,
                &["mov edx,8", "mov r8d,108h", "mov rcx,rbx", "$call"],
                "family arena allocation",
            )?;
            require(
                &code,
                &[
                    "lea rcx,[rbp+A7h]",
                    "mov r8d,88h",
                    "mov rdx,[rbp+138h]",
                    "$call",
                    "mov byte ptr [rdi],0",
                    "mov [rbp+130h],rdi",
                    "lea rcx,[rdi+1]",
                    "lea rdx,[rbp+28h]",
                    "mov r8d,107h",
                    "$call",
                ],
                "family arena incorporation",
            )?;
            arena_outputs.push(r.function);
        }
        arena_outputs.sort_unstable();
        arena_outputs.dedup();
        if arena_outputs.len() == 1 {
            tables.push(table);
        }
    }
    tables.sort_unstable();
    tables.dedup();
    if tables.len() != 2 || !tables.contains(&root) {
        return Err(fail("proved Div arena vtables"));
    }
    tables.try_into().map_err(|_| fail("Div family count"))
}

fn boundaries(
    scan: &ReferenceScan<'_, '_>,
    frame: chat_hitbox_frame_locators::Metadata,
) -> Result<(Replay, Deferred), String> {
    // Supported saved typed prefixes only. No discovery via a guessed Rust/C signature.
    use phoenix_hook::pattern::Pattern;
    let replay_candidates=scan.scan(Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 08 02 00 00 48 8D AC 24 80 00 00 00 48 C7 85 80 01 00 00 FE FF FF FF 4D 89 CC 4D 89 C6 48 89 D7 49 89 CF"));
    let [replay_entry] = replay_candidates.as_slice() else {
        return Err(fail("replay typed prefix"));
    };
    let replay = body(scan, *replay_entry, 0xc00)?;
    scan.validate_entry_unwind_plan(*replay_entry, Pattern::new(REPLAY_PREFIX), 19)
        .map_err(|_| fail("replay entry unwind prefix"))?;
    continuation_r11(&replay, 19, "replay continuation incoming R11 dependency")?;
    prove_replay_stack(&replay)?;
    require(
        &replay,
        &["mov r12,r9", "mov r14,r8", "mov rdi,rdx", "mov r15,rcx"],
        "replay ABI",
    )?;
    require(
        &replay,
        &["mov r12,[r14]", "mov r13,[r14+50h]"],
        "replay hitbox ranges",
    )?;
    require(
        &replay,
        &[
            "mov r8,[rdi+A70h]",
            "mov rax,r13",
            "sub rax,r12",
            "$jb",
            "cmp r13,r8",
        ],
        "replay source bound",
    )?;
    require(
        &replay,
        &["lea rsi,[r12+r12*2]", "shl rsi,4", "add rsi,[rdi+A68h]"],
        "replay source vector",
    )?;
    require(
        &replay,
        &[
            "mov rax,[rdi+1718h]",
            "mov r8,[rdi+1728h]",
            "sub rax,r8",
            "cmp rbx,rax",
        ],
        "replay destination capacity",
    )?;
    require(
        &replay,
        &["mov rcx,[rdi+1720h]", "cmp r15,30h"],
        "replay pending base/stride",
    )?;
    require(
        &replay,
        &[
            "mov rdx,[rsi+rax]",
            "movzx r9d,byte ptr [rsi+rax+28h]",
            "lea r10,[r8+r8*2]",
            "shl r10,4",
            "movups xmm0,[rsi+rax+8]",
            "movups xmm1,[rsi+rax+18h]",
            "mov [rcx+r10],rdx",
            "movups [rcx+r10+8],xmm0",
            "movups [rcx+r10+18h],xmm1",
            "mov [rcx+r10+28h],r9b",
            "inc r8",
            "mov [rdi+1728h],r8",
        ],
        "replay actual record append",
    )?;
    if replay
        .iter()
        .any(|l| l.text.starts_with("call ") && l.target == Some(frame.publisher))
    {
        return Err(fail("replay bypass changed"));
    }
    let deferred_candidates = scan.scan(Pattern::new(
        "55 41 57 41 56 56 57 53 B8 98 13 00 00 E8 ?? ?? ?? ?? 48 29 C4 48 8D AC 24 80 00 00 00 44 0F 29 8D 00 13 00 00 44 0F 29 85 F0 12 00 00 0F 29 BD E0 12 00 00 0F 29 B5 D0 12 00 00 48 C7 85 C8 12 00 00 FE FF FF FF 48 89 95 B8 12 00 00",
    ));
    let [deferred_entry] = deferred_candidates.as_slice() else {
        return Err(fail("deferred typed prefix"));
    };
    let deferred = body(scan, *deferred_entry, 0x600)?;
    let prologue = need(
        &deferred,
        &[
            "push rbp",
            "push r15",
            "push r14",
            "push rsi",
            "push rdi",
            "push rbx",
            "mov eax,1398h",
            "$call",
            "sub rsp,rax",
            "lea rbp,[rsp+80h]",
        ],
        "deferred mandatory linear prologue",
    )?;
    let invalidation = &deferred[prologue + 7];
    if prologue != 0
        || invalidation.len != 5
        || scan.read(invalidation.addr, 1) != Some(&[0xe8][..])
    {
        return Err(fail("deferred mandatory original E8"));
    }
    let invalidation_target = invalidation
        .target
        .filter(|at| scan.is_code(*at))
        .ok_or_else(|| fail("deferred original opaque call target"))?;
    prove_deferred_stack(&deferred)?;
    let direct_calls = deferred_calls(scan, *deferred_entry)?;
    require(
        &deferred,
        &[
            "mov [rbp+12B8h],rdx",
            "mov rax,[rcx+1658h]",
            "test rax,rax",
            "$je",
            "mov rsi,rcx",
        ],
        "deferred Window/AnyElement ABI",
    )?;
    require(
        &deferred,
        &["movaps xmm6,xmm3", "movaps xmm7,xmm2"],
        "deferred float transport",
    )?;
    require(
        &deferred,
        &[
            "mov rcx,[rbp+12B8h]",
            "movups xmm0,[rcx]",
            "movups xmm1,[rcx+10h]",
            "movaps [rbp+1130h],xmm1",
            "movaps [rbp+1120h],xmm0",
        ],
        "deferred owned element copy",
    )?;
    require(
        &deferred,
        &[
            "mov rdi,[rsi+1758h]",
            "cmp rdi,[rsi+1748h]",
            "$jne",
            "lea rcx,[rsi+1748h]",
            "$call",
            "nop",
            "imul rcx,rdi,7F0h",
            "add rcx,[rsi+1750h]",
            "lea rdx,[rbp+AC0h]",
            "mov r8d,7F0h",
            "$call",
            "inc rdi",
            "mov [rsi+1758h],rdi",
        ],
        "deferred queue append",
    )?;
    if deferred
        .iter()
        .any(|l| l.text.starts_with("call ") && l.target == Some(frame.publisher))
    {
        return Err(fail("deferred bypass changed"));
    }
    Ok((
        Replay {
            entry: *replay_entry,
            stack_arguments: 1,
            source_base: 0xa68,
            source_length: 0xa70,
            pending_capacity: 0x1718,
            pending_base: 0x1720,
            pending_length: 0x1728,
        },
        Deferred {
            entry: *deferred_entry,
            stack_arguments: 2,
            direct_calls,
            invalidation_call: invalidation.addr,
            invalidation_target,
            queue_capacity: 0x1748,
            queue_base: 0x1750,
            queue_length: 0x1758,
            record_bytes: 0x7f0,
            element_in_record: 0x660,
        },
    ))
}
