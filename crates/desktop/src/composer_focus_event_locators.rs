//! Immutable completed-draw focus-event proof. No registration, hook or runtime reads.
use serde::{Deserialize, Serialize};
use crate::{
    composer_lifecycle_locators::DrawFrame, focus_locators::FocusState,
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Line};

/// Exact native full-key lookup family, never an occupied-bucket enumerator.
/// The validated leaves return seed zero and `(u64(key_low) << 32) | key_high`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FocusTreeMap {
    pub completed_tree: usize,
    pub control: usize,
    pub mask: usize,
    pub items: usize,
    pub bucket_stride: usize,
    pub key_low: usize,
    pub key_high: usize,
    pub node_value: usize,
    pub seed_helper: usize,
    pub key_helper: usize,
    pub seed_offset: usize,
    pub multiplier: u64,
    pub rotate: u32,
    pub h2_shift: u32,
    pub group_width: usize,
    pub empty_control: u8,
}
impl FocusTreeMap {
    /// Join the independently located current node/parent layout before runtime publication.
    pub fn matches_tree(self, tree: crate::chat_child_prepaint_locators::TreeMetadata) -> bool {
        self.completed_tree == tree.completed_tree
            && tree.nodes_base == 0x50
            && tree.nodes_length == 0x58
            && tree.node_stride == 0x80
            && tree.parent_tag == 0
            && tree.parent_index == 8
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Metadata {
    pub call_site: usize,
    pub retain_target: usize,
    pub previous_record: usize,
    pub current_record: usize,
    pub record_bytes: usize,
    pub entry_bytes: usize,
    pub storage_tag: usize,
    pub heap_data: usize,
    pub heap_length: usize,
    pub inline_capacity: usize,
    pub current_frame_key: usize,
    pub current_frame_gate: usize,
    pub focus: FocusState,
    pub focus_tree: FocusTreeMap,
    /// Actual low-key bucket displacement byte, for one immutable changed-layout refusal.
    pub map_witness: usize,
    /// Last displacement byte of the actual App capture store, for immutable refusal checks.
    pub capture_witness: usize,
}

fn normalize(text: &str) -> String {
    let mut result = text.to_owned();
    for digit in ['A', 'B', 'C', 'D', 'E', 'F'] {
        result = result.replace(&format!("+0{digit}"), &format!("+{digit}"));
    }
    result
}
fn body(scan: &ReferenceScan<'_, '_>, address: usize, limit: usize) -> Option<Vec<Line>> {
    let (start, end) = scan.function_bounds(address)?;
    if start != address || end.checked_sub(start)? > limit {
        return None;
    }
    let mut code = x86::disasm(scan.read(start, end - start)?, start, usize::MAX);
    for line in &mut code {
        line.text = normalize(&line.text);
    }
    Some(code)
}
fn matches(line: &Line, expected: &str) -> bool {
    match expected {
        "$call" => line.text.starts_with("call ") && line.target.is_some(),
        "$branch" => line.text.starts_with('j') && line.target.is_some(),
        "$je" => line.text.starts_with("je ") && line.target.is_some(),
        "$jne" => line.text.starts_with("jne ") && line.target.is_some(),
        "$jb" => line.text.starts_with("jb ") && line.target.is_some(),
        "$indirect" => line.text.starts_with("call qword ptr ["),
        _ => line.text == expected,
    }
}
fn sequence(code: &[Line], expected: &[&str]) -> Option<usize> {
    let mut found = code
        .windows(expected.len())
        .enumerate()
        .filter_map(|(i, w)| {
            w.iter()
                .zip(expected)
                .all(|(l, s)| matches(l, s))
                .then_some(i)
        });
    let first = found.next()?;
    found.next().is_none().then_some(first)
}
fn field(text: &str, prefix: &str) -> Option<usize> {
    usize::from_str_radix(text.strip_prefix(prefix)?.strip_suffix("h]")?, 16).ok()
}
fn need(code: &[Line], expected: &[&str], stage: &str) -> Result<usize, String> {
    sequence(code, expected).ok_or_else(|| format!("focus event {stage} changed or ambiguous"))
}

fn prove_path(code: &[Line]) -> Result<(), String> {
    prove_path_profile(code, false)
}
/// Current SmallVec reversal swaps two endpoint pairs per iteration, then one
/// optional pair. Validate the complete branch graph, not merely its stores.
fn prove_official_reversal(code: &[Line]) -> Result<(), String> {
    let pairs = need(
        code,
        &[
            "lea rdx,[rax+rcx*8]",
            "cmp r9,1",
            "$jne",
            "xor r8d,r8d",
            "$branch",
            "and r9,0FFFFFFFFFFFFFFFEh",
            "lea r10,[rcx-1]",
            "xor r8d,r8d",
            "mov r11,1FFFFFFFFFFFFFFEh",
            "nop [rax]",
            "mov rsi,[rax+r10*8]",
            "mov rdi,[rax+r8*8]",
            "mov [rax+r8*8],rsi",
            "mov [rax+r10*8],rdi",
            "mov rsi,r8",
            "xor rsi,r11",
            "mov rdi,[rdx+rsi*8]",
            "mov rbx,[rax+r8*8+8]",
            "mov [rax+r8*8+8],rdi",
            "mov [rdx+rsi*8],rbx",
            "add r8,2",
            "add r10,0FFFFFFFFFFFFFFFEh",
            "cmp r9,r8",
            "$jne",
            "test cl,2",
            "$je",
            "mov rcx,r8",
            "not rcx",
            "mov r9,[rdx+rcx*8]",
            "mov r10,[rax+r8*8]",
            "mov [rax+r8*8],r9",
            "mov [rdx+rcx*8],r10",
        ],
        "official paired reversal",
    )?;
    let output = need(
        code,
        &["mov rcx,[rbp+8]", "mov rax,[rbp-40h]", "mov [rax+40h],rcx"],
        "official reversal output",
    )?;
    let heap = need(
        code,
        &[
            "mov rcx,[rbp+8]",
            "cmp rcx,9",
            "$jb",
            "mov rax,[rbp-38h]",
            "mov rcx,[rbp-30h]",
            "mov r9,rcx",
            "shr r9,1",
            "$jne",
            "$branch",
            "lea rax,[rbp-38h]",
            "mov r9,rcx",
            "shr r9,1",
            "$je",
        ],
        "official reversal storage branches",
    )?;
    if code[pairs + 2].target != Some(code[pairs + 5].addr)
        || !code[pairs + 4].text.starts_with("jmp ")
        || code[pairs + 4].target != Some(code[pairs + 26].addr)
        || code[pairs + 23].target != Some(code[pairs + 10].addr)
        || code[pairs + 25].target != Some(code[output].addr)
        || pairs + 32 != output
        || code[heap + 2].target != Some(code[heap + 9].addr)
        || code[heap + 7].target != Some(code[pairs].addr)
        || !code[heap + 8].text.starts_with("jmp ")
        || code[heap + 8].target != Some(code[output].addr)
        || code[heap + 12].target != Some(code[output].addr)
        || heap + 13 != pairs
    {
        return Err("focus event official path reversal branch dataflow changed".into());
    }
    Ok(())
}
fn prove_path_profile(code: &[Line], official: bool) -> Result<(), String> {
    need(
        code,
        &["mov ebx,r9d", "mov r14d,r8d", "lea rcx,[rdi+A0h]", "$call"],
        "two-half path query",
    )?;
    need(
        code,
        &["cmp ebx,[r11-0Ch]", "$jne", "cmp r14d,[r11-10h]", "$je"],
        "path map key",
    )?;
    need(
        code,
        &[
            "shl rcx,7",
            "lea r13,[r15+rcx]",
            "mov r12d,[r15+rcx+70h]",
            "test r12d,r12d",
            "$je",
            "mov esi,[r13+74h]",
        ],
        "path node key",
    )?;
    need(
        code,
        &[
            "mov [rcx+rax*8],r12d",
            "mov [rcx+rax*8+4],esi",
            "inc qword ptr [rdx]",
        ],
        "inline two-word append",
    )?;
    need(
        code,
        &[
            "mov rax,[rbp-38h]",
            "mov [rax+rcx*8],r12d",
            "mov [rax+rcx*8+4],esi",
            "inc rcx",
            "mov [rbp-30h],rcx",
            "mov rax,[r13]",
            "mov rcx,[r13+8]",
        ],
        "heap append and parent",
    )?;
    need(
        code,
        &[
            "mov rcx,[rbp+8]",
            "cmp rcx,9",
            "$jb",
            "mov rax,[rbp-38h]",
            "mov rcx,[rbp-30h]",
            "mov r9,rcx",
            "shr r9,1",
        ],
        "heap layout",
    )?;
    need(
        code,
        &["lea rax,[rbp-38h]", "mov r9,rcx", "shr r9,1"],
        "inline layout",
    )?;
    if official {
        prove_official_reversal(code)?;
    } else {
        need(
            code,
            &[
                "mov rsi,[rax+rcx*8]",
                "mov rdi,[rax+r8*8]",
                "mov [rax+r8*8],rsi",
                "mov [rax+rcx*8],rdi",
            ],
            "path reversal",
        )?;
    }
    need(
        code,
        &[
            "mov rcx,[rbp+8]",
            "mov rax,[rbp-40h]",
            "mov [rax+40h],rcx",
            "movups xmm0,[rbp-38h]",
            "movups xmm1,[rbp-28h]",
            "movups xmm2,[rbp-18h]",
            "movups xmm3,[rbp-8]",
            "movups [rax+30h],xmm3",
            "movups [rax+20h],xmm2",
            "movups [rax+10h],xmm1",
            "movups [rax],xmm0",
        ],
        "72-byte path publication",
    )?;
    Ok(())
}

fn prove_focus_map(
    scan: &ReferenceScan<'_, '_>,
    path: &[Line],
) -> Result<(FocusTreeMap, usize), String> {
    prove_focus_map_profile(scan, path, 0x990, false)
}
fn prove_focus_map_profile(
    scan: &ReferenceScan<'_, '_>,
    path: &[Line],
    completed_tree: usize,
    official: bool,
) -> Result<(FocusTreeMap, usize), String> {
    need(
        path,
        &["mov rdi,rdx", "mov [rbp-40h],rcx"],
        "map tree receiver",
    )?;
    let empty = need(
        path,
        &["cmp qword ptr [rdx+98h],0", "$je"],
        "map item count",
    )?;
    let seed = need(
        path,
        &["mov ebx,r9d", "mov r14d,r8d", "lea rcx,[rdi+A0h]", "$call"],
        "map seed receiver and full key",
    )?;
    let hash = need(
        path,
        &[
            "mov r15,rax",
            "mov ecx,r14d",
            "mov edx,ebx",
            "$call",
            "nop",
            "add rax,r15",
            "mov rcx,0F1357AEA2E62A9C5h",
            "imul rcx,rax",
            "rol rcx,1Ah",
            "mov rax,rcx",
            "shr rax,39h",
            "mov rdx,[rdi+80h]",
            "mov r8,[rdi+88h]",
            "movd xmm0,eax",
            "punpcklbw xmm0,xmm0",
            "pshuflw xmm0,xmm0,0",
            "pshufd xmm0,xmm0,44h",
            "xor eax,eax",
            "pcmpeqd xmm1,xmm1",
            "xor r9d,r9d",
        ],
        "map scalar hash and sixteen-byte fingerprint",
    )?;
    let seed_helper = path[seed + 3].target.ok_or("focus map seed target")?;
    let key_helper = path[hash + 3].target.ok_or("focus map key target")?;
    // These leaves have no reliable unwind extent. Validate only their complete reachable
    // instructions through RET, excluding unrelated bytes after that return.
    for (target, bytes, expected) in [
        (seed_helper, 3, &["xor eax,eax", "ret"][..]),
        (
            key_helper,
            10,
            &["shl rcx,20h", "mov eax,edx", "or rax,rcx", "ret"][..],
        ),
    ] {
        let code = x86::disasm(
            scan.read(target, bytes)
                .ok_or("focus map scalar leaf bytes")?,
            target,
            usize::MAX,
        );
        if code.len() != expected.len()
            || code
                .iter()
                .zip(expected)
                .any(|(line, text)| line.text != *text)
            || code.last().and_then(|line| line.addr.checked_add(line.len))
                != target.checked_add(bytes)
        {
            return Err("focus map scalar leaf family changed".into());
        }
    }
    let probe = need(
        path,
        &[
            "and rcx,r8",
            "movdqu xmm2,[rdx+rcx]",
            "movdqa xmm3,xmm2",
            "pcmpeqb xmm3,xmm0",
            "pmovmskb r10d,xmm3",
            "test r10d,r10d",
            "$je",
            "tzcnt esi,r10d",
            "add rsi,rcx",
            "and rsi,r8",
            "shl rsi,4",
            "mov r11,rdx",
            "sub r11,rsi",
            "cmp ebx,[r11-0Ch]",
            "$jne",
            "cmp r14d,[r11-10h]",
            "$je",
            "lea r11d,[r10-1]",
            "and r11w,r10w",
            "mov r10d,r11d",
            "$jne",
        ],
        "map bounded group and backwards full-key bucket",
    )?;
    let advance = need(
        path,
        &[
            "pcmpeqb xmm2,xmm1",
            "pmovmskb r10d,xmm2",
            "test r10d,r10d",
            "$jne",
            "add rcx,r9",
            "add rcx,10h",
            "add r9,10h",
            "$branch",
            "mov rcx,[r11-8]",
            "mov eax,1",
            "$branch",
            "xor eax,eax",
            "lea r14,[rbp+8]",
            "mov r15,[rdi+50h]",
            "mov rdi,[rdi+58h]",
        ],
        "map empty termination, triangular probe and node value",
    )?;
    if seed + 5 != hash
        || path.get(seed + 4).is_none_or(|line| line.text != "nop")
        || hash + 20 != probe
        || path[empty + 1].target != Some(path[advance + 11].addr)
        || path[probe + 6].target != Some(path[advance].addr)
        || path[probe + 14].target != Some(path[probe + 17].addr)
        || path[probe + 16].target != Some(path[advance + 8].addr)
        || path[probe + 20].target != Some(path[probe + 7].addr)
        || path[advance + 3].target != Some(path[advance + 12].addr)
        || path[advance + 7].target != Some(path[probe].addr)
        || !path[advance + 7].text.starts_with("jmp ")
        || path[advance + 10].target != Some(path[advance + 12].addr)
    {
        return Err("focus map lookup branch dataflow changed".into());
    }
    let walk = need(
        path,
        &[
            "mov rax,[r13]",
            "mov rcx,[r13+8]",
            "cmp rax,1",
            "$jne",
            if official {
                "cmp rdi,rcx"
            } else {
                "cmp rcx,rdi"
            },
            "$branch",
            "shl rcx,7",
            "lea r13,[r15+rcx]",
        ],
        "map current optional parent and bounded node walk",
    )?;
    if !path[walk + 5]
        .text
        .starts_with(if official { "jbe " } else { "jae " })
    {
        return Err("focus map parent bound direction changed".into());
    }
    let initial_walk = need(
        path,
        &["lea rbx,[rbp-38h]", "$branch"],
        "map initial node enters same bounded walk",
    )?;
    let bounds = path[walk + 5]
        .target
        .and_then(|target| path.iter().position(|line| line.addr == target))
        .ok_or("focus map bound target unavailable")?;
    if path[initial_walk + 1].target != Some(path[walk + 2].addr)
        || !path[initial_walk + 1].text.starts_with("jmp ")
        || path
            .get(bounds)
            .is_none_or(|line| !line.text.starts_with("lea r8,["))
        || path
            .get(bounds + 1)
            .is_none_or(|line| line.text != "mov rdx,rdi")
        || path
            .get(bounds + 2)
            .is_none_or(|line| !matches(line, "$call"))
        || path.get(bounds + 3).is_none_or(|line| line.text != "nop")
        || path.get(bounds + 4).is_none_or(|line| line.text != "ud2")
    {
        return Err("focus map current node bound/entry changed".into());
    }
    need(
        path,
        &["mov rcx,[r11-8]", "mov eax,1"],
        "map initial node option",
    )?;
    Ok((
        FocusTreeMap {
            completed_tree,
            control: 0x80,
            mask: 0x88,
            items: 0x98,
            bucket_stride: 16,
            key_low: 0,
            key_high: 4,
            node_value: 8,
            seed_helper,
            key_helper,
            seed_offset: 0xa0,
            multiplier: 0xf1357aea2e62a9c5,
            rotate: 26,
            h2_shift: 57,
            group_width: 16,
            empty_control: 0xff,
        },
        path[probe + 15].addr + path[probe + 15].len - 1,
    ))
}

/// The caller must supply the independently proved native draw and current FocusState.
/// Only this supported instruction/dataflow family is accepted. All addresses are discovered.
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    draw: DrawFrame,
    focus: FocusState,
) -> Result<Metadata, String> {
    // The independently proved draw profile selects one complete ABI graph; neither
    // a failed official proof nor an unknown frame falls back to legacy metadata.
    let code = body(scan, draw.draw, 32 * 1024).ok_or("focus event draw body unavailable")?;
    if sequence(&code, &["mov [rbp+418h],rdi"]).is_some()
        && sequence(&code, &["mov [rbp+440h],rsi"]).is_some()
    {
        locate_official(scan, draw, focus, &code)
    } else {
        locate_legacy(scan, draw, focus)
    }
}
fn locate_legacy(
    scan: &ReferenceScan<'_, '_>,
    draw: DrawFrame,
    focus: FocusState,
) -> Result<Metadata, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64
        || focus.current_key == 0
        || Some(focus.generation) != focus.current_key.checked_add(8)
    {
        return Err("focus event independent focus ABI unavailable".into());
    }
    let code = body(scan, draw.draw, 16 * 1024).ok_or("focus event draw body unavailable")?;
    need(
        &code,
        &["mov rdi,rdx", "mov rsi,rcx"],
        "original Window/App",
    )?;
    need(&code, &["mov [rbp+378h],rdi"], "original App save")?;
    need(&code, &["mov [rbp+390h],rsi"], "original Window save")?;
    let tree = need(
        &code,
        &["mov rcx,r14", "mov rdx,r15", "$call"],
        "independent draw tree pass",
    )?;
    if code[tree + 2].target != Some(draw.tree_pass) {
        return Err("focus event independent draw alias changed".into());
    }
    let old = need(
        &code,
        &[
            "mov r8d,[rsi+CB8h]",
            "test r8d,r8d",
            "$branch",
            "mov r9d,[rsi+CBCh]",
            "lea rdx,[rsi+990h]",
            "mov byte ptr [rbp+3A7h],1",
            "lea rcx,[rbp+F8h]",
            "$call",
        ],
        "previous path",
    )?;
    let constructor = code[old + 7]
        .target
        .ok_or("focus event path constructor unavailable")?;
    let path = body(scan, constructor, 4096).ok_or("focus event path body unavailable")?;
    prove_path(&path)?;
    let (focus_tree, map_witness) = prove_focus_map(scan, &path)?;
    let old_empty = need(
        &code,
        &["mov qword ptr [rbp+138h],0"],
        "previous empty path",
    )?;
    if !matches(&code[old + 2], "$je") || code[old + 2].target != Some(code[old_empty].addr) {
        return Err("focus event previous empty branch changed".into());
    }
    need(
        &code,
        &[
            "mov r15,[rbp+390h]",
            "movzx eax,byte ptr [r15+CC0h]",
            "mov [rbp+386h],al",
        ],
        "previous gating byte",
    )?;
    let swap = need(
        &code,
        &["mov r8d,197h", "mov rcx,r14", "mov rdx,[rbp+2A8h]", "$call"],
        "frame swap",
    )?;
    let first_frame = need(&code, &["lea r14,[rcx+10h]"], "first frame address")?;
    if first_frame >= swap
        || code[first_frame + 1..swap].iter().any(|l| {
            l.text
                .split_once(',')
                .is_some_and(|(dst, _)| dst.ends_with(" r14") || dst.ends_with(" r14d"))
        })
    {
        return Err("focus event first frame pointer changed".into());
    }
    need(
        &code,
        &[
            "lea rdx,[rax+CC8h]",
            "mov byte ptr [rbp+3A7h],1",
            "movd [rsp+20h],xmm0",
            "mov [rbp+1A0h],rcx",
            "mov [rbp+2A8h],rdx",
        ],
        "second frame address",
    )?;
    let swap_target = code[swap + 3]
        .target
        .ok_or("focus event swap target unavailable")?;
    // Tiny leaf has no unwind entry. Decode ONLY its reachable 29-byte body, never a fallback range.
    let mut leaf = x86::disasm(
        scan.read(swap_target, 29).ok_or("focus event swap bytes")?,
        swap_target,
        usize::MAX,
    );
    for l in &mut leaf {
        l.text = normalize(&l.text);
    }
    let swap_loop = need(
        &leaf,
        &[
            "xor eax,eax",
            "cmp r8,rax",
            "$branch",
            "mov r9,[rcx+rax*8]",
            "mov r10,[rdx+rax*8]",
            "mov [rcx+rax*8],r10",
            "mov [rdx+rax*8],r9",
            "inc rax",
            "$branch",
            "ret",
        ],
        "reachable qword swap",
    )?;
    if swap_loop != 0
        || !leaf[2].text.starts_with("je ")
        || !leaf[8].text.starts_with("jmp ")
        || leaf[2].target != Some(leaf[9].addr)
        || leaf[8].target != Some(leaf[1].addr)
    {
        return Err("focus event swap control flow changed".into());
    }
    let new = need(
        &code,
        &[
            "mov r8d,[r13]",
            "test r8d,r8d",
            "$branch",
            "mov r9d,[r15+CBCh]",
            "mov byte ptr [rbp+3A3h],1",
            "mov byte ptr [rbp+3A2h],1",
            "lea rcx,[rbp+50h]",
            "mov rdx,rbx",
            "$call",
        ],
        "current path",
    )?;
    need(&code, &["lea r13,[r15+CB8h]"], "current frame key address")?;
    need(&code, &["lea rbx,[r15+990h]"], "current tree address")?;
    if !(old < swap && swap < new)
        || !matches(&code[new + 2], "$je")
        || code[new + 8].target != Some(constructor)
    {
        return Err("focus event previous/current direction changed".into());
    }
    need(
        &code,
        &[
            "movzx r12d,byte ptr [r15+CC0h]",
            &format!("mov ebx,[r15+{:X}h]", focus.current_key),
            &format!("mov r15d,[r15+{:X}h]", focus.current_key + 4),
        ],
        "current Window focus comparison",
    )?;
    need(
        &code,
        &[
            "movq xmm0,[rdx+r8*8]",
            "movq xmm1,[rdi+r8*8]",
            "pcmpeqd xmm1,xmm0",
            "pshufd xmm0,xmm1,50h",
            "movmskpd r9d,xmm0",
            "cmp r9d,3",
            "$branch",
            "inc r8",
            "cmp rax,r8",
            "$branch",
        ],
        "two-word path change",
    )?;
    need(&code, &["cmp [rbp+386h],r12b", "$branch"], "gating change")?;
    need(
        &code,
        &[
            "mov rax,[r12+30C0h]",
            "movzx eax,byte ptr [rax+10h]",
            "mov [r12+1978h],al",
        ],
        "next frame gating publication",
    )?;
    let old_gate = need(
        &code,
        &[
            "cmp byte ptr [rbp+386h],0",
            "$branch",
            "movdqu xmm0,[rbp+F8h]",
            "movdqu xmm1,[rbp+108h]",
            "movdqu xmm2,[rbp+118h]",
            "movdqu xmm3,[rbp+128h]",
            "movdqa [rbp+190h],xmm3",
            "movdqa [rbp+180h],xmm2",
            "movdqa [rbp+170h],xmm1",
            "movdqa [rbp+160h],xmm0",
            "mov rax,[rbp+138h]",
        ],
        "previous gate copy",
    )?;
    let old_suppressed = need(
        &code,
        &[
            "xor eax,eax",
            "mov cl,1",
            "mov [rbp+388h],ecx",
            "test r12b,r12b",
            "$branch",
        ],
        "previous suppression",
    )?;
    let current_suppressed = need(
        &code,
        &["test r12b,r12b", "$branch", "xor ecx,ecx", "$branch"],
        "current suppression",
    )?;
    let current_copy = need(
        &code,
        &[
            "movdqu xmm0,[rbp+50h]",
            "movdqu xmm1,[rbp+60h]",
            "movdqu xmm2,[rbp+70h]",
            "movdqu xmm3,[rbp+80h]",
            "movdqa [rbp+1F0h],xmm3",
            "movdqa [rbp+1E0h],xmm2",
            "movdqa [rbp+1D0h],xmm1",
            "movdqa [rbp+1C0h],xmm0",
            "mov dword ptr [rbp+398h],0",
            "mov rcx,r10",
        ],
        "current gate copy",
    )?;
    let publication = need(
        &code,
        &[
            "mov rsi,[rbp+390h]",
            "mov rdx,[rbp+378h]",
            "movaps xmm0,[rbp+160h]",
            "movaps xmm1,[rbp+170h]",
            "movaps xmm2,[rbp+180h]",
            "movaps xmm3,[rbp+190h]",
            "movaps [rbp+2E0h],xmm3",
            "movaps [rbp+2D0h],xmm2",
            "movaps [rbp+2C0h],xmm1",
            "movaps [rbp+2B0h],xmm0",
            "mov [rbp+2F0h],rax",
            "movdqa xmm0,[rbp+1C0h]",
            "movdqa xmm1,[rbp+1D0h]",
            "movdqa xmm2,[rbp+1E0h]",
            "movdqa xmm3,[rbp+1F0h]",
            "movdqu [rbp+2F8h],xmm0",
            "movdqu [rbp+308h],xmm1",
            "movdqu [rbp+318h],xmm2",
            "movdqu [rbp+328h],xmm3",
            "mov [rbp+338h],rcx",
        ],
        "two-record event and fresh context",
    )?;
    if code[old_gate + 1].target != Some(code[old_suppressed].addr)
        || !matches(&code[old_gate + 1], "$je")
        || !matches(&code[current_suppressed + 1], "$jne")
        || !matches(&code[old_suppressed + 4], "$je")
        || !code[current_suppressed + 3].text.starts_with("jmp ")
        || code[current_suppressed + 1].target != Some(code[current_copy].addr)
        || code[old_suppressed + 4].target != Some(code[current_suppressed + 2].addr)
        || code[current_suppressed + 3].target != Some(code[publication].addr)
        || code
            .get(old_gate + 11)
            .is_none_or(|l| l.text != "mov dword ptr [rbp+388h],0")
        || old_gate + 12 != current_suppressed
    {
        return Err("focus event gating branch/dataflow changed".into());
    }
    let captures = need(
        &code,
        &[
            "mov rax,[rsi+3098h]",
            "inc qword ptr [rax]",
            "$branch",
            "mov [rbp+1A8h],rax",
            "mov [rbp+1C0h],r14",
            "mov [rbp+1C8h],rsi",
            "mov [rbp+1D0h],rdx",
            "lea rcx,[rbp+1A8h]",
            "lea rdx,[rbp+1C0h]",
            "$call",
            "nop",
            "mov rax,[rbp+1A8h]",
            "dec qword ptr [rax]",
        ],
        "retained-event captures",
    )?;
    let event_ptr = code[..publication]
        .iter()
        .rposition(|l| l.text == "lea r14,[rbp+2B0h]")
        .ok_or("focus event pointer unavailable")?;
    if publication + 20 != captures
        || code[event_ptr + 1..captures].iter().any(|l| {
            l.text
                .split_once(',')
                .is_some_and(|(dst, _)| dst.ends_with(" r14") || dst.ends_with(" r14d"))
        })
        || publication >= captures
    {
        return Err("focus event pointer lifetime changed".into());
    }
    let call = &code[captures + 9];
    let retain_target = call.target.ok_or("focus event retain target unavailable")?;
    if call.len != 5 || scan.read(call.addr, 1) != Some(&[0xe8][..]) {
        return Err("focus event exact call encoding changed".into());
    }
    let retain = body(scan, retain_target, 4096).ok_or("focus event retention body unavailable")?;
    let invoke = need(
        &retain,
        &[
            "mov rcx,r14",
            "mov rdx,rdi",
            "mov r8,r15",
            "$call",
            "nop",
            "cmp qword ptr [rbp-58h],0",
        ],
        "native retention invoker",
    )?;
    need(
        &retain,
        &["mov [rbp-18h],rdx"],
        "borrowed captures preservation",
    )?;
    need(
        &retain,
        &[
            "lea r8,[rbp-18h]",
            "mov [rbp-10h],r8",
            "lea rdi,[rbp-8]",
            "mov [rbp-8],rdx",
            "mov [rbp],rcx",
            "mov [rbp+8],rax",
        ],
        "borrowed captures indirection chain",
    )?;
    need(&retain, &["lea r15,[rbp-10h]"], "invoker context address")?;
    let wrapper = body(
        scan,
        retain[invoke + 3]
            .target
            .ok_or("focus event invoker target")?,
        4096,
    )
    .ok_or("focus event invoker body")?;
    need(&wrapper, &["mov r14,[r8]"], "invoker capture indirection")?;
    need(
        &wrapper,
        &[
            "mov r9,[r14]",
            "mov rcx,[rax+8]",
            "mov rax,[rax+10h]",
            "mov rdx,[r9]",
            "mov r8,[r9+8]",
            "mov r9,[r9+10h]",
            "mov rax,[rax+20h]",
            "$indirect",
            "test al,al",
            "$branch",
        ],
        "callback event/Window/App retention ABI",
    )?;
    let registry =
        field(&code[captures].text, "mov rax,[rsi+").ok_or("focus event registry displacement")?;
    if registry == focus.current_key {
        return Err("focus event registry/key alias refused".into());
    }
    Ok(Metadata {
        call_site: call.addr,
        retain_target,
        previous_record: 0,
        current_record: 0x48,
        record_bytes: 0x48,
        entry_bytes: 8,
        storage_tag: 0x40,
        heap_data: 0,
        heap_length: 8,
        inline_capacity: 8,
        current_frame_key: 0xcb8,
        current_frame_gate: 0xcc0,
        focus,
        focus_tree,
        map_witness,
        capture_witness: code[captures + 6].addr + code[captures + 6].len - 1,
    })
}

/// Official completed-frame producer. The caller supplies the independently
/// discovered draw/tree and Window focus graph; no address is used as a fallback.
fn prove_official_retention(scan: &ReferenceScan<'_, '_>, target: usize) -> Result<(), String> {
    let retain = body(scan, target, 4096).ok_or("focus event official retention body")?;
    need(
        &retain,
        &["mov [rbp-8],rdx"],
        "official retention borrowed capture save",
    )?;
    need(
        &retain,
        &["lea rax,[rbp-8]", "mov [rbp-40h],rax", "lea rdi,[rbp-38h]"],
        "official retention capture indirection",
    )?;
    need(
        &retain,
        &["lea r15,[rbp-40h]"],
        "official retention invoker capture",
    )?;
    let invoke = need(
        &retain,
        &[
            "mov rcx,r14",
            "mov rdx,rdi",
            "mov r8,r15",
            "$call",
            "nop",
            "cmp qword ptr [rbp-58h],0",
            "$je",
        ],
        "official synchronous retention invocation",
    )?;
    let wrapper = body(
        scan,
        retain[invoke + 3]
            .target
            .ok_or("focus event official invoker target")?,
        4096,
    )
    .ok_or("focus event official invoker body")?;
    need(
        &wrapper,
        &["mov r15,[r8]"],
        "official invoker capture indirection",
    )?;
    let callback = need(
        &wrapper,
        &[
            "mov r9,[r15]",
            "mov rcx,[rax+8]",
            "mov rax,[rax+10h]",
            "mov rdx,[r9]",
            "mov r8,[r9+8]",
            "mov r9,[r9+10h]",
            "mov rax,[rax+20h]",
            "$indirect",
            "test al,al",
            "$je",
        ],
        "official callback event Window App retention ABI",
    )?;
    let deleted = need(
        &wrapper,
        &["mov rax,[rdi]", "dec qword ptr [rax]"],
        "official removed callback ownership",
    )?;
    if wrapper[callback + 9].target != Some(wrapper[deleted].addr) {
        return Err("focus event official false callback removal changed".into());
    }
    // Removed callback ownership is consumed by the native iterator result; the
    // event and its capture array remain borrowed and are never deallocated here.
    need(
        &retain,
        &[
            "mov rax,[rbp+18h]",
            "mov [rbp+28h],rax",
            "mov rax,[rax]",
            "test rax,rax",
            "$je",
            "mov rcx,[rbp+50h]",
            "$indirect",
            "nop",
            "mov rcx,[rbp+50h]",
            "mov rax,[rbp+28h]",
            "mov rdx,[rax+8]",
            "test rdx,rdx",
            "$je",
            "mov r8,[rax+10h]",
            "$call",
        ],
        "official removed callback paired destructor allocation",
    )?;
    Ok(())
}

fn prove_official_event_drop(
    scan: &ReferenceScan<'_, '_>,
    code: &[Line],
    captures: usize,
) -> Result<(), String> {
    let previous = need(
        code,
        &[
            "mov rax,[rbp+3A0h]",
            "cmp rax,9",
            "$jb",
            "movdqa xmm0,[rbp+360h]",
            "mov [rbp+260h],rax",
            "movdqu [rbp+268h],xmm0",
            "lea rcx,[rbp+260h]",
            "mov edx,4",
            "mov r8d,8",
            "$call",
            "nop",
        ],
        "official previous path paired drop",
    )?;
    let current = need(
        code,
        &[
            "mov rax,[rbp+3E8h]",
            "cmp rax,9",
            "mov r13d,[rbp+420h]",
            "mov ebx,[rbp+448h]",
            "$jb",
            "movdqu xmm0,[rbp+3A8h]",
            "mov [rbp+280h],rax",
            "movdqu [rbp+288h],xmm0",
            "mov [rbp+454h],r13b",
            "mov [rbp+453h],bl",
            "mov byte ptr [rbp+452h],1",
            "lea rcx,[rbp+280h]",
            "mov edx,4",
            "mov r8d,8",
            "$call",
            "nop",
        ],
        "official current path paired drop",
    )?;
    let drop = code[previous + 9]
        .target
        .ok_or("focus event official path deallocator")?;
    if !(captures + 11 < previous && previous + 11 == current)
        || code[previous + 2].target != Some(code[current].addr)
        || code[current + 14].target != Some(drop)
        || code[current + 4].target != code.get(current + 16).map(|line| line.addr)
    {
        return Err("focus event official paired path drop order changed".into());
    }
    let deallocate = body(scan, drop, 256).ok_or("focus event official path deallocation body")?;
    need(
        &deallocate,
        &[
            "mov r9,[rcx]",
            "test r9,r9",
            "$je",
            "imul r9,r8",
            "mov rcx,[rcx+8]",
            "mov [rsp],rdx",
            "lea rax,[rsp+8]",
            "$branch",
        ],
        "official owned capacity pointer allocation",
    )?;
    need(
        &deallocate,
        &[
            "mov [rax],r9",
            "mov rdx,[rsp]",
            "test rdx,rdx",
            "$je",
            "mov r8,[rsp+8]",
            "add rsp,10h",
            "$branch",
        ],
        "official size alignment deallocation forwarding",
    )?;
    Ok(())
}

fn locate_official(
    scan: &ReferenceScan<'_, '_>,
    draw: DrawFrame,
    focus: FocusState,
    code: &[Line],
) -> Result<Metadata, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64
        || focus.current_key == 0
        || Some(focus.generation) != focus.current_key.checked_add(8)
    {
        return Err("focus event independent official focus ABI unavailable".into());
    }
    need(
        code,
        &["mov rdi,rdx", "mov rsi,rcx"],
        "official original Window/App",
    )?;
    need(code, &["mov [rbp+418h],rdi"], "official original App save")?;
    need(
        code,
        &["mov [rbp+440h],rsi"],
        "official original Window save",
    )?;
    let tree = need(
        code,
        &["mov rcx,r14", "mov rdx,[rbp+418h]", "$call"],
        "official independent tree pass",
    )?;
    if code[tree + 2].target != Some(draw.tree_pass) {
        return Err("focus event official tree pass alias changed".into());
    }
    let old = need(
        code,
        &[
            "mov r8d,[rsi+D98h]",
            "test r8d,r8d",
            "$je",
            "mov r9d,[rsi+D9Ch]",
            "lea rdx,[rsi+A08h]",
            "mov byte ptr [rbp+457h],1",
            "lea rcx,[rbp+1F0h]",
            "$call",
        ],
        "official previous path",
    )?;
    let constructor = code[old + 7]
        .target
        .ok_or("focus event official path constructor")?;
    let path = body(scan, constructor, 4096).ok_or("focus event official path body")?;
    prove_path_profile(&path, true)?;
    let completed_tree = field(&code[old + 4].text, "lea rdx,[rsi+")
        .ok_or("focus event official completed tree displacement")?;
    let current_frame_key = field(&code[old].text, "mov r8d,[rsi+")
        .ok_or("focus event official frame key displacement")?;
    if field(&code[old + 3].text, "mov r9d,[rsi+") != current_frame_key.checked_add(4) {
        return Err("focus event official frame key halves changed".into());
    }
    let old_empty = need(
        code,
        &["mov qword ptr [rbp+230h],0"],
        "official previous empty path",
    )?;
    if code[old + 2].target != Some(code[old_empty].addr) {
        return Err("focus event official previous absence branch changed".into());
    }
    let gate = need(
        code,
        &[
            "mov r12,[rbp+440h]",
            "movzx eax,byte ptr [r12+DF0h]",
            "mov [rbp+420h],al",
        ],
        "official previous frame gate",
    )?;
    let current_frame_gate = field(&code[gate + 1].text, "movzx eax,byte ptr [r12+")
        .ok_or("focus event official frame gate displacement")?;
    let first = need(
        code,
        &["lea rax,[rcx+10h]", "mov [rbp+1A8h],rax"],
        "official first frame address",
    )?;
    let second = need(
        code,
        &["mov r12,[rbp+440h]", "lea r15,[r12+DF8h]"],
        "official second frame address",
    )?;
    let swap = need(
        code,
        &["mov r8d,1BDh", "mov rcx,[rbp+1A8h]", "mov rdx,r15", "$call"],
        "official frame swap",
    )?;
    if !(second < first && first < old && old < gate && gate < swap) {
        return Err("focus event official frame producer order changed".into());
    }
    if code[second + 2..swap].iter().any(|line| {
        line.text
            .split_once(',')
            .is_some_and(|(dst, _)| dst.ends_with(" r15") || dst.ends_with(" r15d"))
    }) || code[first + 2..swap]
        .iter()
        .any(|line| line.text.starts_with("mov [rbp+1A8h],"))
    {
        return Err("focus event official frame pointer lifetime changed".into());
    }
    // Both frame pointers and qword extent agree. Only this first-frame key/gate
    // can feed the post-swap path; the second frame is the native build target.
    let second_frame = field(&code[second + 1].text, "lea r15,[r12+")
        .ok_or("focus event official second frame displacement")?;
    let swap_words = usize::from_str_radix(
        code[swap]
            .text
            .strip_prefix("mov r8d,")
            .and_then(|s| s.strip_suffix('h'))
            .ok_or("focus event official swap extent")?,
        16,
    )
    .map_err(|_| "focus event official swap extent")?;
    if swap_words.checked_mul(8).and_then(|n| n.checked_add(0x10)) != Some(second_frame)
        || current_frame_gate.checked_add(8) != Some(second_frame)
        || current_frame_key
            .checked_add(8)
            .is_none_or(|end| end > current_frame_gate)
    {
        return Err("focus event official frame spans disagree".into());
    }
    let swap_target = code[swap + 3]
        .target
        .ok_or("focus event official swap target")?;
    let leaf = x86::disasm(
        scan.read(swap_target, 29)
            .ok_or("focus event official swap bytes")?,
        swap_target,
        usize::MAX,
    );
    let sw = need(
        &leaf,
        &[
            "xor eax,eax",
            "cmp r8,rax",
            "$je",
            "mov r9,[rcx+rax*8]",
            "mov r10,[rdx+rax*8]",
            "mov [rcx+rax*8],r10",
            "mov [rdx+rax*8],r9",
            "inc rax",
            "$branch",
            "ret",
        ],
        "official reachable qword swap",
    )?;
    if sw != 0
        || !leaf[8].text.starts_with("jmp ")
        || leaf[2].target != Some(leaf[9].addr)
        || leaf[8].target != Some(leaf[1].addr)
        || leaf[9].addr + leaf[9].len != swap_target + 29
    {
        return Err("focus event official swap control flow changed".into());
    }
    let next_gate = need(
        code,
        &[
            "mov rax,[r12+3880h]",
            "movzx eax,byte ptr [rax+10h]",
            "mov [r12+1BD8h],al",
        ],
        "official next frame gate publication",
    )?;
    if field(
        code[next_gate + 2].text.strip_suffix(",al").unwrap_or(""),
        "mov [r12+",
    ) != second_frame
        .checked_sub(0x10)
        .and_then(|n| n.checked_add(current_frame_gate))
    {
        return Err("focus event official next frame gate identity changed".into());
    }
    let new = need(
        code,
        &[
            "mov r8d,[r12+D98h]",
            "test r8d,r8d",
            "$je",
            "mov r9d,[r12+D9Ch]",
            "mov byte ptr [rbp+456h],1",
            "mov byte ptr [rbp+455h],1",
            "lea rcx,[rbp+B0h]",
            "mov rdx,rsi",
            "$call",
        ],
        "official current path",
    )?;
    need(
        code,
        &["lea rsi,[r12+A08h]"],
        "official current completed tree",
    )?;
    let new_empty = need(
        code,
        &[
            "mov qword ptr [rbp+F0h],0",
            "xor r9d,r9d",
            "mov rax,[rbp+230h]",
            "cmp rax,9",
            "$branch",
            "$branch",
        ],
        "official current empty path",
    )?;
    if !(swap < new)
        || code[new + 8].target != Some(constructor)
        || code[new + 2].target != Some(code[new_empty].addr)
    {
        return Err("focus event official current identity or absence changed".into());
    }
    let previous_heap = need(
        code,
        &["mov rdi,[rbp+1F0h]", "mov rax,[rbp+1F8h]"],
        "official previous path heap source",
    )?;
    let after_heap = previous_heap + 2;
    if !code[new_empty + 4].text.starts_with("jae ")
        || code[new_empty + 4].target != Some(code[previous_heap].addr)
        || !code[new_empty + 5].text.starts_with("jmp ")
        || code[new_empty + 5].target != Some(code[after_heap].addr)
    {
        return Err(
            "focus event official empty current path rejoins comparison incorrectly".into(),
        );
    }
    // The preexisting nonvolatile registers are the inline paths, not arbitrary
    // pointers left by a prior phase. Native calls preserve both under Win64.
    for (register, instruction, until) in [
        ("rdi", "lea rdi,[rbp+1F0h]", previous_heap),
        ("rbx", "lea rbx,[rbp+B0h]", new),
    ] {
        let init = code[..old]
            .iter()
            .rposition(|line| line.text == instruction)
            .ok_or("focus event official inline path address unavailable")?;
        if code[init + 1..until].iter().any(|line| {
            line.text.split_once(',').is_some_and(|(dst, _)| {
                dst.ends_with(&format!(" {register}"))
                    || dst.ends_with(if register == "rdi" { " edi" } else { " ebx" })
            })
        }) {
            return Err("focus event official inline path identity changed".into());
        }
    }
    let vectors = need(
        code,
        &[
            "mov rcx,[rbp+B0h]",
            "mov r9,[rbp+F0h]",
            "mov rax,[rbp+230h]",
            "cmp rax,9",
            "$jb",
            "mov rdi,[rbp+1F0h]",
            "mov rax,[rbp+1F8h]",
            "movzx r13d,byte ptr [r12+DF0h]",
            &format!("mov esi,[r12+{:X}h]", focus.current_key),
            &format!("mov r14d,[r12+{:X}h]", focus.current_key + 4),
            "cmp r9,9",
            "mov rdx,[rbp+B8h]",
            "mov [rbp+428h],rcx",
            "cmovae rbx,rcx",
            "mov rcx,r9",
            "mov [rbp+408h],rdx",
            "cmovae rcx,rdx",
            "cmp rax,rcx",
        ],
        "official previous current inline and heap path identities",
    )?;
    if code[vectors + 4].target != Some(code[after_heap].addr) {
        return Err("focus event official previous inline path branch changed".into());
    }
    need(
        code,
        &[
            "movzx r13d,byte ptr [r12+DF0h]",
            &format!("mov esi,[r12+{:X}h]", focus.current_key),
            &format!("mov r14d,[r12+{:X}h]", focus.current_key + 4),
        ],
        "official actual Window focus comparison",
    )?;
    let compare = need(
        code,
        &[
            "movq xmm0,[rdi+rdx*8]",
            "movq xmm1,[rbx+rdx*8]",
            "pcmpeqd xmm1,xmm0",
            "pshufd xmm0,xmm1,50h",
            "movmskpd r8d,xmm0",
            "cmp r8d,3",
            "$jne",
            "inc rdx",
            "cmp rax,rdx",
            "$jne",
        ],
        "official two-word path comparison",
    )?;
    if code[compare + 9].target != Some(code[compare].addr) {
        return Err("focus event official path comparison loop changed".into());
    }
    need(
        code,
        &["cmp [rbp+420h],r13b", "$jne"],
        "official frame gating change",
    )?;
    // These complete copies link each constructor output to its own event record;
    // suppression initializes only the length/tag, leaving inactive bytes alone.
    let old_gate = need(
        code,
        &[
            "mov dl,1",
            "cmp byte ptr [rbp+420h],0",
            "$je",
            "movupd xmm0,[rbp+1F0h]",
            "movdqu xmm1,[rbp+200h]",
            "movdqu xmm2,[rbp+210h]",
            "movdqu xmm3,[rbp+220h]",
            "movdqa [rbp+190h],xmm3",
            "movdqa [rbp+180h],xmm2",
            "movdqa [rbp+170h],xmm1",
            "movapd [rbp+160h],xmm0",
            "mov rax,[rbp+230h]",
            "mov dword ptr [rbp+420h],0",
        ],
        "official previous gate copy",
    )?;
    let current_gate = need(
        code,
        &["test r13b,r13b", "$jne", "xor ecx,ecx", "$branch"],
        "official current gate branch",
    )?;
    let old_suppressed = need(
        code,
        &[
            "xor eax,eax",
            "mov cl,1",
            "mov [rbp+420h],ecx",
            "test r13b,r13b",
            "$je",
        ],
        "official previous suppression",
    )?;
    let current_copy = need(
        code,
        &[
            "movupd xmm0,[rbp+B0h]",
            "movdqu xmm1,[rbp+C0h]",
            "movdqu xmm2,[rbp+D0h]",
            "movdqu xmm3,[rbp+E0h]",
            "movdqa [rbp+2B0h],xmm3",
            "movdqa [rbp+2A0h],xmm2",
            "movdqa [rbp+290h],xmm1",
            "movapd [rbp+280h],xmm0",
            "xor edx,edx",
            "mov rcx,r9",
        ],
        "official current gate copy",
    )?;
    let publication = need(
        code,
        &[
            "movaps xmm0,[rbp+160h]",
            "movaps xmm1,[rbp+170h]",
            "movaps xmm2,[rbp+180h]",
            "movaps xmm3,[rbp+190h]",
            "movaps [rbp+390h],xmm3",
            "movaps [rbp+380h],xmm2",
            "movaps [rbp+370h],xmm1",
            "movaps [rbp+360h],xmm0",
            "mov [rbp+3A0h],rax",
            "movdqa xmm0,[rbp+280h]",
            "movdqa xmm1,[rbp+290h]",
            "movdqa xmm2,[rbp+2A0h]",
            "movdqa xmm3,[rbp+2B0h]",
            "movdqu [rbp+3A8h],xmm0",
            "movdqu [rbp+3B8h],xmm1",
            "movdqu [rbp+3C8h],xmm2",
            "movdqu [rbp+3D8h],xmm3",
            "mov [rbp+3E8h],rcx",
        ],
        "official two-record event publication",
    )?;
    if code[old_gate + 2].target != Some(code[old_suppressed].addr)
        || old_gate + 13 != current_gate
        || code[current_gate + 1].target != Some(code[current_copy].addr)
        || !code[current_gate + 3].text.starts_with("jmp ")
        || code[current_gate + 3].target != Some(code[publication].addr)
        || code[old_suppressed + 4].target != Some(code[current_gate + 2].addr)
        || current_copy + 10 != publication
    {
        return Err("focus event official gate branch dataflow changed".into());
    }
    let captures = need(
        code,
        &[
            "mov rax,[r12+3858h]",
            "inc qword ptr [rax]",
            "$je",
            "mov [rbp+448h],edx",
            "mov [rbp+260h],rax",
            "mov [rbp+280h],r15",
            "mov [rbp+288h],r12",
            "mov rax,[rbp+418h]",
            "mov [rbp+290h],rax",
            "lea rcx,[rbp+260h]",
            "lea rdx,[rbp+280h]",
            "$call",
            "nop",
            "mov rax,[rbp+260h]",
            "dec qword ptr [rax]",
        ],
        "official borrowed event Window App captures",
    )?;
    let event_ptr = need(
        code,
        &["lea r15,[rbp+360h]"],
        "official exact event address",
    )?;
    if publication + 18 != captures
        || event_ptr >= publication
        || code[event_ptr + 1..captures].iter().any(|line| {
            line.text
                .split_once(',')
                .is_some_and(|(dst, _)| dst.ends_with(" r15") || dst.ends_with(" r15d"))
        })
    {
        return Err("focus event official event pointer lifetime changed".into());
    }
    let call = &code[captures + 11];
    let retain_target = call.target.ok_or("focus event official retain target")?;
    if call.len != 5 || scan.read(call.addr, 1) != Some(&[0xe8]) {
        return Err("focus event official direct retain encoding changed".into());
    }
    prove_official_retention(scan, retain_target)?;
    prove_official_event_drop(scan, code, captures)?;
    let (focus_tree, map_witness) = prove_focus_map_profile(scan, &path, completed_tree, true)?;
    Ok(Metadata {
        call_site: call.addr,
        retain_target,
        previous_record: 0,
        current_record: 0x48,
        record_bytes: 0x48,
        entry_bytes: 8,
        storage_tag: 0x40,
        heap_data: 0,
        heap_length: 8,
        inline_capacity: 8,
        current_frame_key,
        current_frame_gate,
        focus,
        focus_tree,
        map_witness,
        capture_witness: code[captures + 8].addr + code[captures + 8].len - 1,
    })
}
