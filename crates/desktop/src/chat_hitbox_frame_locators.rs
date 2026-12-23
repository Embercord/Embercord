//! Immutable completed-frame/hover facts only. No hooks, receipts or input authority.
use crate::{
    composer_lifecycle_locators::DrawFrame, input_dispatch_locators, reference_scan::ReferenceScan,
};
use phoenix_hook::{
    pattern::Pattern,
    x86::{self, Line},
};
use phoenix_sigs::desktop::Dismiss;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug)]
pub struct Metadata {
    pub draw_sequence: usize,
    pub rendered_hitbox_capacity: usize,
    pub rendered_hitbox_base: usize,
    pub rendered_hitbox_length: usize,
    pub hitbox_stride: usize,
    pub hover_record: usize,
    /// These three offsets are relative to hover_record.
    pub hover_storage_tag: usize,
    pub hover_heap_data: usize,
    pub hover_heap_length: usize,
    pub hover_inline_capacity: usize,
    /// Eligible prefix length offset relative to hover_record, not the Window base.
    pub hover_prefix: usize,
    pub override_state: usize,
    pub override_id: usize,
    pub suppression: usize,
    pub hit_test: usize,
    pub membership: usize,
    pub publisher: usize,
    pub frame_swap: usize,
    pub frame_bytes: usize,
    /// Actual first displacement byte of the sequence increment, for immutable refusal.
    pub sequence_witness: usize,
}

fn normalize(text: &str) -> String {
    let mut result = text.to_owned();
    for digit in ['A', 'B', 'C', 'D', 'E', 'F'] {
        result = result.replace(&format!("+0{digit}"), &format!("+{digit}"));
    }
    result
}
fn decode(scan: &ReferenceScan<'_, '_>, at: usize, bytes: usize) -> Option<Vec<Line>> {
    let mut code = x86::disasm(scan.read(at, bytes)?, at, usize::MAX);
    for line in &mut code {
        line.text = normalize(&line.text);
    }
    Some(code)
}
fn body(scan: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (start, end) = scan.function_bounds(at)?;
    (start == at && end.checked_sub(start)? <= limit).then_some(())?;
    decode(scan, at, end - start)
}
fn matches(line: &Line, expected: &str) -> bool {
    match expected {
        "$call" => line.text.starts_with("call ") && line.target.is_some(),
        "$branch" => line.text.starts_with('j') && line.target.is_some(),
        "$je" => line.text.starts_with("je ") && line.target.is_some(),
        "$jne" => line.text.starts_with("jne ") && line.target.is_some(),
        "$jb" => line.text.starts_with("jb ") && line.target.is_some(),
        "$jmp" => line.text.starts_with("jmp ") && line.target.is_some(),
        _ => line.text == expected,
    }
}
fn need(code: &[Line], expected: &[&str], stage: &str) -> Result<usize, String> {
    let mut found = code
        .windows(expected.len())
        .enumerate()
        .filter_map(|(i, w)| {
            w.iter()
                .zip(expected)
                .all(|(l, s)| matches(l, s))
                .then_some(i)
        });
    let first = found
        .next()
        .ok_or_else(|| format!("hitbox frame {stage} unavailable"))?;
    if found.next().is_some() {
        return Err(format!("hitbox frame {stage} ambiguous"));
    }
    Ok(first)
}
fn target(code: &[Line], from: usize, to: usize) -> Result<(), String> {
    if code[from].target != Some(code[to].addr) {
        return Err("hitbox frame branch join changed".into());
    }
    Ok(())
}
fn writes(line: &Line, register: &str) -> bool {
    line.text.split_once(',').is_some_and(|(dst, _)| {
        dst.ends_with(&format!(" {register}")) || dst.ends_with(&format!(" {register}d"))
    })
}

// Calls retain their ordinary fallthrough edge; failure/unwind exits are not normal returns.
// Reject unknown/indirect branches and require tree -> swap -> increment exactly once on every
// decoded path that reaches a normal ret. This is caller CFG proof, not a callee writer theorem.
fn normal_return_order(
    code: &[Line],
    tree: usize,
    swap: usize,
    increment: usize,
) -> Result<(), String> {
    let indices: BTreeMap<_, _> = code.iter().enumerate().map(|(i, l)| (l.addr, i)).collect();
    let mut pending = vec![(0, 0u8)];
    let mut visited = BTreeSet::new();
    let mut returned = false;
    while let Some((i, mut stage)) = pending.pop() {
        if !visited.insert((i, stage)) {
            continue;
        }
        if visited.len() > 20000 {
            return Err("hitbox frame draw CFG bound exceeded".into());
        }
        let line = code.get(i).ok_or("hitbox frame draw falls outside body")?;
        for (marker, before) in [(tree, 0), (swap, 1), (increment, 2)] {
            if i == marker {
                if stage != before {
                    return Err("hitbox frame draw commit order changed".into());
                }
                stage += 1;
            }
        }
        if line.text == "ret" {
            if stage != 3 {
                return Err("hitbox frame normal return bypasses commit".into());
            }
            returned = true;
            continue;
        }
        if line.text == "ud2" || line.text == "int3" {
            continue;
        }
        if line.text.starts_with('j') {
            let to = line
                .target
                .and_then(|at| indices.get(&at).copied())
                .ok_or("hitbox frame unknown draw branch")?;
            pending.push((to, stage));
            if line.text.starts_with("jmp ") {
                continue;
            }
        }
        pending.push((i + 1, stage));
    }
    returned
        .then_some(())
        .ok_or_else(|| "hitbox frame normal return unavailable".into())
}

fn prove_membership(code: &[Line]) -> Result<(), String> {
    let at = need(
        code,
        &[
            "push rsi",
            "sub rsp,30h",
            "mov rcx,[rcx]",
            "cmp dword ptr [rdx+19A0h],1",
            "$jne",
            "mov al,1",
            "cmp [rdx+19A8h],rcx",
            "$je",
            "mov r8,[rdx+3868h]",
            "mov rax,[rdx+3870h]",
            "cmp r8,9",
            "$jb",
            "mov r9,[rdx+3828h]",
            "mov r8,[rdx+3830h]",
            "test rax,rax",
            "$jne",
            "$jmp",
            "lea r9,[rdx+3828h]",
            "test rax,rax",
            "$je",
            "shl r8,3",
            "xor r10d,r10d",
            "nop [rax+rax]",
            "cmp r8,r10",
            "$je",
            "cmp rcx,[r9+r10]",
            "$je",
            "add r10,8",
            "dec rax",
            "$jne",
            "xor eax,eax",
            "add rsp,30h",
            "pop rsi",
            "ret",
            "mov byte ptr [rsp+24h],4",
            "lea rax,[rsp+24h]",
            "mov rcx,rdx",
            "mov rsi,rdx",
            "mov rdx,rax",
            "$call",
            "cmp byte ptr [rsi+38F6h],1",
            "setne al",
            "add rsp,30h",
            "pop rsi",
            "ret",
        ],
        "membership/override/suppression",
    )?;
    if at != 0 || code.len() != 45 {
        return Err("hitbox frame membership extent changed".into());
    }
    for (from, to) in [
        (4, 8),
        (7, 31),
        (11, 17),
        (15, 20),
        (16, 30),
        (19, 30),
        (24, 30),
        (26, 34),
        (29, 23),
    ] {
        target(code, from, to)?;
    }
    Ok(())
}

fn prove_hit_test(code: &[Line]) -> Result<(), String> {
    need(code, &["mov rdi,rdx"], "hit-test frame borrow")?;
    need(
        code,
        &[
            "mov rax,[rdx+A60h]",
            "mov rdx,0F1357AEA2E62A9C5h",
            "test rax,rax",
            "$je",
            "movdqa xmm6,xmm2",
            "mov [rbp+28h],rcx",
            "mov r14,[rdi+A58h]",
        ],
        "rendered hitbox Vec",
    )?;
    need(
        code,
        &["lea rbx,[rax+rax*2]", "shl rbx,4", "add rbx,r14"],
        "hitbox end stride",
    )?;
    need(
        code,
        &["mov r13,rbx", "add rbx,0FFFFFFFFFFFFFFD0h", "mov r12,rbx"],
        "reverse hitbox stride",
    )?;
    need(
        code,
        &[
            "mov rsi,[rbx]",
            "mov rax,[rbp+8]",
            "cmp rax,8",
            "$branch",
            "mov rcx,[rbp-30h]",
            "cmp rcx,rax",
            "$je",
            "mov rax,[rbp-38h]",
            "mov [rax+rcx*8],rsi",
            "inc rcx",
            "mov [rbp-30h],rcx",
        ],
        "actual ID heap append",
    )?;
    need(
        code,
        &["mov [rcx+rax*8],rsi", "inc qword ptr [rdx]"],
        "actual ID inline append",
    )?;
    let behavior = need(
        code,
        &[
            "movzx esi,byte ptr [r13-8]",
            "add rcx,rsi",
            "imul rcx,rdx",
            "mov [rbp+40h],rcx",
            "mov rcx,[rbp-40h]",
            "mov rdx,r12",
            "lea r8,[rbp+40h]",
            "$call",
            "nop",
            "mov rax,[rbp+30h]",
            "xor al,1",
            "cmp sil,2",
            "sete cl",
            "test cl,al",
            "$jne",
            "cmp sil,1",
            "$jne",
            "$jmp",
            "mov rax,[rbp+8]",
            "cmp rax,9",
            "$jb",
            "mov rax,[rbp-30h]",
            "mov [rbp+10h],rax",
            "mov al,1",
            "mov [rbp+30h],rax",
            "$jmp",
        ],
        "eligible prefix boundary",
    )?;
    target(code, behavior + 14, behavior + 18)?;
    target(code, behavior + 20, behavior + 22)?;
    let final_prefix = need(
        code,
        &[
            "test byte ptr [rbp+30h],1",
            "mov rcx,[rbp+28h]",
            "mov rdx,0F1357AEA2E62A9C5h",
            "$je",
            "mov rax,[rbp+10h]",
            "$jmp",
            "cmp byte ptr [rbp+30h],1",
            "mov rcx,[rbp+28h]",
            "mov rdx,0F1357AEA2E62A9C5h",
            "$je",
            "mov rax,[rbp+8]",
            "cmp rax,9",
            "$jb",
            "mov rax,[rbp-30h]",
            "mov [rbp+10h],rax",
            "add rax,[rbp+40h]",
            "imul rax,rdx",
            "rol rax,1Ah",
            "mov [rbp+18h],rax",
            "mov [rcx+50h],rax",
            "mov rax,[rbp+8]",
            "mov [rcx+40h],rax",
            "mov rax,[rbp+10h]",
            "mov [rcx+48h],rax",
            "movups xmm0,[rbp-38h]",
            "movups xmm1,[rbp-28h]",
            "movups xmm2,[rbp-18h]",
            "movups xmm3,[rbp-8]",
            "movups [rcx+30h],xmm3",
            "movups [rcx+20h],xmm2",
            "movups [rcx+10h],xmm1",
            "movups [rcx],xmm0",
        ],
        "hover record return",
    )?;
    for (from, to) in [(3, 10), (5, 15), (9, 4), (12, 14)] {
        target(code, final_prefix + from, final_prefix + to)?;
    }
    target(code, behavior + 17, final_prefix + 6)?;
    Ok(())
}

/// Independently supplied draw, dispatcher and native membership metadata must all agree.
/// Constants describe only a fully checked supported instruction/layout family; no native
/// address is accepted without discovery, and this metadata publishes no runtime eligibility.
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    draw: DrawFrame,
    dispatcher: input_dispatch_locators::Metadata,
    dismiss: Dismiss,
) -> Result<Metadata, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64 {
        return Err("hitbox frame requires Win64".into());
    }
    let code = body(scan, draw.draw, 16 * 1024).ok_or("hitbox frame draw body unavailable")?;
    need(&code, &["mov rdi,rdx", "mov rsi,rcx"], "draw Window/App")?;
    need(&code, &["mov [rbp+390h],rsi"], "saved draw Window")?;
    let tree = need(
        &code,
        &["mov rcx,r14", "mov rdx,r15", "$call"],
        "independent tree pass",
    )? + 2;
    if code[tree].target != Some(draw.tree_pass) {
        return Err("hitbox frame tree alias changed".into());
    }
    let first_frame = need(
        &code,
        &["mov rcx,[rbp+390h]", "lea r14,[rcx+10h]"],
        "rendered frame address",
    )? + 1;
    need(
        &code,
        &[
            "mov rax,[rbp+390h]",
            "movd xmm2,[rax+3148h]",
            "movd xmm3,[rax+314Ch]",
            "movd xmm0,[rax+38D8h]",
            "lea rcx,[rax+2CB8h]",
            "lea rdx,[rax+CC8h]",
            "mov byte ptr [rbp+3A7h],1",
            "movd [rsp+20h],xmm0",
            "mov [rbp+1A0h],rcx",
            "mov [rbp+2A8h],rdx",
        ],
        "pending frame address",
    )?;
    let swap = need(
        &code,
        &["mov r8d,197h", "mov rcx,r14", "mov rdx,[rbp+2A8h]", "$call"],
        "frame exchange",
    )? + 3;
    if first_frame >= swap || code[first_frame + 1..swap].iter().any(|l| writes(l, "r14")) {
        return Err("hitbox frame rendered address changed".into());
    }
    let frame_swap = code[swap].target.ok_or("hitbox frame swap target")?;
    // No unwind entry: exactly the already proved reachable leaf, through its first ret.
    let leaf = decode(scan, frame_swap, 29).ok_or("hitbox frame swap leaf unavailable")?;
    let leaf_at = need(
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
            "$jmp",
            "ret",
        ],
        "reachable qword exchange",
    )?;
    if leaf_at != 0 || leaf.len() != 10 {
        return Err("hitbox frame swap leaf extent".into());
    }
    target(&leaf, 2, 9)?;
    target(&leaf, 8, 1)?;
    let increment = need(
        &code,
        &[
            "mov r10,[rbp+390h]",
            "inc qword ptr [r10+2CD8h]",
            "mov rcx,[r10+2CB8h]",
            "mov rax,[r10+2CD0h]",
            "cmp rax,3E8h",
        ],
        "completed sequence increment",
    )? + 1;
    let internal_mouse = code
        .iter()
        .enumerate()
        .filter(|(_, l)| l.text.starts_with("call ") && l.target == Some(dispatcher.entry))
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    if internal_mouse.len() != 1 || !(swap < internal_mouse[0] && internal_mouse[0] < increment) {
        return Err("hitbox frame draw-internal mouse ordering changed".into());
    }
    let exit = need(
        &code,
        &[
            "mov rax,[rbp+378h]",
            "mov rsi,[rax+4B0h]",
            "add rsi,10h",
            "cmp [rbp+2C0h],rsi",
            "$jne",
            "mov byte ptr [rbp+2C8h],1",
        ],
        "arena exit boundary",
    )?;
    let returned = need(
        &code,
        &[
            "mov rax,rsi",
            "movaps xmm6,[rbp+3B0h]",
            "movaps xmm7,[rbp+3C0h]",
            "add rsp,458h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r12",
            "pop r13",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ],
        "normal draw return",
    )?;
    if !(increment < exit && exit < returned) {
        return Err("hitbox frame completion boundary changed".into());
    }
    normal_return_order(&code, tree, swap, increment)?;

    // Discovery anchor is a supported allocation/return instruction family, not an RVA.
    let candidates = scan
        .scan(Pattern::new(
            "4C 8B BF ?? ?? ?? ?? 49 8D 47 01 48 89 87 ?? ?? ?? ?? 4C 89 3E",
        ))
        .into_iter()
        .filter_map(|at| scan.function_bounds(at).map(|(a, _)| a))
        .collect::<BTreeSet<_>>();
    if candidates.len() != 1 {
        return Err("hitbox frame publisher discovery ambiguous".into());
    }
    let publisher = *candidates.first().unwrap();
    let publication = body(scan, publisher, 0x300).ok_or("hitbox frame publisher body")?;
    need(
        &publication,
        &[
            "mov r15,[rdi+37C8h]",
            "lea rax,[r15+1]",
            "mov [rdi+37C8h],rax",
            "mov [rsi],r15",
            "movups xmm0,[r8]",
            "movups [rsi+8],xmm0",
            "movlps [rsi+18h],xmm6",
            "movss [rsi+20h],xmm8",
            "movss [rsi+24h],xmm7",
            "mov [rsi+28h],bl",
            "movups xmm9,[rsi+8]",
            "mov r14,[rdi+1728h]",
            "cmp r14,[rdi+1718h]",
            "$jne",
            "lea rcx,[rdi+1718h]",
            "$call",
            "mov rax,[rdi+1720h]",
            "lea rcx,[r14+r14*2]",
            "shl rcx,4",
            "mov [rax+rcx],r15",
            "movups [rax+rcx+8],xmm9",
            "movlps [rax+rcx+18h],xmm6",
            "movss [rax+rcx+20h],xmm8",
            "movss [rax+rcx+24h],xmm7",
            "mov [rax+rcx+28h],bl",
            "lea rax,[r14+1]",
            "mov [rdi+1728h],rax",
        ],
        "pending individual hitbox publication",
    )?;
    need(
        &publication,
        &["mov ebx,r9d", "mov rdi,rdx", "mov rsi,rcx"],
        "publisher output/Window",
    )?;
    need(
        &code,
        &["mov qword ptr [r15+1728h],0"],
        "post-swap pending hitbox reset",
    )?;

    let dispatch = body(scan, dispatcher.entry, 0x1800).ok_or("hitbox frame dispatcher body")?;
    if dispatch.last().is_none()
        || scan.function_bounds(dispatcher.entry).map(|(_, end)| end) != Some(dispatcher.end)
    {
        return Err("hitbox frame dispatcher bounds changed".into());
    }
    let empty = need(
        &dispatch,
        &[
            "mov rsi,rcx",
            "cmp byte ptr [rcx+2FB0h],0",
            "$je",
            "xorps xmm0,xmm0",
            "movups [rbp+10h],xmm0",
            "mov qword ptr [rbp+20h],0",
            "$jmp",
            "lea rdx,[rsi+10h]",
            "movss xmm2,[rsi+3820h]",
            "movss xmm3,[rsi+3824h]",
            "lea rcx,[rbp-30h]",
            "$call",
            "lea r13,[rsi+3828h]",
            "mov rax,[rsi+3868h]",
            "cmp rax,9",
            "mov [rbp-50h],r13",
            "$jb",
        ],
        "fresh rendered hit-test call",
    )?;
    target(&dispatch, empty + 2, empty + 7)?;
    target(&dispatch, empty + 6, empty + 12)?;
    let hit_test = dispatch[empty + 11]
        .target
        .ok_or("hitbox frame native hit-test target")?;
    let result = need(
        &dispatch,
        &[
            "mov rax,[rbp+20h]",
            "mov [r13+50h],rax",
            "movups xmm0,[rbp+10h]",
            "movups [r13+40h],xmm0",
            "movups xmm0,[rbp-30h]",
            "movdqu xmm1,[rbp-20h]",
            "movdqu xmm2,[rbp-10h]",
            "movups xmm3,[rbp]",
            "movups [r13+30h],xmm3",
            "movdqu [r13+20h],xmm2",
            "movdqu [r13+10h],xmm1",
            "movups [r13],xmm0",
        ],
        "native hover record publication",
    )?;
    target(&dispatch, empty + 16, result)?;
    need(
        &dispatch,
        &["nop", "lea r13,[rsi+3828h]", "mov rax,[rbp+20h]"],
        "heap-drop publication receiver",
    )?;
    let tested = body(scan, hit_test, 0x800).ok_or("hitbox frame native hit-test body")?;
    prove_hit_test(&tested)?;
    let membership = body(scan, dismiss.hitbox_is_hovered, 0x200)
        .ok_or("hitbox frame native membership body")?;
    prove_membership(&membership)?;

    // Every field below is checked in the supported instruction family above. The validated
    // exchange has 0xcc8 - 0x10 = 0xcb8 bytes, mapping pending +1718/+1720/+1728 to
    // rendered +a60/+a68/+a70; the hit-test's frame-relative +a58/+a60 agrees with +10.
    let sequence_line = &code[increment];
    if sequence_line.len != 7 || scan.read(sequence_line.addr, 3) != Some(&[0x49, 0xff, 0x82][..]) {
        return Err("hitbox frame sequence increment encoding changed".into());
    }
    Ok(Metadata {
        draw_sequence: 0x2cd8,
        rendered_hitbox_capacity: 0xa60,
        rendered_hitbox_base: 0xa68,
        rendered_hitbox_length: 0xa70,
        hitbox_stride: 48,
        hover_record: 0x3828,
        hover_storage_tag: 0x40,
        hover_heap_data: 0,
        hover_heap_length: 8,
        hover_inline_capacity: 8,
        hover_prefix: 0x48,
        override_state: 0x19a0,
        override_id: 0x19a8,
        suppression: 0x38f6,
        hit_test,
        membership: dismiss.hitbox_is_hovered,
        publisher,
        frame_swap,
        frame_bytes: 0xcb8,
        sequence_witness: sequence_line.addr + 3,
    })
}
