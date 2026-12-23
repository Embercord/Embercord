//! Offline proof of the owner-scoped official title model. No hooks or native calls.
//! The nested call is the only supported mutation boundary; native page enums stay intact.
use serde::{Deserialize, Serialize};
use crate::{reference_scan::ReferenceScan, settings_entity_locators, sidebar_official_locators};
use phoenix_hook::{
    image::Image,
    x86::{self, Abi, Line},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub props: usize,
    pub props_bytes: usize,
    pub props_arguments: usize,
    pub app_argument: usize,
    pub app_load: usize,
    pub weak_offset: usize,
    pub page_offset: usize,
    pub owner_upgrade: usize,
    pub owner_borrow: usize,
    pub descriptor: usize,
    pub model_call: usize,
    pub model: usize,
    pub model_bytes: usize,
    pub model_offset: usize,
    pub primary_offset: usize,
    pub parent_none_offset: usize,
    pub extra_none_offset: usize,
    /// Number of bytes filled with the extra field's None sentinel.
    pub extra_none_bytes: usize,
    pub none: u8,
    pub static_string_tag: u8,
    pub string_drop: usize,
    pub model_drop: usize,
    pub extra_drop: usize,
    pub props_drop: usize,
    pub render: usize,
    pub recompute: usize,
    pub recompute_invoke: usize,
    pub heading: usize,
    pub heading_text: usize,
    /// Validated input RSI still points at the retained props capture at the nested call.
    pub capture_register_prefix: [u8; 3],
}
fn fail(s: &str) -> String {
    format!("official settings title: {s}")
}
fn has(b: &[Line], s: &str) -> bool {
    b.iter().any(|l| l.text == s)
}
fn need(b: &[Line], texts: &[&str], label: &str) -> Result<(), String> {
    if texts.iter().all(|t| has(b, t)) {
        Ok(())
    } else {
        Err(fail(label))
    }
}
fn one<T>(mut v: Vec<T>, label: &str) -> Result<T, String> {
    if v.len() == 1 {
        Ok(v.remove(0))
    } else {
        Err(fail(&format!("{label}: {} candidates", v.len())))
    }
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, cap: usize) -> Result<Vec<Line>, String> {
    let (a, b) = s
        .function_bounds(at)
        .ok_or_else(|| fail("unwind bounds absent"))?;
    if a != at || b <= a || b - a > cap || !s.is_code(at) {
        return Err(fail("function extent changed"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("body unmapped"))?,
        a,
        usize::MAX,
    ))
}
fn leaf(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    bytes: usize,
    count: usize,
) -> Result<Vec<Line>, String> {
    if !s.is_code(at) {
        return Err(fail("leaf is not code"));
    }
    Ok(x86::disasm(
        s.read(at, bytes).ok_or_else(|| fail("leaf unmapped"))?,
        at,
        count,
    ))
}
fn call_after(b: &[Line], before: &[&str]) -> Result<(usize, usize), String> {
    one(
        b.windows(before.len() + 1)
            .filter_map(|w| {
                (w[..before.len()]
                    .iter()
                    .zip(before)
                    .all(|(l, t)| l.text == *t)
                    && w[before.len()].text.starts_with("call "))
                .then_some(w[before.len()].target.map(|t| (w[before.len()].addr, t)))
                .flatten()
            })
            .collect(),
        "exact call arguments",
    )
}
fn direct(b: &[Line]) -> Vec<usize> {
    b.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn source(s: &ReferenceScan<'_, '_>, b: &[Line], suffix: &str) -> Result<usize, String> {
    one(
        b.iter()
            .filter(|l| l.text.starts_with("lea "))
            .filter_map(|l| {
                let at = l.target?;
                let (p, n) = (s.read_usize(at)?, s.read_usize(at + 8)?);
                if !(64..=1024).contains(&n) {
                    return None;
                }
                let text = std::str::from_utf8(s.read(p, n)?).ok()?;
                text.replace('\\', "/").ends_with(suffix).then_some(at)
            })
            .collect(),
        "native source owner",
    )
}
fn call_bytes(s: &Image<'_>, at: usize, target: usize) -> bool {
    s.read(at, 5)
        .is_some_and(|b| b[0] == 0xe8 && x86::call_target(s, b, at) == Some((5, target)))
}

fn descriptor_owner(s: &ReferenceScan<'_, '_>, props: usize) -> Result<(usize, usize), String> {
    let descriptor = one(
        s.find_bytes(&props.to_le_bytes())
            .into_iter()
            .filter_map(|p| {
                let table = p.checked_sub(0x18)?;
                (s.read_usize(table + 8) == Some(0xb8) && s.read_usize(table + 16) == Some(8))
                    .then_some(table)
            })
            .collect(),
        "source-owned frame descriptor",
    )?;
    let parent = one(
        s.code_refs(descriptor..descriptor + 1)
            .into_iter()
            .filter(|r| r.line.text.starts_with("lea r8,["))
            .map(|r| r.function)
            .collect(),
        "frame publication",
    )?;
    Ok((descriptor, parent))
}

fn heading_table(s: &ReferenceScan<'_, '_>, heading: usize) -> Result<usize, String> {
    // This two-instruction thunk has no own pdata. Decode every raw displacement hit;
    // neither the nearest unwind owner nor an arbitrary code-address data hit is sufficient.
    let thunk = one(
        s.rip_refs(heading..heading + 1)
            .into_iter()
            .filter_map(|(field, _)| {
                let jump = field.checked_sub(1)?;
                let start = jump.checked_sub(3)?;
                let bytes = s.read(jump, 5)?;
                (bytes[0] == 0xe9
                    && x86::jump_target(s, bytes, jump) == Some(heading)
                    && s.read(start, 3) == Some(&[0x48, 0x8b, 0x09]))
                .then_some(start)
            })
            .collect(),
        "heading closure",
    )?;
    let thunk_lines = leaf(s, thunk, 8, 2)?;
    if thunk_lines.len() != 2
        || thunk_lines[0].text != "mov rcx,[rcx]"
        || thunk_lines[1].target != Some(heading)
    {
        return Err(fail("model pointer heading thunk"));
    }
    let child_table = one(
        s.find_bytes(&thunk.to_le_bytes())
            .into_iter()
            .filter_map(|p| {
                let table = p.checked_sub(24)?;
                (s.read_usize(table) == Some(0)
                    && s.read_usize(table + 8) == Some(8)
                    && s.read_usize(table + 16) == Some(8)
                    && s.read_usize(table + 32) == Some(thunk)
                    && s.read_usize(table + 40) == Some(thunk))
                .then_some(table)
            })
            .collect(),
        "visible title child vtable",
    )?;
    Ok(child_table)
}

/// Requires the independently proved official sidebar and Entity bridge from this same scan.
pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    sidebar: &sidebar_official_locators::Sidebar,
    entity: &settings_entity_locators::Metadata,
) -> Result<Metadata, String> {
    if Abi::of(s) != Abi::Win64
        || s.pointer_width != 8
        || entity.entity_size != 32
        || entity.weak_entity_offset != 0x38
        || sidebar.callback_weak_entity_offset != 0x38
        || sidebar.ordinary_row.static_string_tag != 0x18
        || entity.settings_type == [0, 0]
    {
        return Err(fail("official owner/string profile required"));
    }
    if let Some(payload) = sidebar.ordinary_row.string_payload_drop {
        return frame_title(s, sidebar, entity, payload);
    }
    let mut signature = vec![0x40, 0x8a, 0xb8]; // mov dil,[rax+field]
    signature.extend_from_slice(&(sidebar.page_offset as u32).to_le_bytes());
    let mut candidates = Vec::new();
    for at in s.find_bytes(&signature) {
        let Some((start, _)) = s.function_bounds(at) else {
            continue;
        };
        let Ok(b) = body(s, start, 0x200) else {
            continue;
        };
        if has(&b, "mov rsi,rdx") && has(&b, "lea rdi,[rbx+68h]") && has(&b, "mov [rbx+101h],dil") {
            candidates.push((start, b));
        }
    }
    candidates.sort_unstable_by_key(|v| v.0);
    candidates.dedup_by_key(|v| v.0);
    let (props, b) = one(candidates, "owner-aware props getter")?;
    let prologue = [
        "push rbp",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,0B8h",
        "lea rbp,[rsp+80h]",
    ];
    if b.len() < prologue.len() || !b.iter().zip(prologue).all(|(l, t)| l.text == t) {
        return Err(fail("props stack frame no longer proves fifth App slot"));
    }
    need(
        &b,
        &[
            "push rbp",
            "push rsi",
            "push rdi",
            "push rbx",
            "sub rsp,0B8h",
            "lea rbp,[rsp+80h]",
            "mov rsi,rdx",
            "mov rbx,rcx",
            "add rdx,38h",
            "cmp dword ptr [rdi],0",
            "mov rdx,[rbp+80h]",
            "lea rcx,[rbp+10h]",
            "movaps [rbp-50h],xmm1",
            "movaps [rbp-60h],xmm0",
            "mov dil,1",
            "mov [rbx+101h],dil",
            "lea rdi,[rbx+68h]",
            "push 50h",
            "pop rcx",
            "lea rsi,[rbp-60h]",
            "rep movsb [rdi],[rsi]",
            "mov rax,rbx",
            "ret",
        ],
        "five-argument props ABI/capture/model move",
    )?;
    // Four pushes + B8 allocation + incoming return28 - RBP bias80 = caller arg5 at+80.
    // Refuse later incoming stack parameters; all other positive RBP slots are local <=30.
    for l in &b {
        if let Some(t) = l
            .text
            .split("[rbp+")
            .nth(1)
            .and_then(|t| t.split(']').next())
        {
            let n = usize::from_str_radix(t.trim_end_matches('h'), 16)
                .map_err(|_| fail("stack displacement"))?;
            if n > 0x30 && !(n == 0x80 && l.text == "mov rdx,[rbp+80h]") {
                return Err(fail("props reads an unproved sixth-or-later argument"));
            }
        }
    }
    let app_load = one(
        b.iter()
            .filter(|l| l.text == "mov rdx,[rbp+80h]")
            .map(|l| l.addr)
            .collect(),
        "App fifth argument",
    )?;
    let (_, owner_upgrade) = call_after(
        &b,
        &[
            "mov rsi,rdx",
            "mov rbx,rcx",
            "add rdx,38h",
            "lea rdi,[rbp+10h]",
            "mov rcx,rdi",
        ],
    )?;
    let up = body(s, owner_upgrade, 0x80)?;
    need(
        &up,
        &[
            "mov rsi,rcx",
            "lea rdi,[rsp+28h]",
            "mov rcx,rdi",
            "cmp dword ptr [rdi],0",
            "movups [rsi+10h],xmm1",
            "movups [rsi],xmm0",
            "and dword ptr [rsi],0",
            "mov rax,rsi",
            "ret",
        ],
        "owner upgrade Some32/None pairing",
    )?;
    if direct(&up) != [entity.upgrade] {
        return Err(fail("owner upgrade disagrees with Entity bridge"));
    }
    let (_, owner_borrow) = call_after(
        &b,
        &[
            "mov rdx,[rbp+80h]",
            "lea rcx,[rbp+10h]",
            "movups xmm0,[rcx]",
            "movups xmm1,[rcx+10h]",
            "movaps [rbp-50h],xmm1",
            "movaps [rbp-60h],xmm0",
        ],
    )?;
    let borrow = body(s, owner_borrow, 0x100)?;
    need(
        &borrow,
        &[
            "lea rax,[rdx+28h]",
            "mov edx,[rcx]",
            "mov r8d,[rcx+4]",
            "mov rax,[rdx+18h]",
            "pmovmskb eax,xmm0",
            "cmp eax,0FFFFh",
            "mov rax,rsi",
            "ret",
        ],
        "HostState typed App borrow",
    )?;
    let type_ptr = one(
        borrow
            .iter()
            .filter(|l| l.text.starts_with("pcmpeqb xmm0,["))
            .filter_map(|l| l.target)
            .collect(),
        "HostState TypeId",
    )?;
    if [
        s.read_usize(type_ptr).unwrap_or(0) as u64,
        s.read_usize(type_ptr + 8).unwrap_or(0) as u64,
    ] != entity.settings_type
    {
        return Err(fail("title capture belongs to another entity type"));
    }
    if call_after(&b, &["lea rcx,[rbp-60h]"])?.1 != entity.strong_drop {
        return Err(fail("temporary strong owner release"));
    }
    if call_after(
        &b,
        &[
            &format!("mov dil,[rax+{:X}h]", sidebar.page_offset),
            "lea rcx,[rbp-60h]",
        ],
    )?
    .1 != entity.strong_drop
    {
        return Err(fail(
            "native model page does not come from this typed owner",
        ));
    }
    let (model_call, model) = call_after(&b, &["lea rcx,[rbp-60h]", "mov edx,edi", "mov r8,rax"])?;
    // RSI is unchanged from input RDX until after the nested call. Added R9 is not an input
    // of either complete native model body; native arguments RCX/RDX/R8 remain unchanged.
    let stop = b
        .iter()
        .position(|l| l.addr == model_call)
        .ok_or_else(|| fail("model call extent"))?;
    let rsi_writes = b[..stop]
        .iter()
        .filter(|l| {
            l.text.starts_with("mov rsi,")
                || l.text.starts_with("lea rsi,")
                || l.text.starts_with("add rsi,")
        })
        .collect::<Vec<_>>();
    if rsi_writes.len() != 1
        || rsi_writes[0].text != "mov rsi,rdx"
        || !call_bytes(s, model_call, model)
    {
        return Err(fail("captured RSI lifetime"));
    }
    let mb = body(s, model, 0x100)?;
    need(
        &mb,
        &[
            "mov rsi,r8",
            "mov edi,edx",
            "mov rbx,rcx",
            "lea rcx,[rbp-50h]",
            "cmp dil,9",
            "mov byte ptr [rbp-18h],1Ch",
            "push 50h",
            "pop rcx",
            "lea rsi,[rbp-50h]",
            "mov rdi,rbx",
            "rep movsb [rdi],[rsi]",
            "mov rax,rbx",
            "ret",
        ],
        "three-argument native title model",
    )?;
    let plain = call_after(&mb, &["lea rcx,[rbp-50h]"])?.1;
    let pb = body(s, plain, 0x100)?;
    need(
        &pb,
        &[
            "mov ebx,edx",
            "mov rsi,rcx",
            "cmp al,0FFh",
            "mov byte ptr [rbp-28h],0FFh",
            "movups [rsi+28h],xmm1",
            "movups [rsi+18h],xmm0",
            "movups [rsi],xmm0",
            "mov [rsi+10h],rax",
            "mov byte ptr [rsi+38h],0FFh",
            "mov rax,rsi",
            "ret",
        ],
        "plain primary/parent/extra defaults",
    )?;
    if mb.iter().chain(&pb).any(|l| l.text.contains("r9")) {
        return Err(fail("native model reads added R9"));
    }
    let native_labels = direct(&pb);
    if native_labels.len() != 3 || native_labels[1] != native_labels[2] {
        return Err(fail("primary and parent label getter pairing"));
    }

    let (descriptor, parent) = descriptor_owner(s, props)?;
    let parent_body = body(s, parent, 0x1000)?;
    // Find the generic component builder through the exact descriptor argument.
    let maker = one(
        parent_body
            .windows(3)
            .filter_map(|w| {
                (w[0].target == Some(descriptor)
                    && w[0].text.starts_with("lea r8,[")
                    && w[1].text.starts_with("lea rcx,[")
                    && w[2].text.starts_with("call "))
                .then_some(w[2].target)
                .flatten()
            })
            .collect(),
        "descriptor publication call",
    )?;
    let maker_body = body(s, maker, 0x100)?;
    need(
        &maker_body,
        &[
            "mov rsi,r8",
            "mov rdi,rdx",
            "mov [rbx+70h],rdi",
            "mov [rbx+78h],rsi",
            "ret",
        ],
        "retained native frame descriptor/capture",
    )?;

    // Dynamic slot+18 invocation returns fresh props108 on every render, not a page-keyed cache.
    let mut recomputes = Vec::new();
    for at in s.find_bytes(&[0xb9, 0x08, 0x01, 0x00, 0x00]) {
        let Some((f, _)) = s.function_bounds(at) else {
            continue;
        };
        let Ok(lines) = body(s, f, 0x200) else {
            continue;
        };
        if has(&lines, "mov r15,[rdx+78h]") && has(&lines, "mov r10,[r15+18h]") {
            recomputes.push((f, lines));
        }
    }
    recomputes.sort_unstable_by_key(|v| v.0);
    recomputes.dedup_by_key(|v| v.0);
    let (recompute, rb) = one(recomputes, "unconditional title props recomputation")?;
    need(
        &rb,
        &[
            "mov rdi,r8",
            "mov rsi,rdx",
            "mov rbx,rcx",
            "mov rax,[rdx+70h]",
            "mov r15,[rdx+78h]",
            "mov rcx,[r15+10h]",
            "add r14,10h",
            "mov r9,rdx",
            "mov r10,[r15+18h]",
            "mov [rsp+20h],rdi",
            "lea rcx,[rbp-50h]",
            "mov rdx,r14",
            "mov r8,rax",
            "mov rax,r10",
            "lea rsi,[rbp-50h]",
            "mov ecx,108h",
            "mov rdi,rbx",
            "rep movsb [rdi],[rsi]",
            "ret",
        ],
        "props slot18 ABI/sret108/App5",
    )?;
    let recompute_invoke = one(
        rb.windows(2)
            .filter_map(|w| {
                (w[0].text == "mov rax,r10" && w[1].text.starts_with("call qword ptr ["))
                    .then_some(w[1].addr)
            })
            .collect(),
        "props indirect invocation",
    )?;
    if rb.iter().any(|l| l.text.starts_with('j')) {
        return Err(fail("recompute gained a cache/conditional path"));
    }
    let render = one(
        s.code_refs(recompute..recompute + 1)
            .into_iter()
            .filter(|r| r.line.text.starts_with("call "))
            .map(|r| r.function)
            .collect(),
        "frame render",
    )?;
    let render_body = body(s, render, 0x1000)?;
    let render_call = render_body
        .iter()
        .position(|l| l.target == Some(recompute))
        .ok_or_else(|| fail("render recompute call"))?;
    if render_body[..render_call]
        .iter()
        .any(|l| l.text.starts_with('j'))
    {
        return Err(fail("render may bypass props reconstruction"));
    }
    need(
        &render_body,
        &[
            "lea rbx,[rbp+70h]",
            "mov rcx,rbx",
            "mov rdx,rdi",
            "mov r8,rsi",
            "lea r14,[rbp+0D8h]",
            "mov [rdx],r14",
            "lea rcx,[rbp+70h]",
        ],
        "fresh props/title model visible-child association",
    )?;
    let props_drop = one(
        render_body
            .windows(2)
            .filter_map(|w| {
                (w[0].text == "lea rcx,[rbp+70h]" && w[1].text.starts_with("call "))
                    .then_some(w[1].target)
                    .flatten()
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect(),
        "render props destruction",
    )?;
    let pd = body(s, props_drop, 0x100)?;
    let model_drop = call_after(&pd, &["lea rcx,[rax+68h]"])?.1;
    let md = body(s, model_drop, 0x80)?;
    need(
        &md,
        &[
            "cmp byte ptr [rcx+20h],0FFh",
            "lea rcx,[rax+20h]",
            "mov rcx,[rbp-10h]",
            "add rcx,38h",
        ],
        "title model destructor fields",
    )?;
    let dc = direct(&md);
    if dc
        != [
            sidebar.ordinary_row.string_drop,
            sidebar.ordinary_row.string_drop,
        ]
    {
        return Err(fail("title strings use another ownership contract"));
    }
    let parent_guard = md
        .windows(2)
        .find(|w| w[0].text == "cmp byte ptr [rcx+20h],0FFh" && w[1].text.starts_with("je "))
        .and_then(|w| w[1].target)
        .ok_or_else(|| fail("parent None branch"))?;
    if !md.windows(2).any(|w| {
        w[0].addr == parent_guard
            && w[0].text == "mov rcx,[rbp-10h]"
            && w[1].target == Some(sidebar.ordinary_row.string_drop)
    }) {
        return Err(fail(
            "parent None must skip optional owner and still drop primary",
        ));
    }
    let extra_drop = md
        .last()
        .filter(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("extra field paired drop"))?;
    let extra = leaf(s, extra_drop, 0x10, 6)?;
    need(
        &extra,
        &["mov al,[rcx]", "cmp al,0FFh", "cmp al,19h", "ret"],
        "optional extra FF niche",
    )?;
    if extra.len() != 6
        || extra[4].target != Some(sidebar.ordinary_row.string_drop)
        || extra[2].target != Some(extra[5].addr)
    {
        return Err(fail("extra None/drop branches"));
    }
    let strings = leaf(s, sidebar.ordinary_row.string_drop, 0x10, 5)?;
    if strings.len() != 5
        || strings[0].text != "cmp byte ptr [rcx],19h"
        || !strings[1].text.starts_with("jae ")
        || strings[1].target != Some(strings[3].addr)
        || strings[2].text != "ret"
        || strings[3].text != "add rcx,8"
        || !strings[4].text.starts_with("jmp ")
    {
        return Err(fail("static string native destructor"));
    }

    let heading = one(
        s.find_bytes(b"settings-page-title")
            .into_iter()
            .flat_map(|at| s.code_refs(at..at + 1))
            .filter(|r| r.line.text.starts_with("lea rsi,["))
            .map(|r| r.function)
            .collect(),
        "visible native page heading",
    )?;
    let hb = body(s, heading, 0x800)?;
    need(
        &hb,
        &[
            "mov r14,rcx",
            "mov rcx,rdi",
            "mov rdx,rsi",
            "mov r12b,[rcx+20h]",
        ],
        "visible heading model/parent niche",
    )?;
    let clone = call_after(&hb, &["mov rdx,r14"])?.1;
    // Primary SharedString clone is also used by the props builder's search field.
    if !direct(&rb).contains(&clone) {
        return Err(fail("primary SharedString clone contract"));
    }
    let heading_text = call_after(&hb, &["lea rsi,[rbp+208h]", "mov rcx,rdi", "mov rdx,rsi"])?.1;
    let child_table = heading_table(s, heading)?;
    let title_child = render_body.windows(6).any(|w| {
        w[0].text == "lea r14,[rbp+0D8h]"
            && w[2].text == "mov [rdx],r14"
            && w.iter().any(|l| l.target == Some(child_table))
    });
    if !title_child {
        return Err(fail("render child is not the title model consumer"));
    }
    // The host publication must remain source-owned even though its generic frame is shared.
    let host_wrapper = one(
        s.code_refs(parent..parent + 1)
            .into_iter()
            .filter(|r| r.line.text.starts_with("call "))
            .map(|r| r.function)
            .collect(),
        "host frame wrapper",
    )?;
    let host = one(
        s.code_refs(host_wrapper..host_wrapper + 1)
            .into_iter()
            .filter(|r| r.line.text.starts_with("call "))
            .map(|r| r.function)
            .collect(),
        "native host view render",
    )?;
    let host_body = body(s, host, 0x1400)?;
    source(
        s,
        &host_body,
        "discord-desktop-user-settings/src/nav/settings/user/host/view.rs",
    )?;
    Ok(Metadata {
        props,
        props_bytes: 0x108,
        props_arguments: 5,
        app_argument: 5,
        app_load,
        weak_offset: 0x38,
        page_offset: sidebar.page_offset,
        owner_upgrade,
        owner_borrow,
        descriptor,
        model_call,
        model,
        model_bytes: 0x50,
        model_offset: 0x68,
        primary_offset: 0,
        parent_none_offset: 0x20,
        extra_none_offset: 0x38,
        extra_none_bytes: 1,
        none: 0xff,
        static_string_tag: 0x18,
        string_drop: sidebar.ordinary_row.string_drop,
        model_drop,
        extra_drop,
        props_drop,
        render,
        recompute,
        recompute_invoke,
        heading,
        heading_text,
        capture_register_prefix: [0x49, 0x89, 0xf1],
    })
}

// The new settings frame moved the title to +50 and placed a non-string
// optional owner in front of both strings. Keep this ABI separate from the
// older 0x50-byte model. Both still use the same synchronous call site.
fn literal(s: &Image<'_>, code: &[Line], name: &[u8]) -> bool {
    code.iter().any(|l| {
        l.text.starts_with("lea ") && l.target.and_then(|p| s.read(p, name.len())) == Some(name)
    })
}

fn one_ref(s: &ReferenceScan<'_, '_>, target: usize, prefix: &str) -> Result<usize, String> {
    one(
        s.code_refs(target..target + 1)
            .into_iter()
            .filter(|r| r.line.text.starts_with(prefix))
            .map(|r| r.function)
            .collect(),
        prefix,
    )
}

fn sequence(lines: &[Line], expected: &[&str]) -> bool {
    lines.windows(expected.len()).any(|w| {
        w.iter()
            .map(|l| l.text.as_str())
            .eq(expected.iter().copied())
    })
}

fn current_model(s: &ReferenceScan<'_, '_>, model: usize) -> Result<usize, String> {
    let b = body(s, model, 0x100)?;
    let [plain, _, extra] = direct(&b)[..] else {
        return Err(fail("model calls"));
    };
    let p = body(s, plain, 0x100)?;
    if b.iter().chain(&p).any(|l| l.text.contains("r9"))
        || call_after(
            &b,
            &[
                "mov rsi,r8",
                "mov edi,edx",
                "mov rbx,rcx",
                "lea rcx,[rbp-58h]",
            ],
        )?
        .1 != plain
        || !has(&b, "cmp dil,9")
        || !b.windows(5).any(|w| {
            w[0].text == "lea rsi,[rbp-58h]"
                && w[1].text == "mov ecx,0Fh"
                && w[2].text == "mov rdi,rbx"
                && s.read(w[3].addr, 3) == Some(&[0xf3, 0x48, 0xa5])
                && w[4].text == "mov rax,rbx"
        })
    {
        return Err(fail("three-argument title model move"));
    }
    let [_, parent_label, primary_label] = direct(&p)[..] else {
        return Err(fail("native title names"));
    };
    // Parent None at local -28 is eight bytes into the [58,78) pair.
    // The full first qword is the extra-owner None sentinel.
    if parent_label != primary_label
        || !sequence(&p, &["mov ebx,edx", "mov rsi,rcx", "mov ecx,edx"])
        || !p.windows(2).any(|w| {
            w[0].text == "cmp al,0FFh"
                && w[1].text.starts_with("je ")
                && p.iter()
                    .any(|l| l.text == "mov byte ptr [rbp-28h],0FFh" && Some(l.addr) == w[1].target)
        })
        || call_after(
            &p,
            &[
                "mov byte ptr [rbp-28h],0FFh",
                "lea rcx,[rbp-50h]",
                "mov edx,ebx",
            ],
        )?
        .1 != primary_label
        || !sequence(
            &p,
            &[
                "movaps xmm0,[rbp-30h]",
                "movaps xmm1,[rbp-20h]",
                "movups [rsi+68h],xmm1",
                "movups [rsi+58h],xmm0",
                "movups xmm0,[rbp-50h]",
                "movups [rsi+40h],xmm0",
                "mov rax,[rbp-40h]",
                "mov [rsi+50h],rax",
                "mov qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
                "mov rax,rsi",
            ],
        )
    {
        return Err(fail("current native title fields"));
    }
    Ok(extra)
}

fn current_drop(
    s: &ReferenceScan<'_, '_>,
    model_drop: usize,
    payload: usize,
    extra: usize,
    string_drop: usize,
) -> Result<(), String> {
    let md = body(s, model_drop, 0x100)?;
    // Prove the complete inlined destructor including the targets of every
    // short branch. The only variable displacements are the two last-owner
    // calls and the extra-owner tail jump. FF and static parent both skip
    // its decrement. A static primary goes directly to the qword None test.
    let contract = phoenix_hook::pattern::Pattern::new(
        "55 48 83 EC 30 48 8D 6C 24 30 48 C7 45 F8 FE FF FF FF 48 89 4D F0 \
       8A 41 60 3C FF 74 20 3C 19 72 1C 48 8B 45 F0 48 8B 40 68 F0 48 FF 08 75 0E \
       48 8B 45 F0 48 8D 48 68 E8 ?? ?? ?? ?? 90 \
       48 8B 45 F0 80 78 40 19 72 1C 48 8B 45 F0 48 8B 40 48 F0 48 FF 08 75 0E \
       48 8B 45 F0 48 8D 48 48 E8 ?? ?? ?? ?? 90 \
       48 8B 4D F0 48 8B 01 48 83 F8 FF 74 19 48 BA 0D 00 00 00 00 00 00 80 \
       48 39 D0 77 0A 48 83 C4 30 5D E9 ?? ?? ?? ?? 48 83 C4 30 5D C3",
    );
    let drop = leaf(s, string_drop, 25, 8)?;
    if s.function_bounds(model_drop) != Some((model_drop, model_drop + 0x8f))
        || !s
            .read(model_drop, 0x8f)
            .is_some_and(|b| contract.find_in(b) == [0])
        || direct(&md) != [payload, payload]
        || !md
            .iter()
            .any(|l| l.text.starts_with("jmp ") && l.target == Some(extra))
        || !s.is_code(extra)
        || !s.is_code(payload)
        || drop.len() != 8
        || drop[0].text != "cmp byte ptr [rcx],19h"
        || !drop[1].text.starts_with("jb ")
        || drop[1].target != Some(drop[7].addr)
        || drop[2].text != "mov rax,[rcx+8]"
        || drop[3].text != "lock dec qword ptr [rax]"
        || !drop[4].text.starts_with("jne ")
        || drop[4].target != Some(drop[7].addr)
        || drop[5].text != "add rcx,8"
        || !drop[6].text.starts_with("jmp ")
        || drop[6].target != Some(payload)
        || drop[7].text != "ret"
    {
        return Err(fail("current title String and extra-owner release"));
    }
    Ok(())
}

// The descriptor is now constructed by the extracted UserSettingsFrame view.
// Verify the host type names on its unique direct publisher and the two words
// retained by the maker. No optional frame type or fallback addresses.
fn publication(s: &ReferenceScan<'_, '_>, props: usize) -> Result<usize, String> {
    let (descriptor, parent) = descriptor_owner(s, props)?;
    let code = body(s, parent, 0x2400)?;
    let maker = one(
        code.windows(3)
            .filter_map(|w| {
                (w[0].target == Some(descriptor)
                    && w[0].text.starts_with("lea r8,[")
                    && w[1].text.starts_with("lea rcx,[")
                    && w[2].text.starts_with("call "))
                .then_some(w[2].target)
                .flatten()
            })
            .collect(),
        "frame descriptor maker",
    )?;
    let b = body(s, maker, 0x100)?;
    if !sequence(&b, &["mov rdi,r8", "mov rbx,rcx", "mov [rbp+8],rdx"])
        || !sequence(
            &b,
            &["mov rcx,[rbp+8]", "mov [rbx+80h],rcx", "mov [rbx+88h],rdi"],
        )
    {
        return Err(fail("retained frame descriptor words"));
    }
    let host = body(s, one_ref(s, parent, "call ")?, 0x1800)?;
    if !literal(
        s,
        &host,
        b"discord_desktop_user_settings_view::view::UserSettingsFrame",
    ) || !literal(
        s,
        &host,
        b"discord_desktop_user_settings::nav::settings::user::host::state::HostState",
    ) || !literal(
        s,
        &host,
        b"discord_desktop_user_settings::nav::settings::user::host::page_view::PageContent",
    ) {
        return Err(fail("user settings host/frame publication"));
    }
    Ok(descriptor)
}

fn current_heading(
    s: &ReferenceScan<'_, '_>,
    payload: usize,
    cfg: usize,
    extra: usize,
) -> Result<(usize, usize, usize, usize, usize, usize, usize), String> {
    let id = one(
        s.find_bytes(b"settings-page-title"),
        "settings title literal",
    )?;
    let heading = one_ref(s, id, "lea rbx,[")?;
    let h = body(s, heading, 0x800)?;
    // The string clone is now inlined for static/inline tags. Only the Arc
    // case branches to the shared slow clone, then rejoins the same move.
    let clone = call_after(&h, &["lea rcx,[rbp+470h]"])?.1;
    let heading_text = call_after(&h, &["mov byte ptr [rbp+6E1h],0", "mov rcx,rbx"])?.1;
    if !sequence(&h, &["mov rdi,rcx", "mov r12b,[rcx+60h]"])
        || !has(&h, "cmp r12b,0FFh")
        || !h.windows(3).any(|w| {
            w[0].text == "lea rdx,[rdi+40h]"
                && w[1].text == "cmp byte ptr [rdi+40h],19h"
                && w[2].text.starts_with("je ")
                && w[2].target.is_some_and(|p| {
                    h.iter()
                        .any(|l| l.addr == p && l.text == "mov byte ptr [rbp+6E1h],1")
                })
        })
        || !sequence(
            &h,
            &[
                "mov rax,[rdx+10h]",
                "mov [rbp+480h],rax",
                "movups xmm0,[rdx]",
                "movaps [rbp+470h],xmm0",
                "mov rax,[rbp+480h]",
                "lea rdx,[rbp+210h]",
                "mov [rdx+10h],rax",
                "movaps xmm0,[rbp+470h]",
                "movaps [rdx],xmm0",
            ],
        )
    {
        return Err(fail("primary title and optional parent heading"));
    }
    let table = heading_table(s, heading)?;
    let render = one_ref(s, table, "lea r8,[")?;
    let frame = body(s, render, 0x1000)?;
    let child = one(
        frame
            .windows(7)
            .filter(|w| {
                w[0].text == "lea rax,[rbp+8]"
                    && w[1].text == "lea rdx,[rbp+270h]"
                    && w[2].text == "mov [rdx],rax"
                    && w[4].target == Some(table)
                    && w[6].text.starts_with("call ")
            })
            .map(|w| w[0].addr)
            .collect(),
        "frame props +50 title child",
    )?;
    // The retained frame has a theme clone before recompute. Its branches
    // must all join before the call. A cache or alternate return is refused.
    let (site, recompute) = call_after(
        &frame,
        &[
            "lea rsi,[rbp-48h]",
            "mov rcx,rsi",
            "mov r14,[rbp+2E0h]",
            "mov rdx,r14",
            "mov rbx,[rbp+2D8h]",
            "mov r8,rbx",
        ],
    )?;
    if site >= child
        || frame.iter().take_while(|l| l.addr < site).any(|l| {
            l.text == "ret"
                || (l.text.starts_with('j') && l.target.is_none_or(|t| t < render || t >= site))
        })
    {
        return Err(fail("frame can bypass fresh props"));
    }
    let rb = body(s, recompute, 0x160)?;
    let (invoke, dispatch) = call_after(
        &rb,
        &[
            "mov r9,rdx",
            "mov r10,[r12+18h]",
            "mov [rsp+20h],r14",
            "lea rcx,[rbp-58h]",
            "mov rdx,r15",
            "mov r8,rax",
            "mov rax,r10",
        ],
    )?;
    if dispatch != cfg
        || s.read(invoke, 2) != Some(&[0xff, 0x15])
        || rb
            .iter()
            .take_while(|l| l.addr < invoke)
            .any(|l| l.text.starts_with('j') || l.text == "ret")
        || !sequence(
            &rb,
            &[
                "mov r14,r8",
                "mov rbx,rdx",
                "mov rsi,rcx",
                "mov rax,[rdx+80h]",
                "mov r12,[rdx+88h]",
                "mov rcx,[r12+10h]",
            ],
        )
        || !has(&rb, "add r15,10h")
        || !has(&rb, "cmp byte ptr [rbx+68h],19h")
        || !direct(&rb).contains(&payload)
        || call_after(&rb, &["lea rcx,[rbp+0E0h]", "mov rdx,rdi"])?.1 != clone
        || !rb.windows(5).any(|w| {
            w[0].text == "lea rdx,[rbp-58h]"
                && w[1].text == "mov r8d,138h"
                && w[2].text == "mov rcx,rsi"
                && w[3].text.starts_with("call ")
                && w[4].text == "mov rax,rsi"
        })
    {
        return Err(fail("fresh props138, capture, clone or fifth App slot"));
    }
    let drops = frame
        .windows(2)
        .filter_map(|w| {
            (w[0].text == "lea rcx,[rbp-48h]" && w[1].text.starts_with("call "))
                .then_some(w[1].target.map(|p| (w[0].addr, p)))
                .flatten()
        })
        .collect::<Vec<_>>();
    let [(_, props_drop), (after, other)] = drops[..] else {
        return Err(fail("frame props destruction paths"));
    };
    if props_drop != other || after <= child {
        return Err(fail("frame props release order"));
    }
    let pd = body(s, props_drop, 0x100)?;
    let model_drop = call_after(&pd, &["mov rax,[rbp-10h]", "lea rcx,[rax+50h]"])?.1;
    if !direct(&pd).contains(&payload) || !s.is_code(extra) {
        return Err(fail("props SharedString owner"));
    }
    Ok((
        heading,
        heading_text,
        render,
        recompute,
        invoke,
        props_drop,
        model_drop,
    ))
}

fn frame_title(
    s: &ReferenceScan<'_, '_>,
    sidebar: &sidebar_official_locators::Sidebar,
    entity: &settings_entity_locators::Metadata,
    payload: usize,
) -> Result<Metadata, String> {
    let mut page = vec![0x40, 0x8a, 0xbf]; // mov dil,[rdi+page]
    page.extend_from_slice(&(sidebar.page_offset as u32).to_le_bytes());
    let (props, b) = one(
        s.find_bytes(&page)
            .into_iter()
            .filter_map(|site| {
                let (f, _) = s.function_bounds(site)?;
                let b = body(s, f, 0x200).ok()?;
                (b.iter().any(|l| l.addr == site)
                    && has(&b, "mov [rbx+131h],dil")
                    && has(&b, "lea rdi,[rbx+50h]"))
                .then_some((f, b))
            })
            .collect(),
        "current typed props",
    )?;
    // Four pushes and 138h local bytes less the 80h RBP bias put the
    // incoming fifth argument at RBP+100h. The Entity borrow is now inline.
    if b.len() != 104
        || !sequence(
            &b[..6],
            &[
                "push rbp",
                "push rsi",
                "push rdi",
                "push rbx",
                "sub rsp,138h",
                "lea rbp,[rsp+80h]",
            ],
        )
        || b[16].text != "mov rcx,[rbp+100h]"
        || !b[15].text.starts_with("je ")
        || !b[28].text.starts_with("je ")
        || !b[38].text.starts_with("jne ")
        || !b[42].text.starts_with("jmp ")
        || b[15].target != Some(b[43].addr)
        || b[43].text != "mov dil,1"
        || b[28].target != Some(b[95].addr)
        || b[38].target != Some(b[95].addr)
        || b[42].target != Some(b[44].addr)
        || b[103].text != "ud2"
        || !literal(
            s,
            &b[95..],
            b"discord_desktop_user_settings::nav::settings::user::host::state::HostState",
        )
    {
        return Err(fail("current props App5 and owner branches"));
    }
    let (_, owner_upgrade) = call_after(
        &b,
        &[
            "mov rsi,rdx",
            "mov rbx,rcx",
            "add rdx,38h",
            "lea rdi,[rbp-50h]",
            "mov rcx,rdi",
        ],
    )?;
    let (_, owner_borrow) = call_after(
        &b,
        &[
            "movdqu xmm0,[rbp-4Ch]",
            "movups xmm1,[rbp-40h]",
            "movups [rbp+70h],xmm1",
            "movdqu [rbp+64h],xmm0",
            "mov [rbp+60h],edx",
            "add rcx,28h",
            "mov r8d,[rbp+64h]",
        ],
    )?;
    let cfg = sidebar.construct.dispatch_pointer;
    let type_ptr = b[35]
        .target
        .ok_or_else(|| fail("HostState type constant"))?;
    if owner_upgrade != entity.upgrade
        || !sequence(&b, &["mov edx,[rdi]", "test edx,edx"])
        || !sequence(&b, &["mov rdi,rax", "test rax,rax"])
        || call_after(
            &b,
            &["mov rax,[rdx+18h]", "lea rcx,[rbp-50h]", "mov rdx,rdi"],
        )?
        .1 != cfg
        || !b[35].text.starts_with("pcmpeqb xmm0,[")
        || !sequence(&b, &["pmovmskb eax,xmm0", "cmp eax,0FFFFh"])
        || [
            s.read_usize(type_ptr).map(|p| p as u64),
            s.read_usize(type_ptr + 8).map(|p| p as u64),
        ] != entity.settings_type.map(Some)
        || call_after(
            &b,
            &[
                &format!("mov dil,[rdi+{:X}h]", sidebar.page_offset),
                "lea rcx,[rbp+60h]",
            ],
        )?
        .1 != entity.strong_drop
    {
        return Err(fail("title owner, App borrow, type or release"));
    }
    let (model_call, model) = call_after(&b, &["lea rcx,[rbp-50h]", "mov edx,edi", "mov r8,rax"])?;
    if model_call != b[56].addr
        || !call_bytes(s, model_call, model)
        || b[8..56].iter().any(|l| {
            l.text.split_once(' ').is_some_and(|(_, op)| {
                op.starts_with("rsi,") || op.starts_with("esi,") || op.starts_with("sil,")
            })
        })
        || !sequence(
            &b[83..86],
            &["lea rdi,[rbx+50h]", "lea rsi,[rbp-50h]", "mov ecx,0Fh"],
        )
        || s.read(b[86].addr, 3) != Some(&[0xf3, 0x48, 0xa5])
        || !has(&b, "mov rax,rbx")
    {
        return Err(fail("title capture lifetime and model copy"));
    }
    let extra_drop = current_model(s, model)?;
    let descriptor = publication(s, props)?;
    let (heading, heading_text, render, recompute, recompute_invoke, props_drop, model_drop) =
        current_heading(s, payload, cfg, extra_drop)?;
    let string_drop = sidebar.ordinary_row.string_drop;
    current_drop(s, model_drop, payload, extra_drop, string_drop)?;
    Ok(Metadata {
        props,
        props_bytes: 0x138,
        props_arguments: 5,
        app_argument: 5,
        app_load: b[16].addr,
        weak_offset: 0x38,
        page_offset: sidebar.page_offset,
        owner_upgrade,
        owner_borrow,
        descriptor,
        model_call,
        model,
        model_bytes: 0x78,
        model_offset: 0x50,
        primary_offset: 0x40,
        parent_none_offset: 0x60,
        extra_none_offset: 0,
        extra_none_bytes: 8,
        none: 0xff,
        static_string_tag: 0x18,
        string_drop,
        model_drop,
        extra_drop,
        props_drop,
        render,
        recompute,
        recompute_invoke,
        heading,
        heading_text,
        capture_register_prefix: [0x49, 0x89, 0xf1],
    })
}
