//! Derive the ordinary row's current disabled predicate, independently of RTE readonly.
use super::{ComposerRow, body, has, hex_operand, one};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::x86::{self, Line};

#[derive(Clone, Copy, Debug)]
pub struct Disabled {
    pub owner_mode: usize,
    pub owner_mode_exempt: u32,
    pub state_tag: usize,
    pub state_disabled: u32,
}

fn immediate(text: &str, prefix: &str) -> Option<u32> {
    let value = text.strip_prefix(prefix)?;
    if let Some(value) = value.strip_suffix('h') {
        u32::from_str_radix(value, 16).ok()
    } else {
        value.parse().ok()
    }
}

/// The equality helper has payload comparisons for three variants; all remaining
/// non-sentinel variants compare only the low dword discriminant. Validate its
/// complete success/failure paths before reducing it to a scalar predicate.
fn scalar_variant(scan: &ReferenceScan<'_, '_>, entry: usize, variant: u32) -> bool {
    let Some(bytes) = scan.read(entry, 128) else {
        return false;
    };
    let code = x86::disasm(bytes, entry, 25);
    if code.len() != 25 || variant == u32::MAX {
        return false;
    }
    let required = [
        (0, "mov r8,[rcx]"),
        (1, "mov r9,[rdx]"),
        (2, "mov eax,r9d"),
        (3, "and eax,r8d"),
        (4, "cmp eax,0FFFFFFFFh"),
        (5, "sete al"),
        (6, "cmp r8,0FFFFFFFFFFFFFFFFh"),
        (8, "cmp r9d,0FFFFFFFFh"),
        (10, "cmp r8d,r9d"),
        (16, "mov al,1"),
        (19, "mov rax,[rcx+8]"),
        (20, "cmp rax,[rdx+8]"),
        (21, "sete al"),
        (22, "ret"),
        (23, "xor eax,eax"),
        (24, "ret"),
    ];
    if required.iter().any(|(i, text)| code[*i].text != *text) {
        return false;
    }
    for (index, mnemonic, destination) in [
        (7, "je ", 22),
        (9, "je ", 22),
        (11, "jne ", 23),
        (13, "je ", 19),
        (15, "je ", 19),
        (18, "jne ", 22),
    ] {
        if !code[index].text.starts_with(mnemonic)
            || code[index].target != Some(code[destination].addr)
        {
            return false;
        }
    }
    [12, 14, 17]
        .into_iter()
        .all(|index| immediate(&code[index].text, "cmp r8d,").is_some_and(|tag| tag != variant))
}

fn packed_variant(scan: &ReferenceScan<'_, '_>, entry: usize) -> Option<u32> {
    let code = body(scan, entry, 1024)?;
    // The two argument words are retained unchanged for the enum equality helper.
    if !code.windows(3).any(|w| {
        w[0].text == "lea rdi,[rsp+20h]"
            && w[1].text == "mov [rdi],rcx"
            && w[2].text == "mov [rdi+8],rdx"
    }) {
        return None;
    }
    let packed = code
        .windows(7)
        .filter(|w| {
            w[0].text == "movzx ecx,sil"
                && w[1].text == "shl ecx,10h"
                && w[2].text == "movzx edx,dil"
                && w[3].text == "shl edx,8"
                && w[4].text == "movzx eax,bl"
                && w[5].text == "or eax,edx"
                && w[6].text == "or eax,ecx"
        })
        .count();
    if packed != 1 || code.iter().filter(|l| l.text == "mov edi,eax").count() != 1 {
        return None;
    }
    let comparisons = code
        .windows(8)
        .filter_map(|w| {
            if !w[0].text.starts_with("lea rdx,[")
                || w[1].text != "mov rcx,rdi"
                || !w[2].text.starts_with("call ")
                || w[3].text != "mov ebx,eax"
                || !w[4].text.starts_with("lea rdx,[")
                || w[5].text != "mov rcx,rdi"
                || !w[6].text.starts_with("call ")
                || w[7].text != "mov edi,eax"
                || w[2].target != w[6].target
            {
                return None;
            }
            let tag = scan.read_usize(w[4].target?)?;
            let tag = u32::try_from(tag).ok()?;
            (scan.read_usize(w[4].target? + 8) == Some(0)
                && scalar_variant(scan, w[6].target?, tag))
            .then_some((tag, w[6].target?))
        })
        .collect::<Vec<_>>();
    let [(variant, equality)] = comparisons.as_slice() else {
        return None;
    };
    // Validate both control-flow paths to packing, including the only intervening
    // call (the already-validated leaf equality helper, which never writes RDI).
    let saved = code.iter().position(|l| l.text == "mov edi,eax")?;
    let consumed = code.iter().position(|l| l.text == "movzx edx,dil")?;
    if consumed != saved + 11 {
        return None;
    }
    let bridge = &code[saved + 1..consumed];
    if bridge[0].text != "test bpl,bpl"
        || !bridge[1].text.starts_with("je ")
        || bridge[1].target != Some(bridge[4].addr)
        || bridge[2].text != "and sil,r14b"
        || !bridge[3].text.starts_with("jmp ")
        || bridge[3].target != Some(bridge[8].addr)
        || !bridge[4].text.starts_with("lea rdx,[")
        || bridge[5].text != "lea rcx,[rsp+20h]"
        || !bridge[6].text.starts_with("call ")
        || bridge[6].target != Some(*equality)
        || bridge[7].text != "mov esi,eax"
        || bridge[8].text != "movzx ecx,sil"
        || bridge[9].text != "shl ecx,10h"
    {
        return None;
    }
    let epilogue = code.get(consumed + 5..)?;
    let expected = [
        "add rsp,30h",
        "pop rbx",
        "pop rbp",
        "pop rdi",
        "pop rsi",
        "pop r14",
        "ret",
    ];
    if epilogue.len() != expected.len()
        || epilogue
            .iter()
            .zip(expected)
            .any(|(line, text)| line.text != text)
    {
        return None;
    }
    Some(*variant)
}

fn owner_fields(code: &[Line], call: usize, variant: u32) -> Option<Disabled> {
    let w = code.get(call.checked_sub(12)?..call + 1)?;
    let (field, value) = w[0]
        .text
        .strip_prefix("cmp dword ptr [r13+")?
        .split_once("h],")?;
    let owner_mode = usize::from_str_radix(field, 16).ok()?;
    let owner_mode_exempt = immediate(value, "")?;
    let payload = hex_operand(&w[1].text, "mov rdx,[r13+", "h]")?;
    let state_tag = hex_operand(&w[4].text, "mov rcx,[r13+", "h]")?;
    if hex_operand(&w[2].text, "mov [rbp+", "h],eax").is_none()
        || hex_operand(&w[9].text, "mov eax,[rbp+", "h]").is_none()
        || !w[3].text.starts_with("je ")
        || w[3].target != Some(w[6].addr)
        || !w[5].text.starts_with("jmp ")
        || w[5].target != Some(w[8].addr)
        || w[6].text != "push 0FFFFFFFFFFFFFFFFh"
        || w[7].text != "pop rcx"
        || w[8].text != "mov dil,1"
        || w[10].text != "mov r8d,eax"
        || w[11].text != "and r8b,dil"
        || payload != state_tag.checked_add(8)?
        || !(4..32768).contains(&owner_mode)
        || !(4..32768).contains(&state_tag)
        || owner_mode % 4 != 0
        || state_tag % 8 != 0
    {
        return None;
    }
    Some(Disabled {
        owner_mode,
        owner_mode_exempt,
        state_tag,
        state_disabled: variant,
    })
}

pub fn locate(scan: &ReferenceScan<'_, '_>, row: &ComposerRow) -> Result<Disabled, String> {
    let code = body(scan, row.composer_render, 128 * 1024).ok_or("disabled renderer")?;
    if !has(&code[..code.len().min(48)], "mov r13,rdx") {
        return Err("disabled owner argument changed".into());
    }
    let row_at = code
        .iter()
        .position(|l| l.addr == row.row_call)
        .ok_or("disabled row call")?;
    // The existing four-argument row mover preserves this environment's +8 bool pointer.
    let locals = code[..row_at]
        .windows(5)
        .filter_map(|w| {
            let local = hex_operand(&w[0].text, "lea rax,[rbp+", "h]")?;
            (w[1].text.starts_with("lea rcx,[rbp+")
                && w[2].text.starts_with("lea r9,[rbp+")
                && w[3].text == "mov [r9],rcx"
                && w[4].text == "mov [r9+8],rax"
                && code
                    .iter()
                    .filter(|l| l.addr > w[4].addr && l.addr < row.row_call)
                    .all(|l| !l.text.starts_with("lea r9,") && !l.text.starts_with("mov r9,")))
            .then_some(local)
        })
        .collect();
    let local = one(locals, "disabled row environment")?;
    let word = local.checked_sub(1).ok_or("disabled packed byte")?;
    let store = format!("mov [rbp+{word:X}h],r15w");
    let stores = code[..row_at]
        .iter()
        .enumerate()
        .filter_map(|(i, l)| (l.text == store).then_some(i))
        .collect();
    let stored = one(stores, "disabled packed return")?;
    let call = stored.checked_sub(3).ok_or("disabled packed caller")?;
    if !code[call].text.starts_with("call ")
        || code[call + 1].text != "mov r15d,eax"
        || code[call + 2].text != "and r15d,0FFFFFFh"
        || code[stored + 1..row_at].iter().any(|l| {
            l.text.starts_with(&format!("mov [rbp+{word:X}h],"))
                || l.text.starts_with(&format!("mov [rbp+{local:X}h],"))
                || l.text
                    .starts_with(&format!("mov byte ptr [rbp+{local:X}h],"))
                || l.text
                    .starts_with(&format!("mov word ptr [rbp+{word:X}h],"))
        })
    {
        return Err("disabled packed return changed".into());
    }
    let variant = code[call]
        .target
        .and_then(|f| packed_variant(scan, f))
        .ok_or("disabled packed enum helper changed")?;
    owner_fields(&code, call, variant).ok_or_else(|| "disabled owner predicate changed".into())
}
