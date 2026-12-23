//! Factored native typed-action pushes used by current Phoenix FocusTrap scopes.
use super::{body, calls, memory_disp};
use phoenix_hook::{
    image::Image,
    pattern::Pattern,
    x86::{self, Line},
};

// Current LayerHost constructs each action on the stack, then inlines
// Vec::push. Both callbacks own a cloned FocusHandle and type-check the
// corresponding Action before calling the same handler with opposite modes.
pub(super) fn inline_scope(
    image: &Image<'_>,
    lines: &[Line],
    accessor: usize,
    slot_drop: usize,
    arc_drop: usize,
) -> Option<(usize, Vec<[u64; 2]>)> {
    let mut records = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if !l.text.starts_with("movups xmm0,[") || l.target.is_none() || i < 17 {
            continue;
        }
        let Some(w) = lines.get(i..i + 22) else {
            continue;
        };
        let Some(start) = memory_disp(&w[1].text, "rbp") else {
            continue;
        };
        let Some(field) = memory_disp(&w[6].text, "rdi") else {
            continue;
        };
        if field > 0x4000
            || start > 0x10000
            || w[1].text != format!("movaps [rbp+{start:X}h],xmm0")
            || w[2].text != format!("mov [rbp+{:X}h],rax", start + 16)
            || !w[3].text.starts_with("lea rax,[")
            || w[4].text != format!("mov [rbp+{:X}h],rax", start + 24)
            || w[5].text != format!("mov rbx,[rdi+{:X}h]", field + 16)
            || w[6].text != format!("cmp rbx,[rdi+{field:X}h]")
            || !w[7].text.starts_with("jne ")
            || w[7].target != Some(w[12].addr)
            || w[8].text != "mov rcx,rdi"
            || w[9].text != format!("add rcx,{field:X}h")
            || !w[10].text.starts_with("call ")
            || w[11].text != "nop"
            || w[12].text != format!("mov rax,[rdi+{:X}h]", field + 8)
            || w[13].text != "mov rcx,rbx"
            || w[14].text != "shl rcx,5"
            || w[15].text != format!("lea rsi,[rbp+{start:X}h]")
            || w[16].text != "movaps xmm0,[rsi]"
            || w[17].text != "movaps xmm1,[rsi+10h]"
            || w[18].text != "movups [rax+rcx+10h],xmm1"
            || w[19].text != "movups [rax+rcx],xmm0"
            || w[20].text != "inc rbx"
            || w[21].text != format!("mov [rdi+{:X}h],rbx", field + 16)
        {
            continue;
        }
        let before = &lines[i - 17..i];
        if before[0].target != Some(accessor)
            || !before[0].text.starts_with("call ")
            || before[1].text != "nop"
            || before[2].text != "mov rdi,rax"
            || before[5].text != format!("movaps [rbp+{:X}h],xmm1", start + 16)
            || before[6].text != format!("movaps [rbp+{start:X}h],xmm0")
            || !before[7].text.starts_with("call ")
            || before[8].text != "mov ecx,20h"
            || before[9].text != "mov edx,8"
            || !before[10].text.starts_with("call ")
            || before[11].text != "test rax,rax"
            || !before[12].text.starts_with("je ")
            || before[13].text != format!("movaps xmm0,[rbp+{start:X}h]")
            || before[14].text != format!("movaps xmm1,[rbp+{:X}h]", start + 16)
            || before[15].text != "movups [rax+10h],xmm1"
            || before[16].text != "movups [rax],xmm0"
        {
            return None;
        }
        let grow = w[10].target?;
        let growth = body(image, grow)?;
        if ![
            "mov rdx,[rcx]",
            "mov qword ptr [rsp+20h],20h",
            "mov r9d,8",
            "mov r8d,1",
        ]
        .iter()
        .all(|text| growth.iter().any(|l| l.text == *text))
        {
            return None;
        }
        let table = w[3].target?;
        let callback = image.read_usize(table + 0x28)?;
        if image.read_usize(table + 8) != Some(32)
            || image.read_usize(table + 16) != Some(8)
            || image.read_usize(table + 0x20) != Some(callback)
        {
            return None;
        }
        let drop = image.read_usize(table)?;
        let thunk = x86::disasm(image.read(drop, 5)?, drop, 1);
        let jump = thunk.first()?;
        if !jump.text.starts_with("jmp ") || jump.len != 5 {
            return None;
        }
        let owner = body(image, jump.target?)?;
        if calls(&owner) != [slot_drop]
            || !owner.windows(7).any(|window| {
                window[0].text == "mov rax,[rcx+8]"
                    && window[1].text == "lock dec qword ptr [rax]"
                    && window[2].text.starts_with("jne ")
                    && window[3].text == "add rcx,8"
                    && window[6].text.starts_with("jmp ")
                    && window[6].target == Some(arc_drop)
            })
        {
            return None;
        }
        let b = body(image, callback)?;
        let id = image.read(l.target?, 16)?;
        if ![
            "mov ebx,r9d",
            "mov rsi,rcx",
            "mov rax,[r8+18h]",
            "test bl,bl",
            "mov r9,[rsp+78h]",
            "mov r8,[rsp+70h]",
            "mov rcx,rsi",
        ]
        .iter()
        .all(|t| b.iter().any(|l| l.text == *t))
            || !b.windows(4).any(|w| {
                w[0].text.starts_with("pcmpeqb xmm0,[")
                    && w[0].target.and_then(|t| image.read(t, 16)) == Some(id)
                    && w[1].text == "pmovmskb eax,xmm0"
                    && w[2].text == "cmp eax,0FFFFh"
                    && w[3].text.starts_with("jne ")
            })
        {
            return None;
        }
        let mut handlers = b.windows(2).filter_map(|w| {
            (matches!(w[0].text.as_str(), "xor edx,edx" | "mov dl,1")
                && w[1].text.starts_with("call "))
            .then_some((w[1].target?, w[0].text == "mov dl,1"))
        });
        let handler = handlers.next()?;
        if handlers.next().is_some() {
            return None;
        }
        let id = [
            u64::from_le_bytes(id[..8].try_into().ok()?),
            u64::from_le_bytes(id[8..].try_into().ok()?),
        ];
        records.push((field, id, grow, handler, before[10].target?));
    }
    let [a, b] = records.as_slice() else {
        return None;
    };
    (a.0 == b.0 && a.1 != b.1 && a.2 == b.2 && a.3.0 == b.3.0 && a.3.1 != b.3.1 && a.4 == b.4)
        .then(|| (a.0, vec![a.1, b.1]))
}

fn record_push(image: &Image<'_>, function: usize) -> bool {
    let Some(lines) = body(image, function) else {
        return false;
    };
    // RCX points to Vec { cap, ptr, len }; RDX owns a 32-byte { TypeId, data, vtable }
    // record. The two 16-byte moves preserve ownership exactly once before len advances.
    [
        "mov [rbp-10h],rdx",
        "mov rsi,rcx",
        "mov rdi,[rcx+10h]",
        "cmp rdi,[rcx]",
        "mov rcx,rsi",
        "mov rax,[rsi+8]",
        "mov rcx,rdi",
        "shl rcx,5",
        "mov rdx,[rbp-10h]",
        "movups xmm0,[rdx]",
        "movups xmm1,[rdx+10h]",
        "movups [rax+rcx+10h],xmm1",
        "movups [rax+rcx],xmm0",
        "inc rdi",
        "mov [rsi+10h],rdi",
    ]
    .iter()
    .all(|want| lines.iter().any(|l| l.text == *want))
        && calls(&lines).len() == 1
}

pub(super) fn action_scope(
    image: &Image<'_>,
    lines: &[Line],
    interactivity_accessor: usize,
) -> Option<(usize, Vec<[u64; 2]>)> {
    let mut entries = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if !line.text.starts_with("movups xmm0,[") {
            continue;
        }
        let Some(address) = line.target else { continue };
        let Some(previous) = index.checked_sub(1).and_then(|i| lines.get(i)) else {
            continue;
        };
        let Some(offset) = previous
            .text
            .strip_prefix("add rsi,")
            .and_then(|s| usize::from_str_radix(s.trim_end_matches('h'), 16).ok())
        else {
            continue;
        };
        let tail = &lines[index + 1..];
        if tail.len() < 9
            || !tail[0].text.starts_with("lea rdx,[rbp+")
            || tail[1].text != "movaps [rdx],xmm0"
            || tail[2].text != "mov [rdx+10h],rax"
            || !tail[3].text.starts_with("lea rax,[")
            || tail[4].text != "mov [rdx+18h],rax"
            || !tail[5].text.starts_with("mov byte ptr [rbp+")
            || !tail[5].text.ends_with(",0")
            || tail[6].text != "mov rcx,rsi"
            || !tail[7].text.starts_with("call ")
        {
            continue;
        }
        // Field base must come from this Div's native Interactivity accessor, not an arbitrary
        // object which happens to append a similarly sized element.
        let prior = &lines[index.saturating_sub(40)..index];
        let Some(base) = prior.iter().rposition(|l| l.text == "mov rsi,rax") else {
            continue;
        };
        if prior[..base]
            .iter()
            .rev()
            .take(2)
            .find(|l| l.text.starts_with("call "))
            .and_then(|l| l.target)
            != Some(interactivity_accessor)
            || prior[base + 1..prior.len() - 1].iter().any(|l| {
                l.text.starts_with("mov rsi,")
                    || l.text.starts_with("add rsi,")
                    || l.text.starts_with("lea rsi,")
                    || l.text.starts_with("pop rsi")
            })
        {
            continue;
        }
        let Some(push) = tail[7].target else { continue };
        if !record_push(image, push) {
            continue;
        }
        let Some(table) = tail[3].target else {
            continue;
        };
        if image.read_usize(table + 8) != Some(0x20) || image.read_usize(table + 16) != Some(8) {
            continue;
        }
        let Some(callback) = image.read_usize(table + 0x28) else {
            continue;
        };
        if image.read_usize(table + 0x20) != Some(callback) {
            continue;
        }
        let Some(callback_body) = body(image, callback) else {
            continue;
        };
        if ![
            "mov ebx,r9d",
            "mov rsi,rcx",
            "mov rax,[r8+18h]",
            "test bl,bl",
            "mov r9,[rsp+78h]",
            "mov r8,[rsp+70h]",
            "mov rcx,rsi",
        ]
        .iter()
        .all(|want| callback_body.iter().any(|l| l.text == *want))
        {
            continue;
        }
        let mut handlers = callback_body.iter().enumerate().filter_map(|(i, l)| {
            let mode = callback_body.get(i.checked_sub(1)?)?;
            (l.text.starts_with("call ")
                && matches!(mode.text.as_str(), "xor edx,edx" | "mov dl,1"))
            .then_some((l.target?, mode.text == "mov dl,1"))
        });
        let Some(handler) = handlers.next() else {
            continue;
        };
        if handlers.next().is_some() {
            continue;
        }
        let data = image.read(address, 16)?;
        let id = [
            u64::from_le_bytes(data[..8].try_into().ok()?),
            u64::from_le_bytes(data[8..].try_into().ok()?),
        ];
        entries.push((offset, id, push, handler));
    }
    let [a, b] = entries.as_slice() else {
        return None;
    };
    (a.0 == b.0 && a.1 != b.1 && a.2 == b.2 && a.3.0 == b.3.0 && a.3.1 != b.3.1)
        .then(|| (a.0, vec![a.1, b.1]))
}

/// Current Window::focus keeps the Window in RCX while it reads and writes the two
/// FocusHandle key halves. Clearing pending keys and notifying focus observers are shared
/// with Window::blur; those edges are cross-checked before accepting the latter.
pub(super) fn focus_candidates(image: &Image<'_>) -> Vec<(usize, usize, usize)> {
    let mut found = Vec::new();
    for at in image.scan(Pattern::new(
        "44 8B 0A 8B 42 04 8B B1 ?? ?? ?? ?? 8B B9 ?? ?? ?? ??",
    )) {
        let Some((start, end)) = image.function_bounds(at) else {
            continue;
        };
        if end - start > 0x300 {
            continue;
        }
        let Some(lines) = body(image, start) else {
            continue;
        };
        let Some(id) = lines
            .iter()
            .find(|l| l.text.starts_with("mov esi,[rcx+"))
            .and_then(|l| memory_disp(&l.text, "rcx"))
        else {
            continue;
        };
        let Some(enabled) = lines
            .iter()
            .find(|l| l.text.starts_with("cmp byte ptr [rcx+") && l.text.ends_with(",1"))
            .and_then(|l| memory_disp(&l.text, "rcx"))
        else {
            continue;
        };
        if ![
            "mov r9d,[rdx]".to_owned(),
            "mov eax,[rdx+4]".to_owned(),
            format!("mov edi,[rcx+{:X}h]", id + 4),
            "test esi,esi".to_owned(),
            "setne dl".to_owned(),
            "mov r10d,edi".to_owned(),
            "xor r10d,eax".to_owned(),
            "mov r11d,esi".to_owned(),
            "xor r11d,r9d".to_owned(),
            "or r11d,r10d".to_owned(),
            "sete r10b".to_owned(),
            "test r10b,dl".to_owned(),
            format!("mov [rcx+{id:X}h],r9d"),
            format!("mov [rcx+{:X}h],eax", id + 4),
            format!("inc qword ptr [rcx+{:X}h]", id + 8),
            "mov rbx,rcx".to_owned(),
            "mov rdx,r8".to_owned(),
            "mov rcx,rbx".to_owned(),
            "mov edx,esi".to_owned(),
            "mov r8d,edi".to_owned(),
        ]
        .iter()
        .all(|want| lines.iter().any(|l| l.text == *want))
        {
            continue;
        }
        if calls(&lines).len() != 2 || notification(&lines).is_none() {
            continue;
        }
        found.push((start, id, enabled));
    }
    found
}

fn notification(lines: &[Line]) -> Option<usize> {
    let mut jumps = lines
        .iter()
        .filter(|l| l.text.starts_with("jmp "))
        .filter_map(|l| l.target);
    let target = jumps.next()?;
    jumps.next().is_none().then_some(target)
}

pub(super) fn is_blur(lines: &[Line], focus: &[Line], id: usize, enabled: usize) -> bool {
    let fc = calls(focus);
    let bc = calls(lines);
    fc.len() == 2
        && bc.len() == 2
        && fc == bc
        && notification(focus).is_some()
        && notification(focus) == notification(lines)
        && [
            "mov rsi,rcx".to_owned(),
            format!("cmp byte ptr [rsi+{enabled:X}h],1"),
            format!("mov edx,[rsi+{id:X}h]"),
            "test edx,edx".to_owned(),
            format!("inc qword ptr [rsi+{:X}h]", id + 8),
            format!("mov r8d,[rsi+{:X}h]", id + 4),
            format!("mov dword ptr [rsi+{id:X}h],0"),
            "mov rcx,rsi".to_owned(),
        ]
        .iter()
        .all(|want| lines.iter().any(|l| l.text == *want))
}
