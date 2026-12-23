//! The builder clones its Box<Message> inline. Neither the builder nor the
//! allocation helper has the standalone Box::clone ABI.
use super::*;

// Require a unique, contiguous sequence. A call placeholder must be a direct
// call, and its target is resolved only from the matched instruction.
fn sequence<'a>(b: &'a [Line], expected: &[&str], label: &str) -> Result<&'a [Line], String> {
    one(
        &b.windows(expected.len())
            .filter(|w| {
                w.iter().zip(expected).all(|(line, &text)| {
                    if text == "call" {
                        line.len == 5 && line.text.starts_with("call ") && line.target.is_some()
                    } else {
                        line.text == text
                    }
                })
            })
            .collect::<Vec<_>>(),
        label,
    )
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>, m: &Metadata) -> Result<SelectedMessage, String> {
    if Abi::of(s) != Abi::Win64 || s.pointer_width != 8 || m.input_bytes != 0xd0 {
        return Err(fail("current selected Message input representation"));
    }
    let b = body(s, m.build, 0x4000)?;
    sequence(
        &b,
        &["mov [rbp+10F8h],r8", "mov [rbp+10F0h],rdx", "mov r13,rcx"],
        "selected Message input owner",
    )?;
    let capture = sequence(
        &b,
        &[
            "call",
            "mov [rbp+1128h],rax",
            "mov rdi,[rbp+10F0h]",
            "mov rdx,[rdi+80h]",
            "lea rcx,[rbp+0C20h]",
            "call",
            "nop",
            "lea rdx,[rbp+0C20h]",
            "mov r8d,2B0h",
            "mov r14,[rbp+1128h]",
            "mov rcx,r14",
            "call",
            "mov [rbp+1070h],r14",
            "mov rax,[rdi+98h]",
            "mov [rbp+0FC0h],rax",
            "mov rax,[rdi+90h]",
            "mov [rbp+10C0h],rax",
        ],
        "selected Box allocation, clone, move and identity",
    )?;
    let allocation = body(s, capture[0].target.unwrap(), 0x80)?;
    let alloc = sequence(
        &allocation,
        &["mov ecx,2B0h", "mov edx,8", "call", "test rax,rax"],
        "selected Box allocation size and alignment",
    )?;
    need(
        &allocation,
        &["mov ecx,8", "mov edx,2B0h", "ret", "ud2"],
        "selected Box allocation failure",
    )?;
    let message_clone = capture[5].target.unwrap();
    let clone = body(s, message_clone, 0x3000)?;
    sequence(
        &clone,
        &["movups xmm6,[rdx]", "movups xmm7,[rdx+1E8h]"],
        "selected Message clone input",
    )?;
    sequence(
        &clone,
        &["movups [rsi+1E8h],xmm7", "movups [rsi],xmm6"],
        "selected Message clone output",
    )?;
    // The other ordinary menu caller clones the complete input, including
    // the same owned box and the independently copied scalar ID.
    let mut copies = Vec::new();
    for caller in &m.callers {
        let cb = body(s, caller.function, 0x1000)?;
        for (_, f) in calls(&cb).into_iter().filter(|(at, _)| *at < caller.call) {
            let Ok(copy) = body(s, f, 0x600) else {
                continue;
            };
            if !has(&copy, "mov [rsi+80h],r15") {
                continue;
            }
            let owned = sequence(
                &copy,
                &[
                    "call",
                    "mov [rbp+318h],rax",
                    "mov rdx,[rdi+80h]",
                    "lea rcx,[rbp-60h]",
                    "call",
                    "nop",
                    "lea rdx,[rbp-60h]",
                    "mov r8d,2B0h",
                    "mov rbx,[rbp+318h]",
                    "mov rcx,rbx",
                    "call",
                    "mov r15,rbx",
                ],
                "ordinary caller selected Box clone",
            )?;
            if owned[0].target != capture[0].target
                || owned[4].target != Some(message_clone)
                || owned[10].target != capture[11].target
            {
                return Err(fail("independent selected Box clone mismatch"));
            }
            need(
                &copy,
                &[
                    "mov rdi,rdx",
                    "mov rsi,rcx",
                    "mov rax,[rdx+98h]",
                    "mov [rbp+2E8h],rax",
                    "mov r10,[rbp+2E8h]",
                    "mov [rsi+98h],r10",
                ],
                "caller selected ID preservation",
            )?;
            copies.push(f);
        }
    }
    one(&copies, "independent ordinary input clone")?;
    sequence(
        &b,
        &[
            "lea rdx,[rbp+0FC0h]",
            "mov [r12+40h],rdx",
            "mov [r12+48h],rsi",
            "lea rdx,[rbp+1070h]",
            "mov [r12+50h],rdx",
        ],
        "selected ID and cloned owner reach item capture",
    )?;
    let release = sequence(
        &b,
        &[
            "lea rcx,[rbp+1070h]",
            "call",
            "nop",
            "mov rcx,[rbp+10F8h]",
            "call",
            "nop",
            "mov rcx,[rbp+10F0h]",
            "call",
            "mov rax,r13",
        ],
        "selected clone and original input lifetime",
    )?;
    let input = body(s, m.owned_input_drop, 0x200)?;
    let owner_drop = after(&input, "add rcx,80h")?;
    if release[1].target != Some(owner_drop)
        || release[4].target != Some(m.owned_context_drop)
        || release[7].target != Some(m.owned_input_drop)
    {
        return Err(fail("selected owner drop pair"));
    }
    let drop = body(s, owner_drop, 0x80)?;
    let owned = sequence(
        &drop,
        &[
            "mov rcx,[rcx]",
            "mov [rbp-10h],rcx",
            "call",
            "nop",
            "mov edx,2B0h",
            "mov r8d,8",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
        ],
        "drop selected Message then free same allocation",
    )?;
    let message_drop = owned[2].target.unwrap();
    body(s, message_drop, 0x300)?;
    let owner_free = target_after(&drop, "pop rbp", "jmp ")?;
    let free = body(s, owner_free, 0x80)?;
    let allocate = body(s, alloc[2].target.unwrap(), 0x80)?;
    let heap = |b: &[Line], setup: &str| {
        one(
            &b.windows(2)
                .filter_map(|w| {
                    (w[0].text.starts_with("lea rcx,[") && w[1].text == setup)
                        .then_some(w[0].target)
                        .flatten()
                })
                .collect::<Vec<_>>(),
            "selected Box heap",
        )
    };
    if heap(&allocate, "mov rdx,rdi")? != heap(&free, "mov r9,rsi")? {
        return Err(fail("selected Box allocator/free mismatch"));
    }

    let mut debug = Vec::new();
    let mut serialized = Vec::new();
    for key in s.find_bytes(b"mention_everyone") {
        for r in s.code_refs(key..key + 16) {
            if !r.line.text.starts_with("lea rdx,[") {
                continue;
            }
            let Ok(fields) = body(s, r.function, 0x1000) else {
                continue;
            };
            let identity = |base| {
                field_offset(s, &fields, base, b"id") == Ok(0x1e8)
                    && field_offset(s, &fields, base, b"channel_id") == Ok(0x1f0)
            };
            if has(&fields, "mov rdi,[rdi]")
                && fields.iter().any(|l| {
                    l.text.starts_with("lea r8,[")
                        && l.target.is_some_and(|t| s.read(t, 7) == Some(b"Message"))
                })
                && identity("rdi")
            {
                debug.push(r.function);
            }
            if has(&fields, "mov rsi,rcx") && identity("rsi") {
                serialized.push(r.function);
            }
        }
    }
    Ok(SelectedMessage {
        owner_offset: 0x80,
        input_id_offset: 0x98,
        message_id_offset: 0x1e8,
        channel_id_offset: 0x1f0,
        message_bytes: 0x2b0,
        owner_clone: None,
        message_clone,
        owner_drop,
        message_drop,
        owner_free,
        debug_fields: unique(debug, "Message debug identity fields")?,
        serialized_fields: unique(serialized, "Message serialized identity fields")?,
    })
}
