//! AlwaysExpandRoles: derive a fresh ProfileView initialization boundary.
#[path = "always_expand_roles_locators/hosted.rs"]
mod hosted;
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roles {
    pub render: usize,
    pub expanded: usize,
    pub toggle: usize,
    pub constructor: usize,
    pub initialize_call: usize,
    pub initialize: usize,
    pub view_size: usize,
    pub default_write: usize,
    pub type_vtable: usize,
}

fn body(image: &Image<'_>, address: usize, max: usize) -> Result<Vec<x86::Line>, String> {
    let (start, end) = image
        .function_bounds(address)
        .ok_or("roles function unwind missing")?;
    if start != address || end - start > max {
        return Err("roles function boundary changed".into());
    }
    Ok(x86::disasm(
        image
            .read(start, end - start)
            .ok_or("roles code unmapped")?,
        start,
        usize::MAX,
    ))
}
fn only<T>(mut values: Vec<T>, what: &str) -> Result<T, String> {
    if values.len() != 1 {
        return Err(format!(
            "roles {what}: expected one match, got {}",
            values.len()
        ));
    }
    Ok(values.remove(0))
}
fn has(lines: &[x86::Line], text: &str) -> bool {
    lines.iter().any(|line| line.text == text)
}
fn hex(raw: &str) -> Option<usize> {
    usize::from_str_radix(raw.strip_suffix('h')?, 16).ok()
}
fn frame(text: &str, register: &str) -> Option<usize> {
    hex(text
        .strip_prefix(&format!("lea {register},[rbp+"))?
        .strip_suffix(']')?)
}
fn anchored_functions(image: &ReferenceScan<'_, '_>, anchor: &[u8]) -> BTreeSet<usize> {
    image
        .find_bytes(anchor)
        .into_iter()
        .flat_map(|address| image.code_refs(address..address + 1))
        .map(|reference| reference.function)
        .collect()
}
fn profile_source(image: &Image<'_>, lines: &[x86::Line]) -> bool {
    lines.iter().filter_map(|line| line.target).any(|target| {
        let Some(pointer) = image.read_usize(target) else {
            return false;
        };
        let Some(len) = image
            .read_usize(target + 8)
            .filter(|len| (40..=512).contains(len))
        else {
            return false;
        };
        image.read(pointer, len).is_some_and(|path| {
            path.ends_with(b"discord-desktop-profile/src\\nav\\profile\\card_body.rs")
        })
    })
}

pub fn locate(image: &Image<'_>) -> Result<Roles, String> {
    locate_scanned(&ReferenceScan::legacy(image))
}

fn locate_legacy_scanned(image: &ReferenceScan<'_, '_>) -> Result<Roles, String> {
    let all = anchored_functions(image, b"VIEW_ALL_ROLES");
    let collapse = anchored_functions(image, b"COLLAPSE_ROLES");
    let (render, render_body) = only(
        all.intersection(&collapse)
            .filter_map(|address| {
                let lines = body(image, *address, 0x5000).ok()?;
                profile_source(image, &lines).then_some((*address, lines))
            })
            .collect(),
        "native profile role renderer",
    )?;
    // Native total and measured collapsed lengths are selected AFTER measurement.
    let expanded = only(
        render_body
            .windows(6)
            .filter_map(|w| {
                let offset = hex(w[0].text.strip_prefix("mov al,[r15+")?.strip_suffix(']')?)?;
                (w[1].text == "xor al,1"
                    && w[2].text.starts_with("mov [rbp+")
                    && w[2].text.ends_with(",al")
                    && w[3].text == "test al,al"
                    && w[4].text == "mov rax,rdi"
                    && w[5].text == "cmovne rax,rsi")
                    .then_some(offset)
            })
            .collect(),
        "expanded count gate",
    )?;
    if !has(&render_body, &format!("mov bl,[r15+{expanded:X}h]"))
        || !has(&render_body, "test bl,bl")
        || !has(&render_body, "mov r15,rdx")
        || !has(&render_body, "mov rbx,r8")
    {
        return Err("roles expanded label/state path changed".into());
    }
    let measure = render_body
        .windows(5)
        .find(|w| {
            w[0].text.starts_with("call ")
                && w[1].text == "nop"
                && w[2].text == "mov rsi,rax"
                && w[3].text.starts_with("mov [rbp+")
                && w[4].text.starts_with("movss [rbp+")
        })
        .ok_or("roles collapsed measurement missing")?;
    let count_gate = render_body
        .iter()
        .find(|line| line.text == format!("mov al,[r15+{expanded:X}h]"))
        .ok_or("roles count gate")?;
    if measure[0].addr >= count_gate.addr {
        return Err("roles measurement no longer precedes expansion".into());
    }
    finish(image, render, expanded, None)
}

fn finish(
    image: &ReferenceScan<'_, '_>,
    render: usize,
    expanded: usize,
    label: Option<usize>,
) -> Result<Roles, String> {
    let current = label.is_some();
    let mut toggle_needle = vec![0x80, 0xb3];
    toggle_needle.extend_from_slice(&(expanded as u32).to_le_bytes());
    toggle_needle.push(1);
    let toggle = only(
        image
            .find_bytes(&toggle_needle)
            .into_iter()
            .filter_map(|site| {
                let start = image.function_bounds(site)?.0;
                let lines = body(image, start, 0x1000).ok()?;
                (has(&lines, &format!("xor byte ptr [rbx+{expanded:X}h],1"))
                    && has(&lines, "mov rbx,rdx"))
                .then_some(start)
            })
            .collect(),
        "native manual expansion toggle",
    )?;
    if let Some(label) = label {
        let label = body(image, label, 0x1000)?;
        if !label.iter().filter_map(|line| line.target).any(|table| {
            image.read_usize(table + 32) == Some(toggle)
                && image.read_usize(table + 8) == Some(24)
                && image.read_usize(table + 16) == Some(8)
        }) {
            return Err("roles current label/manual callback ownership changed".into());
        }
    }
    let toggle_body = body(image, toggle, 0x1000)?;
    let type_id = only(
        toggle_body
            .iter()
            .filter(|line| line.text.starts_with("pcmpeqb xmm0,["))
            .filter_map(|line| line.target.and_then(|target| image.read(target, 16)))
            .collect(),
        "ProfileView toggle TypeId",
    )?;
    let type_id_pattern =
        phoenix_hook::pattern::Pattern::new("48 89 C8 0F 10 05 ?? ?? ?? ?? 0F 11 01 C3");
    let mut type_tables = Vec::new();
    for segment in image.segments.iter().filter(|segment| segment.executable) {
        for offset in type_id_pattern.find_in(segment.bytes.as_ref()) {
            let function = segment.addr + offset;
            let Some(code) = image.read(function, 14) else {
                continue;
            };
            let lines = x86::disasm(code, function, 4);
            if lines.len() != 4
                || lines[1].target.and_then(|target| image.read(target, 16)) != Some(type_id)
            {
                continue;
            }
            for slot in image.pointers_to(function) {
                let Some(table) = slot.checked_sub(24) else {
                    continue;
                };
                let Some(size) = image
                    .read_usize(table + 8)
                    .filter(|size| *size > expanded && *size - expanded <= 0x100)
                else {
                    continue;
                };
                if image.read_usize(table + 16) == Some(8)
                    && image
                        .read_usize(table)
                        .is_some_and(|drop| image.is_code(drop))
                {
                    type_tables.push((table, size));
                }
            }
        }
    }
    let (type_vtable, type_size) = only(type_tables, "ProfileView owned type metadata")?;

    // The default constructor emits bools via stack-relative subobjects. Find
    // its zero store and prove the arithmetic back to the completed view copy.
    let (out, zero, subobject_register, opcode) = if current {
        ("r12", "r12", "rbx", [0x44, 0x88, 0xa3])
    } else {
        ("r13", "r11", "r10", [0x45, 0x88, 0x9a])
    };
    let constructors = image
        .find_bytes(&opcode)
        .into_iter()
        .filter_map(|site| image.function_bounds(site).map(|bounds| bounds.0))
        .collect::<BTreeSet<_>>();
    let mut found = Vec::new();
    for constructor in constructors {
        let Ok(lines) = body(image, constructor, 0x10000) else {
            continue;
        };
        if !has(
            &lines,
            if current {
                "mov r14,rcx"
            } else {
                "mov r13,rcx"
            },
        ) || !has(&lines, &format!("mov rax,{out}"))
        {
            continue;
        }
        let copies = lines
            .windows(4)
            .filter_map(|w| {
                let base = frame(&w[0].text, "rsi")?;
                let size = hex(w[1].text.strip_prefix("mov ecx,")?)?;
                (size > expanded
                    && size - expanded <= 0x100
                    && w[2].text == format!("mov rdi,{out}")
                    && w[3].text == "rep movsb [rdi],[rsi]")
                    .then_some((w[0].addr, base, size))
            })
            .collect::<Vec<_>>();
        if copies.len() != 1 {
            continue;
        }
        let (copy, base, view_size) = copies[0];
        if view_size != type_size {
            continue;
        }
        if current && !current_output_chain(&lines, copy) {
            continue;
        }
        let Some(clear_index) = lines
            .iter()
            .position(|line| line.text == format!("xor {zero}d,{zero}d"))
        else {
            continue;
        };
        let mut subobject = None;
        let mut zero_store = None;
        for line in &lines[clear_index + 1..] {
            if line.addr >= copy || line.text.starts_with("call ") || line.text.starts_with('j') {
                break;
            }
            if current
                && ["r12", "r12d", "r12w", "r12b"]
                    .iter()
                    .any(|r| destination(line, r))
            {
                break;
            }
            if let Some(offset) = frame(&line.text, subobject_register) {
                subobject = Some(offset);
                continue;
            }
            if line.text.starts_with(&format!("mov {subobject_register},"))
                || current
                    && ["rbx", "ebx", "bx", "bl"]
                        .iter()
                        .any(|r| destination(line, r))
            {
                subobject = None;
            }
            let Some(offset) = line
                .text
                .strip_prefix(&format!("mov [{subobject_register}+"))
                .and_then(|text| text.strip_suffix(&format!("],{zero}b")))
                .and_then(hex)
            else {
                continue;
            };
            if subobject.and_then(|sub| sub.checked_add(offset)) == Some(base + expanded) {
                zero_store = Some(line.addr);
            }
        }
        let Some(zero_store) = zero_store else {
            continue;
        };
        let Some(copy_index) = lines.iter().position(|line| line.addr == copy) else {
            continue;
        };
        if copy_index < 5 {
            continue;
        }
        let call = &lines[copy_index - 2];
        let setup = &lines[copy_index - if current { 5 } else { 4 }..copy_index - 1];
        if frame(&setup[0].text, "rcx") != Some(base)
            || if current {
                !setup[1].text.starts_with("mov r8,[rbp+") || setup[2].text != "mov r9,r13"
            } else {
                setup[1].text != "mov r9,r14"
            }
            || !call.text.starts_with("call ")
        {
            continue;
        }
        let Some(initialize) = call.target else {
            continue;
        };
        let Ok(helper) = body(image, initialize, 0x3000) else {
            continue;
        };
        if !has(
            &helper,
            if current {
                "mov r12,rcx"
            } else {
                "mov r13,rcx"
            },
        ) || !has(&helper, if current { "mov r14,r9" } else { "mov rbx,r9" })
            || current
                && !contains_sequence(
                    &helper,
                    &[
                        "mov r14,r9",
                        "mov r13,r8",
                        "mov [rbp+4040h],rdx",
                        "mov r12,rcx",
                    ],
                )
            || helper
                .iter()
                .any(|line| line.text.contains(&format!("+{expanded:X}h]")))
        {
            continue;
        }
        // Guard the four-register ABI. This profile has eight saved registers,
        // stack probing, RBP=RSP+80h, and no reads of incoming stack arguments.
        let Some(stack) = helper
            .iter()
            .find_map(|line| line.text.strip_prefix("mov eax,").and_then(hex))
        else {
            continue;
        };
        if helper
            .iter()
            .take(8)
            .filter(|line| line.text.starts_with("push "))
            .count()
            != 8
            || !has(&helper, "sub rsp,rax")
            || !has(&helper, "lea rbp,[rsp+80h]")
        {
            continue;
        }
        let incoming = stack + 8 * 8 - 0x80 + 0x28;
        if helper.iter().any(|line| {
            [("[rbp+", incoming), ("[rsp+", incoming + 0x80)]
                .into_iter()
                .any(|(base, limit)| {
                    line.text
                        .split(base)
                        .nth(1)
                        .and_then(|tail| tail.split(']').next())
                        .and_then(hex)
                        .is_some_and(|offset| offset >= limit)
                })
        }) {
            continue;
        }
        if zero_store >= call.addr {
            continue;
        }
        // An independent caller moves the constructor's complete returned view.
        // This guards the state extent independently of the constructor copy.
        let callers = image
            .code_refs(constructor..constructor + 1)
            .into_iter()
            .filter_map(|reference| {
                let site = reference.line.addr;
                if reference.line.len != 5 || image.read(site, 1) != Some(&[0xe8][..]) {
                    return None;
                }
                let decoded = x86::disasm(image.read(site, 5)?, site, 1);
                (decoded.first()?.target == Some(constructor)
                    && decoded[0].text.starts_with("call "))
                .then(|| image.function_bounds(site).map(|bounds| bounds.0))
                .flatten()
            })
            .collect::<BTreeSet<_>>();
        if !callers.into_iter().any(|caller| {
            let Ok(caller) = body(image, caller, 0x5000) else {
                return false;
            };
            caller.windows(3).any(|w| {
                w[0].text == format!("mov ecx,{view_size:X}h")
                    && w[1].text == "mov rdi,rbx"
                    && w[2].text == "rep movsb [rdi],[rsi]"
            })
        }) {
            continue;
        }
        found.push(Roles {
            render,
            expanded,
            toggle,
            constructor,
            initialize_call: call.addr,
            initialize,
            view_size,
            default_write: zero_store,
            type_vtable,
        });
    }
    only(found, "fresh profile initialization boundary")
}

fn sequence(lines: &[x86::Line], expected: &[&str]) -> bool {
    lines.len() == expected.len()
        && lines
            .iter()
            .zip(expected)
            .all(|(line, text)| line.text == *text)
}
fn contains_sequence(lines: &[x86::Line], expected: &[&str]) -> bool {
    lines
        .windows(expected.len())
        .any(|window| sequence(window, expected))
}
fn destination(line: &x86::Line, register: &str) -> bool {
    line.text.split_once(' ').is_some_and(|(_, operands)| {
        operands
            .split_once(',')
            .is_some_and(|(first, _)| first == register)
    })
}
// The current constructor saves the output pointer while R12 is reused as
// the zero register, then restores it before the complete returned-view move.
fn current_output_chain(lines: &[x86::Line], copy: usize) -> bool {
    let Some(entry) = lines.iter().position(|line| line.text == "mov r14,rcx") else {
        return false;
    };
    let saved = lines[entry + 1..]
        .iter()
        .enumerate()
        .take_while(|(_, line)| !destination(line, "r14"))
        .find_map(|(i, line)| {
            Some((
                entry + 1 + i,
                hex(line.text.strip_prefix("mov [rbp+")?.strip_suffix("],r14")?)?,
            ))
        });
    let Some((save, slot)) = saved else {
        return false;
    };
    let needle = format!("[rbp+{slot:X}h]");
    if lines
        .iter()
        .filter(|line| line.text.contains(&needle))
        .count()
        != 2
    {
        return false;
    }
    let Some(restore) = lines
        .iter()
        .position(|line| line.text == format!("mov r12,{needle}"))
    else {
        return false;
    };
    save < restore
        && lines[restore].addr < copy
        && !lines[restore + 1..]
            .iter()
            .take_while(|line| line.addr < copy)
            .any(|line| {
                ["r12", "r12d", "r12w", "r12b"]
                    .iter()
                    .any(|r| destination(line, r))
            })
}

fn current_count_helper(image: &Image<'_>, address: usize) -> bool {
    let Ok(lines) = body(image, address, 0x200) else {
        return false;
    };
    // Three pushes plus 0x80 local bytes place incoming arguments five/six
    // at +C0/+C8. Full count R8 and measured count R9 remain native values.
    sequence(
        lines.get(..7).unwrap_or_default(),
        &[
            "push rsi",
            "push rdi",
            "push rbx",
            "sub rsp,80h",
            "mov rsi,rcx",
            "mov al,[rsp+0C8h]",
            "movss xmm0,[rsp+0C0h]",
        ],
    ) && contains_sequence(
        &lines,
        &[
            "mov rdi,r8",
            "sub rdi,r9",
            "setne r10b",
            "mov r11d,eax",
            "xor r11b,1",
            "and r11b,r10b",
        ],
    ) && contains_sequence(&lines, &["test al,al", "cmovne r9,r8"])
        && contains_sequence(
            &lines,
            &["mov [rsi+18h],rax", "mov [rsi+20h],rdi", "mov rax,rsi"],
        )
}

// Current ProfileView separates EXPAND/COLLAPSE labels from the measured
// role layout. Both independently own the same typed bool and manual callback.
fn locate_current_scanned(image: &ReferenceScan<'_, '_>) -> Result<Roles, String> {
    let expand = anchored_functions(image, b"EXPAND_ROLES");
    let collapse = anchored_functions(image, b"COLLAPSE_ROLES");
    let (label, label_body) = only(
        expand
            .intersection(&collapse)
            .filter_map(|address| {
                let lines = body(image, *address, 0x1000).ok()?;
                profile_source(image, &lines).then_some((*address, lines))
            })
            .collect(),
        "current profile role labels",
    )?;
    let expanded = only(
        label_body
            .windows(8)
            .filter_map(|w| {
                let offset = hex(w[0]
                    .text
                    .strip_prefix("movzx r15d,byte ptr [rax+")?
                    .strip_suffix(']')?)?;
                (w[1].text == "lea rcx,[rbp-50h]"
                    && w[2].text.starts_with("call ")
                    && w[3]
                        .target
                        .is_some_and(|at| image.read(at, 14) == Some(b"COLLAPSE_ROLES"))
                    && w[4]
                        .target
                        .is_some_and(|at| image.read(at, 12) == Some(b"EXPAND_ROLES"))
                    && sequence(
                        &w[5..],
                        &["test r15d,r15d", "cmovne r14,rax", "lea r15,[r15*2+0Ch]"],
                    ))
                .then_some(offset)
            })
            .collect(),
        "current expanded label flag",
    )?;
    let candidates = image
        .find_bytes(&(expanded as u32).to_le_bytes())
        .into_iter()
        .filter_map(|at| image.function_bounds(at).map(|bounds| bounds.0))
        .collect::<BTreeSet<_>>();
    let mut renderers = Vec::new();
    for render in candidates {
        let Ok(lines) = body(image, render, 0x8000) else {
            continue;
        };
        if !profile_source(image, &lines) || !has(&lines, "mov r12,rdx") {
            continue;
        }
        for (i, w) in lines.windows(12).enumerate() {
            if !w[0].text.starts_with("call ")
                || w[0].len != 5
                || w[1].text != "nop"
                || w[2].text != format!("mov cl,[r12+{expanded:X}h]")
                || !sequence(
                    &w[3..11],
                    &[
                        "mov byte ptr [rbp+286Dh],1",
                        "mov [rsp+28h],cl",
                        "movss [rsp+20h],xmm0",
                        "lea r14,[rbp+0D20h]",
                        "mov rcx,r14",
                        "mov rdx,rsi",
                        "mov r8,rdi",
                        "mov r9,rax",
                    ],
                )
                || !w[11].text.starts_with("call ")
                || w[11].len != 5
                || !w[11]
                    .target
                    .is_some_and(|at| current_count_helper(image, at))
                || i < 2
                || !sequence(&lines[i - 2..i], &["mov rcx,rsi", "mov rdx,rdi"])
            {
                continue;
            }
            // Measurement runs before the first expansion read. Its RAX/XMM0
            // result reaches the helper unchanged; no enabled path skips it.
            if lines[..i]
                .iter()
                .any(|line| line.text.contains(&format!("[r12+{expanded:X}h]")))
            {
                continue;
            }
            if !contains_sequence(
                &lines[i + 12..],
                &[
                    "mov rax,[rbp+0D40h]",
                    "test rax,rax",
                    &format!("movzx ecx,byte ptr [r12+{expanded:X}h]"),
                    "push 2",
                    "pop r9",
                    "cmovne r9d,ecx",
                ],
            ) {
                continue;
            }
            renderers.push(render);
        }
    }
    let render = only(renderers, "current measured role renderer")?;
    finish(image, render, expanded, Some(label))
}

pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<Roles, String> {
    if let Some(roles) = hosted::locate(image) {
        return Ok(roles);
    }
    locate_legacy_scanned(image).or_else(|legacy| {
        locate_current_scanned(image).map_err(|current| format!("{legacy}; {current}"))
    })
}
