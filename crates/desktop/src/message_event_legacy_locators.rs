//! Discover the MessageRow callback context through its native clone and menu drop glue.
//! No build-specific addresses or guessed Entity ownership are accepted.
use serde::{Deserialize, Serialize};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
use phoenix_sigs::desktop;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Symbols {
    pub row: usize,
    pub message_id: usize,
    pub context_offset: usize,
    pub clone_context: usize,
    pub drop_context: usize,
}
pub(super) fn body(image: &Image<'_>, address: usize) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(address)?;
    Some(x86::disasm(
        image.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
pub(super) fn calls(lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
pub(super) fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|l| l.text == text)
}
fn entity_clone(image: &Image<'_>, address: usize) -> bool {
    let Some(code) = image.read(address, 0x60) else {
        return false;
    };
    let lines = x86::disasm(code, address, 40);
    let end = lines
        .iter()
        .position(|l| l.text == "ret")
        .unwrap_or(lines.len());
    let lines = &lines[..end];
    [
        "mov eax,[rdx]",
        "mov r8d,[rdx+4]",
        "mov r9,[rdx+8]",
        "cmp r9,0FFFFFFFFFFFFFFFFh",
        "lock inc qword ptr [r9+8]",
        "movups xmm0,[rdx+10h]",
        "movups [rcx+10h],xmm0",
        "mov [rcx],eax",
        "mov [rcx+4],r8d",
        "mov [rcx+8],r9",
        "mov rax,rcx",
    ]
    .iter()
    .all(|s| has(lines, s))
}
pub(super) fn context_clone(image: &Image<'_>, address: usize) -> bool {
    let Some((start, end)) = image.function_bounds(address) else {
        return false;
    };
    if start != address || !(0x40..=0xa0).contains(&(end - start)) {
        return false;
    }
    let Some(lines) = body(image, address) else {
        return false;
    };
    let c = calls(&lines);
    c.len() == 2
        && c[0] == c[1]
        && entity_clone(image, c[0])
        && [
            "mov rdi,rdx",
            "mov rsi,rcx",
            "add rdi,20h",
            "mov rdx,rdi",
            "movups [rsi],xmm0",
            "movups [rsi+10h],xmm1",
            "movups [rsi+20h],xmm0",
            "movups [rsi+30h],xmm1",
        ]
        .iter()
        .all(|s| has(&lines, s))
}
fn hex(text: &str) -> Option<usize> {
    usize::from_str_radix(text.trim_end_matches('h'), 16).ok()
}
pub(super) fn displacement(text: &str, prefix: &str) -> Option<usize> {
    hex(text.strip_prefix(prefix)?.strip_suffix(']')?)
}

fn context_field(image: &Image<'_>, row: usize) -> Result<(usize, usize), String> {
    let lines = body(image, row).ok_or("native row body unavailable")?;
    let prefix = &lines[..lines.len().min(24)];
    let allocation = prefix
        .iter()
        .find_map(|l| l.text.strip_prefix("mov eax,").and_then(hex))
        .ok_or("native row frame allocation missing")?;
    let bias = prefix
        .iter()
        .find_map(|l| displacement(&l.text, "lea rbp,[rsp+"))
        .ok_or("native row frame base missing")?;
    let pushes = prefix
        .iter()
        .take_while(|l| !l.text.starts_with("mov eax,"))
        .filter(|l| l.text.starts_with("push "))
        .count();
    if pushes != 8 || !has(prefix, "sub rsp,rax") || allocation > 1024 * 1024 {
        return Err("native row frame ABI changed".into());
    }
    // Win64 entry RSP+0x28 is argument five. Decode its RBP-relative slot from this frame;
    // neither the current frame displacement nor its Context64 field is a fixed fallback.
    let argument = allocation
        .checked_add(pushes * 8 + 0x28)
        .and_then(|v| v.checked_sub(bias))
        .ok_or("native row fifth argument frame overflow")?;
    let r15_argument = format!("mov r15,[rbp+{argument:X}h]");
    let rax_argument = format!("mov rax,[rbp+{argument:X}h]");
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let Some(field) = displacement(&line.text, "lea rdx,[r15+") else {
            continue;
        };
        if !(0x20..=0x2000).contains(&field) || !field.is_multiple_of(8) {
            continue;
        }
        // R15 is callee-preserved. Require its most recent explicit definition to be the actual
        // fifth argument, never an unrelated source or a much earlier reused stack temporary.
        let definition = lines[..at].iter().rev().take(256).find(|l| {
            let Some((op, arguments)) = l.text.split_once(' ') else {
                return false;
            };
            !matches!(op, "cmp" | "test" | "push")
                && matches!(
                    arguments.split(',').next(),
                    Some("r15" | "r15d" | "r15w" | "r15b")
                )
        });
        if definition.is_none_or(|l| l.text != r15_argument) {
            continue;
        }
        // Independent direct argument+field construction agrees with the register-based source.
        let direct = lines.windows(3).any(|w| {
            w[0].text == rax_argument
                && w[1].text == format!("add rax,{field:X}h")
                && w[2].text.starts_with("mov [rbp+")
                && w[2].text.ends_with(",rax")
        });
        if !direct {
            continue;
        }
        let Some(store) = lines.get(at + 1) else {
            continue;
        };
        let Some(slot) = store
            .text
            .strip_prefix("mov [rbp+")
            .and_then(|s| s.strip_suffix("],rdx"))
            .and_then(hex)
        else {
            continue;
        };
        let load = format!("mov rdx,[rbp+{slot:X}h]");
        for next in at + 2..(at + 42).min(lines.len().saturating_sub(1)) {
            let instruction = &lines[next];
            if instruction.text == load {
                let call = &lines[next + 1];
                if call.text.starts_with("call ")
                    && let Some(clone) = call.target.filter(|&f| context_clone(image, f))
                {
                    found.push((field, clone));
                }
                break;
            }
            // Reject any nearby overlapping stack write before the reload. This is the missing
            // ownership check that the old any-earlier R9-slot association could not establish.
            if let Some((op, operands)) = instruction.text.split_once(' ')
                && !matches!(op, "cmp" | "test" | "lea")
                && let Some(destination) = operands.split(',').next()
                && let Some(start) = destination.find("[rbp+")
                && let Some(offset) = displacement(&destination[start..], "[rbp+")
                && offset.saturating_add(16) > slot
                && offset < slot + 8
            {
                break;
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [one] => Ok(*one),
        _ => Err(format!(
            "native row fifth-argument Context64 field: {} candidates",
            found.len()
        )),
    }
}
pub(super) fn drop_context(image: &Image<'_>, address: usize) -> bool {
    // A vtable may contain a one-instruction drop thunk.
    let first = x86::disasm(image.read(address, 8).unwrap_or_default(), address, 1);
    let address = first
        .first()
        .filter(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .unwrap_or(address);
    let Some(lines) = body(image, address) else {
        return false;
    };
    let c = calls(&lines);
    let Some(&weak) = c.first() else { return false };
    if c.len() != 1
        || !has(&lines, "add rcx,8")
        || !has(&lines, "add rcx,28h")
        || !lines
            .iter()
            .any(|l| l.text.starts_with("jmp ") && l.target == Some(weak))
    {
        return false;
    }
    let native = x86::disasm(image.read(weak, 0x30).unwrap_or_default(), weak, 20);
    [
        "mov rcx,[rcx]",
        "cmp rcx,0FFFFFFFFFFFFFFFFh",
        "lock dec qword ptr [rcx+8]",
        "mov r8d,8",
    ]
    .iter()
    .all(|s| has(&native, s))
}
fn menu_drop(image: &Image<'_>, menu: usize, clone: usize) -> Vec<usize> {
    let Some(lines) = body(image, menu) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for ctor in calls(&lines) {
        let Some(ctor_lines) = body(image, ctor) else {
            continue;
        };
        let ctor_calls = calls(&ctor_lines);
        if !ctor_calls.contains(&clone)
            || !has(&ctor_lines, "mov rdi,r9")
            || !has(&ctor_lines, "mov [r8+40h],rdi")
        {
            continue;
        }
        // The native menu constructor is behind one forwarding adapter.
        for adapter in ctor_calls.into_iter().filter(|&f| f != clone) {
            let Some(adapter_lines) = body(image, adapter) else {
                continue;
            };
            let ac = calls(&adapter_lines);
            if ac.len() != 1 {
                continue;
            }
            let Some(core) = body(image, ac[0]) else {
                continue;
            };
            if !has(&core, "mov [rbx+10h],rax") || !has(&core, "mov [rbx+18h],rax") {
                continue;
            }
            for table in core
                .iter()
                .filter(|l| l.text.starts_with("lea rax,["))
                .filter_map(|l| l.target)
            {
                if image.read_usize(table + 8) != Some(72)
                    || image.read_usize(table + 16) != Some(8)
                {
                    continue;
                }
                if let Some(drop) = image.read_usize(table).filter(|&d| drop_context(image, d)) {
                    result.push(drop)
                }
            }
        }
    }
    result.sort_unstable();
    result.dedup();
    result
}
/// The builtin menu action's owned72-byte callback, cross-checked against Context64 ownership.
/// Only static code/metadata are inspected; this does not build or invoke a menu.
pub fn menu_callback(
    image: &Image<'_>,
    label: &str,
    clone_context: usize,
) -> Result<usize, String> {
    let menu = desktop::message_context_menu(image)?;
    let lines = body(image, menu.build_fn).ok_or("message menu body unavailable")?;
    let anchors = image.find_bytes(label.as_bytes());
    let mut callbacks = Vec::new();
    for (index, line) in lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.target.is_some_and(|t| anchors.contains(&t)))
    {
        if !line.text.starts_with("lea ") {
            continue;
        }
        for ctor in calls(&lines[index..lines.len().min(index + 30)]) {
            let Some(ctor_lines) = body(image, ctor) else {
                continue;
            };
            let cc = calls(&ctor_lines);
            if !cc.contains(&clone_context) || !has(&ctor_lines, "mov [r8+40h],rdi") {
                continue;
            }
            for adapter in cc.into_iter().filter(|&a| a != clone_context) {
                let Some(al) = body(image, adapter) else {
                    continue;
                };
                let ac = calls(&al);
                if ac.len() != 1 {
                    continue;
                }
                let Some(core) = body(image, ac[0]) else {
                    continue;
                };
                for table in core
                    .iter()
                    .filter(|l| l.text.starts_with("lea rax,["))
                    .filter_map(|l| l.target)
                {
                    if image.read_usize(table + 8) != Some(72)
                        || image.read_usize(table + 16) != Some(8)
                        || image
                            .read_usize(table)
                            .is_none_or(|d| !drop_context(image, d))
                    {
                        continue;
                    }
                    if let Some(callback) =
                        image.read_usize(table + 0x28).filter(|&f| image.is_code(f))
                    {
                        callbacks.push(callback)
                    }
                }
            }
        }
    }
    callbacks.sort_unstable();
    callbacks.dedup();
    match callbacks.as_slice() {
        [callback] => Ok(*callback),
        _ => Err(format!(
            "builtin {label} callback: {} candidates",
            callbacks.len()
        )),
    }
}
pub fn locate(image: &Image<'_>) -> Result<Symbols, String> {
    let row = desktop::message_row(image)?;
    let menu = desktop::message_context_menu(image)?;
    let (context_offset, clone_context) = context_field(image, row.func)?;
    let drops = menu_drop(image, menu.build_fn, clone_context);
    let [drop_context] = drops.as_slice() else {
        return Err(format!(
            "native row Context64 drop: {} candidates",
            drops.len()
        ));
    };
    Ok(Symbols {
        row: row.func,
        message_id: row.msg_id_offset,
        context_offset,
        clone_context,
        drop_context: *drop_context,
    })
}

