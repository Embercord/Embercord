//! Immutable proof of the ordinary main ChatPane's owned native container.
//! MessagesView/ComposerView ancestry is proved here; inline-editor ancestry is not.
use crate::{
    composer_ui_locators::{ElementChildren, Placement},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{
    image::Image,
    pattern::Pattern,
    x86::{self, Line},
};
use phoenix_sigs::desktop::{Gpui, GpuiLayout};

#[derive(Clone, Copy, Debug)]
pub struct Metadata {
    pub render: usize,
    pub div_into_any: usize,
    pub div_into_any_call: usize,
    pub div_into_any_return: usize,
    pub owner_mode_offset: usize,
    pub main_mode: u8,
}

const MESSAGES: &[u8] = b"discord_desktop::chat::pane_parts::MessagesView";
const COMPOSER: &[u8] = b"discord_desktop::chat::pane_parts::ComposerView";
const ENTRY: &str = "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??";

fn fail(label: &str) -> String {
    format!("chat container {label}: expected one validated path")
}
fn body(image: &Image<'_>, entry: usize, bound: usize) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(entry)?;
    (entry == start && end.checked_sub(start)? <= bound).then_some(())?;
    let mut code = x86::disasm(image.read(start, end - start)?, start, usize::MAX);
    // Intel display adds a lexical zero when a positive hexadecimal displacement begins A-F
    // (e.g. +0AB0h). Normalize that spelling only; operand values and instructions stay exact.
    for line in &mut code {
        for (from, to) in [
            ("+0A", "+A"),
            ("+0B", "+B"),
            ("+0C", "+C"),
            ("+0D", "+D"),
            ("+0E", "+E"),
            ("+0F", "+F"),
        ] {
            line.text = line.text.replace(from, to);
        }
    }
    Some(code)
}
fn call(line: &Line) -> Option<usize> {
    line.text
        .starts_with("call ")
        .then_some(line.target)
        .flatten()
}
fn has(code: &[Line], text: &str) -> bool {
    code.iter().any(|l| l.text == text)
}
fn number(value: &str) -> Option<usize> {
    if let Some(hex) = value.strip_suffix('h') {
        usize::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}
fn operand(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    number(text.strip_prefix(prefix)?.strip_suffix(suffix)?)
}
fn local(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    operand(text, prefix, suffix)
}
fn one<T: Copy>(values: &[T], label: &str) -> Result<T, String> {
    match values {
        [value] => Ok(*value),
        _ => Err(fail(label)),
    }
}
fn callers(scan: &ReferenceScan<'_, '_>, target: usize, cap: usize) -> Result<Vec<usize>, String> {
    let mut found = scan
        .code_refs(target..target + 1)
        .into_iter()
        .filter(|r| call(&r.line) == Some(target))
        .map(|r| r.function)
        .collect::<Vec<_>>();
    found.sort_unstable();
    found.dedup();
    if found.len() > cap {
        return Err(fail("caller bound"));
    }
    Ok(found)
}

// The name is embedded in a concrete native Entity->View value, not used as filename provenance.
fn typed_view(scan: &ReferenceScan<'_, '_>, name: &[u8]) -> Result<usize, String> {
    let anchors = scan.find_bytes(name);
    if anchors.len() > 8 {
        return Err(fail("typed View literal bound"));
    }
    let mut found = Vec::new();
    for anchor in anchors {
        let references = scan.code_refs(anchor..anchor + 1);
        if references.len() > 16 {
            return Err(fail("typed View reference bound"));
        }
        for reference in references {
            if reference.line.text != format!("lea rax,[{anchor:X}h]") {
                continue;
            }
            let Some(code) = body(scan, reference.function, 0x100) else {
                continue;
            };
            // The observed direct wrapper is exactly 0x74 bytes /22 instructions. A nearby
            // 0x82-byte MessagesView wrapper embeds a different enclosing value; matching a
            // subset of its Entity stores would incorrectly make the typed anchor ambiguous.
            let Some((start, end)) = scan.function_bounds(reference.function) else {
                continue;
            };
            if end - start != 0x74 {
                continue;
            }
            let expected = [
                "push rsi",
                "sub rsp,300h",
                "mov rax,[rdx]",
                "movups xmm0,[rdx]",
                "movups xmm1,[rdx+10h]",
                "lea rdx,[rsp+28h]",
                "movups [rdx+2A0h],xmm0",
                "movups [rdx+2B0h],xmm1",
                "mov [rdx+2C0h],rax",
                "mov qword ptr [rdx+10h],2",
                "and qword ptr [rdx+2C8h],0",
                "mov rsi,rcx",
                "and qword ptr [rdx],0",
                "mov byte ptr [rdx+2D0h],0",
                "NAME",
                "mov [rdx+290h],rax",
                "mov qword ptr [rdx+298h],2Fh",
                "CONVERT",
                "mov rax,rsi",
                "add rsp,300h",
                "pop rsi",
                "ret",
            ];
            if code.len() != expected.len()
                || name.len() != 0x2f
                || !code
                    .iter()
                    .zip(expected)
                    .all(|(line, expected)| match expected {
                        "NAME" => {
                            line.addr == reference.line.addr
                                && line.text == format!("lea rax,[{anchor:X}h]")
                        }
                        "CONVERT" => call(line).is_some(),
                        text => line.text == text,
                    })
            {
                continue;
            }
            found.push(reference.function);
        }
    }
    found.sort_unstable();
    found.dedup();
    one(&found, "typed Entity View")
}

fn typed_parts_factory(
    scan: &ReferenceScan<'_, '_>,
    messages: usize,
    composer: usize,
) -> Result<usize, String> {
    if messages == composer {
        return Err(fail("distinct typed Views"));
    }
    let composer_callers = callers(scan, composer, 32)?;
    let mut found = Vec::new();
    for candidate in callers(scan, messages, 32)? {
        if !composer_callers.contains(&candidate) {
            continue;
        }
        let Some(code) = body(scan, candidate, 0x600) else {
            continue;
        };
        // The first Entity is cloned at +70, the second at +90. Their native View conversions
        // produce separate 32-byte outputs, then the factory copies them to out+0 and out+20.
        let message_paths = code
            .windows(7)
            .filter(|w| {
                w[0].text == "lea rdx,[rdi+70h]"
                    && w[1].text == "lea r14,[rbp+230h]"
                    && w[2].text == "mov rcx,r14"
                    && call(&w[3]).is_some()
                    && w[4].text == "lea rcx,[rbp+528h]"
                    && w[5].text == "mov rdx,r14"
                    && call(&w[6]) == Some(messages)
            })
            .count();
        let composer_paths = code
            .windows(8)
            .filter(|w| {
                w[0].text == "add rdi,90h"
                    && w[1].text == "lea rcx,[rbp+230h]"
                    && w[2].text == "mov rdx,rdi"
                    && call(&w[3]).is_some()
                    && w[4].text == "nop"
                    && w[5].text == "lea rcx,[rbp-50h]"
                    && w[6].text == "lea rdx,[rbp+230h]"
                    && call(&w[7]) == Some(composer)
            })
            .count();
        let returns = code
            .windows(10)
            .filter(|w| {
                let expected = [
                    "movups xmm0,[rbp+528h]",
                    "movups xmm1,[rbp+538h]",
                    "movups [rsi+10h],xmm1",
                    "movups [rsi],xmm0",
                    "movups xmm0,[rbp-50h]",
                    "movups xmm1,[rbp-40h]",
                    "movups [rsi+20h],xmm0",
                    "movups [rsi+30h],xmm1",
                    "mov [rsi+40h],r14b",
                    "mov [rsi+41h],r15b",
                ];
                w.iter().zip(expected).all(|(l, s)| l.text == s)
            })
            .count();
        if message_paths == 1
            && composer_paths == 1
            && returns == 1
            && has(&code, "mov rdi,rdx")
            && has(&code, "mov rsi,rcx")
        {
            found.push(candidate);
        }
    }
    one(&found, "typed parts factory")
}

fn child_any(
    image: &Image<'_>,
    target: usize,
    gpui: &Gpui,
    children: &ElementChildren,
    div_size: usize,
) -> bool {
    let Some(code) = body(image, target, 0x180) else {
        return false;
    };
    let Some(push) = gpui.div_push_any else {
        return false;
    };
    let calls = code.iter().filter_map(call).collect::<Vec<_>>();
    let [_, append, _] = calls.as_slice() else {
        return false;
    };
    // This is a nine-byte leaf without a pdata record. Decode exactly its two instructions,
    // rather than attributing the following unrelated leaf bodies to it.
    let Some(bytes) = image.read(*append, 9) else {
        return false;
    };
    let leaf = x86::disasm(bytes, *append, 2);
    leaf.len() == 2
        && leaf[0].text == format!("add rcx,{:X}h", children.field)
        && leaf[1].text.starts_with("jmp ")
        && leaf[1].target == Some(push)
        && leaf[0].len + leaf[1].len == 9
        && has(&code, &format!("mov r8d,{div_size:X}h"))
        && has(&code, "mov rsi,rcx")
        && has(&code, "mov rax,rsi")
        && has(&code, "mov [rbp-8],rdx")
        && has(&code, "mov rdx,r8")
        && has(&code, "mov rcx,[rbp-8]")
        && has(&code, "mov rdx,[rbp-8]")
}

// Exact receiver-preserving tail shared by the native child/optional-child movers. A call in
// the parent is not ancestry evidence unless its outgoing Div contains this same saved receiver.
fn preserves_div(image: &Image<'_>, target: usize, div_size: usize) -> bool {
    let Some(code) = body(image, target, 0x180) else {
        return false;
    };
    if !has(&code, "mov rsi,rcx") {
        return false;
    }
    code.windows(5).any(|w| {
        if w[0].text != format!("mov r8d,{div_size:X}h")
            || w[1].text != "mov rcx,rsi"
            || call(&w[3]).is_none()
            || w[4].text != "mov rax,rsi"
        {
            return false;
        }
        (w[2].text == "mov rdx,[rbp-8]" && has(&code, "mov [rbp-8],rdx"))
            || local(&w[2].text, "mov rdx,[rbp+", "]").is_some_and(|saved| {
                has(&code, &format!("mov [rbp+{saved:X}h],rdx"))
                    || (has(&code, "mov rbx,rdx")
                        && has(&code, &format!("mov [rbp+{saved:X}h],rbx")))
            })
    })
}
fn three_locals(code: &[Line], at: usize) -> Option<(usize, usize, usize)> {
    let w = code.get(at.checked_sub(3)?..at)?;
    Some((
        local(&w[0].text, "lea rcx,[rbp+", "]")?,
        local(&w[1].text, "lea rdx,[rbp+", "]")?,
        local(&w[2].text, "lea r8,[rbp+", "]")?,
    ))
}

fn sibling_joins(
    image: &Image<'_>,
    code: &[Line],
    factory_call: usize,
    gpui: &Gpui,
    children: &ElementChildren,
    div_size: usize,
    detail: &mut String,
) -> bool {
    *detail = "typed sibling result copies".into();
    let Some(at) = code.iter().position(|l| l.addr == factory_call) else {
        return false;
    };
    let Some(w) = code.get(at + 1..at + 11) else {
        return false;
    };
    if w[0].text != "nop" {
        return false;
    }
    let Some(result) = local(&w[1].text, "movdqu xmm0,[rbp+", "]") else {
        return false;
    };
    if w[2].text != format!("movups xmm1,[rbp+{:X}h]", result + 16)
        || w[3].text != format!("movups xmm2,[rbp+{:X}h]", result + 32)
        || w[4].text != format!("movups xmm3,[rbp+{:X}h]", result + 48)
    {
        return false;
    }
    let Some(messages) = local(&w[6].text, "movdqa [rbp+", "],xmm0") else {
        return false;
    };
    let Some(composer) = local(&w[8].text, "movaps [rbp+", "],xmm2") else {
        return false;
    };
    if w[5].text != format!("movaps [rbp+{:X}h],xmm1", messages + 16)
        || w[7].text != format!("movaps [rbp+{:X}h],xmm3", composer + 16)
        || messages == composer
    {
        return false;
    }

    *detail = "MessagesView native child append".into();
    let mut message_appends = Vec::new();
    for (i, line) in code.iter().enumerate().skip(at + 1) {
        if line.text != format!("movaps xmm0,[rbp+{messages:X}h]") {
            continue;
        }
        let Some(w) = code.get(i..i + 14) else {
            continue;
        };
        if w[1].text != format!("movaps xmm1,[rbp+{:X}h]", messages + 16)
            || !w[2].text.starts_with("lea r8,[rbp+")
            || w[3].text != "movaps [r8+10h],xmm1"
            || w[4].text != "movaps [r8],xmm0"
        {
            continue;
        }
        for j in 5..w.len().saturating_sub(2) {
            if !w[j].text.starts_with("lea rcx,[rbp+")
                || !w[j + 1].text.starts_with("lea rdx,[rbp+")
            {
                continue;
            }
            if let Some(append) = call(&w[j + 2])
                && child_any(image, append, gpui, children, div_size)
            {
                message_appends.push((i + j + 2, append));
            }
        }
    }
    let [(message_append, append)] = message_appends.as_slice() else {
        return false;
    };
    // The MessagesView's containing Div is appended before the ComposerView's optional Div.
    let Some(message_div_join) = code.get(message_append + 1..code.len()).and_then(|tail| {
        tail.iter()
            .take(16)
            .position(|l| call(l) == Some(gpui.div_child_div))
            .map(|i| message_append + 1 + i)
    }) else {
        return false;
    };
    let Some((message_parent, _, message_div)) = three_locals(code, message_div_join) else {
        return false;
    };
    let Some(message_any_out) = local(&code[message_append - 2].text, "lea rcx,[rbp+", "]") else {
        return false;
    };
    if message_div != message_any_out {
        return false;
    }
    *detail = "ComposerView optional Div append".into();
    let mut composer_appends = Vec::new();
    for (i, line) in code.iter().enumerate().skip(message_div_join + 1) {
        if line.text != format!("mov rsi,[rbp+{composer:X}h]") {
            continue;
        }
        let end = (i + 48).min(code.len());
        let tail = &code[i..end];
        if tail.get(1).is_none_or(|l| l.text != "test rsi,rsi")
            || tail.get(2).is_none_or(|l| !l.text.starts_with("je "))
            || !has(tail, &format!("lea rdi,[rbp+{:X}h]", composer + 8))
            || !has(tail, "mov [r8],rsi")
            || !has(tail, "movups [r8+8],xmm0")
            || !has(tail, "mov [r8+18h],rax")
        {
            continue;
        }
        if let Some(relative) = tail.iter().position(|l| call(l) == Some(*append)) {
            let after = &code[i + relative + 1..(i + relative + 20).min(code.len())];
            let append_at = i + relative;
            let Some(optional_payload) = after
                .iter()
                .find_map(|l| local(&l.text, "lea rax,[rbp+", "]"))
            else {
                continue;
            };
            let Some(composer_div) = local(&code[append_at - 2].text, "lea rcx,[rbp+", "]") else {
                continue;
            };
            if !has(after, &format!("mov ecx,{div_size:X}h"))
                || !has(after, &format!("lea rsi,[rbp+{composer_div:X}h]"))
                || !has(after, "mov rdi,rax")
                || !has(after, "rep movsb [rdi],[rsi]")
                || !has(after, "mov qword ptr [rax-8],1")
            {
                continue;
            }
            let Some(optional_base) = optional_payload.checked_sub(8) else {
                continue;
            };
            let Some(merge) = (append_at + 1..(append_at + 22).min(code.len()))
                .find(|j| call(&code[*j]).is_some())
            else {
                continue;
            };
            let Some((merged, parent_before_composer, optional)) = three_locals(code, merge) else {
                continue;
            };
            if optional != optional_base
                || !preserves_div(image, call(&code[merge]).unwrap(), div_size)
            {
                continue;
            }

            *detail = "common MessagesView and ComposerView accumulator".into();
            // Follow the Messages-containing accumulator, then its insertion into the enclosing
            // raw Div. There is exactly one intervening optional child before that insertion.
            let between = (message_div_join + 1..i)
                .filter(|j| call(&code[*j]).is_some())
                .collect::<Vec<_>>();
            let [extra, enclose] = between.as_slice() else {
                continue;
            };
            let Some(extra_out) = local(&code[extra - 2].text, "lea rcx,[rbp+", "]") else {
                continue;
            };
            if code[extra - 1].text != format!("lea rdx,[rbp+{message_parent:X}h]")
                || !preserves_div(image, call(&code[*extra]).unwrap(), div_size)
            {
                continue;
            }
            let Some((enclosed_out, _, enclosed_child)) = three_locals(code, *enclose) else {
                continue;
            };
            if enclosed_child != extra_out
                || enclosed_out != parent_before_composer
                || !preserves_div(image, call(&code[*enclose]).unwrap(), div_size)
            {
                continue;
            }
            // The enclosing append must convert that actual child Div using the established
            // native RawDiv converter, before the common SmallVec append and receiver copy.
            let Some(enclosing) = body(image, call(&code[*enclose]).unwrap(), 0x180) else {
                continue;
            };
            let Some(convert_child) = enclosing.iter().find_map(call) else {
                continue;
            };
            if canonical(image, convert_child) != canonical(image, gpui.div_into_any) {
                continue;
            }

            // Every remaining child contribution must pass the exact current accumulator in RDX
            // and return a receiver-preserving Div. Finish only at the real outgoing element copy.
            *detail = "normal parent outgoing result".into();
            let mut accumulator = merged;
            let mut finish = false;
            for j in merge + 1..code.len() {
                let Some(target) = call(&code[j]) else {
                    continue;
                };
                let Some(previous) = code.get(j.wrapping_sub(1)) else {
                    break;
                };
                if previous.text != format!("lea rdx,[rbp+{accumulator:X}h]") {
                    *detail = format!(
                        "normal accumulator source at {:#x}: {}",
                        code[j].addr, previous.text
                    );
                    break;
                }
                let Some(destination) = code
                    .get(j.wrapping_sub(2))
                    .and_then(|l| local(&l.text, "lea rcx,[rbp+", "]"))
                else {
                    break;
                };
                if preserves_div(image, target, div_size) {
                    accumulator = destination;
                    continue;
                }
                let Some(convert_entry) = canonical(image, target) else {
                    *detail = format!("normal final converter thunk {target:#x}");
                    break;
                };
                let Some(convert) = body(image, convert_entry, 0x300) else {
                    *detail = format!("normal final converter bounds {convert_entry:#x}");
                    break;
                };
                if !has(&convert, &format!("mov r8d,{div_size:X}h")) {
                    *detail = format!("normal final converter size {convert_entry:#x}");
                    break;
                }
                let tail = &code[j + 1..(j + 20).min(code.len())];
                let output = code
                    .iter()
                    .take(28)
                    .find_map(|l| local(&l.text, "mov [rbp+", "],rcx"));
                let Some(output) = output else { break };
                *detail = format!(
                    "normal outgoing copy after {:#x} to saved out {output:#x} from {destination:#x}",
                    code[j].addr
                );
                finish = tail.windows(5).any(|w| {
                    w[0].text == format!("movdqu xmm0,[rbp+{destination:X}h]")
                        && w[1].text == format!("movups xmm1,[rbp+{:X}h]", destination + 16)
                        && w[2].text == format!("mov rax,[rbp+{output:X}h]")
                        && w[3].text == "movups [rax+10h],xmm1"
                        && w[4].text == "movdqu [rax],xmm0"
                });
                break;
            }
            if finish {
                composer_appends.push(append_at);
            }
        }
    }
    composer_appends.len() == 1
}

fn owner_parent(
    scan: &ReferenceScan<'_, '_>,
    factory: usize,
    placement: &Placement,
    children: &ElementChildren,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<usize, String> {
    let constructor = body(scan, placement.owner_constructor, 0x1000)
        .ok_or_else(|| fail("owner constructor bound"))?;
    let mut candidates = Vec::new();
    let mut detail = String::from("owner constructor and receiver");
    for candidate in callers(scan, factory, 8)? {
        let Some(code) = body(scan, candidate, 0x4000) else {
            continue;
        };
        if !has(&code, "mov r14,rdx")
            || !has(&code, "mov r12,r9")
            || !has(
                &code,
                &format!(
                    "cmp byte ptr [r14+{:X}h],{}",
                    placement.owner_field, placement.main
                ),
            )
        {
            continue;
        }
        let calls = code
            .iter()
            .enumerate()
            .filter(|(_, l)| call(l) == Some(factory))
            .collect::<Vec<_>>();
        let [(index, line)] = calls.as_slice() else {
            continue;
        };
        let before = &code[index.saturating_sub(4)..*index];
        let Some(parts) = before
            .iter()
            .find_map(|l| operand(&l.text, "lea rdx,[r14+", "]"))
        else {
            continue;
        };
        // The independently accepted Placement constructor owns this exact pane-parts value.
        let ctor_joins = constructor
            .windows(5)
            .filter(|w| {
                w[0].text == format!("lea rdi,[rbx+{parts:X}h]")
                    && w[1].text.starts_with("lea rsi,[rbp+")
                    && w[2].text == "mov ecx,130h"
                    && w[3].text == "rep movsb [rdi],[rsi]"
            })
            .count();
        let saved_mode = constructor
            .iter()
            .find_map(|l| operand(&l.text, "mov [rbp+", "],dl"));
        let Some(saved_mode) = saved_mode else {
            continue;
        };
        if ctor_joins != 1
            || !constructor.windows(2).any(|w| {
                w[0].text == format!("mov al,[rbp+{saved_mode:X}h]")
                    && w[1].text == format!("mov [rbx+{:X}h],al", placement.owner_field)
            })
        {
            continue;
        }
        if sibling_joins(
            scan,
            &code,
            line.addr,
            gpui,
            children,
            layout.div.size,
            &mut detail,
        ) {
            candidates.push(candidate);
        }
    }
    one(&candidates, &format!("owner and sibling parent ({detail})"))
}

fn div_mover(image: &Image<'_>, entry: usize, size: usize) -> bool {
    let Some(code) = body(image, entry, 0x100) else {
        return false;
    };
    has(&code, "mov rsi,rcx")
        && has(&code, "mov rax,[rdx]")
        && has(&code, "mov rax,[rdx+8]")
        && has(&code, "mov rax,[rax+410h]")
        && has(&code, &format!("mov r8d,{size:X}h"))
        && has(&code, "mov rcx,rsi")
        && has(&code, "mov rax,rsi")
        && code.iter().filter_map(call).count() == 2
}
fn canonical(image: &Image<'_>, entry: usize) -> Option<usize> {
    let first = x86::disasm(image.read(entry, 5)?, entry, 1)
        .into_iter()
        .next()?;
    if first.text.starts_with("jmp ") && first.len == 5 {
        first.target
    } else {
        Some(entry)
    }
}

fn outer(
    scan: &ReferenceScan<'_, '_>,
    entry: usize,
    parent: usize,
    placement: &Placement,
    children: &ElementChildren,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Option<Metadata> {
    let code = body(scan, entry, 0x1000)?;
    // Complete four-argument receiver association, preserved across the inner rendering call.
    for text in [
        "mov r14,r9",
        "mov r15,r8",
        "mov r12,rdx",
        "mov rbx,rcx",
        "mov rax,rbx",
    ] {
        if !has(&code[..code.len().min(24)], text) && text != "mov rax,rbx" {
            return None;
        }
        if !has(&code, text) {
            return None;
        }
    }
    let inner = code
        .iter()
        .enumerate()
        .filter(|(_, l)| call(l) == Some(parent))
        .collect::<Vec<_>>();
    let [(at, _)] = inner.as_slice() else {
        return None;
    };
    let i = *at;
    let before = code.get(i.checked_sub(4)?..i)?;
    let result = local(&before[0].text, "lea rcx,[rbp+", "]")?;
    if before[1].text != "mov rdx,r12"
        || before[2].text != "mov r8,r15"
        || before[3].text != "mov r9,r14"
    {
        return None;
    }
    let mode = code.get(i + 1)?;
    if mode.text
        != format!(
            "cmp byte ptr [r12+{:X}h],{}",
            placement.owner_field, placement.main
        )
    {
        return None;
    }
    let branch = code.get(i + 2)?;
    if !branch.text.starts_with("je ") {
        return None;
    }
    let main_start = code.iter().position(|l| Some(l.addr) == branch.target)?;
    let secondary = code.get(i + 3..main_start)?;
    let expected = [
        format!("movups xmm0,[rbp+{result:X}h]"),
        format!("movups xmm1,[rbp+{:X}h]", result + 16),
        "movups [rbx+10h],xmm1".into(),
        "movups [rbx],xmm0".into(),
    ];
    if secondary.len() != 5
        || !secondary[..4]
            .iter()
            .zip(&expected)
            .all(|(l, s)| l.text == *s)
        || !secondary[4].text.starts_with("jmp ")
    {
        return None;
    }
    let main = &code[main_start..];
    let new_indices = main
        .iter()
        .enumerate()
        .filter(|(_, l)| call(l) == Some(gpui.div_new))
        .collect::<Vec<_>>();
    let [(new_at, _)] = new_indices.as_slice() else {
        return None;
    };
    let new_at = *new_at;
    let div_a = local(
        &main.get(new_at.checked_sub(1)?)?.text,
        "lea rcx,[rbp+",
        "]",
    )?;
    let mut current = div_a;
    let mut next_index = new_at + 1;
    let mut movers = Vec::new();
    for _ in 0..3 {
        let j = (next_index..main.len()).find(|j| call(&main[*j]).is_some())?;
        let args = main.get(j.checked_sub(2)?..j)?;
        let out = if args[0].text == "lea rcx,[rbp-50h]" {
            usize::MAX - 0x4f
        } else {
            local(&args[0].text, "lea rcx,[rbp+", "]")?
        };
        let source = if current == usize::MAX - 0x4f {
            "lea rdx,[rbp-50h]".to_string()
        } else {
            format!("lea rdx,[rbp+{current:X}h]")
        };
        if args[1].text != source {
            return None;
        }
        let mover = call(&main[j])?;
        if !div_mover(scan, mover, layout.div.size) {
            return None;
        }
        movers.push(mover);
        current = out;
        next_index = j + 1;
    }
    if movers
        .iter()
        .enumerate()
        .any(|(i, m)| movers[..i].contains(m))
    {
        return None;
    }
    let append_index = (next_index..main.len()).find(|j| call(&main[*j]).is_some())?;
    let append = call(&main[append_index])?;
    if !child_any(scan, append, gpui, children, layout.div.size) {
        return None;
    }
    let append_args = main.get(append_index.checked_sub(2)?..append_index)?;
    if append_args[0].text != format!("lea rcx,[rbp+{div_a:X}h]")
        || append_args[1].text != "lea rdx,[rbp-50h]"
        || current != usize::MAX - 0x4f
    {
        return None;
    }
    let moved = &main[next_index..append_index];
    let payloads = moved
        .windows(5)
        .enumerate()
        .filter_map(|(i, w)| {
            let scratch = local(&w[2].text, "lea r8,[rbp+", "]")?;
            (w[0].text == format!("movups xmm0,[rbp+{result:X}h]")
            && w[1].text == format!("movups xmm1,[rbp+{:X}h]", result + 16)
            && w[3].text == "movaps [r8+10h],xmm1" && w[4].text == "movaps [r8],xmm0"
            // No intervening call or R8 read/write may substitute another payload pointer.
            && moved[i + 5..].iter().all(|l| call(l).is_none() && !l.text.contains("r8")))
            .then_some(scratch)
        })
        .collect::<Vec<_>>();
    let [_payload_scratch] = payloads.as_slice() else {
        return None;
    };
    let final_index = (append_index + 1..main.len()).find(|j| call(&main[*j]).is_some())?;
    let final_call = &main[final_index];
    let into = call(final_call)?;
    if canonical(scan, into)? != canonical(scan, gpui.div_into_any)? {
        return None;
    }
    let args = main.get(final_index.checked_sub(2)?..final_index)?;
    if args[0].text != format!("lea rdx,[rbp+{div_a:X}h]") || args[1].text != "mov rcx,rbx" {
        return None;
    }
    let prefix = scan.read(entry, 19)?;
    if Pattern::new(ENTRY).find_in(prefix).first() != Some(&0)
        || !x86::relocatable(prefix, entry)
        || code.iter().take(9).map(|l| l.len).sum::<usize>() != 19
    {
        return None;
    }
    scan.validate_entry_unwind_plan(entry, Pattern::new(ENTRY), 19)
        .ok()?;
    Some(Metadata {
        render: entry,
        div_into_any: into,
        div_into_any_call: final_call.addr,
        div_into_any_return: final_call.addr.checked_add(final_call.len)?,
        owner_mode_offset: placement.owner_field,
        main_mode: placement.main,
    })
}

/// Discover only the presently established ordinary main container. All searches and decoded
/// bodies are bounded, all selected paths must be unique, and no address is a fallback locator.
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    placement: &Placement,
    children: &ElementChildren,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<Metadata, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64
        || layout.div.size != 0x88
        || children.field != layout.div.children
        || children.stride != 0x20
        || children.inline_capacity != 2
        || children.capacity_or_inline_len != 0x40
        || children.heap_len != 8
        || placement.main != 0
        || placement.secondary != 1
        || placement.owner_field == 0
        || placement.owner_constructor == 0
    {
        return Err(fail("existing layout and placement"));
    }
    let messages = typed_view(scan, MESSAGES)?;
    let composer = typed_view(scan, COMPOSER)?;
    let factory = typed_parts_factory(scan, messages, composer)?;
    let parent = owner_parent(scan, factory, placement, children, gpui, layout)?;
    let choices = callers(scan, parent, 4)?
        .into_iter()
        .filter_map(|entry| outer(scan, entry, parent, placement, children, gpui, layout))
        .collect::<Vec<_>>();
    one(&choices, "outer ordinary main render")
}
