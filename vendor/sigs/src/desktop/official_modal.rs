//! Immutable proof for the official Workspace overlay and modal builders.
use super::*;
use phoenix_hook::x86;

pub(super) fn overlay_owner(
    image: &Image<'_>,
    nested: usize,
    push: usize,
    inline: Option<(usize, usize)>,
) -> Found<(usize, usize)> {
    let mut matches = Vec::new();
    let mut stages = [0usize; 7];
    let field = |text: &str, prefix: &str, suffix: &str| {
        text.strip_prefix(prefix)
            .and_then(|v| v.strip_suffix(suffix))
            .and_then(|v| usize::from_str_radix(v, 16).ok())
    };
    for candidate in callers(image, nested) {
        stages[0] += 1;
        let Some((start, end)) = image.function_bounds(candidate) else {
            continue;
        };
        if start != candidate || !prologues(image).frame.at(image, start) || end - start > 0x10000 {
            continue;
        }
        let Some(frame) = imm32(image, start + 15) else {
            continue;
        };
        if image.read(start + 19, 4) != Some(&[0x48, 0x8d, 0xac, 0x24]) {
            continue;
        }
        let Some(bias) = imm32(image, start + 23) else {
            continue;
        };
        let Some(stack4) = frame.checked_add(0x68).and_then(|v| v.checked_sub(bias)) else {
            continue;
        };
        stages[1] += 1;
        let code = function_code(image, start, "official overlay owner")?;
        let lines = phoenix_hook::x86::disasm(code, start, usize::MAX);
        let head = lines.iter().take(36).collect::<Vec<_>>();
        let Some(sret) = head
            .iter()
            .find_map(|line| field(&line.text, "mov [rbp+", "h],rcx"))
        else {
            continue;
        };
        let has_args = if inline.is_some() {
            head.windows(6).any(|w| {
                field(&w[0].text, "mov [rbp+", "h],r9b").is_some()
                    && w[1].text == "mov r15,r8"
                    && w[2].text == "mov r12,rdx"
                    && field(&w[3].text, "mov [rbp+", "h],rcx") == Some(sret)
                    && field(&w[4].text, "mov rdi,[rbp+", "h]") == Some(stack4 + 8)
                    && w[5].text == "mov r9,[rdi]"
            })
        } else {
            head.iter().any(|line| line.text == "mov r13,r8")
                && head.iter().any(|line| line.text == "mov rbx,rdx")
                && head
                    .iter()
                    .any(|line| field(&line.text, "mov [rbp+", "h],r9b").is_some())
                && head.windows(2).any(|w| {
                    field(&w[0].text, "mov r12,[rbp+", "h]") == Some(stack4 + 8)
                        && w[1].text == "mov r9,[r12]"
                })
        };
        if !has_args {
            continue;
        }
        stages[2] += 1;
        if !lines.iter().any(|line| {
            field(&line.text, "mov rdx,[rbp+", "h]") == Some(stack4)
                || field(&line.text, "mov r9,[rbp+", "h]") == Some(stack4)
        }) {
            continue;
        }
        // The same local Vec is appended to and transferred to saved sret.
        stages[3] += 1;
        let mut returned = Vec::new();
        for w in lines.windows(5) {
            let Some(length) = field(&w[0].text, "mov rax,[rbp+", "h]") else {
                continue;
            };
            if w[1].text != format!("mov rcx,[rbp+{sret:X}h]")
                || w[2].text != "mov [rcx+10h],rax"
                || w[4].text != "movups [rcx],xmm0"
            {
                continue;
            }
            let Some(base) = field(&w[3].text, "movups xmm0,[rbp+", "h]") else {
                continue;
            };
            if length == base + 16 {
                returned.push(base);
            }
        }
        returned.sort_unstable();
        returned.dedup();
        let Ok(vec) = one("official returned overlay Vec", &returned) else {
            continue;
        };
        stages[4] += 1;
        let pushes = if let Some((grow, div)) = inline {
            overlay_inline_append(&lines, vec, grow, div)
        } else {
            lines.windows(3).any(|w| {
                w[0].text == format!("lea rcx,[rbp+{vec:X}h]")
                    && w[1].text.starts_with("lea rdx,[rbp+")
                    && w[2].text.starts_with("call ")
                    && w[2]
                        .target
                        .is_some_and(|target| target == push || same_code(image, target, push))
            })
        };
        let returns = lines
            .iter()
            .any(|line| line.text == format!("mov rax,[rbp+{sret:X}h]"));
        stages[5] += usize::from(pushes);
        stages[6] += usize::from(returns);
        if pushes && returns {
            matches.push((start, end));
        }
    }
    one(
        &format!("official overlay owner/ABI/Vec stages={stages:?}"),
        &matches,
    )
}

/// A native caller passes the constructed Modal through a typed full-size copy
/// and on to its element conversion. It uses an eight-aligned local that is
/// not sixteen-aligned, so the constructor's final store may precede the
/// typed size by exactly its native trailing alignment padding.
pub(super) fn padded_constructor(
    image: &Image<'_>,
    constructor: usize,
    into_any: usize,
    code: &[x86::Line],
    id_load: usize,
    extent: usize,
    size: usize,
) -> bool {
    if extent >= size || extent.next_multiple_of(8) != size {
        return false;
    }
    let field = |text: &str, prefix: &str, suffix: &str| {
        text.strip_prefix(prefix)
            .and_then(|value| value.strip_suffix(suffix))
            .and_then(|value| usize::from_str_radix(value, 16).ok())
    };
    let static_id = code.windows(4).any(|w| {
        let Some(tag) = field(&w[0].text, "mov byte ptr [rax+", "h],18h") else {
            return false;
        };
        w[1].addr == id_load
            && w[1].text.starts_with("lea rcx,")
            && field(&w[2].text, "mov [rax+", "h],rcx") == Some(tag + 8)
            && field(&w[3].text, "mov qword ptr [rax+", "h],0Ah") == Some(tag + 16)
    });
    if !static_id {
        return false;
    }

    let Ok(copy) = typed_copy(image, into_any, size) else { return false; };
    let load_size = format!("mov r8d,{size:X}h");

    let index = call_index(image);
    for site in index.sites(constructor) {
        let Some((start, end)) = image.function_bounds(site) else { continue; };
        if end - start > 0x2000 { continue; }
        // Six pushes, a 16-aligned stack after the allocation, and an RBP
        // bias divisible by sixteen prove the alignment of the actual local.
        let Some(head) = image.read(start, 23) else { continue; };
        if head[..11] != [0x55, 0x41, 0x57, 0x41, 0x56, 0x56, 0x57, 0x53, 0x48, 0x81, 0xEC]
            || head[15..19] != [0x48, 0x8D, 0xAC, 0x24]
        {
            continue;
        }
        let (Some(frame), Some(bias)) = (imm32(image, start + 11), imm32(image, start + 19))
        else { continue; };
        if frame % 16 != 8 || bias % 16 != 0 { continue; }
        let Some(body) = image.read(start, end - start) else { continue; };
        let lines = x86::disasm(body, start, usize::MAX);
        let Some(at) = lines.iter().position(|line| line.addr == site)
            .and_then(|at| at.checked_sub(1)) else { continue; };
        let Some(w) = lines.get(at..at + 9) else { continue; };
        let Some(slot) = field(&w[0].text, "lea rcx,[rbp+", "h]") else { continue; };
        if slot % 16 != 8 || bias + slot + size > frame
            || w[1].len != 5 || !w[1].text.starts_with("call ") || w[1].target != Some(constructor)
            || w[2].text != "nop"
            || field(&w[3].text, "lea rdx,[rbp+", "h]") != Some(slot)
            || !field(&w[4].text, "mov byte ptr [rdx+", "h],1").is_some_and(|offset| offset < extent)
            || !w[5].text.starts_with("lea rdi,[rbp-")
            || w[6].text != load_size || w[7].text != "mov rcx,rdi"
            || w[8].len != 5 || !w[8].text.starts_with("call ") || w[8].target != Some(copy)
        {
            continue;
        }
        let tail = &lines[at + 9..(at + 33).min(lines.len())];
        if tail.windows(3).any(|w| {
            field(&w[0].text, "lea rdx,[rbp+", "h]") == Some(slot)
                && w[1].text == "mov rcx,rsi"
                && w[2].len == 5 && w[2].text.starts_with("call ") && w[2].target == Some(into_any)
        }) {
            return true;
        }
    }
    false
}

fn direct_edge(line: &x86::Line) -> Option<usize> {
    (line.len == 5 && line.text.starts_with("call "))
        .then_some(line.target)
        .flatten()
}

fn typed_copy(image: &Image<'_>, into_any: usize, size: usize) -> Found<usize> {
    let code = function_code(image, into_any, "official Modal element conversion")?;
    let size = format!("mov r8d,{size:X}h");
    let matches: Vec<_> = x86::disasm(code, into_any, usize::MAX)
        .windows(2)
        .filter_map(|w| (w[0].text == size).then(|| direct_edge(&w[1])).flatten())
        .collect();
    one("official Modal typed byte copy", &matches)
}

/// These wrappers append the typed element inline. The reserve edge itself
/// never consumes an element. The two owners and overlay must agree before
/// the separate, equivalent native Vec::push entry can be used.
pub(super) fn inlined_pushers(
    image: &Image<'_>,
    modal: usize,
    size: usize,
    button: usize,
    div: usize,
) -> Found<(usize, usize, usize, usize, usize, usize)> {
    const APPEND: Pattern = Pattern::new(
        "90 48 8B 45 F0 48 8B 78 ?? 48 3B 78 ?? 75 0E 48 8B 45 F0 48 8D 48 ?? E8 ?? ?? ?? ?? 90 \
         48 8B 55 F0 48 8B 42 ?? 48 89 F9 48 C1 E1 05 0F 10 45 D0 0F 10 4D E0 \
         0F 11 4C 08 10 0F 11 04 08 48 FF C7 48 89 7A ?? 41 B8 ?? ?? ?? ?? \
         48 89 F1 E8 ?? ?? ?? ?? 48 89 F0 48 83 C4 50 5F 5E 5D C3",
    );
    let copy = typed_copy(image, modal, size)?;
    let index = call_index(image);
    let locate = |element, is_button| {
        let mut found = Vec::new();
        for site in index.sites(element) {
            let Some((start, end)) = image.function_bounds(site) else {
                continue;
            };
            if end - start > 0x100 {
                continue;
            }
            let Some(code) = image.read(start, end - start) else {
                continue;
            };
            let input = if is_button {
                Pattern::new(
                    "4C 89 C0 48 89 55 F0 48 89 CE 4C 8D 05 ?? ?? ?? ?? 48 8D 4D D0 48 89 C2 E8",
                )
            } else {
                Pattern::new("48 89 55 F0 48 89 CE 48 8D 4D D0 4C 89 C2 E8")
            };
            let [setup] = input.find_in(code)[..] else {
                continue;
            };
            let [at] = APPEND.find_in(code)[..] else {
                continue;
            };
            let call_len = if is_button { 24 } else { 14 };
            if start + setup + call_len != site || site + 5 != start + at {
                continue;
            }
            let append = &code[at..];
            let field = usize::from(append[12]);
            let (len, ptr) = (field + 16, field + 8);
            let edges = decoded_calls(image, start, end, usize::MAX);
            let [(_, first), (_, grow), (_, mover)] = edges[..] else {
                continue;
            };
            if first == element
                && mover == copy
                && field % 8 == 0
                && field + 24 <= size
                && usize::from(append[8]) == len
                && usize::from(append[22]) == field
                && usize::from(append[36]) == ptr
                && usize::from(append[67]) == len
                && imm32(image, start + at + 70) == Some(size)
            {
                found.push((start, grow, field));
            }
        }
        found.sort_unstable();
        found.dedup();
        found
    };
    let footers = locate(button, true);
    let (footer_builder, grow, footer) =
        modal_pusher(image, &footers, "inlined Modal footer", true)?;
    let children: Vec<_> = locate(div, false)
        .into_iter()
        .filter(|w| w.2 != footer)
        .collect();
    let (child_builder, child_grow, child) =
        modal_pusher(image, &children, "inlined Modal child", true)?;
    if grow != child_grow || child.abs_diff(footer) < 24 {
        return Err("Modal inline Vec layouts or capacity growth disagree".into());
    }
    const GROW: Pattern = Pattern::new(
        "48 83 EC 28 48 8B 11 48 C7 44 24 20 20 00 00 00 41 B8 01 00 00 00 41 B9 08 00 00 00 E8",
    );
    if !image
        .read(grow, 29)
        .is_some_and(|head| GROW.find_in(head).as_slice() == [0])
    {
        return Err("official Modal Vec growth stride/alignment changed".into());
    }

    const PUSH: Pattern = Pattern::new(
        "55 56 57 48 83 EC 30 48 8D 6C 24 30 48 C7 45 F8 FE FF FF FF 48 89 55 F0 48 89 CE \
         48 8B 79 10 48 3B 39 75 09 48 89 F1 E8 ?? ?? ?? ?? 90 48 8B 46 08 48 89 F9 48 C1 E1 05 \
         48 8B 55 F0 0F 10 02 0F 10 4A 10 0F 11 4C 08 10 0F 11 04 08 48 FF C7 \
         48 89 7E 10 48 83 C4 30 5F 5E 5D C3",
    );
    let pushes = callers(image, grow).into_iter().filter(|&entry| {
        function_code(image, entry, "full AnyElement Vec push").is_ok_and(|code| {
            code.len() == 0x5b
                && PUSH.find_in(code).as_slice() == [0]
                && decoded_calls(image, entry, entry + code.len(), usize::MAX).as_slice()
                    == [(entry + 0x27, grow)]
        })
    });
    let push = pushes
        .min()
        .ok_or("official Modal standalone Vec push missing")?;
    Ok((footer_builder, footer, child_builder, child, push, grow))
}

/// Confirm the inlined append targets the overlay's exact returned Vec and
/// receives both 16-byte halves from the just-converted Div.
fn overlay_inline_append(lines: &[x86::Line], vec: usize, grow: usize, div: usize) -> bool {
    lines.windows(19).any(|w| {
        let Some(slot) = w[0]
            .text
            .strip_prefix("lea rcx,[rbp+")
            .and_then(|s| s.strip_suffix("h]"))
            .and_then(|s| usize::from_str_radix(s, 16).ok())
        else {
            return false;
        };
        w[1].text == "mov rdx,rbp"
            && direct_edge(&w[2]) == Some(div)
            && w[3].text == "nop"
            && w[4].text == format!("mov rdi,[rbp+{:X}h]", vec + 16)
            && w[5].text == format!("cmp rdi,[rbp+{vec:X}h]")
            && w[6].text.starts_with("jne ")
            && w[6].target == Some(w[10].addr)
            && w[7].text == format!("lea rcx,[rbp+{vec:X}h]")
            && direct_edge(&w[8]) == Some(grow)
            && w[9].text == "nop"
            && w[10].text == format!("mov rax,[rbp+{:X}h]", vec + 8)
            && w[11].text == "mov rcx,rdi"
            && w[12].text == "shl rcx,5"
            && w[13].text == format!("movups xmm0,[rbp+{slot:X}h]")
            && w[14].text == format!("movups xmm1,[rbp+{:X}h]", slot + 16)
            && w[15].text == "movups [rax+rcx+10h],xmm1"
            && w[16].text == "movups [rax+rcx],xmm0"
            && w[17].text == "inc rdi"
            && w[18].text == format!("mov [rbp+{:X}h],rdi", vec + 16)
    })
}
