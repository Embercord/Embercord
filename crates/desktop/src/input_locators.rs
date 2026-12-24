//! Validated native mouse ABI discovery. No build-specific addresses or RVA fallbacks.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MouseLayout {
    pub position: usize,
    pub click_count: usize,
    pub button: usize,
    pub control: usize,
    pub alt: usize,
    pub shift: usize,
    pub platform: usize,
    pub function: usize,
    pub first_mouse: usize,
    pub bytes: usize,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElementIdLayout {
    pub offset: usize,
    pub name_tag: u8,
    pub shared: usize,
    pub bytes: usize,
}
/// Validate the native Div::id(&'static str) setter, then use its identical owned SharedString
/// representation for dynamic IDs. This avoids interning every message ID for process lifetime.
pub fn element_id(
    image: &Image<'_>,
    setter: usize,
    accessor: usize,
    div_size: usize,
    interactivity_size: usize,
) -> Result<ElementIdLayout, String> {
    let lines = function_lines(image, setter).ok_or("native Div ID setter unavailable")?;
    if !lines
        .iter()
        .any(|l| l.text.starts_with("call ") && l.target == Some(accessor))
        || !lines
            .iter()
            .any(|l| l.text == format!("mov r8d,{div_size:X}h"))
    {
        return Err("native Div ID builder relationship changed".into());
    }
    let offset = lines
        .iter()
        .find(|l| l.text.starts_with("cmp byte ptr [rcx+") && l.text.ends_with(",0FFh"))
        .and_then(|l| disp(&l.text, "rcx"))
        .ok_or("native ElementId slot unavailable")?;
    let byte_stores = lines
        .iter()
        .filter_map(|l| {
            let rest = l.text.strip_prefix("mov byte ptr ")?;
            let (slot, value) = rest.split_once(',')?;
            Some((
                stack_slot(slot)?,
                u8::from_str_radix(value.trim_end_matches('h'), 16).ok()?,
            ))
        })
        .collect::<Vec<_>>();
    let (base, name_tag) = byte_stores
        .iter()
        .copied()
        .find(|&(at, _)| byte_stores.contains(&(at + 8, 0x18)))
        .ok_or("native ElementId SharedString name variant unavailable")?;
    if !lines
        .iter()
        .any(|l| store_slot(&l.text, "r8") == Some(base + 16))
        || !lines
            .iter()
            .any(|l| store_slot(&l.text, "r9") == Some(base + 24))
        || ![
            "mov [rcx+20h],rax",
            "movups [rcx+10h],xmm1",
            "movups [rcx],xmm0",
        ]
        .iter()
        .all(|s| lines.iter().any(|l| l.text == *s))
        || offset + 40 > interactivity_size
    {
        return Err("native ElementId ownership/layout changed".into());
    }
    Ok(ElementIdLayout {
        offset,
        name_tag,
        shared: 8,
        bytes: 40,
    })
}
fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize)
}
/// Resolve an imported function via its original thunk/name table, retained in loaded PE images.
pub fn import_slot(image: &Image<'_>, dll: &str, name: &str) -> Result<usize, String> {
    let base = image.pdata.ok_or("native input requires a PE64 image")?.0;
    let mut slots = Vec::new();
    let mut spellings = vec![dll.to_owned(), dll.to_lowercase(), dll.to_uppercase()];
    spellings.sort_unstable();
    spellings.dedup();
    for spelling in spellings {
        let mut dll_name = spelling.into_bytes();
        dll_name.push(0);
        for anchor in image.find_bytes(&dll_name) {
            let Some(relative) = anchor.checked_sub(base).and_then(|v| u32::try_from(v).ok())
            else {
                continue;
            };
            for segment in image.segments.iter().filter(|s| !s.executable) {
                // Search the four-byte Name RVA first instead of comparing every 20-byte window.
                // Advance by one after each match to preserve overlapping legacy candidates too.
                let relative_bytes = relative.to_le_bytes();
                let finder = memchr::memmem::Finder::new(&relative_bytes);
                let mut after = 0;
                while let Some(at) = finder.find(&segment.bytes[after..]) {
                    let field = after + at;
                    after = field + 1;
                    let Some(start) = field.checked_sub(12) else {
                        continue;
                    };
                    let Some(descriptor) = segment.bytes.get(start..start + 20) else {
                        continue;
                    };
                    let Some(original) = u32_at(descriptor, 0).and_then(|r| base.checked_add(r))
                    else {
                        continue;
                    };
                    let Some(first) = u32_at(descriptor, 16).and_then(|r| base.checked_add(r))
                    else {
                        continue;
                    };
                    if original == base || first == base {
                        continue;
                    }
                    for index in 0..4096 {
                        let Some(entry) = image.read_usize(original + index * 8) else {
                            break;
                        };
                        if entry == 0 {
                            break;
                        }
                        if entry >> 63 != 0 {
                            continue;
                        }
                        let Some(address) = base.checked_add(entry).and_then(|a| a.checked_add(2))
                        else {
                            continue;
                        };
                        if image.read(address, name.len() + 1).is_some_and(|b| {
                            b[..name.len()] == *name.as_bytes() && b[name.len()] == 0
                        }) {
                            slots.push(first + index * 8);
                        }
                    }
                }
            }
        }
    }
    slots.sort_unstable();
    slots.dedup();
    match slots.as_slice() {
        [slot] => Ok(*slot),
        _ => Err(format!(
            "{dll}!{name} has {} validated IAT slots",
            slots.len()
        )),
    }
}
fn stack_slot(text: &str) -> Option<i32> {
    let content = text.strip_prefix("[rbp")?.strip_suffix(']')?;
    if content.is_empty() {
        return Some(0);
    }
    let sign = if content.starts_with('-') {
        -1
    } else if content.starts_with('+') {
        1
    } else {
        return None;
    };
    let value = content.get(1..)?.trim_end_matches('h');
    i32::from_str_radix(value, 16).ok().map(|v| sign * v)
}
fn store_slot(line: &str, value: &str) -> Option<i32> {
    let target = line
        .strip_prefix("mov ")?
        .strip_suffix(&format!(",{value}"))?;
    stack_slot(target)
}
fn relative(at: i32, base: i32) -> Option<usize> {
    usize::try_from(at.checked_sub(base)?).ok()
}
/// Derive the event layout from the real Win32 constructor, and validate every relationship.
pub fn mouse(image: &Image<'_>) -> Result<MouseLayout, String> {
    mouse_scanned(&ReferenceScan::legacy(image))
}
pub fn mouse_scanned(image: &ReferenceScan<'_, '_>) -> Result<MouseLayout, String> {
    if image.find_bytes(b"account-loading").is_empty() {
        return crate::input_mouse_current::locate_scanned(image).map(|metadata| metadata.layout);
    }
    let keystate = import_slot(image, "user32.dll", "GetKeyState")?;
    let mut found = Vec::new();
    for reference in image.code_refs(keystate..keystate + 1) {
        let Some((start, end)) = image.function_bounds(reference.function) else {
            continue;
        };
        if !(0x100..=0x600).contains(&(end - start)) {
            continue;
        }
        let Some(code) = image.read(start, end - start) else {
            continue;
        };
        let lines = x86::disasm(code, start, usize::MAX);
        if ![
            "mov ecx,11h",
            "mov ecx,12h",
            "mov ecx,10h",
            "mov ecx,5Bh",
            "mov ecx,5Ch",
        ]
        .iter()
        .all(|want| lines.iter().any(|line| line.text == *want))
        {
            continue;
        }
        let Some(tag) = lines.iter().find_map(|line| {
            line.text
                .strip_prefix("mov dword ptr ")
                .and_then(|s| s.strip_suffix(",0Ah"))
                .and_then(stack_slot)
        }) else {
            continue;
        };
        let Some(position) = lines.iter().find_map(|line| {
            line.text
                .strip_prefix("movlps ")
                .and_then(|s| s.strip_suffix(",xmm0"))
                .and_then(stack_slot)
        }) else {
            continue;
        };
        let Some(count) = lines.iter().find_map(|line| store_slot(&line.text, "r14")) else {
            continue;
        };
        let Some(button) = lines.iter().find_map(|line| store_slot(&line.text, "bl")) else {
            continue;
        };
        let Some(modifiers) = lines.iter().find_map(|line| store_slot(&line.text, "r15d")) else {
            continue;
        };
        let Some(tail) = lines.iter().find_map(|line| {
            line.text
                .strip_prefix("mov word ptr ")
                .and_then(|s| s.strip_suffix(",0"))
                .and_then(stack_slot)
        }) else {
            continue;
        };
        let payload = tag + 8;
        // Full control/alt/shift/platform packing, native click tracker return, and native Left=2
        // fallback distinguish mouse-down from move/up/scroll constructors with similar fields.
        if position != payload
            || count != payload + 8
            || button != payload + 16
            || modifiers != payload + 17
            || tail != payload + 21
            || !lines.iter().any(|line| line.text == "mov r14,rax")
            || !lines.iter().any(|line| line.text == "cmp bl,2")
            || !lines.iter().any(|line| line.text == "shl eax,18h")
            || !lines.iter().any(|line| line.text == "and r12d,8000h")
        {
            continue;
        }
        let layout = MouseLayout {
            position: relative(position, payload).unwrap_or(usize::MAX),
            click_count: relative(count, payload).unwrap_or(usize::MAX),
            button: relative(button, payload).unwrap_or(usize::MAX),
            control: relative(modifiers, payload).unwrap_or(usize::MAX),
            alt: relative(modifiers + 1, payload).unwrap_or(usize::MAX),
            shift: relative(modifiers + 2, payload).unwrap_or(usize::MAX),
            platform: relative(modifiers + 3, payload).unwrap_or(usize::MAX),
            function: relative(tail, payload).unwrap_or(usize::MAX),
            first_mouse: relative(tail + 1, payload).unwrap_or(usize::MAX),
            bytes: 24,
        };
        found.push((start, layout));
    }
    found.sort_unstable_by_key(|(start, _)| *start);
    found.dedup_by_key(|(start, _)| *start);
    match found.as_slice() {
        [(_, layout)] => Ok(*layout),
        _ => Err(format!(
            "MouseDownEvent has {} validated constructors",
            found.len()
        )),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_slots_require_signed_hex_offsets() {
        assert_eq!(stack_slot("[rbp-58h]"), Some(-88));
        assert_eq!(stack_slot("[rbp+20h]"), Some(32));
        assert_eq!(stack_slot("[rax+8]"), None);
        assert_eq!(stack_slot("[rbp+rax]"), None);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClickLayout {
    pub up: usize,
    pub down: usize,
    pub marker: usize,
    pub bytes: usize,
    pub listeners: usize,
}
fn function_lines(image: &Image<'_>, address: usize) -> Option<Vec<x86::Line>> {
    let (a, b) = image.function_bounds(address)?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn disp(text: &str, register: &str) -> Option<usize> {
    let prefix = format!("[{register}+");
    let start = text.find(&prefix)? + prefix.len();
    let rest = text.get(start..)?;
    let end = rest.find(']')?;
    usize::from_str_radix(rest[..end].trim_end_matches('h'), 16).ok()
}
fn rc_forwarder(image: &Image<'_>, address: usize) -> bool {
    image.read(address, 32).is_some_and(|code| {
        let lines = x86::disasm(code, address, 9);
        [
            "mov r10,[rcx]",
            "mov rax,[rcx+8]",
            "mov rcx,[rax+10h]",
            "mov rax,[rax+28h]",
        ]
        .iter()
        .zip(&lines)
        .all(|(want, line)| line.text == *want)
    })
}
/// Locate the completed-click Rc list independently of phase-based mouse/key Box listeners.
#[allow(
    dead_code,
    reason = "Original scanner entry retained for offline locator checks"
)]
pub fn clicks(
    image: &Image<'_>,
    accessor: usize,
    interactivity_size: usize,
    mouse: MouseLayout,
) -> Result<ClickLayout, String> {
    clicks_scanned(
        &ReferenceScan::legacy(image),
        accessor,
        interactivity_size,
        mouse,
    )
}
pub fn clicks_scanned(
    image: &ReferenceScan<'_, '_>,
    accessor: usize,
    interactivity_size: usize,
    mouse: MouseLayout,
) -> Result<ClickLayout, String> {
    let key_state = import_slot(image, "user32.dll", "GetKeyState")?;
    let mut up_constructors = Vec::new();
    for reference in image.code_refs(key_state..key_state + 1) {
        let Some(lines) = function_lines(image, reference.function) else {
            continue;
        };
        if ![
            "mov ecx,11h",
            "mov ecx,12h",
            "mov ecx,10h",
            "mov ecx,5Bh",
            "mov ecx,5Ch",
        ]
        .iter()
        .all(|want| lines.iter().any(|line| line.text == *want))
        {
            continue;
        }
        let Some(tag) = lines.iter().find_map(|line| {
            line.text
                .strip_prefix("mov dword ptr ")
                .and_then(|s| s.strip_suffix(",0Bh"))
                .and_then(stack_slot)
        }) else {
            continue;
        };
        let payload = tag + 8;
        let position = lines.iter().find_map(|line| {
            line.text
                .strip_prefix("movlps ")
                .and_then(|s| s.strip_suffix(",xmm0"))
                .and_then(stack_slot)
        });
        let count = lines.iter().find_map(|line| {
            line.text
                .strip_prefix("mov qword ptr ")
                .and_then(|s| s.strip_suffix(",1"))
                .and_then(stack_slot)
        });
        let button = lines.iter().find_map(|line| store_slot(&line.text, "r14b"));
        let modifiers = lines.iter().find_map(|line| store_slot(&line.text, "r15d"));
        if position == Some(payload + mouse.position as i32)
            && count == Some(payload + mouse.click_count as i32)
            && button == Some(payload + mouse.button as i32)
            && modifiers == Some(payload + mouse.control as i32)
        {
            up_constructors.push(reference.function);
        }
    }
    up_constructors.sort_unstable();
    up_constructors.dedup();
    if up_constructors.len() != 1 {
        return Err(format!(
            "MouseUpEvent has {} validated constructors",
            up_constructors.len()
        ));
    }
    // Rust reuses MouseDown.first_mouse's two-value bool niche for Keyboard=2. Since
    // independent callback readers put that marker after one whole MouseUp, down is second.
    let marker = mouse.bytes + mouse.first_mouse;
    let marker_byte = u8::try_from(marker).map_err(|_| "click marker exceeds native disp8")?;
    let mut readers = image
        .find_bytes(&[0x80, 0x7a, marker_byte, 2])
        .into_iter()
        .filter(|at| image.is_code(*at))
        .filter_map(|at| image.function_bounds(at).map(|(a, _)| a))
        .collect::<Vec<_>>();
    readers.sort_unstable();
    readers.dedup();
    if readers.len() < 3 {
        return Err("completed ClickEvent niche lacks independent native readers".into());
    }
    let mut offsets = Vec::new();
    for reference in image.code_refs(accessor..accessor + 1) {
        let Some(lines) = function_lines(image, reference.function) else {
            continue;
        };
        let Some(at) = lines
            .iter()
            .position(|line| line.addr == reference.line.addr)
        else {
            continue;
        };
        let region = &lines[at + 1..lines.len().min(at + 90)];
        let Some(register) = region
            .iter()
            .take(3)
            .find_map(|line| line.text.strip_prefix("mov ")?.strip_suffix(",rax"))
        else {
            continue;
        };
        for (index, line) in region.iter().enumerate() {
            let Some(table) = line.target.filter(|_| line.text.starts_with("lea r14,[")) else {
                continue;
            };
            let Some(call) = image.read_usize(table + 0x28) else {
                continue;
            };
            if !rc_forwarder(image, call) {
                continue;
            }
            let Some(cap) = region[index + 1..].iter().take(10).find_map(|line| {
                line.text
                    .starts_with("cmp ")
                    .then(|| disp(&line.text, register))
                    .flatten()
            }) else {
                continue;
            };
            if cap + 24 > interactivity_size {
                continue;
            }
            let ptr_read = format!("mov rax,[{register}+{:X}h]", cap + 8);
            let len_store = format!("mov [{register}+{:X}h],rbx", cap + 16);
            if !region[index + 1..]
                .iter()
                .take(35)
                .any(|line| line.text == ptr_read)
                || !region[index + 1..]
                    .iter()
                    .take(35)
                    .any(|line| line.text == len_store)
            {
                continue;
            }
            let ones = region[..index]
                .iter()
                .filter(|line| {
                    line.text.starts_with("mov qword ptr [rbp+") && line.text.ends_with("],1")
                })
                .count();
            if ones < 2 {
                continue;
            }
            offsets.push(cap);
        }
    }
    offsets.sort_unstable();
    offsets.dedup();
    let [listeners] = offsets.as_slice() else {
        return Err(format!(
            "native completed-click list has {} validated candidates",
            offsets.len()
        ));
    };
    Ok(ClickLayout {
        up: 0,
        down: mouse.bytes,
        marker,
        bytes: mouse.bytes * 2,
        listeners: *listeners,
    })
}

/// Discover Window.default_prevented independently from App.propagate_event, using native
/// keyboard button activation and the Window event dispatch reset/result paths.
pub fn default_prevented(image: &ReferenceScan<'_, '_>, propagate: usize) -> Result<usize, String> {
    const PAIR: phoenix_hook::pattern::Pattern =
        phoenix_hook::pattern::Pattern::new("C6 81 ?? ?? ?? ?? 01 C6 86 ?? ?? ?? ?? 00");
    let mut fields = Vec::new();
    for at in image.scan(PAIR) {
        let Some((start, _)) = image.function_bounds(at) else {
            continue;
        };
        let Some(lines) = function_lines(image, start) else {
            continue;
        };
        if ![
            "test r8b,r8b",
            "cmp qword ptr [rdx+10h],5",
            "mov r8d,65746E65h",
            "mov r8d,63617073h",
        ]
        .iter()
        .all(|want| lines.iter().any(|line| line.text == *want))
        {
            continue;
        }
        let Some(index) = lines
            .iter()
            .position(|line| line.addr == at.saturating_sub(1))
        else {
            continue;
        };
        let Some(offset) = disp(&lines[index].text, "r9") else {
            continue;
        };
        if lines.get(index + 1).is_none_or(|line| {
            disp(&line.text, "rsi") != Some(propagate) || !line.text.ends_with(",0")
        }) {
            continue;
        }
        if offset >= 0x10000 {
            continue;
        }
        let (app, window) = (
            u32::try_from(propagate)
                .map_err(|_| "App propagation offset too large")?
                .to_le_bytes(),
            u32::try_from(offset)
                .map_err(|_| "Window default flag too large")?
                .to_le_bytes(),
        );
        let reset = [
            &[0x41, 0xc6, 0x85][..],
            &app,
            &[1, 0x41, 0xc6, 0x84, 0x24],
            &window,
            &[0],
        ]
        .concat();
        let verified = image
            .find_bytes(&reset)
            .into_iter()
            .filter(|at| image.is_code(*at))
            .any(|reset| {
                function_lines(image, reset).is_some_and(|body| {
                    body.iter().take(30).any(|line| line.text == "mov r13,r8")
                        && body.iter().take(30).any(|line| line.text == "mov r12,rcx")
                        && body
                            .iter()
                            .any(|line| line.text == format!("mov bl,[r13+{propagate:X}h]"))
                        && body
                            .iter()
                            .any(|line| line.text == format!("mov sil,[rax+{offset:X}h]"))
                })
            });
        if verified {
            fields.push(offset);
        }
    }
    fields.extend(current_default_prevented(image, propagate));
    if fields.is_empty() {
        fields.extend(default_prevented_101989(image, propagate));
    }
    fields.sort_unstable();
    fields.dedup();
    match fields.as_slice() {
        [offset] => Ok(*offset),
        _ => Err(format!(
            "Window.default_prevented has {} validated fields",
            fields.len()
        )),
    }
}

fn current_default_prevented(image: &Image<'_>, propagate: usize) -> Vec<usize> {
    use phoenix_hook::pattern::Pattern;
    let has = |lines: &[x86::Line], text: &str| lines.iter().any(|line| line.text == text);
    let mut fields = Vec::new();
    for at in image.scan(Pattern::new("C6 86 ?? ?? ?? ?? 01 C6 87 ?? ?? ?? ?? 00")) {
        let Some(lines) = function_lines(image, at) else {
            continue;
        };
        let Some(index) = lines.iter().position(|line| line.addr == at) else {
            continue;
        };
        let Some(offset) = disp(&lines[index].text, "rsi") else {
            continue;
        };
        if offset >= 0x10000
            || lines.get(index + 1).is_none_or(|line| {
                disp(&line.text, "rdi") != Some(propagate) || !line.text.ends_with(",0")
            })
            || ![
                "push r15",
                "push r14",
                "push r12",
                "push rsi",
                "push rdi",
                "push rbx",
                "sub rsp,28h",
                "test r8b,r8b",
                "mov rsi,r9",
                "mov rdi,[rsp+80h]",
                "cmp qword ptr [rdx+10h],5",
                "mov r9d,65746E65h",
                "xor r10d,72h",
                "mov r9d,63617073h",
                "xor edx,65h",
            ]
            .iter()
            .all(|text| has(&lines, text))
        {
            continue;
        }
        // Independent six-argument typed keyboard-click callback: Window is the fifth
        // argument, not the action phase. It refuses already-prevented Enter/Space clicks.
        let mut read_pattern = vec![0x80, 0xbe];
        read_pattern.extend_from_slice(&(offset as u32).to_le_bytes());
        read_pattern.push(0);
        let reader = image.find_bytes(&read_pattern).into_iter().any(|at| {
            let Some(reader) = function_lines(image, at) else {
                return false;
            };
            [
                "mov esi,r9d",
                "test sil,sil",
                "sub rsp,0D0h",
                "lea rbp,[rsp+80h]",
                "mov rsi,[rbp+0B0h]",
                "cmp qword ptr [rbx+10h],5",
                "mov ecx,65746E65h",
                "xor edx,72h",
                "mov ecx,63617073h",
                "xor eax,65h",
            ]
            .iter()
            .all(|text| has(&reader, text))
                && has(&reader, &format!("cmp byte ptr [rsi+{offset:X}h],0"))
        });
        if !reader {
            continue;
        }
        // Native input coordinator independently resets the same flag, then returns its
        // result separately from App propagation. The saved Window must be incoming RCX.
        let mut reset_pattern = vec![0x41, 0xc6, 0x87];
        reset_pattern.extend_from_slice(&(offset as u32).to_le_bytes());
        reset_pattern.push(0);
        let reset = image.find_bytes(&reset_pattern).into_iter().any(|at| {
            let Some(body) = function_lines(image, at) else {
                return false;
            };
            let Some(i) = body.iter().position(|line| line.addr == at) else {
                return false;
            };
            let Some(saved) = body[..i]
                .iter()
                .rev()
                .take(6)
                .find_map(|line| line.text.strip_prefix("mov r15,").and_then(stack_slot))
            else {
                return false;
            };
            i > 0
                && body[i - 1].text == format!("mov byte ptr [rdi+{propagate:X}h],1")
                && body.iter().take(32).any(|line| line.text == "mov rdi,r8")
                && has(
                    &body[..32.min(body.len())],
                    &format!("mov [rbp+{saved:X}h],rcx"),
                )
                && body.windows(3).any(|window| {
                    window[0].text == format!("mov bl,[rdi+{propagate:X}h]")
                        && window[1].text == format!("mov rax,[rbp+{saved:X}h]")
                        && window[2].text == format!("movzx esi,byte ptr [rax+{offset:X}h]")
                })
        });
        if reset {
            fields.push(offset);
        }
    }
    fields
}

fn default_prevented_101989(image: &ReferenceScan<'_, '_>, propagate: usize) -> Option<usize> {
    use crate::native_layout_read::pinned;

    const WINDOW: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui/src\\window.rs";
    const PREVENTED: usize = 0x43c7;
    if propagate != 0x5f8 {
        return None;
    }
    // The Window dispatcher saves incoming RCX and App, initializes the two
    // flags separately and reads both after ordinary event handling.
    let mut dispatch = image
        .source_code_refs(WINDOW, 1942, 34)
        .into_iter()
        .map(|r| r.function)
        .collect::<Vec<_>>();
    dispatch.sort_unstable();
    dispatch.dedup();
    let [dispatch] = dispatch.as_slice() else {
        return None;
    };
    // 2.0.102170 keeps every 101989 size, signature and field. Only
    // relocated call and data displacements change the three bodies.
    let [_, writer_digest, reader_digest] = [
        [
            "c70a2ecb4b27373c55b96174d68045d15be376b8ac7fcd7c7acb4b206c3a2c9d",
            "0a52392308d276c801de02ed7d2fef4766dac66c0cc937c20f88ad0ca0a809af",
            "96bc6b1a4eda7db6b99803cf9fdeead02ab5a6d79852c329c7a943311f7ceac6",
        ],
        [
            "ba247b8af78fc510838d3aa476b2f8388e36f442f533d877b7c15569fd147a6f",
            "ed0c1a6bc804d59bfbcf5337740d3ebaa0e9ac0e333505e692138e28b0cf71c0",
            "4718e675ab328c3922329b417ef6a4c0b1774bd442956b23f098ff1295f5747f",
        ],
    ]
    .into_iter()
    .find(|pins| pinned(image, *dispatch, 0x3fb2, pins[0]).is_some())?;

    // The Enter/Space handler marks Window and stops App propagation. Its
    // independent keyboard-click consumer tests the same Window flag before
    // dispatching and takes that Window from its fifth callback argument.
    let writer = b"\xc6\x87\xc7\x43\x00\x00\x01\xc6\x86\xf8\x05\x00\x00\x00";
    let reader = b"\x80\xbe\xc7\x43\x00\x00\x00";
    for (signature, offset, length, digest) in [
        (writer.as_slice(), 0x70, 0xd5, writer_digest),
        (reader.as_slice(), 0x70, 0x339, reader_digest),
    ] {
        let mut owners = image
            .find_bytes(signature)
            .into_iter()
            .filter_map(|site| site.checked_sub(offset))
            .filter(|&owner| pinned(image, owner, length, digest).is_some());
        if owners.next().is_none() || owners.next().is_some() {
            return None;
        }
    }
    Some(PREVENTED)
}
