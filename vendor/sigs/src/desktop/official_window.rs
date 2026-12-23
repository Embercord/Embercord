//! Win64 GPUI redraw profiles, joined to the registered procedure and Rc owner.
use super::*;
use phoenix_hook::x86;

#[derive(Debug)]
pub struct Refresh {
    pub procedure: usize,
    /// Native validation field offset. Zero denotes the positively proved public WM_PAINT path.
    pub offset: usize,
    pub ownership_slot_witness: usize,
}

fn field(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    text.strip_prefix(prefix)?
        .strip_suffix(suffix)
        .and_then(|value| usize::from_str_radix(value, 16).ok())
}

fn registered(image: &Image<'_>, procedure: usize, register: Option<usize>) -> bool {
    let wide: Vec<_> = "Zed::Window\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let names = image.find_bytes(&wide);
    for load in lea_refs(image, procedure) {
        let Some((start, _)) = image.function_bounds(load) else {
            continue;
        };
        let Ok(bytes) = function_code(image, start, "window class registration") else {
            continue;
        };
        if bytes.len() > 0x800 {
            continue;
        }
        let lines = phoenix_hook::x86::disasm(bytes, start, usize::MAX);
        let Some(at) = lines.iter().position(|line| {
            line.addr == load
                && line.target == Some(procedure)
                && line.text.starts_with("lea rax,[")
        }) else {
            continue;
        };
        let Some(function_slot) = lines
            .get(at + 1)
            .and_then(|line| field(&line.text, "mov [rsp+", "h],rax"))
        else {
            continue;
        };
        if function_slot < 8 {
            continue;
        }
        for w in lines.windows(4) {
            if w[0].text.starts_with("lea rax,[")
                && w[0].target.is_some_and(|target| names.contains(&target))
                && field(&w[1].text, "mov [rsp+", "h],rax") == Some(function_slot + 0x38)
                && field(&w[2].text, "lea rcx,[rsp+", "h]") == Some(function_slot - 8)
                && w[3].text.starts_with("call qword ptr [")
                && register.is_none_or(|slot| indirect(&w[3], slot))
            {
                return true;
            }
        }
    }
    false
}

pub fn locate(image: &Image<'_>) -> Found<Refresh> {
    if Abi::of(image) != Abi::Win64 {
        return Err("official redraw ABI unsupported".into());
    }
    let pattern = Pattern::new(
        "41 8D 86 FF FB FF FF 83 F8 13 0F 87 ?? ?? ?? ?? B9 D1 1C 08 00 0F A3 C1 0F 83 ?? ?? ?? ?? 48 8B 8D ?? ?? ?? ?? 48 8B 95 ?? ?? ?? ?? 48 3B 91 ?? ?? ?? ?? 0F 85",
    );
    let mut found = Vec::new();
    for at in image.scan(pattern) {
        let Some((start, end)) = image.function_bounds(at) else {
            continue;
        };
        let code = function_code(image, start, "GPUI WndProc")?;
        let lines = phoenix_hook::x86::disasm(code, start, usize::MAX);
        if !ROW_PROLOGUE.find_in(code).starts_with(&[0]) || !registered(image, start, None) {
            continue;
        }
        if !lines.iter().any(|line| line.addr == at) {
            continue;
        }
        let Some(rc_slot) = imm32(image, at + 33) else {
            continue;
        };
        let Some(param_slot) = imm32(image, at + 40) else {
            continue;
        };
        let Some(offset) = imm32(image, at + 47).filter(|offset| (0x400..=0x4000).contains(offset))
        else {
            continue;
        };
        if !lines.windows(3).any(|w| {
            w[0].text == "mov r15,r9" && w[1].text == "mov r12,r8" && w[2].text == "mov rsi,rcx"
        }) {
            continue;
        }
        // GWLP_USERDATA -> boxed Rc -> raw allocation. The Win32 import identity
        // is corroborated by the file's PE import table in the saved research.
        let lookup = lines.windows(8).any(|w| {
            w[0].text == "mov r14d,edx"
                && w[1].text == "mov rcx,rsi"
                && w[2].text == "mov edx,0FFFFFFEBh"
                && w[3].text.starts_with("call qword ptr [")
                && w[4].text == "test rax,rax"
                && w[5].text.starts_with("je ")
                && w[6].text == "mov rdi,rax"
                && w[7].text == "mov rcx,[rax]"
        });
        let saves = lines.windows(2).any(|w| {
            w[0].text == format!("mov [rbp+{param_slot:X}h],r12")
                && w[1].text == format!("mov [rbp+{rc_slot:X}h],rcx")
        });
        if !lookup || !saves {
            continue;
        }
        let outside = rel32_target(image, at + 12);
        if outside != rel32_target(image, at + 26)
            || outside.is_none_or(|target| target < start || target >= end)
        {
            continue;
        }
        // Match the corresponding 0x401..0x414 dispatch. Entry4 is 0x405;
        // the forced-frame call receives Rc.data and the original HWND.
        let Some(index) = lines.iter().position(|line| line.addr == at) else {
            continue;
        };
        let tail = &lines[index..lines.len().min(index + 24)];
        let Some(table) = tail
            .iter()
            .find(|line| line.text.starts_with("lea rcx,["))
            .and_then(|line| line.target)
        else {
            continue;
        };
        let Some(relative) = image.read_u32(table + 4 * 4).map(u32::cast_signed) else {
            continue;
        };
        let Some(force) = table.checked_add_signed(relative as isize) else {
            continue;
        };
        let Some(force_index) = lines.iter().position(|line| line.addr == force) else {
            continue;
        };
        let Some(force_code) = lines.get(force_index..force_index + 4) else {
            continue;
        };
        if force_code[0].text != "mov rcx,r13"
            || force_code[1].text != "mov rdx,rsi"
            || force_code[2].text != "mov r8b,1"
            || !force_code[3].text.starts_with("call ")
            || !tail.iter().any(|line| line.text == "lea r13,[r8+10h]")
        {
            continue;
        }
        found.push(Refresh {
            procedure: start,
            offset,
            ownership_slot_witness: at + 33,
        });
    }
    if found.is_empty() {
        return public_paint(image);
    }
    if found.len() != 1 {
        return Err(format!(
            "official GPUI redraw token matched {}",
            found.len()
        ));
    }
    Ok(found.remove(0))
}

#[derive(Clone, Copy)]
struct PaintImports {
    register: usize,
    user_data: usize,
    visible: usize,
    begin: usize,
    end: usize,
}

/// The original PE import name thunks remain available in mapped and file
/// images even when the loader has resolved the import address table.
fn paint_imports(image: &Image<'_>) -> Found<PaintImports> {
    const NAMES: [&[u8]; 5] = [
        b"RegisterClassW\0",
        b"GetWindowLongPtrW\0",
        b"IsWindowVisible\0",
        b"BeginPaint\0",
        b"EndPaint\0",
    ];
    let (base, _, _) = image.pdata.ok_or("public repaint requires PE64 imports")?;
    let mut matching = Vec::new();
    for name in image.find_bytes(b"user32.dll\0") {
        let Some(rva) = name
            .checked_sub(base)
            .and_then(|rva| u32::try_from(rva).ok())
        else {
            continue;
        };
        let rva = rva.to_le_bytes();
        for segment in image.segments.iter().filter(|segment| !segment.executable) {
            for at in memchr::memmem::find_iter(&segment.bytes, &rva) {
                let Some(descriptor) = at.checked_sub(12).map(|start| segment.addr + start) else {
                    continue;
                };
                let (Some(original), Some(addresses)) =
                    (imm32(image, descriptor), imm32(image, descriptor + 16))
                else {
                    continue;
                };
                if original == 0 || addresses == 0 || original % 8 != 0 || addresses % 8 != 0 {
                    continue;
                }
                let mut slots = [None; 5];
                for index in 0..4096 {
                    let delta = index * 8;
                    let Some(thunk) = image.read_usize(base + original + delta) else {
                        break;
                    };
                    if thunk == 0 {
                        break;
                    }
                    if thunk > u32::MAX as usize {
                        continue;
                    }
                    for (i, imported) in NAMES.iter().enumerate() {
                        if image.read(base + thunk + 2, imported.len()) == Some(*imported) {
                            slots[i] = Some(base + addresses + delta);
                        }
                    }
                }
                if let [
                    Some(register),
                    Some(user_data),
                    Some(visible),
                    Some(begin),
                    Some(end),
                ] = slots
                {
                    matching.push(PaintImports {
                        register,
                        user_data,
                        visible,
                        begin,
                        end,
                    });
                }
            }
        }
    }
    one("official public repaint User32 imports", &matching)
}

fn indirect(line: &x86::Line, slot: usize) -> bool {
    line.len == 6 && line.text.starts_with("call qword ptr [") && line.target == Some(slot)
}

fn direct(line: &x86::Line) -> Option<usize> {
    (line.len == 5 && line.text.starts_with("call "))
        .then_some(line.target)
        .flatten()
}

fn paint_handler(image: &Image<'_>, handler: usize, api: PaintImports) -> bool {
    let Ok(bytes) = function_code(image, handler, "native WM_PAINT handler") else {
        return false;
    };
    let lines = x86::disasm(bytes, handler, usize::MAX);
    let Some(visible) = lines.windows(6).find(|w| {
        w[0].text == "mov rsi,rdx"
            && w[1].text == "mov rdi,rcx"
            && w[2].text == "mov rcx,rdx"
            && indirect(&w[3], api.visible)
            && w[4].text == "test eax,eax"
            && w[5].text.starts_with("je ")
    }) else {
        return false;
    };
    let Some(no_draw) = visible[5].target else {
        return false;
    };
    let Some(paint_pair) = lines.windows(2).find_map(|w| {
        (w[0].addr == no_draw && w[0].text == "mov rcx,rsi")
            .then(|| direct(&w[1]))
            .flatten()
    }) else {
        return false;
    };
    let Ok(pair) = function_code(image, paint_pair, "native paint completion") else {
        return false;
    };
    let pair = x86::disasm(pair, paint_pair, usize::MAX);
    if !pair.windows(10).any(|w| {
        w[0].text == "mov rsi,rcx"
            && w[1].text == "lea rdi,[rbp-60h]"
            && w[2].text == "mov rcx,rdi"
            && direct(&w[3]).is_some()
            && w[4].text == "mov rcx,rsi"
            && w[5].text == "mov rdx,rdi"
            && indirect(&w[6], api.begin)
            && w[7].text == "mov rcx,rsi"
            && w[8].text == "mov rdx,rdi"
            && indirect(&w[9], api.end)
    }) {
        return false;
    }
    let Some(saved) = lines.windows(2).find_map(|w| {
        (w[0].addr == visible[5].addr + visible[5].len
            && w[0].text.starts_with("mov qword ptr [rbp"))
        .then(|| field(&w[1].text, "mov [rbp+", "h],rdi"))
        .flatten()
    }) else {
        return false;
    };
    let mut draws: Vec<_> = lines
        .windows(4)
        .filter_map(|w| {
            (field(&w[0].text, "mov rcx,[rbp+", "h]") == Some(saved)
                && w[1].text == "mov rdx,rsi"
                && w[2].text == "xor r8d,r8d")
                .then(|| direct(&w[3]))
                .flatten()
        })
        .collect();
    draws.sort_unstable();
    draws.dedup();
    let Ok(draw) = one("native public paint draw operation", &draws) else {
        return false;
    };
    let Ok(draw_code) = function_code(image, draw, "native window draw") else {
        return false;
    };
    const FRAME_SOURCE: &[u8] = b"$deferring re-entrant draw of window ";
    prologues(image).frame.at(image, draw)
        && x86::disasm(draw_code, draw, usize::MAX).iter().any(|line| {
            line.text.starts_with("lea rcx,")
                && line.target.is_some_and(|target| {
                    image.read(target, FRAME_SOURCE.len()) == Some(FRAME_SOURCE)
                })
        })
}

fn public_paint(image: &Image<'_>) -> Found<Refresh> {
    let api = paint_imports(image)?;
    let start_args = Pattern::new("4D 89 CE 4C 89 C3 48 89 CE 81 FA 81 00 00 00 0F 85 ?? ?? ?? ??");
    let mut found = Vec::new();
    for args in image.scan(start_args) {
        let Some((start, _)) = image.function_bounds(args) else {
            continue;
        };
        let Ok(bytes) = function_code(image, start, "public paint WndProc") else {
            continue;
        };
        let code = x86::disasm(bytes, start, usize::MAX);
        if !ROW_PROLOGUE.find_in(bytes).starts_with(&[0])
            || !registered(image, start, Some(api.register))
        {
            continue;
        }
        let Some(at) = code.iter().position(|line| line.addr == args) else {
            continue;
        };
        let Some(lookup) = code.get(at + 4).and_then(|branch| branch.target) else {
            continue;
        };
        let Some(owner) = code.windows(23).find(|w| w[0].addr == lookup) else {
            continue;
        };
        if owner[0].text != "mov r15d,edx"
            || owner[1].text != "mov rcx,rsi"
            || owner[2].text != "mov edx,0FFFFFFEBh"
            || !indirect(&owner[3], api.user_data)
            || owner[4].text != "test rax,rax"
            || !owner[5].text.starts_with("je ")
            || owner[6].text != "mov r13,rax"
            || owner[7].text != "mov rcx,[rax]"
            || owner[8].text != "cmp rcx,0FFFFFFFFFFFFFFFFh"
            || !owner[9].text.starts_with("je ")
            || owner[10].text != "mov rax,[rcx]"
            || owner[11].text != "test rax,rax"
            || !owner[12].text.starts_with("je ")
            || owner[9].target != owner[12].target
            || owner[13].text != "inc rax"
            || owner[14].text != "mov [rcx],rax"
            || !owner[15].text.starts_with("je ")
            || field(&owner[16].text, "mov [rbp+", "h],rcx").is_none()
            || owner[17].text != "cmp r15d,82h"
            || !owner[18].text.starts_with("jne ")
            || owner[18].target != Some(owner[22].addr)
            || field(&owner[19].text, "mov rax,[rcx+", "h]").is_none()
            || owner[20].text != "mov rax,[rax+10h]"
            || owner[21].text != "mov byte ptr [rax+10h],1"
        {
            continue;
        }
        let Some(slot) = field(&owner[22].text, "mov [rbp+", "h],rcx") else {
            continue;
        };
        let mut dispatches = code.windows(9).filter_map(|w| {
            (w[0].addr > owner[22].addr
                && w[0].text == "cmp r15d,1FFh"
                && w[1].text.starts_with("jg ")
                && w[2].text == "lea eax,[r15-1]"
                && w[3].text == "cmp eax,112h"
                && w[4].text.starts_with("ja ")
                && w[5].text.starts_with("lea rcx,")
                && w[6].text == "movsxd rax,[rcx+rax*4]"
                && w[7].text == "add rax,rcx"
                && w[8].text == "jmp rax")
                .then_some(w[5].target)
                .flatten()
        });
        let Some(table) = dispatches.next() else {
            continue;
        };
        if dispatches.next().is_some() {
            continue;
        }
        // The table is indexed by (message - 1). WM_PAINT is 0x000F.
        let Some(entry) = image
            .read_u32(table + 14 * 4)
            .and_then(|item| table.checked_add_signed(item.cast_signed() as isize))
        else {
            continue;
        };
        let Some(paint) = code.windows(6).find(|w| w[0].addr == entry) else {
            continue;
        };
        if field(&paint[0].text, "mov rax,[rbp+", "h]") != Some(slot)
            || paint[1].text != "lea rcx,[rax+10h]"
            || paint[2].text != "mov rdx,rsi"
            || paint[4].text != "nop"
            || !paint[5].text.starts_with("jmp ")
        {
            continue;
        }
        let Some(handler) = direct(&paint[3]) else {
            continue;
        };
        let Some(cleanup) = paint[5]
            .target
            .and_then(|to| code.iter().position(|line| line.addr == to))
        else {
            continue;
        };
        let release = code[cleanup..].iter().take(32).collect::<Vec<_>>();
        if !release.windows(2).any(|w| {
            field(&w[0].text, "mov rax,[rbp+", "h]") == Some(slot)
                && w[1].text == "dec qword ptr [rax]"
        }) || !paint_handler(image, handler, api)
        {
            continue;
        }
        found.push((start, owner[22].addr + 3));
    }
    let (procedure, ownership_slot_witness) = one("official public WM_PAINT repaint", &found)?;
    Ok(Refresh {
        procedure,
        offset: 0,
        ownership_slot_witness,
    })
}
