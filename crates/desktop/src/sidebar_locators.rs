//! Native user-settings sidebar discovery. Every address follows installed-image metadata.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    pattern::Pattern,
    x86::{self, Abi},
};
use phoenix_sigs::desktop::Prologues;

#[derive(Clone, Copy, Debug)]
pub struct Sidebar {
    pub render: usize,
    pub group_table: usize,
    pub header_call: usize,
    pub construct_call: usize,
    pub construct: usize,
    pub push: usize,
    pub item_drop: usize,
    pub callback_vtable: usize,
    pub callback: usize,
    pub callback_page_offset: usize,
    pub compound_child_offset: usize,
    pub row_call: usize,
    pub row_push_calls: [usize; 3],
}
fn stack_slot(operand: &str) -> Option<usize> {
    usize::from_str_radix(
        operand
            .strip_prefix("[rbp+")?
            .strip_suffix(']')?
            .trim_end_matches('h'),
        16,
    )
    .ok()
}

#[derive(Clone, Copy, Debug)]
pub struct Scroll {
    pub call: usize,
    pub index_offset: usize,
    pub page_offset: usize,
    pub rectangle_lookup: usize,
}

/// The host computes selected-row geometry before the adapter changes the native Vec.
/// Validate both its final metadata argument and the native consumer's child-index semantics.
pub fn scroll(image: &Image<'_>, sidebar: &Sidebar, page_offset: usize) -> Result<Scroll, String> {
    let render = lines(image, sidebar.render)?;
    let mut final_calls = Vec::new();
    for (site, target) in calls(&render) {
        let Ok(body) = lines(image, target) else {
            continue;
        };
        if has(&body, "mov rax,[rax+1D0h]") && has(&body, "mov [rsp+48h],r14") {
            for expected in [
                "mov r14,[rbp+0B8h]",
                "mov r15,[rbp+90h]",
                "mov rcx,[rbp+0B0h]",
                "mov rdx,[rbp+0A8h]",
                "movss xmm0,[rbp+0A0h]",
                "mov r8,[rbp+98h]",
                "mov [rsp+38h],rdx",
            ] {
                if !has(&body, expected) {
                    return Err(format!("sidebar final render ABI changed: {expected}"));
                }
            }
            final_calls.push(site);
        }
    }
    let call = one("final sidebar frame render", &final_calls)?;
    let at = render
        .iter()
        .position(|line| line.addr == call)
        .ok_or("frame call disappeared")?;
    let before = &render[at.saturating_sub(45)..at];
    let metadata = render[..at]
        .iter()
        .rev()
        .find_map(|line| line.text.strip_prefix("lea rbx,").and_then(stack_slot))
        .ok_or("selection metadata pointer missing")?;
    if !has(before, "mov [rsp+38h],rbx")
        || !has(before, "movss [rsp+30h],xmm1")
        || !has(before, "mov [rsp+40h],rax")
        || !has(before, "mov [rsp+48h],rax")
    {
        return Err("final sidebar frame stack arguments changed".into());
    }
    let mut indices = Vec::new();
    for pair in before.windows(2) {
        let Some(source) = pair[0].text.strip_prefix("mov rax,").and_then(stack_slot) else {
            continue;
        };
        if pair[1].text == format!("mov [rbp+{:0X}h],rax", metadata + 8) {
            indices.push(source);
        }
    }
    let index_slot = one("selected native item index slot", &indices)?;
    let construct_at = render
        .iter()
        .position(|line| line.addr == sidebar.construct_call)
        .ok_or("Vec constructor call missing")?;
    let len_slot = render[..construct_at]
        .windows(3)
        .rev()
        .find_map(|window| {
            let slot = window[0]
                .text
                .strip_prefix("mov rax,")
                .and_then(stack_slot)?;
            (window[1].text.starts_with("lea r9,[rbp+") && window[2].text == "mov [r9+10h],rax")
                .then_some(slot)
        })
        .ok_or("native item Vec length move missing")?;
    if !render.windows(3).any(|window| {
        window[0].text.strip_prefix("mov rax,").and_then(stack_slot) == Some(len_slot)
            && window[1].text.starts_with("cmp dword ptr [rbp+")
            && window[1].text.ends_with(",1")
            && window[2]
                .text
                .strip_prefix("mov ")
                .and_then(|operand| operand.strip_suffix(",rax"))
                .and_then(stack_slot)
                == Some(index_slot)
    }) || !before.windows(2).any(|pair| {
        pair[0].text == format!("mov al,[r13+{page_offset:0X}h]")
            && pair[1].text == format!("mov [rbp+{:0X}h],al", metadata + 16)
    }) {
        return Err("selected item index/page dataflow changed".into());
    }
    // Native sidebar frame: stores the page, then captures Option<usize>, child index,
    // scroll handles and mode in a boxed layout callback.
    const FRAME: Pattern = Pattern::new("44 3A 42 13 75 ?? 4C 8B 73 08 EB ??");
    let mut readers = Vec::new();
    for hit in image.scan(FRAME) {
        let body = lines(image, hit)?;
        if !has(&body, "mov [r8],rdi")
            || !has(&body, "mov [r8+8],rcx")
            || !has(&body, "mov rcx,[rbp+150h]")
        {
            continue;
        }
        for (_, target) in calls(&body) {
            let Ok(boxed) = lines(image, target) else {
                continue;
            };
            if !has(&boxed, "push 28h") || !has(&boxed, "mov [rsi+10h],rax") {
                continue;
            }
            let Some(vtable) = boxed.windows(2).find_map(|pair| {
                (pair[0].text.starts_with("lea rax,[") && pair[1].text == "mov [rsi+18h],rax")
                    .then_some(pair[0].target)
                    .flatten()
            }) else {
                continue;
            };
            if image.read_usize(vtable + 8) != Some(0x28)
                || image.read_usize(vtable + 16) != Some(8)
            {
                continue;
            }
            let Some(callback) = image.read_usize(vtable + 32) else {
                continue;
            };
            if image.read_usize(vtable + 40) != Some(callback) {
                continue;
            }
            let callback = lines(image, callback)?;
            if !has(&callback, "mov r8,[rbx]") || !has(&callback, "mov r9,[rbx+8]") {
                continue;
            }
            for (_, target) in calls(&callback) {
                let Ok(layout) = lines(image, target) else {
                    continue;
                };
                if !has(&layout, "cmp r8,1") || !has(&layout, "mov r14,r9") {
                    continue;
                }
                for (_, target) in calls(&layout) {
                    let Ok(rectangles) = lines(image, target) else {
                        continue;
                    };
                    if has(&rectangles, "cmp r8,[rax+28h]")
                        && has(&rectangles, "shl r8,4")
                        && has(&rectangles, "movups xmm0,[r9+r8]")
                    {
                        readers.push(target);
                    }
                }
            }
        }
    }
    readers.sort_unstable();
    readers.dedup();
    let rectangle_lookup = one("native selected child rectangle lookup", &readers)?;
    Ok(Scroll {
        call,
        index_offset: 8,
        page_offset: 16,
        rectangle_lookup,
    })
}

/// Discover familiar tab icons from the installed Icon enum's validated name formatter.
/// This is optional: a changed icon map must not invalidate the ownership-safe sidebar adapter.
pub fn icons(image: &Image<'_>) -> Result<[u16; 6], String> {
    icons_scanned(&ReferenceScan::legacy(image))
}

pub fn icons_scanned(image: &ReferenceScan<'_, '_>) -> Result<[u16; 6], String> {
    const FORMATTER: Pattern = Pattern::new(
        "48 89 D0 0F B7 09 C1 E1 03 48 8D 15 ?? ?? ?? ?? 4C 8B 04 11 48 8D 15 ?? ?? ?? ?? 48 8B 14 11 48 89 C1 E9 ?? ?? ?? ??",
    );
    let mut results = Vec::new();
    for anchor in image.find_bytes(b"PaintbrushThickPaintbrushThickMinus") {
        for slot in image.find_bytes(&anchor.to_le_bytes()) {
            let mut base = slot;
            for _ in 0..4096 {
                let Some(previous) = base.checked_sub(8) else {
                    break;
                };
                let Some(pointer) = image.read_usize(previous) else {
                    break;
                };
                if !image
                    .read(pointer, 1)
                    .is_some_and(|bytes| bytes[0].is_ascii_alphabetic())
                {
                    break;
                }
                base = previous;
            }
            // Icon formatters can be leaf functions without unwind entries. Keep this exact
            // raw-displacement query; indexed function references cannot cover that domain.
            for (field, _) in image.rip_refs(base..base + 1) {
                let Some(from) = field.checked_sub(32) else {
                    continue;
                };
                let Some(window) = image.read(from, 72) else {
                    continue;
                };
                for at in FORMATTER.find_in(window) {
                    let address = from + at;
                    let formatter = x86::disasm(
                        image.read(address, 39).ok_or("icon formatter unmapped")?,
                        address,
                        9,
                    );
                    if formatter.len() != 9 || formatter[5].target != Some(base) {
                        continue;
                    }
                    let Some(lengths) = formatter[3].target else {
                        continue;
                    };
                    let Some(span) = base.checked_sub(lengths) else {
                        continue;
                    };
                    if span % 8 != 0 || !(32..=4096).contains(&(span / 8)) {
                        continue;
                    }
                    let count = span / 8;
                    let mut names = Vec::with_capacity(count);
                    for index in 0..count {
                        let Some(pointer) = image.read_usize(base + index * 8) else {
                            break;
                        };
                        let Some(len) = image.read_usize(lengths + index * 8) else {
                            break;
                        };
                        if !(1..=64).contains(&len) {
                            break;
                        }
                        let Some(bytes) = image.read(pointer, len) else {
                            break;
                        };
                        if !bytes.iter().all(u8::is_ascii_alphanumeric) {
                            break;
                        }
                        let Ok(name) = std::str::from_utf8(bytes) else {
                            break;
                        };
                        names.push(name);
                    }
                    if names.len() != count || names.first() != Some(&"A") {
                        continue;
                    }
                    // The settings rows must consume this same u16 enum space. Validate their
                    // dynamically discovered icon lookup against the native page lists.
                    let sidebar = locate(image)?;
                    let render = lines(image, sidebar.render)?;
                    let icon_tables = render
                        .windows(2)
                        .filter(|pair| {
                            pair[0].text.starts_with("lea rax,[")
                                && pair[1].text == "movzx r9d,word ptr [rax+rdi*2]"
                        })
                        .filter_map(|pair| pair[0].target)
                        .collect::<Vec<_>>();
                    let Ok(page_icons) = one("page icon table", &icon_tables) else {
                        continue;
                    };
                    let mut native_icons = Vec::new();
                    let mut valid = true;
                    for group in 0..6 {
                        let descriptor = sidebar.group_table + group * 0x40;
                        let Some(pages) = image.read_usize(descriptor + 0x30) else {
                            valid = false;
                            break;
                        };
                        let Some(page_count) = image.read_usize(descriptor + 0x38) else {
                            valid = false;
                            break;
                        };
                        if page_count > 64 {
                            valid = false;
                            break;
                        }
                        let Some(pages) = image.read(pages, page_count) else {
                            valid = false;
                            break;
                        };
                        for page in pages {
                            let Some(bytes) = image.read(page_icons + usize::from(*page) * 2, 2)
                            else {
                                valid = false;
                                break;
                            };
                            let icon = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
                            let Some(name) = names.get(icon) else {
                                valid = false;
                                break;
                            };
                            native_icons.push(*name);
                        }
                    }
                    // Independent recognizable host rows distinguish this icon enum from another
                    // debug-name array with a superficially similar layout.
                    if !valid
                        || !native_icons.contains(&"Accessibility")
                        || !native_icons.contains(&"PaintPalette")
                        || !native_icons.contains(&"User")
                    {
                        continue;
                    }
                    let wanted = [
                        "Settings",
                        "PuzzlePiece",
                        "PaintbrushThick",
                        "Download",
                        "Cloud",
                        "Refresh",
                    ];
                    let selected = wanted.map(|wanted| {
                        names
                            .iter()
                            .position(|name| *name == wanted)
                            .and_then(|i| u16::try_from(i).ok())
                    });
                    if let [Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)] = selected {
                        results.push([a, b, c, d, e, f]);
                    }
                }
            }
        }
    }
    results.sort_unstable();
    results.dedup();
    one("Icon name map", &results)
}

fn lines(image: &Image<'_>, address: usize) -> Result<Vec<x86::Line>, String> {
    let (start, end) = image
        .function_bounds(address)
        .ok_or("sidebar function lacks unwind metadata")?;
    Ok(x86::disasm(
        image
            .read(start, end - start)
            .ok_or("sidebar function is unmapped")?,
        start,
        usize::MAX,
    ))
}
fn has(lines: &[x86::Line], text: &str) -> bool {
    lines.iter().any(|line| line.text == text)
}
fn calls(lines: &[x86::Line]) -> Vec<(usize, usize)> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target.map(|to| (l.addr, to)))
        .collect()
}
fn one<T: Copy>(name: &str, list: &[T]) -> Result<T, String> {
    match list {
        [value] => Ok(*value),
        _ => Err(format!(
            "sidebar {name}: {} validated candidates",
            list.len()
        )),
    }
}
fn bytes_at(image: &Image<'_>, descriptor: usize, pointer: usize, len: usize, text: &[u8]) -> bool {
    image.read_usize(descriptor + len) == Some(text.len())
        && image
            .read_usize(descriptor + pointer)
            .and_then(|p| image.read(p, text.len()))
            == Some(text)
}

pub fn locate(image: &Image<'_>) -> Result<Sidebar, String> {
    locate_scanned(&ReferenceScan::legacy(image))
}

pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<Sidebar, String> {
    if Abi::of(image) != Abi::Win64 {
        return Err("native sidebar currently requires Win64".into());
    }
    let mut tables = Vec::new();
    for key in image.find_bytes(b"USER_SETTINGS_USER_SECTION") {
        for slot in image.find_bytes(&key.to_le_bytes()) {
            let Some(table) = slot.checked_sub(8) else {
                continue;
            };
            if image.read_usize(table) == Some(1)
                && bytes_at(image, table, 8, 16, b"USER_SETTINGS_USER_SECTION")
                && bytes_at(image, table + 0x40, 8, 16, b"BILLING")
                && bytes_at(
                    image,
                    table + 0x80,
                    8,
                    16,
                    b"USER_SETTINGS_EXPERIENCE_SECTION",
                )
                && bytes_at(
                    image,
                    table + 0xc0,
                    8,
                    16,
                    b"USER_SETTINGS_GAMES_AND_APPS_SECTION",
                )
                && bytes_at(
                    image,
                    table + 0x140,
                    8,
                    16,
                    b"USER_SETTINGS_UTILITY_SECTION",
                )
                && image
                    .read_usize(table + 0x38)
                    .is_some_and(|n| (1..=32).contains(&n))
            {
                tables.push(table);
            }
        }
    }
    tables.sort_unstable();
    tables.dedup();
    let mut renders = Vec::new();
    for table in tables {
        for reference in image.code_refs(table..table + 1) {
            let Some((start, end)) = image.function_bounds(reference.line.addr) else {
                continue;
            };
            if (0x1800..=0x8000).contains(&(end - start))
                && Prologues::of(Abi::Win64).row.at(image, start)
            {
                let code = lines(image, start)?;
                if has(&code, "cmp rsi,180h")
                    && has(&code, "mov rax,[rsi+rcx+30h]")
                    && has(&code, "lea rax,[rsi+40h]")
                {
                    renders.push((start, table));
                }
            }
        }
    }
    renders.sort_unstable();
    renders.dedup();
    let (render, group_table) = one("host render", &renders)?;
    let render_lines = lines(image, render)?;
    let mut pushes = Vec::new();
    let mut constructors = Vec::new();
    let mut row_vtables = Vec::new();
    let mut row_calls = Vec::new();
    let mut header_calls = Vec::new();
    for (site, target) in calls(&render_lines) {
        let Ok(body) = lines(image, target) else {
            continue;
        };
        if has(&body, "cmp dword ptr [rdx],1")
            && has(&body, "mov eax,3")
            && has(&body, "mov eax,2")
            && has(&body, "mov [rsi],eax")
            && has(&body, "add rcx,8")
        {
            let index = render_lines
                .iter()
                .position(|line| line.addr == site)
                .unwrap_or(0);
            let before = &render_lines[index.saturating_sub(8)..index];
            if before.iter().any(|line| line.target == Some(group_table))
                && has(before, "add rsi,rax")
            {
                header_calls.push(site);
            }
        }
        if has(&body, "imul rdi,r14,0A8h")
            && has(&body, "mov ecx,0A8h")
            && has(&body, "mov [rbx+10h],r14")
        {
            pushes.push(target);
        }
        if has(&body, "mov rcx,[r9+10h]")
            && has(&body, "movups xmm0,[r9]")
            && has(&body, "movaps [rbx],xmm0")
            && has(&body, "mov rbx,r8")
        {
            constructors.push((site, target));
        }
        if has(&body, "mov [rbx+0A0h],r14w")
            && has(&body, "mov [rbx+0A2h],r8b")
            && has(&body, "mov [rbx+58h],rax")
            && has(&body, "mov [rbx+50h],rax")
        {
            let index = render_lines
                .iter()
                .position(|line| line.addr == site)
                .ok_or("row constructor disappeared")?;
            for expected in [
                "mov [rbp+70h],r8",
                "mov r14w,r9w",
                "mov r15,[rbp+0F0h]",
                "mov dl,[rbp+0E8h]",
                "mov r8b,[rbp+0E0h]",
            ] {
                if !has(&body, expected) {
                    return Err(format!("sidebar row constructor ABI changed: {expected}"));
                }
            }
            let before = &render_lines[index.saturating_sub(48)..index];
            if !has(before, "mov [rsp+30h],r14") {
                continue;
            }
            if !has(before, "sete [rsp+20h]") || !has(before, "mov [rsp+28h],r12b") {
                return Err("sidebar row constructor stack arguments changed".into());
            }
            let Some(capture) = before
                .iter()
                .rev()
                .find_map(|line| line.text.strip_prefix("lea r14,").and_then(stack_slot))
            else {
                continue;
            };
            let Some((page_slot, capture_page_slot)) = before.windows(2).rev().find_map(|pair| {
                let source = stack_slot(pair[0].text.strip_prefix("mov al,")?)?;
                let destination =
                    stack_slot(pair[1].text.strip_prefix("mov ")?.strip_suffix(",al")?)?;
                Some((source, destination))
            }) else {
                continue;
            };
            let page_store = format!("mov [rbp+{page_slot:0X}h],al");
            if !render_lines[..index]
                .windows(2)
                .any(|pair| pair[0].text == "mov al,[rax]" && pair[1].text == page_store)
            {
                continue;
            }
            let Some(page_offset) = capture_page_slot
                .checked_sub(capture)
                .filter(|offset| *offset < 0x58)
            else {
                continue;
            };
            for pair in body.windows(2) {
                if pair[0].text.starts_with("lea rax,[") && pair[1].text == "mov [rbx+58h],rax" {
                    if let Some(v) = pair[0].target {
                        row_vtables.push((v, page_offset));
                        row_calls.push(site);
                    }
                }
            }
        }
    }
    pushes.sort_unstable();
    pushes.dedup();
    row_vtables.sort_unstable();
    row_vtables.dedup();
    row_calls.sort_unstable();
    row_calls.dedup();
    let row_call = one("native page row constructor call", &row_calls)?;
    let push = one("item Vec push", &pushes)?;
    let group_loop = render_lines
        .iter()
        .find(|line| line.text == "cmp rsi,180h")
        .ok_or("native group loop missing")?
        .addr;
    let loop_end = render_lines
        .iter()
        .filter(|line| {
            line.addr > row_call && line.text.starts_with("jmp ") && line.target == Some(group_loop)
        })
        .map(|line| line.addr)
        .max()
        .ok_or("native group loop back edge missing")?;
    let row_push_calls: [usize; 3] = calls(&render_lines)
        .into_iter()
        .filter(|(site, target)| *site > row_call && *site < loop_end && *target == push)
        .map(|(site, _)| site)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "native page row push branches changed")?;
    let mut vec_slots = Vec::new();
    for site in row_push_calls {
        let index = render_lines
            .iter()
            .position(|line| line.addr == site)
            .ok_or("row push disappeared")?;
        let slot = render_lines[index.saturating_sub(4)..index]
            .iter()
            .rev()
            .find_map(|line| line.text.strip_prefix("lea rcx,").and_then(stack_slot))
            .ok_or("native row push Vec argument missing")?;
        vec_slots.push(slot);
    }
    if vec_slots.windows(2).any(|pair| pair[0] != pair[1]) {
        return Err("native row pushes use different Vecs".into());
    }
    let header_call = one("group header constructor", &header_calls)?;
    let (construct_call, construct) = one("Vec-consuming constructor", &constructors)?;
    let (callback_vtable, callback_page_offset) =
        one("row callback vtable and native page capture", &row_vtables)?;
    if image.read_usize(callback_vtable + 8) != Some(0x58)
        || image.read_usize(callback_vtable + 16) != Some(8)
    {
        return Err("sidebar callback layout changed".into());
    }
    let callback = image
        .read_usize(callback_vtable + 32)
        .ok_or("sidebar callback vtable unmapped")?;
    let click = lines(image, callback)?;
    if !has(&click, "mov rsi,r8")
        || !has(&click, "mov rdi,rdx")
        || !has(&click, "lea r14,[rcx+30h]")
        || !has(&click, &format!("lea r13,[rcx+{callback_page_offset:0X}h]"))
    {
        return Err("sidebar callback three-argument ABI changed".into());
    }
    let ctor = lines(image, construct)?;
    let drops = calls(&ctor);
    if drops.len() != 2 || drops[0].1 != drops[1].1 {
        return Err("sidebar constructor Vec consumption changed".into());
    }
    let vec_drop = lines(image, drops[0].1)?;
    let drop_loop = one("Vec destructor child", &calls(&vec_drop))?.1;
    let drop_loop = lines(image, drop_loop)?;
    if !has(&drop_loop, "lea rsi,[rcx+0A8h]") {
        return Err("sidebar item stride changed".into());
    }
    let item_drop = one("item destructor", &calls(&drop_loop))?.1;
    let drop = lines(image, item_drop)?;
    for expected in [
        "lea rcx,[rax+20h]",
        "lea rcx,[rax+70h]",
        "lea rcx,[rax+38h]",
        "add rcx,50h",
        "sub ecx,2",
        "cmp eax,4",
    ] {
        if !has(&drop, expected) {
            return Err(format!("sidebar item ownership layout changed: {expected}"));
        }
    }
    // Tag 5 owns a boxed native Item. Verify its dispatch and recursive destructor before
    // allowing the runtime adapter to inspect the nested navigation callback.
    let table = drop
        .iter()
        .find_map(|line| {
            (line.text.starts_with("lea rcx,[") && line.target.is_some())
                .then_some(line.target)
                .flatten()
        })
        .ok_or("sidebar item drop dispatch missing")?;
    let relative = image
        .read(table + 3 * 4, 4)
        .ok_or("compound drop dispatch unmapped")?;
    let compound =
        table.wrapping_add_signed(i32::from_le_bytes(relative.try_into().unwrap()) as isize);
    let branch = drop
        .iter()
        .position(|line| line.addr == compound)
        .ok_or("compound item drop branch missing")?;
    let branch = &drop[branch..];
    let boxed_drop = branch
        .windows(2)
        .find_map(|pair| {
            (pair[0].text == "lea rcx,[rax+50h]" && pair[1].text.starts_with("call "))
                .then_some(pair[1].target)
                .flatten()
        })
        .ok_or("compound item child drop missing")?;
    let boxed = lines(image, boxed_drop)?;
    if !has(&boxed, "mov rcx,[rcx]")
        || calls(&boxed)
            .as_slice()
            .iter()
            .map(|call| call.1)
            .collect::<Vec<_>>()
            != [item_drop]
    {
        return Err("compound item recursive ownership changed".into());
    }
    let deallocate = boxed
        .last()
        .filter(|line| line.text.starts_with("jmp "))
        .and_then(|line| line.target)
        .ok_or("compound item deallocator missing")?;
    let deallocate = x86::disasm(
        image
            .read(deallocate, 24)
            .ok_or("compound deallocator unmapped")?,
        deallocate,
        4,
    );
    if !has(&deallocate, "mov rcx,[rcx]")
        || !has(&deallocate, "mov edx,0A8h")
        || !has(&deallocate, "mov r8d,8")
    {
        return Err("compound item allocation layout changed".into());
    }
    // Both stack Vec halves must be copied into R9 immediately before the six-argument call.
    let before = render_lines
        .iter()
        .position(|l| l.addr == construct_call)
        .ok_or("sidebar constructor call missing")?;
    let before = &render_lines[before.saturating_sub(20)..before];
    if !has(before, "mov [r9+10h],rax")
        || !has(before, "movaps [r9],xmm0")
        || !has(before, "mov [rsp+28h],rax")
        || !has(before, "mov [rsp+20h],rax")
    {
        return Err("sidebar constructor six-argument ABI changed".into());
    }
    Ok(Sidebar {
        render,
        group_table,
        header_call,
        construct_call,
        construct,
        push,
        item_drop,
        callback_vtable,
        callback,
        callback_page_offset,
        compound_child_offset: 0x50,
        row_call,
        row_push_calls,
    })
}
