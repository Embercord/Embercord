//! Official Win64 Div and hosted control discovery from owned settings data flow.
//! This is immutable metadata, not permission to install GPUI/settings hooks.
use super::{DivLayout, Gpui, StyleOffsets, function_code, gpui_style_layout, settings_section};
use phoenix_hook::{image::Image, x86};
use std::collections::BTreeSet;

#[derive(Debug)]
pub struct DivMetadata {
    section: usize,
    copy: usize,
    pub constructor: usize,
    pub caller_location: usize,
    /// A native by-value mover, not yet exposed as a semantic flex builder.
    pub mover: usize,
    pub child_consumer: usize,
    pub push_thunk: usize,
    pub push: usize,
    pub layout: DivLayout,
    pub style: StyleOffsets,
    /// Independent copy length, retained for the offline drift refusal.
    pub child_size_witness: usize,
}

fn one<T>(mut values: Vec<T>, name: &str) -> Result<T, String> {
    if values.len() != 1 {
        return Err(format!("official Div {name} matched {}", values.len()));
    }
    Ok(values.remove(0))
}

fn body(image: &Image<'_>, entry: usize, limit: usize) -> Option<Vec<x86::Line>> {
    let (start, end) = image.function_bounds(entry)?;
    if start != entry || end.checked_sub(start)? > limit {
        return None;
    }
    let lines = x86::disasm(image.read(start, end - start)?, start, usize::MAX);
    (lines.last()?.addr + lines.last()?.len == end).then_some(lines)
}

fn immediate(text: &str, prefix: &str) -> Option<usize> {
    let value = text.strip_prefix(prefix)?;
    match value.strip_suffix('h') {
        Some(hex) => usize::from_str_radix(hex, 16).ok(),
        None => value.parse().ok(),
    }
}

fn call(line: &x86::Line) -> Option<usize> {
    (line.len == 5 && line.text.starts_with("call "))
        .then_some(line.target)
        .flatten()
}

fn source_location(image: &Image<'_>, at: usize) -> bool {
    source_ends_with(
        image,
        at,
        "discord-desktop-user-settings/src/nav/settings/user/host/section.rs",
    )
}

fn source_ends_with(image: &Image<'_>, at: usize, suffix: &str) -> bool {
    let Some((path, len)) = image.read_usize(at).zip(image.read_usize(at + 8)) else {
        return false;
    };
    (64..=1024).contains(&len)
        && image
            .read(path, len)
            .and_then(|b| str::from_utf8(b).ok())
            .is_some_and(|path| path.replace('\\', "/").ends_with(suffix))
        && image
            .read_u32(at + 16)
            .is_some_and(|v| (1..=10000).contains(&v))
        && image
            .read_u32(at + 20)
            .is_some_and(|v| (1..=1000).contains(&v))
}

fn constructor(image: &Image<'_>, entry: usize) -> Option<(usize, usize, usize)> {
    let code = body(image, entry, 0x800)?;
    let allocations = code
        .windows(3)
        .filter_map(|w| {
            let size = immediate(&w[0].text, "mov ecx,")?;
            (w[1].text == "mov edx,8" && call(&w[2]).is_some() && (0x100..=0x2000).contains(&size))
                .then_some(size)
        })
        .collect::<Vec<_>>();
    let allocation = one(allocations, "constructor allocation").ok()?;
    let copies = code
        .windows(4)
        .filter_map(|w| {
            (immediate(&w[0].text, "mov r8d,") == Some(allocation)
                && w[1].text.starts_with("mov rdi,[rbp+")
                && w[2].text == "mov rcx,rdi")
                .then(|| call(&w[3]))
                .flatten()
        })
        .collect::<Vec<_>>();
    let copy = one(copies, "constructor copy").ok()?;
    for required in [
        "mov rsi,rcx",
        "mov [rsi],rax",
        "mov [rsi+8],rdi",
        "mov rax,rsi",
    ] {
        if !code.iter().any(|line| line.text == required) {
            return None;
        }
    }
    let (start, end) = image.function_bounds(entry)?;
    let stores = x86::sret_stores(x86::Abi::Win64, image.read(start, end - start)?, start);
    let extent = stores.iter().map(|(offset, len)| offset + len).max()?;
    (stores.contains(&(8, 8)) && (0x48..=0x400).contains(&extent))
        .then_some((extent, allocation, copy))
}

fn mover(image: &Image<'_>, entry: usize, size: usize, copy: usize) -> bool {
    let Some(code) = body(image, entry, 0x180) else {
        return false;
    };
    // The source is still incoming RDX at the by-value copy. Reject any write
    // to it on the supported normal path; the panic arm begins after ret.
    let Some(ret) = code.iter().position(|line| line.text == "ret") else {
        return false;
    };
    let normal = &code[..=ret];
    for required in [
        "mov rsi,rcx",
        "mov rax,[rdx]",
        "mov rax,[rdx+8]",
        "mov rax,rsi",
    ] {
        if !normal.iter().any(|line| line.text == required) {
            return false;
        }
    }
    if normal.iter().any(|line| {
        line.text.starts_with("mov rdx,")
            || line.text.starts_with("lea rdx,")
            || line.text.starts_with("pop rdx")
    }) {
        return false;
    }
    let calls = normal.iter().filter_map(call).collect::<Vec<_>>();
    calls == [copy]
        && normal.windows(3).any(|w| {
            immediate(&w[0].text, "mov r8d,") == Some(size)
                && w[1].text == "mov rcx,rsi"
                && call(&w[2]) == Some(copy)
        })
}

/// The constructor's local result is passed directly to the mover. Check the
/// intervening drop flag and ensure both local Div slots have room to coexist.
fn local_slot_move(code: &[x86::Line], source_slot: &str, size: usize) -> Option<usize> {
    let [nop, flag, destination, source, move_call, ..] = code else {
        return None;
    };
    if nop.text != "nop" || source.text.strip_prefix("lea rdx,") != Some(source_slot) {
        return None;
    }
    let source_offset = immediate(source_slot.strip_suffix(']')?, "[rbp+")?;
    let destination_offset = immediate(destination.text.strip_suffix(']')?, "lea rcx,[rbp+")?;
    let flag_offset = immediate(flag.text.strip_suffix("],1")?, "mov byte ptr [rbp+")?;
    let source_end = source_offset.checked_add(size)?;
    let destination_end = destination_offset.checked_add(size)?;
    if (source_end > destination_offset && destination_end > source_offset)
        || (source_offset..source_end).contains(&flag_offset)
        || (destination_offset..destination_end).contains(&flag_offset)
    {
        return None;
    }
    call(move_call)
}

/// Prove Div storage independently. A result must not be used as full runtime compatibility.
pub fn locate_div(scan: &Image<'_>) -> Result<DivMetadata, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64 || !scan.find_bytes(b"account-loading").is_empty() {
        return Err("official Div requires the supported official Win64 renderer".into());
    }
    let section = settings_section(scan)?;
    let (start, end) = scan
        .function_bounds(section.func)
        .ok_or("official Div section bounds")?;
    let code = x86::disasm(
        scan.read(start, end - start)
            .ok_or("official Div section bytes")?,
        start,
        usize::MAX,
    );
    let anchors = scan.find_bytes(b"set-devmodeDeveloper Mode");
    let anchor_at = if anchors.is_empty() {
        None
    } else {
        let anchor = one(anchors, "source anchor")?;
        Some(one(
            code.iter()
                .enumerate()
                .filter_map(|(i, line)| {
                    (line.text.starts_with("lea rdx,") && line.target == Some(anchor)).then_some(i)
                })
                .collect(),
            "source anchor load",
        )?)
    };
    let before_anchor = anchor_at.unwrap_or(code.len());
    let mut candidates = Vec::new();
    for i in 0..before_anchor.saturating_sub(2) {
        let w = &code[i..i + 3];
        if anchor_at.is_some_and(|at| code[at].addr.saturating_sub(w[0].addr) > 0x100)
            || !w[0].text.starts_with("lea rdx,")
            || !w[0]
                .target
                .is_some_and(|location| source_location(scan, location))
        {
            continue;
        }
        let Some(slot) = w[1]
            .text
            .strip_prefix("lea rcx,")
            .filter(|s| s.starts_with("[rbp+"))
        else {
            continue;
        };
        let Some(entry) = call(&w[2]) else {
            continue;
        };
        let Some((size, allocation, copy)) = constructor(scan, entry) else {
            continue;
        };
        let move_entry = if let Some(at) = anchor_at {
            let next = code[i + 3..at]
                .iter()
                .filter(|line| line.text != "nop")
                .take(3)
                .collect::<Vec<_>>();
            match next.as_slice() {
                [destination, source, move_call]
                    if destination.text == "mov rcx,rbp"
                        && source.text == format!("lea rdx,{slot}") =>
                {
                    call(move_call)
                }
                _ => None,
            }
        } else {
            local_slot_move(&code[i + 3..], slot, size)
        };
        let Some(move_entry) = move_entry.filter(|&address| mover(scan, address, size, copy))
        else {
            continue;
        };
        candidates.push((
            entry,
            w[0].target.unwrap(),
            move_entry,
            size,
            allocation,
            copy,
        ));
    }
    let (constructor, caller_location, mover, size, allocation, copy) =
        one(candidates, "constructor/source/mover")?;
    let child_calls = code[anchor_at.unwrap_or(0)..]
        .iter()
        .filter_map(call)
        .collect::<BTreeSet<_>>();
    let mut children = Vec::new();
    for entry in child_calls {
        let Some(child) = body(scan, entry, 0x180) else {
            continue;
        };
        for w in child.windows(5) {
            if immediate(&w[0].text, "mov r8d,") != Some(size)
                || w[1].text != "mov rcx,rsi"
                || call(&w[3]) != Some(copy)
                || w[4].text != "mov rax,rsi"
            {
                continue;
            }
            let Some(parent) = w[2]
                .text
                .strip_prefix("mov rdx,")
                .filter(|s| s.starts_with("[rbp-"))
            else {
                continue;
            };
            if !child
                .iter()
                .any(|line| line.text == format!("mov {parent},rdx"))
                || !child.iter().any(|line| line.text == "mov rsi,rcx")
            {
                continue;
            }
            for push in child.windows(3) {
                if !push[0].text.starts_with("lea rdx,[rbp-")
                    || push[1].text != format!("mov rcx,{parent}")
                {
                    continue;
                }
                let Some(thunk) = call(&push[2]) else {
                    continue;
                };
                // This leaf has no unwind record. Decode exactly two complete
                // instructions, never the neighboring fallback function extent.
                let Some(bytes) = scan.read(thunk, 16) else {
                    continue;
                };
                let leaf = x86::disasm(bytes, thunk, 2);
                if leaf.len() != 2 || leaf[1].len != 5 || !leaf[1].text.starts_with("jmp ") {
                    continue;
                }
                let Some(offset) = immediate(&leaf[0].text, "add rcx,") else {
                    continue;
                };
                let Some(target) = leaf[1].target.filter(|&target| scan.is_code(target)) else {
                    continue;
                };
                if offset.checked_add(0x48).is_none_or(|end| end > size) {
                    continue;
                }
                children.push((entry, thunk, target, offset, w[0].addr));
            }
        }
    }
    let (child_consumer, push_thunk, push, children, child_size_witness) =
        one(children, "independent child mover")?;
    let style = gpui_style_layout(scan, constructor)?;
    Ok(DivMetadata {
        section: section.func,
        copy,
        constructor,
        caller_location,
        mover,
        child_consumer,
        push_thunk,
        push,
        layout: DivLayout {
            size,
            children,
            interactivity: 8,
            interactivity_size: allocation,
        },
        style,
        child_size_witness,
    })
}

// The former Developer Mode row is no longer a hosted Switch. Use the actual
// label/description flow in Accessibility and the updates page's ActionRow.
// All paths must agree with the independent section's Div and copy primitive.
fn owner(image: &Image<'_>, id: &[u8]) -> Result<Vec<x86::Line>, String> {
    let literal = one(image.find_bytes(id), "widget identifier")?;
    let site = one(super::lea_refs(image, literal), "widget identifier load")?;
    let (entry, _) = image.function_bounds(site).ok_or("widget owner")?;
    let mut code = body(image, entry, 0x10000).ok_or("widget owner bounds")?;
    let start = code
        .iter()
        .position(|l| l.addr == site && l.text.starts_with("lea rdx,") && l.target == Some(literal))
        .ok_or("widget identifier argument")?;
    code.drain(..start);
    Ok(code)
}

fn direct(code: &[x86::Line]) -> Vec<usize> {
    code.iter().filter_map(call).collect()
}

fn location(image: &Image<'_>, code: &[x86::Line], suffix: &str) -> bool {
    code.iter().any(|l| {
        l.text.starts_with("lea ")
            && l.target
                .is_some_and(|at| source_ends_with(image, at, suffix))
    })
}

fn literal_load(image: &Image<'_>, code: &[x86::Line], bytes: &[u8]) -> bool {
    code.iter().any(|l| {
        l.text.starts_with("lea ")
            && l.target.and_then(|at| image.read(at, bytes.len())) == Some(bytes)
    })
}

fn has(code: &[x86::Line], text: &str) -> bool {
    code.iter().any(|l| l.text == text)
}

fn copy_length(code: &[x86::Line], copy: usize) -> Option<usize> {
    let mut copies = code.windows(4).filter_map(|w| {
        (w[1].text == "mov rcx,rsi" && call(&w[2]) == Some(copy) && w[3].text == "mov rax,rsi")
            .then(|| immediate(&w[0].text, "mov r8d,"))
            .flatten()
    });
    let size = copies.next()?;
    copies.next().is_none().then_some(size)
}

// The compiler now calls memcpy instead of emitting rep movsb. Keep the Rc
// store proof, and require the very next operation to copy that same object
// from RDX to the saved sret, through the Div constructor's copy primitive.
fn callback(image: &Image<'_>, entry: usize, copy: usize) -> Result<(usize, usize), String> {
    let code = body(image, entry, 0x180).ok_or("hosted callback bounds")?;
    let (field, _) = super::rc_store(function_code(image, entry, "hosted callback")?)
        .ok_or("hosted callback Rc store")?;
    let size = copy_length(&code, copy).ok_or("hosted callback return copy")?;
    if field + 16 > size
        || size > super::layout::SCRATCH_CAP
        || !has(&code, "mov rsi,rcx")
        || !has(&code, "mov rdi,rdx")
        || !code.windows(8).any(|w| {
            w[0].text == "mov rdx,[rbp-10h]"
                && w[1].text == "mov rax,[rbp-18h]"
                && w[2].text == format!("mov [rdx+{field:X}h],rax")
                && w[3].text.starts_with("lea rax,")
                && w[3]
                    .target
                    .is_some_and(|p| image.read_usize(p + 24).is_some_and(|f| image.is_code(f)))
                && w[4].text == format!("mov [rdx+{:X}h],rax", field + 8)
                && immediate(&w[5].text, "mov r8d,") == Some(size)
                && w[6].text == "mov rcx,rsi"
                && call(&w[7]) == Some(copy)
        })
    {
        return Err("hosted callback and returned object disagree".into());
    }
    Ok((field, size))
}

pub(super) fn callback_layout(
    image: &Image<'_>,
    entry: usize,
    div_new: usize,
) -> Result<(usize, usize), String> {
    let (_, _, copy) = constructor(image, div_new).ok_or("hosted callback copy witness")?;
    callback(image, entry, copy)
}

// Unlike the old rich-span setter, this method drops an Option<SharedString>
// through a leaf helper. It is only used as a layout witness.
pub(super) fn description_field(image: &Image<'_>, entry: usize) -> Result<usize, String> {
    let code = body(image, entry, 0x180).ok_or("hosted description bounds")?;
    let mut fields = Vec::new();
    for w in code.windows(3) {
        let Some(field) = w[0]
            .text
            .strip_suffix(']')
            .and_then(|s| immediate(s, "lea rcx,[rdx+"))
        else {
            continue;
        };
        let Some(drop) = call(&w[2]) else { continue };
        if w[1].text == "mov [rbp-18h],rcx"
            && image.is_code(drop)
            && image.read(drop, 10)
                == Some(&[0x8a, 1, 0x3c, 0xff, 0x74, 0x17, 0x3c, 0x19, 0x72, 0x13])
        {
            fields.push(field);
        }
    }
    one(fields, "hosted description field")
}

// Both the Switch and Button callbacks now inline allocation. The first call
// is a no-op, the second is fallible and takes size first. Only accept the
// complete align-first wrapper with those same callees and the same OOM arm.
fn allocator(
    image: &Image<'_>,
    switch: usize,
    button: usize,
    copy: usize,
) -> Result<usize, String> {
    let s = body(image, switch, 0x180).ok_or("Switch callback allocator")?;
    let b = body(image, button, 0x180).ok_or("Button callback allocator")?;
    let edges = direct(&s);
    let [shim, alloc, _, mover, oom] = edges.as_slice() else {
        return Err("hosted allocation edges".into());
    };
    if edges != direct(&b)
        || *mover != copy
        || image.read(*shim, 1) != Some(&[0xc3])
        || ![s, b].iter().all(|c| {
            c.windows(5).any(|w| {
                call(&w[0]) == Some(*shim)
                    && w[1].text == "mov ecx,10h"
                    && w[2].text == "mov edx,8"
                    && call(&w[3]) == Some(*alloc)
                    && w[4].text == "test rax,rax"
            }) && c.windows(3).any(|w| {
                w[0].text == "mov ecx,8" && w[1].text == "mov edx,10h" && call(&w[2]) == Some(*oom)
            })
        })
    {
        return Err("hosted allocation sizes or OOM targets disagree".into());
    }
    // Require an exact function entry and extent. Only the three direct call
    // displacements vary. The null result branches to the align,size OOM arm.
    let pattern = super::Pattern::new(
        "56 57 48 83 EC 28 48 89 D6 48 89 CF E8 ?? ?? ?? ?? 48 89 F1 48 89 FA E8 ?? ?? ?? ?? 48 85 C0 74 07 48 83 C4 28 5F 5E C3 48 89 F9 48 89 F2 E8 ?? ?? ?? ?? 0F 0B",
    );
    let matches = image
        .scan(pattern)
        .into_iter()
        .filter(|&entry| {
            image.function_bounds(entry) == Some((entry, entry + 0x35))
                && body(image, entry, 0x35)
                    .is_some_and(|code| direct(&code) == [*shim, *alloc, *oom])
        })
        .collect();
    one(matches, "align-first allocator")
}

struct HostedSwitch {
    new: usize,
    label: usize,
    description: usize,
    on_change: usize,
    into_div: usize,
    prefix: usize,
}

fn hosted_switch(image: &Image<'_>, div: &DivMetadata) -> Result<HostedSwitch, String> {
    let code = owner(image, b"a11y-desaturate")?;
    let calls = direct(&code);
    let [
        new,
        tr,
        _,
        label,
        _,
        _,
        tr2,
        _,
        description,
        _,
        _,
        on_change,
        into_div,
        ..,
    ] = calls[..]
    else {
        return Err("hosted Switch builder calls".into());
    };
    let (field, size) = callback(image, on_change, div.copy)?;
    let ctor = body(image, new, 0x400).ok_or("hosted Switch constructor bounds")?;
    let prefix = copy_length(&ctor, div.copy).ok_or("hosted Switch constructor prefix")?;
    let checked = field + 16;
    if prefix + 0x58 != field
        || checked + 8 != size
        || !location(image, &ctor, "leyline/src/hosted.rs")
        || !has(&ctor, "mov bl,r9b")
        || !has(&ctor, "mov rsi,rcx")
        || !has(&ctor, &format!("mov [rsi+{checked:X}h],bl"))
        || !has(&ctor, &format!("mov word ptr [rsi+{:X}h],0", checked + 1))
        || !has(&ctor, &format!("mov qword ptr [rsi+{field:X}h],0"))
        || !has(&ctor, &format!("movups [rsi+{prefix:X}h],xmm0"))
    {
        return Err("hosted Switch constructor, callback and prefix disagree".into());
    }
    let indices = code
        .iter()
        .enumerate()
        .filter_map(|(i, l)| call(l).map(|_| i))
        .take(13)
        .collect::<Vec<_>>();
    let row = &code[..=indices[12]];
    if tr != tr2
        || indices[0] != 3
        || immediate(&code[2].text, "mov r8d,") != Some(b"a11y-desaturate".len())
        || !literal_load(
            image,
            &row[..indices[1]],
            b"ACCESSIBILITY_SETTINGS_DESATURATE_CUSTOM_COLORS_TITLE",
        )
        || !literal_load(
            image,
            &row[indices[5]..indices[6]],
            b"ACCESSIBILITY_SETTINGS_DESATURATE_CUSTOM_COLORS_DESCRIPTION",
        )
        || row.iter().any(|l| l.text.starts_with('j'))
    {
        return Err("hosted Switch title and description arguments".into());
    }

    // Each setter takes a copy of the ActionRow prefix. Phoenix writes just
    // that prefix back to the original slot, then moves the *whole* Switch.
    // The title's output is the description's input, then the callback's.
    let mut slot = code[1]
        .text
        .strip_prefix("lea rcx,")
        .ok_or("Switch destination")?;
    for (i, setter) in [(2, label), (7, description)] {
        let start = indices[i].checked_sub(3).ok_or("Switch prefix input")?;
        let w = &row[start..=indices[i + 3]];
        let setter_body = body(image, setter, 0x180).ok_or("Switch setter bounds")?;
        if copy_length(&setter_body, div.copy) != Some(prefix)
            || !has(&setter_body, "mov rsi,rcx")
            || !has(&setter_body, "mov [rbp-8],r8")
            || !has(&setter_body, "mov [rdx+10h],rax")
            || !has(&setter_body, "movups [rdx],xmm0")
            || !matches!(w.len(), 19 | 20)
            || w[4].text != "nop"
            || w[9].text != "nop"
            || w[0].text != format!("lea rdx,{slot}")
            || immediate(&w[1].text, "mov r8d,") != Some(prefix)
            || call(&w[3]) != Some(div.copy)
            || !w[6].text.starts_with("lea r8,[rbp")
            || call(&w[8]) != Some(setter)
            || w[5].text.strip_prefix("lea rcx,") != w[11].text.strip_prefix("lea rdx,")
            || !w[5].text.starts_with("lea rcx,[rbp")
            || immediate(&w[12].text, "mov r8d,") != Some(prefix)
            || call(&w[14]) != Some(div.copy)
            || immediate(&w[16].text, "mov r8d,") != Some(size)
            || w.last().and_then(call) != Some(div.copy)
        {
            return Err("Switch setter prefix/whole move sequence".into());
        }
        let temp = w[2]
            .text
            .strip_prefix("mov rcx,")
            .ok_or("Switch prefix temporary")?;
        if w[7].text != format!("mov rdx,{temp}")
            || w[10].text != format!("lea {temp},{slot}")
            || w[13].text != w[2].text
            || w[w.len() - 2].text != w[7].text
        {
            return Err("Switch prefix return destination".into());
        }
        slot = w[15]
            .text
            .split_once(',')
            .filter(|(op, s)| op.starts_with("lea ") && s.starts_with("[rbp"))
            .ok_or("Switch full move destination")?
            .1;
    }
    let convert = body(image, into_div, 0x180).ok_or("Switch Div conversion bounds")?;
    let edges = direct(&convert);
    let [new_div, _, _, _, _, copy, child] = edges[..] else {
        return Err("Switch Div conversion edges".into());
    };
    let consumer = body(image, child, 0x100).ok_or("Switch child bounds")?;
    let nested = direct(&consumer);
    let [typed, push, child_copy] = nested[..] else {
        return Err("Switch child edges".into());
    };
    let typed = body(image, typed, 0x100).ok_or("Switch type bounds")?;
    if new_div != div.constructor
        || copy != div.copy
        || child_copy != copy
        || push != div.push_thunk
        || !location(
            image,
            &convert,
            "discord-desktop-app-api/src/nav/settings/user/system.rs",
        )
        || !convert.windows(4).any(|w| {
            immediate(&w[0].text, "mov r8d,") == Some(size)
                && w[1].text == "mov rcx,rdi"
                && w[2].text.starts_with("mov rdx,[rbp+")
                && call(&w[3]) == Some(copy)
        })
        || !consumer.windows(4).any(|w| {
            immediate(&w[0].text, "mov r8d,") == Some(div.layout.size)
                && w[1].text == "mov rcx,rsi"
                && w[2].text == "mov rdx,[rbp-8]"
                && call(&w[3]) == Some(copy)
        })
        || !typed
            .windows(2)
            .any(|w| immediate(&w[0].text, "mov r8d,") == Some(size) && call(&w[1]) == Some(copy))
        || !literal_load(image, &typed, b"leyline::hosted::Switch")
    {
        return Err("Switch type, child and section Div disagree".into());
    }
    Ok(HostedSwitch {
        new,
        label,
        description,
        on_change,
        into_div,
        prefix,
    })
}

// The section's first mover sets both size axes. Its next mover, also used
// twice in ActionRow and in the text column, sets display. Validate both
// semantic style fields against StyleRefinement's own Debug implementation.
fn styles(
    image: &Image<'_>,
    div: &DivMetadata,
    row: &[usize],
) -> Result<(usize, usize, usize), String> {
    let section = body(image, div.section, 0x10000).ok_or("Div section bounds")?;
    let text = body(image, row[8], 0x300).ok_or("ActionRow text column")?;
    let edges = direct(&text);
    let [new, flex, column, ..] = edges[..] else {
        return Err("text column builders".into());
    };
    if new != div.constructor
        || flex != row[3]
        || flex != row[13]
        || !location(image, &text, "discord-desktop-kit/src/forms.rs")
        || !direct(&section)
            .windows(3)
            .any(|w| w == [new, div.mover, flex])
        || !direct(&section).contains(&row[11])
        || !has(&text, "mov rsi,rcx")
        || !has(&text, "mov rax,rsi")
        || !has(&text, "mov [rbp+708h],rdx")
        || !has(&text, "mov [rbp+710h],r8")
    {
        return Err("settings, ActionRow and text column builders disagree".into());
    }
    let first = |entry| body(image, entry, 0x100).and_then(|c| c.iter().find_map(call));
    let style = first(row[2]).ok_or("ActionRow style accessor")?;
    for i in [4, 5, 7, 9, 10] {
        if first(row[i]) != Some(style) {
            return Err("ActionRow style setters disagree".into());
        }
    }
    let accessor = body(image, style, 0x80).ok_or("style accessor bounds")?;
    let offset = one(
        accessor
            .iter()
            .filter_map(|l| immediate(l.text.strip_suffix(']')?, "mov rax,[rax+"))
            .collect(),
        "style pointer",
    )?;
    if offset + 8 > div.layout.interactivity_size
        || !has(&accessor, "mov rax,[rcx+8]")
        || !has(&accessor, "ret")
    {
        return Err("style accessor outside Interactivity".into());
    }
    let direction = div
        .style
        .flex_direction
        .ok_or("StyleRefinement flex_direction")?;
    for (entry, field) in [(flex, div.style.display), (column, direction)] {
        let c = body(image, entry, 0x180).ok_or("flex setter bounds")?;
        if field >= div.style.bytes
            || !mover(image, entry, div.layout.size, div.copy)
            || !c.windows(3).any(|w| {
                w[0].text == "mov rax,[rdx+8]"
                    && w[1].text == format!("mov rax,[rax+{offset:X}h]")
                    && w[2].text == format!("mov byte ptr [rax+{field:X}h],1")
            })
        {
            return Err("hosted Div style setter layout".into());
        }
    }
    Ok((flex, column, style))
}

fn button(
    image: &Image<'_>,
    code: &[x86::Line],
    calls: &[usize],
    copy: usize,
) -> Result<(usize, usize, usize), String> {
    let [new, copy_arg, click, ..] = calls[..] else {
        return Err("updates Button calls".into());
    };
    if copy_arg != copy
        || code.get(2).is_none_or(|l| !l.text.starts_with("lea r9,"))
        || code.get(3).and_then(|l| immediate(&l.text, "mov r8d,"))
            != Some(b"phoenix-updates-sign-in".len())
        || code.get(4).and_then(call) != Some(new)
    {
        return Err("updates Button arguments".into());
    }
    let ctor = function_code(image, new, "hosted Button constructor")?;
    let stores = x86::sret_stores(x86::Abi::Win64, ctor, new);
    let extent = stores
        .iter()
        .map(|(off, len)| off + len)
        .max()
        .ok_or("Button constructor stores")?;
    let (field, size) = callback(image, click, copy)?;
    if field + 16 > extent
        || extent.checked_add(7).map(|v| v & !7) != Some(size)
        || !stores.contains(&(field, 8))
    {
        return Err("updates Button constructor and callback disagree".into());
    }
    // Callbacks differ in capture layout only. Every state that constructs
    // this Button must return the same object and write the same Rc field.
    let mut arms = 0;
    for (i, &callee) in calls.iter().enumerate() {
        if callee != new {
            continue;
        }
        arms += 1;
        let [_, next, cb, ..] = calls[i..] else {
            return Err("Button state truncated".into());
        };
        if next != copy || callback(image, cb, copy)? != (field, size) {
            return Err("updates Button state disagrees".into());
        }
    }
    if arms < 2 {
        return Err("updates Button state witnesses".into());
    }
    Ok((new, click, size))
}

fn action_row(
    image: &Image<'_>,
    div: &DivMetadata,
    calls: &[usize],
    button_size: usize,
) -> Result<(usize, usize, Vec<usize>), String> {
    let mut rows = BTreeSet::new();
    for (i, &entry) in calls.iter().enumerate() {
        let Some(code) = body(image, entry, 0x800) else {
            continue;
        };
        let row = direct(&code);
        if row.first() != Some(&div.constructor) {
            continue;
        }
        if row.iter().filter(|&&e| e == div.constructor).count() != 2 {
            continue;
        }
        let next = *calls.get(i + 1).ok_or("updates ActionRow conversion")?;
        if row.len() != 20
            || row[12] != div.constructor
            || row[11] != row[19]
            || row[17] != div.copy
            || row[1] != row[6]
            || row[6] != row[15]
            || row[7] != row[16]
            || !location(image, &code, "src/nav/settings/user/phoenix.rs")
            || !code.windows(4).any(|w| {
                immediate(&w[0].text, "mov r8d,") == Some(button_size)
                    && w[1].text == "mov rcx,rdi"
                    && w[2].text.starts_with("mov rdx,[rbp+")
                    && call(&w[3]) == Some(div.copy)
            })
        {
            return Err("updates ActionRow construction changed".into());
        }
        rows.insert((entry, next, row));
    }
    let (entry, into_any, row) = one(
        rows.into_iter().collect(),
        "updates ActionRow and conversion",
    )?;
    if calls.iter().filter(|&&t| t == entry).count() < 2 {
        return Err("updates ActionRow lacks independent state witnesses".into());
    }
    let child = body(image, row[11], 0x120).ok_or("ActionRow child Div bounds")?;
    let button = body(image, row[18], 0x120).ok_or("ActionRow child Button bounds")?;
    let leaf = image.read(into_any, 5).ok_or("ActionRow AnyElement leaf")?;
    let conversion =
        x86::jump_target(image, leaf, into_any).ok_or("ActionRow AnyElement conversion")?;
    if direct(&child) != [conversion, div.push, div.copy]
        || !has(&child, &format!("lea rcx,[rax+{:X}h]", div.layout.children))
        || !has(
            &button,
            &format!("lea rcx,[rbx+{:X}h]", div.layout.children),
        )
        || !button.windows(4).any(|w| {
            immediate(&w[0].text, "mov r8d,") == Some(button_size)
                && w[1].text == "mov rcx,rdi"
                && w[2].text == "mov rdx,rax"
                && call(&w[3]) == Some(div.copy)
        })
        || ![child, button].iter().all(|body| {
            body.windows(5).any(|w| {
                immediate(&w[0].text, "mov r8d,") == Some(div.layout.size)
                    && w[1].text == "mov rcx,rsi"
                    && w[2].text.starts_with("mov rdx,[rbp")
                    && call(&w[3]) == Some(div.copy)
                    && w[4].text == "mov rax,rsi"
            })
        })
    {
        return Err("ActionRow children or AnyElement conversion disagree with section".into());
    }
    Ok((entry, into_any, row))
}

pub(super) fn hosted_builders(image: &Image<'_>) -> Result<Gpui, String> {
    let div = locate_div(image)?;
    let switch = hosted_switch(image, &div)?;
    let code = owner(image, b"phoenix-updates-sign-in")?;
    let calls = direct(&code);
    let (button_new, button_on_click, size) = button(image, &code, &calls, div.copy)?;
    let (action_row, div_into_any, row) = action_row(image, &div, &calls, size)?;
    let (div_flex, div_flex_col, div_style_mut) = styles(image, &div, &row)?;
    let alloc_or_oom = allocator(image, switch.on_change, button_on_click, div.copy)?;
    Ok(Gpui {
        caller_loc: div.caller_location,
        div_new: div.constructor,
        div_flex,
        div_flex_col,
        div_style_mut,
        div_child_div: row[11],
        div_child_button: row[18],
        div_into_any,
        div_push_any: Some(div.push),
        // There is no independent SharedString-to-AnyElement proof on this path.
        str_into_any: None,
        text_block: row[8],
        switch_new: switch.new,
        switch_label: switch.label,
        switch_desc: switch.description,
        switch_on_change: switch.on_change,
        switch_into_div: switch.into_div,
        switch_label_prefix: Some(switch.prefix),
        button_new,
        button_on_click,
        action_row,
        alloc_or_oom,
    })
}
