//! Read-only native row, tooltip and independent main/secondary placement discovery.
//! Pane ownership metadata does not imply an input is mounted or subscribed to INSERT_TEXT.
use serde::{Deserialize, Serialize};
use crate::{command_locators::ComposerSubmit, reference_scan::ReferenceScan};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
use phoenix_sigs::desktop::{Gpui, GpuiLayout};

#[path = "composer_disabled_locators.rs"]
pub mod disabled;
#[path = "composer_tooltip_official_locator.rs"]
pub(super) mod tooltip_official;

#[derive(Clone, Copy, Debug)]
pub struct ComposerRow {
    /// fn(out: AnyElement, owner, channel: u64, props, Window, Context) -> out.
    pub composer_render: usize,
    pub composer_call: usize,
    /// Four-argument mover: fn(out: Div, previous: Div, show_native: bool, environment) -> out.
    pub row_call: usize,
    pub row_builder: usize,
    pub conditional_child: usize,
    /// Final expression/App controls mover, before the separate Send button/divider.
    pub controls_call: usize,
    pub controls_builder: usize,
    pub entity_offset: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Placement {
    pub owner_field: usize,
    pub main: u8,
    pub secondary: u8,
    pub owner_constructor: usize,
    pub workspace_factory: usize,
    pub secondary_update: usize,
    pub panes_field: usize,
    pub secondary_delta: usize,
    pub secondary_presence: usize,
    pub secondary_none: u8,
}

fn typed_workspace_ancestor(scan: &ReferenceScan<'_, '_>, entry: usize) -> Option<usize> {
    let mut pending = vec![(entry, 0usize)];
    let mut visited = std::collections::BTreeSet::new();
    let mut found = Vec::new();
    while let Some((entry, depth)) = pending.pop() {
        if !visited.insert(entry) {
            continue;
        }
        if visited.len() > 64 {
            return None;
        }
        let Some(code) = body(scan, entry, 128 * 1024) else {
            continue;
        };
        if code.iter().any(|line| {
            line.target.is_some_and(|address| {
                scan.read(address, 37) == Some(b"discord_desktop::workspace::Workspace")
            })
        }) && has(&code, "push 25h")
            && has(&code, "pop r9")
        {
            found.push(entry);
        }
        if depth < 4 {
            pending.extend(
                callers(scan, entry)
                    .into_iter()
                    .map(|entry| (entry, depth + 1)),
            );
        }
    }
    one(found, "typed Workspace construction ancestor").ok()
}

/// Main/secondary identity comes from Workspace construction and its independent PanesModel
/// secondary update. It does not use channel-message cleanup mode, focus, or last render order.
pub fn locate_placement(
    scan: &ReferenceScan<'_, '_>,
    row: &ComposerRow,
) -> Result<Placement, String> {
    let render = body(scan, row.composer_render, 128 * 1024).ok_or("composer renderer unmapped")?;
    let mut candidates = Vec::new();
    for field in render
        .iter()
        .filter_map(|line| hex_operand(&line.text, "mov cl,[r13+", "h]"))
    {
        if !(row.entity_offset + 32..32768).contains(&field) {
            continue;
        }
        let mut pattern = vec![0x88, 0x83];
        pattern.extend_from_slice(&(field as u32).to_le_bytes());
        let mut constructors = std::collections::BTreeSet::new();
        for address in scan.find_bytes(&pattern) {
            if let Some((entry, _)) = scan.function_bounds(address) {
                constructors.insert(entry);
            }
        }
        if constructors.len() > 32 {
            return Err("composer placement constructor search exceeded bound".into());
        }
        for constructor in constructors {
            let Some(code) = body(scan, constructor, 32 * 1024) else {
                continue;
            };
            if !has(&code, "mov rbx,rcx") || !has(&code, "mov r12,r9") {
                continue;
            }
            let mut saved = None;
            for line in code.iter().take(48) {
                if let Some(value) = hex_operand(&line.text, "mov [rbp+", "h],dl") {
                    saved = Some(value);
                }
            }
            let Some(saved) = saved else { continue };
            if !code.windows(2).any(|window| {
                window[0].text == format!("mov al,[rbp+{saved:X}h]")
                    && window[1].text == format!("mov [rbx+{field:X}h],al")
            }) {
                continue;
            }
            let mut factories = Vec::new();
            for call in scan
                .code_refs(constructor..constructor + 1)
                .into_iter()
                .filter(|reference| reference.line.text.starts_with("call "))
            {
                let Some(factory) = body(scan, call.function, 32 * 1024) else {
                    continue;
                };
                let Some(index) = factory.iter().position(|line| line.addr == call.line.addr)
                else {
                    continue;
                };
                let Some(previous) = index.checked_sub(1).and_then(|index| factory.get(index))
                else {
                    continue;
                };
                let value = if previous.text == "xor edx,edx" {
                    Some(0)
                } else {
                    previous
                        .text
                        .strip_prefix("mov dl,")
                        .and_then(|value| value.parse::<u8>().ok())
                };
                if let Some(value) = value {
                    factories.push((call.function, value));
                }
            }
            if factories.len() > 8 {
                return Err("composer placement factories exceeded bound".into());
            }
            let mains: Vec<_> = factories
                .iter()
                .filter_map(|(entry, value)| {
                    typed_workspace_ancestor(scan, *entry).map(|workspace| (*value, workspace))
                })
                .collect();
            let [(main, workspace)] = mains.as_slice() else {
                continue;
            };
            for (factory, secondary) in factories.iter().filter(|(_, value)| value != main) {
                for parent in callers(scan, *factory) {
                    let Some(parent_code) = body(scan, parent, 32 * 1024) else {
                        continue;
                    };
                    for update in parent_code
                        .iter()
                        .filter(|line| line.text.starts_with("call "))
                        .filter_map(|line| line.target)
                    {
                        let Some(update_code) = body(scan, update, 2048) else {
                            continue;
                        };
                        if !update_code.iter().any(|line| {
                            line.target.is_some_and(|address| {
                                scan.read(address, 39)
                                    == Some(b"discord_desktop::chat::pane::PanesModel")
                            })
                        }) {
                            continue;
                        }
                        // The secondary constructor's fresh Entity32 is moved through R8+8 into
                        // a clone of the independent PanesModel slot before native publication.
                        if !has(&update_code, "mov [rbp+258h],r8")
                            || !has(&update_code, "lea rax,[rcx+8]")
                            || !has(&update_code, "movups xmm0,[rax]")
                            || !has(&update_code, "movups xmm1,[rax+10h]")
                            || !has(&update_code, "movups [rax+10h],xmm1")
                            || !has(&update_code, "movups [rax],xmm0")
                            || !has(&update_code, "mov ecx,120h")
                            || !has(&update_code, "rep movsb [rdi],[rsi]")
                        {
                            continue;
                        }
                        let Some(panes_field) = update_code
                            .iter()
                            .find_map(|line| hex_operand(&line.text, "lea rdi,[rcx+", "h]"))
                        else {
                            continue;
                        };
                        if !has(&update_code, &format!("lea rdi,[rbx+{panes_field:X}h]")) {
                            continue;
                        }
                        let Some(secondary_delta) = update_code.windows(4).find_map(|window| {
                            let destination = hex_operand(&window[0].text, "lea rax,[rbp+", "h]")?;
                            if window[1].text != "movups [rax+10h],xmm1"
                                || window[2].text != "movups [rax],xmm0"
                            {
                                return None;
                            }
                            let base = hex_operand(&window[3].text, "lea rdx,[rbp+", "h]")?;
                            destination.checked_sub(base).filter(|delta| {
                                *delta >= 32
                                    && delta.checked_add(32).is_some_and(|end| end <= 0x120)
                            })
                        }) else {
                            continue;
                        };
                        let Some(secondary_field) = panes_field.checked_add(secondary_delta) else {
                            continue;
                        };
                        if !has(&parent_code, &format!("lea rdx,[rsi+{secondary_field:X}h]")) {
                            continue;
                        }
                        let presence: Vec<_> = parent_code
                            .iter()
                            .filter_map(|line| {
                                let field = hex_operand(&line.text, "cmp byte ptr [rsi+", "h],2")?;
                                (secondary_field + 32..secondary_field + 64)
                                    .contains(&field)
                                    .then_some(field)
                            })
                            .collect();
                        let Ok(secondary_presence) =
                            one(presence, "secondary pane optional presence")
                        else {
                            continue;
                        };
                        candidates.push((
                            field,
                            *main,
                            *secondary,
                            constructor,
                            *workspace,
                            update,
                            panes_field,
                            secondary_delta,
                            secondary_presence,
                        ));
                    }
                }
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    let [
        (
            owner_field,
            main,
            secondary,
            owner_constructor,
            workspace_factory,
            secondary_update,
            panes_field,
            secondary_delta,
            secondary_presence,
        ),
    ] = candidates.as_slice()
    else {
        return Err(
            "composer placement: expected one independent main/secondary owner path".into(),
        );
    };
    Ok(Placement {
        owner_field: *owner_field,
        main: *main,
        secondary: *secondary,
        owner_constructor: *owner_constructor,
        workspace_factory: *workspace_factory,
        secondary_update: *secondary_update,
        panes_field: *panes_field,
        secondary_delta: *secondary_delta,
        secondary_presence: *secondary_presence,
        secondary_none: 2,
    })
}

/// Native Clickable tooltip builder, resolved from the composer's own character-limit upsell.
/// The builder owns the caption and constructs the host's Tooltip component and hover state.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TooltipClickable {
    pub constructor: usize,
    pub caption: usize,
    pub into_any: usize,
    pub size: usize,
    pub div_offset: usize,
    pub div_size: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct ElementChildren {
    pub field: usize,
    pub capacity_or_inline_len: usize,
    pub heap_len: usize,
    pub inline_capacity: usize,
    pub stride: usize,
}

/// Decode the existing native element push's SmallVec branch, so an empty controls row stays empty.
pub fn locate_children(
    scan: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<ElementChildren, String> {
    let push = gpui.div_push_any.ok_or("native element push unavailable")?;
    let code = body(scan, push, 2048).ok_or("native element push unmapped")?;
    let capacity = one(
        code.windows(6)
            .filter_map(|window| {
                let cap = hex_operand(&window[0].text, "mov rax,[rsi+", "h]")?;
                let inline = window[1]
                    .text
                    .strip_prefix("mov edx,")?
                    .parse::<usize>()
                    .ok()?;
                let threshold = window[2]
                    .text
                    .strip_prefix("cmp rax,")?
                    .parse::<usize>()
                    .ok()?;
                let len = hex_operand(&window[5].text, "mov rax,[rsi+", "h]")?;
                (window[3].text.starts_with("jb ")
                    && window[4].text == "mov rdx,rax"
                    && threshold == inline.checked_add(1)?
                    && (1..=8).contains(&inline))
                .then_some((cap, len, inline))
            })
            .map(|(cap, _, _)| cap)
            .collect(),
        "native children capacity",
    )
    .map_err(|error| format!("{error}; element push {push:#x}"))?;
    let (heap_len, inline_capacity) = code
        .windows(6)
        .find_map(|window| {
            (hex_operand(&window[0].text, "mov rax,[rsi+", "h]") == Some(capacity)).then_some(())?;
            let inline = window[1]
                .text
                .strip_prefix("mov edx,")?
                .parse::<usize>()
                .ok()?;
            let len = hex_operand(&window[5].text, "mov rax,[rsi+", "h]")?;
            Some((len, inline))
        })
        .ok_or("native children length branch missing")?;
    let shift = one(
        code.iter()
            .filter_map(|line| line.text.strip_prefix("shl r10,")?.parse::<usize>().ok())
            .collect(),
        "native child stride",
    )?;
    let stride = 1usize
        .checked_shl(
            shift
                .try_into()
                .map_err(|_| "native child stride overflow")?,
        )
        .ok_or("native child stride overflow")?;
    if stride != phoenix_sigs::desktop::layout::ANY_ELEMENT
        || capacity
            != stride
                .checked_mul(inline_capacity)
                .ok_or("native inline children overflow")?
        || heap_len != size_of::<usize>()
        || layout
            .div
            .children
            .checked_add(capacity + size_of::<usize>())
            .is_none_or(|end| end > layout.div.size)
        || !has(&code, "mov r9,[rsi]")
        || !has(&code, "cmovb r9,rsi")
        || !has(&code, "mov [r9+r10],rbx")
        || !has(&code, &format!("mov [rsi+{heap_len:X}],rax"))
            && !has(&code, &format!("mov [rsi+{heap_len:X}h],rax"))
    {
        return Err("Native controls row SmallVec ownership changed".into());
    }
    Ok(ElementChildren {
        field: layout.div.children,
        capacity_or_inline_len: capacity,
        heap_len,
        inline_capacity,
        stride,
    })
}

fn hex_operand(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let text = text.strip_prefix(prefix)?;
    let value = text.strip_suffix(suffix).or_else(|| {
        suffix
            .strip_prefix('h')
            .and_then(|suffix| text.strip_suffix(suffix))
    })?;
    usize::from_str_radix(value, 16).ok()
}

pub fn locate_tooltip(
    scan: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<TooltipClickable, String> {
    let witness = one(
        anchored(scan, b"char-count-upsell-icon", "lea rdx,[")
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 4096).is_some_and(|code| {
                    code.iter().any(|line| {
                        line.target.is_some_and(|address| {
                            scan.read(address, 29) == Some(b"PREMIUM_MESSAGE_LENGTH_UPSELL")
                        })
                    })
                })
            })
            .collect(),
        "native tooltip witness",
    )?;
    let code = body(scan, witness, 4096).ok_or("tooltip witness unmapped")?;
    let calls: Vec<_> = code
        .iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
        .collect();
    let constructor = one(
        calls
            .iter()
            .copied()
            .filter(|entry| {
                body(scan, *entry, 2048).is_some_and(|code| {
                    code.iter().any(|line| line.target == Some(gpui.div_new))
                        && has(&code, "mov [rbp+100h],r9")
                        && has(&code, "rep movsb [rdi],[rsi]")
                        && has(&code, "movups [rbx+0B0h],xmm0")
                })
            })
            .collect(),
        "tooltip Clickable constructor",
    )?;
    let ctor = body(scan, constructor, 2048).ok_or("Clickable constructor unmapped")?;
    let div_offset = one(
        ctor.windows(4)
            .filter_map(|window| {
                let offset = hex_operand(&window[0].text, "lea rdi,[rbx+", "h]")?;
                let count = hex_operand(&window[2].text, "mov ecx,", "h")?;
                (count == layout.div.size && window[3].text == "rep movsb [rdi],[rsi]")
                    .then_some(offset)
            })
            .collect(),
        "tooltip Clickable Div ownership",
    )?;
    let caption = one(
        calls
            .iter()
            .copied()
            .filter(|entry| {
                let Some(bytes) = scan.read(*entry, 8) else {
                    return false;
                };
                let prefix = x86::disasm(bytes, *entry, 2);
                if prefix.len() != 2
                    || prefix[0].text != "xor r9d,r9d"
                    || !prefix[1].text.starts_with("jmp ")
                {
                    return false;
                }
                let Some(target) = prefix[1].target else {
                    return false;
                };
                if target != *entry + 8 {
                    return false;
                }
                let Some(bytes) = scan.read(target, 88) else {
                    return false;
                };
                let wrapper = x86::disasm(bytes, target, usize::MAX);
                if !has(&wrapper, "mov word ptr [rax+80h],100h") || !has(&wrapper, "mov r9,rax") {
                    return false;
                }
                wrapper
                    .iter()
                    .filter(|line| line.text.starts_with("call "))
                    .filter_map(|line| line.target)
                    .any(|target| {
                        body(scan, target, 2048).is_some_and(|code| {
                            has(&code, "mov rsi,rdx")
                                && has(&code, "mov rbx,rcx")
                                && has(&code, "movups xmm3,[r8]")
                                && has(&code, "mov rax,[r8+10h]")
                                && has(&code, "rep movsb [rdi],[rsi]")
                                && code
                                    .iter()
                                    .filter(|line| line.text.starts_with("call "))
                                    .filter_map(|line| line.target)
                                    .any(|target| {
                                        body(scan, target, 8192).is_some_and(|code| {
                                            // Full native tooltip assembly: content, target references and owned callbacks.
                                            has(&code, "mov ecx,218h")
                                                && has(&code, "mov ecx,2A0h")
                                                && code
                                                    .iter()
                                                    .filter(|line| line.text.starts_with("call "))
                                                    .filter_map(|line| line.target)
                                                    .any(|entry| {
                                                        scan.read(entry, 12).is_some_and(|bytes| {
                                                            let access =
                                                                x86::disasm(bytes, entry, 2);
                                                            access.len() == 2
                                                                && access[0].text
                                                                    == format!(
                                                                        "add rcx,{div_offset:X}h"
                                                                    )
                                                                && access[1]
                                                                    .text
                                                                    .starts_with("jmp ")
                                                                && access[1].target
                                                                    == Some(gpui.div_style_mut)
                                                        })
                                                    })
                                                && code.iter().any(|line| {
                                                    line.target.is_some_and(|address| {
                                                        scan.read(address, 18)
                                                            == Some(b"mana-tooltip-hover")
                                                    })
                                                })
                                        })
                                    })
                        })
                    })
            })
            .collect(),
        "native tooltip caption builder",
    )?;
    let into_any = one(
        anchored(
            scan,
            b"mana_gpui::components::clickable::Clickable",
            "lea rax,[",
        )
        .into_iter()
        .filter(|entry| {
            body(scan, *entry, 512).is_some_and(|code| {
                has(&code, "mov rsi,rcx")
                    && has(&code, "mov rcx,rsi")
                    && has(&code, "mov qword ptr [rsp+30h],2")
                    && code.iter().any(|line| line.text.starts_with("mov r8d,"))
            })
        })
        .collect(),
        "typed Clickable element conversion",
    )?;
    let conversion = body(scan, into_any, 512).ok_or("Clickable conversion unmapped")?;
    let size = one(
        conversion
            .iter()
            .filter_map(|line| hex_operand(&line.text, "mov r8d,", "h"))
            .collect(),
        "Clickable size",
    )?;
    if size > 4096
        || div_offset
            .checked_add(layout.div.size)
            .is_none_or(|end| end > size)
        || size != 0x218
    {
        return Err("Tooltip Clickable ownership layout changed".into());
    }
    Ok(TooltipClickable {
        constructor,
        caption,
        into_any,
        size,
        div_offset,
        div_size: layout.div.size,
    })
}
fn body(image: &Image<'_>, entry: usize, bound: usize) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(entry)?;
    (entry == start && end.checked_sub(start)? <= bound).then_some(())?;
    Some(x86::disasm(
        image.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
fn has(lines: &[Line], wanted: &str) -> bool {
    lines.iter().any(|line| line.text == wanted)
}
fn one(mut values: Vec<usize>, name: &str) -> Result<usize, String> {
    values.sort_unstable();
    values.dedup();
    match values.as_slice() {
        [value] => Ok(*value),
        _ => Err(format!("composer UI {name}: expected one validated path")),
    }
}
fn callers(scan: &ReferenceScan<'_, '_>, entry: usize) -> Vec<usize> {
    scan.code_refs(entry..entry + 1)
        .into_iter()
        .filter(|r| r.line.text.starts_with("call "))
        .map(|r| r.function)
        .collect()
}
fn anchored(scan: &ReferenceScan<'_, '_>, name: &[u8], register: &str) -> Vec<usize> {
    scan.find_bytes(name)
        .into_iter()
        .flat_map(|anchor| scan.code_refs(anchor..anchor + 1))
        .filter(|r| r.line.text.starts_with(register))
        .map(|r| r.function)
        .collect()
}

pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    composer: &ComposerSubmit,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<ComposerRow, String> {
    let coach = one(
        anchored(scan, b"draft-coachmark-target", "lea r8,[")
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 1024).is_some_and(|code| {
                    has(&code, "cmp byte ptr [r8],0")
                        && has(&code, "mov rsi,rdx")
                        && has(&code, "rep movsb [rdi],[rsi]")
                })
            })
            .collect(),
        "coachmark conditional",
    )?;
    let bridge = one(
        callers(scan, coach)
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 128)
                    .is_some_and(|code| has(&code, "mov [rax],r8b") && has(&code, "mov r8,rax"))
            })
            .collect(),
        "coachmark bridge",
    )?;
    let composer_render = one(
        callers(scan, bridge)
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 128 * 1024).is_some_and(|code| {
                    has(&code, "mov r15,r9")
                        && has(&code, "mov r12,r8")
                        && has(&code, "mov r13,rdx")
                        && has(
                            &code,
                            &format!("lea rdx,[r13+{:X}h]", composer.entity_offset),
                        )
                        && code.iter().any(|line| {
                            line.target == Some(gpui.div_new) && line.text.starts_with("call ")
                        })
                        && code.iter().any(|line| {
                            line.target.is_some_and(|target| {
                                scan.read(target, 17) == Some(b"ChatComposerEmpty")
                            })
                        })
                })
            })
            .collect(),
        "composer renderer",
    )?;
    let conditional_child = one(
        anchored(scan, b"STICKER_BUTTON_LABEL", "lea rdx,[")
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 2048).is_some_and(|code| {
                    has(&code, "cmp byte ptr [rax],0")
                        && has(&code, "mov r12,[r8+10h]")
                        && has(&code, "mov sil,[r12]")
                        && has(&code, &format!("mov ecx,{:X}h", layout.div.size))
                        && has(&code, "rep movsb [rdi],[rsi]")
                })
            })
            .collect(),
        "native sticker conditional",
    )?;
    let row_builder = one(
        callers(scan, conditional_child)
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 128).is_some_and(|code| {
                    has(&code, "mov [rax],r8b")
                        && has(&code, "mov [r8],rax")
                        && has(&code, "movups xmm0,[r9]")
                        && has(&code, "mov [r8+18h],rax")
                })
            })
            .collect(),
        "native controls row mover",
    )?;
    let row_call = one(
        scan.code_refs(row_builder..row_builder + 1)
            .into_iter()
            .filter(|reference| {
                reference.function == composer_render && reference.line.text.starts_with("call ")
            })
            .map(|reference| reference.line.addr)
            .collect(),
        "controls row call",
    )?;
    let composer_call = one(
        scan.code_refs(composer_render..composer_render + 1)
            .into_iter()
            .filter(|reference| {
                reference.line.text.starts_with("call ")
                    && body(scan, reference.function, 128).is_some_and(|code| {
                        has(&code, "mov rsi,rcx")
                            && has(&code, "mov rcx,[rsp+0A8h]")
                            && has(&code, "mov r10,[rsp+0A0h]")
                            && has(&code, "mov [rsp+28h],rcx")
                            && has(&code, "mov [rsp+20h],r10")
                            && has(&code, "mov r9,rax")
                            && has(&code, "mov rax,rsi")
                    })
            })
            .map(|reference| reference.line.addr)
            .collect(),
        "composer six-argument forwarding call",
    )?;
    let apps = one(
        anchored(scan, b"apps-button", "lea rdx,[")
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 2048).is_some_and(|code| {
                    has(&code, "cmp byte ptr [rax],0")
                        && has(&code, &format!("mov ecx,{:X}h", layout.div.size))
                        && has(&code, "rep movsb [rdi],[rsi]")
                        && code.iter().any(|line| {
                            line.target
                                .is_some_and(|address| scan.read(address, 8) == Some(b"AppsAPPS"))
                        })
                })
            })
            .collect(),
        "final native Apps control",
    )?;
    let controls_builder = one(
        callers(scan, apps)
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 128).is_some_and(|code| {
                    has(&code, "mov [rax],r8b")
                        && has(&code, "mov [r8],rax")
                        && has(&code, "movups xmm0,[r9]")
                        && has(&code, "movups xmm1,[r9+10h]")
                })
            })
            .collect(),
        "final expression controls mover",
    )?;
    let controls_call = one(
        scan.code_refs(controls_builder..controls_builder + 1)
            .into_iter()
            .filter(|reference| {
                reference.function == composer_render && reference.line.text.starts_with("call ")
            })
            .map(|reference| reference.line.addr)
            .collect(),
        "final expression controls call",
    )?;
    if controls_call <= row_call {
        return Err("native expression control order changed".into());
    }
    let send = one(
        anchored(scan, b"SEND_MESSAGE", "lea rdx,[")
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 4096).is_some_and(|code| {
                    has(&code, "cmp byte ptr [rax],0")
                        && has(&code, "mov r13,[r8+18h]")
                        && has(&code, "mov r14,[r8+20h]")
                        && has(&code, "mov rax,[r8+28h]")
                        && has(&code, "rep movsb [rdi],[rsi]")
                })
            })
            .collect(),
        "separate native Send control",
    )?;
    let send_mover = one(
        callers(scan, send)
            .into_iter()
            .filter(|entry| {
                body(scan, *entry, 128).is_some_and(|code| {
                    has(&code, "mov [rax],r8b")
                        && has(&code, "mov [r8],rax")
                        && has(&code, "mov [r8+28h],rax")
                })
            })
            .collect(),
        "separate native Send mover",
    )?;
    let send_call = one(
        scan.code_refs(send_mover..send_mover + 1)
            .into_iter()
            .filter(|reference| {
                reference.function == composer_render && reference.line.text.starts_with("call ")
            })
            .map(|reference| reference.line.addr)
            .collect(),
        "separate native Send call",
    )?;
    let render = body(scan, composer_render, 128 * 1024).ok_or("composer renderer unmapped")?;
    if send_call <= controls_call
        || render
            .iter()
            .find(|line| line.addr > send_call && line.text.starts_with("call "))
            .and_then(|line| line.target)
            != Some(gpui.div_child_div)
    {
        return Err("native expression row/Send divider boundary changed".into());
    }
    Ok(ComposerRow {
        composer_render,
        composer_call,
        row_call,
        row_builder,
        conditional_child,
        controls_call,
        controls_builder,
        entity_offset: composer.entity_offset,
    })
}

