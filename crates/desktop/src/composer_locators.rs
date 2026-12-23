//! Read-only RichTextState insertion discovery. No hook, cached App or composer identity is created.
use crate::{command_locators::ComposerSubmit, reference_scan::ReferenceScan};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};

#[derive(Clone, Copy, Debug)]
pub struct Insertion {
    pub replace_selection: usize,
    pub update: usize,
    pub downgrade: usize,
    pub weak_drop: usize,
    pub focus: usize,
    pub model_type: [u64; 2],
    pub readonly: usize,
    pub channel_tag: u32,
    pub channel_offset: usize,
    pub weak_pointer: usize,
    pub draft_get: usize,
    pub draft_drop: usize,
    pub store_ref: usize,
    /// Native public selection.last_selected query, without analytics/default fallback.
    pub last_selected: Option<usize>,
    pub selection_state: Option<SelectionState>,
    /// Raw remembered guild-channel ID, before native eligibility/default/preview policy.
    pub remembered_channel: Option<usize>,
}
#[derive(Clone, Copy, Debug)]
pub struct SelectionState {
    pub read: usize,
    pub cache_offset: usize,
}
fn body(image: &Image<'_>, address: usize) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(address)?;
    (start == address && end - start <= 8192).then_some(())?;
    Some(x86::disasm(
        image.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
fn has(lines: &[Line], value: &str) -> bool {
    lines.iter().any(|l| l.text == value)
}
fn calls(lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn one(mut values: Vec<usize>, name: &str) -> Result<usize, String> {
    values.sort_unstable();
    values.dedup();
    match values.as_slice() {
        [value] => Ok(*value),
        _ => Err(format!("composer {name}: expected one proven native path")),
    }
}
fn hex(value: &str) -> Option<usize> {
    usize::from_str_radix(value.trim_end_matches('h'), 16).ok()
}
fn context_is_sixth_argument(lines: &[Line]) -> bool {
    let pushes = lines
        .iter()
        .take_while(|l| l.text.starts_with("push "))
        .count();
    let Some(allocation) = lines
        .get(pushes)
        .and_then(|l| l.text.strip_prefix("sub rsp,"))
        .and_then(hex)
    else {
        return false;
    };
    let Some(bias) = lines
        .get(pushes + 1)
        .and_then(|l| l.text.strip_prefix("lea rbp,[rsp+"))
        .and_then(|s| s.strip_suffix(']'))
        .and_then(hex)
    else {
        return false;
    };
    let Some(slot) = allocation
        .checked_add(pushes * 8 + 0x30)
        .and_then(|n| n.checked_sub(bias))
    else {
        return false;
    };
    lines
        .iter()
        .filter_map(|l| {
            l.text
                .strip_prefix("mov r15,[rbp+")
                .and_then(|s| s.strip_suffix(']'))
                .and_then(hex)
        })
        .filter(|&v| v == slot)
        .count()
        >= 2
}
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    composer: &ComposerSubmit,
) -> Result<Insertion, String> {
    let image: &Image<'_> = scan;
    let setter = body(image, composer.rich_text_set).ok_or("composer setter unavailable")?;
    let notify = one(
        setter
            .windows(3)
            .filter_map(|w| {
                (w[0].text == "mov rcx,rdi"
                    && w[1].text == "mov rdx,rsi"
                    && w[2].text.starts_with("call "))
                .then_some(w[2].target)
                .flatten()
            })
            .collect(),
        "notification",
    )?;
    // The existing setter proves both text layout and the two caret fields. Derive them instead
    // of assuming that a similar-looking rich editor has the same model representation.
    let carets = setter
        .windows(3)
        .find_map(|w| {
            let length = format!("mov rax,[rdi+{:X}h]", composer.text_length_offset);
            (w[0].text == length
                && w[1].text.starts_with("mov [rdi+")
                && w[2].text.starts_with("mov [rdi+"))
            .then(|| [w[1].text.clone(), w[2].text.clone()])
        })
        .ok_or("composer caret layout unavailable")?;
    let read_caret = |store: &str, register: &str| {
        store
            .strip_prefix("mov [rdi+")
            .and_then(|s| s.strip_suffix("],rax"))
            .map(|offset| format!("mov {register},[rsi+{offset}]"))
    };
    let first = read_caret(&carets[0], "rdi").ok_or("composer first caret")?;
    let second = read_caret(&carets[1], "r14").ok_or("composer second caret")?;
    let mut candidates = Vec::new();
    for reference in scan.code_refs(notify..notify + 1) {
        let Some(lines) = body(image, reference.function) else {
            continue;
        };
        if !has(&lines, "cmp dword ptr [rdx],1")
            || !has(&lines, &first)
            || !has(&lines, &second)
            || !has(
                &lines,
                &format!("mov r8,[rsi+{:X}h]", composer.text_pointer_offset),
            )
            || !has(
                &lines,
                &format!("mov rcx,[rsi+{:X}h]", composer.text_length_offset),
            )
            || !has(&lines, "cmp r15d,10000h")
            || !has(&lines, "add r11,2")
            || !has(&lines, "mov rcx,rsi")
            || !has(&lines, "mov rdx,r15")
            || !context_is_sixth_argument(&lines)
        {
            continue;
        }
        // An ordinary paste caller supplies None for the range and forwards the borrowed UTF-8
        // pointer/length and RichText Context. This independently witnesses the six-argument ABI.
        let ordinary = scan
            .code_refs(reference.function..reference.function + 1)
            .into_iter()
            .any(|r| {
                let Some(b) = body(image, r.function) else {
                    return false;
                };
                has(&b, "mov qword ptr [rbp-50h],0")
                    && has(&b, "mov r8,[rbp-18h]")
                    && has(&b, "mov [rsp+28h],rdi")
                    && has(&b, "lea rdx,[rbp-50h]")
                    && has(&b, "mov rcx,rsi")
                    && has(&b, "mov rdi,r9")
                    && has(&b, "mov r9,[rbp-28h]")
            });
        if ordinary {
            candidates.push(reference.function);
        }
    }
    let replace_selection = one(candidates, "selection replacement")?;
    let replace = body(image, replace_selection).ok_or("composer insertion unavailable")?;
    let readonly = replace
        .iter()
        .find_map(|l| {
            l.text
                .strip_prefix("cmp byte ptr [rcx+")?
                .strip_suffix("h],0")
                .and_then(|s| usize::from_str_radix(s, 16).ok())
        })
        .ok_or("composer readonly guard")?;
    // Recover the original clear callback and its App.update, TypeId and paired Context lifetime.
    let callback = one(
        scan.code_refs(composer.rich_text_set..composer.rich_text_set + 1)
            .into_iter()
            .filter_map(|r| {
                let b = body(image, r.function)?;
                (has(&b, "mov rax,[r8+18h]")
                    && has(&b, "lea r9,[rbp-30h]")
                    && has(&b, "xor r8d,r8d"))
                .then_some(r.function)
            })
            .collect(),
        "typed clear callback",
    )?;
    let closure = body(image, callback).ok_or("composer callback")?;
    let targets = calls(&closure);
    let set_at = targets
        .iter()
        .position(|&f| f == composer.rich_text_set)
        .ok_or("composer clear call")?;
    let downgrade = *targets
        .get(set_at.wrapping_sub(1))
        .ok_or("composer downgrade")?;
    let weak_drop = *targets.get(set_at + 1).ok_or("composer weak drop")?;
    let weak_start = closure
        .windows(3)
        .filter(|w| w[1].text == "mov rcx,r14" && w[2].target == Some(downgrade))
        .find_map(|w| {
            w[0].text
                .strip_prefix("lea r14,[rbp-")?
                .strip_suffix(']')
                .and_then(hex)
        })
        .ok_or("composer Context weak start")?;
    let weak_owner = closure
        .iter()
        .find_map(|l| {
            l.text
                .strip_prefix("lea rcx,[rbp-")?
                .strip_suffix(']')
                .and_then(hex)
        })
        .filter(|&n| n < weak_start)
        .ok_or("composer Context weak owner")?;
    let weak_pointer = weak_start
        .checked_sub(weak_owner)
        .filter(|&n| n == 8)
        .ok_or("composer Context weak owner layout")?;
    if !has(&closure, "mov [r14-8],rbx") {
        return Err("composer Context App layout changed".into());
    }
    let type_address = closure
        .iter()
        .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
        .and_then(|l| l.target)
        .ok_or("composer model TypeId")?;
    let bytes = image
        .read(type_address, 16)
        .ok_or("composer TypeId bytes")?;
    let model_type = [
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..].try_into().unwrap()),
    ];
    let clear = body(image, composer.clear).ok_or("composer clear body")?;
    let store_ref = one(
        calls(&clear)
            .into_iter()
            .filter(|&f| image.read(f, 5) == Some(&[0x48, 0x8d, 0x41, 0x20, 0xc3]))
            .collect(),
        "draft StoreArcRef accessor",
    )?;
    // This is the channel-bearing mode whose native cleanup clears draft kind zero. Other
    // composer's modes must remain usable by commands which do not require a channel.
    let channel_tag = clear
        .iter()
        .find_map(|l| {
            l.text
                .strip_prefix("cmp dword ptr [rdi],")?
                .parse::<u32>()
                .ok()
        })
        .ok_or("composer channel mode")?;
    let channel_offset = clear
        .iter()
        .find_map(|l| {
            l.text
                .strip_prefix("mov rbx,[rdi+")?
                .strip_suffix(']')
                .and_then(|s| usize::from_str_radix(s.trim_end_matches('h'), 16).ok())
        })
        .ok_or("composer channel field")?;
    if !clear.windows(4).any(|w| {
        w[0].text == "mov rcx,rax"
            && w[1].text == "mov rdx,rbx"
            && w[2].text == "xor r8d,r8d"
            && w[3].text.starts_with("call ")
    }) {
        return Err("composer channel draft-kind forwarding changed".into());
    }
    let type_names = image.find_bytes(b"mana_gpui::components::rich_text::state::RichTextState");
    let update = one(
        clear
            .windows(7)
            .filter_map(|w| {
                (w.iter()
                    .any(|l| l.target.is_some_and(|t| type_names.contains(&t)))
                    && w.iter().any(|l| l.text == "mov r9d,36h"))
                .then(|| {
                    w.last()
                        .filter(|l| l.text.starts_with("call "))
                        .and_then(|l| l.target)
                })
                .flatten()
            })
            .collect(),
        "App update",
    )?;
    let clear_draft = clear
        .windows(4)
        .find_map(|w| {
            (w[0].text == "mov rcx,rax" && w[1].text == "mov rdx,rbx" && w[2].text == "xor r8d,r8d")
                .then_some(w[3].target)
                .flatten()
        })
        .and_then(|f| body(image, f))
        .ok_or("composer draft cleanup unavailable")?;
    let key_template = one(
        clear_draft
            .iter()
            .filter_map(|l| l.target)
            .filter(|&at| image.read(at, 6) == Some(&[0xc0, 1, b':', 0xc0, 0, 3]))
            .collect(),
        "draft key template",
    )?;
    let draft_get = one(
        scan.code_refs(key_template..key_template + 1)
            .into_iter()
            .filter_map(|r| {
                let b = body(image, r.function)?;
                (has(&b, "movzx eax,r9b")
                    && has(&b, "mov rdi,rdx")
                    && has(&b, "mov rsi,rcx")
                    && has(&b, "mov [rsi+50h],rax")
                    && has(&b, "movups [rsi+40h],xmm0")
                    && has(&b, "mov qword ptr [rsi],0FFFFFFFFFFFFFFFFh"))
                .then_some(r.function)
            })
            .collect(),
        "per-channel draft getter",
    )?;
    let mut draft_drops = Vec::new();
    let mut hydrated = false;
    for r in scan.code_refs(draft_get..draft_get + 1) {
        let Some(b) = body(image, r.function) else {
            continue;
        };
        if has(&b, &format!("add rbx,{:X}h", composer.entity_offset))
            && calls(&b).contains(&update)
            && has(&b, "xor r9d,r9d")
            && has(&b, "movups xmm0,[rax+8]")
            && has(&b, "push 58h")
        {
            // Native channel switch takes the first owned String and initializes this exact
            // RichText Entity. Its absent branch constructs ptr=1,len=0, not guessed text.
            hydrated = has(&b, "mov qword ptr [rbp+70h],1") && has(&b, "and qword ptr [rbp+78h],0");
        }
        if !has(&b, "push 58h") || !has(&b, "mov rsi,[rax+10h]") {
            continue;
        }
        for target in calls(&b) {
            let Some(drop) = body(image, target) else {
                continue;
            };
            if has(&drop, "add rcx,18h")
                && drop.last().is_some_and(|l| l.text.starts_with("jmp "))
                && calls(&drop).len() == 1
            {
                draft_drops.push(target);
            }
        }
    }
    if !hydrated {
        return Err("composer per-channel draft hydration witness changed".into());
    }
    let draft_drop = one(draft_drops, "owned draft drop")?;
    let mut focus = Vec::new();
    for r in scan.code_refs(type_address..type_address + 1) {
        let Some(b) = body(image, r.function) else {
            continue;
        };
        for f in calls(&b) {
            let Some(bytes) = image.read(f, 18) else {
                continue;
            };
            let b = x86::disasm(bytes, f, usize::MAX);
            if b.len() == 4
                && b[0].text == "mov rax,rdx"
                && b[1].text.starts_with("lea rdx,[rcx+")
                && b[2].text == "mov rcx,rax"
                && b[3].text.starts_with("jmp ")
            {
                focus.push(f)
            }
        }
    }
    let focus = one(focus, "typed model focus")?;
    // This independently named host query is optional; its absence must not disable the proven
    // selection insertion or explicit-channel draft reader used by other consumers.
    let last_selected = locate_last_selected(scan).ok();
    let selection_state = last_selected.and_then(|f| locate_selection_state(image, f));
    let remembered_channel = locate_remembered_channel(scan).ok();
    Ok(Insertion {
        replace_selection,
        update,
        downgrade,
        weak_drop,
        focus,
        model_type,
        readonly,
        channel_tag,
        channel_offset,
        weak_pointer,
        draft_get,
        draft_drop,
        store_ref,
        last_selected,
        selection_state,
        remembered_channel,
    })
}

fn locate_remembered_channel(scan: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    let image: &Image<'_> = scan;
    let mut found = Vec::new();
    for name in image.find_bytes(b"channel_for_guild") {
        for record in image.find_bytes(&name.to_le_bytes()) {
            if image.read_usize(record + 8) != Some(17) {
                continue;
            }
            let Some(factory) = image.read_usize(record + 16).and_then(|f| body(image, f)) else {
                continue;
            };
            for table in factory
                .iter()
                .filter(|l| l.text.starts_with("lea rdx,["))
                .filter_map(|l| l.target)
            {
                if image.read_usize(table + 8) != Some(0x58)
                    || image.read_usize(table + 16) != Some(8)
                {
                    continue;
                }
                let Some(poll) = image.read_usize(table + 24).and_then(|f| body(image, f)) else {
                    continue;
                };
                // The named API's poll serializes the getter's two-register Option immediately.
                for w in poll.windows(5) {
                    if !w[0].text.starts_with("call ")
                        || w[1].text != "nop"
                        || w[2].text != "lea r8,[rbp+28h]"
                        || w[3].text != "mov [r8],rax"
                        || w[4].text != "mov [r8+8],rdx"
                    {
                        continue;
                    }
                    let Some(getter) = w[0].target.and_then(|f| body(image, f)) else {
                        continue;
                    };
                    if !has(&getter, "mov rsi,rdx") || !has(&getter, "mov rdi,rcx") {
                        continue;
                    }
                    let Some(remembered) = calls(&getter).first().and_then(|f| body(image, *f))
                    else {
                        continue;
                    };
                    if !has(&remembered, "mov rdi,rdx") || !has(&remembered, "mov rsi,rcx") {
                        continue;
                    }
                    // The outer remembered helper suppresses a preview-specific guild. Bind only
                    // its raw child, which reads the persisted per-guild remembered map directly.
                    for raw in calls(&remembered) {
                        let Some(b) = body(image, raw) else { continue };
                        if b.iter().any(|l| {
                            l.target
                                .is_some_and(|p| image.read(p, 14) == Some(b"guild_channels"))
                        }) && has(&b, "mov rcx,[rsi]")
                            && has(&b, "mov [rbp+8],rcx")
                            && has(&b, "mov rdx,[rax+rcx*8+0B8h]")
                            && has(&b, "mov esi,1")
                            && has(&b, "xor esi,esi")
                            && has(&b, "mov rax,rsi")
                            && !has(&b, "test eax,400h")
                        {
                            found.push(raw);
                        }
                    }
                }
            }
        }
    }
    one(found, "raw remembered guild channel")
}

fn locate_selection_state(image: &Image<'_>, last_selected: usize) -> Option<SelectionState> {
    let wrapper = body(image, last_selected)?;
    let cache_offset = wrapper.iter().find_map(|l| {
        l.text
            .strip_prefix("mov rdx,[rax+")?
            .strip_suffix(']')
            .and_then(hex)
    })?;
    if !(8..=65536).contains(&cache_offset) || !cache_offset.is_multiple_of(8) {
        return None;
    }
    let [read] = calls(&wrapper).as_slice().try_into().ok()?;
    let core = body(image, read)?;
    // The native reader copies the entire 40-byte selected record, with None niche2. Its serde
    // constructor writes two Option<u64> fields and a byte bool, not a hidden owned pointer.
    if !has(&core, "mov [rsi+20h],rax")
        || !has(&core, "movups [rsi+10h],xmm1")
        || !has(&core, "mov qword ptr [rsi],2")
    {
        return None;
    }
    let scalar_record = calls(&core)
        .into_iter()
        .filter_map(|f| body(image, f))
        .any(|decode| {
            has(&decode, "cmp dword ptr [rsi],2")
                && calls(&decode)
                    .into_iter()
                    .filter_map(|f| body(image, f))
                    .any(|b| {
                        has(&b, "mov [rsi],rcx")
                            && has(&b, "mov [rsi+8],rax")
                            && has(&b, "mov [rsi+10h],r12")
                            && has(&b, "mov [rsi+18h],r13")
                            && has(&b, "mov [rsi+20h],bl")
                    })
        });
    scalar_record.then_some(SelectionState { read, cache_offset })
}

fn locate_last_selected(scan: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    let image: &Image<'_> = scan;
    let mut candidates = Vec::new();
    // The public native query registry gives a named entry, not an incidental shared string.
    // Its existing Future's first operation is a synchronous scalar-only native getter.
    for name in image.find_bytes(b"last_selected") {
        for record in image.find_bytes(&name.to_le_bytes()) {
            if image.read_usize(record + 8) != Some(13) {
                continue;
            }
            let Some(factory) = image.read_usize(record + 16).and_then(|f| body(image, f)) else {
                continue;
            };
            for table in factory
                .iter()
                .filter(|l| l.text.starts_with("lea rdx,["))
                .filter_map(|l| l.target)
            {
                if image.read_usize(table + 8) != Some(16)
                    || image.read_usize(table + 16) != Some(8)
                {
                    continue;
                }
                let Some(poll) = image.read_usize(table + 24).and_then(|f| body(image, f)) else {
                    continue;
                };
                if !poll.iter().any(|l| {
                    l.target
                        .is_some_and(|at| image.read(at, 8) == Some(b"guild_id"))
                }) || !poll.iter().any(|l| {
                    l.target
                        .is_some_and(|at| image.read(at, 10) == Some(b"channel_id"))
                }) {
                    continue;
                }
                let Some(get) = calls(&poll).first().copied() else {
                    continue;
                };
                let Some(b) = body(image, get) else { continue };
                if has(&b, "mov rax,[rdx]")
                    && has(&b, "cmp rax,2")
                    && has(&b, "test byte ptr [rsp+38h],1")
                    && has(&b, "mov rdx,[rsp+40h]")
                    && has(&b, "mov [rsi],rax")
                    && has(&b, "mov [rsi+8],rcx")
                    && has(&b, "mov [rsi+10h],rdx")
                    && has(&b, "mov qword ptr [rsi],2")
                    && calls(&b).len() == 1
                {
                    let core = body(image, calls(&b)[0]).ok_or("native selected-state reader")?;
                    if core.iter().any(|l| {
                        l.target
                            .is_some_and(|at| image.read(at, 8) == Some(b"selected"))
                    }) {
                        candidates.push(get);
                    }
                }
            }
        }
    }
    one(candidates, "native last-selected tuple")
}
