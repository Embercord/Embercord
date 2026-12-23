//! Native FocusTrap and typed dismiss-action discovery; shared by native modal scopes.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    pattern::Pattern,
    x86::{self, Line},
};
#[path = "focus_action_locators.rs"]
mod action_records;
#[path = "focus_current_activation.rs"]
mod current_activation;

#[cfg(feature = "native-development-hooks")]
impl FocusState {
    pub(crate) fn matches_current_window(self) -> bool {
        current_activation::matches_window(self)
    }
}

/// Owned immutable-image offsets for a live Window's native focus state.
/// The current key contains two u32 halves; these are not an Entity identity.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FocusState {
    pub current_key: usize,
    pub generation: usize,
    pub enabled: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Symbols {
    pub new: usize,
    pub into_any: usize,
    pub clone_focus: usize,
    pub interactivity_accessor: usize,
    pub new_focus: usize,
    pub slot_drop: usize,
    pub arc_drop: usize,
    pub trap_bytes: usize,
    pub actions: usize,
    pub dismiss_ids: Vec<[u64; 2]>,
    pub cancel_id: [u64; 2],
    pub focus: usize,
    pub state: FocusState,
    pub focused: usize,
    pub blur: usize,
    pub key_context: usize,
    pub action_registration: usize,
    pub official_escape: Option<OfficialEscape>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfficialEscape {
    pub keys: crate::focus_keymap_official::Symbols,
    pub context: crate::focus_escape_locators::ContextMetadata,
    pub route: crate::focus_escape_locators::RouteWitnesses,
}
/// Native storage/ownership only. Settings' action identities are not necessarily modal Cancel.
/// Keep this separate from an accepted Escape-routing contract.
#[derive(Clone, Debug)]
pub struct ScopeMetadata {
    pub new: usize,
    pub into_any: usize,
    pub clone_focus: usize,
    pub interactivity_accessor: usize,
    pub new_focus: usize,
    pub slot_drop: usize,
    pub arc_drop: usize,
    pub trap_bytes: usize,
    pub actions: usize,
    pub settings_action_ids: Vec<[u64; 2]>,
}
fn body(image: &Image<'_>, address: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(address)?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn calls(lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
        .collect()
}
fn size_copy(lines: &[Line]) -> Option<usize> {
    lines.iter().rev().find_map(|line| {
        let s = line.text.strip_prefix("mov r8d,")?;
        usize::from_str_radix(s.trim_end_matches('h'), 16).ok()
    })
}
fn memory_disp(text: &str, register: &str) -> Option<usize> {
    let needle = format!("[{register}+");
    let start = text.find(&needle)? + needle.len();
    let rest = text.get(start..)?;
    let end = rest.find(']')?;
    usize::from_str_radix(rest[..end].trim_end_matches('h'), 16).ok()
}
#[allow(
    dead_code,
    reason = "Original scanner entry retained for offline locator checks"
)]
pub fn locate(
    image: &Image<'_>,
    settings: usize,
    div_into_any: usize,
    div_size: usize,
) -> Result<Symbols, String> {
    locate_scanned(
        &ReferenceScan::legacy(image),
        settings,
        div_into_any,
        div_size,
    )
}
pub fn locate_scanned(
    image: &ReferenceScan<'_, '_>,
    settings: usize,
    _div_into_any: usize,
    div_size: usize,
) -> Result<Symbols, String> {
    let scope = locate_scope_scanned(image, settings, div_size)?;
    let (key_context, cancel_id, dismiss_ids, official_escape) =
        if image.find_bytes(b"account-loading").is_empty() {
            // Current settings actions have their own identities. The modal's Cancel action is
            // independently named and typed by native popover registrations, not guessed from them.
            let keys = crate::focus_keymap_official::locate_scanned(image)?;
            let precedence = crate::focus_keymap_official::locate_precedence(image, &keys)?;
            let context = crate::focus_escape_locators::locate_context(
                image,
                div_size,
                scope.interactivity_accessor,
            )?;
            let route = crate::focus_escape_locators::locate_route_witnesses(image, &context)?;
            if precedence.window_input != route.input_dispatch {
                return Err("native Escape routing and binding dispatch owners disagree".into());
            }
            let setter = key_context_setter(image, div_size)?;
            let cancel = keys.ui_cancel.type_id;
            (
                setter,
                cancel,
                vec![cancel],
                Some(OfficialEscape {
                    keys,
                    context,
                    route,
                }),
            )
        } else {
            let (setter, cancel) = key_context(image, div_size, &scope.settings_action_ids)?;
            escape_ownership(image)?;
            (setter, cancel, scope.settings_action_ids.clone(), None)
        };
    let action_registration = action_registration(image, scope.actions)?;
    let (focus, focused, blur, state) = activation_scanned(image)?;
    Ok(Symbols {
        new: scope.new,
        into_any: scope.into_any,
        clone_focus: scope.clone_focus,
        interactivity_accessor: scope.interactivity_accessor,
        new_focus: scope.new_focus,
        slot_drop: scope.slot_drop,
        arc_drop: scope.arc_drop,
        trap_bytes: scope.trap_bytes,
        actions: scope.actions,
        dismiss_ids,
        cancel_id,
        focus,
        state,
        focused,
        blur,
        key_context,
        action_registration,
        official_escape,
    })
}
pub fn locate_scope_scanned(
    image: &ReferenceScan<'_, '_>,
    settings: usize,
    div_size: usize,
) -> Result<ScopeMetadata, String> {
    let settings_lines = body(image, settings).ok_or("settings layer body unavailable")?;
    let settings_calls = calls(&settings_lines);
    let mut choices = Vec::new();
    for (index, &child) in settings_calls.iter().enumerate() {
        let Some(child_body) = body(image, child) else {
            continue;
        };
        let child_calls = calls(&child_body);
        if child_calls.len() != 3 {
            continue;
        }
        let Some(trap_bytes) = size_copy(&child_body) else {
            continue;
        };
        if !(div_size + 32..=0x400).contains(&trap_bytes) {
            continue;
        }
        let Some(&new) = index.checked_sub(1).and_then(|i| settings_calls.get(i)) else {
            continue;
        };
        let Some(new_body) = body(image, new) else {
            continue;
        };
        let nc = calls(&new_body);
        if nc.len() != 6 || size_copy(&new_body) != Some(div_size) {
            continue;
        }
        let clone_focus = nc[0];
        let track_focus = nc[4];
        let Some(track_body) = body(image, track_focus) else {
            continue;
        };
        let track_calls = calls(&track_body);
        if track_calls.len() != 6
            || track_calls[1] != clone_focus
            || !track_body
                .iter()
                .any(|line| line.text == "lock dec qword ptr [rax]")
        {
            continue;
        }
        let Some(&into_any) = settings_calls.get(index + 1) else {
            continue;
        };
        let Some(into_body) = body(image, into_any) else {
            continue;
        };
        if size_copy(&into_body) != Some(trap_bytes) || calls(&into_body).len() != 2 {
            continue;
        }
        choices.push((
            new,
            child,
            into_any,
            clone_focus,
            track_calls[3],
            track_calls[4],
            trap_bytes,
        ));
    }
    choices.sort_unstable();
    choices.dedup();
    let [(new, child, into_any, clone_focus, slot_drop, arc_drop, trap_bytes)] = choices.as_slice()
    else {
        return Err(format!(
            "native FocusTrap has {} validated builder groups",
            choices.len()
        ));
    };
    const FACTORY: Pattern =
        Pattern::new("48 8B BA ?? ?? ?? ?? B9 08 00 00 00 31 C0 F0 48 0F B1 4F 10");
    let mut factories = image
        .scan(FACTORY)
        .into_iter()
        .filter_map(|at| Some(image.function_bounds(at)?.0))
        .filter(|&address| {
            body(image, address).is_some_and(|lines| {
                [
                    "mov [rsi],edi",
                    "mov [rsi+4],edx",
                    "mov [rsi+8],r14",
                    "mov qword ptr [rsi+10h],0",
                    "mov byte ptr [rsi+18h],0",
                ]
                .iter()
                .all(|want| lines.iter().any(|line| line.text == *want))
            })
        })
        .collect::<Vec<_>>();
    factories.sort_unstable();
    factories.dedup();
    let [new_focus] = factories.as_slice() else {
        return Err(format!(
            "FocusHandle factory has {} validated candidates",
            factories.len()
        ));
    };
    let interactivity_accessor =
        calls(&body(image, calls(&body(image, *new).unwrap())[4]).unwrap())[0];
    let mut scopes = Vec::new();
    for r in image.code_refs(*child..*child + 1) {
        let Some(lines) = body(image, r.function) else {
            continue;
        };
        if !calls(&lines).contains(new) {
            continue;
        }
        let mut entries = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            if !line.text.starts_with("movups xmm0,[") {
                continue;
            }
            let Some(address) = line.target else {
                continue;
            };
            if lines
                .get(index + 1)
                .is_none_or(|line| line.text != "movups [rax+rcx],xmm0")
            {
                continue;
            }
            let Some(table) = lines[index + 1..]
                .iter()
                .take(8)
                .find(|line| line.text.starts_with("lea rdx,["))
                .and_then(|line| line.target)
            else {
                continue;
            };
            let Some(callback) = image.read_usize(table + 0x28) else {
                continue;
            };
            let Some(callback_body) = body(image, callback) else {
                continue;
            };
            if !callback_body.iter().any(|line| line.text == "test bl,bl") {
                continue;
            }
            let Some(offset) = lines[..index].iter().rev().take(24).find_map(|line| {
                line.text
                    .starts_with("cmp ")
                    .then(|| memory_disp(&line.text, "rbx"))
                    .flatten()
            }) else {
                continue;
            };
            let Some(data) = image.read(address, 16) else {
                continue;
            };
            let id = [
                u64::from_le_bytes(data[..8].try_into().unwrap()),
                u64::from_le_bytes(data[8..].try_into().unwrap()),
            ];
            entries.push((offset, id));
        }
        if entries.len() == 2 && entries[0].0 == entries[1].0 && entries[0].1 != entries[1].1 {
            scopes.push((
                entries[0].0,
                entries.iter().map(|(_, id)| *id).collect::<Vec<_>>(),
            ));
        }
        // Current Phoenix moves the same typed records through a Vec::push helper instead of
        // inlining its capacity check and stores. The enclosing FocusTrap call graph remains
        // mandatory; the helper independently proves the record and vector layouts.
        if let Some(scope) = action_records::action_scope(image, &lines, interactivity_accessor) {
            scopes.push(scope);
        }
        if let Some(scope) = action_records::inline_scope(
            image,
            &lines,
            interactivity_accessor,
            *slot_drop,
            *arc_drop,
        ) {
            scopes.push(scope);
        }
    }
    scopes.sort();
    scopes.dedup();
    let [(actions, action_ids)] = scopes.as_slice() else {
        return Err(format!(
            "native FocusTrap action storage has {} validated groups",
            scopes.len()
        ));
    };
    Ok(ScopeMetadata {
        new: *new,
        into_any: *into_any,
        clone_focus: *clone_focus,
        interactivity_accessor,
        new_focus: *new_focus,
        slot_drop: *slot_drop,
        arc_drop: *arc_drop,
        trap_bytes: *trap_bytes,
        actions: *actions,
        settings_action_ids: action_ids.clone(),
    })
}
fn escape_ownership(image: &ReferenceScan<'_, '_>) -> Result<(), String> {
    let mut owners = Vec::new();
    for at in image.find_bytes(b"OwnsEscapeSelectComboboxTimeFieldColorPickerPopoverSheet") {
        for reference in image.code_refs(at..at + 1) {
            let Some(helper) = body(image, reference.function) else {
                continue;
            };
            if !helper.iter().any(|l| l.text == "mov r8d,0Ah")
                || !helper.iter().any(|l| l.text == "setne bl")
            {
                continue;
            }
            for caller in image.code_refs(reference.function..reference.function + 1) {
                let Some(lines) = body(image, caller.function) else {
                    continue;
                };
                let Some(index) = lines.iter().position(|l| l.addr == caller.line.addr) else {
                    continue;
                };
                if !lines[..index].iter().any(|l| l.text == "mov ecx,61637365h")
                    || !lines[..index].iter().any(|l| l.text == "xor eax,6570h")
                {
                    continue;
                }
                let after = &lines[index + 1..];
                if after.first().is_some_and(|l| l.text == "test al,al")
                    && after.get(1).is_some_and(|l| l.text.starts_with("jne "))
                    && after
                        .iter()
                        .any(|l| l.text.starts_with("mov byte ptr [rsi+") && l.text.ends_with(",0"))
                {
                    owners.push(reference.function)
                }
            }
        }
    }
    owners.sort_unstable();
    owners.dedup();
    if owners.len() != 1 {
        return Err("native pre-key Escape ownership gate changed".into());
    }
    Ok(())
}
fn action_registration(image: &Image<'_>, actions: usize) -> Result<usize, String> {
    let mut pattern = vec![0x48, 0x8b, 0x81];
    pattern.extend_from_slice(
        &u32::try_from(actions + 16)
            .map_err(|_| "action field too large")?
            .to_le_bytes(),
    );
    let mut candidates = Vec::new();
    for at in image.find_bytes(&pattern) {
        let Some((a, b)) = image.function_bounds(at) else {
            continue;
        };
        if b - a > 0x600 {
            continue;
        }
        let Some(l) = body(image, a) else { continue };
        if !l
            .iter()
            .any(|l| l.text == format!("movups xmm0,[rcx+{actions:X}h]"))
            || !l
                .iter()
                .any(|l| l.text == format!("mov qword ptr [rcx+{actions:X}h],0"))
        {
            continue;
        }
        for (i, line) in l.iter().enumerate() {
            if line.text != "mov r8,[rdx-10h]" {
                continue;
            }
            let tail = &l[i + 1..l.len().min(i + 12)];
            if !tail.iter().any(|l| l.text == "mov r9,[rdx-8]")
                || !tail.iter().any(|l| l.text == "movups xmm0,[rax]")
            {
                continue;
            }
            if let Some(function) = tail
                .iter()
                .find(|l| l.text.starts_with("call "))
                .and_then(|l| l.target)
            {
                let Some(f) = body(image, function) else {
                    continue;
                };
                if [
                    "mov r14,r9",
                    "mov r15,r8",
                    "mov rsi,rdx",
                    "mov [rax+10h],r15",
                    "mov [rax+18h],r14",
                ]
                .iter()
                .all(|s| f.iter().any(|l| l.text == *s))
                {
                    candidates.push(function)
                }
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    let [function] = candidates.as_slice() else {
        return Err("native action registration transfer is ambiguous".into());
    };
    Ok(*function)
}
fn key_context(
    image: &ReferenceScan<'_, '_>,
    div_size: usize,
    dismiss_ids: &[[u64; 2]],
) -> Result<(usize, [u64; 2]), String> {
    let setter = key_context_setter(image, div_size)?;
    let cancel = legacy_cancel_id(image, dismiss_ids)?;
    Ok((setter, cancel))
}
pub fn key_context_setter(image: &ReferenceScan<'_, '_>, div_size: usize) -> Result<usize, String> {
    let mut setters = Vec::new();
    for anchor in [
        b"KeyboardMove OwnsEscape".as_slice(),
        b"OwnsEscape".as_slice(),
    ] {
        let mut found = Vec::new();
        let addresses = image
            .find_bytes(anchor)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        if !addresses.is_empty() {
            // The original broad raw range filtered to these exact literal addresses before
            // disassembly. Query exact targets rather than decoding unrelated merged literals.
            for reference in addresses
                .iter()
                .flat_map(|&target| image.code_refs(target..target + 1))
            {
                if !reference.line.text.starts_with("lea r8,[") {
                    continue;
                }
                let Some(lines) = body(image, reference.function) else {
                    continue;
                };
                let Some(at) = lines.iter().position(|l| l.addr == reference.line.addr) else {
                    continue;
                };
                let Some(setter) = lines[at + 1..]
                    .iter()
                    .take(6)
                    .find(|l| l.text.starts_with("call "))
                    .and_then(|l| l.target)
                else {
                    continue;
                };
                let Some(s) = body(image, setter) else {
                    continue;
                };
                if size_copy(&s) == Some(div_size)
                    && (s.iter().any(|l| {
                        l.text.starts_with("cmp qword ptr [rax+")
                            && l.text.ends_with(",0FFFFFFFFFFFFFFFFh")
                    }) || s.iter().any(|l| {
                        l.text.starts_with("cmp qword ptr [rcx+")
                            && memory_disp(&l.text, "rcx").is_some_and(|field| {
                                crate::focus_escape_locators::offset_setter(&s, field)
                            })
                    }))
                    && s.iter().any(|l| l.text == "mov rdx,r8")
                    && s.iter().any(|l| l.text == "mov r8,r9")
                {
                    found.push(setter)
                }
            }
        }
        found.sort_unstable();
        found.dedup();
        let [setter] = found.as_slice() else {
            return Err("native Div key-context setter is ambiguous".into());
        };
        setters.push(*setter);
    }
    if setters[0] != setters[1] {
        return Err("native key-context controls disagree".into());
    }
    Ok(setters[0])
}
fn legacy_cancel_id(
    image: &ReferenceScan<'_, '_>,
    dismiss_ids: &[[u64; 2]],
) -> Result<[u64; 2], String> {
    // Independently establish the real Dialog Escape binding's Action TypeId. Its constructor
    // forwards the boxed Action vtable; the first Action method returns the native TypeId.
    let mut bindings = Vec::new();
    for address in image.find_bytes(b"DialogPopover") {
        for r in image.code_refs(address..address + 1) {
            let Some(lines) = body(image, r.function) else {
                continue;
            };
            let Some(at) = lines.iter().position(|l| l.addr == r.line.addr) else {
                continue;
            };
            let before = &lines[at.saturating_sub(3)..at];
            if !before
                .iter()
                .any(|l| l.target.and_then(|t| image.read(t, 6)) == Some(b"escape".as_slice()))
            {
                continue;
            }
            let Some(ctor) = lines[at + 1..]
                .iter()
                .take(5)
                .find(|l| l.text.starts_with("call "))
                .and_then(|l| l.target)
            else {
                continue;
            };
            let Some(c) = body(image, ctor) else { continue };
            for table in c
                .iter()
                .filter(|l| l.text.starts_with("lea rax,["))
                .filter_map(|l| l.target)
            {
                if image.read_usize(table) != Some(0)
                    || image.read_usize(table + 8) != Some(0)
                    || image.read_usize(table + 16) != Some(1)
                {
                    continue;
                }
                let Some(method) = image.read_usize(table + 24) else {
                    continue;
                };
                let Some(head) = image.read(method, 14) else {
                    continue;
                };
                let h = x86::disasm(head, method, 4);
                let Some(target) = h
                    .iter()
                    .find(|l| l.text.starts_with("movups xmm0,["))
                    .and_then(|l| l.target)
                else {
                    continue;
                };
                let Some(id) = image.read(target, 16) else {
                    continue;
                };
                let id = [
                    u64::from_le_bytes(id[..8].try_into().unwrap()),
                    u64::from_le_bytes(id[8..].try_into().unwrap()),
                ];
                if dismiss_ids.contains(&id) {
                    bindings.push(id)
                }
            }
        }
    }
    bindings.sort_unstable();
    bindings.dedup();
    if bindings.len() != 1 {
        return Err("native Dialog Escape binding disagrees with modal actions".into());
    }
    Ok(bindings[0])
}
pub fn activation(image: &Image<'_>) -> Result<(usize, usize, usize, FocusState), String> {
    activation_scanned(&ReferenceScan::legacy(image))
}
fn activation_scanned(
    scan: &ReferenceScan<'_, '_>,
) -> Result<(usize, usize, usize, FocusState), String> {
    let image: &Image<'_> = scan;
    // The real Window::focus reads both key halves from the borrowed FocusHandle, compares the
    // current key, writes both halves, increments focus_generation and clears pending keystrokes.
    let mut candidates = Vec::new();
    for at in image.scan(Pattern::new(
        "8B 0A 8B 42 04 8B BE ?? ?? ?? ?? 8B 9E ?? ?? ?? ??",
    )) {
        let Some((start, end)) = image.function_bounds(at) else {
            continue;
        };
        if end - start > 0x300 {
            continue;
        }
        let Some(lines) = body(image, start) else {
            continue;
        };
        let Some(id) = lines
            .iter()
            .find(|l| l.text.starts_with("mov edi,[rsi+"))
            .and_then(|l| memory_disp(&l.text, "rsi"))
        else {
            continue;
        };
        let Some(enabled) = lines
            .iter()
            .find(|l| l.text.starts_with("cmp byte ptr [rcx+") && l.text.ends_with(",1"))
            .and_then(|l| memory_disp(&l.text, "rcx"))
        else {
            continue;
        };
        if [
            format!("mov ebx,[rsi+{:X}h]", id + 4),
            format!("mov [rsi+{id:X}h],ecx"),
            format!("mov [rsi+{:X}h],eax", id + 4),
            format!("inc qword ptr [rsi+{:X}h]", id + 8),
        ]
        .iter()
        .all(|s| lines.iter().any(|l| l.text == *s))
            && calls(&lines).len() >= 5
        {
            candidates.push((start, id, enabled));
        }
    }
    candidates.extend(action_records::focus_candidates(image));
    candidates.extend(current_activation::focus_candidates(scan));
    candidates.sort_unstable();
    candidates.dedup();
    let [(focus, id, enabled)] = candidates.as_slice() else {
        return Err(format!(
            "native Window::focus: {} candidates",
            candidates.len()
        ));
    };
    let mut get_pattern = vec![0x8b, 0x93];
    get_pattern.extend_from_slice(
        &u32::try_from(*id)
            .map_err(|_| "focus offset too large")?
            .to_le_bytes(),
    );
    let mut getters = Vec::new();
    for at in image.find_bytes(&get_pattern) {
        let Some((start, end)) = image.function_bounds(at) else {
            continue;
        };
        if end - start > 0x100 {
            continue;
        }
        let Some(lines) = body(image, start) else {
            continue;
        };
        let c = calls(&lines);
        if c.len() != 2
            || ![
                "mov rdi,r8",
                "mov rbx,rdx",
                "mov rsi,rcx",
                "mov rcx,rsi",
                "mov r9,rdi",
                "mov byte ptr [rsi+18h],2",
            ]
            .iter()
            .all(|s| lines.iter().any(|l| l.text == *s))
        {
            continue;
        }
        let Some(for_id) = body(image, c[1]) else {
            continue;
        };
        if [
            "mov rsi,[r9]",
            "lock inc qword ptr [rsi]",
            "mov [rcx],edx",
            "mov [rcx+4],r8d",
            "mov [rcx+8],rsi",
            "mov [rcx+10h],rax",
            "mov [rcx+18h],r9b",
            "mov byte ptr [rcx+18h],2",
        ]
        .iter()
        .all(|s| for_id.iter().any(|l| l.text == *s))
        {
            getters.push(start)
        }
    }
    getters.sort_unstable();
    getters.dedup();
    let [focused] = getters.as_slice() else {
        return Err(format!(
            "native Window::focused: {} candidates",
            getters.len()
        ));
    };
    let mut reset_pattern = vec![0xc7, 0x86];
    reset_pattern.extend_from_slice(&(*id as u32).to_le_bytes());
    reset_pattern.extend_from_slice(&[0; 4]);
    let focus_body = body(image, *focus).ok_or("focus body unavailable")?;
    let focus_calls = calls(&focus_body);
    let mut blurs = Vec::new();
    for at in image.find_bytes(&reset_pattern) {
        let Some((start, end)) = image.function_bounds(at) else {
            continue;
        };
        if end - start > 0x300 {
            continue;
        }
        let Some(lines) = body(image, start) else {
            continue;
        };
        if (lines
            .iter()
            .any(|l| l.text == format!("cmp byte ptr [rsi+{enabled:X}h],1"))
            && lines
                .iter()
                .any(|l| l.text == format!("inc qword ptr [rsi+{:X}h]", id + 8))
            && focus_calls.get(..5).is_some()
            && calls(&lines).get(..5) == focus_calls.get(..5))
            || action_records::is_blur(&lines, &focus_body, *id, *enabled)
            || current_activation::is_blur(&lines, &focus_body, *id, *enabled)
        {
            blurs.push(start)
        }
    }
    blurs.sort_unstable();
    blurs.dedup();
    let [blur] = blurs.as_slice() else {
        return Err(format!("native Window::blur: {} candidates", blurs.len()));
    };
    Ok((
        *focus,
        *focused,
        *blur,
        FocusState {
            current_key: *id,
            generation: id
                .checked_add(8)
                .ok_or("focus generation offset overflow")?,
            enabled: *enabled,
        },
    ))
}
