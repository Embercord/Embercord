//! Current native valued dismiss contexts and structural Escape-route witnesses.
//!
//! RouteWitnesses check passive fallback, observer registration and dispatch reset/propagation.
//! Binding priority is independently checked by focus_keymap_official; neither alone accepts
//! live child-handler consumption or the complete modal workflow.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    pattern::Pattern,
    x86::{self, Line},
};

pub const ROUTER_PROLOGUE_LEN: usize = 16;
pub const ROUTER_PROLOGUE: Pattern =
    Pattern::new("41 57 41 56 41 55 41 54 56 57 55 53 48 83 EC 28");

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEventLayout {
    pub key_pointer: usize,
    pub key_length: usize,
    pub modifiers: usize,
    /// Only the low DWORD reaches MOVD and TEST in the native routing predicate.
    pub modifier_mask: u32,
    pub final_modifier: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextMetadata {
    /// RCX = 24-byte sret, RDX = borrowed UTF-8 scope pointer, R8 = byte length.
    /// Returns RCX in RAX. The returned context owns its scope string.
    pub new: usize,
    /// RCX = mutable context, RDX = borrowed UTF-8 identifier pointer, R8 = byte length.
    /// Copies/interns the identifier and appends it with no value if absent.
    pub add_identifier: usize,
    /// RCX = Div sret, RDX = consuming Div pointer, R8 = consuming context pointer.
    pub apply_to_div: usize,
    pub context_bytes: usize,
    pub interactivity_context: usize,
    /// RCX = borrowed UTF-8 scope pointer, RDX = length, R8 = Window; AL = bool.
    /// Tests whether *any* current context has DismissScope and the exact scope value.
    pub has_scope: usize,
    /// Two-stage cleanup for an unconsumed context: drop entries, then free storage.
    pub drop_entries: usize,
    pub free_storage: usize,
    contains_identifier: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteWitnesses {
    pub key_event: KeyEventLayout,
    /// RCX = native key event, AL = whether unmodified Escape has MhEscapeRoute.
    pub marker_precheck: usize,
    /// RCX = native key event, RDX = Window, R8 = App; AL = handled.
    /// A matching marker suppresses the fallback; it does not dispatch ui::Cancel itself.
    pub router: usize,
    /// RCX = Window, RDX = App. Its selected-operation semantics remain unsupported.
    pub fallback: usize,
    pub native_claim_handler: usize,
    pub window_claim: usize,
    pub app_propagate: usize,
    /// App observer which bypasses its fallback handler on the marker branch without stopping
    /// propagation. This is separate from native_claim_handler, which can stop propagation.
    pub passive_observer: usize,
    pub observer_source: usize,
    pub observer_registration: usize,
    pub input_dispatch: usize,
    pub claim_reset: usize,
    pub observer_emit: usize,
    pub propagation_guard: usize,
    /// Earlier root observer's read-only OwnsEscape guard. A match bypasses its direct
    /// dismiss path without changing App propagation, leaving scoped action dispatch live.
    pub owns_escape_guard: usize,
    pub root_observer: usize,
    /// Decoded guard-result JNE to the root observer's constant-true epilogue.
    pub root_guard_branch: usize,
}

fn body(image: &Image<'_>, at: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(at)?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn calls(lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|l| l.text == text)
}
fn all(lines: &[Line], wanted: &[&str]) -> bool {
    wanted.iter().all(|s| has(lines, s))
}
fn disp(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    usize::from_str_radix(
        text.strip_prefix(prefix)?
            .strip_suffix(suffix)?
            .trim_end_matches('h'),
        16,
    )
    .ok()
}
fn literal(lines: &[Line], image: &Image<'_>, prefix: &str, bytes: &[u8]) -> bool {
    lines.iter().any(|l| {
        l.text.starts_with(prefix)
            && l.target.and_then(|t| image.read(t, bytes.len())) == Some(bytes)
    })
}
fn copy_size(lines: &[Line]) -> Option<usize> {
    lines
        .iter()
        .rev()
        .find_map(|l| disp(&l.text, "mov r8d,", ""))
}

fn true_return(lines: &[Line], start: usize) -> bool {
    let Some(mut index) = lines.iter().position(|l| l.addr == start) else {
        return false;
    };
    let mut set = false;
    for _ in 0..24 {
        let Some(line) = lines.get(index) else {
            return false;
        };
        match line.text.as_str() {
            "mov al,1" => set = true,
            "ret" => return set,
            text if text.starts_with("pop ") || text.starts_with("add rsp,") => {}
            text if text.starts_with("jmp ") => {
                let Some(next) = line
                    .target
                    .and_then(|t| lines.iter().position(|l| l.addr == t))
                else {
                    return false;
                };
                index = next;
                continue;
            }
            _ => return false,
        }
        index += 1;
    }
    false
}

fn passive_observer(
    image: &ReferenceScan<'_, '_>,
    router: usize,
    claim_handler: usize,
    propagate: usize,
) -> Result<(usize, usize, usize), String> {
    let claim = body(image, claim_handler).ok_or("native claim handler body missing")?;
    let handler = *calls(&claim).last().ok_or("native claim target missing")?;
    let route = body(image, router).ok_or("native marker router body missing")?;
    // The marker match branches straight to a constant true epilogue. It cannot reach the
    // fallback tail call or mutate App propagation on this branch.
    let route_match = route
        .iter()
        .enumerate()
        .find(|(_, l)| l.text.starts_with("call "))
        .and_then(|(i, _)| {
            (route.get(i + 1)?.text == "test al,al" && route.get(i + 2)?.text.starts_with("jne "))
                .then_some(route.get(i + 2)?.target?)
        })
        .ok_or("native marker branch changed")?;
    if !true_return(&route, route_match) {
        return Err("native marker branch is no longer passive".into());
    }
    let mut found = Vec::new();
    for r in image.code_refs(router..router + 1) {
        let Some(lines) = body(image, r.function) else {
            continue;
        };
        if calls(&lines) != [router, handler]
            || !all(
                &lines,
                &["mov rsi,r9", "mov rdi,r8", "mov rbx,rdx", "mov r14,[rcx]"],
            )
        {
            continue;
        }
        let Some(index) = lines.iter().position(|l| l.addr == r.line.addr) else {
            continue;
        };
        let Some(branch) = lines
            .get(index + 2)
            .filter(|l| l.text.starts_with("jne "))
            .and_then(|l| l.target)
        else {
            continue;
        };
        if lines.get(index + 1).is_none_or(|l| l.text != "test al,al")
            || !true_return(&lines, branch)
        {
            continue;
        }
        let Some(call) = lines
            .iter()
            .position(|l| l.text.starts_with("call ") && l.target == Some(handler))
        else {
            continue;
        };
        if lines.get(call + 1).is_none_or(|l| l.text != "test al,al")
            || lines
                .get(call + 2)
                .is_none_or(|l| !l.text.starts_with("je ") || l.target != Some(branch))
            || lines
                .get(call + 3)
                .is_none_or(|l| l.text != format!("mov byte ptr [rsi+{propagate:X}h],0"))
        {
            continue;
        }
        // Follow the callback's actual FnMut table to its registration site and derive the
        // App observer slot. No native address or stored source displacement is substituted.
        for pointer in image.find_bytes(&r.function.to_le_bytes()) {
            let Some(table) = pointer.checked_sub(0x20) else {
                continue;
            };
            if image.read_usize(table + 8) != Some(8) || image.read_usize(table + 16) != Some(8) {
                continue;
            }
            for registration in image.code_refs(table..table + 1) {
                let Some(builder) = body(image, registration.function) else {
                    continue;
                };
                let Some(at) = builder
                    .iter()
                    .position(|l| l.addr == registration.line.addr)
                else {
                    continue;
                };
                let Some(source) = builder[..at]
                    .iter()
                    .rev()
                    .take(6)
                    .find_map(|l| disp(&l.text, "lea rcx,[rsi+", "]"))
                else {
                    continue;
                };
                let Some(register) = builder[at + 1..]
                    .iter()
                    .take(4)
                    .find(|l| l.text.starts_with("call "))
                    .and_then(|l| l.target)
                else {
                    continue;
                };
                found.push((r.function, source, register));
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    let [metadata] = found.as_slice() else {
        return Err("native passive Escape observer is ambiguous".into());
    };
    Ok(*metadata)
}

fn input_observer_boundary(
    image: &ReferenceScan<'_, '_>,
    claim: usize,
    propagate: usize,
    source: usize,
) -> Result<(usize, usize, usize, usize), String> {
    let mut pattern = vec![0x41, 0xc6, 0x87];
    pattern.extend_from_slice(
        &u32::try_from(claim)
            .map_err(|_| "native claim field exceeds displacement")?
            .to_le_bytes(),
    );
    pattern.push(0);
    let mut found = Vec::new();
    let mut current_pattern = vec![0xc6, 0x87];
    current_pattern.extend_from_slice(&pattern[3..]);
    let resets = image
        .find_bytes(&pattern)
        .into_iter()
        .map(|at| (at, false))
        .chain(
            image
                .find_bytes(&current_pattern)
                .into_iter()
                .map(|at| (at, true)),
        );
    for (at, current) in resets {
        let (window, app, reset_app) = if current {
            ("rdi", "r13", "r14")
        } else {
            ("r15", "rdi", "rdi")
        };
        let Some((function, end)) = image.function_bounds(at) else {
            continue;
        };
        if end - function > 0x8000 {
            continue;
        }
        let Some(lines) = body(image, function) else {
            continue;
        };
        let Some(reset) = lines.iter().position(|l| {
            l.addr == at && l.text == format!("mov byte ptr [{window}+{claim:X}h],0")
        }) else {
            continue;
        };
        if lines
            .get(reset.wrapping_sub(1))
            .is_none_or(|l| l.text != format!("mov byte ptr [{reset_app}+{propagate:X}h],1"))
            || !has(&lines, &format!("mov {app},r8"))
            || (current && !has(&lines[reset.saturating_sub(6)..reset], "mov r14,r13"))
            || !lines[..reset]
                .iter()
                .rev()
                .take(6)
                .find_map(|l| disp(&l.text, &format!("mov {window},[rbp+"), "]"))
                .is_some_and(|slot| {
                    lines[..reset]
                        .iter()
                        .take(32)
                        .any(|l| l.text == format!("mov [rbp+{slot:X}h],rcx"))
                })
        {
            continue;
        }
        for (index, line) in lines.iter().enumerate() {
            if line.text != format!("mov rcx,[{app}+{source:X}h]") || index <= reset {
                continue;
            }
            // The current dispatch spills App after resetting the claim and
            // reloads it before borrowing this observer list.
            if current
                && !(has(&lines[reset..index], "mov [rbp+938h],r13")
                    && has(&lines[reset..index], "mov r13,[rbp+938h]"))
            {
                continue;
            }
            let Some((emit_at, emit)) = lines[index + 1..]
                .iter()
                .enumerate()
                .take(48)
                .find(|(_, l)| l.text.starts_with("call "))
                .and_then(|(i, l)| Some((index + 1 + i, l.target?)))
            else {
                continue;
            };
            let Some((guard_at, _)) = lines[emit_at + 1..]
                .iter()
                .enumerate()
                .take(18)
                .find(|(_, l)| l.text == format!("cmp byte ptr [{app}+{propagate:X}h],0"))
            else {
                continue;
            };
            let guard_at = emit_at + 1 + guard_at;
            if lines
                .get(guard_at + 1)
                .is_none_or(|l| !l.text.starts_with("je "))
                || lines[emit_at + 1..guard_at]
                    .iter()
                    .any(|l| l.text == "test al,al" || l.text.starts_with("cmp al,"))
            {
                continue;
            }
            let Some(emitter) = body(image, emit) else {
                continue;
            };
            if !all(
                &emitter,
                &[
                    "mov rsi,[rcx]",
                    "mov [rbp-8],rdx",
                    "mov qword ptr [rsi+10h],0FFFFFFFFFFFFFFFFh",
                    "mov qword ptr [rsi+28h],0",
                ],
            ) {
                continue;
            }
            found.push((function, at, emit, lines[guard_at].addr));
        }
    }
    found.sort_unstable();
    found.dedup();
    let [metadata] = found.as_slice() else {
        return Err("native pre-key observer propagation boundary is ambiguous".into());
    };
    Ok(*metadata)
}

fn root_owns_escape(
    image: &ReferenceScan<'_, '_>,
    context: &ContextMetadata,
    marker: usize,
    fallback: usize,
    propagate: usize,
    source: usize,
    register: usize,
) -> Result<(usize, usize, usize), String> {
    let query = body(image, context.has_scope).ok_or("native scope query body missing")?;
    let query_calls = calls(&query);
    if query_calls.len() < 3 {
        return Err("native current-context ownership edges missing".into());
    }
    let mut guards = Vec::new();
    for anchor in image.find_bytes(b"OwnsEscape") {
        for r in image.code_refs(anchor..anchor + 1) {
            let Some(lines) = body(image, r.function) else {
                continue;
            };
            let c = calls(&lines);
            if c.len() != 7
                || c[0] != query_calls[0]
                || c[1..5].iter().any(|at| *at != context.contains_identifier)
                || c[5..] != query_calls[query_calls.len() - 2..]
                || !literal(&lines, image, "lea rdi,[", b"OwnsEscape")
                || !all(&lines, &["mov rdx,rcx", "lea rcx,[rbp-18h]"])
            {
                continue;
            }
            for (i, line) in lines.iter().enumerate().skip(3) {
                if line.target != Some(context.contains_identifier)
                    || !line.text.starts_with("call ")
                    || lines[i - 3].text != "mov r8d,0Ah"
                    || lines[i - 2].text != "mov rcx,r12"
                    || lines[i - 1].text != "mov rdx,rdi"
                {
                    continue;
                }
                let after = lines[i + 1..]
                    .iter()
                    .filter(|l| l.text != "nop")
                    .take(3)
                    .collect::<Vec<_>>();
                let [set, test, branch] = after.as_slice() else {
                    continue;
                };
                if set.text != "mov r15b,1"
                    || test.text != "test al,al"
                    || !branch.text.starts_with("jne ")
                {
                    continue;
                }
                let Some(cleanup) = branch
                    .target
                    .and_then(|at| lines.iter().position(|l| l.addr == at))
                else {
                    continue;
                };
                let tail = &lines[cleanup..];
                // The true arm has only the same owned context-copy cleanup as has_scope,
                // returns its preserved true register and cannot reach any App/state write.
                if calls(tail) == c[5..]
                    && has(tail, "mov eax,r15d")
                    && tail.last().is_some_and(|l| l.text == "ret")
                    && tail.iter().all(|l| {
                        matches!(
                            l.text.as_str(),
                            "lea rcx,[rbp-18h]" | "mov eax,r15d" | "nop" | "ret"
                        ) || l.text.starts_with("call ")
                            || l.text.starts_with("pop ")
                            || l.text.starts_with("add rsp,")
                    })
                {
                    guards.push(r.function);
                }
            }
        }
    }
    guards.sort_unstable();
    guards.dedup();
    let [guard] = guards.as_slice() else {
        return Err("native OwnsEscape guard is ambiguous".into());
    };
    let mut found = Vec::new();
    for r in image.code_refs(marker..marker + 1) {
        let Some(lines) = body(image, r.function) else {
            continue;
        };
        if !calls(&lines).contains(&fallback)
            || !all(
                &lines,
                &[
                    "mov rsi,r9",
                    "mov rdi,r8",
                    "mov r15,rdx",
                    &format!("mov byte ptr [rsi+{propagate:X}h],0"),
                ],
            )
        {
            continue;
        }
        for (i, line) in lines.iter().enumerate().skip(1) {
            if line.target != Some(*guard)
                || !line.text.starts_with("call ")
                || lines[i - 1].text != "mov rcx,rdi"
            {
                continue;
            }
            let after = &lines[i + 1..];
            if after.first().is_none_or(|l| l.text != "test al,al") {
                continue;
            }
            let Some(branch) = after.get(2).filter(|l| l.text.starts_with("jne ")) else {
                continue;
            };
            if !after[1].text.starts_with("mov ebx,[rbp+")
                || branch.target.is_none_or(|at| !true_return(&lines, at))
                || !after[3..]
                    .iter()
                    .any(|l| l.text.starts_with("call ") && l.target == Some(fallback))
            {
                continue;
            }
            // Prove this is the earlier App observer in the same validated pre-key source,
            // not merely a similarly shaped helper or a separate key listener.
            for pointer in image.find_bytes(&r.function.to_le_bytes()) {
                let Some(table) = pointer.checked_sub(0x20) else {
                    continue;
                };
                if image.read_usize(table) != Some(0)
                    || image.read_usize(table + 8) != Some(0)
                    || image.read_usize(table + 16) != Some(1)
                {
                    continue;
                }
                for registration in image.code_refs(table..table + 1) {
                    let Some(builder) = body(image, registration.function) else {
                        continue;
                    };
                    let Some(at) = builder
                        .iter()
                        .position(|l| l.addr == registration.line.addr)
                    else {
                        continue;
                    };
                    if has(&builder, "mov rbx,r8")
                        && builder[..at]
                            .iter()
                            .rev()
                            .take(3)
                            .any(|l| l.text == format!("lea rcx,[rbx+{source:X}h]"))
                        && builder[at + 1..]
                            .iter()
                            .take(3)
                            .any(|l| l.text.starts_with("call ") && l.target == Some(register))
                    {
                        found.push((*guard, r.function, branch.addr));
                    }
                }
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    let [metadata] = found.as_slice() else {
        return Err("native root OwnsEscape propagation boundary is ambiguous".into());
    };
    Ok(*metadata)
}
fn entry_push(lines: &[Line]) -> bool {
    all(
        lines,
        &[
            "mov rdi,[rsi+10h]",
            "cmp rdi,[rsi]",
            "mov rax,[rsi+8]",
            "lea rcx,[rdi+rdi*2]",
            "shl rcx,4",
            "movups [rax+rcx+20h],xmm2",
            "movups [rax+rcx+10h],xmm1",
            "movups [rax+rcx],xmm0",
            "inc rdi",
            "mov [rsi+10h],rdi",
        ],
    )
}

fn key_event_layout(
    image: &ReferenceScan<'_, '_>,
    router: usize,
) -> Result<KeyEventLayout, String> {
    let prefix = image
        .read(router, ROUTER_PROLOGUE_LEN)
        .ok_or("native Escape router prologue missing")?;
    if ROUTER_PROLOGUE.find_in(prefix) != [0] {
        return Err("native Escape router prologue changed".into());
    }
    let lines = body(image, router).ok_or("native Escape router body missing")?;
    if !all(
        &lines,
        &[
            "mov eax,[r14]",
            "xor eax,ebx",
            "movzx r9d,word ptr [r14+4]",
            "xor r9d,6570h",
            "mov ebx,61637365h",
            "or r9d,eax",
            "movd eax,xmm0",
            "test eax,eax",
        ],
    ) {
        return Err("native Escape key/modifier comparison changed".into());
    }
    let key_length = lines
        .iter()
        .find_map(|l| disp(&l.text, "cmp qword ptr [rcx+", "],6"))
        .ok_or("native Escape key length field missing")?;
    let key_pointer = lines
        .iter()
        .find_map(|l| disp(&l.text, "mov r14,[rcx+", "]"))
        .ok_or("native Escape key pointer field missing")?;
    let mut modifiers = Vec::new();
    let mut masks = Vec::new();
    let mut final_modifiers = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if let Some(offset) = disp(&line.text, "movq xmm0,[rcx+", "]") {
            let mask = lines
                .get(i + 1)
                .filter(|l| l.text.starts_with("pand xmm0,["))
                .and_then(|l| l.target)
                .and_then(|t| image.read_u32(t))
                .ok_or("native Escape modifier mask unavailable")?;
            modifiers.push(offset);
            masks.push(mask);
        }
        if let Some(offset) = disp(&line.text, "cmp byte ptr [rcx+", "],0") {
            final_modifiers.push(offset);
        }
    }
    modifiers.sort_unstable();
    modifiers.dedup();
    masks.sort_unstable();
    masks.dedup();
    final_modifiers.sort_unstable();
    final_modifiers.dedup();
    let ([modifiers], [modifier_mask], [final_modifier]) = (
        modifiers.as_slice(),
        masks.as_slice(),
        final_modifiers.as_slice(),
    ) else {
        return Err("native Escape modifier fields disagree".into());
    };
    for r in image.code_refs(router..router + 1) {
        let caller = body(image, r.function).ok_or("native Escape router caller missing")?;
        let index = caller
            .iter()
            .position(|l| l.addr == r.line.addr)
            .ok_or("native Escape router call missing")?;
        if caller[index + 1..]
            .iter()
            .take(2)
            .find(|l| l.text != "nop")
            .is_none_or(|l| l.text != "test al,al")
        {
            return Err("native Escape router boolean result convention changed".into());
        }
    }
    Ok(KeyEventLayout {
        key_pointer,
        key_length,
        modifiers: *modifiers,
        modifier_mask: *modifier_mask,
        final_modifier: *final_modifier,
    })
}

/// The current compiler keeps a pointer to the optional context field in a stack slot.
pub(crate) fn offset_setter(s: &[Line], field: usize) -> bool {
    s.windows(4).any(|w| {
        w[0].text == "mov rcx,rax"
            && w[1].text == format!("add rax,{field:X}h")
            && w[2].text == "mov [rbp-10h],rax"
            && w[3].text == format!("cmp qword ptr [rcx+{field:X}h],0FFFFFFFFFFFFFFFFh")
    }) && s.windows(5).any(|w| {
        w[0].text == "mov rax,[rbp-28h]"
            && w[1].text == "mov rcx,[rbp-10h]"
            && w[2].text == "mov [rcx+10h],rax"
            && w[3].text == "movups xmm0,[rbp-38h]"
            && w[4].text == "movups [rcx],xmm0"
    })
}

// The consuming setter still calls drop(Vec). Newer builds tail-forward
// the vector pointer and length to the same entry destructor loop.
fn drops_context_entries(image: &Image<'_>, at: usize) -> bool {
    let mut indirect = false;
    let Some(drop) = body(image, at).or_else(|| {
        let thunk = x86::disasm(image.read(at, 16)?, at, 4);
        if thunk.len() != 4
            || thunk[0].text != "mov rax,[rcx+8]"
            || thunk[1].text != "mov rdx,[rcx+10h]"
            || thunk[2].text != "mov rcx,rax"
            || !thunk[3].text.starts_with("jmp ")
        {
            return None;
        }
        let target = thunk[3].target?;
        if image.function_bounds(target)?.0 != target {
            return None;
        }
        indirect = true;
        body(image, target)
    }) else {
        return false;
    };
    let input = if indirect {
        all(
            &drop,
            &[
                "mov rsi,rcx",
                "mov [rbp-18h],rdx",
                "cmp rdx,[rbp-18h]",
                "add rcx,30h",
                "cmp al,19h",
            ],
        ) && drop
            .iter()
            .filter(|l| l.text == "lock dec qword ptr [rax]")
            .count()
            == 2
            && matches!(calls(&drop).as_slice(), [first, second] if first == second)
    } else {
        all(&drop, &["mov rsi,[rcx+8]", "mov rax,[rcx+10h]"])
    };
    input
        && all(
            &drop,
            &[
                "lea rax,[rdx+rdx*2]",
                "shl rax,4",
                "cmp byte ptr [rsi+rax],19h",
                "movzx eax,byte ptr [rcx+18h]",
                "cmp al,0FFh",
                "mov rax,[rcx+20h]",
            ],
        )
}

/// Discover only the current native context constructor, consuming setter, and exact query.
/// Legacy callers retain their existing locator; absence here is an explicit refusal.
pub fn locate_context(
    image: &ReferenceScan<'_, '_>,
    div_bytes: usize,
    interactivity_accessor: usize,
) -> Result<ContextMetadata, String> {
    let mut constructors = Vec::new();
    let mut queries = Vec::new();
    for anchor in image.find_bytes(b"DismissScope") {
        for r in image.code_refs(anchor..anchor + 1) {
            let Some(lines) = body(image, r.function) else {
                continue;
            };
            if literal(&lines, image, "lea rdx,[", b"scope")
                && all(
                    &lines,
                    &[
                        "mov rdi,r8",
                        "mov rbx,rdx",
                        "mov rsi,rcx",
                        "mov qword ptr [rbp-18h],0",
                        "mov qword ptr [rbp-10h],8",
                        "mov qword ptr [rbp-8],0",
                        "mov r8d,0Ch",
                        "mov rdx,rbx",
                        "mov r8,rdi",
                        "mov r8d,5",
                        "mov r9,rbp",
                        "mov [rsi+10h],rax",
                        "movups [rsi],xmm0",
                        "mov rax,rsi",
                    ],
                )
            {
                let c = calls(&lines);
                if c.len() != 8 {
                    continue;
                }
                let Some(identifier) = body(image, c[0]) else {
                    continue;
                };
                let Some(attribute) = body(image, c[6]) else {
                    continue;
                };
                let ic = calls(&identifier);
                let ac = calls(&attribute);
                if !entry_push(&identifier)
                    || !entry_push(&attribute)
                    || ic.len() < 3
                    || ac.len() < 3
                    || ic[0] != ac[0]
                    || ic[2] != ac[2]
                    || !has(&identifier, "mov byte ptr [rbp-48h],0FFh")
                    || !all(
                        &attribute,
                        &[
                            "mov [rbp-18h],r9",
                            "mov rax,[rcx+10h]",
                            "movups xmm0,[rcx]",
                            "movups [rbp-48h],xmm0",
                        ],
                    )
                    || !all(
                        &lines,
                        &[
                            "mov rcx,r15",
                            "mov rdx,rbx",
                            "mov r8,rdi",
                            "mov [rbp-20h],rdi",
                        ],
                    )
                {
                    continue;
                }
                constructors.push((r.function, ic[2], c[0]));
            }
            if literal(&lines, image, "lea r15,[", b"scope")
                && all(
                    &lines,
                    &[
                        "mov rsi,rdx",
                        "mov rdi,rcx",
                        "mov rdx,r8",
                        "mov r8d,0Ch",
                        "mov r8d,5",
                        "add rbx,18h",
                        "add r12,0FFFFFFFFFFFFFFE8h",
                        "mov rcx,rax",
                        "cmp rdx,rsi",
                        "mov rdx,rdi",
                        "mov r8,rsi",
                        "test eax,eax",
                        "mov sil,1",
                        "mov eax,esi",
                    ],
                )
            {
                let c = calls(&lines);
                if c.len() == 7 {
                    queries.push((r.function, c[1]));
                }
            }
        }
    }
    constructors.sort_unstable();
    constructors.dedup();
    queries.sort_unstable();
    queries.dedup();
    let [(new, contains, add_identifier)] = constructors.as_slice() else {
        return Err("native DismissScope constructor is ambiguous".into());
    };
    let [(has_scope, query_contains)] = queries.as_slice() else {
        return Err("native DismissScope query is ambiguous".into());
    };
    if contains != query_contains {
        return Err("native dismiss context identifier helpers disagree".into());
    }
    let mut setters = Vec::new();
    for r in image.code_refs(*new..*new + 1) {
        let Some(lines) = body(image, r.function) else {
            continue;
        };
        let Some(at) = lines.iter().position(|l| l.addr == r.line.addr) else {
            continue;
        };
        for candidate in calls(&lines[at + 1..]).into_iter().take(6) {
            let Some(s) = body(image, candidate) else {
                continue;
            };
            let c = calls(&s);
            let Some(field) = s.iter().find_map(|l| disp(&l.text, "add rax,", "")) else {
                continue;
            };
            if c.len() != 4
                || c[0] != interactivity_accessor
                || copy_size(&s) != Some(div_bytes)
                || !all(
                    &s,
                    &[
                        "mov rsi,rcx",
                        "mov rax,[r8]",
                        "cmp rax,0FFFFFFFFFFFFFFFFh",
                        "movups xmm0,[r8+8]",
                        "movups [rbp-28h],xmm0",
                        "mov rcx,rdx",
                        "mov [rcx+10h],rax",
                        "movups xmm0,[rbp-30h]",
                        "movups [rcx],xmm0",
                        "mov rax,rsi",
                    ],
                )
                || !has(
                    &s,
                    &format!("cmp qword ptr [rcx+{field:X}h],0FFFFFFFFFFFFFFFFh"),
                )
            {
                continue;
            }
            if !drops_context_entries(image, c[1]) {
                continue;
            }
            // This storage deallocator is a leaf tail thunk without its own unwind entry.
            let Some(head) = image.read(c[2], 16) else {
                continue;
            };
            let free = x86::disasm(head, c[2], 3);
            if !all(&free, &["mov edx,8", "mov r8d,30h"])
                || free.last().is_none_or(|l| !l.text.starts_with("jmp "))
            {
                continue;
            }
            setters.push((candidate, field, c[1], c[2]));
        }
    }
    setters.sort_unstable();
    setters.dedup();
    let [(apply_to_div, field, drop_entries, free_storage)] = setters.as_slice() else {
        return Err("native consuming dismiss context setter is ambiguous".into());
    };
    // Independent string-context setter must use the same field and the same two-stage drop.
    let mut confirmed = false;
    for anchor in image.find_bytes(b"KeyboardMove OwnsEscape") {
        for r in image.code_refs(anchor..anchor + 1) {
            let Some(lines) = body(image, r.function) else {
                continue;
            };
            let Some(at) = lines.iter().position(|l| l.addr == r.line.addr) else {
                continue;
            };
            let Some(setter) = calls(&lines[at + 1..]).first().copied() else {
                continue;
            };
            let Some(s) = body(image, setter) else {
                continue;
            };
            let c = calls(&s);
            confirmed |= copy_size(&s) == Some(div_bytes)
                && c.contains(&interactivity_accessor)
                && c.contains(drop_entries)
                && c.contains(free_storage)
                && ((has(
                    &s,
                    &format!("cmp qword ptr [rax+{field:X}h],0FFFFFFFFFFFFFFFFh"),
                ) && has(&s, &format!("mov [rcx+{field:X}h],rax"))
                    && has(&s, &format!("movups [rcx+{:X}h],xmm0", field + 8)))
                    || offset_setter(&s, *field));
        }
    }
    if !confirmed {
        return Err("native dismiss context field lacks independent setter agreement".into());
    }
    Ok(ContextMetadata {
        new: *new,
        add_identifier: *add_identifier,
        apply_to_div: *apply_to_div,
        context_bytes: 24,
        interactivity_context: *field,
        has_scope: *has_scope,
        drop_entries: *drop_entries,
        free_storage: *free_storage,
        contains_identifier: *contains,
    })
}

/// Structural witnesses for subsequent routing research; deliberately separate from context
/// construction. A successful result does not establish a safe replacement routing policy.
pub fn locate_route_witnesses(
    image: &ReferenceScan<'_, '_>,
    context: &ContextMetadata,
) -> Result<RouteWitnesses, String> {
    let mut prechecks = Vec::new();
    let mut routers = Vec::new();
    let mut owners = Vec::new();
    for anchor in image.find_bytes(b"MhEscapeRoute") {
        for r in image.code_refs(anchor..anchor + 1) {
            let Some(l) = body(image, r.function) else {
                continue;
            };
            if !has(&l, "mov r8d,0Dh") || !calls(&l).contains(&context.contains_identifier) {
                continue;
            }
            if all(
                &l,
                &[
                    "cmp qword ptr [rcx+10h],6",
                    "mov edx,61637365h",
                    "xor eax,6570h",
                    "cmp byte ptr [rcx+34h],0",
                    "mov rax,[rcx+48h]",
                    "mov rsi,[rcx+40h]",
                    "add rsi,18h",
                    "test al,al",
                ],
            ) && calls(&l).len() == 1
            {
                prechecks.push(r.function);
            }
            if all(
                &l,
                &[
                    "cmp qword ptr [rcx+10h],6",
                    "mov ebx,61637365h",
                    "xor r9d,6570h",
                    "cmp byte ptr [rcx+34h],0",
                    "mov r15,rdx",
                    "mov r13,r8",
                    "mov r12,rcx",
                    "mov rcx,rdx",
                    "mov rdx,r8",
                    "mov al,1",
                ],
            ) && calls(&l).len() == 1
            {
                let Some((a, b)) = image.function_bounds(r.function) else {
                    continue;
                };
                let outside = l
                    .iter()
                    .filter(|l| l.text.starts_with("jmp "))
                    .filter_map(|l| l.target)
                    .filter(|t| *t < a || *t >= b)
                    .collect::<Vec<_>>();
                if let [fallback] = outside.as_slice() {
                    routers.push((r.function, *fallback));
                }
            }
            if all(
                &l,
                &[
                    "cmp qword ptr [rdx+10h],6",
                    "cmp byte ptr [rbx+34h],0",
                    "mov rsi,r9",
                    "mov rdi,r8",
                    "mov r14,[rcx]",
                    "cmp qword ptr [rbx+50h],0",
                    "mov rcx,r14",
                    "mov rdx,rbx",
                    "mov r8,rdi",
                    "mov r9,rsi",
                    "test al,al",
                ],
            ) {
                let claim = l
                    .iter()
                    .find_map(|l| disp(&l.text, "mov byte ptr [rdi+", "],1"));
                let propagate = l
                    .iter()
                    .find_map(|l| disp(&l.text, "mov byte ptr [rsi+", "],0"));
                if let (Some(claim), Some(propagate)) = (claim, propagate) {
                    if has(&l, &format!("cmp byte ptr [rdi+{claim:X}h],0")) {
                        owners.push((r.function, claim, propagate));
                    }
                }
            }
        }
    }
    prechecks.sort_unstable();
    prechecks.dedup();
    routers.sort_unstable();
    routers.dedup();
    owners.sort_unstable();
    owners.dedup();
    let [marker_precheck] = prechecks.as_slice() else {
        return Err("native Escape marker precheck is ambiguous".into());
    };
    let [(router, fallback)] = routers.as_slice() else {
        return Err("native Escape marker router is ambiguous".into());
    };
    let [(native_claim_handler, window_claim, app_propagate)] = owners.as_slice() else {
        return Err("native Escape claim handler is ambiguous".into());
    };
    let key_event = key_event_layout(image, *router)?;
    let (passive_observer, observer_source, observer_registration) =
        passive_observer(image, *router, *native_claim_handler, *app_propagate)?;
    let (input_dispatch, claim_reset, observer_emit, propagation_guard) =
        input_observer_boundary(image, *window_claim, *app_propagate, observer_source)?;
    let (owns_escape_guard, root_observer, root_guard_branch) = root_owns_escape(
        image,
        context,
        *marker_precheck,
        *fallback,
        *app_propagate,
        observer_source,
        observer_registration,
    )?;
    Ok(RouteWitnesses {
        key_event,
        marker_precheck: *marker_precheck,
        router: *router,
        fallback: *fallback,
        native_claim_handler: *native_claim_handler,
        window_claim: *window_claim,
        app_propagate: *app_propagate,
        passive_observer,
        observer_source,
        observer_registration,
        input_dispatch,
        claim_reset,
        observer_emit,
        propagation_guard,
        owns_escape_guard,
        root_observer,
        root_guard_branch,
    })
}

// The current router has two registered Rc callbacks, each with a consuming
// and a borrowing entry. Follow their actual App observer registrations.
// Merely allowing a fourth direct caller would lose the ownership guarantee.
fn paired_router_calls(
    scan: &ReferenceScan<'_, '_>,
    route: &RouteWitnesses,
    sites: &[usize],
) -> bool {
    let mut pairs = Vec::new();
    for r in scan.code_refs(route.observer_registration..route.observer_registration + 1) {
        let Some(builder) = body(scan, r.function) else {
            continue;
        };
        let Some(at) = builder.iter().position(|l| l.addr == r.line.addr) else {
            continue;
        };
        let before = &builder[at.saturating_sub(12)..at];
        if !has(
            before,
            &format!("lea rcx,[rsi+{:X}h]", route.observer_source),
        ) && !has(before, &format!("add rsi,{:X}h", route.observer_source))
        {
            continue;
        }
        for table in before
            .iter()
            .filter(|l| l.text.starts_with("lea r8,["))
            .filter_map(|l| l.target)
        {
            if scan.read_usize(table + 8) != Some(8) || scan.read_usize(table + 16) != Some(8) {
                continue;
            }
            let (Some(drop), Some(once), Some(borrow)) = (
                scan.read_usize(table),
                scan.read_usize(table + 0x18),
                scan.read_usize(table + 0x20),
            ) else {
                continue;
            };
            let (Some(a), Some(b)) = (body(scan, once), body(scan, borrow)) else {
                continue;
            };
            let (aa, bb) = (calls(&a), calls(&b));
            let ([router, handler, release], [second, other]) = (aa.as_slice(), bb.as_slice())
            else {
                continue;
            };
            if *router != route.router || router != second || handler != other {
                continue;
            }
            let Some(bytes) = scan.read(drop, 13) else {
                continue;
            };
            let d = x86::disasm(bytes, drop, 4);
            if d.len() != 4
                || d[0].text != "mov rax,[rcx]"
                || d[1].text != "dec qword ptr [rax]"
                || !d[2].text.starts_with("je ")
                || d[2].target != Some(*release)
                || d[3].text != "ret"
                || !a.windows(6).any(|w| {
                    w[0].text == "mov rax,[rbp-8]"
                        && w[1].text == "dec qword ptr [rax]"
                        && w[2].text.starts_with("jne ")
                        && w[2].target == Some(w[5].addr)
                        && w[3].text == "lea rcx,[rbp-10h]"
                        && w[4].target == Some(*release)
                        && w[5].text == "mov al,1"
                })
            {
                continue;
            }
            let checked = |lines: &[Line], owned: bool| -> Option<usize> {
                let i = lines.iter().position(|l| l.target == Some(route.router))?;
                let j = lines.iter().position(|l| l.target == Some(*handler))?;
                let test = i + 1 + usize::from(owned);
                let result = j + 1 + usize::from(owned);
                let join = lines.get(result + 3)?.addr;
                let forward = |at: usize, expected: &[&str]| {
                    at >= expected.len()
                        && lines[at - expected.len()..at]
                            .iter()
                            .zip(expected)
                            .all(|(l, t)| l.text == *t)
                };
                (sites.contains(&lines[i].addr)
                    && all(lines, &["mov rsi,r9", "mov rdi,r8", "mov rbx,rdx"])
                    && forward(i, &["mov rcx,rdx", "mov rdx,r8", "mov r8,r9"])
                    && forward(j, &["mov rdx,rbx", "mov r8,rdi", "mov r9,rsi"])
                    && lines.get(test)?.text == "test al,al"
                    && lines.get(test + 1)?.text.starts_with("jne ")
                    && lines[test + 1].target == Some(join)
                    && lines[result].text == "test al,al"
                    && lines[result + 1].text.starts_with("je ")
                    && lines[result + 1].target == Some(join)
                    && lines[result + 2].text
                        == format!("mov byte ptr [rsi+{:X}h],0", route.app_propagate)
                    && (owned || true_return(lines, join)))
                .then_some(lines[i].addr)
            };
            if let (Some(x), Some(y)) = (checked(&a, true), checked(&b, false)) {
                pairs.push((borrow, *handler, x, y));
            }
        }
    }
    pairs.sort_unstable();
    pairs.dedup();
    let [a, b] = pairs.as_slice() else {
        return false;
    };
    let mut expected = [a.2, a.3, b.2, b.3];
    expected.sort_unstable();
    a.1 != b.1 && [a.0, b.0].contains(&route.passive_observer) && sites == expected
}

pub(crate) fn router_call_group(
    scan: &ReferenceScan<'_, '_>,
    route: &RouteWitnesses,
    sites: &[usize],
) -> bool {
    let Some(bytes) = scan.read(route.claim_reset, 8) else {
        return false;
    };
    let reset = x86::disasm(bytes, route.claim_reset, 1);
    let Some(first) = reset.first() else {
        return false;
    };
    if first.text == format!("mov byte ptr [r15+{:X}h],0", route.window_claim) {
        sites.len() == 3
    } else {
        first.text == format!("mov byte ptr [rdi+{:X}h],0", route.window_claim)
            && sites.len() == 4
            && paired_router_calls(scan, route, sites)
    }
}
