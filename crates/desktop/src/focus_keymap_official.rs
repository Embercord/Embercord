//! Disk-derived current Phoenix keymap metadata. This module installs nothing.
//!
//! `MhEscapeRoute` binds Escape to `zed::NoAction`; it is not the Cancel action.
//! `ui::Cancel` is independently witnessed by three native popover Escape bindings.
//! Neither identity may be substituted for a FocusTrap scope's typed dismiss records.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionBinding {
    /// (out: Binding*, key: u8*, key_len: usize, context: u8*, context_len: usize).
    /// The constructor returns out and transfers its F0-byte value to the caller.
    pub constructor: usize,
    pub vtable: usize,
    pub type_id: [u64; 2],
    pub binding_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    /// Native App wrapper: (App*, Binding*) -> (), consuming exactly one binding.
    pub app_register_one: usize,
    /// Inner (Keymap*, Binding*) -> (), with the same consuming ownership.
    pub extend_one: usize,
    /// Native (event_queue*, event64*) enqueue.
    pub emit: usize,
    pub keymap: usize,
    pub borrow: usize,
    pub data: usize,
    pub emitter: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Symbols {
    pub ui_cancel: ActionBinding,
    pub no_action: ActionBinding,
    pub registration: Registration,
    pub cancel_registrar: usize,
    pub route_registrar: usize,
}

/// Native keystroke candidate order, established independently of action lookup.
/// Contexts run root to focused node. Exact matches sort by descending matched
/// context-prefix length, then descending registration index. Consequently later
/// bindings at one depth precede earlier ones; descendant scopes precede ancestors.
/// A NoAction encountered in this order suppresses subsequent eligible bindings,
/// preserving actions already selected before it. Action propagation still belongs
/// to the native dispatcher and the receiving listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Precedence {
    pub context_collector: usize,
    pub context_predicate: usize,
    pub matcher: usize,
    pub small_sort: usize,
    pub large_sort: usize,
    pub large_sort_inner: usize,
    pub dispatch_path: usize,
    pub matching_coordinator: usize,
    pub window_input: usize,
    /// SETB in the small sort's depth/index comparison; useful refusal witness.
    pub depth_sort_witness: usize,
    /// Literal supplying the matcher's independently named NoAction TypeId.
    pub no_action_id_witness: usize,
}

fn body(image: &Image<'_>, at: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(at)?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|line| line.text == text)
}
fn calls(lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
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

fn action(image: &Image<'_>, constructor: usize, name: &[u8]) -> Option<ActionBinding> {
    let lines = body(image, constructor)?;
    if ![
        "mov rsi,rcx",
        "mov r8,[rbp+150h]",
        "mov rdx,r9",
        "mov rax,rsi",
        "mov r8d,0F0h",
        "mov qword ptr [rsp+40h],1",
        "mov r9d,1",
    ]
    .iter()
    .all(|s| has(&lines, s))
    {
        return None;
    }
    // The constructor passes the ZST Action vtable as argument five to native
    // Binding::new. Do not select an arbitrary vtable mentioned by an error path.
    let mut found = Vec::new();
    for pair in lines.windows(2) {
        if !pair[0].text.starts_with("lea rax,[") || pair[1].text != "mov [rsp+20h],rax" {
            continue;
        }
        let Some(table) = pair[0].target else {
            continue;
        };
        if image.read_usize(table) != Some(0)
            || image.read_usize(table + 8) != Some(0)
            || image.read_usize(table + 16) != Some(1)
        {
            continue;
        }
        // TypeId and name are leaf methods without independent unwind entries.
        // Decode only the expected instructions, never an enclosing padded range.
        let type_method = image.read_usize(table + 24)?;
        let id_lines = x86::disasm(image.read(type_method, 14)?, type_method, 4);
        if id_lines.len() != 4
            || id_lines[0].text != "mov rax,rcx"
            || !id_lines[1].text.starts_with("movups xmm0,[")
            || id_lines[2].text != "movups [rcx],xmm0"
            || id_lines[3].text != "ret"
        {
            continue;
        }
        let id = image.read(id_lines[1].target?, 16)?;
        let name_method = image.read_usize(table + 48)?;
        let name_lines = x86::disasm(image.read(name_method, 13)?, name_method, 3);
        if name_lines.len() != 3
            || !name_lines[0].text.starts_with("lea rax,[")
            || disp(&name_lines[1].text, "mov edx,", "") != Some(name.len())
            || name_lines[2].text != "ret"
            || image.read(name_lines[0].target?, name.len()) != Some(name)
        {
            continue;
        }
        found.push(ActionBinding {
            constructor,
            vtable: table,
            type_id: [
                u64::from_le_bytes(id[..8].try_into().ok()?),
                u64::from_le_bytes(id[8..].try_into().ok()?),
            ],
            binding_bytes: 0xf0,
        });
    }
    let [one] = found.as_slice() else { return None };
    Some(one.clone())
}

fn extend_one(image: &Image<'_>, function: usize) -> bool {
    let Some(lines) = body(image, function) else {
        return false;
    };
    [
        "mov rsi,rcx",
        "mov qword ptr [rbp+190h],1",
        "mov r8d,0F0h",
        "imul rcx,rdi,0F0h",
        "mov rax,[rdi+18h]",
        "inc qword ptr [rsi+50h]",
        "mov [rsi+10h],rdi",
        "mov rdx,r15",
        "mov rdx,rdi",
    ]
    .iter()
    .all(|s| has(&lines, s))
}

/// Resolve native typed selection and activation actions. Only accept the
/// five-argument binding constructor that calls the same Binding::new as Cancel.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn popup_bindings(
    scan: &ReferenceScan<'_, '_>,
    keys: &Symbols,
) -> Result<[ActionBinding; 3], String> {
    let cancel = body(scan, keys.ui_cancel.constructor).ok_or("missing Cancel binding")?;
    let binding = cancel
        .windows(2)
        .find_map(|p| {
            (p[0].text == "mov r9d,1" && p[1].text.starts_with("call "))
                .then_some(p[1].target)
                .flatten()
        })
        .ok_or("missing shared binding constructor")?;
    let mut candidates = scan
        .code_refs(binding..binding + 1)
        .into_iter()
        .filter(|r| r.line.text.starts_with("call ") && r.line.target == Some(binding))
        .map(|r| r.function)
        .collect::<Vec<_>>();
    candidates.sort_unstable();
    candidates.dedup();
    let mut matched = Vec::new();
    if !candidates.contains(&keys.ui_cancel.constructor)
        || !candidates.contains(&keys.no_action.constructor)
    {
        return Err("unconfirmed binding family".into());
    }
    for name in ["ui::SelectUp", "ui::SelectDown", "mana::Activate"] {
        let found = candidates
            .iter()
            .filter_map(|&at| action(scan, at, name.as_bytes()))
            .collect::<Vec<_>>();
        let [one] = found.as_slice() else {
            return Err(format!("{name} has {} matching menu bindings", found.len()));
        };
        if one.binding_bytes != keys.ui_cancel.binding_bytes
            || one.type_id == keys.ui_cancel.type_id
            || one.type_id == keys.no_action.type_id
            || matched
                .iter()
                .any(|b: &ActionBinding| b.type_id == one.type_id)
        {
            return Err(format!("ambiguous menu action {name}"));
        }
        matched.push(one.clone());
    }
    matched
        .try_into()
        .map_err(|_| "incomplete menu binding group".into())
}

fn registrar(image: &Image<'_>, at: usize) -> Option<Registration> {
    let lines = body(image, at)?;
    if !has(&lines, "mov rsi,rcx") || !has(&lines, "test rax,rax") {
        return None;
    }
    let keymap = lines
        .iter()
        .find_map(|l| disp(&l.text, "mov rcx,[rcx+", "]"))?;
    let borrow = lines
        .iter()
        .find_map(|l| disp(&l.text, "mov rax,[rcx+", "]"))?;
    let emitter = lines.iter().find_map(|l| disp(&l.text, "add rsi,", ""))?;
    let c = calls(&lines);
    let (data, extend, emit) = match c.as_slice() {
        [extend, emit, _panic] => (
            lines.iter().find_map(|l| disp(&l.text, "add rcx,", ""))?,
            extend,
            emit,
        ),
        // Current App wrapper moves the complete Binding array onto its own
        // stack before calling extend. Its sole binding and seven-binding
        // registrations must agree on the borrow, release and event queue.
        [copy, extend, emit, _panic] => {
            let w = lines.windows(11).find(|w| {
                w[0].text.starts_with("lea rdi,[rcx+")
                    && w[1].text == "lea rbx,[rbp-58h]"
                    && matches!(w[2].text.as_str(), "mov r8d,0F0h" | "mov r8d,690h")
                    && w[3].text == "mov rcx,rbx"
                    && w[4].text.starts_with("call ")
                    && w[4].target == Some(*copy)
                    && w[5].text == "nop"
                    && w[6].text == "mov rcx,rdi"
                    && w[7].text == "mov rdx,rbx"
                    && w[8].text.starts_with("call ")
                    && w[8].target == Some(*extend)
                    && w[9].text == "nop"
                    && w[10].text.starts_with("mov rax,[rbp+")
            })?;
            let saved = disp(&w[10].text, "mov rax,[rbp+", "]")?;
            if (w[2].text == "mov r8d,0F0h") != extend_one(image, *extend)
                || !lines.windows(2).any(|p| {
                    disp(&p[0].text, "mov [rbp+", "],rcx") == Some(saved) && p[1].addr == w[0].addr
                })
            {
                return None;
            }
            (disp(&w[0].text, "lea rdi,[rcx+", "]")?, extend, emit)
        }
        _ => return None,
    };
    if data != borrow + 8
        || keymap % 8 != 0
        || borrow % 8 != 0
        || !has(
            &lines,
            &format!("mov qword ptr [rcx+{borrow:X}h],0FFFFFFFFFFFFFFFFh"),
        )
        || !has(&lines, &format!("inc qword ptr [rax+{borrow:X}h]"))
        || !has(&lines, "mov word ptr [rbp-58h],2")
    {
        return None;
    }
    let event = body(image, *emit)?;
    if ![
        "movups xmm0,[rdx]",
        "movups xmm1,[rdx+10h]",
        "movups xmm2,[rdx+20h]",
        "movups xmm3,[rdx+30h]",
        "shl rcx,6",
    ]
    .iter()
    .all(|s| has(&event, s))
    {
        return None;
    }
    Some(Registration {
        app_register_one: at,
        extend_one: *extend,
        emit: *emit,
        keymap,
        borrow,
        data,
        emitter,
    })
}

fn escape_call(image: &Image<'_>, lines: &[Line], index: usize) -> bool {
    let start = index.saturating_sub(9);
    let before = &lines[start..index];
    has(before, "mov r8d,6")
        && before.iter().any(|l| {
            l.text.starts_with("lea rdx,[")
                && l.target
                    .is_some_and(|p| image.read(p, 6) == Some(b"escape"))
        })
}

pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<Symbols, String> {
    let mut cancel = Vec::new();
    // Rust also merges PopoverContent before the trigger, with OwnsEscape
    // between them. Require the exact three scope loads in the same registrar.
    let scopes = image
        .find_bytes(b"ManaPopoutTriggerPopoverPopoverContent")
        .into_iter()
        .map(|p| [p, p + 17, p + 24])
        .chain(
            image
                .find_bytes(b"PopoverContentOwnsEscapeManaPopoutTriggerPopover")
                .into_iter()
                .map(|p| [p + 24, p + 41, p]),
        );
    for anchors in scopes {
        let anchor = anchors[0];
        for r in image.code_refs(anchor..anchor + 1) {
            let Some(lines) = body(image, r.function) else {
                continue;
            };
            // Independent, native Escape registrations for all three popover scopes.
            let mut candidates = Vec::new();
            for (i, l) in lines.iter().enumerate() {
                if !l.text.starts_with("call ") || !escape_call(image, &lines, i) {
                    continue;
                }
                let Some(at) = l.target else { continue };
                if action(image, at, b"ui::Cancel").is_some() {
                    candidates.push(at);
                }
            }
            if candidates.len() != 3 || candidates.iter().any(|c| *c != candidates[0]) {
                continue;
            }
            if !anchors.iter().all(|wanted| {
                lines.iter().any(|l| {
                    l.target == Some(*wanted)
                        && (l.text.starts_with("lea rdi,[") || l.text.starts_with("lea r9,["))
                })
            }) {
                continue;
            }
            cancel.push((
                r.function,
                action(image, candidates[0], b"ui::Cancel").unwrap(),
            ));
        }
    }
    cancel.sort_by_key(|x| x.0);
    cancel.dedup();
    let [(cancel_registrar, ui_cancel)] = cancel.as_slice() else {
        return Err(format!(
            "official ui::Cancel has {} validated native scope groups",
            cancel.len()
        ));
    };
    let mut route = Vec::new();
    for anchor in image.find_bytes(b"MhEscapeRoute") {
        for r in image.code_refs(anchor..anchor + 1) {
            let Some(lines) = body(image, r.function) else {
                continue;
            };
            for (i, l) in lines.iter().enumerate() {
                if !l.text.starts_with("call ") || !escape_call(image, &lines, i) {
                    continue;
                }
                let before = &lines[i.saturating_sub(9)..i];
                if !has(before, "mov qword ptr [rsp+20h],0Dh")
                    || !before
                        .iter()
                        .any(|l| l.text.starts_with("lea r9,[") && l.target == Some(anchor))
                {
                    continue;
                }
                let Some(no_action) = l.target.and_then(|t| action(image, t, b"zed::NoAction"))
                else {
                    continue;
                };
                // This registrar's shared App wrapper proves the RefCell/event layout
                // independently from the singleton wrapper selected below.
                for target in calls(&lines) {
                    if let Some(registration) = registrar(image, target) {
                        route.push((r.function, no_action.clone(), registration));
                    }
                }
            }
        }
    }
    route.sort_by_key(|x| x.0);
    route.dedup();
    let [(route_registrar, no_action, shared)] = route.as_slice() else {
        return Err(format!(
            "official MhEscapeRoute has {} validated NoAction registrations",
            route.len()
        ));
    };
    let mut singleton = Vec::new();
    for r in image.code_refs(no_action.constructor..no_action.constructor + 1) {
        let Some(lines) = body(image, r.function) else {
            continue;
        };
        if calls(&lines)
            .iter()
            .filter(|c| **c == no_action.constructor)
            .count()
            != 1
        {
            continue;
        }
        for call in calls(&lines) {
            let Some(s) = registrar(image, call) else {
                continue;
            };
            if extend_one(image, s.extend_one)
                && s.emit == shared.emit
                && s.keymap == shared.keymap
                && s.borrow == shared.borrow
                && s.data == shared.data
                && s.emitter == shared.emitter
            {
                singleton.push(s);
            }
        }
    }
    singleton.sort_by_key(|s| s.app_register_one);
    singleton.dedup();
    let [registration] = singleton.as_slice() else {
        return Err(format!(
            "official keymap has {} validated consuming singleton wrappers",
            singleton.len()
        ));
    };
    if ui_cancel.type_id == no_action.type_id {
        return Err("Cancel and NoAction share TypeId".into());
    }
    Ok(Symbols {
        ui_cancel: ui_cancel.clone(),
        no_action: no_action.clone(),
        registration: registration.clone(),
        cancel_registrar: *cancel_registrar,
        route_registrar: *route_registrar,
    })
}

fn all(lines: &[Line], wanted: &[&str]) -> bool {
    wanted.iter().all(|s| has(lines, s))
}
fn sequence<'a>(lines: &'a [Line], wanted: &[&str]) -> Option<&'a [Line]> {
    lines.windows(wanted.len()).find(|window| {
        window
            .iter()
            .zip(wanted)
            .all(|(line, wanted)| line.text == *wanted)
    })
}

fn collector(image: &Image<'_>, at: usize) -> bool {
    body(image, at).is_some_and(|b| {
        all(
            &b,
            &[
                "mov r15,[rdx]",
                "mov r12,[rdx+8]",
                "mov r13,[rdx+10h]",
                "mov rcx,[r15]",
                "shl rcx,7",
                "add rdx,58h",
                "add r15,8",
                "mov [rax+rcx*8+10h],rdx",
                "movups [rax+rcx*8],xmm0",
                "inc r14",
                "mov [rbp-10h],r14",
                "mov [rsi+10h],rax",
            ],
        )
    })
}

fn reversed_parent_path(image: &Image<'_>, at: usize) -> bool {
    let Some(b) = body(image, at) else {
        return false;
    };
    // Append focused node, follow optional parent at node+8 (128-byte nodes),
    // then reverse the accumulated u64 indices. The scalar and vector reversal
    // both appear; no assumed root/focus order is inferred from API names.
    all(
        &b,
        &[
            "mov rdi,r8",
            "mov r12,[rdx+50h]",
            "mov r13,[rdx+58h]",
            "mov [rax+rcx*8],rdi",
            "mov [rcx+rax*8],rdi",
            "shl rdi,7",
            "cmp byte ptr [r12+rdi],0",
            "mov rdi,[r12+rdi+8]",
            "mov rdx,[r9]",
            "mov r10,[rcx+r8*8]",
            "mov [r9],r10",
            "mov [rcx+r8*8],rdx",
            "dec r8",
            "add r9,8",
            "pshufd xmm3,xmm3,4Eh",
            "movdqu [r10-10h],xmm3",
            "mov r8d,108h",
        ],
    )
}

fn small_depth_sort(image: &Image<'_>, at: usize) -> Option<usize> {
    let b = body(image, at)?;
    let compare = sequence(
        &b,
        &[
            "cmp [rdx-10h],r10",
            "setb r11b",
            "xor esi,esi",
            "cmp [rdx-18h],r9",
            "setb sil",
            "cmove esi,r11d",
            "cmp sil,1",
        ],
    )?;
    if !all(
        &b,
        &[
            "mov r9,[rdx]",
            "mov r10,[rdx+8]",
            "lea rbx,[rdx-18h]",
            "movups xmm0,[rbx]",
            "movups [rdx],xmm0",
            "mov [rdi],r9",
            "mov [rdi+8],r10",
            "mov [rdi+10h],r11",
            "add rdx,18h",
            "cmp [rcx+rsi-10h],r10",
            "cmp [rcx+rsi-18h],r9",
            "setb bpl",
            "cmove ebp,ebx",
        ],
    ) {
        return None;
    }
    // Predecessor < current => move current left, comparing depth first and
    // registration index only when depths are equal: descending lexicographic.
    Some(compare[4].addr)
}

fn large_depth_sort(image: &Image<'_>, at: usize) -> Option<usize> {
    let wrapper = body(image, at)?;
    if !all(
        &wrapper,
        &[
            "mov qword ptr [rsp+20h],18h",
            "mov [rsp+28h],rsi",
            "setb [rsp+20h]",
            "cmp rdx,41h",
        ],
    ) {
        return None;
    }
    let mut found = Vec::new();
    for inner in calls(&wrapper) {
        let Some(b) = body(image, inner) else {
            continue;
        };
        // Both directions of the merge compare tuple[0] then tuple[1].
        // Forward merge takes the greater tuple first; backward merge takes
        // the smaller tuple last, identical to the small insertion sort.
        if !all(
            &b,
            &[
                "cmp rdx,2",
                "cmp rcx,[r12-10h]",
                "setb r8b",
                "cmp rdx,[r12-18h]",
                "setb cl",
                "cmove ecx,r8d",
                "cmp rax,[rbp+8]",
                "cmp rcx,[rbp]",
                "setb al",
                "cmove eax,r8d",
                "mov rcx,rbp",
                "mov rcx,rdx",
                "movups [rdi],xmm0",
                "add rdi,18h",
            ],
        ) {
            continue;
        }
        let mut runs = Vec::new();
        let mut quick = Vec::new();
        for target in calls(&b) {
            let Some(t) = body(image, target) else {
                continue;
            };
            if all(
                &t,
                &[
                    "cmp [rsi+8],r11",
                    "setb dil",
                    "cmp [rsi],r10",
                    "setb cl",
                    "cmove ecx,edi",
                    "cmp r15,r11",
                    "cmp r14,r10",
                    "setb r15b",
                    "cmove r15d,r12d",
                    "mov r8d,3",
                ],
            ) {
                runs.push((target, calls(&t)));
            }
            if all(
                &t,
                &[
                    "cmp r9,r15",
                    "setb r10b",
                    "cmp rcx,rsi",
                    "setb al",
                    "cmove eax,r10d",
                    "cmp rcx,[r8+8]",
                    "setb dl",
                    "cmp rax,[r8]",
                    "setb cl",
                    "cmove ecx,edx",
                    "cmp r11,[rax+8]",
                    "cmp r9,[rax]",
                    "setb r11b",
                    "cmovne r12d,r11d",
                ],
            ) && calls(&t).contains(&inner)
            {
                quick.push(target);
            }
        }
        runs.sort_by_key(|r| r.0);
        runs.dedup_by_key(|r| r.0);
        quick.sort_unstable();
        quick.dedup();
        if let ([(_, run)], [quick]) = (runs.as_slice(), quick.as_slice()) {
            if run.contains(quick) {
                found.push(inner);
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    let [one] = found.as_slice() else { return None };
    Some(*one)
}

fn matching_body(
    image: &Image<'_>,
    at: usize,
    keys: &Symbols,
) -> Option<(usize, usize, usize, usize, usize, usize)> {
    let b = body(image, at)?;
    if !all(
        &b,
        &[
            // Reverse registration iteration, and decreasing context-prefix search.
            "mov rdx,r13",
            "mov rbx,rdx",
            "mov rcx,rsi",
            "mov rdx,r14",
            "mov r8,rbx",
            "mov r9,r14",
            "sub rdx,1",
            "setb cl",
            // Matched prefix, registration index, binding pointer form each tuple.
            "mov [rcx+rdx*8],rbx",
            "mov [rcx+rdx*8+8],rsi",
            "mov [rcx+rdx*8+10h],r8",
            // Process sorted candidates forward; NoAction affects subsequent ones.
            "lea rcx,[rax+1]",
            "mov r8,[rdx+rax*8+10h]",
            "setae al",
            "cmp eax,esi",
            "cmovae eax,esi",
            "cmove eax,esi",
            "mov [rcx+rdx],r8",
            "mov [rcx+rdx+8],r9",
            "cmp rdx,15h",
            "mov r8d,1",
        ],
    ) {
        return None;
    }
    // Keep each complete register and stack profile together. The current
    // matcher carries the reverse iterator in R12 and the NoAction flag in E8.
    let historical = all(
        &b,
        &[
            "lea rax,[r15-0F0h]",
            "mov [rbp+0F8h],rax",
            "mov rsi,[r15-8]",
            "cmp rdi,[rbp+0D0h]",
            "cmp esi,[rbp+0A4h]",
            "and al,[rbp+0F0h]",
            "mov [rbp+0A4h],eax",
            "mov [rbp+0F0h],rax",
        ],
    );
    if !historical {
        if !all(
            &b,
            &[
                "mov r12,r8",
                "lea r8,[r12-0F0h]",
                "mov [rbp+0F0h],r8",
                "mov rsi,[r12-8]",
                "cmp [rbp+0F8h],rax",
                "mov r8,[rbp+0F0h]",
                "mov qword ptr [rbp+0E8h],0",
            ],
        ) {
            return None;
        }
        let suppress = sequence(
            &b,
            &[
                "mov eax,[rbp+9Ch]",
                "cmp eax,esi",
                "cmovae eax,esi",
                "test byte ptr [rbp+0E8h],1",
                "cmove eax,esi",
                "mov [rbp+9Ch],eax",
                "mov al,1",
                "mov [rbp+0E8h],rax",
            ],
        )?;
        if !b.windows(7).any(|w| {
            w[0].text == "pcmpeqb xmm0,xmm6"
                && w[1].text == "pmovmskb eax,xmm0"
                && w[2].text == "cmp eax,0FFFFh"
                && w[3].text.starts_with("je ")
                && w[3].target == Some(suppress[0].addr)
                && w[4].text == "cmp esi,[rbp+9Ch]"
                && w[5].text == "setae al"
                && w[6].text == "and al,[rbp+0E8h]"
        }) {
            return None;
        }
    }
    let id = b
        .iter()
        .find(|l| l.text.starts_with("movdqa xmm6,["))?
        .target?;
    let expected = [
        keys.no_action.type_id[0].to_le_bytes(),
        keys.no_action.type_id[1].to_le_bytes(),
    ]
    .concat();
    if image.read(id, 16) != Some(expected.as_slice()) {
        return None;
    }
    let mut small = Vec::new();
    let mut large = Vec::new();
    let mut predicate = Vec::new();
    for (i, l) in b
        .iter()
        .enumerate()
        .filter(|(_, l)| l.text.starts_with("call "))
    {
        let Some(target) = l.target else { continue };
        if let Some(witness) = small_depth_sort(image, target) {
            small.push((target, witness));
        }
        if let Some(inner) = large_depth_sort(image, target) {
            large.push((target, inner));
        }
        if i >= 4
            && b[i - 1].text == "mov r9,r14"
            && b[i - 2].text == "mov r8,rbx"
            && b[i - 3].text == "mov rdx,r14"
            && b[i - 4].text == "mov rcx,rsi"
        {
            let p = body(image, target)?;
            if all(
                &p,
                &[
                    "test r8,r8",
                    "lea r14,[r14+r14*2]",
                    "mov rax,[rdi+r14*8-8]",
                    "mov rdi,[rdi+r14*8-10h]",
                ],
            ) && calls(&p).contains(&target)
            {
                predicate.push(target);
            }
        }
    }
    small.sort_unstable();
    small.dedup();
    large.sort_unstable();
    large.dedup();
    predicate.sort_unstable();
    predicate.dedup();
    let ([(small, witness)], [(large, inner)], [predicate]) =
        (small.as_slice(), large.as_slice(), predicate.as_slice())
    else {
        return None;
    };
    Some((*predicate, *small, *large, *inner, *witness, id))
}

/// Prove current native event matching precedence before adopting a custom scoped
/// binding. This is intentionally separate from named Action/registration discovery.
pub fn locate_precedence(
    image: &ReferenceScan<'_, '_>,
    keys: &Symbols,
) -> Result<Precedence, String> {
    const PRE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui-pre/src\\key_dispatch.rs";
    const CURRENT: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui/src\\key_dispatch.rs";
    let mut collectors = Vec::new();
    for path in [PRE, CURRENT] {
        for location in image.string_records(path) {
            // Both native collection variants share this source Location. Filter
            // the one actually passed into the keystroke matcher by call graph.
            if image.read_usize(location + 8) != Some(path.len())
                || image.read(location + 16, 8) != Some(&[0x5e, 2, 0, 0, 0x14, 0, 0, 0])
            {
                continue;
            }
            for r in image.code_refs(location..location + 1) {
                if collector(image, r.function) {
                    collectors.push(r.function);
                }
            }
        }
    }
    collectors.sort_unstable();
    collectors.dedup();
    let mut found = Vec::new();
    for context_collector in collectors {
        for r in image.code_refs(context_collector..context_collector + 1) {
            let Some(context_match) = body(image, r.function) else {
                continue;
            };
            if !all(
                &context_match,
                &[
                    "mov r14,rdx",
                    "mov rdx,[r14+0C0h]",
                    "mov rax,[rdx+10h]",
                    "inc rax",
                    "mov [rdx+10h],rax",
                    "imul rcx,[rdx+28h],0F0h",
                    "mov [rbp+0C8h],rax",
                    "mov [rbp+0D0h],rcx",
                    "dec qword ptr [rax+10h]",
                ],
            ) {
                continue;
            }
            for matcher in calls(&context_match) {
                let Some((
                    context_predicate,
                    small_sort,
                    large_sort,
                    large_sort_inner,
                    depth_sort_witness,
                    no_action_id_witness,
                )) = matching_body(image, matcher, keys)
                else {
                    continue;
                };
                for parent in image.code_refs(r.function..r.function + 1) {
                    let Some(coordinator) = body(image, parent.function) else {
                        continue;
                    };
                    if !has(&coordinator, "imul rdx,rax,38h")
                        || !has(&coordinator, "mov byte ptr [rsi+288h],0")
                    {
                        continue;
                    }
                    for window in image.code_refs(parent.function..parent.function + 1) {
                        let Some(input) = body(image, window.function) else {
                            continue;
                        };
                        let current = all(
                            &input,
                            &[
                                "mov r13,r8",
                                "mov rcx,[r13+420h]",
                                "cmp byte ptr [r13+5F8h],0",
                                "imul rax,0F0h",
                                "mov r12,r13",
                                "cmp byte ptr [r12+5F8h],0",
                                "mov r8,[rbp+200h]",
                                "mov r9,[rbp+208h]",
                            ],
                        );
                        if !current
                            && !all(
                                &input,
                                &[
                                    "mov rcx,[rdi+420h]",
                                    "cmp byte ptr [rdi+5F0h],0",
                                    "imul rax,0F0h",
                                    "cmp byte ptr [r15+5F0h],0",
                                    "mov r8,[rbp+200h]",
                                    "mov r9,[rbp+208h]",
                                ],
                            )
                        {
                            continue;
                        }
                        let mut paths = Vec::new();
                        for (i, line) in input.iter().enumerate() {
                            if !line.text.starts_with("call ")
                                || i < 2
                                || if current {
                                    i < 8
                                        || sequence(
                                            &input[i - 8..i],
                                            &[
                                                "mov r8,[r10-8]",
                                                "mov r15d,[rbp+958h]",
                                                "lea rdx,[rdi+0A80h]",
                                                "mov [rbp+987h],r15b",
                                                "mov [rbp+986h],r13b",
                                                "lea rcx,[rbp+0D0h]",
                                                "mov [rbp+940h],rdx",
                                                "mov [rbp+930h],r8",
                                            ],
                                        )
                                        .is_none()
                                        || !input[i + 1..].windows(2).any(|w| {
                                            w[0].text == "mov rdx,[rbp+940h]"
                                                && w[1].target == Some(parent.function)
                                                && w[1].text.starts_with("call ")
                                        })
                                } else {
                                    input[i - 1].text != "mov r8,rbx"
                                        || input[i - 2].text != "mov rdx,r15"
                                }
                            {
                                continue;
                            }
                            if let Some(target) =
                                line.target.filter(|t| reversed_parent_path(image, *t))
                            {
                                paths.push(target);
                            }
                        }
                        paths.sort_unstable();
                        paths.dedup();
                        let [dispatch_path] = paths.as_slice() else {
                            continue;
                        };
                        found.push(Precedence {
                            context_collector,
                            context_predicate,
                            matcher,
                            small_sort,
                            large_sort,
                            large_sort_inner,
                            dispatch_path: *dispatch_path,
                            matching_coordinator: parent.function,
                            window_input: window.function,
                            depth_sort_witness,
                            no_action_id_witness,
                        });
                    }
                }
            }
        }
    }
    found.sort_by_key(|p| p.matcher);
    found.dedup();
    match found.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(format!(
            "official keystroke precedence has {} complete native witness groups",
            found.len()
        )),
    }
}
