//! Immutable ownership proof for the navigation renderer with a shared inner page setter.

use super::{OwnerArgument, Prepared, body, calls, direct_calls, fail, finish, has, one, require};
use crate::{reference_scan::ReferenceScan, settings_entity_locators::Metadata};
use phoenix_hook::x86;

fn edge(line: &x86::Line) -> Option<usize> {
    (line.len == 5 && line.text.starts_with("call "))
        .then_some(line.target)
        .flatten()
}

fn sequence(lines: &[x86::Line], expected: &[&str]) -> bool {
    lines.windows(expected.len()).any(|window| {
        window
            .iter()
            .map(|line| line.text.as_str())
            .eq(expected.iter().copied())
    })
}

fn forwards(lines: &[x86::Line], target: usize, arguments: &[&str]) -> bool {
    lines.windows(arguments.len() + 1).any(|window| {
        let (call, setup) = window.split_last().unwrap();
        edge(call) == Some(target)
            && setup
                .iter()
                .map(|line| line.text.as_str())
                .eq(arguments.iter().copied())
    })
}

fn notify_core(s: &ReferenceScan<'_, '_>, notify: usize) -> Option<usize> {
    let code = x86::disasm(s.read(notify, 0x12)?, notify, 5);
    let [app, id, generation, owner, jump] = code.as_slice() else {
        return None;
    };
    (app.text == "mov rax,[rcx]"
        && id.text == "mov edx,[rcx+8]"
        && generation.text == "mov r8d,[rcx+0Ch]"
        && owner.text == "mov rcx,rax"
        && jump.len == 5
        && jump.text.starts_with("jmp "))
    .then_some(jump.target)
    .flatten()
    .filter(|&target| s.is_code(target))
}

fn wrapper_setter(lines: &[x86::Line], notify: usize) -> Option<usize> {
    let [
        _,
        _,
        _,
        _,
        _,
        setter,
        reset,
        defer,
        _,
        _,
        side_effect,
        _,
        _,
        _,
        _,
        _,
        _,
        jump,
    ] = lines
    else {
        return None;
    };
    let flag = |text: &str, value| {
        let offset = text
            .strip_prefix("mov byte ptr [rdi+")?
            .strip_suffix(if value { "h],1" } else { "h],0" })?;
        usize::from_str_radix(offset, 16).ok()
    };
    let reset = flag(&reset.text, false)?;
    let defer = flag(&defer.text, true)?;
    if defer.checked_add(2) != Some(reset)
        || !sequence(
            &lines[..5],
            &[
                "push rsi",
                "push rdi",
                "sub rsp,28h",
                "mov rsi,r8",
                "mov rdi,rcx",
            ],
        )
        || !sequence(&lines[8..10], &["mov rcx,rdi", "mov rdx,rsi"])
        || edge(side_effect).is_none()
        || !sequence(
            &lines[11..17],
            &[
                "mov rcx,[rsi]",
                "mov edx,[rsi+8]",
                "mov r8d,[rsi+0Ch]",
                "add rsp,28h",
                "pop rdi",
                "pop rsi",
            ],
        )
        || jump.len != 5
        || !jump.text.starts_with("jmp ")
        || jump.target != Some(notify)
    {
        return None;
    }
    edge(setter)
}

fn find_call(
    s: &ReferenceScan<'_, '_>,
    owner: &[x86::Line],
    limit: usize,
    label: &str,
    accepts: impl Fn(&[x86::Line]) -> bool,
) -> Result<usize, String> {
    one(
        owner
            .iter()
            .filter_map(edge)
            .filter(|&target| body(s, target, limit).is_ok_and(|lines| accepts(&lines)))
            .collect(),
        label,
    )
}

pub(super) fn prepare(
    s: &ReferenceScan<'_, '_>,
    m: &Metadata,
    row: &[x86::Line],
    row_first: usize,
    page: usize,
) -> Result<Option<Prepared>, String> {
    let Some(notify) = notify_core(s, m.notify) else {
        return Ok(None);
    };
    let wrappers: Vec<_> = row
        .iter()
        .filter_map(edge)
        .filter_map(|target| {
            Some((
                target,
                wrapper_setter(&body(s, target, 0x100).ok()?, notify)?,
            ))
        })
        .collect();
    let (wrapper, setter) = match wrappers.as_slice() {
        [] => return Ok(None),
        [only] => *only,
        _ => return Err(fail("shared page setter wrapper is ambiguous")),
    };

    let setter_body = body(s, setter, 0x400)?;
    if !sequence(
        &setter_body,
        &["mov rdi,r8", "mov ebx,edx", "mov rsi,rcx", "mov rcx,r8"],
    ) || !has(&setter_body, &format!("mov dl,[rsi+{page:X}h]"))
        || !has(&setter_body, "mov r9,[rdi]")
        || !has(&setter_body, &format!("mov [rsi+{page:X}h],dl"))
    {
        return Err(fail("shared page setter Context or page field changed"));
    }
    // Both arms forward the typed row's reconstructed Context and page tag.
    if !has(row, "mov r14,r9")
        || !row.windows(4).any(|w| {
            sequence(&w[..2], &["lea r15,[rbp-48h]", "mov rcx,r15"])
                && edge(&w[2]) == Some(m.downgrade)
                && w[3].text == "mov [r15-8],r14"
        })
    {
        return Err(fail("typed row reconstructed Context"));
    }
    let row_args = ["lea r8,[rbp-50h]", "mov rcx,rdi", "mov edx,r14d"];
    let attempt = one(
        row.windows(15)
            .filter_map(|w| {
                (sequence(&w[..3], &row_args)
                    && sequence(&w[4..7], &["nop", "mov r15d,eax", "cmp al,2"])
                    && w[7].text.starts_with("jne ")
                    && w[7].target == Some(w[14].addr)
                    && sequence(&w[8..11], &row_args)
                    && edge(&w[11]) == Some(wrapper)
                    && w[12].text == "nop"
                    && w[13].text.starts_with("jmp "))
                .then(|| edge(&w[3]))
                .flatten()
            })
            .collect(),
        "typed row route attempt",
    )?;
    let attempt_body = body(s, attempt, 0x400)?;
    require(
        &attempt_body,
        &["mov rbx,r8", "mov esi,edx", "mov r14,rcx"],
        "route attempt Context",
    )?;
    let route = find_call(
        s,
        &attempt_body,
        0x800,
        "split native route application",
        |lines| {
            sequence(lines, &["mov rdi,r8", "mov r14,rdx", "mov rbx,rcx"])
                && has(lines, &format!("mov sil,[rbx+{page:X}h]"))
                && forwards(
                    lines,
                    setter,
                    &["mov rcx,rbx", "mov edx,r15d", "mov r8,rdi"],
                )
                && calls(lines).contains(&notify)
        },
    )?;
    if !forwards(&attempt_body, route, &["mov rcx,r14", "mov r8,rbx"]) {
        return Err(fail("route attempt to application Context"));
    }

    // The setter's wrapper callers identify both the history and search owners.
    let wrapper_edges = direct_calls(s, wrapper, 9)?;
    let mut histories = Vec::new();
    let mut searches = Vec::new();
    for &(_, owner) in &wrapper_edges {
        let b = body(s, owner, 0x1000)?;
        if has(&b, "mov rsi,r9") && has(&b, "mov rbx,[r9]") && calls(&b).contains(&m.update) {
            histories.push(owner);
        }
        if has(&b, &format!("mov cl,[r15+{page:X}h]"))
            && has(&b, "cmp cl,1")
            && has(&b, "mov rdi,r9")
            && calls(&b).contains(&m.downgrade)
        {
            searches.push(owner);
        }
    }
    let history = body(s, one(histories, "split history dispatch")?, 0x1000)?;
    let history_route = find_call(
        s,
        &history,
        0x400,
        "split history route application",
        |lines| {
            sequence(
                lines,
                &["mov rbx,r9", "mov r9,r8", "mov r8,rdx", "mov r14,rcx"],
            ) && has(lines, &format!("mov dil,[r14+{page:X}h]"))
                && forwards(lines, route, &["mov rcx,r14", "mov r8,rbx"])
                && forwards(lines, setter, &["mov rcx,r14", "mov edx,esi", "mov r8,rbx"])
        },
    )?;
    if !forwards(
        &history,
        history_route,
        &["mov rcx,rdi", "mov rdx,r9", "mov r9,rsi"],
    ) {
        return Err(fail("history dispatch to route Context"));
    }

    let first = history
        .iter()
        .position(|line| line.text.starts_with("call "))
        .ok_or_else(|| fail("split history first call"))?;
    let snapshot = edge(&history[first]).ok_or_else(|| fail("split history first direct call"))?;
    // The prologue and the complete setup leave R9 intact. The third argument
    // is a different retained value and has its own cleanup after the lookup.
    let setup = &history[..first];
    if setup.len() != 14
        || !sequence(
            &setup[..7],
            &[
                "push rbp",
                "push r14",
                "push rsi",
                "push rdi",
                "push rbx",
                "sub rsp,110h",
                "lea rbp,[rsp+80h]",
            ],
        )
        || setup[7].text != "mov qword ptr [rbp+88h],0FFFFFFFFFFFFFFFEh"
        || !sequence(
            &setup[8..],
            &[
                "mov rsi,r9",
                "mov [rbp+78h],r8",
                "mov rdi,rdx",
                "mov rbx,[r9]",
                "lea r14,[rbp-10h]",
                "mov rcx,r14",
            ],
        )
        || !forwards(&history, m.strong_drop, &["mov rcx,[rbp+78h]"])
        || !history.windows(5).any(|w| {
            sequence(&w[..2], &["mov edx,[rsi+8]", "mov r8d,[rsi+0Ch]"])
                && w[3].text == "mov rcx,rbx"
                && edge(&w[4]) == Some(notify)
        })
    {
        return Err(fail("split history snapshot Context provenance"));
    }
    let snapshot_body = body(s, snapshot, 0x400)?;
    require(
        &snapshot_body,
        &[
            "mov rsi,rcx",
            &format!("cmp cl,[rdx+{page:X}h]"),
            "mov rax,rsi",
        ],
        "split history snapshot owner",
    )?;

    let search = body(
        s,
        one(searches, "split same-page navigation dispatch")?,
        0x1000,
    )?;
    let same_page = find_call(
        s,
        &search,
        0x800,
        "split same-page navigation shortcut",
        |lines| {
            sequence(
                lines,
                &["mov rsi,r8", "mov r15,rdx", "mov r14,rcx", "mov rbx,[r8]"],
            ) && has(lines, "mov eax,[rsi+8]")
                && has(lines, "mov ecx,[rsi+0Ch]")
                && has(lines, "cmp r12d,0FFFFFFFFh")
                && has(lines, "setne al")
                && calls(lines).contains(&snapshot)
        },
    )?;
    let prepared = finish(
        s,
        [setter, route, history_route, same_page, m.update, snapshot],
        [4, 3, 5, 10],
        row_first,
        history[first].addr,
        OwnerArgument::ContextR9,
    )?;
    Ok(Some(prepared))
}
