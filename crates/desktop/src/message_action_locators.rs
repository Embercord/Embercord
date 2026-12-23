//! Native chat action paths derived from builtin message menu callbacks.
//! Discovery only; no account actions or message data are read or invoked by these locators.
use serde::{Deserialize, Serialize};
use crate::{message_event_locators, reference_scan::ReferenceScan};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
#[path = "message_state_locators.rs"]
pub mod message_state;
#[derive(Debug)]
pub struct Symbols {
    pub reply: usize,
    pub edit: usize,
    pub delete: usize,
    pub upgrade: usize,
    pub strong_drop: usize,
    pub update: usize,
    pub downgrade: usize,
    pub weak_drop: usize,
    pub chat_pane_type: [u64; 2],
    pub dispatcher: usize,
    pub modes: [u8; 3],
    pub store: Store,
    pub policy: Policy,
    pub roles: Roles,
    pub actions: Actions,
    pub editing: Editing,
    pub messages: message_state::Symbols,
    pub ordinary_reply: OrdinaryReply,
}
/// One native ordinary-reply call. Explicit feature replies call `target` directly and bypass it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryReply {
    pub call: usize,
    pub target: usize,
    pub window_shift: usize,
}
#[derive(Debug)]
pub struct Editing {
    pub shared: usize,
    pub header: usize,
    pub read: usize,
    pub location: usize,
    pub message: usize,
    pub present: usize,
}
#[derive(Debug)]
pub struct Actions {
    pub reply: usize,
    pub edit: usize,
    pub delete: usize,
}
#[derive(Debug)]
pub struct Roles {
    pub guild_lookup: usize,
    pub member_lookup: usize,
    pub guilds: usize,
    pub members: usize,
    pub pointer: usize,
    pub length: usize,
}
#[derive(Debug)]
pub struct Policy {
    pub flags: usize,
    pub permissions: usize,
    pub channel_lookup: usize,
    pub channels: usize,
    pub auth_tag: usize,
    pub self_id: usize,
    pub guild_tag: u32,
    pub guild_id: usize,
}
#[derive(Debug)]
pub struct Store {
    pub get: usize,
    pub drop: usize,
    pub read: usize,
    pub read_drop: usize,
    pub location: usize,
    pub fresh: usize,
    pub message_drop: usize,
    pub message_size: usize,
}
fn body(image: &Image<'_>, address: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(address)?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
pub fn locate(image: &Image<'_>) -> Result<Symbols, String> {
    locate_scanned(&ReferenceScan::legacy(image))
}
pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<Symbols, String> {
    let context = message_event_locators::locate(image)?;
    let mut found = Vec::new();
    for label in ["Reply", "Edit Message", "Delete Message"] {
        let callback = message_event_locators::menu_callback(image, label, context.clone_context)?;
        let lines = body(image, callback).ok_or("native builtin callback unmapped")?;
        if !lines.iter().any(|l| l.text == "lea r8,[rcx+40h]")
            || !lines.iter().any(|l| l.text == "mov rdx,r9")
            || !lines.iter().any(|l| l.text == "mov r9,r8")
        {
            return Err(format!(
                "builtin {label} callback argument ownership changed"
            ));
        }
        found.push(callback);
    }
    let paths = found
        .iter()
        .map(|&c| path(image, c))
        .collect::<Result<Vec<_>, _>>()?;
    if paths.iter().any(|p| {
        p.upgrade != paths[0].upgrade
            || p.strong_drop != paths[0].strong_drop
            || p.update != paths[0].update
            || p.downgrade != paths[0].downgrade
            || p.weak_drop != paths[0].weak_drop
            || p.type_id != paths[0].type_id
            || p.dispatcher != paths[0].dispatcher
            || p.window_shift != paths[0].window_shift
    }) {
        return Err("builtin action ownership paths disagree".into());
    }
    if paths[0].mode == paths[1].mode
        || paths[0].mode == paths[2].mode
        || paths[1].mode == paths[2].mode
    {
        return Err("builtin message action modes are not distinct".into());
    }
    let store = store(image, paths[0].dispatcher)?;
    let policy = policy(image)?;
    let roles = roles(image, &policy)?;
    let actions = actions(
        image,
        paths[0].dispatcher,
        [paths[0].mode, paths[1].mode, paths[2].mode],
    )?;
    let editing = editing(image, actions.edit)?;
    let messages = message_state::locate_scanned(image, policy.flags, store.fresh)?;
    let ordinary_reply = ordinary_reply(image, actions.reply, paths[0].window_shift)?;
    Ok(Symbols {
        reply: found[0],
        edit: found[1],
        delete: found[2],
        upgrade: paths[0].upgrade,
        strong_drop: paths[0].strong_drop,
        update: paths[0].update,
        downgrade: paths[0].downgrade,
        weak_drop: paths[0].weak_drop,
        chat_pane_type: paths[0].type_id,
        dispatcher: paths[0].dispatcher,
        modes: [paths[0].mode, paths[1].mode, paths[2].mode],
        store,
        policy,
        roles,
        actions,
        editing,
        messages,
        ordinary_reply,
    })
}
fn editing(image: &ReferenceScan<'_, '_>, edit: usize) -> Result<Editing, String> {
    let e = body(image, edit).ok_or("native edit action unavailable")?;
    let at = e
        .iter()
        .position(|l| add_immediate(&l.text, "rax").is_some_and(|n| n > 0x100))
        .ok_or("native editing state write unavailable")?;
    let message = add_immediate(&e[at].text, "rax").unwrap();
    if !e[at..]
        .iter()
        .take(20)
        .any(|l| l.text == "movups [rcx],xmm0")
    {
        return Err("native editing message assignment changed".into());
    }
    let shared = e[..at]
        .iter()
        .rev()
        .take(10)
        .find(|l| l.text.starts_with("mov rcx,[rsi+"))
        .and_then(|l| displacement(&l.text, "rsi"))
        .ok_or("native shared editing state unavailable")?;
    let header = e[..at]
        .iter()
        .rev()
        .take(10)
        .find_map(|l| add_immediate(&l.text, "rcx"))
        .ok_or("native editing RefCell header unavailable")?;
    let mut found = Vec::new();
    for r in image.code_refs(edit..edit + 1) {
        let Some(c) = body(image, r.function) else {
            continue;
        };
        let Some(call) = c.iter().position(|l| l.addr == r.line.addr) else {
            continue;
        };
        let after = &c[call + 1..c.len().min(call + 18)];
        if !after.iter().any(|l| {
            l.text.starts_with("mov rcx,[r12+") && displacement(&l.text, "r12") == Some(shared)
        }) || !after
            .iter()
            .any(|l| add_immediate(&l.text, "rcx") == Some(header))
        {
            continue;
        }
        let Some(read) = after
            .iter()
            .find(|l| l.text.starts_with("call "))
            .and_then(|l| l.target)
        else {
            continue;
        };
        let Some(location) = after
            .iter()
            .find(|l| l.text.starts_with("lea rdx,["))
            .and_then(|l| l.target)
        else {
            continue;
        };
        let Some(present) = after
            .iter()
            .find(|l| l.text.starts_with("cmp dword ptr [rax+") && l.text.ends_with(",0"))
            .and_then(|l| displacement(&l.text, "rax"))
        else {
            continue;
        };
        if present != message + 8
            || !after.iter().any(|l| {
                l.text.starts_with("cmp [rax+") && displacement(&l.text, "rax") == Some(message)
            })
            || !after.iter().any(|l| l.text == "dec qword ptr [rdx]")
        {
            continue;
        }
        let Some(r) = body(image, read) else { continue };
        if [
            "mov rax,[rcx]",
            "inc rax",
            "mov [rcx],rax",
            "lea rax,[rcx+8]",
            "mov rdx,rcx",
        ]
        .iter()
        .all(|s| has(&r, s))
        {
            found.push((read, location, present))
        }
    }
    found.sort_unstable();
    found.dedup();
    let [(read, location, present)] = found.as_slice() else {
        return Err("native editing read/write ownership paths disagree".into());
    };
    Ok(Editing {
        shared,
        header,
        read: *read,
        location: *location,
        message,
        present: *present,
    })
}
fn reachable_calls(lines: &[Line], entry: usize) -> Vec<usize> {
    let indices = lines
        .iter()
        .enumerate()
        .map(|(i, l)| (l.addr, i))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut pending = vec![entry];
    let mut visited = std::collections::BTreeSet::new();
    let mut calls = std::collections::BTreeSet::new();
    while let Some(address) = pending.pop() {
        let Some(&index) = indices.get(&address) else {
            continue;
        };
        if !visited.insert(address) {
            continue;
        }
        let line = &lines[index];
        if line.text.starts_with("call ") {
            if let Some(target) = line.target {
                calls.insert(target);
            }
        } else if line.text.starts_with('j') {
            if let Some(target) = line.target {
                pending.push(target);
            }
            if line.text.starts_with("jmp ") {
                continue;
            }
        } else if line.text.starts_with("ret") || line.text == "ud2" {
            continue;
        }
        if let Some(next) = lines.get(index + 1) {
            pending.push(next.addr)
        }
    }
    calls.into_iter().collect()
}
fn actions(image: &Image<'_>, dispatcher: usize, modes: [u8; 3]) -> Result<Actions, String> {
    let d = body(image, dispatcher).ok_or("native action dispatcher unavailable")?;
    let table = d
        .windows(4)
        .find(|w| {
            w[0].text.starts_with("lea rcx,[")
                && w[1].text == "movsxd rax,[rcx+rax*4]"
                && w[2].text == "add rax,rcx"
                && w[3].text == "jmp rax"
        })
        .and_then(|w| w[0].target)
        .ok_or("native action jump table unavailable")?;
    let mut result = Vec::new();
    for (kind, mode) in modes.into_iter().enumerate() {
        let word = image
            .read(table + usize::from(mode) * 4, 4)
            .ok_or("native action jump entry unmapped")?;
        let entry =
            table.wrapping_add_signed(i32::from_le_bytes(word.try_into().unwrap()) as isize);
        if !d.iter().any(|l| l.addr == entry) {
            return Err("native action jump leaves dispatcher".into());
        }
        let mut targets = Vec::new();
        for wrapper in reachable_calls(&d, entry) {
            // Tuple adapters are small leaf wrappers, sometimes sharing one unwind range.
            let Some(bytes) = image.read(wrapper, 64) else {
                continue;
            };
            let all = x86::disasm(bytes, wrapper, usize::MAX);
            let length = all
                .iter()
                .position(|l| l.text.starts_with("ret") || l.text.starts_with("jmp "))
                .map(|n| n + 1)
                .unwrap_or(all.len());
            let w = &all[..length];
            let shape = match kind {
                0 => [
                    "sub rsp,38h",
                    "mov rax,[rcx]",
                    "movups xmm0,[rcx+8]",
                    "movups [rsp+20h],xmm0",
                    "mov rcx,rax",
                ]
                .iter()
                .all(|s| has(w, s)),
                1 => {
                    [
                        "mov rax,[rcx]",
                        "mov r8,[rcx+8]",
                        "mov r9,[rcx+10h]",
                        "mov rcx,rax",
                    ]
                    .iter()
                    .all(|s| has(w, s))
                        && w.len() == 5
                }
                2 => [
                    "sub rsp,28h",
                    "mov rax,[rcx]",
                    "mov rcx,[rcx+10h]",
                    "mov [rsp+20h],rcx",
                    "mov rcx,rax",
                ]
                .iter()
                .all(|s| has(w, s)),
                _ => unreachable!(),
            };
            if shape
                && let Some(target) = w
                    .iter()
                    .find(|l| l.text.starts_with(if kind == 1 { "jmp " } else { "call " }))
                    .and_then(|l| l.target)
            {
                targets.push(target)
            }
        }
        targets.sort_unstable();
        targets.dedup();
        let [target] = targets.as_slice() else {
            return Err(format!(
                "native action {kind} has {} tuple paths",
                targets.len()
            ));
        };
        result.push(*target);
    }
    let [reply, edit, delete]: [usize; 3] = result.try_into().unwrap();
    Ok(Actions {
        reply,
        edit,
        delete,
    })
}
fn roles(image: &ReferenceScan<'_, '_>, policy: &Policy) -> Result<Roles, String> {
    let permission_body =
        body(image, policy.permissions).ok_or("native permissions unavailable")?;
    let mut factories = Vec::new();
    for outer in direct(image, &permission_body) {
        let Some(outer_body) = body(image, outer) else {
            continue;
        };
        for factory in direct(image, &outer_body) {
            let Some((a, b)) = image.function_bounds(factory) else {
                continue;
            };
            if a != factory || !(0x150..=0x500).contains(&(b - a)) {
                continue;
            }
            let Some(f) = body(image, factory) else {
                continue;
            };
            if ![
                "mov [rsi+18h],rdx",
                "mov [rsi+20h],rdx",
                "mov [rsi+28h],rbx",
            ]
            .iter()
            .all(|s| has(&f, s))
            {
                continue;
            }
            for (i, line) in f.iter().enumerate() {
                let Some(members) = line
                    .text
                    .starts_with("lea rcx,[rbp+")
                    .then(|| displacement(&line.text, "rbp"))
                    .flatten()
                else {
                    continue;
                };
                let Some((j, call)) = f[i + 1..]
                    .iter()
                    .take(3)
                    .enumerate()
                    .find(|(_, l)| l.text.starts_with("call "))
                else {
                    continue;
                };
                let Some(member_lookup) = call.target else {
                    continue;
                };
                let tail = &f[i + 2 + j..f.len().min(i + 11 + j)];
                let pointer = tail
                    .iter()
                    .find(|l| l.text.starts_with("mov rcx,[rax+"))
                    .and_then(|l| displacement(&l.text, "rax"));
                let length = tail
                    .iter()
                    .find(|l| l.text.starts_with("mov rax,[rax+"))
                    .and_then(|l| displacement(&l.text, "rax"));
                let (Some(pointer), Some(length)) = (pointer, length) else {
                    continue;
                };
                if length != pointer + 8 || pointer < 8 {
                    continue;
                }
                let Some(guilds) = outer_body
                    .iter()
                    .find(|l| l.text.starts_with("mov r12,[r15+"))
                    .and_then(|l| displacement(&l.text, "r15"))
                else {
                    continue;
                };
                factories.push((member_lookup, guilds, members, pointer, length));
            }
        }
    }
    factories.sort_unstable();
    factories.dedup();
    let [(member_lookup, guilds, members, pointer, length)] = factories.as_slice() else {
        return Err(format!(
            "native guild-member roles: {} factory layouts",
            factories.len()
        ));
    };
    let mut getters = Vec::new();
    for reference in image.code_refs(*member_lookup..*member_lookup + 1) {
        let Some((a, b)) = image.function_bounds(reference.function) else {
            continue;
        };
        if b - a > 0x150 {
            continue;
        }
        let Some(l) = body(image, a) else { continue };
        if !l
            .iter()
            .any(|l| add_immediate(&l.text, "rsi") == Some(*guilds))
            || !l
                .iter()
                .any(|l| add_immediate(&l.text, "rax") == Some(*members))
        {
            continue;
        }
        for (i, _) in l
            .iter()
            .enumerate()
            .filter(|(_, l)| add_immediate(&l.text, "rsi") == Some(*guilds))
        {
            if let Some(get) = l[i + 1..]
                .iter()
                .take(4)
                .find(|l| l.text.starts_with("call "))
                .and_then(|l| l.target)
            {
                getters.push(get)
            }
        }
    }
    getters.sort_unstable();
    getters.dedup();
    let [guild_lookup] = getters.as_slice() else {
        return Err("native guild/member getter relationship is ambiguous".into());
    };
    Ok(Roles {
        guild_lookup: *guild_lookup,
        member_lookup: *member_lookup,
        guilds: *guilds,
        members: *members,
        pointer: *pointer,
        length: *length,
    })
}
fn displacement(text: &str, register: &str) -> Option<usize> {
    let prefix = format!("[{register}+");
    let at = text.find(&prefix)? + prefix.len();
    usize::from_str_radix(text[at..].split(']').next()?.trim_end_matches('h'), 16).ok()
}
fn policy(image: &Image<'_>) -> Result<Policy, String> {
    let menu = phoenix_sigs::desktop::message_context_menu(image)?;
    let m = body(image, menu.build_fn).ok_or("native menu policy body unavailable")?;
    let mut helpers = Vec::new();
    for function in direct(image, &m) {
        let Some(l) = body(image, function) else {
            continue;
        };
        if [
            "mov rdi,r8",
            "mov r15,rdx",
            "mov rsi,rcx",
            "mov [rsi+3],cl",
            "mov [rsi+0Ch],dl",
            "mov [rsi+0Dh],r12b",
            "setne [rsi+13h]",
        ]
        .iter()
        .all(|s| has(&l, s))
        {
            helpers.push(function)
        }
    }
    helpers.sort_unstable();
    helpers.dedup();
    let [flags] = helpers.as_slice() else {
        return Err("native message policy helper is ambiguous".into());
    };
    let p = body(image, *flags).ok_or("native message policy helper unavailable")?;
    let calls = direct(image, &p);
    let channel_lookup = *calls.first().ok_or("native channel lookup unavailable")?;
    let permissions = *calls
        .get(1)
        .ok_or("native channel permissions unavailable")?;
    let channels = p
        .iter()
        .find(|l| l.text.starts_with("lea rcx,[r15+"))
        .and_then(|l| displacement(&l.text, "r15"))
        .ok_or("native channel map offset unavailable")?;
    let perm = body(image, permissions).ok_or("native permission body unavailable")?;
    if !perm
        .iter()
        .any(|l| l.text == format!("lea rcx,[rbx+{channels:X}h]"))
        || !direct(image, &perm).contains(&channel_lookup)
        || !perm
            .iter()
            .any(|l| l.text.starts_with("lock cmpxchg [rbx+") && l.text.ends_with("],cl"))
    {
        return Err("native permission/channel cache relationship changed".into());
    }
    let guild_test = perm
        .iter()
        .position(|l| l.text.starts_with("cmp dword ptr [rax],"))
        .ok_or("native guild Channel variant missing")?;
    let guild_tag = u32::from_str_radix(
        perm[guild_test]
            .text
            .strip_prefix("cmp dword ptr [rax],")
            .unwrap()
            .trim_end_matches('h'),
        16,
    )
    .map_err(|_| "native Channel variant is not constant")?;
    let guild_id = perm[guild_test + 1..]
        .iter()
        .take(4)
        .find(|l| l.text.starts_with("mov rsi,[rax+"))
        .and_then(|l| displacement(&l.text, "rax"))
        .ok_or("native Channel guild ID unavailable")?;
    let own = m
        .windows(3)
        .find(|w| {
            w[0].text.starts_with("mov rcx,[rax+")
                && w[1].text.starts_with("mov rdx,[rsi+")
                && w[2].text.starts_with("cmp rcx,[rdx+")
        })
        .ok_or("native own-author status path unavailable")?;
    let own_at = m.iter().position(|l| l.addr == own[0].addr).unwrap();
    let auth_tag = m[..own_at]
        .iter()
        .rev()
        .take(10)
        .find(|l| l.text.starts_with("cmp dword ptr [rax+") && l.text.ends_with(",2"))
        .and_then(|l| displacement(&l.text, "rax"))
        .ok_or("native current-user Option tag unavailable")?;
    let self_id = displacement(&own[0].text, "rax").ok_or("native self user ID unavailable")?;
    // The menu's own-author comparison reloads the lock pointer. Its policy call passes
    // StoreState after the native lock header; all public offsets must share that data base.
    let policy_at = m.iter().position(|l| l.target == Some(*flags)).unwrap();
    let state_offset = m[..policy_at]
        .iter()
        .rev()
        .take(8)
        .find_map(|l| add_immediate(&l.text, "rdx"))
        .ok_or("native StoreState policy adjustment unavailable")?;
    let lock_load = m[..policy_at]
        .iter()
        .rev()
        .take(8)
        .find_map(|l| l.text.strip_prefix("mov rdx,["))
        .ok_or("native Store policy lock source unavailable")?;
    if !m[policy_at + 1..own_at]
        .iter()
        .any(|l| l.text == format!("mov rax,[{lock_load}"))
    {
        return Err("native policy/authorship Store bases disagree".into());
    }
    let auth_tag = auth_tag
        .checked_sub(state_offset)
        .ok_or("native auth tag precedes StoreState")?;
    let self_id = self_id
        .checked_sub(state_offset)
        .ok_or("native self ID precedes StoreState")?;
    Ok(Policy {
        flags: *flags,
        permissions,
        channel_lookup,
        channels,
        auth_tag,
        self_id,
        guild_tag,
        guild_id,
    })
}
fn store(image: &Image<'_>, dispatcher: usize) -> Result<Store, String> {
    let lines = body(image, dispatcher).ok_or("native action dispatcher unmapped")?;
    if !has(&lines, "cmp dword ptr [rax],1") || !has(&lines, "mov r15,[rax+8]") {
        return Err("native ChatPaneView variant/channel changed".into());
    }
    let c = direct(image, &lines);
    let get = *c.first().ok_or("native Store getter missing")?;
    let get_lines = body(image, get).ok_or("native Store getter unmapped")?;
    if !has(&get_lines, "mov rcx,[rcx+10h]") || !has(&get_lines, "lock inc qword ptr [rax]") {
        return Err("native Store getter ownership changed".into());
    }
    let drop = *c.last().ok_or("native Store drop missing")?;
    let drop_head = x86::disasm(
        image.read(drop, 16).ok_or("native Store drop unmapped")?,
        drop,
        4,
    );
    if !has(&drop_head, "mov rax,[rcx]") || !has(&drop_head, "lock dec qword ptr [rax]") {
        return Err("native Store strong drop changed".into());
    }
    let mut read_candidates = Vec::new();
    let mut fresh_candidates = Vec::new();
    for &function in &c {
        let Some(bytes) = image.read(function, 0x24) else {
            continue;
        };
        let head = x86::disasm(bytes, function, 6);
        if ["mov rax,[rdx]", "add rdx,10h"]
            .iter()
            .all(|s| has(&head, s))
            && head.iter().any(|l| l.text.starts_with("mov rdx,[rax+"))
            && head.iter().any(|l| l.text.starts_with("jmp "))
        {
            read_candidates.push(function)
        }
        if [
            "mov rax,[rdx]",
            "mov rdx,[rdx+10h]",
            "mov r9,[rdx]",
            "mov rdx,rax",
        ]
        .iter()
        .all(|s| has(&head, s))
            && head.iter().any(|l| l.text.starts_with("jmp "))
        {
            fresh_candidates.push(function)
        }
    }
    read_candidates.sort_unstable();
    read_candidates.dedup();
    fresh_candidates.sort_unstable();
    fresh_candidates.dedup();
    let [read] = read_candidates.as_slice() else {
        return Err("native Store read lease is ambiguous".into());
    };
    let [fresh] = fresh_candidates.as_slice() else {
        return Err("native fresh-message getter is ambiguous".into());
    };
    let read_at = lines
        .iter()
        .position(|l| l.text.starts_with("call ") && l.target == Some(*read))
        .ok_or("native Store read call missing")?;
    let location = lines[..read_at]
        .iter()
        .rev()
        .take(6)
        .find(|l| l.text.starts_with("lea r8,["))
        .and_then(|l| l.target)
        .ok_or("native Store read location missing")?;
    let mut read_drops = Vec::new();
    for &f in &c {
        let Some(l) = body(image, f) else { continue };
        if has(&l, "mov rcx,[rcx]")
            && has(&l, "lock xadd [rcx],rax")
            && l.iter().any(|l| l.text.starts_with("jmp "))
        {
            read_drops.push(f)
        }
    }
    read_drops.sort_unstable();
    read_drops.dedup();
    let [read_drop] = read_drops.as_slice() else {
        return Err("native Store read drop is ambiguous".into());
    };
    let fresh_at = lines
        .iter()
        .position(|l| l.text.starts_with("call ") && l.target == Some(*fresh))
        .ok_or("native fresh-message call missing")?;
    let after = &lines[fresh_at + 1..lines.len().min(fresh_at + 20)];
    if !after
        .iter()
        .any(|l| l.text.starts_with("cmp dword ptr [rbp") && l.text.ends_with(",2"))
    {
        return Err("native Message Option niche changed".into());
    }
    let message_size = after
        .iter()
        .find_map(|l| {
            l.text
                .strip_prefix("mov ecx,")
                .and_then(|s| usize::from_str_radix(s.trim_end_matches('h'), 16).ok())
        })
        .ok_or("native Message size missing")?;
    if !(0x100..=0x1000).contains(&message_size) || !has(after, "rep movsb [rdi],[rsi]") {
        return Err("native Message owned return changed".into());
    }
    let message_drop = after
        .iter()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("native Message destructor missing")?;
    let dh = x86::disasm(
        image
            .read(message_drop, 0x30)
            .ok_or("native Message destructor unmapped")?,
        message_drop,
        15,
    );
    if !has(&dh, "lock dec qword ptr [rax]")
        || !dh.iter().any(|l| l.text.starts_with("mov rax,[rcx+"))
    {
        return Err("native Message destructor ownership changed".into());
    }
    Ok(Store {
        get,
        drop,
        read: *read,
        read_drop: *read_drop,
        location,
        fresh: *fresh,
        message_drop,
        message_size,
    })
}
struct Path {
    upgrade: usize,
    strong_drop: usize,
    update: usize,
    downgrade: usize,
    weak_drop: usize,
    type_id: [u64; 2],
    dispatcher: usize,
    mode: u8,
    window_shift: usize,
}
fn direct(image: &Image<'_>, lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .filter(|&f| image.is_code(f))
        .collect()
}
fn has(lines: &[Line], s: &str) -> bool {
    lines.iter().any(|l| l.text == s)
}
fn add_immediate(text: &str, register: &str) -> Option<usize> {
    usize::from_str_radix(
        text.strip_prefix(&format!("add {register},"))?
            .trim_end_matches('h'),
        16,
    )
    .ok()
}
fn path(image: &Image<'_>, callback: usize) -> Result<Path, String> {
    let cb = body(image, callback).ok_or("builtin callback unavailable")?;
    let helpers = direct(image, &cb);
    let [helper] = helpers.as_slice() else {
        return Err("builtin callback is not one update adapter".into());
    };
    let h = body(image, *helper).ok_or("builtin update helper unavailable")?;
    let hc = direct(image, &h);
    if hc.len() != 5
        || ![
            "mov rcx,[r15]",
            "mov [rax],r14",
            "mov [rax+8],rdi",
            "mov [rbp-10h],rsi",
        ]
        .iter()
        .all(|s| has(&h, s))
    {
        return Err("native ChatPaneView update ownership changed".into());
    }
    let mut closures = Vec::new();
    for table in h
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
    {
        if image.read_usize(table + 8) == Some(24)
            && image.read_usize(table + 16) == Some(8)
            && image.read_usize(table) == Some(0)
            && let Some(f) = image
                .read_usize(table + 32)
                .filter(|&f| image.is_function(f))
        {
            closures.push(f)
        }
    }
    let [closure] = closures.as_slice() else {
        return Err("native ChatPaneView update closure is ambiguous".into());
    };
    let c = body(image, *closure).ok_or("native ChatPaneView closure unavailable")?;
    let cc = direct(image, &c);
    if cc.len() != 4
        || ![
            "mov rax,[r8+18h]",
            "mov [r12-8],r14",
            "mov r8,[r13]",
            "mov [rsp+20h],r15",
            "mov r9,rbx",
        ]
        .iter()
        .all(|s| has(&c, s))
    {
        return Err("native ChatPaneView leased Context shape changed".into());
    }
    let type_address = c
        .iter()
        .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
        .and_then(|l| l.target)
        .ok_or("ChatPaneView TypeId missing")?;
    let type_bytes = image
        .read(type_address, 16)
        .ok_or("ChatPaneView TypeId unmapped")?;
    let type_id = [
        u64::from_le_bytes(type_bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(type_bytes[8..].try_into().unwrap()),
    ];
    let mode = c
        .iter()
        .find_map(|l| {
            if l.text == "xor edx,edx" {
                Some(0)
            } else {
                l.text
                    .strip_prefix("mov dl,")
                    .and_then(|s| u8::from_str_radix(s.trim_end_matches('h'), 16).ok())
            }
        })
        .ok_or("builtin action mode unavailable")?;
    let shim = body(image, cc[1]).ok_or("native modifier adapter unavailable")?;
    if !has(&shim, "shr eax,10h") || !has(&shim, "and eax,1") || !has(&shim, "mov r9d,eax") {
        return Err("native action modifier adapter changed".into());
    }
    let window_shift = shim
        .windows(3)
        .find_map(|w| {
            (w[0].text.starts_with("mov eax,[r9+")
                && w[1].text == "shr eax,10h"
                && w[2].text == "and eax,1")
                .then(|| displacement(&w[0].text, "r9").and_then(|at| at.checked_add(2)))
                .flatten()
        })
        .filter(|&at| at < 0x10000)
        .ok_or("native Window raw Shift field changed")?;
    let sc = direct(image, &shim);
    let [forward] = sc.as_slice() else {
        return Err("native modifier adapter is ambiguous".into());
    };
    let f = body(image, *forward).ok_or("native action tuple adapter unavailable")?;
    if !has(&f, "mov [rax],rcx") || !has(&f, "movups [rax+8],xmm0") {
        return Err("native action triple changed".into());
    }
    let fc = direct(image, &f);
    let [dispatcher] = fc.as_slice() else {
        return Err("native common action dispatcher is ambiguous".into());
    };
    Ok(Path {
        upgrade: hc[0],
        strong_drop: hc[3],
        update: hc[2],
        downgrade: cc[0],
        weak_drop: cc[2],
        type_id,
        dispatcher: *dispatcher,
        mode,
        window_shift,
    })
}

fn ordinary_reply(
    image: &ReferenceScan<'_, '_>,
    target: usize,
    window_shift: usize,
) -> Result<OrdinaryReply, String> {
    let mut candidates = Vec::new();
    for reference in image.code_refs(target..target + 1) {
        if !reference.line.text.starts_with("call ")
            || reference.line.len != 5
            || image.read(reference.line.addr, 1) != Some(&[0xe8][..])
        {
            continue;
        }
        let Some(lines) = body(image, reference.function) else {
            continue;
        };
        let lines = lines
            .iter()
            .filter(|line| line.text != "nop")
            .collect::<Vec<_>>();
        // This adapter converts the already-leased (View, Window, Context) tuple to the six-argument
        // explicit reply call. Preserve its incoming mention/toggle booleans and native return path.
        let expected = [
            "sub rsp,38h",
            "mov rax,[rcx]",
            "movups xmm0,[rcx+8]",
            "movups [rsp+20h],xmm0",
            "mov rcx,rax",
        ];
        if lines.len() == 8
            && lines[..5]
                .iter()
                .zip(expected)
                .all(|(line, text)| line.text == text)
            && lines[5].addr == reference.line.addr
            && lines[5].target == Some(target)
            && lines[6].text == "add rsp,38h"
            && lines[7].text == "ret"
        {
            candidates.push(reference.line.addr);
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    match candidates.as_slice() {
        [call] => Ok(OrdinaryReply {
            call: *call,
            target,
            window_shift,
        }),
        _ => Err("native ordinary reply callsite is unavailable or ambiguous".into()),
    }
}

#[derive(Debug)]
pub struct SourcePolicy {
    pub channel_type: usize,
    pub private_types: u32,
    pub send: u64,
    pub manage: u64,
    pub ephemeral: u64,
}
fn policy_body(image: &Image<'_>, address: usize) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(address)?;
    (end - start <= 0x10000).then(|| {
        x86::disasm(
            image.read(start, end - start).unwrap_or(&[]),
            start,
            usize::MAX,
        )
    })
}
fn immediate(text: &str) -> Option<usize> {
    if let Some(hex) = text.strip_suffix('h') {
        usize::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}
fn field(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    immediate(text.strip_prefix(prefix)?.strip_suffix(suffix)?)
}

/// Canonical name-to-index metadata, independently consumed by the native parser.
/// Keep this common proof independent of optional permissions used by other surfaces.
const MANAGE_MESSAGES_MASK: u64 = 1 << 13;

fn named_permission_table(image: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    let mut tables = Vec::new();
    for name in image.find_bytes(b"SEND_MESSAGES") {
        for slot in image.pointers_to(name) {
            if image.read_usize(slot + 8) != Some(13) || image.read(slot + 16, 1) != Some(&[11][..])
            {
                continue;
            }
            let Some(table) = slot.checked_sub(11 * 24) else {
                continue;
            };
            let manage = table + 13 * 24;
            let Some(label) = image.read_usize(manage) else {
                continue;
            };
            if image.read_usize(manage + 8) == Some(15)
                && image.read(label, 15) == Some(b"MANAGE_MESSAGES")
                && image.read(manage + 16, 1) == Some(&[13][..])
                && image.code_refs(table..table + 1).into_iter().any(|r| {
                    r.line.text.starts_with("lea r15,[")
                        && policy_body(image, r.function).is_some_and(|lines| {
                            [
                                "add rcx,18h",
                                "add r12,18h",
                                "add r15,r12",
                                "mov r8b,[r15+10h]",
                            ]
                            .iter()
                            .all(|s| lines.iter().any(|l| l.text == *s))
                        })
                })
            {
                tables.push(table);
            }
        }
    }
    tables.sort_unstable();
    tables.dedup();
    match tables.as_slice() {
        [table] => Ok(*table),
        _ => Err("named native Send/Manage permission indices unavailable".into()),
    }
}

/// Optional raw permission masks. These deliberately add no requirements to SourcePolicy.
#[derive(Clone, Copy, Debug)]
pub struct ThreadPermissions {
    pub create_public: u64,
    pub create_private: u64,
}
impl ThreadPermissions {
    pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<Self, String> {
        let table = named_permission_table(image)?;
        let mask = |name: &[u8]| -> Result<u64, String> {
            // Permissions are a u64. Derive each index from its exact record in the SAME table;
            // an out-of-range, misplaced, duplicate or renamed entry is unavailable.
            let matches = (0..u64::BITS as usize)
                .filter_map(|position| {
                    let record = table.checked_add(position.checked_mul(24)?)?;
                    let label = image.read_usize(record)?;
                    if image.read_usize(record + 8) != Some(name.len())
                        || image.read(label, name.len()) != Some(name)
                    {
                        return None;
                    }
                    Some((position, image.read(record + 16, 1)?[0]))
                })
                .collect::<Vec<_>>();
            let [(position, index)] = matches.as_slice() else {
                return Err("named native thread permission unavailable or ambiguous".into());
            };
            if *index as usize != *position || u32::from(*index) >= u64::BITS {
                return Err("named native thread permission index changed".into());
            }
            1u64.checked_shl(u32::from(*index))
                .ok_or_else(|| "named native thread permission mask unavailable".into())
        };
        let create_public = mask(b"CREATE_PUBLIC_THREADS")?;
        let create_private = mask(b"CREATE_PRIVATE_THREADS")?;
        if create_public == create_private {
            return Err("named native thread permissions overlap".into());
        }
        Ok(Self {
            create_public,
            create_private,
        })
    }
}
impl SourcePolicy {
    pub fn locate(image: &Image<'_>, p: &Policy) -> Result<Self, String> {
        Self::locate_scanned(&ReferenceScan::legacy(image), p)
    }
    pub fn locate_scanned(image: &ReferenceScan<'_, '_>, p: &Policy) -> Result<Self, String> {
        let permission =
            policy_body(image, p.permissions).ok_or("native permission source body unavailable")?;
        let policy = policy_body(image, p.flags).ok_or("native message policy body unavailable")?;
        // Cross-check the menu-derived authentication layout against the permission getter itself.
        if !permission
            .iter()
            .any(|l| field(&l.text, "cmp dword ptr [rcx+", "],2") == Some(p.auth_tag))
            || !permission
                .iter()
                .any(|l| field(&l.text, "mov r12,[rcx+", "]") == Some(p.self_id))
        {
            return Err("native authentication source witnesses disagree".into());
        }
        let mut channel_types = Vec::new();
        for w in permission.windows(8) {
            let Some(offset) = field(&w[0].text, "movzx ecx,word ptr [rax+", "]") else {
                continue;
            };
            if w[1].text == "cmp ecx,12h"
                && w[2].text.starts_with("ja ")
                && w[4].text == "mov edx,4000Ah"
                && w[5].text == "bt edx,ecx"
                && w[6].text.starts_with("jb ")
                && w[7].text == format!("cmp dword ptr [rax],{}", p.guild_tag)
            {
                channel_types.push(offset);
            }
        }
        channel_types.sort_unstable();
        channel_types.dedup();
        let [channel_type] = channel_types.as_slice() else {
            return Err("native private/guild channel classification changed".into());
        };
        // These are canonical ChannelType DM(1), GROUP_DM(3), DM_SDK(18), not enum-layout tags.
        let private_types = (1 << 1) | (1 << 3) | (1 << 18);
        named_permission_table(image)?;
        // Trace the SAME getter's raw RAX result into the independent Send and Manage tests.
        let send = policy
            .iter()
            .filter(|l| l.text.starts_with("call "))
            .filter_map(|l| l.target)
            .filter_map(|target| policy_body(image, target))
            .any(|lines| {
                lines.windows(3).any(|w| {
                    w[0].text.starts_with("call ")
                        && w[0].target == Some(p.permissions)
                        && w[1].text == "shr eax,0Bh"
                        && w[2].text == "and eax,1"
                })
            });
        let manage = policy.windows(2).enumerate().any(|(at, w)| {
            if !w[0].text.starts_with("call ")
                || w[0].target != Some(p.permissions)
                || w[1].text != "mov rbx,rax"
            {
                return false;
            }
            policy[at + 2..]
                .iter()
                .filter_map(|l| l.text.strip_prefix("mov [rsp+")?.strip_suffix("],rbx"))
                .any(|slot| {
                    policy[at + 2..]
                        .iter()
                        .any(|l| l.text == format!("bt dword ptr [rsp+{slot}],0Dh"))
                })
        });
        // Source EPHEMERAL (64) is also tested by the independently located native message policy.
        if !send || !manage || !policy.iter().any(|l| l.text == "test al,40h") {
            return Err("native source permission/ephemeral bit witnesses changed".into());
        }
        Ok(Self {
            channel_type: *channel_type,
            private_types,
            send: 1 << 11,
            manage: MANAGE_MESSAGES_MASK,
            ephemeral: 1 << 6,
        })
    }
}

