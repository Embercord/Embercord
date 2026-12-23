//! Source-only Settings Context -> owned context-node -> clean Store proof. No native calls.
use crate::{message_actions::official_store::Metadata as Cache, reference_scan::ReferenceScan};
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

const HOST: &[u8] = b"discord_desktop_user_settings::nav::settings::user::host::state::HostState";
const USER: &[u8] = b"discord_desktop_user_settings::nav::settings::user::host::view::UserSettings";

#[derive(Clone, Copy, Debug)]
pub struct Metadata {
    pub host_type: [u64; 2],
    pub user_type: [u64; 2],
    pub host_context: usize,
    pub user_context: usize,
    pub lookup: usize,
    pub clone_node: usize,
    pub drop_node: usize,
    pub node_bytes: usize,
    pub node_store: usize,
    pub store_borrow: usize,
    pub section_witness: usize,
    pub host_pair_witness: usize,
    pub user_pair_witness: usize,
}
fn fail(label: &str) -> String {
    format!("Settings Store: {label}")
}
fn has(code: &[Line], text: &str) -> bool {
    code.iter().any(|l| l.text == text)
}
fn body(s: &ReferenceScan<'_, '_>, f: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(f)?;
    (a == f && b > a && b - a <= 0x10000).then_some(())?;
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn calls(code: &[Line]) -> Vec<usize> {
    code.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    if values.len() == 1 {
        Ok(values.remove(0))
    } else {
        Err(fail(&format!("{label}: {} candidates", values.len())))
    }
}
fn functions(s: &ReferenceScan<'_, '_>, name: &[u8]) -> BTreeSet<usize> {
    s.find_bytes(name)
        .into_iter()
        .flat_map(|at| s.code_refs(at..at + name.len()))
        .map(|r| r.function)
        .collect()
}
fn pair(s: &ReferenceScan<'_, '_>, at: usize) -> Option<[u64; 2]> {
    Some([s.read_usize(at)? as u64, s.read_usize(at + 8)? as u64])
}
fn lookup_graph(s: &ReferenceScan<'_, '_>, lookup: usize) -> Result<(), String> {
    let leaf = x86::disasm(
        s.read(lookup, 24).ok_or_else(|| fail("lookup leaf"))?,
        lookup,
        5,
    );
    let resolve = leaf
        .last()
        .and_then(|l| l.target)
        .ok_or_else(|| fail("lookup resolver"))?;
    let b = body(s, resolve).ok_or_else(|| fail("lookup resolver body"))?;
    let c = calls(&b);
    if c.len() != 7
        || c[1] != c[3]
        || ![
            "mov [rsp+28h],ecx",
            "mov [rsp+2Ch],edx",
            "mov rcx,r8",
            "lea rdi,[rsi+0B0h]",
            "lea rcx,[rsi+0D0h]",
            "lea rdi,[rsi+140h]",
            "lea rcx,[rsi+160h]",
            "mov edx,[rax-8]",
            "mov r8d,[rax-4]",
            "add rax,0FFFFFFFFFFFFFFC8h",
            "xor eax,eax",
            "mov edx,r8d",
            "mov r8d,r9d",
        ]
        .iter()
        .all(|text| has(&b, text))
    {
        return Err(fail("generation-keyed context registry/fallback graph"));
    }
    let registry = body(s, c[0]).ok_or_else(|| fail("typed App context registry"))?;
    if ![
        "add rcx,4C0h",
        "mov rsi,[rax]",
        "mov rax,[rax+8]",
        "mov rax,[rax+18h]",
        "cmp eax,0FFFFh",
        "xor esi,esi",
        "mov rax,rsi",
    ]
    .iter()
    .all(|text| has(&registry, text))
    {
        return Err(fail("App context registry native type guard"));
    }
    let key = registry
        .iter()
        .find(|l| l.text.starts_with("movdqu xmm0,["))
        .and_then(|l| l.target)
        .and_then(|at| pair(s, at));
    let expected = registry
        .iter()
        .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
        .and_then(|l| l.target)
        .and_then(|at| pair(s, at));
    if key.is_none() || key != expected {
        return Err(fail("context registry type identity"));
    }
    let select = body(s, c[6]).ok_or_else(|| fail("borrowed context map projection"))?;
    let sc = calls(&select);
    if sc.len() != 2
        || sc[0] != sc[1]
        || ![
            "add rcx,80h",
            "add rsi,110h",
            "mov [rax],edx",
            "mov [rax+4],r8d",
            "test rax,rax",
        ]
        .iter()
        .all(|text| has(&select, text))
    {
        return Err(fail("same generation-bearing context entry"));
    }
    let entry = body(s, sc[0]).ok_or_else(|| fail("borrowed context entry"))?;
    if ![
        "lea rcx,[rax-38h]",
        "test rax,rax",
        "cmovne rax,rcx",
        "xor eax,eax",
    ]
    .iter()
    .all(|text| has(&entry, text))
    {
        return Err(fail("context entry38 borrowed/absent return"));
    }
    Ok(())
}
fn typed_context(
    s: &ReferenceScan<'_, '_>,
    name: &[u8],
) -> Result<([u64; 2], usize, usize), String> {
    let mut ids = BTreeSet::new();
    let mut contexts = Vec::new();
    for f in functions(s, name) {
        let Some(b) = body(s, f) else { continue };
        if b.len() <= 75 && has(&b, "mov edx,[rcx]") && has(&b, "mov r8d,[rcx+4]") {
            for l in &b {
                if l.text.starts_with("pcmpeqb xmm0,[") {
                    if let Some(id) = l.target.and_then(|at| pair(s, at)) {
                        ids.insert(id);
                    }
                }
            }
        }
        let c = calls(&b);
        if b.len() < 35
            && c.len() == 2
            && has(&b, "mov rsi,rcx")
            && has(&b, "test rax,rax")
            && has(&b, "mov r8,[rsi]")
            && b.iter().any(|l| {
                l.text.starts_with("lea rax,[")
                    && l.target
                        .is_some_and(|at| s.read(at, name.len()) == Some(name))
            })
        {
            // Unwind-free optional Context lookup has exact five-instruction transport.
            let Some(bytes) = s.read(c[0], 24) else {
                continue;
            };
            let l = x86::disasm(bytes, c[0], 5);
            if l.len() == 5
                && l[0].text == "mov eax,[rcx+8]"
                && l[1].text == "mov edx,[rcx+0Ch]"
                && l[2].text == "mov r8,[rcx]"
                && l[3].text == "mov ecx,eax"
                && l[4].text.starts_with("jmp ")
            {
                contexts.push((f, c[0]));
            }
        }
    }
    let id = one(ids.into_iter().collect(), "concrete Settings Entity type")?;
    let (getter, lookup) = one(contexts, "source-specific borrowed context")?;
    Ok((id, getter, lookup))
}
fn clone_body(b: &[Line]) -> bool {
    calls(b).is_empty()
        && [
            "cmp dword ptr [rdx],1",
            "mov rax,[rdx+8]",
            "lock inc qword ptr [rax]",
            "mov r9,[rdx+20h]",
            "lock inc qword ptr [r9]",
            "mov rdx,[rdx+28h]",
            "lock inc qword ptr [rdx]",
            "mov [rcx+20h],r9",
            "mov [rcx+28h],rdx",
            "mov [rcx+30h],r10",
            "mov rax,rcx",
            "ret",
        ]
        .iter()
        .all(|t| has(b, t))
}
fn drop_body(b: &[Line], cache: &Cache) -> bool {
    has(b, "lea rcx,[rax+20h]")
        && calls(b).contains(&cache.owner_drop)
        && has(b, "add rcx,28h")
        && b.last().is_some_and(|l| l.text.starts_with("jmp "))
}
fn owner_pairs(
    s: &ReferenceScan<'_, '_>,
    getter: usize,
    cache: &Cache,
) -> Vec<(usize, usize, usize)> {
    let mut found = Vec::new();
    let callers = s
        .code_refs(getter..getter + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<BTreeSet<_>>();
    for f in callers {
        let Some(b) = body(s, f) else { continue };
        for (i, l) in b
            .iter()
            .enumerate()
            .filter(|(_, l)| l.text.starts_with("call ") && l.target == Some(getter))
        {
            let tail = &b[i + 1..b.len().min(i + 9)];
            let Some((j, copy)) = tail.iter().enumerate().find_map(|(j, l)| {
                let target = l.target?;
                (l.text.starts_with("call ") && body(s, target).is_some_and(|b| clone_body(&b)))
                    .then_some((j, target))
            }) else {
                continue;
            };
            // Bind the output buffer used by the clone to the later native drop. Native
            // register aliases are accepted only when immediately established by a LEA.
            let setup = &tail[..j];
            let Some(lea) = setup
                .iter()
                .find(|l| l.text.starts_with("lea ") && l.text.contains("[rbp"))
            else {
                continue;
            };
            let Some((register, storage)) = lea
                .text
                .strip_prefix("lea ")
                .and_then(|v| v.split_once(','))
            else {
                continue;
            };
            if register != "rcx" && !has(setup, &format!("mov rcx,{register}")) {
                continue;
            }
            let drops = b
                .iter()
                .enumerate()
                .filter_map(|(k, l)| {
                    let target = l.target?;
                    (k > i
                        && l.text.starts_with("call ")
                        && k > 0
                        && b[k - 1].text == format!("lea rcx,{storage}")
                        && body(s, target).is_some_and(|d| drop_body(&d, cache)))
                    .then_some(target)
                })
                .collect::<BTreeSet<_>>();
            for drop in drops {
                found.push((copy, drop, l.addr));
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// `section` is the independently located native Settings section; `cache` comes from the
/// existing strict clean-cache discovery. This joins source identity, not a Reply tuple ABI.
pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    section: usize,
    cache: &Cache,
) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64
        || s.pointer_width != 8
        || cache.guard_bytes != 32
        || cache.none_offset != 24
        || cache.none != 0xff
        || cache.try_read == 0
        || cache.read_drop == 0
    {
        return Err(fail("unsupported clean guard/ABI"));
    }
    let (host_type, host_context, lookup) = typed_context(s, HOST)?;
    let (user_type, user_context, user_lookup) = typed_context(s, USER)?;
    if lookup != user_lookup || host_type == user_type {
        return Err(fail("Settings Context identity disagrees"));
    }
    lookup_graph(s, lookup)?;
    let b = body(s, section).ok_or_else(|| fail("section body"))?;
    if ![
        "mov r13,[rbp+678h]",
        "mov r14,[r13]",
        "mov esi,[r13+8]",
        "mov edi,[r13+0Ch]",
    ]
    .iter()
    .all(|t| has(&b, t))
    {
        return Err(fail("actual sixth HostState Context"));
    }
    let mut borrows = Vec::new();
    for (i, l) in b
        .iter()
        .enumerate()
        .filter(|(_, l)| l.target == Some(host_context) && l.text.starts_with("call "))
    {
        if i == 0 || b[i - 1].text != "mov rcx,r13" {
            continue;
        }
        let tail = &b[i + 1..b.len().min(i + 5)];
        if !has(tail, "mov rcx,rax") {
            continue;
        }
        for call in tail.iter().filter(|l| l.text.starts_with("call ")) {
            let Some(at) = call.target else { continue };
            let Some(bytes) = s.read(at, 8) else { continue };
            let leaf = x86::disasm(bytes, at, 2);
            if leaf.len() == 2 && leaf[0].text == "lea rax,[rcx+20h]" && leaf[1].text == "ret" {
                borrows.push((at, l.addr));
            }
        }
    }
    let store_borrow = one(
        borrows
            .iter()
            .map(|v| v.0)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        "Settings borrowed Store identity",
    )?;
    let reply = body(s, cache.owner_get).ok_or_else(|| fail("clean cache owner proof"))?;
    if !calls(&reply).contains(&store_borrow)
        || !has(&reply, "mov rax,[rax]")
        || !has(&reply, "lock inc qword ptr [rax]")
    {
        return Err(fail("same Store Arc as clean cache"));
    }
    let hosts = owner_pairs(s, host_context, cache);
    let users = owner_pairs(s, user_context, cache);
    let common = hosts
        .iter()
        .flat_map(|h| {
            users
                .iter()
                .filter(move |u| h.0 == u.0 && h.1 == u.1)
                .map(move |u| (h.0, h.1, h.2, u.2))
        })
        .collect::<BTreeSet<_>>();
    let identities = common.iter().map(|v| (v.0, v.1)).collect::<BTreeSet<_>>();
    let (clone_node, drop_node) = one(
        identities.into_iter().collect(),
        "paired owned node for both Settings types",
    )?;
    let (_, _, host_pair_witness, user_pair_witness) = *common
        .iter()
        .find(|v| v.0 == clone_node && v.1 == drop_node)
        .unwrap();
    Ok(Metadata {
        host_type,
        user_type,
        host_context,
        user_context,
        lookup,
        clone_node,
        drop_node,
        node_bytes: 0x38,
        node_store: 0x20,
        store_borrow,
        section_witness: borrows[0].1,
        host_pair_witness,
        user_pair_witness,
    })
}
