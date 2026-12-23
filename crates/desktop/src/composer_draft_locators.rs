//! Current persisted per-channel Draft ownership. Read-only source closure; no native calls.
use serde::{Deserialize, Serialize};
use crate::{message_actions::official_store::Metadata as Store, reference_scan::ReferenceScan};
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

#[path = "composer_draft_locators/current.rs"]
mod current;

/// Copy only from the strict current command/read and insertion preparations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Seed {
    pub clear: usize,
    pub entity_offset: usize,
    pub update: usize,
    pub model_type: [u64; 2],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metadata {
    pub get: usize,
    pub drop: usize,
    pub bytes: usize,
    pub alignment: usize,
    pub none: usize,
    pub string_pointer: usize,
    pub string_length: usize,
    pub store_owner_get: usize,
    pub store_owner_drop: usize,
    pub store_ref: usize,
    pub hydration: usize,
    pub owned_drop_caller: usize,
    pub field_parser: usize,
}
fn fail(label: &str) -> String {
    format!("current Draft: {label}")
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b > a && b - a <= limit)
        .then(|| x86::disasm(s.read(a, b - a).unwrap(), a, usize::MAX))
}
fn leaf(s: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    if !s.is_code(at) {
        return None;
    }
    let mut b = x86::disasm(s.read(at, limit)?, at, usize::MAX);
    let end = b
        .iter()
        .position(|l| l.text == "ret" || l.text.starts_with("jmp "))?;
    b.truncate(end + 1);
    Some(b)
}
fn calls(b: &[Line]) -> Vec<usize> {
    b.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn has(b: &[Line], t: &str) -> bool {
    b.iter().any(|l| l.text == t)
}
fn matches(l: &Line, t: &str) -> bool {
    match t {
        "$call" => l.text.starts_with("call ") && l.target.is_some(),
        "$je" => l.text.starts_with("je ") && l.target.is_some(),
        _ => l.text == t,
    }
}
fn sequence(b: &[Line], ts: &[&str]) -> Option<usize> {
    b.windows(ts.len())
        .position(|w| w.iter().zip(ts).all(|(l, t)| matches(l, t)))
}
fn need(b: &[Line], ts: &[&str], label: &str) -> Result<usize, String> {
    sequence(b, ts).ok_or_else(|| fail(label))
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    if values.len() == 1 {
        Ok(values.remove(0))
    } else {
        Err(fail(&format!("{label}: {} candidates", values.len())))
    }
}
fn pair(s: &ReferenceScan<'_, '_>, at: usize) -> Option<[u64; 2]> {
    Some([s.read_usize(at)? as u64, s.read_usize(at + 8)? as u64])
}

fn string_drop(s: &ReferenceScan<'_, '_>, at: usize) -> Option<()> {
    let b = body(s, at, 64)?;
    let c = calls(&b);
    if c.len() != 1 || !has(&b, "mov [rbp-10h],rcx") || !has(&b, "mov rcx,[rbp-10h]") {
        return None;
    }
    let release = b.last().filter(|l| l.text.starts_with("jmp "))?.target?;
    let r = leaf(s, release, 16)?;
    if r.len() != 3 || r[0].text != "mov edx,1" || r[1].text != "mov r8d,1" {
        return None;
    }
    let raw = body(s, r[2].target?, 128)?;
    [
        "mov r9,[rcx]",
        "test r9,r9",
        "imul r9,r8",
        "mov rcx,[rcx+8]",
    ]
    .iter()
    .all(|t| has(&raw, t))
    .then_some(())
}
fn whole_drop(s: &ReferenceScan<'_, '_>, at: usize) -> Option<()> {
    let b = body(s, at, 64)?;
    let c = calls(&b);
    let [string] = c.as_slice() else { return None };
    string_drop(s, *string)?;
    if !has(&b, "mov [rbp-10h],rcx") || !has(&b, "mov rcx,[rbp-10h]") || !has(&b, "add rcx,18h") {
        return None;
    }
    let tail = b.last().filter(|l| l.text.starts_with("jmp "))?.target?;
    let t = body(s, tail, 96)?;
    if calls(&t) != [*string]
        || !has(&t, "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh")
        || !has(&t, "add rcx,18h")
        || t.last()?.text != "ret"
    {
        return None;
    }
    let j = t.iter().find(|l| l.text.starts_with("jmp "))?;
    let niche = t
        .iter()
        .position(|l| l.text == "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh")?;
    (j.target == Some(*string)
        && t.get(niche + 1)?.text.starts_with("je ")
        && t[niche + 1].target == Some(t[t.len().checked_sub(3)?].addr))
    .then_some(())
}
fn getter_output(g: &[Line]) -> Result<(), String> {
    // Both native absence paths initialize ONLY the first qword. Bind their actual branch
    // targets, not merely the presence of one matching store elsewhere in this function.
    let stores = g
        .iter()
        .enumerate()
        .filter(|(_, l)| l.text == "mov qword ptr [rsi],0FFFFFFFFFFFFFFFFh")
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    let [failed, absent] = stores.as_slice() else {
        return Err(fail("both exact None output paths"));
    };
    if *failed == 0 || g[*failed - 1].text != "mov rcx,[rbp-38h]" {
        return Err(fail("decode failure None output"));
    }
    let first = need(
        g,
        &["cmp qword ptr [rbp-58h],0FFFFFFFFFFFFFFFFh", "$je"],
        "missing persisted key niche branch",
    )?;
    let second = need(
        g,
        &["cmp qword ptr [rbp-40h],0FFFFFFFFFFFFFFFFh", "$je"],
        "decode failure niche branch",
    )?;
    let third = need(
        g,
        &["test rax,rax", "$je"],
        "decoder construction failure branch",
    )?;
    if g[first + 1].target != Some(g[*absent].addr)
        || g[second + 1].target != Some(g[*failed - 1].addr)
        || g[third + 1].target != Some(g[*failed - 1].addr)
        || g.iter().filter(|l| l.text.starts_with('j')).count() != 5
        || g.iter().filter(|l| l.text == "ret").count() != 1
    {
        return Err(fail("getter normal output control flow"));
    }
    need(
        g,
        &[
            "mov rax,[rbp+10h]",
            "mov [rsi+50h],rax",
            "movups xmm0,[rbp]",
            "movups [rsi+40h],xmm0",
            "movups xmm0,[rbp-40h]",
            "movups xmm1,[rbp-30h]",
            "movups xmm2,[rbp-20h]",
            "movups xmm3,[rbp-10h]",
            "movups [rsi+30h],xmm3",
            "movups [rsi+20h],xmm2",
            "movups [rsi+10h],xmm1",
            "movups [rsi],xmm0",
        ],
        "complete Some88 output move",
    )?;
    Ok(())
}
fn schema(s: &ReferenceScan<'_, '_>, getter: &[Line]) -> Result<usize, String> {
    let i = need(
        getter,
        &[
            "lea rcx,[rbp-40h]",
            "lea rdx,[rbp+20h]",
            "$call",
            "nop",
            "cmp qword ptr [rbp-40h],0FFFFFFFFFFFFFFFFh",
        ],
        "owned persisted value decoder",
    )?;
    let decoder =
        body(s, getter[i + 2].target.unwrap(), 512).ok_or_else(|| fail("decoder body"))?;
    need(
        &decoder,
        &["cmp qword ptr [rsi],0FFFFFFFFFFFFFFFFh"],
        "decoder output niche",
    )?;
    let structured = *calls(&decoder)
        .first()
        .ok_or_else(|| fail("structured decoder"))?;
    let b = body(s, structured, 4096).ok_or_else(|| fail("structured decoder body"))?;
    let parsers = calls(&b)
        .into_iter()
        .filter(|&f| {
            body(s, f, 512).is_some_and(|p| {
                sequence(
                    &p,
                    &[
                        "mov ecx,66617264h",
                        "xor ecx,[rax]",
                        "movzx eax,byte ptr [rax+4]",
                        "xor eax,74h",
                        "or eax,ecx",
                    ],
                )
                .is_some()
                    && has(&p, "xor eax,eax")
                    && has(&p, "mov [rsi+1],al")
            })
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let parser = one(parsers, "literal persisted draft field parser")?;
    // Field tag zero from that parser selects the first owned String decoder branch.
    let table = one(
        b.windows(3)
            .filter_map(|w| {
                (w[0].text == "movsxd rax,[rbx+rax*4]"
                    && w[1].text == "add rax,rbx"
                    && w[2].text == "jmp rax")
                    .then_some(w[0].addr)
            })
            .collect(),
        "field dispatch",
    )?;
    let before = b.iter().position(|l| l.addr == table).unwrap();
    let base = b[..before]
        .iter()
        .rev()
        .find(|l| l.text.starts_with("lea rbx,["))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("field jump table"))?;
    let field = base
        .checked_add_signed(
            s.read_u32(base).ok_or_else(|| fail("draft field branch"))? as i32 as isize,
        )
        .ok_or_else(|| fail("draft field branch range"))?;
    let start = b
        .iter()
        .position(|l| l.addr == field)
        .ok_or_else(|| fail("draft field branch boundary"))?;
    let branch = &b[start..b.len().min(start + 18)];
    need(
        branch,
        &["cmp qword ptr [rbp+1B0h],0FFFFFFFFFFFFFFFFh"],
        "draft String field ownership",
    )?;
    need(
        branch,
        &["mov rcx,r14", "mov rdx,r15", "$call"],
        "draft owned String decoder",
    )?;
    if !b
        .iter()
        .any(|l| l.target.is_some_and(|p| s.read(p, 5) == Some(b"draft")))
    {
        return Err(fail("draft semantic field witness"));
    }
    Ok(parser)
}
fn hydration(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    get: usize,
    seed: Seed,
    context_store: usize,
    store_ref: usize,
) -> Option<()> {
    let b = body(s, at, 2048)?;
    if !calls(&b).contains(&get)
        || !calls(&b).contains(&seed.update)
        || !calls(&b).contains(&context_store)
        || !calls(&b).contains(&store_ref)
        || !has(&b, &format!("lea r15,[rbx+{:X}h]", seed.entity_offset))
        || !has(&b, "mov qword ptr [rbp+70h],1")
        || !has(&b, "and qword ptr [rbp+78h],0")
        || !has(&b, "and qword ptr [rbp+68h],0")
    {
        return None;
    }
    sequence(&b, &["mov r8,r15", "xor r9d,r9d", "$call"])
        .filter(|&i| b[i + 2].target == Some(get))?;
    sequence(
        &b,
        &[
            "push 58h",
            "pop rcx",
            "lea rax,[rbp-48h]",
            "lea rsi,[rbp+10h]",
            "mov rdi,rax",
            "rep movsb [rdi],[rsi]",
        ],
    )?;
    sequence(
        &b,
        &[
            "movups xmm0,[rbp+18h]",
            "movups [rbp+70h],xmm0",
            "mov [rbp+68h],r13",
        ],
    )?;
    // The setter receives this String through the native typed update, on the same editor.
    let table = b
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
        .find(|&p| {
            s.read_usize(p) == Some(0)
                && s.read_usize(p + 8) == Some(24)
                && s.read_usize(p + 16) == Some(8)
        })?;
    let callback = body(s, s.read_usize(table + 32)?, 1024)?;
    callback
        .iter()
        .any(|l| {
            l.text.starts_with("pcmpeqb xmm0,[")
                && l.target.and_then(|p| pair(s, p)) == Some(seed.model_type)
        })
        .then_some(())
}

pub(crate) fn locate(
    s: &ReferenceScan<'_, '_>,
    seed: Seed,
    store: &Store,
) -> Result<Metadata, String> {
    if s.pointer_width != 8
        || x86::Abi::of(s) != x86::Abi::Win64
        || seed.entity_offset == 0
        || seed.model_type == [0; 2]
    {
        return Err(fail("current Win64 seed"));
    }
    if seed.entity_offset == current::EDITOR_OFFSET {
        return current::locate(s, seed, store);
    }
    let clear = body(s, seed.clear, 4096).ok_or_else(|| fail("current clear"))?;
    if !calls(&clear).contains(&seed.update)
        || !has(&clear, &format!("lea rdx,[rdi+{:X}h]", seed.entity_offset))
    {
        return Err(fail("current editor/update join"));
    }
    let owner = body(s, store.owner_get, 128).ok_or_else(|| fail("current Store owner getter"))?;
    need(
        &owner,
        &[
            "mov rcx,[rcx+10h]",
            "$call",
            "mov rcx,rax",
            "$call",
            "mov rax,[rax]",
            "lock inc qword ptr [rax]",
        ],
        "Store tuple Context/Arc owner clone",
    )?;
    let c = calls(&owner);
    let [context_store, store_ref] = c.as_slice() else {
        return Err(fail("Store owner chain"));
    };
    let accessor = leaf(s, *store_ref, 8).ok_or_else(|| fail("Store Arc-ref accessor"))?;
    if accessor.len() != 2 || accessor[0].text != "lea rax,[rcx+20h]" || accessor[1].text != "ret" {
        return Err(fail("Store Arc-ref slot"));
    }
    let arc_drop = leaf(s, store.owner_drop, 16).ok_or_else(|| fail("Store Arc drop"))?;
    if !has(&arc_drop, "mov rax,[rcx]")
        || !has(&arc_drop, "lock dec qword ptr [rax]")
        || !calls(&clear).contains(&store.owner_drop)
    {
        return Err(fail("same Store Arc release"));
    }
    need(
        &clear,
        &[
            "mov rcx,rsi",
            "$call",
            "mov rcx,rax",
            "$call",
            "mov rax,[rax]",
            "lock inc qword ptr [rax]",
        ],
        "clear retained Store Arc",
    )?;
    if !calls(&clear).contains(context_store) || !calls(&clear).contains(store_ref) {
        return Err(fail("same ClientContextStore/Arc-ref source"));
    }
    let presence = one(
        clear
            .windows(4)
            .filter_map(|w| {
                (w[0].text == "mov [rcx],rax"
                    && w[1].text == "mov rdx,rbx"
                    && w[2].text == "xor r8d,r8d"
                    && w[3].text.starts_with("call "))
                .then_some(w[3].target)
                .flatten()
            })
            .collect(),
        "kind-zero draft presence",
    )?;
    let p = body(s, presence, 512).ok_or_else(|| fail("presence body"))?;
    let i = need(
        &p,
        &[
            "mov r9d,r8d",
            "mov r8,rdx",
            "mov rdx,rcx",
            "lea rcx,[rbp-58h]",
            "$call",
            "cmp qword ptr [rbp-58h],0FFFFFFFFFFFFFFFFh",
        ],
        "presence/getter argument and niche join",
    )?;
    let get = p[i + 4].target.unwrap();
    let g = body(s, get, 1024).ok_or_else(|| fail("owned getter body"))?;
    for text in [
        "mov rdi,rdx",
        "mov rsi,rcx",
        "mov [rbp+18h],r8",
        "movzx eax,r9b",
        "mov [rsi+50h],rax",
        "movups [rsi+40h],xmm0",
        "mov qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
        "mov rax,rsi",
    ] {
        if !has(&g, text) {
            return Err(fail("complete owned getter output/None profile"));
        }
    }
    let field_parser = schema(s, &g)?;
    getter_output(&g)?;
    let read_at = need(
        &g,
        &[
            "mov r8,[rbp+28h]",
            "mov r9,[rbp+30h]",
            "lea rcx,[rbp-58h]",
            "mov rdx,rdi",
            "$call",
        ],
        "borrowed Arc-slot forwarding",
    )?;
    let read = body(s, g[read_at + 4].target.unwrap(), 2048)
        .ok_or_else(|| fail("native persisted Store read"))?;
    for text in [
        "mov rax,[rdx]",
        "mov rsi,[rax+0F78h]",
        "lock cmpxchg [rsi+0B0h],cl",
    ] {
        if !has(&read, text) {
            return Err(fail("Arc-slot/native persistence ownership"));
        }
    }
    let refs = s
        .code_refs(get..get + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<BTreeSet<_>>();
    if refs.len() > 32 {
        return Err(fail("getter caller bound"));
    }
    let hydrate = one(
        refs.iter()
            .copied()
            .filter(|&f| hydration(s, f, get, seed, *context_store, *store_ref).is_some())
            .collect(),
        "current typed channel hydration",
    )?;
    let mut drops = Vec::new();
    for caller in refs {
        let Some(b) = body(s, caller, 4096) else {
            continue;
        };
        if !has(&b, "push 58h")
            || !has(&b, "rep movsb [rdi],[rsi]")
            || !calls(&b).contains(&get)
            || !calls(&b).contains(&store.owner_drop)
        {
            continue;
        }
        for w in b.windows(3) {
            if w[0].text == "mov rsi,[rax+10h]"
                && w[1].text == "mov rcx,rax"
                && w[2].text.starts_with("call ")
            {
                if let Some(drop) = w[2].target.filter(|&d| whole_drop(s, d).is_some()) {
                    drops.push((drop, caller));
                }
            }
        }
    }
    drops.sort_unstable();
    drops.dedup();
    let (drop, owned_drop_caller) = one(drops, "native whole Draft destruction")?;
    Ok(Metadata {
        get,
        drop,
        bytes: 0x58,
        alignment: 8,
        none: usize::MAX,
        string_pointer: 8,
        string_length: 16,
        store_owner_get: store.owner_get,
        store_owner_drop: store.owner_drop,
        store_ref: *store_ref,
        hydration: hydrate,
        owned_drop_caller,
        field_parser,
    })
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WorkspaceOwner {
    pub try_context: usize,
    pub get: usize,
}
pub(crate) fn workspace_owner(
    s: &ReferenceScan<'_, '_>,
    draft: &Metadata,
) -> Result<WorkspaceOwner, String> {
    if current::is_owner(s, draft.store_owner_get) {
        return current::workspace_owner(s, draft);
    }
    fn context(s: &ReferenceScan<'_, '_>, at: usize, name: &[u8]) -> Option<(usize, usize)> {
        let c = body(s, at, 128)?;
        if c.len() != 27
            || sequence(
                &c,
                &[
                    "push rsi",
                    "sub rsp,60h",
                    "mov rsi,rcx",
                    "$call",
                    "test rax,rax",
                ],
            ) != Some(0)
            || !c[5].text.starts_with("jne ")
            || c[5].target != Some(c[24].addr)
            || !c[6].text.starts_with("lea rax,[")
            || s.read(c[6].target?, name.len())? != name
            || c[7].text != "lea rcx,[rsp+30h]"
            || c[8].text != "mov [rcx],rax"
            || c[9].text != format!("mov qword ptr [rcx+8],{:X}h", name.len())
            || c[10].text != "mov rax,[rsi+8]"
            || c[20].text != "mov r8,[rsi]"
            || sequence(&c[22..], &["$call", "nop", "add rsp,60h", "pop rsi", "ret"]) != Some(0)
        {
            return None;
        }
        Some((c[3].target?, c[22].target?))
    }
    let pane = body(s, draft.store_owner_get, 128).ok_or_else(|| fail("pane Store getter"))?;
    let pane_calls = calls(&pane);
    let [get, slot] = pane_calls.as_slice() else {
        return Err(fail("pane getter shape"));
    };
    let common = context(s, *get, b"discord_desktop_chat::chat::pane::ChatPaneView")
        .ok_or_else(|| fail("pane Context lookup"))?;
    let lookup = leaf(s, common.0, 16).ok_or_else(|| fail("optional Context lookup"))?;
    if *slot != draft.store_ref
        || lookup.len() != 5
        || sequence(
            &lookup,
            &[
                "mov eax,[rcx+8]",
                "mov edx,[rcx+0Ch]",
                "mov r8,[rcx]",
                "mov ecx,eax",
            ],
        ) != Some(0)
        || !lookup[4].text.starts_with("jmp ")
        || !lookup[4].target.is_some_and(|t| s.is_code(t))
    {
        return Err(fail("Context key/generation/App"));
    }
    let mut owners = Vec::new();
    for at in s.scan(phoenix_hook::pattern::Pattern::new("48 83 EC 28 E8 ?? ?? ?? ?? 48 89 C1 E8 ?? ?? ?? ?? 48 8B 00 F0 48 FF 00 7E 05 48 83 C4 28 C3 0F 0B")){
        let Some(c)=body(s,at,64) else {continue};
        if c.len()!=10 || c[3].target!=Some(*slot) || c[6].target!=Some(c[9].addr){continue;}
        if c[1].target.and_then(|get|context(s,get,b"discord_desktop_workspace::workspace::Workspace"))==Some(common) && workspace_release_witness(s,at,draft.store_owner_drop) {
            owners.push(WorkspaceOwner{try_context:common.0,get:at});
        }
    }
    one(owners, "typed Workspace Store Arc owner")
}
// The native caller reuses the exact local Arc slot for the consumer and the official drop.
fn workspace_release_witness(s: &ReferenceScan<'_, '_>, owner: usize, release: usize) -> bool {
    s.code_refs(owner..owner + 1).into_iter().any(|r| {
        let Some(c) = body(s, r.function, 512) else {
            return false;
        };
        let Some(i) = sequence(
            &c,
            &[
                "mov rcx,rsi",
                "$call",
                "nop",
                "lea rcx,[rbp-10h]",
                "mov [rcx],rax",
                "mov rax,[rbp-8]",
                "mov r13,[rax]",
                "mov rdx,[rax+8]",
                "lea r14,[r13+10h]",
                "mov r8,r14",
                "$call",
                "nop",
                "mov r12,rax",
                "mov r15,rdx",
                "lea rcx,[rbp-10h]",
                "$call",
            ],
        ) else {
            return false;
        };
        c[i + 1].addr == r.line.addr
            && c[i + 1].target == Some(owner)
            && c[i + 15].target == Some(release)
            && has(&c[..i], "mov rsi,r9")
    })
}
