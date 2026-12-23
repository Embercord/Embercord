//! Immutable-image creation ownership proof. No process reads, hooks or RVA fallbacks.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub sidebar: usize,
    /// Parent-channel scalar in the same current Workspace sidebar record.
    pub parent_channel: usize,
    /// Matching parent-channel scalar in the typed CreateThread owner.
    pub owner_parent_channel: usize,
    pub title: usize,
    pub body: usize,
    pub creation_type: [u64; 2],
    pub title_type: [u64; 2],
    pub clone: usize,
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b.checked_sub(a)? <= limit).then_some(())?;
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn has(c: &[Line], t: &str) -> bool {
    c.iter().any(|l| l.text == t)
}
fn calls(c: &[Line]) -> Vec<usize> {
    c.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn refs(s: &ReferenceScan<'_, '_>, at: usize) -> BTreeSet<usize> {
    s.code_refs(at..at + 1)
        .into_iter()
        .map(|r| r.function)
        .collect()
}
fn named(s: &ReferenceScan<'_, '_>, name: &[u8]) -> BTreeSet<usize> {
    s.find_bytes(name)
        .into_iter()
        .flat_map(|a| s.code_refs(a..a + name.len()))
        .map(|r| r.function)
        .collect()
}
fn num(t: &str, p: &str, z: &str) -> Option<usize> {
    let t = t.strip_prefix(p)?.strip_suffix(z)?;
    if let Some(h) = t.strip_suffix('h') {
        usize::from_str_radix(h, 16).ok()
    } else {
        t.parse().ok()
    }
}
fn id(s: &ReferenceScan<'_, '_>, at: usize) -> Option<[u64; 2]> {
    Some([s.read_usize(at)? as u64, s.read_usize(at + 8)? as u64])
}
fn one<T: Ord>(v: impl IntoIterator<Item = T>, what: &str) -> Result<T, String> {
    let mut v = v.into_iter().collect::<BTreeSet<_>>();
    if v.len() != 1 {
        return Err(format!("Creation {what}: {} proven paths", v.len()));
    }
    Ok(v.pop_first().unwrap())
}
#[derive(Clone, Copy)]
struct Reader {
    at: usize,
    kind: [u64; 2],
    map: usize,
    method: usize,
    map_offset: usize,
}
fn reader(s: &ReferenceScan<'_, '_>, at: usize) -> Option<Reader> {
    let c = body(s, at, 256)?;
    if !has(&c, "mov edx,[rcx]") || !has(&c, "mov r8d,[rcx+4]") || !has(&c, "mov rax,rsi") {
        return None;
    }
    Some(Reader {
        at,
        kind: id(
            s,
            c.iter()
                .find(|l| l.text.starts_with("pcmpeqb xmm0,["))?
                .target?,
        )?,
        map: *calls(&c).first()?,
        method: c.iter().find_map(|l| num(&l.text, "mov rax,[rdx+", "]"))?,
        map_offset: c.iter().find_map(|l| num(&l.text, "lea rax,[rdx+", "]"))?,
    })
}
fn allocation_type(s: &ReferenceScan<'_, '_>, at: usize) -> Option<[u64; 2]> {
    let c = body(s, at, 512)?;
    if !has(&c, "mov [rsi],ebx")
        || !has(&c, "mov [rsi+4],r14d")
        || !has(&c, "mov [rsi+8],rax")
        || !has(&c, "movups [rsi+10h],xmm0")
    {
        return None;
    }
    c.iter()
        .find(|l| l.text.starts_with("movups xmm0,["))
        .and_then(|l| id(s, l.target?))
}
fn owning_clone(s: &ReferenceScan<'_, '_>, at: usize) -> bool {
    body(s, at, 1024).is_some_and(|c| {
        [
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov rbx,[rdx+8]",
            "mov eax,[rdi+4]",
            "mov edx,[rdi]",
            "cmp [rcx+rax+8],edx",
            "lock xadd [rcx],rax",
            "lock inc qword ptr [rbx+8]",
            "movlps [rsi],xmm0",
            "movups [rsi+10h],xmm0",
            "mov [rsi+8],rbx",
        ]
        .iter()
        .all(|t| has(&c, t))
    })
}
/// Dynamic service registration and dispatch must agree on the complete native identity.
fn service_target(s: &ReferenceScan<'_, '_>, dispatch: usize) -> Option<usize> {
    let d = body(s, dispatch, 512)?;
    if !has(&d, "push 58h") || !has(&d, "mov rax,[rbp+8]") || !has(&d, "call r9") {
        return None;
    }
    let getter = *calls(&d).first()?;
    let g = body(s, getter, 128)?;
    let mut choices = BTreeSet::new();
    for r in calls(&g) {
        let Some(c) = body(s, r, 256) else { continue };
        let Some(key) = c
            .iter()
            .find(|l| l.text.starts_with("movdqu xmm0,["))
            .and_then(|l| l.target)
            .and_then(|a| id(s, a))
        else {
            continue;
        };
        let Some(actual) = c
            .iter()
            .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
            .and_then(|l| l.target)
            .and_then(|a| id(s, a))
        else {
            continue;
        };
        if key != actual || !has(&c, "movups [rsi+10h],xmm1") || !has(&c, "movdqu [rsi],xmm0") {
            continue;
        }
        let bytes = key
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect::<Vec<_>>();
        for constant in s.find_bytes(&bytes) {
            for registration in refs(s, constant) {
                let Some(reg) = body(s, registration, 256) else {
                    continue;
                };
                if !has(&reg, "mov [r9+10h],rsi") || !has(&reg, "mov rsi,r8") {
                    continue;
                }
                for wrapper in refs(s, registration) {
                    if !body(s, wrapper, 256).is_some_and(|w| calls(&w).contains(&registration)) {
                        continue;
                    }
                    for install in refs(s, wrapper) {
                        let Some(c) = body(s, install, 4096) else {
                            continue;
                        };
                        for (i, l) in c.iter().enumerate().filter(|(_, l)| {
                            l.target == Some(wrapper) && l.text.starts_with("call ")
                        }) {
                            let _ = l;
                            let prefix = &c[i.saturating_sub(24)..i];
                            if !["mov [rdi],rax", "mov [rdi+8],rax", "mov [rdi+18h],rax"]
                                .iter()
                                .all(|t| has(prefix, t))
                            {
                                continue;
                            }
                            for w in prefix.windows(2) {
                                if w[0].text.starts_with("lea rax,[")
                                    && w[1].text == "mov [rdi+10h],rax"
                                {
                                    if let Some(t) = w[0].target {
                                        choices.insert(t);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (choices.len() == 1).then(|| *choices.first().unwrap())
}
/// Follow one incoming scalar into both the published sidebar and the actual creation object's
/// renderer channel lookup. These are dataflow witnesses inside already identified functions.
fn parent_scalar(
    s: &ReferenceScan<'_, '_>,
    opener: &[Line],
    factory: &[Line],
    renderer: &[Line],
) -> Option<(usize, usize)> {
    let saved = one(
        opener
            .iter()
            .take(20)
            .filter_map(|l| num(&l.text, "mov [rbp+", "],rdx")),
        "parent incoming argument",
    )
    .ok()?;
    let capture = one(
        opener.windows(2).filter_map(|w| {
            (w[0].text == format!("lea rax,[rbp+{saved:X}h]"))
                .then(|| num(&w[1].text, "mov [rsi+", "],rax"))
                .flatten()
        }),
        "parent factory capture",
    )
    .ok()?;
    let terminal = one(
        opener.windows(2).filter_map(|w| {
            (w[0].text == format!("mov rcx,[rbp+{saved:X}h]"))
                .then(|| num(&w[1].text, "mov [r8+", "],rcx"))
                .flatten()
        }),
        "parent sidebar scalar",
    )
    .ok()?;
    // The existing service/publication proof witnesses the complete 0x58-byte record.
    if terminal.checked_add(8)? != 0x58 || !has(factory, "mov r15,r8") {
        return None;
    }
    let copied = one(
        factory.windows(4).filter_map(|w| {
            (w[2].text == "mov rsi,r15" && w[3].text == "rep movsb [rdi],[rsi]")
                .then(|| {
                    let base = num(&w[0].text, "lea rdi,[rbp+", "]")?;
                    let size = num(&w[1].text, "mov ecx,", "")?;
                    (capture.checked_add(8)? <= size).then_some(base)
                })
                .flatten()
        }),
        "parent copied capture",
    )
    .ok()?;
    let pointer = copied.checked_add(capture)?;
    let start = factory
        .iter()
        .position(|l| l.text == format!("mov r15,[rbp+{pointer:X}h]"))?;
    let loaded = start.checked_add(1)?
        + factory[start + 1..]
            .iter()
            .position(|l| l.text == "mov r13,[r15]")?;
    if factory[start + 1..loaded]
        .iter()
        .any(|l| l.text.starts_with("mov r15,") || l.text.starts_with("lea r15,"))
    {
        return None;
    }
    let stored = loaded.checked_add(1)?
        + factory[loaded + 1..]
            .iter()
            .position(|l| l.text == "mov [r9-10h],r13")?;
    if factory[loaded + 1..stored]
        .iter()
        .any(|l| l.text.starts_with("mov r13,") || l.text.starts_with("lea r13,"))
    {
        return None;
    }
    let store_base = factory[..stored].iter().rev().find_map(|l| {
        (l.text.starts_with("lea r9,") || l.text.starts_with("mov r9,"))
            .then(|| num(&l.text, "lea r9,[rbp+", "]"))
    })??;
    let object_base = one(
        factory.windows(4).filter_map(|w| {
            (w[1].text == "mov ecx,740h"
                && w[2].text == "mov rdi,r9"
                && w[3].text == "rep movsb [rdi],[rsi]")
                .then(|| num(&w[0].text, "lea rsi,[rbp+", "]"))
                .flatten()
        }),
        "parent actual object publication",
    )
    .ok()?;
    let object_parent = store_base.checked_sub(0x10)?.checked_sub(object_base)?;
    if object_parent.checked_add(8)? > 0x740 {
        return None;
    }
    // Independent actual renderer: this object's scalar is passed unchanged to a channel-store
    // lookup that preserves the key in its result. Do not infer a permission ABI from this.
    let channel_read = renderer.windows(5).any(|w| {
        w[0].text == format!("mov r8,[r15+{object_parent:X}h]")
            && w.iter()
                .filter(|l| l.text.starts_with("call "))
                .filter_map(|l| l.target)
                .any(|at| {
                    body(s, at, 128).is_some_and(|c| {
                        has(&c, "mov [rsp+20h],r8")
                            && has(&c, "lea rdx,[rsp+20h]")
                            && has(&c, "movups xmm0,[rax]")
                            && has(&c, "mov [rdi+10h],rsi")
                            && c.iter()
                                .any(|l| num(&l.text, "lea rcx,[rdx+", "]").is_some())
                            && calls(&c).len() == 1
                    })
                })
    });
    channel_read.then_some((terminal, object_parent))
}
fn publication(
    s: &ReferenceScan<'_, '_>,
    method: usize,
    panes: usize,
    drop: usize,
    clone: usize,
    parent: usize,
) -> Option<usize> {
    let m = body(s, method, 512)?;
    if !has(&m, "push 58h") || !has(&m, "mov rsi,[rbp-8]") || !has(&m, "mov rcx,r14") {
        return None;
    }
    let mut found = BTreeSet::new();
    for update in calls(&m) {
        let Some(c) = body(s, update, 1024) else {
            continue;
        };
        if !has(&c, &format!("lea r12,[rcx+{panes:X}h]"))
            || !has(&c, &format!("lea rdi,[rbx+{panes:X}h]"))
            || !has(&c, "mov ecx,120h")
            || !has(&c, "push 58h")
        {
            continue;
        }
        let cc = calls(&c);
        let Some(&panes_clone) = cc.first() else {
            continue;
        };
        let Some(k) = body(s, panes_clone, 2048) else {
            continue;
        };
        if calls(&k).first() != Some(&clone) {
            continue;
        }
        let Some(delta) = k
            .iter()
            .find_map(|l| num(&l.text, "cmp dword ptr [rdi+", "],0"))
        else {
            continue;
        };
        if !has(&k, &format!("lea rdx,[rdi+{delta:X}h]"))
            || !has(&k, &format!("mov [rsi+{delta:X}h],r9d"))
            || !k
                .iter()
                .any(|l| num(&l.text, "mov rax,[rdi+", "]") == delta.checked_add(parent))
            || !k
                .iter()
                .any(|l| num(&l.text, "mov [rsi+", "],rax") == delta.checked_add(parent))
        {
            continue;
        }
        let Some(out) = c.iter().find_map(|l| num(&l.text, "lea rcx,[rbp+", "]")) else {
            continue;
        };
        // Replacement destroys and overwrites the same optional sidebar in the cloned model.
        let Some(slot) = out.checked_add(delta) else {
            continue;
        };
        let optional_drop = c.windows(2).find_map(|w| {
            (w[0].text == format!("lea rcx,[rbp+{slot:X}h]") && w[1].text.starts_with("call "))
                .then_some(w[1].target)
                .flatten()
        });
        let Some(optional_drop) = optional_drop else {
            continue;
        };
        let Some(raw) = s.read(optional_drop, 16) else {
            continue;
        };
        let tiny = x86::disasm(raw, optional_drop, 3);
        if tiny.len() != 3
            || tiny[0].text != "cmp dword ptr [rcx],0"
            || !tiny[1].text.starts_with("jne ")
            || tiny[2].text != "ret"
        {
            continue;
        }
        let Some(glue) = tiny[1].target.and_then(|a| body(s, a, 128)) else {
            continue;
        };
        if calls(&glue).first() != Some(&drop) || !has(&glue, "add rcx,38h") {
            continue;
        }
        if !c
            .windows(3)
            .any(|w| w[0].text == "push 58h" && w[2].text == format!("lea rdi,[rbp+{slot:X}h]"))
        {
            continue;
        }
        // The old complete model destructor must reach that exact optional drop.
        if !cc.iter().any(|&a| {
            body(s, a, 256).is_some_and(|d| {
                has(&d, &format!("add rcx,{delta:X}h"))
                    && d.iter()
                        .any(|l| l.target == Some(optional_drop) && l.text.starts_with("jmp "))
            })
        }) {
            continue;
        }
        found.insert(panes.checked_add(delta)?);
    }
    (found.len() == 1).then(|| *found.first().unwrap())
}
pub fn locate(
    s: &ReferenceScan<'_, '_>,
    panes: usize,
    strong_drop: usize,
    model_type: [u64; 2],
) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 {
        return Err("Creation needs validated Win64 ABI".into());
    }
    let create = named(s, b"discord_desktop_forums::nav::threads::CreateThread")
        .into_iter()
        .filter_map(|a| reader(s, a))
        .collect::<Vec<_>>();
    let title_types = named(s, b"mana_gpui::field_state::FieldState")
        .into_iter()
        .filter_map(|a| reader(s, a))
        .map(|r| r.kind);
    let title_type = one(title_types, "FieldState typed identity")?;
    let workspace_readers = named(s, b"discord_desktop::workspace::Workspace")
        .into_iter()
        .filter_map(|a| reader(s, a))
        .collect::<Vec<_>>();
    let mut found = Vec::new();
    for cr in create {
        // The generic runtime scope uses the current Workspace service's map ABI. Prove
        // this creation typed reader shares that exact map, map offset and type method.
        if !workspace_readers
            .iter()
            .any(|w| w.map == cr.map && w.method == cr.method && w.map_offset == cr.map_offset)
        {
            continue;
        }
        for opener in refs(s, cr.at) {
            let Some(c) = body(s, opener, 4096) else {
                continue;
            };
            if !has(&c, "mov r14,rcx") || !has(&c, "mov rdx,r8") && !has(&c, "mov r8,rbx") {
                continue;
            }
            let mut body_fields = Vec::new();
            for w in c.windows(8) {
                if w[0].target != Some(cr.at) {
                    continue;
                }
                let Some(field) = w.iter().find_map(|l| num(&l.text, "add rax,", "")) else {
                    continue;
                };
                if let Some(clone) = w
                    .iter()
                    .filter(|l| l.text.starts_with("call "))
                    .filter_map(|l| l.target)
                    .find(|&a| owning_clone(s, a))
                {
                    body_fields.push((field, clone));
                }
            }
            let Ok((body_field, clone)) = one(body_fields, "body owning field") else {
                continue;
            };
            for factory in calls(&c) {
                let Some(f) = body(s, factory, 8192) else {
                    continue;
                };
                if !calls(&f)
                    .iter()
                    .any(|&a| allocation_type(s, a) == Some(cr.kind))
                    || !has(&f, "movups [rax+10h],xmm1")
                    || !has(&f, "movups [rax],xmm0")
                {
                    continue;
                }
                // Separate child constructors positively allocate the two distinct types.
                if ![title_type, model_type].iter().all(|kind| {
                    calls(&f).iter().any(|&child| {
                        body(s, child, 4096).is_some_and(|b| {
                            calls(&b)
                                .iter()
                                .any(|&a| allocation_type(s, a) == Some(*kind))
                        })
                    })
                }) {
                    continue;
                }
                for adapter in c
                    .iter()
                    .filter(|l| l.text.starts_with("lea rax,["))
                    .filter_map(|l| l.target)
                {
                    let Some(a) = body(s, adapter, 512) else {
                        continue;
                    };
                    if !a.iter().any(|l| {
                        l.text.starts_with("pcmpeqb xmm0,[")
                            && l.target.and_then(|a| id(s, a)) == Some(cr.kind)
                    }) {
                        continue;
                    }
                    for table in a
                        .iter()
                        .filter(|l| l.text.starts_with("lea rcx,["))
                        .filter_map(|l| l.target)
                    {
                        let Some(callback) = s.read_usize(table + 32) else {
                            continue;
                        };
                        let Some(cb) = body(s, callback, 512) else {
                            continue;
                        };
                        for renderer in calls(&cb) {
                            let Some(r) = body(s, renderer, 32768) else {
                                continue;
                            };
                            if !r.iter().any(|l| {
                                l.target.is_some_and(|at| {
                                    s.read(at, 28) == Some(b"FORM_THREAD_NAME_PLACEHOLDER")
                                })
                            }) {
                                continue;
                            }
                            let rte_reads = calls(&r)
                                .into_iter()
                                .filter_map(|a| reader(s, a))
                                .filter(|q| {
                                    q.kind == model_type
                                        && q.map == cr.map
                                        && q.method == cr.method
                                        && q.map_offset == cr.map_offset
                                })
                                .collect::<Vec<_>>();
                            if !rte_reads.iter().any(|rr| {
                                r.windows(5).any(|w| {
                                    w[0].text == format!("lea rcx,[r15+{body_field:X}h]")
                                        && w.iter().any(|l| l.target == Some(rr.at))
                                })
                            }) {
                                continue;
                            }
                            for w in r.windows(10) {
                                let Some(title) = num(&w[0].text, "lea r12,[r15+", "]") else {
                                    continue;
                                };
                                if !w.iter().any(|l| l.text == "mov rdx,r12") {
                                    continue;
                                }
                                let Some(builder) = w
                                    .iter()
                                    .filter(|l| l.text.starts_with("call "))
                                    .filter_map(|l| l.target)
                                    .find(|&a| {
                                        body(s, a, 512).is_some_and(|b| {
                                            has(&b, "add rcx,270h")
                                                && calls(&b).first() == Some(&clone)
                                        })
                                    })
                                else {
                                    continue;
                                };
                                let _ = builder;
                                let Some((parent, owner_parent_channel)) =
                                    parent_scalar(s, &c, &f, &r)
                                else {
                                    continue;
                                };
                                for dispatch in calls(&c) {
                                    let Some(method) = service_target(s, dispatch) else {
                                        continue;
                                    };
                                    let Some(sidebar) =
                                        publication(s, method, panes, strong_drop, clone, parent)
                                    else {
                                        continue;
                                    };
                                    found.push(Metadata {
                                        sidebar,
                                        parent_channel: sidebar
                                            .checked_add(parent)
                                            .ok_or("Creation parent field overflow")?,
                                        owner_parent_channel,
                                        title,
                                        body: body_field,
                                        creation_type: cr.kind,
                                        title_type,
                                        clone,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // Metadata implements ordering only here to keep the returned representation simple.
    found.sort_by_key(|m| {
        (
            m.sidebar,
            m.parent_channel,
            m.owner_parent_channel,
            m.title,
            m.body,
            m.creation_type,
            m.title_type,
            m.clone,
        )
    });
    found.dedup();
    if found.len() != 1 {
        return Err(format!(
            "Creation complete owner/publication path: {} proven paths",
            found.len()
        ));
    }
    Ok(found[0])
}
