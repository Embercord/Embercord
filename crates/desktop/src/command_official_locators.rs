//! Strict current-file no-option command profile. Never calls native functions or installs hooks.
use serde::{Deserialize, Serialize};
use crate::{
    command_locators::{self, EnumerationLayout},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{pattern::Pattern, x86};
use std::collections::BTreeSet;

#[path = "command_official_locators/current.rs"]
mod current;
#[path = "command_official_locators/current_editor.rs"]
mod current_editor;
pub(crate) use current_editor::Eligibility;
pub(super) const COMPACT_PREFIXES: [&str; 5] = [
    current_editor::SUBMIT_PREFIX,
    current::BUILDER_PREFIX,
    current::NAME_PREFIX,
    current::ID_PREFIX,
    current::COLLECT_PREFIX,
];
type Lines = Vec<x86::Line>;
/// Signed Phoenix builds with the same compact command UI. Every body length, offset,
/// layout and call join is shared; only the exact function fingerprints differ.
#[derive(Clone, Copy)]
pub(crate) enum Build {
    V101989,
    V102170,
}
impl Build {
    pub(crate) const ALL: [Self; 2] = [Self::V101989, Self::V102170];
}
/// Exact function body digests, indexed by [`Build`].
pub(crate) type Digest = [&'static str; 2];
fn pinned(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    start: usize,
    len: usize,
    digest: Digest,
) -> Option<()> {
    crate::native_layout_read::pinned(s, start, len, digest[build as usize])
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metadata {
    pub enumeration_layout: EnumerationLayout,
    pub builtin_table: usize,
    pub builtin_table_end: usize,
    pub collect: usize,
    pub append: usize,
    pub descriptor_builder: command_locators::DescriptorBuilder,
    pub builtin_name_query: command_locators::BuiltinNameQuery,
    pub builtin_id_lookup: command_locators::BuiltinIdLookup,
    pub composer: Composer,
    pub executor: usize,
    pub preparser: usize,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Composer {
    pub entry: usize,
    pub entity_read: usize,
    pub entity_offset: usize,
    pub text_pointer_offset: usize,
    pub text_length_offset: usize,
    pub selection_mode_offset: usize,
    pub selection_count_offset: usize,
    pub selection_confirm_offset: usize,
    pub pending_edits: usize,
    pub pending_notify: usize,
    pub pending_notify_getter: Option<usize>,
    pub eligibility: Option<Eligibility>,
    pub context_notify: usize,
    pub clear: usize,
    pub clone_string: usize,
    pub service_getter: usize,
    pub service_submit: usize,
    pub action_type: [u64; 2],
    pub action_witness: usize,
}

/// The service table stores an adapter thunk. Composer/Draft source discovery needs its typed
/// clear body, whereas command cleanup must keep calling the original service-table function.
pub(crate) fn composer_clear_target(
    s: &ReferenceScan<'_, '_>,
    composer: &Composer,
) -> Result<usize, String> {
    if composer.eligibility.is_some() {
        return current_editor::clear_target(s, composer);
    }
    let target = tail(s, composer.clear).ok_or("current Composer clear service thunk changed")?;
    let code = body(s, target).ok_or("current Composer typed clear body unavailable")?;
    prove_clear(s, &code, composer.entity_read)?;
    Ok(target)
}
fn one<T>(mut v: Vec<T>, label: &str) -> Result<T, String> {
    if v.len() != 1 {
        return Err(format!(
            "official commands {label}: expected one, found {}",
            v.len()
        ));
    }
    Ok(v.remove(0))
}
fn unique(v: impl IntoIterator<Item = usize>, label: &str) -> Result<usize, String> {
    one(
        v.into_iter().collect::<BTreeSet<_>>().into_iter().collect(),
        label,
    )
}
fn body(s: &ReferenceScan<'_, '_>, f: usize) -> Option<Lines> {
    let (a, b) = s.function_bounds(f)?;
    (a == f && b - a <= 0x10000).then(|| x86::disasm(s.read(a, b - a).unwrap(), a, usize::MAX))
}
fn leaf(s: &ReferenceScan<'_, '_>, f: usize, n: usize) -> Option<Lines> {
    let mut b = x86::disasm(s.read(f, n)?, f, usize::MAX);
    let end = b
        .iter()
        .position(|l| l.text == "ret" || l.text.starts_with("jmp "))?;
    b.truncate(end + 1);
    Some(b)
}
fn calls(b: &[x86::Line]) -> Vec<usize> {
    b.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn has(b: &[x86::Line], x: &str) -> bool {
    b.iter().any(|l| l.text == x)
}
fn need(b: &[x86::Line], xs: &[&str], what: &str) -> Result<(), String> {
    if xs.iter().all(|x| has(b, x)) {
        Ok(())
    } else {
        Err(format!("official commands {what} changed"))
    }
}
fn scan_fn(
    s: &ReferenceScan<'_, '_>,
    p: &'static str,
    req: &[&str],
    label: &str,
) -> Result<usize, String> {
    unique(
        s.scan(Pattern::new(p))
            .into_iter()
            .filter_map(|a| s.function_bounds(a).map(|p| p.0))
            .filter(|&f| body(s, f).is_some_and(|b| req.iter().all(|x| has(&b, x)))),
        label,
    )
}
fn refs(s: &ReferenceScan<'_, '_>, a: usize) -> Vec<usize> {
    s.code_refs(a..a + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
fn ty(s: &ReferenceScan<'_, '_>, a: usize) -> Option<[u64; 2]> {
    Some([s.read_usize(a)? as u64, s.read_usize(a + 8)? as u64])
}
fn table(s: &ReferenceScan<'_, '_>, a: usize, size: usize) -> bool {
    s.read_usize(a + 8) == Some(size) && s.read_usize(a + 16) == Some(8)
}
fn targets(b: &[x86::Line]) -> impl Iterator<Item = usize> + '_ {
    b.iter().filter_map(|l| l.target)
}
fn tail(s: &ReferenceScan<'_, '_>, f: usize) -> Option<usize> {
    let b = leaf(s, f, 32)?;
    (b.len() == 1 && b[0].text.starts_with("jmp ")).then_some(b[0].target?)
}
fn hook(s: &ReferenceScan<'_, '_>, f: usize, n: usize, p: &'static str) -> Result<(), String> {
    let b = s.read(f, n).ok_or("official hook bytes")?;
    if Pattern::new(p).find_in(b) != [0] || !x86::relocatable(b, f) {
        return Err("official command hook prefix changed".into());
    }
    Ok(())
}
pub(crate) fn locate_scanned(s: &ReferenceScan<'_, '_>) -> Result<Metadata, String> {
    if s.pointer_width != 8 || s.pdata.is_none() {
        return Err("official commands require x64 PE unwind metadata".into());
    }
    if !s
        .scan(Pattern::new("48 83 C7 51 48 89 BD A0 03 00 00"))
        .is_empty()
    {
        return current::locate(s);
    }
    let core = scan_fn(
        s,
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 98 06 00 00",
        &["add rdi,51h", "mov r8d,238h", "lea rcx,[rbp+500h]"],
        "core builder",
    )?;
    let cb = body(s, core).unwrap();
    let outer = unique(
        refs(s, core).into_iter().filter(|&f| {
            body(s, f).is_some_and(|b| {
                has(&b, "mov r8,rdi") && has(&b, "mov rdx,rbx") && has(&b, "mov [rsp+20h],r12d")
            })
        }),
        "Store-aware builder",
    )?;
    let collect = scan_fn(
        s,
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC C8 04 00 00",
        &["mov rax,[rdi+40h]", "mov [rdi],r12", "mov r8d,238h"],
        "nine-word collector",
    )?;
    let c = body(s, collect).unwrap();
    if !calls(&c).contains(&outer) {
        return Err("official collector/core join changed".into());
    }
    let append = unique(
        calls(&c).into_iter().filter(|&f| {
            body(s, f).is_some_and(|b| {
                has(&b, "mov rax,[rdx+40h]") && has(&b, "add rdi,58h") && calls(&b).contains(&outer)
            })
        }),
        "nine-word appender",
    )?;
    let a = body(s, append).unwrap();
    let access = unique(
        calls(&c).into_iter().filter(|f| {
            calls(&a).contains(f)
                && *f != outer
                && body(s, *f).is_some_and(|b| has(&b, "lea rbx,[rcx+3C50h]"))
        }),
        "shared descriptor access",
    )?;
    let enumeration = unique(
        refs(s, collect).into_iter().filter(|&f| {
            body(s, f)
                .is_some_and(|b| has(&b, "lea rdx,[rsp+70h]") && has(&b, "mov [rsp+0B0h],rax"))
        }),
        "nine-word constructor",
    )?;
    let e = body(s, enumeration).unwrap();
    need(
        &e,
        &[
            "mov [rsp+80h],rax",
            "mov [rsp+88h],rax",
            "mov [rsp+90h],rdi",
            "mov [rsp+98h],r14",
            "mov [rsp+0A0h],rdi",
            "mov [rsp+0A8h],rax",
            "mov [rsp+0B0h],rax",
        ],
        "complete initialized nine-word environment",
    )?;
    let stock = unique(
        targets(&e).filter(|&p| {
            s.read_usize(p + 0x18) == Some(3)
                && s.read_usize(p + 0x10)
                    .is_some_and(|v| s.read(v, 3) == Some(b"gif"))
                && s.read_usize(p + 0x28).is_some_and(|n| n > 0)
        }),
        "actual descriptor slice",
    )?;
    let end = stock + 17 * 0x58;
    if !targets(&e).any(|p| p == end) || s.read(stock, 17 * 0x58).is_none() {
        return Err("official stock range changed".into());
    }
    // The ID path independently validates the actual descriptor slice and native Me template.
    let idq = unique(
        refs(s, core).into_iter().filter(|&f| {
            body(s, f).is_some_and(|b| {
                has(&b, "mov ecx,23E7Fh") && has(&b, "cmp al,12h") && calls(&b).contains(&access)
            })
        }),
        "native ID lookup",
    )?;
    let ib = body(s, idq).unwrap();
    let index = unique(
        targets(&ib).filter(|&p| {
            (0..19).all(|i| {
                0x23e7fu32 & (1 << i) == 0
                    || s.read_usize(p + i * 8)
                        .is_some_and(|v| (stock..end).contains(&v) && (v - stock) % 0x58 == 0)
            })
        }),
        "ID descriptor index",
    )?;
    let template = s.read_usize(index + 4 * 8).ok_or("official Me index")?;
    if s.read(template + 0x50, 2) != Some(&[1, 5])
        || s.read_usize(template + 0x18) != Some(2)
        || !s
            .read_usize(template + 0x10)
            .is_some_and(|p| s.read(p, 2) == Some(b"me"))
    {
        return Err("official native Me template changed".into());
    }
    let builtin_query = unique(
        refs(s, core).into_iter().filter(|&f| {
            body(s, f).is_some_and(|b| {
                has(&b, "mov [rbx+258h],rax")
                    && has(&b, "mov [rbx+260h],rax")
                    && targets(&b).any(|p| p == stock)
            })
        }),
        "builtin name-query result",
    )?;
    let nameq = unique(
        refs(s, builtin_query).into_iter().filter(|&f| {
            body(s, f).is_some_and(|b| has(&b, "mov r8d,268h") && has(&b, "sub rsp,7D8h"))
        }),
        "shared name query",
    )?;
    let nq = body(s, nameq).unwrap();
    let drop_command = unique(
        calls(&nq).into_iter().filter(|&f| {
            body(s, f).is_some_and(|b| {
                has(&b, "add rcx,190h") && has(&b, "lea rcx,[rax+1D8h]") && has(&b, "add rcx,220h")
            })
        }),
        "owned command drop",
    )?;
    let drop_string = unique(
        calls(&cb).into_iter().filter(|&f| {
            leaf(s, f, 16).is_some_and(|b| {
                has(&b, "mov edx,1")
                    && has(&b, "mov r8d,1")
                    && b.last().is_some_and(|l| l.text.starts_with("jmp "))
            })
        }),
        "native String drop",
    )?;
    let fmt = cb
        .iter()
        .position(|l| l.text == "add rdi,51h")
        .ok_or("official kind formatter")?;
    let format_template = cb[fmt + 4].target.ok_or("official ID template")?;
    let format_call = &cb[fmt + 7];
    if s.read(format_template, 4) != Some(&[1, b'-', 0xc0, 0])
        || !format_call.text.starts_with("call ")
        || format_call.len != 5
    {
        return Err("official ID formatter changed".into());
    }
    let constructor = format_call.target.ok_or("official ID format constructor")?;
    let row = scan_fn(
        s,
        "4D 8B A9 80 01 00 00 49 8D 91 90 01 00 00",
        &[
            "lea rdx,[r14+1D8h]",
            "lea rdx,[r14+208h]",
            "mov qword ptr [rsi],0Ah",
        ],
        "independent ID/name row",
    )?;
    let _ = row;
    let (composer, preparser, executor) = locate_submit(s, core, nameq)?;
    hook(
        s,
        core,
        19,
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 98 06 00 00",
    )?;
    hook(
        s,
        collect,
        19,
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC C8 04 00 00",
    )?;
    hook(
        s,
        nameq,
        19,
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC D8 07 00 00",
    )?;
    hook(s, idq, 14, "41 57 41 56 56 57 53 48 83 EC 40 4D 89 CE")?;
    Ok(Metadata {
        enumeration_layout: EnumerationLayout::Words9,
        builtin_table: stock,
        builtin_table_end: end,
        collect,
        append,
        descriptor_builder: command_locators::DescriptorBuilder {
            entry: core,
            id_offset: 0x190,
            name_offset: 0x1d8,
            drop_string,
            id_format_call: format_call.addr,
            id_format_constructor: constructor,
            id_format_template: format_template,
        },
        builtin_name_query: command_locators::BuiltinNameQuery {
            entry: nameq,
            trim: *calls(&body(s, builtin_query).unwrap())
                .first()
                .ok_or("official trim missing")?,
            size: 0x268,
            tail_pointer_offset: 0x258,
            tail_length_offset: 0x260,
            drop_command,
            extra_string_offset: 0x238,
        },
        builtin_id_lookup: command_locators::BuiltinIdLookup {
            entry: idq,
            descriptor_table: index,
            access_check: access,
            template_descriptor: template,
        },
        composer,
        executor,
        preparser,
    })
}

fn locate_submit(
    s: &ReferenceScan<'_, '_>,
    _core: usize,
    nameq: usize,
) -> Result<(Composer, usize, usize), String> {
    let entry = scan_fn(
        s,
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC B8 02 00 00",
        &[
            "cmp dword ptr [rcx+7D0h],2",
            "cmp byte ptr [r14+884h],0",
            "lea rdi,[r14+1830h]",
        ],
        "shared submit",
    )?;
    let b = body(s, entry).unwrap();
    let read = unique(
        calls(&b).into_iter().filter(|&f| {
            body(s, f).is_some_and(|c| {
                has(&c, "lea rax,[rdx+28h]")
                    && targets(&c).any(|p| {
                        s.read(p, 54)
                            == Some(b"mana_gpui::components::rich_text::state::RichTextState")
                    })
            })
        }),
        "typed RichText read",
    )?;
    let read_at = b
        .iter()
        .position(|l| l.target == Some(read) && l.text.starts_with("call "))
        .ok_or("official RichText call")?;
    if b.get(read_at + 1)
        .is_none_or(|l| l.text != "mov rdx,[rax+38h]")
        || b.get(read_at + 2)
            .is_none_or(|l| l.text != "mov r8,[rax+40h]")
    {
        return Err("official typed RichText content fields changed".into());
    }
    let selection_empty = unique(
        calls(&b).into_iter().filter(|&f| {
            leaf(s, f, 16).is_some_and(|c| {
                c.len() == 3 && has(&c, "cmp qword ptr [rcx+48h],0") && has(&c, "sete al")
            })
        }),
        "selection count accessor",
    )?;
    if !has(&b, "lea rcx,[r14+7D0h]") || !calls(&b).contains(&selection_empty) {
        return Err("official selection count source changed".into());
    }
    let clone_string = b[read_at + 1..]
        .iter()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("official UTF8 copy")?;
    let pending = unique(
        calls(&b).into_iter().filter(|&f| {
            body(s, f).is_some_and(|c| {
                has(&c, "shl rdx,4") && has(&c, "setne al") && has(&c, "mov rsi,r8")
            })
        }),
        "pending edit operation",
    )?;
    let at = b
        .iter()
        .position(|l| l.target == Some(pending) && l.text.starts_with("call "))
        .unwrap();
    let pending_notify = b[at + 1..]
        .iter()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("official pending notify")?;
    let context_notify = unique(
        b.iter()
            .filter(|l| l.text.starts_with("jmp "))
            .filter_map(|l| l.target)
            .filter(|&f| {
                leaf(s, f, 18).is_some_and(|c| {
                    has(&c, "mov rax,[rcx]")
                        && has(&c, "mov edx,[rcx+8]")
                        && has(&c, "mov r8d,[rcx+0Ch]")
                })
            }),
        "Context notify",
    )?;
    let (action_type, service_getter, service_submit, clear, action_witness) =
        action_and_service(s, entry, read)?;
    // Both typed action routes and the native operation constructor agree on the parser/executor.
    let preparser = unique(
        refs(s, nameq).into_iter().filter(|&f| {
            body(s, f).is_some_and(|c| has(&c, "sub rsp,578h") && has(&c, "mov r8d,258h"))
        }),
        "native preparser",
    )?;
    let p = body(s, preparser).unwrap();
    let executor = unique(
        calls(&p).into_iter().filter(|&f| {
            body(s, f).is_some_and(|c| {
                has(&c, "cmp word ptr [rax],656Dh")
                    && has(&c, "mov qword ptr [rsi],13h")
                    && has(&c, "cmp dword ptr [rax],6B63696Eh")
            })
        }),
        "genuine builtin executor",
    )?;
    let constructor = unique(
        refs(s, preparser).into_iter().filter(|&f| {
            body(s, f).is_some_and(|c| has(&c, "sub rsp,908h") && has(&c, "mov r8,r14"))
        }),
        "source submit constructor",
    )?;
    if !calls(&b).contains(&constructor) {
        return Err("official submit/parser constructor join changed".into());
    }
    // Read only the initialized full native TypeId; no fixed identifier is accepted independently.
    let r = body(s, read).unwrap();
    let rich_ty = targets(&r)
        .find(|&p| {
            s.read(p, 16).is_some()
                && r.iter()
                    .any(|l| l.target == Some(p) && l.text.starts_with("pcmpeqb xmm0,["))
        })
        .ok_or("official RichText type")?;
    let _ = ty(s, rich_ty).ok_or("official complete RichText type")?;
    hook(
        s,
        entry,
        19,
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC B8 02 00 00",
    )?;
    Ok((
        Composer {
            entry,
            entity_read: read,
            entity_offset: 0x1830,
            text_pointer_offset: 0x38,
            text_length_offset: 0x40,
            selection_mode_offset: 0x7d0,
            selection_count_offset: 0x818,
            selection_confirm_offset: 0x884,
            pending_edits: pending,
            pending_notify,
            pending_notify_getter: None,
            eligibility: None,
            context_notify,
            clear,
            clone_string,
            service_getter,
            service_submit,
            action_type,
            action_witness,
        },
        preparser,
        executor,
    ))
}

fn action_and_service(
    s: &ReferenceScan<'_, '_>,
    entry: usize,
    read: usize,
) -> Result<([u64; 2], usize, usize, usize, usize), String> {
    let mut named = Vec::new();
    for name in s.find_bytes(b"chat::ComposerSubmit") {
        for (field, _) in s.rip_refs(name..name + 1) {
            let Some(start) = field.checked_sub(3) else {
                continue;
            };
            let Some(n) = leaf(s, start, 13) else {
                continue;
            };
            if n.len() != 3
                || n[0].target != Some(name)
                || n[1].text != "mov edx,14h"
                || n[2].text != "ret"
            {
                continue;
            }
            for p in s.find_bytes(&start.to_le_bytes()) {
                let Some(t) = p.checked_sub(48) else { continue };
                if s.read_usize(t + 8) != Some(0) || s.read_usize(t + 16) != Some(1) {
                    continue;
                }
                let Some(f) = s.read_usize(t + 24) else {
                    continue;
                };
                let Some(g) = leaf(s, f, 32) else { continue };
                if g.len() != 4
                    || g[0].text != "mov rax,rcx"
                    || !g[1].text.starts_with("movups xmm0,[")
                    || g[2].text != "movups [rcx],xmm0"
                    || g[3].text != "ret"
                {
                    continue;
                }
                if let Some(id) = g
                    .iter()
                    .find(|l| l.text.starts_with("movups xmm0,["))
                    .and_then(|l| l.target)
                    .and_then(|p| ty(s, p))
                {
                    named.push((t, id));
                }
            }
        }
    }
    let (_any, id) = one(named, "named zero-size ComposerSubmit Any")?;
    let bytes = id
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect::<Vec<_>>();
    let mut routes = Vec::new();
    for t in s.find_bytes(&bytes) {
        let Some(v) = t.checked_sub(48) else { continue };
        if !table(s, v, 32) {
            continue;
        }
        let Some(invoke) = s
            .read_usize(v + 32)
            .filter(|f| s.read_usize(v + 40) == Some(*f))
        else {
            continue;
        };
        let Some(c) = body(s, invoke) else { continue };
        if !has(&c, "test bl,bl")
            || !targets(&c).any(|p| {
                ty(s, p) == Some(id)
                    && c.iter()
                        .any(|l| l.target == Some(p) && l.text.starts_with("pcmpeqb xmm0,["))
            })
        {
            continue;
        }
        let registration = unique(
            refs(s, v).into_iter().filter(|&f| {
                body(s, f).is_some_and(|c| targets(&c).any(|p| p == t) && has(&c, "add rsi,2B8h"))
            }),
            "named action listener registration",
        )?;
        for ct in targets(&c).filter(|&p| table(s, p, 16) && s.read_usize(p) == Some(0)) {
            let Some(f) = s.read_usize(ct + 24) else {
                continue;
            };
            let Some(cl) = leaf(s, f, 32) else { continue };
            if !has(&cl, "mov rcx,rdx") || !has(&cl, "mov rdx,r8") || !has(&cl, "mov r8,r9") {
                continue;
            }
            let Some(handler) = cl.last().and_then(|l| l.target) else {
                continue;
            };
            let Some(h) = body(s, handler) else { continue };
            if !calls(&h).contains(&read) {
                continue;
            }
            for dispatch in h
                .iter()
                .filter(|l| l.text.starts_with("jmp "))
                .filter_map(|l| l.target)
            {
                let Some(d) = body(s, dispatch) else { continue };
                if !has(&d, "mov rax,[r14]") {
                    continue;
                }
                for getter in calls(&d) {
                    let Some(g) = body(s, getter) else { continue };
                    for copy in calls(&g) {
                        let Some(cp) = body(s, copy) else { continue };
                        if !has(&cp, "mov ecx,68h") || !has(&cp, "rep movsb [rdi],[rsi]") {
                            continue;
                        }
                        let Some(key) = cp
                            .iter()
                            .find(|l| l.text.starts_with("movdqu xmm0,["))
                            .and_then(|l| l.target)
                        else {
                            continue;
                        };
                        let Some(id) = ty(s, key) else { continue };
                        if !cp.iter().any(|l| {
                            l.text.starts_with("pcmpeqb xmm0,[")
                                && l.target.and_then(|p| ty(s, p)) == Some(id)
                        }) {
                            continue;
                        }
                        for register in refs(s, key) {
                            let Some(r) = body(s, register) else { continue };
                            if !has(&r, "mov rsi,r8") || !has(&r, "mov rdi,rdx") {
                                continue;
                            }
                            for install in refs(s, register) {
                                let Some(ib) = body(s, install) else { continue };
                                for (at, _) in ib.iter().enumerate().filter(|(_, l)| {
                                    l.text.starts_with("call ") && l.target == Some(register)
                                }) {
                                    if !ib[at.saturating_sub(5)..at]
                                        .iter()
                                        .filter_map(|l| l.target)
                                        .any(|p| {
                                            source_location(
                                                s,
                                                p,
                                                "discord-desktop-chat/src/lib.rs",
                                                298,
                                            )
                                        })
                                    {
                                        continue;
                                    }
                                    let Some(native) = ib[at.saturating_sub(5)..at]
                                        .iter()
                                        .find(|l| l.text.starts_with("lea rdx,["))
                                        .and_then(|l| l.target)
                                    else {
                                        continue;
                                    };
                                    let Some(submit) = s.read_usize(native) else {
                                        continue;
                                    };
                                    let Some(kind) = tail(s, submit) else {
                                        continue;
                                    };
                                    let Some(k) = leaf(s, kind, 32) else { continue };
                                    if !has(&k, "mov dl,1")
                                        || k.last().and_then(|l| l.target) != Some(entry)
                                    {
                                        continue;
                                    }
                                    let Some(clear) = s.read_usize(native + 24) else {
                                        continue;
                                    };
                                    let Some(clear_body) = tail(s, clear).and_then(|f| body(s, f))
                                    else {
                                        continue;
                                    };
                                    if !has(&clear_body, "lea rdx,[rdi+1830h]")
                                        || !calls(&clear_body)
                                            .contains(&context_notify_from_clear(s, &clear_body)?)
                                    {
                                        continue;
                                    }
                                    // Publication owns the exact fn-only68 payload and returns its complete native type.
                                    let valid = calls(&r).into_iter().any(|publication| {
                                        body(s, publication).is_some_and(|pb| {
                                            targets(&pb).any(|p| {
                                                table(s, p, 0x68)
                                                    && s.read_usize(p) == Some(0)
                                                    && s.read_usize(p + 24)
                                                        .and_then(|f| leaf(s, f, 32))
                                                        .is_some_and(|b| {
                                                            targets(&b)
                                                                .any(|p| ty(s, p) == Some(id))
                                                        })
                                            })
                                        })
                                    });
                                    if valid {
                                        prove_clear(s, &clear_body, read)?;
                                        routes.push((getter, submit, clear, t, registration));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let (getter, submit, clear, witness, _) = one(routes, "same registered submit/clear service")?;
    Ok((id, getter, submit, clear, witness))
}
fn context_notify_from_clear(s: &ReferenceScan<'_, '_>, b: &[x86::Line]) -> Result<usize, String> {
    unique(
        calls(b).into_iter().filter(|&f| {
            leaf(s, f, 18).is_some_and(|c| has(&c, "mov rax,[rcx]") && has(&c, "mov edx,[rcx+8]"))
        }),
        "clear final Context notification",
    )
}

fn source_location(s: &ReferenceScan<'_, '_>, p: usize, suffix: &str, line: u32) -> bool {
    let Some(path) = s.read_usize(p) else {
        return false;
    };
    let Some(n) = s.read_usize(p + 8).filter(|n| *n < 512) else {
        return false;
    };
    s.read_u32(p + 16) == Some(line)
        && s.read(path, n)
            .and_then(|b| std::str::from_utf8(b).ok())
            .is_some_and(|p| p.ends_with(suffix))
}
fn prove_clear(s: &ReferenceScan<'_, '_>, clear: &[x86::Line], read: usize) -> Result<(), String> {
    need(
        clear,
        &[
            "mov rbx,[rsi]",
            "lea rdx,[rdi+1830h]",
            "mov byte ptr [r14],0",
            "cmp byte ptr [r14],0",
        ],
        "clear borrowed Context/entity",
    )?;
    let rt = body(s, read)
        .unwrap()
        .iter()
        .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
        .and_then(|l| l.target)
        .and_then(|p| ty(s, p))
        .ok_or("clear RichText type")?;
    let vt = unique(
        targets(clear).filter(|&p| table(s, p, 24) && s.read_usize(p) == Some(0)),
        "clear update capture",
    )?;
    let once = s.read_usize(vt + 24).ok_or("clear FnOnce")?;
    let f = s.read_usize(vt + 32).ok_or("clear FnMut")?;
    if tail(s, once) != Some(f) {
        return Err("clear FnOnce/FnMut pair changed".into());
    }
    let c = body(s, f).ok_or("clear closure bounds")?;
    need(
        &c,
        &[
            "mov byte ptr [rax],0",
            "cmp cl,1",
            "mov [r14-8],rbx",
            "xor r8d,r8d",
            "push 1",
            "mov byte ptr [rax],1",
        ],
        "clear once/temporary Context",
    )?;
    if !c.iter().any(|l| {
        l.text.starts_with("pcmpeqb xmm0,[") && l.target.and_then(|p| ty(s, p)) == Some(rt)
    }) {
        return Err("clear/read RichText identity differs".into());
    }
    let setter = unique(
        calls(&c).into_iter().filter(|&f| {
            body(s, f).is_some_and(|b| {
                has(&b, "mov r8,[rdi+40h]") && has(&b, "mov rdx,[rdi+38h]") && has(&b, "mov rsi,r9")
            })
        }),
        "native empty text setter",
    )?;
    let si = c
        .iter()
        .position(|l| l.target == Some(setter) && l.text.starts_with("call "))
        .unwrap();
    let drop = c[si + 1..]
        .iter()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("clear temporary weak drop")?;
    let d = leaf(s, drop, 40).ok_or("clear weak drop body")?;
    need(
        &d,
        &["mov rcx,[rcx]", "lock dec qword ptr [rcx+8]"],
        "clear paired weak release",
    )?;
    let clone = c[..si]
        .iter()
        .rev()
        .find(|l| l.text.starts_with("call ") && l.target.is_some())
        .and_then(|l| l.target)
        .ok_or("clear temporary weak clone")?;
    let w = leaf(s, clone, 48).ok_or("clear weak clone body")?;
    need(
        &w,
        &["lock inc qword ptr [rax+8]", "mov [rcx+8],rax"],
        "clear weak retain pair",
    )?;
    let notify = context_notify_from_clear(s, clear)?;
    let normal = clear
        .iter()
        .position(|l| l.text == "ret")
        .unwrap_or(clear.len());
    if calls(&clear[..normal]).last() != Some(&notify) {
        return Err("clear final Context notification order changed".into());
    }
    Ok(())
}
