//! MessageRow locator paths used by the desktop runtime.
use serde::{Deserialize, Serialize};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
use phoenix_sigs::desktop;

#[path = "message_event_locators/hosted.rs"]
mod hosted;

#[path = "message_event_legacy_locators.rs"]
mod legacy;
pub(crate) use legacy::{Symbols, locate, menu_callback};
use legacy::{body, calls, context_clone, displacement, drop_context, has};

/// The current renderer consumes MessageRow props and borrows a typed RowCx service. It is a
/// separate eight-word sret ABI from both the legacy renderer and the reactive component helper.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Current {
    pub render: usize,
    pub any_identity: usize,
    pub message_id: usize,
    #[cfg(test)]
    pub message_owner: usize,
    pub owner_message_id: usize,
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub owner_channel_id: usize,
    pub context_offset: usize,
    pub clone_context: ContextCloner,
    pub drop_context: usize,
    pub service_context: ServiceContext,
    pub conversion: RowConversion,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RowConversion {
    pub call: usize,
    pub target: usize,
    pub identity: RowIdentity,
    pub service: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum RowIdentity {
    Aliases {
        id_field: usize,
        owner_field: usize,
    },
    Props {
        pointer: usize,
        id_field: usize,
        owner_field: usize,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) enum ContextCloner {
    Whole(usize),
    Pair(usize),
}

/// Source-owned service receiver and retained Arc payload; neither is a direct Context64.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceContext {
    pub trait_vtable: usize,
    pub method_table: usize,
    pub owner_offset: usize,
    pub payload_offset: usize,
}

pub(crate) mod current {
    use super::*;
    use crate::{
        context_menu_official_locators::Metadata as Menu,
        message_actions::official_locators::Metadata as Reply, reference_scan::ReferenceScan,
    };
    use std::collections::BTreeSet;

    pub(super) fn fail(s: &str) -> String {
        format!("current message row: {s}")
    }
    pub(super) fn code(
        s: &ReferenceScan<'_, '_>,
        f: usize,
        cap: usize,
    ) -> Result<Vec<Line>, String> {
        let (a, b) = s
            .function_bounds(f)
            .ok_or_else(|| fail("function bounds"))?;
        if a != f || b <= a || b - a > cap {
            return Err(fail("function ownership/extent"));
        }
        body(s, f).ok_or_else(|| fail("unmapped body"))
    }
    pub(super) fn direct(s: &ReferenceScan<'_, '_>, b: &[Line]) -> Vec<usize> {
        b.iter()
            .filter(|l| l.text.starts_with("call ") && !l.text.contains("ptr"))
            .filter_map(|l| l.target.filter(|f| s.is_code(*f)))
            .collect()
    }
    pub(super) fn need(b: &[Line], xs: &[&str], why: &str) -> Result<(), String> {
        if xs.iter().all(|x| has(b, x)) {
            Ok(())
        } else {
            Err(fail(why))
        }
    }
    pub(super) fn unique(mut xs: Vec<usize>, why: &str) -> Result<usize, String> {
        xs.sort_unstable();
        xs.dedup();
        match xs.as_slice() {
            [x] => Ok(*x),
            _ => Err(fail(&format!("{why}: {} candidates", xs.len()))),
        }
    }
    fn after(b: &[Line], setup: &str) -> Option<usize> {
        let xs = b
            .windows(2)
            .filter_map(|w| {
                (w[0].text == setup && w[1].text.starts_with("call "))
                    .then_some(w[1].target)
                    .flatten()
            })
            .collect::<Vec<_>>();
        match xs.as_slice() {
            [x] => Some(*x),
            _ => None,
        }
    }
    fn tail(b: &[Line]) -> Option<usize> {
        b.iter()
            .rev()
            .find(|l| l.text.starts_with("jmp "))
            .and_then(|l| l.target)
    }
    fn leaf(s: &ReferenceScan<'_, '_>, f: usize) -> Result<Vec<Line>, String> {
        let b = x86::disasm(s.read(f, 96).ok_or_else(|| fail("leaf bytes"))?, f, 30);
        let n = b
            .iter()
            .position(|l| l.text == "ret")
            .map(|i| i + 1)
            .ok_or_else(|| fail("leaf return"))?;
        Ok(b.into_iter().take(n).collect())
    }
    pub(super) fn cached_render(s: &ReferenceScan<'_, '_>, f: usize) -> Result<Vec<Line>, String> {
        let b = code(s, f, 0x200)?;
        need(
            &b,
            &[
                "push rbp",
                "push r15",
                "push r14",
                "push r13",
                "push r12",
                "push rsi",
                "push rdi",
                "push rbx",
                "sub rsp,0D8h",
                "lea rbp,[rsp+80h]",
                "mov rdi,r9",
                "mov rbx,r8",
                "mov r14,rdx",
                "mov rsi,rcx",
                "movups xmm6,[rbp+0C8h]",
                "mov r12,[rbp+0D8h]",
                "mov rdx,[rbp+0C0h]",
                "mov [rsp+38h],r12",
                "movups [rsp+28h],xmm6",
                "mov [rsp+20h],r15",
                "mov rcx,rsi",
                "mov rdx,r14",
                "mov r8,rbx",
                "mov r9,rdi",
                "mov rax,r13",
                "mov rax,rsi",
            ],
            "eight-word renderer ABI",
        )?;
        if direct(s, &b).len() != 3
            || b.iter()
                .filter(|l| l.text.starts_with("call qword ptr ["))
                .count()
                != 1
        {
            return Err(fail("renderer direct/indirect call ownership"));
        }
        let ordered = |expected: &[&str]| {
            b.windows(expected.len())
                .any(|w| w.iter().zip(expected).all(|(l, e)| l.text == *e))
        };
        if !ordered(&[
            "mov rdi,r9",
            "mov rbx,r8",
            "mov r14,rdx",
            "mov rsi,rcx",
            "movups xmm6,[rbp+0C8h]",
            "mov r12,[rbp+0D8h]",
        ]) || !ordered(&[
            "mov [rsp+38h],r12",
            "movups [rsp+28h],xmm6",
            "mov [rsp+20h],r15",
            "mov rcx,rsi",
            "mov rdx,r14",
            "mov r8,rbx",
            "mov r9,rdi",
            "mov rax,r13",
        ]) || !b.windows(3).any(|w| {
            w[0].text == "mov rcx,r15"
                && w[1].text == "mov rdx,[rbp+0C0h]"
                && w[2].target == Some(direct(s, &b)[1])
        }) {
            return Err(fail("ordered renderer register/stack/RowCx forwarding"));
        }
        // The entire relocated prefix defines its only nonvolatile inputs. R11 is neither an
        // incoming argument nor read before definition, matching the checked-unwind trampoline.
        if b.iter().any(|l| l.text.contains("r11")) {
            return Err(fail("renderer scratch-register contract"));
        }
        Ok(b)
    }
    pub(super) fn row_motion(s: &ReferenceScan<'_, '_>) -> Vec<usize> {
        // Public source Location anchor, never an address fallback. A changed build path refuses.
        let path=b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat/src\\chat\\row_motion.rs";
        let mut found = BTreeSet::new();
        for p in s.find_bytes(path) {
            for loc in s.pointers_to(p) {
                if s.read_usize(loc + 8) != Some(path.len())
                    || s.read_u32(loc + 16).is_none_or(|v| v == 0 || v > 10000)
                {
                    continue;
                }
                for r in s.code_refs(loc..loc + 1) {
                    found.insert(r.function);
                }
            }
        }
        found.into_iter().collect()
    }
    fn cached_renderer(
        s: &ReferenceScan<'_, '_>,
        message_id: usize,
    ) -> Result<(usize, usize), String> {
        let event = message_id
            .checked_sub(0x10)
            .ok_or_else(|| fail("props event field"))?;
        let owner = message_id
            .checked_sub(0x18)
            .ok_or_else(|| fail("props owner field"))?;
        let mut found = Vec::new();
        for motion in row_motion(s) {
            let Ok(b) = code(s, motion, 0x2000) else {
                continue;
            };
            for clone in direct(s, &b) {
                let Ok(c) = code(s, clone, 0x2000) else {
                    continue;
                };
                if !has(&c, &format!("mov [rdx+{message_id:X}h],rax"))
                    || !has(&c, &format!("mov [rdx+{event:X}h],r14"))
                    || !has(&c, &format!("mov [rdx+{:X}h],rax", event + 8))
                    || !has(&c, &format!("mov [rdx+{owner:X}h],r15"))
                {
                    continue;
                }
                for f in direct(s, &c) {
                    if cached_render(s, f).is_ok() {
                        found.push(f);
                    }
                }
            }
        }
        Ok((
            unique(found, "source RowMotion/cached-props renderer")?,
            owner,
        ))
    }
    fn render(s: &ReferenceScan<'_, '_>, f: usize) -> Result<Vec<Line>, String> {
        let b = code(s, f, 0x100)?;
        let expected = [
            "push rsi",
            "sub rsp,70h",
            "mov rsi,rcx",
            "mov rax,[rsp+0A0h]",
            "movups xmm0,[rsp+0A8h]",
            "mov rcx,[rsp+0B8h]",
            "lea r10,[rsp+50h]",
            "and qword ptr [r10],0",
            "mov qword ptr [r10+8],8",
            "and qword ptr [r10+10h],0",
            "mov byte ptr [r10+18h],2",
            "mov [rsp+40h],rcx",
            "movups [rsp+30h],xmm0",
            "mov [rsp+28h],r10",
            "mov [rsp+20h],rax",
            "mov rcx,rsi",
        ];
        if b.len() != expected.len() + 5
            || !b.iter().zip(expected).all(|(l, e)| l.text == e)
            || direct(s, &b).len() != 1
            || b[expected.len()].target.is_none()
            || b[expected.len() + 1..]
                .iter()
                .map(|l| l.text.as_str())
                .collect::<Vec<_>>()
                != ["mov rax,rsi", "add rsp,70h", "pop rsi", "ret"]
        {
            return Err(fail("direct eight-word service renderer forwarding"));
        }
        Ok(b)
    }
    fn direct_renderer(
        s: &ReferenceScan<'_, '_>,
        cached: usize,
        service: usize,
    ) -> Result<usize, String> {
        let mut found = Vec::new();
        for motion in row_motion(s) {
            let Ok(b) = code(s, motion, 0x2000) else {
                continue;
            };
            // Both native branches belong to this same source row-motion function.
            if !has(&b, "cmp byte ptr [r13+30h],0")
                || !direct(s, &b)
                    .iter()
                    .any(|&f| code(s, f, 0x2000).is_ok_and(|c| direct(s, &c).contains(&cached)))
            {
                continue;
            }
            for (i, l) in b.iter().enumerate() {
                let Some(f) = l.target.filter(|_| l.text.starts_with("call ")) else {
                    continue;
                };
                if render(s, f).is_err() {
                    continue;
                }
                let before = &b[i.saturating_sub(26)..i];
                need(
                    before,
                    &[
                        "mov rcx,r14",
                        "lea rdx,[rbp+100h]",
                        "mov [rsp+38h],rax",
                        "mov [rsp+30h],rax",
                        "mov [rsp+28h],rax",
                        "mov [rsp+20h],r14",
                        "mov rcx,r12",
                        "mov rdx,rbx",
                        "lea r8,[r13+10h]",
                    ],
                    "source direct service arguments",
                )?;
                if !direct(s, before).contains(&service) {
                    return Err(fail("same typed service constructor"));
                }
                found.push(f);
            }
        }
        unique(found, "source RowMotion direct row renderer")
    }
    fn row_cx(
        s: &ReferenceScan<'_, '_>,
        renderer: &[Line],
        menu: &Menu,
        reply: &Reply,
    ) -> Result<(usize, ServiceContext), String> {
        let c = direct(s, renderer);
        let service = code(s, c[1], 0x100)?;
        need(
            &service,
            &[
                "mov rdi,rdx",
                "mov rsi,rcx",
                "lea rbx,[rsp+20h]",
                "mov rcx,rbx",
                "mov rcx,[rdi+60h]",
                "inc qword ptr [rcx]",
                "mov [rsi],rcx",
                "mov [rsi+8],rax",
                "mov [rsi+10h],rax",
                "mov [rsi+18h],rax",
                "mov rax,rsi",
            ],
            "borrowed RowCx service owner",
        )?;
        let sc = direct(s, &service);
        if sc.len() != 2 {
            return Err(fail("RowCx clone/allocation pair"));
        }
        let allocation = code(s, sc[1], 0x100)?;
        need(
            &allocation,
            &[
                "push 1",
                "pop rax",
                "mov [rdi-10h],rax",
                "mov [rdi-8],rax",
                "mov ecx,120h",
                "rep movsb [rdi],[rsi]",
                "mov edx,130h",
                "mov ecx,130h",
                "lea rsi,[rbp-58h]",
            ],
            "complete RowCx Arc header/payload allocation",
        )?;
        let context_copy = menu
            .owned_context_clone
            .ok_or_else(|| fail("separate Context64 clone unavailable"))?;
        let clone = code(s, sc[0], 0x400)?;
        let mut fields = Vec::new();
        for w in clone.windows(3) {
            if let Some(field) = displacement(&w[0].text, "lea rdx,[rdi+")
                && w[2].target == Some(context_copy)
                && w[2].text.starts_with("call ")
            {
                fields.push(field)
            }
        }
        let field = unique(fields, "actual RowCx Context64 field")?;
        if !context_clone(s, context_copy) || !drop_context(s, menu.owned_context_drop) {
            return Err(fail("Context64 clone/drop proof"));
        }
        let drop = body(s, menu.owned_context_drop).ok_or_else(|| fail("Context64 drop"))?;
        if calls(&drop).first() != Some(&reply.context.weak_drop) {
            return Err(fail("Reply full-map weak-owner destructor join"));
        }
        // The source-proved full Context64 transfer into this owned RowCx, not RDX-width inference.
        for (off, reg) in [(0, "xmm0"), (0x10, "xmm1"), (0x20, "xmm2"), (0x30, "xmm3")] {
            if !has(&clone, &format!("movups [rsi+{:X}h],{reg}", field + off)) {
                return Err(fail("complete RowCx Context64 transfer"));
            }
        }
        let mut tables = Vec::new();
        for l in &service {
            if let Some(t) = l.target.filter(|_| l.text.starts_with("lea rax,["))
                && s.read_usize(t + 8) == Some(0x120)
                && s.read_usize(t + 16) == Some(8)
            {
                tables.push(t)
            }
        }
        let table = unique(tables, "owned RowCx vtable")?;
        let methods = unique(
            service
                .windows(2)
                .filter_map(|w| {
                    (w[0].text.starts_with("lea rax,[") && w[1].text == "mov [rsi+18h],rax")
                        .then_some(w[0].target)
                        .flatten()
                })
                .collect(),
            "source service method table",
        )?;
        let d = code(
            s,
            s.read_usize(table)
                .ok_or_else(|| fail("RowCx destructor"))?,
            0x200,
        )?;
        if after(&d, &format!("lea rcx,[rax+{field:X}h]")) != Some(menu.owned_context_drop) {
            return Err(fail("owned RowCx context destructor field"));
        }
        if reply.chat_pane_type == [0, 0]
            || reply.context.weak_pointer != 8
            || reply.context.upgrade == 0
            || reply.context.update == 0
        {
            return Err(fail("full typed ChatPane map contract unavailable"));
        }
        // Context64 ownership is source-proved above. Semantic ChatPane eligibility remains
        // the consumer's complete initialized-Some generation/map/type check before any action.
        Ok((
            field,
            ServiceContext {
                trait_vtable: table,
                method_table: methods,
                owner_offset: 8,
                payload_offset: 0x10,
            },
        ))
    }
    pub(super) fn any_output(
        s: &ReferenceScan<'_, '_>,
        f: usize,
        gpui: &desktop::Gpui,
        div: &desktop::DivLayout,
        full_div_drop: usize,
        hosted_motion: Option<usize>,
    ) -> Result<usize, String> {
        let push = gpui
            .div_push_any
            .ok_or_else(|| fail("known GPUI AnyElement child mover"))?;
        let mut identities = Vec::new();
        let mut child_pushes = vec![push];
        for r in s.code_refs(push..push + 1) {
            let head = x86::disasm(s.read(r.function, 16).unwrap_or_default(), r.function, 2);
            if head.len() == 2
                && head[0].text == format!("add rcx,{:X}h", div.children)
                && head[1].text.starts_with("jmp ")
                && head[1].target == Some(push)
            {
                child_pushes.push(r.function);
            }
        }
        // This two-instruction leaf has no independent PE unwind entry. Derive only its
        // exact add-children/jmp relationship from raw rel32 fields, never a containing body.
        for (field, _) in s.rip_refs(push..push + 1) {
            let Some(start) = field.checked_sub(5) else {
                continue;
            };
            let head = x86::disasm(s.read(start, 9).unwrap_or_default(), start, 2);
            if head.len() == 2
                && head[0].len == 4
                && head[0].text == format!("add rcx,{:X}h", div.children)
                && head[1].text.starts_with("jmp ")
                && head[1].target == Some(push)
            {
                child_pushes.push(start);
            }
        }
        child_pushes.sort_unstable();
        child_pushes.dedup();
        for child_push in child_pushes {
            for r in s.code_refs(child_push..child_push + 1) {
                let Ok(b) = code(s, r.function, 0x200) else {
                    continue;
                };
                let c = direct(s, &b);
                if c.len() != 3
                    || c[1] != child_push
                    || !has(&b, "mov rdx,r8")
                    || !has(&b, &format!("mov r8d,{:X}h", div.size))
                {
                    continue;
                }
                if leaf(s, c[0]).is_ok_and(|m| {
                    [
                        "mov rax,rcx",
                        "movups xmm0,[rdx]",
                        "movups xmm1,[rdx+10h]",
                        "movups [rcx+10h],xmm1",
                        "movups [rcx],xmm0",
                    ]
                    .iter()
                    .all(|l| has(&m, l))
                }) {
                    identities.push(c[0]);
                }
            }
        }
        let identity = unique(identities, "known GPUI child AnyElement identity")?;
        need(
            &leaf(s, identity)?,
            &[
                "mov rax,rcx",
                "movups xmm0,[rdx]",
                "movups xmm1,[rdx+10h]",
                "movups [rcx+10h],xmm1",
                "movups [rcx],xmm0",
            ],
            "complete known AnyElement mover",
        )?;
        let div_drop = code(s, full_div_drop, 0x400)?;
        let children = after(&div_drop, &format!("add rcx,{:X}h", div.children))
            .ok_or_else(|| fail("complete Div child ownership"))?;
        let children = code(s, children, 0x200)?;
        need(
            &children,
            &[
                "shl rax,5",
                "add rbx,20h",
                "mov rax,[rdi+rbx]",
                "dec qword ptr [rax]",
                "mov rcx,[rdi+rbx+18h]",
                "mov edx,70h",
                "mov r8d,8",
            ],
            "known AnyElement arena/secondary state",
        )?;
        let arena = *direct(s, &children)
            .first()
            .ok_or_else(|| fail("known AnyElement arena destructor"))?;
        if let Some(motion) = hosted_motion {
            super::hosted::verify_output(s, motion, identity)?;
            return Ok(identity);
        }
        let mut witnesses = Vec::new();
        for r in s.code_refs(f..f + 1) {
            let Ok(b) = code(s, r.function, 0x12000) else {
                continue;
            };
            let Some(at) = b.iter().position(|l| l.addr == r.line.addr) else {
                continue;
            };
            let Some(out) = b[..at].iter().rev().take(6).find_map(|l| {
                l.text
                    .strip_prefix("lea rcx,[rbp+")
                    .and_then(|x| x.strip_suffix(']'))
            }) else {
                continue;
            };
            let child = format!("lea r8,[rbp+{out}]");
            for (i, l) in b.iter().enumerate().skip(at + 1) {
                if !l.text.starts_with("call ") {
                    continue;
                }
                let Some(w) = l.target else { continue };
                if !b[i.saturating_sub(5)..i].iter().any(|l| l.text == child) {
                    continue;
                }
                let Ok(wrapper) = code(s, w, 0x200) else {
                    continue;
                };
                if direct(s, &wrapper) != [identity]
                    || !has(&wrapper, "movups [rsi+40h],xmm0")
                    || !has(&wrapper, "movups [rsi+50h],xmm1")
                {
                    continue;
                }
                // Follow the subsequent native typed-child conversion to its returned Drawable
                // and exact child destructor, independently joining the accepted GPUI arena.
                for conv in direct(s, &b[i + 1..]).into_iter().take(4) {
                    let Ok(cb) = code(s, conv, 0x200) else {
                        continue;
                    };
                    if !has(&cb, "mov ecx,68h") {
                        continue;
                    }
                    let cc = direct(s, &cb);
                    if cc.len() != 1 {
                        continue;
                    }
                    let Ok(convert) = code(s, cc[0], 0x400) else {
                        continue;
                    };
                    for q in convert.windows(2) {
                        let Some(table) =
                            q[0].target.filter(|_| q[0].text.starts_with("lea rax,["))
                        else {
                            continue;
                        };
                        if q[1].text != "mov [rbx+10h],rax" || s.read_usize(table + 16) != Some(8) {
                            continue;
                        }
                        let Ok(drawdrop) = code(s, s.read_usize(table).unwrap_or(0), 0x100) else {
                            continue;
                        };
                        let Some(drop) = direct(s, &drawdrop).first().copied() else {
                            continue;
                        };
                        let Ok(drop) = code(s, drop, 0x100) else {
                            continue;
                        };
                        let Some(typed) = after(&drop, "lea rcx,[rax+330h]") else {
                            continue;
                        };
                        let Ok(typed) = code(s, typed, 0x100) else {
                            continue;
                        };
                        let Some(any) = after(&typed, "lea rcx,[rax+40h]") else {
                            continue;
                        };
                        let Ok(any) = code(s, any, 0x100) else {
                            continue;
                        };
                        let Some(dec) = direct(s, &any).first().copied() else {
                            continue;
                        };
                        let Ok(dec) = leaf(s, dec) else { continue };
                        if !dec
                            .iter()
                            .any(|l| l.text.starts_with("je ") && l.target == Some(arena))
                            || !has(&any, "add rcx,18h")
                        {
                            continue;
                        }
                        let Some(secondary) = tail(&any) else {
                            continue;
                        };
                        let Ok(secondary) = code(s, secondary, 0x100) else {
                            continue;
                        };
                        let Some(free) = tail(&secondary) else {
                            continue;
                        };
                        let free = x86::disasm(s.read(free, 32).unwrap_or_default(), free, 4);
                        if free.len() != 4
                            || !free[3].text.starts_with("jmp ")
                            || free[3].target != direct(s, &children).last().copied()
                        {
                            continue;
                        }
                        need(
                            &free,
                            &["mov rcx,[rcx]", "mov edx,70h", "mov r8d,8"],
                            "same AnyElement secondary allocation",
                        )?;
                        witnesses.push(r.function);
                    }
                }
            }
        }
        unique(witnesses, "actual rendered AnyElement child ownership")?;
        Ok(identity)
    }
    pub(crate) fn locate_scanned(
        s: &ReferenceScan<'_, '_>,
        gpui: &desktop::Gpui,
        div: &desktop::DivLayout,
        menu: &Menu,
        reply: &Reply,
        full_div_drop: usize,
    ) -> Result<Current, String> {
        if x86::Abi::of(s) != x86::Abi::Win64
            || s.pointer_width != 8
            || desktop::layout::ANY_ELEMENT != 32
        {
            return Err(fail("requires current Win64 AnyElement"));
        }
        let row = match desktop::message_row(s) {
            Ok(row) => row,
            Err(error) => {
                return super::hosted::locate(s, gpui, div, menu, reply, full_div_drop)
                    .map_err(|why| format!("{error}; {why}"));
            }
        };
        let (cached, owner) = cached_renderer(s, row.msg_id_offset)?;
        let cached_body = cached_render(s, cached)?;
        let (context_offset, service_context) = row_cx(s, &cached_body, menu, reply)?;
        let f = direct_renderer(s, cached, direct(s, &cached_body)[1])?;
        let b = render(s, f)?;
        let core_start = direct(s, &b)[0];
        let core = code(s, core_start, 0x4000)?;
        need(
            &core,
            &[
                "mov r12,rdx",
                &format!("mov rdi,[r12+{owner:X}h]"),
                &format!("lea rcx,[r12+{:X}h]", row.msg_id_offset),
                "mov [rbp+14B0h],rcx",
                "mov rcx,[rbp+14B0h]",
                "mov rax,[rbp+14B0h]",
            ],
            "direct props and out ownership",
        )?;
        let conversion = unique(
            core.windows(2)
                .filter(|w| {
                    w[0].text == "mov rcx,[rbp+14B0h]"
                        && w[1].len == 5
                        && w[1].text.starts_with("call ")
                        && w[1].target == Some(gpui.div_into_any)
                })
                .map(|w| w[1].addr)
                .collect(),
            "shared row output consumes native Div into AnyElement",
        )?;
        let (start, end) = s
            .function_bounds(core_start)
            .ok_or_else(|| fail("row core bounds"))?;
        let bytes = s
            .read(start, end - start)
            .ok_or_else(|| fail("row core bytes"))?;
        // The live row-body callback is produced by this shared core. The full body fixes the
        // two normalized Message field aliases and the still-borrowed service at its final call.
        if embercord_core::install::sha256(bytes)
            != "cf37abacee9d4e631890a2b735ebc8551101f9275e012d34da5d8d63829a5856"
        {
            return Err(fail("shared row conversion ownership changed"));
        }
        // Source native readers independently initialize these actual retained Message scalars.
        let owner_id = reply
            .facts
            .message_id
            .checked_add(0x10)
            .ok_or_else(|| fail("Message Arc ID overflow"))?;
        let owner_channel = reply
            .facts
            .channel_id
            .checked_add(0x10)
            .ok_or_else(|| fail("Message Arc channel overflow"))?;
        let mut scalar_join = false;
        for h in calls(&body(s, row.func).ok_or_else(|| fail("reactive helper body"))?) {
            let Ok(h) = code(s, h, 0x2000) else { continue };
            if has(&h, &format!("mov r12,[rdx+{owner:X}h]"))
                && has(&h, &format!("mov rdx,[r12+{owner_id:X}h]"))
            {
                scalar_join = true
            }
        }
        let rb = body(s, row.func).ok_or_else(|| fail("reactive helper"))?;
        if !scalar_join
            || !has(&rb, &format!("mov r15,[rdx+{owner:X}h]"))
            || !has(&rb, &format!("mov rdx,[r15+{owner_channel:X}h]"))
        {
            return Err(fail("source Message Arc/full Reply field join"));
        }
        let any_identity = any_output(s, cached, gpui, div, full_div_drop, None)?;
        Ok(Current {
            render: f,
            any_identity,
            message_id: row.msg_id_offset,
            #[cfg(test)]
            message_owner: owner,
            owner_message_id: owner_id,
            #[cfg(all(windows, target_arch = "x86_64"))]
            owner_channel_id: owner_channel,
            context_offset,
            clone_context: ContextCloner::Whole(
                menu.owned_context_clone
                    .ok_or_else(|| fail("separate Context64 clone unavailable"))?,
            ),
            drop_context: menu.owned_context_drop,
            service_context,
            conversion: RowConversion {
                call: conversion,
                target: gpui.div_into_any,
                identity: RowIdentity::Aliases {
                    id_field: 0x15a8,
                    owner_field: 0x1598,
                },
                service: 0x16b0,
            },
        })
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use phoenix_hook::image::{Image, Segment};
        use std::borrow::Cow;
        fn changed<'a>(image: &'a Image<'_>, at: usize) -> Image<'a> {
            Image {
                path: image.path.clone(),
                build_id: None,
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
                segments: image
                    .segments
                    .iter()
                    .map(|seg| Segment {
                        addr: seg.addr,
                        bytes: if seg.contains(at) {
                            let mut bytes = seg.bytes.to_vec();
                            assert_ne!(bytes[at - seg.addr], 0x90);
                            bytes[at - seg.addr] = 0x90;
                            Cow::Owned(bytes)
                        } else {
                            Cow::Borrowed(seg.bytes.as_ref())
                        },
                        executable: seg.executable,
                        writable: seg.writable,
                    })
                    .collect(),
            }
        }
        #[test]
        #[ignore = "immutable current public PE; coordinate shared image memory"]
        fn current_eight_word_row_and_whole_backed_refusals() {
            let path =
                std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("immutable current public PE");
            let bytes = std::fs::read(&path).unwrap();
            let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
            let image = file.image();
            let gpui = desktop::gpui(image).unwrap();
            let div = desktop::gpui_layouts(image, &gpui).unwrap().div;
            let scan = ReferenceScan::new(image);
            let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
            let contribution =
                crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                    .unwrap();
            let reply = crate::message_actions::official_locators::locate_scanned(
                &scan,
                &menu,
                &contribution,
            )
            .unwrap();
            let owner =
                crate::native_div_owner_locators::locate_scanned(&scan, &gpui, &div).unwrap();
            let current =
                locate_scanned(&scan, &gpui, &div, &menu, &reply, owner.div_drop).unwrap();
            assert!(
                super::super::locate(image).is_err(),
                "legacy must refuse the current reactive helper"
            );
            if let RowIdentity::Props {
                pointer,
                id_field,
                owner_field,
            } = current.conversion.identity
            {
                assert_eq!(
                    (pointer, id_field, owner_field),
                    (0x15c0, current.message_id, current.message_owner)
                );
                assert_eq!(current.conversion.service, 0x16d0);
                assert_eq!(current.context_offset, 0x68);
                let ContextCloner::Pair(entity_clone) = current.clone_context else {
                    panic!("expected the native Entity32 cloner");
                };
                let wrapper = code(&scan, current.render, 0x100).unwrap();
                let adapter = code(&scan, direct(&scan, &wrapper)[0], 0x100).unwrap();
                let core = code(&scan, direct(&scan, &adapter)[0], 0x4000).unwrap();
                let instruction = |text| core.iter().find(|line| line.text == text).unwrap().addr;
                let cases = [
                    (
                        "normalized props retention",
                        instruction("mov [rbp+15C0h],rax"),
                    ),
                    ("live borrowed service", instruction("mov r14,[rbp+16D0h]")),
                    ("final Div conversion", current.conversion.call),
                    ("Entity32 None branch", entity_clone + 0x0e),
                    ("RowCx Arc size", current.service_context.trait_vtable + 8),
                    ("native AnyElement identity", current.any_identity),
                ];
                println!("actual source normalized row {current:#x?}");
                drop(scan);
                // Current RowMotion queries require the normal production scan. Mutate
                // one witness at a time and derive all row addresses from the altered image.
                for (label, at) in cases {
                    let altered = changed(image, at);
                    let scan = ReferenceScan::new(&altered);
                    let result = locate_scanned(&scan, &gpui, &div, &menu, &reply, owner.div_drop);
                    assert!(result.is_err(), "{label} mutation accepted");
                    println!("{label}: {}", result.unwrap_err());
                }
                return;
            }

            let renderer = render(&scan, current.render).unwrap();
            let site = |text: &str| renderer.iter().find(|l| l.text == text).unwrap().addr;
            let (cached, _) = cached_renderer(&scan, current.message_id).unwrap();
            let cached_body = cached_render(&scan, cached).unwrap();
            let service = code(&scan, direct(&scan, &cached_body)[1], 0x100).unwrap();
            let clone = code(&scan, direct(&scan, &service)[0], 0x400).unwrap();
            let allocation = code(&scan, direct(&scan, &service)[1], 0x100).unwrap();
            let core = code(&scan, direct(&scan, &renderer)[0], 0x4000).unwrap();
            let context_call = clone
                .iter()
                .find(|l| {
                    l.text.starts_with("call ")
                        && l.target == Some(menu.owned_context_clone.unwrap())
                })
                .unwrap()
                .addr;
            let row = desktop::message_row(image).unwrap();
            let scalar = calls(&body(image, row.func).unwrap())
                .into_iter()
                .filter_map(|f| code(&scan, f, 0x2000).ok())
                .flat_map(|b| b)
                .find(|l| l.text == format!("mov r12,[rdx+{:X}h]", current.message_owner))
                .unwrap()
                .addr;
            let cases = [
                ("actual fifth service", site("mov rax,[rsp+0A0h]")),
                ("opaque stack pair", site("movups xmm0,[rsp+0A8h]")),
                ("complete Context64 clone", context_call),
                ("Message Arc owner/ID join", scalar),
                (
                    "service trait identity",
                    current.service_context.trait_vtable + 8,
                ),
                (
                    "service method identity",
                    service
                        .iter()
                        .find(|l| l.text == "mov [rsi+18h],rax")
                        .unwrap()
                        .addr,
                ),
                (
                    "Arc header/payload allocation",
                    allocation
                        .iter()
                        .find(|l| l.text == "mov edx,130h")
                        .unwrap()
                        .addr,
                ),
                (
                    "direct owned AnyElement output",
                    core.windows(2)
                        .find(|w| {
                            w[0].text == "mov rcx,[rbp+14B0h]"
                                && w[1].target == Some(gpui.div_into_any)
                        })
                        .unwrap()[1]
                        .addr,
                ),
            ];
            println!("actual source Current row {current:#x?}");
            drop(scan);
            for (label, at) in cases {
                let altered = changed(image, at);
                let scan = ReferenceScan::new(&altered);
                let result = locate_scanned(&scan, &gpui, &div, &menu, &reply, owner.div_drop);
                assert!(result.is_err(), "{label} mutation accepted");
                println!("{label}: {}", result.unwrap_err());
            }
        }
    }
}

