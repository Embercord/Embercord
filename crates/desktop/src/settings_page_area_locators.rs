//! Source-owned PageArea output boundary; metadata only, no native calls or publication.
#[path = "settings_page_area_locators/hosted.rs"]
mod hosted;
use serde::{Deserialize, Serialize};
use crate::{
    reference_scan::ReferenceScan, settings_entity_locators, settings_title_locators,
    sidebar_official_locators::Sidebar,
};
use phoenix_hook::x86::{self, Line};

const PAGE_AREA: &[u8] =
    b"discord_desktop_user_settings::nav::settings::user::host::frame::PageArea";
const USER_SETTINGS: &[u8] =
    b"discord_desktop_user_settings::nav::settings::user::host::view::UserSettings";
const HOST_STATE: &[u8] =
    b"discord_desktop_user_settings::nav::settings::user::host::state::HostState";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metadata {
    pub call: usize,
    pub render: usize,
    pub caller: usize,
    pub user_type: [u64; 2],
    pub page_area_type: [u64; 2],
    pub host_type: [u64; 2],
    pub host_field: usize,
    pub host_field_witness: usize,
    pub page_offset: usize,
    pub entity_clone: usize,
    pub clone_output_witness: usize,
    pub upgrade: usize,
    pub strong_drop: usize,
    pub policy: usize,
    pub policy_call: usize,
    pub policy_dispatch: usize,
    pub policy_weak_offset: usize,
    pub wrapper: usize,
    pub wrapper_getter: usize,
    pub wrapper_table: usize,
    pub scroller: Scroller,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scroller {
    pub bundle: usize,
    pub entity_field: usize,
    pub bundle_witness: usize,
    pub scroller_type: [u64; 2],
    pub content_type: [u64; 2],
    pub style_new: usize,
    pub size_full: usize,
    pub view_new: usize,
    pub inline: Option<InlineView>,
    pub into_any: usize,
    pub inner_call: usize,
    pub inner_render: usize,
    pub root_wrapper: usize,
    pub reset_offset: usize,
    pub reset_service: usize,
    pub handle_field: usize,
    pub reset_witness: usize,
    pub validation: Vec<(usize, usize)>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InlineView {
    pub name: usize,
    pub thunk: usize,
}
fn fail(label: &str) -> String {
    format!("official PageArea: {label}")
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    if values.len() == 1 {
        Ok(values.remove(0))
    } else {
        Err(fail(&format!("{label}: {} candidates", values.len())))
    }
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, cap: usize) -> Result<Vec<Line>, String> {
    let (a, b) = s
        .function_bounds(at)
        .ok_or_else(|| fail("missing unwind body"))?;
    if a != at || b <= a || b - a > cap || !s.is_code(at) {
        return Err(fail("function extent"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("body bytes"))?,
        a,
        usize::MAX,
    ))
}
fn need(b: &[Line], text: &[&str], label: &str) -> Result<(), String> {
    if text.iter().all(|t| b.iter().any(|l| l.text == *t)) {
        Ok(())
    } else {
        Err(fail(label))
    }
}
fn sequence(b: &[Line], text: &[&str], label: &str) -> Result<usize, String> {
    one(
        b.windows(text.len())
            .filter(|w| w.iter().zip(text).all(|(line, text)| line.text == *text))
            .map(|w| w[0].addr)
            .collect(),
        label,
    )
}
fn clone_abi(
    s: &ReferenceScan<'_, '_>,
    clone: usize,
    entity: &settings_entity_locators::Metadata,
) -> Result<usize, String> {
    let b = body(s, clone, 0x400)?;
    sequence(
        &b,
        &["mov rdi,rdx", "mov rsi,rcx", "mov rbx,[rdx+8]"],
        "Entity clone out/source ABI",
    )?;
    need(
        &b,
        &[
            "movq xmm6,[rdi]",
            "pshufd xmm0,xmm6,55h",
            "movd eax,xmm0",
            "cmp [rbx+28h],rax",
            "shl rax,4",
            "movd edx,xmm6",
            "cmp [rcx+rax+8],edx",
            "lock xadd [rcx],rax",
            "movdqu xmm0,[rdi+10h]",
            "lock inc qword ptr [rbx+8]",
        ],
        "Entity clone generation/slot/weak retain",
    )?;
    sequence(
        &b,
        &["mov eax,1", "lock xadd [rcx],rax"],
        "Entity strong retain increment",
    )?;
    sequence(
        &b,
        &[
            "movq [rsi],xmm6",
            "movaps xmm0,[rbp-30h]",
            "movups [rsi+10h],xmm0",
            "mov [rsi+8],rbx",
            "mov rax,rsi",
        ],
        "Entity complete32-byte clone output",
    )?;
    let d = body(s, entity.strong_drop, 0x80)?;
    need(
        &d,
        &["mov [rbp-10h],rcx", "mov rcx,[rbp-10h]", "add rcx,8"],
        "Entity strong-drop wrapper",
    )?;
    if d.last().and_then(|l| l.target) != Some(entity.weak_drop)
        || !d.last().is_some_and(|l| l.text.starts_with("jmp "))
    {
        return Err(fail("Entity paired map weak release"));
    }
    let slot_drop = d
        .iter()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("Entity slot release"))?;
    let sd = body(s, slot_drop, 0x400)?;
    need(
        &sd,
        &[
            "mov rdi,[rcx+8]",
            "mov ebx,[rsi+4]",
            "cmp [rdi+28h],rbx",
            "mov esi,[rsi]",
            "shl rcx,4",
            "cmp [rax+rcx+8],esi",
            "mov rcx,0FFFFFFFFFFFFFFFFh",
            "lock xadd [rax],rcx",
        ],
        "Entity paired generation/slot decrement",
    )?;
    // The displaced store is a narrow negative-fixture witness, not a runtime endpoint.
    Ok(b.iter()
        .find(|l| l.text == "movups [rsi+10h],xmm0")
        .unwrap()
        .addr)
}
fn after(b: &[Line], text: &str) -> Result<usize, String> {
    one(
        b.windows(2)
            .filter_map(|w| {
                (w[0].text == text && w[1].text.starts_with("call "))
                    .then_some(w[1].target)
                    .flatten()
            })
            .collect(),
        "adjacent native call",
    )
}
fn table_after(s: &ReferenceScan<'_, '_>, b: &[Line], store: &str) -> Result<usize, String> {
    one(
        b.windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rax,[") && w[1].text == store)
                    .then_some(w[0].target)
                    .flatten()
            })
            .filter(|p| s.read(*p, 24).is_some())
            .collect(),
        "owned table store",
    )
}
fn slot(s: &ReferenceScan<'_, '_>, table: usize, offset: usize) -> Result<usize, String> {
    s.read_usize(table + offset)
        .filter(|&p| s.is_code(p))
        .ok_or_else(|| fail("native table method"))
}
fn tail(s: &ReferenceScan<'_, '_>, at: usize) -> Result<usize, String> {
    let l = x86::disasm(s.read(at, 5).ok_or_else(|| fail("tail bytes"))?, at, 1);
    let l = l.first().ok_or_else(|| fail("tail decode"))?;
    if l.text.starts_with("jmp ") && l.len == 5 {
        l.target.ok_or_else(|| fail("tail target"))
    } else {
        Err(fail("native ownership tail"))
    }
}
fn type_id(s: &ReferenceScan<'_, '_>, b: &[Line]) -> Result<[u64; 2], String> {
    let p = one(
        b.iter()
            .filter(|l| l.text.starts_with("pcmpeqb xmm0,["))
            .filter_map(|l| l.target)
            .collect(),
        "typed native comparison",
    )?;
    let id = [
        s.read_usize(p).ok_or_else(|| fail("type low"))? as u64,
        s.read_usize(p + 8).ok_or_else(|| fail("type high"))? as u64,
    ];
    if id == [0, 0] {
        Err(fail("empty type"))
    } else {
        Ok(id)
    }
}
fn owns_name(s: &ReferenceScan<'_, '_>, b: &[Line], name: &[u8]) -> bool {
    b.iter()
        .filter(|l| l.text.starts_with("lea "))
        .filter_map(|l| l.target)
        .any(|p| s.read(p, name.len()) == Some(name))
}

fn offset(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let value = text.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if let Some(hex) = value.strip_suffix('h') {
        usize::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}
fn named_render(
    s: &ReferenceScan<'_, '_>,
    name: &[u8],
) -> Result<(usize, usize, usize, [u64; 2]), String> {
    let mut functions = std::collections::BTreeSet::new();
    for p in s.find_bytes(name) {
        functions.extend(
            s.code_refs(p..p + name.len())
                .into_iter()
                .map(|r| r.function),
        );
    }
    let mut found = Vec::new();
    for renderer in functions {
        let Ok(rb) = body(s, renderer, 0x1000) else {
            continue;
        };
        if !owns_name(s, &rb, name) || !rb.iter().any(|l| l.text == "mov rbx,r8") {
            continue;
        }
        let Ok(id) = type_id(s, &rb) else { continue };
        for table in rb
            .iter()
            .filter(|l| l.text.starts_with("lea "))
            .filter_map(|l| l.target)
        {
            for field in [24, 32] {
                let Ok(callback) = slot(s, table, field) else {
                    continue;
                };
                let Ok(cb) = body(s, callback, 0x400) else {
                    continue;
                };
                if type_id(s, &cb).ok() != Some(id) || !cb.iter().any(|l| l.text == "mov rbx,[rax]")
                {
                    continue;
                }
                let Ok(render) = after(&cb, "mov r8,rbx") else {
                    continue;
                };
                found.push((renderer, callback, render, id));
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    one(found, "typed source renderer")
}
fn extent(b: &[Line]) -> (usize, usize) {
    let end = b.last().unwrap();
    (b[0].addr, end.addr + end.len - b[0].addr)
}
fn scroller(
    s: &ReferenceScan<'_, '_>,
    ub: &[Line],
    entity: &settings_entity_locators::Metadata,
    user_type: [u64; 2],
    sidebar: &Sidebar,
    registration: &[Line],
    clone: usize,
) -> Result<Scroller, String> {
    let inline = sidebar.grow.is_some();
    const SCROLLER: &[u8] =
        b"discord_desktop_user_settings::nav::settings::user::host::page_view::PageScroller";
    const CONTENT: &[u8] =
        b"discord_desktop_user_settings::nav::settings::user::host::page_view::PageContent";
    let (sr, sc, srender, scroller_type) = named_render(s, SCROLLER)?;
    let (cr, cc, content_render, content_type) = named_render(s, CONTENT)?;
    let mut validation = Vec::new();
    let mut keep = |at: usize, cap: usize| -> Result<Vec<Line>, String> {
        let b = body(s, at, cap)?;
        validation.push((at, b.last().unwrap().addr + b.last().unwrap().len - at));
        Ok(b)
    };
    for at in [sr, sc, cr, cc] {
        keep(at, 0x1000)?;
    }
    let sb = keep(srender, 0x1000)?;
    need(
        &sb,
        &[
            "add rbx,30h",
            "mov rax,[rax+20h]",
            "mov r8,rbx",
            "mov r9,rdi",
        ],
        "real Scroller handle/Root wrapper",
    )?;
    if !sb
        .iter()
        .any(|l| l.target == Some(sidebar.publication.getter))
    {
        return Err(fail("Scroller Root getter"));
    }
    let store = format!(
        "mov [rcx+{:04X}h],r11",
        sidebar.publication.table_offset + 0x20
    );
    let root_wrapper = one(
        registration
            .windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea r11,[") && w[1].text == store)
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "Scroller Root+20 publication",
    )?;
    let root = keep(root_wrapper, 0x100)?;
    let native_root = one(
        root.iter()
            .filter(|l| l.text.starts_with("call "))
            .filter_map(|l| l.target)
            .filter(|at| {
                body(s, *at, 0x1000).is_ok_and(|b| owns_name(s, &b, b"user-settings-content"))
            })
            .collect(),
        "native Scroller complete Root tree",
    )?;
    keep(native_root, 0x1000)?;
    if after(&sb, "mov rdx,rbx")? != clone {
        return Err(fail("Scroller strong PageContent at Self zero"));
    }
    let cb = keep(content_render, 0x1000)?;
    need(
        &cb,
        &["mov rdi,rdx", "mov rcx,r14"],
        "PageContent native Self ABI",
    )?;
    if !cb.iter().take(24).any(|l| l.target == Some(entity.upgrade)) {
        return Err(fail("PageContent weak UserSettings at Self zero"));
    }
    let child_callback = one(
        cb.windows(2)
            .filter_map(|w| {
                if !w[0].text.starts_with("lea rax,[") || w[1].text != "mov [rsp+28h],rax" {
                    return None;
                }
                let table = w[0].target?;
                let callback = slot(s, table, 32).ok()?;
                let b = body(s, callback, 0x400).ok()?;
                (type_id(s, &b).ok() == Some(user_type)).then_some(callback)
            })
            .collect(),
        "PageContent typed child callback",
    )?;
    let ib = keep(child_callback, 0x400)?;
    if type_id(s, &ib)? != user_type {
        return Err(fail("PageContent typed UserSettings child"));
    }
    let (inner_call, inner_render) = one(
        ib.windows(4)
            .filter_map(|w| {
                (w[0].text == "lea r9,[rbp-60h]"
                    && w[1].text == "mov rdx,rdi"
                    && w[2].text == "mov r8,rbx"
                    && w[3].text.starts_with("call "))
                .then_some(w[3].target.map(|p| (w[3].addr, p)))
                .flatten()
            })
            .collect(),
        "PageContent native child call",
    )?;
    keep(inner_render, 0x1000)?;
    need(
        &ib,
        &[
            "mov r14,r9",
            "mov rdx,[rsi+8]",
            "mov [r15-8],r14",
            "movups [rax+10h],xmm1",
            "movups [rax],xmm0",
        ],
        "child four-argument Context and32-byte output",
    )?;
    let (bundle, bundle_witness) = one(
        ub.iter()
            .filter_map(|l| {
                offset(
                    &l.text,
                    if inline {
                        "cmp dword ptr [r15+"
                    } else {
                        "cmp dword ptr [r14+"
                    },
                    "],0",
                )
                .map(|n| (n, l.addr))
            })
            .collect(),
        "active B0 page bundle gate",
    )?;
    let entity_field = one(
        ub.iter()
            .filter_map(|l| offset(&l.text, if inline { "add r15," } else { "add r14," }, ""))
            .collect(),
        "retained Scroller child field",
    )?;
    let relative = entity_field
        .checked_sub(bundle)
        .filter(|n| n.is_multiple_of(32) && *n < 0xb0)
        .ok_or_else(|| fail("Scroller bundle extent"))?;
    // These functions are reached by the original None-gated native Scroller branch.
    let gate = ub.iter().position(|l| l.addr == bundle_witness).unwrap();
    if !ub.get(gate + 1).is_some_and(|l| l.text.starts_with("je ")) {
        return Err(fail("None bundle must skip all payload reads"));
    }
    let branch_end = ub[gate + 1]
        .target
        .ok_or_else(|| fail("None bundle branch"))?;
    let branch: Vec<&Line> = ub
        .iter()
        .filter(|l| l.addr > bundle_witness && l.addr < branch_end)
        .collect();
    let calls: Vec<usize> = branch
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect();
    let (style_new, size_full, retained, view_new, into_any) = match calls.as_slice() {
        [a, b, c, d, e] if !inline => (a, b, c, d, e),
        [a, b, c, d, _, e] if inline => (a, b, c, d, e),
        _ => return Err(fail("native Scroller view branch calls")),
    };
    let clone_expected = if inline {
        clone
    } else {
        after(ub, "mov rdx,r14")?
    };
    if *retained != clone_expected || clone_expected != clone {
        return Err(fail("paired Scroller retain"));
    }
    let size = keep(*size_full, 0x100)?;
    need(
        &size,
        &["mov [rdx+1E8h],rax", "mov [rdx+1F0h],rax", "mov r8d,280h"],
        "native full-size style extent",
    )?;
    let init = x86::disasm(
        s.read(*style_new, 0x500)
            .ok_or_else(|| fail("native Style default"))?,
        *style_new,
        usize::MAX,
    );
    let end = init
        .iter()
        .position(|l| l.text == "ret")
        .ok_or_else(|| fail("Style default return"))?;
    if init[0].text != "mov rax,rcx"
        || init[..end]
            .iter()
            .any(|l| l.text.starts_with("call ") || l.text.starts_with("jmp "))
    {
        return Err(fail("Style default ABI"));
    }
    validation.push((*style_new, init[end].addr + init[end].len - style_new));
    let inline_view = if inline {
        Some(hosted::view(
            s,
            ub,
            &size,
            entity,
            clone,
            sr,
            SCROLLER,
            &mut validation,
        )?)
    } else {
        let vb = body(s, *view_new, 0x100)?;
        need(
            &vb,
            &[
                "mov rsi,rcx",
                "mov rax,[rdx]",
                "movups xmm0,[rdx]",
                "movups xmm1,[rdx+10h]",
                "movups [rdx+340h],xmm0",
                "movups [rdx+350h],xmm1",
                "mov [rdx+360h],rax",
                "mov [rsi+368h],rax",
                "mov rax,rsi",
            ],
            "Scroller View owns moved strong32",
        )?;
        if !owns_name(s, &vb, SCROLLER) {
            return Err(fail("Scroller-specific View type"));
        }
        let thunk = table_after(s, &vb, "mov [rsi+368h],rax")?;
        let tb = body(s, thunk, 0x80)?;
        if tb
            .iter()
            .find(|l| l.text.starts_with("call "))
            .and_then(|l| l.target)
            != Some(clone_expected)
            || !tb
                .windows(2)
                .any(|w| w[0].target == Some(sr) && w[1].text == "mov [rsi+20h],rax")
            || !owns_name(s, &tb, SCROLLER)
        {
            return Err(fail("Scroller View typed clone/renderer"));
        }
        let move_view = one(
            vb.iter()
                .filter(|l| l.text.starts_with("call "))
                .filter_map(|l| l.target)
                .collect(),
            "View move initializer",
        )?;
        let mb = body(s, move_view, 0x100)?;
        need(
            &mb,
            &[
                "mov ecx,280h",
                "mov ecx,380h",
                "mov [rbp-10h],r8",
                "rep movsb [rdi],[rsi]",
            ],
            "owned Style280 into View380",
        )?;
        let ab = body(s, *into_any, 0x100)?;
        need(
            &ab,
            &[
                "mov ecx,380h",
                "mov rsi,rdx",
                "rep movsb [rdi],[rsi]",
                "mov rax,rbx",
            ],
            "owned View380 into AnyElement32",
        )?;
        let boxed = one(
            ab.iter()
                .filter(|l| l.text.starts_with("call "))
                .filter_map(|l| l.target)
                .collect(),
            "Scroller View boxing",
        )?;
        let xb = body(s, boxed, 0x400)?;
        need(
            &xb,
            &[
                "mov [rbx],rsi",
                "mov [rbx+8],rdi",
                "mov [rbx+10h],rax",
                "and qword ptr [rbx+18h],0",
            ],
            "boxed Scroller AnyElement32 output",
        )?;
        let vtable = table_after(s, &xb, "mov [rbx+10h],rax")?;
        if s.read_usize(vtable + 8) != Some(0x3f8) || s.read_usize(vtable + 16) != Some(8) {
            return Err(fail("native Scroller element extent"));
        }
        let drop = slot(s, vtable, 0)?;
        let db = body(s, drop, 0x100)?;
        let drop_view = db
            .iter()
            .find(|l| l.text.starts_with("call "))
            .and_then(|l| l.target)
            .ok_or_else(|| fail("Scroller View drop"))?;
        let dv = body(s, drop_view, 0x100)?;
        sequence(
            &dv,
            &[
                "lea rcx,[rax+340h]",
                &format!("call {:016X}h", entity.strong_drop),
            ],
            "View entity paired drop",
        )
        .or_else(|_| {
            if dv.windows(2).any(|w| {
                w[0].text == "lea rcx,[rax+340h]" && w[1].target == Some(entity.strong_drop)
            }) {
                Ok(0)
            } else {
                Err(fail("View entity paired drop"))
            }
        })?;
        // A new native element initializes its own render state even when the Entity/handle is
        // retained. No global entity cache or native model/page byte is reset by this adapter.
        let pool = after(&xb, "mov rcx,rbx")?;
        let pb = body(s, pool, 0x200)?;
        sequence(
            &pb,
            &["xor eax,eax", "mov [r15+380h],al"],
            "fresh Scroller native render state",
        )?;
        let mut debug = Vec::new();
        for w in xb.windows(2) {
            if !w[0].text.starts_with("lea rdx,[") || !w[1].text.starts_with("call ") {
                continue;
            }
            let Some(table) = w[0].target else { continue };
            let Ok(callback) = slot(s, table, 32) else {
                continue;
            };
            let Ok(b) = body(s, callback, 0x400) else {
                continue;
            };
            if sequence(
                &b,
                &["xor eax,eax", "mov [r12+380h],al"],
                "debug fresh Scroller native render state",
            )
            .is_ok()
            {
                debug.push((callback, b));
            }
        }
        let (debug, debug_body) = one(debug, "Scroller debug element factory")?;
        let pool_drop = one(
            pb.windows(3)
                .filter_map(|w| {
                    (w[0].text.starts_with("lea rdx,[")
                        && w[1].text == "mov r8,r15"
                        && w[2].text.starts_with("call "))
                    .then_some(w[0].target)
                    .flatten()
                })
                .collect(),
            "pooled View drop callback",
        )?;
        if !debug_body.iter().any(|l| l.target == Some(pool_drop)) {
            return Err(fail("debug/pooled View paired drop"));
        }
        let drop_item = tail(s, pool_drop)?;
        let drop_item_body = body(s, drop_item, 0x100)?;
        let owned_drop = drop_item_body
            .iter()
            .find(|l| l.text.starts_with("call "))
            .and_then(|l| l.target)
            .ok_or_else(|| fail("pooled View ownership drop"))?;
        let owned_drop_body = body(s, owned_drop, 0x100)?;
        let optional_drop = after(&owned_drop_body, "add rcx,340h")?;
        let optional = x86::disasm(
            s.read(optional_drop, 16)
                .ok_or_else(|| fail("View optional Entity drop"))?,
            optional_drop,
            3,
        );
        if optional.len() != 3
            || optional[0].text != "cmp dword ptr [rcx],0"
            || optional[1].target != Some(entity.strong_drop)
            || optional[2].text != "ret"
        {
            return Err(fail("pooled View exact paired Entity drop"));
        }
        validation.push((pool_drop, 5));
        validation.push((
            drop_item,
            drop_item_body.last().unwrap().addr + drop_item_body.last().unwrap().len - drop_item,
        ));
        validation.push((
            owned_drop,
            owned_drop_body.last().unwrap().addr + owned_drop_body.last().unwrap().len - owned_drop,
        ));
        validation.push((
            optional_drop,
            optional[2].addr + optional[2].len - optional_drop,
        ));
        let request = tail(s, slot(s, vtable, 0x38)?)?;
        let request_body = body(s, request, 0x400)?;
        need(
            &request_body,
            &[
                "cmp byte ptr [rcx+380h],0",
                "mov rcx,r13",
                "mov rdx,rbx",
                "mov r8,r15",
            ],
            "fresh element request layout",
        )?;
        let recompute = after(&request_body, "mov r8,r15")?;
        let recompute_body = body(s, recompute, 0x400)?;
        need(
            &recompute_body,
            &[
                "test al,al",
                "mov byte ptr [r12+380h],0",
                "mov rdx,r12",
                "mov word ptr [rcx+380h],1",
            ],
            "fresh native layout recomputation",
        )?;
        for (at, b) in [
            (pool, pb),
            (debug, debug_body),
            (request, request_body),
            (recompute, recompute_body),
        ] {
            validation.push((at, b.last().unwrap().addr + b.last().unwrap().len - at));
        }
        for b in [&vb, &tb, &mb, &ab, &xb, &dv] {
            validation.push(extent(b));
        }
        None
    };
    // Native page-key transitions reset this same ScrollHandle through its ordinary method.
    let reset_store = format!(
        "mov [rcx+{:04X}h],r11",
        sidebar.publication.table_offset + 0x10
    );
    let reset_service = one(
        registration
            .windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea r11,[") && w[1].text == reset_store)
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "native page-key scroll service",
    )?;
    let rb = body(s, reset_service, 0x100)?;
    let canonical = after(
        &rb,
        if inline {
            "mov r8,[rbp-18h]"
        } else {
            "mov r8,rsi"
        },
    )?;
    let canonical_body = body(s, canonical, 0x100)?;
    let reset_offset = after(&canonical_body, "xorps xmm2,xmm2")?;
    sequence(
        &canonical_body,
        &[
            if inline {
                "lea rcx,[rbp-18h]"
            } else {
                "lea rcx,[rbp-8]"
            },
            "xorps xmm1,xmm1",
            "xorps xmm2,xmm2",
        ],
        "native page transition zero-offset call",
    )?;
    need(
        &canonical_body,
        if inline {
            &["cmp [rsi+8],bl", "mov [rsi+8],bl"]
        } else {
            &["cmp [rdi+8],bl", "mov [rdi+8],bl"]
        },
        "reset occurs on native page-key change",
    )?;
    let reset_body = body(s, reset_offset, 0x100)?;
    need(
        &reset_body,
        &[
            "mov rdx,[rcx]",
            "mov rax,[rdx+10h]",
            "inc rax",
            "mov [rdx+10h],rax",
            "mov rax,[rdx+40h]",
            "cmp qword ptr [rax+10h],0",
            "movss [rax+18h],xmm1",
            "movss [rax+1Ch],xmm2",
            "dec qword ptr [rdx+10h]",
            "ret",
        ],
        "ScrollHandle offset method pointer/f32/f32 ABI and balanced interior borrow",
    )?;
    let success = reset_body.iter().position(|l| l.text == "ret").unwrap();
    if reset_body[..success]
        .iter()
        .any(|l| l.text.starts_with("call "))
    {
        return Err(fail("offset setter success must not call App/callbacks"));
    }
    let handle_field = one(
        sb.iter()
            .filter_map(|l| offset(&l.text, "add rbx,", ""))
            .collect(),
        "Scroller initialized handle field",
    )?;
    let reset_witness = reset_body
        .iter()
        .find(|l| l.text == "movss [rax+1Ch],xmm2")
        .unwrap()
        .addr;
    for (at, b) in [
        (reset_service, rb),
        (canonical, canonical_body),
        (reset_offset, reset_body),
    ] {
        validation.push((at, b.last().unwrap().addr + b.last().unwrap().len - at));
    }
    // Join the B0 store and its paired strong drops; None never exposes the bundle payload.
    let mut builders = std::collections::BTreeSet::new();
    for name in s.find_bytes(CONTENT) {
        builders.extend(
            s.code_refs(name..name + CONTENT.len())
                .into_iter()
                .map(|r| r.function),
        );
    }
    let mut bundles = Vec::new();
    for builder in builders {
        let Ok(b) = body(s, builder, 0x10000) else {
            continue;
        };
        let owner = if inline { "rbx" } else { "r12" };
        if !b
            .iter()
            .any(|l| l.text == format!("lea rdi,[{owner}+{:X}h]", bundle))
            || !b.iter().any(|l| {
                l.text
                    == if inline {
                        "mov r8d,0B0h"
                    } else {
                        "mov ecx,0B0h"
                    }
            })
        {
            continue;
        }
        let store = format!("lea rcx,[{owner}+{:X}h]", bundle);
        let drop = if inline {
            if !owns_name(s, &b, SCROLLER) || !b.iter().any(|l| l.text == "cmp dword ptr [rdi],0") {
                continue;
            }
            let Ok(site) = sequence(&b, &["mov r8d,0B0h", &store], "bundle move") else {
                continue;
            };
            let Some(call) = b
                .windows(2)
                .find(|w| w[0].text == store && w[0].addr < site && w[1].text.starts_with("call "))
            else {
                continue;
            };
            let Some(drop) = call[1].target else { continue };
            drop
        } else {
            let Ok(drop) = after(&b, &store) else {
                continue;
            };
            drop
        };
        let Ok(d) = body(s, drop, 0x100) else {
            continue;
        };
        if d.windows(2).any(|w| {
            w[0].text == format!("lea rcx,[rax+{:X}h]", relative)
                && w[1].target == Some(entity.strong_drop)
        }) {
            bundles.push((builder, b, drop, d));
        }
    }
    let (builder, b, drop, d) = one(bundles, "B0 store/Scroller strong drop")?;
    debug_assert_eq!(builder, b[0].addr);
    debug_assert_eq!(drop, d[0].addr);
    validation.extend([extent(&d), extent(&b)]);
    Ok(Scroller {
        inline: inline_view,
        root_wrapper,
        reset_offset,
        reset_service,
        handle_field,
        reset_witness,
        bundle,
        entity_field,
        bundle_witness,
        scroller_type,
        content_type,
        style_new: *style_new,
        size_full: *size_full,
        view_new: *view_new,
        into_any: *into_any,
        inner_call,
        inner_render,
        validation,
    })
}
/// Join the already-proved live frame descriptor to its PageArea AnyView's native renderer.
pub(crate) fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    title: &settings_title_locators::Metadata,
    entity: &settings_entity_locators::Metadata,
    sidebar: &Sidebar,
) -> Result<Metadata, String> {
    if s.pointer_width != 8 || entity.entity_size != 32 || entity.context_size != 40 {
        return Err(fail("owner representation"));
    }
    // The source-proved Sidebar variants identify distinct descriptor families. Follow
    // the retained AnyView conversion in either family, never a renderer cast.
    let inline = sidebar.grow.is_some();
    let mut witnesses: Vec<(usize, usize)> = Vec::new();
    let (clone, view_table) = if inline {
        let fresh = slot(s, title.descriptor, 0x30)?;
        let b = body(s, fresh, 0x100)?;
        sequence(
            &b,
            &[
                "mov rsi,rdx",
                "mov rdi,rcx",
                "add rdx,98h",
                "lea rbx,[rsp+20h]",
                "mov rcx,rbx",
            ],
            "inline PageArea field",
        )?;
        sequence(
            &b,
            &["mov [rdi+8],rsi", "mov [rdi+10h],rax"],
            "retained body ownership",
        )?;
        sequence(
            &b,
            &["mov [rdi+18h],rax", "mov dword ptr [rdi],2", "mov rax,rdi"],
            "fresh body result",
        )?;
        let id = b
            .iter()
            .position(|l| l.text == "mov rsi,[rsi+98h]")
            .ok_or_else(|| fail("body id"))?;
        let clone = after(&b[..id], "mov rcx,rbx")?;
        let arc = after(&b[id..], "mov rcx,rbx")?;
        let ab = body(s, arc, 0x100)?;
        sequence(
            &ab,
            &[
                "mov eax,1",
                "mov [rbp-38h],rax",
                "mov [rbp-30h],rax",
                "movups xmm0,[rcx]",
                "movups xmm1,[rcx+10h]",
                "movups [rbp-28h],xmm0",
                "movups [rbp-18h],xmm1",
            ],
            "retained Arc payload",
        )?;
        need(
            &ab,
            &[
                "mov ecx,30h",
                "mov edx,8",
                "movups [rax+20h],xmm2",
                "movups [rax+10h],xmm1",
                "movups [rax],xmm0",
            ],
            "retained Arc extent",
        )?;
        witnesses.extend([extent(&ab), extent(&b)]);
        (clone, table_after(s, &b, "mov [rdi+18h],rax")?)
    } else {
        let frame_body = slot(s, title.descriptor, 0x28)?;
        let fb = body(s, frame_body, 0x100)?;
        need(
            &fb,
            &[
                "add rdx,98h",
                "mov byte ptr [rsi+18h],2",
                "mov rax,rsi",
                "ret",
            ],
            "frame retained child body",
        )?;
        let view_ctor = after(&fb, "add rdx,98h")?;
        let vc = body(s, view_ctor, 0x100)?;
        need(
            &vc,
            &[
                "mov rsi,rdx",
                "mov rsi,[rsi]",
                "mov [rdi],rsi",
                "mov [rdi+8],rax",
                "mov [rdi+10h],rax",
            ],
            "retained AnyView constructor",
        )?;
        let clone = vc
            .iter()
            .find(|l| l.text.starts_with("call "))
            .and_then(|l| l.target)
            .ok_or_else(|| fail("native Entity clone"))?;

        // Constructor calls clone then boxes the retained Entity. Its vtable drops that Entity
        // through the independently proved strong-drop function.
        let view_table = table_after(s, &vc, "mov [rdi+10h],rax")?;
        (clone, view_table)
    };
    let clone_output_witness = clone_abi(s, clone, entity)?;
    if s.read_usize(view_table + 8) != Some(32)
        || s.read_usize(view_table + 16) != Some(8)
        || tail(s, slot(s, view_table, 0)?)? != entity.strong_drop
    {
        return Err(fail("AnyView retained Entity drop"));
    }
    let element_ctor = tail(s, slot(s, view_table, 0x28)?)?;
    let ec = body(s, element_ctor, 0x100)?;
    need(
        &ec,
        &[
            "mov dword ptr [rsi],4",
            "mov [rsi+8],rax",
            "mov [rsi+10h],rax",
        ],
        "native view-element constructor",
    )?;
    if !ec
        .iter()
        .any(|l| l.text.starts_with("call ") && l.target == Some(clone))
    {
        return Err(fail("AnyView clone pair"));
    }
    let element_table = table_after(s, &ec, "mov [rsi+10h],rax")?;
    if s.read_usize(element_table + 8) != Some(32)
        || s.read_usize(element_table + 16) != Some(8)
        || tail(s, slot(s, element_table, 0)?)? != entity.strong_drop
    {
        return Err(fail("view-element owner drop"));
    }
    let layout = body(s, slot(s, element_table, 0x38)?, 0x200)?;
    if !owns_name(s, &layout, PAGE_AREA) {
        return Err(fail("PageArea source owner"));
    }
    let renderer = one(
        layout
            .windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rax,[")
                    && w[1].text
                        == if inline {
                            "mov [rbx+20h],rax"
                        } else {
                            "mov [rsi+20h],rax"
                        })
                .then_some(w[0].target)
                .flatten()
            })
            .collect(),
        "PageArea typed view renderer",
    )?;
    let renderer_body = body(s, renderer, 0x300)?;
    if !owns_name(s, &renderer_body, PAGE_AREA) {
        return Err(fail("typed PageArea source"));
    }
    let page_area_type = type_id(s, &renderer_body)?;
    let mut wrappers = Vec::new();
    for table in renderer_body
        .iter()
        .filter(|l| l.text.starts_with("lea "))
        .filter_map(|l| l.target)
    {
        if s.read_usize(table + 8) != Some(24) || s.read_usize(table + 16) != Some(8) {
            continue;
        }
        let Ok(inner) = slot(s, table, 0x20) else {
            continue;
        };
        let Ok(b) = body(s, inner, 0x300) else {
            continue;
        };
        if type_id(s, &b).ok() != Some(page_area_type) {
            continue;
        }
        if !b
            .iter()
            .any(|l| l.text.starts_with("call ") && l.target == Some(entity.downgrade))
        {
            continue;
        }
        wrappers.push((inner, b));
    }
    let (caller, cb) = one(wrappers, "typed PageArea Context owner")?;
    need(
        &cb,
        &[
            "mov r14,r9",
            "mov rdi,rdx",
            "mov rbx,[rax]",
            "mov rdx,[rsi+8]",
            "lea r15,[rbp-38h]",
            "mov [r15-8],r14",
            "lea r9,[rbp-40h]",
            "mov rdx,rdi",
            "mov r8,rbx",
            "movups [rax+10h],xmm1",
            "movups [rax],xmm0",
            if inline {
                "mov rax,[rsi+10h]"
            } else {
                "mov rcx,[rsi+10h]"
            },
        ],
        "four-argument PageArea forwarding/owned32 output",
    )?;
    if !cb.windows(3).any(|w| {
        w[0].text == "lea rcx,[rbp-30h]"
            && w[1].text == "mov byte ptr [rbp+1Fh],1"
            && w[2].target == Some(entity.weak_drop)
    }) {
        return Err(fail("PageArea Context weak lifetime"));
    }
    let (call, render) = one(
        cb.windows(4)
            .filter_map(|w| {
                (w[0].text == "lea r9,[rbp-40h]"
                    && w[1].text == "mov rdx,rdi"
                    && w[2].text == "mov r8,rbx"
                    && w[3].text.starts_with("call "))
                .then_some(w[3].target.map(|t| (w[3].addr, t)))
                .flatten()
            })
            .collect(),
        "exact PageArea render call",
    )?;
    let refs = s.code_refs(render..render + 1);
    if refs.len() != 1 || refs[0].line.addr != call || s.read(call, 1) != Some(&[0xe8]) {
        return Err(fail("sole direct PageArea output boundary"));
    }
    let rb = body(s, render, 0x300)?;
    need(
        &rb,
        &[
            "mov rbx,r9",
            "mov rdi,r8",
            "mov rsi,rcx",
            "lea r14,[rbp-48h]",
            "mov rax,rsi",
            "movups [rsi+10h],xmm0",
            "mov [rsi],rdi",
            "mov [rsi+8],rbx",
        ],
        "PageArea exact sret32/Window/Context",
    )?;
    if after(&rb, "mov rcx,r14")? != entity.upgrade || !owns_name(s, &rb, USER_SETTINGS) {
        return Err(fail("PageArea borrowed Weak<UserSettings> at Self zero"));
    }
    let mut user_updates = Vec::new();
    for table in rb
        .iter()
        .filter(|l| l.text.starts_with("lea "))
        .filter_map(|l| l.target)
    {
        if s.read_usize(table + 8) != Some(24) || s.read_usize(table + 16) != Some(8) {
            continue;
        }
        let Ok(inner) = slot(s, table, 0x20) else {
            continue;
        };
        let Ok(b) = body(s, inner, 0x600) else {
            continue;
        };
        if b.iter()
            .any(|l| l.text == if inline { "mov rdi,rdx" } else { "mov r14,rdx" })
            && b.iter().any(|l| l.target == Some(entity.downgrade))
        {
            user_updates.push((inner, b));
        }
    }
    let (_, ub) = one(user_updates, "UserSettings typed update")?;
    let user_type = type_id(s, &ub)?;
    let (ub, child_helper) = if inline {
        sequence(
            &ub,
            &["lea r9,[rbp-60h]", "mov rdx,rdi", "mov r8,rbx"],
            "UserSettings callback ABI",
        )?;
        let helper = after(&ub, "mov r8,rbx")?;
        witnesses.push(extent(&ub));
        let ub = body(s, helper, 0x300)?;
        sequence(
            &ub,
            &[
                "mov r14,r9",
                "mov rdi,r8",
                "mov r15,rdx",
                "mov rsi,rcx",
                "mov bl,[rdx+1D4h]",
                "test bl,bl",
            ],
            "typed user branch",
        )?;
        let child = after(&ub, "mov r9,r14")?;
        witnesses.push(extent(&ub));
        (ub, child)
    } else {
        let child = after(&ub, "mov r8,rdi")?;
        (ub, child)
    };
    let hb = body(s, child_helper, 0x400)?;
    if !owns_name(s, &hb, HOST_STATE) || !hb.iter().any(|l| l.target == Some(entity.update)) {
        return Err(fail("UserSettings strong HostState child update"));
    }
    // Decode the source-owned field witness, refusing unsupported alignment before runtime.
    let field = one(
        hb.iter()
            .filter(|l| l.text.starts_with("lea r14,[rdx+"))
            .collect(),
        "HostState child field",
    )?;
    let bytes = s
        .read(field.addr, field.len)
        .ok_or_else(|| fail("HostState field bytes"))?;
    let mut decoder =
        iced_x86::Decoder::with_ip(64, bytes, field.addr as u64, iced_x86::DecoderOptions::NONE);
    let instruction = decoder.decode();
    let host_field = instruction.memory_displacement64() as usize;
    if instruction.memory_base() != iced_x86::Register::RDX
        || instruction.memory_index() != iced_x86::Register::None
        || !(32..=0x1000).contains(&host_field)
        || host_field % 8 != 0
    {
        return Err(fail("unsupported HostState child field"));
    }
    need(
        &hb,
        &["mov rbx,rdx", "mov rsi,[r9]", "mov rdx,r14"],
        "UserSettings child field provenance",
    )?;
    let field_index = hb.iter().position(|l| l.addr == field.addr).unwrap();
    if field_index > 20 {
        return Err(fail("HostState field no longer in input prefix"));
    }
    // The title-proved frame uses a byte-keyed retained body map before invoking PageArea.
    // A true policy selects fresh content. Both slots move by one word in the inline ABI.
    let policy = slot(s, title.descriptor, if inline { 0x38 } else { 0x30 })?;
    let pb = body(s, policy, 0x100)?;
    if inline {
        sequence(
            &pb,
            &["mov rsi,r8", "movzx eax,dl", "cmp eax,19h"],
            "inlined page byte mapper",
        )?;
        need(
            &pb,
            &["cmp eax,1", "cmp eax,4", "xor eax,eax", "ret", "mov r8,rsi"],
            "page policy/App",
        )?;
    } else {
        need(
            &pb,
            &[
                "mov rsi,r8",
                "mov rdi,rcx",
                "mov ecx,edx",
                "xor eax,eax",
                "ret",
            ],
            "three-argument body policy",
        )?;
        let mapper = after(&pb, "mov ecx,edx")?;
        let mapper_head = x86::disasm(
            s.read(mapper, 16)
                .ok_or_else(|| fail("policy page byte mapper"))?,
            mapper,
            4,
        );
        need(
            &mapper_head,
            &["cmp cl,1", "movzx ecx,cl"],
            "policy reads only the native page byte",
        )?;
    }
    let frame = body(s, title.render, 0x1000)?;
    let policy_load = one(
        frame
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                l.text
                    == if inline {
                        "mov rax,[rax+38h]"
                    } else {
                        "mov rax,[rax+30h]"
                    }
            })
            .map(|(i, _)| i)
            .collect(),
        "frame policy method load",
    )?;
    let pc = frame
        .get(policy_load..policy_load + 11)
        .ok_or_else(|| fail("frame policy call extent"))?;
    need(
        pc,
        if inline {
            &["mov dl,[rbp+0E9h]", "mov r8,rbx", "test al,al"]
        } else {
            &["mov dl,[rbp+171h]", "mov r8,rsi", "test al,al"]
        },
        "policy real nativepage/App and AL result",
    )?;
    let call_line = one(
        pc.iter()
            .filter(|l| l.text.starts_with("call qword ptr ["))
            .collect(),
        "policy CFG call",
    )?;
    let policy_call = call_line.addr;
    let policy_dispatch = call_line.target.ok_or_else(|| fail("policy CFG slot"))?;
    if s.read(policy_call, 2) != Some(&[0xff, 0x15])
        || policy_dispatch != sidebar.construct.dispatch_pointer
    {
        return Err(fail("policy exact shared CFG dispatcher"));
    }
    let after_call = frame.iter().position(|l| l.addr == policy_call).unwrap();
    let decision = frame
        .get(after_call + 1..after_call + 5)
        .ok_or_else(|| fail("frame policy decision"))?;
    if decision[0].text != "nop"
        || decision[1].text != "test al,al"
        || !decision[2].text.starts_with("je ")
    {
        return Err(fail("frame policy cache/fresh choice"));
    }
    let cached_target = decision[2]
        .target
        .ok_or_else(|| fail("cached body branch"))?;
    let cached_index = frame
        .iter()
        .position(|l| l.addr == cached_target)
        .ok_or_else(|| fail("cached body target"))?;
    let cached = frame
        .get(cached_index..cached_index + 5)
        .filter(|_| cached_index > after_call + 4)
        .ok_or_else(|| fail("cached path extent"))?;
    let cached_reader = after(cached, if inline { "mov r9,rbx" } else { "mov r9,rsi" })?;
    let cache = body(s, cached_reader, if inline { 0x400 } else { 0x300 })?;
    if inline {
        need(
            &cache,
            &[
                "mov edi,r8d",
                "cmp [rbx],dil",
                "inc qword ptr [r8]",
                "mov [rsi+18h],r8",
                "mov [rsi+20h],r9",
                "mov [rsi+28h],r10b",
            ],
            "cached page byte and owned view",
        )?;
        witnesses.push(extent(&cache));
    } else {
        need(
            &cache,
            &[
                "cmp [r14+30h],r15b",
                "mov [rsi+18h],al",
                "mov byte ptr [rsi+18h],3",
            ],
            "native body cache byte key and owned view output",
        )?;
    }
    let fresh_index = after_call + 4;
    if !frame[fresh_index..cached_index].iter().any(|l| {
        l.text
            == if inline {
                "mov rax,[rax+30h]"
            } else {
                "mov rax,[rax+28h]"
            }
    }) {
        return Err(fail("true policy must invoke fresh descriptor body"));
    }
    // Reuse the exact native generic-content wrapper that PageArea::render otherwise invokes.
    let forwarding = if inline {
        let f = body(s, after(&ub, "mov r9,rdi")?, 0x100)?;
        if after(&f, "mov rcx,r14")? != sidebar.publication.getter
            || !f.iter().any(|l| l.target == Some(policy_dispatch))
        {
            return Err(fail("generic wrapper service"));
        }
        witnesses.push(extent(&f));
        Some(f)
    } else {
        None
    };
    need(
        forwarding.as_deref().unwrap_or(&ub),
        &[
            "mov rax,[rax+18h]",
            "mov r8d,ebx",
            "mov r9,rdi",
            "mov [rsp+20h],r14",
        ],
        "native content postwrapper five arguments",
    )?;
    let registration = body(s, sidebar.publication.registration, 0x10000)?;
    let store = format!(
        "mov [rcx+{:04X}h],r11",
        sidebar.publication.table_offset + 0x18
    );
    let wrapper = one(
        registration
            .windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea r11,[") && w[1].text == store)
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "native content wrapper publication",
    )?;
    let wb = body(s, wrapper, 0x100)?;
    need(
        &wb,
        &[
            "mov rsi,rcx",
            "mov rax,[rsp+0A0h]",
            "movups xmm0,[rdx]",
            "movups xmm1,[rdx+10h]",
            "mov [rdx+28h],r8b",
            "mov [rdx+20h],r9",
            "mov [rdx+30h],rax",
            "mov [rsp+20h],rax",
            "mov rax,rsi",
            "ret",
        ],
        "owned32 content wrapper ABI",
    )?;
    let inner = one(
        wb.iter()
            .filter(|l| l.text.starts_with("call "))
            .filter_map(|l| l.target)
            .collect(),
        "content wrapper implementation",
    )?;
    let wi = body(s, inner, 0x1000)?;
    let generic_label = b"user-settings-content";
    if !owns_name(s, &wi, generic_label) || !owns_name(s, &wi, b"user-settings-content-anchor") {
        return Err(fail("native content wrapper source labels"));
    }
    need(
        &wi,
        &[
            "mov bl,r8b",
            if inline {
                "mov [rbp+190h],rdx"
            } else {
                "mov [rbp+180h],rdx"
            },
            if inline {
                "mov rax,[rbp+190h]"
            } else {
                "mov rdx,r9"
            },
            "test bl,bl",
            "movups xmm0,[rax]",
            "movups xmm1,[rax+10h]",
            "mov rax,rsi",
        ],
        "native mode1 content wrapper ownership",
    )?;
    let mode_test = one(
        wi.iter()
            .enumerate()
            .filter(|(_, l)| l.text == "test bl,bl")
            .map(|(i, _)| i)
            .collect(),
        "content wrapper mode branch",
    )?;
    let branch = wi
        .get(mode_test + 1)
        .ok_or_else(|| fail("content mode test"))?;
    let false_mode = branch
        .target
        .and_then(|target| wi.iter().position(|l| l.addr == target))
        .ok_or_else(|| fail("content mode0 branch"))?;
    if !branch.text.starts_with("je ")
        || false_mode <= mode_test
        || !owns_name(s, &wi[mode_test..false_mode], generic_label)
        || owns_name(
            s,
            &wi[mode_test..false_mode],
            b"user-settings-content-anchor",
        )
        || !owns_name(s, &wi[false_mode..], b"user-settings-content-anchor")
    {
        return Err(fail("mode1 must select native generic content styling"));
    }
    let wrapper_table = sidebar
        .publication
        .root_record
        .checked_add(sidebar.publication.table_offset)
        .ok_or_else(|| fail("wrapper table overflow"))?;
    let mut scroller = scroller(s, &ub, entity, user_type, sidebar, &registration, clone)?;
    if inline {
        if scroller.inner_render != child_helper {
            return Err(fail("direct and scrolled content child mismatch"));
        }
        witnesses.extend([
            extent(&wi),
            extent(&wb),
            extent(&hb),
            extent(&layout),
            extent(&ec),
        ]);
        scroller.validation.extend(witnesses);
    }
    Ok(Metadata {
        scroller,
        call,
        render,
        caller,
        user_type,
        page_area_type,
        host_type: entity.settings_type,
        host_field,
        host_field_witness: field.addr,
        page_offset: title.page_offset,
        entity_clone: clone,
        clone_output_witness,
        upgrade: entity.upgrade,
        strong_drop: entity.strong_drop,
        policy,
        policy_call,
        policy_dispatch,
        policy_weak_offset: title.weak_offset,
        wrapper,
        wrapper_getter: sidebar.publication.getter,
        wrapper_table,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::{Image, Segment};
    use std::borrow::Cow;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn current_page_area_rejects_changed_owner_field_and_clone_output() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = binary.image();
        let scan = ReferenceScan::new(image);
        let section = phoenix_sigs::desktop::settings_section(&scan).unwrap();
        let sidebar =
            crate::sidebar_official_locators::locate_scanned(&scan, section.page_offset).unwrap();
        let entity =
            settings_entity_locators::locate_scanned(&scan, sidebar.callback_vtable).unwrap();
        let title = settings_title_locators::locate_scanned(&scan, &sidebar, &entity).unwrap();
        let metadata = locate_scanned(&scan, &title, &entity, &sidebar).unwrap();
        let mut witnesses = vec![
            (metadata.host_field_witness, "HostState child field"),
            (metadata.clone_output_witness, "32-byte clone output"),
            (
                metadata.scroller.bundle_witness,
                "active Scroller owner bundle",
            ),
            (
                metadata.scroller.reset_witness,
                "native ScrollHandle y field",
            ),
        ];
        if let Some(info) = metadata.scroller.inline {
            let thunk = body(&scan, info.thunk, 0x80).unwrap();
            let renderer = thunk
                .windows(2)
                .find(|w| w[1].text == "mov [rsi+20h],rax")
                .unwrap();
            witnesses.push((renderer[0].addr, "typed Scroller renderer"));
            let apply = body(&scan, metadata.scroller.view_new, 0x100).unwrap();
            let style = apply
                .iter()
                .find(|l| l.text == "cmp dword ptr [rdx+10h],2")
                .unwrap();
            witnesses.push((style.addr, "inactive View style"));
        }
        for (witness, label) in witnesses {
            let code = image.read(witness, 15).unwrap();
            let mut decoder = iced_x86::Decoder::with_ip(
                64,
                code,
                witness as u64,
                iced_x86::DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            let displacement = decoder
                .get_constant_offsets(&instruction)
                .displacement_offset();
            assert_ne!(
                displacement, 0,
                "{label} must expose an actual field operand"
            );
            let at = witness + displacement;
            let segments = image
                .segments
                .iter()
                .map(|segment| Segment {
                    addr: segment.addr,
                    bytes: if segment.contains(at) {
                        let mut bytes = segment.bytes.to_vec();
                        bytes[at - segment.addr] ^= 1;
                        Cow::Owned(bytes)
                    } else {
                        Cow::Borrowed(segment.bytes.as_ref())
                    },
                    executable: segment.executable,
                    writable: segment.writable,
                })
                .collect();
            let changed = Image {
                path: image.path.clone(),
                build_id: None,
                segments,
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
            };
            let error = locate_scanned(&ReferenceScan::new(&changed), &title, &entity, &sidebar)
                .unwrap_err();
            println!("{label} mutation rejected: {error}");
        }
        println!(
            "current PageArea preparation and owner/Scroller refusals passed; no native calls/publication"
        );
    }
}
