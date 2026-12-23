//! PageScroller with inline View initialization and separate native Style move.
//! Follow both element factories all the way through their shared View destructor.
use super::*;

fn target(b: &[Line], before: &str, after: &str) -> Result<usize, String> {
    one(
        b.windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with(before) && w[1].text == after)
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "inline View address",
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn view(
    s: &ReferenceScan<'_, '_>,
    ub: &[Line],
    size: &[Line],
    entity: &settings_entity_locators::Metadata,
    clone: usize,
    renderer: usize,
    name: &[u8],
    validation: &mut Vec<(usize, usize)>,
) -> Result<InlineView, String> {
    let copy = after(size, "mov r8d,280h")?;
    let apply = after(ub, "lea r8,[rbp+6B0h]")?;
    let into = after(
        &ub[ub
            .iter()
            .position(|l| l.text == "mov r8d,380h")
            .ok_or_else(|| fail("View extent"))?..],
        "mov rdx,r15",
    )?;
    let label = table_after(s, ub, "mov [rdx+330h],rax")?;
    let thunk = target(ub, "lea rax,[", "lea rdx,[rbp-50h]")?;
    if name.len() != 0x51 || s.read(label, name.len()) != Some(name) {
        return Err(fail("PageScroller View label"));
    }
    // Require the whole initialized prefix and every active discriminant. Padding bytes in
    // the native temporary are unspecified and the runtime starts with zeroed storage.
    sequence(
        ub,
        &[
            "lea r12,[rbp+330h]",
            "mov rcx,r12",
            &format!("call {:016X}h", after(ub, "mov rcx,r12")?),
            "lea rcx,[rbp+6B0h]",
            "mov rdx,r12",
            &format!("call {:016X}h", size[0].addr),
            "add r15,180h",
            "mov byte ptr [rbp+957h],1",
            "lea rcx,[rbp+930h]",
            "mov rdx,r15",
            &format!("call {clone:016X}h"),
            "nop",
            "mov rax,[rbp+930h]",
            "movups xmm0,[rbp+930h]",
            "movups xmm1,[rbp+940h]",
            "lea rdx,[rbp+330h]",
            "movups [rdx+340h],xmm0",
            "movups [rdx+350h],xmm1",
            "mov [rdx+360h],rax",
            "mov eax,2",
            "mov [rdx+10h],rax",
            "xorps xmm0,xmm0",
            "movups [rdx+368h],xmm0",
            "mov qword ptr [rdx],0",
            "xor ecx,ecx",
            "mov [rdx+378h],cl",
            "mov [rdx+290h],rax",
            &format!("lea rax,[{label:X}h]"),
            "mov [rdx+330h],rax",
            "mov qword ptr [rdx+338h],51h",
            "mov [rbp+957h],cl",
            "lea rcx,[rbp-50h]",
            "lea r8,[rbp+6B0h]",
            &format!("call {apply:016X}h"),
            "nop",
            &format!("lea rax,[{thunk:X}h]"),
            "lea rdx,[rbp-50h]",
            "mov [rdx+368h],rax",
            "lea r15,[rbp+330h]",
            "mov r8d,380h",
            "mov rcx,r15",
            &format!("call {copy:016X}h"),
            "mov byte ptr [rbp+957h],0",
            "lea rcx,[rbp+930h]",
            "mov rdx,r15",
            &format!("call {into:016X}h"),
        ],
        "inline retained View initialization and conversion",
    )?;
    let mb = body(s, apply, 0x100)?;
    sequence(
        &mb,
        &[
            "mov [rbp-10h],r8",
            "mov rsi,rcx",
            "lea rax,[rdx+10h]",
            "mov [rbp-8],rax",
            "mov [rbp-18h],rdx",
            "cmp dword ptr [rdx+10h],2",
        ],
        "View Style slot",
    )?;
    let move_at = sequence(
        &mb,
        &[
            "mov r8d,280h",
            "mov rcx,[rbp-8]",
            "mov rdx,[rbp-10h]",
            &format!("call {copy:016X}h"),
            "mov r8d,380h",
            "mov rcx,rsi",
            "mov rdx,[rbp-18h]",
            &format!("call {copy:016X}h"),
            "mov rax,rsi",
        ],
        "View Style and owned View moves",
    )?;
    if !mb.windows(2).any(|w| {
        w[0].text == "cmp dword ptr [rdx+10h],2"
            && w[1].text.starts_with("je ")
            && w[1].target == Some(move_at)
    }) {
        return Err(fail("inactive Style skips drop"));
    }
    let tb = body(s, thunk, 0x80)?;
    if after(&tb, "mov rsi,rcx")? != clone
        || table_after(s, &tb, "mov [rsi+20h],rax")? != renderer
        || table_after(s, &tb, "mov [rsi+28h],rax")? != label
    {
        return Err(fail("typed Scroller renderer and clone"));
    }
    let ab = body(s, into, 0x300)?;
    need(
        &ab,
        &[
            "mov [rbp+6C0h],rdx",
            "mov rsi,rcx",
            "mov r8d,380h",
            "mov [rsi],rcx",
            "mov [rsi+8],rax",
            "mov qword ptr [rsi+18h],0",
            "mov rax,rsi",
        ],
        "owned AnyElement debug conversion",
    )?;
    let pool = body(s, after(&ab, "mov rdx,rdi")?, 0x300)?;
    need(
        &pool,
        &[
            "mov [rbp+330h],rdx",
            "mov rsi,rcx",
            "mov r8d,380h",
            "mov [rsi],rax",
            "mov [rsi+8],rdx",
            "mov [rsi+18h],rdi",
            "mov rax,rsi",
        ],
        "owned AnyElement pool conversion",
    )?;
    let debug_table = one(
        ab.windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rdx,[") && w[1].text.starts_with("call "))
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "debug element factory table",
    )?;
    let debug = body(s, slot(s, debug_table, 32)?, 0x300)?;
    need(
        &debug,
        &[
            "mov r14,[rbx]",
            "mov qword ptr [rbx],2",
            "mov [rbx],r14",
            "lea rcx,[rbx+8]",
            "mov r8d,378h",
        ],
        "debug View ownership transfer",
    )?;

    let callback = target(&pool, "lea rdx,[", "mov [rax+rcx],rdx")?;
    let drop = tail(s, callback)?;
    for factory in [&debug, &pool] {
        need(
            factory,
            &[
                "mov r8d,3F8h",
                "mov edx,8",
                "mov byte ptr [rbx+380h],0",
                "mov [rax+rcx+8],rdx",
            ],
            "fresh element and cleanup",
        )?;
        if target(factory, "lea rdx,[", "mov [rax+rcx],rdx")? != callback {
            return Err(fail("paired pool cleanup"));
        }
    }
    let request = slot(s, table_after(s, &pool, "mov [rsi+10h],rax")?, 0x38)?;
    let view_drop = after(&ab, "lea rcx,[rbp+328h]")?;
    for factory in [&pool, &ab] {
        let vt = table_after(s, factory, "mov [rsi+10h],rax")?;
        let d = slot(s, vt, 0)?;
        if s.read_usize(vt + 8) != Some(0x3f8)
            || s.read_usize(vt + 16) != Some(8)
            || slot(s, vt, 0x38)? != request
            || (factory[0].addr == pool[0].addr && d != drop)
        {
            return Err(fail("paired element layout and drop"));
        }
        let db = body(s, d, 0x100)?;
        if after(&db, "mov [rbp-10h],rcx")? != view_drop {
            return Err(fail("debug and pooled View drop"));
        }
        need(&db, &["add rcx,380h"], "element state drop")?;
        validation.push(extent(&db));
    }
    let dv = body(s, view_drop, 0x100)?;
    sequence(
        &dv,
        &[
            "lea rcx,[rax+340h]",
            &format!("call {:016X}h", entity.strong_drop),
        ],
        "paired entity release",
    )?;
    need(
        &dv,
        &[
            "cmp dword ptr [rcx+340h],0",
            "cmp dword ptr [rax+10h],2",
            "add rcx,290h",
        ],
        "View option drops",
    )?;
    let request_body = body(s, tail(s, request)?, 0x400)?;
    need(
        &request_body,
        &[
            "cmp byte ptr [rcx+380h],0",
            "mov rcx,r12",
            "mov rdx,rbx",
            "mov r8,r15",
        ],
        "fresh element layout",
    )?;
    let recompute = body(s, after(&request_body, "mov r8,r15")?, 0x400)?;
    need(
        &recompute,
        &[
            "test al,al",
            "mov byte ptr [r12+380h],0",
            "mov rdx,r12",
            "mov word ptr [rcx+380h],1",
        ],
        "fresh native layout recomputation",
    )?;
    validation.extend([(request, 5), (callback, 5)]);
    for b in [&mb, &tb, &ab, &pool, &debug, &dv, &request_body, &recompute] {
        validation.push(extent(b));
    }
    Ok(InlineView { name: label, thunk })
}
