//! Current RowMotion dispatch and the normalized MessageRow retained at its final Div conversion.
use super::current::{any_output, cached_render, code, direct, fail, need, row_motion, unique};
use super::{
    ContextCloner, Current, RowConversion, RowIdentity, ServiceContext, body, calls, drop_context,
};
use crate::{
    context_menu_official_locators::Metadata as Menu,
    message_actions::official_locators::Metadata as Reply, reference_scan::ReferenceScan,
};
use crate::command_runtime::official_locators::{Build, Digest};
use phoenix_hook::x86;

const MOTION: Digest = [
    "458519290d2a0d64fad57176442a9363f36db3aeabeb65f5b0b2c770f31bfa34",
    "4a1c23e590f2849351b8f879c5db088d0e11f72523ff85a1689b4b150d1d05c0",
];
const CACHED_PROPS: Digest = [
    "594226cc56c6f5ae6e30c3409981872e6e833a042cf6d4def0bd2bc90525eeed",
    "1847961d929ffeb162471bb5dfe24733791248936a693aa18817058abf513e93",
];
const DIRECT_WRAPPER: Digest = [
    "c3ebd2f38b1a59c249c6d85ed78169f15413b21427cfc0d319f1d745fad995c6",
    "31cdd660eeced0a502c0ee9f433798d2a5d45ad9c4aae0c928db81a0d1b44e9f",
];
const DIRECT_ADAPTER: Digest = [
    "2156501225fd6d77ef608f51e08852a2b604ec98b9ded47624c1250109e42b7a",
    "2156501225fd6d77ef608f51e08852a2b604ec98b9ded47624c1250109e42b7a",
];
const CORE: Digest = [
    "07bd2efa4aa9d8fa712ca2af5339ce9aa68041f7188109a4f00bf3685b6b3246",
    "4bbd0765a05a784113c6734a2351ce9aa26f8861d474db5f5b750bb9a408d91f",
];
const SERVICE: Digest = [
    "df2221828497ba42f776410f6795e6c12b60e6635e93cd7abad5ee934f73ea4e",
    "8237cffdea1f477a5e31a131d2c42103cfcbcce075580a5029fe227f0519c75d",
];
const DROP_SERVICE: Digest = [
    "008f9ad5d87a55a8b609d54eefca21441577c4571dd451939e3fe5bda846aa6b",
    "1f65d1f1aa1b9953a3b95ac118dcf72e3c38fcf3efb9ce39b7098f97e1f05952",
];
const ROW_CX_CLONE: Digest = [
    "db2aa5710f3c815ad2e92f8211e01368eaf5af082ea0fd39bb468263f074a745",
    "7ec38afc30ad7174a01d56c40be01720a0c696e62fab039f84ae834422820cff",
];
const ROW_CX_ALLOC: Digest = [
    "ba32adda2ecf6ab533169d53d134839748191c33b7741643107876ea3c4bc97a",
    "f4aeafbb65b76c6f090dfdc6c444e06c8c9f6bce0588aa22f28fce6660e58980",
];

fn pinned(s: &ReferenceScan<'_, '_>, build: Build, f: usize, digest: Digest) -> bool {
    let Some((a, b)) = s.function_bounds(f) else {
        return false;
    };
    a == f
        && b > a
        && b - a <= 0x4000
        && s.read(a, b - a)
            .is_some_and(|bytes| embercord_core::install::sha256(bytes) == digest[build as usize])
}

fn pinned_call(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    targets: &[usize],
    digest: Digest,
    why: &str,
) -> Result<usize, String> {
    unique(
        targets
            .iter()
            .copied()
            .filter(|&f| pinned(s, build, f, digest))
            .collect(),
        why,
    )
}

pub(super) fn verify_output(
    s: &ReferenceScan<'_, '_>,
    motion: usize,
    identity: usize,
) -> Result<(), String> {
    let lines = code(s, motion, 0x1000)?;
    // The branch outputs rejoin at two adjacent 16-byte slots. RowMotion transfers
    // both slots through the same complete AnyElement mover as the native Div child path.
    if !lines.windows(2).any(|w| {
        w[0].text == "lea rdx,[rbp+2A0h]"
            && w[1].text.starts_with("call ")
            && w[1].target == Some(identity)
    }) {
        return Err(fail(
            "RowMotion output does not use the known AnyElement mover",
        ));
    }
    Ok(())
}

pub(super) fn locate(
    s: &ReferenceScan<'_, '_>,
    gpui: &phoenix_sigs::desktop::Gpui,
    div: &phoenix_sigs::desktop::DivLayout,
    menu: &Menu,
    reply: &Reply,
    full_div_drop: usize,
) -> Result<Current, String> {
    // The RowMotion body selects the signed build; every later digest uses the same build.
    let rows = row_motion(s);
    let mut selected = Err(String::new());
    for build in Build::ALL {
        selected = pinned_call(s, build, &rows, MOTION, "current RowMotion native branches")
            .map(|motion| (build, motion));
        if selected.is_ok() {
            break;
        }
    }
    let (build, motion) = selected?;
    let motion_calls = direct(s, &code(s, motion, 0x1000)?);
    let cloned = pinned_call(
        s,
        build,
        &motion_calls,
        CACHED_PROPS,
        "current RowMotion cached props",
    )?;
    let cached = unique(
        direct(s, &code(s, cloned, 0x2000)?)
            .into_iter()
            .filter(|&f| cached_render(s, f).is_ok())
            .collect(),
        "current RowMotion cached renderer",
    )?;
    let cached_calls = direct(s, &cached_render(s, cached)?);
    let service = pinned_call(s, build, &motion_calls, SERVICE, "current RowMotion service owner")?;
    let release = pinned_call(
        s,
        build,
        &motion_calls,
        DROP_SERVICE,
        "current RowMotion service cleanup",
    )?;
    if cached_calls[1] != service || cached_calls[2] != release {
        return Err(fail(
            "current RowMotion cached and direct service lifetime disagree",
        ));
    }

    // RowMotion invokes the public eight-word wrapper. It adapts the stack to the
    // nine-word renderer without changing the props or the borrowed fifth argument.
    let render = pinned_call(
        s,
        build,
        &motion_calls,
        DIRECT_WRAPPER,
        "current RowMotion direct renderer",
    )?;
    let adapter = pinned_call(
        s,
        build,
        &direct(s, &code(s, render, 0x100)?),
        DIRECT_ADAPTER,
        "nine-word row renderer",
    )?;
    let core = pinned_call(
        s,
        build,
        &direct(s, &code(s, adapter, 0x100)?),
        CORE,
        "normalized row renderer",
    )?;
    let lines = code(s, core, 0x4000)?;
    // An earlier conversion writes to a stack AnyElement which is moved into the
    // final Div as a child. Only the final conversion writes to the entry sret.
    let conversion = unique(
        lines
            .windows(3)
            .filter(|w| {
                w[0].text == "lea rdx,[rbp+0FE0h]"
                    && w[1].text == "mov rcx,[rbp+14C8h]"
                    && w[2].len == 5
                    && w[2].text.starts_with("call ")
                    && w[2].target == Some(gpui.div_into_any)
            })
            .map(|w| w[2].addr)
            .collect(),
        "current final rendered Div conversion",
    )?;

    // Both branches normalize to the retained pointer at +15c0. In the owned branch
    // the local props are disposed only after the final conversion.
    let id = 0x7f8;
    let owner = 0x7e0;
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
    need(
        &lines,
        &[
            &format!("mov rbx,[r12+{id:X}h]"),
            &format!("mov r14,[rax+{owner:X}h]"),
            &format!("mov rax,[rdi+{owner_id:X}h]"),
            &format!("cmp rax,[rdi+{owner_channel:X}h]"),
        ],
        "current RowMotion and typed Message scalar join",
    )?;

    let service_code = code(s, service, 0x100)?;
    let service_calls = direct(s, &service_code);
    let row_clone = pinned_call(
        s,
        build,
        &service_calls,
        ROW_CX_CLONE,
        "current RowCx complete clone",
    )?;
    pinned_call(
        s,
        build,
        &service_calls,
        ROW_CX_ALLOC,
        "current RowCx Arc allocation",
    )?;
    let table = |store: &str, why| {
        unique(
            service_code
                .windows(2)
                .filter_map(|w| {
                    (w[0].text.starts_with("lea rax,[") && w[1].text == store)
                        .then_some(w[0].target)
                        .flatten()
                })
                .collect(),
            why,
        )
    };
    let trait_vtable = table("mov [rsi+10h],rax", "current RowCx trait table")?;
    let method_table = table("mov [rsi+18h],rax", "current RowCx method table")?;
    if s.read_usize(trait_vtable + 8) != Some(0x120)
        || s.read_usize(trait_vtable + 16) != Some(8)
        || !s.read_usize(method_table).is_some_and(|f| s.is_function(f))
    {
        return Err(fail("current RowCx trait layout"));
    }
    let drop = s
        .read_usize(trait_vtable)
        .ok_or_else(|| fail("current RowCx drop"))?;
    let drop = code(s, drop, 0x200)?;
    if !drop.windows(2).any(|w| {
        w[0].text == "lea rcx,[rax+68h]"
            && w[1].target == Some(menu.owned_context_drop)
            && w[1].text.starts_with("call ")
    }) || !drop_context(s, menu.owned_context_drop)
        || calls(
            &body(s, menu.owned_context_drop)
                .ok_or_else(|| fail("current Context64 destructor"))?,
        ) != [reply.context.weak_drop]
        || reply.context.weak_pointer != 8
        || reply.chat_pane_type == [0, 0]
        || reply.context.upgrade == 0
        || reply.context.update == 0
    {
        return Err(fail("current RowCx and Reply Context64 ownership"));
    }

    // The fully verified RowCx clone inlines the first Entity32 clone and calls
    // the exact equivalent leaf for the second. Both leave the None sentinel
    // unchanged and increment the weak allocation only when the entity owns it.
    let entity_clone = unique(
        direct(s, &code(s, row_clone, 0x500)?),
        "current Entity32 clone leaf",
    )?;
    let leaf = s
        .read(entity_clone, 0x2f)
        .ok_or_else(|| fail("current Entity32 clone bytes"))?;
    let decoded = x86::disasm(leaf, entity_clone, usize::MAX);
    let shape = [
        "mov eax,[rdx]",
        "mov r8d,[rdx+4]",
        "mov r9,[rdx+8]",
        "cmp r9,0FFFFFFFFFFFFFFFFh",
        "@je",
        "lock inc qword ptr [r9+8]",
        "@jle",
        "movups xmm0,[rdx+10h]",
        "movups [rcx+10h],xmm0",
        "mov [rcx],eax",
        "mov [rcx+4],r8d",
        "mov [rcx+8],r9",
        "mov rax,rcx",
        "ret",
        "ud2",
    ];
    if decoded.len() != shape.len()
        || !decoded.iter().zip(shape).all(|(line, expected)| {
            if let Some(branch) = expected.strip_prefix('@') {
                line.text.starts_with(&format!("{branch} "))
            } else {
                line.text == expected
            }
        })
        || decoded[4].target != Some(decoded[7].addr)
        || decoded[6].target != Some(decoded[14].addr)
    {
        return Err(fail("current Entity32 clone or None path changed"));
    }

    let any_identity = any_output(s, cached, gpui, div, full_div_drop, Some(motion))?;
    Ok(Current {
        render,
        any_identity,
        message_id: id,
        #[cfg(test)]
        message_owner: owner,
        owner_message_id: owner_id,
        #[cfg(all(windows, target_arch = "x86_64"))]
        owner_channel_id: owner_channel,
        context_offset: 0x68,
        clone_context: ContextCloner::Pair(entity_clone),
        drop_context: menu.owned_context_drop,
        service_context: ServiceContext {
            trait_vtable,
            method_table,
            owner_offset: 8,
            payload_offset: 0x10,
        },
        conversion: RowConversion {
            call: conversion,
            target: gpui.div_into_any,
            identity: RowIdentity::Props {
                pointer: 0x15c0,
                id_field: id,
                owner_field: owner,
            },
            service: 0x16d0,
        },
    })
}
