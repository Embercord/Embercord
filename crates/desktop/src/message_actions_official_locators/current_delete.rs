//! File-only proof of the current native immediate Delete service registration.
use super::*;
use crate::native_layout_read::{call, pinned};

/// 2.0.102170 bodies of the same functions, keyed by the 2.0.101989 digest
/// they replace. Every size, offset and data check below is unchanged.
const PHOENIX_102170: &[(&str, &str)] = &[
    (
        "7ab6c8e8eae6aeb644ed92c204d705a6b0cc785aff0fb571b42ae6c528333627",
        "ba1b9a97f14b10c862003e16a89c892b6d1cd50e3435e7cb7fe9dd148714d012",
    ), // Delete wrapper
    (
        "dcfe9a755d0a6a0befc2be1bcbb6a02ebd0df952d268d9d568b4ce2abd37b7a4",
        "e4e2bd4a7ece268d1900bcc37f8da149a03862eb5666b86013b4c3d879b3a38a",
    ), // service lookup
    (
        "6b609396554623c63178acce1613beb8356590c8c64918eefcbcee3a18eda089",
        "9722e0ba878b133a8b7af014f8e0f0d609c38b9f6ad9d5944e5896087d3bf5fd",
    ), // service registration
    (
        "0b81c419c9b14eed3a42a168738f4debfaa89861759baa4247749433f127f143",
        "d9c47fb56371d4edacccdda8a18b7ec984e86fe26e4ed09c0357fb8674e386dd",
    ), // registration copy
    (
        "c5065fbf5c0d572457ec5a06b2511092bd497b13aeffc9194f583a6eaadb791d",
        "99935ef2eafc9a0e450ea2a556c048606636c6004b9a079e7e04b0fed10b0659",
    ), // Delete entry
];
const WRAPPER: &str = "7ab6c8e8eae6aeb644ed92c204d705a6b0cc785aff0fb571b42ae6c528333627";

fn pick(profile: &[(&str, &'static str)], digest: &'static str) -> &'static str {
    profile
        .iter()
        .find_map(|&(old, new)| (old == digest).then_some(new))
        .unwrap_or(digest)
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>, reply: &Metadata) -> Result<DeleteService, String> {
    let dispatcher = body(s, reply.dispatcher, 0x1000)?;
    let mode = delete_mode(s, &dispatcher)?;
    let immediate = dispatcher.get(mode..mode + 3).ok_or_else(delete_error)?;
    if immediate[0].text != "mov r9b,1" || immediate[1].text != "test r14b,r14b" {
        return Err(delete_error());
    }
    let branch = immediate[2]
        .target
        .filter(|_| immediate[2].text.starts_with("jne "))
        .ok_or_else(delete_error)?;
    let forward = dispatcher
        .iter()
        .position(|line| line.addr == branch)
        .and_then(|index| dispatcher.get(index..index + 3))
        .ok_or_else(delete_error)?;
    if !forward.iter().map(|line| line.text.as_str()).eq([
        "mov rcx,rsi",
        "mov rdx,rbx",
        "mov r8,rdi",
    ]) {
        return Err(delete_error());
    }
    let wrapper = call(s, branch, 9).ok_or_else(delete_error)?;
    // The wrapper names the build. Every later digest follows it.
    let newer = pinned(s, wrapper, 0x65, pick(PHOENIX_102170, WRAPPER)).is_some();
    let p: &[(&str, &str)] = if newer { PHOENIX_102170 } else { &[] };
    pinned(s, wrapper, 0x65, pick(p, WRAPPER)).ok_or_else(delete_error)?;
    // The verified wrapper obtains the same typed table as ordinary Reply.
    // It tests the absence niche and uses slot +0x28 with View and Context.
    let getter = call(s, wrapper, 0x2c)
        .filter(|&getter| getter == reply.explicit_service_getter)
        .ok_or_else(delete_error)?;
    let lookup = call(s, getter, 0x1b).ok_or_else(delete_error)?;
    pinned(
        s,
        lookup,
        0x7f,
        pick(p, "dcfe9a755d0a6a0befc2be1bcbb6a02ebd0df952d268d9d568b4ce2abd37b7a4"),
    )
    .ok_or_else(delete_error)?;
    let key = rip_target(s, lookup + 0xd, 8)?;
    let setter = one(
        s.code_refs(key..key + 1)
            .into_iter()
            .filter_map(|reference| {
                let f = reference.function;
                (reference.line.addr == f + 0x17
                    && pinned(
                        s,
                        f,
                        0x6a,
                        pick(p, "6b609396554623c63178acce1613beb8356590c8c64918eefcbcee3a18eda089"),
                    )
                    .is_some())
                .then_some(f)
            })
            .collect(),
        "current Delete service registration",
    )?;
    let copy = call(s, setter, 0x3c).ok_or_else(delete_error)?;
    pinned(
        s,
        copy,
        0x61,
        pick(p, "0b81c419c9b14eed3a42a168738f4debfaa89861759baa4247749433f127f143"),
    )
    .ok_or_else(delete_error)?;
    let descriptor = rip_target(s, setter + 0x46, 7)?;
    let type_id = s.read_usize(descriptor + 24).ok_or_else(delete_error)?;
    let ty = leaf(s, type_id, 0xe, 4)?;
    if s.read_usize(descriptor) != Some(0)
        || s.read_usize(descriptor + 8) != Some(0xb0)
        || s.read_usize(descriptor + 16) != Some(8)
        || ty.len() != 4
        || ty[0].text != "mov rax,rcx"
        || !ty[1].text.starts_with("movups xmm0,[")
        || ty[1].target != Some(key)
        || ty[2].text != "movups [rcx],xmm0"
        || ty[3].text != "ret"
    {
        return Err(fail(
            "current Delete registration table size, alignment or TypeId",
        ));
    }
    let table = published_delete_table(s, setter, 322)?;
    let entry = s.read_usize(table + 0x28).ok_or_else(delete_error)?;
    let target = leaf(s, entry, 5, 1)?
        .first()
        .filter(|line| line.text.starts_with("jmp ") && line.len == 5)
        .and_then(|line| line.target)
        .ok_or_else(delete_error)?;
    pinned(
        s,
        target,
        0xc6,
        pick(p, "c5065fbf5c0d572457ec5a06b2511092bd497b13aeffc9194f583a6eaadb791d"),
    )
    .ok_or_else(delete_error)?;
    let owner = call(s, reply.dispatcher, 0x4f).ok_or_else(delete_error)?;
    pinned(
        s,
        owner,
        0x25,
        "855391102d0c92c73d01d8adca1f4621c5a197ead2b4c15c851e84580d210058",
    )
    .ok_or_else(delete_error)?;
    let app_scope = call(s, owner, 8).ok_or_else(delete_error)?;
    let retained_store = call(s, owner, 0x10).ok_or_else(delete_error)?;
    if call(s, target, 0x25) != Some(app_scope) || call(s, target, 0x2d) != Some(retained_store) {
        return Err(fail(
            "current Delete Store owner disagrees with ordinary Reply",
        ));
    }
    Ok(DeleteService {
        abi: DeleteAbi::Tuple,
        getter,
        wrapper,
        entry,
    })
}

fn rip_target(s: &ReferenceScan<'_, '_>, start: usize, bytes: usize) -> Result<usize, String> {
    leaf(s, start, bytes, 1)?
        .first()
        .and_then(|line| line.target)
        .ok_or_else(delete_error)
}
