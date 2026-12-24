//! Current forum menus retain the incoming thread in RBX. One builds six
//! fixed sections. The other maps a dynamic list before flattening it with
//! the ordinary chat converter. Neither converter reads a third argument.
use super::*;

/// Digests that differ between signed builds. 2.0.102170 keeps every size,
/// call offset and instruction checked below; only relocated bodies differ.
struct Profile {
    copy_thread: &'static str,
    map: &'static str,
    fixed: &'static str,
    dynamic: &'static str,
    fixed_finish: &'static str,
}

const PHOENIX_101989: Profile = Profile {
    copy_thread: "882dee02442cd1680f7f72b0dcacf39294b462d2aa82a35426cf5509c09558e3",
    map: "ba706bb2d4b7e84745abc38c03f3b78137a4149ec5bf2e2229816ce67f1715f5",
    fixed: "80ffb82155eb9d6d85f0fda2153cac4012323a4340e0b046e94d08dd221bf8c8",
    dynamic: "8cf3986c78589c7f426e6d1a5d8cc032694b43d34009ed28bc65fa9239e6087f",
    fixed_finish: "749b6b8cb8bb583ab4f23c5809bf698411d1aadb9d3b2b90d901c58ffe004b06",
};

const PHOENIX_102170: Profile = Profile {
    copy_thread: "04f36ad81ae9564bd9e66c7a068b5e675ffd76da7a3dd50415e536d44350148f",
    map: "361d01002ca764bb54938174beed9ad47be207ec64784dbe211b256b7c9fd793",
    fixed: "ab250b47df428ac6466e39517c34385d431cb4a6e9325db838c2929f7ead4a6d",
    dynamic: "5cd0b3d9fe4cb601d5f35cc5a73ed66bf5babe200ee7148d4282660f89a31ab7",
    fixed_finish: "5dbc881d7e40f409c363075b9ba56bbaefd6d16e2b0b787ade7b9e80f4614c39",
};

pub(super) fn verify_forum_post_menus(
    s: &ReferenceScan<'_, '_>,
    menu: &Metadata,
) -> Result<[(usize, usize); 2], String> {
    let Insertion::Grow(grow) = menu.insertion else {
        return Err(fail("current post menu storage"));
    };
    let pinned = |at, len, digest: &str| {
        s.function_bounds(at) == Some((at, at + len))
            && s.read(at, len)
                .is_some_and(|bytes| embercord_core::install::sha256(bytes) == digest)
    };
    let mut copies = Vec::new();
    for anchor in s.find_bytes(b"Copy Thread IDCOPY_ID_THREAD") {
        for r in s.code_refs(anchor..anchor + 1) {
            for profile in [&PHOENIX_101989, &PHOENIX_102170] {
                if pinned(r.function, 179, profile.copy_thread) {
                    copies.push((r.function, profile));
                }
            }
        }
    }
    copies.sort_unstable_by_key(|&(f, _)| f);
    copies.dedup_by_key(|&mut (f, _)| f);
    let [(copy_thread, p)] = copies[..] else {
        return Err(fail(&format!(
            "current Copy Thread ID item: {} candidates",
            copies.len()
        )));
    };
    let callers = |f| {
        s.code_refs(f..f + 1)
            .into_iter()
            .filter_map(|r| {
                (r.line.len == 5 && r.line.target == Some(f) && r.line.text.starts_with("call "))
                    .then_some((r.function, r.line.addr))
            })
            .collect::<Vec<_>>()
    };
    let mut refs = callers(copy_thread);
    refs.sort_unstable();
    let [(map, map_copy), (fixed, fixed_copy)] = *refs.as_slice() else {
        return Err(fail("current post menu parents"));
    };
    if !pinned(
        map,
        2202,
        p.map,
    ) || !pinned(
        fixed,
        2447,
        p.fixed,
    ) || map_copy != map + 0x559
        || fixed_copy != fixed + 0x848
    {
        return Err(fail("current post menu item producers"));
    }
    // The dynamic builder saves its second argument at frame+0x30.
    // The iterator borrows that slot at +0x20 for Copy Thread ID.
    let (dynamic, map_call) = one(&callers(map), "dynamic post menu")?;
    if !pinned(
        dynamic,
        325,
        p.dynamic,
    ) || map_call != dynamic + 0x10d
    {
        return Err(fail("current post menu iterator owner"));
    }
    need(
        &body(s, map, 2202)?,
        &["mov rsi,[rdx+20h]", "mov rdx,[rsi]"],
        "post menu borrowed thread",
    )?;
    let conversion = |owner, size, offset| {
        let lines = checked_body(
            s,
            owner,
            size,
            &["mov rbx,rdx", "mov rsi,rcx", "mov rcx,rsi", "mov rax,rsi"],
            "post menu inputs and output",
        )?;
        calls(&lines)
            .into_iter()
            .find(|&(at, _)| at == owner + offset)
            .ok_or_else(|| fail("post menu return call"))
    };
    let a = conversion(fixed, 2447, 0x919)?;
    let b = conversion(dynamic, 325, 0x11a)?;
    let jump = leaf(s, b.1, 5, 1, &[], "post menu flatten jump")?;
    if !jump.first().is_some_and(|l| {
        l.len == 5 && l.text.starts_with("jmp ") && l.target == Some(menu.flatten_groups)
    }) || menu.item_bytes != 0x220
        || !pinned(
            a.1,
            464,
            p.fixed_finish,
        )
    {
        return Err(fail("post menu output conversion"));
    }
    let fixed_finish = body(s, a.1, 464)?;
    let shared = calls(&body(s, menu.flatten_groups, 416)?);
    let common = |offset, shared_offset| {
        calls(&fixed_finish).into_iter().any(|(site, f)| {
            site == a.1 + offset && shared.contains(&(menu.flatten_groups + shared_offset, f))
        })
    };
    // Same 544-byte separator, storage growth, move and append as chat.
    if !calls(&fixed_finish).contains(&(a.1 + 0x102, grow))
        || !common(0x11f, 0x111)
        || !common(0x160, 0x152)
    {
        return Err(fail("post menu output storage differs from chat"));
    }
    Ok([a, b])
}
