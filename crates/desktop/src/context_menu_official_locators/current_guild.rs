//! Phoenix 2.0.101989 guild channel conversion boundaries.
use super::*;
use crate::native_layout_read::{call, pinned, pinned_call};

/// Digests that differ between signed builds. 2.0.102170 keeps every size,
/// call offset and instruction checked below; only relocated bodies differ.
struct Profile {
    builder: &'static str,
    inline: &'static str,
    grouped: &'static str,
    fallback: &'static str,
}

const PHOENIX_101989: Profile = Profile {
    builder: "ec9866243fba28cff8a2480dac7df09064e296f904298951f8aee356e2ef7fda",
    inline: "016e7b96a0ef0f232b074f7a743554eb0305166d9c5b42a89e99aa23a3ed1d1f",
    grouped: "1af60800c35a91a4d3364e0f2bbb9052eafff069ef2615a30ed776d747a73cbe",
    fallback: "5aecbfd86f91c664cada2f69fe1669a546c32d9b6073309a6d0850b8db1139ff",
};

const PHOENIX_102170: Profile = Profile {
    builder: "84696c934840b8f18c88ff50158b9084d5f59846986d8b947c38e53762a235eb",
    inline: "374b07730373a1cf243fa76286273345ad3fd45c60d44acce763706c8b9e92cd",
    grouped: "58db1b1765d3f44c0f60b19587dc697b10d08d56211e9efdc5894159e7978a23",
    fallback: "6fe673cb11b507d94551b3a0739241de8c861858edfc23df6446dd85c8802573",
};

pub(super) fn verify_guild_channel_menu(
    s: &ReferenceScan<'_, '_>,
    menu: &Metadata,
    group_converter: usize,
) -> Result<[(usize, usize, i32); 3], String> {
    let Insertion::Grow(grow) = menu.insertion else {
        return Err(fail("guild menu requires native inline item storage"));
    };
    if Abi::of(s) != Abi::Win64 || s.pointer_width != 8 || menu.item_bytes != 0x220 {
        return Err(fail("current guild menu layout"));
    }

    // Copy Channel ID and Edit Channel are now separate literals. Require
    // both in their respective owners, connected by the native fallback call.
    let mut candidates = Vec::new();
    for anchor in s.find_bytes(b"Copy Channel IDCOPY_ID_CHANNEL") {
        for r in s.code_refs(anchor..anchor + 1) {
            if r.line.addr.checked_sub(r.function) != Some(0x1c61)
                || r.line.target != Some(anchor)
            {
                continue;
            }
            for profile in [&PHOENIX_101989, &PHOENIX_102170] {
                if pinned(s, r.function, 0x25a0, profile.builder).is_some() {
                    candidates.push((r.function, profile));
                }
            }
        }
    }
    let [(builder, p)] = candidates[..] else {
        return Err(fail(&format!(
            "current guild channel builder: {} candidates",
            candidates.len()
        )));
    };
    let lines = body(s, builder, 0x25a0)?;
    // The branch to the fallback precedes these stack stores. It forwards
    // R15 and RSI directly, so only the two local conversions use this slot.
    need(
        &lines,
        &[
            "mov rsi,rdx",
            "mov r15,rcx",
            "mov [rbp+1CF8h],r15",
            "mov [rbp+1C98h],rsi",
            "lea rdx,[rbp+1C98h]",
            "mov [rsp+20h],rsi",
        ],
        "current guild channel lookup and copy source",
    )?;
    let lookup = pinned_call(
        s,
        builder,
        0x121,
        0x33,
        "c69d063c8ad7f14bd2bcdaef3b99b1558d250e82523f3665234d683d0c18923c",
    )
    .ok_or_else(|| fail("guild channel lookup"))?;

    // Each converter moves its entire owned aggregate (four or nine groups
    // plus a final optional Vec). Both consume the groups using chat's extend,
    // copy, grow and Vec drop paths and return all three words through RCX.
    let convert = |offset, digest, input_size, drop_len, drop_digest| {
        let converter = pinned_call(s, builder, offset, 0x241, digest)?;
        let cleanup = pinned_call(s, converter, 0x20b, drop_len, drop_digest)?;
        let copy = call(s, menu.flatten_groups, 0x111)?;
        let drop_vec = call(s, menu.build, 0x2e2d)?;
        let site = builder + offset;
        if !lines.windows(3).any(|w| {
            w[0].text == "lea rdx,[rbp+12D0h]"
                && w[1].text == "mov rcx,[rbp+1CF8h]"
                && w[2].addr == site
                && w[2].target == Some(converter)
        }) || call(s, converter, 0x55)? != copy
            || call(s, converter, 0x17d)? != grow
            || call(s, converter, 0x19a)? != copy
            || call(s, converter, 0x1db)? != call(s, menu.flatten_groups, 0x152)?
            || call(s, converter, 0xc7)? != drop_vec
            || call(s, converter, 0x1f3)? != drop_vec
            || call(s, converter, 0xe3)? != call(s, cleanup, 0x31)?
        {
            return None;
        }
        // Any still-owned optional group takes the same Vec release path.
        let release = body(s, cleanup, drop_len).ok()?;
        let tail = release.last()?;
        if !tail.text.starts_with("jmp ") || tail.target != Some(drop_vec) {
            return None;
        }
        let finish = body(s, converter, 0x241).ok()?;
        need(
            &finish,
            &[
                input_size,
                "imul rcx,r12,220h",
                "mov r8d,220h",
                "mov [rax+10h],rcx",
                "movups [rax],xmm0",
            ],
            "guild conversion output",
        )
        .ok()?;
        Some((site, converter, 0x1c98))
    };
    let inline = convert(
        0x15e2,
        p.inline,
        "mov r8d,90h",
        0x5a,
        "b698c3560386714562fdfa3f6d92938f1eb8d9ab622dabcaab79f27b010927bf",
    )
    .ok_or_else(|| fail("guild four-group aggregate conversion"))?;
    let grouped = convert(
        0x2488,
        p.grouped,
        "mov r8d,108h",
        0x60,
        "e0709e2524a56cabda8ebb15398027debf55cf4b7b45d3d081c13273e4250a15",
    )
    .ok_or_else(|| fail("guild nine-group aggregate conversion"))?;

    let fallback = pinned_call(
        s,
        builder,
        0x15d,
        0x37e9,
        p.fallback,
    )
    .ok_or_else(|| fail("guild fallback builder"))?;
    if !lines.windows(5).any(|w| {
        w[0].text == "mov rcx,r15"
            && w[1].text == "mov rdx,rsi"
            && w[4].addr == builder + 0x15d
            && w[4].target == Some(fallback)
    }) {
        return Err(fail("guild fallback channel and output forwarding"));
    }
    let lines = body(s, fallback, 0x37e9)?;
    need(
        &lines,
        &[
            "mov r12,rcx",
            "mov [rbp+1768h],rdx",
            "lea rdx,[rbp+1768h]",
            "lea rdx,[rbp+10D0h]",
            "mov [rdx+10h],rax",
            "movaps [rdx],xmm0",
            "mov rax,r12",
        ],
        "guild fallback channel and owned Vec",
    )?;
    let edit = b"Edit ChannelEDIT_CHANNELch-edit";
    let site = fallback + 0x2247;
    if !lines.iter().any(|l| {
        l.addr == fallback + 0x14a3
            && l.target.and_then(|t| s.read(t, edit.len())) == Some(edit.as_slice())
    }) || call(s, fallback, 0x91) != Some(lookup)
        || call(s, fallback, 0x21f1) != Some(grow)
        || call(s, fallback, 0x2247) != Some(group_converter)
        || !lines
            .windows(2)
            .any(|w| w[0].text == "mov rcx,r12" && w[1].addr == site)
    {
        return Err(fail(
            "guild fallback does not return the verified Group DM conversion",
        ));
    }
    Ok([inline, grouped, (site, group_converter, 0x1768)])
}
