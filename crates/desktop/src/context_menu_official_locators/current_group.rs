//! Immutable Group DM menu evidence for the current Win64 Item layout.
use super::*;
use crate::native_layout_read::pinned;
use iced_x86::{Decoder, DecoderOptions, InstructionInfoFactory, OpAccess, Register};

const GROUP: &[u8] = b"Leave GroupLEAVE_GROUP_DMCopy Channel IDCOPY_ID_CHANNEL";
const GROUP_LEN: usize = 0xe5e;
const CONVERTER_LEN: usize = 0x2b6;

/// Exact body digests per signed build. 2.0.102170 keeps every size, offset
/// and operand checked below; only relocated bodies differ.
struct Profile {
    group: &'static str,
    converter: &'static str,
    copy_item: &'static str,
    leave: &'static str,
    style: &'static str,
}

const PHOENIX_101989: Profile = Profile {
    group: "d521dd6e1a9177e6d525bd2c47e5644f70f50dc833838a476b907aa8c77b462a",
    converter: "b128778ab988e8f53fb309ab81a57f9f6759e563b910531f5a16cfde600b35f9",
    copy_item: "2f1c94b2f969a51fc881d4084fc2393a1cac24a735f688893d2ab8460a2cc402",
    leave: "9a16115f911673cf0d048c3d2a52030ca39cdf2ae3dd8b8fb57c347ce29bc3cc",
    style: "6cb60ac207658396960f7dfcc1e09f00352c03f940e8e01e27b140c28263eb9e",
};

const PHOENIX_102170: Profile = Profile {
    group: "8cd7e0db81e6c0d300b26be5f876105df75703a2a78945ab09ae264c8f08640e",
    converter: "ad8b546c143f5e66485ef43630ed03fa5fd9106b561f75b6641e0b065a70e4f2",
    copy_item: "02066029f8b318df28366b32bf9ebceddc6cdf25536a0b89647604cddb4a699f",
    leave: "9d5144ed6eb7b5b13ba3c59c73f434315b3ecfce39868e70bcb8ab189813055f",
    style: "da6d5eef970aa1f174149f14313681b3ff21701514d7b34133d64561748665f0",
};

fn builder(
    s: &ReferenceScan<'_, '_>,
    menu: &Metadata,
) -> Result<(&'static Profile, usize, usize, Vec<Line>), String> {
    if Abi::of(s) != Abi::Win64
        || menu.item_bytes != 0x220
        || !matches!(menu.insertion, Insertion::Grow(_))
    {
        return Err(fail("current Group DM item layout"));
    }
    let mut groups = Vec::new();
    for anchor in s.find_bytes(GROUP) {
        for reference in s.code_refs(anchor..anchor + 1) {
            if reference.line.addr == reference.function + 0xad1
                && reference.line.text.starts_with("lea rax,")
                && reference.line.target == Some(anchor)
            {
                for profile in [&PHOENIX_101989, &PHOENIX_102170] {
                    if pinned(s, reference.function, GROUP_LEN, profile.group).is_some() {
                        groups.push((reference.function, anchor, profile));
                    }
                }
            }
        }
    }
    groups.sort_unstable_by_key(|&(entry, anchor, _)| (entry, anchor));
    groups.dedup_by_key(|&mut (entry, anchor, _)| (entry, anchor));
    let [(entry, anchor, profile)] = groups[..] else {
        return Err(fail(&format!(
            "current Group DM builder and labels: {} candidates",
            groups.len()
        )));
    };
    Ok((profile, entry, anchor, body(s, entry, GROUP_LEN)?))
}

fn at(lines: &[Line], entry: usize, offset: usize) -> Result<&Line, String> {
    let address = entry + offset;
    lines
        .binary_search_by_key(&address, |line| line.addr)
        .map(|index| &lines[index])
        .map_err(|_| fail("current Group DM instruction boundary"))
}

fn direct(lines: &[Line], entry: usize, offset: usize) -> Result<usize, String> {
    let line = at(lines, entry, offset)?;
    line.target
        .filter(|_| line.len == 5 && line.text.starts_with("call "))
        .ok_or_else(|| fail("current Group DM direct call"))
}

fn fixed_register(
    s: &ReferenceScan<'_, '_>,
    lines: &[Line],
    from: usize,
    until: usize,
    register: Register,
) -> Result<(), String> {
    let mut info = InstructionInfoFactory::new();
    for line in lines.iter().filter(|l| from < l.addr && l.addr < until) {
        let bytes = s
            .read(line.addr, line.len)
            .ok_or_else(|| fail("current Group DM operand"))?;
        let instruction =
            Decoder::with_ip(64, bytes, line.addr as u64, DecoderOptions::NONE).decode();
        if instruction.is_invalid()
            || instruction.len() != line.len
            || info.info(&instruction).used_registers().iter().any(|r| {
                r.register().full_register() == register
                    && !matches!(r.access(), OpAccess::Read | OpAccess::CondRead)
            })
        {
            return Err(fail("current Group DM argument register was overwritten"));
        }
    }
    Ok(())
}

pub(super) fn verify_group_dm_menu(
    s: &ReferenceScan<'_, '_>,
    menu: &Metadata,
) -> Result<(usize, usize), String> {
    let (p, entry, anchor, lines) = builder(s, menu)?;
    let site = entry + 0xdda;
    let Insertion::Grow(grow) = menu.insertion else {
        return Err(fail("current Group DM grow routine"));
    };

    // The builder keeps the second argument in RDI through both the native
    // Copy Channel ID capture and the terminal conversion. Check subregisters
    // as well and require the copy constructor to consume the fifth argument.
    let copy_item = direct(&lines, entry, 0xd1f)?;
    if at(&lines, entry, 0x2f)?.text != "mov rdi,rdx"
        || at(&lines, entry, 0xc7d)?.target != Some(anchor + 25)
        || at(&lines, entry, 0xcd1)?.target != Some(anchor + 40)
        || at(&lines, entry, 0xd09)?.text != "mov [rsp+20h],rdi"
        || pinned(
            s,
            copy_item,
            0x7c,
            p.copy_item,
        )
        .is_none()
    {
        return Err(fail("current Group DM Copy Channel ID source"));
    }
    let copy_item_lines = body(s, copy_item, 0x7c)?;
    need(
        &copy_item_lines,
        &[
            "mov rdi,[rbp+1E0h]",
            "mov rcx,rdi",
            "mov qword ptr [rsi],2",
            "lea rcx,[rsi+20h]",
            "mov r8d,1F0h",
        ],
        "current Group DM Copy Channel ID capture",
    )?;
    fixed_register(s, &lines, entry + 0x2f, site, Register::RDI)?;

    // The sret pointer survives a temporary reuse of R13 through its spill.
    // The local Vec header copies capacity and pointer together, and length
    // from the same builder Vec. Its guarded append shares chat's grow-one.
    if at(&lines, entry, 0x32)?.text != "mov r13,rcx"
        || at(&lines, entry, 0x236)?.text != "mov [rbp+10C8h],r13"
        || at(&lines, entry, 0xa37)?.text != "mov r13,[rbp+10C8h]"
        || at(&lines, entry, 0xdd7)?.text != "mov rcx,r13"
        || direct(&lines, entry, 0xd69)? != grow
    {
        return Err(fail("current Group DM output pointer or append growth"));
    }
    fixed_register(s, &lines, entry + 0xa37, site, Register::R13)?;
    need(
        &lines,
        &[
            "mov rax,[rbp+10F8h]",
            "lea rdx,[rbp+0C70h]",
            "mov [rdx+10h],rax",
            "movups xmm0,[rbp+10E8h]",
            "movaps [rdx],xmm0",
            "mov rax,r13",
        ],
        "current Group DM owned Vec argument",
    )?;

    let wrapper = direct(&lines, entry, 0xdda)?;
    let jump = leaf(s, wrapper, 5, 1, &[], "current Group DM conversion jump")?;
    let conversion = one(
        &jump
            .iter()
            .filter_map(|line| {
                (line.len == 5 && line.text.starts_with("jmp "))
                    .then_some(line.target)
                    .flatten()
            })
            .collect::<Vec<_>>(),
        "current Group DM conversion jump",
    )?;
    pinned(s, conversion, CONVERTER_LEN, p.converter)
        .ok_or_else(|| fail("current Group DM conversion ownership"))?;

    let converted = body(s, conversion, CONVERTER_LEN)?;
    let move_item = direct(&lines, entry, 0xd8a)?;
    let chat_move = direct(&body(s, menu.build, 0x4000)?, menu.build, 0xf74)?;
    if move_item != chat_move
        || direct(&converted, conversion, 0x16e)? != grow
        || direct(&converted, conversion, 0x18b)? != move_item
        || direct(&converted, conversion, 0x145)? != direct(&converted, conversion, 0x267)?
    {
        return Err(fail(
            "current Group DM conversion does not use native Items",
        ));
    }
    need(
        &converted,
        &[
            "mov [rbp+418h],rdx",
            "mov r14,[rdx+10h]",
            "imul rcx,rsi,220h",
            "mov [rbp+430h],rsi",
            "mov [rsi+10h],rax",
            "movups [rsi],xmm0",
            "mov rax,rsi",
        ],
        "current Group DM converted Vec return",
    )?;
    Ok((site, wrapper))
}

pub(super) fn verify_style(
    s: &ReferenceScan<'_, '_>,
    menu: &Metadata,
    contribution: &ContributionMetadata,
) -> Result<(), String> {
    let (p, entry, anchor, lines) = builder(s, menu)?;
    let action = &contribution.action;
    if action.props_offset != 0x20
        || action.props_bytes != 0x1f0
        || action.action_tag != 2
        || at(&lines, entry, 0xb1a)?.target != Some(anchor + 11)
        || at(&lines, entry, 0xb84)?.text != "lea rcx,[rbp+0A50h]"
        || at(&lines, entry, 0xb8b)?.text != "mov rdx,r14"
        || at(&lines, entry, 0xb8e)?.text != "mov r8b,2"
    {
        return Err(fail("current Leave Group action and danger argument"));
    }
    let leave = direct(&lines, entry, 0xb69)?;
    let style = direct(&lines, entry, 0xb91)?;
    pinned(
        s,
        leave,
        0x7c,
        p.leave,
    )
    .ok_or_else(|| fail("current Leave Group Action2 constructor"))?;
    pinned(
        s,
        style,
        0x4e,
        p.style,
    )
    .ok_or_else(|| fail("current Leave Group style setter"))?;
    let constructor = body(s, leave, 0x7c)?;
    let setter = body(s, style, 0x4e)?;
    let props = direct(&constructor, leave, 0x2b)?;
    let with_id = action.with_id;
    let with_id = direct(&body(s, with_id, 0x98)?, with_id, 0x84)?;
    let id = body(s, with_id, 0xc5)?;
    if props != action.props_new
        || direct(&setter, style, 0x40)? != direct(&constructor, leave, 0x4b)?
        || direct(&setter, style, 0x40)? != direct(&id, with_id, 0x85)?
    {
        return Err(fail("current ID and danger props ownership disagreement"));
    }
    // Both paths decode the leading Item tag with the same subtraction and
    // bounds check. Tag 2 selects props at +0x20. Danger is the one-byte field
    // at +0x1ee within props, written before the complete Item move.
    let projection = &[
        "mov rcx,[rdx]",
        "sub rcx,2",
        "cmovae rax,rcx",
        "mov eax,20h",
        "mov eax,30h",
    ];
    need(&id, projection, "current ID action props projection")?;
    need(
        &setter,
        projection,
        "current danger action props projection",
    )?;
    need(
        &setter,
        &["mov [rdx+rax+1EEh],r8b", "mov r8d,220h", "mov rax,rsi"],
        "current Leave Group danger field and Item move",
    )?;
    let init = leaf(
        s,
        props + 0x46,
        6,
        1,
        &[],
        "current danger field initializer",
    )?;
    need(
        &init,
        &["mov [rax+1EEh],dl"],
        "current danger field default",
    )?;
    Ok(())
}
