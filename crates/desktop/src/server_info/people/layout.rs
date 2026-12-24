//! String, user, and membership layout witnesses. Never call the serializers.

use crate::{
    message_actions::official_store::Metadata,
    native_layout_read::{call, pinned},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Line};

pub(super) const MEMBER_USER: usize = 0x48;
pub(super) const MEMBER_NICK: usize = 0x50;
pub(super) const MEMBER_AVATAR: usize = 0x60;
pub(super) const USER_NAME: usize = 0x18;
pub(super) const USER_ID: usize = 0x28;
pub(super) const USER_GLOBAL: usize = 0x30;
pub(super) const USER_AVATAR: usize = 0x40;
pub(super) const USER_DISCRIMINATOR: usize = 0x86;
pub(super) const ARC_STR_HEADER: usize = 0x10;
pub(super) const USERS: usize = 0x3a90;

const USER: &[u8] = b"Useridusernamediscriminatorglobal_nameavatarbotsystempublic_flags";
const MEMBER: &[u8] = b"Memberuseruser_idnickavatarrolesjoined_atpremium_since";

pub(super) fn verify(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Result<(), String> {
    (x86::Abi::of(scan) == x86::Abi::Win64 && verify_shared_fields(scan, store).is_some())
        .then_some(())
        .ok_or_else(|| "official Server Info user/member layout changed".into())
}

pub(super) fn user_lookup(
    scan: &ReferenceScan<'_, '_>,
    store: &Metadata,
    build: &super::Build,
) -> Option<usize> {
    if store.state_offset != 0x10 {
        return None;
    }
    let mut avatar = Vec::new();
    let mut alternate_avatar = Vec::new();
    for reference in scan.code_refs(store.member_lookup..store.member_lookup + 1) {
        if !reference.line.text.starts_with("call ") {
            continue;
        }
        let Some(caller) = body(scan, reference.function, 0x4000) else {
            continue;
        };
        if !has(&caller, "cmp qword ptr [rax+60h],0")
            || !caller.iter().any(|line| is_call(line, store.read_wrapper))
        {
            continue;
        }
        for lines in caller.windows(6) {
            if lines[0].text == "add r12,3AA0h"
                && lines[2].text == "mov rcx,r12"
                && lines[3].text == "mov rdx,r13"
                && lines[4].text.starts_with("call ")
            {
                avatar.extend(lines[4].target);
            }
            if lines[0].text == "mov ecx,3AA0h"
                && lines[1].text == "add rcx,[rbp+788h]"
                && lines[2].text == "lea rdx,[rbp+7B0h]"
                && lines[3].text.starts_with("call ")
            {
                alternate_avatar.extend(lines[3].target);
            }
        }
    }
    avatar.sort_unstable();
    avatar.dedup();
    alternate_avatar.sort_unstable();
    alternate_avatar.dedup();
    let [getter] = avatar.as_slice() else {
        return None;
    };
    if alternate_avatar.as_slice() != [*getter] {
        return None;
    }

    // Both UI readers pass the map on the same lock plus 3aa0. The whole
    // getter and dense index selector pin the stride, bounds, key comparison,
    // null returns, and the absence of mutation or service calls. The getter
    // is byte-identical in every supported build; the index is per build.
    pinned(
        scan,
        *getter,
        0x33,
        "6dd2abf2a7df01fef6b8a8cf3916b16c028d5f5525b0f552fe0da292ea08b4f9",
    )?;
    let index = call(scan, *getter, 8)?;
    pinned(scan, index, 0x139, build.index)?;
    (call(scan, index, 0x38)? == call(scan, store.guild_lookup, 0x3a)?
        && call(scan, index, 0xa2)? == call(scan, store.guild_lookup, 0xa8)?)
    .then_some(*getter)
}

fn is_call(line: &Line, target: usize) -> bool {
    line.text.starts_with("call ") && line.target == Some(target)
}

fn verify_shared_fields(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Option<()> {
    let member = body(scan, store.member_serializer, 0x1000)?;
    let member_user = field(scan, &member, MEMBER, 6, "lea r9,[rdi+48h]", true)?;
    let member_nick = field(scan, &member, MEMBER, 17, "lea r9,[rdi+50h]", true)?;
    let member_avatar = field(scan, &member, MEMBER, 21, "lea r9,[rdi+60h]", true)?;
    let roles = field(scan, &member, MEMBER, 27, "lea r9,[rdi+30h]", true)?;
    if member_nick != member_avatar
        || !member.iter().any(|line| line.addr == store.roles_witness)
        || roles == member_nick
    {
        return None;
    }

    let member_user = serializer_value(scan, member_user)?;
    let user_writer = member_user.windows(5).find_map(|lines| {
        (lines[0].text == "mov rdx,[rdx]"
            && lines[1].text == "test rdx,rdx"
            && lines[2].text.starts_with("je ")
            && lines[3].text == "lea rcx,[rbp+90h]"
            && lines[4].text.starts_with("call "))
        .then_some(lines[4].target)
        .flatten()
    })?;
    let user = body(scan, user_writer, 0x1000)?;
    field(scan, &user, USER, 4, "lea rdx,[rdi+28h]", false)?;
    let username = field(scan, &user, USER, 6, "lea rdx,[rdi+18h]", false)?;
    let discriminator = field(scan, &user, USER, 14, "lea rdx,[rdi+86h]", false)?;
    let global_name = field(scan, &user, USER, 27, "lea rdx,[rdi+30h]", false)?;
    let avatar = field(scan, &user, USER, 38, "lea r9,[rdi+40h]", true)?;
    if avatar != member_avatar {
        return None;
    }

    let username = body(scan, username, 0x300)?;
    let optional = serializer_value(scan, avatar)?;
    let discriminator = body(scan, discriminator, 0x300)?;
    (optional.first()?.addr == global_name
        && sequence(&username, &["mov rbx,[rdx]", "mov rdi,[rdx+8]"])
        && has(&username, "add rbx,10h")
        && sequence(&optional, &["mov r14,[rdx]", "test r14,r14"])
        && has(&optional, "mov rdi,[rdx+8]")
        && has(&optional, "add r14,10h")
        && sequence(&discriminator, &["movzx r8d,byte ptr [rdx]", "cmp r8,0FFh"])
        && has(&discriminator, "inc rdx"))
    .then_some(())
}

fn body(scan: &ReferenceScan<'_, '_>, address: usize, max: usize) -> Option<Vec<Line>> {
    let (begin, end) = scan.function_bounds(address)?;
    (begin == address && end > begin && end - begin <= max && scan.is_code(begin)).then_some(())?;
    Some(x86::disasm(
        scan.read(begin, end - begin)?,
        begin,
        usize::MAX,
    ))
}

fn has(body: &[Line], text: &str) -> bool {
    body.iter().any(|line| line.text == text)
}

fn sequence(body: &[Line], expected: &[&str]) -> bool {
    body.windows(expected.len()).any(|lines| {
        lines
            .iter()
            .map(|line| line.text.as_str())
            .eq(expected.iter().copied())
    })
}

/// A field either goes directly with its label in r9 or immediately follows the
/// named map key emission. Require the complete concatenated schema at each xref.
fn field(
    scan: &ReferenceScan<'_, '_>,
    body: &[Line],
    schema: &[u8],
    offset: usize,
    value: &str,
    inline: bool,
) -> Option<usize> {
    let mut found = body.iter().enumerate().filter_map(|(index, line)| {
        let schema_at = line.target?.checked_sub(offset)?;
        (line.text.starts_with("lea rdx,[") && scan.read(schema_at, schema.len())? == schema)
            .then_some(())?;
        let neighbors = body.get(index.checked_sub(2)?..index.checked_add(9)?)?;
        if inline {
            (neighbors[0].text == value && neighbors[5].text.starts_with("call "))
                .then_some(neighbors[5].target?)
        } else {
            (neighbors[7].text == value && neighbors[10].text.starts_with("call "))
                .then_some(neighbors[10].target?)
        }
    });
    let target = found.next()?;
    found.next().is_none().then_some(target)
}

fn serializer_value(scan: &ReferenceScan<'_, '_>, wrapper: usize) -> Option<Vec<Line>> {
    let wrapper = body(scan, wrapper, 0x200)?;
    let tail = wrapper.windows(6).find_map(|lines| {
        (lines[0].text == "mov rcx,rdi"
            && lines[1].text == "mov rdx,rsi"
            && lines[2].text == "add rsp,80h"
            && lines[3].text == "pop rdi"
            && lines[4].text == "pop rsi"
            && lines[5].text == "pop rbp")
            .then_some(lines[5].addr + lines[5].len)
    })?;
    let target = wrapper
        .iter()
        .find(|line| line.addr == tail && line.text.starts_with("jmp "))?
        .target?;
    body(scan, target, 0x300)
}
