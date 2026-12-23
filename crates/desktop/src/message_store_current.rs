//! Phoenix 101989 cached Reply projections. No Store access happens here.
//! The dispatcher now releases the Store inline, the read wrapper has moved,
//! and the cached guild map uses a larger entry. All addresses below must
//! match complete reviewed bodies AND the corresponding typed caller edges.
use super::*;
use crate::message_actions::official_locators::{ReplyAbi, SnapshotAbi};
use crate::native_layout_read::{call, pinned};

#[rustfmt::skip]
const BODIES:&[(usize,usize,&str)] = &[
    (0x5f29f58, 0x505, "7b7b97ae2a0fd4e22b7754d5d87a73142ba229ecd89fdd47f498e2c3aceba338"),
    (0x6172ba3, 0x25, "855391102d0c92c73d01d8adca1f4621c5a197ead2b4c15c851e84580d210058"),
    (0x6246efd, 0x7c, "bb6a53227c70322f300ffe31027f949027242a1dd01100aca53fe0035f1d5e6e"),
    (0xd1413d0, 0x4f, "fa386d6625c5710eff34b6f7f40cdf3ba91a474e374613b878477ac26fbd9bec"),
    (0x40ff, 0x49, "8fbc5e3fcf73bdd098f7773ce83670aebb1d444f055070ea5976b0f24dca70f3"),
    (0xd35ac60, 0xe2, "1dd4467d1e4bde26e8ca4ab3d3a2f7dde674d424ecaa210f663b62154fd06be4"),
    (0xc59c5b0, 0x208, "32649951905c8db296895f380ddd390bfe9bee76ed4783e4715bfe0fd3643228"),
    (0xc8338a0, 0x1ee, "f46e1181778c19ba92af780960c6af65ee75bc0582ebdc0c1699c1e35642ba2b"),
    (0xd35aeb0, 0xfe, "9d0467fdf2789a70e4b341f7bd9dafcda7e769a9a6fe2a38ad7b1ed9b535a78a"),
    (0x10912050, 0x12f, "a26c2767847c4c354f47172df28abee00e3901dcb738da2ca9dd978c30d11e53"),
    (0x13f4d935, 0x54, "2a3287bbbdbcb01b179ea248828c2550f24b248d8b4715b185bda0231a2aac57"),
    (0xc2e7500, 0x129, "b1daf6d717374280ef72a06f598a95f93c471ca5d0741f2ce045462d12cbeac7"),
    (0xd314a30, 0xf4, "d5c5c1c451b222e245591a94948178c5d62b2a6246e0077d609f762136575e62"),
    (0x108600ee, 0xde, "5f93ea953cd52fe9062355829fa3ad5a7c2c8fb62e02bde39ce5c5642d720f3f"),
    (0xcc1e880, 0x2bc, "35655f3d6d6f421415d5511ecec7ec400c2dc33a417f2e591b5f9ff690206206"),
    (0x6dbce40, 0x1ba, "a198a75e015551545e6821b9e00ffae6bd93984e15712ed98a79679f1f37f0fd"),
    (0x11a5d6d0, 0x133, "881823f253ca6dc3b3814375a7868f553adbb0ad3a0995261c200a53d7a8533e"),
    (0xcc552e0, 0x33, "c69d063c8ad7f14bd2bcdaef3b99b1558d250e82523f3665234d683d0c18923c"),
    (0xca97870, 0x139, "b29b61f6abbdc39aeceabe00f39c85fff4ad6219b708d334b1a94eb3c1654836"),
    (0xbc88610, 0x10e, "19c9f8ed5dfe0463115f14cc8d3a82081ff3652b7c2526b5aad4a1be3299fb3c"),
    (0xbc88900, 0x127, "a0000091c750139e818a05041ce03d6cb95264ef7b31af0df8e2658c46267ce2"),
    (0xca99f60, 0x49, "9bb5ae7cad133e22ee9ceeb43ed18f1731b85a02721bc784a8bf199baac7e7b1"),
    (0xca99e50, 0x10d, "40df964bfabcdeb5ece8426be7e7793be29e8464738eaf6de71cf262bcef40a5"),
];

pub(super) fn locate(s: &ReferenceScan<'_, '_>, reply: &ReplyMetadata) -> Result<Metadata, String> {
    let base = s
        .pdata
        .ok_or_else(|| fail("missing current PE unwind information"))?
        .0;
    base.checked_add(0x15000000)
        .ok_or_else(|| fail("current cache address overflow"))?;
    let at = |rva| base + rva;
    if reply.abi != ReplyAbi::Tuple
        || reply.snapshot.abi != SnapshotAbi::ViewApp
        || reply.dispatcher != at(0x5f29f58)
        || call(s, reply.dispatcher, 0x80) != Some(reply.snapshot.getter)
        || call(s, reply.dispatcher, 0xb7) != Some(reply.snapshot.drop)
    {
        return Err(fail("current Reply and cache caller disagree"));
    }
    for &(rva, len, sha) in BODIES {
        if pinned(s, at(rva), len, sha).is_none() {
            return Err(fail(&format!(
                "current cached Reply owner changed at {rva:#x}"
            )));
        }
    }
    let edges = &[
        // Ordinary dispatcher retains the Store, borrows a guard, looks up the
        // channel, releases the guard, then decrements its own Arc.
        (0x5f29f58, 0x4f, 0x6172ba3),
        (0x6172ba3, 8, 0x6246efd),
        (0x6172ba3, 0x10, 0xa3cbf90),
        (0x5f29f58, 0xd2, 0xc845b20),
        (0x5f29f58, 0xee, 0xcc552e0),
        (0x5f29f58, 0x4b2, 0x40ff),
        (0x5f29f58, 0x4ed, 0xd1413d0),
        // Independent nonblocking reads use the same +7e8 owner, +10 lock
        // and optional 32-byte guard. The pending branch drops the guard and
        // returns None; the blocking native read is never called by Embercord.
        (0xc59c5b0, 0x68, 0xd35aeb0),
        (0xc8338a0, 0x38, 0xd35aeb0),
        (0xd35aeb0, 0x3b, 0x10912050),
        (0xd35aeb0, 0xa1, 0xc2e7500),
        (0xd35aeb0, 0xe5, 0x13f4d935),
        (0xd35aeb0, 0xf7, 0xd314a30),
        (0xd35ac60, 0x8e, 0xc2e7500),
        // Data and lock-relative views agree on Channel and Guild. The
        // member lookup takes the guild value (+8 within the 3c8 entry)
        // plus 288. Native roles traversal uses the same member's +38/+40.
        (0x108600ee, 0x2e, 0xc845b20),
        (0x108600ee, 0x40, 0xcc552e0),
        (0x108600ee, 0x71, 0xbc88610),
        (0xcc1e880, 0x145, 0xbc88900),
        (0x6dbce40, 0x4f, 0xc845b20),
        (0x6dbce40, 0x149, 0xca99f60),
        (0x11a5d6d0, 0x103, 0xca99f60),
        (0xca99f60, 8, 0xca99e50),
        (0xcc552e0, 8, 0xca97870),
        (0xbc88900, 0x3a, 0xece8c8c),
        (0xbc88900, 0xa8, 0x12a8bb0),
        (0x6dbce40, 0x83, 0xece8c8c),
        (0x6dbce40, 0xfc, 0x12a8bb0),
    ];
    if edges
        .iter()
        .any(|&(from, offset, to)| call(s, at(from), offset) != Some(at(to)))
    {
        return Err(fail("current cached Reply ownership or lookup changed"));
    }
    // Both registered, single-Arc owners use this exact drop leaf. Its
    // last-owner arm must jump to the dispatcher's own slow destructor.
    let drop = at(0x7b1b0);
    for table in [0x141109c8, 0x14115b68] {
        if s.read_usize(at(table)) != Some(drop)
            || s.read_usize(at(table + 8)) != Some(8)
            || s.read_usize(at(table + 16)) != Some(8)
        {
            return Err(fail("current Store Arc owner table changed"));
        }
    }
    let release = leaf(s, drop, 15, 5)?;
    if s.read(drop, 9) != Some(&[0x48, 0x8b, 1, 0xf0, 0x48, 0xff, 8, 0x75, 5])
        || release.len() != 5
        || release[3].target != Some(at(0xd1413d0))
        || release[4].text != "ret"
        || s.read(at(0xa3cbf90), 5) != Some(&[0x48, 0x8d, 0x41, 0x20, 0xc3])
    {
        return Err(fail("current Store retain/release pairing changed"));
    }
    let wrapper = leaf(s, at(0xc845b20), 19, 4)?;
    if wrapper.len() != 4
        || wrapper[0].text != "mov rax,[rdx]"
        || wrapper[1].text != "mov rdx,[rax+7E8h]"
        || wrapper[2].text != "add rdx,10h"
        || !wrapper[3].text.starts_with("jmp ")
        || wrapper[3].target != Some(at(0xd35ac60))
    {
        return Err(fail("current Store lock wrapper changed"));
    }
    let read = body(s, at(0xd35aeb0), 0x100)?;
    let pending = read
        .iter()
        .find(|line| line.text == "cmp qword ptr [rdi+0BD90h],0")
        .ok_or_else(|| fail("pending guard changed"))?;
    need(
        &read,
        &[
            "mov byte ptr [rsi+18h],0FFh",
            "mov [rsi],rax",
            "mov [rsi+18h],rdx",
            "lock cmpxchg [rdi],rcx",
        ],
        "nonblocking guard representation",
    )?;
    let dispatcher = body(s, reply.dispatcher, 0x600)?;
    let location = dispatcher
        .iter()
        .find(|l| l.addr == reply.dispatcher + 0xbd)
        .and_then(|l| l.target)
        .filter(|&p| location(s, p))
        .ok_or_else(|| fail("current Reply read location changed"))?;
    let (channel_debug, channel_json) = channel_schema(s)?;
    let (member_serializer, roles_witness) = member_schema(s)?;
    Ok(Metadata {
        owner_get: at(0x6172ba3),
        owner_drop: drop,
        read_wrapper: at(0xc845b20),
        try_read: at(0xd35aeb0),
        read_drop: at(0xc2e7500),
        tracker_try: at(0x10912050),
        tracker_drop: at(0xd314a30),
        raw_try: at(0x13f4d935),
        location,
        owner_state: 0x7e8,
        lock_offset: 0x10,
        state_offset: 0x10,
        guard_bytes: 32,
        none_offset: 24,
        none: 0xff,
        pending_offset: 0xbd90,
        pending_witness: pending.addr,
        channel_lookup: at(0xcc552e0),
        channels: 0x3af0,
        channel_id: 0x58,
        guild_tag: 0,
        guild_id: 8,
        channel_debug,
        channel_json,
        guild_lookup: at(0xbc88900),
        guilds: 0xbde8,
        member_lookup: at(0xca99f60),
        members: 0x288,
        roles_pointer: 0x38,
        roles_length: 0x40,
        member_serializer,
        roles_witness,
    })
}
