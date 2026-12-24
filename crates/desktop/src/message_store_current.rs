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

// Phoenix 2.0.102170 keeps every body size and call offset of 2.0.101989, but
// most Store bodies moved. The keys stay the reviewed 2.0.101989 RVAs; each
// current address is derived below from a pinned caller or callee edge.
#[rustfmt::skip]
const BODIES_102170:&[(usize,usize,&str)] = &[
    (0x5f29f58, 0x505, "863cab4b13c86f182068d253bfd0da985ffdde2a7cb53b0833b26a701099586e"),
    (0x6172ba3, 0x25, "855391102d0c92c73d01d8adca1f4621c5a197ead2b4c15c851e84580d210058"),
    (0x6246efd, 0x7c, "7fe65bcb2a1d6cb0690f5d8b1e2d95a441b6658af8a47e9afea14105c543a800"),
    (0xd1413d0, 0x4f, "ed9bdcd3690faed7e688db8440e478a3b3a4c270d66df0dee5784721620a4366"),
    (0x40ff, 0x49, "06b03f3cddc5416516d2cd0ed3bf43f6bcf7da570c0504d2c562fbe8c734673d"),
    (0xd35ac60, 0xe2, "3be45879e7ff48b985f9f0efcfaec404c29c4b6231bc52004138f8be3873ed62"),
    (0xc59c5b0, 0x208, "49be72ab3000bf6a4bf6a0ceaa6dc7cc1215b4427048d6cdd4a42b58ab1875a1"),
    (0xc8338a0, 0x1ee, "931f23d2eb613a03b91f9f953bb145a1ad1768fe9abbfb237d6f38a17479e5ae"),
    (0xd35aeb0, 0xfe, "52691118c45554046dcfee3de295e8fea4a2dc8447d89cbf10bdf1d666525b46"),
    (0x10912050, 0x12f, "3127d8bad87d23fe4422d39c4d27d2e7352f6d03b78a4ff6fd93b9adfea0a024"),
    (0x13f4d935, 0x54, "48947da685bb44f797e927c58c73654d9f411bbb65be62c115345386ed496d0a"),
    (0xc2e7500, 0x129, "92573bdf40811e20f0f00ceb1c629cca5319f42215af275953a5694f4b9e3f40"),
    (0xd314a30, 0xf4, "095f32b02c5f641892d956df0c01fb842cfc39906ecdf531c37cd00a58cb765e"),
    (0x108600ee, 0xde, "7cea29e47f0e5ebfe074af67d47d470c8d4ee02564e44785f7b62532c3f2838b"),
    (0xcc1e880, 0x2bc, "017b18ebbfe912d99afb0e498dee5c5b771c13d17a7e4679e55863a467aa62c4"),
    (0x6dbce40, 0x1ba, "34eaec97ef71f3206fd59cecf002f5bc1fd2ced5eda951fb954d12c6a5b55e7c"),
    (0x11a5d6d0, 0x133, "bc0d33265cd991c1780091209dcf7f0345a3a5a71ee23048a91bd56fa210e724"),
    (0xcc552e0, 0x33, "c69d063c8ad7f14bd2bcdaef3b99b1558d250e82523f3665234d683d0c18923c"),
    (0xca97870, 0x139, "d9d5ac3c7ccb9ff925e23058585cdcfc3da88e14c2362df5a21ef7c4d4ba9320"),
    (0xbc88610, 0x10e, "3e6617dfd754638c004ff816b7178c6b148abfbefe0b403aca8393b55108a909"),
    (0xbc88900, 0x127, "f0282d79c8ae2ee85a3c40465d71f3fa9348ee20015a6d03649a08078c7d4675"),
    (0xca99f60, 0x49, "c28391953c53109a92cd1adbc2862f6d9eb4e1a8b60533456d8318cd013e98f0"),
    (0xca99e50, 0x10d, "038ebac74831f051ef7c78b48aaa1f85916c36326fc5a169c0fd812136056b3f"),
];
// Two single-Arc owner registrations that publish the shared drop leaf.
const REGISTRATIONS_102170: [(usize, usize, usize, &str); 2] = [
    (0x3ebfb, 0xce, 0x90, "754da9f61d63a5e3181940d575176086c8e9a550a19f702a4de7dd9bc52bd063"),
    (0x61c93, 0x69, 0x3a, "1e736c55834e5e8449e427397d892fdf8e23d0cf2ecd9a7c5178e4a08b865d08"),
];

fn digest_102170(rva: usize) -> Option<(usize, &'static str)> {
    BODIES_102170
        .iter()
        .find(|&&(at, _, _)| at == rva)
        .map(|&(_, len, digest)| (len, digest))
}

/// Current addresses of the reviewed 2.0.101989 RVAs. Every edge leaves a
/// body that is itself pinned below, or the unique pinned caller of one.
fn moved_102170(
    s: &ReferenceScan<'_, '_>,
    at: impl Fn(usize) -> usize,
) -> Option<Vec<(usize, usize)>> {
    let edge = |map: &[(usize, usize)], from: usize, offset: usize| {
        let from = map.iter().find(|&&(rva, _)| rva == from)?.1;
        call(s, from, offset)
    };
    // The unique caller of a derived callee whose own complete body matches.
    let caller = |target: usize, rva: usize, offset: usize| {
        let (len, digest) = digest_102170(rva)?;
        let mut found = s
            .code_refs(target..target + 1)
            .into_iter()
            .filter(|r| {
                r.line.text.starts_with("call ")
                    && r.line.target == Some(target)
                    && r.line.addr == r.function + offset
                    && pinned(s, r.function, len, digest).is_some()
            })
            .map(|r| r.function);
        let first = found.next()?;
        found.next().is_none().then_some(first)
    };
    let mut map = vec![
        (0x5f29f58, at(0x5f29f58)),
        (0x6dbce40, at(0x6dbce40)),
        (0xbc88610, at(0xbc88610)),
        (0xbc88900, at(0xbc88900)),
    ];
    for (rva, from, offset) in [
        (0x6172ba3, 0x5f29f58, 0x4f),
        (0x6246efd, 0x6172ba3, 8),
        (0xa3cbf90, 0x6172ba3, 0x10),
        (0xc845b20, 0x5f29f58, 0xd2),
        (0xcc552e0, 0x5f29f58, 0xee),
        (0x40ff, 0x5f29f58, 0x4b2),
        (0xd1413d0, 0x5f29f58, 0x4ed),
        (0xca97870, 0xcc552e0, 8),
        (0xca99f60, 0x6dbce40, 0x149),
        (0xca99e50, 0xca99f60, 8),
        (0xece8c8c, 0xbc88900, 0x3a),
        (0x12a8bb0, 0xbc88900, 0xa8),
    ] {
        let to = edge(&map, from, offset)?;
        map.push((rva, to));
    }
    // The read wrapper tail-jumps to the blocking read, whose guard drop is
    // shared with the nonblocking read.
    let wrapper = map.iter().find(|&&(rva, _)| rva == 0xc845b20)?.1;
    let tail = leaf(s, wrapper, 19, 4).ok()?;
    let blocking = tail
        .get(3)
        .filter(|line| line.text.starts_with("jmp "))?
        .target?;
    map.push((0xd35ac60, blocking));
    let read_drop = call(s, blocking, 0x8e)?;
    map.push((0xc2e7500, read_drop));
    let try_read = caller(read_drop, 0xd35aeb0, 0xa1)?;
    map.push((0xd35aeb0, try_read));
    map.push((0xc59c5b0, caller(try_read, 0xc59c5b0, 0x68)?));
    map.push((0xc8338a0, caller(try_read, 0xc8338a0, 0x38)?));
    map.push((0x10912050, call(s, try_read, 0x3b)?));
    map.push((0x13f4d935, call(s, try_read, 0xe5)?));
    map.push((0xd314a30, call(s, try_read, 0xf7)?));
    map.push((0x108600ee, caller(at(0xbc88610), 0x108600ee, 0x71)?));
    map.push((0xcc1e880, caller(at(0xbc88900), 0xcc1e880, 0x145)?));
    let member = map.iter().find(|&&(rva, _)| rva == 0xca99f60)?.1;
    map.push((0x11a5d6d0, caller(member, 0x11a5d6d0, 0x103)?));
    Some(map)
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>, reply: &ReplyMetadata) -> Result<Metadata, String> {
    let base = s
        .pdata
        .ok_or_else(|| fail("missing current PE unwind information"))?
        .0;
    base.checked_add(0x15000000)
        .ok_or_else(|| fail("current cache address overflow"))?;
    let at = |rva| base + rva;
    // The dispatcher is pinned by the Reply proof. Its digest names the build.
    let newer = digest_102170(0x5f29f58)
        .is_some_and(|(len, digest)| pinned(s, at(0x5f29f58), len, digest).is_some());
    let moved = if newer {
        moved_102170(s, at).ok_or_else(|| fail("current cached Reply owners moved"))?
    } else {
        Vec::new()
    };
    let addr = |rva: usize| {
        moved
            .iter()
            .find(|&&(old, _)| old == rva)
            .map_or_else(|| at(rva), |&(_, current)| current)
    };
    if reply.abi != ReplyAbi::Tuple
        || reply.snapshot.abi != SnapshotAbi::ViewApp
        || reply.dispatcher != at(0x5f29f58)
        || call(s, reply.dispatcher, 0x80) != Some(reply.snapshot.getter)
        || call(s, reply.dispatcher, 0xb7) != Some(reply.snapshot.drop)
    {
        return Err(fail("current Reply and cache caller disagree"));
    }
    let bodies = if newer { BODIES_102170 } else { BODIES };
    for &(rva, len, sha) in bodies {
        if pinned(s, addr(rva), len, sha).is_none() {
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
        .any(|&(from, offset, to)| call(s, addr(from), offset) != Some(addr(to)))
    {
        return Err(fail("current cached Reply ownership or lookup changed"));
    }
    // Both registered, single-Arc owners use this exact drop leaf. Its
    // last-owner arm must jump to the dispatcher's own slow destructor.
    let drop = at(0x7b1b0);
    let tables = if newer {
        let mut tables = Vec::new();
        for (rva, len, offset, digest) in REGISTRATIONS_102170 {
            let error = || fail("current Store Arc owner registration changed");
            pinned(s, at(rva), len, digest).ok_or_else(error)?;
            let lea = leaf(s, at(rva) + offset, 7, 1)?;
            let table = lea
                .first()
                .filter(|l| l.len == 7 && l.text.starts_with("lea "))
                .and_then(|l| l.target)
                .ok_or_else(error)?;
            tables.push(table);
        }
        tables
    } else {
        vec![at(0x141109c8), at(0x14115b68)]
    };
    for table in tables {
        if s.read_usize(table) != Some(drop)
            || s.read_usize(table + 8) != Some(8)
            || s.read_usize(table + 16) != Some(8)
        {
            return Err(fail("current Store Arc owner table changed"));
        }
    }
    let release = leaf(s, drop, 15, 5)?;
    if s.read(drop, 9) != Some(&[0x48, 0x8b, 1, 0xf0, 0x48, 0xff, 8, 0x75, 5])
        || release.len() != 5
        || release[3].target != Some(addr(0xd1413d0))
        || release[4].text != "ret"
        || s.read(addr(0xa3cbf90), 5) != Some(&[0x48, 0x8d, 0x41, 0x20, 0xc3])
    {
        return Err(fail("current Store retain/release pairing changed"));
    }
    let wrapper = leaf(s, addr(0xc845b20), 19, 4)?;
    if wrapper.len() != 4
        || wrapper[0].text != "mov rax,[rdx]"
        || wrapper[1].text != "mov rdx,[rax+7E8h]"
        || wrapper[2].text != "add rdx,10h"
        || !wrapper[3].text.starts_with("jmp ")
        || wrapper[3].target != Some(addr(0xd35ac60))
    {
        return Err(fail("current Store lock wrapper changed"));
    }
    let read = body(s, addr(0xd35aeb0), 0x100)?;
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
        owner_get: addr(0x6172ba3),
        owner_drop: drop,
        read_wrapper: addr(0xc845b20),
        try_read: addr(0xd35aeb0),
        read_drop: addr(0xc2e7500),
        tracker_try: addr(0x10912050),
        tracker_drop: addr(0xd314a30),
        raw_try: addr(0x13f4d935),
        location,
        owner_state: 0x7e8,
        lock_offset: 0x10,
        state_offset: 0x10,
        guard_bytes: 32,
        none_offset: 24,
        none: 0xff,
        pending_offset: 0xbd90,
        pending_witness: pending.addr,
        channel_lookup: addr(0xcc552e0),
        channels: 0x3af0,
        channel_id: 0x58,
        guild_tag: 0,
        guild_id: 8,
        channel_debug,
        channel_json,
        guild_lookup: addr(0xbc88900),
        guilds: 0xbde8,
        member_lookup: addr(0xca99f60),
        members: 0x288,
        roles_pointer: 0x38,
        roles_length: 0x40,
        member_serializer,
        roles_witness,
    })
}
