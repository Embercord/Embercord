//! Current ordinary Reply and two native Message policy consumers must
//! agree on the author, channel, Store layout and local permission cache.
//! The query itself is only a witness. Never call it on a cache miss.
use super::*;
use crate::{
    message_actions::official_locators::SnapshotAbi,
    native_layout_read::{call, pinned},
};
#[rustfmt::skip]
const BODIES:&[(usize,usize,&str)] = &[
    (0x5f29f58, 0x505, "7b7b97ae2a0fd4e22b7754d5d87a73142ba229ecd89fdd47f498e2c3aceba338"),
    (0xcc552e0, 0x33, "c69d063c8ad7f14bd2bcdaef3b99b1558d250e82523f3665234d683d0c18923c"),
    (0xcc59990, 0x30c, "148ed524f96dca0f3cd7d23ba2dafac210d8fb389115888955956ce5d655bbdf"),
    (0xccfafc0, 0xad, "08784c9f4230839ee2ce3df5caf63ac7abdabce594cafabe34c697a87d03af32"),
    (0xbebce90, 0x8c, "13ee172ae1923db86452d60b7893baaaf2eb16ddd87829a6c56d1a296d0af21e"),
    (0xcce9f80, 0x77e, "af2c57a1c410805c17a1674294944e6bef81cb971da96d8504acfcd22a611901"),
    (0xcd14c00, 0xc4, "e644eca938f99e9b8b9417146d93ff5612f865d1fca3a92188dc0f6049d22df0"),
    (0xbc8a680, 0x111, "17ad4abe40c0e3cdb027ce9412fff8f8ff90089a36c4eb81eade73a8d2007452"),
    (0x140358d2, 0x2af, "7b9ddd55d65e481a2605c63e79966ae329063365d604569f7935c4fb66ba5600"),
];

// Phoenix 2.0.102170 keeps every size and call offset, but the Store query
// bodies moved. Keys stay the reviewed 2.0.101989 RVAs; each current address
// is derived below from a pinned caller or callee edge.
#[rustfmt::skip]
const BODIES_102170:&[(usize,usize,&str)] = &[
    (0x5f29f58, 0x505, "863cab4b13c86f182068d253bfd0da985ffdde2a7cb53b0833b26a701099586e"),
    (0xcc552e0, 0x33, "c69d063c8ad7f14bd2bcdaef3b99b1558d250e82523f3665234d683d0c18923c"),
    (0xcc59990, 0x30c, "d8210e1a70c60385dd5cd55f671ed17803b7e50105a064d280444e26dcbf98ef"),
    (0xccfafc0, 0xad, "08784c9f4230839ee2ce3df5caf63ac7abdabce594cafabe34c697a87d03af32"),
    (0xbebce90, 0x8c, "2e7cd37126f561c6f4aa1baf69709ea94f13869d55f6fc8718a195ecfb3eb1e0"),
    (0xcce9f80, 0x77e, "c812a6ebe2146b748606b735bf5aab9f44a2d76fa3681e9cdf32b5f1728ff272"),
    (0xcd14c00, 0xc4, "4998f726352b315a91eeb3482807df824d66d90fb807d7bf73616efe4fa08491"),
    (0xbc8a680, 0x111, "17ad4abe40c0e3cdb027ce9412fff8f8ff90089a36c4eb81eade73a8d2007452"),
    (0x140358d2, 0x2af, "e900c099c2ed4e04c1ddca4610a5850f39375880c4cddb3524828505446c34f3"),
];

fn digest_102170(rva: usize) -> Option<(usize, &'static str)> {
    BODIES_102170
        .iter()
        .find(|&&(at, _, _)| at == rva)
        .map(|&(_, len, digest)| (len, digest))
}

/// Current addresses of the reviewed 2.0.101989 RVAs. The channel lookup and
/// read wrapper are the ones the cache proof already derived.
fn moved_102170(
    s: &ReferenceScan<'_, '_>,
    at: impl Fn(usize) -> usize,
    cache: &CacheMetadata,
) -> Option<Vec<(usize, usize)>> {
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
    let lookup = at(0xbc8a680);
    let query = caller(lookup, 0xcce9f80, 0x414)?;
    Some(vec![
        (0xc845b20, cache.read_wrapper),
        (0xcc552e0, cache.channel_lookup),
        (0xca97870, call(s, cache.channel_lookup, 8)?),
        (0xbfcd6b0, call(s, lookup, 0x3a)?),
        (0x12a8bb0, call(s, lookup, 0xa6)?),
        (0xcce9f80, query),
        (0xcd14c00, call(s, query, 0x63)?),
        (0x140358d2, call(s, query, 0x716)?),
        (0xcc59990, caller(query, 0xcc59990, 0x17a)?),
        (0xccfafc0, caller(query, 0xccfafc0, 0x9b)?),
    ])
}

pub(super) fn prepare(
    s: &ReferenceScan<'_, '_>,
    cache: &CacheMetadata,
    reply: &ReplyMetadata,
) -> Result<Metadata, String> {
    let base = s
        .pdata
        .ok_or_else(|| fail("current policy needs Win64 PE"))?
        .0;
    base.checked_add(0x15000000)
        .ok_or_else(|| fail("current policy base overflow"))?;
    let at = |rva| base + rva;
    // The dispatcher is pinned by the Reply proof. Its digest names the build.
    let newer = digest_102170(0x5f29f58)
        .is_some_and(|(len, digest)| pinned(s, at(0x5f29f58), len, digest).is_some());
    let moved = if newer {
        moved_102170(s, at, cache).ok_or_else(|| fail("current policy owners moved"))?
    } else {
        Vec::new()
    };
    let addr = |rva: usize| {
        moved
            .iter()
            .find(|&&(old, _)| old == rva)
            .map_or_else(|| at(rva), |&(_, current)| current)
    };
    if reply.snapshot.abi != SnapshotAbi::ViewApp
        || reply.dispatcher != at(0x5f29f58)
        || (
            reply.facts.author_owner,
            reply.facts.author_id,
            reply.facts.channel_id,
        ) != (0x1d0, 0x38, 0x1f0)
        || (cache.channels, cache.channel_id) != (0x3af0, 0x58)
        || cache.read_wrapper != addr(0xc845b20)
        || cache.channel_lookup != addr(0xcc552e0)
    {
        return Err(fail("current policy sources disagree"));
    }
    let bodies = if newer { BODIES_102170 } else { BODIES };
    for &(rva, len, sha) in bodies {
        if pinned(s, addr(rva), len, sha).is_none() {
            return Err(fail(&format!(
                "current Message policy source changed at {rva:#x}"
            )));
        }
    }
    let edges = &[
        (0x5f29f58, 0xd2, 0xc845b20),
        (0x5f29f58, 0xee, 0xcc552e0),
        (0xcc552e0, 8, 0xca97870),
        (0xcc59990, 0x112, 0xca97870),
        (0xcc59990, 0x17a, 0xcce9f80),
        (0xccfafc0, 0x9b, 0xcce9f80),
        (0xbebce90, 0x7a, 0xcce9f80),
        (0xcce9f80, 0x1a7, 0xca97870),
        (0xcce9f80, 0x63, 0xcd14c00),
        (0xcce9f80, 0x414, 0xbc8a680),
        (0xcce9f80, 0xc1, 0xbfcd6b0),
        (0xcce9f80, 0x140, 0x12a8bb0),
        (0xbc8a680, 0x3a, 0xbfcd6b0),
        (0xbc8a680, 0xa6, 0x12a8bb0),
        (0xcce9f80, 0x716, 0x140358d2),
        (0xcd14c00, 0xbd, 0x140358d2),
    ];
    if edges
        .iter()
        .any(|&(from, off, to)| call(s, addr(from), off) != Some(addr(to)))
    {
        return Err(fail("current Message policy caller changed"));
    }
    let dispatch = body(s, reply.dispatcher, 0x600)?;
    let flags = body(s, addr(0xcc59990), 0x400)?;
    let q = body(s, addr(0xcce9f80), 0x800)?;
    // The dispatcher indexes the lock. The independent flags consumer
    // starts from the State, sixteen bytes past the lock.
    if !sequence(&dispatch, &["mov rax,[rbx+1D0h]", "mov r15,[rax+38h]"])
        || !has(&dispatch, "cmp dword ptr [r12+3880h],2")
        || !sequence(&dispatch, &["cmp [r12+38A8h],r15", "sete r15b"])
        || !sequence(
            &flags,
            &[
                "mov rax,[rdi+1D0h]",
                "mov rax,[rax+38h]",
                "cmp [rsi+3898h],rax",
            ],
        )
        || !has(&flags, "cmp dword ptr [rsi+3870h],2")
        || !has(&flags, "test eax,800h")
        || !has(&q, "cmp dword ptr [rcx+3870h],2")
        || !has(&q, "mov r12,[rcx+3898h]")
    {
        return Err(fail("current Message self-author comparison changed"));
    }
    // The first hit tests version, then the expiry tag. A second native
    // lookup returns a pointer to the same 40-byte value after its u64 key.
    // The runtime accepts only an untimed hit and never updates this table.
    if !sequence(&q, &["mov rax,[rdi+42B0h]", "mov [rbp+1F0h],rax"])
        || !has(&q, "lock cmpxchg [rdi+5C50h],cl")
        || !has(&q, "lea r14,[rdi+5C58h]")
        || !has(&q, "cmp rax,[r15-10h]")
        || !has(&q, "cmp dword ptr [r15-28h],1")
        || !has(&q, "mov rbx,[r15-8]")
        || !has(&q, "mov rbx,[r13+20h]")
        || !has(&q, "mov [r13+18h],rax")
        || !has(&q, "lock cmpxchg [rcx+5C50h],dl")
        || !has(&body(s, addr(0xbc8a680), 0x120)?, "lea rax,[rdi-28h]")
        || !sequence(
            &body(s, addr(0xbebce90), 0x100)?,
            &["shr eax,0Bh", "and eax,1"],
        )
        || !sequence(
            &short_leaf(s, addr(0x12a8bb0), 10)?,
            &["mov rax,[rcx]", "cmp rax,[rdx]", "sete al", "ret"],
        )
        || !sequence(
            &short_leaf(s, addr(0xbfcd6b0), 20)?,
            &["mov rax,rcx", "xor rax,[rdx]"],
        )
    {
        return Err(fail("current native cached permission layout changed"));
    }
    let query = addr(0xcce9f80);
    let managed =
        manage_messages_mask(s).ok_or_else(|| fail("current named message masks disagree"))?;
    Ok(Metadata {
        auth_tag: 0x3870,
        auth_none: 2,
        self_user: 0x3898,
        ordinary_dispatcher: reply.dispatcher,
        own_user_witness: reply.dispatcher + 0x49f,
        flags: addr(0xcc59990),
        flags_auth_witness: addr(0xcc59990) + 0x1a7,
        cached_permissions: Some(CachedPermissions {
            query_witness: query,
            mutex: 0x5c50,
            table: 0x5c58,
            version: 0x42b0,
            cache_feature: 0x53c0,
            cache_override: 0x5be8,
            lookup: addr(0xbc8a680),
            unlock_slow: addr(0x140358d2),
            value_version: 0x18,
            value_permissions: 0x20,
            send_bit: 11,
            manage_messages: Some(managed),
            #[cfg(feature = "native-development-hooks")]
            create_threads: create_thread_mask(s, query),
        }),
    })
}
