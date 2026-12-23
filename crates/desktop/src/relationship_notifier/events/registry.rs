//! Bind the notifier only to registered, typed handlers on the supported client.
use super::{COUNT, NAMES};
use crate::{
    gateway_message_create_locators::InitializedInput,
    native_layout_read::{pinned, pinned_call},
    reference_scan::ReferenceScan,
};

const PINS: [(usize, &str); COUNT] = [
    (
        0x2a2,
        "305552a2be876c2d07ab59dbf95126f87bb49652d09b798ca00a9d0829274082",
    ),
    (
        0x7ce,
        "89f65c6ed0f3d03f452cc61d942d335a076f91f3d04b5cd79ab24413465ac47c",
    ),
    (
        0x393,
        "9b42f7025ccde64f21fad7d20ce4f80a0497e7346e276f4b4c9bb4acb17e99de",
    ),
    (
        0xa43,
        "28d5e3dd55d48090f5bd8dd0b9bcea56938744b68c44dd21446e6cf9693c52b3",
    ),
    (
        0xb11,
        "b01251b7be6906aff22a5e2f359abd7f6c5b313d6dbdd4f223feaa67f3fdfb88",
    ),
    (
        0xb69,
        "c8bc7d2a8c91b7d1beab53a587a04cbbfa12d9141b9bf7cde653e8a3bb9de0ce",
    ),
    (
        0x1411,
        "785f54f501a4e3f216b356bfe9f1ddd0f033da9fb785d9a1f61186db77741778",
    ),
    (
        0x65e,
        "c800e496bacf654e04dcfc920e21f667dbd7b33bf496d823cbba3bd3849cab70",
    ),
    (
        0x159,
        "3171d2ab5808ea515d57776fc74ccdcc1f5b5a929ba387ff235424abcc21205f",
    ),
    (
        0x72,
        "d61228dadb75fb471defb1ec49cb8a286ec8e1ed42e4e22031c7b6b92f0323da",
    ),
];

fn named(s: &ReferenceScan<'_, '_>, entry: usize, name: &[u8]) -> bool {
    s.read_usize(entry + 8) == Some(name.len())
        && s.read_usize(entry).and_then(|p| s.read(p, name.len())) == Some(name)
}

fn primary(s: &ReferenceScan<'_, '_>, begin: usize, end: usize) -> Option<[usize; 8]> {
    if end.checked_sub(begin)? != 59 * 40 {
        return None;
    }
    let mut result = [0; 8];
    for at in (begin..end).step_by(40) {
        let Some((_, start, len)) = [
            (&b"session"[..], 0, 1),
            (&b"relationships"[..], 1, 3),
            (&b"guilds"[..], 4, 7),
            (&b"channels"[..], 6, 3),
        ]
        .into_iter()
        .find(|(domain, _, _)| named(s, at, domain)) else {
            continue;
        };
        if s.read_usize(at + 32)? != len {
            return None;
        }
        let table = s.read_usize(at + 24)?;
        for off in 0..len {
            let item = table.checked_add(24 * off)?;
            if let Some(index) = NAMES[..8].iter().position(|name| named(s, item, name)) {
                if index < start
                    || index
                        >= start
                            + match start {
                                0 => 1,
                                1 => 3,
                                _ => 2,
                            }
                    || result[index] != 0
                {
                    return None;
                }
                result[index] = s.read_usize(item + 16)?;
            }
        }
    }
    (!result.contains(&0)).then_some(result)
}

// Supplemental domains use a 32-byte name/table pair. The session table
// registers the resume and supplemental-ready callbacks side by side.
fn supplemental(s: &ReferenceScan<'_, '_>) -> Option<[usize; 2]> {
    let mut matched = None;
    for name in s.find_bytes_iter(NAMES[8]) {
        for table in s.pointers_to(name) {
            if !named(s, table, NAMES[8])
                || !named(s, table + 24, NAMES[9])
                || !named(s, table + 48, b"AUTH_SESSION_CHANGE")
            {
                continue;
            }
            let registered = s.pointers_to(table).into_iter().any(|field| {
                field.checked_sub(16).is_some_and(|entry| {
                    named(s, entry, b"session")
                        && s.read_usize(field + 8) == Some(4)
                        && named(s, entry + 32, b"settings")
                })
            });
            if !registered {
                continue;
            }
            let pair = [s.read_usize(table + 16)?, s.read_usize(table + 40)?];
            if matched.replace(pair).is_some_and(|prior| prior != pair) {
                return None;
            }
        }
    }
    matched
}

pub(super) fn find(
    s: &ReferenceScan<'_, '_>,
    invocation: &InitializedInput,
) -> Option<[usize; COUNT]> {
    // The existing invoker validates both collections, the common borrowed
    // arguments, registry builder, dispatch and its result convention.
    let [(first, end), (second, last)] = invocation.domains.as_slice() else {
        return None;
    };
    let core = primary(s, *first, *end)?;
    if primary(s, *second, *last)? != core || invocation.create_success_niche != u64::MAX - 1 {
        return None;
    }
    let mut found = [0; COUNT];
    found[..8].copy_from_slice(&core);
    found[8..].copy_from_slice(&supplemental(s)?);
    for (i, (len, digest)) in PINS.iter().enumerate() {
        let handler = found[i];
        if found[..i].contains(&handler) {
            return None;
        }
        pinned(s, handler, *len, digest)?;
    }
    // READY and READY_SUPPLEMENTAL delegate their successful result write.
    // They never lend their payload to the notifier.
    pinned_call(
        s,
        found[0],
        0x289,
        0x17b,
        "c2cb1826dfac85cf45d6c37ca675342c7d27a8033ad4c19acc27db813564f317",
    )?;
    pinned_call(
        s,
        found[8],
        0x10f,
        0x2637,
        "ac2d14b11680db92ca2fec755cac123813423094e4864a3db480a56ba8b9c78f",
    )?;
    Some(found)
}
