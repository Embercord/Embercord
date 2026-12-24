//! Bind the notifier only to registered, typed handlers on the supported clients.
use super::{COUNT, NAMES};
use crate::{
    gateway_message_create_locators::InitializedInput,
    native_layout_read::{pinned, pinned_call},
    reference_scan::ReferenceScan,
};

/// Body sizes of the registered handlers, in NAMES order.
const LENS: [usize; COUNT] = [
    0x2a2, 0x7ce, 0x393, 0xa43, 0xb11, 0xb69, 0x1411, 0x65e, 0x159, 0x72,
];

/// Exact bodies per Phoenix build. 2.0.102170 keeps every 101989 handler
/// size, both delegated call offsets and the registry layout. Only relocated
/// call and data displacements change these digests.
struct Profile {
    handlers: [&'static str; COUNT],
    ready_result: &'static str,
    supplemental_result: &'static str,
}

const BUILDS: [Profile; 2] = [
    // 2.0.101989
    Profile {
        handlers: [
            "305552a2be876c2d07ab59dbf95126f87bb49652d09b798ca00a9d0829274082",
            "89f65c6ed0f3d03f452cc61d942d335a076f91f3d04b5cd79ab24413465ac47c",
            "9b42f7025ccde64f21fad7d20ce4f80a0497e7346e276f4b4c9bb4acb17e99de",
            "28d5e3dd55d48090f5bd8dd0b9bcea56938744b68c44dd21446e6cf9693c52b3",
            "b01251b7be6906aff22a5e2f359abd7f6c5b313d6dbdd4f223feaa67f3fdfb88",
            "c8bc7d2a8c91b7d1beab53a587a04cbbfa12d9141b9bf7cde653e8a3bb9de0ce",
            "785f54f501a4e3f216b356bfe9f1ddd0f033da9fb785d9a1f61186db77741778",
            "c800e496bacf654e04dcfc920e21f667dbd7b33bf496d823cbba3bd3849cab70",
            "3171d2ab5808ea515d57776fc74ccdcc1f5b5a929ba387ff235424abcc21205f",
            "d61228dadb75fb471defb1ec49cb8a286ec8e1ed42e4e22031c7b6b92f0323da",
        ],
        ready_result: "c2cb1826dfac85cf45d6c37ca675342c7d27a8033ad4c19acc27db813564f317",
        supplemental_result: "ac2d14b11680db92ca2fec755cac123813423094e4864a3db480a56ba8b9c78f",
    },
    // 2.0.102170
    Profile {
        handlers: [
            "9c133fa4c6cc6581771d51fb39cc0d51e3d70e9ceb48f63599924a1a05aa9f6e",
            "0f9890850c123a7d349d9a2397708b7ee8823a64d068cb9f1fe055e080b2b4ac",
            "cb5ccf4bf29dc304a6ef2c60223d6ea26f8b67ecc6c36b3d81dfa903d46d7c23",
            "14da18838e7e0275b4caedb70aaf358c2e901da58d50eb652c4cf878e48bb85e",
            "fbe758916a12e90e1930bfe719296e6278b5be7f14cdc4e9c778483c9f648ec7",
            "68978ed970c7cd8b8febcc7db9396c160fb76e6dfda3e294c95589ca8587f731",
            "25fa2d67371219fcf5fc844f6981b74c74477c78ade87db9643692411289d5b7",
            "8c2f18fcc87776ae3049e5e203b652d26842ba4de35b67715219a2fc9c130d27",
            "139bc9aafd5eaa7dc32c0ea30d7bd257cb533ed286f2e1a75db6401bdb5adf84",
            "3705474a4e9de0b4a83d10f01031e91ab9ba1993875747d1386ef62424606340",
        ],
        ready_result: "5d773f72a39c8b41f002ced1c73557fe51f3554e867a2c0fc139090d00509cf5",
        supplemental_result: "7364bf912dc2876151e6e693365b3bbf3750792821fc185c7b616d0ed5ab8f5a",
    },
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
    // The READY handler body selects the build for every later digest.
    let profile = BUILDS
        .iter()
        .find(|profile| pinned(s, found[0], LENS[0], profile.handlers[0]).is_some())?;
    for (i, (len, digest)) in LENS.iter().zip(profile.handlers).enumerate() {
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
        profile.ready_result,
    )?;
    pinned_call(
        s,
        found[8],
        0x10f,
        0x2637,
        profile.supplemental_result,
    )?;
    Some(found)
}

#[cfg(all(test, target_arch = "x86_64"))]
mod signed {
    use super::*;

    /// File-only: both collections, the supplemental session table and every
    /// registered handler body. No hook, dispatch or account data.
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn signed_registered_handlers() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let found = crate::gateway_message_create_locators::locate_scanned(&scan).unwrap();
        let invoker = crate::gateway_message_create_locators::locate_with_dispatch_slot(
            &scan,
            found.indirect_dispatch_slot,
        )
        .unwrap();
        let handlers = find(&scan, &invoker).expect("registered handlers");
        assert_eq!(
            handlers.iter().collect::<std::collections::BTreeSet<_>>().len(),
            COUNT
        );
    }
}
