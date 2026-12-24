//! Layout witnesses from the signed Phoenix 2.0.101989 and 2.0.102170 clients.
//! Runtime projection calls only the existing borrowed Store getters.
use crate::{
    message_actions::official_store::Metadata,
    native_layout_read::{call, pinned},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;

pub(super) const ICON: usize = 0xc0;
pub(super) const BANNER: usize = 0xd8;
pub(super) const DESCRIPTION: usize = 0x138;
pub(super) const LOCALE: usize = 0x150;
pub(super) const VANITY: usize = 0x168;
pub(super) const BOOST_COUNT: usize = 0x188;
pub(super) const NAME: usize = 0x198;
pub(super) const ID: usize = 0x1a8;
pub(super) const OWNER: usize = 0x1b8;
pub(super) const BOOST_TIER: usize = 0x1fb;
pub(super) const VERIFICATION: usize = 0x1ff;
pub(super) const JOINED_AT: usize = 0x218;
pub(super) const CHANNELS: usize = 0x248;
pub(super) const ROLES: usize = 0x2e0;

#[rustfmt::skip]
const BODIES: &[(usize, usize, &str)] = &[
    // The inline map consumer uses the same hash, equality and key/value stride
    // as the canonical getter, then copies the value through the Guild snapshot.
    (0x11ec7a40, 0x30b, "a6af60d0e065a28824d574989faa331fdea7d30e7923ebe95d9829a388190614"),
    (0x11573060, 0xdb5, "439fd179216d6ed9981a4e9442c33044f62881d9baabd6b6e0a1249ed75f318b"),
    (0x11e2cd60,  0xe4, "2360a6a2d163e37cde5c1c0defa6a7c5dba133ff4f9f5e1817dd58c3fe79600f"),
    (0x114f3bf0, 0x203, "6351ce55b3cbda2cf3598c4e18b55bcae77178061ca467bccd0f59ac8b131c85"),
    (0x1151ec10, 0x392, "6548a868124c0eaad468e4568264d5ad23c38db9821ce53bde2f65a2c3725ffc"),
    (0x11e5cd20, 0x957, "8543cee472c0dc7bab55f8913ff773f88df7f09898bf4f85dda65bff1f94ccd6"),
    // The snapshot clones the stored role map into the serialized roles Vec.
    (0x11ed1080, 0x1e8, "b5e03e2dd3c33cf58d5bfe367dc667ca937f3b098abe5a5eb81373a33a3faa28"),
    (0x11ef08a0, 0x2cf, "109c91e4f98246a97d2932eab516d1150f09afe8daa6d8366bd87f7f03516b70"),
    // Writers verify the distinct Arc<str>, Option<String>, scalar byte,
    // Option<u32> and Option<u64> layouts used by the snapshot.
    ( 0xdd1a160,  0xc3, "a13a7155cb699841e00c21711d6b77a096526b8303929ead37da68f836e6be68"),
    ( 0xdd179f0,  0xd4, "cb5fa80d4f0d55c9cccc7168a701b86e71540202fec97797be8105363a7a1164"),
    ( 0xdd1a750,  0xbf, "46632847eb7125167b711b8568f887c85491c63e4e201b2497e617f01122d0e0"),
    (0x10c44b4d,  0xd1, "c63a8b0112e1ea1aa9a7015f2ae30a0dbd6ef6d42cd3831aa19fa3f970ae1315"),
    ( 0xdd17ba0,  0xdc, "8a0ceb97093d6adf4617dbba4a599c5444fa42ccbe413746166c6e12c17dce8f"),
    // The stock Thread List Sync traversal identifies the full guild channel
    // vector and each entry's Channel ID. We never invoke its mutation path.
    (0x11e7c110, 0x3728, "312dcefe5acbed69fff199e8eb77f9e0c8f3e32fa53e3af89425c0c8efe4b384"),
];

pub(super) fn verify(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Option<usize> {
    verify_101989(scan, store).or_else(|| verify_102170(scan, store))
}

fn verify_101989(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Option<usize> {
    let base = scan.pdata?.0;
    base.checked_add(0x1a4d0606)?;
    let address = |rva| base + rva;
    if store.guild_lookup != address(0xbc88900)
        || store.guilds != 0xbde8
        || store.channel_lookup != address(0xcc552e0)
        || store.channels != 0x3af0
        || store.channel_id != 0x58
        || store.guild_tag != 0
        || store.guild_id != 8
    {
        return None;
    }
    for &(rva, bytes, digest) in BODIES {
        pinned(scan, address(rva), bytes, digest)?;
    }

    // The no-unwind role iterator constructor reads RawTable.items at +0x18.
    // The caller supplies the Arc payload at allocation +0x10.
    let role_iter = address(0x85ac840);
    if !scan.is_code(role_iter)
        || sha256(scan.read(role_iter, 0x39)?)
            != "922581ad6126e3498ba334ec400752111c37d03ffa42e1a9c473833ac6621d31"
    {
        return None;
    }
    for (from, offset, to) in [
        (0xbc88900, 0x3a, 0xece8c8c),
        (0xbc88900, 0xa8, 0x12a8bb0),
        (0x11ec7a40, 0x72, 0xece8c8c),
        (0x11ec7a40, 0xf7, 0x12a8bb0),
        (0x11ec7a40, 0x19f, 0x11573060),
        (0x11ec7a40, 0x1b5, 0x11e2cd60),
        (0x11573060, 0x48, 0x85ac840),
        (0x11573060, 0x54, 0x11ed1080),
        (0x11ed1080, 0x30, 0x11ef08a0),
        (0x11e2cd60, 0x4b, 0x114f3bf0),
        (0x114f3bf0, 0x91, 0x1151ec10),
        (0x1151ec10, 0x7c, 0x11e5cd20),
        (0x1151ec10, 0x333, 0xdd17ba0),
        (0x11e5cd20, 0x13e, 0xdd1a160),
        (0x11e5cd20, 0x168, 0xdd179f0),
        (0x11e5cd20, 0x41a, 0xdd1a750),
        (0x11e5cd20, 0x5ee, 0x10c44b4d),
        (0x11e7c110, 0x28c1, 0xbc88900),
        (0x11e7c110, 0x3629, 0xcc552e0),
    ] {
        if call(scan, address(from), offset) != Some(address(to)) {
            return None;
        }
    }
    for (rva, key) in [
        (0x198e14b5, b"properties".as_slice()),
        (0x198e14bf, b"roles"),
        (0x198e14de, b"joined_at_ms"),
        (0x1a4cf910, b"id"),
        (0x1a4cf91e, b"name"),
        (0x1a4cfa0c, b"icon"),
        (0x1a4d04d3, b"banner"),
        (0x1a4cf9f6, b"owner_id"),
        (0x1a4d04f4, b"description"),
        (0x1a4d0541, b"preferred_locale"),
        (0x1a4d0551, b"premium_tier"),
        (0x1a4d0566, b"vanity_url_code"),
        (0x1a4d05aa, b"verification_level"),
        (0x1a4d05ec, b"premium_subscription_count"),
    ] {
        if scan.read(address(rva), key.len()) != Some(key) {
            return None;
        }
    }
    Some(store.guild_lookup)
}

/// Phoenix 2.0.102170 keeps every 101989 body size, call offset and field
/// operand above; the code and schema keys only moved. Find both roots from
/// the Store-proven getters instead of fixed RVAs, then walk the same edges.
#[rustfmt::skip]
const BODIES_102170: [(Body, usize, &str); 14] = [
    (Body::Consumer, 0x30b, "adcfbe30f94bd54395aac0fab03f2ecbdd8d40ac30e69a198cc13583edfe5318"),
    (Body::Snapshot, 0xdb5, "34b43d3e08395a2bc952966fc91126e5dc65c26eb0043d577913d01ebd6ee457"),
    (Body::Serialize, 0xe4, "13780ab055b5d02918ba3721a41e9a89b5b250674846438bf02bfc16be4f50a1"),
    (Body::Map, 0x203, "94934504f34a2e65bd21a90d4c07a2d13fc2bf39694fda88c795adcbfc8be360"),
    (Body::Fields, 0x392, "f22eaa617e74d39ac710919977f0d855644aa837a53d841b16df45c1f0e76ab6"),
    (Body::Properties, 0x957, "4a0e1dae88cdc2d8d55f23de718a1bc4c08a3224d852214241e72cd153c3a81b"),
    (Body::Roles, 0x1e8, "9c182b783dddf7866c7de32bf2880293da07d7e9c9a5137518af86441bfe4c8c"),
    (Body::RoleClone, 0x2cf, "f16045e365351271d01aba2b6c3a8db18f06cc58476a37240ff907a1a1cad868"),
    (Body::ArcStr, 0xc3, "f8ca9e8cdfe48ce6aea15b3780c4de4e8037ba6b9dfd310fe07b3be946899fe1"),
    (Body::OptionString, 0xd4, "1cf0b3371285052b999128d895156527a0c8cd52170684692b9dfbbcc86bbc03"),
    (Body::Byte, 0xbf, "818bce4ac07c32517e0136e61eb83a6bdd8437af75163da90bad6e2ac4b3aff5"),
    (Body::OptionU32, 0xd1, "f7c82fc01c506f8581dc190fe6c278a15d04aa80bec9f0f74983095f283e6a61"),
    (Body::OptionU64, 0xdc, "beabb5d09e6dbe596af64e36c3eba8bd5daf9a11831ac72d29ef79264b2e5d96"),
    (Body::Sync, 0x3728, "e994edc3b8644dd99c92ba1608f3763866fb42838b46a7d524dc85b9fb691b58"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Body {
    Consumer,
    Snapshot,
    Serialize,
    Map,
    Fields,
    Properties,
    Roles,
    RoleClone,
    ArcStr,
    OptionString,
    Byte,
    OptionU32,
    OptionU64,
    Sync,
    RoleIter,
}

/// The same edges as the 2.0.101989 call table, by role instead of RVA.
#[rustfmt::skip]
const EDGES_102170: [(Body, usize, Body); 13] = [
    (Body::Consumer, 0x19f, Body::Snapshot),
    (Body::Consumer, 0x1b5, Body::Serialize),
    (Body::Snapshot, 0x48, Body::RoleIter),
    (Body::Snapshot, 0x54, Body::Roles),
    (Body::Roles, 0x30, Body::RoleClone),
    (Body::Serialize, 0x4b, Body::Map),
    (Body::Map, 0x91, Body::Fields),
    (Body::Fields, 0x7c, Body::Properties),
    (Body::Fields, 0x333, Body::OptionU64),
    (Body::Properties, 0x13e, Body::ArcStr),
    (Body::Properties, 0x168, Body::OptionString),
    (Body::Properties, 0x41a, Body::Byte),
    (Body::Properties, 0x5ee, Body::OptionU32),
];

/// Each schema key is loaded by one instruction inside a pinned body.
#[rustfmt::skip]
const KEYS_102170: [(Body, usize, &[u8]); 14] = [
    (Body::Fields, 0x40, b"properties"),
    (Body::Fields, 0xac, b"roles"),
    (Body::Fields, 0x31e, b"joined_at_ms"),
    (Body::Properties, 0xb4, b"id"),
    (Body::Properties, 0x12c, b"name"),
    (Body::Properties, 0x156, b"icon"),
    (Body::Properties, 0x180, b"banner"),
    (Body::Properties, 0x25d, b"owner_id"),
    (Body::Properties, 0x294, b"description"),
    (Body::Properties, 0x3d1, b"preferred_locale"),
    (Body::Properties, 0x408, b"premium_tier"),
    (Body::Properties, 0x476, b"vanity_url_code"),
    (Body::Properties, 0x53a, b"verification_level"),
    (Body::Properties, 0x5dc, b"premium_subscription_count"),
];

fn verify_102170(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Option<usize> {
    if store.guilds != 0xbde8
        || store.channels != 0x3af0
        || store.channel_id != 0x58
        || store.guild_tag != 0
        || store.guild_id != 8
    {
        return None;
    }
    let hash = call(scan, store.guild_lookup, 0x3a)?;
    let equal = call(scan, store.guild_lookup, 0xa8)?;
    let digest = |body| BODIES_102170.iter().find(|entry| entry.0 == body);
    let unique = |target: usize, accept: &dyn Fn(usize) -> bool| {
        let mut found: Vec<_> = scan
            .code_refs(target..target + 1)
            .into_iter()
            .map(|reference| reference.function)
            .filter(|&function| accept(function))
            .collect();
        found.sort_unstable();
        found.dedup();
        match found.as_slice() {
            [one] => Some(*one),
            _ => None,
        }
    };
    let whole = |address: usize, body: Body| {
        let &(_, bytes, sha) = digest(body)?;
        pinned(scan, address, bytes, sha)
    };
    // The Thread List Sync traversal is the only pinned caller of the guild
    // getter at +0x28c1, and it reads the Store-proven channel getter.
    let sync = unique(store.guild_lookup, &|function| {
        call(scan, function, 0x28c1) == Some(store.guild_lookup)
            && whole(function, Body::Sync).is_some()
    })?;
    if call(scan, sync, 0x3629)? != store.channel_lookup {
        return None;
    }
    // The inline map consumer uses the getter's own hash and equality.
    let consumer = unique(equal, &|function| {
        call(scan, function, 0x72) == Some(hash)
            && call(scan, function, 0xf7) == Some(equal)
            && whole(function, Body::Consumer).is_some()
    })?;
    let mut found = vec![(Body::Consumer, consumer), (Body::Sync, sync)];
    for (from, offset, to) in EDGES_102170 {
        let source = found.iter().find(|entry| entry.0 == from)?.1;
        let target = call(scan, source, offset)?;
        match found.iter().find(|entry| entry.0 == to) {
            Some(&(_, known)) if known != target => return None,
            Some(_) => {}
            None => found.push((to, target)),
        }
    }
    let at = |body| found.iter().find(|entry| entry.0 == body).map(|entry| entry.1);
    for &(body, bytes, sha) in &BODIES_102170 {
        pinned(scan, at(body)?, bytes, sha)?;
    }

    // The same no-unwind role iterator constructor as 2.0.101989.
    let role_iter = at(Body::RoleIter)?;
    if !scan.is_code(role_iter)
        || sha256(scan.read(role_iter, 0x39)?)
            != "922581ad6126e3498ba334ec400752111c37d03ffa42e1a9c473833ac6621d31"
    {
        return None;
    }
    for (body, offset, key) in KEYS_102170 {
        let start = at(body)?;
        let bytes = digest(body)?.1;
        let lines = phoenix_hook::x86::disasm(scan.read(start, bytes)?, start, usize::MAX);
        let line = lines.iter().find(|line| line.addr == start + offset)?;
        if !line.text.starts_with("lea ") || scan.read(line.target?, key.len())? != key {
            return None;
        }
    }
    Some(store.guild_lookup)
}
