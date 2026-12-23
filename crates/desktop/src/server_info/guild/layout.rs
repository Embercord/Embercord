//! Layout witnesses from the signed Phoenix 2.0.101989 client.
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
