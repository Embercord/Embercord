//! Signed Phoenix 2.0.101989 witnesses for the scoped unread and latest-ID reads.

use crate::{
    message_actions::official_store::Metadata,
    native_layout_read::{call, pinned},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86;

pub(super) const CHANNELS: usize = 0x3af0;
pub(super) const CHANNEL_ID: usize = 0x58;
pub(super) const CHANNEL_KIND: usize = 0xbc;
pub(super) const GUILD_TAG: usize = 0;
pub(super) const GUILD_ID: usize = 8;

const CHANNEL_LOOKUP: usize = 0xcc552e0;
const CHANNEL_INDEX: usize = 0xca97870;
const STORE_READ: usize = 0xc845b20;
const UNREAD: usize = 0xccfbbc0;
const UNREAD_AT_TIME: usize = 0xcce9560;
const VOCAL_UNREAD: usize = 0xcc6ddb0;
const CLOCK: usize = 0xfe25940;
const LAST_MESSAGE: usize = 0xccf5430;

pub(super) struct Entries {
    pub(super) unread: usize,
    pub(super) vocal_unread: usize,
    pub(super) clock: usize,
    pub(super) last_message: usize,
}

#[rustfmt::skip]
const BODIES: &[(usize, usize, &str)] = &[
    // A native caller passes the guard's State and the ID to the unread wrapper.
    (0x107203c7, 0xe7, "6a8a1efb5a19aed285e862e3fdbbf06b66dd4c87c88683e03aff52c7ba9b8516"),
    (UNREAD, 0x25, "7318d3185d60f7a059ded46476f9d9266d219422b9c9c7d08b3bc69dbc7f173f"),
    (CLOCK, 0x63, "2a8f809cebc5cfbae95771d656dd4999ab61d0c19790997eadb316d1ccf32ccc"),
    // The unread predicate uses the same bounded map lookup and the native
    // policy branches for text and threads, including joined-thread state.
    (UNREAD_AT_TIME, 0x21e, "6e12f9e0921d16f3119a4fed87f5b5e570ac77b70c0d56f4ce7e24b374f677df"),
    (0xcc70450, 0x390, "f0ba6f80de830c8842b142afab3f392c40c4071f48a389d71a3f52a61dab232b"),
    (0xcd07780, 0x204, "f162878a9a98b63f267b6b529eb7b2de24efe1bd8805ba82932d5915545fb736"),
    // The acknowledgement selector calls the voice-capable predicate with the
    // canonical Channel, the same native clock result and an absent context.
    (0xcc6db20, 0x28e, "a42860f100accd6b6db32b7f797a078022e364c28ed8e82d0dede974f8a30a1d"),
    (VOCAL_UNREAD, 0xf6, "f140145c3b24c3c69a320c478e23ea4725af23ec0f904a158d72f0aeee53d4d9"),
    (0xcce8580, 0x243, "90edea7f22f30560f338af001e904dad6ba1137f678946444cc6504ce40ace64"),
    // The stock read_states.rs acknowledgement preparer borrows the same State,
    // walks requested IDs, then uses the discriminant and payload of the latest
    // message getter to construct (channel_id, message_id) pairs.
    (0x3c5e2a0, 0x5ce, "77e906207a1ecca929b735890e8e9ab12890c1a4adcfe0f05fa8984c9b8300f7"),
    (0xcc6d1d0, 0x11b, "49e8e8bbf6689ab837c59075e1469fe58cabab78adf7bc9af584a89828fc1b59"),
    (0xbf33530, 0x154, "834ca8d81a02f641a8eca7f16dcc6f4b7add220ce29e0d502e39d76d3ccbd6dc"),
    (0xbcc93e0, 0x108, "03809d5ceb0ac8c192e00635601b327aec6ee0e24fa3b007672d2d0f26e7ff2e"),
    (LAST_MESSAGE, 0x162, "9b0f80505d3cc7af37c0ce966ffff646547f702b02b5b29457d8b0b931062955"),
    // Both validated serializers name the getter's fallback Channel field.
    (0xc017310, 0x371, "b293c8bdbb0d499897f24c6498263e9b93db5774df1d5a575a21cdde0aafec83"),
    (0x11e35e80, 0x95c, "608f154a954699bbac9641c87d78c9f6d2f669bcade94838a661156d0143a878"),
];

pub(super) fn current(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Option<Entries> {
    let base = scan.pdata?.0;
    base.checked_add(0x1a4cf960)?;
    let address = |rva| base + rva;
    if x86::Abi::of(scan) != x86::Abi::Win64
        || scan.pointer_width != 8
        || store.state_offset != 0x10
        || store.read_wrapper != address(STORE_READ)
        || store.channel_lookup != address(CHANNEL_LOOKUP)
        || store.channels != CHANNELS
        || store.channel_id != CHANNEL_ID
        || store.guild_tag != GUILD_TAG
        || store.guild_id != GUILD_ID
        || store.channel_debug != address(0xc017310)
        || store.channel_json != address(0x11e35e80)
    {
        return None;
    }
    for &(rva, bytes, digest) in BODIES {
        pinned(scan, address(rva), bytes, digest)?;
    }

    for (from, offset, to) in [
        (0x107203c7, 0x30, STORE_READ),
        (0x107203c7, 0x3f, UNREAD),
        (UNREAD, 0xc, CLOCK),
        (CHANNEL_LOOKUP, 8, CHANNEL_INDEX),
        (UNREAD_AT_TIME, 0x24, CHANNEL_INDEX),
        (UNREAD_AT_TIME, 0xb9, 0xcc70450),
        (UNREAD_AT_TIME, 0xf2, 0xcd07780),
        (0x3c5e2a0, 0x173, STORE_READ),
        (0x3c5e2a0, 0x1a0, 0xcc6d1d0),
        (0xcc6d1d0, 0x38, 0xbf33530),
        (0xbf33530, 0x102, 0xbcc93e0),
        (0xbf33530, 0xaa, LAST_MESSAGE),
        (0xbcc93e0, 0x9d, 0xcc6db20),
        (0xbcc93e0, 0xb2, LAST_MESSAGE),
        (0xcc6db20, 0x162, CLOCK),
        (0xcc6db20, 0x175, VOCAL_UNREAD),
        (VOCAL_UNREAD, 0xc5, 0xcce8580),
    ] {
        if call(scan, address(from), offset) != Some(address(to)) {
            return None;
        }
    }

    for (from, offset, to) in [
        (UNREAD, 0x20, UNREAD_AT_TIME),
        (VOCAL_UNREAD, 0xe4, 0xcc70450),
    ] {
        let jump = address(from + offset);
        if x86::jump_target(scan, scan.read(jump, 5)?, jump) != Some(address(to)) {
            return None;
        }
    }

    let read_states_location = address(0x146298b8);
    let source_path_length = scan.read_usize(read_states_location + 8)?;
    if !(32..=200).contains(&source_path_length)
        || !scan
            .read(scan.read_usize(read_states_location)?, source_path_length)?
            .ends_with(b"/src\\ops\\read_states.rs")
        || [0x17ef347b, 0x1a4cf951]
            .iter()
            .any(|&rva| scan.read(address(rva), 15) != Some(b"last_message_id"))
    {
        return None;
    }

    Some(Entries {
        unread: address(UNREAD),
        vocal_unread: address(VOCAL_UNREAD),
        clock: address(CLOCK),
        last_message: address(LAST_MESSAGE),
    })
}
