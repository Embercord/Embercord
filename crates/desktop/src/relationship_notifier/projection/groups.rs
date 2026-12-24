//! Group membership from the native private-channel set used by PinDMs.
use serde::{Deserialize, Serialize};
use super::{Id, Lookup, visit_table, word};
use crate::{
    message_actions::official_store::Metadata,
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use std::collections::BTreeSet;

const PRIVATE_IDS: usize = 0xbe10;
const NAME: usize = 0x60;
const KIND: usize = 0xbc;
const PRIVATE_DATA: usize = 0x90;
const RECIPIENT_IDS: usize = 0x10;
const ICON: usize = 0x40;
const RECIPIENT_USERS: usize = 0x58;
const USER_BYTES: usize = 0x90;
const USER_ID: usize = 0x28;
const USER_NAME: usize = 0x18;
const MAX_RECIPIENTS: usize = 128;
const MAX_RECIPIENT_LOOKUPS: usize = 16384;

/// Exact bodies per Phoenix build. 2.0.102170 keeps every 101989 size, call
/// and jump offset and the same Store fields. Only relocated call and data
/// displacements change these digests. The producer selects the build.
struct Profile {
    producer: &'static str,
    private: &'static str,
    private_set: &'static str,
    collect: &'static str,
    project: &'static str,
    recipient_lookup: &'static str,
    json: &'static str,
    names: &'static str,
    ids: &'static str,
    recipient_ids: &'static str,
}

const BUILDS: [Profile; 2] = [
    // 2.0.101989
    Profile {
        producer: "9b8016a282f23fbd6e4ff0fb677bb16ccb10bfd30de92b6a9ec3acebfe981e99",
        private: "1587d1a5c9643fe3b1ef80d7884596b34618357287925d2e08b2112b075953b8",
        private_set: "8ac4ed2952e599468058d979e92f3d0ec346fbe0ad8b2818ae3f7a71a62ff51b",
        collect: "66757b3ab3994be32c9fac9d72a95682286accaa937e86149230886dcac5680f",
        project: "22049981c8f9f4c4c4efc34c2e2f1925972fac06869e30166042f23ad4f156df",
        recipient_lookup: "ee0f6056dc61d247362fd8908a10741f935a263cbd207a0e9b9a3c1d521900b3",
        json: "608f154a954699bbac9641c87d78c9f6d2f669bcade94838a661156d0143a878",
        names: "c60e23bd99956fbbf793f83b285e6560a77c6b0c74d5b2f1355536c7e728bbc2",
        ids: "1e1dc11464b8143db048f69d8e79756f85e1dc09b48905e578f06acee22d37e5",
        recipient_ids: "bafc5ccce8f40bb2bb9d94d53d5f0e456c7970cdb42302d035c79c57ac44d873",
    },
    // 2.0.102170
    Profile {
        producer: "2bd464bae9cab30a1dac707eba10b4b0aa614424fefe7ac213dc42bb1a69f12a",
        private: "b05350520077edb3446816ac615c0e38be8b435afcc598fb4e82400e0ff7d820",
        private_set: "bfd6c1098fe3193c0c5d4ff9e9d986932681f908963ce5e46e8ec8ffa4b7b157",
        collect: "374b1e4e0e4bc513873696ad6a70fec0a0d286b90ccfadff866ba9366f8be7e9",
        project: "b1ffe3947cafa79934727bfcccb9a425804ab3e535d02992bf5f44e56092285e",
        recipient_lookup: "9596909f54fed9a322d1b0bfac10f503b9f0110b83837f34b5c6a1d7e6bc436f",
        json: "f5947597cb894629c88b50be0670b45729c130a371314e3c42b41530dde49816",
        names: "de1eeab3df3bcf016af5ca4ca37de7aa7861d09b617c6cdc853e3d28c6315be7",
        ids: "02f2d8d47a36d7020c949dbfef93baa213d0b04add83b9df6ed5289ff51cd5d2",
        recipient_ids: "48dbe37740add652ea1109c71f51908351305cfeab8a49586705aea229ab3986",
    },
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reader {
    #[serde(with = "super::lookup_addr")]
    channel: Lookup,
}

impl Reader {
    pub(super) fn locate(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Option<Self> {
        if (store.channels, store.channel_id, store.guild_tag) != (0x3af0, 0x58, 0) {
            return None;
        }
        pinned(
            scan,
            store.channel_lookup,
            0x33,
            "c69d063c8ad7f14bd2bcdaef3b99b1558d250e82523f3665234d683d0c18923c",
        )?;
        // The PinDMs unread producer reads the private IDs from the shared native
        // iterator. Its set difference proves the authoritative hash set layout.
        let prologue = b"\x55\x41\x57\x41\x56\x56\x57\x53\x48\x81\xec\xd8\0\0\0\x48\x8d\xac\x24\x80\0\0\0\x48\xc7";
        let mut producers = scan.find_bytes_iter(prologue).filter_map(|start| {
            BUILDS
                .iter()
                .find(|profile| pinned(scan, start, 0x101, profile.producer).is_some())
                .map(|profile| (start, profile))
        });
        let (producer, profile) = producers.next()?;
        if producers.next().is_some() {
            return None;
        }
        let private = pinned_call(
            scan,
            producer,
            0x29,
            0x227,
            profile.private,
        )?;
        pinned_call(
            scan,
            private,
            0x101,
            0x2c6,
            profile.private_set,
        )?;
        let collect = pinned_call(
            scan,
            producer,
            0x5e,
            0x144,
            profile.collect,
        )?;
        let project = pinned_call(
            scan,
            collect,
            0x28,
            0x46f,
            profile.project,
        )?;
        // The private participant predicate traverses the same IDs and falls
        // back to the ordered inline Users when the snowflake Vec is empty.
        let recipient_lookup = call(scan, project, 0x1c3)?;
        if call(scan, project, 0x124)? != call(scan, store.guild_lookup, 0xa8)?
            || sha256(scan.read(recipient_lookup, 0xac)?)
                != profile.recipient_lookup
        {
            return None;
        }

        // Canonical Channel JSON names private data, recipient IDs, and icon.
        // The array writers identify plain snowflakes and the Arc<str> representation.
        let json = store.channel_json;
        pinned(
            scan,
            json,
            0x95c,
            profile.json,
        )?;
        let names = pinned_call(
            scan,
            json,
            0x194,
            0xdc,
            profile.names,
        )?;
        if call(scan, json, 0x4f8)? != names {
            return None;
        }
        let ids = pinned_call(
            scan,
            json,
            0x426,
            0xa3,
            profile.ids,
        )?;
        // The ID writer's terminal jump reaches the typed ordered Vec consumer.
        let tail = ids.checked_add(0x7d)?;
        let bytes = scan.read(tail, 5)?;
        if bytes[0] != 0xe9 {
            return None;
        }
        let recipient_ids = tail
            .checked_add(5)?
            .checked_add_signed(i32::from_le_bytes(bytes[1..].try_into().ok()?) as isize)?;
        pinned(
            scan,
            recipient_ids,
            0x176,
            profile.recipient_ids,
        )?;
        // SAFETY: this is the same pure, canonical Channel map lookup used by
        // the clean Store's channel/context readers.
        Some(Self {
            channel: unsafe { std::mem::transmute::<usize, Lookup>(store.channel_lookup) },
        })
    }

    pub(super) unsafe fn read(
        &self,
        state: *const u8,
        mut username: impl FnMut(Id) -> Option<String>,
    ) -> Option<Vec<super::super::GroupChannel>> {
        use super::super::{GROUP_DM, GroupChannel};
        super::super::mark(29);
        let mut groups = Vec::new();
        let mut seen = BTreeSet::new();
        let mut remaining = MAX_RECIPIENT_LOOKUPS;
        unsafe {
            visit_table(state.add(PRIVATE_IDS), 8, |bucket| {
                let Some(id) =
                    Id::new(bucket.cast::<u64>().read_unaligned()).filter(|id| seen.insert(*id))
                else {
                    super::super::mark(30);
                    return None;
                };
                let channel = (self.channel)(state.add(0x3af0).cast(), &id.get());
                if channel.is_null() || channel.add(0x58).cast::<u64>().read_unaligned() != id.get()
                {
                    super::super::mark(31);
                    return None;
                }
                let kind = channel.add(KIND).cast::<u16>().read_unaligned();
                if u32::from(kind) != GROUP_DM {
                    if !matches!(kind, 1 | 18) {
                        super::super::mark(32);
                    }
                    return matches!(kind, 1 | 18).then_some(());
                }
                super::super::mark(37);
                if word(channel, 0) != 0 {
                    super::super::mark(33);
                    return None;
                }
                let private = channel
                    .add(PRIVATE_DATA)
                    .cast::<*const u8>()
                    .read_unaligned();
                let Some(name) = text(channel, NAME, 1024) else {
                    super::super::mark(34);
                    return None;
                };
                let name = name.filter(|s| !s.is_empty());
                let (icon, recipient_usernames) = if private.is_null() {
                    // This is the stock optional sidecar's empty default.
                    (None, Vec::new())
                } else {
                    let Some(hash) = text(private, ICON, 128) else {
                        super::super::mark(35);
                        return None;
                    };
                    let Some(recipients) = recipients(private, &mut username, &mut remaining)
                    else {
                        super::super::mark(36);
                        return None;
                    };
                    (hash.and_then(|hash| icon(id, &hash)), recipients)
                };
                groups.push(GroupChannel {
                    id,
                    name,
                    recipient_usernames,
                    icon,
                });
                Some(())
            })?;
        }
        Some(groups)
    }
}

unsafe fn recipients(
    private: *const u8,
    username: &mut impl FnMut(Id) -> Option<String>,
    remaining: &mut usize,
) -> Option<Vec<Option<String>>> {
    let (ptr, len) = unsafe { vector(private.add(RECIPIENT_IDS), 8) }?;
    if len != 0 {
        *remaining = remaining.checked_sub(len)?;
        let ids = unsafe { std::slice::from_raw_parts(ptr.cast::<u64>(), len) };
        return ids.iter().map(|&id| Some(username(Id::new(id)?))).collect();
    }
    let embedded = unsafe {
        private
            .add(RECIPIENT_USERS)
            .cast::<*const u8>()
            .read_unaligned()
    };
    if embedded.is_null() {
        return Some(Vec::new());
    }
    let (ptr, len) = unsafe { vector(embedded, USER_BYTES) }?;
    *remaining = remaining.checked_sub(len)?;
    (0..len)
        .map(|index| {
            let user = unsafe { ptr.add(index * USER_BYTES) };
            let id = Id::new(unsafe { user.add(USER_ID).cast::<u64>().read_unaligned() })?;
            Some(username(id).or_else(|| unsafe { text(user, USER_NAME, 1024) }.flatten()))
        })
        .collect()
}

unsafe fn vector(owner: *const u8, stride: usize) -> Option<(*const u8, usize)> {
    let count = unsafe { word(owner, 0x10) };
    let capacity = unsafe { word(owner, 0) };
    let pointer = unsafe { owner.add(8).cast::<*const u8>().read_unaligned() };
    if capacity == usize::MAX
        || count > capacity
        || count > MAX_RECIPIENTS
        || pointer.is_null()
        || !pointer.addr().is_multiple_of(8)
    {
        return None;
    }
    pointer.addr().checked_add(count.checked_mul(stride)?)?;
    Some((pointer, count))
}

unsafe fn text(owner: *const u8, offset: usize, max: usize) -> Option<Option<String>> {
    let arc = unsafe { owner.add(offset).cast::<*const u8>().read_unaligned() };
    if arc.is_null() {
        return Some(None);
    }
    let len = unsafe { word(owner, offset + 8) };
    if len > max {
        return None;
    }
    arc.addr().checked_add(0x10)?.checked_add(len)?;
    let bytes = unsafe { std::slice::from_raw_parts(arc.add(0x10), len) };
    Some(Some(std::str::from_utf8(bytes).ok()?.to_owned()))
}

fn icon(id: Id, hash: &str) -> Option<String> {
    let (digest, extension) = hash
        .strip_prefix("a_")
        .map_or((hash, "png"), |hash| (hash, "gif"));
    (digest.len() == 32 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())).then(|| {
        format!("https://cdn.discordapp.com/channel-icons/{id}/{hash}.{extension}?size=512")
    })
}
