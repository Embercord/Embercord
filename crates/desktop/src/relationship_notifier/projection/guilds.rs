//! Current-account guild membership and outage state from the canonical Guild map.
use serde::{Deserialize, Serialize};
use super::{Id, Lookup, word};
use crate::{
    message_actions::official_store::{Lease, Prepared as Store},
    native_layout_read::{call, pinned},
    read_all_notifications_button::guilds::guild_ids,
    reference_scan::ReferenceScan,
    server_info::guild,
};
use embercord_features::relationship_notifier::DisplayName;
use std::collections::BTreeSet;

const MAP: usize = 0xbde8;
const GUILD_ID: usize = 0x1a8;
const JOINED_AT: usize = 0x218;
const MEMBERS: usize = 0x288;
const UNAVAILABLE: usize = 0x3b8;
const MEMBER_USER: usize = 0x48;
const USER_ID: usize = 0x28;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reader {
    display: guild::Reader,
    #[serde(with = "super::lookup_addr")]
    member: Lookup,
    guild_lookup: usize,
}

/// Exact bodies per Phoenix build. 2.0.102170 keeps every 101989 size and
/// call offset. Only relocated displacements change these digests. The
/// Store-proven guild getter selects the build.
struct Profile {
    guild_lookup: &'static str,
    member_lookup: &'static str,
    delete: &'static str,
    create: &'static str,
}

const BUILDS: [Profile; 2] = [
    // 2.0.101989
    Profile {
        guild_lookup: "a0000091c750139e818a05041ce03d6cb95264ef7b31af0df8e2658c46267ce2",
        member_lookup: "9bb5ae7cad133e22ee9ceeb43ed18f1731b85a02721bc784a8bf199baac7e7b1",
        delete: "c8bc7d2a8c91b7d1beab53a587a04cbbfa12d9141b9bf7cde653e8a3bb9de0ce",
        create: "b01251b7be6906aff22a5e2f359abd7f6c5b313d6dbdd4f223feaa67f3fdfb88",
    },
    // 2.0.102170
    Profile {
        guild_lookup: "f0282d79c8ae2ee85a3c40465d71f3fa9348ee20015a6d03649a08078c7d4675",
        member_lookup: "c28391953c53109a92cd1adbc2862f6d9eb4e1a8b60533456d8318cd013e98f0",
        delete: "68978ed970c7cd8b8febcc7db9396c160fb76e6dfda3e294c95589ca8587f731",
        create: "fbe758916a12e90e1930bfe719296e6278b5be7f14cdc4e9c778483c9f648ec7",
    },
];

impl Reader {
    pub(super) fn locate(scan: &ReferenceScan<'_, '_>, store: &Store) -> Result<Self, String> {
        let m = store.metadata();
        let changed = "RelationshipNotifier guild membership or outage layout changed";
        let profile = BUILDS
            .iter()
            .find(|profile| pinned(scan, m.guild_lookup, 0x127, profile.guild_lookup).is_some())
            .ok_or(changed)?;
        if (m.guilds, m.members) != (MAP, MEMBERS)
            || availability(scan, m.guild_lookup, profile).is_none()
        {
            return Err(changed.into());
        }
        pinned(scan, m.member_lookup, 0x49, profile.member_lookup).ok_or(changed)?;
        // SAFETY: the Server Info profile proves the immutable Guild/Member getters
        // and the User and Member fields are already verified by People::locate.
        Ok(Self {
            display: guild::prepare(scan, store)?,
            member: unsafe { std::mem::transmute::<usize, Lookup>(m.member_lookup) },
            guild_lookup: m.guild_lookup,
        })
    }

    pub(super) unsafe fn read(
        &self,
        lease: &Lease<'_>,
        state: *const u8,
        account: Id,
    ) -> Option<(Vec<super::super::GuildMembership>, BTreeSet<Id>)> {
        super::super::mark(38);
        let Some(ids) = (unsafe { guild_ids(state.add(MAP)) }) else {
            super::super::mark(39);
            return None;
        };
        let mut seen = BTreeSet::new();
        let mut unavailable = BTreeSet::new();
        let mut guilds = Vec::new();
        for id in ids {
            if !seen.insert(id) {
                super::super::mark(40);
                return None;
            }
            // SAFETY: the validated getter supplies the same Guild value as
            // the outage reducer. The callback keeps all reads in the lease.
            let Some((embedded, tag, joined)) = (unsafe {
                lease.with_server_info_guild(self.guild_lookup, id.get(), |guild| {
                    let embedded = guild.add(GUILD_ID).cast::<u64>().read_unaligned();
                    let tag = guild.add(UNAVAILABLE).read();
                    let joined = embedded == id.get() && tag <= 1 && self.joined(guild, account);
                    Some((embedded, tag, joined))
                })
            }) else {
                super::super::mark(41);
                return None;
            };
            if embedded != id.get() {
                super::super::mark(42);
                return None;
            }
            if tag > 1 {
                super::super::mark(43);
                return None;
            }
            let outage = tag == 1;
            if outage {
                super::super::mark(45);
                unavailable.insert(id);
            }
            if !joined {
                if !outage {
                    super::super::mark(44);
                    return None;
                }
                continue;
            }
            let display = self.display.display(lease, id.get());
            let Some((name, icon)) = display else {
                if outage {
                    continue;
                }
                super::super::mark(46);
                return None;
            };
            guilds.push(super::super::GuildMembership {
                guild: id,
                member: Some(account),
                display: DisplayName { name, icon },
            });
        }
        Some((guilds, unavailable))
    }

    unsafe fn joined(&self, guild: *const u8, account: Id) -> bool {
        // The native joined timestamp belongs to the current account's Guild.
        // When absent, require the exact embedded self Member in the same record.
        match unsafe { word(guild, JOINED_AT) } {
            1 => (unsafe { word(guild, JOINED_AT + 8) }) != 0,
            0 => {
                let member = unsafe { (self.member)(guild.add(MEMBERS).cast(), &account.get()) };
                if member.is_null() {
                    return false;
                }
                let user = unsafe { member.add(MEMBER_USER).cast::<*const u8>().read_unaligned() };
                !user.is_null()
                    && unsafe { user.add(USER_ID).cast::<u64>().read_unaligned() } == account.get()
            }
            _ => false,
        }
    }
}

fn availability(scan: &ReferenceScan<'_, '_>, lookup: usize, profile: &Profile) -> Option<()> {
    pinned(scan, lookup, 0x127, profile.guild_lookup)?;
    let delete = gateway_handler(
        scan,
        b"GUILD_DELETE",
        0xb69,
        profile.delete,
    )?;
    let create = gateway_handler(
        scan,
        b"GUILD_CREATE",
        0xb11,
        profile.create,
    )?;
    // Both reducers match the same guild key and 0x3c8 bucket as the
    // canonical getter. On outage Delete sets bucket end -8; Create reads it.
    // The getter returns bucket +8, so the byte is Guild +0x3b8.
    let hash = call(scan, lookup, 0x3a)?;
    let equality = call(scan, lookup, 0xa8)?;
    (call(scan, delete, 0x47b)? == hash
        && call(scan, delete, 0x4f8)? == equality
        && call(scan, create, 0x398)? == hash
        && call(scan, create, 0x42a)? == equality)
        .then_some(())
}

fn gateway_handler(
    scan: &ReferenceScan<'_, '_>,
    name: &[u8],
    bytes: usize,
    digest: &str,
) -> Option<usize> {
    let mut handler = None;
    for label in scan.find_bytes_iter(name) {
        for record in scan.find_bytes_iter(&label.to_le_bytes()) {
            if scan.read_usize(record.checked_add(8)?) != Some(name.len()) {
                continue;
            }
            let entry = scan.read_usize(record.checked_add(16)?)?;
            if pinned(scan, entry, bytes, digest).is_none() {
                continue;
            }
            if handler
                .replace(entry)
                .is_some_and(|earlier| earlier != entry)
            {
                return None;
            }
        }
    }
    handler
}
