//! Owned Server Info projections from a clean borrow of the official UI Store.

use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store::{Lease, Metadata},
    reference_scan::ReferenceScan,
};
use embercord_features::{
    message_logger::{sender::Asset, valid_author_label},
    server_info::{Owner, RelationshipKind, Relationships},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::c_void,
    num::NonZeroU64,
};

#[path = "people/layout.rs"]
mod layout;
#[path = "people/relationships.rs"]
mod relationships;

pub(crate) struct OwnerFacts {
    pub(crate) owner: Owner<u64, String>,
    pub(crate) display_name: String,
}

pub(crate) struct UserFacts {
    pub(crate) username: Option<String>,
    pub(crate) display_name: String,
    pub(crate) avatar: Option<String>,
}

pub(crate) struct RelationshipFacts {
    pub(crate) relationships: Relationships<u64>,
    pub(crate) users: BTreeMap<u64, UserFacts>,
}

type Lookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
crate::fn_ptr_addr!(Lookup, lookup_addr);
crate::fn_ptr_opt_addr!(Lookup, lookup_opt_addr);

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct People {
    #[serde(with = "lookup_addr")]
    guild: Lookup,
    #[serde(with = "lookup_addr")]
    member: Lookup,
    #[serde(with = "lookup_opt_addr")]
    user: Option<Lookup>,
    relationships: Option<relationships::Reader>,
    guilds: usize,
    members: usize,
}

/// Exact bodies per Phoenix build. 2.0.102170 keeps every 101989 size, call
/// offset, jump table and field operand on these paths. Only relocated call
/// and data displacements change these digests. The User getter is identical.
pub(super) struct Build {
    index: &'static str,
    renderer: &'static str,
    query: &'static str,
    snapshot: &'static str,
    select: &'static str,
    enumerate: &'static str,
    predicate: &'static str,
    read: &'static str,
    formatter: &'static str,
}

const BUILDS: [Build; 2] = [
    // 2.0.101989
    Build {
        index: "0c893d6d0f193459a4552ff41be4f6b2e7b48cff3032d60d490593117fad6f2d",
        renderer: "615d3fda932a1ea3a21ec8b4428915cbf86d3d4157a8ada23a3a1d3972e8b3e9",
        query: "eebf6c21d2cdd49a15349789136c8bf5a925479a0b651dd2bef820b9c4009b99",
        snapshot: "7fe147a9d1c194a19d0118b5fe7811a40a6183bd5b72699041f849fb776712c9",
        select: "992041a4f23c983cb58cfe300536feb117aab24b5c839148092808a5fc0aebaf",
        enumerate: "b052abc1e58d94240e9418e54a5c83eebd7a0fe139ee072a6f433a4647e0d975",
        predicate: "942078b90248a3d1d7a597afc7d275ec041120d4267c6374caf00dab8bbb96f4",
        read: "43aa5b09d336da8048b7a43f75e6cbab851846dee7301b123c823853eb49a512",
        formatter: "1495dfb5631fa021b80a1e91f98e9f927af1f6d43972c5c99695a748c986e071",
    },
    // 2.0.102170
    Build {
        index: "eabbee1b2464bb8ec228309ef71f133443b024a431c8fa64b252ad690191c72f",
        renderer: "581d4baf4bbcaf74240798a19eeb5bc92f4964881e25a537eecdc6c6b04aaa2f",
        query: "1629184ab5e02756f0bf748ece813ad197f4bca81d6e766a95490f6950b9b7ac",
        snapshot: "4bb998768de0162063b7eca1b0afb95302ad2fd370815609276cc3ef7b9b05e4",
        select: "20b63129e789ac55084e1394fe3a4f6284ce711ae7d22b472a7cf4219447138a",
        enumerate: "e7e488ba95be3dbb891574c49a2617914bde7f04cfe6f0802a48db707a1af3b0",
        predicate: "55b16c51a0b15f1a375b7789cffb5b7b7e1123d4a5681818c358fa8eb1a25659",
        read: "41417a16f17261d017c3ae66e32205639010837a4cd26699125cc8a3740e726c",
        formatter: "b04c12e5c350c0d6afad6af1897adaf030ae790a048a6cf4a68be110112239f9",
    },
];

/// The unique restricted-accounts renderer selects one build. Every later
/// People body is checked against that build only.
fn build(scan: &ReferenceScan<'_, '_>) -> Option<&'static Build> {
    let renderer = relationships::renderer(scan)?;
    BUILDS.iter().find(|build| {
        crate::native_layout_read::pinned(
            scan,
            renderer,
            relationships::RENDERER_BYTES,
            build.renderer,
        )
        .is_some()
    })
}

impl People {
    pub(crate) fn locate(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Result<Self, String> {
        layout::verify(scan, store)?;
        let build = build(scan);
        let user = build.and_then(|build| layout::user_lookup(scan, store, build));
        // SAFETY: the shared Store profile already proves both immutable lookup ABIs.
        Ok(Self {
            guild: unsafe { std::mem::transmute::<usize, Lookup>(store.guild_lookup) },
            member: unsafe { std::mem::transmute::<usize, Lookup>(store.member_lookup) },
            // SAFETY: this optional getter has two stock avatar callers and retains
            // the existing Store's pure Snowflake hash and equality functions.
            user: user.map(|address| unsafe { std::mem::transmute::<usize, Lookup>(address) }),
            relationships: build
                .and_then(|build| relationships::Reader::locate(scan, store, user, build)),
            guilds: store.guilds,
            members: store.members,
        })
    }

    pub(crate) fn supports_account_users(&self) -> bool {
        self.user.is_some()
    }

    /// The canonical account record is independent of the selected guild.
    pub(crate) fn account_user(&self, lease: &Lease<'_>, id: NonZeroU64) -> Option<UserFacts> {
        // SAFETY: the same Store lease covers both the lookup and owned copy.
        // No Member is supplied, so guild-specific fields are never read.
        let facts = unsafe {
            let user = self.user(lease, id, None)?;
            read_user(user, None, id, id)?
        };
        Some(UserFacts {
            username: facts.username,
            display_name: facts.display_name,
            avatar: facts.account_avatar,
        })
    }

    pub(super) fn supports_tabs(&self) -> bool {
        self.user.is_some() && self.relationships.is_some()
    }

    pub(crate) fn owner(&self, lease: &Lease<'_>, guild: u64, owner: u64) -> Option<OwnerFacts> {
        let guild = NonZeroU64::new(guild)?;
        let owner = NonZeroU64::new(owner)?;
        // SAFETY: the supplied clean Store lease owns the Guild, Member, and all their
        // child allocations until the caller returns. Each lookup checks its exact key.
        let facts = unsafe {
            let guild_record = self.guild(lease, guild)?;
            let member = self.member(guild_record, owner);
            let user = self.user(lease, owner, member)?;
            read_user(user, member, guild, owner)?
        };
        Some(OwnerFacts {
            owner: Owner {
                user: owner.get(),
                guild_avatar: facts.guild_avatar,
                account_avatar: facts.account_avatar,
            },
            display_name: facts.display_name,
        })
    }

    pub(crate) fn relationships(
        &self,
        lease: &Lease<'_>,
        guild: u64,
        kind: RelationshipKind,
        first: usize,
    ) -> Option<RelationshipFacts> {
        let reader = self.relationships?;
        let guild = NonZeroU64::new(guild)?;
        let mut users = BTreeMap::new();
        let mut guild_members = BTreeSet::new();
        let mut statuses = BTreeMap::new();
        // SAFETY: all pointers come from the same immutable clean State. An absent
        // member lookup cannot add a row, and all values leaving the lease are owned.
        let related_ids = unsafe {
            let guild_record = self.guild(lease, guild)?;
            let related_ids = reader.ids(lease, kind)?;
            // Count all matching IDs, but only resolve visible users, avatars and
            // presence. These temporary Member borrows never leave the Store lease.
            let matches: Vec<_> = related_ids
                .iter()
                .copied()
                .filter_map(|id| {
                    let member = self.member(guild_record, id)?;
                    guild_members.insert(id.get());
                    Some((id, member))
                })
                .collect();
            for &(id, member) in &matches[super::panel::visible_rows(first, matches.len())] {
                if let Some(status) = reader.status(lease, id) {
                    statuses.insert(id.get(), status.into());
                }
                if let Some(user) = self.user(lease, id, Some(member))
                    && let Some(facts) = read_user(user, Some(member), guild, id)
                {
                    users.insert(
                        id.get(),
                        UserFacts {
                            username: facts.username,
                            display_name: facts.display_name,
                            avatar: facts.guild_avatar.or(facts.account_avatar),
                        },
                    );
                }
            }
            related_ids.into_iter().map(NonZeroU64::get).collect()
        };
        Some(RelationshipFacts {
            relationships: Relationships {
                kind,
                related_ids,
                guild_members,
                statuses,
            },
            users,
        })
    }

    unsafe fn guild(&self, lease: &Lease<'_>, guild: NonZeroU64) -> Option<*const u8> {
        let state = unsafe { lease.source_state() }.cast::<u8>();
        let pointer = unsafe { (self.guild)(state.add(self.guilds).cast(), &guild.get()) };
        (!pointer.is_null()).then_some(pointer)
    }

    unsafe fn member(&self, guild: *const u8, user: NonZeroU64) -> Option<*const u8> {
        let pointer = unsafe { (self.member)(guild.add(self.members).cast(), &user.get()) };
        (!pointer.is_null()).then_some(pointer)
    }

    unsafe fn user(
        &self,
        lease: &Lease<'_>,
        id: NonZeroU64,
        member: Option<*const u8>,
    ) -> Option<*const u8> {
        if let Some(lookup) = self.user {
            let state = unsafe { lease.source_state() }.cast::<u8>();
            let pointer = unsafe { lookup(state.add(layout::USERS).cast(), &id.get()) };
            if !pointer.is_null() {
                return Some(pointer);
            }
        }
        let pointer = unsafe {
            member?
                .add(layout::MEMBER_USER)
                .cast::<*const u8>()
                .read_unaligned()
        };
        (!pointer.is_null()).then_some(pointer)
    }
}

struct MemberFacts {
    username: Option<String>,
    display_name: String,
    guild_avatar: Option<String>,
    account_avatar: Option<String>,
}

unsafe fn read_user(
    user: *const u8,
    member: Option<*const u8>,
    guild: NonZeroU64,
    id: NonZeroU64,
) -> Option<MemberFacts> {
    use layout::{MEMBER_AVATAR, MEMBER_NICK, USER_AVATAR, USER_GLOBAL, USER_ID, USER_NAME};

    if unsafe { user.add(USER_ID).cast::<u64>().read_unaligned() } != id.get() {
        return None;
    }

    // The string pair points to a native Arc allocation. Copy data while the Member
    // and User remain borrowed. An optional field's inactive length is never read.
    let member_nick = member.and_then(|member| unsafe { copy_text(member.add(MEMBER_NICK)) });
    let global_name = unsafe { copy_text(user.add(USER_GLOBAL)) };
    let username =
        unsafe { copy_text(user.add(USER_NAME)) }.filter(|name| valid_author_label(name));
    let display_name = [member_nick, global_name]
        .into_iter()
        .flatten()
        .find(|name| valid_author_label(name))
        .or_else(|| username.clone())?;

    let guild_avatar = member
        .and_then(|member| unsafe { copy_text(member.add(MEMBER_AVATAR)) })
        .and_then(|hash| avatar_url(Asset::avatar(id, Some((guild, &hash)), None, None), &hash));
    let account_hash = unsafe { copy_text(user.add(USER_AVATAR)) };
    let discriminator = unsafe { discriminator(user) };
    let account_avatar = avatar_url(
        Asset::avatar(id, None, account_hash.as_deref(), discriminator.as_deref()),
        account_hash.as_deref().unwrap_or_default(),
    );
    Some(MemberFacts {
        username,
        display_name,
        guild_avatar,
        account_avatar,
    })
}

unsafe fn copy_text(field: *const u8) -> Option<String> {
    let allocation = unsafe { field.cast::<*const u8>().read_unaligned() };
    if allocation.is_null() {
        return None;
    }
    let len = unsafe {
        field
            .add(size_of::<usize>())
            .cast::<usize>()
            .read_unaligned()
    };
    if len > 1024 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(allocation.add(layout::ARC_STR_HEADER), len) };
    Some(std::str::from_utf8(bytes).ok()?.to_owned())
}

unsafe fn discriminator(user: *const u8) -> Option<String> {
    let field = unsafe { user.add(layout::USER_DISCRIMINATOR) };
    let len = usize::from(unsafe { field.read() });
    // The native default-avatar path uses the snowflake index when no legacy
    // discriminator is supplied. Its unused inline bytes are uninitialized.
    if matches!(len, 0 | 0xff) {
        return Some("0".into());
    }
    if !matches!(len, 1 | 4) {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(field.add(1), len) };
    bytes
        .iter()
        .all(u8::is_ascii_digit)
        .then(|| bytes.iter().copied().map(char::from).collect())
}

fn avatar_url(asset: Option<Asset>, hash: &str) -> Option<String> {
    let mut url = asset?.url();
    if hash.starts_with("a_") {
        url.truncate(url.len() - ".png".len());
        url.push_str(".gif");
    }
    url.push_str("?size=512");
    Some(url)
}

#[cfg(all(test, target_arch = "x86_64"))]
mod signed {
    use super::*;

    /// File-only: the release Server Info readers on the signed client.
    /// No native call, Store lease or account data.
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn signed_people_and_guild_readers() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let seed =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        let reply =
            crate::message_actions::official_locators::locate_scanned(&scan, &menu, &seed)
                .unwrap();
        let store =
            crate::message_actions::official_store::prepare_scanned(&scan, &reply).unwrap();
        assert!(build(&scan).is_some(), "no build matches the restricted-accounts renderer");
        let people = People::locate(&scan, store.metadata()).unwrap();
        assert!(people.supports_account_users(), "User getter unavailable");
        assert!(people.supports_tabs(), "relationship reader unavailable");
        assert!(people.relationships.unwrap().has_presence(), "presence getter unavailable");
        crate::server_info::guild::prepare(&scan, &store).unwrap();
    }
}
