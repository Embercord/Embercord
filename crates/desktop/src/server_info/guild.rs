//! Selected guild metadata copied from the verified clean Store lease.
use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store::{Lease, Prepared},
    reference_scan::ReferenceScan,
};
use embercord_features::server_info::Guild;
use phoenix_hook::x86;

#[path = "guild/layout.rs"]
mod layout;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reader {
    lookup: usize,
}

pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>, store: &Prepared) -> Result<Reader, String> {
    layout::verify(scan, store.metadata())
        .map(|lookup| Reader { lookup })
        .ok_or_else(|| "official Server Info guild layout changed".into())
}

impl Reader {
    /// Lend the channel IDs in their original Store order to a synchronous visitor.
    /// Both the guild and every entry remain owned by this exact clean lease.
    pub(crate) fn visit_channels(
        &self,
        lease: &Lease<'_>,
        id: u64,
        visit: impl FnMut(u64) -> Option<()>,
    ) -> Option<()> {
        // SAFETY: prepare matches the canonical map, embedded identity and Vec layout.
        unsafe {
            lease.with_server_info_guild(self.lookup, id, |guild| {
                if guild.add(layout::ID).cast::<u64>().read_unaligned() != id {
                    return None;
                }
                visit_channels(guild, visit)
            })
        }
    }

    /// Minimal display data for account-owned notifications. Do not copy
    /// unrelated server properties when reconciling membership.
    pub(crate) fn display(
        &self,
        lease: &Lease<'_>,
        id: u64,
    ) -> Option<(String, Option<String>)> {
        // SAFETY: prepare verifies the canonical identity and both string fields.
        unsafe {
            lease.with_server_info_guild(self.lookup, id, |guild| {
                if guild.add(layout::ID).cast::<u64>().read_unaligned() != id {
                    return None;
                }
                let arc = guild.add(layout::NAME).cast::<usize>().read_unaligned();
                if arc == 0 { return None; }
                let len = guild.add(layout::NAME + 8).cast::<usize>().read_unaligned();
                if len == 0 { return None; }
                let name = text(arc.checked_add(0x10)?, len)?;
                let icon = optional_text(guild, layout::ICON)?
                    .and_then(|hash| asset(id, &hash, "icons", 512));
                Some((name, icon))
            })
        }
    }

    pub(crate) fn project(
        &self,
        lease: &Lease<'_>,
        id: u64,
        details: bool,
        reason: &std::cell::Cell<&'static str>,
    ) -> Option<Guild<u64, String>> {
        // SAFETY: prepare verifies the cache-to-properties layout for this exact
        // lookup. The synchronous callback copies everything before the guard ends.
        unsafe {
            lease.with_server_info_guild(self.lookup, id, |guild| {
                project(lease, guild, id, details, reason)
            })
        }
    }
}

unsafe fn project(
    lease: &Lease<'_>,
    guild: *const u8,
    id: u64,
    details: bool,
    reason: &std::cell::Cell<&'static str>,
) -> Option<Guild<u64, String>> {
    // All reads use the Guild value returned by the canonical keyed lookup.
    // The properties constructor and serializer agree on this embedded ID.
    unsafe {
        reason.set("The cached server identity changed.");
        if guild.add(layout::ID).cast::<u64>().read_unaligned() != id {
            return None;
        }
        reason.set("The server name is unavailable.");
        let name_arc = guild.add(layout::NAME).cast::<usize>().read_unaligned();
        let name_len = guild.add(layout::NAME + 8).cast::<usize>().read_unaligned();
        if name_arc == 0 || name_len == 0 {
            return None;
        }
        let name = text(name_arc.checked_add(0x10)?, name_len)?;

        reason.set("The server icon is unavailable.");
        let icon =
            optional_text(guild, layout::ICON)?.and_then(|hash| asset(id, &hash, "icons", 512));
        reason.set("The server banner is unavailable.");
        let banner = optional_text(guild, layout::BANNER)?
            .and_then(|hash| asset(id, &hash, "banners", 1024));
        reason.set("The server boost information is unavailable.");
        let boost_count = match guild
            .add(layout::BOOST_COUNT)
            .cast::<u32>()
            .read_unaligned()
        {
            0 => None,
            1 => Some(
                guild
                    .add(layout::BOOST_COUNT + 4)
                    .cast::<u32>()
                    .read_unaligned(),
            ),
            _ => return None,
        };
        reason.set("The join date is unavailable.");
        let joined_at_ms = match guild.add(layout::JOINED_AT).cast::<u64>().read_unaligned() {
            0 => None,
            1 => Some(
                guild
                    .add(layout::JOINED_AT + 8)
                    .cast::<u64>()
                    .read_unaligned(),
            ),
            _ => return None,
        };
        reason.set("The role count is unavailable.");
        let roles = guild.add(layout::ROLES).cast::<usize>().read_unaligned();
        let role_count_with_everyone =
            u32::try_from(crate::native_layout_read::word(roles, 0x28)?).ok()?;

        reason.set("The server description or locale is unavailable.");
        Some(Guild {
            name,
            description: optional_text(guild, layout::DESCRIPTION)?,
            icon,
            banner,
            owner: guild.add(layout::OWNER).cast::<u64>().read_unaligned(),
            created_at_ms: (id >> 22) + 1_420_070_400_000,
            joined_at_ms,
            vanity_code: optional_text(guild, layout::VANITY)?,
            preferred_locale: optional_text(guild, layout::LOCALE)?,
            verification_level: guild.add(layout::VERIFICATION).read(),
            boost_count,
            boost_tier: Some(guild.add(layout::BOOST_TIER).read()),
            channel_count_with_null_category: if details {
                channel_count(lease, guild, id)
            } else {
                None
            },
            role_count_with_everyone,
        })
    }
}

/// The signed serializers use -1 for an absent 24-byte native string and
/// offset 8/16 for the pointer and length of a present string.
unsafe fn optional_text(guild: *const u8, offset: usize) -> Option<Option<String>> {
    unsafe {
        let field = guild.add(offset).cast::<usize>();
        let capacity = field.read_unaligned();
        if capacity == usize::MAX {
            return Some(None);
        }
        let len = field.add(2).read_unaligned();
        if len > capacity {
            return None;
        }
        if len == 0 {
            return Some(None);
        }
        text(field.add(1).read_unaligned(), len).map(Some)
    }
}

fn text(ptr: usize, len: usize) -> Option<String> {
    if ptr == 0 || len > 16_384 {
        return None;
    }
    ptr.checked_add(len)?;
    let bytes = x86::read_memory(ptr, len)?;
    if bytes.len() != len {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn asset(id: u64, hash: &str, directory: &str, size: u16) -> Option<String> {
    let (digest, extension) = hash
        .strip_prefix("a_")
        .map_or((hash, "png"), |hash| (hash, "gif"));
    if digest.len() != 32 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!(
        "https://cdn.discordapp.com/{directory}/{id}/{hash}.{extension}?size={size}"
    ))
}

/// Count the cached ordinary channels of this guild. The domain expects the
/// source collection's additional synthetic category.
unsafe fn channel_count(lease: &Lease<'_>, guild: *const u8, id: u64) -> Option<u32> {
    let mut count = 1u32;
    // SAFETY: the enclosing projection has verified this guild and clean lease.
    unsafe {
        visit_channels(guild, |channel| {
            if let Some(kind) = lease.server_info_channel_kind(id, channel)?
                && !matches!(kind, 10..=12 | 19)
            {
                count += 1;
            }
            Some(())
        })?;
    }
    Some(count)
}

unsafe fn visit_channels(
    guild: *const u8,
    mut visit: impl FnMut(u64) -> Option<()>,
) -> Option<()> {
    // SAFETY: the stock channel traversal uses this Vec of 16-byte entries
    // and the same ordinary channel map lookup while the Guild is borrowed.
    unsafe {
        let capacity = guild.add(layout::CHANNELS).cast::<usize>().read_unaligned();
        let len = guild
            .add(layout::CHANNELS + 16)
            .cast::<usize>()
            .read_unaligned();
        if len > capacity || len > 65_536 {
            return None;
        }
        if len != 0 {
            let entries = guild
                .add(layout::CHANNELS + 8)
                .cast::<*const u8>()
                .read_unaligned();
            if entries.is_null() {
                return None;
            }
            for index in 0..len {
                // Read the ID field directly because the preceding word can contain padding.
                let channel = entries.add(index * 16 + 8).cast::<u64>().read_unaligned();
                visit(channel)?;
            }
        }
        Some(())
    }
}
