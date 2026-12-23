//! Borrow one cached Guild through the existing official Store owner and guard.
use super::Lease;

impl Lease<'_> {
    /// The callback owns the projection and cannot retain the borrowed Guild.
    /// The expected lookup identifies the exact Store profile validated for Server Info.
    ///
    /// # Safety
    /// The projection must return owned data and must not mutate Store or UI state.
    pub(crate) unsafe fn with_server_info_guild<R>(
        &self,
        expected_lookup: usize,
        guild_id: u64,
        project: impl FnOnce(*const u8) -> Option<R>,
    ) -> Option<R> {
        let s = self.symbols;
        if guild_id == 0 || s.metadata.guild_lookup != expected_lookup {
            return None;
        }
        // SAFETY: the official clean Lease owns this map and its immutable value.
        let guild = unsafe { (s.guild)(self.state.add(s.metadata.guilds).cast(), &guild_id) };
        if guild.is_null() {
            return None;
        }
        project(guild)
    }

    /// # Safety
    /// Use only within the Server Info projection after its same-profile
    /// lookup and Channel kind layout were validated.
    pub(crate) unsafe fn server_info_channel_kind(
        &self,
        guild: u64,
        id: u64,
    ) -> Option<Option<u16>> {
        let s = self.symbols;
        let m = &s.metadata;
        if id == 0 {
            return None;
        }
        // SAFETY: same current immutable map and scalar witnesses as the scoped Guild.
        unsafe {
            let channel = (s.channel)(self.state.add(m.channels).cast(), &id);
            if channel.is_null() {
                return Some(None);
            }
            if channel.add(m.channel_id).cast::<u64>().read_unaligned() != id
                || channel.add(m.guild_tag).cast::<u64>().read_unaligned() != 1
                || channel.add(m.guild_id).cast::<u64>().read_unaligned() != guild
            {
                return None;
            }
            Some(Some(channel.add(0xbc).cast::<u16>().read_unaligned()))
        }
    }
}
