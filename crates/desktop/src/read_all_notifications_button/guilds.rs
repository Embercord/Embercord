//! Click-time guild projection. No private-channel store or network fetches.
use serde::{Deserialize, Serialize};
use super::{ActionScope, BulkAck, Button};
use crate::{
    message_actions::official_store::{
        ChannelContextReader, ChannelType, Lease, Prepared as Store,
    },
    native_layout_read::pinned,
    reference_scan::ReferenceScan,
    server_info::guild,
};
use embercord_features::{
    message_logger::OptionalSnowflake,
    read_all_notifications_button::{GuildChannels, ReadStates, Snapshot},
};
use std::{collections::HashMap, num::NonZeroU64 as Id};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    lookup: usize,
    guild: guild::Reader,
    kind: ChannelType,
    context: ChannelContextReader,
}

#[derive(Default)]
struct Channels {
    selectable: Vec<Id>,
    vocal: Vec<Id>,
    threads: Vec<Vec<Id>>,
    groups: HashMap<Id, usize>,
}

impl Channels {
    fn add(
        &mut self,
        id: Id,
        kind: u16,
        joined_parent: impl FnOnce() -> Option<Option<Id>>,
    ) -> Option<()> {
        match kind {
            // Same SELECTABLE_GUILD set as the main composer. Category headers
            // and private conversations are not part of either guild list.
            0 | 5 | 6 | 14 | 15 | 16 | 21 => self.selectable.push(id),
            2 | 13 => self.vocal.push(id),
            10..=12 | 19 => {
                if let Some(parent) = joined_parent()? {
                    let index = *self.groups.entry(parent).or_insert_with(|| {
                        self.threads.push(Vec::new());
                        self.threads.len() - 1
                    });
                    self.threads[index].push(id);
                }
            }
            1 | 3 => return None,
            _ => {}
        }
        Some(())
    }
}

impl Prepared {
    pub(super) fn locate(scan: &ReferenceScan<'_, '_>, store: &Store) -> Result<Self, String> {
        let metadata = store.metadata();
        // This getter uses the RawTable mask, item count and 0x3c8 bucket stride
        // below and returns the borrowed Guild immediately after its u64 key.
        // 2.0.102170 relocates the same body; both are complete pins.
        [
            "a0000091c750139e818a05041ce03d6cb95264ef7b31af0df8e2658c46267ce2",
            "f0282d79c8ae2ee85a3c40465d71f3fa9348ee20015a6d03649a08078c7d4675",
        ]
        .into_iter()
        .find_map(|digest| pinned(scan, metadata.guild_lookup, 0x127, digest))
        .ok_or("Read All guild map layout changed")?;
        Ok(Self {
            lookup: metadata.channel_lookup,
            guild: guild::prepare(scan, store)?,
            kind: ChannelType::locate(scan)?,
            context: store.channel_context_reader(scan)?,
        })
    }

    pub(super) fn capture(
        &self,
        lease: &Lease<'_>,
        mut active_joined: impl FnMut(Id, Id) -> Option<bool>,
    ) -> Option<Projection> {
        // SAFETY: prepare matches both the current Store layout and getter.
        // Reads stay under this one immutable lease, including thread metadata.
        let state = unsafe { lease.source_state_for_channel_lookup(self.lookup)? };
        let ids = unsafe { guild_ids(state.cast::<u8>().add(0xbde8)) }?;
        let mut projection = Projection::default();
        for guild in ids {
            let mut list = Channels::default();
            self.guild.visit_channels(lease, guild.get(), |raw| {
                let id = Id::new(raw)?;
                let Some(kind) = self.kind.read(lease, raw)? else {
                    // The stock guild vector may outlive an evicted Channel.
                    return Some(());
                };
                let context = unsafe { self.context.read(state, raw) }?;
                if !matches!(context.guild, OptionalSnowflake::Id(owner) if owner==guild) {
                    return None;
                }
                list.add(id, kind, || {
                    if !active_joined(guild, id)? {
                        return Some(None);
                    }
                    match context.parent {
                        OptionalSnowflake::Id(parent) if parent != id => Some(Some(parent)),
                        _ => None,
                    }
                })?;
                Some(())
            })?;
            projection.guilds.push((guild, list));
        }
        Some(projection)
    }
}

// Use the occupied control bytes in native iteration order. Never read uninitialized buckets.
pub(crate) unsafe fn guild_ids(map: *const u8) -> Option<Vec<Id>> {
    const STRIDE: usize = 0x3c8;
    let count = unsafe { map.add(24).cast::<usize>().read_unaligned() };
    if count == 0 {
        return Some(Vec::new());
    }
    let slots = unsafe { map.add(8).cast::<usize>().read_unaligned() }.checked_add(1)?;
    if !slots.is_power_of_two() || count > slots || slots > 65536 {
        return None;
    }
    let ctrl = unsafe { map.cast::<*const u8>().read_unaligned() };
    if !ctrl.addr().is_multiple_of(16) || ctrl.addr() < slots * STRIDE {
        return None;
    }
    let mut ids = Vec::with_capacity(count);
    for index in 0..slots {
        if unsafe { ctrl.add(index).read() } & 0x80 != 0 {
            continue;
        }
        if ids.len() == count {
            return None;
        }
        let key = unsafe {
            ctrl.sub((index + 1) * STRIDE)
                .cast::<u64>()
                .read_unaligned()
        };
        ids.push(Id::new(key)?);
    }
    (ids.len() == count).then_some(ids)
}

#[derive(Default)]
pub(super) struct Projection {
    guilds: Vec<(Id, Channels)>,
}

struct Cursor<'a, F> {
    guilds: std::slice::Iter<'a, (Id, Channels)>,
    remaining: usize,
    owner: Option<Id>,
    last: Option<(Id, Option<Id>)>,
    read: F,
}
type Failure = &'static str;
impl<F: FnMut(Id, Id) -> Result<(bool, Option<Id>), Failure>> ReadStates for Cursor<'_, F> {
    type Error = Failure;
    fn has_unread(&mut self, channel: Id) -> Result<bool, Failure> {
        while self.remaining == 0 {
            let (guild, list) = self.guilds.next().ok_or("Read All guild changed")?;
            self.owner = Some(*guild);
            self.remaining = list.selectable.len()
                + list.vocal.len()
                + list.threads.iter().map(Vec::len).sum::<usize>();
        }
        self.remaining -= 1;
        let (unread, message) = (self.read)(self.owner.ok_or("Missing guild")?, channel)?;
        self.last = unread.then_some((channel, message));
        Ok(unread)
    }
    fn last_message_id(&mut self, channel: Id) -> Result<Option<Id>, Failure> {
        self.last
            .take()
            .filter(|(id, _)| *id == channel)
            .map(|(_, message)| message)
            .ok_or("Read All channel changed")
    }
}

impl Projection {
    pub(super) fn collect(
        &self,
        button: Button,
        current: impl FnMut() -> Option<ActionScope>,
        read: impl FnMut(Id, Id) -> Result<(bool, Option<Id>), Failure>,
    ) -> Result<Option<BulkAck>, Failure> {
        let threads: Vec<Vec<_>> = self
            .guilds
            .iter()
            .map(|(_, g)| g.threads.iter().map(Vec::as_slice).collect())
            .collect();
        let guilds: Vec<_> = self
            .guilds
            .iter()
            .zip(&threads)
            .map(|((_, g), threads)| GuildChannels {
                selectable: &g.selectable,
                vocal: &g.vocal,
                active_joined_threads: threads,
            })
            .collect();
        let reads = Cursor {
            guilds: self.guilds.iter(),
            remaining: 0,
            owner: None,
            last: None,
            read,
        };
        let mut request = None;
        button.click(
            current,
            || {
                Ok(Snapshot {
                    scope: button.scope,
                    guilds: &guilds,
                    read_states: reads,
                })
            },
            |value| request = Some(value),
        )?;
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: u64) -> Id {
        Id::new(n).unwrap()
    }

    #[test]
    fn native_projection_orders_by_kind_then_first_seen_parent_under_exact_owner() {
        let mut a = Channels::default();
        for (n, k, p) in [
            (1, 2, 0),
            (2, 10, 7),
            (3, 5, 0),
            (4, 11, 8),
            (5, 12, 7),
            (6, 12, 0),
            (1, 2, 0),
            (7, 0, 0),
            (8, 4, 0),
        ] {
            a.add(id(n), k, || Some(Id::new(p))).unwrap();
        }
        let mut b = Channels::default();
        b.add(id(9), 13, || panic!()).unwrap();
        let data = Projection {
            guilds: vec![(id(10), Channels::default()), (id(11), a), (id(12), b)],
        };
        let scope = ActionScope {
            account_session: id(55),
            button_generation: id(42),
        };
        let mut calls = Vec::new();
        let result = data
            .collect(
                Button { scope },
                || Some(scope),
                |guild, c| {
                    calls.push((guild.get(), c.get()));
                    Ok((c != id(3), if c == id(4) { None } else { Some(id(100)) }))
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            calls,
            [
                (11, 3),
                (11, 7),
                (11, 1),
                (11, 1),
                (11, 2),
                (11, 5),
                (11, 4),
                (12, 9)
            ]
        );
        assert_eq!(result.channels.len(), 7);
        assert_eq!(result.channels[5].message_id, None);
        assert_eq!(result.channels[6].channel_id, id(9));
    }

    #[test]
    fn private_and_incomplete_thread_records_fail_closed() {
        for kind in [1, 3, 10, 11, 12, 19] {
            assert!(Channels::default().add(id(1), kind, || None).is_none());
        }
    }

    #[test]
    fn corrupt_or_incomplete_guild_control_table_rejects_projection() {
        #[repr(align(16))]
        struct Table([u8; 4 * 0x3c8 + 16]);
        let mut storage = Table([0xff; 4 * 0x3c8 + 16]);
        let end = 4 * 0x3c8;
        storage.0[end] = 0x19;
        storage.0[end + 3] = 0x58;
        storage.0[end - 0x3c8..end - 0x3c8 + 8].copy_from_slice(&66u64.to_le_bytes());
        storage.0[..8].copy_from_slice(&99u64.to_le_bytes());
        let control = storage.0.as_ptr().wrapping_add(end);
        #[repr(C)]
        struct Map(*const u8, usize, usize, usize);
        let sample = |mask, count| {
            let map = Map(control, mask, 0, count);
            unsafe { guild_ids((&raw const map).cast()) }
        };
        assert_eq!(sample(3, 2), Some(vec![id(66), id(99)]));
        assert_eq!(sample(3, 1), None);
        assert_eq!(sample(3, 3), None);
        assert_eq!(sample(2, 2), None);
        assert_eq!(sample(usize::MAX, 1), None);
    }
}
