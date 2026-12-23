//! Behavior port of Vencord ReadAllNotificationsButton (2022, Vendicated and contributors,
//! GPL-3.0-or-later). See docs/SERVER_LIST_API_CONTRACT.md for source provenance.

use std::num::NonZeroU64;

pub const ID: &str = "ReadAllNotificationsButton";
pub const BUTTON_LABEL: &str = "Read All";
pub const EVENT: &str = "BULK_ACK";
pub const CHANNEL_READ_STATE: u8 = 0;

/// One guild in the source GuildStore enumeration order. The inner thread slices are the
/// ActiveJoinedThreadsStore values for each parent in that store's order.
#[derive(Default)]
pub struct GuildChannels<'a> {
    pub selectable: &'a [NonZeroU64],
    pub vocal: &'a [NonZeroU64],
    pub active_joined_threads: &'a [&'a [NonZeroU64]],
}

pub trait ReadStates {
    type Error;

    fn has_unread(&mut self, channel: NonZeroU64) -> Result<bool, Self::Error>;
    /// A successful None represents the stock store's null last-message ID.
    fn last_message_id(&mut self, channel: NonZeroU64) -> Result<Option<NonZeroU64>, Self::Error>;
}

/// Stamp supplied by the account owner and the current mounted button registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActionScope {
    pub account_session: NonZeroU64,
    pub button_generation: NonZeroU64,
}

pub struct Snapshot<'a, R> {
    pub scope: ActionScope,
    pub guilds: &'a [GuildChannels<'a>],
    pub read_states: R,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Context {
    App,
}

impl Context {
    pub fn name(self) -> &'static str {
        match self {
            Self::App => "APP",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelAck {
    pub channel_id: NonZeroU64,
    pub message_id: Option<NonZeroU64>,
    pub read_state_type: u8,
}

#[derive(Debug, Eq, PartialEq)]
pub struct BulkAck {
    pub context: Context,
    pub channels: Vec<ChannelAck>,
}

impl<R: ReadStates> Snapshot<'_, R> {
    pub fn collect(mut self) -> Result<BulkAck, R::Error> {
        let mut channels = Vec::new();
        for guild in self.guilds {
            let ordered = guild
                .selectable
                .iter()
                .chain(guild.vocal)
                .chain(guild.active_joined_threads.iter().copied().flatten());

            // Preserve all occurrences, including another list's copy of the same channel.
            for &channel_id in ordered {
                if self.read_states.has_unread(channel_id)? {
                    channels.push(ChannelAck {
                        channel_id,
                        message_id: self.read_states.last_message_id(channel_id)?,
                        read_state_type: CHANNEL_READ_STATE,
                    });
                }
            }
        }
        Ok(BulkAck {
            context: Context::App,
            channels,
        })
    }
}

/// Evaluates one click against the current registration. A disabled or unavailable owner
/// reports None. Capture the snapshot on click, then recheck its scope before recording.
pub fn click<'a, R: ReadStates>(
    captured: ActionScope,
    mut current: impl FnMut() -> Option<ActionScope>,
    snapshot: impl FnOnce() -> Result<Snapshot<'a, R>, R::Error>,
    record: impl FnOnce(BulkAck),
) -> Result<bool, R::Error> {
    if current() != Some(captured) {
        return Ok(false);
    }
    let snapshot = snapshot()?;
    if snapshot.scope != captured {
        return Ok(false);
    }
    let request = snapshot.collect()?;
    if current() != Some(captured) {
        return Ok(false);
    }
    record(request);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn id(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    fn scope() -> ActionScope {
        ActionScope {
            account_session: id(1),
            button_generation: id(2),
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Read {
        Unread(u64),
        LastMessage(u64),
    }

    #[derive(Default)]
    struct ReadSnapshot {
        unread: BTreeMap<NonZeroU64, Option<NonZeroU64>>,
        fail_last: Option<NonZeroU64>,
        calls: Vec<Read>,
    }

    impl ReadStates for &mut ReadSnapshot {
        type Error = &'static str;

        fn has_unread(&mut self, channel: NonZeroU64) -> Result<bool, Self::Error> {
            self.calls.push(Read::Unread(channel.get()));
            Ok(self.unread.contains_key(&channel))
        }

        fn last_message_id(
            &mut self,
            channel: NonZeroU64,
        ) -> Result<Option<NonZeroU64>, Self::Error> {
            self.calls.push(Read::LastMessage(channel.get()));
            if self.fail_last == Some(channel) {
                return Err("unavailable last-message state");
            }
            Ok(self.unread[&channel])
        }
    }

    #[test]
    fn click_records_one_ordered_app_request_with_duplicates_and_nullable_last_messages() {
        let guilds = [
            GuildChannels {
                selectable: &[id(20), id(31), id(20)],
                vocal: &[id(22), id(20)],
                active_joined_threads: &[&[id(23), id(31)], &[], &[id(24), id(22)]],
            },
            GuildChannels {
                selectable: &[id(10), id(22)],
                vocal: &[id(12)],
                active_joined_threads: &[&[id(13)], &[id(14), id(20)]],
            },
        ];
        let mut read = ReadSnapshot {
            unread: [20, 22, 23, 24, 10, 12, 13]
                .map(|channel| (id(channel), (channel != 24).then(|| id(900 + channel))))
                .into(),
            ..ReadSnapshot::default()
        };
        let mut recorded = Vec::new();

        assert_eq!(
            click(
                scope(),
                || Some(scope()),
                || Ok(Snapshot {
                    scope: scope(),
                    guilds: &guilds,
                    read_states: &mut read
                }),
                |request| recorded.push(request),
            ),
            Ok(true)
        );
        assert_eq!(recorded.len(), 1);
        assert_eq!(EVENT, "BULK_ACK");
        assert_eq!(recorded[0].context.name(), "APP");
        let ordered = [20, 31, 20, 22, 20, 23, 31, 24, 22, 10, 22, 12, 13, 14, 20];
        let expected_reads = ordered
            .into_iter()
            .flat_map(|channel| {
                [
                    Some(Read::Unread(channel)),
                    (![31, 14].contains(&channel)).then_some(Read::LastMessage(channel)),
                ]
                .into_iter()
                .flatten()
            })
            .collect::<Vec<_>>();
        assert_eq!(read.calls, expected_reads);
        let expected_acks =
            [20, 20, 22, 20, 23, 24, 22, 10, 22, 12, 13, 20].map(|channel| ChannelAck {
                channel_id: id(channel),
                message_id: (channel != 24).then(|| id(900 + channel)),
                read_state_type: 0,
            });
        assert_eq!(recorded[0].channels, expected_acks);
    }

    #[test]
    fn empty_guild_list_and_all_read_guild_each_record_one_empty_request() {
        let all_read = [GuildChannels {
            selectable: &[id(20)],
            ..GuildChannels::default()
        }];
        for guilds in [&[][..], &all_read[..]] {
            let mut read = ReadSnapshot::default();
            let mut recorded = Vec::new();
            assert_eq!(
                click(
                    scope(),
                    || Some(scope()),
                    || Ok(Snapshot {
                        scope: scope(),
                        guilds,
                        read_states: &mut read
                    }),
                    |request| recorded.push(request),
                ),
                Ok(true)
            );
            assert_eq!(
                recorded,
                [BulkAck {
                    context: Context::App,
                    channels: Vec::new()
                }]
            );
        }
    }

    #[test]
    fn disabled_or_stale_button_cannot_access_the_snapshot_or_sink() {
        let stale_account = ActionScope {
            account_session: id(8),
            ..scope()
        };
        let stale_generation = ActionScope {
            button_generation: id(9),
            ..scope()
        };
        for current in [None, Some(stale_account), Some(stale_generation)] {
            assert_eq!(
                click(
                    scope(),
                    || current,
                    || -> Result<Snapshot<'_, &mut ReadSnapshot>, _> {
                        panic!("an inactive click accessed the snapshot");
                    },
                    |_| panic!("an inactive click reached the recording sink"),
                ),
                Ok(false)
            );
        }
    }

    #[test]
    fn rejects_a_stale_snapshot_before_reading_it() {
        let stale_account = ActionScope {
            account_session: id(8),
            ..scope()
        };
        let guilds = [GuildChannels {
            selectable: &[id(20)],
            ..GuildChannels::default()
        }];
        let mut read = ReadSnapshot::default();
        assert_eq!(
            click(
                scope(),
                || Some(scope()),
                || Ok(Snapshot {
                    scope: stale_account,
                    guilds: &guilds,
                    read_states: &mut read
                }),
                |_| panic!("a stale snapshot reached the recording sink"),
            ),
            Ok(false)
        );
        assert!(read.calls.is_empty());
    }

    #[test]
    fn rejects_a_click_when_the_registration_changes_during_collection() {
        use std::cell::Cell;

        struct RevokedOnRead<'a>(&'a Cell<Option<ActionScope>>);

        impl ReadStates for RevokedOnRead<'_> {
            type Error = ();

            fn has_unread(&mut self, _: NonZeroU64) -> Result<bool, Self::Error> {
                Ok(true)
            }

            fn last_message_id(
                &mut self,
                _: NonZeroU64,
            ) -> Result<Option<NonZeroU64>, Self::Error> {
                self.0.set(None);
                Ok(Some(id(30)))
            }
        }

        let live = Cell::new(Some(scope()));
        let guilds = [GuildChannels {
            selectable: &[id(20)],
            ..GuildChannels::default()
        }];
        assert_eq!(
            click(
                scope(),
                || live.get(),
                || Ok(Snapshot {
                    scope: scope(),
                    guilds: &guilds,
                    read_states: RevokedOnRead(&live),
                }),
                |_| panic!("a stale click reached the recording sink"),
            ),
            Ok(false)
        );
        assert_eq!(live.get(), None);
    }

    #[test]
    fn unavailable_read_state_cannot_record_a_partial_acknowledgement() {
        let guilds = [GuildChannels {
            selectable: &[id(20), id(21)],
            ..GuildChannels::default()
        }];
        let mut read = ReadSnapshot {
            unread: [(id(20), Some(id(30))), (id(21), Some(id(31)))].into(),
            fail_last: Some(id(21)),
            ..ReadSnapshot::default()
        };
        assert_eq!(
            click(
                scope(),
                || Some(scope()),
                || Ok(Snapshot {
                    scope: scope(),
                    guilds: &guilds,
                    read_states: &mut read
                }),
                |_| panic!("a partial acknowledgement reached the recording sink"),
            ),
            Err("unavailable last-message state")
        );
        assert_eq!(
            read.calls,
            [
                Read::Unread(20),
                Read::LastMessage(20),
                Read::Unread(21),
                Read::LastMessage(21)
            ]
        );
    }
}
