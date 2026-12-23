//! One bounded, explicitly armed view for the native gateway edit acceptance trial.

use crate::workspace_route::OfficialSelection;
use chrono::{DateTime, FixedOffset};
use embercord_features::message_logger::{MessageKey, OptionalSnowflake, UpdateMetadata};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, num::NonZeroU64, sync::Arc, time::Instant};

const MAX_ROWS: usize = 96;
const MAX_CONTENT_BYTES: usize = 16 * 1024;
const WITNESS_SECONDS: u64 = 10;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EditOutcome {
    OtherChannel,
    Unseeded,
    PendingWitness,
    AccountUnavailable,
    AccountMismatch,
    PayloadRefused,
    AccountChanged,
    Unchanged,
    Queued,
}

pub(crate) struct Edit {
    pub(crate) key: MessageKey,
    pub(crate) incoming: String,
    pub(crate) timestamp_ms: i64,
    pub(crate) metadata: UpdateMetadata,
    view: Arc<()>,
}

#[derive(Deserialize)]
struct Author<'a> {
    id: Option<&'a str>,
    #[serde(default)]
    bot: bool,
}

#[derive(Deserialize)]
struct Fields<'a> {
    content: String,
    edited_timestamp: &'a str,
    guild_id: Option<&'a str>,
    flags: Option<u64>,
    #[serde(borrow)]
    author: Option<Author<'a>>,
}

impl Edit {
    pub(crate) fn decode(
        view: Arc<()>,
        key: MessageKey,
        guild: Option<NonZeroU64>,
        payload: &[u8],
    ) -> Option<Self> {
        let fields = serde_json::from_slice::<Fields<'_>>(payload).ok()?;
        if fields.content.len() > MAX_CONTENT_BYTES {
            return None;
        }
        if let Some(incoming) = fields.guild_id
            && Some(incoming.parse::<NonZeroU64>().ok()?) != guild
        {
            return None;
        }
        let timestamp =
            DateTime::<FixedOffset>::parse_from_rfc3339(fields.edited_timestamp).ok()?;
        let author = match fields.author.as_ref().and_then(|author| author.id) {
            Some(id) => OptionalSnowflake::Id(id.parse().ok()?),
            None => OptionalSnowflake::Missing,
        };
        Some(Self {
            key,
            incoming: fields.content,
            timestamp_ms: timestamp.timestamp_millis(),
            metadata: UpdateMetadata {
                author,
                author_is_bot: fields.author.is_some_and(|author| author.bot),
                flags: fields.flags.unwrap_or_default(),
                guild: guild.map_or(OptionalSnowflake::Missing, OptionalSnowflake::Id),
                ..UpdateMetadata::default()
            },
            view,
        })
    }
}

pub(crate) struct Watch {
    channel: NonZeroU64,
    workspace: [u32; 2],
    guild: Option<NonZeroU64>,
    view: Arc<()>,
    rows: HashMap<MessageKey, String>,
    pending: Option<Pending>,
}

struct Pending {
    edit: Edit,
    started: Instant,
    visible: bool,
}

impl Watch {
    pub(crate) fn new(channel: NonZeroU64, route: OfficialSelection) -> Option<Self> {
        if route.channel != Some(channel.get()) {
            return None;
        }
        let guild = match route.guild {
            Some(id) => Some(NonZeroU64::new(id)?),
            None => None,
        };
        Some(Self {
            channel,
            workspace: route.workspace,
            guild,
            view: Arc::new(()),
            rows: HashMap::new(),
            pending: None,
        })
    }

    pub(crate) fn matches(&self, route: OfficialSelection) -> bool {
        route.workspace == self.workspace
            && route.channel == Some(self.channel.get())
            && route.guild == self.guild.map(NonZeroU64::get)
    }

    pub(crate) fn wants(&self, key: MessageKey) -> bool {
        key.channel() == self.channel
            && (self.pending.as_ref().is_some_and(|p| p.edit.key == key)
                || (self.rows.len() < MAX_ROWS && !self.rows.contains_key(&key)))
    }

    pub(crate) fn seed_count(&self) -> usize {
        self.rows.len()
    }

    pub(crate) fn row(&mut self, key: MessageKey, content: String) -> bool {
        if !self.wants(key) || content.len() > MAX_CONTENT_BYTES {
            return false;
        }
        if let Some(pending) = self.pending.as_mut().filter(|p| p.edit.key == key) {
            pending.visible = pending.edit.incoming == content;
            return pending.visible;
        }
        self.rows.entry(key).or_insert(content);
        false
    }

    pub(crate) fn view(&self) -> Arc<()> {
        self.view.clone()
    }

    pub(crate) fn guild(&self) -> Option<NonZeroU64> {
        self.guild
    }

    pub(crate) fn is_view(&self, view: &Arc<()>) -> bool {
        Arc::ptr_eq(&self.view, view)
    }

    pub(crate) fn check_key(&self, key: MessageKey) -> Result<(), EditOutcome> {
        if key.channel() != self.channel {
            return Err(EditOutcome::OtherChannel);
        }
        if !self.rows.contains_key(&key) {
            return Err(EditOutcome::Unseeded);
        }
        if self.pending.is_some() {
            return Err(EditOutcome::PendingWitness);
        }
        Ok(())
    }

    pub(crate) fn accept(&mut self, edit: Edit) -> Option<EditOutcome> {
        if !self.is_view(&edit.view) {
            return None;
        }
        if let Err(outcome) = self.check_key(edit.key) {
            return Some(outcome);
        }
        if self.rows.get(&edit.key)? == &edit.incoming {
            return Some(EditOutcome::Unchanged);
        }
        self.pending = Some(Pending {
            edit,
            started: Instant::now(),
            visible: false,
        });
        Some(EditOutcome::Queued)
    }

    pub(crate) fn take_visible(&mut self) -> Option<(Edit, String)> {
        let pending = self.pending.as_ref()?;
        if pending.started.elapsed().as_secs() >= WITNESS_SECONDS {
            // Until the live row agrees, its new baseline is unknown.
            self.rows.remove(&pending.edit.key);
            self.pending = None;
            return None;
        }
        if !pending.visible {
            return None;
        }
        let edit = self.pending.take()?.edit;
        let prior = self.rows.remove(&edit.key)?;
        Some((edit, prior))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_edit_requires_its_original_view_and_the_matching_native_row() {
        let key = MessageKey::new(1, 2).unwrap();
        let route = OfficialSelection {
            workspace: [4, 5],
            channel: Some(1),
            guild: None,
        };
        let mut watch = Watch::new(key.channel(), route).unwrap();
        let payload = br#"{"content":"new\ntext","edited_timestamp":"2026-12-14T04:30:00.123+01:00","author":{"id":"3","bot":false}}"#;
        assert_eq!(watch.check_key(key), Err(EditOutcome::Unseeded));
        assert_eq!(
            watch.check_key(MessageKey::new(8, 2).unwrap()),
            Err(EditOutcome::OtherChannel),
        );
        watch.row(key, "prior".into());
        let old_view = watch.view();
        let mut fresh = Watch::new(key.channel(), route).unwrap();
        fresh.row(key, "prior".into());
        assert_eq!(
            fresh.accept(Edit::decode(old_view, key, None, payload).unwrap()),
            None
        );
        assert_eq!(
            watch.accept(Edit::decode(watch.view(), key, None, payload).unwrap()),
            Some(EditOutcome::Queued),
        );
        assert_eq!(watch.check_key(key), Err(EditOutcome::PendingWitness));
        assert!(watch.take_visible().is_none());
        assert!(!watch.row(key, "another version".into()));
        assert!(watch.take_visible().is_none());
        assert!(watch.row(key, "new\ntext".into()));
        let (edit, prior) = watch.take_visible().unwrap();
        assert_eq!(prior, "prior");
        assert_eq!(edit.timestamp_ms, 1_797_219_000_123);
        assert!(edit.metadata.author == OptionalSnowflake::Id(NonZeroU64::new(3).unwrap()));
    }

    #[test]
    fn a_guild_watch_requires_the_same_primary_route_and_validates_supplied_guild() {
        let key = MessageKey::new(7, 9).unwrap();
        let route = OfficialSelection {
            workspace: [1, 2],
            channel: Some(7),
            guild: Some(8),
        };
        let watch = Watch::new(key.channel(), route).unwrap();
        assert!(watch.matches(route));
        assert!(!watch.matches(OfficialSelection {
            guild: None,
            ..route
        }));
        assert!(!watch.matches(OfficialSelection {
            guild: Some(12),
            ..route
        }));
        let payload =
            br#"{"content":"new","edited_timestamp":"2026-12-14T08:30:00Z","guild_id":"8"}"#;
        let edit = Edit::decode(watch.view(), key, watch.guild(), payload).unwrap();
        assert!(edit.metadata.guild == OptionalSnowflake::Id(NonZeroU64::new(8).unwrap()));
        assert!(Edit::decode(watch.view(), key, NonZeroU64::new(12), payload).is_none());
        assert!(Edit::decode(watch.view(), key, None, payload).is_none());
    }
}
