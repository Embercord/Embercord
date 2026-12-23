//! Owned input boundary for VoiceSessionToolkit's normalized VOICE_STATE_UPDATES batch.
//! The singular gateway VOICE_STATE_UPDATE is not that service: its old-channel mapping, batch
//! construction/order and native caller remain unproved. Nothing here attaches/publishes a hook,
//! reuses MESSAGE_CREATE's unrelated ABI, reads a Store or makes native voice tracking available.
use crate::voice_session_runtime;
use embercord_features::voice_session_toolkit::{self as model, Lookup, Options, VoiceState};
use serde_json::Value;
use std::collections::BTreeMap;

pub const UNAVAILABLE_REASON: &str =
    "Native voice batch constructor, old-channel normalization and source order are not validated.";

pub fn available() -> bool {
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectionError {
    WrongEvent,
    InvalidJson,
    UnsupportedField(&'static str),
    BatchProvenanceUnavailable,
    CurrentUserUnavailable,
    ChannelUnavailable,
    UserUnavailable,
    ChannelIdentityMismatch,
    UserIdentityMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedState {
    pub user_id: String,
    pub channel_id: Option<String>,
    pub old_channel_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedBatch {
    pub states: Vec<OwnedState>,
}

/// Distinguish an unavailable reader from a reader that actually returned missing. Neither
/// unavailable users/channels nor a missing current-user provider are invented source absences.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact<T> {
    Unavailable,
    Known(T),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedChannel {
    pub id: String,
    pub name: String,
    pub guild_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedUser {
    pub id: String,
    pub global_name: Option<String>,
    pub username: Option<String>,
}

/// A separate validated provider copies these cached facts and ends every native lease before
/// consumption. Source uses UserStore globalName ?? username ?? id, never guild-member nicknames.
/// Guild ID comes only from the resolved ChannelStore channel; guild-name lookup is unused.
pub struct StoreFacts {
    pub current_user_id: Fact<Option<String>>,
    pub channels: BTreeMap<String, Fact<Option<OwnedChannel>>>,
    pub users: BTreeMap<String, Fact<Option<OwnedUser>>>,
}

/// These witnesses belong to the eventual native normalizer/caller, not to this JSON decoder.
/// A raw singular server event, event-name string or MESSAGE_CREATE locator cannot supply them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Provenance {
    pub source_batch_constructor_validated: bool,
    pub source_order_validated: bool,
    pub old_channel_normalization_validated: bool,
}

fn string(value: Option<&Value>, field: &'static str) -> Result<String, ProjectionError> {
    value
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(ProjectionError::UnsupportedField(field))
}

fn optional_string(
    value: Option<&Value>,
    field: &'static str,
) -> Result<Option<String>, ProjectionError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        _ => Err(ProjectionError::UnsupportedField(field)),
    }
}

/// JSON representation of an already normalized source dispatch, useful for an owned boundary
/// and fixtures. It does not imply the native service uses JSON or prove a native event layout.
/// The plugin ignores sessionId and unrelated fields, so no adapter dependency is imposed on them.
pub fn project_source_dispatch(name: &str, bytes: &[u8]) -> Result<OwnedBatch, ProjectionError> {
    if name != "VOICE_STATE_UPDATES" {
        return Err(ProjectionError::WrongEvent);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| ProjectionError::InvalidJson)?;
    let states = value
        .get("voiceStates")
        .and_then(Value::as_array)
        .ok_or(ProjectionError::UnsupportedField("voiceStates"))?;
    let states = states
        .iter()
        .map(|state| {
            let object = state
                .as_object()
                .ok_or(ProjectionError::UnsupportedField("voiceStates[]"))?;
            Ok(OwnedState {
                user_id: string(object.get("userId"), "userId")?,
                channel_id: optional_string(object.get("channelId"), "channelId")?,
                old_channel_id: optional_string(object.get("oldChannelId"), "oldChannelId")?,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(OwnedBatch { states })
}

pub struct FactLookup<'a>(&'a StoreFacts);
impl Lookup for FactLookup<'_> {
    fn channel(&self, id: &str) -> Option<model::Channel> {
        match self.0.channels.get(id) {
            Some(Fact::Known(Some(channel))) => Some(model::Channel {
                name: channel.name.clone(),
                guild_id: channel.guild_id.clone(),
            }),
            _ => None, // Preflight rejects unavailable facts before any consumer mutation.
        }
    }
    fn user_name(&self, id: &str) -> String {
        match self.0.users.get(id) {
            Some(Fact::Known(Some(user))) => {
                model::user_name(id, user.global_name.as_deref(), user.username.as_deref()).into()
            }
            _ => id.into(),
        }
    }
}

impl StoreFacts {
    fn channel(&self, id: &str) -> Result<Option<&OwnedChannel>, ProjectionError> {
        match self.channels.get(id) {
            Some(Fact::Known(Some(channel))) if channel.id == id => Ok(Some(channel)),
            Some(Fact::Known(Some(_))) => Err(ProjectionError::ChannelIdentityMismatch),
            Some(Fact::Known(None)) => Ok(None),
            _ => Err(ProjectionError::ChannelUnavailable),
        }
    }
    fn user(&self, id: &str) -> Result<(), ProjectionError> {
        match self.users.get(id) {
            Some(Fact::Known(Some(user))) if user.id == id => Ok(()),
            Some(Fact::Known(Some(_))) => Err(ProjectionError::UserIdentityMismatch),
            Some(Fact::Known(None)) => Ok(()),
            _ => Err(ProjectionError::UserUnavailable),
        }
    }
}

impl OwnedBatch {
    /// Validate precisely the source lookups this batch will use, including self-first channel
    /// changes. Unavailable later facts cannot leave a half-mutated Tracker/history write behind.
    fn validate<'a>(
        &self,
        facts: &'a StoreFacts,
        provenance: Provenance,
        current: Option<&model::VoiceSession>,
        options: &Options,
    ) -> Result<Option<&'a str>, ProjectionError> {
        if !provenance.source_batch_constructor_validated
            || !provenance.source_order_validated
            || !provenance.old_channel_normalization_validated
        {
            return Err(ProjectionError::BatchProvenanceUnavailable);
        }
        let Fact::Known(current_user_id) = &facts.current_user_id else {
            return Err(ProjectionError::CurrentUserUnavailable);
        };
        let current_user_id = current_user_id.as_deref();
        let mut channel = current.map(|session| session.channel_id.as_str());
        if let Some(state) = self
            .states
            .iter()
            .find(|state| Some(state.user_id.as_str()) == current_user_id)
        {
            let next = state.channel_id.as_deref().filter(|id| !id.is_empty());
            match (next, channel) {
                (Some(id), None) => {
                    if facts.channel(id)?.is_some() {
                        channel = Some(id);
                    }
                }
                (None, Some(_)) => channel = None,
                (Some(id), Some(old)) if id != old => {
                    facts.channel(id)?;
                    facts.user(&state.user_id)?;
                    channel = Some(id);
                }
                _ => {}
            }
        }
        if options.track_participants {
            if let Some(channel) = channel {
                for state in &self.states {
                    if Some(state.user_id.as_str()) == current_user_id
                        || (state.channel_id.as_deref() != Some(channel)
                            && state.old_channel_id.as_deref() != Some(channel))
                    {
                        continue;
                    }
                    let related = state
                        .channel_id
                        .as_deref()
                        .or(state.old_channel_id.as_deref())
                        .unwrap_or(channel);
                    facts.channel(related)?;
                    facts.user(&state.user_id)?;
                }
            }
        }
        Ok(current_user_id)
    }

    pub fn with_source_batch<T>(
        &self,
        facts: &StoreFacts,
        provenance: Provenance,
        current: Option<&model::VoiceSession>,
        options: &Options,
        consume: impl FnOnce(&[VoiceState<'_>], Option<&str>, &FactLookup<'_>) -> T,
    ) -> Result<T, ProjectionError> {
        let current_user = self.validate(facts, provenance, current, options)?;
        let states = self.borrowed_states();
        Ok(consume(&states, current_user, &FactLookup(facts)))
    }

    fn borrowed_states(&self) -> Vec<VoiceState<'_>> {
        self.states
            .iter()
            .map(|state| VoiceState {
                user_id: &state.user_id,
                channel_id: state.channel_id.as_deref(),
                old_channel_id: state.old_channel_id.as_deref(),
            })
            .collect()
    }

    /// Direct coordinator consumer; the future native provider calls only after original native
    /// processing succeeds and its leases end. No startup or hook invokes this API automatically.
    pub fn consume_voice_session(
        &self,
        facts: &StoreFacts,
        provenance: Provenance,
        coordinator: &mut voice_session_runtime::Coordinator,
        options: &Options,
        now: impl FnMut() -> f64,
    ) -> Result<(), ConsumeError> {
        // Preflight ends the read before the mutable receipt; never clone the active session's
        // potentially large event history just to validate the current channel.
        let current_user = self
            .validate(facts, provenance, coordinator.tracker().current(), options)
            .map_err(ConsumeError::Projection)?;
        coordinator
            .voice_states(
                &self.borrowed_states(),
                current_user,
                options,
                now,
                &FactLookup(facts),
            )
            .map_err(ConsumeError::Runtime)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConsumeError {
    Projection(ProjectionError),
    Runtime(voice_session_runtime::Failure),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn proven_fixture() -> Provenance {
        Provenance {
            source_batch_constructor_validated: true,
            source_order_validated: true,
            old_channel_normalization_validated: true,
        }
    }

    fn facts() -> StoreFacts {
        StoreFacts {
            current_user_id: Fact::Known(Some("self".into())),
            channels: ["a", "b"]
                .into_iter()
                .map(|id| {
                    (
                        id.into(),
                        Fact::Known(Some(OwnedChannel {
                            id: id.into(),
                            name: id.to_uppercase(),
                            guild_id: Some(format!("guild-{id}")),
                        })),
                    )
                })
                .collect(),
            users: [
                (
                    "self".into(),
                    Fact::Known(Some(OwnedUser {
                        id: "self".into(),
                        global_name: Some(String::new()),
                        username: Some("not-the-global-name".into()),
                    })),
                ),
                ("other".into(), Fact::Known(None)),
            ]
            .into(),
        }
    }

    #[test]
    fn destroyed_source_buffers_keep_batch_order_and_self_first_current_channel_semantics() {
        let mut bytes = br#"{"voiceStates":[{"userId":"other","channelId":"b","oldChannelId":"a"},{"userId":"self","channelId":"b","oldChannelId":"b"},{"userId":"other","channelId":"b","oldChannelId":"b"},{"userId":"self","channelId":"unread-duplicate-self"}]}"#.to_vec();
        let batch = project_source_dispatch("VOICE_STATE_UPDATES", &bytes).unwrap();
        bytes.fill(b'!');
        drop(bytes);
        let facts = facts();
        let options = Options::default();
        let mut tracker = model::Tracker::default();
        tracker.startup_loaded(Vec::new(), Some("a"), 0.0, &FactLookup(&facts));
        let current = tracker.current().cloned();
        let mut times = [10.0, 11.0, 12.0].into_iter();
        batch
            .with_source_batch(
                &facts,
                proven_fixture(),
                current.as_ref(),
                &options,
                |states, self_id, names| {
                    assert_eq!(states[0].user_id, "other"); // Owned source order is not rewritten.
                    assert_eq!(states[1].old_channel_id, Some("b")); // No invented self old-channel fixup.
                    tracker.voice_states(states, self_id, &options, || times.next().unwrap(), names)
                },
            )
            .unwrap();
        assert!(times.next().is_none());
        let current = tracker.current().unwrap();
        assert_eq!(current.channel_id, "b");
        assert_eq!(current.guild_id.as_deref(), Some("guild-b"));
        assert_eq!(
            current
                .events
                .iter()
                .map(|event| event.kind)
                .collect::<Vec<_>>(),
            [
                model::EventType::Move,
                model::EventType::Join,
                model::EventType::Join
            ]
        );
        assert_eq!(current.events[0].user_name, ""); // Empty global name is a nullish value.
        assert_eq!(current.events[1].user_name, "other"); // Actual missing user falls back to ID.
        assert_eq!(current.participant_ids, ["other"]);
    }

    #[test]
    fn unavailable_normalization_or_late_lookup_rejects_before_any_tracker_mutation() {
        let batch = project_source_dispatch("VOICE_STATE_UPDATES", br#"{"voiceStates":[{"userId":"self","channelId":"b"},{"userId":"other","channelId":"b"}]}"#).unwrap();
        let mut facts = facts();
        let options = Options::default();
        let mut tracker = model::Tracker::default();
        tracker.startup_loaded(Vec::new(), Some("a"), 0.0, &FactLookup(&facts));
        let original = tracker.current().cloned();
        let called = Cell::new(false);
        assert_eq!(
            batch.with_source_batch(
                &facts,
                Provenance::default(),
                original.as_ref(),
                &options,
                |_, _, _| called.set(true)
            ),
            Err(ProjectionError::BatchProvenanceUnavailable)
        );
        facts.users.insert("other".into(), Fact::Unavailable);
        assert_eq!(
            batch.with_source_batch(
                &facts,
                proven_fixture(),
                original.as_ref(),
                &options,
                |_, _, _| called.set(true)
            ),
            Err(ProjectionError::UserUnavailable)
        );
        facts.users.insert("other".into(), Fact::Known(None));
        facts.channels.insert(
            "b".into(),
            Fact::Known(Some(OwnedChannel {
                id: "wrong-channel".into(),
                name: "Unused".into(),
                guild_id: None,
            })),
        );
        assert_eq!(
            batch.with_source_batch(
                &facts,
                proven_fixture(),
                original.as_ref(),
                &options,
                |_, _, _| called.set(true)
            ),
            Err(ProjectionError::ChannelIdentityMismatch)
        );
        assert!(!called.get());
        assert_eq!(tracker.current(), original.as_ref());
        assert!(tracker.history().is_empty());
    }

    #[test]
    fn self_leave_needs_no_participant_lookups_and_raw_singular_events_are_not_source_batches() {
        assert!(!available());
        assert_eq!(
            project_source_dispatch(
                "VOICE_STATE_UPDATE",
                br#"{"user_id":"self","channel_id":null}"#
            ),
            Err(ProjectionError::WrongEvent)
        );
        let batch = project_source_dispatch("VOICE_STATE_UPDATES", br#"{"voiceStates":[{"userId":"other","channelId":"a"},{"userId":"self","channelId":null,"oldChannelId":"a"}]}"#).unwrap();
        let mut facts = facts();
        let options = Options::default();
        let mut tracker = model::Tracker::default();
        tracker.startup_loaded(Vec::new(), Some("a"), 0.0, &FactLookup(&facts));
        let original = tracker.current().cloned();
        facts.channels.clear();
        facts.users.clear();
        let write = batch
            .with_source_batch(
                &facts,
                proven_fixture(),
                original.as_ref(),
                &options,
                |states, self_id, names| {
                    tracker.voice_states(states, self_id, &options, || 60_000.0, names)
                },
            )
            .unwrap()
            .unwrap();
        assert!(write.history[0].events.is_empty());
        assert!(tracker.current().is_none());

        // The direct runtime callback is present but cannot manufacture a loaded/enabled runtime.
        let mut coordinator = voice_session_runtime::Coordinator::default();
        assert_eq!(
            batch.consume_voice_session(
                &facts,
                proven_fixture(),
                &mut coordinator,
                &options,
                || panic!("disabled runtime must not read the clock")
            ),
            Err(ConsumeError::Runtime(
                voice_session_runtime::Failure::Disabled
            ))
        );
        assert!(coordinator.take_job().is_none());
    }
}
