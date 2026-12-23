//! Passive VoiceSessionToolkit domain behavior (2026 Vencord contributors, GPL-3.0-or-later).
//! Source: custom `voiceSessionToolkit/index.tsx`, SHA256
//! d50596782d126ee579f692f30e15df3af22b26f6547950af34bc42ac4eaa6399.
//! No clock, timer, file, notification, clipboard, account or voice operation occurs here.
//! Adapters supply observed events/lookups/time and execute explicit whole-history write effects.
//! Native providers, commands/panel and Vencord structured-clone extraction remain unimplemented.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const HISTORY_KEY: &str = "CustomVoiceSessionToolkit_history";
pub const ENABLED_BY_DEFAULT: bool = true;
pub const REMINDER_INTERVAL_MS: u64 = 60_000;
pub const COPY_TOAST: &str = "Voice session summary copied";
pub const EMPTY_SUMMARY: &str = "No voice session has been recorded yet.";

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Options {
    pub track_participants: bool,
    pub notify_when_session_ends: bool,
    pub long_session_reminder_minutes: f64,
    pub history_limit: f64,
    pub summary_event_limit: f64,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            track_participants: true,
            notify_when_session_ends: true,
            long_session_reminder_minutes: 120.0,
            history_limit: 25.0,
            summary_event_limit: 12.0,
        }
    }
}

/// Panel `Math.max(minimum, Number(value) || fallback)` after Number conversion.
/// Reminder/summary use minimum=0; history uses minimum=1. Fractions/infinity survive.
pub fn panel_number(converted: f64, minimum: f64) -> f64 {
    let value = if converted.is_nan() || converted == 0.0 {
        minimum
    } else {
        converted
    };
    value.max(minimum)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EventType {
    Join,
    Leave,
    Move,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEvent {
    pub at: f64,
    #[serde(rename = "type")]
    pub kind: EventType,
    pub user_id: String,
    pub user_name: String,
    pub channel_name: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceSession {
    pub started_at: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<f64>,
    pub channel_id: String,
    pub channel_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guild_id: Option<String>,
    pub events: Vec<SessionEvent>,
    pub participant_ids: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Source schema: a plain newest-first array, with no account namespace/version wrapper.
/// This explicit JSON import boundary rejects malformed data; it never silently resets history.
/// Vencord's raw structured-clone database is not JSON and must be extracted by a separate adapter.
pub fn decode_history(bytes: &[u8]) -> Result<Vec<VoiceSession>, serde_json::Error> {
    serde_json::from_slice(bytes)
}
pub fn encode_history(history: &[VoiceSession]) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(history)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    pub name: String,
    pub guild_id: Option<String>,
}
#[derive(Clone, Copy, Debug)]
pub struct VoiceState<'a> {
    pub user_id: &'a str,
    pub channel_id: Option<&'a str>,
    pub old_channel_id: Option<&'a str>,
    // The source's sessionId is unused, so no adapter dependency is imposed for it.
}
/// Read-only providers. `user_name` must implement globalName ?? username ?? userId, preserving
/// empty strings (nullish fallback, not truthiness). Channel lookup absence remains explicit.
pub trait Lookup {
    fn channel(&self, id: &str) -> Option<Channel>;
    fn user_name(&self, id: &str) -> String;
}

/// Exact nullish display-name fallback, including intentionally empty names.
pub fn user_name<'a>(
    id: &'a str,
    global_name: Option<&'a str>,
    username: Option<&'a str>,
) -> &'a str {
    global_name.or(username).unwrap_or(id)
}

/// A whole-value write request; memory has already changed before the adapter starts persistence.
/// On failure retain that memory, report the failure and do not call `persisted_notification`.
/// Writes intentionally have no invented merge, retry or generation cancellation semantics.
#[derive(Clone, Debug, PartialEq)]
pub struct HistoryWrite {
    pub history: Vec<VoiceSession>,
    pub completed: Option<VoiceSession>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Notification {
    pub title: &'static str,
    pub body: String,
    /// End notifications copy this snapshot using the summary settings live at click time.
    pub copy_session: Option<VoiceSession>,
}
impl HistoryWrite {
    /// Call only after successful storage completion; the notification preference is read now.
    pub fn persisted_notification(&self, options: &Options) -> Option<Notification> {
        let session = self.completed.as_ref()?;
        if !options.notify_when_session_ends {
            return None;
        }
        let count = session.participant_ids.len();
        Some(Notification {
            title: "Voice session complete",
            body: format!(
                "{} · {} · {} participant{} observed",
                session.channel_name,
                format_duration(session.ended_at? - session.started_at),
                count,
                if count == 1 { "" } else { "s" }
            ),
            copy_session: Some(session.clone()),
        })
    }
}

#[derive(Default, Debug)]
pub struct Tracker {
    current: Option<VoiceSession>,
    history: Vec<VoiceSession>,
    reminder_shown: bool,
    reminder_timer_active: bool,
}
impl Tracker {
    pub fn current(&self) -> Option<&VoiceSession> {
        self.current.as_ref()
    }
    pub fn history(&self) -> &[VoiceSession] {
        &self.history
    }
    pub fn current_or_latest(&self) -> Option<&VoiceSession> {
        self.current.as_ref().or_else(|| self.history.first())
    }
    /// Content for the source's local summary command. Native message receipt is an adapter task.
    pub fn command_summary(
        &self,
        now: f64,
        options: &Options,
        local_time: impl FnMut(f64) -> String,
    ) -> String {
        self.current_or_latest()
            .map(|session| summarize(session, now, options, local_time))
            .unwrap_or_else(|| EMPTY_SUMMARY.into())
    }
    pub fn recent_history_rows(&self) -> &[VoiceSession] {
        &self.history[..self.history.len().min(5)]
    }
    pub fn reminder_timer_active(&self) -> bool {
        self.reminder_timer_active
    }

    /// Arrival of the source's asynchronous start: replaces history without trimming, then uses
    /// the selected channel at arrival time. Like source, no disabled/generation recheck exists.
    /// A native lifecycle policy must explicitly resolve the source's start-after-stop race.
    pub fn startup_loaded(
        &mut self,
        history: Vec<VoiceSession>,
        selected_channel: Option<&str>,
        now: f64,
        lookup: &impl Lookup,
    ) {
        self.history = history;
        if let Some(id) = nonempty(selected_channel) {
            self.start_session(id, || now, lookup);
        }
        self.reminder_timer_active = true;
    }
    fn start_session(&mut self, id: &str, now: impl FnOnce() -> f64, lookup: &impl Lookup) {
        let Some(channel) = lookup.channel(id) else {
            return;
        };
        self.current = Some(VoiceSession {
            started_at: now(),
            ended_at: None,
            channel_id: id.into(),
            channel_name: channel.name,
            guild_id: channel.guild_id,
            events: Vec::new(),
            participant_ids: Vec::new(),
            extra: BTreeMap::new(),
        });
        self.reminder_shown = false;
    }
    fn end_session(&mut self, now: f64, options: &Options) -> Option<HistoryWrite> {
        let mut completed = self.current.take()?;
        completed.ended_at = Some(now);
        self.history.insert(0, completed.clone());
        let limit = if options.history_limit.is_nan() {
            f64::NAN
        } else {
            options.history_limit.max(1.0)
        };
        self.history
            .truncate(prefix_length(limit, self.history.len()));
        Some(HistoryWrite {
            history: self.history.clone(),
            completed: Some(completed),
        })
    }
    /// First self-state is handled before every participant regardless of original batch order.
    /// Each recorded event takes one supplied clock reading, matching source Date.now calls.
    pub fn voice_states(
        &mut self,
        states: &[VoiceState<'_>],
        self_id: Option<&str>,
        options: &Options,
        mut now: impl FnMut() -> f64,
        lookup: &impl Lookup,
    ) -> Option<HistoryWrite> {
        let mut write = None;
        if let Some(state) = states.iter().find(|state| Some(state.user_id) == self_id) {
            match (nonempty(state.channel_id), self.current.as_mut()) {
                (Some(id), None) => self.start_session(id, &mut now, lookup),
                (None, Some(_)) => write = self.end_session(now(), options),
                (Some(id), Some(session)) if id != session.channel_id => {
                    let channel = lookup.channel(id);
                    session.events.push(SessionEvent {
                        at: now(),
                        kind: EventType::Move,
                        user_id: state.user_id.into(),
                        user_name: lookup.user_name(state.user_id),
                        channel_name: channel
                            .as_ref()
                            .map(|c| c.name.clone())
                            .unwrap_or_else(|| "Unknown channel".into()),
                        extra: BTreeMap::new(),
                    });
                    session.channel_id = id.into();
                    if let Some(channel) = channel {
                        session.channel_name = channel.name;
                        session.guild_id = channel.guild_id;
                    } else {
                        session.guild_id = None;
                    }
                }
                _ => {}
            }
        }
        if !options.track_participants {
            return write;
        }
        for state in states {
            if Some(state.user_id) == self_id {
                continue;
            }
            let Some(session) = self.current.as_mut() else {
                break;
            };
            if state.channel_id != Some(session.channel_id.as_str())
                && state.old_channel_id != Some(session.channel_id.as_str())
            {
                continue;
            }
            let kind = if state.old_channel_id == Some(session.channel_id.as_str())
                && nonempty(state.channel_id).is_some_and(|id| id != session.channel_id)
            {
                EventType::Move
            } else if state.channel_id == Some(session.channel_id.as_str()) {
                EventType::Join
            } else {
                EventType::Leave
            };
            // Nullish related-channel choice preserves Some("") rather than falling back.
            let related = state
                .channel_id
                .or(state.old_channel_id)
                .unwrap_or(&session.channel_id);
            let channel_name = lookup
                .channel(related)
                .map(|c| c.name)
                .unwrap_or_else(|| "Unknown channel".into());
            session.events.push(SessionEvent {
                at: now(),
                kind,
                user_id: state.user_id.into(),
                user_name: lookup.user_name(state.user_id),
                channel_name,
                extra: BTreeMap::new(),
            });
            if !session.participant_ids.iter().any(|id| id == state.user_id) {
                session.participant_ids.push(state.user_id.into());
            }
        }
        write
    }
    /// Immediate memory clear; an active session and the separate notification log survive.
    pub fn clear_history(&mut self) -> HistoryWrite {
        self.history.clear();
        HistoryWrite {
            history: Vec::new(),
            completed: None,
        }
    }
    /// Stops the executor-owned minute timer, then requests ordinary session completion.
    pub fn stop(&mut self, now: f64, options: &Options) -> Option<HistoryWrite> {
        self.reminder_timer_active = false;
        self.end_session(now, options)
    }
    /// Explicit-time convenience for callers with a fixed observation time. Runtime adapters use
    /// `minute_tick_with_clock` to retain the source's separate threshold and body clock reads.
    pub fn minute_tick(&mut self, now: f64, options: &Options) -> Option<Notification> {
        self.minute_tick_with_clock(|| now, options)
    }
    /// One external minute tick; zero clock reads when inactive/disabled/already shown, one when
    /// below threshold and two when notifying. The source sets shown before its second Date.now
    /// and notification delivery. A delivery failure must not roll that flag back.
    pub fn minute_tick_with_clock(
        &mut self,
        mut now: impl FnMut() -> f64,
        options: &Options,
    ) -> Option<Notification> {
        let session = self.current.as_ref()?;
        let minutes = options.long_session_reminder_minutes;
        if !self.reminder_timer_active
            || self.reminder_shown
            || minutes <= 0.0
            || now() - session.started_at < minutes * 60_000.0
        {
            return None;
        }
        self.reminder_shown = true;
        Some(Notification {
            title: "Long voice session",
            body: format!(
                "You have been in {} for {}.",
                session.channel_name,
                format_duration(now() - session.started_at)
            ),
            copy_session: None,
        })
    }
}

fn nonempty(value: Option<&str>) -> Option<&str> {
    value.filter(|v| !v.is_empty())
}
fn prefix_length(limit: f64, length: usize) -> usize {
    if limit.is_nan() || limit <= 0.0 {
        0
    } else if limit >= length as f64 {
        length
    } else {
        limit.trunc() as usize
    }
}
pub fn format_duration(milliseconds: f64) -> String {
    if milliseconds.is_nan() {
        return "NaNm".into();
    }
    let total = (milliseconds / 60_000.0).floor().max(0.0);
    if total.is_infinite() {
        return "Infinityh NaNm".into();
    }
    let hours = (total / 60.0).floor();
    let minutes = total % 60.0;
    if hours != 0.0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}
/// Localized event-time strings are supplied by the UI; this module does not invent a timezone.
pub fn summarize(
    session: &VoiceSession,
    now: f64,
    options: &Options,
    mut local_time: impl FnMut(f64) -> String,
) -> String {
    let limit = if options.summary_event_limit.is_nan() {
        f64::NAN
    } else {
        options.summary_event_limit.max(0.0)
    };
    let events = if limit == 0.0 || limit.is_nan() {
        &session.events[..0]
    } else {
        // JS slice(-0.5) starts at 0, including every event; literal 0 hides events above.
        let count = prefix_length(limit, session.events.len());
        &session.events[if count == 0 {
            0
        } else {
            session.events.len() - count
        }..]
    };
    let mut lines = vec![
        format!("Voice session in {}", session.channel_name),
        format!(
            "Duration: {}",
            format_duration(session.ended_at.unwrap_or(now) - session.started_at)
        ),
        format!("Observed participants: {}", session.participant_ids.len()),
        if !events.is_empty() {
            "Recent activity:"
        } else if limit == 0.0 {
            "Recent activity hidden by settings."
        } else {
            "No participant activity recorded."
        }
        .into(),
    ];
    for event in events {
        let kind = match event.kind {
            EventType::Join => "join",
            EventType::Leave => "leave",
            EventType::Move => "move",
        };
        lines.push(format!(
            "• {} — {} {kind} ({})",
            local_time(event.at),
            event.user_name,
            event.channel_name
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Names;
    impl Lookup for Names {
        fn channel(&self, id: &str) -> Option<Channel> {
            match id {
                "a" | "b" => Some(Channel {
                    name: id.to_uppercase(),
                    guild_id: Some(format!("guild-{id}")),
                }),
                _ => None,
            }
        }
        fn user_name(&self, id: &str) -> String {
            format!("name-{id}")
        }
    }
    fn state<'a>(
        user_id: &'a str,
        channel_id: Option<&'a str>,
        old_channel_id: Option<&'a str>,
    ) -> VoiceState<'a> {
        VoiceState {
            user_id,
            channel_id,
            old_channel_id,
        }
    }
    fn tracker() -> Tracker {
        let mut t = Tracker::default();
        t.startup_loaded(Vec::new(), Some("a"), 0.0, &Names);
        t
    }
    #[test]
    fn batch_self_first_move_and_participant_classification_match_source() {
        let mut t = tracker();
        t.voice_states(
            &[
                state("other", Some("b"), Some("a")),
                state("self", Some("b"), Some("a")),
                state("other", Some("b"), Some("b")),
                state("third", Some("a"), Some("b")),
                state("fourth", None, Some("b")),
            ],
            Some("self"),
            &Options::default(),
            || 10.0,
            &Names,
        );
        let s = t.current().unwrap();
        assert_eq!(
            s.events.iter().map(|e| e.kind).collect::<Vec<_>>(),
            [
                EventType::Move,
                EventType::Join,
                EventType::Join,
                EventType::Move,
                EventType::Leave
            ]
        );
        assert_eq!(s.participant_ids, ["other", "third", "fourth"]);
        assert_eq!((s.started_at, s.channel_name.as_str()), (0.0, "B"));
        let write = t
            .voice_states(
                &[
                    state("other", None, Some("b")),
                    state("self", None, Some("b")),
                ],
                Some("self"),
                &Options::default(),
                || 30.0,
                &Names,
            )
            .unwrap();
        assert!(t.current().is_none());
        assert_eq!(write.completed.unwrap().events.len(), 5); // Leave-batch participants ignored.
    }
    #[test]
    fn tracking_off_keeps_self_moves_unknown_destination_and_reminder_state() {
        let mut t = tracker();
        let options = Options {
            track_participants: false,
            long_session_reminder_minutes: 1.0,
            ..Options::default()
        };
        assert!(t.minute_tick(60_000.0, &options).is_some());
        t.voice_states(
            &[
                state("self", Some("missing"), Some("a")),
                state("other", Some("missing"), None),
            ],
            Some("self"),
            &options,
            || 65_000.0,
            &Names,
        );
        let s = t.current().unwrap();
        assert_eq!(
            (&*s.channel_id, &*s.channel_name, &s.guild_id),
            ("missing", "A", &None)
        );
        assert_eq!(s.events[0].channel_name, "Unknown channel");
        assert!(s.participant_ids.is_empty());
        assert!(t.minute_tick(120_000.0, &options).is_none());
    }
    #[test]
    fn reminder_reads_threshold_and_body_clocks_separately_and_only_when_needed() {
        let mut missing = Tracker::default();
        assert!(
            missing
                .voice_states(
                    &[state("self", Some("missing"), None)],
                    Some("self"),
                    &Options::default(),
                    || panic!("unresolved channel does not start clock"),
                    &Names,
                )
                .is_none()
        );
        let mut t = tracker();
        let options = Options {
            long_session_reminder_minutes: 1.0,
            ..Options::default()
        };
        let mut below = [59_999.0].into_iter();
        assert!(
            t.minute_tick_with_clock(|| below.next().unwrap(), &options)
                .is_none()
        );
        assert!(below.next().is_none());
        let mut boundary = [119_999.0, 120_001.0].into_iter();
        let notification = t
            .minute_tick_with_clock(|| boundary.next().unwrap(), &options)
            .unwrap();
        assert!(boundary.next().is_none());
        assert_eq!(notification.body, "You have been in A for 2m.");
        assert!(
            t.minute_tick_with_clock(|| panic!("already shown does not read clock"), &options)
                .is_none()
        );
        let mut disabled = tracker();
        let options = Options {
            long_session_reminder_minutes: 0.0,
            ..options
        };
        assert!(
            disabled
                .minute_tick_with_clock(|| panic!("disabled does not read clock"), &options)
                .is_none()
        );
        assert!(
            Tracker::default()
                .minute_tick_with_clock(
                    || panic!("absent session does not read clock"),
                    &Options::default()
                )
                .is_none()
        );
    }
    #[test]
    fn whole_array_schema_clear_and_notification_follow_write_completion() {
        let mut t = tracker();
        let write = t.stop(60_000.0, &Options::default()).unwrap();
        assert_eq!(write.history[0].ended_at, Some(60_000.0));
        let bytes = encode_history(&write.history).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(value.is_array());
        assert_eq!(value[0]["participantIds"], serde_json::json!([]));
        assert_eq!(decode_history(&bytes).unwrap(), write.history);
        assert!(decode_history(br#"{"history":[]}"#).is_err());
        let mut changed = Options::default();
        changed.notify_when_session_ends = false;
        assert!(write.persisted_notification(&changed).is_none());
        assert_eq!(
            write
                .persisted_notification(&Options::default())
                .unwrap()
                .body,
            "A · 1m · 0 participants observed"
        );
        t.startup_loaded(write.history, Some("b"), 70_000.0, &Names);
        let clear = t.clear_history();
        assert!(clear.history.is_empty() && clear.completed.is_none());
        assert!(t.history().is_empty() && t.current().is_some());
        assert!(clear.persisted_notification(&Options::default()).is_none());
    }
    #[test]
    fn limits_summaries_and_async_start_preserve_source_quirks() {
        assert_eq!(
            Options::default(),
            Options {
                track_participants: true,
                notify_when_session_ends: true,
                long_session_reminder_minutes: 120.0,
                history_limit: 25.0,
                summary_event_limit: 12.0,
            }
        );
        assert_eq!(user_name("id", Some(""), Some("username")), "");
        assert_eq!(user_name("id", None, Some("username")), "username");
        assert_eq!(user_name("id", None, None), "id");
        assert_eq!(
            Tracker::default().command_summary(0.0, &Options::default(), |_| panic!()),
            EMPTY_SUMMARY
        );
        assert_eq!(panel_number(f64::NAN, 1.0), 1.0);
        assert_eq!(panel_number(0.5, 0.0), 0.5);
        assert_eq!(panel_number(f64::INFINITY, 0.0), f64::INFINITY);
        assert_eq!(format_duration(-100.0), "0m");
        assert_eq!(format_duration(3_660_000.0), "1h 1m");
        let mut t = tracker();
        t.voice_states(
            &[
                state("other", Some("a"), None),
                state("other", Some("a"), Some("a")),
            ],
            Some("self"),
            &Options::default(),
            || 5.0,
            &Names,
        );
        let s = t.current().unwrap();
        let mut options = Options {
            summary_event_limit: 0.5,
            ..Options::default()
        };
        assert_eq!(
            summarize(s, 0.0, &options, |_| "time".into())
                .matches("• ")
                .count(),
            2
        );
        options.summary_event_limit = 0.0;
        assert!(
            summarize(s, 0.0, &options, |_| panic!())
                .ends_with("Recent activity hidden by settings.")
        );
        let saved = t.stop(10.0, &options).unwrap().history;
        assert!(!t.reminder_timer_active());
        t.startup_loaded(saved.clone(), Some("b"), 20.0, &Names); // Delayed source start after stop.
        assert!(t.reminder_timer_active() && t.current().is_some());
        assert_eq!(t.history(), saved);
        options.history_limit = 1.5;
        t.stop(30.0, &options).unwrap();
        assert_eq!(t.history().len(), 1);
    }
}
