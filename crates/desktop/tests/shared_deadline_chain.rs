//! Actual source-derived consumers share one scheduler and one synthetic OS timer.
//! No native timer/provider, profile, thread, UI frame or startup hook is used.
#![allow(dead_code)]

#[path = "../src/multi_call_runtime.rs"]
mod multi_call_runtime;
#[path = "../src/notification_runtime.rs"]
mod notification_runtime;
#[path = "../src/shared_ui_timer.rs"]
mod shared_ui_timer;
#[path = "../src/voice_session_runtime.rs"]
mod voice_session_runtime;

use embercord_features::{
    multi_call_companion as call, notification_rules as rules, voice_session_toolkit as voice,
};
use shared_ui_timer::{BackendError, Consumer, DeadlineToken, Scheduler, TimerBackend};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io,
    rc::Rc,
    time::{Duration, Instant},
};

#[derive(Default)]
struct OsTimer {
    next_id: usize,
    live: BTreeMap<usize, u32>,
    peak_live: usize,
    reject_set: bool,
}
struct FakeOs(Rc<RefCell<OsTimer>>);
impl TimerBackend for FakeOs {
    fn set_timer(&mut self, milliseconds: u32) -> Result<usize, BackendError> {
        let mut state = self.0.borrow_mut();
        if state.reject_set {
            return Err(BackendError::SetFailed);
        }
        state.next_id += 1;
        let id = state.next_id;
        state.live.insert(id, milliseconds);
        state.peak_live = state.peak_live.max(state.live.len());
        assert_eq!(state.live.len(), 1, "consumers must share the one OS wake");
        Ok(id)
    }
    fn kill_timer(&mut self, id: usize) -> Result<(), BackendError> {
        self.0
            .borrow_mut()
            .live
            .remove(&id)
            .map(|_| ())
            .ok_or(BackendError::KillFailed)
    }
}
fn wake_delay(os: &Rc<RefCell<OsTimer>>) -> Option<u32> {
    os.borrow().live.values().next().copied()
}
fn fire(
    scheduler: &mut Scheduler<FakeOs>,
    os: &Rc<RefCell<OsTimer>>,
    now: Instant,
) -> Vec<DeadlineToken> {
    let id = *os.borrow().live.keys().next().expect("scheduled OS wake");
    scheduler.on_timer(id, now).unwrap();
    let tokens = scheduler.drain_due();
    assert!(scheduler.drain_due().is_empty(), "draining is consumptive");
    tokens
}

#[derive(Default)]
struct History {
    committed: Vec<voice::VoiceSession>,
    writes: usize,
}
impl voice_session_runtime::HistoryStore for History {
    fn read(&mut self) -> io::Result<Option<Vec<voice::VoiceSession>>> {
        Ok(Some(self.committed.clone()))
    }
    fn write(&mut self, history: &[voice::VoiceSession]) -> io::Result<()> {
        self.committed = history.to_vec();
        self.writes += 1;
        Ok(())
    }
}
struct Names;
impl voice::Lookup for Names {
    fn channel(&self, _: &str) -> Option<voice::Channel> {
        Some(voice::Channel {
            name: "Synthetic voice".into(),
            guild_id: None,
        })
    }
    fn user_name(&self, id: &str) -> String {
        id.into()
    }
}
fn message() -> rules::MessageCreate<'static> {
    rules::MessageCreate {
        optimistic: false,
        author: Some(rules::Author {
            id: "synthetic-author",
            username: "Sender",
            global_name: None,
            bot: false,
            avatar_url: None,
        }),
        current_user_id: Some("synthetic-self"),
        channel: Some(rules::Channel {
            id: "synthetic-text",
            guild_id: None,
            name: None,
            guild_name: None,
        }),
        channel_id: "synthetic-text",
        message_id: "synthetic-message",
        content: rules::Content::Text("hello"),
        attachments: 0,
        embeds: 0,
        stickers: 0,
    }
}

#[test]
fn same_scheduler_routes_three_source_cadences_and_keeps_effects_when_rearm_fails() {
    let base = Instant::now();
    let at = |seconds| base + Duration::from_secs(seconds);
    let os = Rc::new(RefCell::new(OsTimer::default()));
    let mut scheduler = Scheduler::new(FakeOs(os.clone()));
    let mut rules = notification_runtime::Coordinator::default();
    let mut digest = notification_runtime::DigestSchedule::default();
    let rules_generation = digest
        .set_enabled(&mut rules, &mut scheduler, true, 0.0, base)
        .unwrap()
        .unwrap();
    let mut receipt_options = rules::Options {
        watched_user_ids: "synthetic-author".into(),
        digest_mode: true,
        ..rules::Options::default()
    };
    assert!(matches!(
        rules.on_message_create(rules_generation, &receipt_options, message(), 0.0, 600),
        Ok(notification_runtime::Outcome::QueuedDigest { pending: 1 })
    ));
    assert_eq!(wake_delay(&os), Some(30_000));

    let mut voice = voice_session_runtime::Coordinator::default();
    let mut history = History::default();
    voice.start();
    let load = voice.take_job().unwrap();
    let loaded = voice.complete_with_scheduler(
        &mut scheduler,
        base,
        load.execute_with(&mut history),
        Some("synthetic-voice"),
        0.0,
        &Names,
        &voice::Options::default(),
    );
    loaded.scheduling.unwrap();
    assert!(matches!(
        loaded.effects.as_slice(),
        [voice_session_runtime::Effect::HistoryLoaded]
    ));
    assert_eq!(voice.next_reminder_deadline(), Some(at(60)));
    assert_eq!(
        wake_delay(&os),
        Some(30_000),
        "voice cannot postpone the earlier digest"
    );

    let mut call = multi_call_runtime::Coordinator::default();
    let call_generation = call
        .set_enabled(&mut scheduler, true, base)
        .unwrap()
        .unwrap();
    // The panel captures its target at render, while launch reads CURRENT alert settings/facts.
    let panel = multi_call_runtime::panel_snapshot(
        &call::Hub::default(),
        &call::Options {
            rejoin_alert: false,
            ..call::Options::default()
        },
        None,
    );
    let connected = call::CallSnapshot {
        selected_voice_channel_id: Some("synthetic-voice".into()),
        rtc_connected: true,
        rtc_channel_id: Some("synthetic-voice".into()),
    };
    let launch = call
        .launch(
            &mut scheduler,
            &panel,
            call::LaunchButton::DiscordWeb,
            &call::Options::default(),
            &connected,
            0.0,
            base,
        )
        .unwrap();
    launch.scheduling.unwrap();
    assert_eq!(launch.external.url, call::WEB_URL);
    assert_eq!(wake_delay(&os), Some(1_000));
    let old_call_token = fire(&mut scheduler, &os, at(1)).pop().unwrap();
    assert_eq!(old_call_token.consumer(), Consumer::MultiCallCompanion);
    assert!(
        digest
            .drain_due(
                &mut rules,
                &mut scheduler,
                old_call_token,
                &receipt_options,
                1_000.0,
                at(1)
            )
            .is_none()
    );
    assert!(
        !voice
            .reminder_due(
                &mut scheduler,
                old_call_token,
                at(1),
                &voice::Options::default(),
                || panic!("wrong consumer clock")
            )
            .consumed
    );
    // A replacement watch owns a fresh shared generation; an already-drained old token is inert.
    call.launch(
        &mut scheduler,
        &panel,
        call::LaunchButton::DiscordWeb,
        &call::Options::default(),
        &connected,
        1_000.0,
        at(1),
    )
    .unwrap()
    .scheduling
    .unwrap();
    assert!(
        call.drain_due(&mut scheduler, old_call_token, &connected, 1_000.0, at(1))
            .is_none()
    );
    let disconnected = call::CallSnapshot::default();
    let token = fire(&mut scheduler, &os, at(2)).pop().unwrap();
    let first_loss = call
        .drain_due(&mut scheduler, token, &disconnected, 2_000.0, at(2))
        .unwrap();
    assert!(first_loss.alert.is_none());
    first_loss.scheduling.unwrap();
    let token = fire(&mut scheduler, &os, at(7)).pop().unwrap();
    let ended = call
        .drain_due(&mut scheduler, token, &disconnected, 7_000.0, at(7))
        .unwrap();
    ended.scheduling.unwrap();
    assert_eq!(ended.alert.unwrap().channel_id, "synthetic-voice");
    assert!(!call.is_watching());
    assert!(call.stop(&mut scheduler, call_generation, at(7)).unwrap());
    assert_eq!(
        wake_delay(&os),
        Some(23_000),
        "stopping call leaves the digest and voice owners live"
    );

    let token = fire(&mut scheduler, &os, at(30)).pop().unwrap();
    assert_eq!(token.consumer(), Consumer::NotificationRules);
    receipt_options.digest_mode = false;
    let tick = digest
        .drain_due(
            &mut rules,
            &mut scheduler,
            token,
            &receipt_options,
            30_000.0,
            at(30),
        )
        .unwrap();
    tick.rearm.unwrap();
    assert!(matches!(
        tick.outcome,
        notification_runtime::Outcome::Ignored
    ));
    assert_eq!(wake_delay(&os), Some(30_000));

    let tokens = fire(&mut scheduler, &os, at(60));
    assert_eq!(tokens.len(), 2);
    let voice_token = *tokens
        .iter()
        .find(|token| token.consumer() == Consumer::VoiceSessionToolkit)
        .unwrap();
    let rules_token = *tokens
        .iter()
        .find(|token| token.consumer() == Consumer::NotificationRules)
        .unwrap();
    let mut clocks = [60_000.0, 60_001.0].into_iter();
    let reminder = voice.reminder_due(
        &mut scheduler,
        voice_token,
        at(60),
        &voice::Options {
            long_session_reminder_minutes: 1.0,
            ..voice::Options::default()
        },
        || clocks.next().unwrap(),
    );
    reminder.scheduling.unwrap();
    assert!(matches!(
        reminder.effect,
        Some(voice_session_runtime::Effect::Notify(_))
    ));
    assert!(clocks.next().is_none());
    receipt_options.digest_mode = true;
    receipt_options.digest_interval_minutes = 1.0;
    os.borrow_mut().reject_set = true;
    let batch = digest
        .drain_due(
            &mut rules,
            &mut scheduler,
            rules_token,
            &receipt_options,
            60_000.0,
            at(60),
        )
        .unwrap();
    assert!(batch.rearm.is_err());
    let notification_runtime::Outcome::Notification(batch) = batch.outcome else {
        panic!("the consumed digest must survive rearm failure")
    };
    assert_eq!(batch.notification.title, "Notification Rules · 1 new match");
    assert!(
        digest
            .drain_due(
                &mut rules,
                &mut scheduler,
                rules_token,
                &receipt_options,
                60_000.0,
                at(60)
            )
            .is_none()
    );
    os.borrow_mut().reject_set = false;
    digest.refresh(&rules, &mut scheduler, at(60)).unwrap();
    assert_eq!(wake_delay(&os), Some(30_000));
    assert!(
        digest
            .stop(&mut rules, &mut scheduler, rules_generation, at(60))
            .unwrap()
    );
    scheduler.refresh(at(60)).unwrap();
    assert_eq!(
        wake_delay(&os),
        Some(60_000),
        "stopping digest leaves voice's original cadence"
    );
    let token = fire(&mut scheduler, &os, at(120)).pop().unwrap();
    assert_eq!(token.consumer(), Consumer::VoiceSessionToolkit);
    let shown = voice.reminder_due(
        &mut scheduler,
        token,
        at(120),
        &voice::Options::default(),
        || panic!("shown reminder must not repeat"),
    );
    shown.scheduling.unwrap();
    assert!(shown.consumed && shown.effect.is_none());
    voice
        .stop_with_scheduler(
            &mut scheduler,
            at(120),
            120_000.0,
            &voice::Options::default(),
        )
        .unwrap();
    assert_eq!(history.writes, 0);
    let completed = voice.take_job().unwrap().execute_with(&mut history);
    assert_eq!(history.writes, 1);
    assert_eq!(history.committed.len(), 1);
    let committed = voice.complete_with_scheduler(
        &mut scheduler,
        at(120),
        completed,
        None,
        120_001.0,
        &Names,
        &voice::Options::default(),
    );
    committed.scheduling.unwrap();
    assert!(matches!(
        committed.effects.as_slice(),
        [
            voice_session_runtime::Effect::HistoryWritten,
            voice_session_runtime::Effect::Notify(_)
        ]
    ));
    assert!(scheduler.drain_due().is_empty());
    assert!(os.borrow().live.is_empty());
    assert_eq!(os.borrow().peak_live, 1);
}
