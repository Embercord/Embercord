//! Actual producer/service boundaries with synthetic owned data only. No UI, hooks or providers.
#![allow(dead_code)]

#[path = "../src/string_records.rs"]
mod string_records;
#[path = "../src/gateway_dispatch_locators.rs"]
mod gateway_dispatch_locators;
#[path = "../src/gateway_message_create.rs"]
mod gateway_message_create;
#[path = "../src/notification_log.rs"]
mod notification_log;
#[path = "../src/notification_queue.rs"]
mod notification_queue;
#[path = "../src/notification_runtime.rs"]
mod notification_runtime;
#[path = "../src/notification_service.rs"]
mod notification_service;
#[path = "../src/notification_settings.rs"]
mod notification_settings;
#[path = "../src/shared_ui_timer.rs"]
mod shared_ui_timer;
#[path = "../src/voice_session_runtime.rs"]
mod voice_session_runtime;

// The included projection's production fresh() function must never read a real profile here.
// This fixture exclusively supplies owned synthetic Profiles to its actual from_profile path.
#[cfg(windows)]
mod config {
    pub fn policy_snapshot() -> Result<std::sync::Arc<embercord_core::Profile>, ()> {
        panic!("the synthetic service fixture must not read published or personal settings")
    }
}

use embercord_core::Profile;
use embercord_features::{notification_log_codec, notifications, voice_session_toolkit as voice};
use notification_service::{Service, SharedAction};
use std::{
    cell::{Cell, RefCell},
    io,
};

#[derive(Default)]
struct History(Option<Vec<u8>>);
impl voice_session_runtime::HistoryStore for History {
    fn read(&mut self) -> io::Result<Option<Vec<voice::VoiceSession>>> {
        self.0
            .as_ref()
            .map(|bytes| voice::decode_history(bytes))
            .transpose()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
    fn write(&mut self, history: &[voice::VoiceSession]) -> io::Result<()> {
        self.0 = Some(
            voice::encode_history(history)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
        );
        Ok(())
    }
}
#[derive(Default)]
struct Log(Option<Vec<u8>>);
impl notification_log::LogStore for Log {
    fn update<T>(
        &mut self,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T> {
        let (after, result) = update(self.0.as_deref())?;
        self.0 = Some(after);
        Ok(result)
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

fn shared_settings(profile: &mut Profile, timeout: f64, position: &str) {
    profile.platform.settings_mut().insert(
        "notifications".into(),
        serde_json::json!({"timeout":timeout,"position":position,"useNative":"not-focused","logLimit":50}),
    );
}

#[test]
fn generated_rule_and_committed_voice_effects_share_fifo_fresh_settings_and_owned_actions() {
    let mut profile = Profile::default();
    shared_settings(&mut profile, 1000.0, "bottom-right");
    profile
        .preference_or_insert("NotificationRules", true)
        .settings
        .insert("watchedUserIds".into(), "synthetic-author".into());
    profile
        .preference_or_insert("VoiceSessionToolkit", true)
        .settings
        .insert("notifyWhenSessionEnds".into(), false.into());
    let initial = notification_settings::from_profile(&profile).unwrap();
    let rule_options = initial.rules.unwrap();
    let mut rules = notification_runtime::Coordinator::default();
    let generation = rules
        .set_enabled(rule_options.requested_enabled, 0.0)
        .unwrap()
        .unwrap();
    let bytes = br#"{"id":"synthetic-message","channel_id":"synthetic-channel","author":{"id":"synthetic-author","username":"Synthetic sender"},"content":"synthetic hello"}"#.to_vec();
    let message = gateway_message_create::project_json(&bytes).unwrap();
    drop(bytes);
    let notification_runtime::Outcome::Notification(rule_effect) = message
        .consume_notification_rules(
            &gateway_message_create::StoreFacts {
                current_user_id: Some("synthetic-self".into()),
                channel: Some(gateway_message_create::OwnedChannel {
                    id: "synthetic-channel".into(),
                    guild_id: None,
                    name: None,
                    guild_name: None,
                }),
                author_avatar_url: None,
            },
            gateway_message_create::Provenance {
                optimistic: Some(false),
                wire_sticker_items_matches_source: true,
            },
            &mut rules,
            generation,
            &rule_options.options,
            20_000.0,
            600,
        )
        .unwrap()
    else {
        panic!("actual watched-user matching must generate the first consumer effect");
    };
    let mut service = Service::default();
    let facts = notifications::Facts {
        focused: true,
        native_available: false,
        permission: notifications::Permission::Denied,
    };
    let report = service.dispatch_rules(rule_effect, initial.shared, facts);
    assert!(matches!(
        report.delivery,
        notifications::Delivery::InAppQueued
    ));

    let options = initial.voice.unwrap().options;
    let mut tracker = voice_session_runtime::Coordinator::default();
    let mut history = History::default();
    assert!(tracker.start());
    let load = tracker.take_job().unwrap();
    assert!(matches!(
        tracker
            .complete(
                load.execute_with(&mut history),
                Some("synthetic-voice"),
                0.0,
                &Names,
                &options
            )
            .as_slice(),
        [voice_session_runtime::Effect::HistoryLoaded]
    ));
    tracker
        .voice_states(
            &[voice::VoiceState {
                user_id: "synthetic-other",
                channel_id: Some("synthetic-voice"),
                old_channel_id: None,
            }],
            Some("synthetic-self"),
            &options,
            || 30_000.0,
            &Names,
        )
        .unwrap();
    tracker
        .voice_states(
            &[voice::VoiceState {
                user_id: "synthetic-self",
                channel_id: None,
                old_channel_id: Some("synthetic-voice"),
            }],
            Some("synthetic-self"),
            &options,
            || 60_000.0,
            &Names,
        )
        .unwrap();
    let write = tracker.take_job().unwrap();
    let completion = write.execute_with(&mut history);
    assert_eq!(
        voice::decode_history(history.0.as_ref().unwrap())
            .unwrap()
            .len(),
        1
    );
    // Completion, not stale receipt settings, decides whether the committed session notifies.
    profile
        .preference_or_insert("VoiceSessionToolkit", true)
        .settings
        .insert("notifyWhenSessionEnds".into(), true.into());
    let current = notification_settings::from_profile(&profile).unwrap();
    let effects = tracker.complete(
        completion,
        None,
        60_001.0,
        &Names,
        &current.voice.unwrap().options,
    );
    let dispatched =
        voice_session_runtime::dispatch_effects(effects, current.shared, facts, &mut service);
    assert!(
        matches!(dispatched.as_slice(), [voice_session_runtime::DispatchedEffect::HistoryWritten, voice_session_runtime::DispatchedEffect::Notification(report)] if matches!(report.delivery, notifications::Delivery::InAppQueued))
    );
    assert!(rules.stop(generation));
    tracker.stop(60_002.0, &options);
    profile
        .preference_or_insert("NotificationRules", true)
        .requested_enabled = false;
    profile
        .preference_or_insert("VoiceSessionToolkit", true)
        .requested_enabled = false;

    shared_settings(&mut profile, 6000.0, "top-right");
    let display = notification_settings::from_profile(&profile)
        .unwrap()
        .shared;
    let first = service
        .queue_mut()
        .display_next(display, true, 70_000.0)
        .unwrap();
    assert_eq!(first.timeout_ms, 6000.0);
    assert_eq!(first.position, notifications::Position::TopRight);
    assert!(
        service
            .queue()
            .view(&first.id)
            .unwrap()
            .data
            .title
            .starts_with("Synthetic sender")
    );
    assert!(
        service
            .queue_mut()
            .display_next(display, true, 70_001.0)
            .is_none()
    );
    let navigated = RefCell::new(Vec::new());
    assert_eq!(
        service.queue_mut().click(
            &first.id,
            |action| {
                let SharedAction::Navigate(action) = action else {
                    panic!("shared FIFO reordered the consumers");
                };
                struct Navigation<'a>(&'a RefCell<Vec<String>>);
                impl notification_runtime::NavigationProvider for Navigation<'_> {
                    fn transition_to(
                        &mut self,
                        path: &str,
                    ) -> Result<(), notification_runtime::NavigationError> {
                        self.0.borrow_mut().push(path.into());
                        Ok(())
                    }
                    fn focus_client(
                        &mut self,
                    ) -> Result<(), notification_runtime::NavigationError> {
                        self.0.borrow_mut().push("focus".into());
                        Ok(())
                    }
                }
                action.dispatch(&mut Navigation(&navigated))
            },
            |_| Ok(())
        ),
        Ok(true)
    );
    assert_eq!(
        *navigated.borrow(),
        ["/channels/@me/synthetic-channel/synthetic-message", "focus"]
    );

    shared_settings(&mut profile, 0.0, "bottom-right");
    profile
        .preference_or_insert("VoiceSessionToolkit", true)
        .settings
        .insert("summaryEventLimit".into(), 0.into());
    let click_settings = notification_settings::from_profile(&profile).unwrap();
    let second = service
        .queue_mut()
        .display_next(click_settings.shared, true, 80_000.0)
        .unwrap();
    assert_eq!(second.timeout_ms, 0.0);
    assert!(!second.show_progress);
    assert_eq!(
        service.queue().view(&second.id).unwrap().data.title,
        "Voice session complete"
    );
    let copied = RefCell::new(String::new());
    let toasted = Cell::new(false);
    assert_eq!(
        service.queue_mut().click(
            &second.id,
            |action| {
                let SharedAction::CopySession(action) = action else {
                    panic!("voice callback was not retained");
                };
                action.copy_with(
                    90_000.0,
                    &click_settings.voice.as_ref().unwrap().options,
                    |_| panic!("fresh zero event limit must hide event timestamps"),
                    |text| {
                        *copied.borrow_mut() = text.into();
                        Ok::<_, ()>(())
                    },
                    |text| {
                        assert_eq!(text, voice::COPY_TOAST);
                        toasted.set(true);
                    },
                )
            },
            |_| Ok(())
        ),
        Ok(true)
    );
    assert!(toasted.get());
    assert!(
        copied
            .borrow()
            .contains("Recent activity hidden by settings.")
    );
    assert!(copied.borrow().contains("Observed participants: 1"));
    assert!(
        service
            .queue_mut()
            .display_next(click_settings.shared, true, 90_001.0)
            .is_none()
    );

    let mut log = Log::default();
    for sequence in 1..=2 {
        let job = service.take_log_job().unwrap();
        assert!(service.take_log_job().is_none());
        let completion = job.execute_with(&mut log, &mut || {
            Ok(notifications::LogIdentity {
                timestamp_ms: sequence,
                id: format!("synthetic-local-{sequence}"),
            })
        });
        assert_eq!(
            service.complete_log(completion),
            Some(Ok(notifications::LogCompletion::NotifyObservers))
        );
    }
    assert!(service.take_log_job().is_none());
    let entries = notification_log_codec::decode(log.0.as_ref().unwrap()).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].data.title, "Voice session complete");
    assert!(entries[1].data.title.starts_with("Synthetic sender"));
    let stored = std::str::from_utf8(log.0.as_ref().unwrap()).unwrap();
    assert!(!stored.contains("synthetic-message"));
    assert!(!stored.contains("participantIds"));
}
