//! One caller-owned log/FIFO for NotificationRules, VoiceSessionToolkit and RelationshipNotifier.
//! This service owns no renderer, native capability, worker, timer, global or private profile.
//! FIFO acceptance means an owned presentation request, not that any notification was displayed.
//! Accepted callbacks/log jobs survive individual plugin stop, as in the shared source service.
//! Propagate click/close errors without automatic retry: an earlier navigation/copy or onClose
//! callback may already have completed before a later callback/renderer dismissal failed.

use crate::{
    notification_log::{Completion, Failure, LogProvider, StorageJob},
    notification_queue::{Adapter, Queue},
    notification_runtime::{NavigationEffect, NotificationEffect},
    voice_session_runtime::{self, CopySession},
};
use embercord_features::notifications::{
    self, LogCompletion, LogRequest, NativeNotification, Notification, Provider, ProviderError,
};
use embercord_features::relationship_notifier::Session as RelationshipSession;
use std::{
    num::NonZeroU64,
    rc::{Rc, Weak},
};

/// A queued action never keeps the relationship observer or its data alive.
/// The UI must supply the observer's current session again at click time.
#[derive(Clone)]
pub(crate) struct OpenProfile {
    session: Weak<RelationshipSession>,
    user: NonZeroU64,
}

impl OpenProfile {
    pub(crate) fn new(session: &Rc<RelationshipSession>, user: NonZeroU64) -> Self {
        Self {
            session: Rc::downgrade(session),
            user,
        }
    }

    pub(crate) fn target(&self, current: &Rc<RelationshipSession>) -> Option<NonZeroU64> {
        Rc::ptr_eq(&self.session.upgrade()?, current).then_some(self.user)
    }
}

/// Consumers retain their own source callback data in one homogeneous queue. These
/// actions are never part of DisplayData or the persistent log, and are not tied to enable state.
pub enum SharedAction {
    Navigate(NavigationEffect),
    CopySession(CopySession),
    OpenProfile(OpenProfile),
}

pub struct Service<Rich = ()> {
    log: LogProvider,
    queue: Queue<SharedAction, Rich>,
}
impl<Rich> Default for Service<Rich> {
    fn default() -> Self {
        Self {
            log: LogProvider::default(),
            queue: Queue::default(),
        }
    }
}
impl<Rich> Service<Rich> {
    pub fn queue(&self) -> &Queue<SharedAction, Rich> {
        &self.queue
    }
    /// Existing verified UI ownership must drive presentation/update/click/close explicitly.
    pub fn queue_mut(&mut self) -> &mut Queue<SharedAction, Rich> {
        &mut self.queue
    }
    /// The caller's existing shared executor runs these finite jobs; no helper is started here.
    pub fn take_log_job(&mut self) -> Option<StorageJob> {
        self.log.take_job()
    }
    pub fn complete_log(
        &mut self,
        completion: Completion,
    ) -> Option<Result<LogCompletion, Failure>> {
        self.log.complete(completion)
    }
}
impl Service {
    /// An accepted removal may own a profile action. The action stays in the
    /// UI queue and must be checked against its observer again on click.
    pub(crate) fn dispatch_relationship(
        &mut self,
        intent: Notification<OpenProfile>,
        settings: notifications::Settings,
        facts: notifications::Facts,
    ) -> notifications::DispatchReport<SharedAction, (), Failure> {
        notifications::dispatch(
            map_notification(intent, SharedAction::OpenProfile),
            settings,
            facts,
            self,
        )
    }

    /// Actual ordinary-message/digest/preview consumer, using its current shared-settings facts.
    pub fn dispatch_rules(
        &mut self,
        effect: NotificationEffect,
        settings: notifications::Settings,
        facts: notifications::Facts,
    ) -> notifications::DispatchReport<NavigationEffect, (), Failure> {
        effect.dispatch(settings, facts, self)
    }
    /// Actual post-history-commit/reminder consumer. History persistence must already have been
    /// accepted by its own coordinator; this does not promote an uncommitted end notification.
    pub fn dispatch_voice(
        &mut self,
        notification: embercord_features::voice_session_toolkit::Notification,
        settings: notifications::Settings,
        facts: notifications::Facts,
    ) -> notifications::DispatchReport<CopySession, (), Failure> {
        voice_session_runtime::dispatch_notification(notification, settings, facts, self)
    }
}

fn map_notification<Action, Rich>(
    notification: Notification<Action, Rich>,
    map: impl Fn(Action) -> SharedAction,
) -> Notification<SharedAction, Rich> {
    Notification {
        data: notification.data,
        on_click: notification.on_click.map(&map),
        on_close: notification.on_close.map(map),
        rich_body: notification.rich_body,
        permanent: notification.permanent,
        no_persist: notification.no_persist,
        dismiss_on_click: notification.dismiss_on_click,
    }
}
fn map_native<Action>(
    notification: NativeNotification<Action>,
    map: impl Fn(Action) -> SharedAction,
) -> NativeNotification<SharedAction> {
    NativeNotification {
        title: notification.title,
        body: notification.body,
        icon: notification.icon,
        image: notification.image,
        on_click: notification.on_click.map(&map),
        on_close: notification.on_close.map(map),
    }
}

impl<Rich> Provider<SharedAction, Rich> for Service<Rich> {
    type Error = Failure;
    fn submit_log(&mut self, request: LogRequest) -> Result<(), ProviderError<Self::Error>> {
        <LogProvider as Provider<SharedAction, Rich>>::submit_log(&mut self.log, request)
    }
    fn submit_native(
        &mut self,
        notification: NativeNotification<SharedAction>,
    ) -> Result<(), ProviderError<Self::Error>> {
        // The concrete log provider is explicitly native-unavailable; no queue fallback is added.
        <LogProvider as Provider<SharedAction, Rich>>::submit_native(&mut self.log, notification)
    }
    fn enqueue(
        &mut self,
        notification: Notification<SharedAction, Rich>,
    ) -> Result<(), ProviderError<Self::Error>> {
        let mut adapter = Adapter {
            queue: &mut self.queue,
            other: &mut self.log,
        };
        adapter.enqueue(notification)
    }
}
impl<Rich> Provider<NavigationEffect, Rich> for Service<Rich> {
    type Error = Failure;
    fn submit_log(&mut self, request: LogRequest) -> Result<(), ProviderError<Self::Error>> {
        <Self as Provider<SharedAction, Rich>>::submit_log(self, request)
    }
    fn submit_native(
        &mut self,
        notification: NativeNotification<NavigationEffect>,
    ) -> Result<(), ProviderError<Self::Error>> {
        <Self as Provider<SharedAction, Rich>>::submit_native(
            self,
            map_native(notification, SharedAction::Navigate),
        )
    }
    fn enqueue(
        &mut self,
        notification: Notification<NavigationEffect, Rich>,
    ) -> Result<(), ProviderError<Self::Error>> {
        <Self as Provider<SharedAction, Rich>>::enqueue(
            self,
            map_notification(notification, SharedAction::Navigate),
        )
    }
}
impl<Rich> Provider<CopySession, Rich> for Service<Rich> {
    type Error = Failure;
    fn submit_log(&mut self, request: LogRequest) -> Result<(), ProviderError<Self::Error>> {
        <Self as Provider<SharedAction, Rich>>::submit_log(self, request)
    }
    fn submit_native(
        &mut self,
        notification: NativeNotification<CopySession>,
    ) -> Result<(), ProviderError<Self::Error>> {
        <Self as Provider<SharedAction, Rich>>::submit_native(
            self,
            map_native(notification, SharedAction::CopySession),
        )
    }
    fn enqueue(
        &mut self,
        notification: Notification<CopySession, Rich>,
    ) -> Result<(), ProviderError<Self::Error>> {
        <Self as Provider<SharedAction, Rich>>::enqueue(
            self,
            map_notification(notification, SharedAction::CopySession),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notification_log::LogStore;
    use embercord_features::{
        notification_log_codec, notification_rules, voice_session_toolkit as voice,
    };
    use std::{
        cell::{Cell, RefCell},
        collections::BTreeMap,
        io,
    };

    #[derive(Default)]
    struct MemoryStore(Option<Vec<u8>>);
    impl LogStore for MemoryStore {
        fn update<T>(
            &mut self,
            update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
        ) -> io::Result<T> {
            let (after, result) = update(self.0.as_deref())?;
            self.0 = Some(after);
            Ok(result)
        }
    }

    #[test]
    fn actual_consumers_share_one_fifo_and_serial_log_while_retaining_both_callback_types() {
        let mut service = Service::default();
        let settings = notifications::Settings::default();
        let facts = notifications::Facts {
            focused: true,
            native_available: false,
            permission: notifications::Permission::Denied,
        };
        let rules = NotificationEffect {
            generation: None,
            notification: notification_rules::Notification {
                title: "Rule match".into(),
                body: "rule body".encode_utf16().collect(),
                icon: None,
                jump: Some(notification_rules::JumpTarget {
                    guild_id: None,
                    channel_id: "fixture-channel".into(),
                    message_id: "fixture-message".into(),
                }),
            },
        };
        let session = voice::VoiceSession {
            started_at: 0.0,
            ended_at: Some(60_000.0),
            channel_id: "fixture-voice".into(),
            channel_name: "Fixture voice".into(),
            guild_id: None,
            events: Vec::new(),
            participant_ids: Vec::new(),
            extra: BTreeMap::new(),
        };
        let voice = voice::HistoryWrite {
            history: vec![session.clone()],
            completed: Some(session),
        }
        .persisted_notification(&voice::Options::default())
        .unwrap();
        let rule_report = service.dispatch_rules(rules, settings, facts);
        let voice_report = service.dispatch_voice(voice, settings, facts);
        assert!(matches!(
            rule_report.delivery,
            notifications::Delivery::InAppQueued
        ));
        assert!(matches!(
            voice_report.delivery,
            notifications::Delivery::InAppQueued
        ));
        assert!(matches!(
            rule_report.log,
            notifications::LogSubmission::Accepted
        ));
        assert!(matches!(
            voice_report.log,
            notifications::LogSubmission::Accepted
        ));

        let mut store = MemoryStore::default();
        let mut issued = 0;
        let mut identity = || {
            issued += 1;
            Ok(notifications::LogIdentity {
                timestamp_ms: issued,
                id: format!("fixture-{issued}"),
            })
        };
        let first = service.take_log_job().unwrap();
        assert!(service.take_log_job().is_none());
        assert_eq!(
            service.complete_log(first.execute_with(&mut store, &mut identity)),
            Some(Ok(LogCompletion::NotifyObservers))
        );
        let second = service.take_log_job().unwrap();
        assert_eq!(
            service.complete_log(second.execute_with(&mut store, &mut identity)),
            Some(Ok(LogCompletion::NotifyObservers))
        );
        let entries = notification_log_codec::decode(store.0.as_deref().unwrap()).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.data.title.as_str())
                .collect::<Vec<_>>(),
            ["Voice session complete", "Rule match"]
        );
        let persisted = String::from_utf8(store.0.unwrap()).unwrap();
        assert!(!persisted.contains("fixture-message"));
        assert!(!persisted.contains("participantIds"));

        let first = service
            .queue_mut()
            .display_next(settings, true, 0.0)
            .unwrap();
        assert_eq!(
            service.queue().view(&first.id).unwrap().data.title,
            "Rule match"
        );
        assert_eq!(
            service.queue_mut().click(
                &first.id,
                |action| {
                    let SharedAction::Navigate(action) = action else {
                        panic!("first consumer action")
                    };
                    assert_eq!(
                        action.path(),
                        "/channels/@me/fixture-channel/fixture-message"
                    );
                    Ok::<_, ()>(())
                },
                |_| Ok(())
            ),
            Ok(true)
        );
        let second = service
            .queue_mut()
            .display_next(settings, true, 1.0)
            .unwrap();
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
                        panic!("second consumer action")
                    };
                    action.copy_with(
                        60_000.0,
                        &voice::Options::default(),
                        |_| "local fixture time".into(),
                        |text| {
                            *copied.borrow_mut() = text.into();
                            Ok::<_, ()>(())
                        },
                        |_| toasted.set(true),
                    )
                },
                |_| Ok(())
            ),
            Ok(true)
        );
        assert!(copied.borrow().contains("Fixture voice"));
        assert!(toasted.get());
        assert!(
            service
                .queue_mut()
                .display_next(settings, true, 2.0)
                .is_none()
        );
    }
}
