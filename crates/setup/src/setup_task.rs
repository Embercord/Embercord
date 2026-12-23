//! Presentation boundary and transient worker owner for standalone Setup only.
//! GUI events carry owned text and decisions; UI handles remain on the UI thread.
use crate::online_ui::{self, ResultType, TaskKind, Work};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::JoinHandle,
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum PluginRollback {
    Cancel,
    KeepCurrent,
    UseArchived,
}

pub trait Interaction {
    fn staged_release(
        &mut self,
        _release: embercord_core::release_store::ReleaseRef,
        _generation: u64,
    ) {
    }
    fn phase(&mut self, _text: &str) {}
    /// Check only before a new operation, never during transaction cleanup or rollback.
    fn check_cancelled(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn prepare(&mut self, kind: TaskKind, work: Work) -> ResultType;
    fn retry_bootstrap(&mut self, text: &str) -> bool;
    fn confirm_plugin_replacement(&mut self, _text: &str) -> bool {
        false
    }
    fn confirm_plugin_rollback(&mut self, _text: &str) -> PluginRollback {
        PluginRollback::Cancel
    }
    fn message(&mut self, title: &str, text: &str, error: bool);
    fn pick_plugin(&mut self) -> Result<Option<std::path::PathBuf>, String> {
        Err("Choose the native plugin package before starting its import.".into())
    }
}

pub struct Native;

impl Interaction for Native {
    fn prepare(&mut self, kind: TaskKind, work: Work) -> ResultType {
        online_ui::prepare(kind, work)
    }

    fn retry_bootstrap(&mut self, text: &str) -> bool {
        online_ui::retry_bootstrap(text)
    }

    fn confirm_plugin_replacement(&mut self, text: &str) -> bool {
        crate::ui::confirm_plugin_replacement(text)
    }

    fn confirm_plugin_rollback(&mut self, text: &str) -> PluginRollback {
        crate::ui::confirm_plugin_rollback(text)
    }

    fn message(&mut self, title: &str, text: &str, error: bool) {
        crate::ui::message(title, text, error);
    }

    fn pick_plugin(&mut self) -> Result<Option<std::path::PathBuf>, String> {
        crate::ui::pick_plugin()
    }
}

pub struct Message {
    pub title: String,
    pub text: String,
    pub error: bool,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum DecisionKind {
    BootstrapRetry,
    PluginReplacement,
    PluginRollback,
}

pub struct DecisionPrompt {
    pub id: u64,
    pub kind: DecisionKind,
    pub text: String,
}

#[derive(Clone, Copy)]
pub(crate) enum DecisionAnswer {
    BootstrapRetry(bool),
    PluginReplacement(bool),
    PluginRollback(PluginRollback),
}

impl DecisionAnswer {
    fn kind(self) -> DecisionKind {
        match self {
            Self::BootstrapRetry(_) => DecisionKind::BootstrapRetry,
            Self::PluginReplacement(_) => DecisionKind::PluginReplacement,
            Self::PluginRollback(_) => DecisionKind::PluginRollback,
        }
    }
}

enum DecisionReply {
    Answer { id: u64, answer: DecisionAnswer },
    Cancelled,
}

pub enum Event {
    StagedRelease(embercord_core::release_store::ReleaseRef, u64),
    Phase(String),
    Decision(DecisionPrompt),
    Message(Message),
    Finished(Result<(), String>),
}

pub type Action = Box<dyn FnOnce(&mut dyn Interaction) -> Result<(), String> + Send>;
type Wake = Arc<dyn Fn() + Send + Sync>;

struct Gui {
    cancelled: Arc<AtomicBool>,
    events: Sender<Event>,
    decisions: Receiver<DecisionReply>,
    next_decision: u64,
    wake: Wake,
}

impl Gui {
    fn send(&self, event: Event) -> bool {
        if self.events.send(event).is_err() {
            return false;
        }
        (self.wake)();
        true
    }

    fn decide(&mut self, kind: DecisionKind, text: &str) -> Option<DecisionAnswer> {
        if self.cancelled.load(Ordering::Relaxed) {
            return None;
        }
        let id = self.next_decision.checked_add(1)?;
        self.next_decision = id;
        if !self.send(Event::Decision(DecisionPrompt {
            id,
            kind,
            text: text.into(),
        })) {
            return None;
        }
        // Check the prompt and answer kind together. Cancellation also releases a
        // waiter whose request has been queued but has not reached the window yet.
        while let Ok(DecisionReply::Answer { id: reply, answer }) = self.decisions.recv() {
            if reply == id && answer.kind() == kind {
                return (!self.cancelled.load(Ordering::Relaxed)).then_some(answer);
            }
        }
        None
    }
}

impl Interaction for Gui {
    fn staged_release(
        &mut self,
        release: embercord_core::release_store::ReleaseRef,
        generation: u64,
    ) {
        self.send(Event::StagedRelease(release, generation));
    }
    fn phase(&mut self, text: &str) {
        self.send(Event::Phase(text.into()));
    }

    fn prepare(&mut self, kind: TaskKind, work: Work) -> ResultType {
        // A completed transaction may be followed by another preparation. Cancellation
        // must not start that next operation merely because the same worker is reused.
        self.check_cancelled()?;
        self.phase(kind.text().2);
        self.check_cancelled()?;
        // Already on the one action worker. Never create a nested worker or native dialog.
        work(self.cancelled.clone())
    }

    fn check_cancelled(&mut self) -> Result<(), String> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err("Setup was cancelled before this operation started.".into())
        } else {
            Ok(())
        }
    }

    fn retry_bootstrap(&mut self, text: &str) -> bool {
        matches!(
            self.decide(DecisionKind::BootstrapRetry, text),
            Some(DecisionAnswer::BootstrapRetry(true))
        )
    }

    fn confirm_plugin_replacement(&mut self, text: &str) -> bool {
        matches!(
            self.decide(DecisionKind::PluginReplacement, text),
            Some(DecisionAnswer::PluginReplacement(true))
        )
    }

    fn confirm_plugin_rollback(&mut self, text: &str) -> PluginRollback {
        match self.decide(DecisionKind::PluginRollback, text) {
            Some(DecisionAnswer::PluginRollback(choice)) => choice,
            _ => PluginRollback::Cancel,
        }
    }

    fn message(&mut self, title: &str, text: &str, error: bool) {
        self.send(Event::Message(Message {
            title: title.into(),
            text: text.into(),
            error,
        }));
    }
}

const WORKER_FAILURE: &str =
    "Setup task failed. Keep the installation state and use its matching installer for recovery.";

/// A window owns one task, and cannot detach it on cancellation or destruction.
pub struct Owner {
    worker: Option<JoinHandle<()>>,
    cancelled: Arc<AtomicBool>,
    events: Receiver<Event>,
    decisions: Sender<DecisionReply>,
}

impl Owner {
    pub fn start(action: Action, wake: impl Fn() + Send + Sync + 'static) -> Result<Self, String> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let (events_tx, events) = mpsc::channel();
        let (decisions, decisions_rx) = mpsc::channel();
        let mut gui = Gui {
            cancelled: cancelled.clone(),
            events: events_tx,
            decisions: decisions_rx,
            next_decision: 0,
            wake: Arc::new(wake),
        };
        let worker = std::thread::Builder::new()
            .name("Embercord Setup action".into())
            .spawn(move || {
                // This fresh thread is not initialized as MTA. Shortcut helpers create and
                // release all their Shell COM interfaces in their own STA on this thread.
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(&mut gui)))
                        .unwrap_or_else(|_| Err(WORKER_FAILURE.into()));
                gui.send(Event::Finished(result));
            })
            .map_err(|error| format!("Could not start the Setup task: {error}."))?;
        Ok(Self {
            worker: Some(worker),
            cancelled,
            events,
            decisions,
        })
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
        let _ = self.decisions.send(DecisionReply::Cancelled);
    }

    pub(crate) fn answer(&self, id: u64, answer: DecisionAnswer) {
        if !self.cancelled.load(Ordering::Relaxed) {
            let _ = self.decisions.send(DecisionReply::Answer { id, answer });
        }
    }

    pub fn is_running(&self) -> bool {
        self.worker.is_some()
    }

    pub fn drain(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        while let Ok(mut event) = self.events.try_recv() {
            if matches!(event, Event::Finished(_)) {
                // Finished is queued after all backend work. Join before exposing its result.
                if self.join().is_err() {
                    event = Event::Finished(Err(WORKER_FAILURE.into()));
                }
            }
            events.push(event);
        }
        events
    }

    pub fn shutdown(&mut self) -> Vec<Event> {
        self.cancel();
        let failed = self.join().is_err();
        let mut events = self.drain();
        if failed {
            // The final event can already be queued when its wake callback panics.
            // Preserve a single terminal result, just as drain() does when it joins.
            if let Some(result) = events.iter_mut().find_map(|event| match event {
                Event::Finished(result) => Some(result),
                _ => None,
            }) {
                *result = Err(WORKER_FAILURE.into());
            } else {
                events.push(Event::Finished(Err(WORKER_FAILURE.into())));
            }
        }
        events
    }

    fn join(&mut self) -> std::thread::Result<()> {
        self.worker.take().map_or(Ok(()), JoinHandle::join)
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.cancel();
        let _ = self.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn plugin_replacement_answers_cannot_authorize_another_prompt() {
        let (wake_tx, wake_rx) = mpsc::channel();
        let mut owner = Owner::start(
            Box::new(|interaction| {
                assert!(!interaction.confirm_plugin_replacement("first plugin"));
                assert!(!interaction.retry_bootstrap("separate recovery"));
                assert!(interaction.confirm_plugin_replacement("second plugin"));
                Ok(())
            }),
            move || {
                let _ = wake_tx.send(());
            },
        )
        .unwrap();
        let next_prompt = |owner: &mut Owner| {
            wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let mut events = owner.drain().into_iter();
            let Some(Event::Decision(prompt)) = events.next() else {
                panic!("expected a pending decision");
            };
            assert!(events.next().is_none());
            prompt
        };

        let first = next_prompt(&mut owner);
        assert_eq!(first.kind, DecisionKind::PluginReplacement);
        assert_eq!(first.text, "first plugin");
        owner.answer(first.id, DecisionAnswer::PluginReplacement(false));

        let recovery = next_prompt(&mut owner);
        assert_eq!(recovery.kind, DecisionKind::BootstrapRetry);
        assert_ne!(first.id, recovery.id);
        owner.answer(first.id, DecisionAnswer::PluginReplacement(true));
        owner.answer(recovery.id, DecisionAnswer::BootstrapRetry(false));

        let second = next_prompt(&mut owner);
        assert_eq!(second.kind, DecisionKind::PluginReplacement);
        assert_ne!(first.id, second.id);
        owner.answer(second.id, DecisionAnswer::PluginReplacement(true));

        wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            owner.drain().as_slice(),
            [Event::Finished(Ok(()))]
        ));
        assert!(!owner.is_running());
    }

    #[test]
    fn plugin_rollback_rejects_stale_cross_kind_and_cancelled_answers() {
        let (wake_tx, wake_rx) = mpsc::channel();
        let mut owner = Owner::start(
            Box::new(|interaction| {
                assert_eq!(
                    interaction.confirm_plugin_rollback("first rollback"),
                    PluginRollback::KeepCurrent
                );
                assert!(!interaction.retry_bootstrap("separate recovery"));
                assert_eq!(
                    interaction.confirm_plugin_rollback("second rollback"),
                    PluginRollback::UseArchived
                );
                assert_eq!(
                    interaction.confirm_plugin_rollback("cancelled rollback"),
                    PluginRollback::Cancel
                );
                Ok(())
            }),
            move || {
                let _ = wake_tx.send(());
            },
        )
        .unwrap();
        let next_prompt = |owner: &mut Owner| {
            wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let mut events = owner.drain().into_iter();
            let Some(Event::Decision(prompt)) = events.next() else {
                panic!("expected a pending decision");
            };
            assert!(events.next().is_none());
            prompt
        };

        let first = next_prompt(&mut owner);
        assert_eq!(first.kind, DecisionKind::PluginRollback);
        owner.answer(first.id, DecisionAnswer::PluginReplacement(true));
        owner.answer(
            first.id,
            DecisionAnswer::PluginRollback(PluginRollback::KeepCurrent),
        );

        let recovery = next_prompt(&mut owner);
        assert_eq!(recovery.kind, DecisionKind::BootstrapRetry);
        owner.answer(
            recovery.id,
            DecisionAnswer::PluginRollback(PluginRollback::UseArchived),
        );
        owner.answer(recovery.id, DecisionAnswer::BootstrapRetry(false));

        let second = next_prompt(&mut owner);
        assert_eq!(second.kind, DecisionKind::PluginRollback);
        assert_ne!(first.id, second.id);
        owner.answer(
            first.id,
            DecisionAnswer::PluginRollback(PluginRollback::KeepCurrent),
        );
        owner.answer(
            second.id,
            DecisionAnswer::PluginRollback(PluginRollback::UseArchived),
        );

        let cancelled = next_prompt(&mut owner);
        assert_eq!(cancelled.kind, DecisionKind::PluginRollback);
        owner.cancel();
        owner.answer(
            cancelled.id,
            DecisionAnswer::PluginRollback(PluginRollback::UseArchived),
        );

        wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            owner.drain().as_slice(),
            [Event::Finished(Ok(()))]
        ));
    }

    #[test]
    fn cancel_and_drop_join_no_io_workers_without_losing_results() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (wake_tx, wake_rx) = mpsc::channel();
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = finished.clone();
        let mut owner = Owner::start(
            Box::new(move |interaction| {
                interaction.prepare(
                    TaskKind::OnlineInstall,
                    Box::new(move |cancelled| {
                        started_tx.send(()).unwrap();
                        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        assert!(cancelled.load(Ordering::Relaxed));
                        worker_finished.store(true, Ordering::Release);
                        Err("pending fixture state preserved".into())
                    }),
                )?;
                Ok(())
            }),
            move || {
                let _ = wake_tx.send(());
            },
        )
        .unwrap();
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        owner.cancel();
        release_tx.send(()).unwrap();
        let result = loop {
            wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            if let Some(result) = owner.drain().into_iter().find_map(|event| match event {
                Event::Finished(result) => Some(result),
                _ => None,
            }) {
                break result;
            }
        };
        assert_eq!(result.unwrap_err(), "pending fixture state preserved");
        assert!(!owner.is_running());
        assert!(finished.load(Ordering::Acquire));

        let (wake_tx, wake_rx) = mpsc::channel();
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = finished.clone();
        let owner = Owner::start(
            Box::new(move |interaction| {
                assert!(!interaction.retry_bootstrap("pending fixture decision"));
                worker_finished.store(true, Ordering::Release);
                Ok(())
            }),
            move || {
                let _ = wake_tx.send(());
            },
        )
        .unwrap();
        wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(owner);
        assert!(finished.load(Ordering::Acquire));
    }

    #[test]
    fn cancellation_between_operations_does_not_start_the_next_work() {
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let next_started = Arc::new(AtomicBool::new(false));
        let worker_next_started = next_started.clone();
        let mut owner = Owner::start(
            Box::new(move |interaction| {
                ready_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                interaction.prepare(
                    TaskKind::OnlineInstall,
                    Box::new(move |_| {
                        worker_next_started.store(true, Ordering::Relaxed);
                        Err("This operation must not start after cancellation.".into())
                    }),
                )?;
                Ok(())
            }),
            || {},
        )
        .unwrap();
        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        owner.cancel();
        release_tx.send(()).unwrap();
        let events = owner.shutdown();
        assert!(!next_started.load(Ordering::Relaxed));
        assert!(!owner.is_running());
        assert_eq!(events.len(), 1);
        assert!(matches!(
            &events[0],
            Event::Finished(Err(error)) if error == "Setup was cancelled before this operation started."
        ));
    }

    #[test]
    fn shutdown_reports_one_failure_when_the_final_wake_panics() {
        let mut owner = Owner::start(Box::new(|_| Ok(())), || panic!("wake fixture")).unwrap();
        let events = owner.shutdown();
        assert!(!owner.is_running());
        assert_eq!(events.len(), 1);
        assert!(matches!(
            &events[0],
            Event::Finished(Err(error)) if error == WORKER_FAILURE
        ));
    }
}
