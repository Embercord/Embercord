//! Owned NotificationRules receipt lifecycle. Gateway projection and shared scheduling call this
//! state directly; it installs no hook, timer, worker, native notification or startup registration.
//! Domain behavior stays in embercord-features. Source defines no cooldown expiry, digest dedupe
//! or queue cap; these process-local collections deliberately do not invent those policies.
//!
//! Native providers remain unavailable. A generated notification is an owned delivery request,
//! never evidence that a notification was displayed or persisted. Generation gates apply to new
//! receipts/ticks, while already-issued notification callbacks retain their captured navigation
//! identity across stop, matching the source. Stop clears state without flushing a final batch.

use crate::shared_ui_timer::{self, Consumer, DeadlineToken, OwnerToken, Scheduler, TimerBackend};
use embercord_features::notification_rules::{
    self as rules, DigestClock, DigestItem, EvaluationError, JumpTarget, MessageCreate,
    Notification, Options, Receipt,
};
use embercord_features::notifications;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Generation(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    GenerationExhausted,
    Evaluation(EvaluationError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationEffect {
    /// Preview panels are callable while disabled and therefore have no running generation.
    pub generation: Option<Generation>,
    pub notification: Notification,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NavigationEffect {
    pub generation: Option<Generation>,
    pub target: JumpTarget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavigationError {
    Unavailable,
    Failed,
}

/// Future validated client navigation adapter. Source order is transitionTo followed by focus;
/// a failed transition does not invoke focus. Never substitute account-mutating requests here.
pub trait NavigationProvider {
    fn transition_to(&mut self, path: &str) -> Result<(), NavigationError>;
    fn focus_client(&mut self) -> Result<(), NavigationError>;
}

pub struct UnavailableNavigation;
impl NavigationProvider for UnavailableNavigation {
    fn transition_to(&mut self, _: &str) -> Result<(), NavigationError> {
        Err(NavigationError::Unavailable)
    }
    fn focus_client(&mut self) -> Result<(), NavigationError> {
        Err(NavigationError::Unavailable)
    }
}

impl NotificationEffect {
    /// Does not consult current enabled state, store existence or permissions. The source callback
    /// captures the displayed channel/message and remains usable after the plugin stops.
    pub fn navigation(&self) -> Option<NavigationEffect> {
        self.notification
            .jump
            .clone()
            .map(|target| NavigationEffect {
                generation: self.generation,
                target,
            })
    }

    /// Consume an already-recorded delivery attempt through the shared log/routing policy. No
    /// coordinator borrow or settings lock is held during provider callbacks. Provider unavailable
    /// remains an explicit failed submission; neither history nor a removed digest is restored.
    pub fn dispatch<P: notifications::Provider<NavigationEffect>>(
        self,
        settings: notifications::Settings,
        facts: notifications::Facts,
        provider: &mut P,
    ) -> notifications::DispatchReport<NavigationEffect, (), P::Error> {
        let Self {
            generation,
            notification:
                Notification {
                    title,
                    body,
                    icon,
                    jump,
                },
        } = self;
        let mut notification = notifications::Notification::<NavigationEffect>::plain(title, body);
        notification.data.icon = icon;
        notification.on_click = jump.map(|target| NavigationEffect { generation, target });
        notifications::dispatch(notification, settings, facts, provider)
    }
}

/// A pending permission decision owns this consumer's immutable payload/callback. It is neither
/// cloned nor tied to a live coordinator borrow; stop does not revoke a source-issued attempt.
pub type PendingPermission = notifications::PendingPermission<NavigationEffect>;

/// Finish the same owned delivery attempt after permission resolves. The shared policy consumes
/// the request once, does not submit a second log, and propagates rejection/constructor failure
/// without retry or queued fallback. No fresh settings, generation or native Store lookup occurs.
pub fn permission_resolved<P: notifications::Provider<NavigationEffect>>(
    pending: PendingPermission,
    result: Result<bool, notifications::ProviderError<P::Error>>,
    provider: &mut P,
) -> notifications::Delivery<NavigationEffect, (), P::Error> {
    notifications::resume_permission(pending, result, provider)
}

impl NavigationEffect {
    pub fn path(&self) -> String {
        self.target.path()
    }

    /// Both operations are explicit provider effects; this method owns no native UI handles.
    pub fn dispatch(&self, provider: &mut impl NavigationProvider) -> Result<(), NavigationError> {
        provider.transition_to(&self.target.path())?;
        provider.focus_client()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    Inactive,
    StaleGeneration,
    Ignored,
    QueuedDigest { pending: usize },
    Notification(NotificationEffect),
}

struct Running {
    generation: Generation,
    clock: DigestClock,
    cooldowns: BTreeMap<String, f64>,
    digest: Vec<DigestItem>,
}

#[derive(Default)]
pub struct Coordinator {
    last_generation: u64,
    running: Option<Running>,
}

const DIGEST_CADENCE: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum ScheduleError {
    Runtime(Error),
    Scheduler(shared_ui_timer::Error),
}

struct ScheduledDigest {
    generation: Generation,
    owner: OwnerToken,
    deadline: Option<DeadlineToken>,
    next_at: Option<Instant>,
}

/// One NotificationRules cadence slot inside the shared UI scheduler. This is not a timer or
/// worker: the verified owner supplies lifecycle changes, due tokens and current settings/time.
#[derive(Default)]
pub struct DigestSchedule {
    running: Option<ScheduledDigest>,
}

/// Return an already-consumed digest even if rearming the shared timer fails. A scheduler error
/// must not discard the notification, restore its batch or replay its delivery attempt later.
pub struct ScheduledOutcome {
    pub outcome: Outcome,
    pub rearm: Result<(), shared_ui_timer::Error>,
}

impl DigestSchedule {
    /// Use at the actual lifecycle transition so the cadence begins with plugin start. Repeated
    /// committed settings publications keep both the source digest anchor and wake phase intact.
    pub fn set_enabled<B: TimerBackend>(
        &mut self,
        coordinator: &mut Coordinator,
        scheduler: &mut Scheduler<B>,
        enabled: bool,
        wall_now_ms: f64,
        now: Instant,
    ) -> Result<Option<Generation>, ScheduleError> {
        let generation = coordinator
            .set_enabled(enabled, wall_now_ms)
            .map_err(ScheduleError::Runtime)?;
        self.refresh(coordinator, scheduler, now)
            .map_err(ScheduleError::Scheduler)?;
        Ok(generation)
    }

    pub fn stop<B: TimerBackend>(
        &mut self,
        coordinator: &mut Coordinator,
        scheduler: &mut Scheduler<B>,
        generation: Generation,
        now: Instant,
    ) -> Result<bool, shared_ui_timer::Error> {
        if !coordinator.stop(generation) {
            return Ok(false);
        }
        self.refresh(coordinator, scheduler, now)?;
        Ok(true)
    }

    /// Refresh only lifecycle ownership or a failed timer arm, never the digestMode setting or
    /// pending count. Source installs its fixed 30-second cadence even when digest mode is off.
    pub fn refresh<B: TimerBackend>(
        &mut self,
        coordinator: &Coordinator,
        scheduler: &mut Scheduler<B>,
        now: Instant,
    ) -> Result<(), shared_ui_timer::Error> {
        let Some(generation) = coordinator.generation() else {
            if let Some(running) = &self.running {
                scheduler.stop(running.owner, now)?;
            }
            self.running = None;
            return Ok(());
        };
        if self
            .running
            .as_ref()
            .is_none_or(|running| running.generation != generation)
        {
            let next_at = now
                .checked_add(DIGEST_CADENCE)
                .ok_or(shared_ui_timer::Error::DeadlineOverflow)?;
            let owner = scheduler.begin(Consumer::NotificationRules, now)?;
            self.running = Some(ScheduledDigest {
                generation,
                owner,
                deadline: None,
                next_at: Some(next_at),
            });
        }
        let running = self
            .running
            .as_mut()
            .expect("running generation was established");
        if running.deadline.is_none() {
            let next_at = running
                .next_at
                .ok_or(shared_ui_timer::Error::DeadlineOverflow)?;
            running.deadline = Some(scheduler.schedule_at(running.owner, next_at, now)?);
        }
        Ok(())
    }

    /// Route tokens from the shared scheduler's one drain. Unrelated/stale/replayed tokens do
    /// nothing. Each due cadence invokes the source domain once with fresh Options and wall time.
    /// A delayed wake skips missed cadence positions instead of bursting catch-up notifications.
    pub fn drain_due<B: TimerBackend>(
        &mut self,
        coordinator: &mut Coordinator,
        scheduler: &mut Scheduler<B>,
        token: DeadlineToken,
        options: &Options,
        wall_now_ms: f64,
        now: Instant,
    ) -> Option<ScheduledOutcome> {
        let running = self.running.as_mut()?;
        if running.deadline != Some(token) || coordinator.generation() != Some(running.generation) {
            return None;
        }
        running.deadline = None;
        let previous = running.next_at?;
        let elapsed = now.saturating_duration_since(previous).as_nanos();
        let cadence = DIGEST_CADENCE.as_nanos();
        let delay = Duration::from_nanos((cadence - elapsed % cadence) as u64);
        running.next_at = now.checked_add(delay);
        let outcome = coordinator.tick(running.generation, options, wall_now_ms);
        let rearm = running
            .next_at
            .ok_or(shared_ui_timer::Error::DeadlineOverflow)
            .and_then(|next_at| scheduler.schedule_at(running.owner, next_at, now))
            .map(|deadline| {
                running.deadline = Some(deadline);
            });
        Some(ScheduledOutcome { outcome, rearm })
    }
}

impl Coordinator {
    /// Only an actual false->true transition starts the digest anchor. Repeated publication of
    /// enabled settings does not restart its clock or clear transient state.
    pub fn set_enabled(&mut self, enabled: bool, now_ms: f64) -> Result<Option<Generation>, Error> {
        if !enabled {
            self.running = None;
            return Ok(None);
        }
        if let Some(running) = &self.running {
            return Ok(Some(running.generation));
        }
        let next = self
            .last_generation
            .checked_add(1)
            .ok_or(Error::GenerationExhausted)?;
        self.last_generation = next;
        let generation = Generation(next);
        self.running = Some(Running {
            generation,
            clock: DigestClock::start(now_ms),
            cooldowns: BTreeMap::new(),
            digest: Vec::new(),
        });
        Ok(Some(generation))
    }

    pub fn generation(&self) -> Option<Generation> {
        self.running.as_ref().map(|running| running.generation)
    }

    /// A delayed lifecycle callback from a previous generation cannot stop a newly enabled owner.
    pub fn stop(&mut self, generation: Generation) -> bool {
        if self.generation() != Some(generation) {
            return false;
        }
        self.running = None;
        true
    }

    /// The gateway consumer supplies current saved settings on every event. No settings snapshot
    /// is retained here; changing options neither clears old digest entries nor changes their
    /// captured names/locations/targets. Edits and history must not be routed into this entry.
    pub fn on_message_create(
        &mut self,
        generation: Generation,
        options: &Options,
        event: MessageCreate<'_>,
        now_ms: f64,
        local_minutes: u16,
    ) -> Result<Outcome, Error> {
        let Some(running) = &mut self.running else {
            return Ok(Outcome::Inactive);
        };
        if running.generation != generation {
            return Ok(Outcome::StaleGeneration);
        }
        let receipt = rules::on_message_create(
            options,
            event,
            now_ms,
            local_minutes,
            &mut running.cooldowns,
        )
        .map_err(Error::Evaluation)?;
        Ok(match receipt {
            Receipt::Ignored => Outcome::Ignored,
            Receipt::Digest(item) => {
                running.digest.push(item);
                Outcome::QueuedDigest {
                    pending: running.digest.len(),
                }
            }
            Receipt::Immediate(notification) => Outcome::Notification(NotificationEffect {
                generation: Some(generation),
                notification,
            }),
        })
    }

    /// Called by the shared scheduler at the source's 30-second cadence, never per message or by
    /// a plugin-owned poller. Disabled digest mode retains its queue. Empty ticks keep the anchor.
    /// A nonempty due batch is removed and its clock reset before returning any delivery effect.
    pub fn tick(&mut self, generation: Generation, options: &Options, now_ms: f64) -> Outcome {
        let Some(running) = &mut self.running else {
            return Outcome::Inactive;
        };
        if running.generation != generation {
            return Outcome::StaleGeneration;
        }
        if !running
            .clock
            .should_flush(options, now_ms, running.digest.len())
        {
            return Outcome::Ignored;
        }
        let batch = std::mem::take(&mut running.digest);
        running.clock.nonempty_flush(now_ms);
        // should_flush rejects empty batches; formatting has no current-settings revalidation.
        let notification = rules::digest_notification(&batch).expect("nonempty due digest batch");
        Outcome::Notification(NotificationEffect {
            generation: Some(generation),
            notification,
        })
    }

    /// Source panel helpers have no enabled guard; the fixed preview deliberately has no jump.
    pub fn preview() -> NotificationEffect {
        NotificationEffect {
            generation: None,
            notification: rules::preview_notification(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rules::{Author, Channel, Content};

    fn event(message_id: &str) -> MessageCreate<'_> {
        MessageCreate {
            optimistic: false,
            author: Some(Author {
                id: "author",
                username: "Sender",
                global_name: None,
                bot: false,
                avatar_url: None,
            }),
            current_user_id: Some("self"),
            channel: Some(Channel {
                id: "channel",
                guild_id: None,
                name: None,
                guild_name: None,
            }),
            channel_id: "channel",
            message_id,
            content: Content::Text("hello"),
            attachments: 0,
            embeds: 0,
            stickers: 0,
        }
    }

    fn options() -> Options {
        Options {
            watched_user_ids: "author".into(),
            digest_interval_minutes: 1.0,
            ..Options::default()
        }
    }

    #[test]
    fn lifecycle_rejects_stale_ingress_clears_state_and_keeps_captured_navigation() {
        let mut runtime = Coordinator::default();
        let generation = runtime.set_enabled(true, 20_000.0).unwrap().unwrap();
        let mut options = options();
        let Outcome::Notification(effect) = runtime
            .on_message_create(generation, &options, event("first"), 20_000.0, 600)
            .unwrap()
        else {
            panic!("expected immediate attempt");
        };
        options.digest_mode = true;
        assert_eq!(
            runtime.on_message_create(generation, &options, event("discard"), 20_001.0, 600),
            Ok(Outcome::QueuedDigest { pending: 1 })
        );
        assert!(runtime.stop(generation));
        assert_eq!(
            runtime.on_message_create(generation, &options, event("inactive"), 20_001.0, 600),
            Ok(Outcome::Inactive)
        );
        assert_eq!(
            runtime.tick(generation, &options, 100_000.0),
            Outcome::Inactive
        );
        let next = runtime.set_enabled(true, 20_002.0).unwrap().unwrap();
        assert_ne!(generation, next);
        assert!(!runtime.stop(generation));
        assert_eq!(
            runtime.on_message_create(generation, &options, event("stale"), 20_003.0, 600),
            Ok(Outcome::StaleGeneration)
        );
        assert_eq!(
            runtime.tick(generation, &options, 100_000.0),
            Outcome::StaleGeneration
        );
        assert_eq!(runtime.tick(next, &options, 100_000.0), Outcome::Ignored);
        options.digest_mode = false;
        assert!(matches!(
            runtime.on_message_create(next, &options, event("new"), 20_003.0, 600),
            Ok(Outcome::Notification(_))
        ));
        let navigation = effect.navigation().unwrap();
        assert_eq!(navigation.path(), "/channels/@me/channel/first");
        assert_eq!(
            navigation.dispatch(&mut UnavailableNavigation),
            Err(NavigationError::Unavailable)
        );
        struct RecordingNavigation(Vec<String>);
        impl NavigationProvider for RecordingNavigation {
            fn transition_to(&mut self, path: &str) -> Result<(), NavigationError> {
                self.0.push(path.into());
                Ok(())
            }
            fn focus_client(&mut self) -> Result<(), NavigationError> {
                self.0.push("focus".into());
                Ok(())
            }
        }
        let mut provider = RecordingNavigation(Vec::new());
        navigation.dispatch(&mut provider).unwrap();
        assert_eq!(provider.0, ["/channels/@me/channel/first", "focus"]);
        assert!(Coordinator::preview().navigation().is_none());
    }

    #[test]
    fn latest_options_filter_new_receipts_without_revalidating_queued_digest() {
        let mut runtime = Coordinator::default();
        let generation = runtime.set_enabled(true, 0.0).unwrap().unwrap();
        let mut options = Options {
            digest_mode: true,
            ..options()
        };
        runtime
            .on_message_create(generation, &options, event("first"), 59_000.0, 600)
            .unwrap();
        assert_eq!(
            runtime.set_enabled(true, 59_999.0).unwrap(),
            Some(generation)
        );
        options.excluded_user_ids = "author".into();
        assert_eq!(
            runtime.on_message_create(generation, &options, event("excluded"), 60_000.0, 600),
            Ok(Outcome::Ignored)
        );
        options.digest_mode = false;
        assert_eq!(
            runtime.tick(generation, &options, 60_000.0),
            Outcome::Ignored
        );
        options.digest_mode = true;
        let Outcome::Notification(effect) = runtime.tick(generation, &options, 60_000.0) else {
            panic!("anchor is start, old queue is not revalidated");
        };
        assert_eq!(
            effect.notification.title,
            "Notification Rules · 1 new match"
        );
        assert_eq!(effect.navigation().unwrap().target.message_id, "first");
        assert_eq!(
            runtime.tick(generation, &options, 120_000.0),
            Outcome::Ignored
        );
    }

    #[test]
    fn shared_dispatch_failure_keeps_digest_removed_and_immediate_cooldown_consumed() {
        let mut runtime = Coordinator::default();
        let generation = runtime.set_enabled(true, 0.0).unwrap().unwrap();
        let mut options = Options {
            digest_mode: true,
            ..options()
        };
        runtime
            .on_message_create(generation, &options, event("first"), 1.0, 600)
            .unwrap();
        runtime
            .on_message_create(generation, &options, event("latest"), 2.0, 600)
            .unwrap();
        let Outcome::Notification(effect) = runtime.tick(generation, &options, 60_000.0) else {
            panic!("expected consumed digest");
        };
        assert_eq!(
            effect.notification.title,
            "Notification Rules · 2 new matches"
        );
        assert_eq!(effect.navigation().unwrap().target.message_id, "latest");
        let settings = notifications::Settings::default();
        let facts = notifications::Facts {
            focused: true,
            native_available: false,
            permission: notifications::Permission::Default,
        };
        let report = effect.dispatch(settings, facts, &mut notifications::Unavailable);
        assert!(matches!(
            report.log,
            notifications::LogSubmission::Failed(notifications::ProviderError::Unavailable)
        ));
        assert!(matches!(
            report.delivery,
            notifications::Delivery::Failed(notifications::ProviderError::Unavailable)
        ));
        assert_eq!(
            runtime.tick(generation, &options, 120_000.0),
            Outcome::Ignored
        );

        options.digest_mode = false;
        let Outcome::Notification(effect) = runtime
            .on_message_create(generation, &options, event("attempt"), 120_000.0, 600)
            .unwrap()
        else {
            panic!("expected immediate attempt");
        };
        let report = effect.dispatch(settings, facts, &mut notifications::Unavailable);
        assert!(matches!(
            report.delivery,
            notifications::Delivery::Failed(notifications::ProviderError::Unavailable)
        ));
        assert_eq!(
            runtime.on_message_create(generation, &options, event("not-a-retry"), 120_001.0, 600),
            Ok(Outcome::Ignored)
        );
    }

    #[derive(Default)]
    struct TimerState {
        next: usize,
        current: usize,
        fail_set: bool,
        milliseconds: u32,
    }
    struct TimerFixture(std::rc::Rc<std::cell::RefCell<TimerState>>);
    impl TimerBackend for TimerFixture {
        fn set_timer(&mut self, milliseconds: u32) -> Result<usize, shared_ui_timer::BackendError> {
            let mut state = self.0.borrow_mut();
            if state.fail_set {
                return Err(shared_ui_timer::BackendError::SetFailed);
            }
            state.next += 1;
            state.current = state.next;
            state.milliseconds = milliseconds;
            Ok(state.current)
        }
        fn kill_timer(&mut self, _: usize) -> Result<(), shared_ui_timer::BackendError> {
            Ok(())
        }
    }
    fn scheduler_fixture() -> (
        Scheduler<TimerFixture>,
        std::rc::Rc<std::cell::RefCell<TimerState>>,
    ) {
        let state = std::rc::Rc::new(std::cell::RefCell::new(TimerState::default()));
        (
            Scheduler::new(TimerFixture(std::rc::Rc::clone(&state))),
            state,
        )
    }
    fn due(
        scheduler: &mut Scheduler<TimerFixture>,
        timer: &std::cell::RefCell<TimerState>,
        now: Instant,
    ) -> DeadlineToken {
        let id = timer.borrow().current;
        scheduler.on_timer(id, now).unwrap();
        let tokens = scheduler.drain_due();
        assert_eq!(tokens.len(), 1);
        tokens[0]
    }

    #[test]
    fn shared_digest_cadence_keeps_start_phase_and_reads_fresh_tick_options() {
        let now = Instant::now();
        let (mut scheduler, timer) = scheduler_fixture();
        let mut runtime = Coordinator::default();
        let mut schedule = DigestSchedule::default();
        let generation = schedule
            .set_enabled(&mut runtime, &mut scheduler, true, 0.0, now)
            .unwrap()
            .unwrap();
        let mut options = Options {
            digest_mode: true,
            ..options()
        };
        runtime
            .on_message_create(generation, &options, event("queued"), 1.0, 600)
            .unwrap();
        let original_timer = timer.borrow().current;
        assert_eq!(
            schedule
                .set_enabled(
                    &mut runtime,
                    &mut scheduler,
                    true,
                    29_000.0,
                    now + Duration::from_secs(29)
                )
                .unwrap(),
            Some(generation)
        );
        assert_eq!(timer.borrow().current, original_timer);
        options.digest_mode = false;
        let at_30 = now + Duration::from_secs(30);
        let token = due(&mut scheduler, &timer, at_30);
        let tick = schedule
            .drain_due(
                &mut runtime,
                &mut scheduler,
                token,
                &options,
                30_000.0,
                at_30,
            )
            .unwrap();
        assert_eq!(tick.outcome, Outcome::Ignored);
        assert!(tick.rearm.is_ok());
        options.digest_mode = true;
        options.excluded_user_ids = "author".into();
        let at_60 = now + Duration::from_secs(60);
        let token = due(&mut scheduler, &timer, at_60);
        let tick = schedule
            .drain_due(
                &mut runtime,
                &mut scheduler,
                token,
                &options,
                60_000.0,
                at_60,
            )
            .unwrap();
        let Outcome::Notification(effect) = tick.outcome else {
            panic!("queued matches are not revalidated at flush")
        };
        assert!(tick.rearm.is_ok());
        assert_eq!(effect.navigation().unwrap().target.message_id, "queued");
        let report = effect.dispatch(
            notifications::Settings::default(),
            notifications::Facts {
                focused: true,
                native_available: false,
                permission: notifications::Permission::Denied,
            },
            &mut notifications::Unavailable,
        );
        assert!(matches!(
            report.delivery,
            notifications::Delivery::Failed(notifications::ProviderError::Unavailable)
        ));
        assert!(
            schedule
                .drain_due(
                    &mut runtime,
                    &mut scheduler,
                    token,
                    &options,
                    60_000.0,
                    at_60
                )
                .is_none()
        );
        let at_90 = now + Duration::from_secs(90);
        let token = due(&mut scheduler, &timer, at_90);
        assert_eq!(
            schedule
                .drain_due(
                    &mut runtime,
                    &mut scheduler,
                    token,
                    &options,
                    120_000.0,
                    at_90
                )
                .unwrap()
                .outcome,
            Outcome::Ignored
        );
    }

    #[test]
    fn stale_due_cannot_rearm_reenabled_owner_and_late_wakes_do_not_catch_up() {
        let now = Instant::now();
        let (mut scheduler, timer) = scheduler_fixture();
        let mut runtime = Coordinator::default();
        let mut schedule = DigestSchedule::default();
        let old = schedule
            .set_enabled(&mut runtime, &mut scheduler, true, 0.0, now)
            .unwrap()
            .unwrap();
        let at_30 = now + Duration::from_secs(30);
        let stale = due(&mut scheduler, &timer, at_30);
        assert!(
            schedule
                .stop(&mut runtime, &mut scheduler, old, at_30)
                .unwrap()
        );
        let restart = now + Duration::from_secs(31);
        let current = schedule
            .set_enabled(&mut runtime, &mut scheduler, true, 31_000.0, restart)
            .unwrap()
            .unwrap();
        let options = Options {
            digest_mode: true,
            ..options()
        };
        runtime
            .on_message_create(current, &options, event("after-restart"), 32_000.0, 600)
            .unwrap();
        assert!(
            !schedule
                .stop(&mut runtime, &mut scheduler, old, restart)
                .unwrap()
        );
        assert!(
            schedule
                .drain_due(
                    &mut runtime,
                    &mut scheduler,
                    stale,
                    &options,
                    32_000.0,
                    restart
                )
                .is_none()
        );
        let late = now + Duration::from_secs(126);
        let token = due(&mut scheduler, &timer, late);
        let tick = schedule
            .drain_due(
                &mut runtime,
                &mut scheduler,
                token,
                &options,
                126_000.0,
                late,
            )
            .unwrap();
        assert!(matches!(tick.outcome, Outcome::Notification(_)));
        assert!(tick.rearm.is_ok());
        assert_eq!(timer.borrow().milliseconds, 25_000); // Next source phase is 151 seconds.
        assert!(scheduler.drain_due().is_empty());
        assert!(
            schedule
                .drain_due(
                    &mut runtime,
                    &mut scheduler,
                    token,
                    &options,
                    126_000.0,
                    late
                )
                .is_none()
        );
    }

    #[test]
    fn failed_rearm_returns_consumed_digest_and_schedule_repair_never_replays_it() {
        let now = Instant::now();
        let (mut scheduler, timer) = scheduler_fixture();
        let mut runtime = Coordinator::default();
        let mut schedule = DigestSchedule::default();
        let generation = schedule
            .set_enabled(&mut runtime, &mut scheduler, true, 0.0, now)
            .unwrap()
            .unwrap();
        let options = Options {
            digest_mode: true,
            ..options()
        };
        runtime
            .on_message_create(generation, &options, event("once"), 1.0, 600)
            .unwrap();
        let late = now + Duration::from_secs(60);
        let token = due(&mut scheduler, &timer, late);
        timer.borrow_mut().fail_set = true;
        let tick = schedule
            .drain_due(
                &mut runtime,
                &mut scheduler,
                token,
                &options,
                60_000.0,
                late,
            )
            .unwrap();
        assert!(matches!(tick.outcome, Outcome::Notification(_)));
        assert!(tick.rearm.is_err());
        timer.borrow_mut().fail_set = false;
        schedule.refresh(&runtime, &mut scheduler, late).unwrap();
        assert!(
            schedule
                .drain_due(
                    &mut runtime,
                    &mut scheduler,
                    token,
                    &options,
                    60_000.0,
                    late
                )
                .is_none()
        );
        let next = now + Duration::from_secs(90);
        let token = due(&mut scheduler, &timer, next);
        assert_eq!(
            schedule
                .drain_due(
                    &mut runtime,
                    &mut scheduler,
                    token,
                    &options,
                    120_000.0,
                    next
                )
                .unwrap()
                .outcome,
            Outcome::Ignored
        );
    }
}
