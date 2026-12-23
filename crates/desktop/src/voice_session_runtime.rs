//! Caller-owned VoiceSessionToolkit persistence. No native voice provider is published here.
//! One shared executor may take/execute/complete owned storage jobs in order; this module owns
//! no thread, scheduler, polling loop, timer, notification delivery or native UI pointer.
use crate::shared_ui_timer::{
    self as timer, Consumer, DeadlineToken, OwnerToken, Scheduler, TimerBackend,
};
use embercord_core::plugin_data::PluginData;
use embercord_features::notifications as shared_notifications;
use embercord_features::voice_session_toolkit::{
    self as model, HistoryWrite, Lookup, Notification, Options, Tracker, VoiceSession, VoiceState,
};
use std::{
    collections::VecDeque,
    io,
    time::{Duration, Instant},
};

const REMINDER_INTERVAL: Duration = Duration::from_secs(60);

pub const UNAVAILABLE_REASON: &str =
    "Native voice-state, current-user and selected-voice-channel providers are not validated.";

pub fn available() -> bool {
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryStatus {
    Unloaded,
    Loading,
    Ready,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Load,
    Write,
    HistoryNotReady,
    Disabled,
}

/// Owned source notification effects must pass through the shared notification policy/log.
/// No success effect is produced for a rejected write. Failure diagnostics contain no history.
pub enum Effect {
    HistoryLoaded,
    HistoryWritten,
    Failed(Failure),
    Notify(Notification),
}

struct ReminderSchedule {
    generation: u64,
    owner: OwnerToken,
    armed: Option<(DeadlineToken, Instant)>,
}

/// A due callback is consumed before any reminder effect is produced. Rearm failure is reported
/// separately, so a valid source reminder is not discarded if the shared timer becomes unavailable.
pub struct ReminderDue {
    pub consumed: bool,
    pub effect: Option<Effect>,
    pub scheduling: Result<(), timer::Error>,
}

pub struct ScheduledCompletion {
    pub effects: Vec<Effect>,
    pub scheduling: Result<(), timer::Error>,
}

/// A completed-session callback retains its own snapshot across clear/disable/restart. Only
/// display fields enter the separate notification log; this callback is never serialized there.
pub struct CopySession {
    session: VoiceSession,
}

impl CopySession {
    /// The provider reads current summary settings/time/locale on click, then invokes its real
    /// clipboard and toast services. Clipboard failure must not display the source success toast.
    /// Plugin enablement is deliberately not checked again for an already delivered callback.
    pub fn copy_with<E>(
        &self,
        now: f64,
        options: &Options,
        local_time: impl FnMut(f64) -> String,
        copy: impl FnOnce(&str) -> Result<(), E>,
        toast: impl FnOnce(&str),
    ) -> Result<(), E> {
        let summary = model::summarize(&self.session, now, options, local_time);
        copy(&summary)?;
        toast(model::COPY_TOAST);
        Ok(())
    }
}

pub enum DispatchedEffect<E> {
    HistoryLoaded,
    HistoryWritten,
    Failed(Failure),
    Notification(shared_notifications::DispatchReport<CopySession, (), E>),
}

/// Route both post-commit end notifications and minute reminders through the shared policy.
/// The caller supplies fresh shared settings/focus/permission facts at actual dispatch time.
/// Provider acceptance, eventual delivery and the independent notification log commit remain
/// distinct outcomes. With Unavailable the report explicitly exposes the missing services.
pub fn dispatch_notification<P: shared_notifications::Provider<CopySession>>(
    notification: Notification,
    settings: shared_notifications::Settings,
    facts: shared_notifications::Facts,
    provider: &mut P,
) -> shared_notifications::DispatchReport<CopySession, (), P::Error> {
    let mut shared = shared_notifications::Notification::plain(
        notification.title.into(),
        notification.body.encode_utf16().collect(),
    );
    shared.on_click = notification
        .copy_session
        .map(|session| CopySession { session });
    // Source sets no noPersist/permanent/icon override; use the shared notification defaults.
    shared_notifications::dispatch(shared, settings, facts, provider)
}

pub fn dispatch_effects<P: shared_notifications::Provider<CopySession>>(
    effects: Vec<Effect>,
    settings: shared_notifications::Settings,
    facts: shared_notifications::Facts,
    provider: &mut P,
) -> Vec<DispatchedEffect<P::Error>> {
    effects
        .into_iter()
        .map(|effect| match effect {
            Effect::HistoryLoaded => DispatchedEffect::HistoryLoaded,
            Effect::HistoryWritten => DispatchedEffect::HistoryWritten,
            Effect::Failed(failure) => DispatchedEffect::Failed(failure),
            Effect::Notify(notification) => DispatchedEffect::Notification(dispatch_notification(
                notification,
                settings,
                facts,
                provider,
            )),
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct JobId {
    generation: u64,
    sequence: u64,
}

enum Operation {
    Load,
    Write(HistoryWrite),
}

/// Only owned domain records cross the caller's executor boundary. Paths are resolved inside
/// execute, not inferred from settings or account identifiers. The source key/schema stay exact.
pub struct StorageJob {
    id: JobId,
    operation: Operation,
}

enum Outcome {
    Loaded(Result<Vec<VoiceSession>, ()>),
    Written(HistoryWrite, bool),
}

pub struct Completion {
    id: JobId,
    outcome: Outcome,
}

pub(crate) trait HistoryStore {
    fn read(&mut self) -> io::Result<Option<Vec<VoiceSession>>>;
    fn write(&mut self, history: &[VoiceSession]) -> io::Result<()>;
}

impl HistoryStore for PluginData {
    fn read(&mut self) -> io::Result<Option<Vec<VoiceSession>>> {
        self.get(model::HISTORY_KEY)
    }
    fn write(&mut self, history: &[VoiceSession]) -> io::Result<()> {
        self.set(model::HISTORY_KEY, history)
    }
}

impl StorageJob {
    /// Call on the existing shared storage executor, never from a borrowed native UI frame.
    pub fn execute(self) -> Completion {
        match PluginData::open() {
            Ok(mut store) => self.execute_with(&mut store),
            Err(_) => self.failed(),
        }
    }

    /// Report executor admission/start failure without dropping an accepted job silently.
    pub fn failed(self) -> Completion {
        Completion {
            id: self.id,
            outcome: match self.operation {
                Operation::Load => Outcome::Loaded(Err(())),
                Operation::Write(write) => Outcome::Written(write, false),
            },
        }
    }

    pub(crate) fn execute_with(self, store: &mut impl HistoryStore) -> Completion {
        let outcome = match self.operation {
            Operation::Load => {
                Outcome::Loaded(store.read().map(Option::unwrap_or_default).map_err(|_| ()))
            }
            Operation::Write(write) => {
                let success = store.write(&write.history).is_ok();
                Outcome::Written(write, success)
            }
        };
        Completion {
            id: self.id,
            outcome,
        }
    }
}

pub struct Coordinator {
    tracker: Tracker,
    enabled: bool,
    generation: u64,
    sequence: u64,
    history_status: HistoryStatus,
    pending: VecDeque<StorageJob>,
    in_flight: Option<JobId>,
    reminder_schedule: Option<ReminderSchedule>,
}

impl Default for Coordinator {
    fn default() -> Self {
        Self {
            tracker: Tracker::default(),
            enabled: false,
            generation: 0,
            sequence: 0,
            history_status: HistoryStatus::Unloaded,
            pending: VecDeque::new(),
            in_flight: None,
            reminder_schedule: None,
        }
    }
}

impl Coordinator {
    pub fn tracker(&self) -> &Tracker {
        &self.tracker
    }

    pub fn history_status(&self) -> HistoryStatus {
        self.history_status
    }

    /// This is coordinator lifecycle state, not evidence that native voice tracking is available.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    fn reminders_active(&self) -> bool {
        self.enabled
            && self.history_status == HistoryStatus::Ready
            && self.tracker.reminder_timer_active()
    }

    /// Actual armed monotonic deadline, not the wall-clock session threshold. The source checks
    /// fresh settings only on its minute cadence, even with no session or disabled reminders.
    pub fn next_reminder_deadline(&self) -> Option<Instant> {
        self.reminder_schedule.as_ref().and_then(|schedule| {
            (self.reminders_active() && schedule.generation == self.generation)
                .then_some(schedule.armed.as_ref().map(|(_, deadline)| *deadline))
                .flatten()
        })
    }

    /// Call after lifecycle/history completion on the shared UI drain. A history-only settings
    /// load never starts a timer. The first minute is measured from successful startup arrival;
    /// ordinary settings changes and voice joins/moves never reset the source interval.
    pub fn sync_reminder_schedule<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        now: Instant,
    ) -> Result<(), timer::Error> {
        if !self.reminders_active() {
            return self.cancel_reminder_schedule(scheduler, now);
        }
        if self.reminder_schedule.as_ref().is_some_and(|schedule| {
            schedule.generation == self.generation && schedule.armed.is_some()
        }) {
            return Ok(());
        }
        self.cancel_reminder_schedule(scheduler, now)?;
        let owner = scheduler.begin(Consumer::VoiceSessionToolkit, now)?;
        match scheduler.schedule_after(owner, now, REMINDER_INTERVAL) {
            Ok(token) => {
                self.reminder_schedule = Some(ReminderSchedule {
                    generation: self.generation,
                    owner,
                    armed: Some((token, now + REMINDER_INTERVAL)),
                });
                Ok(())
            }
            Err(error) => {
                let _ = scheduler.stop(owner, now);
                Err(error)
            }
        }
    }

    /// Invalidate owned tokens before requesting native cancellation. A queued/stale callback
    /// therefore cannot become live again even when the shared backend reports a kill failure.
    pub fn cancel_reminder_schedule<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        now: Instant,
    ) -> Result<(), timer::Error> {
        if let Some(schedule) = self.reminder_schedule.take() {
            scheduler.stop(schedule.owner, now)?;
        }
        Ok(())
    }

    /// Source stop cancels the minute interval before ending/persisting the active session.
    /// Accepted writes still complete and may notify after disable, as in the source.
    pub fn stop_with_scheduler<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        monotonic_now: Instant,
        wall_now: f64,
        options: &Options,
    ) -> Result<(), timer::Error> {
        let cancellation = self.cancel_reminder_schedule(scheduler, monotonic_now);
        self.stop(wall_now, options);
        cancellation
    }

    /// Accept only a token drained by the shared scheduler on this coordinator's owner. Supply
    /// current options and a fresh wall clock: source takes separate threshold/body readings.
    /// Missed minute slots are skipped without catch-up reminders; the original phase remains.
    pub fn reminder_due<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        token: DeadlineToken,
        monotonic_now: Instant,
        options: &Options,
        wall_now: impl FnMut() -> f64,
    ) -> ReminderDue {
        let accepted = self.reminder_schedule.as_ref().and_then(|schedule| {
            schedule.armed.filter(|(armed, deadline)| {
                *armed == token
                    && *deadline <= monotonic_now
                    && schedule.generation == self.generation
                    && self.reminders_active()
            })
        });
        let Some((_, deadline)) = accepted else {
            return ReminderDue {
                consumed: false,
                effect: None,
                scheduling: Ok(()),
            };
        };
        let schedule = self.reminder_schedule.as_mut().expect("accepted schedule");
        schedule.armed = None;
        let owner = schedule.owner;
        let elapsed = monotonic_now.duration_since(deadline);
        let residual = REMINDER_INTERVAL
            - Duration::from_nanos((elapsed.as_nanos() % REMINDER_INTERVAL.as_nanos()) as u64);
        let scheduling = monotonic_now
            .checked_add(residual)
            .ok_or(timer::Error::DeadlineOverflow)
            .and_then(|next| {
                let token = scheduler.schedule_at(owner, next, monotonic_now)?;
                self.reminder_schedule
                    .as_mut()
                    .expect("accepted schedule")
                    .armed = Some((token, next));
                Ok(())
            });
        if scheduling.is_err() {
            let _ = self.cancel_reminder_schedule(scheduler, monotonic_now);
        }
        ReminderDue {
            consumed: true,
            effect: self.minute_tick(wall_now, options),
            scheduling,
        }
    }

    /// Future validated provider start. Native safety deliberately gates events until history
    /// loads, and rejects a late startup after stop, rather than reproducing source's async race.
    pub fn start(&mut self) -> bool {
        if self.enabled {
            return false;
        }
        self.enabled = true;
        self.load();
        true
    }

    /// Settings may read/clear completed history independently of native voice availability.
    /// A failed load is explicitly retryable; it never becomes a writable empty default.
    pub fn load_for_settings(&mut self) -> bool {
        if matches!(
            self.history_status,
            HistoryStatus::Loading | HistoryStatus::Ready
        ) {
            return false;
        }
        self.load();
        true
    }

    fn load(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.history_status = HistoryStatus::Loading;
        self.enqueue(Operation::Load);
    }

    /// Stops only caller-driven reminders/events. Accepted history writes are neither cancelled
    /// nor retried: source stop can persist and notify after plugin disable.
    pub fn stop(&mut self, now: f64, options: &Options) {
        if !self.enabled {
            return;
        }
        self.enabled = false;
        if self.history_status == HistoryStatus::Loading {
            self.generation = self.generation.wrapping_add(1);
            self.history_status = HistoryStatus::Unloaded;
        }
        if let Some(write) = self.tracker.stop(now, options) {
            self.enqueue(Operation::Write(write));
        }
    }

    pub fn voice_states(
        &mut self,
        states: &[VoiceState<'_>],
        self_id: Option<&str>,
        options: &Options,
        now: impl FnMut() -> f64,
        lookup: &impl Lookup,
    ) -> Result<(), Failure> {
        if !self.enabled {
            return Err(Failure::Disabled);
        }
        self.require_history()?;
        if let Some(write) = self
            .tracker
            .voice_states(states, self_id, options, now, lookup)
        {
            self.enqueue(Operation::Write(write));
        }
        Ok(())
    }

    /// Invoked by the shared executor's minute schedule, with fresh settings. No timer is added.
    pub fn minute_tick(&mut self, now: impl FnMut() -> f64, options: &Options) -> Option<Effect> {
        if !self.enabled || self.history_status != HistoryStatus::Ready {
            return None;
        }
        self.tracker
            .minute_tick_with_clock(now, options)
            .map(Effect::Notify)
    }

    /// Source clears memory immediately and leaves the active session untouched. A rejected
    /// write retains optimistic memory, reports failure and never claims committed success.
    pub fn clear_history(&mut self) -> Result<(), Failure> {
        self.require_history()?;
        let write = self.tracker.clear_history();
        self.enqueue(Operation::Write(write));
        Ok(())
    }

    fn require_history(&self) -> Result<(), Failure> {
        if self.history_status == HistoryStatus::Ready {
            Ok(())
        } else {
            Err(Failure::HistoryNotReady)
        }
    }

    fn enqueue(&mut self, operation: Operation) {
        self.sequence = self.sequence.wrapping_add(1);
        self.pending.push_back(StorageJob {
            id: JobId {
                generation: self.generation,
                sequence: self.sequence,
            },
            operation,
        });
    }

    /// Admission stays occupied through result consumption, preserving source write ordering.
    /// Even a stop/re-enable never lets a later load overtake an accepted completion/clear.
    pub fn take_job(&mut self) -> Option<StorageJob> {
        if self.in_flight.is_some() {
            return None;
        }
        let job = self.pending.pop_front()?;
        self.in_flight = Some(job.id);
        Some(job)
    }

    /// Native consumers use the actual shared UI drain's monotonic arrival time here, so the
    /// source interval starts after history arrives, not at load admission or the first render.
    /// A timer failure never discards already committed history effects or invents a retry.
    pub fn complete_with_scheduler<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        monotonic_now: Instant,
        completion: Completion,
        selected_channel: Option<&str>,
        wall_now: f64,
        lookup: &impl Lookup,
        options: &Options,
    ) -> ScheduledCompletion {
        let effects = self.complete(completion, selected_channel, wall_now, lookup, options);
        ScheduledCompletion {
            effects,
            scheduling: self.sync_reminder_schedule(scheduler, monotonic_now),
        }
    }

    /// Call on the coordinator's owner. Supply current selected voice channel/time/name lookup
    /// on load arrival, and current options on write arrival. Completed notifications retain
    /// only their owned session; their click handler must read summary settings again.
    pub fn complete(
        &mut self,
        completion: Completion,
        selected_channel: Option<&str>,
        now: f64,
        lookup: &impl Lookup,
        options: &Options,
    ) -> Vec<Effect> {
        if self.in_flight != Some(completion.id) {
            return Vec::new();
        }
        self.in_flight = None;
        match completion.outcome {
            Outcome::Loaded(result) => {
                if completion.id.generation != self.generation
                    || self.history_status != HistoryStatus::Loading
                {
                    return Vec::new();
                }
                match result {
                    Ok(history) => {
                        self.tracker.startup_loaded(
                            history,
                            self.enabled.then_some(selected_channel).flatten(),
                            now,
                            lookup,
                        );
                        if !self.enabled {
                            // History-only settings load must not arm reminders.
                            let _ = self.tracker.stop(now, options);
                        }
                        self.history_status = HistoryStatus::Ready;
                        vec![Effect::HistoryLoaded]
                    }
                    Err(()) => {
                        self.history_status = HistoryStatus::Failed;
                        vec![Effect::Failed(Failure::Load)]
                    }
                }
            }
            Outcome::Written(write, true) => {
                let mut effects = vec![Effect::HistoryWritten];
                if let Some(notification) = write.persisted_notification(options) {
                    effects.push(Effect::Notify(notification));
                }
                effects
            }
            Outcome::Written(_, false) => vec![Effect::Failed(Failure::Write)],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, fs, path::PathBuf, rc::Rc};

    #[derive(Default)]
    struct TimerState {
        last_id: usize,
        reject_set: bool,
        killed: Vec<usize>,
    }
    struct FakeTimer(Rc<RefCell<TimerState>>);
    impl TimerBackend for FakeTimer {
        fn set_timer(&mut self, _: u32) -> Result<usize, timer::BackendError> {
            let mut state = self.0.borrow_mut();
            if state.reject_set {
                return Err(timer::BackendError::SetFailed);
            }
            state.last_id += 1;
            Ok(state.last_id)
        }
        fn kill_timer(&mut self, id: usize) -> Result<(), timer::BackendError> {
            self.0.borrow_mut().killed.push(id);
            Ok(())
        }
    }

    fn due(
        scheduler: &mut Scheduler<FakeTimer>,
        timer: &Rc<RefCell<TimerState>>,
        now: Instant,
    ) -> DeadlineToken {
        let id = timer.borrow().last_id;
        scheduler.on_timer(id, now).unwrap();
        let mut tokens = scheduler.drain_due();
        assert_eq!(tokens.len(), 1);
        assert!(scheduler.drain_due().is_empty());
        tokens.pop().unwrap()
    }

    fn load_scheduled(
        coordinator: &mut Coordinator,
        scheduler: &mut Scheduler<FakeTimer>,
        now: Instant,
        selected: Option<&str>,
    ) {
        let mut store = MemoryHistory::default();
        let load = coordinator.take_job().unwrap();
        let result = coordinator.complete_with_scheduler(
            scheduler,
            now,
            load.execute_with(&mut store),
            selected,
            0.0,
            &Names,
            &Options::default(),
        );
        result.scheduling.unwrap();
        assert!(matches!(result.effects.as_slice(), [Effect::HistoryLoaded]));
    }

    #[test]
    fn source_minute_phase_starts_on_load_uses_fresh_settings_and_consumes_due_once() {
        let now = Instant::now();
        let timer = Rc::new(RefCell::new(TimerState::default()));
        let mut scheduler = Scheduler::new(FakeTimer(timer.clone()));
        let mut coordinator = Coordinator::default();
        coordinator.start();
        coordinator
            .sync_reminder_schedule(&mut scheduler, now)
            .unwrap();
        assert_eq!(coordinator.next_reminder_deadline(), None);
        let loaded = now + Duration::from_secs(10);
        load_scheduled(
            &mut coordinator,
            &mut scheduler,
            loaded,
            Some("fixture-voice"),
        );
        assert_eq!(
            coordinator.next_reminder_deadline(),
            Some(loaded + REMINDER_INTERVAL)
        );
        // Settings edits never reset the cadence, and zero suppresses even wall-clock reads.
        coordinator
            .sync_reminder_schedule(&mut scheduler, loaded + Duration::from_secs(1))
            .unwrap();
        let first = loaded + REMINDER_INTERVAL;
        let token = due(&mut scheduler, &timer, first);
        let disabled = Options {
            long_session_reminder_minutes: 0.0,
            ..Options::default()
        };
        let result = coordinator.reminder_due(&mut scheduler, token, first, &disabled, || {
            panic!("disabled reminder clock")
        });
        assert!(result.consumed && result.effect.is_none());
        result.scheduling.unwrap();
        let next = first + REMINDER_INTERVAL;
        assert_eq!(coordinator.next_reminder_deadline(), Some(next));
        let token = due(&mut scheduler, &timer, next);
        let fresh = Options {
            long_session_reminder_minutes: 1.0,
            ..Options::default()
        };
        let mut clocks = [60_000.0, 60_001.0].into_iter();
        let result = coordinator.reminder_due(&mut scheduler, token, next, &fresh, || {
            clocks.next().unwrap()
        });
        assert!(result.consumed && matches!(result.effect, Some(Effect::Notify(_))));
        assert!(clocks.next().is_none());
        result.scheduling.unwrap();
        let duplicate = coordinator.reminder_due(&mut scheduler, token, next, &fresh, || {
            panic!("duplicate clock")
        });
        assert!(!duplicate.consumed && duplicate.effect.is_none());
        assert_eq!(
            coordinator.next_reminder_deadline(),
            Some(next + REMINDER_INTERVAL)
        );
        let token = due(&mut scheduler, &timer, next + REMINDER_INTERVAL);
        let shown = coordinator.reminder_due(
            &mut scheduler,
            token,
            next + REMINDER_INTERVAL,
            &fresh,
            || panic!("already shown clock"),
        );
        assert!(shown.consumed && shown.effect.is_none());
        shown.scheduling.unwrap();
        coordinator
            .stop_with_scheduler(&mut scheduler, next + REMINDER_INTERVAL, 120_000.0, &fresh)
            .unwrap();
        assert_eq!(coordinator.next_reminder_deadline(), None);
        assert!(
            !coordinator
                .reminder_due(
                    &mut scheduler,
                    token,
                    next + REMINDER_INTERVAL,
                    &fresh,
                    || panic!("stopped clock")
                )
                .consumed
        );
        assert!(
            coordinator.take_job().is_some(),
            "stop still accepts the source history write"
        );
    }

    #[test]
    fn late_ticks_skip_missed_slots_and_timer_failure_does_not_discard_or_retry_reminder() {
        let now = Instant::now();
        let timer = Rc::new(RefCell::new(TimerState::default()));
        let mut scheduler = Scheduler::new(FakeTimer(timer.clone()));
        let mut coordinator = Coordinator::default();
        coordinator.start();
        load_scheduled(&mut coordinator, &mut scheduler, now, Some("fixture-voice"));
        let late = now + Duration::from_secs(185);
        let token = due(&mut scheduler, &timer, late);
        let options = Options {
            long_session_reminder_minutes: 2.0,
            ..Options::default()
        };
        let mut reads = 0;
        let result = coordinator.reminder_due(&mut scheduler, token, late, &options, || {
            reads += 1;
            119_999.0
        });
        assert!(result.consumed && result.effect.is_none());
        result.scheduling.unwrap();
        assert_eq!(reads, 1);
        let next = now + Duration::from_secs(240);
        assert_eq!(coordinator.next_reminder_deadline(), Some(next));
        let token = due(&mut scheduler, &timer, next);
        timer.borrow_mut().reject_set = true;
        let mut clocks = [120_000.0, 120_001.0].into_iter();
        let result = coordinator.reminder_due(&mut scheduler, token, next, &options, || {
            clocks.next().unwrap()
        });
        assert!(result.consumed && matches!(result.effect, Some(Effect::Notify(_))));
        assert!(result.scheduling.is_err());
        assert_eq!(coordinator.next_reminder_deadline(), None);
        assert!(
            !coordinator
                .reminder_due(&mut scheduler, token, next, &options, || panic!(
                    "failed rearm retry"
                ))
                .consumed
        );
        timer.borrow_mut().reject_set = false;
        coordinator
            .sync_reminder_schedule(&mut scheduler, next)
            .unwrap();
        let token = due(&mut scheduler, &timer, next + REMINDER_INTERVAL);
        let result = coordinator.reminder_due(
            &mut scheduler,
            token,
            next + REMINDER_INTERVAL,
            &options,
            || panic!("delivery/rearm failure must not reset shown"),
        );
        assert!(result.consumed && result.effect.is_none());
    }

    #[test]
    fn idle_start_keeps_minute_phase_when_voice_session_later_joins() {
        let now = Instant::now();
        let timer = Rc::new(RefCell::new(TimerState::default()));
        let mut scheduler = Scheduler::new(FakeTimer(timer.clone()));
        let mut coordinator = Coordinator::default();
        coordinator.start();
        load_scheduled(&mut coordinator, &mut scheduler, now, None);
        let deadline = now + REMINDER_INTERVAL;
        assert_eq!(coordinator.next_reminder_deadline(), Some(deadline));
        let token = due(&mut scheduler, &timer, deadline);
        let result =
            coordinator.reminder_due(&mut scheduler, token, deadline, &Options::default(), || {
                panic!("idle cadence does not read the wall clock")
            });
        assert!(result.consumed && result.effect.is_none());
        result.scheduling.unwrap();
        coordinator
            .voice_states(
                &[VoiceState {
                    user_id: "synthetic-self",
                    channel_id: Some("fixture-voice"),
                    old_channel_id: None,
                }],
                Some("synthetic-self"),
                &Options::default(),
                || 1_000.0,
                &Names,
            )
            .unwrap();
        coordinator
            .sync_reminder_schedule(&mut scheduler, deadline + Duration::from_secs(17))
            .unwrap();
        assert_eq!(
            coordinator.next_reminder_deadline(),
            Some(deadline + REMINDER_INTERVAL)
        );
    }

    #[test]
    fn settings_only_load_and_cancelled_start_never_arm_and_old_generation_cannot_tick() {
        let now = Instant::now();
        let timer = Rc::new(RefCell::new(TimerState::default()));
        let mut scheduler = Scheduler::new(FakeTimer(timer.clone()));
        let mut coordinator = Coordinator::default();
        coordinator.load_for_settings();
        load_scheduled(&mut coordinator, &mut scheduler, now, Some("fixture-voice"));
        assert_eq!(coordinator.next_reminder_deadline(), None);
        coordinator.start();
        load_scheduled(&mut coordinator, &mut scheduler, now, Some("fixture-voice"));
        let token = due(&mut scheduler, &timer, now + REMINDER_INTERVAL);
        // Lifecycle cancellation wins even before the caller synchronizes native cancellation.
        coordinator.stop(1.0, &Options::default());
        coordinator.start();
        assert!(
            !coordinator
                .reminder_due(
                    &mut scheduler,
                    token,
                    now + REMINDER_INTERVAL,
                    &Options::default(),
                    || panic!("stale generation clock")
                )
                .consumed
        );
        coordinator
            .sync_reminder_schedule(&mut scheduler, now + REMINDER_INTERVAL)
            .unwrap();
        assert_eq!(coordinator.next_reminder_deadline(), None);
        // The accepted completed-session write remains before the new startup load.
        let mut store = MemoryHistory::default();
        let write = coordinator.take_job().unwrap();
        coordinator.complete(
            write.execute_with(&mut store),
            None,
            2.0,
            &Names,
            &Options::default(),
        );
        let load = coordinator.take_job().unwrap();
        coordinator
            .stop_with_scheduler(
                &mut scheduler,
                now + REMINDER_INTERVAL,
                3.0,
                &Options::default(),
            )
            .unwrap();
        let result = coordinator.complete_with_scheduler(
            &mut scheduler,
            now + REMINDER_INTERVAL,
            load.execute_with(&mut store),
            Some("fixture-voice"),
            4.0,
            &Names,
            &Options::default(),
        );
        assert!(result.effects.is_empty());
        result.scheduling.unwrap();
        assert_eq!(coordinator.next_reminder_deadline(), None);
    }

    #[derive(Default)]
    struct MemoryHistory {
        history: Vec<VoiceSession>,
        writes: usize,
    }
    impl HistoryStore for MemoryHistory {
        fn read(&mut self) -> io::Result<Option<Vec<VoiceSession>>> {
            Ok(Some(self.history.clone()))
        }
        fn write(&mut self, history: &[VoiceSession]) -> io::Result<()> {
            self.writes += 1;
            self.history = history.to_vec();
            Ok(())
        }
    }

    #[test]
    fn completed_history_effect_is_consumed_once_after_commit_with_arrival_settings() {
        let mut coordinator = Coordinator::default();
        let mut store = MemoryHistory::default();
        let options = Options {
            notify_when_session_ends: false,
            ..Options::default()
        };
        coordinator.start();
        let load = coordinator.take_job().unwrap();
        coordinator.complete(
            load.execute_with(&mut store),
            Some("fixture-voice"),
            0.0,
            &Names,
            &options,
        );
        leave(&mut coordinator, &options);
        let job = coordinator.take_job().unwrap();
        assert_eq!(store.writes, 0);
        let completion = job.execute_with(&mut store);
        let replay = Completion {
            id: completion.id,
            outcome: match &completion.outcome {
                Outcome::Written(write, success) => Outcome::Written(write.clone(), *success),
                _ => panic!("the accepted operation must be a completed-session write"),
            },
        };
        assert_eq!(store.writes, 1);
        assert_eq!(store.history.len(), 1);
        assert!(matches!(
            coordinator
                .complete(completion, None, 60_001.0, &Names, &Options::default())
                .as_slice(),
            [Effect::HistoryWritten, Effect::Notify(_)]
        ));
        assert!(
            coordinator
                .complete(replay, None, 60_002.0, &Names, &Options::default())
                .is_empty()
        );
        assert_eq!(store.writes, 1);
    }

    struct Names;
    impl Lookup for Names {
        fn channel(&self, id: &str) -> Option<model::Channel> {
            Some(model::Channel {
                name: id.into(),
                guild_id: None,
            })
        }
        fn user_name(&self, id: &str) -> String {
            id.into()
        }
    }

    struct Fixture {
        root: PathBuf,
        reject_write: bool,
    }
    impl Fixture {
        fn new() -> Self {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "embercord-voice-coordinator-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir(&root).unwrap();
            Self {
                root,
                reject_write: false,
            }
        }
        fn path(&self) -> PathBuf {
            self.root.join(format!("{}.json", model::HISTORY_KEY))
        }
    }
    impl HistoryStore for Fixture {
        fn read(&mut self) -> io::Result<Option<Vec<VoiceSession>>> {
            match fs::read(self.path()) {
                Ok(bytes) => model::decode_history(&bytes)
                    .map(Some)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            }
        }
        fn write(&mut self, history: &[VoiceSession]) -> io::Result<()> {
            if self.reject_write {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "synthetic failure",
                ));
            }
            fs::write(self.path(), model::encode_history(history).unwrap())
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if self.path().exists() {
                fs::remove_file(self.path()).unwrap();
            }
            fs::remove_dir(&self.root).unwrap();
        }
    }

    fn finish(
        coordinator: &mut Coordinator,
        fixture: &mut Fixture,
        selected: Option<&str>,
        options: &Options,
    ) -> Vec<Effect> {
        let job = coordinator.take_job().unwrap();
        assert!(coordinator.take_job().is_none());
        coordinator.complete(job.execute_with(fixture), selected, 0.0, &Names, options)
    }

    fn leave(coordinator: &mut Coordinator, options: &Options) {
        coordinator
            .voice_states(
                &[VoiceState {
                    user_id: "synthetic-self",
                    channel_id: None,
                    old_channel_id: Some("fixture-voice"),
                }],
                Some("synthetic-self"),
                options,
                || 60_000.0,
                &Names,
            )
            .unwrap();
    }

    #[test]
    fn malformed_load_keeps_disk_and_blocks_writes_until_explicit_successful_retry() {
        let mut fixture = Fixture::new();
        let malformed = br#"{"unexpectedPrivateShape":false}"#;
        fs::write(fixture.path(), malformed).unwrap();
        let mut coordinator = Coordinator::default();
        assert!(!available());
        assert!(coordinator.load_for_settings());
        let effects = finish(&mut coordinator, &mut fixture, None, &Options::default());
        assert!(matches!(
            effects.as_slice(),
            [Effect::Failed(Failure::Load)]
        ));
        assert_eq!(coordinator.history_status(), HistoryStatus::Failed);
        assert_eq!(coordinator.clear_history(), Err(Failure::HistoryNotReady));
        assert!(coordinator.take_job().is_none());
        assert_eq!(fs::read(fixture.path()).unwrap(), malformed);

        let valid = br#"[{"startedAt":0,"endedAt":60000,"channelId":"fixture-voice","channelName":"Fixture","events":[],"participantIds":[],"unknown":{"keep":[false,null,0]}}]"#;
        fs::write(fixture.path(), valid).unwrap();
        assert!(coordinator.load_for_settings());
        assert!(matches!(
            finish(&mut coordinator, &mut fixture, None, &Options::default()).as_slice(),
            [Effect::HistoryLoaded]
        ));
        assert_eq!(coordinator.history_status(), HistoryStatus::Ready);
        assert!(!coordinator.tracker().reminder_timer_active());
        assert_eq!(
            coordinator.tracker().history()[0].extra["unknown"],
            serde_json::json!({"keep":[false,null,0]})
        );
        // Loading never rewrites, normalizes or trims the stored file.
        assert_eq!(fs::read(fixture.path()).unwrap(), valid);
    }

    #[test]
    fn stale_start_cannot_reactivate_and_serial_failed_completion_then_clear_keep_order() {
        let mut coordinator = Coordinator::default();
        let mut fixture = Fixture::new();
        let options = Options::default();
        coordinator.start();
        let old_load = coordinator.take_job().unwrap();
        coordinator.stop(1.0, &options);
        coordinator.start();
        assert!(
            coordinator
                .complete(
                    old_load.execute_with(&mut fixture),
                    Some("obsolete"),
                    2.0,
                    &Names,
                    &options
                )
                .is_empty()
        );
        assert!(coordinator.tracker().current().is_none());
        finish(
            &mut coordinator,
            &mut fixture,
            Some("fixture-voice"),
            &options,
        );
        assert_eq!(
            coordinator.tracker().current().unwrap().channel_id,
            "fixture-voice"
        );
        leave(&mut coordinator, &options);
        assert_eq!(coordinator.tracker().history().len(), 1);
        coordinator.clear_history().unwrap();
        assert!(coordinator.tracker().history().is_empty());

        fixture.reject_write = true;
        let failed = finish(&mut coordinator, &mut fixture, None, &options);
        assert!(matches!(
            failed.as_slice(),
            [Effect::Failed(Failure::Write)]
        ));
        let mut notifications = NotificationFixture::default();
        let dispatched = dispatch_effects(
            failed,
            shared_notifications::Settings::default(),
            in_app_facts(),
            &mut notifications,
        );
        assert!(matches!(
            dispatched.as_slice(),
            [DispatchedEffect::Failed(Failure::Write)]
        ));
        assert!(notifications.calls.is_empty());
        assert!(!fixture.path().exists());
        fixture.reject_write = false;
        let cleared = finish(&mut coordinator, &mut fixture, None, &options);
        assert!(matches!(cleared.as_slice(), [Effect::HistoryWritten]));
        assert_eq!(fs::read(fixture.path()).unwrap(), b"[]");
        assert!(coordinator.take_job().is_none());
    }

    #[test]
    fn accepted_write_survives_stop_and_notifies_only_after_commit_with_fresh_settings() {
        let mut coordinator = Coordinator::default();
        let mut fixture = Fixture::new();
        let options = Options {
            notify_when_session_ends: false,
            ..Options::default()
        };
        coordinator.start();
        finish(
            &mut coordinator,
            &mut fixture,
            Some("fixture-voice"),
            &options,
        );
        leave(&mut coordinator, &options);
        let write = coordinator.take_job().unwrap();
        coordinator.stop(60_001.0, &options);
        coordinator.start(); // New history load must wait behind the accepted old-generation write.
        assert!(coordinator.take_job().is_none());
        let completion = write.execute_with(&mut fixture);
        assert_eq!(fixture.read().unwrap().unwrap().len(), 1);
        let effects = coordinator.complete(completion, None, 60_002.0, &Names, &Options::default());
        assert!(matches!(
            effects.as_slice(),
            [Effect::HistoryWritten, Effect::Notify(_)]
        ));
        let Effect::Notify(notification) = &effects[1] else {
            unreachable!()
        };
        assert_eq!(notification.title, "Voice session complete");
        assert!(notification.copy_session.is_some());
        finish(&mut coordinator, &mut fixture, None, &Options::default());
        assert_eq!(coordinator.tracker().history().len(), 1);
        assert!(coordinator.tracker().current().is_none());

        // Executor startup failure has the same explicit write failure path; no retry or
        // notification is invented, and optimistic memory is not rolled back.
        coordinator.clear_history().unwrap();
        let job = coordinator.take_job().unwrap();
        let effects = coordinator.complete(job.failed(), None, 0.0, &Names, &Options::default());
        assert!(matches!(
            effects.as_slice(),
            [Effect::Failed(Failure::Write)]
        ));
        assert!(coordinator.tracker().history().is_empty());
        assert_eq!(fixture.read().unwrap().unwrap().len(), 1);
    }

    #[derive(Default)]
    struct NotificationFixture {
        calls: Vec<&'static str>,
        log: Option<shared_notifications::LogRequest>,
        queued: Option<shared_notifications::Notification<CopySession>>,
    }
    impl shared_notifications::Provider<CopySession> for NotificationFixture {
        type Error = ();
        fn submit_log(
            &mut self,
            request: shared_notifications::LogRequest,
        ) -> Result<(), shared_notifications::ProviderError<Self::Error>> {
            self.calls.push("log");
            self.log = Some(request);
            Ok(())
        }
        fn submit_native(
            &mut self,
            _: shared_notifications::NativeNotification<CopySession>,
        ) -> Result<(), shared_notifications::ProviderError<Self::Error>> {
            panic!("the supplied fresh settings select in-app delivery");
        }
        fn enqueue(
            &mut self,
            notification: shared_notifications::Notification<CopySession>,
        ) -> Result<(), shared_notifications::ProviderError<Self::Error>> {
            self.calls.push("queue");
            self.queued = Some(notification);
            Ok(())
        }
    }

    fn in_app_facts() -> shared_notifications::Facts {
        shared_notifications::Facts {
            focused: true,
            native_available: false,
            permission: shared_notifications::Permission::Default,
        }
    }

    #[test]
    fn committed_summary_dispatch_uses_shared_log_and_captured_copy_with_fresh_click_settings() {
        let mut coordinator = Coordinator::default();
        let mut fixture = Fixture::new();
        coordinator.start();
        finish(
            &mut coordinator,
            &mut fixture,
            Some("fixture-voice"),
            &Options::default(),
        );
        coordinator
            .voice_states(
                &[VoiceState {
                    user_id: "synthetic-other",
                    channel_id: Some("fixture-voice"),
                    old_channel_id: None,
                }],
                Some("synthetic-self"),
                &Options::default(),
                || 30_000.0,
                &Names,
            )
            .unwrap();
        leave(&mut coordinator, &Options::default());
        let effects = finish(&mut coordinator, &mut fixture, None, &Options::default());
        assert_eq!(fixture.read().unwrap().unwrap().len(), 1);
        coordinator.clear_history().unwrap();
        coordinator.stop(60_001.0, &Options::default());
        let settings = shared_notifications::Settings {
            log_limit: 7.0,
            ..Default::default()
        };
        let mut provider = NotificationFixture::default();
        let dispatched = dispatch_effects(effects, settings, in_app_facts(), &mut provider);
        assert!(matches!(
            dispatched.as_slice(),
            [
                DispatchedEffect::HistoryWritten,
                DispatchedEffect::Notification(_)
            ]
        ));
        assert_eq!(provider.calls, ["log", "queue"]);
        let logged = provider.log.as_ref().unwrap();
        assert_eq!(logged.limit, 7.0);
        assert_eq!(logged.data.title, "Voice session complete");
        assert_eq!(
            String::from_utf16(&logged.data.body).unwrap(),
            "fixture-voice · 1m · 1 participant observed"
        );
        let queued = provider.queued.take().unwrap();
        assert!(!queued.no_persist && !queued.permanent && queued.dismiss_on_click);
        assert!(queued.on_close.is_none());
        let copy = queued.on_click.unwrap();
        let copied = std::cell::RefCell::new(String::new());
        let toasted = std::cell::Cell::new(false);
        copy.copy_with(
            90_000.0,
            &Options {
                summary_event_limit: 0.0,
                ..Options::default()
            },
            |_| panic!("fresh zero event limit must not format old event timestamps"),
            |text| {
                *copied.borrow_mut() = text.into();
                Ok::<_, ()>(())
            },
            |text| {
                assert_eq!(text, model::COPY_TOAST);
                toasted.set(true);
            },
        )
        .unwrap();
        assert!(toasted.get());
        assert!(
            copied
                .borrow()
                .contains("Recent activity hidden by settings.")
        );
        assert!(copied.borrow().contains("Observed participants: 1"));
        assert!(!copied.borrow().contains("synthetic-other"));
        assert_eq!(
            copy.copy_with(
                90_000.0,
                &Options::default(),
                |_| "Fixture time".into(),
                |_| Err::<(), _>("synthetic clipboard failure"),
                |_| panic!("a rejected copy must not show a success toast"),
            ),
            Err("synthetic clipboard failure")
        );
    }

    #[test]
    fn reminder_uses_shared_unavailable_report_without_retrying_or_adding_a_copy_action() {
        let mut coordinator = Coordinator::default();
        let mut fixture = Fixture::new();
        let options = Options {
            long_session_reminder_minutes: 1.0,
            ..Options::default()
        };
        coordinator.start();
        finish(
            &mut coordinator,
            &mut fixture,
            Some("fixture-voice"),
            &options,
        );
        let mut times = [60_000.0, 60_001.0].into_iter();
        let reminder = coordinator
            .minute_tick(|| times.next().unwrap(), &options)
            .unwrap();
        let Effect::Notify(notification) = &reminder else {
            unreachable!()
        };
        assert!(notification.copy_session.is_none());
        let dispatched = dispatch_effects(
            vec![reminder],
            shared_notifications::Settings::default(),
            in_app_facts(),
            &mut shared_notifications::Unavailable,
        );
        let DispatchedEffect::Notification(report) = &dispatched[0] else {
            unreachable!()
        };
        assert!(matches!(
            report.log,
            shared_notifications::LogSubmission::Failed(
                shared_notifications::ProviderError::Unavailable
            )
        ));
        assert!(matches!(
            report.delivery,
            shared_notifications::Delivery::Failed(
                shared_notifications::ProviderError::Unavailable
            )
        ));
        assert!(
            coordinator
                .minute_tick(|| panic!("delivery failure must not reset shown"), &options)
                .is_none()
        );
    }
}
