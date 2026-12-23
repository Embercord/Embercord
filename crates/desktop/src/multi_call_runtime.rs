//! Caller-driven MultiCallCompanion watch coordination. No thread, OS timer, profile access,
//! native tab/call/navigation provider or startup registration is created here. The verified UI
//! owner lends the SAME shared Scheduler used by the other interval consumers and routes owned
//! due tokens back with fresh call snapshots. Source behavior lives in embercord-features.
use crate::shared_ui_timer::{self, Consumer, DeadlineToken, OwnerToken, Scheduler, TimerBackend};
use embercord_features::{multi_call_companion as model, notifications};
use std::time::{Duration, Instant};

const CADENCE: Duration = Duration::from_secs(1);
pub const UNAVAILABLE_REASON: &str = "Native companion tabs, call state, external opening, notifications and voice navigation are not validated.";
pub fn available() -> bool {
    false
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Generation(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    GenerationExhausted,
    InvalidWallClock,
    Scheduler(shared_ui_timer::Error),
}
impl From<shared_ui_timer::Error> for Error {
    fn from(value: shared_ui_timer::Error) -> Self {
        Self::Scheduler(value)
    }
}

/// A fresh render capture, independent for each modal. Current targets are selected TEXT-channel
/// targets; they are not the voice-channel snapshot used to arm a watch on a later click.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PanelSnapshot {
    pub selected_tab: model::Tab,
    pub active_tab: model::Tab,
    pub visible_tabs: Vec<model::Tab>,
    pub calls: model::SecondCallPanel,
}
pub fn panel_snapshot(
    hub: &model::Hub,
    options: &model::Options,
    selected: Option<&model::Channel>,
) -> PanelSnapshot {
    PanelSnapshot {
        selected_tab: hub.selected_tab,
        active_tab: hub.active_tab(false),
        visible_tabs: hub.visible_tabs(false),
        calls: model::SecondCallPanel::render(options, selected),
    }
}

/// An owned request only. Producing it does not open a browser, establish RTC or report success.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalOpen {
    pub url: String,
}
pub struct LaunchOutcome {
    pub external: ExternalOpen,
    /// Scheduling failure is explicit; it never suppresses/retries the accepted open request.
    /// Caller may refresh this same watch after shared wake coverage has recovered.
    pub scheduling: Result<(), Error>,
}
pub struct TickOutcome {
    /// Resolve this original channel AFTER the watch has stopped. A missing lookup is silent.
    pub alert: Option<model::AlertRequest>,
    pub scheduling: Result<(), Error>,
}

/// This callback owns only the original channel ID and survives plugin stop. The caller must
/// freshly look up that ID on an explicit click; no automatic voice-selection action exists.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RejoinClick {
    pub channel_id: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoiceSelection {
    pub channel_id: String,
}
impl RejoinClick {
    pub fn resolve(&self, current_lookup: Option<&model::Channel>) -> Option<VoiceSelection> {
        current_lookup
            .filter(|channel| channel.id == self.channel_id)
            .map(|_| VoiceSelection {
                channel_id: self.channel_id.clone(),
            })
    }
}
/// Construct an owned shared-policy notification; real delivery/logging and permission handling
/// remain the shared notification service's responsibility. No coordinator/scheduler borrow is
/// retained by this request or its click callback. Source uses normal persist/close defaults.
pub fn resolve_alert(
    request: model::AlertRequest,
    channel: Option<&model::Channel>,
) -> Option<notifications::Notification<RejoinClick>> {
    let notification = request.resolve(channel)?;
    let mut owned = notifications::Notification::plain(
        notification.title.into(),
        notification.body.encode_utf16().collect(),
    );
    owned.on_click = Some(RejoinClick {
        channel_id: notification.channel_id,
    });
    Some(owned)
}

struct ScheduledWatch {
    owner: OwnerToken,
    deadline: Option<DeadlineToken>,
}
#[derive(Default)]
pub struct Coordinator {
    last_generation: u64,
    generation: Option<Generation>,
    watcher: model::CallWatcher,
    scheduled: Option<ScheduledWatch>,
    next_at: Option<Instant>,
}
impl Coordinator {
    pub fn generation(&self) -> Option<Generation> {
        self.generation
    }
    pub fn is_watching(&self) -> bool {
        self.watcher.deadline_ms().is_some()
    }

    /// Enablement alone never arms a watch. Repeated settings publication does not cancel a watch
    /// rearmed by a surviving panel while disabled. Only an actual stop transition cancels it.
    pub fn set_enabled<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        enabled: bool,
        now: Instant,
    ) -> Result<Option<Generation>, Error> {
        if enabled {
            if self.generation.is_none() {
                self.last_generation = self
                    .last_generation
                    .checked_add(1)
                    .ok_or(Error::GenerationExhausted)?;
                self.generation = Some(Generation(self.last_generation));
            }
        } else if self.generation.take().is_some() {
            self.cancel_watch(scheduler, now)?;
        }
        Ok(self.generation)
    }
    /// A delayed stop for a prior enable generation must not cancel the current owner. Source
    /// stop does not close panels or revoke already-produced notification click callbacks.
    pub fn stop<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        generation: Generation,
        now: Instant,
    ) -> Result<bool, Error> {
        if self.generation != Some(generation) {
            return Ok(false);
        }
        self.generation = None;
        self.cancel_watch(scheduler, now)?;
        Ok(true)
    }
    /// Host teardown cancels this consumer only; it must not tear down other scheduler owners.
    pub fn teardown<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        now: Instant,
    ) -> Result<(), Error> {
        self.generation = None;
        self.cancel_watch(scheduler, now)
    }
    fn cancel_watch<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        now: Instant,
    ) -> Result<(), Error> {
        self.watcher.stop();
        self.next_at = None;
        let previous = self.scheduled.take();
        if let Some(previous) = previous {
            scheduler.stop(previous.owner, now)?;
        }
        Ok(())
    }
    /// Click a render-captured target with CURRENT options and voice/RTC facts. This intentionally
    /// has no enabled guard: an already-open source panel may launch/rearm after plugin stop.
    /// Arm precedes handing the owned external-open request to the caller. Opener failure must
    /// not roll back this rearm, and disabled/invalid buttons do not cancel an existing watch.
    pub fn launch<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        panel: &PanelSnapshot,
        button: model::LaunchButton,
        options: &model::Options,
        calls: &model::CallSnapshot,
        wall_now_ms: f64,
        now: Instant,
    ) -> Option<LaunchOutcome> {
        let external = ExternalOpen {
            url: panel.calls.launch_target(button)?.to_owned(),
        };
        let scheduling = (|| {
            self.cancel_watch(scheduler, now)?;
            if !wall_now_ms.is_finite() {
                return Err(Error::InvalidWallClock);
            }
            self.watcher.arm_for_launch(wall_now_ms, options, calls);
            if self.is_watching() {
                self.next_at = Some(
                    now.checked_add(CADENCE)
                        .ok_or(shared_ui_timer::Error::DeadlineOverflow)?,
                );
                self.refresh(scheduler, now)?;
            }
            Ok(())
        })();
        Some(LaunchOutcome {
            external,
            scheduling,
        })
    }
    /// Explicit shared-backend recovery only. No private retry loop or timer is introduced, and
    /// neither captured watch deadline/channel nor its source loss debounce is reset.
    pub fn refresh<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        now: Instant,
    ) -> Result<(), Error> {
        if !self.is_watching() {
            return Ok(());
        }
        let at = self
            .next_at
            .ok_or(shared_ui_timer::Error::DeadlineOverflow)?;
        if self.scheduled.is_none() {
            let owner = scheduler.begin(Consumer::MultiCallCompanion, now)?;
            self.scheduled = Some(ScheduledWatch {
                owner,
                deadline: None,
            });
        }
        let scheduled = self.scheduled.as_mut().expect("watch owner established");
        if scheduled.deadline.is_none() {
            scheduled.deadline = Some(scheduler.schedule_at(scheduled.owner, at, now)?);
        }
        Ok(())
    }
    /// One verified shared UI drain supplies each due token with fresh wall time/call facts.
    /// Stale, unrelated, early and replayed tokens do nothing. Late wakes use one fresh snapshot
    /// and skip missed cadence positions, preserving the original one-second phase.
    pub fn drain_due<B: TimerBackend>(
        &mut self,
        scheduler: &mut Scheduler<B>,
        token: DeadlineToken,
        calls: &model::CallSnapshot,
        wall_now_ms: f64,
        now: Instant,
    ) -> Option<TickOutcome> {
        if token.consumer() != Consumer::MultiCallCompanion
            || self.scheduled.as_ref()?.deadline != Some(token)
            || now < self.next_at?
        {
            return None;
        }
        self.scheduled.as_mut()?.deadline = None;
        if !wall_now_ms.is_finite() {
            let _ = self.cancel_watch(scheduler, now);
            return Some(TickOutcome {
                alert: None,
                scheduling: Err(Error::InvalidWallClock),
            });
        }
        let alert = self.watcher.tick(wall_now_ms, calls);
        let scheduling = if !self.is_watching() {
            self.cancel_watch(scheduler, now)
        } else {
            let elapsed = now.saturating_duration_since(self.next_at?).as_nanos();
            let delay =
                Duration::from_nanos((CADENCE.as_nanos() - elapsed % CADENCE.as_nanos()) as u64);
            self.next_at = now.checked_add(delay);
            self.refresh(scheduler, now)
        };
        Some(TickOutcome { alert, scheduling })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};
    #[derive(Default)]
    struct BackendState {
        next: usize,
        active: Option<usize>,
        unavailable: bool,
    }
    struct Backend(Rc<RefCell<BackendState>>);
    impl TimerBackend for Backend {
        fn set_timer(&mut self, _: u32) -> Result<usize, shared_ui_timer::BackendError> {
            let mut s = self.0.borrow_mut();
            if s.unavailable {
                return Err(shared_ui_timer::BackendError::Unavailable);
            }
            s.next += 1;
            s.active = Some(s.next);
            Ok(s.next)
        }
        fn kill_timer(&mut self, id: usize) -> Result<(), shared_ui_timer::BackendError> {
            let mut s = self.0.borrow_mut();
            if s.active == Some(id) {
                s.active = None;
            }
            Ok(())
        }
    }
    fn scheduler() -> (Scheduler<Backend>, Rc<RefCell<BackendState>>) {
        let state = Rc::new(RefCell::new(BackendState::default()));
        (Scheduler::new(Backend(state.clone())), state)
    }
    fn channel(id: &str, name: Option<&str>) -> model::Channel {
        model::Channel {
            id: id.into(),
            guild_id: None,
            name: name.map(str::to_owned),
        }
    }
    fn calls(id: Option<&str>, connected: bool) -> model::CallSnapshot {
        model::CallSnapshot {
            selected_voice_channel_id: id.map(str::to_owned),
            rtc_connected: connected,
            rtc_channel_id: connected.then(|| id.unwrap().into()),
        }
    }
    fn due(
        s: &mut Scheduler<Backend>,
        state: &Rc<RefCell<BackendState>>,
        now: Instant,
    ) -> DeadlineToken {
        let id = state.borrow().active.expect("shared timer armed");
        s.on_timer(id, now).unwrap();
        s.drain_due()
            .into_iter()
            .find(|t| t.consumer() == Consumer::MultiCallCompanion)
            .unwrap()
    }
    #[test]
    fn capture_targets_but_arm_from_click_options_and_fresh_voice_then_source_loss_once() {
        let now = Instant::now();
        let (mut scheduler, backend) = scheduler();
        let mut c = Coordinator::default();
        let mut options = model::Options {
            saved_call_url: "https://discord.com/channels/@me/synthetic".into(),
            ..Default::default()
        };
        let hub = model::Hub::new(model::Tab::Native);
        let panel = panel_snapshot(&hub, &options, Some(&channel("11", None)));
        assert_eq!(panel.selected_tab, model::Tab::Native);
        assert_eq!(panel.active_tab, model::Tab::Calls);
        assert!(!panel.visible_tabs.contains(&model::Tab::Native));
        options.saved_call_url = "https://discord.com/channels/@me/99".into();
        let launch = c
            .launch(
                &mut scheduler,
                &panel,
                model::LaunchButton::CurrentChannel,
                &options,
                &calls(Some("22"), true),
                0.0,
                now,
            )
            .unwrap();
        assert!(launch.scheduling.is_ok());
        assert_eq!(launch.external.url, "https://discord.com/channels/@me/11");
        // A failed external opener is not fed back into the watch; toggling rejoin later is not cancellation.
        options.rejoin_alert = false;
        for seconds in 1..=6 {
            let at = now + Duration::from_secs(seconds);
            let token = due(&mut scheduler, &backend, at);
            let tick = c
                .drain_due(
                    &mut scheduler,
                    token,
                    &calls(Some("22"), false),
                    seconds as f64 * 1000.0,
                    at,
                )
                .unwrap();
            assert!(tick.scheduling.is_ok());
            if seconds < 6 {
                assert!(tick.alert.is_none());
            } else {
                assert!(!c.is_watching());
                let notification =
                    resolve_alert(tick.alert.unwrap(), Some(&channel("22", Some("")))).unwrap();
                assert_eq!(
                    notification.data.body,
                    "Click to rejoin .".encode_utf16().collect::<Vec<_>>()
                );
                assert!(!notification.no_persist);
                assert!(!notification.permanent);
                let click = notification.on_click.unwrap();
                c.teardown(&mut scheduler, at).unwrap();
                assert!(click.resolve(None).is_none());
                assert!(click.resolve(Some(&channel("99", None))).is_none());
                assert_eq!(
                    click
                        .resolve(Some(&channel("22", None)))
                        .unwrap()
                        .channel_id,
                    "22"
                );
            }
        }
        assert!(backend.borrow().active.is_none());
    }
    #[test]
    fn stop_stale_wakes_surviving_panel_and_enable_generation_are_independent() {
        let now = Instant::now();
        let (mut scheduler, backend) = scheduler();
        let mut c = Coordinator::default();
        let options = model::Options::default();
        let panel = panel_snapshot(&model::Hub::default(), &options, None);
        let first = c.set_enabled(&mut scheduler, true, now).unwrap().unwrap();
        assert!(!c.is_watching());
        c.launch(
            &mut scheduler,
            &panel,
            model::LaunchButton::DiscordWeb,
            &options,
            &calls(Some("22"), true),
            0.0,
            now,
        )
        .unwrap();
        let old = due(&mut scheduler, &backend, now + CADENCE);
        c.stop(&mut scheduler, first, now + CADENCE).unwrap();
        c.launch(
            &mut scheduler,
            &panel,
            model::LaunchButton::DiscordWeb,
            &options,
            &calls(Some("33"), true),
            1000.0,
            now + CADENCE,
        )
        .unwrap();
        assert!(c.is_watching());
        assert_eq!(c.generation(), None);
        c.set_enabled(&mut scheduler, false, now + CADENCE).unwrap();
        assert!(c.is_watching());
        let second = c
            .set_enabled(&mut scheduler, true, now + CADENCE)
            .unwrap()
            .unwrap();
        assert_ne!(first, second);
        assert!(!c.stop(&mut scheduler, first, now + CADENCE).unwrap());
        assert!(
            c.drain_due(
                &mut scheduler,
                old,
                &calls(None, false),
                999999.0,
                now + Duration::from_secs(2)
            )
            .is_none()
        );
        assert!(c.is_watching());
        let token = due(&mut scheduler, &backend, now + Duration::from_secs(2));
        assert!(
            c.drain_due(
                &mut scheduler,
                token,
                &calls(Some("33"), true),
                2000.0,
                now + Duration::from_secs(2)
            )
            .unwrap()
            .alert
            .is_none()
        );
        assert!(
            c.drain_due(
                &mut scheduler,
                token,
                &calls(None, false),
                999999.0,
                now + Duration::from_secs(2)
            )
            .is_none()
        );
        let disabled = model::Options {
            rejoin_alert: false,
            ..Default::default()
        };
        c.launch(
            &mut scheduler,
            &panel,
            model::LaunchButton::DiscordWeb,
            &disabled,
            &calls(Some("33"), true),
            2000.0,
            now + Duration::from_secs(2),
        )
        .unwrap();
        assert!(!c.is_watching());
        assert!(backend.borrow().active.is_none());
    }
    #[test]
    fn missing_target_does_not_replace_watch_late_tick_expires_before_loss_and_no_other_owner_stop()
    {
        let now = Instant::now();
        let (mut scheduler, backend) = scheduler();
        let mut c = Coordinator::default();
        let options = model::Options::default();
        let panel = panel_snapshot(&model::Hub::default(), &options, None);
        let other = scheduler.begin(Consumer::NotificationRules, now).unwrap();
        scheduler
            .schedule_after(other, now, Duration::from_secs(700))
            .unwrap();
        c.launch(
            &mut scheduler,
            &panel,
            model::LaunchButton::DiscordWeb,
            &options,
            &calls(Some("22"), true),
            0.0,
            now,
        )
        .unwrap();
        assert!(
            c.launch(
                &mut scheduler,
                &panel,
                model::LaunchButton::CurrentChannel,
                &options,
                &calls(None, false),
                100.0,
                now
            )
            .is_none()
        );
        assert!(c.is_watching());
        let late = now + Duration::from_secs(600);
        let token = due(&mut scheduler, &backend, late);
        assert!(
            c.drain_due(&mut scheduler, token, &calls(None, false), 600000.0, late)
                .unwrap()
                .alert
                .is_none()
        );
        assert!(!c.is_watching());
        assert!(backend.borrow().active.is_some()); // Other consumer's deadline survives.
        scheduler.stop(other, late).unwrap();
        assert!(backend.borrow().active.is_none());
    }
    #[test]
    fn failed_wake_arm_keeps_one_owned_open_request_and_explicit_recovery_does_not_rearm_watch() {
        let now = Instant::now();
        let (mut scheduler, backend) = scheduler();
        backend.borrow_mut().unavailable = true;
        let mut c = Coordinator::default();
        let options = model::Options::default();
        let panel = panel_snapshot(&model::Hub::default(), &options, None);
        let launch = c
            .launch(
                &mut scheduler,
                &panel,
                model::LaunchButton::DiscordWeb,
                &options,
                &calls(Some("22"), true),
                0.0,
                now,
            )
            .unwrap();
        assert_eq!(launch.external.url, model::WEB_URL);
        assert!(launch.scheduling.is_err());
        assert!(c.is_watching());
        backend.borrow_mut().unavailable = false;
        c.refresh(&mut scheduler, now + Duration::from_secs(2))
            .unwrap();
        let token = scheduler
            .drain_due()
            .into_iter()
            .find(|t| t.consumer() == Consumer::MultiCallCompanion)
            .unwrap();
        let tick = c
            .drain_due(
                &mut scheduler,
                token,
                &calls(None, false),
                600000.0,
                now + Duration::from_secs(2),
            )
            .unwrap();
        assert!(tick.alert.is_none());
        assert!(!c.is_watching());
        assert!(backend.borrow().active.is_none());
        assert!(!available());
    }
}
