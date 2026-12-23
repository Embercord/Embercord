//! One owned updater status across native pages. The verified UI thread consumes completions.
//! Installed requests need a trusted account scope. Background admission also uses the shared timer.

use crate::{
    shared_ui_deadlines::DeadlineScheduler,
    shared_ui_timer::{self, Consumer, DeadlineToken, OwnerToken},
    update_task::{
        self, ActiveUpdateScope, Completion, Operation, Request, Source, StartOutcome, TaskResult,
    },
};
use embercord_core::{
    Profile,
    platform_settings::UpdateMode,
    release_manifest::{self, Channel, Version},
    release_store::{self, ReleaseRef},
    release_transaction::{DownloadError, StageOutcome, UpdateTrigger},
    release_update::{CheckOutcome, UpdateOutcome},
    runtime_selection::{RunningRelease, RunningReleaseError},
    update_cooldown::CADENCE,
};
use std::{
    io::ErrorKind,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::Foundation::{
    ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL, ERROR_SHARING_VIOLATION,
};

// Caller policy, not a claim that any hosted release is configured or accepted within these limits.
const DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const FIRST_WAKE: Duration = Duration::from_millis(1);
const SCOPE_WAIT_DETAIL: &str =
    "Checking for and downloading updates requires a verified active account and installation.";

fn development_build() -> bool {
    cfg!(feature = "native-development-hooks") || env!("CARGO_PKG_VERSION").ends_with("-dev")
}

fn configured_source() -> Option<Source> {
    embercord_core::release_update::production_source().map(|source| Source {
        feed_url: source.feed_url.to_owned(),
        keys: source.keys.clone(),
    })
}

pub fn source_configured() -> bool {
    embercord_core::release_update::production_source()
        .is_some_and(|source| source.keys.is_configured())
}

fn installed_scope_required() -> bool {
    source_configured() && !development_build()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    Start,
    Operation,
    StorageFull,
    FilesInUse,
    Host,
    Worker,
    Clock,
    Cooldown,
    Connection,
    Busy,
    NotYetValid,
    Incompatible,
    Rejected,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Restart {
    Unavailable,
    Offered(u64),
    Requested(u64),
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NoticeKind {
    Available,
    Restart,
    Completion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoticeAction {
    Download,
    Restart,
}

pub(crate) struct Notice {
    pub id: u64,
    pub body: String,
    pub action: Option<NoticeAction>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Build {
    version: Version,
    sequence: u64,
    channel: Channel,
}
impl Build {
    fn of(release: &ReleaseRef) -> Self {
        let metadata = &release.metadata;
        Self {
            version: metadata.version,
            sequence: metadata.sequence,
            channel: metadata.channel,
        }
    }

    fn version(self) -> String {
        let Version {
            major,
            minor,
            patch,
        } = self.version;
        // Users see the public version only, e.g. 0.1.0-experimental. The sequence stays internal.
        let suffix = match self.channel {
            Channel::Stable => "",
            Channel::Experimental => "-experimental",
            Channel::Preview => "-preview",
            Channel::Beta => "-beta",
            Channel::Dev => "-dev",
        };
        format!("{major}.{minor}.{patch}{suffix}")
    }

    fn channel(self) -> &'static str {
        match self.channel {
            Channel::Experimental => "Experimental",
            Channel::Stable => "Stable",
            Channel::Preview => "Preview",
            Channel::Beta => "Beta",
            Channel::Dev => "Development",
        }
    }
}
enum Status {
    Ready,
    Unconfigured,
    WaitingForScope,
    PreferencesUnavailable,
    AutomaticDisabled,
    DevelopmentPinned,
    Running,
    Cancelling,
    Cancelled,
    Current,
    Available {
        release: ReleaseRef,
        trigger: UpdateTrigger,
    },
    CandidateChanged,
    ReleasePinned(Option<UpdateTrigger>),
    Staged {
        release: ReleaseRef,
        generation: u64,
        trigger: Option<UpdateTrigger>,
        restart: Restart,
    },
    Pending,
    RecoveryRequired,
    Repair,
    Failed(Failure),
}
struct State {
    status: Status,
    preferences: Option<Result<UpdateMode, ()>>,
    published_preferences: bool,
    startup_pending: bool,
    startup_presented: bool,
    startup_preferences_seen: bool,
    automatic_ready: bool,
    parent_commit_settled: bool,
    in_flight: Option<Operation>,
    discard_background_check: bool,
    discard_previous_scope: bool,
    active_scope: Option<ActiveUpdateScope>,
    next_check: Option<Instant>,
    timer_owner: Option<OwnerToken>,
    timer_cleanup_pending: bool,
    schedule_changed: bool,
    deadline: Option<DeadlineToken>,
    completion_notice: Option<String>,
    completion_notice_suppressed: bool,
    installed: Option<Build>,
    notice: Option<(u64, NoticeKind)>,
    next_notice: u64,
    dismissed_available: Option<ReleaseRef>,
}
impl State {
    const fn new() -> Self {
        Self {
            status: Status::Unconfigured,
            preferences: None,
            published_preferences: false,
            startup_pending: false,
            startup_presented: false,
            startup_preferences_seen: false,
            automatic_ready: true,
            parent_commit_settled: false,
            in_flight: None,
            discard_background_check: false,
            discard_previous_scope: false,
            active_scope: None,
            next_check: None,
            timer_owner: None,
            timer_cleanup_pending: false,
            schedule_changed: false,
            deadline: None,
            completion_notice: None,
            completion_notice_suppressed: false,
            installed: None,
            notice: None,
            next_notice: 0,
            dismissed_available: None,
        }
    }
    fn startup_preferences(
        &mut self,
        preferences: Result<UpdateMode, ()>,
        parent_commit_required: bool,
    ) {
        self.startup_preferences_seen = true;
        self.schedule_changed = true;
        // The parent callback may already have settled this startup attempt. A delayed or
        // repeated profile publication must not close a confirmed gate or reopen a failed one.
        if !self.parent_commit_settled {
            self.automatic_ready = !parent_commit_required;
            if !self.automatic_ready && !self.startup_presented {
                self.status = Status::Pending;
            }
        }
        // A later successful load/save/import can precede this startup callback. Never replace it
        // with an older startup read that could re-authorize automatic traffic after opt-out.
        if !self.published_preferences {
            self.preferences = Some(preferences);
        }
        if !self.startup_presented {
            self.startup_pending = true;
        }
    }
    fn publish_preferences(&mut self, preferences: Result<UpdateMode, ()>) -> bool {
        if matches!(self.status, Status::PreferencesUnavailable) && preferences.is_ok() {
            self.status = status_for_preferences(preferences);
        }
        if self.preferences != Some(preferences) {
            self.deadline = None;
            self.schedule_changed = true;
        }
        self.preferences = Some(preferences);
        self.published_preferences = true;
        if preferences != Ok(UpdateMode::Automatic) {
            // Suppress immediately, even if opt-in is saved again before the next UI drain.
            // There is one startup completion per process; a claim still being computed must
            // not revive it either. A later update completes in a fresh process with fresh State.
            self.completion_notice_suppressed = true;
            self.completion_notice = None;
            self.clear_notice(NoticeKind::Completion);
        }
        if preferences != Ok(UpdateMode::NotifyOnly)
            && matches!(
                self.status,
                Status::Available {
                    trigger: UpdateTrigger::Automatic,
                    ..
                }
            )
        {
            self.status = Status::Ready;
            self.clear_notice(NoticeKind::Available);
        }
        if let Status::Staged {
            trigger, restart, ..
        } = &mut self.status
            && !restart_allowed(Some(preferences), *trigger)
        {
            *restart = Restart::Unavailable;
            self.clear_notice(NoticeKind::Restart);
        }
        let cancel = self.in_flight.as_ref().is_some_and(|operation| {
            operation.trigger() == UpdateTrigger::Automatic
                && !preferences.is_ok_and(|mode| operation.allowed(mode))
        });
        if cancel && self.in_flight.as_ref().is_some_and(Operation::is_check) {
            self.discard_background_check = true;
        }
        cancel
    }
    fn take_startup_mode(&mut self) -> Option<Result<UpdateMode, ()>> {
        if !self.automatic_ready || !self.startup_pending || self.startup_presented {
            return None;
        }
        self.startup_pending = false;
        self.startup_presented = true;
        Some(self.preferences.unwrap_or(Err(())))
    }
    // Resolving a staged installation again reports a pending store. Preserve
    // the precise next-launch result until restart or an actual scope change.
    fn can_check(&self) -> bool {
        self.in_flight.is_none() && !matches!(self.status, Status::Staged { .. })
    }
    fn waiting_for_scope(&self, required: bool) -> bool {
        required && self.active_scope.is_none()
    }
    fn background_mode(&self, configured: bool) -> Option<UpdateMode> {
        if !self.startup_preferences_seen
            || !self.automatic_ready
            || !configured
            || self.active_scope.is_none()
            || !self.can_check()
        {
            return None;
        }
        self.preferences?
            .ok()
            .filter(|mode| *mode != UpdateMode::Manual)
    }

    fn set_active_scope(&mut self, scope: Option<ActiveUpdateScope>) -> Option<bool> {
        if self.active_scope == scope {
            return None;
        }
        // A manual download or offer belongs to the same account as its check.
        // Discard completed work even when it is already waiting in the task slot.
        let cancel = self.in_flight.is_some();
        if self.active_scope.is_some() {
            self.completion_notice = None;
            self.notice = None;
        }
        self.dismissed_available = None;
        if matches!(
            self.status,
            Status::Current
                | Status::WaitingForScope
                | Status::Available { .. }
                | Status::Staged { .. }
                | Status::CandidateChanged
                | Status::ReleasePinned(_)
                | Status::Cancelled
                | Status::Failed(_)
        ) {
            self.status = Status::Ready;
        }
        self.active_scope = scope;
        self.schedule_changed = true;
        self.next_check = None;
        self.deadline = None;
        self.discard_previous_scope |= cancel;
        Some(cancel)
    }

    fn refresh_schedule(
        &mut self,
        scheduler: &mut dyn DeadlineScheduler,
        now: Instant,
        configured: bool,
    ) -> Result<(), shared_ui_timer::Error> {
        if self.timer_cleanup_pending {
            scheduler.refresh(now)?;
            self.timer_cleanup_pending = false;
        }
        if self.background_mode(configured).is_none() {
            self.deadline = None;
            if let Some(owner) = self.timer_owner.take() {
                // stop revokes the owner even when the native timer cannot be removed.
                let stopped = scheduler.stop(owner, now);
                self.timer_cleanup_pending = stopped.is_err();
                stopped?;
            }
        } else if self.deadline.is_none() {
            let owner = match self.timer_owner {
                Some(owner) => owner,
                None => {
                    let owner = scheduler.begin(Consumer::Updater, now)?;
                    self.timer_owner = Some(owner);
                    owner
                }
            };
            // Even when startup is immediately due, require a successful shared timer arm.
            let soon = now
                .checked_add(FIRST_WAKE)
                .ok_or(shared_ui_timer::Error::DeadlineOverflow)?;
            let target = self.next_check.map_or(soon, |next| next.max(soon));
            self.deadline = Some(scheduler.schedule_at(owner, target, now)?);
        }
        Ok(())
    }

    fn due_operation(
        &mut self,
        token: DeadlineToken,
        now: Instant,
        configured: bool,
    ) -> Option<(UpdateMode, Operation)> {
        if self.deadline != Some(token) {
            return None;
        }
        self.deadline = None;
        let mode = self.background_mode(configured)?;
        let operation = match mode {
            UpdateMode::Manual => return None,
            UpdateMode::NotifyOnly => Operation::Check(UpdateTrigger::Automatic),
            UpdateMode::Automatic => Operation::Automatic,
        };
        // A start/clock error falls back to the normal cadence. The accepted worker can
        // supply an earlier persisted backoff or a new regular deadline.
        self.next_check = now.checked_add(CADENCE);
        Some((mode, operation))
    }

    fn inline_completion(&self) -> Option<&str> {
        if self.preferences == Some(Ok(UpdateMode::Automatic)) {
            self.completion_notice.as_deref()
        } else {
            None
        }
    }

    fn new_notice(&mut self, kind: NoticeKind) -> Option<u64> {
        let id = self.next_notice.checked_add(1)?;
        self.next_notice = id;
        self.notice = Some((id, kind));
        Some(id)
    }

    fn clear_notice(&mut self, kind: NoticeKind) {
        if self.notice.is_some_and(|(_, current)| current == kind) {
            self.notice = None;
        }
    }

    fn notice(&self) -> Option<Notice> {
        self.active_scope.as_ref()?;
        let (id, kind) = self.notice?;
        let (body, action) = match (kind, &self.status) {
            (NoticeKind::Available, _) => (
                format!(
                    "Embercord {} is available.",
                    Build::of(self.available_notice_release(id)?).version()
                ),
                Some(NoticeAction::Download),
            ),
            (
                NoticeKind::Restart,
                Status::Staged {
                    restart: Restart::Offered(current),
                    trigger,
                    ..
                },
            ) if *current == id && restart_allowed(self.preferences, *trigger) => (
                "Embercord updated. Click to restart Discord.".to_owned(),
                Some(NoticeAction::Restart),
            ),
            (NoticeKind::Completion, _) => (self.inline_completion()?.to_owned(), None),
            _ => return None,
        };
        Some(Notice { id, body, action })
    }

    fn available_notice_release(&self, id: u64) -> Option<&ReleaseRef> {
        self.active_scope.as_ref()?;
        if self.notice != Some((id, NoticeKind::Available))
            || self.preferences != Some(Ok(UpdateMode::NotifyOnly))
        {
            return None;
        }
        match &self.status {
            Status::Available {
                release,
                trigger: UpdateTrigger::Automatic,
            } => Some(release),
            _ => None,
        }
    }

    fn dismiss(&mut self, id: u64) -> bool {
        if let Status::Staged { restart, .. } = &mut self.status
            && *restart == Restart::Offered(id)
            && self.notice == Some((id, NoticeKind::Restart))
        {
            // Invalidate both old button callbacks. Dismissal never requests a restart.
            // A *new* explicit click in Settings can still apply the staged release.
            *restart = if let Some(next) = self.next_notice.checked_add(1) {
                self.next_notice = next;
                Restart::Offered(next)
            } else {
                Restart::Unavailable
            };
            self.clear_notice(NoticeKind::Restart);
            return true;
        }
        let Some((current, kind)) = self.notice else {
            return false;
        };
        if current != id {
            return false;
        }
        match kind {
            NoticeKind::Available => {
                let Status::Available { release, .. } = &self.status else {
                    return false;
                };
                self.dismissed_available = Some(release.clone());
            }
            NoticeKind::Completion => self.completion_notice = None,
            NoticeKind::Restart => return false,
        }
        self.notice = None;
        true
    }

    fn request_restart(&mut self, id: u64) -> Option<(ReleaseRef, u64, ActiveUpdateScope)> {
        let scope = self.active_scope.as_ref()?;
        let Status::Staged {
            release,
            generation,
            trigger,
            restart,
        } = &mut self.status
        else {
            return None;
        };
        if *restart != Restart::Offered(id) || !restart_allowed(self.preferences, *trigger) {
            return None;
        }
        *restart = Restart::Requested(id);
        let request = (release.clone(), *generation, scope.clone());
        self.clear_notice(NoticeKind::Restart);
        Some(request)
    }

    fn restart_authorized(
        &self,
        release: &ReleaseRef,
        generation: u64,
        scope: &ActiveUpdateScope,
    ) -> bool {
        self.active_scope.as_ref() == Some(scope)
            && matches!(
                &self.status,
                Status::Staged {
                    release: staged,
                    generation: staged_generation,
                    trigger,
                    restart: Restart::Requested(_),
                } if staged == release && *staged_generation == generation
                    && restart_allowed(self.preferences, *trigger)
            )
    }

    fn restart_failed(&mut self, expected: Option<u64>) -> bool {
        if let Status::Staged { restart, .. } = &mut self.status
            && let Restart::Requested(current) = *restart
            && expected.is_none_or(|id| id == current)
        {
            *restart = Restart::Failed;
            return true;
        }
        false
    }
    fn parent_commit_confirmed(&mut self, notice: Option<String>) {
        self.schedule_changed = true;
        self.parent_commit_settled = true;
        self.automatic_ready = true;
        if let Some(notice) = notice.filter(|_| !self.completion_notice_suppressed) {
            self.completion_notice = Some(notice);
            self.new_notice(NoticeKind::Completion);
        }
    }
    fn parent_commit_unavailable(&mut self) {
        self.schedule_changed = true;
        self.parent_commit_settled = true;
        if !self.startup_presented && self.in_flight.is_none() {
            self.status = Status::Pending;
        }
        self.automatic_ready = false;
        self.startup_pending = false;
        self.startup_presented = true;
        self.deadline = None;
    }
    fn accepted(&mut self, operation: Operation) {
        self.schedule_changed = true;
        let trigger = operation.trigger();
        self.in_flight = Some(operation);
        self.discard_background_check = false;
        self.discard_previous_scope = false;
        self.clear_notice(NoticeKind::Available);
        if trigger == UpdateTrigger::Manual {
            self.status = Status::Running;
            // Keep the existing manual result if initialization publishes after this action.
            self.startup_presented = true;
            self.startup_pending = false;
            let now = Instant::now();
            if self.active_scope.is_some() && self.next_check.is_none_or(|next| next <= now) {
                self.next_check = now.checked_add(CADENCE);
                self.deadline = None;
            }
        }
    }
    fn finish_task(&mut self, result: TaskResult) {
        self.schedule_changed = true;
        if std::mem::take(&mut self.discard_previous_scope) {
            self.in_flight = None;
            self.discard_background_check = false;
            self.status = Status::Ready;
            return;
        }
        if let Some(next) = result.next_check {
            self.next_check = Some(next);
            self.deadline = None;
        }
        if let Some(release) = result.installed {
            self.installed = Some(Build::of(&release));
        }
        if let Some(completion) = result.completion {
            self.finish(completion);
        } else {
            // Merely reading an existing cooldown does not change the inline status.
            self.in_flight = None;
            self.discard_background_check = false;
            if matches!(self.status, Status::Cancelling) {
                self.status = Status::Cancelled;
            }
        }
    }
    fn finish(&mut self, completion: Completion) {
        let trigger = self.in_flight.take().as_ref().map(Operation::trigger);
        let cancelling = matches!(self.status, Status::Cancelling);
        if std::mem::take(&mut self.discard_background_check) {
            self.status = Status::Ready;
            return;
        }
        self.status = match completion {
            Completion::Checked(CheckOutcome::Unconfigured)
            | Completion::Finished(UpdateOutcome::Unconfigured) => Status::Unconfigured,
            Completion::Finished(UpdateOutcome::AutomaticUpdatesDisabled) => {
                Status::AutomaticDisabled
            }
            Completion::Checked(CheckOutcome::AlreadyCurrent)
            | Completion::Finished(UpdateOutcome::Staged(StageOutcome::AlreadyCurrent)) => {
                Status::Current
            }
            Completion::Checked(CheckOutcome::Available(release)) => match trigger {
                Some(trigger) => {
                    if trigger == UpdateTrigger::Automatic
                        && self.preferences == Some(Ok(UpdateMode::NotifyOnly))
                        && !cancelling
                        && self.dismissed_available.as_ref() != Some(&release)
                    {
                        self.new_notice(NoticeKind::Available);
                    }
                    Status::Available { release, trigger }
                }
                None => Status::Failed(Failure::Worker),
            },
            Completion::Finished(UpdateOutcome::CandidateChanged) => Status::CandidateChanged,
            Completion::Finished(UpdateOutcome::Staged(StageOutcome::PendingNextLaunch {
                release,
                generation,
            })) => {
                let restart = if !cancelling
                    && self.active_scope.is_some()
                    && restart_allowed(self.preferences, trigger)
                {
                    self.new_notice(NoticeKind::Restart)
                        .map_or(Restart::Unavailable, Restart::Offered)
                } else {
                    Restart::Unavailable
                };
                Status::Staged {
                    release,
                    generation,
                    trigger,
                    restart,
                }
            }
            Completion::DevelopmentPinned => Status::DevelopmentPinned,
            Completion::Cancelled => Status::Cancelled,
            Completion::WorkerFailed => Status::Failed(Failure::Worker),
            Completion::ScopeUnavailable if self.active_scope.is_none() => Status::WaitingForScope,
            Completion::ScopeUnavailable => Status::Failed(Failure::Host),
            Completion::CooldownUnavailable => Status::Failed(Failure::Cooldown),
            Completion::ClockUnavailable => Status::Failed(Failure::Clock),
            Completion::Failed(DownloadError::Store(release_store::Error::Io(error))) => {
                let failure = match error.raw_os_error().map(|code| code as u32) {
                    Some(ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL) => Failure::StorageFull,
                    Some(ERROR_SHARING_VIOLATION) => Failure::FilesInUse,
                    _ if error.kind() == ErrorKind::StorageFull => Failure::StorageFull,
                    _ => Failure::Operation,
                };
                Status::Failed(failure)
            }
            Completion::Failed(DownloadError::Store(release_store::Error::RecoveryRequired)) => {
                Status::RecoveryRequired
            }
            Completion::Failed(DownloadError::Store(release_store::Error::FailedReleasePinned)) => {
                Status::ReleasePinned(trigger)
            }
            Completion::Failed(DownloadError::Store(release_store::Error::Busy)) => {
                Status::Failed(Failure::Busy)
            }
            Completion::Failed(DownloadError::Store(
                release_store::Error::BootstrapUpgradeRequired
                | release_store::Error::Manifest(release_manifest::Error::BootstrapTooOld),
            )) => Status::Repair,
            Completion::Failed(DownloadError::Store(release_store::Error::Manifest(
                release_manifest::Error::MetadataNotYetValid,
            ))) => Status::Failed(Failure::NotYetValid),
            Completion::Failed(DownloadError::Store(release_store::Error::Manifest(
                release_manifest::Error::WrongChannel
                | release_manifest::Error::WrongPlatform
                | release_manifest::Error::WrongAbi
                | release_manifest::Error::UnsupportedProtocol
                | release_manifest::Error::UnsupportedSettingsMigration
                | release_manifest::Error::WrongPhoenixBuild,
            ))) => Status::Failed(Failure::Incompatible),
            Completion::Failed(DownloadError::Store(
                release_store::Error::Authentication(_) | release_store::Error::Manifest(_),
            )) => Status::Failed(Failure::Rejected),
            Completion::Failed(DownloadError::Transport(
                embercord_core::release_transport::Error::Network
                | embercord_core::release_transport::Error::DeadlineExceeded,
            )) => Status::Failed(Failure::Connection),
            Completion::Failed(_) => Status::Failed(Failure::Operation),
            Completion::HostUnavailable(crate::update_host::HostUnavailable::Release(error)) => {
                match error {
                    RunningReleaseError::PendingOrRecoveryRequired => Status::RecoveryRequired,
                    RunningReleaseError::RepairRequired
                    | RunningReleaseError::LoadedRuntimeMismatch => Status::Repair,
                    RunningReleaseError::DevelopmentPinned => Status::DevelopmentPinned,
                    _ => Status::Failed(Failure::Host),
                }
            }
            Completion::HostUnavailable(_) => Status::Failed(Failure::Host),
        };
    }
    #[cfg(test)]
    fn view(&self, scope_required: bool) -> View {
        self.view_with_progress(scope_required, None)
    }

    fn render_view(
        &mut self,
        scope_required: bool,
        result: Option<TaskResult>,
        progress: Option<update_task::Progress>,
    ) -> View {
        if let Some(result) = result {
            self.finish_task(result);
        }
        self.view_with_progress(scope_required, progress)
    }

    fn view_with_progress(
        &self,
        scope_required: bool,
        progress: Option<update_task::Progress>,
    ) -> View {
        let waiting_for_scope = self.waiting_for_scope(scope_required);
        let status = if self.in_flight.is_some() && !matches!(self.status, Status::Cancelling) {
            &Status::Running
        } else if waiting_for_scope
            && matches!(
                self.status,
                // Before the first UI drain, even a configured build starts
                // with Unconfigured as a placeholder for startup preferences.
                Status::Unconfigured
                    | Status::Ready
                    | Status::Available { .. }
                    | Status::AutomaticDisabled
            )
        {
            &Status::WaitingForScope
        } else {
            &self.status
        };
        let (title, mut detail) = match status {
            Status::Ready => ("Ready to check for updates", String::new()),
            Status::WaitingForScope => ("Waiting for the active account", SCOPE_WAIT_DETAIL.into()),
            Status::Unconfigured => ("In-client updates unavailable", "This build has no configured release source. Use Embercord Setup to update this installation.".into()),
            Status::PreferencesUnavailable => ("Updater preferences unavailable", "The saved preferences could not be read or have an unsupported value. Nothing was requested.".into()),
            Status::AutomaticDisabled => ("Automatic updates are off", "Manual checks remain available when a release source is configured.".into()),
            Status::DevelopmentPinned => ("Development build stays pinned", "This local build is pinned. No configured release source is available.".into()),
            Status::Running => match progress {
                Some(update_task::Progress::Downloading) => ("Downloading and verifying update", "Embercord will stage the update once verification finishes.".into()),
                _ => ("Checking for updates", "Embercord is checking for a compatible release.".into()),
            },
            Status::Cancelling => ("Cancellation requested", "Waiting for cancellation. An update already staged can still be reported as staged.".into()),
            Status::Cancelled => ("Update operation cancelled", String::new()),
            Status::Current => ("You're up to date", "The release check found no newer version.".into()),
            Status::Available { release, .. } => {
                ("Update available", format!("Embercord {} is available to download.", Build::of(release).version()))
            }
            Status::CandidateChanged => ("Release changed", "Check for updates again to see the currently available release.".into()),
            Status::ReleasePinned(trigger) => {
                let detail = match trigger {
                    Some(UpdateTrigger::Manual) => "Check for updates again when a newer release is available.",
                    _ => "Select Check for updates to check manually.",
                };
                ("Release blocked", detail.into())
            }
            Status::Staged { release, restart, .. } => {
                let version = Build::of(release).version();
                match restart {
                    Restart::Offered(_) => ("Update ready", format!("Restart Discord to apply Embercord {version}.")),
                    Restart::Requested(_) => ("Restart requested", format!("Embercord {version} is ready. Waiting for Discord to close.")),
                    Restart::Failed => ("Could not restart Discord", format!("Embercord {version} is staged. Choose Quit Discord from the tray, then open Embercord from Start.")),
                    _ => ("Update staged", format!("Embercord {version} is staged for the next normal start.")),
                }
            }
            Status::Pending => ("Update pending", "Try checking again after startup or a normal restart. Use Setup → Repair if startup could not finish.".into()),
            Status::RecoveryRequired => ("Updates blocked", "Restart Embercord and select Check for updates. If Embercord cannot start or updates are still blocked, use Setup → Repair.".into()),
            Status::Repair => ("Installation needs repair", "Run Embercord Setup and choose Repair before updating this runtime.".into()),
            Status::Failed(Failure::StorageFull) => ("Disk full", "Free space on the drive where Embercord is installed. Restart Embercord and select Check for updates. If Embercord cannot start, use Setup → Repair.".into()),
            Status::Failed(Failure::FilesInUse) => ("Embercord files in use", "Close Embercord and any other app using its installation files. Reopen Embercord and select Check for updates. If the problem persists, use Setup → Repair.".into()),
            Status::Failed(Failure::Host) => ("Installed runtime unavailable", "Could not verify this runtime and launcher support for updating.".into()),
            Status::Failed(Failure::Cooldown) => ("Automatic update check unavailable", "Could not read or save the local update cooldown. You can still check for updates manually.".into()),
            Status::Failed(Failure::Clock) => ("Update check unavailable", "Could not read the current time. Try again.".into()),
            Status::Failed(Failure::Connection) => ("Could not reach the update server", "Check your internet connection and try again.".into()),
            Status::Failed(Failure::Busy) => ("Another release operation is in progress", "When it finishes, check again.".into()),
            Status::Failed(Failure::NotYetValid) => ("Release unavailable", "The release information is dated later than this PC's clock. Check your system clock and try again.".into()),
            Status::Failed(Failure::Incompatible) => ("Update is incompatible", "Keep using the installed version and check again when a compatible update is available.".into()),
            Status::Failed(Failure::Rejected) => ("Update verification failed", "Embercord kept the installed version. Check again or use Setup → Repair if the problem persists.".into()),
            Status::Failed(_) => ("Update operation failed", "Could not check or stage the update. Try again; use Setup → Repair if the problem persists.".into()),
        };
        if waiting_for_scope
            && self.in_flight.is_none()
            && !matches!(status, Status::WaitingForScope)
        {
            if !detail.is_empty() {
                detail.push(' ');
            }
            detail.push_str(SCOPE_WAIT_DETAIL);
        }
        View {
            title,
            detail,
            waiting_for_scope,
            active: self.in_flight.is_some(),
            can_save_manual: self.can_check(),
            can_check: self.can_check() && !waiting_for_scope,
            cancelling: matches!(self.status, Status::Cancelling),
            installed_version: self
                .installed
                .map_or_else(|| env!("CARGO_PKG_VERSION").to_owned(), Build::version),
            channel: self.installed.map_or("Experimental", Build::channel),
            retry: matches!(
                status,
                Status::Failed(_) | Status::CandidateChanged | Status::Cancelled
            ),
            restart_notice_visible: matches!(self.notice, Some((_, NoticeKind::Restart))),
            restart_offer: match status {
                Status::Staged {
                    restart: Restart::Offered(id),
                    ..
                } if !waiting_for_scope => Some(*id),
                _ => None,
            },
            available_manifest_sha256: match &self.status {
                Status::Available { release, .. } if !waiting_for_scope => {
                    Some(release.manifest_sha256.clone())
                }
                _ => None,
            },
            completion_notice: self.inline_completion().map(str::to_owned),
            completion_offer: self.notice.and_then(|(id, kind)| {
                (kind == NoticeKind::Completion && self.inline_completion().is_some()).then_some(id)
            }),
        }
    }
}

fn restart_allowed(
    preferences: Option<Result<UpdateMode, ()>>,
    trigger: Option<UpdateTrigger>,
) -> bool {
    matches!(
        (preferences, trigger),
        (
            Some(Ok(UpdateMode::Automatic)),
            Some(UpdateTrigger::Automatic)
        ) | (Some(Ok(_)), Some(UpdateTrigger::Manual))
    )
}

static STATE: Mutex<State> = Mutex::new(State::new());
static VIEW_REVISION: AtomicU64 = AtomicU64::new(0);

pub(crate) fn view_revision() -> u64 {
    VIEW_REVISION.load(Ordering::Acquire)
}

/// Publish a visual change before waking the existing UI queue. The verified Settings
/// owner uses the revision to invalidate cached content once after that wake.
pub(crate) fn request_redraw() {
    VIEW_REVISION.fetch_add(1, Ordering::Release);
    crate::refresh::redraw();
}

pub struct View {
    pub title: &'static str,
    pub detail: String,
    pub waiting_for_scope: bool,
    pub active: bool,
    pub can_save_manual: bool,
    pub can_check: bool,
    pub cancelling: bool,
    pub installed_version: String,
    pub channel: &'static str,
    pub retry: bool,
    pub restart_notice_visible: bool,
    pub restart_offer: Option<u64>,
    pub available_manifest_sha256: Option<String>,
    pub completion_notice: Option<String>,
    pub completion_offer: Option<u64>,
}
/// The selected Settings child can render while the parent remains cached.
/// Apply an already queued result before building its controls. Leave any
/// schedule change for the ordinary post-render queue with the shared timer.
pub(crate) fn view() -> View {
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    state.render_view(
        installed_scope_required(),
        update_task::take_result(),
        update_task::progress(),
    )
}

pub(crate) fn publish_installed_release(release: &ReleaseRef) {
    STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .installed = Some(Build::of(release));
    request_redraw();
}

pub(crate) fn notice() -> Option<Notice> {
    STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .notice()
}

pub(crate) fn dismiss(id: u64) -> bool {
    let changed = STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .dismiss(id);
    if changed {
        request_redraw();
    }
    changed
}

pub(crate) fn restart(id: u64) -> bool {
    let request = STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .request_restart(id);
    let Some((release, generation, scope)) = request else {
        return false;
    };
    if !crate::update_restart::start(release, generation, scope) {
        STATE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .restart_failed(Some(id));
    }
    request_redraw();
    true
}

pub(crate) fn restart_authorized(
    release: &ReleaseRef,
    generation: u64,
    scope: &ActiveUpdateScope,
) -> bool {
    STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .restart_authorized(release, generation, scope)
}

pub fn sidebar_label() -> &'static str {
    let state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    match state.status {
        Status::Available { .. } => "Updater · Update available",
        Status::Staged { .. } => "Updater · Update staged",
        _ if state.inline_completion().is_some() => "Updater · Updated",
        _ => "Updater",
    }
}

/// Publish from the existing initial profile read only, including an explicit read/decode failure.
/// This publishes startup status for the verified UI queue and authorizes no unscoped work.
pub fn startup_preferences(preferences: Result<UpdateMode, ()>) {
    {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        state.startup_preferences(preferences, crate::startup_commit::required());
    }
    request_redraw();
}

/// Existing initialization thread only, after the parent's successful settled health commit.
/// The event orders work; authenticated installed identity and store state authorize a notice.
pub fn parent_commit_confirmed(
    descriptor: embercord_core::launch_commit::Descriptor,
    loaded: Option<&RunningRelease>,
) {
    let notice = finish_committed_update(&descriptor, loaded);
    {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        state.parent_commit_confirmed(notice);
    }
    request_redraw();
}

/// Do not turn a missing/timed-out acknowledgement into repeated automatic retries.
pub fn parent_commit_unavailable() {
    {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        state.parent_commit_unavailable();
    }
    request_redraw();
}

fn finish_committed_update(
    descriptor: &embercord_core::launch_commit::Descriptor,
    loaded: Option<&RunningRelease>,
) -> Option<String> {
    // No configuration means no image hashing, profile read, store access or server request.
    let source = configured_source()?;
    if !source.keys.is_configured() {
        return None;
    }
    let loaded = loaded?;
    if loaded.release().metadata.release_id != descriptor.release_id() {
        return None;
    }
    let preferences = embercord_core::data_directory()
        .ok()
        .and_then(|dir| Profile::load_existing(&dir.join("profile.json")).ok())
        .and_then(|profile| profile.platform.update_mode().ok())
        .map(UpdateMode::release_preferences);
    let mut store = embercord_core::release_store::ReleaseStore::open(loaded.root()).ok()?;
    let notification = store
        .claim_completion(
            &source.keys,
            loaded.release(),
            descriptor.generation(),
            descriptor.attempt_id(),
            preferences,
        )
        .ok()?;
    // The writer still holds this exact acknowledged attempt. A later
    // healthy start can reconcile an interrupted settings write.
    if let Err(error) = crate::config::commit_catalog() {
        if embercord_core::catalog_activation::package_collision(&error) {
            return Some(embercord_core::catalog_activation::PACKAGE_COLLISION.into());
        }
        return Some(
            "Plugin setup could not finish. Embercord will retry on the next launch.".into(),
        );
    }
    // Same existing init thread, only after exact settled health/attempt authentication. Cleanup
    // is optional and bounded; it cannot invalidate a notice or change active/replay state.
    let _ = store.prune_stale_releases(
        &source.keys,
        loaded,
        &embercord_core::release_store::PruneBudget {
            max_entries: 64,
            // Three rollback slots plus a stale candidate after a skipped release.
            max_candidates: 4,
            max_deletions: 9,
            max_verified_bytes: 64 * 1024 * 1024,
        },
    );
    let notification = notification?;
    Some(format!(
        "Embercord updated to {}",
        Build::of(&notification.release).version()
    ))
}
/// A crash after release acknowledgement may precede the catalog commit.
/// Only inspect the loaded release on a ready, settled start with work left.
pub(crate) fn reconcile_activated_catalog(loaded: Option<&RunningRelease>) {
    if !crate::config::catalog_pending() {
        return;
    }
    let Some(source) = configured_source() else {
        return;
    };
    let Some(loaded) = loaded else {
        return;
    };
    if let Ok(_writer) =
        embercord_core::release_store::ReleaseStore::for_healthy_release(&source.keys, loaded)
    {
        let _ = crate::config::commit_catalog();
    }
}
pub fn preferences_changed(profile: &Profile) {
    publish_preferences(profile.platform.update_mode().map_err(|_| ()));
}
pub fn preferences_unavailable() {
    publish_preferences(Err(()));
}
fn publish_preferences(preferences: Result<UpdateMode, ()>) {
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    let changed = state.preferences != Some(preferences);
    let cancel = state.publish_preferences(preferences);
    if cancel {
        request_cancel(&mut state);
    }
    drop(state);
    if changed || cancel {
        request_redraw();
    }
}

fn drain_completion(state: &mut State) -> bool {
    let Some(result) = update_task::take_result() else {
        return false;
    };
    state.finish_task(result);
    true
}
fn submit(state: &mut State, operation: Operation, preferences: Result<UpdateMode, ()>) -> bool {
    if !state.can_check()
        || state.waiting_for_scope(installed_scope_required())
        || update_task::is_active()
    {
        return false; // Preserve the accepted request's intent/result, including queued completion.
    }
    let Ok(preferences) = preferences else {
        state.status = Status::PreferencesUnavailable;
        return true;
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        state.status = Status::Failed(Failure::Clock);
        return true;
    };
    let mut request = Request::installed(
        configured_source(),
        operation.clone(),
        preferences,
        now.as_secs(),
        development_build(),
        DOWNLOAD_BYTES,
        DOWNLOAD_TIMEOUT,
    );
    if let Some(scope) = &state.active_scope {
        request = request.with_scope(scope.clone());
    }
    match update_task::start(request) {
        Ok(StartOutcome::Accepted) => {
            state.accepted(operation);
            true
        }
        Ok(StartOutcome::AlreadyRunning) => false,
        Err(_) => {
            state.status = Status::Failed(Failure::Start);
            true
        }
    }
}
/// UI action supplies actual successfully loaded preferences, never a fallback-default profile.
pub fn check(preferences: Result<UpdateMode, ()>) {
    {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        drain_completion(&mut state);
        // A manual action uses its authorized App snapshot without republishing it as newer
        // automatic authority after a concurrent committed preference change.
        submit(
            &mut state,
            Operation::Check(UpdateTrigger::Manual),
            preferences,
        );
        drain_completion(&mut state); // Dormant requests may finish without a worker.
    }
    request_redraw();
}

pub fn download(expected_manifest_sha256: &str, preferences: Result<UpdateMode, ()>) {
    {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        drain_completion(&mut state);
        if let Status::Available { release, .. } = &state.status
            && release.manifest_sha256 == expected_manifest_sha256
        {
            let operation = Operation::Download(release.clone());
            submit(&mut state, operation, preferences);
            drain_completion(&mut state);
        }
    }
    request_redraw();
}

/// A Workspace notice authorizes a download only while its exact account, offer and
/// saved Notify-only mode are still current. The worker rechecks that signed candidate.
#[cfg(target_arch = "x86_64")]
pub(crate) fn download_from_notice(id: u64) -> bool {
    let (accepted, changed) = {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = drain_completion(&mut state);
        let operation = state
            .available_notice_release(id)
            .cloned()
            .map(Operation::Download);
        let accepted = operation
            .is_some_and(|operation| submit(&mut state, operation, Ok(UpdateMode::NotifyOnly)));
        let completed = drain_completion(&mut state);
        (accepted, changed || completed)
    };
    if accepted || changed {
        request_redraw();
    }
    accepted
}
fn request_cancel(state: &mut State) -> bool {
    if !update_task::cancel() {
        return false;
    }
    if state.in_flight.is_some() {
        state.status = Status::Cancelling;
    }
    true
}
pub fn cancel() {
    {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        drain_completion(&mut state);
        request_cancel(&mut state);
        drain_completion(&mut state);
    }
    request_redraw();
}
/// Publish synchronously from the trusted owner when the active update scope changes. Clear
/// on account loss and before replacing an account's update root. No timer or request starts here.
pub(crate) fn set_active_update_scope(scope: Option<ActiveUpdateScope>) {
    {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(cancel) = state.set_active_scope(scope) else {
            return;
        };
        if cancel {
            request_cancel(&mut state);
        }
    }
    request_redraw();
}

/// Called on the verified UI thread with its one shared timer after account, preference,
/// startup and completion events. A timer backend and active scope must both be available.
pub(crate) fn refresh_background_schedule(
    scheduler: &mut dyn DeadlineScheduler,
    now: Instant,
) -> Result<(), shared_ui_timer::Error> {
    STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .refresh_schedule(scheduler, now, source_configured() && !development_build())
}

/// Route only tokens from the shared scheduler's due drain on the verified UI owner.
pub(crate) fn background_due(token: DeadlineToken, now: Instant) {
    let changed = {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        let mut changed = drain_completion(&mut state);
        if let Some((mode, operation)) =
            state.due_operation(token, now, source_configured() && !development_build())
        {
            changed |= submit(&mut state, operation, Ok(mode));
            changed |= drain_completion(&mut state);
        }
        changed
    };
    if changed {
        request_redraw();
    }
}

fn status_for_preferences(preferences: Result<UpdateMode, ()>) -> Status {
    match preferences {
        Err(()) => Status::PreferencesUnavailable,
        Ok(mode) if mode != UpdateMode::Manual && development_build() => Status::DevelopmentPinned,
        Ok(_) if !source_configured() => Status::Unconfigured,
        Ok(_) => Status::Ready,
    }
}

/// Called on every existing verified UI drain, regardless of which settings tab is selected.
pub fn drain() -> bool {
    let (changed, schedule) = {
        // Serialize latest preferences, TaskSlot admission, intent and result consumption. A
        // publisher cancels that exact accepted auto task, never an unrecorded/later manual task.
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        let mut changed = drain_completion(&mut state);
        if crate::update_restart::take_failure() {
            changed |= state.restart_failed(None);
        }
        if let Some(mode) = state.take_startup_mode() {
            state.status = status_for_preferences(mode);
            changed = true;
        }
        let schedule = std::mem::take(&mut state.schedule_changed)
            && (state.timer_owner.is_some()
                || state.timer_cleanup_pending
                || (state.active_scope.is_some() && !development_build() && source_configured()));
        (changed, schedule)
    };
    if changed {
        request_redraw();
    }
    schedule
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_ui_timer::{Scheduler, TimerBackend};
    use embercord_core::release_manifest::{Channel, ReleaseMetadata, Version};
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct Backend {
        next_id: usize,
        fail_kill_once: Option<usize>,
        kill_attempts: Rc<RefCell<Vec<usize>>>,
    }

    impl TimerBackend for Backend {
        fn set_timer(&mut self, _: u32) -> Result<usize, shared_ui_timer::BackendError> {
            self.next_id += 1;
            Ok(self.next_id)
        }

        fn kill_timer(&mut self, id: usize) -> Result<(), shared_ui_timer::BackendError> {
            self.kill_attempts.borrow_mut().push(id);
            if self.fail_kill_once == Some(id) {
                self.fail_kill_once = None;
                return Err(shared_ui_timer::BackendError::KillFailed);
            }
            Ok(())
        }
    }

    #[test]
    fn background_deadlines_require_both_a_verified_wake_and_a_current_scope() {
        let root = std::env::temp_dir();
        let scope =
            |account| ActiveUpdateScope::new(root.join(account), root.join("release")).unwrap();
        let start = Instant::now();
        let mut state = State::new();
        let mut scheduler = Scheduler::new(Backend::default());
        state.startup_preferences(Ok(UpdateMode::NotifyOnly), true);
        state.refresh_schedule(&mut scheduler, start, true).unwrap();
        assert!(state.deadline.is_none());
        state.parent_commit_confirmed(None);
        state.refresh_schedule(&mut scheduler, start, true).unwrap();
        assert!(state.deadline.is_none());
        assert_eq!(
            state.set_active_scope(Some(scope("local-account-one"))),
            Some(false)
        );
        let mut unavailable = Scheduler::new(shared_ui_timer::Unavailable);
        assert!(
            state
                .refresh_schedule(&mut unavailable, start, true)
                .is_err()
        );
        assert!(unavailable.drain_due().is_empty());
        // The real owner would retain its one scheduler; start a fresh test State for the fake.
        state.timer_owner = None;

        state.refresh_schedule(&mut scheduler, start, true).unwrap();
        let wake = start + FIRST_WAKE;
        scheduler.on_timer(1, wake).unwrap();
        let token = scheduler.drain_due().pop().unwrap();
        let (mode, operation) = state.due_operation(token, wake, true).unwrap();
        assert_eq!(mode, UpdateMode::NotifyOnly);
        assert!(matches!(
            operation,
            Operation::Check(UpdateTrigger::Automatic)
        ));
        assert!(state.due_operation(token, wake, true).is_none());
        state.accepted(operation);
        let next = wake + CADENCE;
        state.finish_task(TaskResult {
            installed: None,
            completion: None,
            next_check: Some(next),
        });
        state.refresh_schedule(&mut scheduler, wake, true).unwrap();
        scheduler
            .on_timer(2, next - Duration::from_secs(1))
            .unwrap();
        assert!(scheduler.drain_due().is_empty());
        scheduler.on_timer(2, next).unwrap();
        let old_scope_deadline = scheduler.drain_due().pop().unwrap();
        assert_eq!(
            state.set_active_scope(Some(scope("local-account-two"))),
            Some(false)
        );
        assert!(state.next_check.is_none());
        assert!(
            state
                .due_operation(old_scope_deadline, next, true)
                .is_none()
        );

        assert!(!state.publish_preferences(Ok(UpdateMode::Automatic)));
        state.refresh_schedule(&mut scheduler, next, true).unwrap();
        scheduler.on_timer(3, next + FIRST_WAKE).unwrap();
        let token = scheduler.drain_due().pop().unwrap();
        let (mode, operation) = state.due_operation(token, next + FIRST_WAKE, true).unwrap();
        assert_eq!(mode, UpdateMode::Automatic);
        assert!(matches!(operation, Operation::Automatic));
        state.accepted(operation);
        assert_eq!(state.set_active_scope(None), Some(true));
        state.finish_task(TaskResult {
            installed: None,
            completion: Some(Completion::Finished(UpdateOutcome::Staged(
                StageOutcome::AlreadyCurrent,
            ))),
            next_check: Some(next + CADENCE),
        });
        assert!(state.next_check.is_none());
        assert!(matches!(state.status, Status::Ready));

        assert_eq!(
            state.set_active_scope(Some(scope("local-account-two"))),
            Some(false)
        );
        state.refresh_schedule(&mut scheduler, next, true).unwrap();
        assert!(!state.publish_preferences(Ok(UpdateMode::Manual)));
        scheduler.on_timer(4, next + FIRST_WAKE).unwrap();
        let token = scheduler.drain_due().pop().unwrap();
        assert!(
            state
                .due_operation(token, next + FIRST_WAKE, true)
                .is_none()
        );
        assert!(Operation::Check(UpdateTrigger::Manual).allowed(UpdateMode::Manual));
        state.accepted(Operation::Check(UpdateTrigger::Manual));
        assert_eq!(state.set_active_scope(None), Some(true));
        state.finish_task(TaskResult {
            installed: None,
            completion: Some(Completion::Checked(CheckOutcome::AlreadyCurrent)),
            next_check: None,
        });
        assert!(matches!(state.status, Status::Ready));
        assert!(state.in_flight.is_none());
    }

    #[test]
    fn background_scope_revocation_retries_failed_timer_cleanup() {
        let root = std::env::temp_dir();
        let scope =
            |account| ActiveUpdateScope::new(root.join(account), root.join("release")).unwrap();
        let start = Instant::now();
        let mut state = State::new();
        state.startup_preferences(Ok(UpdateMode::NotifyOnly), false);
        assert_eq!(
            state.set_active_scope(Some(scope("local-account-one"))),
            Some(false)
        );
        let kill_attempts = Rc::new(RefCell::new(Vec::new()));
        let mut scheduler = Scheduler::new(Backend {
            fail_kill_once: Some(1),
            kill_attempts: Rc::clone(&kill_attempts),
            ..Backend::default()
        });
        state.refresh_schedule(&mut scheduler, start, true).unwrap();
        let old_deadline = state.deadline.unwrap();

        assert_eq!(state.set_active_scope(None), Some(false));
        assert_eq!(
            state.refresh_schedule(&mut scheduler, start, true),
            Err(shared_ui_timer::Error::Backend(
                shared_ui_timer::BackendError::KillFailed
            ))
        );
        assert_eq!(*kill_attempts.borrow(), [1]);
        let old_wake = start + FIRST_WAKE;
        assert!(state.due_operation(old_deadline, old_wake, true).is_none());
        assert!(scheduler.drain_due().is_empty());

        // A refresh while revoked must retry the exact pending OS cleanup.
        state.refresh_schedule(&mut scheduler, start, true).unwrap();
        assert_eq!(*kill_attempts.borrow(), [1, 1]);
        scheduler.on_timer(1, old_wake).unwrap();
        assert!(scheduler.drain_due().is_empty());

        assert_eq!(
            state.set_active_scope(Some(scope("local-account-two"))),
            Some(false)
        );
        state
            .refresh_schedule(&mut scheduler, old_wake, true)
            .unwrap();
        let fresh_deadline = state.deadline.unwrap();
        assert_ne!(fresh_deadline.owner(), old_deadline.owner());
        let fresh_wake = old_wake + FIRST_WAKE;
        scheduler.on_timer(1, fresh_wake).unwrap();
        assert!(scheduler.drain_due().is_empty());

        scheduler.on_timer(2, fresh_wake).unwrap();
        assert_eq!(scheduler.drain_due(), [fresh_deadline]);
        assert!(matches!(
            state.due_operation(fresh_deadline, fresh_wake, true),
            Some((
                UpdateMode::NotifyOnly,
                Operation::Check(UpdateTrigger::Automatic)
            ))
        ));
        assert!(
            state
                .due_operation(fresh_deadline, fresh_wake, true)
                .is_none()
        );
        assert_eq!(*kill_attempts.borrow(), [1, 1, 2]);
    }

    #[test]
    fn settled_parent_gate_and_inline_notice_follow_the_saved_mode() {
        let enabled = UpdateMode::Automatic;
        let mut confirmed = State::new();
        confirmed.parent_commit_confirmed(Some("Embercord updated".into()));
        assert!(confirmed.inline_completion().is_none());
        confirmed.startup_preferences(Ok(enabled), true);
        assert_eq!(confirmed.take_startup_mode(), Some(Ok(enabled)));
        assert!(confirmed.take_startup_mode().is_none());
        assert_ne!(confirmed.view(false).title, "Update pending");
        assert_eq!(
            confirmed.view(false).completion_notice.as_deref(),
            Some("Embercord updated")
        );
        assert_eq!(
            confirmed.view(false).completion_notice.as_deref(),
            Some("Embercord updated")
        );

        let mut unavailable = State::new();
        unavailable.parent_commit_unavailable();
        unavailable.startup_preferences(Ok(enabled), true);
        assert!(!unavailable.automatic_ready);
        assert!(unavailable.take_startup_mode().is_none());
        assert_eq!(unavailable.view(false).title, "Update pending");

        let mut opted_out = State::new();
        opted_out.startup_preferences(Ok(enabled), false);
        opted_out.parent_commit_confirmed(Some("Embercord updated".into()));
        assert!(opted_out.inline_completion().is_some());
        opted_out.publish_preferences(Ok(UpdateMode::NotifyOnly));
        // Both saves can precede a UI frame. Re-enabling must not revive the suppressed notice.
        opted_out.publish_preferences(Ok(enabled));
        assert!(opted_out.inline_completion().is_none());
        // The background claim can also finish after both saves have already happened.
        opted_out.parent_commit_confirmed(Some("Embercord updated".into()));
        assert!(opted_out.inline_completion().is_none());

        let mut invalid = State::new();
        invalid.startup_preferences(Ok(enabled), false);
        invalid.parent_commit_confirmed(Some("Embercord updated".into()));
        invalid.publish_preferences(Err(()));
        invalid.publish_preferences(Ok(enabled));
        assert!(invalid.inline_completion().is_none());
    }

    #[test]
    fn fresh_updater_replaces_only_the_unavailable_preference_status() {
        let mut state = State::new();
        state.startup_preferences(Err(()), false);
        state.status = status_for_preferences(state.take_startup_mode().unwrap());
        assert!(matches!(state.status, Status::PreferencesUnavailable));
        assert!(!state.publish_preferences(Ok(UpdateMode::Manual)));
        assert!(matches!(state.status, Status::Unconfigured | Status::Ready));
        assert!(state.in_flight.is_none());
        assert_eq!(state.background_mode(true), None);
        state.status = Status::CandidateChanged;
        state.publish_preferences(Ok(UpdateMode::Manual));
        assert!(matches!(state.status, Status::CandidateChanged));
    }

    #[test]
    fn owned_status_preserves_strict_preferences_intent_and_staged_result_without_completion_notice()
     {
        let enabled = UpdateMode::Automatic;
        let disabled = UpdateMode::Manual;
        let mut pending_commit = State::new();
        pending_commit.startup_preferences(Ok(enabled), true);
        assert!(pending_commit.take_startup_mode().is_none());
        pending_commit.publish_preferences(Ok(disabled));
        pending_commit.parent_commit_confirmed(None);
        assert_eq!(pending_commit.take_startup_mode(), Some(Ok(disabled)));
        assert!(pending_commit.take_startup_mode().is_none());

        let mut manual_before_commit = State::new();
        manual_before_commit.startup_preferences(Ok(enabled), true);
        manual_before_commit.accepted(Operation::Check(UpdateTrigger::Manual));
        manual_before_commit.parent_commit_confirmed(None);
        assert!(manual_before_commit.take_startup_mode().is_none());

        let mut state = State::new();
        state.startup_preferences(Err(()), false);
        assert!(matches!(state.take_startup_mode(), Some(Err(()))));
        assert!(state.take_startup_mode().is_none());

        let mut state = State::new();
        state.publish_preferences(Ok(disabled));
        state.startup_preferences(Ok(enabled), false); // A stale startup read must not undo a saved opt-out.
        assert_eq!(state.take_startup_mode(), Some(Ok(disabled)));
        assert!(state.take_startup_mode().is_none());

        // The opposite publication order also selects the latest opt-out at admission.
        let mut latest = State::new();
        latest.startup_preferences(Ok(enabled), false);
        latest.publish_preferences(Ok(disabled));
        assert_eq!(latest.take_startup_mode(), Some(Ok(disabled)));

        // Same local critical section as drain/submit: a concurrent publisher cannot observe
        // the enabled snapshot without the corresponding accepted-task bookkeeping.
        let admission = Mutex::new(State::new());
        let mut admitted = admission.lock().unwrap();
        admitted.startup_preferences(Ok(enabled), false);
        assert_eq!(admitted.take_startup_mode(), Some(Ok(enabled)));
        std::thread::scope(|scope| {
            let publisher =
                scope.spawn(|| admission.lock().unwrap().publish_preferences(Ok(disabled)));
            admitted.accepted(Operation::Automatic);
            drop(admitted);
            assert!(publisher.join().unwrap());
        });
        let mut admitted = admission.lock().unwrap();
        admitted.finish(Completion::Cancelled);
        admitted.accepted(Operation::Check(UpdateTrigger::Manual));
        assert!(!admitted.publish_preferences(Ok(disabled))); // No stale cancel of a later manual task.

        state.accepted(Operation::Automatic);
        assert!(state.publish_preferences(Err(()))); // Invalid imported values cancel auto work.
        assert!(state.publish_preferences(Ok(disabled)));
        state.finish(Completion::Cancelled);
        state.accepted(Operation::Check(UpdateTrigger::Manual));
        assert!(!state.publish_preferences(Ok(disabled))); // Manual checks remain independent.
        assert!(state.take_startup_mode().is_none());
        state.finish(Completion::Finished(UpdateOutcome::Unconfigured));
        assert_eq!(state.view(false).title, "In-client updates unavailable");
        assert!(!state.view(false).active);

        let root = std::env::temp_dir();
        let scope =
            |account| ActiveUpdateScope::new(root.join(account), root.join("release")).unwrap();
        state.set_active_scope(Some(scope("first")));
        state.publish_preferences(Ok(enabled));
        assert_eq!(state.background_mode(true), Some(enabled));
        state.accepted(Operation::Automatic);
        state.status = Status::Cancelling;
        let release = ReleaseRef {
            metadata: ReleaseMetadata {
                release_id: "a".repeat(64),
                channel: Channel::Stable,
                sequence: 2,
                version: Version {
                    major: 1,
                    minor: 2,
                    patch: 0,
                },
                settings_read_min: 1,
                settings_read_max: 1,
                settings_write: 1,
            },
            manifest_sha256: "b".repeat(64),
        };
        state.finish(Completion::Finished(UpdateOutcome::Staged(
            StageOutcome::PendingNextLaunch {
                release: release.clone(),
                generation: 7,
            },
        )));
        assert!(
            matches!(&state.status, Status::Staged { release: held, generation: 7, trigger: Some(UpdateTrigger::Automatic), .. } if held == &release)
        );
        let view = state.view(false);
        assert_eq!(view.title, "Update staged");
        assert!(view.detail.contains("1.2.0"));
        assert!(!view.detail.contains("completed"));
        assert!(!view.active);
        // Merely reading/reopening the view consumes nothing and preserves the exact owned result.
        assert_eq!(state.view(false).detail, view.detail);
        assert!(!view.can_check);
        assert!(state.background_mode(true).is_none());
        // A stale click queued just before completion must not start another
        // check or replace the version with a preference error.
        assert!(!submit(
            &mut state,
            Operation::Check(UpdateTrigger::Manual),
            Err(())
        ));
        assert_eq!(state.set_active_scope(Some(scope("first"))), None);
        assert_eq!(state.view(false).detail, view.detail);
        assert_eq!(state.set_active_scope(Some(scope("second"))), Some(false));
        assert!(state.view(false).can_check);
        assert!(!state.view(false).detail.contains("1.2.0"));
        assert_eq!(state.background_mode(true), Some(enabled));
        for completion in [
            Completion::HostUnavailable(crate::update_host::HostUnavailable::Release(
                RunningReleaseError::PendingOrRecoveryRequired,
            )),
            Completion::Failed(DownloadError::Store(release_store::Error::RecoveryRequired)),
        ] {
            state.accepted(Operation::Check(UpdateTrigger::Manual));
            state.finish(completion);
            let view = state.view(false);
            assert_eq!(view.title, "Updates blocked");
            assert!(view.detail.contains("Restart Embercord"));
            assert!(view.detail.contains("Check for updates"));
            assert!(view.detail.contains("Setup → Repair"));
            assert!(view.available_manifest_sha256.is_none());
        }
    }

    #[test]
    fn store_io_failures_show_specific_update_retry_guidance() {
        use embercord_core::release_transport;
        use std::io;
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

        let mut state = State::new();
        for (code, title, action) in [
            (ERROR_DISK_FULL, "Disk full", "Free space"),
            (ERROR_HANDLE_DISK_FULL, "Disk full", "Free space"),
            (
                ERROR_SHARING_VIOLATION,
                "Embercord files in use",
                "Close Embercord",
            ),
        ] {
            state.accepted(Operation::Automatic);
            state.finish_task(TaskResult {
                installed: None,
                completion: Some(Completion::Failed(DownloadError::Store(
                    release_store::Error::Io(io::Error::from_raw_os_error(code as i32)),
                ))),
                next_check: None,
            });
            let view = state.view(false);
            assert_eq!(view.title, title);
            assert!(view.detail.contains(action));
            assert!(view.detail.contains("Check for updates"));
            assert!(view.available_manifest_sha256.is_none());
            assert!(!view.active);
        }

        for error in [
            DownloadError::Store(release_store::Error::Io(io::Error::from_raw_os_error(
                ERROR_ACCESS_DENIED as i32,
            ))),
            DownloadError::Transport(release_transport::Error::Sink(
                io::Error::from_raw_os_error(ERROR_DISK_FULL as i32),
            )),
        ] {
            state.finish(Completion::Failed(error));
            assert_eq!(state.view(false).title, "Update operation failed");
        }
    }

    #[test]
    fn pinned_release_results_show_the_next_available_check() {
        let root = std::env::temp_dir();
        let scope =
            |account| ActiveUpdateScope::new(root.join(account), root.join("release")).unwrap();
        let mut state = State::new();
        assert_eq!(
            state.set_active_scope(Some(scope("local-first"))),
            Some(false)
        );
        for (operation, guidance) in [
            (
                Operation::Check(UpdateTrigger::Manual),
                "Check for updates again when a newer release is available.",
            ),
            (
                Operation::Check(UpdateTrigger::Automatic),
                "Select Check for updates to check manually.",
            ),
            (
                Operation::Automatic,
                "Select Check for updates to check manually.",
            ),
        ] {
            state.accepted(operation);
            state.finish_task(TaskResult {
                installed: None,
                completion: Some(Completion::Failed(DownloadError::Store(
                    release_store::Error::FailedReleasePinned,
                ))),
                next_check: None,
            });
            let view = state.view(false);
            assert_eq!(view.title, "Release blocked");
            assert_eq!(view.detail, guidance);
            assert!(view.available_manifest_sha256.is_none());
            assert!(!view.active);
        }
        assert_eq!(
            state.set_active_scope(Some(scope("local-second"))),
            Some(false)
        );
        let ready = state.view(true);
        assert_eq!(ready.title, "Ready to check for updates");
        assert!(ready.can_check);
    }

    #[test]
    fn configured_update_view_waits_for_active_account_scope() {
        let mut state = State::new();
        let view = state.view(true);
        assert_eq!(view.title, "Waiting for the active account");
        assert!(view.can_save_manual);
        assert!(
            view.detail
                .contains("verified active account and installation")
        );
        assert!(!view.can_check);
        assert!(view.available_manifest_sha256.is_none());

        state.status = Status::Ready;
        assert_eq!(state.view(true).title, "Waiting for the active account");
        let root = std::env::temp_dir();
        let scope =
            ActiveUpdateScope::new(root.join("local-account"), root.join("release")).unwrap();
        state.set_active_scope(Some(scope));
        assert!(state.view(true).can_check);
        state.set_active_scope(None);
        assert!(!state.view(true).can_check);

        state.status = Status::Pending;
        let view = state.view(true);
        assert_eq!(view.title, "Update pending");
        assert!(view.detail.contains(SCOPE_WAIT_DETAIL));
        assert!(!view.can_check);

        state.status = Status::Unconfigured;
        assert_eq!(state.view(false).title, "In-client updates unavailable");
        assert!(state.view(false).can_check);
        state.status = Status::DevelopmentPinned;
        assert_eq!(state.view(false).title, "Development build stays pinned");
        assert!(state.view(false).can_check);
    }

    #[test]
    fn changing_modes_drops_stale_background_offers_and_preserves_manual_checks() {
        let release = ReleaseRef {
            metadata: ReleaseMetadata {
                release_id: "a".repeat(64),
                channel: Channel::Stable,
                sequence: 2,
                version: Version {
                    major: 1,
                    minor: 2,
                    patch: 0,
                },
                settings_read_min: 1,
                settings_read_max: 1,
                settings_write: 1,
            },
            manifest_sha256: "b".repeat(64),
        };
        let mut state = State::new();
        let available = || Completion::Checked(CheckOutcome::Available(release.clone()));
        state.startup_preferences(Ok(UpdateMode::NotifyOnly), false);
        state.accepted(Operation::Check(UpdateTrigger::Automatic));
        assert!(state.publish_preferences(Ok(UpdateMode::Manual)));
        state.publish_preferences(Ok(UpdateMode::NotifyOnly));
        state.finish(available());
        assert!(state.view(false).available_manifest_sha256.is_none());

        state.accepted(Operation::Check(UpdateTrigger::Automatic));
        state.finish(available());
        assert_eq!(
            state.view(false).available_manifest_sha256.as_ref(),
            Some(&release.manifest_sha256)
        );
        state.publish_preferences(Ok(UpdateMode::Automatic));
        assert!(state.view(false).available_manifest_sha256.is_none());

        state.accepted(Operation::Check(UpdateTrigger::Manual));
        assert!(!state.publish_preferences(Ok(UpdateMode::Manual)));
        state.finish(available());
        assert_eq!(
            state.view(false).available_manifest_sha256.as_ref(),
            Some(&release.manifest_sha256)
        );
        let waiting = state.view(true);
        assert_eq!(waiting.title, "Waiting for the active account");
        assert!(!waiting.can_check && waiting.available_manifest_sha256.is_none());
        state.accepted(Operation::Download(release.clone()));
        assert!(!state.publish_preferences(Ok(UpdateMode::NotifyOnly)));
        state.finish(Completion::Finished(UpdateOutcome::CandidateChanged));
        assert!(state.view(false).available_manifest_sha256.is_none());
        assert_eq!(state.view(false).title, "Release changed");
    }

    fn experimental_release(sequence: u64) -> ReleaseRef {
        ReleaseRef {
            metadata: ReleaseMetadata {
                release_id: format!("{sequence:064x}"),
                channel: Channel::Experimental,
                sequence,
                version: Version {
                    major: 1,
                    minor: 2,
                    patch: 0,
                },
                settings_read_min: 1,
                settings_read_max: 1,
                settings_write: 1,
            },
            manifest_sha256: format!("{:064x}", sequence + 1),
        }
    }

    fn active(mode: UpdateMode, account: &str) -> State {
        let root = std::env::temp_dir();
        let scope = ActiveUpdateScope::new(root.join(account), root.join("release")).unwrap();
        let mut state = State::new();
        state.publish_preferences(Ok(mode));
        state.set_active_scope(Some(scope));
        state
    }

    fn staged(release: ReleaseRef) -> Completion {
        Completion::Finished(UpdateOutcome::Staged(StageOutcome::PendingNextLaunch {
            release,
            generation: 19,
        }))
    }

    #[test]
    fn updater_render_applies_queued_completion_before_parent_drain_and_preserves_scope() {
        let mut state = active(UpdateMode::Manual, "account-one");
        let release = experimental_release(7);
        let queued = |completion| TaskResult {
            installed: None,
            completion: Some(completion),
            next_check: None,
        };
        state.accepted(Operation::Check(UpdateTrigger::Manual));
        state.schedule_changed = false;
        let offer = queued(Completion::Checked(CheckOutcome::Available(release.clone())));
        let view = state.render_view(true, Some(offer), Some(update_task::Progress::Checking));
        assert_eq!(view.title, "Update available");
        assert!(!view.active && state.schedule_changed);
        state.accepted(Operation::Download(release.clone()));
        state.schedule_changed = false;
        let result = queued(staged(release.clone()));
        let ready = state.render_view(true, Some(result), Some(update_task::Progress::Downloading));
        assert_eq!(ready.title, "Update ready");
        assert!(!ready.active && state.schedule_changed);
        let notice = ready.restart_offer.unwrap();
        assert_eq!(state.render_view(true, None, None).restart_offer, Some(notice));
        assert!(state.dismiss(notice));
        assert!(!state.render_view(true, None, None).restart_notice_visible);

        let mut revoked = active(UpdateMode::Manual, "account-one");
        revoked.accepted(Operation::Download(release.clone()));
        let result = queued(staged(release));
        assert_eq!(revoked.set_active_scope(None), Some(true));
        let view = revoked.render_view(true, Some(result), None);
        assert!(view.waiting_for_scope && view.restart_offer.is_none());
        assert!(revoked.notice().is_none());
    }

    #[test]
    fn notify_only_dismissal_keeps_manual_download_visible_without_renewing_the_notice() {
        let mut state = active(UpdateMode::NotifyOnly, "account-one");
        let installed = experimental_release(6);
        let offered = experimental_release(7);
        let check = Operation::Check(UpdateTrigger::Automatic);
        state.accepted(check.clone());
        assert_eq!(
            state
                .view_with_progress(true, Some(update_task::Progress::Checking))
                .title,
            "Checking for updates"
        );
        state.finish_task(TaskResult {
            installed: Some(installed),
            completion: Some(Completion::Checked(CheckOutcome::Available(
                offered.clone(),
            ))),
            next_check: None,
        });
        let view = state.view(true);
        assert_eq!(view.channel, "Experimental");
        assert_eq!(view.installed_version, "1.2.0-experimental");
        assert!(!view.installed_version.contains("Build"));
        let notice = state.notice().unwrap();
        assert!(notice.body.contains("1.2.0-experimental"));
        assert_eq!(notice.action, Some(NoticeAction::Download));
        assert_eq!(state.available_notice_release(notice.id), Some(&offered));
        assert!(state.request_restart(notice.id).is_none());
        assert!(state.dismiss(notice.id));
        assert!(state.available_notice_release(notice.id).is_none());
        state.accepted(check);
        state.finish(Completion::Checked(CheckOutcome::Available(
            offered.clone(),
        )));
        assert!(state.notice().is_none());
        assert_eq!(
            state.view(true).available_manifest_sha256.as_deref(),
            Some(offered.manifest_sha256.as_str())
        );

        state.accepted(Operation::Download(offered.clone()));
        assert_eq!(
            state
                .view_with_progress(true, Some(update_task::Progress::Downloading))
                .title,
            "Downloading and verifying update"
        );
        state.finish(staged(offered));
        let id = state.view(true).restart_offer.unwrap();
        let staged_notice = state.notice().unwrap();
        assert_eq!(staged_notice.id, id);
        assert_eq!(staged_notice.action, Some(NoticeAction::Restart));
        assert_eq!(
            staged_notice.body,
            "Embercord updated. Click to restart Discord."
        );
        assert!(state.available_notice_release(id).is_none());
        assert_ne!(id, notice.id);
        assert!(!state.dismiss(notice.id));
        assert!(state.dismiss(id));
        assert!(state.request_restart(id).is_none());
        let fresh = state.view(true).restart_offer.unwrap();
        assert_ne!(fresh, id);
        assert!(!state.view(true).restart_notice_visible);
        assert!(state.notice().is_none());
        assert_eq!(state.view(true).title, "Update ready");
        assert!(state.request_restart(fresh).is_some());
        assert!(state.request_restart(fresh).is_none());
    }

    #[test]
    fn notify_only_click_keeps_the_exact_offer_across_redraws_and_rejects_replaced_scope() {
        let mut state = active(UpdateMode::NotifyOnly, "account-one");
        let first = experimental_release(7);
        let second = experimental_release(8);
        let check = Operation::Check(UpdateTrigger::Automatic);
        state.accepted(check.clone());
        state.finish(Completion::Checked(CheckOutcome::Available(first.clone())));
        let id = state.notice().unwrap().id;
        assert_eq!(state.notice().unwrap().id, id);
        assert_eq!(state.available_notice_release(id), Some(&first));

        state.accepted(check.clone());
        state.finish(Completion::Checked(CheckOutcome::Available(second.clone())));
        let replacement = state.notice().unwrap().id;
        assert_ne!(replacement, id);
        assert!(state.available_notice_release(id).is_none());
        assert_eq!(state.available_notice_release(replacement), Some(&second));

        state.publish_preferences(Ok(UpdateMode::Manual));
        state.publish_preferences(Ok(UpdateMode::NotifyOnly));
        assert!(state.available_notice_release(replacement).is_none());
        state.accepted(check);
        state.finish(Completion::Checked(CheckOutcome::Available(first)));
        let old_scope = state.notice().unwrap().id;
        let other = active(UpdateMode::NotifyOnly, "account-two").active_scope;
        state.set_active_scope(other);
        assert!(state.available_notice_release(old_scope).is_none());
        assert!(state.notice().is_none());
    }

    #[test]
    fn staged_restart_requires_one_explicit_click_for_the_exact_scope_release_and_generation() {
        let mut state = active(UpdateMode::Manual, "account-one");
        let release = experimental_release(7);
        let scope = state.active_scope.clone().unwrap();
        let different = active(UpdateMode::Manual, "account-two")
            .active_scope
            .unwrap();
        state.accepted(Operation::Download(release.clone()));
        state.finish(staged(release.clone()));
        let id = state.notice().unwrap().id;
        assert!(state.view(true).detail.starts_with("Restart Discord to apply Embercord "));
        assert!(!state.view(true).detail.contains("Quit Discord"));
        assert_eq!(state.view(true).restart_offer, Some(id));
        assert!(!state.restart_authorized(&release, 19, &scope));
        assert!(state.request_restart(id).is_some());
        assert!(state.request_restart(id).is_none());
        assert!(!state.dismiss(id));
        assert!(state.notice().is_none());
        assert!(state.restart_authorized(&release, 19, &scope));
        assert!(!state.restart_authorized(&experimental_release(8), 19, &scope));
        assert!(!state.restart_authorized(&release, 20, &scope));
        assert!(!state.restart_authorized(&release, 19, &different));
        state.set_active_scope(Some(different));
        state.set_active_scope(Some(scope.clone()));
        assert!(!state.restart_authorized(&release, 19, &scope));
        assert!(state.request_restart(id).is_none());
    }

    #[test]
    fn failed_cancelled_and_opted_out_updates_have_no_restart_authority() {
        let release = experimental_release(7);
        let mut state = active(UpdateMode::Automatic, "account-one");
        let scope = state.active_scope.clone().unwrap();
        state.accepted(Operation::Automatic);
        state.finish(staged(release.clone()));
        let id = state.notice().unwrap().id;
        assert!(state.request_restart(id).is_some());
        assert!(state.restart_failed(Some(id)));
        assert!(!state.restart_authorized(&release, 19, &scope));
        assert!(state.request_restart(id).is_none());
        assert_eq!(state.view(true).title, "Could not restart Discord");
        assert!(state.view(true).detail.contains("Quit Discord"));

        let mut state = active(UpdateMode::Automatic, "account-two");
        let scope = state.active_scope.clone().unwrap();
        state.accepted(Operation::Automatic);
        state.finish(staged(release.clone()));
        let id = state.notice().unwrap().id;
        assert!(state.request_restart(id).is_some());
        state.publish_preferences(Ok(UpdateMode::Manual));
        state.publish_preferences(Ok(UpdateMode::Automatic));
        assert!(!state.restart_authorized(&release, 19, &scope));
        assert!(state.request_restart(id).is_none());

        let mut state = active(UpdateMode::Automatic, "account-three");
        state.accepted(Operation::Automatic);
        state.status = Status::Cancelling;
        state.finish(staged(release));
        assert!(state.view(true).restart_offer.is_none());
        assert!(state.notice().is_none());
    }

    #[test]
    fn saved_manual_opt_out_survives_account_replacement_and_stale_startup_publication() {
        let mut state = active(UpdateMode::Automatic, "account-one");
        state.startup_preferences(Ok(UpdateMode::Automatic), false);
        assert_eq!(state.background_mode(true), Some(UpdateMode::Automatic));
        state.accepted(Operation::Automatic);
        assert!(state.publish_preferences(Ok(UpdateMode::Manual)));
        assert_eq!(state.set_active_scope(None), Some(true));
        let different = active(UpdateMode::Automatic, "account-two").active_scope;
        assert_eq!(state.set_active_scope(different), Some(true));
        state.startup_preferences(Ok(UpdateMode::Automatic), false);
        state.finish_task(TaskResult {
            installed: None,
            completion: Some(staged(experimental_release(7))),
            next_check: None,
        });
        let now = Instant::now();
        let mut scheduler = Scheduler::new(Backend::default());
        state.refresh_schedule(&mut scheduler, now, true).unwrap();
        assert!(state.deadline.is_none());
        assert!(state.notice().is_none());
        assert!(state.view(true).can_check);
        assert_eq!(state.background_mode(true), None);
        assert_eq!(state.take_startup_mode(), Some(Ok(UpdateMode::Manual)));
    }
}
