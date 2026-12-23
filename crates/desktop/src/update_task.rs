//! One caller-owned updater operation and result, with private cooldown for scoped background work.
//! All inputs crossing the one-shot thread boundary are owned Rust data, never native UI pointers.

use crate::backup_task as task;

#[cfg(test)]
use embercord_core::release_manifest::{Channel, Version};
use embercord_core::{
    platform_settings::UpdateMode,
    release_auth::Keyring,
    release_manifest::HostContext,
    release_store::ReleaseRef,
    release_transaction::{DownloadError, DownloadOptions, UpdateTrigger},
    release_transport::{self, Transport},
    release_update::{self, CheckOutcome, UpdateOutcome, UpdateSource},
    runtime_selection::RunningRelease,
    update_cooldown::{self, Admission},
};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Explicit public configuration supplied by trusted application code, never a downloaded key.
/// No production instance is provided by this module.
pub struct Source {
    pub feed_url: String,
    pub keys: Keyring,
}

/// Snapshot of a host identity already established by the caller. This controller does not infer
/// a target path, build identity, support version, or release channel from private settings.
#[cfg(test)]
struct OwnedHost {
    bootstrap: Version,
    protocol: u32,
    channel: Channel,
    platform: String,
    runtime_abi: u32,
    package_abi: u32,
    catalog_schema: u32,
    settings_schema: u32,
    phoenix_build_id: String,
    phoenix_executable_sha256: String,
    now: u64,
    development_build: bool,
}
#[cfg(test)]
impl OwnedHost {
    fn snapshot(host: &HostContext<'_>) -> Self {
        Self {
            bootstrap: host.bootstrap,
            protocol: host.protocol,
            channel: host.channel,
            platform: host.platform.into(),
            runtime_abi: host.runtime_abi,
            package_abi: host.package_abi,
            catalog_schema: host.catalog_schema,
            settings_schema: host.settings_schema,
            phoenix_build_id: host.phoenix_build_id.into(),
            phoenix_executable_sha256: host.phoenix_executable_sha256.into(),
            now: host.now,
            development_build: host.development_build,
        }
    }
    fn context(&self) -> HostContext<'_> {
        HostContext {
            bootstrap: self.bootstrap,
            protocol: self.protocol,
            channel: self.channel,
            platform: &self.platform,
            runtime_abi: self.runtime_abi,
            package_abi: self.package_abi,
            catalog_schema: self.catalog_schema,
            settings_schema: self.settings_schema,
            phoenix_build_id: &self.phoenix_build_id,
            phoenix_executable_sha256: &self.phoenix_executable_sha256,
            now: self.now,
            development_build: self.development_build,
            // ReleaseStore re-derives authenticated installed/high-water metadata under its lock.
            // A stale UI snapshot must not become the authority for replay/rollback validation.
            installed: None,
        }
    }
}

#[cfg(test)]
struct Job {
    root: PathBuf,
    source: Source,
    host: OwnedHost,
}
#[cfg(test)]
impl Job {
    fn new(root: PathBuf, source: Source, host: &HostContext<'_>) -> Self {
        Self {
            root,
            source,
            host: OwnedHost::snapshot(host),
        }
    }
    fn context(&self) -> HostContext<'_> {
        self.host.context()
    }
}

#[derive(Clone)]
pub enum Operation {
    Check(UpdateTrigger),
    Automatic,
    Download(ReleaseRef),
}

impl Operation {
    pub fn trigger(&self) -> UpdateTrigger {
        match self {
            Self::Check(trigger) => *trigger,
            Self::Automatic => UpdateTrigger::Automatic,
            Self::Download(_) => UpdateTrigger::Manual,
        }
    }

    pub fn is_check(&self) -> bool {
        matches!(self, Self::Check(_))
    }

    pub fn allowed(&self, mode: UpdateMode) -> bool {
        match self {
            Self::Check(UpdateTrigger::Automatic) => mode == UpdateMode::NotifyOnly,
            Self::Automatic => mode == UpdateMode::Automatic,
            Self::Check(UpdateTrigger::Manual) | Self::Download(_) => true,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ActiveUpdateScope {
    cooldown: update_cooldown::Store,
    release_root: PathBuf,
}

impl ActiveUpdateScope {
    /// The account owner supplies an existing installation-local account namespace and the exact
    /// release root assigned to that account. The installed verifier checks this root before I/O
    /// to the public source. No native pointer or account identifier is retained.
    pub(crate) fn new(
        private_account_directory: PathBuf,
        release_root: PathBuf,
    ) -> io::Result<Self> {
        if !release_root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid updater release root",
            ));
        }
        Ok(Self {
            cooldown: update_cooldown::Store::for_account_directory(private_account_directory)?,
            release_root,
        })
    }

    pub(crate) fn release_root(&self) -> &Path {
        &self.release_root
    }
}

pub struct Request {
    scope: Option<ActiveUpdateScope>,
    input: RequestInput,
    operation: Operation,
    mode: UpdateMode,
    max_total_bytes: u64,
    total_timeout: Duration,
}
enum RequestInput {
    Installed {
        source: Option<Source>,
        now: u64,
        development_build: bool,
    },
    #[cfg(test)]
    Fixture(Option<Job>),
}
impl Request {
    /// Own only trusted source and explicit policy on the UI side. The accepted task resolves
    /// actual installed identity inside its same worker, after TaskSlot deduplication/cancellation.
    pub fn installed(
        source: Option<Source>,
        operation: Operation,
        mode: UpdateMode,
        now: u64,
        development_build: bool,
        max_total_bytes: u64,
        total_timeout: Duration,
    ) -> Self {
        Self {
            scope: None,
            input: RequestInput::Installed {
                source,
                now,
                development_build,
            },
            operation,
            mode,
            max_total_bytes,
            total_timeout,
        }
    }
    pub(crate) fn with_scope(mut self, scope: ActiveUpdateScope) -> Self {
        self.scope = Some(scope);
        self
    }

    fn source(&self) -> Option<&Source> {
        match &self.input {
            RequestInput::Installed { source, .. } => source.as_ref(),
            #[cfg(test)]
            RequestInput::Fixture(job) => job.as_ref().map(|job| &job.source),
        }
    }
    fn development_build(&self) -> bool {
        match &self.input {
            RequestInput::Installed {
                development_build, ..
            } => *development_build,
            #[cfg(test)]
            RequestInput::Fixture(job) => {
                job.as_ref().is_some_and(|job| job.host.development_build)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartOutcome {
    Accepted,
    AlreadyRunning,
}

#[derive(Debug)]
pub enum Completion {
    Checked(CheckOutcome),
    /// PendingNextLaunch retains its exact release/generation; this is never activation/health.
    Finished(UpdateOutcome),
    DevelopmentPinned,
    Cancelled,
    Failed(DownloadError),
    HostUnavailable(crate::update_host::HostUnavailable),
    WorkerFailed,
    ScopeUnavailable,
    CooldownUnavailable,
    ClockUnavailable,
}

pub(crate) struct TaskResult {
    pub completion: Option<Completion>,
    pub next_check: Option<Instant>,
    pub installed: Option<ReleaseRef>,
}

impl TaskResult {
    fn finished(completion: Completion) -> Self {
        Self {
            completion: Some(completion),
            next_check: None,
            installed: None,
        }
    }

    fn retry_after(completion: Option<Completion>, delay: Duration) -> Self {
        Self {
            completion,
            next_check: Instant::now().checked_add(delay),
            installed: None,
        }
    }
}

// Reuse the backup slot implementation, with a separate operation/result from file dialogs.
// Keeping completed results active prevents a later request from overwriting an undrained result.
static TASK: task::TaskSlot<TaskResult> = task::TaskSlot::new();
static CANCELLED: AtomicBool = AtomicBool::new(false);
static PROGRESS: AtomicU8 = AtomicU8::new(0);

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Checking = 1,
    Downloading,
}

pub(crate) fn progress() -> Option<Progress> {
    match PROGRESS.load(Ordering::Acquire) {
        value if value == Progress::Checking as u8 => Some(Progress::Checking),
        value if value == Progress::Downloading as u8 => Some(Progress::Downloading),
        _ => None,
    }
}

struct ReportProgress<'a> {
    feed_url: &'a str,
    transport: release_transport::WinHttp,
}

impl Transport for ReportProgress<'_> {
    fn download(
        &mut self,
        url: &str,
        sink: &mut dyn Write,
        max_bytes: u64,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<release_transport::DownloadInfo, release_transport::Error> {
        if url != self.feed_url
            && PROGRESS
                .compare_exchange(
                    Progress::Checking as u8,
                    Progress::Downloading as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            crate::update_ui::request_redraw();
        }
        self.transport
            .download(url, sink, max_bytes, timeout, cancelled)
    }
}

pub fn is_active() -> bool {
    TASK.is_active()
}

/// Call start/cancel/take_result from the existing verified UI owner. An accepted request retains
/// the slot until its result is consumed. Opt-out, absent trust, development pinning and missing
/// installed scope finish without a thread or I/O. One finite worker resolves the host and checks or stages.
pub fn start(request: Request) -> io::Result<StartOutcome> {
    if !TASK.try_start() {
        return Ok(StartOutcome::AlreadyRunning);
    }
    CANCELLED.store(false, Ordering::Release);
    if let Some(completion) = preflight(&request) {
        TASK.complete(TaskResult::finished(completion));
        return Ok(StartOutcome::Accepted);
    }
    PROGRESS.store(Progress::Checking as u8, Ordering::Release);
    let started = std::thread::Builder::new()
        .name("embercord-update".into())
        .spawn(move || {
            let mut installed = None;
            let mut result = if request.operation.trigger() == UpdateTrigger::Automatic
                && let Some(scope) = request.scope.clone()
            {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_background(&scope, &CANCELLED, || {
                        run_catching(request, &CANCELLED, &mut installed)
                    })
                }))
                .unwrap_or_else(|_| {
                    TaskResult::retry_after(
                        Some(Completion::WorkerFailed),
                        update_cooldown::CADENCE,
                    )
                })
            } else {
                TaskResult::finished(run_catching(request, &CANCELLED, &mut installed))
            };
            result.installed = installed;
            TASK.complete(result);
            // A Settings child may render before its parent runs the queue.
            // Publish the result first so that revision always has a consumer.
            crate::update_ui::request_redraw();
        });
    match started {
        Ok(thread) => {
            drop(thread);
            Ok(StartOutcome::Accepted)
        }
        Err(error) => {
            PROGRESS.store(0, Ordering::Release);
            TASK.abort_start();
            Err(error)
        }
    }
}

/// Cooperative cancellation only. A completed/atomically committed result is not rewritten into
/// Cancelled; cancelling while the final local store commit runs may still return pending staging.
pub fn cancel() -> bool {
    if !TASK.is_active() {
        return false;
    }
    CANCELLED.store(true, Ordering::Release);
    true
}

/// Drain only from the existing verified UI callback; no polling thread is installed.
pub(crate) fn take_result() -> Option<TaskResult> {
    let result = TASK.take()?;
    // Keep the last phase visible until the UI consumes the completed task.
    // Admission and consumption both run under the updater's state lock.
    PROGRESS.store(0, Ordering::Release);
    Some(result)
}

fn preflight(request: &Request) -> Option<Completion> {
    if !request.operation.allowed(request.mode) {
        return Some(Completion::Finished(
            UpdateOutcome::AutomaticUpdatesDisabled,
        ));
    }
    if request.development_build() {
        return Some(Completion::DevelopmentPinned);
    }
    match request.source() {
        Some(source) if source.keys.is_configured() => {
            let needs_scope = matches!(&request.input, RequestInput::Installed { .. })
                || request.operation.trigger() == UpdateTrigger::Automatic;
            (needs_scope && request.scope.is_none()).then_some(Completion::ScopeUnavailable)
        }
        _ => Some(Completion::Finished(UpdateOutcome::Unconfigured)),
    }
}

fn run_catching(
    request: Request,
    cancelled: &AtomicBool,
    installed: &mut Option<ReleaseRef>,
) -> Completion {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_with_resolver(
            request,
            cancelled,
            installed,
            crate::update_host::installed_release,
        )
    }))
    .unwrap_or(Completion::WorkerFailed)
}

fn unix_time() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

fn run_background(
    scope: &ActiveUpdateScope,
    cancelled: &AtomicBool,
    execute: impl FnOnce() -> Completion,
) -> TaskResult {
    if cancelled.load(Ordering::Acquire) {
        return TaskResult::retry_after(Some(Completion::Cancelled), update_cooldown::CADENCE);
    }
    let Some(now) = unix_time() else {
        return TaskResult::retry_after(
            Some(Completion::ClockUnavailable),
            update_cooldown::CADENCE,
        );
    };
    let attempt = match scope.cooldown.reserve(now) {
        Ok(Admission::Due(attempt)) => attempt,
        Ok(Admission::Wait(delay)) => return TaskResult::retry_after(None, delay),
        Err(_) => {
            return TaskResult::retry_after(
                Some(Completion::CooldownUnavailable),
                update_cooldown::CADENCE,
            );
        }
    };
    let completion = execute();
    let succeeded = matches!(
        completion,
        Completion::Checked(CheckOutcome::AlreadyCurrent | CheckOutcome::Available(_))
            | Completion::Finished(UpdateOutcome::Staged(_))
    );
    let delay = attempt
        .finish(unix_time().unwrap_or(now), succeeded)
        .unwrap_or(update_cooldown::CADENCE);
    TaskResult::retry_after(Some(completion), delay)
}

#[cfg(test)]
fn run(request: Request, cancelled: &AtomicBool) -> Completion {
    run_catching(request, cancelled, &mut None)
}

fn run_with_resolver(
    request: Request,
    cancelled: &AtomicBool,
    installed: &mut Option<ReleaseRef>,
    resolve: impl FnOnce(&Keyring) -> Result<RunningRelease, crate::update_host::HostUnavailable>,
) -> Completion {
    // Repeat the no-I/O gates at the worker boundary. Resolve a host only for eligible requests
    // with an active installed scope and no queued cancellation.
    if let Some(completion) = preflight(&request) {
        return completion;
    }
    if cancelled.load(Ordering::Acquire) {
        return Completion::Cancelled;
    }
    let options = DownloadOptions {
        trigger: request.operation.trigger(),
        preferences: request.mode.release_preferences(),
        max_total_bytes: request.max_total_bytes,
        total_timeout: request.total_timeout,
        cancelled,
    };
    match request.input {
        RequestInput::Installed {
            source: Some(source),
            now,
            development_build,
        } => {
            let resolved = resolve(&source.keys);
            if cancelled.load(Ordering::Acquire) {
                return Completion::Cancelled;
            }
            match resolved {
                Ok(release)
                    if request
                        .scope
                        .as_ref()
                        .is_none_or(|scope| scope.release_root() != release.root()) =>
                {
                    Completion::ScopeUnavailable
                }
                // The proof owns file guards throughout staging, but no shared store lock.
                Ok(release) => {
                    *installed = Some(release.release().clone());
                    execute(
                        release.root(),
                        &source,
                        &release.context(now, development_build),
                        &options,
                        request.operation,
                    )
                }
                Err(error) => Completion::HostUnavailable(error),
            }
        }
        #[cfg(test)]
        RequestInput::Fixture(Some(job)) => execute(
            &job.root,
            &job.source,
            &job.context(),
            &options,
            request.operation,
        ),
        _ => Completion::Finished(UpdateOutcome::Unconfigured),
    }
}

fn execute(
    root: &Path,
    source: &Source,
    host: &HostContext<'_>,
    options: &DownloadOptions<'_>,
    operation: Operation,
) -> Completion {
    let mut transport = ReportProgress {
        feed_url: &source.feed_url,
        transport: release_transport::WinHttp,
    };
    let source = Some(UpdateSource {
        feed_url: &source.feed_url,
        keys: &source.keys,
    });
    let result = match operation {
        Operation::Check(trigger) => release_update::check_for_available_update_with_transport(
            root,
            source,
            host,
            trigger,
            options.total_timeout,
            options.cancelled,
            &mut transport,
        )
        .map(Completion::Checked),
        Operation::Automatic => release_update::check_and_stage_for_next_launch_with_transport(
            root,
            source,
            host,
            options,
            &mut transport,
        )
        .map(Completion::Finished),
        Operation::Download(expected) => {
            release_update::stage_available_update_for_next_launch_with_transport(
                root,
                source,
                host,
                options,
                &expected,
                &mut transport,
            )
            .map(Completion::Finished)
        }
    };
    match result {
        Ok(completion) => completion,
        Err(DownloadError::Transport(release_transport::Error::Cancelled)) => Completion::Cancelled,
        Err(error) => Completion::Failed(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reopened_background_scope_defers_the_task_before_its_installed_resolver() {
        let root = std::env::temp_dir().join(format!(
            "embercord-background-task-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let scope =
            || ActiveUpdateScope::new(root.join("local-account"), root.join("release")).unwrap();
        let cancelled = AtomicBool::new(false);
        let first = run_background(&scope(), &cancelled, || {
            Completion::Checked(CheckOutcome::AlreadyCurrent)
        });
        assert!(matches!(
            first.completion,
            Some(Completion::Checked(CheckOutcome::AlreadyCurrent))
        ));
        assert!(first.next_check.is_some());
        let reopened = run_background(&scope(), &cancelled, || {
            panic!("a cooldown must defer the task")
        });
        assert!(reopened.completion.is_none());
        assert!(reopened.next_check.is_some());
        std::fs::remove_dir_all(root).unwrap();
    }

    // RFC 8032 test-vector public key only; no production root or signing secret is introduced.
    fn configured_fixture_source() -> Source {
        let keys = Keyring::from_trusted_keys(&[embercord_core::release_auth::KeySpec {
            public_key: [
                0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
                0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
                0xf7, 0x07, 0x51, 0x1a,
            ],
            channel: Channel::Stable,
            sequence_min: 1,
            sequence_max: 1,
        }])
        .unwrap();
        Source {
            feed_url: "https://updates.example.invalid/fixture".into(),
            keys,
        }
    }

    #[test]
    fn installed_manual_check_requires_scope_before_resolving_the_host() {
        let release = ReleaseRef {
            metadata: embercord_core::release_manifest::ReleaseMetadata {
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
        for (operation, mode) in [
            (Operation::Check(UpdateTrigger::Manual), UpdateMode::Manual),
            (Operation::Download(release), UpdateMode::Manual),
            (
                Operation::Check(UpdateTrigger::Automatic),
                UpdateMode::NotifyOnly,
            ),
            (Operation::Automatic, UpdateMode::Automatic),
        ] {
            let request = Request::installed(
                Some(configured_fixture_source()),
                operation,
                mode,
                1500,
                false,
                4096,
                Duration::from_secs(5),
            );
            let mut resolves = 0;
            let completion = run_with_resolver(request, &AtomicBool::new(false), &mut None, |_| {
                resolves += 1;
                Err(crate::update_host::HostUnavailable::SupportNotCaptured)
            });
            assert!(matches!(completion, Completion::ScopeUnavailable));
            assert_eq!(resolves, 0);
        }
    }

    #[test]
    fn one_owned_result_blocks_duplicates_and_cancellation_never_rewrites_completion() {
        let installed_request = |source, trigger, development_build| {
            Request::installed(
                source,
                match trigger {
                    UpdateTrigger::Manual => Operation::Check(trigger),
                    UpdateTrigger::Automatic => Operation::Automatic,
                },
                UpdateMode::Manual,
                1500,
                development_build,
                4096,
                Duration::from_secs(5),
            )
        };
        let request = |job, trigger| Request {
            scope: None,
            input: RequestInput::Fixture(job),
            operation: Operation::Check(trigger),
            mode: UpdateMode::Manual,
            max_total_bytes: 4096,
            total_timeout: Duration::from_secs(5),
        };
        // These accepted requests finish synchronously: no native redraw, worker, I/O or network.
        assert_eq!(
            start(installed_request(None, UpdateTrigger::Manual, false)).unwrap(),
            StartOutcome::Accepted
        );
        assert!(is_active() && cancel());
        assert_eq!(
            start(installed_request(None, UpdateTrigger::Manual, false)).unwrap(),
            StartOutcome::AlreadyRunning
        );
        assert!(CANCELLED.load(Ordering::Acquire)); // Rejected starts cannot reset cancellation.
        assert!(matches!(
            take_result().and_then(|result| result.completion),
            Some(Completion::Finished(UpdateOutcome::Unconfigured))
        ));
        assert!(!is_active() && !cancel());
        assert!(take_result().is_none());
        assert_eq!(
            start(installed_request(None, UpdateTrigger::Automatic, false)).unwrap(),
            StartOutcome::Accepted
        );
        assert!(matches!(
            take_result().and_then(|result| result.completion),
            Some(Completion::Finished(
                UpdateOutcome::AutomaticUpdatesDisabled
            ))
        ));
        for development_build in [false, true] {
            assert_eq!(
                start(installed_request(
                    Some(Source {
                        feed_url: String::new(),
                        keys: Keyring::unconfigured()
                    }),
                    UpdateTrigger::Manual,
                    development_build
                ))
                .unwrap(),
                StartOutcome::Accepted
            );
            match take_result().and_then(|result| result.completion) {
                Some(Completion::DevelopmentPinned) if development_build => {}
                Some(Completion::Finished(UpdateOutcome::Unconfigured)) if !development_build => {}
                _ => panic!("dormant installed request must complete without resolving a host"),
            }
        }

        let build = String::from("synthetic fixture identity, never a live host");
        let mut host = HostContext {
            bootstrap: Version {
                major: 1,
                minor: 0,
                patch: 0,
            },
            protocol: 1,
            channel: Channel::Stable,
            platform: "windows-x86_64",
            runtime_abi: 1,
            package_abi: 1,
            catalog_schema: 1,
            settings_schema: 1,
            phoenix_build_id: &build,
            phoenix_executable_sha256: "synthetic fixture hash",
            now: 1500,
            development_build: true,
            installed: None,
        };
        let root = std::env::temp_dir().join("embercord-update-task-no-io-fixture");
        let pinned = Job::new(
            root.clone(),
            Source {
                feed_url: String::new(),
                keys: Keyring::unconfigured(),
            },
            &host,
        );
        assert!(matches!(
            run(
                request(Some(pinned), UpdateTrigger::Manual),
                &AtomicBool::new(false)
            ),
            Completion::DevelopmentPinned
        ));

        host.development_build = false;
        let unscoped = Request::installed(
            Some(configured_fixture_source()),
            Operation::Automatic,
            UpdateMode::Automatic,
            1500,
            false,
            4096,
            Duration::from_secs(5),
        );
        assert!(matches!(
            preflight(&unscoped),
            Some(Completion::ScopeUnavailable)
        ));
        let job = Job::new(root.clone(), configured_fixture_source(), &host);
        drop(host);
        drop(build);
        assert_eq!(
            job.context().phoenix_build_id,
            "synthetic fixture identity, never a live host"
        );
        assert!(job.context().installed.is_none());
        assert!(matches!(
            run(
                request(Some(job), UpdateTrigger::Manual),
                &AtomicBool::new(true)
            ),
            Completion::Cancelled
        ));
        // Keep the installed cancellation and resolver assertions behind the admitted scope gate.
        let scope = ActiveUpdateScope::new(root.join("account"), root.join("release")).unwrap();
        let scoped_manual = || {
            installed_request(
                Some(configured_fixture_source()),
                UpdateTrigger::Manual,
                false,
            )
            .with_scope(scope.clone())
        };
        let cancelled = AtomicBool::new(true);
        let mut resolves = 0;
        assert!(matches!(
            run_with_resolver(scoped_manual(), &cancelled, &mut None, |_| {
                resolves += 1;
                Err(crate::update_host::HostUnavailable::SupportNotCaptured)
            }),
            Completion::Cancelled
        ));
        assert_eq!(resolves, 0);
        cancelled.store(false, Ordering::Release);
        assert!(matches!(
            run_with_resolver(scoped_manual(), &cancelled, &mut None, |_| {
                resolves += 1;
                cancelled.store(true, Ordering::Release);
                Err(crate::update_host::HostUnavailable::SupportNotCaptured)
            }),
            Completion::Cancelled
        ));
        assert_eq!(resolves, 1);
        cancelled.store(false, Ordering::Release);
        assert!(matches!(
            run_with_resolver(scoped_manual(), &cancelled, &mut None, |_| {
                resolves += 1;
                Err(crate::update_host::HostUnavailable::Release(
                embercord_core::runtime_selection::RunningReleaseError::PendingOrRecoveryRequired
            ))
            }),
            Completion::HostUnavailable(crate::update_host::HostUnavailable::Release(
                embercord_core::runtime_selection::RunningReleaseError::PendingOrRecoveryRequired
            ))
        ));
        assert_eq!(resolves, 2);
    }
}
