//! One-shot installed-client feed checks and next-launch staging.
//! Callers supply trusted configuration and run this on their existing bounded task/executor.
//! No scheduler, thread, activation, or completion notification is configured here.

use crate::{
    release_auth::Keyring,
    release_feed::{self, FetchOptions, FetchOutcome},
    release_manifest::HostContext,
    release_store::{ReleaseRef, reference},
    release_transaction::{
        self, DownloadError, DownloadOptions, DownloadOutcome, StageOutcome, UpdateTrigger,
    },
    release_transport::{self, Transport},
};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// Application-owned public configuration, never values loaded from an untrusted feed/profile.
pub struct UpdateSource<'a> {
    pub feed_url: &'a str,
    pub keys: &'a Keyring,
}

/// Immutable application-owned source shared by Setup and installed release consumers.
pub fn production_source() -> Option<UpdateSource<'static>> {
    let (feed_url, keys) = crate::release_auth::publisher::compiled()?;
    Some(UpdateSource { feed_url, keys })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateOutcome {
    Unconfigured,
    AutomaticUpdatesDisabled,
    CandidateChanged,
    Staged(StageOutcome),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckOutcome {
    Unconfigured,
    AlreadyCurrent,
    Available(ReleaseRef),
}

/// Fetch and authenticate the feed once for an admitted check-only request. The caller owns
/// preference gating and runs this on its bounded task. Only the feed is retrieved, and the
/// existing release store is used for validation without modifying its state.
pub fn check_for_available_update(
    root: &Path,
    source: Option<UpdateSource<'_>>,
    host: &HostContext<'_>,
    trigger: UpdateTrigger,
    total_timeout: Duration,
    cancelled: &AtomicBool,
) -> Result<CheckOutcome, DownloadError> {
    check_for_available_update_with_transport(
        root,
        source,
        host,
        trigger,
        total_timeout,
        cancelled,
        &mut release_transport::WinHttp,
    )
}

/// Fixture-injectable check without staging. Missing source or trust returns before any I/O.
pub fn check_for_available_update_with_transport(
    root: &Path,
    source: Option<UpdateSource<'_>>,
    host: &HostContext<'_>,
    trigger: UpdateTrigger,
    total_timeout: Duration,
    cancelled: &AtomicBool,
    transport: &mut impl Transport,
) -> Result<CheckOutcome, DownloadError> {
    let Some(source) = source.filter(|source| source.keys.is_configured()) else {
        return Ok(CheckOutcome::Unconfigured);
    };
    let checked = release_feed::fetch_candidate_for_check_with_transport(
        root,
        source.keys,
        source.feed_url,
        host,
        trigger,
        total_timeout,
        cancelled,
        transport,
    )?;
    Ok(match checked {
        None => CheckOutcome::AlreadyCurrent,
        Some(checked) => CheckOutcome::Available(reference(checked.manifest())),
    })
}

/// Check one authenticated feed, then download/stage its candidate for a later launch.
/// This synchronous entry point belongs in one caller-owned task, never on the native UI thread.
pub fn check_and_stage_for_next_launch(
    root: &Path,
    source: Option<UpdateSource<'_>>,
    host: &HostContext<'_>,
    options: &DownloadOptions<'_>,
) -> Result<UpdateOutcome, DownloadError> {
    check_and_stage_for_next_launch_with_transport(
        root,
        source,
        host,
        options,
        &mut release_transport::WinHttp,
    )
}

/// Reuse the feed verifier and immutable store transaction, including the second candidate check
/// under the store's cross-process writer lock before artifact I/O. A race with another writer
/// returns the existing store result; no task, retry loop, service, or launch is created here.
///
/// Missing source/trust and automatic opt-out perform no filesystem/network I/O. Manual requests
/// bypass opt-out only. One deadline covers feed plus artifact retrieval, and the caller's same
/// cancellation flag is checked between phases and passed through every transport call. Native
/// calls remain cooperatively cancellable; the final local store commit is atomic, not interrupted.
/// Artifact memory is limited by max_total_bytes, separately from the fixed feed-envelope limit.
/// Staging never means activated/healthy; notification preferences are left to a future health owner.
/// PendingNextLaunch preserves the exact ReleaseRef/generation. At next launch the owner uses
/// release_transaction::prepare_next_launch and runtime_selection::select_pending, retaining the
/// health token for independent evidence. The store records pending current/previous state during
/// staging; this function neither issues a launch permit nor interprets staging as execution health.
pub fn check_and_stage_for_next_launch_with_transport(
    root: &Path,
    source: Option<UpdateSource<'_>>,
    host: &HostContext<'_>,
    options: &DownloadOptions<'_>,
    transport: &mut impl Transport,
) -> Result<UpdateOutcome, DownloadError> {
    fetch_and_stage(root, source, host, options, None, transport)
}

/// Recheck the feed and download only the signed manifest previously presented to the user.
/// An absent or different candidate returns `CandidateChanged` before any artifact request.
pub fn stage_available_update_for_next_launch(
    root: &Path,
    source: Option<UpdateSource<'_>>,
    host: &HostContext<'_>,
    options: &DownloadOptions<'_>,
    expected: &ReleaseRef,
) -> Result<UpdateOutcome, DownloadError> {
    stage_available_update_for_next_launch_with_transport(
        root,
        source,
        host,
        options,
        expected,
        &mut release_transport::WinHttp,
    )
}

/// Fixture-injectable staging of a previously presented release.
pub fn stage_available_update_for_next_launch_with_transport(
    root: &Path,
    source: Option<UpdateSource<'_>>,
    host: &HostContext<'_>,
    options: &DownloadOptions<'_>,
    expected: &ReleaseRef,
    transport: &mut impl Transport,
) -> Result<UpdateOutcome, DownloadError> {
    fetch_and_stage(root, source, host, options, Some(expected), transport)
}

fn fetch_and_stage(
    root: &Path,
    source: Option<UpdateSource<'_>>,
    host: &HostContext<'_>,
    options: &DownloadOptions<'_>,
    expected: Option<&ReleaseRef>,
    transport: &mut impl Transport,
) -> Result<UpdateOutcome, DownloadError> {
    if options.trigger == UpdateTrigger::Automatic && !options.preferences.auto_update {
        return Ok(UpdateOutcome::AutomaticUpdatesDisabled);
    }
    let Some(source) = source.filter(|source| source.keys.is_configured()) else {
        return Ok(UpdateOutcome::Unconfigured);
    };
    if options.max_total_bytes == 0 || options.total_timeout.is_zero() {
        return Err(release_transport::Error::InvalidLimits.into());
    }
    let started = Instant::now();
    let fetched = release_feed::fetch_candidate_with_transport(
        root,
        source.keys,
        source.feed_url,
        host,
        &FetchOptions {
            trigger: options.trigger,
            preferences: options.preferences,
            total_timeout: options.total_timeout,
            cancelled: options.cancelled,
        },
        transport,
    )?;
    let checked = match fetched {
        FetchOutcome::AutomaticUpdatesDisabled => {
            return Ok(UpdateOutcome::AutomaticUpdatesDisabled);
        }
        FetchOutcome::AlreadyCurrent if expected.is_some() => {
            return Ok(UpdateOutcome::CandidateChanged);
        }
        FetchOutcome::AlreadyCurrent => {
            return Ok(UpdateOutcome::Staged(StageOutcome::AlreadyCurrent));
        }
        FetchOutcome::Available(checked) => checked,
    };
    if options.cancelled.load(Ordering::Relaxed) {
        return Err(release_transport::Error::Cancelled.into());
    }
    if expected.is_some_and(|expected| &reference(checked.manifest()) != expected) {
        return Ok(UpdateOutcome::CandidateChanged);
    }
    let total_timeout = options
        .total_timeout
        .checked_sub(started.elapsed())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(release_transport::Error::DeadlineExceeded)?;
    let downloaded = release_transaction::download_for_next_launch_with_transport(
        root,
        source.keys,
        checked.envelope(),
        host,
        &DownloadOptions {
            trigger: options.trigger,
            preferences: options.preferences,
            max_total_bytes: options.max_total_bytes,
            total_timeout,
            cancelled: options.cancelled,
        },
        transport,
    )?;
    Ok(match downloaded {
        DownloadOutcome::AutomaticUpdatesDisabled => UpdateOutcome::AutomaticUpdatesDisabled,
        DownloadOutcome::Staged(StageOutcome::AlreadyCurrent) if expected.is_some() => {
            UpdateOutcome::CandidateChanged
        }
        DownloadOutcome::Staged(staged) => UpdateOutcome::Staged(staged),
    })
}
