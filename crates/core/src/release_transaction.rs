//! Small local transaction façade for authenticated release staging and next-launch handoff.
//!
//! Callers supply a signed envelope and either local bytes or an explicit bounded transport. There
//! is no feed, trust-root setup, process launch, scheduler, or health inference. The launch permit is
//! issued separately at next launch so staging can safely finish in an earlier process.

use crate::{
    compatibility_plan,
    platform_settings::UpdatePreferences,
    release_auth::Keyring,
    release_manifest::{self, HostContext, LocalMember},
    release_store::{
        Checkpoint, Error, InstallOutcome, PendingHealthToken, PendingLaunchPermit, PendingRelease,
        ReleaseRef, ReleaseStore,
    },
    release_transport::{self, Transport},
};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StageOutcome {
    AlreadyCurrent,
    PendingNextLaunch {
        release: ReleaseRef,
        generation: u64,
    },
}

/// Authenticate, validate, and stage the supplied signed release in the immutable release store.
/// Existing active payload files are never replaced. The host's installed value is ignored by the
/// store in favor of its verified high-water record.
pub fn stage_for_next_launch(
    root: &Path,
    keys: &Keyring,
    envelope: &[u8],
    members: &[LocalMember<'_>],
    host: &HostContext<'_>,
) -> Result<StageOutcome, Error> {
    let mut store = ReleaseStore::open(root)?;
    let result = stage_in_store(
        &mut store,
        keys,
        envelope,
        members,
        host,
        UpdateTrigger::Manual,
        false,
        |_| Ok(()),
    )?;
    drop(store);
    if let StageOutcome::PendingNextLaunch { release, .. } = &result {
        let _ = compatibility_plan::lookup_or_precompute(envelope, release, host, members, true);
    }
    Ok(result)
}

fn stage_in_store(
    store: &mut ReleaseStore,
    keys: &Keyring,
    envelope: &[u8],
    members: &[LocalMember<'_>],
    host: &HostContext<'_>,
    trigger: UpdateTrigger,
    notify: bool,
    checkpoint: impl FnMut(Checkpoint) -> Result<(), Error>,
) -> Result<StageOutcome, Error> {
    match store.install_with_intent(keys, envelope, members, host, trigger, notify, checkpoint)? {
        InstallOutcome::AlreadyCurrent => Ok(StageOutcome::AlreadyCurrent),
        InstallOutcome::PendingHealth { .. } => {
            let pending: PendingRelease = store.pending_release(keys)?;
            Ok(StageOutcome::PendingNextLaunch {
                release: pending.release().clone(),
                generation: pending.generation(),
            })
        }
    }
}

#[derive(Clone, Copy, Debug, serde::Deserialize, serde::Serialize, Eq, PartialEq)]
pub enum UpdateTrigger {
    Manual,
    Automatic,
}

/// A caller supplies an explicit memory/download budget. No network operation is scheduled here.
pub struct DownloadOptions<'a> {
    pub trigger: UpdateTrigger,
    pub preferences: UpdatePreferences,
    pub max_total_bytes: u64,
    pub total_timeout: Duration,
    pub cancelled: &'a AtomicBool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DownloadOutcome {
    AutomaticUpdatesDisabled,
    Staged(StageOutcome),
}

#[derive(Debug)]
pub enum DownloadError {
    Store(Error),
    Transport(release_transport::Error),
}
impl std::fmt::Display for DownloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Transport(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for DownloadError {}
impl From<Error> for DownloadError {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}
impl From<release_transport::Error> for DownloadError {
    fn from(error: release_transport::Error) -> Self {
        Self::Transport(error)
    }
}

/// Download authenticated artifact URLs through WinHTTP, then use the shared immutable transaction.
/// Call from a bounded caller task, never the native UI thread. The supplied envelope must already
/// have been obtained by the caller; this does not configure or fetch a feed.
pub fn download_for_next_launch(
    root: &Path,
    keys: &Keyring,
    envelope: &[u8],
    host: &HostContext<'_>,
    options: &DownloadOptions<'_>,
) -> Result<DownloadOutcome, DownloadError> {
    download_for_next_launch_with_transport(
        root,
        keys,
        envelope,
        host,
        options,
        &mut release_transport::WinHttp,
    )
}

/// Fixture-injectable one-shot path. The existing cross-process writer lock spans candidate checks,
/// download and staging, so competing install/update/health writers return Busy. No runtime/profile
/// lock is taken. Artifacts are buffered within the explicit total budget and discarded on error;
/// there are no partial files to recover until the existing store transaction begins.
///
/// Automatic opt-out returns before filesystem/network I/O. Manual requests remain available.
/// Notification preference is deliberately not interpreted: staging is not update completion.
/// Cancellation and the deadline are checked through the start of the local store commit.
pub fn download_for_next_launch_with_transport(
    root: &Path,
    keys: &Keyring,
    envelope: &[u8],
    host: &HostContext<'_>,
    options: &DownloadOptions<'_>,
    transport: &mut impl Transport,
) -> Result<DownloadOutcome, DownloadError> {
    if options.trigger == UpdateTrigger::Automatic && !options.preferences.auto_update {
        return Ok(DownloadOutcome::AutomaticUpdatesDisabled);
    }
    if options.max_total_bytes == 0 || options.total_timeout.is_zero() {
        return Err(release_transport::Error::InvalidLimits.into());
    }
    let deadline = Instant::now()
        .checked_add(options.total_timeout)
        .ok_or(release_transport::Error::InvalidLimits)?;
    remaining(deadline, options.cancelled)?;
    let mut store = ReleaseStore::open(root)?;
    let Some(manifest) =
        store.check_download_candidate_with_trigger(keys, envelope, host, options.trigger)?
    else {
        return Ok(DownloadOutcome::Staged(StageOutcome::AlreadyCurrent));
    };
    let downloaded = download_verified_artifacts(
        &manifest,
        options.max_total_bytes,
        deadline,
        options.cancelled,
        transport,
    )?;
    let members = downloaded
        .iter()
        .map(|(name, bytes)| LocalMember { name, bytes })
        .collect::<Vec<_>>();
    remaining(deadline, options.cancelled)?;
    let mut admission_error = None;
    let result = stage_in_store(
        &mut store,
        keys,
        envelope,
        &members,
        host,
        options.trigger,
        options.preferences.auto_update_notification,
        |checkpoint| {
            // Authenticating the staged members can take time. Recheck cancellation and
            // the deadline immediately before the first durable transaction write.
            if checkpoint == Checkpoint::ReadyToCommit
                && let Err(error) = remaining(deadline, options.cancelled)
            {
                admission_error = Some(error);
                return Err(io::Error::from(io::ErrorKind::Interrupted).into());
            }
            Ok(())
        },
    );
    if let Some(error) = admission_error {
        return Err(error.into());
    }
    drop(store);
    if let Ok(StageOutcome::PendingNextLaunch { release, .. }) = &result
        && remaining(deadline, options.cancelled).is_ok()
    {
        let _ = compatibility_plan::lookup_or_precompute(envelope, release, host, &members, true);
    }
    result
        .map(DownloadOutcome::Staged)
        .map_err(DownloadError::Store)
}

/// Shared exact-manifest artifact bytes only; authentication, writer and operation policy remain
/// with the caller. Keep the existing signed sizes/hashes, one deadline and bounded sink unchanged.
pub(crate) fn download_verified_artifacts(
    manifest: &crate::release_auth::AuthenticatedManifest,
    max_total_bytes: u64,
    deadline: Instant,
    cancelled: &AtomicBool,
    transport: &mut impl Transport,
) -> Result<Vec<(String, Vec<u8>)>, DownloadError> {
    let total = manifest.artifacts().try_fold(0u64, |sum, artifact| {
        sum.checked_add(artifact.size)
            .filter(|size| *size <= max_total_bytes && *size <= usize::MAX as u64)
            .ok_or(release_transport::Error::TooLarge)
    })?;
    // Keep the full signed member set within the caller's budget before requesting any bytes.
    debug_assert!(total <= max_total_bytes);
    let mut downloaded = Vec::new();
    for artifact in manifest.artifacts() {
        let timeout = remaining(deadline, cancelled)?;
        release_transport::validate_https_url(artifact.url)?;
        let mut sink = BoundedBuffer {
            bytes: Vec::new(),
            limit: artifact.size as usize,
        };
        let info =
            transport.download(artifact.url, &mut sink, artifact.size, timeout, cancelled)?;
        remaining(deadline, cancelled)?;
        if sink.bytes.len() as u64 != artifact.size
            || info.bytes_written != artifact.size
            || info
                .declared_length
                .is_some_and(|length| length != artifact.size)
        {
            return Err(Error::Manifest(release_manifest::Error::MemberSize).into());
        }
        if format!("{:x}", Sha256::digest(&sink.bytes)) != artifact.sha256 {
            return Err(Error::Manifest(release_manifest::Error::MemberHash).into());
        }
        downloaded.push((artifact.name.to_owned(), sink.bytes));
    }
    Ok(downloaded)
}

fn remaining(
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<Duration, release_transport::Error> {
    if cancelled.load(Ordering::Acquire) {
        return Err(release_transport::Error::Cancelled);
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(release_transport::Error::DeadlineExceeded)
}

struct BoundedBuffer {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for BoundedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("download exceeds signed artifact size"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// At next launch, durably offer the exact pending generation once and release the writer lock.
/// The caller then passes `permit` to `runtime_selection::select_pending` and retains `health` for
/// an independent health decision. Selection success alone is not health evidence.
pub fn prepare_next_launch(
    root: &Path,
    keys: &Keyring,
    attempt_id: [u8; 32],
    fresh_preferences: Option<UpdatePreferences>,
) -> Result<(PendingLaunchPermit, PendingHealthToken), Error> {
    let mut store = ReleaseStore::open(root)?;
    let handoff = store.offer_current_pending(keys, attempt_id, fresh_preferences)?;
    drop(store);
    Ok(handoff)
}
