//! One-shot bounded signed-feed retrieval and release-store candidate checks.
//! No feed URL, production trust, scheduler, artifact download, or activation is configured here.

use crate::{
    platform_settings::UpdatePreferences,
    release_auth::{AuthenticatedManifest, Keyring, MAX_ENVELOPE_BYTES},
    release_manifest::HostContext,
    release_store::{Error as StoreError, ReleaseStore},
    release_transaction::{DownloadError, UpdateTrigger},
    release_transport::{self, Transport},
};
use std::{
    io::{self, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub struct FetchOptions<'a> {
    pub trigger: UpdateTrigger,
    pub preferences: UpdatePreferences,
    pub total_timeout: Duration,
    pub cancelled: &'a AtomicBool,
}

/// Authenticated and compatible with the store's high-water state at check time. The artifact
/// coordinator must recheck this envelope under its own writer lock before requesting artifacts.
#[derive(Debug)]
pub struct CheckedRelease {
    envelope: Vec<u8>,
    manifest: AuthenticatedManifest,
}
impl CheckedRelease {
    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }

    pub fn manifest(&self) -> &AuthenticatedManifest {
        &self.manifest
    }
}

#[derive(Debug)]
pub enum FetchOutcome {
    AutomaticUpdatesDisabled,
    AlreadyCurrent,
    Available(CheckedRelease),
}

/// Fetch one signed envelope through native HTTPS with redirects disabled, then authenticate and
/// apply the existing compatibility, freshness, replay, recovery, and pinned-release checks.
/// Run in a bounded caller task, never on the UI thread. No artifact URLs are requested here.
pub fn fetch_candidate(
    root: &Path,
    keys: &Keyring,
    feed_url: &str,
    host: &HostContext<'_>,
    options: &FetchOptions<'_>,
) -> Result<FetchOutcome, DownloadError> {
    fetch_candidate_with_transport(
        root,
        keys,
        feed_url,
        host,
        options,
        &mut release_transport::WinHttp,
    )
}

/// Fixture-injectable boundary. The response is capped at the authentication parser's envelope
/// limit even if an injected transport ignores its byte budget. Partial/invalid bytes are discarded.
/// Automatic opt-out returns before filesystem or network I/O; manual checks remain available.
/// The store lock is held only during candidate validation, then released. The returned envelope
/// can be passed to `download_for_next_launch`, which repeats all store checks before artifact I/O.
/// Cancellation/deadline checks are cooperative between native calls and bounded validation steps.
pub fn fetch_candidate_with_transport(
    root: &Path,
    keys: &Keyring,
    feed_url: &str,
    host: &HostContext<'_>,
    options: &FetchOptions<'_>,
    transport: &mut impl Transport,
) -> Result<FetchOutcome, DownloadError> {
    if options.trigger == UpdateTrigger::Automatic && !options.preferences.auto_update {
        return Ok(FetchOutcome::AutomaticUpdatesDisabled);
    }
    fetch_checked_release(
        feed_url,
        options.total_timeout,
        options.cancelled,
        transport,
        |envelope| {
            ReleaseStore::open(root)?.check_download_candidate_with_trigger(
                keys,
                envelope,
                host,
                options.trigger,
            )
        },
    )
    .map(|checked| checked.map_or(FetchOutcome::AlreadyCurrent, FetchOutcome::Available))
}

/// A check requires an existing store. Only an explicit manual request can see an exact release
/// previously withheld by policy.
pub(crate) fn fetch_candidate_for_check_with_transport(
    root: &Path,
    keys: &Keyring,
    feed_url: &str,
    host: &HostContext<'_>,
    trigger: UpdateTrigger,
    total_timeout: Duration,
    cancelled: &AtomicBool,
    transport: &mut impl Transport,
) -> Result<Option<CheckedRelease>, DownloadError> {
    fetch_checked_release(feed_url, total_timeout, cancelled, transport, |envelope| {
        ReleaseStore::open_existing(root)?
            .check_download_candidate_with_trigger(keys, envelope, host, trigger)
    })
}

fn fetch_checked_release(
    feed_url: &str,
    total_timeout: Duration,
    cancelled: &AtomicBool,
    transport: &mut impl Transport,
    check_candidate: impl FnOnce(&[u8]) -> Result<Option<AuthenticatedManifest>, StoreError>,
) -> Result<Option<CheckedRelease>, DownloadError> {
    if total_timeout.is_zero() {
        return Err(release_transport::Error::InvalidLimits.into());
    }
    let deadline = Instant::now()
        .checked_add(total_timeout)
        .ok_or(release_transport::Error::InvalidLimits)?;
    release_transport::validate_https_url(feed_url)?;
    let timeout = remaining(deadline, cancelled)?;
    let mut sink = EnvelopeBuffer {
        bytes: Vec::new(),
        exceeded: false,
    };
    let result = transport.download(
        feed_url,
        &mut sink,
        MAX_ENVELOPE_BYTES as u64,
        timeout,
        cancelled,
    );
    if sink.exceeded {
        return Err(release_transport::Error::TooLarge.into());
    }
    let info = result?;
    remaining(deadline, cancelled)?;
    if info.bytes_written != sink.bytes.len() as u64
        || info
            .declared_length
            .is_some_and(|length| length != info.bytes_written)
    {
        return Err(release_transport::Error::LengthMismatch.into());
    }
    let manifest = check_candidate(&sink.bytes)?;
    remaining(deadline, cancelled)?;
    Ok(manifest.map(|manifest| CheckedRelease {
        envelope: sink.bytes,
        manifest,
    }))
}

fn remaining(
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<Duration, release_transport::Error> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(release_transport::Error::Cancelled);
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(release_transport::Error::DeadlineExceeded)
}

struct EnvelopeBuffer {
    bytes: Vec<u8>,
    exceeded: bool,
}
impl Write for EnvelopeBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_ENVELOPE_BYTES.saturating_sub(self.bytes.len()) {
            self.exceeded = true;
            return Err(io::Error::other("release envelope exceeds size limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
