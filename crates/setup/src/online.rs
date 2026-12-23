//! Manual, one-shot online release preparation for the stable Setup bootstrap.
//! GPL-3.0-or-later; uses the shared authenticated release transaction unchanged.
//!
//! Call only for an explicit online install/repair choice, off the UI thread. This stages an
//! immutable pending release. The optional orchestration installs/verifies only typed bootstrap
//! files; it never registers shortcuts, launches, acknowledges health, modifies preferences/custom
//! packages, or invokes the embedded offline path.

use embercord_core::{
    bootstrap_install::{self, BootstrapPayload},
    platform_settings::UpdatePreferences,
    release_manifest::{Error as ManifestError, HostContext},
    release_store::Error as StoreError,
    release_transaction::{DownloadError, DownloadOptions, StageOutcome, UpdateTrigger},
    release_transport::{self, Transport},
    release_update, runtime_selection,
};
use std::{
    io,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(all(test, windows))]
#[path = "online_official_acceptance.rs"]
mod official_acceptance;

pub use embercord_core::release_update::{
    UpdateOutcome as Outcome, UpdateSource as Source, production_source,
};

/// Short status the installer UI can show when the installed release was not tested with this
/// Discord build. Installing on such a build is allowed; it is never refused for this reason.
pub const UNTESTED_HOST_STATUS: &str = embercord_core::untested_host::NOTICE;

/// Read-only: `Some(UNTESTED_HOST_STATUS)` when the installed (or just staged) signed release does
/// not list the Discord executable at `phoenix_path` as tested. `None` when it does, or when there
/// is no verifiable installed release to ask (callers then show nothing rather than guessing).
pub fn untested_host_status(
    root: &Path,
    phoenix_path: &Path,
    keys: &embercord_core::release_auth::Keyring,
) -> Option<&'static str> {
    const MAX_RECORD: u64 = 256 * 1024;
    const MAX_ENVELOPE: u64 = 4 * 1024 * 1024;
    let read = |path: &Path, limit: u64| -> Option<Vec<u8>> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        (meta.is_file() && meta.len() <= limit).then(|| std::fs::read(path).ok())?
    };
    let record: serde_json::Value =
        serde_json::from_slice(&read(&root.join("active-release.json"), MAX_RECORD)?).ok()?;
    let id = record["current"]["metadata"]["release_id"].as_str()?;
    if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    let envelope = read(
        &root.join("releases").join(id).join("manifest.envelope.json"),
        MAX_ENVELOPE,
    )?;
    let manifest = keys.verify(&envelope).ok()?;
    if manifest.metadata().release_id != id {
        return None;
    }
    let phoenix = runtime_selection::inspect_phoenix(phoenix_path).ok()?;
    (!manifest.tests_host(phoenix.build_id(), phoenix.executable_sha256()))
        .then_some(UNTESTED_HOST_STATUS)
}

/// Readiness for explicit authenticated release discovery, independent of bundled runtime
/// compatibility. It grants no candidate/install authority; prepare_for_phoenix checks the exact
/// selected host and the shared transaction verifies the signed candidate before staging.
pub fn production_availability() -> Result<Source<'static>, &'static str> {
    let source = production_source()
        .filter(|source| source.keys.is_configured())
        .ok_or("Online installation is unavailable: this Setup has no configured production release source and signing trust. Obtain a publisher-configured release installer. No online installation was attempted.")?;
    if env!("CARGO_PKG_VERSION").ends_with("-dev") {
        return Err(
            "Online installation is unavailable in this pinned development build. Obtain a publisher-configured release installer; no release was fetched or staged.",
        );
    }
    Ok(source)
}

pub struct Budget<'a> {
    pub max_total_bytes: u64,
    pub total_timeout: Duration,
    pub cancelled: &'a AtomicBool,
}

/// A queued Cancel or unusable budget must stop before ownership/host inspection, not merely
/// before the first network request. Keep the unconfigured-source and development-pin gates first.
fn check_budget(budget: &Budget<'_>) -> Result<(), DownloadError> {
    if budget.max_total_bytes == 0
        || budget.total_timeout.is_zero()
        || Instant::now().checked_add(budget.total_timeout).is_none()
    {
        return Err(release_transport::Error::InvalidLimits.into());
    }
    if budget.cancelled.load(Ordering::Relaxed) {
        return Err(release_transport::Error::Cancelled.into());
    }
    Ok(())
}

/// Use native bounded HTTPS for one feed plus its authenticated artifact set.
/// The caller supplies current inspected host facts and retains their file guards through return.
/// Unconfigured source/trust returns before filesystem/network I/O. Errors do not authorize a
/// silent embedded downgrade; the caller keeps offline repair/uninstall independently available.
pub fn prepare(
    root: &Path,
    source: Option<Source<'_>>,
    host: &HostContext<'_>,
    budget: &Budget<'_>,
) -> Result<Outcome, DownloadError> {
    prepare_with_transport(root, source, host, budget, &mut release_transport::WinHttp)
}

/// Shared transport seam for local fixtures. It grants no trust: every configured response still
/// passes the core signature, compatibility, replay, size/hash and writer-locked staging checks.
/// Feed and artifacts share a deadline and cancellation flag; no worker/retry loop is created.
pub fn prepare_with_transport(
    root: &Path,
    source: Option<Source<'_>>,
    host: &HostContext<'_>,
    budget: &Budget<'_>,
    transport: &mut impl Transport,
) -> Result<Outcome, DownloadError> {
    let Some(source) = source.filter(|source| source.keys.is_configured()) else {
        return Ok(Outcome::Unconfigured);
    };
    // Setup must not fetch before discovering that the chosen development install is pinned.
    // Core repeats compatibility checks for configured release installs after authentication.
    if host.development_build {
        return Err(StoreError::Manifest(ManifestError::PinnedDevelopmentBuild).into());
    }
    check_budget(budget)?;
    release_update::check_and_stage_for_next_launch_with_transport(
        root,
        Some(source),
        host,
        &DownloadOptions {
            trigger: UpdateTrigger::Manual,
            // Explicit Setup preparation is manual. These values are transaction intent only;
            // they neither read nor overwrite the user's persisted automatic-update choices.
            preferences: UpdatePreferences {
                auto_update: false,
                auto_update_notification: false,
            },
            max_total_bytes: budget.max_total_bytes,
            total_timeout: budget.total_timeout,
            cancelled: budget.cancelled,
        },
        transport,
    )
}

#[derive(Debug)]
pub enum BootstrapError {
    Cancelled,
    Install(io::Error),
    Verify(io::Error),
    Damaged(Vec<String>),
}
impl std::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Cancelled => "bootstrap installation cancelled",
            Self::Install(_) => "bootstrap file transaction failed",
            Self::Verify(_) | Self::Damaged(_) => "bootstrap verification failed",
        })
    }
}
impl std::error::Error for BootstrapError {}

#[derive(Debug)]
pub enum InstallError {
    Ownership(io::Error),
    Host(runtime_selection::Error),
    ClockUnavailable,
    Preparation(DownloadError),
    UnexpectedAutomaticPolicy,
    UnexpectedCandidateChange,
}
impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ownership(_) => f.write_str("bootstrap ownership preflight failed"),
            Self::Host(error) => error.fmt(f),
            Self::ClockUnavailable => f.write_str("current UNIX time is unavailable"),
            Self::Preparation(error) => error.fmt(f),
            Self::UnexpectedAutomaticPolicy => {
                f.write_str("unexpected automatic policy in manual Setup preparation")
            }
            Self::UnexpectedCandidateChange => {
                f.write_str("unexpected candidate change in Setup preparation")
            }
        }
    }
}
impl std::error::Error for InstallError {}

/// Runtime preparation and bootstrap verification are separate facts; neither proves launch health.
#[derive(Debug)]
pub enum InstallOutcome {
    Unconfigured,
    BootstrapVerified {
        runtime: StageOutcome,
    },
    BootstrapRepairRequired {
        runtime: StageOutcome,
        error: BootstrapError,
    },
}

/// Real Setup host boundary. Call off the UI thread with the explicitly selected executable and
/// embedded bootstrap bytes. No target discovery, fallback identity or configurable trust is added.
/// Source/trust and this Setup binary's Cargo '-dev' pin precede host inspection and all root I/O.
/// The exact inspected Phoenix read guard remains alive through preparation and bootstrap writes.
pub fn prepare_for_phoenix(
    root: &Path,
    phoenix_path: &Path,
    source: Option<Source<'_>>,
    budget: &Budget<'_>,
    payload: &BootstrapPayload<'_>,
) -> Result<InstallOutcome, InstallError> {
    let Some(source) = source.filter(|source| source.keys.is_configured()) else {
        return Ok(InstallOutcome::Unconfigured);
    };
    let development_build = env!("CARGO_PKG_VERSION").ends_with("-dev");
    if development_build {
        return Err(InstallError::Preparation(
            StoreError::Manifest(ManifestError::PinnedDevelopmentBuild).into(),
        ));
    }
    check_budget(budget).map_err(InstallError::Preparation)?;
    let support = embercord_core::bootstrap_support::compiled();
    let version = format!(
        "{}.{}.{}",
        support.version.major, support.version.minor, support.version.patch
    );
    bootstrap_install::preflight_bootstrap(root, payload, &version)
        .map_err(InstallError::Ownership)?;
    check_budget(budget).map_err(InstallError::Preparation)?;
    let phoenix = runtime_selection::inspect_phoenix(phoenix_path).map_err(InstallError::Host)?;
    check_budget(budget).map_err(InstallError::Preparation)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| InstallError::ClockUnavailable)?
        .as_secs();
    let host = HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: phoenix.build_id(),
        phoenix_executable_sha256: phoenix.executable_sha256(),
        now,
        development_build,
        installed: None, // The shared transaction derives authenticated high-water state itself.
    };
    let outcome =
        prepare_and_install_bootstrap(root, Some(source), &host, budget, payload, &version);
    drop(phoenix);
    outcome
}

/// Explicit supplied-host seam for controlled callers/fixtures; real Setup uses prepare_for_phoenix.
/// One explicit manual preparation followed by bootstrap-only install/verify. The source/trust gate
/// precedes all I/O. Read-only ownership preflight precedes even feed retrieval, so refused legacy
/// or unowned roots do not gain versioned selector markers. Core repeats ownership under its lock.
pub fn prepare_and_install_bootstrap(
    root: &Path,
    source: Option<Source<'_>>,
    host: &HostContext<'_>,
    budget: &Budget<'_>,
    payload: &BootstrapPayload<'_>,
    bootstrap_version: &str,
) -> Result<InstallOutcome, InstallError> {
    prepare_and_install_bootstrap_with_transport(
        root,
        source,
        host,
        budget,
        payload,
        bootstrap_version,
        &mut release_transport::WinHttp,
    )
}

/// Injectable transport remains subject to the authenticated core pipeline. A post-stage bootstrap
/// failure returns its exact StageOutcome as a partial result, never rolls back/resets/offers the
/// runtime, and must be retried with repair_bootstrap rather than refetching the pending release.
pub fn prepare_and_install_bootstrap_with_transport(
    root: &Path,
    source: Option<Source<'_>>,
    host: &HostContext<'_>,
    budget: &Budget<'_>,
    payload: &BootstrapPayload<'_>,
    bootstrap_version: &str,
    transport: &mut impl Transport,
) -> Result<InstallOutcome, InstallError> {
    let Some(source) = source.filter(|source| source.keys.is_configured()) else {
        return Ok(InstallOutcome::Unconfigured);
    };
    if host.development_build {
        return Err(InstallError::Preparation(
            StoreError::Manifest(ManifestError::PinnedDevelopmentBuild).into(),
        ));
    }
    check_budget(budget).map_err(InstallError::Preparation)?;
    bootstrap_install::preflight_bootstrap(root, payload, bootstrap_version)
        .map_err(InstallError::Ownership)?;
    let runtime = match prepare_with_transport(root, Some(source), host, budget, transport)
        .map_err(InstallError::Preparation)?
    {
        Outcome::Unconfigured => return Ok(InstallOutcome::Unconfigured),
        Outcome::AutomaticUpdatesDisabled => return Err(InstallError::UnexpectedAutomaticPolicy),
        Outcome::CandidateChanged => return Err(InstallError::UnexpectedCandidateChange),
        Outcome::Staged(runtime) => runtime,
    };
    let bootstrap = if budget.cancelled.load(Ordering::Relaxed) {
        Err(BootstrapError::Cancelled)
    } else {
        repair_bootstrap(root, payload, bootstrap_version)
    };
    Ok(match bootstrap {
        Ok(()) => InstallOutcome::BootstrapVerified { runtime },
        Err(error) => InstallOutcome::BootstrapRepairRequired { runtime, error },
    })
}

/// Explicit independent bootstrap-only retry, including after a pending release was staged.
/// No source, host, transport, download, store recovery, launch offer or health token is involved.
/// Success proves only the six bootstrap files match their receipt; it says nothing about runtime
/// presence/compatibility/health. Do not re-enter authenticated staging to retry a file transaction:
/// the existing pending transaction intentionally makes another stage return RecoveryRequired.
pub fn repair_bootstrap(
    root: &Path,
    payload: &BootstrapPayload<'_>,
    bootstrap_version: &str,
) -> Result<(), BootstrapError> {
    bootstrap_install::install_bootstrap(root, payload, bootstrap_version)
        .map_err(BootstrapError::Install)?;
    verify_bootstrap(root)
}

/// Existing-layout offline repair requires an exact version match before any writer/scaffold I/O.
/// This is not an initial installation, bootstrap upgrade or runtime repair/recovery path.
pub fn repair_existing_bootstrap(
    root: &Path,
    payload: &BootstrapPayload<'_>,
    bootstrap_version: &str,
) -> Result<(), BootstrapError> {
    bootstrap_install::repair_matching_bootstrap(root, payload, bootstrap_version)
        .map_err(BootstrapError::Install)?;
    verify_bootstrap(root)
}

fn verify_bootstrap(root: &Path) -> Result<(), BootstrapError> {
    let damaged = bootstrap_install::verify_bootstrap(root).map_err(BootstrapError::Verify)?;
    if damaged.is_empty() {
        Ok(())
    } else {
        Err(BootstrapError::Damaged(damaged))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_core::{
        release_auth::{KeySpec, Keyring},
        release_manifest::{Channel, Version},
        release_transport::{DownloadInfo, Error},
    };
    use std::io::Write;

    struct NoIo;
    impl Transport for NoIo {
        fn download(
            &mut self,
            _: &str,
            _: &mut dyn Write,
            _: u64,
            _: Duration,
            _: &AtomicBool,
        ) -> Result<DownloadInfo, Error> {
            panic!("Setup must stop before contacting a transport")
        }
    }

    #[test]
    fn configured_cancel_and_invalid_budget_stop_before_ownership_or_transport() {
        // RFC 8032 public test key: fixture trust only; no production key/feed is configured.
        let keys = Keyring::from_trusted_keys(&[KeySpec {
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
        let host = HostContext {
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
            phoenix_build_id: "fixture",
            phoenix_executable_sha256: "",
            now: 1,
            development_build: false,
            installed: None,
        };
        let payload = BootstrapPayload {
            launcher: &[],
            setup: &[],
            license: &[],
            notices: &[],
            gate_license: &[],
            corresponding_source: &[],
        };
        let root = Path::new("not-an-install-root");
        for (cancelled, max_total_bytes, total_timeout, expected_cancel) in [
            (true, 1, Duration::from_secs(1), true),
            (false, 0, Duration::from_secs(1), false),
            (false, 1, Duration::ZERO, false),
            (false, 1, Duration::MAX, false),
        ] {
            let cancelled = AtomicBool::new(cancelled);
            let budget = Budget {
                max_total_bytes,
                total_timeout,
                cancelled: &cancelled,
            };
            let source = || {
                Some(Source {
                    feed_url: "https://example.invalid/fixture",
                    keys: &keys,
                })
            };
            let expected = |error: &DownloadError| {
                matches!(error,
                    DownloadError::Transport(Error::Cancelled) if expected_cancel
                ) || matches!(error,
                    DownloadError::Transport(Error::InvalidLimits) if !expected_cancel
                )
            };
            assert!(expected(
                &prepare_with_transport(root, source(), &host, &budget, &mut NoIo).unwrap_err()
            ));
            // Empty bootstrap members and the invalid root would otherwise fail preflight first.
            let error = prepare_and_install_bootstrap_with_transport(
                root,
                source(),
                &host,
                &budget,
                &payload,
                "1.0.0",
                &mut NoIo,
            )
            .unwrap_err();
            assert!(matches!(error, InstallError::Preparation(error) if expected(&error)));
        }
    }

    #[test]
    fn unconfigured_setup_does_no_io_even_with_invalid_host_root_and_budget() {
        let host = HostContext {
            bootstrap: Version {
                major: 0,
                minor: 0,
                patch: 0,
            },
            protocol: 0,
            channel: Channel::Stable,
            platform: "unsupported",
            runtime_abi: 0,
            package_abi: 0,
            catalog_schema: 0,
            settings_schema: 0,
            phoenix_build_id: "",
            phoenix_executable_sha256: "",
            now: 0,
            development_build: true,
            installed: None,
        };
        let cancelled = AtomicBool::new(true);
        let budget = Budget {
            max_total_bytes: 0,
            total_timeout: Duration::ZERO,
            cancelled: &cancelled,
        };
        // This relative root is rejected by the store if the filesystem boundary is reached.
        let root = Path::new("not-an-install-root");
        let keys = Keyring::unconfigured();
        for source in [
            None,
            Some(Source {
                feed_url: "invalid",
                keys: &keys,
            }),
        ] {
            let orchestration_source = source.as_ref().map(|source| Source {
                feed_url: source.feed_url,
                keys: source.keys,
            });
            let inspected_source = source.as_ref().map(|source| Source {
                feed_url: source.feed_url,
                keys: source.keys,
            });
            assert_eq!(
                prepare_with_transport(root, source, &host, &budget, &mut NoIo).unwrap(),
                Outcome::Unconfigured
            );
            let empty_payload = BootstrapPayload {
                launcher: &[],
                setup: &[],
                license: &[],
                notices: &[],
                gate_license: &[],
                corresponding_source: &[],
            };
            assert!(matches!(
                prepare_and_install_bootstrap_with_transport(
                    root,
                    orchestration_source,
                    &host,
                    &budget,
                    &empty_payload,
                    "",
                    &mut NoIo
                )
                .unwrap(),
                InstallOutcome::Unconfigured
            ));
            assert!(matches!(
                prepare_for_phoenix(
                    root,
                    Path::new("invalid-guarded-phoenix.exe"),
                    inspected_source,
                    &budget,
                    &empty_payload
                )
                .unwrap(),
                InstallOutcome::Unconfigured
            ));
        }
    }
}
