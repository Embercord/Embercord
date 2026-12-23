//! Exercise the installed update transaction using two publisher-signed candidate directories.
//! Local transport and simulated health. EMBERCORD_OFFLINE_PHOENIX lets the
//! Windows fixture check the selected file and catalog plan without launching it.
use embercord_core::{
    bootstrap_support,
    runtime_selection::{self, CatalogPreparation},
    platform_settings::UpdateMode,
    release_auth::{self, Keyring, MAX_ENVELOPE_BYTES},
    release_manifest::{self, HostContext},
    release_store::{self, RecoveryOutcome, ReleaseRef, ReleaseStore},
    release_transaction::{self, DownloadError, DownloadOptions, StageOutcome, UpdateTrigger},
    release_transport::{DownloadInfo, Error as TransportError, Transport},
    release_update::{self, CheckOutcome, UpdateOutcome, UpdateSource},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(120);
const BYTE_BUDGET: u64 = 256 * 1024 * 1024;
const ENVELOPE: &str = "manifest.envelope.json";

#[derive(Deserialize)]
struct CompatibilityFixture {
    issued_at: u64,
    phoenix: Vec<PhoenixFixture>,
}

#[derive(Deserialize, PartialEq)]
struct PhoenixFixture {
    build_id: String,
    executable_sha256: String,
}

struct Candidate {
    release: ReleaseRef,
    compatibility: CompatibilityFixture,
    envelope: Vec<u8>,
    artifacts: BTreeMap<String, PathBuf>,
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other(
            "candidate metadata exceeds its size limit",
        ));
    }
    Ok(bytes)
}

impl Candidate {
    fn open(root: &Path, keys: &Keyring) -> Self {
        let releases = root.join("releases");
        let envelope = read_bounded(
            &releases.join("experimental").join(ENVELOPE),
            MAX_ENVELOPE_BYTES,
        )
        .expect("read candidate feed file");
        let manifest = keys
            .verify(&envelope)
            .expect("verify publisher-signed feed");
        let metadata = manifest.metadata();
        let package = releases.join(&metadata.release_id);
        assert_eq!(
            read_bounded(&package.join(ENVELOPE), MAX_ENVELOPE_BYTES)
                .expect("read candidate package envelope"),
            envelope,
            "feed and candidate package must use the same signed envelope"
        );
        let manifest_sha256 = manifest.manifest_sha256().to_owned();
        let manifest_bytes = read_bounded(
            &package.join("manifest.json"),
            release_manifest::MAX_MANIFEST_BYTES,
        )
        .expect("read candidate manifest");
        assert_eq!(
            format!("{:x}", Sha256::digest(&manifest_bytes)),
            manifest_sha256,
            "only authenticated manifest data may supply fixture compatibility"
        );
        Self {
            release: ReleaseRef {
                metadata,
                manifest_sha256,
            },
            compatibility: serde_json::from_slice(&manifest_bytes)
                .expect("read authenticated fixture compatibility"),
            envelope,
            artifacts: manifest
                .artifacts()
                .map(|member| (member.url.to_owned(), package.join(member.name)))
                .collect(),
        }
    }

    fn feed<'a>(&'a self, url: &'a str) -> LocalFeed<'a> {
        LocalFeed {
            candidate: self,
            url,
            fault: Fault::None,
            feed_requests: 0,
            artifact_requests: 0,
        }
    }
}

#[derive(Clone, Copy)]
enum Fault {
    None,
    Offline,
    BadSignature,
    Interrupted,
    Cancelled,
    CorruptArtifact,
}

struct LocalFeed<'a> {
    candidate: &'a Candidate,
    url: &'a str,
    fault: Fault,
    feed_requests: usize,
    artifact_requests: usize,
}

impl Transport for LocalFeed<'_> {
    fn download(
        &mut self,
        url: &str,
        sink: &mut dyn Write,
        max_bytes: u64,
        _: Duration,
        cancelled: &AtomicBool,
    ) -> Result<DownloadInfo, TransportError> {
        if url == self.url {
            self.feed_requests += 1;
            let envelope = match self.fault {
                Fault::Offline => return Err(TransportError::Network),
                Fault::BadSignature => {
                    let mut envelope: serde_json::Value =
                        serde_json::from_slice(&self.candidate.envelope).unwrap();
                    let mut signature = envelope["signature_hex"].as_str().unwrap().to_owned();
                    let changed = if signature.starts_with('0') { "1" } else { "0" };
                    signature.replace_range(..1, changed);
                    envelope["signature_hex"] = signature.into();
                    serde_json::to_vec(&envelope).unwrap()
                }
                _ => self.candidate.envelope.clone(),
            };
            let size = envelope.len() as u64;
            if size > max_bytes {
                return Err(TransportError::TooLarge);
            }
            sink.write_all(&envelope).map_err(TransportError::Sink)?;
            return Ok(DownloadInfo {
                bytes_written: size,
                declared_length: Some(size),
            });
        }

        self.artifact_requests += 1;
        let path = self
            .candidate
            .artifacts
            .get(url)
            .ok_or(TransportError::InvalidUrl)?;
        let mut file = File::open(path).map_err(|_| TransportError::Network)?;
        let declared = file.metadata().map_err(|_| TransportError::Network)?.len();
        if declared > max_bytes {
            return Err(TransportError::TooLarge);
        }
        let mut chunk = [0; 8192];
        let mut bytes_written = 0;
        loop {
            let count = file.read(&mut chunk).map_err(|_| TransportError::Network)?;
            if count == 0 {
                break;
            }
            if bytes_written + count as u64 > max_bytes {
                return Err(TransportError::TooLarge);
            }
            let inject = self.artifact_requests == 2 && bytes_written == 0;
            if inject && matches!(self.fault, Fault::CorruptArtifact) {
                chunk[0] ^= 1;
            }
            let written = if inject && matches!(self.fault, Fault::Interrupted | Fault::Cancelled) {
                count.div_ceil(2)
            } else {
                count
            };
            sink.write_all(&chunk[..written])
                .map_err(TransportError::Sink)?;
            bytes_written += written as u64;
            if inject {
                match self.fault {
                    Fault::Interrupted => return Err(TransportError::Network),
                    // Let the real downloader see cancellation even when the response itself
                    // appears to finish normally.
                    Fault::Cancelled => {
                        cancelled.store(true, Ordering::Release);
                        break;
                    }
                    _ => {}
                }
            }
        }
        Ok(DownloadInfo {
            bytes_written,
            declared_length: Some(declared),
        })
    }
}

/// A fresh, uniquely named temporary directory created by this runner.
struct Scratch(PathBuf);
impl Scratch {
    fn create() -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().canonicalize().unwrap().join(format!(
            "embercord-offline-update-{}-{timestamp}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create fresh test directory");
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("Could not remove the temporary update fixture: {error}");
        }
    }
}

fn pending(outcome: UpdateOutcome, expected: &ReleaseRef) -> u64 {
    match outcome {
        UpdateOutcome::Staged(StageOutcome::PendingNextLaunch {
            release,
            generation,
        }) => {
            assert_eq!(&release, expected);
            generation
        }
        other => panic!("expected exact pending release, got {other:?}"),
    }
}

fn run(previous_dir: &Path, next_dir: &Path) {
    let source =
        release_update::production_source().expect("requires a publisher-configured build");
    let keys = source.keys;
    let previous = Candidate::open(previous_dir, keys);
    let next = Candidate::open(next_dir, keys);
    assert_eq!(
        previous.release.metadata.sequence.checked_add(1),
        Some(next.release.metadata.sequence)
    );
    assert_ne!(
        previous.release.metadata.release_id,
        next.release.metadata.release_id
    );
    let identity = previous
        .compatibility
        .phoenix
        .iter()
        .find(|identity| next.compatibility.phoenix.contains(identity))
        .expect("both candidates must support the same fixture host");
    let support = bootstrap_support::compiled();
    let actual_host = env::var_os("EMBERCORD_OFFLINE_PHOENIX").map(PathBuf::from);
    let host = HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: &identity.build_id,
        phoenix_executable_sha256: &identity.executable_sha256,
        now: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        development_build: false,
        installed: None,
    };
    let scratch = Scratch::create();
    let root = scratch.0.join("Embercord");
    #[cfg(windows)]
    {
        // SAFETY: this Windows-only fixture runs in its own process. Isolate
        // all private app data before the first transaction or cache read.
        unsafe { env::set_var("APPDATA", scratch.0.join("profile")) };
    }
    let record = scratch.0.join("profile/Embercord/compatibility/catalog-plan.json");
    let configured = || {
        Some(UpdateSource {
            feed_url: source.feed_url,
            keys,
        })
    };
    let cancelled = AtomicBool::new(false);
    let manual = DownloadOptions {
        trigger: UpdateTrigger::Manual,
        preferences: UpdateMode::Manual.release_preferences(),
        max_total_bytes: BYTE_BUDGET,
        total_timeout: TIMEOUT,
        cancelled: &cancelled,
    };
    let automatic = DownloadOptions {
        trigger: UpdateTrigger::Automatic,
        preferences: UpdateMode::Automatic.release_preferences(),
        ..manual
    };
    let stage = |options: &DownloadOptions<'_>, feed: &mut LocalFeed<'_>| {
        release_update::check_and_stage_for_next_launch_with_transport(
            &root,
            configured(),
            &host,
            options,
            feed,
        )
    };
    let check = |host: &HostContext<'_>, trigger, feed: &mut LocalFeed<'_>| {
        release_update::check_for_available_update_with_transport(
            &root,
            configured(),
            host,
            trigger,
            TIMEOUT,
            &cancelled,
            feed,
        )
    };

    let mut previous_feed = previous.feed(source.feed_url);
    let previous_generation = pending(
        stage(&manual, &mut previous_feed).unwrap(),
        &previous.release,
    );
    assert_eq!(previous_feed.artifact_requests, previous.artifacts.len());
    let (permit, health) =
        release_transaction::prepare_next_launch(&root, keys, [1; 32], None).unwrap();
    assert_eq!(permit.generation(), previous_generation);
    assert_eq!(permit.release(), &previous.release);
    if let Some(phoenix) = actual_host.as_deref() {
        let start = std::time::Instant::now();
        let launch = runtime_selection::select_pending(&root, phoenix, keys, &support, permit).unwrap();
        assert_eq!(launch.catalog_preparation(), Some(CatalogPreparation::Verified));
        println!("Fresh install prepared a verified plan. Full file selection took {:?}.", start.elapsed());
    }
    // Simulate the independent health decision only inside this fresh isolated store.
    ReleaseStore::open(&root)
        .unwrap()
        .acknowledge_health(keys, health)
        .unwrap();

    if let Some(phoenix) = actual_host.as_deref() {
        let select = |expected| {
            let start = std::time::Instant::now();
            let proven = runtime_selection::select_for_launch(&root, phoenix, keys, &support).unwrap();
            assert_eq!(proven.catalog_preparation(), Some(expected));
            assert_eq!(proven.release(), Some(&previous.release));
            println!("File selection {expected:?} took {:?}.", start.elapsed());
        };
        let original = fs::read(&record).unwrap();
        let startup_order = || embercord_core::experimental_startup_catalog().unwrap().1;
        let expected = startup_order().expect("signed catalog order available to desktop");
        select(CatalogPreparation::Verified);
        fs::write(&record, b"broken disposable plan").unwrap();
        assert!(startup_order().is_none());
        select(CatalogPreparation::Recomputed);
        assert_eq!(startup_order().as_deref(), Some(expected.as_slice()));
        assert_eq!(fs::read(&record).unwrap(), original);
        select(CatalogPreparation::Verified);
    }
    let state_path = root.join("active-release.json");
    let baseline = fs::read(&state_path).unwrap();
    let release_directory = |candidate: &Candidate| {
        root.join("releases")
            .join(&candidate.release.metadata.release_id)
    };
    let assert_unchanged = || {
        assert_eq!(fs::read(&state_path).unwrap(), baseline);
        assert!(!root.join("update-journal.json").exists());
        assert!(!root.join(".update-stage").exists());
        assert!(!release_directory(&next).exists());
    };

    let trigger = UpdateTrigger::Manual;
    assert_eq!(
        check(&host, trigger, &mut previous.feed(source.feed_url)).unwrap(),
        CheckOutcome::AlreadyCurrent
    );
    let mut available = next.feed(source.feed_url);
    assert_eq!(
        check(&host, trigger, &mut available).unwrap(),
        CheckOutcome::Available(next.release.clone())
    );
    assert_eq!(
        (available.feed_requests, available.artifact_requests),
        (1, 0)
    );
    let exact = |feed: &mut LocalFeed<'_>| {
        release_update::stage_available_update_for_next_launch_with_transport(
            &root,
            configured(),
            &host,
            &manual,
            &next.release,
            feed,
        )
    };
    let mut changed_offer = previous.feed(source.feed_url);
    assert_eq!(
        exact(&mut changed_offer).unwrap(),
        UpdateOutcome::CandidateChanged
    );
    assert_eq!(
        (changed_offer.feed_requests, changed_offer.artifact_requests),
        (1, 0)
    );

    let mut opted_out = next.feed(source.feed_url);
    assert_eq!(
        stage(
            &DownloadOptions {
                trigger: UpdateTrigger::Automatic,
                ..manual
            },
            &mut opted_out
        )
        .unwrap(),
        UpdateOutcome::AutomaticUpdatesDisabled
    );
    assert_eq!(
        (opted_out.feed_requests, opted_out.artifact_requests),
        (0, 0)
    );

    // Signed metadata has no expiry: a release stays installable long after it was issued.
    let long_after_issue = HostContext {
        now: next.compatibility.issued_at + 10 * 365 * 24 * 60 * 60,
        installed: None,
        ..host
    };
    let mut aged = next.feed(source.feed_url);
    assert_eq!(
        check(&long_after_issue, trigger, &mut aged).unwrap(),
        CheckOutcome::Available(next.release.clone())
    );
    assert_eq!((aged.feed_requests, aged.artifact_requests), (1, 0));
    assert_unchanged();

    // An unlisted Phoenix executable is no longer a refusal (tested builds are informational).
    let not_yet_valid = HostContext {
        now: next.compatibility.issued_at.saturating_sub(301),
        installed: None,
        ..host
    };
    for (fixture, reason) in [
        (not_yet_valid, release_manifest::Error::MetadataNotYetValid),
    ] {
        let mut feed = next.feed(source.feed_url);
        assert!(matches!(
            check(&fixture, trigger, &mut feed),
            Err(DownloadError::Store(release_store::Error::Manifest(error))) if error == reason
        ));
        assert_eq!((feed.feed_requests, feed.artifact_requests), (1, 0));
        assert_unchanged();
    }

    for (fault, artifact_requests) in [
        (Fault::Offline, 0),
        (Fault::BadSignature, 0),
        (Fault::Interrupted, 2),
        (Fault::Cancelled, 2),
        (Fault::CorruptArtifact, 2),
    ] {
        let mut feed = next.feed(source.feed_url);
        feed.fault = fault;
        let error = exact(&mut feed).unwrap_err();
        assert!(
            match fault {
                Fault::Offline | Fault::Interrupted =>
                    matches!(error, DownloadError::Transport(TransportError::Network)),
                Fault::BadSignature => matches!(
                    error,
                    DownloadError::Store(release_store::Error::Authentication(
                        release_auth::Error::InvalidSignature
                    ))
                ),
                Fault::Cancelled =>
                    matches!(error, DownloadError::Transport(TransportError::Cancelled)),
                Fault::CorruptArtifact => matches!(
                    error,
                    DownloadError::Store(release_store::Error::Manifest(
                        release_manifest::Error::MemberHash
                    ))
                ),
                Fault::None => false,
            },
            "unexpected failure: {error:?}"
        );
        assert_eq!(
            (feed.feed_requests, feed.artifact_requests),
            (1, artifact_requests)
        );
        assert_eq!(
            cancelled.swap(false, Ordering::AcqRel),
            matches!(fault, Fault::Cancelled)
        );
        assert_unchanged();
    }

    let mut store = ReleaseStore::open(&root).unwrap();
    assert_eq!(store.recover(keys).unwrap(), RecoveryOutcome::Clean);
    assert_eq!(store.current(keys).unwrap(), Some(previous.release.clone()));
    drop(store);
    println!(
        "Passed feed checks, stale offer, opt-out, invalid metadata, offline and interrupted download, cancellation and artifact corruption."
    );

    let mut available = next.feed(source.feed_url);
    let automatic_generation = pending(stage(&automatic, &mut available).unwrap(), &next.release);
    assert!(automatic_generation > previous_generation);
    assert_eq!(available.artifact_requests, next.artifacts.len());
    assert!(matches!(
        release_transaction::prepare_next_launch(&root, keys, [2; 32], Some(manual.preferences)),
        Err(release_store::Error::PolicyWithheld)
    ));
    let mut store = ReleaseStore::open(&root).unwrap();
    assert_eq!(store.current(keys).unwrap(), Some(previous.release.clone()));
    assert_eq!(store.recover(keys).unwrap(), RecoveryOutcome::Clean);
    drop(store);
    assert!(matches!(
        check(
            &host,
            UpdateTrigger::Automatic,
            &mut next.feed(source.feed_url)
        ),
        Err(DownloadError::Store(
            release_store::Error::FailedReleasePinned
        ))
    ));
    assert_eq!(
        check(&host, trigger, &mut next.feed(source.feed_url)).unwrap(),
        CheckOutcome::Available(next.release.clone())
    );

    let mut available = next.feed(source.feed_url);
    let generation = pending(exact(&mut available).unwrap(), &next.release);
    assert!(generation > automatic_generation);
    assert_eq!(available.artifact_requests, next.artifacts.len());
    let (permit, health) =
        release_transaction::prepare_next_launch(&root, keys, [3; 32], None).unwrap();
    assert_eq!(permit.release(), &next.release);
    assert_eq!(permit.generation(), generation);
    if let Some(phoenix) = actual_host.as_deref() {
        let launch = runtime_selection::select_pending(&root, phoenix, keys, &support, permit).unwrap();
        assert_eq!(launch.catalog_preparation(), Some(CatalogPreparation::Verified));
        assert_eq!(launch.release(), Some(&next.release));
        println!("Signed update prepared and validated the successor plan.");
    }
    assert!(matches!(
        release_transaction::prepare_next_launch(&root, keys, [4; 32], None),
        Err(release_store::Error::LaunchAlreadyOffered)
    ));
    let mut store = ReleaseStore::open(&root).unwrap();
    store.acknowledge_health(keys, health).unwrap();
    assert_eq!(store.current(keys).unwrap(), Some(next.release.clone()));
    assert_eq!(store.recover(keys).unwrap(), RecoveryOutcome::Clean);
    store.rollback_previous(keys).unwrap();
    assert_eq!(store.current(keys).unwrap(), Some(previous.release.clone()));
    assert_eq!(
        store
            .verify_release(&next.release.metadata.release_id, keys)
            .unwrap(),
        next.release
    );
    assert_eq!(store.recover(keys).unwrap(), RecoveryOutcome::Clean);
    drop(store);
    assert!(matches!(
        check(&host, trigger, &mut previous.feed(source.feed_url)),
        Err(DownloadError::Store(release_store::Error::Manifest(
            release_manifest::Error::Replay
        )))
    ));
    assert!(matches!(
        check(&host, trigger, &mut next.feed(source.feed_url)),
        Err(DownloadError::Store(
            release_store::Error::FailedReleasePinned
        ))
    ));
    println!(
        "Passed signed Experimental {} to {} staging, next-launch preference revocation, exact manual retry, simulated health, rollback and replay protection.",
        previous.release.metadata.sequence, next.release.metadata.sequence
    );
}

fn main() {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let [previous, next] = arguments.as_slice() else {
        eprintln!(
            "Usage: offline-update-check <previous-signed-candidate-directory> <next-signed-candidate-directory>"
        );
        std::process::exit(2);
    };
    run(Path::new(previous), Path::new(next));
}
