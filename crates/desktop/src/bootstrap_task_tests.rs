//! Injected transport and host only: no network, no real installation and no Setup is started.
use super::*;
use ed25519_dalek::SigningKey;
use embercord_core::{
    bootstrap_auth::{BootstrapMetadata, Support},
    bootstrap_install::BootstrapPayload,
    install::sha256,
    release_auth::KeySpec,
    release_manifest::{Channel, ReleaseMetadata, Version},
};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

const ID: &str = "1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee0";
const SEQUENCE: u64 = 7;

fn old() -> BootstrapPayload<'static> {
    BootstrapPayload {
        launcher: b"old synthetic launcher",
        setup: b"old synthetic Setup",
        license: b"synthetic license",
        notices: b"synthetic notices",
        gate_license: b"synthetic gate license",
        corresponding_source: b"synthetic source",
    }
}
fn new() -> BootstrapPayload<'static> {
    BootstrapPayload {
        launcher: b"new synthetic launcher",
        setup: b"new synthetic Setup",
        ..old()
    }
}
fn key() -> SigningKey {
    // Deterministic test-only seed; never a production trust root.
    SigningKey::from_bytes(&[97; 32])
}
fn keys() -> Keyring {
    Keyring::from_trusted_keys(&[KeySpec {
        public_key: key().verifying_key().to_bytes(),
        channel: Channel::Experimental,
        sequence_min: 1,
        sequence_max: 50,
    }])
    .unwrap()
}
fn envelope_with(key: &SigningKey, channel: Channel, sequence: u64) -> Vec<u8> {
    let manifest = bootstrap_auth::manifest_bytes(
        &BootstrapMetadata {
            version: Version {
                major: 0,
                minor: 1,
                patch: 1,
            },
            channel,
            sequence,
            support: Support {
                protocol: 1,
                runtime_abi: 1,
                package_abi: 1,
                catalog_schema: 1,
                settings_schema: 1,
            },
            authorized_predecessor: None,
        },
        &new(),
    )
    .unwrap();
    bootstrap_auth::sign_manifest(key, &manifest)
        .unwrap()
        .bytes()
        .to_vec()
}
fn envelope() -> Vec<u8> {
    envelope_with(&key(), Channel::Experimental, SEQUENCE)
}
fn release() -> ReleaseRef {
    ReleaseRef {
        metadata: ReleaseMetadata {
            release_id: ID.into(),
            channel: Channel::Experimental,
            sequence: SEQUENCE,
            version: Version {
                major: 0,
                minor: 1,
                patch: 1,
            },
            settings_read_min: 1,
            settings_read_max: 1,
            settings_write: 1,
        },
        manifest_sha256: "a".repeat(64),
    }
}
fn url(name: &str) -> String {
    format!("https://embercord.dev/releases/{ID}/{name}")
}

enum Response {
    Body(Vec<u8>),
    Status(u32),
    Network,
}
#[derive(Default)]
struct FakeTransport {
    responses: BTreeMap<String, Response>,
    requests: Vec<(String, u64)>,
}
impl FakeTransport {
    fn serving(envelope: Vec<u8>, setup: Option<Vec<u8>>) -> Self {
        let mut transport = Self::default();
        transport
            .responses
            .insert(url(ENVELOPE), Response::Body(envelope));
        transport.responses.insert(
            url(SETUP),
            setup.map_or(Response::Status(404), Response::Body),
        );
        transport
    }
}
impl Transport for FakeTransport {
    fn download(
        &mut self,
        url: &str,
        sink: &mut dyn Write,
        max_bytes: u64,
        _: Duration,
        _: &AtomicBool,
    ) -> Result<release_transport::DownloadInfo, release_transport::Error> {
        self.requests.push((url.to_owned(), max_bytes));
        match self.responses.get(url) {
            None | Some(Response::Status(404)) => Err(release_transport::Error::HttpStatus(404)),
            Some(Response::Status(status)) => Err(release_transport::Error::HttpStatus(*status)),
            Some(Response::Network) => Err(release_transport::Error::Network),
            // Like WinHTTP: never write more than the caller's limit.
            Some(Response::Body(body)) if body.len() as u64 > max_bytes => {
                Err(release_transport::Error::TooLarge)
            }
            Some(Response::Body(body)) => {
                sink.write_all(body)
                    .map_err(release_transport::Error::Sink)?;
                Ok(release_transport::DownloadInfo {
                    bytes_written: body.len() as u64,
                    declared_length: Some(body.len() as u64),
                })
            }
        }
    }
}

struct FakeHost {
    busy: bool,
    result: Result<(), Refusal>,
    applies: Vec<(Vec<u8>, Vec<u8>, PathBuf)>,
    applied: Vec<String>,
}
impl FakeHost {
    fn new() -> Self {
        Self {
            busy: false,
            result: Ok(()),
            applies: Vec::new(),
            applied: Vec::new(),
        }
    }
}
impl Host for FakeHost {
    fn busy(&self) -> bool {
        self.busy
    }
    fn apply(&mut self, setup: &Path, root: &Path, envelope: &Path) -> Result<(), Refusal> {
        // The verified Setup is held: it can be read and run, but not changed or replaced.
        assert!(File::options().write(true).open(setup).is_err());
        assert!(fs::rename(setup, setup.with_extension("moved")).is_err());
        self.applies.push((
            fs::read(setup).unwrap(),
            fs::read(envelope).unwrap(),
            root.to_owned(),
        ));
        self.result.clone()
    }
    fn applied(&mut self, launcher_sha256: &str) {
        self.applied.push(launcher_sha256.to_owned());
    }
}
struct Fixture {
    base: PathBuf,
    root: PathBuf,
    temp: PathBuf,
}
impl Fixture {
    fn new(installed: &BootstrapPayload<'_>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "embercord-bootstrap-task-fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let root = base.join("Embercord");
        let temp = base.join("temp");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&temp).unwrap();
        fs::write(root.join(LAUNCHER), installed.launcher).unwrap();
        fs::write(root.join(SETUP), installed.setup).unwrap();
        Self { base, root, temp }
    }
    fn run(&self, transport: &mut FakeTransport, host: &mut FakeHost) -> Result<Outcome, Refusal> {
        run(&self.root, &release(), &keys(), transport, host, &self.temp)
    }
    fn temp_is_empty(&self) -> bool {
        fs::read_dir(&self.temp).unwrap().next().is_none()
    }
    fn installed_unchanged(&self) -> bool {
        fs::read(self.root.join(LAUNCHER)).unwrap() == old().launcher
            && fs::read(self.root.join(SETUP)).unwrap() == old().setup
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        assert!(self.base.starts_with(std::env::temp_dir()));
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[test]
fn verified_signed_setup_is_held_and_run_then_restart_hash_follows_the_new_launcher() {
    let f = Fixture::new(&old());
    let mut transport = FakeTransport::serving(envelope(), Some(new().setup.to_vec()));
    let mut host = FakeHost::new();
    assert_eq!(f.run(&mut transport, &mut host), Ok(Outcome::Applied));
    assert_eq!(host.applies.len(), 1);
    let (setup, signed, root) = &host.applies[0];
    assert_eq!(setup, new().setup);
    assert_eq!(signed, &envelope());
    assert_eq!(root, &f.root);
    assert_eq!(host.applied, [sha256(new().launcher)]);
    // The signed Setup size is the download cap, and nothing else was fetched.
    assert_eq!(
        transport.requests,
        [
            (url(ENVELOPE), bootstrap_auth::MAX_ENVELOPE_BYTES as u64),
            (url(SETUP), new().setup.len() as u64),
        ]
    );
    assert!(f.temp_is_empty());
}

#[test]
fn unpublished_or_current_bundle_downloads_no_setup() {
    let f = Fixture::new(&old());
    let mut transport = FakeTransport::default();
    let mut host = FakeHost::new();
    assert_eq!(f.run(&mut transport, &mut host), Ok(Outcome::NotPublished));
    assert_eq!(transport.requests.len(), 1);
    let f = Fixture::new(&new());
    let mut transport = FakeTransport::serving(envelope(), Some(new().setup.to_vec()));
    assert_eq!(f.run(&mut transport, &mut host), Ok(Outcome::Current));
    assert_eq!(transport.requests.len(), 1);
    assert!(host.applies.is_empty() && host.applied.is_empty());
    assert!(f.temp_is_empty());
}

#[test]
fn wrong_oversized_or_missing_setup_is_never_started() {
    let mut changed = new().setup.to_vec();
    changed[0] ^= 1;
    let mut longer = new().setup.to_vec();
    longer.push(b'!');
    let shorter = new().setup[1..].to_vec();
    for (setup, expected) in [
        (Some(changed), Refusal::SetupMismatch),
        (Some(shorter), Refusal::SetupMismatch),
        (Some(longer), Refusal::Download),
        (None, Refusal::Download),
    ] {
        let f = Fixture::new(&old());
        let mut transport = FakeTransport::serving(envelope(), setup);
        let mut host = FakeHost::new();
        assert_eq!(f.run(&mut transport, &mut host), Err(expected));
        assert!(host.applies.is_empty() && host.applied.is_empty());
        assert!(f.installed_unchanged());
        assert!(f.temp_is_empty());
    }
}

#[test]
fn bundle_for_another_release_or_signer_is_refused_before_any_setup_download() {
    let stranger = SigningKey::from_bytes(&[98; 32]);
    let mut corrupted: serde_json::Value = serde_json::from_slice(&envelope()).unwrap();
    corrupted["signature_hex"] = "00".repeat(64).into();
    for (envelope, expected) in [
        (
            envelope_with(&key(), Channel::Experimental, SEQUENCE + 1),
            Refusal::OtherRelease,
        ),
        (
            envelope_with(&key(), Channel::Experimental, SEQUENCE - 1),
            Refusal::OtherRelease,
        ),
        (
            envelope_with(&stranger, Channel::Experimental, SEQUENCE),
            Refusal::Authentication,
        ),
        (
            serde_json::to_vec(&corrupted).unwrap(),
            Refusal::Authentication,
        ),
        (b"{}".to_vec(), Refusal::Authentication),
    ] {
        let f = Fixture::new(&old());
        let mut transport = FakeTransport::serving(envelope, Some(new().setup.to_vec()));
        let mut host = FakeHost::new();
        assert_eq!(f.run(&mut transport, &mut host), Err(expected));
        assert_eq!(transport.requests.len(), 1);
        assert!(host.applies.is_empty() && host.applied.is_empty());
        assert!(f.temp_is_empty());
    }
    // An oversized envelope never reaches authentication.
    let f = Fixture::new(&old());
    let mut transport = FakeTransport::serving(
        vec![b' '; bootstrap_auth::MAX_ENVELOPE_BYTES + 1],
        Some(new().setup.to_vec()),
    );
    let mut host = FakeHost::new();
    assert_eq!(f.run(&mut transport, &mut host), Err(Refusal::Download));
    assert!(host.applies.is_empty());
}

#[test]
fn network_errors_busy_updater_and_failed_setup_keep_the_old_launcher() {
    let f = Fixture::new(&old());
    let mut transport = FakeTransport::default();
    transport.responses.insert(url(ENVELOPE), Response::Network);
    let mut host = FakeHost::new();
    assert_eq!(f.run(&mut transport, &mut host), Err(Refusal::Download));
    transport
        .responses
        .insert(url(ENVELOPE), Response::Status(500));
    assert_eq!(f.run(&mut transport, &mut host), Err(Refusal::Download));
    assert!(host.applies.is_empty());

    let mut transport = FakeTransport::serving(envelope(), Some(new().setup.to_vec()));
    host.busy = true;
    assert_eq!(f.run(&mut transport, &mut host), Err(Refusal::Busy));
    assert!(host.applies.is_empty());

    host.busy = false;
    host.result = Err(Refusal::ApplyFailed);
    assert_eq!(f.run(&mut transport, &mut host), Err(Refusal::ApplyFailed));
    assert_eq!(host.applies.len(), 1);
    assert!(host.applied.is_empty());
    assert!(f.temp_is_empty());

    // A Setup that is still running keeps its temporary copy.
    host.result = Err(Refusal::TimedOut);
    assert_eq!(f.run(&mut transport, &mut host), Err(Refusal::TimedOut));
    assert!(host.applied.is_empty());
    assert!(!f.temp_is_empty());
    assert!(f.installed_unchanged());
}

#[test]
fn release_identifier_must_be_a_plain_digest_before_any_request() {
    let f = Fixture::new(&old());
    let mut transport = FakeTransport::default();
    let mut host = FakeHost::new();
    let mut other = release();
    other.metadata.release_id = "../../evil".into();
    assert_eq!(
        run(&f.root, &other, &keys(), &mut transport, &mut host, &f.temp),
        Err(Refusal::OtherRelease)
    );
    assert!(transport.requests.is_empty());
}
