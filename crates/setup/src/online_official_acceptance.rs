//! Opt-in Setup acceptance with a real official host and staged package. Transport and the
//! installation are isolated. The launcher fixture's signing key is trusted only by this test.
use super::{Budget, InstallOutcome, Source, prepare_and_install_bootstrap_with_transport};
use crate::{CATALOG, LAUNCHER, LICENSE, NOTICES, RUNTIME, SOURCE, SUNBIRD_LICENSE};
use embercord_core::{
    bootstrap_install::{self, BootstrapPayload},
    bootstrap_support, install, phoenix_installation,
    release_auth::{KeySpec, Keyring},
    release_manifest::{Channel, HostContext},
    release_store::ReleaseStore,
    release_transaction::StageOutcome,
    release_transport::{DownloadInfo, Error, Transport},
    runtime_selection,
};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[path = "online_official_lifecycle.rs"]
mod lifecycle;

const FEED: &str = "https://updates.example.invalid/stable/envelope.json";
const FIXTURE_PREFIX: &str = "ec-setup-";
const FIXTURE_MARKER: &[u8] = b"official Setup public-artifact fixture";
// Public key from the existing launcher official_launch_acceptance fixture. The production
// publisher configuration explicitly refuses the corresponding key ID.
const FIXTURE_PUBLIC_KEY: [u8; 32] = [
    0x77, 0x2c, 0x8a, 0x44, 0x2b, 0x7d, 0xb0, 0x6e, 0x16, 0x6c, 0xfb, 0xc1, 0xcc, 0xbc, 0xbc, 0xde,
    0x6f, 0x3e, 0xba, 0x76, 0xa4, 0xe9, 0x8e, 0xf3, 0xff, 0xc5, 0x19, 0x50, 0x22, 0x37, 0xd6, 0xef,
];

fn fixture_keys() -> Keyring {
    Keyring::from_trusted_keys(&[KeySpec {
        public_key: FIXTURE_PUBLIC_KEY,
        channel: Channel::Stable,
        sequence_min: 1,
        sequence_max: 2,
    }])
    .unwrap()
}

struct TestRoot {
    parent: PathBuf,
    owned: PathBuf,
    retained: bool,
}

impl TestRoot {
    fn new(retain: bool) -> Self {
        let parent = if retain {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/official-ui-acceptance")
                .canonicalize()
                .expect("existing ignored official acceptance directory")
        } else {
            std::env::temp_dir().canonicalize().unwrap()
        };
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Retained installs are launched in place and must keep the Embercord leaf.
        let owned = parent.join(format!("{FIXTURE_PREFIX}{:x}-{nonce:x}", std::process::id()));
        if retain {
            let path = owned.join("Embercord/releases").join("0".repeat(64)).join("embercord.dll");
            assert!(path.as_os_str().encode_wide().count() < 260,
                "The retained test path is too long for Windows module verification. Use a shorter workspace path.");
        }
        fs::create_dir(&owned).unwrap();
        fs::write(owned.join("OWNED_FIXTURE"), FIXTURE_MARKER).unwrap();
        Self {
            parent,
            owned,
            retained: false,
        }
    }

    fn program_root(&self) -> PathBuf {
        self.owned.join("Embercord")
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        if self.retained {
            return;
        }
        let resolved = self.owned.canonicalize().unwrap();
        assert_eq!(resolved, self.owned);
        assert_eq!(resolved.parent(), Some(self.parent.as_path()));
        assert!(
            resolved
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(FIXTURE_PREFIX)
        );
        assert_eq!(
            fs::read(resolved.join("OWNED_FIXTURE")).unwrap(),
            FIXTURE_MARKER
        );
        fs::remove_dir_all(resolved).unwrap();
    }
}

struct LocalFeed<'a>(BTreeMap<&'a str, &'a [u8]>);

impl Transport for LocalFeed<'_> {
    fn download(
        &mut self,
        url: &str,
        sink: &mut dyn Write,
        max_bytes: u64,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<DownloadInfo, Error> {
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if timeout.is_zero() {
            return Err(Error::DeadlineExceeded);
        }
        let bytes = self.0.remove(url).ok_or(Error::InvalidUrl)?;
        let length = bytes.len() as u64;
        if length > max_bytes {
            return Err(Error::TooLarge);
        }
        sink.write_all(bytes).map_err(Error::Sink)?;
        Ok(DownloadInfo {
            bytes_written: length,
            declared_length: Some(length),
        })
    }
}

fn fixture_file(variable: &str) -> Vec<u8> {
    let path = PathBuf::from(std::env::var_os(variable).expect(variable));
    assert!(
        path.is_absolute(),
        "Set {variable} to an explicit fixture path"
    );
    fs::read(path).expect(variable)
}

fn pending(root: &Path, keys: &Keyring) -> (embercord_core::release_store::ReleaseRef, u64) {
    let store = ReleaseStore::open(root).unwrap();
    let pending = store.pending_release(keys).unwrap();
    (pending.release().clone(), pending.generation())
}

#[test]
#[ignore = "requires an explicit staged Setup, matching fresh official fixture envelope, and exact host hash"]
fn staged_official_release_installs_and_repairs_bootstrap_without_restaging() {
    run_staged_official_setup(false);
}

#[test]
#[ignore = "manual click on Setup's real restart control for a retained signed upgrade"]
fn staged_official_upgrade_interactive_restart() {
    assert_eq!(
        std::env::var("EMBERCORD_TEST_INTERACTIVE_SETUP_RESTART").as_deref(),
        Ok("1"),
        "Explicitly enable the interactive signed Setup restart trial."
    );
    assert!(
        std::env::var_os("EMBERCORD_TEST_VISIBLE_RESTART_OFFER").is_none(),
        "Run the observe-only restart test separately."
    );
    run_staged_official_setup(true);
}

fn run_staged_official_setup(interactive_restart: bool) {
    let retain = std::env::var("EMBERCORD_RETAIN_OFFICIAL_SETUP_FIXTURE").as_deref() == Ok("1");
    let previous = std::env::var_os("EMBERCORD_TEST_PREVIOUS_INSTALL");
    let previous_pid = interactive_restart.then(|| {
        assert!(retain && previous.is_some(), "An owned retained signed upgrade is required.");
        assert_eq!(bootstrap_support::compiled().channel, Channel::Experimental);
        for pin in [
            "EMBERCORD_EXPECTED_OFFICIAL_PREVIOUS_SEQUENCE",
            "EMBERCORD_EXPECTED_OFFICIAL_PREVIOUS_RELEASE",
            "EMBERCORD_EXPECTED_OFFICIAL_CURRENT_SEQUENCE",
            "EMBERCORD_EXPECTED_OFFICIAL_CURRENT_RELEASE",
        ] {
            std::env::var_os(pin).expect(pin);
        }
        std::env::var("EMBERCORD_TEST_SETUP_PREDECESSOR_PID")
            .expect("Provide the visible signed fixture's current Discord PID.")
            .parse::<u32>()
            .expect("The predecessor PID must be a positive integer.")
    });
    let setup = fixture_file("EMBERCORD_OFFICIAL_SETUP_FIXTURE_BINARY");
    assert_eq!(
        install::sha256(&setup),
        std::env::var("EMBERCORD_EXPECTED_OFFICIAL_SETUP_SHA256").unwrap()
    );
    let envelope = fixture_file("EMBERCORD_OFFICIAL_SETUP_FIXTURE_ENVELOPE");
    let (keys, feed) = if bootstrap_support::compiled().channel == Channel::Experimental {
        let source = super::production_availability()
            .expect("Experimental requires compiled production trust");
        (source.keys.clone(), source.feed_url)
    } else {
        (fixture_keys(), FEED)
    };
    let manifest = keys
        .verify(&envelope)
        .expect("authenticated launcher fixture");
    let signed_members = BTreeMap::from([
        ("embercord.dll", RUNTIME),
        ("catalog.json", CATALOG),
        ("LICENSE", LICENSE),
        ("THIRD_PARTY_NOTICES.md", NOTICES),
        ("Embercord-source.zip", SOURCE),
    ]);
    let mut responses = LocalFeed(BTreeMap::from([(feed, envelope.as_slice())]));
    for artifact in manifest.artifacts() {
        let bytes = signed_members[artifact.name];
        assert_eq!(install::sha256(bytes), artifact.sha256);
        assert!(responses.0.insert(artifact.url, bytes).is_none());
    }
    assert_eq!(responses.0.len(), signed_members.len() + 1);

    let installation = phoenix_installation::resolve_default().unwrap();
    assert_eq!(
        installation.distribution(),
        phoenix_installation::Distribution::OfficialPhoenix
    );
    installation.verify_unchanged().unwrap();
    let host = runtime_selection::inspect_phoenix(installation.runtime_path()).unwrap();
    assert_eq!(
        host.executable_sha256(),
        std::env::var("EMBERCORD_EXPECTED_OFFICIAL_HOST_SHA256").unwrap()
    );
    let support = bootstrap_support::compiled();
    let version = format!(
        "{}.{}.{}",
        support.version.major, support.version.minor, support.version.patch
    );
    let context = HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: host.build_id(),
        phoenix_executable_sha256: host.executable_sha256(),
        now: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        development_build: false, // The supplied-host test seam exercises publisher behavior.
        installed: None,
    };
    let payload = BootstrapPayload {
        launcher: LAUNCHER,
        setup: &setup,
        license: LICENSE,
        notices: NOTICES,
        gate_license: SUNBIRD_LICENSE,
        corresponding_source: SOURCE,
    };
    let mut fixture = TestRoot::new(retain);
    let root = fixture.program_root();
    if let Some(sequence) = std::env::var_os("EMBERCORD_EXPECTED_OFFICIAL_CURRENT_SEQUENCE") {
        assert_eq!(
            sequence,
            std::ffi::OsString::from(manifest.metadata().sequence.to_string())
        );
        assert_eq!(
            manifest.metadata().release_id,
            std::env::var("EMBERCORD_EXPECTED_OFFICIAL_CURRENT_RELEASE").unwrap()
        );
    }
    if let Some(previous) = &previous {
        assert_eq!(support.channel, Channel::Experimental);
        assert!(manifest.metadata().sequence > 1);
        lifecycle::copy_previous_release(
            Path::new(previous),
            &root,
            installation.runtime_path(),
            &keys,
            manifest.metadata().sequence,
        );
    }
    let cancelled = AtomicBool::new(false);
    let budget = Budget {
        max_total_bytes: 64 * 1024 * 1024,
        total_timeout: Duration::from_secs(30),
        cancelled: &cancelled,
    };
    let installed = prepare_and_install_bootstrap_with_transport(
        &root,
        Some(Source {
            feed_url: feed,
            keys: &keys,
        }),
        &context,
        &budget,
        &payload,
        &version,
        &mut responses,
    )
    .expect("install the exact signed official fixture");
    let InstallOutcome::BootstrapVerified {
        runtime:
            StageOutcome::PendingNextLaunch {
                release,
                generation,
            },
    } = installed
    else {
        panic!("expected verified bootstrap and a pending runtime: {installed:?}");
    };
    assert!(responses.0.is_empty());
    assert_eq!(release.metadata.release_id, manifest.metadata().release_id);
    assert_eq!(release.manifest_sha256, manifest.manifest_sha256());
    assert_eq!(pending(&root, &keys), (release.clone(), generation));
    assert!(
        bootstrap_install::verify_bootstrap(&root)
            .unwrap()
            .is_empty()
    );

    fs::write(root.join("EmbercordSetup.exe"), b"damaged fixture copy").unwrap();
    assert_eq!(
        bootstrap_install::verify_bootstrap(&root).unwrap(),
        ["EmbercordSetup.exe"]
    );
    let verify_offer = |intact| {
        if support.channel == Channel::Experimental {
            crate::installer_ui::check_signed_test_offer(
                &root,
                installation.runtime_path(),
                &release,
                generation,
                intact,
            );
            if let Ok(previous) = std::env::var("EMBERCORD_EXPECTED_OFFICIAL_PREVIOUS_RELEASE") {
                let mut request = embercord_core::restart::Request {
                    pid: std::process::id(),
                    generation,
                    manifest: release.manifest_sha256.clone(),
                    previous,
                };
                assert_eq!(request.valid_for(&root, &installation), intact);
                request.generation = generation.wrapping_add(1);
                assert!(!request.valid_for(&root, &installation));
                if intact {
                    println!("Verified in-client restart eligibility on the repaired copy and rejected a stale generation. No close requested.");
                }
            }
        }
    };
    verify_offer(false);
    super::repair_existing_bootstrap(&root, &payload, &version).unwrap();
    verify_offer(true);
    assert_eq!(fs::read(root.join("EmbercordSetup.exe")).unwrap(), setup);
    assert_eq!(pending(&root, &keys), (release.clone(), generation));
    installation.verify_unchanged().unwrap();
    if let Some(previous_pid) = previous_pid {
        // Keep the evidence and never remove a directory the replacement might be using.
        fixture.retained = true;
        println!("Verified interactive Setup output: {}", root.display());
        let replacement = crate::installer_ui::run_signed_test_restart(
            &root,
            Path::new(previous.as_ref().unwrap()),
            installation.runtime_path(),
            &release,
            generation,
            previous_pid,
        )
        .expect("A manual Setup restart must load the exact signed upgrade");
        println!("Signed Setup restart verified. Discord PID {previous_pid} → {replacement}.");
        return;
    }
    if retain {
        if support.channel == Channel::Experimental {
            crate::shortcuts::tests::check_retained_launch_link(&root, installation);
        }
        fixture.retained = true;
        println!("Verified Setup output: {}", root.display());
    }
}
