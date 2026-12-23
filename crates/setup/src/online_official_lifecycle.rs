//! Reuse known real signed Setup outputs in a disposable, file-only Windows lifecycle check.
use super::{
    Budget, FEED, FIXTURE_MARKER, FIXTURE_PREFIX, InstallOutcome, LocalFeed, Source, StageOutcome,
    TestRoot, fixture_keys, pending, prepare_and_install_bootstrap_with_transport,
};
use embercord_core::{
    bootstrap_auth,
    bootstrap_install::{self, BootstrapPayload},
    bootstrap_support, install, phoenix_installation,
    release_manifest::HostContext,
    release_store::{ReleaseStore, finalize_settled_versioned_uninstall},
    runtime_selection, shortcut_journal,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const BOOTSTRAP: [&str; 6] = [
    "Embercord.exe",
    "EmbercordSetup.exe",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "SUNBIRD-LICENSE.txt",
    "Embercord-source.zip",
];
const RELEASE: [&str; 7] = [
    "embercord.dll",
    "catalog.json",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "Embercord-source.zip",
    "manifest.envelope.json",
    "release-receipt.json",
];
const FIXTURE_MEMBER_LIMIT: u64 = 64 * 1024 * 1024;

fn member_size_allowed(name: &str, size: u64) -> bool {
    let limit = if name == "EmbercordSetup.exe" {
        // Setup embeds the corresponding source archive and other payloads.
        bootstrap_auth::member_limit(name).unwrap()
    } else {
        FIXTURE_MEMBER_LIMIT
    };
    size <= limit
}

fn read_member(root: &Path, name: &str) -> Vec<u8> {
    let path = root.join(name);
    shortcut_journal::plain(&path).unwrap();
    let file = fs::metadata(&path).unwrap();
    assert!(
        file.is_file() && member_size_allowed(name, file.len()),
        "Expected a regular fixture member within its size limit: {name} ({} bytes)",
        file.len()
    );
    fs::read(&path).unwrap()
}

#[test]
fn setup_fixture_member_uses_the_publisher_size_limit() {
    let setup = "EmbercordSetup.exe";
    let setup_limit = bootstrap_auth::member_limit(setup).unwrap();
    assert!(member_size_allowed(setup, FIXTURE_MEMBER_LIMIT + 1));
    assert!(member_size_allowed(setup, setup_limit));
    assert!(!member_size_allowed(setup, setup_limit + 1));
    assert!(member_size_allowed("Embercord-source.zip", FIXTURE_MEMBER_LIMIT));
    assert!(!member_size_allowed("Embercord-source.zip", FIXTURE_MEMBER_LIMIT + 1));
}

// Private rehearsals can consume sequence numbers between two approved
// releases. A gap requires both exact sequence pins and both signed IDs.
fn assert_upgrade_sequences(previous: u64, current: u64) {
    let pins = (
        std::env::var_os("EMBERCORD_EXPECTED_OFFICIAL_PREVIOUS_SEQUENCE"),
        std::env::var_os("EMBERCORD_EXPECTED_OFFICIAL_CURRENT_SEQUENCE"),
    );
    assert!(previous > 0 && previous < current);
    match pins {
        (None, None) => assert_eq!(previous.checked_add(1), Some(current)),
        (Some(from), Some(to)) => {
            assert_eq!(from, std::ffi::OsString::from(previous.to_string()));
            assert_eq!(to, std::ffi::OsString::from(current.to_string()));
        }
        _ => panic!("Both upgrade sequence pins are required"),
    }
}

/// Read only the signed predecessor. Stage and exercise all destructive
/// checks on a new owned fixture. Never transfer user data or shortcuts.
pub(super) fn copy_previous_release(
    source: &Path,
    root: &Path,
    phoenix: &Path,
    keys: &embercord_core::release_auth::Keyring,
    next_sequence: u64,
) {
    assert!(source.is_absolute());
    shortcut_journal::plain(source).unwrap();
    let support = bootstrap_support::compiled();
    let selected = runtime_selection::verify_installed(source, phoenix, keys, &support).unwrap();
    let first = selected.release().unwrap();
    assert_upgrade_sequences(first.metadata.sequence, next_sequence);
    assert_eq!(
        first.metadata.release_id,
        std::env::var("EMBERCORD_EXPECTED_OFFICIAL_PREVIOUS_RELEASE").unwrap()
    );
    fs::create_dir(root).unwrap();
    fs::write(root.join(".release-writer.lock"), []).unwrap();
    for name in BOOTSTRAP.into_iter().chain(["active-release.json", "bootstrap-install.json"]) {
        fs::write(root.join(name), read_member(source, name)).unwrap();
    }
    let relative = Path::new("releases").join(&first.metadata.release_id);
    fs::create_dir_all(root.join(&relative)).unwrap();
    for name in RELEASE {
        fs::write(root.join(&relative).join(name), read_member(&source.join(&relative), name)).unwrap();
    }
    // On a second upgrade the healthy source can still refer to its own
    // rollback package. Carry that exact signed release into the fixture.
    let record: serde_json::Value =
        serde_json::from_slice(&read_member(root, "active-release.json")).unwrap();
    if !record["previous"].is_null() {
        let prior = record["previous"]["metadata"]["release_id"].as_str().unwrap();
        assert!(prior.len() == 64 && prior.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(prior, first.metadata.release_id);
        let relative = Path::new("releases").join(prior);
        let raw = read_member(&source.join(&relative), "manifest.envelope.json");
        let verified = keys.verify(&raw).unwrap();
        assert_eq!(verified.metadata().release_id, prior);
        assert!(verified.metadata().sequence < first.metadata.sequence);
        fs::create_dir(root.join(&relative)).unwrap();
        for name in RELEASE {
            let bytes = read_member(&source.join(&relative), name);
            fs::write(root.join(&relative).join(name), bytes).unwrap();
        }
    }
    let copied = runtime_selection::verify_installed(root, phoenix, keys, &support).unwrap();
    assert_eq!(copied.release(), Some(first));
}

#[test]
#[ignore = "requires the explicit owned healthy two-release Setup fixture and a fresh signed envelope"]
fn copied_official_setup_rolls_back_uninstalls_and_reinstalls() {
    assert_eq!(
        std::env::var("EMBERCORD_VERIFY_COPIED_OFFICIAL_SETUP").as_deref(),
        Ok("1")
    );
    let explicit =
        PathBuf::from(std::env::var_os("EMBERCORD_OFFICIAL_LIFECYCLE_SOURCE_ROOT").unwrap());
    assert!(explicit.is_absolute());
    shortcut_journal::plain(&explicit).unwrap();
    let source = explicit.canonicalize().unwrap();
    let run = source.parent().unwrap();
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/official-ui-acceptance")
        .canonicalize()
        .unwrap();
    assert_eq!(run.parent(), Some(base.as_path()));
    assert!(
        run.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(FIXTURE_PREFIX)
    );
    assert_eq!(source.file_name().unwrap(), "Embercord");
    assert_eq!(fs::read(run.join("OWNED_FIXTURE")).unwrap(), FIXTURE_MARKER);

    let support = bootstrap_support::compiled();
    let (keys, feed) = if support.channel == embercord_core::release_manifest::Channel::Experimental {
        let configured = super::super::production_availability().expect("compiled publisher trust");
        (configured.keys.clone(), configured.feed_url)
    } else {
        (fixture_keys(), FEED)
    };
    let installation = phoenix_installation::resolve_default().unwrap();
    assert_eq!(
        installation.distribution(),
        phoenix_installation::Distribution::OfficialPhoenix
    );
    let phoenix = installation.runtime_path();
    let host = runtime_selection::inspect_phoenix(phoenix).unwrap();
    assert_eq!(
        host.executable_sha256(),
        std::env::var("EMBERCORD_EXPECTED_OFFICIAL_HOST_SHA256").unwrap()
    );
    // The background rehearsal must not launch Discord or label a retained
    // installation healthy. Exercise the normal offer and acknowledgement
    // transaction strictly inside a disposable, never-launched copy.
    let disposable;
    let source = if std::env::var("EMBERCORD_REHEARSE_PENDING_COPY").as_deref() == Ok("1") {
        let before = read_member(&source, "active-release.json");
        let journal = read_member(&source, "update-journal.json");
        let record: serde_json::Value = serde_json::from_slice(&before).unwrap();
        assert_eq!(record["health"], "Pending");
        disposable = TestRoot::new(false);
        let copy = disposable.program_root();
        fs::create_dir(&copy).unwrap();
        fs::write(copy.join(".release-writer.lock"), []).unwrap();
        for name in BOOTSTRAP.into_iter().chain(["bootstrap-install.json", "active-release.json", "update-journal.json"]) {
            fs::write(copy.join(name), read_member(&source, name)).unwrap();
        }
        for role in ["current", "previous"] {
            let id = record[role]["metadata"]["release_id"].as_str().unwrap();
            assert!(id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()));
            let rel = Path::new("releases").join(id);
            fs::create_dir_all(copy.join(&rel)).unwrap();
            for name in RELEASE {
                fs::write(copy.join(&rel).join(name), read_member(&source.join(&rel), name)).unwrap();
            }
        }
        let (permit, token) = embercord_core::release_transaction::prepare_next_launch(
            &copy, &keys, [17; 32], None
        ).unwrap();
        assert_eq!(permit.release().metadata.release_id,
            std::env::var("EMBERCORD_EXPECTED_OFFICIAL_CURRENT_RELEASE").unwrap());
        drop(permit);
        ReleaseStore::open(&copy).unwrap().acknowledge_health(&keys, token).unwrap();
        assert_eq!(read_member(&source, "active-release.json"), before);
        assert_eq!(read_member(&source, "update-journal.json"), journal);
        println!("Simulated health only in the disposable copy. The retained stage is unchanged.");
        copy
    } else {
        source
    };
    let active = runtime_selection::verify_installed(&source, phoenix, &keys, &support).unwrap();
    let current = active.release().unwrap().clone();
    assert!(current.metadata.sequence > 1);
    assert_eq!(
        current.metadata.release_id,
        std::env::var("EMBERCORD_EXPECTED_OFFICIAL_CURRENT_RELEASE").unwrap()
    );
    let previous_id = std::env::var("EMBERCORD_EXPECTED_OFFICIAL_PREVIOUS_RELEASE").unwrap();
    assert!(
        previous_id.len() == 64
            && previous_id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    let active_record = read_member(&source, "active-release.json");
    let bootstrap: BTreeMap<_, _> = BOOTSTRAP
        .into_iter()
        .map(|name| (name, read_member(&source, name)))
        .collect();
    assert_eq!(
        install::sha256(&bootstrap["EmbercordSetup.exe"]),
        std::env::var("EMBERCORD_EXPECTED_OFFICIAL_SETUP_SHA256").unwrap()
    );

    let fixture = TestRoot::new(false);
    let root = fixture.program_root();
    fs::create_dir(&root).unwrap();
    fs::write(root.join(".release-writer.lock"), []).unwrap();
    fs::write(root.join("active-release.json"), &active_record).unwrap();
    fs::write(
        root.join("bootstrap-install.json"),
        read_member(&source, "bootstrap-install.json"),
    )
    .unwrap();
    for (name, bytes) in &bootstrap {
        fs::write(root.join(name), bytes).unwrap();
    }
    fs::create_dir(root.join("releases")).unwrap();
    for id in [&previous_id, &current.metadata.release_id] {
        let relative = Path::new("releases").join(id);
        fs::create_dir(root.join(&relative)).unwrap();
        for name in RELEASE {
            fs::write(
                root.join(&relative).join(name),
                read_member(&source.join(&relative), name),
            )
            .unwrap();
        }
    }
    drop(active);

    let v2 = root.join("releases").join(&current.metadata.release_id);
    let envelope = read_member(&v2, "manifest.envelope.json");
    let manifest = keys.verify(&envelope).unwrap();
    assert_eq!(manifest.manifest_sha256(), current.manifest_sha256);
    let members: BTreeMap<_, _> = manifest
        .artifacts()
        .map(|artifact| (artifact.name, read_member(&v2, artifact.name)))
        .collect();
    assert_eq!(
        install::sha256(&members["embercord.dll"]),
        std::env::var("EMBERCORD_EXPECTED_OFFICIAL_RUNTIME_SHA256").unwrap()
    );
    assert_eq!(
        install::sha256(&members["Embercord-source.zip"]),
        std::env::var("EMBERCORD_EXPECTED_OFFICIAL_SOURCE_SHA256").unwrap()
    );
    let copied = runtime_selection::verify_installed(&root, phoenix, &keys, &support).unwrap();
    assert_eq!(copied.release(), Some(&current));
    drop(copied);

    let mut store = ReleaseStore::open(&root).unwrap();
    let previous = store.verify_release(&previous_id, &keys).unwrap();
    assert_upgrade_sequences(previous.metadata.sequence, current.metadata.sequence);
    store.rollback_previous(&keys).unwrap();
    drop(store);
    let recovered = runtime_selection::verify_installed(&root, phoenix, &keys, &support).unwrap();
    assert_eq!(recovered.release(), Some(&previous));
    let rolled_record: serde_json::Value =
        serde_json::from_slice(&read_member(&root, "active-release.json")).unwrap();
    assert_eq!(
        rolled_record["high_water"]["metadata"]["release_id"],
        current.metadata.release_id
    );
    drop(recovered);

    let private = fixture.owned.join("private-data");
    fs::create_dir(&private).unwrap();
    let package = private.join("custom-plugin.fixture");
    let profile = private.join("profile.json");
    let unrelated = root.join("user-file.txt");
    fs::write(&package, b"owned synthetic package").unwrap();
    fs::write(&profile, b"{\"synthetic\":true}").unwrap();
    fs::write(&unrelated, b"unowned program-folder file").unwrap();
    let removed = crate::uninstall_program_files(&root, &keys).unwrap();
    assert_eq!(removed.summary, "Removed verified Embercord program files.");
    finalize_settled_versioned_uninstall(removed.completion.unwrap()).unwrap();
    for name in BOOTSTRAP {
        assert!(!root.join(name).exists());
    }
    assert!(!root.join("active-release.json").exists());
    assert!(!root.join("bootstrap-install.json").exists());
    assert!(!root.join("releases").exists());
    assert!(root.join(".release-writer.lock").exists());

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
        development_build: false,
        installed: None,
    };
    let version = format!(
        "{}.{}.{}",
        support.version.major, support.version.minor, support.version.patch
    );
    let payload = BootstrapPayload {
        launcher: &bootstrap["Embercord.exe"],
        setup: &bootstrap["EmbercordSetup.exe"],
        license: &bootstrap["LICENSE"],
        notices: &bootstrap["THIRD_PARTY_NOTICES.md"],
        gate_license: &bootstrap["SUNBIRD-LICENSE.txt"],
        corresponding_source: &bootstrap["Embercord-source.zip"],
    };
    let mut responses = LocalFeed(BTreeMap::from([(feed, envelope.as_slice())]));
    for artifact in manifest.artifacts() {
        assert!(
            responses
                .0
                .insert(artifact.url, &members[artifact.name])
                .is_none()
        );
    }
    let cancel = AtomicBool::new(false);
    let installed = prepare_and_install_bootstrap_with_transport(
        &root,
        Some(Source {
            feed_url: feed,
            keys: &keys,
        }),
        &context,
        &Budget {
            max_total_bytes: 64 * 1024 * 1024,
            total_timeout: Duration::from_secs(30),
            cancelled: &cancel,
        },
        &payload,
        &version,
        &mut responses,
    )
    .unwrap();
    let InstallOutcome::BootstrapVerified {
        runtime:
            StageOutcome::PendingNextLaunch {
                release,
                generation,
            },
    } = installed
    else {
        panic!("expected reinstalled bootstrap and pending second release: {installed:?}");
    };
    assert_eq!(release, current);
    assert_eq!(pending(&root, &keys), (release, generation));
    assert!(responses.0.is_empty());
    assert!(
        bootstrap_install::verify_bootstrap(&root)
            .unwrap()
            .is_empty()
    );
    assert_eq!(fs::read(package).unwrap(), b"owned synthetic package");
    assert_eq!(fs::read(profile).unwrap(), b"{\"synthetic\":true}");
    assert_eq!(fs::read(unrelated).unwrap(), b"unowned program-folder file");
    assert_eq!(read_member(&source, "active-release.json"), active_record);
    installation.verify_unchanged().unwrap();
    println!(
        "Verified copied Setup rollback, owned uninstall, exact signed reinstall and private fixture preservation"
    );
}
