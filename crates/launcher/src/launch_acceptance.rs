//! Explicit opt-in acceptance of one real pending-launch health/commit flow. No fixture key or
//! source override is compiled into the shipped launcher. Successful launches remain running;
//! failure variants require the operator to close Phoenix normally before timeout.

use ed25519_dalek::SigningKey;
use embercord_core::{
    release_auth::{self, KeySpec, Keyring},
    release_manifest::{Channel, HostContext, LocalMember, Version},
    release_store::{Error, RecoveryOutcome, ReleaseStore},
    release_transaction::{self, StageOutcome},
    runtime_selection::{self, BootstrapSupport, SelectedFrom},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const MEMBERS: [(&str, &str); 5] = [
    ("runtime", "embercord.dll"),
    ("catalog", "catalog.json"),
    ("license", "LICENSE"),
    ("notices", "THIRD_PARTY_NOTICES.md"),
    ("corresponding_source", "Embercord-source.zip"),
];
const MALFORMED_FAILURE_PROFILE: &[u8] = b"{\"embercord_pending_failure_fixture\":";

fn fixture_keys(signing: &SigningKey) -> Keyring {
    Keyring::from_trusted_keys(&[KeySpec {
        public_key: signing.verifying_key().to_bytes(),
        channel: Channel::Stable,
        sequence_min: 1,
        sequence_max: 2,
    }])
    .expect("valid local test key")
}

#[test]
#[ignore = "launches the real Phoenix client; requires explicit local opt-in and an idle client"]
fn real_pending_launch_commits_health() {
    assert_eq!(
        std::env::var("EMBERCORD_RUN_LOCAL_PENDING_ACCEPTANCE").as_deref(),
        Ok("1"),
        "set EMBERCORD_RUN_LOCAL_PENDING_ACCEPTANCE=1 only after checking Phoenix is idle"
    );
    real_pending_launch(false, false);
}

#[test]
#[ignore = "real Phoenix startup failure; requires isolated APPDATA and operator normal closure"]
fn real_pending_launch_recovers_failed_first_launch() {
    assert_eq!(
        std::env::var("EMBERCORD_RUN_LOCAL_PENDING_FAILURE_ACCEPTANCE").as_deref(),
        Ok("1")
    );
    real_pending_launch(true, false);
}

#[test]
#[ignore = "real Phoenix failed candidate; requires isolated APPDATA and operator normal closure"]
fn real_pending_launch_restores_real_healthy_predecessor() {
    assert_eq!(
        std::env::var("EMBERCORD_RUN_LOCAL_PENDING_PREDECESSOR_ACCEPTANCE").as_deref(),
        Ok("1")
    );
    real_pending_launch(true, true);
}

fn real_pending_launch(expect_failure: bool, with_predecessor: bool) {
    let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let mut failure_data = None;
    if expect_failure {
        // Parent-created dedicated directory only; never inspect the ordinary private profile.
        let base = repository.join("target/pending-launch-failure-appdata");
        assert_eq!(base.canonicalize().unwrap(), base);
        let appdata = PathBuf::from(std::env::var_os("APPDATA").expect("isolated APPDATA"))
            .canonicalize()
            .unwrap();
        assert_eq!(appdata.parent(), Some(base.as_path()));
        assert!(
            appdata
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("run-")
        );
        let profile = appdata.join("Embercord/profile.json");
        assert_eq!(profile.canonicalize().unwrap(), profile);
        assert_eq!(
            fs::read(profile).unwrap().as_slice(),
            MALFORMED_FAILURE_PROFILE
        );
        failure_data = Some(appdata.join("Embercord"));
    }
    super::windows::require_fixture_idle().expect("refuse before fixture filesystem changes");
    let dist = repository.join("dist");
    let sums: serde_json::Value = serde_json::from_slice(
        &fs::read(dist.join("SHA256SUMS.json")).expect("package fresh dist artifacts first"),
    )
    .unwrap();
    let sums = sums.as_array().expect("packaged hash list");
    let files = MEMBERS
        .iter()
        .map(|(_, name)| {
            let bytes = fs::read(dist.join(name)).expect("complete freshly packaged dist member");
            let hash = format!("{:x}", Sha256::digest(&bytes));
            let expected = sums
                .iter()
                .find(|entry| entry["File"].as_str() == Some(*name))
                .and_then(|entry| entry["Hash"].as_str())
                .expect("packaged member hash");
            assert!(
                hash.eq_ignore_ascii_case(expected),
                "package member hash mismatch"
            );
            (*name, bytes, hash)
        })
        .collect::<Vec<_>>();
    let local = std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA");
    let phoenix = PathBuf::from(local).join("DiscordPhoenix/app/Discord.exe");
    let identity =
        runtime_selection::inspect_phoenix(&phoenix).expect("exact installed Phoenix identity");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let release_id = format!(
        "{:x}",
        Sha256::digest(
            format!(
                "Embercord local pending acceptance {} {} {}",
                std::process::id(),
                now.as_nanos(),
                files[0].2
            )
            .as_bytes()
        )
    );
    // Deterministic test-only seed. This key is never installed in the production trust root.
    let signing = SigningKey::from_bytes(&[73; 32]);
    let keys = fixture_keys(&signing);
    let sequence = if with_predecessor { 2 } else { 1 };
    let payload = serde_json::to_vec(&json!({
        "schema":1, "product":"Embercord", "protocol":1, "release_id":release_id,
        "sequence":sequence, "channel":"stable", "version":{"major":0,"minor":1,"patch":sequence},
        "minimum_bootstrap":{"major":0,"minor":1,"patch":1},
        "issued_at":now.as_secs().saturating_sub(1), "expires_at":now.as_secs() + 3600,
        "platform":"windows-x86_64", "runtime_abi":1, "package_abi":1, "catalog_schema":1,
        "settings":{"read_min":1,"read_max":1,"write":1},
        "phoenix":[{"build_id":identity.build_id(),"executable_sha256":identity.executable_sha256()}],
        "artifacts":files.iter().zip(MEMBERS).map(|((name,bytes,hash),(role,_))| json!({
            "role":role, "name":name, "size":bytes.len(), "sha256":hash,
            "url":format!("https://updates.example.invalid/releases/{release_id}/{name}")
        })).collect::<Vec<_>>()
    })).unwrap();
    let envelope = release_auth::sign_manifest(&signing, &payload).expect("sign local fixture");
    let support = BootstrapSupport {
        version: Version {
            major: 0,
            minor: 1,
            patch: 1,
        },
        protocol: 1,
        channel: Channel::Stable,
        runtime_abi: 1,
        package_abi: 1,
        catalog_schema: 1,
        settings_schema: 1,
    };
    let host = HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: identity.build_id(),
        phoenix_executable_sha256: identity.executable_sha256(),
        now: now.as_secs(),
        development_build: false,
        installed: None,
    };
    let base = repository.join("target/pending-launch-acceptance");
    fs::create_dir_all(&base).unwrap();
    let run = base.join(format!("run-{}-{}", std::process::id(), now.as_nanos()));
    fs::create_dir(&run).expect("acceptance requires a new unique fixture directory");
    let root = run.join("Embercord");
    fs::create_dir(&root).unwrap();
    let predecessor = if with_predecessor {
        // Reuse the original real health commit unchanged; never open its store for writing.
        let source = repository
            .join("target/pending-launch-acceptance/run-47396-1795819370418222400/Embercord");
        let selected = runtime_selection::select(&source, &phoenix, &keys, &support).unwrap();
        assert_eq!(selected.selected_from(), SelectedFrom::Active);
        let previous = selected.release().unwrap().clone();
        assert_eq!(
            previous.metadata.release_id,
            "fe40e0c960dfc779bda6bd0a0440da14e0c9dbbf32177e2c995621e1d5e9930f"
        );
        let release = PathBuf::from("releases").join(&previous.metadata.release_id);
        fs::create_dir(root.join("releases")).unwrap();
        fs::create_dir(root.join(&release)).unwrap();
        let mut paths = vec![PathBuf::from("active-release.json")];
        for name in MEMBERS
            .map(|(_, name)| name)
            .into_iter()
            .chain(["manifest.envelope.json", "release-receipt.json"])
        {
            paths.push(release.join(name));
        }
        let mut snapshots = Vec::new();
        for path in paths {
            let bytes = fs::read(source.join(&path)).unwrap();
            fs::write(root.join(&path), &bytes).unwrap();
            snapshots.push((path, Sha256::digest(bytes)));
        }
        for (path, hash) in snapshots {
            assert_eq!(Sha256::digest(fs::read(source.join(path)).unwrap()), hash);
        }
        // Only the destination gets a new writer lock; all copied receipts/payloads are rechecked.
        let copied = ReleaseStore::open(&root).unwrap();
        assert_eq!(copied.current(&keys).unwrap(), Some(previous.clone()));
        drop(copied);
        drop(selected);
        Some(previous)
    } else {
        None
    };
    let members = files
        .iter()
        .map(|(name, bytes, _)| LocalMember { name, bytes })
        .collect::<Vec<_>>();
    let staged = release_transaction::stage_for_next_launch(
        &root,
        &fixture_keys(&signing),
        envelope.bytes(),
        &members,
        &host,
    )
    .expect("stage explicit Manual local release");
    let expected_release = match staged {
        StageOutcome::PendingNextLaunch { release, .. } => release,
        StageOutcome::AlreadyCurrent => panic!("new fixture unexpectedly already current"),
    };
    assert_eq!(expected_release.metadata.release_id, release_id);
    let record = |result: &str| {
        // Sanitized result and repository-relative fixture reference only. Never delete this root:
        // the running process may retain its immutable runtime until normal user-driven shutdown.
        let value = json!({"result":result,"root":root.strip_prefix(&repository).unwrap()});
        let bytes = serde_json::to_vec_pretty(&value).unwrap();
        fs::write(run.join("result.json"), &bytes).unwrap();
        fs::write(base.join("latest.json"), bytes).unwrap();
    };
    record("staged");
    let launched = super::windows::launch_fixture(
        &[OsString::from("--temporary-sunbird-gate")],
        root.clone(),
        fixture_keys(&signing),
    );
    if launched.is_err() {
        record("launch_failed");
    }
    if expect_failure {
        assert_eq!(
            launched.unwrap_err(),
            "Phoenix exited before pending runtime health was confirmed; the pending transaction was recovered."
        );
        let status: serde_json::Value = serde_json::from_slice(
            &fs::read(failure_data.unwrap().join("runtime-status.json")).unwrap(),
        )
        .unwrap();
        let expected_error = embercord_core::Profile::from_private_bytes(MALFORMED_FAILURE_PROFILE)
            .err()
            .unwrap()
            .to_string();
        assert_eq!(
            status["custom_plugins"].as_str(),
            Some(expected_error.as_str())
        );
        let mut store = ReleaseStore::open(&root).unwrap();
        assert_eq!(store.current(&fixture_keys(&signing)).unwrap(), predecessor);
        assert_eq!(
            store.recover(&fixture_keys(&signing)).unwrap(),
            RecoveryOutcome::Clean
        );
        assert_eq!(
            store
                .verify_release(&release_id, &fixture_keys(&signing))
                .unwrap(),
            expected_release
        );
        drop(store);
        assert!(matches!(
            release_transaction::stage_for_next_launch(
                &root,
                &fixture_keys(&signing),
                envelope.bytes(),
                &members,
                &host,
            ),
            Err(Error::FailedReleasePinned)
        ));
        if let Some(previous) = &predecessor {
            let selected = runtime_selection::select(&root, &phoenix, &keys, &support).unwrap();
            assert_eq!(selected.selected_from(), SelectedFrom::Active);
            assert_eq!(selected.release(), Some(previous));
        }
        record(if with_predecessor {
            "failed_candidate_restored_predecessor"
        } else {
            "failed_first_launch_recovered"
        });
        return;
    }
    launched.expect(
        "real pending launch failed; inspect sanitized target result before restoring normally",
    );
    let selected = runtime_selection::select(&root, &phoenix, &fixture_keys(&signing), &support)
        .expect("authenticate settled real pending launch");
    assert_eq!(selected.selected_from(), SelectedFrom::Active);
    assert_eq!(selected.release(), Some(&expected_release));
    drop(selected);
    drop(identity);
    record("active_health_committed");
}
