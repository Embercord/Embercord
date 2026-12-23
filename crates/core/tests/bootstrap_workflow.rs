//! Public bootstrap author/authenticate/upgrade workflow with synthetic temporary members only.
//! No package execution, production signing trust, real installation or source-closure claim.
#![cfg(windows)]

use ed25519_dalek::SigningKey;
use embercord_core::{
    bootstrap_auth::{
        self, BootstrapMetadata, FILES, FreshInstallContext, Support, VerificationContext,
    },
    bootstrap_install::{self, BootstrapPayload},
    bootstrap_upgrade::{self, UpgradeLimits},
    release_auth::{KeySpec, Keyring},
    release_manifest::{Channel, Version},
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let parent = std::env::temp_dir().join(format!(
            "embercord-bootstrap-workflow-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&parent).unwrap();
        fs::write(
            parent.join("OWNED_FIXTURE"),
            b"synthetic bootstrap workflow only",
        )
        .unwrap();
        Self(fs::canonicalize(parent).unwrap())
    }
    fn root(&self) -> PathBuf {
        self.0.join("Embercord")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let temporary = fs::canonicalize(std::env::temp_dir()).unwrap();
        assert_eq!(self.0.parent(), Some(temporary.as_path()));
        assert!(
            self.0
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("embercord-bootstrap-workflow-")
        );
        assert_eq!(
            fs::read(self.0.join("OWNED_FIXTURE")).unwrap(),
            b"synthetic bootstrap workflow only"
        );
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn payload(bytes: &[Vec<u8>; 6]) -> BootstrapPayload<'_> {
    BootstrapPayload {
        launcher: &bytes[0],
        setup: &bytes[1],
        license: &bytes[2],
        notices: &bytes[3],
        gate_license: &bytes[4],
        corresponding_source: &bytes[5],
    }
}
fn inventory(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, at: &Path, output: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(at).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                visit(root, &path, output);
            } else {
                output.insert(
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    fs::read(path).unwrap(),
                );
            }
        }
    }
    let mut output = BTreeMap::new();
    visit(root, root, &mut output);
    output
}

#[test]
fn authenticated_bootstrap_lineage_upgrades_only_its_six_owned_members() {
    let fixture = Fixture::new();
    let root = fixture.root();
    // These are intentionally synthetic bytes, including the source member. This fixture
    // proves authenticated membership/transaction behavior, not executable or ZIP acceptance.
    let old_members =
        FILES.map(|name| format!("old synthetic bootstrap member: {name}").into_bytes());
    let new_members =
        FILES.map(|name| format!("new synthetic bootstrap member: {name}").into_bytes());
    let old_payload = payload(&old_members);
    let new_payload = payload(&new_members);
    let fixture_key = SigningKey::from_bytes(&[0x5b; 32]);
    let keys = Keyring::from_trusted_keys(&[KeySpec {
        public_key: fixture_key.verifying_key().to_bytes(),
        channel: Channel::Stable,
        sequence_min: 1,
        sequence_max: 2,
    }])
    .unwrap();
    let old_metadata = BootstrapMetadata {
        version: Version {
            major: 1,
            minor: 0,
            patch: 0,
        },
        channel: Channel::Stable,
        sequence: 1,
        support: Support {
            protocol: 1,
            runtime_abi: 1,
            package_abi: 1,
            catalog_schema: 1,
            settings_schema: 1,
        },
        authorized_predecessor: None,
    };
    let old_envelope = bootstrap_auth::sign_manifest(
        &fixture_key,
        &bootstrap_auth::manifest_bytes(&old_metadata, &old_payload).unwrap(),
    )
    .unwrap();
    let old = bootstrap_auth::verify_bundle_for_context(
        &keys,
        old_envelope.bytes(),
        &old_payload,
        &VerificationContext {
            channel: Channel::Stable,
            sequence_floor: 0,
            expected_predecessor: None,
        },
    )
    .unwrap();
    let new_metadata = BootstrapMetadata {
        version: Version {
            major: 2,
            minor: 0,
            patch: 0,
        },
        sequence: 2,
        authorized_predecessor: Some(old.identity().into()),
        ..old_metadata
    };
    let new_envelope = bootstrap_auth::sign_manifest(
        &fixture_key,
        &bootstrap_auth::manifest_bytes(&new_metadata, &new_payload).unwrap(),
    )
    .unwrap();
    let new = bootstrap_auth::verify_bundle_for_context(
        &keys,
        new_envelope.bytes(),
        &new_payload,
        &VerificationContext {
            channel: Channel::Stable,
            sequence_floor: old.sequence(),
            expected_predecessor: Some(old.identity()),
        },
    )
    .unwrap();
    assert_eq!(old.key_id(), new.key_id());
    assert_eq!(new.authorized_predecessor(), Some(old.identity()));

    // Exercise the real public fresh-install transaction: the signed ownership envelope and
    // receipt publish with the six exact members, without converting an unsigned receipt.
    bootstrap_install::install_authenticated_bootstrap(
        &root,
        &old,
        &old_payload,
        &FreshInstallContext {
            channel: Channel::Stable,
            sequence_floor: 0,
        },
    )
    .unwrap();
    fs::create_dir_all(root.join("releases/fixture-runtime")).unwrap();
    fs::create_dir_all(fixture.0.join("private-fixture/custom-plugins")).unwrap();
    fs::write(
        root.join("releases/fixture-runtime/embercord.dll"),
        b"synthetic retained runtime",
    )
    .unwrap();
    fs::write(
        root.join("active-release.json"),
        b"synthetic selector sentinel; not launch evidence",
    )
    .unwrap();
    fs::write(
        fixture.0.join("private-fixture/profile.json"),
        b"synthetic private preferences",
    )
    .unwrap();
    fs::write(
        fixture.0.join("private-fixture/custom-plugins/fixture.bin"),
        b"synthetic custom package",
    )
    .unwrap();
    let before = inventory(&fixture.0);

    // Ordinary install must not become an implicit bootstrap version change.
    assert!(bootstrap_install::install_bootstrap(&root, &new_payload, new.version()).is_err());
    assert_eq!(inventory(&fixture.0), before);
    let outcome = bootstrap_upgrade::upgrade_bootstrap(
        &root,
        &old,
        &old_payload,
        &new,
        &new_payload,
        &UpgradeLimits {
            max_payload_bytes: 4096,
        },
    )
    .unwrap();
    assert_eq!(outcome.previous_identity, old.identity());
    assert_eq!(outcome.installed_identity, new.identity());
    assert!(!outcome.resumed);
    assert!(
        bootstrap_install::verify_bootstrap(&root)
            .unwrap()
            .is_empty()
    );

    // Reopen and authenticate committed output, rather than validate only cached candidate bytes.
    let installed_members = FILES.map(|name| fs::read(root.join(name)).unwrap());
    let installed_envelope = fs::read(root.join(bootstrap_upgrade::ENVELOPE)).unwrap();
    let installed =
        bootstrap_auth::verify_bundle(&keys, &installed_envelope, &payload(&installed_members))
            .unwrap();
    assert_eq!(installed.identity(), new.identity());
    assert_eq!(installed_members, new_members);
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("bootstrap-install.json")).unwrap()).unwrap();
    assert_eq!(receipt["version"], new.version());

    // Exact complete temporary inventory: only the six signed members and their two ownership
    // records may differ. This also rejects leftover transaction/stage files after success.
    let mut expected = before;
    for (name, bytes) in FILES.into_iter().zip(&new_members) {
        expected.insert(Path::new("Embercord").join(name), bytes.clone());
    }
    for name in ["bootstrap-install.json", bootstrap_upgrade::ENVELOPE] {
        expected.insert(
            Path::new("Embercord").join(name),
            fs::read(root.join(name)).unwrap(),
        );
    }
    assert_eq!(inventory(&fixture.0), expected);
}
