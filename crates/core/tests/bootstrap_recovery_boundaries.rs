//! Public ownership boundaries around a real failed fresh-bootstrap transaction and signed upgrade.
//! All members, keys, IO failures and removal targets are synthetic temporary fixtures.
#![cfg(windows)]

use ed25519_dalek::SigningKey;
use embercord_core::{
    bootstrap_auth::{
        self, AuthenticatedBootstrapBundle, BootstrapMetadata, FreshInstallContext, Support,
    },
    bootstrap_install::{self, BootstrapPayload},
    bootstrap_upgrade::{self, UpgradeLimits},
    release_auth::{KeySpec, Keyring},
    release_manifest::{Channel, Version},
    release_store::{self, ReleaseStore, SettledUninstallLimits},
    runtime_selection,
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
            "embercord-bootstrap-boundary-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&parent).unwrap();
        fs::write(
            parent.join("OWNED_FIXTURE"),
            b"bootstrap recovery boundaries only",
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
        assert_eq!(
            self.0.parent(),
            Some(fs::canonicalize(std::env::temp_dir()).unwrap().as_path())
        );
        assert!(
            self.0
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("embercord-bootstrap-boundary-fixture-")
        );
        assert_eq!(
            fs::read(self.0.join("OWNED_FIXTURE")).unwrap(),
            b"bootstrap recovery boundaries only"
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
fn signed(
    key: &SigningKey,
    keys: &Keyring,
    sequence: u64,
    predecessor: Option<String>,
    bytes: &[Vec<u8>; 6],
) -> AuthenticatedBootstrapBundle {
    let envelope = bootstrap_auth::sign_manifest(
        key,
        &bootstrap_auth::manifest_bytes(
            &BootstrapMetadata {
                version: Version {
                    major: 1,
                    minor: sequence as u32,
                    patch: 0,
                },
                channel: Channel::Stable,
                sequence,
                support: Support {
                    protocol: 1,
                    runtime_abi: 1,
                    package_abi: 1,
                    catalog_schema: 1,
                    settings_schema: 1,
                },
                authorized_predecessor: predecessor,
            },
            &payload(bytes),
        )
        .unwrap(),
    )
    .unwrap();
    bootstrap_auth::verify_bundle(keys, envelope.bytes(), &payload(bytes)).unwrap()
}
fn inventory(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, at: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(at).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                visit(root, &entry.path(), files);
            } else {
                files.insert(
                    entry.path().strip_prefix(root).unwrap().to_owned(),
                    fs::read(entry.path()).unwrap(),
                );
            }
        }
    }
    let mut files = BTreeMap::new();
    visit(root, root, &mut files);
    files
}

#[test]
fn partial_baseline_blocks_ordinary_owners_and_signed_completion_cannot_be_orphaned_by_uninstall() {
    let fixture = Fixture::new();
    let root = fixture.root();
    fs::create_dir(&root).unwrap();
    // This unrelated file forces a real IO failure after the baseline's durable plan, without
    // a test-only checkpoint or manufactured journal. Recovery must preserve the blocker.
    fs::write(root.join("releases"), b"foreign release-path sentinel").unwrap();
    let key = SigningKey::from_bytes(&[0x73; 32]);
    let keys = Keyring::from_trusted_keys(&[KeySpec {
        public_key: key.verifying_key().to_bytes(),
        channel: Channel::Stable,
        sequence_min: 1,
        sequence_max: 2,
    }])
    .unwrap();
    let old_bytes = bootstrap_auth::FILES.map(|name| format!("old synthetic {name}").into_bytes());
    let new_bytes = bootstrap_auth::FILES.map(|name| format!("new synthetic {name}").into_bytes());
    let old = signed(&key, &keys, 1, None, &old_bytes);
    let new = signed(&key, &keys, 2, Some(old.identity().into()), &new_bytes);
    let context = FreshInstallContext {
        channel: Channel::Stable,
        sequence_floor: 0,
    };
    let limits = SettledUninstallLimits {
        max_entries: 128,
        max_verified_bytes: 1024 * 1024,
    };
    assert!(
        bootstrap_install::install_authenticated_bootstrap(
            &root,
            &old,
            &payload(&old_bytes),
            &context
        )
        .is_err()
    );
    assert!(root.join(".bootstrap-upgrade.json").is_file());
    assert!(!root.join("bootstrap-install.json").exists());
    assert!(!root.join(bootstrap_upgrade::ENVELOPE).exists());
    let partial = inventory(&fixture.0);
    assert!(matches!(
        ReleaseStore::open(&root),
        Err(release_store::Error::RecoveryRequired)
    ));
    assert!(matches!(
        release_store::uninstall_settled_versioned(&root, &keys, &limits),
        Err(release_store::Error::RecoveryRequired)
    ));
    assert!(
        bootstrap_install::repair_matching_bootstrap(&root, &payload(&old_bytes), old.version())
            .is_err()
    );
    assert!(bootstrap_install::uninstall_bootstrap(&root).is_err());
    assert!(matches!(
        runtime_selection::select(
            &root,
            &root.join("never-inspected-Phoenix.exe"),
            &keys,
            &old.support()
        ),
        Err(runtime_selection::Error::RecoveryRequired)
    ));
    // The replacement API must not reinterpret a first-install plan as its own transition.
    assert!(
        bootstrap_upgrade::upgrade_bootstrap(
            &root,
            &old,
            &payload(&old_bytes),
            &new,
            &payload(&new_bytes),
            &UpgradeLimits {
                max_payload_bytes: 4096
            }
        )
        .is_err()
    );
    assert_eq!(inventory(&fixture.0), partial);

    fs::rename(
        root.join("releases"),
        fixture.0.join("retained-release-path-sentinel"),
    )
    .unwrap();
    bootstrap_install::install_authenticated_bootstrap(&root, &old, &payload(&old_bytes), &context)
        .unwrap();
    bootstrap_upgrade::upgrade_bootstrap(
        &root,
        &old,
        &payload(&old_bytes),
        &new,
        &payload(&new_bytes),
        &UpgradeLimits {
            max_payload_bytes: 4096,
        },
    )
    .unwrap();
    assert_eq!(
        fs::read(fixture.0.join("retained-release-path-sentinel")).unwrap(),
        b"foreign release-path sentinel"
    );
    let complete = inventory(&fixture.0);
    // A runtime-only removal authority must not delete all bootstrap files/receipt while leaving
    // an authenticated envelope that prevents either fresh installation or signed maintenance.
    assert!(matches!(
        release_store::uninstall_settled_versioned(&root, &keys, &limits),
        Err(release_store::Error::RecoveryRequired)
    ));
    assert_eq!(inventory(&fixture.0), complete);
    assert_eq!(
        fs::read(root.join(bootstrap_upgrade::ENVELOPE)).unwrap(),
        new.envelope_bytes()
    );
}
