//! Signed in-app bootstrap replacement on receipt-only roots. Synthetic fixtures and the
//! deterministic test seed of the release fixtures only; never production trust or real paths.
use super::*;
use crate::{
    bootstrap_auth::{self, BootstrapMetadata, Support},
    bootstrap_install::{self, BootstrapPayload, SignedBootstrapOutcome},
    runtime_selection::BootstrapSupport,
};
use std::os::windows::fs::OpenOptionsExt;

const NAMES: [&str; 7] = [
    "Embercord.exe",
    "EmbercordSetup.exe",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "SUNBIRD-LICENSE.txt",
    "Embercord-source.zip",
    "bootstrap-install.json",
];

fn old() -> BootstrapPayload<'static> {
    BootstrapPayload {
        launcher: b"old synthetic launcher",
        setup: b"old synthetic Setup",
        license: b"synthetic license",
        notices: b"synthetic notices",
        gate_license: b"synthetic gate license",
        corresponding_source: b"old synthetic source",
    }
}
fn new() -> BootstrapPayload<'static> {
    BootstrapPayload {
        launcher: b"new synthetic launcher",
        setup: b"new synthetic Setup",
        corresponding_source: b"new synthetic source",
        ..old()
    }
}
const VERSION: Version = Version {
    major: 1,
    minor: 0,
    patch: 0,
};
fn support() -> BootstrapSupport {
    BootstrapSupport {
        version: VERSION,
        protocol: 1,
        channel: Channel::Stable,
        runtime_abi: 1,
        package_abi: 1,
        catalog_schema: 1,
        settings_schema: 1,
    }
}
/// Same test key and scope as the runtime release fixtures, as the Publisher does in production.
fn envelope(sequence: u64, payload: &BootstrapPayload<'_>) -> Vec<u8> {
    let manifest = bootstrap_auth::manifest_bytes(
        &BootstrapMetadata {
            version: VERSION,
            channel: Channel::Stable,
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
        payload,
    )
    .unwrap();
    bootstrap_auth::sign_manifest(&SigningKey::from_bytes(&[42; 32]), &manifest)
        .unwrap()
        .bytes()
        .to_vec()
}
/// A healthy active runtime release plus a receipt-only bootstrap, as real installs have.
fn installed(sequence: u64) -> Temp {
    let t = Temp::new();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    working(&mut store, &Fixture::new(sequence));
    drop(store);
    bootstrap_install::write_bootstrap_for_channel(&t.root, &old(), "1.0.0", Channel::Stable)
        .unwrap();
    t
}
fn apply(
    t: &Temp,
    envelope: &[u8],
    payload: &BootstrapPayload<'_>,
) -> io::Result<SignedBootstrapOutcome> {
    bootstrap_install::apply_signed_bootstrap(&t.root, &keys(), envelope, payload, &support())
}
fn snapshot(t: &Temp) -> Vec<Option<Vec<u8>>> {
    NAMES
        .iter()
        .chain(&[ACTIVE])
        .map(|name| fs::read(t.root.join(name)).ok())
        .collect()
}
fn no_transaction_leftovers(t: &Temp) {
    assert!(!fs::read_dir(&t.root).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".transaction-")
    }));
}
fn refused(t: &Temp, envelope: &[u8], payload: &BootstrapPayload<'_>) -> String {
    let before = snapshot(t);
    let error = apply(t, envelope, payload).unwrap_err().to_string();
    assert_eq!(snapshot(t), before);
    no_transaction_leftovers(t);
    error
}

#[test]
fn signed_bootstrap_replaces_receipt_only_members_then_reports_already_current() {
    let t = installed(3);
    let active = fs::read(t.root.join(ACTIVE)).unwrap();
    fs::write(t.root.join("private-sentinel"), b"other owner").unwrap();
    let signed = envelope(3, &new());
    assert_eq!(
        apply(&t, &signed, &new()).unwrap(),
        SignedBootstrapOutcome::Applied
    );
    let members = [
        new().launcher,
        new().setup,
        new().license,
        new().notices,
        new().gate_license,
        new().corresponding_source,
    ];
    for (name, bytes) in NAMES.iter().zip(members) {
        assert_eq!(fs::read(t.root.join(name)).unwrap(), bytes);
    }
    // Still receipt-only: the ordinary installer/Repair/uninstall paths keep owning this root.
    assert!(!t.root.join(crate::bootstrap_upgrade::ENVELOPE).exists());
    assert!(
        bootstrap_install::verify_bootstrap(&t.root)
            .unwrap()
            .is_empty()
    );
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active);
    assert_eq!(
        fs::read(t.root.join("private-sentinel")).unwrap(),
        b"other owner"
    );
    no_transaction_leftovers(&t);
    let receipt = fs::read(t.root.join(RECEIPT_NAME)).unwrap();
    assert_eq!(
        apply(&t, &signed, &new()).unwrap(),
        SignedBootstrapOutcome::AlreadyCurrent
    );
    assert_eq!(fs::read(t.root.join(RECEIPT_NAME)).unwrap(), receipt);
    // A damaged member under a current receipt is not current; the signed bytes are restored.
    fs::write(t.root.join("Embercord.exe"), b"damaged").unwrap();
    assert_eq!(
        apply(&t, &signed, &new()).unwrap(),
        SignedBootstrapOutcome::Applied
    );
    assert_eq!(
        fs::read(t.root.join("Embercord.exe")).unwrap(),
        new().launcher
    );
}

const RECEIPT_NAME: &str = "bootstrap-install.json";

#[test]
fn signed_bootstrap_identical_to_installed_files_is_already_current() {
    let t = installed(5);
    let before = snapshot(&t);
    assert_eq!(
        apply(&t, &envelope(5, &old()), &old()).unwrap(),
        SignedBootstrapOutcome::AlreadyCurrent
    );
    assert_eq!(snapshot(&t), before);
}

#[test]
fn signed_bootstrap_for_another_sequence_than_the_active_release_is_refused() {
    let t = installed(3);
    for sequence in [1, 2, 4, 9] {
        let error = refused(&t, &envelope(sequence, &new()), &new());
        assert!(error.contains("active release"), "{error}");
    }
}

#[test]
fn signed_bootstrap_refuses_mismatched_payload_support_trust_and_downgrade() {
    let t = installed(3);
    let signed = envelope(3, &new());
    for payload in [
        BootstrapPayload {
            setup: b"new synthetic Setup, changed",
            ..new()
        },
        BootstrapPayload {
            notices: b"other notices",
            ..new()
        },
        old(),
    ] {
        refused(&t, &signed, &payload);
    }
    let mut unsigned: serde_json::Value = serde_json::from_slice(&signed).unwrap();
    unsigned["signature_hex"] = "00".repeat(64).into();
    refused(&t, &serde_json::to_vec(&unsigned).unwrap(), &new());
    let before = snapshot(&t);
    assert!(
        bootstrap_install::apply_signed_bootstrap(
            &t.root,
            &Keyring::unconfigured(),
            &signed,
            &new(),
            &support()
        )
        .is_err()
    );
    let mut other = support();
    other.protocol = 2;
    assert!(
        bootstrap_install::apply_signed_bootstrap(&t.root, &keys(), &signed, &new(), &other)
            .unwrap_err()
            .to_string()
            .contains("support")
    );
    other = support();
    other.version.patch = 1;
    assert!(
        bootstrap_install::apply_signed_bootstrap(&t.root, &keys(), &signed, &new(), &other)
            .is_err()
    );
    assert_eq!(snapshot(&t), before);
    // An installed bootstrap newer than the signed one, or one with no ordered version.
    for version in ["1.0.1", "2.0.0", "fixture", "1.0", "1.0.0.0"] {
        bootstrap_install::write_bootstrap_for_channel(&t.root, &old(), version, Channel::Stable)
            .unwrap();
        let error = refused(&t, &signed, &new());
        assert!(error.contains("bootstrap"), "{error}");
    }
    // An older installed version is upgraded.
    bootstrap_install::write_bootstrap_for_channel(&t.root, &old(), "0.9.7", Channel::Stable)
        .unwrap();
    assert_eq!(
        apply(&t, &signed, &new()).unwrap(),
        SignedBootstrapOutcome::Applied
    );
}

#[test]
fn signed_bootstrap_refuses_other_owners_and_unsettled_roots() {
    let signed = envelope(3, &new());
    // Authenticated-envelope owners keep their explicit signed upgrade path.
    let t = installed(3);
    fs::write(
        t.root.join(crate::bootstrap_upgrade::ENVELOPE),
        b"synthetic envelope owner",
    )
    .unwrap();
    assert!(refused(&t, &signed, &new()).contains("authenticated"));
    // No receipt means no ownership to replace.
    let t = installed(3);
    fs::remove_file(t.root.join(RECEIPT_NAME)).unwrap();
    assert!(refused(&t, &signed, &new()).contains("receipt"));
    // Legacy layout.
    let t = installed(3);
    fs::write(t.root.join("install.json"), b"{}").unwrap();
    refused(&t, &signed, &new());
    // An interrupted transaction kept its originals.
    let t = installed(3);
    fs::create_dir(t.root.join(".transaction-1-2")).unwrap();
    assert!(apply(&t, &signed, &new()).is_err());
    assert_eq!(
        fs::read(t.root.join("Embercord.exe")).unwrap(),
        old().launcher
    );
    // A staged pending update (journal present): neither the old nor the new sequence applies.
    let t = installed(3);
    let mut store = ReleaseStore::open(&t.root).unwrap();
    Fixture::new(4).install(&mut store).unwrap();
    drop(store);
    assert!(t.root.join(JOURNAL).exists());
    refused(&t, &signed, &new());
    refused(&t, &envelope(4, &new()), &new());
    // A stray stage or bootstrap-upgrade marker.
    for marker in [STAGE, ".bootstrap-upgrade.json", ".runtime-repair.json"] {
        let t = installed(3);
        fs::write(t.root.join(marker), b"synthetic marker").unwrap();
        refused(&t, &signed, &new());
    }
    // The release writer is held by another updater.
    let t = installed(3);
    let writer = ReleaseStore::open(&t.root).unwrap();
    refused(&t, &signed, &new());
    drop(writer);
    assert_eq!(
        apply(&t, &signed, &new()).unwrap(),
        SignedBootstrapOutcome::Applied
    );
}

#[test]
fn signed_bootstrap_refuses_a_held_launcher_in_preflight_without_changes() {
    let t = installed(3);
    let before = snapshot(&t);
    // Model a running or open launcher: held without any sharing.
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(t.root.join("Embercord.exe"))
        .unwrap();
    assert!(apply(&t, &envelope(3, &new()), &new()).is_err());
    drop(held);
    assert_eq!(snapshot(&t), before);
    no_transaction_leftovers(&t);
    // A held Setup (the installed one running) is refused the same way.
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(t.root.join("EmbercordSetup.exe"))
        .unwrap();
    assert!(apply(&t, &envelope(3, &new()), &new()).is_err());
    drop(held);
    assert_eq!(snapshot(&t), before);
    no_transaction_leftovers(&t);
}
