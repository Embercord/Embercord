use super::*;
use crate::{release_auth::KeySpec, release_store::ReleaseStore};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

fn support() -> BootstrapSupport {
    BootstrapSupport {
        version: Version {
            major: 1,
            minor: 0,
            patch: 0,
        },
        protocol: 1,
        channel: Channel::Stable,
        runtime_abi: 1,
        package_abi: 1,
        catalog_schema: 1,
        settings_schema: 1,
    }
}
fn keys() -> Keyring {
    Keyring::from_trusted_keys(&[KeySpec {
        public_key: SigningKey::from_bytes(&[71; 32]).verifying_key().to_bytes(),
        channel: Channel::Stable,
        sequence_min: 1,
        sequence_max: 100,
    }])
    .unwrap()
}
fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}

// Inert synthetic x64 PE with one CodeView debug directory. Never loaded or executed.
fn phoenix_bytes(seed: u8) -> Vec<u8> {
    let mut b = vec![0u8; 1024];
    b[..2].copy_from_slice(b"MZ");
    b[60..64].copy_from_slice(&64u32.to_le_bytes());
    b[64..68].copy_from_slice(b"PE\0\0");
    for (at, v) in [(68, 0x8664u16), (70, 1), (84, 0xf0), (86, 2), (88, 0x20b)] {
        b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    for (at, v) in [
        (88 + 32, 0x1000u32),
        (88 + 36, 0x200),
        (88 + 56, 0x2000),
        (88 + 60, 0x200),
        (88 + 108, 16),
        (88 + 112 + 6 * 8, 0x1000),
        (88 + 112 + 6 * 8 + 4, 28),
        (328 + 8, 0x200),
        (328 + 12, 0x1000),
        (328 + 16, 0x200),
        (328 + 20, 0x200),
        (328 + 36, 0x40000040),
        (512 + 12, 2),
        (512 + 16, 36),
        (512 + 20, 0x1040),
        (512 + 24, 0x240),
    ] {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    b[88 + 24..88 + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
    b[328..334].copy_from_slice(b".rdata");
    b[576..580].copy_from_slice(b"RSDS");
    b[580..596].fill(seed);
    b[596..600].copy_from_slice(&1u32.to_le_bytes());
    b[600..612].copy_from_slice(b"fixture.pdb\0");
    b
}
struct Temp {
    base: PathBuf,
    root: PathBuf,
    phoenix: PathBuf,
}
impl Temp {
    fn new(client: &[u8]) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "embercord-selection-fixture-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&base).unwrap();
        let root = base.join("Embercord");
        fs::create_dir(&root).unwrap();
        let phoenix = base.join("Discord.exe");
        fs::write(&phoenix, client).unwrap();
        Self {
            base,
            root,
            phoenix,
        }
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        assert!(self.base.is_absolute() && self.base.starts_with(std::env::temp_dir()));
        assert!(
            self.base
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("embercord-selection-fixture-")
        );
        let _ = fs::remove_dir_all(&self.base);
    }
}
struct Release {
    id: String,
    envelope: Vec<u8>,
    files: Vec<(&'static str, Vec<u8>)>,
    client_id: String,
    client_hash: String,
}
impl Release {
    fn new(seq: u64, client: &[u8]) -> Self {
        let image = PeFile64::parse(client).unwrap();
        let client_id = hex(&image.pdb_info().unwrap().unwrap().guid());
        let client_hash = hash(client);
        let id = hash(format!("selection release {seq}").as_bytes());
        let mut dll = client.to_vec();
        dll[86..88].copy_from_slice(&0x2002u16.to_le_bytes());
        dll[900] = seq as u8;
        let files = vec![
            ("embercord.dll", dll),
            ("catalog.json", b"[]".to_vec()),
            ("LICENSE", b"fixture".to_vec()),
            ("THIRD_PARTY_NOTICES.md", b"fixture".to_vec()),
            ("Embercord-source.zip", b"fixture".to_vec()),
        ];
        let roles = [
            "runtime",
            "catalog",
            "license",
            "notices",
            "corresponding_source",
        ];
        let m = json!({"schema":1,"product":"Embercord","protocol":1,"release_id":id,"sequence":seq,"channel":"stable",
            "version":{"major":1,"minor":seq,"patch":0},"minimum_bootstrap":{"major":1,"minor":0,"patch":0},
            "issued_at":1000,"expires_at":2000,"platform":"windows-x86_64","runtime_abi":1,"package_abi":1,"catalog_schema":1,
            "settings":{"read_min":1,"read_max":1,"write":1},"phoenix":[{"build_id":client_id,"executable_sha256":client_hash}],
            "artifacts":files.iter().zip(roles).map(|((name,bytes),role)|json!({"role":role,"name":name,"size":bytes.len(),"sha256":hash(bytes),
                "url":format!("https://updates.example.invalid/releases/{id}/{name}")})).collect::<Vec<_>>()});
        let payload = serde_json::to_vec(&m).unwrap();
        let key = SigningKey::from_bytes(&[71; 32]);
        let kid = Sha256::digest(key.verifying_key().as_bytes());
        let mut message = b"Embercord signed release manifest\0Ed25519\0envelope-v1\0".to_vec();
        message.extend_from_slice(&kid);
        message.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        message.extend_from_slice(&payload);
        let envelope = serde_json::to_vec(
            &json!({"schema":1,"algorithm":"ed25519","key_id":hex(&kid),"payload_hex":hex(&payload),
            "signature_hex":hex(&key.sign(&message).to_bytes())}),
        )
        .unwrap();
        Self {
            id,
            envelope,
            files,
            client_id,
            client_hash,
        }
    }
    fn install(&self, root: &Path, healthy: bool) {
        let mut store = ReleaseStore::open(root).unwrap();
        let host = HostContext {
            bootstrap: support().version,
            protocol: 1,
            channel: Channel::Stable,
            platform: "windows-x86_64",
            runtime_abi: 1,
            package_abi: 1,
            catalog_schema: 1,
            settings_schema: 1,
            phoenix_build_id: &self.client_id,
            phoenix_executable_sha256: &self.client_hash,
            now: 1500,
            development_build: false,
            installed: None,
        };
        let members = self
            .files
            .iter()
            .map(|(name, bytes)| LocalMember { name, bytes })
            .collect::<Vec<_>>();
        store
            .install_local(&keys(), &self.envelope, &members, &host)
            .unwrap();
        if healthy {
            ack_fixture_health(&mut store);
        }
    }
}
// Synthetic fixture health only; no DLL is executed by these tests.
fn ack_fixture_health(store: &mut ReleaseStore) {
    let expected = store.pending_release(&keys()).unwrap();
    let (permit, health) = store
        .offer_pending_launch(&keys(), &expected, [19; 32], None)
        .unwrap();
    drop(permit);
    store.acknowledge_health(&keys(), health).unwrap();
}
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn collect(root: &Path, base: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in fs::read_dir(root).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                collect(&e.path(), base, out)
            } else {
                out.insert(
                    e.path().strip_prefix(base).unwrap().to_owned(),
                    fs::read(e.path()).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    collect(root, root, &mut out);
    out
}

#[test]
fn versioned_verification_requires_active_and_bootstrap_integrity_without_writes() {
    assert!(matches!(
        verify_installed(
            Path::new("not-an-install-root"),
            Path::new("not-a-client"),
            &Keyring::unconfigured(),
            &support(),
        ),
        Err(VerificationError::UnconfiguredTrust)
    ));
    let client = phoenix_bytes(41);
    let t = Temp::new(&client);
    let bootstrap = crate::bootstrap_install::BootstrapPayload {
        launcher: b"inert launcher",
        setup: b"inert Setup",
        license: b"fixture license",
        notices: b"fixture notices",
        gate_license: b"fixture gate license",
        corresponding_source: b"fixture source",
    };
    crate::bootstrap_install::install_bootstrap(&t.root, &bootstrap, "1.0.0").unwrap();
    let first = Release::new(1, &client);
    first.install(&t.root, true);
    let before = snapshot(&t.base);
    let verified = verify_installed(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert_eq!(verified.selected_from(), SelectedFrom::Active);
    assert_eq!(verified.release().unwrap().metadata.release_id, first.id);
    assert_eq!(snapshot(&t.base), before);
    assert!(matches!(
        ReleaseStore::open(&t.root),
        Err(crate::release_store::Error::Busy)
    ));
    drop(verified);

    let mut different_bootstrap = support();
    different_bootstrap.version.patch = 1;
    assert!(matches!(
        verify_installed(&t.root, &t.phoenix, &keys(), &different_bootstrap),
        Err(VerificationError::Bootstrap(_))
    ));
    assert_eq!(snapshot(&t.base), before);

    fs::write(t.root.join("EmbercordSetup.exe"), b"changed Setup").unwrap();
    let before = snapshot(&t.base);
    assert!(matches!(
        verify_installed(&t.root, &t.phoenix, &keys(), &support()),
        Err(VerificationError::DamagedBootstrap(names)) if names == ["EmbercordSetup.exe"]
    ));
    assert_eq!(snapshot(&t.base), before);
    crate::bootstrap_install::repair_matching_bootstrap(&t.root, &bootstrap, "1.0.0").unwrap();

    let second = Release::new(2, &client);
    second.install(&t.root, true);
    fs::write(
        t.root
            .join("releases")
            .join(&second.id)
            .join("catalog.json"),
        b"changed active catalog",
    )
    .unwrap();
    let before = snapshot(&t.base);
    // Launch may recover to a verified predecessor; an integrity check must report active damage.
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support())
            .unwrap()
            .selected_from(),
        SelectedFrom::Previous { .. }
    ));
    assert!(matches!(
        verify_installed(&t.root, &t.phoenix, &keys(), &support()),
        Err(VerificationError::RepairRequired)
    ));
    assert_eq!(snapshot(&t.base), before);
}

#[test]
fn legacy_is_available_only_when_every_versioned_marker_is_absent_and_selection_never_writes() {
    let t = Temp::new(&phoenix_bytes(1));
    fs::write(t.root.join("embercord.dll"), b"legacy existing bytes").unwrap();
    let before = snapshot(&t.base);
    let selected = select(&t.root, &t.phoenix, &Keyring::production(), &support()).unwrap();
    assert_eq!(selected.selected_from(), SelectedFrom::LegacyAdjacent);
    assert!(selected.release().is_none());
    assert_eq!(selected.runtime_path(), t.root.join("embercord.dll"));
    assert_eq!(snapshot(&t.base), before);
    assert!(!format!("{selected:?}").contains(&t.base.to_string_lossy().to_string()));
    drop(selected);
    for marker in MARKERS {
        let p = t.root.join(marker);
        fs::write(&p, b"partial marker").unwrap();
        let before = snapshot(&t.base);
        assert!(
            select(&t.root, &t.phoenix, &keys(), &support()).is_err(),
            "{marker}"
        );
        assert_eq!(snapshot(&t.base), before);
        fs::remove_file(p).unwrap();
    }
}

#[cfg(windows)]
#[test]
fn launcher_root_case_alias_selects_only_the_authenticated_release() {
    let client = phoenix_bytes(24);
    let t = Temp::new(&client);
    let release = Release::new(1, &client);
    release.install(&t.root, true);
    fs::write(t.root.join("embercord.dll"), b"must never be chosen").unwrap();
    let before = snapshot(&t.base);
    let alias = t.base.join("embercord");
    let root = resolve_launcher_root(&alias).unwrap();
    assert_eq!(root, t.root);
    let selected = select(&root, &t.phoenix, &keys(), &support()).unwrap();
    assert_eq!(selected.selected_from(), SelectedFrom::Active);
    assert_eq!(selected.release().unwrap().metadata.release_id, release.id);
    assert_eq!(
        selected.runtime_path(),
        t.root
            .join("releases")
            .join(&release.id)
            .join("embercord.dll")
    );
    drop(selected);
    assert!(matches!(
        select(&root, &t.phoenix, &Keyring::unconfigured(), &support()),
        Err(Error::NoCompatibleRelease {
            current: Failure::Authentication,
            previous: None,
        })
    ));
    assert_eq!(snapshot(&t.base), before);
}

#[cfg(windows)]
#[test]
fn launcher_root_case_alias_cannot_relabel_a_renamed_or_partial_store() {
    let t = Temp::new(&phoenix_bytes(25));
    fs::write(t.root.join("active-release.json"), b"partial marker").unwrap();
    fs::write(t.root.join("embercord.dll"), b"must never be chosen").unwrap();
    let alias = t.base.join("embercord");
    let root = resolve_launcher_root(&alias).unwrap();
    assert!(matches!(
        select(&root, &t.phoenix, &keys(), &support()),
        Err(Error::PartialVersionedStore)
    ));

    let renamed = t.base.join("Different");
    fs::rename(&t.root, &renamed).unwrap();
    assert!(matches!(
        select(
            &resolve_launcher_root(&renamed).unwrap(),
            &t.phoenix,
            &keys(),
            &support()
        ),
        Err(Error::PartialVersionedStore)
    ));
    fs::rename(&renamed, &alias).unwrap();
    for path in [&alias, &t.root] {
        assert!(matches!(
            resolve_launcher_root(path),
            Err(Error::PartialVersionedStore)
        ));
    }
}

#[cfg(windows)]
#[test]
fn launcher_root_rejects_junctions_before_using_disk_spelling() {
    use std::{os::windows::process::CommandExt, process::Command};
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let t = Temp::new(&phoenix_bytes(26));
    fs::create_dir_all(t.base.join("real-parent/Embercord")).unwrap();
    fs::rename(&t.root, t.base.join("real-root")).unwrap();
    for (link, target) in [
        ("Embercord", "real-root"),
        ("junction-parent", "real-parent"),
    ] {
        let output = Command::new("cmd.exe")
            .current_dir(&t.base)
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/d", "/c", "mklink", "/j", link, target])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    for path in [
        t.base.join("embercord"),
        t.base.join("junction-parent/embercord"),
    ] {
        assert!(matches!(
            resolve_launcher_root(&path),
            Err(Error::UnsafePath)
        ));
    }
}

#[test]
fn actual_phoenix_pe_guid_hash_and_signed_receipts_select_current_without_freshness_clock() {
    let client = phoenix_bytes(2);
    let t = Temp::new(&client);
    let release = Release::new(1, &client);
    release.install(&t.root, true);
    fs::write(t.root.join("embercord.dll"), b"must never be chosen").unwrap();
    let before = snapshot(&t.base);
    let identity = inspect_phoenix(&t.phoenix).unwrap();
    assert_eq!(identity.build_id(), release.client_id);
    assert_eq!(identity.executable_sha256(), release.client_hash);
    #[cfg(windows)]
    assert!(File::options().write(true).open(&t.phoenix).is_err());
    drop(identity);
    #[cfg(windows)]
    assert!(File::options().write(true).open(&t.phoenix).is_ok());
    let selected = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert_eq!(selected.selected_from(), SelectedFrom::Active);
    assert_eq!(selected.release().unwrap().metadata.release_id, release.id);
    assert_eq!(
        selected.runtime_path(),
        t.root
            .join("releases")
            .join(&release.id)
            .join("embercord.dll")
    );
    assert_eq!(snapshot(&t.base), before);
    assert!(matches!(
        ReleaseStore::open(&t.root),
        Err(crate::release_store::Error::Busy)
    ));
    drop(selected);
    assert!(ReleaseStore::open(&t.root).is_ok());

    // The installed updater obtains the same authenticated identity, retaining file guards while
    // releasing only the selector's shared store lock before a staging writer can be opened.
    let runtime = t
        .root
        .join("releases")
        .join(&release.id)
        .join("embercord.dll");
    let proof = identify_running_release(&runtime, &t.phoenix, &keys(), &support()).unwrap();
    assert_eq!(proof.root(), t.root);
    assert_eq!(proof.runtime_path(), runtime);
    assert_eq!(proof.release().metadata.release_id, release.id);
    assert_eq!(
        proof.context(1500, false).phoenix_build_id,
        release.client_id
    );
    assert_eq!(
        proof.context(1500, false).phoenix_executable_sha256,
        release.client_hash
    );
    assert!(ReleaseStore::open(&t.root).is_ok());
    assert_eq!(snapshot(&t.base), before);
    #[cfg(windows)]
    {
        assert!(File::options().write(true).open(&t.phoenix).is_err());
        assert!(File::options().write(true).open(&runtime).is_err());
    }
    assert!(matches!(
        identify_running_release(
            Path::new("unread-relative-path"),
            Path::new("no-executable"),
            &Keyring::unconfigured(),
            &support()
        ),
        Err(RunningReleaseError::UnconfiguredTrust)
    ));
    assert!(matches!(
        identify_running_release(
            &t.root.join("embercord.dll"),
            &t.phoenix,
            &keys(),
            &support()
        ),
        Err(RunningReleaseError::DevelopmentPinned)
    ));
    let next = Release::new(2, &client);
    next.install(&t.root, false); // Writer/staging succeeds while the old running proof stays alive.
    let next_runtime = t.root.join("releases").join(&next.id).join("embercord.dll");
    assert!(matches!(
        identify_running_release(&next_runtime, &t.phoenix, &keys(), &support()),
        Err(RunningReleaseError::PendingOrRecoveryRequired)
    ));
    let mut store = ReleaseStore::open(&t.root).unwrap();
    ack_fixture_health(&mut store); // Explicitly synthetic parent acknowledgement, no DLL executed.
    drop(store);
    assert!(matches!(
        identify_running_release(&runtime, &t.phoenix, &keys(), &support()),
        Err(RunningReleaseError::LoadedRuntimeMismatch)
    ));
    fs::write(&next_runtime, b"damaged current fixture").unwrap();
    assert!(matches!(
        identify_running_release(&runtime, &t.phoenix, &keys(), &support()),
        Err(RunningReleaseError::RepairRequired)
    ));
    drop(proof);
    #[cfg(windows)]
    {
        assert!(File::options().write(true).open(&t.phoenix).is_ok());
        assert!(File::options().write(true).open(&runtime).is_ok());
    }
}

#[test]
fn same_bootstrap_selects_a_new_signed_payload_for_a_supported_phoenix_update() {
    let old = phoenix_bytes(3);
    let new = phoenix_bytes(4);
    let t = Temp::new(&old);
    Release::new(1, &old).install(&t.root, true);
    fs::write(&t.phoenix, &new).unwrap();
    // An unlisted Phoenix update keeps the installed release running, marked untested.
    let untested = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert_eq!(untested.selected_from(), SelectedFrom::Active);
    assert!(!untested.host_tested());
    drop(untested);
    let release = Release::new(2, &new);
    release.install(&t.root, true);
    let before = snapshot(&t.base);
    let selected = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert_eq!(selected.selected_from(), SelectedFrom::Active);
    assert!(selected.host_tested());
    assert_eq!(selected.release().unwrap().metadata.release_id, release.id);
    assert_eq!(snapshot(&t.base), before);
}

#[test]
fn compatible_authenticated_previous_is_explicit_fallback_without_record_repair_or_adjacent_fallback()
 {
    let client = phoenix_bytes(5);
    let t = Temp::new(&client);
    let one = Release::new(1, &client);
    let two = Release::new(2, &client);
    one.install(&t.root, true);
    two.install(&t.root, true);
    fs::write(t.root.join("embercord.dll"), b"unsafe adjacent fallback").unwrap();
    fs::write(
        t.root.join("releases").join(&two.id).join("embercord.dll"),
        b"damaged current",
    )
    .unwrap();
    let before = snapshot(&t.base);
    let selected = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert!(matches!(
        selected.selected_from(),
        SelectedFrom::Previous { .. }
    ));
    assert_eq!(selected.release().unwrap().metadata.release_id, one.id);
    assert_eq!(snapshot(&t.base), before);
    drop(selected);
    fs::write(
        t.root.join("releases").join(&one.id).join("embercord.dll"),
        b"damaged previous",
    )
    .unwrap();
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::NoCompatibleRelease {
            previous: Some(_),
            ..
        })
    ));
}

#[test]
fn previous_is_also_checked_against_actual_client_and_every_bootstrap_capability() {
    let old = phoenix_bytes(6);
    let new = phoenix_bytes(7);
    let t = Temp::new(&old);
    let one = Release::new(1, &old);
    one.install(&t.root, true);
    Release::new(2, &new).install(&t.root, true);
    // The newest release stays active on a host only an older release was tested with.
    let selected = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert_eq!(selected.selected_from(), SelectedFrom::Active);
    assert!(!selected.host_tested());
    drop(selected);
    fs::write(&t.phoenix, phoenix_bytes(8)).unwrap();
    let selected = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert!(!selected.host_tested());
    drop(selected);
    fs::write(&t.phoenix, &old).unwrap();
    // A damaged current release still falls back only to a fully verified previous one.
    fs::write(
        t.root.join("releases").join(&Release::new(2, &new).id).join("embercord.dll"),
        b"damaged current",
    )
    .unwrap();
    let selected = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert_eq!(
        selected.selected_from(),
        SelectedFrom::Previous {
            current_failure: Failure::Integrity
        }
    );
    assert!(selected.host_tested());
    drop(selected);
    let mut s = support();
    s.runtime_abi = 2;
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &s),
        Err(Error::NoCompatibleRelease { .. })
    ));
    let mut s = support();
    s.settings_schema = 2;
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &s),
        Err(Error::NoCompatibleRelease { .. })
    ));
}

#[test]
fn partial_pending_busy_and_malformed_versioned_stores_never_select_legacy_payload() {
    let client = phoenix_bytes(9);
    let t = Temp::new(&client);
    fs::write(t.root.join("embercord.dll"), b"legacy").unwrap();
    let store = ReleaseStore::open(&t.root).unwrap();
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::PartialVersionedStore)
    ));
    drop(store);
    let release = Release::new(1, &client);
    release.install(&t.root, false);
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::RecoveryRequired)
    ));
    let mut store = ReleaseStore::open(&t.root).unwrap();
    ack_fixture_health(&mut store);
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::WriterBusy)
    ));
    drop(store);
    let active = t.root.join("active-release.json");
    let valid = fs::read(&active).unwrap();
    fs::write(&active, b"{").unwrap();
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::InvalidRecord)
    ));
    let mut r: serde_json::Value = serde_json::from_slice(&valid).unwrap();
    r["current"]["metadata"]["release_id"] = json!("../../outside");
    fs::write(&active, serde_json::to_vec(&r).unwrap()).unwrap();
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::InvalidRecord)
    ));
}

#[test]
fn codeview_identity_alone_cannot_accept_modified_client_bytes_or_wrong_architecture() {
    let client = phoenix_bytes(10);
    let t = Temp::new(&client);
    Release::new(1, &client).install(&t.root, true);
    let mut tampered = client.clone();
    tampered[950] ^= 1;
    fs::write(&t.phoenix, &tampered).unwrap();
    // Modified client bytes are never treated as the tested build; they run as untested.
    let selected = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert!(!selected.host_tested());
    drop(selected);
    let mut arm = client.clone();
    arm[68..70].copy_from_slice(&0xaa64u16.to_le_bytes());
    fs::write(&t.phoenix, &arm).unwrap();
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::WrongArchitecture)
    ));
    let mut no_debug = client;
    no_debug[88 + 112 + 6 * 8..88 + 112 + 6 * 8 + 8].fill(0);
    fs::write(&t.phoenix, &no_debug).unwrap();
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::MissingBuildIdentity)
    ));
    fs::write(&t.phoenix, b"truncated PE").unwrap();
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::InvalidPhoenix)
    ));
}

#[cfg(windows)]
#[test]
fn inspection_hashes_the_complete_image_across_buffer_boundaries() {
    let mut client = phoenix_bytes(24);
    for length in [
        PHOENIX_HASH_BUFFER_BYTES - 1,
        PHOENIX_HASH_BUFFER_BYTES,
        PHOENIX_HASH_BUFFER_BYTES + 1,
    ] {
        client.resize(length, 0x7d);
        client[length - 1] = 0xff;
        let t = Temp::new(&client);
        let identity = inspect_phoenix(&t.phoenix).unwrap();
        assert_eq!(identity.build_id(), hex(&[24; 16]));
        assert_eq!(identity.executable_sha256(), hash(&client));
    }
}

#[test]
fn malformed_codeview_record_fails_inspection() {
    let mut client = phoenix_bytes(24);
    client[512 + 16..512 + 20].copy_from_slice(&19u32.to_le_bytes());
    let t = Temp::new(&client);
    assert!(matches!(
        inspect_phoenix(&t.phoenix),
        Err(Error::InvalidPhoenix)
    ));
}

#[test]
fn unconfigured_trust_receipt_tampering_and_unknown_members_fail_without_repair_writes() {
    let client = phoenix_bytes(11);
    let t = Temp::new(&client);
    let release = Release::new(1, &client);
    release.install(&t.root, true);
    assert!(matches!(
        select(&t.root, &t.phoenix, &Keyring::production(), &support()),
        Err(Error::NoCompatibleRelease {
            current: Failure::Authentication,
            ..
        })
    ));
    let dir = t.root.join("releases").join(&release.id);
    fs::write(dir.join("unrelated.txt"), b"keep").unwrap();
    let before = snapshot(&t.base);
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::NoCompatibleRelease {
            current: Failure::Integrity,
            ..
        })
    ));
    assert_eq!(snapshot(&t.base), before);
    fs::remove_file(dir.join("unrelated.txt")).unwrap();
    fs::write(dir.join("release-receipt.json"), b"{}").unwrap();
    let before = snapshot(&t.base);
    assert!(select(&t.root, &t.phoenix, &keys(), &support()).is_err());
    assert_eq!(snapshot(&t.base), before);
}

#[test]
fn relative_roots_and_incomplete_launch_paths_do_not_create_any_files() {
    let t = Temp::new(&phoenix_bytes(12));
    let before = snapshot(&t.base);
    assert!(matches!(
        select(
            Path::new("relative/Embercord"),
            &t.phoenix,
            &keys(),
            &support()
        ),
        Err(Error::UnsafePath)
    ));
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::MissingAdjacentRuntime)
    ));
    assert_eq!(snapshot(&t.base), before);
}

#[cfg(windows)]
#[test]
fn selected_phoenix_and_runtime_handles_deny_windows_replacement_until_selection_is_dropped() {
    let client = phoenix_bytes(13);
    let t = Temp::new(&client);
    Release::new(1, &client).install(&t.root, true);
    let selected = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    let runtime = selected.runtime_path().to_owned();
    assert!(File::options().write(true).open(&t.phoenix).is_err());
    assert!(File::options().write(true).open(&runtime).is_err());
    drop(selected);
    assert!(File::options().write(true).open(&t.phoenix).is_ok());
    assert!(File::options().write(true).open(runtime).is_ok());
}

#[test]
fn legacy_catalog_recovery_reads_only_the_signed_predecessor_of_this_runtime() {
    let client = phoenix_bytes(42);
    let t = Temp::new(&client);
    let one = Release::new(1, &client);
    let four = Release::new(4, &client);
    let runtime = |release: &Release| t.root.join("releases").join(&release.id).join("embercord.dll");
    one.install(&t.root, true);
    assert!(previous_catalog(&runtime(&one), &keys()).unwrap().is_none());
    four.install(&t.root, false);
    let before = snapshot(&t.base);
    assert!(previous_catalog(&runtime(&one), &keys()).is_err());
    assert!(previous_catalog(&runtime(&four), &keys()).unwrap().unwrap().is_empty());
    assert_eq!(snapshot(&t.base), before);
    let previous = runtime(&one).with_file_name("catalog.json");
    fs::write(previous, b"{}").unwrap();
    assert!(previous_catalog(&runtime(&four), &keys()).is_err());
}

#[test]
fn pending_offer_is_once_and_health_is_bound_to_release_generation_attempt() {
    use crate::release_store::Error as StoreError;
    let client = phoenix_bytes(42);
    let t = Temp::new(&client);
    let first = Release::new(1, &client);
    first.install(&t.root, false);
    assert!(matches!(
        select(&t.root, &t.phoenix, &keys(), &support()),
        Err(Error::RecoveryRequired)
    ));
    let mut store = ReleaseStore::open(&t.root).unwrap();
    let expected = store.pending_release(&keys()).unwrap();
    assert_eq!(expected.release().metadata.release_id, first.id);
    let (permit, health) = store
        .offer_pending_launch(&keys(), &expected, [31; 32], None)
        .unwrap();
    drop(store);
    let mut store = ReleaseStore::open(&t.root).unwrap();
    assert!(matches!(
        store.offer_pending_launch(&keys(), &expected, [32; 32], None),
        Err(StoreError::LaunchAlreadyOffered)
    ));
    drop(store);
    let before_selection = snapshot(&t.root);
    let selected = select_pending(&t.root, &t.phoenix, &keys(), &support(), permit).unwrap();
    assert_eq!(selected.selected_from(), SelectedFrom::PendingHealth);
    assert_eq!(selected.release().unwrap(), expected.release());
    assert!(matches!(ReleaseStore::open(&t.root), Err(StoreError::Busy)));
    drop(selected);
    assert_eq!(snapshot(&t.root), before_selection);
    let mut store = ReleaseStore::open(&t.root).unwrap();
    // Synthetic health evidence only: the inert fixture DLL is never executed.
    store.acknowledge_health(&keys(), health).unwrap();
    drop(store);
    assert_eq!(
        select(&t.root, &t.phoenix, &keys(), &support())
            .unwrap()
            .selected_from(),
        SelectedFrom::Active
    );

    let second = Release::new(2, &client);
    second.install(&t.root, false);
    let mut store = ReleaseStore::open(&t.root).unwrap();
    let old_expected = store.pending_release(&keys()).unwrap();
    let (abandoned, stale_health) = store
        .offer_pending_launch(&keys(), &old_expected, [33; 32], None)
        .unwrap();
    drop(abandoned);
    store.recover(&keys()).unwrap();
    drop(store);
    let third = Release::new(3, &client);
    third.install(&t.root, false);
    let mut store = ReleaseStore::open(&t.root).unwrap();
    let fresh_expected = store.pending_release(&keys()).unwrap();
    assert!(fresh_expected.generation() > old_expected.generation());
    assert!(matches!(
        store.offer_pending_launch(&keys(), &old_expected, [34; 32], None),
        Err(StoreError::Conflict)
    ));
    // Deliberate nonce reuse: generation + full release identity must still reject the old token.
    let (fresh_permit, fresh_health) = store
        .offer_pending_launch(&keys(), &fresh_expected, [33; 32], None)
        .unwrap();
    let before_stale = (
        fs::read(t.root.join("active-release.json")).unwrap(),
        fs::read(t.root.join("update-journal.json")).unwrap(),
    );
    assert!(matches!(
        store.acknowledge_health(&keys(), stale_health),
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        (
            fs::read(t.root.join("active-release.json")).unwrap(),
            fs::read(t.root.join("update-journal.json")).unwrap()
        ),
        before_stale
    );
    drop(store);
    let selected = select_pending(&t.root, &t.phoenix, &keys(), &support(), fresh_permit).unwrap();
    drop(selected);
    let mut store = ReleaseStore::open(&t.root).unwrap();
    store.acknowledge_health(&keys(), fresh_health).unwrap();
    drop(store);
    let selected = select(&t.root, &t.phoenix, &keys(), &support()).unwrap();
    assert_eq!(selected.selected_from(), SelectedFrom::Active);
    assert_eq!(selected.release().unwrap().metadata.release_id, third.id);
}

#[test]
fn transaction_facade_stages_then_prepares_pending_selection_and_commits_health() {
    use crate::release_transaction::{self, StageOutcome};

    let client = phoenix_bytes(63);
    let t = Temp::new(&client);
    let release = Release::new(1, &client);
    let members = release
        .files
        .iter()
        .map(|(name, bytes)| LocalMember { name, bytes })
        .collect::<Vec<_>>();
    let host = HostContext {
        bootstrap: support().version,
        protocol: 1,
        channel: Channel::Stable,
        platform: "windows-x86_64",
        runtime_abi: 1,
        package_abi: 1,
        catalog_schema: 1,
        settings_schema: 1,
        phoenix_build_id: &release.client_id,
        phoenix_executable_sha256: &release.client_hash,
        now: 1500,
        development_build: false,
        installed: None,
    };

    let staged = release_transaction::stage_for_next_launch(
        &t.root,
        &keys(),
        &release.envelope,
        &members,
        &host,
    )
    .unwrap();
    let StageOutcome::PendingNextLaunch {
        release: staged_release,
        generation,
    } = staged
    else {
        panic!("new signed release should be staged");
    };
    assert_eq!(staged_release.metadata.release_id, release.id);
    assert_eq!(generation, 1);

    let (permit, health) =
        release_transaction::prepare_next_launch(&t.root, &keys(), [63; 32], None).unwrap();
    let selected = select_pending(&t.root, &t.phoenix, &keys(), &support(), permit).unwrap();
    assert_eq!(selected.selected_from(), SelectedFrom::PendingHealth);
    assert_eq!(selected.release(), Some(&staged_release));
    drop(selected);

    let mut store = ReleaseStore::open(&t.root).unwrap();
    store.acknowledge_health(&keys(), health).unwrap();
    drop(store);
    assert_eq!(
        select(&t.root, &t.phoenix, &keys(), &support())
            .unwrap()
            .selected_from(),
        SelectedFrom::Active
    );
}

#[cfg(windows)]
#[path = "../examples/support/release_producer.rs"]
mod producer;

#[cfg(windows)]
#[test]
fn offline_producer_verifies_real_source_zip_then_store_and_selector_accept_exact_outputs() {
    use std::os::windows::process::CommandExt;
    let client = phoenix_bytes(51);
    let t = Temp::new(&client);
    let source = t.base.join("frozen-source");
    fs::create_dir(&source).unwrap();
    for name in [
        "crates",
        "vendor",
        "examples",
        "scripts",
        "tools",
        "docs",
        "catalog",
        "target",
        "crates/source-fixture/src",
        "docs/third-party",
        ".github/workflows",
    ] {
        fs::create_dir_all(source.join(name)).unwrap();
    }
    let version = env!("CARGO_PKG_VERSION");
    fs::write(
        source.join("Cargo.toml"),
        format!(
            "[workspace]\nmembers = [\"crates/source-fixture\"]\nresolver = \"3\"\n\n[workspace.package]\nversion = \"{version}\"\n"
        ),
    )
    .unwrap();
    // Keep the real producer's default nested dependency-source verification. This
    // inert, local-only workspace has a genuine locked graph without requiring the
    // production registry cache, build scripts, network or any executable payload.
    fs::write(
        source.join("crates/source-fixture/Cargo.toml"),
        "[package]\nname = \"embercord-producer-source-fixture\"\nversion.workspace = true\nedition = \"2024\"\nlicense = \"MIT\"\n",
    )
    .unwrap();
    fs::write(
        source.join("crates/source-fixture/src/lib.rs"),
        b"// Public inert source archive fixture; never built or executed.\n",
    )
    .unwrap();
    fs::write(
        source.join("Cargo.lock"),
        format!("version = 4\n\n[[package]]\nname = \"embercord-producer-source-fixture\"\nversion = \"{version}\"\n"),
    )
    .unwrap();
    fs::write(
        source.join("tools/dependency-notices.json"),
        br#"{"schema_version":1,"documents":[],"packages":[]}"#,
    )
    .unwrap();
    for name in [
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "README.md",
        "AGENTS.md",
        "PROJECT_PLAN.md",
        ".github/workflows/check.yml",
        "docs/CI_CHECKS.md",
        "docs/INSTALLER_DEPENDENCY_NOTICES.md",
        "docs/third-party/eframe-0.38.0-LICENSE-MIT.txt",
        "docs/third-party/eframe-0.38.0-LICENSE-APACHE.txt",
    ] {
        fs::write(source.join(name), b"public synthetic producer fixture").unwrap();
    }
    let release = Release::new(1, &client);
    fs::create_dir_all(source.join("catalog/experimental")).unwrap();
    fs::write(source.join("catalog/plugins.json"), b"development inventory").unwrap();
    fs::write(source.join("catalog/experimental/plugins.json"), &release.files[1].1).unwrap();
    fs::write(source.join("LICENSE"), &release.files[2].1).unwrap();
    fs::write(source.join("THIRD_PARTY_NOTICES.md"), &release.files[3].1).unwrap();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    for name in [
        "package-source.ps1",
        "package-paths.ps1",
        "package-dependency-source.ps1",
    ] {
        fs::copy(
            repo.join("scripts").join(name),
            source.join("scripts").join(name),
        )
        .unwrap();
    }
    fs::copy(
        repo.join("tools/package-dependency-source.py"),
        source.join("tools/package-dependency-source.py"),
    )
    .unwrap();
    let archive = source.join("target/Embercord-source.zip");
    let output = std::process::Command::new("powershell.exe")
        .creation_flags(0x08000000)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(source.join("scripts/package-source.ps1"))
        .arg("-OutputPath")
        .arg(&archive)
        .arg("-Profile")
        .arg("dev-fast")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "source packaging failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        source
            .join("target/Embercord-source-dependencies.zip")
            .is_file()
    );
    let dist = t.base.join("built-dist");
    fs::create_dir(&dist).unwrap();
    for (name, bytes) in &release.files {
        fs::write(dist.join(name), bytes).unwrap();
    }
    fs::copy(&archive, dist.join("Embercord-source.zip")).unwrap();
    let metadata = t.base.join("producer-metadata.json");
    fs::write(&metadata, serde_json::to_vec(&json!({
        "release_id":release.id,"version":numeric_version(),"sequence":1,"channel":"stable",
        "artifact_base_url":"https://updates.example.invalid","minimum_bootstrap":{"major":0,"minor":1,"patch":0},
        "protocol":1,"runtime_abi":1,"package_abi":1,"catalog_schema":1,"settings":{"read_min":1,"read_max":1,"write":1},
        "issued_at":1000,"verification_time":1500,"source_profile":"dev-fast",
        "source_native_development_hooks":false,"source_build_version":version
    })).unwrap()).unwrap();
    let seed = t.base.join("public-synthetic.seed");
    fs::write(&seed, [71; 32]).unwrap(); // Known public fixture seed; never a publisher/trust key.
    let output = t.base.join("new-producer-output");
    let arguments = [
        ("--dist", &dist),
        ("--source-tree", &source),
        ("--source-archive", &archive),
        ("--phoenix", &t.phoenix),
        ("--metadata", &metadata),
        ("--seed", &seed),
        ("--output", &output),
    ]
    .into_iter()
    .flat_map(|(name, path)| [std::ffi::OsString::from(name), path.as_os_str().to_owned()])
    .collect::<Vec<_>>();
    let key_id = producer::run(&arguments).unwrap();
    assert_eq!(
        key_id,
        hash(SigningKey::from_bytes(&[71; 32]).verifying_key().as_bytes())
    );
    let envelope = fs::read(output.join("manifest.envelope.json")).unwrap();
    let authenticated = keys().verify(&envelope).unwrap();
    assert_eq!(
        authenticated.manifest_sha256(),
        hash(&fs::read(output.join("manifest.json")).unwrap())
    );
    // Metadata without expires_at produces a manifest that never expires.
    let produced: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
    assert!(produced.get("expires_at").is_none());
    let files = release
        .files
        .iter()
        .map(|(name, _)| (*name, fs::read(output.join(name)).unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(files[4].1, fs::read(&archive).unwrap());
    for (name, bytes) in &files {
        assert_eq!(bytes, &fs::read(dist.join(name)).unwrap());
    }
    let members = files
        .iter()
        .map(|(name, bytes)| LocalMember { name, bytes })
        .collect::<Vec<_>>();
    let host = HostContext {
        bootstrap: support().version,
        protocol: 1,
        channel: Channel::Stable,
        platform: "windows-x86_64",
        runtime_abi: 1,
        package_abi: 1,
        catalog_schema: 1,
        settings_schema: 1,
        phoenix_build_id: &release.client_id,
        phoenix_executable_sha256: &release.client_hash,
        now: 1500,
        development_build: false,
        installed: None,
    };
    let mut store = ReleaseStore::open(&t.root).unwrap();
    store
        .install_local(&keys(), &envelope, &members, &host)
        .unwrap();
    let expected = store.pending_release(&keys()).unwrap();
    let (permit, health) = store
        .offer_pending_launch(&keys(), &expected, [57; 32], None)
        .unwrap();
    drop(store);
    let selected = select_pending(&t.root, &t.phoenix, &keys(), &support(), permit).unwrap();
    assert_eq!(selected.release().unwrap().metadata.release_id, release.id);
    drop(selected);
    let mut store = ReleaseStore::open(&t.root).unwrap();
    store.acknowledge_health(&keys(), health).unwrap(); // Synthetic health only; no PE is executed.
    drop(store);
    assert_eq!(
        select(&t.root, &t.phoenix, &keys(), &support())
            .unwrap()
            .selected_from(),
        SelectedFrom::Active
    );
    assert_eq!(fs::read(&seed).unwrap(), [71; 32]);
}

/// The workspace version as {major, minor, patch}; the producer requires it to match the
/// source build declaration, so the fixture follows every version bump.
fn numeric_version() -> serde_json::Value {
    let numeric = env!("CARGO_PKG_VERSION").split('-').next().unwrap();
    let parts: Vec<u64> = numeric.split('.').map(|part| part.parse().unwrap()).collect();
    serde_json::json!({"major": parts[0], "minor": parts[1], "patch": parts[2]})
}
