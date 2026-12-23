use super::*;
use crate::{
    install::sha256,
    release_auth::KeySpec,
    release_manifest::{Channel, Version},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

const BUILD: &str = "0123456789abcdef0123456789abcdef";
const PHOENIX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
thread_local! {
    pub(super) static DIRECTORY_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    #[cfg(windows)]
    static DISK_FULL: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(windows)]
pub(super) fn short_write_if_armed(path: &Path, file: &mut File, bytes: &[u8]) -> io::Result<()> {
    if DISK_FULL.with_borrow(|target| target.as_deref() == Some(path)) {
        DISK_FULL.replace(None);
        file.write_all(&bytes[..bytes.len() / 2])?;
        return Err(io::Error::from_raw_os_error(
            windows_sys::Win32::Foundation::ERROR_DISK_FULL as i32,
        ));
    }
    Ok(())
}
fn host() -> HostContext<'static> {
    HostContext {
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
        phoenix_build_id: BUILD,
        phoenix_executable_sha256: PHOENIX,
        now: 1500,
        development_build: false,
        installed: None,
    }
}
fn keys() -> Keyring {
    Keyring::from_trusted_keys(&[KeySpec {
        public_key: SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes(),
        channel: Channel::Stable,
        sequence_min: 1,
        sequence_max: 100,
    }])
    .unwrap()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
struct Fixture {
    id: String,
    envelope: Vec<u8>,
    files: Vec<(&'static str, Vec<u8>)>,
}
impl Fixture {
    fn new(sequence: u64) -> Self {
        Self::with_runtime_marker(sequence, sequence as u8)
    }

    fn with_runtime_marker(sequence: u64, runtime_marker: u8) -> Self {
        Self::for_phoenix(sequence, runtime_marker, PHOENIX)
    }

    fn for_phoenix(sequence: u64, runtime_marker: u8, executable_hash: &str) -> Self {
        // Deliberately synthetic, never executed DLL header and deterministic test signing seed.
        let id = sha256(format!("synthetic release {sequence}").as_bytes());
        let mut dll = vec![0u8; 512];
        dll[..2].copy_from_slice(b"MZ");
        dll[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        dll[64..68].copy_from_slice(b"PE\0\0");
        for (at, v) in [
            (68, 0x8664u16),
            (70, 1),
            (84, 0xf0),
            (86, 0x2002),
            (88, 0x20b),
        ] {
            dll[at..at + 2].copy_from_slice(&v.to_le_bytes());
        }
        dll[400] = runtime_marker;
        let files = vec![
            ("embercord.dll", dll),
            ("catalog.json", b"[]".to_vec()),
            ("LICENSE", b"synthetic license".to_vec()),
            ("THIRD_PARTY_NOTICES.md", b"synthetic notices".to_vec()),
            ("Embercord-source.zip", b"synthetic archive bytes".to_vec()),
        ];
        let roles = [
            "runtime",
            "catalog",
            "license",
            "notices",
            "corresponding_source",
        ];
        let value = json!({"schema":1,"product":"Embercord","protocol":1,"release_id":id,
            "sequence":sequence,"channel":"stable","version":{"major":1,"minor":sequence,"patch":0},
            "minimum_bootstrap":{"major":1,"minor":0,"patch":0},"issued_at":1000,"expires_at":2000,
            "platform":"windows-x86_64","runtime_abi":1,"package_abi":1,"catalog_schema":1,
            "settings":{"read_min":1,"read_max":1,"write":1},
            "phoenix":[{"build_id":BUILD,"executable_sha256":executable_hash}],
            "artifacts":files.iter().zip(roles).map(|((name,bytes),role)|json!({
                "role":role,"name":name,"size":bytes.len(),"sha256":sha256(bytes),
                "url":format!("https://updates.example.invalid/releases/{id}/{name}")
            })).collect::<Vec<_>>()});
        let payload = serde_json::to_vec(&value).unwrap();
        let key = SigningKey::from_bytes(&[42; 32]);
        let key_id = sha2::Sha256::digest(key.verifying_key().as_bytes());
        let mut msg = b"Embercord signed release manifest\0Ed25519\0envelope-v1\0".to_vec();
        msg.extend_from_slice(&key_id);
        msg.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        msg.extend_from_slice(&payload);
        let envelope = serde_json::to_vec(
            &json!({"schema":1,"algorithm":"ed25519","key_id":hex(&key_id),
            "payload_hex":hex(&payload),"signature_hex":hex(&key.sign(&msg).to_bytes())}),
        )
        .unwrap();
        Self {
            id,
            envelope,
            files,
        }
    }
    fn members(&self) -> Vec<LocalMember<'_>> {
        self.files
            .iter()
            .map(|(name, bytes)| LocalMember { name, bytes })
            .collect()
    }
    fn install(&self, store: &mut ReleaseStore) -> Result<InstallOutcome, Error> {
        store.install_local(&keys(), &self.envelope, &self.members(), &host())
    }
}
use sha2::Digest;

struct Temp {
    root: PathBuf,
}
impl Temp {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "embercord-release-fixture-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&base).unwrap();
        Self {
            root: base.join("Embercord"),
        }
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        // A known freshly allocated temp fixture only; never an installation or derived user path.
        let base = self.root.parent().unwrap();
        assert!(base.starts_with(std::env::temp_dir()));
        assert!(
            base.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("embercord-release-fixture-")
        );
        let _ = fs::remove_dir_all(base);
    }
}
fn working(store: &mut ReleaseStore, f: &Fixture) {
    f.install(store).unwrap();
    store.mark_healthy(&keys()).unwrap();
}
#[cfg(windows)]
impl ReleaseStore {
    fn prune_fixture(
        &mut self,
        keys: &Keyring,
        budget: &PruneBudget,
    ) -> Result<PruneReport, Error> {
        let current = self.raw_record()?.current.ok_or(Error::InvalidState)?;
        self.prune_for_host(keys, &current, &host(), budget)
    }
}
fn current_id(store: &ReleaseStore) -> Option<String> {
    store
        .current(&keys())
        .unwrap()
        .map(|r| r.metadata.release_id)
}

#[test]
#[cfg(windows)]
fn failed_record_cleanup_leaves_foreign_and_locked_data_alone() {
    use std::os::windows::fs::OpenOptionsExt;
    let temp = Temp::new();
    let _store = ReleaseStore::open(&temp.root).unwrap();
    let next = temp.root.join(".update-journal.json.next");
    let intended = b"expected record";
    fs::write(&next, b"different").unwrap();
    discard_failed_record(&next, intended);
    assert_eq!(fs::read(&next).unwrap(), b"different");
    fs::write(&next, intended).unwrap();
    let reader = File::options()
        .read(true)
        .share_mode(1)
        .open(&next)
        .unwrap();
    discard_failed_record(&next, intended);
    assert_eq!(fs::read(&next).unwrap(), intended);
    drop(reader);
    discard_failed_record(&next, intended);
    assert!(!next.exists());
}

#[test]
#[cfg(windows)]
fn disk_full_during_release_write_keeps_the_healthy_selection_and_allows_retry() {
    for (target, outcome) in [
        (".update-journal.json.next", RecoveryOutcome::Clean),
        (
            ".update-stage/catalog.json",
            RecoveryOutcome::DiscardedPreparation,
        ),
        (
            ".active-release.json.next",
            RecoveryOutcome::DiscardedPreparation,
        ),
    ] {
        let temp = Temp::new();
        let mut store = ReleaseStore::open(&temp.root).unwrap();
        let first = Fixture::new(1);
        let second = Fixture::new(2);
        working(&mut store, &first);
        let active = temp.root.join(ACTIVE);
        let original = fs::read(&active).unwrap();
        DISK_FULL.replace(Some(temp.root.join(target)));
        let error = second.install(&mut store).unwrap_err();
        assert!(matches!(error, Error::Io(ref e)
            if e.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_DISK_FULL as i32)));
        assert!(DISK_FULL.take().is_none());
        assert_eq!(fs::read(&active).unwrap(), original);
        drop(store);

        let mut reopened = ReleaseStore::open(&temp.root).unwrap();
        assert_eq!(reopened.recover(&keys()).unwrap(), outcome);
        for marker in [
            JOURNAL,
            STAGE,
            ".update-journal.json.next",
            ".active-release.json.next",
        ] {
            assert!(!temp.root.join(marker).exists(), "{target} left {marker}");
        }
        assert_eq!(fs::read(&active).unwrap(), original);
        assert_eq!(current_id(&reopened).as_deref(), Some(first.id.as_str()));
        working(&mut reopened, &second);
        assert_eq!(current_id(&reopened).as_deref(), Some(second.id.as_str()));
    }
}

#[test]
#[cfg(windows)]
fn settled_versioned_uninstall_resumes_owned_cleanup_and_preserves_other_owners() {
    use super::uninstall::{
        SettledUninstallLimits, finalize_settled_versioned_uninstall, uninstall_checked,
        uninstall_settled_versioned,
    };
    let limits = SettledUninstallLimits {
        max_entries: 128,
        max_verified_bytes: 1024 * 1024,
    };
    let invalid = Path::new("not-an-absolute-installation");
    assert!(matches!(
        uninstall_settled_versioned(invalid, &Keyring::unconfigured(), &limits),
        Err(Error::Authentication(
            release_auth::Error::UnconfiguredTrust
        ))
    ));
    let t = Temp::new();
    assert!(uninstall_settled_versioned(&t.root, &keys(), &limits).is_err());
    assert!(!t.root.exists());
    let bootstrap = crate::bootstrap_install::BootstrapPayload {
        launcher: b"synthetic launcher",
        setup: b"synthetic Setup",
        license: b"license",
        notices: b"notices",
        gate_license: b"gate",
        corresponding_source: b"source",
    };
    crate::bootstrap_install::install_bootstrap(&t.root, &bootstrap, "fixture").unwrap();
    let releases: Vec<_> = (1..=3).map(Fixture::new).collect();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    working(&mut store, &releases[0]);
    working(&mut store, &releases[1]);
    releases[2].install(&mut store).unwrap();
    drop(store);
    assert!(matches!(
        uninstall_settled_versioned(&t.root, &keys(), &limits),
        Err(Error::RecoveryRequired)
    ));
    assert!(!t.root.join(".versioned-uninstall.json").exists());
    let mut store = ReleaseStore::open(&t.root).unwrap();
    store.mark_healthy(&keys()).unwrap();
    drop(store);
    let active = fs::read(t.root.join(ACTIVE)).unwrap();
    let receipt = fs::read(t.root.join("bootstrap-install.json")).unwrap();
    let edited_release = t.root.join("releases").join(&releases[1].id);
    fs::write(edited_release.join("embercord.dll"), b"later runtime edit").unwrap();
    fs::write(t.root.join("EmbercordSetup.exe"), b"later bootstrap edit").unwrap();
    fs::write(t.root.join("embercord.dll"), b"unowned adjacent runtime").unwrap();
    fs::create_dir(t.root.join("private-fixture")).unwrap();
    fs::write(
        t.root.join("private-fixture/settings.json"),
        b"private bytes",
    )
    .unwrap();
    fs::create_dir(t.root.join("releases/foreign")).unwrap();
    fs::write(
        t.root.join("releases/foreign/private.txt"),
        b"foreign bytes",
    )
    .unwrap();
    assert!(matches!(
        uninstall_checked(&t.root, &keys(), &limits, |n| {
            if n == 1 {
                Err(Error::Interrupted)
            } else {
                Ok(())
            }
        }),
        Err(Error::Interrupted)
    ));
    assert!(!t.root.join("releases").join(&releases[0].id).exists());
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active);
    assert_eq!(
        fs::read(t.root.join("bootstrap-install.json")).unwrap(),
        receipt
    );
    assert!(matches!(
        ReleaseStore::open(&t.root),
        Err(Error::RecoveryRequired)
    ));
    assert!(crate::install::uninstall(&t.root).is_err());
    assert!(matches!(
        crate::runtime_selection::select(
            &t.root,
            invalid,
            &keys(),
            &crate::bootstrap_support::compiled()
        ),
        Err(crate::runtime_selection::Error::RecoveryRequired)
    ));
    let report = uninstall_settled_versioned(&t.root, &keys(), &limits).unwrap();
    assert!(report.resumed);
    assert_eq!(report.removed_releases, 1);
    assert_eq!(report.retained_releases, [releases[1].id.clone()]);
    assert_eq!(report.retained_bootstrap, ["EmbercordSetup.exe"]);
    assert_eq!(report.retained_entries, 1);
    assert!(t.root.join(".versioned-uninstall.json").exists());
    assert!(matches!(
        ReleaseStore::open(&t.root),
        Err(Error::RecoveryRequired)
    ));
    // A process may lose its unused completion ticket after core removal but before native work.
    drop(report);
    let mut report = uninstall_settled_versioned(&t.root, &keys(), &limits).unwrap();
    assert!(report.resumed);
    assert_eq!(report.removed_releases, 0);
    assert_eq!(report.retained_releases, [releases[1].id.clone()]);
    assert_eq!(report.retained_bootstrap, ["EmbercordSetup.exe"]);
    let completion = report.take_completion().unwrap();
    assert!(report.take_completion().is_none());
    finalize_settled_versioned_uninstall(completion).unwrap();
    assert_eq!(
        fs::read(edited_release.join("embercord.dll")).unwrap(),
        b"later runtime edit"
    );
    assert!(edited_release.join(RECEIPT).exists());
    assert_eq!(
        fs::read(t.root.join("EmbercordSetup.exe")).unwrap(),
        b"later bootstrap edit"
    );
    assert_eq!(
        fs::read(t.root.join("embercord.dll")).unwrap(),
        b"unowned adjacent runtime"
    );
    assert_eq!(
        fs::read(t.root.join("private-fixture/settings.json")).unwrap(),
        b"private bytes"
    );
    assert_eq!(
        fs::read(t.root.join("releases/foreign/private.txt")).unwrap(),
        b"foreign bytes"
    );
    for name in [
        ACTIVE,
        "bootstrap-install.json",
        "Embercord.exe",
        ".versioned-uninstall.json",
        prune::INTENT,
    ] {
        assert!(!t.root.join(name).exists());
    }
    assert!(t.root.join(".release-writer.lock").exists());
    assert!(matches!(
        crate::runtime_selection::select(
            &t.root,
            invalid,
            &keys(),
            &crate::bootstrap_support::compiled()
        ),
        Err(crate::runtime_selection::Error::PartialVersionedStore)
    ));

    // All-owned settled store also removes the empty releases directory, retaining only the lock.
    let clean = Temp::new();
    crate::bootstrap_install::install_bootstrap(&clean.root, &bootstrap, "fixture").unwrap();
    let mut store = ReleaseStore::open(&clean.root).unwrap();
    working(&mut store, &Fixture::new(1));
    drop(store);
    assert!(matches!(
        uninstall_checked(&clean.root, &keys(), &limits, |n| {
            if n == usize::MAX {
                Err(Error::Interrupted)
            } else {
                Ok(())
            }
        }),
        Err(Error::Interrupted)
    ));
    assert!(!clean.root.join("releases").exists());
    assert!(!clean.root.join(ACTIVE).exists());
    assert!(clean.root.join(".versioned-uninstall.json").exists());
    let mut report = uninstall_settled_versioned(&clean.root, &keys(), &limits).unwrap();
    assert!(report.resumed);
    assert_eq!(report.removed_releases, 0);
    assert!(report.retained_releases.is_empty());
    assert!(!clean.root.join("releases").exists());
    assert!(clean.root.join(".versioned-uninstall.json").exists());
    finalize_settled_versioned_uninstall(report.take_completion().unwrap()).unwrap();
    assert_eq!(fs::read_dir(&clean.root).unwrap().count(), 1);
}

#[test]
fn complete_immutable_release_switch_and_receipt_leave_stable_and_private_files_untouched() {
    let t = Temp::new();
    let bootstrap = crate::bootstrap_install::BootstrapPayload {
        launcher: b"unchanged synthetic bootstrap",
        setup: b"unchanged synthetic Setup",
        license: b"bootstrap license",
        notices: b"bootstrap notices",
        gate_license: b"gate license",
        corresponding_source: b"bootstrap corresponding source",
    };
    crate::bootstrap_install::install_bootstrap(&t.root, &bootstrap, "synthetic-bootstrap-1")
        .unwrap();
    let bootstrap_receipt = fs::read(t.root.join("bootstrap-install.json")).unwrap();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    for name in ["embercord.dll", "profile.json"] {
        fs::write(t.root.join(name), b"untouched sentinel").unwrap();
    }
    fs::create_dir(t.root.join("packages")).unwrap();
    fs::write(t.root.join("packages/private.txt"), b"private sentinel").unwrap();
    working(&mut s, &one);
    #[cfg(windows)]
    let held = {
        use std::os::windows::fs::OpenOptionsExt;
        File::options()
            .read(true)
            .share_mode(1)
            .open(t.root.join("releases").join(&one.id).join("embercord.dll"))
            .unwrap()
    };
    assert!(matches!(
        two.install(&mut s),
        Ok(InstallOutcome::PendingHealth { .. })
    ));
    assert_eq!(current_id(&s), Some(two.id.clone()));
    assert!(matches!(one.install(&mut s), Err(Error::RecoveryRequired)));
    s.mark_healthy(&keys()).unwrap();
    assert_eq!(
        s.verify_release(&one.id, &keys())
            .unwrap()
            .metadata
            .sequence,
        1
    );
    assert_eq!(two.install(&mut s).unwrap(), InstallOutcome::AlreadyCurrent);
    for name in ["embercord.dll", "profile.json"] {
        assert_eq!(fs::read(t.root.join(name)).unwrap(), b"untouched sentinel");
    }
    assert_eq!(
        fs::read(t.root.join("packages/private.txt")).unwrap(),
        b"private sentinel"
    );
    #[cfg(windows)]
    drop(held);
    drop(s);
    assert!(
        crate::bootstrap_install::verify_bootstrap(&t.root)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fs::read(t.root.join("bootstrap-install.json")).unwrap(),
        bootstrap_receipt
    );
    assert_eq!(
        fs::read(t.root.join("Embercord.exe")).unwrap(),
        bootstrap.launcher
    );
    assert_eq!(
        fs::read(t.root.join("EmbercordSetup.exe")).unwrap(),
        bootstrap.setup
    );
}

#[test]
fn interruption_at_each_publication_boundary_preserves_or_restores_old_active_release() {
    let points = [
        Checkpoint::ReadyToCommit,
        Checkpoint::Prepared,
        Checkpoint::Member(0),
        Checkpoint::Member(1),
        Checkpoint::Member(2),
        Checkpoint::Member(3),
        Checkpoint::Member(4),
        Checkpoint::Staged,
        Checkpoint::Published,
        Checkpoint::Switched,
    ];
    for point in points {
        let t = Temp::new();
        let mut s = ReleaseStore::open(&t.root).unwrap();
        let one = Fixture::new(1);
        let two = Fixture::new(2);
        working(&mut s, &one);
        let old = fs::read(t.root.join(ACTIVE)).unwrap();
        assert!(matches!(
            s.install_checked(&keys(), &two.envelope, &two.members(), &host(), |p| {
                if p == point {
                    Err(Error::Interrupted)
                } else {
                    Ok(())
                }
            }),
            Err(Error::Interrupted)
        ));
        if point != Checkpoint::Switched {
            assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), old);
        }
        drop(s);
        let mut s = ReleaseStore::open(&t.root).unwrap();
        let recovered = s.recover(&keys()).unwrap();
        assert_eq!(
            recovered,
            match point {
                Checkpoint::ReadyToCommit => RecoveryOutcome::Clean,
                Checkpoint::Switched => RecoveryOutcome::RolledBack,
                _ => RecoveryOutcome::DiscardedPreparation,
            }
        );
        assert_eq!(current_id(&s), Some(one.id.clone()));
        assert_eq!(s.recover(&keys()).unwrap(), RecoveryOutcome::Clean);
        assert_eq!(
            fs::read(t.root.join("releases").join(&one.id).join("embercord.dll")).unwrap(),
            one.files[0].1
        );
        if point == Checkpoint::Switched {
            assert!(matches!(
                two.install(&mut s),
                Err(Error::FailedReleasePinned)
            ));
        } else {
            working(&mut s, &two);
        }
    }
}

#[test]
fn catalog_reconciliation_requires_the_current_acknowledged_release() {
    let t = Temp::new();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    working(&mut store, &Fixture::new(1));
    let old = store.current(&keys()).unwrap().unwrap();
    store.confirms_healthy_release(&keys(), &old).unwrap();
    for (sequence, fail) in [(2, true), (4, false)] {
        Fixture::new(sequence).install(&mut store).unwrap();
        let pending = store.pending_release(&keys()).unwrap();
        let (_, token) = store
            .offer_pending_launch(&keys(), &pending, [sequence as u8; 32], None)
            .unwrap();
        assert!(store.confirms_healthy_release(&keys(), &old).is_err());
        assert!(store.confirms_healthy_release(&keys(), pending.release()).is_err());
        if fail {
            drop(token);
            assert_eq!(store.recover(&keys()).unwrap(), RecoveryOutcome::RolledBack);
            store.confirms_healthy_release(&keys(), &old).unwrap();
            assert!(store.confirms_healthy_release(&keys(), pending.release()).is_err());
        } else {
            store.acknowledge_health(&keys(), token).unwrap();
            store.confirms_healthy_release(&keys(), pending.release()).unwrap();
            assert!(store.confirms_healthy_release(&keys(), &old).is_err());
        }
    }
}

#[test]
fn restart_is_bound_to_the_actual_predecessor_unconsumed_stage_and_preferences() {
    let t = Temp::new();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    working(&mut store, &one);
    store.install_with_intent(
        &keys(), &two.envelope, &two.members(), &host(), UpdateTrigger::Automatic, true, |_| Ok(())
    ).unwrap();
    let pending = store.pending_release(&keys()).unwrap();
    let generation = pending.generation();
    let digest = &pending.release().manifest_sha256;
    let enabled = Some(crate::platform_settings::UpdateMode::Automatic.release_preferences());
    let manual = Some(crate::platform_settings::UpdateMode::Manual.release_preferences());
    let check = |s: &ReleaseStore, g, hash: &str, old: &str, p| {
        s.check_restart(&keys(), &host(), g, hash, old, p)
    };
    assert!(check(&store, generation, digest, &one.id, None).is_err());
    assert!(check(&store, generation, digest, &one.id, manual).is_err());
    assert!(check(&store, generation + 1, digest, &one.id, enabled).is_err());
    assert!(check(&store, generation, &"a".repeat(64), &one.id, enabled).is_err());
    assert!(check(&store, generation, digest, &two.id, enabled).is_err());
    check(&store, generation, digest, &one.id, enabled).unwrap();
    let _offer = store.offer_pending_launch(&keys(), &pending, [8; 32], enabled).unwrap();
    assert!(check(&store, generation, digest, &one.id, enabled).is_err());
}

#[test]
fn relaunch_names_only_the_idle_active_release_and_is_refused_while_an_update_is_staged() {
    let t = Temp::new();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    working(&mut store, &one);
    let (generation, digest, id) = store.idle_current(&keys()).unwrap();
    assert_eq!(id, one.id);
    let check = |s: &ReleaseStore, g, hash: &str, old: &str| {
        s.check_relaunch(&keys(), &host(), g, hash, old)
    };
    check(&store, generation, &digest, &id).unwrap();
    assert!(check(&store, generation + 1, &digest, &id).is_err());
    assert!(check(&store, generation, &"a".repeat(64), &id).is_err());
    assert!(check(&store, generation, &digest, &two.id).is_err());
    store.install_with_intent(
        &keys(), &two.envelope, &two.members(), &host(), UpdateTrigger::Manual, true, |_| Ok(())
    ).unwrap();
    assert!(store.idle_current(&keys()).is_err());
    assert!(check(&store, generation, &digest, &id).is_err());
}

#[test]
fn pending_offer_checks_each_package_once_and_refuses_a_changed_member() {
    use crate::release_transaction::prepare_next_launch;
    for changed in [None, Some(1), Some(2)] {
        let t = Temp::new();
        let mut store = ReleaseStore::open(&t.root).unwrap();
        let previous = Fixture::new(1);
        let candidate = Fixture::new(2);
        working(&mut store, &previous);
        candidate.install(&mut store).unwrap();
        drop(store);

        if let Some(which) = changed {
            let id = if which == 1 {
                &previous.id
            } else {
                &candidate.id
            };
            fs::write(
                t.root.join("releases").join(id).join("catalog.json"),
                b"changed",
            )
            .unwrap();
        }
        DIRECTORY_CHECKS.set(0);
        let result = prepare_next_launch(&t.root, &keys(), [88; 32], None);
        if changed.is_some() {
            assert!(result.is_err());
            let journal: Journal = read_json(&t.root.join(JOURNAL)).unwrap();
            assert!(journal.launch_attempt.is_none());
        } else {
            result.unwrap();
            assert_eq!(DIRECTORY_CHECKS.get(), 2);
            assert!(matches!(
                prepare_next_launch(&t.root, &keys(), [89; 32], None),
                Err(Error::LaunchAlreadyOffered)
            ));
        }
    }
}

#[test]
fn failed_first_launch_has_no_active_payload_and_keeps_authenticated_replay_floor() {
    let t = Temp::new();
    let one = Fixture::new(1);
    let mut s = ReleaseStore::open(&t.root).unwrap();
    one.install(&mut s).unwrap();
    drop(s);
    let mut s = ReleaseStore::open(&t.root).unwrap();
    assert_eq!(s.recover(&keys()).unwrap(), RecoveryOutcome::RolledBack);
    assert_eq!(current_id(&s), None);
    assert!(matches!(
        one.install(&mut s),
        Err(Error::FailedReleasePinned)
    ));
    working(&mut s, &Fixture::new(2));
}

#[test]
fn health_commit_interruption_is_completed_without_rolling_back_healthy_release() {
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    working(&mut s, &Fixture::new(1));
    let two = Fixture::new(2);
    two.install(&mut s).unwrap();
    let mut r = s.raw_record().unwrap();
    r.health = Health::Healthy;
    s.atomic_json(ACTIVE, &r).unwrap();
    drop(s);
    let mut s = ReleaseStore::open(&t.root).unwrap();
    assert_eq!(
        s.recover(&keys()).unwrap(),
        RecoveryOutcome::CompletedHealthyCommit
    );
    assert_eq!(current_id(&s), Some(two.id));
}

#[test]
fn explicit_rollback_retains_high_water_and_never_moves_or_deletes_release_dlls() {
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    working(&mut s, &one);
    working(&mut s, &two);
    s.rollback_previous(&keys()).unwrap();
    assert_eq!(current_id(&s), Some(one.id));
    assert!(matches!(
        two.install(&mut s),
        Err(Error::FailedReleasePinned)
    ));
    assert!(matches!(
        Fixture::new(1).install(&mut s),
        Err(Error::Manifest(release_manifest::Error::Replay))
    ));
    assert!(s.verify_release(&two.id, &keys()).is_ok());
    working(&mut s, &Fixture::new(3));
}

#[test]
fn damaged_failed_runtime_does_not_block_rollback_to_verified_old_payload() {
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    working(&mut s, &one);
    two.install(&mut s).unwrap();
    fs::write(
        t.root.join("releases").join(&two.id).join("embercord.dll"),
        b"damaged failed payload",
    )
    .unwrap();
    assert_eq!(s.recover(&keys()).unwrap(), RecoveryOutcome::RolledBack);
    assert_eq!(current_id(&s), Some(one.id));
    assert!(s.verify_release(&two.id, &keys()).is_err());
}

#[test]
fn receipt_and_payload_corruption_and_unexpected_members_are_detected_without_record_changes() {
    for mutation in 0..4 {
        let t = Temp::new();
        let mut s = ReleaseStore::open(&t.root).unwrap();
        let one = Fixture::new(1);
        working(&mut s, &one);
        let dir = t.root.join("releases").join(&one.id);
        let old = fs::read(t.root.join(ACTIVE)).unwrap();
        match mutation {
            0 => fs::write(dir.join("embercord.dll"), b"tampered").unwrap(),
            1 => fs::write(dir.join(RECEIPT), b"{}").unwrap(),
            2 => fs::write(dir.join("profile.json"), b"unexpected").unwrap(),
            _ => fs::write(dir.join(ENVELOPE), b"{}").unwrap(),
        }
        assert!(s.verify_release(&one.id, &keys()).is_err());
        assert!(Fixture::new(2).install(&mut s).is_err());
        assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), old);
        assert!(!t.root.join(JOURNAL).exists());
    }
}

#[test]
fn future_dated_metadata_does_not_disable_an_existing_verified_payload() {
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    working(&mut s, &one);
    let two = Fixture::new(2);
    assert!(matches!(
        s.install_local(
            &keys(),
            &two.envelope,
            &two.members(),
            &HostContext { now: 0, ..host() }
        ),
        Err(Error::Manifest(release_manifest::Error::MetadataNotYetValid))
    ));
    assert_eq!(current_id(&s), Some(one.id));
    assert!(!t.root.join(JOURNAL).exists());
}

#[test]
fn signed_metadata_has_no_expiry_and_keeps_replay_protection() {
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    working(&mut s, &one);
    let two = Fixture::new(2);
    // Long past the fixture's legacy expires_at (2000): age alone never rejects a release.
    let later = HostContext {
        now: 10_000_000_000,
        ..host()
    };
    s.install_local(&keys(), &two.envelope, &two.members(), &later)
        .unwrap();
    s.mark_healthy(&keys()).unwrap();
    assert_eq!(current_id(&s), Some(two.id.clone()));
    // An older signed sequence is still a replay however the clock is set.
    assert!(matches!(
        s.install_local(&keys(), &one.envelope, &one.members(), &later),
        Err(Error::Manifest(release_manifest::Error::Replay))
    ));
    assert_eq!(current_id(&s), Some(two.id));
}

#[test]
fn local_candidate_failures_and_unconfigured_production_trust_do_not_start_a_transaction() {
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    assert!(matches!(
        s.install_local(
            &Keyring::unconfigured(),
            &one.envelope,
            &one.members(),
            &host()
        ),
        Err(Error::Authentication(
            release_auth::Error::UnconfiguredTrust
        ))
    ));
    assert!(matches!(
        s.install_local(&keys(), &one.envelope, &[], &host()),
        Err(Error::Manifest(release_manifest::Error::MemberSet))
    ));
    assert!(!t.root.join(JOURNAL).exists());
    assert!(!t.root.join(ACTIVE).exists());
    assert!(!t.root.join(STAGE).exists());
}

#[test]
fn conflicting_or_traversing_journal_fails_closed_and_unexpected_stage_content_is_preserved() {
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    working(&mut s, &one);
    let two = Fixture::new(2);
    let old = fs::read(t.root.join(ACTIVE)).unwrap();
    let _ = s.install_checked(&keys(), &two.envelope, &two.members(), &host(), |p| {
        if p == Checkpoint::Staged {
            Err(Error::Interrupted)
        } else {
            Ok(())
        }
    });
    fs::write(t.root.join(STAGE).join("unrelated.txt"), b"must preserve").unwrap();
    assert!(matches!(s.recover(&keys()), Err(Error::UnexpectedFiles)));
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), old);
    let mut j: serde_json::Value =
        serde_json::from_slice(&fs::read(t.root.join(JOURNAL)).unwrap()).unwrap();
    j["after"]["current"]["metadata"]["release_id"] = json!("../../outside");
    fs::write(t.root.join(JOURNAL), serde_json::to_vec(&j).unwrap()).unwrap();
    assert!(matches!(s.recover(&keys()), Err(Error::InvalidState)));
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), old);
}

#[cfg(windows)]
#[test]
fn locked_active_record_fails_before_replace_and_recovery_retains_old_active() {
    use std::os::windows::fs::OpenOptionsExt;
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    working(&mut s, &one);
    let old = fs::read(t.root.join(ACTIVE)).unwrap();
    let held = File::options()
        .read(true)
        .share_mode(1)
        .open(t.root.join(ACTIVE))
        .unwrap();
    assert!(matches!(Fixture::new(2).install(&mut s), Err(Error::Io(_))));
    drop(held);
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), old);
    assert_eq!(
        s.recover(&keys()).unwrap(),
        RecoveryOutcome::DiscardedPreparation
    );
    assert_eq!(current_id(&s), Some(one.id));
}

#[test]
fn writer_child() {
    let Some(root) = std::env::var_os("EMBERCORD_RELEASE_LOCK_CHILD") else {
        return;
    };
    assert!(matches!(
        ReleaseStore::open(Path::new(&root)),
        Err(Error::Busy)
    ));
}

#[test]
fn single_writer_lock_is_enforced_across_processes_and_released_by_drop() {
    let t = Temp::new();
    let s = ReleaseStore::open(&t.root).unwrap();
    assert!(matches!(ReleaseStore::open(&t.root), Err(Error::Busy)));
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "release_store::tests::writer_child"])
        .env("EMBERCORD_RELEASE_LOCK_CHILD", &t.root)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "isolated child lock assertion failed"
    );
    drop(s);
    assert!(ReleaseStore::open(&t.root).is_ok());
}

#[test]
fn damaged_current_can_be_explicitly_rolled_back_using_verified_history_metadata() {
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    working(&mut s, &one);
    working(&mut s, &two);
    fs::write(
        t.root.join("releases").join(&two.id).join("embercord.dll"),
        b"damaged current",
    )
    .unwrap();
    assert!(s.current(&keys()).is_err());
    s.rollback_previous(&keys()).unwrap();
    assert_eq!(current_id(&s), Some(one.id));
    assert!(matches!(
        two.install(&mut s),
        Err(Error::FailedReleasePinned)
    ));
}

#[test]
fn aliased_history_identity_or_external_record_change_cannot_bypass_checks_or_recovery() {
    let t = Temp::new();
    let mut s = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    working(&mut s, &one);
    let original = s.raw_record().unwrap();
    let mut forged = original.clone();
    forged.high_water.as_mut().unwrap().metadata.sequence += 1;
    s.atomic_json(ACTIVE, &forged).unwrap();
    assert!(matches!(s.current(&keys()), Err(Error::InvalidState)));
    s.atomic_json(ACTIVE, &original).unwrap();
    let two = Fixture::new(2);
    let _ = s.install_checked(&keys(), &two.envelope, &two.members(), &host(), |p| {
        if p == Checkpoint::Published {
            Err(Error::Interrupted)
        } else {
            Ok(())
        }
    });
    let mut external = original;
    external.generation += 100;
    s.atomic_json(ACTIVE, &external).unwrap();
    let raw = fs::read(t.root.join(ACTIVE)).unwrap();
    assert!(matches!(s.recover(&keys()), Err(Error::Conflict)));
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), raw);
}

#[test]
fn interrupted_explicit_rollback_is_recoverable_even_when_current_payload_is_damaged() {
    for switched in [false, true] {
        let t = Temp::new();
        let mut s = ReleaseStore::open(&t.root).unwrap();
        let one = Fixture::new(1);
        let two = Fixture::new(2);
        working(&mut s, &one);
        working(&mut s, &two);
        let before = s.raw_record().unwrap();
        let after = Record {
            generation: before.generation + 1,
            current: before.previous.clone(),
            previous: None,
            intent: None,
            withheld: None,
            completion_attempt: None,
            completion_claimed: false,
            ..before.clone()
        };
        let j = Journal {
            schema: before.schema,
            operation: Operation::Rollback,
            before,
            after,
            launch_attempt: None,
        };
        s.atomic_json(JOURNAL, &j).unwrap();
        fs::write(
            t.root.join("releases").join(&two.id).join("embercord.dll"),
            b"damaged current",
        )
        .unwrap();
        if switched {
            s.atomic_json(ACTIVE, &j.after).unwrap();
        }
        drop(s);
        let mut s = ReleaseStore::open(&t.root).unwrap();
        assert_eq!(
            s.recover(&keys()).unwrap(),
            if switched {
                RecoveryOutcome::CompletedHealthyCommit
            } else {
                RecoveryOutcome::DiscardedPreparation
            }
        );
        if !switched {
            s.rollback_previous(&keys()).unwrap();
        }
        assert_eq!(current_id(&s), Some(one.id));
    }
}

#[test]
fn download_coordinator_honors_opt_out_and_stages_only_verified_bytes_under_shared_lock() {
    use crate::{
        platform_settings::UpdatePreferences,
        release_transaction::{
            self, DownloadError, DownloadOptions, DownloadOutcome, StageOutcome, UpdateTrigger,
        },
        release_transport::{self, DownloadInfo, Transport},
    };
    use std::{sync::atomic::AtomicBool, time::Duration};

    struct FixtureTransport<'a> {
        root: &'a Path,
        fixture: &'a Fixture,
        corrupt: bool,
        calls: usize,
    }
    impl Transport for FixtureTransport<'_> {
        fn download(
            &mut self,
            url: &str,
            sink: &mut dyn Write,
            max_bytes: u64,
            timeout: Duration,
            _cancelled: &AtomicBool,
        ) -> Result<DownloadInfo, release_transport::Error> {
            assert!(matches!(
                ReleaseStore::open_existing_for_repair(self.root),
                Err(Error::Busy)
            ));
            assert!(!timeout.is_zero());
            let (name, bytes) = &self.fixture.files[self.calls];
            assert_eq!(
                url,
                format!(
                    "https://updates.example.invalid/releases/{}/{name}",
                    self.fixture.id
                )
            );
            assert_eq!(max_bytes, bytes.len() as u64);
            self.calls += 1;
            let mut bytes = bytes.clone();
            if self.corrupt && self.calls == self.fixture.files.len() {
                bytes[0] ^= 1;
            }
            sink.write_all(&bytes)
                .map_err(release_transport::Error::Sink)?;
            Ok(DownloadInfo {
                bytes_written: bytes.len() as u64,
                declared_length: None,
            })
        }
    }
    let t = Temp::new();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    let cancelled = AtomicBool::new(false);
    let mut options = DownloadOptions {
        trigger: UpdateTrigger::Automatic,
        preferences: UpdatePreferences {
            auto_update: false,
            auto_update_notification: true,
        },
        max_total_bytes: 4096,
        total_timeout: Duration::from_secs(5),
        cancelled: &cancelled,
    };
    let mut transport = FixtureTransport {
        root: &t.root,
        fixture: &two,
        corrupt: false,
        calls: 0,
    };
    let run = |keys: &Keyring,
               envelope: &[u8],
               options: &DownloadOptions<'_>,
               transport: &mut FixtureTransport<'_>| {
        release_transaction::download_for_next_launch_with_transport(
            &t.root,
            keys,
            envelope,
            &host(),
            options,
            transport,
        )
    };
    assert_eq!(
        run(&keys(), &two.envelope, &options, &mut transport).unwrap(),
        DownloadOutcome::AutomaticUpdatesDisabled
    );
    assert!(!t.root.exists());
    options.trigger = UpdateTrigger::Manual;
    assert!(matches!(
        run(
            &Keyring::unconfigured(),
            &two.envelope,
            &options,
            &mut transport
        ),
        Err(DownloadError::Store(Error::Authentication(_)))
    ));
    assert_eq!(transport.calls, 0);

    // One existing local transaction consumer remains accepted by the factored preflight.
    let mut store = ReleaseStore::open(&t.root).unwrap();
    working(&mut store, &one);
    let old_active = fs::read(t.root.join(ACTIVE)).unwrap();
    drop(store);
    transport.corrupt = true;
    assert!(matches!(
        run(&keys(), &two.envelope, &options, &mut transport),
        Err(DownloadError::Store(Error::Manifest(
            release_manifest::Error::MemberHash
        )))
    ));
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), old_active);
    assert!(!t.root.join(JOURNAL).exists());
    assert!(!t.root.join(STAGE).exists());
    transport.corrupt = false;
    transport.calls = 0;
    let outcome = run(&keys(), &two.envelope, &options, &mut transport).unwrap();
    assert!(
        matches!(outcome, DownloadOutcome::Staged(StageOutcome::PendingNextLaunch { ref release, generation: 2 }) if release.metadata.release_id == two.id)
    );
    assert_eq!(transport.calls, two.files.len());
    // Pending activation cannot initiate another download, and no health was inferred by staging.
    assert!(matches!(
        run(&keys(), &two.envelope, &options, &mut transport),
        Err(DownloadError::Store(Error::RecoveryRequired))
    ));
    let mut store = ReleaseStore::open(&t.root).unwrap();
    store.mark_healthy(&keys()).unwrap();
    drop(store);
    assert_eq!(
        run(&keys(), &two.envelope, &options, &mut transport).unwrap(),
        DownloadOutcome::Staged(StageOutcome::AlreadyCurrent)
    );
    assert!(matches!(
        run(&keys(), &one.envelope, &options, &mut transport),
        Err(DownloadError::Store(Error::Manifest(
            release_manifest::Error::Replay
        )))
    ));
    assert_eq!(transport.calls, two.files.len());

    // Same-release repair authenticates retained metadata even when runtime artifacts are gone.
    // Reuse this signed transport builder; no latest feed or new release offer participates.
    let active_before = fs::read(t.root.join(ACTIVE)).unwrap();
    let release_dir = t.root.join("releases").join(&two.id);
    let envelope_before = fs::read(release_dir.join(ENVELOPE)).unwrap();
    let receipt_before = fs::read(release_dir.join(RECEIPT)).unwrap();
    let unrelated = t.root.join("runtime-repair-private-fixture.json");
    fs::write(&unrelated, b"unrelated private fixture").unwrap();
    fs::remove_file(release_dir.join("embercord.dll")).unwrap();
    fs::write(release_dir.join("catalog.json"), b"corrupt catalog").unwrap();
    let repair_options = repair::RepairOptions {
        max_total_bytes: 4096,
        total_timeout: Duration::from_secs(5),
        cancelled: &cancelled,
    };
    transport.calls = 0;
    transport.corrupt = true; // Last artifact fails: no earlier verified member may be published.
    assert!(matches!(
        repair::repair_for_host(
            &t.root,
            &keys(),
            &host(),
            &repair_options,
            &mut transport,
            |_| Ok(())
        ),
        Err(repair::RepairError::Store(Error::Manifest(
            release_manifest::Error::MemberHash
        )))
    ));
    assert!(!release_dir.join("embercord.dll").exists());
    assert_eq!(
        fs::read(release_dir.join("catalog.json")).unwrap(),
        b"corrupt catalog"
    );
    assert!(!t.root.join(repair::MARKER).exists());
    transport.calls = 0;
    transport.corrupt = false;
    assert!(matches!(
        repair::repair_for_host(
            &t.root,
            &keys(),
            &host(),
            &repair_options,
            &mut transport,
            |count| {
                if count == 1 {
                    Err(Error::Interrupted)
                } else {
                    Ok(())
                }
            }
        ),
        Err(repair::RepairError::Store(Error::Interrupted))
    ));
    assert_eq!(
        fs::read(release_dir.join("embercord.dll")).unwrap(),
        two.files[0].1
    );
    assert_eq!(
        fs::read(release_dir.join("catalog.json")).unwrap(),
        b"corrupt catalog"
    );
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active_before);
    assert!(t.root.join(repair::MARKER).exists());
    assert!(matches!(
        ReleaseStore::open(&t.root),
        Err(Error::RecoveryRequired)
    ));
    assert!(matches!(
        crate::runtime_selection::select(
            &t.root,
            Path::new("invalid-phoenix"),
            &keys(),
            &crate::bootstrap_support::compiled()
        ),
        Err(crate::runtime_selection::Error::RecoveryRequired)
    ));
    transport.calls = 0;
    // A cancellation arriving during replacement keeps the exact journal retryable.
    let cancel_result = repair::repair_for_host(
        &t.root,
        &keys(),
        &host(),
        &repair_options,
        &mut transport,
        |count| {
            if count == 1 {
                cancelled.store(true, Ordering::Relaxed);
            }
            Ok(())
        },
    );
    assert!(
        matches!(
            &cancel_result,
            Err(repair::RepairError::Transport(
                crate::release_transport::Error::Cancelled
            ))
        ),
        "{cancel_result:?}"
    );
    assert!(t.root.join(repair::MARKER).exists());
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active_before);
    cancelled.store(false, Ordering::Relaxed);
    transport.calls = 0;
    let repaired = repair::repair_for_host(
        &t.root,
        &keys(),
        &host(),
        &repair_options,
        &mut transport,
        |_| Ok(()),
    )
    .unwrap();
    assert!(repaired.resumed);
    assert_eq!(repaired.release.metadata.release_id, two.id);
    assert_eq!(repaired.generation, 2);
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active_before);
    assert_eq!(
        fs::read(release_dir.join(ENVELOPE)).unwrap(),
        envelope_before
    );
    assert_eq!(fs::read(release_dir.join(RECEIPT)).unwrap(), receipt_before);
    assert_eq!(fs::read(&unrelated).unwrap(), b"unrelated private fixture");
    for (name, bytes) in &two.files {
        assert_eq!(fs::read(release_dir.join(name)).unwrap(), *bytes);
    }
    assert!(!t.root.join(repair::MARKER).exists());
    let mut store = ReleaseStore::open(&t.root).unwrap();
    assert_eq!(current_id(&store).as_deref(), Some(two.id.as_str()));
    Fixture::new(3).install(&mut store).unwrap();
    drop(store);
    transport.calls = 0;
    assert!(matches!(
        repair::repair_for_host(
            &t.root,
            &keys(),
            &host(),
            &repair_options,
            &mut transport,
            |_| Ok(())
        ),
        Err(repair::RepairError::Store(Error::RecoveryRequired))
    ));
    assert_eq!(transport.calls, 0);
}

#[test]
fn signed_feed_fetch_is_opt_out_aware_bounded_and_authenticates_before_exposing_a_candidate() {
    use crate::{
        platform_settings::{UpdateMode, UpdatePreferences},
        release_auth::{self, MAX_ENVELOPE_BYTES},
        release_feed::{self, FetchOptions, FetchOutcome},
        release_transaction::{DownloadError, UpdateTrigger},
        release_transport::{self, DownloadInfo, Transport},
        release_update::{self, CheckOutcome, UpdateSource},
    };
    use std::{sync::atomic::AtomicBool, time::Duration};

    const FEED: &str = "https://updates.example.invalid/stable/envelope.json";
    struct FeedTransport<'a> {
        bytes: &'a [u8],
        calls: usize,
    }
    impl Transport for FeedTransport<'_> {
        fn download(
            &mut self,
            url: &str,
            sink: &mut dyn Write,
            max_bytes: u64,
            timeout: Duration,
            _cancelled: &AtomicBool,
        ) -> Result<DownloadInfo, release_transport::Error> {
            assert_eq!(url, FEED); // This boundary must never request an artifact URL.
            assert_eq!(max_bytes, MAX_ENVELOPE_BYTES as u64);
            assert!(!timeout.is_zero() && timeout <= Duration::from_secs(5));
            self.calls += 1;
            // Deliberately ignore max_bytes: the consumer also bounds its own sink.
            sink.write_all(self.bytes)
                .map_err(release_transport::Error::Sink)?;
            Ok(DownloadInfo {
                bytes_written: self.bytes.len() as u64,
                declared_length: Some(self.bytes.len() as u64),
            })
        }
    }
    let t = Temp::new();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    let cancelled = AtomicBool::new(false);
    let mut options = FetchOptions {
        trigger: UpdateTrigger::Automatic,
        preferences: UpdatePreferences {
            auto_update: false,
            auto_update_notification: true,
        },
        total_timeout: Duration::from_secs(5),
        cancelled: &cancelled,
    };
    let mut transport = FeedTransport {
        bytes: &two.envelope,
        calls: 0,
    };
    let run = |options: &FetchOptions<'_>, transport: &mut FeedTransport<'_>| {
        release_feed::fetch_candidate_with_transport(
            &t.root,
            &keys(),
            FEED,
            &host(),
            options,
            transport,
        )
    };
    assert!(matches!(
        run(&options, &mut transport).unwrap(),
        FetchOutcome::AutomaticUpdatesDisabled
    ));
    assert_eq!(transport.calls, 0);
    assert!(!t.root.exists());

    let mut store = ReleaseStore::open(&t.root).unwrap();
    working(&mut store, &one);
    let active = fs::read(t.root.join(ACTIVE)).unwrap();
    drop(store);
    options.trigger = UpdateTrigger::Manual;
    let FetchOutcome::Available(checked) = run(&options, &mut transport).unwrap() else {
        panic!("expected authenticated candidate");
    };
    assert_eq!(checked.envelope(), two.envelope);
    assert_eq!(checked.manifest().metadata().release_id, two.id);
    // Checking releases must release the store lock and leave the active transaction untouched.
    assert_eq!(
        current_id(&ReleaseStore::open(&t.root).unwrap()),
        Some(one.id)
    );

    let mut bad: serde_json::Value = serde_json::from_slice(&two.envelope).unwrap();
    bad["signature_hex"] = "00".repeat(64).into();
    let bad = serde_json::to_vec(&bad).unwrap();
    transport.bytes = &bad;
    assert!(matches!(
        run(&options, &mut transport),
        Err(DownloadError::Store(Error::Authentication(
            release_auth::Error::InvalidSignature
        )))
    ));
    let oversized = vec![b'x'; MAX_ENVELOPE_BYTES + 1];
    transport.bytes = &oversized;
    assert!(matches!(
        run(&options, &mut transport),
        Err(DownloadError::Transport(release_transport::Error::TooLarge))
    ));
    assert_eq!(transport.calls, 3);
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active);
    assert!(!t.root.join(STAGE).exists());
    assert!(!t.root.join(JOURNAL).exists());

    let trusted = keys();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    store
        .install_with_intent(
            &trusted,
            &two.envelope,
            &two.members(),
            &host(),
            UpdateTrigger::Automatic,
            true,
            |_| Ok(()),
        )
        .unwrap();
    let pending = store.pending_release(&trusted).unwrap();
    assert!(matches!(
        store.offer_pending_launch(
            &trusted,
            &pending,
            [75; 32],
            Some(UpdateMode::NotifyOnly.release_preferences()),
        ),
        Err(Error::PolicyWithheld)
    ));
    let withheld = fs::read(t.root.join(ACTIVE)).unwrap();
    drop(store);

    transport.bytes = &two.envelope;
    options.trigger = UpdateTrigger::Automatic;
    options.preferences = UpdateMode::Automatic.release_preferences();
    assert!(matches!(
        run(&options, &mut transport),
        Err(DownloadError::Store(Error::FailedReleasePinned))
    ));
    let mut check = |trigger| {
        release_update::check_for_available_update_with_transport(
            &t.root,
            Some(UpdateSource {
                feed_url: FEED,
                keys: &trusted,
            }),
            &host(),
            trigger,
            options.total_timeout,
            options.cancelled,
            &mut transport,
        )
    };
    assert!(matches!(
        check(UpdateTrigger::Automatic),
        Err(DownloadError::Store(Error::FailedReleasePinned))
    ));
    assert_eq!(
        check(UpdateTrigger::Manual).unwrap(),
        CheckOutcome::Available(reference(&trusted.verify(&two.envelope).unwrap()))
    );
    assert_eq!(transport.calls, 6);
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), withheld);
}

#[test]
fn installed_check_and_stage_is_inert_until_configured_and_preserves_running_payload() {
    use crate::{
        platform_settings::UpdatePreferences,
        release_auth::MAX_ENVELOPE_BYTES,
        release_transaction::{DownloadError, DownloadOptions, StageOutcome, UpdateTrigger},
        release_transport::{self, DownloadInfo, Transport},
        release_update::{self, CheckOutcome, UpdateOutcome, UpdateSource},
    };
    use std::{sync::atomic::AtomicBool, time::Duration};

    const FEED: &str = "https://updates.example.invalid/stable/envelope.json";
    struct TransportFixture<'a> {
        root: &'a Path,
        fixture: &'a Fixture,
        calls: usize,
        feed_timeout: Duration,
        cancel_after_feed: bool,
    }
    impl Transport for TransportFixture<'_> {
        fn download(
            &mut self,
            url: &str,
            sink: &mut dyn Write,
            max_bytes: u64,
            timeout: Duration,
            cancelled: &AtomicBool,
        ) -> Result<DownloadInfo, release_transport::Error> {
            let bytes = if self.calls == 0 {
                assert_eq!(url, FEED);
                assert_eq!(max_bytes, MAX_ENVELOPE_BYTES as u64);
                self.feed_timeout = timeout;
                // A concrete phase-budget check: artifact retrieval must not reset this time.
                std::thread::sleep(Duration::from_millis(10));
                cancelled.store(self.cancel_after_feed, Ordering::Relaxed);
                &self.fixture.envelope
            } else {
                assert!(matches!(ReleaseStore::open(self.root), Err(Error::Busy)));
                assert!(timeout <= self.feed_timeout - Duration::from_millis(10));
                let (name, bytes) = &self.fixture.files[self.calls - 1];
                assert_eq!(
                    url,
                    format!(
                        "https://updates.example.invalid/releases/{}/{name}",
                        self.fixture.id
                    )
                );
                assert_eq!(max_bytes, bytes.len() as u64);
                bytes
            };
            self.calls += 1;
            sink.write_all(bytes)
                .map_err(release_transport::Error::Sink)?;
            Ok(DownloadInfo {
                bytes_written: bytes.len() as u64,
                declared_length: Some(bytes.len() as u64),
            })
        }
    }
    let t = Temp::new();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    let three = Fixture::new(3);
    let substituted_two = Fixture::with_runtime_marker(2, 42);
    let trusted = keys();
    let production = Keyring::unconfigured();
    let cancelled = AtomicBool::new(false);
    let mut options = DownloadOptions {
        trigger: UpdateTrigger::Automatic,
        preferences: UpdatePreferences {
            auto_update: false,
            auto_update_notification: true,
        },
        max_total_bytes: 4096,
        total_timeout: Duration::from_secs(5),
        cancelled: &cancelled,
    };
    let mut transport = TransportFixture {
        root: &t.root,
        fixture: &two,
        calls: 0,
        feed_timeout: Duration::ZERO,
        cancel_after_feed: false,
    };
    let run = |source, options: &DownloadOptions<'_>, transport: &mut TransportFixture<'_>| {
        release_update::check_and_stage_for_next_launch_with_transport(
            &t.root,
            source,
            &host(),
            options,
            transport,
        )
    };
    let source = || {
        Some(UpdateSource {
            feed_url: FEED,
            keys: &trusted,
        })
    };
    let check = |source, trigger, transport: &mut TransportFixture<'_>| {
        release_update::check_for_available_update_with_transport(
            &t.root,
            source,
            &host(),
            trigger,
            Duration::from_secs(5),
            &cancelled,
            transport,
        )
    };
    assert_eq!(
        run(source(), &options, &mut transport).unwrap(),
        UpdateOutcome::AutomaticUpdatesDisabled
    );
    options.trigger = UpdateTrigger::Manual;
    assert_eq!(
        run(None, &options, &mut transport).unwrap(),
        UpdateOutcome::Unconfigured
    );
    assert_eq!(
        run(
            Some(UpdateSource {
                feed_url: FEED,
                keys: &production
            }),
            &options,
            &mut transport
        )
        .unwrap(),
        UpdateOutcome::Unconfigured
    );
    cancelled.store(true, Ordering::Relaxed);
    assert!(matches!(
        run(source(), &options, &mut transport),
        Err(DownloadError::Transport(
            release_transport::Error::Cancelled
        ))
    ));
    assert_eq!(transport.calls, 0);
    assert!(!t.root.exists());
    cancelled.store(false, Ordering::Relaxed);

    assert_eq!(
        check(None, UpdateTrigger::Automatic, &mut transport).unwrap(),
        CheckOutcome::Unconfigured
    );
    assert_eq!(transport.calls, 0);
    assert!(matches!(
        check(source(), UpdateTrigger::Automatic, &mut transport),
        Err(DownloadError::Store(Error::Io(error))) if error.kind() == io::ErrorKind::NotFound
    ));
    assert_eq!(transport.calls, 1);
    assert!(!t.root.exists());

    let mut store = ReleaseStore::open(&t.root).unwrap();
    working(&mut store, &one);
    let active = fs::read(t.root.join(ACTIVE)).unwrap();
    drop(store);
    transport.calls = 0;
    let CheckOutcome::Available(expected) =
        check(source(), UpdateTrigger::Manual, &mut transport).unwrap()
    else {
        panic!("expected authenticated release after manual check");
    };
    assert_eq!(expected, reference(&trusted.verify(&two.envelope).unwrap()));
    assert_eq!(transport.calls, 1);
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active);
    assert!(!t.root.join("releases").join(&two.id).exists());
    assert!(!t.root.join(STAGE).exists());
    assert!(!t.root.join(JOURNAL).exists());

    let exact = |transport: &mut TransportFixture<'_>| {
        release_update::stage_available_update_for_next_launch_with_transport(
            &t.root,
            source(),
            &host(),
            &options,
            &expected,
            transport,
        )
    };
    let substituted = reference(&trusted.verify(&substituted_two.envelope).unwrap());
    assert_eq!(substituted.metadata, expected.metadata);
    assert_ne!(substituted.manifest_sha256, expected.manifest_sha256);
    for candidate in [&three, &one, &substituted_two] {
        transport.calls = 0;
        transport.fixture = candidate;
        assert_eq!(
            exact(&mut transport).unwrap(),
            UpdateOutcome::CandidateChanged
        );
        assert_eq!(transport.calls, 1, "only the feed may be requested");
        assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active);
        assert!(!t.root.join("releases").join(&two.id).exists());
        assert!(!t.root.join("releases").join(&three.id).exists());
        assert!(!t.root.join(STAGE).exists());
        assert!(!t.root.join(JOURNAL).exists());
    }

    transport.calls = 0;
    transport.fixture = &two;
    transport.cancel_after_feed = true;
    assert!(matches!(
        run(source(), &options, &mut transport),
        Err(DownloadError::Transport(
            release_transport::Error::Cancelled
        ))
    ));
    assert_eq!(transport.calls, 1);
    assert!(!t.root.join(JOURNAL).exists());
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active);
    cancelled.store(false, Ordering::Relaxed);
    transport.cancel_after_feed = false;
    transport.calls = 0;
    let outcome = exact(&mut transport).unwrap();
    assert!(
        matches!(outcome, UpdateOutcome::Staged(StageOutcome::PendingNextLaunch { ref release, generation: 2 }) if release.metadata.release_id == two.id)
    );
    assert_eq!(transport.calls, 1 + two.files.len());
    let store = ReleaseStore::open(&t.root).unwrap();
    let record = store.raw_record().unwrap();
    assert_eq!(record.health, Health::Pending);
    assert_eq!(record.previous.unwrap().metadata.release_id, one.id);
    assert_eq!(current_id(&store), Some(two.id.clone()));
    for (name, bytes) in &one.files {
        assert_eq!(
            fs::read(t.root.join("releases").join(&one.id).join(name)).unwrap(),
            *bytes
        );
    }
}

#[test]
fn persisted_intent_withholds_automatic_resumes_only_manual_and_preserves_legacy_rollback() {
    use crate::release_transaction;
    let off = Some(UpdatePreferences {
        auto_update: false,
        auto_update_notification: true,
    });
    for (fresh, interruption) in [
        (off, None),
        (None, None),
        (None, Some(Checkpoint::Prepared)),
        (off, Some(Checkpoint::Switched)),
    ] {
        let t = Temp::new();
        let mut store = ReleaseStore::open(&t.root).unwrap();
        let one = Fixture::new(1);
        let two = Fixture::new(2);
        let mut old_bootstrap = host();
        old_bootstrap.bootstrap = Version {
            major: 0,
            minor: 1,
            patch: 0,
        };
        assert!(matches!(
            store.install_local(&keys(), &one.envelope, &one.members(), &old_bootstrap),
            Err(Error::BootstrapUpgradeRequired)
        ));
        assert!(!t.root.join(ACTIVE).exists());
        working(&mut store, &one);
        // Legacy healthy state and protocol1 authenticated predecessor remain usable.
        let mut legacy = store.raw_record().unwrap();
        legacy.schema = 1;
        legacy.intent = None;
        legacy.completion_attempt = None;
        store.atomic_json(ACTIVE, &legacy).unwrap();
        assert_eq!(current_id(&store), Some(one.id.clone()));
        store
            .install_with_intent(
                &keys(),
                &two.envelope,
                &two.members(),
                &host(),
                UpdateTrigger::Automatic,
                true,
                |_| Ok(()),
            )
            .unwrap();
        let staged = store.raw_record().unwrap();
        let intent = staged.intent.as_ref().unwrap();
        assert_eq!(intent.release, staged.current.clone().unwrap());
        assert_eq!(intent.generation, staged.generation);
        assert!(intent.notify_on_completion);
        let expected = store.pending_release(&keys()).unwrap();
        let mut stale = store.pending_release(&keys()).unwrap();
        stale.generation += 1;
        assert!(matches!(
            store.offer_pending_launch(&keys(), &stale, [71; 32], fresh),
            Err(Error::Conflict)
        ));
        if let Some(point) = interruption {
            let journal = store.pending_journal(&keys()).unwrap();
            assert!(matches!(
                store.withhold_pending_checked(journal, |at| {
                    if at == point {
                        Err(Error::Interrupted)
                    } else {
                        Ok(())
                    }
                }),
                Err(Error::Interrupted)
            ));
            drop(store);
            store = ReleaseStore::open(&t.root).unwrap();
            assert_eq!(store.recover(&keys()).unwrap(), RecoveryOutcome::RolledBack);
        } else {
            assert!(matches!(
                store.offer_pending_launch(&keys(), &expected, [71; 32], fresh),
                Err(Error::PolicyWithheld)
            ));
        }
        let held = store.raw_record().unwrap();
        assert_eq!(held.current, legacy.current);
        assert_eq!(held.high_water, staged.high_water);
        assert_eq!(held.generation, staged.generation + 1);
        assert_eq!(held.withheld.as_ref().unwrap().release, intent.release);
        assert!(matches!(
            store.check_download_candidate_with_trigger(
                &keys(),
                &two.envelope,
                &host(),
                UpdateTrigger::Automatic
            ),
            Err(Error::FailedReleasePinned)
        ));
        assert_eq!(store.recover(&keys()).unwrap(), RecoveryOutcome::Clean);
        // A new explicit local/manual transaction reuses only this exact authenticated release.
        drop(store);
        let outcome = release_transaction::stage_for_next_launch(
            &t.root,
            &keys(),
            &two.envelope,
            &two.members(),
            &host(),
        )
        .unwrap();
        assert!(
            matches!(outcome, release_transaction::StageOutcome::PendingNextLaunch { generation, .. }
            if generation == held.generation + 1)
        );
        store = ReleaseStore::open(&t.root).unwrap();
        let pending = store.pending_release(&keys()).unwrap();
        let (permit, health) = store
            .offer_pending_launch(&keys(), &pending, [72; 32], fresh)
            .unwrap();
        drop(permit);
        assert!(store.raw_record().unwrap().withheld.is_none());
        let journal = store.pending_journal(&keys()).unwrap();
        let completed = ReleaseStore::completed(&journal);
        store.acknowledge_health(&keys(), health).unwrap();
        let active = store.raw_record().unwrap();
        assert_eq!(active, completed);
        assert_eq!(
            active.completion_attempt.as_deref(),
            Some(hex(&[72; 32]).as_str())
        );
        assert_eq!(
            active.intent.as_ref().unwrap().trigger,
            UpdateTrigger::Manual
        );
        assert!(!active.intent.as_ref().unwrap().notify_on_completion);
        // Crash after exact healthy replacement but before journal removal preserves completion.
        store.atomic_json(JOURNAL, &journal).unwrap();
        assert_eq!(
            store.recover(&keys()).unwrap(),
            RecoveryOutcome::CompletedHealthyCommit
        );
        assert_eq!(store.raw_record().unwrap(), completed);
        let loaded = completed.current.as_ref().unwrap();
        let attempt = completed.completion_attempt.as_deref().unwrap();
        assert!(matches!(
            store.claim_completion(&keys(), loaded, completed.generation + 1, attempt, off),
            Err(Error::Conflict)
        ));
        assert_eq!(store.raw_record().unwrap(), completed);
        // Manual completion is consumed silently even with notifications enabled.
        assert!(
            store
                .claim_completion(&keys(), loaded, completed.generation, attempt, off)
                .unwrap()
                .is_none()
        );
        assert!(store.raw_record().unwrap().completion_claimed);
        assert!(
            store
                .claim_completion(&keys(), loaded, completed.generation, attempt, off)
                .unwrap()
                .is_none()
        );
        store.rollback_previous(&keys()).unwrap();
        assert!(!store.raw_record().unwrap().completion_claimed);
        assert_eq!(current_id(&store), Some(one.id.clone()));
        assert!(matches!(
            two.install(&mut store),
            Err(Error::FailedReleasePinned)
        ));
    }

    // Legacy pending has Unknown intent, even when fresh preferences enable automatic updating.
    let t = Temp::new();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    let one = Fixture::new(1);
    let two = Fixture::new(2);
    working(&mut store, &one);
    two.install(&mut store).unwrap();
    let mut journal = store.pending_journal(&keys()).unwrap();
    journal.schema = 1;
    for r in [&mut journal.before, &mut journal.after] {
        r.schema = 1;
        r.intent = None;
        r.completion_attempt = None;
    }
    store.atomic_json(JOURNAL, &journal).unwrap();
    store.atomic_json(ACTIVE, &journal.after).unwrap();
    let pending = store.pending_release(&keys()).unwrap();
    assert!(matches!(
        store.offer_pending_launch(
            &keys(),
            &pending,
            [73; 32],
            Some(UpdatePreferences {
                auto_update: true,
                auto_update_notification: true
            })
        ),
        Err(Error::PolicyWithheld)
    ));
    assert_eq!(current_id(&store), Some(one.id));
    two.install(&mut store).unwrap();
    let pending = store.pending_release(&keys()).unwrap();
    let (permit, health) = store
        .offer_pending_launch(&keys(), &pending, [74; 32], None)
        .unwrap();
    drop((permit, health));
    assert!(matches!(
        store.offer_pending_launch(&keys(), &pending, [75; 32], off),
        Err(Error::LaunchAlreadyOffered)
    ));
    assert_eq!(store.recover(&keys()).unwrap(), RecoveryOutcome::RolledBack);
    assert!(store.raw_record().unwrap().withheld.is_none());
    assert!(matches!(
        two.install(&mut store),
        Err(Error::FailedReleasePinned)
    ));

    // Automatic completion has an independent fresh notification preference. Activation opt-out
    // after health does not suppress an enabled completion notice, but missing/disabled prefs do.
    for (persisted_notify, fresh, expect_notice) in [
        (true, off, true),
        (
            true,
            Some(UpdatePreferences {
                auto_update: true,
                auto_update_notification: false,
            }),
            false,
        ),
        (true, None, false),
        (false, off, false),
    ] {
        let t = Temp::new();
        let mut store = ReleaseStore::open(&t.root).unwrap();
        let one = Fixture::new(1);
        let two = Fixture::new(2);
        working(&mut store, &one);
        let previous = store.raw_record().unwrap().current.unwrap();
        store
            .install_with_intent(
                &keys(),
                &two.envelope,
                &two.members(),
                &host(),
                UpdateTrigger::Automatic,
                persisted_notify,
                |_| Ok(()),
            )
            .unwrap();
        let pending = store.pending_release(&keys()).unwrap();
        let (permit, health) = store
            .offer_pending_launch(
                &keys(),
                &pending,
                [76; 32],
                Some(UpdatePreferences {
                    auto_update: true,
                    auto_update_notification: true,
                }),
            )
            .unwrap();
        drop(permit);
        let loaded = health.release().clone();
        let generation = health.generation();
        let attempt = health.attempt_id().to_owned();
        assert_eq!(loaded, *pending.release());
        assert_eq!(generation, pending.generation());
        let raw = fs::read(t.root.join(ACTIVE)).unwrap();
        assert!(matches!(
            store.claim_completion(&keys(), &loaded, generation, &attempt, fresh),
            Err(Error::RecoveryRequired)
        ));
        assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), raw);
        let journal = store.pending_journal(&keys()).unwrap();
        store.acknowledge_health(&keys(), health).unwrap();
        let completed = store.raw_record().unwrap();
        // Surviving commit journal must be recovered before any claim can mutate active state.
        store.atomic_json(JOURNAL, &journal).unwrap();
        assert!(matches!(
            store.claim_completion(&keys(), &loaded, generation, &attempt, fresh),
            Err(Error::RecoveryRequired)
        ));
        assert_eq!(store.raw_record().unwrap(), completed);
        assert_eq!(
            store.recover(&keys()).unwrap(),
            RecoveryOutcome::CompletedHealthyCommit
        );
        for (wrong_release, wrong_generation, wrong_attempt) in [
            (&previous, generation, attempt.as_str()),
            (&loaded, generation + 1, attempt.as_str()),
            (&loaded, generation, "stale-attempt"),
        ] {
            assert!(matches!(
                store.claim_completion(
                    &keys(),
                    wrong_release,
                    wrong_generation,
                    wrong_attempt,
                    fresh
                ),
                Err(Error::Conflict)
            ));
            assert_eq!(store.raw_record().unwrap(), completed);
        }
        let notice = store
            .claim_completion(&keys(), &loaded, generation, &attempt, fresh)
            .unwrap();
        assert_eq!(
            notice.as_ref().map(|n| &n.release),
            expect_notice.then_some(&loaded)
        );
        let claimed = store.raw_record().unwrap();
        assert!(claimed.completion_claimed);
        assert!(
            store
                .claim_completion(&keys(), &loaded, generation, &attempt, off)
                .unwrap()
                .is_none()
        );
        assert_eq!(store.recover(&keys()).unwrap(), RecoveryOutcome::Clean);
        assert_eq!(store.raw_record().unwrap(), claimed);
        let three = Fixture::new(3);
        three.install(&mut store).unwrap();
        assert!(!store.raw_record().unwrap().completion_claimed);
        assert!(store.raw_record().unwrap().completion_attempt.is_none());
    }
}

#[test]
#[cfg(windows)]
fn bounded_prune_resumes_authenticated_partial_cleanup_and_retains_other_owners() {
    let t = Temp::new();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    // Exclusive verification guards refuse external changes and delete the exact held object.
    let original = t.root.join("handle-name-fixture");
    let renamed = t.root.join("handle-renamed-fixture");
    let foreign = t.root.join("handle-foreign-fixture");
    fs::write(&original, b"verified object").unwrap();
    fs::write(&foreign, b"foreign sentinel").unwrap();
    let mut held = super::prune::Held::member(&original).unwrap();
    assert_eq!(held.digest(15).unwrap(), sha256(b"verified object"));
    assert!(fs::rename(&original, &renamed).is_err());
    assert!(fs::write(&original, b"foreign replacement").is_err());
    held.delete().unwrap();
    assert!(!original.exists());
    assert!(!renamed.exists());
    assert_eq!(fs::read(&foreign).unwrap(), b"foreign sentinel");
    fs::remove_file(foreign).unwrap(); // Only this fixture's unrelated sentinel.
    let releases: Vec<_> = (1..=6).map(Fixture::new).collect();
    for release in &releases {
        working(&mut store, release);
    }
    let directory = |index: usize| t.root.join("releases").join(&releases[index].id);
    let active = fs::read(t.root.join(ACTIVE)).unwrap();
    fs::write(t.root.join("Embercord.exe"), b"bootstrap owner").unwrap();
    fs::write(t.root.join("private-profile.json"), b"private owner").unwrap();
    fs::write(directory(1).join("foreign.txt"), b"foreign owner").unwrap();
    let locked = {
        use std::os::windows::fs::OpenOptionsExt;
        File::options()
            .read(true)
            .share_mode(1)
            .open(directory(1).join("embercord.dll"))
            .unwrap()
    };
    let budget = PruneBudget {
        max_entries: 128,
        max_candidates: 4,
        max_deletions: 2,
        max_verified_bytes: 1024 * 1024,
    };
    let first = store.prune_fixture(&keys(), &budget).unwrap();
    assert_eq!(first.deletions, 2);
    let intent_path = t.root.join(".release-prune.json");
    let intent: serde_json::Value =
        serde_json::from_slice(&fs::read(&intent_path).unwrap()).unwrap();
    assert_eq!(
        intent["envelope"].as_str().unwrap().as_bytes(),
        releases[0].envelope
    );
    let partial = fs::read(&intent_path).unwrap();
    let active_release = store.raw_record().unwrap().current.unwrap();
    let changed = HostContext {
        runtime_abi: 2,
        ..host()
    };
    assert!(matches!(
        store.prune_for_host(&keys(), &active_release, &changed, &budget),
        Err(Error::Manifest(release_manifest::Error::WrongAbi))
    ));
    assert_eq!(fs::read(&intent_path).unwrap(), partial);
    let budget_limited = store
        .prune_fixture(
            &keys(),
            &PruneBudget {
                max_entries: 1,
                ..budget
            },
        )
        .unwrap();
    assert!(budget_limited.resumed && budget_limited.more_work);
    assert_eq!(budget_limited.deletions, 0);
    assert_eq!(fs::read(&intent_path).unwrap(), partial);
    // Unexpected content arriving during partial cleanup prevents further mutation until retained.
    let foreign = directory(0).join("foreign-after-partial.txt");
    fs::write(&foreign, b"retain after interruption").unwrap();
    assert_eq!(store.prune_fixture(&keys(), &budget).unwrap().deletions, 0);
    assert_eq!(fs::read(&foreign).unwrap(), b"retain after interruption");
    fs::remove_file(foreign).unwrap(); // Only this fixture's newly injected file.
    let mut authenticated_after_directory_removal = false;
    for _ in 0..6 {
        let report = store.prune_fixture(&keys(), &budget).unwrap();
        assert!(report.deletions <= budget.max_deletions);
        if !directory(0).exists() && intent_path.exists() {
            let value: serde_json::Value =
                serde_json::from_slice(&fs::read(&intent_path).unwrap()).unwrap();
            assert_eq!(value["envelope"], intent["envelope"]);
            authenticated_after_directory_removal = true;
        }
    }
    assert!(authenticated_after_directory_removal);
    assert!(!directory(0).exists());
    assert!(!intent_path.exists());
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active);
    for index in [2, 3, 4, 5] {
        assert_eq!(
            store
                .verify_release(&releases[index].id, &keys())
                .unwrap()
                .metadata
                .sequence,
            index as u64 + 1
        );
    }
    for (name, bytes) in &releases[1].files {
        assert_eq!(fs::read(directory(1).join(name)).unwrap(), *bytes);
    }
    assert_eq!(
        fs::read(directory(1).join("foreign.txt")).unwrap(),
        b"foreign owner"
    );
    fs::remove_file(directory(1).join("foreign.txt")).unwrap();
    assert_eq!(store.prune_fixture(&keys(), &budget).unwrap().deletions, 0);
    drop(locked);
    let damaged = directory(1).join("embercord.dll");
    fs::write(&damaged, b"damaged fixture").unwrap();
    assert_eq!(store.prune_fixture(&keys(), &budget).unwrap().deletions, 0);
    assert_eq!(fs::read(&damaged).unwrap(), b"damaged fixture");
    assert_eq!(
        fs::read(t.root.join("Embercord.exe")).unwrap(),
        b"bootstrap owner"
    );
    assert_eq!(
        fs::read(t.root.join("private-profile.json")).unwrap(),
        b"private owner"
    );
}

#[test]
#[cfg(windows)]
fn prune_does_not_count_the_same_runtime_twice() {
    // Release 4 repeats either an earlier build or the current build.
    for duplicate in [3, 6] {
        let temp = Temp::new();
        let mut store = ReleaseStore::open(&temp.root).unwrap();
        for sequence in 1..=6 {
            let marker = if sequence == 4 {
                duplicate
            } else {
                sequence as u8
            };
            working(&mut store, &Fixture::with_runtime_marker(sequence, marker));
        }
        let report = store
            .prune_fixture(
                &keys(),
                &PruneBudget {
                    max_entries: 128,
                    max_candidates: 4,
                    max_deletions: 16,
                    max_verified_bytes: 1024 * 1024,
                },
            )
            .unwrap();
        assert_eq!(report.deletions, 0);
        assert!(!temp.root.join(prune::INTENT).exists());
        for sequence in 1..=6 {
            assert!(store.verify_release(&Fixture::new(sequence).id, &keys()).is_ok());
        }
    }
}

#[test]
#[cfg(windows)]
fn prune_requires_three_predecessors_compatible_with_the_running_phoenix() {
    let temp = Temp::new();
    let mut store = ReleaseStore::open(&temp.root).unwrap();
    let releases: Vec<_> = (1..=6).map(Fixture::new).collect();
    let other_hash = "a".repeat(64);
    for (index, release) in releases.iter().enumerate() {
        if index == 3 {
            // Same Phoenix build label and signing authority, different executable.
            let other = Fixture::for_phoenix(4, 4, &other_hash);
            store
                .install_local(
                    &keys(),
                    &other.envelope,
                    &other.members(),
                    &HostContext {
                        phoenix_executable_sha256: &other_hash,
                        ..host()
                    },
                )
                .unwrap();
            store.mark_healthy(&keys()).unwrap();
        } else {
            working(&mut store, release);
        }
    }
    let budget = PruneBudget {
        max_entries: 128,
        max_candidates: 4,
        max_deletions: 16,
        max_verified_bytes: 1024 * 1024,
    };
    let before = store.raw_record().unwrap();
    let stale = before.previous.as_ref().unwrap();
    assert!(matches!(
        store.prune_for_host(&keys(), stale, &host(), &budget),
        Err(Error::Conflict)
    ));
    let report = store.prune_fixture(&keys(), &budget).unwrap();
    assert_eq!(report.deletions, 0);
    assert!(!temp.root.join(prune::INTENT).exists());
    assert_eq!(store.raw_record().unwrap(), before);
    for release in &releases {
        assert!(store.verify_release(&release.id, &keys()).is_ok());
    }
}

#[test]
#[cfg(windows)]
fn prune_retains_cached_jump_predecessors_and_a_distinct_last_working_release() {
    let t = Temp::new();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    let releases: Vec<_> = (1..=6).map(Fixture::new).collect();
    for release in &releases {
        working(&mut store, release);
    }
    let mut record = store.raw_record().unwrap();
    // Reproduce a 2 -> 6 update with cached copies of 3, 4 and 5 already present.
    record.previous = Some(store.verify_release(&releases[1].id, &keys()).unwrap());
    store.atomic_json(ACTIVE, &record).unwrap();
    let budget = PruneBudget {
        max_entries: 128,
        max_candidates: 4,
        max_deletions: 16,
        max_verified_bytes: 1024 * 1024,
    };
    for limited in [
        PruneBudget {
            max_candidates: 3,
            ..budget
        },
        PruneBudget {
            max_verified_bytes: 1,
            ..budget
        },
    ] {
        let report = store.prune_fixture(&keys(), &limited).unwrap();
        assert!(report.more_work);
        assert_eq!(report.deletions, 0);
        assert!(report.verified_bytes <= limited.max_verified_bytes);
        assert!(!t.root.join(prune::INTENT).exists());
        for release in &releases {
            assert!(store.verify_release(&release.id, &keys()).is_ok());
        }
    }
    let damaged = t
        .root
        .join("releases")
        .join(&releases[2].id)
        .join("embercord.dll");
    fs::write(&damaged, b"damaged predecessor").unwrap();
    assert_eq!(store.prune_fixture(&keys(), &budget).unwrap().deletions, 0);
    assert!(!t.root.join(prune::INTENT).exists());
    fs::write(&damaged, &releases[2].files[0].1).unwrap();
    let report = store.prune_fixture(&keys(), &budget).unwrap();
    assert_eq!(report.removed_releases, 1);
    assert!(!t.root.join("releases").join(&releases[0].id).exists());
    assert_eq!(store.raw_record().unwrap(), record);
    for release in &releases[1..] {
        assert!(store.verify_release(&release.id, &keys()).is_ok());
    }
}

#[test]
#[cfg(windows)]
fn prune_retains_older_builds_when_only_another_channel_fills_a_gap() {
    let t = Temp::new();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    let stable = [1, 3, 5, 6].map(Fixture::new);
    for release in &stable {
        working(&mut store, release);
    }
    let preview = Fixture::new(4);
    let original: serde_json::Value = serde_json::from_slice(&preview.envelope).unwrap();
    let payload_hex = original["payload_hex"].as_str().unwrap();
    let payload_bytes: Vec<_> = (0..payload_hex.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&payload_hex[offset..offset + 2], 16).unwrap())
        .collect();
    let mut payload: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
    payload["channel"] = json!("preview");
    let payload = serde_json::to_vec(&payload).unwrap();
    let key = SigningKey::from_bytes(&[86; 32]);
    let key_id = sha2::Sha256::digest(key.verifying_key().as_bytes());
    let mut message = b"Embercord signed release manifest\0Ed25519\0envelope-v1\0".to_vec();
    message.extend_from_slice(&key_id);
    message.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    message.extend_from_slice(&payload);
    let envelope = serde_json::to_vec(&json!({"schema":1,"algorithm":"ed25519",
        "key_id":hex(&key_id),"payload_hex":hex(&payload),
        "signature_hex":hex(&key.sign(&message).to_bytes())}))
    .unwrap();
    let keyring = Keyring::from_trusted_keys(&[
        KeySpec {
            public_key: SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes(),
            channel: Channel::Stable,
            sequence_min: 1,
            sequence_max: 100,
        },
        KeySpec {
            public_key: key.verifying_key().to_bytes(),
            channel: Channel::Preview,
            sequence_min: 1,
            sequence_max: 100,
        },
    ])
    .unwrap();
    let cache = t.root.join("releases").join(&preview.id);
    fs::create_dir(&cache).unwrap();
    fs::write(cache.join(ENVELOPE), &envelope).unwrap();
    let mut files = Vec::new();
    for (name, bytes) in preview.files {
        fs::write(cache.join(name), &bytes).unwrap();
        files.push(MemberReceipt {
            name: name.into(),
            size: bytes.len() as u64,
            sha256: sha256(&bytes),
        });
    }
    let manifest = keyring.verify(&envelope).unwrap();
    fs::write(
        cache.join(RECEIPT),
        serde_json::to_vec(&Receipt {
            schema: 1,
            release: reference(&manifest),
            files,
        })
        .unwrap(),
    )
    .unwrap();
    assert!(store.verify_release(&preview.id, &keyring).is_ok());
    let budget = PruneBudget {
        max_entries: 128,
        max_candidates: 4,
        max_deletions: 16,
        max_verified_bytes: 1024 * 1024,
    };
    let report = store.prune_fixture(&keyring, &budget).unwrap();
    assert_eq!(report.candidates, 3);
    assert_eq!(report.deletions, 0);
    assert!(!t.root.join(prune::INTENT).exists());
    assert!(store.verify_release(&stable[0].id, &keyring).is_ok());
    assert!(store.verify_release(&preview.id, &keyring).is_ok());
}

#[test]
#[cfg(windows)]
fn prune_freezes_a_legacy_partial_intent_that_targets_a_required_predecessor() {
    let t = Temp::new();
    let mut store = ReleaseStore::open(&t.root).unwrap();
    let releases: Vec<_> = (1..=5).map(Fixture::new).collect();
    for release in &releases {
        working(&mut store, release);
    }
    let directory = t.root.join("releases").join(&releases[1].id);
    let release = store.verify_release(&releases[1].id, &keys()).unwrap();
    let receipt = fs::read_to_string(directory.join(RECEIPT)).unwrap();
    let envelope = fs::read_to_string(directory.join(ENVELOPE)).unwrap();
    let intent = prune::Intent {
        schema: 1,
        release,
        envelope,
        receipt,
    };
    let intent_path = t.root.join(prune::INTENT);
    let intent_bytes = serde_json::to_vec(&intent).unwrap();
    fs::write(&intent_path, &intent_bytes).unwrap();
    fs::remove_file(directory.join("embercord.dll")).unwrap();
    let budget = PruneBudget {
        max_entries: 128,
        max_candidates: 4,
        max_deletions: 16,
        max_verified_bytes: 1024 * 1024,
    };
    let report = store.prune_fixture(&keys(), &budget).unwrap();
    assert!(report.resumed && report.more_work);
    assert_eq!(report.deletions, 0);
    assert_eq!(fs::read(&intent_path).unwrap(), intent_bytes);
    assert_eq!(
        fs::read_to_string(directory.join(ENVELOPE)).unwrap(),
        intent.envelope
    );
    assert_eq!(
        fs::read_to_string(directory.join(RECEIPT)).unwrap(),
        intent.receipt
    );
    for (name, bytes) in &releases[1].files[1..] {
        assert_eq!(fs::read(directory.join(name)).unwrap(), *bytes);
    }
    assert!(store.verify_release(&releases[0].id, &keys()).is_ok());
}

#[test]
fn authenticated_pending_bootstrap_recovery_preserves_state_and_refuses_other_authority() {
    use crate::bootstrap_install::{self, BootstrapPayload};
    let payload = BootstrapPayload {
        launcher: b"fixture launcher",
        setup: b"fixture setup",
        license: b"fixture license",
        notices: b"fixture notices",
        gate_license: b"fixture gate",
        corresponding_source: b"fixture source",
    };
    let t = Temp::new();
    assert!(
        bootstrap_install::recover_pending_bootstrap(
            &t.root,
            Path::new("invalid-host"),
            &Keyring::unconfigured(),
            &payload,
        )
        .is_err()
    );
    assert!(!t.root.exists());
    assert!(ReleaseStore::open_existing(&t.root).is_err());
    assert!(!t.root.exists());
    let mut pinned = host();
    pinned.development_build = true;
    assert!(
        bootstrap_install::recover_pending_for_host(&t.root, &keys(), &pinned, &payload).is_err()
    );
    assert!(!t.root.exists());

    let release = Fixture::new(1);
    let mut store = ReleaseStore::open(&t.root).unwrap();
    release.install(&mut store).unwrap();
    drop(store);
    let state = fs::read(t.root.join(ACTIVE)).unwrap();
    let journal = fs::read(t.root.join(JOURNAL)).unwrap();
    fs::write(t.root.join("Embercord.exe"), b"unowned edit").unwrap();
    assert!(
        bootstrap_install::recover_pending_for_host(&t.root, &keys(), &host(), &payload)
            .err()
            .unwrap()
            .to_string()
            .contains("unowned")
    );
    assert_eq!(
        fs::read(t.root.join("Embercord.exe")).unwrap(),
        b"unowned edit"
    );
    assert!(!t.root.join("bootstrap-install.json").exists());
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), state);
    assert_eq!(fs::read(t.root.join(JOURNAL)).unwrap(), journal);

    // Exact partial embedded files model a process exit before the receipt rename.
    fs::write(t.root.join("Embercord.exe"), payload.launcher).unwrap();
    let recovered =
        bootstrap_install::recover_pending_for_host(&t.root, &keys(), &host(), &payload).unwrap();
    assert_eq!(recovered.release().metadata.release_id, release.id);
    assert_eq!(recovered.generation(), 1);
    assert!(
        bootstrap_install::verify_bootstrap(&t.root)
            .unwrap()
            .is_empty()
    );
    assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), state);
    assert_eq!(fs::read(t.root.join(JOURNAL)).unwrap(), journal);
    for (name, bytes) in &release.files {
        assert_eq!(
            fs::read(t.root.join("releases").join(&release.id).join(name)).unwrap(),
            *bytes
        );
    }
    for automatic in [false, true] {
        let refused = Temp::new();
        let mut writer = ReleaseStore::open(&refused.root).unwrap();
        writer
            .install_with_intent(
                &keys(),
                &release.envelope,
                &release.members(),
                &host(),
                if automatic {
                    UpdateTrigger::Automatic
                } else {
                    UpdateTrigger::Manual
                },
                false,
                |_| Ok(()),
            )
            .unwrap();
        if !automatic {
            let pending = writer.pending_release(&keys()).unwrap();
            let _ = writer
                .offer_pending_launch(&keys(), &pending, [23; 32], None)
                .unwrap();
        }
        drop(writer);
        let before = fs::read(refused.root.join(JOURNAL)).unwrap();
        let active = fs::read(refused.root.join(ACTIVE)).unwrap();
        let error =
            bootstrap_install::recover_pending_for_host(&refused.root, &keys(), &host(), &payload)
                .err()
                .unwrap()
                .to_string();
        assert!(error.contains(if automatic {
            "withheld"
        } else {
            "already offered"
        }));
        assert_eq!(fs::read(refused.root.join(JOURNAL)).unwrap(), before);
        assert_eq!(fs::read(refused.root.join(ACTIVE)).unwrap(), active);
        assert!(!refused.root.join("bootstrap-install.json").exists());
        assert!(!refused.root.join("Embercord.exe").exists());
    }
}

#[test]
#[cfg(windows)]
fn settled_uninstall_retains_changed_partial_release_only_with_exact_surviving_evidence() {
    use super::uninstall::{
        SettledUninstallLimits, finalize_settled_versioned_uninstall, uninstall_checked,
        uninstall_settled_versioned,
    };
    use std::os::windows::fs::OpenOptionsExt;

    let limits = SettledUninstallLimits {
        max_entries: 128,
        max_verified_bytes: 1024 * 1024,
    };
    let bootstrap = crate::bootstrap_install::BootstrapPayload {
        launcher: b"fixture launcher",
        setup: b"fixture Setup",
        license: b"fixture license",
        notices: b"fixture notices",
        gate_license: b"fixture gate",
        corresponding_source: b"fixture source",
    };
    for scenario in [
        "edited",
        "foreign",
        "locked",
        "altered-intent",
        "missing-evidence",
    ] {
        let t = Temp::new();
        crate::bootstrap_install::install_bootstrap(&t.root, &bootstrap, "fixture").unwrap();
        let releases = [Fixture::new(1), Fixture::new(2)];
        let mut store = ReleaseStore::open(&t.root).unwrap();
        for release in &releases {
            working(&mut store, release);
        }
        drop(store);
        assert!(matches!(
            uninstall_checked(&t.root, &keys(), &limits, |n| {
                if n == 0 {
                    Err(Error::Interrupted)
                } else {
                    Ok(())
                }
            }),
            Err(Error::Interrupted)
        ));
        let directory = t.root.join("releases").join(&releases[0].id);
        let receipt = fs::read(directory.join(RECEIPT)).unwrap();
        let envelope = fs::read(directory.join(ENVELOPE)).unwrap();
        let mut intent = prune::Intent {
            schema: 1,
            release: serde_json::from_slice::<Receipt>(&receipt).unwrap().release,
            envelope: String::from_utf8(envelope.clone()).unwrap(),
            receipt: String::from_utf8(receipt.clone()).unwrap(),
        };
        if scenario == "altered-intent" {
            intent.receipt.push(' ');
        }
        let intent_bytes = serde_json::to_vec(&intent).unwrap();
        fs::write(t.root.join(prune::INTENT), &intent_bytes).unwrap();
        // Recreate a durable interruption after deleting the first signed member, in this temp root.
        fs::remove_file(directory.join("embercord.dll")).unwrap();
        if matches!(scenario, "edited" | "missing-evidence") {
            fs::write(directory.join("catalog.json"), b"user edit").unwrap();
        }
        if scenario == "foreign" {
            fs::write(directory.join("private.txt"), b"foreign sentinel").unwrap();
        }
        if scenario == "missing-evidence" {
            fs::remove_file(directory.join(RECEIPT)).unwrap();
        }
        let locked = (scenario == "locked").then(|| {
            File::options()
                .read(true)
                .share_mode(1)
                .open(directory.join("catalog.json"))
                .unwrap()
        });
        let active = fs::read(t.root.join(ACTIVE)).unwrap();
        let plan = fs::read(t.root.join(".versioned-uninstall.json")).unwrap();
        let result = uninstall_settled_versioned(&t.root, &keys(), &limits);
        if matches!(scenario, "edited" | "foreign") {
            let mut report = result.unwrap();
            assert!(report.resumed);
            assert_eq!(report.removed_releases, 1);
            assert_eq!(report.retained_releases, [releases[0].id.clone()]);
            assert_eq!(report.retained_entries, 0);
            assert!(!t.root.join(prune::INTENT).exists());
            assert_eq!(fs::read(directory.join(RECEIPT)).unwrap(), receipt);
            assert_eq!(fs::read(directory.join(ENVELOPE)).unwrap(), envelope);
            assert_eq!(
                fs::read(t.root.join(".versioned-uninstall.json")).unwrap(),
                plan
            );
            finalize_settled_versioned_uninstall(report.take_completion().unwrap()).unwrap();
            if scenario == "edited" {
                assert_eq!(
                    fs::read(directory.join("catalog.json")).unwrap(),
                    b"user edit"
                );
            } else {
                assert_eq!(
                    fs::read(directory.join("private.txt")).unwrap(),
                    b"foreign sentinel"
                );
            }
            assert!(!directory.join("embercord.dll").exists());
        } else {
            if scenario == "altered-intent" {
                assert!(matches!(result, Err(Error::Conflict)));
            } else {
                assert!(matches!(result, Err(Error::Io(_))));
            }
            assert_eq!(fs::read(t.root.join(prune::INTENT)).unwrap(), intent_bytes);
            assert_eq!(fs::read(t.root.join(ACTIVE)).unwrap(), active);
            assert_eq!(
                fs::read(t.root.join(".versioned-uninstall.json")).unwrap(),
                plan
            );
            assert!(
                t.root
                    .join("releases")
                    .join(&releases[1].id)
                    .join("embercord.dll")
                    .exists()
            );
            assert!(t.root.join("Embercord.exe").exists());
        }
        drop(locked);
    }
}

#[cfg(windows)]
#[path = "release_store_bootstrap_tests.rs"]
mod bootstrap_apply;
