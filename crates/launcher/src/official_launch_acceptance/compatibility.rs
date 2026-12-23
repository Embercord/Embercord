//! Read-only launcher selection against the exact reviewed official Phoenix executable.

use super::{
    EXPECTED_HOST, digest, expected_hash, inert_release_members, keys, repository,
    require_fixture_opt_in, stage, verify_host_hash,
};
use crate::pending_launch;
use embercord_core::{
    bootstrap_support, phoenix_installation,
    release_store::ReleaseStore,
    release_transaction,
    runtime_selection::{Error, Failure},
};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::SystemTime,
};

fn fixture_snapshot(root: &Path) -> BTreeMap<PathBuf, (SystemTime, Option<String>)> {
    let mut snapshot = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        embercord_core::shortcut_journal::plain(&path).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        let hash = if metadata.is_dir() {
            pending.extend(
                fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            None
        } else {
            assert!(metadata.is_file());
            Some(digest(&fs::read(&path).unwrap()))
        };
        snapshot.insert(
            path.strip_prefix(root).unwrap().to_owned(),
            (metadata.modified().unwrap(), hash),
        );
    }
    snapshot
}

#[test]
#[ignore = "file-only official compatibility proof; requires opt-in and independently reviewed host hash"]
fn settled_official_fixture_rejects_mismatched_host_digest_without_fallback() {
    require_fixture_opt_in("EMBERCORD_CHECK_OFFICIAL_HOST_COMPATIBILITY");
    let expected = expected_hash(EXPECTED_HOST, &mut |name| std::env::var(name).ok()).unwrap();
    let installation =
        phoenix_installation::resolve_default().expect("selected official installation");
    let identity =
        verify_host_hash(&installation, &expected).expect("reviewed official executable");
    let incompatible = digest(b"unrelated host identity for the disposable compatibility fixture");
    assert_ne!(incompatible, identity.executable_sha256());

    let fixture = stage(
        &repository(),
        identity.build_id(),
        &incompatible,
        &inert_release_members(),
    )
    .expect("stage inert local release restricted only by the different digest");
    let keys = keys();
    {
        // Establish settled fixture state with a synthetic health acknowledgement. No image executes.
        let mut store = ReleaseStore::open(&fixture.root).unwrap();
        let pending = store.pending_release(&keys).unwrap();
        assert_eq!(pending.release(), &fixture.release);
        let (permit, health) = store
            .offer_pending_launch(&keys, &pending, [19; 32], None)
            .unwrap();
        drop(permit);
        store.acknowledge_health(&keys, health).unwrap();
        assert_eq!(
            store.current(&keys).unwrap().as_ref(),
            Some(&fixture.release)
        );
    }
    assert!(!fixture.root.join("update-journal.json").exists());
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(fixture.root.join("embercord.dll"))
        .unwrap()
        .write_all(b"inert adjacent fallback witness")
        .unwrap();

    let before = fixture_snapshot(&fixture.root);
    let result = pending_launch::select(
        &fixture.root,
        installation.runtime_path(),
        &keys,
        &bootstrap_support::compiled(),
    );
    let after = fixture_snapshot(&fixture.root);
    assert_eq!(
        after, before,
        "failed selection changed the disposable release store"
    );
    let official_after =
        verify_host_hash(&installation, &expected).expect("unchanged official executable");
    assert_eq!(official_after.build_id(), identity.build_id());

    let error = match result {
        Ok(selected) => panic!(
            "selected an unexpected runtime from {:?}",
            selected.selection.selected_from()
        ),
        Err(error) => error,
    };
    assert!(
        matches!(
            &error,
            pending_launch::Error::Selection(Error::NoCompatibleRelease {
                current: Failure::Compatibility,
                previous: None,
            })
        ),
        "{error}"
    );
    assert!(error.to_string().contains("Compatibility"));
    let notice = crate::windows::selection_notice(installation.distribution(), error);
    assert!(notice.contains("open Discord on its own"));
    assert!(!notice.contains("Repair"));
    if std::env::var("EMBERCORD_SHOW_OFFICIAL_COMPATIBILITY_NOTICE").as_deref() == Ok("1") {
        crate::windows::alert(&notice);
    }
}
