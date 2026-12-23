//! Test-only update of the isolated official Setup output through the real Updater backend.
use super::{
    Expected, FIXTURE_FEED, MEMBERS, digest, fixture_envelope, fixture_host, keys, repository,
    require_hash, require_opt_in, staged_members, verified_setup_root, verify_host,
};
use embercord_core::{
    Profile, bootstrap_support, packages, phoenix_installation,
    platform_settings::{UpdateMode, UpdatePreferences},
    plugin_data::PluginData,
    release_store::{Error as StoreError, RecoveryOutcome, ReleaseStore},
    release_transaction::{DownloadError, DownloadOptions, StageOutcome, UpdateTrigger},
    release_transport::{DownloadInfo, Error, Transport},
    release_update::{self, UpdateOutcome, UpdateSource},
    runtime_selection,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

#[derive(Clone, Copy)]
enum Fault<'a> {
    Offline,
    InterruptMember(&'a str),
    CancelDuringMember(&'a str),
}

#[derive(Clone, Default)]
struct LocalFeed<'a> {
    responses: BTreeMap<&'a str, &'a [u8]>,
    requests: Vec<String>,
    fault: Option<Fault<'a>>,
    partial_bytes_written: usize,
}

impl Transport for LocalFeed<'_> {
    fn download(
        &mut self,
        url: &str,
        sink: &mut dyn Write,
        max_bytes: u64,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<DownloadInfo, Error> {
        self.requests.push(url.to_owned());
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if timeout.is_zero() {
            return Err(Error::DeadlineExceeded);
        }
        if matches!(self.fault, Some(Fault::Offline)) && url == FIXTURE_FEED {
            return Err(Error::Network);
        }
        let body = self.responses.remove(url).ok_or(Error::InvalidUrl)?;
        let count = body.len() as u64;
        if count > max_bytes {
            return Err(Error::TooLarge);
        }
        let cancel_after_prefix = match self.fault {
            Some(Fault::InterruptMember(target)) if url == target => Some(false),
            Some(Fault::CancelDuringMember(target)) if url == target => Some(true),
            _ => None,
        };
        if let Some(cancel_after_prefix) = cancel_after_prefix {
            let partial = (body.len() / 2).min(1024);
            assert!(partial > 0 && partial < body.len());
            sink.write_all(&body[..partial]).map_err(Error::Sink)?;
            self.partial_bytes_written = partial;
            if !cancel_after_prefix {
                return Err(Error::Network);
            }
            // Signal the caller's flag at a deterministic point. Returning a response
            // lets the update coordinator detect cancellation at its own checkpoint.
            cancelled.store(true, Ordering::Release);
            return Ok(DownloadInfo {
                bytes_written: partial as u64,
                declared_length: None,
            });
        }
        sink.write_all(body).map_err(Error::Sink)?;
        Ok(DownloadInfo {
            bytes_written: count,
            declared_length: Some(count),
        })
    }
}

const DRAFT_KEY: &str = "CustomDraftWorkspace_drafts";
const PACKAGE_ID: &str = "update-preservation-fixture";
const PACKAGE_PAYLOAD: &[u8] = b"Inert offline test fixture. This is not an executable.";

struct PrivateFixture {
    directory: PathBuf,
    package: PathBuf,
    profile: Profile,
    drafts: Value,
    manifest: Vec<u8>,
}

impl PrivateFixture {
    fn new(setup: &Path) -> Self {
        // Both tests use the launcher's ordinary profile path. Never allow fallback to
        // the user's APPDATA, including when a compiled disposable UI override is present.
        let appdata = PathBuf::from(std::env::var_os("APPDATA").expect("fixture APPDATA required"));
        assert_eq!(appdata.file_name().unwrap(), "rollback-appdata");
        embercord_core::shortcut_journal::plain(&appdata).unwrap();
        assert_eq!(
            appdata.canonicalize().unwrap(),
            setup.parent().unwrap().join("rollback-appdata")
        );
        let directory = embercord_core::data_directory().unwrap();
        assert_eq!(directory, appdata.join("Embercord"));
        let package = directory.join("plugins").join(PACKAGE_ID);

        let mut profile = Profile::default();
        profile.platform.set_update_mode(UpdateMode::NotifyOnly);
        let preference = profile.preference_or_insert("SyntheticUnknownUpdatePreference", false);
        preference.settings.insert(
            "unknownSetting".into(),
            json!({"values": [true, null, "fixture"]}),
        );
        preference
            .extra
            .insert("futurePrivateField".into(), json!({"counter": 9}));

        // The DraftWorkspace owner persists a SavedDraft array via PluginData under this key.
        let drafts = json!([{
            "id": "synthetic-update-draft",
            "name": "Offline fixture draft",
            "content": "First fixture line\nSecond fixture line",
            "updatedAt": 1_700_000_000_000.0,
            "futureField": [false, null],
        }]);
        let manifest = serde_json::to_vec(&json!({
            "id": PACKAGE_ID,
            "name": "Update preservation fixture",
            "version": "0.0.0",
            "api_version": 1,
            "architecture": "windows-x86_64",
            "sha256": digest(PACKAGE_PAYLOAD),
            "license": "MIT",
        }))
        .unwrap();
        Self {
            directory,
            package,
            profile,
            drafts,
            manifest,
        }
    }

    fn seed(&self) {
        fs::create_dir(&self.directory).expect("fresh synthetic profile directory");
        let profile_path = self.directory.join("profile.json");
        self.profile.save(&profile_path).unwrap();
        assert_eq!(Profile::load_existing(&profile_path).unwrap(), self.profile);

        let data = PluginData::open().unwrap();
        data.set(DRAFT_KEY, &self.drafts).unwrap();
        assert_eq!(
            data.get::<Value>(DRAFT_KEY).unwrap().as_ref(),
            Some(&self.drafts)
        );

        fs::create_dir(self.directory.join("plugins")).unwrap();
        fs::create_dir(&self.package).unwrap();
        fs::write(self.package.join("plugin.json"), &self.manifest).unwrap();
        fs::write(self.package.join("plugin.dll"), PACKAGE_PAYLOAD).unwrap();
        assert_eq!(
            packages::read_manifest(&self.package).unwrap().id,
            PACKAGE_ID
        );
        assert!(packages::validate(&self.package).is_err());
    }

    fn assert_preserved(&self, phase: &str) {
        let profile = self.profile.to_private_bytes().unwrap();
        let draft = serde_json::to_vec(&self.drafts).unwrap();
        for (path, expected) in [
            (self.directory.join("profile.json"), profile.as_slice()),
            (
                self.directory
                    .join("plugin-data")
                    .join(format!("{DRAFT_KEY}.json")),
                draft.as_slice(),
            ),
            (self.package.join("plugin.json"), self.manifest.as_slice()),
            (self.package.join("plugin.dll"), PACKAGE_PAYLOAD),
        ] {
            embercord_core::shortcut_journal::plain(&path).unwrap();
            assert!(
                fs::read(&path).unwrap().as_slice() == expected,
                "{phase} changed {path:?}"
            );
        }
    }
}

#[test]
#[ignore = "stages the second signed release only in the explicit owned official Setup fixture"]
fn manual_update_stages_second_release_in_verified_setup_output() {
    require_opt_in("EMBERCORD_STAGE_OFFICIAL_SETUP_UPDATE");
    let expected = Expected::environment().expect("three explicit expected identities");
    let repository = repository();
    let installation = phoenix_installation::resolve_default().unwrap();
    let identity = verify_host(&installation, &expected).unwrap();
    let root = verified_setup_root(&repository).unwrap();
    let receipt = root.parent().unwrap().join("setup-update-staged.json");
    assert!(!receipt.exists(), "update fixture already recorded");
    let private = PrivateFixture::new(&root);
    let keys = keys();
    let support = bootstrap_support::compiled();
    let old =
        runtime_selection::verify_installed(&root, installation.runtime_path(), &keys, &support)
            .expect("authenticated healthy Setup release");
    let previous = old.release().unwrap().clone();
    assert_eq!(previous.metadata.sequence, 1);
    assert_eq!(
        previous.metadata.release_id,
        std::env::var("EMBERCORD_EXPECTED_OFFICIAL_PREVIOUS_RELEASE").unwrap()
    );
    let old_runtime = old.runtime_path().to_owned();
    let old_bytes = fs::read(&old_runtime).unwrap();
    let old_hash = digest(&old_bytes);
    require_hash(
        &old_hash,
        &std::env::var("EMBERCORD_EXPECTED_OFFICIAL_PREVIOUS_RUNTIME_SHA256").unwrap(),
        "Active first runtime",
    )
    .unwrap();
    assert_ne!(
        old_hash, expected.runtime,
        "the update must contain a distinct runtime"
    );
    drop(old);
    let launcher_path = root.join("Embercord.exe");
    let launcher_bytes = fs::read(&launcher_path).unwrap();
    let launcher = digest(&launcher_bytes);
    require_hash(
        &launcher,
        &std::env::var("EMBERCORD_EXPECTED_OFFICIAL_INSTALLED_LAUNCHER_SHA256").unwrap(),
        "Setup-installed launcher",
    )
    .unwrap();

    let files = staged_members(&repository, &expected).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let host = fixture_host(
        identity.build_id(),
        identity.executable_sha256(),
        now.as_secs(),
    );
    let envelope = fixture_envelope(&host, &files, now.as_nanos(), 2).unwrap();
    let manifest = keys.verify(envelope.bytes()).unwrap();
    let mut transport = LocalFeed::default();
    transport.responses.insert(FIXTURE_FEED, envelope.bytes());
    let mut request_order = vec![FIXTURE_FEED.to_owned()];
    for artifact in manifest.artifacts() {
        let position = MEMBERS
            .iter()
            .position(|(_, name, _)| *name == artifact.name)
            .unwrap();
        assert!(
            transport
                .responses
                .insert(artifact.url, &files[position])
                .is_none()
        );
        request_order.push(artifact.url.to_owned());
    }
    let source = || {
        Some(UpdateSource {
            feed_url: FIXTURE_FEED,
            keys: &keys,
        })
    };
    let stage = |options: &DownloadOptions<'_>, feed: &mut LocalFeed<'_>| {
        release_update::check_and_stage_for_next_launch_with_transport(
            &root,
            source(),
            &host,
            options,
            feed,
        )
    };
    let cancelled = AtomicBool::new(false);
    let mut options = DownloadOptions {
        trigger: UpdateTrigger::Automatic,
        preferences: UpdatePreferences {
            auto_update: false,
            auto_update_notification: false,
        },
        max_total_bytes: 64 * 1024 * 1024,
        total_timeout: Duration::from_secs(30),
        cancelled: &cancelled,
    };
    let state_path = root.join("active-release.json");
    let original_state = fs::read(&state_path).unwrap();
    let responses = transport.responses.len();
    let releases = root.join("releases");
    let release_entries = || {
        fs::read_dir(&releases)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<BTreeSet<_>>()
    };
    let original_entries = release_entries();
    let candidate = releases.join(&manifest.metadata().release_id);
    private.seed();
    private.assert_preserved("before staging");
    let unchanged = |scenario: &str| {
        assert_eq!(
            release_entries(),
            original_entries,
            "{scenario} changed release entries"
        );
        for marker in [
            root.join("update-journal.json"),
            root.join(".update-stage"),
            root.join(".active-release.json.next"),
            root.join(".update-journal.json.next"),
            candidate.clone(),
        ] {
            assert!(
                matches!(fs::symlink_metadata(&marker), Err(error) if error.kind() == ErrorKind::NotFound),
                "{scenario} left an incomplete transaction at {marker:?}"
            );
        }
        assert!(
            matches!(
                ReleaseStore::open(&root).unwrap().pending_release(&keys),
                Err(StoreError::Io(error)) if error.kind() == ErrorKind::NotFound
            ),
            "{scenario} left pending state"
        );

        let selected = runtime_selection::verify_installed(
            &root,
            installation.runtime_path(),
            &keys,
            &support,
        )
        .unwrap_or_else(|error| panic!("{scenario} damaged the healthy first release: {error}"));
        assert_eq!(
            selected.selected_from(),
            runtime_selection::SelectedFrom::Active
        );
        assert_eq!(selected.release(), Some(&previous));
        assert_eq!(selected.runtime_path(), old_runtime.as_path());
        assert!(
            fs::read(&old_runtime).unwrap() == old_bytes,
            "{scenario} changed first runtime bytes"
        );
        assert!(
            fs::read(&launcher_path).unwrap() == launcher_bytes,
            "{scenario} changed launcher bytes"
        );
        assert_eq!(fs::read(&state_path).unwrap(), original_state);
        private.assert_preserved(scenario);
    };

    assert_eq!(
        stage(&options, &mut transport).unwrap(),
        UpdateOutcome::AutomaticUpdatesDisabled
    );
    assert_eq!(transport.responses.len(), responses);
    assert!(transport.requests.is_empty());
    unchanged("automatic opt-out");

    options.trigger = UpdateTrigger::Manual;
    let second_member = manifest.artifacts().nth(1).unwrap();
    let mut interrupted = LocalFeed {
        fault: Some(Fault::InterruptMember(second_member.url)),
        ..transport.clone()
    };
    let error = stage(&options, &mut interrupted).unwrap_err();
    assert!(
        matches!(&error, DownloadError::Transport(Error::Network)),
        "expected the interrupted member's transport error: {error:?}"
    );
    assert_eq!(interrupted.requests.as_slice(), &request_order[..3]);
    assert!(interrupted.partial_bytes_written > 0);
    assert!((interrupted.partial_bytes_written as u64) < second_member.size);
    unchanged("interrupted artifact");

    let mut offline = LocalFeed {
        fault: Some(Fault::Offline),
        ..transport.clone()
    };
    let error = stage(&options, &mut offline).unwrap_err();
    assert!(
        matches!(&error, DownloadError::Transport(Error::Network)),
        "expected the offline feed's transport error: {error:?}"
    );
    assert_eq!(offline.requests.as_slice(), &request_order[..1]);
    assert_eq!(offline.responses.len(), responses);
    assert_eq!(offline.partial_bytes_written, 0);
    unchanged("offline feed");

    let mut cancelled_feed = LocalFeed {
        fault: Some(Fault::CancelDuringMember(second_member.url)),
        ..transport.clone()
    };
    assert!(!cancelled.load(Ordering::Acquire));
    let error = stage(&options, &mut cancelled_feed).unwrap_err();
    assert!(
        matches!(&error, DownloadError::Transport(Error::Cancelled)),
        "expected cancellation from the updater's checkpoint: {error:?}"
    );
    assert!(cancelled.load(Ordering::Acquire));
    assert_eq!(cancelled_feed.requests.as_slice(), &request_order[..3]);
    assert!(cancelled_feed.partial_bytes_written > 0);
    assert!((cancelled_feed.partial_bytes_written as u64) < second_member.size);
    unchanged("caller-flag cancellation");

    let retry_cancelled = AtomicBool::new(false);
    let retry_options = DownloadOptions {
        cancelled: &retry_cancelled,
        ..options
    };
    // Hold a separate Windows reader that allows reads but denies writes and deletion.
    // The signed candidate can be prepared, but the active-record replacement must fail.
    let held = OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ
        .open(&state_path)
        .unwrap();
    let mut contended = transport.clone();
    let error = stage(&retry_options, &mut contended).unwrap_err();
    assert!(
        matches!(
            &error,
            DownloadError::Store(StoreError::Io(error))
                if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
        ),
        "expected Windows file contention at activation: {error:?}"
    );
    assert!(contended.responses.is_empty());
    assert_eq!(contended.requests, request_order);
    assert_eq!(fs::read(&state_path).unwrap(), original_state);
    assert!(matches!(
        runtime_selection::select(&root, installation.runtime_path(), &keys, &support),
        Err(runtime_selection::Error::RecoveryRequired)
    ));
    {
        let store = ReleaseStore::open(&root).unwrap();
        assert_eq!(store.current(&keys).unwrap(), Some(previous.clone()));
        assert!(matches!(
            store.pending_release(&keys),
            Err(StoreError::Conflict)
        ));
        let prepared = store
            .verify_release(&manifest.metadata().release_id, &keys)
            .expect("the immutable candidate was verified before the active write");
        assert_eq!(&prepared.metadata, &manifest.metadata());
        assert_eq!(prepared.manifest_sha256, manifest.manifest_sha256());
    }
    drop(held);
    private.assert_preserved("file contention");

    // Normal recovery discards the journal and leaves the verified candidate available for
    // reuse. It does not activate that candidate or replace the healthy active record.
    {
        let mut store = ReleaseStore::open(&root).unwrap();
        assert_eq!(
            store.recover(&keys).unwrap(),
            RecoveryOutcome::DiscardedPreparation
        );
        assert!(matches!(
            store.pending_release(&keys),
            Err(StoreError::Io(error)) if error.kind() == ErrorKind::NotFound
        ));
    }
    let recovered =
        runtime_selection::verify_installed(&root, installation.runtime_path(), &keys, &support)
            .expect("the authenticated first release remains healthy after file contention");
    assert_eq!(
        recovered.selected_from(),
        runtime_selection::SelectedFrom::Active
    );
    assert_eq!(recovered.release(), Some(&previous));
    assert_eq!(recovered.runtime_path(), old_runtime.as_path());
    assert_eq!(fs::read(&state_path).unwrap(), original_state);
    assert!(
        fs::read(&old_runtime).unwrap() == old_bytes,
        "first runtime changed"
    );
    assert!(
        fs::read(&launcher_path).unwrap() == launcher_bytes,
        "launcher changed"
    );
    drop(recovered);
    let mut expected_entries = original_entries.clone();
    assert!(expected_entries.insert(candidate.file_name().unwrap().to_os_string()));
    assert_eq!(release_entries(), expected_entries);
    private.assert_preserved("file contention recovery");

    let result = stage(&retry_options, &mut transport).unwrap();
    let UpdateOutcome::Staged(StageOutcome::PendingNextLaunch {
        release,
        generation,
    }) = result
    else {
        panic!("expected a pending second release: {result:?}");
    };
    assert!(transport.responses.is_empty());
    assert_eq!(transport.requests, request_order);
    assert_eq!(release_entries(), expected_entries);
    assert_eq!(&release.metadata, &manifest.metadata());
    assert_eq!(release.manifest_sha256, manifest.manifest_sha256());
    assert_eq!(root, verified_setup_root(&repository).unwrap());
    assert_eq!(
        digest(&fs::read(root.join("Embercord.exe")).unwrap()),
        launcher
    );
    let store = ReleaseStore::open(&root).unwrap();
    let pending = store.pending_release(&keys).unwrap();
    assert_eq!(
        (pending.release(), pending.generation()),
        (&release, generation)
    );
    assert_eq!(
        store
            .verify_release(&previous.metadata.release_id, &keys)
            .unwrap(),
        previous
    );
    private.assert_preserved("successful staging retry");
    installation.verify_unchanged().unwrap();
    let bytes = serde_json::to_vec_pretty(&json!({
        "root": root.strip_prefix(&repository).unwrap(),
        "previous": previous,
        "pending": release,
        "generation": generation,
        "automatic_opt_out_no_requests": true,
        "interrupted_transport_requests": interrupted.requests.len(),
        "interrupted_partial_member_bytes": interrupted.partial_bytes_written,
        "offline_feed_requests": offline.requests.len(),
        "caller_flag_cancel_requests": cancelled_feed.requests.len(),
        "caller_flag_cancel_partial_member_bytes": cancelled_feed.partial_bytes_written,
        "file_contention_transport_requests": contended.requests.len(),
        "file_contention_win32_error": ERROR_SHARING_VIOLATION,
        "manual_transport_requests": responses,
        "installed_launcher_sha256": launcher,
        "installed_setup_sha256": std::env::var("EMBERCORD_EXPECTED_OFFICIAL_SETUP_SHA256").unwrap(),
    })).unwrap();
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&receipt)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    println!("Verified manual update staging in {}", receipt.display());
}

#[test]
#[ignore = "consumes a pending release in an owned Setup fixture without launching Phoenix"]
fn unhealthy_official_setup_update_rolls_back_and_stays_pinned() {
    require_opt_in("EMBERCORD_VERIFY_OFFICIAL_SETUP_UPDATE_ROLLBACK");
    let root = verified_setup_root(&repository()).unwrap();

    let private = PrivateFixture::new(&root);
    private.assert_preserved("staged input to rollback");

    let expected = Expected::environment().expect("three explicit expected identities");
    let installation = phoenix_installation::resolve_default().unwrap();
    let phoenix = installation.runtime_path();
    let identity = verify_host(&installation, &expected).unwrap();
    let keys = keys();
    let support = bootstrap_support::compiled();
    let store = ReleaseStore::open(&root).unwrap();
    let pending = store
        .pending_release(&keys)
        .expect("stage the signed update first");
    let release = pending.release();
    assert_eq!(release.metadata.sequence, 2);
    let previous_id = std::env::var("EMBERCORD_EXPECTED_OFFICIAL_PREVIOUS_RELEASE").unwrap();
    let previous = store.verify_release(&previous_id, &keys).unwrap();
    assert_eq!(previous.metadata.sequence, 1);
    drop(store);

    let candidate = root.join("releases").join(&release.metadata.release_id);
    let candidate_runtime = candidate.join("embercord.dll");
    for (path, expected_hash) in [
        (candidate_runtime.clone(), &expected.runtime),
        (candidate.join("Embercord-source.zip"), &expected.source),
    ] {
        require_hash(
            &digest(&fs::read(&path).unwrap()),
            expected_hash,
            "Staged artifact",
        )
        .unwrap();
    }
    let envelope = fs::read(candidate.join("manifest.envelope.json")).unwrap();
    let verified = keys.verify(&envelope).unwrap();
    assert_eq!(verified.manifest_sha256(), release.manifest_sha256);
    assert_eq!(verified.metadata(), release.metadata);

    let selected = crate::pending_launch::select(&root, phoenix, &keys, &support).unwrap();
    assert_eq!(
        selected.selection.selected_from(),
        runtime_selection::SelectedFrom::PendingHealth
    );
    assert_eq!(selected.selection.release(), Some(release));
    assert_eq!(
        selected.selection.runtime_path(),
        candidate_runtime.as_path()
    );
    let health = selected.health.expect("one pending health token");
    assert_eq!(
        (health.release(), health.generation()),
        (release, pending.generation())
    );
    private.assert_preserved("pending launch offer");

    // Exercise the file transition used when a child exits before confirming health.
    // The selector's read guard must be released before the launcher can recover.
    drop(selected.selection);
    crate::pending_launch::recover(&root, &keys).unwrap();
    private.assert_preserved("unhealthy release rollback");

    let reopened = crate::pending_launch::select(&root, phoenix, &keys, &support).unwrap();
    assert_eq!(
        reopened.selection.selected_from(),
        runtime_selection::SelectedFrom::Active
    );
    assert_eq!(reopened.selection.release(), Some(&previous));
    assert!(reopened.health.is_none());
    let old_runtime = root
        .join("releases")
        .join(&previous_id)
        .join("embercord.dll");
    assert_eq!(reopened.selection.runtime_path(), old_runtime.as_path());
    drop(reopened);

    let mut store = ReleaseStore::open(&root).unwrap();
    assert!(matches!(
        store.acknowledge_health(&keys, health),
        Err(StoreError::Io(error)) if error.kind() == ErrorKind::NotFound
    ));
    drop(store);

    let state_path = root.join("active-release.json");
    let restored_state = fs::read(&state_path).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let host = fixture_host(
        identity.build_id(),
        identity.executable_sha256(),
        now.as_secs(),
    );
    let mut feed = LocalFeed {
        responses: BTreeMap::from([(FIXTURE_FEED, envelope.as_slice())]),
        ..LocalFeed::default()
    };
    let error = release_update::check_for_available_update_with_transport(
        &root,
        Some(UpdateSource {
            feed_url: FIXTURE_FEED,
            keys: &keys,
        }),
        &host,
        UpdateTrigger::Manual,
        Duration::from_secs(30),
        &AtomicBool::new(false),
        &mut feed,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        DownloadError::Store(StoreError::FailedReleasePinned)
    ));
    assert_eq!(feed.requests, [FIXTURE_FEED]);
    assert_eq!(fs::read(&state_path).unwrap(), restored_state);
    private.assert_preserved("rollback reopen and retry");
    installation.verify_unchanged().unwrap();
}
