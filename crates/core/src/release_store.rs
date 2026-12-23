//! Immutable release transactions shared by local staging and the one-shot download coordinator.
//! Stable bootstrap files and private profile/package paths are never transaction members.
use crate::{
    install::{preflight, safe_path},
    platform_settings::UpdatePreferences,
    release_auth::{self, AuthenticatedManifest, Keyring, MAX_ENVELOPE_BYTES},
    release_manifest::{
        self, HostContext, InstalledRelease, LocalMember, ReleaseMetadata, Version,
    },
    release_transaction::UpdateTrigger,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

/// Old bootstraps must upgrade/repair before this store contract is written.
pub const POLICY_BOOTSTRAP_MINIMUM: Version = Version {
    major: 0,
    minor: 1,
    patch: 1,
};

const ACTIVE: &str = "active-release.json";
const JOURNAL: &str = "update-journal.json";
const STAGE: &str = ".update-stage";
const ENVELOPE: &str = "manifest.envelope.json";
const RECEIPT: &str = "release-receipt.json";
const STATE_LIMIT: usize = 64 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRef {
    pub metadata: ReleaseMetadata,
    pub manifest_sha256: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub(crate) enum Health {
    Pending,
    Healthy,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) schema: u32,
    pub(crate) generation: u64,
    pub(crate) current: Option<ReleaseRef>,
    pub(crate) previous: Option<ReleaseRef>,
    /// Never lowered by rollback, so an older working runtime does not permit signed replay.
    pub(crate) high_water: Option<ReleaseRef>,
    pub(crate) health: Health,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) intent: Option<UpdateIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) withheld: Option<WithheldRelease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) completion_attempt: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) completion_claimed: bool,
}
impl Default for Record {
    fn default() -> Self {
        Self {
            schema: 1,
            generation: 0,
            current: None,
            previous: None,
            high_water: None,
            health: Health::Healthy,
            intent: None,
            withheld: None,
            completion_attempt: None,
            completion_claimed: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateIntent {
    pub(crate) release: ReleaseRef,
    pub(crate) generation: u64,
    pub(crate) trigger: UpdateTrigger,
    pub(crate) notify_on_completion: bool,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WithheldRelease {
    pub(crate) release: ReleaseRef,
    pub(crate) generation: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub(crate) enum Operation {
    Install,
    Rollback,
    PolicyCancel,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Journal {
    pub(crate) schema: u32,
    pub(crate) operation: Operation,
    pub(crate) before: Record,
    pub(crate) after: Record,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) launch_attempt: Option<LaunchAttempt>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LaunchAttempt {
    pub(crate) release: ReleaseRef,
    pub(crate) generation: u64,
    pub(crate) attempt_id: String,
}

/// Verified expected pending state, not permission to launch or an execution-health claim.
pub struct PendingRelease {
    root: PathBuf,
    release: ReleaseRef,
    generation: u64,
}
impl PendingRelease {
    pub fn release(&self) -> &ReleaseRef {
        &self.release
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
}
/// Offered once under the writer lock, then consumed by the separate read-only pending selector.
/// This capability cannot be cloned or deserialized from an untrusted record.
pub struct PendingLaunchPermit {
    root: PathBuf,
    attempt: LaunchAttempt,
}
impl PendingLaunchPermit {
    pub fn matches_root(&self, root: &Path) -> bool {
        self.root == root
    }
    pub fn release(&self) -> &ReleaseRef {
        &self.attempt.release
    }
    pub fn generation(&self) -> u64 {
        self.attempt.generation
    }
    pub fn attempt_id(&self) -> &str {
        &self.attempt.attempt_id
    }
}
/// Binds the caller's future health decision to one exact offered release/generation/attempt.
/// Core authenticates these identities; the caller must independently establish execution health.
pub struct PendingHealthToken {
    root: PathBuf,
    attempt: LaunchAttempt,
}

impl PendingHealthToken {
    pub fn release(&self) -> &ReleaseRef {
        &self.attempt.release
    }
    pub fn generation(&self) -> u64 {
        self.attempt.generation
    }
    pub fn attempt_id(&self) -> &str {
        &self.attempt.attempt_id
    }
}

/// Owned metadata returned only after the exact completion was durably consumed.
#[derive(Debug, Eq, PartialEq)]
pub struct CompletionNotification {
    pub release: ReleaseRef,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MemberReceipt {
    name: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: u32,
    release: ReleaseRef,
    files: Vec<MemberReceipt>,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Busy,
    InvalidRoot,
    InvalidState,
    InvalidReceipt,
    UnexpectedFiles,
    Conflict,
    RecoveryRequired,
    NoPreviousRelease,
    FailedReleasePinned,
    LaunchAlreadyOffered,
    PolicyWithheld,
    BootstrapUpgradeRequired,
    Authentication(release_auth::Error),
    Manifest(release_manifest::Error),
    #[cfg(test)]
    Interrupted,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep private paths and file bytes out of user-facing diagnostics.
        let reason = match self {
            Self::Io(_) => "filesystem operation failed",
            Self::Busy => "another release writer is active",
            Self::InvalidRoot => "invalid release root",
            Self::InvalidState => "invalid release state",
            Self::InvalidReceipt => "invalid release receipt",
            Self::UnexpectedFiles => "unexpected release members",
            Self::Conflict => "release state changed",
            Self::RecoveryRequired => "release recovery is required",
            Self::NoPreviousRelease => "no previous verified release",
            Self::FailedReleasePinned => "failed release requires a newer signed sequence",
            Self::PolicyWithheld => "pending update withheld by current policy",
            Self::BootstrapUpgradeRequired => "upgrade or repair the bootstrap before updating",
            Self::LaunchAlreadyOffered => "pending release launch was already offered",
            Self::Authentication(_) => "release authentication failed",
            Self::Manifest(_) => "release candidate check failed",
            #[cfg(test)]
            Self::Interrupted => "synthetic interruption",
        };
        write!(f, "{reason}")
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<release_auth::Error> for Error {
    fn from(e: release_auth::Error) -> Self {
        Self::Authentication(e)
    }
}
impl From<release_manifest::Error> for Error {
    fn from(e: release_manifest::Error) -> Self {
        Self::Manifest(e)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum InstallOutcome {
    AlreadyCurrent,
    PendingHealth { release_id: String },
}
#[derive(Debug, Eq, PartialEq)]
pub enum RecoveryOutcome {
    Clean,
    DiscardedPreparation,
    RolledBack,
    CompletedHealthyCommit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Checkpoint {
    ReadyToCommit,
    Prepared,
    Member(usize),
    Staged,
    Published,
    Switched,
}

/// Owns a nonblocking cross-process OS file lock until dropped. The lock file is never unlinked.
pub struct ReleaseStore {
    root: PathBuf,
    _lock: File,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_ref(r: &ReleaseRef) -> bool {
    hex64(&r.metadata.release_id)
        && hex64(&r.manifest_sha256)
        && r.metadata.sequence > 0
        && r.metadata.settings_read_min > 0
        && r.metadata.settings_read_min <= r.metadata.settings_read_max
        && (r.metadata.settings_read_min..=r.metadata.settings_read_max)
            .contains(&r.metadata.settings_write)
}
pub(crate) fn reference(m: &AuthenticatedManifest) -> ReleaseRef {
    ReleaseRef {
        metadata: m.metadata(),
        manifest_sha256: m.manifest_sha256().into(),
    }
}

fn read_plain(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    safe_path(path)?;
    if !fs::metadata(path)?.is_file() {
        return Err(Error::UnexpectedFiles);
    }
    let file = File::open(path)?;
    if file.metadata()?.len() > limit as u64 {
        return Err(Error::InvalidState);
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::InvalidState);
    }
    Ok(bytes)
}
fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, Error> {
    serde_json::from_slice(&read_plain(path, STATE_LIMIT)?).map_err(|_| Error::InvalidState)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    safe_path(path)?;
    let file = File::options().write(true).create_new(true).open(path)?;
    write_and_sync(file, path, bytes)?;
    Ok(())
}
fn write_and_sync(mut file: File, _path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(all(test, windows))]
    tests::short_write_if_armed(_path, &mut file, bytes)?;
    file.write_all(bytes)?;
    file.sync_all()
}
fn record_bytes(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error::InvalidState)?;
    if bytes.len() > STATE_LIMIT {
        return Err(Error::InvalidState);
    }
    Ok(bytes)
}
fn write_json_new(path: &Path, value: &impl Serialize) -> Result<(), Error> {
    write_new(path, &record_bytes(value)?)
}

// Only called under the store writer lock after this attempt won create_new.
// Never remove a replaced record, a link, or a marker held by another reader.
fn discard_failed_record(next: &Path, intended: &[u8]) {
    if read_plain(next, intended.len()).is_ok_and(|found| intended.starts_with(&found))
        && preflight(next).is_ok()
    {
        let _ = fs::remove_file(next);
    }
}
fn exists(path: &Path) -> Result<bool, Error> {
    safe_path(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Only the explicit authenticated bootstrap upgrade may resume its own blocking journal/stage.
pub(crate) fn reject_bootstrap_upgrade(root: &Path) -> Result<(), Error> {
    for marker in crate::install::BOOTSTRAP_UPGRADE_MARKERS {
        if exists(&root.join(marker))? {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}

impl ReleaseStore {
    /// Explicit caller-supplied local root only. No installed/private path is discovered implicitly.
    pub fn open(root: &Path) -> Result<Self, Error> {
        if root.file_name().is_none_or(|n| n != "Embercord") {
            return Err(Error::InvalidRoot);
        }
        #[cfg(windows)]
        if !matches!(root.components().next(),Some(std::path::Component::Prefix(p))
            if matches!(p.kind(),std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
        {
            return Err(Error::InvalidRoot);
        }
        safe_path(root)?;
        reject_bootstrap_upgrade(root)?;
        uninstall::reject_uninstall(root)?;
        repair::reject_repair(root)?;
        fs::create_dir_all(root)?;
        safe_path(root)?;
        let lock_path = root.join(".release-writer.lock");
        safe_path(&lock_path)?;
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        let store = Self {
            root: root.to_owned(),
            _lock: lock,
        };
        reject_bootstrap_upgrade(root)?;
        uninstall::reject_uninstall(root)?;
        repair::reject_repair(root)?;
        let releases = store.root.join("releases");
        safe_path(&releases)?;
        fs::create_dir_all(releases)?;
        Ok(store)
    }

    /// Acquire only an existing store's exclusive writer. Never create a root, lock or scaffold.
    /// Recovery callers must gate trust/development identity before calling this filesystem API.
    pub(crate) fn open_existing(root: &Path) -> Result<Self, Error> {
        repair::reject_repair(root)?;
        let store = Self::open_existing_for_repair(root)?;
        repair::reject_repair(root)?;
        Ok(store)
    }

    // The dedicated repair operation alone may reopen an existing blocking repair journal.
    fn open_existing_for_repair(root: &Path) -> Result<Self, Error> {
        if root.file_name().is_none_or(|n| n != "Embercord") {
            return Err(Error::InvalidRoot);
        }
        #[cfg(windows)]
        if !matches!(root.components().next(),Some(std::path::Component::Prefix(p))
            if matches!(p.kind(),std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
        {
            return Err(Error::InvalidRoot);
        }
        safe_path(root)?;
        reject_bootstrap_upgrade(root)?;
        uninstall::reject_uninstall(root)?;
        if !fs::metadata(root)?.is_dir() {
            return Err(Error::InvalidRoot);
        }
        let lock_path = root.join(".release-writer.lock");
        safe_path(&lock_path)?;
        let lock = File::options().read(true).write(true).open(lock_path)?;
        if !lock.metadata()?.is_file() {
            return Err(Error::InvalidState);
        }
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        reject_bootstrap_upgrade(root)?;
        uninstall::reject_uninstall(root)?;
        let releases = root.join("releases");
        safe_path(&releases)?;
        if !fs::metadata(releases)?.is_dir() {
            return Err(Error::InvalidState);
        }
        Ok(Self {
            root: root.to_owned(),
            _lock: lock,
        })
    }

    fn raw_record(&self) -> Result<Record, Error> {
        // Also protect callers retaining an existing writer when foreign/incomplete
        // upgrade state appears. Ordinary runtime recovery never resumes that journal.
        reject_bootstrap_upgrade(&self.root)?;
        let p = self.root.join(ACTIVE);
        if exists(&p)? {
            read_json(&p)
        } else {
            Ok(Record::default())
        }
    }
    pub(crate) fn check_record_shape(r: &Record) -> Result<(), Error> {
        if !matches!(r.schema, 1 | 2)
            || (r.generation == 0 && r != &Record::default())
            || r.current
                .iter()
                .chain(r.previous.iter())
                .chain(r.high_water.iter())
                .any(|v| !valid_ref(v))
            || (r.current.is_none() && (r.previous.is_some() || r.health != Health::Healthy))
            || r.previous
                .as_ref()
                .is_some_and(|p| Some(p) == r.current.as_ref())
        {
            return Err(Error::InvalidState);
        }
        if (r.schema == 1
            && (r.intent.is_some() || r.withheld.is_some() || r.completion_attempt.is_some()))
            || (r.schema == 2 && r.health == Health::Pending && r.intent.is_none())
            || (r.completion_claimed
                && (r.schema != 2
                    || r.health != Health::Healthy
                    || r.intent.is_none()
                    || r.completion_attempt.is_none()))
            || r.intent.as_ref().is_some_and(|i| {
                r.current.as_ref() != Some(&i.release)
                    || r.generation != i.generation
                    || (i.trigger != UpdateTrigger::Automatic && i.notify_on_completion)
            })
            || r.completion_attempt.as_ref().is_some_and(|a| {
                r.health != Health::Healthy
                    || r.intent.is_none()
                    || !hex64(a)
                    || a.bytes().all(|b| b == b'0')
            })
            || r.withheld.as_ref().is_some_and(|w| {
                r.health != Health::Healthy
                    || r.intent.is_some()
                    || r.completion_attempt.is_some()
                    || r.high_water.as_ref() != Some(&w.release)
                    || r.current.as_ref() == Some(&w.release)
                    || w.generation == 0
                    || w.generation.checked_add(1) != Some(r.generation)
            })
        {
            return Err(Error::InvalidState);
        }
        for release in r.current.iter().chain(r.previous.iter()) {
            let high = r.high_water.as_ref().ok_or(Error::InvalidState)?;
            if release.metadata.channel != high.metadata.channel
                || release.metadata.sequence > high.metadata.sequence
                || (release.metadata.sequence == high.metadata.sequence && release != high)
            {
                return Err(Error::InvalidState);
            }
        }
        let mut identities = BTreeMap::new();
        for release in r
            .current
            .iter()
            .chain(r.previous.iter())
            .chain(r.high_water.iter())
        {
            if identities
                .insert(&release.metadata.release_id, release)
                .is_some_and(|old| old != release)
            {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }
    /// Return the current signed manifest from this pass for callers that
    /// also need its compatibility or artifact identities.
    fn verify_record_metadata(
        &self,
        r: &Record,
        keys: &Keyring,
    ) -> Result<Option<AuthenticatedManifest>, Error> {
        Self::check_record_shape(r)?;
        let mut current = None;
        let mut seen = BTreeSet::new();
        for release in r
            .current
            .iter()
            .chain(r.previous.iter())
            .chain(r.high_water.iter())
        {
            if seen.insert(&release.metadata.release_id) {
                let dir = self
                    .root
                    .join("releases")
                    .join(&release.metadata.release_id);
                let (receipt, manifest) =
                    self.signed_receipt(&dir, &release.metadata.release_id, keys)?;
                if receipt.release != *release {
                    return Err(Error::InvalidReceipt);
                }
                if r.current.as_ref() == Some(release) {
                    current = Some(manifest);
                }
            }
        }
        Ok(current)
    }
    fn verify_record(&self, r: &Record, keys: &Keyring) -> Result<(), Error> {
        Self::check_record_shape(r)?;
        let mut seen = BTreeSet::new();
        for release in r.current.iter().chain(r.previous.iter()) {
            if seen.insert(&release.metadata.release_id)
                && self.verify_release(&release.metadata.release_id, keys)? != *release
            {
                return Err(Error::InvalidReceipt);
            }
        }
        if let Some(high) = &r.high_water
            && !seen.contains(&high.metadata.release_id)
        {
            let dir = self.root.join("releases").join(&high.metadata.release_id);
            if self
                .signed_receipt(&dir, &high.metadata.release_id, keys)?
                .0
                .release
                != *high
            {
                return Err(Error::InvalidReceipt);
            }
        }
        Ok(())
    }
    pub fn current(&self, keys: &Keyring) -> Result<Option<ReleaseRef>, Error> {
        let r = self.raw_record()?;
        self.verify_record(&r, keys)?;
        Ok(r.current)
    }
    /// Receipt and signed metadata are rechecked; freshness is for new candidates, not old launches.
    pub fn verify_release(&self, id: &str, keys: &Keyring) -> Result<ReleaseRef, Error> {
        if !hex64(id) {
            return Err(Error::InvalidState);
        }
        self.verify_directory(&self.root.join("releases").join(id), id, keys)
    }
    fn verify_directory(&self, dir: &Path, id: &str, keys: &Keyring) -> Result<ReleaseRef, Error> {
        #[cfg(test)]
        tests::DIRECTORY_CHECKS.with(|count| count.set(count.get() + 1));
        let (receipt, manifest) = self.signed_receipt(dir, id, keys)?;
        let artifacts = manifest.artifacts().collect::<Vec<_>>();
        if receipt.files.len() != artifacts.len() {
            return Err(Error::InvalidReceipt);
        }
        let mut expected = BTreeSet::from([ENVELOPE.to_owned(), RECEIPT.to_owned()]);
        let mut contents = Vec::new();
        for a in artifacts {
            if !expected.insert(a.name.to_owned()) {
                return Err(Error::InvalidReceipt);
            }
            let found = receipt
                .files
                .iter()
                .filter(|f| f.name == a.name)
                .collect::<Vec<_>>();
            if found.len() != 1 || found[0].size != a.size || found[0].sha256 != a.sha256 {
                return Err(Error::InvalidReceipt);
            }
            let bound = usize::try_from(a.size).map_err(|_| Error::InvalidReceipt)?;
            contents.push((a.name.to_owned(), read_plain(&dir.join(a.name), bound)?));
        }
        let mut actual = BTreeSet::new();
        for item in fs::read_dir(dir)? {
            if actual.len() >= expected.len() {
                return Err(Error::UnexpectedFiles);
            }
            let item = item?;
            safe_path(&item.path())?;
            if !item.file_type()?.is_file() {
                return Err(Error::UnexpectedFiles);
            }
            actual.insert(
                item.file_name()
                    .into_string()
                    .map_err(|_| Error::UnexpectedFiles)?,
            );
        }
        if actual != expected {
            return Err(Error::UnexpectedFiles);
        }
        let local = contents
            .iter()
            .map(|(name, bytes)| LocalMember { name, bytes })
            .collect::<Vec<_>>();
        manifest.verify_local_members(&local)?;
        Ok(receipt.release)
    }
    fn signed_receipt(
        &self,
        dir: &Path,
        id: &str,
        keys: &Keyring,
    ) -> Result<(Receipt, AuthenticatedManifest), Error> {
        safe_path(dir)?;
        let receipt: Receipt = read_json(&dir.join(RECEIPT))?;
        if receipt.schema != 1
            || !valid_ref(&receipt.release)
            || receipt.release.metadata.release_id != id
        {
            return Err(Error::InvalidReceipt);
        }
        let manifest = keys.verify(&read_plain(&dir.join(ENVELOPE), MAX_ENVELOPE_BYTES)?)?;
        if reference(&manifest) != receipt.release {
            return Err(Error::InvalidReceipt);
        }
        Ok((receipt, manifest))
    }

    fn atomic_json(&self, name: &str, value: &impl Serialize) -> Result<(), Error> {
        let dest = self.root.join(name);
        let next = self.root.join(format!(".{name}.next"));
        let bytes = record_bytes(value)?;
        preflight(&dest)?;
        preflight(&next)?;
        if exists(&next)? {
            fs::remove_file(&next)?;
        }
        let file = File::options().write(true).create_new(true).open(&next)?;
        // Same-directory rename replaces the small record. Never truncate the old destination.
        if let Err(error) =
            write_and_sync(file, &next, &bytes).and_then(|()| fs::rename(&next, &dest))
        {
            discard_failed_record(&next, &bytes);
            return Err(error.into());
        }
        Ok(())
    }
    fn remove_journal(&self) -> Result<(), Error> {
        let p = self.root.join(JOURNAL);
        preflight(&p)?;
        if exists(&p)? {
            fs::remove_file(p)?;
        }
        Ok(())
    }
    fn clear_stage(&self) -> Result<(), Error> {
        let stage = self.root.join(STAGE);
        if !exists(&stage)? {
            return Ok(());
        }
        let allowed = [
            "embercord.dll",
            "catalog.json",
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "Embercord-source.zip",
            ENVELOPE,
            RECEIPT,
        ];
        let mut files = Vec::new();
        for item in fs::read_dir(&stage)? {
            let item = item?;
            let name = item.file_name();
            if !allowed.iter().any(|a| name == *a) {
                return Err(Error::UnexpectedFiles);
            }
            preflight(&item.path())?;
            files.push(item.path());
        }
        // All paths were bounded, checked and preflighted. Never recursively delete a tree.
        for file in files {
            fs::remove_file(file)?;
        }
        fs::remove_dir(stage)?;
        Ok(())
    }

    /// Check a candidate under this store's writer lock before any artifact download. An exact
    /// current release returns None; signed replay, pending recovery and pinned failures fail closed.
    pub(crate) fn check_download_candidate_with_trigger(
        &self,
        keys: &Keyring,
        envelope: &[u8],
        host: &HostContext<'_>,
        trigger: UpdateTrigger,
    ) -> Result<Option<AuthenticatedManifest>, Error> {
        let before = self.installable_record(keys)?;
        let manifest = keys.verify(envelope)?;
        self.check_candidate_against(&before, manifest, host, trigger)
    }

    fn installable_record(&self, keys: &Keyring) -> Result<Record, Error> {
        if exists(&self.root.join(JOURNAL))? || exists(&self.root.join(STAGE))? {
            return Err(Error::RecoveryRequired);
        }
        let before = self.raw_record()?;
        self.verify_record(&before, keys)?;
        if before.health != Health::Healthy {
            return Err(Error::RecoveryRequired);
        }
        Ok(before)
    }

    fn check_candidate_against(
        &self,
        before: &Record,
        manifest: AuthenticatedManifest,
        host: &HostContext<'_>,
        trigger: UpdateTrigger,
    ) -> Result<Option<AuthenticatedManifest>, Error> {
        if host.bootstrap < POLICY_BOOTSTRAP_MINIMUM {
            return Err(Error::BootstrapUpgradeRequired);
        }
        // Caller-supplied installed metadata is never allowed to bypass this store's high-water mark.
        let installed = before.high_water.as_ref().map(|r| InstalledRelease {
            sequence: r.metadata.sequence,
            release_id: &r.metadata.release_id,
            manifest_sha256: &r.manifest_sha256,
            version: r.metadata.version,
            read_min: r.metadata.settings_read_min,
            read_max: r.metadata.settings_read_max,
        });
        let effective = HostContext {
            bootstrap: host.bootstrap,
            protocol: host.protocol,
            channel: host.channel,
            platform: host.platform,
            runtime_abi: host.runtime_abi,
            package_abi: host.package_abi,
            catalog_schema: host.catalog_schema,
            settings_schema: host.settings_schema,
            phoenix_build_id: host.phoenix_build_id,
            phoenix_executable_sha256: host.phoenix_executable_sha256,
            now: host.now,
            development_build: host.development_build,
            installed,
        };
        let report = manifest.check_compatibility(&effective)?;
        let new = reference(&manifest);
        if report.already_installed {
            if before.current.as_ref() == Some(&new) {
                return Ok(None);
            }
            if trigger != UpdateTrigger::Manual
                || !before.withheld.as_ref().is_some_and(|w| w.release == new)
            {
                return Err(Error::FailedReleasePinned);
            }
        }
        if before.current.as_ref().is_some_and(|old| {
            !(old.metadata.settings_read_min..=old.metadata.settings_read_max)
                .contains(&new.metadata.settings_write)
        }) {
            return Err(Error::Manifest(
                release_manifest::Error::IncompatibleRollback,
            ));
        }
        Ok(Some(manifest))
    }

    pub fn install_local(
        &mut self,
        keys: &Keyring,
        envelope: &[u8],
        members: &[LocalMember<'_>],
        host: &HostContext<'_>,
    ) -> Result<InstallOutcome, Error> {
        self.install_checked(keys, envelope, members, host, |_| Ok(()))
    }

    fn install_checked(
        &mut self,
        keys: &Keyring,
        envelope: &[u8],
        members: &[LocalMember<'_>],
        host: &HostContext<'_>,
        mut checkpoint: impl FnMut(Checkpoint) -> Result<(), Error>,
    ) -> Result<InstallOutcome, Error> {
        self.install_with_intent(
            keys,
            envelope,
            members,
            host,
            UpdateTrigger::Manual,
            false,
            &mut checkpoint,
        )
    }

    pub(crate) fn install_with_intent(
        &mut self,
        keys: &Keyring,
        envelope: &[u8],
        members: &[LocalMember<'_>],
        host: &HostContext<'_>,
        trigger: UpdateTrigger,
        notify: bool,
        mut checkpoint: impl FnMut(Checkpoint) -> Result<(), Error>,
    ) -> Result<InstallOutcome, Error> {
        let before = self.installable_record(keys)?;
        let manifest = keys.verify(envelope)?;
        manifest.verify_local_members(members)?;
        let Some(manifest) = self.check_candidate_against(&before, manifest, host, trigger)? else {
            return Ok(InstallOutcome::AlreadyCurrent);
        };
        let new = reference(&manifest);
        let generation = before
            .generation
            .checked_add(1)
            .ok_or(Error::InvalidState)?;
        let after = Record {
            schema: 2,
            generation,
            current: Some(new.clone()),
            previous: before.current.clone(),
            high_water: Some(new.clone()),
            health: Health::Pending,
            intent: Some(UpdateIntent {
                release: new.clone(),
                generation,
                trigger,
                notify_on_completion: trigger == UpdateTrigger::Automatic && notify,
            }),
            withheld: None,
            completion_attempt: None,
            completion_claimed: false,
        };
        let journal = Journal {
            schema: 2,
            operation: Operation::Install,
            before,
            after,
            launch_attempt: None,
        };
        checkpoint(Checkpoint::ReadyToCommit)?;
        self.atomic_json(JOURNAL, &journal)?;
        checkpoint(Checkpoint::Prepared)?;
        let target = self.root.join("releases").join(&new.metadata.release_id);
        if exists(&target)? {
            if self.verify_release(&new.metadata.release_id, keys)? != new {
                return Err(Error::InvalidReceipt);
            }
        } else {
            let stage = self.root.join(STAGE);
            safe_path(&stage)?;
            fs::create_dir(&stage)?;
            for (i, member) in members.iter().enumerate() {
                write_new(&stage.join(member.name), member.bytes)?;
                checkpoint(Checkpoint::Member(i))?;
            }
            write_new(&stage.join(ENVELOPE), envelope)?;
            let receipt = Receipt {
                schema: 1,
                release: new.clone(),
                files: manifest
                    .artifacts()
                    .map(|a| MemberReceipt {
                        name: a.name.into(),
                        size: a.size,
                        sha256: a.sha256.into(),
                    })
                    .collect(),
            };
            write_json_new(&stage.join(RECEIPT), &receipt)?;
            if self.verify_directory(&stage, &new.metadata.release_id, keys)? != new {
                return Err(Error::InvalidReceipt);
            }
            checkpoint(Checkpoint::Staged)?;
            safe_path(&target)?;
            fs::rename(stage, &target)?;
        }
        checkpoint(Checkpoint::Published)?;
        self.atomic_json(ACTIVE, &journal.after)?;
        checkpoint(Checkpoint::Switched)?;
        // Journal survives until an explicit post-launch health checkpoint. No DLL is loaded here.
        Ok(InstallOutcome::PendingHealth {
            release_id: new.metadata.release_id,
        })
    }

    pub(crate) fn validate_journal(j: &Journal) -> Result<(), Error> {
        Self::check_record_shape(&j.before)?;
        Self::check_record_shape(&j.after)?;
        if !matches!(j.schema, 1 | 2)
            || j.after.schema != j.schema
            || (j.schema == 1 && j.before.schema != 1)
            || j.after.generation
                != j.before
                    .generation
                    .checked_add(1)
                    .ok_or(Error::InvalidState)?
        {
            return Err(Error::InvalidState);
        }
        match j.operation {
            Operation::Install => {
                let new = j.after.current.as_ref().ok_or(Error::InvalidState)?;
                let manual_resume = j
                    .before
                    .withheld
                    .as_ref()
                    .is_some_and(|w| w.release == *new)
                    && j.after
                        .intent
                        .as_ref()
                        .is_some_and(|i| i.trigger == UpdateTrigger::Manual);
                if j.before.health != Health::Healthy
                    || j.after.health != Health::Pending
                    || j.after.previous != j.before.current
                    || j.after.high_water.as_ref() != Some(new)
                    || j.after.withheld.is_some()
                    || j.after.completion_attempt.is_some()
                    || j.before.high_water.as_ref().is_some_and(|old| {
                        new.metadata.sequence < old.metadata.sequence
                            || (new.metadata.sequence == old.metadata.sequence
                                && (!manual_resume || new != old))
                    })
                {
                    return Err(Error::InvalidState);
                }
            }
            Operation::Rollback => {
                if j.before.health != Health::Healthy
                    || j.before.previous.is_none()
                    || j.after.current != j.before.previous
                    || j.after.previous.is_some()
                    || j.after.high_water != j.before.high_water
                    || j.after.health != Health::Healthy
                    || j.after.intent.is_some()
                    || j.after.withheld.is_some()
                    || j.after.completion_attempt.is_some()
                {
                    return Err(Error::InvalidState);
                }
            }
            Operation::PolicyCancel => {
                let candidate = j.before.current.as_ref().ok_or(Error::InvalidState)?;
                if j.schema != 2
                    || j.before.health != Health::Pending
                    || j.before
                        .intent
                        .as_ref()
                        .is_some_and(|i| i.trigger == UpdateTrigger::Manual)
                    || j.before.high_water.as_ref() != Some(candidate)
                    || j.after.current != j.before.previous
                    || j.after.previous.is_some()
                    || j.after.high_water != j.before.high_water
                    || j.after.health != Health::Healthy
                    || j.after.intent.is_some()
                    || j.after.completion_attempt.is_some()
                    || j.after.withheld.as_ref()
                        != Some(&WithheldRelease {
                            release: candidate.clone(),
                            generation: j.before.generation,
                        })
                {
                    return Err(Error::InvalidState);
                }
            }
        }
        if let Some(attempt) = &j.launch_attempt
            && (j.operation != Operation::Install
                || j.after.current.as_ref() != Some(&attempt.release)
                || j.after.generation != attempt.generation
                || !hex64(&attempt.attempt_id)
                || attempt.attempt_id.bytes().all(|b| b == b'0'))
        {
            return Err(Error::InvalidState);
        }
        Ok(())
    }
    fn completed(j: &Journal) -> Record {
        let mut healthy = j.after.clone();
        healthy.health = Health::Healthy;
        // Legacy schema1 remains readable until an explicit policy-aware transaction migrates it.
        healthy.completion_attempt = if healthy.schema == 2 {
            j.launch_attempt.as_ref().map(|a| a.attempt_id.clone())
        } else {
            None
        };
        healthy
    }
    fn reverted(j: &Journal) -> Result<Record, Error> {
        Ok(Record {
            generation: j
                .after
                .generation
                .checked_add(1)
                .ok_or(Error::InvalidState)?,
            high_water: j.after.high_water.clone(),
            intent: None,
            withheld: None,
            completion_attempt: None,
            completion_claimed: false,
            ..j.before.clone()
        })
    }
    pub fn recover(&mut self, keys: &Keyring) -> Result<RecoveryOutcome, Error> {
        let path = self.root.join(JOURNAL);
        if !exists(&path)? {
            // An unjournaled stage is unexpected; never infer an activation or delete arbitrary data.
            if exists(&self.root.join(STAGE))? {
                return Err(Error::RecoveryRequired);
            }
            self.verify_record(&self.raw_record()?, keys)?;
            return Ok(RecoveryOutcome::Clean);
        }
        let j: Journal = read_json(&path)?;
        Self::validate_journal(&j)?;
        if j.operation == Operation::Install {
            self.verify_record(&j.before, keys)?;
        } else {
            self.verify_record_metadata(&j.before, keys)?;
            if let Some(previous) = &j.after.current {
                if self.verify_release(&previous.metadata.release_id, keys)? != *previous {
                    return Err(Error::InvalidReceipt);
                }
            }
        }
        let active = self.raw_record()?;
        let healthy = Self::completed(&j);
        let reverted = Self::reverted(&j)?;
        let outcome = if j.operation == Operation::PolicyCancel {
            if active != j.before && active != j.after {
                return Err(Error::Conflict);
            }
            self.verify_record(&j.after, keys)?;
            if active != j.after {
                self.atomic_json(ACTIVE, &j.after)?;
            }
            RecoveryOutcome::RolledBack
        } else if active == j.before {
            RecoveryOutcome::DiscardedPreparation
        } else if active == healthy {
            self.verify_record(&active, keys)?;
            RecoveryOutcome::CompletedHealthyCommit
        } else if j.operation == Operation::Install && (active == j.after || active == reverted) {
            // Verify retained payloads before choosing the old release. Never erase the failed one.
            self.verify_record(&reverted, keys)?;
            if active != reverted {
                self.atomic_json(ACTIVE, &reverted)?;
            }
            RecoveryOutcome::RolledBack
        } else {
            return Err(Error::Conflict);
        };
        self.clear_stage()?;
        self.remove_journal()?;
        Ok(outcome)
    }

    fn pending_journal(&self, keys: &Keyring) -> Result<Journal, Error> {
        let j: Journal = read_json(&self.root.join(JOURNAL))?;
        Self::validate_journal(&j)?;
        if j.operation != Operation::Install {
            return Err(Error::InvalidState);
        }
        let active = self.raw_record()?;
        if active != j.after {
            return Err(Error::Conflict);
        }
        self.verify_record(&active, keys)?;
        if exists(&self.root.join(STAGE))? {
            return Err(Error::RecoveryRequired);
        }
        Ok(j)
    }

    pub fn pending_release(&self, keys: &Keyring) -> Result<PendingRelease, Error> {
        let journal = self.pending_journal(keys)?;
        Ok(PendingRelease {
            root: self.root.clone(),
            release: journal.after.current.ok_or(Error::InvalidState)?,
            generation: journal.after.generation,
        })
    }

    /// Validate an explicit restart against a still-unoffered signed update. This never
    /// consumes an attempt, switches versions or changes the user's recorded policy.
    pub(crate) fn check_restart(
        &self,
        keys: &Keyring,
        host: &HostContext<'_>,
        generation: u64,
        manifest: &str,
        previous: &str,
        fresh: Option<UpdatePreferences>,
    ) -> Result<(), Error> {
        let journal = self.pending_journal(keys)?;
        let current = journal.after.current.as_ref().ok_or(Error::InvalidState)?;
        if journal.launch_attempt.is_some()
            || journal.after.generation != generation
            || current.manifest_sha256 != manifest
            || journal.after.previous.as_ref().is_none_or(|r| r.metadata.release_id != previous)
        {
            return Err(Error::Conflict);
        }
        match journal.after.intent.as_ref().map(|intent| intent.trigger) {
            Some(UpdateTrigger::Manual) => {}
            Some(UpdateTrigger::Automatic) if fresh.is_some_and(|p| p.auto_update) => {}
            _ => return Err(Error::PolicyWithheld),
        }
        let id = &current.metadata.release_id;
        let (_, signed) = self.signed_receipt(&self.root.join("releases").join(id), id, keys)?;
        signed.check_installed_compatibility(host)?;
        Ok(())
    }

    /// The active release while nothing is staged or pending: (generation, manifest, release id).
    /// A same-release restart names exactly this state and never switches versions.
    pub(crate) fn idle_current(&self, keys: &Keyring) -> Result<(u64, String, String), Error> {
        if exists(&self.root.join(JOURNAL))? || exists(&self.root.join(STAGE))? {
            return Err(Error::Conflict);
        }
        let record = self.raw_record()?;
        self.verify_record(&record, keys)?;
        let current = record.current.ok_or(Error::InvalidState)?;
        Ok((
            record.generation,
            current.manifest_sha256,
            current.metadata.release_id,
        ))
    }

    /// The authenticated Healthy active release of a settled store, for bootstrap-only maintenance.
    /// Any staged, pending, interrupted or unhealthy state refuses; nothing is recovered here.
    pub(crate) fn healthy_active(&self, keys: &Keyring) -> Result<ReleaseRef, Error> {
        for marker in [
            JOURNAL,
            STAGE,
            ".active-release.json.next",
            ".update-journal.json.next",
        ] {
            if exists(&self.root.join(marker))? {
                return Err(Error::RecoveryRequired);
            }
        }
        let record = self.raw_record()?;
        self.verify_record(&record, keys)?;
        if record.health != Health::Healthy {
            return Err(Error::Conflict);
        }
        record.current.ok_or(Error::InvalidState)
    }

    /// Validate an explicit restart of the release that is already active, for settings that
    /// only apply at startup. Any staged or pending update refuses it.
    pub(crate) fn check_relaunch(
        &self,
        keys: &Keyring,
        host: &HostContext<'_>,
        generation: u64,
        manifest: &str,
        previous: &str,
    ) -> Result<(), Error> {
        let (active, current, id) = self.idle_current(keys)?;
        if active != generation || current != manifest || id != previous {
            return Err(Error::Conflict);
        }
        let (_, signed) = self.signed_receipt(&self.root.join("releases").join(&id), &id, keys)?;
        signed.check_installed_compatibility(host)?;
        Ok(())
    }

    /// Fresh writer-held authority for missing-receipt bootstrap recovery, never launch/health.
    /// The caller retains the actual Phoenix guard represented by host until bootstrap writes end.
    pub(crate) fn pending_bootstrap_recovery(
        &self,
        keys: &Keyring,
        host: &HostContext<'_>,
    ) -> Result<PendingRelease, Error> {
        if host.development_build {
            return Err(release_manifest::Error::PinnedDevelopmentBuild.into());
        }
        if host.bootstrap < POLICY_BOOTSTRAP_MINIMUM {
            return Err(Error::BootstrapUpgradeRequired);
        }
        for marker in [".active-release.json.next", ".update-journal.json.next"] {
            if exists(&self.root.join(marker))? {
                return Err(Error::RecoveryRequired);
            }
        }
        let journal = self.pending_journal(keys)?;
        if journal.launch_attempt.is_some() {
            return Err(Error::LaunchAlreadyOffered);
        }
        if !journal
            .after
            .intent
            .as_ref()
            .is_some_and(|intent| intent.trigger == UpdateTrigger::Manual)
        {
            return Err(Error::PolicyWithheld);
        }
        let release = journal.after.current.ok_or(Error::InvalidState)?;
        let dir = self
            .root
            .join("releases")
            .join(&release.metadata.release_id);
        let (_, manifest) = self.signed_receipt(&dir, &release.metadata.release_id, keys)?;
        // This is an already-staged release, so installed compatibility applies, not new-feed
        // freshness. pending_journal authenticated its current/high-water state and all members.
        manifest.check_installed_compatibility(host)?;
        Ok(PendingRelease {
            root: self.root.clone(),
            release,
            generation: journal.after.generation,
        })
    }

    /// Persist a single offer before returning either capability. The caller supplies a nonzero
    /// attempt identity (future launch integration should use a fresh OS-generated nonce).
    /// Drop this writer before selecting/starting; drop Selection before reopening a health writer.
    pub fn offer_pending_launch(
        &mut self,
        keys: &Keyring,
        expected: &PendingRelease,
        attempt_id: [u8; 32],
        fresh_preferences: Option<UpdatePreferences>,
    ) -> Result<(PendingLaunchPermit, PendingHealthToken), Error> {
        let journal = self.pending_journal(keys)?;
        if expected.root != self.root
            || journal.after.generation != expected.generation
            || journal.after.current.as_ref() != Some(&expected.release)
        {
            return Err(Error::Conflict);
        }
        self.offer_verified(journal, attempt_id, fresh_preferences)
    }

    /// The launcher has no earlier selection to compare. Verify the journal and
    /// both releases once under this writer, then persist the exact offer.
    pub(crate) fn offer_current_pending(
        &mut self,
        keys: &Keyring,
        attempt_id: [u8; 32],
        fresh_preferences: Option<UpdatePreferences>,
    ) -> Result<(PendingLaunchPermit, PendingHealthToken), Error> {
        let journal = self.pending_journal(keys)?;
        self.offer_verified(journal, attempt_id, fresh_preferences)
    }

    fn offer_verified(
        &mut self,
        mut journal: Journal,
        attempt_id: [u8; 32],
        fresh_preferences: Option<UpdatePreferences>,
    ) -> Result<(PendingLaunchPermit, PendingHealthToken), Error> {
        if attempt_id.iter().all(|b| *b == 0) {
            return Err(Error::Conflict);
        }
        if journal.launch_attempt.is_some() {
            return Err(Error::LaunchAlreadyOffered);
        }
        let allowed = journal
            .after
            .intent
            .as_ref()
            .is_some_and(|i| match i.trigger {
                UpdateTrigger::Manual => true,
                UpdateTrigger::Automatic => fresh_preferences.is_some_and(|p| p.auto_update),
            });
        if !allowed {
            self.withhold_pending(journal)?;
            return Err(Error::PolicyWithheld);
        }
        let attempt = LaunchAttempt {
            release: journal.after.current.clone().ok_or(Error::InvalidState)?,
            generation: journal.after.generation,
            attempt_id: attempt_id.iter().map(|b| format!("{b:02x}")).collect(),
        };
        journal.launch_attempt = Some(attempt.clone());
        self.atomic_json(JOURNAL, &journal)?;
        Ok((
            PendingLaunchPermit {
                root: self.root.clone(),
                attempt: attempt.clone(),
            },
            PendingHealthToken {
                root: self.root.clone(),
                attempt,
            },
        ))
    }

    fn withhold_pending(&mut self, journal: Journal) -> Result<(), Error> {
        self.withhold_pending_checked(journal, |_| Ok(()))
    }
    fn withhold_pending_checked(
        &mut self,
        journal: Journal,
        mut checkpoint: impl FnMut(Checkpoint) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if journal.launch_attempt.is_some() {
            return Err(Error::LaunchAlreadyOffered);
        }
        let before = journal.after;
        let candidate = before.current.clone().ok_or(Error::InvalidState)?;
        let after = Record {
            schema: 2,
            generation: before
                .generation
                .checked_add(1)
                .ok_or(Error::InvalidState)?,
            current: before.previous.clone(),
            previous: None,
            high_water: before.high_water.clone(),
            health: Health::Healthy,
            intent: None,
            completion_attempt: None,
            completion_claimed: false,
            withheld: Some(WithheldRelease {
                release: candidate,
                generation: before.generation,
            }),
        };
        let cancellation = Journal {
            schema: 2,
            operation: Operation::PolicyCancel,
            before,
            after,
            launch_attempt: None,
        };
        Self::validate_journal(&cancellation)?;
        self.atomic_json(JOURNAL, &cancellation)?;
        checkpoint(Checkpoint::Prepared)?;
        self.atomic_json(ACTIVE, &cancellation.after)?;
        checkpoint(Checkpoint::Switched)?;
        self.remove_journal()?;
        Ok(())
    }

    /// Records an independently established health decision for exactly this offered attempt.
    /// Neither a successful selection nor a loader-completion event is execution-health evidence.
    pub fn acknowledge_health(
        &mut self,
        keys: &Keyring,
        token: PendingHealthToken,
    ) -> Result<(), Error> {
        let journal = self.pending_journal(keys)?;
        if token.root != self.root || journal.launch_attempt.as_ref() != Some(&token.attempt) {
            return Err(Error::Conflict);
        }
        self.commit_healthy(journal)
    }

    fn commit_healthy(&mut self, journal: Journal) -> Result<(), Error> {
        let healthy = Self::completed(&journal);
        self.atomic_json(ACTIVE, &healthy)?;
        self.clear_stage()?;
        self.remove_journal()?;
        Ok(())
    }

    /// Recheck the previously authenticated loaded release under the writer
    /// before reconciling local catalog defaults after an interrupted commit.
    pub fn for_healthy_release(
        keys: &Keyring,
        loaded: &crate::runtime_selection::RunningRelease,
    ) -> Result<Self, Error> {
        let store = Self::open_existing(loaded.root())?;
        store.confirms_healthy_release(keys, loaded.release())?;
        Ok(store)
    }

    fn confirms_healthy_release(&self, keys: &Keyring, loaded: &ReleaseRef) -> Result<(), Error> {
        if exists(&self.root.join(JOURNAL))? || exists(&self.root.join(STAGE))? {
            return Err(Error::RecoveryRequired);
        }
        let record = self.raw_record()?;
        self.verify_record_metadata(&record, keys)?;
        if record.health != Health::Healthy || record.current.as_ref() != Some(loaded) {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// Consume a settled, exact healthy completion before returning notification metadata. The
    /// caller supplies its independently authenticated loaded-release identity and launch handoff.
    /// Suppressed matches are consumed too; toggling preferences later never revives an old notice.
    /// At-most-once delivery deliberately permits loss if the process exits after this atomic write.
    pub fn claim_completion(
        &mut self,
        keys: &Keyring,
        loaded: &ReleaseRef,
        expected_generation: u64,
        expected_attempt_id: &str,
        fresh_preferences: Option<UpdatePreferences>,
    ) -> Result<Option<CompletionNotification>, Error> {
        if exists(&self.root.join(JOURNAL))? || exists(&self.root.join(STAGE))? {
            return Err(Error::RecoveryRequired);
        }
        let mut active = self.raw_record()?;
        self.verify_record(&active, keys)?;
        if active.schema != 2
            || active.health != Health::Healthy
            || active.current.as_ref() != Some(loaded)
            || active.generation != expected_generation
            || active.completion_attempt.as_deref() != Some(expected_attempt_id)
        {
            return Err(Error::Conflict);
        }
        if active.completion_claimed {
            return Ok(None);
        }
        let intent = active.intent.as_ref().ok_or(Error::InvalidState)?;
        let notify = intent.trigger == UpdateTrigger::Automatic
            && intent.notify_on_completion
            && fresh_preferences.is_some_and(|p| p.auto_update_notification);
        active.completion_claimed = true;
        self.atomic_json(ACTIVE, &active)?;
        Ok(notify.then(|| CompletionNotification {
            release: loaded.clone(),
        }))
    }

    #[cfg(test)]
    fn mark_healthy(&mut self, keys: &Keyring) -> Result<(), Error> {
        let journal = self.pending_journal(keys)?;
        self.commit_healthy(journal)
    }

    pub fn rollback_previous(&mut self, keys: &Keyring) -> Result<(), Error> {
        if exists(&self.root.join(JOURNAL))? || exists(&self.root.join(STAGE))? {
            return Err(Error::RecoveryRequired);
        }
        let before = self.raw_record()?;
        // The selected previous payload must be sound; a damaged current DLL must not prevent
        // returning to it. Authenticate all history metadata to preserve the replay floor.
        self.verify_record_metadata(&before, keys)?;
        if before.health != Health::Healthy {
            return Err(Error::RecoveryRequired);
        }
        let previous = before.previous.clone().ok_or(Error::NoPreviousRelease)?;
        if self.verify_release(&previous.metadata.release_id, keys)? != previous {
            return Err(Error::InvalidReceipt);
        }
        let after = Record {
            generation: before
                .generation
                .checked_add(1)
                .ok_or(Error::InvalidState)?,
            current: Some(previous),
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
        self.atomic_json(JOURNAL, &j)?;
        self.atomic_json(ACTIVE, &j.after)?;
        self.remove_journal()?;
        Ok(())
    }
}

#[path = "release_prune.rs"]
mod prune;
pub(crate) use prune::Held;
pub use prune::{PruneBudget, PruneReport};

#[path = "release_uninstall.rs"]
mod uninstall;
pub use uninstall::{
    SettledUninstallCompletion, SettledUninstallLimits, SettledUninstallReport,
    finalize_settled_versioned_uninstall, uninstall_settled_versioned,
};

#[path = "release_repair.rs"]
mod repair;
pub use repair::{RepairError, RepairOptions, RepairOutcome, repair_current_release};

#[cfg(test)]
#[path = "release_store_tests.rs"]
mod tests;
