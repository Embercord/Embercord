//! Explicit bounded retention under ReleaseStore's existing writer. No scheduler or worker.
//! GPL-3.0-or-later. One authenticated cleanup intent makes partial deletion retryable.
use super::*;
use sha2::{Digest, Sha256};
use std::io::{Seek, SeekFrom};

pub(super) const INTENT: &str = ".release-prune.json";
pub(super) const INTENT_LIMIT: usize = MAX_ENVELOPE_BYTES * 2 + STATE_LIMIT * 2 + 4096;
const ROLLBACK_PREDECESSORS: u64 = 3;

pub struct PruneBudget {
    pub max_entries: usize,
    /// Bounds signed metadata checks for unreferenced directories during inventory.
    pub max_candidates: usize,
    /// Counts every unlink/rmdir, including cleanup metadata. Range 1..=16.
    pub max_deletions: usize,
    /// Payload bytes rehashed this call; signed metadata has separate fixed bounds.
    pub max_verified_bytes: u64,
}
#[derive(Default, Debug, Eq, PartialEq)]
pub struct PruneReport {
    pub scanned: usize,
    pub candidates: usize,
    pub protected: usize,
    pub retained: usize,
    pub deletions: usize,
    pub removed_releases: usize,
    pub verified_bytes: u64,
    pub resumed: bool,
    pub more_work: bool,
}
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Intent {
    pub(super) schema: u32,
    pub(super) release: ReleaseRef,
    pub(super) envelope: String,
    pub(super) receipt: String,
}

struct HeldRelease {
    names: Vec<String>,
    members: BTreeMap<String, Held>,
    directory: Option<Held>,
}

enum HoldPurpose<'a> {
    Predecessor {
        host: &'a HostContext<'a>,
        runtimes: &'a mut BTreeSet<String>,
    },
    Remove,
    Resume,
}

fn runtime_digest(manifest: &AuthenticatedManifest) -> Result<String, Error> {
    manifest
        .artifacts()
        .find(|artifact| artifact.name == "embercord.dll")
        .map(|artifact| artifact.sha256.to_owned())
        .ok_or(Error::InvalidReceipt)
}

// Internal fixed-member transaction guard, not a public/general file API.
// Cleanup, repair and authenticated bootstrap upgrade mutate only the held object.
pub(crate) struct Held(File);
impl Held {
    pub(crate) fn open(path: &Path, directory: bool, create: bool) -> Result<Self, Error> {
        Self::open_for_replace(path, directory, create, false)
    }
    // A present repair destination permits delete sharing solely for its atomic replacement.
    // Retained write/delete access still refuses loaded images and denies new reader/writer opens.
    pub(crate) fn replacement_target(path: &Path) -> Result<Self, Error> {
        Self::open_for_replace(path, false, false, true)
    }
    fn open_for_replace(
        path: &Path,
        directory: bool,
        create: bool,
        replacement: bool,
    ) -> Result<Self, Error> {
        #[cfg(windows)]
        {
            use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
            use windows_sys::Win32::Storage::FileSystem::*;
            safe_path(path)?;
            let file = File::options()
                .read(true)
                .write(!directory)
                .access_mode(
                    FILE_GENERIC_READ | DELETE | if directory { 0 } else { FILE_GENERIC_WRITE },
                )
                .share_mode(if replacement { FILE_SHARE_DELETE } else { 0 })
                .custom_flags(
                    FILE_FLAG_OPEN_REPARSE_POINT
                        | if directory {
                            FILE_FLAG_BACKUP_SEMANTICS
                        } else {
                            0
                        },
                )
                .create_new(create)
                .open(path)?;
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // Exact generated windows-sys0.61.2 ABI; inspect the same handle later hashed/deleted.
            if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
                return Err(io::Error::last_os_error().into());
            }
            if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
                || (!directory && info.nNumberOfLinks != 1)
            {
                return Err(Error::UnexpectedFiles);
            }
            Ok(Self(file))
        }
        #[cfg(not(windows))]
        {
            let _ = (path, directory, create, replacement);
            Err(Error::UnexpectedFiles)
        }
    }
    pub(crate) fn member(path: &Path) -> Result<Self, Error> {
        Self::open(path, false, false)
    }
    pub(crate) fn bytes(&mut self, limit: usize) -> Result<Vec<u8>, Error> {
        if self.0.metadata()?.len() > limit as u64 {
            return Err(Error::InvalidReceipt);
        }
        self.0.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        (&mut self.0)
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(Error::InvalidReceipt);
        }
        Ok(bytes)
    }
    pub(crate) fn size(&self) -> Result<u64, Error> {
        Ok(self.0.metadata()?.len())
    }
    pub(crate) fn write_new(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.0.write_all(bytes)?;
        self.0.sync_all()?;
        Ok(())
    }
    /// Atomic same-volume fixed-member replacement through the already guarded staged file.
    pub(crate) fn rename_replace(&self, destination: &Path) -> Result<(), Error> {
        self.rename(destination, true)
    }
    /// Move the exact held file only into an absent destination; never replace an arrival.
    pub(crate) fn rename_new(&self, destination: &Path) -> Result<(), Error> {
        self.rename(destination, false)
    }
    fn rename(&self, destination: &Path, replace: bool) -> Result<(), Error> {
        #[cfg(windows)]
        {
            use std::{
                mem::{offset_of, size_of},
                os::windows::{ffi::OsStrExt, io::AsRawHandle},
            };
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_RENAME_INFO, FileRenameInfoEx, SetFileInformationByHandle,
            };
            safe_path(destination)?;
            let name: Vec<u16> = destination.as_os_str().encode_wide().collect();
            let name_bytes = name.len().checked_mul(2).ok_or(Error::InvalidState)?;
            let size = offset_of!(FILE_RENAME_INFO, FileName)
                .checked_add(name_bytes)
                // Win32's pathname conversion also consumes a NUL-terminated FileName.
                // Do not rely on alignment padding: some lengths have no spare zero bytes.
                // FileNameLength below still counts only the actual name, excluding this NUL.
                .and_then(|size| size.checked_add(size_of::<u16>()))
                .ok_or(Error::InvalidState)?;
            let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
            let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
            // WinBase.h (Windows 10 RS1+) defines these FileRenameInfoEx flags. POSIX replacement
            // keeps the guarded old destination object alive while publishing the new object.
            // Classic ReplaceIfExists refuses the deliberately open destination. Never drop its
            // write/delete guard or fall back to an unguarded path rename on unsupported systems.
            const REPLACE_IF_EXISTS: u32 = 0x00000001;
            const POSIX_SEMANTICS: u32 = 0x00000002;
            // Aligned variable-sized FILE_RENAME_INFO using the installed generated ABI.
            unsafe {
                (*info).Anonymous.Flags = if replace {
                    REPLACE_IF_EXISTS | POSIX_SEMANTICS
                } else {
                    0
                };
                (*info).RootDirectory = std::ptr::null_mut();
                (*info).FileNameLength =
                    u32::try_from(name_bytes).map_err(|_| Error::InvalidState)?;
                std::ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    (*info).FileName.as_mut_ptr(),
                    name.len(),
                );
                if SetFileInformationByHandle(
                    self.0.as_raw_handle(),
                    FileRenameInfoEx,
                    info.cast(),
                    u32::try_from(size).map_err(|_| Error::InvalidState)?,
                ) == 0
                {
                    return Err(io::Error::last_os_error().into());
                }
            }
            self.0.sync_all()?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = (destination, replace);
            Err(Error::UnexpectedFiles)
        }
    }
    pub(crate) fn digest(&mut self, size: u64) -> Result<String, Error> {
        if self.0.metadata()?.len() != size {
            return Err(Error::InvalidReceipt);
        }
        self.0.seek(SeekFrom::Start(0))?;
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut remaining = size;
        while remaining != 0 {
            let bound = remaining.min(buffer.len() as u64) as usize;
            let count = self.0.read(&mut buffer[..bound])?;
            if count == 0 {
                return Err(Error::InvalidReceipt);
            }
            hash.update(&buffer[..count]);
            remaining -= count as u64;
        }
        Ok(format!("{:x}", hash.finalize()))
    }
    pub(crate) fn delete(self) -> Result<(), Error> {
        #[cfg(windows)]
        {
            use std::{mem::size_of, os::windows::io::AsRawHandle};
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
            };
            let info = FILE_DISPOSITION_INFO { DeleteFile: true };
            if unsafe {
                SetFileInformationByHandle(
                    self.0.as_raw_handle(),
                    FileDispositionInfo,
                    (&raw const info).cast(),
                    size_of::<FILE_DISPOSITION_INFO>() as u32,
                )
            } == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            drop(self);
            Ok(())
        }
        #[cfg(not(windows))]
        {
            Err(Error::UnexpectedFiles)
        }
    }
}

#[test]
#[cfg(windows)]
fn held_rename_terminates_exact_boundary_name_and_refuses_existing_destination() {
    use std::{
        os::windows::ffi::OsStrExt,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            assert!(self.0.starts_with(std::env::temp_dir()));
            assert!(
                self.0
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("embercord-held-rename-fixture-")
            );
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let fixture = Fixture(std::env::temp_dir().join(format!(
        "embercord-held-rename-fixture-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    fs::create_dir(&fixture.0).unwrap();
    let source = fixture.0.join("source");
    let mut destination = fixture.0.join("exact-destination");
    // At this length the former offset+namebytes allocation had no trailing alignment zero.
    while destination.as_os_str().encode_wide().count() % 4 != 2 {
        destination.as_mut_os_string().push("x");
    }
    fs::write(&source, b"owned source").unwrap();
    let held = Held::member(&source).unwrap();
    held.rename_new(&destination).unwrap();
    drop(held);
    assert!(!source.exists());
    assert_eq!(fs::read(&destination).unwrap(), b"owned source");
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    fs::write(&source, b"second owned source").unwrap();
    let held = Held::member(&source).unwrap();
    assert!(held.rename_new(&destination).is_err());
    drop(held);
    assert_eq!(fs::read(&destination).unwrap(), b"owned source");
    assert_eq!(fs::read(&source).unwrap(), b"second owned source");
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 2);
}

impl ReleaseStore {
    /// Keep references and three intact, distinct signed predecessors in the active channel.
    /// An unsettled store, invalid state/trust or malformed existing cleanup intent fails closed.
    /// Foreign/edited/linked/locked candidates are retained. No root bootstrap/private files move.
    pub fn prune_stale_releases(
        &mut self,
        keys: &Keyring,
        running: &crate::runtime_selection::RunningRelease,
        budget: &PruneBudget,
    ) -> Result<PruneReport, Error> {
        if self.root != running.root() {
            return Err(Error::Conflict);
        }
        // The exact inspected executable and loaded runtime remain held by
        // the health callback. Do not rediscover a newer Phoenix installation.
        self.prune_for_host(keys, running.release(), &running.context(0, false), budget)
    }

    pub(super) fn prune_for_host(
        &mut self,
        keys: &Keyring,
        running: &ReleaseRef,
        host: &HostContext<'_>,
        budget: &PruneBudget,
    ) -> Result<PruneReport, Error> {
        if !keys.is_configured() {
            return Err(release_auth::Error::UnconfiguredTrust.into());
        }
        if !(1..=128).contains(&budget.max_entries)
            || !(1..=4).contains(&budget.max_candidates)
            || !(1..=16).contains(&budget.max_deletions)
            || !(1..=1024 * 1024 * 1024).contains(&budget.max_verified_bytes)
        {
            return Err(Error::InvalidState);
        }
        if exists(&self.root.join(JOURNAL))? || exists(&self.root.join(STAGE))? {
            return Err(Error::RecoveryRequired);
        }
        let record = self.raw_record()?;
        let current = self.verify_record_metadata(&record, keys)?;
        if record.health != Health::Healthy {
            return Err(Error::RecoveryRequired);
        }
        if record.current.as_ref() != Some(running) {
            return Err(Error::Conflict);
        }
        let current = current.ok_or(Error::InvalidState)?;
        current.check_installed_compatibility(host)?;
        let mut report = PruneReport::default();
        let Some(floor) = record.high_water.as_ref() else {
            return Ok(report);
        };
        let protected: BTreeSet<_> = record
            .current
            .iter()
            .chain(record.previous.iter())
            .chain(record.high_water.iter())
            .chain(record.withheld.iter().map(|w| &w.release))
            .map(|r| r.metadata.release_id.as_str())
            .collect();
        let stale = |r: &ReleaseRef| {
            !protected.contains(r.metadata.release_id.as_str())
                && r.metadata.channel == floor.metadata.channel
                && r.metadata.sequence < floor.metadata.sequence
        };
        let intent_path = self.root.join(INTENT);
        let pending = if exists(&intent_path)? {
            let mut held = Held::member(&intent_path)?;
            let intent: Intent = serde_json::from_slice(&held.bytes(INTENT_LIMIT)?)
                .map_err(|_| Error::InvalidState)?;
            if !stale(&intent.release) {
                return Err(Error::Conflict);
            }
            report.resumed = true;
            Some((intent, held))
        } else {
            None
        };
        let pending_release = pending.as_ref().map(|(intent, _)| &intent.release);
        let Some(oldest) = floor
            .metadata
            .sequence
            .checked_sub(ROLLBACK_PREDECESSORS)
            .filter(|&sequence| sequence != 0 && record.current.as_ref() == Some(floor))
        else {
            report.retained += usize::from(pending.is_some());
            report.more_work = pending.is_some();
            return Ok(report);
        };
        if pending_release.is_some_and(|release| release.metadata.sequence >= oldest) {
            // An intent written before retention was enforced may already have removed files.
            // Preserve its evidence and all remaining members of a protected predecessor.
            report.retained += 1;
            report.more_work = true;
            return Ok(report);
        }

        let releases = self.root.join("releases");
        safe_path(&releases)?;
        let previous = record.previous.as_ref().filter(|release| {
            (oldest..floor.metadata.sequence).contains(&release.metadata.sequence)
        });
        let mut predecessors = BTreeMap::new();
        let mut ambiguous = false;
        let mut candidates = Vec::new();
        for entry in fs::read_dir(releases)? {
            if report.scanned == budget.max_entries {
                report.more_work = true;
                return Ok(report);
            }
            report.scanned += 1;
            let entry = entry?;
            let Some(id) = entry
                .file_name()
                .to_str()
                .filter(|id| hex64(id))
                .map(str::to_owned)
            else {
                report.retained += 1;
                continue;
            };
            let referenced = protected.contains(id.as_str());
            if referenced {
                report.protected += 1;
                if previous.is_none_or(|release| release.metadata.release_id != id) {
                    continue;
                }
            } else if pending_release.is_some_and(|release| release.metadata.release_id == id) {
                continue;
            } else {
                if report.candidates == budget.max_candidates {
                    report.more_work = true;
                    return Ok(report);
                }
                report.candidates += 1;
            }
            let Ok(intent) = self.read_prune_intent(&entry.path(), &id, keys) else {
                report.retained += 1;
                continue;
            };
            if referenced && previous != Some(&intent.release) {
                return Err(Error::Conflict);
            }
            let metadata = &intent.release.metadata;
            if metadata.channel == floor.metadata.channel
                && (oldest..floor.metadata.sequence).contains(&metadata.sequence)
            {
                ambiguous |= predecessors.insert(metadata.sequence, intent).is_some();
                if !referenced {
                    report.protected += 1;
                }
            } else if stale(&intent.release) {
                candidates.push(intent);
            } else {
                report.retained += 1;
            }
        }
        if candidates.is_empty() && pending.is_none() {
            return Ok(report);
        }

        // Count only signed predecessors usable by this exact Phoenix and
        // bootstrap. Publisher withdrawal and account eligibility remain a
        // separate decision when offering a rollback.
        let mut later_version = floor.metadata.version;
        let mut verified = Vec::new();
        let mut runtimes = BTreeSet::from([runtime_digest(&current)?]);
        if !ambiguous && predecessors.len() as u64 == ROLLBACK_PREDECESSORS {
            for intent in predecessors.values().rev() {
                let metadata = &intent.release.metadata;
                if metadata.version >= later_version
                    || !(metadata.settings_read_min..=metadata.settings_read_max)
                        .contains(&floor.metadata.settings_write)
                {
                    break;
                }
                let Ok(members) = self.hold_release(
                    keys,
                    intent,
                    HoldPurpose::Predecessor {
                        host,
                        runtimes: &mut runtimes,
                    },
                    budget,
                    &mut report,
                ) else {
                    break;
                };
                verified.push(members);
                later_version = metadata.version;
            }
        }
        if verified.len() as u64 != ROLLBACK_PREDECESSORS {
            report.retained += candidates.len() + usize::from(pending.is_some());
            report.more_work |= pending.is_some();
            return Ok(report);
        }

        if let Some((intent, held)) = pending {
            if self
                .drain_prune(keys, &intent, Some(held), budget, &mut report)
                .is_err()
            {
                report.retained += 1;
            }
            report.more_work |= exists(&intent_path)?;
            return Ok(report);
        }

        for intent in candidates {
            if report.deletions == budget.max_deletions {
                report.more_work = true;
                break;
            }
            if self
                .drain_prune(keys, &intent, None, budget, &mut report)
                .is_err()
            {
                report.retained += 1;
            }
            if exists(&intent_path)? {
                report.more_work = true;
                break;
            }
        }
        Ok(report)
    }

    fn read_prune_intent(&self, path: &Path, id: &str, keys: &Keyring) -> Result<Intent, Error> {
        let (receipt, _) = self.signed_receipt(path, id, keys)?;
        Ok(Intent {
            schema: 1,
            release: receipt.release,
            envelope: String::from_utf8(read_plain(&path.join(ENVELOPE), MAX_ENVELOPE_BYTES)?)
                .map_err(|_| Error::InvalidReceipt)?,
            receipt: String::from_utf8(read_plain(&path.join(RECEIPT), STATE_LIMIT)?)
                .map_err(|_| Error::InvalidReceipt)?,
        })
    }

    fn hold_release(
        &self,
        keys: &Keyring,
        intent: &Intent,
        purpose: HoldPurpose<'_>,
        budget: &PruneBudget,
        report: &mut PruneReport,
    ) -> Result<HeldRelease, Error> {
        if intent.schema != 1
            || !valid_ref(&intent.release)
            || intent.receipt.len() > STATE_LIMIT
            || intent.envelope.len() > MAX_ENVELOPE_BYTES
        {
            return Err(Error::InvalidState);
        }
        let receipt: Receipt =
            serde_json::from_str(&intent.receipt).map_err(|_| Error::InvalidReceipt)?;
        let manifest = keys.verify(intent.envelope.as_bytes())?;
        if receipt.schema != 1
            || receipt.release != intent.release
            || reference(&manifest) != intent.release
        {
            return Err(Error::InvalidReceipt);
        }
        let complete = !matches!(purpose, HoldPurpose::Resume);
        if let HoldPurpose::Predecessor { host, runtimes } = purpose {
            // Unlisted hosts may run, but pruning stays conservative: only a release whose
            // signed tested-builds list names this host counts as a rollback predecessor.
            if !manifest.check_installed_compatibility(host)?.tested_host {
                return Err(crate::release_manifest::Error::WrongPhoenixBuild.into());
            }
            // Until separate publisher build identities exist, two signed
            // labels on the same runtime cannot justify deleting a fallback.
            if !runtimes.insert(runtime_digest(&manifest)?) {
                return Err(Error::Conflict);
            }
        }
        let artifacts = manifest.artifacts().collect::<Vec<_>>();
        if receipt.files.len() != artifacts.len() {
            return Err(Error::InvalidReceipt);
        }
        let mut names = Vec::new();
        for a in &artifacts {
            let matches = receipt
                .files
                .iter()
                .filter(|f| f.name == a.name)
                .collect::<Vec<_>>();
            if matches.len() != 1 || matches[0].size != a.size || matches[0].sha256 != a.sha256 {
                return Err(Error::InvalidReceipt);
            }
            names.push(a.name.to_owned());
        }
        names.extend([RECEIPT.to_owned(), ENVELOPE.to_owned()]);
        let dir = self
            .root
            .join("releases")
            .join(&intent.release.metadata.release_id);
        safe_path(&dir)?;
        let dir_exists = exists(&dir)?;
        let mut members = BTreeMap::new();
        if dir_exists {
            for entry in fs::read_dir(&dir)? {
                if members.len() == names.len() {
                    return Err(Error::UnexpectedFiles);
                }
                let entry = entry?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| Error::UnexpectedFiles)?;
                if !names.contains(&name) {
                    return Err(Error::UnexpectedFiles);
                }
                members.insert(name, Held::member(&entry.path())?);
            }
        }
        // read_dir's temporary directory handle has closed before acquiring this exclusive guard.
        let held_dir = if dir_exists {
            Some(Held::open(&dir, true, false)?)
        } else {
            None
        };
        if complete && members.len() != names.len() {
            return Err(Error::UnexpectedFiles);
        }
        // Every surviving signed member must still match before the first mutation this call.
        for a in &artifacts {
            if let Some(held) = members.get_mut(a.name) {
                let total = report
                    .verified_bytes
                    .checked_add(a.size)
                    .ok_or(Error::InvalidState)?;
                if total > budget.max_verified_bytes {
                    report.more_work = true;
                    return Err(Error::InvalidState);
                }
                report.verified_bytes = total;
                if held.digest(a.size)? != a.sha256 {
                    return Err(Error::InvalidReceipt);
                }
            }
        }
        for (name, expected) in [
            (RECEIPT, intent.receipt.as_bytes()),
            (ENVELOPE, intent.envelope.as_bytes()),
        ] {
            if let Some(held) = members.get_mut(name)
                && held.bytes(expected.len())? != expected
            {
                return Err(Error::InvalidReceipt);
            }
        }
        Ok(HeldRelease {
            names,
            members,
            directory: held_dir,
        })
    }

    pub(super) fn drain_prune(
        &self,
        keys: &Keyring,
        intent: &Intent,
        held_intent: Option<Held>,
        budget: &PruneBudget,
        report: &mut PruneReport,
    ) -> Result<(), Error> {
        let purpose = if held_intent.is_some() {
            HoldPurpose::Resume
        } else {
            HoldPurpose::Remove
        };
        let HeldRelease {
            names,
            mut members,
            directory,
        } = self.hold_release(keys, intent, purpose, budget, report)?;
        let intent_path = self.root.join(INTENT);
        let held_intent = if let Some(held) = held_intent {
            held
        } else {
            let bytes = serde_json::to_vec(intent).map_err(|_| Error::InvalidState)?;
            if bytes.len() > INTENT_LIMIT {
                return Err(Error::InvalidState);
            }
            let mut held = Held::open(&intent_path, false, true)?;
            held.0.write_all(&bytes)?;
            held.0.sync_all()?;
            held
        };
        for name in names {
            if let Some(held) = members.remove(&name) {
                if report.deletions == budget.max_deletions {
                    report.more_work = true;
                    return Ok(());
                }
                held.delete()?;
                report.deletions += 1;
            }
        }
        if let Some(held) = directory {
            if report.deletions == budget.max_deletions {
                report.more_work = true;
                return Ok(());
            }
            held.delete()?;
            report.deletions += 1;
            report.removed_releases += 1;
        }
        if report.deletions == budget.max_deletions {
            report.more_work = true;
            return Ok(());
        }
        held_intent.delete()?;
        report.deletions += 1;
        Ok(())
    }
}
