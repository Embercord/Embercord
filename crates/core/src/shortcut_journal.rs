//! Private shortcut journal and the narrow guard around Phoenix's native SendTo rewrite.
//! No Shell/COM calls, directory scans, timers or workers. Callers supply known-folder paths.
#![cfg(windows)]

use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf, Prefix},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_LINK: usize = 1024 * 1024;
const MAX_JOURNAL: usize = 8 * 1024 * 1024;
pub const LEGACY_SEND_TO_LINK: &str = "Discord Phoenix.lnk";
pub const OFFICIAL_SEND_TO_LINK: &str = "Discord.lnk";
pub const SHARE_FILES_ARGUMENT: &str = "--share-files";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub path: PathBuf,
    pub original_sha256: Option<String>,
    pub managed_sha256: String,
    pub arguments: Vec<u16>,
    pub remove_on_uninstall: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub schema_version: u32,
    pub launcher: PathBuf,
    pub records: Vec<Record>,
}

fn failure(kind: io::ErrorKind, message: &'static str) -> io::Error {
    io::Error::new(kind, message)
}

/// Pure lexical identity; never resolves an untrusted path.
pub fn path_key(path: &Path) -> Vec<u16> {
    let units: Vec<_> = path.as_os_str().encode_wide().collect();
    let units = units.strip_prefix(&[92, 92, 63, 92]).unwrap_or(&units);
    units
        .iter()
        .map(|unit| match unit {
            65..=90 => unit + 32,
            47 => 92,
            _ => *unit,
        })
        .collect()
}
pub fn local_normalized(path: &Path) -> bool {
    if !path.is_absolute()
        || !matches!(path.components().next(), Some(Component::Prefix(prefix))
        if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    {
        return false;
    }
    let units: Vec<_> = path.as_os_str().encode_wide().take(32768).collect();
    if units.len() > 32767
        || units.contains(&0)
        || units
            .split(|unit| matches!(unit, 47 | 92))
            .any(|part| part == [46] || part == [46, 46])
    {
        return false;
    }
    path.components().all(|part| match part {
        Component::Prefix(_) | Component::RootDir => true,
        Component::Normal(name) => {
            let value: Vec<_> = name.encode_wide().collect();
            !value.contains(&58) && !matches!(value.last(), Some(32 | 46))
        }
        _ => false,
    })
}
pub fn plain(path: &Path) -> io::Result<()> {
    if !local_normalized(path) {
        return Err(failure(
            io::ErrorKind::InvalidInput,
            "Shortcut paths must be normalized local drive paths.",
        ));
    }
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata.file_attributes() & 0x400 != 0 => {
                return Err(failure(
                    io::ErrorKind::InvalidInput,
                    "Shortcut reparse paths are not changed.",
                ));
            }
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(_) => {
                return Err(failure(
                    io::ErrorKind::PermissionDenied,
                    "Could not validate a shortcut path.",
                ));
            }
        }
    }
    Ok(())
}
pub fn read_optional(path: &Path, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(failure(
                error.kind(),
                "Could not read shortcut recovery data.",
            ));
        }
    };
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| failure(error.kind(), "Could not read shortcut recovery data."))?;
    if bytes.len() > limit {
        return Err(failure(
            io::ErrorKind::InvalidData,
            "Shortcut recovery data exceeds its size limit.",
        ));
    }
    Ok(Some(bytes))
}

/// Same checked byte replacement used by Setup and the causal runtime guard. It detects edits
/// before staging and immediately before rename; it is not a filesystem CAS against external editors.
pub fn replace_checked(path: &Path, before: Option<&[u8]>, after: Option<&[u8]>) -> io::Result<()> {
    plain(path)?;
    if before.is_some_and(|bytes| bytes.len() > MAX_JOURNAL)
        || after.is_some_and(|bytes| bytes.len() > MAX_JOURNAL)
    {
        return Err(failure(
            io::ErrorKind::InvalidData,
            "Shortcut recovery data exceeds its size limit.",
        ));
    }
    if read_optional(path, MAX_JOURNAL)?.as_deref() != before {
        return Err(failure(
            io::ErrorKind::WouldBlock,
            "A shortcut changed during reconciliation; it was kept.",
        ));
    }
    let Some(bytes) = after else {
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(failure(
                error.kind(),
                "Could not remove an unchanged managed shortcut.",
            )),
        };
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = path.with_file_name(format!(
        ".embercord-shortcut-{}-{nonce}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| failure(error.kind(), "Could not stage shortcut recovery data."))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written
        .map_err(|error| failure(error.kind(), "Could not write shortcut recovery data."))
        .and_then(|()| {
            if read_optional(path, MAX_JOURNAL)?.as_deref() != before {
                return Err(failure(
                    io::ErrorKind::WouldBlock,
                    "A shortcut changed during reconciliation; it was kept.",
                ));
            }
            fs::rename(&temporary, path)
                .map_err(|error| failure(error.kind(), "Could not replace shortcut recovery data."))
        });
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

#[derive(Clone)]
pub struct SendToPaths {
    pub journal: PathBuf,
    pub link: PathBuf,
    pub launcher: PathBuf,
}
pub struct SendToGuard {
    paths: SendToPaths,
    journal_sha256: String,
    before: Option<Vec<u8>>,
    was_managed: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendToOutcome {
    Unchanged,
    RestoredManaged,
    PreservedUserEdit,
    PreservedDeletion,
}

fn validate_paths(paths: &SendToPaths) -> io::Result<()> {
    // All caller-supplied paths must pass pure local/name checks before any filesystem query.
    if [&paths.journal, &paths.link, &paths.launcher]
        .iter()
        .any(|path| !local_normalized(path))
        || paths
            .journal
            .file_name()
            .is_none_or(|name| name != "journal.json")
        || paths
            .journal
            .parent()
            .and_then(Path::file_name)
            .is_none_or(|name| name != "shortcut-backups")
        || paths
            .journal
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .is_none_or(|name| name != "Embercord")
        || paths
            .link
            .file_name()
            .is_none_or(|name| name != LEGACY_SEND_TO_LINK && name != OFFICIAL_SEND_TO_LINK)
        || paths
            .link
            .parent()
            .and_then(Path::file_name)
            .is_none_or(|name| name != "SendTo")
        || paths
            .launcher
            .file_name()
            .is_none_or(|name| name != "Embercord.exe")
        || paths
            .launcher
            .parent()
            .and_then(Path::file_name)
            .is_none_or(|name| name != "Embercord")
    {
        return Err(failure(
            io::ErrorKind::InvalidInput,
            "Native SendTo guard paths are outside its narrow scope.",
        ));
    }
    plain(&paths.journal)?;
    plain(&paths.link)?;
    plain(&paths.launcher)
}
fn lock(paths: &SendToPaths) -> io::Result<File> {
    let parent = paths.journal.parent().ok_or_else(|| {
        failure(
            io::ErrorKind::InvalidInput,
            "Shortcut journal has no parent.",
        )
    })?;
    let path = parent.join(".lock");
    plain(&path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|error| failure(error.kind(), "Could not open the shortcut recovery lock."))?;
    file.try_lock().map_err(|_| {
        failure(
            io::ErrorKind::WouldBlock,
            "Shortcut reconciliation is already in progress.",
        )
    })?;
    Ok(file)
}
impl SendToGuard {
    /// Call synchronously before the validated native SendTo writer. No lock or native borrow
    /// escapes capture. No installed journal/record means the native baseline remains untouched.
    pub fn capture(paths: &SendToPaths) -> io::Result<Option<Self>> {
        validate_paths(paths)?;
        if read_optional(&paths.journal, MAX_JOURNAL)?.is_none() {
            return Ok(None);
        }
        let _lock = lock(paths)?;
        let Some(raw) = read_optional(&paths.journal, MAX_JOURNAL)? else {
            return Ok(None);
        };
        let journal: Journal = serde_json::from_slice(&raw).map_err(|_| {
            failure(
                io::ErrorKind::InvalidData,
                "Shortcut recovery journal is invalid.",
            )
        })?;
        if journal.schema_version != 1
            || journal.records.len() > 512
            || !local_normalized(&journal.launcher)
            || path_key(&journal.launcher) != path_key(&paths.launcher)
        {
            return Err(failure(
                io::ErrorKind::InvalidData,
                "Shortcut recovery journal does not match this installation.",
            ));
        }
        let mut matching = journal
            .records
            .iter()
            .filter(|record| path_key(&record.path) == path_key(&paths.link));
        let Some(record) = matching.next() else {
            return Ok(None);
        };
        let hash_ok =
            |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
        let send_to_argument = record
            .arguments
            .strip_prefix(&[34])
            .and_then(|argument| argument.strip_suffix(&[34]))
            .unwrap_or(&record.arguments);
        if matching.next().is_some()
            || !local_normalized(&record.path)
            || record.remove_on_uninstall
            || !hash_ok(&record.managed_sha256)
            || record
                .original_sha256
                .as_ref()
                .is_some_and(|value| !hash_ok(value))
            || record.arguments.len() > 32767
            || record.arguments.contains(&0)
            || (paths
                .link
                .file_name()
                .is_some_and(|name| name == OFFICIAL_SEND_TO_LINK)
                && !send_to_argument
                    .iter()
                    .copied()
                    .eq(SHARE_FILES_ARGUMENT.encode_utf16()))
        {
            return Err(failure(
                io::ErrorKind::InvalidData,
                "Native SendTo recovery record is invalid.",
            ));
        }
        let before = read_optional(&paths.link, MAX_LINK)?;
        let was_managed = before
            .as_ref()
            .is_some_and(|bytes| crate::install::sha256(bytes) == record.managed_sha256);
        Ok(Some(Self {
            paths: paths.clone(),
            journal_sha256: crate::install::sha256(&raw),
            before,
            was_managed,
        }))
    }
    /// Invoke only immediately after that exact native worker call returns. Its causal output
    /// is snapshotted and checked again before replacement. Preserve preexisting edits/deletion;
    /// never adopt them into the journal or hold a file lock across the original native call.
    pub fn restore_after_native_write(self) -> io::Result<SendToOutcome> {
        validate_paths(&self.paths)?;
        let _lock = lock(&self.paths)?;
        let raw = read_optional(&self.paths.journal, MAX_JOURNAL)?.ok_or_else(|| {
            failure(
                io::ErrorKind::WouldBlock,
                "Shortcut recovery journal changed during native startup.",
            )
        })?;
        if crate::install::sha256(&raw) != self.journal_sha256 {
            return Err(failure(
                io::ErrorKind::WouldBlock,
                "Shortcut recovery journal changed during native startup.",
            ));
        }
        let after = read_optional(&self.paths.link, MAX_LINK)?;
        if after == self.before || after.is_none() {
            return Ok(SendToOutcome::Unchanged);
        }
        replace_checked(&self.paths.link, after.as_deref(), self.before.as_deref())?;
        Ok(if self.before.is_none() {
            SendToOutcome::PreservedDeletion
        } else if self.was_managed {
            SendToOutcome::RestoredManaged
        } else {
            SendToOutcome::PreservedUserEdit
        })
    }
}
