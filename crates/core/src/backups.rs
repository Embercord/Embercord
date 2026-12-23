//! Settings backup scopes and file transactions. No UI, network, account or package operations.
use crate::{Profile, import_vencord_bytes, platform_settings};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

// All Rust Profile saves use this short file-commit section and the per-profile OS lock below.
// The process mutex queues local writes; the OS lock rejects competing processes immediately.
static PROFILE_WRITES: Mutex<()> = Mutex::new(());
static DATA_WRITES: Mutex<()> = Mutex::new(());

pub struct ImportRevision {
    memory: [u8; 32],
    disk: Option<[u8; 32]>,
}

fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
#[derive(Debug)]
struct ProfileChanged;

impl std::fmt::Display for ProfileChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("settings changed; refresh or restart before retrying the import")
    }
}

impl std::error::Error for ProfileChanged {}

/// A stale snapshot needs a reload. Retrying just the write can only help with a busy file.
pub fn profile_changed(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<ProfileChanged>())
}

fn conflict() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, ProfileChanged)
}
fn disk_state(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match read_import(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Capture before opening a message-pumping dialog. A stale APP must not silently replace a newer
/// saved profile even when that disk update happened before the dialog was opened.
pub fn capture_import_revision(
    current: &Profile,
    profile_path: &Path,
) -> io::Result<ImportRevision> {
    let memory = fingerprint(&current.to_private_bytes()?);
    let disk = disk_state(profile_path)?;
    let saved = match &disk {
        Some(bytes) => Profile::from_private_bytes(bytes)?,
        None => Profile::default(),
    };
    if saved != *current {
        return Err(conflict());
    }
    Ok(ImportRevision {
        memory,
        disk: disk.as_ref().map(|bytes| fingerprint(bytes)),
    })
}

fn verify_disk(revision: &ImportRevision, profile_path: &Path) -> io::Result<()> {
    if disk_state(profile_path)?
        .as_ref()
        .map(|bytes| fingerprint(bytes))
        != revision.disk
    {
        return Err(conflict());
    }
    Ok(())
}

fn profile_lock_path(path: &Path) -> io::Result<PathBuf> {
    let filename = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "profile has no filename"))?;
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(filename);
    lock_name.push(".embercord-lock");
    Ok(path.with_file_name(lock_name))
}
fn lock_profile(path: &Path) -> io::Result<fs::File> {
    create_profile_parent(path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(profile_lock_path(path)?)?;
    file.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => io::Error::new(
            io::ErrorKind::WouldBlock,
            "another process is writing settings; retry shortly",
        ),
        fs::TryLockError::Error(error) => error,
    })?;
    // Keep the empty coordination file: unlinking it would permit locks on different file objects.
    // Dropping this handle releases the OS lock, including automatically on a process crash.
    Ok(file)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportScope {
    /// Every current Profile setting, unknown extension and exact saved QuickCSS.
    PrivateSettings,
    /// Source {settings,quickCss}; does not carry private Embercord-only root extensions.
    VencordCompatible,
    /// Requested enabled states only; no option values, globals, CSS or private extensions.
    ShareableSwitches,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportKind {
    /// Replace the complete settings profile. File/package/DataStore data is outside this format.
    PrivateSettings,
    /// Replace matching plugin/global values, retaining unrelated destination entries.
    VencordSettings,
    /// Same matching-values merge, but CSS is absent and therefore retained.
    VencordBareSettings,
}

pub struct PreparedImport {
    pub profile: Profile,
    pub kind: ImportKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormatError {
    Ambiguous,
    Unsupported,
}

impl ImportFormatError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Ambiguous => {
                "The settings format is ambiguous. Export a new Embercord private settings backup, or remove private profile fields from the Vencord backup before importing. Existing settings were kept."
            }
            Self::Unsupported => {
                "This Embercord backup format is unsupported. Use a compatible installer or export a new private settings backup. Existing settings were kept."
            }
        }
    }
}

impl std::fmt::Display for ImportFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ImportFormatError {}

/// Only our static format diagnostics may reach UI text; other I/O errors can contain paths.
pub fn import_format_error_message(error: &io::Error) -> Option<&'static str> {
    error
        .get_ref()?
        .downcast_ref::<ImportFormatError>()
        .map(|error| error.message())
}

const BACKUP_FORMAT_KEY: &str = "embercord_backup_format";
const PRIVATE_BACKUP_FORMAT: &str = "private-settings-v1";

fn private_backup_bytes(profile: &Profile) -> io::Result<Vec<u8>> {
    let profile = platform_settings::parse_object(&profile.to_private_bytes()?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    // Keep format metadata outside the Profile so every private extension, including one
    // with the same name as our marker, retains its original value inside the payload.
    let envelope = serde_json::json!({
        "embercord_backup_format": PRIVATE_BACKUP_FORMAT,
        "profile": profile,
    });
    platform_settings::encode(&envelope)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// UI mutations are provisional until persisted. On failure restore the caller's last committed
/// snapshot; publishing callbacks belong after this succeeds, never before the filesystem call.
pub fn commit_preference_change(
    pending: &mut Profile,
    committed: &mut Profile,
    path: &Path,
) -> io::Result<()> {
    let result = (|| {
        let revision = capture_import_revision(committed, path)?;
        // This is already a typed Profile edit, not an external backup whose format needs
        // guessing. Private extension names must not make an ordinary settings save ambiguous.
        commit_profile_if_unchanged(committed, pending, path, &revision)
    })();
    match result {
        Ok(()) => {
            *committed = pending.clone();
            Ok(())
        }
        Err(error) => {
            *pending = committed.clone();
            Err(error)
        }
    }
}

pub fn export_bytes(profile: &Profile, scope: ExportScope) -> io::Result<Vec<u8>> {
    match scope {
        ExportScope::PrivateSettings => private_backup_bytes(profile),
        ExportScope::VencordCompatible => profile
            .vencord_backup_bytes()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        ExportScope::ShareableSwitches => private_backup_bytes(&profile.shareable_preferences()),
    }
}

pub fn prepare_import(current: &Profile, bytes: &[u8]) -> io::Result<PreparedImport> {
    let mut object = platform_settings::parse_object(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if let Some(marker) = object.get(BACKUP_FORMAT_KEY) {
        if marker.as_str() != Some(PRIVATE_BACKUP_FORMAT)
            || object.len() != 2
            || !object.contains_key("profile")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                ImportFormatError::Unsupported,
            ));
        }
        let payload = platform_settings::encode(&object.remove("profile").unwrap())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        return Ok(PreparedImport {
            profile: Profile::from_private_bytes(&payload)?,
            kind: ImportKind::PrivateSettings,
        });
    }
    let wrapped = object.contains_key("settings") && object.contains_key("quickCss");
    if object.contains_key("schema_version") {
        let private = Profile::from_private_bytes(bytes);
        if !wrapped {
            // Preserve legacy raw Profile restores, including unsupported-version refusal.
            return private.map(|profile| PreparedImport {
                profile,
                kind: ImportKind::PrivateSettings,
            });
        }
        if let Ok(profile) = private {
            if platform_settings::VencordDocument::from_bytes(bytes).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    ImportFormatError::Ambiguous,
                ));
            }
            return Ok(PreparedImport {
                profile,
                kind: ImportKind::PrivateSettings,
            });
        }
        // A source envelope may retain schema_version/plugins as arbitrary extensions.
        // A failed private decode must not prevent that valid source-format merge.
    }
    let mut profile = current.clone();
    import_vencord_bytes(bytes, &mut profile)?;
    Ok(PreparedImport {
        profile,
        kind: if wrapped {
            ImportKind::VencordSettings
        } else {
            ImportKind::VencordBareSettings
        },
    })
}

/// Publish the new in-memory snapshot only after this function has persisted it successfully.
pub fn commit_import(
    current: &Profile,
    bytes: &[u8],
    profile_path: &Path,
) -> io::Result<PreparedImport> {
    let revision = capture_import_revision(current, profile_path)?;
    commit_import_if_unchanged(current, bytes, profile_path, &revision)
}

/// Caller supplies its latest in-memory profile while holding its own state lock. Changes during
/// file selection abort, including source merges, instead of overwriting a later user edit.
pub fn commit_import_if_unchanged(
    current: &Profile,
    bytes: &[u8],
    profile_path: &Path,
    revision: &ImportRevision,
) -> io::Result<PreparedImport> {
    let prepared = prepare_import(current, bytes)?;
    commit_profile_if_unchanged(current, &prepared.profile, profile_path, revision)?;
    Ok(prepared)
}

fn commit_profile_if_unchanged(
    current: &Profile,
    pending: &Profile,
    profile_path: &Path,
    revision: &ImportRevision,
) -> io::Result<()> {
    if fingerprint(&current.to_private_bytes()?) != revision.memory {
        return Err(conflict());
    }
    let _write = PROFILE_WRITES
        .lock()
        .map_err(|_| io::Error::other("settings write lock is poisoned"))?;
    let _file_lock = lock_profile(profile_path)?;
    verify_disk(revision, profile_path)?;
    let encoded = pending.to_private_bytes()?;
    create_profile_parent(profile_path)?;
    write_export_checked(profile_path, &encoded, || {
        verify_disk(revision, profile_path)
    })?;
    Ok(())
}

fn create_profile_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "profile has no parent"))?;
    fs::create_dir_all(parent)
}

pub(super) fn with_profile_write_lock<T>(
    path: &Path,
    commit: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let _write = PROFILE_WRITES
        .lock()
        .map_err(|_| io::Error::other("settings write lock is poisoned"))?;
    let _file_lock = lock_profile(path)?;
    commit()
}

pub(crate) fn save_profile_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    with_profile_write_lock(path, || write_export(path, bytes))
}

/// Atomic storage for serialized plugin data, including arrays and scalars.
pub(crate) fn save_plugin_data_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // Background plugin records must not block unrelated settings autosaves.
    let _write = DATA_WRITES
        .lock()
        .map_err(|_| io::Error::other("private data write lock is poisoned"))?;
    let _file_lock = lock_profile(path)?;
    replace_bytes_checked(path, bytes, || Ok(()))
}

pub(crate) fn private_data_snapshot(path: &Path, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    crate::install::safe_path(path)?;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private data has an invalid type or size",
        ));
    }
    // Include one growth-detection byte beyond the observed file size.
    let limit = metadata
        .len()
        .checked_add(1)
        .and_then(|size| usize::try_from(size).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "plugin data size is unsupported",
            )
        })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(limit)
        .map_err(|_| io::Error::other("plugin data exceeds available memory"))?;
    file.take(limit as u64).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "plugin data changed; retry update",
        ));
    }
    Ok(Some(bytes))
}

/// Serialize one raw private-record read/modify/write with the same locks as set/initialize.
/// Missing data is `None`; bytes are not interpreted or normalized. Callback failure stages
/// nothing, and its result is published only after the atomic commit succeeds. The callback
/// must not reenter any plugin-data mutation: DATA_WRITES is held for its complete execution.
pub(crate) fn update_plugin_data_bytes<T>(
    path: &Path,
    max_bytes: usize,
    update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
) -> io::Result<T> {
    update_private_record(path, max_bytes, |previous| {
        let (bytes, result) = update(previous)?;
        Ok((Some(bytes), result))
    })
}

/// Atomically replace one bounded private record when the callback supplies bytes.
pub(crate) fn update_private_record<T>(
    path: &Path,
    max_bytes: usize,
    update: impl FnOnce(Option<&[u8]>) -> io::Result<(Option<Vec<u8>>, T)>,
) -> io::Result<T> {
    crate::install::safe_path(path)?;
    crate::install::safe_path(&profile_lock_path(path)?)?;
    let _write = DATA_WRITES
        .lock()
        .map_err(|_| io::Error::other("private data write lock is poisoned"))?;
    let _file_lock = lock_profile(path)?;
    let previous = private_data_snapshot(path, max_bytes)?;
    let (bytes, result) = update(previous.as_deref())?;
    if let Some(bytes) = bytes {
        if bytes.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "private data is too large",
            ));
        }
        replace_bytes_checked(path, &bytes, || {
            // Preserve a disk edit from a writer that ignored the shared locks.
            if private_data_snapshot(path, max_bytes)? != previous {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "private data changed; retry update",
                ));
            }
            Ok(())
        })?;
    }
    Ok(result)
}

/// Initialize one private plugin record exactly once. A hard-link commit makes the final
/// destination creation atomic and fails if another writer or existing value occupies the key.
pub(crate) fn initialize_plugin_data_bytes_if_absent(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let _write = DATA_WRITES
        .lock()
        .map_err(|_| io::Error::other("private data write lock is poisoned"))?;
    let _file_lock = lock_profile(path)?;
    create_profile_parent(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "plugin data already exists",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    create_bytes_checked(path, bytes, || Ok(()))
}

pub fn read_import(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take((platform_settings::MAX_DOCUMENT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > platform_settings::MAX_DOCUMENT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            platform_settings::SettingsError::TooLarge,
        ));
    }
    Ok(bytes)
}

/// Keep export destinations distinct from the live private profile. Canonicalization handles
/// ordinary relative/case/symlink aliases of existing files; the dialog selects a separate file.
pub fn ensure_export_destination(destination: &Path, profile_path: &Path) -> io::Result<()> {
    if destination == profile_path
        || (destination.exists()
            && profile_path.exists()
            && fs::canonicalize(destination)? == fs::canonicalize(profile_path)?)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "choose a backup file outside the active settings file",
        ));
    }
    Ok(())
}

/// Writes only a uniquely created sibling temporary file, then atomically replaces the selected
/// destination. A failed write/rename never truncates the existing backup or touches other files.
pub fn write_export(destination: &Path, bytes: &[u8]) -> io::Result<()> {
    write_export_checked(destination, bytes, || Ok(()))
}

fn write_export_checked(
    destination: &Path,
    bytes: &[u8],
    before_replace: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if bytes.len() > platform_settings::MAX_DOCUMENT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            platform_settings::SettingsError::TooLarge,
        ));
    }
    // Validate before creating any file; export callers cannot accidentally write invalid JSON.
    platform_settings::parse_object(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    replace_bytes_checked(destination, bytes, before_replace)
}

fn replace_bytes_checked(
    destination: &Path,
    bytes: &[u8],
    before_replace: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    stage_bytes_checked(
        destination,
        bytes,
        before_replace,
        false,
        |source, destination| fs::rename(source, destination),
    )
}

fn create_bytes_checked(
    destination: &Path,
    bytes: &[u8],
    before_create: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    stage_bytes_checked(
        destination,
        bytes,
        before_create,
        true,
        |source, destination| fs::hard_link(source, destination),
    )
}

fn stage_bytes_checked(
    destination: &Path,
    bytes: &[u8],
    before_commit: impl FnOnce() -> io::Result<()>,
    commit_keeps_staging: bool,
    commit: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let filename = destination.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "backup destination has no filename",
        )
    })?;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut temporary: Option<(PathBuf, fs::File)> = None;
    for _ in 0..16 {
        let mut name = std::ffi::OsString::from(".");
        name.push(filename);
        name.push(format!(
            ".embercord-{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let path = parent.join(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                temporary = Some((path, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let (path, mut file) = temporary.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a unique backup staging file",
        )
    })?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()
    })();
    drop(file);
    let result = result
        .and_then(|()| before_commit())
        .and_then(|()| commit(&path, destination));
    if result.is_err() || commit_keeps_staging {
        let _ = fs::remove_file(path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_plugin_update_preserves_disk_edit_made_during_callback() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "embercord-plugin-update-conflict-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("notifications.json");
        let original = br#"["stored"]"#;
        let foreign = br#"[{"text":"foreign\uD800"}]"#;
        save_plugin_data_bytes(&path, original).unwrap();
        let mut callback_count = 0;
        let result = update_plugin_data_bytes(&path, usize::MAX, |current| {
            callback_count += 1;
            assert_eq!(current, Some(original.as_slice()));
            // This deliberately ignores the coordination lock, as an external editor can.
            fs::write(&path, foreign)?;
            Ok((br#"["must not commit"]"#.to_vec(), "must not publish"))
        });
        assert_eq!(callback_count, 1);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(fs::read(&path).unwrap(), foreign);
        let mut names = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            [".notifications.json.embercord-lock", "notifications.json"]
                .map(std::ffi::OsString::from)
        );
        fs::remove_file(path).unwrap();
        fs::remove_file(root.join(".notifications.json.embercord-lock")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn private_restore_keeps_source_named_extensions_and_does_not_merge_them() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "embercord-private-backup-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("profile.json");
        let data = root.join("separate-plugin-data.json");
        fs::write(&data, b"[\"synthetic draft\"]").unwrap();
        let mut current = Profile::default();
        current.extra.insert("destinationOnly".into(), true.into());
        for css_extension in [
            serde_json::json!("source-looking CSS"),
            serde_json::Value::Null,
        ] {
            current.save(&path).unwrap();
            let mut backup = Profile::default();
            import_vencord_bytes(
                br#"{"settings":{"autoUpdate":false,"plugins":{"FakeNitro":{"enabled":true,"privateOption":null},"CustomFixture":{"enabled":false,"privateOption":[false,null]}}},"quickCss":"/* private CSS */"}"#,
                &mut backup,
            )
            .unwrap();
            backup.extra.insert(
                "settings".into(),
                serde_json::json!({"plugins":{"MustNotMerge":{"enabled":true}},"future":[null,false]}),
            );
            backup.extra.insert("quickCss".into(), css_extension);
            backup.extra.insert(
                BACKUP_FORMAT_KEY.into(),
                serde_json::json!({"privateExtension":[null,false]}),
            );
            let bytes = export_bytes(&backup, ExportScope::PrivateSettings).unwrap();
            let prepared = commit_import(&current, &bytes, &path).unwrap();
            assert_eq!(prepared.kind, ImportKind::PrivateSettings);
            assert_eq!(prepared.profile, backup);
            assert_eq!(Profile::load(&path).unwrap(), backup);
            assert!(!prepared.profile.plugins.contains_key("MustNotMerge"));
            assert_eq!(fs::read(&data).unwrap(), b"[\"synthetic draft\"]");
            let mut pending = backup.clone();
            pending
                .preference_or_insert("CustomFixture", false)
                .requested_enabled = true;
            let mut committed = backup.clone();
            commit_preference_change(&mut pending, &mut committed, &path).unwrap();
            assert_eq!(Profile::load(&path).unwrap(), pending);
            assert_eq!(committed, pending);
        }
        // Source-only documents retain arbitrary envelope extensions, even private-looking
        // names. A null plugin-map extension cannot decode as a private Profile.
        for version in [1, 7] {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "settings":{}, "quickCss":"", "schema_version":version, "plugins":null,
            }))
            .unwrap();
            let source = prepare_import(&current, &bytes).unwrap();
            assert_eq!(source.kind, ImportKind::VencordSettings);
            assert_eq!(source.profile.extra, current.extra);
            let source: serde_json::Value =
                serde_json::from_slice(&source.profile.vencord_backup_bytes().unwrap()).unwrap();
            assert_eq!(source["schema_version"], version);
            assert_eq!(source["plugins"], serde_json::Value::Null);
        }
        current.save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let ambiguous = br#"{"settings":{},"quickCss":"","schema_version":1,"plugins":{}}"#;
        let error = commit_import(&current, ambiguous, &path).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            import_format_error_message(&error),
            Some(ImportFormatError::Ambiguous.message()),
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        for unsupported in [
            br#"{"embercord_backup_format":"private-settings-v2","profile":{}}"#.as_slice(),
            br#"{"embercord_backup_format":"private-settings-v1","profile":{},"extension":null}"#,
        ] {
            let error = prepare_import(&current, unsupported).err().unwrap();
            assert_eq!(
                import_format_error_message(&error),
                Some(ImportFormatError::Unsupported.message()),
            );
        }
        assert_eq!(fs::read(&data).unwrap(), b"[\"synthetic draft\"]");
        fs::remove_file(path).unwrap();
        fs::remove_file(data).unwrap();
        fs::remove_file(root.join(".profile.json.embercord-lock")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn last_revision_check_keeps_a_disk_edit_made_after_staging() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "embercord-late-backup-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("profile.json");
        let original = Profile::default();
        original.save(&path).unwrap();
        let revision = capture_import_revision(&original, &path).unwrap();
        let mut external = original.clone();
        external
            .extra
            .insert("newExternalEdit".into(), serde_json::json!({"keep":false}));
        let external_bytes = external.to_private_bytes().unwrap();
        let result = write_export_checked(&path, &original.to_private_bytes().unwrap(), || {
            // Simulate a noncooperating writer after the temporary file has been completely synced.
            fs::write(&path, &external_bytes)?;
            verify_disk(&revision, &path)
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(fs::read(&path).unwrap(), external_bytes);
        assert!(fs::read_dir(&root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
        fs::remove_file(path).unwrap();
        fs::remove_file(root.join(".profile.json.embercord-lock")).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
