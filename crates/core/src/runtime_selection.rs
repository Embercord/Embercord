//! Select authenticated immutable releases without changing the installation.
//! Launch selection may refresh a disposable catalog plan outside the store.
//! Ordinary selection and installed-file verification are read-only.
use crate::{
    install::NEWER_FORMAT_MARKERS as MARKERS,
    release_auth::{AuthenticatedManifest, Keyring, MAX_ENVELOPE_BYTES},
    release_manifest::{Channel, HostContext, LocalMember, Version},
    release_store::{
        Health, Journal, Operation, POLICY_BOOTSTRAP_MINIMUM, PendingLaunchPermit, Record,
        ReleaseRef, ReleaseStore,
    },
};
#[cfg(windows)]
use object::read::{ReadCache, ReadCacheRange};
use object::{
    Architecture, Object, ObjectKind,
    read::{ReadRef, pe::PeFile64},
};
use serde::{Deserialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use std::{cell::Cell, io::Seek, ops::Range};
use std::{
    collections::BTreeSet,
    fs::{self, File, TryLockError},
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAX_PHOENIX_BYTES: usize = 1024 * 1024 * 1024;
#[cfg(windows)]
const PHOENIX_HASH_BUFFER_BYTES: usize = 1024 * 1024;
#[cfg(windows)]
const PHOENIX_PE_CACHE_BYTES: u64 = 128 * 1024 * 1024;
const STATE_LIMIT: usize = 64 * 1024;

pub struct BootstrapSupport {
    pub version: Version,
    pub protocol: u32,
    pub channel: Channel,
    pub runtime_abi: u32,
    pub package_abi: u32,
    pub catalog_schema: u32,
    pub settings_schema: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectedFrom {
    LegacyAdjacent,
    Active,
    PendingHealth,
    Previous { current_failure: Failure },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Authentication,
    Integrity,
    Compatibility,
    Filesystem,
}
#[derive(Debug)]
pub enum Error {
    Filesystem,
    UnsafePath,
    InvalidPhoenix,
    WrongArchitecture,
    MissingBuildIdentity,
    MissingAdjacentRuntime,
    PartialVersionedStore,
    RecoveryRequired,
    WriterBusy,
    InvalidRecord,
    NoCompatibleRelease {
        current: Failure,
        previous: Option<Failure>,
    },
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "runtime selection failed: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Guards are held until this selection is dropped. Windows denies replacement of the inspected
/// Phoenix/runtime files; the shared existing store lock excludes cooperating release writers.
pub struct Selection {
    from: SelectedFrom,
    runtime: PathBuf,
    release: Option<ReleaseRef>,
    _store_guard: Option<File>,
    _phoenix_guard: Option<PhoenixIdentity>,
    compatibility: Option<CatalogPreparation>,
    /// False when the signed tested-builds list does not name this exact Phoenix host.
    tested_host: bool,
    _runtime_guard: File,
}
/// Describes catalog preparation only. Runtime attachment and health always
/// require a fresh observation, even after a verified plan hit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogPreparation {
    Verified,
    Recomputed,
}

impl std::fmt::Debug for Selection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selection")
            .field("from", &self.from)
            .field("release", &self.release)
            .finish_non_exhaustive()
    }
}
impl Selection {
    pub fn catalog_preparation(&self) -> Option<CatalogPreparation> {
        self.compatibility
    }
    pub fn selected_from(&self) -> SelectedFrom {
        self.from
    }
    pub fn runtime_path(&self) -> &Path {
        &self.runtime
    }
    pub fn release(&self) -> Option<&ReleaseRef> {
        self.release.as_ref()
    }
    /// Informational: an untested host is still selected. Callers warn and arm the
    /// untested-host startup guard; they never use this to skip integrity checks.
    pub fn host_tested(&self) -> bool {
        self.tested_host
    }
    /// The exact inspected Phoenix executable hash, held under the selection's read guard.
    pub fn phoenix_executable_sha256(&self) -> Option<&str> {
        self._phoenix_guard.as_ref().map(|p| p.sha256.as_str())
    }
}

#[derive(Debug)]
pub enum RunningReleaseError {
    UnconfiguredTrust,
    DevelopmentPinned,
    InvalidRuntimePath,
    LoadedRuntimeMismatch,
    RepairRequired,
    PendingOrRecoveryRequired,
    Selection(Error),
}

#[derive(Debug)]
pub enum VerificationError {
    UnconfiguredTrust,
    Selection(Error),
    RepairRequired,
    Bootstrap(io::Error),
    DamagedBootstrap(Vec<String>),
}
impl std::fmt::Display for VerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnconfiguredTrust => f.write_str("release trust is not configured"),
            Self::Selection(error) => error.fmt(f),
            Self::RepairRequired => f.write_str("the active release needs repair"),
            Self::Bootstrap(_) => {
                f.write_str("bootstrap ownership or version could not be verified")
            }
            Self::DamagedBootstrap(names) => {
                write!(f, "bootstrap files need repair: {}", names.join(", "))
            }
        }
    }
}
impl std::error::Error for VerificationError {}

/// Verify one healthy versioned installation without creating files, recovering an update or
/// contacting a server. Reuses the launcher's authenticated compatibility/member checks, but a
/// valid predecessor is not success for a damaged active release. The returned selection retains
/// the existing shared writer lock and inspected host/runtime guards until the caller drops it.
/// Bootstrap receipt hashes establish local integrity only; they are not signed publisher trust.
/// Empty trusted keys return before inspecting either supplied path.
pub fn verify_installed(
    root: &Path,
    phoenix_path: &Path,
    keys: &Keyring,
    support: &BootstrapSupport,
) -> Result<Selection, VerificationError> {
    if !keys.is_configured() {
        return Err(VerificationError::UnconfiguredTrust);
    }
    let selected =
        select(root, phoenix_path, keys, support).map_err(VerificationError::Selection)?;
    if selected.selected_from() != SelectedFrom::Active {
        return Err(VerificationError::RepairRequired);
    }
    let version = format!(
        "{}.{}.{}",
        support.version.major, support.version.minor, support.version.patch
    );
    let damaged = crate::bootstrap_install::verify_locked_members(root, Some(&version))
        .map_err(VerificationError::Bootstrap)?;
    if !damaged.is_empty() {
        return Err(VerificationError::DamagedBootstrap(damaged));
    }
    Ok(selected)
}
impl std::fmt::Display for RunningReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Selection(error) => error.fmt(f),
            _ => write!(f, "running release unavailable: {self:?}"),
        }
    }
}
impl std::error::Error for RunningReleaseError {}

/// Authenticated active release matching the caller's actual loaded-module path. Retains file
/// guards, but no shared store lock: a staging writer can open while this proof remains alive.
/// This is a snapshot, not authority to bypass the transaction's fresh writer-locked checks.
#[must_use = "retain the inspected payload and host guards for the update operation"]
pub struct RunningRelease {
    root: PathBuf,
    runtime: PathBuf,
    release: ReleaseRef,
    support: BootstrapSupport,
    phoenix: PhoenixIdentity,
    _runtime_guard: File,
}
impl RunningRelease {
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn runtime_path(&self) -> &Path {
        &self.runtime
    }
    pub fn release(&self) -> &ReleaseRef {
        &self.release
    }
    pub fn context(&self, now: u64, development_build: bool) -> HostContext<'_> {
        HostContext {
            bootstrap: self.support.version,
            protocol: self.support.protocol,
            channel: self.support.channel,
            platform: "windows-x86_64",
            runtime_abi: self.support.runtime_abi,
            package_abi: self.support.package_abi,
            catalog_schema: self.support.catalog_schema,
            settings_schema: self.support.settings_schema,
            phoenix_build_id: self.phoenix.build_id(),
            phoenix_executable_sha256: self.phoenix.executable_sha256(),
            now,
            development_build,
            installed: None, // The transaction re-derives authenticated installed/high-water state.
        }
    }
}

/// Derive one untrusted structural hint from the actual loaded DLL path, then authenticate it
/// through the existing healthy selector and compare the exact canonical runtime path. Call off
/// the UI thread with an OS-established module path and actual executable path, never profile data.
/// Empty trust returns before path inspection or filesystem/image work. Adjacent development DLLs
/// stay pinned; there is no ancestor search, arbitrary release search, recovery, offer or network.
/// Pending state is transient: callers may retry on a later explicit task after parent health ack.
pub fn identify_running_release(
    loaded_runtime: &Path,
    phoenix_path: &Path,
    keys: &Keyring,
    support: &BootstrapSupport,
) -> Result<RunningRelease, RunningReleaseError> {
    use RunningReleaseError as R;
    if !keys.is_configured() {
        return Err(R::UnconfiguredTrust);
    }
    let (root, release_id) = versioned_runtime_location(loaded_runtime)?;
    #[cfg(windows)]
    for path in [loaded_runtime, phoenix_path] {
        if !matches!(path.components().next(), Some(std::path::Component::Prefix(prefix))
            if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
        {
            return Err(R::InvalidRuntimePath);
        }
    }
    let selected = select(root, phoenix_path, keys, support).map_err(|error| match error {
        Error::RecoveryRequired => R::PendingOrRecoveryRequired,
        other => R::Selection(other),
    })?;
    if selected.selected_from() != SelectedFrom::Active {
        return Err(R::RepairRequired);
    }
    if selected
        .release()
        .is_none_or(|release| release.metadata.release_id != release_id)
    {
        return Err(R::LoadedRuntimeMismatch);
    }
    safe_path(loaded_runtime).map_err(R::Selection)?;
    let loaded = loaded_runtime
        .canonicalize()
        .map_err(|_| R::Selection(Error::Filesystem))?;
    let expected = selected
        .runtime_path()
        .canonicalize()
        .map_err(|_| R::Selection(Error::Filesystem))?;
    if loaded != expected {
        return Err(R::LoadedRuntimeMismatch);
    }
    let Selection {
        runtime,
        release,
        _store_guard,
        _phoenix_guard,
        _runtime_guard,
        ..
    } = selected;
    let proof = RunningRelease {
        root: root.to_owned(),
        runtime,
        release: release.ok_or(R::LoadedRuntimeMismatch)?,
        support: BootstrapSupport {
            version: support.version,
            protocol: support.protocol,
            channel: support.channel,
            runtime_abi: support.runtime_abi,
            package_abi: support.package_abi,
            catalog_schema: support.catalog_schema,
            settings_schema: support.settings_schema,
        },
        phoenix: _phoenix_guard.ok_or(R::LoadedRuntimeMismatch)?,
        _runtime_guard,
    };
    drop(_store_guard);
    Ok(proof)
}

/// Read the versioned directory layout from an OS-established runtime module path.
pub fn versioned_runtime_location(
    loaded_runtime: &Path,
) -> Result<(&Path, &str), RunningReleaseError> {
    use RunningReleaseError as R;
    if !loaded_runtime.is_absolute()
        || loaded_runtime
            .file_name()
            .is_none_or(|name| name != "embercord.dll")
    {
        return Err(R::InvalidRuntimePath);
    }
    let release_dir = loaded_runtime.parent().ok_or(R::InvalidRuntimePath)?;
    let releases = release_dir.parent().ok_or(R::InvalidRuntimePath)?;
    if releases.file_name().is_none_or(|name| name != "releases") {
        return Err(R::DevelopmentPinned);
    }
    let release_id = release_dir
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| hex64(name))
        .ok_or(R::InvalidRuntimePath)?;
    let root = releases.parent().ok_or(R::InvalidRuntimePath)?;
    if root.file_name().is_none_or(|name| name != "Embercord") {
        return Err(R::InvalidRuntimePath);
    }
    Ok((root, release_id))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: u32,
    release: ReleaseRef,
    files: Vec<MemberReceipt>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberReceipt {
    name: String,
    size: u64,
    sha256: String,
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
#[cfg(windows)]
fn local_disk(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    matches!(path.components().next(), Some(Component::Prefix(prefix))
        if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
}

/// Recover the on-disk spelling of an `Embercord` directory from the launcher's OS path.
/// Other directory names continue through ordinary selection, including its legacy policy.
#[cfg(windows)]
pub fn resolve_launcher_root(root: &Path) -> Result<PathBuf, Error> {
    use std::os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    if !root
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("Embercord"))
    {
        return Ok(root.to_owned());
    }
    if !local_disk(root) {
        return Err(Error::UnsafePath);
    }
    safe_path(root)?;
    let dir = File::options()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root)
        .map_err(|_| Error::Filesystem)?;
    let metadata = dir.metadata().map_err(|_| Error::Filesystem)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::UnsafePath);
    }
    let mut name = vec![0u16; 32_768];
    // SAFETY: the directory handle and writable UTF-16 buffer remain live for the call.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            dir.as_raw_handle(),
            name.as_mut_ptr(),
            name.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    } as usize;
    if len == 0 || len >= name.len() {
        return Err(Error::Filesystem);
    }
    let actual = PathBuf::from(std::ffi::OsString::from_wide(&name[..len]));
    if actual.file_name().is_none_or(|name| name != "Embercord") {
        return Err(Error::PartialVersionedStore);
    }
    // Preserve the launcher's existing path prefix and ancestors. Only the exact layout
    // component is needed by selection, bootstrap verification and update transactions.
    Ok(root.with_file_name("Embercord"))
}

fn safe_path(path: &Path) -> Result<(), Error> {
    use std::path::Component;
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(Error::UnsafePath);
    }
    // Inspect parents first so a metadata lookup never starts below a known reparse point.
    for ancestor in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match fs::symlink_metadata(ancestor) {
            Ok(m) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if m.file_attributes() & 0x400 != 0 {
                        return Err(Error::UnsafePath);
                    }
                }
                if m.file_type().is_symlink() {
                    return Err(Error::UnsafePath);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Filesystem),
        }
    }
    Ok(())
}
fn exists(path: &Path) -> Result<bool, Error> {
    safe_path(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::Filesystem),
    }
}
fn read_handle(path: &Path) -> Result<File, Error> {
    safe_path(path)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    let f = options.open(path).map_err(|_| Error::Filesystem)?;
    if !f.metadata().map_err(|_| Error::Filesystem)?.is_file() {
        return Err(Error::Filesystem);
    }
    Ok(f)
}
fn read_bytes(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let file = read_handle(path)?;
    read_file(&file, limit)
}
fn read_file(file: &File, limit: usize) -> Result<Vec<u8>, Error> {
    if file.metadata().map_err(|_| Error::Filesystem)?.len() > limit as u64 {
        return Err(Error::Filesystem);
    }
    let mut out = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| Error::Filesystem)?;
    if out.len() > limit {
        return Err(Error::Filesystem);
    }
    Ok(out)
}
fn json<T: DeserializeOwned>(path: &Path) -> Result<T, Error> {
    serde_json::from_slice(&read_bytes(path, STATE_LIMIT)?).map_err(|_| Error::InvalidRecord)
}

/// Identity read from one bounded x64 executable image. Keep this value alive while using the
/// identity: its read-only handle denies file writes/replacement on Windows until it is dropped.
/// This establishes image identity, not publisher authenticity or running-process identity.
#[must_use = "retain the inspected image guard while using its identity"]
pub struct PhoenixIdentity {
    build_id: String,
    sha256: String,
    _guard: File,
}
impl PhoenixIdentity {
    /// Lowercase hexadecimal CodeView debug GUID bytes, matching the signed manifest contract.
    pub fn build_id(&self) -> &str {
        &self.build_id
    }

    /// SHA-256 of the exact complete executable bytes inspected through the retained handle.
    pub fn executable_sha256(&self) -> &str {
        &self.sha256
    }
}

/// Read an explicit absolute, non-reparse/non-symlink target with the selector's existing strict
/// path/read-handle checks and fixed size limit. Require an x64 PE executable and CodeView GUID;
/// never substitute a guessed build identity or a GUID-only compatibility result. No file is
/// created or modified. This synchronous bounded read belongs off the native UI thread.
///
/// Callers still own the actual target selection, bootstrap support, development pinning, current
/// time and trusted update source. Copying the strings does not retain the Windows file guard.
pub fn inspect_phoenix(path: &Path) -> Result<PhoenixIdentity, Error> {
    let guard = read_handle(path)?;
    #[cfg(windows)]
    if local_disk(path) {
        let length = guard.metadata().map_err(|_| Error::Filesystem)?.len();
        if length > MAX_PHOENIX_BYTES as u64 {
            return Err(Error::Filesystem);
        }
        let remaining = Cell::new(Some(PHOENIX_PE_CACHE_BYTES));
        let build_id = {
            let cache = ReadCache::new(&guard);
            phoenix_build_id(PhoenixPeReader {
                cache: cache.range(0, length),
                remaining: &remaining,
            })
        };
        (&guard).rewind().map_err(|_| Error::Filesystem)?;
        if remaining.get().is_some() {
            return Ok(PhoenixIdentity {
                build_id: build_id?,
                sha256: hash_phoenix(&guard, length)?,
                _guard: guard,
            });
        }
        // Keep accepting images whose metadata exceeds the cache budget. The buffer
        // path uses the same checks and reads at most the original image size limit.
    }

    let bytes = read_file(&guard, MAX_PHOENIX_BYTES)?;
    Ok(PhoenixIdentity {
        build_id: phoenix_build_id(bytes.as_slice())?,
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        _guard: guard,
    })
}

fn phoenix_build_id<'data>(data: impl ReadRef<'data>) -> Result<String, Error> {
    let image = PeFile64::parse(data).map_err(|_| Error::InvalidPhoenix)?;
    if image.architecture() != Architecture::X86_64
        || !image.is_64()
        || image.kind() != ObjectKind::Executable
    {
        return Err(Error::WrongArchitecture);
    }
    let build = image
        .pdb_info()
        .map_err(|_| Error::InvalidPhoenix)?
        .ok_or(Error::MissingBuildIdentity)?;
    Ok(hex(&build.guid()))
}

/// Object caches every requested range separately, including overlapping ranges. Bound the total
/// requested bytes so malformed offsets cannot amplify memory above the cache budget.
#[cfg(windows)]
#[derive(Clone, Copy)]
struct PhoenixPeReader<'a> {
    cache: ReadCacheRange<'a, &'a File>,
    remaining: &'a Cell<Option<u64>>,
}

#[cfg(windows)]
impl PhoenixPeReader<'_> {
    fn charge(self, length: u64) -> Result<(), ()> {
        let remaining = self
            .remaining
            .get()
            .and_then(|remaining| remaining.checked_sub(length));
        self.remaining.set(remaining);
        remaining.map(|_| ()).ok_or(())
    }
}

#[cfg(windows)]
impl<'a> ReadRef<'a> for PhoenixPeReader<'a> {
    fn len(self) -> Result<u64, ()> {
        self.cache.len()
    }

    fn read_bytes_at(self, offset: u64, size: u64) -> Result<&'a [u8], ()> {
        self.charge(size)?;
        self.cache.read_bytes_at(offset, size)
    }

    fn read_bytes_at_until(self, range: Range<u64>, delimiter: u8) -> Result<&'a [u8], ()> {
        self.charge(range.end.checked_sub(range.start).ok_or(())?)?;
        self.cache.read_bytes_at_until(range, delimiter)
    }
}

#[cfg(windows)]
fn hash_phoenix(file: &File, length: u64) -> Result<String, Error> {
    let mut file = file.take(length + 1);
    let mut sha256 = Sha256::new();
    let mut bytes = vec![0; PHOENIX_HASH_BUFFER_BYTES];
    loop {
        match file.read(&mut bytes) {
            Ok(0) if file.limit() == 1 => return Ok(format!("{:x}", sha256.finalize())),
            Ok(0) => return Err(Error::Filesystem),
            Ok(read) => sha256.update(&bytes[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Filesystem),
        }
    }
}

fn validate_record(r: &Record) -> Result<(), Error> {
    ReleaseStore::check_record_shape(r).map_err(|_| Error::InvalidRecord)?;
    if r.generation == 0 || r.current.is_none() || r.high_water.is_none() {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

/// Read only the previous signed catalog when upgrading from a build that
/// predates local activation metadata. Never use an adjacent development
/// package, a fallback runtime or an unrelated installation as a baseline.
pub fn previous_catalog(
    loaded_runtime: &Path,
    keys: &Keyring,
) -> Result<Option<Vec<crate::Plugin>>, Error> {
    let (root, id) = versioned_runtime_location(loaded_runtime).map_err(|_| Error::UnsafePath)?;
    safe_path(root)?;
    let _guard = versioned_guard(root)?;
    let record: Record = json(&root.join("active-release.json"))?;
    validate_record(&record)?;
    let active = record.current.as_ref().ok_or(Error::InvalidRecord)?;
    if active.metadata.release_id != id || !keys.is_configured() {
        return Err(Error::InvalidRecord);
    }
    let Some(prior) = record.previous else {
        if record.high_water.as_ref() != Some(active) {
            return Err(Error::RecoveryRequired);
        }
        return Ok(None);
    };
    let dir = root.join("releases").join(&prior.metadata.release_id);
    let envelope = read_bytes(&dir.join("manifest.envelope.json"), MAX_ENVELOPE_BYTES)?;
    let manifest = keys.verify(&envelope).map_err(|_| Error::InvalidRecord)?;
    if manifest.metadata() != prior.metadata || manifest.manifest_sha256() != prior.manifest_sha256 {
        return Err(Error::InvalidRecord);
    }
    let member = manifest.artifacts().find(|a| a.name == "catalog.json").ok_or(Error::InvalidRecord)?;
    let limit = usize::try_from(member.size).map_err(|_| Error::InvalidRecord)?;
    let bytes = read_bytes(&dir.join(member.name), limit)?;
    if bytes.len() != limit || hex(&Sha256::digest(&bytes)) != member.sha256 {
        return Err(Error::InvalidRecord);
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|_| Error::InvalidRecord)
}

fn candidate(
    root: &Path,
    r: &ReleaseRef,
    keys: &Keyring,
    host: &HostContext<'_>,
    launching: bool,
) -> Result<(PathBuf, File, Option<CatalogPreparation>, bool), Failure> {
    let dir = root.join("releases").join(&r.metadata.release_id);
    safe_path(&dir).map_err(|_| Failure::Filesystem)?;
    let receipt: Receipt =
        json(&dir.join("release-receipt.json")).map_err(|_| Failure::Integrity)?;
    if receipt.schema != 1 || receipt.release != *r {
        return Err(Failure::Integrity);
    }
    let envelope = read_bytes(&dir.join("manifest.envelope.json"), MAX_ENVELOPE_BYTES)
        .map_err(|_| Failure::Filesystem)?;
    let manifest: AuthenticatedManifest = keys
        .verify(&envelope)
        .map_err(|_| Failure::Authentication)?;
    if manifest.metadata() != r.metadata || manifest.manifest_sha256() != r.manifest_sha256 {
        return Err(Failure::Authentication);
    }
    let tested_host = manifest
        .check_installed_compatibility(host)
        .map_err(|_| Failure::Compatibility)?
        .tested_host;
    let artifacts = manifest.artifacts().collect::<Vec<_>>();
    if receipt.files.len() != artifacts.len() {
        return Err(Failure::Integrity);
    }
    let runtime = dir.join("embercord.dll");
    let runtime_guard = read_handle(&runtime).map_err(|_| Failure::Filesystem)?;
    let mut expected = BTreeSet::from([
        "release-receipt.json".to_owned(),
        "manifest.envelope.json".to_owned(),
    ]);
    let mut files = Vec::new();
    for a in artifacts {
        if !expected.insert(a.name.to_owned()) {
            return Err(Failure::Integrity);
        }
        let receipts = receipt
            .files
            .iter()
            .filter(|f| f.name == a.name)
            .collect::<Vec<_>>();
        if receipts.len() != 1 || receipts[0].size != a.size || receipts[0].sha256 != a.sha256 {
            return Err(Failure::Integrity);
        }
        let limit = usize::try_from(a.size).map_err(|_| Failure::Integrity)?;
        files.push((
            a.name.to_owned(),
            read_bytes(&dir.join(a.name), limit).map_err(|_| Failure::Filesystem)?,
        ));
    }
    let mut actual = BTreeSet::new();
    for item in fs::read_dir(&dir).map_err(|_| Failure::Filesystem)? {
        if actual.len() >= expected.len() {
            return Err(Failure::Integrity);
        }
        let item = item.map_err(|_| Failure::Filesystem)?;
        safe_path(&item.path()).map_err(|_| Failure::Filesystem)?;
        if !item.file_type().map_err(|_| Failure::Filesystem)?.is_file() {
            return Err(Failure::Integrity);
        }
        actual.insert(
            item.file_name()
                .into_string()
                .map_err(|_| Failure::Integrity)?,
        );
    }
    if actual != expected {
        return Err(Failure::Integrity);
    }
    let members = files
        .iter()
        .map(|(name, bytes)| LocalMember { name, bytes })
        .collect::<Vec<_>>();
    manifest
        .verify_local_members(&members)
        .map_err(|_| Failure::Integrity)?;
    // No unsigned cache contents can authorize a different host, package
    // or catalog. Launch preparation begins after every signed member has
    // passed the normal identity and content checks.
    let preparation = if launching {
        crate::compatibility_plan::lookup_or_precompute(&envelope, r, host, &members, true)
            .map(|(_, hit)| if hit {
                CatalogPreparation::Verified
            } else {
                CatalogPreparation::Recomputed
            })
    } else {
        None
    };
    Ok((runtime, runtime_guard, preparation, tested_host))
}

// Both paths retain the same existing shared OS lock, never create missing state, and reject
// remote/reparse roots. A writer cannot commit health while a Selection is alive.
fn versioned_guard(root: &Path) -> Result<File, Error> {
    if root.file_name().is_none_or(|n| n != "Embercord") {
        return Err(Error::PartialVersionedStore);
    }
    #[cfg(windows)]
    if !local_disk(root) {
        return Err(Error::UnsafePath);
    }
    let blocked = || -> Result<bool, Error> {
        let mut present = false;
        for name in [
            ".versioned-uninstall.json",
            ".runtime-repair.json",
            "..runtime-repair.json.next",
            ".runtime-repair-stage",
        ]
        .into_iter()
        .chain(crate::install::BOOTSTRAP_UPGRADE_MARKERS)
        {
            present |= exists(&root.join(name))?;
        }
        Ok(present)
    };
    if blocked()? {
        return Err(Error::RecoveryRequired);
    }
    let lock = root.join(".release-writer.lock");
    if !exists(&lock)? || !exists(&root.join("active-release.json"))? {
        return Err(Error::PartialVersionedStore);
    }
    // Open only an existing lock, read-only, with no create/truncate flags.
    let guard = File::open(lock).map_err(|_| Error::Filesystem)?;
    if !guard.metadata().map_err(|_| Error::Filesystem)?.is_file() {
        return Err(Error::InvalidRecord);
    }
    match guard.try_lock_shared() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Err(Error::WriterBusy),
        Err(TryLockError::Error(_)) => return Err(Error::Filesystem),
    }
    if blocked()? {
        return Err(Error::RecoveryRequired);
    }
    Ok(guard)
}

/// Consume one writer-issued pending offer and prepare its catalog for launch.
/// Retain the separate health token and establish real health before acknowledging.
/// A failed attempt consumes the offer too; there is no adjacent/previous fallback or retry here.
pub fn select_pending(
    root: &Path,
    phoenix_path: &Path,
    keys: &Keyring,
    support: &BootstrapSupport,
    permit: PendingLaunchPermit,
) -> Result<Selection, Error> {
    safe_path(root)?;
    if !permit.matches_root(root) {
        return Err(Error::InvalidRecord);
    }
    let guard = versioned_guard(root)?;
    for marker in [
        ".update-stage",
        ".active-release.json.next",
        ".update-journal.json.next",
    ] {
        if exists(&root.join(marker))? {
            return Err(Error::RecoveryRequired);
        }
    }
    let record: Record = json(&root.join("active-release.json"))?;
    let journal: Journal = json(&root.join("update-journal.json"))?;
    validate_record(&record)?;
    ReleaseStore::validate_journal(&journal).map_err(|_| Error::InvalidRecord)?;
    let attempt = journal
        .launch_attempt
        .as_ref()
        .ok_or(Error::InvalidRecord)?;
    if support.version < POLICY_BOOTSTRAP_MINIMUM
        || journal.operation != Operation::Install
        || journal.after != record
        || record.health != Health::Pending
        || record.current.as_ref() != Some(permit.release())
        || record.generation != permit.generation()
        || attempt.release != *permit.release()
        || attempt.generation != permit.generation()
        || attempt.attempt_id != permit.attempt_id()
    {
        return Err(Error::InvalidRecord);
    }
    let actual = inspect_phoenix(phoenix_path)?;
    let host = HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: &actual.build_id,
        phoenix_executable_sha256: &actual.sha256,
        now: 0,
        development_build: false,
        installed: None,
    };
    let (runtime, runtime_guard, compatibility, tested_host) =
        candidate(root, permit.release(), keys, &host, true).map_err(|current| {
            Error::NoCompatibleRelease {
                current,
                previous: None,
            }
        })?;
    Ok(Selection {
        from: SelectedFrom::PendingHealth,
        compatibility,
        tested_host,
        runtime,
        release: Some(permit.release().clone()),
        _store_guard: Some(guard),
        _phoenix_guard: Some(actual),
        _runtime_guard: runtime_guard,
    })
}

/// Selection is read-only. Pending transactions require the separate writer/recovery/health policy.
/// A previous result is explicit and never changes the record or means rollback was committed.
pub fn select(
    root: &Path,
    phoenix_path: &Path,
    keys: &Keyring,
    support: &BootstrapSupport,
) -> Result<Selection, Error> {
    select_impl(root, phoenix_path, keys, support, false)
}

/// For the normal launch path only. Installed verification remains read-only.
/// The only extra write permitted here is a disposable per-user catalog plan.
pub fn select_for_launch(
    root: &Path,
    phoenix_path: &Path,
    keys: &Keyring,
    support: &BootstrapSupport,
) -> Result<Selection, Error> {
    select_impl(root, phoenix_path, keys, support, true)
}

fn select_impl(
    root: &Path,
    phoenix_path: &Path,
    keys: &Keyring,
    support: &BootstrapSupport,
    launching: bool,
) -> Result<Selection, Error> {
    safe_path(root)?;
    let mut versioned = false;
    for marker in MARKERS {
        versioned |= exists(&root.join(marker))?;
    }
    if !versioned {
        let runtime = root.join("embercord.dll");
        if !exists(&runtime)? {
            return Err(Error::MissingAdjacentRuntime);
        }
        return Ok(Selection {
            from: SelectedFrom::LegacyAdjacent,
            compatibility: None,
            tested_host: true,
            _runtime_guard: read_handle(&runtime)?,
            runtime,
            release: None,
            _store_guard: None,
            _phoenix_guard: None,
        });
    }
    let guard = versioned_guard(root)?;
    for marker in [
        "update-journal.json",
        ".update-stage",
        ".active-release.json.next",
        ".update-journal.json.next",
    ] {
        if exists(&root.join(marker))? {
            return Err(Error::RecoveryRequired);
        }
    }
    let record: Record = json(&root.join("active-release.json"))?;
    validate_record(&record)?;
    if record.schema == 2 && support.version < POLICY_BOOTSTRAP_MINIMUM {
        return Err(Error::InvalidRecord);
    }
    if record.health != Health::Healthy {
        return Err(Error::RecoveryRequired);
    }
    let actual = inspect_phoenix(phoenix_path)?;
    let host = HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: &actual.build_id,
        phoenix_executable_sha256: &actual.sha256,
        now: 0,
        development_build: false,
        installed: None,
    };
    let current = record.current.as_ref().unwrap();
    let (chosen, from, runtime, runtime_guard, compatibility, tested_host) = match candidate(root, current, keys, &host, launching) {
        Ok((path, handle, plan, tested)) => (current.clone(), SelectedFrom::Active, path, handle, plan, tested),
        Err(current_failure) => {
            let Some(previous) = &record.previous else {
                return Err(Error::NoCompatibleRelease {
                    current: current_failure,
                    previous: None,
                });
            };
            match candidate(root, previous, keys, &host, launching) {
                Ok((path, handle, plan, tested)) => (
                    previous.clone(),
                    SelectedFrom::Previous { current_failure },
                    path,
                    handle,
                    plan,
                    tested,
                ),
                Err(previous) => {
                    return Err(Error::NoCompatibleRelease {
                        current: current_failure,
                        previous: Some(previous),
                    });
                }
            }
        }
    };
    Ok(Selection {
        from,
        runtime,
        release: Some(chosen),
        compatibility,
        tested_host,
        _runtime_guard: runtime_guard,
        _store_guard: Some(guard),
        _phoenix_guard: Some(actual),
    })
}

#[cfg(test)]
#[path = "runtime_selection_tests.rs"]
mod tests;
