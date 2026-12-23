//! Explicit offline stable-bootstrap upgrade. No discovery, transport, launch or settings IO.
//! The caller must first use Setup's existing self-relocation when running the installed image.
//! Both explicit bundle directories are required again on retry; partially upgraded installed
//! files are never guessed to be a complete authenticated predecessor bundle.
use embercord_core::{
    bootstrap_auth::{self, VerificationContext},
    bootstrap_install::BootstrapPayload,
    bootstrap_upgrade::{self, UpgradeLimits, UpgradeOutcome},
    release_auth::Keyring,
    runtime_selection::BootstrapSupport,
};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Component, Path},
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_PAYLOAD_BYTES: u64 = 1024 * 1024 * 1024;
const UNSIGNED_MANIFEST: &str = "bootstrap-bundle.json";

#[derive(Debug)]
pub enum Error {
    UnconfiguredTrust,
    PinnedDevelopmentBuild,
    UnsupportedPlatform,
    InvalidLimits,
    Cancelled,
    UnsafeBundle,
    IncompatibleContext,
    Io(io::Error),
    Authentication(bootstrap_auth::Error),
    Upgrade(bootstrap_upgrade::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnconfiguredTrust => "Bootstrap upgrade is unavailable: this Setup has no configured production signing trust. No files were changed.",
            Self::PinnedDevelopmentBuild => "Bootstrap upgrade is unavailable in this pinned development build. No files were changed.",
            Self::UnsupportedPlatform => "Bootstrap upgrade requires Windows.",
            Self::InvalidLimits => "Invalid bootstrap upgrade payload limit.",
            Self::Cancelled => "Bootstrap upgrade was cancelled before its file transaction.",
            Self::UnsafeBundle => "Bootstrap bundle must contain the six fixed plain files and signed envelope; links and unknown members are refused.",
            Self::IncompatibleContext => "Bootstrap bundle support does not match this Setup's compiled contract.",
            Self::Io(_) => "Could not read the explicit bootstrap bundle safely.",
            Self::Authentication(_) => "Bootstrap bundle authentication or signed predecessor verification failed.",
            Self::Upgrade(_) => "Bootstrap upgrade refused or incomplete; retry with the same complete signed predecessor and candidate bundles.",
        })
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<bootstrap_auth::Error> for Error {
    fn from(value: bootstrap_auth::Error) -> Self {
        Self::Authentication(value)
    }
}

fn gate(keys: &Keyring, development: bool) -> Result<(), Error> {
    if !keys.is_configured() {
        return Err(Error::UnconfiguredTrust);
    }
    if development {
        return Err(Error::PinnedDevelopmentBuild);
    }
    Ok(())
}
/// No file/installation/argument-path inspection occurs before these compiled authority gates.
pub fn production_availability() -> Result<(), Error> {
    gate(
        &Keyring::production(),
        env!("CARGO_PKG_VERSION").ends_with("-dev"),
    )?;
    if !cfg!(windows) {
        return Err(Error::UnsupportedPlatform);
    }
    Ok(())
}

pub struct Options<'a> {
    /// Combined complete predecessor+candidate payload cap; range 1 byte..=1 GiB.
    pub max_payload_bytes: u64,
    pub cancelled: &'a AtomicBool,
}

/// Call off the UI thread after self-relocation. Only configured production trust is accepted.
/// The two directories contain six bootstrap_auth::FILES plus bootstrap_upgrade::ENVELOPE.
/// Producer's optional unsigned bootstrap-bundle.json is permitted but supplies no authority.
/// Cancellation is honored through reads/authentication; the core transaction then completes or
/// leaves its authenticated recovery plan. This function never launches or changes runtime state.
pub fn upgrade_from_directories(
    root: &Path,
    predecessor_directory: &Path,
    candidate_directory: &Path,
    options: &Options<'_>,
) -> Result<UpgradeOutcome, Error> {
    let keys = Keyring::production();
    run(
        root,
        predecessor_directory,
        candidate_directory,
        options,
        &keys,
        env!("CARGO_PKG_VERSION").ends_with("-dev"),
        &embercord_core::bootstrap_support::compiled(),
    )
}

// Private fixture seam. There is deliberately no public supplied-key/context/env override.
fn run(
    root: &Path,
    predecessor_directory: &Path,
    candidate_directory: &Path,
    options: &Options<'_>,
    keys: &Keyring,
    development: bool,
    support: &BootstrapSupport,
) -> Result<UpgradeOutcome, Error> {
    gate(keys, development)?;
    if !cfg!(windows) {
        return Err(Error::UnsupportedPlatform);
    }
    if !(1..=MAX_PAYLOAD_BYTES).contains(&options.max_payload_bytes) {
        return Err(Error::InvalidLimits);
    }
    check_cancel(options.cancelled)?;
    let mut remaining = options.max_payload_bytes;
    let old = BundleInput::read(predecessor_directory, &mut remaining, options.cancelled)?;
    let new = BundleInput::read(candidate_directory, &mut remaining, options.cancelled)?;
    let old_payload = old.payload();
    let new_payload = new.payload();
    let old_bundle = bootstrap_auth::verify_bundle(keys, &old.envelope, &old_payload)?;
    let expected = old_bundle.support();
    if expected.channel != support.channel
        || expected.protocol != support.protocol
        || expected.runtime_abi != support.runtime_abi
        || expected.package_abi != support.package_abi
        || expected.catalog_schema != support.catalog_schema
        || expected.settings_schema != support.settings_schema
    {
        return Err(Error::IncompatibleContext);
    }
    let new_bundle = bootstrap_auth::verify_bundle_for_context(
        keys,
        &new.envelope,
        &new_payload,
        &VerificationContext {
            channel: old_bundle.channel(),
            sequence_floor: old_bundle.sequence(),
            expected_predecessor: Some(old_bundle.identity()),
        },
    )?;
    check_cancel(options.cancelled)?;
    // Both source bundles' file and directory handles remain alive across the entire core call.
    // Core independently locks/rechecks the exact installed receipt/envelope, compatibility and
    // all target/staged bytes before mutation; file names or numeric versions grant no authority.
    let outcome = bootstrap_upgrade::upgrade_bootstrap(
        root,
        &old_bundle,
        &old_payload,
        &new_bundle,
        &new_payload,
        &UpgradeLimits {
            max_payload_bytes: options.max_payload_bytes,
        },
    )
    .map_err(Error::Upgrade);
    drop((old, new));
    outcome
}
fn check_cancel(cancelled: &AtomicBool) -> Result<(), Error> {
    if cancelled.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

struct BundleInput {
    files: [Vec<u8>; 6],
    envelope: Vec<u8>,
    _guards: Vec<File>,
}
impl BundleInput {
    fn payload(&self) -> BootstrapPayload<'_> {
        BootstrapPayload {
            launcher: &self.files[0],
            setup: &self.files[1],
            license: &self.files[2],
            notices: &self.files[3],
            gate_license: &self.files[4],
            corresponding_source: &self.files[5],
        }
    }
    fn read(path: &Path, remaining: &mut u64, cancelled: &AtomicBool) -> Result<Self, Error> {
        let path = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()?.join(path)
        };
        if path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(Error::UnsafeBundle);
        }
        #[cfg(windows)]
        if !matches!(path.components().next(),Some(Component::Prefix(p))
            if matches!(p.kind(),std::path::Prefix::Disk(_)|std::path::Prefix::VerbatimDisk(_)))
        {
            return Err(Error::UnsafeBundle);
        }
        // Retain every parent directory without delete sharing. A pathname ancestor cannot be
        // replaced by a junction/renamed directory between enumeration and retained member opens.
        let mut guards = Vec::new();
        for parent in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
            guards.push(open_guard(parent, true)?);
        }
        check_names(&path)?;
        let mut envelope_file = open_guard(&path.join(bootstrap_upgrade::ENVELOPE), false)?;
        let envelope = bounded_read(
            &mut envelope_file,
            bootstrap_auth::MAX_ENVELOPE_BYTES as u64,
            cancelled,
        )?;
        guards.push(envelope_file);
        let mut files = Vec::new();
        for name in bootstrap_auth::FILES {
            check_cancel(cancelled)?;
            let mut file = open_guard(&path.join(name), false)?;
            let limit = bootstrap_auth::member_limit(name)
                .ok_or(Error::UnsafeBundle)?
                .min(*remaining);
            let bytes = bounded_read(&mut file, limit, cancelled)?;
            *remaining = remaining
                .checked_sub(bytes.len() as u64)
                .ok_or(Error::InvalidLimits)?;
            files.push(bytes);
            guards.push(file);
        }
        let unsigned = path.join(UNSIGNED_MANIFEST);
        match fs::symlink_metadata(&unsigned) {
            Ok(_) => {
                let file = open_guard(&unsigned, false)?;
                if file.metadata()?.len() > bootstrap_auth::MAX_MANIFEST_BYTES as u64 {
                    return Err(Error::UnsafeBundle);
                }
                guards.push(file);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        check_names(&path)?;
        Ok(Self {
            files: files.try_into().map_err(|_| Error::UnsafeBundle)?,
            envelope,
            _guards: guards,
        })
    }
}
fn check_names(path: &Path) -> Result<(), Error> {
    let mut seen = std::collections::BTreeSet::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::UnsafeBundle)?;
        if !bootstrap_auth::FILES.contains(&name.as_str())
            && name != bootstrap_upgrade::ENVELOPE
            && name != UNSIGNED_MANIFEST
        {
            return Err(Error::UnsafeBundle);
        }
        if !entry.file_type()?.is_file() || !seen.insert(name) {
            return Err(Error::UnsafeBundle);
        }
        if seen.len() > 8 {
            return Err(Error::UnsafeBundle);
        }
    }
    if !bootstrap_auth::FILES
        .iter()
        .all(|name| seen.contains(*name))
        || !seen.contains(bootstrap_upgrade::ENVELOPE)
    {
        return Err(Error::UnsafeBundle);
    }
    Ok(())
}
fn bounded_read(file: &mut File, limit: u64, cancelled: &AtomicBool) -> Result<Vec<u8>, Error> {
    let size = file.metadata()?.len();
    if size == 0 || size > limit || size > usize::MAX as u64 {
        return Err(Error::InvalidLimits);
    }
    let mut bytes = Vec::with_capacity(size as usize);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancel(cancelled)?;
        let count = file.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        if bytes
            .len()
            .checked_add(count)
            .is_none_or(|n| n > size as usize)
        {
            return Err(Error::UnsafeBundle);
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    if bytes.len() != size as usize {
        return Err(Error::UnsafeBundle);
    }
    Ok(bytes)
}
fn open_guard(path: &Path, directory: bool) -> Result<File, Error> {
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::*;
        let file = File::options()
            .read(true)
            .share_mode(if directory {
                FILE_SHARE_READ | FILE_SHARE_WRITE
            } else {
                FILE_SHARE_READ
            })
            .custom_flags(
                FILE_FLAG_OPEN_REPARSE_POINT
                    | if directory {
                        FILE_FLAG_BACKUP_SEMANTICS
                    } else {
                        0
                    },
            )
            .open(path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
        {
            return Err(Error::UnsafeBundle);
        }
        Ok(file)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, directory);
        Err(Error::UnsupportedPlatform)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use embercord_core::{
        bootstrap_auth::{BootstrapMetadata, Support},
        release_auth::KeySpec,
        release_manifest::Version,
    };
    use std::{io::Write, path::PathBuf, sync::atomic::AtomicU64};
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "embercord-setup-bootstrap-upgrade-fixture-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let resolved = self.0.canonicalize().unwrap();
            let temp = std::env::temp_dir().canonicalize().unwrap();
            assert_eq!(resolved.parent(), Some(temp.as_path()));
            assert!(
                resolved
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("embercord-setup-bootstrap-upgrade-fixture-")
            );
            fs::remove_dir_all(resolved).unwrap();
        }
    }
    fn payload(files: &[Vec<u8>; 6]) -> BootstrapPayload<'_> {
        BootstrapPayload {
            launcher: &files[0],
            setup: &files[1],
            license: &files[2],
            notices: &files[3],
            gate_license: &files[4],
            corresponding_source: &files[5],
        }
    }
    fn files(sequence: u64) -> [Vec<u8>; 6] {
        std::array::from_fn(|i| {
            format!("synthetic public bootstrap member {sequence}/{i}").into_bytes()
        })
    }
    fn signed(
        sequence: u64,
        predecessor: Option<String>,
        files: &[Vec<u8>; 6],
    ) -> (Vec<u8>, Keyring) {
        // Type inference uses the public signing helper's SigningKey parameter; no new Setup
        // crypto dependency or production signing/trust path is introduced by this fixture.
        let key = [97u8; 32].into();
        let bytes = bootstrap_auth::manifest_bytes(
            &BootstrapMetadata {
                version: Version {
                    major: 1,
                    minor: sequence as u32,
                    patch: 0,
                },
                channel: embercord_core::bootstrap_support::compiled().channel,
                sequence,
                support: Support {
                    protocol: 1,
                    runtime_abi: 1,
                    package_abi: 1,
                    catalog_schema: 1,
                    settings_schema: 1,
                },
                authorized_predecessor: predecessor,
            },
            &payload(files),
        )
        .unwrap();
        let envelope = bootstrap_auth::sign_manifest(&key, &bytes).unwrap();
        let keys = Keyring::from_trusted_keys(&[KeySpec {
            public_key: key.verifying_key().to_bytes(),
            channel: embercord_core::bootstrap_support::compiled().channel,
            sequence_min: 1,
            sequence_max: 10,
        }])
        .unwrap();
        (envelope.bytes().to_vec(), keys)
    }
    fn directory(path: &Path, files: &[Vec<u8>; 6], envelope: &[u8]) {
        fs::create_dir(path).unwrap();
        for (name, bytes) in bootstrap_auth::FILES.iter().zip(files) {
            fs::write(path.join(name), bytes).unwrap();
        }
        fs::write(path.join(bootstrap_upgrade::ENVELOPE), envelope).unwrap();
        // Producer convenience file is allowed, but even deliberately unrelated content supplies
        // no authority. The envelope and all six authenticated bytes alone govern the action.
        fs::write(
            path.join(UNSIGNED_MANIFEST),
            b"unsigned convenience is not authority",
        )
        .unwrap();
    }
    #[test]
    fn production_and_development_authority_gates_precede_all_path_io() {
        let invalid = Path::new("not-an-install-or-bundle");
        let cancelled = AtomicBool::new(false);
        let options = Options {
            max_payload_bytes: 1,
            cancelled: &cancelled,
        };
        let support = embercord_core::bootstrap_support::compiled();
        assert!(matches!(
            run(
                invalid,
                invalid,
                invalid,
                &options,
                &Keyring::unconfigured(),
                false,
                &support
            ),
            Err(Error::UnconfiguredTrust)
        ));
        let (_, keys) = signed(1, None, &files(1));
        assert!(matches!(
            run(invalid, invalid, invalid, &options, &keys, true, &support),
            Err(Error::PinnedDevelopmentBuild)
        ));
        cancelled.store(true, Ordering::Relaxed);
        assert!(matches!(
            run(invalid, invalid, invalid, &options, &keys, false, &support),
            Err(Error::Cancelled)
        ));
    }
    #[test]
    fn explicit_signed_bundle_upgrade_retains_source_guards_and_other_owners() {
        let temp = Temp::new();
        let root = temp.0.join("Embercord");
        let old_dir = temp.0.join("predecessor");
        let new_dir = temp.0.join("candidate");
        let old_files = files(1);
        let new_files = files(2);
        let (old_envelope, keys) = signed(1, None, &old_files);
        let old_bundle =
            bootstrap_auth::verify_bundle(&keys, &old_envelope, &payload(&old_files)).unwrap();
        let (new_envelope, _) = signed(2, Some(old_bundle.identity().into()), &new_files);
        directory(&old_dir, &old_files, &old_envelope);
        directory(&new_dir, &new_files, &new_envelope);
        embercord_core::bootstrap_install::install_bootstrap(
            &root,
            &payload(&old_files),
            old_bundle.version(),
        )
        .unwrap();
        fs::write(root.join(bootstrap_upgrade::ENVELOPE), &old_envelope).unwrap();
        for (name, bytes) in [
            ("profile-sentinel", b"preferences".as_slice()),
            ("custom-sentinel", b"custom plugin".as_slice()),
            ("draft-sentinel", b"unsent draft".as_slice()),
            ("shortcut-sentinel", b"owned routing".as_slice()),
        ] {
            fs::write(root.join(name), bytes).unwrap();
        }
        let cancelled = AtomicBool::new(false);
        let mut budget = 1024 * 1024;
        let held = BundleInput::read(&new_dir, &mut budget, &cancelled).unwrap();
        assert!(
            File::options()
                .write(true)
                .open(new_dir.join("Embercord-source.zip"))
                .is_err()
        );
        drop(held);
        // An authenticated source mismatch is rejected before the installed predecessor changes.
        let mut corrupt = File::options()
            .write(true)
            .truncate(true)
            .open(new_dir.join("Embercord-source.zip"))
            .unwrap();
        corrupt.write_all(b"changed source").unwrap();
        drop(corrupt);
        let options = Options {
            max_payload_bytes: 1024 * 1024,
            cancelled: &cancelled,
        };
        assert!(matches!(
            run(
                &root,
                &old_dir,
                &new_dir,
                &options,
                &keys,
                false,
                &embercord_core::bootstrap_support::compiled()
            ),
            Err(Error::Authentication(_))
        ));
        assert_eq!(fs::read(root.join("Embercord.exe")).unwrap(), old_files[0]);
        fs::write(new_dir.join("Embercord-source.zip"), &new_files[5]).unwrap();
        let result = run(
            &root,
            &old_dir,
            &new_dir,
            &options,
            &keys,
            false,
            &embercord_core::bootstrap_support::compiled(),
        )
        .unwrap();
        assert_eq!(result.previous_identity, old_bundle.identity());
        assert!(!result.resumed);
        for (name, bytes) in bootstrap_auth::FILES.iter().zip(&new_files) {
            assert_eq!(fs::read(root.join(name)).unwrap(), *bytes);
        }
        for (name, bytes) in [
            ("profile-sentinel", b"preferences".as_slice()),
            ("custom-sentinel", b"custom plugin".as_slice()),
            ("draft-sentinel", b"unsent draft".as_slice()),
            ("shortcut-sentinel", b"owned routing".as_slice()),
        ] {
            assert_eq!(fs::read(root.join(name)).unwrap(), bytes);
        }
        assert!(matches!(
            run(
                &root,
                &old_dir,
                &new_dir,
                &options,
                &keys,
                false,
                &embercord_core::bootstrap_support::compiled()
            ),
            Err(Error::Upgrade(_))
        ));
    }
}
