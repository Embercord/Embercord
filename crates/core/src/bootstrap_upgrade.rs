//! Explicit offline replacement of an already authenticated stable bootstrap.
//! Runtime selection, private data and native launch routing are never transaction members.
use crate::{
    bootstrap_auth::{self, AuthenticatedBootstrapBundle},
    bootstrap_install::{BootstrapPayload, Receipt, parse_receipt},
    install,
    release_store::{self, Held},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io,
    path::Path,
};

pub(crate) const MARKER: &str = ".bootstrap-upgrade.json";
pub(crate) const STAGE: &str = ".bootstrap-upgrade-stage";
pub const ENVELOPE: &str = "bootstrap-bundle-envelope.json";
const RECEIPT: &str = "bootstrap-install.json";
const RECEIPT_LIMIT: usize = 16384;
const ENVELOPE_LIMIT: usize = bootstrap_auth::MAX_ENVELOPE_BYTES;
const PLAN_LIMIT: usize = ENVELOPE_LIMIT * 4 + RECEIPT_LIMIT * 2 + 4096;
const NAMES: [&str; 6] = bootstrap_auth::FILES;

pub struct UpgradeLimits {
    /// Combined complete old/new payload bytes. Must be between one byte and one GiB.
    pub max_payload_bytes: u64,
}
#[derive(Debug, Eq, PartialEq)]
pub struct UpgradeOutcome {
    pub previous_identity: String,
    pub installed_identity: String,
    pub resumed: bool,
}
#[derive(Debug)]
pub enum Error {
    Authentication(bootstrap_auth::Error),
    Store(release_store::Error),
    Io(io::Error),
    InvalidLimits,
    OwnershipChanged,
    RecoveryRequired,
    #[cfg(test)]
    Interrupted,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Authentication(_) => "bootstrap authentication failed",
            Self::Store(_) | Self::Io(_) => "bootstrap filesystem operation failed",
            Self::InvalidLimits => "invalid bootstrap upgrade limits",
            Self::OwnershipChanged => "bootstrap ownership changed",
            Self::RecoveryRequired => "bootstrap recovery is required",
            #[cfg(test)]
            Self::Interrupted => "synthetic interruption",
        })
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<release_store::Error> for Error {
    fn from(e: release_store::Error) -> Self {
        Self::Store(e)
    }
}
impl From<bootstrap_auth::Error> for Error {
    fn from(e: bootstrap_auth::Error) -> Self {
        Self::Authentication(e)
    }
}

#[derive(Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: u32,
    old_envelope: String,
    new_envelope: String,
    old_receipt: String,
}
#[derive(Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct BaselinePlan {
    schema: u32,
    operation: String,
    envelope: String,
}
fn payload_members<'a>(payload: &'a BootstrapPayload<'_>) -> [&'a [u8]; 6] {
    [
        payload.launcher,
        payload.setup,
        payload.license,
        payload.notices,
        payload.gate_license,
        payload.corresponding_source,
    ]
}
fn present(path: &Path) -> Result<bool, Error> {
    install::safe_path(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn receipt_matches(bytes: &[u8], bundle: &AuthenticatedBootstrapBundle) -> Result<(), Error> {
    // Use the ordinary installer's strict parser for both legacy Stable and channel receipts.
    let receipt = parse_receipt(bytes)?;
    if bundle
        .artifacts()
        .any(|a| !receipt.matches(bundle.version(), bundle.channel(), a.name, a.sha256))
    {
        return Err(Error::OwnershipChanged);
    }
    Ok(())
}
fn new_receipt(bundle: &AuthenticatedBootstrapBundle) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(&Receipt::for_channel(
        bundle.version(),
        bundle.channel(),
        bundle
            .artifacts()
            .map(|a| (a.name.to_owned(), a.sha256.to_owned()))
            .collect(),
    ))
    .map_err(|_| Error::OwnershipChanged)
}
pub(crate) fn settled(root: &Path) -> Result<(), Error> {
    for name in [
        "install.json",
        "update-journal.json",
        ".update-stage",
        ".active-release.json.next",
        ".update-journal.json.next",
        ".versioned-uninstall.json",
        ".release-prune.json",
        ".runtime-repair.json",
        "..runtime-repair.json.next",
        ".runtime-repair-stage",
    ] {
        if present(&root.join(name))? {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}
fn writer(root: &Path) -> Result<File, Error> {
    writer_with_create(root, false)
}
fn writer_with_create(root: &Path, create: bool) -> Result<File, Error> {
    install::validate_root(root)?;
    #[cfg(windows)]
    if !matches!(root.components().next(), Some(std::path::Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err(Error::OwnershipChanged);
    }
    if !fs::metadata(root)?.is_dir() {
        return Err(Error::OwnershipChanged);
    }
    let path = root.join(".release-writer.lock");
    install::safe_path(&path)?;
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::*;
        let file = File::options()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
            || info.nNumberOfLinks != 1
        {
            return Err(Error::OwnershipChanged);
        }
        file.try_lock().map_err(|_| Error::RecoveryRequired)?;
        Ok(file)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, create);
        Err(io::Error::new(io::ErrorKind::Unsupported, "Windows bootstrap only").into())
    }
}

fn baseline_quiet(root: &Path) -> Result<(), Error> {
    settled(root)?;
    // This first-bootstrap entry cannot decide compatibility with an active runtime. It never
    // converts a legacy/unsigned installation or resumes another install transaction.
    if present(&root.join("active-release.json"))? {
        return Err(Error::RecoveryRequired);
    }
    match fs::read_dir(root) {
        Ok(entries) => {
            for entry in entries {
                if entry?
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".transaction-")
                {
                    return Err(Error::RecoveryRequired);
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
fn empty_baseline(root: &Path) -> Result<(), Error> {
    baseline_quiet(root)?;
    if present(&root.join(STAGE))? {
        return Err(Error::RecoveryRequired);
    }
    for name in NAMES.into_iter().chain([RECEIPT, ENVELOPE]) {
        if present(&root.join(name))? {
            return Err(Error::OwnershipChanged);
        }
    }
    Ok(())
}

/// Same guarded fixed-member transaction and blocking marker as explicit bootstrap upgrades.
/// A separate strict plan variant cannot be interpreted as a replacement transition.
pub(crate) fn install_baseline(
    root: &Path,
    bundle: &AuthenticatedBootstrapBundle,
    payload: &BootstrapPayload<'_>,
    context: &bootstrap_auth::FreshInstallContext,
) -> Result<(), Error> {
    install_baseline_checked(root, bundle, payload, context, |_| Ok(()))
}

pub(crate) fn install_baseline_checked(
    root: &Path,
    bundle: &AuthenticatedBootstrapBundle,
    payload: &BootstrapPayload<'_>,
    context: &bootstrap_auth::FreshInstallContext,
    mut checkpoint: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    // Fresh policy and all signed public bytes are checked before any root operation. The
    // predecessor authorizes replacement only: the exact latest chain bundle may install fresh.
    bundle.check_fresh_install(context)?;
    bundle.verify_payload(payload)?;
    let members = payload_members(payload);
    let total = members
        .iter()
        .try_fold(0u64, |sum, bytes| sum.checked_add(bytes.len() as u64))
        .ok_or(Error::InvalidLimits)?;
    if total > 1024 * 1024 * 1024 || bundle.envelope_bytes().len() > ENVELOPE_LIMIT {
        return Err(Error::InvalidLimits);
    }
    install::validate_root(root)?;
    #[cfg(not(windows))]
    return Err(io::Error::new(io::ErrorKind::Unsupported, "Windows bootstrap only").into());
    #[cfg(windows)]
    if !matches!(root.components().next(), Some(std::path::Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err(Error::OwnershipChanged);
    }
    let marker_path = root.join(MARKER);
    let resumed = present(&marker_path)?;
    if !resumed {
        empty_baseline(root)?;
        fs::create_dir_all(root)?;
    }
    let _writer = writer_with_create(root, !resumed)?;
    baseline_quiet(root)?;
    let mut marker = if resumed {
        Some(Held::member(&marker_path)?)
    } else {
        empty_baseline(root)?;
        None
    };
    let plan = BaselinePlan {
        schema: 1,
        operation: "baseline-install".into(),
        envelope: String::from_utf8(bundle.envelope_bytes().to_vec())
            .map_err(|_| Error::OwnershipChanged)?,
    };
    let plan_bytes = serde_json::to_vec(&plan).map_err(|_| Error::OwnershipChanged)?;
    if plan_bytes.len() > PLAN_LIMIT {
        return Err(Error::InvalidLimits);
    }
    if let Some(held) = marker.as_mut() {
        let bytes = held.bytes(PLAN_LIMIT)?;
        let actual: BaselinePlan =
            serde_json::from_slice(&bytes).map_err(|_| Error::OwnershipChanged)?;
        if actual != plan || bytes != plan_bytes {
            return Err(Error::OwnershipChanged);
        }
    }
    let receipt = new_receipt(bundle)?;
    let names = NAMES
        .into_iter()
        .chain([RECEIPT, ENVELOPE])
        .collect::<Vec<_>>();
    let bytes = members
        .into_iter()
        .chain([receipt.as_slice(), bundle.envelope_bytes()])
        .collect::<Vec<_>>();
    let stage = root.join(STAGE);
    let mut staged: Vec<Option<Held>> = (0..names.len()).map(|_| None).collect();
    let mut complete = vec![false; names.len()];
    if present(&stage)? {
        if !resumed {
            return Err(Error::RecoveryRequired);
        }
        for entry in fs::read_dir(&stage)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| Error::OwnershipChanged)?;
            let index: usize = name
                .strip_prefix("new-")
                .ok_or(Error::OwnershipChanged)?
                .parse()
                .map_err(|_| Error::OwnershipChanged)?;
            if index >= names.len() || name != format!("new-{index}") {
                return Err(Error::OwnershipChanged);
            }
            let mut held = Held::member(&entry.path())?;
            let actual = held.bytes(bytes[index].len())?;
            if !bytes[index].starts_with(&actual) {
                return Err(Error::OwnershipChanged);
            }
            complete[index] = actual.len() == bytes[index].len();
            staged[index] = Some(held);
        }
    }
    let mut targets = Vec::new();
    for (index, name) in names.iter().enumerate() {
        if present(&root.join(name))? {
            if !resumed {
                return Err(Error::OwnershipChanged);
            }
            let mut held = Held::member(&root.join(name))?;
            if held.digest(bytes[index].len() as u64)? != install::sha256(bytes[index]) {
                return Err(Error::OwnershipChanged);
            }
            targets.push(Some(held));
        } else {
            targets.push(None);
        }
    }
    // No target, stage or marker is changed until every surviving object is proven to this plan.
    if marker.is_none() {
        let mut held = Held::open(&marker_path, false, true)?;
        held.write_new(&plan_bytes)?;
        marker = Some(held);
    }
    checkpoint(0)?;
    let releases = root.join("releases");
    install::safe_path(&releases)?;
    fs::create_dir_all(releases)?;
    if !present(&stage)? {
        fs::create_dir(&stage)?;
    }
    for index in 0..names.len() {
        if targets[index].is_some() {
            continue;
        }
        if !complete[index] {
            if let Some(held) = staged[index].take() {
                held.delete()?;
            }
            let mut held = Held::open(&stage.join(format!("new-{index}")), false, true)?;
            held.write_new(bytes[index])?;
            staged[index] = Some(held);
        }
    }
    for (index, name) in names.iter().enumerate() {
        if targets[index].is_none() {
            let held = staged[index].take().ok_or(Error::RecoveryRequired)?;
            held.rename_new(&root.join(name))?;
            targets[index] = Some(held);
        }
        checkpoint(index + 1)?;
    }
    for (held, expected) in targets.iter_mut().zip(&bytes) {
        if held
            .as_mut()
            .ok_or(Error::RecoveryRequired)?
            .digest(expected.len() as u64)?
            != install::sha256(expected)
        {
            return Err(Error::OwnershipChanged);
        }
    }
    for held in staged.into_iter().flatten() {
        held.delete()?;
    }
    Held::open(&stage, true, false)?.delete()?;
    checkpoint(usize::MAX)?;
    let mut marker = marker.ok_or(Error::RecoveryRequired)?;
    if marker.bytes(PLAN_LIMIT)? != plan_bytes {
        return Err(Error::OwnershipChanged);
    }
    marker.delete()?;
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::{
        bootstrap_auth::{BootstrapMetadata, Support},
        release_auth::{KeySpec, Keyring},
        release_manifest::Version,
    };
    use ed25519_dalek::SigningKey;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let base = std::env::temp_dir().join(format!(
                "embercord-bootstrap-upgrade-fixture-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&base).unwrap();
            Self(base.join("Embercord"))
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let base = self.0.parent().unwrap();
            assert!(base.starts_with(std::env::temp_dir()));
            assert!(
                base.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("embercord-bootstrap-upgrade-fixture-")
            );
            let _ = fs::remove_dir_all(base);
        }
    }
    fn payload(new: bool) -> BootstrapPayload<'static> {
        BootstrapPayload {
            launcher: if new {
                b"new synthetic launcher"
            } else {
                b"old synthetic launcher"
            },
            setup: if new {
                b"new synthetic Setup"
            } else {
                b"old synthetic Setup"
            },
            license: b"synthetic license",
            notices: b"synthetic notices",
            gate_license: b"synthetic gate",
            corresponding_source: if new {
                b"new synthetic complete source"
            } else {
                b"old synthetic complete source"
            },
        }
    }
    fn bundle(
        sequence: u64,
        predecessor: Option<String>,
        payload: &BootstrapPayload<'_>,
    ) -> AuthenticatedBootstrapBundle {
        // This deterministic test key never leaves the isolated fixture or provisions production.
        let key = SigningKey::from_bytes(&[97; 32]);
        let keys = Keyring::from_trusted_keys(&[KeySpec {
            public_key: key.verifying_key().to_bytes(),
            channel: crate::bootstrap_support::compiled().channel,
            sequence_min: 1,
            sequence_max: 10,
        }])
        .unwrap();
        let manifest = bootstrap_auth::manifest_bytes(
            &BootstrapMetadata {
                version: Version {
                    major: 1,
                    minor: sequence as u32,
                    patch: 0,
                },
                channel: crate::bootstrap_support::compiled().channel,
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
            payload,
        )
        .unwrap();
        let envelope = bootstrap_auth::sign_manifest(&key, &manifest).unwrap();
        bootstrap_auth::verify_bundle(&keys, envelope.bytes(), payload).unwrap()
    }
    fn baseline(t: &Temp, old: &AuthenticatedBootstrapBundle, payload: &BootstrapPayload<'_>) {
        crate::bootstrap_install::install_bootstrap(&t.0, payload, old.version()).unwrap();
        // Explicit authenticated baseline provisioning belongs to initial Setup integration.
        fs::write(t.0.join(ENVELOPE), old.envelope_bytes()).unwrap();
        fs::create_dir_all(t.0.join("private/custom")).unwrap();
        for (name, value) in [
            ("private/profile.json", b"private preferences".as_slice()),
            (
                "private/custom/package.json",
                b"private custom package".as_slice(),
            ),
            (
                "releases/runtime-sentinel",
                b"immutable runtime sentinel".as_slice(),
            ),
            ("routing-sentinel", b"native routing sentinel".as_slice()),
        ] {
            fs::write(t.0.join(name), value).unwrap();
        }
    }
    fn sentinels(t: &Temp) {
        for (name, value) in [
            ("private/profile.json", b"private preferences".as_slice()),
            (
                "private/custom/package.json",
                b"private custom package".as_slice(),
            ),
            (
                "releases/runtime-sentinel",
                b"immutable runtime sentinel".as_slice(),
            ),
            ("routing-sentinel", b"native routing sentinel".as_slice()),
        ] {
            assert_eq!(fs::read(t.0.join(name)).unwrap(), value);
        }
    }
    #[test]
    fn upgrade_receipt_retains_signed_channel_and_rejects_relabeling() {
        use crate::release_manifest::Channel;
        let old = bundle(1, None, &payload(false));
        receipt_matches(&new_receipt(&old).unwrap(), &old).unwrap();
        let other = if old.channel() == Channel::Stable {
            Channel::Experimental
        } else {
            Channel::Stable
        };
        let files = old
            .artifacts()
            .map(|a| (a.name.to_owned(), a.sha256.to_owned()))
            .collect();
        let relabeled =
            serde_json::to_vec(&Receipt::for_channel(old.version(), other, files)).unwrap();
        assert!(matches!(
            receipt_matches(&relabeled, &old),
            Err(Error::OwnershipChanged)
        ));
    }

    #[test]
    fn authenticated_upgrade_resumes_exact_owned_transition_and_preserves_other_owners() {
        let old_payload = payload(false);
        let new_payload = payload(true);
        let old = bundle(1, None, &old_payload);
        let new = bundle(2, Some(old.identity().into()), &new_payload);
        let limits = UpgradeLimits {
            max_payload_bytes: 1024 * 1024,
        };
        // Before staging, after vacating a target, after payload publication, after receipt
        // publication, and after stage cleanup all use the same authenticated recovery API.
        for stop in [0, 100, 1, 7, usize::MAX] {
            let t = Temp::new();
            baseline(&t, &old, &old_payload);
            assert!(matches!(
                upgrade_checked(
                    &t.0,
                    &old,
                    &old_payload,
                    &new,
                    &new_payload,
                    &limits,
                    |at| if at == stop {
                        Err(Error::Interrupted)
                    } else {
                        Ok(())
                    }
                ),
                Err(Error::Interrupted)
            ));
            assert!(matches!(
                release_store::ReleaseStore::open(&t.0),
                Err(release_store::Error::RecoveryRequired)
            ));
            if stop == 0 {
                // A terminated stage write is recoverable only while its surviving bytes
                // are an exact nonempty prefix of the authenticated complete new member.
                fs::create_dir(t.0.join(STAGE)).unwrap();
                fs::write(t.0.join(STAGE).join("new-1"), &new_payload.setup[..4]).unwrap();
            }
            let report =
                upgrade_bootstrap(&t.0, &old, &old_payload, &new, &new_payload, &limits).unwrap();
            assert!(report.resumed);
            assert_eq!(report.previous_identity, old.identity());
            assert_eq!(report.installed_identity, new.identity());
            for (name, expected) in NAMES.iter().zip(payload_members(&new_payload)) {
                assert_eq!(fs::read(t.0.join(name)).unwrap(), expected);
            }
            receipt_matches(&fs::read(t.0.join(RECEIPT)).unwrap(), &new).unwrap();
            assert_eq!(fs::read(t.0.join(ENVELOPE)).unwrap(), new.envelope_bytes());
            assert!(!t.0.join(MARKER).exists());
            assert!(!t.0.join(STAGE).exists());
            sentinels(&t);
        }
    }
    #[test]
    fn upgrade_refuses_wrong_lineage_payload_and_foreign_arrivals_without_overwrite() {
        let old_payload = payload(false);
        let new_payload = payload(true);
        let old = bundle(1, None, &old_payload);
        let new = bundle(2, Some(old.identity().into()), &new_payload);
        let wrong = bundle(2, Some("a".repeat(64)), &new_payload);
        let limits = UpgradeLimits {
            max_payload_bytes: 1024 * 1024,
        };
        let absent = Temp::new();
        assert!(matches!(
            upgrade_bootstrap(&absent.0, &old, &old_payload, &wrong, &new_payload, &limits),
            Err(Error::Authentication(_))
        ));
        assert!(matches!(
            upgrade_bootstrap(&absent.0, &old, &old_payload, &new, &old_payload, &limits),
            Err(Error::Authentication(_))
        ));
        assert!(!absent.0.exists());
        for edit in ["root", "stage", "arrival"] {
            let t = Temp::new();
            baseline(&t, &old, &old_payload);
            let result = upgrade_checked(
                &t.0,
                &old,
                &old_payload,
                &new,
                &new_payload,
                &limits,
                |at| {
                    if at == 100 {
                        if edit == "arrival" {
                            fs::write(t.0.join("Embercord.exe"), b"foreign arrival").unwrap();
                            Ok(())
                        } else {
                            Err(Error::Interrupted)
                        }
                    } else {
                        Ok(())
                    }
                },
            );
            if edit == "arrival" {
                assert!(result.is_err());
                assert_eq!(
                    fs::read(t.0.join("Embercord.exe")).unwrap(),
                    b"foreign arrival"
                );
            } else {
                assert!(matches!(result, Err(Error::Interrupted)));
                let path = if edit == "root" {
                    t.0.join("EmbercordSetup.exe")
                } else {
                    t.0.join(STAGE).join("new-1")
                };
                fs::write(&path, b"foreign changed bytes").unwrap();
                let marker = fs::read(t.0.join(MARKER)).unwrap();
                assert!(
                    upgrade_bootstrap(&t.0, &old, &old_payload, &new, &new_payload, &limits)
                        .is_err()
                );
                assert_eq!(fs::read(path).unwrap(), b"foreign changed bytes");
                assert_eq!(fs::read(t.0.join(MARKER)).unwrap(), marker);
            }
            assert_eq!(
                fs::read(t.0.join(STAGE).join("old-0")).unwrap(),
                old_payload.launcher
            );
            sentinels(&t);
        }
    }
}

/// Upgrade only an existing authenticated bootstrap through its explicitly signed predecessor.
/// The caller must reauthenticate both complete bundles on every retry. A receipt without the
/// exact old signed envelope never authorizes conversion. This operation performs no discovery,
/// download, launch, native registration, runtime activation or private-data access.
pub fn upgrade_bootstrap(
    root: &Path,
    old: &AuthenticatedBootstrapBundle,
    old_payload: &BootstrapPayload<'_>,
    new: &AuthenticatedBootstrapBundle,
    new_payload: &BootstrapPayload<'_>,
    limits: &UpgradeLimits,
) -> Result<UpgradeOutcome, Error> {
    upgrade_checked(root, old, old_payload, new, new_payload, limits, |_| Ok(()))
}

fn upgrade_checked(
    root: &Path,
    old: &AuthenticatedBootstrapBundle,
    old_payload: &BootstrapPayload<'_>,
    new: &AuthenticatedBootstrapBundle,
    new_payload: &BootstrapPayload<'_>,
    limits: &UpgradeLimits,
    mut checkpoint: impl FnMut(usize) -> Result<(), Error>,
) -> Result<UpgradeOutcome, Error> {
    // Authentication, exact transition authority and complete payload hashes precede root I/O.
    new.authorizes_upgrade_from(old)?;
    let before = old.support();
    let after = new.support();
    // Compatibility only: numeric ordering never grants upgrade authority. Exact support
    // changes need a separately reviewed runtime migration, beyond this bootstrap-only slice.
    if new.numeric_version() < old.numeric_version()
        || before.protocol != after.protocol
        || before.runtime_abi != after.runtime_abi
        || before.package_abi != after.package_abi
        || before.catalog_schema != after.catalog_schema
        || before.settings_schema != after.settings_schema
    {
        return Err(Error::OwnershipChanged);
    }
    let old_members = payload_members(old_payload);
    let new_members = payload_members(new_payload);
    let total = old_members
        .iter()
        .chain(new_members.iter())
        .try_fold(0u64, |sum, bytes| {
            sum.checked_add(bytes.len() as u64)
                .ok_or(Error::InvalidLimits)
        })?;
    if !(1..=1024 * 1024 * 1024).contains(&limits.max_payload_bytes)
        || total > limits.max_payload_bytes
        || old.envelope_bytes().len() > ENVELOPE_LIMIT
        || new.envelope_bytes().len() > ENVELOPE_LIMIT
    {
        return Err(Error::InvalidLimits);
    }
    old.verify_payload(old_payload)?;
    new.verify_payload(new_payload)?;
    let _writer = writer(root)?;
    settled(root)?;
    let marker_path = root.join(MARKER);
    let resumed = present(&marker_path)?;
    if !resumed && present(&root.join(STAGE))? {
        return Err(Error::RecoveryRequired);
    }
    let mut marker = if resumed {
        Some(Held::member(&marker_path)?)
    } else {
        None
    };
    let new_receipt = new_receipt(new)?;
    let plan = if let Some(held) = marker.as_mut() {
        let plan: Plan = serde_json::from_slice(&held.bytes(PLAN_LIMIT)?)
            .map_err(|_| Error::OwnershipChanged)?;
        if plan.schema != 1
            || plan.old_envelope.as_bytes() != old.envelope_bytes()
            || plan.new_envelope.as_bytes() != new.envelope_bytes()
        {
            return Err(Error::OwnershipChanged);
        }
        receipt_matches(plan.old_receipt.as_bytes(), old)?;
        plan
    } else {
        let receipt_bytes = Held::member(&root.join(RECEIPT))?.bytes(RECEIPT_LIMIT)?;
        receipt_matches(&receipt_bytes, old)?;
        Plan {
            schema: 1,
            old_envelope: String::from_utf8(old.envelope_bytes().to_vec())
                .map_err(|_| Error::OwnershipChanged)?,
            new_envelope: String::from_utf8(new.envelope_bytes().to_vec())
                .map_err(|_| Error::OwnershipChanged)?,
            old_receipt: String::from_utf8(receipt_bytes).map_err(|_| Error::OwnershipChanged)?,
        }
    };
    let plan_bytes = serde_json::to_vec(&plan).map_err(|_| Error::OwnershipChanged)?;
    if plan_bytes.len() > PLAN_LIMIT {
        return Err(Error::InvalidLimits);
    }
    if let Some(held) = marker.as_mut() {
        if held.bytes(PLAN_LIMIT)? != plan_bytes {
            return Err(Error::OwnershipChanged);
        }
    }
    let stage = root.join(STAGE);
    let names = NAMES
        .iter()
        .copied()
        .chain([RECEIPT, ENVELOPE])
        .collect::<Vec<_>>();
    let bytes = new_members
        .iter()
        .copied()
        .chain([new_receipt.as_slice(), new.envelope_bytes()])
        .collect::<Vec<_>>();
    let old_bytes = old_members
        .iter()
        .copied()
        .chain([plan.old_receipt.as_bytes(), old.envelope_bytes()])
        .collect::<Vec<_>>();
    let mut staged: Vec<Option<Held>> = (0..names.len()).map(|_| None).collect();
    let mut complete = vec![false; names.len()];
    let mut backups: Vec<Option<Held>> = (0..names.len()).map(|_| None).collect();
    if present(&stage)? {
        for entry in fs::read_dir(&stage)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| Error::OwnershipChanged)?;
            let (backup, suffix) = if let Some(s) = name.strip_prefix("old-") {
                (true, s)
            } else if let Some(s) = name.strip_prefix("new-") {
                (false, s)
            } else {
                return Err(Error::OwnershipChanged);
            };
            let index: usize = suffix.parse().map_err(|_| Error::OwnershipChanged)?;
            if index >= names.len()
                || name != format!("{}-{index}", if backup { "old" } else { "new" })
            {
                return Err(Error::OwnershipChanged);
            }
            let mut held = Held::member(&entry.path())?;
            // A terminated sequential stage write can leave only an exact signed-byte prefix.
            // Validate every surviving staged member before replacing even an owned partial file.
            let expected = if backup {
                old_bytes[index]
            } else {
                bytes[index]
            };
            let actual = held.bytes(expected.len())?;
            if (backup && actual != expected) || (!backup && !expected.starts_with(&actual)) {
                return Err(Error::OwnershipChanged);
            }
            if backup {
                backups[index] = Some(held);
            } else {
                complete[index] = actual.len() == expected.len();
                staged[index] = Some(held);
            }
        }
    }
    let mut targets = Vec::new();
    for (index, name) in names.iter().enumerate() {
        if !present(&root.join(name))? {
            if !resumed || backups[index].is_none() {
                return Err(Error::OwnershipChanged);
            }
            targets.push(None);
            continue;
        }
        let mut held = Held::member(&root.join(name))?;
        let size = held.size()?;
        if size != old_bytes[index].len() as u64 && !(resumed && size == bytes[index].len() as u64)
        {
            return Err(Error::OwnershipChanged);
        }
        let hash = held.digest(size)?;
        let is_old =
            size == old_bytes[index].len() as u64 && hash == install::sha256(old_bytes[index]);
        let is_new = size == bytes[index].len() as u64 && hash == install::sha256(bytes[index]);
        if !is_old && !(resumed && is_new) {
            return Err(Error::OwnershipChanged);
        }
        targets.push(Some((held, is_new)));
    }
    // Every existing destination and staged object has been checked before any mutation.
    if marker.is_none() {
        let mut held = Held::open(&marker_path, false, true)?;
        held.write_new(&plan_bytes)?;
        marker = Some(held);
    }
    checkpoint(0)?;
    if !present(&stage)? {
        fs::create_dir(&stage)?;
    }
    for index in 0..names.len() {
        if targets[index].as_ref().is_some_and(|(_, is_new)| *is_new) {
            continue;
        }
        if !complete[index] {
            if let Some(held) = staged[index].take() {
                held.delete()?;
            }
            let mut held = Held::open(&stage.join(format!("new-{index}")), false, true)?;
            held.write_new(bytes[index])?;
            staged[index] = Some(held);
        }
    }
    // Move exact guarded originals aside, then publish with no-replace semantics. A foreign
    // arrival in the temporary vacant name is refused, never overwritten by a path replacement.
    for (index, name) in names.iter().enumerate() {
        if targets[index].as_ref().is_some_and(|(_, is_new)| *is_new) {
            continue;
        }
        if let Some((target, _)) = targets[index].take() {
            if backups[index].is_some() {
                target.delete()?;
            } else {
                target.rename_new(&stage.join(format!("old-{index}")))?;
                backups[index] = Some(target);
            }
        }
        checkpoint(100 + index)?;
        let file = staged[index].take().ok_or(Error::RecoveryRequired)?;
        file.rename_new(&root.join(name))?;
        targets[index] = Some((file, true));
        checkpoint(index + 1)?;
    }
    for (target, expected) in targets.iter_mut().zip(&bytes) {
        let file = &mut target.as_mut().ok_or(Error::RecoveryRequired)?.0;
        if file.digest(expected.len() as u64)? != install::sha256(expected) {
            return Err(Error::OwnershipChanged);
        }
    }
    for held in backups.into_iter().chain(staged).flatten() {
        held.delete()?;
    }
    Held::open(&stage, true, false)?.delete()?;
    checkpoint(usize::MAX)?;
    let mut marker = marker.ok_or(Error::RecoveryRequired)?;
    if marker.bytes(PLAN_LIMIT)? != plan_bytes {
        return Err(Error::OwnershipChanged);
    }
    marker.delete()?;
    Ok(UpgradeOutcome {
        previous_identity: old.identity().into(),
        installed_identity: new.identity().into(),
        resumed,
    })
}
