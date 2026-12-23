//! Fixed bootstrap ownership, separate from legacy payloads and authenticated runtime releases.
//! GPL-3.0-or-later. No release activation, network, private settings or recursive cleanup.
use crate::{bootstrap_support, install, release_manifest::Channel, release_store::ReleaseStore};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};

pub(crate) const RECEIPT: &str = "bootstrap-install.json";
const FILES: [&str; 6] = [
    "Embercord.exe",
    "EmbercordSetup.exe",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "SUNBIRD-LICENSE.txt",
    "Embercord-source.zip",
];

pub struct BootstrapPayload<'a> {
    pub launcher: &'a [u8],
    pub setup: &'a [u8],
    pub license: &'a [u8],
    pub notices: &'a [u8],
    pub gate_license: &'a [u8],
    pub corresponding_source: &'a [u8],
}
impl BootstrapPayload<'_> {
    fn members(&self) -> [&[u8]; 6] {
        [
            self.launcher,
            self.setup,
            self.license,
            self.notices,
            self.gate_license,
            self.corresponding_source,
        ]
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    schema: u32,
    product: String,
    version: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_channel"
    )]
    channel: Option<Channel>,
    files: Vec<(String, String)>,
}
fn present_channel<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<Channel>, D::Error> {
    Channel::deserialize(input).map(Some)
}

impl Receipt {
    pub(super) fn for_channel(
        version: &str,
        channel: Channel,
        files: Vec<(String, String)>,
    ) -> Self {
        // Historical Stable installs use v1. Older installers reject channel-specific v2.
        let channel = (channel != Channel::Stable).then_some(channel);
        Self {
            schema: if channel.is_some() { 2 } else { 1 },
            product: "Embercord Bootstrap".into(),
            version: version.into(),
            channel,
            files,
        }
    }

    pub(super) fn matches(&self, version: &str, channel: Channel, name: &str, hash: &str) -> bool {
        self.version == version
            && self.channel.unwrap_or(Channel::Stable) == channel
            && self.files.iter().any(|(n, h)| n == name && h == hash)
    }

    // Only ordinary fixed-file maintenance uses this fallback. Signed bootstrap
    // owners have their own authenticated envelope and are refused before here.
    fn check_installer(&self, version: &str, channel: Channel) -> io::Result<()> {
        if self.version != version {
            return Err(io::Error::other(
                "bootstrap version differs; use its matching installer or an explicit bootstrap upgrade",
            ));
        }
        if self.channel.unwrap_or(Channel::Stable) != channel {
            return Err(io::Error::other(
                "bootstrap channel differs. Use the installer for the existing channel",
            ));
        }
        Ok(())
    }
}
fn valid_version(version: &str) -> bool {
    !version.is_empty() && version.len() <= 128 && !version.chars().any(char::is_control)
}
fn read_receipt(root: &Path) -> io::Result<Option<Receipt>> {
    let path = root.join(RECEIPT);
    install::safe_path(&path)?;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(16385).read_to_end(&mut bytes)?;
    if bytes.len() > 16384 {
        return Err(io::Error::other("oversized bootstrap receipt"));
    }
    Ok(Some(parse_receipt(&bytes)?))
}
pub(super) fn parse_receipt(bytes: &[u8]) -> io::Result<Receipt> {
    if bytes.len() > 16384 {
        return Err(io::Error::other("oversized bootstrap receipt"));
    }
    let receipt: Receipt = serde_json::from_slice(bytes)?;
    if !matches!((receipt.schema, receipt.channel), (1, None) | (2, Some(_)))
        || receipt.product != "Embercord Bootstrap"
        || !valid_version(&receipt.version)
        || receipt.files.len() != FILES.len()
        || FILES
            .iter()
            .any(|name| receipt.files.iter().filter(|(n, _)| n == name).count() != 1)
        || receipt.files.iter().any(|(name, hash)| {
            !FILES.contains(&name.as_str())
                || hash.len() != 64
                || !hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err(io::Error::other("invalid bootstrap receipt"));
    }
    Ok(receipt)
}
pub(crate) fn receipt_members(bytes: &[u8]) -> io::Result<Vec<(String, String)>> {
    Ok(parse_receipt(bytes)?.files)
}
fn reject_legacy(root: &Path) -> io::Result<()> {
    // Ordinary bootstrap APIs must not observe or overwrite a partly upgraded fixed set.
    crate::release_store::reject_bootstrap_upgrade(root).map_err(io::Error::other)?;
    let path = root.join("install.json");
    install::safe_path(&path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::Error::other(
            "legacy installation requires its existing offline repair/uninstall path",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
fn reject_authenticated_owner(root: &Path) -> io::Result<()> {
    let path = root.join(crate::bootstrap_upgrade::ENVELOPE);
    install::safe_path(&path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::Error::other(
            "authenticated bootstrap requires its authenticated maintenance path",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
fn writer(root: &Path) -> io::Result<ReleaseStore> {
    install::validate_root(root)?;
    ReleaseStore::open(root).map_err(io::Error::other)
}
fn installable(root: &Path, version: &str, repair: bool) -> io::Result<()> {
    install::validate_root(root)?;
    reject_legacy(root)?;
    reject_authenticated_owner(root)?;
    if let Some(receipt) = read_receipt(root)? {
        // Routine runtime updates do not authorize replacing the stable bootstrap. In
        // particular, an older Setup must not downgrade an existing launcher merely because
        // the runtime manifest is compatible with that Setup's compiled support.
        receipt.check_installer(version, bootstrap_support::compiled().channel)?;
    } else if repair {
        return Err(io::Error::other("missing bootstrap receipt"));
    } else {
        for name in FILES {
            match fs::symlink_metadata(root.join(name)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
                Ok(_) => {
                    return Err(io::Error::other(
                        "unowned bootstrap destination already exists",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Read-only validation before online staging or installation can create any store marker.
/// Checks fixed member presence, exact existing version and destination ownership, without
/// acquiring a writer. A different bootstrap version needs an explicit bootstrap upgrade path.
pub fn preflight_bootstrap(
    root: &Path,
    payload: &BootstrapPayload<'_>,
    version: &str,
) -> io::Result<()> {
    preflight_for(root, payload, version, false)
}

fn preflight_for(
    root: &Path,
    payload: &BootstrapPayload<'_>,
    version: &str,
    repair: bool,
) -> io::Result<()> {
    if !valid_version(version) {
        return Err(io::Error::other("invalid bootstrap version"));
    }
    let members = payload.members();
    if members.iter().any(|bytes| bytes.is_empty()) {
        return Err(io::Error::other("empty bootstrap payload member"));
    }
    // Refused legacy/unowned paths must not acquire a store owner: even its empty scaffold
    // suppresses the launcher's adjacent-runtime fallback. Repeat under the writer for races.
    installable(root, version, repair)
}

/// Commit only the embedded bootstrap after the same read-only ownership preflight. No signed
/// release record is changed; a pending-stage retry can call this independently of downloading.
pub fn install_bootstrap(
    root: &Path,
    payload: &BootstrapPayload<'_>,
    version: &str,
) -> io::Result<()> {
    preflight_bootstrap(root, payload, version)?;
    let _writer = writer(root)?;
    installable(root, version, false)?;
    write_bootstrap(root, payload, version)
}

/// Explicit first installation of an authenticated bootstrap. Signature/payload proof and trusted
/// channel/freshness policy precede filesystem access. All six program/source files, receipt and
/// signed envelope publish under the existing guarded bootstrap transaction and recovery marker.
/// Existing unsigned receipts/unowned files are never converted; interrupted retries require the
/// exact same signed plan. A signed chain predecessor constrains replacement, not this empty root.
pub fn install_authenticated_bootstrap(
    root: &Path,
    bundle: &crate::bootstrap_auth::AuthenticatedBootstrapBundle,
    payload: &BootstrapPayload<'_>,
    context: &crate::bootstrap_auth::FreshInstallContext,
) -> io::Result<()> {
    crate::bootstrap_upgrade::install_baseline(root, bundle, payload, context)
        .map_err(io::Error::other)
}

/// Explicit offline recovery of a manually staged, never-attempted pending release's bootstrap.
/// Production trust and this binary's development pin precede every filesystem/host operation.
/// Current compiled support must be compatible; its historical Setup identity is not asserted.
/// No download, runtime state change, launch capability or health acknowledgement is involved.
pub fn recover_pending_bootstrap(
    root: &Path,
    phoenix_path: &Path,
    keys: &crate::release_auth::Keyring,
    payload: &BootstrapPayload<'_>,
) -> io::Result<crate::release_store::PendingRelease> {
    if !keys.is_configured() {
        return Err(io::Error::other("release trust is not configured"));
    }
    let development_build = env!("CARGO_PKG_VERSION").ends_with("-dev");
    if development_build {
        return Err(io::Error::other(
            "development builds cannot recover a release bootstrap",
        ));
    }
    let support = crate::bootstrap_support::compiled();
    let phoenix =
        crate::runtime_selection::inspect_phoenix(phoenix_path).map_err(io::Error::other)?;
    let host = crate::release_manifest::HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: phoenix.build_id(),
        phoenix_executable_sha256: phoenix.executable_sha256(),
        now: 0,
        development_build,
        installed: None,
    };
    let result = recover_pending_for_host(root, keys, &host, payload);
    drop(phoenix); // Keep the actual inspected executable guard through verification and writes.
    result
}

/// Internal supplied-host seam. The public real entry retains inspect_phoenix's actual file guard.
pub(crate) fn recover_pending_for_host(
    root: &Path,
    keys: &crate::release_auth::Keyring,
    host: &crate::release_manifest::HostContext<'_>,
    payload: &BootstrapPayload<'_>,
) -> io::Result<crate::release_store::PendingRelease> {
    if !keys.is_configured() {
        return Err(io::Error::other("release trust is not configured"));
    }
    if host.development_build {
        return Err(io::Error::other(
            "development builds cannot recover a release bootstrap",
        ));
    }
    if host.bootstrap < crate::release_store::POLICY_BOOTSTRAP_MINIMUM {
        return Err(io::Error::other("compiled bootstrap support is too old"));
    }
    if payload.members().iter().any(|member| member.is_empty()) {
        return Err(io::Error::other("empty bootstrap payload member"));
    }
    install::validate_root(root)?;
    reject_legacy(root)?;
    reject_authenticated_owner(root)?;
    let writer = ReleaseStore::open_existing(root).map_err(io::Error::other)?;
    reject_legacy(root)?;
    reject_authenticated_owner(root)?;
    let pending = writer
        .pending_bootstrap_recovery(keys, host)
        .map_err(io::Error::other)?;
    if read_receipt(root)?.is_some() {
        return Err(io::Error::other(
            "bootstrap ownership already exists; use matching Repair",
        ));
    }
    // A missing receipt never authorizes overwriting different/unowned bytes. Exact partial
    // members can remain after process termination between fixed-member and receipt renames.
    for (name, expected) in FILES.iter().zip(payload.members()) {
        let path = root.join(name);
        install::safe_path(&path)?;
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(1); // FILE_SHARE_READ: retain the compared file object unchanged.
        }
        let mut file = match options.open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() != expected.len() as u64 {
            return Err(io::Error::other(
                "unowned bootstrap destination differs from this installer",
            ));
        }
        let mut buffer = [0u8; 64 * 1024];
        for chunk in expected.chunks(buffer.len()) {
            file.read_exact(&mut buffer[..chunk.len()])?;
            if &buffer[..chunk.len()] != chunk {
                return Err(io::Error::other(
                    "unowned bootstrap destination differs from this installer",
                ));
            }
        }
        if file.read(&mut buffer[..1])? != 0 {
            return Err(io::Error::other(
                "unowned bootstrap destination differs from this installer",
            ));
        }
    }
    let version = format!(
        "{}.{}.{}",
        host.bootstrap.major, host.bootstrap.minor, host.bootstrap.patch
    );
    write_bootstrap(root, payload, &version)?;
    let damaged = verify_locked_members(root, Some(&version))?;
    if !damaged.is_empty() {
        return Err(io::Error::other("recovered bootstrap verification failed"));
    }
    // writer remains alive through member verification; never reacquire its lock or reset state.
    drop(writer);
    Ok(pending)
}

/// Repair only an existing strictly owned bootstrap with exactly this version. No ordering is
/// inferred for different or opaque versions. Refuse before creating a writer scaffold and repeat
/// the ownership/version checks under the existing writer; pending runtime journals are untouched.
pub fn repair_matching_bootstrap(
    root: &Path,
    payload: &BootstrapPayload<'_>,
    version: &str,
) -> io::Result<()> {
    preflight_for(root, payload, version, true)?;
    let _writer = writer(root)?;
    installable(root, version, true)?;
    write_bootstrap(root, payload, version)
}

/// Result of applying a signed bootstrap bundle to an existing receipt-owned installation.
#[derive(Debug, Eq, PartialEq)]
pub enum SignedBootstrapOutcome {
    Applied,
    AlreadyCurrent,
}

fn parse_numeric_version(text: &str) -> Option<crate::release_manifest::Version> {
    let mut parts = text.split('.');
    let mut next = || -> Option<u32> {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let version = crate::release_manifest::Version {
        major: next()?,
        minor: next()?,
        patch: next()?,
    };
    parts.next().is_none().then_some(version)
}

fn reject_transaction_leftovers(root: &Path) -> io::Result<()> {
    // An incomplete rollback keeps its originals here; never write over that evidence.
    for entry in fs::read_dir(root)? {
        if entry?
            .file_name()
            .to_string_lossy()
            .starts_with(".transaction-")
        {
            return Err(io::Error::other(
                "an interrupted bootstrap transaction needs recovery",
            ));
        }
    }
    Ok(())
}

/// Replace the six bootstrap members of an existing receipt-only installation with the members
/// embedded in the running Setup, authorized by the publisher's bootstrap envelope. Signature,
/// key scope and all six member hashes are checked before any root access; the signed support
/// must equal the caller's compiled support. Under the existing release writer the root must be
/// receipt-owned, settled, at most the signed version, and its authenticated Healthy active
/// release must have exactly the bundle's channel and sequence (the rollback floor: a bundle
/// can only follow the runtime the user already accepted). Remains receipt-only: no envelope.
pub fn apply_signed_bootstrap(
    root: &Path,
    keys: &crate::release_auth::Keyring,
    envelope: &[u8],
    payload: &BootstrapPayload<'_>,
    support: &crate::runtime_selection::BootstrapSupport,
) -> io::Result<SignedBootstrapOutcome> {
    if !keys.is_configured() {
        return Err(io::Error::other("release trust is not configured"));
    }
    let bundle =
        crate::bootstrap_auth::verify_bundle(keys, envelope, payload).map_err(io::Error::other)?;
    let signed = bundle.support();
    if signed.version != support.version
        || signed.channel != support.channel
        || signed.protocol != support.protocol
        || signed.runtime_abi != support.runtime_abi
        || signed.package_abi != support.package_abi
        || signed.catalog_schema != support.catalog_schema
        || signed.settings_schema != support.settings_schema
    {
        return Err(io::Error::other(
            "signed bootstrap support differs from this Setup",
        ));
    }
    let version = bundle.version().to_owned();
    install::validate_root(root)?;
    let owned = |root: &Path| -> io::Result<Receipt> {
        reject_legacy(root)?;
        reject_authenticated_owner(root)?;
        crate::bootstrap_upgrade::settled(root).map_err(io::Error::other)?;
        reject_transaction_leftovers(root)?;
        let receipt =
            read_receipt(root)?.ok_or_else(|| io::Error::other("missing bootstrap receipt"))?;
        if receipt.channel.unwrap_or(Channel::Stable) != support.channel {
            return Err(io::Error::other("bootstrap channel differs"));
        }
        let installed = parse_numeric_version(&receipt.version)
            .ok_or_else(|| io::Error::other("installed bootstrap version is not ordered"))?;
        if installed > bundle.numeric_version() {
            return Err(io::Error::other(
                "signed bootstrap is older than the installed bootstrap",
            ));
        }
        Ok(receipt)
    };
    // Refuse before acquiring the writer, then repeat under it for races.
    owned(root)?;
    let writer = ReleaseStore::open_existing(root).map_err(io::Error::other)?;
    let receipt = owned(root)?;
    let active = writer.healthy_active(keys).map_err(io::Error::other)?;
    if active.metadata.channel != bundle.channel() || active.metadata.sequence != bundle.sequence()
    {
        return Err(io::Error::other(
            "signed bootstrap does not belong to the active release",
        ));
    }
    let receipt_current = bundle
        .artifacts()
        .all(|a| receipt.matches(&version, support.channel, a.name, a.sha256));
    if receipt_current && verify_locked_members(root, Some(&version))?.is_empty() {
        return Ok(SignedBootstrapOutcome::AlreadyCurrent);
    }
    // The transaction preflights every target (exclusive open) before any rename, and restores
    // all moved originals if a later step fails.
    write_bootstrap_for_channel(root, payload, &version, support.channel)?;
    if !verify_locked_members(root, Some(&version))?.is_empty() {
        return Err(io::Error::other("applied bootstrap verification failed"));
    }
    drop(writer);
    Ok(SignedBootstrapOutcome::Applied)
}

// Both callers hold the existing release writer through the same bootstrap transaction.
fn write_bootstrap(root: &Path, payload: &BootstrapPayload<'_>, version: &str) -> io::Result<()> {
    write_bootstrap_for_channel(
        root,
        payload,
        version,
        bootstrap_support::compiled().channel,
    )
}

pub(crate) fn write_bootstrap_for_channel(
    root: &Path,
    payload: &BootstrapPayload<'_>,
    version: &str,
    channel: Channel,
) -> io::Result<()> {
    let members = payload.members();
    let receipt = Receipt::for_channel(
        version,
        channel,
        FILES
            .iter()
            .zip(members)
            .map(|(name, bytes)| ((*name).into(), install::sha256(bytes)))
            .collect(),
    );
    let mut changes: Vec<_> = FILES
        .iter()
        .zip(members)
        .map(|(name, bytes)| ((*name).into(), Some(bytes.to_vec())))
        .collect();
    changes.push((RECEIPT.into(), Some(serde_json::to_vec_pretty(&receipt)?)));
    install::transaction(root, &changes)
}

/// Verify only bootstrap ownership, not runtime compatibility/health. Missing receipt is an error.
/// Uses the same writer coordination/scaffold as installation to avoid a mixed transaction read.
pub fn verify_bootstrap(root: &Path) -> io::Result<Vec<String>> {
    install::validate_root(root)?;
    reject_legacy(root)?;
    read_receipt(root)?.ok_or_else(|| io::Error::other("missing bootstrap receipt"))?;
    let _writer = writer(root)?;
    reject_legacy(root)?;
    verify_locked_members(root, None)
}

/// Caller holds this root's existing release writer or read-only selection guard. This helper
/// never creates a lock/scaffold, repairs a file or follows a release URL. Receipt ownership is
/// local integrity evidence, not publisher authentication of the bootstrap itself.
pub(crate) fn verify_locked_members(
    root: &Path,
    expected_version: Option<&str>,
) -> io::Result<Vec<String>> {
    use sha2::{Digest, Sha256};
    reject_legacy(root)?;
    let receipt =
        read_receipt(root)?.ok_or_else(|| io::Error::other("missing bootstrap receipt"))?;
    if expected_version.is_some_and(|version| receipt.version != version) {
        return Err(io::Error::other(
            "bootstrap version differs; use its matching installer",
        ));
    }
    let mut damaged = Vec::new();
    for (name, expected) in receipt.files {
        let valid = (|| -> io::Result<bool> {
            let path = root.join(&name);
            install::safe_path(&path)?;
            let mut options = fs::OpenOptions::new();
            options.read(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // Hash the held object, denying replacement/writes until the read completes.
                options.share_mode(1); // FILE_SHARE_READ
            }
            let mut file = options.open(path)?;
            let metadata = file.metadata()?;
            const MAX_MEMBER_BYTES: u64 = 1024 * 1024 * 1024;
            if !metadata.is_file() || metadata.len() > MAX_MEMBER_BYTES {
                return Ok(false);
            }
            let mut digest = Sha256::new();
            let mut buffer = [0u8; 64 * 1024];
            let mut remaining = metadata.len();
            while remaining != 0 {
                let limit = remaining.min(buffer.len() as u64) as usize;
                let count = file.read(&mut buffer[..limit])?;
                if count == 0 {
                    return Ok(false);
                }
                digest.update(&buffer[..count]);
                remaining -= count as u64;
            }
            let mut extra = [0u8; 1];
            Ok(file.read(&mut extra)? == 0 && format!("{:x}", digest.finalize()) == expected)
        })();
        if !matches!(valid, Ok(true)) {
            damaged.push(name);
        }
    }
    Ok(damaged)
}

/// Remove only unchanged receipt-owned bootstrap files plus their receipt. Edited bootstrap files
/// are returned as retained names. Legacy installs are rejected; runtime/versioned/private and
/// unrelated state is retained. This is deliberately not a complete product uninstall.
pub fn uninstall_bootstrap(root: &Path) -> io::Result<Vec<String>> {
    install::validate_root(root)?;
    reject_legacy(root)?;
    reject_authenticated_owner(root)?;
    if read_receipt(root)?.is_none() {
        return Ok(Vec::new());
    }
    let _writer = writer(root)?;
    reject_legacy(root)?;
    reject_authenticated_owner(root)?;
    let receipt =
        read_receipt(root)?.ok_or_else(|| io::Error::other("bootstrap receipt changed"))?;
    let mut changes = Vec::new();
    let mut retained = Vec::new();
    for (name, hash) in receipt.files {
        let path = root.join(&name);
        install::safe_path(&path)?;
        match fs::read(path) {
            Ok(bytes) if install::sha256(&bytes) == hash => changes.push((name, None)),
            Ok(_) => retained.push(name),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    changes.push((RECEIPT.into(), None));
    install::transaction(root, &changes)?;
    Ok(retained)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    mod authenticated_baseline {
        use super::*;
        use crate::{
            bootstrap_auth::{
                self, AuthenticatedBootstrapBundle, BootstrapMetadata, FreshInstallContext, Support,
            },
            bootstrap_upgrade::{self, UpgradeLimits},
            release_auth::{KeySpec, Keyring},
            release_manifest::{Channel, Version},
        };
        use ed25519_dalek::SigningKey;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct Temp {
            parent: PathBuf,
            root: PathBuf,
        }
        impl Temp {
            fn new() -> Self {
                // Multiple live fixtures can be created within one Windows clock tick.
                static NEXT: AtomicU64 = AtomicU64::new(0);
                let parent = std::env::temp_dir().join(format!(
                    "embercord-signed-baseline-{}-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir(&parent).unwrap();
                fs::write(
                    parent.join("OWNED_FIXTURE"),
                    b"authenticated baseline fixture",
                )
                .unwrap();
                Self {
                    root: parent.join("Embercord"),
                    parent,
                }
            }
        }
        impl Drop for Temp {
            fn drop(&mut self) {
                assert_eq!(self.parent.parent().unwrap(), std::env::temp_dir());
                assert!(
                    self.parent
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with("embercord-signed-baseline-")
                );
                assert_eq!(
                    fs::read(self.parent.join("OWNED_FIXTURE")).unwrap(),
                    b"authenticated baseline fixture"
                );
                fs::remove_dir_all(&self.parent).unwrap();
            }
        }
        fn payload(sequence: u64) -> BootstrapPayload<'static> {
            BootstrapPayload {
                launcher: if sequence == 1 {
                    b"launcher one"
                } else if sequence == 2 {
                    b"launcher two"
                } else {
                    b"launcher new"
                },
                setup: b"fixture Setup",
                license: b"fixture GPL",
                notices: b"fixture notices",
                gate_license: b"fixture MIT",
                corresponding_source: b"fixture source",
            }
        }
        fn bundle(
            sequence: u64,
            predecessor: Option<&str>,
            payload: &BootstrapPayload<'_>,
        ) -> AuthenticatedBootstrapBundle {
            let key = SigningKey::from_bytes(&[83; 32]);
            let keys = Keyring::from_trusted_keys(&[KeySpec {
                public_key: key.verifying_key().to_bytes(),
                channel: Channel::Stable,
                sequence_min: 1,
                sequence_max: 20,
            }])
            .unwrap();
            let manifest = bootstrap_auth::manifest_bytes(
                &BootstrapMetadata {
                    version: Version {
                        major: 1,
                        minor: sequence as u32,
                        patch: 0,
                    },
                    channel: Channel::Stable,
                    sequence,
                    support: Support {
                        protocol: 1,
                        runtime_abi: 1,
                        package_abi: 1,
                        catalog_schema: 1,
                        settings_schema: 1,
                    },
                    authorized_predecessor: predecessor.map(str::to_owned),
                },
                payload,
            )
            .unwrap();
            let envelope = bootstrap_auth::sign_manifest(&key, &manifest).unwrap();
            bootstrap_auth::verify_bundle(&keys, envelope.bytes(), payload).unwrap()
        }
        fn fresh() -> FreshInstallContext {
            FreshInstallContext {
                channel: Channel::Stable,
                sequence_floor: 0,
            }
        }

        #[test]
        fn latest_chain_bundle_installs_fresh_and_has_the_same_next_upgrade_identity() {
            let t = Temp::new();
            fs::create_dir_all(t.root.join("private")).unwrap();
            fs::write(t.root.join("private/sentinel"), b"unrelated private data").unwrap();
            let one_payload = payload(1);
            let one = bundle(1, None, &one_payload);
            let two_payload = payload(2);
            let two = bundle(2, Some(one.identity()), &two_payload);
            install_authenticated_bootstrap(&t.root, &two, &two_payload, &fresh()).unwrap();
            assert_eq!(
                fs::read(t.root.join(bootstrap_upgrade::ENVELOPE)).unwrap(),
                two.envelope_bytes()
            );
            assert!(verify_bootstrap(&t.root).unwrap().is_empty());
            let three_payload = payload(3);
            let three = bundle(3, Some(two.identity()), &three_payload);
            let outcome = bootstrap_upgrade::upgrade_bootstrap(
                &t.root,
                &two,
                &two_payload,
                &three,
                &three_payload,
                &UpgradeLimits {
                    max_payload_bytes: 4096,
                },
            )
            .unwrap();
            assert_eq!(outcome.previous_identity, two.identity());
            assert_eq!(
                fs::read(t.root.join(bootstrap_upgrade::ENVELOPE)).unwrap(),
                three.envelope_bytes()
            );
            assert_eq!(
                fs::read(t.root.join("private/sentinel")).unwrap(),
                b"unrelated private data"
            );
        }

        #[test]
        fn fresh_policy_and_existing_unsigned_or_unowned_files_refuse_without_adoption() {
            let p = payload(2);
            let signed = bundle(2, Some(&"4".repeat(64)), &p);
            for context in [
                FreshInstallContext {
                    channel: Channel::Preview,
                    sequence_floor: 0,
                },
                FreshInstallContext {
                    channel: Channel::Stable,
                    sequence_floor: 2,
                },
            ] {
                let t = Temp::new();
                assert!(install_authenticated_bootstrap(&t.root, &signed, &p, &context).is_err());
                assert!(!t.root.exists());
            }
            let t = Temp::new();
            fs::create_dir(&t.root).unwrap();
            fs::write(t.root.join(FILES[0]), p.launcher).unwrap();
            assert!(install_authenticated_bootstrap(&t.root, &signed, &p, &fresh()).is_err());
            assert_eq!(fs::read(t.root.join(FILES[0])).unwrap(), p.launcher);
            assert!(!t.root.join(".release-writer.lock").exists());
            let unsigned = Temp::new();
            install_bootstrap(&unsigned.root, &p, signed.version()).unwrap();
            let receipt = fs::read(unsigned.root.join(RECEIPT)).unwrap();
            assert!(
                install_authenticated_bootstrap(&unsigned.root, &signed, &p, &fresh()).is_err()
            );
            assert_eq!(fs::read(unsigned.root.join(RECEIPT)).unwrap(), receipt);
            assert!(!unsigned.root.join(bootstrap_upgrade::ENVELOPE).exists());
        }

        #[test]
        fn interrupted_initial_publication_blocks_partial_identity_and_resumes_only_exact_plan() {
            let p = payload(2);
            let signed = bundle(2, Some(&"4".repeat(64)), &p);
            for stop in [0, 7] {
                let t = Temp::new();
                assert!(matches!(
                    bootstrap_upgrade::install_baseline_checked(
                        &t.root,
                        &signed,
                        &p,
                        &fresh(),
                        |at| if at == stop {
                            Err(bootstrap_upgrade::Error::Interrupted)
                        } else {
                            Ok(())
                        }
                    ),
                    Err(bootstrap_upgrade::Error::Interrupted)
                ));
                let marker = fs::read(t.root.join(bootstrap_upgrade::MARKER)).unwrap();
                assert!(verify_bootstrap(&t.root).is_err());
                assert!(install_bootstrap(&t.root, &p, signed.version()).is_err());
                if stop == 7 {
                    assert!(t.root.join(RECEIPT).is_file());
                    assert!(!t.root.join(bootstrap_upgrade::ENVELOPE).exists());
                    fs::write(t.root.join(FILES[0]), b"foreign edit").unwrap();
                    assert!(
                        install_authenticated_bootstrap(&t.root, &signed, &p, &fresh()).is_err()
                    );
                    assert_eq!(fs::read(t.root.join(FILES[0])).unwrap(), b"foreign edit");
                    assert_eq!(
                        fs::read(t.root.join(bootstrap_upgrade::MARKER)).unwrap(),
                        marker
                    );
                    fs::write(t.root.join(FILES[0]), p.launcher).unwrap();
                }
                install_authenticated_bootstrap(&t.root, &signed, &p, &fresh()).unwrap();
                assert_eq!(
                    fs::read(t.root.join(bootstrap_upgrade::ENVELOPE)).unwrap(),
                    signed.envelope_bytes()
                );
                assert!(!t.root.join(bootstrap_upgrade::MARKER).exists());
                assert!(!t.root.join(bootstrap_upgrade::STAGE).exists());
                assert!(verify_bootstrap(&t.root).unwrap().is_empty());
            }
        }
    }
    #[test]
    fn signed_envelope_ownership_blocks_unsigned_mutation_before_writer_creation() {
        let parent = std::env::temp_dir().join(format!(
            "embercord-bootstrap-auth-owner-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = parent.join("Embercord");
        fs::create_dir_all(&root).unwrap();
        let payload = BootstrapPayload {
            launcher: b"fixture launcher",
            setup: b"fixture setup",
            license: b"fixture license",
            notices: b"fixture notices",
            gate_license: b"fixture Sunbird license",
            corresponding_source: b"fixture source",
        };
        write_bootstrap(&root, &payload, "1.0.0").unwrap();
        let envelope = root.join(crate::bootstrap_upgrade::ENVELOPE);
        // Presence is an ownership boundary, not a claim that these bytes authenticate.
        fs::write(&envelope, b"synthetic signed-layout marker").unwrap();
        let receipt = fs::read(root.join(RECEIPT)).unwrap();
        assert!(preflight_bootstrap(&root, &payload, "1.0.0").is_err());
        assert!(install_bootstrap(&root, &payload, "1.0.0").is_err());
        assert!(repair_matching_bootstrap(&root, &payload, "1.0.0").is_err());
        assert!(uninstall_bootstrap(&root).is_err());
        assert_eq!(fs::read(root.join(RECEIPT)).unwrap(), receipt);
        assert_eq!(
            fs::read(&envelope).unwrap(),
            b"synthetic signed-layout marker"
        );
        for (name, bytes) in FILES.iter().zip(payload.members()) {
            assert_eq!(fs::read(root.join(name)).unwrap(), bytes);
        }
        assert!(!root.join(".release-writer.lock").exists());
        assert!(!root.join("releases").exists());
        for name in FILES
            .into_iter()
            .chain([RECEIPT, crate::bootstrap_upgrade::ENVELOPE])
        {
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_dir(&root).unwrap();
        fs::remove_dir(parent).unwrap();
    }

    #[test]
    fn online_bootstrap_preflight_refuses_other_versions_before_writer_creation() {
        let parent = std::env::temp_dir().join(format!(
            "embercord-bootstrap-version-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = parent.join("Embercord");
        fs::create_dir_all(&root).unwrap();
        let payload = BootstrapPayload {
            launcher: b"fixture launcher",
            setup: b"fixture setup",
            license: b"fixture license",
            notices: b"fixture notices",
            gate_license: b"fixture gate license",
            corresponding_source: b"fixture source",
        };
        // An existing ownership receipt is sufficient to exercise the read-only gate;
        // no release-store owner is needed or should be created by a refused Setup.
        write_bootstrap(&root, &payload, "2.0.0").unwrap();
        let receipt = fs::read(root.join(RECEIPT)).unwrap();
        for version in ["1.0.0", "3.0.0", "opaque-version"] {
            for result in [
                preflight_bootstrap(&root, &payload, version),
                install_bootstrap(&root, &payload, version),
                repair_matching_bootstrap(&root, &payload, version),
            ] {
                assert!(result.unwrap_err().to_string().contains("version differs"));
            }
            assert_eq!(fs::read(root.join(RECEIPT)).unwrap(), receipt);
            for (name, bytes) in FILES.iter().zip(payload.members()) {
                assert_eq!(fs::read(root.join(name)).unwrap(), bytes);
            }
            assert!(!root.join(".release-writer.lock").exists());
            assert!(!root.join("releases").exists());
        }
        preflight_bootstrap(&root, &payload, "2.0.0").unwrap();
        assert!(!root.join(".release-writer.lock").exists());
        let mut other = parse_receipt(&receipt).unwrap();
        let channel = bootstrap_support::compiled().channel;
        other.schema = 2;
        other.channel = Some(if channel == Channel::Stable {
            Channel::Experimental
        } else {
            Channel::Stable
        });
        let bytes = serde_json::to_vec(&other).unwrap();
        fs::write(root.join(RECEIPT), &bytes).unwrap();
        for result in [
            preflight_bootstrap(&root, &payload, "2.0.0"),
            install_bootstrap(&root, &payload, "2.0.0"),
            repair_matching_bootstrap(&root, &payload, "2.0.0"),
        ] {
            assert!(result.unwrap_err().to_string().contains("channel differs"));
        }
        assert_eq!(fs::read(root.join(RECEIPT)).unwrap(), bytes);
        assert!(!root.join(".release-writer.lock").exists());
        other.schema = 1;
        assert!(parse_receipt(&serde_json::to_vec(&other).unwrap()).is_err());
        other.channel = None;
        other.check_installer("2.0.0", Channel::Stable).unwrap();
        assert!(
            other
                .check_installer("2.0.0", Channel::Experimental)
                .is_err()
        );
        other.schema = 2;
        assert!(parse_receipt(&serde_json::to_vec(&other).unwrap()).is_err());
        fs::write(root.join(RECEIPT), &receipt).unwrap();
        // Even a malformed upgrade marker owns recovery. An ordinary matching
        // installer must refuse before creating a writer or changing fixed bytes.
        for marker in install::BOOTSTRAP_UPGRADE_MARKERS {
            let path = root.join(marker);
            fs::write(&path, b"incomplete bootstrap upgrade").unwrap();
            assert!(preflight_bootstrap(&root, &payload, "2.0.0").is_err());
            assert!(install_bootstrap(&root, &payload, "2.0.0").is_err());
            assert!(matches!(
                ReleaseStore::open(&root),
                Err(crate::release_store::Error::RecoveryRequired)
            ));
            assert!(matches!(
                ReleaseStore::open_existing(&root),
                Err(crate::release_store::Error::RecoveryRequired)
            ));
            assert_eq!(fs::read(root.join(RECEIPT)).unwrap(), receipt);
            for (name, bytes) in FILES.iter().zip(payload.members()) {
                assert_eq!(fs::read(root.join(name)).unwrap(), bytes);
            }
            assert_eq!(fs::read(&path).unwrap(), b"incomplete bootstrap upgrade");
            assert!(!root.join(".release-writer.lock").exists());
            assert!(!root.join("releases").exists());
            fs::remove_file(path).unwrap();
        }
        for name in FILES.into_iter().chain([RECEIPT]) {
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_dir(root).unwrap();
        fs::remove_dir(parent).unwrap();
    }

    #[test]
    fn fixed_bootstrap_repair_and_removal_preserve_other_owners() {
        let parent = std::env::temp_dir().join(format!(
            "embercord-bootstrap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = parent.join("Embercord");
        let payload = BootstrapPayload {
            launcher: b"launcher",
            setup: b"setup",
            license: b"license",
            notices: b"notices",
            gate_license: b"gate license",
            corresponding_source: b"source",
        };
        let legacy_root = parent.join("legacy").join("Embercord");
        let legacy: Vec<_> = install::FILES
            .iter()
            .map(|name| (*name, b"legacy".as_slice()))
            .collect();
        install::install(&legacy_root, &legacy, "fixture").unwrap();
        let legacy_receipt = fs::read(legacy_root.join("install.json")).unwrap();
        assert!(install_bootstrap(&legacy_root, &payload, "fixture").is_err());
        assert!(verify_bootstrap(&legacy_root).is_err());
        assert!(!legacy_root.join(".release-writer.lock").exists());
        assert!(!legacy_root.join("releases").exists());
        assert_eq!(
            fs::read(legacy_root.join("install.json")).unwrap(),
            legacy_receipt
        );
        for name in install::FILES {
            assert_eq!(fs::read(legacy_root.join(name)).unwrap(), b"legacy");
        }
        install::uninstall(&legacy_root).unwrap();
        fs::remove_dir(legacy_root.parent().unwrap()).unwrap();
        install_bootstrap(&root, &payload, "fixture").unwrap();
        assert!(verify_bootstrap(&root).unwrap().is_empty());
        let original_receipt = fs::read(root.join(RECEIPT)).unwrap();
        let mut incomplete = read_receipt(&root).unwrap().unwrap();
        incomplete.files.pop();
        fs::write(root.join(RECEIPT), serde_json::to_vec(&incomplete).unwrap()).unwrap();
        assert!(verify_bootstrap(&root).is_err());
        assert!(install_bootstrap(&root, &payload, "fixture").is_err());
        fs::write(root.join(RECEIPT), original_receipt).unwrap();
        for name in [
            "embercord.dll",
            "catalog.json",
            "active-release.json",
            "private-fixture.json",
        ] {
            fs::write(root.join(name), b"other owner").unwrap();
        }
        fs::write(root.join("Embercord.exe"), b"damaged").unwrap();
        assert_eq!(verify_bootstrap(&root).unwrap(), ["Embercord.exe"]);
        // Repair does not inspect/reset pending state and can be retried independently of staging.
        install_bootstrap(&root, &payload, "fixture").unwrap();
        assert!(verify_bootstrap(&root).unwrap().is_empty());
        fs::write(root.join("EmbercordSetup.exe"), b"later edit").unwrap();
        assert_eq!(uninstall_bootstrap(&root).unwrap(), ["EmbercordSetup.exe"]);
        for name in [
            "embercord.dll",
            "catalog.json",
            "active-release.json",
            "private-fixture.json",
        ] {
            assert_eq!(fs::read(root.join(name)).unwrap(), b"other owner");
            fs::remove_file(root.join(name)).unwrap();
        }
        assert_eq!(
            fs::read(root.join("EmbercordSetup.exe")).unwrap(),
            b"later edit"
        );
        fs::remove_file(root.join("EmbercordSetup.exe")).unwrap();
        fs::remove_file(root.join(".release-writer.lock")).unwrap();
        fs::remove_dir(root.join("releases")).unwrap();
        fs::remove_dir(&root).unwrap();
        fs::remove_dir(parent).unwrap();
    }
}
