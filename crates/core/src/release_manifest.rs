//! Offline release-candidate checks. This module cannot authenticate, download, stage, or activate.
//!
//! Schema 1 is a reviewable bootstrap contract proposal, not a configured update feed.
//! Hashes establish consistency with untrusted metadata, never publisher identity.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use url::{Host, Url};

pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const CLOCK_SKEW_SECONDS: u64 = 300;
const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MEMBERS: [(&str, &str, u64); 5] = [
    ("runtime", "embercord.dll", 512 * 1024 * 1024),
    ("catalog", "catalog.json", 64 * 1024 * 1024),
    ("license", "LICENSE", 1024 * 1024),
    ("notices", "THIRD_PARTY_NOTICES.md", 8 * 1024 * 1024),
    (
        "corresponding_source",
        "Embercord-source.zip",
        512 * 1024 * 1024,
    ),
];

/// Numeric release versions; ordering within a channel additionally requires a sequence.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Stable,
    Preview,
    Experimental,
    Beta,
    Dev,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseMetadata {
    pub release_id: String,
    pub channel: Channel,
    pub sequence: u64,
    pub version: Version,
    pub settings_read_min: u32,
    pub settings_read_max: u32,
    pub settings_write: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    product: String,
    protocol: u32,
    release_id: String,
    channel: Channel,
    sequence: u64,
    version: Version,
    minimum_bootstrap: Version,
    issued_at: u64,
    /// Legacy field written for builds up to 22, which require it. Signed metadata no longer
    /// expires: it is accepted and ignored, so releases need no periodic re-signing. Replay and
    /// rollback protection come from the per-channel sequence and installed high-water state.
    #[serde(default)]
    expires_at: Option<u64>,
    platform: String,
    runtime_abi: u32,
    package_abi: u32,
    catalog_schema: u32,
    settings: Settings,
    phoenix: Vec<Phoenix>,
    artifacts: Vec<Artifact>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    read_min: u32,
    read_max: u32,
    write: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Phoenix {
    build_id: String,
    executable_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    role: String,
    name: String,
    size: u64,
    sha256: String,
    url: String,
}

/// No artifact URL getter exists: unauthenticated metadata cannot authorize transport.
pub struct Candidate {
    manifest: Manifest,
    digest: String,
}

impl std::fmt::Debug for Candidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnauthenticatedCandidate")
            .field("release_id", &self.manifest.release_id)
            .field("sequence", &self.manifest.sequence)
            .finish_non_exhaustive()
    }
}

/// All checks describe a candidate only; they never govern launching an existing install.
pub struct HostContext<'a> {
    pub bootstrap: Version,
    pub protocol: u32,
    pub channel: Channel,
    pub platform: &'a str,
    pub runtime_abi: u32,
    pub package_abi: u32,
    pub catalog_schema: u32,
    pub settings_schema: u32,
    pub phoenix_build_id: &'a str,
    pub phoenix_executable_sha256: &'a str,
    pub now: u64,
    /// Local development builds are pinned until an explicit future conversion workflow.
    pub development_build: bool,
    pub installed: Option<InstalledRelease<'a>>,
}

pub struct InstalledRelease<'a> {
    pub sequence: u64,
    pub release_id: &'a str,
    pub manifest_sha256: &'a str,
    pub version: Version,
    /// The previous runtime must be able to read the candidate writer's schema.
    pub read_min: u32,
    pub read_max: u32,
}

#[derive(Debug, Eq, PartialEq)]
pub struct CompatibilityReport {
    pub release_id: String,
    pub sequence: u64,
    pub version: Version,
    pub already_installed: bool,
    /// This is deliberately always false in the offline bootstrap slice.
    pub authenticated: bool,
    /// The signed `phoenix` list names builds this release was tested with. It is informational:
    /// an unlisted host is still compatible, and the runtime's per-feature locators decide what
    /// attaches. Callers use this to warn and to arm the untested-host crash guard.
    pub tested_host: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct IntegrityReport {
    pub members_checked: usize,
    pub bytes_checked: u64,
    pub authenticated: bool,
}

/// A caller supplies bounded local fixture bytes; this API performs no filesystem I/O.
pub struct LocalMember<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
}

/// Borrowed artifact metadata. Only the authenticated wrapper exposes these publicly.
pub struct ArtifactMetadata<'a> {
    pub name: &'a str,
    pub size: u64,
    pub sha256: &'a str,
    pub url: &'a str,
}

impl std::fmt::Debug for ArtifactMetadata<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArtifactMetadata")
            .field("name", &self.name)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ManifestSize,
    ManifestJson,
    UnsupportedSchema,
    InvalidIdentity,
    InvalidValidity,
    InvalidCompatibility,
    InvalidArtifacts,
    InvalidArtifactUrl,
    PinnedDevelopmentBuild,
    UnsupportedProtocol,
    BootstrapTooOld,
    WrongChannel,
    WrongPlatform,
    WrongAbi,
    UnsupportedSettingsMigration,
    IncompatibleRollback,
    /// Retained for wire/display compatibility; no longer returned (unlisted builds are allowed).
    WrongPhoenixBuild,
    MetadataNotYetValid,
    InvalidInstalledState,
    Replay,
    Equivocation,
    Downgrade,
    MemberSet,
    MemberSize,
    MemberHash,
    InvalidRuntimeImage,
    InvalidCatalog,
    AuthenticationUnavailable,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately exclude untrusted URLs, filesystem paths, and private host metadata.
        write!(f, "release candidate check failed: {self:?}")
    }
}

impl std::error::Error for Error {}

fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn parse_https_artifact_url(value: &str) -> Option<Url> {
    if value.len() > 2048
        || value.contains('%')
        || value.contains('\\')
        || value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        || value
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
    {
        return None;
    }
    let url = Url::parse(value).ok()?;
    let domain = matches!(url.host(), Some(Host::Domain(host)) if host.contains('.') && !host.ends_with('.'));
    (url.scheme() == "https"
        && domain
        && url.username().is_empty()
        && url.password().is_none()
        && !value.split('/').nth(2).is_some_and(|s| s.contains('@'))
        && url.port_or_known_default() == Some(443)
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

fn artifact_url(value: &str, release: &str, name: &str) -> bool {
    parse_https_artifact_url(value)
        .is_some_and(|url| url.path() == format!("/releases/{release}/{name}"))
}

impl Candidate {
    pub(super) fn release_metadata(&self) -> ReleaseMetadata {
        ReleaseMetadata {
            release_id: self.manifest.release_id.clone(),
            channel: self.manifest.channel,
            sequence: self.manifest.sequence,
            version: self.manifest.version,
            settings_read_min: self.manifest.settings.read_min,
            settings_read_max: self.manifest.settings.read_max,
            settings_write: self.manifest.settings.write,
        }
    }
    pub(super) fn signing_scope(&self) -> (Channel, u64) {
        (self.manifest.channel, self.manifest.sequence)
    }

    pub(super) fn artifact_metadata(&self) -> impl Iterator<Item = ArtifactMetadata<'_>> {
        self.manifest.artifacts.iter().map(|a| ArtifactMetadata {
            name: &a.name,
            size: a.size,
            sha256: &a.sha256,
            url: &a.url,
        })
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
            return Err(Error::ManifestSize);
        }
        let m: Manifest = serde_json::from_slice(bytes).map_err(|_| Error::ManifestJson)?;
        if m.schema != 1 || m.product != "Embercord" {
            return Err(Error::UnsupportedSchema);
        }
        // Digest identifiers have no path interpretation or reserved Windows basename.
        if !lowercase_hex(&m.release_id, 64) || m.sequence == 0 {
            return Err(Error::InvalidIdentity);
        }
        if m.issued_at == 0 || m.expires_at.is_some_and(|expires| expires <= m.issued_at) {
            return Err(Error::InvalidValidity);
        }
        if m.protocol == 0
            || m.runtime_abi == 0
            || m.package_abi == 0
            || m.catalog_schema == 0
            || m.settings.read_min == 0
            || m.settings.read_min > m.settings.read_max
            || !(m.settings.read_min..=m.settings.read_max).contains(&m.settings.write)
            || m.phoenix.is_empty()
            || m.phoenix.len() > 64
        {
            return Err(Error::InvalidCompatibility);
        }
        let mut builds = BTreeSet::new();
        for build in &m.phoenix {
            if !lowercase_hex(&build.build_id, 32)
                || !lowercase_hex(&build.executable_sha256, 64)
                || !builds.insert(&build.build_id)
            {
                return Err(Error::InvalidCompatibility);
            }
        }
        if m.artifacts.len() != MEMBERS.len() {
            return Err(Error::InvalidArtifacts);
        }
        let mut names = BTreeSet::new();
        let mut total = 0u64;
        for a in &m.artifacts {
            let Some((_, _, limit)) = MEMBERS
                .iter()
                .find(|(role, name, _)| a.role == *role && a.name == *name)
            else {
                return Err(Error::InvalidArtifacts);
            };
            if !names.insert(&a.name)
                || a.size == 0
                || a.size > *limit
                || !lowercase_hex(&a.sha256, 64)
            {
                return Err(Error::InvalidArtifacts);
            }
            total = total.checked_add(a.size).ok_or(Error::InvalidArtifacts)?;
            if !artifact_url(&a.url, &m.release_id, &a.name) {
                return Err(Error::InvalidArtifactUrl);
            }
        }
        if total > MAX_TOTAL_BYTES {
            return Err(Error::InvalidArtifacts);
        }
        Ok(Self {
            manifest: m,
            digest: sha256(bytes),
        })
    }

    /// Digest of the exact input bytes, useful for same-sequence equivocation detection.
    /// This does not canonicalize or authenticate JSON.
    pub fn manifest_sha256(&self) -> &str {
        &self.digest
    }

    /// Installed launch checks actual host compatibility without download freshness or replay policy.
    /// It does not authenticate metadata or authorize a runtime path by itself.
    pub fn check_installed_compatibility(
        &self,
        host: &HostContext<'_>,
    ) -> Result<CompatibilityReport, Error> {
        let m = &self.manifest;
        if m.protocol != 1 || host.protocol != m.protocol {
            return Err(Error::UnsupportedProtocol);
        }
        if host.bootstrap < m.minimum_bootstrap {
            return Err(Error::BootstrapTooOld);
        }
        if host.channel != m.channel {
            return Err(Error::WrongChannel);
        }
        if m.platform != "windows-x86_64" || host.platform != m.platform {
            return Err(Error::WrongPlatform);
        }
        if (host.runtime_abi, host.package_abi, host.catalog_schema)
            != (m.runtime_abi, m.package_abi, m.catalog_schema)
        {
            return Err(Error::WrongAbi);
        }
        if !(m.settings.read_min..=m.settings.read_max).contains(&host.settings_schema)
            || m.settings.write != host.settings_schema
        {
            return Err(Error::UnsupportedSettingsMigration);
        }
        // Owner policy: an unlisted Discord build is allowed (never refused). Integrity of
        // Embercord's own signed files is checked elsewhere and is unaffected by this.
        let tested_host = self.tests_host(host.phoenix_build_id, host.phoenix_executable_sha256);
        Ok(CompatibilityReport {
            release_id: m.release_id.clone(),
            sequence: m.sequence,
            version: m.version,
            already_installed: false,
            authenticated: false,
            tested_host,
        })
    }

    /// True only when the signed tested-builds list names this exact build id and executable.
    pub fn tests_host(&self, build_id: &str, executable_sha256: &str) -> bool {
        self.manifest
            .phoenix
            .iter()
            .any(|b| b.build_id == build_id && b.executable_sha256 == executable_sha256)
    }

    pub fn check_compatibility(
        &self,
        host: &HostContext<'_>,
    ) -> Result<CompatibilityReport, Error> {
        if host.development_build {
            return Err(Error::PinnedDevelopmentBuild);
        }
        let tested_host = self.check_installed_compatibility(host)?.tested_host;
        let m = &self.manifest;
        if host.now.saturating_add(CLOCK_SKEW_SECONDS) < m.issued_at {
            return Err(Error::MetadataNotYetValid);
        }
        let mut already_installed = false;
        if let Some(installed) = &host.installed {
            if installed.sequence == 0
                || !lowercase_hex(installed.release_id, 64)
                || !lowercase_hex(installed.manifest_sha256, 64)
                || installed.read_min == 0
                || installed.read_min > installed.read_max
            {
                return Err(Error::InvalidInstalledState);
            }
            if m.sequence < installed.sequence {
                return Err(Error::Replay);
            }
            if m.sequence == installed.sequence {
                if m.release_id != installed.release_id
                    || self.digest != installed.manifest_sha256
                    || m.version != installed.version
                {
                    return Err(Error::Equivocation);
                }
                already_installed = true;
            }
            if m.version < installed.version {
                return Err(Error::Downgrade);
            }
            if !(installed.read_min..=installed.read_max).contains(&m.settings.write) {
                return Err(Error::IncompatibleRollback);
            }
        }
        Ok(CompatibilityReport {
            release_id: m.release_id.clone(),
            sequence: m.sequence,
            version: m.version,
            already_installed,
            authenticated: false,
            tested_host,
        })
    }

    pub fn verify_local_members(
        &self,
        members: &[LocalMember<'_>],
    ) -> Result<IntegrityReport, Error> {
        if members.len() != MEMBERS.len() {
            return Err(Error::MemberSet);
        }
        let mut seen = BTreeSet::new();
        let mut total = 0;
        for member in members {
            let a = self
                .manifest
                .artifacts
                .iter()
                .find(|a| a.name == member.name)
                .ok_or(Error::MemberSet)?;
            if !seen.insert(member.name) {
                return Err(Error::MemberSet);
            }
            if member.bytes.len() as u64 != a.size {
                return Err(Error::MemberSize);
            }
            if sha256(member.bytes) != a.sha256 {
                return Err(Error::MemberHash);
            }
            if a.role == "runtime" && !x64_dll(member.bytes) {
                return Err(Error::InvalidRuntimeImage);
            }
            if a.role == "catalog" {
                let catalog: serde_json::Value =
                    serde_json::from_slice(member.bytes).map_err(|_| Error::InvalidCatalog)?;
                if !catalog.is_array() {
                    return Err(Error::InvalidCatalog);
                }
            }
            total += a.size;
        }
        Ok(IntegrityReport {
            members_checked: seen.len(),
            bytes_checked: total,
            authenticated: false,
        })
    }

    /// Deliberate hard gate until canonical signed envelopes, trusted keys and reviewed crypto exist.
    pub fn activation_readiness(&self) -> Result<(), Error> {
        Err(Error::AuthenticationUnavailable)
    }
}

fn x64_dll(bytes: &[u8]) -> bool {
    fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_le_bytes(
            bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
        ))
    }
    let Some(raw) = bytes.get(0x3c..0x40) else {
        return false;
    };
    let Ok(raw) = <[u8; 4]>::try_from(raw) else {
        return false;
    };
    let pe = u32::from_le_bytes(raw) as usize;
    // Bound every subsequent addition without relying on target pointer width.
    if pe < 0x40 || pe > bytes.len().saturating_sub(0x18 + 0xf0) {
        return false;
    }
    let Some(optional_size) = u16_at(bytes, pe + 20).map(usize::from) else {
        return false;
    };
    let Some(sections) = u16_at(bytes, pe + 6).map(usize::from) else {
        return false;
    };
    // Header-shape check only: this deliberately does not claim export/loadability validation.
    if optional_size < 0xf0
        || !(1..=96).contains(&sections)
        || pe + 24 + optional_size + sections * 40 > bytes.len()
    {
        return false;
    }
    bytes.starts_with(b"MZ")
        && bytes.get(pe..pe + 4) == Some(b"PE\0\0")
        && u16_at(bytes, pe + 4) == Some(0x8664)
        && u16_at(bytes, pe + 22).is_some_and(|flags| flags & 0x2002 == 0x2002)
        && u16_at(bytes, pe + 24) == Some(0x20b)
}
