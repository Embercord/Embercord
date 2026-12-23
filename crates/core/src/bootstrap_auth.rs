//! Publisher authentication for the six fixed stable-bootstrap members.
//! This domain is separate from runtime releases. No transport, filesystem, production keys,
//! activation, version-based authorization or trust provisioning occurs here.

use crate::{
    bootstrap_install::BootstrapPayload,
    release_auth::{self, KeySpec, Keyring},
    release_manifest::{Channel, Version},
    runtime_selection::BootstrapSupport,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;
pub const MAX_ENVELOPE_BYTES: usize = MAX_MANIFEST_BYTES * 2 + 1024;
pub const FILES: [&str; 6] = [
    "Embercord.exe",
    "EmbercordSetup.exe",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "SUNBIRD-LICENSE.txt",
    "Embercord-source.zip",
];
const LIMITS: [u64; 6] = [
    512 * 1024 * 1024,
    512 * 1024 * 1024,
    1024 * 1024,
    8 * 1024 * 1024,
    1024 * 1024,
    512 * 1024 * 1024,
];
const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const DOMAIN: &[u8] = b"Embercord signed bootstrap manifest\0Ed25519\0bootstrap-envelope-v1\0";

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Support {
    pub protocol: u32,
    pub runtime_abi: u32,
    pub package_abi: u32,
    pub catalog_schema: u32,
    pub settings_schema: u32,
}

fn required_predecessor<'de, D>(decoder: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(decoder)
}

/// Explicit publisher inputs. These values alone confer no authentication or upgrade authority.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BootstrapMetadata {
    pub version: Version,
    pub channel: Channel,
    pub sequence: u64,
    pub support: Support,
    #[serde(deserialize_with = "required_predecessor")]
    pub authorized_predecessor: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    name: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    product: String,
    platform: String,
    metadata: BootstrapMetadata,
    artifacts: Vec<Artifact>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: u32,
    algorithm: String,
    key_id: String,
    payload_hex: String,
    signature_hex: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Authentication(release_auth::Error),
    ManifestSize,
    ManifestJson,
    UnsupportedManifest,
    InvalidMetadata,
    InvalidArtifacts,
    EnvelopeSize,
    EnvelopeJson,
    UnsupportedEnvelope,
    MemberSize,
    MemberHash,
    InvalidContext,
    WrongChannel,
    Replay,
    WrongPredecessor,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never echo untrusted payloads, signatures, paths or private key material.
        write!(f, "bootstrap authentication failed: {self:?}")
    }
}
impl std::error::Error for Error {}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn message(key_id: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(DOMAIN.len() + 40 + payload.len());
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(key_id);
    bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}
fn members<'a>(payload: &BootstrapPayload<'a>) -> [&'a [u8]; 6] {
    [
        payload.launcher,
        payload.setup,
        payload.license,
        payload.notices,
        payload.gate_license,
        payload.corresponding_source,
    ]
}

/// Public input cap for callers reading the fixed public payload files.
pub fn member_limit(name: &str) -> Option<u64> {
    FILES
        .iter()
        .position(|file| *file == name)
        .map(|i| LIMITS[i])
}

fn validate_metadata(metadata: &BootstrapMetadata) -> Result<(), Error> {
    let support = &metadata.support;
    if metadata.sequence == 0
        || [
            support.protocol,
            support.runtime_abi,
            support.package_abi,
            support.catalog_schema,
            support.settings_schema,
        ]
        .contains(&0)
        || metadata
            .authorized_predecessor
            .as_deref()
            .is_some_and(|id| !valid_digest(id))
    {
        return Err(Error::InvalidMetadata);
    }
    Ok(())
}

fn parse_manifest(bytes: &[u8]) -> Result<Manifest, Error> {
    if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Error::ManifestSize);
    }
    let manifest: Manifest = serde_json::from_slice(bytes).map_err(|_| Error::ManifestJson)?;
    if manifest.schema != 1
        || manifest.product != "Embercord Bootstrap"
        || manifest.platform != "windows-x86_64"
    {
        return Err(Error::UnsupportedManifest);
    }
    validate_metadata(&manifest.metadata)?;
    if manifest.artifacts.len() != FILES.len() {
        return Err(Error::InvalidArtifacts);
    }
    let mut total = 0u64;
    for (i, artifact) in manifest.artifacts.iter().enumerate() {
        if artifact.name != FILES[i]
            || artifact.size == 0
            || artifact.size > LIMITS[i]
            || !valid_digest(&artifact.sha256)
        {
            return Err(Error::InvalidArtifacts);
        }
        total = total
            .checked_add(artifact.size)
            .ok_or(Error::InvalidArtifacts)?;
    }
    if total > MAX_TOTAL_BYTES {
        return Err(Error::InvalidArtifacts);
    }
    Ok(manifest)
}

fn check_payload(manifest: &Manifest, payload: &BootstrapPayload<'_>) -> Result<(), Error> {
    for (artifact, bytes) in manifest.artifacts.iter().zip(members(payload)) {
        if bytes.len() as u64 != artifact.size {
            return Err(Error::MemberSize);
        }
        if digest(bytes) != artifact.sha256 {
            return Err(Error::MemberHash);
        }
    }
    Ok(())
}

/// Build the fixed manifest from explicit metadata and six nonempty bounded public inputs.
/// This computes consistency hashes only; no unsigned value can construct an authenticated bundle.
pub fn manifest_bytes(
    metadata: &BootstrapMetadata,
    payload: &BootstrapPayload<'_>,
) -> Result<Vec<u8>, Error> {
    validate_metadata(metadata)?;
    let mut artifacts = Vec::with_capacity(FILES.len());
    for (i, bytes) in members(payload).iter().enumerate() {
        if bytes.is_empty() || bytes.len() as u64 > LIMITS[i] {
            return Err(Error::MemberSize);
        }
        artifacts.push(Artifact {
            name: FILES[i].into(),
            size: bytes.len() as u64,
            sha256: digest(bytes),
        });
    }
    let bytes = serde_json::to_vec(&Manifest {
        schema: 1,
        product: "Embercord Bootstrap".into(),
        platform: "windows-x86_64".into(),
        metadata: metadata.clone(),
        artifacts,
    })
    .map_err(|_| Error::ManifestJson)?;
    parse_manifest(&bytes)?;
    Ok(bytes)
}

/// Public output of an explicit caller-owned signing operation; never a production trust root.
pub struct SignedBootstrapEnvelope {
    bytes: Vec<u8>,
    key_id: String,
}
impl SignedBootstrapEnvelope {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

/// Sign exact strictly parsed manifest bytes. Payload integrity is checked separately by verify_bundle.
pub fn sign_manifest(key: &SigningKey, payload: &[u8]) -> Result<SignedBootstrapEnvelope, Error> {
    let manifest = parse_manifest(payload)?;
    let public_key = key.verifying_key().to_bytes();
    let id: [u8; 32] = Sha256::digest(public_key).into();
    let key_id = digest(&public_key);
    let signature = key.sign(&message(&id, payload));
    let bytes = serde_json::to_vec(&Envelope {
        schema: 1,
        algorithm: "ed25519".into(),
        key_id: key_id.clone(),
        payload_hex: encode_hex(payload),
        signature_hex: encode_hex(&signature.to_bytes()),
    })
    .map_err(|_| Error::EnvelopeJson)?;
    // Test the exact consumer codecs/signature with an ephemeral explicitly supplied key scope.
    let metadata = &manifest.metadata;
    let keys = Keyring::from_trusted_keys(&[KeySpec {
        public_key,
        channel: metadata.channel,
        sequence_min: metadata.sequence,
        sequence_max: metadata.sequence,
    }])
    .map_err(Error::Authentication)?;
    authenticate_manifest(&keys, &bytes)?;
    Ok(SignedBootstrapEnvelope { bytes, key_id })
}

fn authenticate_manifest(
    keys: &Keyring,
    bytes: &[u8],
) -> Result<(Manifest, Vec<u8>, String), Error> {
    if !keys.is_configured() {
        return Err(Error::Authentication(
            release_auth::Error::UnconfiguredTrust,
        ));
    }
    if bytes.is_empty() || bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(Error::EnvelopeSize);
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| Error::EnvelopeJson)?;
    if envelope.schema != 1 || envelope.algorithm != "ed25519" {
        return Err(Error::UnsupportedEnvelope);
    }
    let id: [u8; 32] = release_auth::decode_hex(&envelope.key_id, 32)
        .map_err(Error::Authentication)?
        .try_into()
        .map_err(|_| Error::Authentication(release_auth::Error::InvalidEncoding))?;
    let payload = release_auth::decode_hex(&envelope.payload_hex, MAX_MANIFEST_BYTES)
        .map_err(Error::Authentication)?;
    let signature: [u8; 64] = release_auth::decode_hex(&envelope.signature_hex, 64)
        .map_err(Error::Authentication)?
        .try_into()
        .map_err(|_| Error::Authentication(release_auth::Error::InvalidEncoding))?;
    let manifest = parse_manifest(&payload)?;
    keys.verify_scoped_signature(
        &envelope.key_id,
        &message(&id, &payload),
        &signature,
        manifest.metadata.channel,
        manifest.metadata.sequence,
    )
    .map_err(Error::Authentication)?;
    Ok((manifest, payload, envelope.key_id))
}

/// Trusted admission context is supplied from actual installed/high-water state, never the download.
pub struct VerificationContext<'a> {
    pub channel: Channel,
    pub sequence_floor: u64,
    pub expected_predecessor: Option<&'a str>,
}

/// Fresh admission policy from trusted application state. The signed predecessor constrains
/// replacement of an existing bootstrap, not installation into an actually unowned fixed set.
/// The first-install transaction must independently prove that empty ownership boundary.
pub struct FreshInstallContext {
    pub channel: Channel,
    pub sequence_floor: u64,
}

pub struct BootstrapArtifactMetadata<'a> {
    pub name: &'a str,
    pub size: u64,
    pub sha256: &'a str,
}

/// Opaque proof of publisher signature, strict metadata and all six exact supplied payload members.
/// Historical verification alone does not authorize an upgrade or establish current installed state.
pub struct AuthenticatedBootstrapBundle {
    manifest: Manifest,
    envelope: Vec<u8>,
    identity: String,
    version: String,
    key_id: String,
}
impl std::fmt::Debug for AuthenticatedBootstrapBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatedBootstrapBundle")
            .field("identity", &self.identity)
            .field("sequence", &self.sequence())
            .finish_non_exhaustive()
    }
}

/// Publisher signature, key scope and strict metadata only. No payload member has been checked:
/// this proves which six sizes/hashes the publisher signed, so a caller can decide whether to
/// fetch members, but it grants no install authority until `into_bundle` checks all six bytes.
pub struct AuthenticatedBootstrapManifest {
    manifest: Manifest,
    envelope: Vec<u8>,
    identity: String,
    key_id: String,
}
impl std::fmt::Debug for AuthenticatedBootstrapManifest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatedBootstrapManifest")
            .field("identity", &self.identity)
            .field("sequence", &self.sequence())
            .finish_non_exhaustive()
    }
}

/// Authenticate a bootstrap envelope without the payload files. No I/O.
pub fn authenticate_envelope(
    keys: &Keyring,
    envelope: &[u8],
) -> Result<AuthenticatedBootstrapManifest, Error> {
    let (manifest, exact, key_id) = authenticate_manifest(keys, envelope)?;
    Ok(AuthenticatedBootstrapManifest {
        manifest,
        envelope: envelope.to_vec(),
        identity: digest(&exact),
        key_id,
    })
}

impl AuthenticatedBootstrapManifest {
    pub fn sequence(&self) -> u64 {
        self.manifest.metadata.sequence
    }
    pub fn channel(&self) -> Channel {
        self.manifest.metadata.channel
    }
    pub fn numeric_version(&self) -> Version {
        self.manifest.metadata.version
    }
    pub fn identity(&self) -> &str {
        &self.identity
    }
    /// Signed (size, lowercase SHA-256) of one fixed member, by its fixed file name.
    pub fn member(&self, name: &str) -> Option<(u64, &str)> {
        self.manifest
            .artifacts
            .iter()
            .find(|artifact| artifact.name == name)
            .map(|artifact| (artifact.size, artifact.sha256.as_str()))
    }
    /// Check all six exact members and return the full authenticated bundle proof.
    pub fn into_bundle(
        self,
        payload: &BootstrapPayload<'_>,
    ) -> Result<AuthenticatedBootstrapBundle, Error> {
        check_payload(&self.manifest, payload)?;
        let version = self.manifest.metadata.version;
        Ok(AuthenticatedBootstrapBundle {
            manifest: self.manifest,
            envelope: self.envelope,
            identity: self.identity,
            version: format!("{}.{}.{}", version.major, version.minor, version.patch),
            key_id: self.key_id,
        })
    }
}

/// Reauthenticate historical bundles for exact installed-state/recovery checks, with no I/O.
/// New admission also requires trusted freshness policy and the relevant guarded empty-root or
/// exact-predecessor replacement transaction. Historical authentication is never activation.
pub fn verify_bundle(
    keys: &Keyring,
    envelope: &[u8],
    payload: &BootstrapPayload<'_>,
) -> Result<AuthenticatedBootstrapBundle, Error> {
    authenticate_envelope(keys, envelope)?.into_bundle(payload)
}

pub fn verify_bundle_for_context(
    keys: &Keyring,
    envelope: &[u8],
    payload: &BootstrapPayload<'_>,
    context: &VerificationContext<'_>,
) -> Result<AuthenticatedBootstrapBundle, Error> {
    let bundle = verify_bundle(keys, envelope, payload)?;
    bundle.check_context(context)?;
    Ok(bundle)
}

impl AuthenticatedBootstrapBundle {
    pub fn envelope_bytes(&self) -> &[u8] {
        &self.envelope
    }
    pub fn identity(&self) -> &str {
        &self.identity
    }
    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn numeric_version(&self) -> Version {
        self.manifest.metadata.version
    }
    pub fn sequence(&self) -> u64 {
        self.manifest.metadata.sequence
    }
    pub fn channel(&self) -> Channel {
        self.manifest.metadata.channel
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn authorized_predecessor(&self) -> Option<&str> {
        self.manifest.metadata.authorized_predecessor.as_deref()
    }
    pub fn metadata(&self) -> &BootstrapMetadata {
        &self.manifest.metadata
    }
    pub fn support(&self) -> BootstrapSupport {
        let support = &self.manifest.metadata.support;
        BootstrapSupport {
            version: self.numeric_version(),
            channel: self.channel(),
            protocol: support.protocol,
            runtime_abi: support.runtime_abi,
            package_abi: support.package_abi,
            catalog_schema: support.catalog_schema,
            settings_schema: support.settings_schema,
        }
    }
    pub fn artifacts(&self) -> impl Iterator<Item = BootstrapArtifactMetadata<'_>> {
        self.manifest
            .artifacts
            .iter()
            .map(|artifact| BootstrapArtifactMetadata {
                name: &artifact.name,
                size: artifact.size,
                sha256: &artifact.sha256,
            })
    }
    /// Recheck bytes acquired/reopened after authentication; no cached receipt substitutes for this.
    pub fn verify_payload(&self, payload: &BootstrapPayload<'_>) -> Result<(), Error> {
        check_payload(&self.manifest, payload)
    }
    pub fn check_context(&self, context: &VerificationContext<'_>) -> Result<(), Error> {
        if context
            .expected_predecessor
            .is_some_and(|id| !valid_digest(id))
        {
            return Err(Error::InvalidContext);
        }
        if self.channel() != context.channel {
            return Err(Error::WrongChannel);
        }
        if self.sequence() <= context.sequence_floor {
            return Err(Error::Replay);
        }
        if self.authorized_predecessor() != context.expected_predecessor {
            return Err(Error::WrongPredecessor);
        }
        Ok(())
    }
    pub fn check_fresh_install(&self, context: &FreshInstallContext) -> Result<(), Error> {
        if self.channel() != context.channel {
            return Err(Error::WrongChannel);
        }
        if self.sequence() <= context.sequence_floor {
            return Err(Error::Replay);
        }
        Ok(())
    }
    /// Publisher lineage/freshness only. Consumer must anchor old to actual installed state and
    /// independently check retained-runtime compatibility before any transactional replacement.
    pub fn authorizes_upgrade_from(&self, old: &AuthenticatedBootstrapBundle) -> Result<(), Error> {
        self.check_context(&VerificationContext {
            channel: old.channel(),
            sequence_floor: old.sequence(),
            expected_predecessor: Some(old.identity()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(new: bool) -> BootstrapPayload<'static> {
        BootstrapPayload {
            launcher: if new {
                b"new launcher"
            } else {
                b"old launcher"
            },
            setup: b"fixture setup",
            license: b"fixture GPL text",
            notices: b"fixture notices",
            gate_license: b"fixture Sunbird MIT text",
            corresponding_source: b"fixture source archive",
        }
    }
    fn metadata(sequence: u64, predecessor: Option<&str>) -> BootstrapMetadata {
        BootstrapMetadata {
            version: Version {
                major: 1,
                minor: 2,
                patch: 3,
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
        }
    }
    fn key() -> SigningKey {
        SigningKey::from_bytes(&[71; 32])
    }
    fn keys() -> Keyring {
        Keyring::from_trusted_keys(&[KeySpec {
            public_key: key().verifying_key().to_bytes(),
            channel: Channel::Stable,
            sequence_min: 1,
            sequence_max: 20,
        }])
        .unwrap()
    }
    fn bundle(sequence: u64, predecessor: Option<&str>, new: bool) -> AuthenticatedBootstrapBundle {
        let payload = payload(new);
        let bytes = manifest_bytes(&metadata(sequence, predecessor), &payload).unwrap();
        let signed = sign_manifest(&key(), &bytes).unwrap();
        verify_bundle(&keys(), signed.bytes(), &payload).unwrap()
    }
    fn unchecked_signed(payload: &[u8], domain: &[u8]) -> Vec<u8> {
        let id: [u8; 32] = Sha256::digest(key().verifying_key().to_bytes()).into();
        let mut bytes = domain.to_vec();
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(payload);
        let signature = key().sign(&bytes);
        serde_json::to_vec(&Envelope {
            schema: 1,
            algorithm: "ed25519".into(),
            key_id: encode_hex(&id),
            payload_hex: encode_hex(payload),
            signature_hex: encode_hex(&signature.to_bytes()),
        })
        .unwrap()
    }

    #[test]
    fn authenticated_payload_and_exact_predecessor_authorize_only_fresh_lineage() {
        let old = bundle(3, None, false);
        let new = bundle(4, Some(old.identity()), true);
        assert_eq!(new.version(), "1.2.3");
        assert_eq!(new.artifacts().map(|a| a.name).collect::<Vec<_>>(), FILES);
        assert_eq!(new.support().protocol, 1);
        assert!(new.authorizes_upgrade_from(&old).is_ok());
        // The identical signed v2 may be installed fresh without inventing a second identity.
        assert!(
            new.check_fresh_install(&FreshInstallContext {
                channel: Channel::Stable,
                sequence_floor: 0,
            })
            .is_ok()
        );
        assert_eq!(
            new.check_fresh_install(&FreshInstallContext {
                channel: Channel::Stable,
                sequence_floor: 4,
            }),
            Err(Error::Replay)
        );
        assert_eq!(
            new.check_fresh_install(&FreshInstallContext {
                channel: Channel::Preview,
                sequence_floor: 0,
            }),
            Err(Error::WrongChannel)
        );
        assert_eq!(old.authorizes_upgrade_from(&new), Err(Error::Replay));
        assert_eq!(new.authorizes_upgrade_from(&new), Err(Error::Replay));
        let same_version_unrelated = bundle(2, None, true);
        assert_eq!(
            new.authorizes_upgrade_from(&same_version_unrelated),
            Err(Error::WrongPredecessor)
        );
        // Historical reauthentication remains valid for recovery; it confers no fresh admission.
        assert!(verify_bundle(&keys(), old.envelope_bytes(), &payload(false)).is_ok());
        assert_eq!(
            old.check_context(&VerificationContext {
                channel: Channel::Stable,
                sequence_floor: 3,
                expected_predecessor: None
            }),
            Err(Error::Replay)
        );
        assert_eq!(
            new.check_context(&VerificationContext {
                channel: Channel::Stable,
                sequence_floor: 3,
                expected_predecessor: None
            }),
            Err(Error::WrongPredecessor)
        );
    }

    #[test]
    fn envelope_only_authentication_exposes_signed_members_but_no_bundle_without_bytes() {
        let source = manifest_bytes(&metadata(4, None), &payload(true)).unwrap();
        let signed = sign_manifest(&key(), &source).unwrap();
        let manifest = authenticate_envelope(&keys(), signed.bytes()).unwrap();
        assert_eq!(manifest.sequence(), 4);
        assert_eq!(manifest.channel(), Channel::Stable);
        let launcher = payload(true).launcher;
        assert_eq!(
            manifest.member("Embercord.exe"),
            Some((launcher.len() as u64, digest(launcher).as_str()))
        );
        assert_eq!(manifest.member("embercord.dll"), None);
        assert!(matches!(
            authenticate_envelope(&keys(), signed.bytes())
                .unwrap()
                .into_bundle(&payload(false)),
            Err(Error::MemberHash)
        ));
        let bundle = manifest.into_bundle(&payload(true)).unwrap();
        assert_eq!(bundle.sequence(), 4);
        assert!(authenticate_envelope(&keys(), &source).is_err());
        let stranger = sign_manifest(&SigningKey::from_bytes(&[72; 32]), &source).unwrap();
        assert!(authenticate_envelope(&keys(), stranger.bytes()).is_err());
    }

    #[test]
    fn unsigned_corrupted_unknown_key_and_runtime_domain_envelopes_cannot_construct_bundle() {
        let source = manifest_bytes(&metadata(1, None), &payload(false)).unwrap();
        assert!(verify_bundle(&keys(), &source, &payload(false)).is_err());
        let signed = sign_manifest(&key(), &source).unwrap();
        let mut envelope: serde_json::Value = serde_json::from_slice(signed.bytes()).unwrap();
        let signature = envelope["signature_hex"].as_str().unwrap().to_owned();
        envelope["signature_hex"] = format!(
            "{}{}",
            if signature.starts_with('0') { "1" } else { "0" },
            &signature[1..]
        )
        .into();
        assert!(matches!(
            verify_bundle(
                &keys(),
                &serde_json::to_vec(&envelope).unwrap(),
                &payload(false)
            ),
            Err(Error::Authentication(release_auth::Error::InvalidSignature))
        ));
        let stranger = SigningKey::from_bytes(&[72; 32]);
        let stranger_signed = sign_manifest(&stranger, &source).unwrap();
        assert!(matches!(
            verify_bundle(&keys(), stranger_signed.bytes(), &payload(false)),
            Err(Error::Authentication(release_auth::Error::UnknownKey))
        ));
        let wrong_domain = unchecked_signed(
            &source,
            b"Embercord signed release manifest\0Ed25519\0envelope-v1\0",
        );
        assert!(matches!(
            verify_bundle(&keys(), &wrong_domain, &payload(false)),
            Err(Error::Authentication(release_auth::Error::InvalidSignature))
        ));
        assert!(matches!(
            verify_bundle(&Keyring::unconfigured(), signed.bytes(), &payload(false)),
            Err(Error::Authentication(
                release_auth::Error::UnconfiguredTrust
            ))
        ));
    }

    #[test]
    fn every_fixed_member_is_verified_before_opaque_bundle_is_returned() {
        let bytes = manifest_bytes(&metadata(1, None), &payload(false)).unwrap();
        let signed = sign_manifest(&key(), &bytes).unwrap();
        let original = members(&payload(false));
        for index in 0..FILES.len() {
            let mut changed = original;
            let mut changed_bytes = original[index].to_vec();
            changed_bytes[0] ^= 1;
            changed[index] = &changed_bytes;
            let candidate = BootstrapPayload {
                launcher: changed[0],
                setup: changed[1],
                license: changed[2],
                notices: changed[3],
                gate_license: changed[4],
                corresponding_source: changed[5],
            };
            assert!(matches!(
                verify_bundle(&keys(), signed.bytes(), &candidate),
                Err(Error::MemberHash)
            ));
        }
        assert!(
            manifest_bytes(
                &metadata(1, None),
                &BootstrapPayload {
                    launcher: b"",
                    ..payload(false)
                }
            )
            .is_err()
        );
    }

    #[test]
    fn signed_manifest_unknown_duplicate_missing_and_extra_members_are_refused() {
        let bytes = manifest_bytes(&metadata(1, None), &payload(false)).unwrap();
        for case in 0..7 {
            let mut manifest: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            match case {
                0 => manifest["artifacts"][1]["name"] = "Embercord.exe".into(),
                1 => {
                    manifest["artifacts"].as_array_mut().unwrap().pop();
                }
                2 => {
                    let first = manifest["artifacts"][0].clone();
                    manifest["artifacts"].as_array_mut().unwrap().push(first);
                }
                3 => manifest["artifacts"][0]["name"] = "../Embercord.exe".into(),
                4 => manifest["metadata"]["support"]["unexpected"] = true.into(),
                5 => manifest["artifacts"][0]["size"] = (LIMITS[0] + 1).into(),
                _ => manifest["artifacts"][0]["size"] = 0.into(),
            }
            let signed = unchecked_signed(&serde_json::to_vec(&manifest).unwrap(), DOMAIN);
            assert!(verify_bundle(&keys(), &signed, &payload(false)).is_err());
        }
        let duplicate = String::from_utf8(bytes.clone()).unwrap().replacen(
            "\"sequence\":1",
            "\"sequence\":1,\"sequence\":2",
            1,
        );
        assert!(
            verify_bundle(
                &keys(),
                &unchecked_signed(duplicate.as_bytes(), DOMAIN),
                &payload(false)
            )
            .is_err()
        );
        let missing =
            String::from_utf8(bytes)
                .unwrap()
                .replacen(",\"authorized_predecessor\":null", "", 1);
        assert!(
            verify_bundle(
                &keys(),
                &unchecked_signed(missing.as_bytes(), DOMAIN),
                &payload(false)
            )
            .is_err()
        );
    }

    #[test]
    fn key_scope_and_trusted_context_do_not_follow_downloaded_support_claims() {
        let source = manifest_bytes(&metadata(21, None), &payload(false)).unwrap();
        let signed = sign_manifest(&key(), &source).unwrap();
        assert!(matches!(
            verify_bundle(&keys(), signed.bytes(), &payload(false)),
            Err(Error::Authentication(release_auth::Error::KeyOutsideScope))
        ));
        let mut preview = metadata(1, None);
        preview.channel = Channel::Preview;
        let source = manifest_bytes(&preview, &payload(false)).unwrap();
        let signed = sign_manifest(&key(), &source).unwrap();
        assert!(matches!(
            verify_bundle(&keys(), signed.bytes(), &payload(false)),
            Err(Error::Authentication(release_auth::Error::KeyOutsideScope))
        ));
        let baseline = bundle(1, None, false);
        assert_eq!(
            baseline.check_context(&VerificationContext {
                channel: Channel::Preview,
                sequence_floor: 0,
                expected_predecessor: None
            }),
            Err(Error::WrongChannel)
        );
        assert_eq!(
            baseline.check_context(&VerificationContext {
                channel: Channel::Stable,
                sequence_floor: 0,
                expected_predecessor: Some("not-a-digest")
            }),
            Err(Error::InvalidContext)
        );
        assert!(manifest_bytes(&metadata(0, None), &payload(false)).is_err());
    }

    #[test]
    fn envelope_bounds_strict_encoding_and_duplicate_fields_are_refused() {
        assert!(matches!(
            verify_bundle(
                &keys(),
                &vec![b' '; MAX_ENVELOPE_BYTES + 1],
                &payload(false)
            ),
            Err(Error::EnvelopeSize)
        ));
        assert_eq!(
            parse_manifest(&vec![b' '; MAX_MANIFEST_BYTES + 1]).err(),
            Some(Error::ManifestSize)
        );
        let signed = sign_manifest(
            &key(),
            &manifest_bytes(&metadata(1, None), &payload(false)).unwrap(),
        )
        .unwrap();
        let text = std::str::from_utf8(signed.bytes()).unwrap();
        let duplicate = text.replacen("\"schema\":1", "\"schema\":1,\"schema\":1", 1);
        assert!(matches!(
            verify_bundle(&keys(), duplicate.as_bytes(), &payload(false)),
            Err(Error::EnvelopeJson)
        ));
        let mut envelope: serde_json::Value = serde_json::from_slice(signed.bytes()).unwrap();
        let signature = envelope["signature_hex"].as_str().unwrap().to_owned();
        envelope["signature_hex"] = format!("A{}", &signature[1..]).into();
        assert!(matches!(
            verify_bundle(
                &keys(),
                &serde_json::to_vec(&envelope).unwrap(),
                &payload(false)
            ),
            Err(Error::Authentication(release_auth::Error::InvalidEncoding))
        ));
    }
}
