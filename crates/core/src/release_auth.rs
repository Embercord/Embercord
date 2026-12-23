//! Strict detached Ed25519 authentication for exact bounded release-manifest bytes.
//! Only the compiled publisher configuration may provision production trust.

pub(crate) mod publisher;

use super::release_manifest::{
    ArtifactMetadata, Candidate, Channel, CompatibilityReport, Error as ManifestError, HostContext,
    IntegrityReport, LocalMember, MAX_MANIFEST_BYTES, ReleaseMetadata,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_ENVELOPE_BYTES: usize = MAX_MANIFEST_BYTES * 2 + 1024;
const MAX_KEYS: usize = 8;
const DOMAIN: &[u8] = b"Embercord signed release manifest\0Ed25519\0envelope-v1\0";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: u32,
    algorithm: String,
    key_id: String,
    payload_hex: String,
    signature_hex: String,
}

/// Public keys are supplied by trusted application code, never taken from the envelope.
/// Sequence windows are inclusive and channel-specific, allowing bounded overlap during rotation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySpec {
    pub public_key: [u8; 32],
    pub channel: Channel,
    pub sequence_min: u64,
    pub sequence_max: u64,
}

#[derive(Clone)]
struct TrustedKey {
    id: String,
    key: VerifyingKey,
    channel: Channel,
    sequence_min: u64,
    sequence_max: u64,
}

#[derive(Clone)]
pub struct Keyring {
    keys: Vec<TrustedKey>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("key_count", &self.keys.len())
            .finish()
    }
}

/// Cannot be constructed by parsing unsigned metadata or by callers setting an authentication flag.
pub struct AuthenticatedManifest {
    candidate: Candidate,
    key_id: String,
}

impl std::fmt::Debug for AuthenticatedManifest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatedManifest")
            .field("candidate", &self.candidate)
            .field("key_id", &self.key_id)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnconfiguredTrust,
    InvalidKeyring,
    InvalidPublicKey,
    WeakPublicKey,
    NonCanonicalPublicKey,
    EnvelopeSize,
    EnvelopeJson,
    UnsupportedEnvelope,
    InvalidEncoding,
    UnknownKey,
    InvalidSignature,
    KeyOutsideScope,
    Manifest(ManifestError),
    ActivationUnavailable,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No envelope bytes, payload data, keys or URLs are copied into errors.
        write!(f, "release authentication failed: {self:?}")
    }
}
impl std::error::Error for Error {}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn decode_hex(value: &str, max_bytes: usize) -> Result<Vec<u8>, Error> {
    if value.is_empty() || value.len() > max_bytes * 2 || !value.len().is_multiple_of(2) {
        return Err(Error::InvalidEncoding);
    }
    fn nibble(c: u8) -> Result<u8, Error> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(Error::InvalidEncoding),
        }
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

fn signed_message(key_id: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(DOMAIN.len() + 32 + 8 + payload.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(key_id);
    message.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    message.extend_from_slice(payload);
    message
}

/// Public output of an explicit local signing operation. No private key material is retained.
pub struct SignedEnvelope {
    bytes: Vec<u8>,
    key_id: String,
}
impl SignedEnvelope {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

/// Sign strictly validated, bounded manifest bytes without reserializing their payload.
/// This is a local publisher primitive, not trust provisioning, artifact verification or activation.
/// The caller explicitly supplies and owns its SigningKey; this function reads/writes no files.
pub fn sign_manifest(key: &SigningKey, payload: &[u8]) -> Result<SignedEnvelope, Error> {
    let candidate = Candidate::parse(payload).map_err(Error::Manifest)?;
    let public_key = key.verifying_key().to_bytes();
    let id: [u8; 32] = Sha256::digest(public_key).into();
    let key_id = digest(&public_key);
    let encode = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let signature = key.sign(&signed_message(&id, payload));
    let bytes = serde_json::to_vec(&Envelope {
        schema: 1,
        algorithm: "ed25519".into(),
        key_id: key_id.clone(),
        payload_hex: encode(payload),
        signature_hex: encode(&signature.to_bytes()),
    })
    .map_err(|_| Error::EnvelopeJson)?;
    // Exercise the exact consumer before returning publisher output. This ephemeral keyring is
    // scoped only to this key/manifest and cannot change production roots.
    let (channel, sequence) = candidate.signing_scope();
    Keyring::from_trusted_keys(&[KeySpec {
        public_key,
        channel,
        sequence_min: sequence,
        sequence_max: sequence,
    }])?
    .verify(&bytes)?;
    Ok(SignedEnvelope { bytes, key_id })
}

impl Keyring {
    /// Explicit unconfigured state. This keyring cannot authenticate any package.
    pub fn unconfigured() -> Self {
        Self { keys: Vec::new() }
    }

    /// The same pinned keys as the compiled feed, or empty for an unconfigured build.
    pub fn production() -> Self {
        publisher::compiled()
            .map(|(_, keys)| keys.clone())
            .unwrap_or_else(Self::unconfigured)
    }

    /// Strict public trust document shared with the offline bootstrap bundle tool.
    /// Callers must establish input provenance. Parsing cannot change production trust.
    pub fn from_trusted_json(bytes: &[u8]) -> Result<Self, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Trust {
            keys: Vec<KeySpec>,
        }
        if bytes.len() > 16_384 {
            return Err(Error::InvalidKeyring);
        }
        let trust: Trust = serde_json::from_slice(bytes).map_err(|_| Error::InvalidKeyring)?;
        Self::from_trusted_keys(&trust.keys)
    }

    /// Whether trusted application code has supplied any pinned public keys. This is readiness
    /// only, not authentication or a guarantee that a particular channel/sequence is trusted.
    pub fn is_configured(&self) -> bool {
        !self.keys.is_empty()
    }

    /// Internal detached-message seam for separately domain-bound protocols. Callers must
    /// construct their own unambiguous message domain and strictly validate their metadata.
    /// This does not expose keys, configure trust or change runtime-manifest verification.
    pub(crate) fn verify_scoped_signature(
        &self,
        key_id: &str,
        message: &[u8],
        signature: &[u8; 64],
        channel: Channel,
        sequence: u64,
    ) -> Result<(), Error> {
        if self.keys.is_empty() {
            return Err(Error::UnconfiguredTrust);
        }
        let key = self
            .keys
            .iter()
            .find(|key| key.id == key_id)
            .ok_or(Error::UnknownKey)?;
        key.key
            .verify_strict(message, &Signature::from_bytes(signature))
            .map_err(|_| Error::InvalidSignature)?;
        if key.channel != channel || !(key.sequence_min..=key.sequence_max).contains(&sequence) {
            return Err(Error::KeyOutsideScope);
        }
        Ok(())
    }

    /// Explicitly trusted public inputs for synthetic local fixtures or pinned roots.
    /// This does not authorize loading keys from a downloaded manifest or private profile.
    pub fn from_trusted_keys(specs: &[KeySpec]) -> Result<Self, Error> {
        if specs.is_empty() || specs.len() > MAX_KEYS {
            return Err(Error::InvalidKeyring);
        }
        let mut seen = BTreeSet::new();
        let mut keys = Vec::with_capacity(specs.len());
        for spec in specs {
            if spec.sequence_min == 0 || spec.sequence_min > spec.sequence_max {
                return Err(Error::InvalidKeyring);
            }
            let key =
                VerifyingKey::from_bytes(&spec.public_key).map_err(|_| Error::InvalidPublicKey)?;
            if key.is_weak() || !key.to_edwards().is_torsion_free() {
                return Err(Error::WeakPublicKey);
            }
            if key.to_edwards().compress().to_bytes() != spec.public_key {
                return Err(Error::NonCanonicalPublicKey);
            }
            let id = digest(&spec.public_key);
            if !seen.insert(id.clone()) {
                return Err(Error::InvalidKeyring);
            }
            keys.push(TrustedKey {
                id,
                key,
                channel: spec.channel,
                sequence_min: spec.sequence_min,
                sequence_max: spec.sequence_max,
            });
        }
        Ok(Self { keys })
    }

    /// Authenticate the bounded envelope and exact payload bytes before parsing manifest metadata.
    /// Compatibility, freshness, artifact integrity and activation remain separate checks.
    pub fn verify(&self, bytes: &[u8]) -> Result<AuthenticatedManifest, Error> {
        if self.keys.is_empty() {
            return Err(Error::UnconfiguredTrust);
        }
        if bytes.is_empty() || bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(Error::EnvelopeSize);
        }
        let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| Error::EnvelopeJson)?;
        if envelope.schema != 1 || envelope.algorithm != "ed25519" {
            return Err(Error::UnsupportedEnvelope);
        }
        let id: [u8; 32] = decode_hex(&envelope.key_id, 32)?
            .try_into()
            .map_err(|_| Error::InvalidEncoding)?;
        let key = self
            .keys
            .iter()
            .find(|key| key.id == envelope.key_id)
            .ok_or(Error::UnknownKey)?;
        let payload = decode_hex(&envelope.payload_hex, MAX_MANIFEST_BYTES)?;
        let signature: [u8; 64] = decode_hex(&envelope.signature_hex, 64)?
            .try_into()
            .map_err(|_| Error::InvalidEncoding)?;
        key.key
            .verify_strict(
                &signed_message(&id, &payload),
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| Error::InvalidSignature)?;
        let candidate = Candidate::parse(&payload).map_err(Error::Manifest)?;
        let (channel, sequence) = candidate.signing_scope();
        if key.channel != channel || !(key.sequence_min..=key.sequence_max).contains(&sequence) {
            return Err(Error::KeyOutsideScope);
        }
        Ok(AuthenticatedManifest {
            candidate,
            key_id: key.id.clone(),
        })
    }
}

impl AuthenticatedManifest {
    pub fn metadata(&self) -> ReleaseMetadata {
        self.candidate.release_metadata()
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn manifest_sha256(&self) -> &str {
        self.candidate.manifest_sha256()
    }

    /// Available only after cryptographic authentication and strict manifest parsing.
    /// This getter does not perform or authorize transport, redirects, or installation.
    pub fn artifacts(&self) -> impl Iterator<Item = ArtifactMetadata<'_>> {
        self.candidate.artifact_metadata()
    }

    pub fn check_compatibility(
        &self,
        host: &HostContext<'_>,
    ) -> Result<CompatibilityReport, ManifestError> {
        let mut report = self.candidate.check_compatibility(host)?;
        report.authenticated = true;
        Ok(report)
    }

    /// Informational: whether the signed tested-builds list names this exact Phoenix build.
    pub fn tests_host(&self, build_id: &str, executable_sha256: &str) -> bool {
        self.candidate.tests_host(build_id, executable_sha256)
    }

    pub fn check_installed_compatibility(
        &self,
        host: &HostContext<'_>,
    ) -> Result<CompatibilityReport, ManifestError> {
        let mut report = self.candidate.check_installed_compatibility(host)?;
        report.authenticated = true;
        Ok(report)
    }

    pub fn verify_local_members(
        &self,
        members: &[LocalMember<'_>],
    ) -> Result<IntegrityReport, ManifestError> {
        let mut report = self.candidate.verify_local_members(members)?;
        report.authenticated = true;
        Ok(report)
    }

    /// Authentication alone cannot enable the unimplemented transport/transaction/activation engine.
    pub fn activation_readiness(&self) -> Result<(), Error> {
        Err(Error::ActivationUnavailable)
    }
}
