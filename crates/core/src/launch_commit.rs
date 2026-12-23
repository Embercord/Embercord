//! Bounded parent-to-child ordering hint for a pending health commit. Neither the descriptor nor
//! the event authenticates a release, store state, notification claim or permission to update.

use serde::{Deserialize, Serialize};

pub const ENV_KEY: &str = "EMBERCORD_LAUNCH_COMMIT";
pub const MAX_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    Invalid,
    UnsupportedSchema,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "launch commit descriptor exceeds the size limit",
            Self::Invalid => "invalid launch commit descriptor",
            Self::UnsupportedSchema => "unsupported launch commit descriptor schema",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema: u32,
    nonce: String,
    release_id: String,
    generation: u64,
    attempt_id: String,
}

#[derive(Clone, Eq, PartialEq)]
pub struct Descriptor {
    nonce: String,
    release_id: String,
    generation: u64,
    attempt_id: String,
}
impl Descriptor {
    pub fn nonce(&self) -> &str {
        &self.nonce
    }
    pub fn release_id(&self) -> &str {
        &self.release_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }
    pub fn event_name(&self) -> String {
        format!("Local\\Embercord.Commit.{}", self.nonce)
    }
}

fn hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn validate(wire: Wire) -> Result<Descriptor, Error> {
    if wire.schema != 1 {
        return Err(Error::UnsupportedSchema);
    }
    if !hex64(&wire.nonce)
        || wire.nonce.bytes().all(|b| b == b'0')
        || !hex64(&wire.release_id)
        || wire.generation == 0
        || !hex64(&wire.attempt_id)
        || wire.attempt_id.bytes().all(|b| b == b'0')
    {
        return Err(Error::Invalid);
    }
    Ok(Descriptor {
        nonce: wire.nonce,
        release_id: wire.release_id,
        generation: wire.generation,
        attempt_id: wire.attempt_id,
    })
}

pub fn encode(
    nonce: &str,
    release_id: &str,
    generation: u64,
    attempt_id: &str,
) -> Result<String, Error> {
    if nonce.len() != 64 || release_id.len() != 64 || attempt_id.len() != 64 {
        return Err(Error::Invalid);
    }
    let wire = Wire {
        schema: 1,
        nonce: nonce.to_owned(),
        release_id: release_id.to_owned(),
        generation,
        attempt_id: attempt_id.to_owned(),
    };
    let encoded = serde_json::to_string(&wire).map_err(|_| Error::Invalid)?;
    if encoded.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    validate(wire)?;
    Ok(encoded)
}

pub fn decode(encoded: &str) -> Result<Descriptor, Error> {
    if encoded.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    let wire: Wire = serde_json::from_str(encoded).map_err(|_| Error::Invalid)?;
    validate(wire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_bounded_commit_descriptor_round_trip() {
        let nonce = "a1".repeat(32);
        let release = "b2".repeat(32);
        let attempt = "c3".repeat(32);
        let encoded = encode(&nonce, &release, 7, &attempt).unwrap();
        let descriptor = decode(&encoded).unwrap();
        assert_eq!(descriptor.nonce(), nonce);
        assert_eq!(descriptor.release_id(), release);
        assert_eq!(descriptor.generation(), 7);
        assert_eq!(descriptor.attempt_id(), attempt);
        assert_eq!(
            descriptor.event_name(),
            format!("Local\\Embercord.Commit.{nonce}")
        );
        for invalid in [
            encoded.replace("\"schema\":1", "\"schema\":2"),
            encoded.replace("\"generation\":7", "\"generation\":0"),
            encoded.replace("\"generation\":7", "\"generation\":\"7\""),
            encoded.replace(&nonce, &"0".repeat(64)),
            encoded.replace(&attempt, &"0".repeat(64)),
            encoded.replace(&release, &"B2".repeat(32)),
            encoded.replace(&release, &"b2".repeat(31)),
            encoded.replacen('{', "{\"schema\":1,", 1),
            encoded.replacen('{', "{\"handle\":64,", 1),
            "x".repeat(MAX_BYTES + 1),
        ] {
            assert!(decode(&invalid).is_err());
        }
        assert!(encode(&nonce, &release, 0, &attempt).is_err());
        assert!(encode(&nonce, &release, 7, &"0".repeat(64)).is_err());
    }
}
