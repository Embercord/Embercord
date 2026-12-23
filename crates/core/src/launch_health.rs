//! Bounded local capability descriptor for one pending-launch health event. This does not establish
//! event-handle validity, execution health, publisher authentication or an update trust root.

use serde::{Deserialize, Serialize};

pub const ENV_KEY: &str = "EMBERCORD_LAUNCH_HEALTH";
pub const MAX_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    Invalid,
    UnsupportedSchema,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "launch health descriptor exceeds the size limit",
            Self::Invalid => "invalid launch health descriptor",
            Self::UnsupportedSchema => "unsupported launch health descriptor schema",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema: u32,
    event_handle: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Descriptor {
    event_handle: usize,
}
impl Descriptor {
    pub fn event_handle(&self) -> usize {
        self.event_handle
    }
}

fn validate(wire: &Wire) -> Result<Descriptor, Error> {
    if wire.schema != 1 {
        return Err(Error::UnsupportedSchema);
    }
    let event_handle = usize::try_from(wire.event_handle).map_err(|_| Error::Invalid)?;
    // Require the canonical kernel handle emitted by DuplicateHandle. Windows reserves the low
    // two bits for application tagging; accepting an alias could claim and close a different
    // numeric descriptor's inherited capability. Do not mask malformed metadata into validity.
    // No null/reserved or negative pseudo handles can be supplied as owned kernel capabilities.
    if event_handle < 4 || event_handle > isize::MAX as usize || event_handle & 3 != 0 {
        return Err(Error::Invalid);
    }
    Ok(Descriptor { event_handle })
}

/// Encode only the fresh inheritable event duplicate in the explicit child's handle allowlist.
pub fn encode(event_handle: usize) -> Result<String, Error> {
    let wire = Wire {
        schema: 1,
        event_handle: event_handle as u64,
    };
    validate(&wire)?;
    serde_json::to_string(&wire).map_err(|_| Error::Invalid)
}

/// Parse local metadata once; the runtime must separately validate and own the inherited handle.
/// Malformed/missing metadata disables acknowledgement without preventing ordinary client loading.
pub fn decode(encoded: &str) -> Result<Descriptor, Error> {
    if encoded.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    let wire: Wire = serde_json::from_str(encoded).map_err(|_| Error::Invalid)?;
    validate(&wire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_descriptor_preserves_canonical_handle_without_accepting_tagged_aliases() {
        // Pure metadata only: no process, event creation, inheritance or native handle ownership.
        let encoded = encode(64).unwrap();
        assert_eq!(decode(&encoded).unwrap().event_handle(), 64);
        for alias in 65..=67 {
            assert_eq!(encode(alias), Err(Error::Invalid));
            let tagged = format!(r#"{{"schema":1,"event_handle":{alias}}}"#);
            assert_eq!(decode(&tagged), Err(Error::Invalid));
        }
        for canonical in [4, 8, (isize::MAX as usize) & !3] {
            assert_eq!(
                decode(&encode(canonical).unwrap()).unwrap().event_handle(),
                canonical
            );
        }
        for reserved in [0, 1, 2, 3, usize::MAX] {
            assert_eq!(encode(reserved), Err(Error::Invalid));
        }
    }
}
