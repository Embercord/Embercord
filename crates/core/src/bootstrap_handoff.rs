//! Bounded local launcher support metadata. This is not publisher authentication, update-source
//! configuration, or proof of which executable is running. Missing/invalid data disables updating
//! until an actual launcher support owner is available; it must not prevent the client from loading.

use crate::{
    release_manifest::{Channel, Version},
    runtime_selection::BootstrapSupport,
};
use serde::{Deserialize, Serialize};

pub const ENV_KEY: &str = "EMBERCORD_BOOTSTRAP_SUPPORT";
pub const MAX_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    Invalid,
    UnsupportedSchema,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "launcher support metadata exceeds the size limit",
            Self::Invalid => "invalid launcher support metadata",
            Self::UnsupportedSchema => "unsupported launcher support metadata schema",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    schema: u32,
    version: Version,
    protocol: u32,
    channel: Channel,
    runtime_abi: u32,
    package_abi: u32,
    catalog_schema: u32,
    settings_schema: u32,
}
impl Handoff {
    fn validate(&self) -> Result<(), Error> {
        if self.schema != 1 {
            return Err(Error::UnsupportedSchema);
        }
        if [
            self.protocol,
            self.runtime_abi,
            self.package_abi,
            self.catalog_schema,
            self.settings_schema,
        ]
        .contains(&0)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Encode the actual launcher's compiled support, independently of the selected runtime version.
/// Only public local support fields are accepted; no paths, update URLs, credentials or trust keys.
pub fn encode(support: &BootstrapSupport) -> Result<String, Error> {
    let handoff = Handoff {
        schema: 1,
        version: support.version,
        protocol: support.protocol,
        channel: support.channel,
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
    };
    handoff.validate()?;
    let encoded = serde_json::to_string(&handoff).map_err(|_| Error::Invalid)?;
    if encoded.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(encoded)
}

/// Decode a single local metadata value, rejecting unknown/duplicate fields and invalid types.
/// The runtime owner reads once and treats missing, non-Unicode or rejected data as updater
/// unavailable. Never fall back to a runtime version or downloaded support/trust claims.
pub fn decode(encoded: &str) -> Result<BootstrapSupport, Error> {
    if encoded.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    let handoff: Handoff = serde_json::from_str(encoded).map_err(|_| Error::Invalid)?;
    handoff.validate()?;
    Ok(BootstrapSupport {
        version: handoff.version,
        protocol: handoff.protocol,
        channel: handoff.channel,
        runtime_abi: handoff.runtime_abi,
        package_abi: handoff.package_abi,
        catalog_schema: handoff.catalog_schema,
        settings_schema: handoff.settings_schema,
    })
}
