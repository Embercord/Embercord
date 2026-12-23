//! Compiled bootstrap contract shared by Setup and the launcher.
//! GPL-3.0-or-later. Runtime/plugin Cargo versions do not change this compatibility promise.
use crate::{
    release_manifest::{Channel, Version},
    runtime_selection::BootstrapSupport,
};

/// 0.1.1 adds persisted update intent and strict next-launch automatic opt-out policy.
pub const VERSION: Version = Version {
    major: 0,
    minor: 1,
    patch: 1,
};

pub(crate) const fn is_development_build(version: &str) -> bool {
    matches!(version.as_bytes(), [.., b'-', b'd', b'e', b'v'])
}

/// Development builds retain the Stable scope used by legacy and local release fixtures.
pub const fn channel_for_build(version: &str) -> Channel {
    if is_development_build(version) {
        Channel::Stable
    } else {
        Channel::Experimental
    }
}

pub const fn compiled() -> BootstrapSupport {
    BootstrapSupport {
        version: VERSION,
        protocol: 1,
        channel: channel_for_build(env!("CARGO_PKG_VERSION")),
        runtime_abi: 1,
        package_abi: 1,
        catalog_schema: 1,
        settings_schema: 1,
    }
}
