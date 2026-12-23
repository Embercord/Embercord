//! Public publisher inputs are frozen by rustc. Never consult the running process or disk.
use super::Keyring;
use crate::{bootstrap_support, release_transport};
use std::sync::LazyLock;

pub(crate) fn compiled() -> Option<(&'static str, &'static Keyring)> {
    static SOURCE: LazyLock<Option<(&str, Keyring)>> = LazyLock::new(|| {
        validate(
            env!("CARGO_PKG_VERSION"),
            option_env!("EMBERCORD_PUBLISHER_FEED_URL")?,
            option_env!("EMBERCORD_PUBLISHER_TRUST_JSON")?,
        )
    });
    SOURCE.as_ref().map(|(url, keys)| (*url, keys))
}

fn validate<'a>(version: &str, feed: &'a str, trust: &str) -> Option<(&'a str, Keyring)> {
    if bootstrap_support::is_development_build(version) {
        return None;
    }
    release_transport::validate_https_url(feed).ok()?;
    let keys = Keyring::from_trusted_json(trust.as_bytes()).ok()?;
    let channel = bootstrap_support::channel_for_build(version);
    if keys
        .keys
        .iter()
        .any(|key| key.channel != channel || FIXTURE_KEY_IDS.contains(&key.id.as_str()))
    {
        return None;
    }
    Some((feed, keys))
}

// Public SHA-256 key IDs only. Refuse the entire input if a known local fixture is present,
// including the official launch acceptance key. Never derive signing keys in this path.
const FIXTURE_KEY_IDS: &[&str] = &[
    "139e3940e64b5491722088d9a0d741628fc826e09475d341a780acde3c4b8070",
    "34750f98bd59fcfc946da45aaabe933be154a4b5094e1c4abf42866505f3c97e",
    "6a3803d5f059902a1c6dafbc9ba4729212f7caac08634cc3ae76b27529f03827",
    "b62e867fa2f33afe62d5d6b1642e1621d543307846b2a57b897e710919b76709",
    "c5b940ed3f65c391965de8295fc5d25f474fa57b48d36eb10ad363b8539c1b79",
    "7599776c3085e3f9da0d13071eb0b4ab50fd2bf64c06dd92c2365af3a328eca3",
    "72456720412037a6b339f884ce6d91bb4cc163a7dc3e4c58c658e6c2097b92a2",
    "fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef43fb33e252ef7ff552263889",
    "5c29b78f10a35a49a6231d08ee840a04bcc3a37a4f9d46df327dec56b8a9b7c9",
    "dbc298251c51321b7266e78d1c151c2b62aff8cb95b293096d3463018544face",
    "b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092",
    "63ed95d660e07cb98ff0e163db81e165d32e0ff9717c6c430a477d6946c99614",
    "86091e73ba6e8f4d570505c632698b5e015e9663948b09f2e61e4f17b8dd13ac",
    "451257537e3a2345c1b286328e3bc37d791a04395bc77bff597c4dd37c0ebe9d",
    "f993bf2661c8a80d1ec098a49f6fb01d39439a1d5d6295a9ae435950026536da",
    "0e1b4e0d165bed857e8a3232ee9865b7001e4e7945887e6f7d149c5807ccaf08",
    "8b81c862681b712b3541770fcae748a931d6ef3c3b817fe6f71b8dad20e96d07",
    "a3c761e56d55f45e06a31c3c7e32f79cfba417d3e2e2397767ef5a453f35ffe7",
    "fb199ef924705393f02702b1749039b412be777f3fc01de61be10693223d6b19",
    "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9",
];

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use serde_json::json;
    use sha2::{Digest, Sha256};

    #[test]
    #[ignore = "requires a publisher-configured non-development build"]
    fn configured_publisher_build() {
        let source = crate::release_update::production_source().expect("no valid publisher source");
        let keys = Keyring::production();
        assert!(keys.is_configured());
        assert!(
            keys.keys
                .iter()
                .map(|k| &k.id)
                .eq(source.keys.keys.iter().map(|k| &k.id))
        );
    }

    #[test]
    fn publisher_inputs_are_validated_as_one_unit() {
        const FEED: &str = "https://updates.example.invalid/experimental";
        // Synthetic public point with no signing material, for the private parser only.
        let public = (0u8..=255)
            .map(|n| <[u8; 32]>::from(Sha256::digest([n])))
            .find(|bytes| {
                VerifyingKey::from_bytes(bytes)
                    .is_ok_and(|key| !key.is_weak() && key.to_edwards().is_torsion_free())
            })
            .unwrap();
        let key = json!({
            "public_key": public, "channel": "experimental", "sequence_min": 2, "sequence_max": 3
        });
        let trust = json!({"keys": [key]}).to_string();
        let (url, keys) = validate("1.0.0", FEED, &trust).unwrap();
        assert_eq!(url, FEED);
        assert!(keys.is_configured());
        assert!(validate("1.0.0-dev", FEED, &trust).is_none());
        assert!(validate("1.0.0", "http://updates.example.invalid/", &trust).is_none());
        for channel in ["stable", "preview", "beta", "dev"] {
            let other_trust = trust.replace("experimental", channel);
            assert!(validate("1.0.0", FEED, &other_trust).is_none());
            assert!(validate("1.0.0-dev", FEED, &other_trust).is_none());
        }
        assert!(validate("1.0.0", FEED, &json!({"keys":[key, key]}).to_string()).is_none());
        assert!(validate("1.0.0", FEED, &json!({"keys":[key], "seed":[]}).to_string()).is_none());

        for seed in (0..=9).chain([42, 71, 72, 73, 83, 91, 94, 97, 115]) {
            let mut fixture = key.clone();
            let public = SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes();
            fixture["public_key"] = json!(public);
            assert!(validate("1.0.0", FEED, &json!({"keys":[key, fixture]}).to_string()).is_none());
        }
    }
}
