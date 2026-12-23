use embercord_core::{bootstrap_support, release_auth, release_manifest};
use release_manifest::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const RELEASE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BUILD: &str = "0123456789abcdef0123456789abcdef";
const PHOENIX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const V1: Version = Version {
    major: 1,
    minor: 0,
    patch: 0,
};

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn payload() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let mut dll = vec![0u8; 512];
    dll[..2].copy_from_slice(b"MZ");
    dll[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
    dll[64..68].copy_from_slice(b"PE\0\0");
    dll[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
    dll[70..72].copy_from_slice(&1u16.to_le_bytes());
    dll[84..86].copy_from_slice(&0xf0u16.to_le_bytes());
    dll[86..88].copy_from_slice(&0x2002u16.to_le_bytes());
    dll[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
    vec![
        ("runtime", "embercord.dll", dll),
        ("catalog", "catalog.json", b"[]".to_vec()),
        ("license", "LICENSE", b"fixture license".to_vec()),
        (
            "notices",
            "THIRD_PARTY_NOTICES.md",
            b"fixture notices".to_vec(),
        ),
        (
            "corresponding_source",
            "Embercord-source.zip",
            b"fixture source archive bytes".to_vec(),
        ),
    ]
}

fn manifest(payload: &[(&str, &str, Vec<u8>)]) -> Value {
    json!({
        "schema": 1, "product": "Embercord", "protocol": 1,
        "release_id": RELEASE, "sequence": 2, "channel": "stable",
        "version": {"major": 1, "minor": 1, "patch": 0},
        "minimum_bootstrap": {"major": 1, "minor": 0, "patch": 0},
        "issued_at": 1000, "expires_at": 2000, "platform": "windows-x86_64",
        "runtime_abi": 1, "package_abi": 1, "catalog_schema": 1,
        "settings": {"read_min": 1, "read_max": 1, "write": 1},
        "phoenix": [{"build_id": BUILD, "executable_sha256": PHOENIX}],
        "artifacts": payload.iter().map(|(role,name,bytes)| json!({
            "role": role, "name": name, "size": bytes.len(), "sha256": hash(bytes),
            "url": format!("https://updates.example.invalid/releases/{RELEASE}/{name}")
        })).collect::<Vec<_>>()
    })
}

fn parse(value: &Value) -> Candidate {
    Candidate::parse(&serde_json::to_vec(value).unwrap()).unwrap()
}
fn host() -> HostContext<'static> {
    HostContext {
        bootstrap: V1,
        protocol: 1,
        channel: Channel::Stable,
        platform: "windows-x86_64",
        runtime_abi: 1,
        package_abi: 1,
        catalog_schema: 1,
        settings_schema: 1,
        phoenix_build_id: BUILD,
        phoenix_executable_sha256: PHOENIX,
        now: 1500,
        development_build: false,
        installed: None,
    }
}
fn members<'a>(p: &'a [(&str, &'a str, Vec<u8>)]) -> Vec<LocalMember<'a>> {
    p.iter()
        .map(|(_, name, bytes)| LocalMember { name, bytes })
        .collect()
}

#[test]
fn public_bootstrap_defaults_to_experimental_and_keeps_channel_scopes_distinct() {
    let public = bootstrap_support::channel_for_build("1.0.0");
    let development = bootstrap_support::channel_for_build("1.0.0-dev");
    assert_eq!(public, Channel::Experimental);
    assert_eq!(development, Channel::Stable);
    assert_eq!(
        bootstrap_support::compiled().channel,
        bootstrap_support::channel_for_build(env!("CARGO_PKG_VERSION"))
    );

    let mut m = manifest(&payload());
    let mut context = host();
    context.channel = public;
    for (channel, wire) in [
        (Channel::Experimental, "experimental"),
        (Channel::Stable, "stable"),
        (Channel::Preview, "preview"),
        (Channel::Beta, "beta"),
        (Channel::Dev, "dev"),
    ] {
        assert_eq!(json!(channel), json!(wire));
        m["channel"] = json!(wire);
        let candidate = parse(&m);
        if channel == public {
            assert!(candidate.check_compatibility(&context).is_ok());
            assert!(candidate.check_installed_compatibility(&context).is_ok());
        } else {
            assert_eq!(
                candidate.check_compatibility(&context),
                Err(Error::WrongChannel)
            );
            assert_eq!(
                candidate.check_installed_compatibility(&context),
                Err(Error::WrongChannel)
            );
        }
    }

    m["channel"] = json!("stable");
    context.channel = development;
    context.now = 0;
    let historical = parse(&m);
    assert!(historical.check_installed_compatibility(&context).is_ok());
    assert_eq!(
        historical.check_compatibility(&context),
        Err(Error::MetadataNotYetValid)
    );
    context.development_build = true;
    assert_eq!(
        historical.check_compatibility(&context),
        Err(Error::PinnedDevelopmentBuild)
    );
}

#[test]
fn one_bootstrap_validates_two_releases_without_authenticating_or_activating() {
    let p = payload();
    let mut m = manifest(&p);
    let first = parse(&m);
    assert_eq!(
        first
            .verify_local_members(&members(&p))
            .unwrap()
            .members_checked,
        5
    );
    assert!(!first.check_compatibility(&host()).unwrap().authenticated);
    assert!(
        !first
            .verify_local_members(&members(&p))
            .unwrap()
            .authenticated
    );
    assert_eq!(
        first.activation_readiness(),
        Err(Error::AuthenticationUnavailable)
    );
    m["sequence"] = json!(3);
    m["release_id"] = json!("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
    m["version"]["minor"] = json!(2);
    for a in m["artifacts"].as_array_mut().unwrap() {
        a["url"] = json!(format!(
            "https://updates.example.invalid/releases/{}/{}",
            "c".repeat(64),
            a["name"].as_str().unwrap()
        ));
    }
    let next = parse(&m);
    assert_eq!(next.check_compatibility(&host()).unwrap().version.minor, 2);
    assert_eq!(
        next.activation_readiness(),
        Err(Error::AuthenticationUnavailable)
    );
    assert!(!format!("{next:?}").contains("https"));
}

#[test]
fn parser_rejects_oversize_duplicate_unknown_and_malformed_json() {
    assert!(matches!(
        Candidate::parse(&vec![b' '; MAX_MANIFEST_BYTES + 1]),
        Err(Error::ManifestSize)
    ));
    assert!(matches!(Candidate::parse(b""), Err(Error::ManifestSize)));
    assert!(matches!(Candidate::parse(b"{"), Err(Error::ManifestJson)));
    let mut m = manifest(&payload());
    m["signing_secret"] = json!("never accepted");
    assert!(matches!(
        Candidate::parse(&serde_json::to_vec(&m).unwrap()),
        Err(Error::ManifestJson)
    ));
    m.as_object_mut().unwrap().remove("signing_secret");
    let duplicate = serde_json::to_string(&m)
        .unwrap()
        .replacen('{', "{\"schema\":1,", 1);
    assert!(matches!(
        Candidate::parse(duplicate.as_bytes()),
        Err(Error::ManifestJson)
    ));
}

#[test]
fn parser_rejects_incoherent_schema_identity_validity_and_compatibility() {
    for (field, value, error) in [
        ("schema", json!(2), Error::UnsupportedSchema),
        ("product", json!("Firecord"), Error::UnsupportedSchema),
        ("release_id", json!("../release"), Error::InvalidIdentity),
        ("sequence", json!(0), Error::InvalidIdentity),
        ("issued_at", json!(0), Error::InvalidValidity),
        ("expires_at", json!(1000), Error::InvalidValidity),
        ("expires_at", json!("never"), Error::ManifestJson),
        ("runtime_abi", json!(0), Error::InvalidCompatibility),
        ("phoenix", json!([]), Error::InvalidCompatibility),
    ] {
        let mut m = manifest(&payload());
        m[field] = value;
        assert!(
            matches!(Candidate::parse(&serde_json::to_vec(&m).unwrap()), Err(e) if e == error),
            "{field}"
        );
    }
    let mut m = manifest(&payload());
    let build = m["phoenix"][0].clone();
    m["phoenix"].as_array_mut().unwrap().push(build);
    assert!(matches!(
        Candidate::parse(&serde_json::to_vec(&m).unwrap()),
        Err(Error::InvalidCompatibility)
    ));
}

#[test]
fn signed_metadata_never_expires_with_or_without_the_legacy_field() {
    let legacy = manifest(&payload());
    let mut current = legacy.clone();
    current.as_object_mut().unwrap().remove("expires_at");
    let mut null = legacy.clone();
    null["expires_at"] = Value::Null;
    let mut long = legacy.clone();
    long["expires_at"] = json!(u64::MAX); // Beyond the old 31-day cap: no longer rejected.
    for m in [legacy, current, null, long] {
        let candidate = parse(&m);
        for now in [1000, 2000, 10_000_000_000, u64::MAX] {
            assert!(candidate
                .check_compatibility(&HostContext { now, ..host() })
                .is_ok());
        }
        assert_eq!(
            candidate.check_compatibility(&HostContext { now: 0, ..host() }),
            Err(Error::MetadataNotYetValid)
        );
    }
}

#[test]
fn urls_are_bounded_https_immutable_members_without_credentials_or_redirect_parameters() {
    for url in [
        "http://updates.example.invalid/release",
        "file:///embercord.dll",
        "https://user:password@updates.example.invalid/file",
        "https://@updates.example.invalid/file",
        "https://127.0.0.1/file",
        "https://localhost/file",
        "https://updates.example.invalid:444/file",
        "https://updates.example.invalid/%2e%2e/embercord.dll",
        "https://updates.example.invalid/../embercord.dll",
    ] {
        let mut m = manifest(&payload());
        m["artifacts"][0]["url"] = json!(url);
        assert!(
            matches!(
                Candidate::parse(&serde_json::to_vec(&m).unwrap()),
                Err(Error::InvalidArtifactUrl)
            ),
            "{url}"
        );
    }
    for suffix in ["?token=private", "#fragment", "/extra"] {
        let mut m = manifest(&payload());
        m["artifacts"][0]["url"] = json!(format!(
            "{}{suffix}",
            m["artifacts"][0]["url"].as_str().unwrap()
        ));
        assert!(matches!(
            Candidate::parse(&serde_json::to_vec(&m).unwrap()),
            Err(Error::InvalidArtifactUrl)
        ));
    }
}

#[test]
fn artifact_manifest_cannot_target_bootstrap_private_state_or_arbitrary_paths() {
    // The unpublished schema now uses the exact existing distribution ZIP name, with no aliases.
    let mut old_source = manifest(&payload());
    old_source["artifacts"][4]["name"] = json!("source.tar.gz");
    old_source["artifacts"][4]["url"] = json!(format!(
        "https://updates.example.invalid/releases/{RELEASE}/source.tar.gz"
    ));
    assert!(matches!(
        Candidate::parse(&serde_json::to_vec(&old_source).unwrap()),
        Err(Error::InvalidArtifacts)
    ));
    for name in [
        "../embercord.dll",
        "Embercord.exe",
        "profile.json",
        "plugins/a.dll",
        "C:\\x.dll",
    ] {
        let mut m = manifest(&payload());
        m["artifacts"][0]["name"] = json!(name);
        assert!(matches!(
            Candidate::parse(&serde_json::to_vec(&m).unwrap()),
            Err(Error::InvalidArtifacts)
        ));
    }
    for (field, value) in [
        ("size", json!(0)),
        ("size", json!(u64::MAX)),
        ("sha256", json!("ABC")),
    ] {
        let mut m = manifest(&payload());
        m["artifacts"][0][field] = value;
        assert!(matches!(
            Candidate::parse(&serde_json::to_vec(&m).unwrap()),
            Err(Error::InvalidArtifacts)
        ));
    }
    let mut m = manifest(&payload());
    m["artifacts"][1] = m["artifacts"][0].clone();
    assert!(matches!(
        Candidate::parse(&serde_json::to_vec(&m).unwrap()),
        Err(Error::InvalidArtifacts)
    ));
}

#[test]
fn compatibility_requires_exact_host_contract_and_remains_local_only() {
    let c = parse(&manifest(&payload()));
    let cases: Vec<(HostContext<'_>, Error)> = vec![
        (
            HostContext {
                development_build: true,
                ..host()
            },
            Error::PinnedDevelopmentBuild,
        ),
        (
            HostContext {
                protocol: 2,
                ..host()
            },
            Error::UnsupportedProtocol,
        ),
        (
            HostContext {
                bootstrap: Version {
                    major: 0,
                    minor: 9,
                    patch: 0,
                },
                ..host()
            },
            Error::BootstrapTooOld,
        ),
        (
            HostContext {
                channel: Channel::Preview,
                ..host()
            },
            Error::WrongChannel,
        ),
        (
            HostContext {
                platform: "windows-aarch64",
                ..host()
            },
            Error::WrongPlatform,
        ),
        (
            HostContext {
                runtime_abi: 2,
                ..host()
            },
            Error::WrongAbi,
        ),
        (
            HostContext {
                package_abi: 2,
                ..host()
            },
            Error::WrongAbi,
        ),
        (
            HostContext {
                catalog_schema: 2,
                ..host()
            },
            Error::WrongAbi,
        ),
        (
            HostContext {
                settings_schema: 2,
                ..host()
            },
            Error::UnsupportedSettingsMigration,
        ),
        (HostContext { now: 0, ..host() }, Error::MetadataNotYetValid),
    ];
    for (h, error) in cases {
        assert_eq!(c.check_compatibility(&h), Err(error));
    }
}

#[test]
fn unlisted_phoenix_builds_are_allowed_and_reported_untested() {
    let c = parse(&manifest(&payload()));
    assert!(c.check_compatibility(&host()).unwrap().tested_host);
    for h in [
        HostContext {
            phoenix_build_id: "wrong",
            ..host()
        },
        HostContext {
            phoenix_executable_sha256: RELEASE,
            ..host()
        },
    ] {
        let report = c.check_compatibility(&h).unwrap();
        assert!(!report.tested_host);
        assert!(!c.check_installed_compatibility(&h).unwrap().tested_host);
    }
}

#[test]
fn replay_equivocation_version_downgrade_and_rollback_reader_are_separate_gates() {
    let c = parse(&manifest(&payload()));
    let installed =
        |sequence, release_id, manifest_sha256, version, read_min, read_max| InstalledRelease {
            sequence,
            release_id,
            manifest_sha256,
            version,
            read_min,
            read_max,
        };
    let h = |i| HostContext {
        installed: Some(i),
        ..host()
    };
    assert_eq!(
        c.check_compatibility(&h(installed(3, RELEASE, PHOENIX, V1, 1, 1))),
        Err(Error::Replay)
    );
    assert_eq!(
        c.check_compatibility(&h(installed(2, RELEASE, PHOENIX, V1, 1, 1))),
        Err(Error::Equivocation)
    );
    assert_eq!(
        c.check_compatibility(&h(installed(
            1,
            RELEASE,
            PHOENIX,
            Version {
                major: 9,
                minor: 0,
                patch: 0
            },
            1,
            1
        ))),
        Err(Error::Downgrade)
    );
    assert_eq!(
        c.check_compatibility(&h(installed(1, RELEASE, PHOENIX, V1, 2, 2))),
        Err(Error::IncompatibleRollback)
    );
    assert!(
        c.check_compatibility(&h(installed(
            2,
            RELEASE,
            c.manifest_sha256(),
            Version {
                major: 1,
                minor: 1,
                patch: 0
            },
            1,
            1
        )))
        .unwrap()
        .already_installed
    );
}

#[test]
fn same_schema_writer_is_required_even_if_new_runtime_reads_old_settings() {
    let mut m = manifest(&payload());
    m["settings"] = json!({"read_min":1, "read_max":2, "write":2});
    assert_eq!(
        parse(&m).check_compatibility(&host()),
        Err(Error::UnsupportedSettingsMigration)
    );
}

#[test]
fn corrupted_installed_record_cannot_supply_replay_or_rollback_authority() {
    let c = parse(&manifest(&payload()));
    for (sequence, digest, read_min, read_max) in [
        (0, PHOENIX, 1, 1),
        (1, "bad", 1, 1),
        (1, PHOENIX, 0, 1),
        (1, PHOENIX, 2, 1),
    ] {
        let h = HostContext {
            installed: Some(InstalledRelease {
                sequence,
                release_id: RELEASE,
                manifest_sha256: digest,
                version: V1,
                read_min,
                read_max,
            }),
            ..host()
        };
        assert_eq!(c.check_compatibility(&h), Err(Error::InvalidInstalledState));
    }
    let h = HostContext {
        installed: Some(InstalledRelease {
            sequence: 2,
            release_id: RELEASE,
            manifest_sha256: c.manifest_sha256(),
            version: V1,
            read_min: 1,
            read_max: 1,
        }),
        ..host()
    };
    assert_eq!(c.check_compatibility(&h), Err(Error::Equivocation));
}

#[test]
fn validity_boundaries_and_aggregate_limits_are_enforced_without_allocating_payloads() {
    let c = parse(&manifest(&payload()));
    assert!(
        c.check_compatibility(&HostContext { now: 700, ..host() })
            .is_ok()
    );
    assert_eq!(
        c.check_compatibility(&HostContext { now: 699, ..host() }),
        Err(Error::MetadataNotYetValid)
    );
    assert!(
        c.check_compatibility(&HostContext {
            now: 1999,
            ..host()
        })
        .is_ok()
    );
    let mut m = manifest(&payload());
    for (a, size) in m["artifacts"].as_array_mut().unwrap().iter_mut().zip([
        512u64 * 1024 * 1024,
        64 * 1024 * 1024,
        1024 * 1024,
        8 * 1024 * 1024,
        512 * 1024 * 1024,
    ]) {
        a["size"] = json!(size);
    }
    assert!(matches!(
        Candidate::parse(&serde_json::to_vec(&m).unwrap()),
        Err(Error::InvalidArtifacts)
    ));
}

#[test]
fn local_members_reject_missing_extra_duplicate_corrupt_truncated_and_mixed_payloads() {
    let p = payload();
    let c = parse(&manifest(&p));
    let mut local = members(&p);
    assert_eq!(c.verify_local_members(&local[..4]), Err(Error::MemberSet));
    local.push(LocalMember {
        name: "profile.json",
        bytes: b"private",
    });
    assert_eq!(c.verify_local_members(&local), Err(Error::MemberSet));
    local.pop();
    local[1] = LocalMember {
        name: p[0].1,
        bytes: &p[0].2,
    };
    assert_eq!(c.verify_local_members(&local), Err(Error::MemberSet));
    let mut changed = payload();
    changed[0].2[400] ^= 1;
    assert_eq!(
        c.verify_local_members(&members(&changed)),
        Err(Error::MemberHash)
    );
    changed[0].2.pop();
    assert_eq!(
        c.verify_local_members(&members(&changed)),
        Err(Error::MemberSize)
    );
    let mut changed = payload();
    changed[2].2 = b"other release!!".to_vec();
    assert!(matches!(
        c.verify_local_members(&members(&changed)),
        Err(Error::MemberHash | Error::MemberSize)
    ));
}

#[test]
fn matching_hash_is_insufficient_for_wrong_architecture_truncated_pe_or_invalid_catalog() {
    for mutation in 0..7 {
        let mut p = payload();
        match mutation {
            0 => p[0].2[68..70].copy_from_slice(&0x14cu16.to_le_bytes()),
            1 => p[0].2[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes()),
            2 => p[0].2[86..88].copy_from_slice(&0u16.to_le_bytes()),
            3 => p[0].2.truncate(90),
            4 => p[1].2 = b"{}".to_vec(),
            5 => p[0].2[84..86].copy_from_slice(&u16::MAX.to_le_bytes()),
            _ => p[0].2[70..72].copy_from_slice(&u16::MAX.to_le_bytes()),
        }
        let c = parse(&manifest(&p));
        assert_eq!(
            c.verify_local_members(&members(&p)),
            Err(if mutation == 4 {
                Error::InvalidCatalog
            } else {
                Error::InvalidRuntimeImage
            })
        );
    }
}

// Deterministic synthetic test seeds, not production signing material. No key files are written.
fn fixture_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fixture_spec(seed: u8, channel: Channel, min: u64, max: u64) -> release_auth::KeySpec {
    release_auth::KeySpec {
        public_key: fixture_key(seed).verifying_key().to_bytes(),
        channel,
        sequence_min: min,
        sequence_max: max,
    }
}

fn fixture_ring() -> release_auth::Keyring {
    release_auth::Keyring::from_trusted_keys(&[fixture_spec(7, Channel::Stable, 1, 10)]).unwrap()
}

fn signed_envelope_bytes(payload: &[u8], seed: u8, domain: &[u8], declared_len: u64) -> Value {
    use ed25519_dalek::Signer;
    let key = fixture_key(seed);
    let id = Sha256::digest(key.verifying_key().as_bytes());
    let mut message = domain.to_vec();
    message.extend_from_slice(&id);
    message.extend_from_slice(&declared_len.to_le_bytes());
    message.extend_from_slice(payload);
    json!({
        "schema":1, "algorithm":"ed25519", "key_id":hex(&id),
        "payload_hex":hex(payload), "signature_hex":hex(&key.sign(&message).to_bytes())
    })
}

fn envelope(value: &Value, seed: u8) -> Value {
    let payload = serde_json::to_vec(value).unwrap();
    signed_envelope_bytes(
        &payload,
        seed,
        b"Embercord signed release manifest\0Ed25519\0envelope-v1\0",
        payload.len() as u64,
    )
}

fn authenticate(value: &Value) -> Result<release_auth::AuthenticatedManifest, release_auth::Error> {
    fixture_ring().verify(&serde_json::to_vec(value).unwrap())
}

#[test]
fn strict_signature_authenticates_fixtures_but_production_and_activation_stay_closed() {
    use release_auth::Error as A;
    let p = payload();
    let e = envelope(&manifest(&p), 7);
    let trusted = authenticate(&e).unwrap();
    assert!(trusted.check_compatibility(&host()).unwrap().authenticated);
    let report = trusted.verify_local_members(&members(&p)).unwrap();
    assert!(report.authenticated);
    assert_eq!(
        report.bytes_checked,
        p.iter().map(|(_, _, b)| b.len() as u64).sum::<u64>()
    );
    assert_eq!(
        trusted.key_id(),
        hash(fixture_key(7).verifying_key().as_bytes())
    );
    assert_eq!(
        trusted.manifest_sha256(),
        parse(&manifest(&p)).manifest_sha256()
    );
    let artifact = trusted.artifacts().next().unwrap();
    assert_eq!((artifact.name, artifact.size), ("embercord.dll", 512));
    assert_eq!(artifact.sha256, hash(&p[0].2));
    assert!(artifact.url.starts_with("https://updates.example.invalid/"));
    assert!(!format!("{artifact:?}").contains("https"));
    assert!(!format!("{trusted:?}").contains("https"));
    assert_eq!(
        trusted.activation_readiness(),
        Err(A::ActivationUnavailable)
    );
    let production = release_auth::Keyring::production();
    let expected = if production.is_configured() {
        A::UnknownKey
    } else {
        A::UnconfiguredTrust
    };
    assert!(
        matches!(production.verify(&serde_json::to_vec(&e).unwrap()), Err(error) if error==expected)
    );
    assert!(matches!(
        release_auth::Keyring::unconfigured().verify(&serde_json::to_vec(&e).unwrap()),
        Err(A::UnconfiguredTrust)
    ));
    assert!(matches!(
        release_auth::Keyring::unconfigured().verify(b"arbitrary bytes"),
        Err(A::UnconfiguredTrust)
    ));
}

#[test]
fn tampering_exact_payload_bytes_or_signature_fails_strict_verification() {
    use release_auth::Error as A;
    let mut e = envelope(&manifest(&payload()), 7);
    let mut bytes = serde_json::to_vec(&manifest(&payload())).unwrap();
    bytes.push(b' '); // Semantically equivalent JSON is still different signed bytes.
    e["payload_hex"] = json!(hex(&bytes));
    assert!(matches!(authenticate(&e), Err(A::InvalidSignature)));
    let mut e = envelope(&manifest(&payload()), 7);
    let mut sig = e["signature_hex"].as_str().unwrap().as_bytes().to_vec();
    sig[0] = if sig[0] == b'0' { b'1' } else { b'0' };
    e["signature_hex"] = json!(String::from_utf8(sig).unwrap());
    assert!(matches!(authenticate(&e), Err(A::InvalidSignature)));
    let mut e = envelope(&manifest(&payload()), 7);
    e["signature_hex"] = json!("ff".repeat(64));
    assert!(matches!(authenticate(&e), Err(A::InvalidSignature)));
}

#[test]
fn domain_key_identity_and_exact_length_are_all_bound_by_signature() {
    use release_auth::Error as A;
    let bytes = serde_json::to_vec(&manifest(&payload())).unwrap();
    for (domain, len) in [
        (b"".as_slice(), bytes.len() as u64),
        (b"Another product manifest".as_slice(), bytes.len() as u64),
        (
            b"Embercord signed release manifest\0Ed25519\0envelope-v1\0".as_slice(),
            0,
        ),
    ] {
        assert!(matches!(
            authenticate(&signed_envelope_bytes(&bytes, 7, domain, len)),
            Err(A::InvalidSignature)
        ));
    }
    let ring = release_auth::Keyring::from_trusted_keys(&[
        fixture_spec(7, Channel::Stable, 1, 10),
        fixture_spec(8, Channel::Stable, 1, 10),
    ])
    .unwrap();
    let mut e = envelope(&manifest(&payload()), 7);
    e["key_id"] = json!(hash(fixture_key(8).verifying_key().as_bytes()));
    assert!(matches!(
        ring.verify(&serde_json::to_vec(&e).unwrap()),
        Err(A::InvalidSignature)
    ));
}

#[test]
fn signed_envelope_rejects_unknown_algorithms_keys_fields_and_duplicate_json() {
    use release_auth::Error as A;
    let e = envelope(&manifest(&payload()), 8);
    assert!(matches!(authenticate(&e), Err(A::UnknownKey)));
    for (field, value, error) in [
        ("schema", json!(2), A::UnsupportedEnvelope),
        ("algorithm", json!("ed25519ph"), A::UnsupportedEnvelope),
        ("public_key", json!("untrusted"), A::EnvelopeJson),
    ] {
        let mut e = envelope(&manifest(&payload()), 7);
        e[field] = value;
        assert!(matches!(authenticate(&e), Err(e) if e==error));
    }
    let e = serde_json::to_string(&envelope(&manifest(&payload()), 7)).unwrap();
    let duplicate = e.replacen('{', "{\"schema\":1,", 1);
    assert!(matches!(
        fixture_ring().verify(duplicate.as_bytes()),
        Err(A::EnvelopeJson)
    ));
}

#[test]
fn envelope_and_decoded_payloads_have_independent_strict_bounds_and_encoding() {
    use release_auth::Error as A;
    let ring = fixture_ring();
    assert!(matches!(
        ring.verify(&vec![b' '; release_auth::MAX_ENVELOPE_BYTES + 1]),
        Err(A::EnvelopeSize)
    ));
    assert!(matches!(ring.verify(b""), Err(A::EnvelopeSize)));
    for (field, value) in [
        ("key_id", "00".repeat(31)),
        ("key_id", "FF".repeat(32)),
        ("payload_hex", "0".to_owned()),
        ("payload_hex", "gg".to_owned()),
        ("payload_hex", "00".repeat(MAX_MANIFEST_BYTES + 1)),
        ("signature_hex", "00".repeat(63)),
        ("signature_hex", "00".repeat(65)),
    ] {
        let mut e = envelope(&manifest(&payload()), 7);
        e[field] = json!(value);
        assert!(
            matches!(authenticate(&e), Err(A::InvalidEncoding)),
            "{field}"
        );
    }
}

#[test]
fn authentication_precedes_manifest_parsing_and_does_not_bypass_compatibility_or_integrity() {
    use release_auth::Error as A;
    let bytes = b"this is not a manifest";
    let mut e = signed_envelope_bytes(
        bytes,
        7,
        b"Embercord signed release manifest\0Ed25519\0envelope-v1\0",
        bytes.len() as u64,
    );
    assert!(matches!(
        authenticate(&e),
        Err(A::Manifest(Error::ManifestJson))
    ));
    e["signature_hex"] = json!("00".repeat(64));
    assert!(matches!(authenticate(&e), Err(A::InvalidSignature)));
    let trusted = authenticate(&envelope(&manifest(&payload()), 7)).unwrap();
    assert_eq!(
        trusted.check_compatibility(&HostContext { now: 0, ..host() }),
        Err(Error::MetadataNotYetValid)
    );
    assert_eq!(trusted.verify_local_members(&[]), Err(Error::MemberSet));
}

#[test]
fn weak_keys_and_invalid_or_ambiguous_keyring_configuration_are_rejected() {
    use release_auth::{Error as A, KeySpec, Keyring};
    for public_key in [[0u8; 32], {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    }] {
        assert!(matches!(
            Keyring::from_trusted_keys(&[KeySpec {
                public_key,
                channel: Channel::Stable,
                sequence_min: 1,
                sequence_max: 10
            }]),
            Err(A::WeakPublicKey)
        ));
    }
    assert!(matches!(
        Keyring::from_trusted_keys(&[]),
        Err(A::InvalidKeyring)
    ));
    assert!(matches!(
        Keyring::from_trusted_keys(&[
            fixture_spec(7, Channel::Stable, 1, 10),
            fixture_spec(7, Channel::Preview, 1, 10)
        ]),
        Err(A::InvalidKeyring)
    ));
    for (min, max) in [(0, 10), (10, 9)] {
        assert!(matches!(
            Keyring::from_trusted_keys(&[fixture_spec(7, Channel::Stable, min, max)]),
            Err(A::InvalidKeyring)
        ));
    }
    let many = (1..=9)
        .map(|s| fixture_spec(s, Channel::Stable, 1, 10))
        .collect::<Vec<_>>();
    assert!(matches!(
        Keyring::from_trusted_keys(&many),
        Err(A::InvalidKeyring)
    ));
}

#[test]
fn trusted_rotation_keys_are_bounded_by_channel_and_inclusive_sequence_windows() {
    use release_auth::{Error as A, Keyring};
    let ring = Keyring::from_trusted_keys(&[
        fixture_spec(7, Channel::Stable, 1, 2),
        fixture_spec(8, Channel::Stable, 2, 3),
        fixture_spec(9, Channel::Preview, 1, 10),
    ])
    .unwrap();
    let verify = |m: &Value, seed| ring.verify(&serde_json::to_vec(&envelope(m, seed)).unwrap());
    let mut m = manifest(&payload());
    assert!(verify(&m, 7).is_ok());
    assert!(verify(&m, 8).is_ok());
    assert!(matches!(verify(&m, 9), Err(A::KeyOutsideScope)));
    m["sequence"] = json!(3);
    assert!(matches!(verify(&m, 7), Err(A::KeyOutsideScope)));
    assert!(verify(&m, 8).is_ok());
    m["sequence"] = json!(1);
    assert!(matches!(verify(&m, 8), Err(A::KeyOutsideScope)));
    let revoked = Keyring::from_trusted_keys(&[fixture_spec(8, Channel::Stable, 2, 3)]).unwrap();
    assert!(matches!(
        revoked.verify(&serde_json::to_vec(&envelope(&m, 7)).unwrap()),
        Err(A::UnknownKey)
    ));
}

#[test]
fn independently_signed_whitespace_is_accepted_as_distinct_exact_bytes_not_canonicalized_json() {
    let m = manifest(&payload());
    let compact = authenticate(&envelope(&m, 7)).unwrap();
    let pretty = serde_json::to_vec_pretty(&m).unwrap();
    let trusted = authenticate(&signed_envelope_bytes(
        &pretty,
        7,
        b"Embercord signed release manifest\0Ed25519\0envelope-v1\0",
        pretty.len() as u64,
    ))
    .unwrap();
    assert_ne!(compact.manifest_sha256(), trusted.manifest_sha256());
    assert_eq!(trusted.manifest_sha256(), hash(&pretty));
    assert_eq!(
        compact.check_compatibility(&host()).unwrap(),
        trusted.check_compatibility(&host()).unwrap()
    );
    let h = HostContext {
        installed: Some(InstalledRelease {
            sequence: 2,
            release_id: RELEASE,
            manifest_sha256: compact.manifest_sha256(),
            version: Version {
                major: 1,
                minor: 1,
                patch: 0,
            },
            read_min: 1,
            read_max: 1,
        }),
        ..host()
    };
    assert_eq!(trusted.check_compatibility(&h), Err(Error::Equivocation));
}
