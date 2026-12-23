//! Test-only authenticated official-client acceptance. Never compiled into the shipped launcher.
//! Preparation writes only a new ignored fixture; the separate launch test requires an idle client.
//! Successful launches remain running until the operator closes Phoenix normally.

use ed25519_dalek::SigningKey;
use embercord_core::{
    bootstrap_install, bootstrap_support,
    phoenix_installation::{self, Distribution, Installation},
    release_auth::{self, KeySpec, Keyring},
    release_manifest::{HostContext, LocalMember},
    release_store::{ReleaseRef, ReleaseStore},
    release_transaction::{self, StageOutcome},
    runtime_selection::{self, SelectedFrom},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[path = "official_launch_acceptance/compatibility.rs"]
mod compatibility;
#[path = "official_update_acceptance.rs"]
mod update;

const EXPECTED_HOST: &str = "EMBERCORD_EXPECTED_OFFICIAL_HOST_SHA256";
const EXPECTED_RUNTIME: &str = "EMBERCORD_EXPECTED_OFFICIAL_RUNTIME_SHA256";
const EXPECTED_SOURCE: &str = "EMBERCORD_EXPECTED_OFFICIAL_SOURCE_SHA256";
const FIXTURE_FEED: &str = "https://updates.example.invalid/stable/envelope.json";
const MEMBERS: [(&str, &str, &str); 5] = [
    (
        "runtime",
        "embercord.dll",
        "target/x86_64-pc-windows-msvc/dev-fast/embercord.dll",
    ),
    ("catalog", "catalog.json", "catalog/experimental/plugins.json"),
    ("license", "LICENSE", "LICENSE"),
    (
        "notices",
        "THIRD_PARTY_NOTICES.md",
        "THIRD_PARTY_NOTICES.md",
    ),
    (
        "corresponding_source",
        "Embercord-source.zip",
        "target/x86_64-pc-windows-msvc/dev-fast/Embercord-source.zip",
    ),
];

struct Expected {
    host: String,
    runtime: String,
    source: String,
}
impl Expected {
    fn from_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> Result<Self, String> {
        Ok(Self {
            host: expected_hash(EXPECTED_HOST, &mut lookup)?,
            runtime: expected_hash(EXPECTED_RUNTIME, &mut lookup)?,
            source: expected_hash(EXPECTED_SOURCE, &mut lookup)?,
        })
    }
    fn environment() -> Result<Self, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }
}

fn expected_hash(
    name: &str,
    lookup: &mut impl FnMut(&str) -> Option<String>,
) -> Result<String, String> {
    let value =
        lookup(name).ok_or_else(|| format!("Set {name} to the independently reviewed SHA-256."))?;
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "{name} must contain exactly 64 hexadecimal digits."
        ));
    }
    Ok(value.to_ascii_lowercase())
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn require_hash(actual: &str, expected: &str, name: &str) -> Result<(), String> {
    if actual != expected {
        return Err(format!(
            "{name} SHA-256 differs from the explicit expected identity."
        ));
    }
    Ok(())
}
fn keys() -> Keyring {
    // Same deterministic seed as launch_acceptance.rs; never part of production trust/config.
    let signing = SigningKey::from_bytes(&[73; 32]);
    Keyring::from_trusted_keys(&[KeySpec {
        public_key: signing.verifying_key().to_bytes(),
        channel: bootstrap_support::compiled().channel,
        sequence_min: 1,
        sequence_max: 2,
    }])
    .unwrap()
}
fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
}
fn require_fixture_opt_in(name: &str) {
    assert_eq!(
        std::env::var(name).as_deref(),
        Ok("1"),
        "explicit fixture opt-in required: {name}=1"
    );
}
fn require_opt_in(name: &str) {
    require_fixture_opt_in(name);
    assert_eq!(
        std::env::var("EMBERCORD_OFFICIAL_UI_TRIAL").as_deref(),
        Ok("1"),
        "EMBERCORD_OFFICIAL_UI_TRIAL=1 is required"
    );
}

struct Fixture {
    root: PathBuf,
    release: ReleaseRef,
}
impl Fixture {
    fn record(&self, repository: &Path, result: &str) -> Result<(), String> {
        let run = self.root.parent().ok_or("fixture run missing")?;
        let base = run.parent().ok_or("fixture base missing")?;
        let value = json!({"result":result, "root":self.root.strip_prefix(repository).map_err(|e| e.to_string())?, "release":self.release});
        let bytes = serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?;
        fs::write(run.join("result.json"), &bytes).map_err(|e| e.to_string())?;
        fs::write(base.join("latest.json"), bytes).map_err(|e| e.to_string())
    }
}

fn prepare(
    repository: &Path,
    installation: &Installation,
    expected: &Expected,
) -> Result<Fixture, String> {
    let identity = verify_host(installation, expected)?;
    let files = staged_members(repository, expected)?;
    let fixture = stage(
        repository,
        identity.build_id(),
        identity.executable_sha256(),
        &files,
    )?;
    fixture.record(repository, "prepared_pending_not_launched")?;
    Ok(fixture)
}

fn staged_members(repository: &Path, expected: &Expected) -> Result<Vec<Vec<u8>>, String> {
    let frozen = std::env::var_os("EMBERCORD_OFFICIAL_UI_FROZEN_NAME")
        .map(|name| -> Result<_, String> {
            let name = name.to_str().ok_or("Invalid frozen candidate name")?;
            let hashes = ["CATALOG", "LICENSE", "NOTICES"].map(|role| {
                std::env::var(format!("EMBERCORD_EXPECTED_OFFICIAL_{role}_SHA256"))
                    .unwrap_or_default()
                    .to_ascii_lowercase()
            });
            Ok((frozen_root(repository, name)?, hashes))
        })
        .transpose()?;
    read_members(repository, expected, frozen)
}

fn frozen_root(repository: &Path, name: &str) -> Result<PathBuf, String> {
    if name.is_empty()
        || name.len() > 96
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || !name.contains('-')
    {
        return Err("Expected one frozen directory directly under target.".into());
    }
    Ok(repository.join("target").join(name))
}

fn read_members(
    repository: &Path,
    expected: &Expected,
    frozen: Option<(PathBuf, [String; 3])>,
) -> Result<Vec<Vec<u8>>, String> {
    let files = MEMBERS
        .iter()
        .map(|(_, _, relative)| {
            let path = if let Some((root, _)) = &frozen {
                let path = root.join(Path::new(relative).file_name().unwrap());
                embercord_core::shortcut_journal::plain(&path).map_err(|e| e.to_string())?;
                path
            } else {
                repository.join(relative)
            };
            fs::read(path).map_err(|e| format!("Read staged {relative}: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if let Some((_, hashes)) = frozen {
        for (index, hash) in (1..=3).zip(hashes) {
            require_hash(&digest(&files[index]), &hash, MEMBERS[index].0)?;
        }
    }
    require_hash(&digest(&files[0]), &expected.runtime, "Staged runtime")?;
    require_hash(
        &digest(&files[4]),
        &expected.source,
        "Staged corresponding source",
    )?;
    Ok(files)
}

fn verify_host(
    installation: &Installation,
    expected: &Expected,
) -> Result<runtime_selection::PhoenixIdentity, String> {
    verify_host_hash(installation, &expected.host)
}

fn verify_host_hash(
    installation: &Installation,
    expected_host: &str,
) -> Result<runtime_selection::PhoenixIdentity, String> {
    if installation.distribution() != Distribution::OfficialPhoenix {
        return Err("Official distribution required.".into());
    }
    installation.verify_unchanged().map_err(|e| e.to_string())?;
    let identity = runtime_selection::inspect_phoenix(installation.runtime_path())
        .map_err(|e| e.to_string())?;
    require_hash(
        identity.executable_sha256(),
        expected_host,
        "Official Phoenix",
    )?;
    Ok(identity)
}

fn verified_setup_root(repository: &Path) -> Result<PathBuf, String> {
    let explicit = std::env::var_os("EMBERCORD_OFFICIAL_UI_SETUP_ROOT")
        .map(PathBuf::from)
        .ok_or("Set EMBERCORD_OFFICIAL_UI_SETUP_ROOT to the verified Setup fixture.")?;
    embercord_core::shortcut_journal::plain(&explicit).map_err(|error| error.to_string())?;
    let root = explicit.canonicalize().map_err(|error| error.to_string())?;
    let run = root.parent().ok_or("Setup fixture run missing.")?;
    let base = repository.join("target/official-ui-acceptance");
    if root.file_name().is_none_or(|name| name != "Embercord")
        || run.parent() != Some(base.as_path())
        || !run.file_name().is_some_and(|name| {
            name.to_string_lossy()
                .starts_with("ec-setup-")
        })
        || fs::read(run.join("OWNED_FIXTURE")).map_err(|error| error.to_string())?
            != b"official Setup public-artifact fixture"
    {
        return Err("Setup output must be an owned isolated official acceptance fixture.".into());
    }
    if !bootstrap_install::verify_bootstrap(&root)
        .map_err(|error| error.to_string())?
        .is_empty()
    {
        return Err("The installed fixture bootstrap differs from its Setup receipt.".into());
    }
    let expected_setup = std::env::var("EMBERCORD_EXPECTED_OFFICIAL_SETUP_SHA256")
        .map_err(|_| "Provide the exact staged Setup SHA-256.")?;
    let setup = fs::read(root.join("EmbercordSetup.exe")).map_err(|error| error.to_string())?;
    require_hash(&digest(&setup), &expected_setup, "Installed Setup")?;
    Ok(root)
}

fn prepared_setup_output(
    repository: &Path,
    installation: &Installation,
    expected: &Expected,
) -> Result<Fixture, String> {
    verify_host(installation, expected)?;
    let root = verified_setup_root(repository)?;
    let store = ReleaseStore::open(&root).map_err(|error| error.to_string())?;
    let pending = store
        .pending_release(&keys())
        .map_err(|error| error.to_string())?;
    let release = pending.release().clone();
    let installed = root.join("releases").join(&release.metadata.release_id);
    for (name, expected_hash) in [
        ("embercord.dll", &expected.runtime),
        ("Embercord-source.zip", &expected.source),
    ] {
        let bytes = fs::read(installed.join(name)).map_err(|error| error.to_string())?;
        require_hash(&digest(&bytes), expected_hash, name)?;
    }
    Ok(Fixture { root, release })
}

fn stage(
    repository: &Path,
    build: &str,
    host_sha256: &str,
    files: &[Vec<u8>],
) -> Result<Fixture, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?;
    let host = fixture_host(build, host_sha256, now.as_secs());
    let envelope = fixture_envelope(&host, files, now.as_nanos(), 1)?;
    // Refuse redirected target/fixture directories. Never reuse, overwrite or delete a release.
    let target = repository.join("target");
    if target.canonicalize().map_err(|e| e.to_string())? != target {
        return Err("Acceptance target directory must be a plain repository directory.".into());
    }
    let base = target.join("official-ui-acceptance");
    fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    if base.canonicalize().map_err(|e| e.to_string())? != base {
        return Err("Acceptance fixture directory must not be redirected.".into());
    }
    let run = base.join(format!("run-{}-{}", std::process::id(), now.as_nanos()));
    fs::create_dir(&run).map_err(|e| e.to_string())?;
    let root = run.join("Embercord");
    fs::create_dir(&root).map_err(|e| e.to_string())?;
    let members = MEMBERS
        .iter()
        .zip(files)
        .map(|((_, name, _), bytes)| LocalMember { name, bytes })
        .collect::<Vec<_>>();
    let release = match release_transaction::stage_for_next_launch(
        &root,
        &keys(),
        envelope.bytes(),
        &members,
        &host,
    )
    .map_err(|e| e.to_string())?
    {
        StageOutcome::PendingNextLaunch { release, .. } => release,
        StageOutcome::AlreadyCurrent => {
            return Err("Fresh fixture unexpectedly already current.".into());
        }
    };
    let store = ReleaseStore::open(&root).map_err(|e| e.to_string())?;
    if store.current(&keys()).map_err(|e| e.to_string())?.as_ref() != Some(&release) {
        return Err("Prepared fixture current candidate differs.".into());
    }
    if store
        .pending_release(&keys())
        .map_err(|e| e.to_string())?
        .release()
        != &release
    {
        return Err("Authenticated pending fixture differs.".into());
    }
    drop(store);
    Ok(Fixture { root, release })
}

fn fixture_host<'a>(build: &'a str, host_sha256: &'a str, now: u64) -> HostContext<'a> {
    let support = bootstrap_support::compiled();
    HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: build,
        phoenix_executable_sha256: host_sha256,
        now,
        development_build: false,
        installed: None,
    }
}

fn fixture_envelope(
    host: &HostContext<'_>,
    files: &[Vec<u8>],
    nonce: u128,
    sequence: u64,
) -> Result<release_auth::SignedEnvelope, String> {
    if files.len() != MEMBERS.len() {
        return Err("Complete five-member local release required.".into());
    }
    let release_id = digest(
        format!(
            "Embercord official acceptance {} {nonce} {sequence} {} {}",
            std::process::id(),
            digest(&files[0]),
            digest(&files[4])
        )
        .as_bytes(),
    );
    let payload = serde_json::to_vec(&json!({
        "schema":1, "product":"Embercord", "protocol":host.protocol, "release_id":release_id,
        "sequence":sequence, "channel":host.channel, "version":host.bootstrap, "minimum_bootstrap":host.bootstrap,
        "issued_at":host.now.saturating_sub(1), "expires_at":host.now+3600,
        "platform":host.platform, "runtime_abi":host.runtime_abi, "package_abi":host.package_abi, "catalog_schema":host.catalog_schema,
        "settings":{"read_min":host.settings_schema,"read_max":host.settings_schema,"write":host.settings_schema},
        "phoenix":[{"build_id":host.phoenix_build_id,"executable_sha256":host.phoenix_executable_sha256}],
        "artifacts":MEMBERS.iter().zip(files).map(|((role,name,_),bytes)| json!({"role":role,"name":name,"size":bytes.len(),"sha256":digest(bytes),"url":format!("https://updates.example.invalid/releases/{release_id}/{name}")})).collect::<Vec<_>>()
    })).map_err(|e| e.to_string())?;
    release_auth::sign_manifest(&SigningKey::from_bytes(&[73; 32]), &payload)
        .map_err(|e| e.to_string())
}

#[test]
#[ignore = "file-only official fixture preparation; requires explicit opt-in and reviewed hashes"]
fn prepare_official_pending_release() {
    require_opt_in("EMBERCORD_PREPARE_OFFICIAL_UI_ACCEPTANCE");
    let expected = Expected::environment().expect("three explicit expected identities");
    let installation =
        phoenix_installation::resolve_default().expect("selected official installation");
    let fixture = prepare(&repository(), &installation, &expected)
        .expect("prepare authenticated immutable local fixture; no launch");
    eprintln!(
        "Prepared {}",
        fixture.root.strip_prefix(repository()).unwrap().display()
    );
}

#[test]
#[ignore = "launches official Phoenix; explicit opt-in, reviewed hashes and idle client required"]
fn real_official_pending_launch_commits_health() {
    require_opt_in("EMBERCORD_RUN_OFFICIAL_UI_ACCEPTANCE");
    let expected = Expected::environment().expect("three explicit expected identities");
    let repository = repository();
    launch_and_verify(&repository, &expected, |installation| {
        prepare(&repository, installation, &expected)
    });
}

#[test]
#[ignore = "launches the explicit isolated Setup output; requires reviewed hashes and idle client"]
fn real_official_setup_output_commits_health() {
    require_opt_in("EMBERCORD_RUN_OFFICIAL_UI_ACCEPTANCE");
    let expected = Expected::environment().expect("three explicit expected identities");
    let repository = repository();
    launch_and_verify(&repository, &expected, |installation| {
        prepared_setup_output(&repository, installation, &expected)
    });
}

fn launch_and_verify(
    repository: &Path,
    expected: &Expected,
    prepare_fixture: impl FnOnce(&Installation) -> Result<Fixture, String>,
) {
    let fixture = super::windows::launch_official_fixture(|installation| {
        let fixture = prepare_fixture(installation)?;
        Ok((fixture.root.clone(), keys(), fixture))
    })
    .expect("ordinary authenticated official launch/health/commit");
    let installation = phoenix_installation::resolve_default().unwrap();
    let identity = runtime_selection::inspect_phoenix(installation.runtime_path()).unwrap();
    require_hash(
        identity.executable_sha256(),
        &expected.host,
        "Official Phoenix after launch",
    )
    .unwrap();
    let selected = runtime_selection::select(
        &fixture.root,
        installation.runtime_path(),
        &keys(),
        &bootstrap_support::compiled(),
    )
    .expect("authenticate committed active release");
    assert_eq!(selected.selected_from(), SelectedFrom::Active);
    assert_eq!(selected.release(), Some(&fixture.release));
    fixture
        .record(repository, "active_health_committed")
        .unwrap();
}

#[test]
fn frozen_inputs_are_bound_to_one_candidate_and_all_five_hashes() {
    let repo = repository();
    for bad in [
        "",
        ".",
        "..",
        "a/b-c",
        "a-b\\c",
        "C:-trial",
        "CON",
        "a-b:stream",
    ] {
        assert!(frozen_root(&repo, bad).is_err());
    }
    let name = format!(
        "frozen-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let root = frozen_root(&repo, &name).unwrap();
    fs::create_dir(&root).unwrap();
    let expected = Expected {
        host: "0".repeat(64),
        runtime: digest(&[0]),
        source: digest(&[4]),
    };
    let files = MEMBERS.map(|(_, _, rel)| root.join(Path::new(rel).file_name().unwrap()));
    let read = || {
        read_members(
            &repo,
            &expected,
            Some((root.clone(), [1, 2, 3].map(|i| digest(&[i])))),
        )
    };
    assert!(read().is_err());
    for (i, path) in files.iter().enumerate() {
        fs::write(path, [i as u8]).unwrap();
    }
    assert_eq!(read().unwrap()[1], [1]);
    for (i, path) in files.iter().enumerate() {
        fs::write(path, [99]).unwrap();
        assert!(read().is_err());
        fs::write(path, [i as u8]).unwrap();
    }
    for path in files {
        fs::remove_file(path).unwrap();
    }
    fs::remove_dir(root).unwrap();
}

#[test]
fn explicit_identity_parsing_and_mismatch_refusal() {
    let hash = "AB".repeat(32);
    let expected = Expected::from_lookup(|_| Some(hash.clone())).unwrap();
    assert_eq!(expected.host, "ab".repeat(32));
    assert!(Expected::from_lookup(|_| None).is_err());
    assert!(Expected::from_lookup(|_| Some("0".repeat(63))).is_err());
    assert!(Expected::from_lookup(|_| Some("g".repeat(64))).is_err());
    assert!(require_hash(&"0".repeat(64), &expected.runtime, "runtime").is_err());
}

fn inert_release_members() -> [Vec<u8>; MEMBERS.len()] {
    // Synthetic PE header accepted only by the ordinary manifest integrity checks; never executed.
    let mut dll = vec![0u8; 512];
    dll[..2].copy_from_slice(b"MZ");
    dll[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    dll[0x80..0x84].copy_from_slice(b"PE\0\0");
    dll[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    dll[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    dll[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    dll[0x96..0x98].copy_from_slice(&0x2002u16.to_le_bytes());
    dll[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    [
        dll,
        b"[]".to_vec(),
        b"fixture license".to_vec(),
        b"fixture notices".to_vec(),
        b"PK fixture corresponding source".to_vec(),
    ]
}

#[test]
fn signed_fixture_stages_pending_without_health() {
    let files = inert_release_members();
    let repository = repository();
    let fixture = stage(&repository, &"0".repeat(32), &"1".repeat(64), &files).unwrap();
    let store = ReleaseStore::open(&fixture.root).unwrap();
    assert_eq!(
        store
            .verify_release(&fixture.release.metadata.release_id, &keys())
            .unwrap(),
        fixture.release
    );
    assert_eq!(
        store.current(&keys()).unwrap().as_ref(),
        Some(&fixture.release)
    );
    assert_eq!(
        store.pending_release(&keys()).unwrap().release(),
        &fixture.release
    );
}
