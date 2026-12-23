//! Explicit offline bootstrap bundle authoring/verification. No key discovery, transport or install.
use ed25519_dalek::SigningKey;
use embercord_core::{
    bootstrap_auth::{self, BootstrapMetadata, VerificationContext},
    bootstrap_install::BootstrapPayload,
    release_auth::Keyring,
    release_manifest::Channel,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroize;
#[path = "support/publisher_key.rs"]
mod publisher_key;

const MANIFEST: &str = "bootstrap-bundle.json";
const ENVELOPE: &str = "bootstrap-bundle-envelope.json";
const USAGE: &str = "Usage: bootstrap_bundle produce --payload DIR --metadata JSON --trust JSON --context JSON --seed FILE --output NEW_DIR; bootstrap_bundle verify --bundle DIR --trust JSON --context JSON. All paths must be explicit absolute local paths.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    channel: Channel,
    sequence_floor: u64,
    #[serde(deserialize_with = "explicit_predecessor")]
    expected_predecessor: Option<String>,
}
fn explicit_predecessor<'de, D>(decoder: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(decoder)
}
impl Context {
    fn borrowed(&self) -> VerificationContext<'_> {
        VerificationContext {
            channel: self.channel,
            sequence_floor: self.sequence_floor,
            expected_predecessor: self.expected_predecessor.as_deref(),
        }
    }
    fn permits(&self, metadata: &BootstrapMetadata) -> bool {
        metadata.channel == self.channel
            && metadata.sequence > self.sequence_floor
            && metadata.authorized_predecessor.as_deref() == self.expected_predecessor.as_deref()
    }
}

// Match the existing release producer's local-path and retained-input policy. Errors never copy
// supplied paths, JSON, keys or seed bytes. No environment-derived input is consulted.
fn plain(path: &Path) -> Result<(), &'static str> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("Inputs and output must use explicit absolute paths.");
    }
    #[cfg(windows)]
    if !matches!(path.components().next(), Some(Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err("Inputs and output must use local disk paths.");
    }
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if metadata.file_attributes() & 0x400 != 0 {
                        return Err("Reparse paths are unavailable.");
                    }
                }
                if metadata.is_symlink() {
                    return Err("Symlink paths are unavailable.");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("Could not inspect a requested path."),
        }
    }
    Ok(())
}
fn open(path: &Path) -> Result<File, &'static str> {
    plain(path)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    let file = options
        .open(path)
        .map_err(|_| "Could not open a requested input.")?;
    if !file
        .metadata()
        .map_err(|_| "Could not inspect an input.")?
        .is_file()
    {
        return Err("Input members must be regular files.");
    }
    Ok(file)
}
fn read(path: &Path, limit: u64) -> Result<(File, Vec<u8>), &'static str> {
    let file = open(path)?;
    if file
        .metadata()
        .map_err(|_| "Could not inspect an input.")?
        .len()
        > limit
    {
        return Err("An input exceeds its byte limit.");
    }
    let mut bytes = Vec::new();
    (&file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not read an input.")?;
    if bytes.len() as u64 > limit {
        return Err("An input changed beyond its byte limit.");
    }
    Ok((file, bytes))
}
struct Payloads {
    _guards: Vec<File>,
    bytes: [Vec<u8>; 6],
}
impl Payloads {
    fn load(directory: &Path) -> Result<Self, &'static str> {
        plain(directory)?;
        let mut guards = Vec::new();
        let mut members = Vec::new();
        let mut total = 0u64;
        for name in bootstrap_auth::FILES {
            let limit = bootstrap_auth::member_limit(name).ok_or("Unsupported fixed member.")?;
            let (guard, bytes) = read(&directory.join(name), limit)?;
            total = total
                .checked_add(bytes.len() as u64)
                .ok_or("Payload size overflow.")?;
            if total > 2 * 1024 * 1024 * 1024 {
                return Err("Bootstrap payload exceeds its aggregate byte limit.");
            }
            guards.push(guard);
            members.push(bytes);
        }
        Ok(Self {
            _guards: guards,
            bytes: members
                .try_into()
                .map_err(|_| "Incomplete bootstrap payload.")?,
        })
    }
    fn borrowed(&self) -> BootstrapPayload<'_> {
        BootstrapPayload {
            launcher: &self.bytes[0],
            setup: &self.bytes[1],
            license: &self.bytes[2],
            notices: &self.bytes[3],
            gate_license: &self.bytes[4],
            corresponding_source: &self.bytes[5],
        }
    }
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| "Could not create a new bundle output.")?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "Could not finish a bundle output.")
}
fn context_and_trust(paths: &BTreeMap<&str, PathBuf>) -> Result<(Context, Keyring), &'static str> {
    let (_context_guard, bytes) = read(&paths["--context"], 16384)?;
    let context =
        serde_json::from_slice(&bytes).map_err(|_| "Invalid explicit verification context.")?;
    let (_trust_guard, bytes) = read(&paths["--trust"], 16384)?;
    let keys =
        Keyring::from_trusted_json(&bytes).map_err(|_| "Invalid explicit public trust input.")?;
    Ok((context, keys))
}
fn produce(paths: &BTreeMap<&str, PathBuf>) -> Result<(), &'static str> {
    let (context, keys) = context_and_trust(paths)?;
    let (_metadata_guard, bytes) = read(
        &paths["--metadata"],
        bootstrap_auth::MAX_MANIFEST_BYTES as u64,
    )?;
    let metadata: BootstrapMetadata =
        serde_json::from_slice(&bytes).map_err(|_| "Invalid bootstrap metadata.")?;
    if !context.permits(&metadata) {
        return Err("Bootstrap metadata does not match the explicit verification context.");
    }
    let mut payloads = Payloads::load(&paths["--payload"])?;
    let manifest = bootstrap_auth::manifest_bytes(&metadata, &payloads.borrowed())
        .map_err(|_| "Bootstrap metadata or payload is invalid.")?;
    let output = &paths["--output"];
    plain(output)?;
    match fs::symlink_metadata(output) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err("Output must be a new directory."),
    }
    if !output
        .parent()
        .and_then(|parent| fs::metadata(parent).ok())
        .is_some_and(|m| m.is_dir())
    {
        return Err("Output requires an existing parent directory.");
    }
    // Load only the specifically supplied secret, after public metadata/payload/context checks.
    let mut seed_guard = open(&paths["--seed"])?;
    let seed = publisher_key::load(&mut seed_guard, &paths["--seed"])?;
    // Explicit paths may alias (including hardlinks), or a seed may already have been copied
    // into a public member. Never publish raw signing material through one of the six payloads.
    if payloads
        .bytes
        .iter()
        .any(|member| member.windows(seed.len()).any(|part| part == &seed[..]))
    {
        // These buffers were loaded as public input before the overlap was known. Once an
        // actual seed is found there, scrub the in-memory copies as well as the seed guard.
        for member in &mut payloads.bytes {
            member.zeroize();
        }
        return Err("A public payload contains signing material.");
    }
    let key = SigningKey::from_bytes(&seed);
    drop(seed);
    let signed = bootstrap_auth::sign_manifest(&key, &manifest)
        .map_err(|_| "Could not sign bootstrap manifest.")?;
    drop(key);
    drop(seed_guard);
    bootstrap_auth::verify_bundle_for_context(
        &keys,
        signed.bytes(),
        &payloads.borrowed(),
        &context.borrowed(),
    )
    .map_err(|_| "Signed bundle does not satisfy the explicit trust/context.")?;
    fs::create_dir(output).map_err(|_| "Could not create the new output directory.")?;
    for (name, bytes) in bootstrap_auth::FILES.iter().zip(&payloads.bytes) {
        write_new(&output.join(name), bytes)?;
    }
    write_new(&output.join(MANIFEST), &manifest)?;
    // Envelope is written last: incomplete output is never a usable verified bundle.
    write_new(&output.join(ENVELOPE), signed.bytes())
}
fn verify(paths: &BTreeMap<&str, PathBuf>) -> Result<(), &'static str> {
    let (context, keys) = context_and_trust(paths)?;
    let directory = &paths["--bundle"];
    plain(directory)?;
    let entries = fs::read_dir(directory).map_err(|_| "Could not read the bundle directory.")?;
    let mut count = 0;
    for entry in entries {
        count += 1;
        let name = entry
            .map_err(|_| "Could not read a bundle entry.")?
            .file_name();
        let name = name.to_str().ok_or("Unexpected bundle entry.")?;
        if !bootstrap_auth::FILES.contains(&name) && ![MANIFEST, ENVELOPE].contains(&name) {
            return Err("Unexpected bundle entry.");
        }
    }
    if count != 8 {
        return Err("Incomplete bootstrap bundle.");
    }
    let payloads = Payloads::load(directory)?;
    let (_manifest_guard, manifest) = read(
        &directory.join(MANIFEST),
        bootstrap_auth::MAX_MANIFEST_BYTES as u64,
    )?;
    let (_envelope_guard, envelope) = read(
        &directory.join(ENVELOPE),
        bootstrap_auth::MAX_ENVELOPE_BYTES as u64,
    )?;
    let authenticated = bootstrap_auth::verify_bundle_for_context(
        &keys,
        &envelope,
        &payloads.borrowed(),
        &context.borrowed(),
    )
    .map_err(|_| "Bootstrap bundle does not satisfy the explicit trust/context or payload.")?;
    if authenticated.identity() != format!("{:x}", Sha256::digest(&manifest)) {
        return Err("Public bootstrap manifest differs from its signed envelope.");
    }
    Ok(())
}
fn run(arguments: &[OsString]) -> Result<&'static str, &'static str> {
    let (mode, rest) = arguments.split_first().ok_or(USAGE)?;
    let names: &[&str] = match mode.to_str() {
        Some("produce") => &[
            "--payload",
            "--metadata",
            "--trust",
            "--context",
            "--seed",
            "--output",
        ],
        Some("verify") => &["--bundle", "--trust", "--context"],
        _ => return Err(USAGE),
    };
    if rest.len() != names.len() * 2 {
        return Err(USAGE);
    }
    let mut paths = BTreeMap::new();
    for pair in rest.chunks_exact(2) {
        let name = pair[0]
            .to_str()
            .filter(|name| names.contains(name))
            .ok_or(USAGE)?;
        let path = PathBuf::from(&pair[1]);
        plain(&path)?;
        if paths.insert(name, path).is_some() {
            return Err("Duplicate bundle option.");
        }
    }
    if mode == "produce" {
        produce(&paths)?;
        Ok("Bootstrap bundle produced and verified locally.")
    } else {
        verify(&paths)?;
        Ok("Bootstrap bundle verified locally.")
    }
}
fn main() {
    match run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(message) => println!("{message}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn explicit_fixture_bundle_signs_verifies_and_refuses_payload_or_context_changes() {
        let root = std::env::temp_dir().join(format!(
            "embercord-bootstrap-authoring-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let payload = root.join("payload");
        let output = root.join("bundle");
        fs::create_dir(&payload).unwrap();
        let members = bootstrap_auth::FILES.map(|name| format!("synthetic fixture bytes: {name}"));
        for (name, bytes) in bootstrap_auth::FILES.iter().zip(&members) {
            fs::write(payload.join(name), bytes).unwrap();
        }
        // Public deterministic test seed only. Never a production publisher or trust key.
        let seed = [94u8; 32];
        let public_key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let predecessor = "a".repeat(64); // Explicit fixture identity, never an installed bootstrap.
        let metadata = json!({
            "version":{"major":0,"minor":1,"patch":2},"channel":"stable","sequence":2,
            "support":{"protocol":1,"runtime_abi":1,"package_abi":1,"catalog_schema":1,"settings_schema":1},
            "authorized_predecessor":predecessor,
        });
        let context =
            json!({"channel":"stable","sequence_floor":1,"expected_predecessor":predecessor});
        let trust = json!({"keys":[{"public_key":public_key,"channel":"stable","sequence_min":2,"sequence_max":2}]});
        for (name, bytes) in [
            ("metadata.json", serde_json::to_vec(&metadata).unwrap()),
            ("context.json", serde_json::to_vec(&context).unwrap()),
            ("trust.json", serde_json::to_vec(&trust).unwrap()),
            ("fixture.seed", seed.to_vec()),
        ] {
            fs::write(root.join(name), bytes).unwrap();
        }
        let arguments = |mode: &str, pairs: &[(&str, PathBuf)]| {
            std::iter::once(OsString::from(mode))
                .chain(pairs.iter().flat_map(|(name, path)| {
                    [OsString::from(*name), path.clone().into_os_string()]
                }))
                .collect::<Vec<_>>()
        };
        let produce = arguments(
            "produce",
            &[
                ("--payload", payload.clone()),
                ("--metadata", root.join("metadata.json")),
                ("--trust", root.join("trust.json")),
                ("--context", root.join("context.json")),
                ("--seed", root.join("fixture.seed")),
                ("--output", output.clone()),
            ],
        );
        run(&produce).unwrap();
        let verify = arguments(
            "verify",
            &[
                ("--bundle", output.clone()),
                ("--trust", root.join("trust.json")),
                ("--context", root.join("context.json")),
            ],
        );
        run(&verify).unwrap();
        assert_eq!(fs::read_dir(&output).unwrap().count(), 8);
        for (name, bytes) in bootstrap_auth::FILES.iter().zip(&members) {
            assert_eq!(fs::read(output.join(name)).unwrap(), bytes.as_bytes());
        }
        let manifest = fs::read(output.join(MANIFEST)).unwrap();
        let decoded: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        assert_eq!(decoded["metadata"], metadata);
        let envelope = fs::read(output.join(ENVELOPE)).unwrap();
        assert!(run(&produce).is_err()); // Never overwrites an existing bundle.
        assert_eq!(fs::read(output.join(ENVELOPE)).unwrap(), envelope);
        assert_eq!(fs::read(root.join("fixture.seed")).unwrap(), seed);

        // An explicitly selected seed can alias a public member. Refuse before creating output,
        // including copies/hardlinks whose paths alone would not reveal the secret overlap.
        let leaked_output = root.join("refused-bundle");
        fs::write(payload.join(bootstrap_auth::FILES[2]), seed).unwrap();
        let leaked = arguments(
            "produce",
            &[
                ("--payload", payload.clone()),
                ("--metadata", root.join("metadata.json")),
                ("--trust", root.join("trust.json")),
                ("--context", root.join("context.json")),
                ("--seed", payload.join(bootstrap_auth::FILES[2])),
                ("--output", leaked_output.clone()),
            ],
        );
        assert_eq!(
            run(&leaked),
            Err("A public payload contains signing material.")
        );
        assert!(!leaked_output.exists());
        assert_eq!(
            fs::read(payload.join(bootstrap_auth::FILES[2])).unwrap(),
            seed
        );
        fs::write(payload.join(bootstrap_auth::FILES[2]), &members[2]).unwrap();

        fs::write(
            output.join(bootstrap_auth::FILES[5]),
            b"changed corresponding source",
        )
        .unwrap();
        assert!(run(&verify).is_err());
        fs::write(output.join(bootstrap_auth::FILES[5]), &members[5]).unwrap();
        let mut changed_manifest = manifest.clone();
        changed_manifest.push(b' ');
        fs::write(output.join(MANIFEST), changed_manifest).unwrap();
        assert!(run(&verify).is_err());
        fs::write(output.join(MANIFEST), manifest).unwrap();
        fs::write(
            root.join("context.json"),
            serde_json::to_vec(&json!({
                "channel":"stable","sequence_floor":2,"expected_predecessor":predecessor
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(run(&verify).is_err());
        fs::write(
            root.join("context.json"),
            serde_json::to_vec(&json!({
                "channel":"stable","sequence_floor":1,"expected_predecessor":"b".repeat(64)
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(run(&verify).is_err());
        assert_eq!(fs::read(output.join(ENVELOPE)).unwrap(), envelope);

        // Remove only this fixture's explicit files and empty directories.
        for name in bootstrap_auth::FILES {
            fs::remove_file(payload.join(name)).unwrap();
            fs::remove_file(output.join(name)).unwrap();
        }
        for name in [MANIFEST, ENVELOPE] {
            fs::remove_file(output.join(name)).unwrap();
        }
        for name in [
            "metadata.json",
            "context.json",
            "trust.json",
            "fixture.seed",
        ] {
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_dir(payload).unwrap();
        fs::remove_dir(output).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
