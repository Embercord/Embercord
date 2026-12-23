//! Offline development publisher. Explicit inputs only; no key generation, transport or activation.
use crate::{
    release_auth,
    release_manifest::{Candidate, Channel, HostContext, LocalMember, Version},
};
use ed25519_dalek::SigningKey;
use object::{Architecture, Object, ObjectKind, read::pe::PeFile64};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};
#[path = "publisher_key.rs"]
mod publisher_key;

#[cfg_attr(test, allow(dead_code))]
pub(crate) fn public_trust(path: &Path) -> Result<String, String> {
    plain(path)?;
    if !path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("dpapi"))
    {
        return Err("Expected a protected .dpapi file.".into());
    }
    let mut file = open(path)?;
    let seed = publisher_key::load(&mut file, path)?;
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    drop(seed);
    let trust=json!({"keys":[{"public_key":public,"channel":"experimental","sequence_min":1,"sequence_max":1000}]}).to_string();
    release_auth::Keyring::from_trusted_json(trust.as_bytes()).map_err(|e| e.to_string())?;
    Ok(trust)
}

const MEMBERS: [(&str, &str, u64); 5] = [
    ("runtime", "embercord.dll", 512 << 20),
    ("catalog", "catalog.json", 64 << 20),
    ("license", "LICENSE", 1 << 20),
    ("notices", "THIRD_PARTY_NOTICES.md", 8 << 20),
    ("corresponding_source", "Embercord-source.zip", 512 << 20),
];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    read_min: u32,
    read_max: u32,
    write: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    release_id: String,
    version: Version,
    sequence: u64,
    channel: Channel,
    artifact_base_url: String,
    minimum_bootstrap: Version,
    protocol: u32,
    runtime_abi: u32,
    package_abi: u32,
    catalog_schema: u32,
    settings: Settings,
    issued_at: u64,
    /// Optional. Omit it for metadata that never expires (builds 23 and later accept either).
    /// Builds up to 22 require it, and no more than 31 days after `issued_at`.
    #[serde(default)]
    expires_at: Option<u64>,
    verification_time: u64,
    source_profile: String,
    source_native_development_hooks: bool,
    source_build_version: String,
}

fn plain(path: &Path) -> Result<(), String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| matches!(p, Component::ParentDir | Component::CurDir))
    {
        return Err("Inputs and output must be explicit absolute paths.".into());
    }
    #[cfg(windows)]
    if !matches!(path.components().next(), Some(Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err("Publisher inputs and output must use local disk paths.".into());
    }
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(m) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if m.file_attributes() & 0x400 != 0 {
                        return Err("Reparse paths are unavailable.".into());
                    }
                }
                if m.is_symlink() {
                    return Err("Symlink paths are unavailable.".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("Could not inspect a requested path.".into()),
        }
    }
    Ok(())
}
fn open(path: &Path) -> Result<File, String> {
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
        return Err("All input members must be regular files.".into());
    }
    Ok(file)
}
fn bytes(file: &File, limit: u64) -> Result<Vec<u8>, String> {
    if file
        .metadata()
        .map_err(|_| "Could not inspect an input.")?
        .len()
        > limit
    {
        return Err("An input exceeds its byte limit.".into());
    }
    let mut out = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|_| "Could not read an input.")?;
    if out.len() as u64 > limit {
        return Err("An input changed beyond its byte limit.".into());
    }
    Ok(out)
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn same_bytes(mut file: &File, expected: &[u8]) -> Result<(), String> {
    if file
        .metadata()
        .map_err(|_| "Could not inspect source ZIP.")?
        .len()
        != expected.len() as u64
    {
        return Err("Distribution source ZIP differs from the verified archive.".into());
    }
    let mut buffer = [0; 16384];
    for chunk in expected.chunks(buffer.len()) {
        file.read_exact(&mut buffer[..chunk.len()])
            .map_err(|_| "Could not compare source ZIP.")?;
        if chunk != &buffer[..chunk.len()] {
            return Err("Distribution source ZIP differs from the verified archive.".into());
        }
    }
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| "Could not create a new producer output.")?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "Could not finish producer output.".into())
}

pub(crate) fn run(arguments: &[OsString]) -> Result<String, String> {
    let names = [
        "--dist",
        "--source-tree",
        "--source-archive",
        "--phoenix",
        "--metadata",
        "--seed",
        "--output",
    ];
    if arguments.len() != names.len() * 2 {
        return Err("Usage: release-produce --dist DIR --source-tree DIR --source-archive ZIP --phoenix EXE --metadata JSON --seed FILE --output NEW_DIR".into());
    }
    let mut paths = BTreeMap::new();
    for pair in arguments.chunks_exact(2) {
        let name = pair[0]
            .to_str()
            .filter(|n| names.contains(n))
            .ok_or("Unknown producer option.")?;
        if paths.insert(name, PathBuf::from(&pair[1])).is_some() {
            return Err("Duplicate producer option.".into());
        }
        plain(&PathBuf::from(&pair[1]))?;
    }
    let metadata_guard = open(&paths["--metadata"])?;
    let m: Metadata = serde_json::from_slice(&bytes(&metadata_guard, 16384)?)
        .map_err(|_| "Invalid producer metadata.")?;
    if m.source_profile.is_empty()
        || m.source_profile.len() > 64
        || m.source_profile.starts_with('-')
        || !m
            .source_profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("Invalid explicit source profile.".into());
    }
    let source = &paths["--source-tree"];
    let archive = &paths["--source-archive"];
    if !archive.starts_with(source.join("target")) || archive.extension().is_none_or(|e| e != "zip")
    {
        return Err(
            "The verified source ZIP must remain under the source tree's target directory.".into(),
        );
    }
    // Available build declarations: exact workspace package version and verified source profile/
    // native-feature declaration. PE version resources/reproducible binary provenance are not inferred.
    let cargo_guard = open(&source.join("Cargo.toml"))?;
    let cargo = String::from_utf8(bytes(&cargo_guard, 65536)?)
        .map_err(|_| "Invalid source Cargo declaration.")?;
    let declared = cargo.split_once("[workspace.package]").and_then(|(_, s)| {
        s.split('\n')
            .skip(1)
            .take_while(|line| !line.trim_start().starts_with('['))
            .find_map(|line| {
                line.trim()
                    .strip_prefix("version = \"")
                    .and_then(|v| v.strip_suffix('"'))
            })
    });
    if declared != Some(&m.source_build_version) {
        return Err("Source build version declaration does not match metadata.".into());
    }
    let numeric = m.source_build_version.split('-').next().unwrap_or("");
    if numeric
        != format!(
            "{}.{}.{}",
            m.version.major, m.version.minor, m.version.patch
        )
    {
        return Err("Numeric release version differs from the source build declaration.".into());
    }
    let archive_guard = open(archive)?;
    if archive_guard
        .metadata()
        .map_err(|_| "Could not inspect source ZIP.")?
        .len()
        > 512 << 20
    {
        return Err("Source ZIP exceeds its byte limit.".into());
    }
    let verifier_guard = open(&source.join("scripts/package-source.ps1"))?;
    let paths_guard = open(&source.join("scripts/package-paths.ps1"))?;
    let mut command = Command::new("powershell.exe");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(source.join("scripts/package-source.ps1"))
        .arg("-OutputPath")
        .arg(archive)
        .arg("-Verify")
        .arg("-Profile")
        .arg(&m.source_profile);
    if m.source_native_development_hooks {
        command.arg("-NativeDevelopment");
    }
    // The caller explicitly trusts this frozen source tree. Do not echo script errors/input paths.
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| "Could not execute the explicit source package verifier.")?;
    if !status.success() {
        return Err("Frozen corresponding-source verification failed.".into());
    }
    let mut guards = Vec::new();
    let mut payloads = Vec::new();
    let mut total = 0u64;
    for (_, name, limit) in MEMBERS {
        let file = open(&paths["--dist"].join(name))?;
        let data = bytes(&file, limit)?;
        total = total
            .checked_add(data.len() as u64)
            .ok_or("Artifact size overflow.")?;
        if total > 1024 << 20 {
            return Err("Release exceeds its aggregate byte limit.".into());
        }
        guards.push(file);
        payloads.push((name, data));
    }
    same_bytes(&archive_guard, &payloads[4].1)?;
    for (index, relative) in [
        (1, "catalog/experimental/plugins.json"),
        (2, "LICENSE"),
        (3, "THIRD_PARTY_NOTICES.md"),
    ] {
        let source_file = open(&source.join(relative))?;
        same_bytes(&source_file, &payloads[index].1)
            .map_err(|_| "Distribution catalog/license/notices differ from frozen source.")?;
        guards.push(source_file);
    }
    let phoenix_guard = open(&paths["--phoenix"])?;
    let phoenix = bytes(&phoenix_guard, 1024 << 20)?;
    let image = PeFile64::parse(phoenix.as_slice()).map_err(|_| "Invalid explicit Phoenix PE.")?;
    if image.architecture() != Architecture::X86_64
        || image.kind() != ObjectKind::Executable
        || !image.is_64()
    {
        return Err("Phoenix must be a PE x64 executable.".into());
    }
    let build = image
        .pdb_info()
        .map_err(|_| "Invalid Phoenix build identity.")?
        .ok_or("Missing Phoenix build identity.")?;
    let build_id: String = build.guid().iter().map(|b| format!("{b:02x}")).collect();
    let executable_hash = hash(&phoenix);
    let manifest = json!({"schema":1,"product":"Embercord","protocol":m.protocol,"release_id":m.release_id,
        "sequence":m.sequence,"channel":m.channel,"version":m.version,"minimum_bootstrap":m.minimum_bootstrap,
        "issued_at":m.issued_at,"platform":"windows-x86_64","runtime_abi":m.runtime_abi,
        "package_abi":m.package_abi,"catalog_schema":m.catalog_schema,
        "settings":{"read_min":m.settings.read_min,"read_max":m.settings.read_max,"write":m.settings.write},
        "phoenix":[{"build_id":build_id,"executable_sha256":executable_hash}],
        "artifacts":payloads.iter().zip(MEMBERS).map(|((name,data),(role,_,_))|json!({"role":role,"name":name,
            "size":data.len(),"sha256":hash(data),"url":format!("{}/releases/{}/{name}",m.artifact_base_url.trim_end_matches('/'),m.release_id)})).collect::<Vec<_>>()});
    let mut manifest = manifest;
    if let Some(expires_at) = m.expires_at {
        manifest["expires_at"] = json!(expires_at);
    }
    let mut manifest =
        serde_json::to_vec_pretty(&manifest).map_err(|_| "Could not encode manifest.")?;
    manifest.push(b'\n');
    let candidate = Candidate::parse(&manifest).map_err(|e| e.to_string())?;
    candidate
        .check_compatibility(&HostContext {
            bootstrap: m.minimum_bootstrap,
            protocol: m.protocol,
            channel: m.channel,
            platform: "windows-x86_64",
            runtime_abi: m.runtime_abi,
            package_abi: m.package_abi,
            catalog_schema: m.catalog_schema,
            settings_schema: m.settings.write,
            phoenix_build_id: &build_id,
            phoenix_executable_sha256: &executable_hash,
            now: m.verification_time,
            development_build: false,
            installed: None,
        })
        .map_err(|e| e.to_string())?;
    let members = payloads
        .iter()
        .map(|(name, data)| LocalMember { name, bytes: data })
        .collect::<Vec<_>>();
    candidate
        .verify_local_members(&members)
        .map_err(|e| e.to_string())?;
    // All public inputs and actual member bytes are checked before loading private material.
    let mut seed_guard = open(&paths["--seed"])?;
    let seed = publisher_key::load(&mut seed_guard, &paths["--seed"])?;
    let key = SigningKey::from_bytes(&seed);
    drop(seed);
    let signed = release_auth::sign_manifest(&key, &manifest).map_err(|e| e.to_string())?;
    drop(key);
    drop(seed_guard);
    fs::create_dir(&paths["--output"])
        .map_err(|_| "Output must be a new directory with an existing parent.")?;
    for (name, data) in &payloads {
        write_new(&paths["--output"].join(name), data)?;
    }
    write_new(&paths["--output"].join("manifest.json"), &manifest)?;
    write_new(
        &paths["--output"].join("manifest.envelope.json"),
        signed.bytes(),
    )?;
    drop((
        guards,
        archive_guard,
        phoenix_guard,
        cargo_guard,
        verifier_guard,
        paths_guard,
        metadata_guard,
    ));
    Ok(signed.key_id().to_owned())
}
