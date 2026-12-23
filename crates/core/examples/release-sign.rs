//! Explicit local publisher tool. No key generation, trust configuration, transport or activation.
use ed25519_dalek::SigningKey;
use embercord_core::{release_auth, release_manifest::MAX_MANIFEST_BYTES};
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

fn open_input(path: &Path) -> Result<File, String> {
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    let file = options
        .open(path)
        .map_err(|_| "Could not open a requested input file.")?;
    if !file
        .metadata()
        .map_err(|_| "Could not inspect input file.")?
        .is_file()
    {
        return Err("Inputs must be regular files.".into());
    }
    Ok(file)
}

fn run(arguments: &[OsString]) -> Result<String, String> {
    if arguments.len() != 3 {
        return Err(
            "Usage: release-sign <32-byte-private-seed-file> <manifest.json> <new-envelope.json>"
                .into(),
        );
    }
    // Validate public metadata before loading any private material. Preserve every input byte.
    let manifest = open_input(Path::new(&arguments[1]))?;
    if manifest
        .metadata()
        .map_err(|_| "Could not inspect manifest.")?
        .len()
        > MAX_MANIFEST_BYTES as u64
    {
        return Err("Manifest exceeds its size limit.".into());
    }
    let mut payload = Vec::new();
    manifest
        .take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut payload)
        .map_err(|_| "Could not read manifest.")?;
    embercord_core::release_manifest::Candidate::parse(&payload).map_err(|e| e.to_string())?;

    let mut input = open_input(Path::new(&arguments[0]))?;
    if input
        .metadata()
        .map_err(|_| "Could not inspect private key file.")?
        .len()
        != 32
    {
        return Err("The private key file must contain exactly 32 raw Ed25519 seed bytes.".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    input
        .read_exact(&mut *seed)
        .map_err(|_| "Could not read private key file.")?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if input
        .read(&mut *extra)
        .map_err(|_| "Could not finish reading private key file.")?
        != 0
    {
        return Err("The private key file changed while reading.".into());
    }
    let key = SigningKey::from_bytes(&seed);
    drop(seed);
    drop(input);
    let signed = release_auth::sign_manifest(&key, &payload).map_err(|e| e.to_string())?;
    drop(key); // Dalek's enabled zeroize feature clears its owned secret on drop.

    // create_new cannot overwrite the supplied key, manifest, or any existing output.
    let mut output = File::options()
        .write(true)
        .create_new(true)
        .open(Path::new(&arguments[2]))
        .map_err(|_| "Could not create the new envelope output; it must not already exist.")?;
    output
        .write_all(signed.bytes())
        .and_then(|()| output.sync_all())
        .map_err(|_| "Could not finish writing envelope output.")?;
    Ok(signed.key_id().to_owned())
}

fn main() {
    match run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(key_id) => println!("key_id={key_id}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_core::{
        release_auth::{KeySpec, Keyring},
        release_manifest::Channel,
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};

    #[test]
    fn explicit_local_signing_authenticates_exact_manifest_and_preserves_inputs() {
        let root = std::env::temp_dir().join(format!(
            "embercord-publisher-fixture-{}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        let key_path = root.join("fixture.seed");
        let manifest_path = root.join("manifest.json");
        let output_path = root.join("manifest.envelope.json");
        let seed = [83u8; 32]; // Public synthetic fixture only; never a publisher/trust key.
        let release_id = "a".repeat(64);
        let artifacts = [
            ("runtime", "embercord.dll"),
            ("catalog", "catalog.json"),
            ("license", "LICENSE"),
            ("notices", "THIRD_PARTY_NOTICES.md"),
            ("corresponding_source", "Embercord-source.zip"),
        ]
        .map(|(role, name)| {
            json!({
                "role":role,"name":name,"size":1,"sha256":"d".repeat(64),
                "url":format!("https://updates.example.invalid/releases/{release_id}/{name}")
            })
        });
        let mut payload = serde_json::to_vec_pretty(&json!({
            "schema":1,"product":"Embercord","protocol":1,
            "release_id":release_id,"sequence":7,"channel":"stable",
            "version":{"major":1,"minor":0,"patch":0},
            "minimum_bootstrap":{"major":0,"minor":1,"patch":0},
            "issued_at":1000,"expires_at":2000,"platform":"windows-x86_64",
            "runtime_abi":1,"package_abi":1,"catalog_schema":1,
            "settings":{"read_min":1,"read_max":1,"write":1},
            "phoenix":[{"build_id":"b".repeat(32),"executable_sha256":"c".repeat(64)}],
            "artifacts":artifacts
        }))
        .unwrap();
        payload.push(b'\n');
        std::fs::write(&key_path, seed).unwrap();
        std::fs::write(&manifest_path, &payload).unwrap();
        let arguments = [
            key_path.clone().into_os_string(),
            manifest_path.clone().into_os_string(),
            output_path.clone().into_os_string(),
        ];
        let key_id = run(&arguments).unwrap();
        let public_key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let ring = Keyring::from_trusted_keys(&[KeySpec {
            public_key,
            channel: Channel::Stable,
            sequence_min: 7,
            sequence_max: 7,
        }])
        .unwrap();
        let envelope = std::fs::read(&output_path).unwrap();
        let authenticated = ring.verify(&envelope).unwrap();
        assert_eq!(authenticated.key_id(), key_id);
        assert_eq!(
            authenticated.manifest_sha256(),
            format!("{:x}", Sha256::digest(&payload))
        );
        assert_eq!(std::fs::read(&key_path).unwrap(), seed);
        assert_eq!(std::fs::read(&manifest_path).unwrap(), payload);
        assert!(run(&arguments).is_err()); // Existing output is preserved, never overwritten.
        assert_eq!(std::fs::read(&output_path).unwrap(), envelope);
        for path in [key_path, manifest_path, output_path] {
            std::fs::remove_file(path).unwrap();
        }
        std::fs::remove_dir(root).unwrap();
    }
}
