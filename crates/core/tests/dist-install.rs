//! Opt-in public-artifact check. Never executes Setup/launcher/DLL or uses real app-data paths.
use embercord_core::install;
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::PathBuf};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "embercord-dist-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::write(
            root.join("OWNED_FIXTURE"),
            b"public artifacts and synthetic data only",
        )
        .unwrap();
        Self(fs::canonicalize(root).unwrap())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Cleanup is restricted to the exact canonical temporary tree created above.
        let temporary = fs::canonicalize(std::env::temp_dir()).unwrap();
        assert_eq!(self.0.parent(), Some(temporary.as_path()));
        assert!(
            self.0
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("embercord-dist-fixture-")
        );
        assert_eq!(
            fs::read(self.0.join("OWNED_FIXTURE")).unwrap(),
            b"public artifacts and synthetic data only"
        );
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && bytes
            .windows(needle.len())
            .any(|candidate| candidate == needle)
}

#[test]
#[ignore = "requires explicitly selected, freshly staged public dist artifacts"]
fn actual_dist_install_repair_uninstall_preserves_synthetic_li_settings() {
    let distribution = PathBuf::from(
        std::env::var_os("EMBERCORD_DIST_FIXTURE_DIR")
            .expect("set EMBERCORD_DIST_FIXTURE_DIR to public staged dist"),
    );
    let raw_manifest = fs::read(distribution.join("SHA256SUMS.json")).unwrap();
    let manifest: Value = serde_json::from_slice(
        raw_manifest
            .strip_prefix(&[0xef, 0xbb, 0xbf])
            .unwrap_or(&raw_manifest),
    )
    .unwrap();
    let records = manifest.as_array().unwrap();
    assert!(
        !records
            .iter()
            .any(|record| record["File"] == "SHA256SUMS.json"),
        "manifest cannot hash its previous self"
    );
    let mut members = BTreeMap::new();
    for name in install::FILES {
        let bytes = fs::read(distribution.join(name)).unwrap();
        let matching: Vec<_> = records
            .iter()
            .filter(|record| record["File"] == *name)
            .collect();
        assert_eq!(matching.len(), 1, "missing/duplicated digest for {name}");
        assert_eq!(
            matching[0]["Hash"].as_str().unwrap().to_ascii_lowercase(),
            install::sha256(&bytes),
            "staged artifact changed: {name}"
        );
        members.insert(*name, bytes);
    }
    let setup = &members["EmbercordSetup.exe"];
    for name in [
        "Embercord.exe",
        "embercord.dll",
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "catalog.json",
        "SUNBIRD-LICENSE.txt",
        "Embercord-source.zip",
    ] {
        assert!(
            contains(setup, &members[name]),
            "Setup does not embed staged {name}"
        );
    }
    assert!(members["Embercord-source.zip"].starts_with(b"PK\x03\x04"));
    assert!(contains(
        &members["SUNBIRD-LICENSE.txt"],
        b"Permission is hereby granted"
    ));
    let catalog: Value = serde_json::from_slice(&members["catalog.json"]).unwrap();
    let inspector: Vec<_> = catalog
        .as_array()
        .unwrap()
        .iter()
        .filter(|plugin| plugin["id"] == "LinkInspector")
        .collect();
    assert_eq!(inspector.len(), 1);
    assert_eq!(inspector[0]["options"].as_array().unwrap().len(), 8);
    // This is a packaging witness, not proof that live native locators installed successfully.
    assert!(
        contains(
            &members["embercord.dll"],
            b"embercord:LinkInspector:link-inspector"
        ),
        "runtime lacks the actual command identity"
    );

    let fixture = Fixture::new();
    let program = fixture.0.join("LocalAppData/Embercord");
    let data = fixture.0.join("RoamingAppData/Embercord");
    fs::create_dir_all(data.join("plugins/SyntheticPackage")).unwrap();
    let profile = br#"{"plugins":{"LinkInspector":{"requested_enabled":false,"settings":{"showOpenButton":false,"stripTracking":true,"customTrackingKeys":"fixture-only","futureNull":null}}},"unknownFuture":{"retained":true}}"#;
    fs::write(data.join("profile.json"), profile).unwrap();
    fs::write(
        data.join("plugins/SyntheticPackage/manifest.json"),
        b"synthetic custom package bytes",
    )
    .unwrap();
    let check_private = || {
        assert_eq!(fs::read(data.join("profile.json")).unwrap(), profile);
        assert_eq!(
            fs::read(data.join("plugins/SyntheticPackage/manifest.json")).unwrap(),
            b"synthetic custom package bytes"
        );
    };
    let payload: Vec<_> = members
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .collect();
    install::install(&program, &payload, "dist-fixture").unwrap();
    check_private();
    assert!(install::verify(&program).unwrap().is_empty());
    let receipt: Value =
        serde_json::from_slice(&fs::read(program.join("install.json")).unwrap()).unwrap();
    assert_eq!(
        receipt["files"].as_array().unwrap().len(),
        install::FILES.len()
    );
    for item in receipt["files"].as_array().unwrap() {
        let name = item[0].as_str().unwrap();
        assert_eq!(item[1], install::sha256(&members[name]));
    }
    fs::write(
        program.join("unrelated.txt"),
        b"retain alongside program files",
    )
    .unwrap();
    fs::write(program.join("embercord.dll"), b"damaged synthetic copy").unwrap();
    assert_eq!(install::verify(&program).unwrap(), ["embercord.dll"]);
    install::install(&program, &payload, "dist-fixture-repaired").unwrap();
    assert!(install::verify(&program).unwrap().is_empty());
    check_private();
    install::uninstall(&program).unwrap();
    check_private();
    assert_eq!(
        fs::read(program.join("unrelated.txt")).unwrap(),
        b"retain alongside program files"
    );
    assert!(!program.join("install.json").exists());
    assert!(
        install::FILES
            .iter()
            .all(|name| !program.join(name).exists())
    );
    install::install(&program, &payload, "dist-fixture-reinstalled").unwrap();
    check_private();
    assert!(install::verify(&program).unwrap().is_empty());
    install::uninstall(&program).unwrap();
    check_private();
}
