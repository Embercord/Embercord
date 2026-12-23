use std::{env, fs, path::PathBuf};
fn main() {
    embed_windows_icon("assets/embercord.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
        let manifest = output.join("embercord.manifest");
        fs::write(&manifest, r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity version="1.0.0.0" processorArchitecture="amd64" name="Embercord.Setup" type="win32"/><dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="amd64" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>"#).unwrap();
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
    }
    println!("cargo:rerun-if-env-changed=EMBERCORD_PAYLOAD_DIR");
    println!("cargo:rerun-if-env-changed=EMBERCORD_SOURCE_ARCHIVE");
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let payload = env::var_os("EMBERCORD_PAYLOAD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/dev-fast"));
    println!(
        "cargo:rustc-env=EMBERCORD_PAYLOAD_DIR={}",
        payload.display()
    );
    for name in ["Embercord.exe", "embercord.dll"] {
        println!("cargo:rerun-if-changed={}", payload.join(name).display());
    }
    let source = env::var_os("EMBERCORD_SOURCE_ARCHIVE")
        .map(PathBuf::from)
        .unwrap_or_else(|| payload.join("Embercord-source.zip"));
    println!(
        "cargo:rustc-env=EMBERCORD_SOURCE_ARCHIVE={}",
        source.display()
    );
    println!("cargo:rerun-if-changed={}", source.display());
}

/// Embeds `ico` as the executable icon without a resource compiler: the .ico is
/// converted to a compiled resource (.res) file that MSVC link.exe accepts directly.
/// Keep in sync with crates/launcher/build.rs.
fn embed_windows_icon(ico: &str) {
    println!("cargo:rerun-if-changed={ico}");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    let path = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join(ico);
    let icon = fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let u16_at = |offset: usize| u16::from_le_bytes([icon[offset], icon[offset + 1]]);
    let u32_at = |offset: usize| u32::from_le_bytes(icon[offset..offset + 4].try_into().unwrap());
    assert!(
        icon.len() >= 6 && u16_at(0) == 0 && u16_at(2) == 1,
        "{} is not an .ico file",
        path.display()
    );
    let count = u16_at(4);
    // A .res file starts with an empty entry, then one entry per resource.
    let mut res = vec![0, 0, 0, 0, 32, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0];
    res.extend_from_slice(&[0; 16]);
    let mut entry = |kind: u16, id: u16, flags: u16, data: &[u8]| {
        res.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        res.extend_from_slice(&32u32.to_le_bytes());
        for word in [0xFFFF, kind, 0xFFFF, id] {
            res.extend_from_slice(&u16::to_le_bytes(word));
        }
        res.extend_from_slice(&0u32.to_le_bytes());
        res.extend_from_slice(&flags.to_le_bytes());
        res.extend_from_slice(&0x0409u16.to_le_bytes());
        res.extend_from_slice(&[0; 8]);
        res.extend_from_slice(data);
        res.resize(res.len().next_multiple_of(4), 0);
    };
    let mut group = Vec::from(&icon[..6]);
    for index in 0..count {
        let header = 6 + usize::from(index) * 16;
        let (size, offset) = (u32_at(header + 8) as usize, u32_at(header + 12) as usize);
        entry(3, index + 1, 0x1010, &icon[offset..offset + size]);
        group.extend_from_slice(&icon[header..header + 12]);
        group.extend_from_slice(&(index + 1).to_le_bytes());
    }
    entry(14, 1, 0x1030, &group);
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("embercord-icon.res");
    fs::write(&output, res).unwrap();
    println!("cargo:rustc-link-arg-bins={}", output.display());
}
