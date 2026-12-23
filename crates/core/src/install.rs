//! File transactions for per-user install/repair/uninstall. Personal data lives elsewhere.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};
pub const FILES: &[&str] = &[
    "Embercord.exe",
    "embercord.dll",
    "EmbercordSetup.exe",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "catalog.json",
    "SUNBIRD-LICENSE.txt",
    "Embercord-source.zip",
];
/// Shared fail-closed format detection. Presence alone owns the newer format, even if partial
/// or malformed; legacy repair/removal must never try to interpret or replace that ownership.
pub(crate) const BOOTSTRAP_UPGRADE_MARKERS: [&str; 2] =
    [".bootstrap-upgrade.json", ".bootstrap-upgrade-stage"];
pub(crate) const NEWER_FORMAT_MARKERS: [&str; 15] = [
    "active-release.json",
    "update-journal.json",
    ".update-stage",
    "releases",
    ".release-writer.lock",
    ".active-release.json.next",
    ".update-journal.json.next",
    "bootstrap-install.json",
    ".versioned-uninstall.json",
    ".runtime-repair.json",
    "..runtime-repair.json.next",
    ".runtime-repair-stage",
    BOOTSTRAP_UPGRADE_MARKERS[0],
    BOOTSTRAP_UPGRADE_MARKERS[1],
    "bootstrap-bundle-envelope.json",
];
#[derive(Serialize, Deserialize)]
struct Receipt {
    product: String,
    version: String,
    files: Vec<(String, String)>,
}
pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
/// Reject links/junctions along the complete path, including existing parents.
pub(crate) fn safe_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(io::Error::other("expected a normalized absolute path"));
    }
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if metadata.file_attributes() & 0x400 != 0 {
                        return Err(io::Error::other("reparse points are not allowed"));
                    }
                }
                if metadata.file_type().is_symlink() {
                    return Err(io::Error::other("symbolic links are not allowed"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
pub(crate) fn validate_root(root: &Path) -> io::Result<()> {
    if root.file_name().is_none_or(|name| name != "Embercord") {
        return Err(io::Error::other(
            "installation must use an absolute Embercord directory",
        ));
    }
    safe_path(root)
}
/// Read-only format routing. Any newer-format marker owns the layout, including partial/malformed
/// installations; callers must not fall back to legacy writes when newer removal fails.
pub fn has_versioned_layout(root: &Path) -> io::Result<bool> {
    validate_root(root)?;
    let mut newer = false;
    for marker in NEWER_FORMAT_MARKERS {
        let path = root.join(marker);
        safe_path(&path)?;
        match fs::symlink_metadata(path) {
            Ok(_) => newer = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(newer)
}
fn reject_newer_format(root: &Path) -> io::Result<()> {
    if has_versioned_layout(root)? {
        return Err(io::Error::other(
            "newer Embercord installation requires its bootstrap repair/removal path",
        ));
    }
    Ok(())
}
pub(crate) fn preflight(path: &Path) -> io::Result<()> {
    safe_path(path)?;
    match fs::metadata(path) {
        Ok(meta) => {
            if !meta.is_file() || meta.permissions().readonly() {
                return Err(io::Error::other(
                    "installation target is not a writable plain file",
                ));
            }
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                options.share_mode(0);
            }
            let _file = options.open(path)?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
/// Stage each replacement before mutation; move originals aside and restore on any failure.
pub(crate) fn transaction(root: &Path, files: &[(String, Option<Vec<u8>>)]) -> io::Result<()> {
    for (name, _) in files {
        preflight(&root.join(name))?;
    }
    let stage = root.join(format!(
        ".transaction-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir(&stage)?;
    let result = (|| {
        for (index, (_, contents)) in files.iter().enumerate() {
            if let Some(bytes) = contents {
                fs::write(stage.join(format!("new-{index}")), bytes)?;
            }
        }
        let mut moved = Vec::new();
        let mut written = Vec::new();
        let apply = (|| {
            for (index, (name, _)) in files.iter().enumerate() {
                let target = root.join(name);
                if target.exists() {
                    fs::rename(target, stage.join(format!("old-{index}")))?;
                    moved.push(index);
                }
            }
            for (index, (name, contents)) in files.iter().enumerate() {
                if contents.is_some() {
                    fs::rename(stage.join(format!("new-{index}")), root.join(name))?;
                    written.push(index);
                }
            }
            Ok::<(), io::Error>(())
        })();
        if let Err(error) = apply {
            let mut rollback_failed = false;
            for index in written.iter().rev() {
                rollback_failed |= fs::remove_file(root.join(&files[*index].0)).is_err();
            }
            for index in moved.iter().rev() {
                rollback_failed |= fs::rename(
                    stage.join(format!("old-{index}")),
                    root.join(&files[*index].0),
                )
                .is_err();
            }
            if rollback_failed {
                return Err(io::Error::other(format!(
                    "{error}; rollback incomplete; retained backups in {}",
                    stage.display()
                )));
            }
            return Err(error);
        }
        Ok(())
    })();
    // Never delete recoverable originals after an incomplete rollback.
    let keep = result
        .as_ref()
        .err()
        .is_some_and(|e| e.to_string().contains("rollback incomplete"));
    if !keep {
        for entry in fs::read_dir(&stage)? {
            fs::remove_file(entry?.path())?;
        }
        fs::remove_dir(stage)?;
    }
    result
}
/// Only fixed program files participate. Custom packages/settings are never touched.
pub fn install(root: &Path, payload: &[(&str, &[u8])], version: &str) -> io::Result<()> {
    validate_root(root)?;
    reject_newer_format(root)?;
    if payload.len() != FILES.len()
        || FILES
            .iter()
            .any(|name| payload.iter().filter(|(n, _)| n == name).count() != 1)
    {
        return Err(io::Error::other(
            "incomplete or unexpected installer payload",
        ));
    }
    fs::create_dir_all(root)?;
    let receipt = Receipt {
        product: "Embercord".into(),
        version: version.into(),
        files: payload
            .iter()
            .map(|(name, bytes)| ((*name).into(), sha256(bytes)))
            .collect(),
    };
    let mut files: Vec<_> = payload
        .iter()
        .filter_map(|(name, bytes)| {
            let target = root.join(name);
            match fs::read(&target) {
                Ok(old) if old == *bytes => None,
                _ => Some(((*name).to_owned(), Some(bytes.to_vec()))),
            }
        })
        .collect();
    files.push((
        "install.json".into(),
        Some(serde_json::to_vec_pretty(&receipt)?),
    ));
    transaction(root, &files)
}
pub fn verify(root: &Path) -> io::Result<Vec<String>> {
    validate_root(root)?;
    reject_newer_format(root)?;
    safe_path(&root.join("install.json"))?;
    let receipt: Receipt = serde_json::from_slice(&fs::read(root.join("install.json"))?)?;
    if receipt.product != "Embercord"
        || receipt.files.len() != FILES.len()
        || FILES
            .iter()
            .any(|name| receipt.files.iter().filter(|(n, _)| n == name).count() != 1)
        || receipt.files.iter().any(|(n, h)| {
            !FILES.contains(&n.as_str())
                || h.len() != 64
                || !h.bytes().all(|b| b.is_ascii_hexdigit())
        })
    {
        return Err(io::Error::other(
            "invalid or incomplete Embercord installation receipt",
        ));
    }
    Ok(receipt
        .files
        .into_iter()
        .filter_map(|(name, expected)| {
            let path = root.join(&name);
            if safe_path(&path).is_err() {
                return Some(name);
            }
            match fs::read(path) {
                Ok(bytes) if sha256(&bytes) == expected => None,
                _ => Some(name),
            }
        })
        .collect())
}
pub fn uninstall(root: &Path) -> io::Result<()> {
    validate_root(root)?;
    reject_newer_format(root)?;
    if !root.exists() {
        return Ok(());
    }
    let files: Vec<_> = FILES
        .iter()
        .copied()
        .chain(Some("install.json"))
        .map(|n| (n.to_owned(), None))
        .collect();
    transaction(root, &files)?;
    match fs::remove_dir(root) {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}
pub fn default_root() -> io::Result<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("Embercord"))
        .ok_or_else(|| io::Error::other("LOCALAPPDATA is unavailable"))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (PathBuf, Vec<(&'static str, &'static [u8])>) {
        let root = std::env::temp_dir()
            .join(format!(
                "embercord-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
            .join("Embercord");
        (
            root,
            FILES.iter().map(|n| (*n, b"fixture".as_slice())).collect(),
        )
    }
    #[test]
    fn install_repair_uninstall_preserve_unrelated_files() {
        let (root, payload) = fixture();
        install(&root, &payload, "test").unwrap();
        assert!(verify(&root).unwrap().is_empty());
        fs::write(root.join("embercord.dll"), b"damaged").unwrap();
        assert_eq!(verify(&root).unwrap(), ["embercord.dll"]);
        fs::write(root.join("personal.txt"), b"keep").unwrap();
        install(&root, &payload, "test").unwrap();
        assert!(verify(&root).unwrap().is_empty());
        uninstall(&root).unwrap();
        assert_eq!(fs::read(root.join("personal.txt")).unwrap(), b"keep");
        fs::remove_file(root.join("personal.txt")).unwrap();
        fs::remove_dir(&root).unwrap();
        fs::remove_dir(root.parent().unwrap()).unwrap();
    }
    #[test]
    fn rejects_incomplete_payload_and_wrong_target() {
        assert!(install(Path::new("C:/"), &[], "test").is_err());
        let (root, _) = fixture();
        assert!(install(&root, &[("../outside", b"bad")], "test").is_err());
    }
    #[test]
    fn legacy_apis_refuse_partial_and_intact_newer_ownership_without_changes() {
        fn snapshot(
            root: &Path,
        ) -> std::collections::BTreeMap<std::ffi::OsString, Option<Vec<u8>>> {
            fs::read_dir(root)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let bytes = entry
                        .file_type()
                        .unwrap()
                        .is_file()
                        .then(|| fs::read(entry.path()).unwrap());
                    (entry.file_name(), bytes)
                })
                .collect()
        }
        let (root, payload) = fixture();
        let refused = || {
            let before = snapshot(&root);
            assert!(install(&root, &payload, "replacement").is_err());
            assert_eq!(snapshot(&root), before);
            assert!(verify(&root).is_err());
            assert_eq!(snapshot(&root), before);
            assert!(uninstall(&root).is_err());
            assert_eq!(snapshot(&root), before);
        };
        install(&root, &payload, "legacy").unwrap();
        for marker in NEWER_FORMAT_MARKERS {
            let path = root.join(marker);
            fs::write(&path, b"malformed partial newer owner").unwrap();
            refused();
            fs::remove_file(path).unwrap(); // Only this fixture's injected marker.
        }
        assert!(verify(&root).unwrap().is_empty());
        uninstall(&root).unwrap();
        let bootstrap = crate::bootstrap_install::BootstrapPayload {
            launcher: b"bootstrap launcher",
            setup: b"bootstrap Setup",
            license: b"license",
            notices: b"notices",
            gate_license: b"gate license",
            corresponding_source: b"source",
        };
        crate::bootstrap_install::install_bootstrap(&root, &bootstrap, "fixture").unwrap();
        refused();
        assert_eq!(fs::read_dir(root.join("releases")).unwrap().count(), 0);
        assert!(
            crate::bootstrap_install::verify_bootstrap(&root)
                .unwrap()
                .is_empty()
        );
        crate::bootstrap_install::uninstall_bootstrap(&root).unwrap();
        fs::remove_file(root.join(".release-writer.lock")).unwrap();
        fs::remove_dir(root.join("releases")).unwrap();
        fs::remove_dir(&root).unwrap();
        fs::remove_dir(root.parent().unwrap()).unwrap();
    }
    #[test]
    fn receipt_must_cover_every_file() {
        let (root, payload) = fixture();
        install(&root, &payload, "test").unwrap();
        let mut receipt: Receipt =
            serde_json::from_slice(&fs::read(root.join("install.json")).unwrap()).unwrap();
        receipt.files.pop();
        fs::write(
            root.join("install.json"),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        assert!(verify(&root).is_err());
        uninstall(&root).unwrap();
        fs::remove_dir(root.parent().unwrap()).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn locked_runtime_prevents_any_uninstall_mutation() {
        use std::os::windows::fs::OpenOptionsExt;
        let (root, payload) = fixture();
        install(&root, &payload, "test").unwrap();
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(root.join("embercord.dll"))
            .unwrap();
        assert!(uninstall(&root).is_err());
        assert!(verify(&root).unwrap().is_empty());
        drop(lock);
        uninstall(&root).unwrap();
        fs::remove_dir(root.parent().unwrap()).unwrap();
    }
    #[test]
    fn failed_replacement_restores_every_previous_file() {
        let (root, payload) = fixture();
        install(&root, &payload, "test").unwrap();
        // Force a failure after the first staged file has been installed.
        let changes = vec![
            ("Embercord.exe".into(), Some(b"new".to_vec())),
            ("missing/failure".into(), Some(b"fail".to_vec())),
        ];
        assert!(transaction(&root, &changes).is_err());
        assert!(verify(&root).unwrap().is_empty());
        assert!(!fs::read_dir(&root).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".transaction")
        }));
        uninstall(&root).unwrap();
        fs::remove_dir(root.parent().unwrap()).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn locked_receipt_prevents_program_changes() {
        use std::os::windows::fs::OpenOptionsExt;
        let (root, payload) = fixture();
        install(&root, &payload, "test").unwrap();
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(root.join("install.json"))
            .unwrap();
        let update: Vec<_> = FILES
            .iter()
            .map(|n| (*n, b"replacement".as_slice()))
            .collect();
        assert!(install(&root, &update, "new").is_err());
        assert!(verify(&root).unwrap().is_empty());
        drop(lock);
        uninstall(&root).unwrap();
        fs::remove_dir(root.parent().unwrap()).unwrap();
    }
}
