//! Native package validation/import. JavaScript packages are never interpreted as native ports.
use object::{Object, ObjectSection, read::pe::PeFile64};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};
#[cfg(test)]
mod interrupted;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_version: u32,
    pub architecture: String,
    pub sha256: String,
    pub license: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub options: Vec<crate::OptionSchema>,
    #[serde(default)]
    pub defaults: std::collections::BTreeMap<String, serde_json::Value>,
}
// ABI 1 has no dependency activation/availability contract. Do not silently erase declared
// requirements when catalog() builds a custom row: that would bypass exclusion policy.
#[derive(Deserialize)]
struct Requirements {
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    startup_api_requirements: Vec<String>,
}
fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    crate::install::safe_path(path)?;
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("package member is not a plain file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("package member exceeds its size limit"));
    }
    Ok(bytes)
}
fn valid_package_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

/// Check the same canonical destinations that import can occupy, including damaged packages.
/// Only check catalog IDs, without walking package directories or reading plugin contents.
pub(crate) fn occupies_catalog_id<'a>(
    data_root: &Path,
    ids: impl IntoIterator<Item = &'a str>,
) -> io::Result<bool> {
    let root = data_root.join("plugins");
    crate::install::safe_path(&root)?;
    if !root.try_exists()? {
        return Ok(false);
    }
    for id in ids {
        let id = id.to_ascii_lowercase();
        if valid_package_id(&id) {
            match fs::symlink_metadata(root.join(id)) {
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(false)
}

pub fn read_manifest(folder: &Path) -> io::Result<Manifest> {
    read_manifest_document(folder).map(|(manifest, _)| manifest)
}
fn read_manifest_document(folder: &Path) -> io::Result<(Manifest, Vec<u8>)> {
    let document = read_bounded(&folder.join("plugin.json"), 65536)?;
    let manifest: Manifest = serde_json::from_slice(&document)?;
    let requirements: Requirements = serde_json::from_slice(&document)?;
    crate::plugin_policy::validate_custom_id(&manifest.id).map_err(io::Error::other)?;
    if !requirements.dependencies.is_empty() || !requirements.startup_api_requirements.is_empty() {
        return Err(io::Error::other(
            "native API 1 custom packages do not support dependency requirements",
        ));
    }
    if !valid_package_id(&manifest.id) {
        return Err(io::Error::other(
            "plugin ID must use lowercase letters, digits and interior hyphens",
        ));
    }
    if manifest.api_version != 1 || manifest.architecture != "windows-x86_64" {
        return Err(io::Error::other(
            "plugin needs Embercord native API 1, Windows x64",
        ));
    }
    if manifest.name.trim().is_empty()
        || manifest.name.len() > 128
        || manifest.version.trim().is_empty()
        || manifest.version.len() > 64
        || manifest.license.trim().is_empty()
        || manifest.license.len() > 256
        || manifest.description.len() > 4096
        || manifest.sha256.len() != 64
        || !manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(io::Error::other("invalid plugin metadata or checksum"));
    }
    if manifest.options.len() > 64
        || manifest.options.iter().any(|o| {
            o.key.is_empty() || o.key.len() > 128 || o.description.len() > 1024 || o.kind.len() > 64
        })
    {
        return Err(io::Error::other("invalid custom plugin options"));
    }
    let unique: std::collections::BTreeSet<_> = manifest.options.iter().map(|o| &o.key).collect();
    if unique.len() != manifest.options.len() {
        return Err(io::Error::other("duplicate custom plugin option"));
    }
    for (key, value) in &manifest.defaults {
        let option = manifest
            .options
            .iter()
            .find(|o| &o.key == key)
            .ok_or_else(|| io::Error::other("default references an unknown native option"))?;
        if !setting_matches(&option.kind, value) {
            return Err(io::Error::other("native option default has the wrong type"));
        }
    }
    Ok((manifest, document))
}
fn validated(folder: &Path) -> io::Result<(Manifest, Vec<u8>, Vec<u8>)> {
    let (manifest, document) = read_manifest_document(folder)?;
    let bytes = read_bounded(&folder.join("plugin.dll"), 32 * 1024 * 1024)?;
    if bytes.len() < 256 || bytes.get(..2) != Some(b"MZ") {
        return Err(io::Error::other("plugin.dll is not a bounded Windows DLL"));
    }
    let pe = bytes
        .get(0x3c..0x40)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| io::Error::other("invalid PE header"))? as usize;
    if bytes.get(pe..pe.saturating_add(6)) != Some(b"PE\0\0\x64\x86")
        || bytes
            .get(pe.saturating_add(22)..pe.saturating_add(24))
            .and_then(|b| b.try_into().ok())
            .map(u16::from_le_bytes)
            .is_none_or(|f| f & 0x2000 == 0)
    {
        return Err(io::Error::other("plugin.dll must be an x64 PE DLL"));
    }
    if crate::install::sha256(&bytes) != manifest.sha256.to_ascii_lowercase() {
        return Err(io::Error::other(
            "custom plugin checksum does not match its manifest",
        ));
    }
    validate_entry_export(&bytes)?;
    Ok((manifest, document, bytes))
}
fn validate_entry_export(bytes: &[u8]) -> io::Result<()> {
    let image = PeFile64::parse(bytes)
        .map_err(|_| io::Error::other("plugin.dll has invalid Windows x64 PE metadata"))?;
    let exports = image
        .exports()
        .map_err(|_| io::Error::other("plugin.dll has an invalid native export table"))?;
    let mut found = false;
    for export in exports {
        let export = export
            .map_err(|_| io::Error::other("plugin.dll has an invalid native export table"))?;
        if export.name() != object::read::NameOrOrdinal::Name(b"embercord_plugin_v1".as_slice()) {
            continue;
        }
        if found {
            return Err(io::Error::other(
                "plugin.dll has a duplicate native entry export",
            ));
        }
        let object::read::ExportTarget::Address { address } = export.target() else {
            return Err(io::Error::other(
                "native entry export must not be forwarded",
            ));
        };
        if !image.sections().any(|section| {
            matches!(section.flags(), object::SectionFlags::Coff { characteristics }
                if characteristics.contains(object::pe::IMAGE_SCN_MEM_EXECUTE))
                && section
                    .data_range(address, 1)
                    .is_ok_and(|data| data.is_some())
        }) {
            return Err(io::Error::other(
                "native entry export must point into file-backed executable code",
            ));
        }
        found = true;
    }
    if !found {
        return Err(io::Error::other(
            "native API 1 package needs an embercord_plugin_v1 export",
        ));
    }
    Ok(())
}
pub fn validate(folder: &Path) -> io::Result<Manifest> {
    validated(folder).map(|(m, _, _)| m)
}
fn check_identity(reserved: &std::collections::BTreeSet<String>, id: &str) -> io::Result<()> {
    // Custom IDs are already restricted to lowercase ASCII by read_manifest_document.
    if reserved.contains(id) {
        return Err(io::Error::other(
            "This plugin ID belongs to an active or previously bundled plugin. Its saved preferences have been preserved.",
        ));
    }
    Ok(())
}

/// Installed packages are validated again before runtime use; corrupted packages fail closed.
pub fn discover(data_root: &Path) -> io::Result<Vec<Manifest>> {
    crate::plugin_policy::policy().map_err(io::Error::other)?;
    let root = data_root.join("plugins");
    crate::install::safe_path(&root)?;
    if !root.try_exists()? {
        return Ok(Vec::new());
    }
    let mut manifests = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let manifest = validate(&entry.path())?;
        if entry.file_name() != std::ffi::OsStr::new(&manifest.id) {
            return Err(io::Error::other("plugin folder and manifest ID differ"));
        }
        manifests.push(manifest);
    }
    if !manifests.is_empty() {
        let identities = crate::catalog_activation::historical_ids(data_root)?;
        for manifest in &manifests {
            check_identity(&identities, &manifest.id)?;
        }
    }
    manifests.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(manifests)
}
pub fn catalog(data_root: &Path) -> io::Result<Vec<crate::Plugin>> {
    Ok(catalog_rows(discover(data_root)?))
}

/// Read a single Settings refresh under the same lock as Setup. No UI or
/// plugin code runs here. An empty first visit need not create any files.
pub fn settings_snapshot(data_root: &Path) -> io::Result<(Vec<Manifest>, Option<crate::Profile>)> {
    crate::install::safe_path(data_root)?;
    if !data_root.try_exists()? {
        return Ok((Vec::new(), None));
    }
    let path = data_root.join("profile.json");
    crate::install::safe_path(&path)?;
    crate::install::safe_path(&data_root.join(".profile.json.embercord-lock"))?;
    crate::backups::with_profile_write_lock(&path, || {
        let profile = match crate::Profile::load_existing(&path) {
            Ok(saved) => Some(saved),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok((discover(data_root)?, profile))
    })
}

pub fn catalog_rows(manifests: Vec<Manifest>) -> Vec<crate::Plugin> {
    manifests
        .into_iter()
        .map(|m| crate::Plugin {
            id: m.id,
            description: format!("{} {} — {}", m.name, m.version, m.description),
            origin: "custom-native".into(),
            source: Some("native package".into()),
            dependencies: Vec::new(),
            startup_api_requirements: Vec::new(),
            required: false,
            hidden: false,
            has_settings: !m.options.is_empty(),
            enabled_by_default: false,
            search_terms: Vec::new(),
            options: m.options,
            status: "native-custom-unverified".into(),
            native_module: Some("custom-native-abi1".into()),
            authors: Vec::new(),
            tags: Vec::new(),
        })
        .collect()
}
/// An ordinary import never replaces different code or metadata without a review.
pub fn import(folder: &Path, data_root: &Path) -> io::Result<PathBuf> {
    let plan = prepare_import(folder, data_root)?;
    if plan.replacement().is_some() || plan.missing_package_recovery().is_some() {
        return Err(io::Error::other(
            "Review this plugin in Setup before replacing or restoring it.",
        ));
    }
    plan.commit()
}

/// Own the *validated* bytes across the decision. A picker path is mutable and
/// a version label alone does not distinguish two packages.
pub struct ImportPlan {
    data_root: PathBuf,
    candidate: Manifest,
    document: Vec<u8>,
    dll: Vec<u8>,
    installed: Option<(Manifest, Vec<u8>)>,
    rollback: Option<RollbackSettings>,
}

struct RollbackSettings {
    archived: crate::Preference,
    current: Option<crate::Preference>,
    selected: bool,
}

/// Only Setup's own per-plugin recovery layout has a matching preference.
/// A sibling file next to a downloaded package is never an import request.
/// A damaged or missing optional copy still permits a code-only rollback.
fn archived_preference(folder: &Path, root: &Path, id: &str) -> Option<crate::Preference> {
    let archive = folder.parent()?;
    let serial = archive.file_name()?.to_str()?;
    let (process, timestamp) = serial.split_once('-')?;
    if process.parse::<u32>().ok()?.to_string() != process
        || timestamp.parse::<u128>().ok()?.to_string() != timestamp
        || folder
            != root
                .join("plugin-recovery")
                .join(id)
                .join(serial)
                .join("package")
    {
        return None;
    }
    let bytes = read_bounded(
        &archive.join("preference.json"),
        crate::platform_settings::MAX_DOCUMENT_BYTES as u64,
    )
    .ok()?;
    let object = crate::platform_settings::parse_object(&bytes).ok()?;
    let preference: crate::Preference =
        serde_json::from_value(serde_json::Value::Object(object)).ok()?;
    // Setup writes this exact compact representation. Decoding via Value
    // alone silently keeps the last of two conflicting keys, even nested ones.
    (serde_json::to_vec(&preference).ok()? == bytes).then_some(preference)
}

fn installed_package(target: &Path, id: &str) -> io::Result<Option<(Manifest, Vec<u8>)>> {
    crate::install::safe_path(target)?;
    if !target.try_exists()? {
        return Ok(None);
    }
    for entry in fs::read_dir(target)? {
        let entry = entry?;
        if entry.file_name() != "plugin.json" && entry.file_name() != "plugin.dll" {
            return Err(io::Error::other(
                "existing package contains unexpected files",
            ));
        }
        crate::install::preflight(&entry.path())?;
    }
    let (manifest, document, _) = validated(target)?;
    if manifest.id != id {
        return Err(io::Error::other("plugin folder and manifest ID differ"));
    }
    Ok(Some((manifest, document)))
}

pub fn prepare_import(folder: &Path, data_root: &Path) -> io::Result<ImportPlan> {
    let (candidate, document, dll) = validated(folder)?;
    check_identity(
        &crate::catalog_activation::historical_ids(data_root)?,
        &candidate.id,
    )?;
    let target = data_root.join("plugins").join(&candidate.id);
    let installed = installed_package(&target, &candidate.id)?;
    let rollback = if installed
        .as_ref()
        .is_none_or(|(_, original)| original != &document)
        && let Some(archived) = archived_preference(folder, data_root, &candidate.id)
    {
        let profile = data_root.join("profile.json");
        crate::install::safe_path(&profile)?;
        Some(RollbackSettings {
            archived,
            current: crate::Profile::load(&profile)?
                .plugins
                .remove(&candidate.id),
            selected: false,
        })
    } else {
        None
    };
    Ok(ImportPlan {
        data_root: data_root.into(),
        candidate,
        document,
        dll,
        installed,
        rollback,
    })
}

impl ImportPlan {
    /// Setup may have archived the old package before an interrupted
    /// replacement. No installed version exists to compare in this case.
    pub fn missing_package_recovery(&self) -> Option<&Manifest> {
        (self.installed.is_none() && self.has_saved_settings()).then_some(&self.candidate)
    }

    pub fn has_saved_settings(&self) -> bool {
        self.rollback.is_some()
    }

    /// Only the explicit saved-settings choice may replace compatible current
    /// values. The package and preference were both frozen before the review.
    pub fn use_saved_settings(mut self) -> io::Result<Self> {
        self.rollback
            .as_mut()
            .ok_or_else(|| io::Error::other("The selected plugin has no matching saved settings."))?
            .selected = true;
        Ok(self)
    }

    /// Equality includes every manifest field (even unknown extensions).
    /// Both DLLs have been checked against the digest in those exact bytes.
    pub fn replacement(&self) -> Option<(&Manifest, &Manifest)> {
        let (old, document) = self.installed.as_ref()?;
        (document != &self.document).then_some((old, &self.candidate))
    }

    pub fn commit(self) -> io::Result<PathBuf> {
        let id = &self.candidate.id;
        let root = self.data_root.join("plugins");
        let target = root.join(id);
        let profile_path = self.data_root.join("profile.json");
        crate::install::safe_path(&profile_path)?;
        crate::install::safe_path(&self.data_root.join(".profile.json.embercord-lock"))?;
        crate::install::safe_path(&root)?;
        let serial = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let stage = root.join(format!(".import-{serial}"));
        let recovery = self
            .data_root
            .join("plugin-recovery")
            .join(id)
            .join(&serial);
        let replace = self.replacement().is_some();
        let recover = self.missing_package_recovery().is_some();
        let identical = self.installed.is_some() && !replace;
        // Never hold the writer lock for a dialog. Read current preferences inside
        // the transaction, including edits made while Setup was waiting.
        crate::backups::with_profile_write_lock(&profile_path, || {
            // Catalog activation uses this same lock. A new release may have
            // claimed the ID while the user was reading the review.
            check_identity(
                &crate::catalog_activation::historical_ids(&self.data_root)?,
                id,
            )?;
            let current = installed_package(&target, id)?;
            if current.as_ref().map(|(_, doc)| doc) != self.installed.as_ref().map(|(_, doc)| doc) {
                return Err(io::Error::other(
                    "The installed package changed. Select it again to review the latest version.",
                ));
            }
            let original = match crate::read_settings_bytes(&profile_path) {
                Ok(bytes) => Some(bytes),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            let mut profile = original
                .as_deref()
                .map(crate::Profile::from_private_bytes)
                .transpose()?
                .unwrap_or_default();
            let saved = profile.plugins.get(id).cloned();
            if let Some(rollback) = self.rollback.filter(|r| r.selected) {
                if saved != rollback.current {
                    return Err(io::Error::other(
                        "This plugin's settings changed. Select the archived plugin again to review the latest settings.",
                    ));
                }
                profile.plugins.insert(id.clone(), rollback.archived);
            }
            let preference = profile.plugins.entry(id.clone()).or_default();
            preference.requested_enabled = false;
            for option in &self.candidate.options {
                let value = preference.settings.entry(option.key.clone());
                let default = || {
                    self.candidate
                        .defaults
                        .get(&option.key)
                        .cloned()
                        .unwrap_or_else(|| match option.kind.as_str() {
                            "boolean" => false.into(),
                            "number" => 0.into(),
                            "string" => "".into(),
                            _ => serde_json::Value::Null,
                        })
                };
                // A changed schema cannot reinterpret the user's value. The
                // previous preference is retained privately alongside the old package.
                value
                    .and_modify(|old| {
                        if (replace || recover)
                            && matches!(option.kind.as_str(), "boolean" | "string" | "number")
                            && !setting_matches(&option.kind, old)
                        {
                            *old = default();
                        }
                    })
                    .or_insert_with(default);
            }
            let updated = profile.to_private_bytes()?;
            if identical {
                return crate::backups::write_export(&profile_path, &updated);
            }
            fs::create_dir_all(&root)?;
            fs::create_dir(&stage)?;
            let result = (|| {
                fs::write(stage.join("plugin.dll"), &self.dll)?;
                fs::write(stage.join("plugin.json"), &self.document)?;
                let previous = if replace {
                    Some(archive_installed_package(
                        &target,
                        &recovery,
                        saved.as_ref(),
                    )?)
                } else {
                    if recover && saved.is_some() {
                        // There is no package to move, but the newer settings
                        // may already be on disk. Keep them separately before
                        // applying the user's selection or schema defaults.
                        archive_preference(&recovery, saved.as_ref())?;
                    }
                    None
                };
                #[cfg(test)]
                if replace {
                    interrupted::at("archived");
                }
                // Crash ordering matters: never publish new code with the old
                // enable flag. Restore both originals on an ordinary failure.
                let publish = (|| {
                    crate::backups::write_export(&profile_path, &updated)?;
                    #[cfg(test)]
                    if replace {
                        interrupted::at("disabled");
                    }
                    if let Err(error) = fs::rename(&stage, &target) {
                        match &original {
                            Some(bytes) => crate::backups::write_export(&profile_path, bytes)?,
                            None => fs::remove_file(&profile_path)?,
                        }
                        return Err(error);
                    }
                    #[cfg(test)]
                    if replace {
                        interrupted::at("published");
                    }
                    Ok(())
                })();
                if let Some(previous) = previous
                    && publish.is_err()
                {
                    fs::rename(&previous, &target)?;
                    discard_recovery_metadata(&recovery, saved.is_some())?;
                }
                publish
            })();
            if stage.try_exists()? {
                remove_package(&stage)?;
            }
            result
        })?;
        Ok(target)
    }
}

/// Move the installed package only after its exact, optional preference has been saved.
/// The caller holds the profile write lock and owns the new recovery directory.
fn archive_installed_package(
    target: &Path,
    recovery: &Path,
    preference: Option<&crate::Preference>,
) -> io::Result<PathBuf> {
    archive_preference(recovery, preference)?;
    let previous = recovery.join("package");
    if let Err(error) = fs::rename(target, &previous) {
        discard_recovery_metadata(recovery, preference.is_some())?;
        return Err(error);
    }
    Ok(previous)
}

fn archive_preference(recovery: &Path, preference: Option<&crate::Preference>) -> io::Result<()> {
    let preference = preference.map(serde_json::to_vec).transpose()?;
    crate::install::safe_path(recovery)?;
    fs::create_dir_all(recovery.parent().unwrap())?;
    fs::create_dir(recovery)?;
    if let Some(bytes) = &preference
        && let Err(error) = crate::backups::write_export(&recovery.join("preference.json"), bytes)
    {
        fs::remove_dir(recovery)?;
        return Err(error);
    }

    Ok(())
}

fn discard_recovery_metadata(recovery: &Path, has_preference: bool) -> io::Result<()> {
    if has_preference {
        match fs::remove_file(recovery.join("preference.json")) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    fs::remove_dir(recovery)
}

fn setting_matches(kind: &str, value: &serde_json::Value) -> bool {
    match kind {
        "boolean" => value.is_boolean(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "json" => true,
        _ => false,
    }
}
fn remove_package(folder: &Path) -> io::Result<()> {
    // Only names created by this transaction are deleted; never recursively delete arbitrary files.
    for name in ["plugin.json", "plugin.dll"] {
        let path = folder.join(name);
        crate::install::safe_path(&path)?;
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    fs::remove_dir(folder)
}
#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn fixture() -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "embercord-package-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        (root.join("source"), root.join("Embercord"))
    }
    // Inert PE fixture with a named native entry export. Never loaded or executed.
    fn dll_fixture() -> Vec<u8> {
        let mut bytes = vec![0; 1024];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..70].copy_from_slice(b"PE\0\0\x64\x86");
        for (at, value) in [(70, 1u16), (84, 0xf0), (86, 0x2002), (88, 0x20b)] {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [
            (88 + 32, 0x1000u32),
            (88 + 36, 0x200),
            (88 + 56, 0x2000),
            (88 + 60, 0x200),
            (88 + 108, 16),
            (88 + 112, 0x1000),
            (88 + 116, 0x100),
            (328 + 8, 0x200),
            (328 + 12, 0x1000),
            (328 + 16, 0x200),
            (328 + 20, 0x200),
            (328 + 36, 0x60000020),
            (512 + 16, 1),
            (512 + 20, 1),
            (512 + 24, 1),
            (512 + 28, 0x1040),
            (512 + 32, 0x1044),
            (512 + 36, 0x1048),
            (0x240, 0x1100),
            (0x244, 0x1060),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[88 + 24..88 + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
        bytes[328..333].copy_from_slice(b".text");
        bytes[0x260..0x274].copy_from_slice(b"embercord_plugin_v1\0");
        bytes[0x300] = 0xc3;
        bytes
    }
    pub(super) fn package(folder: &Path) {
        fs::create_dir_all(folder).unwrap();
        let bytes = dll_fixture();
        let m = Manifest {
            id: "example-native".into(),
            name: "Example".into(),
            version: "1".into(),
            api_version: 1,
            architecture: "windows-x86_64".into(),
            sha256: crate::install::sha256(&bytes),
            license: "MIT".into(),
            description: String::new(),
            options: Vec::new(),
            defaults: Default::default(),
        };
        fs::write(folder.join("plugin.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(folder.join("plugin.dll"), bytes).unwrap();
    }
    pub(super) fn cleanup(source: &Path, data: &Path) {
        remove_package(source).unwrap();
        for m in discover(data).unwrap() {
            remove_package(&data.join("plugins").join(m.id)).unwrap();
        }
        fs::remove_dir(data.join("plugins")).unwrap();
        fs::remove_file(data.join("profile.json")).unwrap();
        fs::remove_file(data.join(".profile.json.embercord-lock")).unwrap();
        fs::remove_dir(data).unwrap();
        fs::remove_dir(source.parent().unwrap()).unwrap();
    }
    #[test]
    fn import_is_disabled_preserves_settings_and_checks_integrity() {
        let (source, data) = fixture();
        package(&source);
        let manifest = source.join("plugin.json");
        let original = fs::read_to_string(&manifest).unwrap();
        for reserved in ["linkinspector", "fakenitro"] {
            fs::write(&manifest, original.replace("example-native", reserved)).unwrap();
            let error = import(&source, &data).unwrap_err();
            assert!(error.to_string().contains("reserved bundled catalog entry"));
            assert!(!data.join("profile.json").exists());
            assert!(!data.join("plugins").exists());
        }
        fs::write(&manifest, original).unwrap();
        let target = import(&source, &data).unwrap();
        let mut profile = crate::Profile::load(&data.join("profile.json")).unwrap();
        profile
            .plugins
            .get_mut("example-native")
            .unwrap()
            .requested_enabled = true;
        profile
            .plugins
            .get_mut("example-native")
            .unwrap()
            .settings
            .insert("private".into(), "keep".into());
        profile.save(&data.join("profile.json")).unwrap();
        import(&source, &data).unwrap();
        let profile = crate::Profile::load(&data.join("profile.json")).unwrap();
        assert!(!profile.plugins["example-native"].requested_enabled);
        assert_eq!(
            profile.plugins["example-native"].settings["private"],
            "keep"
        );
        assert_eq!(catalog(&data).unwrap().len(), 1);
        fs::write(target.join("plugin.dll"), b"corrupted").unwrap();
        assert!(discover(&data).is_err());
        fs::copy(source.join("plugin.dll"), target.join("plugin.dll")).unwrap();
        cleanup(&source, &data);
    }
    #[test]
    fn invalid_native_exports_and_versions_preserve_installed_package_and_profile() {
        let (source, data) = fixture();
        package(&source);
        let target = import(&source, &data).unwrap();
        let original_manifest = fs::read(target.join("plugin.json")).unwrap();
        let original_dll = fs::read(target.join("plugin.dll")).unwrap();
        let manifest = read_manifest(&source).unwrap();
        let profile_path = data.join("profile.json");
        let mut profile = crate::Profile::load(&profile_path).unwrap();
        profile
            .plugins
            .get_mut(&manifest.id)
            .unwrap()
            .requested_enabled = true;
        profile.save(&profile_path).unwrap();
        let original_profile = fs::read(&profile_path).unwrap();
        for mutation in [
            "missing",
            "wrong-name",
            "forwarded",
            "non-executable",
            "malformed",
            "unbacked",
        ] {
            let mut dll = dll_fixture();
            match mutation {
                "missing" => dll[88 + 112..88 + 120].fill(0),
                "wrong-name" => dll[0x272] = b'2',
                "forwarded" => {
                    dll[0x240..0x244].copy_from_slice(&0x1080u32.to_le_bytes());
                    dll[0x280..0x28c].copy_from_slice(b"other.entry\0");
                }
                "non-executable" => {
                    dll[328 + 36..328 + 40].copy_from_slice(&0x40000040u32.to_le_bytes())
                }
                "malformed" => dll[0x244..0x248].copy_from_slice(&0xfffffff0u32.to_le_bytes()),
                "unbacked" => dll[0x240..0x244].copy_from_slice(&0x1200u32.to_le_bytes()),
                _ => unreachable!(),
            }
            let mut changed = manifest.clone();
            changed.sha256 = crate::install::sha256(&dll);
            fs::write(source.join("plugin.dll"), dll).unwrap();
            fs::write(
                source.join("plugin.json"),
                serde_json::to_vec(&changed).unwrap(),
            )
            .unwrap();
            assert!(
                import(&source, &data).is_err(),
                "accepted {mutation} export"
            );
            assert_eq!(
                fs::read(target.join("plugin.json")).unwrap(),
                original_manifest
            );
            assert_eq!(fs::read(target.join("plugin.dll")).unwrap(), original_dll);
            assert_eq!(fs::read(&profile_path).unwrap(), original_profile);
        }
        fs::write(source.join("plugin.dll"), &original_dll).unwrap();
        for version in [0, 2, u32::MAX] {
            let mut changed = manifest.clone();
            changed.api_version = version;
            fs::write(
                source.join("plugin.json"),
                serde_json::to_vec(&changed).unwrap(),
            )
            .unwrap();
            assert!(import(&source, &data).is_err(), "accepted API {version}");
            assert_eq!(
                fs::read(target.join("plugin.json")).unwrap(),
                original_manifest
            );
            assert_eq!(fs::read(target.join("plugin.dll")).unwrap(), original_dll);
            assert_eq!(fs::read(&profile_path).unwrap(), original_profile);
        }
        fs::write(source.join("plugin.json"), original_manifest).unwrap();
        cleanup(&source, &data);
    }
    #[test]
    fn rejects_script_path_traversal_and_hash_mismatch() {
        let (source, data) = fixture();
        package(&source);
        let mut m = read_manifest(&source).unwrap();
        m.id = "../outside".into();
        fs::write(source.join("plugin.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        assert!(validate(&source).is_err());
        m.id = "example-native".into();
        fs::write(source.join("plugin.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(
            source.join("plugin.dll"),
            b"export default definePlugin({})",
        )
        .unwrap();
        assert!(import(&source, &data).is_err());
        remove_package(&source).unwrap();
        fs::remove_dir(source.parent().unwrap()).unwrap();
    }
    #[test]
    fn defaults_are_typed_and_user_values_survive_package_updates() {
        let (source, data) = fixture();
        package(&source);
        let mut manifest = read_manifest(&source).unwrap();
        manifest.options.push(crate::OptionSchema {
            key: "greeting".into(),
            kind: "string".into(),
            description: "Greeting".into(),
            sensitive: false,
            ..Default::default()
        });
        manifest.defaults.insert("greeting".into(), 3.into());
        fs::write(
            source.join("plugin.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        assert!(import(&source, &data).is_err());
        manifest
            .defaults
            .insert("greeting".into(), "package default".into());
        fs::write(
            source.join("plugin.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        import(&source, &data).unwrap();
        let mut profile = crate::Profile::load(&data.join("profile.json")).unwrap();
        assert_eq!(
            profile.plugins["example-native"].settings["greeting"],
            "package default"
        );
        profile
            .plugins
            .get_mut("example-native")
            .unwrap()
            .settings
            .insert("greeting".into(), "user value".into());
        profile.save(&data.join("profile.json")).unwrap();
        import(&source, &data).unwrap();
        let profile = crate::Profile::load(&data.join("profile.json")).unwrap();
        assert_eq!(
            profile.plugins["example-native"].settings["greeting"],
            "user value"
        );
        cleanup(&source, &data);
    }
    #[test]
    fn declared_dependencies_cannot_disappear_during_import_or_discovery() {
        let (source, data) = fixture();
        package(&source);
        let target = import(&source, &data).unwrap();
        let original = fs::read(source.join("plugin.json")).unwrap();
        let saved_profile = fs::read(data.join("profile.json")).unwrap();
        let original_value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        for field in ["dependencies", "startup_api_requirements"] {
            for requirement in [
                serde_json::json!(["FakeNitro"]),
                serde_json::json!(["FakeProfileThemes"]),
                serde_json::json!(["SpotifyCrack"]),
                serde_json::json!(["ShowHiddenChannels"]),
                serde_json::json!(["missing-native-package"]),
                serde_json::json!("FakeNitro"),
                serde_json::Value::Null,
            ] {
                let mut value = original_value.clone();
                value[field] = requirement;
                let document = serde_json::to_vec(&value).unwrap();
                fs::write(source.join("plugin.json"), &document).unwrap();
                assert!(import(&source, &data).is_err(), "accepted {field}");
                assert_eq!(fs::read(target.join("plugin.json")).unwrap(), original);
                assert_eq!(fs::read(data.join("profile.json")).unwrap(), saved_profile);
                fs::write(target.join("plugin.json"), &document).unwrap();
                assert!(discover(&data).is_err(), "discovered {field}");
                fs::write(target.join("plugin.json"), &original).unwrap();
            }
        }
        fs::write(source.join("plugin.json"), &original).unwrap();
        cleanup(&source, &data);
    }
    #[test]
    fn import_preserves_unknown_manifest_metadata_and_rolls_back_on_profile_failure() {
        let (source, data) = fixture();
        package(&source);
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(source.join("plugin.json")).unwrap()).unwrap();
        value["future_metadata"] = serde_json::json!({"nested": [null, "retain", 42]});
        value["dependencies"] = serde_json::json!([]);
        value["options"] = serde_json::json!([{
            "key": "greeting", "kind": "string", "description": "Greeting", "sensitive": false,
            "future_option_metadata": {"retain": true}
        }]);
        let original = serde_json::to_vec_pretty(&value).unwrap();
        fs::write(source.join("plugin.json"), &original).unwrap();
        let target = import(&source, &data).unwrap();
        assert_eq!(fs::read(target.join("plugin.json")).unwrap(), original);
        let profile_path = data.join("profile.json");
        let mut profile = crate::Profile::load(&profile_path).unwrap();
        profile
            .plugins
            .get_mut("example-native")
            .unwrap()
            .requested_enabled = true;
        profile.save(&profile_path).unwrap();
        let saved_profile = fs::read(&profile_path).unwrap();
        let original_dll = fs::read(target.join("plugin.dll")).unwrap();
        value["version"] = "2".into();
        let updated = serde_json::to_vec(&value).unwrap();
        fs::write(source.join("plugin.json"), &updated).unwrap();
        // A busy profile must reject the entire transaction before any package is moved.
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(data.join(".profile.json.embercord-lock"))
            .unwrap();
        lock.try_lock().unwrap();
        assert_eq!(
            prepare_import(&source, &data)
                .unwrap()
                .commit()
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(fs::read(target.join("plugin.json")).unwrap(), original);
        assert_eq!(fs::read(target.join("plugin.dll")).unwrap(), original_dll);
        assert_eq!(fs::read(&profile_path).unwrap(), saved_profile);
        assert_eq!(fs::read_dir(data.join("plugins")).unwrap().count(), 1);
        drop(lock);
        assert!(import(&source, &data).is_err());
        let plan = prepare_import(&source, &data).unwrap();
        assert_eq!(plan.replacement().unwrap().0.version, "1");
        assert_eq!(plan.replacement().unwrap().1.version, "2");
        plan.commit().unwrap();
        assert_eq!(fs::read(target.join("plugin.json")).unwrap(), updated);
        assert!(
            !crate::Profile::load(&profile_path).unwrap().plugins["example-native"]
                .requested_enabled
        );
        let archive = recovery_folder(&data);
        assert_eq!(
            fs::read(archive.join("package/plugin.json")).unwrap(),
            original
        );
        assert_eq!(
            fs::read(archive.join("package/plugin.dll")).unwrap(),
            original_dll
        );
        let before: crate::Preference =
            serde_json::from_slice(&fs::read(archive.join("preference.json")).unwrap()).unwrap();
        assert_eq!(before, profile.plugins["example-native"]);
        assert_eq!(discover(&data).unwrap().len(), 1);
        cleanup_recovery(&archive);
        cleanup(&source, &data);
    }

    #[test]
    fn replacement_binds_both_packages_and_reads_preferences_after_confirmation() {
        let (source, data) = fixture();
        package(&source);
        let target = import(&source, &data).unwrap();
        let profile_path = data.join("profile.json");
        let original = fs::read(target.join("plugin.json")).unwrap();
        let mut candidate = read_manifest(&source).unwrap();
        candidate.options.push(crate::OptionSchema {
            key: "size".into(),
            kind: "number".into(),
            ..Default::default()
        });
        candidate.defaults.insert("size".into(), 7.into());
        let mut dll = dll_fixture();
        dll[0x350] = 1;
        candidate.sha256 = crate::install::sha256(&dll);
        let selected = serde_json::to_vec(&candidate).unwrap();
        fs::write(source.join("plugin.json"), &selected).unwrap();
        fs::write(source.join("plugin.dll"), &dll).unwrap();
        let review = prepare_import(&source, &data).unwrap();
        let (old, new) = review.replacement().unwrap();
        assert_eq!(old.version, new.version);
        assert_ne!(old.sha256, new.sha256);
        drop(review); // Cancel
        assert_eq!(fs::read(target.join("plugin.json")).unwrap(), original);
        assert!(!data.join("plugin-recovery").exists());
        let stale = prepare_import(&source, &data).unwrap();
        let mut newer = read_manifest(&target).unwrap();
        newer.description = "edited elsewhere".into();
        fs::write(
            target.join("plugin.json"),
            serde_json::to_vec(&newer).unwrap(),
        )
        .unwrap();
        assert!(stale.commit().unwrap_err().to_string().contains("changed"));
        assert_eq!(
            read_manifest(&target).unwrap().description,
            newer.description
        );
        assert!(!data.join("plugin-recovery").exists());

        let plan = prepare_import(&source, &data).unwrap();
        // The user edits preferences, and the original source folder changes,
        // while the branded window displays the decision.
        package(&source);
        let mut profile = crate::Profile::load(&profile_path).unwrap();
        let p = profile.plugins.get_mut("example-native").unwrap();
        p.requested_enabled = true;
        p.settings.insert("size".into(), "formerly a string".into());
        p.settings.insert("extra".into(), true.into());
        profile
            .plugins
            .entry("unrelated".into())
            .or_default()
            .requested_enabled = true;
        profile.save(&profile_path).unwrap();
        plan.commit().unwrap();
        let after = crate::Profile::load(&profile_path).unwrap();
        assert_eq!(after.plugins["unrelated"], profile.plugins["unrelated"]);
        let changed = &after.plugins["example-native"];
        assert!(!changed.requested_enabled);
        assert_eq!(changed.settings["size"], 7);
        assert_eq!(changed.settings["extra"], true);
        assert_eq!(fs::read(target.join("plugin.json")).unwrap(), selected);
        assert_eq!(fs::read(target.join("plugin.dll")).unwrap(), dll);
        let archive = recovery_folder(&data);
        let saved: crate::Preference =
            serde_json::from_slice(&fs::read(archive.join("preference.json")).unwrap()).unwrap();
        assert_eq!(saved, profile.plugins["example-native"]);
        assert_eq!(
            read_manifest(&archive.join("package")).unwrap().description,
            newer.description
        );
        cleanup_recovery(&archive);
        cleanup(&source, &data);
    }

    #[test]
    fn plugin_rollback_only_offers_settings_from_the_matching_local_pair() {
        let (source, data) = fixture();
        package(&source);
        import(&source, &data).unwrap();
        let mut candidate = read_manifest(&source).unwrap();
        candidate.version = "2".into();
        fs::write(
            source.join("plugin.json"),
            serde_json::to_vec(&candidate).unwrap(),
        )
        .unwrap();
        let fake = source.parent().unwrap().join("preference.json");
        fs::write(&fake, br#"{"requested_enabled":true}"#).unwrap();
        let ordinary = prepare_import(&source, &data).unwrap();
        assert!(!ordinary.has_saved_settings());
        assert!(ordinary.use_saved_settings().is_err());
        fs::remove_file(fake).unwrap();
        prepare_import(&source, &data).unwrap().commit().unwrap();
        let recovery = recovery_folder(&data);
        let package = recovery.join("package");
        assert!(archived_preference(&package, &data, "another-plugin").is_none());
        let path = recovery.join("preference.json");
        for invalid in [
            r#"{"requested_enabled":false,"requested_enabled":true}"#,
            r#"{"requested_enabled":false,"settings":{"size":1,"size":2}}"#,
            r#"{"requested_enabled":false,"settings":{"constructor":1}}"#,
            r#"{"requested_enabled":false,"settings":[]}"#,
            r#"{"requested_enabled":true"#,
        ] {
            fs::write(&path, invalid).unwrap();
            let plan = prepare_import(&package, &data).unwrap();
            assert!(!plan.has_saved_settings());
            assert!(plan.replacement().is_some());
        }
        cleanup_recovery(&recovery);
        cleanup(&source, &data);
    }

    #[test]
    fn plugin_rollback_preserves_the_newer_pair_for_either_settings_choice() {
        for restore in [false, true] {
            let (source, data) = fixture();
            package(&source);
            let id = "example-native";
            let target = import(&source, &data).unwrap();
            let path = data.join("profile.json");
            let mut profile = crate::Profile::load(&path).unwrap();
            let original = profile.plugins.get_mut(id).unwrap();
            original.requested_enabled = true;
            original.settings.insert("greeting".into(), "older".into());
            original.extra.insert("extension".into(), 1.into());
            profile.save(&path).unwrap();
            let mut update = read_manifest(&source).unwrap();
            update.version = "2".into();
            fs::write(
                source.join("plugin.json"),
                serde_json::to_vec(&update).unwrap(),
            )
            .unwrap();
            prepare_import(&source, &data).unwrap().commit().unwrap();
            let archive = recovery_folder(&data);
            let package = archive.join("package");
            let mut profile = crate::Profile::load(&path).unwrap();
            let pending = prepare_import(&package, &data).unwrap();
            assert!(pending.has_saved_settings());
            let latest = profile.plugins.get_mut(id).unwrap();
            latest.requested_enabled = true;
            latest.settings.insert("greeting".into(), "newer".into());
            latest.extra.insert("extension".into(), 2.into());
            let current = latest.clone();
            profile.save(&path).unwrap();
            let before = fs::read(&path).unwrap();
            let error = pending.use_saved_settings().unwrap().commit().unwrap_err();
            assert!(error.to_string().contains("settings changed"));
            assert_eq!(fs::read(&path).unwrap(), before);
            assert_eq!(read_manifest(&target).unwrap().version, "2");
            let rollback = prepare_import(&package, &data).unwrap();
            profile.preference_or_insert("unrelated", true);
            profile.save(&path).unwrap();
            let selected = if restore {
                rollback.use_saved_settings().unwrap()
            } else {
                rollback
            };
            selected.commit().unwrap();
            let after = crate::Profile::load(&path).unwrap();
            assert_eq!(read_manifest(&target).unwrap().version, "1");
            assert!(after.plugins["unrelated"].requested_enabled);
            let applied = &after.plugins[id];
            assert!(!applied.requested_enabled);
            assert_eq!(
                applied.settings["greeting"],
                if restore { "older" } else { "newer" }
            );
            assert_eq!(applied.extra["extension"], if restore { 1 } else { 2 });
            // Both snapshots survive. Only this plugin's values are archived.
            let older: crate::Preference =
                serde_json::from_slice(&fs::read(archive.join("preference.json")).unwrap())
                    .unwrap();
            assert_eq!(older.settings["greeting"], "older");
            assert!(older.requested_enabled);
            remove_package(&package).unwrap();
            fs::remove_file(archive.join("preference.json")).unwrap();
            fs::remove_dir(&archive).unwrap();
            let second = recovery_folder(&data);
            assert_eq!(read_manifest(&second.join("package")).unwrap().version, "2");
            let newer: crate::Preference =
                serde_json::from_slice(&fs::read(second.join("preference.json")).unwrap()).unwrap();
            assert_eq!(newer, current);
            cleanup_recovery(&second);
            cleanup(&source, &data);
        }
    }

    #[test]
    fn missing_package_review_preserves_the_latest_preference_and_rechecks_the_destination() {
        let (source, data) = fixture();
        package(&source);
        let id = "example-native";
        let mut candidate = read_manifest(&source).unwrap();
        candidate.options.push(crate::OptionSchema {
            key: "size".into(),
            kind: "number".into(),
            ..Default::default()
        });
        candidate.defaults.insert("size".into(), 5.into());
        fs::write(
            source.join("plugin.json"),
            serde_json::to_vec(&candidate).unwrap(),
        )
        .unwrap();
        let target = import(&source, &data).unwrap();
        let path = data.join("profile.json");
        let mut profile = crate::Profile::load(&path).unwrap();
        let archive = data.join("plugin-recovery/example-native/42-100");
        archive_installed_package(&target, &archive, profile.plugins.get(id)).unwrap();
        let package = archive.join("package");
        let review = prepare_import(&package, &data).unwrap();
        assert_eq!(review.missing_package_recovery().unwrap().version, "1");
        assert!(review.replacement().is_none());
        assert!(import(&package, &data).is_err());
        drop(review);
        assert!(!target.exists());
        assert_eq!(crate::Profile::load(&path).unwrap(), profile);

        let stale = prepare_import(&package, &data).unwrap();
        let current = profile.plugins.get_mut(id).unwrap();
        current
            .settings
            .insert("size".into(), "incompatible".into());
        current.settings.insert("label".into(), "preserve".into());
        let current = current.clone();
        profile.save(&path).unwrap();
        assert!(stale.use_saved_settings().unwrap().commit().is_err());
        assert!(!target.exists());
        let late = prepare_import(&package, &data)
            .unwrap()
            .use_saved_settings()
            .unwrap();
        prepare_import(&package, &data).unwrap().commit().unwrap();
        // A second open review must not replace the first recovery.
        assert!(late.commit().is_err());
        let after = crate::Profile::load(&path).unwrap();
        assert!(!after.plugins[id].requested_enabled);
        assert_eq!(after.plugins[id].settings["size"], 5);
        assert_eq!(after.plugins[id].settings["label"], "preserve");
        remove_package(&package).unwrap();
        discard_recovery_metadata(&archive, true).unwrap();
        let other = recovery_folder(&data);
        let previous = fs::read(other.join("preference.json")).unwrap();
        assert_eq!(previous, serde_json::to_vec(&current).unwrap());
        discard_recovery_metadata(&other, true).unwrap();
        fs::remove_dir(other.parent().unwrap()).unwrap();
        fs::remove_dir(data.join("plugin-recovery")).unwrap();
        cleanup(&source, &data);
    }

    #[test]
    fn replacement_archive_has_the_old_pair_at_the_package_move_boundary() {
        let (source, data) = fixture();
        package(&source);
        let target = import(&source, &data).unwrap();
        let profile_path = data.join("profile.json");
        let mut profile = crate::Profile::load(&profile_path).unwrap();
        let preference = profile.plugins.get_mut("example-native").unwrap();
        preference.requested_enabled = true;
        preference.settings.insert("greeting".into(), "kept".into());
        profile.preference_or_insert("unrelated", true);
        profile.save(&profile_path).unwrap();
        let before = fs::read(&profile_path).unwrap();
        let manifest = fs::read(target.join("plugin.json")).unwrap();
        let dll = fs::read(target.join("plugin.dll")).unwrap();
        let archive = data.join("plugin-recovery/example-native/boundary");

        crate::backups::with_profile_write_lock(&profile_path, || {
            archive_installed_package(&target, &archive, profile.plugins.get("example-native"))?;
            // Stop after the old package leaves discovery, before any new profile or code.
            assert!(discover(&data).unwrap().is_empty());
            assert_eq!(
                fs::read(archive.join("package/plugin.json")).unwrap(),
                manifest
            );
            assert_eq!(fs::read(archive.join("package/plugin.dll")).unwrap(), dll);
            assert_eq!(
                fs::read(archive.join("preference.json")).unwrap(),
                serde_json::to_vec(&profile.plugins["example-native"]).unwrap(),
            );
            assert_eq!(fs::read(&profile_path).unwrap(), before);
            Ok(())
        })
        .unwrap();

        cleanup_recovery(&archive);
        cleanup(&source, &data);
    }

    #[test]
    fn replacement_archive_abandons_failed_saves_and_preserves_occupied_destinations() {
        let (source, data) = fixture();
        package(&source);
        let target = import(&source, &data).unwrap();
        let profile_path = data.join("profile.json");
        let before = fs::read(&profile_path).unwrap();
        let manifest = fs::read(target.join("plugin.json")).unwrap();
        let archive = data.join("plugin-recovery/example-native/boundary");
        let preference = crate::Preference::default();
        let mut invalid = preference.clone();
        invalid.settings.insert("constructor".into(), true.into());

        let error = archive_installed_package(&target, &archive, Some(&invalid)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!archive.exists());
        let error = archive_installed_package(&data.join("absent"), &archive, Some(&preference))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(!archive.exists());

        fs::create_dir(&archive).unwrap();
        let occupant = archive.join("preference.json");
        fs::write(&occupant, b"preserve occupant").unwrap();
        let error = archive_installed_package(&target, &archive, Some(&preference)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&occupant).unwrap(), b"preserve occupant");
        assert!(!archive.join("package").exists());
        assert_eq!(fs::read(target.join("plugin.json")).unwrap(), manifest);
        assert_eq!(fs::read(&profile_path).unwrap(), before);
        assert_eq!(discover(&data).unwrap()[0].version, "1");

        fs::remove_file(occupant).unwrap();
        fs::remove_dir(&archive).unwrap();
        fs::remove_dir(data.join("plugin-recovery/example-native")).unwrap();
        fs::remove_dir(data.join("plugin-recovery")).unwrap();
        cleanup(&source, &data);
    }

    #[cfg(windows)]
    #[test]
    fn profile_rename_failure_restores_package_after_staging() {
        use std::os::windows::fs::OpenOptionsExt;
        let (source, data) = fixture();
        package(&source);
        let target = import(&source, &data).unwrap();
        let old = fs::read(target.join("plugin.json")).unwrap();
        let old_dll = fs::read(target.join("plugin.dll")).unwrap();
        let profile = data.join("profile.json");
        let untouched = fs::read(&profile).unwrap();
        let mut next = read_manifest(&source).unwrap();
        next.version = "2".into();
        fs::write(
            source.join("plugin.json"),
            serde_json::to_vec(&next).unwrap(),
        )
        .unwrap();
        let plan = prepare_import(&source, &data).unwrap();
        // The profile can be read but Windows must refuse its replacement.
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&profile)
            .unwrap();
        assert!(plan.commit().is_err());
        drop(reader);
        assert_eq!(fs::read(&profile).unwrap(), untouched);
        assert_eq!(fs::read(target.join("plugin.json")).unwrap(), old);
        assert_eq!(fs::read(target.join("plugin.dll")).unwrap(), old_dll);
        assert_eq!(discover(&data).unwrap()[0].version, "1");
        assert_eq!(fs::read_dir(data.join("plugins")).unwrap().count(), 1);
        let archives = data.join("plugin-recovery/example-native");
        assert!(fs::read_dir(&archives).unwrap().next().is_none());
        fs::remove_dir(archives).unwrap();
        fs::remove_dir(data.join("plugin-recovery")).unwrap();
        cleanup(&source, &data);
    }

    #[test]
    fn new_and_dormant_official_ids_cannot_inherit_custom_package_consent() {
        use crate::catalog_activation::Transition;
        let (source, data) = fixture();
        package(&source);
        let installed = import(&source, &data).unwrap();
        let original = fs::read(installed.join("plugin.json")).unwrap();
        let mut next = read_manifest(&source).unwrap();
        next.version = "2".into();
        fs::write(
            source.join("plugin.json"),
            serde_json::to_vec(&next).unwrap(),
        )
        .unwrap();
        let reviewed = prepare_import(&source, &data).unwrap();
        let public = |id: &str| -> crate::Plugin {
            serde_json::from_value(serde_json::json!({
                "id": id, "description": "Fixture", "origin": "test",
                "dependencies": [], "options": [], "status": "test",
                "enabled_by_default": false
            }))
            .unwrap()
        };
        let activate = |plugins: &[crate::Plugin], version: &str| {
            Transition::prepare_version(&data, plugins, version, || Ok(None))
                .unwrap()
                .pending()
                .unwrap()
                .commit_after_health(&data)
                .unwrap();
        };
        // The catalog may claim the ID only while the normal package destination is empty.
        // Restore the old files afterward to exercise custom discovery/import reservations.
        let parked = data.join("plugins/.fixture-parked-package");
        fs::rename(&installed, &parked).unwrap();
        activate(&[public("Example-Native"), public("Other")], "1");
        fs::rename(&parked, &installed).unwrap();
        let profile = data.join("profile.json");
        let prior = fs::read(&profile).unwrap();
        assert!(reviewed.commit().is_err());
        assert!(discover(&data).is_err());
        assert!(prepare_import(&source, &data).is_err());
        activate(&[public("Other")], "2");
        assert!(discover(&data).is_err());
        assert!(prepare_import(&source, &data).is_err());
        assert_eq!(fs::read(&profile).unwrap(), prior);
        assert_eq!(fs::read(installed.join("plugin.json")).unwrap(), original);
        let activated = data.join("activated-catalog.json");
        fs::write(&activated, b"{").unwrap();
        assert!(discover(&data).is_err());
        assert!(prepare_import(&source, &data).is_err());
        fs::remove_file(activated).unwrap();
        cleanup(&source, &data);
    }

    pub(super) fn recovery_folder(data: &Path) -> PathBuf {
        let mut entries = fs::read_dir(data.join("plugin-recovery/example-native")).unwrap();
        let folder = entries.next().unwrap().unwrap().path();
        assert!(entries.next().is_none());
        folder
    }

    fn cleanup_recovery(archive: &Path) {
        remove_package(&archive.join("package")).unwrap();
        fs::remove_file(archive.join("preference.json")).unwrap();
        let id = archive.parent().unwrap();
        fs::remove_dir(archive).unwrap();
        fs::remove_dir(id).unwrap();
        fs::remove_dir(id.parent().unwrap()).unwrap();
    }
}
