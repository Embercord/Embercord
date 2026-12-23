//! Local public-catalog defaults at the last successful activation.
//! The file contains no user choices, account IDs, plugin options or message data.
use crate::{Plugin, Profile, backups, install, packages};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const BASELINE: &str = "activated-catalog.json";
/// The launcher reports this specific early exit without reading private
/// diagnostics or assuming that a previous release was available.
pub const PACKAGE_COLLISION_EXIT: u32 = 0xEC04;
pub const PACKAGE_COLLISION: &str = "A local plugin has the same ID as a bundled plugin. Your plugin files and settings are unchanged. Use the previous compatible release if available. Ask the local plugin author for a new ID before retrying.";

#[derive(Debug)]
struct PackageCollision;
impl std::fmt::Display for PackageCollision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(PACKAGE_COLLISION)
    }
}
impl std::error::Error for PackageCollision {}

pub fn package_collision(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|e| e.is::<PackageCollision>())
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema: u32,
    defaults: BTreeMap<String, bool>,
    dormant: BTreeMap<String, bool>,
    #[serde(default)]
    version: String,
    #[serde(default)]
    additions: BTreeSet<String>,
}

fn read_baseline(root: &Path) -> io::Result<Option<Inventory>> {
    let path = root.join(BASELINE);
    install::safe_path(&path)?;
    let bytes = match crate::read_settings_bytes(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        value => value?,
    };
    let parsed = crate::platform_settings::parse_object(&bytes).map_err(crate::invalid_settings)?;
    let inventory: Inventory = serde_json::from_value(serde_json::Value::Object(parsed))?;
    if inventory.schema != 1
        || inventory.defaults.is_empty()
        || inventory
            .additions
            .iter()
            .any(|id| !inventory.defaults.contains_key(id))
        || inventory
            .dormant
            .keys()
            .any(|id| inventory.defaults.contains_key(id))
    {
        return Err(io::Error::other("unsupported activated catalog"));
    }
    Ok(Some(inventory))
}

/// Setup may be newer or older than the activated runtime. Reserve both its
/// current and dormant public identities in addition to the compiled catalog.
/// A custom DLL must never inherit an old official plugin's saved consent.
pub(crate) fn historical_ids(root: &Path) -> io::Result<BTreeSet<String>> {
    let Some(inventory) = read_baseline(root)? else {
        return Ok(BTreeSet::new());
    };
    Ok(inventory
        .defaults
        .into_keys()
        .chain(inventory.dormant.into_keys())
        .map(|id| id.to_ascii_lowercase())
        .collect())
}

/// Only public changes are staged. All saved switches take priority when
/// applying this delta, including explicit imports and dormant preferences.
pub struct Transition {
    previous: Option<Inventory>,
    incoming: Inventory,
    switches: BTreeMap<String, bool>,
    committed: AtomicBool,
}

/// The same activated version keeps its additions across restarts without a
/// per-user read marker. A new list is private to the pending transaction.
pub enum Activation {
    Current(BTreeSet<String>),
    Pending(Transition),
}

impl Activation {
    pub fn additions(&self) -> Option<&BTreeSet<String>> {
        match self {
            Self::Current(ids) => Some(ids),
            Self::Pending(t) if t.committed.load(Ordering::Acquire) => Some(&t.incoming.additions),
            _ => None,
        }
    }

    pub fn pending(&self) -> Option<&Transition> {
        match self {
            Self::Pending(t) if !t.committed.load(Ordering::Acquire) => Some(t),
            _ => None,
        }
    }
}

impl Inventory {
    fn reject_package_collision(&self, root: &Path) -> io::Result<()> {
        if packages::occupies_catalog_id(root, self.defaults.keys().map(String::as_str))? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                PackageCollision,
            ));
        }
        Ok(())
    }

    fn from_catalog(catalog: &[Plugin]) -> io::Result<Self> {
        // A formerly mandatory service is not consent for an optional feature.
        let defaults: BTreeMap<_, _> = catalog
            .iter()
            .map(|p| (p.id.clone(), !p.required && p.enabled_by_default))
            .collect();
        if defaults.len() != catalog.len() || catalog.is_empty() {
            return Err(io::Error::other("invalid activation catalog"));
        }
        Ok(Self {
            schema: 1,
            defaults,
            dormant: BTreeMap::new(),
            version: String::new(),
            additions: BTreeSet::new(),
        })
    }
}

impl Transition {
    #[cfg(test)]
    fn prepare(root: &Path, catalog: &[Plugin]) -> io::Result<Option<Self>> {
        Self::prepare_with_previous(root, catalog, || Ok(None))
    }

    #[cfg(test)]
    fn prepare_with_previous(
        root: &Path,
        catalog: &[Plugin],
        recover: impl FnOnce() -> io::Result<Option<Vec<Plugin>>>,
    ) -> io::Result<Option<Self>> {
        Ok(
            match Self::prepare_version(root, catalog, "1.0", recover)? {
                Activation::Pending(t) => Some(t),
                Activation::Current(_) => None,
            },
        )
    }

    pub fn prepare_version(
        root: &Path,
        catalog: &[Plugin],
        version: &str,
        recover: impl FnOnce() -> io::Result<Option<Vec<Plugin>>>,
    ) -> io::Result<Activation> {
        let mut incoming = Inventory::from_catalog(catalog)?;
        incoming.version = version.to_owned();
        incoming.reject_package_collision(root)?;
        let mut previous = read_baseline(root)?;
        if let Some(old) = &mut previous
            && old.version == version
            && old.defaults == incoming.defaults
        {
            let ids = std::mem::take(&mut old.additions);
            return Ok(Activation::Current(ids));
        }
        let recovered = if previous.is_none() {
            recover()?
                .map(|plugins| Inventory::from_catalog(&plugins))
                .transpose()?
        } else {
            None
        };
        let reference = previous.as_ref().or(recovered.as_ref());
        if let Some(old) = reference {
            // Remember only public defaults, never activate a removed ID as a custom package.
            incoming.dormant = old
                .defaults
                .iter()
                .chain(&old.dormant)
                .filter(|(id, _)| !incoming.defaults.contains_key(*id))
                .map(|(id, &default)| (id.clone(), default))
                .collect();
        }
        let mut switches = BTreeMap::new();
        if let Some(old) = reference {
            for plugin in catalog.iter().filter(|p| !p.required) {
                match old
                    .defaults
                    .get(&plugin.id)
                    .or_else(|| old.dormant.get(&plugin.id))
                {
                    None => {
                        switches.insert(plugin.id.clone(), false);
                        if !plugin.hidden
                            && !plugin
                                .source
                                .as_deref()
                                .is_some_and(|s| s.starts_with("plugins/_api/"))
                        {
                            incoming.additions.insert(plugin.id.clone());
                        }
                    }
                    Some(&was) if was != plugin.enabled_by_default => {
                        switches.insert(plugin.id.clone(), was);
                    }
                    _ => {}
                }
            }
        }
        Ok(Activation::Pending(Self {
            previous,
            incoming,
            switches,
            committed: AtomicBool::new(false),
        }))
    }

    pub fn apply(&self, profile: &mut Profile) {
        for (id, &enabled) in &self.switches {
            profile.preference_or_insert(id, enabled);
        }
    }

    /// Call only after independently establishing a healthy installed release.
    /// Never replace a newer snapshot. Commit the switches first so interruption
    /// before the inventory rename leaves the same idempotent transition pending.
    pub fn commit_after_health(&self, root: &Path) -> io::Result<()> {
        let path = root.join("profile.json");
        install::safe_path(&path)?;
        backups::with_profile_write_lock(&path, || {
            if read_baseline(root)? != self.previous {
                return Err(io::Error::other("activated catalog changed"));
            }
            // Package import uses the same profile write lock. Recheck before writing either
            // the settings or catalog record if a package appeared after preparation.
            self.incoming.reject_package_collision(root)?;
            let mut profile = Profile::load(&path)?;
            let old_len = profile.plugins.len();
            self.apply(&mut profile);
            if profile.plugins.len() != old_len {
                backups::write_export(&path, &profile.to_private_bytes()?)?;
            }
            backups::write_export(&root.join(BASELINE), &serde_json::to_vec(&self.incoming)?)
        })?;
        self.committed.store(true, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "embercord-catalog-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            for file in ["profile.json", ".profile.json.embercord-lock", BASELINE] {
                let _ = fs::remove_file(self.0.join(file));
            }
            fs::remove_dir(&self.0).unwrap();
        }
    }
    fn plugin(id: &str, enabled_by_default: bool) -> Plugin {
        serde_json::from_value(serde_json::json!({
            "id": id, "description": "Fixture", "origin": "test",
            "dependencies": [], "options": [], "status": "test",
            "enabled_by_default": enabled_by_default
        }))
        .unwrap()
    }
    struct LocalPackage<'a> {
        root: &'a Fixture,
        path: PathBuf,
    }

    impl<'a> LocalPackage<'a> {
        fn new(root: &'a Fixture, relative: &str) -> Self {
            let path = root.0.join(relative);
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("plugin.json"), b"older manifest fixture").unwrap();
            fs::write(path.join("plugin.dll"), b"inert package bytes").unwrap();
            Self { root, path }
        }

        fn assert_preserved(&self) {
            assert_eq!(
                fs::read(self.path.join("plugin.json")).unwrap(),
                b"older manifest fixture"
            );
            assert_eq!(
                fs::read(self.path.join("plugin.dll")).unwrap(),
                b"inert package bytes"
            );
        }
    }

    impl Drop for LocalPackage<'_> {
        fn drop(&mut self) {
            fs::remove_file(self.path.join("plugin.json")).unwrap();
            fs::remove_file(self.path.join("plugin.dll")).unwrap();
            for path in self
                .path
                .ancestors()
                .take_while(|path| *path != self.root.0.as_path())
            {
                fs::remove_dir(path).unwrap();
            }
        }
    }

    fn record(root: &Fixture, catalog: &[Plugin], version: &str) {
        Transition::prepare_version(&root.0, catalog, version, || Ok(None))
            .unwrap()
            .pending()
            .unwrap()
            .commit_after_health(&root.0)
            .unwrap();
    }

    #[test]
    fn catalog_collision_rejects_case_folded_claim_without_changing_saved_data() {
        let root = Fixture::new();
        let working = [plugin("Working", false)];
        record(&root, &working, "1.0");
        let baseline = root.0.join(BASELINE);
        let before = fs::read(&baseline).unwrap();
        let path = root.0.join("profile.json");
        let mut profile = Profile::default();
        crate::import_vencord_bytes(
            br#"{"plugins":{"future-native":{"enabled":true,"color":"red"}}}"#,
            &mut profile,
        )
        .unwrap();
        profile.save(&path).unwrap();
        let preferences = fs::read(&path).unwrap();
        let package = LocalPackage::new(&root, "plugins/future-native");

        let incoming = [plugin("Working", false), plugin("Future-Native", true)];
        let error = Transition::prepare_version(&root.0, &incoming, "2.0", || Ok(None))
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(error.to_string(), PACKAGE_COLLISION);
        assert!(package_collision(&error));
        assert!(!package_collision(&io::ErrorKind::AlreadyExists.into()));
        assert_eq!(fs::read(&baseline).unwrap(), before);
        assert_eq!(fs::read(&path).unwrap(), preferences);
        package.assert_preserved();
        assert!(matches!(
            Transition::prepare_version(&root.0, &working, "1.0", || unreachable!()).unwrap(),
            Activation::Current(_),
        ));
    }

    #[test]
    fn catalog_collision_rechecks_late_package_before_writing_either_file() {
        let root = Fixture::new();
        record(&root, &[plugin("Working", false)], "1.0");
        let baseline = root.0.join(BASELINE);
        let before = fs::read(&baseline).unwrap();
        let incoming = [
            plugin("Working", false),
            plugin("later-native", true),
            plugin("New", true),
        ];
        let plan = Transition::prepare_version(&root.0, &incoming, "2.0", || Ok(None)).unwrap();
        let path = root.0.join("profile.json");
        let mut profile = Profile::default();
        profile.preference_or_insert("later-native", false);
        profile.save(&path).unwrap();
        let preferences = fs::read(&path).unwrap();
        let package = LocalPackage::new(&root, "plugins/later-native");

        let error = plan
            .pending()
            .unwrap()
            .commit_after_health(&root.0)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(plan.pending().is_some() && plan.additions().is_none());
        assert_eq!(fs::read(&baseline).unwrap(), before);
        assert_eq!(fs::read(&path).unwrap(), preferences);
        package.assert_preserved();
    }

    #[test]
    fn catalog_collision_allows_imported_choices_and_archives_but_checks_dormant_return() {
        let root = Fixture::new();
        let previous = [plugin("Working", false), plugin("Return-Native", false)];
        record(&root, &previous, "1.0");
        record(&root, &[plugin("Working", false)], "2.0");
        assert!(historical_ids(&root.0).unwrap().contains("return-native"));

        let path = root.0.join("profile.json");
        let mut profile = Profile::default();
        crate::import_vencord_bytes(
            br#"{"plugins":{"Return-Native":{"enabled":true,"color":"blue"}}}"#,
            &mut profile,
        )
        .unwrap();
        profile.save(&path).unwrap();
        let preferences = fs::read(&path).unwrap();
        let archived = LocalPackage::new(&root, "plugin-recovery/return-native/older/package");
        {
            let active = LocalPackage::new(&root, "plugins/return-native");
            let error = Transition::prepare_version(&root.0, &previous, "1.0", || Ok(None))
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
            active.assert_preserved();
        }

        let rollback = Transition::prepare_version(&root.0, &previous, "1.0", || Ok(None)).unwrap();
        let transition = rollback.pending().unwrap();
        let mut preview = Profile::load_existing(&path).unwrap();
        transition.apply(&mut preview);
        assert!(preview.plugins["Return-Native"].requested_enabled);
        assert_eq!(preview.plugins["Return-Native"].settings["color"], "blue");
        transition.commit_after_health(&root.0).unwrap();
        assert_eq!(fs::read(&path).unwrap(), preferences);
        archived.assert_preserved();
    }

    #[test]
    fn additions_wait_for_health_and_retain_imported_inherited_and_dormant_choices() {
        let root = Fixture::new();
        let path = root.0.join("profile.json");
        let baseline = root.0.join(BASELINE);
        let first = [
            plugin("A", true),
            plugin("B", false),
            plugin("Removed", true),
        ];
        let fresh = Transition::prepare(&root.0, &first).unwrap().unwrap();
        let mut profile = Profile::default();
        fresh.apply(&mut profile);
        assert!(profile.plugins.is_empty());
        assert!(!baseline.exists());
        fresh.commit_after_health(&root.0).unwrap();
        assert!(!path.exists());
        assert!(Transition::prepare(&root.0, &first).unwrap().is_none());
        crate::import_vencord_bytes(br#"{"plugins":{"OptIn":{"enabled":true},"OptionsOnly":{"color":"red"},"ExplicitOff":{"enabled":false}}}"#, &mut profile).unwrap();
        profile.save(&path).unwrap();
        let mut required = plugin("Service", true);
        required.required = true;
        let incoming = [
            plugin("A", false),
            plugin("B", true),
            plugin("Added", true),
            plugin("OptIn", false),
            plugin("OptionsOnly", true),
            plugin("ExplicitOff", true),
            required,
        ];
        let old_profile = fs::read(&path).unwrap();
        let old_catalog = fs::read(&baseline).unwrap();
        let update = Transition::prepare(&root.0, &incoming).unwrap().unwrap();
        let mut preview = profile.clone();
        update.apply(&mut preview);
        for id in ["A", "OptIn"] {
            assert!(preview.plugins[id].requested_enabled);
        }
        for id in ["B", "Added", "OptionsOnly", "ExplicitOff"] {
            assert!(!preview.plugins[id].requested_enabled);
        }
        assert_eq!(preview.plugins["OptionsOnly"].settings["color"], "red");
        assert!(!preview.plugins.contains_key("Removed"));
        assert!(!preview.plugins.contains_key("Service"));
        assert_eq!(fs::read(&path).unwrap(), old_profile);
        assert_eq!(fs::read(&baseline).unwrap(), old_catalog);
        // A failed launch leaves the old baseline. A fresh attempt starts from it.
        let retry = Transition::prepare(&root.0, &incoming).unwrap().unwrap();
        retry.commit_after_health(&root.0).unwrap();
        assert_eq!(Profile::load_existing(&path).unwrap(), preview);
        assert!(update.commit_after_health(&root.0).is_err());
        assert!(!fs::read_to_string(&baseline).unwrap().contains("color"));
        let rollback = Transition::prepare(&root.0, &first).unwrap().unwrap();
        rollback.commit_after_health(&root.0).unwrap();
        let mut rolled = Profile::load_existing(&path).unwrap();
        assert!(!rolled.plugins["Added"].requested_enabled);
        assert!(!rolled.plugins.contains_key("Removed"));
        rolled.plugins.get_mut("Added").unwrap().requested_enabled = true;
        rolled.save(&path).unwrap();
        Transition::prepare(&root.0, &incoming)
            .unwrap()
            .unwrap()
            .commit_after_health(&root.0)
            .unwrap();
        let final_profile = Profile::load_existing(&path).unwrap();
        assert!(final_profile.plugins["Added"].requested_enabled);
        assert!(!final_profile.plugins["ExplicitOff"].requested_enabled);
    }

    #[test]
    fn additions_appear_only_after_health_and_expire_on_a_different_version() {
        let root = Fixture::new();
        let one = [plugin("First", true)];
        let first = Transition::prepare_version(&root.0, &one, "1.0", || Ok(None)).unwrap();
        assert!(first.additions().is_none());
        first
            .pending()
            .unwrap()
            .commit_after_health(&root.0)
            .unwrap();
        assert!(first.additions().unwrap().is_empty());
        let mut api = plugin("ExtraAPI", false);
        api.source = Some("plugins/_api/extra.ts".into());
        let mut hidden = plugin("Hidden", true);
        hidden.hidden = true;
        let mut service = plugin("Core", true);
        service.required = true;
        let four = [
            plugin("First", true),
            plugin("Visible", true),
            hidden,
            api,
            service,
        ];
        let plan = |version| {
            Transition::prepare_version(&root.0, &four, version, || unreachable!()).unwrap()
        };
        let update = plan("4.0");
        assert!(update.additions().is_none());
        assert!(plan("4.0").additions().is_none());
        update
            .pending()
            .unwrap()
            .commit_after_health(&root.0)
            .unwrap();
        assert!(update.pending().is_none());
        let ids = BTreeSet::from(["Visible".to_string()]);
        assert_eq!(update.additions(), Some(&ids));
        let restart = plan("4.0");
        assert!(restart.pending().is_none());
        assert_eq!(restart.additions(), Some(&ids));
        let next = plan("4.1");
        next.pending()
            .unwrap()
            .commit_after_health(&root.0)
            .unwrap();
        assert!(next.additions().unwrap().is_empty());
        assert!(
            !Profile::load(&root.0.join("profile.json")).unwrap().plugins["Visible"]
                .requested_enabled
        );
    }

    #[test]
    fn missing_inventory_uses_verified_public_defaults_only_once() {
        let root = Fixture::new();
        let incoming = [
            plugin("Inherited", false),
            plugin("Added", true),
            plugin("Service", true),
        ];
        let mut service = plugin("Service", true);
        service.required = true;
        let plan = Transition::prepare_with_previous(&root.0, &incoming, || {
            Ok(Some(vec![plugin("Inherited", true), service]))
        })
        .unwrap()
        .unwrap();
        let mut p = Profile::default();
        plan.apply(&mut p);
        assert!(p.plugins["Inherited"].requested_enabled);
        assert!(!p.plugins["Added"].requested_enabled);
        assert!(!p.plugins["Service"].requested_enabled);
        plan.commit_after_health(&root.0).unwrap();
        assert!(
            Transition::prepare_with_previous(&root.0, &incoming, || {
                panic!("normal startup must not read the previous package")
            })
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn retry_merges_only_missing_switches_and_refuses_damaged_state() {
        let root = Fixture::new();
        let initial = [plugin("Initial", true)];
        Transition::prepare(&root.0, &initial)
            .unwrap()
            .unwrap()
            .commit_after_health(&root.0)
            .unwrap();
        let baseline = root.0.join(BASELINE);
        let path = root.0.join("profile.json");
        let first = fs::read(&baseline).unwrap();
        let update = [plugin("Initial", true), plugin("New", true)];
        let pending = Transition::prepare(&root.0, &update).unwrap().unwrap();
        fs::write(&path, b"broken").unwrap();
        assert!(pending.commit_after_health(&root.0).is_err());
        assert_eq!(fs::read(&baseline).unwrap(), first);
        assert_eq!(fs::read(&path).unwrap(), b"broken");
        let mut newer = Profile::default();
        newer.preference_or_insert("New", true);
        newer.save(&path).unwrap();
        pending.commit_after_health(&root.0).unwrap();
        assert_eq!(Profile::load_existing(&path).unwrap(), newer);
        fs::write(&baseline, b"{}").unwrap();
        assert!(Transition::prepare(&root.0, &update).is_err());
    }
}
