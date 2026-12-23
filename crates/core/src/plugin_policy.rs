//! Immutable user-requested scope policy, shared with the public planning tools.
use crate::Plugin;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

static POLICY: OnceLock<Result<PluginPolicy, String>> = OnceLock::new();

#[derive(Deserialize)]
struct Document {
    schema: u32,
    dependency_policy: String,
    excluded: Vec<Exclusion>,
}
#[derive(Deserialize)]
struct Exclusion {
    id: String,
    reason: String,
    user_constraint: String,
    evidence: Vec<Evidence>,
}
#[derive(Deserialize)]
struct Evidence {
    source: String,
    finding: String,
}

pub struct PluginPolicy {
    excluded: BTreeSet<String>,
    reserved: BTreeSet<String>,
}

impl PluginPolicy {
    fn parse(json: &str, catalog: &[Plugin]) -> Result<Self, String> {
        let document: Document = serde_json::from_str(json)
            .map_err(|error| format!("invalid plugin exclusion policy: {error}"))?;
        if document.schema != 1 || document.dependency_policy != "reject" {
            return Err("unsupported plugin exclusion policy schema or dependency policy".into());
        }
        let by_id: BTreeMap<_, _> = catalog
            .iter()
            .map(|plugin| (plugin.id.as_str(), plugin))
            .collect();
        let reserved: BTreeSet<_> = catalog
            .iter()
            .map(|plugin| plugin.id.to_ascii_lowercase())
            .collect();
        if by_id.len() != catalog.len() || reserved.len() != catalog.len() {
            return Err("duplicate or case-colliding catalog ID in plugin exclusion policy".into());
        }
        let mut excluded = BTreeSet::new();
        for entry in document.excluded {
            if !by_id.contains_key(entry.id.as_str())
                || !excluded.insert(entry.id.to_ascii_lowercase())
                || entry.reason.trim().is_empty()
                || entry.user_constraint.trim().is_empty()
                || entry.evidence.is_empty()
                || entry
                    .evidence
                    .iter()
                    .any(|e| e.source.trim().is_empty() || e.finding.trim().is_empty())
            {
                return Err(format!(
                    "invalid or duplicate plugin exclusion: {}",
                    entry.id
                ));
            }
        }
        let policy = Self { excluded, reserved };
        for plugin in catalog {
            for dependency in plugin
                .dependencies
                .iter()
                .chain(&plugin.startup_api_requirements)
            {
                if !by_id.contains_key(dependency.as_str()) {
                    return Err(format!(
                        "missing declared dependency: {} -> {dependency}",
                        plugin.id
                    ));
                }
                if !policy.is_excluded(&plugin.id) && policy.is_excluded(dependency) {
                    return Err(format!(
                        "excluded dependency: {} -> {dependency}; explicit policy review required",
                        plugin.id
                    ));
                }
            }
        }
        Ok(policy)
    }

    pub fn is_excluded(&self, id: &str) -> bool {
        self.excluded.contains(&id.to_ascii_lowercase())
    }

    fn validate_activation(&self, plugin: &Plugin) -> Result<(), String> {
        if self.is_excluded(&plugin.id) {
            return Err(format!("plugin {} is excluded by user policy", plugin.id));
        }
        for dependency in plugin
            .dependencies
            .iter()
            .chain(&plugin.startup_api_requirements)
        {
            if self.is_excluded(dependency) {
                return Err(format!(
                    "excluded dependency: {} -> {dependency}",
                    plugin.id
                ));
            }
            if !self.reserved.contains(&dependency.to_ascii_lowercase()) {
                return Err(format!(
                    "missing declared dependency: {} -> {dependency}",
                    plugin.id
                ));
            }
        }
        Ok(())
    }
}

fn initialize_policy<C: AsRef<[Plugin]>>(
    policy: &OnceLock<Result<PluginPolicy, String>>,
    read_catalog: impl FnOnce() -> Result<C, serde_json::Error>,
) -> Result<&PluginPolicy, String> {
    policy
        .get_or_init(|| {
            let catalog = read_catalog().map_err(|e| format!("invalid policy catalog: {e}"))?;
            PluginPolicy::parse(
                include_str!("../../../catalog/plugin-exclusions.json"),
                catalog.as_ref(),
            )
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn catalog_with_policy(
    policy: &OnceLock<Result<PluginPolicy, String>>,
    read_catalog: impl FnOnce() -> Result<Vec<Plugin>, serde_json::Error>,
) -> Result<Vec<Plugin>, serde_json::Error> {
    let mut catalog = read_catalog()?;
    let policy = initialize_policy(policy, || Ok(catalog.as_slice()))
        .map_err(|error| <serde_json::Error as serde::de::Error>::custom(error))?;
    catalog.retain(|plugin| !policy.is_excluded(&plugin.id));
    Ok(catalog)
}

/// Only the embedded catalog can initialize the shared policy. Return its allocation to the
/// caller, leaving only the policy in this module.
pub(super) fn catalog() -> Result<Vec<Plugin>, serde_json::Error> {
    catalog_with_policy(&POLICY, crate::full_catalog)
}

pub fn policy() -> Result<&'static PluginPolicy, String> {
    initialize_policy(&POLICY, crate::full_catalog)
}

pub fn validate_activation(plugin: &Plugin) -> Result<(), String> {
    policy()?.validate_activation(plugin)
}

/// Applies before discovery/import or DLL loading, including case variants of skipped IDs.
pub fn validate_custom_id(id: &str) -> Result<(), String> {
    let policy = policy()?;
    if policy.reserved.contains(&id.to_ascii_lowercase()) {
        return Err(format!(
            "custom plugin ID {id} conflicts with a reserved bundled catalog entry (including exclusions)"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{catalog_with_policy, initialize_policy};
    use std::{cell::Cell, sync::OnceLock};

    #[test]
    fn catalog_first_initializes_policy_from_one_parse() {
        let policy = OnceLock::new();
        let parses = Cell::new(0);
        let parse = || {
            parses.set(parses.get() + 1);
            crate::full_catalog()
        };

        let catalog = catalog_with_policy(&policy, parse).unwrap();
        assert_eq!(parses.get(), 1);
        let policy = initialize_policy(&policy, parse).unwrap();
        assert_eq!(parses.get(), 1);
        assert!(policy.is_excluded("FakeNitro"));
        assert!(!catalog.is_empty());
        assert!(catalog.iter().all(|plugin| !policy.is_excluded(&plugin.id)));
    }

    #[test]
    fn policy_first_leaves_only_policy_for_the_next_catalog_request() {
        let cache = OnceLock::new();
        let parses = Cell::new(0);
        let parse = || {
            parses.set(parses.get() + 1);
            crate::full_catalog()
        };

        let policy = initialize_policy(&cache, parse).unwrap();
        assert_eq!(parses.get(), 1);
        let catalog = catalog_with_policy(&cache, parse).unwrap();
        assert_eq!(parses.get(), 2);
        assert!(std::ptr::eq(
            policy,
            initialize_policy(&cache, parse).unwrap()
        ));
        assert_eq!(parses.get(), 2);
        assert!(!catalog.is_empty());
        assert!(catalog.iter().all(|plugin| !policy.is_excluded(&plugin.id)));
    }

    #[test]
    fn catalog_loading_preserves_parse_and_policy_errors() {
        let cache = OnceLock::new();
        let parse_invalid_json = || serde_json::from_str::<Vec<crate::Plugin>>("[");
        assert!(
            catalog_with_policy(&cache, parse_invalid_json)
                .unwrap_err()
                .is_eof()
        );
        assert!(cache.get().is_none());
        let policy_error = initialize_policy(&cache, parse_invalid_json).err().unwrap();
        assert!(policy_error.starts_with("invalid policy catalog: "));
        assert!(
            catalog_with_policy(&cache, parse_invalid_json)
                .unwrap_err()
                .is_eof()
        );

        let cache = OnceLock::new();
        let invalid = || {
            let mut catalog = crate::full_catalog()?;
            catalog[0]
                .startup_api_requirements
                .push("missing-API".into());
            Ok(catalog)
        };
        let catalog_error = catalog_with_policy(&cache, invalid).unwrap_err();
        assert!(
            catalog_error
                .to_string()
                .contains("missing declared dependency")
        );
        let policy_error = initialize_policy(&cache, || -> Result<Vec<crate::Plugin>, _> {
            panic!("a policy failure must be cached");
        })
        .err()
        .unwrap();
        assert_eq!(policy_error, catalog_error.to_string());
    }

    #[test]
    fn saved_enable_cannot_override_exclusion_or_reserved_dependencies() {
        let full = crate::full_catalog().unwrap();
        let preference = crate::Preference {
            requested_enabled: true,
            settings: Default::default(),
            ..Default::default()
        };
        let fake = full.iter().find(|p| p.id == "FakeNitro").unwrap();
        assert!(!fake.requested_enabled(Some(&preference)));
        assert!(
            preference.requested_enabled,
            "saved preference is preserved"
        );
        assert!(!crate::catalog().unwrap().iter().any(|p| p.id == fake.id));
        assert!(
            super::validate_custom_id("fAkEnItRo")
                .unwrap_err()
                .contains("reserved")
        );
        let folder = std::env::temp_dir().join(format!(
            "embercord-excluded-manifest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&folder).unwrap();
        let manifest = serde_json::json!({"id":"fAkEnItRo", "name":"Excluded alias", "version":"1",
            "api_version":1, "architecture":"windows-x86_64", "sha256":"0".repeat(64), "license":"MIT"});
        std::fs::write(
            folder.join("plugin.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let refusal = crate::packages::read_manifest(&folder).unwrap_err();
        std::fs::remove_file(folder.join("plugin.json")).unwrap();
        std::fs::remove_dir(&folder).unwrap();
        assert!(refusal.to_string().contains("reserved"));
        let mut dependent = fake.clone();
        dependent.id = "custom-dependent".into();
        dependent.dependencies = vec!["FakeNitro".into()];
        assert!(
            super::validate_activation(&dependent)
                .unwrap_err()
                .contains("excluded dependency")
        );
        assert!(!dependent.requested_enabled(Some(&preference)));
        dependent.dependencies = vec!["missing-dependency".into()];
        assert!(
            super::validate_activation(&dependent)
                .unwrap_err()
                .contains("missing declared dependency")
        );
    }
}
