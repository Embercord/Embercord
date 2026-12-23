//! Source-ordered plugin rename semantics, independent of preferences and native ABI.
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Deserialize)]
pub struct Migration {
    pub new_name: String,
    pub old_names: Vec<String>,
    pub source: String,
    pub line: usize,
}

#[derive(Debug, Deserialize)]
pub struct Catalog {
    pub schema: u32,
    pub migrations: Vec<Migration>,
}

pub fn catalog() -> Result<Catalog, String> {
    let catalog: Catalog =
        serde_json::from_str(include_str!("../../../catalog/plugin-migrations.json"))
            .map_err(|error| error.to_string())?;
    validate(&catalog)?;
    Ok(catalog)
}

pub fn validate(catalog: &Catalog) -> Result<(), String> {
    if catalog.schema != 1 {
        return Err("unsupported plugin migration schema".into());
    }
    let mut names = BTreeSet::new();
    for rule in &catalog.migrations {
        if rule.old_names.is_empty() || rule.source.is_empty() || rule.line == 0 {
            return Err("plugin migration lacks aliases/source evidence".into());
        }
        for name in std::iter::once(&rule.new_name).chain(&rule.old_names) {
            if name.is_empty() || !names.insert(name) {
                return Err("overlapping plugin migration requires source-order review".into());
            }
        }
    }
    Ok(())
}

/// Presence, rather than truthiness, determines precedence. Move the first
/// present old entry as a whole, delete only that old key, then stop this rule.
/// Unselected aliases remain exactly as in Settings.ts::migratePluginSettings.
pub fn apply<T>(plugins: &mut BTreeMap<String, T>, rules: &[Migration]) -> usize {
    let mut moved = 0;
    for rule in rules {
        if plugins.contains_key(&rule.new_name) {
            continue;
        }
        for old_name in &rule.old_names {
            if let Some(value) = plugins.remove(old_name) {
                plugins.insert(rule.new_name.clone(), value);
                moved += 1;
                break;
            }
        }
    }
    moved
}

/// Normalize either an incoming map before merging, or a loaded saved map.
/// Callers retain their existing import-versus-saved conflict policy.
pub fn migrate<T>(plugins: &mut BTreeMap<String, T>) -> Result<usize, String> {
    let catalog = catalog()?;
    Ok(apply(plugins, &catalog.migrations))
}
