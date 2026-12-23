use crate::{Plugin, plugin_policy};
use std::collections::{BTreeMap, BTreeSet};

const PUBLIC_IDS: [&str; 16] = [
    "LinkInspector",
    "AlwaysExpandRoles",
    "NoF1",
    "NoTypingAnimation",
    "MessageClickActions",
    "NoReplyMention",
    "ImageZoom",
    "GameActivityToggle",
    "SendTimestamps",
    "RelationshipNotifier",
    "VoiceChatDoubleClick",
    "ReadAllNotificationsButton",
    "ServerInfo",
    "FixImagesQuality",
    "PinDMs",
    "NoTrack",
];

const CATALOG: &[u8] = include_bytes!("../../../catalog/experimental/plugins.json");

/// Load the runtime catalog with its independently verified traversal, when available.
/// The catalog's display order and the user's saved choices are never changed.
pub fn experimental_startup_catalog() -> Result<(Vec<Plugin>, Option<Vec<usize>>), serde_json::Error> {
    let plugins = experimental_catalog()?;
    Ok((plugins, crate::compatibility_plan::desktop_order(CATALOG)))
}

/// The public Experimental catalog and its hidden API dependencies.
pub fn experimental_catalog() -> Result<Vec<Plugin>, serde_json::Error> {
    let plugins = serde_json::from_slice::<Vec<Plugin>>(CATALOG)?;
    validate(&plugins).map_err(<serde_json::Error as serde::de::Error>::custom)?;
    Ok(plugins)
}

fn validate(plugins: &[Plugin]) -> Result<(), String> {
    let by_id: BTreeMap<_, _> = plugins
        .iter()
        .map(|plugin| (plugin.id.as_str(), plugin))
        .collect();
    if by_id.len() != plugins.len() {
        return Err("duplicate plugin ID in the Experimental catalog".into());
    }
    let visible: BTreeSet<_> = plugins
        .iter()
        .filter(|plugin| !plugin.hidden)
        .map(|plugin| plugin.id.as_str())
        .collect();
    if visible != BTreeSet::from(PUBLIC_IDS) {
        return Err("incorrect public plugin IDs in the Experimental catalog".into());
    }

    let mut pending = PUBLIC_IDS.to_vec();
    let mut reached = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !reached.insert(id) {
            continue;
        }
        let plugin = by_id[id];
        plugin_policy::validate_activation(plugin)?;
        for dependency in plugin
            .dependencies
            .iter()
            .chain(&plugin.startup_api_requirements)
        {
            let provider = by_id
                .get(dependency.as_str())
                .ok_or_else(|| format!("missing Experimental dependency: {id} -> {dependency}"))?;
            if !provider.hidden
                || !provider
                    .source
                    .as_deref()
                    .is_some_and(|source| source.starts_with("plugins/_api/"))
            {
                return Err(format!(
                    "Experimental dependency must be an internal API: {id} -> {dependency}"
                ));
            }
            pending.push(dependency.as_str());
        }
    }
    if reached.len() != plugins.len() {
        return Err("unreferenced plugin in the Experimental catalog".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_catalog_matches_the_release_ids_and_inventory() {
        let shipped = experimental_catalog().unwrap();
        let visible: Vec<_> = shipped
            .iter()
            .filter(|plugin| !plugin.hidden)
            .map(|plugin| plugin.id.as_str())
            .collect();
        assert_eq!(visible, PUBLIC_IDS);
        assert_eq!(shipped.iter().filter(|plugin| plugin.hidden).count(), 6);

        let inventory: BTreeMap<_, _> = crate::catalog()
            .unwrap()
            .into_iter()
            .map(|plugin| (plugin.id.clone(), plugin))
            .collect();
        for plugin in shipped {
            let mut expected = inventory[&plugin.id].clone();
            if expected
                .source
                .as_deref()
                .is_some_and(|source| source.starts_with("plugins/_api/"))
            {
                expected.hidden = true;
            }
            if plugin.id == "MessageClickActions" {
                expected.description =
                    "Double-click your own message to edit it or another message to reply.".into();
                let original_option_count = expected.options.len();
                expected
                    .options
                    .retain(|option| option.key != "enableDeleteOnClick");
                assert_eq!(expected.options.len() + 1, original_option_count);
            }
            assert_eq!(
                serde_json::to_value(&plugin).unwrap(),
                serde_json::to_value(expected).unwrap(),
                "{}",
                plugin.id,
            );
        }
    }

    #[test]
    fn rejects_dependencies_missing_from_the_release_or_excluded_by_policy() {
        let mut shipped = experimental_catalog().unwrap();
        shipped.retain(|plugin| plugin.id != "CommandsAPI");
        assert!(
            validate(&shipped)
                .unwrap_err()
                .contains("LinkInspector -> CommandsAPI")
        );

        let link_inspector = shipped
            .iter_mut()
            .find(|plugin| plugin.id == "LinkInspector")
            .unwrap();
        link_inspector.startup_api_requirements = vec!["FakeNitro".into()];
        assert!(
            validate(&shipped)
                .unwrap_err()
                .contains("excluded dependency: LinkInspector -> FakeNitro")
        );
    }

    #[test]
    fn rejects_unreferenced_or_non_api_entries_even_when_hidden() {
        let mut shipped = experimental_catalog().unwrap();
        let mut deferred = crate::catalog()
            .unwrap()
            .into_iter()
            .find(|plugin| plugin.id == "MessageLogger")
            .unwrap();
        deferred.hidden = true;
        shipped.push(deferred);
        assert!(
            validate(&shipped)
                .unwrap_err()
                .contains("unreferenced plugin")
        );

        let link_inspector = shipped
            .iter_mut()
            .find(|plugin| plugin.id == "LinkInspector")
            .unwrap();
        link_inspector.dependencies.push("MessageLogger".into());
        assert!(
            validate(&shipped)
                .unwrap_err()
                .contains("must be an internal API")
        );
    }
}
