//! Optional preparation of dependency order from an authenticated release catalog.

use crate::{
    backups::{private_data_snapshot, update_private_record},
    install::sha256,
    release_auth::Keyring,
    release_manifest::{HostContext, LocalMember},
    release_store::{ReleaseRef, reference},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};

const REVISION: u32 = 1;
const MAX_CATALOG_BYTES: usize = 4 * 1024 * 1024;
const MAX_PLUGINS: usize = 4096;
const MAX_EDGES: usize = 32_768;
// Keep active, pending and last working entries in one bounded atomic record.
const MAX_PLANS: usize = 3;
const MAX_RECORD_BYTES: usize = MAX_PLANS * 32 * 1024;

#[derive(Deserialize)]
struct CatalogRow {
    id: String,
    dependencies: Vec<String>,
    #[serde(default)]
    startup_api_requirements: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    identity: String,
    catalog: String,
    order: Vec<usize>,
}

fn identity(release: &ReleaseRef, host: &HostContext<'_>, catalog: &[u8]) -> Option<String> {
    let bytes = serde_json::to_vec(&(
        REVISION,
        release,
        sha256(catalog),
        host.phoenix_build_id,
        host.phoenix_executable_sha256,
        host.bootstrap,
        host.protocol,
        host.channel,
        host.platform,
        host.runtime_abi,
        host.package_abi,
        host.catalog_schema,
        host.settings_schema,
        host.development_build,
    ))
    .ok()?;
    Some(sha256(&bytes))
}

fn prerequisites(catalog: &[u8]) -> Option<Vec<Vec<usize>>> {
    let rows: Vec<CatalogRow> = serde_json::from_slice(catalog).ok()?;
    if rows.len() > MAX_PLUGINS {
        return None;
    }
    let by_id: BTreeMap<_, _> = rows
        .iter()
        .enumerate()
        .map(|(index, row)| (row.id.as_str(), index))
        .collect();
    if by_id.len() != rows.len() || by_id.contains_key("") {
        return None;
    }
    let mut remaining = MAX_EDGES;
    rows.iter()
        .map(|row| {
            remaining = remaining.checked_sub(row.dependencies.len())?;
            remaining = remaining.checked_sub(row.startup_api_requirements.len())?;
            row.dependencies
                .iter()
                .chain(&row.startup_api_requirements)
                .map(|id| by_id.get(id.as_str()).copied())
                .collect()
        })
        .collect()
}

/// Verify that each source row occurs exactly once and only after all of its providers.
/// Order by dependency depth and then source row so equivalent traversals give identical results.
fn validate_order(dependencies: &[Vec<usize>], order: &[usize]) -> Option<()> {
    if order.len() != dependencies.len() {
        return None;
    }
    let mut depths = vec![None::<usize>; dependencies.len()];
    let mut previous = None;
    for &index in order {
        if depths.get(index)?.is_some() {
            return None;
        }
        let mut depth = 0;
        for &provider in &dependencies[index] {
            depth = depth.max(depths[provider]? + 1);
        }
        let key = (depth, index);
        if previous.is_some_and(|earlier| earlier >= key) {
            return None;
        }
        depths[index] = Some(depth);
        previous = Some(key);
    }
    Some(())
}

fn compute_order(dependencies: &[Vec<usize>]) -> Option<Vec<usize>> {
    let mut remaining = dependencies.iter().map(Vec::len).collect::<Vec<_>>();
    let mut receivers = vec![Vec::new(); dependencies.len()];
    let mut ready = Vec::new();
    for (index, providers) in dependencies.iter().enumerate() {
        if providers.is_empty() {
            ready.push(index);
        }
        for &provider in providers {
            receivers[provider].push(index);
        }
    }
    let mut depths = vec![0; dependencies.len()];
    let mut order = Vec::with_capacity(dependencies.len());
    while let Some(index) = ready.pop() {
        order.push(index);
        for &receiver in &receivers[index] {
            depths[receiver] = depths[receiver].max(depths[index] + 1);
            remaining[receiver] -= 1;
            if remaining[receiver] == 0 {
                ready.push(receiver);
            }
        }
    }
    if order.len() != dependencies.len() {
        return None;
    }
    order.sort_unstable_by_key(|&index| (depths[index], index));
    Some(order)
}

fn records(bytes: &[u8]) -> Option<Vec<Record>> {
    let plans: Vec<Record> = serde_json::from_slice(bytes).ok()?;
    (plans.len() <= MAX_PLANS).then_some(plans)
}

fn updated(previous: Option<&[u8]>, fresh: Record) -> Option<Vec<u8>> {
    let mut plans = previous.and_then(records).unwrap_or_default();
    plans.retain(|entry| entry.identity != fresh.identity);
    plans.truncate(MAX_PLANS - 1);
    plans.insert(0, fresh);
    let bytes = serde_json::to_vec(&plans).ok()?;
    (bytes.len() <= MAX_RECORD_BYTES).then_some(bytes)
}

fn prepare(catalog: &[u8], key: &str, previous: Option<&[u8]>) -> Option<(Vec<usize>, bool)> {
    let dependencies = prerequisites(catalog)?;
    if let Some(record) = previous
        .and_then(records)
        .and_then(|plans| plans.into_iter().find(|r| r.identity == key))
        && record.catalog == sha256(catalog)
        && validate_order(&dependencies, &record.order).is_some()
    {
        return Some((record.order, true));
    }
    compute_order(&dependencies).map(|order| (order, false))
}

/// Desktop runs in a separate process. Only reuse the canonical traversal,
/// never a decision about trust, service availability, or user preferences.
/// Validate against the actual compiled catalog even if the file changed
/// between launcher selection and the first settings read.
pub(crate) fn desktop_order(catalog: &[u8]) -> Option<Vec<usize>> {
    if cfg!(any(test, feature = "official-ui-fixture")) {
        return None;
    }
    let bytes = private_data_snapshot(&record_path()?, MAX_RECORD_BYTES).ok()??;
    order_for_catalog(catalog, &bytes)
}

fn order_for_catalog(catalog: &[u8], bytes: &[u8]) -> Option<Vec<usize>> {
    let digest = sha256(catalog);
    let record = records(bytes)?.into_iter().find(|r| r.catalog == digest)?;
    validate_order(&prerequisites(catalog)?, &record.order)?;
    Some(record.order)
}

fn cache_path(host: &HostContext<'_>) -> Option<PathBuf> {
    if cfg!(any(test, feature = "official-ui-fixture")) || host.development_build {
        return None;
    }
    record_path()
}

fn record_path() -> Option<PathBuf> {
    Some(
        crate::data_directory()
            .ok()?
            .join("compatibility")
            .join("catalog-plan.json"),
    )
}

/// The caller supplies the already verified manifest identity, host and signed members. Row
/// indices are relative to that exact catalog. A hit independently checks every edge and row.
/// Persistence is best-effort and available only for production-authenticated inputs.
pub(crate) fn lookup_or_precompute(
    envelope: &[u8],
    release: &ReleaseRef,
    host: &HostContext<'_>,
    members: &[LocalMember<'_>],
    persist: bool,
) -> Option<(Vec<usize>, bool)> {
    let catalog = members
        .iter()
        .find(|member| member.name == "catalog.json")?
        .bytes;
    if catalog.len() > MAX_CATALOG_BYTES {
        return None;
    }
    let key = identity(release, host, catalog)?;
    let path = cache_path(host);
    let previous = path
        .as_ref()
        .and_then(|path| private_data_snapshot(path, MAX_RECORD_BYTES).ok());
    let (order, warm) = prepare(
        catalog,
        &key,
        previous.as_ref().and_then(|bytes| bytes.as_deref()),
    )?;
    if persist
        && !warm
        && let (Some(path), Some(previous)) = (path, previous)
        && Keyring::production()
            .verify(envelope)
            .is_ok_and(|manifest| reference(&manifest) == *release)
        && let Some(bytes) = updated(
            previous.as_deref(),
            Record {
                identity: key,
                catalog: sha256(catalog),
                order: order.clone(),
            },
        )
    {
        let _ = update_private_record(&path, MAX_RECORD_BYTES, |current| {
            // A concurrent preparation may have already published a different release's plan.
            Ok(((current == previous.as_deref()).then_some(bytes), ()))
        });
    }
    Some((order, warm))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release_manifest::{Channel, ReleaseMetadata, Version};

    const CATALOG: &[u8] = br#"[
        {"id":"Consumer","dependencies":["Dependency"],"startup_api_requirements":["Api"]},
        {"id":"Dependency","dependencies":["Leaf"]},
        {"id":"Api","dependencies":[]},
        {"id":"Leaf","dependencies":[]}
    ]"#;

    fn record(identity: &str, order: Vec<usize>) -> Vec<u8> {
        updated(
            None,
            Record {
                identity: identity.into(),
                catalog: sha256(CATALOG),
                order,
            },
        )
        .unwrap()
    }

    #[test]
    fn cold_and_warm_match_the_signed_catalog_order() {
        let expected = vec![2, 3, 1, 0];
        assert_eq!(
            prepare(CATALOG, "key", None),
            Some((expected.clone(), false))
        );
        let previous = record("key", expected.clone());
        assert_eq!(
            prepare(CATALOG, "key", Some(&previous)),
            Some((expected, true))
        );

        let shipped = include_bytes!("../../../catalog/experimental/plugins.json");
        let (order, warm) = prepare(shipped, "shipped", None).unwrap();
        assert!(!warm);
        let rows: Vec<CatalogRow> = serde_json::from_slice(shipped).unwrap();
        assert_eq!(order.len(), rows.len());
        let position = |id| {
            order
                .iter()
                .position(|&index| rows[index].id == id)
                .unwrap()
        };
        assert!(position("CommandsAPI") < position("LinkInspector"));
        assert!(position("UserSettingsAPI") < position("GameActivityToggle"));
        let previous = updated(
            None,
            Record {
                identity: "shipped".into(),
                catalog: sha256(shipped),
                order: order.clone(),
            },
        )
        .unwrap();
        assert_eq!(order_for_catalog(shipped, &previous), Some(order.clone()));
        assert!(order_for_catalog(CATALOG, &previous).is_none());
        assert!(order_for_catalog(CATALOG, &record("key", vec![3, 0, 1, 2])).is_none());
        assert_eq!(
            prepare(shipped, "shipped", Some(&previous)),
            Some((order, true))
        );
    }

    #[test]
    fn staging_does_not_evict_the_current_or_recovery_plan() {
        let mut bytes = vec![];
        for key in ["older", "recovery", "active", "pending", "pending"] {
            bytes = updated(
                Some(&bytes),
                Record {
                    identity: key.into(),
                    catalog: sha256(CATALOG),
                    order: vec![2, 3, 1, 0],
                },
            )
            .unwrap();
        }
        assert_eq!(records(&bytes).unwrap().len(), MAX_PLANS);
        for key in ["recovery", "active", "pending"] {
            assert!(prepare(CATALOG, key, Some(&bytes)).unwrap().1);
        }
        assert!(!prepare(CATALOG, "older", Some(&bytes)).unwrap().1);
    }

    #[test]
    fn stale_corrupt_and_modified_records_take_the_full_path() {
        let expected = vec![2, 3, 1, 0];
        for bytes in [
            record("old", expected.clone()),
            record("key", vec![0, 1, 2, 3]),
            record("key", vec![3, 2, 1, 0]),
            record("key", vec![2, 3, 1, 1]),
            record("key", vec![2, 3, 1, usize::MAX]),
            b"broken".to_vec(),
        ] {
            assert_eq!(
                prepare(CATALOG, "key", Some(&bytes)),
                Some((expected.clone(), false)),
            );
        }
        let cycle = br#"[{"id":"Api","dependencies":[],"startup_api_requirements":["Api"]}]"#;
        let missing =
            br#"[{"id":"Consumer","dependencies":[],"startup_api_requirements":["Api"]}]"#;
        let previous = record("key", vec![0]);
        assert_eq!(prepare(cycle, "key", Some(&previous)), None);
        assert_eq!(prepare(missing, "key", Some(&previous)), None);
    }

    #[test]
    fn release_catalog_and_host_changes_invalidate_an_existing_plan() {
        let version = Version {
            major: 1,
            minor: 0,
            patch: 0,
        };
        let mut release = ReleaseRef {
            metadata: ReleaseMetadata {
                release_id: "release".into(),
                channel: Channel::Stable,
                sequence: 1,
                version,
                settings_read_min: 1,
                settings_read_max: 1,
                settings_write: 1,
            },
            manifest_sha256: "manifest".into(),
        };
        let mut host = HostContext {
            bootstrap: version,
            protocol: 1,
            channel: Channel::Stable,
            platform: "windows-x86_64",
            runtime_abi: 1,
            package_abi: 1,
            catalog_schema: 1,
            settings_schema: 1,
            phoenix_build_id: "build",
            phoenix_executable_sha256: "executable",
            now: 1,
            development_build: false,
            installed: None,
        };
        let initial = identity(&release, &host, CATALOG).unwrap();
        let previous = record(&initial, vec![2, 3, 1, 0]);
        host.now += 1;
        assert_eq!(identity(&release, &host, CATALOG).unwrap(), initial);
        host.phoenix_executable_sha256 = "updated executable";
        let changed_host = identity(&release, &host, CATALOG).unwrap();
        assert_ne!(changed_host, initial);
        assert_eq!(
            prepare(CATALOG, &changed_host, Some(&previous)),
            Some((vec![2, 3, 1, 0], false))
        );

        host.phoenix_executable_sha256 = "executable";
        assert_ne!(identity(&release, &host, b"[]").unwrap(), initial);
        release.manifest_sha256 = "updated manifest".into();
        assert_ne!(identity(&release, &host, CATALOG).unwrap(), initial);
    }
}
