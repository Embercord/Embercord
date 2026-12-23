//! Build-local compatibility metadata for the full Experimental profile.
//! The compiled description is inert. Nothing in it grants a service pass.
//! The ordinary runtime performs UI discovery, live validation, attachment
//! and all 22 service observations even on a match.
use super::{Prepared, validation_points};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::image::Image;
use phoenix_sigs::desktop;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;

#[path = "cold_data.rs"]
mod data;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    data: Value,
    anchors: Vec<(usize, usize, String)>,
}

fn matches_host(image: &Image<'_>) -> Option<()> {
    if image.pointer_width != 8 || !image.file_name().eq_ignore_ascii_case("Discord.exe") {
        return None;
    }
    let mut file = std::fs::File::open(&image.path).ok()?;
    let size = file.metadata().ok()?.len();
    if size == 0 || size > 1_073_741_824 {
        return None;
    }
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut used = 0u64;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 { break; }
        used += n as u64;
        if used > size { return None; }
        sha.update(&buf[..n]);
    }
    (used == size && format!("{:x}", sha.finalize()) == data::HOST).then_some(())
}

// Only fields explicitly tagged by the build's independent, matching
// preparations are image members. Treat ordinary integers as data.
fn materialize(image: &Image<'_>, value: &mut Value, base: usize) -> Option<()> {
    match value {
        Value::Object(map) if map.contains_key("$image") => {
            if map.len() != 1 { return None; }
            let offset = u32::try_from(map.get("$image")?.as_u64()?).ok()?;
            let at = base.checked_add(offset as usize)?;
            if !image.segments.iter().any(|segment| segment.contains(at)) {
                return None;
            }
            *value = Value::from(at);
        }
        Value::Object(map) => {
            for field in map.values_mut() { materialize(image, field, base)?; }
        }
        Value::Array(values) => {
            for field in values { materialize(image, field, base)?; }
        }
        _ => {}
    }
    Some(())
}

fn checked(image: &Image<'_>, raw: &str, count: usize) -> Option<Value> {
    let base = image.pdata?.0;
    let mut description: Description = serde_json::from_str(raw).ok()?;
    if description.anchors.len() != count || count == 0 || count >= crate::prepared_record::MAX_POINTS {
        return None;
    }
    materialize(image, &mut description.data, base)?;
    let mut required = validation_points(image, &description.data, base);
    if required.len() != count { return None; }
    required.sort_unstable_by_key(|p| p.address);
    for (point, (relative, len, digest)) in required.iter().zip(description.anchors) {
        if base.checked_add(relative)? != point.address || len != point.body_len
            || len == 0 || embercord_core::install::sha256(image.read(point.address, len)?) != digest
        {
            return None;
        }
    }
    Some(description.data)
}

pub(super) fn prepare(
    image: &Image<'_>,
    section: &desktop::Section,
    builders: &desktop::Gpui,
    layout: &desktop::GpuiLayout,
) -> Result<Prepared, &'static str> {
    if !crate::config::full_experimental_profile()
        || !crate::update_host::account_binding_enabled()
        || !super::variant_gates(std::env::vars()).is_empty()
    {
        return Err("profile");
    }
    matches_host(image).ok_or("host")?;
    let ui = checked(image, data::UI, 17).ok_or("ui-checks")?;
    if ui != serde_json::to_value((section, builders, layout)).map_err(|_| "ui-data")? {
        return Err("ui-mismatch");
    }
    let value = checked(image, data::PLAN, 499).ok_or("plan-checks")?;
    let bytes = serde_json::to_vec(&value).map_err(|_| "schema")?;
    let mut prepared: Prepared = serde_json::from_slice(&bytes).map_err(|_| "schema")?;
    let scan = ReferenceScan::legacy(image);
    // These values depend on the current loaded instance. Repeat their
    // normal discovery instead of importing any per-process state.
    prepared.modal.refresh_mouse(&scan).map_err(|_| "mouse")?;
    let routes = prepared.relationships.as_mut().and_then(|r| r.routes.as_mut()).ok_or("routes")?;
    if routes.dispatcher != 0 || !image.segments.iter().any(|s| !s.executable && s.contains(routes.slot)) {
        return Err("route-slot");
    }
    let dispatcher = image.read_usize(routes.slot).ok_or("route-unavailable")?;
    if dispatcher == 0 || (image.is_code(dispatcher) && image.read(dispatcher, 2) != Some(&[0xff, 0xe0])) {
        return Err("route-unverified");
    }
    routes.dispatcher = dispatcher;
    prepared.typing = crate::typing_motion::prepare_scanned(&scan);
    if prepared.typing.is_err() { return Err("typing"); }
    prepared.privacy.validate_requested().map_err(|_| "privacy")?;
    Ok(prepared)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compatibility_data_is_bounded_and_contains_no_launch_decision() {
        for (raw, expected) in [(data::UI, 17), (data::PLAN, 499)] {
            let item: Description = serde_json::from_str(raw).unwrap();
            assert_eq!(item.anchors.len(), expected);
            assert!(item.anchors.windows(2).all(|p| p[0].0 < p[1].0));
            assert!(item.anchors.iter().all(|(_,len,d)| *len > 0 && d.len() == 64));
            assert!(!raw.contains("services_ready_unix_us"));
            assert!(!raw.contains("process_id"));
            assert!(!raw.contains("requested_enabled"));
        }
    }
}
