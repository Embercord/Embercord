//! Read-only timing of the existing native-controls preflight. No hooks or client calls.
#[allow(dead_code)]
#[path = "../../desktop/src/native_control_locators.rs"]
mod native_control_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/native_layout_read.rs"]
mod native_layout_read;
#[allow(dead_code)]
#[path = "../../desktop/src/native_slider_locators.rs"]
mod native_slider_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
#[allow(dead_code)]
#[path = "../../desktop/src/searchable_select_locators.rs"]
mod searchable_select_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/text_layout_locators.rs"]
mod text_layout_locators;
use std::time::Instant;
fn timed<T>(label: &str, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let value = f();
    println!("{label}_ms={:.3}", start.elapsed().as_secs_f64() * 1000.0);
    value
}
fn main() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("expected public executable path")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let all = Instant::now();
    let scan = timed("index", || reference_scan::ReferenceScan::new(image));
    let select = timed("select", || native_control_locators::select_scanned(&scan))?;
    let slider = timed("slider", || native_slider_locators::locate_scanned(&scan))?;
    let fields = timed("slider_text_fields", || {
        phoenix_sigs::desktop::text_fields(image)
    })
    .map_err(|e| e.to_string())?;
    let searchable = timed("searchable", || {
        searchable_select_locators::locate_scanned(&scan, Some(select))
    })?;
    let text = timed("text_layout", || {
        text_layout_locators::locate_scanned(&scan)
    })?;
    println!("total_ms={:.3}", all.elapsed().as_secs_f64() * 1000.0);
    println!(
        "surfaces={select:?}|{slider:?}|{searchable:?}|{text:?}|{:?}|{:?}",
        [
            fields.cx_new_single,
            fields.cx_new_multiline,
            fields.entity_map_get,
            fields.entity_downgrade,
            fields.weak_drop,
            fields.text_get,
            fields.set_value,
            fields.update_entity_dyn,
            fields.arc_drop_slow,
            fields.text_input_new,
            fields.text_input_into_any,
            fields.text_area_new,
            fields.text_area_into_any,
        ],
        fields.layout
    );
    Ok(())
}
