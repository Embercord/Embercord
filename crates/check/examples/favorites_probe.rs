//! Offline read-only Favorites evidence. Does not access the running client or account state.
#[allow(dead_code)]
#[path = "../../desktop/src/favorites_locators.rs"]
mod favorites_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
fn main() -> Result<(), String> {
    let path = std::env::args().nth(1).ok_or("executable path required")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let scan = reference_scan::ReferenceScan::new(binary.image());
    println!("{:#x?}", favorites_locators::locate(&scan)?);
    Ok(())
}
