// Offline immutable installed-image ownership proof; never attaches to a process.
#[path = "../../desktop/src/composer_thread_creation_locators.rs"]
mod creation;
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
use phoenix_sigs::file::BinaryFile;
fn main() -> Result<(), String> {
    let args = std::env::args().collect::<Vec<_>>();
    let path = args.get(1).ok_or("executable path")?;
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let binary = BinaryFile::parse(path, &bytes).map_err(|e| e.to_string())?;
    let scan = reference_scan::ReferenceScan::new(binary.image());
    // Inputs are taken from independently validated existing metadata, supplied by caller.
    let number = |i: usize| {
        usize::from_str_radix(
            args.get(i)
                .ok_or("metadata argument")?
                .trim_start_matches("0x"),
            16,
        )
        .map_err(|e| e.to_string())
    };
    println!(
        "{:#x?}",
        creation::locate(
            &scan,
            number(2)?,
            number(3)?,
            [number(4)? as u64, number(5)? as u64]
        )?
    );
    Ok(())
}
