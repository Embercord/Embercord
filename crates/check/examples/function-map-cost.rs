// Read-only cold/warm timing and parity for the persistent private function
// map. No client launch, hooks, native calls or image mutations.
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
#[allow(dead_code)]
#[path = "../../desktop/src/native_layout_read.rs"]
mod native_layout_read;
#[allow(dead_code)]
#[path = "../../desktop/src/command_locators.rs"]
mod command_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/command_official_locators.rs"]
mod command_official_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/local_bot_locators.rs"]
mod local_bot_locators;
use phoenix_sigs::file::BinaryFile;
use std::{path::PathBuf, time::Instant};

fn timed<T>(label: &str, operation: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = operation();
    println!("{label}: {:.3} ms", start.elapsed().as_secs_f64() * 1000.0);
    result
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or("usage: function-map-cost Discord.exe [--map DIR] [--fresh]")?;
    let flags: Vec<String> = args.collect();
    let map_dir = flags
        .windows(2)
        .find_map(|pair| (pair[0] == "--map").then(|| PathBuf::from(&pair[1])))
        .unwrap_or_else(|| std::env::temp_dir().join("embercord-function-map-cost"));
    if flags.iter().any(|flag| flag == "--fresh") {
        let _ = std::fs::remove_dir_all(&map_dir);
    }
    std::fs::create_dir_all(&map_dir).map_err(|error| error.to_string())?;
    let record = map_dir.join("map.bin");
    let bytes = std::fs::read(&path).map_err(|error| error.to_string())?;
    let binary = BinaryFile::parse(&path, &bytes).map_err(|error| error.to_string())?;
    let image = binary.image();
    println!(
        "file bytes {}, image base {:#x}",
        bytes.len(),
        image.pdata.map_or(0, |(base, _, _)| base)
    );
    // Cold: build the index and persist the record.
    let cold = timed("COLD persistent", || {
        reference_scan::ReferenceScan::persistent(image, Some(&record))
    });
    println!("cold stats {:?}", cold.stats());
    println!(
        "record persisted: {} ({} bytes)",
        record.exists(),
        std::fs::metadata(&record).map(|metadata| metadata.len()).unwrap_or(0)
    );
    // Warm: validate and load the same record instead of rebuilding.
    let warm = timed("WARM persistent", || {
        reference_scan::ReferenceScan::persistent(image, Some(&record))
    });
    println!("warm stats {:?}", warm.stats());
    // The production official command surface must be identical across both.
    let cold_official = command_official_locators::locate_scanned(&cold);
    let warm_official = command_official_locators::locate_scanned(&warm);
    if format!("{cold_official:?}") != format!("{warm_official:?}") {
        return Err("warm/cold official command surfaces differ".into());
    }
    println!("ALL warm/cold official command surfaces identical");
    // The legacy command surface must agree too, including its error result.
    let cold_commands = command_locators::locate_scanned(&cold);
    let warm_commands = command_locators::locate_scanned(&warm);
    if format!("{cold_commands:?}") != format!("{warm_commands:?}") {
        return Err("warm/cold legacy command surfaces differ".into());
    }
    println!("ALL warm/cold legacy command surfaces identical");
    // The local-bot surface follows the legacy command result.
    if let (Ok(cold_commands), Ok(warm_commands)) = (&cold_commands, &warm_commands) {
        let cold_bot = local_bot_locators::locate_scanned(&cold, cold_commands)?;
        let warm_bot = local_bot_locators::locate_scanned(&warm, warm_commands)?;
        if format!("{cold_bot:?}") != format!("{warm_bot:?}") {
            return Err("warm/cold bot surfaces differ".into());
        }
        println!("ALL warm/cold bot surfaces identical");
    } else {
        println!("Local bot surfaces skipped: legacy command result is an error");
    }
    // The original scanner must agree with the persisted result as well.
    let legacy = reference_scan::ReferenceScan::legacy(image);
    let legacy_official = command_official_locators::locate_scanned(&legacy);
    if format!("{legacy_official:?}") != format!("{cold_official:?}") {
        return Err("original/cold official command surfaces differ".into());
    }
    let legacy_commands = command_locators::locate_scanned(&legacy);
    if format!("{legacy_commands:?}") != format!("{cold_commands:?}") {
        return Err("original/cold legacy command surfaces differ".into());
    }
    println!("ALL original/cold command surfaces identical");
    Ok(())
}