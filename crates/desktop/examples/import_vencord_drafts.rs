//! Development-only import for an explicit JSON export of the Vencord DataStore key.
//! Validates and writes only DraftWorkspace private data; it never reads client/profile files.
use embercord_core::{backups::read_import, plugin_data::PluginData};
use embercord_features::draft_workspace::{DATA_KEY, parse_vencord_drafts};
use std::{env, path::PathBuf, process::ExitCode};

fn run() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let first = args.next().ok_or("usage")?;
    let dry_run = first == "--dry-run";
    let input = if dry_run {
        args.next().ok_or("usage")?
    } else {
        first
    };
    if args.next().is_some() {
        return Err("usage");
    }

    let bytes = read_import(&PathBuf::from(input))
        .map_err(|_| "input read failed or exceeded size limit")?;
    let drafts =
        parse_vencord_drafts(&bytes).map_err(|_| "input is not a valid DraftWorkspace export")?;
    if dry_run {
        println!(
            "Validated {} draft records; no data was changed.",
            drafts.len()
        );
        return Ok(());
    }

    PluginData::open()
        .and_then(|store| store.initialize_if_absent(DATA_KEY, &drafts))
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                "destination already has DraftWorkspace data; no changes were made"
            } else {
                "private data import failed; no success is reported"
            }
        })?;
    println!(
        "Imported {} draft records into private storage.",
        drafts.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err("usage") => {
            eprintln!("Usage: import_vencord_drafts [--dry-run] <plain JSON draft array>");
            ExitCode::from(2)
        }
        Err(message) => {
            eprintln!("Draft import failed: {message}.");
            ExitCode::FAILURE
        }
    }
}
