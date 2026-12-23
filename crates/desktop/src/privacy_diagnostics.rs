//! Explicit local development readout of coarse science decisions, never event data.
#![cfg(feature = "native-development-hooks")]
use crate::{
    command_runtime::{self, ExecuteContext, Registration},
    commands::CommandIdentity,
    privacy_crash, privacy_science, privacy_science_batch, privacy_sentry,
};

fn available() -> bool {
    privacy_science::requested() || privacy_science_batch::requested() || privacy_crash::requested()
}

/// Register before the existing command registry seals. The NoTrack command gate also applies.
pub(crate) fn register() -> Result<(), String> {
    if !available() {
        return Ok(());
    }
    command_runtime::register(Registration {
        plugin: "NoTrack",
        identity: CommandIdentity {
            name: "embercord-privacy-diagnostics",
            id: "embercord:NoTrack:privacy-diagnostics",
        },
        description: "Save local privacy trial counters.",
        available,
        execute,
    })
}

fn execute(_: ExecuteContext) -> Result<(), String> {
    if !available() {
        return Err("Privacy trial diagnostics are unavailable.".into());
    }
    let producer = privacy_science::snapshot_counters();
    let batch = privacy_science_batch::snapshot_counters();
    let crash = privacy_crash::snapshot_counters();
    let sentry = privacy_sentry::snapshot_counters();
    let value = serde_json::json!({
        "schema_version": 1,
        "producer": {
            "native_allowed": producer.native_allowed,
            "native_rejected": producer.native_rejected,
            "allowed": producer.allowed,
            "rejected": producer.rejected,
            "read_errors": producer.read_errors,
            "side_rejected": producer.side_rejected,
        },
        "batch": {
            "calls": batch.calls,
            "rows_allowed": batch.rows_allowed,
            "rows_rejected": batch.rows_rejected,
            "native_empty": batch.native_empty,
        },
        "crash_client": {
            "constructed":crash.constructed,
            "converted_to_absent":crash.converted_to_absent,
            "already_absent":crash.already_absent,
        },
        "sentry_transport": {
            "scope":"default_factory_getter_and_current_explicit_factories",
            "explicit_options_coverage_verified":false,
            "explicit_published":sentry.explicit_published,
            "explicit_attached":sentry.explicit_attached,
            "explicit_async_constructed":sentry.explicit_async_constructed,
            "explicit_blocking_constructed":sentry.explicit_blocking_constructed,
            "projections":sentry.projections,
            "forced_absent":sentry.forced_absent,
        },
    });
    // Only this explicit command writes one fixed local report; callbacks perform no file I/O.
    let directory =
        embercord_core::data_directory().map_err(|_| "Privacy trial report could not be saved.")?;
    std::fs::create_dir_all(&directory).map_err(|_| "Privacy trial report could not be saved.")?;
    let bytes = serde_json::to_vec_pretty(&value)
        .map_err(|_| "Privacy trial report could not be saved.")?;
    std::fs::write(directory.join("privacy-trial-status.json"), bytes)
        .map_err(|_| "Privacy trial report could not be saved.".to_owned())
}
