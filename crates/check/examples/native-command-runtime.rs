//! File-only command preflight with real command metadata and disabled offline capabilities.
//! This executable never installs hooks, accesses a profile or activates client UI.
#[allow(dead_code)]
#[path = "../../desktop/src/command_locators.rs"]
mod command_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/command_runtime.rs"]
mod command_runtime;
#[allow(dead_code)]
#[path = "../../desktop/src/commands.rs"]
mod commands;
#[allow(dead_code)]
#[path = "../../desktop/src/local_bot.rs"]
mod local_bot;
#[allow(dead_code)]
#[path = "../../desktop/src/local_bot_locators.rs"]
mod local_bot_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/notification_rules_command.rs"]
mod notification_rules_command;
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
#[allow(dead_code)]
#[path = "../../desktop/src/native_layout_read.rs"]
mod native_layout_read;
mod config {
    pub fn plugin_in_scope(id: &str) -> bool {
        embercord_core::plugin_policy::policy().is_ok_and(|policy| !policy.is_excluded(id))
    }

    pub struct EffectiveEnable;
    impl EffectiveEnable {
        pub fn enabled(&self, _: &str) -> bool {
            false
        }
    }
    pub fn effective_enable_snapshot() -> std::sync::Arc<EffectiveEnable> {
        std::sync::Arc::new(EffectiveEnable)
    }
}
mod ui_queue {
    pub fn open_link_inspector() -> Result<(), String> {
        Err("Offline fixture has no client UI.".into())
    }
    pub fn open_notification_rules(_: u64) -> Result<(), String> {
        Err("Offline fixture has no client UI.".into())
    }
}
mod modal {
    pub fn available() -> bool {
        false
    }
}
mod composer_service {
    pub fn capture_channel(_: *const u8) -> Option<u64> {
        None
    }
}
mod draft_runtime {
    use crate::commands::CommandIdentity;

    // Match the desktop command identity without loading the draft store or UI.
    pub const IDENTITY: CommandIdentity<'static> = CommandIdentity {
        name: "draft-workspace",
        id: "embercord:DraftWorkspace:draft-workspace",
    };
}
mod workspace_route {
    use std::ffi::c_void;

    pub enum OfficialSelection {}

    pub unsafe fn official_selection(
        _: *mut c_void,
        _: *mut c_void,
    ) -> Result<OfficialSelection, String> {
        Err("Offline fixture has no active Workspace.".into())
    }
}
fn main() -> Result<(), String> {
    if let Some(path) = std::env::args().nth(1) {
        let bytes = std::fs::read(&path).map_err(|error| error.to_string())?;
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes)
            .map_err(|error| error.to_string())?;
        command_runtime::preflight(binary.image())?;
        println!(
            "Native LinkInspector startup preflight passed; no code writes or hooks installed."
        );
        return Ok(());
    }
    println!("Native command runtime compile/ownership fixture; no hooks or client actions.");
    Ok(())
}
