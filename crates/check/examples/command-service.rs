extern crate self as embercord_core;
#[allow(dead_code)]
#[path = "../../desktop/src/command_service.rs"]
mod command_service;
#[path = "../../core/src/commands.rs"]
pub mod commands;
fn main() {
    println!("Shared command contracts only; no native registrations or command execution.");
}
