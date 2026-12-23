//! Embercord's native Phoenix adapter. It never opens the account access gate.

#[cfg(windows)]
mod always_expand_roles;
#[cfg(windows)]
mod always_expand_roles_locators;
// Keep migration and file-dialog regression coverage while the page is WIP.
#[cfg(all(windows, test))]
mod backup_files;
#[cfg(windows)]
mod backup_task;
#[cfg(windows)]
mod bootstrap_task;
#[cfg(windows)]
mod button_locators;
#[cfg(windows)]
mod chat_child_prepaint_locators;
#[cfg(windows)]
mod chat_container;
#[cfg(windows)]
mod chat_container_locators;
#[cfg(windows)]
mod chat_hitbox;
#[cfg(all(windows, feature = "native-development-hooks"))]
mod chat_hitbox_bridge;
#[cfg(windows)]
mod chat_hitbox_frame_locators;
#[cfg(windows)]
mod command_locators;
#[cfg(windows)]
mod command_runtime;
#[cfg(all(windows, feature = "native-development-hooks"))]
mod command_service;
#[cfg(windows)]
mod commands;
#[cfg(windows)]
mod composer_draft;
#[cfg(windows)]
mod composer_focus;
#[cfg(windows)]
mod composer_focus_event;
#[cfg(windows)]
mod composer_focus_event_locators;
#[cfg(windows)]
mod composer_focus_locators;
#[cfg(windows)]
mod composer_lifecycle;
#[cfg(windows)]
mod composer_lifecycle_locators;
#[cfg(windows)]
mod composer_insertion_locators;
#[cfg(windows)]
mod composer_locators;
#[cfg(windows)]
mod composer_service;
#[cfg(windows)]
mod composer_thread_creation;
#[cfg(windows)]
mod composer_ui;
#[cfg(windows)]
mod composer_ui_locators;
#[cfg(windows)]
mod config;
#[cfg(windows)]
mod context_menu;
#[cfg(windows)]
mod context_menu_official_locators;
#[cfg(windows)]
mod custom_plugins;
#[cfg(windows)]
mod draft_runtime;
#[cfg(windows)]
mod draft_workspace;
#[cfg(windows)]
mod dynamic_image_modal;
#[cfg(windows)]
mod fields;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", all(test, feature = "native-development-hooks")),
    any(test, not(feature = "native-development-hooks"))
))]
mod fix_images_quality;
#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "fix_images_quality/viewer.rs"]
mod selected_image_viewer;
#[cfg(all(windows, target_arch = "x86_64"))]
mod game_activity_toggle;
#[cfg(windows)]
mod gateway_dispatch_locators;
#[cfg(all(windows, target_arch = "x86_64"))]
mod gateway_dispatch_observation;
#[cfg(windows)]
mod gateway_message_create;
#[cfg(windows)]
mod gateway_message_create_locators;
#[cfg(windows)]
mod gateway_voice_state;
mod focus_escape;
mod focus_escape_locators;
mod focus_keymap_official;
#[cfg(windows)]
mod focus_locators;
#[cfg(windows)]
mod gpui;
#[cfg(windows)]
mod icon_locators;
#[cfg(windows)]
mod input;
#[cfg(windows)]
mod input_dispatch;
#[cfg(windows)]
mod input_dispatch_locators;
#[cfg(windows)]
mod input_locators;
mod input_mouse_current;
#[cfg(windows)]
mod link_actions;
#[cfg(windows)]
mod link_inspector;
#[cfg(windows)]
mod local_bot;
#[cfg(windows)]
mod local_bot_locators;
#[cfg(windows)]
mod locators;
#[cfg(windows)]
mod message;
#[cfg(windows)]
mod message_policy_official;
#[cfg(windows)]
mod message_policy_official_locators;
#[cfg(windows)]
mod message_action_locators;
#[cfg(windows)]
mod message_actions;
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
mod message_cache_observation;
#[cfg(all(windows, target_arch = "x86_64"))]
mod image_zoom_observation;
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
mod message_logger_fixture;
#[cfg(all(windows, target_arch = "x86_64"))]
mod message_logger_background;
#[cfg(all(windows, target_arch = "x86_64"))]
mod message_logger_click;
#[cfg(all(windows, target_arch = "x86_64"))]
mod message_logger_spoilers;
#[cfg(all(windows, target_arch = "x86_64"))]
mod message_logger_attachment_snapshot;
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
mod message_logger_attachment_media;
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
mod message_logger_attachment_replay;
#[cfg(all(windows, target_arch = "x86_64"))]
mod native_layout_read;
#[cfg(all(windows, target_arch = "x86_64"))]
mod message_logger_edited_marker;
#[cfg(all(windows, target_arch = "x86_64"))]
mod message_logger_logout;
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
mod message_logger_rows;
#[cfg(all(windows, target_arch = "x86_64"))]
mod message_logger_ui;
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
mod message_logger_watch;
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
mod message_logger_window;
#[cfg(windows)]
mod message_click_runtime;
#[cfg(windows)]
mod message_click_diagnostics;
#[cfg(windows)]
mod message_event_locators;
#[cfg(windows)]
mod message_events;
#[cfg(windows)]
mod modal;
#[cfg(windows)]
mod modal_layers;
#[cfg(windows)]
mod modal_layers_locators;
#[cfg(windows)]
mod modal_presence;
#[cfg(windows)]
mod modal_workspace;
#[cfg(all(windows, target_arch = "x86_64"))]
mod native_call_observer;
#[cfg(all(windows, target_arch = "x86_64"))]
mod native_paint;
#[cfg(windows)]
mod native_code;
#[cfg(windows)]
mod native_control_locators;
#[cfg(windows)]
mod native_controls;
#[cfg(windows)]
mod native_effect_locators;
#[cfg(all(windows, target_arch = "x86_64"))]
mod native_effects;
#[cfg(windows)]
mod native_entities;
#[cfg(windows)]
mod native_div_owner;
#[cfg(windows)]
mod native_div_owner_locators;
#[cfg(windows)]
mod native_icons;
#[cfg(all(windows, target_arch = "x86_64"))]
mod native_ready_image;
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
mod passive_icons;
#[cfg(windows)]
mod native_shared_string;
#[cfg(windows)]
mod no_f1;
#[cfg(windows)]
mod no_f1_locators;
#[cfg(windows)]
mod no_reply_mention;
#[cfg(windows)]
mod notification_identity;
#[cfg(windows)]
mod notification_log;
#[cfg(all(windows, target_arch = "x86_64"))]
mod notification_log_preview;
#[cfg(all(windows, target_arch = "x86_64"))]
mod notification_log_record;
#[cfg(windows)]
mod notification_queue;
#[cfg(windows)]
mod notification_renderer;
#[cfg(windows)]
mod notification_rules_settings;
#[cfg(windows)]
mod notification_rules_command;
#[cfg(windows)]
mod notification_runtime;
#[cfg(windows)]
mod notification_service;
#[cfg(windows)]
mod notification_settings;
#[cfg(windows)]
mod plugin_settings;
#[cfg(windows)]
mod prepared_record;
#[cfg(windows)]
mod privacy_crash;
#[cfg(all(windows, target_arch = "x86_64"))]
mod privacy_cfg;
#[cfg(windows)]
mod privacy_crash_locators;
#[cfg(all(windows, feature = "native-development-hooks"))]
mod privacy_diagnostics;
#[cfg(windows)]
mod privacy_metrics;
#[cfg(windows)]
mod privacy_metrics_locators;
#[cfg(windows)]
mod privacy_science;
#[cfg(windows)]
mod privacy_science_batch;
#[cfg(windows)]
mod privacy_science_batch_locators;
#[cfg(windows)]
mod privacy_science_locators;
#[cfg(windows)]
mod privacy_science_properties;
#[cfg(windows)]
mod privacy_sentry;
#[cfg(all(windows, target_arch = "x86_64"))]
mod privacy_sentry_explicit;
#[cfg(windows)]
mod privacy_sentry_explicit_locators;
#[cfg(windows)]
mod privacy_sentry_locators;
#[cfg(windows)]
mod privacy_startup;
#[cfg(windows)]
mod reference_scan;
#[cfg(windows)]
use reference_scan::string_records;
#[cfg(all(windows, test, target_pointer_width = "64"))]
mod string_record_tests;
#[cfg(windows)]
mod app_refresh;
mod refresh;
#[cfg(windows)]
mod register_flow;
#[cfg(windows)]
mod send_timestamps;
#[cfg(windows)]
mod send_to;
#[cfg(windows)]
mod send_to_locators;
#[cfg(all(windows, feature = "native-development-hooks"))]
mod better_search;
#[cfg(windows)]
mod pin_dms;
#[cfg(windows)]
mod read_all_notifications_button;
#[cfg(windows)]
mod relationship_notifier;
#[cfg(windows)]
mod server_info;
#[cfg(windows)]
mod server_list;
#[cfg(all(windows, feature = "native-development-hooks"))]
mod silent_typing;
#[cfg(windows)]
mod valid_reply;
#[cfg(all(windows, feature = "native-development-hooks"))]
mod valid_user;
#[cfg(windows)]
mod voice_chat_double_click;
#[cfg(all(windows, feature = "native-development-hooks"))]
mod volume_booster;
#[cfg(windows)]
mod settings;
#[cfg(windows)]
mod settings_entity_locators;
#[cfg(windows)]
mod settings_model;
#[cfg(windows)]
mod selected_channel_official_locators;
#[cfg(windows)]
mod selected_channel_official;
#[cfg(windows)]
mod settings_store;
#[cfg(windows)]
mod shared_ui_timer;
#[cfg(windows)]
#[path = "shared_ui_timer/owner.rs"]
mod shared_ui_deadlines;
#[cfg(windows)]
mod multi_call_runtime;
#[cfg(windows)]
mod voice_session_runtime;
#[cfg(windows)]
mod settings_navigation;
#[cfg(all(windows, target_arch = "x86_64"))]
mod settings_navigation_hooks;
#[cfg(all(windows, target_arch = "x86_64"))]
mod settings_official;
#[cfg(windows)]
mod settings_official_runtime;
#[cfg(windows)]
mod settings_owner_routes;
#[cfg(all(windows, target_arch = "x86_64"))]
mod settings_page_area;
#[cfg(all(windows, target_arch = "x86_64"))]
mod settings_page_area_locators;
#[cfg(all(windows, target_arch = "x86_64"))]
mod settings_title;
#[cfg(all(windows, target_arch = "x86_64"))]
mod settings_title_locators;
#[cfg(windows)]
mod sidebar;
#[cfg(windows)]
mod sidebar_locators;
#[cfg(all(windows, target_arch = "x86_64"))]
mod sidebar_official;
#[cfg(windows)]
mod sidebar_official_items;
#[cfg(windows)]
mod sidebar_official_locators;
#[cfg(windows)]
mod startup_commit;
#[cfg(windows)]
mod startup_diagnostics;
#[cfg(windows)]
mod startup_health;
#[cfg(all(windows, target_arch = "x86_64"))]
mod startup_residency;
#[cfg(windows)]
mod switch_locators;
#[cfg(windows)]
mod typing_motion;
#[cfg(windows)]
mod typing_motion_locators;
#[cfg(windows)]
mod ui_elements;
#[cfg(windows)]
mod ui_queue;
#[cfg(all(windows, target_arch = "x86_64"))]
mod update_account;
#[cfg(windows)]
mod update_host;
#[cfg(windows)]
mod update_restart;
#[cfg(windows)]
mod update_task;
#[cfg(windows)]
mod update_ui;
#[cfg(windows)]
mod window_scope;
#[cfg(windows)]
mod window_scope_locators;
#[cfg(windows)]
mod workspace_route;

#[cfg(windows)]
#[unsafe(no_mangle)]
/// # Safety
/// Called only by the Windows loader with this module's handle, while its loader lock is held.
pub unsafe extern "system" fn DllMain(
    module: *mut std::ffi::c_void,
    reason: u32,
    _: *mut std::ffi::c_void,
) -> i32 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DisableThreadLibraryCalls(module: *mut std::ffi::c_void) -> i32;
        fn ExitProcess(code: u32) -> !;
    }
    if reason == 1 {
        // Public local support only; no image hashing, private settings or update I/O here.
        update_host::capture_bootstrap_support();
        update_restart::capture();
        // SAFETY: Windows supplies the actual loaded runtime module for this process attach.
        unsafe { update_host::capture_runtime_module(module) };
        startup_health::capture();
        startup_commit::capture();
        // SAFETY: called by the Windows loader with this DLL's own module handle.
        unsafe { DisableThreadLibraryCalls(module) };
        let result = std::panic::catch_unwind(settings::install);
        if phoenix_hook::image::unrecovered_code_write_failure()
            || phoenix_hook::image::unrecovered_word_write_failure()
        {
            // Existing callers may stringify native errors. An unrecovered code/cache/page state
            // must still stop this fresh pre-entry process before application execution begins.
            if let Ok(dir) = embercord_core::data_directory() {
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::write(dir.join("runtime-status.json"),
                    b"{\"product\":\"Embercord\",\"phase\":\"startup_stopped\",\"reason\":\"native code write could not be recovered\",\"exit_code\":60417}");
            }
            // SAFETY: supported loading occurs only in the launcher's suspended, new process.
            // Continuing into host code after incomplete recovery is unsafe; no user session exists.
            unsafe { ExitProcess(0xEC01) };
        }
        if settings::privacy_trial_startup_failed() {
            // A requested multi-call trial must not enter the host with only one call filtered.
            // This is the launcher's fresh suspended process, never an existing user session.
            if let Ok(dir) = embercord_core::data_directory() {
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::write(dir.join("runtime-status.json"),
                    b"{\"product\":\"Embercord\",\"phase\":\"startup_stopped\",\"reason\":\"development privacy trial attachment failed\",\"exit_code\":60418}");
            }
            unsafe { ExitProcess(0xEC02) };
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(exit_code) = settings_official::startup_failure() {
            // Required official adapters publish independently during one suspended transaction.
            // An error or panic must not resume a host with only some of those adapters active.
            if let Ok(dir) = embercord_core::data_directory() {
                let _ = std::fs::create_dir_all(&dir);
                let error = match &result {
                    Ok(Err(error)) => error.as_str(),
                    Err(_) => "native settings initialization panicked",
                    Ok(Ok(())) => "official settings startup did not complete its commit",
                };
                if let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
                    "product":"Embercord", "phase":"startup_stopped",
                    "reason": if exit_code == embercord_core::catalog_activation::PACKAGE_COLLISION_EXIT {
                        "plugin catalog conflict"
                    } else { "official settings attachment failed" },
                    "error":error, "exit_code":exit_code,
                })) {
                    let _ = std::fs::write(dir.join("runtime-status.json"), bytes);
                }
            }
            // SAFETY: attachment runs only in the launcher's fresh pre-entry child.
            unsafe { ExitProcess(exit_code) };
        }
        let required_ready = matches!(&result, Ok(Ok(())));
        if !required_ready {
            startup_health::fail();
        }
        let init = std::thread::Builder::new().name("embercord-init".into()).spawn(move || {
         #[cfg(feature = "native-development-hooks")]
         command_service::initialize();
         let status = match result {
            Ok(Ok(())) => "native settings hooks installed; client verification pending".to_owned(),
            Ok(Err(err)) => format!("native settings unavailable: {err}"),
            Err(_) => "native settings initialization failed".to_owned(),
         };
         if let Ok(dir) = embercord_core::data_directory() {
            let _ = std::fs::create_dir_all(&dir);
            let custom_result = custom_plugins::initialize_for_startup(&dir);
            let custom_ready = matches!(&custom_result, Ok(custom_plugins::StartupReadiness::Ready));
            let custom_status = custom_result.map(|readiness| match readiness {
                custom_plugins::StartupReadiness::Ready => "initialized".to_owned(),
                custom_plugins::StartupReadiness::RequestedPackageUnavailable => "requested native package unavailable".to_owned(),
            }).unwrap_or_else(|error| error);
             let ready = required_ready && custom_ready;
             startup_health::initialization_finished(ready);
             let mut runtime_status = serde_json::json!({"product":"Embercord", "version":env!("CARGO_PKG_VERSION"), "settings":status, "custom_plugins":custom_status, "access_gate_modified":false, "script_runtime":false,"metrics_discard_development_requested":privacy_metrics::requested(),"science_filter_development_requested":privacy_science::requested(),"science_batch_filter_development_requested":privacy_science_batch::requested(),"crash_client_block_development_requested":privacy_crash::requested(),"pending_update_commit":startup_commit::state()});
             // Read-only startup diagnostics: local observations of this launch
             // only. The measurement harness records the launch request and the
             // window timing externally; these fields are the app-side half.
             let (launch_kind, launch_count) =
                 startup_diagnostics::record_launch(startup_commit::required());
             runtime_status["privacy_coverage"] = serde_json::json!(privacy_startup::coverage());
             runtime_status["discord_version"] =
                 serde_json::json!(startup_diagnostics::discord_version());
             runtime_status["process_started_unix_us"] =
                 serde_json::json!(startup_diagnostics::process_started_unix_us());
             runtime_status["first_frame_unix_us"] =
                 serde_json::json!(startup_diagnostics::first_frame_unix_us());
             runtime_status["launch_kind"] = serde_json::json!(launch_kind);
             runtime_status["launch_count"] = serde_json::json!(launch_count);
             // False when the signed release does not list this Discord build as tested.
             runtime_status["host_tested"] = serde_json::json!(!startup_health::untested_host());
             #[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
            if let Some(report) = settings_official::attached_capabilities() {
                runtime_status["official_native"] = report;
                runtime_status["intentionally_inactive"] = serde_json::json!(settings_official::inactive_capabilities());
                runtime_status["untested_unavailable"] = serde_json::json!(settings_official::untested_unavailable());
                runtime_status["skipped_plugins"] = serde_json::json!(settings_official::skipped_plugins());
                runtime_status["host_notice"] = serde_json::json!(settings_official::untested_host_notice());
                if ready && let Ok(time) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                    // Preserve the first service observation through a later update-commit rewrite.
                    runtime_status["services_ready_unix_us"] = serde_json::json!(time.as_micros() as u64);
                    runtime_status["process_id"] = serde_json::json!(std::process::id());
                }
            }
            #[cfg(all(target_arch = "x86_64", feature = "native-development-hooks"))]
            if let Some(report) = startup_residency::report() {
                runtime_status["official_startup_residency"] = report.clone();
            }
            let _ = std::fs::write(dir.join("runtime-status.json"), serde_json::to_vec_pretty(&runtime_status).unwrap_or_default());
            // Only the existing initialization thread waits. The main UI can deliver the verified
            // frame required by the parent; no UI pointer or settings lock crosses this wait.
            match startup_commit::wait_after_initialization(ready) {
                startup_commit::Outcome::Confirmed(descriptor) => {
                    let loaded = update_host::initialize();
                    update_ui::parent_commit_confirmed(descriptor, loaded.as_ref());
                    bootstrap_task::start(loaded.as_ref());
                }
                startup_commit::Outcome::NotPending if ready => {
                    let loaded = update_host::initialize();
                    update_ui::reconcile_activated_catalog(loaded.as_ref());
                    bootstrap_task::start(loaded.as_ref());
                }
                startup_commit::Outcome::NotPending => {},
                startup_commit::Outcome::Unavailable | startup_commit::Outcome::TimedOut => update_ui::parent_commit_unavailable(),
            }
            if startup_commit::required() {
                runtime_status["pending_update_commit"] = startup_commit::state().into();
                let _ = std::fs::write(dir.join("runtime-status.json"), serde_json::to_vec_pretty(&runtime_status).unwrap_or_default());
            }
         } else {
            update_ui::startup_preferences(Err(()));
            startup_health::fail();
            let _ = startup_commit::wait_after_initialization(false);
            if startup_commit::required() { update_ui::parent_commit_unavailable(); }
         }
      });
        if init.is_err() {
            startup_health::fail();
            let _ = startup_commit::wait_after_initialization(false);
            if startup_commit::required() {
                update_ui::parent_commit_unavailable();
            }
        }
    }
    1
}
