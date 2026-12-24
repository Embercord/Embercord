//! Suspended startup for the independently owned official settings surface.
use crate::{
    gpui::{self, RawAnyElement},
    native_entities::RawContext,
    prepared_record,
    reference_scan::{self, ReferenceScan},
};
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::desktop;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

#[cfg(any(test, not(feature = "native-development-hooks")))]
#[path = "service_readiness.rs"]
mod service_readiness;

#[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
#[path = "cold_compatibility.rs"]
mod cold_compatibility;

#[cfg(all(test, target_arch = "x86_64", not(feature = "native-development-hooks")))]
#[path = "startup_cache_benchmark.rs"]
mod startup_cache_benchmark;

type Section = unsafe extern "C" fn(
    *mut RawAnyElement,
    *mut c_void,
    *mut c_void,
    *const c_void,
    *mut c_void,
    *mut RawContext,
) -> *mut RawAnyElement;
struct Render {
    original: Section,
    page: usize,
}
static RENDER: OnceLock<Render> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);
#[cfg(not(feature = "native-development-hooks"))]
static VERIFIED_SERVICES: OnceLock<service_readiness::Verified> = OnceLock::new();

/// Saved activation is latched at normal startup. An unavailable image
/// layout must not be presented as a change waiting for restart.
#[cfg(not(feature = "native-development-hooks"))]
static IMAGE_REQUESTED: OnceLock<bool> = OnceLock::new();

#[cfg(not(feature = "native-development-hooks"))]
fn image_notice(requested: bool, attached: bool, checked: bool) -> Option<&'static str> {
    match (requested, attached, checked) {
        (true, false, true) => Some("This Phoenix version uses the default image loader."),
        (false, false, true) | (true, true, false) => Some("Restart Discord to apply."),
        _ => None,
    }
}

#[cfg(not(feature = "native-development-hooks"))]
fn startup_notice(active: Option<bool>, checked: bool) -> Option<&'static str> {
    match active {
        Some(enabled) if enabled != checked => Some("Restart Discord to apply."),
        None if checked => Some("Unavailable on this Discord version. Your setting is saved."),
        _ => None,
    }
}

#[cfg(not(feature = "native-development-hooks"))]
fn dependency_notice(
    id: &str,
    commands: bool,
    input: bool,
    composer: bool,
) -> Option<&'static str> {
    match id {
        "LinkInspector" if !commands => {
            Some("The slash command is unavailable. Use the message menu.")
        }
        "CommandsAPI" if !commands => {
            Some("Local commands are unavailable on this version of Phoenix.")
        }
        "ChatInputButtonAPI" if !composer => {
            Some("Chat bar buttons are unavailable on this version of Phoenix.")
        }
        "SendTimestamps" if !composer || !commands || !input => {
            Some("The timestamp picker is unavailable on this version of Phoenix.")
        }
        "MessageLogger" | "PinDMs" | "VoiceChatDoubleClick" | "ReadAllNotificationsButton" if !commands || !input => {
            Some("Unavailable on this version of Phoenix. Your settings are saved.")
        }
        "SilentTyping" => Some("This build does not suppress typing indicators."),
        _ => None,
    }
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn plugin_notice(id: &str, checked: bool) -> Option<&'static str> {
    let notice = runtime_plugin_notice(id, checked)?;
    Some(untested_feature_notice(notice, crate::startup_health::untested_host()))
}

/// On an untested Discord build, explain an unavailable feature with the untested build
/// rather than a generic version message. Other notices (restart, partial) are unchanged.
#[cfg(not(feature = "native-development-hooks"))]
fn untested_feature_notice(notice: &'static str, untested: bool) -> &'static str {
    let unavailable = notice.starts_with("Unavailable on this")
        || notice.ends_with("unavailable on this version of Phoenix.");
    if untested && unavailable {
        embercord_core::untested_host::FEATURE_NOTICE
    } else {
        notice
    }
}

#[cfg(not(feature = "native-development-hooks"))]
fn runtime_plugin_notice(id: &str, checked: bool) -> Option<&'static str> {
    if !READY.load(Ordering::Acquire) {
        return None;
    }
    if checked
        && let Some(message) = dependency_notice(
            id,
            crate::command_runtime::ready(),
            crate::message_click_runtime::available(),
            crate::composer_ui::available(),
        )
    {
        return Some(message);
    }
    if checked && plugin_skipped(id) {
        return Some(SKIPPED_NOTICE);
    }
    let available = match id {
        #[cfg(target_arch = "x86_64")]
        "ValidReply" => return crate::valid_reply::native::notice(checked),
        #[cfg(target_arch = "x86_64")]
        "VoiceChatDoubleClick" => return crate::voice_chat_double_click::native::notice(checked),
        #[cfg(target_arch = "x86_64")]
        "ServerInfo" => return crate::server_info::native::notice(checked),
        #[cfg(target_arch = "x86_64")]
        "RelationshipNotifier" => return crate::relationship_notifier::native::notice(checked),
        #[cfg(target_arch = "x86_64")]
        "GameActivityToggle" => return crate::game_activity_toggle::native::notice(checked),
        #[cfg(target_arch = "x86_64")]
        "ReadAllNotificationsButton" => return crate::read_all_notifications_button::native::notice(checked),
        #[cfg(target_arch = "x86_64")]
        "PinDMs" => {
            if checked && plugin_skipped("PinDMs") {
                return Some(SKIPPED_NOTICE);
            }
            let attached = crate::pin_dms::menu::available() && crate::pin_dms::sidebar::attached();
            return (checked && !attached).then_some("Restart Discord to enable.");
        }
        "FixImagesQuality" => {
            return image_notice(
                *IMAGE_REQUESTED.get()?,
                crate::fix_images_quality::runtime::attached(),
                checked,
            );
        }
        #[cfg(target_arch = "x86_64")]
        "ImageZoom" => crate::image_zoom_observation::attached(),
        "NoF1" => return startup_notice(crate::no_f1::active_enabled(), checked),
        "NoReplyMention" => crate::no_reply_mention::ready(),
        "AlwaysExpandRoles" => crate::always_expand_roles::available(),
        "NoTypingAnimation" => return startup_notice(crate::typing_motion::active_enabled(), checked),
        "MessageClickActions" => crate::message_click_runtime::available(),
        "NoTrack" => {
            return match (checked, crate::privacy_startup::coverage()) {
                (true, crate::privacy_startup::Coverage::Partial) => {
                    Some("Some NoTrack blocks don't match this Discord version yet. Your settings are saved.")
                }
                (true, crate::privacy_startup::Coverage::Unavailable) => {
                    Some("Unavailable on this Phoenix version. Your setting is saved.")
                }
                _ => None,
            };
        }
        _ => return None,
    };
    (checked && !available).then_some("Unavailable on this Phoenix version. Your setting is saved.")
}

#[cfg(not(feature = "native-development-hooks"))]
fn observe_capabilities() -> serde_json::Value {
    serde_json::json!({
        "dialogs": crate::modal::available(),
        "select_labels": crate::native_controls::owned_select_available(),
        "message_menu": crate::context_menu::official::available(),
        "conversation_menus": crate::context_menu::official::conversation::local_available(),
        "image_sources": crate::fix_images_quality::runtime::attached(),
        "image_zoom": crate::image_zoom_observation::attached(),
        "server_info": crate::server_info::native::attached(),
        "read_all": crate::read_all_notifications_button::native::attached(),
        "relationship_notifier": crate::relationship_notifier::native::attached(),
        "game_activity_toggle": crate::game_activity_toggle::native::attached(),
        "voice_clicks": crate::voice_chat_double_click::native::attached(),
        "reply": crate::no_reply_mention::ready(),
        "message_input": crate::message_click_runtime::available(),
        "help_binding": crate::no_f1::available(),
        "typing_motion": crate::typing_motion::available(),
        "role_expansion": crate::always_expand_roles::available(),
        "commands": crate::command_runtime::ready(),
        "ordinary_text": crate::message_events::outgoing::ready(),
        "composer_buttons": crate::composer_ui::available(),
        "pinned_dm_menu": crate::pin_dms::menu::available(),
        "pinned_dm_sidebar": crate::pin_dms::sidebar::attached(),
        "send_to": crate::send_to::ready(),
    })
}

#[cfg(not(feature = "native-development-hooks"))]
fn verified_services() -> Option<&'static service_readiness::Verified> {
    if READY.load(Ordering::Acquire) {
        VERIFIED_SERVICES.get()
    } else {
        None
    }
}

/// Attachment observations from this process's completed startup.
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn attached_capabilities() -> Option<serde_json::Value> {
    verified_services().map(|report| report.capabilities.clone())
}

/// Requested services that stayed off because this Discord build is not tested.
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn untested_unavailable() -> Option<&'static [&'static str]> {
    verified_services().map(|report| report.untested_unavailable.as_slice())
}

/// Short in-app warning for an untested Discord build, naming what stayed off.
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn untested_host_notice() -> Option<String> {
    if !crate::startup_health::untested_host() {
        return None;
    }
    let notice = embercord_core::untested_host::RUNTIME_NOTICE;
    Some(match untested_unavailable() {
        Some(off) if !off.is_empty() => format!("{notice}: {}.", off.join(", ")),
        _ => format!("{notice} if they don't match it."),
    })
}

/// Unavailable services that this launch's effective plugin policy did not request.
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn inactive_capabilities() -> Option<&'static [&'static str]> {
    verified_services().map(|report| report.intentionally_inactive.as_slice())
}

const ATTACHMENT_FAILED: u32 = 0xEC03;
static STARTUP_FAILURE: AtomicU32 = AtomicU32::new(0);

/// Plugins whose startup prerequisites were missing. Each was skipped before it installed
/// anything, so Discord starts with the rest of Embercord instead of stopping.
static SKIPPED_PLUGINS: std::sync::Mutex<Vec<(&'static str, String)>> =
    std::sync::Mutex::new(Vec::new());
/// Plugin card text for a plugin skipped at startup.
pub(crate) const SKIPPED_NOTICE: &str =
    "Couldn't start on this Discord, so it's off for now. Restart Discord to try again.";

fn skip_plugin(id: &'static str, reason: String) {
    log::warn!("{id} skipped at startup: {reason}");
    if let Ok(mut skipped) = SKIPPED_PLUGINS.lock() {
        skipped.push((id, reason));
    }
}

/// A plugin's own preparation failed: turn that plugin off for this session and keep
/// starting the rest. Shared prerequisites still fail startup through `?`.
fn optional_plugin<T>(id: &'static str, prepared: Result<T, String>) -> Option<T> {
    match prepared {
        Ok(prepared) => Some(prepared),
        Err(reason) => {
            skip_plugin(id, reason);
            None
        }
    }
}

pub(crate) fn plugin_skipped(id: &str) -> bool {
    SKIPPED_PLUGINS
        .lock()
        .is_ok_and(|skipped| skipped.iter().any(|(plugin, _)| *plugin == id))
}

/// Skipped plugins and why, for runtime-status.json.
pub(crate) fn skipped_plugins() -> Vec<serde_json::Value> {
    SKIPPED_PLUGINS
        .lock()
        .map(|skipped| {
            skipped
                .iter()
                .map(|(id, reason)| serde_json::json!({ "id": id, "reason": reason }))
                .collect()
        })
        .unwrap_or_default()
}

/// A development trial must fail even if discovery fails or identifies a legacy host.
/// Ordinary launches arm the same latch once the section identifies the official adapter.
pub(crate) fn begin_trial() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if std::env::var_os("EMBERCORD_OFFICIAL_UI_TRIAL").is_some_and(|value| value == "1") {
        STARTUP_FAILURE.store(ATTACHMENT_FAILED, Ordering::Release);
        return true;
    }
    false
}
pub(crate) fn startup_failure() -> Option<u32> {
    let code = STARTUP_FAILURE.load(Ordering::Acquire);
    (code != 0).then_some(code)
}

/// A trial may require the official adapter, but cannot change the discovered ABI.
pub(crate) fn selected(
    navigation: desktop::SettingsNavigation,
    require_official: bool,
) -> Result<bool, String> {
    match navigation {
        desktop::SettingsNavigation::OfficialNative => Ok(true),
        desktop::SettingsNavigation::LegacyPhoenixExtension if require_official => {
            Err("official settings trial requires the official navigation profile".into())
        }
        desktop::SettingsNavigation::LegacyPhoenixExtension => Ok(false),
    }
}

/// Development-only, opt-in coarse counters. No native identity, text or address is recorded.
pub(crate) mod render_diagnostics {
    #[cfg(feature = "native-development-hooks")]
    use std::sync::{Mutex, OnceLock};

    #[cfg_attr(not(feature = "native-development-hooks"), allow(dead_code))]
    #[derive(Clone, Copy)]
    pub(crate) enum Event {
        SectionEntry,
        VirtualActivation,
        ActivationNotified,
        SelectedRoute,
        NativeFallback,
        GpuiTrue,
        GpuiFalse,
        GpuiPanic,
        PluginsBeforeField,
        PluginsFieldReady,
        PluginsObserved,
    }
    #[cfg(feature = "native-development-hooks")]
    const LIMIT: u8 = 16;
    #[cfg(feature = "native-development-hooks")]
    #[derive(Default)]
    struct Counters {
        counts: [u64; 11],
        seen: u16,
        writes: u8,
        native_page: Option<u8>,
    }
    #[cfg(feature = "native-development-hooks")]
    impl Counters {
        fn observe(&mut self, event: Event, page: Option<u8>) -> bool {
            if matches!(event, Event::VirtualActivation) {
                // Persist the first render/field stages after each activation, rather than
                // mistaking a previous tab's successful render for the current one.
                self.seen &= !((1 << Event::SelectedRoute as usize)
                    | (1 << Event::GpuiTrue as usize)
                    | (1 << Event::GpuiFalse as usize)
                    | (1 << Event::GpuiPanic as usize)
                    | (1 << Event::PluginsBeforeField as usize)
                    | (1 << Event::PluginsFieldReady as usize)
                    | (1 << Event::PluginsObserved as usize));
            }
            let index = event as usize;
            self.counts[index] = self.counts[index].saturating_add(1);
            if page.is_some() {
                self.native_page = page;
            }
            let first = self.seen & (1 << index) == 0;
            self.seen |= 1 << index;
            // Repeated native frames cannot exhaust the budget before the first click. Later
            // activation/notify snapshots retain useful counts when several tabs are tried.
            if self.writes < LIMIT
                && (first || matches!(event, Event::VirtualActivation | Event::ActivationNotified))
            {
                self.writes += 1;
                true
            } else {
                false
            }
        }
    }
    #[cfg(feature = "native-development-hooks")]
    static COUNTERS: OnceLock<Option<Mutex<Counters>>> = OnceLock::new();

    #[cfg(not(feature = "native-development-hooks"))]
    pub(crate) fn record(_: Event, _: Option<u8>) {}

    #[cfg(feature = "native-development-hooks")]
    pub(crate) fn record(event: Event, page: Option<u8>) {
        let _ = std::panic::catch_unwind(|| {
            let Some(counters) = COUNTERS.get_or_init(|| {
                std::env::var_os("EMBERCORD_OFFICIAL_RENDER_DIAGNOSTICS")
                    .is_some_and(|value| value == "1")
                    .then(|| Mutex::new(Counters::default()))
            }) else {
                return;
            };
            let bytes = {
                let Ok(mut counters) = counters.try_lock() else {
                    return;
                };
                if !counters.observe(event, page) {
                    return;
                }
                serde_json::to_vec_pretty(&serde_json::json!({
                    "enabled": true,
                    "write_number": counters.writes,
                    "write_limit": LIMIT,
                    "section_entry": counters.counts[0],
                    "virtual_activation": counters.counts[1],
                    "activation_notified": counters.counts[2],
                    "selected_route_hit": counters.counts[3],
                    "native_route_fallback": counters.counts[4],
                    "gpui_true": counters.counts[5],
                    "gpui_false": counters.counts[6],
                    "gpui_panic": counters.counts[7],
                    "plugins_before_field": counters.counts[8],
                    "plugins_field_ready": counters.counts[9],
                    "plugins_observed": counters.counts[10],
                    "last_native_page": counters.native_page,
                }))
                .ok()
            }; // No diagnostic lock survives I/O or a native call.
            if let Some(bytes) = bytes
                && let Ok(directory) = embercord_core::data_directory()
            {
                let _ = std::fs::create_dir_all(&directory);
                let _ = std::fs::write(directory.join("official-render-diagnostics.json"), bytes);
            }
        });
    }

    #[cfg(all(feature = "native-development-hooks", test))]
    mod tests {
        use super::*;

        #[test]
        fn native_frames_leave_room_for_activation_and_writes_stay_bounded() {
            let mut counters = Counters::default();
            assert!(counters.observe(Event::SectionEntry, None));
            assert!(counters.observe(Event::NativeFallback, Some(0)));
            for _ in 0..100 {
                assert!(!counters.observe(Event::SectionEntry, None));
                assert!(!counters.observe(Event::NativeFallback, Some(0)));
            }
            assert!(counters.observe(Event::VirtualActivation, Some(0)));
            assert!(counters.observe(Event::SelectedRoute, Some(0)));
            assert!(counters.observe(Event::GpuiTrue, Some(0)));
            assert!(!counters.observe(Event::SelectedRoute, Some(0)));
            assert!(counters.observe(Event::VirtualActivation, Some(0)));
            assert!(counters.observe(Event::SelectedRoute, Some(0)));
            assert!(counters.observe(Event::PluginsBeforeField, None));
            assert!(!counters.observe(Event::PluginsBeforeField, None));
            for _ in 0..100 {
                counters.observe(Event::ActivationNotified, Some(0));
            }
            assert_eq!(counters.writes, LIMIT);
            assert_eq!(counters.counts[Event::SectionEntry as usize], 101);
            assert_eq!(counters.counts[Event::ActivationNotified as usize], 100);
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    privacy: crate::privacy_startup::Prepared,
    controller: crate::settings_official_runtime::Prepared,
    navigation: crate::settings_navigation_hooks::Prepared,
    title: crate::settings_title::Prepared,
    page_area: crate::settings_page_area::Prepared,
    sidebar: crate::sidebar_official::Prepared,
    fields: crate::fields::Prepared,
    controls: crate::native_controls::Prepared,
    #[cfg(target_arch = "x86_64")]
    artwork: Option<crate::native_ready_image::Prepared>,
    commands: Result<crate::command_runtime::OfficialPrepared, String>,
    ordinary_text: crate::message_events::ordinary::Prepared,
    workspace_owner: crate::workspace_route::PreparedOwner,
    workspace_selection: Result<crate::workspace_route::PreparedOfficialPrimary, String>,
    workspace_draft: Option<Result<crate::composer_draft::WorkspacePrepared, String>>,
    #[cfg(target_arch = "x86_64")]
    updater_account: Option<crate::update_account::Prepared>,
    pin_workspace: Option<crate::composer_draft::WorkspacePrepared>,
    #[cfg(target_arch = "x86_64")]
    pin_header: Option<crate::pin_dms::header::Secondary>,
    #[cfg(target_arch = "x86_64")]
    pin_sidebar: Option<crate::pin_dms::sidebar::Prepared>,
    #[cfg(target_arch = "x86_64")]
    pin_submenu: Option<crate::pin_dms::submenu::Prepared>,
    #[cfg(target_arch = "x86_64")]
    workspace_popup: Option<crate::context_menu::popup::Prepared>,
    composer_controls: Result<
        (
            crate::composer_ui::PreparedTooltip,
            crate::composer_ui::official::Prepared,
        ),
        String,
    >,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    workspace_navigation: Option<crate::workspace_route::diagnostics::Prepared>,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    composer_controls_observation: Option<crate::composer_ui::official_observation::Prepared>,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    message_cache_observation: Option<crate::message_cache_observation::Prepared>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    gateway_dispatch_observation: Option<crate::gateway_dispatch_observation::Prepared>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    image_viewer_observation: Option<crate::image_zoom_observation::Prepared>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    edited_marker_observation: Option<crate::message_logger_edited_marker::Prepared>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    logger_workspace: Option<crate::composer_draft::WorkspacePrepared>,
    composer_receiver: Option<Result<crate::composer_lifecycle::official::Prepared, String>>,
    input: crate::input::Prepared,
    modal: crate::modal::Prepared,
    menu: crate::context_menu::official::Prepared,
    message: crate::message::Prepared,
    call: usize,
    no_f1: Result<crate::no_f1::Prepared, String>,
    no_reply_mention: Result<crate::no_reply_mention::Prepared, String>,
    message_click: Result<crate::message_click_runtime::Prepared, String>,
    #[cfg(target_arch = "x86_64")]
    valid_reply: Option<crate::valid_reply::native::Prepared>,
    #[cfg(target_arch = "x86_64")]
    paired_voice: Option<crate::voice_chat_double_click::native::Prepared>,
    #[cfg(target_arch = "x86_64")]
    server_info: Option<crate::server_info::native::Prepared>,
    #[cfg(target_arch = "x86_64")]
    read_all: Option<crate::read_all_notifications_button::native::Prepared>,
    #[cfg(target_arch = "x86_64")]
    game_activity: Option<crate::game_activity_toggle::native::Prepared>,
    #[cfg(target_arch = "x86_64")]
    relationships: Option<crate::relationship_notifier::native::Prepared>,
    send_to: Result<crate::send_to::Prepared, String>,
    typing: Result<crate::typing_motion::Prepared, String>,
    #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
    image_quality: Option<crate::fix_images_quality::runtime::Prepared>,
    roles: Result<crate::always_expand_roles::Prepared, String>,
}

/// A Workspace reader needs both capabilities. Preserve both causes even
/// when neither is available and never call a dependent preparer on failure.
fn workspace_sources<'a, C, M>(
    commands: &'a Result<C, String>,
    messages: &'a Result<M, String>,
) -> Result<(&'a C, &'a M), String> {
    match (commands, messages) {
        (Ok(c), Ok(m)) => Ok((c, m)),
        (Err(c), Err(m)) => Err(format!(
            "Commands unavailable ({c}). Message input unavailable ({m})."
        )),
        (Err(c), _) => Err(format!("Commands unavailable ({c}).")),
        (_, Err(m)) => Err(format!("Message input unavailable ({m}).")),
    }
}

/// Shared pure preflight for loaded startup and the opt-in on-disk fixture. Never publishes
/// fake GPUI pointers or invokes a native constructor, callback, getter or serializer.
fn prepare_native(
    scan: &ReferenceScan<'_, '_>,
    section: &desktop::Section,
    base: &desktop::Gpui,
    layout: &desktop::GpuiLayout,
    checks: crate::config::StartupChecks,
) -> Result<Prepared, String> {
    if section.navigation != desktop::SettingsNavigation::OfficialNative
        || base.div_push_any.is_none()
    {
        return Err(
            "official settings require the independent navigation and AnyElement child profiles"
                .into(),
        );
    }
    // Test-runner only. The existing offline preflight can identify repeated
    // work without any clocks, counters or output in the shipped runtime.
    #[cfg(test)]
    let mut split = tests::preflight_splits();
    let sidebar = crate::sidebar_official_locators::locate_scanned(scan, section.page_offset)?;
    let entity = crate::settings_entity_locators::locate_scanned(scan, sidebar.callback_vtable)?;
    let context =
        crate::settings_entity_locators::locate_render_context(scan, section.func, &entity)?;
    let controller =
        crate::settings_official_runtime::prepare(entity, context, section.page_offset)?;
    let navigation = crate::settings_navigation_hooks::prepare_scanned(
        scan,
        &entity,
        sidebar.callback_vtable,
        section.page_offset,
    )?;
    let title = crate::settings_title::prepare_scanned(scan, &sidebar, &entity)?;
    let page_area =
        crate::settings_page_area::prepare_scanned(scan, title.metadata(), &entity, &sidebar)?;
    #[cfg(all(windows, target_arch = "x86_64"))]
    let gateway_dispatch_slot = sidebar.construct.dispatch_pointer;
    let icons = crate::button_locators::sidebar_icons(scan);
    let sidebar = crate::sidebar_official::prepare(scan, sidebar, icons)?;
    #[cfg(test)]
    split("settings navigation");
    let fields = crate::fields::prepare(scan)?;
    let mut controls = crate::native_controls::prepare(scan);
    #[cfg(target_arch = "x86_64")]
    let server = checks.all() || crate::server_info::native::requested();
    #[cfg(not(target_arch = "x86_64"))]
    let server = false;
    #[cfg(target_arch = "x86_64")]
    let game_activity = checks.all() || crate::game_activity_toggle::native::requested();
    #[cfg(not(target_arch = "x86_64"))]
    let game_activity = false;
    #[cfg(feature = "native-development-hooks")]
    let other_artwork = || -> Result<_, String> {
        let required = [
            "EMBERCORD_OFFICIAL_SILENT_TYPING_PREVIEW",
            "EMBERCORD_OFFICIAL_MESSAGE_LOGGER_STILL_FIXTURE",
        ]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|flag| flag == "1"));
        Ok(if required {
            Some(crate::native_ready_image::prepare(scan)?)
        } else if crate::message_logger_rows::ready_images_requested()
            || std::env::var_os("EMBERCORD_OFFICIAL_TIMESTAMP_PICKER_FIXTURE")
                .is_some_and(|flag| flag == "1")
        {
            crate::native_ready_image::prepare(scan).ok()
        } else {
            None
        })
    };
    #[cfg(target_arch = "x86_64")]
    let artwork = if server || game_activity {
        Some(crate::native_ready_image::prepare(scan)?)
    } else {
        #[cfg(feature = "native-development-hooks")]
        { other_artwork()? }
        #[cfg(not(feature = "native-development-hooks"))]
        { None }
    };
    #[cfg(test)]
    split("fields and controls");
    let commands = crate::command_runtime::prepare_official(scan);
    let ordinary_text = crate::message_events::ordinary::locate(
        scan,
        commands.as_ref().map_err(Clone::clone)?.metadata(),
    )?;
    #[cfg(test)]
    split("commands");
    #[cfg(feature = "native-development-hooks")]
    if crate::composer_lifecycle::typing_isolation::requested()
        && (!no_send_trial_requested()
            || !std::env::var_os("EMBERCORD_OFFICIAL_TIMESTAMP_COMPOSER_INSERT")
                .is_some_and(|v| v == "1")
            || !crate::composer_lifecycle::official::insertion_requested())
    {
        return Err(
            "Isolated editor requires the guarded timestamp picker and main receiver".into(),
        );
    }
    if no_send_trial_requested() {
        commands
            .as_ref()
            .map_err(|error| format!("required no-send command trial: {error}"))?;
    }
    let workspace_owner = crate::workspace_route::prepare_owner_scanned(scan)?;
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let workspace_navigation = crate::workspace_route::diagnostics::prepare(scan)?;
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let composer_controls_observation =
        crate::composer_ui::official_observation::prepare(scan, base.div_into_any)?;
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let message_cache_observation = crate::message_cache_observation::prepare(scan)?;
    #[cfg(test)]
    split("workspace owner and observations");
    let input = crate::input::prepare_scanned(scan)?;
    let modal =
        crate::modal::prepare_for(scan, input.mouse(), base.div_into_any, layout.div, checks)?;
    #[cfg(test)]
    split("input and modal");
    let menu = crate::context_menu::official::prepare_for(scan, checks)?;
    controls.verify_panel_slider(scan, &workspace_owner, entity.strong_drop);
    let owned_labels = controls.verify_label_copy(menu.label_metadata().from_utf8);
    #[cfg(feature = "native-development-hooks")]
    if !owned_labels
        && std::env::var_os("EMBERCORD_OFFICIAL_TIMESTAMP_PICKER_FIXTURE").is_some_and(|v| v == "1")
    {
        return Err("Timestamp example ownership unavailable on the active select".into());
    }
    #[cfg(not(feature = "native-development-hooks"))]
    if !owned_labels {
        if checks.all() {
            return Err("Timestamp format labels unavailable on the active select".into());
        }
        log::warn!("Timestamp format labels unavailable on the active select");
    }
    #[cfg(test)]
    split("menus");
    let message = crate::message::prepare_official_scanned(scan, &menu.metadata().1.selected)?;
    let no_reply_mention = crate::no_reply_mention::prepare_official_scanned(
        scan,
        menu.metadata().0,
        menu.metadata().1,
    );
    let message_click = crate::message_click_runtime::prepare_official_scanned(
        scan,
        base,
        &layout.div,
        menu.metadata().0,
        menu.metadata().1,
    );
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let gateway_dispatch_observation = crate::gateway_dispatch_observation::prepare(
        scan,
        gateway_dispatch_slot,
        message_click.as_ref().ok(),
        &menu.metadata().1.selected,
    )?;
    #[cfg(test)]
    split("message actions");
    let workspace_selection =
        crate::workspace_route::prepare_official_primary(scan, &workspace_owner, &entity);
    let draft_in_scope = crate::draft_runtime::in_scope();
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let logger_requested = crate::message_logger_fixture::enabled()
        || crate::message_logger_background::requested()
        || crate::context_menu::official::conversation::requested();
    #[cfg(all(
        not(feature = "native-development-hooks"),
        windows,
        target_arch = "x86_64"
    ))]
    let logger_requested = checks.all() || crate::config::active_profile("MessageLogger").is_some();
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    let logger_requested = false;
    let pins = crate::pin_dms::startup_enabled_for(checks);
    #[cfg(target_arch = "x86_64")]
    let replies = checks.all() || crate::valid_reply::native::requested();
    #[cfg(not(target_arch = "x86_64"))]
    let replies = false;
    #[cfg(target_arch = "x86_64")]
    let voice = checks.all() || crate::voice_chat_double_click::native::requested();
    #[cfg(not(target_arch = "x86_64"))]
    let voice = false;
    #[cfg(target_arch = "x86_64")]
    let read_all = checks.all() || crate::read_all_notifications_button::native::requested();
    #[cfg(not(target_arch = "x86_64"))]
    let read_all = false;
    #[cfg(target_arch = "x86_64")]
    let relationships = checks.all() || crate::relationship_notifier::native::requested();
    #[cfg(not(target_arch = "x86_64"))]
    let relationships = false;
    #[cfg(target_arch = "x86_64")]
    let updater_account = crate::update_host::account_binding_enabled();
    #[cfg(not(target_arch = "x86_64"))]
    let updater_account = false;
    let workspace_reader = (relationships
        || draft_in_scope
        || logger_requested
        || pins
        || replies
        || voice
        || server
        || read_all
        || game_activity
        || updater_account)
        .then(|| {
            let (command, messages) = workspace_sources(&commands, &message_click)?;
            messages.prepare_workspace_draft(scan, command.composer())
        });
    if let Some(Err(error)) = &workspace_reader {
        // This is the common prerequisite for pins, history and drafts.
        // Keep one actionable report when several consumers are active.
        log::warn!("Workspace reader unavailable. {error}");
        #[cfg(test)]
        eprintln!("offline preflight Workspace reader unavailable. {error}");
    }
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let logger_workspace = if logger_requested {
        workspace_reader.clone().transpose()?
    } else {
        None
    };
    // History is optional. Losing the reader must leave the ordinary
    // message menu intact. Admit delivery only with a matching workspace.
    #[cfg(all(not(feature = "native-development-hooks"), windows, target_arch = "x86_64"))]
    let logger_workspace = workspace_reader
        .as_ref()
        .filter(|_| logger_requested)
        .and_then(|reader| reader.as_ref().ok().copied());
    #[cfg(all(not(feature = "native-development-hooks"), windows, target_arch = "x86_64"))]
    let gateway_dispatch_observation = if logger_workspace.is_some() {
        crate::gateway_dispatch_observation::prepare(
            scan,
            gateway_dispatch_slot,
            message_click.as_ref().ok(),
            &menu.metadata().1.selected,
        )
        .unwrap_or_else(|error| {
            log::warn!("MessageLogger delivery unavailable: {error}");
            #[cfg(test)]
            eprintln!("offline preflight history: {error}");
            None
        })
    } else {
        None
    };
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let edited_marker_observation = crate::message_logger_edited_marker::prepare(scan)?;
    #[cfg(all(
        not(feature = "native-development-hooks"),
        windows,
        target_arch = "x86_64"
    ))]
    let edited_marker_observation = gateway_dispatch_observation.as_ref().and_then(|_| {
        crate::message_logger_edited_marker::prepare(scan)
            .inspect_err(|_| log::warn!("MessageLogger edited label unavailable"))
            .ok()
    });
    let pin_workspace = workspace_reader
        .as_ref()
        .filter(|_| pins)
        .and_then(|reader| reader.as_ref().ok().copied());
    #[cfg(target_arch = "x86_64")]
    let valid_reply = if replies {
        workspace_selection.as_ref().map_err(Clone::clone)?;
        crate::input::verify_owned_hover(scan, base, &layout.div, modal.dismiss_metadata())?;
        let source = message_click.as_ref().map_err(Clone::clone)?;
        let workspace = workspace_reader.as_ref()
            .ok_or("ValidReply workspace unavailable")?.as_ref().map_err(Clone::clone)?;
        Some(crate::valid_reply::native::prepare(scan, source, *workspace)?)
    } else {
        None
    };
    #[cfg(target_arch = "x86_64")]
    let paired_voice = if voice {
        workspace_selection.as_ref().map_err(Clone::clone)?;
        let workspace = workspace_reader.as_ref()
            .ok_or("VoiceChatDoubleClick workspace unavailable")?.as_ref().map_err(Clone::clone)?;
        Some(crate::voice_chat_double_click::native::prepare(scan, *workspace, entity.downgrade)?)
    } else {
        None
    };
    #[cfg(target_arch = "x86_64")]
    let server_info = if server {
        workspace_selection.as_ref().map_err(Clone::clone)?;
        let workspace = workspace_reader.as_ref()
            .ok_or("ServerInfo workspace unavailable")?.as_ref().map_err(Clone::clone)?;
        let store = message_click.as_ref().map_err(Clone::clone)?
            .server_info_store().ok_or("ServerInfo Store unavailable")?;
        let notify = commands.as_ref().map_err(Clone::clone)?.composer().context_notify;
        optional_plugin("ServerInfo", crate::server_info::native::prepare(scan, store, *workspace, notify))
    } else {
        None
    };
    #[cfg(target_arch = "x86_64")]
    let read_all = if read_all {
        workspace_selection.as_ref().map_err(Clone::clone)?;
        let workspace = workspace_reader.as_ref()
            .ok_or("Read All workspace unavailable")?.as_ref().map_err(Clone::clone)?;
        let store = message_click.as_ref().map_err(Clone::clone)?
            .server_info_store().ok_or("Read All Store unavailable")?;
        optional_plugin(
            "ReadAllNotificationsButton",
            crate::read_all_notifications_button::native::prepare(scan, base, store, *workspace),
        )
    } else {
        None
    };
    #[cfg(target_arch = "x86_64")]
    let game_activity = if game_activity {
        workspace_selection.as_ref().map_err(Clone::clone)?;
        let workspace = workspace_reader.as_ref()
            .ok_or("Activity Workspace unavailable")?.as_ref().map_err(Clone::clone)?;
        let store = message_click.as_ref().map_err(Clone::clone)?
            .server_info_store().ok_or("Activity Store unavailable")?;
        optional_plugin(
            "GameActivityToggle",
            crate::game_activity_toggle::native::prepare(scan, base, store, *workspace),
        )
    } else { None };
    #[cfg(target_arch = "x86_64")]
    let relationships = if relationships {
        crate::input::verify_owned_hover(scan, base, &layout.div, modal.dismiss_metadata())?;
        workspace_selection.as_ref().map_err(Clone::clone)?;
        let workspace = workspace_reader.as_ref()
            .ok_or("RelationshipNotifier Workspace unavailable")?.as_ref().map_err(Clone::clone)?;
        let source = message_click.as_ref().map_err(Clone::clone)?;
        let store = source.server_info_store().ok_or("RelationshipNotifier Store unavailable")?;
        let accounts = source.account_reader().ok_or("RelationshipNotifier account unavailable")?;
        let shared_logout = gateway_dispatch_observation.as_ref().is_some_and(|g| g.owns_logout());
        optional_plugin("RelationshipNotifier", crate::relationship_notifier::native::prepare(
            scan, store, accounts, *workspace, gateway_dispatch_slot, shared_logout,
        ))
    } else { None };
    #[cfg(target_arch = "x86_64")]
    let updater_account = updater_account
        .then(|| {
            workspace_selection.as_ref().map_err(Clone::clone)?;
            let workspace = *workspace_reader
                .as_ref()
                .ok_or("Updater Workspace unavailable")?
                .as_ref()
                .map_err(Clone::clone)?;
            let account = message_click
                .as_ref()
                .map_err(Clone::clone)?
                .account_reader()
                .ok_or("Updater account unavailable")?;
            let shared_logout = gateway_dispatch_observation
                .as_ref()
                .is_some_and(|plan| plan.owns_logout())
                || relationships
                    .as_ref()
                    .and_then(|host| host.routes.as_ref())
                    .is_some_and(|routes| routes.logout.is_some());
            let logout = (!shared_logout)
                .then(|| crate::message_logger_logout::prepare(scan, account))
                .transpose()?;
            Ok::<_, String>(crate::update_account::Prepared { workspace, logout })
        })
        .transpose()?;
    let workspace_draft = workspace_reader.filter(|_| draft_in_scope);
    let composer_controls = (|| {
        let command = commands.as_ref().map_err(Clone::clone)?;
        let row = crate::composer_ui::official::prepare(scan, command.composer())?;
        let tooltip = crate::composer_ui::prepare_official_tooltip_scanned(scan, base, layout)?;
        Ok((tooltip, row))
    })();
    let composer_receiver = crate::composer_lifecycle::official::requested().then(|| {
        workspace_selection.as_ref().map_err(Clone::clone)?;
        // The ordinary composer uses the shared pane and model projections.
        // Only a draft consumer requires the separate Workspace draft getter.
        if let Some(draft) = &workspace_draft {
            draft.as_ref().map_err(Clone::clone)?;
        }
        composer_controls.as_ref().map_err(Clone::clone)?;
        message_click
            .as_ref()
            .map_err(Clone::clone)?
            .prepare_composer_receiver(
                scan,
                commands.as_ref().map_err(Clone::clone)?.composer(),
                modal.focus_metadata().2,
            )
    });
    #[cfg(test)]
    split("workspace and composer");
    let privacy = crate::privacy_startup::prepare(scan);
    privacy.validate_requested()?;
    #[cfg(test)]
    split("privacy");
    // Plugin-only native pieces: a failure turns those plugins off, not Embercord.
    #[cfg(target_arch = "x86_64")]
    let workspace_popup = if pins || game_activity.is_some() {
        let popup = crate::context_menu::popup::prepare(scan);
        if popup.is_none() {
            if pins {
                skip_plugin("PinDMs", "Workspace popup unavailable".into());
            }
            if game_activity.is_some() {
                skip_plugin("GameActivityToggle", "Workspace popup unavailable".into());
            }
        }
        popup
    } else {
        None
    };
    #[cfg(target_arch = "x86_64")]
    let game_activity = game_activity.filter(|_| !plugin_skipped("GameActivityToggle"));
    #[cfg(target_arch = "x86_64")]
    let (pin_header, pin_submenu, pin_sidebar) = match (pins && !plugin_skipped("PinDMs"))
        .then(|| optional_plugin("PinDMs", (|| -> Result<_, String> {
            pin_workspace.as_ref().ok_or("PinDMs Workspace unavailable")?;
            Ok((
                crate::pin_dms::header::Secondary::prepare(scan)
                    .ok_or("PinDMs header input unavailable")?,
                crate::pin_dms::submenu::Prepared::prepare(scan, menu.metadata())
                    .ok_or("PinDMs native submenu unavailable")?,
                crate::pin_dms::sidebar::prepare(scan)?,
            ))
        })()))
        .flatten()
    {
        Some((header, submenu, sidebar)) => (Some(header), Some(submenu), Some(sidebar)),
        None => (None, None, None),
    };
    let pin_workspace = pin_workspace.filter(|_| !plugin_skipped("PinDMs"));
    let prepared = Prepared {
        privacy,
        controller,
        navigation,
        title,
        page_area,
        sidebar,
        fields,
        controls,
        #[cfg(target_arch = "x86_64")]
        artwork,
        commands,
        ordinary_text,
        workspace_owner,
        workspace_selection,
        workspace_draft,
        #[cfg(target_arch = "x86_64")]
        updater_account,
        #[cfg(target_arch = "x86_64")]
        pin_header,
        #[cfg(target_arch = "x86_64")]
        workspace_popup,
        #[cfg(target_arch = "x86_64")]
        pin_submenu,
        #[cfg(target_arch = "x86_64")]
        pin_sidebar,
        pin_workspace,
        composer_controls,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        workspace_navigation,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        composer_controls_observation,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        message_cache_observation,
        #[cfg(all(windows, target_arch = "x86_64"))]
        gateway_dispatch_observation,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        image_viewer_observation: crate::image_zoom_observation::prepare(scan)?,
        #[cfg(all(not(feature = "native-development-hooks"), windows, target_arch = "x86_64"))]
        image_viewer_observation: Some(crate::image_zoom_observation::prepare_normal(scan)?),
        #[cfg(all(windows, target_arch = "x86_64"))]
        edited_marker_observation,
        #[cfg(all(windows, target_arch = "x86_64"))]
        logger_workspace,
        composer_receiver,
        input,
        modal,
        menu,
        message,
        call: section_call(scan, section.func)?,
        no_f1: crate::no_f1::prepare_scanned(scan),
        no_reply_mention,
        message_click,
        #[cfg(target_arch = "x86_64")]
        valid_reply,
        #[cfg(target_arch = "x86_64")]
        paired_voice,
        #[cfg(target_arch = "x86_64")]
        server_info,
        #[cfg(target_arch = "x86_64")]
        read_all,
        #[cfg(target_arch = "x86_64")]
        game_activity,
        #[cfg(target_arch = "x86_64")]
        relationships,
        send_to: crate::send_to::prepare_official(scan),
        typing: crate::typing_motion::prepare_scanned(scan),
        #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
        image_quality: crate::fix_images_quality::runtime::prepare(scan),
        roles: crate::always_expand_roles::prepare_scanned(scan),
    };
    #[cfg(test)]
    split("remaining controls and plugins");
    Ok(prepared)
}

fn section_call(scan: &ReferenceScan<'_, '_>, section: usize) -> Result<usize, String> {
    let calls = scan.code_refs(section..section + 1);
    let [reference] = calls.as_slice() else {
        return Err("official section caller family changed".into());
    };
    if !reference.line.text.starts_with("call ")
        || scan.read(reference.line.addr, 1) != Some(&[0xe8])
    {
        return Err("official section is not reached through the proved direct call".into());
    }
    let (begin, end) = scan
        .function_bounds(reference.function)
        .ok_or("official section caller bounds")?;
    let body = x86::disasm(
        scan.read(begin, end - begin)
            .ok_or("official section caller body")?,
        begin,
        usize::MAX,
    );
    let at = body
        .iter()
        .position(|line| line.addr == reference.line.addr)
        .ok_or("official section call boundary")?;
    let expected = [
        "mov rdx,[rdi]",
        "mov r8,[rdi+8]",
        "mov r9,[rdi+10h]",
        "movups xmm0,[rdi+18h]",
        "movups [rsp+20h],xmm0",
        "mov rcx,rsi",
    ];
    if at < expected.len()
        || !body[at - expected.len()..at]
            .iter()
            .map(|line| line.text.as_str())
            .eq(expected)
    {
        return Err("official section six-argument forwarding changed".into());
    }
    Ok(reference.line.addr)
}

pub(crate) fn no_send_trial_requested() -> bool {
    cfg!(feature = "native-development-hooks")
        && std::env::var_os("EMBERCORD_COMMAND_NO_SEND").is_some_and(|value| value == "1")
}

/// Launcher-set capability keys. They hand one local capability to the child
/// (bootstrap support, health event, commit descriptor, restart digest) and
/// none of them selects a stage or decision inside `prepare_native`. The
/// health descriptor and the commit descriptor even carry a fresh value on
/// every launch, so including them would make the variant unique per launch
/// and defeat warm reuse across normal and post-update launches. The test
/// fixture file name is not a behavior gate either. Its actual file identity
/// is independently checked by both cache readers.
fn launcher_capability(name: &str) -> bool {
    matches!(
        name,
        embercord_core::bootstrap_handoff::ENV_KEY
            | embercord_core::launch_health::ENV_KEY
            | embercord_core::launch_commit::ENV_KEY
            | embercord_core::restart::LAUNCHER
    )
}

/// The sorted gate digest input. Pure so the launcher-capability exclusion is
/// testable without mutating the process environment.
fn variant_gates(vars: impl IntoIterator<Item = (String, String)>) -> Vec<String> {
    let mut gates: Vec<String> = Vec::new();
    for (name, value) in vars {
        if name.starts_with("EMBERCORD_") || name.starts_with("SUNBIRD_") {
            if !launcher_capability(&name) && name != "EMBERCORD_OFFLINE_PHOENIX" {
                gates.push(format!("{name}={value}"));
            }
        }
    }
    gates.sort();
    gates
}

/// The plan-generation digest. Every input that selects stages or decisions
/// inside `prepare_native` is covered: the checks profile, the saved profile
/// bytes, the environment gates and the release version. A different digest
/// is a different plan, so a stored record becomes stale rather than reused.
fn prepared_variant(checks: &str) -> [u8; 32] {
    let mut input: Vec<u8> = Vec::new();
    // A changed startup implementation must never inherit an older plan
    // solely because two local candidates share a package version.
    input.extend_from_slice(&Sha256::digest(include_bytes!("settings_official.rs")));
    input.extend_from_slice(checks.as_bytes());
    input.push(0);
    let profile = serde_json::to_vec(&*crate::config::snapshot()).unwrap_or_default();
    input.extend_from_slice(&profile.len().to_le_bytes());
    input.extend_from_slice(&profile);
    input.push(0);
    for gate in variant_gates(std::env::vars()) {
        input.extend_from_slice(gate.as_bytes());
        input.push(0);
    }
    input.push(u8::from(crate::update_host::account_binding_enabled()));
    input.extend_from_slice(env!("CARGO_PKG_VERSION").as_bytes());
    let digest = Sha256::digest(&input);
    let mut variant = [0u8; 32];
    variant.copy_from_slice(digest.as_slice());
    variant
}

use crate::prepared_record::validation_points;

/// The outcome of one production warm: the shared map outcome and whether
/// the prepared plan persisted with its revalidation points.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct WarmReport {
    pub map: &'static str,
    pub plan_stored: bool,
    pub plan_reused: bool,
    pub point_count: usize,
}

/// Exercise production preparation and reuse in a disposable directory.
/// File-only data cannot replace a live absolute-address plan.
#[cfg(test)]
pub(crate) fn warm_production_records(image: &Image<'_>) -> Result<WarmReport, String> {
    // Only the explicit, isolated fixture may write precomputation records.
    // In particular a file-based test must never replace a usable live plan.
    let (section, base, layout) = match cached_ui(image) {
        Some(found) => found,
        None => {
            let section = desktop::settings_section(image)
                .inspect_err(|_| desktop::release_call_index())?;
            if section.navigation != desktop::SettingsNavigation::OfficialNative {
                return Err("independent official settings require the official navigation profile".into());
            }
            let base = desktop::gpui(image)?;
            let layout = desktop::gpui_layouts(image, &base)?;
            if !store_ui(image, &section, &base, &layout) {
                return Err("cannot persist the verified UI foundation".into());
            }
            (section, base, layout)
        }
    };
    let variant = prepared_variant("profile");
    // The map record is keyed by the host identity alone. The persistent scan
    // loads a valid record or builds and persists a fresh one.
    let scan = ReferenceScan::persistent(image, reference_scan::record_path().as_deref());
    let map = scan.stats().map;
    if let Some(record) = prepared_record::record_path()
        && let Ok(loaded) = prepared_record::load::<Prepared>(image, &record, &variant)
        && loaded.value.privacy.validate_requested().is_ok()
    {
        desktop::release_call_index();
        return Ok(WarmReport {
            map, plan_stored: false, plan_reused: true, point_count: loaded.point_count,
        });
    }
    let prepared =
        prepare_native(&scan, &section, &base, &layout, crate::config::StartupChecks::Profile)?;
    desktop::release_call_index();
    let mut plan_stored = false;
    let mut point_count = 0usize;
    if let Some(path) = prepared_record::record_path() {
        let image_base = image.pdata.map_or(0, |(base, _, _)| base);
        if let Ok(payload) = serde_json::to_value(&prepared) {
            let points = validation_points(image, &payload, image_base);
            point_count = points.len();
            plan_stored = prepared_record::store(image, &path, &variant, &prepared, &points);
        }
    }
    Ok(WarmReport {
        map,
        plan_stored,
        plan_reused: false,
        point_count,
    })
}

// UI discovery is independent of the plugin profile. A record is usable
// only for the same host, load base, runtime inputs and verified function bodies.
// Control discovery and the service gate still run on every launch.
pub(crate) type Foundation = (desktop::Gpui, desktop::GpuiLayout);
type UiRecord = (desktop::Section, desktop::Gpui, desktop::GpuiLayout);

fn ui_variant() -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"official-foundation-v1");
    digest.update(env!("CARGO_PKG_VERSION"));
    digest.update(include_bytes!("gpui.rs"));
    digest.update(include_bytes!("settings_official.rs"));
    digest.finalize().into()
}

pub(crate) fn cached_ui(image: &Image<'_>) -> Option<UiRecord> {
    if cfg!(feature = "native-development-hooks") {
        return None;
    }
    let path = prepared_record::record_path()?.with_file_name("ui.bin");
    let loaded = prepared_record::load::<UiRecord>(image, &path, &ui_variant()).ok()?;
    let (section, builders, layout) = loaded.value;
    if section.navigation != desktop::SettingsNavigation::OfficialNative
        || !image.is_code(section.func) || !image.is_code(builders.div_new)
        || !image.is_code(builders.button_new) || !image.is_code(builders.switch_new)
        || image.read(builders.caller_loc, 1).is_none()
    {
        return None;
    }
    Some((section, builders, layout))
}

fn remember_ui(image: &Image<'_>, section: &desktop::Section) -> bool {
    if cfg!(feature = "native-development-hooks") { return false; }
    let (Some(builders), Some(layout)) = (gpui::native_builders(), gpui::layout()) else {
        return false;
    };
    store_ui(image, section, builders, layout)
}

fn store_ui(
    image: &Image<'_>,
    section: &desktop::Section,
    builders: &desktop::Gpui,
    layout: &desktop::GpuiLayout,
) -> bool {
    let (Some(path), Some((base, _, _))) = (prepared_record::record_path(), image.pdata)
    else { return false };
    let value = (section, builders, layout);
    let Ok(payload) = serde_json::to_value(value) else { return false };
    let points = validation_points(image, &payload, base);
    if section.navigation != desktop::SettingsNavigation::OfficialNative
        || !points.iter().any(|p| p.address == section.func)
    {
        return false;
    }
    prepared_record::store(image, &path.with_file_name("ui.bin"), &ui_variant(), &value, &points)
}

pub(crate) fn install(image: &Image<'static>, section: desktop::Section, foundation: Option<Foundation>) -> Result<(), String> {
    // Errors and panics during preflight or attachment must stop the pre-entry child. Only
    // the final commit after all required adapters are ready can clear this latch.
    STARTUP_FAILURE.store(ATTACHMENT_FAILED, Ordering::Release);
    if section.navigation != desktop::SettingsNavigation::OfficialNative {
        return Err("independent official settings require the official navigation profile".into());
    }
    if let Err(failure) = crate::config::check_catalog_startup() {
        use embercord_core::catalog_activation::{PACKAGE_COLLISION, PACKAGE_COLLISION_EXIT};
        return Err(match failure {
            crate::config::CatalogFailure::PackageCollision => {
                STARTUP_FAILURE.store(PACKAGE_COLLISION_EXIT, Ordering::Release);
                PACKAGE_COLLISION.into()
            }
            crate::config::CatalogFailure::Unavailable => {
                "Could not verify this update's plugin catalog.".into()
            }
        });
    }
    let reused_ui = foundation.is_some();
    if !gpui::locate_with_foundation(image, foundation) {
        return Err(format!(
            "official native widget foundation did not validate: {}",
            gpui::discovery_error().unwrap_or("no discovery error was recorded")
        ));
    }
    let stored_ui = !reused_ui && remember_ui(image, &section);
    let variant = prepared_variant("profile");
    let record = prepared_record::record_path();
    let mut miss = None;
    let warm = record.as_deref().and_then(|path| {
        match prepared_record::load::<Prepared>(image, path, &variant) {
            Ok(loaded) if loaded.value.privacy.validate_requested().is_ok() => {
                Some((loaded.value, loaded.point_count))
            }
            Ok(_) => {
                miss = Some("PrivacyPolicy".into());
                None
            }
            Err(cold) => {
                miss = Some(format!("{cold:?}"));
                log::debug!("prepared plan not reused: {cold:?}");
                None
            }
        }
    });
    let warm_reused = warm.is_some();
    let mut compatibility: Option<&'static str> = None;
    let mut stored = false;
    let mut point_count = 0usize;
    let prepared = match warm {
        Some((value, count)) => {
            point_count = count;
            Ok(value)
        }
        None => {
            let result = (|| -> Result<_, String> {
                #[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
                match cold_compatibility::prepare(
                    image,
                    &section,
                    gpui::native_builders().ok_or("official native builders unavailable")?,
                    gpui::layout().ok_or("official native layouts unavailable")?,
                ) {
                    Ok(value) => {
                        compatibility = Some("verified");
                        return Ok(value);
                    }
                    Err(reason) => compatibility = Some(reason),
                }
                let scan =
                    ReferenceScan::persistent(image, reference_scan::record_path().as_deref());
                prepare_native(
                    &scan,
                    &section,
                    gpui::native_builders().ok_or("official native builders unavailable")?,
                    gpui::layout().ok_or("official native layouts unavailable")?,
                    crate::config::StartupChecks::Profile,
                )
            })();
            if let (Ok(value), Some(path)) = (&result, record.as_deref()) {
                let base = image.pdata.map_or(0, |(base, _, _)| base);
                if let Ok(payload) = serde_json::to_value(value) {
                    let points = validation_points(image, &payload, base);
                    point_count = points.len();
                    stored = prepared_record::store(image, path, &variant, value, &points);
                }
            }
            result
        }
    };
    desktop::release_call_index();
    if let Ok(dir) = embercord_core::data_directory() {
        let _ = std::fs::create_dir_all(&dir);
        let status = serde_json::json!({
            "process_id": std::process::id(),
            "reused_ui": reused_ui,
            "stored_ui": stored_ui,
            "plan_miss": miss,
            "compatibility": compatibility,
            "reused_plan": warm_reused,
            "stored_plan": stored,
            "revalidation_points": point_count,
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&status) {
            let _ = std::fs::write(dir.join("prepared-plan-status.json"), bytes);
        }
    }
    let Prepared {
        privacy,
        controller,
        navigation,
        title,
        page_area,
        sidebar,
        fields,
        controls,
        #[cfg(target_arch = "x86_64")]
        artwork,
        commands,
        ordinary_text,
        workspace_owner,
        workspace_selection,
        workspace_draft,
        #[cfg(target_arch = "x86_64")]
        updater_account,
        #[cfg(target_arch = "x86_64")]
        pin_header,
        #[cfg(target_arch = "x86_64")]
        pin_sidebar,
        #[cfg(target_arch = "x86_64")]
        pin_submenu,
        #[cfg(target_arch = "x86_64")]
        workspace_popup,
        pin_workspace,
        composer_controls,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        workspace_navigation,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        composer_controls_observation,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        message_cache_observation,
        #[cfg(all(windows, target_arch = "x86_64"))]
        gateway_dispatch_observation,
        #[cfg(all(windows, target_arch = "x86_64"))]
        image_viewer_observation,
        #[cfg(all(windows, target_arch = "x86_64"))]
        edited_marker_observation,
        #[cfg(all(windows, target_arch = "x86_64"))]
        logger_workspace,
        composer_receiver,
        input,
        modal,
        menu,
        message,
        call,
        no_f1,
        no_reply_mention,
        message_click,
        #[cfg(target_arch = "x86_64")]
        valid_reply,
        #[cfg(target_arch = "x86_64")]
        paired_voice,
        #[cfg(target_arch = "x86_64")]
        server_info,
        #[cfg(target_arch = "x86_64")]
        read_all,
        #[cfg(target_arch = "x86_64")]
        game_activity,
        #[cfg(target_arch = "x86_64")]
        mut relationships,
        send_to,
        typing,
        #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
        image_quality,
        roles,
    } = prepared?;
    if RENDER.get().is_some() {
        return Err("official settings already published".into());
    }
    // SAFETY: this is the launcher's fresh suspended pre-entry process. All independent scans
    // have ended; every function/layout below belongs to this same loaded image.
    RENDER
        .set(Render {
            original: unsafe { std::mem::transmute::<usize, Section>(section.func) },
            page: section.page_offset,
        })
        .map_err(|_| "official section publication raced")?;
    crate::fields::attach_prepared(image, fields)?;
    crate::input::attach_prepared(input)?;
    #[cfg(target_arch = "x86_64")]
    if let Some(artwork) = artwork {
        crate::native_ready_image::attach(artwork)?;
    }
    if let Err(error) = crate::native_controls::attach(image, controls) {
        log::warn!("official native controls partially unavailable: {error}");
    }
    crate::workspace_route::publish_owner(workspace_owner)?;
    if let Ok(command) = &commands {
        // SAFETY: shared command discovery validates this generic Context method.
        unsafe { crate::modal::register_notify(command.composer().context_notify) };
    }
    if let Err(error) =
        workspace_selection.and_then(crate::workspace_route::publish_official_primary)
    {
        log::warn!("Official Workspace selection unavailable: {error}");
    }
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if let Some(workspace_navigation) = workspace_navigation {
        crate::workspace_route::diagnostics::attach(image, workspace_navigation)?;
    }
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if let Some(observation) = composer_controls_observation {
        crate::composer_ui::official_observation::attach(image, observation)?;
    }
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if let Some(observation) = message_cache_observation {
        crate::message_cache_observation::attach(image, observation)?;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    crate::gateway_dispatch_observation::attach(
        image, gateway_dispatch_observation,
        relationships.as_mut().and_then(|host| host.routes.take()),
    )?;
    #[cfg(target_arch = "x86_64")]
    if let Some(prepared) = updater_account {
        if let Some(logout) = prepared.logout {
            crate::message_logger_logout::attach_for_updater(image, logout)?;
        }
        crate::update_account::register_workspace(prepared.workspace);
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    if let Some(observation) = image_viewer_observation {
        crate::image_zoom_observation::attach(image, observation)?;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    if let Some(observation) = edited_marker_observation {
        crate::message_logger_edited_marker::attach(image, observation)?;
    }
    if let Err(error) = composer_controls.and_then(|(tooltip, row)| {
        unsafe { crate::composer_ui::attach_tooltip(tooltip) }?;
        crate::composer_ui::official::attach(image, row)
    }) {
        log::warn!("Official main composer controls unavailable: {error}");
    }
    crate::modal::attach_prepared(image, modal)?;
    crate::message::attach_prepared(message);
    if let Err(error) =
        send_to.and_then(|prepared| crate::send_to::attach_prepared(image, prepared))
    {
        log::warn!("Official SendTo preservation unavailable: {error}");
    }
    crate::link_inspector::register_message_menu();
    #[cfg(target_arch = "x86_64")]
    if let Some(popup) = workspace_popup {
        popup.register();
    }
    if let Some(reader) = pin_workspace {
        crate::pin_dms::menu::register(reader);
        #[cfg(target_arch = "x86_64")]
        if let Some(header) = pin_header {
            header.register();
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(submenu) = pin_submenu {
            crate::context_menu::official::register_pin_submenu(submenu)?;
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(sidebar) = pin_sidebar {
            sidebar.attach(image)?;
        }
    }
    #[cfg(all(not(feature = "native-development-hooks"), windows, target_arch = "x86_64"))]
    if let Some(reader) = logger_workspace {
        crate::message_logger_ui::register(reader);
    }
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if let Some(reader) = logger_workspace {
        if crate::message_logger_fixture::enabled() {
            crate::message_logger_fixture::register(reader);
        }
        if crate::message_logger_background::requested()
            || crate::context_menu::official::conversation::requested()
        {
            crate::message_logger_ui::register(reader);
        }
    }
    unsafe {
        crate::settings_official_runtime::publish(controller)?;
        crate::settings_navigation_hooks::attach(image, navigation)?;
        crate::settings_title::attach_prepared(image, title)?;
        crate::settings_page_area::attach_prepared(image, page_area)?;
        crate::sidebar_official::attach(image, sidebar)?;
        crate::context_menu::official::attach_prepared(image, menu)?;
        if image
            .hook_call(call, &[], render as *const () as usize)
            .map_err(|error| error.to_string())?
            != section.func
        {
            return Err("official section call target changed during attachment".into());
        }
    }
    if let Err(error) =
        no_f1.and_then(|prepared| crate::no_f1::attach_prepared(image, prepared).map(|_| ()))
    {
        log::warn!("official NoF1 unavailable: {error}");
    }
    if let Err(error) = no_reply_mention
        .and_then(|prepared| crate::no_reply_mention::attach_prepared(image, prepared))
    {
        log::warn!("official NoReplyMention unavailable: {error}");
    }
    if let Err(error) = message_click
        .and_then(|prepared| crate::message_click_runtime::attach_prepared(image, prepared))
    {
        log::warn!("official message reply/edit unavailable: {error}");
    }
    if let Err(error) = typing
        .and_then(|prepared| crate::typing_motion::attach_prepared(image, prepared).map(|_| ()))
    {
        log::warn!("official typing motion unavailable: {error}");
    }
    let command = commands.and_then(|prepared| {
        if let Some(draft) = workspace_draft
            && let Err(error) = draft
                .and_then(crate::draft_runtime::publish_official)
                .and_then(|()| crate::draft_runtime::register())
        {
            log::warn!("Official DraftWorkspace entry unavailable: {error}");
        }
        if let Err(error) = crate::notification_rules_command::register() {
            log::warn!("NotificationRules command registration unavailable: {error}");
        }
        unsafe { crate::command_runtime::attach_official(image, prepared) }
    });
    crate::command_runtime::write_status(&command);
    command.map_err(|error| format!("required command service failed: {error}"))?;
    crate::message_events::outgoing::attach(image, ordinary_text)?;
    #[cfg(target_arch = "x86_64")]
    if let Some(reply) = valid_reply {
        crate::valid_reply::native::attach(image, reply)?;
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(prepared) = paired_voice {
        match crate::voice_chat_double_click::native::prerequisites() {
            Ok(()) => crate::voice_chat_double_click::native::attach(image, prepared)?,
            Err(reason) => skip_plugin("VoiceChatDoubleClick", reason),
        }
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(prepared) = server_info {
        crate::server_info::native::attach(prepared)?;
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(prepared) = read_all {
        match crate::read_all_notifications_button::native::prerequisites() {
            Ok(()) => crate::read_all_notifications_button::native::attach(image, prepared)?,
            Err(reason) => skip_plugin("ReadAllNotificationsButton", reason),
        }
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(prepared) = relationships {
        match crate::relationship_notifier::native::prerequisites(&prepared) {
            Ok(()) => crate::relationship_notifier::native::attach(image, prepared)?,
            Err(reason) => skip_plugin("RelationshipNotifier", reason),
        }
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(prepared) = game_activity {
        match crate::game_activity_toggle::native::prerequisites() {
            Ok(()) => crate::game_activity_toggle::native::attach(image, prepared)?,
            Err(reason) => skip_plugin("GameActivityToggle", reason),
        }
    }
    if let Some(prepared) = composer_receiver {
        crate::composer_lifecycle::official::attach(image, prepared);
    }
    #[cfg(feature = "native-development-hooks")]
    crate::send_timestamps::panel::register_requested()?;
    #[cfg(not(feature = "native-development-hooks"))]
    if let Err(reason) = crate::send_timestamps::panel::register() {
        skip_plugin("SendTimestamps", reason);
    }
    #[cfg(feature = "native-development-hooks")]
    crate::silent_typing::register_requested()?;
    crate::privacy_startup::attach(image, privacy);
    if crate::privacy_startup::failed() {
        return Err("a requested native privacy trial failed to attach".into());
    }
    gpui::sync_settings_position();
    #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
    {
        let requested = crate::config::active_profile("FixImagesQuality").is_some();
        if let Some(plan) = image_quality {
            crate::fix_images_quality::runtime::attach(image, plan)?;
        }
        IMAGE_REQUESTED
            .set(requested)
            .map_err(|_| "image startup already published")?;
    }
    if let Err(error) = roles.and_then(|prepared| {
        crate::always_expand_roles::attach_prepared(image, prepared).map(|_| ())
    }) {
        log::warn!("official AlwaysExpandRoles unavailable: {error}");
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        let pinned_dms = crate::pin_dms::startup_enabled_for(crate::config::StartupChecks::Profile)
            && !plugin_skipped("PinDMs");
        let requests = service_readiness::Requests {
            conversation_menus: pinned_dms
                || crate::config::active_profile("MessageLogger").is_some(),
            image_sources: *IMAGE_REQUESTED
                .get()
                .ok_or("image startup activation unavailable")?,
            server_info: crate::server_info::native::requested()
                && !plugin_skipped("ServerInfo"),
            // A skipped plugin installed nothing, so its service is expected to be off.
            read_all: crate::read_all_notifications_button::native::requested()
                && !plugin_skipped("ReadAllNotificationsButton"),
            relationship_notifier: crate::relationship_notifier::native::requested()
                && !plugin_skipped("RelationshipNotifier"),
            game_activity_toggle: crate::game_activity_toggle::native::requested()
                && !plugin_skipped("GameActivityToggle"),
            voice_clicks: crate::voice_chat_double_click::native::requested()
                && !plugin_skipped("VoiceChatDoubleClick"),
            pinned_dms,
        };
        let verified = service_readiness::verify_for_host(
            observe_capabilities(),
            requests,
            !crate::startup_health::untested_host(),
        )?;
        if !verified.untested_unavailable.is_empty() {
            log::warn!(
                "untested Discord build; features off: {}",
                verified.untested_unavailable.join(", ")
            );
        }
        VERIFIED_SERVICES
            .set(verified)
            .map_err(|_| "official service readiness already published")?;
    }
    READY.store(true, Ordering::Release);
    STARTUP_FAILURE.store(0, Ordering::Release);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_selects_navigation_and_trial_cannot_override_legacy() {
        use desktop::SettingsNavigation::{LegacyPhoenixExtension, OfficialNative};
        assert!(selected(OfficialNative, false).unwrap());
        assert!(selected(OfficialNative, true).unwrap());
        assert!(!selected(LegacyPhoenixExtension, false).unwrap());
        assert!(selected(LegacyPhoenixExtension, true).is_err());
    }

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn restart_advice_matches_the_committed_switch_and_clears_on_undo() {
        for active in [true, false] {
            assert_eq!(startup_notice(Some(active), active), None);
            assert_eq!(startup_notice(Some(active), !active), Some("Restart Discord to apply."));
        }
        assert_eq!(startup_notice(None, false), None);
        assert!(startup_notice(None, true).unwrap().starts_with("Unavailable"));
    }

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn unavailable_image_support_is_distinct_from_a_pending_restart() {
        let restart = Some("Restart Discord to apply.");
        assert_eq!(image_notice(false, false, true), restart);
        assert_eq!(image_notice(true, true, false), restart);
        assert_eq!(image_notice(true, true, true), None);
        assert_eq!(image_notice(false, false, false), None);
        assert_eq!(image_notice(true, false, false), None);
        assert_eq!(
            image_notice(true, false, true),
            Some("This Phoenix version uses the default image loader.")
        );
        assert!(attached_capabilities().is_none());
        assert!(plugin_notice("FixImagesQuality", true).is_none());
    }

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn untested_builds_explain_unavailable_features_and_keep_other_notices() {
        let untested = embercord_core::untested_host::FEATURE_NOTICE;
        for unavailable in [
            "Unavailable on this Phoenix version. Your setting is saved.",
            "Unavailable on this version of Phoenix. Your settings are saved.",
            "Local commands are unavailable on this version of Phoenix.",
        ] {
            assert_eq!(untested_feature_notice(unavailable, true), untested);
            assert_eq!(untested_feature_notice(unavailable, false), unavailable);
        }
        for other in [
            "Restart Discord to apply.",
            "Some NoTrack blocks don't match this Discord version yet. Your settings are saved.",
        ] {
            assert_eq!(untested_feature_notice(other, true), other);
        }
        // The process under test was not started by the launcher for an untested build.
        assert!(untested_host_notice().is_none());
    }

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn missing_message_services_leave_independent_features_visible() {
        for (c, m) in [(true, false), (false, true), (false, false)] {
            for id in ["PinDMs", "MessageLogger", "SendTimestamps"] {
                assert!(dependency_notice(id, c, m, true).is_some());
                assert_eq!(dependency_notice(id, true, true, true), None);
            }
            assert_eq!(dependency_notice("FixImagesQuality", c, m, false), None);
        }
        let link = dependency_notice("LinkInspector", false, false, false).unwrap();
        assert!(link.contains("message menu"));
        assert_eq!(dependency_notice("LinkInspector", true, false, false), None);
        assert!(dependency_notice("SilentTyping", true, true, true).is_some());
    }

    #[test]
    fn workspace_preparation_reports_both_sources_and_requires_the_pair() {
        let c = Err::<u8, _>("command layout".to_owned());
        let m = Err::<u8, _>("reply layout".to_owned());
        let error = workspace_sources(&c, &m).unwrap_err();
        assert!(error.contains("command layout") && error.contains("reply layout"));
        assert!(
            workspace_sources(&Ok(1), &m)
                .unwrap_err()
                .contains("reply layout")
        );
        assert!(
            workspace_sources(&c, &Ok(2))
                .unwrap_err()
                .contains("command layout")
        );
        assert_eq!(workspace_sources(&Ok(1), &Ok(2)), Ok((&1, &2)));
    }

    #[test]
    fn release_checks_always_request_the_optional_services() {
        use crate::config::StartupChecks;
        assert!(StartupChecks::DEFAULT.all());
        assert!(StartupChecks::All.all());
        assert!(!StartupChecks::Profile.all());
    }

    /// Run the production preparation transaction against an immutable file.
    /// No installation, native calls, global widget publication or profile writes.
    #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
    fn normal_profile_plan() -> Prepared {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let section = desktop::settings_section(image).unwrap();
        assert!(selected(section.navigation, true).unwrap());
        let base = desktop::gpui(image).unwrap();
        let layout = desktop::gpui_layouts(image, &base).unwrap();
        let scan = ReferenceScan::new(image);
        let prepared = prepare_native(
            &scan,
            &section,
            &base,
            &layout,
            crate::config::StartupChecks::Profile,
        )
        .expect("normal production startup");
        assert_eq!(prepared.updater_account.is_some(), crate::update_host::account_binding_enabled());
        assert!(!READY.load(Ordering::Acquire));
        assert!(RENDER.get().is_none());
        assert!(gpui::native_builders().is_none());
        assert!(!crate::modal::available());
        assert!(!crate::message_click_runtime::available());
        assert!(attached_capabilities().is_none());
        desktop::release_call_index();
        prepared
    }

    /// Check the real saved profile without logging any of its settings.
    /// Keep the separate exhaustive release gate for every plugin.
    #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX and a readable local profile"]
    fn normal_startup_with_committed_profile() {
        crate::config::check_catalog_startup()
            .map_err(|_| "catalog unavailable")
            .unwrap();
        crate::config::policy_snapshot().expect("profile unavailable");
        let plan = normal_profile_plan();
        assert_eq!(plan.relationships.is_some(), crate::relationship_notifier::native::requested(),
            "RelationshipNotifier differs from saved activation");
        assert_eq!(plan.game_activity.is_some(), crate::game_activity_toggle::native::requested(),
            "Activity toggle differs from the committed profile");
        assert_eq!(
            plan.read_all.is_some(),
            crate::read_all_notifications_button::native::requested(),
            "Read All activation differs from the committed profile"
        );
        assert_eq!(
            plan.paired_voice.is_some(),
            crate::voice_chat_double_click::native::requested(),
            "voice click activation differs from the committed profile"
        );
        assert_eq!(
            plan.image_quality.is_some(),
            crate::config::active_profile("FixImagesQuality").is_some(),
            "image source availability differs from the saved startup request"
        );
        // A missing producer must never leave a dependent reader armed.
        if plan.commands.is_err() || plan.message_click.is_err() {
            assert!(plan.composer_receiver.as_ref().is_none_or(Result::is_err));
            assert!(plan.pin_workspace.is_none() && plan.logger_workspace.is_none());
        }
        if plan.logger_workspace.is_none() {
            assert!(plan.gateway_dispatch_observation.is_none());
            assert!(plan.edited_marker_observation.is_none());
        }
        if plan.gateway_dispatch_observation.is_none() {
            assert!(plan.edited_marker_observation.is_none());
        }
        if plan.pin_workspace.is_none() {
            assert!(plan.pin_header.is_none());
            assert!(plan.pin_sidebar.is_none());
        }
        for (service, problem) in [
            (
                "workspace selection",
                plan.workspace_selection.as_ref().err().map(String::as_str),
            ),
            (
                "reply",
                plan.no_reply_mention.as_ref().err().map(String::as_str),
            ),
            (
                "message input",
                plan.message_click.as_ref().err().map(String::as_str),
            ),
            ("F1", plan.no_f1.as_ref().err().map(String::as_str)),
            ("typing", plan.typing.as_ref().err().map(String::as_str)),
            ("roles", plan.roles.as_ref().err().map(String::as_str)),
            ("commands", plan.commands.as_ref().err().map(String::as_str)),
            (
                "composer",
                plan.composer_controls.as_ref().err().map(String::as_str),
            ),
            ("SendTo", plan.send_to.as_ref().err().map(String::as_str)),
            ("text layout", plan.controls.require_draft_text().err()),
            ("slider", plan.controls.require_slider().err()),
            ("select labels", plan.controls.require_owned_select().err()),
        ] {
            if let Some(error) = problem {
                eprintln!("optional adapter unavailable: {service} - {error}");
            }
        }
    }

    /// The release test below requires every adapter, including disabled ones.
    /// Also exercise the actual normal launch decision with the saved image
    /// plugin on, followed by a clean restart with its setting turned off.
    /// The real host is only read. No process or global UI state is published.
    #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn normal_startup_with_image_quality_and_disabled_restart() {
        use crate::config;
        use embercord_core::{Profile, backups::commit_preference_change};
        const ID: &str = "FixImagesQuality";
        crate::plugin_settings::private_restart::isolated(
            "settings_official::tests::normal_startup_with_image_quality_and_disabled_restart",
            |restarted| {
                let profile = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
                    let mut seed = Profile::default();
                    for name in [ID, "MessageLogger", "PinDMs", "SendTimestamps"] {
                        seed.preference_or_insert(name, false).requested_enabled = name == ID;
                    }
                    seed.save(&profile).unwrap();
                }
                let prepared = normal_profile_plan();
                assert_eq!(config::active_profile(ID).is_some(), !restarted);
                assert_eq!(prepared.image_quality.is_some(), !restarted);
                assert!(!prepared.menu.conversation_verified());
                assert!(prepared.pin_workspace.is_none());
                assert!(prepared.logger_workspace.is_none());
                assert!(prepared.gateway_dispatch_observation.is_none());
                assert!(prepared.edited_marker_observation.is_none());
                if !restarted {
                    let mut committed = config::active_profile(ID).unwrap().as_ref().clone();
                    let mut next = committed.clone();
                    next.plugins.get_mut(ID).unwrap().requested_enabled = false;
                    commit_preference_change(&mut next, &mut committed, &profile).unwrap();
                }
            },
        );
    }

    /// One immutable scan reports independent startup requirements together.
    /// No calls to host code or publication of any discovered addresses.
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn official_startup_independent_requirements() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let section = desktop::settings_section(image).unwrap();
        assert!(selected(section.navigation, false).unwrap());
        let base = desktop::gpui(image).unwrap();
        let layout = desktop::gpui_layouts(image, &base).unwrap();
        let scan = &ReferenceScan::new(image);
        let mut errors = Vec::new();
        macro_rules! check {
            ($name:literal,$value:expr) => {
                match $value {
                    Ok(value) => Some(value),
                    Err(error) => {
                        errors.push(format!("{} - {error}", $name));
                        None
                    }
                }
            };
        }
        check!("section", section_call(scan, section.func));
        if let Some(sidebar) = check!(
            "sidebar",
            crate::sidebar_official_locators::locate_scanned(scan, section.page_offset)
        ) {
            if let Some(entity) = check!(
                "entity",
                crate::settings_entity_locators::locate_scanned(scan, sidebar.callback_vtable)
            ) {
                if let Some(context) = check!(
                    "render",
                    crate::settings_entity_locators::locate_render_context(
                        scan,
                        section.func,
                        &entity
                    )
                ) {
                    check!(
                        "controller",
                        crate::settings_official_runtime::prepare(
                            entity,
                            context,
                            section.page_offset
                        )
                    );
                }
                check!(
                    "navigation",
                    crate::settings_navigation_hooks::prepare_scanned(
                        scan,
                        &entity,
                        sidebar.callback_vtable,
                        section.page_offset
                    )
                );
                if let Some(title) = check!(
                    "title",
                    crate::settings_title::prepare_scanned(scan, &sidebar, &entity)
                ) {
                    check!(
                        "page",
                        crate::settings_page_area::prepare_scanned(
                            scan,
                            title.metadata(),
                            &entity,
                            &sidebar
                        )
                    );
                }
            }
            check!(
                "sidebar runtime",
                crate::sidebar_official::prepare(scan, sidebar, None)
            );
        }
        check!("fields", crate::fields::prepare(scan));
        check!(
            "workspace",
            crate::workspace_route::prepare_owner_scanned(scan)
        );
        if let Some(input) = check!("input", crate::input::prepare_scanned(scan)) {
            check!(
                "modal",
                crate::modal::prepare_native(scan, input.mouse(), base.div_into_any, layout.div)
            );
        }
        // The release test requires the secondary conversation menus too.
        // Keep a failure there from hiding the ordinary message controls.
        check!(
            "all menus",
            crate::context_menu::official::prepare_scanned(scan)
        );
        use crate::context_menu_official_locators as menus;
        if let Some(boundary) = check!("message menu", menus::locate_scanned(scan))
            && let Some(contribution) = check!(
                "menu action",
                menus::locate_contribution_scanned(scan, &boundary)
            )
        {
            check!(
                "menu labels",
                menus::locate_owned_label_scanned(scan, &contribution.action)
            );
            check!(
                "messages",
                crate::message::prepare_official_scanned(scan, &contribution.selected)
            );
            check!(
                "reply preference",
                crate::no_reply_mention::prepare_official_scanned(scan, &boundary, &contribution)
            );
            check!(
                "message input",
                crate::message_click_runtime::prepare_official_scanned(
                    scan,
                    &base,
                    &layout.div,
                    &boundary,
                    &contribution
                )
            );
        }
        // These are also asserted by the full preflight. This report is
        // read-only and cannot satisfy or replace those assertions.
        check!("F1", crate::no_f1::prepare_scanned(scan));
        check!("typing motion", crate::typing_motion::prepare_scanned(scan));
        check!("roles", crate::always_expand_roles::prepare_scanned(scan));
        check!("commands", crate::command_runtime::prepare_official(scan));
        check!("send to", crate::send_to::prepare_official(scan));
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    pub(super) fn preflight_splits() -> impl FnMut(&str) {
        let mut start = std::time::Instant::now();
        move |name| {
            let now = std::time::Instant::now();
            eprintln!("offline preflight {name} {} ms", (now - start).as_millis());
            start = now;
        }
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn official_startup_preflight_without_native_calls_or_publication() {
        // An isolated test can require the strict policy. Never override a live preference
        // or silently measure the default badge policy when a fixture was not loaded.
        if std::env::var_os("EMBERCORD_TEST_EXPECT_FULL_BLOCK").is_some() {
            assert!(crate::privacy_science::requested());
            assert!(crate::privacy_science_batch::requested());
            assert!(crate::privacy_metrics::requested());
            assert!(crate::privacy_crash::requested());
            assert!(crate::privacy_science::startup_options().unwrap().blocks_all_analytics());
            eprintln!("Verified full analytics blocking requested with no badge exception");
        }
        let mut split = preflight_splits();
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let section = desktop::settings_section(image).unwrap();
        assert!(selected(section.navigation, false).unwrap());
        let base = desktop::gpui(image).unwrap();
        let layout = desktop::gpui_layouts(image, &base).unwrap();
        split("host file and base UI");
        let scan = ReferenceScan::new(image);
        split("shared index");
        let prepared = prepare_native(
            &scan,
            &section,
            &base,
            &layout,
            crate::config::StartupChecks::All,
        )
        .unwrap();
        #[cfg(target_arch = "x86_64")]
        assert!(prepared.valid_reply.is_some(), "stock quote context and lookup");
        #[cfg(target_arch = "x86_64")]
        assert_eq!(prepared.updater_account.is_some(), crate::update_host::account_binding_enabled());
        #[cfg(target_arch = "x86_64")]
        assert!(prepared.paired_voice.is_some(), "voice and stage click ownership");
        #[cfg(target_arch = "x86_64")]
        assert!(prepared.read_all.is_some(), "Read All server rail and bulk read service");
        #[cfg(target_arch = "x86_64")]
        assert!(prepared.pin_sidebar.is_some(), "PinDMs private list");
        #[cfg(target_arch = "x86_64")]
        assert!(prepared.relationships.as_ref().is_some_and(|rn| rn.routes.is_some()),
            "RelationshipNotifier requires verified account and dispatch");
        assert!(prepared.game_activity.is_some() && prepared.workspace_popup.is_some(),
            "GameActivityToggle profile bar, settings and menu");
        #[cfg(target_arch = "x86_64")]
        assert!(prepared.server_info.is_some() && prepared.artwork.is_some(), "ServerInfo integration");
        #[cfg(all(
            not(feature = "native-development-hooks"),
            windows,
            target_arch = "x86_64"
        ))]
        {
            // Report independent failures before the first assertion. The release
            // conditions below remain mandatory, including dependent consumers.
            for (name, error) in [
                ("commands", prepared.commands.as_ref().err()),
                ("reply preference", prepared.no_reply_mention.as_ref().err()),
                ("messages", prepared.message_click.as_ref().err()),
                (
                    "workspace selection",
                    prepared.workspace_selection.as_ref().err(),
                ),
                ("toolbar", prepared.composer_controls.as_ref().err()),
                (
                    "receiver",
                    prepared
                        .composer_receiver
                        .as_ref()
                        .and_then(|r| r.as_ref().err()),
                ),
            ] {
                if let Some(error) = error {
                    eprintln!("offline preflight {name} failed: {error}");
                }
            }
            if prepared.gateway_dispatch_observation.is_none()
                && let Ok(source) = &prepared.message_click
            {
                if let Err(error) = source.channel_context_reader(&scan) {
                    eprintln!("offline preflight channel context failed: {error}");
                }
                if let Err(error) = source.deletion_facts(&scan) {
                    eprintln!("offline preflight deletion facts failed: {error}");
                }
                if let Some(reader) = source.account_reader()
                    && let Err(error) = crate::message_logger_logout::prepare(&scan, reader)
                {
                    eprintln!("offline preflight logout failed: {error}");
                }
                if crate::message_logger_attachment_snapshot::prepare(
                    &scan,
                    &prepared.menu.metadata().1.selected,
                )
                .is_none()
                {
                    eprintln!("offline preflight attachment serializer failed");
                }
            }
        }
        #[cfg(all(not(feature = "native-development-hooks"), target_arch = "x86_64"))]
        assert_eq!(
            prepared.image_quality.is_some(),
            crate::config::active_profile("FixImagesQuality").is_some(),
            "saved image quality activation and the normal startup plan disagree"
        );
        assert!(
            prepared.menu.conversation_verified(),
            "DM and group DM menus"
        );
        if crate::pin_dms::startup_enabled() {
            assert!(prepared.pin_workspace.is_some(), "PinDMs Workspace reader");
            #[cfg(target_arch = "x86_64")]
            assert!(prepared.pin_header.is_some(), "PinDMs secondary button");
        }
        #[cfg(all(not(feature = "native-development-hooks"), windows, target_arch = "x86_64"))]
        {
            assert!(prepared.logger_workspace.is_some(), "MessageLogger Workspace reader");
            prepared.gateway_dispatch_observation.as_ref()
                .expect("MessageLogger normal enabled startup")
                .assert_normal_history();
            assert!(prepared.edited_marker_observation.is_some(), "normal edited label");
        }
        assert!(prepared.no_f1.is_ok(), "{:?}", prepared.no_f1.err());
        assert!(
            prepared.no_reply_mention.is_ok(),
            "{:?}",
            prepared.no_reply_mention.err()
        );
        assert!(prepared.typing.is_ok(), "{:?}", prepared.typing.err());
        assert!(prepared.roles.is_ok(), "{:?}", prepared.roles.err());
        assert!(prepared.commands.is_ok(), "{:?}", prepared.commands.err());
        assert_ne!(prepared.ordinary_text.call, prepared.ordinary_text.target);
        assert!(!crate::message_events::outgoing::ready());
        eprintln!("ordinary parsed text capture and continuation prepared");
        assert!(prepared.send_to.is_ok(), "{:?}", prepared.send_to.err());
        assert!(
            prepared.workspace_selection.is_ok(),
            "{:?}",
            prepared.workspace_selection.err()
        );
        assert_eq!(
            prepared.workspace_draft.is_some(),
            crate::draft_runtime::in_scope()
        );
        if let Some(draft) = prepared.workspace_draft {
            assert!(draft.is_ok(), "{:?}", draft.err());
        }
        assert!(
            prepared.message_click.is_ok(),
            "{:?}",
            prepared.message_click.err()
        );
        #[cfg(target_arch = "x86_64")]
        prepared
            .message_click
            .as_ref()
            .unwrap()
            .assert_ordinary_click_services();
        assert!(!crate::message_click_runtime::available());
        let buttons = crate::button_locators::compact(image, &base, &layout.button)
            .expect("official DraftWorkspace compact buttons");
        let glyphs = crate::button_locators::glyphs(image, &base, &layout.button, &buttons)
            .expect("official control icons");
        assert!(glyphs.chat.controller.is_some() && glyphs.chat.wrench.is_some(),
            "GameActivityToggle profile and Toolbox glyphs");
        assert_ne!(glyphs.chat.controller, glyphs.chat.wrench);
        #[cfg(not(feature = "native-development-hooks"))]
        {
            assert!(glyphs.document.is_some(), "shared toolbar prerequisite");
            assert!(glyphs.chat.calendar.is_some(), "timestamp calendar");
            assert!(glyphs.chat.medium.is_some(), "timestamp icon size");
            assert!(prepared.composer_receiver.is_some(), "timestamp receiver");
            eprintln!("normal timestamp picker controls and receiver prepared");
        }
        #[cfg(feature = "native-development-hooks")]
        if std::env::var_os("EMBERCORD_OFFICIAL_SILENT_TYPING_PREVIEW")
            .is_some_and(|flag| flag == "1")
        {
            let glyphs = glyphs.chat;
            assert!(glyphs.keyboard.is_some() && glyphs.calendar.is_some());
            assert_ne!(glyphs.keyboard, glyphs.calendar);
            assert!(glyphs.medium.is_some(), "native composer symbol size");
            assert!(prepared.artwork.is_some());
        }
        assert_eq!(
            buttons.critical_primary,
            gpui::BtnVariant::CriticalPrimary as u8
        );
        println!(
            "native disabled buttons available: {}",
            buttons.disabled.is_some()
        );
        assert!(
            prepared.composer_controls.is_ok(),
            "{:?}",
            prepared.composer_controls.err()
        );
        if crate::composer_lifecycle::official::requested() {
            let _receiver = prepared
                .composer_receiver
                .expect("official composer receiver")
                .expect("official composer receiver preflight");
            #[cfg(feature = "native-development-hooks")]
            _receiver.check_search_observation();
            #[cfg(feature = "native-development-hooks")]
            _receiver
                .require_requested_thread_focus()
                .expect("official thread focus preflight");
            #[cfg(feature = "native-development-hooks")]
            if crate::send_timestamps::panel::selection_fixture_requested() {
                _receiver.require_picker_field(&prepared.fields);
            }
        }
        prepared
            .controls
            .require_draft_text()
            .expect("official draft text layout");
        prepared
            .controls
            .require_slider()
            .expect("official Slider preflight");
        assert!(!READY.load(Ordering::Acquire));
        assert!(RENDER.get().is_none());
        assert!(gpui::native_builders().is_none());
        desktop::release_call_index();
        println!(
            "complete official settings preflight passed; no native calls, publication, hooks or account operations"
        );
    }

    /// Cold/warm round-trip and timing for the persisted prepared plan on
    /// the explicit signed file. No installation, native calls or publication.
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn prepared_plan_record_roundtrips_and_times_warm_validation() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let section = desktop::settings_section(image).unwrap();
        let base = desktop::gpui(image).unwrap();
        let layout = desktop::gpui_layouts(image, &base).unwrap();
        let variant = prepared_variant("offline-plan");
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "embercord-prepared-plan-{}-{unique}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("prepared.bin");
        // Cold: full preparation, then persist the plan and its anchors.
        let start = std::time::Instant::now();
        let scan = ReferenceScan::new(image);
        let prepared = prepare_native(
            &scan,
            &section,
            &base,
            &layout,
            crate::config::StartupChecks::All,
        )
        .expect("official production preparation");
        desktop::release_call_index();
        let cold = start.elapsed();
        let payload = serde_json::to_value(&prepared).expect("the plan serializes");
        let image_base = image.pdata.map_or(0, |(base, _, _)| base);
        let points = validation_points(image, &payload, image_base);
        assert!(
            prepared_record::store(image, &record, &variant, &prepared, &points),
            "the cold plan persists"
        );
        // Warm: load, revalidate every anchor and deserialize; no locator work.
        let start = std::time::Instant::now();
        let loaded = prepared_record::load::<Prepared>(image, &record, &variant)
            .expect("the warm plan validates");
        let warm = start.elapsed();
        assert_eq!(loaded.base, image_base);
        assert_eq!(
            serde_json::to_value(&loaded.value).expect("the warm plan serializes"),
            payload,
            "the warm plan equals the cold plan"
        );
        // A different variant and a damaged record are cold rebuilds.
        assert!(matches!(
            prepared_record::load::<Prepared>(image, &record, &[7u8; 32]),
            Err(prepared_record::Cold::Stale)
        ));
        let mut damaged = std::fs::read(&record).unwrap();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 0xFF;
        std::fs::write(&record, damaged).unwrap();
        assert!(matches!(
            prepared_record::load::<Prepared>(image, &record, &variant),
            Err(prepared_record::Cold::Corrupt)
        ));
        eprintln!(
            "prepared plan: cold {:.0} ms, warm {:.0} ms, {} revalidation points, {} payload bytes",
            cold.as_secs_f64() * 1000.0,
            warm.as_secs_f64() * 1000.0,
            points.len(),
            payload.to_string().len()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_prepared_variant_is_deterministic_and_covers_the_checks_profile() {
        let first = prepared_variant("profile");
        assert_eq!(first, prepared_variant("profile"));
        assert_ne!(first, prepared_variant("all"));
    }

    #[test]
    fn the_variant_excludes_launcher_capabilities_but_keeps_other_gates() {
        for key in [
            embercord_core::bootstrap_handoff::ENV_KEY,
            embercord_core::launch_health::ENV_KEY,
            embercord_core::launch_commit::ENV_KEY,
            embercord_core::restart::LAUNCHER,
        ] {
            assert!(launcher_capability(key), "{key} must be excluded");
        }
        assert!(!launcher_capability("EMBERCORD_COMMAND_NO_SEND"));
        assert!(!launcher_capability("SUNBIRD_GATE_ONLY"));
        // A fresh per-launch capability value cannot change the gate digest.
        let without = variant_gates([
            ("EMBERCORD_COMMAND_NO_SEND".to_owned(), "1".to_owned()),
            ("UNRELATED".to_owned(), "x".to_owned()),
        ]);
        let with = variant_gates([
            ("EMBERCORD_COMMAND_NO_SEND".to_owned(), "1".to_owned()),
            ("EMBERCORD_LAUNCH_HEALTH".to_owned(), "{\"schema\":1}".to_owned()),
            ("EMBERCORD_LAUNCH_COMMIT".to_owned(), "{\"schema\":1}".to_owned()),
            ("EMBERCORD_BOOTSTRAP_SUPPORT".to_owned(), "stale".to_owned()),
            ("UNRELATED".to_owned(), "x".to_owned()),
            ("EMBERCORD_OFFLINE_PHOENIX".to_owned(), "fixture".to_owned()),
        ]);
        assert_eq!(without, with);
        assert_eq!(without, vec!["EMBERCORD_COMMAND_NO_SEND=1".to_owned()]);
    }

    /// Warm the production-format records in a disposable directory for the explicit
    /// official file. Always run this in an isolated child so the file-based
    /// test can never overwrite records prepared by the installed client.
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the official file"]
    fn precompute_warms_the_production_map_and_plan() {
        let scratch = std::env::temp_dir();
        if std::env::var_os("EC_CACHE_TEST_CHILD").is_none() {
            let suffix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let root = scratch.join(format!("ec-cache-test-{}-{suffix}", std::process::id()));
            std::fs::create_dir(&root).unwrap();
            let case = format!("{}::precompute_warms_the_production_map_and_plan",
                module_path!().split_once("::").unwrap().1);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", &case, "--nocapture"])
                .env("APPDATA", &root)
                .env("LOCALAPPDATA", &root)
                .env("EC_CACHE_TEST_CHILD", "1")
                .output().unwrap();
            let report = String::from_utf8_lossy(&output.stderr);
            eprint!("{report}");
            std::fs::remove_dir_all(&root).unwrap();
            assert!(output.status.success() && report.contains("precompute reuse:"));
            return;
        }
        let root = std::path::PathBuf::from(std::env::var_os("APPDATA").unwrap());
        assert_eq!(root.parent(), Some(scratch.as_path()));
        assert!(root.file_name().unwrap().to_string_lossy().starts_with("ec-cache-test-"));
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let start = std::time::Instant::now();
        let report = warm_production_records(&image).expect("the production warm");
        let elapsed = start.elapsed();
        eprintln!(
            "precompute: {elapsed:?}, map {}, plan stored {}, {} revalidation points",
            report.map, report.plan_stored, report.point_count
        );
        assert!(report.plan_stored || report.plan_reused, "the production plan persists");
        assert!(report.point_count > 0);
        assert!(cached_ui(&image).is_some());
        // A second warm now reuses the persisted records instead of rebuilding.
        let start = std::time::Instant::now();
        let again = warm_production_records(&image).expect("the warm reuse");
        let elapsed = start.elapsed();
        eprintln!("precompute reuse: {elapsed:?}, map {}", again.map);
        assert_eq!(again.map, "warm", "the warm launch reuses the map record");
        assert!(again.plan_reused && !again.plan_stored, "a real hit does not rewrite the plan");
        assert_eq!(report.point_count, again.point_count);
    }
}

unsafe extern "C" fn render(
    out: *mut RawAnyElement,
    state: *mut c_void,
    data: *mut c_void,
    vtable: *const c_void,
    window: *mut c_void,
    context: *mut RawContext,
) -> *mut RawAnyElement {
    use render_diagnostics::{Event, record};
    record(Event::SectionEntry, None);
    let source = RENDER
        .get()
        .expect("official section original published before patch");
    if READY.load(Ordering::Acquire) && !out.is_null() && !state.is_null() && !context.is_null() {
        let rendered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: source-owned section discovery proves the live HostState/Context/page field.
            let context = unsafe { &*context };
            let page = unsafe { state.cast::<u8>().add(source.page).read() };
            let Some(tab) = crate::settings_official_runtime::selected(context, page) else {
                return false;
            };
            record(Event::SelectedRoute, Some(page));
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                #[cfg(target_arch = "x86_64")]
                let revision = crate::update_ui::view_revision();
                let rendered = gpui::render_tab_for(tab, out, window, context.app);
                #[cfg(target_arch = "x86_64")]
                if rendered && tab == crate::sidebar::Tab::Updater {
                    crate::settings_official_runtime::updater_rendered(
                        window,
                        context.app,
                        &context.weak,
                        None,
                        page,
                        revision,
                        // SAFETY: this is the verified section render's own Settings context.
                        || unsafe {
                            let host = crate::settings_official_runtime::retain_updater_context(context)?;
                            Some((host, None))
                        },
                    );
                }
                rendered
            })) {
                Ok(rendered) => {
                    record(
                        if rendered {
                            Event::GpuiTrue
                        } else {
                            Event::GpuiFalse
                        },
                        Some(page),
                    );
                    rendered
                }
                Err(_) => {
                    record(Event::GpuiPanic, Some(page));
                    false
                }
            }
        }))
        .unwrap_or(false);
        if rendered {
            return out;
        }
    }
    record(Event::NativeFallback, None);
    // SAFETY: forwards the original six arguments and native return unchanged on native routes.
    unsafe { (source.original)(out, state, data, vtable, window, context) }
}
