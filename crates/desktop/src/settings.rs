//! One native settings surface shared by every Embercord module.

use crate::gpui::{self, RawAnyElement, SharedString};
use phoenix_hook::{image::Image, x86::Abi};
use phoenix_sigs::desktop;
use std::{
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

type Section = unsafe extern "C" fn(
    *mut RawAnyElement,
    *mut c_void,
    *mut c_void,
    *const c_void,
    *mut c_void,
    *mut c_void,
) -> *mut RawAnyElement;
static ORIGINAL: OnceLock<Section> = OnceLock::new();
static PAGE_OFFSET: AtomicUsize = AtomicUsize::new(0);
pub(crate) fn privacy_trial_startup_failed() -> bool {
    crate::privacy_startup::failed()
}
type Label = unsafe extern "C" fn(
    *mut SharedString,
    *const u8,
    usize,
    u64,
    *const c_void,
) -> *mut SharedString;
static ORIGINAL_LABEL: OnceLock<Label> = OnceLock::new();
type Title = unsafe extern "C" fn(*mut SharedString, u8) -> *mut SharedString;
static ORIGINAL_TITLE: OnceLock<Title> = OnceLock::new();

pub fn install() -> Result<(), String> {
    #[cfg(target_arch = "x86_64")]
    let require_official = crate::settings_official::begin_trial();
    let mut timing = StartupTiming::new();
    crate::privacy_startup::begin();
    // SAFETY: the host executable is mapped for the process lifetime. The launcher loads us before
    // the host's application entry point, while its main thread is suspended in the loader APC.
    let image = unsafe { Image::loaded() }
        .into_iter()
        .find(|i| i.file_name().eq_ignore_ascii_case("Discord.exe"))
        .ok_or("Discord.exe is not loaded")?;
    timing.mark("host_image");
    #[cfg(target_arch = "x86_64")]
    let startup_residency = crate::startup_residency::capture(&image, require_official);
    #[cfg(target_arch = "x86_64")]
    let (section, foundation) = match crate::settings_official::cached_ui(&image) {
        Some((section, builders, layout)) => (section, Some((builders, layout))),
        None => (desktop::settings_section(&image).inspect_err(|_| desktop::release_call_index())?, None),
    };
    #[cfg(not(target_arch = "x86_64"))]
    let section =
        desktop::settings_section(&image).inspect_err(|_| desktop::release_call_index())?;
    // Page 24 belongs to Phoenix on the official host. Never retry legacy discovery if the
    // independent adapter refuses the validated section or its required attachments fail.
    #[cfg(target_arch = "x86_64")]
    if crate::settings_official::selected(section.navigation, require_official)
        .inspect_err(|_| desktop::release_call_index())?
    {
        let result = crate::settings_official::install(&image, section, foundation);
        desktop::release_call_index();
        if result.is_ok()
            && let Some(residency) = startup_residency
        {
            residency.finish();
        }
        timing.completed = result.is_ok();
        return result;
    }
    #[cfg(target_arch = "x86_64")]
    drop(startup_residency);
    #[cfg(not(target_arch = "x86_64"))]
    if section.navigation == desktop::SettingsNavigation::OfficialNative {
        desktop::release_call_index();
        return Err("official settings require the Win64 x86_64 adapter".into());
    }
    // Prepare every module against the unchanged image. Only owned address/layout records
    // leave this scope; the shared index is freed before the first native hook is written.
    let prepared = (|| -> Result<_, String> {
        let visibility = desktop::settings_visibility(&image)?;
        let label_call = crate::locators::settings_label_call(&image)?;
        let title_call = crate::locators::settings_title_call(&image, section.page_offset)?;
        timing.mark("settings_locators");
        if !gpui::locate(&image) {
            return Err("native widget signatures did not validate".into());
        }
        timing.mark("native_widgets");
        let scan = crate::reference_scan::ReferenceScan::persistent(
            &image,
            crate::reference_scan::record_path().as_deref(),
        );
        timing.mark("shared_reference_index");
        let controls = timing.prepare("controls", || crate::native_controls::prepare(&scan));
        let workspace = timing.prepare("workspace", || {
            crate::workspace_route::prepare_scanned(&scan)
        });
        let tooltip = timing.prepare("tooltip", || {
            let builders = gpui::native_builders().ok_or("native builders unavailable")?;
            let layout = gpui::layout().ok_or("native layouts unavailable")?;
            crate::composer_ui::prepare_tooltip_scanned(&scan, builders, layout)
        });
        let icons = timing.prepare("icons", || crate::native_icons::prepare_scanned(&scan));
        let sidebar = timing.prepare("sidebar", || {
            crate::sidebar::prepare_scanned(&scan, section.page_offset)
        })?;
        let fields = timing.prepare("fields", || crate::fields::prepare(&image))?;
        let input = timing.prepare("input", || crate::input::prepare_scanned(&scan))?;
        let message = timing.prepare("message", || crate::message::prepare(&image));
        let modal = timing.prepare("modal", || {
            crate::modal::prepare_scanned(&scan, input.mouse())
        })?;
        let menu = timing.prepare("menus", || crate::context_menu::prepare(&image))?;
        if let Err(error) = crate::draft_runtime::register() {
            log::warn!("DraftWorkspace command registration unavailable: {error}");
        }
        if let Err(error) = crate::notification_rules_command::register() {
            log::warn!("NotificationRules command registration unavailable: {error}");
        }
        #[cfg(feature = "native-development-hooks")]
        if let Err(error) = crate::privacy_diagnostics::register() {
            log::warn!("local privacy trial diagnostics unavailable: {error}");
        }
        let commands = timing.prepare("commands", || crate::command_runtime::prepare(&scan));
        let composer = timing.prepare("composer", || {
            commands
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|prepared| crate::composer_service::prepare(&scan, prepared.composer()))
        });
        let composer_row = timing.prepare("composer_row", || {
            let commands = commands.as_ref().map_err(Clone::clone)?;
            let builders = gpui::native_builders().ok_or("native builders unavailable")?;
            let layout = gpui::layout().ok_or("native layouts unavailable")?;
            crate::composer_ui::prepare_row_scanned(&scan, commands.composer(), builders, layout)
        });
        let send_to = timing.prepare("send_to", || crate::send_to::prepare(&scan));
        let roles = timing.prepare("roles", || {
            crate::always_expand_roles::prepare_scanned(&scan)
        });
        let no_f1 = timing.prepare("no_f1", || crate::no_f1::prepare_scanned(&scan));
        let privacy = timing.prepare("privacy_trials", || crate::privacy_startup::prepare(&scan));
        privacy.validate_requested()?;
        let typing_motion = timing.prepare("typing_motion", || {
            crate::typing_motion::prepare_scanned(&scan)
        });
        let actions = timing.prepare("message_actions", || {
            crate::message_actions::prepare_scanned(&scan)
        });
        let no_reply = timing.prepare("no_reply", || {
            actions.as_ref().map_err(Clone::clone).and_then(|prepared| {
                crate::no_reply_mention::prepare(&image, prepared.ordinary_reply())
            })
        });
        let message_clicks = timing.prepare("message_clicks", || {
            crate::message_click_runtime::prepare(&image)
        });
        let composer_observation = if crate::draft_runtime::in_scope()
            && crate::composer_lifecycle::observation::requested()
        {
            timing.prepare("composer_observation", || {
                let row = composer_row.as_ref().map_err(Clone::clone)?;
                let actions = actions.as_ref().map_err(Clone::clone)?;
                let composer = composer.as_ref().map_err(Clone::clone)?;
                let lifecycle = actions.prepare_composer_lifecycle(&scan)?;
                let observation = crate::composer_lifecycle::observation::prepare(
                    &scan,
                    row.metadata(),
                    actions.composer_facts(),
                    composer.symbols(),
                    modal.focus_metadata(),
                    lifecycle.window_id_metadata(),
                )?;
                Ok::<_, String>(Some((lifecycle, observation)))
            })
        } else {
            Ok(None)
        };
        let input_dispatch = if crate::chat_container::requested() {
            timing.prepare("mouse_dispatch", || {
                composer_observation
                    .as_ref()
                    .map_err(Clone::clone)?
                    .as_ref()
                    .ok_or("Mouse dispatch requires prepared composer observation")?;
                crate::input_dispatch::prepare_scanned(&scan, modal.dismiss_metadata()).map(Some)
            })
        } else {
            Ok(None)
        };
        let chat_container = if crate::chat_container::requested() {
            timing.prepare("chat_container", || {
                composer_observation
                    .as_ref()
                    .map_err(Clone::clone)?
                    .as_ref()
                    .ok_or("Chat container requires prepared composer observation")?;
                input_dispatch
                    .as_ref()
                    .map_err(Clone::clone)?
                    .as_ref()
                    .ok_or("Chat container requires prepared mouse dispatch")?;
                let row = composer_row.as_ref().map_err(Clone::clone)?;
                let builders = gpui::native_builders().ok_or("native builders unavailable")?;
                let layout = gpui::layout().ok_or("native layouts unavailable")?;
                crate::chat_container::prepare_scanned(&scan, row.metadata(), builders, layout)
                    .map(Some)
            })
        } else {
            Ok(None)
        };
        let chat_hitbox = if crate::chat_container::requested() {
            timing.prepare("chat_hitboxes", || {
                let (lifecycle, observation) = composer_observation
                    .as_ref()
                    .map_err(Clone::clone)?
                    .as_ref()
                    .ok_or("Descendant hitboxes require composer observation")?;
                let dispatcher = input_dispatch
                    .as_ref()
                    .map_err(Clone::clone)?
                    .as_ref()
                    .and_then(crate::input_dispatch::Prepared::metadata)
                    .ok_or("Descendant hitboxes require mouse dispatch metadata")?;
                let container = chat_container
                    .as_ref()
                    .map_err(Clone::clone)?
                    .as_ref()
                    .and_then(crate::chat_container::Prepared::metadata)
                    .ok_or("Descendant hitboxes require container metadata")?;
                crate::chat_hitbox::prepare(
                    &scan,
                    observation.frame_metadata(),
                    dispatcher,
                    container,
                    modal.dismiss_metadata(),
                    lifecycle.window_id_metadata(),
                )
                .map(Some)
            })
        } else {
            Ok(None)
        };
        timing.mark("shared_preflight");
        Ok((
            section,
            visibility,
            label_call,
            title_call,
            controls,
            sidebar,
            fields,
            input,
            message,
            modal,
            menu,
            commands,
            roles,
            no_f1,
            privacy,
            typing_motion,
            actions,
            message_clicks,
            no_reply,
            send_to,
            composer,
            tooltip,
            icons,
            workspace,
            composer_row,
            composer_observation,
            input_dispatch,
            chat_container,
            chat_hitbox,
        ))
    })();
    // The vendor indexes also describe only the immutable image. Release on both success and
    // preflight failure, before propagating an error or letting attachment mutate any callsite.
    desktop::release_call_index();
    let (
        section,
        visibility,
        label_call,
        title_call,
        controls,
        sidebar,
        fields,
        input,
        message,
        modal,
        menu,
        commands,
        roles,
        no_f1,
        privacy,
        typing_motion,
        actions,
        message_clicks,
        no_reply,
        send_to,
        composer,
        tooltip,
        icons,
        workspace,
        composer_row,
        composer_observation,
        input_dispatch,
        chat_container,
        chat_hitbox,
    ) = prepared?;
    timing.mark("preflight_index_release");
    crate::privacy_startup::attach(&image, privacy);
    timing.mark("privacy_trials_attach");
    if let Err(error) = workspace.and_then(crate::workspace_route::publish) {
        log::warn!("native current workspace unavailable: {error}");
    }
    timing.mark("workspace_route");
    if let Err(error) =
        send_to.and_then(|prepared| crate::send_to::attach_prepared(&image, prepared))
    {
        log::warn!("native SendTo preservation unavailable: {error}");
    }
    timing.mark("send_to_preservation");
    if let Err(error) = composer.and_then(crate::composer_service::publish) {
        log::warn!("native composer operations unavailable: {error}");
    }
    timing.mark("composer_operations");
    // SAFETY: this publishes only validated immutable builder addresses after scanner release.
    if let Err(error) =
        tooltip.and_then(|prepared| unsafe { crate::composer_ui::attach_tooltip(prepared) })
    {
        log::warn!("native composer tooltip unavailable: {error}");
    }
    timing.mark("composer_tooltip");
    if let Err(error) = icons.and_then(crate::native_icons::attach_prepared) {
        log::warn!("native standalone icons unavailable: {error}");
    }
    timing.mark("native_icons");
    if let Err(error) = composer_row.and_then(crate::composer_ui::publish_row_metadata) {
        log::warn!("native composer placement metadata unavailable: {error}");
    }
    timing.mark("composer_placement");
    if let Err(error) = crate::native_controls::attach(&image, controls) {
        if let Ok(dir) = embercord_core::data_directory() {
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(dir.join("native-controls-status.txt"), error);
        }
    }
    timing.mark("native_controls");
    crate::sidebar::attach_prepared(&image, sidebar)?;
    timing.mark("sidebar");
    crate::fields::attach_prepared(&image, fields)?;
    timing.mark("fields");
    crate::input::attach_prepared(input)?;
    timing.mark("input");
    match message {
        Ok(prepared) => crate::message::attach_prepared(prepared),
        Err(error) => log::warn!("native message content unavailable: {error}"),
    }
    timing.mark("message_reader");
    crate::modal::attach_prepared(&image, modal)?;
    timing.mark("modal");
    crate::link_inspector::register_message_menu();
    crate::context_menu::attach_prepared(&image, menu)?;
    timing.mark("message_menu");
    {
        // SAFETY: the launcher holds the host before application entry, and all discovery indexes
        // were dropped above. The prepared command addresses belong to this same mapped image.
        let command = commands
            .and_then(|prepared| unsafe { crate::command_runtime::attach(&image, prepared) });
        crate::command_runtime::write_status(&command);
    }
    timing.mark("commands_and_local_bot");
    // Optional capabilities preserve native behavior when their own signatures fail.
    let roles =
        roles.and_then(|prepared| crate::always_expand_roles::attach_prepared(&image, prepared));
    if let Ok(dir) = embercord_core::data_directory() {
        let status = match roles {
            Ok(_) => "native initialization adapter installed; live parity pending".to_owned(),
            Err(error) => format!("native implementation unavailable: {error}"),
        };
        let _ = std::fs::write(dir.join("always-expand-roles-status.txt"), status);
    }
    timing.mark("always_expand_roles");
    let no_f1 = no_f1.and_then(|prepared| crate::no_f1::attach_prepared(&image, prepared));
    if let Ok(dir) = embercord_core::data_directory() {
        let status = serde_json::json!({
            "installed": crate::no_f1::available(),
            "active_enabled_at_startup": crate::no_f1::active_enabled(),
            "error": no_f1.err()
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&status) {
            let _ = std::fs::write(dir.join("no-f1-status.json"), bytes);
        }
    }
    timing.mark("no_f1");
    let typing_motion =
        typing_motion.and_then(|prepared| crate::typing_motion::attach_prepared(&image, prepared));
    if let Ok(dir) = embercord_core::data_directory() {
        let status = serde_json::json!({
            "available": crate::typing_motion::available(),
            "active_enabled_at_startup": crate::typing_motion::active_enabled(),
            "error": typing_motion.err()
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&status) {
            let _ = std::fs::write(dir.join("typing-motion-status.json"), bytes);
        }
    }
    timing.mark("typing_motion");
    let actions = actions.and_then(crate::message_actions::attach_prepared);
    if let Err(error) = &actions {
        log::warn!("native shared message actions unavailable: {error}");
    }
    {
        let result = message_clicks.and_then(|prepared| {
            actions.as_ref().map_err(Clone::clone)?;
            crate::message_click_runtime::attach_prepared(&image, prepared)
        });
        if let Ok(dir) = embercord_core::data_directory() {
            let status = match result {
                Ok(()) => "native message-click adapter installed".to_owned(),
                Err(error) => format!("native message-click adapter unavailable: {error}"),
            };
            let _ = std::fs::write(dir.join("message-click-status.txt"), status);
        }
    }
    timing.mark("message_clicks");
    let no_reply = no_reply.and_then(|prepared| {
        actions.as_ref().map_err(Clone::clone)?;
        crate::no_reply_mention::attach_prepared(&image, prepared)
    });
    if let Ok(dir) = embercord_core::data_directory() {
        let status = serde_json::json!({
            "available": crate::no_reply_mention::ready(),
            "error": no_reply.err()
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&status) {
            let _ = std::fs::write(dir.join("no-reply-mention-status.json"), bytes);
        }
    }
    timing.mark("no_reply_mention");
    if crate::composer_service::selected_channel_available() {
        let provider = crate::composer_service::selected_channel;
        if let Err(error) = crate::command_runtime::publish_selected_channel(provider) {
            log::warn!("native command selection unavailable: {error}");
        }
        if crate::draft_runtime::in_scope()
            && let Err(error) = crate::draft_runtime::publish_current_channel(provider)
        {
            log::warn!("native DraftWorkspace selection unavailable: {error}");
        }
    }
    timing.mark("selected_channel");
    // SAFETY: all row addresses were validated against the immutable image before any writes.
    let composer_controls = unsafe { crate::composer_ui::attach_row_hooks(&image) };
    if let Err(error) = &composer_controls {
        log::warn!("native composer controls unavailable: {error}");
    }
    timing.mark("composer_controls");
    let composer_observation_ready = match composer_observation {
        // SAFETY: this explicit diagnostic uses preflight metadata, after shared services attach.
        // Observation alone publishes no insertion provider. The ordinary-only test requires
        // a second explicit development opt-in; both are inert on a normal launch.
        Ok(Some((lifecycle, observation))) => {
            let result = unsafe { crate::composer_lifecycle::attach_prepared(&image, lifecycle) }
                .and_then(|()| unsafe {
                    crate::composer_lifecycle::observation::attach_prepared(&image, observation)
                });
            let ready = result.is_ok();
            if let Err(error) = result {
                crate::composer_lifecycle::observation::unavailable("attach_failed");
                log::warn!("native composer observation unavailable: {error}");
            }
            ready
        }
        Ok(None) => false,
        Err(error) => {
            crate::composer_lifecycle::observation::unavailable("preflight_failed");
            log::warn!("native composer observation preflight failed: {error}");
            false
        }
    };
    let root_prepared = matches!(&chat_container, Ok(Some(_)));
    let input_dispatch = input_dispatch.and_then(|prepared| match prepared {
        // SAFETY: both consumers prepared against the immutable image, and the input/observation
        // services attached successfully before this suspended, pre-entry shared hook.
        Some(prepared) if composer_observation_ready && root_prepared => unsafe {
            crate::input_dispatch::attach_prepared(&image, prepared)
        },
        Some(_) => {
            Err("Mouse dispatch requires successful observation and prepared root input".into())
        }
        None => Ok(()),
    });
    if let Err(error) = &input_dispatch {
        log::warn!("native mouse dispatch scope unavailable: {error}");
    }
    timing.mark("mouse_dispatch");
    let chat_hitbox = chat_hitbox.and_then(|prepared| match prepared {
        Some(prepared) if composer_observation_ready && crate::input_dispatch::available() => unsafe {
            crate::chat_hitbox::attach_prepared(&image, prepared)
        },
        Some(_) => Err("Descendant hitboxes require successful observation and mouse dispatch".into()),
        None => Ok(()),
    });
    if let Err(error) = &chat_hitbox {
        log::warn!("native descendant hitboxes unavailable: {error}");
    }
    timing.mark("chat_hitboxes");
    let chat_container = chat_container.and_then(|prepared| match prepared {
        // SAFETY: immutable discovery is released and observation/input services are published.
        // Attachment stays behind the existing explicit native-development observation opt-in.
        Some(prepared) if composer_observation_ready && crate::input_dispatch::available() => unsafe {
            crate::chat_container::attach_prepared(&image, prepared)
        },
        Some(_) => Err("Chat container requires successful observation and mouse dispatch attachment".into()),
        None => Ok(()),
    });
    if let Err(error) = &chat_container {
        log::warn!("native primary chat-container input unavailable: {error}");
    }
    timing.mark("chat_container");
    if let Ok(dir) = embercord_core::data_directory() {
        let status = serde_json::json!({
            "editor_available": crate::draft_runtime::available(),
            "selected_channel_available": crate::composer_service::selected_channel_available(),
            "composer_controls_available": crate::composer_ui::available(),
            "insertion_available": crate::composer_service::insertion_available(),
            "composer_controls_error": composer_controls.err(),
            "chat_container_input_available": crate::chat_container::available(),
            "chat_container_input_error": chat_container.err(),
            "mouse_dispatch_scope_available": crate::input_dispatch::available(),
            "mouse_dispatch_scope_error": input_dispatch.err(),
            "descendant_hitboxes_available": crate::chat_hitbox::available(),
            "descendant_hitboxes_error": chat_hitbox.err(),
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&status) {
            let _ = std::fs::write(dir.join("draft-workspace-status.json"), bytes);
        }
    }
    PAGE_OFFSET.store(section.page_offset, Ordering::Release);
    let pro = desktop::Prologues::of(Abi::of(&image)).frame;
    // SAFETY: the locator validates the function prologue and six-argument sret ABI.
    let trampoline = unsafe {
        image.hook_entry(
            section.func,
            pro.pattern,
            pro.len,
            render as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    // SAFETY: the trampoline preserves the located function's ABI.
    let original = unsafe { std::mem::transmute::<usize, Section>(trampoline) };
    let _ = ORIGINAL.set(original);
    // SAFETY: only this validated sidebar label call is redirected; all other names forward intact.
    let original_label = unsafe { image.hook_call(label_call, &[], label as *const () as usize) }
        .map_err(|e| e.to_string())?;
    // SAFETY: the locator checks the call's arguments and the 24-byte native SharedString return.
    let _ = ORIGINAL_LABEL.set(unsafe { std::mem::transmute::<usize, Label>(original_label) });
    // SAFETY: this validated call creates the panel title only; sidebar labels stay independent.
    let original_title = unsafe { image.hook_call(title_call, &[], title as *const () as usize) }
        .map_err(|e| e.to_string())?;
    let _ = ORIGINAL_TITLE.set(unsafe { std::mem::transmute::<usize, Title>(original_title) });
    // This exposes the existing native extension settings slot, not account/client access.
    // SAFETY: the locator returned the validated range-guard immediate, before host code runs.
    unsafe { image.write_code(visibility, &[0x0e]) }.map_err(|e| e.to_string())?;
    timing.mark("settings_hooks");
    timing.completed = true;
    Ok(())
}

pub(crate) fn modal_diagnostics_requested() -> bool {
    cfg!(feature = "native-development-hooks")
        && std::env::var_os("EMBERCORD_MODAL_DIAGNOSTICS").is_some_and(|value| value == "1")
}

/// Opt-in startup measurement only: static stage names and elapsed times, no native message,
/// settings values, account information, or executable paths. The scope also records early returns.
struct StartupTiming {
    enabled: bool,
    started: std::time::Instant,
    previous: std::time::Instant,
    stages: Vec<(&'static str, u128)>,
    preparation_costs: Vec<(&'static str, u128)>,
    completed: bool,
}
impl StartupTiming {
    fn new() -> Self {
        let started = std::time::Instant::now();
        Self {
            enabled: modal_diagnostics_requested(),
            started,
            previous: started,
            stages: Vec::new(),
            preparation_costs: Vec::new(),
            completed: false,
        }
    }
    fn mark(&mut self, name: &'static str) {
        if self.enabled {
            let now = std::time::Instant::now();
            self.stages
                .push((name, now.duration_since(self.previous).as_micros()));
            self.previous = now;
        }
    }
    fn prepare<T>(&mut self, name: &'static str, action: impl FnOnce() -> T) -> T {
        if !self.enabled {
            return action();
        }
        let started = std::time::Instant::now();
        let result = action();
        self.preparation_costs
            .push((name, started.elapsed().as_micros()));
        result
    }
}
impl Drop for StartupTiming {
    fn drop(&mut self) {
        if !self.enabled {
            return;
        }
        let report = serde_json::json!({
            "process_id": std::process::id(),
            "completed": self.completed,
            "total_micros": self.started.elapsed().as_micros(),
            "stages": self.stages.iter().map(|(name, micros)|
                serde_json::json!({"name": name, "micros": micros})).collect::<Vec<_>>(),
            "preparation_costs": self.preparation_costs.iter().map(|(name, micros)|
                serde_json::json!({"name": name, "micros": micros})).collect::<Vec<_>>()
        });
        if let Ok(dir) = embercord_core::data_directory()
            && let Ok(bytes) = serde_json::to_vec_pretty(&report)
        {
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(dir.join("startup-timing.json"), bytes);
        }
    }
}

unsafe extern "C" fn title(out: *mut SharedString, page: u8) -> *mut SharedString {
    if page == 24 && !out.is_null() {
        use crate::sidebar::Tab;
        let label = match crate::sidebar::selected_tab() {
            Tab::Main => "Embercord Settings",
            Tab::Updater => "Embercord Updater",
            tab => tab.label(),
        };
        // SAFETY: this label getter's sret is the validated native 24-byte SharedString.
        unsafe {
            out.write(SharedString::from_static(label));
        }
        return out;
    }
    if let Some(original) = ORIGINAL_TITLE.get() {
        unsafe { original(out, page) }
    } else {
        out
    }
}

unsafe extern "C" fn label(
    out: *mut SharedString,
    key: *const u8,
    len: usize,
    hash: u64,
    default: *const c_void,
) -> *mut SharedString {
    if !out.is_null() && !key.is_null() && len == b"DESKTOP_PHOENIX".len()
      // SAFETY: the native caller supplied a static translation key with this length.
      && unsafe { std::slice::from_raw_parts(key, len) } == b"DESKTOP_PHOENIX"
    {
        // SAFETY: this call's validated sret holds exactly a 24-byte native SharedString.
        unsafe { out.write(SharedString::from_static("Embercord")) };
        return out;
    }
    if let Some(original) = ORIGINAL_LABEL.get() {
        // SAFETY: all arguments forwarded unchanged for other settings labels.
        unsafe { original(out, key, len, hash, default) }
    } else {
        out
    }
}

unsafe extern "C" fn render(
    out: *mut RawAnyElement,
    state: *mut c_void,
    data: *mut c_void,
    vtable: *const c_void,
    window: *mut c_void,
    cx: *mut c_void,
) -> *mut RawAnyElement {
    if !out.is_null() && !state.is_null() && !cx.is_null() {
        // SAFETY: section's live host state and Context; offsets came from the validated locator.
        let page = unsafe { *state.cast::<u8>().add(PAGE_OFFSET.load(Ordering::Acquire)) };
        if page == 24 {
            // SAFETY: GPUI's Context starts with the current App pointer.
            let app = unsafe { *cx.cast::<*mut c_void>() };
            if std::panic::catch_unwind(|| gpui::render_tab(out, window, app)).unwrap_or(false) {
                return out;
            }
        }
    }
    if let Some(original) = ORIGINAL.get() {
        // SAFETY: forwards all arguments unchanged on every non-Embercord page.
        unsafe { original(out, state, data, vtable, window, cx) }
    } else {
        out
    }
}
