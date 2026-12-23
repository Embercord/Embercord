//! Native plugin info/settings modal. No source plugin code is executed here.
use crate::{
    fields,
    gpui::{self, RawDiv, RcFnVtbl},
    modal, refresh, settings_model as model,
};
use embercord_core::{OptionSchema, Plugin};
use embercord_features::send_timestamps::{ABOUT_SAMPLES, ID as SEND_TIMESTAMPS};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::c_void,
    ptr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
};

#[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
fn image_quality_status(
    checked: bool,
    attached: bool,
    notice: Option<&'static str>,
    delivery: Option<&'static str>,
) -> &'static str {
    if let Some(message) = notice {
        return message;
    }
    match (checked, attached) {
        (false, _) => "Image quality adjustments are off.",
        (true, false) => "Discord is using its default image loader.",
        (true, true) => delivery.unwrap_or("Ready for the next supported image."),
    }
}

fn timestamp_status(visible: bool) -> &'static str {
    if visible {
        "Use Insert Timestamp in the chat bar to choose a date, time and format."
    } else {
        "Enable Send Timestamps and its calendar button under Plugins → Plugin buttons."
    }
}

#[derive(Clone)]
struct State {
    plugin: Arc<Plugin>,
    timestamp_examples: Option<Arc<[String; ABOUT_SAMPLES.len()]>>,
    generation: u32,
    initialized: BTreeSet<usize>,
    errors: BTreeMap<usize, String>,
}

impl State {
    fn new(plugin: Arc<Plugin>, generation: u32) -> Self {
        let timestamp_examples = (plugin.id == SEND_TIMESTAMPS).then(|| {
            Arc::new(
                crate::send_timestamps::about_examples()
                    .map(|(input, output)| format!("{input}  →  {output}")),
            )
        });
        Self {
            plugin,
            timestamp_examples,
            generation,
            initialized: BTreeSet::new(),
            errors: BTreeMap::new(),
        }
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
static NEXT: AtomicU32 = AtomicU32::new(1);

/// All modal settings sliders share the same pool of native entities.
pub(crate) fn next_generation() -> u32 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[cfg(target_arch = "x86_64")]
pub(crate) mod zoom_keyboard;

pub fn open(id: &str) {
    let Some(plugin) = gpui::catalog_plugin(id) else {
        return;
    };
    #[cfg(feature = "native-development-hooks")]
    if id == SEND_TIMESTAMPS {
        crate::message_events::outgoing::recorder::check_requested();
    }
    let title = gpui::intern_str(model::card_copy(&plugin).0);
    let state = State::new(Arc::new(plugin), next_generation());
    let previous = STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .replace(state);
    if let Some(previous) = previous {
        crate::native_controls::close_settings_sliders(previous.generation);
    }
    modal::open_with_width(title, render, closed, 680.0);
}
fn closed() {
    let previous = STATE.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(previous) = previous {
        crate::native_controls::close_settings_sliders(previous.generation);
        #[cfg(target_arch = "x86_64")]
        if previous.plugin.id == "ImageZoom" {
            zoom_keyboard::closed();
        }
        if previous.plugin.id == "DraftWorkspace" {
            crate::draft_workspace::settings_closed(previous.generation);
        }
    }
}
/// Custom About controls share this modal's generation; closed/replaced callbacks are stale.
pub(crate) fn is_open(id: &str, generation: u32) -> bool {
    STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .is_some_and(|state| state.plugin.id == id && state.generation == generation)
}
/// Rebase a duplicated normal field after a custom About control changes its committed setting.
pub(crate) fn resync_option(id: &str, key: &str) {
    if let Some(state) = STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_mut()
        && state.plugin.id == id
        && let Some(index) = state
            .plugin
            .options
            .iter()
            .position(|option| option.key == key)
    {
        state.initialized.remove(&index);
    }
}
fn token(generation: u32, index: usize) -> u64 {
    (u64::from(generation) << 32) | index as u64
}
fn current_plugin(state: Option<&State>, token: u64) -> Option<Arc<Plugin>> {
    let current = state.filter(|state| state.generation == (token >> 32) as u32)?;
    Some(Arc::clone(&current.plugin))
}
fn report(token: u64, error: Option<&str>, restart: bool) {
    let mut show_restart = false;
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(state) = state.as_mut()
        && state.generation == (token >> 32) as u32
    {
        let index = token as u32 as usize;
        if let Some(error) = error {
            state.errors.insert(index, error.into());
        } else {
            state.errors.remove(&index);
            show_restart = restart;
        }
    }
    drop(state);
    // Keep saved feedback visible without inserting a row above the scrolled controls.
    if show_restart {
        modal::success_toast("Saved. Restart once the plugin is available.");
    }
    refresh::redraw();
}
/// Use the same condition for rendering and deciding whether a switch
/// changed. Otherwise an imported null can look on or swallow the first
/// click to turn it on. Leave typed permissions and other controls alone.
fn displayed_value(
    id: &str,
    option: &OptionSchema,
    preference: &embercord_core::Preference,
) -> Option<Value> {
    if option.kind == "boolean"
        && matches!(
            (id, option.key.as_str()),
            (
                "MessageLogger",
                "logEdits"
                    | "logDeletes"
                    | "ignoreBots"
                    | "ignoreSelf"
                    | "inlineEdits"
                    | "logDeletedAttachments"
                    | "collapseDeleted"
            ) | (
                "MessageClickActions",
                "enableDeleteOnClick"
                    | "enableDoubleClickToEdit"
                    | "enableDoubleClickToReply"
                    | "requireModifier"
            ) | ("SendTimestamps", "replaceMessageContents")
                | ("FixImagesQuality", "originalImagesInChat")
        )
        && let Some(saved) = preference.settings.get(&option.key)
    {
        return Some(crate::config::source_condition(saved).into());
    }
    model::effective(option, preference)
}

// The source's dynamic hidden getter depends on another plugin. Recheck it
// on selection too, since an import can turn off Toolbox with the menu open.
fn visible_option(id: &str, option: &OptionSchema) -> bool {
    model::visible(option)
        && (id != "MessageClickActions"
            || option.key != "enableDeleteOnClick"
            || model::MESSAGE_CLICK_DELETE)
        && (id != "GameActivityToggle" || option.key != "location" || toolbox_location_available())
}

fn toolbox_location_available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::game_activity_toggle::native::toolbox_available()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

fn change(token: u64, parse: impl FnOnce(&OptionSchema) -> Result<Option<Value>, &'static str>) {
    // Drop the modal lock before accessing configuration. The immutable schema
    // and one preference snapshot cover validation, parsing and comparison.
    let plugin = current_plugin(
        STATE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref(),
        token,
    );
    let Some(plugin) = plugin else { return };
    let id = plugin.id.as_str();
    let Some(option) = plugin
        .options
        .get(token as u32 as usize)
        .filter(|option| model::editable(option) && visible_option(id, option))
    else {
        return;
    };
    let preference = gpui::plugin_preference(id);
    if model::disabled_for(id, option, &preference) {
        return;
    }
    let value = match parse(option) {
        Ok(Some(value)) => value,
        Ok(None) => return,
        Err(error) => return report(token, Some(error), false),
    };
    if !is_open(id, (token >> 32) as u32) {
        return;
    }
    if displayed_value(id, option, &preference).as_ref() == Some(&value) {
        report(token, None, false);
        return;
    }
    if let Err(error) = gpui::try_set_plugin_setting(id, &option.key, value) {
        return report(token, Some(error), false);
    }
    #[cfg(target_arch = "x86_64")]
    if id == "GameActivityToggle" {
        crate::game_activity_toggle::native::preferences_changed(&option.key);
    }
    report(token, None, option.restart_needed);
}
fn text_changed(token: u64, text: &str) {
    change(token, |option| model::parse_text(option, text).map(Some));
}
fn select_changed(token: u64, text: &str) {
    change(token, |option| Ok(selected_value(option, text)));
}
fn selected_value(option: &OptionSchema, text: &str) -> Option<Value> {
    if option.kind != "select" {
        return None;
    }
    let value = serde_json::from_str::<Value>(text).ok()?;
    option
        .choices
        .iter()
        .any(|choice| choice.value == value)
        .then_some(value)
}
fn slider_changed(token: u64, value: f32) {
    change(token, |option| Ok(slider_value(option, value)));
}
fn slider_value(option: &OptionSchema, value: f32) -> Option<Value> {
    if option.kind != "slider" || !value.is_finite() {
        return None;
    }
    let (min, max) = (option.markers.first()?, option.markers.last()?);
    if !min.is_finite() || !max.is_finite() || min > max {
        return None;
    }
    let mut value = f64::from(value).clamp(*min, *max);
    if option.stick_to_markers {
        if let Some(marker) = option
            .markers
            .iter()
            .min_by(|a, b| (*a - value).abs().total_cmp(&(*b - value).abs()))
        {
            value = *marker;
        }
    }
    serde_json::Number::from_f64(value).map(Value::Number)
}
static SWITCH: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: switched as *const c_void,
    call_mut: switched as *const c_void,
    call: switched as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn switched(
    data: *const u64,
    checked: u8,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: the native callback Rc owns this u64 payload.
        let token = unsafe { data.read_unaligned() };
        change(token, |option| {
            Ok((option.kind == "boolean").then_some(Value::Bool(checked != 0)))
        });
    });
    // Settings is a cached view: a platform redraw alone reuses its last frame, so the
    // switch and any save error showed only after the next input. Notify the owner.
    let _ = std::panic::catch_unwind(|| crate::modal::notify_input(window, app));
}
fn add_text(parent: RawDiv, title: &str, description: &str) -> Option<RawDiv> {
    add_option_text(parent, title, description, None)
}

fn add_option_text(
    parent: RawDiv,
    title: &str,
    description: &str,
    slider_value: Option<f64>,
) -> Option<RawDiv> {
    let mut block = gpui::v_stack(4.0)?;
    gpui::style_div(&mut block, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
        style.length(style.at.min_size[0], gpui::gpui_px(0.0));
    });
    if !title.is_empty() {
        let mut label = if title.chars().count() <= 44 {
            caption(title, 16.0)?
        } else {
            gpui::private_label(title, 16.0)?
        };
        gpui::style_div(&mut label, |style| {
            style.font_weight(500.0);
            if slider_value.is_none() {
                style.length(style.at.size[0], gpui::W_FULL);
            } else {
                style.length(style.at.min_size[0], gpui::gpui_px(0.0));
            }
            crate::native_controls::wrap_text(style, false);
        });
        // The native hover bubble reports track position as a percentage.
        // Keep the committed number visible for both keyboard and pointer users.
        let heading = if let Some(value) = slider_value {
            let mut row = gpui::h_row(8.0, true)?;
            gpui::style_div(&mut row, |style| {
                style.length(style.at.size[0], gpui::W_FULL);
                crate::native_controls::wrap_row(style);
            });
            let number = caption(&format!("{value:.2}"), 16.0)?;
            gpui::push_div(gpui::push_div(row, label), number)
        } else {
            label
        };
        block = gpui::push_div(block, heading);
    }
    if !description.is_empty() {
        let mut label = if description.chars().count() <= 54 && !description.contains('\n') {
            caption(description, 14.0)?
        } else {
            gpui::private_label(description, 14.0)?
        };
        gpui::style_div(&mut label, |style| {
            style.length(style.at.size[0], gpui::W_FULL);
            crate::native_controls::wrap_text(style, false);
        });
        block = gpui::push_div(block, label);
    }
    Some(gpui::push_div(parent, block))
}
fn caption(text: &str, size: f32) -> Option<RawDiv> {
    let mut label = gpui::private_label(text, size)?;
    gpui::style_div(&mut label, |style| {
        let h = gpui::gpui_px(size + 6.0);
        style.length(style.at.line_height, h);
        style.length(style.at.size[1], h);
    });
    Some(label)
}

fn option_copy<'a>(plugin: &str, option: &'a OptionSchema) -> (String, &'a str) {
    let (label, help) = match (plugin, option.key.as_str()) {
        ("ImageZoom", "saveZoomValues") => (
            "Remember zoom and size",
            "Keep your last wheel adjustments for the next image.",
        ),
        ("ImageZoom", "invertScroll") => ("Reverse scrolling", "Reverse the wheel direction for zoom and lens size."),
        ("ImageZoom", "nearestNeighbour") => ("Sharp pixels", "Keep pixel edges crisp when magnifying an image."),
        ("ImageZoom", "square") => ("Square lens", "Use a square lens instead of a circle."),
        ("ImageZoom", "zoom") => ("Magnification", ""),
        ("ImageZoom", "size") => ("Lens size", ""),
        ("ImageZoom", "zoomSpeed") => ("Scroll sensitivity", ""),
        _ => return (model::title(option), &option.description),
    };
    (label.into(), help)
}

fn render(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    // Release State and APP locks before native field initialization or observer registration.
    let state = STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()?;
    let image_zoom = state.plugin.id == "ImageZoom";
    let preference = gpui::plugin_preference(&state.plugin.id);
    let mut root = gpui::v_stack(if image_zoom { 8.0 } else { 16.0 })?;
    gpui::style_div(&mut root, |style| {
        style.length(style.at.size[0], gpui::W_FULL)
    });
    let mut info = gpui::v_stack(8.0)?;
    // Leave room for all seven keyboard targets in short Image Zoom dialogs.
    if !image_zoom {
        info = add_text(info, "", model::description(&state.plugin))?;
    }
    if !image_zoom && !state.plugin.tags.is_empty() {
        let mut tags = gpui::h_row(6.0, false)?;
        gpui::style_div(&mut tags, |style| {
            crate::native_controls::wrap_row(style);
        });
        for tag in &state.plugin.tags {
            let mut pill = gpui::card(0.0, 6.0, 9999.0, 0.2)?;
            gpui::style_div(&mut pill, |style| {
                style.length(style.at.padding[1], gpui::gpui_px(12.0));
                style.length(style.at.padding[3], gpui::gpui_px(12.0));
            });
            pill = gpui::push_div(pill, caption(tag, 13.0)?);
            tags = gpui::push_div(tags, pill);
        }
        info = gpui::push_div(info, tags);
    }
    let native_available = state.plugin.origin == "custom-native"
        || (state.plugin.id == "AlwaysExpandRoles" && crate::always_expand_roles::available())
        || (state.plugin.id == "NoF1" && crate::no_f1::available())
        || (state.plugin.id == "NoTypingAnimation" && crate::typing_motion::available())
        || (state.plugin.id == "MessageClickActions" && crate::message_click_runtime::available())
        || (state.plugin.id == "NoReplyMention" && crate::no_reply_mention::ready())
        || (state.plugin.id == "DraftWorkspace" && crate::draft_runtime::available());
    #[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
    let runtime_notice = crate::settings_official::plugin_notice(&state.plugin.id, preference.requested_enabled)
        .filter(|_| state.plugin.id != "FixImagesQuality");
    #[cfg(any(not(target_arch = "x86_64"), feature = "native-development-hooks"))]
    let runtime_notice: Option<&str> = None;
    if let Some(message) = runtime_notice {
        info = add_text(info, "", message)?;
    } else if state.plugin.id == "DraftWorkspace" && native_available {
        info = add_text(
            info,
            "",
            if crate::composer_service::insertion_available() {
                "Save reusable drafts and insert them in ordinary DM and guild composers."
            } else {
                "Draft editor available. Insertion is not available yet."
            },
        )?;
    } else if state.plugin.id == "MessageClickActions" && native_available {
        info = add_text(
            info,
            "",
            if crate::command_runtime::no_send_guard_status().0 {
                "Local test mode. Message deletion is unavailable."
            } else if crate::message_click_runtime::reply_edit_only() {
                "Backspace-click is unavailable in this build."
            } else {
                "Double-click to reply or edit. When enabled, Backspace + click deletes an eligible message immediately."
            },
        )?;
    } else if state.plugin.id == "RelationshipNotifier" {
        #[cfg(target_arch = "x86_64")]
        let active = crate::relationship_notifier::native::attached()
            && crate::config::active_profile("RelationshipNotifier").is_some();
        #[cfg(not(target_arch = "x86_64"))]
        let active = false;
        let status = if !active {
            "Enable Relationship Notifier to receive alerts."
        } else if cfg!(feature = "native-development-hooks") {
            "Local test mode. Example alerts use a separate notification log."
        } else {
            "Alerts appear in Discord. Open Embercord → Notification Log to review them."
        };
        info = add_text(info, "", status)?;
    } else if state.plugin.id == "GameActivityToggle" {
        #[cfg(target_arch = "x86_64")]
        let active = preference.requested_enabled && crate::game_activity_toggle::native::attached();
        #[cfg(not(target_arch = "x86_64"))]
        let active = false;
        let status = if !active {
            "Enable Game Activity Toggle to show the controller."
        } else if cfg!(feature = "native-development-hooks") {
            "Local test mode. Game and Spotify activity changes stay in this session."
        } else {
            "Right-click the profile button for Spotify when one eligible account is connected."
        };
        info = add_text(info, "", status)?;
    } else if state.plugin.id == "PinDMs" {
        info = add_text(
            info,
            "",
            if preference.requested_enabled && crate::pin_dms::menu::available() && crate::pin_dms::sidebar::attached() {
                "Right-click a DM or group DM and choose Pin DMs. Click a category to collapse it or right-click to edit, move or delete it."
            } else {
                "Enable Pin DMs to manage categories in Direct Messages."
            },
        )?;
    } else if state.plugin.id == SEND_TIMESTAMPS {
        info = add_text(
            info,
            "",
            timestamp_status(crate::composer_ui::active_generation(SEND_TIMESTAMPS).is_some()),
        )?;
    } else if image_zoom {
        info = add_text(
            info,
            "",
            if preference.requested_enabled {
                "Hold left-click to magnify. Scroll to zoom. Shift + scroll resizes the lens."
            } else {
                "Enable Image Zoom to use the lens in the image viewer."
            },
        )?;
        #[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
        if preference.requested_enabled
            && let Some(status) = crate::image_zoom_observation::viewer_status()
        {
            info = add_text(info, "", status)?;
        }
    } else if state.plugin.id == "FixImagesQuality" {
        #[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
        {
            use crate::fix_images_quality::runtime;
            let checked = preference.requested_enabled;
            let notice = crate::settings_official::plugin_notice(&state.plugin.id, checked);
            let status = image_quality_status(
                checked,
                runtime::attached(),
                notice,
                runtime::delivery_status(),
            );
            info = add_text(info, "", status)?;
        }
        #[cfg(any(not(target_arch = "x86_64"), feature = "native-development-hooks"))]
        {
            info = add_text(info, "", "Image replacement is unavailable in this build.")?;
        }
    } else if !native_available && !matches!(
        state.plugin.id.as_str(),
        "ServerInfo" | "VoiceChatDoubleClick" | "ReadAllNotificationsButton" | "LinkInspector"
    ) {
        info = add_text(info, "", "Not available yet. Your settings are saved.")?;
    }
    root = gpui::push_div(root, info);
    if !image_zoom && !state.plugin.authors.is_empty() {
        let authors = gpui::private_text_block("Authors", &state.plugin.authors.join(", "))?;
        root = gpui::push_div(root, authors);
    }
    if state.plugin.id == "DraftWorkspace" {
        root = gpui::push_div(
            root,
            crate::draft_workspace::settings_about(state.generation, window, app)?,
        );
    }
    if state.plugin.id == "FixImagesQuality" {
        let defaults = add_text(
            gpui::card(8.0, 12.0, 8.0, 0.2)?,
            "Default image quality",
            "Chat uses optimized images up to 2.4 megapixels. The viewer opens originals.",
        )?;
        let warning = add_text(
            defaults,
            "Before enabling originals in chat",
            "GIFs and animated WebP files can keep playing in the background and slow Discord.",
        )?;
        root = gpui::push_div(root, warning);
    }
    #[cfg(feature = "native-development-hooks")]
    if state.plugin.id == "NoTypingAnimation"
        && let Some(preview) = crate::typing_motion::preview::render(window, app)
    {
        root = gpui::push_div(root, preview);
    }
    if let Some(examples) = state.timestamp_examples {
        let about_text = if crate::message_events::outgoing::ready() {
            "Wrap a time in backticks to send a timestamp in an ordinary text message. The examples below use your local time."
        } else {
            "These examples use your local time. Automatic replacement is unavailable in this session."
        };
        let mut about = add_text(gpui::v_stack(6.0)?, "Time shortcuts", about_text)?;
        for sample in examples.iter() {
            about = gpui::push_div(about, caption(sample, 14.0)?);
        }
        root = gpui::push_div(root, about);
    }
    if state.plugin.id == "NotificationRules" {
        // Source settingsAboutComponent precedes the ordinary Settings section. Its controls
        // share this opening's generation and remain usable while the plugin is disabled.
        root = gpui::push_div(
            root,
            crate::notification_rules_settings::settings_about(state.generation, window, app)?,
        );
    }
    let body = root;
    let mut root = gpui::v_stack(if image_zoom { 6.0 } else { 12.0 })?;
    let mut visible = 0;
    #[cfg(target_arch = "x86_64")]
    let mut zoom_controls = (image_zoom && zoom_keyboard::owns_window(window)).then(Vec::new);
    #[cfg(target_arch = "x86_64")]
    let zoom_selected = zoom_controls
        .as_ref()
        .and_then(|_| zoom_keyboard::selected());
    for (index, option) in state
        .plugin
        .options
        .iter()
        .enumerate()
        .filter(|(_, option)| visible_option(&state.plugin.id, option))
    {
        visible += 1;
        let (title, help) = option_copy(&state.plugin.id, option);
        let value = displayed_value(&state.plugin.id, option, &preference);
        let token = token(state.generation, index);
        let disabled = model::disabled_for(&state.plugin.id, option, &preference);
        if model::private(option) {
            root = add_text(root, &title, "Private setting retained locally.")?;
            continue;
        }
        if disabled && option.kind != "boolean" {
            root = add_text(root, &title, &option.description)?;
            root = add_text(root, "", "This setting is disabled by its definition.")?;
            continue;
        }
        if !option.native_rules.is_empty() {
            root = add_text(root, &title, &option.description)?;
            root = add_text(
                root,
                "",
                "This setting is not available yet. Your saved value is kept.",
            )?;
            continue;
        }
        let error = state.errors.get(&index).map(String::as_str);
        match option.kind.as_str() {
            "boolean" => {
                // Keep failures in the switch's own help slot. Appending a separate row
                // can hide the error below the fold and move the switch on retry.
                let control = gpui::raw_switch_row_state(
                    &format!("embercord-plugin-setting-{index}"),
                    "",
                    None,
                    value.as_ref().and_then(Value::as_bool).unwrap_or(false),
                    disabled,
                    &SWITCH,
                    token,
                )?;
                let mut row = gpui::plugin_option_row(&title, error.unwrap_or(help), control)?;
                #[cfg(target_arch = "x86_64")]
                if let Some(controls) = zoom_controls.as_mut().filter(|_| !disabled) {
                    controls.push(index);
                    if zoom_selected == Some(index) {
                        zoom_keyboard::highlight(&mut row);
                    }
                }
                root = gpui::push_div(root, row);
                continue;
            }
            "string" | "number" if index < model::FIELD_SLOTS => {
                root = add_text(root, &title, &option.description)?;
                // Reuse bounded slots across plugins. Separate single/multiline native entity types.
                let key = format!(
                    "plugin-setting-{}-{index}",
                    if option.multiline { "area" } else { "input" }
                );
                let initial = model::text(value.as_ref());
                let placeholder = gpui::intern_str(option.placeholder.as_deref().unwrap_or(
                    if option.kind == "number" {
                        "Enter a number"
                    } else {
                        "Enter a value"
                    },
                ));
                // SAFETY: native modal renderer supplies its live GPUI Window and App.
                let field = unsafe {
                    if option.multiline {
                        fields::multiline_input(&key, &initial, placeholder, window, app)
                    } else {
                        fields::input(&key, &initial, placeholder, window, app)
                    }
                };
                if let Some(mut field) = field {
                    if !state.initialized.contains(&index) {
                        // Programmatic initialization is suppressed by fields' SETTING_VALUE guard.
                        unsafe { fields::set_value(&key, &initial, app) };
                        let mut current = STATE.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(current) = current.as_mut()
                            && current.generation == state.generation
                        {
                            current.initialized.insert(index);
                        }
                    }
                    // SAFETY: outside FieldState lease; token replacement rejects stale callbacks.
                    unsafe { fields::observe_with_token(&key, token, text_changed, app) };
                    gpui::push_any(&mut root, &mut field);
                } else {
                    root = add_text(root, "", "This editor is not available yet.")?;
                }
            }
            "select" => {
                root = add_text(root, &title, &option.description)?;
                let choices = option
                    .choices
                    .iter()
                    .map(|choice| (choice.value.to_string(), choice.label.clone()))
                    .collect::<Vec<_>>();
                let current = value.as_ref().map_or(String::new(), Value::to_string);
                if let Some(mut control) = crate::native_controls::select(
                    &format!("embercord-plugin-select-{index}"),
                    &choices,
                    &current,
                    token,
                    select_changed,
                ) {
                    gpui::push_any(&mut root, &mut control);
                } else {
                    root = add_text(root, "", "This setting is not available yet.")?;
                }
            }
            "slider" => {
                let current = value
                    .as_ref()
                    .and_then(Value::as_f64)
                    .or_else(|| option.markers.first().copied());
                let mut slider = add_option_text(gpui::v_stack(4.0)?, &title, help, current)?;
                let control = current.and_then(|current| {
                    // SAFETY: native modal supplies live App on GPUI's main thread, outside SliderState leases.
                    unsafe {
                        crate::native_controls::slider(
                            index,
                            &format!("embercord-plugin-slider-{index}"),
                            &option.markers,
                            option.stick_to_markers,
                            current,
                            token,
                            slider_changed,
                            app,
                        )
                    }
                });
                if let Some(mut control) = control {
                    let inserted = gpui::push_any(&mut slider, &mut control);
                    #[cfg(target_arch = "x86_64")]
                    if let Some(controls) = zoom_controls.as_mut().filter(|_| inserted) {
                        controls.push(index);
                        if zoom_selected == Some(index) {
                            zoom_keyboard::highlight(&mut slider);
                        }
                    }
                } else {
                    slider = add_text(
                        slider,
                        "",
                        "This setting is not available yet. Your saved value is kept.",
                    )?;
                }
                root = gpui::push_div(root, slider);
            }
            _ => {
                root = add_text(root, &title, &option.description)?;
                root = add_text(
                    root,
                    "",
                    "This setting is not available yet. Your saved value is kept.",
                )?;
            }
        }
        if let Some(error) = error {
            root = add_text(root, "", error)?;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(controls) = zoom_controls {
        zoom_keyboard::controls(controls);
    }
    if visible == 0 {
        root = add_text(root, "", "There are no settings for this plugin.")?;
    }
    if image_zoom {
        return Some(gpui::push_div(body, root));
    }
    let mut settings = gpui::v_stack(8.0)?;
    let mut heading = caption("Settings", 16.0)?;
    gpui::style_div(&mut heading, |style| style.font_weight(600.0));
    settings = gpui::push_div(settings, heading);
    Some(gpui::push_div(body, gpui::push_div(settings, root)))
}

#[cfg(test)]
#[path = "plugin_settings/private_restart.rs"]
pub(crate) mod private_restart;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
    #[test]
    fn image_settings_only_show_delivery_when_attached_and_enabled() {
        let delivered = Some("Viewer requested originals.");
        for (checked, attached) in [(true, false), (false, true), (false, false)] {
            let text = image_quality_status(checked, attached, None, delivered);
            assert_ne!(Some(text), delivered);
        }
        assert_eq!(
            image_quality_status(true, true, None, None),
            "Ready for the next supported image."
        );
        assert_eq!(
            image_quality_status(true, true, None, delivered),
            delivered.unwrap()
        );
        assert_eq!(
            image_quality_status(false, true, Some("Restart Phoenix."), delivered),
            "Restart Phoenix."
        );
    }

    fn plugin(id: &str) -> Arc<Plugin> {
        Arc::new(
            embercord_core::catalog()
                .unwrap()
                .into_iter()
                .find(|row| row.id == id)
                .unwrap(),
        )
    }

    #[test]
    fn image_zoom_groups_four_help_lines_and_three_numeric_controls() {
        let zoom = plugin("ImageZoom");
        assert_eq!(model::card_copy(&zoom).0, "Image Zoom");
        let copy: Vec<_> = zoom.options.iter().map(|o| option_copy(&zoom.id, o)).collect();
        assert_eq!(copy.iter().filter(|(_, detail)| !detail.is_empty()).count(), 4);
        assert_eq!(copy.len(), 7);
        for (option, (label, detail)) in zoom.options.iter().zip(&copy) {
            assert!(!label.is_empty());
            assert_eq!(detail.is_empty(), option.kind == "slider");
            assert_eq!(option_copy("Other", option), (model::title(option), option.description.as_str()));
        }
    }

    #[test]
    fn modal_redraw_shares_schema_and_refuses_retired_callbacks() {
        let state = State::new(plugin("ImageZoom"), 7);
        let redraw = state.clone();
        let callback = token(7, 0);
        assert!(Arc::ptr_eq(
            &state.plugin,
            &current_plugin(Some(&redraw), callback).unwrap()
        ));
        assert!(current_plugin(Some(&redraw), token(6, 0)).is_none());
        assert!(current_plugin(None, callback).is_none());
    }

    #[test]
    fn timestamp_about_keeps_six_examples_for_the_opening() {
        assert!(timestamp_status(true).contains("Insert Timestamp"));
        assert!(timestamp_status(false).contains("Plugin buttons"));
        let state = State::new(plugin(SEND_TIMESTAMPS), 1);
        let examples = state.timestamp_examples.as_ref().unwrap();
        for (row, input) in examples.iter().zip(ABOUT_SAMPLES) {
            let (label, output) = row.split_once("  →  ").unwrap();
            assert_eq!(label, input);
            assert!(!output.trim().is_empty());
        }

        let redraw = state.clone();
        assert!(Arc::ptr_eq(
            examples,
            redraw.timestamp_examples.as_ref().unwrap()
        ));
        assert!(
            State::new(plugin("ImageZoom"), 2)
                .timestamp_examples
                .is_none()
        );
    }

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn experimental_message_actions_only_offer_edit_reply_and_modifier() {
        let p = plugin("MessageClickActions");
        let shown: Vec<_> = p
            .options
            .iter()
            .filter(|o| visible_option(&p.id, o))
            .map(|o| o.key.as_str())
            .collect();
        assert_eq!(
            shown,
            [
                "enableDoubleClickToEdit",
                "enableDoubleClickToReply",
                "requireModifier"
            ]
        );
        assert!(!model::description(&p).contains("Backspace"));
        let search = model::SearchText::new(&p);
        assert!(!search.matches("backspace"));
        assert!(search.matches("reply"));
    }

    #[test]
    fn imported_capture_switches_distinguish_absence_from_explicit_off() {
        let mut preference = embercord_core::Preference::default();
        let logger = plugin("MessageLogger");
        let edits = logger.options.iter().find(|o| o.key == "logEdits").unwrap();
        let checked = |p: &embercord_core::Preference| displayed_value("MessageLogger", edits, p);
        assert_eq!(checked(&preference), Some(true.into()));
        for value in [Value::Null, 0.into(), "".into(), false.into()] {
            preference.settings.insert(edits.key.clone(), value);
            assert_eq!(checked(&preference), Some(false.into()));
        }
        for (id, key) in [
            ("MessageLogger", "logDeletes"),
            ("MessageLogger", "inlineEdits"),
            ("MessageLogger", "logDeletedAttachments"),
            ("MessageLogger", "collapseDeleted"),
            ("MessageClickActions", "enableDeleteOnClick"),
            ("MessageClickActions", "enableDoubleClickToEdit"),
            ("MessageClickActions", "enableDoubleClickToReply"),
            ("MessageClickActions", "requireModifier"),
            ("SendTimestamps", "replaceMessageContents"),
            ("FixImagesQuality", "originalImagesInChat"),
        ] {
            let schema = plugin(id);
            let option = schema.options.iter().find(|o| o.key == key).unwrap();
            preference.settings.insert(key.into(), 1.into());
            assert_eq!(displayed_value(id, option, &preference), Some(true.into()));
            assert_eq!(preference.settings[key], Value::from(1));
            for value in [Value::Null, 0.into()] {
                preference.settings.insert(key.into(), value.clone());
                assert_eq!(
                    displayed_value(id, option, &preference),
                    Some(false.into()),
                    "{id}.{key}"
                );
                assert_eq!(preference.settings[key], value);
            }
        }
    }

    #[test]
    fn selection_and_slider_accept_only_their_own_valid_values() {
        let logger = plugin("MessageLogger");
        let style = logger
            .options
            .iter()
            .find(|opt| opt.key == "deleteStyle")
            .unwrap();
        assert_eq!(
            selected_value(style, r#""overlay""#),
            Some("overlay".into())
        );
        for value in ["overlay", r#""other""#, "false", "null"] {
            assert!(selected_value(style, value).is_none());
        }
        assert!(slider_value(style, 5.0).is_none());
        let viewer = plugin("ImageZoom");
        let mut zoom = viewer
            .options
            .iter()
            .find(|opt| opt.key == "zoom")
            .unwrap()
            .clone();
        assert_eq!(slider_value(&zoom, 3.75), Some(3.75.into()));
        assert_eq!(slider_value(&zoom, 60.0), Some(50.0.into()));
        assert!(slider_value(&zoom, f32::NAN).is_none());
        assert!(selected_value(&zoom, "1").is_none());
        zoom.stick_to_markers = true;
        assert_eq!(slider_value(&zoom, 3.75), Some(5.0.into()));
        zoom.markers.reverse();
        assert!(slider_value(&zoom, 3.75).is_none());
    }
}
