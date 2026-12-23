//! DraftWorkspace entries and mount-time opening state; no native pointer crosses this queue.
//! Source registers a modal render closure, then reads DraftStore when the component mounts.
use crate::{
    command_runtime::{self, ExecuteContext, Registration, Selection},
    commands::CommandIdentity,
    composer_draft, composer_service, composer_ui, config, draft_workspace, modal, refresh,
    workspace_route,
};
use std::{
    collections::VecDeque,
    ffi::c_void,
    sync::{Mutex, OnceLock, PoisonError},
};

const ID: &str = "DraftWorkspace";
pub(crate) const IDENTITY: CommandIdentity<'static> = CommandIdentity {
    name: "draft-workspace",
    id: "embercord:DraftWorkspace:draft-workspace",
};
/// Supply only after validating SelectedChannelStore-equivalent current channel semantics.
/// An arbitrary last-rendered or last-subscribed composer is not a selected-channel substitute.
pub type CurrentChannel = unsafe fn(*mut c_void, *mut c_void) -> Result<Option<u64>, String>;
static CURRENT_CHANNEL: OnceLock<CurrentChannel> = OnceLock::new();
static OFFICIAL_DRAFT: OnceLock<composer_draft::WorkspacePrepared> = OnceLock::new();
struct Opening {
    selection: Selection,
    about_panel: Option<u64>,
}
static OPENINGS: Mutex<VecDeque<Opening>> = Mutex::new(VecDeque::new());
struct ButtonLifecycle {
    ready: bool,
    enabled: Option<bool>,
}
static BUTTON_LIFECYCLE: Mutex<ButtonLifecycle> = Mutex::new(ButtonLifecycle {
    ready: false,
    enabled: None,
});

pub(crate) fn in_scope() -> bool {
    config::plugin_in_scope(ID)
}

fn enabled_in(profile: &embercord_core::Profile) -> bool {
    in_scope()
        && profile.plugins.get(ID).map_or_else(
            || config::default_enabled(ID),
            |preference| preference.requested_enabled,
        )
}

pub fn enabled() -> bool {
    enabled_in(&config::snapshot())
}

/// Capability only. Settings About remains usable while the plugin's entry registration is off.
pub fn available() -> bool {
    draft_workspace::available()
        && (OFFICIAL_DRAFT.get().is_some()
            || (CURRENT_CHANNEL.get().is_some()
                && command_runtime::selected_channel_available()
                && composer_service::draft_available()))
}

pub fn publish_current_channel(provider: CurrentChannel) -> Result<(), String> {
    CURRENT_CHANNEL
        .set(provider)
        .map_err(|_| "Native selected-channel service was already published".into())
}

pub(crate) fn publish_official(draft: composer_draft::WorkspacePrepared) -> Result<(), String> {
    OFFICIAL_DRAFT
        .set(draft)
        .map_err(|_| "Official Workspace draft reader already published".into())
}

/// Register metadata before the existing command registry seals. This does not attach hooks,
/// invoke native functions or expose the command before complete runtime capability is available.
pub(crate) fn register() -> Result<(), String> {
    if !in_scope() {
        return Ok(());
    }
    command_runtime::register(Registration {
        plugin: ID,
        identity: IDENTITY,
        description: "Open your saved message drafts.",
        available,
        execute,
    })?;
    draft_workspace::set_open_current(open_current, available);
    // Source starts only enabled plugins. Registration is independent of native capability:
    // its factory may stay unavailable until prepared services attach, without moving Map order.
    let profile = config::snapshot();
    let mut lifecycle = BUTTON_LIFECYCLE
        .lock()
        .map_err(|_| "DraftWorkspace lifecycle unavailable")?;
    if lifecycle.ready {
        return Err("DraftWorkspace entries already registered".into());
    }
    lifecycle.ready = true;
    reconcile_button(&mut lifecycle, &profile)
}

fn reconcile_button(
    lifecycle: &mut ButtonLifecycle,
    profile: &embercord_core::Profile,
) -> Result<(), String> {
    let want = enabled_in(profile);
    if !lifecycle.ready || lifecycle.enabled == Some(want) {
        return Ok(());
    }
    let previous = lifecycle.enabled;
    if want {
        // After an actual stop, subscribe appends a new generation in source Map order.
        // A full shared registry is a failed start, not a completed enabled transition. Keep
        // the prior state so a later committed profile can retry once another slot is freed.
        composer_ui::subscribe(ID, button_enabled, render_button)?;
    } else if previous == Some(true) {
        composer_ui::unsubscribe(ID);
    }
    lifecycle.enabled = Some(want);
    Ok(())
}

/// Called after publishing a committed profile, outside the snapshot lock. Registry mutation
/// owns no UI borrow/native element and posts redraw only after releasing its own mutex.
/// Visibility/option changes leave registration order untouched; only plugin start/stop move it.
pub(crate) fn preferences_changed(profile: &embercord_core::Profile) {
    let result = BUTTON_LIFECYCLE
        .lock()
        .map_err(|_| "DraftWorkspace lifecycle unavailable".to_owned())
        .and_then(|mut lifecycle| reconcile_button(&mut lifecycle, profile));
    if let Err(reason) = result {
        log::warn!("DraftWorkspace composer lifecycle unavailable: {reason}");
    }
}

fn button_enabled() -> bool {
    if !available() {
        return false;
    }
    let profile = config::snapshot();
    let preference = profile.plugins.get(ID);
    let enabled = enabled_in(&profile);
    let shown = preference
        .and_then(|preference| preference.settings.get("showChatButton"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    enabled && shown
}

/// The shared registry calls this only for a proven main ChannelMessage composer with controls.
/// The opening channel is owned by the native callback; no renderer/window pointer is retained.
unsafe fn render_button(context: composer_ui::RenderContext) -> Option<crate::gpui::RawAnyElement> {
    if context.id != ID || context.channel == 0 || !composer_ui::available() || !button_enabled() {
        return None;
    }
    // SAFETY: RenderContext is the current synchronous shared composer contribution borrow.
    unsafe {
        composer_ui::document_button(
            context,
            "embercord-draft-workspace-button",
            "embercord-draft-workspace-tooltip",
            "Draft Workspace",
            button_clicked,
        )
    }
}

unsafe fn button_clicked(channel: u64, window: *mut c_void, app: *mut c_void) {
    // A previously rendered callback cannot reopen after the plugin/control was disabled.
    // Global visibility and contribution generation are checked by the shared native owner.
    if !button_enabled() {
        return;
    }
    let opened = if OFFICIAL_DRAFT.get().is_some() {
        unsafe { workspace_route::official_selection(window, app) }.and_then(|selection| {
            if selection.channel != Some(channel) {
                return Err("The Draft Workspace button's channel is no longer active".into());
            }
            request(Selection::Official(selection), None)
        })
    } else {
        open_channel(channel)
    };
    if let Err(reason) = opened {
        log::warn!("DraftWorkspace composer open failed: {reason}");
    }
}

fn execute(context: ExecuteContext) -> Result<(), String> {
    // The captured pre-cleanup command text is intentionally not a DraftWorkspace snapshot.
    // The source reads the opening channel's DraftStore value on actual modal mount instead.
    // Source ignores Commands context.channel and resolves SelectedChannelStore here. A sidebar
    // composer's channel is therefore not a fallback for the independently captured selection.
    let selection = context.selection?;
    if !enabled() {
        return Err("DraftWorkspace is disabled.".into());
    }
    request(selection, None)
}

/// Main-chat contribution passes its actual channel ID, not a stale global renderer pointer.
pub fn open_channel(channel: u64) -> Result<(), String> {
    if !enabled() {
        return Err("DraftWorkspace is disabled.".into());
    }
    request(Selection::Legacy(Some(channel)), None)
}

/// Settings About resolves selected channel at click time even when the plugin is disabled.
/// # Safety
/// Window/App are live current native UI callback borrows; neither is retained.
pub unsafe fn open_current(window: *mut c_void, app: *mut c_void) -> Result<(), String> {
    if !available() || window.is_null() || app.is_null() {
        return Err("Native DraftWorkspace services are unavailable.".into());
    }
    if OFFICIAL_DRAFT.get().is_some() {
        // The About callback verified its panel and generation. Carry that exact parent
        // across the deferred mount, never a later panel with the same title.
        let parent = modal::active_id().ok_or("Draft Workspace settings have closed.")?;
        crate::composer_lifecycle::official::bind_settings(window, parent);
        let selection = unsafe { workspace_route::official_selection(window, app) }?;
        return request(Selection::Official(selection), Some(parent));
    }
    let resolver = CURRENT_CHANNEL
        .get()
        .ok_or("Native selected channel is unavailable.")?;
    // SAFETY: published resolver validates its scoped native read and receives current UI borrows.
    let channel = unsafe { resolver(window, app) }?;
    request(Selection::Legacy(channel), None)
}

fn request(selection: Selection, about_panel: Option<u64>) -> Result<(), String> {
    let channel = match &selection {
        Selection::Official(selection) => selection.channel,
        Selection::Legacy(channel) => *channel,
    };
    if !available() || channel == Some(0) {
        return Err("Native DraftWorkspace services are unavailable.".into());
    }
    OPENINGS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push_back(Opening {
            selection,
            about_panel,
        });
    refresh::redraw();
    Ok(())
}

/// Consume only from the shared native UI render queue, after original render/command cleanup.
/// Accepted opens are not cancelled by later disable; the source has no such stop callback.
/// # Safety
/// Window/App belong to this current verified native UI render callback. No pointer escapes.
pub unsafe fn drain(window: *mut c_void, app: *mut c_void) -> Vec<Result<(), String>> {
    if window.is_null() || app.is_null() {
        return Vec::new();
    }
    if let Some(reader) = OFFICIAL_DRAFT.get() {
        if OPENINGS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
        {
            return Vec::new();
        }
        return unsafe {
            workspace_route::with_current_render_context(window, app, |context| {
                let owner = (*context).weak;
                let mut selections = Vec::new();
                OPENINGS
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .retain(|opening| match &opening.selection {
                        Selection::Official(selection)
                            if selection.workspace == [owner.lo, owner.hi] =>
                        {
                            selections.push((*selection, opening.about_panel));
                            false
                        }
                        Selection::Legacy(_) => false,
                        _ => true,
                    });
                Ok(selections
                    .into_iter()
                    .map(|(selection, about_panel)| {
                        let channel = selection.channel;
                        let (current, insert) = channel
                            .map(|id| {
                                reader.copy_with(context, id, |arc| {
                                    crate::composer_lifecycle::official::destination(
                                        selection,
                                        arc,
                                        about_panel,
                                    )
                                })
                            })
                            .transpose()?
                            .unwrap_or_default();
                        draft_workspace::open(
                            channel.map(|id| id.to_string()),
                            current,
                            insert,
                            about_panel,
                        )
                    })
                    .collect())
            })
        }
        .unwrap_or_default();
    }
    let channels = OPENINGS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .drain(..)
        .filter_map(|opening| match opening.selection {
            Selection::Legacy(channel) => Some(channel),
            Selection::Official(_) => None,
        })
        .collect::<Vec<_>>();
    channels
        .into_iter()
        .map(|channel| {
            if !available() {
                return Err("Native DraftWorkspace services are unavailable.".into());
            }
            // SAFETY: the getter reads precisely this stored opening channel under its native Store
            // lease. An unavailable getter is an error, never a guessed empty or pre-cleanup string.
            let current = if let Some(channel) = channel {
                unsafe { composer_service::per_channel_draft(channel, window, app) }?
            } else {
                // Proven source Friends case: getDraft(undefined,ChannelMessage) has no native
                // channel-key entry. This valid absence is distinct from projection/getter errors.
                String::new()
            };
            draft_workspace::open(
                channel.map(|id| id.to_string()),
                current,
                // Storage/editor functionality is independent of an INSERT_TEXT receiver.
                // Keep Insert explicitly disabled until the native receiver service is present.
                composer_service::insertion_available()
                    .then_some(composer_service::InsertDestination::Current),
                None,
            )
        })
        .collect()
}
