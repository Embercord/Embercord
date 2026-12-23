//! Native GPUI bindings adapted from Sunbird; see THIRD_PARTY_NOTICES.md.

use std::{
    collections::{HashMap, HashSet},
    ffi::c_void,
    ptr,
    sync::{LazyLock, Mutex, OnceLock, PoisonError},
};

use embercord_core::{Plugin, Profile, platform_settings::UpdateMode};

#[cfg(any(
    test,
    all(not(feature = "native-development-hooks"), target_arch = "x86_64")
))]
pub(crate) mod image_zoom_save;
#[cfg(target_arch = "x86_64")]
#[path = "notification_log_panel.rs"]
pub(crate) mod notification_log_panel;
#[path = "notification_panel.rs"]
mod notification_panel;
mod privacy;

#[derive(Clone, PartialEq, Eq, Hash)]
enum Action {
    Expand(String),
    Toggle(String),
    Privacy(privacy::Choice),
    SaveManualMode,
    CheckUpdates,
    DownloadUpdate(String),
    CancelUpdate,
    RestartForUpdate(u64),
    RestartForPlugins,
    DismissUpdateNotice(u64),
    RefreshNative,
    OpenDataFolder,
    NotificationSettings,
    ManageUi,
}

#[derive(Default)]
struct ActionRegistry {
    items: Vec<Action>,
    ids: HashMap<Action, u64>,
}
static ACTIONS: LazyLock<Mutex<ActionRegistry>> =
    LazyLock::new(|| Mutex::new(ActionRegistry::default()));

fn register_action(action: Action) -> u64 {
    let mut actions = ACTIONS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(id) = actions.ids.get(&action) {
        return *id;
    }
    let id = actions.items.len() as u64;
    actions.items.push(action.clone());
    actions.ids.insert(action, id);
    id
}

fn lookup_action(id: u64) -> Option<Action> {
    ACTIONS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .items
        .get(usize::try_from(id).ok()?)
        .cloned()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UpdaterProfile {
    Fresh,
    Saved,
    Unavailable,
}

struct App {
    catalog: std::borrow::Cow<'static, [Plugin]>,
    search_index: Vec<crate::settings_model::SearchText>,
    tag_choices: Vec<(String, String)>,
    required: crate::settings_model::RequiredPlugins,
    profile: Profile,
    committed_profile: Profile,
    query: String,
    filter: PluginFilter,
    tags: Vec<String>,
    notice: String,
    #[cfg(test)]
    backup_result: &'static str,
    #[cfg(test)]
    draft_import_result: String,
    writable: bool,
    updater_profile: UpdaterProfile,
}

impl App {
    fn new() -> Self {
        let session_dependencies = crate::config::session_dependencies_snapshot();
        let result = embercord_core::data_directory()
            .and_then(|dir| Profile::load_existing(&dir.join("profile.json")));
        let (mut profile, mut notice, mut writable, updater_profile) = match result {
            Ok(p) => {
                crate::update_ui::preferences_changed(&p);
                (p, String::new(), true, UpdaterProfile::Saved)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::update_ui::preferences_unavailable();
                // Fresh UI defaults remain writable, but are not saved updater preferences.
                (
                    Profile::default(),
                    String::new(),
                    true,
                    UpdaterProfile::Fresh,
                )
            }
            Err(_) => {
                crate::update_ui::preferences_unavailable();
                (
                    Profile::default(),
                    "Could not read the saved profile. Saving is disabled to preserve it.".into(),
                    false,
                    UpdaterProfile::Unavailable,
                )
            }
        };
        if !crate::config::stage_switches(&mut profile) {
            notice = "Could not read the last working plugin list. Unsaved optional plugins are off. Repair the list before saving.".into();
            writable = false;
        }
        let native = crate::custom_plugins::rows().unwrap_or_default();
        let catalog = match crate::config::settings_catalog(native) {
            Ok(catalog) => catalog,
            Err(error) => {
                notice = format!(
                    "Plugin catalog policy rejected: {error}. Plugin activation and saving are disabled."
                );
                writable = false;
                eprintln!("{notice}");
                std::borrow::Cow::Borrowed(&[] as &[Plugin])
            }
        };
        let search_index = catalog
            .iter()
            .map(crate::settings_model::SearchText::new)
            .collect();
        let required = crate::settings_model::RequiredPlugins::with_session(
            &catalog,
            &profile.plugins,
            &session_dependencies,
        );
        Self {
            tag_choices: catalog_tag_choices(&catalog),
            catalog,
            search_index,
            required,
            committed_profile: profile.clone(),
            profile,
            query: String::new(),
            filter: PluginFilter::All,
            tags: Vec::new(),
            notice,
            #[cfg(test)]
            backup_result: "Choose a JSON file to import or a location for your backup.",
            #[cfg(test)]
            draft_import_result: String::new(),
            writable,
            updater_profile,
        }
    }
    fn offer_manual_mode(&self) -> bool {
        self.writable
            && self.updater_profile == UpdaterProfile::Fresh
            && matches!(self.profile.platform.update_mode(), Ok(UpdateMode::Manual))
    }

    fn save_manual_mode(&mut self) {
        if self.offer_manual_mode() {
            self.profile.platform.set_update_mode(UpdateMode::Manual);
            self.save();
        }
    }

    fn save(&mut self) -> bool {
        self.try_save().is_ok()
    }
    fn try_save(&mut self) -> Result<(), &'static str> {
        if !self.writable {
            return Err("Saving is disabled to protect your settings.");
        }
        let result = embercord_core::data_directory().and_then(|dir| {
            embercord_core::backups::commit_preference_change(
                &mut self.profile,
                &mut self.committed_profile,
                &dir.join("profile.json"),
            )
        });
        if let Err(error) = result {
            // Also covers a directory lookup failure before commit_preference_change ran.
            self.profile = self.committed_profile.clone();
            let message = preference_error(&error);
            self.notice = message.into();
            return Err(message);
        }
        self.updater_profile = UpdaterProfile::Saved;
        crate::config::publish(self.profile.clone());
        // The committed control already confirms the change. This notice
        // also renders outside Plugins, so only keep actionable feedback.
        self.notice.clear();
        Ok(())
    }
    fn remember_dependencies(&mut self) {
        // The graph changes on switch commits, imports and catalog refreshes.
        // Search, redraws and option edits share the resolved view.
        self.required = crate::settings_model::RequiredPlugins::with_session(
            &self.catalog,
            &self.profile.plugins,
            self.required.session_dependencies(),
        );
    }
}

fn preference_error(error: &std::io::Error) -> &'static str {
    use std::io::ErrorKind;
    if embercord_core::backups::profile_changed(error) {
        return "Settings changed elsewhere. Restart Discord to load them before trying again.";
    }
    match error.kind() {
        ErrorKind::WouldBlock => "Settings are in use. Wait a moment and try again.",
        ErrorKind::StorageFull => "Could not save. Free some disk space and try again.",
        _ => "Could not save the preference. Your previous settings were kept.",
    }
}

static APP: LazyLock<Mutex<App>> = LazyLock::new(|| Mutex::new(App::new()));

#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn test_plugin_switch(id: &str, enabled: bool) {
    let action = register_action(Action::Toggle(id.to_owned()));
    // SAFETY: the callback borrows only this live action ID. No host is attached.
    unsafe { switch_callback(&action, enabled.into(), ptr::null_mut(), ptr::null_mut()) };
}

unsafe fn switch_callback(data: *const u64, checked: u8, _: *mut c_void, _: *mut c_void) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: data is the stable u64 in our native Rc callback allocation.
        let Some(action) = lookup_action(unsafe { *data }) else {
            return;
        };
        let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
        if !app.writable {
            return;
        }
        match &action {
            Action::Privacy(choice) => {
                if choice.edit(&mut app.profile, checked != 0) {
                    app.save();
                }
                drop(app);
                crate::refresh::redraw();
                return;
            }
            Action::Toggle(id) => {
                if app
                    .catalog
                    .iter()
                    .find(|plugin| plugin.id.as_str() == id)
                    .is_none_or(|plugin| plugin.hidden || app.required.is_required(plugin))
                {
                    drop(app);
                    crate::refresh::redraw();
                    return;
                }
                app.profile
                    .plugins
                    .entry(id.clone())
                    .or_default()
                    .requested_enabled = checked != 0
            }
            _ => return,
        }
        let saved = app.save();
        if saved {
            app.remember_dependencies();
        }
        let profile = app.profile.clone();
        drop(app);
        if saved {
            synchronize_native(&profile);
        }
        crate::refresh::redraw();
    });
}

unsafe extern "C" fn button_callback(
    data: *const u64,
    _: *const c_void,
    window: *mut c_void,
    native_app: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: data is the stable u64 in our native Rc callback allocation.
        let Some(action) = lookup_action(unsafe { *data }) else {
            return;
        };
        #[cfg(target_arch = "x86_64")]
        if matches!(
            &action,
            Action::CheckUpdates | Action::DownloadUpdate(_) | Action::RestartForUpdate(_)
        ) && crate::update_host::account_binding_enabled()
        {
            // Revalidate the actual button's Window before using an earlier account's
            // check or restart. This callback holds no App or updater mutex.
            unsafe { crate::update_account::observe(window, native_app, true) };
        }
        let updater_action = match &action {
            Action::CheckUpdates | Action::DownloadUpdate(_) => {
                let mode = {
                    let app = APP.lock().unwrap_or_else(PoisonError::into_inner);
                    if app.writable && app.updater_profile == UpdaterProfile::Saved {
                        app.profile.platform.update_mode().map_err(|_| ())
                    } else {
                        Err(())
                    }
                };
                match &action {
                    Action::CheckUpdates => crate::update_ui::check(mode),
                    Action::DownloadUpdate(expected) => crate::update_ui::download(expected, mode),
                    _ => unreachable!(),
                }
                true
            }
            Action::CancelUpdate => {
                crate::update_ui::cancel();
                true
            }
            Action::RestartForUpdate(id) => {
                crate::update_ui::restart(*id);
                true
            }
            Action::DismissUpdateNotice(id) => {
                crate::update_ui::dismiss(*id);
                true
            }
            _ => false,
        };
        if updater_action {
            // This click already has the live App. No Settings or updater lock
            // survives here, and a platform wake alone can reuse its cached page.
            #[cfg(target_arch = "x86_64")]
            crate::settings_official_runtime::refresh_updater(native_app);
            return;
        }
        let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
        match action {
            Action::SaveManualMode => {
                app.save_manual_mode();
                drop(app);
                crate::refresh::redraw();
                return;
            }
            Action::ManageUi => {
                drop(app);
                crate::ui_elements::open();
                // The cached Settings page must repaint now, not on the next unrelated input.
                let _ = crate::modal::notify_settings(window, native_app);
                return;
            }
            Action::Expand(id) => {
                if id == "LinkInspector" {
                    drop(app);
                    crate::link_inspector::open_settings();
                    let _ = crate::modal::notify_settings(window, native_app);
                    return;
                }
                drop(app);
                #[cfg(target_arch = "x86_64")]
                if id == "ImageZoom" {
                    crate::plugin_settings::zoom_keyboard::open(window, native_app);
                    return;
                }
                crate::plugin_settings::open(&id);
                let _ = crate::modal::notify_settings(window, native_app);
                return;
            }
            Action::OpenDataFolder => {
                drop(app);
                open_data_folder();
                return;
            }
            Action::NotificationSettings => {
                drop(app);
                notification_panel::open();
                let _ = crate::modal::notify_settings(window, native_app);
                return;
            }
            Action::RestartForPlugins => {
                drop(app);
                // The updater's verified launcher handoff, reopening the active release.
                crate::update_restart::relaunch();
                // Show "Restarting..." now; a platform redraw alone reuses the cached page.
                let _ = crate::modal::notify_settings(window, native_app);
                crate::refresh::redraw();
                return;
            }
            Action::CheckUpdates
            | Action::DownloadUpdate(_)
            | Action::CancelUpdate
            | Action::RestartForUpdate(_)
            | Action::DismissUpdateNotice(_) => {
                unreachable!("handled before locking settings")
            }

            Action::Toggle(_) | Action::Privacy(_) => {}
            Action::RefreshNative => {
                let snapshot = match crate::custom_plugins::refresh_snapshot() {
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        app.notice =
                            "Settings are being saved. Refresh the list again shortly.".into();
                        return;
                    }
                    Ok((manifests, Some(profile))) => {
                        Some((manifests, profile, UpdaterProfile::Saved))
                    }
                    Ok((manifests, None)) if app.updater_profile == UpdaterProfile::Fresh => {
                        Some((manifests, Profile::default(), UpdaterProfile::Fresh))
                    }
                    _ => None,
                };
                let result = snapshot.and_then(|(manifests, mut profile, state)| {
                    if !crate::config::stage_switches(&mut profile) {
                        return None;
                    }
                    let catalog = crate::config::settings_catalog(
                        embercord_core::packages::catalog_rows(manifests.clone()),
                    )
                    .ok()?;
                    app.tag_choices = catalog_tag_choices(&catalog);
                    app.catalog = catalog;
                    app.search_index = app
                        .catalog
                        .iter()
                        .map(crate::settings_model::SearchText::new)
                        .collect();
                    app.writable = true;
                    app.updater_profile = state;
                    if state == UpdaterProfile::Saved {
                        crate::config::publish(profile.clone());
                    }
                    app.committed_profile = profile.clone();
                    app.profile = profile.clone();
                    app.remember_dependencies();
                    app.notice = "Custom native plugin list refreshed.".into();
                    Some((profile, manifests))
                });
                let (profile, manifests) = result.unwrap_or_else(|| {
                    // Do not mix an old enable request with a newly imported DLL.
                    // Keep the last complete view read-only and stop native actions.
                    app.writable = false;
                    if app.updater_profile == UpdaterProfile::Saved {
                        app.updater_profile = UpdaterProfile::Unavailable;
                    }
                    crate::update_ui::preferences_unavailable();
                    app.notice = "Could not read the packages or saved settings. Custom plugins and saving are paused. Repair the files and refresh again.".into();
                    (Profile::default(), Vec::new())
                });
                drop(app);
                if let Err(error) = crate::custom_plugins::apply_refresh(&profile, &manifests) {
                    APP.lock().unwrap_or_else(PoisonError::into_inner).notice = error;
                }
            }
        }
        // Native input and button events already mark GPUI's owning window dirty.
        let _ = window;
    });
}

#[cfg(test)]
fn backup_notice(text: &'static str) {
    APP.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .backup_result = text;
    crate::refresh::redraw();
}

#[cfg(test)]
fn draft_import_notice(text: &str) {
    APP.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .draft_import_result = text.into();
    crate::refresh::redraw();
}

// The file picker and page are deferred. Exercise import completion only in private tests.
#[cfg(test)]
pub(crate) fn finish_backup(completion: crate::backup_files::Completion) {
    use crate::backup_files::{Completion, DraftImportResult};
    use embercord_core::backups::{self, ExportScope, ImportKind};
    match completion {
        Completion::Drafts(result) => match result {
            DraftImportResult::Cancelled => draft_import_notice("Draft import cancelled."),
            DraftImportResult::Invalid => draft_import_notice(
                "This file is not a valid draft export. Choose a plain JSON draft array from Vencord.",
            ),
            DraftImportResult::Existing => draft_import_notice(
                "Draft Workspace already has saved data. The import left your drafts unchanged.",
            ),
            DraftImportResult::Imported(count) => {
                let records = if count == 1 { "draft" } else { "drafts" };
                draft_import_notice(&format!(
                    "Imported {count} {records}. Open Draft Workspace to view them."
                ));
            }
            DraftImportResult::Failed => draft_import_notice(
                "Could not import drafts. Check your saved drafts before retrying.",
            ),
        },
        Completion::Cancelled => backup_notice("File selection cancelled. Nothing changed."),
        Completion::Failed(failure) => backup_notice(failure.message()),
        Completion::Exported(scope) => backup_notice(match scope {
            ExportScope::PrivateSettings => "Exported private settings and QuickCSS.",
            ExportScope::VencordCompatible => "Exported Vencord-compatible settings and QuickCSS.",
            ExportScope::ShareableSwitches => {
                "Exported plugin switches only. No private settings were included."
            }
        }),
        Completion::Import {
            profile_path,
            revision,
            bytes,
        } => {
            let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
            if !app.writable {
                return;
            }
            let prepared = match backups::commit_import_if_unchanged(
                &app.profile,
                &bytes,
                &profile_path,
                &revision,
            ) {
                Ok(prepared) => prepared,
                Err(error) => {
                    app.backup_result = if error.kind() == std::io::ErrorKind::WouldBlock {
                        "Settings changed or are being saved. Nothing was imported. Check your settings and retry."
                    } else {
                        backups::import_format_error_message(&error).unwrap_or(
                            "Could not import the settings file. Existing settings were kept.",
                        )
                    };
                    drop(app);
                    crate::refresh::redraw();
                    return;
                }
            };
            app.backup_result = match prepared.kind {
                ImportKind::PrivateSettings => {
                    "Restored private settings and QuickCSS. Restart to fully apply supported features."
                }
                ImportKind::VencordSettings => {
                    "Imported matching Vencord settings and QuickCSS. Restart to fully apply supported features."
                }
                ImportKind::VencordBareSettings => {
                    "Imported matching Vencord settings. Saved QuickCSS was kept. Restart to fully apply supported features."
                }
            };
            app.notice.clear();
            app.profile = prepared.profile;
            app.updater_profile = UpdaterProfile::Saved;
            app.committed_profile = app.profile.clone();
            app.remember_dependencies();
            crate::config::publish(app.profile.clone());
            let profile = app.profile.clone();
            drop(app);
            synchronize_native(&profile);
            crate::refresh::redraw();
        }
    }
}
fn search_changed(text: &str) {
    let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    let query = text.to_lowercase();
    if app.query != query {
        app.query = query;
        drop(app);
        crate::refresh::redraw();
    }
}

pub fn catalog_plugin(id: &str) -> Option<Plugin> {
    APP.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .catalog
        .iter()
        .find(|plugin| plugin.id == id)
        .cloned()
}

pub fn render_tab(out: *mut RawAnyElement, window: *mut c_void, native_app: *mut c_void) -> bool {
    render_tab_for(crate::sidebar::selected_tab(), out, window, native_app)
}
/// Official virtual navigation selects per settings entity, without mutating legacy selection.
pub(crate) fn render_tab_for(
    tab: crate::sidebar::Tab,
    out: *mut RawAnyElement,
    window: *mut c_void,
    native_app: *mut c_void,
) -> bool {
    use crate::sidebar::Tab;
    if tab == Tab::Plugins {
        return render_page(out, window, native_app);
    }
    let Some(sym) = SYMBOLS.get() else {
        return false;
    };
    let b = Builder { sym };
    let mut root = b.v_stack(16.0);
    b.style_div(&mut root, |style| style.length(style.at.size[0], W_FULL));
    if let Some(detail) = tab.work_in_progress() {
        let mut status = b.card(8.0, 24.0, 8.0, 0.3);
        b.style_div(&mut status, |style| {
            style.length(style.at.size[0], W_FULL);
            style.length(style.at.min_size[0], gpui_px(0.0));
        });
        status = b.push_div(status, b.text_block("Work in progress", detail));
        b.write_any(b.push_div(root, status), out);
        return true;
    }
    let app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    match tab {
        Tab::Main => {
            let mut quick = b.card(12.0, 16.0, 8.0, 0.2);
            quick = b.push_div(quick, heading_label(&b, "Quick Actions", 18.0));
            let mut actions = b.push_button(
                b.h_row(8.0, false),
                "embercord-open-settings",
                "Open Settings Folder",
                BtnVariant::Secondary,
                BtnSize::Small,
                Action::OpenDataFolder,
            );
            #[cfg(target_arch = "x86_64")]
            if let Some(button) = notification_log_panel::button(window) {
                actions = push_raw_button(actions, button);
            }
            quick = b.push_div(quick, actions);
            root = b.push_div(root, quick);
            if cfg!(feature = "native-development-hooks") {
                root = b.push_div(root, paragraph(&b, "Settings", "Hint: You can change the position of this settings section in the settings of the Settings plugin!"));
                root = b.push_button(
                    root,
                    "embercord-settings-plugin",
                    "Settings plugin",
                    BtnVariant::Secondary,
                    BtnSize::Small,
                    Action::Expand("Settings".into()),
                );
                root = b.push_div(
                    root,
                    paragraph(&b, "", "Window preferences are not available yet."),
                );
                root = b.push_div(root, b.divider());
            }
            let mut notifications = b.card(12.0, 16.0, 8.0, 0.2);
            notifications = b.push_div(
                notifications,
                b.text_block(
                    "Notifications",
                    "Choose where Embercord alerts appear and how long they stay on screen.",
                ),
            );
            let actions = b.push_button(
                b.h_row(8.0, false),
                "embercord-notification-settings",
                "Notification Settings",
                BtnVariant::Secondary,
                BtnSize::Small,
                Action::NotificationSettings,
            );
            notifications = b.push_div(notifications, actions);
            root = b.push_div(root, notifications);
            root = b.push_div(root, privacy::card(&b, &app));
            let plugin_count = app
                .catalog
                .iter()
                .filter(|plugin| crate::settings_model::visible_plugin(plugin, false))
                .count();
            let mut about = b.card(8.0, 16.0, 8.0, 0.2);
            about = b.push_div(
                about,
                b.text_block(
                    "About Embercord",
                    &format!(
                        "Version {} · {plugin_count} plugins in this build",
                        env!("CARGO_PKG_VERSION")
                    ),
                ),
            );
            root = b.push_div(root, about);
        }
        Tab::Updater => {
            let update = crate::update_ui::view();
            let mut release = b.card(12.0, 16.0, 8.0, 0.2);
            release = b.push_div(
                release,
                paragraph(&b, "Installed version", &update.installed_version),
            );
            release = b.push_div(release, paragraph(&b, "Release channel", update.channel));
            root = b.push_div(root, release);
            let mode = app.profile.platform.update_mode();
            let mut preferences = b.card(12.0, 16.0, 8.0, 0.2);
            preferences = b.push_div(preferences, heading_label(&b, "Update Preferences", 18.0));
            match mode {
                Ok(mode) => {
                    let (_, label, detail) = update_mode_option(mode);
                    preferences = b.push_div(
                        preferences,
                        paragraph(
                            &b,
                            "Update mode for all accounts on this installation",
                            detail,
                        ),
                    );
                    let choices = [
                        UpdateMode::Manual,
                        UpdateMode::NotifyOnly,
                        UpdateMode::Automatic,
                    ]
                    .into_iter()
                    .map(update_mode_option)
                    .map(|(value, label, _)| (value.into(), label.into()))
                    .collect::<Vec<_>>();
                    let mut slot = b.v_stack(0.0);
                    b.style_div(&mut slot, |style| {
                        style.length(style.at.size[0], gpui_px(300.0))
                    });
                    if let Some(mut control) = app
                        .writable
                        .then(|| {
                            crate::native_controls::select(
                                "embercord-update-mode",
                                &choices,
                                update_mode_option(mode).0,
                                0,
                                update_mode_changed,
                            )
                        })
                        .flatten()
                    {
                        b.push_any(&mut slot, &mut control);
                    } else {
                        slot = b.push_div(slot, paragraph(&b, label, ""));
                    }
                    preferences = b.push_div(preferences, slot);
                }
                Err(_) => {
                    preferences = b.push_div(
                        preferences,
                        paragraph(
                            &b,
                            "Updater preferences unavailable",
                            "The saved updater preferences contain an unsupported value. They were kept unchanged.",
                        ),
                    );
                }
            }
            root = b.push_div(root, preferences);
            let mut updates = b.card(12.0, 16.0, 8.0, 0.2);
            if let Some(notice) = update.completion_notice {
                updates = b.push_div(updates, paragraph(&b, &notice, ""));
                if let Some(id) = update.completion_offer {
                    updates = b.push_button(
                        updates,
                        "embercord-dismiss-update-completion",
                        "Dismiss",
                        BtnVariant::Secondary,
                        BtnSize::Small,
                        Action::DismissUpdateNotice(id),
                    );
                }
            }
            if let Some(added) = crate::config::new_plugins() {
                let names = added
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                let detail = format!(
                    "New plugins in this version include {names}. Review them in Plugins under New."
                );
                updates = b.push_div(updates, paragraph(&b, "What's new", &detail));
            }
            let first_manual = update.can_save_manual && app.offer_manual_mode();
            if first_manual && update.can_check {
                updates = b.push_div(updates, paragraph(&b, "Manual updates", "Save Manual to enable Check for updates. Saving this choice makes no network request."));
            } else {
                updates = b.push_div(updates, paragraph(&b, update.title, &update.detail));
            }
            if update.active {
                if !update.cancelling {
                    updates = b.push_button(
                        updates,
                        "embercord-cancel-update",
                        "Cancel",
                        BtnVariant::Secondary,
                        BtnSize::Small,
                        Action::CancelUpdate,
                    );
                }
            } else if let Some(id) = update.restart_offer {
                let mut controls = b.push_button(
                    b.h_row(8.0, false),
                    "embercord-restart-for-update",
                    "Restart Discord",
                    BtnVariant::Primary,
                    BtnSize::Small,
                    Action::RestartForUpdate(id),
                );
                if update.restart_notice_visible {
                    controls = b.push_button(
                        controls,
                        "embercord-dismiss-update-restart",
                        "Dismiss",
                        BtnVariant::Secondary,
                        BtnSize::Small,
                        Action::DismissUpdateNotice(id),
                    );
                }
                updates = b.push_div(updates, controls);
            } else if first_manual {
                updates = b.push_button(
                    updates,
                    "embercord-save-manual-mode",
                    "Save manual mode",
                    BtnVariant::Primary,
                    BtnSize::Small,
                    Action::SaveManualMode,
                );
            } else if update.can_check
                && app.writable
                && app.updater_profile == UpdaterProfile::Saved
                && mode.is_ok()
            {
                let mut controls = b.h_row(8.0, false);
                if let Some(expected) = update.available_manifest_sha256 {
                    controls = b.push_button(
                        controls,
                        "embercord-download-update",
                        "Download update",
                        BtnVariant::Primary,
                        BtnSize::Small,
                        Action::DownloadUpdate(expected),
                    );
                }
                controls = b.push_button(
                    controls,
                    "embercord-check-updates",
                    if update.retry {
                        "Check again"
                    } else {
                        "Check for updates"
                    },
                    BtnVariant::Secondary,
                    BtnSize::Small,
                    Action::CheckUpdates,
                );
                updates = b.push_div(updates, controls);
            }
            root = b.push_div(root, updates);
        }
        Tab::Plugins | Tab::Themes | Tab::Cloud | Tab::BackupRestore => unreachable!(),
    }
    if !app.notice.is_empty() {
        root = b.push_div(root, paragraph(&b, "", &app.notice));
    }
    b.write_any(root, out);
    true
}

fn update_mode_option(mode: UpdateMode) -> (&'static str, &'static str, &'static str) {
    match mode {
        UpdateMode::Manual => ("manual", "Manual", "Check and download when you choose."),
        UpdateMode::NotifyOnly => (
            "notify-only",
            "Notify only",
            "Check in the background and show a notice when an update is available. You choose when to download it.",
        ),
        UpdateMode::Automatic => (
            "automatic",
            "Automatic",
            "Check and stage verified updates in the background. You choose when to restart Discord.",
        ),
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn native_refresh_keeps_the_last_complete_view_until_recovery() {
    use std::fs;

    crate::plugin_settings::private_restart::isolated(
        "gpui::native_refresh_keeps_the_last_complete_view_until_recovery",
        |restarted| {
            let root = embercord_core::data_directory().unwrap();
            let path = root.join("profile.json");
            let id = "example-native-settings";
            let mut initial = Profile::default();
            initial
                .preference_or_insert(id, true)
                .settings
                .insert("greeting".into(), "older".into());
            let mut replacement = initial.clone();
            let pref = replacement.plugins.get_mut(id).unwrap();
            pref.requested_enabled = false;
            pref.settings.insert("greeting".into(), "newer".into());
            crate::custom_plugins::initialize(&root).unwrap();
            if restarted {
                assert_eq!(APP.lock().unwrap().profile, replacement);
                return;
            }
            let action = register_action(Action::RefreshNative);
            let refresh = || {
                // SAFETY: this registered button reads its live scalar only.
                unsafe { button_callback(&action, ptr::null(), ptr::null_mut(), ptr::null_mut()) };
            };
            assert!(APP.lock().unwrap().offer_manual_mode());
            let broken = root.join("plugins").join("unfinished-import");
            fs::create_dir_all(&broken).unwrap();
            refresh();
            assert!(!APP.lock().unwrap().writable);
            fs::remove_dir(&broken).unwrap();
            refresh();
            assert!(APP.lock().unwrap().offer_manual_mode());
            assert!(!path.exists());
            initial.save(&path).unwrap();
            refresh();
            assert_eq!(APP.lock().unwrap().profile, initial);
            replacement.save(&path).unwrap();
            let blocker = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.join(".profile.json.embercord-lock"))
                .unwrap();
            blocker.try_lock().unwrap();
            refresh();
            {
                let app = APP.lock().unwrap();
                assert!(app.writable && app.notice.contains("shortly"));
                assert_eq!(app.profile, initial);
            }
            drop(blocker);
            let newer = fs::read(&path).unwrap();
            for damaged in [Some(b"{".as_slice()), None] {
                match damaged {
                    Some(bytes) => fs::write(&path, bytes).unwrap(),
                    None => fs::remove_file(&path).unwrap(),
                }
                refresh();
                test_plugin_switch(id, false);
                assert_eq!(fs::read(&path).ok().as_deref(), damaged);
                let app = APP.lock().unwrap();
                assert!(!app.writable && app.updater_profile == UpdaterProfile::Unavailable);
                assert_eq!(app.profile, initial);
                assert_eq!(app.committed_profile, initial);
            }
            fs::write(&path, &newer).unwrap();
            refresh();
            let app = APP.lock().unwrap();
            assert!(app.writable && app.updater_profile == UpdaterProfile::Saved);
            assert_eq!(app.committed_profile, replacement);
            assert_eq!(app.profile, replacement);
            assert_eq!(*crate::config::snapshot(), replacement);
            assert_eq!(fs::read(&path).unwrap(), newer);
        },
    );
}

#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn fresh_updater_saves_manual_without_an_update_request() {
    use std::fs;

    crate::plugin_settings::private_restart::isolated(
        "gpui::fresh_updater_saves_manual_without_an_update_request",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            let action = register_action(Action::SaveManualMode);
            let click = || {
                // SAFETY: this registered action uses only the live scalar.
                // Its local preference transaction requires no native window.
                unsafe { button_callback(&action, ptr::null(), ptr::null_mut(), ptr::null_mut()) };
            };
            if !restarted {
                assert!(APP.lock().unwrap().offer_manual_mode());
                assert!(!path.exists());
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                let blocker = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(path.with_file_name(".profile.json.embercord-lock"))
                    .unwrap();
                blocker.try_lock().unwrap();
                click();
                assert!(APP.lock().unwrap().offer_manual_mode());
                assert!(!path.exists());
                drop(blocker);
                click();
            }
            let saved = Profile::load_existing(&path).unwrap();
            assert_eq!(saved.platform.extra()["embercord_update_mode"], "manual");
            assert!(!APP.lock().unwrap().offer_manual_mode());
            assert!(APP.lock().unwrap().updater_profile == UpdaterProfile::Saved);
            let view = crate::update_ui::view();
            assert!(!view.active);
            // No installed account scope is captured by this profile-only process.
            let requires_scope = crate::update_ui::source_configured()
                && !cfg!(feature = "native-development-hooks")
                && !env!("CARGO_PKG_VERSION").ends_with("-dev");
            assert_eq!(view.waiting_for_scope, requires_scope);
            assert_eq!(view.can_check, !requires_scope);
            if restarted {
                update_mode_changed(0, "notify-only");
                let before = fs::read(&path).unwrap();
                click();
                assert_eq!(before, fs::read(&path).unwrap());
                assert!(matches!(
                    Profile::load_existing(&path)
                        .unwrap()
                        .platform
                        .update_mode(),
                    Ok(UpdateMode::NotifyOnly)
                ));
            }
        },
    );
}

fn update_mode_changed(_: u64, value: &str) {
    let Some(mode) = [
        UpdateMode::Manual,
        UpdateMode::NotifyOnly,
        UpdateMode::Automatic,
    ]
    .into_iter()
    .find(|&mode| update_mode_option(mode).0 == value) else {
        return;
    };
    let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    if !app.writable
        || !matches!(app.profile.platform.update_mode(), Ok(current) if current != mode)
    {
        return;
    }
    app.profile.platform.set_update_mode(mode);
    app.save();
    drop(app);
    crate::refresh::redraw();
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum PluginFilter {
    All,
    New,
    Favorites,
    Enabled,
    Disabled,
    Custom,
    Api,
}
impl PluginFilter {
    const ALL: [Self; 7] = [
        Self::All,
        Self::New,
        Self::Favorites,
        Self::Enabled,
        Self::Disabled,
        Self::Custom,
        Self::Api,
    ];
    fn value(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::New => "new",
            Self::Favorites => "favorites",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Custom => "custom",
            Self::Api => "api",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::All => "Show All",
            Self::New => "New",
            Self::Favorites => "Show Favorites",
            Self::Enabled => "Show Enabled",
            Self::Disabled => "Show Disabled",
            Self::Custom => "Show UserPlugins",
            Self::Api => "Show API Plugins",
        }
    }
    fn matches(
        self,
        plugin: &Plugin,
        preference: Option<&embercord_core::Preference>,
        required: &crate::settings_model::RequiredPlugins,
    ) -> bool {
        match self {
            Self::New => crate::config::new_plugins().is_some_and(|ids| ids.contains(&plugin.id)),
            Self::Favorites => crate::settings_model::favorite(preference),
            Self::Enabled => required.enabled(plugin, preference),
            Self::Disabled => !required.enabled(plugin, preference),
            Self::Custom => plugin.origin == "custom" || plugin.origin == "custom-native",
            Self::Api => crate::settings_model::is_api(plugin),
            Self::All => true,
        }
    }
}
fn plugin_filter_changed(_: u64, value: &str) {
    if let Some(filter) = PluginFilter::ALL
        .into_iter()
        .find(|filter| filter.value() == value)
    {
        APP.lock().unwrap_or_else(PoisonError::into_inner).filter = filter;
        crate::refresh::redraw();
    }
}
fn tag_filter_changed(_: u64, values: &[String]) {
    let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    if values.iter().all(|value| {
        crate::settings_model::PLUGIN_TAGS.contains(&value.as_str())
            || app.catalog.iter().any(|plugin| plugin.tags.contains(value))
    }) {
        app.tags = values.to_vec();
        drop(app);
        crate::refresh::redraw();
    }
}
pub fn sync_settings_position() {
    crate::sidebar::set_position(crate::sidebar::Position::from_profile(
        &crate::config::snapshot(),
    ));
}
fn open_data_folder() {
    let opened = embercord_core::data_directory()
        .ok()
        .and_then(|directory| directory.to_str().map(crate::link_actions::open))
        .unwrap_or(false);
    if !opened {
        APP.lock().unwrap_or_else(PoisonError::into_inner).notice =
            "Could not open the settings folder.".into();
        crate::refresh::redraw();
    }
}
fn heading_label(b: &Builder, text: &str, pixels: f32) -> RawDiv {
    let mut label = b.label(text, pixels);
    b.style_div(&mut label, |style| {
        style.font_weight(600.0);
        // The TextBlock fallback still reserves its empty subtitle.
        // Leave dynamic or multi-line notices free to grow.
        if text.chars().count() <= 38 && !text.contains('\n') {
            style.length(style.at.size[1], gpui_px(pixels.max(16.0) + 6.0));
        }
    });
    label
}
fn paragraph(b: &Builder, title: &str, description: &str) -> RawDiv {
    // Primary and secondary copy fit the same built-in settings component.
    // Avoid two separately padded native rows for each key/value pair.
    if !title.is_empty() && !description.is_empty() {
        let mut pair = b.text_block(title, description);
        b.style_div(&mut pair, |style| {
            style.length(style.at.size[0], W_FULL);
            style.length(style.at.min_size[0], gpui_px(0.0));
            crate::native_controls::wrap_text(style, false);
        });
        return pair;
    }
    let mut block = b.v_stack(4.0);
    b.style_div(&mut block, |style| {
        style.length(style.at.size[0], W_FULL);
        style.length(style.at.min_size[0], gpui_px(0.0));
    });
    if !title.is_empty() {
        block = b.push_div(block, heading_label(b, title, 14.0));
    }
    if !description.is_empty() {
        let mut body = b.label(description, 14.0);
        b.style_div(&mut body, |style| {
            style.length(style.at.size[0], W_FULL);
            style.length(style.at.min_size[0], gpui_px(0.0));
            if description.chars().count() <= 32 && !description.contains('\n') {
                style.length(style.at.size[1], gpui_px(22.0));
            }
            crate::native_controls::wrap_text(style, false);
        });
        block = b.push_div(block, body);
    }
    block
}
// Keep startup changes independent of transient save and package errors.
// Only report an installed capability with a known startup value.
fn restart_notice(
    committed: &Profile,
    no_f1: Option<bool>,
    typing: Option<bool>,
) -> Vec<&'static str> {
    let changed = |id: &str, active: Option<bool>| {
        active.is_some_and(|active| {
            committed.plugins.get(id).map_or_else(
                || crate::config::default_enabled(id),
                |preference| preference.requested_enabled,
            ) != active
        })
    };
    [
        ("NoF1", no_f1, "No F1"),
        ("NoTypingAnimation", typing, "No Typing Animation"),
    ]
    .into_iter()
    .filter(|(id, active, _)| changed(id, *active))
    .map(|(_, _, name)| name)
    .collect()
}

/// Every plugin whose saved switch differs from what this Discord session started with.
fn pending_restarts(app: &App) -> Vec<String> {
    let startup = restart_notice(
        &app.committed_profile,
        crate::no_f1::active_enabled(),
        crate::typing_motion::active_enabled(),
    );
    let mut names = Vec::new();
    for plugin in app.catalog.iter().filter(|plugin| !plugin.hidden) {
        let (title, _) = crate::settings_model::card_copy(plugin);
        let startup_only = match plugin.id.as_str() {
            "NoF1" => startup.contains(&"No F1"),
            "NoTypingAnimation" => startup.contains(&"No Typing Animation"),
            _ => false,
        };
        #[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
        let notice = {
            let preference = app.profile.plugins.get(&plugin.id);
            let missing = app.required.missing_choice(plugin);
            let checked = app.required.enabled(plugin, preference)
                || (missing.is_some() && plugin.requested_enabled(preference));
            crate::settings_official::plugin_notice(&plugin.id, checked)
        };
        #[cfg(not(all(target_arch = "x86_64", not(feature = "native-development-hooks"))))]
        let notice: Option<&str> = None;
        let restart = matches!(
            notice,
            Some("Restart Discord to apply." | "Restart Discord to enable.")
        );
        if startup_only || restart {
            names.push(title.to_owned());
        }
    }
    names
}

fn restart_names(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [first, second] => format!("{first} and {second}"),
        [first, second, third] => format!("{first}, {second} and {third}"),
        [first, second, rest @ ..] => format!("{first}, {second} and {} more", rest.len()),
    }
}

// Like Vencord's notice above its plugin list: one card naming the changes and one restart button.
fn restart_banner_copy(names: &[String], failed: bool) -> Option<(&'static str, String)> {
    if names.is_empty() {
        return None;
    }
    let detail = if failed {
        "Couldn't restart automatically. Close and reopen Discord.".to_owned()
    } else {
        format!(
            "Restart Discord to apply changes to {}.",
            restart_names(names)
        )
    };
    Some(("Embercord needs a restart to apply these changes", detail))
}

fn restart_banner(b: &Builder, names: &[String]) -> Option<RawDiv> {
    let restarting = crate::update_restart::in_progress();
    let (title, detail) = restart_banner_copy(names, crate::update_restart::relaunch_failed())?;
    let mut card = b.card(8.0, 16.0, 8.0, 0.6);
    b.style_div(&mut card, |style| {
        style.length(style.at.size[0], W_FULL);
    });
    let mut row = b.h_row(16.0, true);
    b.style_div(&mut row, |style| {
        style.length(style.at.size[0], W_FULL);
    });
    let mut text = b.text_block(title, &detail);
    b.style_div(&mut text, |style| {
        style.length(style.at.size[0], W_FULL);
        style.length(style.at.min_size[0], gpui_px(0.0));
        crate::native_controls::wrap_text(style, false);
    });
    row = b.push_div(row, text);
    if restarting {
        row = b.push_div(row, b.label("Restarting...", 14.0));
    } else {
        row = b.push_button(
            row,
            "embercord-restart-for-plugins",
            "Restart now",
            BtnVariant::Primary,
            BtnSize::Small,
            Action::RestartForPlugins,
        );
    }
    card = b.push_div(card, row);
    Some(card)
}

#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn pending_restart_survives_other_saves_and_refused_changes() {
    use std::fs;

    crate::plugin_settings::private_restart::isolated(
        "gpui::pending_restart_survives_other_saves_and_refused_changes",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            if !restarted {
                let mut seed = Profile::default();
                seed.preference_or_insert("NoF1", true);
                seed.preference_or_insert("NoTypingAnimation", false);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
            }
            // The real settings switch synchronizes native packages on each save.
            // Prime the isolated host before driving it in a development build.
            #[cfg(feature = "native-development-hooks")]
            crate::custom_plugins::initialize(path.parent().unwrap()).unwrap();
            let startup = Profile::load_existing(&path).unwrap();
            let f1 = startup.plugins["NoF1"].requested_enabled;
            let typing = startup.plugins["NoTypingAnimation"].requested_enabled;
            let pending = || {
                let app = APP.lock().unwrap();
                restart_notice(&app.committed_profile, Some(f1), Some(typing))
            };
            assert!(pending().is_empty());
            assert!(f1);
            assert_eq!(typing, restarted);
            if restarted {
                return;
            }
            test_plugin_switch("NoF1", false);
            assert_eq!(pending(), ["No F1"]);
            test_plugin_switch("NoTypingAnimation", true);
            assert_eq!(pending(), ["No F1", "No Typing Animation"]);
            test_plugin_switch("NoF1", true);
            let expected = ["No Typing Animation"];
            assert_eq!(pending(), expected);
            test_plugin_switch("NoReplyMention", true);
            assert_eq!(pending(), expected);
            assert!(APP.lock().unwrap().notice.is_empty());

            let lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path.with_file_name(".profile.json.embercord-lock"))
                .unwrap();
            lock.try_lock().unwrap();
            test_plugin_switch("NoTypingAnimation", false);
            assert_eq!(pending(), expected);
            let app = APP.lock().unwrap();
            assert!(app.notice.contains("Settings are in use"));
            assert!(restart_notice(&app.committed_profile, Some(f1), None).is_empty());
        },
    );
}

const PLUGIN_CARD_ICON_SIZE: f32 = 36.0;
const PLUGIN_CARD_SWITCH_SLOT: f32 = 56.0;
const PLUGIN_CARD_HEADER_HEIGHT: f32 = 36.0;

fn card_switch_bounds(compact: bool) -> (f32, f32, f32, f32) {
    let width = if compact { 48.0 } else { 96.0 };
    let height = 24.0;
    (
        (PLUGIN_CARD_SWITCH_SLOT - width) / 2.0,
        (PLUGIN_CARD_HEADER_HEIGHT - height) / 2.0,
        width,
        height,
    )
}

#[test]
fn card_switch_track_fits_and_centers_on_the_gear_in_both_native_rows() {
    for compact in [true, false] {
        let (x, y, width, height) = card_switch_bounds(compact);
        let gutter = if compact { 0.0 } else { 24.0 };
        assert_eq!((x + gutter, x + width - gutter), (4.0, 52.0));
        assert_eq!((y, y + height), (6.0, 30.0));
        assert_eq!(y + height / 2.0, PLUGIN_CARD_ICON_SIZE / 2.0);
    }
}

fn plugin_switch_slot(b: &Builder, mut switch: RawDiv) -> RawDiv {
    let mut slot = b.raw_div();
    b.style_div(&mut slot, |style| {
        style.length(style.at.size[0], gpui_px(PLUGIN_CARD_SWITCH_SLOT));
        style.length(style.at.min_size[0], gpui_px(PLUGIN_CARD_SWITCH_SLOT));
        style.length(style.at.size[1], gpui_px(PLUGIN_CARD_HEADER_HEIGHT));
        crate::native_controls::wrap_text(style, true);
    });
    // finish_switch already clears top and bottom padding. Only the
    // horizontal ActionRow gutter remains around the native 48 x 24 switch.
    let layout = card_switch_bounds(b.sym.compact_switch.is_some());
    const POSITION_ABSOLUTE: u8 = 1;
    b.style_div(&mut switch, |style| {
        style.set(style.at.position, POSITION_ABSOLUTE);
        style.length(style.at.inset[3], gpui_px(layout.0));
        style.length(style.at.inset[0], gpui_px(layout.1));
        style.length(style.at.size[0], gpui_px(layout.2));
        style.length(style.at.size[1], gpui_px(layout.3));
    });
    b.push_div(slot, switch)
}

fn plugin_card_switch(b: &Builder, id: &str, checked: bool, disabled: bool) -> RawDiv {
    let switch = b.switch_row_state(
        &format!("embercord-enable-{id}"),
        "",
        None,
        checked,
        disabled,
        Action::Toggle(id.to_owned()),
    );
    plugin_switch_slot(b, switch)
}

/// Keep the title and help in a single native TextBlock. The text may wrap
/// without pushing the track out of the modal or taking its focus target.
pub(crate) fn plugin_option_row(title: &str, help: &str, switch: RawDiv) -> Option<RawDiv> {
    let b = Builder {
        sym: SYMBOLS.get()?,
    };
    let mut label = private_text_block(title, help)?;
    b.style_div(&mut label, |style| {
        style.length(style.at.min_size[0], gpui_px(0.0));
        style.length(style.at.size[0], W_FULL);
        crate::native_controls::wrap_text(style, false);
    });
    let mut row = b.h_row(12.0, true);
    b.style_div(&mut row, |style| {
        style.length(style.at.size[0], W_FULL);
        style.length(style.at.min_size[0], gpui_px(0.0));
    });
    let row = b.push_div(row, label);
    Some(b.push_div(row, plugin_switch_slot(&b, switch)))
}

// Pending restarts are shown in the banner above the list, not on the count line.
fn plugin_heading(count: usize) -> String {
    let noun = if count == 1 { "plugin" } else { "plugins" };
    format!("{count} {noun}")
}

// The plugin card always shows its own description; the banner at the top of the list covers
// pending restarts. Availability and error messages still appear on the notice line.
fn card_status<'a>(
    summary: &'a str,
    checked: bool,
    notice: Option<&'a str>,
) -> (&'a str, Option<&'a str>) {
    match (notice, checked) {
        // The banner at the top of the list covers pending restarts; the card stays unchanged.
        (Some("Restart Discord to apply." | "Restart Discord to enable."), _) => (summary, None),
        _ => (summary, notice),
    }
}

#[test]
fn pending_restart_keeps_description_and_heading_without_hiding_failures() {
    assert_eq!(plugin_heading(1), "1 plugin");
    assert_eq!(plugin_heading(0), "0 plugins");
    assert_eq!(plugin_heading(15), "15 plugins");
    assert_eq!(restart_banner_copy(&[], false), None);
    assert_eq!(restart_banner_copy(&[], true), None);
    let names = |list: &[&str]| {
        list.iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    let (title, detail) = restart_banner_copy(&names(&["No F1"]), false).unwrap();
    assert_eq!(title, "Embercord needs a restart to apply these changes");
    assert_eq!(detail, "Restart Discord to apply changes to No F1.");
    assert_eq!(
        restart_banner_copy(&names(&["No F1", "Fake Nitro"]), false)
            .unwrap()
            .1,
        "Restart Discord to apply changes to No F1 and Fake Nitro."
    );
    assert_eq!(
        restart_names(&names(&["A", "B", "C", "D", "E"])),
        "A, B and 3 more"
    );
    assert_eq!(restart_names(&names(&["A", "B", "C"])), "A, B and C");
    assert_eq!(
        restart_banner_copy(&names(&["No F1"]), true).unwrap().1,
        "Couldn't restart automatically. Close and reopen Discord."
    );
    for (checked, text, action) in [
        (true, "Restart Discord to apply.", "on"),
        (true, "Restart Discord to enable.", "on"),
        (false, "Restart Discord to apply.", "off"),
    ] {
        let (body, extra) = card_status("Description", checked, Some(text));
        let _ = action;
        assert_eq!(body, "Description");
        assert!(extra.is_none());
    }
    for message in [
        None,
        Some("Unavailable on this version."),
        Some("Check your settings."),
    ] {
        assert_eq!(
            card_status("Description", true, message),
            ("Description", message)
        );
    }
}

fn plugin_card(
    b: &Builder,
    plugin: &Plugin,
    checked: bool,
    disabled: bool,
    missing_choice: Option<&str>,
    context: (*mut c_void, *mut c_void),
) -> RawDiv {
    let mut card = b.card(8.0, 12.0, 8.0, 0.2);
    b.style_div(&mut card, |style| {
        style.length(style.at.size[0], gpui_px(342.0));
    });
    let mut header = b.h_row(8.0, true);
    let icon_width = if b.sym.button_glyphs.is_some() {
        PLUGIN_CARD_ICON_SIZE
    } else {
        80.0
    };
    let controls_width = icon_width + 4.0 + PLUGIN_CARD_SWITCH_SLOT;
    b.style_div(&mut header, |style| {
        style.length(style.at.size[0], gpui_px(316.0));
    });
    let (title, summary) = crate::settings_model::card_copy(plugin);
    #[cfg(all(target_arch = "x86_64", not(feature = "native-development-hooks")))]
    let notice = crate::settings_official::plugin_notice(&plugin.id, checked);
    #[cfg(not(all(target_arch = "x86_64", not(feature = "native-development-hooks"))))]
    let notice = None;
    let (summary, detail) = card_status(summary, checked, notice);
    let mut name = b.label(title, 16.0);
    b.style_div(&mut name, |style| {
        style.font_weight(700.0);
        style.length(style.at.font_size, gpui_px(16.0));
        style.length(style.at.size[0], gpui_px(316.0 - 8.0 - controls_width));
        // An empty subtitle still takes space in the native TextBlock path.
        style.length(style.at.line_height, gpui_px(22.0));
        style.length(style.at.size[1], gpui_px(22.0));
        style.length(style.at.min_size[0], gpui_px(0.0));
        style.line_clamp(1);
        crate::native_controls::wrap_text(style, true);
    });
    header = b.push_div(header, name);
    let mut controls = b.h_row(4.0, true);
    b.style_div(&mut controls, |style| {
        style.length(style.at.size[0], gpui_px(controls_width));
    });
    let gear_id = format!("embercord-options-{}", plugin.id);
    let gear_label = if plugin.options.iter().any(crate::settings_model::visible) {
        "⚙"
    } else {
        "ⓘ"
    };
    let add_gear = |parent| {
        b.push_icon_button(
            parent,
            &gear_id,
            gear_label,
            Action::Expand(plugin.id.clone()),
        )
    };
    #[cfg(target_arch = "x86_64")]
    if plugin.id == "ImageZoom" {
        let gear = add_gear(b.h_row(0.0, true));
        if let Some(gear) = crate::modal::wrap_image_zoom_gear(gear, context.0, context.1) {
            controls = b.push_div(controls, gear);
        }
    } else {
        controls = add_gear(controls);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        controls = add_gear(controls);
    }
    controls = b.push_div(
        controls,
        plugin_card_switch(b, &plugin.id, checked, disabled),
    );
    header = b.push_div(header, controls);
    card = b.push_div(card, header);
    let mut description = b.label(summary, 14.0);
    b.style_div(&mut description, |style| {
        style.length(style.at.font_size, gpui_px(14.0));
        // The SharedString text child needs a definite layout width to wrap.
        // flex intrinsic sizing otherwise lets long descriptions paint outside a card.
        style.length(style.at.size[0], gpui_px(316.0));
        style.length(style.at.min_size[0], gpui_px(0.0));
        // Reserve two complete native lines, including descenders.
        style.length(style.at.line_height, gpui_px(20.0));
        style.length(style.at.size[1], gpui_px(42.0));
        crate::native_controls::wrap_text(style, true);
    });
    card = b.push_div(card, description);
    if let Some(message) = detail {
        card = b.push_div(card, paragraph(b, "", message));
    }
    if let Some(id) = missing_choice {
        card = b.push_div(
            card,
            paragraph(b, "", &format!("Enable {id} to use this plugin.")),
        );
    }
    if plugin.origin == "custom-native" {
        card = b.push_div(
            card,
            paragraph(&b, "", &crate::custom_plugins::status(&plugin.id)),
        );
    }
    card
}
fn catalog_tag_choices(catalog: &[Plugin]) -> Vec<(String, String)> {
    let tags = catalog
        .iter()
        .filter(|plugin| !plugin.hidden)
        .flat_map(|plugin| plugin.tags.iter())
        .collect::<std::collections::BTreeSet<_>>();
    tags.into_iter()
        .map(|tag| (tag.clone(), tag.clone()))
        .collect()
}

pub fn render_page(out: *mut RawAnyElement, window: *mut c_void, native_app: *mut c_void) -> bool {
    let Some(sym) = SYMBOLS.get() else {
        return false;
    };
    let b = Builder { sym };
    #[cfg(all(windows, target_arch = "x86_64", feature = "native-development-hooks"))]
    crate::settings_official::render_diagnostics::record(
        crate::settings_official::render_diagnostics::Event::PluginsBeforeField,
        None,
    );
    // Field constructors/observer registration happen outside APP to prevent re-entrant saves.
    let search =
        unsafe { crate::fields::input("search", "", "Search for a plugin...", window, native_app) };
    #[cfg(all(windows, target_arch = "x86_64", feature = "native-development-hooks"))]
    crate::settings_official::render_diagnostics::record(
        crate::settings_official::render_diagnostics::Event::PluginsFieldReady,
        None,
    );
    if search.is_some() {
        unsafe { crate::fields::observe("search", search_changed, native_app) };
    }
    #[cfg(all(windows, target_arch = "x86_64", feature = "native-development-hooks"))]
    crate::settings_official::render_diagnostics::record(
        crate::settings_official::render_diagnostics::Event::PluginsObserved,
        None,
    );
    let app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    let mut root = b.v_stack(16.0);
    b.style_div(&mut root, |style| {
        style.length(style.at.size[0], gpui_px(700.0))
    });
    // This render shows the latest restart result; the UI queue need not notify again.
    crate::update_restart::relaunch_result_shown();
    if let Some(banner) = restart_banner(&b, &pending_restarts(&app)) {
        root = b.push_div(root, banner);
    }
    let mut ui_elements = b.card(4.0, 16.0, 8.0, 0.2);
    let mut ui_row = b.h_row(16.0, true);
    let mut ui_description = b.text_block(
        "Plugin buttons",
        "Choose which plugin buttons appear in Discord.",
    );
    b.style_div(&mut ui_description, |style| {
        style.length(style.at.min_size[0], gpui_px(0.0));
        crate::native_controls::wrap_text(style, false);
    });
    ui_row = b.push_div(ui_row, ui_description);
    // The native Button supplies keyboard/focus/accessibility and the validated ChevronSmallRight
    // glyph when present. Its owned label names this action even in icon-only mode.
    ui_row = b.push_icon_button(ui_row, "embercord-manage-ui-open", "›", Action::ManageUi);
    ui_elements = b.push_div(ui_elements, ui_row);
    let Some(ui_elements) = crate::ui_elements::clickable_card(ui_elements) else {
        return false;
    };
    root = b.push_div(root, ui_elements);
    let mut filters = b.h_row(12.0, false);
    let choices = PluginFilter::ALL
        .into_iter()
        .filter(|f| {
            cfg!(feature = "native-development-hooks")
                || !matches!(f, PluginFilter::Api | PluginFilter::Custom)
        })
        .filter(|f| *f != PluginFilter::New || crate::config::new_plugins().is_some())
        .map(|filter| (filter.value().into(), filter.label().into()))
        .collect::<Vec<_>>();
    let select = crate::native_controls::select(
        "embercord-filter-type",
        &choices,
        app.filter.value(),
        0,
        plugin_filter_changed,
    );
    let both = search.is_some() && select.is_some();
    for (field, width) in [(search, 468.0), (select, 220.0)] {
        if let Some(mut control) = field {
            let mut slot = b.v_stack(0.0);
            b.style_div(&mut slot, |style| {
                style.length(style.at.size[0], gpui_px(if both { width } else { 700.0 }));
            });
            b.push_any(&mut slot, &mut control);
            filters = b.push_div(filters, slot);
        }
    }
    root = b.push_div(root, filters);
    if !app.tag_choices.is_empty()
        && let Some(mut control) = crate::native_controls::searchable_select(
            "embercord-filter-tags",
            &app.tag_choices,
            &app.tags,
            "Filter by Tags",
            1,
            tag_filter_changed,
        )
    {
        b.push_any(&mut root, &mut control);
    }
    let mut plugins = b.v_stack(12.0);
    let mut grid = b.v_stack(16.0);
    let required = &app.required;
    let mut filtered = app
        .catalog
        .iter()
        .enumerate()
        .filter(|(index, plugin)| {
            crate::settings_model::visible_plugin(plugin, app.filter == PluginFilter::Api)
                && app.search_index[*index].matches(&app.query)
                && app
                    .filter
                    .matches(plugin, app.profile.plugins.get(&plugin.id), required)
                && crate::settings_model::matches_tags(plugin, &app.tags)
        })
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    filtered.sort_by(|left, right| {
        crate::settings_model::favorite(app.profile.plugins.get(&app.catalog[*right].id))
            .cmp(&crate::settings_model::favorite(
                app.profile.plugins.get(&app.catalog[*left].id),
            ))
            .then_with(|| {
                app.search_index[*left]
                    .sort_name()
                    .cmp(app.search_index[*right].sort_name())
            })
            .then_with(|| app.catalog[*left].id.cmp(&app.catalog[*right].id))
    });
    let (required_indices, ordinary): (Vec<_>, Vec<_>) = filtered
        .into_iter()
        .partition(|index| required.is_required(&app.catalog[*index]));
    let count = ordinary.len();
    let mut heading = heading_label(&b, &plugin_heading(count), 16.0);
    b.style_div(&mut heading, |style| {
        style.length(style.at.size[1], gpui_px(22.0))
    });
    plugins = b.push_div(plugins, heading);
    if ordinary.is_empty() {
        grid = b.push_div(
            grid,
            paragraph(&b, "", "No plugins meet the search criteria."),
        );
    }
    for pair in ordinary.chunks(2) {
        let mut row = b.plugin_card_row();
        for index in pair {
            let plugin = &app.catalog[*index];
            let preference = app.profile.plugins.get(&plugin.id);
            let missing = required.missing_choice(plugin);
            let checked = required.enabled(plugin, preference)
                || (missing.is_some() && plugin.requested_enabled(preference));
            row = b.push_div(
                row,
                plugin_card(&b, plugin, checked, false, missing, (window, native_app)),
            );
        }
        grid = b.push_div(grid, row);
    }
    plugins = b.push_div(plugins, grid);
    root = b.push_div(root, plugins);
    if !required_indices.is_empty() {
        root = b.push_div(root, b.divider());
        let mut required_group = b.v_stack(8.0);
        required_group = b.push_div(required_group, heading_label(&b, "Required Plugins", 18.0));
        let mut grid = b.v_stack(16.0);
        for pair in required_indices.chunks(2) {
            let mut row = b.plugin_card_row();
            for index in pair {
                let plugin = &app.catalog[*index];
                row = b.push_div(
                    row,
                    plugin_card(
                        &b,
                        plugin,
                        required.enabled(plugin, app.profile.plugins.get(&plugin.id)),
                        true,
                        required.missing_choice(plugin),
                        (window, native_app),
                    ),
                );
            }
            grid = b.push_div(grid, row);
        }
        required_group = b.push_div(required_group, grid);
        root = b.push_div(root, required_group);
    }

    if !app.notice.is_empty() {
        root = b.push_div(root, paragraph(&b, "", &app.notice));
    }
    if cfg!(feature = "native-development-hooks") {
        root = b.push_div(root, b.divider());
        root = b.push_button(
            root,
            "embercord-refresh-native",
            "Refresh custom plugins",
            BtnVariant::Secondary,
            BtnSize::Small,
            Action::RefreshNative,
        );
    }
    b.write_any(root, out);
    true
}

use phoenix_hook::image::Image;
use phoenix_sigs::desktop::{self, GpuiLayout, StyleOffsets, layout};

/// `gpui::SharedString` (24 bytes): tag `0x18` is `Static(&'static str)` and
/// `0x19` is `Arc<str>`, the `ArcInner` at `ptr` with the bytes at `+0x10`.
/// Not `Copy`: a heap one must reach Discord exactly once, which drops it.
#[repr(C)]
pub struct SharedString {
    pub tag: u8,
    _pad: [u8; 7],
    pub ptr: *const u8,
    pub len: usize,
}

impl SharedString {
    pub const fn from_static(s: &'static str) -> Self {
        Self {
            tag: 0x18,
            _pad: [0; 7],
            ptr: s.as_ptr(),
            len: s.len(),
        }
    }

    /// An `Arc<str>` on Discord's heap, which Discord frees with the element
    /// it moves into. Only public, bounded labels may use the intern fallback.
    pub fn from_str(s: &str) -> Self {
        Self::owned(s).unwrap_or_else(|| Self::from_static(intern(s)))
    }

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the host allocator is called with alignment 8"
    )]
    fn owned(s: &str) -> Option<Self> {
        let sym = SYMBOLS.get()?;
        // SAFETY: Discord's own allocator, with the layout `Arc<str>`'s drop
        // frees: two counts, then the bytes, padded to 8.
        let size = s.len().checked_add(16)?.checked_next_multiple_of(8)?;
        let inner = unsafe { (sym.alloc_or_oom)(8, size) };
        if inner.is_null() {
            return None;
        }
        // SAFETY: `inner` holds `16 + s.len()` bytes, aligned to 8.
        unsafe {
            inner.cast::<[usize; 2]>().write([1, 1]);
            ptr::copy_nonoverlapping(s.as_ptr(), inner.add(16), s.len());
        }
        Some(Self {
            tag: 0x19,
            _pad: [0; 7],
            ptr: inner.cast_const(),
            len: s.len(),
        })
    }
}

/// Process-lifetime strings for element IDs and badge URLs, which Discord
/// borrows as `&'static str`. Only bounded sets of strings belong here.
static INTERNED: LazyLock<Mutex<HashSet<&'static str>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

fn intern(s: &str) -> &'static str {
    let mut set = INTERNED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(&existing) = set.get(s) {
        return existing;
    }
    let leaked: &'static str = Box::leak(s.to_owned().into_boxed_str());
    set.insert(leaked);
    leaked
}

/// Native storage starts zeroed, but host builders can copy inactive enum bytes/padding into it.
/// Move opaque storage without promising that all bytes remain initialized Rust u8 values.
/// The decoded native size is checked against `N` by `sigs`.
#[repr(C, align(16))]
pub struct Scratch<const N: usize>(std::mem::MaybeUninit<[u8; N]>);

impl<const N: usize> Scratch<N> {
    pub const fn zeroed() -> Self {
        Self(std::mem::MaybeUninit::zeroed())
    }

    pub const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr().cast()
    }

    /// Writes `value` at `at`, or nothing if it would not fit.
    pub fn put<T>(&mut self, at: usize, value: T) {
        if at.checked_add(size_of::<T>()).is_some_and(|end| end <= N) {
            // SAFETY: in bounds of `self.0`, checked above.
            unsafe {
                self.as_mut_ptr().add(at).cast::<T>().write_unaligned(value);
            }
        }
    }
}

pub type RawDiv = Scratch<{ layout::DIV_CAP }>;
type RawSwitch = Scratch<{ layout::SCRATCH_CAP }>;
pub type RawButton = Scratch<{ layout::SCRATCH_CAP }>;

#[repr(C, align(8))]
pub struct RawAnyElement([u8; layout::ANY_ELEMENT]);

#[repr(C)]
pub struct RcInner {
    strong: usize,
    weak: usize,
    action_id: u64,
}

#[repr(C)]
pub struct RcFnVtbl {
    pub drop_in_place: *const c_void,
    pub size: usize,
    pub align: usize,
    pub call_once: *const c_void,
    pub call_mut: *const c_void,
    pub call: *const c_void,
    pub extra: *const c_void,
}

// SAFETY: vtables contain only function pointers and plain integers.
unsafe impl Sync for RcFnVtbl {}

static SWITCH_FN_VTBL: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: switch_callback as *const c_void,
    call_mut: switch_callback as *const c_void,
    call: switch_callback as *const c_void,
    extra: ptr::null(),
};

static BUTTON_FN_VTBL: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: button_callback as *const c_void,
    call_mut: button_callback as *const c_void,
    call: button_callback as *const c_void,
    extra: ptr::null(),
};

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum BtnVariant {
    Primary = 0,
    Secondary = 1,
    CriticalPrimary = 2,
    CriticalSecondary = 3,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum BtnSize {
    Small = 1,
}

/// Encodes `Some(Length::Definite(DefiniteLength::Fraction(1.0)))` (`w_full` /
/// `h_full`) in GPUI's `StyleRefinement`.
pub const W_FULL: u64 = 0x3F80_0000_0000_0002;

/// Same definite Fraction type as W_FULL, for a share of the parent box.
#[cfg(target_arch = "x86_64")]
pub(crate) const fn gpui_fraction(share: f32) -> u64 {
    assert!(share >= 0.0 && share <= 1.0);
    ((share.to_bits() as u64) << 32) | (W_FULL & 0xffff_ffff)
}

/// Encodes `Some(AbsoluteLength::Pixels(px))` in GPUI's `StyleRefinement`.
pub fn gpui_px(px: f32) -> u64 {
    u64::from(px.to_bits()) << 32
}

type DivNewFn = unsafe extern "C" fn(*mut RawDiv, *const c_void) -> *mut RawDiv;
type DivMutFn = unsafe extern "C" fn(*mut RawDiv, *mut RawDiv) -> *mut RawDiv;
type DivStyleMutFn = unsafe extern "C" fn(*mut RawDiv) -> *mut u8;
type DivChildDivFn = unsafe extern "C" fn(*mut RawDiv, *mut RawDiv, *mut RawDiv) -> *mut RawDiv;
type DivChildBtnFn = unsafe extern "C" fn(*mut RawDiv, *mut RawDiv, *mut RawButton) -> *mut RawDiv;
type DivIntoAnyFn = unsafe extern "C" fn(*mut RawAnyElement, *mut RawDiv) -> *mut RawAnyElement;
type DivPushAnyFn = unsafe extern "C" fn(*mut c_void, *mut RawAnyElement);
type TextBlockFn =
    unsafe extern "C" fn(*mut RawDiv, *const SharedString, *const SharedString) -> *mut RawDiv;
type StringIntoAnyFn =
    unsafe extern "C" fn(*mut RawAnyElement, *mut SharedString) -> *mut RawAnyElement;
type SwitchNewFn = unsafe extern "C" fn(*mut RawSwitch, *const u8, usize, u8) -> *mut RawSwitch;
type SwitchTextFn =
    unsafe extern "C" fn(*mut RawSwitch, *mut RawSwitch, *const SharedString) -> *mut RawSwitch;
type SwitchIntoDivFn = unsafe extern "C" fn(*mut RawDiv, *mut RawSwitch) -> *mut RawDiv;
type ButtonNewFn =
    unsafe extern "C" fn(*mut RawButton, *const u8, usize, *const SharedString) -> *mut RawButton;
/// Discord's `alloc_or_oom(align: usize, size: usize) -> *mut u8`.
type AllocOrOomFn = unsafe extern "C" fn(usize, usize) -> *mut u8;

struct GpuiSymbols {
    // Immutable native address metadata, shared with optional widget locators during preflight.
    source: desktop::Gpui,
    caller_loc: *const c_void,
    div_new: DivNewFn,
    div_flex: DivMutFn,
    div_flex_col: DivMutFn,
    div_style_mut: DivStyleMutFn,
    div_child_div: DivChildDivFn,
    div_child_button: DivChildBtnFn,
    div_into_any: DivIntoAnyFn,
    div_push_any: Option<DivPushAnyFn>,
    text_block: TextBlockFn,
    string_into_any: Option<StringIntoAnyFn>,
    switch_new: SwitchNewFn,
    switch_label: SwitchTextFn,
    switch_into_div: SwitchIntoDivFn,
    button_new: ButtonNewFn,
    alloc_or_oom: AllocOrOomFn,
    layout: GpuiLayout,
    compact_button: Option<crate::button_locators::CompactButton>,
    button_glyphs: Option<crate::button_locators::ButtonGlyphs>,
    switch_state: Option<crate::switch_locators::SwitchState>,
    compact_switch: Option<crate::switch_locators::CompactControl>,
}

// SAFETY: function pointers and static `.rdata` `Location` pointer in
// `Discord.exe`.
unsafe impl Send for GpuiSymbols {}
unsafe impl Sync for GpuiSymbols {}

static SYMBOLS: OnceLock<GpuiSymbols> = OnceLock::new();
static DISCOVERY_ERROR: OnceLock<String> = OnceLock::new();

pub(crate) fn discovery_error() -> Option<&'static str> {
    DISCOVERY_ERROR.get().map(String::as_str)
}

pub fn locate(image: &Image<'static>) -> bool {
    locate_with_foundation(image, None)
}

pub(crate) fn locate_with_foundation(
    image: &Image<'static>,
    foundation: Option<(desktop::Gpui, desktop::GpuiLayout)>,
) -> bool {
    if SYMBOLS.get().is_some() {
        return true;
    }
    let foundation = match foundation {
        Some(found) => Ok(found),
        None => desktop::gpui(image).and_then(|gpui| {
            let layout = desktop::gpui_layouts(image, &gpui)?;
            Ok((gpui, layout))
        }),
    };
    let found = foundation.and_then(|(gpui, layout)| {
        let compact_button = crate::button_locators::compact(image, &gpui, &layout.button)
            .inspect_err(|error| log::warn!("compact native buttons unavailable: {error}"))
            .ok();
        let button_glyphs = compact_button.as_ref().and_then(|compact| {
            crate::button_locators::glyphs(image, &gpui, &layout.button, compact)
                .inspect_err(|error| log::warn!("native button glyphs unavailable: {error}"))
                .ok()
        });
        let switch_state = crate::switch_locators::state(image, &gpui, &layout.switch)
            .inspect_err(|error| log::warn!("native disabled switches unavailable: {error}"))
            .ok();
        let compact_switch = crate::switch_locators::compact_control(image, &gpui, &layout.switch)
            .inspect_err(|error| log::warn!("compact native switches unavailable: {error}"))
            .ok();
        Ok((
            gpui,
            layout,
            compact_button,
            button_glyphs,
            switch_state,
            compact_switch,
        ))
    });
    let (
        source @ desktop::Gpui {
            caller_loc,
            div_new,
            div_flex,
            div_flex_col,
            div_style_mut,
            div_child_div,
            div_child_button,
            div_into_any,
            div_push_any,
            str_into_any,
            text_block,
            switch_new,
            switch_label,
            switch_into_div,
            button_new,
            alloc_or_oom,
            ..
        },
        found_layout,
        compact_button,
        button_glyphs,
        switch_state,
        compact_switch,
    ) = match found {
        Ok(found) => found,
        Err(err) => {
            log::warn!("desktop gpui: {err}, leaving the settings page and accessories off");
            let _ = DISCOVERY_ERROR.set(err.to_string());
            return false;
        }
    };

    // SAFETY: the builders were found by their call order and cross-checked,
    // their layouts match `layout`, and they have these Rust-ABI signatures.
    let symbols = unsafe {
        GpuiSymbols {
            source,
            caller_loc: caller_loc as *const c_void,
            div_new: std::mem::transmute::<usize, DivNewFn>(div_new),
            div_flex: std::mem::transmute::<usize, DivMutFn>(div_flex),
            div_flex_col: std::mem::transmute::<usize, DivMutFn>(div_flex_col),
            div_style_mut: std::mem::transmute::<usize, DivStyleMutFn>(div_style_mut),
            div_child_div: std::mem::transmute::<usize, DivChildDivFn>(div_child_div),
            div_child_button: std::mem::transmute::<usize, DivChildBtnFn>(div_child_button),
            div_into_any: std::mem::transmute::<usize, DivIntoAnyFn>(div_into_any),
            div_push_any: div_push_any.map(|addr| std::mem::transmute::<usize, DivPushAnyFn>(addr)),
            text_block: std::mem::transmute::<usize, TextBlockFn>(text_block),
            string_into_any: str_into_any
                .map(|address| std::mem::transmute::<usize, StringIntoAnyFn>(address)),
            switch_new: std::mem::transmute::<usize, SwitchNewFn>(switch_new),
            switch_label: std::mem::transmute::<usize, SwitchTextFn>(switch_label),
            switch_into_div: std::mem::transmute::<usize, SwitchIntoDivFn>(switch_into_div),
            button_new: std::mem::transmute::<usize, ButtonNewFn>(button_new),
            alloc_or_oom: std::mem::transmute::<usize, AllocOrOomFn>(alloc_or_oom),
            layout: found_layout,
            compact_button,
            button_glyphs,
            switch_state,
            compact_switch,
        }
    };
    let _ = SYMBOLS.set(symbols);
    log::info!(
        "desktop gpui: resolved native Mana builders (div={div_new:#x}, style={div_style_mut:#x}, \
       switch={switch_new:#x}, button={button_new:#x}, \
       push_any={div_push_any:#x?}, str_any={str_into_any:#x?})"
    );
    log::info!("desktop gpui: {found_layout:x?}");
    true
}

/// Already-validated builder addresses; no second discovery pass or live host objects.
pub fn native_builders() -> Option<&'static desktop::Gpui> {
    SYMBOLS.get().map(|symbols| &symbols.source)
}

/// Existing immutable Button proof shared with optional startup-only native IconArt preparation.
pub(crate) fn native_button_metadata() -> Option<(
    crate::button_locators::CompactButton,
    crate::button_locators::ButtonGlyphs,
)> {
    let symbols = SYMBOLS.get()?;
    Some((symbols.compact_button?, symbols.button_glyphs?))
}

/// `div.f(..)` for a `Div` builder taking and returning it by value.
fn chain(f: DivMutFn, mut div: RawDiv) -> RawDiv {
    let mut out = RawDiv::zeroed();
    // SAFETY: `f` moves `div` into `out`, both buffers fit a `Div`.
    unsafe { f(&raw mut out, &raw mut div) };
    out
}

/// Move the label through its SharedString setter, including old-value drop
/// and cache invalidation. The native method consumes both inputs; Scratch and
/// SharedString deliberately have no Rust Drop that could free them again.
fn switch_label_output(input: &mut RawSwitch, size: usize, prefix: Option<usize>) -> RawSwitch {
    let mut out = RawSwitch::zeroed();
    if let Some(prefix) = prefix {
        // Only the leading ActionRow moves through this setter. Transfer the
        // remaining state to the result once, preserving any uninitialized padding.
        assert!(prefix > 0 && prefix < size && size <= layout::SCRATCH_CAP);
        // SAFETY: input and out are disjoint Scratch allocations. The verified
        // setter consumes the prefix next. Neither Scratch has a destructor.
        unsafe {
            std::ptr::copy_nonoverlapping(
                input
                    .as_mut_ptr()
                    .add(prefix)
                    .cast::<std::mem::MaybeUninit<u8>>(),
                out.as_mut_ptr()
                    .add(prefix)
                    .cast::<std::mem::MaybeUninit<u8>>(),
                size - prefix,
            );
        }
    }
    out
}

#[test]
fn switch_label_preserves_only_the_native_suffix() {
    for (size, prefix) in [(0x258, 0x1e8), (0x260, 0x1f0)] {
        let mut input = RawSwitch::zeroed();
        for at in [0, prefix - 1, prefix, size - 1, size] {
            input.put(at, 0x5au8);
        }
        let mut moved = switch_label_output(&mut input, size, Some(prefix));
        let mut full = switch_label_output(&mut input, size, None);
        for at in [0, prefix - 1, prefix, size - 1, size] {
            // SAFETY: this test initializes the entire storage with zeroes.
            let (new, old) = unsafe { (*moved.as_mut_ptr().add(at), *full.as_mut_ptr().add(at)) };
            assert_eq!(
                new,
                if (prefix..size).contains(&at) {
                    0x5a
                } else {
                    0
                }
            );
            assert_eq!(old, 0);
        }
    }
}

fn switch_text(sym: &GpuiSymbols, mut switch: RawSwitch, label: &str) -> RawSwitch {
    if !label.is_empty() {
        let value = SharedString::from_str(label);
        let mut out = switch_label_output(
            &mut switch,
            sym.layout.switch.size,
            sym.source.switch_label_prefix,
        );
        // SAFETY: the verified visible label setter consumes SharedString24
        // and moves either the full Switch or its leading ActionRow. The rich
        // description setter has a different ownership contract.
        unsafe {
            (sym.switch_label)(&raw mut out, &raw mut switch, &raw const value);
        }
        switch = out;
    }
    switch
}

fn compact_switch_control(
    sym: &GpuiSymbols,
    switch: &mut RawSwitch,
    label: &str,
    description: Option<&str>,
) {
    if label.is_empty()
        && description.is_none_or(str::is_empty)
        && let Some(control) = sym.compact_switch
    {
        // The native ActionRow returns its prepared interactive child on this verified path.
        // Keep label/description None and the independent noninteractive Indicator flag unchanged.
        switch.put(control.no_wrapper, 1u8);
    }
}

/// A `Div`'s `StyleRefinement`, written through the decoded field offsets.
pub struct Style {
    ptr: *mut u8,
    pub at: &'static StyleOffsets,
}

impl Style {
    fn put<T>(&self, field: usize, value: T) {
        if field + size_of::<T>() <= self.at.bytes {
            // SAFETY: `ptr` is the live `StyleRefinement` of `at.bytes` bytes that
            // `div_style_mut` returned, and the write is inside it.
            unsafe { self.ptr.add(field).cast::<T>().write_unaligned(value) };
        }
    }

    /// A one-byte enum field.
    pub fn set(&self, field: usize, value: u8) {
        self.put(field, value);
    }

    /// An `Option<Length>` or similar 8-byte field, [`gpui_px`] or [`W_FULL`].
    pub fn length(&self, field: usize, value: u64) {
        self.put(field, value);
    }

    /// Native Option<FontWeight>: the formatter checks a u32 Some tag and then formats the f32.
    pub fn font_weight(&self, weight: f32) {
        if weight.is_finite() && (1.0..=1000.0).contains(&weight) {
            self.put(self.at.font_weight, [1u32, weight.to_bits()]);
        }
    }

    /// Native Option<usize>, validated independently through its Debug formatter.
    pub fn line_clamp(&self, lines: usize) {
        if lines > 0 && lines <= 100 {
            self.put(self.at.line_clamp, [1usize, lines]);
        }
    }

    pub fn lengths(&self, fields: &[usize], value: u64) {
        for &field in fields {
            self.length(field, value);
        }
    }

    /// `Some(Hsla)`: a `u32` tag, then four `f32`s.
    pub fn hsla(&self, field: usize, hsla: [f32; 4]) {
        if field + 20 <= self.at.bytes {
            self.put(field, 1u32);
            self.put(field + 4, hsla);
        }
    }

    pub fn solid_background(&self, hsla: [f32; 4]) {
        let field = self.at.background;
        if field + 0x48 <= self.at.bytes {
            self.put(field, 0u64);
            self.put(field + 8, hsla);
            self.put(field + 0x18, [0u64; 6]);
        }
    }
}

// ---------------------------------------------------------------------------
// Native GPUI / Mana Layout & Styling Helpers
// ---------------------------------------------------------------------------

struct Builder {
    sym: &'static GpuiSymbols,
}

impl Builder {
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "alloc_or_oom returns memory aligned to align_of::<RcInner>()"
    )]
    fn alloc_rc_action(&self, action: Action) -> *mut RcInner {
        let id = register_action(action);
        // SAFETY: calls Discord's own `alloc_or_oom(align=8, size=24)` so
        // Discord's `Rc::drop` frees it with the matching allocator.
        unsafe {
            let raw = (self.sym.alloc_or_oom)(align_of::<RcInner>(), size_of::<RcInner>());
            let inner = raw.cast::<RcInner>();
            inner.write(RcInner {
                strong: 1,
                weak: 1,
                action_id: id,
            });
            inner
        }
    }

    fn raw_div(&self) -> RawDiv {
        let mut d = RawDiv::zeroed();
        // SAFETY: constructs an empty GPUI `Div` into a buffer that fits it.
        unsafe { (self.sym.div_new)(&raw mut d, self.sym.caller_loc) };
        d
    }

    fn style_div(&self, div: &mut RawDiv, f: impl FnOnce(&Style)) {
        // SAFETY: `div_style_mut` returns `Div`'s boxed `StyleRefinement`.
        let ptr = unsafe { (self.sym.div_style_mut)(&raw mut *div) };
        if !ptr.is_null() {
            f(&Style {
                ptr,
                at: &self.sym.layout.style,
            });
        }
    }

    fn v_stack(&self, gap_px: f32) -> RawDiv {
        let d = chain(self.sym.div_flex, self.raw_div());
        let mut d = chain(self.sym.div_flex_col, d);
        self.style_div(&mut d, |s| s.lengths(&s.at.gap, gpui_px(gap_px)));
        d
    }

    // Let GPUI stretch both cards to the height of the taller one. The
    // controls inside each header stay centered even with a restart notice.
    fn plugin_card_row(&self) -> RawDiv {
        let mut row = chain(self.sym.div_flex, self.raw_div());
        self.style_div(&mut row, |s| s.lengths(&s.at.gap, gpui_px(16.0)));
        row
    }

    fn h_row(&self, gap_px: f32, space_between: bool) -> RawDiv {
        const ALIGN_CENTER: u8 = 4;
        const JUSTIFY_SPACE_BETWEEN: u8 = 6;
        let mut d = chain(self.sym.div_flex, self.raw_div());
        self.style_div(&mut d, |s| {
            s.lengths(&s.at.gap, gpui_px(gap_px));
            s.set(s.at.align_items, ALIGN_CENTER);
            if space_between {
                s.set(s.at.justify_content, JUSTIFY_SPACE_BETWEEN);
            }
        });
        d
    }

    /// Rounded bordered card container matching Discord's native Settings cards.
    fn card(&self, gap_px: f32, pad_px: f32, radius_px: f32, border_alpha: f32) -> RawDiv {
        let mut d = self.v_stack(gap_px);
        self.style_div(&mut d, |s| {
            s.lengths(&s.at.border_widths, gpui_px(1.0));
            s.lengths(&s.at.corner_radii, gpui_px(radius_px));
            s.lengths(&s.at.padding, gpui_px(pad_px));
            s.hsla(s.at.border_color, [0.62, 0.05, 0.55, border_alpha]);
        });
        d
    }

    /// Subtle 1px horizontal divider line between sections or rows.
    fn divider(&self) -> RawDiv {
        let mut d = self.raw_div();
        self.style_div(&mut d, |s| {
            s.length(s.at.border_widths[2], gpui_px(1.0));
            s.length(s.at.size[1], gpui_px(1.0));
            s.hsla(s.at.border_color, [0.62, 0.05, 0.55, 0.16]);
        });
        d
    }

    fn push_div(&self, mut parent: RawDiv, mut child: RawDiv) -> RawDiv {
        let mut out = RawDiv::zeroed();
        // SAFETY: moves both `RawDiv`s into `div_child_div`.
        unsafe { (self.sym.div_child_div)(&raw mut out, &raw mut parent, &raw mut child) };
        out
    }

    fn build_button(
        &self,
        id: &str,
        label: &str,
        variant: BtnVariant,
        size: BtnSize,
        action: Action,
    ) -> RawButton {
        let rc_ptr = self.alloc_rc_action(action);
        new_button(
            self.sym,
            id,
            SharedString::from_str(label),
            variant,
            size,
            &raw const BUTTON_FN_VTBL,
            rc_ptr,
        )
    }

    fn push_button(
        &self,
        mut parent: RawDiv,
        id: &str,
        label: &str,
        variant: BtnVariant,
        size: BtnSize,
        action: Action,
    ) -> RawDiv {
        let mut btn = self.build_button(id, label, variant, size, action);
        let mut out = RawDiv::zeroed();
        // SAFETY: appends native Mana `Button` directly into `parent`.
        unsafe { (self.sym.div_child_button)(&raw mut out, &raw mut parent, &raw mut btn) };
        out
    }

    fn push_icon_button(
        &self,
        mut parent: RawDiv,
        id: &str,
        label: &str,
        action: Action,
    ) -> RawDiv {
        let glyph = self.sym.button_glyphs.and_then(|glyphs| match label {
            "⚙" => Some((glyphs, glyphs.settings)),
            "ⓘ" => Some((glyphs, glyphs.info)),
            "›" => glyphs.chevron_right.map(|icon| (glyphs, icon)),
            _ => None,
        });
        let is_plugin = matches!(&action, Action::Expand(_));
        let accessible_name = match &action {
            Action::Expand(plugin) if glyph.is_some() => Some(format!(
                "{plugin} {}",
                if label == "⚙" {
                    "settings"
                } else {
                    "information"
                }
            )),
            _ => None,
        };
        let mut button = self.build_button(
            id,
            accessible_name.as_deref().unwrap_or(match label {
                "⚙" => "Settings",
                "ⓘ" => "Info",
                "›" => crate::ui_elements::TITLE,
                _ => label,
            }),
            BtnVariant::Secondary,
            BtnSize::Small,
            action,
        );
        if let (Some(compact), Some((glyphs, icon))) = (self.sym.compact_button, glyph) {
            // Only decoded native fields and witnessed enum variants are used. The ordinary
            // native Button retains its keyboard, focus, accessibility and callback ownership.
            button.put(compact.variant_field, compact.icon_only);
            let size = if is_plugin {
                if let Some((field, preset)) = glyphs.chat.medium {
                    button.put(field, [preset, 0u32]);
                }
                PLUGIN_CARD_ICON_SIZE
            } else {
                button.put(compact.size_field, compact.extra_small);
                24.0
            };
            button.put(compact.min_width, [1u32, size.to_bits()]);
            button.put(compact.height, [1u32, size.to_bits()]);
            button.put(glyphs.icon_field, icon);
            button.put(glyphs.mode_field, glyphs.icon_mode);
        }
        let mut out = RawDiv::zeroed();
        // SAFETY: this is the same validated native Button-to-Div child constructor as push_button.
        unsafe {
            (self.sym.div_child_button)(&raw mut out, &raw mut parent, &raw mut button);
        }
        out
    }

    fn text_block(&self, title: &str, subtitle: &str) -> RawDiv {
        self.text_block_owned(
            SharedString::from_str(title),
            SharedString::from_str(subtitle),
        )
    }

    fn text_block_owned(&self, title: SharedString, subtitle: SharedString) -> RawDiv {
        let mut out = RawDiv::zeroed();
        // SAFETY: Mana's `TextBlock::new` takes both strings.
        unsafe { (self.sym.text_block)(&raw mut out, &raw const title, &raw const subtitle) };
        out
    }

    fn label(&self, text: &str, pixels: f32) -> RawDiv {
        let Some(convert) = self
            .sym
            .string_into_any
            .filter(|_| self.sym.div_push_any.is_some())
        else {
            return self.text_block(text, "");
        };
        self.label_element(SharedString::from_str(text), pixels, convert)
    }

    fn label_element(
        &self,
        mut text: SharedString,
        pixels: f32,
        convert: StringIntoAnyFn,
    ) -> RawDiv {
        let mut child = std::mem::MaybeUninit::<RawAnyElement>::uninit();
        // SAFETY: this native SharedString converter moves its 24-byte input and returns the
        // validated 32-byte AnyElement through sret. Native text and its Arc are dropped by GPUI.
        unsafe {
            convert(child.as_mut_ptr(), &raw mut text);
        }
        // SAFETY: the converter has initialized the complete native AnyElement.
        let mut child = unsafe { child.assume_init() };
        let mut container = self.raw_div();
        self.style_div(&mut container, |style| {
            style.length(style.at.font_size, gpui_px(pixels));
        });
        self.push_any(&mut container, &mut child);
        container
    }

    fn switch_row_state(
        &self,
        id: &str,
        label: &str,
        description: Option<&str>,
        checked: bool,
        disabled: bool,
        action: Action,
    ) -> RawDiv {
        let at = &self.sym.layout.switch;
        let id_static = intern(id);
        let mut sw = RawSwitch::zeroed();
        // SAFETY: creates a native Mana `Switch` in a buffer that fits it.
        unsafe {
            (self.sym.switch_new)(
                &raw mut sw,
                id_static.as_ptr(),
                id_static.len(),
                u8::from(checked),
            );
        }
        sw = switch_text(self.sym, sw, label);
        compact_switch_control(self.sym, &mut sw, label, description);
        if let Some(state) = self.sym.switch_state {
            sw.put(state.disabled, u8::from(disabled));
        }
        if !disabled {
            sw.put(at.on_change, self.alloc_rc_action(action));
            sw.put(at.on_change + 8, &raw const SWITCH_FN_VTBL);
        }

        self.finish_switch(sw, description)
    }

    fn finish_switch(&self, mut switch: RawSwitch, description: Option<&str>) -> RawDiv {
        let mut control = RawDiv::zeroed();
        // SAFETY: transfers one owned native Switch into its Div child.
        unsafe { (self.sym.switch_into_div)(&raw mut control, &raw mut switch) };
        // The native converter adds12px above and below its settings row. Our sections/cards
        // already own vertical spacing; leave the interactive child and its callbacks intact.
        self.style_div(&mut control, |style| {
            style.length(style.at.padding[0], gpui_px(0.0));
            style.length(style.at.padding[2], gpui_px(0.0));
        });
        let Some(description) = description.filter(|text| !text.is_empty()) else {
            return control;
        };
        // Vencord's plain help text is a separate native text element. Native Switch::description
        // consumes a rich-span Vec, not a string; keep that incompatible API out of this path.
        let mut section = self.v_stack(4.0);
        self.style_div(&mut section, |style| {
            style.length(style.at.size[0], W_FULL);
        });
        section = self.push_div(section, control);
        self.push_div(section, paragraph(self, "", description))
    }

    fn write_any(&self, mut div: RawDiv, sret: *mut RawAnyElement) {
        // SAFETY: writes the 32-byte `gpui::AnyElement` directly to `sret`.
        unsafe {
            (self.sym.div_into_any)(sret, &raw mut div);
        }
    }

    fn push_any(&self, parent: &mut RawDiv, child: &mut RawAnyElement) -> bool {
        let Some(push) = self.sym.div_push_any else {
            return false;
        };
        // SAFETY: `children` is the `Div`'s `SmallVec<[AnyElement; 2]>`, decoded
        // from `div_child_div` and inside the `Div`.
        unsafe {
            let children = parent
                .as_mut_ptr()
                .add(self.sym.layout.div.children)
                .cast::<c_void>();
            push(children, child);
        }
        true
    }
}

fn new_button(
    sym: &GpuiSymbols,
    id: &str,
    label_ss: SharedString,
    variant: BtnVariant,
    size: BtnSize,
    vtbl: *const RcFnVtbl,
    rc_ptr: *mut RcInner,
) -> RawButton {
    let at = &sym.layout.button;
    let id_static = intern(id);
    let mut btn = RawButton::zeroed();
    // SAFETY: constructs a native Mana `Button` in a buffer that fits it.
    unsafe {
        (sym.button_new)(
            &raw mut btn,
            id_static.as_ptr(),
            id_static.len(),
            &raw const label_ss,
        );
    }
    btn.put(at.variant, variant as u8);
    btn.put(at.scale, size as u8);
    btn.put(at.on_click, rc_ptr);
    btn.put(at.on_click + 8, vtbl);
    btn
}

pub fn intern_str(value: &str) -> &'static str {
    intern(value)
}
pub fn layout() -> Option<&'static GpuiLayout> {
    SYMBOLS.get().map(|s| &s.layout)
}
pub fn div_into_any_addr() -> Option<usize> {
    SYMBOLS.get().map(|s| s.div_into_any as usize)
}
pub fn supports_push_any() -> bool {
    SYMBOLS.get().is_some_and(|s| s.div_push_any.is_some())
}
pub fn raw_div() -> Option<RawDiv> {
    Some(
        Builder {
            sym: SYMBOLS.get()?,
        }
        .raw_div(),
    )
}
pub fn v_stack(gap: f32) -> Option<RawDiv> {
    Some(
        Builder {
            sym: SYMBOLS.get()?,
        }
        .v_stack(gap),
    )
}
pub fn h_row(gap: f32, space_between: bool) -> Option<RawDiv> {
    Some(
        Builder {
            sym: SYMBOLS.get()?,
        }
        .h_row(gap, space_between),
    )
}
pub fn card(gap: f32, padding: f32, radius: f32, border_alpha: f32) -> Option<RawDiv> {
    Some(
        Builder {
            sym: SYMBOLS.get()?,
        }
        .card(gap, padding, radius, border_alpha),
    )
}
pub fn text_block(title: &str, subtitle: &str) -> Option<RawDiv> {
    Some(
        Builder {
            sym: SYMBOLS.get()?,
        }
        .text_block(title, subtitle),
    )
}
/// Two private lines, owned by a single native TextBlock. Acquire the builder
/// before allocating either string so no private text needs an intern fallback.
pub(crate) fn private_text_block(title: &str, subtitle: &str) -> Option<RawDiv> {
    let builder = Builder {
        sym: SYMBOLS.get()?,
    };
    Some(builder.text_block_owned(SharedString::owned(title)?, SharedString::owned(subtitle)?))
}

/// One native text element, without TextBlock's reserved primary/secondary rows.
pub fn label(text: &str, pixels: f32) -> Option<RawDiv> {
    Some(
        Builder {
            sym: SYMBOLS.get()?,
        }
        .label(text, pixels),
    )
}
/// Private text belongs to its native element. Refuse an
/// unavailable converter or allocation instead of interning it for life.
pub(crate) fn private_label(text: &str, pixels: f32) -> Option<RawDiv> {
    let sym = SYMBOLS.get()?;
    sym.div_push_any?;
    let builder = Builder { sym };
    let title = SharedString::owned(text)?;
    if let Some(convert) = sym.string_into_any {
        return Some(builder.label_element(title, pixels, convert));
    }
    // Official Phoenix exposes Mana TextBlock without a separate String
    // element converter. Transfer the owned title exactly once and use a
    // static empty subtitle. User text must never use the intern fallback.
    let mut label = builder.text_block_owned(title, SharedString::from_static(""));
    builder.style_div(&mut label, |s| s.length(s.at.font_size, gpui_px(pixels)));
    Some(label)
}

#[test]
fn private_label_does_not_intern_when_builders_are_unavailable() {
    let text = "disposable private category label";
    assert!(SharedString::owned(text).is_none());
    assert!(private_label(text, 14.0).is_none());
    // SAFETY: builders are absent and no native payload can be created.
    assert!(
        unsafe {
            private_secondary_button(
                "test-private-title",
                text,
                &raw const BUTTON_FN_VTBL,
                || panic!("unexpected allocation"),
            )
        }
        .is_none()
    );
    assert!(!INTERNED.lock().unwrap().contains(text));
}

pub fn style_div(div: &mut RawDiv, style: impl FnOnce(&Style)) {
    if let Some(sym) = SYMBOLS.get() {
        Builder { sym }.style_div(div, style);
    }
}
pub fn push_div(parent: RawDiv, child: RawDiv) -> RawDiv {
    match SYMBOLS.get() {
        Some(sym) => Builder { sym }.push_div(parent, child),
        None => parent,
    }
}
pub fn push_any(parent: &mut RawDiv, child: &mut RawAnyElement) -> bool {
    SYMBOLS
        .get()
        .is_some_and(|sym| Builder { sym }.push_any(parent, child))
}
pub fn write_any(div: RawDiv, out: *mut RawAnyElement) {
    if let Some(sym) = SYMBOLS.get() {
        Builder { sym }.write_any(div, out);
    }
}
pub fn alloc_rc_u64(value: u64) -> Option<*mut RcInner> {
    let sym = SYMBOLS.get()?;
    // SAFETY: the host allocator returns this exact layout/alignment; its Rc drop frees it.
    unsafe {
        let pointer =
            (sym.alloc_or_oom)(align_of::<RcInner>(), size_of::<RcInner>()).cast::<RcInner>();
        if pointer.is_null() {
            return None;
        }
        pointer.write(RcInner {
            strong: 1,
            weak: 1,
            action_id: value,
        });
        Some(pointer)
    }
}
/// Allocate storage that the native host will own and deallocate with the matching layout.
pub fn alloc_bytes(align: usize, size: usize) -> Option<*mut u8> {
    if !align.is_power_of_two() || size > isize::MAX as usize || size == 0 {
        return None;
    }
    let sym = SYMBOLS.get()?;
    // SAFETY: layout was checked above; the caller transfers this allocation to native drop glue.
    let pointer = unsafe { (sym.alloc_or_oom)(align, size) };
    (!pointer.is_null()).then_some(pointer)
}
pub fn build_raw_button(
    id: &str,
    label: &str,
    variant: BtnVariant,
    size: BtnSize,
    vtable: *const RcFnVtbl,
    value: u64,
) -> Option<RawButton> {
    build_raw_button_state(id, label, variant, size, vtable, value, false)
}
pub fn build_raw_button_state(
    id: &str,
    label: &str,
    variant: BtnVariant,
    size: BtnSize,
    vtable: *const RcFnVtbl,
    value: u64,
    disabled: bool,
) -> Option<RawButton> {
    // SAFETY: alloc_rc_u64 supplies the existing native Rc layout and callback token.
    unsafe {
        build_raw_button_payload_state(
            id,
            label,
            variant,
            size,
            vtable,
            || alloc_rc_u64(value),
            disabled,
        )
    }
}
pub(crate) fn critical_primary_available() -> bool {
    SYMBOLS
        .get()
        .and_then(|sym| sym.compact_button)
        .is_some_and(|button| button.critical_primary == BtnVariant::CriticalPrimary as u8)
}

pub fn stateful_buttons_available() -> bool {
    SYMBOLS
        .get()
        .and_then(|sym| sym.compact_button)
        .is_some_and(|capability| {
            capability.disabled.is_some()
                && capability.critical_primary == BtnVariant::CriticalPrimary as u8
        })
}

pub fn document_button_available() -> bool {
    SYMBOLS.get().is_some_and(|sym| {
        sym.compact_button.is_some()
            && sym
                .button_glyphs
                .is_some_and(|glyphs| glyphs.document.is_some())
    })
}

/// Standalone native IconArt for a registered chat action, with no Button or callback.
pub(crate) fn passive_chat_icon(icon: ChatIcon, pixels: f32) -> Option<RawAnyElement> {
    supports_push_any()
        .then(|| crate::native_icons::render(icon, pixels))
        .flatten()
}

#[derive(Clone, Copy)]
pub(crate) enum ChatIcon {
    Document,
    Calendar,
    #[cfg(feature = "native-development-hooks")]
    Keyboard,
}

impl ChatIcon {
    pub(crate) fn glyph(self, glyphs: crate::button_locators::ButtonGlyphs) -> Option<u16> {
        match self {
            Self::Document => glyphs.document,
            Self::Calendar => glyphs.chat.calendar,
            #[cfg(feature = "native-development-hooks")]
            Self::Keyboard => glyphs.chat.keyboard,
        }
    }

    fn symbol_preset(self, _chat: crate::button_locators::ChatGlyphs) -> Option<(usize, u32)> {
        match self {
            Self::Document => None,
            Self::Calendar => _chat.medium,
            #[cfg(feature = "native-development-hooks")]
            Self::Keyboard => _chat.medium,
        }
    }

    fn compact(self) -> bool {
        matches!(self, Self::Document)
    }
}

#[cfg(all(test, feature = "native-development-hooks"))]
#[test]
fn chat_actions_follow_the_host_icon_preset_without_settings_geometry() {
    let chat = crate::button_locators::ChatGlyphs {
        medium: Some((64, 5)),
        ..Default::default()
    };
    for icon in [ChatIcon::Keyboard, ChatIcon::Calendar] {
        assert_eq!(icon.symbol_preset(chat), chat.medium);
        assert_eq!(icon.symbol_preset(Default::default()), None);
        assert!(!icon.compact());
    }
    assert!(ChatIcon::Document.compact());
    assert_eq!(ChatIcon::Document.symbol_preset(chat), None);
}

/// Ordinary native Button with a verified host glyph and owned callback.
/// All optional capabilities are checked before allocating the callback payload.
pub(crate) unsafe fn build_chat_button_payload(
    icon: ChatIcon,
    id: &str,
    label: &str,
    vtable: *const RcFnVtbl,
    allocate: impl FnOnce() -> Option<*mut RcInner>,
) -> Option<RawButton> {
    let sym = SYMBOLS.get()?;
    let compact = sym.compact_button?;
    let glyphs = sym.button_glyphs?;
    let glyph = icon.glyph(glyphs)?;
    let mut button = unsafe {
        build_raw_button_payload_state(
            id,
            label,
            BtnVariant::Secondary,
            BtnSize::Small,
            vtable,
            allocate,
            false,
        )
    }?;
    button.put(compact.variant_field, compact.icon_only);
    // The existing document control retains its accepted compact geometry.
    // Let Phoenix scale the composer hit area and symbol independently.
    if icon.compact() {
        button.put(compact.size_field, compact.extra_small);
        button.put(compact.min_width, [1u32, 24.0f32.to_bits()]);
        button.put(compact.height, [1u32, 24.0f32.to_bits()]);
    } else if let Some((field, preset)) = icon.symbol_preset(glyphs.chat) {
        button.put(field, [preset, 0u32]);
    }
    button.put(glyphs.icon_field, glyph);
    button.put(glyphs.mode_field, glyphs.icon_mode);
    Some(button)
}
/// Construct a native button with an owned callback payload, allocated only after capability checks.
/// Disabled buttons do not allocate or retain callbacks.
/// # Safety
/// `allocate` must return a host-allocated Rc with a matching `vtable`; ownership transfers to the
/// returned native Button. The callback must obey the native Button callback ABI.
pub unsafe fn build_raw_button_payload_state(
    id: &str,
    label: &str,
    variant: BtnVariant,
    size: BtnSize,
    vtable: *const RcFnVtbl,
    allocate: impl FnOnce() -> Option<*mut RcInner>,
    disabled: bool,
) -> Option<RawButton> {
    let sym = SYMBOLS.get()?;
    let capability = if disabled
        || matches!(
            variant,
            BtnVariant::CriticalPrimary | BtnVariant::CriticalSecondary
        ) {
        Some(sym.compact_button.as_ref()?)
    } else {
        None
    };
    if matches!(variant, BtnVariant::CriticalSecondary)
        && capability?.critical_secondary != variant as u8
    {
        return None;
    }
    if matches!(variant, BtnVariant::CriticalPrimary)
        && capability?.critical_primary != variant as u8
    {
        return None;
    }
    let disabled_field = if disabled {
        Some(capability?.disabled?)
    } else {
        None
    };
    let payload = if disabled {
        ptr::null_mut()
    } else {
        allocate()?
    };
    let mut button = new_button(
        sym,
        id,
        SharedString::from_str(label),
        variant,
        size,
        vtable,
        payload,
    );
    if let Some(field) = disabled_field {
        button.put(field, 1u8);
    }
    Some(button)
}
/// Never intern a private label, including on allocation failure.
/// # Safety
/// The allocation and vtable must satisfy the native Button callback ABI.
pub(crate) unsafe fn private_secondary_button(
    id: &'static str,
    label: &str,
    vtable: *const RcFnVtbl,
    allocate: impl FnOnce() -> Option<*mut RcInner>,
) -> Option<RawButton> {
    let sym = SYMBOLS.get()?;
    let payload = allocate()?;
    // Once allocated the Rc must be transferred to the Button on every path.
    let owned = SharedString::owned(label).unwrap_or_else(|| SharedString::from_static("…"));
    Some(new_button(
        sym,
        id,
        owned,
        BtnVariant::Secondary,
        BtnSize::Small,
        vtable,
        payload,
    ))
}

pub fn push_raw_button(mut parent: RawDiv, mut button: RawButton) -> RawDiv {
    let Some(sym) = SYMBOLS.get() else {
        return parent;
    };
    let mut out = RawDiv::zeroed();
    // SAFETY: transfers both initialized native values into the host's widget builder.
    unsafe { (sym.div_child_button)(&raw mut out, &raw mut parent, &raw mut button) };
    out
}

/// Native whitespace-preserving preview with wrapping and a bounded vertical scroll area.
/// `id` must be stable across renders; no fixed height is imposed on short previews.
pub fn preformatted_scroll_text(id: &str, text: &str, max_height: f32) -> Option<RawDiv> {
    if !crate::native_controls::draft_text_available()
        || !max_height.is_finite()
        || max_height <= 0.0
    {
        return None;
    }
    let owner = crate::message_events::current_div_owner()?;
    // SAFETY: private_label returned a complete native Div on this UI
    // thread. Retain its drop guard until both fallible operations succeed.
    let mut preview = unsafe { owner.from_constructed(private_label(text, 14.0)?) };
    let div = unsafe { preview.as_mut() };
    if !crate::input::identify_div_in_place(div, id) {
        return None;
    }
    let mut supported = false;
    style_div(div, |style| {
        style.length(style.at.size[0], W_FULL);
        style.length(style.at.min_size[0], gpui_px(0.0));
        supported = crate::native_controls::preformatted_scroll(style, max_height);
    });
    supported.then(|| preview.into_raw())
}

pub fn plugin_preference(id: &str) -> embercord_core::Preference {
    crate::config::preference(id)
}

/// Commit a menu edit through the same writer and publication as the settings
/// panel. Never include a pending panel edit or replace a newer publication.
pub(crate) fn save_pin_categories(
    captured: &std::sync::Arc<Profile>,
    pins: &embercord_features::pin_dms::PinDms<String>,
    session: &embercord_features::pin_dms::Session,
    before: &[embercord_features::pin_dms::Category],
) -> bool {
    save_pin_edit(captured, |pending| {
        crate::pin_dms::stage_categories(pending, pins, session, before) == Ok(true)
    })
}

pub(crate) fn save_pin_section(captured: &std::sync::Arc<Profile>, collapsed: bool) -> bool {
    use embercord_features::pin_dms::settings::{self, OptionEdit};
    save_pin_edit(captured, |pending| {
        let pref = pending.preference_or_insert(crate::pin_dms::ID, false);
        settings::read_options(&pref.settings)
            .is_ok_and(|o| o.can_collapse_dm_section && o.dm_section_collapsed != collapsed)
            && settings::write_option(
                &mut pref.settings,
                OptionEdit::DmSectionCollapsed(collapsed),
            )
    })
}

fn save_pin_edit(
    captured: &std::sync::Arc<Profile>,
    edit: impl FnOnce(&mut Profile) -> bool,
) -> bool {
    let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    if !app.writable
        || !crate::config::active_profile(crate::pin_dms::ID)
            .is_some_and(|profile| std::sync::Arc::ptr_eq(&profile, captured))
        || app.committed_profile != **captured
        || app.profile != app.committed_profile
    {
        return false;
    }
    let mut pending = app.committed_profile.clone();
    pending.preference_or_insert(
        crate::pin_dms::ID,
        crate::config::default_enabled(crate::pin_dms::ID),
    );
    if !edit(&mut pending) {
        return false;
    }
    app.profile = pending;
    app.save()
}

pub fn set_plugin_setting(id: &str, key: &str, value: serde_json::Value) -> bool {
    try_set_plugin_setting(id, key, value).is_ok()
}

pub(crate) fn try_set_plugin_setting(
    id: &str,
    key: &str,
    value: serde_json::Value,
) -> Result<(), &'static str> {
    let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    if !app.writable {
        return Err("Saving is disabled to protect your settings.");
    }
    app.profile
        .preference_or_insert(id, crate::config::default_enabled(id))
        .settings
        .insert(key.to_owned(), value);
    app.try_save()?;
    let profile = app.profile.clone();
    drop(app);
    synchronize_native(&profile);
    Ok(())
}

/// Commit one source-format visibility leaf, preserving sibling and unknown object fields.
/// Non-object imported ancestors are retained rather than overwritten. App::save publishes only
/// after the disk commit and restores the previous profile on failure.
pub(crate) fn set_chat_button_visible(id: &str, enabled: bool) -> bool {
    use serde_json::{Map, Value};
    let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    if !app.writable {
        return false;
    }
    let mut ui = app
        .profile
        .platform
        .settings()
        .get("uiElements")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let Some(ui_object) = ui.as_object_mut() else {
        return false;
    };
    let buttons = ui_object
        .entry("chatBarButtons")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(buttons) = buttons.as_object_mut() else {
        return false;
    };
    let button = buttons
        .entry(id)
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(button) = button.as_object_mut() else {
        return false;
    };
    if button.get("enabled").and_then(Value::as_bool) == Some(enabled) {
        return true;
    }
    button.insert("enabled".into(), enabled.into());
    app.profile
        .platform
        .settings_mut()
        .insert("uiElements".into(), ui);
    app.save()
}

fn synchronize_native(profile: &Profile) {
    if let Err(error) = crate::custom_plugins::sync(profile) {
        APP.lock().unwrap_or_else(PoisonError::into_inner).notice = error;
    }
}

pub fn raw_switch_row(
    id: &str,
    label: &str,
    description: Option<&str>,
    checked: bool,
    vtable: *const RcFnVtbl,
    token: u64,
) -> Option<RawDiv> {
    raw_switch_row_state(id, label, description, checked, false, vtable, token)
}

pub fn raw_switch_row_state(
    id: &str,
    label: &str,
    description: Option<&str>,
    checked: bool,
    disabled: bool,
    vtable: *const RcFnVtbl,
    token: u64,
) -> Option<RawDiv> {
    let sym = SYMBOLS.get()?;
    let at = &sym.layout.switch;
    let stable_id = intern(id);
    let mut switch = RawSwitch::zeroed();
    // SAFETY: constructs the located native switch into a validated-size buffer.
    unsafe {
        (sym.switch_new)(
            &raw mut switch,
            stable_id.as_ptr(),
            stable_id.len(),
            u8::from(checked),
        )
    };
    switch = switch_text(sym, switch, label);
    compact_switch_control(sym, &mut switch, label, description);
    if let Some(state) = sym.switch_state {
        switch.put(state.disabled, u8::from(disabled));
    }
    if !disabled {
        switch.put(at.on_change, alloc_rc_u64(token)?);
        switch.put(at.on_change + 8, vtable);
    }
    Some(Builder { sym }.finish_switch(switch, description))
}
