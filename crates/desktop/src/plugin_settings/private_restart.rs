//! Exercise the real settings writer and startup snapshots in two test processes.
//! No parent environment, native client, or personal profile is changed.
#[cfg(feature = "native-development-hooks")]
use super::*;
use std::{env, fs, path::PathBuf, process::Command, time::SystemTime};

const ROOT: &str = "EMBERCORD_PRIVATE_RESTART_TEST_ROOT";
const PHASE: &str = "EMBERCORD_PRIVATE_RESTART_TEST_PHASE";

pub(crate) fn isolated(test: &str, run: impl FnOnce(bool)) {
    if let Some(path) = env::var_os(ROOT) {
        let root = PathBuf::from(path);
        assert_eq!(root.parent(), Some(env::temp_dir().as_path()));
        assert!(
            root.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("embercord-restart-")
        );
        assert_eq!(
            embercord_core::data_directory().unwrap(),
            root.join("Embercord")
        );
        assert_eq!(fs::read_to_string(root.join("test")).unwrap(), test);
        let phase = env::var(PHASE).unwrap();
        assert!(matches!(phase.as_str(), "first" | "restart"));
        run(phase == "restart");
        fs::write(root.join(phase), b"ok").unwrap();
        return;
    }

    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = env::temp_dir().join(format!("embercord-restart-{}-{nonce}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::write(root.join("test"), test).unwrap();
    for phase in ["first", "restart"] {
        let output = Command::new(env::current_exe().unwrap())
            // The caller already selected this exact test. An opt-in signed
            // file test must also run in its private restart processes.
            .args(["--exact", test, "--include-ignored", "--test-threads=1"])
            .env(ROOT, &root)
            .env(PHASE, phase)
            .env("APPDATA", &root)
            .output()
            .unwrap();
        if !output.status.success() || !root.join(phase).is_file() {
            fs::remove_dir_all(&root).unwrap();
            panic!(
                "private {phase} check: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    fs::remove_dir_all(root).unwrap();
}

#[cfg(feature = "native-development-hooks")]
fn option_token(key: &str) -> u64 {
    let state = STATE.lock().unwrap();
    let state = state.as_ref().unwrap();
    let index = state
        .plugin
        .options
        .iter()
        .position(|option| option.key == key)
        .unwrap();
    token(state.generation, index)
}

/// Exercise the same three callbacks used by the settings panel, with no live
/// Window or App. The switch callback reads only the captured token.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn change_logger_options() {
    open("MessageLogger");
    select_changed(option_token("deleteStyle"), r#""overlay""#);
    text_changed(option_token("ignoreChannels"), "31,33");
    let current_token = option_token("collapseDeleted");
    report(current_token ^ (1 << 32), None, true);
    report(current_token, Some("Test failure"), true);
    assert!(modal::toast_text().is_none());
    for (name, checked) in [
        ("inlineEdits", false),
        ("ignoreSelf", true),
        ("collapseDeleted", true),
        ("logDeletedAttachments", false),
    ] {
        let capture = option_token(name);
        // SAFETY: local token is live throughout. This callback ignores both native pointers.
        unsafe {
            switched(
                &capture,
                u8::from(checked),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
    }
    let closed_token = option_token("deleteStyle");
    {
        let state = STATE.lock().unwrap();
        let current = state.as_ref().unwrap();
        assert!(current.errors.is_empty());
        assert_eq!(
            modal::toast_text().as_deref(),
            Some("Saved. Restart once the plugin is available.")
        );
    }
    modal::close();
    select_changed(closed_token, r#""text""#);
}

#[cfg(feature = "native-development-hooks")]
#[test]
fn game_activity_location_follows_toolbox_without_losing_the_saved_choice() {
    use crate::{backup_files::Completion, config};
    use embercord_core::{Profile, backups::capture_import_revision};

    const ID: &str = "GameActivityToggle";
    isolated(
        "plugin_settings::private_restart::game_activity_location_follows_toolbox_without_losing_the_saved_choice",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            if !restarted {
                let mut seed = Profile::default();
                seed.preference_or_insert("VencordToolbox", false);
                let prefs = seed.preference_or_insert(ID, false);
                prefs.settings.insert("location".into(), "TOOLBOX".into());
                prefs.settings.insert("oldIcon".into(), true.into());
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
            }
            open(ID);
            let plugin = gpui::catalog_plugin(ID).unwrap();
            let visible = |key: &str| {
                let option = plugin.options.iter().find(|o| o.key == key).unwrap();
                visible_option(ID, option)
            };
            let set_toolbox = |enabled| {
                let revision = capture_import_revision(&config::snapshot(), &path).unwrap();
                gpui::finish_backup(Completion::Import {
                    profile_path: path.clone(),
                    revision,
                    bytes: serde_json::to_vec(&serde_json::json!({
                        "plugins": { "VencordToolbox": { "enabled": enabled } }
                    }))
                    .unwrap(),
                });
            };
            let current = || config::snapshot().plugins[ID].settings["location"].clone();
            let token = option_token("location");
            assert!(visible("oldIcon"));
            assert!(!visible("location"));
            assert_eq!(current(), if restarted { "PANEL" } else { "TOOLBOX" });
            if !restarted {
                set_toolbox(true);
                assert!(visible("location"));
                select_changed(token, r#""PANEL""#);
                assert_eq!(current(), "PANEL");
                set_toolbox(false);
                assert!(!visible("location"));
            }
            let saved = fs::read(&path).unwrap();
            select_changed(token, r#""TOOLBOX""#);
            assert_eq!(fs::read(&path).unwrap(), saved);
            assert_eq!(current(), "PANEL");
            assert!(visible("oldIcon"));
            assert_eq!(config::snapshot().plugins[ID].settings["oldIcon"], true);
            assert!(!config::effective_enable_snapshot().enabled(ID));
            if restarted {
                set_toolbox(true);
                assert!(visible("location"));
                assert_eq!(current(), "PANEL");
            }
            modal::close();
        },
    );
}

#[cfg(feature = "native-development-hooks")]
#[test]
fn settings_position_follows_only_committed_imports_and_survives_restart() {
    use crate::{
        backup_files::Completion,
        config,
        sidebar::{self, Position},
    };
    use embercord_core::{
        Profile,
        backups::{ExportScope, capture_import_revision, export_bytes},
    };

    isolated(
        "plugin_settings::private_restart::settings_position_follows_only_committed_imports_and_survives_restart",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            if !restarted {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                Profile::default().save(&path).unwrap();
                gpui::sync_settings_position();
                assert_eq!(sidebar::position(), Position::AboveNitro);
                let revision = || capture_import_revision(&config::snapshot(), &path).unwrap();
                let import = |revision, bytes| {
                    gpui::finish_backup(Completion::Import {
                        profile_path: path.clone(),
                        revision,
                        bytes,
                    })
                };
                let stale = revision();
                open("Settings");
                let token = option_token("settingsLocation");
                for (location, expected) in [
                    ("top", Position::Top),
                    ("aboveNitro", Position::AboveNitro),
                    ("belowNitro", Position::BelowNitro),
                    ("aboveActivity", Position::AboveActivity),
                    ("belowActivity", Position::BelowActivity),
                    ("bottom", Position::Bottom),
                ] {
                    select_changed(token, &format!(r#""{location}""#));
                    assert_eq!(sidebar::position(), expected);
                }
                modal::close();
                let saved = fs::read(&path).unwrap();
                let source =
                    br#"{"plugins":{"Settings":{"enabled":true,"settingsLocation":"future"}}}"#;
                import(stale, source.to_vec());
                assert_eq!(sidebar::position(), Position::Bottom);
                assert_eq!(fs::read(&path).unwrap(), saved);
                import(revision(), source.to_vec());
                assert_eq!(sidebar::position(), Position::Top);
                assert_eq!(
                    config::snapshot().plugins["Settings"].settings["settingsLocation"],
                    "future"
                );
                let private =
                    |profile: &Profile| export_bytes(profile, ExportScope::PrivateSettings).unwrap();
                import(revision(), private(&Profile::default()));
                assert_eq!(sidebar::position(), Position::AboveNitro);
                let mut restored = Profile::default();
                restored
                    .preference_or_insert("Settings", true)
                    .settings
                    .insert("settingsLocation".into(), "belowActivity".into());
                import(revision(), private(&restored));
            } else {
                gpui::sync_settings_position();
            }
            assert_eq!(sidebar::position(), Position::BelowActivity);
            assert_eq!(*config::snapshot(), Profile::load_existing(&path).unwrap());
        },
    );
}

#[cfg(feature = "native-development-hooks")]
#[test]
fn fractional_slider_preserves_the_next_setting_and_exact_restart_value() {
    use embercord_core::{Profile, backups::capture_import_revision};
    isolated(
        "plugin_settings::private_restart::fractional_slider_preserves_the_next_setting_and_exact_restart_value",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            let size = 369.7_f32;
            if !restarted {
                let mut seed = Profile::default();
                let zoom = seed.preference_or_insert("ImageZoom", false);
                zoom.settings.insert("saveZoomValues".into(), false.into());
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
                open("ImageZoom");
                let token = option_token("size");
                slider_changed(token, size);
                let saved = crate::config::policy_snapshot().unwrap();
                let disk = Profile::load_existing(&path).unwrap();
                let read = |profile: &Profile| {
                    profile.plugins["ImageZoom"].settings["size"]
                        .as_f64()
                        .unwrap()
                };
                assert_eq!(read(&saved), f64::from(size));
                assert_eq!(read(&disk), read(&saved));
                capture_import_revision(&saved, &path).unwrap();
                slider_changed(token, size + 0.1);
                let square = option_token("square");
                // SAFETY: the switch reads the live token only.
                unsafe { switched(&square, 1, ptr::null_mut(), ptr::null_mut()) };
                assert!(STATE.lock().unwrap().as_ref().unwrap().errors.is_empty());
                modal::close();
                slider_changed(token, 100.);
            }
            let current = crate::config::policy_snapshot().unwrap();
            let values = &current.plugins["ImageZoom"].settings;
            assert_eq!(values["size"].as_f64(), Some(f64::from(size + 0.1)));
            assert_eq!(values["saveZoomValues"], false);
            assert_eq!(values["square"], true);
            assert_eq!(*current, Profile::load_existing(&path).unwrap());
        },
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn valid_reply_startup_follows_the_saved_switch() {
    use crate::{config, valid_reply::native};
    use embercord_core::{Profile, backups::commit_preference_change};
    use embercord_features::valid_reply::ID;
    isolated(
        "plugin_settings::private_restart::valid_reply_startup_follows_the_saved_switch",
        |restarted| {
            let path = embercord_core::data_directory().unwrap().join("profile.json");
            if !restarted {
                let mut seed = Profile::default();
                seed.preference_or_insert(ID, false);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
            }
            assert_eq!(native::requested(), restarted && cfg!(feature = "native-development-hooks"));
            let mut committed = Profile::load_existing(&path).unwrap();
            let mut changed = committed.clone();
            changed.plugins.get_mut(ID).unwrap().requested_enabled = !restarted;
            commit_preference_change(&mut changed, &mut committed, &path).unwrap();
            config::publish(committed);
            assert_eq!(native::requested(), !restarted && cfg!(feature = "native-development-hooks"));
            assert_eq!(Profile::load_existing(&path).unwrap().plugins[ID].requested_enabled, !restarted);
            assert!(native::notice(false).is_none());
            assert_eq!(native::notice(true), Some("Restart Phoenix to apply this change."));
        },
    );
}

#[cfg(feature = "native-development-hooks")]
#[test]
fn fix_images_quality_saved_switch_reaches_the_handoff_across_restart() {
    use crate::{
        config,
        fix_images_quality::{ChatAttachment, Handoff, Route, SelectedStill},
    };
    use embercord_core::{Profile, backups::commit_preference_change};
    use embercord_features::{
        fix_images_quality::{ImageSource, Surface},
        message_logger::MessageKey,
    };
    use std::num::NonZeroU64;

    const ID: &str = "FixImagesQuality";
    const OPTION: &str = "originalImagesInChat";
    const SOURCE: &str = "https://proxy.example.invalid/attachments/42/7/photo.png?hm=fixture";
    const RESIZED: &str = "https://proxy.example.invalid/attachments/42/7/photo.png?hm=fixture&animated=true&width=2000&height=1200";
    const ORIGINAL: &str =
        "https://cdn.discordapp.com/attachments/42/7/photo.png?hm=fixture&animated=true";
    const STILL: SelectedStill = SelectedStill {
        window: 10,
        viewer_key: 20,
        viewer_map: 30,
        items: 40,
        count: 1,
        selection: 0,
        generation: NonZeroU64::MIN,
    };

    let chat_attachment = ChatAttachment {
        message: MessageKey::new(42, 17).unwrap(),
        attachment: NonZeroU64::new(7).unwrap(),
        generation: NonZeroU64::MIN,
    };
    let input = |surface| ImageSource {
        surface,
        src: SOURCE,
        width: 3000,
        height: 1800,
        content_type: Some("image/png"),
        mosaic_style_alt: None,
        freeze: false,
    };
    let check = |handoff: &Handoff, chat: Option<&str>, viewer: Option<&str>| {
        for (route, surface, expected) in [
            (Route::Chat(chat_attachment), Surface::Chat, chat),
            (Route::Viewer(STILL), Surface::Viewer, viewer),
        ] {
            let mut recorded = None;
            let handled = handoff.record_candidate(
                route,
                input(surface),
                || {
                    assert!(expected.is_some(), "disabled handoff checked ownership");
                    Some(route)
                },
                |candidate| recorded = Some(candidate.to_owned()),
            );
            assert_eq!(handled, expected.is_some(), "{surface:?}");
            assert_eq!(recorded.as_deref(), expected, "{surface:?}");
        }
    };

    isolated(
        "plugin_settings::private_restart::fix_images_quality_saved_switch_reaches_the_handoff_across_restart",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            if !restarted {
                let mut seed = Profile::default();
                seed.preference_or_insert(ID, true);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
            }
            let started = Handoff::at_startup();
            if restarted {
                check(&started, Some(ORIGINAL), Some(ORIGINAL));
                let reopened = Route::Chat(ChatAttachment {
                    generation: NonZeroU64::new(2).unwrap(),
                    ..chat_attachment
                });
                for current in [
                    None,
                    Some(Route::Chat(ChatAttachment {
                        message: MessageKey::new(42, 18).unwrap(),
                        ..chat_attachment
                    })),
                    Some(Route::Chat(ChatAttachment {
                        message: MessageKey::new(43, 17).unwrap(),
                        ..chat_attachment
                    })),
                    Some(Route::Chat(ChatAttachment {
                        attachment: NonZeroU64::new(8).unwrap(),
                        ..chat_attachment
                    })),
                    Some(reopened),
                    Some(Route::Viewer(STILL)),
                ] {
                    assert!(!started.record_candidate(
                        Route::Chat(chat_attachment),
                        input(Surface::Chat),
                        || current,
                        |_| panic!("retired chat lookup reached the recorder"),
                    ));
                }
                let mut recorded = None;
                assert!(started.record_candidate(
                    reopened,
                    input(Surface::Chat),
                    || Some(reopened),
                    |candidate| recorded = Some(candidate.to_owned()),
                ));
                assert_eq!(recorded.as_deref(), Some(ORIGINAL));

                let mut committed = config::active_profile(ID).unwrap().as_ref().clone();
                let mut disabled = committed.clone();
                disabled.plugins.get_mut(ID).unwrap().requested_enabled = false;
                commit_preference_change(&mut disabled, &mut committed, &path).unwrap();
                config::publish(committed);
                assert!(config::active_profile(ID).is_none());
                check(&Handoff::at_startup(), None, None);
                // A running handoff retains its startup admission until restart.
                check(&started, Some(ORIGINAL), Some(ORIGINAL));
                return;
            }

            check(&started, Some(RESIZED), Some(ORIGINAL));
            open(ID);
            let capture = option_token(OPTION);
            let switch = |checked| {
                // SAFETY: this switch reads only the captured token.
                unsafe {
                    switched(
                        &capture,
                        u8::from(checked),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                };
            };
            let last_error = || {
                STATE
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .errors
                    .get(&(capture as u32 as usize))
                    .cloned()
            };
            // Hold the real writer's lock in this disposable profile. A busy save
            // must be retryable without closing the panel or publishing a change.
            let lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path.with_file_name(".profile.json.embercord-lock"))
                .unwrap();
            lock.try_lock().unwrap();
            let before = fs::read(&path).unwrap();
            switch(true);
            assert_eq!(
                last_error().as_deref(),
                Some("Settings are in use. Wait a moment and try again.")
            );
            assert_eq!(fs::read(&path).unwrap(), before);
            check(&started, Some(RESIZED), Some(ORIGINAL));
            drop(lock);
            switch(true);
            assert_eq!(last_error(), None);
            check(&started, Some(ORIGINAL), Some(ORIGINAL));
            let published = config::active_profile(ID).unwrap();
            assert_eq!(*published, Profile::load_existing(&path).unwrap());

            // A second writer advances the file before the settings owner submits again.
            let mut other_committed = published.as_ref().clone();
            let mut other_pending = other_committed.clone();
            other_pending.extra.insert("testWriter".into(), true.into());
            commit_preference_change(&mut other_pending, &mut other_committed, &path).unwrap();
            switch(false);
            assert_eq!(
                last_error().as_deref(),
                Some(
                    "Settings changed elsewhere. Restart Discord to load them before trying again."
                )
            );
            assert_eq!(*config::active_profile(ID).unwrap(), *published);
            assert_eq!(Profile::load_existing(&path).unwrap(), other_committed);
            check(&started, Some(ORIGINAL), Some(ORIGINAL));
            modal::close();
        },
    );
}
