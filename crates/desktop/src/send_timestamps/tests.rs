use super::*;
use crate::composer_service::Inserted;
use embercord_features::send_timestamps::Format;
use std::ops::Range;

const PANEL: u64 = 7;
const GENERATION: u64 = 8;
const OPENING: DispatchTicket = DispatchTicket {
    frame: 10,
    workspace: [11, 12],
    receiver: [13, 14],
    channel: 15,
};
const PREVIEW_MS: i64 = 1_774_782_000_000;
const ORIGINAL: &str = "before selected!";
const MARKUP: &str = "<t:1774782000:t> ";

#[test]
fn disconnected_listener_tracks_private_settings_and_detaches_on_stop() {
    use crate::{
        config, gpui, message_events::parsed::ParsedSend, plugin_settings::private_restart,
    };
    use embercord_core::{Profile, backups::commit_preference_change};
    use embercord_features::send_timestamps::{ID, REPLACE_CONTENTS_KEY};
    use std::num::NonZeroU64;

    const PARSED: &str = "`9:00` / <t:5:t>";
    let record = |listeners: &ContentListeners, profile: &Profile| {
        let message = ParsedSend {
            channel: NonZeroU64::MIN,
            content: PARSED.into(),
            rest: "unparsed draft",
        };
        let recorded = listeners.apply(profile, message);
        assert_eq!(recorded.channel, NonZeroU64::MIN);
        assert_eq!(recorded.rest, "unparsed draft");
        recorded.content
    };
    let assert_replaced = |listeners: &ContentListeners, profile: &Profile| {
        let replaced = record(listeners, profile);
        assert!(replaced.starts_with("<t:") && replaced.ends_with(":t> / <t:5:t>"));
    };

    private_restart::isolated(
        "send_timestamps::tests::disconnected_listener_tracks_private_settings_and_detaches_on_stop",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            if !restarted {
                let mut seed = Profile::default();
                seed.preference_or_insert(ID, true);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
            }
            assert!(!config::default_enabled(ID));
            assert!(crate::composer_ui::global_button_visible(ID));
            let started = config::active_profile(ID).unwrap();
            let saved_option = started.plugins[ID].settings.get(REPLACE_CONTENTS_KEY);
            assert_eq!(
                saved_option.and_then(serde_json::Value::as_bool),
                restarted.then_some(false)
            );
            assert!(panel::composer_profile_enabled());

            let mut listeners = ContentListeners::default();
            assert_eq!(record(&listeners, &started), PARSED);
            set_pre_send_active(&mut listeners, config::active_profile(ID).is_some());

            if !restarted {
                assert_replaced(&listeners, &started);
                assert!(gpui::set_plugin_setting(
                    ID,
                    REPLACE_CONTENTS_KEY,
                    false.into()
                ));
                let committed = config::active_profile(ID).unwrap();
                assert_eq!(record(&listeners, &committed), PARSED);
                assert!(panel::composer_profile_enabled());
                assert_eq!(Profile::load_existing(&path).unwrap(), *committed);
                return;
            }

            assert_eq!(record(&listeners, &started), PARSED);
            assert!(gpui::set_plugin_setting(
                ID,
                REPLACE_CONTENTS_KEY,
                true.into()
            ));
            let enabled = config::active_profile(ID).unwrap();
            assert_replaced(&listeners, &enabled);
            assert!(panel::composer_profile_enabled());
            assert_eq!(Profile::load_existing(&path).unwrap(), *enabled);

            // Exercise the same private commit/publication used by the plugin switch without
            // opening Settings or running a native callback.
            let mut committed = (*enabled).clone();
            let mut pending = committed.clone();
            pending.plugins.get_mut(ID).unwrap().requested_enabled = false;
            commit_preference_change(&mut pending, &mut committed, &path).unwrap();
            config::publish(committed);
            assert!(config::active_profile(ID).is_none());
            assert!(!panel::composer_profile_enabled());
            set_pre_send_active(&mut listeners, config::active_profile(ID).is_some());
            // The previously enabled snapshot still has replacement on, which distinguishes
            // listener removal from skipping replacement when reading a newer preference.
            assert_eq!(record(&listeners, &enabled), PARSED);
            let disabled = config::snapshot();
            assert!(!disabled.plugins[ID].requested_enabled);
            assert_eq!(disabled.plugins[ID].settings[REPLACE_CONTENTS_KEY], true);
            assert_eq!(record(&listeners, &disabled), PARSED);
            assert_eq!(Profile::load_existing(&path).unwrap(), *disabled);
        },
    );
}

#[test]
fn normal_dispatch_tracks_plugin_visibility_and_committed_options_across_restart() {
    use crate::{
        composer_ui, config, gpui, message_events::parsed, plugin_settings::private_restart,
    };
    use embercord_core::{Profile, backups::commit_preference_change};
    use embercord_features::send_timestamps::{ID, REPLACE_CONTENTS_KEY};

    const INPUT: &str = "Meet \u{2603} at `9:00` or `9:00 PM` / `25:00` / <t:5:t>.";
    let converted = || {
        let output = parsed::replacement(INPUT).unwrap();
        assert!(output.starts_with("Meet \u{2603} at <t:"));
        assert!(output.contains(":t> or <t:"));
        assert!(output.ends_with(":t> / `25:00` / <t:5:t>."));
        assert_eq!(parsed::replacement(&output), None);
    };
    private_restart::isolated(
        "send_timestamps::tests::normal_dispatch_tracks_plugin_visibility_and_committed_options_across_restart",
        |restarted| {
            let path = embercord_core::data_directory()
                .unwrap()
                .join("profile.json");
            if !restarted {
                let mut seed = Profile::default();
                seed.preference_or_insert(ID, true);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                seed.save(&path).unwrap();
            }
            composer_ui::subscribe_while(ID, panel::composer_profile_enabled, || true, |_| None)
                .unwrap();
            let button = || {
                composer_ui::registered_buttons()
                    .into_iter()
                    .find(|row| row.id == ID)
            };
            let initial = button().unwrap();
            if !restarted {
                assert_eq!(composer_ui::active_generation(ID), Some(initial.generation));
                converted();
                assert!(gpui::set_chat_button_visible(ID, false));
                assert!(!composer_ui::global_button_visible(ID));
                assert!(button().is_some());
                assert!(!initial.is_current());
                assert_eq!(composer_ui::active_generation(ID), None);
                converted();
                assert!(gpui::set_plugin_setting(
                    ID,
                    REPLACE_CONTENTS_KEY,
                    false.into()
                ));
                assert_eq!(parsed::replacement(INPUT), None);
                return;
            }

            assert!(!composer_ui::global_button_visible(ID));
            assert_eq!(parsed::replacement(INPUT), None);
            assert!(gpui::set_plugin_setting(
                ID,
                REPLACE_CONTENTS_KEY,
                true.into()
            ));
            converted();
            assert!(initial.is_current());
            assert_eq!(composer_ui::active_generation(ID), None);
            assert!(gpui::set_chat_button_visible(ID, true));
            assert!(composer_ui::global_button_visible(ID));
            let shown = button().unwrap();
            assert_eq!(composer_ui::active_generation(ID), Some(shown.generation));
            let mut committed = (*config::snapshot()).clone();
            for active in [false, true, false] {
                let mut pending = committed.clone();
                pending.plugins.get_mut(ID).unwrap().requested_enabled = active;
                commit_preference_change(&mut pending, &mut committed, &path).unwrap();
                config::publish(committed.clone());
                assert_eq!(panel::composer_profile_enabled(), active);
                assert_eq!(button().is_some(), active);
                assert_eq!(composer_ui::active_generation(ID).is_some(), active);
                assert!(!shown.is_current());
                if active {
                    converted();
                } else {
                    assert_eq!(parsed::replacement(INPUT), None);
                }
                assert_eq!(Profile::load_existing(&path).unwrap(), committed);
            }
        },
    );
}

struct InertComposer {
    current: DispatchTicket,
    generation: Option<u64>,
    panel: Option<u64>,
    focused_receiver: Option<[u32; 2]>,
    draft: String,
    selection: Range<usize>,
    writes: usize,
    closes: usize,
    disabled: bool,
    obstructed: bool,
}

impl Default for InertComposer {
    fn default() -> Self {
        Self {
            current: DispatchTicket {
                frame: OPENING.frame + 1,
                ..OPENING
            },
            generation: Some(GENERATION),
            panel: Some(PANEL),
            focused_receiver: None,
            draft: ORIGINAL.into(),
            selection: 7..15,
            writes: 0,
            closes: 0,
            disabled: false,
            obstructed: false,
        }
    }
}

impl InertComposer {
    fn close_picker(&mut self) -> bool {
        self.closes += 1;
        self.panel = None;
        self.focused_receiver = Some(OPENING.receiver);
        !self.obstructed
    }

    fn finish(&mut self, picker: PickerPanel, action: PickerAction) -> Option<Insertion> {
        picker.finish(action, self.panel, self.generation, || self.close_picker())
    }

    fn complete_draw(&mut self, insertion: Insertion) -> Option<Inserted> {
        if !insertion.scope.permits(self.current, self.generation) {
            return None;
        }
        if self.disabled {
            return Some(Inserted::Disabled);
        }
        self.draft
            .replace_range(self.selection.clone(), &insertion.text);
        self.writes += 1;
        self.focused_receiver = Some(self.current.receiver);
        Some(Inserted::Applied)
    }
}

fn picker() -> PickerPanel {
    let mut panel = PickerPanel::new(PANEL, OPENING, GENERATION).unwrap();
    panel.select_format(Format::SHORT_TIME);
    panel.set_date(PickerDate::Exact(PREVIEW_MS));
    let preview = panel.render_preview(|| panic!("fixed date")).unwrap();
    assert_eq!(preview.markup(), "<t:1774782000:t>");
    panel.displayed = Some(preview);
    panel
}

#[test]
fn insert_replaces_the_selected_word_once_and_restores_the_same_receiver() {
    let mut composer = InertComposer::default();
    let mut panel = Some(picker());
    let insert = composer
        .finish(panel.take().unwrap(), PickerAction::Insert)
        .unwrap();
    assert_eq!(insert.text, MARKUP);
    assert!(panel.take().is_none());
    assert_eq!(composer.closes, 1);
    assert_eq!(composer.panel, None);
    assert_eq!(composer.draft, ORIGINAL);
    assert_eq!(composer.writes, 0);

    composer.focused_receiver = None;
    assert_eq!(composer.complete_draw(insert), Some(Inserted::Applied));
    assert_eq!(composer.draft, "before <t:1774782000:t> !");
    assert_eq!(composer.writes, 1);
    assert_eq!(composer.focused_receiver, Some(OPENING.receiver));
}

#[test]
fn unsupported_date_revokes_a_previously_displayed_insert() {
    let mut composer = InertComposer::default();
    let mut panel = picker();
    assert!(panel.confirm_displayed_date(PickerDate::Exact(PREVIEW_MS)));
    assert!(!panel.confirm_displayed_date(PickerDate::Unsupported));
    assert!(panel.displayed.is_none());
    assert!(
        panel
            .render_preview(|| panic!("must not substitute now"))
            .is_none()
    );
    assert!(composer.finish(panel, PickerAction::Insert).is_none());
    assert_eq!(composer.closes, 0);
    assert_eq!(composer.panel, Some(PANEL));
    assert_eq!(composer.draft, ORIGINAL);
    assert_eq!(composer.writes, 0);
}

#[test]
fn clearing_an_unsupported_date_or_resolving_epoch_zero_uses_the_current_time() {
    for date in [PickerDate::Fallback, PickerDate::Exact(0)] {
        let mut composer = InertComposer::default();
        let mut panel = picker();
        panel.set_date(PickerDate::Unsupported);
        assert!(
            panel
                .render_preview(|| panic!("must not substitute now"))
                .is_none()
        );
        panel.set_date(date);
        let preview = panel.render_preview(|| 100_600).unwrap();
        assert_eq!(preview.markup(), "<t:101:t>");
        panel.displayed = Some(preview);
        let insert = composer.finish(panel, PickerAction::Insert).unwrap();
        assert_eq!(insert.text, "<t:101:t> ");
    }
}

#[test]
fn cancel_closes_only_its_picker_and_requests_no_insertion() {
    let mut composer = InertComposer::default();
    assert!(composer.finish(picker(), PickerAction::Cancel).is_none());
    assert_eq!(composer.closes, 1);
    assert_eq!(composer.focused_receiver, Some(OPENING.receiver));
    assert_eq!(composer.draft, ORIGINAL);
    assert_eq!(composer.writes, 0);
}

#[test]
fn stale_panel_disabled_plugin_or_obstructed_close_refuses_the_insert_request() {
    let mut stale = InertComposer {
        panel: Some(PANEL + 1),
        ..InertComposer::default()
    };
    assert!(stale.finish(picker(), PickerAction::Insert).is_none());
    assert_eq!(stale.closes, 0);

    let mut disabled = InertComposer {
        generation: None,
        ..InertComposer::default()
    };
    assert!(disabled.finish(picker(), PickerAction::Insert).is_none());
    assert_eq!(disabled.writes, 0);

    let mut obstructed = InertComposer {
        obstructed: true,
        ..InertComposer::default()
    };
    assert!(obstructed.finish(picker(), PickerAction::Insert).is_none());
    assert_eq!(obstructed.writes, 0);
}

#[test]
fn deferred_insert_refuses_changed_workspace_channel_model_or_registration() {
    let current = InertComposer::default().current;
    for (ticket, generation) in [
        (
            DispatchTicket {
                workspace: [11, 93],
                ..current
            },
            Some(GENERATION),
        ),
        (
            DispatchTicket {
                channel: 93,
                ..current
            },
            Some(GENERATION),
        ),
        (
            DispatchTicket {
                receiver: [13, 93],
                ..current
            },
            Some(GENERATION),
        ),
        (current, None),
        (current, Some(GENERATION + 1)),
    ] {
        let mut composer = InertComposer::default();
        let insert = composer.finish(picker(), PickerAction::Insert).unwrap();
        composer.current = ticket;
        composer.generation = generation;
        assert_eq!(composer.complete_draw(insert), None);
        assert_eq!(composer.draft, ORIGINAL);
        assert_eq!(composer.writes, 0);
    }
}

#[test]
fn readonly_current_receiver_declines_even_an_admitted_insert() {
    let mut composer = InertComposer {
        disabled: true,
        ..InertComposer::default()
    };
    let insert = composer.finish(picker(), PickerAction::Insert).unwrap();
    assert_eq!(composer.complete_draw(insert), Some(Inserted::Disabled));
    assert_eq!(composer.draft, ORIGINAL);
    assert_eq!(composer.writes, 0);
}

/// Every native piece the timestamp picker needs prepares on the signed file:
/// chat bar row, tooltip and document button, the owned-label Select, the
/// autosizing field, the modal and the main composer receiver.
#[cfg(target_arch = "x86_64")]
#[test]
#[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
fn signed_picker_prerequisites_prepare() {
    use crate::{config::StartupChecks, reference_scan::ReferenceScan};
    let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
    let image = file.image();
    let base = phoenix_sigs::desktop::gpui(image).unwrap();
    let layout = phoenix_sigs::desktop::gpui_layouts(image, &base).unwrap();
    assert!(base.div_push_any.is_some(), "AnyElement child push");
    let button = crate::button_locators::compact(image, &base, &layout.button).expect("Button");
    let glyphs = crate::button_locators::glyphs(image, &base, &layout.button, &button);
    assert!(glyphs.expect("Button glyphs").document.is_some(), "document glyph");
    let section = phoenix_sigs::desktop::settings_section(image).unwrap();
    let scan = &ReferenceScan::new(image);
    let sidebar =
        crate::sidebar_official_locators::locate_scanned(scan, section.page_offset).unwrap();
    let entity =
        crate::settings_entity_locators::locate_scanned(scan, sidebar.callback_vtable).unwrap();
    crate::fields::prepare(scan).expect("autosizing field");
    let mut controls = crate::native_controls::prepare(scan);
    let input = crate::input::prepare_scanned(scan).unwrap();
    let modal =
        crate::modal::prepare_for(scan, input.mouse(), base.div_into_any, layout.div, StartupChecks::All)
            .expect("modal");
    let menu = crate::context_menu::official::prepare_for(scan, StartupChecks::All).unwrap();
    assert!(controls.verify_label_copy(menu.label_metadata().from_utf8));
    controls.require_owned_select().expect("owned-label Select");
    let commands = crate::command_runtime::prepare_official(scan).expect("commands");
    crate::composer_ui::official::prepare(scan, commands.composer()).expect("chat bar row");
    crate::composer_ui::prepare_official_tooltip_scanned(scan, &base, &layout).expect("tooltip");
    let owner = crate::workspace_route::prepare_owner_scanned(scan).unwrap();
    crate::workspace_route::prepare_official_primary(scan, &owner, &entity)
        .expect("workspace selection");
    let click = crate::message_click_runtime::prepare_official_scanned(
        scan,
        &base,
        &layout.div,
        menu.metadata().0,
        menu.metadata().1,
    )
    .expect("message click owner");
    click
        .prepare_composer_receiver(scan, commands.composer(), modal.focus_metadata().2)
        .expect("composer receiver");
}
