use super::*;
use std::cell::Cell;

const STILL: SelectedStill = SelectedStill {
    window: 10,
    viewer_key: 20,
    viewer_map: 30,
    items: 40,
    count: 3,
    selection: 1,
    generation: NonZeroU64::MIN,
};
const SOURCE: &str = "https://proxy.example.invalid/attachments/10/20/still.png?hm=synthetic";
const ACTIVE: Handoff = Handoff {
    enabled_at_startup: true,
};

fn input(surface: Surface) -> ImageSource<'static> {
    ImageSource {
        surface,
        src: SOURCE,
        width: 4000,
        height: 2400,
        content_type: Some("image/png"),
        mosaic_style_alt: None,
        freeze: false,
    }
}

#[derive(Default)]
struct RecordingLoader(Vec<String>);

impl RecordingLoader {
    fn record(&mut self, candidate: &str) {
        self.0.push(candidate.to_owned());
    }
}

#[test]
fn viewer_checks_current_selected_still_at_the_recording_handoff() {
    let source = input(Surface::Viewer);
    let mut loader = RecordingLoader::default();
    let step = Cell::new(0);
    assert!(ACTIVE.record_with(
        Route::Viewer(STILL),
        source,
        || {
            assert_eq!(step.replace(1), 0);
            Some(false)
        },
        || {
            assert_eq!(step.replace(2), 1);
            Some(Route::Viewer(STILL))
        },
        |candidate| {
            assert_eq!(step.replace(3), 2);
            loader.record(candidate);
        },
    ));
    assert_eq!(
        loader.0,
        ["https://cdn.discordapp.com/attachments/10/20/still.png?hm=synthetic&animated=true"]
    );
}

#[test]
fn close_selection_change_and_reopen_cannot_replay_an_old_viewer_choice() {
    let mut loader = RecordingLoader::default();
    let reopened = SelectedStill {
        generation: NonZeroU64::new(2).unwrap(),
        ..STILL
    };
    for current in [
        None,
        Some(SelectedStill {
            selection: 2,
            ..STILL
        }),
        Some(SelectedStill { items: 41, ..STILL }),
        Some(SelectedStill { count: 4, ..STILL }),
        Some(SelectedStill {
            viewer_key: 21,
            ..STILL
        }),
        Some(SelectedStill {
            viewer_map: 31,
            ..STILL
        }),
        Some(SelectedStill {
            window: 11,
            ..STILL
        }),
        Some(reopened),
    ] {
        assert!(!ACTIVE.record_with(
            Route::Viewer(STILL),
            input(Surface::Viewer),
            || Some(false),
            || current.map(Route::Viewer),
            |candidate| loader.record(candidate),
        ));
    }
    assert!(loader.0.is_empty());

    assert!(ACTIVE.record_with(
        Route::Viewer(reopened),
        input(Surface::Viewer),
        || Some(false),
        || Some(Route::Viewer(reopened)),
        |candidate| loader.record(candidate),
    ));
    assert_eq!(loader.0.len(), 1);
}

#[test]
fn chat_rereads_the_committed_option_for_resize_and_original_routes() {
    let mut loader = RecordingLoader::default();
    let committed = Cell::new(false);
    let route = Route::Chat(ChatAttachment {
        message: MessageKey::new(10, 21).unwrap(),
        attachment: NonZeroU64::new(20).unwrap(),
        generation: NonZeroU64::MIN,
    });
    for original in [false, true, false] {
        committed.set(original);
        assert!(ACTIVE.record_with(
            route,
            input(Surface::Chat),
            || Some(committed.get()),
            || Some(route),
            |candidate| loader.record(candidate),
        ));
    }
    assert_eq!(
        loader.0,
        [
            "https://proxy.example.invalid/attachments/10/20/still.png?hm=synthetic&animated=true&width=2000&height=1200",
            "https://cdn.discordapp.com/attachments/10/20/still.png?hm=synthetic&animated=true",
            "https://proxy.example.invalid/attachments/10/20/still.png?hm=synthetic&animated=true&width=2000&height=1200",
        ]
    );
}

#[test]
fn startup_disabled_or_unavailable_committed_options_leave_stock_in_charge() {
    let disabled = Handoff {
        enabled_at_startup: false,
    };
    assert!(!disabled.record_with(
        Route::Viewer(STILL),
        input(Surface::Viewer),
        || panic!("a process started disabled never consults live options"),
        || panic!("a process started disabled never consults the viewer"),
        |_| panic!("a process started disabled never records a candidate"),
    ));

    assert!(!ACTIVE.record_with(
        Route::Viewer(STILL),
        input(Surface::Viewer),
        || None,
        || panic!("no candidate without committed options"),
        |_| panic!("no candidate without committed options"),
    ));
}

#[test]
fn wrong_surface_or_ineligible_source_never_reaches_the_recorder() {
    assert!(!ACTIVE.record_with(
        Route::Viewer(STILL),
        input(Surface::Chat),
        || panic!("a mismatched surface has no option lookup"),
        || panic!("a mismatched surface has no viewer lookup"),
        |_| panic!("a mismatched surface has no candidate"),
    ));
    let video = ImageSource {
        content_type: Some("video/webm"),
        ..input(Surface::Viewer)
    };
    assert!(!ACTIVE.record_with(
        Route::Viewer(STILL),
        video,
        || Some(true),
        || panic!("ineligible media has no candidate to verify"),
        |_| panic!("ineligible media has no candidate"),
    ));
}

#[test]
fn committed_option_uses_source_condition_and_defaults_off() {
    assert!(!original_in_chat(None));
    let mut preference = Preference::default();
    assert!(!original_in_chat(Some(&preference)));
    for (value, expected) in [
        (true.into(), true),
        (false.into(), false),
        (0.into(), false),
        ("".into(), false),
        ("false".into(), true),
        ("true".into(), true),
    ] {
        preference.settings.insert(ORIGINAL_IN_CHAT.into(), value);
        assert_eq!(original_in_chat(Some(&preference)), expected);
    }
}

#[test]
fn matching_invalid_viewer_identities_cannot_authorize_a_candidate() {
    for invalid in [
        SelectedStill { window: 0, ..STILL },
        SelectedStill {
            viewer_key: 0,
            ..STILL
        },
        SelectedStill {
            viewer_map: 0,
            ..STILL
        },
        SelectedStill { items: 0, ..STILL },
        SelectedStill {
            selection: STILL.count,
            ..STILL
        },
        SelectedStill { count: 0, ..STILL },
    ] {
        assert!(!ACTIVE.record_with(
            Route::Viewer(invalid),
            input(Surface::Viewer),
            || Some(false),
            || Some(Route::Viewer(invalid)),
            |_| panic!("incomplete selection reached the loader"),
        ));
    }
}
