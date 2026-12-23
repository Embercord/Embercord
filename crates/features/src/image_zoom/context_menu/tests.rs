use super::{super::Lens, *};

fn image_context() -> Context<'static> {
    Context {
        nav_id: NAV_ID,
        href_present: false,
        target_classes: &[],
    }
}

#[test]
fn exact_href_presence_and_emoji_tokens_exclude_the_group() {
    assert!(eligible(image_context()));
    assert!(!eligible(Context {
        nav_id: "message",
        ..image_context()
    }));
    assert!(!eligible(Context {
        href_present: true,
        ..image_context()
    }));
    assert!(!eligible(Context {
        target_classes: &["active", "emoji", "small"],
        ..image_context()
    }));
    assert!(eligible(Context {
        target_classes: &["emoji-image", "Emoji", "status_emoji"],
        ..image_context()
    }));
}

#[test]
fn controls_keep_the_source_order_bounds_and_value_renderers() {
    let mut actions = MenuActions::default();
    let menu = actions.open(image_context()).unwrap();
    let options = Options {
        save_zoom_values: false,
        square: true,
        zoom: 52.125,
        size: 1250.0,
        ..Options::default()
    };
    let controls = actions.controls(&menu, options).unwrap();
    assert_eq!(GROUP_ID, "image-zoom");
    assert_eq!(
        controls.map(|control| (control.id, control.label)),
        [
            ("vc-square", "Square Lens"),
            ("vc-nearest-neighbour", "Nearest Neighbour"),
            ("vc-zoom", "Zoom"),
            ("vc-size", "Lens Size"),
            ("vc-zoom-speed", "Zoom Speed"),
        ]
    );
    assert_eq!(
        controls.map(|control| control.input),
        [
            ControlInput::Checkbox {
                kind: Checkbox::Square,
                checked: true
            },
            ControlInput::Checkbox {
                kind: Checkbox::NearestNeighbour,
                checked: false
            },
            ControlInput::Slider {
                kind: Slider::Zoom,
                value: 52.125
            },
            ControlInput::Slider {
                kind: Slider::Size,
                value: 1250.0
            },
            ControlInput::Slider {
                kind: Slider::ZoomSpeed,
                value: 0.5
            },
        ]
    );
    assert_eq!(Slider::Zoom.bounds(), [1.0, 50.0]);
    assert_eq!(Slider::Size.bounds(), [50.0, 1000.0]);
    assert_eq!(Slider::ZoomSpeed.bounds(), [0.1, 5.0]);
    assert_eq!(Slider::Size.render_value(82.25), None);
    assert_eq!(Slider::Zoom.render_value(1.0625).as_deref(), Some("1.063x"));
    assert_eq!(
        Slider::ZoomSpeed.render_value(0.5).as_deref(),
        Some("0.500x")
    );
}

#[derive(Default)]
struct FakeClock(Duration);

impl FakeClock {
    fn at(&mut self, millis: u64) -> Duration {
        self.0 = Duration::from_millis(millis);
        self.0
    }
}

struct RecordingPreferences {
    options: Options,
    changes: Vec<PreferenceChange>,
}

impl RecordingPreferences {
    fn new() -> Self {
        Self {
            options: Options {
                save_zoom_values: false,
                ..Options::default()
            },
            changes: Vec::new(),
        }
    }

    fn save(&mut self, change: PreferenceChange) {
        self.changes.push(change);
        match change {
            PreferenceChange::Square(value) => self.options.square = value,
            PreferenceChange::NearestNeighbour(value) => self.options.nearest_neighbour = value,
            PreferenceChange::Lens(SavedValue::Zoom(value)) => self.options.zoom = value,
            PreferenceChange::Lens(SavedValue::Size(value)) => self.options.size = value,
            PreferenceChange::ZoomSpeed(value) => self.options.zoom_speed = value,
        }
    }
}

#[test]
fn sliders_save_independently_after_the_last_value_even_with_wheel_saving_off() {
    let mut clock = FakeClock::default();
    let mut preferences = RecordingPreferences::new();
    let mut actions = MenuActions::default();
    let menu = actions.open(image_context()).unwrap();
    let first = actions
        .slider_changed(&menu, Slider::Zoom, 2.25, clock.at(0))
        .unwrap();
    let size = actions
        .slider_changed(&menu, Slider::Size, 120.5, clock.at(20))
        .unwrap();
    let speed = actions
        .slider_changed(&menu, Slider::ZoomSpeed, 1.25, clock.at(30))
        .unwrap();
    let zoom = actions
        .slider_changed(&menu, Slider::Zoom, 3.125, clock.at(60))
        .unwrap();
    assert_eq!(
        [
            first.deadline(),
            size.deadline(),
            speed.deadline(),
            zoom.deadline()
        ],
        [100, 120, 130, 160].map(Duration::from_millis)
    );
    assert!(preferences.changes.is_empty());

    // An ordinary Settings change is independent of these pending writes.
    preferences.options.invert_scroll = false;
    assert_eq!(
        actions.finish_slider(&first, clock.at(100), |_| panic!("superseded zoom")),
        None::<()>
    );
    assert_eq!(
        actions.finish_slider(&size, clock.at(119), |_| panic!("early size")),
        None::<()>
    );
    assert_eq!(
        actions.finish_slider(&size, clock.at(120), |change| preferences.save(change)),
        Some(())
    );
    assert_eq!(
        actions.finish_slider(&speed, clock.at(130), |change| preferences.save(change)),
        Some(())
    );
    assert_eq!(
        actions.finish_slider(&zoom, clock.at(159), |_| panic!("early zoom")),
        None::<()>
    );
    assert_eq!(
        actions.finish_slider(&first, clock.at(160), |_| panic!("superseded zoom")),
        None::<()>
    );
    assert_eq!(
        actions.finish_slider(&zoom, clock.at(160), |change| preferences.save(change)),
        Some(())
    );
    assert_eq!(
        actions.finish_slider(&zoom, clock.at(170), |_| panic!("delivered zoom")),
        None::<()>
    );
    assert_eq!(
        preferences.changes,
        [
            PreferenceChange::Lens(SavedValue::Size(120.5)),
            PreferenceChange::ZoomSpeed(1.25),
            PreferenceChange::Lens(SavedValue::Zoom(3.125)),
        ]
    );
    assert!(!preferences.options.invert_scroll);
    assert!(!preferences.options.save_zoom_values);
    let mut lens = Lens::from_options(preferences.options).unwrap();
    assert_eq!(lens.wheel(100.0, false, preferences.options), None);
    assert_eq!(preferences.options.zoom, 3.125);
}

#[test]
fn closing_retires_input_while_stop_retires_every_pending_write() {
    let mut clock = FakeClock::default();
    let mut preferences = RecordingPreferences::new();
    let mut actions = MenuActions::default();
    let first = actions.open(image_context()).unwrap();
    let accepted = actions
        .slider_changed(&first, Slider::Zoom, 3.0, clock.at(0))
        .unwrap();
    actions.close(&first);
    assert!(actions.controls(&first, preferences.options).is_none());
    assert!(
        actions
            .slider_changed(&first, Slider::Size, 70.0, clock.at(10))
            .is_none()
    );
    let current = actions.open(image_context()).unwrap();
    actions.close(&first);
    assert!(actions.controls(&current, preferences.options).is_some());
    assert_eq!(
        actions.toggle(&first, Checkbox::Square, false, |_| panic!(
            "stale checkbox"
        )),
        None::<()>
    );
    assert_eq!(
        actions.finish_slider(&accepted, clock.at(100), |change| preferences.save(change)),
        Some(())
    );

    let retired = actions
        .slider_changed(&current, Slider::Zoom, 4.0, clock.at(105))
        .unwrap();
    actions.stop();
    assert!(actions.open(image_context()).is_none());
    assert_eq!(
        actions.finish_slider(&retired, clock.at(205), |_| panic!("stopped owner")),
        None::<()>
    );

    let mut replacement = MenuActions::default();
    replacement.open(image_context()).unwrap();
    assert!(
        replacement
            .slider_changed(&current, Slider::Zoom, 5.0, clock.at(205))
            .is_none()
    );
    assert_eq!(
        replacement.finish_slider(&retired, clock.at(205), |_| panic!("retired wake")),
        None::<()>
    );
    assert_eq!(
        preferences.changes,
        [PreferenceChange::Lens(SavedValue::Zoom(3.0))]
    );
}

#[test]
fn each_checkbox_saves_the_inverse_of_its_rendered_value_immediately() {
    let mut preferences = RecordingPreferences::new();
    let mut actions = MenuActions::default();
    let menu = actions.open(image_context()).unwrap();
    // Mimic ordinary settings changing the value between render and click. The source
    // callback stores the inverse of what that specific control presented.
    preferences.options.square = true;
    assert_eq!(
        actions.toggle(&menu, Checkbox::Square, false, |change| preferences
            .save(change)),
        Some(())
    );
    assert_eq!(
        actions.toggle(&menu, Checkbox::NearestNeighbour, false, |change| {
            preferences.save(change)
        }),
        Some(())
    );
    assert_eq!(
        actions.toggle(&menu, Checkbox::NearestNeighbour, true, |change| {
            preferences.save(change)
        }),
        Some(())
    );
    assert_eq!(
        preferences.changes,
        [
            PreferenceChange::Square(true),
            PreferenceChange::NearestNeighbour(true),
            PreferenceChange::NearestNeighbour(false)
        ]
    );
    assert!(preferences.options.square);
    assert!(!preferences.options.nearest_neighbour);
    assert!(!preferences.options.save_zoom_values);
}
