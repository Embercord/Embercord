use super::*;
use embercord_features::volume_booster::CurrentVolume;
use serde_json::Value;
use std::{cell::RefCell, collections::BTreeMap};

type FixtureTarget = Target<u16, u16>;

const MIXER: MixerOwner = MixerOwner(1);
const USER: MixerTarget<u16, u16> = MixerTarget {
    mixer: MIXER,
    generation: 1,
    target: Target::User {
        context: 5,
        key: 12,
    },
};
const STREAM: MixerTarget<u16, u16> = MixerTarget {
    mixer: MIXER,
    generation: 2,
    target: Target::Stream {
        context: 5,
        key: 12,
    },
};
const OTHER_CONTEXT: MixerTarget<u16, u16> = MixerTarget {
    mixer: MIXER,
    generation: 3,
    target: Target::User {
        context: 6,
        key: 12,
    },
};

fn volume(percent: f64) -> Volume {
    Volume::from_percent(percent).unwrap()
}

fn committed(multiplier: Value, requested_enabled: bool) -> Profile {
    let mut profile = Profile::default();
    let plugin = profile.plugins.entry("VolumeBooster".into()).or_default();
    plugin.requested_enabled = requested_enabled;
    plugin.settings.insert("multiplier".into(), multiplier);
    profile
}

#[derive(Default)]
struct RecordingSink {
    levels: BTreeMap<FixtureTarget, CurrentVolume>,
    maxima: BTreeMap<FixtureTarget, Volume>,
    maximum_reads: RefCell<Vec<FixtureTarget>>,
    reads: RefCell<Vec<FixtureTarget>>,
    applies: Vec<(FixtureTarget, LocalChange)>,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            levels: [USER.target, STREAM.target, OTHER_CONTEXT.target]
                .into_iter()
                .map(|target| (target, CurrentVolume::Stock(volume(100.0))))
                .collect(),
            maxima: [
                (USER.target, 225.0),
                (STREAM.target, 150.0),
                (OTHER_CONTEXT.target, 240.0),
            ]
            .into_iter()
            .map(|(target, max)| (target, volume(max)))
            .collect(),
            ..Self::default()
        }
    }
}

impl TargetVolumes<u16, u16> for RecordingSink {
    fn stock_slider_max(&self, target: &FixtureTarget) -> Option<Volume> {
        self.maximum_reads.borrow_mut().push(target.clone());
        self.maxima.get(target).copied()
    }

    fn current(&self, target: &FixtureTarget) -> Option<CurrentVolume> {
        self.reads.borrow_mut().push(target.clone());
        self.levels.get(target).copied()
    }

    fn apply(&mut self, target: &FixtureTarget, change: LocalChange) {
        if let LocalChange::Set(value) = change {
            self.levels
                .insert(target.clone(), CurrentVolume::Local(value));
        }
        self.applies.push((target.clone(), change));
    }
}

fn bound_adapter() -> DesktopVolumeBooster {
    let mut adapter = DesktopVolumeBooster::default();
    adapter.bind_mixer(Some(MIXER));
    adapter
}

#[test]
fn the_committed_multiplier_updates_both_current_controls_without_rebinding() {
    let mut adapter = bound_adapter();
    let mut sink = RecordingSink::new();
    let owner = adapter
        .refresh(MIXER, Some(&Profile::default()), true)
        .unwrap()
        .unwrap();
    // Deliberately keep the saved enable bit off. The caller supplies committed activation.
    for (profile, multiplier) in [
        (Profile::default(), 2.0),
        (committed(Value::from(1), false), 1.0),
        (committed(Value::from(2.5), false), 2.5),
        (committed(Value::from(5), false), 5.0),
    ] {
        assert!(
            adapter
                .refresh(MIXER, Some(&profile), true)
                .unwrap()
                .is_some()
        );
        for (target, stock_max) in [(USER, 225.0), (STREAM, 150.0)] {
            let limits = adapter
                .slider_bounds(&owner, &target, Some(&target), &sink)
                .unwrap();
            assert_eq!(limits.min, volume(0.0));
            assert_eq!(limits.max, volume(stock_max * multiplier));
        }
    }
    assert!(sink.applies.is_empty());
    assert_eq!(
        adapter.set_from_slider(&owner, &STREAM, Some(&STREAM), 1200.0, &mut sink),
        Some(volume(8_912.509_765_625))
    );
    assert_eq!(
        sink.applies,
        [(STREAM.target, LocalChange::Set(volume(8_912.509_765_625)))]
    );
}

#[test]
fn local_override_caps_only_its_sync_projection_and_survives_incoming_merge() {
    let mut adapter = bound_adapter();
    let mut sink = RecordingSink::new();
    let owner = adapter
        .refresh(MIXER, Some(&Profile::default()), true)
        .unwrap()
        .unwrap();

    let raw = volume(562.341_308_593_75);
    assert_eq!(
        adapter.set_from_slider(&owner, &USER, Some(&USER), 350.0, &mut sink),
        Some(raw)
    );
    assert_eq!(sink.applies, [(USER.target, LocalChange::Set(raw))]);
    let outbound = adapter
        .project_sync(&owner, &USER, Some(&USER), raw.percent())
        .unwrap();
    assert_eq!(outbound.percent(), 200.0);
    assert_eq!(sink.applies.len(), 1);
    assert_eq!(sink.levels[&USER.target], CurrentVolume::Local(raw));

    let smaller = committed(Value::from(1), true);
    assert!(
        adapter
            .refresh(MIXER, Some(&smaller), true)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        adapter
            .slider_bounds(&owner, &USER, Some(&USER), &sink)
            .unwrap()
            .max,
        volume(225.0)
    );
    assert_eq!(
        adapter.merge_incoming(&owner, &USER, Some(&USER), 160.0, &mut sink),
        Some(LocalChange::Retain(raw))
    );
    assert_eq!(sink.applies[1], (USER.target, LocalChange::Retain(raw)));
    assert_eq!(sink.levels[&USER.target], CurrentVolume::Local(raw));
    for other in [STREAM, OTHER_CONTEXT] {
        assert_eq!(
            sink.levels[&other.target],
            CurrentVolume::Stock(volume(100.0))
        );
    }
    assert_eq!(
        adapter.merge_incoming(&owner, &STREAM, Some(&STREAM), 160.0, &mut sink),
        Some(LocalChange::Set(volume(160.0)))
    );
    assert_eq!(sink.levels[&USER.target], CurrentVolume::Local(raw));
    assert_eq!(
        sink.levels[&STREAM.target],
        CurrentVolume::Local(volume(160.0))
    );
}

#[test]
fn replacing_or_disabling_the_mixer_stops_stale_callbacks_before_reading_the_sink() {
    let mut adapter = bound_adapter();
    let mut sink = RecordingSink::new();
    let requested_on = committed(Value::from(4), true);
    let first = adapter
        .refresh(MIXER, Some(&requested_on), true)
        .unwrap()
        .unwrap();

    assert!(
        adapter
            .refresh(MIXER, Some(&requested_on), false)
            .unwrap()
            .is_none()
    );
    assert!(
        adapter
            .slider_bounds(&first, &USER, Some(&USER), &sink)
            .is_none()
    );
    assert!(
        adapter
            .set_from_slider(&first, &USER, Some(&USER), 350.0, &mut sink)
            .is_none()
    );

    let second = adapter
        .refresh(MIXER, Some(&requested_on), true)
        .unwrap()
        .unwrap();
    let replacement = MixerOwner(2);
    adapter.bind_mixer(Some(replacement));
    assert!(
        adapter
            .refresh(MIXER, Some(&requested_on), true)
            .unwrap()
            .is_none()
    );
    let last = adapter
        .refresh(replacement, Some(&requested_on), true)
        .unwrap()
        .unwrap();
    let new_user = MixerTarget {
        mixer: replacement,
        ..USER
    };
    assert!(adapter.refresh(MIXER, None, false).unwrap().is_none());

    assert!(
        adapter
            .project_sync(&last, &USER, Some(&USER), 240.0)
            .is_none()
    );
    assert!(
        adapter
            .project_sync(&first, &new_user, Some(&new_user), 240.0)
            .is_none()
    );
    assert!(
        adapter
            .merge_incoming(&second, &new_user, Some(&new_user), 100.0, &mut sink)
            .is_none()
    );
    assert!(sink.reads.borrow().is_empty());
    assert!(sink.maximum_reads.borrow().is_empty());
    assert!(sink.applies.is_empty());
    assert_eq!(
        adapter
            .project_sync(&last, &new_user, Some(&new_user), 100.0)
            .unwrap()
            .percent(),
        100.0
    );
}

#[test]
fn stale_targets_and_invalid_slider_or_sync_inputs_never_reach_the_sink() {
    let mut adapter = bound_adapter();
    let mut sink = RecordingSink::new();
    let owner = adapter
        .refresh(MIXER, Some(&Profile::default()), true)
        .unwrap()
        .unwrap();
    let recycled = MixerTarget {
        generation: 99,
        ..USER
    };

    assert!(adapter.slider_bounds(&owner, &USER, None, &sink).is_none());
    assert!(adapter.project_sync(&owner, &USER, None, 100.0).is_none());
    for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
        assert!(
            adapter
                .project_sync(&owner, &USER, Some(&USER), invalid)
                .is_none()
        );
    }
    assert!(
        adapter
            .set_from_slider(&owner, &USER, Some(&STREAM), 330.0, &mut sink)
            .is_none()
    );
    assert!(
        adapter
            .project_sync(&owner, &USER, Some(&recycled), 240.0)
            .is_none()
    );
    assert!(
        adapter
            .merge_incoming(&owner, &USER, Some(&OTHER_CONTEXT), 180.0, &mut sink)
            .is_none()
    );
    assert!(
        adapter
            .set_from_slider(&owner, &USER, Some(&USER), f64::NAN, &mut sink)
            .is_none()
    );
    assert!(
        adapter
            .merge_incoming(&owner, &USER, Some(&USER), 250.0, &mut sink)
            .is_none()
    );
    assert!(sink.reads.borrow().is_empty());
    assert!(sink.maximum_reads.borrow().is_empty());
    assert!(sink.applies.is_empty());
}

#[test]
fn unsupported_multiplier_blocks_slider_actions_and_keeps_sync_protection() {
    let mut adapter = bound_adapter();
    let mut sink = RecordingSink::new();
    sink.levels
        .insert(USER.target, CurrentVolume::Local(volume(350.0)));
    let owner = adapter
        .refresh(MIXER, Some(&Profile::default()), true)
        .unwrap()
        .unwrap();
    for invalid in [
        Value::from(0.5),
        Value::from(2.25),
        Value::from(5.5),
        Value::String("2".into()),
        Value::Null,
    ] {
        let profile = committed(invalid, true);
        assert!(
            adapter
                .refresh(MIXER, Some(&profile), true)
                .unwrap()
                .is_some()
        );
        assert!(
            adapter
                .slider_bounds(&owner, &USER, Some(&USER), &sink)
                .is_none()
        );
        assert!(
            adapter
                .set_from_slider(&owner, &USER, Some(&USER), 300.0, &mut sink)
                .is_none()
        );
    }
    assert!(sink.reads.borrow().is_empty());
    assert!(sink.maximum_reads.borrow().is_empty());
    assert!(sink.applies.is_empty());

    assert_eq!(
        adapter
            .project_sync(&owner, &USER, Some(&USER), 350.0)
            .unwrap()
            .percent(),
        200.0
    );
    assert_eq!(
        adapter.merge_incoming(&owner, &USER, Some(&USER), 160.0, &mut sink),
        Some(LocalChange::Retain(volume(350.0)))
    );
    assert_eq!(
        sink.levels[&USER.target],
        CurrentVolume::Local(volume(350.0))
    );
    assert_eq!(
        sink.applies,
        [(USER.target, LocalChange::Retain(volume(350.0)))]
    );
    assert!(sink.maximum_reads.borrow().is_empty());

    let restored = committed(Value::from(2.5), true);
    adapter
        .refresh(MIXER, Some(&restored), true)
        .unwrap()
        .unwrap();
    assert_eq!(
        adapter
            .slider_bounds(&owner, &USER, Some(&USER), &sink)
            .unwrap()
            .max,
        volume(562.5)
    );
}

#[test]
fn missing_committed_profile_retires_the_prior_control() {
    let mut adapter = bound_adapter();
    let sink = RecordingSink::new();
    let owner = adapter
        .refresh(MIXER, Some(&Profile::default()), true)
        .unwrap()
        .unwrap();
    assert!(matches!(
        adapter.refresh(MIXER, None, true),
        Err(RefreshError::ProfileUnavailable)
    ));
    assert!(
        adapter
            .project_sync(&owner, &USER, Some(&USER), 240.0)
            .is_none()
    );
    assert!(sink.reads.borrow().is_empty());
    assert!(sink.maximum_reads.borrow().is_empty());
    assert!(sink.applies.is_empty());
}

#[test]
fn the_sync_ceiling_is_200_for_targets_on_both_sides_of_that_stock_slider_limit() {
    let mut adapter = bound_adapter();
    let mut sink = RecordingSink::new();
    let owner = adapter
        .refresh(MIXER, Some(&Profile::default()), true)
        .unwrap()
        .unwrap();

    let user = volume(221.309_463_500_976_56);
    let stream = volume(179.887_084_960_937_5);
    assert_eq!(
        adapter.set_from_slider(&owner, &USER, Some(&USER), 215.0, &mut sink),
        Some(user),
    );
    assert_eq!(
        adapter.set_from_slider(&owner, &STREAM, Some(&STREAM), 185.0, &mut sink),
        Some(stream),
    );
    sink.maximum_reads.borrow_mut().clear();
    assert_eq!(
        adapter
            .project_sync(&owner, &USER, Some(&USER), user.percent())
            .unwrap()
            .percent(),
        200.0
    );
    assert_eq!(
        adapter
            .project_sync(&owner, &STREAM, Some(&STREAM), stream.percent())
            .unwrap()
            .percent(),
        stream.percent()
    );
    assert_eq!(
        adapter.merge_incoming(&owner, &USER, Some(&USER), 160.0, &mut sink),
        Some(LocalChange::Retain(user)),
    );
    assert_eq!(
        adapter.merge_incoming(&owner, &STREAM, Some(&STREAM), 160.0, &mut sink),
        Some(LocalChange::Set(volume(160.0))),
    );
    assert!(sink.maximum_reads.borrow().is_empty());
}

#[test]
fn each_serialization_path_caps_its_own_outgoing_operand_without_reading_cached_levels() {
    let mut adapter = bound_adapter();
    let mut sink = RecordingSink::new();
    let owner = adapter
        .refresh(MIXER, Some(&Profile::default()), true)
        .unwrap()
        .unwrap();
    let entries = [
        ("change", USER, 81.0, 360.0),
        ("mute", STREAM, 43.0, 129.5),
        ("local", OTHER_CONTEXT, 330.0, 0.0),
    ];
    for (_, target, cached, _) in &entries {
        sink.levels
            .insert(target.target.clone(), CurrentVolume::Local(volume(*cached)));
    }
    let previous = sink.levels.clone();

    let mut recorded = Vec::new();
    for (path, target, _, outgoing) in &entries {
        let projected = adapter
            .project_sync(&owner, target, Some(target), *outgoing)
            .unwrap();
        recorded.push((*path, projected.percent()));
    }
    assert_eq!(
        recorded,
        [("change", 200.0), ("mute", 129.5), ("local", 0.0)]
    );
    assert_eq!(sink.levels, previous);
    assert!(sink.reads.borrow().is_empty());
    assert!(sink.maximum_reads.borrow().is_empty());
    assert!(sink.applies.is_empty());
}

#[test]
fn phoenix_positions_round_trip_and_clip_only_the_display_on_a_range_change() {
    use super::display::Position;
    let mut adapter = bound_adapter();
    let mut sink = RecordingSink::new();
    let owner = adapter
        .refresh(MIXER, Some(&Profile::default()), true)
        .unwrap()
        .unwrap();
    for target in [&USER, &STREAM] {
        sink.maxima.insert(target.target.clone(), volume(200.0));
        let bounds = adapter
            .slider_bounds(&owner, target, Some(target), &sink)
            .unwrap();
        assert_eq!(bounds.max, volume(400.0));
        for (displayed, raw) in [
            (0.0, 0.0),
            (50.0, 14.358_729_362_487_793),
            (100.0, 100.0),
            (200.0, 199.526_229_858_398_44),
            (350.0, 562.341_308_593_75),
            (400.0, 794.328_247_070_312_5),
        ] {
            let position = Position::new(displayed).unwrap();
            let local = position.to_local(bounds).unwrap();
            assert_eq!(local, volume(raw));
            assert_eq!(Position::from_local(local, bounds), Some(position));
        }
    }
    let raw = adapter
        .set_from_slider(&owner, &USER, Some(&USER), 350.0, &mut sink)
        .unwrap();
    adapter
        .refresh(MIXER, Some(&committed(Value::from(1), true)), true)
        .unwrap();
    let reduced = adapter
        .slider_bounds(&owner, &USER, Some(&USER), &sink)
        .unwrap();
    assert_eq!(Position::from_local(raw, reduced), Position::new(200.0));
    assert_eq!(sink.levels[&USER.target], CurrentVolume::Local(raw));
    assert_eq!(
        sink.levels[&STREAM.target],
        CurrentVolume::Stock(volume(100.0))
    );
    for bad in [f64::MAX, f64::NAN, f64::INFINITY, -1.0] {
        assert!(
            adapter
                .set_from_slider(&owner, &USER, Some(&USER), bad, &mut sink)
                .is_none()
        );
    }
    assert!(Position::from_local(volume(f64::MAX), reduced).is_none());
    assert_eq!(sink.applies.len(), 1);
}
