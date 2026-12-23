use std::{cell::Cell, collections::BTreeMap};

use super::*;

type FixtureTarget = Target<u16, u16>;

const USER: FixtureTarget = Target::User {
    context: 1,
    key: 10,
};
const STREAM: FixtureTarget = Target::Stream {
    context: 1,
    key: 10,
};
const OTHER_CONTEXT: FixtureTarget = Target::User {
    context: 2,
    key: 10,
};

fn volume(percent: f64) -> Volume {
    Volume::from_percent(percent).unwrap()
}

fn sync(percent: f64) -> SyncVolume {
    SyncVolume::from_percent(percent).unwrap()
}

#[derive(Default)]
struct RecordingSink {
    current: BTreeMap<FixtureTarget, CurrentVolume>,
    maxima: BTreeMap<FixtureTarget, Volume>,
    local_applies: Vec<(FixtureTarget, LocalChange)>,
    sync_values: Vec<(FixtureTarget, SyncVolume)>,
    reads: Cell<usize>,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            current: [USER, STREAM, OTHER_CONTEXT]
                .into_iter()
                .map(|target| (target, CurrentVolume::Stock(volume(100.0))))
                .collect(),
            maxima: [(USER, 225.0), (STREAM, 150.0), (OTHER_CONTEXT, 240.0)]
                .into_iter()
                .map(|(target, max)| (target, volume(max)))
                .collect(),
            ..Self::default()
        }
    }

    fn record_sync(
        &mut self,
        policy: &VolumeBooster,
        owner: &Owner,
        target: &FixtureTarget,
        outgoing: Volume,
    ) {
        if let Some(value) = policy.volume_for_sync(owner, outgoing) {
            self.sync_values.push((target.clone(), value));
        }
    }
}

impl TargetVolumes<u16, u16> for RecordingSink {
    fn stock_slider_max(&self, target: &FixtureTarget) -> Option<Volume> {
        self.maxima.get(target).copied()
    }

    fn current(&self, target: &FixtureTarget) -> Option<CurrentVolume> {
        self.reads.set(self.reads.get() + 1);
        self.current.get(target).copied()
    }

    fn apply(&mut self, target: &FixtureTarget, change: LocalChange) {
        if let LocalChange::Set(value) = change {
            self.current
                .insert(target.clone(), CurrentVolume::Local(value));
        }
        self.local_applies.push((target.clone(), change));
    }
}

#[test]
fn configured_markers_bound_both_controls_and_reject_invalid_values() {
    let sink = RecordingSink::new();
    let mut booster = VolumeBooster::default();
    let owner = booster.enable(Some(Multiplier::default()));
    assert_eq!(Multiplier::default().get(), 2.0);
    for marker in [1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 4.5, 5.0] {
        assert!(booster.set_multiplier(&owner, Multiplier::from_setting(marker)));
        for (target, stock_max) in [(USER, 225.0), (STREAM, 150.0)] {
            assert_eq!(
                booster.slider_bounds(&owner, &sink, &target),
                Some(SliderBounds {
                    min: volume(0.0),
                    max: volume(stock_max * marker)
                }),
            );
        }
    }
    for invalid in [0.5, 2.25, 5.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(Multiplier::from_setting(invalid), None);
    }
    for invalid in [-1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(Volume::from_percent(invalid), None);
        assert_eq!(SyncVolume::from_percent(invalid), None);
    }
    assert_eq!(SyncVolume::from_percent(200.01), None);
}

#[test]
fn slider_and_sync_leave_each_local_override_intact() {
    let mut sink = RecordingSink::new();
    let mut booster = VolumeBooster::default();
    let owner = booster.enable(Multiplier::from_setting(2.5));

    assert_eq!(
        booster.set_from_slider(&owner, &mut sink, &USER, volume(385.5)),
        Some(volume(385.5))
    );
    assert_eq!(
        booster.set_from_slider(&owner, &mut sink, &STREAM, volume(520.0)),
        Some(volume(375.0))
    );
    assert!(sink.sync_values.is_empty());

    let before = sink.reads.get();
    for (target, outgoing) in [(USER, 385.5), (STREAM, 375.0), (OTHER_CONTEXT, 100.0)] {
        sink.record_sync(&booster, &owner, &target, volume(outgoing));
    }
    assert_eq!(sink.reads.get(), before);
    assert_eq!(
        sink.sync_values,
        [
            (USER, sync(200.0)),
            (STREAM, sync(200.0)),
            (OTHER_CONTEXT, sync(100.0))
        ]
    );
    assert_eq!(
        sink.local_applies,
        [
            (USER, LocalChange::Set(volume(385.5))),
            (STREAM, LocalChange::Set(volume(375.0))),
        ]
    );
    assert_eq!(sink.current[&USER], CurrentVolume::Local(volume(385.5)));
    assert_eq!(sink.current[&STREAM], CurrentVolume::Local(volume(375.0)));
    assert_eq!(
        sink.current[&OTHER_CONTEXT],
        CurrentVolume::Stock(volume(100.0))
    );
}

#[test]
fn incoming_merge_retains_over_sync_only_on_the_matching_target() {
    let mut sink = RecordingSink::new();
    let mut booster = VolumeBooster::default();
    let owner = booster.enable(Some(Multiplier::default()));

    booster.set_from_slider(&owner, &mut sink, &USER, volume(385.5));
    booster.set_from_slider(&owner, &mut sink, &STREAM, volume(200.0));
    booster.set_multiplier(&owner, Multiplier::from_setting(1.0));

    assert_eq!(
        booster.merge_incoming(&owner, &mut sink, &USER, sync(120.0)),
        Some(LocalChange::Retain(volume(385.5))),
    );
    assert_eq!(
        booster.merge_incoming(&owner, &mut sink, &STREAM, sync(120.0)),
        Some(LocalChange::Set(volume(120.0))),
    );
    assert_eq!(
        booster.merge_incoming(&owner, &mut sink, &OTHER_CONTEXT, sync(0.0)),
        Some(LocalChange::Set(volume(0.0))),
    );
    assert_eq!(sink.current[&USER], CurrentVolume::Local(volume(385.5)));
    assert_eq!(sink.current[&STREAM], CurrentVolume::Local(volume(120.0)));
    assert_eq!(
        sink.current[&OTHER_CONTEXT],
        CurrentVolume::Local(volume(0.0))
    );
    assert_eq!(
        booster
            .volume_for_sync(&owner, volume(120.0))
            .unwrap()
            .percent(),
        120.0
    );

    booster.set_from_slider(&owner, &mut sink, &USER, volume(70.0));
    assert_eq!(
        booster.merge_incoming(&owner, &mut sink, &USER, sync(200.0)),
        Some(LocalChange::Set(volume(200.0))),
    );
}

#[test]
fn disabling_and_rebinding_retire_old_controls_before_reading_any_target() {
    let mut sink = RecordingSink::new();
    let mut booster = VolumeBooster::default();
    let old = booster.enable(Some(Multiplier::default()));
    booster.set_from_slider(&old, &mut sink, &USER, volume(321.0));
    let before = sink.reads.get();

    booster.disable();
    assert_eq!(booster.slider_bounds(&old, &sink, &USER), None);
    assert_eq!(
        booster.set_from_slider(&old, &mut sink, &USER, volume(300.0)),
        None
    );
    assert_eq!(booster.volume_for_sync(&old, volume(321.0)), None);
    assert_eq!(
        booster.merge_incoming(&old, &mut sink, &USER, sync(150.0)),
        None
    );

    let new = booster.enable(Some(Multiplier::default()));
    assert!(!booster.set_multiplier(&old, Multiplier::from_setting(5.0)));
    assert_eq!(
        booster.merge_incoming(&old, &mut sink, &USER, sync(150.0)),
        None
    );
    assert_eq!(sink.reads.get(), before);
    assert_eq!(
        sink.local_applies,
        [(USER, LocalChange::Set(volume(321.0)))]
    );
    assert_eq!(sink.current[&USER], CurrentVolume::Local(volume(321.0)));

    let rebound = booster.enable(Some(Multiplier::default()));
    assert_eq!(booster.volume_for_sync(&new, volume(321.0)), None);
    assert_eq!(
        booster.volume_for_sync(&rebound, volume(321.0)),
        Some(sync(200.0))
    );
}

#[test]
fn a_removed_target_cannot_receive_another_targets_volume() {
    let mut sink = RecordingSink::new();
    let mut booster = VolumeBooster::default();
    let owner = booster.enable(Some(Multiplier::default()));
    sink.current.remove(&STREAM);

    assert_eq!(booster.slider_bounds(&owner, &sink, &STREAM), None);
    assert_eq!(
        booster.set_from_slider(&owner, &mut sink, &STREAM, volume(222.0)),
        None
    );
    assert_eq!(
        booster.merge_incoming(&owner, &mut sink, &STREAM, sync(90.0)),
        None
    );
    assert_eq!(sink.current[&USER], CurrentVolume::Stock(volume(100.0)));
    assert!(sink.local_applies.is_empty());
    assert!(sink.sync_values.is_empty());
}

#[test]
fn enabled_sync_preserves_an_override_without_a_slider_multiplier() {
    let mut sink = RecordingSink::new();
    let mut booster = VolumeBooster::default();
    sink.current
        .insert(USER, CurrentVolume::Local(volume(350.0)));
    let owner = booster.enable(None);

    assert_eq!(booster.slider_bounds(&owner, &sink, &USER), None);
    assert_eq!(
        booster.set_from_slider(&owner, &mut sink, &USER, volume(100.0)),
        None
    );
    assert!(sink.local_applies.is_empty());
    assert_eq!(sink.reads.get(), 0);

    assert_eq!(
        booster.volume_for_sync(&owner, volume(350.0)),
        Some(sync(200.0))
    );
    assert_eq!(
        booster.merge_incoming(&owner, &mut sink, &USER, sync(160.0)),
        Some(LocalChange::Retain(volume(350.0)))
    );
    assert_eq!(sink.current[&USER], CurrentVolume::Local(volume(350.0)));
    assert_eq!(sink.current[&STREAM], CurrentVolume::Stock(volume(100.0)));
}

#[test]
fn unavailable_zero_or_overflowing_slider_maxima_do_not_affect_sync() {
    let mut sink = RecordingSink::new();
    let mut booster = VolumeBooster::default();
    let owner = booster.enable(Some(Multiplier::default()));

    sink.maxima.remove(&USER);
    assert_eq!(booster.slider_bounds(&owner, &sink, &USER), None);
    assert_eq!(
        booster.set_from_slider(&owner, &mut sink, &USER, volume(350.0)),
        None
    );

    for invalid in [0.0, f64::MAX] {
        sink.maxima.insert(USER, volume(invalid));
        assert_eq!(booster.slider_bounds(&owner, &sink, &USER), None);
        assert_eq!(
            booster.set_from_slider(&owner, &mut sink, &USER, volume(350.0)),
            None
        );
    }
    assert!(sink.local_applies.is_empty());
    assert_eq!(
        booster.volume_for_sync(&owner, volume(100.0)),
        Some(sync(100.0))
    );
    assert_eq!(
        booster.merge_incoming(&owner, &mut sink, &USER, sync(200.0)),
        Some(LocalChange::Set(volume(200.0))),
    );
}
