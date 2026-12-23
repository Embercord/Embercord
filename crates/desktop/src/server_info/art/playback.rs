use super::Pixels;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const MAX_PLAYBACK_MS: u32 = 10_000;

struct Frame {
    pixels: Arc<Pixels>,
    until_ms: u32,
}

pub(super) struct Artwork {
    frames: Vec<Frame>,
    cycles: u32,
    started: Option<Instant>,
}

impl Artwork {
    pub(super) fn still(pixels: Pixels) -> Self {
        Self::new(vec![(pixels, 0)], 1)
    }

    pub(super) fn new(frames: Vec<(Pixels, u32)>, cycles: u32) -> Self {
        let mut until_ms = 0;
        let frames = frames
            .into_iter()
            .map(|(pixels, delay_ms)| {
                until_ms += delay_ms;
                Frame {
                    pixels: Arc::new(pixels),
                    until_ms,
                }
            })
            .collect();
        Self {
            frames,
            cycles,
            started: None,
        }
    }

    pub(super) fn bytes(&self) -> usize {
        self.frames
            .iter()
            .map(|frame| frame.pixels.bgra.len())
            .sum()
    }

    pub(super) fn limit(mut self, bytes: usize) -> Option<Self> {
        if self.frames[0].pixels.bgra.len() > bytes {
            return None;
        }
        if self.bytes() > bytes {
            self.frames.truncate(1);
        }
        Some(self)
    }

    pub(super) fn sample(&mut self, now: Instant) -> (Arc<Pixels>, Option<Instant>) {
        let first = &self.frames[0].pixels;
        if self.frames.len() == 1 {
            return (first.clone(), None);
        }
        let started = *self.started.get_or_insert(now);
        let elapsed_ms = now.saturating_duration_since(started).as_millis();
        let cycle_ms = self.frames.last().expect("animation has frames").until_ms;
        let stop_ms = cycle_ms.saturating_mul(self.cycles).min(MAX_PLAYBACK_MS);
        if elapsed_ms >= u128::from(stop_ms) {
            return (first.clone(), None);
        }
        let elapsed_ms = elapsed_ms as u32;
        let position_ms = elapsed_ms % cycle_ms;
        let frame = &self.frames[self
            .frames
            .partition_point(|frame| frame.until_ms <= position_ms)];
        let deadline_ms = (elapsed_ms - position_ms + frame.until_ms).min(stop_ms);
        (
            frame.pixels.clone(),
            started.checked_add(Duration::from_millis(u64::from(deadline_ms))),
        )
    }
}
