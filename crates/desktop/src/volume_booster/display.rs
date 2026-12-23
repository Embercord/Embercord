//! Phoenix 101989 uses a curved display scale for both volume controls.
//! Convert at the UI boundary only. The stock setter has a separate limit
//! and is deliberately not called by these disconnected checks.

use super::{SliderBounds, Volume};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Position(f32);

impl Position {
    pub(super) fn new(percent: f64) -> Option<Self> {
        (percent >= 0.0 && percent <= f64::from(f32::MAX)).then_some(Self(percent as f32))
    }

    pub(super) fn to_local(self, bounds: SliderBounds) -> Option<Volume> {
        let max = Self::new(bounds.max.percent())?.0;
        let x = f64::from(self.0.min(max)) / 100.0;
        let gain = if x < 1.0 {
            x.powf(2.8)
        } else {
            10.0_f64.powf((x - 1.0) * 6.0 / 20.0)
        };
        Volume::from_percent(f64::from((gain * 100.0) as f32))
    }

    // Use the effective display ceiling when drawing a retained boost.
    // Lowering the multiplier must never write the clipped position back.
    pub(super) fn from_local(local: Volume, bounds: SliderBounds) -> Option<Self> {
        let level = local.percent() as f32;
        if !level.is_finite() {
            return None;
        }
        let x = f64::from(level) / 100.0;
        let position = if x < 1.0 {
            x.powf(1.0 / 2.8)
        } else {
            1.0 + x.log10() * 20.0 / 6.0
        };
        Self::new((position * 100.0).min(bounds.max.percent()))
    }
}
