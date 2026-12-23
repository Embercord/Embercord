//! Ordered ImageZoom group and trailing slider saves. The menu owner supplies time and storage.

use super::{MIN_SIZE, MIN_ZOOM, Options, SavedValue};
use std::{rc::Rc, time::Duration};

pub const NAV_ID: &str = "image-context";
pub const GROUP_ID: &str = "image-zoom";
const SLIDER_DELAY: Duration = Duration::from_millis(100);

pub struct Context<'a> {
    pub nav_id: &'a str,
    /// True if the props contain the key, including a nullish value.
    pub href_present: bool,
    pub target_classes: &'a [&'a str],
}

pub fn eligible(context: Context<'_>) -> bool {
    context.nav_id == NAV_ID && !context.href_present && !context.target_classes.contains(&"emoji")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Checkbox {
    Square,
    NearestNeighbour,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Slider {
    Zoom,
    Size,
    ZoomSpeed,
}

impl Slider {
    pub fn bounds(self) -> [f64; 2] {
        match self {
            Self::Zoom => [MIN_ZOOM, 50.0],
            Self::Size => [MIN_SIZE, 1000.0],
            Self::ZoomSpeed => [0.1, 5.0],
        }
    }

    /// The size control delegates its value display to the stock menu slider.
    pub fn render_value(self, value: f64) -> Option<String> {
        (self != Self::Size).then(|| multiplier(value))
    }

    fn change(self, value: f64) -> PreferenceChange {
        match self {
            Self::Zoom => PreferenceChange::Lens(SavedValue::Zoom(value)),
            Self::Size => PreferenceChange::Lens(SavedValue::Size(value)),
            Self::ZoomSpeed => PreferenceChange::ZoomSpeed(value),
        }
    }
}

fn multiplier(value: f64) -> String {
    if value == 0.0 {
        return "0.000x".into();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Infinityx"
        } else {
            "Infinityx"
        }
        .into();
    }
    let magnitude = value.abs();
    if magnitude >= 1e21 {
        let exponent = format!("{value:e}");
        if let Some((mantissa, power)) = exponent.split_once('e') {
            return format!("{mantissa}e+{power}x");
        }
    }
    // At three decimal places the exact binary ties are odd sixteenths. JS toFixed
    // rounds them away from zero, while Rust's default precision rounds to even.
    let sixteenths = magnitude.fract() * 16.0;
    if sixteenths % 2.0 == 1.0 {
        let digits = (sixteenths as u16 * 125).div_ceil(2);
        return format!("{:.0}.{digits:03}x", value.trunc());
    }
    format!("{value:.3}x")
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PreferenceChange {
    Square(bool),
    NearestNeighbour(bool),
    Lens(SavedValue),
    ZoomSpeed(f64),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Control {
    pub id: &'static str,
    pub label: &'static str,
    pub input: ControlInput,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ControlInput {
    Checkbox { kind: Checkbox, checked: bool },
    Slider { kind: Slider, value: f64 },
}

/// One eligible menu opening. Native callbacks carry a clone of this receipt.
#[derive(Clone)]
pub struct Menu(Rc<()>);

struct PendingSave {
    slider: Slider,
    value: f64,
    deadline: Duration,
}

/// An owned wake for one accepted slider value. Rescheduling invalidates the previous wake.
#[derive(Clone)]
pub struct SliderSave(Rc<PendingSave>);

impl SliderSave {
    pub fn deadline(&self) -> Duration {
        self.0.deadline
    }
}

/// Own this for one active plugin and settings owner on the UI event lane.
#[derive(Default)]
pub struct MenuActions {
    active: Option<Menu>,
    pending: [Option<SliderSave>; 3],
    stopped: bool,
}

impl MenuActions {
    pub fn open(&mut self, context: Context<'_>) -> Option<Menu> {
        self.active = (!self.stopped && eligible(context)).then(|| Menu(Rc::new(())));
        self.active.clone()
    }

    fn current(&self, menu: &Menu) -> bool {
        self.active
            .as_ref()
            .is_some_and(|active| Rc::ptr_eq(&active.0, &menu.0))
    }

    pub fn controls(&self, menu: &Menu, options: Options) -> Option<[Control; 5]> {
        let checkbox = |id, label, kind, checked| Control {
            id,
            label,
            input: ControlInput::Checkbox { kind, checked },
        };
        let slider = |id, label, kind, value| Control {
            id,
            label,
            input: ControlInput::Slider { kind, value },
        };
        self.current(menu).then(|| {
            [
                checkbox("vc-square", "Square Lens", Checkbox::Square, options.square),
                checkbox(
                    "vc-nearest-neighbour",
                    "Nearest Neighbour",
                    Checkbox::NearestNeighbour,
                    options.nearest_neighbour,
                ),
                slider("vc-zoom", "Zoom", Slider::Zoom, options.zoom),
                slider("vc-size", "Lens Size", Slider::Size, options.size),
                slider(
                    "vc-zoom-speed",
                    "Zoom Speed",
                    Slider::ZoomSpeed,
                    options.zoom_speed,
                ),
            ]
        })
    }

    /// Source checkbox callbacks invert the value from their render and save immediately.
    pub fn toggle<T>(
        &self,
        menu: &Menu,
        checkbox: Checkbox,
        rendered_checked: bool,
        save: impl FnOnce(PreferenceChange) -> T,
    ) -> Option<T> {
        self.current(menu).then(|| {
            save(match checkbox {
                Checkbox::Square => PreferenceChange::Square(!rendered_checked),
                Checkbox::NearestNeighbour => PreferenceChange::NearestNeighbour(!rendered_checked),
            })
        })
    }

    /// The host supplies a monotonic time and schedules the returned wake. A new accepted
    /// value replaces only this slider's pending save.
    pub fn slider_changed(
        &mut self,
        menu: &Menu,
        slider: Slider,
        value: f64,
        now: Duration,
    ) -> Option<SliderSave> {
        let [min, max] = slider.bounds();
        if !self.current(menu) || !(min..=max).contains(&value) {
            return None;
        }
        let deadline = now.checked_add(SLIDER_DELAY)?;
        let wake = SliderSave(Rc::new(PendingSave {
            slider,
            value,
            deadline,
        }));
        self.pending[slider as usize] = Some(wake.clone());
        Some(wake)
    }

    pub fn finish_slider<T>(
        &mut self,
        wake: &SliderSave,
        now: Duration,
        save: impl FnOnce(PreferenceChange) -> T,
    ) -> Option<T> {
        let pending = self.pending[wake.0.slider as usize]
            .take_if(|pending| Rc::ptr_eq(&pending.0, &wake.0) && now >= pending.deadline())?;
        Some(save(pending.0.slider.change(pending.0.value)))
    }

    /// Source timers already accepted by this owner still finish after a normal dismissal.
    pub fn close(&mut self, menu: &Menu) {
        if self.current(menu) {
            self.active = None;
        }
    }

    /// Retire the control and its pending changes when the plugin or settings owner goes away.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.active = None;
        self.pending = Default::default();
    }
}

#[cfg(test)]
mod tests;
