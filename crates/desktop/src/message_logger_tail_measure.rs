//! Content-free trial samples from the existing signed list collector.
use super::{MeasureLayout, MeasureScope, history};
use crate::native_entities::RawEntity;
use embercord_features::message_logger::MessageKey;
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy)]
pub(super) struct Draw {
    pub(super) view: RawEntity,
    pub(super) key: MessageKey,
    pub(super) children: usize,
    pub(super) invalidated: bool,
    pub(super) reserved_stock: bool,
    pub(super) rendered_in_constructor: bool,
}

#[derive(Clone, Copy)]
struct Prior {
    scope: MeasureScope,
    draw: Draw,
    measured: f64,
    cached: f64,
}

#[derive(PartialEq, serde::Serialize)]
struct Sample {
    children: usize,
    invalidated: bool,
    reserved_stock: bool,
    rendered_in_constructor: bool,
    rendered_in_measurement: bool,
    native_prepaint_check: bool,
    measured_vs_cached: Option<&'static str>,
    measured_vs_prior: Option<&'static str>,
    cached_vs_prior: Option<&'static str>,
    cached_vs_prior_measured: Option<&'static str>,
    repeats: u32,
}

struct Probe {
    prior: Option<Prior>,
    samples: Vec<Sample>,
    before_toggle: Vec<Sample>,
    toggled: bool,
    outside_collector: u32,
}

static PROBE: Mutex<Probe> = Mutex::new(Probe {
    prior: None,
    samples: Vec::new(),
    before_toggle: Vec::new(),
    toggled: false,
    outside_collector: 0,
});

/// Alternating intrinsic and cached draws fill the first bounded sample
/// before a human can open the menu. Preserve that baseline and give the
/// latest color-only change an independent budget. Keep the prior height.
pub(super) fn after_toggle() {
    if !requested() {
        return;
    }
    if let Ok(mut probe) = PROBE.lock() {
        if !probe.toggled {
            probe.before_toggle = std::mem::take(&mut probe.samples);
            probe.toggled = true;
        } else {
            probe.samples.clear();
        }
        history::receipt_changed();
    }
}

pub(super) fn requested() -> bool {
    static REQUESTED: OnceLock<bool> = OnceLock::new();
    *REQUESTED.get_or_init(|| {
        crate::message_logger_window::requested()
            && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_TAIL_MEASURE")
                .is_some_and(|value| value == "1")
    })
}

pub(super) fn outside_collector() {
    if let Ok(mut probe) = PROBE.lock() {
        probe.outside_collector = probe.outside_collector.saturating_add(1);
        if probe.outside_collector == 1 {
            history::receipt_changed();
        }
    }
}

fn compare(a: f64, b: f64) -> Option<&'static str> {
    if !a.is_finite() || !b.is_finite() || a < 0.0 || b < 0.0 {
        return None;
    }
    Some(if (a - b).abs() <= 0.125 {
        "equal"
    } else if a < b {
        "less"
    } else {
        "greater"
    })
}

pub(super) fn observe(layout: MeasureLayout, measured: f64, cached: f64, prepaint_check: bool) {
    let Some(draw) = layout.trailing_probe else {
        return;
    };
    let Ok(mut probe) = PROBE.lock() else { return };
    if probe.samples.len() == 32 {
        return;
    }
    let prior = Prior {
        scope: layout.scope,
        draw,
        measured,
        cached,
    };
    let previous = probe.prior.replace(prior).filter(|last| {
        !draw.invalidated
            && last.scope == layout.scope
            && last.draw.view == draw.view
            && last.draw.key == draw.key
            && last.draw.children == draw.children
    });
    let mut sample = Sample {
        children: draw.children,
        invalidated: draw.invalidated,
        reserved_stock: draw.reserved_stock,
        rendered_in_constructor: draw.rendered_in_constructor,
        rendered_in_measurement: layout.rendered_view == Some((draw.view, draw.key)),
        native_prepaint_check: prepaint_check,
        measured_vs_cached: compare(measured, cached),
        measured_vs_prior: previous.and_then(|last| compare(measured, last.measured)),
        cached_vs_prior: previous.and_then(|last| compare(cached, last.cached)),
        cached_vs_prior_measured: previous.and_then(|last| compare(cached, last.measured)),
        repeats: 1,
    };
    if let Some(last) = probe.samples.last_mut() {
        sample.repeats = last.repeats;
        if *last == sample {
            last.repeats = last.repeats.saturating_add(1);
            return;
        }
        sample.repeats = 1;
    }
    probe.samples.push(sample);
    history::receipt_changed();
}

pub(super) fn receipt() -> Option<serde_json::Value> {
    let probe = PROBE.lock().ok()?;
    (!probe.samples.is_empty() || probe.toggled || probe.outside_collector != 0).then(|| {
        serde_json::json!({
            "outside_collector": probe.outside_collector,
            "toggled": probe.toggled,
            "before_toggle": probe.before_toggle,
            "samples": probe.samples,
        })
    })
}
