//! Main → Notification Settings. Source controls from Vencord's
//! components/settings/tabs/vencord/NotificationSettings.tsx (GPL-3.0-or-later).
//! Use a distinct modal opening for the lifetime of each native slider.
use super::{APP, Builder, RawDiv, SYMBOLS, W_FULL, paragraph, supports_push_any};
use crate::{
    modal, native_controls, notification_settings as preferences, plugin_settings, refresh,
};
use embercord_core::Profile;
use embercord_features::notifications::Position;
use serde_json::Value;
use std::{cell::Cell, ffi::c_void, sync::PoisonError};

const MARKERS_SECONDS: &[f64] = &[0., 1., 2.5, 5., 10., 20.];
const LOG_LIMIT_MARKERS: [u64; 6] = [0, 25, 50, 75, 100, 200];
const STYLE_CHOICES: [(&str, &str); 3] = [
    ("not-focused", "Desktop when the app is unfocused"),
    ("always", "Always use desktop notifications"),
    ("never", "Always use in-app notifications"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Control {
    Timeout = 0,
    LogLimit = 1,
    Position = 2,
    Style = 3,
}

#[derive(Clone, Copy)]
struct Panel {
    modal: u64,
    generation: u32,
    result: Option<&'static str>,
}

impl Panel {
    fn token(self, control: Control) -> u64 {
        u64::from(self.generation) << 32 | control as u64
    }

    fn accepts(self, active: Option<u64>, control: Control, token: u64) -> bool {
        active == Some(self.modal) && token == self.token(control)
    }

    fn rebind_after_style_change(&mut self, was_enabled: bool, enabled: bool) -> Option<u32> {
        (was_enabled != enabled)
            .then(|| std::mem::replace(&mut self.generation, plugin_settings::next_generation()))
    }
}

thread_local! {
    static PANEL: Cell<Option<Panel>> = const { Cell::new(None) };
}

pub(super) fn open() {
    open_panel(false);
}

#[cfg(target_arch = "x86_64")]
pub(super) fn open_from_log() {
    open_panel(true);
}

#[cfg(target_arch = "x86_64")]
pub(super) fn owns(id: u64) -> bool {
    PANEL.get().is_some_and(|p| p.modal == id)
}

fn open_panel(nested: bool) {
    if PANEL.get().is_some() || modal::has_open_panel() != nested {
        return;
    }
    modal::open_with_width("Notification Settings", render, closed, 560.0);
    if let Some(modal) = modal::active_id() {
        PANEL.set(Some(Panel {
            modal,
            generation: plugin_settings::next_generation(),
            result: None,
        }));
    }
}

fn closed() {
    if let Some(panel) = PANEL.take() {
        native_controls::close_settings_sliders(panel.generation);
    }
}

fn change(control: Control, token: u64, apply: impl FnOnce(&mut Profile) -> bool) {
    let Some(mut panel) = PANEL
        .get()
        .filter(|p| p.accepts(modal::active_id(), control, token))
    else {
        return;
    };
    let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    let was_enabled = (control == Control::Style).then(|| preferences::editable(&app.profile));
    let mut retired = None;
    if app.writable && apply(&mut app.profile) {
        panel.result = Some(match app.try_save() {
            Ok(()) => {
                if let Some(was_enabled) = was_enabled {
                    retired = panel.rebind_after_style_change(
                        was_enabled,
                        preferences::editable(&app.profile),
                    );
                }
                "Preference saved."
            }
            Err(message) => message,
        });
        PANEL.set(Some(panel));
    }
    drop(app);
    if let Some(generation) = retired {
        native_controls::close_settings_sliders(generation);
    }
    refresh::redraw();
}

fn style_changed(token: u64, value: &str) {
    change(Control::Style, token, |profile| {
        preferences::set_style(profile, value)
    });
}

fn position_changed(token: u64, value: &str) {
    let position = match value {
        "bottom-right" => Position::BottomRight,
        "top-right" => Position::TopRight,
        _ => return,
    };
    change(Control::Position, token, |profile| {
        preferences::set_position(profile, position)
    });
}

fn set_timeout_from_slider(profile: &mut Profile, seconds: f32) -> bool {
    let Ok(settings) = preferences::shared(profile) else {
        return false;
    };
    // A redraw can represent the saved milliseconds only as f32 seconds.
    // Keep that full saved value until the slider changes its displayed value.
    if seconds == (settings.timeout_ms / 1000.0) as f32 {
        return false;
    }
    let ms = f64::from(seconds) * 1000.0;
    // Native 19.8s would otherwise persist as 19799.999237060547 ms.
    // Only use the whole millisecond when it maps to this exact thumb value.
    let saved = if (ms.round() / 1000.0) as f32 == seconds {
        ms.round()
    } else {
        ms
    };
    preferences::set_timeout(profile, saved)
}

fn timeout_changed(token: u64, seconds: f32) {
    change(Control::Timeout, token, |profile| {
        set_timeout_from_slider(profile, seconds)
    });
}

fn log_limit_marker(value: f64) -> Option<u64> {
    LOG_LIMIT_MARKERS
        .into_iter()
        .find(|&marker| marker as f64 == value)
}

fn log_limit_changed(token: u64, value: f32) {
    if let Some(limit) = log_limit_marker(f64::from(value)) {
        change(Control::LogLimit, token, |profile| {
            preferences::set_log_limit(profile, limit)
        });
    }
}

fn log_limit_selected(token: u64, value: &str) {
    if let Ok(limit) = value.parse::<u64>() {
        change(Control::LogLimit, token, |profile| {
            preferences::set_log_limit(profile, limit)
        });
    }
}

fn style_selection(profile: &Profile) -> Option<&'static str> {
    let saved = profile
        .platform
        .settings()
        .get("notifications")
        .and_then(|fields| fields.get("useNative"));
    match saved {
        None | Some(Value::Null) => Some("not-focused"),
        Some(Value::String(value)) => STYLE_CHOICES
            .into_iter()
            .find_map(|(choice, _)| (choice == value.as_str()).then_some(choice)),
        _ => None,
    }
}

fn log_limit_label(limit: u64) -> String {
    if limit == 200 {
        "∞".into()
    } else {
        limit.to_string()
    }
}

fn push_select(
    b: &Builder,
    mut root: RawDiv,
    id: &str,
    choices: &[(String, String)],
    selected: &str,
    token: u64,
    changed: fn(u64, &str),
) -> RawDiv {
    if supports_push_any()
        && let Some(mut select) = native_controls::select(id, choices, selected, token, changed)
    {
        b.push_any(&mut root, &mut select);
        root
    } else {
        b.push_div(root, paragraph(b, "", "This selector is unavailable."))
    }
}

fn render(_: *mut c_void, native_app: *mut c_void) -> Option<RawDiv> {
    let panel = PANEL
        .get()
        .filter(|p| Some(p.modal) == modal::active_id())?;
    let (settings, style, available, in_app) = {
        let app = APP.lock().unwrap_or_else(PoisonError::into_inner);
        (
            preferences::shared(&app.profile),
            style_selection(&app.profile),
            app.writable && preferences::controls_available(&app.profile),
            preferences::editable(&app.profile),
        )
    };
    let b = Builder {
        sym: SYMBOLS.get()?,
    };
    let mut root = b.v_stack(10.0);
    b.style_div(&mut root, |s| s.length(s.at.size[0], W_FULL));
    let Ok(settings) = settings else {
        return Some(b.push_div(
            root,
            paragraph(
                &b,
                "Settings unavailable",
                "The saved notification settings contain an unsupported value. Your settings were kept.",
            ),
        ));
    };
    if !available {
        return Some(b.push_div(
            root,
            paragraph(
                &b,
                "Settings unavailable",
                "These notification settings cannot be edited. Your saved values were kept.",
            ),
        ));
    }

    let style_note = if style.is_some() {
        "Desktop notification delivery is unavailable."
    } else {
        "The saved style is unrecognized. Choose a style to replace it. Desktop delivery is unavailable."
    };
    root = b.push_div(root, paragraph(&b, "Notification Style", style_note));
    let styles = STYLE_CHOICES.map(|(key, label)| (key.into(), label.into()));
    root = push_select(
        &b,
        root,
        "embercord-notification-style",
        &styles,
        style.unwrap_or(""),
        panel.token(Control::Style),
        style_changed,
    );

    let position = match settings.position {
        Position::BottomRight => "bottom-right",
        Position::TopRight => "top-right",
    };
    root = b.push_div(root, paragraph(&b, "Notification Position", ""));
    if in_app {
        let choices = [
            ("bottom-right".into(), "Bottom Right".into()),
            ("top-right".into(), "Top Right".into()),
        ];
        root = push_select(
            &b,
            root,
            "embercord-notification-position",
            &choices,
            position,
            panel.token(Control::Position),
            position_changed,
        );
    } else {
        root = b.push_div(root, paragraph(&b, "", "Disabled in desktop-only mode."));
    }

    let seconds = settings.timeout_ms / 1000.0;
    let in_range = (0.0..=20.0).contains(&seconds);
    let label = if in_range {
        format!("Notification Timeout   {seconds:.2}s")
    } else {
        "Notification Timeout".to_string()
    };
    let timeout_note = if in_app {
        "Set to 0s to keep alerts on screen until dismissed."
    } else {
        "Disabled in desktop-only mode."
    };
    root = b.push_div(root, paragraph(&b, &label, timeout_note));
    if in_app {
        if in_range
            && supports_push_any()
            && let Some(mut slider) = unsafe {
                // SAFETY: render supplies the live UI App outside any SliderState lease.
                // Seconds retain the native fractional keyboard step.
                native_controls::slider(
                    Control::Timeout as usize,
                    "embercord-notification-timeout",
                    MARKERS_SECONDS,
                    false,
                    seconds,
                    panel.token(Control::Timeout),
                    timeout_changed,
                    native_app,
                )
            }
        {
            b.push_any(&mut root, &mut slider);
        } else {
            root = b.push_div(
                root,
                paragraph(
                    &b,
                    "",
                    "The timeout slider is unavailable. Your saved value was kept.",
                ),
            );
        }
    }

    if let Some(limit) = log_limit_marker(settings.log_limit) {
        let label = format!("Notification Log Limit   {}", log_limit_label(limit));
        root = b.push_div(
            root,
            paragraph(&b, &label, "0 disables logging. ∞ keeps all notifications."),
        );
        let markers = LOG_LIMIT_MARKERS.map(|marker| marker as f64);
        if supports_push_any()
            && let Some(mut slider) = unsafe {
                // SAFETY: same current UI App lease. The log limit has its own slot and token.
                native_controls::slider(
                    Control::LogLimit as usize,
                    "embercord-notification-log-limit",
                    &markers,
                    true,
                    settings.log_limit,
                    panel.token(Control::LogLimit),
                    log_limit_changed,
                    native_app,
                )
            }
        {
            b.push_any(&mut root, &mut slider);
        } else {
            root = b.push_div(
                root,
                paragraph(&b, "", "The log-limit slider is unavailable."),
            );
        }
    } else {
        root = b.push_div(
            root,
            paragraph(
                &b,
                "Notification Log Limit",
                "The saved limit is outside the available choices. Choose a new limit to replace it.",
            ),
        );
        let choices = LOG_LIMIT_MARKERS.map(|marker| (marker.to_string(), log_limit_label(marker)));
        root = push_select(
            &b,
            root,
            "embercord-notification-log-limit-choice",
            &choices,
            "",
            panel.token(Control::LogLimit),
            log_limit_selected,
        );
    }

    Some(b.push_div(
        root,
        paragraph(
            &b,
            "",
            panel.result.unwrap_or("Changes save automatically."),
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn notification_panel_rejects_replaced_covered_and_closed_callbacks() {
        let first = Panel {
            modal: 7,
            generation: 1,
            result: None,
        };
        let next = Panel {
            modal: 8,
            generation: 2,
            result: None,
        };
        let timeout = first.token(Control::Timeout);
        assert!(first.accepts(Some(7), Control::Timeout, timeout));
        assert!(!first.accepts(None, Control::Timeout, timeout));
        assert!(!first.accepts(Some(8), Control::Timeout, timeout));
        assert!(!first.accepts(Some(7), Control::LogLimit, timeout));
        assert!(!next.accepts(Some(8), Control::Timeout, timeout));
        assert!(next.accepts(Some(8), Control::Timeout, next.token(Control::Timeout)));
    }

    #[test]
    fn notification_panel_retires_timeout_after_desktop_only_round_trip() {
        let mut panel = Panel {
            modal: 7,
            generation: plugin_settings::next_generation(),
            result: None,
        };
        let timeout = panel.token(Control::Timeout);
        let limit = panel.token(Control::LogLimit);
        assert!(panel.rebind_after_style_change(true, true).is_none());
        assert_eq!(
            panel.rebind_after_style_change(true, false),
            Some((timeout >> 32) as u32)
        );
        let desktop = panel.token(Control::LogLimit);
        assert!(panel.accepts(Some(7), Control::LogLimit, desktop));
        assert!(!panel.accepts(Some(7), Control::Timeout, timeout));
        assert!(panel.rebind_after_style_change(false, true).is_some());
        assert!(!panel.accepts(Some(7), Control::Timeout, timeout));
        assert!(!panel.accepts(Some(7), Control::LogLimit, limit));
        assert!(!panel.accepts(Some(7), Control::LogLimit, desktop));
        assert!(panel.accepts(Some(7), Control::Timeout, panel.token(Control::Timeout)));
    }

    #[test]
    fn notification_panel_preserves_imported_choices_and_timeout_precision() {
        let mut profile = Profile::default();
        assert_eq!(style_selection(&profile), Some("not-focused"));
        profile.platform.settings_mut().insert(
            "notifications".into(),
            json!({"useNative": "future-style", "logLimit": 37.5, "timeout": 1_234.125}),
        );
        let saved = profile.clone();
        let settings = preferences::shared(&profile).unwrap();
        assert_eq!(style_selection(&profile), None);
        assert_eq!(log_limit_marker(settings.log_limit), None);
        let rendered = (settings.timeout_ms / 1000.0) as f32;
        assert!(!set_timeout_from_slider(&mut profile, rendered));
        assert_eq!(profile, saved);
        let next = rendered + 0.1;
        assert!(set_timeout_from_slider(&mut profile, next));
        assert_eq!(
            preferences::shared(&profile).unwrap().timeout_ms,
            f64::from(next) * 1000.0,
        );
        assert_eq!(
            profile.platform.settings()["notifications"]["useNative"],
            json!("future-style")
        );
        assert_eq!(
            profile.platform.settings()["notifications"]["logLimit"],
            json!(37.5)
        );
        assert_eq!(log_limit_marker(200.0), Some(200));
        assert_eq!(log_limit_marker(50.1), None);
        assert!(set_timeout_from_slider(&mut profile, 19.8));
        assert_eq!(preferences::shared(&profile).unwrap().timeout_ms, 19_800.0);
    }
}
