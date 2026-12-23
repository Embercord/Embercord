//! NotificationRules' source-ordered custom panel. Uses the shared native modal/controls and
//! commits one leaf through the current settings owner; no private store or feature enable gate.
use crate::{
    fields,
    gpui::{self, BtnSize, BtnVariant, RawDiv, RcFnVtbl},
    modal, refresh,
};
use embercord_features::notification_rules as rules;
use serde_json::Value;
use std::{
    ffi::c_void,
    ptr,
    sync::{
        LazyLock, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
};

const PLUGIN: &str = "NotificationRules";
#[derive(Clone, Copy)]
enum Kind {
    Boolean,
    Text { multiline: bool },
    Number { minimum: f64 },
}
struct Field {
    key: &'static str,
    label: &'static str,
    kind: Kind,
}
const FIELDS: &[Field] = &[
    Field {
        key: "watchUsersEnabled",
        label: "Watch users",
        kind: Kind::Boolean,
    },
    Field {
        key: "watchedUserIds",
        label: "Watched user IDs",
        kind: Kind::Text { multiline: true },
    },
    Field {
        key: "watchChannelsEnabled",
        label: "Watch channels",
        kind: Kind::Boolean,
    },
    Field {
        key: "watchedChannelIds",
        label: "Watched channel IDs",
        kind: Kind::Text { multiline: true },
    },
    Field {
        key: "keywordsEnabled",
        label: "Keywords",
        kind: Kind::Boolean,
    },
    Field {
        key: "keywords",
        label: "Keywords, one per line",
        kind: Kind::Text { multiline: true },
    },
    Field {
        key: "caseSensitiveKeywords",
        label: "Case sensitive keywords",
        kind: Kind::Boolean,
    },
    Field {
        key: "excludedUserIds",
        label: "Excluded user IDs",
        kind: Kind::Text { multiline: true },
    },
    Field {
        key: "excludedChannelIds",
        label: "Excluded channel IDs",
        kind: Kind::Text { multiline: true },
    },
    Field {
        key: "excludedGuildIds",
        label: "Excluded server IDs",
        kind: Kind::Text { multiline: true },
    },
    Field {
        key: "ignoreBots",
        label: "Ignore bots",
        kind: Kind::Boolean,
    },
    Field {
        key: "notifyForOwnMessages",
        label: "Notify for my own messages",
        kind: Kind::Boolean,
    },
    Field {
        key: "quietHoursEnabled",
        label: "Quiet hours",
        kind: Kind::Boolean,
    },
    Field {
        key: "quietHoursStart",
        label: "Start (HH:MM)",
        kind: Kind::Text { multiline: false },
    },
    Field {
        key: "quietHoursEnd",
        label: "End (HH:MM)",
        kind: Kind::Text { multiline: false },
    },
    Field {
        key: "digestMode",
        label: "Digest mode",
        kind: Kind::Boolean,
    },
    Field {
        key: "digestIntervalMinutes",
        label: "Digest interval, minutes",
        kind: Kind::Number { minimum: 1.0 },
    },
    Field {
        key: "cooldownSeconds",
        label: "Immediate cooldown, seconds",
        kind: Kind::Number { minimum: 0.0 },
    },
    Field {
        key: "includeMessagePreview",
        label: "Include message preview",
        kind: Kind::Boolean,
    },
];
static DEFAULTS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::to_value(rules::Options::default()).expect("source defaults serialize")
});

#[derive(Clone, Copy, PartialEq)]
enum Owner {
    About(u32),
    Command,
}
#[derive(Clone)]
struct Session {
    serial: u32,
    owner: Owner,
    notice: String,
}
#[derive(Default)]
struct Panels {
    about: Option<Session>,
    commands: Vec<Session>,
    rendered: Option<u32>,
}
impl Panels {
    fn current(&self, serial: u32) -> Option<&Session> {
        if self.rendered != Some(serial) {
            return None;
        }
        self.about
            .as_ref()
            .filter(|state| state.serial == serial)
            .or_else(|| {
                self.commands
                    .iter()
                    .rev()
                    .find(|state| state.serial == serial)
            })
    }
    fn report(&mut self, serial: u32, error: Option<&str>) {
        if self.rendered != Some(serial) {
            return;
        }
        let current = self
            .about
            .as_mut()
            .filter(|state| state.serial == serial)
            .or_else(|| {
                self.commands
                    .iter_mut()
                    .rev()
                    .find(|state| state.serial == serial)
            });
        if let Some(current) = current {
            current.notice = error.unwrap_or("").into();
        }
    }
    fn close_command(&mut self) {
        if let Some(closed) = self.commands.pop()
            && self.rendered == Some(closed.serial)
        {
            self.rendered = None;
        }
    }
}
static PANELS: Mutex<Panels> = Mutex::new(Panels {
    about: None,
    commands: Vec::new(),
    rendered: None,
});
static NEXT: AtomicU32 = AtomicU32::new(1);
fn session(owner: Owner) -> Option<Session> {
    let serial = NEXT
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1)
        })
        .ok()?;
    Some(Session {
        serial,
        owner,
        notice: String::new(),
    })
}
fn token(serial: u32, index: usize) -> u64 {
    (u64::from(serial) << 32) | index as u64
}
fn active(token: u64) -> Option<Session> {
    let current = {
        let held = PANELS.lock().unwrap_or_else(PoisonError::into_inner);
        held.current((token >> 32) as u32)?.clone()
    };
    match current.owner {
        Owner::About(generation) if !crate::plugin_settings::is_open(PLUGIN, generation) => None,
        _ => Some(current),
    }
}
fn report(token: u64, error: Option<&str>) {
    let mut held = PANELS.lock().unwrap_or_else(PoisonError::into_inner);
    held.report((token >> 32) as u32, error);
    drop(held);
    refresh::redraw();
}

enum Edit<'a> {
    Boolean(bool),
    Text(&'a str),
}
fn js_whitespace(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}
fn number(text: &str) -> f64 {
    let text = text.trim_matches(js_whitespace);
    if text.is_empty() {
        return 0.0;
    }
    match text {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let radix = if text.starts_with("0x") || text.starts_with("0X") {
        Some(16)
    } else if text.starts_with("0b") || text.starts_with("0B") {
        Some(2)
    } else if text.starts_with("0o") || text.starts_with("0O") {
        Some(8)
    } else {
        None
    };
    if let Some(radix) = radix {
        if text.len() == 2 {
            return f64::NAN;
        }
        return text[2..]
            .chars()
            .try_fold(0.0, |value, c| {
                c.to_digit(radix)
                    .map(|digit| value * f64::from(radix) + f64::from(digit))
            })
            .unwrap_or(f64::NAN);
    }
    if !text
        .bytes()
        .all(|c| c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.' | b'e' | b'E'))
    {
        return f64::NAN;
    }
    text.parse().unwrap_or(f64::NAN)
}
fn commit(
    index: usize,
    edit: Edit<'_>,
    mut save: impl FnMut(&str, Value) -> bool,
) -> Result<(), &'static str> {
    let field = FIELDS.get(index).ok_or("This editor is unavailable.")?;
    let value = match (field.kind, edit) {
        (Kind::Boolean, Edit::Boolean(value)) => value.into(),
        (Kind::Text { .. }, Edit::Text(value)) => value.into(),
        (Kind::Number { minimum }, Edit::Text(value)) => {
            let value = rules::editor_number(number(value), minimum);
            // Match the shared editor's safe-integer representation after Number conversion,
            // so an ordinary controlled input such as 1 does not redraw as "1.0".
            if value.fract() == 0.0 && value.abs() <= 9_007_199_254_740_991.0 {
                (value as i64).into()
            } else {
                Value::Number(
                    serde_json::Number::from_f64(value)
                        .ok_or("This number cannot be saved by native settings yet.")?,
                )
            }
        }
        _ => return Err("This editor is unavailable."),
    };
    save(field.key, value)
        .then_some(())
        .ok_or("Could not save the preference.")
}
fn edit(token: u64, value: Edit<'_>) {
    if active(token).is_none() {
        return;
    }
    let result = commit(token as u32 as usize, value, |key, value| {
        gpui::set_plugin_setting(PLUGIN, key, value)
    });
    if result.is_ok()
        && let Some(field) = FIELDS.get(token as u32 as usize)
    {
        crate::plugin_settings::resync_option(PLUGIN, field.key);
    }
    report(token, result.err());
}
fn text_changed(token: u64, text: &str) {
    edit(token, Edit::Text(text));
}
static SWITCH: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: switched as *const c_void,
    call_mut: switched as *const c_void,
    call: switched as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn switched(
    data: *const u64,
    checked: u8,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: shared native Switch Rc owns this initialized u64 token.
        edit(
            unsafe { data.read_unaligned() },
            Edit::Boolean(checked != 0),
        );
    });
    // Settings is a cached view: a platform redraw alone reuses its last frame, so the
    // switch and any save error showed only after the next input. Notify the owner.
    let _ = std::panic::catch_unwind(|| crate::modal::notify_input(window, app));
}
static PREVIEW: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: preview as *const c_void,
    call_mut: preview as *const c_void,
    call: preview as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn preview(data: *const u64, _: *const c_void, _: *mut c_void, _: *mut c_void) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let token = unsafe { data.read_unaligned() };
        if active(token).is_some() {
            report(token, Some("Notification preview is not available yet."));
        }
    });
}
fn label(mut parent: RawDiv, text: &str) -> Option<RawDiv> {
    let mut text = gpui::label(text, 14.0)?;
    gpui::style_div(&mut text, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
        crate::native_controls::wrap_text(style, false);
    });
    parent = gpui::push_div(parent, text);
    Some(parent)
}
fn panel(state: &Session, window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    // Either source surface may sit above the other in the native modal history. The panel
    // actually being rendered owns callbacks; a retained command never outranks a visible About.
    PANELS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .rendered = Some(state.serial);
    // Take one fresh published preference; hold no settings or panel lock during native builders.
    let preference = gpui::plugin_preference(PLUGIN);
    let mut body = gpui::v_stack(16.0)?;
    gpui::style_div(&mut body, |style| {
        style.length(style.at.size[0], gpui::W_FULL)
    });
    for (title, range) in [
        ("Match messages", 0..7),
        ("Exclude and filter", 7..12),
        ("Delivery", 12..19),
    ] {
        let mut card = gpui::card(10.0, 14.0, 10.0, 0.2)?;
        let mut heading = gpui::label(title, 16.0)?;
        gpui::style_div(&mut heading, |style| style.font_weight(600.0));
        card = gpui::push_div(card, heading);
        for index in range {
            let field = &FIELDS[index];
            let value = preference
                .settings
                .get(field.key)
                .or_else(|| DEFAULTS.get(field.key))?;
            let token = token(state.serial, index);
            match field.kind {
                Kind::Boolean => {
                    if let Some(mut control) = gpui::raw_switch_row(
                        &format!("embercord-notification-rule-switch-{index}"),
                        field.label,
                        None,
                        value.as_bool().unwrap_or(false),
                        &raw const SWITCH,
                        token,
                    ) {
                        gpui::style_div(&mut control, |style| {
                            style.lengths(&style.at.padding, gpui::gpui_px(0.0));
                            style.length(style.at.min_size[1], gpui::gpui_px(0.0));
                        });
                        card = gpui::push_div(card, control);
                    } else {
                        card = label(card, &format!("{} — editor unavailable", field.label))?;
                    }
                    if !value.is_boolean() {
                        card = label(
                            card,
                            "Saved value has an unsupported type and is kept until you edit this field.",
                        )?;
                    }
                }
                kind => {
                    let mut block = label(gpui::v_stack(6.0)?, field.label)?;
                    let initial = match kind {
                        Kind::Text { .. } => value.as_str().unwrap_or("").to_owned(),
                        Kind::Number { .. } => {
                            if value.is_number() {
                                value.to_string()
                            } else {
                                String::new()
                            }
                        }
                        Kind::Boolean => unreachable!(),
                    };
                    let scope = if state.owner == Owner::Command {
                        "command"
                    } else {
                        "about"
                    };
                    let key = format!("embercord-notification-rule-{scope}-{index}");
                    // SAFETY: shared modal renderer supplies live Window/App on GPUI's UI thread.
                    let control = gpui::supports_push_any()
                        .then(|| unsafe {
                            if matches!(kind, Kind::Text { multiline: true }) {
                                fields::multiline_input(&key, &initial, "", window, app)
                            } else {
                                fields::input(&key, &initial, "", window, app)
                            }
                        })
                        .flatten();
                    if let Some(mut control) = control {
                        // Refresh saved values after another surface's edit or a rejected save.
                        // Setters suppress observers; tokens replace callbacks from older openings.
                        let ready = unsafe {
                            (fields::value(&key, app).as_deref() == Some(initial.as_str())
                                || fields::set_value_checked(&key, &initial, app) == Some(true))
                                && fields::observe_with_token(&key, token, text_changed, app)
                                    .is_some()
                        };
                        // Transfer the constructed owned element even when field observation
                        // is unavailable. The explicit notice must not discard native ownership.
                        gpui::push_any(&mut block, &mut control);
                        if !ready {
                            block = label(block, "This editor is not available yet.")?;
                        }
                    } else {
                        block = label(block, "This editor is not available yet.")?;
                    }
                    if matches!(kind, Kind::Text { .. }) && !value.is_string()
                        || matches!(kind, Kind::Number { .. }) && !value.is_number()
                    {
                        block = label(
                            block,
                            "Saved value has an unsupported type and is kept until you edit this field.",
                        )?;
                    }
                    card = gpui::push_div(card, block);
                }
            }
        }
        if title == "Delivery" {
            // No installed native/in-app notification provider exists yet. The source preview
            // has no navigation callback; do not substitute a toast or claim a delivery.
            if let Some(button) = gpui::build_raw_button_state(
                "embercord-notification-rule-preview",
                "Show notification preview",
                BtnVariant::Secondary,
                BtnSize::Small,
                &raw const PREVIEW,
                token(state.serial, FIELDS.len()),
                true,
            ) {
                card = gpui::push_raw_button(card, button);
            }
            card = label(card, "Notification preview is not available yet.")?;
        }
        body = gpui::push_div(body, card);
    }
    if !state.notice.is_empty() {
        body = label(body, &state.notice)?;
    }
    Some(body)
}

/// Same source panel is placed before the generic plugin modal's ordinary Settings section.
pub fn settings_about(generation: u32, window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let state = {
        let mut held = PANELS.lock().unwrap_or_else(PoisonError::into_inner);
        if held
            .about
            .as_ref()
            .is_none_or(|current| current.owner != Owner::About(generation))
        {
            held.about = session(Owner::About(generation));
        }
        held.about.clone()?
    };
    panel(&state, window, app)
}
/// Option-free `notification-rules` command target. No enabled check: source panels stay usable
/// while disabled. Existing modal history owns nesting and restores the previous panel on close.
pub fn open() -> bool {
    if !modal::available() {
        return false;
    }
    let Some(state) = session(Owner::Command) else {
        return false;
    };
    {
        let mut held = PANELS.lock().unwrap_or_else(PoisonError::into_inner);
        held.commands.push(state);
        held.rendered = None;
    }
    modal::open_with_width("Notification Rules", render, closed, 680.0);
    true
}
fn render(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let state = PANELS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .commands
        .last()?
        .clone();
    panel(&state, window, app)
}
fn closed() {
    PANELS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .close_command();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rendered_about_and_command_own_only_their_current_callbacks() {
        let mut panels = Panels {
            about: Some(Session {
                serial: 2,
                owner: Owner::About(10),
                notice: String::new(),
            }),
            commands: vec![Session {
                serial: 1,
                owner: Owner::Command,
                notice: String::new(),
            }],
            rendered: Some(1),
        };
        assert!(panels.current(1).is_some());
        assert!(panels.current(2).is_none());
        // Opening the source About panel above an existing command changes the owner.
        panels.rendered = Some(2);
        assert!(panels.current(2).is_some());
        assert!(panels.current(1).is_none());
        panels.report(1, Some("stale command"));
        panels.report(2, Some("About save failed"));
        assert!(panels.commands[0].notice.is_empty());
        assert_eq!(panels.about.as_ref().unwrap().notice, "About save failed");
        // Native history restores the retained command: its own token works again.
        panels.rendered = Some(1);
        panels.report(1, Some("Command save failed"));
        assert_eq!(panels.commands[0].notice, "Command save failed");
        assert!(panels.current(2).is_none());
        panels.close_command();
        assert!(panels.current(1).is_none());
        assert_eq!(panels.rendered, None);
    }
    #[test]
    fn edits_save_one_source_leaf_immediately_and_refusal_keeps_committed_values() {
        let mut preference = embercord_core::Preference::default();
        preference
            .settings
            .insert("future".into(), serde_json::json!({"keep":null}));
        let index = |key| FIELDS.iter().position(|field| field.key == key).unwrap();
        let mut save = |key: &str, value| {
            preference.settings.insert(key.into(), value);
            true
        };
        commit(
            index("watchedUserIds"),
            Edit::Text(" opaque,  001\n"),
            &mut save,
        )
        .unwrap();
        commit(
            index("quietHoursStart"),
            Edit::Text("not a time"),
            &mut save,
        )
        .unwrap();
        commit(index("watchUsersEnabled"), Edit::Boolean(false), &mut save).unwrap();
        commit(
            index("digestIntervalMinutes"),
            Edit::Text("junk"),
            &mut save,
        )
        .unwrap();
        commit(index("cooldownSeconds"), Edit::Text("-2"), &mut save).unwrap();
        assert_eq!(preference.settings["watchedUserIds"], " opaque,  001\n");
        assert_eq!(preference.settings["quietHoursStart"], "not a time");
        assert_eq!(preference.settings["watchUsersEnabled"], false);
        assert_eq!(
            preference.settings["digestIntervalMinutes"].as_f64(),
            Some(1.0)
        );
        assert_eq!(preference.settings["cooldownSeconds"].as_f64(), Some(0.0));
        assert_eq!(
            preference.settings["future"],
            serde_json::json!({"keep":null})
        );
        let before = preference.clone();
        assert_eq!(
            commit(index("watchUsersEnabled"), Edit::Boolean(true), |_, _| {
                false
            }),
            Err("Could not save the preference.")
        );
        assert!(
            commit(
                index("digestIntervalMinutes"),
                Edit::Text("Infinity"),
                |_, _| panic!("unsupported number must not save")
            )
            .is_err()
        );
        assert_eq!(preference, before);
        for (text, expected) in [
            ("", 0.0),
            ("0x10", 16.0),
            ("0b11", 3.0),
            ("0o10", 8.0),
            ("1.", 1.0),
            ("\u{feff}+2\u{feff}", 2.0),
        ] {
            assert_eq!(number(text), expected);
        }
        assert!(number("inf").is_nan());
        assert!(number("\u{85}2").is_nan());
    }
}
