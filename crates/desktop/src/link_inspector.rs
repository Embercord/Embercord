//! Native LinkInspector settings/results, faithfully derived from the local GPL Vencord plugin.
use crate::{
    fields,
    gpui::{self, BtnSize, BtnVariant, RawDiv, RcFnVtbl, W_FULL, gpui_px},
    modal, refresh,
};
use embercord_features::links::{self, Inspector, Options};
use std::{
    ffi::c_void,
    ptr,
    sync::{Mutex, PoisonError},
};
const EXTRA: &str = "embercord-link-inspector-extra";
const EXAMPLE: &str = "embercord-link-inspector-example";
const SAVE_ERROR: &str = "Could not save the preference.";
const COPY_ERROR: &str = "Could not copy to clipboard.";
const OPEN_ERROR: &str = "Could not open the URL.";
const TOGGLES: [(&str, &str); 7] = [
    ("showMessageMenu", "Show Inspect Links in message menu"),
    ("stripTracking", "Remove tracking parameters"),
    ("warnHttp", "Unencrypted HTTP"),
    ("warnPunycode", "Punycode domains"),
    ("warnIpAddress", "Raw IP addresses"),
    ("warnExecutable", "Executable downloads"),
    ("showOpenButton", "Show Open button"),
];
#[derive(Clone, Default)]
struct State {
    urls: Vec<String>,
    settings: bool,
    init: bool,
    generation: u32,
    notice: String,
    extra_resync: bool,
}
static STATE: Mutex<State> = Mutex::new(State {
    urls: Vec::new(),
    settings: false,
    init: false,
    generation: 0,
    notice: String::new(),
    extra_resync: false,
});
static HISTORY: Mutex<Vec<State>> = Mutex::new(Vec::new());
static GENERATION: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
fn retain_previous(s: &State) {
    if s.settings || !s.urls.is_empty() {
        HISTORY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(s.clone());
    }
}
pub fn enabled() -> bool {
    gpui::plugin_preference("LinkInspector").requested_enabled
}
pub fn register_message_menu() {
    let _ = crate::context_menu::register_including_retained("LinkInspector", message_menu);
}
fn message_menu(
    context: &crate::context_menu::MessageMenuContext<'_>,
) -> Vec<crate::context_menu::Contribution> {
    if !enabled() || !options().show_message_menu {
        return Vec::new();
    }
    let Some(content) = context.content() else {
        return Vec::new();
    };
    let urls = links::extract(&content)
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let Some(label) = links::message_menu_label(urls.len()) else {
        return Vec::new();
    };
    vec![crate::context_menu::Contribution::action(
        "vc-link-inspector",
        label,
        move |_, _| {
            if enabled() {
                open(urls.clone())
            }
        },
    )]
}
pub fn options() -> Options {
    let p = gpui::plugin_preference("LinkInspector");
    let b = |key| {
        p.settings
            .get(key)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true)
    };
    Options {
        strip_tracking: b("stripTracking"),
        extra_tracking_parameters: p
            .settings
            .get("extraTrackingParameters")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        warn_http: b("warnHttp"),
        warn_punycode: b("warnPunycode"),
        warn_ip_address: b("warnIpAddress"),
        warn_executable: b("warnExecutable"),
        show_open_button: b("showOpenButton"),
        show_message_menu: b("showMessageMenu"),
    }
}
pub fn open(urls: Vec<String>) {
    if urls.is_empty() {
        return;
    }
    {
        let mut s = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        retain_previous(&s);
        s.urls = urls;
        s.settings = false;
        s.init = false;
        s.notice.clear();
        s.extra_resync = false;
        s.generation = GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    modal::open("Link Inspector", render, closed);
}
pub fn open_settings() {
    {
        let mut s = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        retain_previous(&s);
        s.urls.clear();
        s.settings = true;
        s.init = true;
        s.notice.clear();
        s.extra_resync = false;
        s.generation = GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    modal::open("Link Inspector", render, closed);
}
pub fn closed() {
    let previous = HISTORY
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop()
        .unwrap_or_default();
    *STATE.lock().unwrap_or_else(PoisonError::into_inner) = previous;
}
static BUTTON: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: button as *const c_void,
    call_mut: button as *const c_void,
    call: button as *const c_void,
    extra: ptr::null(),
};
static SWITCH: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: switched as *const c_void,
    call_mut: switched as *const c_void,
    call: switched as *const c_void,
    extra: ptr::null(),
};
fn token(generation: u32, action: u32) -> u64 {
    (u64::from(generation) << 32) | u64::from(action)
}
fn notice(text: &str) {
    STATE.lock().unwrap_or_else(PoisonError::into_inner).notice = text.to_owned();
    refresh::redraw();
}
fn clear_matching_notice(state: &mut State, generation: u32, error: &str) -> bool {
    if state.generation == generation && state.notice == error {
        state.notice.clear();
        true
    } else {
        false
    }
}
fn action_succeeded(generation: u32, error: &str) {
    let cleared = clear_matching_notice(
        &mut STATE.lock().unwrap_or_else(PoisonError::into_inner),
        generation,
        error,
    );
    if cleared {
        refresh::redraw()
    }
}
fn saved(state: &mut State, generation: u32, success: bool, extra: bool) {
    if !state.settings || state.generation != generation {
        return;
    }
    if success {
        clear_matching_notice(state, generation, SAVE_ERROR);
        if extra {
            state.extra_resync = false
        }
    } else {
        state.notice = SAVE_ERROR.into();
        state.extra_resync |= extra;
    }
}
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
        // SAFETY: callback's Rc holds this stable u64 token.
        let token = unsafe { data.read_unaligned() };
        let generation = (token >> 32) as u32;
        let index = (token & 0xffff_ffff) as usize;
        if STATE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
            != generation
        {
            return;
        }
        if let Some((key, _)) = TOGGLES.get(index) {
            let success = gpui::set_plugin_setting("LinkInspector", key, (checked != 0).into());
            saved(
                &mut STATE.lock().unwrap_or_else(PoisonError::into_inner),
                generation,
                success,
                false,
            );
            refresh::redraw();
        }
    });
    // Settings is a cached view: a platform redraw alone reuses its last frame, so the
    // switch and any save error showed only after the next input. Notify the owner.
    let _ = std::panic::catch_unwind(|| crate::modal::notify_input(window, app));
}
fn accepts_extra_change(state: &State, token: u64) -> bool {
    state.settings && state.generation != 0 && state.generation == (token >> 32) as u32
}
fn extra_changed(token: u64, text: &str) {
    if !accepts_extra_change(&STATE.lock().unwrap_or_else(PoisonError::into_inner), token) {
        return;
    }
    let success = text == options().extra_tracking_parameters
        || gpui::set_plugin_setting("LinkInspector", "extraTrackingParameters", text.into());
    saved(
        &mut STATE.lock().unwrap_or_else(PoisonError::into_inner),
        (token >> 32) as u32,
        success,
        true,
    );
    refresh::redraw();
}
unsafe extern "C" fn button(data: *const u64, _: *const c_void, _: *mut c_void, app: *mut c_void) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: callback Rc owns this stable payload.
        let value = unsafe { data.read_unaligned() };
        let generation = (value >> 32) as u32;
        let action = value as u32;
        let raw = {
            let s = STATE.lock().unwrap_or_else(PoisonError::into_inner);
            if s.generation != generation {
                return;
            }
            s.urls
                .get((action.saturating_sub(100) / 2) as usize)
                .cloned()
        };
        if action == 1 {
            // SAFETY: the callback provides the live App on GPUI's thread.
            if let Some(text) = unsafe { fields::value(EXAMPLE, app) } {
                open(
                    links::extract(&text)
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                );
            }
        } else if action >= 100
            && let Some(raw) = raw
        {
            let clean = Inspector::new(options(), "").inspect(&raw).clean;
            if action.is_multiple_of(2) {
                if crate::link_actions::copy(&clean) {
                    action_succeeded(generation, COPY_ERROR);
                    modal::success_toast("Copied to clipboard!");
                } else {
                    notice(COPY_ERROR);
                }
            } else if options().show_open_button {
                if crate::link_actions::open(&clean) {
                    action_succeeded(generation, OPEN_ERROR)
                } else {
                    notice(OPEN_ERROR)
                }
            }
        }
    });
}
fn text(parent: RawDiv, title: &str, subtitle: &str) -> Option<RawDiv> {
    Some(gpui::push_div(parent, gpui::text_block(title, subtitle)?))
}
fn wrapped_text(parent: RawDiv, text: &str) -> Option<RawDiv> {
    let mut label = gpui::label(text, 14.0)?;
    gpui::style_div(&mut label, |style| {
        style.length(style.at.size[0], W_FULL);
        style.length(style.at.min_size[0], gpui_px(0.0));
        crate::native_controls::wrap_text(style, false);
    });
    Some(gpui::push_div(parent, label))
}
fn full_url(parent: RawDiv, title: &str, url: &str) -> Option<RawDiv> {
    let mut group = gpui::v_stack(4.0)?;
    gpui::style_div(&mut group, |style| {
        style.length(style.at.size[0], W_FULL);
        style.length(style.at.min_size[0], gpui_px(0.0));
    });
    let mut heading = gpui::label(title, 14.0)?;
    gpui::style_div(&mut heading, |style| style.font_weight(600.0));
    group = gpui::push_div(group, heading);
    group = wrapped_text(group, url)?;
    Some(gpui::push_div(parent, group))
}
fn make_button(
    parent: RawDiv,
    id: &str,
    label: &str,
    variant: BtnVariant,
    generation: u32,
    action: u32,
) -> Option<RawDiv> {
    Some(gpui::push_raw_button(
        parent,
        gpui::build_raw_button(
            id,
            label,
            variant,
            BtnSize::Small,
            &raw const BUTTON,
            token(generation, action),
        )?,
    ))
}
fn toggle(parent: RawDiv, index: usize, checked: bool, generation: u32) -> Option<RawDiv> {
    let (key, label) = TOGGLES[index];
    Some(gpui::push_div(
        parent,
        gpui::raw_switch_row(
            &format!("embercord-li-{key}"),
            label,
            None,
            checked,
            &raw const SWITCH,
            token(generation, index as u32),
        )?,
    ))
}
fn render(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let (urls, settings, init, generation, notice, extra_resync) = {
        let mut s = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        let init = s.init;
        s.init = false;
        (
            s.urls.clone(),
            s.settings,
            init,
            s.generation,
            s.notice.clone(),
            s.extra_resync,
        )
    };
    let options = options();
    let mut body = gpui::v_stack(16.0)?;
    gpui::style_div(&mut body, |s| {
        s.length(s.at.size[0], W_FULL);
    });
    if settings {
        let mut clean = text(gpui::card(8.0, 12.0, 8.0, 0.2)?, "Clean links", "")?;
        clean = toggle(clean, 0, options.show_message_menu, generation)?;
        clean = toggle(clean, 1, options.strip_tracking, generation)?;
        clean = text(clean, "Extra parameters to remove", "")?;
        // SAFETY: render executes on GPUI's thread with the live Window/App.
        let mut input = unsafe {
            fields::multiline_input(
                EXTRA,
                &options.extra_tracking_parameters,
                "tracking_id",
                window,
                app,
            )
        }?;
        if init || extra_resync {
            // SAFETY: render is outside a FieldState lease. Restore only the committed setting;
            // the setter rebases duplicate suppression from its actual native post-set read.
            if unsafe { fields::set_value_checked(EXTRA, &options.extra_tracking_parameters, app) }
                == Some(true)
            {
                let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
                if state.generation == generation {
                    state.extra_resync = false;
                }
            }
        }
        // SAFETY: the keyed field is live and unleased on GPUI's render thread.
        unsafe { fields::observe_with_token(EXTRA, token(generation, 0), extra_changed, app) }?;
        if !gpui::push_any(&mut clean, &mut input) {
            return None;
        }
        body = gpui::push_div(body, clean);
        let mut warnings = text(gpui::card(8.0, 12.0, 8.0, 0.2)?, "Warnings", "")?;
        for (index, checked) in [
            (2, options.warn_http),
            (3, options.warn_punycode),
            (4, options.warn_ip_address),
            (5, options.warn_executable),
            (6, options.show_open_button),
        ] {
            warnings = toggle(warnings, index, checked, generation)?;
        }
        body = gpui::push_div(body, warnings);
        let mut pasted = text(
            gpui::card(8.0, 12.0, 8.0, 0.2)?,
            "Inspect a pasted link",
            "",
        )?;
        pasted = text(pasted, "URL", "")?;
        let mut input = unsafe {
            fields::input(
                EXAMPLE,
                "",
                "https://example.com/?utm_source=...",
                window,
                app,
            )
        }?;
        if init {
            unsafe { fields::set_value(EXAMPLE, "", app) };
        }
        if !gpui::push_any(&mut pasted, &mut input) {
            return None;
        }
        pasted = make_button(
            pasted,
            "embercord-li-inspect",
            "Inspect",
            BtnVariant::Primary,
            generation,
            1,
        )?;
        body = gpui::push_div(body, pasted);
    } else {
        let inspector = Inspector::new(options.clone(), "");
        for (index, raw) in urls.iter().enumerate() {
            let info = inspector.inspect(raw);
            let mut card = text(gpui::card(8.0, 12.0, 8.0, 0.2)?, &info.hostname, "")?;
            card = full_url(card, "Original:", &info.raw)?;
            if info.clean != info.raw {
                card = full_url(card, "Clean:", &info.clean)?;
            }
            if !info.removed.is_empty() {
                card = wrapped_text(
                    card,
                    &format!("Tracking parameters removable: {}", info.removed.join(", ")),
                )?;
            }
            if info.warnings.is_empty() {
                let mut line = gpui::text_block("", "No obvious local warning signs detected.")?;
                gpui::style_div(&mut line, |s| {
                    s.hsla(s.at.text_color, [0.40, 0.60, 0.55, 1.0])
                });
                card = gpui::push_div(card, line);
            } else {
                for warning in &info.warnings {
                    let mut line = gpui::text_block("", &format!("⚠ {warning}"))?;
                    gpui::style_div(&mut line, |s| {
                        s.hsla(s.at.text_color, [0.12, 0.85, 0.60, 1.0])
                    });
                    card = gpui::push_div(card, line);
                }
            }
            let mut row = gpui::h_row(8.0, false)?;
            let index = u32::try_from(index).ok()?;
            row = make_button(
                row,
                &format!("embercord-li-copy-{index}"),
                "Copy clean URL",
                BtnVariant::Primary,
                generation,
                100 + index * 2,
            )?;
            if options.show_open_button {
                row = make_button(
                    row,
                    &format!("embercord-li-open-{index}"),
                    "Open clean URL",
                    BtnVariant::Secondary,
                    generation,
                    101 + index * 2,
                )?;
            }
            body = gpui::push_div(body, gpui::push_div(card, row));
        }
    }
    if !notice.is_empty() {
        body = text(body, "", &notice)?;
    }
    // Native Mana Modal provides scrolling for tall content; links and settings stay in one dialog.
    gpui::style_div(&mut body, |s| s.lengths(&s.at.padding, gpui_px(4.0)));
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn successful_action_retry_clears_only_its_current_error() {
        let mut state = State {
            generation: 7,
            notice: COPY_ERROR.into(),
            ..Default::default()
        };
        assert!(!clear_matching_notice(&mut state, 6, COPY_ERROR));
        assert!(!clear_matching_notice(&mut state, 7, OPEN_ERROR));
        assert_eq!(state.notice, COPY_ERROR);
        assert!(clear_matching_notice(&mut state, 7, COPY_ERROR));
        assert!(state.notice.is_empty());
    }
    #[test]
    fn failed_extra_save_requests_committed_restore_and_successful_retry_clears_error() {
        let mut state = State {
            settings: true,
            generation: 7,
            ..Default::default()
        };
        saved(&mut state, 7, false, true);
        assert_eq!(state.notice, SAVE_ERROR);
        assert!(state.extra_resync);
        // A user retry or explicit revert to committed text clears the old failure.
        saved(&mut state, 7, true, true);
        assert!(state.notice.is_empty());
        assert!(!state.extra_resync);
    }
    #[test]
    fn switch_retry_clears_only_save_error_without_losing_pending_extra_restore() {
        let mut state = State {
            settings: true,
            generation: 7,
            ..Default::default()
        };
        saved(&mut state, 7, false, true);
        saved(&mut state, 7, true, false);
        assert!(state.notice.is_empty());
        assert!(state.extra_resync);
        state.notice = "Could not copy to clipboard.".into();
        saved(&mut state, 7, true, false);
        assert_eq!(state.notice, "Could not copy to clipboard.");
    }
    #[test]
    fn stale_save_completion_cannot_change_restored_or_results_panel_state() {
        let mut state = State {
            settings: true,
            generation: 8,
            notice: "current".into(),
            ..Default::default()
        };
        saved(&mut state, 7, false, true);
        assert_eq!(state.notice, "current");
        assert!(!state.extra_resync);
        state.settings = false;
        saved(&mut state, 8, false, true);
        assert_eq!(state.notice, "current");
        assert!(!state.extra_resync);
    }
    #[test]
    fn extra_parameter_events_require_the_current_settings_modal() {
        let settings = State {
            settings: true,
            generation: 7,
            ..Default::default()
        };
        assert!(accepts_extra_change(&settings, token(7, 0)));
        assert!(!accepts_extra_change(&settings, token(6, 0)));
        let results = State {
            settings: false,
            generation: 7,
            ..Default::default()
        };
        assert!(!accepts_extra_change(&results, token(7, 0)));
        assert!(!accepts_extra_change(&State::default(), token(7, 0)));
        assert!(!accepts_extra_change(
            &State {
                settings: true,
                ..Default::default()
            },
            token(0, 0)
        ));
        // Restoring the underlying settings modal restores its original generation.
        assert!(accepts_extra_change(&settings, token(7, 0)));
    }
}
