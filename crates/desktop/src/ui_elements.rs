//! Native adaptation of Vencord UIElements.tsx. Only registered native consumers get switches.
//! Uses the shared Modal/Switch service; no source plugin code is executed.
use crate::{
    composer_ui,
    gpui::{self, ChatIcon, RawDiv, RcFnVtbl},
    input, modal, refresh,
};
use std::{
    collections::BTreeMap,
    ffi::c_void,
    ptr,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
};

pub(crate) const TITLE: &str = "Manage plugin UI elements";
const EMPTY: &str = "Buttons of enabled plugins will appear here.";
const ICON_SIZE: f32 = 20.0;

#[derive(Clone)]
struct State {
    generation: u32,
    buttons: Vec<composer_ui::RegisteredButton>,
    errors: BTreeMap<usize, String>,
}
static STATE: Mutex<Option<State>> = Mutex::new(None);
static NEXT: AtomicU32 = AtomicU32::new(1);

/// Idempotent because a nested native arrow click can also bubble to its containing card.
pub(crate) fn open() {
    if !modal::available() {
        return;
    }
    let buttons = composer_ui::registered_buttons();
    {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        if state.is_some() {
            return;
        }
        *state = Some(State {
            generation: NEXT.fetch_add(1, Ordering::Relaxed),
            buttons,
            errors: BTreeMap::new(),
        });
    }
    modal::open_with_width(TITLE, render, closed, 600.0);
}
fn closed() {
    STATE.lock().unwrap_or_else(PoisonError::into_inner).take();
}

static CARD_CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: card_clicked as *const c_void,
    call_mut: card_clicked as *const c_void,
    call: card_clicked as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn card_clicked(
    _: *const u64,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: this callback is installed only in the verified native completed-click list.
        if unsafe { input::completed_click(event) }.is_some() {
            open();
            // A platform redraw alone reuses the cached Settings page.
            let _ = modal::notify_settings(window, app);
        }
    });
}
/// Mouse activation covers the card. The existing native arrow Button provides keyboard focus.
/// This is not yet a native full-card keyboard Clickable or the source SVG hover styling.
pub(crate) fn clickable_card(card: RawDiv) -> Option<RawDiv> {
    if !input::clicks_ready() {
        return Some(card);
    }
    // SAFETY: alloc_rc_u64 owns exactly the payload described by CARD_CLICK; the native click
    // binder validates fresh element identity/listener storage before taking ownership.
    unsafe {
        input::bind_click_payload(card, "embercord-manage-ui-card", &CARD_CLICK, || {
            gpui::alloc_rc_u64(0)
        })
    }
}

impl State {
    fn sync_buttons(&mut self, buttons: Vec<composer_ui::RegisteredButton>) {
        if self.buttons != buttons {
            self.buttons = buttons;
            self.generation = NEXT.fetch_add(1, Ordering::Relaxed);
            self.errors.clear();
        }
    }

    fn button_for_token(&self, token: u64) -> Option<composer_ui::RegisteredButton> {
        if self.generation != (token >> 32) as u32 {
            return None;
        }
        self.buttons.get(token as u32 as usize).copied()
    }
}

#[test]
fn replacing_a_button_in_place_retires_its_old_switch() {
    let button = composer_ui::RegisteredButton {
        id: "SendTimestamps",
        generation: 1,
    };
    let mut state = State {
        buttons: vec![button],
        generation: NEXT.fetch_add(1, Ordering::Relaxed),
        errors: BTreeMap::from([(0, "Previous save failed".into())]),
    };
    let old = u64::from(state.generation) << 32;
    state.sync_buttons(vec![button]);
    assert!(state.button_for_token(old) == Some(button));
    assert!(state.button_for_token(old + 1).is_none());
    assert_eq!(state.errors.len(), 1);
    let replacement = composer_ui::RegisteredButton {
        generation: 2,
        ..button
    };
    state.sync_buttons(vec![replacement]);
    assert!(state.errors.is_empty());
    assert!(state.button_for_token(old).is_none());
    assert!(state.button_for_token(u64::from(state.generation) << 32) == Some(replacement));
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
        // SAFETY: the native callback Rc owns this u64 payload, as in plugin_settings.
        let token = unsafe { data.read_unaligned() };
        let button = STATE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|state| state.button_for_token(token));
        let Some(button) = button else {
            return;
        };
        // A plugin stopped since this frame cannot keep a phantom live switch callback.
        if !button.is_current() {
            return;
        }
        let saved = gpui::set_chat_button_visible(button.id, checked != 0);
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = state.as_mut()
            && state.generation == (token >> 32) as u32
        {
            let index = token as u32 as usize;
            if saved {
                state.errors.remove(&index);
            } else {
                state
                    .errors
                    .insert(index, "Could not save the preference.".into());
            }
        }
        drop(state);
        refresh::redraw();
    });
    // Settings is a cached view: a platform redraw alone reuses its last frame, so the
    // switch and any save error showed only after the next input. Notify the owner.
    let _ = std::panic::catch_unwind(|| crate::modal::notify_input(window, app));
}

fn section(title: &str, description: &str) -> Option<RawDiv> {
    let mut section = gpui::v_stack(8.0)?;
    gpui::style_div(&mut section, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
    });
    let mut heading = gpui::label(title, 18.0)?;
    gpui::style_div(&mut heading, |style| style.font_weight(600.0));
    section = gpui::push_div(section, heading);
    let mut description = gpui::label(description, 14.0)?;
    gpui::style_div(&mut description, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
        style.hsla(style.at.text_color, [0.0, 0.0, 0.65, 1.0]);
        style.length(style.at.padding[2], gpui::gpui_px(12.0));
    });
    Some(gpui::push_div(section, description))
}
fn empty(parent: RawDiv) -> Option<RawDiv> {
    let mut label = gpui::label(EMPTY, 16.0)?;
    gpui::style_div(&mut label, |style| {
        style.font_weight(500.0);
        style.hsla(style.at.text_color, [0.0, 0.0, 0.65, 1.0]);
    });
    Some(gpui::push_div(parent, label))
}
// Official builds can expose a calendar on compact buttons without exposing
// the standalone glyph. Keep this settings decoration passive at the same size.
fn calendar_mark() -> Option<RawDiv> {
    const INK: [f32; 4] = [0.63, 0.03, 0.66, 1.0];
    fn square(side: f32) -> Option<RawDiv> {
        let mut tile = gpui::v_stack(0.0)?;
        gpui::style_div(&mut tile, |s| {
            s.lengths(&s.at.size, gpui::gpui_px(side));
            s.solid_background(INK);
        });
        Some(tile)
    }

    let mut icon = gpui::v_stack(0.0)?;
    gpui::style_div(&mut icon, |s| {
        s.lengths(&s.at.size, gpui::gpui_px(ICON_SIZE));
        s.lengths(&s.at.min_size, gpui::gpui_px(ICON_SIZE));
    });
    let mut tabs = gpui::h_row(8.0, false)?;
    gpui::style_div(&mut tabs, |s| {
        s.length(s.at.padding[3], gpui::gpui_px(3.0));
    });
    tabs = gpui::push_div(tabs, square(2.0)?);
    tabs = gpui::push_div(tabs, square(2.0)?);
    icon = gpui::push_div(icon, tabs);
    let mut page = gpui::v_stack(0.0)?;
    gpui::style_div(&mut page, |s| {
        s.lengths(&s.at.size, gpui::gpui_px(18.0));
        s.lengths(&s.at.corner_radii, gpui::gpui_px(3.0));
        s.lengths(&s.at.border_widths, gpui::gpui_px(2.0));
        s.length(s.at.border_widths[0], gpui::gpui_px(5.0));
        s.lengths(&s.at.padding, gpui::gpui_px(2.0));
        s.hsla(s.at.border_color, INK);
    });
    page = gpui::push_div(page, square(5.0)?);
    Some(gpui::push_div(icon, page))
}

fn registered_icon(id: &str) -> Option<ChatIcon> {
    match id {
        "DraftWorkspace" => Some(ChatIcon::Document),
        embercord_features::send_timestamps::ID => Some(ChatIcon::Calendar),
        #[cfg(feature = "native-development-hooks")]
        embercord_features::silent_typing::ID => Some(ChatIcon::Keyboard),
        _ => None,
    }
}

#[test]
fn settings_list_shows_the_calendar_for_the_registered_picker() {
    assert!(matches!(
        registered_icon(embercord_features::send_timestamps::ID),
        Some(ChatIcon::Calendar)
    ));
}

#[cfg(all(test, feature = "native-development-hooks"))]
#[test]
fn settings_icons_follow_registered_ids_and_fall_back_per_glyph() {
    use crate::button_locators::{ButtonGlyphs, ChatGlyphs};
    use embercord_features::{send_timestamps, silent_typing};

    let mut glyphs = ButtonGlyphs {
        icon_field: 0,
        mode_field: 0,
        icon_mode: 0,
        settings: 1,
        info: 2,
        document: Some(3),
        chevron_right: None,
        chat: ChatGlyphs {
            calendar: Some(4),
            keyboard: Some(5),
            ..Default::default()
        },
    };
    let glyph_for = |id, glyphs| registered_icon(id).and_then(|icon| icon.glyph(glyphs));
    assert_eq!(glyph_for("DraftWorkspace", glyphs), Some(3));
    assert_eq!(glyph_for(send_timestamps::ID, glyphs), Some(4));
    assert_eq!(glyph_for(silent_typing::ID, glyphs), Some(5));
    assert_eq!(glyph_for("unmapped", glyphs), None);

    glyphs.document = None;
    glyphs.chat.calendar = None;
    assert_eq!(glyph_for("DraftWorkspace", glyphs), None);
    assert_eq!(glyph_for(send_timestamps::ID, glyphs), None);
    assert_eq!(glyph_for(silent_typing::ID, glyphs), Some(5));

    glyphs.chat.calendar = Some(4);
    glyphs.chat.keyboard = None;
    assert_eq!(glyph_for(send_timestamps::ID, glyphs), Some(4));
    assert_eq!(glyph_for(silent_typing::ID, glyphs), None);
}

fn render(_: *mut c_void, _: *mut c_void) -> Option<RawDiv> {
    let buttons = composer_ui::registered_buttons();
    let state = {
        let mut held = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        let state = held.as_mut()?;
        state.sync_buttons(buttons);
        state.clone()
    };
    let mut root = gpui::v_stack(32.0)?;
    let mut chatbar = section(
        "Chatbar Buttons",
        "These are the buttons on the right side of the chat input bar",
    )?;
    let mut switches = gpui::v_stack(16.0)?;
    if state.buttons.is_empty() {
        switches = empty(switches)?;
    }
    for (index, button) in state.buttons.iter().enumerate() {
        let id = button.id;
        let mut control = gpui::raw_switch_row(
            &format!("embercord-ui-chatbar-{index}"),
            id,
            None,
            composer_ui::global_button_visible(id),
            &SWITCH,
            (u64::from(state.generation) << 32) | index as u64,
        )?;
        gpui::style_div(&mut control, |style| {
            style.lengths(&style.at.padding, gpui::gpui_px(0.0));
            style.length(style.at.min_size[1], gpui::gpui_px(0.0));
        });
        if let Some(icon) = registered_icon(id) {
            let mut row = gpui::h_row(16.0, false)?;
            gpui::style_div(&mut row, |style| {
                style.length(style.at.size[0], gpui::W_FULL)
            });
            if let Some(mut art) = gpui::passive_chat_icon(icon, ICON_SIZE) {
                gpui::push_any(&mut row, &mut art);
            } else if matches!(icon, ChatIcon::Calendar) {
                row = gpui::push_div(row, calendar_mark()?);
            } else {
                #[cfg(all(feature = "native-development-hooks", target_arch = "x86_64"))]
                if let Some(pixels) = crate::passive_icons::chat(icon) {
                    // SAFETY: this is a complete live Div in the settings render.
                    unsafe {
                        crate::native_ready_image::append_pixels(
                            &mut row,
                            ICON_SIZE as usize,
                            pixels,
                        )
                    };
                }
            }
            gpui::style_div(&mut control, |style| {
                style.length(style.at.size[0], gpui::W_FULL);
                style.length(style.at.min_size[0], gpui::gpui_px(0.0));
            });
            row = gpui::push_div(row, control);
            switches = gpui::push_div(switches, row);
        } else {
            switches = gpui::push_div(switches, control);
        }
        if let Some(error) = state.errors.get(&index) {
            switches = gpui::push_div(switches, gpui::label(error, 14.0)?);
        }
    }
    chatbar = gpui::push_div(chatbar, switches);
    root = gpui::push_div(root, chatbar);
    // No native MessagePopover contribution service/consumers exist yet. Source empty-state
    // semantics are intentional; saved/imported keys and catalog entries are not registrations.
    let popover = section(
        "Message Popover Buttons",
        "These are the floating buttons on the right when you hover over a message",
    )?;
    Some(gpui::push_div(root, empty(popover)?))
}
