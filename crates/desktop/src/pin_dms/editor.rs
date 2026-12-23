//! A local PinDMs form on Phoenix's shared modal and field services.
//! A panel owns a draft, never the active category or a live host borrow.
use super::menu::window_key;
use super::{
    swatches,
    trial::{self, Request},
};
use crate::{
    fields,
    gpui::{self, RawAnyElement, RawDiv, gpui_px},
    input, modal,
    native_div_owner::OwnedDiv,
    refresh,
};
use std::{cell::RefCell, ffi::c_void, ptr};

mod adjustment;

const NAME: &str = "embercord-pin-dms-name";
const COLOR: &str = "embercord-pin-dms-color";
const FIELD_GAP: f32 = 6.0;

#[derive(Clone)]
pub(super) struct Draft {
    editing: bool,
    pub(super) name: String,
    hex: String,
}

impl Draft {
    pub(super) fn new(editing: bool, name: String, rgb: u32) -> Self {
        Self {
            editing,
            name,
            hex: format!("#{rgb:06X}"),
        }
    }

    fn accept_hex_input(&mut self, value: &str, reset_color: bool) -> bool {
        // The reused field may still report its old text after a preset is
        // picked. Resume accepting edits after the checked write rebases it.
        if reset_color {
            return false;
        }
        value.clone_into(&mut self.hex);
        true
    }

    fn rgb(&self) -> Option<u32> {
        let digits = self.hex.strip_prefix('#').unwrap_or(&self.hex);
        (digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u32::from_str_radix(digits, 16).ok())?
    }

    pub(super) fn valid_color(&self) -> Option<u32> {
        if self.name.is_empty() {
            return None;
        }
        self.rgb()
    }
}

struct Panel {
    id: u64,
    window: u64,
    request: Request,
    reset_name: bool,
    reset_color: bool,
    adjusting: bool,
    sliders: Option<adjustment::Sliders>,
}

impl Panel {
    fn queue_color(&mut self, rgb: u32) -> bool {
        let Some(draft) = &mut self.request.draft else {
            return false;
        };
        draft.hex = format!("#{rgb:06X}");
        self.reset_color = true;
        true
    }
}

thread_local! {
    static ACTIVE: RefCell<Option<Panel>> = const { RefCell::new(None) };
}

pub(super) fn open(window: *mut c_void, request: Request) {
    let Some(window) = window_key(window) else {
        return;
    };
    let Some(draft) = &request.draft else { return };
    if !trial::current(&request)
        || !modal::available()
        || modal::has_open_panel()
        || !input::clicks_ready()
    {
        return;
    }
    let title = if draft.editing {
        "Edit Category"
    } else {
        "New Category"
    };
    #[cfg(feature = "native-development-hooks")]
    if trial::editor_requested() {
        modal::open_with_initial_field(title, render, closed, 429.0, NAME);
    } else {
        modal::open_with_width(title, render, closed, 429.0);
    }
    #[cfg(not(feature = "native-development-hooks"))]
    modal::open_with_width(title, render, closed, 429.0);
    if let Some(id) = modal::active_id() {
        let sliders = adjustment::Sliders::new(id, adjust_changed);
        let previous = ACTIVE.replace(Some(Panel {
            id,
            window,
            request,
            reset_name: true,
            reset_color: true,
            adjusting: false,
            sliders,
        }));
        drop(previous);
    }
}

fn closed() {
    let previous = ACTIVE.take();
    drop(previous);
}

pub(super) fn dismiss_stale() {
    let stale = ACTIVE.with_borrow(|held| {
        held.as_ref().is_some_and(|panel| {
            Some(panel.id) == modal::active_id() && !trial::current(&panel.request)
        })
    });
    if stale {
        modal::close();
    }
}

fn with_panel<T>(id: u64, apply: impl FnOnce(&mut Panel) -> T) -> Option<T> {
    if modal::active_id() != Some(id) {
        return None;
    }
    ACTIVE.with_borrow_mut(|held| {
        let panel = held.as_mut()?;
        (panel.id == id && trial::current(&panel.request)).then(|| apply(panel))
    })
}

fn change(id: u64, apply: impl FnOnce(&mut Draft)) {
    if with_panel(id, |panel| {
        if let Some(draft) = &mut panel.request.draft {
            apply(draft);
        }
    })
    .is_some()
    {
        refresh::redraw();
    }
}

fn name_changed(id: u64, value: &str) {
    change(id, |draft| value.clone_into(&mut draft.name));
}

fn hex_changed(id: u64, value: &str) {
    let accepted = with_panel(id, |panel| {
        let reset_color = panel.reset_color;
        panel
            .request
            .draft
            .as_mut()
            .is_some_and(|draft| draft.accept_hex_input(value, reset_color))
    });
    if accepted == Some(true) {
        refresh::redraw();
    }
}

pub(super) fn choose_color(id: u64, rgb: u32) {
    if rgb <= 0xffffff
        && with_panel(id, |panel| !panel.adjusting && panel.queue_color(rgb)) == Some(true)
    {
        refresh::redraw();
    }
}

fn adjust_changed(token: u64, value: u8) {
    let Some((id, channel)) = adjustment::channel_for(token, modal::active_id()) else {
        return;
    };
    let changed = with_panel(id, |panel| {
        if !panel.adjusting || panel.sliders.is_none() {
            return false;
        }
        let Some(rgb) = panel.request.draft.as_ref().and_then(Draft::rgb) else {
            return false;
        };
        let next = channel.replace(rgb, value);
        next != rgb && panel.queue_color(next)
    });
    if changed == Some(true) {
        refresh::redraw();
    }
}

static CLICK: gpui::RcFnVtbl = gpui::RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn clicked(
    token: *const u64,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if token.is_null() {
        return;
    }
    // SAFETY: the button owns this token until the callback returns.
    let token = unsafe { token.read_unaligned() };
    let _ = std::panic::catch_unwind(|| {
        let id = token / 4;
        match token % 4 {
            2 | 3 => {
                show_adjustment(id, token % 4 == 2, window)?;
                modal::notify_input(window, app)
            }
            _ => activate(id, token & 1 == 1, window, app),
        }
    });
}

fn show_adjustment(id: u64, adjusting: bool, window: *mut c_void) -> Option<()> {
    let key = window_key(window)?;
    let changed = with_panel(id, |panel| {
        if panel.window != key || panel.sliders.is_none() || panel.adjusting == adjusting {
            return false;
        }
        panel.adjusting = adjusting;
        true
    })?;
    changed.then(refresh::redraw)
}

fn activate(id: u64, save: bool, window: *mut c_void, app: *mut c_void) -> Option<()> {
    let key = window_key(window)?;
    let mut request = with_panel(id, |panel| {
        (panel.window == key && (!save || !(panel.reset_name || panel.reset_color)))
            .then(|| panel.request.clone())
    })??;
    if save {
        let draft = request.draft.as_mut()?;
        // SAFETY: read the live fields in this button callback, even if a previous
        // input notification has not been processed yet.
        draft.name = unsafe { fields::value(NAME, app) }?;
        draft.hex = unsafe { fields::value(COLOR, app) }?;
        draft.valid_color()?;
        if modal::active_id() != Some(id) || !trial::submit(&request) {
            return None;
        }
        super::menu::finish_input(window, app);
    }
    modal::notify_input(window, app);
    modal::close();
    Some(())
}

fn render_adjustment(id: u64, rgb: Option<u32>, app: *mut c_void) -> Option<OwnedDiv<'static>> {
    let mut sliders = with_panel(id, |panel| panel.sliders.take())?;
    // SAFETY: the live modal render supplies App. Do not retain the active panel
    // borrow across native rendering, which may dispatch a slider callback.
    let content = unsafe { sliders.as_mut()?.render(rgb, app) };
    let show = with_panel(id, |panel| {
        if content.is_some() && panel.sliders.is_none() {
            panel.sliders = sliders.take();
            panel.adjusting
        } else {
            panel.adjusting = false;
            false
        }
    }) == Some(true);
    // Any owners still in the local slot are released only after the borrow ends.
    if show { content } else { None }
}

pub(super) fn compact_label(text: &str, pixels: f32) -> Option<RawDiv> {
    let mut label = gpui::label(text, pixels)?;
    gpui::style_div(&mut label, |style| {
        // The native TextBlock fallback reserves an empty subtitle. Give this
        // one-line label only the space needed by the title.
        let line_height = gpui_px(pixels + 6.0);
        style.length(style.at.font_size, gpui_px(pixels));
        style.length(style.at.line_height, line_height);
        style.length(style.at.size[1], line_height);
    });
    Some(label)
}

fn field_group(label: RawDiv, field: &mut RawAnyElement) -> Option<RawDiv> {
    let mut group = gpui::push_div(gpui::v_stack(FIELD_GAP)?, label);
    gpui::push_any(&mut group, field).then_some(group)
}

fn render(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let id = modal::active_id()?;
    let key = window_key(window)?;
    let (draft, reset_name, reset_color, adjusting) = with_panel(id, |panel| {
        (key == panel.window).then(|| {
            (
                panel.request.draft.clone(),
                panel.reset_name,
                panel.reset_color,
                panel.adjusting,
            )
        })
    })??;
    let draft = draft?;
    // SAFETY: these are the modal's current Window and App. Reused native fields
    // must be rebased before the new panel subscribes, including after Cancel.
    let (mut name, mut color) = unsafe {
        let name = fields::input(NAME, &draft.name, "Category name", window, app)?;
        let color = fields::input(COLOR, &draft.hex, "#RRGGBB", window, app)?;
        if (reset_name && !fields::set_value_checked(NAME, &draft.name, app)?)
            || (reset_color && !fields::set_value_checked(COLOR, &draft.hex, app)?)
        {
            return None;
        }
        fields::observe_with_token(NAME, id, name_changed, app)?;
        fields::observe_with_token(COLOR, id, hex_changed, app)?;
        (name, color)
    };
    with_panel(id, |panel| {
        panel.reset_name = false;
        panel.reset_color = false;
    })?;
    let mut body = gpui::v_stack(8.0)?;
    gpui::style_div(&mut body, |s| s.length(s.at.size[0], gpui::W_FULL));
    body = gpui::push_div(body, field_group(compact_label("Name", 14.0)?, &mut name)?);
    let rgb = draft.rgb();
    let base = id.checked_mul(4)?;
    let rgb_controls = adjusting.then(|| render_adjustment(id, rgb, app)).flatten();
    let mut heading = compact_label("Color", 14.0)?;
    if with_panel(id, |panel| panel.sliders.is_some())? {
        let (label, action) = if rgb_controls.is_some() {
            ("Presets", 3)
        } else {
            ("Adjust", 2)
        };
        let toggle = gpui::build_raw_button(
            "pin-dms-color-mode",
            label,
            gpui::BtnVariant::Secondary,
            gpui::BtnSize::Small,
            &raw const CLICK,
            base + action,
        )?;
        let row = gpui::push_div(gpui::h_row(8.0, true)?, heading);
        heading = gpui::push_raw_button(row, toggle);
    }
    let color_group = gpui::push_div(gpui::v_stack(FIELD_GAP)?, heading);
    let picker = match rgb_controls {
        Some(controls) => controls.into_raw(),
        None => swatches::render(id, rgb.unwrap_or(u32::MAX))?,
    };
    body = gpui::push_div(body, gpui::push_div(color_group, picker));
    // Keep the title, fields and actions fixed while a custom color is incomplete.
    let mut row = gpui::h_row(8.0, true)?;
    let caption = if rgb.is_some() {
        "Custom color"
    } else {
        "Custom color · Use #RRGGBB"
    };
    row = gpui::push_div(row, compact_label(caption, 14.0)?);
    let mut sample = gpui::raw_div()?;
    gpui::style_div(&mut sample, |style| {
        style.lengths(&style.at.size, gpui_px(18.0));
        style.lengths(&style.at.corner_radii, gpui_px(4.0));
        if let Some(rgb) = rgb {
            style.solid_background(swatches::rgb_to_hsla(rgb));
            style.lengths(&style.at.border_widths, gpui_px(1.0));
            style.hsla(style.at.border_color, [0.0, 0.0, 1.0, 0.3]);
        }
    });
    let custom_heading = gpui::push_div(row, sample);
    body = gpui::push_div(body, field_group(custom_heading, &mut color)?);
    let cancel = gpui::build_raw_button(
        "pin-dms-cancel",
        "Cancel",
        gpui::BtnVariant::Secondary,
        gpui::BtnSize::Small,
        &raw const CLICK,
        base,
    )?;
    let footer = gpui::push_div(gpui::h_row(0.0, true)?, gpui::raw_div()?);
    let actions = gpui::push_raw_button(gpui::h_row(8.0, false)?, cancel);
    let label = if draft.editing { "Save" } else { "Create" };
    let disabled = draft.valid_color().is_none();
    // As in DraftWorkspace, a missing native disabled state affects only
    // an unavailable action. Never attach a callback to its substitute.
    let actions = if disabled && !gpui::stateful_buttons_available() {
        let mut inactive = compact_label(label, 14.0)?;
        gpui::style_div(&mut inactive, |style| {
            style.hsla(style.at.text_color, [0.0, 0.0, 0.7, 0.75]);
        });
        gpui::push_div(actions, inactive)
    } else {
        let save = gpui::build_raw_button_state(
            "pin-dms-save",
            label,
            gpui::BtnVariant::Primary,
            gpui::BtnSize::Small,
            &raw const CLICK,
            base + 1,
            disabled,
        )?;
        gpui::push_raw_button(actions, save)
    };
    Some(gpui::push_div(body, gpui::push_div(footer, actions)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_dms_pending_preset_survives_old_hex_until_native_field_is_rebased() {
        let mut draft = Draft::new(true, "Friends".into(), 0x9b59b6);
        assert!(!draft.accept_hex_input("#99A", true));
        assert_eq!(draft.hex, "#9B59B6");
        assert_eq!(draft.valid_color(), Some(0x9b59b6));

        assert!(draft.accept_hex_input("#3", false));
        assert_eq!(draft.hex, "#3");
        assert_eq!(draft.rgb(), None);
        assert_eq!(draft.valid_color(), None);
        assert!(draft.accept_hex_input("00a0fF", false));
        assert_eq!(draft.hex, "00a0fF");
        assert_eq!(draft.valid_color(), Some(0x00a0ff));
    }

    #[test]
    fn pin_dms_editor_requires_a_name_and_rgb_before_commit() {
        let mut draft = Draft::new(false, String::new(), 0x0000ff);
        assert_eq!(draft.hex, "#0000FF");
        assert_eq!(draft.valid_color(), None);
        draft.name = "Friends".to_owned();
        for value in ["#abcdef", "aBcDeF"] {
            draft.hex = value.into();
            assert_eq!(draft.valid_color(), Some(0xabcdef));
        }
        for value in ["", "+12345", "#ffffffff", "##00000", "#123", "✱000"] {
            draft.hex = value.into();
            assert_eq!(draft.valid_color(), None);
        }
    }
}
