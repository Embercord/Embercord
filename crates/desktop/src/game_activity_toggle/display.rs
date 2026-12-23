//! Native Mana button and tooltip. The overlay contains only the masked
//! artwork. The underlying Button owns focus and completed activation.
use super::{binding::Frame, icon, native};
use crate::{
    composer_ui,
    gpui::{self, BtnSize, BtnVariant, RawDiv, RcFnVtbl, gpui_px},
    input,
};
use embercord_features::game_activity_toggle::Surface;
use std::{ffi::c_void, ptr};

static CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};
static PRESS: RcFnVtbl = RcFnVtbl {
    drop_in_place: release as *const c_void,
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: pressed as *const c_void,
    call_mut: pressed as *const c_void,
    call: pressed as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn release(_: *mut u64) {}
unsafe extern "C" fn clicked(
    key: *const u64,
    _event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if key.is_null() || app.is_null() || window.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| unsafe {
        input::stop_propagation(app);
        native::activate(key.read_unaligned(), window, app);
    });
}

unsafe extern "C" fn pressed(
    key: *const u64,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    app: *mut c_void,
) {
    if phase != 1 || key.is_null() || window.is_null() || app.is_null() || hitbox.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| unsafe {
        if crate::modal::has_open_panel() || !input::mouse_hitbox_hovered(hitbox, window) {
            return;
        }
        let key = key.read_unaligned();
        let window = window.cast_mut();
        if let Some(point) = input::secondary_press_position(event) {
            if native::spotify_popup(key, window, app, point) {
                input::stop_propagation(app);
                input::prevent_default(window);
            }
        } else if let Some(point) = input::primary_press_position(event) {
            if native::toolbox_press(key, window, app, point) {
                input::stop_propagation(app);
                input::prevent_default(window);
            }
        }
    });
}

/// # Safety
/// Caller is in a verified native panel or title-bar render on this thread.
pub(super) unsafe fn render(frame: Frame, surface: Surface) -> Option<RawDiv> {
    let divs = crate::message_events::current_div_owner()?;
    let (compact, glyphs) = gpui::native_button_metadata()?;
    let (id, tip, hit, caption, glyph, slash, listen, glow) = match surface {
        Surface::ProfileBar => {
            let panel = frame.panel?;
            (
                "embercord-game-activity",
                "embercord-game-activity-tip",
                "embercord-game-activity-hit",
                panel.tooltip,
                glyphs.chat.controller?,
                panel.slash,
                panel.can_open_spotify,
                panel.red_glow,
            )
        }
        Surface::Toolbox => {
            frame.toolbox?;
            (
                "embercord-toolbox",
                "embercord-toolbox-tip",
                "embercord-toolbox-hit",
                "Embercord Toolbox",
                glyphs.chat.wrench?,
                None,
                true,
                false,
            )
        }
    };
    let mut outer = unsafe { divs.from_constructed(gpui::h_row(0., false)?) };
    let mut inner = unsafe { divs.from_constructed(gpui::h_row(0., false)?) };
    // Give the native mouse listener the same stable identity as a sidebar
    // header. Keep the nested completed-click Button's identity separate.
    if listen
        && (!input::identify_div_in_place(unsafe { inner.as_mut() }, hit)
            || !unsafe { input::bind_mouse_down_owned(inner.as_mut(), &PRESS, frame.key) })
    {
        return None;
    }
    gpui::style_div(unsafe { inner.as_mut() }, |s| {
        s.lengths(&s.at.size, gpui_px(32.));
        s.lengths(&s.at.min_size, gpui_px(32.));
        if glow {
            s.lengths(&s.at.corner_radii, gpui_px(8.));
            s.solid_background([0.993, 0.94, 0.69, 0.14]);
        }
        s.set(s.at.align_items, 4);
        s.set(s.at.justify_content, 4);
    });
    let overlay = if let Some(strike) = slash {
        let mut layer = unsafe { divs.from_constructed(gpui::h_row(0., false)?) };
        gpui::style_div(unsafe { layer.as_mut() }, |s| {
            s.set(s.at.position, 1);
            s.lengths(&s.at.inset, gpui_px(0.));
            s.lengths(&s.at.size, gpui::W_FULL);
            s.set(s.at.display, 1);
            s.set(s.at.align_items, 4);
            s.set(s.at.justify_content, 4);
        });
        if !unsafe { icon::append(layer.as_mut(), strike) } {
            return None;
        }
        Some(layer)
    } else {
        None
    };
    let mut button = gpui::build_raw_button(
        id,
        if overlay.is_some() { "" } else { caption },
        BtnVariant::Secondary,
        BtnSize::Small,
        &CLICK,
        frame.key,
    )?;
    button.put(compact.variant_field, compact.icon_only);
    button.put(compact.min_width, [1u32, 32f32.to_bits()]);
    button.put(compact.height, [1u32, 32f32.to_bits()]);
    if overlay.is_none() {
        if let Some((field, preset)) = glyphs.chat.medium {
            button.put(field, [preset, 0u32]);
        }
        button.put(glyphs.icon_field, glyph);
        button.put(glyphs.mode_field, glyphs.icon_mode);
    }
    let mut inner = gpui::push_raw_button(inner.into_raw(), button);
    if let Some(layer) = overlay {
        inner = gpui::push_div(inner, layer.into_raw());
    }
    let mut content = unsafe { divs.from_constructed(inner) };
    let mut tooltip = unsafe { composer_ui::tooltip_div(tip, caption, content.as_mut()) }?;
    // The tooltip now owns the inner Div. push_any is required by tooltip_div.
    let _ = content.into_raw();
    gpui::push_any(unsafe { outer.as_mut() }, &mut tooltip).then(|| outer.into_raw())
}
