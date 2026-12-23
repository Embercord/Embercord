//! Native preset palette for the PinDMs category editor.
use super::editor::compact_label;
use crate::{
    gpui::{self, RawDiv, RcFnVtbl, gpui_px},
    input, modal, native_controls,
};
use std::{ffi::c_void, mem, panic::catch_unwind, ptr, sync::LazyLock};

// Source order from Vencord src/plugins/pinDms/constants.ts.
// Copyright (c) 2024 Vendicated and contributors, GPL-3.0-or-later.
const SWATCHES: [(&str, u32); 20] = [
    ("pin-dms-swatch-01", 1_752_220),
    ("pin-dms-swatch-02", 3_066_993),
    ("pin-dms-swatch-03", 3_447_003),
    ("pin-dms-swatch-04", 10_181_046),
    ("pin-dms-swatch-05", 15_277_667),
    ("pin-dms-swatch-06", 15_844_367),
    ("pin-dms-swatch-07", 15_105_570),
    ("pin-dms-swatch-08", 15_158_332),
    ("pin-dms-swatch-09", 9_807_270),
    ("pin-dms-swatch-10", 6_323_595),
    ("pin-dms-swatch-11", 1_146_986),
    ("pin-dms-swatch-12", 2_067_276),
    ("pin-dms-swatch-13", 2_123_412),
    ("pin-dms-swatch-14", 7_419_530),
    ("pin-dms-swatch-15", 11_342_935),
    ("pin-dms-swatch-16", 12_745_742),
    ("pin-dms-swatch-17", 11_027_200),
    ("pin-dms-swatch-18", 10_038_562),
    ("pin-dms-swatch-19", 9_936_031),
    ("pin-dms-swatch-20", 5_533_306),
];

const COLUMNS: usize = 10;
const CELL: f32 = 32.0;
const GAP: f32 = 5.0;
const PADDING: f32 = 6.0;
const CHOICES_PER_PANEL: u64 = 32;
const PRESET_SELECT: &str = "pin-dms-preset-color";

static PRESETS: LazyLock<Vec<(String, String)>> = LazyLock::new(|| {
    SWATCHES
        .iter()
        .map(|&(_, rgb)| {
            let code = format!("#{rgb:06X}");
            (code.clone(), code)
        })
        .collect()
});

const BLACK: [f32; 4] = [0.0, 0.0, 0.0, 1.0];
const WHITE: [f32; 4] = [0.0, 0.0, 1.0, 1.0];

pub(super) fn render(panel: u64, selected: u32) -> Option<RawDiv> {
    if modal::active_id() != Some(panel) || !input::clicks_ready() {
        return None;
    }
    let base = panel.checked_mul(CHOICES_PER_PANEL)?;
    let mut palette = gpui::card(GAP, PADDING, 8.0, 0.22)?;
    gpui::style_div(&mut palette, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
    });
    for (row_index, swatches) in SWATCHES.chunks_exact(COLUMNS).enumerate() {
        let mut row = gpui::h_row(GAP, true)?;
        for (column, &(id, rgb)) in swatches.iter().enumerate() {
            let index = row_index * COLUMNS + column;
            let token = base + index as u64;
            row = gpui::push_div(row, swatch(id, rgb, selected == rgb, token)?);
        }
        palette = gpui::push_div(palette, row);
    }
    // The native Select provides one tab stop for the same presets. Keep the pointer
    // palette and both text fields available if the native Select capability is absent.
    if let Some(selector) = keyboard_presets(panel, selected) {
        palette = gpui::push_div(palette, selector);
    }
    Some(palette)
}

fn keyboard_presets(panel: u64, selected: u32) -> Option<RawDiv> {
    if !gpui::supports_push_any() {
        return None;
    }
    let mut control = native_controls::select(
        PRESET_SELECT,
        &PRESETS,
        preset_value(selected),
        panel,
        preset_changed,
    )?;
    let mut slot = gpui::v_stack(0.0)?;
    gpui::style_div(&mut slot, |style| {
        style.length(style.at.size[0], gpui_px(156.0));
    });
    gpui::push_any(&mut slot, &mut control).then_some(())?;
    let row = gpui::push_div(
        gpui::h_row(8.0, true)?,
        compact_label("Preset color", 14.0)?,
    );
    Some(gpui::push_div(row, slot))
}

fn preset_value(selected: u32) -> &'static str {
    // A custom color has no selected preset. Never intern the user's hex input.
    SWATCHES
        .iter()
        .position(|&(_, rgb)| rgb == selected)
        .map_or("", |index| PRESETS[index].0.as_str())
}

fn preset_token(panel: u64, key: &str) -> Option<u64> {
    let index = PRESETS.iter().position(|(id, _)| id == key)?;
    Some(panel.checked_mul(CHOICES_PER_PANEL)? + index as u64)
}

fn preset_changed(panel: u64, key: &str) {
    if let Some(token) = preset_token(panel, key) {
        activate(token);
    }
}

fn swatch(id: &'static str, rgb: u32, selected: bool, token: u64) -> Option<RawDiv> {
    let mut cell = gpui::h_row(0.0, false)?;
    let mark = selected.then(|| marker_color(rgb));
    gpui::style_div(&mut cell, |style| {
        style.lengths(&style.at.size, gpui_px(CELL));
        style.lengths(&style.at.corner_radii, gpui_px(6.0));
        style.lengths(
            &style.at.border_widths,
            gpui_px(if selected { 2.0 } else { 1.0 }),
        );
        style.hsla(style.at.border_color, mark.unwrap_or([0.0, 0.0, 1.0, 0.22]));
        style.set(style.at.justify_content, 4); // Native Center, also used by the modal.
        style.solid_background(rgb_to_hsla(rgb));
    });
    if let Some(ink) = mark {
        let mut check = compact_label("✓", 16.0)?;
        gpui::style_div(&mut check, |style| {
            style.font_weight(700.0);
            style.hsla(style.at.text_color, ink);
        });
        cell = gpui::push_div(cell, check);
    }
    input::bind_click(cell, id, token, &CLICK)
}

static CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: mem::size_of::<u64>(),
    align: mem::align_of::<u64>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn clicked(data: *const u64, _: *const c_void, _: *mut c_void, _: *mut c_void) {
    if data.is_null() {
        return;
    }
    // SAFETY: the completed-click binding owns this u64 for the full callback.
    let token = unsafe { data.read_unaligned() };
    let _ = catch_unwind(|| activate(token));
}

fn activate(token: u64) {
    if let Some((panel, rgb)) = choice(token, modal::active_id()) {
        super::editor::choose_color(panel, rgb);
    }
}

fn choice(token: u64, active_panel: Option<u64>) -> Option<(u64, u32)> {
    let panel = token / CHOICES_PER_PANEL;
    if active_panel != Some(panel) {
        return None;
    }
    let (_, rgb) = SWATCHES.get((token % CHOICES_PER_PANEL) as usize)?;
    Some((panel, *rgb))
}

fn components(rgb: u32) -> [f32; 3] {
    [16, 8, 0].map(|shift| ((rgb >> shift) & 0xff) as f32 / 255.0)
}

pub(super) fn rgb_to_hsla(rgb: u32) -> [f32; 4] {
    let [red, green, blue] = components(rgb);
    let max = red.max(green).max(blue);
    let min = red.min(green).min(blue);
    let chroma = max - min;
    let lightness = (max + min) / 2.0;
    if chroma == 0.0 {
        return [0.0, 0.0, lightness, 1.0];
    }
    let sector = if max == red {
        (green - blue) / chroma
    } else if max == green {
        (blue - red) / chroma + 2.0
    } else {
        (red - green) / chroma + 4.0
    };
    let hue = sector.rem_euclid(6.0) / 6.0;
    let saturation = chroma / (1.0 - (2.0 * lightness - 1.0).abs());
    [hue, saturation, lightness, 1.0]
}

fn luminance(rgb: u32) -> f32 {
    let [red, green, blue] = components(rgb).map(|channel| {
        if channel <= 0.04045 {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * red + 0.7152 * green + 0.0722 * blue
}

fn marker_color(rgb: u32) -> [f32; 4] {
    let luminance = luminance(rgb);
    let black_contrast = (luminance + 0.05) / 0.05;
    let white_contrast = 1.05 / (luminance + 0.05);
    if black_contrast >= white_contrast {
        BLACK
    } else {
        WHITE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_dms_swatches_convert_rgb_and_keep_the_selected_mark_readable() {
        for (rgb, expected) in [
            (0xffffff, [0.0, 0.0, 1.0, 1.0]),
            (0xff0000, [0.0, 1.0, 0.5, 1.0]),
            (0x00ff00, [1.0 / 3.0, 1.0, 0.5, 1.0]),
            (0x0000ff, [2.0 / 3.0, 1.0, 0.5, 1.0]),
            (0xff00ff, [5.0 / 6.0, 1.0, 0.5, 1.0]),
        ] {
            for (actual, expected) in rgb_to_hsla(rgb).into_iter().zip(expected) {
                assert!((actual - expected).abs() < 0.00001);
            }
        }
        for (_, rgb) in SWATCHES {
            let background = luminance(rgb);
            let contrast = if marker_color(rgb) == BLACK {
                (background + 0.05) / 0.05
            } else {
                1.05 / (background + 0.05)
            };
            assert!(contrast >= 4.5);
        }
    }

    #[test]
    fn pin_dms_swatches_keyboard_list_uses_the_same_twenty_colors_and_panel_fence() {
        let panel = 17;
        assert_eq!(PRESETS.len(), SWATCHES.len());
        for (index, ((id, label), &(_, rgb))) in PRESETS.iter().zip(&SWATCHES).enumerate() {
            assert_eq!(id, label);
            assert_eq!(id, &format!("#{rgb:06X}"));
            assert_eq!(preset_value(rgb), id.as_str());
            let token = preset_token(panel, id).unwrap();
            assert_eq!(token, panel * CHOICES_PER_PANEL + index as u64);
            assert_eq!(choice(token, Some(panel)), Some((panel, rgb)));
            assert_eq!(choice(token, Some(panel + 1)), None);
            assert_eq!(choice(token, None), None);
        }
        assert_eq!(preset_value(0x123456), "");
        assert_eq!(preset_token(panel, "#123456"), None);
        assert_eq!(preset_token(panel, ""), None);
        assert_eq!(preset_token(u64::MAX, &PRESETS[0].0), None);
    }

    #[test]
    fn pin_dms_swatches_choose_only_a_preset_for_the_current_panel() {
        let panel = 17;
        let base = panel * CHOICES_PER_PANEL;
        for (index, (_, rgb)) in SWATCHES.into_iter().enumerate() {
            let token = base + index as u64;
            assert_eq!(choice(token, Some(panel)), Some((panel, rgb)));
            assert_eq!(choice(token, Some(panel + 1)), None);
            assert_eq!(choice(token, None), None);
        }
        for index in SWATCHES.len() as u64..CHOICES_PER_PANEL {
            assert_eq!(choice(base + index, Some(panel)), None);
        }
    }
}
