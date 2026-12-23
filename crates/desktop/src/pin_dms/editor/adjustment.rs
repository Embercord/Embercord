//! Three owned native byte sliders for one PinDMs editor.

use super::compact_label;
use crate::{
    gpui::{self, RawDiv, W_FULL, gpui_px},
    native_controls::PanelByteSlider,
    native_div_owner::OwnedDiv,
};
use std::ffi::c_void;

// The three live rows occupy 166 units with the card's spacing and borders.
const CARD_MIN_HEIGHT: f32 = 166.0;
const PLACEHOLDER_ROW_HEIGHT: f32 = 48.0;
const CHANNELS_PER_PANEL: u64 = 4;
const CHANNELS: [Channel; 3] = [
    Channel {
        label: "Red",
        id: "pin-dms-adjust-red",
        shift: 16,
    },
    Channel {
        label: "Green",
        id: "pin-dms-adjust-green",
        shift: 8,
    },
    Channel {
        label: "Blue",
        id: "pin-dms-adjust-blue",
        shift: 0,
    },
];

#[derive(Clone, Copy)]
pub(super) struct Channel {
    label: &'static str,
    id: &'static str,
    shift: u32,
}

impl Channel {
    fn value(self, rgb: u32) -> u8 {
        (rgb >> self.shift) as u8
    }

    pub(super) fn replace(self, rgb: u32, value: u8) -> u32 {
        (rgb & !(0xff << self.shift)) | (u32::from(value) << self.shift)
    }
}

pub(super) fn channel_for(token: u64, active_panel: Option<u64>) -> Option<(u64, Channel)> {
    let owner = token / CHANNELS_PER_PANEL;
    if active_panel != Some(owner) {
        return None;
    }
    let channel = CHANNELS.get((token % CHANNELS_PER_PANEL) as usize)?;
    Some((owner, *channel))
}

pub(super) struct Sliders([PanelByteSlider; 3]);

impl Sliders {
    pub(super) fn new(panel: u64, callback: fn(u64, u8)) -> Option<Self> {
        if !gpui::supports_push_any() || crate::message_events::current_div_owner().is_none() {
            return None;
        }
        let base = panel.checked_mul(CHANNELS_PER_PANEL)?;
        let new = |index| PanelByteSlider::new(base + index, callback);
        Some(Self([new(0)?, new(1)?, new(2)?]))
    }

    /// # Safety
    /// The editor lends its live App during render, outside slider state leases.
    pub(super) unsafe fn render(
        &mut self,
        rgb: Option<u32>,
        app: *mut c_void,
    ) -> Option<OwnedDiv<'static>> {
        if app.is_null() || !gpui::supports_push_any() {
            return None;
        }
        let owner = crate::message_events::current_div_owner()?;
        // SAFETY: this and each later mover return a complete owned native Div.
        let mut card = unsafe { owner.from_constructed(gpui::card(4.0, 6.0, 8.0, 0.22)?) };
        gpui::style_div(unsafe { card.as_mut() }, |style| {
            style.length(style.at.size[0], W_FULL);
            style.length(style.at.min_size[1], gpui_px(CARD_MIN_HEIGHT));
        });
        for (slider, channel) in self.0.iter_mut().zip(CHANNELS) {
            let mut row = unsafe { owner.from_constructed(gpui::h_row(6.0, false)?) };
            let mut track = unsafe { owner.from_constructed(gpui::v_stack(0.0)?) };
            gpui::style_div(unsafe { track.as_mut() }, |style| {
                style.length(style.at.size[0], W_FULL);
                style.length(style.at.min_size[0], gpui_px(0.0));
            });
            let mut number = if let Some(rgb) = rgb {
                let value = channel.value(rgb);
                let mut widget = unsafe { slider.render(channel.id, value, app) }?;
                // supports_push_any checked the immutable native mover before creating the widget.
                gpui::push_any(unsafe { track.as_mut() }, &mut widget).then_some(())?;
                compact_label(&value.to_string(), 14.0)?
            } else {
                // Incomplete hex has no byte values or focusable tracks.
                gpui::style_div(unsafe { row.as_mut() }, |style| {
                    style.length(style.at.min_size[1], gpui_px(PLACEHOLDER_ROW_HEIGHT));
                });
                compact_label("—", 14.0)?
            };
            set_width(&mut number, 28.0);

            let mut label = compact_label(channel.label, 14.0)?;
            set_width(&mut label, 46.0);
            row = unsafe { owner.from_constructed(gpui::push_div(row.into_raw(), label)) };
            row =
                unsafe { owner.from_constructed(gpui::push_div(row.into_raw(), track.into_raw())) };
            card = unsafe {
                let row = gpui::push_div(row.into_raw(), number);
                owner.from_constructed(gpui::push_div(card.into_raw(), row))
            };
        }
        Some(card)
    }
}

fn set_width(row: &mut RawDiv, width: f32) {
    gpui::style_div(row, |style| {
        style.length(style.at.size[0], gpui_px(width));
        style.length(style.at.min_size[0], gpui_px(width));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_dms_adjustment_changes_exactly_one_rgb_byte() {
        let rgb = 0x20a45f;
        for (channel, (value, black, full)) in CHANNELS.into_iter().zip([
            (32, 0x00a45f, 0xffa45f),
            (164, 0x20005f, 0x20ff5f),
            (95, 0x20a400, 0x20a4ff),
        ]) {
            assert_eq!(channel.value(rgb), value);
            assert_eq!(channel.replace(rgb, value), rgb);
            assert_eq!(channel.replace(rgb, 0), black);
            assert_eq!(channel.replace(rgb, 255), full);
        }
    }

    #[test]
    fn pin_dms_adjustment_rejects_stale_panel_and_reserved_tokens() {
        let panel = 17;
        let base = panel * CHANNELS_PER_PANEL;
        for index in 0..3 {
            let (owner, channel) = channel_for(base + index, Some(panel)).unwrap();
            assert_eq!(owner, panel);
            assert_eq!(channel.id, CHANNELS[index as usize].id);
            assert!(channel_for(base + index, Some(panel + 1)).is_none());
            assert!(channel_for(base + index, None).is_none());
        }
        assert!(channel_for(base + 3, Some(panel)).is_none());
    }
}
