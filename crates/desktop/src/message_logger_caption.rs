//! Compact retained-row captions for hosts whose TextBlock owns its title style.
use crate::{
    gpui::{self, gpui_px},
    native_div_owner::{OwnedDiv, Prepared},
    native_ready_image,
};
use std::{ptr, slice};
use windows_sys::{
    Win32::{
        Foundation::RECT,
        Graphics::Gdi::{
            ANTIALIASED_QUALITY, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CLIP_DEFAULT_PRECIS,
            CLR_INVALID, CreateCompatibleDC, CreateDIBSection, CreateFontW, DEFAULT_CHARSET,
            DEFAULT_PITCH, DIB_RGB_COLORS, DT_CALCRECT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER,
            DeleteDC, DeleteObject, DrawTextW, FW_NORMAL, FW_SEMIBOLD, GdiFlush, HBITMAP, HDC,
            HFONT, OUT_DEFAULT_PRECIS, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
        },
    },
    core::{PCWSTR, w},
};

const FONT_PIXELS: i32 = 11;
const HEIGHT: i32 = 16;
const PADDING: i32 = 1;
const MAX_WIDTH: i32 = 512;
const MAX_UNITS: usize = 128;
const TEXT_FLAGS: u32 = DT_SINGLELINE | DT_NOPREFIX;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Timestamp,
    GuildTag,
}

impl Kind {
    fn font(self) -> (PCWSTR, i32) {
        match self {
            Self::Timestamp => (w!("Segoe UI"), FW_NORMAL as i32),
            // The base Segoe UI family maps a numeric 600 request to Bold in GDI.
            Self::GuildTag => (w!("Segoe UI Semibold"), FW_SEMIBOLD as i32),
        }
    }

    fn bgr(self) -> [u8; 3] {
        match self {
            Self::Timestamp => [0xa4, 0x9b, 0x94],
            Self::GuildTag => [0xe1, 0xde, 0xdb],
        }
    }
}

struct Surface {
    dc: HDC,
    font: HFONT,
    bitmap: HBITMAP,
}

impl Drop for Surface {
    fn drop(&mut self) {
        // SAFETY: this memory DC exclusively selects these owned GDI objects.
        // Delete the DC first so neither object remains selected when deleted.
        unsafe {
            DeleteDC(self.dc);
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
            if !self.font.is_null() {
                DeleteObject(self.font);
            }
        }
    }
}

struct Caption {
    width: usize,
    pixels: Vec<u8>,
}

fn rasterize(text: &str, kind: Kind) -> Option<Caption> {
    if text.len() > MAX_UNITS * 3 || text.trim().is_empty() || text.chars().any(char::is_control) {
        return None;
    }
    let text: Vec<_> = text.encode_utf16().collect();
    if text.len() > MAX_UNITS {
        return None;
    }
    let count = text.len() as i32;

    // SAFETY: a null input creates a new memory DC, without borrowing a window or screen DC.
    let dc = unsafe { CreateCompatibleDC(ptr::null_mut()) };
    if dc.is_null() {
        return None;
    }
    let mut surface = Surface {
        dc,
        font: ptr::null_mut(),
        bitmap: ptr::null_mut(),
    };
    let (face, weight) = kind.font();
    let mut bounds = RECT::default();
    // SAFETY: the face name is null-terminated, the text is readable for count UTF-16 units,
    // and both GDI objects belong to this function. DT_NOPREFIX draws ampersands literally.
    unsafe {
        surface.font = CreateFontW(
            -FONT_PIXELS,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET.into(),
            OUT_DEFAULT_PRECIS.into(),
            CLIP_DEFAULT_PRECIS.into(),
            ANTIALIASED_QUALITY.into(),
            DEFAULT_PITCH.into(),
            face,
        );
        if surface.font.is_null()
            || SelectObject(dc, surface.font).is_null()
            || DrawTextW(
                dc,
                text.as_ptr(),
                count,
                &mut bounds,
                TEXT_FLAGS | DT_CALCRECT,
            ) == 0
        {
            return None;
        }
    }
    let width = bounds
        .right
        .checked_sub(bounds.left)?
        .checked_add(2 * PADDING)?;
    if !(1..=MAX_WIDTH).contains(&width) {
        return None;
    }
    let bytes = width as usize * HEIGHT as usize * 4;
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -HEIGHT,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut bits = ptr::null_mut();
    let mut box_rect = RECT {
        left: PADDING,
        right: width - PADDING,
        top: 0,
        bottom: HEIGHT,
    };
    let [blue, green, red] = kind.bgr();
    // SAFETY: the owned top-down 32-bit DIB has exactly bytes writable bytes with no row padding.
    // Flush this thread's GDI draws before reading the backing bits and copy before dropping it.
    let mut pixels = unsafe {
        surface.bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0);
        if surface.bitmap.is_null() || bits.is_null() || SelectObject(dc, surface.bitmap).is_null()
        {
            return None;
        }
        bits.cast::<u8>().write_bytes(0, bytes);
        if SetBkMode(dc, TRANSPARENT as i32) == 0
            || SetTextColor(dc, 0x00ff_ffff) == CLR_INVALID
            || DrawTextW(
                dc,
                text.as_ptr(),
                count,
                &mut box_rect,
                TEXT_FLAGS | DT_VCENTER,
            ) == 0
            || GdiFlush() == 0
        {
            return None;
        }
        slice::from_raw_parts(bits.cast::<u8>(), bytes).to_vec()
    };
    let mut visible = false;
    for px in pixels.chunks_exact_mut(4) {
        // GDI's alpha byte is undefined. White-on-black coverage supplies the straight alpha.
        let coverage = px[0].max(px[1]).max(px[2]);
        visible |= coverage != 0;
        px.copy_from_slice(&[blue, green, red, coverage]);
    }
    visible.then_some(Caption {
        width: width as usize,
        pixels,
    })
}

/// Construct a passive caption Div from the current retained-row render thread.
pub(super) fn element<'a>(owner: &'a Prepared, text: &str, kind: Kind) -> Option<OwnedDiv<'a>> {
    if !native_ready_image::available() {
        return None;
    }
    let caption = rasterize(text, kind)?;
    // SAFETY: the shared constructor returned a complete Div for this UI thread.
    let mut div = unsafe { owner.from_constructed(gpui::raw_div()?) };
    gpui::style_div(unsafe { div.as_mut() }, |s| {
        s.length(s.at.size[0], gpui_px(caption.width as f32));
        s.length(s.at.size[1], gpui_px(HEIGHT as f32));
    });
    // SAFETY: the fresh owned Div has no previous transfers, and these are tightly packed BGRA rows.
    let attached = unsafe {
        native_ready_image::append_image(
            div.as_mut(),
            caption.width,
            HEIGHT as usize,
            &caption.pixels,
        )
    };
    if attached {
        use crate::message_click_diagnostics::{Stage, record};
        record(match kind {
            Kind::Timestamp => Stage::RetainedTimestamp,
            Kind::GuildTag => Stage::RetainedGuildTag,
        });
    }
    attached.then_some(div)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_empty_control_and_oversized_captions() {
        for text in [
            "",
            "  ",
            "\u{0}",
            "first\nsecond",
            &"A".repeat(MAX_UNITS + 1),
        ] {
            assert!(rasterize(text, Kind::GuildTag).is_none());
        }
        assert!(rasterize(&"W".repeat(MAX_UNITS), Kind::Timestamp).is_none());
    }

    #[test]
    fn renders_single_line_captions_as_colored_transparent_bgra() {
        for (text, kind) in [("D&SK", Kind::GuildTag), ("22:43", Kind::Timestamp)] {
            let image = rasterize(text, kind).expect("system caption font");
            assert!((4..64).contains(&image.width));
            assert_eq!(image.pixels.len(), image.width * HEIGHT as usize * 4);
            let pixels = image.pixels.chunks_exact(4);
            assert!(pixels.clone().all(|px| px[..3] == kind.bgr()));
            assert!(pixels.clone().any(|px| (1..255).contains(&px[3])));
            assert!(pixels.clone().any(|px| px[3] == 0));
            let rows = image.pixels.chunks_exact(image.width * 4);
            let ink_rows: Vec<_> = rows
                .enumerate()
                .filter_map(|(y, row)| row.chunks_exact(4).any(|px| px[3] != 0).then_some(y))
                .collect();
            assert!(ink_rows.first().is_some_and(|&y| y > 0));
            assert!(ink_rows.last().is_some_and(|&y| y + 1 < HEIGHT as usize));
            assert!(ink_rows.len() <= FONT_PIXELS as usize + 1);
        }
    }
}
