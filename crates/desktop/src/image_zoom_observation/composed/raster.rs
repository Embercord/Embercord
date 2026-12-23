//! Present only pixels already sampled for the selected lens.
use std::{mem::MaybeUninit, ptr, slice};
use windows_sys::Win32::{
    Foundation::{HWND, POINT, SIZE},
    Graphics::Gdi::*,
    UI::WindowsAndMessaging::{ULW_ALPHA, UpdateLayeredWindow},
};

const MAX_SIDE: i32 = 1024;

pub(super) struct Frame<'a> {
    size: SIZE,
    pixels: &'a [u8],
}

impl<'a> Frame<'a> {
    pub(super) fn new([left, top, right, bottom]: [i32; 4], pixels: &'a [u8]) -> Option<Self> {
        let cx = right.checked_sub(left)?;
        let cy = bottom.checked_sub(top)?;
        if !(1..=MAX_SIDE).contains(&cx) || !(1..=MAX_SIDE).contains(&cy) {
            return None;
        }
        (pixels.len() == cx as usize * cy as usize * 4).then_some(Self {
            size: SIZE { cx, cy },
            pixels,
        })
    }

    /// The caller has verified the owned layered popup and its screen origin.
    pub(super) fn present(self, window: HWND, origin: &POINT) -> Option<()> {
        let dib = Dib::new(self.size, self.pixels)?;
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER as u8,
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: AC_SRC_ALPHA as u8,
        };
        // SAFETY: the source DC holds exactly one initialized memory bitmap
        // for the duration of this synchronous call. The destination DC is null.
        (unsafe {
            UpdateLayeredWindow(
                window,
                ptr::null_mut(),
                origin,
                &self.size,
                dib.dc,
                &POINT::default(),
                0,
                &blend,
                ULW_ALPHA,
            )
        } != 0)
            .then_some(())
    }
}

struct Dib {
    dc: HDC,
    bitmap: HBITMAP,
    prior: HGDIOBJ,
}

impl Dib {
    fn new(size: SIZE, pixels: &[u8]) -> Option<Self> {
        let mut dib = Self {
            // SAFETY: a private memory DC and no handle to any window's pixels.
            dc: unsafe { CreateCompatibleDC(ptr::null_mut()) },
            bitmap: ptr::null_mut(),
            prior: ptr::null_mut(),
        };
        if dib.dc.is_null() {
            return None;
        }
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size.cx,
                biHeight: -size.cy,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = ptr::null_mut();
        // SAFETY: Frame has checked the exact byte count for a tightly packed
        // top-down 32-bit bitmap. The DIB is allocated here and has not been drawn to.
        unsafe {
            dib.bitmap = CreateDIBSection(
                ptr::null_mut(),
                &info,
                DIB_RGB_COLORS,
                &mut bits,
                ptr::null_mut(),
                0,
            );
            if dib.bitmap.is_null() || bits.is_null() {
                return None;
            }
            premultiply(
                pixels,
                slice::from_raw_parts_mut(bits.cast::<MaybeUninit<u8>>(), pixels.len()),
            );
            dib.prior = SelectObject(dib.dc, dib.bitmap);
            if dib.prior.is_null() {
                return None;
            }
        }
        Some(dib)
    }
}

impl Drop for Dib {
    fn drop(&mut self) {
        // SAFETY: these are our memory DC and bitmap. Restore the original
        // selection before discarding the DC and releasing the temporary pixels.
        unsafe {
            if !self.prior.is_null() {
                SelectObject(self.dc, self.prior);
            }
            if !self.dc.is_null() {
                DeleteDC(self.dc);
            }
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
        }
    }
}

fn premultiply(pixels: &[u8], destination: &mut [MaybeUninit<u8>]) {
    for (input, output) in pixels.chunks_exact(4).zip(destination.chunks_exact_mut(4)) {
        let alpha = u16::from(input[3]);
        for channel in 0..3 {
            output[channel].write(((u16::from(input[channel]) * alpha + 127) / 255) as u8);
        }
        output[3].write(input[3]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_bgra_frame_requires_exact_length() {
        let bounds = [80, 120, 83, 122];
        let frame = Frame::new(bounds, &[0; 24]).unwrap();
        assert_eq!((frame.size.cx, frame.size.cy), (3, 2));
        assert!(Frame::new(bounds, &[0; 23]).is_none());
        assert!(Frame::new(bounds, &[0; 25]).is_none());
        assert!(Frame::new([2, 0, 1, 1], &[]).is_none());
        assert!(Frame::new([0, 0, 0, 1], &[]).is_none());
        assert!(Frame::new([0, 0, 1025, 1], &[]).is_none());
        assert!(Frame::new([0, 0, 1, 1025], &[]).is_none());
        assert!(Frame::new([i32::MIN, 0, i32::MAX, 1], &[]).is_none());
        assert!(Frame::new([0, 0, 1024, 1024], &vec![0; 1024 * 1024 * 4]).is_some());
    }

    #[test]
    fn premultiplication_preserves_rows_and_clears_transparent_color() {
        let input = [
            20, 90, 255, 255, 255, 129, 10, 128, 232, 173, 68, 0, 128, 54, 255, 1,
        ];
        let mut result = [MaybeUninit::uninit(); 16];
        premultiply(&input, &mut result);
        // SAFETY: the transform initialized all four channels of each pixel.
        let result = result.map(|byte| unsafe { byte.assume_init() });
        assert_eq!(
            result,
            [20, 90, 255, 255, 128, 65, 5, 128, 0, 0, 0, 0, 1, 0, 1, 1]
        );
    }
}
