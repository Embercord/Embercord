//! Nearest-neighbor sampling of the selected Phoenix 101989 inline raster.
use crate::native_paint::{self, Layout, ReadyImage};
use embercord_features::image_zoom::SampleRect;

const PIXEL_BYTES: usize = 4;
const MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const MAX_OUTPUT_SIDE: usize = 1024;

pub(super) fn output_bytes(size: [usize; 2]) -> Option<usize> {
    size.into_iter()
        .all(|side| (1..=MAX_OUTPUT_SIDE).contains(&side))
        .then(|| size[0] * size[1] * PIXEL_BYTES)
}

struct Raster {
    size: [usize; 2],
    stride: usize,
    len: usize,
    address: usize,
}

fn ordinary_raster(layout: Layout, owner: usize, index: u64) -> Option<Raster> {
    if layout != Layout::Current
        || index != 0
        || native_paint::word(owner, 0x18)? != 0
        || native_paint::read::<4>(owner, 0x20)? != [0; 4]
        || native_paint::read::<1>(owner, 0x68)? != [2]
        || native_paint::read::<4>(owner, 0xfc)? != [u8::MAX; 4]
        || native_paint::word(owner, 0x110)? != 1
    {
        return None;
    }

    // The pinned Window renderer selects the inline frame and reads its two
    // dimensions. The ready-image constructor moves a byte Vec into that frame.
    // The signed media decoder swaps R and B before publishing the Arc.
    let frame = owner.checked_add(0x118)?;
    let capacity = usize::try_from(native_paint::word(frame, 0)?).ok()?;
    let address = usize::try_from(native_paint::word(frame, 8)?).ok()?;
    let len = usize::try_from(native_paint::word(frame, 0x10)?).ok()?;
    let width = u32::from_le_bytes(native_paint::read(frame, 0x18)?) as usize;
    let height = u32::from_le_bytes(native_paint::read(frame, 0x1c)?) as usize;
    if native_paint::read::<3>(frame, 0x20)? != [1, 13, 1] {
        return None;
    }
    let stride = width.checked_mul(PIXEL_BYTES)?;
    if address == 0
        || !(1..=MAX_SOURCE_BYTES).contains(&len)
        || !(len..=isize::MAX as usize).contains(&capacity)
        || stride.checked_mul(height)? != len
    {
        return None;
    }
    address.checked_add(len)?;
    Some(Raster {
        size: [width, height],
        stride,
        len,
        address,
    })
}

fn bounded_region(region: SampleRect) -> bool {
    (0..2).all(|axis| {
        let start = region.origin[axis];
        let end = start + region.size[axis];
        (0.0..1.0).contains(&start) && end > start && end <= 1.0
    })
}

fn sample(source: &[u8], raster: &Raster, region: SampleRect, size: [usize; 2], output: &mut [u8]) {
    let texel = |axis: usize, pixel: usize| {
        let fraction = (pixel as f64 + 0.5) / size[axis] as f64;
        let edge = region.origin[axis] + fraction * region.size[axis];
        // A floating-point midpoint can round to the upper image edge.
        ((edge * raster.size[axis] as f64) as usize).min(raster.size[axis] - 1)
    };
    for (y, row) in output.chunks_exact_mut(size[0] * PIXEL_BYTES).enumerate() {
        let start = texel(1, y) * raster.stride;
        let source_row = &source[start..start + raster.stride];
        for (x, pixel) in row.chunks_exact_mut(PIXEL_BYTES).enumerate() {
            let start = texel(0, x) * PIXEL_BYTES;
            pixel.copy_from_slice(&source_row[start..start + PIXEL_BYTES]);
        }
    }
}

/// Fill a bounded straight-alpha BGRA lens from a normalized crop of the full
/// fitted raster. The region describes the source at the destination's edges.
///
/// # Safety
/// The frame and layout must come from the same signed live paint. Call only
/// inside the synchronous selected viewer paint after matching the owner and
/// image ID and checking the current fitted region. The caller must guarantee
/// that stock still holds the immutable Arc throughout this call.
pub(super) unsafe fn sample_current(
    layout: Layout,
    frame: &ReadyImage,
    region: SampleRect,
    size: [usize; 2],
    output: &mut [u8],
) -> Option<()> {
    if output_bytes(size)? != output.len() || !bounded_region(region) {
        return None;
    }
    let raster = ordinary_raster(layout, frame.owner, frame.index)?;
    let output_start = output.as_ptr().addr();
    let output_end = output_start.checked_add(output.len())?;
    if raster.address < output_end && output_start < raster.address + raster.len {
        return None;
    }
    // SAFETY: the live selected Arc owns this complete immutable native Vec.
    // The buffer has been checked for length, overflow and destination overlap.
    // This local slice never reaches a caller or survives the observation.
    let source = unsafe {
        std::slice::from_raw_parts(
            std::ptr::with_exposed_provenance(raster.address),
            raster.len,
        )
    };
    sample(source, &raster, region, size, output);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_sample_uses_pixel_centers_and_preserves_bgra() {
        let source = [1, 2, 3, 255, 4, 5, 6, 128, 7, 8, 9, 255, 10, 11, 12, 0];
        let raster = Raster {
            size: [2, 2],
            stride: 8,
            len: source.len(),
            address: source.as_ptr().addr(),
        };
        let mut output = [0; 24];
        sample(
            &source,
            &raster,
            SampleRect {
                origin: [0.0, 0.5],
                size: [1.0, 0.5],
            },
            [3, 2],
            &mut output,
        );
        assert_eq!(
            output,
            [
                7, 8, 9, 255, 10, 11, 12, 0, 10, 11, 12, 0, 7, 8, 9, 255, 10, 11, 12, 0, 10, 11,
                12, 0
            ]
        );
    }

    #[test]
    fn invalid_crop_and_output_size_fail_closed() {
        for size in [[0, 1], [1, 0], [1, 1025], [usize::MAX, usize::MAX]] {
            assert!(output_bytes(size).is_none());
        }
        assert_eq!(output_bytes([1024, 1024]), Some(4 * 1024 * 1024));
        for region in [
            SampleRect {
                origin: [f64::NAN, 0.0],
                size: [0.5; 2],
            },
            SampleRect {
                origin: [0.0, 1.0],
                size: [0.5; 2],
            },
            SampleRect {
                origin: [0.25, 0.75],
                size: [0.5; 2],
            },
            SampleRect {
                origin: [0.0; 2],
                size: [0.5, 0.0],
            },
        ] {
            assert!(!bounded_region(region));
        }
    }

    #[test]
    fn native_layout_requires_one_inline_ordinary_raster_with_exact_rows() {
        let pixels = [0x6a; 24];
        let mut owner = [0u64; 0x158 / 8];
        owner[0x68 / 8] = 2;
        owner[0xf8 / 8] = u64::from(u32::MAX) << 32;
        owner[0x110 / 8] = 1;
        owner[0x118 / 8] = 32;
        owner[0x120 / 8] = pixels.as_ptr().addr() as u64;
        owner[0x128 / 8] = pixels.len() as u64;
        owner[0x130 / 8] = (2u64 << 32) | 3;
        owner[0x138 / 8] = 0x010d01;
        let parse = |bytes: &[u64]| ordinary_raster(Layout::Current, bytes.as_ptr().addr(), 0);
        let raster = parse(&owner).unwrap();
        assert_eq!((raster.size, raster.stride, raster.len), ([3, 2], 12, 24));
        assert!(ordinary_raster(Layout::Legacy, owner.as_ptr().addr(), 0).is_none());
        assert!(ordinary_raster(Layout::Current, owner.as_ptr().addr(), 1).is_none());
        for (offset, bad_value) in [
            (0x18, 1),
            (0x20, 1),
            (0x68, 0),
            (0xf8, 0),
            (0x110, 2),
            (0x118, 23),
            (0x120, 0),
            (0x120, u64::MAX - 7),
            (0x128, 25),
            (0x128, MAX_SOURCE_BYTES as u64 + 1),
            (0x130, 0),
            (0x130, u64::MAX),
            (0x138, 0x010101),
        ] {
            let mut invalid = owner;
            invalid[offset / 8] = bad_value;
            assert!(parse(&invalid).is_none(), "{offset:x} = {bad_value:x}");
        }
    }
}
