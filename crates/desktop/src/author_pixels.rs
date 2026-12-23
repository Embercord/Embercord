//! Decode already fetched author artwork into tightly packed, top-down BGRA pixels.
use png::{BitDepth, ColorType, Decoder, Limits, Transformations};
use std::io::Cursor;

const MAX_SOURCE_SIDE: u32 = 1024;
const MAX_PNG_BYTES: usize = 12 * 1024 * 1024;
const DECODER_MEMORY: usize = 16 * 1024 * 1024;
const CIRCLE_SAMPLES: i32 = 8;

pub(crate) fn decode(bytes: &[u8], side: usize, circular: bool) -> Option<Vec<u8>> {
    if !matches!((side, circular), (40, true) | (14, false)) || bytes.len() > MAX_PNG_BYTES {
        return None;
    }

    let mut decoder = Decoder::new_with_limits(
        Cursor::new(bytes),
        Limits {
            bytes: DECODER_MEMORY,
        },
    );
    decoder.set_transformations(Transformations::normalize_to_color8());
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    let header = decoder.read_header_info().ok()?;
    let width = header.width;
    if width != header.height || !(1..=MAX_SOURCE_SIDE).contains(&width) {
        return None;
    }

    let mut reader = decoder.read_info().ok()?;
    if reader.info().animation_control.is_some() {
        return None;
    }
    let source_side = width as usize;
    let decoded_size = reader.output_buffer_size()?;
    if decoded_size > source_side * source_side * 4 {
        return None;
    }
    let mut pixels = vec![0; decoded_size];
    let frame = reader.next_frame(&mut pixels).ok()?;
    reader.finish().ok()?;
    let samples = frame.color_type.samples();
    let to_bgra: fn(&[u8]) -> [u8; 4] = match frame.color_type {
        ColorType::Grayscale => |p| [p[0], p[0], p[0], 255],
        ColorType::GrayscaleAlpha => |p| [p[0], p[0], p[0], p[1]],
        ColorType::Rgb => |p| [p[2], p[1], p[0], 255],
        ColorType::Rgba => |p| [p[2], p[1], p[0], p[3]],
        ColorType::Indexed => return None,
    };
    if frame.width != width
        || frame.height != width
        || frame.bit_depth != BitDepth::Eight
        || frame.line_size != source_side * samples
        || decoded_size != source_side * source_side * samples
    {
        return None;
    }

    let sample = |x: usize, y: usize| {
        let offset = (y * source_side + x) * samples;
        to_bgra(&pixels[offset..offset + samples])
    };

    let mut native = Vec::with_capacity(side * side * 4);
    for y in 0..side {
        for x in 0..side {
            let mut pixel = if source_side == side {
                sample(x, y)
            } else {
                resize_pixel(x, y, side, source_side, &sample)
            };
            if circular {
                let coverage = circle_coverage(x, y, side);
                let total = (CIRCLE_SAMPLES * CIRCLE_SAMPLES) as u16;
                pixel[3] = ((u16::from(pixel[3]) * coverage + total / 2) / total) as u8;
            }
            native.extend_from_slice(&pixel);
        }
    }
    Some(native)
}

// Measure overlap on a grid where each output pixel spans source_side units and
// each source pixel spans side units. Accumulate color weighted by opacity.
fn resize_pixel(
    x: usize,
    y: usize,
    side: usize,
    source_side: usize,
    sample: &impl Fn(usize, usize) -> [u8; 4],
) -> [u8; 4] {
    let mut color = [0u64; 3];
    let mut alpha = 0;
    for (row, height) in overlaps(y, side, source_side) {
        for (column, width) in overlaps(x, side, source_side) {
            let [blue, green, red, opacity] = sample(column, row);
            let weight = width * height * u64::from(opacity);
            for (sum, component) in color.iter_mut().zip([blue, green, red]) {
                *sum += weight * u64::from(component);
            }
            alpha += weight;
        }
    }
    if alpha == 0 {
        return [0; 4];
    }
    let [blue, green, red] = color.map(|sum| ((sum + alpha / 2) / alpha) as u8);
    let area = (source_side * source_side) as u64;
    [blue, green, red, ((alpha + area / 2) / area) as u8]
}

fn overlaps(index: usize, side: usize, source_side: usize) -> impl Iterator<Item = (usize, u64)> {
    let start = index * source_side;
    let end = start + source_side;
    (start / side..end.div_ceil(side)).map(move |source| {
        let left = start.max(source * side);
        let right = end.min((source + 1) * side);
        (source, (right - left) as u64)
    })
}

fn circle_coverage(x: usize, y: usize, side: usize) -> u16 {
    // Test subpixel centers in integer coordinates, using an even scale so the
    // sampling grid and the circular mask are symmetric around the same center.
    let radius = side as i32 * CIRCLE_SAMPLES;
    let origin_x = 2 * x as i32 * CIRCLE_SAMPLES - radius;
    let origin_y = 2 * y as i32 * CIRCLE_SAMPLES - radius;
    let mut inside = 0;
    for row in 0..CIRCLE_SAMPLES {
        let dy = origin_y + 2 * row + 1;
        for column in 0..CIRCLE_SAMPLES {
            let dx = origin_x + 2 * column + 1;
            inside += u16::from(dx * dx + dy * dy <= radius * radius);
        }
    }
    inside
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(
        width: u32,
        height: u32,
        color: ColorType,
        depth: BitDepth,
        data: &[u8],
        configure: impl FnOnce(&mut png::Encoder<'_, &mut Vec<u8>>),
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut encoder = png::Encoder::new(&mut bytes, width, height);
        encoder.set_color(color);
        encoder.set_depth(depth);
        configure(&mut encoder);
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(data).unwrap();
        writer.finish().unwrap();
        bytes
    }

    #[test]
    fn badge_keeps_alpha_and_top_down_bgra_order() {
        let top = [11, 33, 99, 27];
        let bottom = [118, 52, 4, 201];
        let mut source = top.repeat(14 * 14);
        source[(13 * 14 * 4)..].copy_from_slice(&bottom.repeat(14));
        let png = encode(14, 14, ColorType::Rgba, BitDepth::Eight, &source, |_| {});
        let badge = decode(&png, 14, false).unwrap();
        assert_eq!(badge.len(), 14 * 14 * 4);
        assert_eq!(&badge[..4], &[99, 33, 11, 27]);
        assert_eq!(&badge[badge.len() - 4..], &[4, 52, 118, 201]);
    }

    #[test]
    fn avatar_masks_alpha_with_symmetric_antialiasing() {
        let png = encode(
            1,
            1,
            ColorType::Rgba,
            BitDepth::Eight,
            &[240, 60, 10, 160],
            |_| {},
        );
        let avatar = decode(&png, 40, true).unwrap();
        assert_eq!(avatar.len(), 40 * 40 * 4);
        let pixel = |x: usize, y: usize| &avatar[(y * 40 + x) * 4..(y * 40 + x) * 4 + 4];
        assert_eq!(pixel(20, 20), &[10, 60, 240, 160]);
        assert_eq!(pixel(0, 0)[3], 0);
        assert_eq!(pixel(0, 16)[3], 110);
        assert_eq!(pixel(39, 23)[3], 110);
    }

    #[test]
    fn badge_resizing_does_not_bleed_color_from_transparent_samples() {
        let source = [255, 0, 0, 255, 0, 0, 255, 0].repeat(28 * 14);
        let png = encode(28, 28, ColorType::Rgba, BitDepth::Eight, &source, |_| {});
        let badge = decode(&png, 14, false).unwrap();
        assert!(badge.chunks_exact(4).all(|pixel| pixel == [0, 0, 255, 128]));
    }

    #[test]
    fn normalizes_rgb_gray_palette_and_sixteen_bit_png() {
        for (color, depth, data, expected) in [
            (
                ColorType::Rgb,
                BitDepth::Eight,
                &[9, 25, 142][..],
                [142, 25, 9, 255],
            ),
            (
                ColorType::Grayscale,
                BitDepth::One,
                &[0x80][..],
                [255, 255, 255, 255],
            ),
            (
                ColorType::GrayscaleAlpha,
                BitDepth::Eight,
                &[181, 61][..],
                [181, 181, 181, 61],
            ),
            (
                ColorType::Indexed,
                BitDepth::Eight,
                &[0][..],
                [77, 29, 151, 60],
            ),
            (
                ColorType::Rgba,
                BitDepth::Sixteen,
                &[9, 4, 25, 3, 142, 2, 200, 1][..],
                [142, 25, 9, 200],
            ),
        ] {
            let png = encode(1, 1, color, depth, data, |encoder| {
                if color == ColorType::Indexed {
                    encoder.set_palette(vec![151, 29, 77]);
                    encoder.set_trns(vec![60]);
                }
            });
            let badge = decode(&png, 14, false).unwrap();
            assert!(badge.chunks_exact(4).all(|pixel| pixel == expected));
        }
    }

    #[test]
    fn rejects_invalid_bounds_format_and_truncation() {
        let encode_gray = |w, h| {
            let data = vec![7; w as usize * h as usize];
            encode(w, h, ColorType::Grayscale, BitDepth::Eight, &data, |_| {})
        };
        let valid = encode_gray(1, 1);
        assert!(decode(&valid, 41, true).is_none());
        assert!(decode(&valid, 14, true).is_none());
        assert!(decode(&valid[..valid.len() - 12], 14, false).is_none());
        assert!(decode(&[0xFF, 0xD8, 0xFF], 14, false).is_none());
        let mut bad_crc = valid;
        bad_crc[29] ^= 1;
        assert!(decode(&bad_crc, 14, false).is_none());
        assert!(decode(&encode_gray(2, 1), 14, false).is_none());
        assert!(decode(&encode_gray(MAX_SOURCE_SIDE, MAX_SOURCE_SIDE), 14, false).is_some());
        let oversized = MAX_SOURCE_SIDE + 1;
        assert!(decode(&encode_gray(oversized, oversized), 14, false).is_none());
        bad_crc.resize(MAX_PNG_BYTES + 1, 0);
        assert!(decode(&bad_crc, 14, false).is_none());
    }

    #[test]
    fn rejects_animated_png() {
        let png = encode(
            1,
            1,
            ColorType::Rgb,
            BitDepth::Eight,
            &[9, 25, 142],
            |encoder| {
                encoder.set_animated(1, 0).unwrap();
            },
        );
        assert!(decode(&png, 14, false).is_none());
    }
}
