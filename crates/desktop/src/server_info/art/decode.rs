use super::{Pixels, Shape, playback::Artwork};
use image::{
    AnimationDecoder, DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits, RgbaImage,
    codecs::gif::GifDecoder, imageops, metadata::LoopCount,
};
use std::{
    io::Cursor,
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_SOURCE_AXIS: u32 = 2048;
const MAX_SOURCE_PIXELS: u64 = 2 * 1024 * 1024;
const MAX_OUTPUT_AXIS: u32 = 1024;
const MAX_ICON_FRAMES: usize = 48;
const MAX_ICON_FRAME_PIXELS: u64 = 12 * 1024 * 1024;

impl Shape {
    pub(super) fn bounds(self) -> Option<(u32, u32)> {
        let (width, height) = match self {
            Self::Circle(side) => (side, side),
            Self::Cover(width, height) | Self::Fit(width, height) => (width, height),
        };
        let (width, height) = (u32::try_from(width).ok()?, u32::try_from(height).ok()?);
        let allowed = 1..=MAX_OUTPUT_AXIS;
        (allowed.contains(&width) && allowed.contains(&height)).then_some((width, height))
    }
}

pub(super) fn render(bytes: &[u8], format: ImageFormat, shape: Shape) -> Option<Pixels> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits());
    let decoder = reader.into_decoder().ok()?;
    let intrinsic = decoder.dimensions();
    source_area(intrinsic)?;
    let bounds = shape.bounds()?;
    let image = DynamicImage::from_decoder(decoder).ok()?.into_rgba8();
    Some(render_frame(&image, intrinsic, shape, bounds))
}

pub(super) fn animated_icon(bytes: &[u8], side: usize, cancelled: &AtomicBool) -> Option<Artwork> {
    let shape = Shape::Circle(side);
    let bounds = shape.bounds()?;
    let mut decoder = GifDecoder::new(Cursor::new(bytes)).ok()?;
    decoder.set_limits(limits()).ok()?;
    let intrinsic = decoder.dimensions();
    let area = source_area(intrinsic)?;
    let limit = MAX_ICON_FRAMES.min((MAX_ICON_FRAME_PIXELS / area) as usize);
    let cycles = match decoder.loop_count() {
        LoopCount::Infinite => u32::MAX,
        LoopCount::Finite(count) => count.get(),
    };
    let mut frames = Vec::new();
    let mut decoded = decoder.into_frames();
    loop {
        if cancelled.load(Ordering::Acquire) {
            return None;
        }
        if frames.len() == limit {
            frames.truncate(1);
            break;
        }
        let Some(frame) = decoded.next() else {
            break;
        };
        let Ok(frame) = frame else {
            frames.truncate(1);
            break;
        };
        let (num, den) = frame.delay().numer_denom_ms();
        let delay = num.div_ceil(den).clamp(50, 2_000);
        let pixels = render_frame(frame.buffer(), intrinsic, shape, bounds);
        frames.push((pixels, delay));
    }
    (!frames.is_empty()).then(|| Artwork::new(frames, cycles))
}

fn limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SOURCE_AXIS);
    limits.max_image_height = Some(MAX_SOURCE_AXIS);
    limits.max_alloc = Some(24 * 1024 * 1024);
    limits
}

fn source_area((width, height): (u32, u32)) -> Option<u64> {
    let area = u64::from(width) * u64::from(height);
    (1..=MAX_SOURCE_PIXELS).contains(&area).then_some(area)
}

fn render_frame(
    image: &RgbaImage,
    intrinsic: (u32, u32),
    shape: Shape,
    bounds: (u32, u32),
) -> Pixels {
    let mut image = match shape {
        Shape::Circle(_) | Shape::Cover(..) => cover(image, bounds),
        Shape::Fit(..) => {
            let (width, height) = fit(intrinsic, bounds);
            resize(image, width, height)
        }
    };
    if matches!(shape, Shape::Circle(_)) {
        mask_circle(&mut image);
    }
    let (width, height) = image.dimensions();
    let mut bgra = image.into_raw();
    for pixel in bgra.chunks_exact_mut(4) {
        pixel.swap(0, 2);
    }
    Pixels {
        width: width as usize,
        height: height as usize,
        bgra,
        intrinsic,
    }
}

fn cover(image: &RgbaImage, (width, height): (u32, u32)) -> RgbaImage {
    let (source_width, source_height) = image.dimensions();
    let (crop_width, crop_height) = fit((width, height), (source_width, source_height));
    let crop = imageops::crop_imm(
        image,
        (source_width - crop_width) / 2,
        (source_height - crop_height) / 2,
        crop_width,
        crop_height,
    );
    resize(&crop.to_image(), width, height)
}

/// Fit both axes with the same scale and retain a positive minor axis.
fn fit((width, height): (u32, u32), (max_width, max_height): (u32, u32)) -> (u32, u32) {
    if width * max_height >= height * max_width {
        (max_width, ((height * max_width + width / 2) / width).max(1))
    } else {
        (
            ((width * max_height + height / 2) / height).max(1),
            max_height,
        )
    }
}

fn resize(image: &RgbaImage, width: u32, height: u32) -> RgbaImage {
    imageops::resize(image, width, height, imageops::FilterType::Triangle)
}

fn mask_circle(image: &mut RgbaImage) {
    let radius = image.width() as f32 / 2.0;
    for (x, y, pixel) in image.enumerate_pixels_mut() {
        let x = x as f32 + 0.5 - radius;
        let y = y as f32 + 0.5 - radius;
        let coverage = (radius + 0.5 - x.hypot(y)).clamp(0.0, 1.0);
        pixel[3] = (f32::from(pixel[3]) * coverage).round() as u8;
    }
}
