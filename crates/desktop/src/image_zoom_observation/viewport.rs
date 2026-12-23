//! Pixel projection for the current, verified still viewer.

use embercord_features::image_zoom::{LensGeometry, SampleRect, StockTexture};

// The admitted Windows pointer supplies signed 16-bit client coordinates.
const CLIENT_LIMIT: i32 = i16::MAX as i32 + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Projection {
    pub(super) source: [i32; 4],
    pub(super) bounds: [i32; 4],
    /// The uncut lens box relative to the destination bounds.
    pub(super) shape: [i32; 4],
    pub(super) round: bool,
}

/// Map the clipped destination back to normalized texel edges before
/// the compositor rounds its crop to whole displayed pixels.
pub(super) fn raster_crop(
    projection: Projection,
    lens: LensGeometry,
    scale: f64,
) -> Option<(SampleRect, [usize; 2])> {
    if !lens.nearest_neighbour || !scale.is_finite() || scale <= 0.0 {
        return None;
    }
    let mut size = [0; 2];
    let mut region = SampleRect {
        origin: [0.; 2],
        size: [0.; 2],
    };
    for axis in 0..2 {
        let start = projection.bounds[axis];
        let end = projection.bounds[axis + 2];
        size[axis] = usize::try_from(end.checked_sub(start)?).ok()?;
        let fraction = |p: i32| {
            (f64::from(p) / scale - lens.origin[axis] - lens.image_origin[axis])
                / lens.image_size[axis]
        };
        let lo = fraction(start);
        let hi = fraction(end);
        if !(0.0..1.0).contains(&lo) || !(lo..=1.0).contains(&hi) || hi <= lo {
            return None;
        }
        region.origin[axis] = lo;
        region.size[axis] = hi - lo;
    }
    Some((region, size))
}

fn physical(rect: SampleRect, scale: f64) -> Option<SampleRect> {
    let origin = rect.origin.map(|value| value * scale);
    let size = rect.size.map(|value| value * scale);
    let limit = f64::from(CLIENT_LIMIT);
    (0..2)
        .all(|axis| {
            let end = origin[axis] + size[axis];
            origin[axis].abs() <= limit
                && end.abs() <= limit
                && size[axis] <= limit
                && end > origin[axis]
        })
        .then_some(SampleRect { origin, size })
}

/// All input rectangles use the current viewer's logical client coordinates.
/// Rectangles in the result are half-open in physical client pixels.
pub(super) fn project(
    lens: LensGeometry,
    fitted: SampleRect,
    visible: SampleRect,
    scale: f64,
    client: [i32; 2],
) -> Option<Projection> {
    if !scale.is_finite()
        || scale <= 0.0
        || !client
            .into_iter()
            .all(|side| (1..=CLIENT_LIMIT).contains(&side))
    {
        return None;
    }
    let round = if lens.corner_radius == 0.0 {
        false
    } else if lens.corner_radius == lens.size * 0.5 {
        true
    } else {
        return None;
    };
    let fitted = physical(fitted, scale)?;
    let visible = physical(visible, scale)?;
    let full = physical(
        SampleRect {
            origin: lens.origin,
            size: [lens.size; 2],
        },
        scale,
    )?;
    let mut clip = visible;
    let mut normalized = SampleRect {
        origin: [0.0; 2],
        size: [0.0; 2],
    };
    let mut lower = [0.0; 2];
    let mut upper = [0.0; 2];
    for axis in 0..2 {
        let start = fitted.origin[axis].max(visible.origin[axis]).max(0.0);
        let end = (fitted.origin[axis] + fitted.size[axis])
            .min(visible.origin[axis] + visible.size[axis])
            .min(f64::from(client[axis]));
        let center = full.origin[axis] + full.size[axis] * 0.5;
        if !(start..end).contains(&center) {
            return None;
        }
        clip.origin[axis] = start;
        clip.size[axis] = end - start;
        lower[axis] = start.ceil();
        upper[axis] = end.floor();

        let fraction =
            |edge: f64| ((edge - fitted.origin[axis]) / fitted.size[axis]).clamp(0.0, 1.0);
        normalized.origin[axis] = fraction(start);
        normalized.size[axis] = fraction(end) - normalized.origin[axis];
    }
    let sample = LensGeometry {
        origin: full.origin,
        size: full.size[0],
        corner_radius: lens.corner_radius * scale,
        image_origin: lens.image_origin.map(|value| value * scale),
        image_size: lens.image_size.map(|value| value * scale),
        ..lens
    }
    .clipped_sample(
        clip,
        StockTexture {
            image_region: normalized,
            texture_region: clip,
        },
    )?;
    let mut projection = Projection {
        source: [0; 4],
        bounds: [0; 4],
        shape: [0; 4],
        round,
    };
    for axis in 0..2 {
        let end = axis + 2;
        let edge = sample.destination.origin[axis];
        let span = sample.destination.size[axis];
        let start_pixel = edge.ceil().max(lower[axis]);
        let end_pixel = (edge + span).floor().min(upper[axis]);
        if end_pixel <= start_pixel {
            return None;
        }

        // Match the integer destination's edges before rounding the texture
        // endpoints. Source rounding stays inside the verified image crop.
        let source_at =
            |pixel| sample.texture.origin[axis] + (pixel - edge) / span * sample.texture.size[axis];
        let source_start = source_at(start_pixel);
        let source_end = source_at(end_pixel);
        if source_end - source_start < 1.0 {
            return None;
        }
        let source_start = source_start.round().clamp(lower[axis], upper[axis]) as i32;
        let source_end = source_end.round().clamp(lower[axis], upper[axis]) as i32;
        if source_end <= source_start {
            return None;
        }
        projection.source[axis] = source_start;
        projection.source[end] = source_end;
        projection.bounds[axis] = start_pixel as i32;
        projection.bounds[end] = end_pixel as i32;
        projection.shape[axis] = full.origin[axis].round() as i32 - projection.bounds[axis];
        projection.shape[end] =
            (full.origin[axis] + full.size[axis]).round() as i32 - projection.bounds[axis];
    }
    Some(projection)
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::image_zoom::{Lens, Options};

    fn geometry(pointer: [f64; 2], fitted: SampleRect, options: Options) -> LensGeometry {
        Lens::from_options(options)
            .unwrap()
            .geometry(pointer, fitted.origin, fitted.size, options)
            .unwrap()
    }

    fn source_at(projection: Projection, point: [f64; 2]) -> [f64; 2] {
        std::array::from_fn(|axis| {
            let start = projection.bounds[axis];
            let end = projection.bounds[axis + 2];
            let crop_start = projection.source[axis];
            let crop_end = projection.source[axis + 2];
            f64::from(crop_start)
                + (point[axis] - f64::from(start)) * f64::from(crop_end - crop_start)
                    / f64::from(end - start)
        })
    }

    #[test]
    fn asymmetric_image_clip_keeps_the_cursor_sample_and_uncut_circle() {
        let fitted = SampleRect {
            origin: [96.0, 72.0],
            size: [128.0, 88.0],
        };
        let visible = SampleRect {
            origin: [112.0, 62.0],
            size: [92.0, 82.0],
        };
        let pointer = [118.0, 92.0];
        let lens = geometry(
            pointer,
            fitted,
            Options {
                size: 80.0,
                ..Options::default()
            },
        );
        let projection = project(lens, fitted, visible, 1.0, [150, 120]).unwrap();
        assert_eq!(
            projection,
            Projection {
                source: [115, 82, 134, 106],
                bounds: [112, 72, 150, 120],
                shape: [-34, -20, 46, 60],
                round: true,
            }
        );
        assert_eq!(source_at(projection, pointer), pointer);

        assert!(raster_crop(projection, lens, 1.0).is_none());
        let nearest = LensGeometry {
            nearest_neighbour: true,
            ..lens
        };
        let (region, dimensions) = raster_crop(projection, nearest, 1.0).unwrap();
        assert_eq!(dimensions, [38, 48]);
        for axis in 0..2 {
            let at = (pointer[axis] - f64::from(projection.bounds[axis])) / dimensions[axis] as f64;
            let source = region.origin[axis] + at * region.size[axis];
            assert!(
                (source * fitted.size[axis] + fitted.origin[axis] - pointer[axis]).abs() < 1e-8
            );
        }
        // A two-tone image with an asymmetric light region and separate UI outside it.
        let color = |[x, y]: [f64; 2]| {
            if !(112.0..150.0).contains(&x) || !(72.0..120.0).contains(&y) {
                127
            } else if x >= 118.0 && y < 97.0 {
                255
            } else {
                0
            }
        };
        assert_eq!(color(source_at(projection, [113.0, 73.0])), 0);
        assert_eq!(color(source_at(projection, [149.0, 73.0])), 255);
        assert_eq!(color(source_at(projection, [149.0, 119.0])), 0);
    }

    #[test]
    fn fractional_scale_rounds_the_square_sample_to_safe_pixels() {
        let fitted = SampleRect {
            origin: [100.1, 50.2],
            size: [200.5, 160.4],
        };
        let visible = SampleRect {
            origin: [117.3, 70.6],
            size: [96.7, 66.1],
        };
        let pointer = [121.0, 92.0];
        let scale = 1.25;
        let lens = geometry(
            pointer,
            fitted,
            Options {
                zoom: 2.5,
                size: 63.0,
                square: true,
                ..Options::default()
            },
        );
        let projection = project(lens, fitted, visible, scale, [250, 155]).unwrap();
        assert_eq!(
            projection,
            Projection {
                source: [150, 105, 167, 131],
                bounds: [147, 89, 190, 154],
                shape: [-35, -13, 44, 65],
                round: false,
            }
        );
        let pointer = pointer.map(|coord| coord * scale);
        for point in [[147.0, 89.0], pointer, [190.0, 154.0]] {
            let actual = source_at(projection, point);
            for axis in 0..2 {
                let expected = pointer[axis] + (point[axis] - pointer[axis]) / 2.5;
                assert!((actual[axis] - expected).abs() <= 0.5);
            }
        }
    }

    #[test]
    fn projection_rejects_lost_invalid_and_subpixel_samples() {
        let fitted = SampleRect {
            origin: [0.0; 2],
            size: [200.0; 2],
        };
        let lens = geometry([100.0; 2], fitted, Options::default());
        let client = [200; 2];
        for scale in [0.0, -1.0, f64::INFINITY, f64::NAN, 1.0e80] {
            assert_eq!(project(lens, fitted, fitted, scale, client), None);
        }
        for client in [[0, 200], [200, -1], [200, i32::MAX]] {
            assert_eq!(project(lens, fitted, fitted, 1.0, client), None);
        }
        for visible in [
            SampleRect {
                origin: [101.0; 2],
                size: [50.0; 2],
            },
            SampleRect {
                origin: [99.9; 2],
                size: [0.2; 2],
            },
            SampleRect {
                origin: [f64::NAN, 0.0],
                ..fitted
            },
            SampleRect {
                size: [0.0, 100.0],
                ..fitted
            },
        ] {
            assert_eq!(project(lens, fitted, visible, 1.0, client), None);
        }
        for lens in [
            LensGeometry {
                image_size: [f64::INFINITY; 2],
                ..lens
            },
            LensGeometry {
                corner_radius: 1.0,
                ..lens
            },
            LensGeometry {
                size: 64_000.0,
                corner_radius: 0.0,
                ..lens
            },
            geometry(
                [100.0; 2],
                fitted,
                Options {
                    zoom: 500.0,
                    ..Options::default()
                },
            ),
        ] {
            assert_eq!(project(lens, fitted, fitted, 1.0, client), None);
        }
    }
}
