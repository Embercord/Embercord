//! Lens and context-menu behavior from Vencord ImageZoom (2023 Vendicated
//! and contributors, GPL-3.0-or-later).
//! The desktop adapter owns the active viewer, input lifetime and saved preferences.

const MIN_ZOOM: f64 = 1.0;
const MIN_SIZE: f64 = 50.0;

pub mod context_menu;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub save_zoom_values: bool,
    pub invert_scroll: bool,
    pub nearest_neighbour: bool,
    pub square: bool,
    pub zoom: f64,
    pub size: f64,
    pub zoom_speed: f64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            save_zoom_values: true,
            invert_scroll: true,
            nearest_neighbour: false,
            square: false,
            zoom: 2.0,
            size: 100.0,
            zoom_speed: 0.5,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SavedValue {
    Zoom(f64),
    Size(f64),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LensGeometry {
    pub origin: [f64; 2],
    pub size: f64,
    pub corner_radius: f64,
    /// Origin relative to the lens's top-left corner.
    pub image_origin: [f64; 2],
    pub image_size: [f64; 2],
    pub nearest_neighbour: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SampleRect {
    pub origin: [f64; 2],
    pub size: [f64; 2],
}

impl SampleRect {
    fn end(self) -> Option<[f64; 2]> {
        let end = std::array::from_fn(|axis| self.origin[axis] + self.size[axis]);
        (0..2)
            .all(|axis| {
                self.origin[axis].is_finite()
                    && end[axis].is_finite()
                    && end[axis] > self.origin[axis]
            })
            .then_some(end)
    }
}

/// A mapping supplied by the accepted stock sprite in the same scene.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StockTexture {
    /// The stock crop, normalized against the full fitted image.
    pub image_region: SampleRect,
    /// Texture bounds corresponding exactly to that crop, in the sprite's units.
    pub texture_region: SampleRect,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClippedSample {
    pub destination: SampleRect,
    pub texture: SampleRect,
}

impl LensGeometry {
    /// Clip in logical viewer coordinates and map the surviving destination
    /// into the accepted stock texture. The lens's original bounds and corner
    /// radius still define its shape, including when its sample is clipped.
    pub fn clipped_sample(&self, clip: SampleRect, stock: StockTexture) -> Option<ClippedSample> {
        let lens_end = SampleRect {
            origin: self.origin,
            size: [self.size; 2],
        }
        .end()?;
        let clip_end = clip.end()?;
        let crop_end = stock.image_region.end()?;
        let texture_end = stock.texture_region.end()?;
        let image_origin = std::array::from_fn(|axis| self.origin[axis] + self.image_origin[axis]);
        SampleRect {
            origin: image_origin,
            size: self.image_size,
        }
        .end()?;

        let empty = SampleRect {
            origin: [0.0; 2],
            size: [0.0; 2],
        };
        let mut sample = ClippedSample {
            destination: empty,
            texture: empty,
        };
        for axis in 0..2 {
            let from = stock.image_region.origin[axis];
            let to = crop_end[axis];
            if from < 0.0 || to > 1.0 {
                return None;
            }

            let image_start = image_origin[axis] + self.image_size[axis] * from;
            let image_end = image_origin[axis] + self.image_size[axis] * to;
            let span = image_end - image_start;
            let start = self.origin[axis].max(clip.origin[axis]).max(image_start);
            let end = lens_end[axis].min(clip_end[axis]).min(image_end);
            if start >= end || !span.is_finite() || span <= 0.0 {
                return None;
            }

            let texture_start = stock.texture_region.origin[axis];
            let texture_at = |edge: f64| {
                let fraction = (edge - image_start) / span;
                let coordinate = texture_start + fraction * stock.texture_region.size[axis];
                coordinate.clamp(texture_start, texture_end[axis])
            };
            let tex_start = texture_at(start);
            let tex_end = texture_at(end);
            sample.destination.origin[axis] = start;
            sample.destination.size[axis] = end - start;
            sample.texture.origin[axis] = tex_start;
            sample.texture.size[axis] = tex_end - tex_start;
        }
        sample.destination.end()?;
        sample.texture.end()?;
        Some(sample)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Lens {
    zoom: f64,
    size: f64,
}

impl Lens {
    /// A new primary press uses the current saved values.
    pub fn from_options(options: Options) -> Option<Self> {
        (options.zoom.is_finite()
            && options.zoom >= MIN_ZOOM
            && options.size.is_finite()
            && options.size >= MIN_SIZE)
            .then_some(Self {
                zoom: options.zoom,
                size: options.size,
            })
    }

    /// Apply a vertical wheel event in the source's delta units. With saving
    /// disabled the active lens changes and the adapter has no value to save.
    pub fn wheel(&mut self, delta_y: f64, shift: bool, options: Options) -> Option<SavedValue> {
        let direction = if options.invert_scroll { -1.0 } else { 1.0 };
        let change = if shift {
            let size = self.size + delta_y * direction * options.zoom_speed;
            if !size.is_finite() {
                return None;
            }
            self.size = size.max(MIN_SIZE);
            SavedValue::Size(self.size)
        } else {
            let zoom = self.zoom + (delta_y / 100.0) * direction * options.zoom_speed;
            if !zoom.is_finite() {
                return None;
            }
            self.zoom = zoom.max(MIN_ZOOM);
            SavedValue::Zoom(self.zoom)
        };
        options.save_zoom_values.then_some(change)
    }

    /// All input coordinates use the same logical coordinates as the fitted image.
    pub fn geometry(
        &self,
        pointer: [f64; 2],
        fitted_origin: [f64; 2],
        fitted_size: [f64; 2],
        options: Options,
    ) -> Option<LensGeometry> {
        let half = self.size / 2.0;
        let mut origin = [0.0; 2];
        let mut image_origin = [0.0; 2];
        let mut image_size = [0.0; 2];
        for axis in 0..2 {
            let distance = pointer[axis] - fitted_origin[axis];
            origin[axis] = pointer[axis] - half;
            image_origin[axis] = half - distance * self.zoom;
            image_size[axis] = fitted_size[axis] * self.zoom;
            if !(0.0..fitted_size[axis]).contains(&distance)
                || ![
                    origin[axis],
                    image_origin[axis],
                    image_size[axis],
                    fitted_size[axis],
                ]
                .into_iter()
                .all(f64::is_finite)
            {
                return None;
            }
        }
        Some(LensGeometry {
            origin,
            size: self.size,
            corner_radius: if options.square { 0.0 } else { half },
            image_origin,
            image_size,
            nearest_neighbour: options.nearest_neighbour,
        })
    }
}

/// One admitted primary hold. The viewer adapter owns and drops this value on
/// release, cancellation, or loss of the current native target.
pub struct HeldLens {
    lens: Lens,
    visible: Option<LensGeometry>,
}

impl HeldLens {
    pub fn press(
        pointer: [f64; 2],
        fitted_origin: [f64; 2],
        fitted_size: [f64; 2],
        options: Options,
    ) -> Option<Self> {
        let lens = Lens::from_options(options)?;
        let visible = lens.geometry(pointer, fitted_origin, fitted_size, options)?;
        Some(Self {
            lens,
            visible: Some(visible),
        })
    }

    /// The geometry to draw on every eligible frame while held, including on an
    /// unchanged frame after the host redraws its underlying scene.
    pub fn visible(&self) -> Option<LensGeometry> {
        self.visible
    }

    /// Return whether the lens needs invalidation. An identical point does not
    /// request another draw. Pass None when the pointer leaves the visible image.
    pub fn move_to(
        &mut self,
        pointer: Option<[f64; 2]>,
        fitted_origin: [f64; 2],
        fitted_size: [f64; 2],
        options: Options,
    ) -> bool {
        let next = pointer.and_then(|point| {
            self.lens
                .geometry(point, fitted_origin, fitted_size, options)
        });
        let changed = self.visible != next;
        self.visible = next;
        changed
    }

    /// A wheel event carries its own position and Shift state. Apply the source
    /// scaling only inside the eligible image and report that event's redraw
    /// and optional immediate preference write.
    pub fn wheel(
        &mut self,
        pointer: Option<[f64; 2]>,
        fitted_origin: [f64; 2],
        fitted_size: [f64; 2],
        delta_y: f64,
        shift: bool,
        options: Options,
    ) -> (bool, Option<SavedValue>) {
        let saved = pointer
            .filter(|&point| {
                self.lens
                    .geometry(point, fitted_origin, fitted_size, options)
                    .is_some()
            })
            .and_then(|_| self.lens.wheel(delta_y, shift, options));
        (
            self.move_to(pointer, fitted_origin, fitted_size, options),
            saved,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_lens_redraws_only_on_changes_and_uses_the_wheel_point() {
        let mut options = Options::default();
        let origin = [100.0, 50.0];
        let size = [200.0, 100.0];
        let point = [130.0, 100.0];
        let mut held = HeldLens::press(point, origin, size, options).unwrap();
        let before = held.visible().unwrap();
        assert!(!held.move_to(Some(point), origin, size, options));
        assert_eq!(held.visible(), Some(before));
        assert_eq!(
            held.wheel(Some([131.0, 100.0]), origin, size, -100.0, false, options),
            (true, Some(SavedValue::Zoom(2.5))),
        );
        let visible = held.visible().unwrap();
        assert_eq!(visible.origin, [81.0, 50.0]);
        assert_eq!(visible.image_size, [500.0, 250.0]);
        assert_eq!(
            held.wheel(None, origin, size, -100.0, true, options),
            (true, None)
        );
        assert!(held.visible().is_none());
        assert_eq!(
            held.wheel(None, origin, size, -100.0, true, options),
            (false, None)
        );

        options.save_zoom_values = false;
        assert_eq!(
            held.wheel(Some(point), origin, size, -100.0, true, options),
            (true, None),
        );
        assert_eq!(held.visible().unwrap().size, 150.0);
        let reopened = HeldLens::press(point, origin, size, options).unwrap();
        assert_eq!(reopened.visible(), Some(before));
    }

    #[test]
    fn wheel_uses_source_scale_bounds_and_save_behavior() {
        let mut options = Options::default();
        let mut lens = Lens::from_options(options).unwrap();
        assert_eq!(
            lens.wheel(-100.0, false, options),
            Some(SavedValue::Zoom(2.5))
        );
        assert_eq!(
            lens.wheel(-100.0, true, options),
            Some(SavedValue::Size(150.0))
        );
        assert_eq!(
            lens.wheel(-2000.0, true, options),
            Some(SavedValue::Size(1150.0))
        );
        options.invert_scroll = false;
        assert_eq!(
            lens.wheel(-1000.0, false, options),
            Some(SavedValue::Zoom(1.0))
        );
        options.save_zoom_values = false;
        assert_eq!(lens.wheel(-3000.0, true, options), None);
        assert_eq!(lens.size, 50.0);
        assert_eq!(Lens::from_options(options).unwrap().size, 100.0);
    }

    #[test]
    fn asymmetric_clip_keeps_the_stock_texture_mapping_and_original_lens_shape() {
        let options = Options::default();
        let geometry = Lens::from_options(options)
            .unwrap()
            .geometry([132.0, 100.0], [100.0, 50.0], [160.0, 80.0], options)
            .unwrap();
        let clip = SampleRect {
            origin: [90.0, 60.0],
            size: [82.0, 75.0],
        };
        let stock = StockTexture {
            image_region: SampleRect {
                origin: [0.125, 0.25],
                size: [0.5, 0.5],
            },
            texture_region: SampleRect {
                origin: [16.0, 40.0],
                size: [80.0, 40.0],
            },
        };
        let sample = geometry.clipped_sample(clip, stock).unwrap();

        // The stock crop removes the left/bottom, the viewer clips the
        // top/right, and neither shifts the point under the lens center.
        assert_eq!(
            sample,
            ClippedSample {
                destination: SampleRect {
                    origin: [108.0, 60.0],
                    size: [64.0, 60.0]
                },
                texture: SampleRect {
                    origin: [16.0, 50.0],
                    size: [32.0, 30.0]
                },
            },
        );
        let centered = [132.0, 100.0];
        let texture_at_cursor: [f64; 2] = std::array::from_fn(|axis| {
            let fraction =
                (centered[axis] - sample.destination.origin[axis]) / sample.destination.size[axis];
            sample.texture.origin[axis] + fraction * sample.texture.size[axis]
        });
        assert_eq!(texture_at_cursor, [28.0, 70.0]);
        assert_eq!(
            (geometry.origin, geometry.size, geometry.corner_radius),
            ([82.0, 50.0], 100.0, 50.0)
        );
    }

    #[test]
    fn clipped_sample_refuses_unavailable_or_invalid_texture_regions() {
        let options = Options::default();
        let geometry = Lens::from_options(options)
            .unwrap()
            .geometry([100.0, 100.0], [0.0, 0.0], [200.0, 200.0], options)
            .unwrap();
        let unit = SampleRect {
            origin: [0.0; 2],
            size: [1.0; 2],
        };
        let stock = StockTexture {
            image_region: unit,
            texture_region: unit,
        };
        let distant = SampleRect {
            origin: [200.0; 2],
            size: [50.0; 2],
        };
        assert_eq!(geometry.clipped_sample(distant, stock), None);

        let visible = SampleRect {
            origin: [50.0; 2],
            size: [100.0; 2],
        };
        let unavailable = StockTexture {
            image_region: SampleRect {
                origin: [0.75; 2],
                size: [0.25; 2],
            },
            ..stock
        };
        assert_eq!(geometry.clipped_sample(visible, unavailable), None);
        let invalid = StockTexture {
            image_region: SampleRect {
                origin: [0.75; 2],
                size: [0.50; 2],
            },
            ..stock
        };
        assert_eq!(geometry.clipped_sample(visible, invalid), None);
    }

    #[test]
    fn lens_magnifies_the_pixel_under_the_pointer() {
        let options = Options {
            nearest_neighbour: true,
            square: true,
            ..Options::default()
        };
        let lens = Lens::from_options(options).unwrap();
        assert_eq!(
            lens.geometry([130.0, 100.0], [100.0, 50.0], [200.0, 100.0], options),
            Some(LensGeometry {
                origin: [80.0, 50.0],
                size: 100.0,
                corner_radius: 0.0,
                image_origin: [-10.0, -50.0],
                image_size: [400.0, 200.0],
                nearest_neighbour: true,
            }),
        );
        assert_eq!(
            lens.geometry([99.0, 100.0], [100.0, 50.0], [200.0, 100.0], options),
            None
        );
        assert_eq!(
            lens.geometry(
                [130.0, 100.0],
                [100.0, 50.0],
                [f64::INFINITY, 100.0],
                options
            ),
            None,
        );
    }
}
