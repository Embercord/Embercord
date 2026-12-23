//! Controller and slash geometry from Vencord's GameActivityToggle
//! (Vendicated and contributors, GPL-3.0-or-later). Sharing uses the
//! native GameController glyph. Only the two masked versions need pixels.
use crate::{gpui::RawDiv, native_ready_image::CachedImage};
use embercord_features::game_activity_toggle::SlashStyle;
use std::{cell::RefCell, rc::Rc};

const SIZE: usize = 20;
type Pixels = [u8; SIZE * SIZE * 4];

fn controller(x: f32, y: f32) -> bool {
    // The path is symmetric apart from the cross and the two button holes.
    let u = x.min(24. - x);
    let at = |a: f32, b: f32| (x - a).hypot(y - b);
    if at(18., 12.) < 1.2
        || at(15.6, 8.4) < 1.2
        || ((x - 7.8).abs() <= 0.9 && (7.2..=13.2).contains(&y))
        || ((y - 10.2).abs() <= 0.9 && (4.8..=10.8).contains(&x))
    {
        return false;
    }
    // A horizontal half-section through the rounded top, sloping grip
    // and rounded bottom. The inner edge rises to the flat central bridge.
    let outer = if (3.6..7.74).contains(&y) {
        6.06 - (4.78f32.powi(2) - (y - 8.38).powi(2)).max(0.).sqrt()
    } else if (7.74..16.74).contains(&y) {
        1.32 - (y - 7.74) * 0.14
    } else if (16.74..=20.4).contains(&y) {
        3.06 - (3.06f32.powi(2) - (y - 17.34).powi(2)).max(0.).sqrt()
    } else {
        return false;
    };
    let inner = if y <= 16.8 {
        12.
    } else if y <= 19.5 {
        24.72 - y
    } else {
        3.06 + (3.06f32.powi(2) - (y - 17.34).powi(2)).max(0.).sqrt()
    };
    (outer..=inner).contains(&u)
}

fn draw(style: SlashStyle) -> Pixels {
    // Straight alpha BGRA. Blend the two inks at subpixel edges before
    // converting coverage to alpha, so there is no black seam on hover.
    const ALERT: [usize; 3] = [111, 105, 250];
    const LEGACY: [usize; 3] = [187, 182, 181];
    let mut pixels = [0; SIZE * SIZE * 4];
    for (i, pixel) in pixels.chunks_exact_mut(4).enumerate() {
        let mut color = [0usize; 3];
        let mut coverage = 0;
        for n in 0..64 {
            let at = |axis: usize, sub: usize| {
                (axis as f32 + (sub as f32 + 0.5) / 8.) * (24. / SIZE as f32)
            };
            let x = at(i % SIZE, n % 8);
            let y = at(i / SIZE, n / 8);
            let across = x + y - 24.;
            let along = x - y;
            let (slash, masked) = match style {
                SlashStyle::Current => {
                    let nearest = ((along + 24.) * 0.5).clamp(2., 22.);
                    (
                        (x - nearest).hypot(y + nearest - 24.) <= 1.,
                        (-4.0..=0.).contains(&across) && (-20.54..=18.54).contains(&along),
                    )
                }
                SlashStyle::Legacy => (
                    across.abs() <= 1.27 && along.abs() <= 20.73,
                    (-3.81..=0.).contains(&across) && along.abs() <= 18.73,
                ),
            };
            let ink = if slash {
                ALERT
            } else if !masked && controller(x, y) {
                if style == SlashStyle::Legacy {
                    LEGACY
                } else {
                    ALERT
                }
            } else {
                continue;
            };
            coverage += 1;
            for (dst, src) in color.iter_mut().zip(ink) {
                *dst += src;
            }
        }
        if coverage > 0 {
            for (dst, src) in pixel.iter_mut().zip(color) {
                *dst = ((src + coverage / 2) / coverage) as u8;
            }
            pixel[3] = ((coverage * 255 + 32) / 64) as u8;
        }
    }
    pixels
}

thread_local! {
    static ICONS: RefCell<[Option<Rc<CachedImage>>;2]> = const { RefCell::new([None,None]) };
}

/// # Safety
/// Caller owns a complete new Div on the current render thread.
pub(super) unsafe fn append(parent: &mut RawDiv, style: SlashStyle) -> bool {
    let index = usize::from(style == SlashStyle::Legacy);
    let cached = ICONS.with_borrow(|icons| icons[index].clone());
    let icon = if let Some(icon) = cached {
        icon
    } else {
        let Some(image) = (unsafe { CachedImage::new(SIZE, SIZE, &draw(style)) }) else {
            return false;
        };
        let icon = Rc::new(image);
        ICONS.with_borrow_mut(|icons| icons[index] = Some(icon.clone()));
        icon
    };
    unsafe { icon.append(parent) }
}

#[test]
fn game_activity_masks_are_distinct_and_the_stroke_is_visible() {
    let now = draw(SlashStyle::Current);
    let old = draw(SlashStyle::Legacy);
    let point = |x: usize, y: usize| (y * SIZE + x) * 4;
    for icon in [&old, &now] {
        assert_eq!(icon[3], 0);
        assert!(icon[point(10, 9) + 3] > 220);
        assert!(icon[point(8, 9) + 3] < 20);
        assert_eq!(&icon[point(10, 9)..point(10, 9) + 3], &[111, 105, 250]);
    }
    assert_eq!(&old[point(7, 4)..point(7, 4) + 3], &[187, 182, 181]);
    assert_eq!(&now[point(7, 4)..point(7, 4) + 3], &[111, 105, 250]);
    assert!(old[point(1, 18) + 3] < now[point(1, 18) + 3]);
}
