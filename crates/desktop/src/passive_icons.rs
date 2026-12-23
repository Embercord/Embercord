//! Passive 20-unit images for native menu and settings rows. The current
//! official client has no supported standalone IconArt converter.
use std::sync::OnceLock;

const SIZE: usize = 20;
type Pixels = [u8; SIZE * SIZE * 4];

#[derive(Clone, Copy)]
enum Icon {
    Copy,
    Id,
    Eye,
    History,
    Clear,
    Link,
    Calendar,
    Keyboard,
}

pub(crate) fn pixels(id: &str) -> Option<&'static [u8]> {
    let icon = match id {
        "copy-text" => Icon::Copy,
        "copy-message-id" => Icon::Id,
        "ml-toggle-style" => Icon::Eye,
        "ml-history" => Icon::History,
        "ml-remove-history" => Icon::Clear,
        "vc-link-inspector" => Icon::Link,
        _ => return None,
    };
    Some(cached(icon))
}

pub(crate) fn chat(icon: crate::gpui::ChatIcon) -> Option<&'static [u8]> {
    use crate::gpui::ChatIcon;
    Some(cached(match icon {
        ChatIcon::Calendar => Icon::Calendar,
        ChatIcon::Keyboard => Icon::Keyboard,
        ChatIcon::Document => return None,
    }))
}

fn cached(icon: Icon) -> &'static Pixels {
    static GLYPHS: [OnceLock<Pixels>; 8] = [const { OnceLock::new() }; 8];
    GLYPHS[icon as usize].get_or_init(|| draw(icon))
}

fn draw(icon: Icon) -> Pixels {
    let mut image = [0; SIZE * SIZE * 4];
    let [b, g, r] = if matches!(icon, Icon::Clear) {
        [111, 105, 250]
    } else {
        [170, 166, 165]
    };
    for (index, p) in image.chunks_exact_mut(4).enumerate() {
        let x = (index % SIZE) as f32 + 0.125;
        let y = (index / SIZE) as f32 + 0.125;
        let samples = (0..16)
            .filter(|i| inside(icon, x + (i % 4) as f32 * 0.25, y + (i / 4) as f32 * 0.25))
            .count();
        if samples > 0 {
            p.copy_from_slice(&[b, g, r, ((samples * 255 + 8) / 16) as u8]);
        }
    }
    image
}

fn inside(icon: Icon, x: f32, y: f32) -> bool {
    let x = x - 10.0;
    let y = y - 10.0;
    let radius = x.hypot(y);
    let rounded = |dx: f32, dy: f32, w: f32, h: f32, r: f32| {
        (dx.abs() - w + r)
            .max(0.0)
            .hypot((dy.abs() - h + r).max(0.0))
            <= r
    };
    match icon {
        // Adapted from the Vencord SendTimestamps and SilentTyping
        // registration icons (GPL-3.0-or-later). Center their visible paths
        // in the settings slot. Only the composer shows the active strike.
        Icon::Calendar => {
            let body = rounded(x, y - 1., 9., 9., 2.);
            let opening = x.abs() < 7. && (-3.0..8.0).contains(&y);
            let day = (-5.0..0.0).contains(&x) && (-1.0..4.0).contains(&y);
            let tabs = (4.0..6.0).contains(&x.abs()) && y < -7.;
            (body && !opening) || day || tabs
        }
        Icon::Keyboard => {
            let key = |x: f32, y: f32| rounded(x, y, 1.11, 1.11, 0.42);
            let gap = 10. / 3.;
            let top = (-2..=2).any(|i| key(x - i as f32 * gap, y + gap));
            let middle = (-2..2).any(|i| key(x - (i as f32 + 0.5) * gap, y));
            let bottom = key(x.abs() - 2. * gap, y - gap) || rounded(x, y - gap, 4.445, 1.11, 0.42);
            rounded(x, y, 10., 6.667, 1.667) && !(top || middle || bottom)
        }
        Icon::Copy => {
            rounded(x - 2., y - 2., 6., 6., 2.)
                || (rounded(x + 2., y + 2., 6., 6., 2.) && !rounded(x - 2., y - 2., 7.5, 7.5, 3.5))
        }
        Icon::Id => {
            let d = x - 1.;
            let letter = ((x + 4.).abs() <= 0.9 && y.abs() <= 3.5)
                || (d >= -1.8 && d.hypot(y) <= 3.6 && !(d >= 0. && d.hypot(y) <= 1.8));
            rounded(x, y, 9., 6.5, 1.8) && !letter
        }
        Icon::Eye => radius <= 2.4 || (radius >= 4.1 && x.hypot(y.abs() + 4.2) <= 10.1),
        Icon::History | Icon::Clear => {
            let arrow = x < -3. && x >= -9. && y >= -6. && y <= -1. && x + y <= -9.;
            let hand = (x.abs() < 0.85 && (-4.6..=0.4).contains(&y))
                || ((0.0..=3.6).contains(&x) && (0.65 * x - y).abs() <= 1.);
            arrow || hand || ((6.2..=8.2).contains(&radius) && (x >= 0. || y.abs() > 1.6))
        }
        Icon::Link => {
            let u = (x - y).abs() * std::f32::consts::FRAC_1_SQRT_2;
            let v = (x + y).abs() * std::f32::consts::FRAC_1_SQRT_2;
            let ring = ((u - 4.).abs() - 1.7).max(0.).hypot(v);
            (u <= 4.6 && v < 1.) || ((2.0..=4.0).contains(&ring) && (u > 3. || v > 1.9))
        }
    }
}

#[test]
fn registration_icons_are_distinct_and_leave_the_keycaps_open() {
    use crate::gpui::ChatIcon;
    let calendar = chat(ChatIcon::Calendar).unwrap();
    let keyboard = chat(ChatIcon::Keyboard).unwrap();
    assert!(chat(ChatIcon::Document).is_none());
    assert!(std::ptr::eq(keyboard, chat(ChatIcon::Keyboard).unwrap()));
    assert_ne!(calendar, keyboard);
    let alpha = |buf: &[u8], x: usize, y: usize| buf[(y * SIZE + x) * 4 + 3];
    assert_eq!(alpha(calendar, 10, 4), 255);
    assert_eq!(alpha(calendar, 7, 11), 255);
    assert_eq!(alpha(calendar, 14, 11), 0);
    assert_eq!(alpha(keyboard, 10, 8), 255);
    assert_eq!(alpha(keyboard, 10, 13), 0);
    assert_eq!(alpha(keyboard, 1, 1), 0);
}

#[test]
fn menu_art_is_bounded_shared_and_noninteractive() {
    for id in [
        "copy-text",
        "copy-message-id",
        "ml-toggle-style",
        "ml-history",
        "ml-remove-history",
        "vc-link-inspector",
    ] {
        let image = pixels(id).unwrap();
        assert_eq!(image.len(), 1600);
        assert!(std::ptr::eq(image, pixels(id).unwrap()));
        assert!(image.chunks_exact(4).any(|p| p[3] == 255));
        assert_eq!(image[3], 0);
    }
    assert_ne!(pixels("ml-history"), pixels("ml-remove-history"));
    assert_eq!(pixels("unknown"), None);
}
