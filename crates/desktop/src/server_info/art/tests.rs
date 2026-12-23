use super::*;
use image::{
    Delay, DynamicImage, Frame, ImageFormat, Rgba, RgbaImage,
    codecs::gif::{GifEncoder, Repeat},
};
use std::io::Cursor;

const HASH: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn only_server_info_cdn_paths_round_trip() {
    let paths = [
        format!("icons/12/{HASH}.png?size=512"),
        format!("banners/12/a_{HASH}.gif?size=1024"),
        format!("avatars/6/a_{HASH}.gif?size=512"),
        format!("guilds/12/users/6/avatars/{HASH}.png?size=512"),
        "embed/avatars/5.png?size=512".to_owned(),
    ];
    for path in paths {
        let url = format!("https://cdn.discordapp.com/{path}");
        assert_eq!(Asset::parse(&url).unwrap().url(), url);
    }
}

#[test]
fn rejects_unknown_hosts_paths_suffixes_and_queries() {
    let valid_path = format!("icons/12/{HASH}.png?size=512");
    for host in [
        "http://cdn.discordapp.com/",
        "https://cdn.discordapp.com:443/",
        "https://cdn.discordapp.com.evil.example/",
        "https://cdn.discordapp.com@evil.example/",
        "https://evil.example/cdn.discordapp.com/",
    ] {
        assert!(Asset::parse(&format!("{host}{valid_path}")).is_none());
    }
    let wrong_paths = [
        format!("icons/012/{HASH}.png?size=512"),
        format!("icons/0/{HASH}.png?size=512"),
        format!("icons/18446744073709551616/{HASH}.png?size=512"),
        format!("icons/12/{HASH}.png?size=512&extra=1"),
        format!("icons/12/{HASH}.png?size=512#fragment"),
        format!("icons/12/{HASH}.png?size=1024"),
        format!("icons/12/{HASH}.gif?size=512"),
        format!("icons/12/a_{HASH}.png?size=512"),
        format!("icons/12/{HASH}.png/?size=512"),
        format!("icons/%31%32/{HASH}.png?size=512"),
        format!("attachments/12/{HASH}.png?size=512"),
        "embed/avatars/6.png?size=512".to_owned(),
    ];
    for path in wrong_paths {
        assert!(Asset::parse(&format!("https://cdn.discordapp.com/{path}")).is_none());
    }
}

fn encoded(width: u32, height: u32, format: ImageFormat) -> Vec<u8> {
    let image = RgbaImage::from_pixel(width, height, Rgba([11, 33, 55, 255]));
    let mut buffer = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(image)
        .write_to(&mut buffer, format)
        .unwrap();
    buffer.into_inner()
}

#[test]
fn renders_center_crop_proportional_fit_and_circular_bgra() {
    let bytes = encoded(60, 20, ImageFormat::Png);
    let fitted = decode::render(&bytes, ImageFormat::Png, Shape::Fit(90, 90)).unwrap();
    assert_eq!(fitted.intrinsic, (60, 20));
    assert_eq!((fitted.width, fitted.height), (90, 30));
    assert_eq!(&fitted.bgra[..4], &[55, 33, 11, 255]);

    let covered = decode::render(&bytes, ImageFormat::Png, Shape::Cover(55, 40)).unwrap();
    assert_eq!((covered.width, covered.height), (55, 40));
    assert_eq!(covered.bgra.len(), 55 * 40 * 4);

    let circle = decode::render(&bytes, ImageFormat::Png, Shape::Circle(32)).unwrap();
    assert_eq!((circle.width, circle.height), (32, 32));
    assert_eq!(circle.bgra[3], 0);
    assert_eq!(circle.bgra[(16 * 32 + 16) * 4 + 3], 255);
}

#[test]
fn only_bounded_decodes_and_output_sizes_are_admitted() {
    let wide = encoded(2049, 2, ImageFormat::Png);
    assert!(decode::render(&wide, ImageFormat::Png, Shape::Fit(100, 100)).is_none());
    let gif = encoded(20, 10, ImageFormat::Gif);
    let still = decode::render(&gif, ImageFormat::Gif, Shape::Fit(60, 60)).unwrap();
    assert_eq!((still.width, still.height), (60, 30));
    assert!(decode::render(&gif, ImageFormat::Png, Shape::Circle(16)).is_none());
    assert!(decode::render(&gif, ImageFormat::Gif, Shape::Circle(1025)).is_none());
    assert!(decode::render(&gif, ImageFormat::Gif, Shape::Fit(16, 0)).is_none());
}

fn enqueue(cache: &mut Cache, generation: u64) -> Job {
    let key = Key {
        asset: Asset::parse("https://cdn.discordapp.com/embed/avatars/0.png?size=512").unwrap(),
        shape: Shape::Circle(16),
    };
    let panel = cache.panel(generation).unwrap();
    panel.entries.insert(key.clone(), Entry::Pending);
    panel.pending.push_back(key);
    cache.next().unwrap()
}

fn ready_pixels() -> Artwork {
    let pixels = decode::render(
        &encoded(8, 8, ImageFormat::Png),
        ImageFormat::Png,
        Shape::Circle(16),
    )
    .unwrap();
    Artwork::still(pixels)
}

#[test]
fn records_failure_only_for_the_exact_current_variant() {
    let mut cache = Cache::default();
    let first = enqueue(&mut cache, 10);
    let key = first.key.clone();
    assert!(!cache.failed(10, &key));
    assert!(cache.complete(first, None));
    assert!(cache.failed(10, &key));
    let other = Key {
        shape: Shape::Circle(48),
        ..key.clone()
    };
    assert!(!cache.failed(10, &other));
    assert!(!cache.failed(11, &key));
    cache.clear(10);
    assert!(!cache.failed(10, &key));
}

fn animated_gif(count: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    {
        let mut encoder = GifEncoder::new(&mut bytes);
        encoder.set_repeat(Repeat::Infinite).unwrap();
        for index in 0..count {
            let image = RgbaImage::from_pixel(8, 8, Rgba([200, 30, index as u8 * 2, 255]));
            let frame = Frame::from_parts(image, 0, 0, Delay::from_numer_denom_ms(80, 1));
            encoder.encode_frame(frame).unwrap();
        }
    }
    bytes
}

#[test]
fn animated_icon_uses_frame_delays_and_stops_at_its_bound() {
    let mut artwork = decode::animated_icon(&animated_gif(2), 48, &AtomicBool::new(false)).unwrap();
    let start = Instant::now();
    let later = |ms| start + Duration::from_millis(ms);
    let center = (24 * 48 + 24) * 4;
    let (first, next) = artwork.sample(start);
    assert_eq!(next, Some(later(80)));
    let (early, next) = artwork.sample(later(60));
    assert_eq!(early.bgra, first.bgra);
    assert_eq!(next, Some(later(80)));
    let (second, next) = artwork.sample(later(85));
    assert_ne!(second.bgra[center], first.bgra[center]);
    assert_eq!(next, Some(later(160)));
    let (cycled, _) = artwork.sample(later(165));
    assert_eq!(cycled.bgra, first.bgra);
    let (stopped, next) = artwork.sample(later(10_000));
    assert_eq!(stopped.bgra, first.bgra);
    assert_eq!(next, None);
}

#[test]
fn animation_over_budget_keeps_the_first_frame() {
    let gif = animated_gif(49);
    let mut artwork = decode::animated_icon(&gif, 48, &AtomicBool::new(false)).unwrap();
    let (still, next) = artwork.sample(Instant::now());
    assert_eq!((still.width, still.height), (48, 48));
    assert_eq!(still.bgra[(24 * 48 + 24) * 4], 0);
    assert_eq!(next, None);
    assert!(decode::animated_icon(&gif, 48, &AtomicBool::new(true)).is_none());
}

#[test]
fn burst_completions_queue_one_redraw_until_the_correct_panel_renders() {
    let mut cache = Cache::default();
    let first = enqueue(&mut cache, 10);
    assert!(cache.complete(first, Some(ready_pixels())));
    cache.begin_frame(9);
    let next = enqueue(&mut cache, 10);
    let key = next.key.clone();
    assert!(!cache.complete(next, None));
    assert!(cache.failed(10, &key));
    cache.begin_frame(10);
    let last = enqueue(&mut cache, 10);
    assert!(cache.complete(last, Some(ready_pixels())));
    assert!(!cache.failed(10, &key));
}

#[test]
fn rejects_completion_after_replacement_or_dismissal() {
    let mut cache = Cache::default();
    assert!(cache.panel(0).is_none());
    let first = enqueue(&mut cache, 10);
    let second = enqueue(&mut cache, 11);
    assert!(first.cancelled.load(Ordering::Acquire));
    assert!(!cache.complete(first, Some(ready_pixels())));
    cache.clear(10);
    assert!(cache.complete(second, Some(ready_pixels())));

    let last = enqueue(&mut cache, 12);
    cache.clear(12);
    assert!(last.cancelled.load(Ordering::Acquire));
    assert!(!cache.complete(last, Some(ready_pixels())));
    assert!(cache.panel(12).is_none());
    assert!(cache.panel(9).is_none());
    assert!(cache.panel(13).is_some());
}
