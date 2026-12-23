//! Retained sender artwork. Only the exact visible account and channel
//! can use a decoded image. The UI never waits for a download or decoder.
use super::{author_pixels, gpui, history};
use crate::native_ready_image as still_image;
use crate::{
    gpui::gpui_px,
    message_logger_ui::{self, Scope},
    native_div_owner::{OwnedDiv, Prepared},
};
use embercord_features::message_logger::{
    MessageKey,
    sender::{Asset, GuildTag, Presentation},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    num::NonZeroU64,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const AVATAR: usize = 40;
const BADGE: usize = 14;
type Pixels = Arc<[u8]>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FixtureArt {
    FirstPortrait,
    OtherPortrait,
    Badge,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Source {
    Discord,
    Memory(FixtureArt),
}

fn source_for(
    account: NonZeroU64,
    asset: &Asset,
    live: bool,
    fixture: bool,
    no_send: bool,
) -> Option<Source> {
    let memory = history::fixture_sender_assets(account)
        .into_iter()
        .zip([
            FixtureArt::FirstPortrait,
            FixtureArt::OtherPortrait,
            FixtureArt::Badge,
        ])
        .find_map(|(descriptor, art)| (descriptor.as_ref() == Some(asset)).then_some(art));
    if fixture {
        return (no_send && !live)
            .then_some(memory)
            .flatten()
            .map(Source::Memory);
    }
    (live && memory.is_none()).then_some(Source::Discord)
}

struct Entry {
    owners: HashSet<MessageKey>,
    source: Source,
    cancelled: Arc<AtomicBool>,
    image: Option<Pixels>,
}

struct Work {
    asset: Asset,
    source: Source,
    cancelled: Arc<AtomicBool>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

#[derive(Default)]
struct Artwork {
    scope: Option<Scope>,
    entries: HashMap<Asset, Entry>,
    pending: VecDeque<Asset>,
    active: bool,
}

impl Artwork {
    fn select(&mut self, scope: Option<Scope>) {
        if self.scope != scope {
            self.scope = scope;
            self.pending.clear();
            self.entries.clear();
        }
    }

    fn remove(&mut self, account: NonZeroU64, key: MessageKey) {
        if self
            .scope
            .is_some_and(|s| s.account == account && s.channel == key.channel())
        {
            self.entries.retain(|_, entry| {
                entry.owners.remove(&key);
                !entry.owners.is_empty()
            });
            self.pending
                .retain(|asset| self.entries.contains_key(asset));
        }
    }

    fn request(
        &mut self,
        scope: Scope,
        key: MessageKey,
        asset: &Asset,
        source: Source,
    ) -> Option<Pixels> {
        if self.scope != Some(scope) || scope.channel != key.channel() {
            return None;
        }
        if let Some(entry) = self.entries.get_mut(asset) {
            if entry.source != source {
                return None;
            }
            entry.owners.insert(key);
            return entry.image.clone();
        }
        // Bound in-memory thumbnails and outstanding work, independently of
        // the size of the actual MessageLogger history. Never retry on paint.
        if self.entries.len() >= 256 {
            return None;
        }
        self.entries.insert(
            asset.clone(),
            Entry {
                owners: HashSet::from([key]),
                source,
                cancelled: Arc::new(AtomicBool::new(false)),
                image: None,
            },
        );
        self.pending.push_back(asset.clone());
        None
    }

    fn next(&mut self) -> Option<Work> {
        while let Some(asset) = self.pending.pop_front() {
            if let Some(entry) = self.entries.get(&asset) {
                return Some(Work {
                    asset,
                    source: entry.source,
                    cancelled: entry.cancelled.clone(),
                });
            }
        }
        self.active = false;
        None
    }

    fn complete(&mut self, work: &Work, pixels: Pixels) -> bool {
        let Some(entry) = self.entries.get_mut(&work.asset) else {
            return false;
        };
        if entry.source != work.source || !Arc::ptr_eq(&entry.cancelled, &work.cancelled) {
            return false;
        }
        entry.image = Some(pixels);
        true
    }
}

static ART: LazyLock<Mutex<Artwork>> = LazyLock::new(Mutex::default);

pub(super) fn observe(scope: Option<Scope>) {
    if let Ok(mut art) = ART.lock() {
        art.select(scope);
    }
}

pub(super) fn forget(account: NonZeroU64, key: MessageKey) {
    if let Ok(mut art) = ART.lock() {
        art.remove(account, key);
    }
}

fn download(asset: &Asset, cancelled: &AtomicBool) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    // The Asset type can only format Discord's public PNG paths, never
    // arbitrary message URLs. No cookies or authentication; only HTTPS redirects are followed.
    embercord_core::release_transport::download_to(
        &asset.url(),
        &mut bytes,
        2 * 1024 * 1024,
        Duration::from_secs(5),
        cancelled,
    )
    .ok()?;
    Some(bytes)
}

fn load(work: &Work, fetch: impl FnOnce(&Asset, &AtomicBool) -> Option<Vec<u8>>) -> Option<Pixels> {
    if work.cancelled.load(Ordering::Acquire) {
        return None;
    }
    let bytes = match work.source {
        Source::Discord => fetch(&work.asset, &work.cancelled),
        Source::Memory(art) => example_png(art),
    }?;
    if work.cancelled.load(Ordering::Acquire) {
        return None;
    }
    let badge = work.asset.badge();
    author_pixels::decode(&bytes, if badge { BADGE } else { AVATAR }, !badge).map(Into::into)
}

fn publish(
    work: &Work,
    image: Pixels,
    accept: impl FnOnce(&Work, Pixels) -> bool,
    redraw: impl FnOnce(),
) {
    if !work.cancelled.load(Ordering::Acquire) && accept(work, image) {
        redraw();
    }
}

fn drain() {
    // One finite batch, no polling or retained worker. No cache lock or
    // native pointer survives into the transport, decode or redraw calls.
    while let Some(work) = ART.lock().ok().and_then(|mut art| art.next()) {
        if let Some(image) = load(&work, download) {
            publish(
                &work,
                image,
                |work, image| ART.lock().is_ok_and(|mut art| art.complete(work, image)),
                crate::refresh::redraw,
            );
        }
    }
}

fn pixels(scope: Scope, key: MessageKey, asset: &Asset) -> Option<Pixels> {
    if message_logger_ui::retained_scope_for_current_session() != Some(scope)
        || !history::is_retained(scope.account, key)
    {
        return None;
    }
    let live = history::requested();
    let fixture = crate::context_menu::official::conversation::rendered_fixture_requested();
    let guarded = crate::command_runtime::no_send_guard_status().0;
    let mut art = ART.lock().ok()?;
    // The full descriptor is the cache key. Recheck the provider before
    // reuse, without rebuilding all three fixture assets on every paint.
    let source = match art.entries.get(asset).map(|entry| entry.source) {
        Some(source @ Source::Memory(_)) if fixture && guarded && !live => source,
        Some(Source::Discord) if live && !fixture => Source::Discord,
        Some(_) => return None,
        None => source_for(scope.account, asset, live, fixture, guarded)?,
    };
    let result = art.request(scope, key, asset, source);
    if !art.active && !art.pending.is_empty() {
        art.active = true;
        if std::thread::Builder::new()
            .name("embercord-message-images".into())
            .spawn(drain)
            .is_err()
        {
            art.active = false;
            art.pending.clear();
        }
    }
    result
}

// Two fictional landscape portraits and a star crest. Exercise the same
// bounded decode, alpha and size path without requesting any user's data.
fn example_png(which: FixtureArt) -> Option<Vec<u8>> {
    let mut pixels = Vec::with_capacity(80 * 80 * 4);
    for y in 0i32..80 {
        for x in 0i32..80 {
            let dx = (x - 40).abs();
            let dy = (y - 40).abs();
            let pixel: [u8; 4] = match which {
                FixtureArt::FirstPortrait if y >= 46 + (x - 55).abs() / 2 => [45, 37, 91, 255],
                FixtureArt::FirstPortrait if y >= 33 + (x - 25).abs() * 2 / 3 => {
                    [108, 57, 131, 255]
                }
                FixtureArt::FirstPortrait if (x - 52).pow(2) + (y - 27).pow(2) < 169 => {
                    [255, 236, 166, 255]
                }
                FixtureArt::FirstPortrait => [245, (95 + y * 2).min(230) as u8, 136, 255],
                FixtureArt::OtherPortrait if y >= 54 - (x - 24).abs() / 3 => [18, 79, 133, 255],
                FixtureArt::OtherPortrait if y >= 38 + (x - 36).abs() / 3 => [85, 228, 213, 255],
                FixtureArt::OtherPortrait if (x - 32).pow(2) + (y - 24).pow(2) < 100 => {
                    [240, 253, 255, 255]
                }
                FixtureArt::OtherPortrait => [57, 163, 210, 255],
                FixtureArt::Badge if dx + 2 * dy < 39 || 2 * dx + dy < 39 => [255, 199, 78, 255],
                FixtureArt::Badge => [0; 4],
            };
            pixels.extend_from_slice(&pixel);
        }
    }
    let mut encoded = Vec::new();
    let mut encoder = png::Encoder::new(&mut encoded, 80, 80);
    encoder.set_color(png::ColorType::Rgba);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(&pixels).ok()?;
    writer.finish().ok()?;
    Some(encoded)
}

pub(super) fn with_avatar<'a>(
    owner: &'a Prepared,
    card: OwnedDiv<'a>,
    scope: Scope,
    key: MessageKey,
    sender: &Presentation,
) -> OwnedDiv<'a> {
    if !still_image::available() {
        return card;
    }
    let ready = sender
        .avatar
        .as_ref()
        .and_then(|asset| pixels(scope, key, asset));
    let Some(bytes) = ready else { return card };
    let Some(div) = gpui::raw_div() else {
        return card;
    };
    let mut pic = unsafe { owner.from_constructed(div) };
    // The existing 72px message inset already reserves 16 + 40 + 16.
    // An absolute image never moves the header when pixels become ready.
    gpui::style_div(unsafe { pic.as_mut() }, |s| {
        s.set(s.at.position, 1);
        s.length(s.at.inset[3], gpui_px(16.0));
        s.length(s.at.inset[0], gpui_px(4.0));
        s.lengths(&s.at.size, gpui_px(AVATAR as f32));
    });
    if !unsafe { still_image::append_pixels(pic.as_mut(), AVATAR, &bytes) } {
        return card;
    }
    unsafe { owner.from_constructed(gpui::push_div(card.into_raw(), pic.into_raw())) }
}

pub(super) fn with_tag<'a>(
    owner: &'a Prepared,
    header: OwnedDiv<'a>,
    scope: Scope,
    key: MessageKey,
    tag: &GuildTag,
) -> OwnedDiv<'a> {
    let Some(div) = gpui::h_row(3.0, false) else {
        return header;
    };
    let mut chip = unsafe { owner.from_constructed(div) };
    gpui::style_div(unsafe { chip.as_mut() }, |s| {
        s.length(s.at.size[1], gpui_px(16.0));
        s.length(s.at.padding[1], gpui_px(4.0));
        s.length(s.at.padding[3], gpui_px(4.0));
        s.lengths(&s.at.corner_radii, gpui_px(4.0));
        s.solid_background([0.63, 0.05, 0.5, 0.28]);
    });
    if still_image::available()
        && let Some(asset) = tag.badge.as_ref()
        && let Some(div) = gpui::raw_div()
    {
        let mut badge = unsafe { owner.from_constructed(div) };
        gpui::style_div(unsafe { badge.as_mut() }, |s| {
            s.lengths(&s.at.size, gpui_px(BADGE as f32))
        });
        let bytes = pixels(scope, key, asset);
        if let Some(bytes) = bytes {
            unsafe { still_image::append_pixels(badge.as_mut(), BADGE, &bytes) };
        }
        chip = unsafe { owner.from_constructed(gpui::push_div(chip.into_raw(), badge.into_raw())) };
    }
    let label = if let Some(text) =
        super::caption::element(owner, &tag.text, super::caption::Kind::GuildTag)
    {
        text.into_raw()
    } else {
        let Some(mut label) = gpui::private_label(&tag.text, 11.0) else {
            return header;
        };
        gpui::style_div(&mut label, |s| {
            // Mana's TextBlock reserves an empty subtitle. Give the flex row
            // only the height of the title so it centers beside the badge.
            let line_height = gpui_px(14.0);
            s.length(s.at.size[1], line_height);
            s.length(s.at.line_height, line_height);
            s.font_weight(600.0);
        });
        label
    };
    let chip = gpui::push_div(chip.into_raw(), label);
    unsafe { owner.from_constructed(gpui::push_div(header.into_raw(), chip)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn repeated_author_shares_work_and_late_images_cannot_cross_logouts() {
        let mut cache = Artwork::default();
        let scope = Scope::for_marker_test(NonZeroU64::MIN, 1);
        let next = Scope::for_marker_test(NonZeroU64::MIN, 2);
        let a = MessageKey::new(1, 2).unwrap();
        let b = MessageKey::new(1, 3).unwrap();
        let alien = MessageKey::new(2, 2).unwrap();
        let [Some(image), _, _] = history::fixture_sender_assets(scope.account) else {
            panic!("fixture avatar")
        };
        let source = source_for(scope.account, &image, false, true, true).unwrap();
        cache.select(Some(scope));
        cache.request(scope, alien, &image, source);
        cache.request(next, a, &image, source);
        assert!(cache.pending.is_empty());
        cache.request(scope, a, &image, source);
        cache.request(scope, b, &image, source);
        cache.request(scope, alien, &image, Source::Discord);
        assert_eq!(cache.pending.len(), 1);
        let work = cache.next().unwrap();
        let old_pixels = load(&work, |_, _| panic!("fixture must stay offline")).unwrap();
        cache.remove(scope.account, a);
        assert!(!work.cancelled.load(Ordering::Acquire));
        cache.select(Some(next));
        assert!(work.cancelled.load(Ordering::Acquire));
        cache.request(next, a, &image, source);
        assert!(!cache.complete(&work, old_pixels.clone()));
        publish(
            &work,
            old_pixels,
            |work, pixels| cache.complete(work, pixels),
            || panic!("stale completion redrew"),
        );
        let fresh = cache.next().unwrap();
        assert!(cache.request(next, a, &image, Source::Discord).is_none());
        let ready = load(&fresh, |_, _| panic!("fixture must stay offline")).unwrap();
        cache.remove(next.account, a);
        assert!(cache.entries.is_empty() && fresh.cancelled.load(Ordering::Acquire));
        publish(
            &fresh,
            ready,
            |work, pixels| cache.complete(work, pixels),
            || panic!("cleared completion redrew"),
        );
    }

    #[test]
    fn fixture_source_has_no_discord_fallback() {
        let account = NonZeroU64::MIN;
        let [Some(avatar), _, Some(badge)] = history::fixture_sender_assets(account) else {
            panic!("fixture assets")
        };
        let unknown = Asset::avatar(account, None, None, Some("0")).unwrap();
        assert_eq!(source_for(account, &unknown, false, true, true), None);
        assert_eq!(source_for(account, &unknown, true, true, true), None);
        assert_eq!(
            source_for(account, &unknown, true, false, false),
            Some(Source::Discord)
        );
        for asset in [&avatar, &badge] {
            assert_eq!(source_for(account, asset, false, true, false), None);
            assert_eq!(source_for(account, asset, true, true, true), None);
            assert_eq!(source_for(account, asset, true, false, false), None);
        }
    }

    #[test]
    fn fixture_descriptors_use_the_scoped_cache_decoder_and_redraw() {
        let mut cache = Artwork::default();
        let scope = Scope::for_marker_test(NonZeroU64::MIN, 1);
        let key = MessageKey::new(1, 2).unwrap();
        cache.select(Some(scope));
        let redraws = Cell::new(0);
        let rendered = history::fixture_sender_assets(scope.account).map(|asset| {
            let asset = asset.unwrap();
            let source = source_for(scope.account, &asset, false, true, true).unwrap();
            assert!(cache.request(scope, key, &asset, source).is_none());
            let work = cache.next().unwrap();
            let pixels = load(&work, |_, _| panic!("fixture must stay offline")).unwrap();
            assert!(cache.request(scope, key, &asset, source).is_none());
            publish(
                &work,
                pixels.clone(),
                |work, pixels| cache.complete(work, pixels),
                || redraws.set(redraws.get() + 1),
            );
            assert_eq!(
                cache.request(scope, key, &asset, source),
                Some(pixels.clone())
            );
            pixels
        });
        assert_eq!(redraws.get(), 3);
        let [first, other, badge] = rendered;
        assert_eq!(first.len(), 40 * 40 * 4);
        assert_eq!(other.len(), 40 * 40 * 4);
        assert_ne!(first, other);
        assert_eq!(badge.len(), 14 * 14 * 4);
        assert_eq!(badge[3], 0);
        assert_eq!(badge[(7 * 14 + 7) * 4 + 3], 255);
        cache.remove(scope.account, key);
        assert!(cache.entries.is_empty());
    }
}
