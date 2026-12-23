//! Short-lived artwork for the current Server Info panel.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[path = "art/asset.rs"]
mod asset;
#[path = "art/decode.rs"]
mod decode;
#[path = "art/playback.rs"]
mod playback;
#[path = "art/wake.rs"]
mod wake;

use asset::Asset;
use playback::Artwork;

const MAX_DOWNLOAD: u64 = 6 * 1024 * 1024;
const MAX_CACHED_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 64;
const MAX_PENDING: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Shape {
    Circle(usize),
    Cover(usize, usize),
    Fit(usize, usize),
}

pub(super) struct Pixels {
    pub width: usize,
    pub height: usize,
    pub bgra: Vec<u8>,
    pub intrinsic: (u32, u32),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    asset: Asset,
    shape: Shape,
}

struct Job {
    generation: u64,
    key: Key,
    cancelled: Arc<AtomicBool>,
}

struct Panel {
    generation: u64,
    cancelled: Arc<AtomicBool>,
    cached_bytes: usize,
    redraw_pending: bool,
    entries: HashMap<Key, Entry>,
    pending: VecDeque<Key>,
}

enum Entry {
    Pending,
    Ready(Artwork),
    Failed,
}

impl Drop for Panel {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

#[derive(Default)]
struct Cache {
    latest: u64,
    panel: Option<Panel>,
    running: bool,
}

impl Cache {
    fn panel(&mut self, generation: u64) -> Option<&mut Panel> {
        if generation > self.latest {
            self.latest = generation;
            self.panel = Some(Panel {
                generation,
                cancelled: Arc::new(AtomicBool::new(false)),
                cached_bytes: 0,
                redraw_pending: false,
                entries: HashMap::new(),
                pending: VecDeque::new(),
            });
        }
        self.panel
            .as_mut()
            .filter(|panel| panel.generation == generation)
    }

    fn clear(&mut self, generation: u64) {
        if generation >= self.latest {
            self.latest = generation;
            self.panel = None;
        }
    }

    fn next(&mut self) -> Option<Job> {
        if let Some(panel) = &mut self.panel
            && let Some(key) = panel.pending.pop_front()
        {
            return Some(Job {
                generation: panel.generation,
                key,
                cancelled: panel.cancelled.clone(),
            });
        }
        self.running = false;
        None
    }

    /// Return true only if this completion needs to post a new window redraw.
    /// Later completions are still stored while that redraw is outstanding.
    fn complete(&mut self, job: Job, artwork: Option<Artwork>) -> bool {
        let Some(panel) = self.panel.as_mut().filter(|panel| {
            panel.generation == job.generation && Arc::ptr_eq(&panel.cancelled, &job.cancelled)
        }) else {
            return false;
        };
        let Some(entry) = panel.entries.get_mut(&job.key) else {
            return false;
        };
        if !matches!(entry, Entry::Pending) {
            return false;
        }
        *entry = match artwork.and_then(|art| art.limit(MAX_CACHED_BYTES - panel.cached_bytes)) {
            Some(art) => {
                panel.cached_bytes += art.bytes();
                Entry::Ready(art)
            }
            None => Entry::Failed,
        };
        !std::mem::replace(&mut panel.redraw_pending, true)
    }

    fn begin_frame(&mut self, generation: u64) {
        if let Some(panel) = self.panel.as_mut().filter(|p| p.generation == generation) {
            panel.redraw_pending = false;
        }
    }

    fn failed(&self, generation: u64, key: &Key) -> bool {
        let Some(panel) = self
            .panel
            .as_ref()
            .filter(|panel| panel.generation == generation)
        else {
            return false;
        };
        match panel.entries.get(key) {
            Some(Entry::Failed) => true,
            None => panel.entries.len() >= MAX_ENTRIES,
            _ => false,
        }
    }
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Mutex::default);

pub(super) fn begin_frame(generation: u64) {
    if let Ok(mut cache) = CACHE.lock() {
        cache.begin_frame(generation);
    }
}

/// Read or schedule one artwork variant. The generation is the monotonically
/// increasing native panel ID. A failed variant is attempted once per mount.
pub(super) fn pixels(generation: u64, url: &str, shape: Shape) -> Option<Arc<Pixels>> {
    let asset = Asset::parse(url)?;
    shape.bounds()?;
    let key = Key { asset, shape };
    let mut cache = CACHE.lock().ok()?;
    let panel = cache.panel(generation)?;
    if let Some(entry) = panel.entries.get_mut(&key) {
        let Entry::Ready(artwork) = entry else {
            return None;
        };
        let now = Instant::now();
        let (pixels, next) = artwork.sample(now);
        drop(cache);
        if let Some(deadline) = next {
            wake::schedule(generation, now, deadline);
        }
        return Some(pixels);
    }
    if panel.entries.len() >= MAX_ENTRIES || panel.pending.len() >= MAX_PENDING {
        return None;
    }
    panel.entries.insert(key.clone(), Entry::Pending);
    panel.pending.push_back(key);
    if !cache.running {
        cache.running = std::thread::Builder::new().spawn(run).is_ok();
        if !cache.running
            && let Some(panel) = &mut cache.panel
        {
            // Preserve a failed attempt while allowing another variant to
            // start the worker later if the OS can provide a thread.
            for key in panel.pending.drain(..) {
                panel.entries.insert(key, Entry::Failed);
            }
        }
    }
    None
}

pub(super) fn clear(generation: u64) {
    if let Ok(mut cache) = CACHE.lock() {
        cache.clear(generation);
    }
    wake::clear(generation);
}

/// Check the result of an already requested variant in the current mount.
pub(super) fn failed(generation: u64, url: &str, shape: Shape) -> bool {
    let Some(asset) = Asset::parse(url).filter(|_| shape.bounds().is_some()) else {
        return false;
    };
    CACHE
        .lock()
        .is_ok_and(|cache| cache.failed(generation, &Key { asset, shape }))
}

fn run() {
    loop {
        let Some(job) = CACHE.lock().ok().and_then(|mut cache| cache.next()) else {
            return;
        };
        let artwork = fetch(&job);
        if CACHE
            .lock()
            .is_ok_and(|mut cache| cache.complete(job, artwork))
        {
            crate::refresh::redraw();
        }
    }
}

fn fetch(job: &Job) -> Option<Artwork> {
    let mut bytes = Vec::new();
    embercord_core::release_transport::download_discord_image_to(
        &job.key.asset.url(),
        &mut bytes,
        MAX_DOWNLOAD,
        Duration::from_secs(4),
        &job.cancelled,
    )
    .ok()?;
    if job.cancelled.load(Ordering::Acquire) {
        return None;
    }
    if matches!(job.key.asset, Asset::GuildIcon(..))
        && job.key.asset.format() == image::ImageFormat::Gif
        && let Shape::Circle(side @ 1..=64) = job.key.shape
    {
        return decode::animated_icon(&bytes, side, &job.cancelled);
    }
    decode::render(&bytes, job.key.asset.format(), job.key.shape).map(Artwork::still)
}

#[cfg(test)]
#[path = "art/tests.rs"]
mod tests;
