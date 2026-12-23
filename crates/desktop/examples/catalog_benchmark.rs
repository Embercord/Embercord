//! Public catalog projection only. Does not load a profile, process, or native UI.
#[allow(dead_code)]
#[path = "../src/settings_model.rs"]
mod model;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    hint::black_box,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
};
struct Counted;
static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
// SAFETY: all operations delegate to System with exactly the caller's layout and pointer.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            BYTES.fetch_add(size as u64, Ordering::Relaxed);
        }
        unsafe { System.realloc(pointer, layout, size) }
    }
}
#[global_allocator]
static ALLOCATOR: Counted = Counted;
fn measure(name: &str, run: impl FnOnce() -> usize) {
    ALLOCATIONS.store(0, Ordering::Relaxed);
    BYTES.store(0, Ordering::Relaxed);
    let start = Instant::now();
    COUNTING.store(true, Ordering::Relaxed);
    let matched = run();
    COUNTING.store(false, Ordering::Relaxed);
    println!(
        "{name}: {:?}, {} Rust allocations, {} cumulative allocated bytes, {matched} matches",
        start.elapsed(),
        ALLOCATIONS.load(Ordering::Relaxed),
        BYTES.load(Ordering::Relaxed)
    );
}
fn main() -> Result<(), String> {
    let catalog = embercord_core::catalog().map_err(|error| error.to_string())?;
    let index = catalog
        .iter()
        .map(model::SearchText::new)
        .collect::<Vec<_>>();
    let queries = [
        "",
        "no",
        "message",
        "link",
        "not-a-plugin",
        "VOICE",
        "bf",
        "organisation",
    ];
    for raw in queries {
        let query = raw.to_lowercase();
        let old = catalog
            .iter()
            .filter(|plugin| model::SearchText::new(plugin).matches(&query))
            .map(|plugin| &plugin.id)
            .collect::<Vec<_>>();
        let new = catalog
            .iter()
            .zip(&index)
            .filter(|(_, search)| search.matches(&query))
            .map(|(plugin, _)| &plugin.id)
            .collect::<Vec<_>>();
        assert_eq!(old, new, "cached search must preserve catalog results");
    }
    let iterations = 2000;
    measure("uncached source search + full-schema clones", || {
        let mut total = 0;
        for iteration in 0..iterations {
            let query = queries[iteration % queries.len()].to_lowercase();
            let filtered = catalog
                .iter()
                .filter(|plugin| model::SearchText::new(plugin).matches(&query))
                .cloned()
                .collect::<Vec<_>>();
            total += black_box(filtered).len();
        }
        total
    });
    measure("cached public search + catalog references", || {
        let mut total = 0;
        for iteration in 0..iterations {
            let query = queries[iteration % queries.len()].to_lowercase();
            let filtered = catalog
                .iter()
                .zip(&index)
                .filter(|(_, search)| search.matches(&query))
                .map(|(plugin, _)| plugin)
                .collect::<Vec<_>>();
            total += black_box(filtered).len();
        }
        total
    });
    println!(
        "{iterations} projections; public catalog only; native host widget allocations and frame times are not measured."
    );
    Ok(())
}
