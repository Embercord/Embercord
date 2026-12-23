//! Exact Friends search FieldState subscriptions, sharing the App.subscribe observer.
use super::NativeWeak;
use crate::{
    composer_lifecycle_locators::search::Search,
    native_entities::{Downgrade, RawEntity, WeakDrop},
};
use phoenix_hook::x86;
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
struct Record {
    data: usize,
    state: NativeWeak,
}
struct State {
    metadata: Search,
    copied: Box<[usize; 5]>,
    clone: Downgrade,
    drop: WeakDrop,
    records: Mutex<Vec<Record>>,
    fault: AtomicBool,
}
static STATE: OnceLock<State> = OnceLock::new();
pub(super) fn attach(metadata: Search, clone: usize, drop: usize) -> Result<(), String> {
    let mut copied = Box::new(metadata.friends_words);
    copied[0] = dropped as *const () as usize;
    STATE
        .set(State {
            metadata,
            copied,
            clone: unsafe { std::mem::transmute::<usize, Downgrade>(clone) },
            drop: unsafe { std::mem::transmute::<usize, WeakDrop>(drop) },
            records: Mutex::new(Vec::new()),
            fault: AtomicBool::new(false),
        })
        .map_err(|_| "Native search observer already initialized".into())
}
pub(super) fn healthy() -> bool {
    STATE
        .get()
        .is_some_and(|s| !s.fault.load(Ordering::Acquire))
}
pub(super) fn field_table() -> Option<usize> {
    STATE.get().map(|s| s.metadata.field_state_table)
}
pub(super) unsafe fn retain_at(address: usize) -> Option<NativeWeak> {
    let s = STATE.get()?;
    let bytes = x86::read_memory(address, size_of::<RawEntity>())?;
    if bytes.len() != size_of::<RawEntity>() {
        return None;
    }
    let borrowed = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<RawEntity>()) };
    if borrowed.lo == 0 || borrowed.rest[0] == 0 || borrowed.rest[0] == u64::MAX {
        return None;
    }
    let mut raw = RawEntity::default();
    unsafe { (s.clone)(&raw mut raw, &borrowed) };
    Some(NativeWeak { raw, drop: s.drop })
}
// Called before the ordinary RichText-event filter. Only the exactly validated Friends table
// and event type enter this path. Drop tracking removes evidence with the native subscription.
pub(super) unsafe fn observe(lo: u32, hi: u32, blob: *mut u8, w: &[usize]) {
    let Some(s) = STATE.get() else {
        return;
    };
    if w[3] != s.metadata.friends_table || [w[0] as u64, w[1] as u64] != s.metadata.friends_event {
        return;
    }
    let Some(state) = (unsafe { retain_at(w[2]) }) else {
        s.fault.store(true, Ordering::Release);
        return;
    };
    if state.raw.lo != lo || state.raw.hi != hi {
        s.fault.store(true, Ordering::Release);
        return;
    }
    let mut records = s
        .records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if records.len() >= 128 || records.iter().any(|r| r.data == w[2]) {
        s.fault.store(true, Ordering::Release);
        return;
    }
    records.push(Record { data: w[2], state });
    unsafe {
        blob.add(24)
            .cast::<usize>()
            .write_unaligned(s.copied.as_ptr() as usize)
    };
}
pub(super) fn matches(state: &RawEntity) -> bool {
    let Some(s) = STATE.get().filter(|_| healthy()) else {
        return false;
    };
    s.records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|r| {
            r.state.raw.lo == state.lo
                && r.state.raw.hi == state.hi
                && r.state.raw.rest == state.rest
        })
}
unsafe extern "C" fn dropped(data: *mut std::ffi::c_void) {
    let Some(s) = STATE.get() else {
        return;
    };
    let record = {
        let mut records = s
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        records
            .iter()
            .position(|r| r.data == data as usize)
            .map(|i| records.remove(i))
    };
    if record.is_none() {
        s.fault.store(true, Ordering::Release);
    }
    drop(record);
    let original: unsafe extern "C" fn(*mut std::ffi::c_void) =
        unsafe { std::mem::transmute(s.metadata.friends_words[0]) };
    unsafe { original(data) };
}
