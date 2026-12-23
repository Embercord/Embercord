//! Narrow completed-draw focus endpoint observer, GPL-3.0-or-later.
//! Native retention and its opaque return are preserved. This is not a registration adapter,
//! arbitrary descendant-focus classifier, input-cause proof, or normal-build capability.
use serde::{Deserialize, Serialize};
use crate::{
    composer_lifecycle_locators::DrawFrame, focus_locators::FocusState,
    reference_scan::ReferenceScan,
};
use std::ffi::c_void;

/// Diagnostics expose capability counts only, never native addresses, identities, keys or text.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Counts {
    pub actual_focus_dispatch_observed: u64,
    pub owned_main_receipt_queued: u64,
    pub accepted_commit: u64,
    pub bounded_refusal: u64,
}

#[cfg(feature = "native-development-hooks")]
pub(crate) use development::{Prepared, attach_endpoint, attach_prepared, focus_tree};
#[cfg(not(feature = "native-development-hooks"))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared;

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    draw: DrawFrame,
    focus: FocusState,
) -> Result<Prepared, String> {
    #[cfg(feature = "native-development-hooks")]
    {
        development::prepare(scan, draw, focus)
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        let _ = (scan, draw, focus);
        Err("Native focus event observer requires development hooks".into())
    }
}

pub(crate) fn available() -> bool {
    #[cfg(feature = "native-development-hooks")]
    {
        return development::available();
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        false
    }
}
pub(crate) fn counts() -> Counts {
    #[cfg(feature = "native-development-hooks")]
    {
        return development::counts();
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        Counts::default()
    }
}
/// Called at both native draw entry and exit, including invalid/reentrant activations.
pub(crate) fn clear_pending() {
    #[cfg(feature = "native-development-hooks")]
    development::clear_pending();
}
/// Available only during the synchronous commit callback, and invalidated by any draw reentry.
pub(crate) fn commit_ready(window: *mut c_void, app: *mut c_void) -> bool {
    #[cfg(feature = "native-development-hooks")]
    {
        return development::commit_ready(window, app);
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        let _ = (window, app);
        false
    }
}
pub(crate) fn commit_target(window: *mut c_void, app: *mut c_void) -> Option<[u32; 2]> {
    #[cfg(feature = "native-development-hooks")]
    {
        return development::commit_target(window, app);
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        let _ = (window, app);
        None
    }
}
/// # Safety
/// This draw's live Window/App, after completed retained membership and `observe_main` history.
pub(crate) unsafe fn finish_frame(window: *mut c_void, app: *mut c_void) {
    #[cfg(feature = "native-development-hooks")]
    unsafe {
        development::finish_frame(window, app)
    }
    #[cfg(not(feature = "native-development-hooks"))]
    let _ = (window, app);
}

#[cfg(feature = "native-development-hooks")]
mod development {
    use super::*;
    use crate::{
        composer_focus_event_locators::{self, Metadata},
        composer_lifecycle::mounted,
        composer_lifecycle::receiver::ButtonOwner,
    };
    use phoenix_hook::{image::Image, x86};
    use std::{
        cell::Cell,
        sync::{
            OnceLock,
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        },
    };

    pub(crate) type Enabled = fn() -> bool;
    /// Queue fresh primary ownership using native owned leases. This is a candidate only;
    /// commit separately establishes current focus membership before any group operation.
    pub(crate) type Observe = unsafe fn([u32; 2], *mut c_void, *mut c_void) -> Option<ButtonOwner>;
    /// Recompute the exact full owner and current-frame/focus stability before bumping history.
    /// No cached owner authorizes a native dereference or survives a failed projection.
    pub(crate) type Commit = unsafe fn(ButtonOwner, *mut c_void, *mut c_void) -> bool;
    /// Resolve a current model only after the actual transition and completed draw agree.
    pub(crate) type CommitEndpoint = unsafe fn([u32; 2], *mut c_void, *mut c_void) -> bool;
    type Retain = unsafe extern "C" fn(*mut c_void, *const usize) -> usize;
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Prepared(Metadata);
    struct State {
        metadata: Metadata,
        enabled: Enabled,
        consumer: Consumer,
    }
    #[derive(Clone, Copy)]
    enum Consumer {
        Owned { observe: Observe, commit: Commit },
        Completed(CommitEndpoint),
    }
    static STATE: OnceLock<State> = OnceLock::new();
    static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
    static READY: AtomicBool = AtomicBool::new(false);
    static DISPATCH: AtomicU64 = AtomicU64::new(0);
    static QUEUED: AtomicU64 = AtomicU64::new(0);
    static ACCEPTED: AtomicU64 = AtomicU64::new(0);
    static REFUSED: AtomicU64 = AtomicU64::new(0);
    // Synchronous read budget, not a claim about a native maximum path depth.
    const PATH_CAP: usize = 4096;

    #[derive(Clone, Copy, Eq, PartialEq)]
    struct WindowSnapshot {
        key: Option<[u32; 2]>,
        generation: u64,
        enabled: bool,
    }
    #[derive(Clone, Copy)]
    struct Pending {
        epoch: u64,
        owner: Option<ButtonOwner>,
        window: WindowSnapshot,
        current_key: [u32; 2],
    }
    #[derive(Clone, Copy)]
    struct Local {
        pending: Option<Pending>,
        committing: bool,
        depth: u32,
        poisoned: bool,
    }
    thread_local! {
        // One bounded receipt, no dereferenceable native references and no per-frame allocation.
        // The owner contains only compare-only addresses/scalars, never authority to dereference.
        static LOCAL: Cell<Local> = const { Cell::new(Local { pending: None, committing: false, depth: 0, poisoned: false }) };
    }
    fn increment(counter: &AtomicU64) {
        let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_add(1))
        });
    }
    pub(crate) fn counts() -> Counts {
        Counts {
            actual_focus_dispatch_observed: DISPATCH.load(Ordering::Relaxed),
            owned_main_receipt_queued: QUEUED.load(Ordering::Relaxed),
            accepted_commit: ACCEPTED.load(Ordering::Relaxed),
            bounded_refusal: REFUSED.load(Ordering::Relaxed),
        }
    }
    pub(crate) fn available() -> bool {
        READY.load(Ordering::Acquire)
    }
    pub(crate) fn focus_tree() -> Option<composer_focus_event_locators::FocusTreeMap> {
        available()
            .then(|| STATE.get().map(|state| state.metadata.focus_tree))
            .flatten()
    }
    pub(crate) fn clear_pending() {
        let mut local = LOCAL.get();
        local.pending = None;
        local.committing = false;
        local.poisoned = local.depth != 0;
        LOCAL.set(local);
    }
    fn refuse() {
        let mut local = LOCAL.get();
        local.pending = None;
        local.committing = false;
        local.poisoned = true;
        LOCAL.set(local);
        increment(&REFUSED);
    }
    struct Scope;
    impl Scope {
        fn enter() -> Self {
            let mut local = LOCAL.get();
            if local.depth != 0 {
                local.pending = None;
                local.committing = false;
                local.poisoned = true;
            }
            local.depth = local.depth.saturating_add(1);
            LOCAL.set(local);
            Self
        }
    }
    impl Drop for Scope {
        fn drop(&mut self) {
            let mut local = LOCAL.get();
            local.depth = local.depth.saturating_sub(1);
            LOCAL.set(local);
        }
    }
    fn unambiguous() -> bool {
        let local = LOCAL.get();
        local.depth == 1 && !local.poisoned
    }
    fn enabled(state: &State) -> bool {
        available()
            && (state.enabled)()
            && crate::composer_lifecycle::classification_ready()
            && match state.consumer {
                Consumer::Owned { .. } => crate::composer_lifecycle::receiver::enabled(),
                Consumer::Completed(_) => true,
            }
    }
    fn at(base: usize, offset: usize) -> Option<usize> {
        base.checked_add(offset)
    }
    fn read<T: Copy>(address: usize) -> Option<T> {
        if address == 0 {
            return None;
        }
        address.checked_add(size_of::<T>())?;
        let bytes = x86::read_memory(address, size_of::<T>())?;
        if bytes.len() != size_of::<T>() {
            return None;
        }
        Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
    }
    fn key(address: usize) -> Option<Option<[u32; 2]>> {
        let lo = read::<u32>(address)?;
        // Native absent keys initialize only the low word. Never read the absent payload.
        if lo == 0 {
            return Some(None);
        }
        Some(Some([lo, read(at(address, 4)?)?]))
    }
    fn window(metadata: Metadata, window: *mut c_void) -> Option<WindowSnapshot> {
        if window.is_null() {
            return None;
        }
        let base = window as usize;
        Some(WindowSnapshot {
            key: key(at(base, metadata.focus.current_key)?)?,
            generation: read(at(base, metadata.focus.generation)?)?,
            enabled: match read::<u8>(at(base, metadata.focus.enabled)?)? {
                0 => false,
                1 => true,
                _ => return None,
            },
        })
    }
    fn frame_matches(metadata: Metadata, window: *mut c_void, expected: [u32; 2]) -> bool {
        if window.is_null() {
            return false;
        }
        let base = window as usize;
        // Only the unambiguous enabled frame gate is supported; no active-window inference.
        at(base, metadata.current_frame_gate).and_then(read::<u8>) == Some(1)
            && at(base, metadata.current_frame_key).and_then(key) == Some(Some(expected))
    }
    fn endpoint(metadata: Metadata, record: usize) -> Option<Option<[u32; 2]>> {
        let capacity: usize = read(at(record, metadata.storage_tag)?)?;
        if capacity > PATH_CAP {
            return None;
        }
        let inline = capacity <= metadata.inline_capacity;
        let length = if inline {
            capacity
        } else {
            read(at(record, metadata.heap_length)?)?
        };
        if length > capacity {
            return None;
        }
        // Suppression and empty paths leave unused payload bytes. Do not touch those bytes.
        if length == 0 {
            return Some(None);
        }
        let data = if inline {
            record
        } else {
            read(at(record, metadata.heap_data)?)?
        };
        if data == 0 || data % 8 != 0 {
            return None;
        }
        let bytes = length.checked_mul(metadata.entry_bytes)?;
        let allocated = capacity
            .checked_mul(metadata.entry_bytes)
            .filter(|n| *n <= isize::MAX as usize)?;
        data.checked_add(allocated)?;
        data.checked_add(bytes)?;
        let copied = x86::read_memory(data, bytes)?;
        if copied.len() != bytes {
            return None;
        }
        let offset = length.checked_sub(1)?.checked_mul(metadata.entry_bytes)?;
        let lo = u32::from_le_bytes(
            copied
                .get(offset..offset.checked_add(4)?)?
                .try_into()
                .ok()?,
        );
        if lo == 0 {
            return None;
        }
        let hi = u32::from_le_bytes(
            copied
                .get(offset.checked_add(4)?..offset.checked_add(8)?)?
                .try_into()
                .ok()?,
        );
        Some(Some([lo, hi]))
    }
    fn transition(metadata: Metadata, event: usize) -> Option<[u32; 2]> {
        if event == 0 {
            return None;
        }
        let previous = endpoint(metadata, at(event, metadata.previous_record)?)?;
        let current = endpoint(metadata, at(event, metadata.current_record)?)??;
        (previous != Some(current)).then_some(current)
    }
    #[derive(Clone, Copy)]
    struct Borrowed {
        event: usize,
        window: *mut c_void,
        app: *mut c_void,
        epoch: u64,
    }
    fn borrowed(captures: *const usize) -> Option<Borrowed> {
        let [event, window, app]: [usize; 3] = read(captures as usize)?;
        if event == 0 || window == 0 || app == 0 {
            return None;
        }
        let (window, app) = (window as *mut c_void, app as *mut c_void);
        Some(Borrowed {
            event,
            window,
            app,
            epoch: mounted::current_frame(window, app)?,
        })
    }
    fn observe(state: &State, borrowed: Borrowed) -> Option<()> {
        if !unambiguous()
            || mounted::current_frame(borrowed.window, borrowed.app) != Some(borrowed.epoch)
        {
            return None;
        }
        let current_key = transition(state.metadata, borrowed.event)?;
        let before = window(state.metadata, borrowed.window)?;
        if !before.enabled
            || before.key != Some(current_key)
            || !frame_matches(state.metadata, borrowed.window, current_key)
        {
            return None;
        }
        let owner = match state.consumer {
            Consumer::Owned { observe, .. } => {
                let owner = unsafe { observe(current_key, borrowed.window, borrowed.app) }?;
                if !owner.has_membership() {
                    return None;
                }
                Some(owner)
            }
            Consumer::Completed(_) => None,
        };
        if !enabled(state)
            || !unambiguous()
            || mounted::current_frame(borrowed.window, borrowed.app) != Some(borrowed.epoch)
            || window(state.metadata, borrowed.window)? != before
            || !frame_matches(state.metadata, borrowed.window, current_key)
        {
            return None;
        }
        let mut local = LOCAL.get();
        // A second receipt in one activation is ambiguous; never replace an earlier transition.
        if local.pending.is_some() {
            return None;
        }
        local.pending = Some(Pending {
            epoch: borrowed.epoch,
            owner,
            window: before,
            current_key,
        });
        LOCAL.set(local);
        increment(&QUEUED);
        Some(())
    }
    unsafe extern "C" fn retained(registry: *mut c_void, captures: *const usize) -> usize {
        let _scope = Scope::enter();
        let before = std::panic::catch_unwind(|| borrowed(captures))
            .ok()
            .flatten();
        // Published before the exact call is rewritten while startup is suspended. Forward both
        // arguments unconditionally, including when disabled or any observer validation fails.
        let original: Retain = unsafe { std::mem::transmute(ORIGINAL.load(Ordering::Acquire)) };
        let result = unsafe { original(registry, captures) };
        increment(&DISPATCH);
        // Original callbacks are finished, but the draw caller has not dropped the borrowed event.
        let outcome = std::panic::catch_unwind(|| {
            let state = STATE.get()?;
            if !enabled(state) {
                return Some(());
            }
            observe(state, before?)
        });
        if !matches!(outcome, Ok(Some(()))) {
            refuse();
        }
        result // Opaque native RAX, never interpreted as the callback retention predicate.
    }
    fn receipt_ready(
        state: &State,
        pending: Pending,
        window_ptr: *mut c_void,
        app: *mut c_void,
    ) -> bool {
        enabled(state)
            && unambiguous()
            && mounted::completed()
            && mounted::current_frame(window_ptr, app) == Some(pending.epoch)
            && window(state.metadata, window_ptr) == Some(pending.window)
            && frame_matches(state.metadata, window_ptr, pending.current_key)
    }
    pub(crate) fn commit_ready(window_ptr: *mut c_void, app: *mut c_void) -> bool {
        let local = LOCAL.get();
        if !local.committing {
            return false;
        }
        let (Some(state), Some(pending)) = (STATE.get(), local.pending) else {
            return false;
        };
        receipt_ready(state, pending, window_ptr, app)
    }
    pub(crate) fn commit_target(window_ptr: *mut c_void, app: *mut c_void) -> Option<[u32; 2]> {
        if !commit_ready(window_ptr, app) {
            return None;
        }
        LOCAL.get().pending.map(|p| p.current_key)
    }
    pub(crate) unsafe fn finish_frame(window_ptr: *mut c_void, app: *mut c_void) {
        let mut local = LOCAL.get();
        if local.committing {
            refuse();
            return;
        }
        let pending = local.pending.take();
        LOCAL.set(local);
        let Some(pending) = pending else {
            return;
        };
        let _scope = Scope::enter();
        let outcome = std::panic::catch_unwind(|| {
            let state = STATE.get()?;
            if !receipt_ready(state, pending, window_ptr, app) {
                return None;
            }
            // Reuse the same single receipt slot while committing. Draw entry clears this guard
            // permanently, including when a nested activation later returns to this call stack.
            let mut local = LOCAL.get();
            local.pending = Some(pending);
            local.committing = true;
            LOCAL.set(local);
            let accepted = match (state.consumer, pending.owner) {
                (Consumer::Owned { commit, .. }, Some(owner)) => unsafe {
                    commit(owner, window_ptr, app)
                },
                (Consumer::Completed(commit), None) => unsafe {
                    commit(pending.current_key, window_ptr, app)
                },
                _ => false,
            };
            if !accepted || !commit_ready(window_ptr, app) {
                return None;
            }
            let mut local = LOCAL.get();
            local.pending = None;
            local.committing = false;
            LOCAL.set(local);
            Some(())
        });
        if matches!(outcome, Ok(Some(()))) {
            increment(&ACCEPTED);
        } else {
            refuse();
        }
    }
    pub(crate) fn prepare(
        scan: &ReferenceScan<'_, '_>,
        draw: DrawFrame,
        focus: FocusState,
    ) -> Result<Prepared, String> {
        composer_focus_event_locators::locate(scan, draw, focus).map(Prepared)
    }
    /// # Safety
    /// Suspended pre-entry only, matching immutable metadata, and a process-pinned DLL. The
    /// supplied callbacks obey their synchronous owned-lease contracts and cannot retain borrows.
    pub(crate) unsafe fn attach_prepared(
        image: &Image<'static>,
        prepared: Prepared,
        enabled: Enabled,
        observe: Observe,
        commit: Commit,
    ) -> Result<(), String> {
        unsafe {
            attach(
                image,
                prepared,
                enabled,
                Consumer::Owned { observe, commit },
            )
        }
    }

    /// # Safety
    /// The caller retains no native borrow or endpoint after the completed draw callback.
    pub(crate) unsafe fn attach_endpoint(
        image: &Image<'static>,
        prepared: Prepared,
        enabled: Enabled,
        commit: CommitEndpoint,
    ) -> Result<(), String> {
        unsafe { attach(image, prepared, enabled, Consumer::Completed(commit)) }
    }

    unsafe fn attach(
        image: &Image<'static>,
        prepared: Prepared,
        enabled: Enabled,
        consumer: Consumer,
    ) -> Result<(), String> {
        if STATE.get().is_some() {
            return Err("Native focus event observer already attached".into());
        }
        let metadata = prepared.0;
        if metadata.previous_record != 0
            || metadata.current_record != 0x48
            || metadata.record_bytes != 0x48
            || metadata.entry_bytes != 8
            || metadata.storage_tag != 0x40
            || metadata.heap_data != 0
            || metadata.heap_length != 8
            || metadata.inline_capacity != 8
        {
            return Err("Native focus event layout unsupported".into());
        }
        let call = image
            .read(metadata.call_site, 5)
            .ok_or("Native focus retain call unavailable")?;
        if call.first() != Some(&0xe8)
            || x86::call_target(image, call, metadata.call_site)
                != Some((5, metadata.retain_target))
        {
            return Err("Native focus retain call changed after discovery".into());
        }
        // This original target remains callable even if installation/availability publication fails.
        ORIGINAL.store(metadata.retain_target, Ordering::Release);
        STATE
            .set(State {
                metadata,
                enabled,
                consumer,
            })
            .map_err(|_| "Native focus event observer already attached")?;
        let target =
            unsafe { image.hook_call(metadata.call_site, &[], retained as *const () as usize) }
                .map_err(|error| error.to_string())?;
        if target != metadata.retain_target {
            return Err("Native focus retain target changed while attaching".into());
        }
        READY.store(true, Ordering::Release);
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn metadata() -> Metadata {
            Metadata {
                call_site: 0,
                retain_target: 0,
                previous_record: 0,
                current_record: 0x48,
                record_bytes: 0x48,
                entry_bytes: 8,
                storage_tag: 0x40,
                heap_data: 0,
                heap_length: 8,
                inline_capacity: 8,
                current_frame_key: 0,
                current_frame_gate: 0,
                focus: FocusState {
                    current_key: 0,
                    generation: 0,
                    enabled: 0,
                },
                focus_tree: composer_focus_event_locators::FocusTreeMap {
                    completed_tree: 0x990,
                    control: 0x80,
                    mask: 0x88,
                    items: 0x98,
                    bucket_stride: 16,
                    key_low: 0,
                    key_high: 4,
                    node_value: 8,
                    seed_helper: 0,
                    key_helper: 0,
                    seed_offset: 0xa0,
                    multiplier: 0xf1357aea2e62a9c5,
                    rotate: 26,
                    h2_shift: 57,
                    group_width: 16,
                    empty_control: 0xff,
                },
                map_witness: 0,
                capture_witness: 0,
            }
        }
        #[test]
        fn bounded_inline_heap_and_transition_decoder() {
            let m = metadata();
            let mut event = [0usize; 18];
            event[0] = (2usize << 32) | 1;
            event[8] = 1;
            event[9] = (4usize << 32) | 3;
            event[17] = 1;
            let address = event.as_ptr() as usize;
            assert_eq!(transition(m, address), Some([3, 4]));
            event[9] = event[0];
            assert_eq!(transition(m, address), None);
            event[8] = 0;
            assert_eq!(transition(m, address), Some([1, 2])); // Genuine focus entry from an empty path.
            event[8] = 1;
            event[17] = 0;
            std::hint::black_box(&event);
            assert_eq!(transition(m, address), None);
            let heap = [(6u64 << 32) | 5, (8u64 << 32) | 7];
            let mut record = [0usize; 9];
            record[0] = heap.as_ptr() as usize;
            record[1] = 2;
            record[8] = 9;
            let address = record.as_ptr() as usize;
            assert_eq!(endpoint(m, address), Some(Some([7, 8])));
            record[1] = 10;
            assert_eq!(endpoint(m, address), None);
            record[1] = 0;
            record[0] = usize::MAX;
            assert_eq!(endpoint(m, address), Some(None));
            record[8] = PATH_CAP + 1;
            std::hint::black_box(&record);
            assert_eq!(endpoint(m, address), None);
        }
    }
}
