//! One synchronous scope for the validated native mouse-listener dispatcher.
//! Receipts cover the owned document control and a pending root Capture completion. They do not infer native
//! ancestry from callback event addresses, hitboxes, geometry or listener registration intervals.

#[cfg(feature = "native-development-hooks")]
pub(crate) use native::{
    Prepared, attach_prepared, consume_captured_root, consume_group, hover_prefix_current,
    note_root_bubble, pending_child_receipt, prepare_scanned, report_child, schedule_root_capture,
};

pub(crate) fn available() -> bool {
    #[cfg(feature = "native-development-hooks")]
    {
        native::available()
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        false
    }
}

/// A draw replaces frame data even when native code skips its synthetic mouse dispatch.
pub(crate) fn invalidate_hover_prefix() {
    #[cfg(feature = "native-development-hooks")]
    native::invalidate_hover_prefix();
}

/// Accepted/refused owned-child reports and accepted/refused root group consumption.
/// No event token, native address or identity is recorded.
pub(crate) fn observed_receipt_counts() -> [u64; 4] {
    #[cfg(feature = "native-development-hooks")]
    {
        native::observed_receipt_counts()
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        [0; 4]
    }
}

/// Queued root Capture reports, attempted dispatch tails, and committed root tails.
pub(crate) fn captured_root_counts() -> [u64; 3] {
    #[cfg(feature = "native-development-hooks")]
    {
        native::captured_root_counts()
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        [0; 3]
    }
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) struct Prepared;
#[cfg(not(feature = "native-development-hooks"))]
impl Prepared {
    pub(crate) fn metadata(&self) -> Option<crate::input_dispatch_locators::Metadata> {
        None
    }
}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn prepare_scanned(
    _: &crate::reference_scan::ReferenceScan<'_, '_>,
    _: phoenix_sigs::desktop::Dismiss,
) -> Result<Prepared, String> {
    Err("Shared mouse dispatch requires native development hooks".into())
}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) unsafe fn attach_prepared(
    _: &phoenix_hook::image::Image<'static>,
    _: Prepared,
) -> Result<(), String> {
    Err("Shared mouse dispatch requires native development hooks".into())
}

#[cfg(any(feature = "native-development-hooks", test))]
mod scope {
    use std::cell::Cell;

    #[derive(Clone, Copy, Eq, PartialEq)]
    pub(super) struct Receipt<T> {
        pub owner: T,
        pub control: u64,
        pub generation: u64,
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    pub(super) struct RootCapture<T> {
        pub owner: T,
        pub generation: u64,
    }
    #[derive(Clone, Copy)]
    pub(super) struct Frame<T> {
        token: u64,
        receipt: Option<Receipt<T>>,
        consumed: Option<T>,
        hover_current: bool,
        root_capture: Option<RootCapture<T>>,
        root_finishing: Option<RootCapture<T>>,
        root_closed: bool,
        bubble_seen: bool,
    }
    /// A nested dispatcher replaces native Window hover state. Restore the outer token only,
    /// with its hover authority and unconsumed receipt permanently invalidated.
    pub(super) struct Guard<'a, T: Copy> {
        slot: &'a Cell<Option<Frame<T>>>,
        previous: Option<Frame<T>>,
    }
    impl<'a, T: Copy + Eq> Guard<'a, T> {
        pub fn enter(slot: &'a Cell<Option<Frame<T>>>, token: Option<u64>) -> Self {
            Self {
                slot,
                previous: begin(slot, token),
            }
        }
    }
    pub(super) fn begin<T: Copy + Eq>(
        slot: &Cell<Option<Frame<T>>>,
        token: Option<u64>,
    ) -> Option<Frame<T>> {
        let frame = token.filter(|token| *token != 0).map(|token| Frame {
            token,
            receipt: None,
            consumed: None,
            hover_current: true,
            root_capture: None,
            root_finishing: None,
            root_closed: false,
            bubble_seen: false,
        });
        let previous = slot.replace(frame).map(|mut previous| {
            previous.hover_current = false;
            previous.receipt = None;
            previous.root_capture = None;
            previous.root_finishing = None;
            previous.root_closed = true;
            previous
        });
        previous
    }
    pub(super) fn restore<T: Copy>(slot: &Cell<Option<Frame<T>>>, previous: Option<Frame<T>>) {
        slot.set(previous);
    }
    impl<T: Copy> Drop for Guard<'_, T> {
        fn drop(&mut self) {
            self.slot.set(self.previous);
        }
    }
    pub(super) fn report<T: Copy + Eq>(slot: &Cell<Option<Frame<T>>>, receipt: Receipt<T>) -> bool {
        let Some(mut frame) = slot.get() else {
            return false;
        };
        if !frame.hover_current
            || frame.consumed.is_some()
            || receipt.control == 0
            || receipt.generation == 0
        {
            return false;
        }
        // A single bounded receipt is sufficient for this one proved child/group. Conflicting
        // reports cannot replace the first association or authorize another group.
        if frame.receipt.is_some_and(|old| old != receipt) {
            return false;
        }
        frame.receipt = Some(receipt);
        slot.set(Some(frame));
        true
    }
    pub(super) fn pending<T: Copy>(slot: &Cell<Option<Frame<T>>>) -> bool {
        slot.get().is_some_and(|frame| {
            frame.hover_current && frame.consumed.is_none() && frame.receipt.is_some()
        })
    }
    pub(super) fn invalidate_hover<T: Copy>(slot: &Cell<Option<Frame<T>>>) {
        if let Some(mut frame) = slot.get() {
            frame.hover_current = false;
            frame.receipt = None;
            frame.root_capture = None;
            frame.root_finishing = None;
            frame.root_closed = true;
            slot.set(Some(frame));
        }
    }
    pub(super) fn hover_current<T: Copy>(slot: &Cell<Option<Frame<T>>>) -> bool {
        slot.get().is_some_and(|frame| frame.hover_current)
    }
    pub(super) fn schedule_root<T: Copy + Eq>(
        slot: &Cell<Option<Frame<T>>>,
        capture: RootCapture<T>,
    ) -> bool {
        let Some(mut frame) = slot.get() else {
            return false;
        };
        if !frame.hover_current || frame.consumed.is_some() || frame.bubble_seen {
            return false;
        }
        if capture.generation == 0
            || frame.root_capture.is_some_and(|old| old != capture)
            || frame.root_finishing.is_some_and(|old| old != capture)
        {
            // A later report cannot select a different root after this event became ambiguous.
            frame.root_capture = None;
            frame.root_finishing = None;
            frame.root_closed = true;
            slot.set(Some(frame));
            return false;
        }
        if frame.root_closed {
            return false;
        }
        frame.root_capture = Some(capture);
        slot.set(Some(frame));
        true
    }
    pub(super) fn note_bubble<T: Copy>(slot: &Cell<Option<Frame<T>>>) {
        if let Some(mut frame) = slot.get() {
            // Delivery suppresses a tail retry even if the Bubble handler later refuses hover
            // or owner projection. Capture never broadens an unsuccessful delivered handler.
            frame.bubble_seen = true;
            frame.root_closed = true;
            frame.root_capture = None;
            frame.root_finishing = None;
            slot.set(Some(frame));
        }
    }
    pub(super) fn take_root<T: Copy>(
        slot: &Cell<Option<Frame<T>>>,
    ) -> Option<(u64, RootCapture<T>)> {
        let mut frame = slot.get()?;
        if !frame.hover_current
            || frame.consumed.is_some()
            || frame.root_closed
            || frame.bubble_seen
        {
            return None;
        }
        let capture = frame.root_capture.take()?;
        frame.root_closed = true;
        frame.root_finishing = Some(capture);
        slot.set(Some(frame));
        Some((frame.token, capture))
    }
    pub(super) fn finish_root<T: Copy + Eq>(
        slot: &Cell<Option<Frame<T>>>,
        token: u64,
        capture: RootCapture<T>,
    ) {
        if let Some(mut frame) = slot.get() {
            if frame.token == token && frame.root_finishing == Some(capture) {
                frame.root_finishing = None;
                slot.set(Some(frame));
            }
        }
    }
    pub(super) fn consume<T: Copy + Eq>(
        slot: &Cell<Option<Frame<T>>>,
        owner: T,
        hovered: bool,
        current: impl FnOnce(u64, u64) -> bool,
    ) -> bool {
        let Some(before) = slot.get() else {
            return false;
        };
        if !before.hover_current || before.consumed.is_some() {
            return false;
        }
        let receipt = before.receipt.filter(|receipt| receipt.owner == owner);
        if !hovered && !receipt.is_some_and(|receipt| current(receipt.control, receipt.generation))
        {
            return false;
        }
        // The contribution predicate runs with no native lease or registry lock. Recheck this
        // frame afterwards so a reentrant attempt cannot overwrite a consumed group.
        let Some(mut frame) = slot.get() else {
            return false;
        };
        if frame.token != before.token
            || !frame.hover_current
            || frame.consumed.is_some()
            || frame.receipt != before.receipt
        {
            return false;
        }
        frame.receipt = None;
        frame.root_capture = None;
        frame.root_finishing = None;
        frame.root_closed = true;
        frame.consumed = Some(owner);
        slot.set(Some(frame));
        true
    }
    pub(super) fn consume_captured_root<T: Copy + Eq>(
        slot: &Cell<Option<Frame<T>>>,
        owner: T,
        generation: u64,
        token: u64,
    ) -> bool {
        let Some(frame) = slot.get() else {
            return false;
        };
        if frame.token != token
            || !frame.hover_current
            || frame.bubble_seen
            || frame.consumed.is_some()
            || !frame.root_closed
            || frame.root_finishing != Some(RootCapture { owner, generation })
        {
            return false;
        }
        // The caller just checked fresh native descendant eligibility. This final event/root
        // check and the shared consume have no intervening native call or contribution lookup.
        consume(slot, owner, true, |_, _| false)
    }
}

#[cfg(feature = "native-development-hooks")]
#[path = "input_dispatch_bridge.rs"]
mod bridge;

#[cfg(feature = "native-development-hooks")]
mod native {
    use super::{
        bridge,
        scope::{self, Frame, Receipt, RootCapture},
    };
    use crate::{
        composer_lifecycle::receiver::ButtonOwner, input_dispatch_locators as locators,
        reference_scan::ReferenceScan,
    };
    use phoenix_hook::image::Image;
    use std::{
        cell::Cell,
        ffi::c_void,
        sync::atomic::{AtomicBool, AtomicU64, Ordering},
    };

    pub(crate) struct Prepared {
        metadata: locators::Metadata,
    }
    impl Prepared {
        pub(crate) fn metadata(&self) -> Option<locators::Metadata> {
            Some(self.metadata)
        }
    }
    pub(super) static READY: AtomicBool = AtomicBool::new(false);
    static NEXT_TOKEN: AtomicU64 = AtomicU64::new(0);
    static COUNTS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static ROOT_COUNTS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    thread_local! { static FRAME: Cell<Option<Frame<ButtonOwner>>> = const { Cell::new(None) }; }

    pub(crate) fn prepare_scanned(
        scan: &ReferenceScan<'_, '_>,
        dismiss: phoenix_sigs::desktop::Dismiss,
    ) -> Result<Prepared, String> {
        if !crate::chat_container::requested() {
            return Err("Shared mouse dispatch was not explicitly requested".into());
        }
        Ok(Prepared {
            metadata: locators::locate(scan, dismiss)?,
        })
    }
    /// Startup-only: the caller suspends native entry until the trampoline and READY are published.
    pub(crate) unsafe fn attach_prepared(
        image: &Image<'static>,
        prepared: Prepared,
    ) -> Result<(), String> {
        if bridge::ORIGINAL.load(Ordering::Acquire) != 0 {
            return Err("Shared mouse dispatch already attached".into());
        }
        if !crate::chat_container::requested()
            || !crate::input::owned_mouse_down_available()
            || !crate::composer_lifecycle::observation::container_capture_available()
        {
            return Err("Shared mouse dispatch prerequisites unavailable".into());
        }
        let original = unsafe {
            image.hook_entry_unwind_checked(
                prepared.metadata.entry,
                locators::PROLOGUE,
                locators::PROLOGUE_LEN,
                bridge::entry(),
            )
        }
        .map_err(|error| error.to_string())?;
        bridge::ORIGINAL.store(original, Ordering::Release);
        READY.store(true, Ordering::Release);
        Ok(())
    }
    pub(super) fn available() -> bool {
        READY.load(Ordering::Acquire)
    }
    pub(super) fn observed_receipt_counts() -> [u64; 4] {
        std::array::from_fn(|i| COUNTS[i].load(Ordering::Relaxed))
    }
    fn count(index: usize) {
        let _ = COUNTS[index].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            Some(count.saturating_add(1))
        });
    }
    pub(super) fn captured_root_counts() -> [u64; 3] {
        std::array::from_fn(|i| ROOT_COUNTS[i].load(Ordering::Relaxed))
    }
    fn count_root(index: usize) {
        let _ = ROOT_COUNTS[index].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            Some(count.saturating_add(1))
        });
    }
    pub(crate) fn schedule_root_capture(owner: ButtonOwner, generation: u64) -> bool {
        let queued = available()
            && owner.has_membership()
            && FRAME
                .try_with(|slot| scope::schedule_root(slot, RootCapture { owner, generation }))
                .unwrap_or(false);
        if queued {
            count_root(0);
        }
        queued
    }
    pub(crate) fn note_root_bubble() {
        let _ = FRAME.try_with(scope::note_bubble);
    }
    pub(crate) fn report_child(owner: ButtonOwner, control: u64, generation: u64) -> bool {
        let accepted = available()
            && owner.has_membership()
            && FRAME
                .try_with(|slot| {
                    scope::report(
                        slot,
                        Receipt {
                            owner,
                            control,
                            generation,
                        },
                    )
                })
                .unwrap_or(false);
        count(if accepted { 0 } else { 1 });
        accepted
    }
    pub(crate) fn consume_group(owner: ButtonOwner, hovered: bool) -> bool {
        let accepted = available()
            && owner.has_membership()
            && FRAME
                .try_with(|slot| {
                    scope::consume(
                        slot,
                        owner,
                        hovered,
                        crate::composer_ui::current_owned_control,
                    )
                })
                .unwrap_or(false);
        count(if accepted { 2 } else { 3 });
        accepted
    }
    pub(crate) fn pending_child_receipt() -> bool {
        available() && FRAME.try_with(scope::pending).unwrap_or(false)
    }
    pub(crate) fn consume_captured_root(owner: ButtonOwner, generation: u64, token: u64) -> bool {
        let accepted = available()
            && owner.has_membership()
            && FRAME
                .try_with(|slot| scope::consume_captured_root(slot, owner, generation, token))
                .unwrap_or(false);
        count(if accepted { 2 } else { 3 });
        accepted
    }
    pub(crate) fn hover_prefix_current() -> bool {
        available() && FRAME.try_with(scope::hover_current).unwrap_or(false)
    }
    pub(crate) fn invalidate_hover_prefix() {
        let _ = FRAME.try_with(scope::invalidate_hover);
    }
    pub(super) unsafe extern "C" fn enter(record: *mut bridge::Record) {
        // Only our bridge supplies this aligned stack storage. No native pointer is retained.
        unsafe {
            record.write(bridge::Record {
                previous: None,
                entered: false,
            })
        };
        if !available() {
            return;
        }
        let token = NEXT_TOKEN
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                next.checked_add(1)
            })
            .ok()
            .and_then(|previous| previous.checked_add(1));
        // TLS receives only copied compare-only association/control scalars, never an event or
        // borrowed UI pointer. Distinct translated event copies are intentionally never compared.
        // The scope encloses every synchronous native listener.
        let _ = FRAME.try_with(|slot| {
            let previous = scope::begin(slot, token);
            unsafe {
                record.write(bridge::Record {
                    previous,
                    entered: true,
                })
            };
        });
    }
    pub(super) unsafe extern "C" fn finish(
        record: *const bridge::Record,
        window: *mut c_void,
        app: *mut c_void,
    ) {
        let record = unsafe { &*record };
        if !record.entered {
            return;
        }
        let _ = FRAME.try_with(|slot| {
            // Native listener storage has been restored. Only these still-live dispatcher
            // arguments are passed on; the candidate itself owns compare-only scalars.
            if let Some((token, capture)) = scope::take_root(slot) {
                count_root(1);
                let completed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                    crate::composer_lifecycle::observation::finish_captured_container(
                        capture.owner,
                        capture.generation,
                        token,
                        window,
                        app,
                    )
                }));
                match completed {
                    Ok(true) => count_root(2),
                    Ok(false) => {}
                    Err(payload) => std::mem::forget(payload),
                }
                // Never restore a receipt invalidated by reentrant projection or a nested
                // dispatch. Taking the candidate already closed this event's tail attempt.
                scope::finish_root(slot, token, capture);
            }
            scope::restore(slot, record.previous);
        });
    }
    pub(super) fn abandon() {
        // A native unwind revokes the whole nested observation chain; never catch the host
        // exception or resurrect an outer receipt after a partially completed dispatch.
        let _ = FRAME.try_with(|slot| slot.set(None));
    }
}

#[cfg(test)]
mod tests {
    use super::scope::{self, Guard, Receipt, RootCapture};
    use std::cell::Cell;

    #[test]
    fn synchronous_scope_masks_nested_hover_and_consumes_once() {
        let slot = Cell::new(None);
        let receipt = Receipt {
            owner: 7u64,
            control: 3,
            generation: 4,
        };
        assert!(!scope::report(&slot, receipt));
        assert!(!scope::consume(&slot, 7, true, |_, _| true));
        {
            let _drawn = Guard::enter(&slot, Some(99));
            assert!(scope::report(&slot, receipt));
            scope::invalidate_hover(&slot);
            assert!(!scope::hover_current(&slot));
            assert!(!scope::pending(&slot));
            assert!(!scope::consume(&slot, 7, true, |_, _| true));
        }
        {
            let _outer = Guard::enter(&slot, Some(1));
            assert!(scope::report(&slot, receipt));
            {
                let _inner = Guard::enter(&slot, Some(2));
                assert!(!scope::consume(&slot, 7, false, |_, _| true));
                assert!(scope::report(
                    &slot,
                    Receipt {
                        owner: 8,
                        ..receipt
                    }
                ));
                assert!(scope::consume(&slot, 8, false, |_, _| true));
            }
            // Native dispatch did not restore the outer Window hover prefix. Neither its old
            // child receipt nor a fresh-looking hovered=true may authorize the outer group.
            assert!(!scope::hover_current(&slot));
            assert!(!scope::pending(&slot));
            assert!(!scope::report(&slot, receipt));
            assert!(!scope::consume(&slot, 7, true, |_, _| true));
            assert!(!scope::consume(&slot, 7, false, |_, _| true));
        }
        {
            let _next = Guard::enter(&slot, Some(3));
            assert!(scope::hover_current(&slot));
            assert!(scope::report(&slot, receipt));
            assert!(!scope::consume(&slot, 8, false, |_, _| true));
            assert!(!scope::consume(&slot, 7, false, |_, generation| generation == 5));
            assert!(scope::consume(
                &slot,
                7,
                false,
                |control, generation| control == 3 && generation == 4
            ));
            assert!(!scope::consume(&slot, 7, true, |_, _| true));
            assert!(!scope::report(&slot, receipt));
        }
        assert!(!scope::consume(&slot, 7, true, |_, _| true));
        {
            let _next = Guard::enter(&slot, Some(4));
            assert!(scope::report(&slot, receipt));
            assert!(!scope::consume(&slot, 7, false, |_, _| {
                let _nested = Guard::enter(&slot, Some(5));
                true
            }));
            assert!(!scope::hover_current(&slot));
        }
        {
            let _next = Guard::enter(&slot, Some(6));
            assert!(!scope::consume(&slot, 7, false, |_, _| true));
            assert!(scope::report(&slot, receipt));
            {
                let _exhausted = Guard::enter(&slot, None);
                assert!(!scope::report(&slot, receipt));
            }
            assert!(!scope::hover_current(&slot));
            assert!(!scope::report(&slot, receipt));
        }
        assert!(slot.get().is_none());
        let root = RootCapture {
            owner: 7,
            generation: 12,
        };
        {
            let _outer = Guard::enter(&slot, Some(7));
            assert!(scope::schedule_root(&slot, root));
            {
                let _inner = Guard::enter(&slot, Some(8));
                assert!(scope::take_root(&slot).is_none());
            }
            assert!(!scope::hover_current(&slot));
            assert!(scope::take_root(&slot).is_none());
            assert!(!scope::schedule_root(&slot, root));
        }
        {
            let _bubble = Guard::enter(&slot, Some(9));
            assert!(scope::schedule_root(&slot, root));
            scope::note_bubble(&slot);
            assert!(scope::take_root(&slot).is_none());
            assert!(!scope::schedule_root(&slot, root));
            // Suppressing the tail does not suppress the actual delivered Bubble producer.
            assert!(scope::consume(&slot, 7, true, |_, _| false));
        }
        {
            let _conflicting = Guard::enter(&slot, Some(10));
            assert!(scope::schedule_root(&slot, root));
            assert!(scope::schedule_root(&slot, root));
            assert!(!scope::schedule_root(
                &slot,
                RootCapture { owner: 8, ..root }
            ));
            assert!(!scope::schedule_root(&slot, root));
            assert!(scope::take_root(&slot).is_none());
        }
        {
            let _late_bubble = Guard::enter(&slot, Some(11));
            assert!(scope::schedule_root(&slot, root));
            let (token, capture) = scope::take_root(&slot).expect("one pending root");
            scope::note_bubble(&slot);
            assert!(!scope::consume_captured_root(
                &slot,
                capture.owner,
                capture.generation,
                token
            ));
            scope::finish_root(&slot, token, capture);
            assert!(scope::take_root(&slot).is_none());
        }
        {
            let _late_conflict = Guard::enter(&slot, Some(12));
            assert!(scope::schedule_root(&slot, root));
            let (token, capture) = scope::take_root(&slot).expect("one pending root");
            assert!(!scope::schedule_root(
                &slot,
                RootCapture { owner: 8, ..root }
            ));
            assert!(!scope::consume_captured_root(
                &slot,
                capture.owner,
                capture.generation,
                token
            ));
            scope::finish_root(&slot, token, capture);
            assert!(scope::take_root(&slot).is_none());
        }
        {
            let _tail = Guard::enter(&slot, Some(13));
            assert!(scope::schedule_root(&slot, root));
            let (token, capture) = scope::take_root(&slot).expect("one pending root");
            assert!(scope::take_root(&slot).is_none());
            assert!(!scope::schedule_root(&slot, root));
            assert!(!scope::consume_captured_root(
                &slot,
                capture.owner,
                capture.generation,
                token + 1
            ));
            assert!(!scope::consume_captured_root(
                &slot,
                capture.owner,
                capture.generation + 1,
                token
            ));
            assert!(!scope::consume_captured_root(
                &slot,
                8,
                capture.generation,
                token
            ));
            assert!(scope::consume_captured_root(
                &slot,
                capture.owner,
                capture.generation,
                token
            ));
            scope::finish_root(&slot, token, capture);
            assert!(!scope::consume_captured_root(
                &slot,
                capture.owner,
                capture.generation,
                token
            ));
        }
        {
            let _finishing = Guard::enter(&slot, Some(14));
            assert!(scope::schedule_root(&slot, root));
            let (token, capture) = scope::take_root(&slot).expect("one pending root");
            {
                let _nested_projection = Guard::enter(&slot, Some(15));
            }
            scope::finish_root(&slot, token, capture);
            assert!(!scope::hover_current(&slot));
            assert!(scope::take_root(&slot).is_none());
            assert!(!scope::consume_captured_root(
                &slot,
                capture.owner,
                capture.generation,
                token
            ));
        }
        assert!(slot.get().is_none());
    }
}
