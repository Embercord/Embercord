use super::*;
use crate::message_actions::official_store::with_retained_store;
use std::{
    alloc::{Layout, alloc, dealloc},
    cell::RefCell,
};

#[derive(Default)]
struct Fixture {
    allocation: Option<(usize, usize)>,
    pending: Option<CountedRead>,
    completions: Vec<u32>,
    result: u32,
}

thread_local! {
    static FIXTURE: RefCell<Fixture> = RefCell::default();
}

unsafe extern "C" fn allocate(bytes: usize, align: usize) -> *mut NonZeroU64 {
    FIXTURE.with_borrow_mut(|state| state.allocation = Some((bytes, align)));
    let Ok(layout) = Layout::from_size_align(bytes, align) else {
        return ptr::null_mut();
    };
    unsafe { alloc(layout).cast() }
}

unsafe extern "C" fn drop_ids(ids: *mut NativeIds) {
    let ids = unsafe { &*ids };
    if ids.cap != 0 {
        let layout = Layout::array::<NonZeroU64>(ids.cap).unwrap();
        unsafe { dealloc(ids.data.cast(), layout) };
    }
}

unsafe extern "C" fn count(slot: *const c_void) -> *mut c_void {
    let store = unsafe { slot.cast::<*mut c_void>().read() };
    unsafe { &*store.cast::<AtomicUsize>() }.fetch_add(1, Ordering::Relaxed);
    store
}

unsafe extern "C" fn dispatch(
    output: *mut Task,
    _: u64,
    _: u64,
    _: *mut c_void,
    input: *mut CountedRead,
    _: *const c_void,
) {
    FIXTURE.with_borrow_mut(|state| {
        // Move the entire frame as the stock scheduler does before returning to the UI.
        state.pending = Some(unsafe { input.read() });
        unsafe { output.cast::<u32>().write(state.result) };
    });
}

unsafe extern "C" fn finish(input: *mut Task, _: u64, _: u64, _: *mut c_void, _: *const c_void) {
    FIXTURE.with_borrow_mut(|state| {
        state
            .completions
            .push(unsafe { input.cast::<u32>().read() })
    });
}

unsafe extern "C" fn release_original(_: *mut *mut u8) {}

fn verify_transfer(values: &[u64], result: u32) {
    FIXTURE.with_borrow_mut(|state| {
        *state = Fixture {
            result,
            ..Fixture::default()
        }
    });
    let scheduler = Scheduler {
        allocate,
        drop_ids,
        count,
        dispatch,
        finish,
        dispatch_location: 0,
        finish_location: 0,
    };
    let strong = AtomicUsize::new(1);
    let store = ptr::from_ref(&strong).cast_mut().cast::<u8>();
    let channels = values
        .iter()
        .map(|&id| NonZeroU64::new(id).unwrap())
        .collect();
    let outcome = unsafe {
        with_retained_store(store, release_original, |arc| {
            let owner = Connection {
                app: NonNull::<c_void>::dangling().as_ptr(),
                key: 1,
                identity: 2,
            };
            scheduler.enqueue(owner, arc, PreparedBatch { channels })
        })
    };
    assert_eq!(outcome, Some(result == 0x22));
    assert_eq!(strong.load(Ordering::Relaxed), 3);

    // The Rust batch and borrowed slot are gone. The mock host reads its own ID
    // allocation and owns both retained references through completion.
    let mut pending = FIXTURE.with_borrow_mut(|state| {
        assert_eq!(state.completions, [result]);
        let allocation = (!values.is_empty()).then_some((size_of_val(values), 8));
        assert_eq!(state.allocation, allocation);
        state.pending.take().unwrap()
    });
    assert_eq!(pending.inner_marker, 0);
    assert_eq!(pending.outer_marker, 0);
    assert_eq!(pending.store, store.cast());
    assert_eq!(pending.guard, store.cast());
    let actual = unsafe { std::slice::from_raw_parts(pending.channels.data, pending.channels.len) };
    assert_eq!(
        actual
            .iter()
            .map(|channel| channel.get())
            .collect::<Vec<_>>(),
        values
    );
    unsafe { drop_ids(&raw mut pending.channels) };
    for owner in [pending.store, pending.guard] {
        unsafe { &*owner.cast::<AtomicUsize>() }.fetch_sub(1, Ordering::Relaxed);
    }
    assert_eq!(strong.load(Ordering::Relaxed), 1);
}

#[test]
fn async_transfer_owns_the_channel_slice_and_keeps_duplicates() {
    verify_transfer(&[8, 2, 8], 0x22);
}

#[test]
fn empty_action_uses_the_native_empty_vector_and_still_finishes() {
    verify_transfer(&[], 0x22);
}

#[test]
fn native_rejection_is_passed_to_the_stock_completion_once() {
    verify_transfer(&[11], 7);
}
