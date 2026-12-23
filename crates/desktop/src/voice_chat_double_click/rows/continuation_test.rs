//! Exercise the real retained callback and the unmodified decision engine.
//! Only the borrowed Store projection and the original tab check are local.
//! One private test process per channel type keeps ORIGINAL isolated.
use super::{ORIGINAL, RawContext, c_void, on_retained_click};
use crate::voice_chat_double_click::{
    ChannelId, ChannelKind, Decision,
    dispatch::{Click, Dispatch, Owner, Target},
};
use std::{cell::Cell, num::NonZeroU64, ptr, time::Duration};

thread_local! {
    static INPUT: Cell<Option<(ChannelKind, u64, bool)>> = const { Cell::new(None) };
    static CLOCK: Dispatch = Dispatch::default();
    static PASSED: Cell<u32> = const { Cell::new(0) };
}

pub(super) fn disconnected(channel: u64) -> Option<bool> {
    let (kind, ms, selected) = INPUT.take()?;
    let click = Click {
        owner: Owner {
            account: NonZeroU64::MIN,
            workspace: [1, 2],
            window: 3,
        },
        channel: ChannelId(channel),
        target: Target::Row {
            kind,
            selected: selected.then_some(ChannelId(channel)),
        },
    };
    Some(CLOCK.with(|d| d.decide(click, true, Duration::from_millis(ms)) == Decision::Continue))
}

unsafe extern "C" fn unused(
    _: *mut c_void,
    _: u8,
    _: *mut RawContext,
    _: *const u64,
    _: *mut c_void,
) {
}
unsafe extern "C" fn tab(
    _: *mut c_void,
    channel: u64,
    _: *const c_void,
    _: *mut c_void,
    _: *mut RawContext,
) -> bool {
    PASSED.set(if channel == 42 {
        PASSED.get() + 1
    } else {
        u32::MAX
    });
    false // Plain activation continues beyond the tab check.
}

#[test]
fn retained_dispatch_consumes_singles_and_forwards_only_approved_clicks() {
    crate::plugin_settings::private_restart::isolated(
        "voice_chat_double_click::rows::continuation_test::retained_dispatch_consumes_singles_and_forwards_only_approved_clicks",
        |stage| {
            assert!(ORIGINAL.set((unused, tab)).is_ok());
            let kind = if stage {
                ChannelKind::Stage
            } else {
                ChannelKind::Voice
            };
            for (ms, selected, consumed, passed) in [
                (0, false, true, 0),
                (500, false, true, 0),
                (999, false, false, 1),
                (1000, false, true, 1),
                (1001, true, false, 2),
                (1002, false, false, 3),
            ] {
                INPUT.set(Some((kind, ms, selected)));
                // SAFETY: no host is bound. Both the projection and the tab
                // continuation in this process ignore all native pointers.
                let result = unsafe {
                    on_retained_click(
                        ptr::null_mut(),
                        42,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                };
                assert!(INPUT.take().is_none());
                assert_eq!(
                    (result, PASSED.get()),
                    (consumed, passed),
                    "click at {ms} ms"
                );
            }
        },
    );
}
