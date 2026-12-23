//! Opt-in observation of the stock tooltip Rc while the caption builder owns it.
use serde::{Deserialize, Serialize};
use crate::{
    message_events, message_logger_ui,
    native_call_observer::Arguments,
    native_layout_read::{pinned, pinned_call, word},
    reference_scan::ReferenceScan,
};

#[cfg(feature = "native-development-hooks")]
pub(super) const ATTACHED: u32 = 1;
const BODY_FRAME: u32 = 1 << 1;
const ROW_MATCHED: u32 = 1 << 2;
const SCOPE_CURRENT: u32 = 1 << 3;
const TOOLTIP_OWNED: u32 = 1 << 4;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    body_adapter_return: usize,
    service_return: usize,
    service_thunk_return: usize,
    row_return: usize,
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn requested() -> bool {
    std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_EDITED_MARKER_OWNER_PROBE")
        .is_some_and(|value| value == "1")
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, caption: usize) -> Option<Prepared> {
    let adapter = pinned_call(
        scan,
        caption,
        0x13a,
        0x25,
        "7268112b5e3e56ee4612b695abb4aeffe167488883094bfd9f4e0e939f483d94",
    )?;
    let writer = pinned_call(
        scan,
        adapter,
        0x1a,
        0x1d,
        "315942ea7953d69f16195f5b1351b2cdeb08865fc85146c6e2b434c1ec01e482",
    )?;
    pinned_call(
        scan,
        writer,
        0x12,
        0x261,
        "f87edc669f11080992254f2dd5a2f5f627f59d5abe7ff22286be462c2056c93d",
    )?;

    // The existing ordinary opening/body join anchors the shared renderer and its saved frame.
    let witnesses = scan.find_bytes(b"\x48\x8d\x8d\xe0\x0f\x00\x00\x4c\x8d\x85\x90\x0f\x00\x00");
    let [body_join] = witnesses.as_slice() else {
        return None;
    };
    let row = scan.function_containing(*body_join)?;
    if *body_join != row + 0x253e - 14 {
        return None;
    }
    pinned(
        scan,
        row,
        0x2740,
        "cf37abacee9d4e631890a2b735ebc8551101f9275e012d34da5d8d63829a5856",
    )?;
    for_row(scan, row)
}

pub(crate) fn for_row(scan: &ReferenceScan<'_, '_>, row: usize) -> Option<Prepared> {
    let thunk = pinned_call(
        scan,
        row,
        0x1532,
        0x52,
        "f1259342bfc19efb6d5cc362ccd4a798e09b16fa0b40b4e1c8c7261474977cf4",
    )?;
    let service = pinned_call(
        scan,
        thunk,
        0x44,
        0xd7b1,
        "5e3fa23acd9afe2556c7523560eaeac1a51b4c4f288cd109515d736687ecabe1",
    )?;
    let body_adapter = pinned_call(
        scan,
        service,
        0xc599,
        0x4e,
        "760f1c689efba8524f020c69f65067289cd55a536d56dbb82e813be8dbd2345b",
    )?;
    Some(Prepared {
        body_adapter_return: body_adapter + 0x47,
        service_return: service + 0xc59e,
        service_thunk_return: thunk + 0x49,
        row_return: row + 0x1537,
    })
}

impl Prepared {
    pub(crate) fn row_frame(&self, body_return: usize) -> Option<usize> {
        // The caller has already checked the return into the ordinary body. From that call, the
        // signed frame allocations are 9d8h, 40h, 48e8h and 60h, plus the saved registers and
        // each return address. Refuse before reading the next frame when an edge disagrees.
        for (offset, expected) in [
            (0xa20, self.body_adapter_return),
            (0xa70, self.service_return),
            (0x53a0, self.service_thunk_return),
            (0x5410, self.row_return),
        ] {
            if word(body_return, offset) != Some(expected as u64) {
                return None;
            }
        }
        // RBP in the shared renderer sits 80h above the caller's outgoing stack.
        body_return.checked_add(0x5498)
    }

    /// The caller has verified the ordinary branch of the exact native caption append.
    pub(super) unsafe fn observe(&self, args: &Arguments) {
        let Some(frame) = args
            .rsp
            .checked_add(0x160)
            .and_then(|at| self.row_frame(at))
        else {
            return;
        };
        // The wrapped caption stores its Message Arc at body RBP+890h.
        let Some(body_row) = word(args.rsp, 0xa78) else {
            return;
        };
        // SAFETY: the enclosing return chain was validated above.
        unsafe { observe_row(args, frame, body_row as usize) }
    }
}

/// # Safety
/// Caller proved the native caption, its enclosing live row renderer,
/// the body Message Arc and an initialized, still-owned tooltip Rc.
pub(super) unsafe fn observe_row(args: &Arguments, frame: usize, body_row: usize) {
    super::mark(BODY_FRAME);
    let Some(scope) = message_logger_ui::retained_scope_for_current_session() else {
        return;
    };
    // SAFETY: the four enclosing signed returns identify the live normalized renderer
    // frame. Its service and message aliases are initialized before the nested body call.
    let Some((key, pane)) = (unsafe { message_events::row_identity_in_frame(frame as *const u8) })
    else {
        return;
    };
    if key.channel() != scope.channel || word(body_row, 0x1f8) != Some(key.message().get()) {
        return;
    }
    super::mark(ROW_MATCHED);
    if message_logger_ui::retained_scope_for_current_session() != Some(scope) {
        return;
    }
    super::mark(SCOPE_CURRENT);
    // The signed 60h tooltip writer published its newly allocated Rc into the still-owned
    // builder in RCX. Between that write and this append only the separate caption child
    // is built. Borrow just the two initialized counts, without reading any tooltip data.
    if let Some(tooltip) = word(args.rcx, 0xb0)
        && tooltip as usize != args.rcx
        && tooltip as usize != args.rdx
        && word(tooltip as usize, 0) == Some(1)
        && word(tooltip as usize, 8) == Some(1)
    {
        super::mark(TOOLTIP_OWNED);
        super::named::expect(scope, key, [pane.lo, pane.hi]);
    }
}
