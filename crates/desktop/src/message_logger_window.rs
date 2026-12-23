//! Read a settled message window edge inside the canonical native Store lease.
use serde::{Deserialize, Serialize};
use crate::{message_actions::official_store as store, reference_scan::ReferenceScan};
use embercord_features::message_logger::{ChannelContext, MessageKey, OptionalSnowflake};
use phoenix_hook::{image::Image, x86};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};

const SLOT_BYTES: usize = 0x10;
const MESSAGE_IN_ARC: usize = 0x10;
type Lookup = unsafe extern "C" fn(*const u8, *const u64) -> *const u8;
crate::fn_ptr_addr!(Lookup, lookup_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowLayout {
    map: usize,
    ring: usize,
    has_more_before: usize,
    at_present: usize,
    loaded: usize,
    readiness: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reader {
    #[serde(with = "lookup_addr")]
    lookup: Lookup,
    layout: WindowLayout,
    message_id: usize,
    channels: Option<store::ChannelContextReader>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum Boundary {
    Newest,
    Oldest,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum Edge {
    Terminal,
    Interior,
    Truncated,
    Unsettled,
}

static COUNTS: [[AtomicU32; 5]; 2] = [const { [const { AtomicU32::new(0) }; 5] }; 2];
static PLACEMENT: [AtomicU16; 2] = [const { AtomicU16::new(0) }; 2];

#[derive(Clone, Copy)]
#[repr(u16)]
pub(crate) enum PlacementStage {
    Seeded = 1,
    Drawn = 2,
    Truncated = 4,
    BodyStaged = 8,
    BodyJoinObserved = 16,
    BodyMatched = 32,
    BodyFrame = 64,
    BodyConversion = 128,
    JoinWithStagedBody = 256,
    OpeningRenewed = 512,
    OpeningRebuilt = 1024,
    OpeningWithoutRowView = 2048,
    OpeningDeclined = 4096,
}

pub(crate) fn placement(boundary: Boundary, stage: PlacementStage) {
    if PLACEMENT[boundary as usize].fetch_or(stage as u16, Ordering::Relaxed) & stage as u16 == 0 {
        crate::message_logger_background::receipt_changed();
    }
}

pub(crate) fn requested() -> bool {
    crate::settings_official::no_send_trial_requested()
        && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_WINDOW_EDGE")
            .is_some_and(|value| value == "1")
}

pub(crate) fn record(boundary: Boundary, result: Option<Edge>) {
    let counts = &COUNTS[boundary as usize];
    let index = result.map_or(counts.len() - 1, |edge| edge as usize);
    counts[index].fetch_add(1, Ordering::Relaxed);
    crate::message_logger_background::receipt_changed();
}

pub(crate) fn receipt(boundary: Boundary) -> Option<serde_json::Value> {
    let [terminal, interior, truncated, unsettled, refused] = COUNTS[boundary as usize]
        .each_ref()
        .map(|count| count.load(Ordering::Relaxed));
    let placement = PLACEMENT[boundary as usize].load(Ordering::Relaxed);
    (terminal | interior | truncated | unsettled | refused | u32::from(placement) != 0).then(|| {
        serde_json::json!({
            "terminal": terminal,
            "interior": interior,
            "truncated": truncated,
            "unsettled": unsettled,
            "refused": refused,
            "fixture_seeded": placement & PlacementStage::Seeded as u16 != 0,
            "retained_placed": placement & PlacementStage::Drawn as u16 != 0,
            "retained_refused_truncated_window": placement & PlacementStage::Truncated as u16 != 0,
            "opening_body_staged": placement & PlacementStage::BodyStaged as u16 != 0,
            "opening_body_join_observed": placement & PlacementStage::BodyJoinObserved as u16 != 0,
            "opening_body_row_matched": placement & PlacementStage::BodyMatched as u16 != 0,
            "opening_render_frame_matched": placement & PlacementStage::BodyFrame as u16 != 0,
            "opening_row_conversion_observed": placement & PlacementStage::BodyConversion as u16 != 0,
            "opening_join_while_staged": placement & PlacementStage::JoinWithStagedBody as u16 != 0,
            "opening_renewed": placement & PlacementStage::OpeningRenewed as u16 != 0,
            "opening_rebuilt": placement & PlacementStage::OpeningRebuilt as u16 != 0,
            "opening_without_row_view": placement & PlacementStage::OpeningWithoutRowView as u16 != 0,
            "opening_declined": placement & PlacementStage::OpeningDeclined as u16 != 0,
        })
    })
}

fn signed_owner(image: &Image<'_>, at: usize, length: usize, digest: &str) -> Option<usize> {
    let (begin, end) = image.function_bounds(at)?;
    (end.checked_sub(begin)? == length
        && image.is_code(begin)
        && embercord_core::install::sha256(image.read(begin, length)?) == digest)
        .then_some(begin)
}

fn signed_anchor(
    image: &Image<'_>,
    anchor: &[u8],
    offset: usize,
    length: usize,
    digest: &str,
) -> Option<usize> {
    let hits = image.find_bytes(anchor);
    let [hit] = hits.as_slice() else { return None };
    signed_owner(image, *hit, length, digest).filter(|begin| begin + offset == *hit)
}

fn direct_call(image: &Image<'_>, at: usize) -> Option<usize> {
    let code = image.read(at, 5)?;
    if code[0] != 0xe8 {
        return None;
    }
    x86::call_target(image, code, at).map(|(_, target)| target)
}

impl Reader {
    pub(crate) fn prepare(
        s: &ReferenceScan<'_, '_>,
        store: &store::Prepared,
    ) -> Result<Self, String> {
        let error = || "MessageLogger native window edge changed".to_owned();
        let message = store.message_metadata().ok_or_else(error)?;
        let (lookup, layout) = locate(s, store.metadata(), message).ok_or_else(error)?;
        // SAFETY: the signed getter returns an immutable Window borrowed from the
        // exact channel map of the same State held by the canonical Message lease.
        let lookup = unsafe { std::mem::transmute::<usize, Lookup>(lookup) };
        Ok(Self {
            lookup,
            layout,
            message_id: message.message_id,
            channels: crate::message_logger_background::saved_filters_requested()
                .then(|| store.channel_context_reader(s))
                .transpose()?,
        })
    }

    /// The same authenticated Store lease has already verified the anchor,
    /// the selected channel ID and its terminal edge. Refuse an unreadable
    /// option instead of silently checking the filters against missing data.
    pub(crate) fn filter_context(
        &self,
        lease: &store::Lease<'_>,
        key: MessageKey,
    ) -> Option<ChannelContext> {
        // SAFETY: this reader and lease use the same prepared Store. The
        // immutable lookup copies only the two active optional fields.
        let context = unsafe {
            self.channels?
                .read(lease.source_state(), key.channel().get())
        }?;
        (context.parent != OptionalSnowflake::Missing
            && context.guild != OptionalSnowflake::Missing)
            .then_some(context)
    }

    pub(crate) fn check(
        &self,
        lease: &store::Lease<'_>,
        key: MessageKey,
        boundary: Boundary,
    ) -> Option<Edge> {
        let channel = key.channel().get();
        if !matches!(
            lease.cached_channel(channel)?,
            store::CachedChannel::Cached { id, .. } if id == channel
        ) {
            return None;
        }
        // SAFETY: this clean Store guard owns the canonical Message and matching
        // channel window. Only the signed map getter and bounded scalar reads run.
        unsafe {
            lease.with_message(channel, key.message().get(), |raw, message| {
                if message.state != store::MessageState::Sent {
                    return None;
                }
                let state = lease.source_state().cast::<u8>();
                let window = (self.lookup)(state.add(self.layout.map), &channel);
                if window.is_null() || window.sub(8).cast::<u64>().read_unaligned() != channel {
                    return None;
                }
                match (
                    window.add(self.layout.loaded).read(),
                    window.add(self.layout.readiness).read(),
                ) {
                    (1, 0) => {}
                    (0 | 1, _) => return Some(Edge::Unsettled),
                    _ => return None,
                }
                let (flag, covered) = match boundary {
                    Boundary::Newest => (self.layout.at_present, 1),
                    Boundary::Oldest => (self.layout.has_more_before, 0),
                };
                match window.add(flag).read() {
                    value if value == covered => {}
                    0 | 1 => return Some(Edge::Truncated),
                    _ => return None,
                }
                let ring = window.add(self.layout.ring);
                let capacity = ring.cast::<usize>().read_unaligned();
                let entries = ring.add(8).cast::<*const u8>().read_unaligned();
                let head = ring.add(0x10).cast::<usize>().read_unaligned();
                let length = ring.add(0x18).cast::<usize>().read_unaligned();
                let offset = terminal_offset(capacity, head, length, boundary)?;
                if entries.is_null()
                    || !entries.addr().is_multiple_of(8)
                    || entries.addr().checked_add(capacity * SLOT_BYTES).is_none()
                {
                    return None;
                }
                let slot = entries.add(offset);
                if slot.add(8).read() != 0 {
                    return None;
                }
                let arc = slot.cast::<*const u8>().read_unaligned();
                if arc.is_null()
                    || !arc.addr().is_multiple_of(8)
                    || arc
                        .addr()
                        .checked_add(MESSAGE_IN_ARC + self.message_id + 8)
                        .is_none()
                {
                    return None;
                }
                let terminal = arc.add(MESSAGE_IN_ARC);
                let terminal_id = terminal.add(self.message_id).cast::<u64>().read_unaligned();
                match (terminal == raw, terminal_id == message.id) {
                    (true, true) => Some(Edge::Terminal),
                    (false, false) if terminal_id != 0 => Some(Edge::Interior),
                    _ => None,
                }
            })
        }
    }
}

fn terminal_offset(
    capacity: usize,
    head: usize,
    length: usize,
    boundary: Boundary,
) -> Option<usize> {
    if length == 0
        || length > capacity
        || head >= capacity
        || capacity > isize::MAX as usize / SLOT_BYTES
    {
        return None;
    }
    if boundary == Boundary::Oldest {
        return head.checked_mul(SLOT_BYTES);
    }
    let last = head.checked_add(length)?.checked_sub(1)?;
    let index = if last >= capacity {
        last - capacity
    } else {
        last
    };
    index.checked_mul(SLOT_BYTES)
}

fn locate(
    s: &ReferenceScan<'_, '_>,
    store: &store::Metadata,
    message: &store::messages::Metadata,
) -> Option<(usize, WindowLayout)> {
    if (message.message_id, message.channel_id, message.sent) != (0x1e8, 0x1f0, 0) {
        return None;
    }
    match (
        store.owner_state,
        store.lock_offset,
        store.state_offset,
        store.channels,
    ) {
        (0x7b0, 0x10, 0x10, 0x3c50) => Some((
            locate_legacy(s, store, message)?,
            WindowLayout {
                map: 0xaae8,
                ring: 0x178,
                has_more_before: 0x294,
                at_present: 0x295,
                loaded: 0x296,
                readiness: 0x299,
            },
        )),
        (0x7e8, 0x10, 0x10, 0x3af0) => Some((
            locate_current(s, store, message)?,
            WindowLayout {
                map: 0xbe88,
                ring: 0x198,
                has_more_before: 0x2d4,
                at_present: 0x2d5,
                loaded: 0x2d6,
                readiness: 0x2da,
            },
        )),
        _ => None,
    }
}

fn message_map_calls(image: &Image<'_>, lookup: usize) -> Option<(usize, usize)> {
    let (begin, end) = image.function_bounds(lookup)?;
    let code = image.read(begin, end.checked_sub(begin)?)?;
    let lines = x86::disasm(code, begin, usize::MAX);
    let mut calls = lines.iter().filter(|line| line.text.starts_with("call "));
    Some((calls.next()?.target?, calls.next()?.target?))
}

fn locate_legacy(
    s: &ReferenceScan<'_, '_>,
    store: &store::Metadata,
    message: &store::messages::Metadata,
) -> Option<usize> {
    let caller = signed_anchor(
        s,
        b"\x48\x8d\x8f\xe8\xaa\x00\x00\x48\x8d\x54\x24\x20",
        0x3e,
        0xcf,
        "152e33fbb777fc2f18e8b225c1132c3a50b682e43995f53cb324bbd39f40f297",
    )?;
    let lookup = direct_call(s, caller + 0x4a)?;
    if direct_call(s, caller + 0x21)? != store.channel_lookup
        || signed_owner(
            s,
            lookup,
            0x123,
            "13cdab41bbe1921fe29f2114cacf8ce32ad49ab7cd435cc3f7323cbc4fe190ee",
        )? != lookup
    {
        return None;
    }
    if message_map_calls(s, message.lookup)?
        != (
            direct_call(s, lookup + 0x37)?,
            direct_call(s, lookup + 0xa5)?,
        )
    {
        return None;
    }
    // The diagnostic's named projection and the chat Present readiness predicate
    // prove the ring and flags. These two witnesses are inspected as bytes only.
    signed_anchor(
        s,
        b"\x41\x0f\xb6\x83\x95\x02\x00\x00\x48\x89\x85\xe0\x00\x00\x00\x41\x0f\xb6\x83\x96\x02\x00\x00",
        0x543,
        0xe31,
        "918efce3dd2ea17a5912cda7afcc4d9d7f930bea3b786cef73a6eba9e6eecd57",
    )?;
    signed_anchor(
        s,
        b"\x80\xb9\x96\x02\x00\x00\x01\x75\x19\x80\xb9\x99\x02\x00\x00\x00\x75\x10\x80\xb9\x95\x02\x00\x00\x00\x74\x07",
        0x16,
        0x48,
        "45e3292984d6e24cd6c52844ddaeff2eff32d45819b2ff1a0aa5a406d35396e6",
    )?;
    // The Window coverage predicate checks the same readiness bytes before
    // taking the complete older-side branch at has_more_before == 0.
    signed_anchor(
        s,
        b"\x80\xb9\x96\x02\x00\x00\x01\x0f\x85\x27\x02\x00\x00\x48\x89\xcf\x80\xb9\x99\x02\x00\x00\x00\x0f\x85\x17\x02\x00\x00\x48\x89\xd6\x80\xbf\x94\x02\x00\x00\x00\x0f\x84",
        0xb,
        0x249,
        "51194f34e15328dae65dff227b3f0d1e7da63d5814e8d30869f4491060368d70",
    )?;
    Some(lookup)
}

fn locate_current(
    s: &ReferenceScan<'_, '_>,
    store: &store::Metadata,
    message: &store::messages::Metadata,
) -> Option<usize> {
    // Phoenix 2.0.101989 uses the same State and channel key for the cached
    // Channel lookup and the borrowed Window lookup. The Window key is the
    // word immediately before the returned value in the 0x2e8-byte bucket.
    let caller = signed_anchor(
        s,
        b"\x48\x81\xc7\x88\xbe\x00\x00\x48\x8d\x55\x10\x48\x89\xf9",
        0x1e6,
        0xa2b,
        "88630cb255517af695bc53d67692bd478d3968ccb02271af81ff444c8c1d5a7f",
    )?;
    let lookup = direct_call(s, caller + 0x1f4)?;
    if direct_call(s, caller + 0x1a2)? != store.channel_lookup
        || signed_owner(
            s,
            lookup,
            0x10d,
            "6ba84052346a486a9cf7b4bc122f971a49d6f7dd849802903080a555ddd83739",
        )? != lookup
    {
        return None;
    }
    let hash = direct_call(s, lookup + 0x37)?;
    let equal = direct_call(s, lookup + 0xa1)?;
    if message_map_calls(s, message.lookup)? != (hash, equal) {
        return None;
    }

    // The diagnostic projects the same Window's ring, terminal IDs and
    // coverage flags. Present and older coverage both check loaded/readiness.
    let projection = signed_anchor(
        s,
        b"\x41\x0f\xb6\x83\xd5\x02\x00\x00\x48\x89\x85\xe0\x00\x00\x00\x41\x0f\xb6\x83\xd6\x02\x00\x00",
        0x543,
        0xe31,
        "29134741c513b1deb8dd8f8f12df06f0c8ea7a47f5241fa5e066f463b7b588cc",
    )?;
    if direct_call(s, projection + 0x9d)? != store.channel_lookup
        || direct_call(s, projection + 0xd3)? != hash
        || direct_call(s, projection + 0x158)? != equal
    {
        return None;
    }
    signed_anchor(
        s,
        b"\x80\xb9\xd6\x02\x00\x00\x01\x75\x19\x80\xb9\xda\x02\x00\x00\x00\x75\x10\x80\xb9\xd5\x02\x00\x00\x00\x74\x07",
        0x16,
        0x48,
        "6454c6a6fab43ea6c9b4d8c89714589388cdc42d8c749757fab7f60d18d40206",
    )?;
    signed_anchor(
        s,
        b"\x80\xb9\xd6\x02\x00\x00\x01\x0f\x85\x49\x02\x00\x00\x48\x89\xcf\x80\xb9\xda\x02\x00\x00\x00\x0f\x85\x39\x02\x00\x00\x48\x89\xd6\x80\xbf\xd4\x02\x00\x00\x00\x0f\x84",
        0xb,
        0x26b,
        "62199f04b8d1981bb4b339e538e292fba0b4a22945fdfa5fc21a589e08cad139",
    )?;
    Some(lookup)
}

#[cfg(test)]
#[test]
fn terminal_requires_a_valid_nonempty_ring_and_wraps_once() {
    let newest = |cap, head, len| terminal_offset(cap, head, len, Boundary::Newest);
    assert_eq!(newest(7, 0, 1), Some(0));
    assert_eq!(newest(7, 4, 3), Some(6 * SLOT_BYTES));
    assert_eq!(newest(7, 6, 4), Some(2 * SLOT_BYTES));
    assert_eq!(newest(7, 6, 7), Some(5 * SLOT_BYTES));
    assert_eq!(newest(7, 6, 0), None);
    assert_eq!(newest(7, 7, 1), None);
    assert_eq!(newest(7, 0, 8), None);
    assert_eq!(newest(0, 0, 1), None);
    assert_eq!(newest(usize::MAX, usize::MAX - 1, 1), None);
    assert_eq!(
        terminal_offset(7, 6, 4, Boundary::Oldest),
        Some(6 * SLOT_BYTES)
    );
    assert_eq!(terminal_offset(7, 6, 0, Boundary::Oldest), None);
}
