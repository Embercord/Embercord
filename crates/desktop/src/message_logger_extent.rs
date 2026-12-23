//! One-row Mana list measurement invalidation for the retained-deletion trial.
use serde::{Deserialize, Serialize};
use super::{checked_body, history};
use crate::{gpui::RawAnyElement, native_entities::RawEntity, reference_scan::ReferenceScan};
use embercord_features::message_logger::MessageKey;
use phoenix_hook::{image::Image, x86};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    ffi::c_void,
    mem::MaybeUninit,
    num::NonZeroU64,
    sync::{
        OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};

const FLAG: &str = "EMBERCORD_OFFICIAL_MESSAGE_LOGGER_DELETED_INVALIDATE";
const CONSTRUCTOR_CARDS: &str = "EMBERCORD_OFFICIAL_MESSAGE_LOGGER_DELETED_CONSTRUCTOR_CARDS";
const RESERVE_EXTENT: &str = "EMBERCORD_OFFICIAL_MESSAGE_LOGGER_DELETED_RESERVE_EXTENT";
const AUTO_BOUNDS: &str = "EMBERCORD_OFFICIAL_MESSAGE_LOGGER_DELETED_AUTO_BOUNDS";
const LIVE_ROWS: &str = "EMBERCORD_OFFICIAL_MESSAGE_LOGGER_RETAINED_ROWS";
const RECENT_ROW_LIMIT: usize = 32;

type Construct = unsafe extern "C" fn(
    *mut RawAnyElement,
    *const *const u8,
    usize,
    *const RawEntity,
    *mut c_void,
    *mut c_void,
) -> *mut RawAnyElement;
type ItemLocation = unsafe extern "C" fn(*mut [usize; 3], *const u8, usize) -> *mut [usize; 3];
type Invalidate = unsafe extern "C" fn(*const *const u8, u64);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    site: usize,
    construct: usize,
    location: usize,
    invalidate: usize,
    items_offset: usize,
    constructs_cards: bool,
    reserves_extent: bool,
    auto_bounds: bool,
    live_rows: bool,
    live_menu: bool,
    tail_slot: Option<super::tail_slot::Prepared>,
    oldest_body: Option<super::oldest_body::Prepared>,
}

struct Native {
    construct: Construct,
    location: ItemLocation,
    invalidate: Invalidate,
    items_offset: usize,
    constructs_cards: bool,
    reserves_extent: bool,
    auto_bounds: bool,
    live_rows: bool,
    live_menu: bool,
    tail_slot: bool,
}

struct ListLayout {
    owned_list: &'static [u8],
    caller: (usize, &'static str),
    construct_call: usize,
    construct: &'static str,
    location: &'static str,
    set_dirty: &'static [u8],
    setter: &'static str,
    measurements: &'static str,
    items_offset: usize,
}

const LIST_LAYOUTS: [ListLayout; 2] = [
    ListLayout {
        owned_list: b"\x48\x8d\x55\xb8\x48\x89\x02\x4c\x89\x64\x24\x28\x4c\x89\x7c\x24\x20",
        caller: (
            535,
            "43f017a9db9017fc8d622a8f21933bfba541d448fed94170cd6dace6cb5226c3",
        ),
        construct_call: 0x152,
        construct: "4e54bc9dbf89f5b55195e143a2158876e18e59198156036cafa03ae0957d37cb",
        location: "d108d7e524986bf50948ab8af948e42e989e16871cf17106b06831984292518b",
        set_dirty: b"\x48\x8d\x88\x58\x04\x00\x00\x48\x89\xf2\xe8",
        setter: "e58963be21c4f6153ea1c7422d7b395b8779987555ddf5a53109e78bcfaed9fd",
        measurements: "a06ce93e7e33912ac9de16398d3932df8e1a7065b9c4df01960b374b39621ea6",
        items_offset: 0x238,
    },
    // Phoenix 2.0.101989 saves the upgraded Rc separately before borrowing it.
    // The tagged flat/run collection moves by eight bytes, with the same item stride.
    ListLayout {
        owned_list: b"\x48\x8d\x55\xb8\x48\x89\x85\x60\x04\x00\x00\x48\x89\x02\x4c\x89\x64\x24\x28\x4c\x89\x7c\x24\x20",
        caller: (
            584,
            "1baf30aceffee6224d65eb1960e63a2464235a8cd0ed422995ab95a4d3ffe9cc",
        ),
        construct_call: 0x15f,
        construct: "dc027d386fab7723c0f92a7b081ef1ad2af2bf281d499721135b99480a52f806",
        location: "f531dd42f6f7130fb7f0db25008eefa21141aa6bbdce07bf16e745c48451b1a8",
        set_dirty: b"\x48\x8d\x88\x90\x04\x00\x00\x48\x89\xf2\xe8",
        setter: "d113b1a79123a2bb46e0c40620f47b126fac1754b80830390426e3fe97be3821",
        measurements: "3b3cf84e8d7f7f0d9c19b4dd8da4ef38d74ef8f413d3b5834a9006e855c5fe10",
        items_offset: 0x240,
    },
];

#[derive(Clone, Copy)]
struct Anchor {
    account: NonZeroU64,
    workspace: [u32; 2],
    message: MessageKey,
    view: RawEntity,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct IndexedItem {
    pub(super) list: usize,
    pub(super) view: RawEntity,
    pub(super) index: usize,
    pub(super) key: u64,
    neighbors: [Option<(usize, u64)>; 2],
}

struct RecentRows {
    items: VecDeque<IndexedItem>,
    views: VecDeque<(RawEntity, super::Row)>,
}

impl RecentRows {
    fn row(&self, view: RawEntity) -> Option<super::Row> {
        self.views
            .iter()
            .find_map(|&(entity, row)| (entity == view).then_some(row))
    }

    fn neighbors(&self, item: IndexedItem, row: super::Row) -> impl Iterator<Item = MessageKey> {
        item.neighbors
            .into_iter()
            .flatten()
            .filter_map(move |(index, key)| {
                let entry = self.items.iter().find(|entry| {
                    entry.list == item.list && entry.index == index && entry.key == key
                })?;
                let adjacent = self.row(entry.view)?;
                (adjacent.pane == row.pane && adjacent.key.channel() == row.key.channel())
                    .then_some(adjacent.key)
            })
    }

    fn previous(&self, item: IndexedItem, row: super::Row) -> Option<MessageKey> {
        let mut candidates = self
            .neighbors(item, row)
            .filter(|key| key.message() < row.key.message());
        let earlier = candidates.next()?;
        candidates.next().is_none().then_some(earlier)
    }
}

pub(super) fn still_matches(item: IndexedItem, row: super::Row) -> bool {
    RECENT.with_borrow(|recent| recent.items.contains(&item) && recent.row(item.view) == Some(row))
}

static NATIVE: OnceLock<Native> = OnceLock::new();
static STAGES: AtomicU8 = AtomicU8::new(0);
thread_local! {
    // Compare the authenticated entity and map words only. No native owner
    // is borrowed across calls or kept for the queued invalidation.
    static ANCHOR: Cell<Option<Anchor>> = const { Cell::new(None) };
    static PENDING: Cell<bool> = const { Cell::new(false) };
    static RECENT: RefCell<RecentRows> = const { RefCell::new(RecentRows {
        items: VecDeque::new(),
        views: VecDeque::new(),
    }) };
}

pub(super) fn observe_row(
    account: NonZeroU64,
    workspace: [u32; 2],
    message: MessageKey,
    view: RawEntity,
) {
    if NATIVE.get().is_some() {
        ANCHOR.set(Some(Anchor {
            account,
            workspace,
            message,
            view,
        }));
    }
}

pub(super) fn request() {
    if NATIVE.get().is_some() {
        PENDING.set(true);
    }
}

pub(super) fn receipt() -> u8 {
    STAGES.load(Ordering::Acquire)
}

pub(super) fn constructs_cards() -> bool {
    NATIVE.get().is_some_and(|native| native.constructs_cards)
}

pub(super) fn reserves_extent() -> bool {
    NATIVE.get().is_some_and(|native| native.reserves_extent)
}

pub(super) fn auto_bounds() -> bool {
    NATIVE.get().is_some_and(|native| native.auto_bounds)
}

pub(super) fn live_rows() -> bool {
    NATIVE.get().is_some_and(|native| native.live_rows)
}

pub(super) fn live_menu() -> bool {
    NATIVE.get().is_some_and(|native| native.live_menu)
}

pub(super) fn observe_ordered_row(row: super::Row, view: RawEntity) -> Option<MessageKey> {
    RECENT.with_borrow_mut(|recent| {
        let replaced = recent.row(view).is_some_and(|previous| previous != row);
        recent.views.retain(|&(entity, _)| entity != view);
        push_recent(&mut recent.views, (view, row));
        if replaced {
            recent.items.retain(|entry| entry.view != view);
            return None;
        }
        let item = super::MEASURE_LAYOUT
            .get()?
            .item
            .filter(|item| item.view == view)?;
        recent.previous(item, row)
    })
}

pub(super) fn forget_ordered_row(view: RawEntity) {
    RECENT.with_borrow_mut(|recent| {
        recent.views.retain(|&(entity, _)| entity != view);
        recent.items.retain(|item| item.view != view);
    });
}

fn push_recent<T>(entries: &mut VecDeque<T>, value: T) {
    if entries.len() == RECENT_ROW_LIMIT {
        entries.pop_front();
    }
    entries.push_back(value);
}

pub(super) fn finish_bounds() {
    if auto_bounds() {
        if !live_rows() {
            RECENT.with_borrow_mut(|recent| {
                recent.items.clear();
                recent.views.clear();
            });
        }
        mark(64);
    }
}

fn mark(stage: u8) {
    if STAGES.fetch_or(stage, Ordering::AcqRel) & stage == 0 {
        history::receipt_changed();
    }
}

pub(super) fn live_rows_requested() -> bool {
    std::env::var_os(LIVE_ROWS).is_some_and(|value| value == "1")
}

pub(super) fn live_menu_requested() -> bool {
    // The row context menu is the only visible per-record clear action.
    live_rows_requested() || super::requested()
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    row_continuation: usize,
    append_div: usize,
    conversion_call: usize,
    any_identity: usize,
) -> Result<Option<Prepared>, String> {
    let live_rows = live_rows_requested();
    let live_menu = live_menu_requested();
    if live_menu {
        super::live_menu::verify_secondary_button(scan)?;
    }
    let constructs_cards =
        live_rows || std::env::var_os(CONSTRUCTOR_CARDS).is_some_and(|value| value == "1");
    if !constructs_cards && !std::env::var_os(FLAG).is_some_and(|value| value == "1") {
        return Ok(None);
    }
    let tail_slot = if live_rows && super::tail_slot::requested() {
        Some(super::tail_slot::Prepared::prepare(scan, row_continuation)?)
    } else {
        None
    };
    // Both inline edits and oldest-edge cards belong after row decorations.
    let oldest_body = if live_rows {
        Some(super::oldest_body::Prepared::prepare(
            scan,
            append_div,
            conversion_call,
            any_identity,
        )?)
    } else {
        None
    };
    let refused = "Retained row extent owner or invalidator changed";
    let locate = |layout: ListLayout| {
        let hits = scan.find_bytes(layout.owned_list);
        let &[witness] = hits.as_slice() else {
            return None;
        };
        let caller = scan.function_containing(witness)?;
        let body = checked_body(scan, caller, layout.caller.0, layout.caller.1)?;
        let call = at(&body, layout.construct_call)?;
        let construct = call.target?;
        let body = checked_body(scan, construct, 5610, layout.construct)?;
        let location = at(&body, 0x13d)?.target?;
        checked_body(scan, location, 327, layout.location)?;

        // The native setter borrows the same Rc type and dirties only the
        // supplied item. Its first call clears native cached measurements.
        let mut setters = scan
            .find_bytes(layout.set_dirty)
            .into_iter()
            .filter_map(|hit| {
                let entry = scan.function_containing(hit)?;
                checked_body(scan, entry, 107, layout.setter)
            });
        let setter = setters.next()?;
        if setters.next().is_some() {
            return None;
        }
        let measurements = at(&setter, 0x30)?.target?;
        checked_body(scan, measurements, 1306, layout.measurements)?;
        Some((
            call.addr,
            construct,
            location,
            setter.first()?.addr,
            layout.items_offset,
        ))
    };
    let mut layouts = LIST_LAYOUTS.into_iter().filter_map(locate);
    let (site, construct, location, invalidate, items_offset) = layouts.next().ok_or(refused)?;
    if layouts.next().is_some() {
        return Err(refused.into());
    }
    Ok(Some(Prepared {
        site,
        construct,
        location,
        invalidate,
        items_offset,
        constructs_cards,
        reserves_extent: constructs_cards
            && std::env::var_os(RESERVE_EXTENT).is_some_and(|value| value == "1"),
        auto_bounds: live_rows
            || (constructs_cards
                && std::env::var_os(AUTO_BOUNDS).is_some_and(|value| value == "1")),
        live_rows,
        live_menu,
        tail_slot,
        oldest_body,
    }))
}

fn at(body: &[x86::Line], offset: usize) -> Option<&x86::Line> {
    let address = body.first()?.addr.checked_add(offset)?;
    body.iter()
        .find(|line| line.addr == address && line.len == 5 && line.text.starts_with("call "))
}

pub(super) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let refused = "Retained row extent attachment refused";
    if image
        .read(prepared.site, 5)
        .and_then(|code| x86::call_target(image, code, prepared.site))
        != Some((5, prepared.construct))
    {
        return Err(refused.into());
    }
    let tail_slot = if let Some(tail_slot) = prepared.tail_slot {
        tail_slot.attach(image)?;
        true
    } else {
        false
    };
    if let Some(oldest_body) = prepared.oldest_body {
        oldest_body.attach(image)?;
    }
    // SAFETY: prepare validated each signed body and the constructor's native call frame.
    let native = unsafe {
        Native {
            construct: std::mem::transmute::<usize, Construct>(prepared.construct),
            location: std::mem::transmute::<usize, ItemLocation>(prepared.location),
            invalidate: std::mem::transmute::<usize, Invalidate>(prepared.invalidate),
            items_offset: prepared.items_offset,
            constructs_cards: prepared.constructs_cards,
            reserves_extent: prepared.reserves_extent,
            auto_bounds: prepared.auto_bounds,
            live_rows: prepared.live_rows,
            live_menu: prepared.live_menu,
            tail_slot,
        }
    };
    NATIVE.set(native).map_err(|_| refused)?;
    // SAFETY: this is the verified call on the live strong list owner, while startup is suspended.
    if unsafe { image.hook_call(prepared.site, &[], construct_item as *const () as usize) }
        .map_err(|error| error.to_string())?
        != prepared.construct
    {
        return Err(refused.into());
    }
    if prepared.live_rows {
        super::live::latch_grouping();
    }
    mark(1);
    Ok(())
}

unsafe extern "C" fn construct_item(
    out: *mut RawAnyElement,
    owner: *const *const u8,
    index: usize,
    descriptor: *const RawEntity,
    window: *mut c_void,
    app: *mut c_void,
) -> *mut RawAnyElement {
    let native = NATIVE
        .get()
        .expect("List constructor published before attachment");
    let indexed = if native.auto_bounds && super::FIXTURE.get().is_none() {
        std::panic::catch_unwind(|| unsafe {
            capture_indexed_item(native, owner, index, descriptor, window, app)
        })
        .ok()
        .flatten()
    } else {
        None
    };
    let mut live = if native.live_rows {
        indexed.and_then(|(item, matched)| {
            std::panic::catch_unwind(|| unsafe {
                let plan = super::live::plan(item, matched, window, app)?;
                if plan.changed {
                    // Same exact owner and opaque key as the proven fixture invalidation.
                    (native.invalidate)(owner, item.key);
                }
                Some(plan)
            })
            .ok()
            .flatten()
        })
    } else {
        None
    };
    if let Some(starting) = live
        .as_mut()
        .and_then(super::live::Plan::take_starting_rows)
        && super::oldest_body::available()
        && super::MEASURE_LAYOUT
            .get()
            .is_some_and(|layout| layout.item == Some(starting.item))
    {
        super::oldest_body::stage(starting);
    }
    let mut decorate = None;
    if (PENDING.get() || native.constructs_cards)
        && let Some(anchor) = ANCHOR.get()
        && let Some(fixture) = super::FIXTURE.get()
        && anchor.account == fixture.account
        && anchor.workspace == fixture.workspace
        && anchor.message == fixture.later
        && !descriptor.is_null()
        && unsafe { descriptor.read_unaligned() } == anchor.view
    {
        mark(2);
        decorate = std::panic::catch_unwind(|| unsafe {
            if !crate::message_logger_ui::authenticate_row(
                window,
                app,
                anchor.workspace,
                anchor.account,
                anchor.message.channel(),
            ) {
                return None;
            }
            if PENDING.get()
                && let Some(key) = list_item_key(native, owner, index)
            {
                // This constructor's caller has upgraded the same Rc and
                // drops it after return. No active RefCell borrow crosses the
                // setter. The original constructor sees the one dirty key.
                PENDING.set(false);
                (native.invalidate)(owner, key);
                mark(4);
            }
            native.constructs_cards.then_some((anchor, fixture))
        })
        .unwrap_or(None);
    }
    let stock_render_epoch = if live.is_some() && super::tail_measure::requested() {
        super::MEASURE_LAYOUT
            .get()
            .map(|layout| layout.rendered_rows)
    } else {
        None
    };
    let tail_capture = native.tail_slot.then(|| {
        super::tail_slot::Capture::begin(live.as_ref().and_then(super::live::cached_tail))
    });
    let result = unsafe { (native.construct)(out, owner, index, descriptor, window, app) };
    let stock_reservation = tail_capture.and_then(super::tail_slot::Capture::finish);
    if let Some(live) = live
        && result == out
        && !out.is_null()
    {
        let _ = std::panic::catch_unwind(|| unsafe {
            super::live::render(
                live,
                out,
                window,
                app,
                stock_render_epoch,
                stock_reservation,
            )
        });
    }
    if let Some((anchor, fixture)) = decorate
        && result == out
        && !out.is_null()
    {
        mark(8);
        let outcome = std::panic::catch_unwind(|| unsafe {
            if !crate::message_logger_ui::authenticate_row(
                window,
                app,
                anchor.workspace,
                anchor.account,
                anchor.message.channel(),
            ) {
                return super::RenderOutcome::ScopeRejected;
            }
            // The signed constructor returned its complete owned AnyElement.
            // The moved descriptor is no longer available here.
            super::decorate_fixture(out, fixture)
        })
        .unwrap_or(super::RenderOutcome::BuilderRejected);
        if matches!(outcome, super::RenderOutcome::Wrapped) {
            mark(16);
        }
        super::record(outcome);
    }
    result
}

unsafe fn capture_indexed_item(
    native: &Native,
    owner: *const *const u8,
    index: usize,
    descriptor: *const RawEntity,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<(IndexedItem, Option<IndexedRow>)> {
    if descriptor.is_null() || owner.is_null() {
        return None;
    }
    let key = unsafe { list_item_key(native, owner, index) }?;
    // The constructor's caller owns this list during these reads. Retain
    // only opaque equality values from the neighboring native indices.
    let neighbors = [index.checked_sub(1), index.checked_add(1)].map(|slot| {
        let slot = slot?;
        Some((slot, unsafe { list_item_key(native, owner, slot) }?))
    });
    let item = IndexedItem {
        list: unsafe { owner.read_unaligned() } as usize,
        view: unsafe { descriptor.read_unaligned() },
        index,
        key,
        neighbors,
    };
    mark(32);
    if let Some(mut layout) = super::MEASURE_LAYOUT.get()
        && layout.scope.list == item.list
        && layout.scope.index == index
    {
        layout.item = Some(item);
        super::MEASURE_LAYOUT.set(Some(layout));
    }
    let matched = RECENT.with_borrow_mut(|recent| {
        recent.items.retain(|entry| {
            entry.list != item.list || (entry.index != index && entry.view != item.view)
        });
        push_recent(&mut recent.items, item);
        let row = recent.row(item.view)?;
        Some(IndexedRow {
            row,
            earlier: recent.previous(item, row),
            has_later: recent
                .neighbors(item, row)
                .any(|key| key.message() > row.key.message()),
        })
    });
    if let Some(IndexedRow {
        row,
        earlier: Some(earlier),
        ..
    }) = matched
        && crate::message_logger_fixture::boundary_pending()
        && unsafe { super::authorize_automatic_bound(row, item.view, earlier, window, app) }
    {
        mark(128);
    }
    Some((item, matched))
}

pub(super) struct IndexedRow {
    pub(super) row: super::Row,
    pub(super) earlier: Option<MessageKey>,
    pub(super) has_later: bool,
}

unsafe fn list_item_key(native: &Native, owner: *const *const u8, index: usize) -> Option<u64> {
    if owner.is_null() {
        return None;
    }
    let list = unsafe { owner.read_unaligned() };
    if list.is_null() {
        return None;
    }
    let word = |base: *const u8, at| unsafe { base.add(at).cast::<usize>().read_unaligned() };
    if word(list, 0x10) != 0 {
        return None;
    }
    // The selected constructor proves the flat and run forms of this collection.
    let items = unsafe { list.add(native.items_offset) };
    let entry = if word(items, 0) == usize::MAX {
        if index >= word(items, 0x18) {
            return None;
        }
        let flat_items = word(items, 0x10) as *const u8;
        if flat_items.is_null() {
            return None;
        }
        unsafe { flat_items.add(index.checked_mul(16)?) }
    } else {
        if index >= word(items, 0x48) {
            return None;
        }
        let mut result = MaybeUninit::<[usize; 3]>::uninit();
        let out = result.as_mut_ptr();
        if unsafe { (native.location)(out, items, index) } != out {
            return None;
        }
        let [block, run, _] = unsafe { result.assume_init() };
        let blocks = word(items, 8) as *const u8;
        if block >= word(items, 0x10) || blocks.is_null() {
            return None;
        }
        let block = unsafe { blocks.add(block.checked_mul(24)?) };
        let runs = word(block, 8) as *const u8;
        if run >= word(block, 0x10) || runs.is_null() {
            return None;
        }
        unsafe { runs.add(run.checked_mul(24)?) }
    };
    if unsafe { entry.add(0x0e).read() } == 2 {
        return None;
    }
    let key = unsafe { entry.cast::<u64>().read_unaligned() };
    (key != 0).then_some(key)
}
