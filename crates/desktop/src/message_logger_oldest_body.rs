//! Insert opening history and inline edits after Phoenix's row decorations.
use serde::{Deserialize, Serialize};
use super::{MEASURE_LAYOUT, live};
use crate::{
    gpui::{RawAnyElement, RawDiv},
    message_click_diagnostics::selection::menu as stack,
    message_events,
    message_logger_ui::{self, Scope},
    message_logger_window::{self, Boundary, PlacementStage},
    native_entities::{RawContext, RawEntity},
    reference_scan::ReferenceScan,
};
use embercord_features::message_logger::MessageKey;
use phoenix_hook::image::Image;
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    mem::MaybeUninit,
    rc::Rc,
    sync::OnceLock,
};

pub(super) type AppendDiv = unsafe extern "C" fn(*mut u8, *mut u8, *mut u8) -> *mut u8;
type AppendAny = unsafe extern "C" fn(*mut u8, *mut u8, *mut RawAnyElement) -> *mut u8;

struct Native {
    append_div: AppendDiv,
    append_any: AppendAny,
}

static NATIVE: OnceLock<Native> = OnceLock::new();

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    column: Option<super::text_column::Prepared>,
    site: usize,
    append_div: usize,
    append_any: usize,
}

pub(super) use crate::native_layout_read::call_at;

struct BodyJoin {
    witness: &'static [u8],
    caller: (usize, &'static str),
    join_call: usize,
    conversion_call: usize,
    append_any: &'static str,
    append_div: &'static str,
}

const BODY_JOINS: [BodyJoin; 2] = [
    BodyJoin {
        witness: b"\x48\x8d\x8d\xe0\x0f\x00\x00\x4c\x8d\x85\x90\x0f\x00\x00",
        caller: (
            10048,
            "cf37abacee9d4e631890a2b735ebc8551101f9275e012d34da5d8d63829a5856",
        ),
        join_call: 0x253e,
        conversion_call: 0x25f3,
        append_any: "c03b2b7dd67c32e1b7839330958cfd3708f9dc3285f640ca185377b13b928416",
        append_div: "38471b8d1b1b3bf2ca41362deac2b511bc492f869c38bb807fff633e1f8d0331",
    },
    // Phoenix 2.0.101989 appends the stock body from a different stack slot.
    // The AnyElement mover still takes the owned child in R8.
    BodyJoin {
        witness: b"\x48\x8d\x8d\x10\x0d\x00\x00\x4c\x8d\x85\xa0\x0c\x00\x00\x48\x89\xf2",
        caller: (
            10719,
            "07bd2efa4aa9d8fa712ca2af5339ce9aa68041f7188109a4f00bf3685b6b3246",
        ),
        join_call: 0x278a,
        conversion_call: 0x283f,
        append_any: "0234031f3aad911ea780c7a30ce82ea590d9c779e49d72b6405882e234ec69bd",
        append_div: "66460e29f1883eb7ecf1f0ba9eec791f936e1c8d3e292e4d756d7fdf2f2775b3",
    },
];

impl Prepared {
    pub(super) fn prepare(
        s: &ReferenceScan<'_, '_>,
        append_div: usize,
        conversion_call: usize,
        any_identity: usize,
    ) -> Result<Self, String> {
        let error = || "MessageLogger native opening/body join changed".to_owned();
        let locate = |join: BodyJoin| {
            let hits = s.find_bytes(join.witness);
            let [witness] = hits.as_slice() else {
                return None;
            };
            let caller = s.function_containing(*witness)?;
            super::checked_body(s, caller, join.caller.0, join.caller.1)?;
            let site = caller.checked_add(join.join_call)?;
            if witness.checked_add(join.witness.len())? != site
                || caller.checked_add(join.conversion_call)? != conversion_call
            {
                return None;
            }
            let append_any = call_at(s, site)?;
            super::checked_body(s, append_any, 97, join.append_any)?;
            if call_at(s, append_any.checked_add(0x21)?) != Some(any_identity) {
                return None;
            }
            super::checked_body(s, append_div, 101, join.append_div)?;
            Some((caller, site, append_any))
        };
        let mut joins = BODY_JOINS.into_iter().filter_map(locate);
        let (caller, site, append_any) = joins.next().ok_or_else(error)?;
        if joins.next().is_some() {
            return Err(error());
        }
        Ok(Self {
            column: super::text_column::prepare(s, caller, append_div)?,
            site,
            append_div,
            append_any,
        })
    }

    pub(super) fn attach(self, image: &Image<'static>) -> Result<(), String> {
        let refused = "MessageLogger native opening/body insertion refused";
        if call_at(image, self.site) != Some(self.append_any) {
            return Err(refused.into());
        }
        if let Some(column) = self.column {
            column.attach(image)?;
        }
        // SAFETY: the two signed native movers consume the verified Div and
        // AnyElement owners into distinct sret slots with the same Div ABI.
        let native = unsafe {
            Native {
                append_div: std::mem::transmute::<usize, AppendDiv>(self.append_div),
                append_any: std::mem::transmute::<usize, AppendAny>(self.append_any),
            }
        };
        NATIVE.set(native).map_err(|_| refused)?;
        // SAFETY: native execution is suspended during this opt-in attachment.
        // The native callee consumes only RCX, RDX and R8. R9 carries the
        // verified ordinary renderer frame to this same synchronous call.
        if unsafe { image.hook_call(self.site, &[0x49, 0x89, 0xe9], insert as *const () as usize) }
            .map_err(|error| error.to_string())?
            != self.append_any
        {
            return Err(refused.into());
        }
        Ok(())
    }
}

pub(super) fn available() -> bool {
    NATIVE.get().is_some()
}

#[derive(Clone, Copy)]
struct Frame {
    view: RawEntity,
    window: *mut c_void,
    app: *mut c_void,
}

thread_local! {
    static STAGED: RefCell<Option<Rc<live::StartingRows>>> = const { RefCell::new(None) };
    static FRAME: Cell<Option<Frame>> = const { Cell::new(None) };
    static TRACE_TARGET: Cell<Option<(Scope, MessageKey)>> = const { Cell::new(None) };
}

pub(super) fn arm_trace(scope: Scope, key: MessageKey) {
    if stack::oldest_row_armed() || live::opening::fixture_requested() {
        TRACE_TARGET.set(Some((scope, key)));
        if observing_group() && !crate::input::window_probe_attached() {
            let _ = crate::input::reconcile_current_thread();
        }
    }
}

pub(super) fn observing_group() -> bool {
    TRACE_TARGET.get().is_some() && live::opening::fixture_requested()
}

pub(super) fn expire_trace(scope: Option<Scope>) {
    if observing_group()
        && TRACE_TARGET
            .get()
            .is_some_and(|(owner, _)| Some(owner) != scope)
    {
        TRACE_TARGET.set(None);
        let _ = crate::input::reconcile_current_thread();
    }
}

pub(super) fn trace_matches(scope: Scope, key: MessageKey) -> bool {
    TRACE_TARGET.get() == Some((scope, key))
}

pub(super) fn observe_conversion(row: super::Row) {
    if let Some((scope, key)) = TRACE_TARGET.get()
        && row.key == key
        && message_logger_ui::retained_scope() == Some(scope)
        && crate::command_runtime::no_send_guard_status().0
    {
        message_logger_window::placement(Boundary::Oldest, PlacementStage::BodyConversion);
        stack::observe_oldest_row();
    }
}

pub(super) struct MeasureScope(Option<Rc<live::StartingRows>>);

impl MeasureScope {
    pub(super) fn begin() -> Self {
        Self(STAGED.take())
    }
}

impl Drop for MeasureScope {
    fn drop(&mut self) {
        STAGED.replace(self.0.take());
    }
}

pub(super) fn stage(rows: live::StartingRows) {
    if rows.has_opening_cards() {
        message_logger_window::placement(Boundary::Oldest, PlacementStage::BodyStaged);
    }
    STAGED.replace(Some(Rc::new(rows)));
}

fn opening_cards_staged() -> bool {
    STAGED.with_borrow(|staged| staged.as_ref().is_some_and(|rows| rows.has_opening_cards()))
}

pub(super) fn column_matches(item: super::extent::IndexedItem) -> bool {
    FRAME.get().is_none_or(|frame| frame.view == item.view)
        && STAGED.with_borrow(|staged| staged.as_ref().is_none_or(|rows| rows.item == item))
}

pub(super) struct RenderScope(Option<Frame>);

impl Drop for RenderScope {
    fn drop(&mut self) {
        FRAME.set(self.0);
    }
}

/// # Safety
/// From the verified RowView callback, with Window and Context alive until the scope drops.
pub(super) unsafe fn begin_render(window: *mut c_void, context: *mut RawContext) -> RenderScope {
    let frame = if !window.is_null() && !context.is_null() {
        let view = unsafe { (*context).weak };
        let app = unsafe { (*context).app };
        (!app.is_null()
            && (live::inline_enabled()
                || STAGED.with_borrow(|staged| {
                    staged.as_ref().is_some_and(|rows| rows.item.view == view)
                })))
        .then_some(Frame { view, window, app })
    } else {
        None
    };
    if frame.is_some() && opening_cards_staged() {
        message_logger_window::placement(Boundary::Oldest, PlacementStage::BodyFrame);
    }
    RenderScope(FRAME.replace(frame))
}

unsafe extern "C" fn insert(
    out: *mut u8,
    prefix: *mut u8,
    stock_body: *mut RawAnyElement,
    renderer_frame: *const u8,
) -> *mut u8 {
    let native = NATIVE
        .get()
        .expect("native opening/body mover already attached");
    let history = if out.is_null() || prefix.is_null() || stock_body.is_null() {
        None
    } else {
        std::panic::catch_unwind(|| unsafe {
            let opening = opening_cards_staged();
            if super::text_column::active() && (!opening || FRAME.get().is_none()) {
                if !live::opening::armed() {
                    return None;
                }
                let (key, pane) = message_events::row_identity_in_frame(renderer_frame)?;
                return Some((None, live::opening::redraw(super::Row { key, pane })?));
            }
            if opening {
                message_logger_window::placement(
                    Boundary::Oldest,
                    PlacementStage::JoinWithStagedBody,
                );
            }
            let Some(frame) = FRAME.get() else {
                if !super::text_column::active()
                    && live::inline_enabled()
                    && let Some((key, pane)) = message_events::row_identity_in_frame(renderer_frame)
                {
                    let observed = super::Row { key, pane };
                    let staged = STAGED.with_borrow(|staged| staged.as_ref().map(|rows| rows.item));
                    return Some((None, live::redraw_placed_inline(observed, staged)?));
                }
                return None;
            };
            if opening {
                message_logger_window::placement(
                    Boundary::Oldest,
                    PlacementStage::BodyJoinObserved,
                );
            }
            let item = MEASURE_LAYOUT.get().and_then(|layout| layout.item);
            let (key, pane) = message_events::row_identity_in_frame(renderer_frame)?;
            let observed = super::Row { key, pane };
            let rows = STAGED.with_borrow(|staged| {
                let rows = staged.as_ref()?;
                if rows.item.view != frame.view || Some(rows.item) != item || rows.row() != observed
                {
                    return None;
                }
                // Phoenix may discard the first RowView result and render this same
                // item again in the collector. Each output gets its own owned Divs.
                Some(Rc::clone(rows))
            });
            if opening && rows.is_some() {
                message_logger_window::placement(Boundary::Oldest, PlacementStage::BodyMatched);
            }
            let history = match &rows {
                Some(rows) => rows.build(frame.window, frame.app)?,
                None if super::text_column::active() => return None,
                None => live::redraw_inline(frame.view, observed, frame.window, frame.app)?,
            };
            Some((rows, history))
        })
        .ok()
        .flatten()
    };
    let Some((rows, history)) = history else {
        return unsafe { (native.append_any)(out, prefix, stock_body) };
    };
    let mut history = history.into_raw();
    let mut intermediate = MaybeUninit::<RawDiv>::uninit();
    let temporary = intermediate.as_mut_ptr().cast::<u8>();
    // SAFETY: all fallible work completed before moving native inputs. The
    // first call initializes a complete Div and the second consumes it.
    unsafe { (native.append_div)(temporary, prefix, history.as_mut_ptr()) };
    let result = unsafe { (native.append_any)(out, temporary, stock_body) };
    if let Some(rows) = rows.as_ref().filter(|rows| rows.has_opening_cards()) {
        live::opening::drawn(rows);
        message_logger_window::placement(Boundary::Oldest, PlacementStage::Drawn);
    }
    if rows.is_some_and(|rows| rows.take_redraw()) {
        crate::refresh::redraw();
    }
    result
}
