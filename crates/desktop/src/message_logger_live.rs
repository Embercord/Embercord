//! Present session history on authenticated native conversation items.
use super::{
    DeletedAppearance, MeasureLayout, MeasureScope, Row,
    extent::{IndexedItem, IndexedRow},
    gpui, history, input,
};
use crate::{
    gpui::{RawAnyElement, RawDiv, RcFnVtbl},
    message_click_runtime,
    message_logger_click::retained_payload,
    message_logger_ui::{self, Scope},
    message_logger_window::{self, Boundary, Edge, PlacementStage},
    native_entities::RawEntity,
};
use embercord_features::message_logger::{Edit, MessageKey};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    ffi::c_void,
    ptr,
    sync::{
        OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};

type Slot = (usize, u64);

#[path = "message_logger_opening.rs"]
pub(super) mod opening;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Anchor {
    scope: Scope,
    row: Row,
    view: RawEntity,
}

struct Placement {
    anchor: Anchor,
    column: Option<u64>,
    retained: [Segment; 2],
    revisions: Option<(usize, i64)>,
    files: Vec<history::RetainedFile>,
    file_tail: bool,
    height: Option<(MeasureScope, f32)>,
    tail_height: Option<(IndexedItem, MeasureScope, f32)>,
    invalidate: bool,
}

struct Segment {
    keys: Vec<(MessageKey, usize)>,
    expanded: bool,
}

impl Segment {
    fn toggle(&mut self, count: usize, was_expanded: bool) -> bool {
        if count == 0 || count != self.keys.len() || was_expanded != self.expanded {
            return false;
        }
        self.expanded = !self.expanded;
        true
    }
}

#[derive(Clone, Copy)]
#[repr(usize)]
enum Side {
    Before,
    After,
}

struct Placements {
    scope: Option<Scope>,
    inline_enabled: bool,
    // Only authenticated constructors from this Workspace observation. The key
    // keeps a single redraw independent of the total length of the conversation.
    inline_owners: BTreeMap<(MessageKey, Slot), IndexedItem>,
    columns: BTreeMap<u64, Row>,
    next_column: u64,
    rows: BTreeMap<Slot, Placement>,
}

thread_local! {
    static PLACEMENTS: RefCell<Placements> = const { RefCell::new(Placements {
        scope: None,
        inline_enabled: false,
        inline_owners: BTreeMap::new(),
        columns: BTreeMap::new(),
        next_column: 0,
        rows: BTreeMap::new(),
    }) };
}

pub(super) struct Plan {
    anchor: Anchor,
    item: IndexedItem,
    cards: [Vec<history::RetainedRow>; 2],
    revisions: Vec<Edit>,
    files: Vec<history::RetainedFile>,
    file_tail: bool,
    groups: [Option<Group>; 2],
    starts_window: bool,
    pub(super) changed: bool,
}

pub(super) struct StartingRows {
    anchor: Anchor,
    pub(super) item: IndexedItem,
    cards: Vec<history::RetainedRow>,
    revisions: Vec<Edit>,
    group: Option<Group>,
    redraw: Cell<bool>,
}

impl Plan {
    fn has_trailing_children_for_reservation(&self) -> bool {
        self.file_tail || (self.files.is_empty() && !self.cards[Side::After as usize].is_empty())
    }

    pub(super) fn take_starting_rows(&mut self) -> Option<StartingRows> {
        let oldest = std::mem::take(&mut self.starts_window);
        if super::text_column::active() {
            // The column creates its own fresh projection, never above the author.
            self.revisions.clear();
        }
        if !oldest && self.revisions.is_empty() {
            return None;
        }
        // Only the confirmed opening range moves inside the stock list item.
        // Other deleted messages still belong between adjacent list items.
        let (cards, group) = if oldest {
            (
                std::mem::take(&mut self.cards[Side::Before as usize]),
                self.groups[Side::Before as usize].take(),
            )
        } else {
            (Vec::new(), None)
        };
        Some(StartingRows {
            anchor: self.anchor,
            item: self.item,
            cards,
            group,
            revisions: std::mem::take(&mut self.revisions),
            redraw: Cell::new(self.changed),
        })
    }
}

impl StartingRows {
    pub(super) fn has_opening_cards(&self) -> bool {
        !self.cards.is_empty()
    }

    pub(super) fn row(&self) -> Row {
        self.anchor.row
    }

    pub(super) fn take_redraw(&self) -> bool {
        self.redraw.replace(false)
    }

    /// # Safety
    /// The matching typed RowView is synchronously joining its stock body.
    pub(super) unsafe fn build(
        &self,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Option<crate::native_div_owner::OwnedDiv<'static>> {
        if !super::extent::still_matches(self.item, self.anchor.row)
            || message_logger_ui::retained_scope_for_current_session() != Some(self.anchor.scope)
            || (self.has_opening_cards()
                && unsafe { window_edge(self.anchor, Boundary::Oldest, window, app) }
                    != Some(Edge::Terminal))
            || (!self.revisions.is_empty() && !unsafe { authenticate(self.anchor, window, app) })
        {
            return None;
        }
        self.build_children()
    }

    fn build_children(&self) -> Option<crate::native_div_owner::OwnedDiv<'static>> {
        let owner = crate::message_events::current_div_owner()?;
        let gap = if self.has_opening_cards() { 4.0 } else { 0.0 };
        let mut opening = unsafe { owner.from_constructed(gpui::v_stack(gap)?) };
        gpui::style_div(unsafe { opening.as_mut() }, |style| {
            style.length(style.at.size[0], gpui::W_FULL);
            style.length(style.at.padding[0], gpui::gpui_px(8.0));
        });
        if self.has_opening_cards() {
            let appearance = DeletedAppearance::saved();
            for row in deleted_rows(self.group, &self.cards) {
                let child = display_row(owner, self.anchor, appearance, row)?;
                let next = gpui::push_div(opening.into_raw(), child.into_raw());
                opening = unsafe { owner.from_constructed(next) };
            }
            mark(2);
            if let Some(group) = self.group {
                mark_group(if group.expanded { 2 } else { 1 });
            }
            if self.cards.iter().any(|card| !card.files.is_empty()) {
                mark(128);
            }
        }
        append_revisions(owner, opening, self.anchor, &self.revisions)
    }
}

fn append_revisions<'a>(
    owner: &'a crate::native_div_owner::Prepared,
    mut opening: crate::native_div_owner::OwnedDiv<'a>,
    anchor: Anchor,
    revisions: &[Edit],
) -> Option<crate::native_div_owner::OwnedDiv<'a>> {
    for (index, edit) in revisions.iter().enumerate() {
        let target = EditTarget {
            anchor,
            key: anchor.row.key,
            latest: false,
        };
        let child = revision_row(
            owner,
            target,
            index,
            &edit.previous_content,
            edit.timestamp_ms,
            None,
        )?;
        let next = gpui::push_div(opening.into_raw(), child.into_raw());
        opening = unsafe { owner.from_constructed(next) };
    }
    if !revisions.is_empty() {
        mark_inline(if revisions.len() > 1 { 3 } else { 1 });
    }
    Some(opening)
}

pub(super) fn inline_enabled() -> bool {
    history::has_recorded() && PLACEMENTS.with_borrow(|state| state.inline_enabled)
}

/// A row rebuilt without a staged list item needs only its own authenticated
/// text revisions. Never replay a neighboring range or an earlier snapshot.
pub(super) unsafe fn redraw_inline(
    view: RawEntity,
    row: Row,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<crate::native_div_owner::OwnedDiv<'static>> {
    if !inline_enabled() {
        return None;
    }
    let scope = message_logger_ui::retained_scope()?;
    let anchor = Anchor { scope, row, view };
    let revisions = scope.inline_revisions(row.key)?;
    if !unsafe { authenticate(anchor, window, app) } {
        mark_inline(64);
        return None;
    }
    inline_block(anchor, &revisions)
}

/// The ordinary renderer may rebuild a previously authenticated list element without invoking
/// RowView. A matching renderer row alone cannot establish a new presentation.
pub(super) fn redraw_placed_inline(
    row: Row,
    staged: Option<IndexedItem>,
) -> Option<crate::native_div_owner::OwnedDiv<'static>> {
    let (anchor, extent, _) = placed_inline(row, staged)?;
    build_placed_inline(anchor, extent)
}

fn placed_inline(
    row: Row,
    staged: Option<IndexedItem>,
) -> Option<(Anchor, (usize, i64), Option<u64>)> {
    let layout = super::MEASURE_LAYOUT.get();
    let result = PLACEMENTS.with_borrow(|state| {
        let scope = state.scope?;
        if !state.inline_enabled || row.key.channel() != scope.channel {
            return None;
        }
        let slots = (row.key, Slot::default())..=(row.key, (usize::MAX, u64::MAX));
        let mut candidates = state
            .inline_owners
            .range(slots)
            .filter_map(|(&(_, slot), &item)| {
                let entry = state.rows.get(&slot)?;
                if entry.anchor.row != row || entry.anchor.scope != scope || entry.invalidate {
                    return None;
                }
                (slot == (item.list, item.key)
                    && item.view == entry.anchor.view
                    && staged.is_none_or(|active| active == item)
                    && (!super::text_column::active() || super::oldest_body::column_matches(item))
                    && layout.is_none_or(|layout| layout.item == Some(item))
                    && super::extent::still_matches(item, row))
                .then_some((entry.anchor, entry.revisions?, entry.column))
            });
        let result = candidates.next()?;
        candidates.next().is_none().then_some(result)
    })?;
    (message_logger_ui::retained_scope() == Some(result.0.scope)).then_some(result)
}

pub(super) fn column_token(row: Row) -> Option<u64> {
    let (anchor, _, token) = placed_inline(row, None)?;
    anchor.scope.has_inline_revisions(row.key).then_some(token?)
}

pub(super) fn render_column(token: u64) -> Option<crate::native_div_owner::OwnedDiv<'static>> {
    let row = PLACEMENTS.with_borrow(|state| state.columns.get(&token).copied())?;
    let (anchor, extent, current) = placed_inline(row, None)?;
    if current != Some(token) {
        return None;
    }
    build_placed_inline(anchor, extent)
}

fn build_placed_inline(
    anchor: Anchor,
    extent: (usize, i64),
) -> Option<crate::native_div_owner::OwnedDiv<'static>> {
    let revisions = anchor.scope.inline_revisions(anchor.row.key)?;
    if (revisions.len(), revisions.last()?.timestamp_ms) != extent {
        return None;
    }
    mark_inline(16);
    inline_block(anchor, &revisions)
}

fn inline_block(
    anchor: Anchor,
    revisions: &[Edit],
) -> Option<crate::native_div_owner::OwnedDiv<'static>> {
    let owner = crate::message_events::current_div_owner()?;
    let mut opening = unsafe { owner.from_constructed(gpui::v_stack(0.0)?) };
    gpui::style_div(unsafe { opening.as_mut() }, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
        if !super::text_column::active() {
            style.length(style.at.padding[0], gpui::gpui_px(8.0));
        }
    });
    append_revisions(owner, opening, anchor, revisions)
}

#[derive(Clone, Copy)]
pub(super) struct Draw {
    item: IndexedItem,
    reused: bool,
    tail: bool,
}

static STAGES: AtomicU8 = AtomicU8::new(0);
static GROUP_STAGES: AtomicU8 = AtomicU8::new(0);
static INLINE_STAGES: AtomicU8 = AtomicU8::new(0);
static CURRENT_FILE_STAGES: AtomicU8 = AtomicU8::new(0);
static COLLAPSE_DELETED: OnceLock<bool> = OnceLock::new();

fn collapse_deleted_setting(profile: &embercord_core::Profile) -> bool {
    profile
        .plugins
        .get("MessageLogger")
        .and_then(|entry| entry.settings.get("collapseDeleted"))
        .is_some_and(crate::config::source_condition)
}

pub(super) fn latch_grouping() {
    COLLAPSE_DELETED.get_or_init(|| {
        opening::fixture_requested() || collapse_deleted_setting(&crate::config::snapshot())
    });
}

pub(super) fn grouping_enabled() -> bool {
    COLLAPSE_DELETED.get() == Some(&true)
}

fn mark(stage: u8) {
    if STAGES.fetch_or(stage, Ordering::AcqRel) & stage == 0 {
        history::receipt_changed();
    }
}

pub(super) fn receipt() -> u8 {
    STAGES.load(Ordering::Acquire)
}

fn mark_group(stage: u8) {
    if GROUP_STAGES.fetch_or(stage, Ordering::AcqRel) & stage == 0 {
        history::receipt_changed();
    }
}

pub(super) fn group_receipt() -> u8 {
    GROUP_STAGES.load(Ordering::Acquire)
}

fn mark_inline(stage: u8) {
    if INLINE_STAGES.fetch_or(stage, Ordering::AcqRel) & stage == 0 {
        history::receipt_changed();
    }
}

pub(super) fn inline_receipt() -> u8 {
    INLINE_STAGES.load(Ordering::Acquire)
}

fn mark_current_file(stage: u8) {
    if CURRENT_FILE_STAGES.fetch_or(stage, Ordering::AcqRel) & stage == 0 {
        history::receipt_changed();
    }
}

pub(super) fn current_file_receipt() -> u8 {
    CURRENT_FILE_STAGES.load(Ordering::Acquire)
}

pub(super) fn scope_changed(scope: Option<Scope>, primary: impl FnOnce() -> Option<RawEntity>) {
    let inline_enabled = scope.is_some()
        && !crate::message_logger_edited_marker::fixture_hides_inline_edits()
        && history::inline_edits_enabled(&crate::config::snapshot());
    // A hover may re-render a cached element without a new list constructor.
    // Re-check the current primary-pane owner from this very Workspace render,
    // before borrowing the placement table. No window or object pointer escapes.
    let renew = inline_enabled
        && super::text_column::active()
        && PLACEMENTS.with_borrow(|state| state.scope == scope && !state.columns.is_empty());
    let primary = renew.then(primary).flatten();
    PLACEMENTS.with_borrow_mut(|state| {
        state.inline_enabled = inline_enabled;
        if state.scope != scope {
            state.scope = scope;
            state.rows.clear();
        }
        let Some(pane) = primary else {
            state.inline_owners.clear();
            state.columns.clear();
            return;
        };
        let Placements {
            inline_owners,
            rows,
            columns,
            ..
        } = state;
        inline_owners.retain(|&(key, slot), item| {
            let Some(entry) = rows.get(&slot) else {
                return false;
            };
            let anchor = entry.anchor;
            let Some(token) = entry.column else {
                return false;
            };
            let ok = Some(anchor.scope) == scope
                && anchor.row.pane == pane
                && anchor.row.key == key
                && anchor.view == item.view
                && !entry.invalidate
                && entry.revisions.is_some()
                && columns.get(&token) == Some(&anchor.row)
                && super::extent::still_matches(*item, anchor.row)
                && anchor.scope.has_inline_revisions(key);
            if !ok {
                columns.remove(&token);
            } else {
                super::text_column::renewed();
            }
            ok
        });
    });
}

unsafe fn authenticate(anchor: Anchor, window: *mut c_void, app: *mut c_void) -> bool {
    let Some(native) = super::NATIVE.get() else {
        return false;
    };
    unsafe {
        native.primary.matches(window, app, &anchor.row.pane)
            && message_logger_ui::authenticate_row(
                window,
                app,
                anchor.scope.workspace,
                anchor.scope.account,
                anchor.scope.channel,
            )
    }
}

unsafe fn window_edge(
    anchor: Anchor,
    boundary: Boundary,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<Edge> {
    let native = super::NATIVE.get()?;
    if !unsafe { native.primary.matches(window, app, &anchor.row.pane) } {
        return None;
    }
    unsafe {
        message_logger_ui::check_window_edge(window, app, anchor.scope, anchor.row.key, boundary)
    }
}

unsafe fn edge_history(
    anchor: Anchor,
    boundary: Boundary,
    show_text: bool,
    show_revisions: bool,
    window: *mut c_void,
    app: *mut c_void,
) -> Vec<history::RetainedRow> {
    let account = anchor.scope.account;
    let key = anchor.row.key;
    if history::has_boundary_history(account, key, boundary) {
        match unsafe { window_edge(anchor, boundary, window, app) } {
            Some(Edge::Terminal) => {
                return history::boundary_history(
                    account,
                    key,
                    boundary,
                    show_text,
                    show_revisions,
                );
            }
            Some(Edge::Truncated) => {
                message_logger_window::placement(boundary, PlacementStage::Truncated)
            }
            _ => {}
        }
    }
    Vec::new()
}

pub(super) unsafe fn plan(
    item: IndexedItem,
    matched: Option<IndexedRow>,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<Plan> {
    let scope = message_logger_ui::retained_scope()?;
    let slot = (item.list, item.key);
    let (existing, inline_enabled) = PLACEMENTS.with_borrow_mut(|state| {
        let existing = state.rows.get(&slot).map(|row| {
            (
                row.anchor,
                row.retained.each_ref().map(|segment| segment.expanded),
                row.revisions,
                !row.files.is_empty(),
            )
        });
        if let Some((previous, _, Some(_), _)) = existing {
            state.inline_owners.remove(&(previous.row.key, slot));
            if let Some(token) = state.rows.get(&slot).and_then(|row| row.column) {
                state.columns.remove(&token);
            }
        }
        (existing, state.inline_enabled)
    });
    let grouping = grouping_enabled();
    let (anchor, earlier, current, may_be_newest) = if let Some(IndexedRow {
        row,
        earlier,
        has_later,
    }) = matched
        && row.key.channel() == scope.channel
    {
        let anchor = Anchor {
            scope,
            row,
            view: item.view,
        };
        (anchor, earlier, true, !has_later)
    } else {
        let (anchor, _, _, _) = existing
            .filter(|(anchor, _, _, _)| anchor.scope == scope && anchor.view == item.view)?;
        (anchor, None, false, false)
    };
    let expanded = existing
        .filter(|(previous, _, _, _)| grouping && *previous == anchor)
        .map_or([false; 2], |(_, expanded, _, _)| expanded);
    let history::RowHistory {
        retained: mut before,
        revisions,
        files,
    } = history::row_history(
        scope.account,
        anchor.row.key,
        earlier,
        !grouping || expanded[Side::Before as usize],
        current,
        inline_enabled,
    );
    let compare_edges = current
        && message_click_runtime::official_logger_window_available()
        && history::has_recorded();
    let mut starts_window = false;
    if compare_edges && earlier.is_none() {
        before = unsafe {
            edge_history(
                anchor,
                Boundary::Oldest,
                !grouping || expanded[Side::Before as usize],
                inline_enabled,
                window,
                app,
            )
        };
        starts_window = !before.is_empty();
    }
    let after = if compare_edges && may_be_newest {
        unsafe {
            edge_history(
                anchor,
                Boundary::Newest,
                !grouping || expanded[Side::After as usize],
                inline_enabled,
                window,
                app,
            )
        }
    } else {
        Vec::new()
    };
    let cards = [before, after];
    // The host may cache the composed height for any item, including one
    // between two live neighbors. Files belong to this message itself.
    // Only a group of later deleted messages needs a terminal edge proof.
    let file_tail = current
        && !files.is_empty()
        && cards[Side::After as usize].is_empty()
        && super::tail_slot::available()
        && super::extent::still_matches(item, anchor.row);
    let has_cards = cards.iter().any(|segment| !segment.is_empty());
    if (!has_cards && revisions.is_empty() && files.is_empty() && existing.is_none())
        || !unsafe { authenticate(anchor, window, app) }
    {
        return None;
    }

    let revision_extent = revisions
        .last()
        .map(|edit| (revisions.len(), edit.timestamp_ms));
    let inline_owner = current
        && revision_extent.is_some()
        && super::extent::still_matches(item, anchor.row)
        && message_logger_ui::retained_scope_for_current_session() == Some(scope);
    let changed = PLACEMENTS.with_borrow_mut(|state| {
        let mut column = None;
        if inline_owner && state.scope == Some(scope) && state.inline_enabled {
            state.inline_owners.insert((anchor.row.key, slot), item);
            if super::text_column::active() {
                // Use an opaque, stable child identity across redraws. Recycled slots,
                // new sessions and changed revision ranges require fresh identities.
                column = state
                    .rows
                    .get(&slot)
                    .filter(|old| old.anchor == anchor && old.revisions == revision_extent)
                    .and_then(|old| old.column)
                    .or_else(|| {
                        state.next_column = state.next_column.checked_add(1)?;
                        Some(state.next_column)
                    });
                if let Some(token) = column {
                    state.columns.insert(token, anchor.row);
                }
            }
        }
        if !has_cards && revision_extent.is_none() && files.is_empty() {
            return state.rows.remove(&slot).is_some();
        }
        if let Some(cached) = state.rows.get_mut(&slot)
            && cached.anchor == anchor
            && cached.revisions == revision_extent
            && cached.files == files
            && cached.file_tail == file_tail
            && cached.retained.iter().zip(&cards).all(|(segment, cards)| {
                segment
                    .keys
                    .iter()
                    .copied()
                    .eq(cards.iter().map(history::RetainedRow::layout_key))
            })
        {
            cached.column = column;
            return std::mem::take(&mut cached.invalidate);
        }
        state.rows.insert(
            slot,
            Placement {
                anchor,
                column,
                retained: std::array::from_fn(|side| Segment {
                    keys: cards[side]
                        .iter()
                        .map(history::RetainedRow::layout_key)
                        .collect(),
                    expanded: expanded[side] && !cards[side].is_empty(),
                }),
                revisions: revision_extent,
                files: files.clone(),
                file_tail,
                height: None,
                tail_height: None,
                invalidate: false,
            },
        );
        true
    });
    if changed && has_cards {
        mark(1);
    }
    if changed && revision_extent.is_none() && existing.is_some_and(|(_, _, old, _)| old.is_some())
    {
        mark_inline(8);
    }
    if changed
        && current
        && files.is_empty()
        && existing.is_some_and(|(_, _, _, had_files)| had_files)
    {
        mark_current_file(2);
    }
    let groups = [Side::Before, Side::After].map(|side| {
        let index = side as usize;
        (grouping && !cards[index].is_empty()).then_some(Group {
            anchor,
            slot,
            side,
            count: cards[index].len(),
            expanded: expanded[index],
        })
    });
    Some(Plan {
        anchor,
        item,
        cards,
        revisions,
        files,
        file_tail,
        groups,
        starts_window,
        changed,
    })
}

pub(super) fn cached_tail(plan: &Plan) -> Option<super::tail_slot::Expected> {
    if plan.changed || !plan.has_trailing_children_for_reservation() {
        return None;
    }
    let layout = super::MEASURE_LAYOUT.get()?;
    if layout.item != Some(plan.item) {
        return None;
    }
    PLACEMENTS.with_borrow(|state| {
        let entry = state.rows.get(&(plan.item.list, plan.item.key))?;
        let (item, scope, height) = entry.tail_height?;
        (item == plan.item && scope == layout.scope && entry.anchor == plan.anchor).then_some(
            super::tail_slot::Expected {
                view: plan.item.view,
                height,
            },
        )
    })
}

fn stock_slot() -> Option<crate::native_div_owner::OwnedDiv<'static>> {
    let owner = crate::message_events::current_div_owner()?;
    let mut slot = unsafe { owner.from_constructed(gpui::v_stack(0.0)?) };
    let mut clipped = false;
    gpui::style_div(unsafe { slot.as_mut() }, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
        style.length(style.at.min_size[1], gpui::gpui_px(0.0));
        clipped = crate::native_controls::clip_vertical(style);
    });
    clipped.then_some(slot)
}

pub(super) unsafe fn render(
    mut plan: Plan,
    out: *mut RawAnyElement,
    window: *mut c_void,
    app: *mut c_void,
    stock_render_epoch: Option<u32>,
    stock_reservation: Option<f32>,
) {
    let after = Side::After as usize;
    let before = Side::Before as usize;
    let natural_height = !plan.files.is_empty() || !plan.cards[after].is_empty();
    if plan.file_tail && !super::extent::still_matches(plan.item, plan.anchor.row) {
        return;
    }
    if !plan.cards[after].is_empty()
        && (!super::extent::still_matches(plan.item, plan.anchor.row)
            || unsafe { window_edge(plan.anchor, Boundary::Newest, window, app) }
                != Some(Edge::Terminal))
    {
        plan.cards[after].clear();
        plan.groups[after] = None;
    }
    let has_cards = plan.cards.iter().any(|segment| !segment.is_empty());
    if (!has_cards && plan.files.is_empty())
        || message_logger_ui::retained_scope_for_current_session() != Some(plan.anchor.scope)
        || !unsafe { authenticate(plan.anchor, window, app) }
    {
        return;
    }
    let slot = (plan.item.list, plan.item.key);
    let mut layout = super::MEASURE_LAYOUT.get().filter(|layout| {
        layout.scope.list == plan.item.list && layout.scope.index == plan.item.index
    });
    let tail = plan.has_trailing_children_for_reservation() && super::tail_slot::available();
    // The measured total can be identical even when the boundary between
    // the stock item and history moves. Use the same child tree, clipping
    // and flex rules on both passes. Only a verified cached pass fixes the
    // outer height. A fresh pass must keep its intrinsic height.
    let stock = tail.then(stock_slot).flatten();
    let reserved_stock = stock.is_some() && stock_reservation.is_some();
    // Let GPUI measure trailing children with the original element. A cached
    // full item height can leave the native row claiming the appended space.
    let height = if reserved_stock {
        stock_reservation
    } else {
        layout.filter(|_| !natural_height).and_then(|layout| {
            let entry =
                PLACEMENTS.with_borrow(|state| state.rows.get(&slot).and_then(|row| row.height));
            entry.and_then(|(scope, measured)| (scope == layout.scope).then_some(measured))
        })
    };
    let appearance = if has_cards {
        DeletedAppearance::saved()
    } else {
        DeletedAppearance::Unhighlighted
    };
    let rows = deleted_rows(plan.groups[before], &plan.cards[before]);
    let trailing = deleted_rows(plan.groups[after], &plan.cards[after]);
    let synthetic_still = !plan.files.is_empty()
        && crate::message_logger_fixture::has_still_fixture(plan.anchor.scope, plan.anchor.row.key);
    let drawn = unsafe {
        super::assemble_message(
            out,
            rows,
            &plan.files,
            synthetic_still,
            trailing,
            stock,
            height,
            |owner, row| display_row(owner, plan.anchor, appearance, row),
        )
    };
    if drawn {
        if has_cards {
            mark(2);
            if plan
                .cards
                .iter()
                .flatten()
                .any(|card| !card.files.is_empty())
            {
                mark(128);
            }
            if height.is_some() {
                mark(4);
            }
        }
        for group in plan.groups.into_iter().flatten() {
            mark_group(if group.expanded { 2 } else { 1 });
        }
        if !plan.cards[after].is_empty() {
            message_logger_window::placement(Boundary::Newest, PlacementStage::Drawn);
        }
        if (plan.file_tail || !plan.cards[after].is_empty()) && super::tail_measure::requested() {
            if let Some(layout) = layout
                .as_mut()
                .filter(|layout| layout.item == Some(plan.item))
            {
                let row = (plan.anchor.view, plan.anchor.row.key);
                layout.trailing_probe = Some(super::tail_measure::Draw {
                    view: row.0,
                    key: row.1,
                    children: usize::from(!plan.files.is_empty())
                        + usize::from(plan.groups[after].is_some())
                        + plan.cards[after]
                            .iter()
                            .filter(|card| card.text.is_some())
                            .count(),
                    invalidated: plan.changed,
                    reserved_stock,
                    rendered_in_constructor: layout.rendered_view == Some(row)
                        && stock_render_epoch.is_some_and(|epoch| layout.rendered_rows > epoch),
                });
                super::MEASURE_LAYOUT.set(Some(*layout));
            } else {
                super::tail_measure::outside_collector();
            }
        }
        if !plan.files.is_empty() {
            mark_current_file(1);
        }
        if let Some(ref mut layout) = layout
            && (!natural_height || tail)
        {
            layout.live = Some(Draw {
                item: plan.item,
                reused: height.is_some(),
                tail,
            });
            super::MEASURE_LAYOUT.set(Some(*layout));
        }
    }
}

#[derive(Clone, Copy)]
struct Group {
    anchor: Anchor,
    slot: Slot,
    side: Side,
    count: usize,
    expanded: bool,
}

fn deleted_rows(
    group: Option<Group>,
    cards: &[history::RetainedRow],
) -> impl Iterator<Item = DisplayRow<'_>> {
    group.into_iter().map(DisplayRow::Group).chain(
        cards
            .iter()
            .filter(|card| card.text.is_some())
            .map(DisplayRow::Record),
    )
}

enum DisplayRow<'a> {
    Group(Group),
    Record(&'a history::RetainedRow),
}

fn display_row<'a>(
    owner: &'a crate::native_div_owner::Prepared,
    anchor: Anchor,
    appearance: DeletedAppearance,
    row: DisplayRow<'_>,
) -> Option<crate::native_div_owner::OwnedDiv<'a>> {
    match row {
        DisplayRow::Group(group) => group_button(owner, group),
        DisplayRow::Record(record) => {
            let key = record.key;
            super::deleted_card(
                owner,
                record.sender.as_deref(),
                record.sent_ms,
                record.text.as_deref()?,
                &record.files,
                record
                    .edits
                    .as_ref()
                    .map(|edits| DeletedVersions { anchor, key, edits }),
                if super::live_menu::highlighted(key) {
                    appearance
                } else {
                    DeletedAppearance::Unhighlighted
                },
                super::live_menu::Record {
                    scope: anchor.scope,
                    key,
                    entry: record.entry?,
                },
            )
        }
    }
}

pub(super) struct DeletedVersions<'a> {
    anchor: Anchor,
    key: MessageKey,
    edits: &'a history::RetainedEdits,
}

impl DeletedVersions<'_> {
    pub(super) fn append<'a>(
        self,
        owner: &'a crate::native_div_owner::Prepared,
        mut card: crate::native_div_owner::OwnedDiv<'a>,
        text: &str,
        appearance: DeletedAppearance,
    ) -> Option<crate::native_div_owner::OwnedDiv<'a>> {
        let prior = &self.edits.prior;
        // The current version keeps its marker even with Inline Edits disabled.
        let versions = prior
            .iter()
            .map(|edit| (edit.previous_content.as_str(), edit.timestamp_ms))
            .chain(std::iter::once((text, self.edits.latest_ms)));
        for (index, (content, time)) in versions.enumerate() {
            let target = EditTarget {
                anchor: self.anchor,
                key: self.key,
                latest: index == prior.len(),
            };
            let line = revision_row(owner, target, index, content, time, Some(appearance))?;
            card =
                unsafe { owner.from_constructed(gpui::push_div(card.into_raw(), line.into_raw())) };
        }
        Some(card)
    }
}

#[derive(Clone, Copy)]
struct EditTarget {
    anchor: Anchor,
    key: MessageKey,
    latest: bool,
}

static OPEN_REVISION: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<EditTarget>(),
    align: align_of::<EditTarget>(),
    call_once: open_revision as *const c_void,
    call_mut: open_revision as *const c_void,
    call: open_revision as *const c_void,
    extra: ptr::null(),
};

fn revision_row<'a>(
    owner: &'a crate::native_div_owner::Prepared,
    target: EditTarget,
    index: usize,
    text: &str,
    timestamp_ms: i64,
    deleted: Option<DeletedAppearance>,
) -> Option<crate::native_div_owner::OwnedDiv<'a>> {
    const MUTED_TEXT: [f32; 4] = [0.62, 0.06, 0.66, 1.0];
    const MUTED_DANGER: [f32; 4] = [0.0, 0.54, 0.49, 1.0];
    const MUTED_MARKER: [f32; 4] = [0.62, 0.05, 0.54, 1.0];
    let mut row = unsafe { owner.from_constructed(gpui::h_row(5.0, false)?) };
    gpui::style_div(unsafe { row.as_mut() }, |style| {
        if deleted.is_some() || super::text_column::active() {
            style.length(style.at.size[0], gpui::W_FULL);
        } else {
            super::message_column(style);
        }
        crate::native_controls::wrap_row(style);
    });
    let danger = matches!(deleted, Some(DeletedAppearance::RedText));
    if !text.is_empty() {
        let view = super::spoilers::View::Inline {
            index,
            latest: target.latest,
            deleted: deleted.is_some(),
        };
        let content = super::spoilers::body(
            owner,
            target.anchor.scope,
            target.key,
            view,
            text,
            |style| {
                if target.latest {
                    if let Some(appearance) = deleted {
                        appearance.style_text(style);
                    }
                } else {
                    style.hsla(
                        style.at.text_color,
                        if danger { MUTED_DANGER } else { MUTED_TEXT },
                    );
                }
            },
        );
        row =
            unsafe { owner.from_constructed(gpui::push_div(row.into_raw(), content?.into_raw())) };
    }
    let mut marker = unsafe { owner.from_constructed(gpui::raw_div()?) };
    let id = format!("embercord-inline-edit-{}-{index}", target.key.message());
    if !unsafe { input::bind_mouse_down_stateless(marker.as_mut(), &super::ISOLATE) }
        || !bind_retained_click(unsafe { marker.as_mut() }, &id, &OPEN_REVISION, target)
    {
        return None;
    }
    let mut label = gpui::label("(edited)", 11.0)?;
    gpui::style_div(&mut label, |style| {
        if danger && target.latest {
            DeletedAppearance::RedText.style_text(style);
        } else {
            style.hsla(
                style.at.text_color,
                if danger { MUTED_DANGER } else { MUTED_MARKER },
            )
        }
    });
    let timestamp = message_logger_ui::timestamp(timestamp_ms);
    // The parent owns the unique click ID. The child borrows one static tooltip
    // ID and the native tooltip owns the displayed local time.
    if let Some(mut tip) =
        unsafe { crate::composer_ui::tooltip_div("ml-inline-edit-time", &timestamp, &mut label) }
    {
        if !gpui::push_any(unsafe { marker.as_mut() }, &mut tip) {
            return None;
        }
    } else {
        marker = unsafe { owner.from_constructed(gpui::push_div(marker.into_raw(), label)) };
    }
    let row = gpui::push_div(row.into_raw(), marker.into_raw());
    Some(unsafe { owner.from_constructed(row) })
}

unsafe extern "C" fn open_revision(
    data: *const EditTarget,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| unsafe {
        let EditTarget {
            anchor,
            key,
            latest,
        } = data.read();
        if input::completed_click(event).is_some()
            && (latest || inline_enabled())
            && authenticate(anchor, window, app)
            && message_logger_ui::retained_scope_for_current_session() == Some(anchor.scope)
            && message_logger_ui::request_open(
                anchor.scope,
                key,
                if key == anchor.row.key {
                    history::HistorySource::OrdinaryMarker
                } else {
                    history::HistorySource::RetainedMarker
                },
            )
        {
            input::stop_propagation(app);
            mark_inline(4);
        }
    });
}

static GROUP: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Group>(),
    align: align_of::<Group>(),
    call_once: toggle_group as *const c_void,
    call_mut: toggle_group as *const c_void,
    call: toggle_group as *const c_void,
    extra: ptr::null(),
};

static GROUP_BUTTON: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Group>(),
    align: align_of::<Group>(),
    call_once: activate_group_button as *const c_void,
    call_mut: activate_group_button as *const c_void,
    call: activate_group_button as *const c_void,
    extra: ptr::null(),
};

fn group_button(
    owner: &crate::native_div_owner::Prepared,
    group: Group,
) -> Option<crate::native_div_owner::OwnedDiv<'_>> {
    let noun = if group.count == 1 {
        "message"
    } else {
        "messages"
    };
    let action = if group.expanded { "Hide" } else { "Show" };
    let label = format!("{action} {} deleted {noun}", group.count);
    let mut row = unsafe { owner.from_constructed(gpui::h_row(8.0, false)?) };
    gpui::style_div(unsafe { row.as_mut() }, |style| {
        style.lengths(&style.at.padding, gpui::gpui_px(8.0));
        super::message_column(style);
        style.lengths(&style.at.corner_radii, gpui::gpui_px(5.0));
        style.solid_background([0.63, 0.1, 0.55, 0.16]);
    });
    let id = format!(
        "embercord-retained-group-{}-{}",
        group.anchor.row.key.message(),
        group.side as usize,
    );
    // Keep the full row clickable. The host Button supplies its own focus and
    // activation semantics, so a keyboard event never needs mouse decoding.
    let button = unsafe {
        gpui::build_raw_button_payload_state(
            &format!("{id}-toggle"),
            &label,
            gpui::BtnVariant::Secondary,
            gpui::BtnSize::Small,
            &GROUP_BUTTON,
            || retained_payload(group),
            false,
        )?
    };
    let mut row = unsafe { owner.from_constructed(gpui::push_raw_button(row.into_raw(), button)) };
    if traced_show(group) {
        super::observe_show(unsafe { row.as_mut() });
    }
    if !unsafe { input::bind_mouse_down_stateless(row.as_mut(), &super::ISOLATE) }
        || !bind_retained_click(unsafe { row.as_mut() }, &id, &GROUP, group)
    {
        return None;
    }
    Some(row)
}

fn traced_show(group: Group) -> bool {
    matches!(group.side, Side::Before)
        && !group.expanded
        && super::oldest_body::observing_group()
        && super::oldest_body::trace_matches(group.anchor.scope, group.anchor.row.key)
}

unsafe extern "C" fn toggle_group(
    data: *const Group,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| unsafe {
        if input::completed_click(event).is_some() && apply_group(data.read(), window, app) {
            input::stop_propagation(app);
        }
    });
}

unsafe extern "C" fn activate_group_button(
    data: *const Group,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| unsafe {
        if apply_group(data.read(), window, app) {
            mark_group(8);
        }
    });
}

unsafe fn apply_group(group: Group, window: *mut c_void, app: *mut c_void) -> bool {
    if !unsafe { authenticate(group.anchor, window, app) }
        || message_logger_ui::retained_scope_for_current_session() != Some(group.anchor.scope)
    {
        return false;
    }
    let changed = PLACEMENTS.with_borrow_mut(|state| {
        let Some(entry) = state.rows.get_mut(&group.slot) else {
            return false;
        };
        if entry.anchor != group.anchor
            || !entry.retained[group.side as usize].toggle(group.count, group.expanded)
        {
            return false;
        }
        entry.height = None;
        entry.tail_height = None;
        entry.invalidate = true;
        true
    });
    if changed {
        if traced_show(group) {
            super::opening_completed();
        }
        mark_group(4);
        crate::refresh::redraw();
    }
    changed
}

pub(super) fn remember_height(layout: MeasureLayout, measured: f64) {
    let Some(draw) = layout.live else {
        return;
    };
    if draw.reused {
        return;
    }
    let height = (measured.is_finite() && measured > 0.0 && measured <= f64::from(f32::MAX))
        .then_some(measured as f32);
    PLACEMENTS.with_borrow_mut(|state| {
        if let Some(entry) = state.rows.get_mut(&(draw.item.list, draw.item.key))
            && entry.anchor.view == draw.item.view
            && layout.rendered_view == Some((draw.item.view, entry.anchor.row.key))
        {
            if draw.tail && layout.item == Some(draw.item) {
                entry.tail_height = height.map(|height| (draw.item, layout.scope, height));
            } else if !draw.tail {
                entry.height = height.map(|height| (layout.scope, height));
            }
        }
    });
}

use super::live_menu::Record;

static SHORTCUT: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Record>(),
    align: align_of::<Record>(),
    call_once: shortcut as *const c_void,
    call_mut: shortcut as *const c_void,
    call: shortcut as *const c_void,
    extra: ptr::null(),
};

pub(super) fn invalidate_hover(old: Option<Record>, next: Option<Record>) {
    PLACEMENTS.with_borrow_mut(|state| {
        for entry in state.rows.values_mut() {
            if [old, next].into_iter().flatten().any(|row| {
                entry.anchor.scope == row.scope
                    && entry
                        .retained
                        .iter()
                        .any(|segment| segment.keys.iter().any(|(key, _)| *key == row.key))
            }) {
                entry.invalidate = true;
            }
        }
    });
}

fn retained_menu_available() -> bool {
    super::extent::live_menu() && input::owned_mouse_down_available() && crate::modal::available()
}

pub(super) fn bind_card(card: &mut RawDiv, row: Record) -> bool {
    if retained_menu_available() {
        super::live_menu::bind(card, row)
    } else {
        unsafe { input::bind_mouse_down_stateless(card, &super::ISOLATE) }
    }
}

pub(super) fn with_shortcut<'a>(
    owner: &'a crate::native_div_owner::Prepared,
    card: crate::native_div_owner::OwnedDiv<'a>,
    row: Record,
) -> Option<crate::native_div_owner::OwnedDiv<'a>> {
    use crate::message_click_diagnostics::{Stage, record};
    if !message_click_runtime::available() {
        return Some(card);
    }
    if retained_menu_available() {
        let mut card = card;
        if super::gesture::bind(unsafe { card.as_mut() }, row) {
            record(Stage::RetainedBound);
        } else {
            record(Stage::RetainedBindingFailed);
        }
        return Some(card);
    }
    // A stable outer GPUI element owns the completed click. The inner
    // visual tree may be replaced on hover and has its own secondary press.
    // Keep its menu accessible even if a click listener cannot be installed.
    let mut surface = unsafe { owner.from_constructed(gpui::v_stack(0.0)?) };
    gpui::style_div(unsafe { surface.as_mut() }, |s| {
        s.length(s.at.size[0], gpui::W_FULL);
    });
    let id = format!("embercord-retained-shortcut-{}", row.key.message());
    if !bind_retained_click(unsafe { surface.as_mut() }, &id, &SHORTCUT, row) {
        record(Stage::RetainedBindingFailed);
        return Some(card);
    }
    record(Stage::RetainedBound);
    let joined = gpui::push_div(surface.into_raw(), card.into_raw());
    Some(unsafe { owner.from_constructed(joined) })
}

pub(super) use crate::message_logger_click::bind_retained_click;

#[test]
fn imported_grouping_predicate_matches_source_truthiness() {
    use serde_json::json;

    let mut profile = embercord_core::Profile::default();
    assert!(!collapse_deleted_setting(&profile));
    for (value, enabled) in [
        (json!(null), false),
        (json!(0), false),
        (json!(1), true),
        (json!(true), true),
        (json!(false), false),
    ] {
        let backup = serde_json::to_vec(&json!({
            "settings": {"plugins": {"MessageLogger": {
                "enabled": true,
                "collapseDeleted": value,
            }}},
            "quickCss": "",
        }))
        .unwrap();
        embercord_core::import_vencord_bytes(&backup, &mut profile).unwrap();
        assert_eq!(collapse_deleted_setting(&profile), enabled);
    }
}

#[test]
fn group_activation_is_once_per_presented_state() {
    let mut segment = Segment {
        keys: vec![],
        expanded: false,
    };
    assert!(!segment.toggle(0, false));
    segment.keys.push((MessageKey::new(1, 2).unwrap(), 1));
    assert!(!segment.toggle(2, false));
    assert!(segment.toggle(1, false));
    assert!(!segment.toggle(1, false));
    assert!(segment.expanded);
    assert!(segment.toggle(1, true));
    assert!(!segment.expanded);
}

unsafe extern "C" fn shortcut(
    data: *const Record,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| unsafe {
        use crate::message_click_diagnostics::{Stage, record};
        record(Stage::RetainedClickEntered);
        if crate::modal::has_open_panel() {
            record(Stage::RetainedClickBlocked);
            return;
        }
        if input::completed_click(event).is_none() {
            record(Stage::RetainedClickInvalid);
            return;
        }
        complete_shortcut(data.read(), window, app);
    });
}

/// # Safety
/// Only a native completed click or paired primary release may call this
/// with its live UI borrows. Revalidate permission before changing history.
pub(super) unsafe fn complete_shortcut(row: Record, window: *mut c_void, app: *mut c_void) {
    unsafe {
        mark(16);
        if !crate::message_click_runtime::retained_delete_requested() {
            return;
        }
        mark(32);
        if !message_logger_ui::apply_retained_shortcut(window, app, row.scope, row.key, row.entry) {
            return;
        }
        input::prevent_default(window);
        input::stop_propagation(app);
        // Commit the visible removal in the same UI dispatch. A platform
        // repaint on its own can leave a cached Workspace until another input.
        crate::modal::notify_owner(window, app, row.scope.workspace);
        mark(64);
    }
}
