//! Rebuild only a previously drawn synthetic oldest group on a renderer-only redraw.
//! Window/App and message snapshots never outlive a call. A new Workspace observation
//! removes the prior grant before verifying the current primary pane and terminal edge.
use super::{
    Anchor, Boundary, Edge, Group, IndexedItem, PLACEMENTS, PlacementStage, Row, Scope, Side,
    StartingRows, history, message_logger_ui, message_logger_window,
};
use crate::message_logger_rows::{
    MEASURE_LAYOUT, NATIVE, OpeningEvent, extent, oldest_body, opening_event, text_column,
};
use embercord_features::message_logger::MessageKey;
use std::{cell::Cell, ffi::c_void, sync::OnceLock};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    anchor: Anchor,
    item: IndexedItem,
}

thread_local! {
    static DRAWN: Cell<Option<Owner>> = const { Cell::new(None) };
    static RENEWED: Cell<Option<Owner>> = const { Cell::new(None) };
}

pub(in crate::message_logger_rows) fn fixture_requested() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        message_logger_window::requested()
            && !history::requested()
            && crate::context_menu::official::conversation::rendered_fixture_requested()
            && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_GROUP_FIXTURE")
                .is_some_and(|flag| flag == "1")
    })
}

pub(in crate::message_logger_rows) fn drawn(rows: &StartingRows) {
    if !fixture_requested()
        || !text_column::active()
        || rows.group.is_none()
        || !oldest_body::trace_matches(rows.anchor.scope, rows.anchor.row.key)
    {
        return;
    }
    let owner = Owner {
        anchor: rows.anchor,
        item: rows.item,
    };
    if DRAWN.replace(Some(owner)) != Some(owner) {
        RENEWED.set(None);
        opening_event(OpeningEvent::Cancel);
    }
}

// The Show listener is stateless and may outlive its original draw. Request a
// diagnostic refresh only while the traced opening still owns a collapsed group.
pub(in crate::message_logger_rows) fn can_probe_show() -> bool {
    fixture_requested()
        && crate::command_runtime::no_send_guard_status().0
        && DRAWN.get().is_some_and(|owner| {
            current(owner)
                && PLACEMENTS.with_borrow(|state| {
                    state
                        .rows
                        .get(&(owner.item.list, owner.item.key))
                        .is_some_and(|entry| !entry.retained[Side::Before as usize].expanded)
                })
        })
}

fn current(owner: Owner) -> bool {
    let Owner { anchor, item } = owner;
    anchor.view == item.view
        && message_logger_ui::retained_scope_for_current_session() == Some(anchor.scope)
        && oldest_body::trace_matches(anchor.scope, anchor.row.key)
        && extent::still_matches(item, anchor.row)
        && PLACEMENTS.with_borrow(|state| {
            state.scope == Some(anchor.scope)
                && state.rows.get(&(item.list, item.key)).is_some_and(|entry| {
                    entry.anchor == anchor
                        && !entry.invalidate
                        && !entry.retained[Side::Before as usize].keys.is_empty()
                })
        })
}

/// # Safety
/// Called from a current authenticated Workspace render, outside any Store lease.
pub(in crate::message_logger_rows) unsafe fn renew(
    scope: Option<Scope>,
    window: *mut c_void,
    app: *mut c_void,
) {
    RENEWED.set(None);
    let Some(owner) = DRAWN.get() else { return };
    let anchor = owner.anchor;
    if scope != Some(anchor.scope) {
        DRAWN.set(None);
        return;
    }
    if !current(owner) {
        return;
    }
    let Some(native) = NATIVE.get() else { return };
    if unsafe { native.primary.primary_in_render(window, app) } != Some(anchor.row.pane)
        || unsafe {
            message_logger_ui::check_window_edge(
                window,
                app,
                anchor.scope,
                anchor.row.key,
                Boundary::Oldest,
            )
        } != Some(Edge::Terminal)
        || DRAWN.get() != Some(owner)
        || !current(owner)
    {
        return;
    }
    RENEWED.set(Some(owner));
    message_logger_window::placement(Boundary::Oldest, PlacementStage::OpeningRenewed);
}

pub(in crate::message_logger_rows) fn armed() -> bool {
    RENEWED.get().is_some()
}

fn same_segment(
    expected: &[(MessageKey, usize)],
    actual: &[history::RetainedRow],
    expanded: bool,
) -> bool {
    !expected.is_empty()
        && expected
            .iter()
            .copied()
            .eq(actual.iter().map(history::RetainedRow::layout_key))
        && actual.iter().all(|card| card.text.is_some() == expanded)
}

pub(in crate::message_logger_rows) fn redraw(
    row: Row,
) -> Option<crate::native_div_owner::OwnedDiv<'static>> {
    let owner = RENEWED.get()?;
    if owner.anchor.row != row {
        return None;
    }
    let result = rebuild(owner);
    let renderer_only = !crate::message_logger_rows::observing();
    let stage = if result.is_some() {
        if renderer_only {
            message_logger_window::placement(
                Boundary::Oldest,
                PlacementStage::OpeningWithoutRowView,
            );
        }
        PlacementStage::OpeningRebuilt
    } else {
        PlacementStage::OpeningDeclined
    };
    message_logger_window::placement(Boundary::Oldest, stage);
    opening_event(OpeningEvent::Rebuild {
        renderer_only,
        rebuilt: result.is_some(),
    });
    result
}

fn rebuild(owner: Owner) -> Option<crate::native_div_owner::OwnedDiv<'static>> {
    let Owner { anchor, item } = owner;
    if !current(owner)
        || !oldest_body::column_matches(item)
        || MEASURE_LAYOUT
            .get()
            .is_some_and(|layout| layout.item != Some(item))
    {
        return None;
    }
    let slot = (item.list, item.key);
    let (expanded, inline_enabled) = PLACEMENTS.with_borrow(|state| {
        let entry = state.rows.get(&slot)?;
        Some((
            entry.retained[Side::Before as usize].expanded,
            state.inline_enabled,
        ))
    })?;
    let cards = history::boundary_history(
        anchor.scope.account,
        anchor.row.key,
        Boundary::Oldest,
        expanded,
        inline_enabled,
    );
    if !current(owner)
        || !PLACEMENTS.with_borrow(|state| {
            state.rows.get(&slot).is_some_and(|entry| {
                let segment = &entry.retained[Side::Before as usize];
                segment.expanded == expanded && same_segment(&segment.keys, &cards, expanded)
            })
        })
    {
        return None;
    }
    StartingRows {
        anchor,
        item,
        group: Some(Group {
            anchor,
            slot,
            side: Side::Before,
            count: cards.len(),
            expanded,
        }),
        cards,
        revisions: Vec::new(), // The independently authorized text column owns ordinary edits.
        redraw: Cell::new(false),
    }
    .build_children()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(index: u64, expanded: bool) -> history::RetainedRow {
        history::RetainedRow {
            key: MessageKey::new(1, index).unwrap(),
            entry: None,
            sender: None,
            sent_ms: None,
            text: expanded.then(|| "local".to_owned()),
            files: Vec::new(),
            edits: None,
        }
    }

    #[test]
    fn opening_rebuild_requires_current_visibility_and_exact_ordered_history() {
        let mut cards = [card(2, false), card(3, false)];
        let mut keys = cards.each_ref().map(history::RetainedRow::layout_key);
        assert!(same_segment(&keys, &cards, false));
        assert!(!same_segment(&keys, &cards, true));
        assert!(!same_segment(&keys, &cards[..1], false));
        assert!(!same_segment(&[], &[], false));
        cards.swap(0, 1);
        assert!(!same_segment(&keys, &cards, false));
        let shown = [card(2, true), card(3, true)];
        assert!(same_segment(&keys, &shown, true));
        keys[1].1 = 1;
        assert!(!same_segment(&keys, &shown, true));
        keys[1] = (MessageKey::new(4, 3).unwrap(), 0);
        assert!(!same_segment(&keys, &shown, true));
    }
}
