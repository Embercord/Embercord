//! The ordinary message contribution list with actions scoped to a retained record.
use super::{ReferenceScan, gpui, history, input};
use crate::passive_icons as icons;
use crate::{
    context_menu::{self, Contribution},
    gpui::{RawDiv, RcFnVtbl, W_FULL, gpui_px},
    message_logger_ui::{self, Scope},
    modal, refresh,
};
use embercord_features::message_logger::MessageKey;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    ffi::c_void,
    ptr,
    sync::atomic::{AtomicU8, Ordering},
};

const WIDTH: f32 = 228.0;
const ROW: f32 = 36.0;
const INSET: f32 = 7.0;
const DIVIDER: f32 = 9.0;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Record {
    pub(super) scope: Scope,
    pub(super) key: MessageKey,
    pub(super) entry: history::MenuEntry,
}

impl Record {
    fn is_current(self, scope: Option<Scope>) -> bool {
        scope == Some(self.scope) && self.scope.retained_entry(self.key) == Some(self.entry)
    }

    fn text(self) -> Option<String> {
        (message_logger_ui::retained_scope() == Some(self.scope)).then_some(())?;
        self.scope.retained_menu_text(self.key, self.entry)
    }
}

#[derive(Clone, Copy)]
struct Request {
    record: Record,
    client: isize,
    origin: [f32; 2],
}

// A secondary press and the Workspace render that consumes it can be in
// different windows, even on the same thread, account and conversation.
fn same_client(client: isize, foreground: Option<(isize, [f32; 2])>) -> Option<[f32; 2]> {
    let (active, size) = foreground?;
    (active == client).then_some(size)
}

#[derive(Clone, Copy)]
struct Menu {
    id: u64,
    record: Record,
    client: isize,
    origin: [f32; 2],
    copies: usize,
    count: usize,
}

thread_local! {
    static REQUEST: Cell<Option<Request>> = const { Cell::new(None) };
    static MENU: Cell<Option<Menu>> = const { Cell::new(None) };
    static ITEMS: RefCell<Vec<Contribution>> = const { RefCell::new(Vec::new()) };
    static HOT: Cell<Option<Item>> = const { Cell::new(None) };
    static POINTER: Cell<MenuPointer> = const { Cell::new(MenuPointer::empty()) };
    static SCOPE: Cell<Option<Scope>> = const { Cell::new(None) };
    static HOVER: Cell<Option<Record>> = const { Cell::new(None) };
    static MUTED_HIGHLIGHTS: RefCell<BTreeSet<MessageKey>> = const { RefCell::new(BTreeSet::new()) };
}

static STAGES: AtomicU8 = AtomicU8::new(0);

fn mark(stage: u8) {
    if STAGES.fetch_or(stage, Ordering::AcqRel) & stage == 0 {
        history::receipt_changed();
    }
}

pub(super) fn receipt() -> u8 {
    STAGES.load(Ordering::Acquire)
}

pub(super) fn verify_secondary_button(scan: &ReferenceScan<'_, '_>) -> Result<(), String> {
    input::secondary_button(scan)
        .ok_or_else(|| "retained menu's native secondary button changed".into())
}

pub(super) fn highlighted(key: MessageKey) -> bool {
    MUTED_HIGHLIGHTS.with_borrow(|keys| !keys.contains(&key))
}

pub(super) fn cleared(key: MessageKey) {
    if HOVER.get().is_some_and(|row| row.key == key) {
        HOVER.set(None);
    }
    MUTED_HIGHLIGHTS.with_borrow_mut(|keys| keys.remove(&key));
}

pub(super) fn observe(scope: Option<Scope>) {
    if SCOPE.replace(scope) != scope {
        super::gesture::cancel();
        PAINT.set(None);
        MOVED.set(false);
        HOVER.set(None);
        MUTED_HIGHLIGHTS.with_borrow_mut(BTreeSet::clear);
    }
    if let Some(menu) = MENU.get()
        && modal::active_id() == Some(menu.id)
        && !menu.record.is_current(scope)
    {
        modal::close();
    }
    let Some(request) = REQUEST.take() else {
        return;
    };
    if modal::has_open_panel() || !modal::available() || !request.record.is_current(scope) {
        return;
    }
    let client = request.client;
    let Some(size) = same_client(client, input::foreground_client_size()) else {
        return;
    };
    let Some(items) = actions(request.record) else {
        return;
    };
    let count = items.len();
    let copies = items
        .iter()
        .take_while(|item| matches!(item.presentation().0, "copy-text" | "copy-message-id"))
        .count();
    let Some(origin) = placement(request.origin, size, count) else {
        return;
    };
    ITEMS.set(items);
    let id = modal::open_popup(origin, WIDTH, render, closed, navigate);
    POINTER.set(MenuPointer::at(request.origin));
    MENU.set(Some(Menu {
        id,
        record: request.record,
        client,
        origin,
        count,
        copies,
    }));
    input::reconcile_current_thread();
    mark(2);
}

fn closed() {
    MENU.set(None);
    HOT.set(None);
    POINTER.set(MenuPointer::empty());
    ITEMS.with_borrow_mut(Vec::clear);
    input::reconcile_current_thread();
}

static PRESS: RcFnVtbl = RcFnVtbl {
    drop_in_place: discard as *const c_void,
    size: size_of::<Record>(),
    align: align_of::<Record>(),
    call_once: press as *const c_void,
    call_mut: press as *const c_void,
    call: press as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn discard(_: *mut Record) {}

static MOVE: RcFnVtbl = RcFnVtbl {
    drop_in_place: discard as *const c_void,
    size: size_of::<Record>(),
    align: align_of::<Record>(),
    call_once: motion as *const c_void,
    call_mut: motion as *const c_void,
    call: motion as *const c_void,
    extra: ptr::null(),
};

pub(super) fn hovered(row: Record) -> bool {
    HOVER.get() == Some(row) || MENU.get().is_some_and(|menu| menu.record == row)
}

fn track(row: Record, inside: bool) -> bool {
    if SCOPE.get() != Some(row.scope) {
        return false;
    }
    if inside {
        HOVER.replace(Some(row)) != Some(row)
    } else if HOVER.get() == Some(row) {
        HOVER.set(None);
        true
    } else {
        false
    }
}

// Painted hitboxes can be the only hover observation on a cached list.
// Combine siblings within a frame. A paint triggered by the highlight
// itself must never schedule its inverse without a new pointer event.
#[derive(Clone, Copy, Default)]
struct Sample {
    epoch: u64,
    hot: Option<Record>,
    saw_previous: bool,
    ambiguous: bool,
}
impl Sample {
    fn add(&mut self, row: Record, inside: bool, old: Option<Record>) {
        self.saw_previous |= old == Some(row);
        if inside {
            self.ambiguous |= self.hot.is_some_and(|other| other != row);
            self.hot = Some(row);
        }
    }
    fn resolve(self, previous: Option<Record>) -> Option<Record> {
        if self.ambiguous || (self.hot.is_none() && !self.saw_previous) {
            previous
        } else {
            self.hot
        }
    }
}

thread_local! {
    static PAINT: Cell<Option<Sample>>=const{ Cell::new(None) };
    static MOVED: Cell<bool>=const{ Cell::new(false) };
}

fn changed(previous: Option<Record>, next: Option<Record>) {
    super::live::invalidate_hover(previous, next);
    mark(32);
    refresh::redraw();
}

pub(crate) fn pointer_changed(left: bool) {
    if SCOPE.get().is_none() || MENU.get().is_some() {
        return;
    }
    if left {
        MOVED.set(false);
        super::gesture::cancel();
        if let Some(old) = HOVER.take() {
            changed(Some(old), None);
        }
    } else {
        MOVED.set(true);
    }
}

pub(super) unsafe fn paint(
    interactivity: *mut u8,
    hitbox: *const u8,
    window: *mut c_void,
    app: *mut c_void,
) {
    if !MOVED.get() || window.is_null() || app.is_null() || hitbox.is_null() {
        return;
    }
    // SAFETY: the current pre-drain draw owns the Box and hitbox. Only
    // this card handler's typed data can supply a candidate.
    let Ok(Some(row)) = (unsafe {
        input::owned_mouse_phase_payload::<Record>(
            interactivity as usize,
            super::still_image::MOTION,
            &MOVE,
        )
    }) else {
        return;
    };
    if SCOPE.get() != Some(row.scope) {
        return;
    }
    let Some(epoch) = crate::composer_lifecycle::mounted::current_frame(window, app) else {
        return;
    };
    let mut sample = PAINT.get().filter(|s| s.epoch == epoch).unwrap_or(Sample {
        epoch,
        ..Sample::default()
    });
    sample.add(
        row,
        unsafe { input::mouse_hitbox_hovered(hitbox.cast(), window) },
        HOVER.get(),
    );
    PAINT.set(Some(sample));
}

pub(crate) fn finish_hover(epoch: u64) {
    let Some(sample) = PAINT.take().filter(|s| s.epoch == epoch) else {
        return;
    };
    if !MOVED.replace(false) || MENU.get().is_some() {
        return;
    }
    let old = HOVER.get();
    let next = sample.resolve(old);
    if next != old && next.is_none_or(|row| row.is_current(SCOPE.get())) {
        HOVER.set(next);
        changed(old, next);
    }
}

unsafe extern "C" fn motion(
    payload: *const Record,
    _: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    _: *mut c_void,
) {
    if phase != 1 || payload.is_null() || hitbox.is_null() || window.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| unsafe {
        let inside = input::mouse_hitbox_hovered(hitbox, window);
        super::gesture::moved(payload.read(), inside);
        let old = HOVER.get();
        if MENU.get().is_none() && track(payload.read(), inside) {
            MOVED.set(false);
            changed(old, HOVER.get());
        }
    });
}

pub(super) fn bind(card: &mut RawDiv, row: Record) -> bool {
    // SAFETY: prepare verified the same move vector as the image preview.
    // Each listener owns its own scalar copy. No host object survives dispatch.
    unsafe {
        input::bind_mouse_down_owned(card, &PRESS, row)
            && input::bind_mouse_phase_owned(card, super::still_image::MOTION, &MOVE, row)
    }
}

#[cfg(test)]
fn check_hover(a: Record, b: Record) {
    let scope = a.scope;
    SCOPE.set(Some(scope));
    let mut sample = Sample::default();
    sample.add(b, false, Some(a));
    assert!(sample.resolve(Some(a)) == Some(a));
    sample.add(a, false, Some(a));
    assert!(sample.resolve(Some(a)).is_none());
    sample.add(b, true, Some(a));
    assert!(sample.resolve(Some(a)) == Some(b));
    sample.add(a, true, Some(a));
    assert!(sample.resolve(Some(a)) == Some(a));
    assert!(track(a, true));
    assert!(!track(a, true));
    assert!(track(b, true));
    assert!(!track(b, true));
    assert!(!track(a, false));
    assert!(hovered(b));
    assert!(track(b, false));
    assert!(!hovered(b));
    assert!(track(a, true));
    cleared(a.key);
    assert!(!hovered(a));
    observe(Some(Scope::for_marker_test(scope.channel, 2)));
    assert!(!track(a, true));
    observe(None);
}

unsafe extern "C" fn press(
    payload: *const Record,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    app: *mut c_void,
) {
    if phase != 1 || payload.is_null() || hitbox.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| unsafe {
        if modal::has_open_panel() || !input::mouse_hitbox_hovered(hitbox, window) {
            return;
        }
        let Some(down) = input::mouse_down(event) else {
            return;
        };
        if down.primary {
            if crate::message_click_runtime::available()
                && let Some(point) = input::primary_press_position(event)
            {
                crate::message_click_runtime::observe_retained_press();
                super::gesture::down(payload.read(), point, window.cast_mut());
            }
            return;
        }
        super::gesture::cancel();
        input::stop_propagation(app);
        let Some([x, y]) = input::secondary_press_position(event) else {
            return;
        };
        let Some((client, _)) = input::foreground_client_size() else {
            return;
        };
        // The retained card is a sibling of the real message. Its menu must
        // not give that unrelated row the default secondary-click focus.
        input::prevent_default(window.cast_mut());
        REQUEST.set(Some(Request {
            record: payload.read(),
            client,
            origin: [x, y],
        }));
        mark(1);
        refresh::redraw();
    });
}

fn placement([x, y]: [f32; 2], [width, height]: [f32; 2], count: usize) -> Option<[f32; 2]> {
    let menu_height = INSET * 2.0 + ROW * count as f32 + DIVIDER;
    if count == 0 || width < WIDTH || height < menu_height {
        return None;
    }
    let left = if x + WIDTH > width { x - WIDTH } else { x };
    let top = if y + menu_height > height {
        y - menu_height
    } else {
        y
    };
    Some([
        left.clamp(0.0, width - WIDTH),
        top.clamp(0.0, height - menu_height),
    ])
}

fn copy_items(record: Record, text: &str) -> Vec<Contribution> {
    let mut items = Vec::new();
    if !text.is_empty() && !text.contains('\0') {
        items.push(Contribution::action_static(
            "copy-text",
            "Copy Text",
            move |_, _| {
                if let Some(body) = record.text() {
                    crate::link_actions::copy(&body);
                }
            },
        ));
    }
    items.push(Contribution::action_static(
        "copy-message-id",
        "Copy Message ID",
        move |_, _| {
            if record.is_current(message_logger_ui::retained_scope()) {
                crate::link_actions::copy(&record.key.message().to_string());
            }
        },
    ));
    items
}

fn actions(record: Record) -> Option<Vec<Contribution>> {
    let text = record.text()?;
    let mut items = copy_items(record, &text);
    let additional = context_menu::retained_actions(
        record.key.channel().get(),
        record.key.message().get(),
        &text,
    );
    items.extend(additional);
    record
        .is_current(message_logger_ui::retained_scope())
        .then_some(items)
}

pub(super) fn toggle_highlight(scope: Scope, key: MessageKey) {
    if Some(scope) != message_logger_ui::retained_scope() || scope.retained_entry(key).is_none() {
        return;
    }
    MUTED_HIGHLIGHTS.with_borrow_mut(|keys| {
        if !keys.remove(&key) {
            keys.insert(key);
        }
    });
    super::tail_measure::after_toggle();
    mark(16);
    refresh::redraw();
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Item {
    menu: u64,
    index: usize,
}

static ACTION: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Item>(),
    align: align_of::<Item>(),
    call_once: action as *const c_void,
    call_mut: action as *const c_void,
    call: action as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn action(
    payload: *const Item,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if payload.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let item = unsafe { payload.read() };
        if unsafe { input::completed_click(event) }.is_some() {
            activate(item, window, app);
        }
    });
}

fn active_menu(id: u64) -> Option<Menu> {
    let menu = MENU.get()?;
    if menu.id != id || modal::active_id() != Some(id) {
        return None;
    }
    same_client(menu.client, input::foreground_client_size())?;
    menu.record
        .is_current(message_logger_ui::retained_scope())
        .then_some(menu)
}

fn activate(item: Item, window: *mut c_void, app: *mut c_void) {
    let Some(menu) = active_menu(item.menu).filter(|menu| item.index < menu.count) else {
        return;
    };
    // Move the contribution out before closing. A handler can open a different panel.
    let Some(action) = ITEMS.take().into_iter().nth(item.index) else {
        return;
    };
    modal::close();
    // Closing restores focus and drops the remaining actions. Recheck the
    // target before dispatch, including actions which captured a link.
    if same_client(menu.client, input::foreground_client_size()).is_none() {
        return;
    }
    dispatch(menu.record, action, window, app);
}

fn dispatch(record: Record, action: Contribution, window: *mut c_void, app: *mut c_void) {
    if !record.is_current(message_logger_ui::retained_scope()) {
        return;
    }
    if action.presentation().0 == "ml-remove-history" {
        mark(8);
    }
    action.activate(window, app);
}

fn selection(id: u64, count: usize, current: Option<Item>, key: modal::PopupKey) -> Option<Item> {
    if count == 0 {
        return None;
    }
    let current = current.filter(|item| item.menu == id && item.index < count);
    let index = match key {
        modal::PopupKey::Up => current.map_or(count - 1, |item| {
            item.index.checked_sub(1).unwrap_or(count - 1)
        }),
        modal::PopupKey::Down => current.map_or(0, |item| (item.index + 1) % count),
        modal::PopupKey::Confirm => return current,
    };
    Some(Item { menu: id, index })
}

fn navigate(id: u64, key: modal::PopupKey, window: *mut c_void, app: *mut c_void) {
    let Some(menu) = active_menu(id) else {
        return;
    };
    let Some(item) = selection(id, menu.count, HOT.get(), key) else {
        return;
    };
    if matches!(key, modal::PopupKey::Confirm) {
        mark(128);
        activate(item, window, app);
    } else {
        POINTER.set(POINTER.get().keyboard());
        if HOT.replace(Some(item)) != Some(item) {
            mark(64);
            refresh::redraw();
        }
    }
}

#[test]
fn retained_popup_rechecks_the_pressed_window_before_placement_and_delivery() {
    let size = [800.0, 600.0];
    assert_eq!(same_client(7, Some((7, size))), Some(size));
    assert_eq!(same_client(7, Some((8, size))), None);
    assert_eq!(same_client(7, None), None);
    let resized = [600.0, 480.0];
    assert_eq!(same_client(7, Some((7, resized))), Some(resized));
}

#[test]
fn menu_navigation_wraps_and_never_confirms_an_absent_or_replaced_item() {
    use modal::PopupKey::*;
    let choose = |now, key| selection(7, 4, now, key);
    let first = choose(None, Down).unwrap();
    let last = choose(None, Up).unwrap();
    assert_eq!((first.index, last.index), (0, 3));
    assert!(choose(Some(last), Down) == Some(first));
    assert!(choose(Some(first), Up) == Some(last));
    let middle = choose(Some(first), Down);
    assert_eq!(middle.unwrap().index, 1);
    assert!(choose(middle, Confirm) == middle);
    assert!(choose(None, Confirm).is_none());
    assert!(selection(8, 4, Some(first), Confirm).is_none());
    assert!(selection(7, 3, Some(last), Confirm).is_none());
    assert!(selection(7, 0, None, Down).is_none());
}

pub(crate) fn menu_open() -> bool {
    MENU.get().is_some()
}

fn row_at([x, y]: [f32; 2], copies: usize, count: usize) -> Option<usize> {
    if !(INSET..WIDTH - INSET).contains(&x) || !y.is_finite() || y < INSET {
        return None;
    }
    let mut y = y - INSET;
    let divider = copies as f32 * ROW;
    if y >= divider {
        if y < divider + DIVIDER {
            return None;
        }
        y -= DIVIDER;
    }
    let index = (y / ROW) as usize;
    (index < count).then_some(index)
}

// A redraw can generate another move at exactly the old pointer location.
// Keep keyboard selection until the pointer actually travels. The initial
// press position comes from GPUI, so allow for client-pixel rounding.
#[derive(Clone, Copy)]
struct MenuPointer {
    last: Option<[f32; 2]>,
    keys: bool,
}

impl MenuPointer {
    const fn empty() -> Self {
        Self {
            last: None,
            keys: false,
        }
    }
    fn at(point: [f32; 2]) -> Self {
        Self {
            last: Some(point),
            keys: false,
        }
    }
    fn keyboard(self) -> Self {
        Self { keys: true, ..self }
    }
    fn moved(&mut self, point: Option<[f32; 2]>) -> bool {
        if self.keys {
            let Some([x, y]) = point else {
                return false;
            };
            if self
                .last
                .is_some_and(|[px, py]| (px - x).abs() < 1.0 && (py - y).abs() < 1.0)
            {
                return false;
            }
        }
        self.keys = false;
        if point.is_some() {
            self.last = point;
        }
        true
    }
}

#[test]
fn menu_keyboard_selection_survives_stationary_motion_and_returns_to_real_hover() {
    let press = [555.25, 562.25];
    let mut pointer = MenuPointer::at(press).keyboard();
    assert!(!pointer.moved(None));
    assert!(!pointer.moved(Some([555.0, 562.0])));
    let toggle = [660.0, 500.0];
    assert!(pointer.moved(Some(toggle)));
    pointer = pointer.keyboard();
    assert!(!pointer.moved(Some(toggle)));
    assert!(!pointer.moved(None));
    assert!(!pointer.moved(Some(toggle)));
    assert!(pointer.moved(Some([660.0, 536.0])));
    assert!(pointer.moved(None));
}

pub(crate) fn menu_motion(window: isize, point: Option<[f32; 2]>) {
    let Some(menu) = MENU.get() else { return };
    if menu.client != window || modal::active_id() != Some(menu.id) {
        return;
    }
    let mut pointer = POINTER.get();
    if !pointer.moved(point) {
        return;
    }
    POINTER.set(pointer);
    let next = point
        .and_then(|[x, y]| {
            row_at(
                [x - menu.origin[0], y - menu.origin[1]],
                menu.copies,
                menu.count,
            )
        })
        .map(|index| Item {
            menu: menu.id,
            index,
        });
    if HOT.replace(next) != next {
        refresh::redraw();
    }
}

#[test]
fn hover_excludes_popup_padding_and_separator_with_or_without_copy_text() {
    for copies in [1, 2] {
        let divider = INSET + ROW * copies as f32;
        let at = |x, y| row_at([x, y], copies, copies + 2);
        assert_eq!(at(18.0, INSET - 1.0), None);
        assert_eq!(at(18.0, INSET), Some(0));
        assert_eq!(at(18.0, divider - 0.1), Some(copies - 1));
        assert_eq!(at(18.0, divider + 4.0), None);
        assert_eq!(at(18.0, divider + DIVIDER), Some(copies));
        assert_eq!(at(18.0, divider + DIVIDER + ROW * 2.0), None);
        assert_eq!(at(WIDTH - 1.0, INSET + 4.0), None);
    }
}

// Stock construction consumes a live Message. Use the same contributions and
// native interactive Divs here, never the menu callback of a neighboring row.
fn render(_: *mut c_void, _: *mut c_void) -> Option<RawDiv> {
    let menu = active_menu(MENU.get()?.id)?;
    let owner = crate::message_events::current_div_owner()?;
    let card = gpui::card(0.0, 6.0, 10.0, 0.26)?;
    let mut card = unsafe { owner.from_constructed(card) };
    gpui::style_div(unsafe { card.as_mut() }, |s| {
        s.solid_background([0.67, 0.05, 0.073, 1.0]);
    });
    ITEMS.with_borrow(|items| {
        let mut plugin_section = false;
        for (index, action) in items.iter().enumerate() {
            let (id, label, danger) = action.presentation();
            if !plugin_section && !matches!(id, "copy-text" | "copy-message-id") {
                plugin_section = true;
                let mut inset = unsafe { owner.from_constructed(gpui::v_stack(0.0)?) };
                gpui::style_div(unsafe { inset.as_mut() }, |s| {
                    s.lengths(&s.at.padding, gpui_px(4.0));
                });
                let mut divider = gpui::raw_div()?;
                gpui::style_div(&mut divider, |s| {
                    s.length(s.at.size[1], gpui_px(1.0));
                    s.solid_background([0.0, 0.0, 1.0, 0.13]);
                });
                let inset = gpui::push_div(inset.into_raw(), divider);
                card = unsafe { owner.from_constructed(gpui::push_div(card.into_raw(), inset)) };
            }
            let item = Item {
                menu: menu.id,
                index,
            };
            let hot = HOT.get() == Some(item);
            let mut row = unsafe { owner.from_constructed(gpui::h_row(8.0, false)?) };
            gpui::style_div(unsafe { row.as_mut() }, |s| {
                s.length(s.at.size[0], W_FULL);
                s.length(s.at.size[1], gpui_px(ROW));
                s.length(s.at.padding[3], gpui_px(10.0));
                s.lengths(&s.at.corner_radii, gpui_px(5.0));
                if hot {
                    s.solid_background(if danger {
                        [0.0, 0.82, 0.58, 0.17]
                    } else {
                        [0.0, 0.0, 1.0, 0.085]
                    });
                }
            });
            if crate::native_ready_image::available()
                && let Some(pixels) = icons::pixels(id)
                && let Some(div) = gpui::raw_div()
            {
                let mut icon = unsafe { owner.from_constructed(div) };
                gpui::style_div(unsafe { icon.as_mut() }, |s| {
                    s.lengths(&s.at.size, gpui_px(20.0))
                });
                if unsafe { crate::native_ready_image::append_pixels(icon.as_mut(), 20, pixels) } {
                    row = unsafe {
                        owner.from_constructed(gpui::push_div(row.into_raw(), icon.into_raw()))
                    };
                }
            }
            let mut text = gpui::label(label, 14.0)?;
            gpui::style_div(&mut text, |s| {
                s.font_weight(500.0);
                s.hsla(
                    s.at.text_color,
                    if danger {
                        [0.0, 0.93, 0.70, 1.0]
                    } else {
                        [0.62, 0.08, 0.91, 1.0]
                    },
                );
            });
            row = unsafe { owner.from_constructed(gpui::push_div(row.into_raw(), text)) };
            if !super::live::bind_retained_click(unsafe { row.as_mut() }, id, &ACTION, item) {
                return None;
            }
            card =
                unsafe { owner.from_constructed(gpui::push_div(card.into_raw(), row.into_raw())) };
        }
        mark(4);
        Some(card.into_raw())
    })
}

#[cfg(test)]
pub(crate) fn verify_retained_actions(scope: Scope, session: history::Session) {
    use std::rc::Rc;
    let key = |n| MessageKey::new(scope.channel.get(), n).unwrap();
    let keys = [key(3), key(5), key(7)];
    let rows = || {
        let captured = history::retained_fixture_between(scope.account, key(1), key(9), keys);
        assert_eq!(captured.len(), 3);
        keys.map(|key| {
            let (_, _, _, entry) = captured.iter().find(|row| row.1 == key).unwrap();
            Record {
                scope,
                key,
                entry: *entry,
            }
        })
    };
    assert!(history::seed_deleted_fixture(scope.account, keys));
    let [a, b, c] = rows();
    check_hover(a, b);
    check_copy_options(b);
    let offered = actions(b).unwrap();
    assert_eq!(
        offered
            .iter()
            .map(|item| item.presentation().0)
            .collect::<Vec<_>>(),
        [
            "copy-text",
            "copy-message-id",
            "ml-toggle-style",
            "ml-remove-history"
        ]
    );
    // Replace the middle record with identical content and ownership. Only
    // its history lifetime distinguishes it from the one on the cached card.
    let original = b.text().unwrap();
    let grant = |row: Record| history::shortcut(session, scope.workspace, row.key, row.entry);
    assert!(grant(b).is_some());
    assert!(history::clear_from_menu(session, b.key, b.entry));
    assert!(actions(b).is_none());
    assert!(history::seed_deleted_fixture(
        scope.account,
        [key(2), b.key, key(8)]
    ));
    let [left, fresh, right] = rows();
    assert!(a == left && b != fresh && c == right);
    assert_eq!(fresh.text().unwrap(), original);
    assert!(b.text().is_none() && actions(b).is_none() && grant(b).is_none());
    assert!(actions(fresh).is_some() && grant(fresh).is_some());
    // Dispatch to a local recorder only. Neither links nor clipboard actions
    // may run to test the shared post-dismissal check.
    let calls = Rc::new(Cell::new(0));
    let deliver = |row| {
        let count = calls.clone();
        let action =
            Contribution::action_static("local", "Local", move |_, _| count.set(count.get() + 1));
        dispatch(row, action, ptr::null_mut(), ptr::null_mut());
    };
    deliver(b);
    assert_eq!(calls.get(), 0);
    deliver(fresh);
    assert_eq!(calls.get(), 1);
    assert!(history::clear_from_menu(session, b.key, fresh.entry));
    assert!(a.text().is_some() && c.text().is_some());
}

#[cfg(test)]
fn check_copy_options(row: Record) {
    let ids = |text| {
        copy_items(row, text)
            .iter()
            .map(|action| action.presentation().0)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids("body"), ["copy-text", "copy-message-id"]);
    assert_eq!(ids(""), ["copy-message-id"]);
    assert_eq!(ids("hidden\0text"), ["copy-message-id"]);
}

#[test]
fn retained_menu_bounds_follow_the_target() {
    assert_eq!(
        placement([20.0, 80.0], [600.0, 500.0], 4),
        Some([20.0, 80.0])
    );
    assert_eq!(
        placement([580.0, 450.0], [600.0, 500.0], 4),
        Some([352.0, 283.0])
    );
    assert_eq!(placement([0.0, 0.0], [220.0, 80.0], 4), None);
}
