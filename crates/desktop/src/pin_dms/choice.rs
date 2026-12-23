use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    ptr,
};

use super::{
    menu::{window_key, workspace_route_for_window},
    trial::{self, Command},
};
use crate::{gpui, modal, native_controls, refresh};

const CHOICE_IDS: [&str; 6] = [
    "pin-dms-choice-1",
    "pin-dms-choice-2",
    "pin-dms-choice-3",
    "pin-dms-choice-4",
    "pin-dms-choice-5",
    "pin-dms-choice-6",
];
const PAGE_SIZE: usize = CHOICE_IDS.len();
const PREVIOUS: u64 = PAGE_SIZE as u64;
const NEXT: u64 = PREVIOUS + 1;
const CANCEL: u64 = NEXT + 1;
const TOKEN_STRIDE: u64 = 16;
const _: () = assert!(CANCEL < TOKEN_STRIDE);

#[derive(Clone, Copy)]
struct Page {
    index: usize,
    base: u64,
}

impl Page {
    fn new(index: usize) -> Option<Self> {
        let base = LAST_BASE.get().checked_add(TOKEN_STRIDE)?;
        LAST_BASE.set(base);
        Some(Self { index, base })
    }

    fn token(self, slot: u64) -> u64 {
        self.base + slot
    }

    fn slot(self, token: u64) -> Option<u64> {
        let slot = token.checked_sub(self.base)?;
        (slot < TOKEN_STRIDE).then_some(slot)
    }
}

struct Panel {
    id: u64,
    window: u64,
    page: Page,
    commands: Vec<Command>,
}

impl Panel {
    fn current(&self) -> bool {
        // All choices were issued together for the same target and menu generation.
        self.commands.first().is_some_and(Command::current)
    }

    fn visible(&self) -> &[Command] {
        let start = self.page.index * PAGE_SIZE;
        let remaining = &self.commands[start..];
        &remaining[..remaining.len().min(PAGE_SIZE)]
    }

    fn page_count(&self) -> usize {
        self.commands.len().div_ceil(PAGE_SIZE)
    }
}

thread_local! {
    static PANEL: RefCell<Option<Panel>> = const { RefCell::new(None) };
    static LAST_BASE: Cell<u64> = const { Cell::new(0) };
}

pub(super) fn open(window: *mut c_void, commands: Vec<Command>) {
    if !modal::available()
        || modal::has_open_panel()
        || commands.is_empty()
        || !commands.iter().all(Command::current)
    {
        return;
    }
    let Some(window) = window_key(window) else {
        return;
    };
    let Some(page) = Page::new(0) else { return };
    modal::open_with_width("Pin DMs", render, closed, 408.0);
    if let Some(id) = modal::active_id() {
        PANEL.set(Some(Panel {
            id,
            window,
            page,
            commands,
        }));
    }
}

pub(super) fn open_header(window: *mut c_void, header: trial::Header) {
    if let Some(current) = workspace_route_for_window(window) {
        open(window, header.commands(current));
    }
}

fn closed() {
    PANEL.set(None);
}

pub(super) fn dismiss_stale() {
    let stale = PANEL.with_borrow(|held| {
        held.as_ref()
            .is_some_and(|panel| Some(panel.id) == modal::active_id() && !panel.current())
    });
    if stale {
        modal::close();
    }
}

enum Action {
    Page,
    Cancel,
    Choose(Command),
}

fn activate(token: u64, window: *mut c_void) {
    let (Some(id), Some(key)) = (modal::active_id(), window_key(window)) else {
        return;
    };
    let action = PANEL.with_borrow_mut(|held| {
        let panel = held.as_mut()?;
        if panel.id != id || panel.window != key || !panel.current() {
            return None;
        }
        let slot = panel.page.slot(token)?;
        match slot {
            CANCEL => Some(Action::Cancel),
            PREVIOUS | NEXT => {
                let index = if slot == PREVIOUS {
                    panel.page.index.checked_sub(1)?
                } else {
                    panel.page.index + 1
                };
                if index >= panel.page_count() {
                    return None;
                }
                panel.page = Page::new(index)?;
                Some(Action::Page)
            }
            _ => panel
                .visible()
                .get(slot as usize)
                .filter(|command| command.current())
                .cloned()
                .map(Action::Choose),
        }
    });
    match action {
        Some(Action::Page) => refresh::redraw(),
        Some(Action::Cancel) if modal::active_id() == Some(id) => modal::close(),
        Some(Action::Choose(command)) if modal::active_id() == Some(id) => {
            modal::close();
            if !modal::has_open_panel() && window_key(window) == Some(key) && command.current() {
                command.activate(window);
            }
        }
        _ => {}
    }
}

static CLICK: gpui::RcFnVtbl = gpui::RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn clicked(
    token: *const u64,
    _: *const c_void,
    window: *mut c_void,
    _: *mut c_void,
) {
    if !token.is_null() {
        // SAFETY: the native button owns this callback payload until delivery returns.
        let token = unsafe { token.read_unaligned() };
        let _ = std::panic::catch_unwind(|| activate(token, window));
    }
}

enum ButtonStyle {
    Secondary,
    Critical,
    PreferCritical,
}

fn button(
    parent: gpui::RawDiv,
    id: &'static str,
    label: &'static str,
    token: u64,
    style: ButtonStyle,
) -> gpui::RawDiv {
    let build = |variant| {
        gpui::build_raw_button(
            id,
            label,
            variant,
            gpui::BtnSize::Small,
            &raw const CLICK,
            token,
        )
    };
    let button = match style {
        ButtonStyle::Secondary => build(gpui::BtnVariant::Secondary),
        ButtonStyle::Critical => build(gpui::BtnVariant::CriticalSecondary),
        ButtonStyle::PreferCritical => build(gpui::BtnVariant::CriticalSecondary)
            .or_else(|| build(gpui::BtnVariant::Secondary)),
    };
    match button {
        Some(button) => gpui::push_raw_button(parent, button),
        None => parent,
    }
}

fn render(window: *mut c_void, _: *mut c_void) -> Option<gpui::RawDiv> {
    let id = modal::active_id()?;
    let key = window_key(window)?;
    let (page, page_count, commands) = PANEL.with_borrow(|held| {
        let panel = held.as_ref()?;
        (panel.id == id && panel.window == key && panel.current())
            .then(|| (panel.page, panel.page_count(), panel.visible().to_vec()))
    })?;

    let mut body = gpui::v_stack(8.0)?;
    for (index, (id, command)) in CHOICE_IDS.iter().zip(&commands).enumerate() {
        if !command.current() {
            continue;
        }
        let token = page.token(index as u64);
        let caption = match command.title.as_str() {
            "Add Category" => "Add Category",
            "Unpin DM" => "Unpin DM",
            "Edit Category" => "Edit Category",
            "Delete Category" => "Delete Category",
            "Move Up" => "Move Up",
            "Move Down" => "Move Down",
            _ => {
                let Some(row) = gpui::h_row(8.0, true) else {
                    continue;
                };
                let row = if let Some(mut name) = gpui::private_label(&command.title, 14.0) {
                    gpui::style_div(&mut name, |style| {
                        style.length(style.at.size[0], gpui::gpui_px(174.0));
                        native_controls::wrap_text(style, false);
                    });
                    button(
                        gpui::push_div(row, name),
                        id,
                        "Choose",
                        token,
                        ButtonStyle::Secondary,
                    )
                } else if let Some(label) = gpui::label("Category name unavailable", 14.0) {
                    gpui::push_div(row, label)
                } else {
                    row
                };
                body = gpui::push_div(body, row);
                continue;
            }
        };
        let style = if command.requires_danger_style() {
            ButtonStyle::Critical
        } else if command.danger() {
            ButtonStyle::PreferCritical
        } else {
            ButtonStyle::Secondary
        };
        body = button(body, id, caption, token, style);
    }

    if let Some(mut footer) = gpui::h_row(8.0, false) {
        if page_count > 1 {
            let position = format!("Page {} of {page_count}", page.index + 1);
            if let Some(label) = gpui::private_label(&position, 12.0) {
                body = gpui::push_div(body, label);
            }
            if page.index > 0 {
                footer = button(
                    footer,
                    "pin-dms-choice-previous",
                    "Previous",
                    page.token(PREVIOUS),
                    ButtonStyle::Secondary,
                );
            }
            if page.index + 1 < page_count {
                footer = button(
                    footer,
                    "pin-dms-choice-next",
                    "Next",
                    page.token(NEXT),
                    ButtonStyle::Secondary,
                );
            }
        }
        footer = button(
            footer,
            "pin-dms-choice-cancel",
            "Cancel",
            page.token(CANCEL),
            ButtonStyle::Secondary,
        );
        body = gpui::push_div(body, footer);
    }
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_dms_choice_rejects_old_slots_after_returning_to_the_same_page() {
        let first = Page::new(0).expect("first page");
        let next = Page::new(1).expect("next page");
        let returned = Page::new(0).expect("return to first page");
        for slot in [0, (PAGE_SIZE - 1) as u64, PREVIOUS, NEXT, CANCEL] {
            assert_eq!(first.slot(first.token(slot)), Some(slot));
            assert_eq!(next.slot(first.token(slot)), None);
            assert_eq!(returned.slot(first.token(slot)), None);
            assert_eq!(returned.slot(next.token(slot)), None);
            assert_eq!(returned.slot(returned.token(slot)), Some(slot));
        }
    }
}
