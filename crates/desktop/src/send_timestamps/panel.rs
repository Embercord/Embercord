//! Timestamp picker for the active composer and opt-in development fixtures.
use super::{
    DispatchTicket, Insertion, PickerPanel,
    local_time::WindowsLocalClock,
    preview::{self, format_key},
};
mod calendar;
mod controls;
#[cfg(feature = "native-development-hooks")]
mod local_editor;
#[cfg(feature = "native-development-hooks")]
use crate::command_runtime;
use crate::{
    composer_lifecycle,
    composer_service::{self, InsertDestination},
    composer_ui, fields, gpui, modal, native_controls, refresh,
};
use calendar::Civil;
use embercord_features::send_timestamps::{
    BUTTON_LABEL, FORMAT_LABEL, Format, ID, INSERT_LABEL, PICKER_TITLE, PREVIEW_LABEL,
    PickerAction, ShortcutClock,
};
use std::{cell::RefCell, ffi::c_void, ptr, sync::OnceLock};

#[cfg(any(test, feature = "native-development-hooks"))]
use embercord_features::send_timestamps::Preview;
#[cfg(feature = "native-development-hooks")]
use std::cell::Cell;

const DATE: &str = "embercord-timestamp-date";
const FORMAT: &str = "embercord-timestamp-format";
const DATE_UNAVAILABLE: &str = "Windows could not convert this local date and time. Choose another date or clear the field to use the current time.";
#[cfg(feature = "native-development-hooks")]
static INSERT_MODE: OnceLock<InsertMode> = OnceLock::new();
#[cfg(not(feature = "native-development-hooks"))]
static REGISTERED: OnceLock<Result<(), String>> = OnceLock::new();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InsertMode {
    #[cfg(feature = "native-development-hooks")]
    Preview,
    #[cfg(feature = "native-development-hooks")]
    SelectionFixture,
    #[cfg(feature = "native-development-hooks")]
    LocalField,
    Composer,
}

impl InsertMode {
    #[cfg(feature = "native-development-hooks")]
    fn from_flags(selection: bool, field: bool, composer: bool) -> Result<Self, String> {
        match (selection, field, composer) {
            (true, _, true) | (_, true, true) => Err(
                "Timestamp composer insertion conflicts with the selection and field fixtures"
                    .into(),
            ),
            (false, true, false) => {
                Err("The timestamp field fixture requires the selection fixture".into())
            }
            (true, true, false) => Ok(Self::LocalField),
            (true, false, false) => Ok(Self::SelectionFixture),
            (false, false, true) => Ok(Self::Composer),
            (false, false, false) => Ok(Self::Preview),
        }
    }

    fn allows_insert(self) -> bool {
        #[cfg(feature = "native-development-hooks")]
        if self == Self::Preview {
            return false;
        }
        true
    }

    fn permits(self, active_plugin: impl FnOnce() -> bool) -> bool {
        self != Self::Composer || active_plugin()
    }
}

struct State {
    picker: PickerPanel,
    clock: WindowsLocalClock,
    display: preview::DisplayCache,
    // Keep an untouched picker on the live "now" preview until its first
    // change. Choice commits use the same local parser as manual input.
    civil: Option<Civil>,
    manual: bool,
    text: String,
    reset: bool,
    opening_window: u64,
    #[cfg(feature = "native-development-hooks")]
    local: Option<local_editor::Trial>,
}

thread_local! {
    static ACTIVE: RefCell<Option<State>> = const { RefCell::new(None) };
    // At most one pending test selection. Opening another picker retires it.
    #[cfg(feature = "native-development-hooks")]
    static EXPECTED: Cell<Option<(u64, Preview)>> = const { Cell::new(None) };
}

fn picker_available() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if !command_runtime::no_send_guard_status().0 {
        return false;
    }
    #[cfg(not(feature = "native-development-hooks"))]
    if !composer_ui::available() || !native_controls::owned_select_available() {
        return false;
    }
    composer_service::insertion_available() && fields::autosize_available() && modal::available()
}

pub(crate) fn composer_profile_enabled() -> bool {
    crate::config::active_profile(ID).is_some()
}

#[cfg(feature = "native-development-hooks")]
fn insert_mode() -> Option<InsertMode> {
    INSERT_MODE.get().copied()
}

#[cfg(not(feature = "native-development-hooks"))]
fn insert_mode() -> Option<InsertMode> {
    REGISTERED.get()?.as_ref().ok()?;
    Some(InsertMode::Composer)
}

fn enabled() -> bool {
    picker_available() && insert_mode().is_some_and(|mode| mode.permits(composer_profile_enabled))
}

#[cfg(not(feature = "native-development-hooks"))]
fn register_once(
    registration: &OnceLock<Result<(), String>>,
    ready: bool,
    subscribe: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if let Some(result) = registration.get() {
        return result.clone();
    }
    if !ready {
        return Err("Timestamp picker requires the ordinary composer and modal controls".into());
    }
    registration.get_or_init(subscribe).clone()
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn register() -> Result<(), String> {
    // Keep the contribution registered so a later settings change can reveal it.
    register_once(&REGISTERED, picker_available(), || {
        composer_ui::subscribe_while(ID, composer_profile_enabled, enabled, render_button)
    })
}

#[cfg(feature = "native-development-hooks")]
fn picker_requested() -> bool {
    std::env::var_os("EMBERCORD_OFFICIAL_TIMESTAMP_PICKER_FIXTURE").is_some_and(|flag| flag == "1")
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn selection_fixture_requested() -> bool {
    picker_requested()
        && std::env::var_os("EMBERCORD_OFFICIAL_TIMESTAMP_SELECTION_FIXTURE")
            .is_some_and(|flag| flag == "1")
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn register_requested() -> Result<(), String> {
    let composer = std::env::var_os("EMBERCORD_OFFICIAL_TIMESTAMP_COMPOSER_INSERT")
        .is_some_and(|flag| flag == "1");
    if !picker_requested() {
        if composer {
            return Err("Timestamp composer insertion requires the guarded picker".into());
        }
        return Ok(());
    }
    let mode = InsertMode::from_flags(
        selection_fixture_requested(),
        std::env::var_os("EMBERCORD_OFFICIAL_TIMESTAMP_FIELD_FIXTURE")
            .is_some_and(|flag| flag == "1"),
        composer,
    )?;
    if composer != composer_lifecycle::typing_isolation::requested()
        || (composer && !composer_lifecycle::typing_isolation::status().attached)
    {
        return Err("Timestamp composer tests require separate editor isolation".into());
    }
    // Only the real composer mode follows the saved plugin switch. Registration can wait
    // for a later enable, and the isolated picker modes remain explicit launch fixtures.
    if !picker_available()
        || !composer_lifecycle::official::insertion_requested()
        || !composer_ui::available()
    {
        return Err(
            "Timestamp preview requires the guarded main composer and modal controls".into(),
        );
    }
    INSERT_MODE
        .set(mode)
        .map_err(|_| "Timestamp picker was already configured")?;
    if mode == InsertMode::Composer {
        composer_ui::subscribe_while(ID, composer_profile_enabled, enabled, render_button)
    } else {
        composer_ui::subscribe(ID, enabled, render_button)
    }
}

unsafe fn render_button(context: composer_ui::RenderContext) -> Option<gpui::RawAnyElement> {
    // SAFETY: constructed synchronously by the current registered chatbar factory.
    unsafe {
        composer_ui::calendar_button(
            context,
            "embercord-timestamp",
            "embercord-timestamp-tip",
            BUTTON_LABEL,
            clicked,
        )
    }
}

unsafe fn clicked(channel: u64, window: *mut c_void, app: *mut c_void) {
    if !enabled() || modal::has_open_panel() {
        return;
    }
    // SAFETY: the contribution supplies this click's live Window and App. Nothing is retained.
    let _armed =
        unsafe { composer_lifecycle::official::request_opening(ID, channel, window, app, open) };
    #[cfg(feature = "native-development-hooks")]
    log::info!("Timestamp preview opening armed={}", _armed.is_some());
}

fn open(ticket: DispatchTicket, generation: u64, opening_window: u64) {
    if modal::has_open_panel() || composer_ui::active_generation(ID) != Some(generation) {
        return;
    }
    modal::open_with_width(PICKER_TITLE, render, closed, 480.0);
    #[cfg(feature = "native-development-hooks")]
    EXPECTED.set(None);
    let Some(picker) = modal::active_id().and_then(|id| PickerPanel::new(id, ticket, generation))
    else {
        modal::close();
        return;
    };
    let mut clock = WindowsLocalClock::new();
    let now = clock.now_millis();
    let civil = clock.local_system_time(now).map(|local| Civil {
        year: local.wYear,
        month: local.wMonth,
        day: local.wDay,
        hour: local.wHour,
        minute: local.wMinute,
    });
    ACTIVE.replace(Some(State {
        picker,
        clock,
        civil,
        manual: civil.is_none(),
        text: String::new(),
        display: preview::DisplayCache::default(),
        reset: true,
        opening_window,
        #[cfg(feature = "native-development-hooks")]
        local: (insert_mode() == Some(InsertMode::LocalField)).then_some(local_editor::Trial::New),
    }));
    #[cfg(feature = "native-development-hooks")]
    log::info!("Timestamp preview opened");
}

fn closed() {
    let state = ACTIVE.take();
    #[cfg(feature = "native-development-hooks")]
    {
        drop(state);
        log::info!("Timestamp preview dismissed");
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        // Insert takes the picker before closing the modal. A remaining picker was cancelled.
        let closed = state.map(|state| (state.picker.scope, state.opening_window));
        if let Some((scope, window)) =
            cancellation_target(closed, || delivery_generation(InsertMode::Composer))
        {
            composer_lifecycle::official::request_picker_focus(scope, window);
        }
    }
}

#[cfg(not(feature = "native-development-hooks"))]
fn cancellation_target(
    closed: Option<(composer_service::ReceiverScope, u64)>,
    current_generation: impl FnOnce() -> Option<u64>,
) -> Option<(composer_service::ReceiverScope, u64)> {
    closed.filter(|(scope, _)| current_generation() == Some(scope.generation))
}

fn with_current<T>(id: u64, apply: impl FnOnce(&mut State) -> T) -> Option<T> {
    if modal::active_id() != Some(id) {
        return None;
    }
    let generation = composer_ui::active_generation(ID)?;
    ACTIVE.with_borrow_mut(|active| {
        let state = active.as_mut()?;
        (state.picker.panel == id && state.picker.scope.generation == generation)
            .then(|| apply(state))
    })
}

fn changed(id: u64, value: &str) {
    if with_current(id, |state| {
        if !state.manual || state.reset || state.text == value {
            return false;
        }
        state.text = value.to_owned();
        if let Some(civil) = Civil::from_text(value) {
            state.civil = Some(civil);
        }
        state
            .picker
            .set_date(state.clock.parse_datetime_local(value));
        true
    }) == Some(true)
    {
        refresh::redraw();
    }
}

fn choose(id: u64, key: &str) {
    if with_current(id, |state| {
        if state.manual {
            return None;
        }
        let next = state.civil?.choose(key)?;
        state.civil = Some(next);
        state.text = next.iso();
        state
            .picker
            .set_date(state.clock.parse_datetime_local(&state.text));
        Some(())
    })
    .flatten()
    .is_some()
    {
        refresh::redraw();
    }
}

unsafe extern "C" fn change_mode(
    token: *const u64,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if token.is_null() || app.is_null() || window.is_null() {
        return;
    }
    // SAFETY: the button owns the panel token for the duration of this call.
    let id = unsafe { token.read_unaligned() };
    let _ = std::panic::catch_unwind(|| {
        let manual = with_current(id, |state| state.manual)?;
        let text = if manual {
            // SAFETY: finish any outstanding field change before hiding the field.
            Some(unsafe { fields::value(DATE, app) }?)
        } else {
            None
        };
        with_current(id, |state| {
            if let Some(text) = text {
                let civil = Civil::from_text(&text).or(state.civil)?;
                state.civil = Some(civil);
                state.text = if text.is_empty() {
                    String::new()
                } else {
                    civil.iso()
                };
                state
                    .picker
                    .set_date(state.clock.parse_datetime_local(&state.text));
            }
            state.manual = !manual;
            state.reset = true;
            state.picker.displayed = None;
            Some(())
        })??;
        modal::notify_input(window, app);
        refresh::redraw();
        Some(())
    });
}

static MODE: gpui::RcFnVtbl = gpui::RcFnVtbl {
    call_once: change_mode as *const c_void,
    call_mut: change_mode as *const c_void,
    call: change_mode as *const c_void,
    ..INSERT
};

fn selected(id: u64, key: &str) {
    let Some(format) = Format::ALL.into_iter().find(|f| format_key(*f) == key) else {
        return;
    };
    if with_current(id, |state| state.picker.select_format(format)).is_some() {
        refresh::redraw();
    }
}

fn delivery_generation(mode: InsertMode) -> Option<u64> {
    if insert_mode() != Some(mode) || !enabled() || modal::has_open_panel() {
        return None;
    }
    composer_ui::active_generation(ID)
}

#[cfg(feature = "native-development-hooks")]
fn replace_selection(panel: u64, text: &str) -> bool {
    let Some((id, preview)) = EXPECTED.get().filter(|(id, _)| *id == panel) else {
        return false;
    };
    EXPECTED.set(None);
    let mut local = String::from("before selected!");
    local.replace_range(7..15, text);
    id != 0 && local == format!("before {} !", preview.markup())
}

fn enqueue_insertion(
    mode: InsertMode,
    insertion: Insertion,
    opening_window: u64,
    #[cfg(feature = "native-development-hooks")] panel: u64,
    #[cfg(feature = "native-development-hooks")] displayed: Preview,
    enqueue: impl FnOnce(String, InsertDestination) -> Result<(), String>,
) -> Result<(), String> {
    match mode {
        InsertMode::Composer => insertion.queue(
            opening_window,
            || delivery_generation(InsertMode::Composer),
            enqueue,
        ),
        #[cfg(feature = "native-development-hooks")]
        InsertMode::SelectionFixture => {
            EXPECTED.set(Some((panel, displayed)));
            let result = enqueue(
                insertion.text,
                InsertDestination::ReceiverFixture {
                    scope: insertion.scope,
                    active_generation: || delivery_generation(InsertMode::SelectionFixture),
                    panel,
                    record: replace_selection,
                },
            );
            if result.is_err() {
                EXPECTED.set(None);
            }
            result
        }
        #[cfg(feature = "native-development-hooks")]
        InsertMode::Preview | InsertMode::LocalField => {
            Err("Timestamp insert has no queued destination".into())
        }
    }
}

fn insert(id: u64, window: *mut c_void, app: *mut c_void) {
    let Some(mode) = insert_mode() else {
        return;
    };
    let current = modal::active_id();
    if current != Some(id) || !mode.allows_insert() || !enabled() {
        return;
    }
    let Some((opening_window, opening)) = with_current(id, |state| {
        (state.opening_window, state.picker.scope.opening)
    }) else {
        return;
    };
    if composer_lifecycle::window_key(window) != Some(opening_window) {
        return;
    }
    if mode == InsertMode::Composer {
        // SAFETY: the button supplies live UI borrows; the route returns only owned identities.
        let selection = unsafe { crate::workspace_route::official_selection(window, app) };
        if !selection.is_ok_and(|route| {
            route.workspace == opening.workspace && route.channel == Some(opening.channel)
        }) {
            return;
        }
    }
    // A hidden manual field may still contain an older date. Only consult
    // the visible source, and always confirm that its preview was displayed.
    let Some((manual, mut value)) = with_current(id, |state| (state.manual, state.text.clone()))
    else {
        return;
    };
    if manual {
        // SAFETY: the button supplies the live App for the current text field.
        let Some(latest) = (unsafe { fields::value(DATE, app) }) else {
            return;
        };
        changed(id, &latest);
        value = latest;
    }
    let Some(confirmed) = with_current(id, |state| {
        state
            .picker
            .confirm_displayed_date(state.clock.parse_datetime_local(&value))
    }) else {
        return;
    };
    if !confirmed {
        refresh::redraw();
        return;
    }
    #[cfg(feature = "native-development-hooks")]
    if mode == InsertMode::LocalField {
        // This path is confined to the open modal even when the editor cannot be resolved.
        local_editor::insert(id, window, app);
        return;
    }
    let generation = composer_ui::active_generation(ID);
    let Some(state) = ACTIVE.with_borrow_mut(|active| {
        active.take_if(|state| {
            state.picker.panel == id
                && state.picker.displayed.is_some()
                && generation == Some(state.picker.scope.generation)
        })
    }) else {
        return;
    };
    #[cfg(feature = "native-development-hooks")]
    let Some(displayed) = state.picker.displayed else {
        return;
    };
    // The modal close callback must run outside any borrow of ACTIVE.
    let Some(insertion) = state
        .picker
        .finish(PickerAction::Insert, current, generation, || {
            // Closing from a click otherwise waits for the next input to repaint.
            modal::notify_input(window, app);
            modal::close();
            !modal::has_open_panel()
        })
    else {
        return;
    };
    if let Err(error) = enqueue_insertion(
        mode,
        insertion,
        opening_window,
        #[cfg(feature = "native-development-hooks")]
        id,
        #[cfg(feature = "native-development-hooks")]
        displayed,
        composer_service::queue_insert,
    ) {
        log::warn!("Timestamp insertion refused: {error}");
    }
}

static INSERT: gpui::RcFnVtbl = gpui::RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: inserted as *const c_void,
    call_mut: inserted as *const c_void,
    call: inserted as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn inserted(
    token: *const u64,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if !token.is_null() {
        // SAFETY: this native button owns the panel token for the whole callback.
        let id = unsafe { token.read_unaligned() };
        let _ = std::panic::catch_unwind(|| insert(id, window, app));
    }
}

fn render(window: *mut c_void, app: *mut c_void) -> Option<gpui::RawDiv> {
    let id = modal::active_id()?;
    let window_key = composer_lifecycle::window_key(window)?;
    let opening_window = ACTIVE.with_borrow(|active| {
        active
            .as_ref()
            .filter(|state| state.picker.panel == id)
            .map(|state| state.opening_window)
    })?;
    if window_key != opening_window {
        return None;
    }
    // Revoke the last Insert action before rebuilding its controls. An unavailable
    // body still needs the native modal's Close button and Escape scope.
    if with_current(id, |state| state.picker.displayed = None).is_some()
        && let Some(body) = render_controls(id, window, app)
    {
        return Some(body);
    }
    gpui::label("The timestamp picker is unavailable.", 14.0)
}

fn render_controls(id: u64, window: *mut c_void, app: *mut c_void) -> Option<gpui::RawDiv> {
    let (manual, civil, reset) = with_current(id, |state| {
        (
            state.manual,
            state.civil,
            state.reset.then(|| state.text.clone()),
        )
    })?;
    let mut body = gpui::v_stack(10.0)?;
    gpui::style_div(&mut body, |style| {
        style.length(style.at.size[0], gpui::W_FULL)
    });
    let mut date = gpui::v_stack(6.0)?;
    let mut actions = gpui::h_row(8.0, true)?;
    if civil.is_some() {
        let mode = gpui::build_raw_button(
            "embercord-timestamp-mode",
            if manual { "Use picker" } else { "Type instead" },
            gpui::BtnVariant::Secondary,
            gpui::BtnSize::Small,
            &raw const MODE,
            id,
        )?;
        actions = gpui::push_raw_button(actions, mode);
    } else {
        actions = gpui::push_div(actions, gpui::raw_div()?);
    }
    if manual {
        date = gpui::push_div(date, controls::label("Local date and time", 14.0)?);
        // SAFETY: the native render supplies this frame's Window and App.
        let mut field = unsafe { fields::input(DATE, "", "YYYY-MM-DDTHH:mm", window, app) }?;
        if let Some(value) = reset {
            if unsafe { fields::set_value_checked(DATE, &value, app) } != Some(true) {
                return None;
            }
            with_current(id, |state| state.reset = false)?;
        }
        unsafe { fields::observe_with_token(DATE, id, changed, app) }?;
        gpui::push_any(&mut date, &mut field).then_some(())?;
    } else {
        date = gpui::push_div(date, controls::render(id, civil?, choose)?);
    }
    body = gpui::push_div(body, date);
    let (format, rendered) = with_current(id, |state| {
        let now = state.clock.now_millis();
        let format = state.picker.format();
        let rendered = state.picker.render_preview(|| now).map(|preview| {
            let display = state
                .display
                .render(preview, format, now, |seconds, format| {
                    preview::absolute(&state.clock, seconds, format)
                });
            (preview, display)
        });
        (format, rendered)
    })?;
    let unavailable_choices;
    let (choices, preview_text) = match &rendered {
        Some((_, display)) => (display.choices.as_ref(), display.text.as_ref()),
        None => {
            unavailable_choices = Format::ALL.map(|format| {
                let key = format_key(format);
                let label = if format.token().is_empty() {
                    "Default"
                } else {
                    format.token()
                };
                (key.to_owned(), label.to_owned())
            });
            (&unavailable_choices, DATE_UNAVAILABLE)
        }
    };
    let mut selector =
        native_controls::select_owned_labels(FORMAT, choices, format_key(format), id, selected)?;
    let mut formats = gpui::push_div(gpui::v_stack(6.0)?, controls::label(FORMAT_LABEL, 14.0)?);
    gpui::push_any(&mut formats, &mut selector).then_some(())?;
    body = gpui::push_div(body, formats);
    let sample = gpui::push_div(gpui::v_stack(6.0)?, controls::label(PREVIEW_LABEL, 14.0)?);
    let mut text = if preview_text.chars().count() <= 45 {
        controls::label(preview_text, 16.0)?
    } else {
        gpui::private_label(preview_text, 16.0)?
    };
    gpui::style_div(&mut text, |style| {
        style.length(style.at.size[0], gpui::W_FULL);
        native_controls::wrap_text(style, false);
    });
    body = gpui::push_div(body, gpui::push_div(sample, text));
    #[cfg(feature = "native-development-hooks")]
    if with_current(id, |state| state.local.is_some())? {
        let (next, ready) = local_editor::render(body, id, window, app)?;
        body = next;
        if !ready {
            return Some(body);
        }
    }
    if let Some((preview, _)) = rendered
        && insert_mode().is_some_and(InsertMode::allows_insert)
    {
        let button = gpui::build_raw_button(
            "embercord-timestamp-insert",
            INSERT_LABEL,
            gpui::BtnVariant::Primary,
            gpui::BtnSize::Small,
            &raw const INSERT,
            id,
        )?;
        actions = gpui::push_raw_button(actions, button);
        with_current(id, |state| state.picker.displayed = Some(preview))?;
    }
    Some(gpui::push_div(body, actions))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENING: DispatchTicket = DispatchTicket {
        frame: 2,
        workspace: [3, 4],
        receiver: [5, 6],
        channel: 7,
    };

    fn finish_picker() -> (Insertion, Preview) {
        let mut picker = PickerPanel::new(8, OPENING, 9).unwrap();
        let preview = picker.render_preview(|| 100_000).unwrap();
        picker.displayed = Some(preview);
        let insertion = picker
            .finish(PickerAction::Insert, Some(8), Some(9), || true)
            .unwrap();
        (insertion, preview)
    }

    #[test]
    fn a_mouse_selection_replaces_the_old_preview_before_insert() {
        let mut picker = PickerPanel::new(8, OPENING, 9).unwrap();
        picker.displayed = picker.render_preview(|| 100_000);
        let mut civil = Civil::from_text("2026-01-01T00:00").unwrap();
        for key in ["d31", "m12", "y2027", "h23", "i59"] {
            civil = civil.choose(key).unwrap();
        }
        assert_eq!(civil.iso(), "2027-12-31T23:59");
        let clock = WindowsLocalClock::new();
        let chosen = clock.parse_datetime_local(&civil.iso());
        picker.set_date(chosen);
        assert!(!picker.confirm_displayed_date(chosen));
        if chosen == super::super::PickerDate::Unsupported {
            assert!(picker.render_preview(|| 0).is_none());
            return;
        }
        let preview = picker
            .render_preview(|| panic!("date must not fall back to now"))
            .unwrap();
        picker.displayed = Some(preview);
        assert!(picker.confirm_displayed_date(chosen));
        let insertion = picker
            .finish(PickerAction::Insert, Some(8), Some(9), || true)
            .unwrap();
        assert_eq!(insertion.text, preview.insertion_text());
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn composer_insert_requires_its_own_opt_in_without_either_fixture() {
        use InsertMode::*;

        assert_eq!(InsertMode::from_flags(false, false, false), Ok(Preview));
        assert_eq!(
            InsertMode::from_flags(true, false, false),
            Ok(SelectionFixture)
        );
        assert_eq!(InsertMode::from_flags(true, true, false), Ok(LocalField));
        assert_eq!(InsertMode::from_flags(false, false, true), Ok(Composer));
        for fixture in [Preview, SelectionFixture, LocalField] {
            assert!(
                fixture.permits(|| panic!("picker fixture is independent of the plugin switch"))
            );
        }
        assert!(!Composer.permits(|| false));
        assert!(Composer.permits(|| true));
        for (selection, field) in [(true, false), (false, true), (true, true)] {
            assert!(InsertMode::from_flags(selection, field, true).is_err());
        }
        assert!(InsertMode::from_flags(false, true, false).is_err());
    }

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn ordinary_picker_subscribes_once_when_the_controls_are_ready() {
        let registered = OnceLock::new();
        assert!(register_once(&registered, false, || unreachable!()).is_err());
        assert_eq!(
            register_once(&registered, true, || {
                assert!(!InsertMode::Composer.permits(|| false));
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(register_once(&registered, true, || unreachable!()), Ok(()));
        assert!(InsertMode::Composer.permits(|| true));
    }

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn ordinary_cancel_returns_focus_only_for_a_remaining_current_picker() {
        let picker = PickerPanel::new(8, OPENING, 9).unwrap();
        let closed = Some((picker.scope, 10));
        let (scope, window) = cancellation_target(closed, || Some(9)).unwrap();
        assert!(scope.opening == OPENING);
        assert_eq!(scope.generation, 9);
        assert_eq!(window, 10);

        assert!(cancellation_target(closed, || Some(11)).is_none());
        assert!(cancellation_target(closed, || None).is_none());
        assert!(cancellation_target(None, || unreachable!()).is_none());
    }

    #[test]
    fn ordinary_picker_queues_the_displayed_markup_to_the_scoped_receiver() {
        let (insertion, _preview) = finish_picker();
        let mut deliveries = 0;
        enqueue_insertion(
            InsertMode::Composer,
            insertion,
            10,
            #[cfg(feature = "native-development-hooks")]
            8,
            #[cfg(feature = "native-development-hooks")]
            _preview,
            |text, destination| {
                deliveries += 1;
                assert_eq!(text, "<t:100> ");
                let InsertDestination::Receiver {
                    scope,
                    opening_window,
                    ..
                } = destination
                else {
                    panic!("the composer picker must use only the shared receiver");
                };
                assert!(scope.opening == OPENING);
                assert_eq!(scope.generation, 9);
                assert_eq!(opening_window, 10);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(deliveries, 1);
        #[cfg(feature = "native-development-hooks")]
        assert!(EXPECTED.get().is_none());
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn recorder_mode_queues_only_the_disconnected_fixture() {
        let (insertion, preview) = finish_picker();
        let result = enqueue_insertion(
            InsertMode::SelectionFixture,
            insertion,
            10,
            8,
            preview,
            |text, destination| {
                let InsertDestination::ReceiverFixture { scope, panel, .. } = destination else {
                    panic!("the selection fixture must stay disconnected");
                };
                assert!(scope.opening == OPENING);
                assert_eq!(scope.generation, 9);
                assert_eq!(panel, 8);
                assert_eq!(text, "<t:100> ");
                assert!(EXPECTED.get().is_some());
                Err("test queue refused".into())
            },
        );
        assert_eq!(result, Err("test queue refused".into()));
        assert!(EXPECTED.get().is_none());
    }

    #[test]
    fn select_keys_are_fixed_nonempty_and_preserve_distinct_format_case() {
        assert_eq!(
            Format::ALL.map(format_key),
            ["default", "t", "T", "d", "D", "f", "F", "s", "S", "R"]
        );
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn selection_is_single_use_bound_to_the_displayed_panel_and_trailing_space() {
        let preview = embercord_features::send_timestamps::Picker::default()
            .render(Some(100_000), || unreachable!());
        EXPECTED.set(Some((2, preview)));
        assert!(!replace_selection(1, "<t:100> "));
        assert!(replace_selection(2, "<t:100> "));
        assert!(!replace_selection(2, "<t:100> "));
        for wrong in ["<t:100>", "<t:100>  ", "<t:101> ", "<t:100:t> "] {
            EXPECTED.set(Some((3, preview)));
            assert!(!replace_selection(3, wrong));
        }
    }
}
