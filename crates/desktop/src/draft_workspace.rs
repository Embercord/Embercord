//! Native DraftWorkspace panel derived from the local GPL-3.0-or-later Vencord plugin (2026).
//! Only owned strings/records cross one-shot storage jobs; native UI pointers never escape.
use crate::{
    composer_service::{self, InsertDestination},
    fields,
    gpui::{self, BtnSize, BtnVariant, RawDiv, RcFnVtbl, gpui_px},
    modal, refresh,
};
use embercord_core::plugin_data::PluginData;
use embercord_features::draft_workspace::{self as model, NewDraft, Options, SavedDraft};
use std::{
    collections::VecDeque,
    ffi::c_void,
    ptr,
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const NAME: &str = "embercord-draft-name";
const CONTENT: &str = "embercord-draft-content";
const SEARCH: &str = "embercord-draft-search";
const MAXIMUM: &str = "embercord-draft-maximum";
const NAME_SYNC: u8 = 1;
const CONTENT_SYNC: u8 = 2;
const SEARCH_SYNC: u8 = 4;
const MAXIMUM_SYNC: u8 = 8;
/// Resolve the selected channel/current draft at click time, on this live native UI callback.
pub type OpenCurrent = unsafe fn(*mut c_void, *mut c_void) -> Result<(), String>;
#[derive(Clone, Copy)]
struct OpenAction {
    execute: OpenCurrent,
    available: fn() -> bool,
}

pub fn available() -> bool {
    crate::draft_runtime::in_scope()
        && modal::available()
        && gpui::critical_primary_available()
        && fields::autosize_available()
        && crate::native_controls::draft_text_available()
}

#[derive(Clone)]
struct Session {
    generation: u32,
    about_panel: Option<u64>,
    channel_id: Option<String>,
    name: String,
    content: Arc<str>,
    search: String,
    editing: Option<String>,
    drafts: Arc<Vec<SavedDraft>>,
    visible: Option<VisibleRows>,
    loaded: bool,
    load_revision: u64,
    editor_revision: u64,
    sync: u8,
    notice: String,
    insert: Option<InsertDestination>,
}
#[derive(Clone)]
struct VisibleRows {
    drafts: Arc<Vec<SavedDraft>>,
    search: String,
    newest_first: bool,
    indices: Arc<[usize]>,
}

fn render_snapshot(newest_first: bool) -> Option<Session> {
    let mut sessions = SESSIONS.lock().unwrap_or_else(PoisonError::into_inner);
    let state = sessions.last_mut()?;
    let current = state.visible.as_ref().is_some_and(|visible| {
        Arc::ptr_eq(&visible.drafts, &state.drafts)
            && visible.search == state.search
            && visible.newest_first == newest_first
    });
    if !current {
        // Search/sort only when its inputs change, not on every native hover/focus redraw.
        // Retaining the immutable source array preserves each callback's original row identity.
        let indices = model::visible_indexed(&state.drafts, &state.search, newest_first)
            .into_iter()
            .map(|(index, _)| index)
            .collect::<Vec<_>>()
            .into();
        state.visible = Some(VisibleRows {
            drafts: Arc::clone(&state.drafts),
            search: state.search.clone(),
            newest_first,
            indices,
        });
    }
    Some(state.clone())
}
static SESSIONS: Mutex<Vec<Session>> = Mutex::new(Vec::new());
static NEXT: AtomicU32 = AtomicU32::new(1);
static IMPORTING: AtomicBool = AtomicBool::new(false);

/// Reserve an idle workspace before opening the picker. The owned token may cross to the STA;
/// it contains no UI state and releases the reservation on every return/panic/startup failure.
pub struct ImportGuard(());
impl Drop for ImportGuard {
    fn drop(&mut self) {
        IMPORTING.store(false, Ordering::Release);
    }
}
pub fn begin_import() -> Option<ImportGuard> {
    if !crate::draft_runtime::in_scope() {
        return None;
    }
    let sessions = SESSIONS.lock().unwrap_or_else(PoisonError::into_inner);
    let jobs = JOBS.lock().unwrap_or_else(PoisonError::into_inner);
    if !sessions.is_empty() || jobs.running || !jobs.pending.is_empty() {
        return None;
    }
    IMPORTING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| ImportGuard(()))
}

pub fn options() -> Options {
    let preference = gpui::plugin_preference("DraftWorkspace");
    let defaults = Options::default();
    Options {
        show_chat_button: preference
            .settings
            .get("showChatButton")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(defaults.show_chat_button),
        max_drafts: preference
            .settings
            .get("maxDrafts")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(defaults.max_drafts),
        newest_first: preference
            .settings
            .get("newestFirst")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(defaults.newest_first),
    }
}

/// Opening channel and current composer text must already be copied from the actual native owner.
/// An unavailable insertion service is represented by None, never a whole-draft setter substitute.
pub(crate) fn open(
    channel_id: Option<String>,
    current_draft: String,
    insert: Option<InsertDestination>,
    about_panel: Option<u64>,
) -> Result<(), String> {
    if !available() {
        return Err("Native UI hooks are unavailable.".into());
    }
    if about_panel.is_some() && modal::active_id() != about_panel {
        return Err("Draft Workspace settings changed before opening.".into());
    }
    let generation = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut sessions = SESSIONS.lock().unwrap_or_else(PoisonError::into_inner);
    if IMPORTING.load(Ordering::Acquire) {
        return Err("A draft import is in progress. Try again when it finishes.".into());
    }
    sessions.push(Session {
        generation,
        about_panel,
        channel_id,
        name: String::new(),
        content: current_draft.into(),
        search: String::new(),
        editing: None,
        drafts: Arc::new(Vec::new()),
        visible: None,
        loaded: false,
        load_revision: 0,
        editor_revision: 0,
        sync: NAME_SYNC | CONTENT_SYNC | SEARCH_SYNC,
        notice: String::new(),
        insert,
    });
    drop(sessions);
    modal::open("Draft Workspace", render, closed);
    enqueue(Job {
        generation,
        kind: JobKind::Load { revision: 0 },
    });
    Ok(())
}

static OPEN_CURRENT: Mutex<Option<OpenAction>> = Mutex::new(None);
struct About {
    generation: u32,
    sync: bool,
    notice: String,
}
static ABOUT: Mutex<Option<About>> = Mutex::new(None);

pub fn set_open_current(provider: OpenCurrent, available: fn() -> bool) {
    *OPEN_CURRENT.lock().unwrap_or_else(PoisonError::into_inner) = Some(OpenAction {
        execute: provider,
        available,
    });
}
/// Use the familiar shared plugin modal, with Authors, custom About body and normal Settings.
pub fn open_settings(provider: OpenCurrent, available: fn() -> bool) {
    set_open_current(provider, available);
    crate::plugin_settings::open("DraftWorkspace");
}
fn about_report(generation: u32, notice: &str) {
    if let Some(about) = ABOUT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_mut()
        && about.generation == generation
    {
        about.notice = notice.into();
    }
    refresh::redraw();
}
pub fn settings_closed(generation: u32) {
    let mut about = ABOUT.lock().unwrap_or_else(PoisonError::into_inner);
    if about.as_ref().is_some_and(|a| a.generation == generation) {
        *about = None;
    }
}

fn closed() {
    let mut sessions = SESSIONS.lock().unwrap_or_else(PoisonError::into_inner);
    let reload = close_session(&mut sessions);
    drop(sessions);
    if let Some(reload) = reload {
        enqueue(reload);
    }
}

fn close_session(sessions: &mut Vec<Session>) -> Option<Job> {
    sessions.pop();
    let previous = sessions.last_mut()?;
    previous.sync = NAME_SYNC | CONTENT_SYNC | SEARCH_SYNC | MAXIMUM_SYNC;
    // The child can have committed a whole-array update while this editor was hidden. Queue
    // its parent's reload after those writes, and block mutations until that exact load returns.
    // Keep unsaved editor text; only the persisted list is refreshed.
    previous.loaded = false;
    previous.load_revision = previous.load_revision.wrapping_add(1);
    Some(Job {
        generation: previous.generation,
        kind: JobKind::Load {
            revision: previous.load_revision,
        },
    })
}

enum JobKind {
    Load {
        revision: u64,
    },
    Write {
        drafts: Arc<Vec<SavedDraft>>,
        editor_revision: Option<u64>,
    },
}
struct Job {
    generation: u32,
    kind: JobKind,
}
enum Completion {
    Loaded(u32, u64, Result<Arc<Vec<SavedDraft>>, ()>),
    Written(u32, Option<u64>, bool),
}
#[derive(Default)]
struct Jobs {
    running: bool,
    pending: VecDeque<Job>,
}
static JOBS: LazyLock<Mutex<Jobs>> = LazyLock::new(|| Mutex::new(Jobs::default()));
static RESULTS: Mutex<VecDeque<Completion>> = Mutex::new(VecDeque::new());

fn enqueue(job: Job) {
    let mut jobs = JOBS.lock().unwrap_or_else(PoisonError::into_inner);
    jobs.pending.push_back(job);
    if jobs.running {
        return;
    }
    jobs.running = true;
    // Source's storage transactions are ordered. This one-shot batch preserves enqueue order,
    // drains without polling/sleeping, and exits immediately when no work remains.
    let spawned = std::thread::Builder::new()
        .name("embercord-draft-data".into())
        .spawn(storage_batch);
    if spawned.is_err() {
        jobs.running = false;
        let failed: Vec<_> = jobs.pending.drain(..).collect();
        drop(jobs);
        let mut results = RESULTS.lock().unwrap_or_else(PoisonError::into_inner);
        for job in failed {
            results.push_back(match job.kind {
                JobKind::Load { revision } => Completion::Loaded(job.generation, revision, Err(())),
                JobKind::Write {
                    editor_revision, ..
                } => Completion::Written(job.generation, editor_revision, false),
            });
        }
        drop(results);
        refresh::redraw();
    }
}
fn storage_batch() {
    loop {
        let job = {
            let mut jobs = JOBS.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(job) = jobs.pending.pop_front() else {
                jobs.running = false;
                return;
            };
            job
        };
        let result = match job.kind {
            JobKind::Load { revision } => Completion::Loaded(
                job.generation,
                revision,
                PluginData::open()
                    .and_then(|data| data.get::<Vec<SavedDraft>>(model::DATA_KEY))
                    .map(|drafts| Arc::new(drafts.unwrap_or_default()))
                    .map_err(|_| ()),
            ),
            JobKind::Write {
                drafts,
                editor_revision,
            } => Completion::Written(
                job.generation,
                editor_revision,
                PluginData::open()
                    .and_then(|data| data.set(model::DATA_KEY, drafts.as_ref()))
                    .is_ok(),
            ),
        };
        RESULTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(result);
        refresh::redraw();
    }
}

/// Drain from the shared native UI render queue. Closed/replaced generations never receive writes.
pub fn drain() {
    let results: Vec<_> = RESULTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .drain(..)
        .collect();
    if results.is_empty() {
        return;
    }
    let mut sessions = SESSIONS.lock().unwrap_or_else(PoisonError::into_inner);
    for result in results {
        apply_completion(&mut sessions, result);
    }
    drop(sessions);
    refresh::redraw();
}

fn apply_completion(sessions: &mut [Session], result: Completion) {
    let generation = match &result {
        Completion::Loaded(g, _, _) | Completion::Written(g, _, _) => *g,
    };
    let Some(state) = sessions.iter_mut().find(|s| s.generation == generation) else {
        return;
    };
    match result {
        Completion::Loaded(_, revision, result) => {
            if revision != state.load_revision {
                return;
            }
            match result {
                Ok(drafts) => {
                    state.drafts = drafts;
                    state.loaded = true;
                    state.notice.clear();
                }
                Err(()) => {
                    // A malformed private record file must not become an empty writable array.
                    state.notice = "Could not load saved drafts. Existing data was kept.".into();
                }
            }
        }
        Completion::Written(_, revision, true) => {
            state.notice.clear();
            // A save owns only the editor it captured, not text typed or another row opened
            // while its asynchronous transaction was pending.
            if revision == Some(state.editor_revision) {
                state.editing = None;
                state.name.clear();
                state.content = Arc::from("");
                state.editor_revision = state.editor_revision.wrapping_add(1);
                state.sync |= NAME_SYNC | CONTENT_SYNC;
            }
        }
        Completion::Written(_, _, false) => {
            // Match optimistic source records and unchanged editor on a rejected write.
            state.notice = "Could not save drafts. The editor was kept.".into();
        }
    }
}

fn field_changed(token: u64, value: &str) {
    let generation = (token >> 32) as u32;
    let field = token as u32;
    if field == u32::from(MAXIMUM_SYNC) {
        if !crate::plugin_settings::is_open("DraftWorkspace", generation) {
            return;
        }
        if let Some(about) = ABOUT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            && about.generation == generation
        {
            about.sync = true;
        }
        let number = model::maximum_from_number(value.trim().parse().unwrap_or(f64::NAN));
        let saved = serde_json::Number::from_f64(number).is_some_and(|number| {
            gpui::set_plugin_setting("DraftWorkspace", "maxDrafts", number.into())
        });
        crate::plugin_settings::resync_option("DraftWorkspace", "maxDrafts");
        about_report(
            generation,
            if saved {
                ""
            } else {
                "Could not save the preference."
            },
        );
        return;
    }
    let mut sessions = SESSIONS.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(state) = sessions.last_mut().filter(|s| s.generation == generation) else {
        return;
    };
    if !change_field(state, field, value) {
        return;
    }
    drop(sessions);
    refresh::redraw();
}

fn change_field(state: &mut Session, field: u32, value: &str) -> bool {
    match field {
        n if n == u32::from(NAME_SYNC) => state.name = value.into(),
        n if n == u32::from(CONTENT_SYNC) => state.content = value.into(),
        n if n == u32::from(SEARCH_SYNC) => {
            state.search = value.into();
            return true;
        }
        _ => return false,
    }
    state.editor_revision = state.editor_revision.wrapping_add(1);
    true
}
unsafe extern "C" fn switched(
    data: *const u64,
    checked: u8,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: native Rc owns this immutable token.
        let token = unsafe { data.read_unaligned() };
        let generation = (token >> 32) as u32;
        if !crate::plugin_settings::is_open("DraftWorkspace", generation) {
            return;
        }
        let key = match token as u32 {
            0 => "showChatButton",
            1 => "newestFirst",
            _ => return,
        };
        let saved = gpui::set_plugin_setting("DraftWorkspace", key, (checked != 0).into());
        about_report(
            generation,
            if saved {
                ""
            } else {
                "Could not save the preference."
            },
        );
    });
    // Settings is a cached view: a platform redraw alone reuses its last frame, so the
    // switch and any save error showed only after the next input. Notify the owner.
    let _ = std::panic::catch_unwind(|| crate::modal::notify_input(window, app));
}
static SWITCH: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: switched as *const c_void,
    call_mut: switched as *const c_void,
    call: switched as *const c_void,
    extra: ptr::null(),
};

#[derive(Clone)]
struct DraftRow {
    drafts: Arc<Vec<SavedDraft>>,
    index: usize,
}
impl DraftRow {
    fn draft(&self) -> Option<&SavedDraft> {
        self.drafts.get(self.index)
    }
}
enum Action {
    Save,
    Cancel,
    Insert(DraftRow),
    Edit(DraftRow),
    Delete(DraftRow),
    Open,
}
struct Payload {
    generation: u32,
    panel: u64,
    action: Action,
}

// An explicit Insert must leave the composer reachable on the one-shot delayed draw.
// Ordinary dismissal still pops just the child. Never dismiss a different Settings
// panel or bypass the receiver's open-panel, route and current-model checks.
fn close_for_insert(panel: u64, about_panel: Option<u64>) -> bool {
    if modal::active_id() != Some(panel) {
        return false;
    }
    modal::close();
    if let Some(parent) = about_panel {
        if modal::active_id() != Some(parent) {
            return false;
        }
        modal::close();
    }
    true
}
unsafe extern "C" fn drop_payload(data: *mut Payload) {
    // SAFETY: native Rc drops this initialized payload exactly once before freeing its allocation.
    unsafe { ptr::drop_in_place(data) };
}
static BUTTON: RcFnVtbl = RcFnVtbl {
    drop_in_place: drop_payload as *const c_void,
    size: size_of::<Payload>(),
    align: align_of::<Payload>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn clicked(
    data: *const Payload,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: host callback Rc holds this payload for the complete synchronous callback.
        let payload = unsafe { &*data };
        if matches!(payload.action, Action::Open) {
            if modal::active_id() != Some(payload.panel)
                || !crate::plugin_settings::is_open("DraftWorkspace", payload.generation)
            {
                return;
            }
            let provider = *OPEN_CURRENT.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(provider) = provider.filter(|provider| (provider.available)()) {
                // SAFETY: this native button callback owns these live Window/App borrows.
                if unsafe { (provider.execute)(window, app) }.is_err() {
                    about_report(payload.generation, "Could not open Draft Workspace.");
                }
            }
            return;
        }
        let mut sessions = SESSIONS.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(state) = sessions
            .last_mut()
            .filter(|s| s.generation == payload.generation)
        else {
            return;
        };
        match &payload.action {
            Action::Open => unreachable!("handled before acquiring workspace state"),
            Action::Cancel => {
                state.editing = None;
                state.name.clear();
                state.content = Arc::from("");
                state.editor_revision = state.editor_revision.wrapping_add(1);
                state.sync |= NAME_SYNC | CONTENT_SYNC;
            }
            Action::Edit(row) => {
                let Some(draft) = row.draft() else { return };
                state.editing = Some(draft.id.clone());
                state.name = draft.name.clone();
                state.content = Arc::from(draft.content.as_str());
                state.editor_revision = state.editor_revision.wrapping_add(1);
                state.sync |= NAME_SYNC | CONTENT_SYNC;
            }
            Action::Insert(row) => {
                let Some(insert) = state.insert else { return };
                let about_panel = state.about_panel;
                let Some(content) = row.draft().map(|draft| draft.content.clone()) else {
                    return;
                };
                drop(sessions);
                crate::composer_lifecycle::observation::dispatch_status(
                    "draft_insert_selected",
                    None,
                );
                // Closing from a click otherwise waits for the next input to repaint.
                let _ = modal::notify_input(window, app);
                if !close_for_insert(payload.panel, about_panel) {
                    return;
                }
                // Provider owns the source's one-shot 100ms UI scheduling and real insertion.
                if let Err(error) = composer_service::queue_insert(content, insert) {
                    crate::composer_lifecycle::observation::dispatch_status(
                        "queue_rejected",
                        Some(&error),
                    );
                } else if about_panel.is_some() {
                    modal::success_toast("Close Settings within 30 seconds to insert your draft.");
                }
                return;
            }
            Action::Save | Action::Delete(_) => {
                if !state.loaded {
                    return;
                }
                let editor_revision =
                    matches!(payload.action, Action::Save).then_some(state.editor_revision);
                state.drafts = Arc::new(if let Action::Delete(row) = &payload.action {
                    let Some(draft) = row.draft() else { return };
                    model::remove(&state.drafts, &draft.id)
                } else {
                    if !model::can_save(&state.content) {
                        return;
                    }
                    // Source edit only updates time; it neither generates an ID nor formats a default name.
                    let new_record = !is_editing(state);
                    let id = if new_record {
                        let Some(id) = new_id(now()) else {
                            state.notice = "Could not create the draft.".into();
                            drop(sessions);
                            refresh::redraw();
                            return;
                        };
                        id
                    } else {
                        String::new()
                    };
                    let locale_time = if new_record && !model::can_save(&state.name) {
                        local_date(now())
                    } else {
                        String::new()
                    };
                    let milliseconds = now();
                    model::save(
                        &state.drafts,
                        state.editing.as_deref(),
                        &state.name,
                        &state.content,
                        NewDraft {
                            id: &id,
                            channel_id: state.channel_id.as_deref(),
                            locale_time: &locale_time,
                            updated_at: milliseconds,
                        },
                        options().max_drafts,
                    )
                });
                let job = Job {
                    generation: state.generation,
                    kind: JobKind::Write {
                        drafts: state.drafts.clone(),
                        editor_revision,
                    },
                };
                drop(sessions);
                enqueue(job);
                refresh::redraw();
                return;
            }
        }
        drop(sessions);
        refresh::redraw();
    });
}

fn is_editing(state: &Session) -> bool {
    state.editing.as_deref().is_some_and(|id| !id.is_empty())
}
fn action_row() -> Option<RawDiv> {
    let mut row = gpui::h_row(8.0, false)?;
    gpui::style_div(&mut row, |style| {
        crate::native_controls::wrap_row(style);
    });
    Some(row)
}
fn text(parent: RawDiv, value: &str, size: f32) -> Option<RawDiv> {
    Some(gpui::push_div(parent, gpui::label(value, size)?))
}
fn card(title: &str) -> Option<RawDiv> {
    let mut card = gpui::card(10.0, 14.0, 10.0, 0.2)?;
    let mut title = gpui::label(title, 16.0)?;
    gpui::style_div(&mut title, |style| style.font_weight(600.0));
    card = gpui::push_div(card, title);
    Some(card)
}
fn button(
    parent: RawDiv,
    id: &str,
    title: &str,
    generation: u32,
    action: Action,
    variant: BtnVariant,
    disabled: bool,
) -> Option<RawDiv> {
    // A missing disabled field must not hide About or the entire editor. Render a plain
    // label with no native Button or callback until the action becomes available.
    if disabled && !gpui::stateful_buttons_available() {
        return text(parent, &format!("{title} (unavailable)"), 14.0);
    }
    let panel = modal::active_id()?;
    // SAFETY: allocate only after native builder preflight; the native Button takes one owned Rc.
    let button = unsafe {
        gpui::build_raw_button_payload_state(
            id,
            title,
            variant,
            BtnSize::Small,
            &raw const BUTTON,
            || {
                let allocation =
                    gpui::alloc_bytes(align_of::<Payload>(), 16 + size_of::<Payload>())?;
                allocation.cast::<usize>().write(1);
                allocation.add(8).cast::<usize>().write(1);
                allocation.add(16).cast::<Payload>().write(Payload {
                    generation,
                    panel,
                    action,
                });
                Some(allocation.cast())
            },
            disabled,
        )
    }?;
    Some(gpui::push_raw_button(parent, button))
}
#[allow(clippy::too_many_arguments)]
fn field(
    mut parent: RawDiv,
    state: &Session,
    key: &str,
    initial: &str,
    placeholder: &'static str,
    kind: u8,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<RawDiv> {
    // SAFETY: only native render supplies these current Window/App references.
    let mut input = unsafe {
        if kind == CONTENT_SYNC {
            fields::multiline_input_autosize(key, initial, placeholder, window, app)
        } else {
            fields::input(key, initial, placeholder, window, app)
        }
    }?;
    if state.sync & kind != 0 {
        // SAFETY: renderer is outside the field lease; setter suppresses/rebases programmatic edits.
        if unsafe { fields::set_value_checked(key, initial, app) } == Some(true)
            && let Some(current) = SESSIONS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last_mut()
            && current.generation == state.generation
        {
            current.sync &= !kind;
        }
    }
    // SAFETY: observer token belongs only to this opening generation; no borrowed UI survives.
    unsafe {
        fields::observe_with_token(
            key,
            (u64::from(state.generation) << 32) | u64::from(kind),
            field_changed,
            app,
        )
    }?;
    gpui::push_any(&mut parent, &mut input).then_some(parent)
}
/// Custom settingsAboutComponent rendered by the shared plugin modal before normal Settings.
pub fn settings_about(generation: u32, window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let (sync, notice) = {
        let mut held = ABOUT.lock().unwrap_or_else(PoisonError::into_inner);
        if held
            .as_ref()
            .is_none_or(|about| about.generation != generation)
        {
            *held = Some(About {
                generation,
                sync: true,
                notice: String::new(),
            });
        }
        let about = held.as_ref()?;
        (about.sync, about.notice.clone())
    };
    let options = options();
    let mut body = gpui::v_stack(16.0)?;
    let mut access = card("Access and display")?;
    for (index, label, checked) in [
        (0u64, "Chat bar button", options.show_chat_button),
        (1, "Newest first", options.newest_first),
    ] {
        access = gpui::push_div(
            access,
            gpui::raw_switch_row(
                &format!("embercord-draft-setting-{index}"),
                label,
                None,
                checked,
                &raw const SWITCH,
                (u64::from(generation) << 32) | index,
            )?,
        );
    }
    access = text(access, "Maximum saved drafts", 14.0)?;
    let value = options.max_drafts.to_string();
    // SAFETY: shared plugin render supplies live current Window/App; no field lease is held here.
    let mut input = unsafe { fields::input(MAXIMUM, &value, "100", window, app) }?;
    if sync || unsafe { fields::value(MAXIMUM, app) }.as_deref() != Some(value.as_str()) {
        if unsafe { fields::set_value_checked(MAXIMUM, &value, app) } == Some(true)
            && let Some(about) = ABOUT
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_mut()
            && about.generation == generation
        {
            about.sync = false;
        }
    }
    unsafe {
        fields::observe_with_token(
            MAXIMUM,
            (u64::from(generation) << 32) | u64::from(MAXIMUM_SYNC),
            field_changed,
            app,
        )
    }?;
    if !gpui::push_any(&mut access, &mut input) {
        return None;
    }
    body = gpui::push_div(body, access);
    let mut row = action_row()?;
    row = button(
        row,
        "embercord-draft-open",
        "Open Draft Workspace",
        generation,
        Action::Open,
        BtnVariant::Primary,
        !OPEN_CURRENT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|provider| (provider.available)()),
    )?;
    body = gpui::push_div(body, row);
    if !notice.is_empty() {
        body = text(body, &notice, 14.0)?;
    }
    Some(body)
}
fn render(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    drain();
    let options = options();
    let state = render_snapshot(options.newest_first)?;
    let mut body = gpui::v_stack(16.0)?;
    gpui::style_div(&mut body, |style| {
        style.length(style.at.size[0], gpui::W_FULL)
    });

    let mut editor = card(if is_editing(&state) {
        "Edit draft"
    } else {
        "New draft"
    })?;
    editor = text(editor, "Name", 14.0)?;
    editor = field(
        editor,
        &state,
        NAME,
        &state.name,
        "Follow-up, announcement, reply…",
        NAME_SYNC,
        window,
        app,
    )?;
    editor = text(editor, "Draft text", 14.0)?;
    editor = field(
        editor,
        &state,
        CONTENT,
        &state.content,
        "Write or paste a reusable draft",
        CONTENT_SYNC,
        window,
        app,
    )?;
    let mut actions = action_row()?;
    actions = button(
        actions,
        "embercord-draft-save",
        if is_editing(&state) {
            "Save changes"
        } else {
            "Save draft"
        },
        state.generation,
        Action::Save,
        BtnVariant::Primary,
        !state.loaded || !model::can_save(&state.content),
    )?;
    if is_editing(&state) {
        actions = button(
            actions,
            "embercord-draft-cancel",
            "Cancel edit",
            state.generation,
            Action::Cancel,
            BtnVariant::Secondary,
            false,
        )?;
    }
    editor = gpui::push_div(editor, actions);
    body = gpui::push_div(body, editor);
    let mut saved = card(&format!("Saved drafts ({})", state.drafts.len()))?;
    saved = text(saved, "Search drafts", 14.0)?;
    saved = field(
        saved,
        &state,
        SEARCH,
        &state.search,
        "Search names and text",
        SEARCH_SYNC,
        window,
        app,
    )?;
    if state.drafts.is_empty() {
        saved = text(saved, "No saved drafts yet.", 14.0)?;
    }
    for &source_index in state.visible.as_ref()?.indices.iter() {
        let draft = &state.drafts[source_index];
        let row = DraftRow {
            drafts: Arc::clone(&state.drafts),
            index: source_index,
        };
        let mut item = gpui::card(10.0, 12.0, 8.0, 0.2)?;
        let mut header = gpui::h_row(8.0, true)?;
        let mut name = gpui::label(&draft.name, 14.0)?;
        gpui::style_div(&mut name, |style| style.font_weight(600.0));
        header = gpui::push_div(header, name);
        header = text(header, &local_date(draft.updated_at), 12.0)?;
        item = gpui::push_div(item, header);
        item = gpui::push_div(
            item,
            gpui::preformatted_scroll_text(
                &format!("embercord-draft-preview-{}", draft.id),
                &draft.content,
                96.0,
            )?,
        );
        let mut actions = action_row()?;
        for (suffix, label, action, variant, disabled) in [
            (
                "insert",
                "Insert",
                Action::Insert(row.clone()),
                BtnVariant::Primary,
                state.insert.is_none(),
            ),
            (
                "edit",
                "Edit",
                Action::Edit(row.clone()),
                BtnVariant::Primary,
                false,
            ),
            (
                "delete",
                "Delete",
                Action::Delete(row),
                BtnVariant::CriticalPrimary,
                !state.loaded,
            ),
        ] {
            actions = button(
                actions,
                &format!("embercord-draft-row-{suffix}"),
                label,
                state.generation,
                action,
                variant,
                disabled,
            )?;
        }
        let item = crate::input::identified_div(
            gpui::push_div(item, actions),
            &format!("embercord-draft-row-{}", draft.id),
        )?;
        saved = gpui::push_div(saved, item);
    }
    body = gpui::push_div(body, saved);
    if !state.notice.is_empty() {
        body = text(body, &state.notice, 14.0)?;
    }
    gpui::style_div(&mut body, |style| {
        style.lengths(&style.at.padding, gpui_px(4.0))
    });
    Some(body)
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as f64
}
fn new_id(milliseconds: f64) -> Option<String> {
    let mut random = 0u64;
    // SAFETY: OS RNG writes exactly this eight-byte scalar, retaining no buffer or process handle.
    if unsafe { BCryptGenRandom(ptr::null_mut(), (&raw mut random).cast(), 8, 2) } < 0 {
        return None;
    }
    let mut fraction = (random >> 11) as f64 / (1u64 << 53) as f64;
    let mut suffix = String::new();
    for _ in 0..11 {
        if fraction == 0.0 {
            break;
        }
        fraction *= 36.0;
        let digit = fraction.floor() as u8;
        suffix.push(char::from(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        }));
        fraction -= f64::from(digit);
    }
    Some(format!("{milliseconds:.0}-{suffix}"))
}
#[repr(C)]
#[derive(Default)]
struct NativeTime {
    year: u16,
    month: u16,
    weekday: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}
#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}
fn local_date(milliseconds: f64) -> String {
    if !milliseconds.is_finite() {
        return "Invalid Date".into();
    }
    let ticks = ((milliseconds + 11_644_473_600_000.0) * 10_000.0) as u64;
    let file = FileTime {
        low: ticks as u32,
        high: (ticks >> 32) as u32,
    };
    let mut utc = NativeTime::default();
    let mut local = NativeTime::default();
    let mut date = [0u16; 128];
    let mut time = [0u16; 128];
    // SAFETY: Windows receives fixed valid output buffers and no retained pointers. Null locale
    // selects this user's native locale; timezone conversion uses the system's current rules.
    unsafe {
        if FileTimeToSystemTime(&file, &raw mut utc) == 0
            || SystemTimeToTzSpecificLocalTime(ptr::null(), &utc, &raw mut local) == 0
        {
            return "Invalid Date".into();
        }
        let d = GetDateFormatEx(
            ptr::null(),
            1,
            &local,
            ptr::null(),
            date.as_mut_ptr(),
            date.len() as i32,
            ptr::null(),
        );
        let t = GetTimeFormatEx(
            ptr::null(),
            0,
            &local,
            ptr::null(),
            time.as_mut_ptr(),
            time.len() as i32,
        );
        if d <= 0 || t <= 0 {
            return "Invalid Date".into();
        }
        format!(
            "{}, {}",
            String::from_utf16_lossy(&date[..d as usize - 1]),
            String::from_utf16_lossy(&time[..t as usize - 1])
        )
    }
}
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(algorithm: *mut c_void, buffer: *mut u8, length: u32, flags: u32) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn FileTimeToSystemTime(file: *const FileTime, time: *mut NativeTime) -> i32;
    fn SystemTimeToTzSpecificLocalTime(
        zone: *const c_void,
        utc: *const NativeTime,
        local: *mut NativeTime,
    ) -> i32;
    fn GetDateFormatEx(
        locale: *const u16,
        flags: u32,
        date: *const NativeTime,
        format: *const u16,
        output: *mut u16,
        size: i32,
        calendar: *const u16,
    ) -> i32;
    fn GetTimeFormatEx(
        locale: *const u16,
        flags: u32,
        time: *const NativeTime,
        format: *const u16,
        output: *mut u16,
        size: i32,
    ) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_closes_only_its_own_about_parent_while_normal_close_restores_it() {
        let open = |title| {
            modal::open(title, |_, _| None, || {});
            modal::active_id().unwrap()
        };
        let about = open("DraftWorkspace");
        let first = open("Draft Workspace");
        modal::close();
        assert_eq!(modal::active_id(), Some(about));

        let second = open("Draft Workspace");
        assert!(!close_for_insert(first, Some(about)));
        assert_eq!(modal::active_id(), Some(second));
        assert!(close_for_insert(second, Some(about)));
        assert!(!modal::has_open_panel());

        let replacement = open("DraftWorkspace");
        let other = open("Draft Workspace");
        assert!(!close_for_insert(other, Some(about)));
        assert_eq!(modal::active_id(), Some(replacement));
        modal::close();
        assert!(close_for_insert(open("Draft Workspace"), None));
        assert!(!modal::has_open_panel());
    }

    fn record(id: &str) -> SavedDraft {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "name": "Synthetic draft",
            "content": " exact\ntext ",
            "updatedAt": 1,
            "syntheticUnknown": {"keep": [false, null, 0]}
        }))
        .unwrap()
    }

    fn session(generation: u32, drafts: Vec<SavedDraft>) -> Session {
        Session {
            generation,
            about_panel: None,
            channel_id: None,
            name: "Synthetic editor".into(),
            content: Arc::from("Original editor text"),
            search: String::new(),
            editing: None,
            drafts: Arc::new(drafts),
            visible: None,
            loaded: true,
            load_revision: 0,
            editor_revision: 0,
            sync: 0,
            notice: String::new(),
            insert: None,
        }
    }

    #[test]
    fn completed_save_resets_only_the_editor_revision_it_persisted() {
        let mut sessions = vec![session(1, vec![record("saved")])];
        let saved_revision = sessions[0].editor_revision;
        assert!(change_field(
            &mut sessions[0],
            u32::from(CONTENT_SYNC),
            "New text entered while saving"
        ));
        apply_completion(
            &mut sessions,
            Completion::Written(1, Some(saved_revision), true),
        );
        assert_eq!(&*sessions[0].content, "New text entered while saving");
        assert_eq!(sessions[0].name, "Synthetic editor");

        let next_revision = sessions[0].editor_revision;
        // A search change does not transfer ownership of the editor being saved.
        assert!(change_field(
            &mut sessions[0],
            u32::from(SEARCH_SYNC),
            "Search only"
        ));
        apply_completion(
            &mut sessions,
            Completion::Written(1, Some(next_revision), false),
        );
        assert_eq!(&*sessions[0].content, "New text entered while saving");
        assert!(!sessions[0].notice.is_empty());
        apply_completion(
            &mut sessions,
            Completion::Written(1, Some(next_revision), true),
        );
        assert!(sessions[0].content.is_empty() && sessions[0].name.is_empty());
        assert_eq!(sessions[0].search, "Search only");
        assert_ne!(sessions[0].editor_revision, next_revision);

        assert!(change_field(
            &mut sessions[0],
            u32::from(CONTENT_SYNC),
            "Another draft"
        ));
        apply_completion(
            &mut sessions,
            Completion::Written(1, Some(next_revision), true),
        );
        assert_eq!(&*sessions[0].content, "Another draft");
    }

    #[test]
    fn resumed_parent_waits_for_its_fresh_load_before_mutating_the_saved_array() {
        let original = record("parent");
        let child = record("child");
        let latest = Arc::new(vec![child.clone(), original.clone()]);
        let mut sessions = vec![
            session(1, vec![original.clone()]),
            session(2, latest.as_ref().clone()),
        ];
        let reload = close_session(&mut sessions).expect("parent must refresh after child closes");
        assert_eq!(reload.generation, 1);
        let JobKind::Load { revision } = reload.kind else {
            panic!("resuming a parent must enqueue a load, never a write");
        };
        assert!(!sessions[0].loaded);
        assert_eq!(&*sessions[0].content, "Original editor text");

        // Neither the old initial load nor a completion for the closed child can make the
        // resumed editor writable or reset its text while the ordered refresh is pending.
        apply_completion(
            &mut sessions,
            Completion::Loaded(1, 0, Ok(Arc::new(vec![original.clone()]))),
        );
        apply_completion(&mut sessions, Completion::Written(2, Some(0), true));
        assert!(!sessions[0].loaded);
        assert_eq!(&*sessions[0].content, "Original editor text");

        apply_completion(
            &mut sessions,
            Completion::Loaded(1, revision, Ok(Arc::clone(&latest))),
        );
        assert!(sessions[0].loaded);
        assert_eq!(sessions[0].drafts.as_ref(), latest.as_ref());
        assert_eq!(&*sessions[0].content, "Original editor text");
        let next = model::save(
            &sessions[0].drafts,
            None,
            &sessions[0].name,
            &sessions[0].content,
            NewDraft {
                id: "next",
                channel_id: None,
                locale_time: "Synthetic time",
                updated_at: 2.0,
            },
            100.0,
        );
        assert_eq!(&next[1..], latest.as_slice());

        sessions.push(session(3, Vec::new()));
        let reload = close_session(&mut sessions).unwrap();
        let JobKind::Load { revision } = reload.kind else {
            unreachable!()
        };
        apply_completion(&mut sessions, Completion::Loaded(1, revision, Err(())));
        assert!(!sessions[0].loaded);
        assert_eq!(sessions[0].drafts.as_ref(), latest.as_ref());
        assert_eq!(&*sessions[0].content, "Original editor text");
    }
}
