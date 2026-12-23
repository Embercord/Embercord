//! Opt-in native MessageLogger trials within the authenticated Workspace.

use crate::{
    composer_draft::WorkspacePrepared,
    context_menu::{self, Contribution, MessageMenuContext},
    message_logger_ui::{self, Scope},
    message_logger_watch::{Edit, EditOutcome, Watch},
    workspace_route::{self, OfficialSelection},
};
use embercord_features::message_logger::{
    EditHistory, EditOptions, HistorySession, MessageEdit, MessageKey, UpdateMetadata,
};
use std::{
    cell::Cell,
    collections::{BTreeMap, VecDeque},
    ffi::c_void,
    mem,
    num::NonZeroU64,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

enum Capture {
    Ready,
    Requested(MessageKey),
    Waiting(ScopedKey),
    Boundary(ScopedKey),
    Staged(ScopedKey, String),
    WatchRequested(NonZeroU64),
    Watching(Watch),
    Complete,
}

#[derive(Clone, Copy)]
struct ScopedKey {
    key: MessageKey,
    workspace: [u32; 2],
}

impl ScopedKey {
    fn matches(self, route: OfficialSelection) -> bool {
        self.workspace == route.workspace && route.channel == Some(self.key.channel().get())
    }
}

struct Fixture {
    capture: Capture,
    watch_mode: bool,
    history: EditHistory,
    account: Option<NonZeroU64>,
    session: Option<HistorySession>,
    reports: VecDeque<WatchReport>,
    next_arm: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum WatchEnd {
    ScopeLost,
    Published,
    PolicyRefused,
}

#[derive(Clone, serde::Serialize)]
struct WatchReport {
    arm: u32,
    seeded_rows: usize,
    accepted_edits: BTreeMap<EditOutcome, u32>,
    end: Option<WatchEnd>,
}

pub(crate) struct GatewayView {
    pub(crate) token: Arc<()>,
    pub(crate) account: NonZeroU64,
    pub(crate) guild: Option<NonZeroU64>,
    pub(crate) eligibility: Result<(), EditOutcome>,
}

const RETAINED_REPORTS: usize = 4;
static FIXTURE: OnceLock<Mutex<Fixture>> = OnceLock::new();
static WORKSPACE_STORE: OnceLock<WorkspacePrepared> = OnceLock::new();
static CAPTURE_PENDING: AtomicBool = AtomicBool::new(false);
static REPORT_DIRTY: AtomicBool = AtomicBool::new(false);
static STILL_APPENDED: AtomicBool = AtomicBool::new(false);
static STILL_HOVER: AtomicU32 = AtomicU32::new(0);
static STOCK_EDITED_MARKER: AtomicBool = AtomicBool::new(false);
static STOCK_CAPTION_CHECKS: AtomicU32 = AtomicU32::new(0);
static STOCK_CAPTION_OWNER_CHECKS: AtomicU32 = AtomicU32::new(0);

thread_local! {
    static STILL_FIXTURE: Cell<Option<(Scope, MessageKey)>> = const { Cell::new(None) };
}

pub(super) fn has_still_fixture(scope: Scope, key: MessageKey) -> bool {
    STILL_FIXTURE.get() == Some((scope, key))
}

/// One disposable preview may exist for the lifetime of this isolated capture.
pub(super) fn current_still() -> Option<(Scope, MessageKey)> {
    let (scope, key) = STILL_FIXTURE.get()?;
    (message_logger_ui::retained_scope_for_current_session() == Some(scope)
        && crate::command_runtime::no_send_guard_status().0)
        .then_some((scope, key))
}

pub(super) fn still_hover(stage: u32) {
    if STILL_HOVER.fetch_or(stage, Ordering::Relaxed) & stage == 0 {
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

pub(super) fn clear_still_fixture(account: NonZeroU64, key: MessageKey) {
    if STILL_FIXTURE
        .get()
        .is_some_and(|(scope, attached)| scope.account == account && attached == key)
    {
        STILL_FIXTURE.set(None);
    }
}

pub(super) fn still_appended() {
    if !STILL_APPENDED.swap(true, Ordering::Relaxed) {
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn stock_edited_marker_observed() -> bool {
    STOCK_EDITED_MARKER.load(Ordering::Relaxed)
}

pub(crate) fn stock_edited_marker() {
    if !STOCK_EDITED_MARKER.swap(true, Ordering::Relaxed) {
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn stock_caption_checks(checks: u32) {
    if STOCK_CAPTION_CHECKS.fetch_or(checks, Ordering::Relaxed) & checks != checks {
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn stock_caption_owner_checks(checks: u32) {
    if STOCK_CAPTION_OWNER_CHECKS.fetch_or(checks, Ordering::Relaxed) & checks != checks {
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

// Only fixed stage names and bounded aggregate counts leave this process.
#[derive(Clone, Copy, serde::Serialize)]
pub(crate) enum Stage {
    RowConversion,
    MenuOffered,
    ActionEntered,
    Pending,
    ScopeAuthorized,
    ScopeUnavailable,
    ScopeChanged,
    PendingConversion,
    RowValidated,
    CandidateKey,
    KeyMatched,
    ReaderUnavailable,
    CopyRefused,
    ContentCopied,
    OutputMismatch,
    OutputMatched,
    EmptyContent,
    WatchSeeded,
    GatewayAcceptedEdit,
    GatewayKeyMatched,
    VisibleUpdateMatched,
    Published,
    PublishRefused,
    ClearOffered,
    Cleared,
    EarlierDeletedFixtureBoundary,
    NativeAttachmentsCopied,
    NativeAttachmentRenderer,
    NativeAttachmentProjectionEntered,
    NativeAttachmentProjectionPublished,
    NativeAttachmentRoundTrip,
    NativeAttachmentProjectionEmpty,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachmentProbe {
    Unavailable,
    Copied,
    Decoded,
}

static SEEN: AtomicU32 = AtomicU32::new(0);
static STAGES: Mutex<Vec<Stage>> = Mutex::new(Vec::new());
static ATTACHMENT_PUBLICATIONS: AtomicU32 = AtomicU32::new(0);
static ATTACHMENT_MEDIA: AtomicU32 = AtomicU32::new(0);
static ATTACHMENT_MEDIA_CHECKS: AtomicU32 = AtomicU32::new(0);
static ATTACHMENT_READY_CHECKS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
#[repr(u32)]
pub(crate) enum AttachmentMediaStage {
    Indexed = 1,
    Published = 2,
}

#[derive(Clone, Copy)]
#[repr(u32)]
pub(crate) enum AttachmentReadyStage {
    Projection = 1,
    NamedTile = 2,
    OverlayLookup = 4,
    ReadyOwner = 8,
    CpuFrame = 16,
    InlineFrame = 32,
    PaintParent = 64,
    MatchingPaint = 128,
    PaintClip = 256,
}

pub(crate) fn attachment_media_published() -> bool {
    ATTACHMENT_MEDIA.load(Ordering::Relaxed) & AttachmentMediaStage::Published as u32 != 0
}

pub(crate) fn attachment_media(stage: AttachmentMediaStage) {
    let bit = stage as u32;
    if ATTACHMENT_MEDIA.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn attachment_media_checks(checks: u32) {
    if ATTACHMENT_MEDIA_CHECKS.fetch_or(checks, Ordering::Relaxed) & checks != checks {
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn attachment_ready_observed() -> bool {
    ATTACHMENT_READY_CHECKS.load(Ordering::Relaxed) & AttachmentReadyStage::InlineFrame as u32 != 0
}

pub(crate) fn attachment_paint_observed() -> bool {
    ATTACHMENT_READY_CHECKS.load(Ordering::Relaxed) & AttachmentReadyStage::PaintClip as u32 != 0
}

pub(crate) fn attachment_ready_step(stage: AttachmentReadyStage) {
    let step = stage as u32;
    if ATTACHMENT_READY_CHECKS.fetch_or(step, Ordering::Relaxed) & step == 0 {
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn attachment_publication(route: usize) {
    let bit = 1 << route;
    if ATTACHMENT_PUBLICATIONS.load(Ordering::Relaxed) & bit == 0
        && ATTACHMENT_PUBLICATIONS.fetch_or(bit, Ordering::Relaxed) & bit == 0
    {
        mark(Stage::NativeAttachmentProjectionPublished);
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn mark(stage: Stage) {
    let bit = 1 << (stage as u32);
    if SEEN.load(Ordering::Relaxed) & bit == 0
        && let Ok(mut stages) = STAGES.lock()
        && SEEN.fetch_or(bit, Ordering::Relaxed) & bit == 0
    {
        stages.push(stage);
    }
}

fn flush() {
    static WRITTEN: AtomicU32 = AtomicU32::new(0);
    let seen = SEEN.load(Ordering::Relaxed);
    let dirty = REPORT_DIRTY.swap(false, Ordering::AcqRel);
    if seen == WRITTEN.load(Ordering::Relaxed) && !dirty {
        return;
    }
    let reports = FIXTURE
        .get()
        .and_then(|fixture| fixture.lock().ok())
        .map(|state| state.reports.clone())
        .unwrap_or_default();
    let publications = ATTACHMENT_PUBLICATIONS.load(Ordering::Relaxed);
    if let Ok(stages) = STAGES.lock()
        && let Ok(directory) = embercord_core::data_directory()
        && let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
            "stages": *stages,
            "arms": reports,
            "attachment_publications": publications,
            "attachment_media_indexed": ATTACHMENT_MEDIA.load(Ordering::Relaxed) & AttachmentMediaStage::Indexed as u32 != 0,
            "attachment_media_published": attachment_media_published(),
            "attachment_media_checks": ATTACHMENT_MEDIA_CHECKS.load(Ordering::Relaxed),
            "attachment_ready_checks": ATTACHMENT_READY_CHECKS.load(Ordering::Relaxed),
            "attachment_ready_observed": attachment_ready_observed(),
            "attachment_paint_observed": attachment_paint_observed(),
            "synthetic_still_appended": STILL_APPENDED.load(Ordering::Relaxed),
            "synthetic_still_hover": STILL_HOVER.load(Ordering::Relaxed),
            "stock_edited_marker_observed": stock_edited_marker_observed(),
            "stock_caption_checks": STOCK_CAPTION_CHECKS.load(Ordering::Relaxed),
            "stock_caption_owner_checks": STOCK_CAPTION_OWNER_CHECKS.load(Ordering::Relaxed),
        }))
        && std::fs::write(directory.join("message-logger-fixture.json"), bytes).is_ok()
    {
        WRITTEN.store(seen, Ordering::Relaxed);
    } else if dirty {
        REPORT_DIRTY.store(true, Ordering::Release);
    }
}

pub(crate) fn enabled() -> bool {
    watch_requested()
        || std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_FIXTURE").as_deref()
            == Some(std::ffi::OsStr::new("1"))
}

pub(crate) fn watch_requested() -> bool {
    std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_WATCH").as_deref()
        == Some(std::ffi::OsStr::new("1"))
}

pub(crate) fn register(reader: WorkspacePrepared) {
    if WORKSPACE_STORE.set(reader).is_err() {
        return;
    }
    FIXTURE.get_or_init(|| {
        Mutex::new(Fixture {
            capture: Capture::Ready,
            watch_mode: watch_requested(),
            history: EditHistory::default(),
            account: None,
            session: None,
            reports: VecDeque::new(),
            next_arm: 0,
        })
    });
    context_menu::register("Embercord:MessageLoggerFixture", menu);
}

pub(crate) fn row_conversion() -> bool {
    if FIXTURE.get().is_none() {
        return false;
    }
    mark(Stage::RowConversion);
    // The deleted range observes the authenticated RowView directly, without copying text.
    let pending =
        CAPTURE_PENDING.load(Ordering::Acquire) && !crate::message_logger_rows::boundary_mode();
    if pending {
        mark(Stage::PendingConversion);
    }
    pending
}

pub(crate) fn requested(key: MessageKey) -> bool {
    FIXTURE
        .get()
        .and_then(|fixture| fixture.lock().ok())
        .is_some_and(|state| match &state.capture {
            Capture::Waiting(wanted) => wanted.key == key,
            Capture::Watching(watch) => watch.wants(key),
            _ => false,
        })
}

pub(crate) fn boundary_pending() -> bool {
    CAPTURE_PENDING.load(Ordering::Acquire)
}

pub(crate) fn boundary_scope(key: MessageKey) -> Option<([u32; 2], NonZeroU64)> {
    let state = FIXTURE.get()?.lock().ok()?;
    let Capture::Waiting(wanted) = state.capture else {
        return None;
    };
    (wanted.key == key).then_some((wanted.workspace, state.account?))
}

pub(crate) fn stage_boundary(key: MessageKey, workspace: [u32; 2], account: NonZeroU64) {
    let Some(mut state) = FIXTURE.get().and_then(|fixture| fixture.lock().ok()) else {
        return;
    };
    let Capture::Waiting(wanted) = state.capture else {
        return;
    };
    if wanted.key != key || wanted.workspace != workspace || state.account != Some(account) {
        return;
    }
    state.capture = Capture::Boundary(wanted);
    CAPTURE_PENDING.store(false, Ordering::Release);
    drop(state);
    mark(Stage::OutputMatched);
    crate::refresh::redraw();
}

pub(crate) fn stage_snapshot(
    key: MessageKey,
    previous_content: String,
    attachment_probe: AttachmentProbe,
) {
    mark(Stage::OutputMatched);
    let attachments_copied = attachment_probe != AttachmentProbe::Unavailable;
    if attachments_copied {
        mark(Stage::NativeAttachmentsCopied);
    }
    if attachment_probe == AttachmentProbe::Decoded {
        mark(Stage::NativeAttachmentRoundTrip);
    }
    let Some(mut state) = FIXTURE.get().and_then(|fixture| fixture.lock().ok()) else {
        return;
    };
    if let Capture::Watching(watch) = &mut state.capture {
        let visible = watch.row(key, previous_content);
        let seeded_rows = watch.seed_count();
        if seeded_rows != 0 {
            mark(Stage::WatchSeeded);
        }
        if let Some(report) = state.reports.back_mut()
            && report.seeded_rows != seeded_rows
        {
            report.seeded_rows = seeded_rows;
            REPORT_DIRTY.store(true, Ordering::Release);
        }
        drop(state);
        if visible {
            mark(Stage::VisibleUpdateMatched);
            crate::refresh::redraw();
        }
        return;
    }
    if previous_content.is_empty() && !file_update_requested() {
        mark(Stage::EmptyContent);
        if attachments_copied
            && matches!(state.capture, Capture::Waiting(wanted) if wanted.key == key)
        {
            state.capture = Capture::Complete;
            CAPTURE_PENDING.store(false, Ordering::Release);
            crate::refresh::redraw();
        }
        return;
    }
    let Capture::Waiting(wanted) = state.capture else {
        return;
    };
    if wanted.key != key {
        return;
    }
    state.capture = Capture::Staged(wanted, previous_content);
    CAPTURE_PENDING.store(false, Ordering::Release);
    drop(state);
    crate::refresh::redraw();
}

pub(crate) fn gateway_view(key: MessageKey) -> Option<GatewayView> {
    let state = FIXTURE.get()?.lock().ok()?;
    let Capture::Watching(watch) = &state.capture else {
        return None;
    };
    Some(GatewayView {
        token: watch.view(),
        account: state.account?,
        guild: watch.guild(),
        eligibility: watch.check_key(key),
    })
}

pub(crate) fn accepted_gateway_edit(view: &Arc<()>, edit: Result<Edit, EditOutcome>) {
    if FIXTURE
        .get()
        .and_then(|fixture| fixture.lock().ok())
        .is_some_and(|mut state| state.accept_gateway_edit(view, edit))
    {
        crate::refresh::redraw();
    }
}

/// # Safety
/// From the verified original Workspace overlay scope. No native pointer or Store
/// lease survives the read. The fixture takes its Rust lock only afterward.
pub(crate) unsafe fn drain(window: *mut c_void, app: *mut c_void) {
    let (Some(reader), Some(fixture)) = (WORKSPACE_STORE.get(), FIXTURE.get()) else {
        return;
    };
    if !fixture
        .lock()
        .is_ok_and(|state| !matches!(state.capture, Capture::Ready))
    {
        // Passive observers report on the next Workspace draw even when no
        // fixture action has been armed.
        flush();
        return;
    }
    let observed = unsafe {
        workspace_route::with_current_render_context(window, app, |context| {
            let route = workspace_route::official_selection(window, app)?;
            let account = reader
                .with_store(context, |arc| {
                    crate::message_click_runtime::official_account(arc)
                })
                .flatten()
                .ok_or("Official Workspace account unavailable")?;
            Ok((route, account))
        })
    };
    let Ok(mut state) = fixture.lock() else {
        return;
    };
    let refresh = match observed {
        Ok((route, account)) => state.observe(route, account),
        Err(_) => {
            mark(Stage::ScopeUnavailable);
            state.reset_account();
            false
        }
    };
    CAPTURE_PENDING.store(
        matches!(state.capture, Capture::Waiting(_) | Capture::Watching(_)),
        Ordering::Release,
    );
    drop(state);
    flush();
    if refresh {
        crate::refresh::redraw();
    }
}

impl Fixture {
    fn accept_gateway_edit(&mut self, view: &Arc<()>, edit: Result<Edit, EditOutcome>) -> bool {
        let Capture::Watching(watch) = &mut self.capture else {
            return false;
        };
        if !watch.is_view(view) {
            return false;
        }
        let outcome = match edit {
            Ok(edit) => watch.accept(edit),
            Err(outcome) => Some(outcome),
        };
        let Some(outcome) = outcome else { return false };
        mark(Stage::GatewayAcceptedEdit);
        if let Some(report) = self.reports.back_mut() {
            let count = report.accepted_edits.entry(outcome).or_default();
            *count = count.saturating_add(1);
            REPORT_DIRTY.store(true, Ordering::Release);
        }
        if outcome == EditOutcome::Queued {
            mark(Stage::GatewayKeyMatched);
            return true;
        }
        false
    }

    fn begin_report(&mut self) {
        self.next_arm = self.next_arm.saturating_add(1);
        if self.reports.len() == RETAINED_REPORTS {
            self.reports.pop_front();
        }
        self.reports.push_back(WatchReport {
            arm: self.next_arm,
            seeded_rows: 0,
            accepted_edits: BTreeMap::new(),
            end: None,
        });
        REPORT_DIRTY.store(true, Ordering::Release);
    }

    fn finish_report(&mut self, end: WatchEnd) {
        if let Some(report) = self.reports.back_mut()
            && report.end.is_none()
        {
            report.end = Some(end);
            REPORT_DIRTY.store(true, Ordering::Release);
        }
    }

    fn reset_account(&mut self) {
        self.finish_report(WatchEnd::ScopeLost);
        self.history.bind_account(None);
        self.account = None;
        self.session = None;
        self.capture = Capture::Ready;
    }

    fn observe(&mut self, route: OfficialSelection, account: Option<NonZeroU64>) -> bool {
        let Some(account) = account else {
            self.reset_account();
            return false;
        };
        if self.account != Some(account) {
            let opening = self.account.is_none()
                && matches!(
                    self.capture,
                    Capture::Requested(_) | Capture::WatchRequested(_)
                );
            self.account = Some(account);
            self.session = self.history.bind_account(Some(account));
            if !opening {
                mark(Stage::ScopeChanged);
                self.finish_report(WatchEnd::ScopeLost);
                self.capture = Capture::Ready;
                return false;
            }
        }
        let mut redraw = false;
        self.capture = match mem::replace(&mut self.capture, Capture::Ready) {
            Capture::Requested(key) if route.channel == Some(key.channel().get()) => {
                mark(Stage::ScopeAuthorized);
                redraw = true;
                Capture::Waiting(ScopedKey {
                    key,
                    workspace: route.workspace,
                })
            }
            Capture::WatchRequested(channel) => {
                let Some(watch) = Watch::new(channel, route) else {
                    mark(Stage::ScopeChanged);
                    return false;
                };
                mark(Stage::ScopeAuthorized);
                redraw = true;
                self.begin_report();
                Capture::Watching(watch)
            }
            capture @ Capture::Waiting(scope) if scope.matches(route) => capture,
            Capture::Boundary(scope) if scope.matches(route) => {
                use crate::message_logger_rows::Seed;
                match crate::message_logger_rows::seed(account, scope.workspace, scope.key) {
                    Seed::EarlierSelected => {
                        mark(Stage::EarlierDeletedFixtureBoundary);
                        Capture::Ready
                    }
                    Seed::Published => {
                        mark(Stage::Published);
                        Capture::Complete
                    }
                    Seed::Refused => {
                        mark(Stage::PublishRefused);
                        Capture::Ready
                    }
                }
            }
            Capture::Staged(scope, previous_content)
                if scope.matches(route) && file_update_requested() =>
            {
                if crate::message_logger_background::seed_test_attachment_removal(
                    account,
                    scope.key,
                    previous_content,
                ) {
                    if crate::message_logger_rows::still_fixture_available()
                        && let Some(live) = message_logger_ui::retained_scope()
                        && live.workspace == scope.workspace
                        && live.account == account
                        && live.channel == scope.key.channel()
                    {
                        STILL_FIXTURE.set(Some((live, scope.key)));
                    }
                    redraw = true;
                    mark(Stage::Published);
                    Capture::Complete
                } else {
                    mark(Stage::PublishRefused);
                    Capture::Ready
                }
            }
            Capture::Staged(scope, previous_content) if scope.matches(route) => {
                if crate::message_logger_background::fixture_cache_requested() {
                    crate::message_logger_background::seed_test_revision(
                        account,
                        scope.key,
                        &previous_content,
                    );
                    redraw = true;
                }
                self.record(MessageEdit {
                    key: scope.key,
                    previous_content: &previous_content,
                    incoming_content: Some(""),
                    edited_at_ms: Some(10),
                    metadata: UpdateMetadata::default(),
                })
            }
            Capture::Watching(mut watch) if watch.matches(route) => match watch.take_visible() {
                Some((edit, previous)) => {
                    let capture = self.record(MessageEdit {
                        key: edit.key,
                        previous_content: &previous,
                        incoming_content: Some(&edit.incoming),
                        edited_at_ms: Some(edit.timestamp_ms),
                        metadata: edit.metadata,
                    });
                    self.finish_report(if matches!(capture, Capture::Complete) {
                        WatchEnd::Published
                    } else {
                        WatchEnd::PolicyRefused
                    });
                    capture
                }
                None => Capture::Watching(watch),
            },
            Capture::Complete => Capture::Complete,
            _ => {
                mark(Stage::ScopeChanged);
                self.finish_report(WatchEnd::ScopeLost);
                Capture::Ready
            }
        };
        redraw
    }

    fn record(&mut self, edit: MessageEdit<'_>) -> Capture {
        let recorded = self.session.as_ref().is_some_and(|session| {
            self.history
                .record_edit(session, &EditOptions::default(), edit)
        });
        if recorded {
            mark(Stage::Published);
            Capture::Complete
        } else {
            mark(Stage::PublishRefused);
            Capture::Ready
        }
    }
}

fn file_update_requested() -> bool {
    crate::message_logger_background::file_fixture_requested()
        && crate::message_logger_background::fixture_cache_requested()
        && !crate::message_logger_background::requested()
        && !crate::message_logger_rows::requested()
}

fn menu(selected: &MessageMenuContext<'_>) -> Vec<Contribution> {
    let Some(channel) = selected.channel_id() else {
        return Vec::new();
    };
    let Some(key) = MessageKey::new(channel, selected.message_id()) else {
        return Vec::new();
    };
    let Some(fixture) = FIXTURE.get() else {
        return Vec::new();
    };
    let Ok(state) = fixture.lock() else {
        return Vec::new();
    };
    if matches!(state.capture, Capture::Ready) {
        let watch_mode = state.watch_mode;
        drop(state);
        mark(Stage::MenuOffered);
        flush();
        return vec![Contribution::action_static(
            "ml-capture-test-revision",
            if watch_mode {
                "Watch Visible Edits"
            } else if crate::message_logger_rows::requested() {
                crate::message_logger_rows::fixture_action_title(key.channel())
            } else if file_update_requested() {
                "Capture Local Test Attachment Removal"
            } else {
                "Capture Local Test Revision"
            },
            move |_, _| {
                mark(Stage::ActionEntered);
                // The native menu validates its selected Message. The shared row
                // independently matches both IDs before any text is copied.
                {
                    let Ok(mut state) = fixture.lock() else {
                        return;
                    };
                    if !matches!(state.capture, Capture::Ready) {
                        return;
                    }
                    state.capture = if watch_mode {
                        Capture::WatchRequested(key.channel())
                    } else {
                        Capture::Requested(key)
                    };
                }
                mark(Stage::Pending);
                flush();
                crate::refresh::redraw();
            },
        )];
    }
    if crate::message_logger_background::fixture_cache_requested() {
        return Vec::new();
    }
    let Some(session) = state.session.clone() else {
        return Vec::new();
    };
    let has_edits = !state.history.edits(&session, key).is_empty();
    drop(state);
    if has_edits {
        mark(Stage::ClearOffered);
    }
    flush();
    if !has_edits {
        return Vec::new();
    }
    vec![Contribution::action_static(
        "ml-remove-history",
        "Clear Message History",
        move |_, _| {
            if let Ok(mut state) = fixture.lock()
                && state.history.clear(&session, key)
            {
                mark(Stage::Cleared);
            }
            flush();
        },
    ).danger()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captured_text_requires_the_same_authenticated_workspace_before_publication() {
        let account = NonZeroU64::new(1);
        let key = MessageKey::new(7, 9).unwrap();
        let route = OfficialSelection {
            workspace: [1, 2],
            channel: Some(7),
            guild: None,
        };
        let mut fixture = Fixture {
            capture: Capture::Requested(key),
            watch_mode: false,
            history: EditHistory::default(),
            account: None,
            session: None,
            reports: VecDeque::new(),
            next_arm: 0,
        };
        assert!(fixture.observe(route, account));
        let Capture::Waiting(scope) = fixture.capture else {
            panic!("expected authorised row request");
        };
        fixture.capture = Capture::Staged(scope, "synthetic prior".to_owned());
        fixture.observe(
            OfficialSelection {
                workspace: [4, 5],
                ..route
            },
            account,
        );
        let previous = fixture.session.clone().unwrap();
        assert!(fixture.history.edits(&previous, key).is_empty());
        assert!(matches!(fixture.capture, Capture::Ready));

        fixture.capture = Capture::Requested(key);
        assert!(fixture.observe(route, account));
        fixture.capture = Capture::Staged(scope, "synthetic prior".to_owned());
        fixture.observe(route, account);
        assert_eq!(fixture.history.edits(&previous, key).len(), 1);
        fixture.observe(
            OfficialSelection {
                channel: None,
                ..route
            },
            account,
        );
        assert_eq!(fixture.history.edits(&previous, key).len(), 1);
        fixture.observe(route, NonZeroU64::new(2));
        assert!(fixture.history.edits(&previous, key).is_empty());
        assert!(matches!(fixture.capture, Capture::Ready));
    }

    #[test]
    fn accepted_edit_outcomes_stay_with_their_own_watch() {
        let account = NonZeroU64::new(1);
        let channel = NonZeroU64::new(7).unwrap();
        let route = OfficialSelection {
            workspace: [1, 2],
            channel: Some(channel.get()),
            guild: None,
        };
        let mut fixture = Fixture {
            capture: Capture::WatchRequested(channel),
            watch_mode: true,
            history: EditHistory::default(),
            account: None,
            session: None,
            reports: VecDeque::new(),
            next_arm: 0,
        };
        assert!(fixture.observe(route, account));
        let Capture::Watching(first) = &fixture.capture else {
            panic!("expected first watch");
        };
        let old = first.view();
        fixture.accept_gateway_edit(&old, Err(EditOutcome::OtherChannel));
        fixture.accept_gateway_edit(&old, Err(EditOutcome::OtherChannel));
        fixture.observe(
            OfficialSelection {
                channel: None,
                ..route
            },
            account,
        );
        assert_eq!(fixture.reports[0].end, Some(WatchEnd::ScopeLost));
        fixture.capture = Capture::WatchRequested(channel);
        assert!(fixture.observe(route, account));
        let Capture::Watching(second) = &fixture.capture else {
            panic!("expected second watch");
        };
        let new = second.view();
        fixture.accept_gateway_edit(&old, Err(EditOutcome::OtherChannel));
        fixture.accept_gateway_edit(&new, Err(EditOutcome::Unseeded));
        assert_eq!(
            fixture.reports[0].accepted_edits[&EditOutcome::OtherChannel],
            2
        );
        assert_eq!(fixture.reports[1].arm, 2);
        assert_eq!(fixture.reports[1].accepted_edits.len(), 1);
        assert_eq!(fixture.reports[1].accepted_edits[&EditOutcome::Unseeded], 1);
    }
}
