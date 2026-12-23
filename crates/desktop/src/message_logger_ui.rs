//! Native history controls for the authenticated process cache.
use serde::{Deserialize, Serialize};
use crate::message_logger_edited_marker::action::Target as StockMarker;
use crate::message_logger_spoilers as spoilers;
#[cfg(feature = "native-development-hooks")]
use crate::{command_runtime, message_click_runtime, message_logger_window};
use crate::{
    composer_draft::WorkspacePrepared,
    context_menu::{self, Contribution, MessageMenuContext},
    gpui::{self, BtnSize, BtnVariant, RawDiv, RcFnVtbl, W_FULL, gpui_px},
    message_actions::official_store::MenuChannel,
    message_logger_background as history, modal, refresh, workspace_route,
};
#[cfg(feature = "native-development-hooks")]
use embercord_features::message_logger::ChannelContext;
use embercord_features::message_logger::MessageKey;
#[cfg(feature = "native-development-hooks")]
use message_logger_window::{Boundary, Edge};
use std::{
    ffi::c_void,
    num::NonZeroU64,
    ptr,
    sync::{Mutex, OnceLock},
};

#[path = "message_logger_time.rs"]
mod local_time;
#[cfg(test)]
#[path = "message_logger_menu_tests.rs"]
mod menu_tests;
#[cfg(feature = "native-development-hooks")]
pub(super) use local_time::message_timestamp;
pub(super) use local_time::{original_time, timestamp};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Scope {
    pub(crate) workspace: [u32; 2],
    pub(crate) account: NonZeroU64,
    pub(crate) channel: NonZeroU64,
    session: history::Session,
}

impl Scope {
    #[cfg(feature = "native-development-hooks")]
    pub(crate) fn retained_entry(self, key: MessageKey) -> Option<history::MenuEntry> {
        (key.channel() == self.channel).then_some(())?;
        history::MenuRow::Retained.entry(self.session, key)
    }

    #[cfg(feature = "native-development-hooks")]
    pub(crate) fn retained_menu_text(
        self,
        key: MessageKey,
        entry: history::MenuEntry,
    ) -> Option<String> {
        (key.channel() == self.channel).then_some(())?;
        entry.retained_text(self.session, key)
    }

    pub(crate) fn retained_body(self, key: MessageKey) -> Option<String> {
        (key.channel() == self.channel).then_some(())?;
        history::retained_body(self.session, key)
    }

    #[cfg(test)]
    pub(crate) fn for_marker_test(channel: NonZeroU64, generation: u64) -> Self {
        let account = NonZeroU64::MIN;
        Self {
            workspace: [7, 9],
            account,
            channel,
            session: history::Session::test(account, generation),
        }
    }

    fn can_open(self, key: MessageKey, source: history::HistorySource) -> bool {
        self.channel == key.channel() && source.available(self.session, key)
    }

    #[cfg(feature = "native-development-hooks")]
    pub(crate) fn has_inline_revisions(self, key: MessageKey) -> bool {
        self.can_open(key, history::HistorySource::OrdinaryMarker)
    }

    pub(crate) fn stock_caption(self, key: MessageKey) -> Option<history::HistorySource> {
        if self.channel != key.channel() {
            return None;
        }
        history::stock_caption_action(self.session, key)
    }

    #[cfg(feature = "native-development-hooks")]
    pub(crate) fn inline_revisions(
        self,
        key: MessageKey,
    ) -> Option<Vec<embercord_features::message_logger::Edit>> {
        if self.channel != key.channel() {
            return None;
        }
        history::inline_revisions(self.session, key)
    }
}

/// A sidebar menu can refer to a different conversation than the primary
/// route. The owner is required even on Friends, where no channel is selected.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct MenuOwner {
    pub(crate) workspace: [u32; 2],
    pub(crate) account: NonZeroU64,
    session: history::Session,
    #[cfg(not(feature = "native-development-hooks"))]
    window: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "native-development-hooks")]
pub(crate) struct MenuRoute {
    pub(crate) owner: MenuOwner,
    pub(crate) selected: Option<NonZeroU64>,
}

#[cfg(feature = "native-development-hooks")]
impl MenuRoute {
    #[cfg(test)]
    pub(crate) fn for_test(channel: Option<NonZeroU64>, generation: u64) -> Self {
        let account = NonZeroU64::MIN;
        Self {
            owner: MenuOwner {
                workspace: [7, 9],
                account,
                session: history::Session::test(account, generation),
            },
            selected: channel,
        }
    }
}

/// Friends has an authenticated Workspace but no selected conversation. Never
/// infer a channel from the sidebar position or reuse an earlier selection.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn conversation_route() -> Option<MenuRoute> {
    let owner = MENU_OWNER.get()?;
    if history::current_session(owner.account) != Some(owner.session) {
        return None;
    }
    let route = *OFFER.lock().ok()?;
    if let Some(selected) = route
        && selected_scope((owner, Some(selected.channel))) != Some(selected)
    {
        return None;
    }
    Some(MenuRoute {
        owner,
        selected: route.map(|scope| scope.channel),
    })
}

#[derive(Clone, Copy)]
pub(crate) struct ClearLog {
    owner: MenuOwner,
    target: MenuChannel,
}

impl ClearLog {
    fn offer(owner: MenuOwner, target: MenuChannel) -> Option<Self> {
        history::has_channel_history(owner.session, target.id()).then_some(Self { owner, target })
    }

    fn authorized_target(self, current: Option<MenuOwner>) -> Option<NonZeroU64> {
        (current == Some(self.owner)).then_some(self.target.id())
    }

    fn apply(self, current: Option<MenuOwner>) -> Vec<MessageKey> {
        let Some(target) = self.authorized_target(current) else {
            return Vec::new();
        };
        #[cfg(not(feature = "native-development-hooks"))]
        return crate::config::with_logger_enabled(|_| {
            Some(history::clear_channel(self.owner.session, target))
        })
        .unwrap_or_default();
        #[cfg(feature = "native-development-hooks")]
        history::clear_channel(self.owner.session, target)
    }
}

#[derive(Clone, Copy)]
struct Panel {
    id: u64,
    scope: Scope,
    key: MessageKey,
    source: history::HistorySource,
    selected: Option<usize>,
}

enum Request {
    Open(Scope, MessageKey, history::HistorySource),
    StockMarker(StockMarker),
    Clear(Scope, MessageKey, history::MenuEntry),
    ClearLog(ClearLog),
    #[cfg(feature = "native-development-hooks")]
    SeedConversation(MenuOwner, NonZeroU64),
    #[cfg(feature = "native-development-hooks")]
    CheckWindowEdge(Scope, MessageKey, Boundary),
    #[cfg(feature = "native-development-hooks")]
    SeedBoundaryFixture(Scope, MessageKey, Boundary),
    Select {
        panel_id: u64,
        index: usize,
    },
}

impl Request {
    /// Recheck ordinary targets during the same account read. Guarded
    /// fixtures use their independent route check and no-send guard.
    fn menu_target(&self) -> Option<MenuChannel> {
        #[cfg(not(feature = "native-development-hooks"))]
        if let Self::ClearLog(clear) = self {
            return Some(clear.target);
        }
        None
    }
}

static READER: OnceLock<WorkspacePrepared> = OnceLock::new();
static OFFER: Mutex<Option<Scope>> = Mutex::new(None);
static PANEL: Mutex<Option<Panel>> = Mutex::new(None);
static PENDING: Mutex<Option<Request>> = Mutex::new(None);

#[derive(Clone, Copy)]
#[cfg(feature = "native-development-hooks")]
struct ConversationTrial {
    enabled: bool,
    seed_from_menu: bool,
}

#[cfg(feature = "native-development-hooks")]
static CONVERSATION_TRIAL: OnceLock<ConversationTrial> = OnceLock::new();
thread_local! {
    static MENU_OWNER: std::cell::Cell<Option<MenuOwner>> = const { std::cell::Cell::new(None) };
    #[cfg(feature = "native-development-hooks")]
    static VERIFIED_GROUP: std::cell::Cell<Option<Scope>> = const { std::cell::Cell::new(None) };
    #[cfg(feature = "native-development-hooks")]
    static VERIFIED_GUILD_CHANNEL: std::cell::Cell<Option<Scope>> = const { std::cell::Cell::new(None) };
}

/// Before offering any fixture on this new surface, compare the native menu
/// target with the independently verified primary route. Keep one verified
/// group for the trial so it can also be exercised with another view selected.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn group_conversation_item(target: NonZeroU64) -> Option<Contribution> {
    verified_group_target(target)?;
    conversation_item(target)
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn verified_group_target(target: NonZeroU64) -> Option<Scope> {
    verified_conversation_target(target, &VERIFIED_GROUP)
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn guild_conversation_item(target: NonZeroU64) -> Option<Contribution> {
    verified_conversation_target(target, &VERIFIED_GUILD_CHANNEL)?;
    trial_item(MenuChannel::Guild(target))
}

#[cfg(feature = "native-development-hooks")]
fn verified_conversation_target(
    target: NonZeroU64,
    verified: &'static std::thread::LocalKey<std::cell::Cell<Option<Scope>>>,
) -> Option<Scope> {
    let owner = MENU_OWNER.get()?;
    let expected = Scope {
        workspace: owner.workspace,
        account: owner.account,
        channel: target,
        session: owner.session,
    };
    if retained_scope() == Some(expected) {
        verified.set(Some(expected));
    }
    (verified.get() == Some(expected)).then_some(expected)
}

/// Called once per native menu build, including repeated layout. Never seed or
/// clear during rendering. The opt-in fixture has no gateway subscriptions.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn conversation_item(target: NonZeroU64) -> Option<Contribution> {
    trial_item(MenuChannel::Private(target))
}

#[cfg(feature = "native-development-hooks")]
fn trial_item(target: MenuChannel) -> Option<Contribution> {
    let owner = MENU_OWNER.get()?;
    if let Some(clear) = ClearLog::offer(owner, target) {
        return Some(conversation_action(clear));
    }
    CONVERSATION_TRIAL.get()?.seed_from_menu.then(|| {
        Contribution::action_static(
            "embercord-test-log",
            "Add local test history",
            move |_, _| {
                enqueue(Request::SeedConversation(owner, target.id()));
            },
        )
    })
}

pub(crate) fn register(reader: WorkspacePrepared) {
    if READER.set(reader).is_err() {
        return;
    }
    #[cfg(feature = "native-development-hooks")]
    {
        let enabled = context_menu::official::conversation::requested();
        let _ = CONVERSATION_TRIAL.set(ConversationTrial {
            enabled,
            seed_from_menu: enabled
                && !context_menu::official::conversation::rendered_fixture_requested(),
        });
        context_menu::register_including_retained("MessageLogger", menu);
    }
    #[cfg(not(feature = "native-development-hooks"))]
    context_menu::register("MessageLogger", menu);
}

/// # Safety
/// From the verified original Workspace overlay, outside its native Store lease.
unsafe fn scope(
    window: *mut c_void,
    app: *mut c_void,
    menu_target: Option<MenuChannel>,
    session_for: impl FnOnce([u32; 2], NonZeroU64) -> Option<history::Session>,
) -> Option<(MenuOwner, Option<NonZeroU64>)> {
    let reader = READER.get()?;
    // Both the primary route and the account come from the same retained Workspace.
    let (workspace, account, channel) = unsafe {
        workspace_route::with_current_render_context(window, app, |context| {
            let selection = workspace_route::official_selection(window, app)?;
            let channel = selection.channel.and_then(NonZeroU64::new);
            let account = reader
                .with_store(context, |arc| {
                    crate::message_click_runtime::menu_account(arc, menu_target)
                })
                .flatten()
                .ok_or("MessageLogger needs an authenticated Workspace")?;
            Ok((selection.workspace, account, channel))
        })
    }
    .ok()?;
    let session = session_for(workspace, account)?;
    Some((
        MenuOwner {
            workspace,
            account,
            session,
            #[cfg(not(feature = "native-development-hooks"))]
            window: crate::message_click_runtime::official_window_key(window),
        },
        channel,
    ))
}

fn selected_scope((owner, channel): (MenuOwner, Option<NonZeroU64>)) -> Option<Scope> {
    Some(Scope {
        workspace: owner.workspace,
        account: owner.account,
        channel: channel?,
        session: owner.session,
    })
}

fn enqueue(request: Request) {
    if let Ok(mut pending) = PENDING.lock() {
        *pending = Some(request);
    }
    refresh::redraw();
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn conversation_action(clear: ClearLog) -> Contribution {
    clear_action(clear, |_| command_runtime::no_send_guard_status().0)
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn local_conversation_item(target: NonZeroU64) -> Option<Contribution> {
    local_item_for(
        MenuChannel::Private(target),
        crate::message_click_runtime::official_window_key,
    )
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn guild_conversation_item(target: NonZeroU64) -> Option<Contribution> {
    local_item_for(
        MenuChannel::Guild(target),
        crate::message_click_runtime::official_window_key,
    )
}

#[cfg(not(feature = "native-development-hooks"))]
fn local_item_for(
    target: MenuChannel,
    window_key: fn(*mut c_void) -> Option<u64>,
) -> Option<Contribution> {
    let owner = MENU_OWNER.get()?;
    let expected = owner.window?;
    let clear = crate::config::with_logger_enabled(|_| ClearLog::offer(owner, target))?;
    Some(clear_action(clear, move |window| {
        window_key(window) == Some(expected)
    }))
}

fn clear_action(clear: ClearLog, allowed: impl Fn(*mut c_void) -> bool + 'static) -> Contribution {
    let used = std::cell::Cell::new(false);
    Contribution::action_static(
        "vc-ml-clear-channel",
        "Clear Message Log",
        move |window, _| {
            if !used.replace(true)
                && allowed(window)
                && clear.authorized_target(MENU_OWNER.get()).is_some()
                && history::has_channel_history(clear.owner.session, clear.target.id())
            {
                enqueue(Request::ClearLog(clear));
            }
        },
    )
    .danger()
}

#[test]
fn conversation_clear_uses_the_menu_target_and_rechecks_its_owner() {
    let account = NonZeroU64::new(98).unwrap();
    let owner = MenuOwner {
        workspace: [7, 4],
        account,
        session: history::Session::test(account, 1),
        #[cfg(not(feature = "native-development-hooks"))]
        window: Some(5),
    };
    let channel = NonZeroU64::new(102).unwrap();
    let clear = ClearLog {
        owner,
        target: MenuChannel::Private(channel),
    };
    for stale in [
        None,
        Some(MenuOwner {
            workspace: [7, 5],
            ..owner
        }),
        Some(MenuOwner {
            account: NonZeroU64::MIN,
            session: history::Session::test(NonZeroU64::MIN, 2),
            ..owner
        }),
        Some(MenuOwner {
            session: history::Session::test(account, 3),
            ..owner
        }),
    ] {
        assert_eq!(clear.authorized_target(stale), None);
    }
    assert_eq!(clear.authorized_target(Some(owner)), Some(channel));
}

fn accepts_message_request(request: &Request, current: Option<Scope>) -> bool {
    let Some(current) = current else { return false };
    match *request {
        Request::Open(expected, key, source) => {
            current == expected && current.can_open(key, source)
        }
        Request::Clear(expected, key, row) => {
            current == expected
                && key.channel() == current.channel
                && row.available(current.session, key)
        }
        _ => false,
    }
}

fn request_message_action(request: Request) -> bool {
    // The menu callback publishes only a cache-checked request. The Workspace
    // renderer will authenticate its own Window, account and route before acting.
    if !accepts_message_request(&request, retained_scope()) {
        return false;
    }
    #[cfg(feature = "native-development-hooks")]
    if matches!(request, Request::Open(..)) {
        history::opening(false);
    }
    enqueue(request);
    true
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn request_open(scope: Scope, key: MessageKey, source: history::HistorySource) -> bool {
    request_message_action(Request::Open(scope, key, source))
}

pub(crate) fn request_stock_marker(target: StockMarker) -> bool {
    let Ok(mut pending) = PENDING.lock() else {
        return false;
    };
    if pending.is_some() {
        return false;
    }
    *pending = Some(Request::StockMarker(target));
    drop(pending);
    #[cfg(feature = "native-development-hooks")]
    history::opening(false);
    refresh::redraw();
    true
}

/// # Safety
/// The caller has the verified row renderer's live Window and App on their native UI thread.
pub(crate) unsafe fn authenticate_row(
    window: *mut c_void,
    app: *mut c_void,
    workspace: [u32; 2],
    account: NonZeroU64,
    channel: NonZeroU64,
) -> bool {
    let Some(reader) = READER.get() else {
        return false;
    };
    unsafe {
        workspace_route::with_official_context(window, app, |selection, context| {
            if selection.workspace != workspace || selection.channel != Some(channel.get()) {
                return Ok(false);
            }
            let current = reader
                .with_store(context, |arc| {
                    crate::message_click_runtime::official_account(arc)
                })
                .flatten()
                .flatten();
            Ok(current == Some(account))
        })
    }
    .unwrap_or(false)
}

/// # Safety
/// From the retained card's synchronous input callback with its live Window and App.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn apply_retained_shortcut(
    window: *mut c_void,
    app: *mut c_void,
    expected: Scope,
    key: MessageKey,
    entry: history::MenuEntry,
) -> bool {
    let Some(shortcut) = history::shortcut(expected.session, expected.workspace, key, entry) else {
        return false;
    };
    // The completed click owns the live Window and App. Resolve permissions
    // here, drop all native leases, then change only local history. A second
    // click or an unrelated pending menu operation must not be required.
    if !unsafe { authenticate_shortcut(window, app, expected, shortcut) }
        || !message_click_runtime::retained_delete_enabled()
        || !history::clear_shortcut(shortcut)
    {
        return false;
    }
    crate::message_logger_rows::retained_extent_changed(expected.account, key);
    refresh::redraw();
    true
}

/// # Safety
/// Use only the active UI callback's borrows, outside any Store or history lock.
#[cfg(feature = "native-development-hooks")]
unsafe fn authenticate_shortcut(
    window: *mut c_void,
    app: *mut c_void,
    expected: Scope,
    shortcut: history::Shortcut,
) -> bool {
    let Some(reader) = READER.get() else {
        return false;
    };
    if shortcut.key.channel() != expected.channel
        || history::current_session(expected.account) != Some(expected.session)
    {
        return false;
    }
    unsafe {
        workspace_route::with_official_context(window, app, |selection, context| {
            if selection.workspace != expected.workspace
                || selection.channel != Some(expected.channel.get())
            {
                return Ok(false);
            }
            Ok(reader.with_store(context, |arc| {
                crate::message_click_runtime::official_retained_delete_allowed(
                    arc,
                    expected,
                    selection.guild,
                    shortcut.metadata,
                )
            }) == Some(true))
        })
    }
    .unwrap_or(false)
}

pub(crate) fn panel_open() -> bool {
    READER.get().is_some() && PANEL.lock().is_ok_and(|panel| panel.is_some())
}

fn navigation_panel(id: u64) -> Option<Panel> {
    let panel = PANEL.lock().ok()?.filter(|panel| panel.id == id)?;
    #[cfg(feature = "native-development-hooks")]
    if !boundary_fixture_enabled() {
        return None;
    }
    #[cfg(not(feature = "native-development-hooks"))]
    if !matches!(
        panel.source,
        history::HistorySource::Menu(entry) if entry.row == history::MenuRow::Ordinary
    ) || retained_scope_for_current_session() != Some(panel.scope)
        || !panel.scope.can_open(panel.key, panel.source)
    {
        return None;
    }
    Some(panel)
}

pub(crate) fn history_panel(id: u64) -> bool {
    navigation_panel(id).is_some()
}

fn adjacent_version(index: usize, latest: usize, key: modal::PopupKey) -> Option<usize> {
    match key {
        modal::PopupKey::Up if index <= latest => index.checked_sub(1),
        modal::PopupKey::Down if index < latest => Some(index + 1),
        _ => None,
    }
}

/// Left and Right follow the chronological strip, including page boundaries.
/// The existing click queue rechecks the panel and live route before selection.
pub(crate) fn step_revision(panel_id: u64, key: modal::PopupKey) {
    if modal::active_id() != Some(panel_id) {
        return;
    }
    let Some(p) = navigation_panel(panel_id) else {
        return;
    };
    let Some(latest) = p.source.latest_index(p.scope.session, p.key) else {
        return;
    };
    let Ok(mut pending) = PENDING.lock() else {
        return;
    };
    // Key repeat may deliver more than one step before the next frame.
    // Accumulate against our own pending tab, never replace a clear or open.
    let from = match pending.as_ref() {
        None => p.selected.unwrap_or(latest),
        Some(Request::Select {
            panel_id: id,
            index,
        }) if *id == panel_id => *index,
        _ => return,
    };
    if let Some(index) = adjacent_version(from, latest, key) {
        *pending = Some(Request::Select { panel_id, index });
        drop(pending);
        refresh::redraw();
    }
}

#[cfg(test)]
#[test]
fn history_keys_cross_pages_without_selecting_missing_or_stale_versions() {
    use modal::PopupKey::{Confirm, Down, Up};
    assert_eq!(adjacent_version(3, 8, Up), Some(2));
    assert_eq!(adjacent_version(2, 8, Down), Some(3));
    assert_eq!(adjacent_version(0, 8, Up), None);
    assert_eq!(adjacent_version(8, 8, Down), None);
    assert_eq!(adjacent_version(9, 8, Up), None);
    assert_eq!(adjacent_version(0, 0, Confirm), None);
}

pub(crate) fn retained_scope() -> Option<Scope> {
    OFFER.lock().ok().and_then(|current| *current)
}

pub(crate) fn retained_scope_for_current_session() -> Option<Scope> {
    let scope = retained_scope()?;
    (history::current_session(scope.account) == Some(scope.session)).then_some(scope)
}

/// # Safety
/// The native Workspace render lends live Window/App outside any native Store lease.
pub(crate) unsafe fn observe(window: *mut c_void, app: *mut c_void) {
    #[cfg(not(feature = "native-development-hooks"))]
    if READER.get().is_none() {
        return;
    }
    #[cfg(feature = "native-development-hooks")]
    let checking = CONVERSATION_TRIAL.get().is_some_and(|trial| trial.enabled);
    #[cfg(feature = "native-development-hooks")]
    if READER.get().is_none()
        || (!checking
            && !history::has_session()
            && !history::has_recorded()
            && !history::requested())
    {
        if checking {
            MENU_OWNER.set(None);
            VERIFIED_GROUP.set(None);
            VERIFIED_GUILD_CHANNEL.set(None);
            crate::pin_dms::trial::observe(None);
        }
        return;
    }
    // Take the request once. No callback during the Workspace read may
    // change which channel was checked for this specific clear.
    let request = PENDING.lock().ok().and_then(|mut slot| slot.take());
    let target = request.as_ref().and_then(Request::menu_target);
    let view = unsafe {
        scope(window, app, target, |workspace, account| {
            #[cfg(feature = "native-development-hooks")]
            if checking && !history::requested() {
                // Isolated conversation fixtures never subscribe to gateway events.
                return history::bind_workspace(workspace, account);
            }
            crate::config::with_logger_enabled(|_| history::bind_workspace(workspace, account))
        })
    };
    #[cfg(feature = "native-development-hooks")]
    if checking {
        let owner = view.map(|(owner, _)| owner);
        if MENU_OWNER.replace(owner) != owner {
            VERIFIED_GROUP.set(None);
            VERIFIED_GUILD_CHANNEL.set(None);
        }
    }
    #[cfg(not(feature = "native-development-hooks"))]
    MENU_OWNER.set(view.map(|(owner, _)| owner));
    let current = view.and_then(selected_scope);
    if let Ok(mut offer) = OFFER.lock() {
        *offer = current;
    }
    #[cfg(feature = "native-development-hooks")]
    if checking {
        crate::pin_dms::trial::observe(
            view.map(|(owner, selected)| MenuRoute { owner, selected }.into()),
        );
    }
    #[cfg(feature = "native-development-hooks")]
    unsafe {
        crate::message_logger_rows::active_scope_changed(current, window, app)
    };
    #[cfg(not(feature = "native-development-hooks"))]
    {
        spoilers::observe(current);
        // Same live Window and App as the Workspace observation above.
        unsafe { crate::message_logger_edited_marker::observe_scope(current, window, app) };
    }

    let request = request.filter(|request| {
        !matches!(request, Request::Open(..) | Request::Clear(..))
            || accepts_message_request(request, current)
    });
    match (current, request) {
        #[cfg(feature = "native-development-hooks")]
        (Some(current), Some(Request::CheckWindowEdge(expected, key, boundary)))
            if current == expected && command_runtime::no_send_guard_status().0 =>
        {
            let result = unsafe { check_window_edge(window, app, expected, key, boundary) };
            message_logger_window::record(boundary, result);
            history::flush();
        }
        #[cfg(feature = "native-development-hooks")]
        (Some(current), Some(Request::SeedBoundaryFixture(expected, key, boundary)))
            if current == expected && boundary_fixture_enabled() =>
        {
            let mut context = history::saved_filters_requested().then(ChannelContext::default);
            // SAFETY: still on this authenticated Workspace render. Drop
            // the Store read before acquiring the history lock.
            if unsafe { checked_edge(window, app, expected, key, boundary, context.as_mut()) }
                == Some(Edge::Terminal)
                && history::seed_boundary_fixture(expected.session, key, boundary, context)
            {
                message_logger_window::placement(
                    boundary,
                    message_logger_window::PlacementStage::Seeded,
                );
                if boundary == Boundary::Oldest {
                    crate::message_logger_rows::trace_oldest_fixture(expected, key);
                }
                history::flush();
                refresh::redraw();
            }
        }
        #[cfg(feature = "native-development-hooks")]
        (_, Some(Request::SeedConversation(owner, target)))
            if CONVERSATION_TRIAL
                .get()
                .is_some_and(|trial| trial.seed_from_menu)
                && view.map(|v| v.0) == Some(owner)
                && crate::command_runtime::no_send_guard_status().0 =>
        {
            history::seed_conversation_fixture(owner.account, target);
            history::flush();
        }
        (_, Some(Request::ClearLog(clear))) => {
            let changed = clear.apply(view.map(|(owner, _)| owner));
            if !changed.is_empty() {
                #[cfg(not(feature = "native-development-hooks"))]
                for key in changed {
                    spoilers::forget(clear.owner.account, key);
                }
                if current.is_some_and(|active| active.channel == clear.target.id()) {
                    #[cfg(feature = "native-development-hooks")]
                    for key in changed {
                        crate::message_logger_rows::retained_extent_changed(
                            clear.owner.account,
                            key,
                        );
                    }
                    refresh::redraw();
                }
                #[cfg(feature = "native-development-hooks")]
                history::flush();
            }
        }
        (_, Some(Request::Open(expected, key, source))) => open(expected, key, source),
        (Some(current), Some(Request::StockMarker(target)))
            if target.scope == current && target.ready_in_workspace() =>
        {
            target.rechecked();
            open(current, target.key, target.source);
        }
        (_, Some(Request::Clear(expected, key, row))) => {
            if history::clear_from_menu(expected.session, key, row) {
                #[cfg(feature = "native-development-hooks")]
                {
                    crate::message_logger_rows::retained_extent_changed(expected.account, key);
                    history::flush();
                }
                #[cfg(not(feature = "native-development-hooks"))]
                spoilers::forget(expected.account, key);
                refresh::redraw();
            }
        }
        (Some(current), Some(Request::Select { panel_id, index })) => {
            select_tab(current, panel_id, index);
        }
        _ => {}
    }
    // The test receipt can be read after a Workspace draw even if no gateway
    // traffic arrives. The fixture never schedules a draw just to write it.
    #[cfg(feature = "native-development-hooks")]
    if crate::message_logger_rows::window_probe_requested()
        || message_click_runtime::official_logger_window_available()
    {
        history::flush();
    }
}

fn menu(selected: &MessageMenuContext<'_>) -> Vec<Contribution> {
    let Some(scope) = OFFER.lock().ok().and_then(|offer| *offer) else {
        return Vec::new();
    };
    if selected.channel_id() != Some(scope.channel.get()) {
        return Vec::new();
    }
    let Some(key) = MessageKey::new(scope.channel.get(), selected.message_id()) else {
        return Vec::new();
    };
    let mut actions = Vec::new();
    #[cfg(not(feature = "native-development-hooks"))]
    if selected.retained() {
        return actions;
    }
    #[cfg(feature = "native-development-hooks")]
    if !selected.retained()
        && command_runtime::no_send_guard_status().0
        && message_click_runtime::official_logger_window_available()
    {
        actions.push(Contribution::action_static(
            "embercord-test-window-edge",
            "Check Newest Loaded Edge",
            move |_, _| enqueue(Request::CheckWindowEdge(scope, key, Boundary::Newest)),
        ));
        actions.push(Contribution::action_static(
            "embercord-test-oldest-window-edge",
            "Check Oldest Loaded Edge",
            move |_, _| enqueue(Request::CheckWindowEdge(scope, key, Boundary::Oldest)),
        ));
        if boundary_fixture_enabled() {
            actions.push(Contribution::action_static(
                "embercord-test-seed-newest-fixture",
                "Add Local History After Newest",
                move |_, _| enqueue(Request::SeedBoundaryFixture(scope, key, Boundary::Newest)),
            ));
            actions.push(Contribution::action_static(
                "embercord-test-seed-oldest-fixture",
                "Add Local History Before Oldest",
                move |_, _| enqueue(Request::SeedBoundaryFixture(scope, key, Boundary::Oldest)),
            ));
        }
    }
    #[cfg(feature = "native-development-hooks")]
    let row = if selected.retained() {
        history::MenuRow::Retained
    } else {
        history::MenuRow::Ordinary
    };
    #[cfg(not(feature = "native-development-hooks"))]
    let row = history::MenuRow::Ordinary;
    let Some(entry) = row.entry(scope.session, key) else {
        return actions;
    };
    let source = history::HistorySource::Menu(entry);
    if scope.can_open(key, source) {
        actions.push(Contribution::action_static(
            "ml-history",
            "View Message History",
            move |_, _| {
                request_message_action(Request::Open(scope, key, source));
            },
        ));
    }
    #[cfg(feature = "native-development-hooks")]
    if selected.retained() {
        actions.push(Contribution::action_static(
            "ml-toggle-style",
            "Toggle Deleted Highlight",
            move |_, _| {
                if entry.available(scope.session, key) {
                    crate::message_logger_rows::toggle_deleted_highlight(scope, key);
                }
            },
        ));
    }
    actions.push(
        Contribution::action_static("ml-remove-history", "Clear Message History", move |_, _| {
            request_message_action(Request::Clear(scope, key, entry));
        })
        .danger(),
    );
    actions
}

/// # Safety
/// A verified Workspace or row render lends live Window/App outside any Store lease.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn check_window_edge(
    window: *mut c_void,
    app: *mut c_void,
    scope: Scope,
    key: MessageKey,
    boundary: Boundary,
) -> Option<Edge> {
    // SAFETY: unchanged caller scope. Ordinary placement never reads the
    // filter fields or incurs an extra channel lookup.
    unsafe { checked_edge(window, app, scope, key, boundary, None) }
}

#[cfg(feature = "native-development-hooks")]
unsafe fn checked_edge(
    window: *mut c_void,
    app: *mut c_void,
    scope: Scope,
    key: MessageKey,
    boundary: Boundary,
    filter_context: Option<&mut ChannelContext>,
) -> Option<Edge> {
    let reader = READER.get()?;
    if !command_runtime::no_send_guard_status().0
        || key.channel() != scope.channel
        || history::current_session(scope.account) != Some(scope.session)
    {
        return None;
    }
    unsafe {
        workspace_route::with_official_context(window, app, |selection, context| {
            if selection.workspace != scope.workspace
                || selection.channel != Some(scope.channel.get())
            {
                return Ok(None);
            }
            Ok(reader
                .with_store(context, |arc| {
                    message_click_runtime::official_logger_window_edge(
                        arc,
                        scope.account,
                        key,
                        boundary,
                        filter_context,
                    )
                })
                .flatten())
        })
    }
    .ok()
    .flatten()
}

#[cfg(feature = "native-development-hooks")]
fn boundary_fixture_enabled() -> bool {
    command_runtime::no_send_guard_status().0
        && message_click_runtime::official_logger_window_available()
        && context_menu::official::conversation::rendered_fixture_requested()
        && !history::requested()
}

fn open(expected: Scope, key: MessageKey, source: history::HistorySource) {
    if !modal::available() || modal::has_open_panel() || !expected.can_open(key, source) {
        return;
    }
    #[cfg(feature = "native-development-hooks")]
    history::opening(true);
    open_panel(expected, key, source);
}

fn open_panel(expected: Scope, key: MessageKey, source: history::HistorySource) {
    modal::open_with_width("Message Edit History", render, closed, 720.0);
    if let Some(id) = modal::active_id()
        && let Ok(mut panel) = PANEL.lock()
    {
        *panel = Some(Panel {
            id,
            scope: expected,
            key,
            source,
            selected: None,
        });
    }
}

fn closed() {
    spoilers::close_panel();
    if let Ok(mut panel) = PANEL.lock() {
        *panel = None;
    }
}

/// Re-check the selection at click time. The newest tab can change in
/// place and the message can be cleared while a panel is visible.
pub(crate) fn spoiler_revision(
    scope: Scope,
    key: MessageKey,
    panel_id: Option<u64>,
    index: usize,
    expected_deleted: Option<bool>,
) -> Option<String> {
    let (source, selected) = match (panel_id, expected_deleted) {
        (Some(id), None) => {
            let panel = (*PANEL.lock().ok()?)?;
            (panel.id == id && panel.scope == scope && panel.key == key).then_some(())?;
            (panel.source, panel.selected)
        }
        #[cfg(feature = "native-development-hooks")]
        (None, Some(deleted)) => {
            let row = if deleted {
                history::MenuRow::Retained
            } else {
                history::MenuRow::Ordinary
            };
            (
                history::HistorySource::Menu(row.entry(scope.session, key)?),
                Some(index),
            )
        }
        _ => return None,
    };
    let current = history::revision(scope.session, key, source, selected)?;
    (current.index == index).then_some(current.content)
}

static SELECT: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: select as *const c_void,
    call_mut: select as *const c_void,
    call: select as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn select(payload: *const u64, _: *const c_void, _: *mut c_void, _: *mut c_void) {
    if payload.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: the native button owns this token for the whole call.
        let token = unsafe { payload.read_unaligned() };
        let panel_id = token >> 32;
        if modal::active_id() != Some(panel_id) {
            return;
        }
        let Some(panel) = PANEL.lock().ok().and_then(|current| *current) else {
            return;
        };
        let index = (token & u64::from(u32::MAX)) as usize;
        if panel.id != panel_id
            || retained_scope_for_current_session() != Some(panel.scope)
            || !panel
                .source
                .latest_index(panel.scope.session, panel.key)
                .is_some_and(|latest| index <= latest)
        {
            return;
        }
        if let Ok(mut pending) = PENDING.lock() {
            match pending.as_ref() {
                None => {}
                Some(Request::Select { panel_id: id, .. }) if *id == panel_id => {}
                _ => return,
            }
            *pending = Some(Request::Select { panel_id, index });
            drop(pending);
            refresh::redraw();
        }
    });
}

fn select_tab(scope: Scope, panel_id: u64, index: usize) {
    if modal::active_id() != Some(panel_id) {
        return;
    }
    // The following render validates the selection and session inside the
    // same cache borrow. No native callback holds a message or history lock.
    if let Ok(mut active) = PANEL.lock()
        && let Some(active) = active
            .as_mut()
            .filter(|panel| panel.id == panel_id && panel.scope == scope)
    {
        active.selected = Some(index);
    }
    refresh::redraw();
}

fn tab(
    row: RawDiv,
    id: &str,
    title: &str,
    panel_id: u64,
    index: usize,
    selected: bool,
) -> Option<RawDiv> {
    let token = panel_id.checked_mul(1 << 32)? | u64::from(u32::try_from(index).ok()?);
    let variant = if selected {
        BtnVariant::Primary
    } else {
        BtnVariant::Secondary
    };
    let button =
        gpui::build_raw_button(id, title, variant, BtnSize::Small, &raw const SELECT, token)?;
    Some(gpui::push_raw_button(row, button))
}

const MISSING_ORIGINAL: &str = "This edit state was not logged so it can't be displayed.";

fn unavailable_tab(mut row: RawDiv, original_ms: i64) -> Option<(RawDiv, bool)> {
    let title = timestamp(original_ms);
    let mut child = if let Some(button) = gpui::build_raw_button_state(
        "ml-original-unavailable",
        &title,
        BtnVariant::Secondary,
        BtnSize::Small,
        &raw const SELECT,
        0,
        true,
    ) {
        gpui::push_raw_button(gpui::raw_div()?, button)
    } else {
        // This profile may lack the native disabled button. Keep its time
        // visible in the tab strip without attaching any activation handler.
        let mut fallback = gpui::label(&title, 13.0)?;
        gpui::style_div(&mut fallback, |style| {
            style.lengths(&style.at.padding, gpui_px(6.0));
            style.lengths(&style.at.corner_radii, gpui_px(5.0));
            style.solid_background([0.62, 0.06, 0.55, 0.12]);
            style.hsla(style.at.text_color, [0.62, 0.06, 0.60, 0.85]);
        });
        fallback
    };
    // SAFETY: this freshly constructed child is transferred exactly once. The
    // disabled control has no callback and the tooltip uses a static ID.
    if let Some(mut tooltip) = unsafe {
        crate::composer_ui::tooltip_div("ml-missing-original", MISSING_ORIGINAL, &mut child)
    } {
        gpui::push_any(&mut row, &mut tooltip).then_some((row, true))
    } else {
        Some((gpui::push_div(row, child), false))
    }
}

fn tab_bar(mut body: RawDiv, id: u64, revision: &history::Revision) -> Option<RawDiv> {
    let mut tabs = gpui::h_row(6.0, false)?;
    let mut wraps = false;
    gpui::style_div(&mut tabs, |style| {
        style.length(style.at.size[0], W_FULL);
        wraps = crate::native_controls::wrap_row(style);
    });
    let mut explain_missing = false;
    if let Some(original) = revision.unavailable_original {
        let (row, tooltip) = unavailable_tab(tabs, original)?;
        tabs = row;
        explain_missing = !tooltip;
    }
    for (slot, &time) in revision.timestamps.iter().enumerate() {
        let position = slot + usize::from(revision.unavailable_original.is_some());
        if !wraps && position > 0 && position % 2 == 0 {
            body = gpui::push_div(body, tabs);
            tabs = gpui::h_row(6.0, false)?;
        }
        let index = revision.start + slot;
        let title = time
            .map(timestamp)
            .unwrap_or_else(|| "First known version".into());
        // Button IDs are interned for the life of the process. Reuse the
        // bounded page slots, never message keys, timestamps or text.
        tabs = tab(
            tabs,
            &format!("ml-version-{slot}"),
            &title,
            id,
            index,
            index == revision.index,
        )?;
    }
    body = gpui::push_div(body, tabs);
    if explain_missing {
        body = gpui::push_div(body, gpui::label(MISSING_ORIGINAL, 13.0)?);
    }
    let end = revision.start + revision.timestamps.len();
    if revision.start > 0 || end <= revision.earlier_count {
        let mut pages = gpui::h_row(6.0, false)?;
        if let Some(previous) = revision.start.checked_sub(1) {
            pages = tab(pages, "ml-older", "Older versions", id, previous, false)?;
        }
        if end <= revision.earlier_count {
            pages = tab(pages, "ml-newer", "Newer versions", id, end, false)?;
        }
        body = gpui::push_div(body, pages);
    }
    Some(body)
}

fn render(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let panel = PANEL.lock().ok().and_then(|panel| *panel)?;
    // SAFETY: the Workspace overlay lends this exact Window/App while building this modal.
    let revision = (unsafe {
        scope(window, app, None, |_, account| {
            history::current_session(account)
        })
    }
    .and_then(selected_scope)
        == Some(panel.scope))
    .then(|| history::revision(panel.scope.session, panel.key, panel.source, panel.selected))
    .flatten();
    let Some(revision) = revision else {
        return gpui::label("Message history is unavailable.", 14.0);
    };
    let mut body = gpui::v_stack(12.0)?;
    gpui::style_div(&mut body, |style| style.length(style.at.size[0], W_FULL));
    body = tab_bar(body, panel.id, &revision)?;

    let view = spoilers::View::Panel {
        id: panel.id,
        index: revision.index,
    };
    let content = if revision.content.contains("||") {
        crate::message_events::current_div_owner()
            .and_then(|owner| {
                spoilers::body(
                    owner,
                    panel.scope,
                    panel.key,
                    view,
                    &revision.content,
                    |_| {},
                )
            })
            .map(|body| body.into_raw())
    } else {
        spoilers::observe_revision(panel.scope, panel.key, view, &revision.content);
        let scroll_id = spoilers::panel_scroll_id(panel.id, revision.index);
        gpui::preformatted_scroll_text(&scroll_id, &revision.content, 320.0).or_else(|| {
            let mut label = gpui::private_label(&revision.content, 14.0)?;
            gpui::style_div(&mut label, |style| {
                style.length(style.at.size[0], W_FULL);
                style.length(style.at.min_size[0], gpui_px(0.0));
                crate::native_controls::wrap_text(style, false);
            });
            Some(label)
        })
    }
    .or_else(|| gpui::label("Message history is unavailable.", 14.0))?;
    body = gpui::push_div(body, content);
    #[cfg(feature = "native-development-hooks")]
    history::shown(revision.index < revision.earlier_count);
    Some(body)
}
