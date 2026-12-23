//! Native MessageClickActions consumer. Shares the row owner, scoped actions and key/focus bus.
//! Native reply/edit workflows are observed; retained MessageLogger data is a separate capability.
use serde::{Deserialize, Serialize};
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
use crate::message_click_diagnostics::selection;
use crate::message_click_diagnostics::{Stage, record};
use crate::{config, input, message_actions, message_events, refresh};
use embercord_features::message_click_actions as feature;
use phoenix_hook::image::Image;
use std::{
    ffi::c_void,
    sync::{
        LazyLock, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

const ID: &str = "MessageClickActions";

use crate::settings_model::MESSAGE_CLICK_DELETE as DELETE_SUPPORTED;
static READY: AtomicBool = AtomicBool::new(false);
static DIRTY: AtomicBool = AtomicBool::new(true);
static REGISTERED: AtomicBool = AtomicBool::new(false);
pub(crate) fn available() -> bool {
    READY.load(Ordering::Acquire)
}
static STATE: LazyLock<Mutex<feature::State>> =
    LazyLock::new(|| Mutex::new(feature::State::default()));
#[derive(Serialize, Deserialize)]
enum Source {
    Legacy,
    Official(message_actions::official::Prepared),
}
static SOURCE: OnceLock<Source> = OnceLock::new();

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    events: message_events::Prepared,
    source: Source,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    selection: Option<selection::Prepared>,
}

impl Prepared {
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(crate) fn assert_ordinary_click_services(&self) {
        let Source::Official(source) = &self.source else {
            panic!("expected official message click services");
        };
        source.assert_ordinary_click_services();
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn quote_projection(
        &self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    ) -> Option<(
        crate::valid_reply::cache::Projection,
        crate::valid_reply::render::Renderer,
    )> {
        let Source::Official(source) = &self.source else {
            return None;
        };
        source.quote_projection(scan)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn server_info_store(&self) -> Option<&message_actions::official_store::Prepared> {
        let Source::Official(source) = &self.source else {
            return None;
        };
        Some(source.server_info_store())
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn account_reader(&self) -> Option<crate::message_policy_official::AccountReader> {
        let Source::Official(source) = &self.source else {
            return None;
        };
        Some(source.account_reader())
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn message_reader(&self) -> Option<message_actions::official_store::MessageReader> {
        let Source::Official(source) = &self.source else {
            return None;
        };
        source.message_reader()
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn channel_context_reader(
        &self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    ) -> Result<message_actions::official_store::ChannelContextReader, String> {
        let Source::Official(source) = &self.source else {
            return Err("Official channel context unavailable".into());
        };
        source.channel_context_reader(scan)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn deletion_facts(
        &self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    ) -> Result<crate::message::DeletionFacts, String> {
        let Source::Official(source) = &self.source else {
            return Err("Official deletion policy profile unavailable".into());
        };
        source.deletion_facts(scan)
    }

    pub(crate) fn prepare_composer_receiver(
        &self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
        composer: &crate::command_runtime::official_locators::Composer,
        focus: crate::focus_locators::FocusState,
    ) -> Result<crate::composer_lifecycle::official::Prepared, String> {
        let Source::Official(source) = &self.source else {
            return Err("Current composer subscription owner is unavailable".into());
        };
        source.prepare_composer_receiver(scan, composer, focus)
    }

    pub(crate) fn prepare_workspace_draft(
        &self,
        scan: &crate::reference_scan::ReferenceScan<'_, '_>,
        composer: &crate::command_runtime::official_locators::Composer,
    ) -> Result<crate::composer_draft::WorkspacePrepared, String> {
        let Source::Official(source) = &self.source else {
            return Err("Current Draft Store owner is unavailable".into());
        };
        source.prepare_workspace_draft(scan, composer)
    }
}

/// # Safety
/// Only from the matching Workspace draft reader's retained Store Arc, outside its getter.
pub(crate) unsafe fn official_guild_can_send(
    arc: &message_actions::official_store::BorrowedArcRef<'_>,
    channel: u64,
    guild: u64,
) -> Option<bool> {
    let Source::Official(source) = SOURCE.get()? else {
        return None;
    };
    unsafe { source.guild_can_send(arc, channel, guild) }
}

/// # Safety
/// Arc from the currently verified Workspace, outside any native Store lease.
pub(crate) unsafe fn official_account(
    arc: &message_actions::official_store::BorrowedArcRef<'_>,
) -> Option<Option<std::num::NonZeroU64>> {
    let Source::Official(source) = SOURCE.get()? else {
        return None;
    };
    unsafe { source.account(arc) }
}

/// # Safety
/// The current UI Workspace owns the borrowed Store and has no outstanding
/// lease. Only owned projections may leave this synchronous read.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn with_account_messages<T>(
    arc: &message_actions::official_store::BorrowedArcRef<'_>,
    read: impl for<'a> FnOnce(
        std::num::NonZeroU64,
        &message_actions::official_store::Lease<'a>,
    ) -> Option<T>,
) -> Option<T> {
    let Source::Official(source) = SOURCE.get()? else {
        return None;
    };
    unsafe { source.with_account_messages(arc, read) }
}

/// The native UI lends this Window only for the current callback. No
/// composer activation or draft insertion subscription is required.
pub(crate) fn official_window_key(window: *mut c_void) -> Option<u64> {
    let Source::Official(source) = SOURCE.get()? else {
        return None;
    };
    source.window_identity.read(window)
}

/// # Safety
/// The active verified Workspace has lent its Store outside any other read.
pub(crate) unsafe fn menu_account(
    arc: &message_actions::official_store::BorrowedArcRef<'_>,
    target: Option<message_actions::official_store::MenuChannel>,
) -> Option<std::num::NonZeroU64> {
    let Source::Official(source) = SOURCE.get()? else {
        return None;
    };
    unsafe { source.menu_account(arc, target) }
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn official_logger_window_available() -> bool {
    matches!(SOURCE.get(), Some(Source::Official(source)) if source.logger_window_available())
}

/// # Safety
/// Arc from the currently verified Workspace, outside any native Store lease.
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) unsafe fn official_logger_window_edge(
    arc: &message_actions::official_store::BorrowedArcRef<'_>,
    account: std::num::NonZeroU64,
    key: embercord_features::message_logger::MessageKey,
    boundary: crate::message_logger_window::Boundary,
    filter_context: Option<&mut embercord_features::message_logger::ChannelContext>,
) -> Option<crate::message_logger_window::Edge> {
    let Source::Official(source) = SOURCE.get()? else {
        return None;
    };
    unsafe { source.logger_window_edge(arc, account, key, boundary, filter_context) }
}

/// # Safety
/// Only from the matching Workspace draft reader's retained Store Arc, outside its getter.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn official_guild_thread_facts(
    arc: &message_actions::official_store::BorrowedArcRef<'_>,
    parent: u64,
    guild: u64,
) -> Option<crate::message_policy_official::ThreadPolicyFacts> {
    let Source::Official(source) = SOURCE.get()? else {
        return None;
    };
    unsafe { source.guild_thread_facts(arc, parent, guild) }
}

/// # Safety
/// The primary owner and Window/App must belong to this synchronous native UI callback.
pub(crate) unsafe fn official_main_composer(
    primary: &crate::native_entities::OwnedStrong,
    window: *mut c_void,
    app: *mut c_void,
    channel: u64,
    model_offset: usize,
) -> Option<crate::native_entities::RawEntity> {
    let Source::Official(source) = SOURCE.get()? else {
        return None;
    };
    unsafe { source.ordinary_main_model(primary, window, app, channel, model_offset) }
}

/// # Safety
/// The primary owner and Window/App must belong to this synchronous native UI callback.
pub(crate) unsafe fn official_ordinary_composers(
    primary: &crate::native_entities::OwnedStrong,
    window: *mut c_void,
    app: *mut c_void,
    channel: u64,
    model_offset: usize,
) -> Option<(
    crate::native_entities::RawEntity,
    Option<crate::native_entities::RawEntity>,
)> {
    let Source::Official(source) = SOURCE.get()? else {
        return None;
    };
    unsafe { source.ordinary_models(primary, window, app, channel, model_offset) }
}

/// No native code changes or account operations; all discovery stays before shared index release.
pub(crate) fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    Ok(Prepared {
        events: message_events::prepare(image)?,
        source: Source::Legacy,
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        selection: None,
    })
}

/// Discover the current row and its reply/edit consumer together; invokes and publishes nothing.
pub(crate) fn prepare_official_scanned(
    scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    gpui: &phoenix_sigs::desktop::Gpui,
    div: &phoenix_sigs::desktop::DivLayout,
    menu: &crate::context_menu_official_locators::Metadata,
    contribution: &crate::context_menu_official_locators::ContributionMetadata,
) -> Result<Prepared, String> {
    let reply = message_actions::official_locators::locate_scanned(scan, menu, contribution)?;
    let source =
        message_actions::official::prepare_from_reply_scanned(scan, menu, contribution, &reply)?;
    let events = message_events::prepare_current_scanned(scan, gpui, div, menu, &reply)?;
    Ok(Prepared {
        events,
        source: Source::Official(source),
        #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
        selection: selection::prepare(scan)?,
    })
}

pub(crate) fn attach_prepared(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if matches!(&prepared.source, Source::Legacy) && !message_actions::ready() {
        return Err("native message actions unavailable".into());
    }
    SOURCE
        .set(prepared.source)
        .map_err(|_| "native message-click consumer already published")?;
    message_events::attach_prepared(image, prepared.events)?;
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if let Some(selection) = prepared.selection {
        selection::attach(image, selection)?;
    }
    READY.store(true, Ordering::Release);
    preferences_changed();
    Ok(())
}

pub(crate) fn reply_edit_only() -> bool {
    available()
        && (!DELETE_SUPPORTED
            || matches!(SOURCE.get(), Some(Source::Official(source)) if !source.current_delete_available()))
}

fn enabled() -> bool {
    available() && config::active_profile(ID).is_some()
}

/// May run while a settings caller owns APP: defer all registration and hooks to a native UI frame.
pub(crate) fn preferences_changed() {
    DIRTY.store(true, Ordering::Release);
    refresh::redraw();
}

/// Called only by the native overlay on its live UI thread, outside Embercord's APP guard.
pub(crate) fn reconcile_ui() {
    let dirty = DIRTY.swap(false, Ordering::AcqRel);
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    selection::flush(dirty);
    if !dirty {
        return;
    }
    let want = enabled();
    if want == REGISTERED.load(Ordering::Acquire) {
        return;
    }
    // A module-level key state is not authority across a subscription gap.
    if DELETE_SUPPORTED {
        input::retire_backspace_owner();
    }
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    crate::message_logger_rows::cancel_retained_press();
    if want {
        if let Err(error) = message_events::subscribe(ID, enabled, clicked) {
            log::warn!("native message-click subscription unavailable: {error}");
            return;
        }
        if DELETE_SUPPORTED {
            if let Err(error) = input::subscribe(ID, enabled, key_event) {
                message_events::unsubscribe(ID);
                log::warn!("native message-click input subscription unavailable: {error}");
                return;
            }
            if !input::reconcile_current_thread() {
                input::unsubscribe(ID);
                message_events::unsubscribe(ID);
                log::warn!("native message-click input hooks unavailable");
                return;
            }
        }
        REGISTERED.store(true, Ordering::Release);
        record(Stage::Subscribed);
    } else {
        // Source's module-level Backspace state survives stop/start. Do not clear or resample it.
        message_events::unsubscribe(ID);
        if DELETE_SUPPORTED {
            input::unsubscribe(ID);
            let _ = input::reconcile_current_thread();
        }
        REGISTERED.store(false, Ordering::Release);
        record(Stage::Unsubscribed);
    }
}

fn key_event(event: input::Event) {
    if !enabled() {
        return;
    }
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    delete_fixture_input::observe(event, *state);
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if !matches!(event, input::Event::BackspaceDown) {
        crate::message_logger_rows::cancel_retained_press();
    }
    apply_key(&mut state, event);
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if manual_trial_requested() && crate::command_runtime::no_send_guard_status().0 {
        let transition = match event {
            input::Event::BackspaceDown => 1,
            input::Event::BackspaceUp => 2,
            input::Event::FocusLost => 4,
        };
        MANUAL_LAST.store(transition, Ordering::Release);
        manual_step(transition);
    }
}

pub(crate) fn apply_key(state: &mut feature::State, event: input::Event) {
    match event {
        input::Event::BackspaceDown => state.backspace_down(),
        input::Event::BackspaceUp => state.backspace_up(),
        input::Event::FocusLost => state.focus_changed(false),
    }
}

fn bool_option(preference: Option<&embercord_core::Preference>, name: &str, default: bool) -> bool {
    preference
        .and_then(|preference| preference.settings.get(name))
        .map_or(default, config::source_condition)
}

fn click_options(profile: &embercord_core::Profile) -> feature::Options {
    let preference = profile.plugins.get(ID);
    let defaults = feature::Options::default();
    let enabled = |name, default| bool_option(preference, name, default);
    feature::Options {
        enable_delete_on_click: DELETE_SUPPORTED
            && enabled("enableDeleteOnClick", defaults.enable_delete_on_click),
        enable_double_click_to_edit: enabled(
            "enableDoubleClickToEdit",
            defaults.enable_double_click_to_edit,
        ),
        enable_double_click_to_reply: enabled(
            "enableDoubleClickToReply",
            defaults.enable_double_click_to_reply,
        ),
        require_modifier: enabled("requireModifier", defaults.require_modifier),
    }
}

/// Recheck the live hold and committed preference after the row and
/// permissions have been resolved. Never borrow a released fixture key.
pub(crate) fn ordinary_delete_current() -> bool {
    DELETE_SUPPORTED
        && REGISTERED.load(Ordering::Acquire)
        && input::backspace_owner_is_current()
        && config::active_profile(ID).is_some_and(|profile| {
            STATE
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .wants_delete(click_options(&profile).enable_delete_on_click)
        })
}

// A manual test can enable only the in-memory shortcut without changing a
// saved switch. Keep ordinary rows inert even if the other prerequisites
// fail. Never synthesize a down event or carry input across release.
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn manual_trial_requested() -> bool {
    static REQUESTED: OnceLock<bool> = OnceLock::new();
    *REQUESTED.get_or_init(|| {
        std::env::var_os("EMBERCORD_OFFICIAL_RETAINED_PHYSICAL_TEST")
            .is_some_and(|value| value == "1")
    })
}

// Content-free flags in the existing local trial receipt. No event stream,
// timestamps, identifiers, text or input sampling outside the registered action.
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
static MANUAL_STEPS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
static MANUAL_LAST: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
static MANUAL_CLICK: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
fn manual_phase(held: bool) -> u16 {
    8 | u16::from(MANUAL_LAST.load(Ordering::Acquire))
        | (u16::from(held) << 4)
        | (u16::from(input::backspace_owner_is_current()) << 5)
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn retained_press_held() -> bool {
    input::backspace_owner_is_current()
        && STATE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .wants_delete(true)
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
static PHASE_COUNTS: [std::sync::atomic::AtomicU32; 2] =
    [const { std::sync::atomic::AtomicU32::new(0) }; 2];

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn manual_phase_counts() -> Option<[u32; 2]> {
    manual_trial_requested().then(|| PHASE_COUNTS.each_ref().map(|n| n.load(Ordering::Acquire)))
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn observe_retained_press() {
    if manual_trial_requested() && crate::command_runtime::no_send_guard_status().0 {
        let held = STATE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .wants_delete(true);
        // Reset completion on *each* primary press. Never use these observations
        // to request an action or to transfer a key across a release.
        PHASE_COUNTS[0].fetch_add(1, Ordering::AcqRel);
        MANUAL_CLICK.store(manual_phase(held), Ordering::Release);
        crate::message_logger_background::receipt_changed();
    }
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn manual_click_receipt() -> Option<[u8; 2]> {
    manual_trial_requested().then(|| MANUAL_CLICK.load(Ordering::Acquire).to_le_bytes())
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
fn manual_step(step: u8) {
    if MANUAL_STEPS.fetch_or(step, Ordering::AcqRel) & step == 0 {
        crate::message_logger_background::receipt_changed();
    }
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn manual_receipt() -> Option<u8> {
    manual_trial_requested().then(|| MANUAL_STEPS.load(Ordering::Acquire))
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
fn manual_trial_allowed(guarded: bool, gateway: bool, rendered: bool, transfer: bool) -> bool {
    guarded && !gateway && rendered && !transfer
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn retained_delete_enabled() -> bool {
    if !REGISTERED.load(Ordering::Acquire) {
        return false;
    }
    let Some(profile) = config::active_profile(ID) else {
        return false;
    };
    if manual_trial_requested() {
        return manual_trial_allowed(
            crate::command_runtime::no_send_guard_status().0,
            crate::message_logger_background::requested(),
            crate::context_menu::official::conversation::rendered_fixture_requested(),
            crate::message_click_diagnostics::delete_fixture_enabled(),
        );
    }
    bool_option(profile.plugins.get(ID), "enableDeleteOnClick", true)
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn retained_delete_requested() -> bool {
    let enabled = retained_delete_enabled();
    let held = STATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .wants_delete(true);
    if manual_trial_requested() && crate::command_runtime::no_send_guard_status().0 {
        manual_step(if enabled { 8 } else { 16 });
        manual_step(if held { 32 } else { 64 });
        PHASE_COUNTS[1].fetch_add(1, Ordering::AcqRel);
        let phase = manual_phase(held);
        MANUAL_CLICK
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |prior| {
                Some((prior & 255) | (phase << 8))
            })
            .ok();
        crate::message_logger_background::receipt_changed();
        let requested = enabled && held && input::backspace_owner_is_current();
        if !requested {
            // A plain click need not change any UI. Its last draw may have
            // flushed only the press. Publish completion on the next frame
            // even if the pointer stays still. Guarded manual trial only.
            crate::refresh::redraw();
        }
        return requested;
    }
    enabled && held && input::backspace_owner_is_current()
}

/// # Safety
/// The current authenticated Workspace lends its exact Store Arc outside other leases.
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) unsafe fn official_retained_delete_allowed(
    arc: &message_actions::official_store::BorrowedArcRef<'_>,
    scope: crate::message_logger_ui::Scope,
    guild: Option<u64>,
    metadata: embercord_features::message_logger::UpdateMetadata,
) -> bool {
    let Some(Source::Official(source)) = SOURCE.get() else {
        return false;
    };
    unsafe { source.retained_delete_allowed(arc, scope, guild, metadata) }
}

unsafe fn clicked(
    context: &message_events::Context64,
    message_id: u64,
    click: input::CompletedClick,
    window: *mut c_void,
    app: *mut c_void,
) {
    record(Stage::ConsumerEntry);
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if manual_trial_requested() {
        return;
    }
    let Some(profile) = available().then(|| config::active_profile(ID)).flatten() else {
        record(Stage::ConsumerDisabled);
        return;
    };
    let options = click_options(&profile);
    let state = if DELETE_SUPPORTED {
        *STATE.lock().unwrap_or_else(PoisonError::into_inner)
    } else {
        feature::State::default()
    };
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    if crate::message_click_diagnostics::review_requested() {
        if let Some(Source::Official(source)) = SOURCE.get()
            && can_review_permission(
                options,
                click,
                state.wants_delete(true),
                crate::command_runtime::no_send_guard_status().0,
            )
        {
            // SAFETY: the original completed click lends all arguments. The
            // review has no operation destination, even if authorization passes.
            let result = unsafe { source.review_permission(context, window, app, message_id) };
            record(match result {
                Some(Ok(_)) => Stage::OperationIgnored,
                Some(Err(_)) => Stage::OperationUnavailable,
                None => Stage::ScopeAbsent,
            });
        }
        return;
    }
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    let state = delete_fixture_input::take(state);
    let click = feature::Click {
        count: click.count,
        ctrl: click.ctrl,
        shift: click.shift,
    };
    if !state.may_handle_click(options, click) {
        record(Stage::GestureRejected);
        return;
    }
    let reply_enabled = crate::no_reply_mention::enabled(&profile);
    let mention = |message: &message_actions::LiveMessageFacts,
                   store: &message_actions::StoreLease<'_>,
                   shift: bool| {
        crate::no_reply_mention::should_mention(
            &profile,
            message.facts.author,
            message.channel_id,
            store,
            shift,
        )
    };
    // No feature/config/registry lock survives into the native entity lease or dispatch.
    // SAFETY: the row owner supplies its live owned context and synchronous UI callback arguments.
    let result = match SOURCE.get() {
        Some(Source::Official(source)) => {
            let mention =
                |author, channel, store: &dyn crate::no_reply_mention::ReplyStore, shift| {
                    crate::no_reply_mention::should_mention(&profile, author, channel, store, shift)
                };
            unsafe {
                source.perform_click(
                    context,
                    window,
                    app,
                    message_id,
                    &state,
                    options,
                    click,
                    reply_enabled
                        .then_some(&mention as &message_actions::official::MentionPolicy<'_>),
                )
            }
        }
        Some(Source::Legacy) => unsafe {
            message_actions::with_chat_pane(context, window, app, |pane| {
                pane.perform_click(
                    message_id,
                    &state,
                    options,
                    click,
                    reply_enabled.then_some(&mention as &message_actions::MentionPolicy<'_>),
                )
            })
        },
        None => None,
    };
    use message_actions::operations::{OperationError as Error, OperationResult as Result};
    record(match result {
        None => Stage::ScopeAbsent,
        Some(Ok(Result::Ignored)) => Stage::OperationIgnored,
        Some(Ok(Result::Requested(feature::Action::Reply { .. }))) => Stage::RequestedReply,
        Some(Ok(Result::Requested(feature::Action::Edit))) => Stage::RequestedEdit,
        Some(Ok(Result::Requested(feature::Action::Delete))) => Stage::RequestedDelete,
        Some(Ok(Result::Requested(_))) => Stage::OtherOperationError,
        Some(Err(Error::Unavailable)) => Stage::OperationUnavailable,
        Some(Err(Error::MissingLiveMessage)) => Stage::MissingLiveMessage,
        Some(Err(Error::InvalidMessage)) => Stage::InvalidMessage,
        Some(Err(Error::NativeEditRejected)) => Stage::NativeEditRejected,
        Some(Err(Error::RenderedMessageUnavailable)) => Stage::RenderedMessageUnavailable,
        Some(Err(Error::RenderedMessageChanged)) => Stage::RenderedMessageChanged,
        Some(Err(_)) => Stage::OtherOperationError,
    });
    if matches!(result, Some(Ok(result)) if result.prevents_default()) {
        // SAFETY: still the same native completed-click callback and live Window.
        unsafe { input::prevent_default(window) };
    }
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
fn can_review_permission(
    options: feature::Options,
    click: input::CompletedClick,
    held: bool,
    guarded: bool,
) -> bool {
    guarded
        && click.count == 1
        && !click.ctrl
        && !click.shift
        && !held
        && !options.enable_delete_on_click
        && !options.enable_double_click_to_edit
        && !options.enable_double_click_to_reply
}

#[test]
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
fn permission_review_requires_a_plain_click_with_all_actions_disconnected() {
    let options = feature::Options {
        enable_delete_on_click: false,
        enable_double_click_to_edit: false,
        enable_double_click_to_reply: false,
        require_modifier: false,
    };
    let click = input::CompletedClick {
        count: 1,
        ctrl: false,
        shift: false,
    };
    assert!(can_review_permission(options, click, false, true));
    assert!(!can_review_permission(options, click, false, false));
    assert!(!can_review_permission(options, click, true, true));
    for action in [
        feature::Options {
            enable_delete_on_click: true,
            ..options
        },
        feature::Options {
            enable_double_click_to_edit: true,
            ..options
        },
        feature::Options {
            enable_double_click_to_reply: true,
            ..options
        },
    ] {
        assert!(!can_review_permission(action, click, false, true));
    }
    for other in [
        input::CompletedClick { count: 2, ..click },
        input::CompletedClick {
            ctrl: true,
            ..click
        },
        input::CompletedClick {
            shift: true,
            ..click
        },
    ] {
        assert!(!can_review_permission(options, other, false, true));
    }
}

#[test]
fn imported_message_click_options_match_source_gesture_conditions() {
    use serde_json::json;

    let mut profile = embercord_core::Profile::default();
    let state = feature::State::default();
    let mut held = state;
    held.backspace_down();
    let double = feature::Click {
        count: 2,
        ctrl: false,
        shift: false,
    };
    let single = feature::Click { count: 1, ..double };
    let shift_double = feature::Click {
        shift: true,
        ..double
    };
    let defaults = click_options(&profile);
    assert_eq!(defaults.enable_delete_on_click, DELETE_SUPPORTED);
    assert!(defaults.enable_double_click_to_edit);
    assert!(defaults.enable_double_click_to_reply);
    assert!(!defaults.require_modifier);
    assert!(state.may_handle_click(defaults, double));
    assert_eq!(held.may_handle_click(defaults, single), DELETE_SUPPORTED);

    for value in [json!(null), json!(0)] {
        let backup = serde_json::to_vec(&json!({
            "settings": {"plugins": {
                (ID): {
                    "enabled": true,
                    "enableDeleteOnClick": &value,
                    "enableDoubleClickToEdit": &value,
                    "enableDoubleClickToReply": &value,
                    "requireModifier": value,
                },
            }},
            "quickCss": "",
        }))
        .unwrap();
        embercord_core::import_vencord_bytes(&backup, &mut profile).unwrap();
        let options = click_options(&profile);
        assert!(!options.enable_delete_on_click);
        assert!(!options.enable_double_click_to_edit);
        assert!(!options.enable_double_click_to_reply);
        assert!(!options.require_modifier);
        assert!(!held.may_handle_click(options, single));
        assert!(!held.wants_delete(options.enable_delete_on_click));
        assert!(!state.may_handle_click(options, shift_double));
    }

    embercord_core::import_vencord_bytes(
        br#"{"settings":{"plugins":{"MessageClickActions":{"enabled":true,"enableDeleteOnClick":true,"requireModifier":1}}},"quickCss":""}"#,
        &mut profile,
    )
    .unwrap();
    let options = click_options(&profile);
    assert_eq!(profile.plugins[ID].settings["enableDeleteOnClick"], true);
    assert_eq!(options.enable_delete_on_click, DELETE_SUPPORTED);
    assert!(options.enable_double_click_to_edit);
    assert!(options.enable_double_click_to_reply);
    assert!(options.require_modifier);
    assert!(!state.may_handle_click(options, double));
    assert!(state.may_handle_click(options, shift_double));
    assert!(state.may_handle_click(
        options,
        feature::Click {
            ctrl: true,
            ..double
        }
    ));
    assert_eq!(
        held.wants_delete(options.enable_delete_on_click),
        DELETE_SUPPORTED
    );
    #[cfg(not(feature = "native-development-hooks"))]
    {
        assert!(!options.enable_delete_on_click);
        assert!(!held.may_handle_click(options, single));
        assert!(!ordinary_delete_current());
    }
}

#[cfg(all(
    test,
    feature = "native-development-hooks",
    windows,
    target_arch = "x86_64"
))]
#[test]
fn physical_trial_requires_isolated_history_and_actual_held_input() {
    for flags in 0u8..16 {
        assert_eq!(
            manual_trial_allowed(
                flags & 1 != 0,
                flags & 2 != 0,
                flags & 4 != 0,
                flags & 8 != 0
            ),
            flags == 5,
        );
    }
    let mut keys = feature::State::default();
    assert!(!keys.wants_delete(true));
    apply_key(&mut keys, input::Event::BackspaceDown);
    assert!(keys.wants_delete(true));
    apply_key(&mut keys, input::Event::BackspaceUp);
    assert!(!keys.wants_delete(true));
    apply_key(&mut keys, input::Event::BackspaceDown);
    apply_key(&mut keys, input::Event::FocusLost);
    assert!(!keys.wants_delete(true));
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
mod delete_fixture_input {
    use super::{feature, input};
    use crate::message_click_diagnostics::{Stage, delete_fixture_enabled, record};
    use std::{
        cell::Cell,
        time::{Duration, Instant},
    };

    thread_local! {
        static RELEASED: Cell<Option<(Instant, feature::State)>> = const { Cell::new(None) };
    }

    pub(super) fn observe(event: input::Event, before: feature::State) {
        if delete_fixture_enabled() {
            RELEASED.set(
                (matches!(event, input::Event::BackspaceUp) && before.wants_delete(true))
                    .then(|| (Instant::now(), before)),
            );
        }
    }

    pub(super) fn take(current: feature::State) -> feature::State {
        // The desktop driver emits a full key press separately from its click. Only this
        // read-only fixture may turn an observed key release into one guarded click trial.
        if delete_fixture_enabled()
            && let Some((released, held)) = RELEASED.take()
            && released.elapsed() < Duration::from_secs(3)
        {
            record(Stage::DeleteFixtureReleasedInput);
            return held;
        }
        current
    }
}

