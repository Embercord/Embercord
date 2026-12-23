//! Official receivers for ordinary primary inputs and qualified new inline edits.
use serde::{Deserialize, Serialize};
use crate::{
    command_runtime::official_locators::{self, Composer},
    composer_insertion_locators::{self, NativeFocus, Replaced, Seed},
    composer_lifecycle::{classification_ready, mounted},
    composer_lifecycle_locators::Lifecycle,
    composer_service::{self, DispatchBoundary, DispatchTicket, Inserted},
    message_actions::official_locators::TypedContext,
    native_entities::{OwnedStrong, RawEntity},
    reference_scan::ReferenceScan,
    workspace_route::{self, OfficialPrimaryPane, OfficialSelection},
};
#[cfg(feature = "native-development-hooks")]
use crate::{
    composer_focus, composer_lifecycle::typing_isolation, composer_service::ReceiverFocus,
};
use std::{ffi::c_void, sync::OnceLock};

#[path = "composer_official_inline.rs"]
mod inline;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) enum Scope {
    #[cfg(not(feature = "native-development-hooks"))]
    Ordinary,
    #[cfg(feature = "native-development-hooks")]
    DirectMessage,
    #[cfg(feature = "native-development-hooks")]
    DirectInline,
    #[cfg(feature = "native-development-hooks")]
    GuildChannel,
    #[cfg(feature = "native-development-hooks")]
    GuildInline,
}

impl Scope {
    pub(super) fn requested() -> Option<Self> {
        #[cfg(not(feature = "native-development-hooks"))]
        {
            Some(Self::Ordinary)
        }
        #[cfg(feature = "native-development-hooks")]
        match std::env::var("EMBERCORD_OFFICIAL_COMPOSER_INSERT").as_deref() {
            Ok("ordinary") => Some(Self::DirectMessage),
            Ok("ordinary-inline") => Some(Self::DirectInline),
            Ok("ordinary-guild") => Some(Self::GuildChannel),
            Ok("ordinary-guild-inline") => Some(Self::GuildInline),
            _ => None,
        }
    }

    fn matches(self, selection: OfficialSelection) -> bool {
        selection.channel.is_some()
            && match self {
                #[cfg(not(feature = "native-development-hooks"))]
                Self::Ordinary => true,
                #[cfg(feature = "native-development-hooks")]
                Self::DirectMessage | Self::DirectInline => selection.guild.is_none(),
                #[cfg(feature = "native-development-hooks")]
                Self::GuildChannel | Self::GuildInline => selection.guild.is_some(),
            }
    }

    fn allows_inline(self) -> bool {
        #[cfg(not(feature = "native-development-hooks"))]
        {
            matches!(self, Self::Ordinary)
        }
        #[cfg(feature = "native-development-hooks")]
        {
            matches!(self, Self::DirectInline | Self::GuildInline)
        }
    }

    fn matches_inline_route(self, selection: OfficialSelection) -> bool {
        self.allows_inline() && self.matches(selection)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    scope: Scope,
    pane: OfficialPrimaryPane,
    pane_type: [u64; 2],
    model_offset: usize,
    replacement: composer_insertion_locators::Prepared,
    #[cfg(feature = "native-development-hooks")]
    pub(super) fixture_focus: Option<composer_focus::Prepared>,
    #[cfg(feature = "native-development-hooks")]
    pub(super) isolation: Option<typing_isolation::Prepared>,
}

static ACTIVE: OnceLock<Prepared> = OnceLock::new();

/// Focus only the exact child already verified by the owned FieldState subscription.
/// # Safety
/// Must run on the UI thread after the modal saved its return handle. The current
/// Window and App are live and no entity or field borrow spans this call.
#[cfg(feature = "native-development-hooks")]
pub(in crate::composer_lifecycle) unsafe fn focus_input(
    model: &OwnedStrong,
    panel: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<bool> {
    let receiver = ACTIVE.get()?;
    let focus = receiver.fixture_focus.as_ref()?;
    if !crate::command_runtime::ready()
        || !crate::command_runtime::no_send_guard_status().0
        || crate::input::foreground_client_size().is_none()
        || crate::modal::active_id() != Some(panel)
    {
        return None;
    }
    let before = unsafe { composer_focus::observe(focus, model, window, app) }.ok()?;
    if !before.window_enabled {
        return None;
    }
    if before.current_key_match {
        return Some(true);
    }
    if !unsafe { receiver.replacement.focus_only(model.as_raw(), window, app) } {
        return Some(false);
    }
    let after = unsafe { composer_focus::observe(focus, model, window, app) }.ok()?;
    Some(
        after.current_key_match && after.window_enabled && crate::modal::active_id() == Some(panel),
    )
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    scope: Scope,
    composer: &Composer,
    lifecycle: &Lifecycle,
    context: &TypedContext,
    pane_type: [u64; 2],
    focus: ([u64; 2], NativeFocus),
    #[cfg(feature = "native-development-hooks")] fixture_focus: Option<composer_focus::Prepared>,
) -> Result<Prepared, String> {
    let clear = official_locators::composer_clear_target(scan, composer)?;
    let replacement = composer_insertion_locators::Prepared::prepare(
        scan,
        Seed {
            clear,
            entity_read: composer.entity_read,
            text_pointer: composer.text_pointer_offset,
            text_length: composer.text_length_offset,
        },
        lifecycle,
        context,
    )?
    .with_focus(focus)?;
    #[cfg(feature = "native-development-hooks")]
    if typing_isolation::requested() && fixture_focus.is_none() {
        return Err("Timestamp editor verification requires a typed focus observation".into());
    }
    Ok(Prepared {
        scope,
        pane: OfficialPrimaryPane::prepare(scan)?,
        pane_type,
        model_offset: composer.entity_offset,
        #[cfg(feature = "native-development-hooks")]
        isolation: typing_isolation::prepare(scan, lifecycle, replacement.metadata())?,
        replacement,
        #[cfg(feature = "native-development-hooks")]
        fixture_focus,
    })
}

pub(super) fn publish(prepared: Prepared) -> Result<(), String> {
    if !mounted::available()
        || !classification_ready()
        || !crate::message_click_runtime::available()
    {
        return Err("The official composer receiver prerequisites are unavailable".into());
    }
    ACTIVE
        .set(prepared)
        .map_err(|_| "The official composer receiver is already configured")?;
    composer_service::publish_boundary(boundary)?;
    composer_service::publish_inserter(insert)
}

fn available() -> bool {
    ACTIVE.get().is_some() && classification_ready() && mounted::available()
}

pub(super) fn available_in(selection: OfficialSelection) -> bool {
    available()
        && ACTIVE
            .get()
            .is_some_and(|receiver| receiver.scope.matches(selection))
}

struct Candidate {
    ticket: DispatchTicket,
    model: RawEntity,
}

unsafe fn retain_pane(
    receiver: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<(OfficialSelection, u64, OwnedStrong), String> {
    if !available() {
        return Err("The ordinary composer is unavailable".into());
    }
    let selection = unsafe { workspace_route::official_selection(window, app) }
        .map_err(|_| "The current official Workspace route has no ordinary composer")?;
    if !receiver.scope.matches(selection) {
        return Err("The current channel is outside the available composer insertion scope".into());
    }
    let channel = selection
        .channel
        .ok_or("The current official Workspace has no channel composer")?;
    let pane = unsafe {
        receiver
            .pane
            .retain_current(window, app, selection, receiver.pane_type)
    }?;
    Ok((selection, channel, pane))
}

/// Read the ordinary primary editor after validating the route. The returned
/// entity is for comparison only and never survives the synchronous callback.
unsafe fn ordinary_model(
    receiver: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<(OfficialSelection, u64, RawEntity), String> {
    if crate::modal::has_open_panel() {
        return Err("The ordinary composer is unavailable while an Embercord panel is open".into());
    }
    let (selection, channel, pane) = unsafe { retain_pane(receiver, window, app) }?;
    let model = unsafe {
        crate::message_click_runtime::official_main_composer(
            &pane,
            window,
            app,
            channel,
            receiver.model_offset,
        )
    }
    .ok_or("The official primary input requires an ordinary pane without an inline editor")?;
    drop(pane);
    if model.rest[0] == 0 || model.rest[1..] != receiver.replacement.metadata().model_type {
        return Err("The official primary composer model changed".into());
    }
    Ok((selection, channel, model))
}

pub(super) unsafe fn opening_identity(
    window: *mut c_void,
    app: *mut c_void,
) -> Option<super::OpeningIdentity> {
    let receiver = ACTIVE.get()?;
    let (selection, channel, model) = unsafe { ordinary_model(receiver, window, app) }.ok()?;
    Some(super::OpeningIdentity {
        workspace: selection.workspace,
        channel,
        receiver: [model.lo, model.hi],
    })
}

pub(super) unsafe fn opening_ticket(
    window: *mut c_void,
    app: *mut c_void,
) -> Option<DispatchTicket> {
    if !mounted::completed() {
        return None;
    }
    let (candidate, inline) = unsafe { select_completed(ACTIVE.get()?, window, app) }.ok()?;
    if inline {
        return None;
    }
    #[cfg(feature = "native-development-hooks")]
    if let Some(receiver) = ACTIVE.get().filter(|r| r.isolation.is_some()) {
        // Only a completed, unique, live primary model can begin a trial.
        // Never arm on a non-empty editor. Further openings must resolve the
        // exact same model even if the user switches channels between draws.
        let result = mounted::with_ordinary_owner(&candidate.model, |owner| {
            let model = owner.as_raw();
            unsafe { empty_editor(receiver, model, app) }?;
            typing_isolation::begin_trial(app, model)
        })
        .unwrap_or(Err("lost_owner"));
        isolation_receipt(result.err().unwrap_or("ready"));
        result.ok()?;
    }
    Some(candidate.ticket)
}

#[cfg(feature = "native-development-hooks")]
fn isolation_receipt(phase: &str) {
    let report = serde_json::json!({
        "pid": std::process::id(),
        "phase": phase,
        "no_send": crate::command_runtime::no_send_guard_status().0,
        "editor": typing_isolation::status(),
    });
    if let Ok(dir) = embercord_core::data_directory() {
        let _ = std::fs::write(dir.join("timestamp-editor.json"), report.to_string());
    }
}

#[cfg(feature = "native-development-hooks")]
unsafe fn empty_editor(
    receiver: &Prepared,
    entity: &RawEntity,
    app: *mut c_void,
) -> Result<(), &'static str> {
    if !crate::composer_lifecycle::matches_app_model(app, entity) {
        return Err("model_mismatch");
    }
    let seed = receiver.replacement.metadata().seed;
    type ReadModel = unsafe extern "C" fn(*const RawEntity, *mut c_void) -> *const u8;
    // SAFETY: the exact primary model remains retained by this completed draw,
    // the same App is live and no pane or model borrow spans the typed read.
    // Read the validated byte length only. No draft bytes leave the editor.
    unsafe {
        let read = std::mem::transmute::<usize, ReadModel>(seed.entity_read);
        let model = read(entity, app);
        if model.is_null() {
            return Err("unavailable_read");
        }
        if model.add(seed.text_length).cast::<usize>().read_unaligned() != 0 {
            return Err("occupied");
        }
        Ok(())
    }
}

/// Only the exact primary editor from this completed draw may regain focus.
/// A cancelled picker never enters the replacement or dispatch queue.
#[cfg(not(feature = "native-development-hooks"))]
pub(super) unsafe fn focus_cancelled_picker(
    ticket: DispatchTicket,
    window: *mut c_void,
    app: *mut c_void,
) {
    let Some(receiver) = ACTIVE.get() else { return };
    if !mounted::completed() || mounted::current_frame(window, app) != Some(ticket.frame) {
        return;
    }
    let Ok(candidate) = (unsafe { project(receiver, ticket.frame, window, app) }) else {
        return;
    };
    if candidate.ticket != ticket {
        return;
    }
    // All Workspace and pane leases have been dropped. The model stays
    // retained by the draw for the duration of this synchronous focus call.
    mounted::with_current_model(|model| {
        if matches_completed_model(&candidate, model) {
            unsafe { receiver.replacement.focus_only(model, window, app) };
        }
    });
}

unsafe fn project(
    receiver: &Prepared,
    frame: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Candidate, String> {
    let (selection, channel, model) = unsafe { ordinary_model(receiver, window, app) }?;
    if mounted::current_frame(window, app) != Some(frame) {
        return Err("The official primary composer draw or model changed".into());
    }
    Ok(Candidate {
        ticket: DispatchTicket {
            frame,
            workspace: selection.workspace,
            receiver: [model.lo, model.hi],
            channel,
        },
        model,
    })
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn observe_inline(window: *mut c_void, app: *mut c_void) -> (bool, bool) {
    let Some(receiver) = ACTIVE.get() else {
        return (false, false);
    };
    let Some(frame) = mounted::current_frame(window, app) else {
        return (false, false);
    };
    let Ok((_, channel, pane)) = (unsafe { retain_pane(receiver, window, app) }) else {
        return (false, false);
    };
    let models = unsafe {
        crate::message_click_runtime::official_ordinary_composers(
            &pane,
            window,
            app,
            channel,
            receiver.model_offset,
        )
    };
    drop(pane);
    let Some((main, Some(inline))) = models else {
        return (false, false);
    };
    (
        true,
        mounted::current_frame(window, app) == Some(frame)
            && mounted::matches_exact_ordinary_pair(&main, &inline),
    )
}

pub(super) unsafe fn inline_demand(window: *mut c_void, app: *mut c_void) -> bool {
    ACTIVE.get().is_some_and(|receiver| {
        receiver.scope.allows_inline()
            && crate::draft_runtime::available()
            && crate::draft_runtime::enabled()
            && unsafe { workspace_route::official_selection(window, app) }
                .is_ok_and(|route| receiver.scope.matches_inline_route(route))
    })
}

pub(super) fn observe_priority(window: *mut c_void, app: *mut c_void) {
    if let Some(receiver) = ACTIVE
        .get()
        .filter(|receiver| receiver.scope.allows_inline())
    {
        inline::observe(receiver, window, app);
    }
}

fn matches_completed_model(candidate: &Candidate, model: &RawEntity) -> bool {
    mounted::frame_summary().is_some_and(|summary| {
        summary.retained_read_ok
            && summary.source_observer_ready
            && !summary.over_candidate_cap
            && !summary.domain_models_truncated
            && summary.unknown_count == 0
            && summary.retained_count == 1
            && summary.ordinary_count == 1
            && *model == candidate.model
            && mounted::matches_proved_ordinary(model)
    })
}

unsafe fn boundary(window: *mut c_void, app: *mut c_void) -> Result<DispatchBoundary, String> {
    // The overlay queue can run while its Workspace view is leased by native rendering.
    // Defer all projection until the native draw returns the active owners and retained tree.
    if !mounted::completed() {
        return Ok(DispatchBoundary::Unscoped);
    }
    if mounted::current_frame(window, app).is_none() {
        return Ok(DispatchBoundary::Unscoped);
    }
    let receiver = ACTIVE
        .get()
        .ok_or("Official composer receiver unavailable")?;
    let (candidate, _) = unsafe { select_completed(receiver, window, app) }?;
    Ok(DispatchBoundary::Ready(candidate.ticket))
}

unsafe fn select_completed(
    receiver: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<(Candidate, bool), String> {
    let frame = mounted::current_frame(window, app).ok_or("Official composer draw unavailable")?;
    let main = unsafe { project(receiver, frame, window, app) }.and_then(|candidate| {
        if mounted::with_current_model(|model| matches_completed_model(&candidate, model))
            != Some(true)
        {
            return Err(
                "The completed official draw has no unique current primary receiver".into(),
            );
        }
        Ok(candidate)
    });
    match main {
        Ok(candidate) => Ok((candidate, false)),
        Err(_) if receiver.scope.allows_inline() => {
            inline::select(receiver, window, app).map(|target| (target, true))
        }
        Err(error) => Err(error),
    }
}

/// Exercise native current-selection replacement only on the modal's reserved
/// field. Never resolve a chat receiver or enqueue an operation on failure.
///
/// # Safety
/// The caller supplies the current picker button's live Window and App on the UI thread.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn insert_local_preview(
    field: &crate::fields::isolated_editor::DisposableField,
    preview: embercord_features::send_timestamps::Preview,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<ReceiverFocus> {
    use crate::fields::isolated_editor::INITIAL_TEXT;
    let receiver = ACTIVE.get()?;
    let focus = receiver.fixture_focus.as_ref()?;
    if !crate::command_runtime::no_send_guard_status().0
        || crate::input::foreground_client_size().is_none()
        || unsafe { field.read(window, app) }?.as_str() != INITIAL_TEXT
    {
        return None;
    }
    let text = preview.insertion_text();
    // SAFETY: with_editor only lends the independently retained child of this
    // active field. Its owner checks have returned all native leases.
    unsafe {
        field.with_editor(window, app, |editor| {
            let before = composer_focus::observe(focus, editor, window, app).ok()?;
            if !before.window_enabled {
                return None;
            }
            match receiver
                .replacement
                .replace(editor.as_raw(), &text, window, app)
                .ok()?
            {
                Replaced::Blocked => None,
                Replaced::Applied => Some(ReceiverFocus::from_observation(
                    composer_focus::observe(focus, editor, window, app).ok(),
                )),
            }
        })?
    }
}

#[cfg(feature = "native-development-hooks")]
pub(super) unsafe fn fixture_focus(
    ticket: DispatchTicket,
    window: *mut c_void,
    app: *mut c_void,
) -> ReceiverFocus {
    let observe = || {
        if !crate::command_runtime::no_send_guard_status().0
            || crate::modal::has_open_panel()
            || crate::input::foreground_client_size().is_none()
        {
            return None;
        }
        let receiver = ACTIVE.get()?;
        let focus = receiver.fixture_focus.as_ref()?;
        if !mounted::completed() || mounted::current_frame(window, app) != Some(ticket.frame) {
            return None;
        }
        let candidate = unsafe { project(receiver, ticket.frame, window, app) }.ok()?;
        if candidate.ticket != ticket {
            return None;
        }
        if !mounted::with_current_model(|model| matches_completed_model(&candidate, model))? {
            return None;
        }
        let result = mounted::with_ordinary_owner(&candidate.model, |owner| {
            // SAFETY: projection has returned all Workspace and ChatPane leases.
            // The completed draw supplies an independent guard for this exact editor.
            let before = unsafe { composer_focus::observe(focus, owner, window, app) }.ok()?;
            if !before.window_enabled || before.current_key_match {
                return Some(before);
            }
            if mounted::current_frame(window, app) != Some(ticket.frame)
                || !unsafe { receiver.replacement.focus_only(owner.as_raw(), window, app) }
            {
                return None;
            }
            unsafe { composer_focus::observe(focus, owner, window, app) }.ok()
        })??;
        (mounted::current_frame(window, app) == Some(ticket.frame)).then_some(result)
    };
    ReceiverFocus::from_observation(observe())
}

unsafe fn insert(text: &str, window: *mut c_void, app: *mut c_void) -> Result<Inserted, String> {
    let receiver = ACTIVE
        .get()
        .ok_or("Official composer receiver unavailable")?;
    let (candidate, inline) = unsafe { select_completed(receiver, window, app) }?;
    // Both selections were reprojected in the same completed frame. All Workspace and ChatPane
    // leases have ended before the edit takes its own scoped RichText model borrow.
    let insert = |model: &RawEntity| unsafe { replace(receiver, model, text, window, app) };
    let result = if inline {
        mounted::with_retained_ordinary_model(&candidate.model, insert)
    } else {
        mounted::with_current_model(insert)
    };
    result.ok_or_else(|| "The official composer draw has no owned receiver".to_owned())?
}

unsafe fn replace(
    receiver: &Prepared,
    model: &RawEntity,
    text: &str,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Inserted, String> {
    #[cfg(feature = "native-development-hooks")]
    if receiver.isolation.is_some() {
        let before = typing_isolation::status();
        let proof = unsafe {
            receiver
                .replacement
                .check_timestamp(model, text, window, app)
        }
        .inspect_err(|_| isolation_receipt("refused"))?;
        let after = typing_isolation::status();
        // Observation only. Do not repair focus for the purpose of this test.
        let focus = receiver.fixture_focus.as_ref().is_some_and(|focus| {
            mounted::with_ordinary_owner(model, |owner| {
                unsafe { composer_focus::observe(focus, owner, window, app) }
                    .is_ok_and(|seen| seen.current_key_match && seen.window_enabled)
            }) == Some(true)
        });
        let passed = proof.passed() && focus && after.suppressed >= before.suppressed + 3;
        let report = serde_json::json!({
            "pid": std::process::id(),
            "phase": if passed { "verified" } else { "mismatch" },
            "no_send": crate::command_runtime::no_send_guard_status().0,
            "editor": after,
            "effects": after.suppressed.saturating_sub(before.suppressed),
            "proof": proof,
            "focus": focus,
        });
        if let Ok(dir) = embercord_core::data_directory() {
            let _ = std::fs::write(dir.join("timestamp-selection.json"), report.to_string());
        }
        crate::refresh::redraw();
        return Ok(if passed {
            Inserted::Applied
        } else {
            Inserted::Disabled
        });
    }
    match unsafe { receiver.replacement.replace(model, text, window, app) }? {
        Replaced::Applied => Ok(Inserted::Applied),
        Replaced::Blocked => Ok(Inserted::Disabled),
    }
}
