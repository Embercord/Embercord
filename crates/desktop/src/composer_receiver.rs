//! Strict ordinary-chat insertion adapter. This is a deliberately partial source-mode adapter:
//! no secondary pane, thread/forum, profile/gift/overlay or complete priority equivalence.
//! A separate development mode admits only an inline mount after an observed stable main input.
use crate::{
    composer_lifecycle::{NativeWeak, mounted, priority},
    composer_lifecycle_locators,
    composer_locators::Insertion,
    composer_service::{self, DispatchBoundary, DispatchTicket, Inserted},
    composer_ui::RowMetadata,
    message_actions::{self, ComposerFacts},
    native_entities::{Downgrade, OwnedStrong, RawEntity},
    reference_scan::ReferenceScan,
    workspace_route::{self, Page, Place},
};
use std::{
    cell::Cell,
    ffi::c_void,
    sync::{Mutex, OnceLock},
};
thread_local! {
    // One bounded slot on the native UI thread. Another window/scope replaces it.
    static PRIORITY: Cell<priority::History> = const { Cell::new(priority::History::EMPTY) };
}

#[derive(Clone, Copy)]
pub(crate) struct Prepared {
    row: RowMetadata,
    entities: ComposerFacts,
    insertion: Insertion,
    primary: usize,
    allow_inline: bool,
    window: Option<crate::window_scope::Prepared>,
}
static STATE: OnceLock<Prepared> = OnceLock::new();
pub(crate) fn requested() -> bool {
    std::env::var_os("EMBERCORD_COMPOSER_INSERT")
        .is_some_and(|v| v == "ordinary" || v == "ordinary-inline")
        && crate::composer_lifecycle::observation::requested()
}
pub(crate) fn enabled() -> bool {
    STATE.get().is_some() && composer_service::insertion_available()
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    row: RowMetadata,
    entities: ComposerFacts,
    insertion: Insertion,
    window: Option<crate::window_scope::Prepared>,
) -> Result<Prepared, String> {
    let delta = row
        .placement
        .secondary_presence
        .checked_sub(row.placement.panes_field)
        .ok_or("Primary pane membership layout is invalid")?;
    let primary = composer_lifecycle_locators::locate_primary_pane(
        scan,
        row.placement.owner_constructor,
        delta,
    )?;
    // Applicability is checked from the actual completed retained tree at execution, including
    // exact search exclusions. A field family or a fresh-render census never establishes absence.
    Ok(Prepared {
        row,
        entities,
        insertion,
        primary,
        window,
        allow_inline: std::env::var_os("EMBERCORD_COMPOSER_INSERT")
            .is_some_and(|v| v == "ordinary-inline"),
    })
}
/// Publish only this explicitly restricted capability after both native draw/RTE observers are
/// attached. Normal source parity remains unavailable; callers must label this ordinary-chat only.
pub(crate) fn publish(prepared: Prepared) -> Result<(), String> {
    if !requested() {
        return Err("Ordinary-chat insertion was not explicitly requested for development".into());
    }
    if prepared.row.disabled.is_none()
        || !crate::composer_lifecycle::classification_ready()
        || !mounted::available()
        || !workspace_route::available()
        || !message_actions::ready()
        || !composer_service::available()
    {
        return Err("Strict ordinary composer prerequisites unavailable".into());
    }
    STATE
        .set(prepared)
        .map_err(|_| "Strict ordinary composer already published")?;
    composer_service::publish_boundary(boundary)?;
    composer_service::publish_inserter(insert)
}
/// The observer callbacks are callable during suspended pre-entry attachment. Draining remains
/// inert until publication; already queued owned jobs continue through feature disable.
pub(crate) fn demand() -> bool {
    // Once explicitly published, observe the whole lifetime rather than only queued commands.
    // Otherwise an edit could mount between command-demanded draws and chronology would be lost.
    (enabled() && STATE.get().is_some_and(|s| s.allow_inline))
        || composer_service::insertion_ready_pending()
}
pub(super) fn clear_priority() {
    PRIORITY.set(priority::History::EMPTY);
}
pub(crate) unsafe fn completed_frame(window: *mut c_void, app: *mut c_void) {
    for result in unsafe { composer_service::drain(window, app) } {
        if let Err(error) = result {
            log::warn!("Draft insertion rejected: {error}");
        }
    }
    // Reentry during projection or insertion invalidates this completed activation too. Such
    // reentry may occur after this frame already updated history, so an epoch gap alone is not
    // sufficient to invalidate that newly recorded state.
    if mounted::current_frame(window, app).is_none() {
        clear_priority();
    }
}
fn read<T: Copy>(at: usize) -> Result<T, String> {
    let bytes = phoenix_hook::x86::read_memory(at, size_of::<T>())
        .ok_or("Strict composer native field unavailable")?;
    if bytes.len() != size_of::<T>() {
        return Err("Strict composer native field is truncated".into());
    }
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
fn field(base: usize, offset: usize) -> Result<usize, String> {
    base.checked_add(offset)
        .ok_or_else(|| "Strict composer address overflow".into())
}
unsafe fn retain(
    state: &Prepared,
    raw: RawEntity,
    expected: [u64; 2],
) -> Result<OwnedStrong, String> {
    if raw.lo == 0 || raw.rest[0] == 0 || raw.rest[1..] != expected {
        return Err("Strict composer Entity type unavailable".into());
    }
    let clone: Downgrade = unsafe { std::mem::transmute(state.entities.weak_clone) };
    let mut weak = RawEntity::default();
    unsafe { clone(&raw mut weak, &raw) };
    let weak = NativeWeak {
        raw: weak,
        drop: unsafe { std::mem::transmute(state.entities.weak_drop) },
    };
    unsafe {
        OwnedStrong::upgrade(
            (&raw const weak.raw).cast(),
            std::mem::transmute(state.entities.upgrade),
            std::mem::transmute(state.entities.strong_drop),
        )
    }
    .ok_or_else(|| "Strict composer Entity expired".into())
}
struct Receiver {
    ticket: DispatchTicket,
    window_key: u64,
    model: OwnedStrong,
    inline: Option<OwnedStrong>,
    disabled: bool,
    guild: Option<u64>,
}
/// Compare-only construction identity for the development button observer. These scalars never
/// retain an Entity, authorize a native dereference, or establish provider/subscriber priority.
#[cfg(feature = "native-development-hooks")]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ButtonModelIdentity {
    generation: [u32; 2],
    owner: u64,
    kind: [u64; 2],
}
/// Copy the main model's full identity while the actual composer-render owner borrow is live.
/// # Safety
/// `owner` must be that callback's live typed owner; no native borrow escapes this function.
#[cfg(feature = "native-development-hooks")]
pub(super) unsafe fn button_model_identity(
    state: &Prepared,
    owner: *const u8,
) -> Result<ButtonModelIdentity, String> {
    if owner.is_null() {
        return Err("Button composer owner is unavailable".into());
    }
    let raw = read::<RawEntity>(field(owner as usize, state.row.row.entity_offset)?)?;
    if raw.lo == 0 || raw.rest[0] == 0 || raw.rest[1..] != state.insertion.model_type {
        return Err("Button composer model identity is unavailable".into());
    }
    Ok(ButtonModelIdentity {
        generation: [raw.lo, raw.hi],
        owner: raw.rest[0],
        kind: [raw.rest[1], raw.rest[2]],
    })
}
/// Copy only identity scalars from the original typed primary ChatPane render borrow.
/// This never upgrades an Entity or reacquires Workspace/App while that borrow is live.
/// # Safety
/// `owner` must be the live typed ChatPane owner supplied to the validated outer renderer.
#[cfg(feature = "native-development-hooks")]
pub(super) unsafe fn container_identity(
    state: &Prepared,
    owner: *const u8,
) -> Option<(ButtonModelIdentity, u64)> {
    if owner.is_null() {
        return None;
    }
    let owner_address = owner as usize;
    if read::<u8>(field(owner_address, state.row.placement.owner_field).ok()?).ok()?
        != state.row.placement.main
        || read::<u32>(owner_address).ok()? != state.insertion.channel_tag
    {
        return None;
    }
    let channel = read::<u64>(field(owner_address, state.insertion.channel_offset).ok()?).ok()?;
    if channel == 0 {
        return None;
    }
    Some((
        unsafe { button_model_identity(state, owner) }.ok()?,
        channel,
    ))
}
/// Copied input-time association, valid only for fresh comparison inside one native event scope.
/// Private fields remain compare-only scalars; no native Entity or UI lease survives projection.
#[cfg(feature = "native-development-hooks")]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ButtonOwner {
    scope: priority::Scope,
    membership: Option<priority::Membership>,
}
#[cfg(feature = "native-development-hooks")]
impl ButtonOwner {
    pub(crate) fn has_membership(self) -> bool {
        self.membership.is_some()
    }
    /// Copied projection inputs for the narrow ordinary main-only dispatch-completion path.
    /// Pair ordering and arbitrary stopped descendant propagation are not established here.
    pub(crate) fn capture_projection_identity(self) -> Option<(ButtonModelIdentity, u64)> {
        matches!(self.membership, Some(priority::Membership::MainOnly)).then_some((
            ButtonModelIdentity {
                generation: self.scope.main.generation,
                owner: self.scope.main.owner,
                kind: self.scope.main.kind,
            },
            self.scope.channel,
        ))
    }
}
/// Associate one live button callback with the current primary receiver model and optional editor.
/// Matching the model does not prove that its pane/provider survived since rendering.
/// # Safety
/// Window/App must be this input callback's live borrows, with no native or Embercord lock held.
#[cfg(feature = "native-development-hooks")]
pub(super) unsafe fn button_owner(
    state: &Prepared,
    expected: ButtonModelIdentity,
    opening_channel: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<ButtonOwner> {
    let (owner, inline) = unsafe {
        with_current_owner(state, window, app, |facts, channel, window_key, _, pane| {
            let main = button_model_identity(state, pane.view().cast())?;
            if channel != opening_channel || main != expected {
                return Err("Button current composer identity changed".into());
            }
            let inline = pane.editing_editor();
            // Missing editor evidence preserves owner association, but cannot authorize a bump.
            let membership = inline.as_ref().map(|inline| {
                inline
                    .as_ref()
                    .map_or(priority::Membership::MainOnly, |inline| {
                        priority::Membership::ExactPair(identity(inline.as_raw()))
                    })
            });
            Ok((
                ButtonOwner {
                    scope: priority::Scope {
                        window: window as usize,
                        window_key,
                        app: app as usize,
                        workspace: facts.workspace,
                        channel,
                        main: priority::Identity {
                            generation: main.generation,
                            owner: main.owner,
                            kind: main.kind,
                        },
                    },
                    membership,
                },
                inline,
            ))
        })
    }
    .ok()?;
    drop(inline); // Independent clone drops after every native owner lease has ended.
    Some(owner)
}
#[cfg(feature = "native-development-hooks")]
pub(super) fn bump_button_owner(owner: ButtonOwner) -> bool {
    if !enabled() || !crate::composer_lifecycle::classification_ready() {
        return false;
    }
    let Some(membership) = owner.membership else {
        return false;
    };
    PRIORITY.with(|slot| {
        let mut history = slot.get();
        let accepted = history.bump_for(owner.scope, membership);
        slot.set(history);
        accepted
    })
}

/// Fresh primary NORMAL focus receiver for the native transition observer. The independently
/// owned model and optional editor are dropped before the final owner comparison. A focus-key
/// match alone never establishes the logical provider's subscription or its completed order.
#[cfg(feature = "native-development-hooks")]
pub(super) unsafe fn normal_focus_owner(
    state: &Prepared,
    focus: &crate::composer_focus::Prepared,
    key: [u32; 2],
    window: *mut c_void,
    app: *mut c_void,
) -> Option<ButtonOwner> {
    unsafe { focus_owner_candidate_with(state, Some((focus, key)), window, app) }
}
/// Queue only copied ownership for a real focus transition. This candidate does not establish
/// focus membership; commit must separately check the current completed dispatch tree.
#[cfg(feature = "native-development-hooks")]
pub(super) unsafe fn focus_owner_candidate(
    state: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<ButtonOwner> {
    unsafe { focus_owner_candidate_with(state, None, window, app) }
}
#[cfg(feature = "native-development-hooks")]
unsafe fn focus_owner_candidate_with(
    state: &Prepared,
    focus: Option<(&crate::composer_focus::Prepared, [u32; 2])>,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<ButtonOwner> {
    let receiver = unsafe { resolve_with(state, window, app, true) }.ok()?;
    let main = identity(receiver.model.as_raw());
    let expected_model = ButtonModelIdentity {
        generation: main.generation,
        owner: main.owner,
        kind: main.kind,
    };
    let channel = receiver.ticket.channel;
    let expected = ButtonOwner {
        scope: priority::Scope {
            window: window as usize,
            window_key: receiver.window_key,
            app: app as usize,
            workspace: receiver.ticket.workspace,
            channel,
            main,
        },
        membership: Some(
            receiver
                .inline
                .as_ref()
                .map_or(priority::Membership::MainOnly, |inline| {
                    priority::Membership::ExactPair(identity(inline.as_raw()))
                }),
        ),
    };
    let matched = focus.is_none_or(|(focus, key)| unsafe {
        crate::composer_focus::matches_input_key(focus, &receiver.model, key, window, app)
    });
    drop(receiver);
    if !matched {
        return None;
    }
    let current = unsafe { button_owner(state, expected_model, channel, window, app) }?;
    (current == expected).then_some(current)
}
/// Project this callback's current primary owner without requiring a native draw activation.
/// The owned pane stays alive until the synchronous typed callback returns. The projection may
/// return copied facts or independently retained values, never borrowed native identity/view data.
///
/// # Safety
/// Window/App are this UI callback's live borrows. No native owner/map borrow or Embercord mutex
/// may be held. Neither pointer nor a borrowed pane/identity may be retained by the projection.
/// This also forbids escaping copied native View/Context/Window/App pointers through `R`.
pub(crate) unsafe fn with_current_owner<R>(
    state: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
    project: impl for<'entity, 'borrow, 'lease> FnOnce(
        workspace_route::Facts,
        u64,
        u64,
        &'entity RawEntity,
        &'borrow mut message_actions::ChatPane<'lease>,
    ) -> Result<R, String>,
) -> Result<R, String> {
    let metadata = state
        .window
        .as_ref()
        .ok_or("Current composer Window identity metadata unavailable")?;
    let (window_key, _) = unsafe { crate::window_scope::current_identity(metadata, window, app) }?;
    let (facts, channel, pane) = unsafe {
        workspace_route::with_current(window, app, |workspace| {
            let facts = workspace.facts();
            if facts.favorites {
                return Err("Insertion in the Favorites navigation domain is unsupported".into());
            }
            if facts.overlay_discriminant.is_some() {
                return Err("Insertion into overlay/navigation previews is unsupported".into());
            }
            if !matches!(facts.place, Place::Home | Place::Guild(1..))
                || matches!(facts.place, Place::Guild(373))
            {
                return Err("Insertion into this navigation domain is unsupported".into());
            }
            let Page::Channel(channel) = facts.page else {
                return Err("Insertion requires an ordinary channel route".into());
            };
            let object = workspace.object() as usize;
            let placement = state.row.placement;
            if read::<u8>(field(object, placement.secondary_presence)?)? != placement.secondary_none
            {
                return Err("Insertion with a secondary pane is unsupported".into());
            }
            let slot = placement
                .panes_field
                .checked_add(state.primary)
                .ok_or("Primary pane field overflow")?;
            let raw = read::<RawEntity>(field(object, slot)?)?;
            let pane = retain(state, raw, state.entities.pane_type)?;
            Ok((facts, channel, pane))
        })
    }?;
    let pane_entity = pane.as_raw();
    unsafe {
        message_actions::with_chat_pane_entity(pane_entity, window, app, |pane| {
            let owner = pane.view() as usize;
            if read::<u8>(field(owner, state.row.placement.owner_field)?)?
                != state.row.placement.main
                || read::<u32>(owner)? != state.insertion.channel_tag
                || read::<u64>(field(owner, state.insertion.channel_offset)?)? != channel
            {
                return Err(
                    "Current primary pane does not match the ordinary channel route".into(),
                );
            }
            project(facts, channel, window_key, pane_entity, pane)
        })
    }
    .ok_or("Current primary pane lease unavailable")?
}
/// All native view and Store borrows end before returning the independent model owner.
unsafe fn resolve_with(
    state: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
    allow_inline_projection: bool,
) -> Result<Receiver, String> {
    let frame = mounted::current_frame(window, app)
        .ok_or("Strict composer requires a current native draw")?;
    unsafe {
        with_current_owner(state, window, app, |facts, channel, window_key, _, pane| {
            let owner = pane.view() as usize;
            let inline = if allow_inline_projection {
                pane.editing_editor()
                    .ok_or("Current primary inline editor projection unavailable")?
            } else {
                if pane.editing_message() != Some(None) {
                    return Err("Insertion while an inline editor is active is unsupported".into());
                }
                None
            };
            // Canonical channel lookup excludes thread/forum and unknown types explicitly. This is
            // not a selected-channel fallback and it does not enumerate user's channels.
            let ordinary = pane
                .with_store(|store| -> Result<bool, String> {
                    let Some(channel_facts) = store.channel(channel) else {
                        return Ok(false);
                    };
                    let domain = match facts.place {
                        Place::Home => channel_facts.guild.is_none(),
                        Place::Guild(g) => channel_facts.guild == Some(g),
                        _ => false,
                    };
                    type Lookup = unsafe extern "C" fn(*const c_void, *const u64) -> *const u8;
                    let lookup: Lookup = std::mem::transmute(state.entities.channel_lookup);
                    let native = lookup(
                        (field(store.as_ptr() as usize, state.entities.channels)?) as *const c_void,
                        &channel,
                    );
                    if native.is_null() {
                        return Ok(false);
                    }
                    let kind = read::<u16>(field(native as usize, state.entities.channel_type)?)?;
                    Ok(domain
                        && channel_facts.self_user.is_some()
                        && match facts.place {
                            Place::Home => matches!(kind, 1 | 3),
                            Place::Guild(_) => matches!(kind, 0 | 5),
                            _ => false,
                        })
                })
                .ok_or("Ordinary channel Store scope unavailable")??;
            if !ordinary {
                return Err("Insertion into this channel type is unsupported".into());
            }
            let raw = read::<RawEntity>(field(owner, state.row.row.entity_offset)?)?;
            let model = retain(state, raw, state.insertion.model_type)?;
            // Read the host row's current effective-disabled predicate under this typed owner
            // lease. Native RichText readonly is a separate guard and is not assumed equivalent.
            let disabled = state
                .row
                .disabled
                .ok_or("Current effective composer disabled state is unavailable")?;
            let disabled = read::<u32>(field(owner, disabled.owner_mode)?)?
                != disabled.owner_mode_exempt
                && read::<u32>(field(owner, disabled.state_tag)?)? == disabled.state_disabled;
            Ok(Receiver {
                window_key,
                ticket: DispatchTicket {
                    frame,
                    workspace: facts.workspace,
                    receiver: [raw.lo, raw.hi],
                    channel,
                },
                model,
                inline,
                disabled,
                guild: match facts.place {
                    Place::Guild(guild) => Some(guild),
                    _ => None,
                },
            })
        })
    }
}
unsafe fn resolve(window: *mut c_void, app: *mut c_void) -> Result<(Receiver, bool), String> {
    let state = STATE.get().ok_or("Strict ordinary composer unavailable")?;
    let mut receiver = unsafe { resolve_with(state, window, app, state.allow_inline) }?;
    if state.allow_inline && receiver.inline.is_some() {
        let frame = priority_frame(&receiver, window, app)
            .ok_or("Current inline composer membership is unavailable")?;
        let inline = receiver
            .inline
            .take()
            .ok_or("Current inline editor expired")?;
        let selected = PRIORITY.with(|slot| slot.get().selection_for(frame));
        if selected
            != Some(priority::Listener {
                identity: identity(inline.as_raw()),
                winner: priority::Winner::Inline,
            })
        {
            return Err("Inline composer mount priority has not been established".into());
        }
        receiver.ticket.receiver = [inline.as_raw().lo, inline.as_raw().hi];
        receiver.model = inline;
        return Ok((receiver, true));
    }
    Ok((receiver, false))
}

fn identity(raw: &RawEntity) -> priority::Identity {
    priority::Identity {
        generation: [raw.lo, raw.hi],
        owner: raw.rest[0],
        kind: [raw.rest[1], raw.rest[2]],
    }
}
fn priority_frame(
    receiver: &Receiver,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<priority::Frame> {
    let summary = mounted::frame_summary()?;
    if !summary.retained_read_ok
        || !summary.source_observer_ready
        || summary.unknown_count != 0
        || summary.over_candidate_cap
        || summary.domain_models_truncated
        || !mounted::completed()
        || mounted::current_frame(window, app) != Some(receiver.ticket.frame)
    {
        return None;
    }
    let main = receiver.model.as_raw();
    let membership = match receiver.inline.as_ref() {
        None if summary.retained_count == 1
            && summary.ordinary_count == 1
            && mounted::matches_proved_ordinary(main) =>
        {
            priority::Membership::MainOnly
        }
        Some(inline) if mounted::matches_exact_ordinary_pair(main, inline.as_raw()) => {
            priority::Membership::ExactPair(identity(inline.as_raw()))
        }
        _ => return None,
    };
    Some(priority::Frame {
        epoch: receiver.ticket.frame,
        scope: priority::Scope {
            window: window as usize,
            window_key: receiver.window_key,
            app: app as usize,
            workspace: receiver.ticket.workspace,
            channel: receiver.ticket.channel,
            main: identity(main),
        },
        membership,
    })
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct MainObservation {
    pub main_model_match: bool,
    pub inline_present: bool,
    pub inline_model_match: bool,
    pub exact_inline_pair: bool,
    pub source_priority_winner: Option<&'static str>,
    pub main_disabled: bool,
    pub main_focus: Option<crate::composer_focus::ModelObservation>,
    pub inline_focus: Option<crate::composer_focus::ModelObservation>,
    pub canonical_probe_ok: Option<bool>,
    pub canonical_probe_rows: Option<usize>,
}
// A development capability probe, once per visited guild, not a continuously refreshed row count.
static CANONICAL_PROBE: Mutex<Option<(u64, Result<usize, ()>)>> = Mutex::new(None);
/// Read-only projection, independent of insertion publication. All native leases end here;
/// only capability scalars escape. Call on every demanded completed frame before diagnostic
/// deduplication; cached frames preserve history and failed projections clear it.
pub(super) unsafe fn observe_main(
    prepared: &Prepared,
    focus: Option<&crate::composer_focus::Prepared>,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<MainObservation> {
    let Ok(receiver) = (unsafe { resolve_with(prepared, window, app, true) }) else {
        clear_priority();
        return None;
    };
    let main = receiver.model.as_raw();
    let inline = receiver.inline.as_ref().map(OwnedStrong::as_raw);
    let main_model_match = mounted::matches_retained_model(main);
    let inline_model_match = inline.is_some_and(mounted::matches_retained_model);
    let exact_inline_pair =
        inline.is_some_and(|inline| mounted::matches_exact_ordinary_pair(main, inline));
    let frame = priority_frame(&receiver, window, app);
    let source_priority_winner = PRIORITY.with(|slot| {
        let mut history = slot.get();
        let winner = history.observe(frame);
        slot.set(history);
        winner.map(|winner| match winner {
            priority::Winner::Main => "main",
            priority::Winner::Inline => "inline",
        })
    });
    let probe = receiver.guild.map(|guild| {
        let cached = {
            let held = CANONICAL_PROBE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (*held)
                .filter(|(previous, _)| *previous == guild)
                .map(|(_, result)| result)
        };
        if let Some(cached) = cached {
            return cached;
        }
        // No Embercord mutex or native owner/Store borrow is held across this separate read.
        let result = unsafe { composer_service::guild_channels(guild, window, app) }
            .map(|rows| rows.len())
            .map_err(|_| ());
        *CANONICAL_PROBE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((guild, result));
        result
    });
    Some(MainObservation {
        main_model_match,
        inline_present: inline.is_some(),
        inline_model_match,
        exact_inline_pair,
        source_priority_winner,
        main_disabled: receiver.disabled,
        main_focus: focus.and_then(|focus| unsafe {
            crate::composer_focus::observe(focus, &receiver.model, window, app).ok()
        }),
        inline_focus: focus
            .zip(receiver.inline.as_ref())
            .and_then(|(focus, inline)| unsafe {
                crate::composer_focus::observe(focus, inline, window, app).ok()
            }),
        canonical_probe_ok: probe.map(|result| result.is_ok()),
        canonical_probe_rows: probe.and_then(Result::ok),
    })
}
unsafe fn boundary(window: *mut c_void, app: *mut c_void) -> Result<DispatchBoundary, String> {
    if mounted::current_frame(window, app).is_none() {
        return Ok(DispatchBoundary::Unscoped);
    }
    if !mounted::completed() {
        // The shared UI queue can run before the completed-tree callback. Project the intended
        // current owner now, but do not ask incomplete membership to establish inline priority.
        // A different channel/editor later in this activation must still invalidate this ticket.
        let state = STATE.get().ok_or("Strict ordinary composer unavailable")?;
        let mut receiver = unsafe { resolve_with(state, window, app, state.allow_inline) }?;
        if let Some(inline) = receiver.inline.as_ref() {
            receiver.ticket.receiver = [inline.as_raw().lo, inline.as_raw().hi];
        }
        return Ok(DispatchBoundary::Await(receiver.ticket));
    }
    let (receiver, inline) = unsafe { resolve(window, app) }?;
    if inline {
        // resolve verified the exact pair and this activation's observed mount chronology.
        return Ok(DispatchBoundary::Ready(receiver.ticket));
    }
    if mounted::ambiguous() {
        return Err("Insertion with multiple rendered rich-text inputs is unsupported".into());
    }
    let matching = mounted::with_current_model(|model| {
        let expected = receiver.model.as_raw();
        mounted::matches_proved_ordinary(model)
            && model.lo == expected.lo
            && model.hi == expected.hi
            && model.rest == expected.rest
    })
    .unwrap_or(false);
    if !matching {
        return Err("Current primary rich-text input did not render in this native draw".into());
    }
    Ok(DispatchBoundary::Ready(receiver.ticket))
}
unsafe fn insert(text: &str, window: *mut c_void, app: *mut c_void) -> Result<Inserted, String> {
    if !matches!(
        unsafe { boundary(window, app) }?,
        DispatchBoundary::Ready(_)
    ) {
        return Err("Strict composer draw is incomplete".into());
    }
    // Disabled inputs remain selected/subscribed, but source INSERT_TEXT does neither mutation
    // nor focus. Re-read at execution time rather than remembering an earlier render boolean.
    let (receiver, _) = unsafe { resolve(window, app) }?;
    if receiver.disabled {
        return Ok(Inserted::Disabled);
    }
    // The current typed pane yielded an independent owned model; no native view/Store borrow
    // remains. For ordinary-channel EDIT and NORMAL the source callers share SEND_MESSAGES and
    // pending-member guards; native RichText readonly remains an additional insertion guard.
    unsafe { composer_service::insert(receiver.model.as_raw(), text, window, app) }
}
