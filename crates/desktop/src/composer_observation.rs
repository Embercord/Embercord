//! Bounded native membership observation and a separately opted-in ordinary insertion check.
use super::{mounted, receiver, secondary};
use crate::{
    composer_locators::Insertion, composer_thread_creation as creation, composer_ui::RowMetadata,
    message_actions::ComposerFacts, reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::{
    ffi::c_void,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const FLAG: &str = "EMBERCORD_COMPOSER_OBSERVE";
const LIMIT: usize = 24;
const TIMEOUT: Duration = Duration::from_secs(180);
pub(crate) struct Prepared {
    mounted: mounted::Prepared,
    receiver: receiver::Prepared,
    secondary: Option<secondary::Prepared>,
    secondary_error: Option<String>,
    creation: Option<creation::Prepared>,
    creation_error: Option<String>,
    focus: Option<crate::composer_focus::Prepared>,
    focus_error: Option<String>,
    focus_event: Option<crate::composer_focus_event::Prepared>,
    focus_event_error: Option<String>,
    modal: crate::modal_presence::Prepared,
    effects: Option<crate::native_effects::Prepared>,
    effects_error: Option<String>,
}
impl Prepared {
    pub(crate) fn frame_metadata(&self) -> crate::composer_lifecycle_locators::DrawFrame {
        self.mounted.frame_metadata()
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct CreationObservation {
    read_ok: bool,
    present: Option<bool>,
    body_model_match: Option<bool>,
    parent: Option<creation::ParentFacts>,
    focus: Option<crate::composer_focus::ModelObservation>,
}
impl CreationObservation {
    const UNAVAILABLE: Self = Self {
        read_ok: false,
        present: None,
        body_model_match: None,
        parent: None,
        focus: None,
    };
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct SecondaryObservation {
    read_ok: bool,
    present: Option<bool>,
    main_model_match: Option<bool>,
    inline_present: Option<bool>,
    inline_model_match: Option<bool>,
}
impl SecondaryObservation {
    const UNAVAILABLE: Self = Self {
        read_ok: false,
        present: None,
        main_model_match: None,
        inline_present: None,
        inline_model_match: None,
    };
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct FavoritesObservation {
    remembered_read_ok: bool,
    channels_read_ok: bool,
    rows: Option<usize>,
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct Snapshot {
    button_bubble_down_count: u64,
    button_owner_counts: [u64; 3],
    container_input_counts: [u64; 4],
    container_delivery_counts: [u64; 4],
    event_receipt_counts: [u64; 4],
    focus_event_counts: crate::composer_focus_event::Counts,
    descendant_input_counts: [u64; 2],
    descendant_focus_accepted: u64,
    descendant_focus_stage: u32,
    descendant_draw_evidence: [u32; 2],
    descendant_refusal: [u32; 8],
    root_capture_counts: [u64; 3],
    frame: mounted::FrameSummary,
    projection: Option<receiver::MainObservation>,
    secondary: SecondaryObservation,
    creation: CreationObservation,
    favorites: Option<FavoritesObservation>,
    modal: crate::modal_presence::Snapshot,
}
struct Records {
    snapshots: Vec<serde_json::Value>,
    previous: Option<Snapshot>,
    cached_difference_recorded: bool,
    closed: bool,
    favorites: Option<FavoritesObservation>,
    quiescent: Vec<serde_json::Value>,
    previous_quiescent: Option<Vec<crate::modal_presence::Snapshot>>,
    quiescent_error: Option<String>,
    previous_quiescent_error: Option<String>,
    effects_attachment_error: Option<String>,
}
struct State {
    started: Instant,
    receiver: receiver::Prepared,
    secondary: Option<secondary::Prepared>,
    secondary_error: Option<String>,
    creation: Option<creation::Prepared>,
    creation_error: Option<String>,
    focus: Option<crate::composer_focus::Prepared>,
    focus_error: Option<String>,
    focus_event_prepared: bool,
    focus_event_error: Option<String>,
    modal: crate::modal_presence::Prepared,
    effects_prepared: bool,
    effects_error: Option<String>,
    effects_attached: AtomicBool,
    favorites_probe_started: AtomicBool,
    records: Mutex<Records>,
}
static STATE: OnceLock<State> = OnceLock::new();

#[cfg(feature = "native-development-hooks")]
fn focus_event_enabled() -> bool {
    receiver::enabled() && crate::composer_lifecycle::classification_ready()
}
#[cfg(feature = "native-development-hooks")]
unsafe fn focus_event_owner(
    _key: [u32; 2],
    window: *mut c_void,
    app: *mut c_void,
) -> Option<receiver::ButtonOwner> {
    if !focus_event_enabled() {
        return None;
    }
    let state = STATE.get()?;
    unsafe { receiver::focus_owner_candidate(&state.receiver, window, app) }
}
#[cfg(feature = "native-development-hooks")]
unsafe fn commit_focus_event(
    owner: receiver::ButtonOwner,
    window: *mut c_void,
    app: *mut c_void,
) -> bool {
    let Some(key) = crate::composer_focus_event::commit_target(window, app) else {
        return false;
    };
    // This projection ends every native lease/drop before the last event/frame check. Nothing
    // native runs between that check and the compare-only Rust history operation below.
    if unsafe { focus_event_owner(key, window, app) } != Some(owner) {
        return false;
    }
    let Some(state) = STATE.get() else {
        return false;
    };
    // Preserve the already accepted NORMAL editor route. Other focusable controls need
    // a fresh full-key native map lookup and current ancestry to this private chat root.
    let normal = state.focus.as_ref().is_some_and(|focus| unsafe {
        receiver::normal_focus_owner(&state.receiver, focus, key, window, app) == Some(owner)
    });
    let member = normal
        || owner
            .capture_projection_identity()
            .is_some_and(|(model, channel)| {
                crate::composer_focus_event::focus_tree().is_some_and(|map| {
                    crate::chat_hitbox::focus_eligible(model, channel, key, window, app, map)
                })
            });
    if !member || !crate::composer_focus_event::commit_ready(window, app) {
        return false;
    }
    receiver::bump_button_owner(owner)
}

/// Copy construction identity from the live composer owner. No Workspace/pane projection occurs
/// while the host render already holds that owner borrow.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn button_model_identity(
    owner: *const u8,
) -> Option<receiver::ButtonModelIdentity> {
    let state = STATE.get()?;
    unsafe { receiver::button_model_identity(&state.receiver, owner) }.ok()
}
#[cfg(feature = "native-development-hooks")]
pub(crate) fn container_capture_available() -> bool {
    STATE.get().is_some()
}
/// Uses the already-held typed render borrow; only copied model/channel identity escapes.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn container_identity(
    owner: *const u8,
) -> Option<(receiver::ButtonModelIdentity, u64)> {
    let state = STATE.get()?;
    unsafe { receiver::container_identity(&state.receiver, owner) }
}
/// One callback-local association and optional real group operation. An enabled receiver keeps
/// handling input after diagnostic recording closes, as frame history does under receiver::demand().
/// Registry locks end before projection; no native UI pointer escapes.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn handle_button_owner(
    model: Option<receiver::ButtonModelIdentity>,
    channel: u64,
    window: *mut c_void,
    app: *mut c_void,
    control: u64,
    generation: u64,
    current_control: impl Fn() -> bool,
) -> Option<(bool, bool)> {
    let owner = unsafe { project_input_owner(model, channel, window, app, current_control) }?;
    let matched = owner.is_some();
    let bumped = owner.is_some_and(|owner| {
        if crate::chat_container::available() {
            // The source-proved document control contributes only association scalars. Root
            // availability removes the control fallback even if this render missed root binding.
            crate::input_dispatch::report_child(owner, control, generation);
            false
        } else {
            // A nested dispatch replaces native hover state without restoring the parent prefix.
            // Older standalone trials without the shared adapter retain their existing path.
            (!crate::input_dispatch::available() || crate::input_dispatch::hover_prefix_current())
                && receiver::bump_button_owner(owner)
        }
    });
    Some((matched, bumped))
}
/// Root availability transfers mouse-event bump production from document controls to the container.
/// A failed per-render binding deliberately has no control-level fallback.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn handle_container_owner(
    model: receiver::ButtonModelIdentity,
    channel: u64,
    window: *mut c_void,
    app: *mut c_void,
    hovered: bool,
    root_generation: u64,
) -> Option<(bool, bool)> {
    let owner = unsafe {
        project_input_owner(
            Some(model),
            channel,
            window,
            app,
            crate::chat_container::available,
        )
    }?;
    let matched = owner.is_some();
    let bumped = owner.is_some_and(|owner| {
        let hovered = hovered || crate::chat_hitbox::eligible(root_generation, window, app);
        crate::chat_container::available()
            && crate::input_dispatch::consume_group(owner, hovered)
            && receiver::bump_button_owner(owner)
    });
    Some((matched, bumped))
}
/// A capture callback schedules compare-only work. It does not grant hover/ancestry authority.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn capture_container_owner(
    model: receiver::ButtonModelIdentity,
    channel: u64,
    generation: u64,
    window: *mut c_void,
    app: *mut c_void,
) {
    let owner = unsafe {
        project_input_owner(
            Some(model),
            channel,
            window,
            app,
            crate::chat_container::available,
        )
    }
    .flatten();
    if let Some(owner) = owner.filter(|owner| owner.capture_projection_identity().is_some()) {
        crate::input_dispatch::schedule_root_capture(owner, generation);
    }
}
/// Original dispatch has returned; its own Window/App arguments are still live. No captured
/// native pointer, hover boolean or owner lease authorizes this post-dispatch operation.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn finish_captured_container(
    captured: receiver::ButtonOwner,
    generation: u64,
    dispatch_token: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> bool {
    let Some((model, channel)) = captured.capture_projection_identity() else {
        return false;
    };
    let owner = unsafe {
        project_input_owner(
            Some(model),
            channel,
            window,
            app,
            crate::chat_container::available,
        )
    }
    .flatten();
    owner.is_some_and(|owner| {
        owner == captured
            && crate::chat_container::available()
            && crate::chat_hitbox::eligible(generation, window, app)
            && crate::input_dispatch::consume_captured_root(owner, generation, dispatch_token)
            && receiver::bump_button_owner(owner)
    })
}
#[cfg(feature = "native-development-hooks")]
unsafe fn project_input_owner(
    model: Option<receiver::ButtonModelIdentity>,
    channel: u64,
    window: *mut c_void,
    app: *mut c_void,
    current_control: impl Fn() -> bool,
) -> Option<Option<receiver::ButtonOwner>> {
    if !receiver::enabled() && !observation_demand() {
        return None;
    }
    let state = STATE.get()?;
    let owner = current_control()
        .then(|| {
            model.and_then(|model| unsafe {
                receiver::button_owner(&state.receiver, model, channel, window, app)
            })
        })
        .flatten();
    // Native leases have ended before the fresh registry check and compare-only Rust operation.
    if !receiver::enabled() && !observation_demand() {
        return None;
    }
    let owner = owner.filter(|_| current_control());
    Some(owner)
}

/// Latest development dispatch phase, written only for a user-triggered insertion operation.
/// Callers pass static local capability descriptions, never draft text or native identities.
pub(crate) fn dispatch_status(phase: &str, reason: Option<&str>) {
    dispatch_status_with_focus(phase, reason, None);
}

pub(crate) fn dispatch_status_with_focus(
    phase: &str,
    reason: Option<&str>,
    opening_receiver_focus: Option<&'static str>,
) {
    #[cfg(feature = "native-development-hooks")]
    let enabled = requested() || super::official::insertion_requested();
    #[cfg(not(feature = "native-development-hooks"))]
    let enabled = requested();
    if !enabled {
        return;
    }
    if let Ok(dir) = embercord_core::data_directory() {
        let frame = mounted::frame_summary();
        let mut receipt = serde_json::json!({
            "schema":1, "phase":phase, "reason":reason,
            "retained_count":frame.map(|f|f.retained_count),
            "unknown_count":frame.map(|f|f.unknown_count),
            "retained_read_ok":frame.map(|f|f.retained_read_ok),
            "over_candidate_cap":frame.map(|f|f.over_candidate_cap),
        });
        if let Some(focus) = opening_receiver_focus {
            receipt["opening_receiver_focus"] = focus.into();
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&receipt) {
            let _ = std::fs::write(dir.join("composer-insertion-status.json"), bytes);
        }
    }
}

pub(crate) fn requested() -> bool {
    std::env::var_os(FLAG).is_some_and(|v| v == "1")
}
pub(crate) fn unavailable(phase: &'static str) {
    if let Ok(dir) = embercord_core::data_directory()
        && std::fs::create_dir_all(&dir).is_ok()
        && let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
            "schema":22, "non_inserting":!receiver::enabled(), "phase":phase,
            "secondary_projection_available":false,
            "creation_projection_available":false,
            "focus_association_available":false,
            "snapshots":[],
        }))
    {
        let _ = std::fs::write(dir.join("composer-observation-status.json"), bytes);
    }
}
/// Call only while the shared immutable startup scan is alive. No locator work at attachment.
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    row: RowMetadata,
    entities: ComposerFacts,
    insertion: Insertion,
    focus: (usize, usize, crate::focus_locators::FocusState),
    window_id: usize,
) -> Result<Prepared, String> {
    if !requested() {
        return Err("Composer observation was not explicitly requested".into());
    }
    let (secondary, secondary_error) = match secondary::prepare(scan, row, entities, insertion) {
        Ok(prepared) => (Some(prepared), None),
        Err(error) => (None, Some(error)),
    };
    let (creation, creation_error) = match creation::prepare(scan, row, entities, insertion) {
        Ok(prepared) => (Some(prepared), None),
        Err(error) => (None, Some(error)),
    };
    let mounted = mounted::prepare(
        scan,
        insertion.model_type,
        mounted::EntityOwnership {
            upgrade: entities.upgrade,
            weak_clone: entities.weak_clone,
            weak_drop: entities.weak_drop,
            strong_drop: entities.strong_drop,
        },
    )?;
    let focus_state = focus.2;
    let (focus, focus_error) =
        match crate::composer_focus::prepare(scan, insertion, mounted.render_metadata(), focus) {
            Ok(prepared) => (Some(prepared), None),
            Err(error) => (None, Some(error)),
        };
    let (focus_event, focus_event_error) = if focus.is_some() {
        match crate::composer_focus_event::prepare(scan, mounted.frame_metadata(), focus_state) {
            Ok(prepared) => (Some(prepared), None),
            Err(error) => (None, Some(error)),
        }
    } else {
        (
            None,
            Some("Normal input focus association unavailable".into()),
        )
    };
    let modal = crate::modal_presence::prepare(scan, entities, window_id);
    let (effects, effects_error) = match crate::modal_presence::layers_metadata(&modal)
        .ok_or_else(|| "Native effect observation needs local Layers metadata".to_owned())
        .and_then(|layers| crate::native_effects::prepare(scan, layers))
    {
        Ok(prepared) => (Some(prepared), None),
        Err(error) => (None, Some(error)),
    };
    Ok(Prepared {
        mounted,
        receiver: receiver::prepare(
            scan,
            row,
            entities,
            insertion,
            crate::modal_presence::window_metadata(&modal),
        )?,
        secondary,
        secondary_error,
        creation,
        creation_error,
        focus,
        focus_error,
        focus_event,
        focus_event_error,
        modal,
        effects,
        effects_error,
    })
}
fn write(records: &Records, phase: &str) {
    // One bounded latest-state file, rewritten only at activation/state changes/expiry.
    // No native IDs, addresses, text, titles, key codes or account data are serialized.
    if let Ok(dir) = embercord_core::data_directory()
        && std::fs::create_dir_all(&dir).is_ok()
        && let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
            "schema":22, "non_inserting":!receiver::enabled(), "phase":phase,
            "secondary_projection_available":STATE.get().is_some_and(|s|s.secondary.is_some()),
            "secondary_projection_error":STATE.get().and_then(|s|s.secondary_error.as_deref()),
            "creation_projection_available":STATE.get().is_some_and(|s|s.creation.is_some()),
            "creation_projection_error":STATE.get().and_then(|s|s.creation_error.as_deref()),
            "focus_association_available":STATE.get().is_some_and(|s|s.focus.is_some()),
            "focus_association_error":STATE.get().and_then(|s|s.focus_error.as_deref()),
            "modal_capabilities":STATE.get().map(|s|crate::modal_presence::capabilities(&s.modal)),
            "quiescent_prepared":STATE.get().is_some_and(|s|s.effects_prepared),
            "quiescent_preflight_error":STATE.get().and_then(|s|s.effects_error.as_deref()),
            "quiescent_attached":STATE.get().is_some_and(|s|s.effects_attached.load(Ordering::Acquire)),
            "quiescent_snapshots":records.quiescent,
            "quiescent_last_error":records.quiescent_error,
            "quiescent_attachment_error":records.effects_attachment_error,
            "timeout_seconds":TIMEOUT.as_secs(), "maximum_snapshots":LIMIT,
            "classification_counts_capped_at_two":true,
            "retained_model_capacity":mounted::RETAINED_MODEL_CAP,
            "insertion_model_capacity":mounted::INSERTION_MODEL_CAP,
            "chat_button_owned_capture_available":crate::composer_ui::observed_button_owned_capture_available(),
            "chat_container_input_available":crate::chat_container::available(),
            "shared_mouse_event_scope_available":crate::input_dispatch::available(),
            "native_focus_event_prepared":STATE.get().is_some_and(|s|s.focus_event_prepared),
            "native_focus_event_available":crate::composer_focus_event::available(),
            "native_focus_event_error":STATE.get().and_then(|s|s.focus_event_error.as_deref()),
            "descendant_hitboxes_available":crate::chat_hitbox::available(),
            "main_group_mouse_bump_producer":if crate::chat_container::available() { "chat_container" } else { "document_button" },
            "snapshots":records.snapshots,
            "retained_scan_bounds":{
                "node_bytes":mounted::RETAINED_NODE_BYTES,
                "action_bytes":mounted::RETAINED_ACTION_BYTES,
                "descriptor_count_cap":mounted::RETAINED_DESCRIPTOR_COUNT_CAP,
            },
        }))
    {
        let _ = std::fs::write(dir.join("composer-observation-status.json"), bytes);
    }
}
/// # Safety
/// Suspended pre-entry only, after dropping the shared scan. Existing shared message-action
/// and Workspace services must already be attached. Insertion additionally requires its separate
/// ordinary-only development opt-in; observation alone never publishes an insertion provider.
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    if !requested() {
        return Err("Composer observation opt-in is absent".into());
    }
    let Prepared {
        mounted,
        receiver,
        secondary,
        secondary_error,
        creation,
        creation_error,
        focus,
        focus_error,
        focus_event,
        focus_event_error,
        modal,
        effects,
        effects_error,
    } = prepared;
    STATE
        .set(State {
            started: Instant::now(),
            receiver,
            secondary,
            secondary_error,
            creation,
            creation_error,
            focus,
            focus_error,
            focus_event_prepared: focus_event.is_some(),
            focus_event_error,
            modal,
            effects_prepared: effects.is_some(),
            effects_error,
            effects_attached: AtomicBool::new(false),
            favorites_probe_started: AtomicBool::new(false),
            records: Mutex::new(Records {
                snapshots: Vec::new(),
                previous: None,
                cached_difference_recorded: false,
                closed: false,
                favorites: None,
                quiescent: Vec::new(),
                previous_quiescent: None,
                quiescent_error: None,
                previous_quiescent_error: None,
                effects_attachment_error: None,
            }),
        })
        .map_err(|_| "Composer observation already initialized")?;
    let result = unsafe {
        mounted::attach_prepared(
            image,
            mounted,
            demand,
            None,
            completed_frame,
            project_creation,
        )
    }
    .and_then(|()| {
        #[cfg(feature = "native-development-hooks")]
        if let Some(prepared) = focus_event {
            unsafe {
                crate::composer_focus_event::attach_prepared(
                    image,
                    prepared,
                    focus_event_enabled,
                    focus_event_owner,
                    commit_focus_event,
                )
            }?;
        }
        #[cfg(not(feature = "native-development-hooks"))]
        let _ = focus_event;
        if receiver::requested() {
            receiver::publish(receiver)
        } else {
            Ok(())
        }
    });
    let state = STATE.get().unwrap();
    if result.is_ok()
        && let Some(effects) = effects
    {
        match unsafe {
            crate::native_effects::attach(image, effects, collect_quiescent, publish_quiescent)
        } {
            Ok(()) => state.effects_attached.store(true, Ordering::Release),
            Err(error) => {
                state
                    .records
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .effects_attachment_error = Some(error);
            }
        }
    }
    let mut records = state
        .records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    records.closed = result.is_err();
    write(
        &records,
        if records.closed {
            "attach_failed"
        } else {
            "observing"
        },
    );
    result
}
/// Called only after the shared drain's normal outer completion. An empty owned vector denotes
/// unavailable coverage, never zero native Windows/modals. None means diagnostics are no longer
/// demanded. No record lock is held through native projection or guard destruction.
unsafe fn collect_quiescent(app: *mut c_void) -> Option<Vec<crate::modal_presence::Snapshot>> {
    if !observation_demand() {
        return None;
    }
    let state = STATE.get()?;
    if state
        .records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .quiescent
        .len()
        >= LIMIT
    {
        return None;
    }
    let (census, error) =
        match unsafe { crate::modal_presence::collect_quiescent(&state.modal, app) } {
            Ok(census) => (census, None),
            Err(error) => (Vec::new(), Some(error)),
        };
    state
        .records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .quiescent_error = error;
    Some(census)
}
fn publish_quiescent(owned: Vec<crate::modal_presence::Snapshot>) {
    let Some(state) = STATE.get() else {
        return;
    };
    let mut records = state
        .records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if records.closed
        || records.quiescent.len() >= LIMIT
        || (records.previous_quiescent.as_ref() == Some(&owned)
            && records.previous_quiescent_error == records.quiescent_error)
    {
        return;
    }
    let read_ok = !owned.is_empty();
    let active = owned
        .iter()
        .try_fold(0usize, |n, w| w.local.map(|l| n + l.active_bodies));
    let closing = owned
        .iter()
        .try_fold(0usize, |n, w| w.local.map(|l| n + l.closing_bodies));
    records.quiescent.push(serde_json::json!({
        "elapsed_ms":state.started.elapsed().as_millis(),
        "read_ok":read_ok,
        "window_count":read_ok.then_some(owned.len()),
        "active_modal_bodies":if read_ok { active } else { None },
        "closing_modal_bodies":if read_ok { closing } else { None },
        "source_global_modal_coverage":false,
        "windows":owned.iter().map(|w|serde_json::json!({
            "local_layers_present":w.local.map(|l|l.layers_present),
            "active_modal_bodies":w.local.map(|l|l.active_bodies),
            "closing_modal_bodies":w.local.map(|l|l.closing_bodies),
            "workspace_layers_owner_count":w.workspace_owner_count,
            "workspace_layers_match_root":w.workspace_owners_match,
            "pending_modal_opens":w.pending_count,
        })).collect::<Vec<_>>(),
    }));
    records.previous_quiescent = Some(owned);
    records.previous_quiescent_error = records.quiescent_error.clone();
    write(&records, "observing");
}
fn demand() -> bool {
    let demanded = receiver::demand() || observation_demand();
    if !demanded {
        receiver::clear_priority();
    }
    demanded
}
fn observation_demand() -> bool {
    let Some(state) = STATE.get() else {
        return false;
    };
    let mut records = state
        .records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if records.closed {
        return false;
    }
    if state.started.elapsed() >= TIMEOUT {
        records.closed = true;
        write(&records, "expired");
        return false;
    }
    true
}
unsafe fn completed_frame(
    window: *mut c_void,
    app: *mut c_void,
    creation: mounted::CreationContext,
) {
    let observing = observation_demand();
    // History consumes every demanded completed frame, even when the diagnostic summary is
    // unchanged or observation has closed while the explicit insertion adapter remains active.
    let projection = if observing || receiver::demand() {
        STATE.get().and_then(|state| unsafe {
            receiver::observe_main(&state.receiver, state.focus.as_ref(), window, app)
        })
    } else {
        receiver::clear_priority();
        None
    };
    // The focus receipt belongs to this exact completed activation. Apply it after history
    // observation and before diagnostics or delayed insertion resolve their current winner.
    unsafe { crate::composer_focus_event::finish_frame(window, app) };
    let secondary = if observing {
        unsafe { observe_secondary(window, app) }
    } else {
        SecondaryObservation::UNAVAILABLE
    };
    if projection.is_some() {
        unsafe { probe_favorites_once(window, app) };
    }
    if observing {
        let creation = unsafe { observe_creation(creation, window, app) };
        let modal =
            unsafe { crate::modal_presence::observe(&STATE.get().unwrap().modal, window, app) };
        unsafe { observe_frame(projection, secondary, creation, modal) };
    }
    unsafe { receiver::completed_frame(window, app) };
}
unsafe fn project_creation(window: *mut c_void, app: *mut c_void) -> mounted::CreationContext {
    if !observation_demand() {
        return Err(());
    }
    let Some(prepared) = STATE.get().and_then(|state| state.creation.as_ref()) else {
        return Err(());
    };
    unsafe { creation::project(prepared, window, app) }.map_err(|_| ())
}
unsafe fn observe_creation(
    creation: mounted::CreationContext,
    window: *mut c_void,
    app: *mut c_void,
) -> CreationObservation {
    match creation {
        Err(_) => CreationObservation::UNAVAILABLE,
        Ok(None) => CreationObservation {
            read_ok: true,
            present: Some(false),
            body_model_match: None,
            parent: None,
            focus: None,
        },
        Ok(Some(projection)) => CreationObservation {
            read_ok: true,
            present: Some(true),
            body_model_match: Some(mounted::matches_retained_model(projection.body.as_raw())),
            parent: projection.parent,
            focus: STATE
                .get()
                .and_then(|s| s.focus.as_ref())
                .and_then(|focus| unsafe {
                    crate::composer_focus::observe(focus, &projection.body, window, app).ok()
                }),
        },
    }
    // Independently owned parent/title/body references drop in this synchronous callback.
}
unsafe fn observe_secondary(window: *mut c_void, app: *mut c_void) -> SecondaryObservation {
    let Some(prepared) = STATE.get().and_then(|state| state.secondary.as_ref()) else {
        return SecondaryObservation::UNAVAILABLE;
    };
    match unsafe { secondary::project(prepared, window, app) } {
        Err(_) => SecondaryObservation::UNAVAILABLE,
        Ok(None) => SecondaryObservation {
            read_ok: true,
            present: Some(false),
            main_model_match: None,
            inline_present: None,
            inline_model_match: None,
        },
        Ok(Some(projection)) => SecondaryObservation {
            read_ok: true,
            present: Some(true),
            main_model_match: Some(mounted::matches_retained_model(projection.model.as_raw())),
            inline_present: Some(projection.inline.is_some()),
            inline_model_match: Some(
                projection
                    .inline
                    .as_ref()
                    .is_some_and(|inline| mounted::matches_retained_model(inline.as_raw())),
            ),
        },
    }
    // The owned projection is dropped here; only finite capability scalars leave this callback.
}
unsafe fn probe_favorites_once(window: *mut c_void, app: *mut c_void) {
    let Some(state) = STATE.get() else { return };
    // Claim before native calls so reentry cannot repeat them. No mutex spans a native read.
    if state.favorites_probe_started.swap(true, Ordering::AcqRel) {
        return;
    }
    let remembered_read_ok =
        unsafe { crate::composer_service::favorite_remembered(window, app) }.is_ok();
    let rows =
        unsafe { crate::composer_service::favorite_channels(window, app) }.map(|rows| rows.len());
    let result = FavoritesObservation {
        remembered_read_ok,
        channels_read_ok: rows.is_ok(),
        rows: rows.ok(),
    };
    state
        .records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .favorites = Some(result);
}
unsafe fn observe_frame(
    projection: Option<receiver::MainObservation>,
    secondary: SecondaryObservation,
    creation: CreationObservation,
    modal: crate::modal_presence::Snapshot,
) {
    let Some(state) = STATE.get() else { return };
    let Some(frame) = mounted::frame_summary() else {
        return;
    };
    let mut records = state
        .records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if records.closed {
        return;
    }
    let descendant = crate::chat_hitbox::snapshot();
    let snapshot = Snapshot {
        button_bubble_down_count: crate::composer_ui::observed_button_down_count(),
        button_owner_counts: crate::composer_ui::observed_button_owner_counts(),
        container_input_counts: crate::chat_container::observed_input_counts(),
        container_delivery_counts: crate::chat_container::observed_delivery_counts(),
        event_receipt_counts: crate::input_dispatch::observed_receipt_counts(),
        focus_event_counts: crate::composer_focus_event::counts(),
        descendant_input_counts: descendant.input_counts,
        descendant_focus_accepted: descendant.focus_accepted,
        descendant_focus_stage: descendant.focus_stage,
        descendant_draw_evidence: descendant.evidence,
        descendant_refusal: descendant.refusal,
        root_capture_counts: crate::input_dispatch::captured_root_counts(),
        frame,
        projection,
        secondary,
        creation,
        favorites: records.favorites,
        modal,
    };
    let membership_changed = records.previous.is_none_or(|previous| {
        previous.frame.retained_count != frame.retained_count
            || previous.frame.ordinary_count != frame.ordinary_count
            || previous.frame.field_family_count != frame.field_family_count
            || previous.frame.known_search_count != frame.known_search_count
            || previous.frame.owned_native_field_count != frame.owned_native_field_count
            || previous.frame.creation_title_field_count != frame.creation_title_field_count
            || previous.frame.creation_body_count != frame.creation_body_count
            || previous.frame.unknown_count != frame.unknown_count
            || previous.frame.over_candidate_cap != frame.over_candidate_cap
            || previous.frame.source_observer_ready != frame.source_observer_ready
            || previous.frame.domain_models != frame.domain_models
            || previous.frame.domain_models_truncated != frame.domain_models_truncated
            || previous.frame.retained_read_ok != frame.retained_read_ok
            || previous.frame.retained_failure != frame.retained_failure
            || previous.frame.retained_failure_detail != frame.retained_failure_detail
            || previous.frame.ambiguous != frame.ambiguous
            || previous.projection != snapshot.projection
            || previous.secondary != snapshot.secondary
            || previous.creation != snapshot.creation
            || previous.modal != snapshot.modal
            || previous.favorites != snapshot.favorites
            || previous.button_bubble_down_count != snapshot.button_bubble_down_count
            || previous.button_owner_counts != snapshot.button_owner_counts
            || previous.container_input_counts != snapshot.container_input_counts
            || previous.container_delivery_counts != snapshot.container_delivery_counts
            || previous.event_receipt_counts != snapshot.event_receipt_counts
            || previous.focus_event_counts != snapshot.focus_event_counts
            || previous.descendant_input_counts != snapshot.descendant_input_counts
            || previous.descendant_focus_accepted != snapshot.descendant_focus_accepted
            || previous.descendant_focus_stage != snapshot.descendant_focus_stage
            || previous.root_capture_counts != snapshot.root_capture_counts
    });
    if membership_changed {
        records.cached_difference_recorded = false;
    }
    // Ordinary animated redraw can alternate cached and fresh renders repeatedly. Save only
    // the first census difference for each stable membership state, so it cannot use the limit
    // records before the actual mount/removal workflow.
    let first_cached_difference =
        frame.render_census_differed && !records.cached_difference_recorded;
    if !membership_changed && !first_cached_difference {
        return;
    }
    records.cached_difference_recorded |= frame.render_census_differed;
    records.previous = Some(snapshot);
    let mut entry = serde_json::json!({
        "elapsed_ms":state.started.elapsed().as_millis(),
        "retained_count":frame.retained_count, "retained_read_ok":frame.retained_read_ok,
        "retained_scan_micros":frame.retained_scan_micros,
        "retained_failure":frame.retained_failure,
        "retained_failure_detail":frame.retained_failure_detail,
        "retained_node_length":frame.retained_node_length,
        "retained_node_capacity":frame.retained_node_capacity,
        "retained_failed_vector_length":frame.retained_failed_vector_length,
        "retained_failed_vector_capacity":frame.retained_failed_vector_capacity,
        "retained_nodes":frame.retained_nodes, "retained_actions":frame.retained_actions,
        "retained_type_matches":frame.retained_type_matches,
        "retained_listener_matches":frame.retained_listener_matches,
        "retained_capture_matches":frame.retained_capture_matches,
        "source_observer_ready":frame.source_observer_ready,
        "ordinary_count":frame.ordinary_count,"field_family_count":frame.field_family_count,
        "known_search_count":frame.known_search_count,"owned_native_field_count":frame.owned_native_field_count,"unknown_count":frame.unknown_count,
        "creation_title_field_count":frame.creation_title_field_count,
        "creation_body_count":frame.creation_body_count,
        "over_candidate_cap":frame.over_candidate_cap,
        "model_callback_evidence":frame.domain_models.iter().flatten().map(|e|serde_json::json!({
            "class":match e.class {super::Evidence::ProvedOrdinary=>"ordinary",super::Evidence::NativeField=>"native_field",super::Evidence::KnownSearch=>"known_search",super::Evidence::OwnedNativeField=>"owned_native_field",super::Evidence::CreationTitleField=>"creation_title_field",super::Evidence::CreationBody=>"creation_body",super::Evidence::Unknown=>"unknown"},
            "observer_healthy":e.healthy,
            "active_callback_indices":(0..32).filter(|&i|e.callback_bits&(1u32<<i)!=0).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "model_callback_evidence_truncated":frame.domain_models_truncated,
        "ambiguous":frame.ambiguous, "main_projection_read_ok":snapshot.projection.is_some(),
        "main_model_match":snapshot.projection.map(|p|p.main_model_match),
        "canonical_probe_ok":snapshot.projection.and_then(|p|p.canonical_probe_ok),
        "canonical_probe_rows":snapshot.projection.and_then(|p|p.canonical_probe_rows),
        "inline_present":snapshot.projection.map(|p|p.inline_present),
        "inline_model_match":snapshot.projection.map(|p|p.inline_model_match),
        "exact_inline_pair":snapshot.projection.map(|p|p.exact_inline_pair),
        "source_priority_winner":snapshot.projection.and_then(|p|p.source_priority_winner),
        "main_disabled":snapshot.projection.map(|p|p.main_disabled),
        "main_focus_key_match":snapshot.projection.and_then(|p|p.main_focus.map(|f|f.current_key_match)),
        "inline_focus_key_match":snapshot.projection.and_then(|p|p.inline_focus.map(|f|f.current_key_match)),
        "render_count":frame.render_count, "render_read_ok":frame.render_read_ok,
        "render_census_differed":frame.render_census_differed,
    });
    entry["chat_button_primary_bubble_down_count"] = snapshot.button_bubble_down_count.into();
    entry["chat_button_current_owner_matched_count"] = snapshot.button_owner_counts[0].into();
    entry["chat_button_current_owner_refused_count"] = snapshot.button_owner_counts[1].into();
    entry["chat_button_main_group_bump_accepted_count"] = snapshot.button_owner_counts[2].into();
    entry["chat_container_primary_bubble_down_count"] = snapshot.container_input_counts[0].into();
    entry["chat_container_current_owner_matched_count"] = snapshot.container_input_counts[1].into();
    entry["chat_container_current_owner_refused_count"] = snapshot.container_input_counts[2].into();
    entry["chat_container_main_group_bump_accepted_count"] =
        snapshot.container_input_counts[3].into();
    entry["chat_container_callback_entry_count"] = snapshot.container_delivery_counts[0].into();
    entry["chat_container_primary_bubble_before_hover_count"] =
        snapshot.container_delivery_counts[1].into();
    entry["chat_container_hover_pass_count"] = snapshot.container_delivery_counts[2].into();
    entry["chat_container_hover_refused_count"] = snapshot.container_delivery_counts[3].into();
    entry["owned_child_receipt_report_accepted_count"] = snapshot.event_receipt_counts[0].into();
    entry["owned_child_receipt_report_refused_count"] = snapshot.event_receipt_counts[1].into();
    entry["root_group_event_consume_accepted_count"] = snapshot.event_receipt_counts[2].into();
    entry["root_group_event_consume_refused_count"] = snapshot.event_receipt_counts[3].into();
    entry["native_focus_dispatch_count"] = snapshot
        .focus_event_counts
        .actual_focus_dispatch_observed
        .into();
    entry["native_normal_focus_queued_count"] =
        snapshot.focus_event_counts.owned_main_receipt_queued.into();
    entry["native_normal_focus_commit_count"] = snapshot.focus_event_counts.accepted_commit.into();
    entry["native_focus_refused_count"] = snapshot.focus_event_counts.bounded_refusal.into();
    entry["native_descendant_hover_accepted_count"] = snapshot.descendant_input_counts[0].into();
    entry["native_descendant_focus_membership_accepted_count"] =
        snapshot.descendant_focus_accepted.into();
    entry["native_descendant_focus_refusal_stage"] = snapshot.descendant_focus_stage.into();
    entry["native_descendant_hover_refused_count"] = snapshot.descendant_input_counts[1].into();
    // Draw evidence is sampled with normal snapshots; it never triggers a per-frame record.
    entry["native_descendant_draw_evidence"] = serde_json::json!({
        "current_mask": snapshot.descendant_draw_evidence[0],
        "previous_completed_mask": snapshot.descendant_draw_evidence[1],
    });
    entry["native_root_capture_queued_count"] = snapshot.root_capture_counts[0].into();
    entry["native_descendant_first_refusal"] = serde_json::json!({
        "current_line":snapshot.descendant_refusal[0],
        "previous_completed_line":snapshot.descendant_refusal[1],
        "current_owned_barrier_reason":snapshot.descendant_refusal[2],
        "previous_completed_owned_barrier_reason":snapshot.descendant_refusal[3],
        "current_gate_mask":snapshot.descendant_refusal[4],
        "previous_completed_gate_mask":snapshot.descendant_refusal[5],
        "last_input_stage":snapshot.descendant_refusal[6],
        "last_input_poison_line":snapshot.descendant_refusal[7],
    });
    entry["native_root_capture_tail_attempted_count"] = snapshot.root_capture_counts[1].into();
    entry["native_root_capture_tail_committed_count"] = snapshot.root_capture_counts[2].into();
    let capabilities = serde_json::json!({
        "native_local_layers_read_ok":snapshot.modal.local.is_some(),
        "native_local_layers_present":snapshot.modal.local.map(|m|m.layers_present),
        "native_local_active_modal_bodies":snapshot.modal.local.map(|m|m.active_bodies),
        "native_local_closing_modal_bodies":snapshot.modal.local.map(|m|m.closing_bodies),
        "native_registered_windows":snapshot.modal.window.map(|w|match w {crate::window_scope::Snapshot::SoleCurrent=>1,crate::window_scope::Snapshot::AdditionalRegisteredWindows{count}=>count}),
        "native_workspace_layers_read_ok":snapshot.modal.workspace_read_ok,
        "native_workspace_layers_owner_count":snapshot.modal.workspace_owner_count,
        "native_workspace_layers_match_root":snapshot.modal.workspace_owners_match,
        "native_pending_modal_opens":snapshot.modal.pending_count,
        "creation_projection_read_ok":snapshot.creation.read_ok,
        "creation_present":snapshot.creation.present,
        "creation_body_model_match":snapshot.creation.body_model_match,
        "creation_parent_read_ok":snapshot.creation.parent.is_some(),
        "creation_parent_ordinary":snapshot.creation.parent.map(|p|p.ordinary_parent),
        "creation_parent_guild_matches":snapshot.creation.parent.map(|p|p.guild_matches),
        "creation_parent_authenticated":snapshot.creation.parent.map(|p|p.authenticated),
        "creation_parent_pending":snapshot.creation.parent.and_then(|p|p.pending_member),
        "creation_can_create_public":snapshot.creation.parent.map(|p|p.can_create_public),
        "creation_can_create_private":snapshot.creation.parent.map(|p|p.can_create_private),
        "creation_source_disabled":snapshot.creation.parent.and_then(|p|p.source_disabled),
        "creation_body_focus_key_match":snapshot.creation.focus.map(|f|f.current_key_match),
        "creation_window_focus_enabled":snapshot.creation.focus.map(|f|f.window_enabled),
        "secondary_projection_read_ok":snapshot.secondary.read_ok,
        "secondary_present":snapshot.secondary.present,
        "secondary_main_model_match":snapshot.secondary.main_model_match,
        "secondary_inline_present":snapshot.secondary.inline_present,
        "secondary_inline_model_match":snapshot.secondary.inline_model_match,
        "favorites_remembered_probe_ok":snapshot.favorites.map(|p|p.remembered_read_ok),
        "favorites_channels_probe_ok":snapshot.favorites.map(|p|p.channels_read_ok),
        "favorites_channels_probe_rows":snapshot.favorites.and_then(|p|p.rows),
    });
    if let (Some(entry), serde_json::Value::Object(capabilities)) =
        (entry.as_object_mut(), capabilities)
    {
        entry.extend(capabilities);
    }
    records.snapshots.push(entry);
    records.closed = records.snapshots.len() >= LIMIT;
    write(
        &records,
        if records.closed {
            "snapshot_limit"
        } else {
            "observing"
        },
    );
}
