//! Actual RichText Element render scope. This is not a subscriber-priority or receiver classifier.
use serde::{Deserialize, Serialize};
use super::NativeWeak;
use crate::{
    composer_lifecycle_locators::{self, DrawFrame, MountedRender},
    native_entities::{Downgrade, OwnedStrong, RawEntity},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, pattern::Pattern, x86};
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
#[path = "composer_frame.rs"]
pub(crate) mod frame;
#[path = "composer_retained.rs"]
mod retained;
pub(crate) const RETAINED_NODE_BYTES: usize = retained::NODE_BYTES;
pub(crate) const RETAINED_ACTION_BYTES: usize = retained::ACTION_BYTES;
pub(crate) const RETAINED_DESCRIPTOR_COUNT_CAP: usize = retained::DESCRIPTOR_COUNT_CAP;
pub(crate) const RETAINED_MODEL_CAP: usize = retained::OWNED_MODEL_CAP;
pub(crate) const INSERTION_MODEL_CAP: usize = retained::INSERTION_MODEL_CAP;

type Render = unsafe extern "C" fn(*mut u8, *mut u8, *mut c_void, *mut c_void) -> *mut u8;
pub(crate) type Demand = fn() -> bool;
pub(crate) type CompletedDemand = unsafe fn(*mut c_void, *mut c_void) -> bool;
pub(crate) type CreationContext = Result<Option<crate::composer_thread_creation::Projection>, ()>;
pub(crate) type ProjectCreation = unsafe fn(*mut c_void, *mut c_void) -> CreationContext;
pub(crate) type Mounted = unsafe fn(*mut c_void, *mut c_void, CreationContext);
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntityOwnership {
    pub upgrade: usize,
    pub weak_clone: usize,
    pub weak_drop: usize,
    pub strong_drop: usize,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    render: MountedRender,
    entities: EntityOwnership,
    frame: DrawFrame,
    retained: composer_lifecycle_locators::retained::Retained,
}
impl Prepared {
    pub(crate) fn render_metadata(&self) -> MountedRender {
        self.render
    }
    pub(crate) fn frame_metadata(&self) -> DrawFrame {
        self.frame
    }
}
struct State {
    render: MountedRender,
    entities: EntityOwnership,
    original: Render,
    demand: Demand,
    completed_demand: Option<CompletedDemand>,
    mounted: Mounted,
    creation: ProjectCreation,
    retained: composer_lifecycle_locators::retained::Retained,
}
static STATE: OnceLock<State> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);
thread_local! {static CURRENT:Cell<*const RawEntity>=const {Cell::new(std::ptr::null())};}
thread_local! {
    static MEMBERS:RefCell<Vec<NativeWeak>>=const{RefCell::new(Vec::new())};
    static AMBIGUOUS:Cell<bool>=const{Cell::new(false)};
    static COMPLETED:Cell<bool>=const{Cell::new(false)};
    static RENDER_READ_OK:Cell<bool>=const{Cell::new(true)};
    static SUMMARY:Cell<Option<FrameSummary>>=const{Cell::new(None)};
}
/// Capability-only counters; no native identity/address/text may be added to this snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FrameSummary {
    pub retained_scan_micros: u64,
    /// Bounded at two: two means at least two distinct models and therefore ambiguity.
    pub retained_count: usize,
    pub retained_read_ok: bool,
    pub retained_failure: Option<&'static str>,
    pub retained_failure_detail: Option<&'static str>,
    pub retained_node_length: Option<usize>,
    pub retained_node_capacity: Option<usize>,
    pub retained_failed_vector_length: Option<usize>,
    pub retained_failed_vector_capacity: Option<usize>,
    pub retained_nodes: usize,
    pub retained_actions: usize,
    pub retained_type_matches: usize,
    pub retained_listener_matches: usize,
    pub retained_capture_matches: usize,
    pub source_observer_ready: bool,
    pub ordinary_count: usize,
    pub field_family_count: usize,
    pub known_search_count: usize,
    #[cfg(feature = "native-development-hooks")]
    pub header_candidate_count: Option<usize>,
    pub owned_native_field_count: usize,
    pub creation_title_field_count: usize,
    pub creation_body_count: usize,
    pub unknown_count: usize,
    pub over_candidate_cap: bool,
    pub domain_models: [Option<crate::composer_lifecycle::ModelEvidence>; 8],
    pub domain_models_truncated: bool,
    pub ambiguous: bool,
    pub render_count: usize,
    pub render_read_ok: bool,
    pub render_census_differed: bool,
}
fn clear_frame() {
    CURRENT.set(std::ptr::null());
    MEMBERS.with(|m| m.borrow_mut().clear());
    AMBIGUOUS.set(false);
    COMPLETED.set(false);
    RENDER_READ_OK.set(true);
    SUMMARY.set(None);
}
pub(crate) fn frame_summary() -> Option<FrameSummary> {
    SUMMARY.get()
}
pub(crate) fn matches_retained_model(model: &RawEntity) -> bool {
    if !COMPLETED.get() {
        return false;
    }
    MEMBERS.with(|members| {
        members
            .borrow()
            .iter()
            .any(|m| m.raw.lo == model.lo && m.raw.hi == model.hi && m.raw.rest == model.rest)
    })
}
/// Current owned title/body witnesses lend their Weak identities to the existing callback
/// classifier. The receipt contains only finite evidence from this completed draw.
#[cfg(feature = "native-development-hooks")]
pub(super) fn creation_evidence(title: &RawEntity, body: &RawEntity) -> [bool; 3] {
    use super::{Evidence, model_evidence_with_creation};
    let Some(summary) = SUMMARY.get() else {
        return [false; 3];
    };
    if !COMPLETED.get()
        || !summary.retained_read_ok
        || !summary.source_observer_ready
        || summary.domain_models_truncated
    {
        return [false; 3];
    }
    let (main, titles, bodies) = MEMBERS.with_borrow(|members| {
        let mut main = 0;
        let mut titles = 0;
        let mut bodies = 0;
        for member in members {
            match model_evidence_with_creation(&member.raw, Some(title), Some(body)).class {
                Evidence::ProvedOrdinary => main += 1,
                Evidence::CreationTitleField => titles += 1,
                Evidence::CreationBody => bodies += 1,
                _ => {}
            }
        }
        (main, titles, bodies)
    });
    [
        titles == 1,
        bodies == 1,
        summary.retained_count == 3 && main == 1 && titles == 1 && bodies == 1,
    ]
}
/// Retained membership plus positive ordinary factory evidence. Does not select order.
pub(crate) fn matches_proved_ordinary(model: &RawEntity) -> bool {
    matches_retained_model(model)
        && crate::composer_lifecycle::evidence(model)
            == crate::composer_lifecycle::Evidence::ProvedOrdinary
}
/// Exact current main/inline membership only; this proves neither priority nor selection.
pub(crate) fn matches_exact_ordinary_pair(main: &RawEntity, inline: &RawEntity) -> bool {
    let Some(summary) = SUMMARY.get() else {
        return false;
    };
    summary.retained_read_ok
        && summary.source_observer_ready
        && summary.unknown_count == 0
        && !summary.over_candidate_cap
        && summary.retained_count == 2
        && summary.ordinary_count == 2
        && !(main.lo == inline.lo && main.hi == inline.hi && main.rest == inline.rest)
        && matches_proved_ordinary(main)
        && matches_proved_ordinary(inline)
}
pub(crate) fn current_frame(window: *mut c_void, app: *mut c_void) -> Option<u64> {
    frame::current(window, app)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn observation_epoch() -> Option<u64> {
    frame::observation_epoch()
}
pub(crate) fn ambiguous() -> bool {
    AMBIGUOUS.get()
}
pub(crate) fn completed() -> bool {
    COMPLETED.get()
}
struct Scope(*const RawEntity);
impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|value| value.set(self.0));
    }
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    model_type: [u64; 2],
    entities: EntityOwnership,
) -> Result<Prepared, String> {
    let render = composer_lifecycle_locators::locate_mounted_render(scan, model_type)?;
    let frame = composer_lifecycle_locators::locate_draw_frame(scan)?;
    Ok(Prepared {
        render,
        entities,
        frame,
        retained: composer_lifecycle_locators::retained::locate(
            scan,
            render,
            frame,
            entities.weak_clone,
            entities.weak_drop,
        )?,
    })
}
/// Attach only during suspended pre-entry startup after releasing the shared index. No insertion
/// provider is published here. `mounted` runs at native draw return. A current model exists only
/// if the completed retained tree contains exactly one distinct RTE model; every native/UI borrow
/// stays scoped. Render observations are diagnostic and do not establish absence of cached inputs.
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
    demand: Demand,
    completed_demand: Option<CompletedDemand>,
    mounted: Mounted,
    creation: ProjectCreation,
) -> Result<(), String> {
    if STATE.get().is_some() {
        return Err("Native mounted RichText observer already attached".into());
    }
    // SAFETY: host execution is suspended until the trampoline and immutable state are published.
    let original = unsafe {
        image.hook_entry(
            prepared.render.render,
            Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 B8 ?? ?? ?? ??"),
            17,
            rendered as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    let frame = prepared.frame;
    STATE
        .set(State {
            render: prepared.render,
            entities: prepared.entities,
            original: unsafe { std::mem::transmute::<usize, Render>(original) },
            demand,
            completed_demand,
            mounted,
            creation,
            retained: prepared.retained,
        })
        .map_err(|_| String::from("Native mounted RichText observer already attached"))?;
    unsafe { frame::attach(image, frame, finish_frame) }?;
    READY.store(true, Ordering::Release);
    Ok(())
}
pub(crate) fn available() -> bool {
    READY.load(Ordering::Acquire)
}
pub(crate) fn current_available() -> bool {
    CURRENT.with(|value| !value.get().is_null())
}
/// Borrow only within the current completed native draw callback. No raw Entity, App or Window is
/// retained by this service, and no reference to this guard can escape the higher-ranked closure.
pub(crate) fn with_current_model<R>(read: impl for<'a> FnOnce(&'a RawEntity) -> R) -> Option<R> {
    CURRENT.with(|value| {
        let pointer = value.get();
        if pointer.is_null() {
            None
        } else {
            // SAFETY: Scope is installed only while its owned strong model guard remains alive.
            Some(read(unsafe { &*pointer }))
        }
    })
}

/// Upgrade an exact ordinary member of this completed draw. The owner's native leases and member
/// registry borrow end before the operation on the independently retained RichText model.
pub(super) fn with_retained_ordinary_model<R>(
    expected: &RawEntity,
    read: impl for<'a> FnOnce(&'a RawEntity) -> R,
) -> Option<R> {
    with_ordinary_owner(expected, |model| read(model.as_raw()))
}

pub(super) fn with_ordinary_owner<R>(
    expected: &RawEntity,
    read: impl for<'a> FnOnce(&'a OwnedStrong) -> R,
) -> Option<R> {
    if !matches_proved_ordinary(expected) {
        return None;
    }
    let model = retain_model(expected)?;
    (model.as_raw() == expected).then(|| read(&model))
}

fn retain_model(expected: &RawEntity) -> Option<OwnedStrong> {
    let state = STATE.get()?;
    if !matches_retained_model(expected) {
        return None;
    }
    MEMBERS.with(|members| {
        let members = members.borrow();
        let member = members.iter().find(|member| member.raw == *expected)?;
        // The native WeakEntity remains owned by this completed draw during the upgrade.
        unsafe {
            OwnedStrong::upgrade(
                (&raw const member.raw).cast(),
                std::mem::transmute(state.entities.upgrade),
                std::mem::transmute(state.entities.strong_drop),
            )
        }
    })
}

/// Check the genuine native focus endpoint against the three independently classified
/// current models. The compare-only copies never leave this completed draw.
#[cfg(feature = "native-development-hooks")]
pub(super) fn focused_creation_model(
    title: &RawEntity,
    body: &RawEntity,
    focused: impl Fn(&OwnedStrong) -> bool,
) -> Option<super::Evidence> {
    let models = creation_receivers(title, body)?;
    let mut matched = models.into_iter().filter_map(|(identity, class)| {
        let model = retain_model(&identity)?;
        (model.as_raw() == &identity && focused(&model)).then_some(class)
    });
    let class = matched.next()?;
    matched.next().is_none().then_some(class)
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn creation_receivers(
    title: &RawEntity,
    body: &RawEntity,
) -> Option<[(RawEntity, super::Evidence); 3]> {
    use super::model_evidence_with_creation;
    if !creation_evidence(title, body)[2] {
        return None;
    }
    MEMBERS.with_borrow(|members| {
        let [first, second, third] = members.as_slice() else {
            return None;
        };
        Some([first.raw, second.raw, third.raw].map(|model| {
            (
                model,
                model_evidence_with_creation(&model, Some(title), Some(body)).class,
            )
        }))
    })
}
unsafe fn capture(state: &State, props: *mut u8) -> Option<NativeWeak> {
    let address = (props as usize).checked_add(state.render.model_offset)?;
    let bytes = x86::read_memory(address, size_of::<RawEntity>())?;
    if bytes.len() != size_of::<RawEntity>() {
        return None;
    }
    let borrowed = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<RawEntity>()) };
    if borrowed.lo == 0 || borrowed.rest[0] == 0 || borrowed.rest[1..] != state.render.model_type {
        return None;
    }
    let mut raw = RawEntity::default();
    let clone: Downgrade = unsafe { std::mem::transmute(state.entities.weak_clone) };
    unsafe { clone(&raw mut raw, &borrowed) };
    Some(NativeWeak {
        raw,
        drop: unsafe { std::mem::transmute(state.entities.weak_drop) },
    })
}
unsafe extern "C" fn rendered(
    out: *mut u8,
    props: *mut u8,
    window: *mut c_void,
    app: *mut c_void,
) -> *mut u8 {
    let Some(state) = STATE.get() else { return out };
    let observing = (state.demand)() && frame::current(window, app).is_some();
    let retained = std::panic::catch_unwind(|| {
        if !observing || props.is_null() {
            return None;
        }
        // Capture before the render-once consumes its owned properties. No mutable model borrow.
        unsafe { capture(state, props) }
    })
    .ok()
    .flatten();
    if observing && retained.is_none() {
        RENDER_READ_OK.set(false);
        AMBIGUOUS.set(true);
    }
    // SAFETY: exact original four arguments and original returned pointer are forwarded unchanged.
    let result = unsafe { (state.original)(out, props, window, app) };
    if let Some(retained) = retained {
        if crate::composer_lifecycle::evidence(&retained.raw).is_known_ineligible() {
            return result;
        }
        MEMBERS.with(|members| {
            let Ok(mut members) = members.try_borrow_mut() else {
                RENDER_READ_OK.set(false);
                AMBIGUOUS.set(true);
                return;
            };
            if members.iter().any(|m| {
                m.raw.lo == retained.raw.lo
                    && m.raw.hi == retained.raw.hi
                    && m.raw.rest == retained.raw.rest
            }) {
                return;
            }
            if !members.is_empty() {
                AMBIGUOUS.set(true);
            }
            // More than one distinct model is already unsupported; keep ownership bounded.
            if members.len() < 2 {
                members.push(retained);
            }
        });
    }
    result
}
unsafe fn finish_frame(window: *mut c_void, app: *mut c_void) {
    let Some(state) = STATE.get() else { return };
    if !(state.demand)()
        && !state
            .completed_demand
            .is_some_and(|demand| unsafe { demand(window, app) })
    {
        return;
    }
    let epoch = frame::current(window, app);
    // Owned current title/body references remain on this stack only. Projection ends its native
    // map/Workspace scopes before retained scanning; no stale title identity is cached globally.
    let creation = unsafe { (state.creation)(window, app) };
    if epoch.is_none() || frame::current(window, app) != epoch {
        return;
    }
    COMPLETED.set(true);
    // Cached native views replay their listener nodes without invoking their render-once
    // closure. Replace the diagnostic render census with the completed retained tree.
    MEMBERS.with(|members| {
        let read = unsafe {
            retained::collect(
                state.retained,
                state.entities,
                state.render.model_type,
                window,
                creation
                    .as_ref()
                    .ok()
                    .and_then(|p| p.as_ref())
                    .map(|p| p.title_weak()),
                creation
                    .as_ref()
                    .ok()
                    .and_then(|p| p.as_ref())
                    .map(|p| p.body_weak()),
            )
        };
        let retained_failure = read.members.as_ref().err().map(|failure| failure.label());
        let retained_failure_detail = read
            .members
            .as_ref()
            .err()
            .and_then(|failure| failure.detail());
        let captured = read.members.ok();
        let rendered = members.borrow();
        let render_count = rendered.len();
        let differed = captured.as_ref().is_none_or(|captured| {
            captured.len() != rendered.len()
                || captured.iter().any(|a| {
                    !rendered.iter().any(|b| {
                        a.raw.lo == b.raw.lo && a.raw.hi == b.raw.hi && a.raw.rest == b.raw.rest
                    })
                })
        });
        let summary = FrameSummary {
            retained_scan_micros: read.counts.scan_micros,
            retained_count: captured.as_ref().map_or(0, Vec::len),
            retained_read_ok: captured.is_some(),
            retained_failure,
            retained_failure_detail,
            retained_node_length: read.counts.node_length,
            retained_node_capacity: read.counts.node_capacity,
            retained_failed_vector_length: read.counts.failed_vector_length,
            retained_failed_vector_capacity: read.counts.failed_vector_capacity,
            retained_nodes: read.counts.nodes,
            retained_actions: read.counts.actions,
            retained_type_matches: read.counts.type_matches,
            retained_listener_matches: read.counts.listener_matches,
            retained_capture_matches: read.counts.capture_matches,
            source_observer_ready: crate::composer_lifecycle::classification_ready(),
            ordinary_count: read.counts.ordinary,
            field_family_count: read.counts.field_family,
            known_search_count: read.counts.known_search,
            #[cfg(feature = "native-development-hooks")]
            header_candidate_count: read.header.and_then(|(weak, scanned)| {
                if captured.is_none()
                    || frame::current(window, app) != epoch
                    || !crate::better_search::can_read_header()
                    || !super::matches_app_model(app, &weak)
                {
                    return None;
                }
                // The completed tree still owns this header WeakEntity. Keep
                // its synchronous lease separate from the chat receiver list.
                let owned = unsafe {
                    OwnedStrong::upgrade(
                        (&raw const weak).cast(),
                        std::mem::transmute(state.entities.upgrade),
                        std::mem::transmute(state.entities.strong_drop),
                    )
                }?;
                if owned.as_raw() != &weak {
                    return None;
                }
                unsafe { crate::better_search::retained_candidates(window, app, &owned, scanned) }
                    .map(|items| items.len())
            }),
            owned_native_field_count: read.counts.owned_native_field,
            creation_title_field_count: read.counts.creation_title_field,
            creation_body_count: read.counts.creation_body,
            unknown_count: read.counts.unknown,
            over_candidate_cap: read.counts.over_candidate_cap,
            domain_models: read.counts.domain_models,
            domain_models_truncated: read.counts.domain_models_truncated,
            ambiguous: read.counts.unknown != 0 || captured.as_ref().is_none_or(|m| m.len() > 1),
            render_count,
            render_read_ok: RENDER_READ_OK.get(),
            render_census_differed: differed,
        };
        drop(rendered);
        SUMMARY.set(Some(summary));
        match captured {
            Some(captured) => {
                AMBIGUOUS.set(summary.ambiguous);
                *members.borrow_mut() = captured;
            }
            None => {
                members.borrow_mut().clear();
                AMBIGUOUS.set(true);
            }
        }
    });
    let model = if !AMBIGUOUS.get() {
        MEMBERS.with(|members| {
            let members = members.borrow();
            let member = members.first()?;
            unsafe {
                OwnedStrong::upgrade(
                    (&raw const member.raw).cast(),
                    std::mem::transmute(state.entities.upgrade),
                    std::mem::transmute(state.entities.strong_drop),
                )
            }
        })
    } else {
        None
    };
    let previous = CURRENT.replace(
        model
            .as_ref()
            .map_or(std::ptr::null(), |model| model.as_raw()),
    );
    let _scope = Scope(previous);
    // The complete draw has ended, so later sibling inputs cannot silently change membership.
    unsafe { (state.mounted)(window, app, creation) };
}
