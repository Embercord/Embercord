//! Bounded development observations of the official composer receiver.
use serde::{Deserialize, Serialize};
use super::{NativeWeak, mounted};
use crate::{
    native_entities::{Downgrade, RawEntity, WeakDrop},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{
    cell::Cell,
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[path = "composer_official_thread_sidebar.rs"]
mod sidebar;

const FLAG: &str = "EMBERCORD_OFFICIAL_COMPOSER_RECEIVER_OBSERVATION";
const THREAD_BODY_FLAG: &str = "EMBERCORD_OFFICIAL_THREAD_BODY_OBSERVATION";
const THREAD_FOCUS_FLAG: &str = "EMBERCORD_OFFICIAL_THREAD_FOCUS_OBSERVATION";
const TIMEOUT: Duration = Duration::from_secs(180);
const MAX_SNAPSHOTS: usize = 12;

static PROBE: OnceLock<(Instant, [u64; 2])> = OnceLock::new();
static THREAD_BODY: OnceLock<ThreadBody> = OnceLock::new();
static THREAD_BODY_SEEN: AtomicBool = AtomicBool::new(false);
static THREAD_BODY_MATCHED: AtomicBool = AtomicBool::new(false);
static THREAD_POLICY_REPORTED: AtomicBool = AtomicBool::new(false);
static THREAD_FOCUS: OnceLock<(Instant, crate::composer_focus::Prepared)> = OnceLock::new();
static THREAD_FOCUS_EVENTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
thread_local! {
    static PRIMARY: Cell<Option<Primary>> = const { Cell::new(None) };
    static LAST: Cell<Option<Snapshot>> = const { Cell::new(None) };
    static OBSERVED_THREAD_BODY: Cell<Option<ObservedThreadBody>> = const { Cell::new(None) };
    static THREAD_BODY_RENDER_EPOCH: Cell<Option<u64>> = const { Cell::new(None) };
}

#[derive(Clone, Copy)]
struct Primary {
    epoch: u64,
    entity: Option<RawEntity>,
}

#[derive(Clone, Copy, PartialEq)]
struct Receipt {
    retained_read_ok: bool,
    retained_failure: Option<&'static str>,
    retained_failure_detail: Option<&'static str>,
    retained_count: usize,
    ordinary_count: usize,
    header_candidate_count: Option<usize>,
    unknown_count: usize,
    render_count: usize,
    primary_observed: bool,
    primary_is_retained_ordinary: bool,
    inline_models_observed: bool,
    inline_is_exact_retained_pair: bool,
    subscriptions_healthy: bool,
    thread_sidebar: Option<sidebar::Observation>,
    thread_body_rendered: bool,
}
impl Receipt {
    fn retained_state(self) -> Self {
        Self {
            render_count: 0,
            primary_observed: false,
            primary_is_retained_ordinary: false,
            thread_body_rendered: false,
            ..self
        }
    }

    fn json(self) -> serde_json::Value {
        serde_json::json!({
            "retained_read_ok": self.retained_read_ok,
            "retained_failure": self.retained_failure,
            "retained_failure_detail": self.retained_failure_detail,
            "retained_count": self.retained_count,
            "ordinary_count": self.ordinary_count,
            "header_candidate_count": self.header_candidate_count,
            "unknown_count": self.unknown_count,
            "render_count": self.render_count,
            "primary_observed": self.primary_observed,
            "primary_is_retained_ordinary": self.primary_is_retained_ordinary,
            "inline_models_observed": self.inline_models_observed,
            "inline_is_exact_retained_pair": self.inline_is_exact_retained_pair,
            "subscriptions_healthy": self.subscriptions_healthy,
            "thread_sidebar": self.thread_sidebar.map(|sidebar| sidebar.state.as_str()),
            "thread_title_excluded": self.thread_sidebar.map(|sidebar| sidebar.title_excluded),
            "thread_body_subscriber": self.thread_sidebar.map(|sidebar| sidebar.body_subscriber),
            "exact_creation_pair": self.thread_sidebar.map(|sidebar| sidebar.exact_creation_pair),
            "thread_body_rendered": self.thread_body_rendered,
        })
    }
}

#[derive(Clone, Copy)]
struct Snapshot {
    number: usize,
    receiver: Receipt,
    last_primary: Option<Receipt>,
}

impl Snapshot {
    fn next(previous: Option<Self>, receiver: Receipt) -> Option<Self> {
        let number = previous.map_or(1, |last| last.number + 1);
        if number > MAX_SNAPSHOTS {
            return None;
        }
        // A fresh primary render and its cached replay can alternate on every draw.
        // Keep both samples once, then spend the budget only on changed evidence.
        let same =
            previous.filter(|last| last.receiver.retained_state() == receiver.retained_state());
        let mut last_primary = same.and_then(|last| last.last_primary);
        if let Some(last) = same {
            let changed_primary = receiver.primary_observed
                && last_primary.map(|p| p.primary_is_retained_ordinary)
                    != Some(receiver.primary_is_retained_ordinary);
            let cached = !receiver.primary_observed
                && receiver.render_count == 0
                && !receiver.thread_body_rendered
                && (last.receiver.primary_observed
                    || last.receiver.render_count != 0
                    || last.receiver.thread_body_rendered);
            if !changed_primary && !cached {
                return None;
            }
        }
        if receiver.primary_observed {
            last_primary = Some(receiver);
        }
        Some(Self {
            number,
            receiver,
            last_primary,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ThreadFocus {
    model: crate::composer_focus::Prepared,
    event: crate::composer_focus_event::Prepared,
}

pub(super) fn prepare_thread_focus(
    scan: &ReferenceScan<'_, '_>,
    mounted: &mounted::Prepared,
    handle: Option<([u64; 2], usize)>,
    window_focus: crate::focus_locators::FocusState,
) -> Result<Option<ThreadFocus>, &'static str> {
    if !thread_focus_requested() {
        return Ok(None);
    }
    let handle = handle.ok_or("Official thread probe has no typed RichText focus")?;
    let model =
        crate::composer_focus::prepare_official(mounted.render_metadata(), handle, window_focus)
            .map_err(
                |_| "Official thread probe could not validate the current model focus handle",
            )?;
    let event = crate::composer_focus_event::prepare(scan, mounted.frame_metadata(), window_focus)
        .map_err(|_| "Official thread probe could not validate the native focus event")?;
    Ok(Some(ThreadFocus { model, event }))
}

pub(super) fn thread_focus_requested() -> bool {
    std::env::var_os(THREAD_FOCUS_FLAG).is_some_and(|value| value == "1")
}

pub(super) fn attach_thread_focus(
    image: &Image<'static>,
    prepared: Result<Option<ThreadFocus>, &'static str>,
) {
    let result = prepared.and_then(|prepared| {
        let Some(prepared) = prepared else {
            return Ok(false);
        };
        THREAD_FOCUS
            .set((Instant::now(), prepared.model))
            .map_err(|_| "Official thread focus probe already configured")?;
        unsafe {
            crate::composer_focus_event::attach_endpoint(
                image,
                prepared.event,
                thread_focus_demand,
                observe_thread_focus,
            )
        }
        .map_err(|_| "Official thread focus event attachment refused")?;
        Ok(true)
    });
    match result {
        Ok(true) => write_thread_focus("attached", None),
        Ok(false) => {}
        Err(reason) => {
            log::warn!("Official thread focus observation unavailable: {reason}");
            write_thread_focus("unavailable", Some(reason));
        }
    }
}

pub(super) fn thread_focus_demand() -> bool {
    THREAD_FOCUS
        .get()
        .is_some_and(|(start, _)| start.elapsed() < TIMEOUT)
        && THREAD_FOCUS_EVENTS.load(Ordering::Acquire) < 12
}

unsafe fn observe_thread_focus(key: [u32; 2], window: *mut c_void, app: *mut c_void) -> bool {
    use super::super::Evidence;
    let Some((_, focus)) = THREAD_FOCUS.get() else {
        return false;
    };
    let Some(sidebar) = THREAD_BODY.get().and_then(|host| host.sidebar.as_ref()) else {
        return false;
    };
    let Ok(Some((title, body, parent))) = sidebar.current(window, app) else {
        return false;
    };
    let current = unsafe { crate::workspace_route::official_selection(window, app) };
    if !current.is_ok_and(|route| route.guild.is_some() && route.channel == Some(parent)) {
        return false;
    }
    let endpoint = mounted::focused_creation_model(&title.raw, &body.raw, |model| unsafe {
        crate::composer_focus::matches_input_key(focus, model, key, window, app)
    });
    let phase = match endpoint {
        Some(Evidence::ProvedOrdinary) => "main",
        Some(Evidence::CreationTitleField) => "thread_title",
        Some(Evidence::CreationBody) => "thread_body",
        _ => return false,
    };
    if crate::composer_focus_event::commit_target(window, app) != Some(key) {
        return false;
    }
    THREAD_FOCUS_EVENTS.fetch_add(1, Ordering::AcqRel);
    write_thread_focus(phase, None);
    true
}

fn write_thread_focus(phase: &str, reason: Option<&str>) {
    let receipt = serde_json::json!({
        "phase": phase,
        "reason": reason,
        "confirmed_transitions": THREAD_FOCUS_EVENTS.load(Ordering::Acquire),
    });
    if let Ok(directory) = embercord_core::data_directory()
        && let Ok(bytes) = serde_json::to_vec_pretty(&receipt)
    {
        let _ = std::fs::write(
            directory.join("official-thread-focus-observation.json"),
            bytes,
        );
    }
}

pub(super) fn current_thread_receivers(
    window: *mut c_void,
    app: *mut c_void,
) -> Option<(
    crate::workspace_route::OfficialSelection,
    [(RawEntity, super::super::Evidence); 3],
)> {
    let sidebar = THREAD_BODY.get()?.sidebar.as_ref()?;
    let (title, body, parent) = sidebar.current(window, app).ok()??;
    let route = unsafe { crate::workspace_route::official_selection(window, app) }.ok()?;
    if route.channel != Some(parent) || route.guild.is_none() {
        return None;
    }
    Some((route, mounted::creation_receivers(&title.raw, &body.raw)?))
}

pub(super) fn requested() -> bool {
    std::env::var_os(FLAG).is_some_and(|flag| flag == "1")
}

pub(super) fn activate(model_type: [u64; 2]) -> Result<(), String> {
    if requested() {
        PROBE
            .set((Instant::now(), model_type))
            .map_err(|_| "Official composer observation already initialized".to_owned())?;
    }
    Ok(())
}

pub(crate) fn demand() -> bool {
    PROBE
        .get()
        .is_some_and(|(start, _)| start.elapsed() < TIMEOUT)
        && LAST.get().is_none_or(|last| last.number < MAX_SNAPSHOTS)
}

/// Compare native identity bytes during the same draw only. The copy carries no ownership and
/// is never dereferenced or serialized. An inconsistent second primary render refuses the draw.
pub(crate) fn primary(window: *mut c_void, app: *mut c_void, entity: RawEntity) {
    if !demand() {
        return;
    }
    let Some(epoch) = mounted::current_frame(window, app) else {
        return;
    };
    let Some((_, model_type)) = PROBE.get() else {
        return;
    };
    let entity = (entity.lo != 0 && entity.rest[0] != 0 && entity.rest[1..] == *model_type)
        .then_some(entity);
    let entity = match PRIMARY.get() {
        Some(previous) if previous.epoch == epoch && previous.entity != entity => None,
        _ => entity,
    };
    PRIMARY.set(Some(Primary { epoch, entity }));
}

pub(super) fn completed(window: *mut c_void, app: *mut c_void) {
    if let Some(observed) = OBSERVED_THREAD_BODY.take()
        && Some(observed.epoch) == mounted::current_frame(window, app)
        && observed
            .weak
            .as_ref()
            .is_some_and(|weak| mounted::matches_retained_model(&weak.raw))
        && !THREAD_BODY_MATCHED.swap(true, Ordering::AcqRel)
    {
        write_thread_body("typed_body_retained", None);
    }
    if !demand() {
        return;
    }
    let epoch = mounted::current_frame(window, app);
    let primary = PRIMARY
        .take()
        .filter(|primary| Some(primary.epoch) == epoch);
    let Some(frame) = mounted::frame_summary() else {
        return;
    };
    let (inline_models_observed, inline_is_exact_retained_pair) = if frame.retained_count == 2 {
        super::insertion::observe_inline(window, app)
    } else {
        (false, false)
    };
    let receipt = Receipt {
        retained_read_ok: frame.retained_read_ok,
        retained_failure: frame.retained_failure,
        retained_failure_detail: frame.retained_failure_detail,
        retained_count: frame.retained_count,
        ordinary_count: frame.ordinary_count,
        header_candidate_count: frame.header_candidate_count,
        unknown_count: frame.unknown_count,
        render_count: frame.render_count,
        primary_observed: primary.is_some(),
        primary_is_retained_ordinary: primary
            .and_then(|seen| seen.entity)
            .is_some_and(|entity| mounted::matches_proved_ordinary(&entity)),
        inline_models_observed,
        inline_is_exact_retained_pair,
        subscriptions_healthy: frame.source_observer_ready,
        thread_sidebar: THREAD_BODY.get().map(|host| {
            host.sidebar.as_ref().map_or(
                sidebar::Observation::unclassified(sidebar::State::Unavailable),
                |sidebar| sidebar.observe(window, app),
            )
        }),
        thread_body_rendered: epoch.is_some() && THREAD_BODY_RENDER_EPOCH.take() == epoch,
    };
    if let Some(snapshot) = Snapshot::next(LAST.get(), receipt) {
        LAST.set(Some(snapshot));
        write(serde_json::json!({
            "phase": "completed_draw",
            "snapshot_number": snapshot.number,
            "receiver": receipt.json(),
            "last_primary": snapshot.last_primary.map(Receipt::json),
        }));
    }
}

pub(super) fn write(receipt: serde_json::Value) {
    if let Ok(directory) = embercord_core::data_directory()
        && let Ok(bytes) = serde_json::to_vec_pretty(&receipt)
    {
        let _ = std::fs::write(
            directory.join("official-composer-receiver-observation.json"),
            bytes,
        );
    }
}

/// # Safety
/// The real Settings About entry supplies the matched current Workspace Store after its
/// own draft getter and any borrowed lease have returned.
pub(super) unsafe fn observe_thread_policy(
    selection: crate::workspace_route::OfficialSelection,
    arc: &crate::message_actions::official_store::BorrowedArcRef<'_>,
) {
    let (Some(parent), Some(guild)) = (selection.channel, selection.guild) else {
        return;
    };
    if THREAD_BODY
        .get()
        .and_then(|host| host.sidebar.as_ref())
        .is_none()
        || !PROBE
            .get()
            .is_some_and(|(start, _)| start.elapsed() < TIMEOUT)
        || !LAST.get().is_some_and(|snapshot| {
            snapshot
                .receiver
                .thread_sidebar
                .is_some_and(|sidebar| sidebar.state == sidebar::State::BodyRetained)
        })
        || THREAD_POLICY_REPORTED.swap(true, Ordering::AcqRel)
    {
        return;
    }
    let facts =
        unsafe { crate::message_click_runtime::official_guild_thread_facts(arc, parent, guild) };
    let receipt = serde_json::json!({
        "phase": "settings_about",
        "last_current_body_retained": true,
        "authenticated_parent": facts.is_some(),
        "can_create_threads": facts.as_ref().and_then(|facts| facts.can_create_threads),
        "pending_member": facts.and_then(|facts| facts.pending_member),
    });
    if let Ok(directory) = embercord_core::data_directory()
        && let Ok(bytes) = serde_json::to_vec_pretty(&receipt)
    {
        let _ = std::fs::write(
            directory.join("official-thread-policy-observation.json"),
            bytes,
        );
    }
}

type CloneBody = unsafe extern "C" fn(*mut RawEntity, *const RawEntity) -> *mut RawEntity;
crate::fn_ptr_addr!(CloneBody, clone_body_addr);
crate::fn_ptr_addr!(Downgrade, downgrade_addr);
crate::fn_ptr_addr!(WeakDrop, weak_drop_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ThreadBody {
    site: usize,
    #[serde(with = "clone_body_addr")]
    original: CloneBody,
    expected_type: [u64; 2],
    #[serde(with = "downgrade_addr")]
    downgrade: Downgrade,
    #[serde(with = "weak_drop_addr")]
    weak_drop: WeakDrop,
    sidebar: Option<sidebar::Sidebar>,
}

struct ObservedThreadBody {
    epoch: u64,
    weak: Option<NativeWeak>,
}

fn one_reference(scan: &ReferenceScan<'_, '_>, text: &[u8]) -> Option<usize> {
    let mut references = scan.find_bytes(text).into_iter().flat_map(|at| {
        scan.code_refs(at..at + 1)
            .into_iter()
            .map(|code| code.function)
    });
    let first = references.next()?;
    references.next().is_none().then_some(first)
}

pub(super) fn checked_body<'a>(
    scan: &'a ReferenceScan<'_, '_>,
    at: usize,
    size: usize,
    digest: &str,
) -> Option<&'a [u8]> {
    let (begin, end) = scan.function_bounds(at)?;
    let bytes = scan.read(begin, size)?;
    (begin == at
        && end.checked_sub(begin) == Some(size)
        && scan.is_code(begin)
        && embercord_core::install::sha256(bytes) == digest)
        .then_some(bytes)
}

pub(super) fn is_call(line: &x86::Line) -> bool {
    line.len == 5 && line.text.starts_with("call ") && line.target.is_some()
}

fn discover_thread_body(
    scan: &ReferenceScan<'_, '_>,
    expected_type: [u64; 2],
    ownership: mounted::EntityOwnership,
    title_type: Option<[u64; 2]>,
) -> Option<ThreadBody> {
    let renderer = one_reference(scan, b"FORM_THREAD_NAME_PLACEHOLDERThread Name is required")?;
    let body = one_reference(scan, b"Enter a message to start the conversation!")?;
    let renderer_bytes = checked_body(
        scan,
        renderer,
        0x2f44,
        "96ecf94d14116839fc2e8e48ba7638e7cd2261fefb6201d02ec22b32eea05682",
    )?;
    let mut renderer_callers = scan
        .code_refs(renderer..renderer + 1)
        .into_iter()
        .filter(|reference| is_call(&reference.line))
        .map(|reference| reference.function);
    let renderer_caller = renderer_callers.next()?;
    if renderer_callers.next().is_some() {
        return None;
    }
    checked_body(
        scan,
        renderer_caller,
        0xf3,
        "12bfede606744cb79d12377a866f5608da79b0a9f8eabde3828931db0ec75a3a",
    )?;
    let renderer_lines = x86::disasm(renderer_bytes, renderer, usize::MAX);
    if !renderer_lines
        .iter()
        .any(|line| is_call(line) && line.target == Some(body))
    {
        return None;
    }
    let body_bytes = checked_body(
        scan,
        body,
        0x3780,
        "c465d657e894cd3ba1ae24675fd6026432d6537dd5752eb5dd89d4fdc9dbcad7",
    )?;
    let body_lines = x86::disasm(body_bytes, body, usize::MAX);
    let mut copies = body_lines.windows(4).filter(|lines| {
        lines[0].text == "lea rdx,[r12+6F0h]"
            && lines[2].text == "lea rcx,[rbp+1558h]"
            && is_call(&lines[3])
    });
    let call = copies.next()?.last()?;
    if copies.next().is_some() {
        return None;
    }
    let target = call.target?;
    checked_body(
        scan,
        target,
        0x21f,
        "76cad7f653fc1565b8f5208dd41bf427afdb87c94f3dbc8972ddf6ca8038dbb8",
    )?;
    // The pinned Win64 call passes the owned 32-byte Entity copy destination in RCX
    // and the typed CreateThread body slot in RDX. The clone returns RCX in RAX.
    let original = unsafe { std::mem::transmute::<usize, CloneBody>(target) };
    Some(ThreadBody {
        site: call.addr,
        original,
        expected_type,
        // The current official retained scanner independently validates this same Weak pair.
        downgrade: unsafe { std::mem::transmute::<usize, Downgrade>(ownership.weak_clone) },
        weak_drop: unsafe { std::mem::transmute::<usize, WeakDrop>(ownership.weak_drop) },
        sidebar: title_type.and_then(|title_type| {
            sidebar::Sidebar::prepare(
                scan,
                renderer,
                renderer_caller,
                &renderer_lines,
                expected_type,
                title_type,
                ownership,
            )
        }),
    })
}

pub(super) fn prepare_thread_body(
    scan: &ReferenceScan<'_, '_>,
    model_type: [u64; 2],
    ownership: mounted::EntityOwnership,
    title_type: Option<[u64; 2]>,
) -> Result<Option<ThreadBody>, &'static str> {
    if !requested() || !std::env::var_os(THREAD_BODY_FLAG).is_some_and(|flag| flag == "1") {
        return Ok(None);
    }
    discover_thread_body(scan, model_type, ownership, title_type)
        .map(Some)
        .ok_or("Official thread body clone did not validate")
}

pub(super) fn attach_thread_body(
    image: &Image<'static>,
    prepared: Result<Option<ThreadBody>, &'static str>,
) {
    let result = prepared.and_then(|body| {
        let Some(body) = body else {
            return Ok(false);
        };
        let site = body.site;
        let expected = body.original as usize;
        if image
            .read(site, 5)
            .and_then(|code| x86::call_target(image, code, site))
            != Some((5, expected))
        {
            return Err("Thread body call changed before attachment");
        }
        THREAD_BODY
            .set(body)
            .map_err(|_| "Thread body observation is already attached")?;
        let original =
            unsafe { image.hook_call(site, &[], thread_body_clone as *const () as usize) }
                .map_err(|_| "Thread body observation attachment failed")?;
        if original != expected {
            return Err("Thread body observation target changed");
        }
        Ok(true)
    });
    match result {
        Ok(true) => write_thread_body("attached", None),
        Ok(false) => (),
        Err(reason) => write_thread_body("unavailable", Some(reason)),
    }
}

unsafe extern "C" fn thread_body_clone(
    out: *mut RawEntity,
    field: *const RawEntity,
) -> *mut RawEntity {
    let host = THREAD_BODY.get().unwrap();
    let raw = unsafe { (host.original)(out, field) };
    if raw == out && !raw.is_null() && demand() {
        let _ = std::panic::catch_unwind(|| {
            // The pinned clone initialized this destination. Read only Entity identity scalars.
            let identity = unsafe { raw.read() };
            if identity.lo == 0 || identity.rest[0] == 0 || identity.rest[1..] != host.expected_type
            {
                return;
            }
            if !THREAD_BODY_SEEN.swap(true, Ordering::AcqRel) {
                write_thread_body("typed_body_clone_seen", None);
            }
            let epoch = mounted::observation_epoch();
            THREAD_BODY_RENDER_EPOCH.set(epoch);
            if let Some(epoch) = epoch
                && !THREAD_BODY_MATCHED.load(Ordering::Acquire)
            {
                let mut weak = NativeWeak {
                    raw: RawEntity::default(),
                    drop: host.weak_drop,
                };
                unsafe { (host.downgrade)(&raw mut weak.raw, &identity) };
                let previous = OBSERVED_THREAD_BODY.take();
                let weak = match previous {
                    Some(previous) if previous.epoch == epoch => {
                        previous.weak.filter(|p| p.raw == weak.raw)
                    }
                    _ => Some(weak),
                };
                OBSERVED_THREAD_BODY.set(Some(ObservedThreadBody { epoch, weak }));
            }
        });
    }
    raw
}

fn write_thread_body(phase: &str, reason: Option<&str>) {
    if let Ok(directory) = embercord_core::data_directory()
        && let Ok(bytes) =
            serde_json::to_vec_pretty(&serde_json::json!({"phase":phase,"reason":reason}))
    {
        let _ = std::fs::write(
            directory.join("official-thread-body-observation.json"),
            bytes,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires explicit EMBERCORD_OFFLINE_PHOENIX current public executable"]
    fn current_thread_sidebar_joins_typed_renderer_and_panes_ownership() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable executable");
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(binary.image());
        let render = one_reference(
            &scan,
            b"FORM_THREAD_NAME_PLACEHOLDERThread Name is required",
        )
        .expect("one typed form render");
        let caller = scan
            .code_refs(render..render + 1)
            .into_iter()
            .find(|r| is_call(&r.line))
            .expect("typed invocation")
            .function;
        let (start, end) = scan.function_bounds(render).unwrap();
        let render_lines = x86::disasm(scan.read(start, end - start).unwrap(), start, usize::MAX);
        // This is a read-only locator preflight. The runtime lends the actual typed children
        // and validated retaining functions before it can call the projection.
        unsafe extern "C" fn no_clone(_: *mut RawEntity, _: *const RawEntity) -> *mut RawEntity {
            unreachable!()
        }
        unsafe extern "C" fn no_drop(_: *mut c_void) {
            unreachable!()
        }
        assert!(
            sidebar::Sidebar::prepare(
                &scan,
                render,
                caller,
                &render_lines,
                [1, 2],
                [3, 4],
                mounted::EntityOwnership {
                    upgrade: 0,
                    weak_clone: no_clone as *const () as usize,
                    weak_drop: no_drop as *const () as usize,
                    strong_drop: 0,
                },
            )
            .is_some()
        );
    }

    const EMPTY: Receipt = Receipt {
        retained_read_ok: true,
        retained_failure: None,
        retained_failure_detail: None,
        retained_count: 0,
        ordinary_count: 0,
        header_candidate_count: None,
        unknown_count: 0,
        render_count: 0,
        primary_observed: false,
        primary_is_retained_ordinary: false,
        inline_models_observed: false,
        inline_is_exact_retained_pair: false,
        subscriptions_healthy: true,
        thread_sidebar: None,
        thread_body_rendered: false,
    };

    #[test]
    fn header_rules_follow_the_search_owner_even_without_a_draft_receiver() {
        let friends = Snapshot::next(None, EMPTY);
        let header = Receipt {
            header_candidate_count: Some(10),
            ..EMPTY
        };
        let active = Snapshot::next(friends, header).unwrap();
        let json = active.receiver.json();
        assert_eq!(json["header_candidate_count"], 10);
        assert_eq!(json["retained_count"], 0);
        assert!(Snapshot::next(Some(active), header).is_none());
        let closed = Snapshot::next(Some(active), EMPTY).unwrap();
        assert!(closed.receiver.json()["header_candidate_count"].is_null());
        assert!(closed.last_primary.is_none());
    }

    #[test]
    fn repeated_render_and_cache_leave_room_for_close_and_empty_route() {
        let main = Receipt {
            retained_count: 1,
            ordinary_count: 1,
            render_count: 1,
            primary_observed: true,
            primary_is_retained_ordinary: true,
            ..EMPTY
        };
        let open = Receipt {
            retained_count: 2,
            unknown_count: 1,
            render_count: 2,
            ..main
        };
        let mut last = Snapshot::next(None, EMPTY);
        for fresh in [main, open, main] {
            let cached = fresh.retained_state();
            last = Snapshot::next(last, fresh);
            let replay = Snapshot::next(last, cached).unwrap();
            assert!(replay.last_primary == Some(fresh));
            last = Some(replay);
            for _ in 0..MAX_SNAPSHOTS {
                assert!(Snapshot::next(last, fresh).is_none());
                assert!(Snapshot::next(last, cached).is_none());
            }
        }
        let friends = Snapshot::next(last, EMPTY).unwrap();
        assert_eq!(friends.number, 8);
        assert!(friends.last_primary.is_none());
    }

    #[test]
    fn evidence_changes_count_and_stop_at_the_limit() {
        let mut last = None;
        for i in 0..MAX_SNAPSHOTS {
            let receipt = Receipt {
                subscriptions_healthy: i % 2 == 0,
                ..EMPTY
            };
            last = Some(Snapshot::next(last, receipt).unwrap());
        }
        assert!(Snapshot::next(last, EMPTY).is_none());
    }
}
