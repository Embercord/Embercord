//! Development layout trial at the live RowView output boundary.
#[path = "author_pixels.rs"]
mod author_pixels;
#[path = "message_logger_caption.rs"]
mod caption;
#[path = "message_logger_extent.rs"]
mod extent;
#[path = "message_logger_gesture.rs"]
mod gesture;
pub(crate) fn cancel_retained_press() {
    gesture::cancel();
}
#[path = "message_logger_live.rs"]
mod live;
#[path = "message_logger_live_menu.rs"]
mod live_menu;
#[cfg(test)]
pub(crate) use live_menu::verify_retained_actions;
#[path = "message_logger_oldest_body.rs"]
mod oldest_body;
#[path = "message_logger_sender.rs"]
mod sender;
pub(crate) use crate::message_logger_spoilers as spoilers;
#[path = "message_logger_still_image.rs"]
mod still_image;
#[path = "message_logger_tail_measure.rs"]
mod tail_measure;
#[path = "message_logger_tail_slot.rs"]
mod tail_slot;
#[path = "message_logger_text_column.rs"]
pub(crate) mod text_column;

use serde::{Deserialize, Serialize};
use crate::{
    gpui::{self, RawAnyElement, RcFnVtbl, W_FULL, gpui_px},
    input, message_logger_background as history,
    native_entities::{RawContext, RawEntity},
    reference_scan::ReferenceScan,
    workspace_route::OfficialPrimaryPane,
};
use embercord_features::message_logger::MessageKey;
use phoenix_hook::{image::Image, x86};
use std::{
    cell::Cell,
    collections::VecDeque,
    ffi::c_void,
    num::NonZeroU64,
    ptr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU8, AtomicU32, Ordering},
    },
};

const FLAG: &str = "EMBERCORD_OFFICIAL_MESSAGE_LOGGER_DELETED_FIXTURE";
const PREFIX: &[u8] =
    b"\x55\x41\x57\x41\x56\x56\x57\x53\x48\x81\xec\xa8\x00\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00";

type Render = unsafe extern "C" fn(
    *mut RawAnyElement,
    *mut c_void,
    *mut c_void,
    *mut RawContext,
) -> *mut RawAnyElement;

// The collector passes a caller-owned output slot, closure, item index,
// Window and App. It ignores RAX and moves all four 16-byte output chunks.
type Measure = unsafe extern "C" fn(*mut u8, *mut c_void, usize, *mut c_void, *mut c_void);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    site: usize,
    target: usize,
    measure_site: usize,
    measure_target: usize,
    paint: input::paint::Prepared,
    extent: Option<extent::Prepared>,
    still_fixture: bool,
    mouse_up: usize,
    primary: OfficialPrimaryPane,
    deleted_fixture: bool,
}

struct Native {
    still_fixture: bool,
    render: Render,
    measure: Measure,
    mouse_up: usize,
    primary: OfficialPrimaryPane,
    deleted_fixture: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Row {
    key: MessageKey,
    pane: RawEntity,
}

#[derive(Clone, Copy, Default)]
enum Observation {
    #[default]
    Outside,
    Empty,
    Row(Row),
    Ambiguous,
}

#[derive(Clone, Copy)]
struct Fixture {
    account: NonZeroU64,
    workspace: [u32; 2],
    earlier: MessageKey,
    later: MessageKey,
    members: [MessageKey; 3],
}

#[derive(Clone, Copy)]
struct EarlierBound {
    account: NonZeroU64,
    workspace: [u32; 2],
    key: MessageKey,
}

pub(crate) enum Seed {
    EarlierSelected,
    Published,
    Refused,
}

static NATIVE: OnceLock<Native> = OnceLock::new();
static FIXTURE: OnceLock<Fixture> = OnceLock::new();
static STAGES: AtomicU8 = AtomicU8::new(0);
static PRESS: AtomicU8 = AtomicU8::new(0);
static CARDS: AtomicU8 = AtomicU8::new(0);
static CONTROL: AtomicU8 = AtomicU8::new(0);
const PRIMARY_CAPTURE: u8 = 1;
const PRIMARY_BUBBLE: u8 = 2;
const WRAPPED_AFTER_PRESS: u8 = 4;
static RENDERS: [AtomicU32; 7] = [const { AtomicU32::new(0) }; 7];
thread_local! {
    static OBSERVATION: Cell<Observation> = const { Cell::new(Observation::Outside) };
    static MEASURING: Cell<Measurement> = const { Cell::new(Measurement::Outside) };
    static MEASURE_LAYOUT: Cell<Option<MeasureLayout>> = const { Cell::new(None) };
    static FIXTURE_EXTENT: Cell<Option<FixtureExtent>> = const { Cell::new(None) };
    static EARLIER: Cell<Option<EarlierBound>> = const { Cell::new(None) };
    static WINDOW_GESTURE: Cell<WindowGesture> = const { Cell::new(WindowGesture::EMPTY) };
    // Compare-only slot/generation for diagnosing a second render with no
    // conversion. This never selects a message or authorizes a card.
    static LAST_VIEW: Cell<Option<[u32; 2]>> = const { Cell::new(None) };
}

#[derive(Clone, Copy)]
enum Measurement {
    Outside,
    Pending { row_rendered: bool },
    Anchor { cards: u8, row_rendered: bool },
    Ambiguous,
}

// Keep recent transitions, never list indices, native identities,
// content or absolute heights. A render outside this collector can also
// come from the list's additional passes, including fill above the viewport.
#[derive(PartialEq, Eq, serde::Serialize)]
struct SampleKind {
    cards: u8,
    comparison: &'static str,
    measured_change: Option<&'static str>,
    cached_change: Option<&'static str>,
    cached_from_previous_measure: Option<bool>,
    prepaint_check: bool,
    row_rendered: bool,
    reused_extent: bool,
}

#[derive(serde::Serialize)]
struct Sample {
    #[serde(flatten)]
    kind: SampleKind,
    count: u8,
}

#[derive(Clone, Copy)]
struct Heights {
    scope: MeasureScope,
    measured: f64,
    cached: f64,
    reused_extent: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct MeasureScope {
    list: usize,
    index: usize,
    width: u32,
}

#[derive(Clone, Copy)]
struct MeasureLayout {
    scope: MeasureScope,
    reused_extent: bool,
    item: Option<extent::IndexedItem>,
    live: Option<live::Draw>,
    rendered_view: Option<(RawEntity, MessageKey)>,
    rendered_rows: u32,
    trailing_probe: Option<tail_measure::Draw>,
}

#[derive(Clone, Copy)]
struct FixtureExtent {
    scope: MeasureScope,
    cards: u8,
    height: f32,
}

struct Samples {
    runs: VecDeque<Sample>,
    previous: [Option<Heights>; 8],
}

static SAMPLES: Mutex<Samples> = Mutex::new(Samples {
    runs: VecDeque::new(),
    previous: [None; 8],
});

fn compare_height(value: f64, reference: f64) -> &'static str {
    if !value.is_finite() || !reference.is_finite() {
        return "nonfinite";
    }
    match value.partial_cmp(&reference) {
        Some(std::cmp::Ordering::Greater) => "grew",
        Some(std::cmp::Ordering::Less) => "shrank",
        Some(std::cmp::Ordering::Equal) => "equal",
        None => "nonfinite",
    }
}

fn sample(cards: u8, heights: Option<Heights>, prepaint_check: bool, row_rendered: bool) {
    let Ok(mut samples) = SAMPLES.try_lock() else {
        return;
    };
    let mut kind = SampleKind {
        cards,
        comparison: "outside_collection",
        measured_change: None,
        cached_change: None,
        cached_from_previous_measure: None,
        prepaint_check,
        row_rendered,
        reused_extent: false,
    };
    if let Some(heights) = heights {
        let Some(previous) = samples.previous.get_mut(usize::from(cards)) else {
            return;
        };
        kind.comparison = compare_height(heights.measured, heights.cached);
        kind.reused_extent = heights.reused_extent;
        if let Some(previous) = previous.replace(heights)
            && previous.scope == heights.scope
        {
            kind.measured_change = Some(compare_height(heights.measured, previous.measured));
            kind.cached_change = Some(compare_height(heights.cached, previous.cached));
            kind.cached_from_previous_measure =
                Some(compare_height(heights.cached, previous.measured) == "equal");
        }
    }
    if let Some(last) = samples.runs.back_mut().filter(|last| last.kind == kind) {
        if last.count >= 16 {
            return;
        }
        last.count += 1;
    } else {
        if samples.runs.len() == 24 {
            samples.runs.pop_front();
        }
        samples.runs.push_back(Sample { kind, count: 1 });
    }
    history::receipt_changed();
}

pub(crate) fn measure_receipt() -> serde_json::Value {
    SAMPLES
        .lock()
        .ok()
        .and_then(|samples| serde_json::to_value(&samples.runs).ok())
        .unwrap_or_default()
}

// Last primary press on a fixture control. Slot masks use the same bits
// as CARDS. A release observer never authorizes or synthesizes a click.
#[derive(Clone, Copy, Default, serde::Serialize)]
struct Release {
    sequence: Option<u32>,
    pressed: u8,
    down_bubble: bool,
    window_probe_attached: bool,
    before_control: Option<WindowSignals>,
    after_control: WindowSignals,
    queued_release_after_ms: Option<u32>,
    next_press_before_queued_release: bool,
    anchor_rendered_before_queued_release: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_opening_rebuilt_before_release: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    opening_redraw: Option<OpeningRedraw>,
    up_without_matching_queue: bool,
    capture_on_down: input::CaptureOwner,
    capture_on_bubble: input::CaptureOwner,
    up_capture: u8,
    up_capture_hovered: u8,
    up_bubble: u8,
    up_bubble_hovered: u8,
    completed: u8,
}
static RELEASE: Mutex<Option<Release>> = Mutex::new(None);

#[derive(Clone, Copy, Default, serde::Serialize)]
struct WindowSignals {
    queued_left_up: bool,
    queued_other_left_up: bool,
    queued_nonclient_left_up: bool,
    queued_other_nonclient_left_up: bool,
    delivered_left_up: bool,
    capture_changed: bool,
    cancel_mode: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum WindowInput {
    QueuedPress(Option<u32>),
    QueuedLeftUp,
    QueuedOtherLeftUp,
    QueuedNonclientLeftUp,
    QueuedOtherNonclientLeftUp,
    DeliveredLeftUp,
    CaptureChanged,
    CancelMode,
}

#[derive(Clone, Copy)]
struct WindowGesture {
    sequence: u32,
    down_at: Option<u32>,
    before_control: Option<WindowSignals>,
    queued_releases: u8,
    queued_client_release: bool,
}

impl WindowGesture {
    const EMPTY: Self = Self {
        sequence: 0,
        down_at: None,
        before_control: None,
        queued_releases: 0,
        queued_client_release: false,
    };
}

impl WindowInput {
    fn queued_release(self) -> bool {
        matches!(
            self,
            Self::QueuedLeftUp
                | Self::QueuedOtherLeftUp
                | Self::QueuedNonclientLeftUp
                | Self::QueuedOtherNonclientLeftUp
        )
    }
}

impl WindowSignals {
    fn note(&mut self, input: WindowInput) -> bool {
        let flag = match input {
            WindowInput::QueuedPress(_) => return false,
            WindowInput::QueuedLeftUp => &mut self.queued_left_up,
            WindowInput::QueuedOtherLeftUp => &mut self.queued_other_left_up,
            WindowInput::QueuedNonclientLeftUp => &mut self.queued_nonclient_left_up,
            WindowInput::QueuedOtherNonclientLeftUp => &mut self.queued_other_nonclient_left_up,
            WindowInput::DeliveredLeftUp => &mut self.delivered_left_up,
            WindowInput::CaptureChanged => &mut self.capture_changed,
            WindowInput::CancelMode => &mut self.cancel_mode,
        };
        !std::mem::replace(flag, true)
    }
}

pub(crate) fn window_probe_requested() -> bool {
    FIXTURE.get().is_some() || oldest_body::observing_group() || extent::live_menu()
}

const SHOW_MASK: u8 = 8;

// A diagnostic request never changes the native gesture or authorizes a
// toggle. Only a fresh Workspace renewal can witness a renderer-only rebuild.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum OpeningRedraw {
    Requested,
    Renewed,
    RenewalDeclined,
    RendererOnlyRebuilt,
    RendererOnlyDeclined,
    Cancelled,
}

enum OpeningEvent {
    Renewal(bool),
    Rebuild { renderer_only: bool, rebuilt: bool },
    Cancel,
}

impl WindowGesture {
    fn take_show_capture(&mut self, eligible: bool) -> Option<WindowSignals> {
        if !eligible || self.sequence == 0 || self.queued_releases != 0 {
            return None;
        }
        // Dequeuing a new press is the only way to replenish this token.
        self.before_control.take().filter(|before| {
            !before.cancel_mode && !before.capture_changed && !before.delivered_left_up
        })
    }
}

impl Release {
    fn note_opening(&mut self, gesture: WindowGesture, event: OpeningEvent) -> bool {
        if self.pressed != SHOW_MASK
            || self.sequence != Some(gesture.sequence)
            || gesture.queued_releases != 0
            || self.completed != 0
        {
            return false;
        }
        let Some(stage) = self.opening_redraw else {
            return false;
        };
        use OpeningRedraw::*;
        let previous = self.first_opening_rebuilt_before_release;
        let next = match event {
            OpeningEvent::Cancel => Cancelled,
            _ if stage == Cancelled => return false,
            OpeningEvent::Renewal(false) => RenewalDeclined,
            OpeningEvent::Renewal(true) if stage == Requested => Renewed,
            OpeningEvent::Rebuild {
                renderer_only,
                rebuilt,
            } => {
                self.first_opening_rebuilt_before_release
                    .get_or_insert(rebuilt);
                match (stage, renderer_only, rebuilt) {
                    (Renewed, true, true) => RendererOnlyRebuilt,
                    (Renewed | RendererOnlyRebuilt, true, false) => RendererOnlyDeclined,
                    _ => stage,
                }
            }
            _ => stage,
        };
        self.opening_redraw = Some(next);
        stage != next || previous != self.first_opening_rebuilt_before_release
    }

    fn note_show_completion(&mut self, gesture: WindowGesture) -> bool {
        if self.pressed != SHOW_MASK
            || self.sequence != Some(gesture.sequence)
            || gesture.queued_releases != 1
            || !gesture.queued_client_release
            || self.completed != 0
        {
            return false;
        }
        self.completed = SHOW_MASK;
        true
    }
}

fn opening_event(event: OpeningEvent) {
    let gesture = WINDOW_GESTURE.get();
    if gesture.queued_releases == 0
        && gesture.sequence != 0
        && gesture.before_control.is_none()
        && let Ok(mut state) = RELEASE.try_lock()
        && let Some(release) = state.as_mut()
        && release.note_opening(gesture, event)
    {
        history::receipt_changed();
    }
}

fn opening_completed() {
    if let Ok(mut state) = RELEASE.try_lock()
        && let Some(release) = state.as_mut()
        && release.note_show_completion(WINDOW_GESTURE.get())
    {
        history::receipt_changed();
    }
}

pub(crate) fn observe_window_input(input: WindowInput, queued_at: Option<u32>) {
    if matches!(
        input,
        WindowInput::QueuedPress(_)
            | WindowInput::CancelMode
            | WindowInput::QueuedOtherLeftUp
            | WindowInput::QueuedNonclientLeftUp
            | WindowInput::QueuedOtherNonclientLeftUp
    ) {
        gesture::cancel();
    }
    let mut gesture = WINDOW_GESTURE.get();
    if let WindowInput::QueuedPress(down_at) = input {
        // A later press anywhere on this thread invalidates the association.
        if let Ok(mut state) = RELEASE.try_lock()
            && let Some(release) = state.as_mut().filter(|release| {
                release.sequence == Some(gesture.sequence)
                    && release.queued_release_after_ms.is_none()
                    && release.up_capture == 0
            })
        {
            release.next_press_before_queued_release = true;
            history::receipt_changed();
        }
        WINDOW_GESTURE.set(WindowGesture {
            // Zero is reserved for the initial state.
            sequence: gesture.sequence.wrapping_add(1).max(1),
            down_at,
            before_control: down_at.map(|_| WindowSignals::default()),
            ..WindowGesture::EMPTY
        });
        return;
    }
    if let Some(before) = gesture.before_control.as_mut() {
        before.note(input);
    }
    if input.queued_release() {
        gesture.queued_releases = gesture.queued_releases.saturating_add(1);
        gesture.queued_client_release = matches!(input, WindowInput::QueuedLeftUp);
    }
    WINDOW_GESTURE.set(gesture);
    if matches!(input, WindowInput::CancelMode | WindowInput::CaptureChanged) {
        // A normal capture change after the queued release is not a cancellation.
        opening_event(OpeningEvent::Cancel);
    }
    let Ok(mut state) = RELEASE.try_lock() else {
        return;
    };
    let Some(release) = state
        .as_mut()
        .filter(|release| release.sequence == Some(gesture.sequence) && release.completed == 0)
    else {
        return;
    };
    if input.queued_release() && gesture.queued_releases == 1 {
        release.queued_release_after_ms = queued_at
            .zip(gesture.down_at)
            .map(|(up, down)| up.wrapping_sub(down));
    }
    if release.after_control.note(input) {
        history::receipt_changed();
    }
}

pub(crate) fn release_receipt() -> serde_json::Value {
    let value = RELEASE.lock().ok().and_then(|state| *state);
    serde_json::to_value(value).unwrap_or_default()
}

enum RenderOutcome {
    NoConversion,
    Ambiguous,
    PaneRejected,
    ScopeRejected,
    AbsentRevision,
    BuilderRejected,
    Wrapped,
}

fn record(outcome: RenderOutcome) {
    let gesture = WINDOW_GESTURE.get();
    if matches!(outcome, RenderOutcome::Wrapped)
        && gesture.queued_releases == 0
        && let Ok(mut state) = RELEASE.try_lock()
        && let Some(release) = state.as_mut().filter(|release| {
            release.sequence == Some(gesture.sequence)
                && !release.anchor_rendered_before_queued_release
        })
    {
        release.anchor_rendered_before_queued_release = true;
        history::receipt_changed();
    }
    // Bound receipt writes on an animated row.
    if RENDERS[outcome as usize]
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            (count < 16).then_some(count + 1)
        })
        .is_ok()
    {
        history::receipt_changed();
    }
}

pub(crate) fn render_receipt() -> [u32; 7] {
    RENDERS
        .each_ref()
        .map(|count| count.load(Ordering::Relaxed))
}

pub(crate) fn press_receipt() -> u8 {
    PRESS.load(Ordering::Acquire)
}

pub(crate) fn card_receipt() -> u8 {
    CARDS.load(Ordering::Acquire)
}

fn cards_visible(mask: u8) {
    MEASURING.set(match MEASURING.get() {
        Measurement::Outside => {
            sample(mask, None, false, false);
            Measurement::Outside
        }
        Measurement::Pending { row_rendered } => Measurement::Anchor {
            cards: mask,
            row_rendered,
        },
        Measurement::Anchor { .. } | Measurement::Ambiguous => Measurement::Ambiguous,
    });
    if CARDS.swap(mask, Ordering::AcqRel) != mask {
        history::receipt_changed();
    }
}

fn row_rendered_during_measurement() {
    MEASURING.set(match MEASURING.get() {
        Measurement::Pending { .. } => Measurement::Pending { row_rendered: true },
        Measurement::Anchor { cards, .. } => Measurement::Anchor {
            cards,
            row_rendered: true,
        },
        measurement => measurement,
    });
}

pub(crate) fn control_receipt() -> [bool; 3] {
    let flags = CONTROL.load(Ordering::Acquire);
    [
        flags & PRIMARY_CAPTURE != 0,
        flags & PRIMARY_BUBBLE != 0,
        flags & WRAPPED_AFTER_PRESS != 0,
    ]
}

fn control(stage: u8) {
    if CONTROL.fetch_or(stage, Ordering::AcqRel) & stage == 0 {
        history::receipt_changed();
    }
}

fn after_press(stage: u8) {
    if CONTROL.load(Ordering::Acquire) & PRIMARY_CAPTURE != 0 {
        control(stage);
    }
}

fn press(stage: u8) {
    if PRESS.swap(stage, Ordering::AcqRel) != stage {
        history::receipt_changed();
    }
}

pub(crate) fn ready_images_requested() -> bool {
    requested() && extent::live_rows_requested()
}

pub(crate) fn requested() -> bool {
    std::env::var_os(FLAG).is_some_and(|value| value == "1")
        && history::fixture_cache_requested()
        && !crate::message_logger_fixture::watch_requested()
        && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_FIXTURE")
            .is_some_and(|value| value == "1")
}

use crate::native_layout_read::checked_body;

// The signed Div paint drains the Box vector between mouse-down and
// mouse-move. Follow both registration paths to prove its event type
// against the native completed-click release, including tagged wrappers.
fn mouse_up_vector(scan: &ReferenceScan<'_, '_>, paint: usize) -> Option<usize> {
    use crate::native_layout_read::call;

    const DRAIN: &[u8] = b"\x4c\x8d\xb3\xb0\x01\x00\x00\x4c\x8b\xbb\xc0\x01\x00\x00";
    if scan.read(paint.checked_add(0x23b)?, DRAIN.len())? != DRAIN {
        return None;
    }
    // Instruction offsets are internal to the exact hashed bodies. Every
    // next address comes from a decoded call, RIP operand or native vtable.
    let target = |body: &[x86::Line], offset: usize| {
        let at = body.first()?.addr.checked_add(offset)?;
        body.iter().find(|line| line.addr == at)?.target
    };
    let wrapper = |builder: &[x86::Line], offset: usize, bytes: usize| {
        let table = target(builder, offset)?;
        if scan.read_usize(table + 8)? != bytes || scan.read_usize(table + 16)? != 8 {
            return None;
        }
        scan.read_usize(table + 0x20)
    };
    let register = checked_body(
        scan,
        call(scan, paint, 0x2f9)?,
        244,
        "ff37502461ef254aa4ad1eb8d38041021f7fd0f02b7b2b5ff179ef5bed4b1ea7",
    )?;
    let builder = checked_body(
        scan,
        target(&register, 0x96)?,
        492,
        "47a90255b51ccedd7bd099d6a6f7343ace357c55773ee0a3d4825dd09d0244d3",
    )?;
    // These two wrappers borrow the original Box and pass its payload,
    // raw or projected event, phase, Hitbox, Window and App to Fn::call.
    let plain = checked_body(
        scan,
        wrapper(&builder, 0x61, 0x40)?,
        221,
        "8106014acf00f3453a352f7c61da7e37c5e412829459d00dc8c1330334fe3c4b",
    )?;
    let tagged = checked_body(
        scan,
        wrapper(&builder, 0x19c, 0x48)?,
        606,
        "3d9d0c7434348329bb57dac75dbf42adfc1de778e79f5ca89212133df93b7406",
    )?;
    // Same paint moves the completed-click Rc vector into this listener.
    let click_register = checked_body(
        scan,
        call(scan, paint, 0x1183)?,
        317,
        "3b6974f7ea398e40281626586ad7ff1ce77399a275b62547512d48c18159735b",
    )?;
    let click_builder = checked_body(
        scan,
        target(&click_register, 0xdc)?,
        614,
        "61f3b0b4b40ea387d5b9c26ba8e0ab2bf2eee87b68ee8bf3b063a26ace53a270",
    )?;
    let click = checked_body(
        scan,
        wrapper(&click_builder, 0xc4, 0x80)?,
        155,
        "8b8f47e868ca911aac4f2416b251748f1f3cbee3720b26109b5cd9cf45ce4866",
    )?;
    // Capture takes the hovered pending down. Bubble invokes the Rc
    // only when the captured down is present and selects the button list.
    checked_body(
        scan,
        target(&click, 0x87)?,
        621,
        "70cd09244d00f73786ae8657de9141dd833808323e32e4e0db167b737c29fb6d",
    )?;
    let event_type = target(&click, 0x2e)?;
    (target(&plain, 0x29)? == event_type && target(&tagged, 0x3b)? == event_type).then_some(0x1b0)
}

fn measure_call(scan: &ReferenceScan<'_, '_>) -> Option<(usize, usize)> {
    // The two outermost frames of official-chat-row-stack-native.json.
    // The exact collector loops over 40-byte entries and copies the full
    // 64-byte measured item immediately after this one direct call.
    const COLLECT: &[u8] =
        b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xec\x98\x00\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00\x48\xc7\x45\x10\xfe";
    let mut collectors = scan.find_bytes(COLLECT).into_iter().filter_map(|start| {
        checked_body(
            scan,
            start,
            302,
            "8fe81a8840e497a175d2841facaf51007c80fa15b513fad96d2a7be6279b9f0b",
        )
    });
    let body = collectors.next()?;
    if collectors.next().is_some() {
        return None;
    }
    let call = body.windows(7).find(|w| {
        w[0].text == "mov r8,[r12]"
            && w[1].text == "mov [rsp+20h],rsi"
            && w[2].text == "mov rcx,r15"
            && w[3].text == "mov rdx,rbx"
            && w[4].text == "mov r9,r14"
            && w[5].text.starts_with("call ")
            && w[5].len == 5
            && w[6].text == "nop"
    })?;
    let target = call[5].target?;
    // mana-gpui virtual_list/element.rs:858,863. The producer measures
    // the AnyElement and separately reads the indexed height from runs.
    checked_body(
        scan,
        target,
        864,
        "239102b8776bafe28047179e78e64ff2613fa678481fa3b03d169c436b7137aa",
    )?;
    Some((call[5].addr, target))
}

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    any_identity: usize,
    append_div: usize,
    conversion_call: usize,
) -> Result<Option<Prepared>, String> {
    let deleted_fixture = requested();
    if !(deleted_fixture || (history::fixture_cache_requested() && extent::live_rows_requested())) {
        return Ok(None);
    }
    let refused = "Live RowView output boundary changed";
    let mut candidates = scan.find_bytes(PREFIX).into_iter().filter_map(|start| {
        checked_body(
            scan,
            start,
            257,
            "996738356b3115da8c1537fbf0649d2fdc858b1b9476226fd5c6b6cd96b4730f",
        )
    });
    let body = candidates.next().ok_or(refused)?;
    if candidates.next().is_some() {
        return Err(refused.into());
    }
    // On 101989 the named chat RowView descriptor still leads through its
    // renderer to this continuation. It constructs a Context, calls render,
    // then moves both halves of the initialized AnyElement into its output.
    let sites: Vec<_> = body
        .windows(9)
        .filter(|lines| {
            lines[0].text == "lea rcx,[rbp-60h]"
                && lines[1].text == "lea r9,[rbp-40h]"
                && lines[2].text == "mov rdx,rdi"
                && lines[3].text == "mov r8,rbx"
                && lines[4].text.starts_with("call ")
                && lines[4].len == 5
                && lines[5].text == "nop"
                && lines[6].text == "lea rcx,[rbp-10h]"
                && lines[7].text == "lea rdx,[rbp-60h]"
                && lines[8].target == Some(any_identity)
        })
        .collect();
    let [site] = sites.as_slice() else {
        return Err(refused.into());
    };
    let target = site[4].target.ok_or(refused)?;
    let wrapper = checked_body(
        scan,
        target,
        320,
        "10c4d1eb6737aecd7fdfc36bf4bd43e86cc4ecfc474a9ed313c82dd6d9dbdd83",
    )
    .ok_or(refused)?;
    let forward = wrapper
        .windows(5)
        .find(|lines| {
            lines[0].text == "mov rcx,rsi"
                && lines[1].text == "mov rdx,rbx"
                && lines[2].text == "mov r8,r14"
                && lines[3].text == "mov r9,rdi"
                && lines[4].text.starts_with("call ")
        })
        .ok_or(refused)?;
    checked_body(
        scan,
        forward[4].target.ok_or(refused)?,
        2906,
        "2cffb1cde8ae629a7953d213c39873856938e0f3fcae98c5826a5dec2ea8d8c6",
    )
    .ok_or(refused)?;
    let (measure_site, measure_target) =
        measure_call(scan).ok_or("Live virtual list collection boundary changed")?;
    // The row, reply and notice listeners share a single pre-drain painter.
    // Its motion check covers the same move vector used by the retained menu.
    let paint = input::paint::prepare(scan).ok_or("Retained control paint state changed")?;
    let mouse_up = mouse_up_vector(scan, paint.retained_target())
        .ok_or("Retained control release binding changed")?;
    let still_requested = std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_STILL_FIXTURE")
        .is_some_and(|value| value == "1");
    if still_requested {
        if !crate::settings_official::no_send_trial_requested()
            || !std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_FILE_FIXTURE")
                .is_some_and(|value| value == "1")
            || history::requested()
            || deleted_fixture
        {
            return Err("The native still fixture requires isolated attachment testing".into());
        }
    }
    Ok(Some(Prepared {
        site: site[4].addr,
        target,
        measure_site,
        measure_target,
        mouse_up,
        paint,
        extent: extent::prepare(
            scan,
            body[0].addr,
            append_div,
            conversion_call,
            any_identity,
        )?,
        still_fixture: still_requested,
        primary: OfficialPrimaryPane::prepare(scan)?,
        deleted_fixture,
    }))
}

pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let refused = "Live RowView output attachment refused";
    let sites = [
        (
            (prepared.measure_site, prepared.measure_target),
            measure_item as *const () as usize,
        ),
        (
            (prepared.site, prepared.target),
            render_row as *const () as usize,
        ),
    ];
    for &((site, target), _) in &sites {
        if image
            .read(site, 5)
            .and_then(|bytes| x86::call_target(image, bytes, site))
            != Some((5, target))
        {
            return Err(refused.into());
        }
    }
    // SAFETY: prepare joined the exact initialized output, live RowView and context
    // arguments from the signed native call to its original target.
    let render = unsafe { std::mem::transmute::<usize, Render>(prepared.target) };
    // SAFETY: measure_call verifies both complete functions and the five-argument call.
    let measure = unsafe { std::mem::transmute::<usize, Measure>(prepared.measure_target) };
    if !prepared.paint.matches(image) {
        return Err(refused.into());
    }
    NATIVE
        .set(Native {
            render,
            measure,
            mouse_up: prepared.mouse_up,
            primary: prepared.primary,
            deleted_fixture: prepared.deleted_fixture,
            still_fixture: prepared.still_fixture,
        })
        .map_err(|_| refused)?;
    prepared.paint.attach(image)?;
    for ((site, target), observe) in sites {
        // SAFETY: the operands were verified above and startup is still suspended.
        if unsafe { image.hook_call(site, &[], observe) }.map_err(|error| error.to_string())?
            != target
        {
            return Err(refused.into());
        }
    }
    if let Some(extent) = prepared.extent {
        extent::attach(image, extent)?;
    }
    mark(1);
    Ok(())
}

pub(crate) use live_menu::{finish_hover, pointer_changed};

/// # Safety
/// The shared painter lends its original initialized Div and Hitbox before
/// the native listeners are drained. Only its first caller renders these rows.
pub(crate) unsafe fn observe_paint(
    interactivity: *mut u8,
    hitbox: *const u8,
    window: *mut c_void,
    app: *mut c_void,
) {
    let Some(native) = NATIVE.get() else {
        return;
    };
    // SAFETY: the existing paint callback lends this precise Div's live
    // Interactivity and Hitbox before native dispatch consumes either one.
    unsafe {
        crate::message_logger_edited_marker::named::paint(interactivity, hitbox, window, app)
    };
    if extent::live_menu() {
        let _ = std::panic::catch_unwind(|| unsafe {
            live_menu::paint(interactivity, hitbox, window, app)
        });
    }
    if native.still_fixture && !interactivity.is_null() {
        // SAFETY: the painter still owns the undrained phase vectors. Its
        // second argument supplies the exact Hitbox copied into each listener.
        unsafe { still_image::paint(interactivity, hitbox, window) };
    }
}

unsafe extern "C" fn measure_item(
    out: *mut u8,
    closure: *mut c_void,
    index: usize,
    window: *mut c_void,
    app: *mut c_void,
) {
    let native = NATIVE
        .get()
        .expect("List collector published before attachment");
    if FIXTURE.get().is_none() && !extent::auto_bounds() {
        return unsafe { (native.measure)(out, closure, index, window, app) };
    }
    let Some(scope) = (unsafe { measure_scope(closure, index) }) else {
        return unsafe { (native.measure)(out, closure, index, window, app) };
    };
    let previous = MEASURING.replace(Measurement::Pending {
        row_rendered: false,
    });
    let previous_layout = MEASURE_LAYOUT.replace(Some(MeasureLayout {
        scope,
        reused_extent: false,
        item: None,
        live: None,
        rendered_view: None,
        rendered_rows: 0,
        trailing_probe: None,
    }));
    let opening = oldest_body::available().then(oldest_body::MeasureScope::begin);
    unsafe { (native.measure)(out, closure, index, window, app) };
    drop(opening);
    let layout = MEASURE_LAYOUT.replace(previous_layout);
    let measurement = MEASURING.replace(previous);
    // SAFETY: the exact producer writes these scalar fields before returning.
    // No reads of the owning AnyElement, its padding, or the backing list.
    if out.is_null() || unsafe { out.add(0x20).cast::<usize>().read_unaligned() } != index {
        return;
    }
    let measured = unsafe { out.add(0x28).cast::<f64>().read_unaligned() };
    if let Some(layout) = layout {
        live::remember_height(layout, measured);
        if layout.trailing_probe.is_some() {
            let cached = unsafe { out.add(0x30).cast::<f64>().read_unaligned() };
            let prepaint_check = unsafe { out.add(0x38).read() } != 0;
            tail_measure::observe(layout, measured, cached, prepaint_check);
        }
    }
    let Measurement::Anchor {
        cards,
        row_rendered,
    } = measurement
    else {
        return;
    };
    let cached = unsafe { out.add(0x30).cast::<f64>().read_unaligned() };
    let prepaint_check = unsafe { out.add(0x38).read() } != 0;
    let reused_extent = layout.is_some_and(|layout| layout.reused_extent);
    if extent::reserves_extent()
        && row_rendered
        && !reused_extent
        && cards != 0
        && measured.is_finite()
        && measured > 0.0
        && measured <= f64::from(f32::MAX)
    {
        FIXTURE_EXTENT.set(Some(FixtureExtent {
            scope,
            cards,
            height: measured as f32,
        }));
    }
    sample(
        cards,
        Some(Heights {
            scope,
            measured,
            cached,
            reused_extent,
        }),
        prepaint_check,
        row_rendered,
    );
}

unsafe fn measure_scope(closure: *mut c_void, index: usize) -> Option<MeasureScope> {
    // The signed collector retains the borrowed list owner and width for
    // this call. Store only equality values, with no later native dereference.
    let closure = closure.cast::<*const u8>();
    if closure.is_null() {
        return None;
    }
    let list_owner = unsafe { closure.read_unaligned() };
    let width = unsafe { closure.add(2).read_unaligned() };
    if list_owner.is_null() || width.is_null() {
        return None;
    }
    Some(MeasureScope {
        list: unsafe { list_owner.cast::<usize>().read_unaligned() },
        index,
        width: unsafe { width.cast::<u32>().read_unaligned() },
    })
}

fn reserved_extent(cards: u8) -> Option<f32> {
    let mut layout = MEASURE_LAYOUT.get()?;
    let extent = FIXTURE_EXTENT.get()?;
    if layout.scope != extent.scope || extent.cards != cards {
        return None;
    }
    layout.reused_extent = true;
    MEASURE_LAYOUT.set(Some(layout));
    Some(extent.height)
}

pub(crate) fn observing() -> bool {
    OBSERVATION.get().is_inside()
}

pub(crate) fn boundary_mode() -> bool {
    NATIVE.get().is_some_and(|native| native.deleted_fixture)
}

pub(crate) fn active_retained_channel(account: NonZeroU64) -> Option<NonZeroU64> {
    if !extent::live_rows() {
        return None;
    }
    crate::message_logger_ui::retained_scope()
        .filter(|scope| scope.account == account)
        .map(|scope| scope.channel)
}

/// # Safety
/// The completed click lends this Window/App outside any Workspace lease.
pub(crate) unsafe fn caption_pane_current(
    window: *mut c_void,
    app: *mut c_void,
    pane: [u32; 2],
) -> bool {
    NATIVE
        .get()
        .is_some_and(|native| unsafe { native.primary.matches_primary_key(window, app, pane) })
}

/// # Safety
/// Called during the authenticated Workspace observation with the same live Window/App.
pub(crate) unsafe fn active_scope_changed(
    scope: Option<crate::message_logger_ui::Scope>,
    window: *mut c_void,
    app: *mut c_void,
) {
    spoilers::observe(scope);
    if extent::live_rows() {
        still_image::observe_scope(scope);
        sender::observe(scope);
        crate::message_logger_edited_marker::named::observe_scope(scope);
        crate::message_logger_edited_marker::action::observe_scope(scope, || unsafe {
            let pane = NATIVE.get()?.primary.primary_in_render(window, app)?;
            Some([pane.lo, pane.hi])
        });
        oldest_body::expire_trace(scope);
        live::scope_changed(scope, || unsafe {
            NATIVE.get()?.primary.primary_in_render(window, app)
        });
        // The Workspace observation supplies both current borrows, outside any Store lease.
        unsafe { live::opening::renew(scope, window, app) };
        if live::opening::fixture_requested() {
            opening_event(OpeningEvent::Renewal(live::opening::armed()));
        }
    }
    if extent::live_menu() {
        live_menu::observe(scope);
    }
}

pub(crate) fn live_receipt() -> u8 {
    live::receipt()
}

pub(crate) fn current_file_receipt() -> u8 {
    live::current_file_receipt()
}

pub(crate) fn live_group_receipt() -> u8 {
    live::group_receipt()
}

pub(crate) fn inline_receipt() -> u8 {
    live::inline_receipt()
}

pub(crate) fn column_receipt() -> u8 {
    text_column::receipt()
}

pub(crate) fn live_menu_receipt() -> u8 {
    live_menu::receipt()
}

pub(crate) use live_menu::{menu_motion, menu_open};

pub(crate) fn toggle_deleted_highlight(scope: crate::message_logger_ui::Scope, key: MessageKey) {
    live_menu::toggle_highlight(scope, key);
}

pub(crate) fn live_menu_requested() -> bool {
    extent::live_menu_requested()
}

pub(crate) fn secondary_button_verified() -> bool {
    // Published only after verify_secondary_button succeeds in extent::prepare.
    extent::live_menu()
}

pub(crate) fn move_listener_verified() -> bool {
    // The shared painter verifies its motion vector and both event wrappers
    // before publishing the live menu. Never rely on the request alone.
    extent::live_menu()
}

impl Observation {
    fn is_inside(self) -> bool {
        !matches!(self, Self::Outside)
    }
}

/// # Safety
/// The verified RowCx lends the primary weak-entity slot in its live Context64.
pub(crate) unsafe fn observe(key: MessageKey, context: *const u8) {
    if context.is_null() || unsafe { context.cast::<u32>().read_unaligned() } == 0 {
        return;
    }
    let row = Row {
        key,
        pane: unsafe { context.cast::<RawEntity>().read_unaligned() },
    };
    OBSERVATION.set(match OBSERVATION.get() {
        Observation::Outside => Observation::Outside,
        Observation::Empty => Observation::Row(row),
        Observation::Row(previous) if previous == row => Observation::Row(row),
        _ => Observation::Ambiguous,
    });
    oldest_body::observe_conversion(row);
}

pub(crate) fn trace_oldest_fixture(scope: crate::message_logger_ui::Scope, key: MessageKey) {
    oldest_body::arm_trace(scope, key);
}

pub(crate) fn fixture_action_title(channel: NonZeroU64) -> &'static str {
    if extent::auto_bounds() {
        return "Use Verified Neighbor for Fixture";
    }
    if EARLIER
        .get()
        .is_some_and(|earlier| earlier.key.channel() == channel)
    {
        "Use as Later Fixture Boundary"
    } else {
        "Use as Earlier Fixture Boundary"
    }
}

pub(crate) fn seed(account: NonZeroU64, workspace: [u32; 2], key: MessageKey) -> Seed {
    if FIXTURE.get().is_some() {
        return Seed::Refused;
    }
    let Some(earlier) = EARLIER.get().filter(|earlier| {
        earlier.account == account
            && earlier.workspace == workspace
            && earlier.key.channel() == key.channel()
    }) else {
        EARLIER.set(Some(EarlierBound {
            account,
            workspace,
            key,
        }));
        return Seed::EarlierSelected;
    };
    let Some(gap) = key
        .message()
        .get()
        .checked_sub(earlier.key.message().get())
        .filter(|&gap| gap >= 4)
    else {
        return Seed::Refused;
    };
    let quarter = gap / 4;
    let members = [1, 2, 3].map(|part| {
        // All three IDs are positive and strictly within the checked bounds.
        MessageKey::new(
            key.channel().get(),
            earlier.key.message().get() + quarter * part,
        )
        .expect("fixture key within verified endpoints")
    });
    if !history::seed_deleted_fixture(account, members) {
        return Seed::Refused;
    }
    // The Workspace fixture drain serializes both endpoint selection and publication
    // under the same fixture lock. No competing seed can enter between them.
    if !extent::live_rows() {
        let _ = FIXTURE.set(Fixture {
            account,
            workspace,
            earlier: earlier.key,
            later: key,
            members,
        });
        extent::request();
    }
    extent::finish_bounds();
    EARLIER.set(None);
    mark(2);
    crate::refresh::redraw();
    Seed::Published
}

pub(crate) fn receipt() -> u8 {
    STAGES.load(Ordering::Acquire)
}

pub(crate) fn extent_receipt() -> u8 {
    extent::receipt()
}

pub(crate) fn tail_measure_receipt() -> Option<serde_json::Value> {
    tail_measure::receipt()
}

pub(crate) fn retained_extent_changed(account: NonZeroU64, key: MessageKey) {
    spoilers::forget(account, key);
    sender::forget(account, key);
    crate::message_logger_fixture::clear_still_fixture(account, key);
    if extent::live_menu() {
        live_menu::cleared(key);
    }
    if FIXTURE
        .get()
        .is_some_and(|fixture| fixture.account == account && fixture.members.contains(&key))
    {
        extent::request();
    }
}

pub(crate) fn still_fixture_available() -> bool {
    NATIVE.get().is_some_and(|native| native.still_fixture)
        && crate::native_ready_image::available()
}

fn mark(stage: u8) {
    if STAGES.fetch_or(stage, Ordering::AcqRel) & stage == 0 {
        history::receipt_changed();
    }
}

unsafe fn authorize_automatic_bound(
    row: Row,
    view: RawEntity,
    earlier: MessageKey,
    window: *mut c_void,
    app: *mut c_void,
) -> bool {
    let Some(native) = NATIVE.get().filter(|native| native.deleted_fixture) else {
        return false;
    };
    let Some((workspace, account)) = crate::message_logger_fixture::boundary_scope(row.key) else {
        return false;
    };
    if !unsafe { native.primary.matches(window, app, &row.pane) }
        || !unsafe {
            crate::message_logger_ui::authenticate_row(
                window,
                app,
                workspace,
                account,
                row.key.channel(),
            )
        }
    {
        return false;
    }
    EARLIER.set(Some(EarlierBound {
        account,
        workspace,
        key: earlier,
    }));
    extent::observe_row(account, workspace, row.key, view);
    crate::message_logger_fixture::stage_boundary(row.key, workspace, account);
    true
}

unsafe extern "C" fn render_row(
    out: *mut RawAnyElement,
    view: *mut c_void,
    window: *mut c_void,
    context: *mut RawContext,
) -> *mut RawAnyElement {
    let native = NATIVE.get().expect("RowView published before attachment");
    let fixture = FIXTURE.get();
    let auto_bounds = extent::auto_bounds();
    if fixture.is_none() && !auto_bounds && !crate::message_logger_fixture::boundary_pending() {
        return unsafe { (native.render)(out, view, window, context) };
    }
    let previous = OBSERVATION.replace(Observation::Empty);
    let opening =
        oldest_body::available().then(|| unsafe { oldest_body::begin_render(window, context) });
    let result = unsafe { (native.render)(out, view, window, context) };
    drop(opening);
    let observed = OBSERVATION.replace(previous);
    if result != out || out.is_null() || context.is_null() || window.is_null() {
        return result;
    }
    let Some(fixture) = fixture else {
        let view = unsafe { (*context).weak };
        if auto_bounds {
            let _ = std::panic::catch_unwind(|| unsafe {
                if let Observation::Row(row) = observed {
                    if let Some(mut layout) = MEASURE_LAYOUT.get()
                        && extent::live_rows()
                    {
                        layout.rendered_view = Some((view, row.key));
                        layout.rendered_rows = layout.rendered_rows.saturating_add(1);
                        MEASURE_LAYOUT.set(Some(layout));
                    }
                    if let Some(earlier) = extent::observe_ordered_row(row, view) {
                        authorize_automatic_bound(row, view, earlier, window, (*context).app);
                    }
                } else if matches!(observed, Observation::Ambiguous) {
                    extent::forget_ordered_row(view);
                }
            });
            return result;
        }
        if let Observation::Row(row) = observed {
            let Some((workspace, account)) = crate::message_logger_fixture::boundary_scope(row.key)
            else {
                return result;
            };
            let _ = std::panic::catch_unwind(|| unsafe {
                let app = (*context).app;
                if native.primary.matches(window, app, &row.pane)
                    && crate::message_logger_ui::authenticate_row(
                        window,
                        app,
                        workspace,
                        account,
                        row.key.channel(),
                    )
                {
                    extent::observe_row(account, workspace, row.key, view);
                    crate::message_logger_fixture::stage_boundary(row.key, workspace, account);
                }
            });
        }
        return result;
    };
    // The verified continuation initializes the Context's weak entity before
    // calling render. Keep only the two key words on the UI thread.
    let key = unsafe { [(*context).weak.lo, (*context).weak.hi] };
    if let Observation::Row(row) = observed
        && row.key == fixture.later
    {
        mark(4);
        let outcome = std::panic::catch_unwind(|| unsafe {
            let app = (*context).app;
            if !native.primary.matches(window, app, &row.pane) {
                return Some(RenderOutcome::PaneRejected);
            }
            mark(8);
            if !crate::message_logger_ui::authenticate_row(
                window,
                app,
                fixture.workspace,
                fixture.account,
                row.key.channel(),
            ) {
                return Some(RenderOutcome::ScopeRejected);
            }
            mark(16);
            row_rendered_during_measurement();
            LAST_VIEW.set(Some(key));
            extent::observe_row(fixture.account, fixture.workspace, row.key, (*context).weak);
            (!extent::constructs_cards()).then(|| decorate_fixture(out, fixture))
        });
        if let Some(outcome) = outcome.unwrap_or(Some(RenderOutcome::BuilderRejected)) {
            record(outcome);
        }
    } else if LAST_VIEW.get() == Some(key) {
        match observed {
            Observation::Empty => record(RenderOutcome::NoConversion),
            Observation::Ambiguous => record(RenderOutcome::Ambiguous),
            Observation::Row(_) => LAST_VIEW.set(None),
            Observation::Outside => {}
        }
    }
    result
}

unsafe fn decorate_fixture(out: *mut RawAnyElement, fixture: &Fixture) -> RenderOutcome {
    let cards = history::retained_fixture_between(
        fixture.account,
        fixture.earlier,
        fixture.later,
        fixture.members,
    );
    if cards.is_empty() {
        cards_visible(0);
        return RenderOutcome::AbsentRevision;
    }
    let mask = cards.iter().fold(0, |mask, (slot, ..)| mask | (1 << slot));
    if !unsafe { render_deleted(out, &cards, mask) } {
        return RenderOutcome::BuilderRejected;
    }
    cards_visible(mask);
    mark(32);
    after_press(WRAPPED_AFTER_PRESS);
    RenderOutcome::Wrapped
}

const fn observer<const MASK: u8, const UP: bool>() -> RcFnVtbl {
    let callback = control_phase::<MASK, UP> as *const c_void;
    RcFnVtbl {
        drop_in_place: discard as *const c_void,
        size: 0,
        align: 1,
        call_once: callback,
        call_mut: callback,
        call: callback,
        extra: ptr::null(),
    }
}

fn observe_show(button: &mut gpui::RawDiv) {
    static DOWN: RcFnVtbl = observer::<SHOW_MASK, false>();
    static UP: RcFnVtbl = observer::<SHOW_MASK, true>();
    if let Some(native) = NATIVE.get() {
        // These stateless phase listeners never consume input.
        unsafe {
            let _ = input::bind_mouse_down_stateless(button, &DOWN);
            let _ = input::bind_mouse_phase_stateless(button, native.mouse_up, &UP);
        }
    }
}

unsafe extern "C" fn control_phase<const MASK: u8, const UP: bool>(
    _: *const u8,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    _: *mut c_void,
) {
    let hovered = unsafe { input::mouse_hitbox_hovered(hitbox, window) };
    let mut gesture = WINDOW_GESTURE.get();
    if UP {
        // Observe sibling delivery too. No MouseUpEvent fields are read.
        let Ok(mut state) = RELEASE.try_lock() else {
            return;
        };
        let Some(release) = state.as_mut() else {
            return;
        };
        if release.sequence != Some(gesture.sequence) {
            return;
        }
        if gesture.queued_releases != 1 || !gesture.queued_client_release {
            if hovered && !release.up_without_matching_queue {
                release.up_without_matching_queue = true;
                history::receipt_changed();
            }
            return;
        }
        match phase {
            1 if release.up_bubble == 0 && release.up_capture & MASK == 0 => {
                release.up_capture |= MASK;
                if hovered {
                    release.up_capture_hovered |= MASK;
                }
            }
            0 if release.up_capture & MASK != 0 && release.up_bubble & MASK == 0 => {
                release.up_bubble |= MASK;
                if hovered {
                    release.up_bubble_hovered |= MASK;
                }
            }
            _ => return,
        }
    } else if hovered && unsafe { input::mouse_down(event) }.is_some_and(|down| down.primary) {
        match phase {
            1 => {
                let window_probe_attached = input::window_probe_attached();
                let before_control = if MASK == SHOW_MASK {
                    let eligible = window_probe_attached
                        && std::panic::catch_unwind(live::opening::can_probe_show).unwrap_or(false);
                    let Some(before) = gesture.take_show_capture(eligible) else {
                        return;
                    };
                    Some(before)
                } else {
                    gesture.before_control.take()
                };
                WINDOW_GESTURE.set(gesture);
                control(PRIMARY_CAPTURE);
                let capture_on_down = input::fixture_capture_owner();
                if let Ok(mut state) = RELEASE.try_lock() {
                    *state = Some(Release {
                        sequence: before_control.map(|_| gesture.sequence),
                        pressed: MASK,
                        window_probe_attached,
                        before_control,
                        capture_on_down,
                        opening_redraw: (MASK == SHOW_MASK).then_some(OpeningRedraw::Requested),
                        ..Release::default()
                    });
                    drop(state);
                    if MASK == SHOW_MASK {
                        crate::refresh::redraw();
                    }
                }
            }
            0 => {
                control(PRIMARY_BUBBLE);
                let capture_on_bubble = input::fixture_capture_owner();
                if let Ok(mut state) = RELEASE.try_lock()
                    && let Some(release) = state.as_mut()
                    && release.pressed == MASK
                    && release
                        .sequence
                        .is_none_or(|sequence| sequence == gesture.sequence)
                {
                    release.down_bubble = true;
                    release.capture_on_bubble = capture_on_bubble;
                }
            }
            _ => return,
        }
    } else {
        return;
    }
    history::receipt_changed();
}

static ISOLATE: RcFnVtbl = RcFnVtbl {
    drop_in_place: discard as *const c_void,
    size: 0,
    align: 1,
    call_once: isolate as *const c_void,
    call_mut: isolate as *const c_void,
    call: isolate as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn discard(_: *mut u8) {}

unsafe extern "C" fn isolate(
    _: *const u8,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    app: *mut c_void,
) {
    if hitbox.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let hovered = unsafe { crate::input::mouse_hitbox_hovered(hitbox, window) };
    if phase == 1 {
        press(if hovered { 2 } else { 1 });
        // The traced row_body menu listener checks phase == Bubble, tests
        // hover and stops propagation itself. A later-painted live sibling
        // can therefore swallow Bubble before our card. Intercept nonprimary
        // presses in Capture. Unknown input stays with the host.
        if hovered && unsafe { crate::input::mouse_down(event) }.is_some_and(|down| !down.primary) {
            unsafe { crate::input::stop_propagation(app) };
            press(4);
            mark(64);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeletedAppearance {
    RedText,
    RedOverlay,
    Unhighlighted,
}

impl DeletedAppearance {
    // The fallback colors for --status-danger and --red-460 in deleteStyleText.css.
    const DANGER: [f32; 4] = [0.0, 0.85, 0.61, 1.0];
    const STRONG: [f32; 4] = [0.0, 0.564, 0.476, 1.0];

    fn saved() -> Self {
        let profile = crate::config::snapshot();
        let style = profile
            .plugins
            .get("MessageLogger")
            .and_then(|entry| entry.settings.get("deleteStyle"));
        Self::from_setting(style)
    }

    fn from_setting(value: Option<&serde_json::Value>) -> Self {
        // The default applies only to a missing option. The source compares
        // the saved value strictly to "text", including on older imports.
        match value {
            Some(value) if value.as_str() != Some("text") => Self::RedOverlay,
            _ => Self::RedText,
        }
    }

    fn file_colors(self) -> ([f32; 4], [f32; 4]) {
        match self {
            Self::RedText => (Self::STRONG, Self::DANGER),
            Self::RedOverlay | Self::Unhighlighted => {
                ([0.0, 0.0, 0.79, 1.0], [0.0, 0.0, 0.64, 1.0])
            }
        }
    }

    fn style_text(self, style: &gpui::Style) {
        if matches!(self, Self::RedText) {
            style.hsla(style.at.text_color, Self::DANGER);
        }
    }
}

/// The ordinary message column starts after the left inset, avatar and gap.
/// These are layout pixels, so GPUI applies the same window scale as the row.
fn message_column(style: &gpui::Style) {
    style.length(style.at.size[0], W_FULL);
    style.length(style.at.padding[3], gpui_px(16.0 + 40.0 + 16.0));
    style.length(style.at.padding[1], gpui_px(16.0));
}

#[allow(clippy::too_many_arguments)]
fn deleted_card<'a>(
    owner: &'a crate::native_div_owner::Prepared,
    author: Option<&embercord_features::message_logger::sender::Presentation>,
    sent_ms: Option<i64>,
    text: &str,
    files: &[history::RetainedFile],
    versions: Option<live::DeletedVersions<'_>>,
    appearance: DeletedAppearance,
    row: live_menu::Record,
) -> Option<crate::native_div_owner::OwnedDiv<'a>> {
    let live_menu::Record { scope, key, .. } = row;
    let card = gpui::v_stack(0.0)?;
    let mut card = unsafe { owner.from_constructed(card) };
    gpui::style_div(unsafe { card.as_mut() }, |style| {
        message_column(style);
        // Match the native two-line row without relying on inherited list
        // metrics during intrinsic measurement or cached menu redraws.
        style.length(style.at.line_height, gpui_px(20.0));
        style.length(style.at.padding[0], gpui_px(4.0));
        style.length(style.at.padding[2], gpui_px(4.0));
        let hover = live_menu::hovered(row);
        if matches!(appearance, DeletedAppearance::RedOverlay) {
            style.solid_background([0.0, 0.85, 0.61, if hover { 0.23 } else { 0.15 }]);
        } else if hover {
            style.solid_background([0.0, 0.0, 0.5, 0.14]);
        }
        if hover {
            style.lengths(&style.at.corner_radii, gpui_px(4.0));
        }
    });
    if !live::bind_card(unsafe { card.as_mut() }, row) {
        return None;
    }
    let card = if let Some(profile) = author {
        sender::with_avatar(owner, card, scope, key, profile)
    } else {
        card
    };
    let mut header = unsafe { owner.from_constructed(gpui::h_row(8.0, false)?) };
    gpui::style_div(unsafe { header.as_mut() }, |style| {
        style.length(style.at.size[0], W_FULL);
        crate::native_controls::wrap_row(style);
    });
    let (heading, size) = author.map_or(("Deleted message", 13.0), |s| (s.name.as_ref(), 16.0));
    let mut title = gpui::private_label(heading, size)?;
    gpui::style_div(&mut title, |style| {
        style.font_weight(600.0);
        // Official Mana still constructs a subtitle when it is empty.
        // Match the native one-line title instead of centering two rows.
        style.length(style.at.size[1], gpui_px(20.0));
        style.length(style.at.line_height, gpui_px(20.0));
        style.length(style.at.min_size[0], gpui_px(0.0));
        appearance.style_text(style);
        crate::native_controls::wrap_text(style, false);
    });
    header = unsafe { owner.from_constructed(gpui::push_div(header.into_raw(), title)) };
    if let Some(tag) = author.and_then(|sender| sender.tag.as_ref()) {
        header = sender::with_tag(owner, header, scope, key, tag);
    }
    let sent_ms = crate::message_logger_ui::original_time(
        sent_ms,
        key.message().get(),
        sent_ms.is_none() && history::requested(),
    );
    if let Some(sent) = sent_ms.and_then(crate::message_logger_ui::message_timestamp) {
        let stamp = if let Some(caption) = caption::element(owner, &sent, caption::Kind::Timestamp)
        {
            caption.into_raw()
        } else {
            let mut stamp = gpui::private_label(&sent, 11.0)?;
            gpui::style_div(&mut stamp, |style| {
                style.length(style.at.size[1], gpui_px(16.0));
                style.length(style.at.line_height, gpui_px(16.0));
                style.hsla(style.at.text_color, [0.62, 0.05, 0.62, 1.0]);
                style.line_clamp(1);
            });
            stamp
        };
        header = unsafe { owner.from_constructed(gpui::push_div(header.into_raw(), stamp)) };
    }
    let card = gpui::push_div(card.into_raw(), header.into_raw());
    let card = unsafe { owner.from_constructed(card) };
    let mut card = if let Some(versions) = versions {
        versions.append(owner, card, text, appearance)?
    } else {
        let label = spoilers::body(owner, scope, key, spoilers::View::Body, text, |style| {
            appearance.style_text(style)
        })?;
        let card = gpui::push_div(card.into_raw(), label.into_raw());
        unsafe { owner.from_constructed(card) }
    };
    for file in files {
        let tile = deleted_file_tile(owner, file, appearance)?;
        card = unsafe { owner.from_constructed(gpui::push_div(card.into_raw(), tile.into_raw())) };
    }
    live::with_shortcut(owner, card, row)
}

fn deleted_file_tile<'a>(
    owner: &'a crate::native_div_owner::Prepared,
    file: &history::RetainedFile,
    appearance: DeletedAppearance,
) -> Option<crate::native_div_owner::OwnedDiv<'a>> {
    let (name_color, size_color) = appearance.file_colors();
    let mut tile = unsafe { owner.from_constructed(gpui::card(2.0, 8.0, 5.0, 0.4)?) };
    gpui::style_div(unsafe { tile.as_mut() }, |style| {
        style.length(style.at.size[0], W_FULL);
        style.hsla(style.at.border_color, [0.0, 0.0, 0.54, 0.45]);
        style.solid_background([0.0, 0.0, 0.5, 0.1]);
    });
    let mut label = gpui::label(&file.filename, 14.0)?;
    gpui::style_div(&mut label, |style| {
        style.hsla(style.at.text_color, name_color);
        crate::native_controls::wrap_text(style, false);
    });
    let tile = gpui::push_div(tile.into_raw(), label);
    let mut tile = unsafe { owner.from_constructed(tile) };
    if let Some(bytes) = file.bytes {
        let mut size = gpui::label(&format!("{bytes} bytes"), 12.0)?;
        gpui::style_div(&mut size, |style| {
            style.hsla(style.at.text_color, size_color);
        });
        tile = unsafe { owner.from_constructed(gpui::push_div(tile.into_raw(), size)) };
    }
    Some(tile)
}

/// # Safety
/// The verified native renderer initialized out and has transferred its sole ownership.
unsafe fn render_deleted(
    out: *mut RawAnyElement,
    cards: &[(usize, MessageKey, String, history::MenuEntry)],
    mask: u8,
) -> bool {
    // A cached native item can already reserve the full composed extent.
    // Reuse the fresh total at the same width instead of adding it twice.
    unsafe {
        assemble_message(
            out,
            cards,
            &[],
            false,
            std::iter::empty(),
            None,
            reserved_extent(mask),
            |owner, (_, key, text, entry)| {
                let scope = crate::message_logger_ui::retained_scope_for_current_session()?;
                if key.channel() != scope.channel {
                    return None;
                }
                deleted_card(
                    owner,
                    None,
                    None,
                    text,
                    &[],
                    None,
                    DeletedAppearance::RedText,
                    live_menu::Record {
                        scope,
                        key: *key,
                        entry: *entry,
                    },
                )
            },
        )
    }
}

/// # Safety
/// The supported native constructor returned the sole owned element at out.
unsafe fn assemble_message<T>(
    out: *mut RawAnyElement,
    cards: impl IntoIterator<Item = T>,
    files: &[history::RetainedFile],
    synthetic_still: bool,
    trailing: impl IntoIterator<Item = T>,
    stock: Option<crate::native_div_owner::OwnedDiv<'static>>,
    height: Option<f32>,
    mut build: impl FnMut(
        &'static crate::native_div_owner::Prepared,
        T,
    ) -> Option<crate::native_div_owner::OwnedDiv<'static>>,
) -> bool {
    let Some(owner) = crate::message_events::current_div_owner() else {
        return false;
    };
    let Some(root) = gpui::v_stack(4.0) else {
        return false;
    };
    let mut root = unsafe { owner.from_constructed(root) };
    let bound_stock = stock.is_some();
    let mut build_child = |item| {
        let mut card = build(owner, item)?;
        if bound_stock {
            gpui::style_div(unsafe { card.as_mut() }, |style| {
                // Native Option<f32>::Some(0.0) at the decoded flex_shrink field.
                style.length(style.at.flex_shrink, 1);
            });
        }
        Some(card)
    };
    for card in cards {
        let Some(card) = build_child(card) else {
            return false;
        };
        let combined = gpui::push_div(root.into_raw(), card.into_raw());
        root = unsafe { owner.from_constructed(combined) };
    }
    let files = if files.is_empty() {
        None
    } else {
        let Some(list) = deleted_file_list(owner, files, synthetic_still) else {
            return false;
        };
        Some(list)
    };
    let trailing: Option<Vec<_>> = trailing.into_iter().map(build_child).collect();
    let Some(trailing) = trailing else {
        return false;
    };
    gpui::style_div(unsafe { root.as_mut() }, |style| {
        style.length(style.at.size[0], W_FULL);
        if let Some(height) = height {
            style.length(style.at.size[1], gpui_px(height));
        }
    });
    if let Some(mut stock) = stock {
        if !gpui::push_any(unsafe { stock.as_mut() }, unsafe { &mut *out }) {
            return false;
        }
        let combined = gpui::push_div(root.into_raw(), stock.into_raw());
        root = unsafe { owner.from_constructed(combined) };
    } else if !gpui::push_any(unsafe { root.as_mut() }, unsafe { &mut *out }) {
        return false;
    }
    if let Some(files) = files {
        let combined = gpui::push_div(root.into_raw(), files.into_raw());
        root = unsafe { owner.from_constructed(combined) };
    }
    for card in trailing {
        let combined = gpui::push_div(root.into_raw(), card.into_raw());
        root = unsafe { owner.from_constructed(combined) };
    }
    gpui::write_any(root.into_raw(), out);
    true
}

fn deleted_file_list<'a>(
    owner: &'a crate::native_div_owner::Prepared,
    files: &[history::RetainedFile],
    synthetic_still: bool,
) -> Option<crate::native_div_owner::OwnedDiv<'a>> {
    let mut root = unsafe { owner.from_constructed(gpui::v_stack(3.0)?) };
    gpui::style_div(unsafe { root.as_mut() }, message_column);
    let mut title = gpui::label("Deleted attachments", 13.0)?;
    if synthetic_still {
        let appearance = DeletedAppearance::saved();
        gpui::style_div(&mut title, |style| appearance.style_text(style));
    }
    let mut list = unsafe { owner.from_constructed(gpui::push_div(root.into_raw(), title)) };
    for file in files {
        // Only the attachment was removed. Its host message is still live.
        let tile = deleted_file_tile(owner, file, DeletedAppearance::Unhighlighted)?;
        list = unsafe { owner.from_constructed(gpui::push_div(list.into_raw(), tile.into_raw())) };
    }
    if synthetic_still && let Some(preview) = gpui::v_stack(0.0) {
        let mut preview = unsafe { owner.from_constructed(preview) };
        gpui::style_div(unsafe { preview.as_mut() }, |style| {
            style.lengths(&style.at.size, gpui_px(32.0));
        });
        if unsafe { still_image::append_fixture(preview.as_mut()) } {
            list = unsafe {
                owner.from_constructed(gpui::push_div(list.into_raw(), preview.into_raw()))
            };
            crate::message_logger_fixture::still_appended();
        }
    }
    Some(list)
}

#[cfg(test)]
mod deleted_appearance_tests {
    use super::DeletedAppearance::{self, *};
    use serde_json::json;

    #[test]
    fn message_logger_settings_reach_the_row_and_restart_latches() {
        use crate::{
            config, message_logger_background as history, plugin_settings::private_restart,
        };
        use embercord_features::message_logger::MessageKey;
        use std::num::NonZeroU64;

        private_restart::isolated(
            "message_logger_rows::deleted_appearance_tests::message_logger_settings_reach_the_row_and_restart_latches",
            |restarted| {
                let profile = config::snapshot();
                history::configure_attachments(&profile);
                super::live::latch_grouping();
                let account = NonZeroU64::MIN;
                let channel = NonZeroU64::new(21).unwrap();
                let session = history::bind_workspace([1, 2], account).unwrap();
                assert!(!history::has_channel_history(session, channel));
                let key = MessageKey::new(channel.get(), 1).unwrap();
                let revisions = || {
                    history::row_history(
                        account,
                        key,
                        None,
                        true,
                        true,
                        history::inline_edits_enabled(&config::snapshot()),
                    )
                    .revisions
                    .len()
                };
                if !restarted {
                    assert_eq!(DeletedAppearance::saved(), RedText);
                    history::seed_conversation_fixture(account, channel);
                    assert_eq!(revisions(), 1);
                    private_restart::change_logger_options();
                }
                let saved = config::snapshot();
                assert_eq!(DeletedAppearance::saved(), RedOverlay);
                let capture = history::capture_options(&saved);
                assert!(capture.edits.ignore_self);
                assert_eq!(capture.edits.ignore_channels, "31,33");
                assert!(!history::inline_edits_enabled(&saved));
                assert_eq!(revisions(), 0);
                assert_eq!(history::has_channel_history(session, channel), !restarted);
                history::configure_attachments(&saved);
                super::live::latch_grouping();
                assert_eq!(super::live::grouping_enabled(), restarted);
                assert_eq!(history::retain_removed_attachments_enabled(), !restarted);
            },
        );
    }

    #[test]
    fn only_a_missing_setting_or_explicit_text_selects_red_text() {
        assert_eq!(DeletedAppearance::from_setting(None), RedText);
        assert_eq!(
            DeletedAppearance::from_setting(Some(&json!("text"))),
            RedText
        );
        for value in [json!("overlay"), json!("TEXT"), json!(null), json!(false)] {
            assert_eq!(DeletedAppearance::from_setting(Some(&value)), RedOverlay);
        }
    }

    #[test]
    fn retained_file_name_and_size_follow_their_own_row() {
        let (name, size) = RedText.file_colors();
        assert_eq!(name, [0.0, 0.564, 0.476, 1.0]);
        assert_eq!(size, [0.0, 0.85, 0.61, 1.0]);
        let neutral = ([0.0, 0.0, 0.79, 1.0], [0.0, 0.0, 0.64, 1.0]);
        assert_eq!(Unhighlighted.file_colors(), neutral);
        assert_eq!(RedOverlay.file_colors(), neutral);
        assert_eq!(RedText.file_colors(), (name, size));
    }
}

#[cfg(test)]
mod opening_press_tests {
    use super::{
        OpeningEvent::{self, *},
        OpeningRedraw::*,
        Release, SHOW_MASK, WindowGesture, WindowSignals,
    };

    fn renderer_only(rebuilt: bool) -> OpeningEvent {
        Rebuild {
            renderer_only: true,
            rebuilt,
        }
    }

    fn pressed() -> (WindowGesture, Release) {
        let mut gesture = WindowGesture {
            sequence: 12,
            before_control: Some(WindowSignals::default()),
            ..WindowGesture::EMPTY
        };
        assert!(gesture.take_show_capture(false).is_none());
        let before = gesture.take_show_capture(true).unwrap();
        assert!(gesture.take_show_capture(true).is_none());
        let release = Release {
            sequence: Some(gesture.sequence),
            before_control: Some(before),
            pressed: SHOW_MASK,
            opening_redraw: Some(Requested),
            ..Release::default()
        };
        (gesture, release)
    }

    #[test]
    fn show_requires_fresh_renewal_and_renderer_only_rebuild_before_paired_release() {
        let (mut gesture, mut release) = pressed();
        release.note_opening(gesture, renderer_only(true));
        assert_eq!(release.opening_redraw, Some(Requested));
        release.note_opening(gesture, Renewal(true));
        release.note_opening(
            gesture,
            Rebuild {
                renderer_only: false,
                rebuilt: true,
            },
        );
        assert_eq!(release.opening_redraw, Some(Renewed));
        let mut too_late = release;
        assert!(release.note_opening(gesture, renderer_only(true)));
        assert_eq!(release.opening_redraw, Some(RendererOnlyRebuilt));
        assert!(!release.note_show_completion(gesture));
        gesture.queued_releases = 1;
        assert!(!too_late.note_opening(gesture, renderer_only(true)));
        assert_eq!(too_late.opening_redraw, Some(Renewed));
        assert!(!release.note_opening(gesture, Cancel));
        assert!(!release.note_show_completion(gesture));
        gesture.queued_client_release = true;
        assert!(release.note_show_completion(gesture));
        assert!(!release.note_show_completion(gesture));
        assert_eq!(release.completed, SHOW_MASK);
    }

    #[test]
    fn declined_cancelled_or_unrelated_redraw_cannot_pass() {
        let (gesture, mut release) = pressed();
        let other = WindowGesture {
            sequence: 13,
            ..gesture
        };
        assert!(!release.note_opening(other, Renewal(true)));
        release.note_opening(gesture, Renewal(true));
        for (event, expected) in [
            (Renewal(false), RenewalDeclined),
            (renderer_only(false), RendererOnlyDeclined),
            (Cancel, Cancelled),
        ] {
            let mut declined = release;
            declined.note_opening(gesture, event);
            declined.note_opening(gesture, Renewal(true));
            declined.note_opening(gesture, renderer_only(true));
            assert_eq!(declined.opening_redraw, Some(expected));
        }
        let other_up = WindowGesture {
            queued_releases: 1,
            queued_client_release: true,
            ..other
        };
        assert!(!release.note_show_completion(other_up));
        assert_eq!(release.completed, 0);
    }
}

