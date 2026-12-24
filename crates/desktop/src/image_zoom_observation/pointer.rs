//! Guarded input observation for the selected still in the stock viewer.
use serde::{Deserialize, Serialize};
use super::{
    Arguments, Still, continuity::Current, direct, paint, pinned, press, unobscured_still, word,
};
use crate::{
    composer_lifecycle::mounted::frame,
    composer_lifecycle_locators::{self, DrawFrame},
    config,
    input::{self, PointerAction, WindowPointer},
    native_paint::{self, Rect},
    reference_scan::ReferenceScan,
};
use embercord_core::Profile;
use embercord_features::image_zoom::{HeldLens, LensGeometry, Options, SampleRect, SavedValue};
use phoenix_hook::image::Image;
use std::{cell::RefCell, ffi::c_void, sync::OnceLock};

const PLATFORM: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui-pre-windows/src\\window.rs";
const CURRENT_PLATFORM: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui_platform_windows/src\\window.rs";

pub(super) fn requested() -> bool {
    std::env::var_os("EMBERCORD_OFFICIAL_IMAGE_VIEWER_POINTER_PROBE")
        .is_some_and(|value| value == "1")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    draw: DrawFrame,
    platform: PlatformBinding,
    press: press::Prepared,
    release: Option<press::ReleasePrepared>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformBinding {
    table: usize,
    data: usize,
    hwnd: usize,
    window_key: usize,
    scale: usize,
    activity: usize,
    draw_activity: usize,
}

fn table_at(scan: &ReferenceScan<'_, '_>, lea: usize) -> Option<usize> {
    let bytes = scan.read(lea, 7)?.strip_prefix(b"\x48\x8d\x05")?;
    let table = (lea + 7).checked_add_signed(i32::from_le_bytes(bytes.try_into().ok()?) as isize)?;
    (scan.read_usize(table + 8)? == 8 && scan.read_usize(table + 0x10)? == 8).then_some(table)
}

fn legacy_platform(scan: &ReferenceScan<'_, '_>) -> Option<PlatformBinding> {
    let references = scan.source_code_refs(PLATFORM, 651, 25);
    let [reference] = references.as_slice() else {
        return None;
    };
    let open = pinned(
        scan,
        reference.function,
        0x1bc6,
        "8eaf3a33305fd313e9f6e340daa99dd08ab53c5002ce8894a2d6304dcbf468c8",
    )?;
    let table = table_at(scan, open + 0x1a25)?;
    pinned(
        scan,
        scan.read_usize(table + 0x68)?,
        0x1ce,
        "3adf58a89e034fce4af6c1104cc46a8e7516278e7f3a5e5012a696c96ed192e8",
    )?;
    pinned(
        scan,
        scan.read_usize(table + 0xd8)?,
        0x1e,
        "9a2b75fce9530dc598b00902186ed1916c29c2d718d6efed1876d1a2b9fa641b",
    )?;
    Some(PlatformBinding {
        table,
        data: 0x37b0,
        hwnd: 0x1ab8,
        window_key: 0x3780,
        scale: 0x19e0,
        activity: 0x3880,
        draw_activity: 0xdf0,
    })
}

/// Bodies of the current Windows platform owner route.
/// 2.0.102170 keeps every length and offset; only bodies holding relocated
/// references differ. One build's set is used for the whole route.
struct Platform101989 {
    open: &'static str,
    owner: &'static str,
    resize: &'static str,
    active: &'static str,
}

const PLATFORM101989_BUILDS: [Platform101989; 2] = [
    // Official Phoenix 2.0.101989.
    Platform101989 {
        open: "f790844d9d73b71994fdaea90c1474bde59e289a4a89e51b274dfe5b92bf9af7",
        owner: "cede708ec82a012a1caf1be80854367847a46f3937b3de3eb8cc332449312e64",
        resize: "90b25999cb7fe32f145013c494839ed1e37d718e0fa3eb768ce7da1ae5f9ee88",
        active: "00a2df4d57b96387f5a891cbd841028c8421f3f743a62e9e0188f7eaf75c8c6b",
    },
    // Official Phoenix 2.0.102170.
    Platform101989 {
        open: "9bc577abeff6eac0602189664bc986077647296708b4e28bd89b31e2d1ee1901",
        owner: "19415682e015dbda2773de7e3d757555fbc5a61bdcb5a922aa08a78a09dfe6d9",
        resize: "8c315fc68f19ba3bcb4e0778cce53434ec3b232ad642919aaf7840de7483bb55",
        active: "0819485abbdae2d7791271b5c65058cb4407c521b09d6a954966cd0bb6b80643",
    },
];

fn current_platform(
    scan: &ReferenceScan<'_, '_>,
    draw: usize,
    d: &Platform101989,
) -> Option<PlatformBinding> {
    // The verified GPUI draw reads the Windows Box, copies the native
    // activity flag into its frame and borrows the current Window handle.
    if scan.read(draw + 0x10b, 7)? != b"\x48\x8b\x8e\x88\x39\x00\x00"
        || scan.read(draw + 0x119, 7)? != b"\x48\x8b\x86\x90\x39\x00\x00"
        || scan.read(draw + 0xeb9, 17)?
            != b"\x48\x8b\x82\x08\x3b\x00\x00\x0f\xb6\x40\x10\x88\x82\xf8\x1c\x00\x00"
        || scan.read(draw + 0x1ad5, 8)? != b"\xf3\x0f\x6f\x81\x58\x39\x00\x00"
    {
        return None;
    }

    // Phoenix 2.0.101989 constructs the boxed platform owner in the
    // caller of Windows window creation. Its two words are returned together.
    let references = scan.source_code_refs(CURRENT_PLATFORM, 650, 25);
    let [reference] = references.as_slice() else {
        return None;
    };
    let open = pinned(
        scan,
        reference.function,
        0x1547,
        d.open,
    )?;
    if reference.line.addr != open + 0x1538 {
        return None;
    }
    let callers = scan.code_refs(open..open + 1);
    let [reference] = callers.as_slice() else {
        return None;
    };
    let owner = pinned(
        scan,
        reference.function,
        0x84d,
        d.owner,
    )?;
    if reference.line.addr != owner + 0x468 || direct(scan, owner + 0x468)? != open {
        return None;
    }
    let table = table_at(scan, owner + 0x79a)?;
    // The resize and active-window slots use the same boxed native owner.
    pinned(
        scan,
        scan.read_usize(table + 0x68)?,
        0x1f3,
        d.resize,
    )?;
    pinned(
        scan,
        scan.read_usize(table + 0xe0)?,
        0x1e,
        d.active,
    )?;
    Some(PlatformBinding {
        table,
        data: 0x3988,
        hwnd: 0x1b10,
        window_key: 0x3958,
        scale: 0x1a30,
        activity: 0x3b08,
        draw_activity: 0x1cf8,
    })
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    render_adapter: usize,
    media: usize,
) -> Result<Prepared, String> {
    let draw = composer_lifecycle_locators::locate_draw_frame(scan)?;
    let mut current = PLATFORM101989_BUILDS
        .iter()
        .filter_map(|d| current_platform(scan, draw.draw, d));
    let platform = current
        .next()
        .filter(|_| current.next().is_none())
        .or_else(|| legacy_platform(scan))
        .ok_or("official viewer Windows platform table changed")?;
    let press = press::prepare(scan, draw.draw, render_adapter, media)
        .ok_or("official stock viewer primary press route changed")?;
    let release = press
        .requires_release()
        .then(|| {
            press::prepare_release(scan, &press, media)
                .ok_or("official fitted image release changed")
        })
        .transpose()?;
    Ok(Prepared {
        release,
        draw,
        platform,
        press,
    })
}

static PROBE: OnceLock<Prepared> = OnceLock::new();

pub(super) fn attach(image: &Image<'static>, mut prepared: Prepared) -> Result<(), String> {
    let draw = prepared.draw;
    let release = prepared.release.take();
    PROBE
        .set(prepared)
        .map_err(|_| "official viewer pointer probe already configured")?;
    let prepared = PROBE
        .get()
        .ok_or("official viewer pointer probe unavailable")?;
    press::attach(image, &prepared.press, observe_press)?;
    if let Some(release) = release {
        press::attach_release(image, release, claim_release)?;
    }
    input::observe_pointer(observe)?;
    // SAFETY: this signed GPUI draw activation is shared with the composer and
    // published while the native process is suspended.
    unsafe { frame::attach_draw(image, draw) }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetActiveWindow() -> isize;
    fn GetForegroundWindow() -> isize;
    fn GetCapture() -> isize;
    fn GetClientRect(window: isize, rect: *mut [i32; 4]) -> i32;
    fn InvalidateRect(window: isize, rect: *const c_void, erase: i32) -> i32;
}

#[derive(Clone, Copy, PartialEq)]
struct Platform {
    hwnd: isize,
    owner: usize,
    window_key: usize,
    scale: f32,
    viewport: [u8; 8],
}

impl Platform {
    fn read(window: usize, binding: &PlatformBinding) -> Option<Self> {
        if word(window, binding.data + 8)? != binding.table {
            return None;
        }
        paint::note(1 << 27);
        let data = word(window, binding.data)?;
        let owner = word(data, 0)?;
        if owner == 0 || !owner.is_multiple_of(8) {
            return None;
        }
        let platform = Self {
            hwnd: word(owner, binding.hwnd)? as isize,
            owner,
            window_key: word(window, binding.window_key)?,
            scale: f32::from_le_bytes(native_paint::read(owner, binding.scale)?),
            viewport: paint::layout()?.viewport(window)?,
        };
        paint::note(1 << 28);
        let activity = word(window, binding.activity)?;
        (platform.window_key != 0
            && platform.scale.is_finite()
            && platform.scale > 0.0
            && native_paint::read::<1>(activity, 0x10)? == [1]
            && native_paint::read::<1>(window, binding.draw_activity)? == [1]
            && platform.is_current())
        .then_some(platform)
    }

    fn is_current(self) -> bool {
        // SAFETY: the two Win32 queries only inspect the active window.
        self.hwnd != 0
            && unsafe { GetActiveWindow() == self.hwnd && GetForegroundWindow() == self.hwnd }
            && input::matches_platform_window(self.hwnd, self.owner)
    }

    fn has_capture(self) -> bool {
        // SAFETY: query only. Stock viewer input owns Windows capture.
        unsafe { GetCapture() == self.hwnd }
    }

    fn contains_client(self, [x, y]: [i16; 2]) -> bool {
        let mut rect = [0; 4];
        // SAFETY: Win32 writes one RECT into the bounded output.
        (unsafe { GetClientRect(self.hwnd, &mut rect) != 0 })
            && (rect[0]..rect[2]).contains(&i32::from(x))
            && (rect[1]..rect[3]).contains(&i32::from(y))
    }

    fn redraw(self) {
        if self.is_current() {
            // SAFETY: invalidate the verified Window's update region. This
            // schedules normal paint without dispatching a native draw here.
            unsafe { InvalidateRect(self.hwnd, std::ptr::null(), 0) };
        }
    }

    fn logical(self, point: [i16; 2]) -> [f32; 2] {
        point.map(|axis| f32::from(axis) / self.scale)
    }
}

#[derive(Clone, Copy, PartialEq)]
struct Viewer {
    alternate_layout: bool,
    linked_rect: Option<press::Bounds>,
    window: usize,
    key: usize,
    map: usize,
    still: Still,
}

#[derive(Clone, Copy)]
struct Paint {
    fitted: press::Bounds,
    tile: press::Bounds,
    visible: Rect,
    clip: Option<[u8; 16]>,
    // Comparison only. A nonzero owner comes from GPUI. Zero is reserved
    // for the linked compositor surface, which has no readable bitmap.
    owner: usize,
    image: u64,
    animation_index: Option<u64>,
}

#[derive(Clone, Copy)]
struct Target {
    viewer: Viewer,
    platform: Platform,
    listener: press::Listener,
    paint: Paint,
}

impl Paint {
    // At fit size the whole destination lies inside its visible area.
    // Allow a subpixel discrepancy from GPUI pixel snapping, but never
    // treat a panned, clipped or enlarged alternate image as fitted.
    fn fully_visible(self) -> bool {
        let (origin, size) = self.visible.logical_bounds();
        (0..2).all(|axis| {
            let start = f64::from(self.fitted.origin[axis]);
            let end = start + f64::from(self.fitted.size[axis]);
            (start - origin[axis]).abs() < 1.0 && (end - (origin[axis] + size[axis])).abs() < 1.0
        })
    }
}

impl Target {
    fn contains(self, point: [f32; 2]) -> bool {
        self.paint.visible.contains(point) && self.listener.contains(point)
    }

    /// The new target has already passed the current rendered membership
    /// check. Only a fresh qualified paint may replace its old listener.
    /// True identifies a freshly rebuilt listener with unchanged ownership.
    fn continues(self, previous: Self, source: FrameSource) -> Result<bool, HoldLoss> {
        if self.viewer != previous.viewer {
            return Err(HoldLoss::Viewer);
        }
        if self.platform != previous.platform {
            return Err(HoldLoss::Platform);
        }
        if (self.paint.owner, self.paint.image) != (previous.paint.owner, previous.paint.image) {
            return Err(HoldLoss::Image);
        }
        if self.paint.fitted != previous.paint.fitted
            || self.paint.tile != previous.paint.tile
            || self.paint.clip != previous.paint.clip
        {
            return Err(HoldLoss::Geometry);
        }
        if self.listener == previous.listener {
            return Ok(false);
        }
        if source == FrameSource::Retained {
            return Err(HoldLoss::RetainedListener);
        }
        if !self.listener.same_region(previous.listener) {
            return Err(HoldLoss::Geometry);
        }
        Ok(true)
    }
}

#[derive(Default)]
struct Draw {
    magnified: Option<Magnified>,
    window: usize,
    viewer: Option<Viewer>,
    paint: Option<Paint>,
    ready: Option<(usize, u64)>,
    waiting_for_paint: bool,
    refused: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HoldLoss {
    Guard,
    NativeCancel,
    Scope,
    Draw,
    Build,
    Listener,
    RetainedListener,
    Viewer,
    Platform,
    Image,
    Geometry,
    Capture,
    Button,
}

#[derive(Clone, Copy, Default)]
struct Receipt {
    composed_shown: bool,
    composed_visible: bool,
    fresh_frames: u8,
    retained_frames: u8,
    missing_listener: u8,
    different_window: u8,
    retired_frames: u8,
    queued_down: u8,
    queued_up: u8,
    eligible_down: u8,
    eligible_up: u8,
    sent_buttons: u8,
    canceled_before_press: u8,
    typed_down_entered: u8,
    return_chain: u8,
    same_viewer: u8,
    same_hitbox: u8,
    same_point: u8,
    captured: u8,
    inside_press: u8,
    queued_outside_release: u8,
    outside_refused: u8,
    cleared: u8,
    lens_releases: u8,
    moved_lens_samples: u8,
    wheel_lens_samples: u8,
    shift_wheel_lens_samples: u8,
    wheel_zoom_save_intents: u8,
    wheel_size_save_intents: u8,
    hidden_lens_samples: u8,
    fresh_lens_samples: u8,
    lens_sample_visible: bool,
    fresh_listener_handoffs: u8,
    hold_losses: [u8; HoldLoss::Button as usize + 1],
}

fn increment(value: &mut u8) {
    *value = value.saturating_add(1);
}

#[derive(Default)]
struct WheelSaveRecorder {
    zoom: Option<(f64, u8)>,
    size: Option<(f64, u8)>,
}

impl WheelSaveRecorder {
    fn record(&mut self, value: SavedValue) {
        let (slot, value) = match value {
            SavedValue::Zoom(value) => (&mut self.zoom, value),
            SavedValue::Size(value) => (&mut self.size, value),
        };
        let count = slot.map_or(0, |(_, count)| count).saturating_add(1);
        *slot = Some((value, count));
    }
}

fn guarded_options(profile: Option<&Profile>) -> Options {
    let defaults = Options::default();
    let Some(preference) = profile.and_then(|profile| profile.plugins.get("ImageZoom")) else {
        return defaults;
    };
    let settings = &preference.settings;
    let boolean = |key| settings.get(key).and_then(|value| value.as_bool());
    let number = |key, range: std::ops::RangeInclusive<f64>| {
        settings
            .get(key)
            .and_then(|value| value.as_f64())
            .filter(|value| range.contains(value))
    };
    Options {
        save_zoom_values: boolean("saveZoomValues").unwrap_or(defaults.save_zoom_values),
        invert_scroll: boolean("invertScroll").unwrap_or(defaults.invert_scroll),
        nearest_neighbour: boolean("nearestNeighbour").unwrap_or(defaults.nearest_neighbour),
        square: boolean("square").unwrap_or(defaults.square),
        // A wheel value saved by the source can exceed the slider maxima.
        zoom: number("zoom", 1.0..=f64::MAX).unwrap_or(defaults.zoom),
        size: number("size", 50.0..=f64::MAX).unwrap_or(defaults.size),
        zoom_speed: number("zoomSpeed", 0.1..=5.0).unwrap_or(defaults.zoom_speed),
    }
}

fn wheel_options(held: Options, profile: Option<&Profile>) -> Options {
    let Some(profile) = profile else {
        return Options {
            save_zoom_values: false,
            ..held
        };
    };
    let current = guarded_options(Some(profile));
    Options {
        invert_scroll: current.invert_scroll,
        zoom_speed: current.zoom_speed,
        save_zoom_values: current.save_zoom_values,
        ..held
    }
}

struct Held {
    magnified: Option<Magnified>,
    lens: HeldLens,
    options: Options,
}

impl Held {
    fn press(target: Target, point: [f32; 2], profile: Option<&Profile>) -> Option<Self> {
        let options = guarded_options(profile);
        let lens = HeldLens::press(
            point.map(f64::from),
            target.paint.fitted.origin.map(f64::from),
            target.paint.fitted.size.map(f64::from),
            options,
        )?;
        Some(Self {
            lens,
            options,
            magnified: None,
        })
    }
}

#[derive(Default)]
struct State {
    drawing: Option<Draw>,
    frame: Current<Target, Held>,
    pending: Option<[f32; 2]>,
    // At most one stock zoom can belong to the completed visible lens.
    release: Option<(Target, [f32; 2])>,
    // Diagnostic transport scope only. It confers no input permission.
    last_window: Option<isize>,
    // Guarded test output. The live lens and committed profile never read these values.
    wheel_saves: WheelSaveRecorder,
    #[cfg(not(feature = "native-development-hooks"))]
    wheel_change: Option<SavedValue>,
    // Local settings feedback about the last fitted photo, with no identity or path.
    last_photo: Option<&'static str>,
    last_gesture: Option<&'static str>,
    animation_advanced: bool,
    nearest_shown: bool,
    receipt: Receipt,
}

impl State {
    /// An owned logical sample for the qualified current frame. During a
    /// draw, the old frame is comparison-only until publication succeeds.
    fn sample(&self) -> Option<LensGeometry> {
        self.frame.held()?.lens.visible()
    }

    fn snapshot(&self) -> Receipt {
        Receipt {
            lens_sample_visible: self.sample().is_some(),
            wheel_zoom_save_intents: self.wheel_saves.zoom.map_or(0, |(_, count)| count),
            wheel_size_save_intents: self.wheel_saves.size.map_or(0, |(_, count)| count),
            ..self.receipt
        }
    }

    fn update_held(
        &mut self,
        event: WindowPointer,
        verify: impl FnOnce(Platform) -> Result<(), HoldLoss>,
        wheel_options_now: impl FnOnce(Options) -> Options,
    ) -> Option<Platform> {
        // Movement and wheel cannot start a hold or disturb a queued press.
        if !event.queued || self.last_window != Some(event.window) || !self.frame.holding() {
            return None;
        }
        let (point, primary_down, wheel) = match event.action {
            PointerAction::Move {
                point,
                primary_down,
            } => (point, primary_down, None),
            PointerAction::Wheel {
                point,
                primary_down,
                delta_y,
                shift,
            } => (point, primary_down, Some((delta_y, shift))),
            _ => return None,
        };
        let Some(target) = self.frame.input_target() else {
            self.cancel_hold(HoldLoss::Draw);
            return None;
        };
        let platform = target.platform;
        if platform.hwnd != event.window {
            return None;
        }
        let before = self.sample();
        if let Some(reason) = verify(platform)
            .err()
            .or((!primary_down).then_some(HoldLoss::Button))
        {
            self.cancel_hold(reason);
            return before.is_some().then_some(platform);
        }

        let point = platform.logical(point);
        let point = target.contains(point).then(|| point.map(f64::from));
        let Held { lens, options, .. } = self.frame.held_mut()?;
        let origin = target.paint.fitted.origin.map(f64::from);
        let size = target.paint.fitted.size.map(f64::from);
        let options = *options;
        let (changed, saved) = match wheel {
            None => (lens.move_to(point, origin, size, options), None),
            Some((delta_y, shift)) if delta_y.is_finite() => {
                let options = if point.is_some() {
                    wheel_options_now(options)
                } else {
                    options
                };
                lens.wheel(point, origin, size, delta_y, shift, options)
            }
            Some(_) => (false, None),
        };
        if let Some(saved) = saved {
            self.wheel_saves.record(saved);
            #[cfg(not(feature = "native-development-hooks"))]
            {
                self.wheel_change = Some(saved);
            }
        }
        if !changed {
            return None;
        }
        let samples = match (lens.visible().is_some(), wheel) {
            (false, _) => &mut self.receipt.hidden_lens_samples,
            (true, Some((_, false))) => &mut self.receipt.wheel_lens_samples,
            (true, Some((_, true))) => &mut self.receipt.shift_wheel_lens_samples,
            (true, None) => &mut self.receipt.moved_lens_samples,
        };
        increment(samples);
        Some(platform)
    }

    fn reject_paint(&mut self, window: usize) {
        if let Some(draw) = self.drawing.as_mut().filter(|draw| draw.window == window) {
            draw.refused = true;
        }
    }

    fn finish_hold(&mut self, target: Target, point: [f32; 2], captured: bool) -> bool {
        self.release = None;
        if self.frame.release().is_none() {
            return false;
        }
        if captured && self.receipt.composed_visible && target.contains(point) {
            paint::note(1 << 31);
            self.release = Some((target, point));
        }
        true
    }

    fn cancel_pending(&mut self) {
        self.release = None;
        if self.pending.take().is_some() {
            increment(&mut self.receipt.canceled_before_press);
        }
    }

    fn cancel_hold(&mut self, reason: HoldLoss) -> bool {
        if self.frame.release().is_none() {
            return false;
        }
        increment(&mut self.receipt.hold_losses[reason as usize]);
        true
    }

    fn retire(&mut self, reason: HoldLoss) -> bool {
        self.drawing = None;
        self.cancel_pending();
        let canceled = self.cancel_hold(reason);
        if self.frame.retire() {
            increment(&mut self.receipt.retired_frames);
        }
        canceled
    }

    fn publish_frame(&mut self, target: Target, source: FrameSource, captured: bool) -> bool {
        let changed = if self.frame.holding() {
            let continuity = self
                .frame
                .prior()
                .ok_or(HoldLoss::Draw)
                .and_then(|previous| target.continues(previous, source));
            match continuity {
                Err(reason) => self.cancel_hold(reason),
                Ok(_) if !captured => self.cancel_hold(HoldLoss::Capture),
                Ok(true) => {
                    let first = self.receipt.fresh_listener_handoffs == 0;
                    increment(&mut self.receipt.fresh_listener_handoffs);
                    first
                }
                Ok(false) => false,
            }
        } else {
            false
        };
        // Any displaced hold was canceled above. A previously retired hold
        // cannot be revived by either kind of completed draw.
        if self.frame.holding()
            && self.receipt.composed_visible
            && let Some(previous) = self.frame.prior()
            && let (Some(a), Some(b)) =
                (previous.paint.animation_index, target.paint.animation_index)
            && a != b
        {
            self.animation_advanced = true;
        }
        self.frame.publish(target, |_| true);
        changed
    }
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

#[cfg(not(feature = "native-development-hooks"))]
pub(super) fn viewer_status() -> Option<&'static str> {
    STATE.with_borrow(|state| state.last_gesture.or(state.last_photo))
}

struct Magnified {
    lens: LensGeometry,
    view: super::viewport::Projection,
    // Output pixels only, released with the current hold.
    pixels: std::rc::Rc<Vec<u8>>,
}

impl Target {
    fn projection(self, lens: LensGeometry) -> Option<super::viewport::Projection> {
        let platform = self.platform;
        let fitted = self.paint.fitted;
        let (origin, size) = self.paint.visible.logical_bounds();
        super::viewport::project(
            lens,
            SampleRect {
                origin: fitted.origin.map(f64::from),
                size: fitted.size.map(f64::from),
            },
            SampleRect { origin, size },
            platform.scale.into(),
            super::composed::client(platform.hwnd)?,
        )
    }

    fn confirms_source(self, draw: &Draw, window: usize, owner: usize, image: u64) -> bool {
        !self.viewer.still.linked()
            && !draw.refused
            && !draw.waiting_for_paint
            && draw.window == window
            && self.viewer.window == window
            && draw.viewer == Some(self.viewer)
            && draw.ready == Some((owner, image))
            && draw.paint.is_some_and(|paint| {
                (paint.owner, paint.image) == (owner, image)
                    && (self.paint.owner, self.paint.image) == (owner, image)
                    && self.paint.fitted == paint.fitted
                    && self.paint.tile == paint.tile
                    && self.paint.clip == paint.clip
                    && self.paint.visible.logical_bounds() == paint.visible.logical_bounds()
            })
    }
}

pub(super) fn drawing_nearest() -> bool {
    STATE.with_borrow(|state| {
        state
            .frame
            .drawing_hold()
            .and_then(|held| held.lens.visible())
            .is_some_and(|lens| lens.nearest_neighbour)
    })
}

/// # Safety
/// Called only during the synchronous signed paint of the named image. Its
/// native owner must keep the decoded single-frame raster alive until return.
pub(super) unsafe fn sample_nearest(window: usize, frame: &native_paint::ReadyImage, image: u64) {
    use super::{raster, viewport};
    let Some((target, lens)) = STATE.with_borrow(|state| {
        let target = state.frame.prior()?;
        let lens = state.frame.drawing_hold()?.lens.visible()?;
        (lens.nearest_neighbour
            && target.confirms_source(state.drawing.as_ref()?, window, frame.owner, image))
        .then_some((target, lens))
    }) else {
        return;
    };
    if !target.platform.is_current() || !target.platform.has_capture() {
        return;
    }
    let Some(view) = target.projection(lens) else {
        return;
    };
    let Some((crop, size)) = viewport::raster_crop(view, lens, target.platform.scale.into()) else {
        return;
    };
    let Some(bytes) = raster::output_bytes(size) else {
        return;
    };
    let mut pixels = vec![0; bytes];
    // SAFETY: the live paint and the previously admitted, captured selection
    // agree on the source, owner, image ID, fitted rectangle and visible clip.
    if unsafe {
        raster::sample_current(
            native_paint::Layout::Current,
            frame,
            crop,
            size,
            &mut pixels,
        )
    }
    .is_none()
    {
        return;
    }
    STATE.with_borrow_mut(|state| {
        if let Some(draw) = state.drawing.as_mut()
            && target.confirms_source(draw, window, frame.owner, image)
        {
            draw.magnified = Some(Magnified {
                lens,
                view,
                pixels: std::rc::Rc::new(pixels),
            });
        }
    });
}

fn compose() {
    use super::composed;
    let sample = STATE.with_borrow(|state| {
        let target = state.frame.input_target()?;
        let lens = state.sample()?;
        let mag = state
            .frame
            .held()?
            .magnified
            .as_ref()
            .filter(|mag| mag.lens == lens)
            .map(|mag| (mag.view, mag.pixels.clone()));
        Some((target, lens, mag))
    });
    let projection = sample.and_then(|(target, lens, mag)| {
        let platform = target.platform;
        if !platform.is_current()
            || !platform.has_capture()
            || config::active_profile("ImageZoom").is_none()
        {
            return None;
        }
        let view = target.projection(lens)?;
        let pixels = mag
            .filter(|(prior, _)| *prior == view)
            .map(|(_, pixels)| pixels);
        Some((platform.hwnd, view, pixels))
    });
    // User32 can synchronously re-enter the input observer. All state and
    // configuration borrows must end before creating or moving the lens.
    let nearest = projection.as_ref().is_some_and(|(hwnd, view, pixels)| {
        pixels
            .as_ref()
            .is_some_and(|p| composed::publish_raster(*hwnd, *view, p))
    });
    let visible = nearest || composed::publish(projection.map(|(hwnd, view, _)| (hwnd, view)));
    STATE.with_borrow_mut(|state| {
        state.receipt.composed_visible = visible;
        state.receipt.composed_shown |= visible;
        state.nearest_shown |= nearest;
        if visible {
            state.last_photo = Some("The lens opened on the last image.");
        }
    });
}

fn guard() -> bool {
    if PROBE.get().is_none() {
        return false;
    }
    if !super::enabled() {
        let had_lens = STATE.with_borrow_mut(|state| {
            let visible = state.receipt.composed_visible;
            state.receipt.composed_visible = false;
            state.last_photo = None;
            state.last_gesture = None;
            state.retire(HoldLoss::Guard) || visible
        });
        if had_lens {
            super::composed::publish(None);
        }
        return false;
    }
    true
}

pub(super) fn active() -> bool {
    guard()
}

pub(super) fn begin_draw(window: usize, outer: bool) {
    if !guard() {
        return;
    }
    let receipt = STATE.with_borrow_mut(|state| {
        state.cancel_pending();
        if !outer || window == 0 || state.drawing.is_some() {
            return state.retire(HoldLoss::Draw).then_some(state.snapshot());
        }
        let mut canceled = false;
        if state
            .frame
            .input_target()
            .is_some_and(|target| target.viewer.window != window)
        {
            increment(&mut state.receipt.different_window);
            canceled = state.retire(HoldLoss::Scope);
        }
        state.frame.begin(true);
        state.drawing = Some(Draw {
            window,
            ..Draw::default()
        });
        canceled.then_some(state.snapshot())
    });
    if receipt.is_some() {
        compose();
        record(STATE.with_borrow(State::snapshot));
    }
}

pub(super) fn selected(
    window: Option<usize>,
    still: Result<Still, &'static str>,
    args: &Arguments,
    key_offset: usize,
    alternate_layout: bool,
) {
    if !guard() {
        return;
    }
    STATE.with_borrow_mut(|state| {
        let Some(draw) = state
            .drawing
            .as_mut()
            .filter(|draw| Some(draw.window) == window)
        else {
            return;
        };
        let viewer = (|| {
            // The parent observer has already joined the native render stack.
            let key = word(args.rsp, key_offset)?;
            let map = word(args.rsp, key_offset + 8)?;
            let still = still.ok()?;
            let linked_rect = if still.linked() {
                Some(paint::linked_rect(args.rsp)?)
            } else {
                None
            };
            (key != 0 && map != 0).then_some(Viewer {
                alternate_layout,
                linked_rect,
                window: draw.window,
                key,
                map,
                still,
            })
        })();
        paint::note((viewer.is_some() as u32) << 16 | ((draw.viewer.is_some() as u32) << 17));
        draw.refused |= viewer.is_none() || draw.viewer.is_some();
        draw.viewer = viewer;
        state.last_photo = Some(match still {
            Err(why) => why,
            Ok(_) if viewer.is_none() => "The viewer no longer owns this image.",
            Ok(_) if draw.refused => "Several images are being prepared at once.",
            Ok(_) => "Waiting for a fully displayed image.",
        });
    });
}

pub(super) fn deferred(window: usize) {
    STATE.with_borrow_mut(|state| {
        if let Some(draw) = state.drawing.as_mut().filter(|draw| draw.window == window) {
            draw.refused |= draw.waiting_for_paint || draw.ready.is_some();
            draw.waiting_for_paint = true;
            state.last_photo = Some("Waiting for the viewer to finish decoding the image.");
        }
    });
}

pub(super) fn ready(window: usize, owner: usize, image: u64) {
    if !guard() {
        return;
    }
    STATE.with_borrow_mut(|state| {
        if let Some(draw) = state.drawing.as_mut().filter(|draw| draw.window == window) {
            draw.refused |= draw.ready.is_some();
            draw.waiting_for_paint = false;
            draw.ready = Some((owner, image));
            state.last_photo = Some("Waiting for the image to appear in the viewer.");
        }
    });
}

pub(super) fn tracking_draw(window: usize, selected: bool) -> bool {
    STATE.with_borrow(|state| {
        state
            .drawing
            .as_ref()
            .is_some_and(|draw| draw.window == window)
            && (selected
                || state
                    .frame
                    .prior()
                    .is_some_and(|target| target.viewer.window == window))
    })
}

pub(super) fn reject_paint(window: usize) {
    STATE.with_borrow_mut(|state| {
        state.reject_paint(window);
        state.last_photo = Some("The displayed image did not match the selected frame.");
    });
}

pub(super) fn animation_repaint(window: usize, owner: usize, image: u64, selected: bool) -> bool {
    STATE.with_borrow_mut(|state| {
        if selected
            && let Some(draw) = state.drawing.as_mut()
            && draw.select_animation(window, owner, image)
        {
            return true;
        }
        let Some(prior) = state.frame.prior() else {
            return false;
        };
        state
            .drawing
            .as_mut()
            .is_some_and(|draw| draw.rejoin_animation(prior, window, owner, image))
    })
}

pub(super) fn painted(
    window: usize,
    visible: Rect,
    tile: usize,
    fitted: usize,
    owner: usize,
    image: u64,
    animation_index: Option<u64>,
) {
    if !guard() {
        return;
    }
    STATE.with_borrow_mut(|state| {
        let Some(draw) = state
            .drawing
            .as_mut()
            .filter(|draw| draw.window == window && draw.viewer.is_some() && !draw.refused)
        else {
            return;
        };
        let paint = || {
            Some(Paint {
                fitted: press::Bounds::read(fitted, 0)?,
                tile: press::Bounds::read(tile, 0)?,
                clip: paint::layout()?.clip(window)?,
                visible,
                owner,
                image,
                animation_index,
            })
        };
        draw.refused |= draw.paint.is_some();
        draw.paint = paint();
        draw.refused |= draw.paint.is_none();
    });
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FrameSource {
    Fresh,
    Retained,
}

impl Draw {
    // The fitted image callback and a valid multi-frame paint under
    // the same viewer are both required. Do not recover a rejected
    // named source or admit another paint into an occupied draw.
    fn select_animation(&mut self, window: usize, owner: usize, image: u64) -> bool {
        if self.refused
            || self.waiting_for_paint
            || self.paint.is_some()
            || self.ready.is_some()
            || self.window != window
            || !self.viewer.is_some_and(|v| v.window == window)
        {
            return false;
        }
        self.ready = Some((owner, image));
        true
    }

    // GPUI can advance a decoded animation without rebuilding its viewer
    // or loading overlay. Never turn such a draw into an initial selection.
    fn rejoin_animation(&mut self, prior: Target, window: usize, owner: usize, image: u64) -> bool {
        if self.refused
            || self.waiting_for_paint
            || self.paint.is_some()
            || self.ready.is_some()
            || self.window != window
            || prior.viewer.window != window
            || self.viewer.is_some_and(|viewer| viewer != prior.viewer)
            || prior.paint.animation_index.is_none()
            || (prior.paint.owner, prior.paint.image) != (owner, image)
        {
            return false;
        }
        self.viewer = Some(prior.viewer);
        self.ready = Some((owner, image));
        true
    }

    fn linked_selection(&self, prior: Option<Target>) -> Option<(Viewer, FrameSource)> {
        if self.refused || self.waiting_for_paint || self.ready.is_some() || self.paint.is_some() {
            return None;
        }
        let (viewer, source) = match self.viewer {
            Some(viewer) => (viewer, FrameSource::Fresh),
            None => (
                prior.filter(|t| t.paint.owner == 0)?.viewer,
                FrameSource::Retained,
            ),
        };
        (viewer.window == self.window
            && viewer.alternate_layout
            && viewer.still.linked()
            && viewer.linked_rect.is_some())
        .then_some((viewer, source))
    }

    fn image(&self, prior: Option<Target>) -> Result<(Viewer, Paint, FrameSource), HoldLoss> {
        if self.refused || self.waiting_for_paint {
            return Err(HoldLoss::Build);
        }
        if let (Some(viewer), Some(paint)) = (self.viewer, self.paint) {
            return Ok((viewer, paint, FrameSource::Fresh));
        }
        let prior = prior
            .filter(|prior| prior.viewer.window == self.window && prior.paint.owner != 0)
            .ok_or(HoldLoss::Draw)?;
        // A cached draw can omit a paint while refreshing the typed build. Any
        // observed build and ready owner must agree with the previous target.
        if self.viewer.is_some_and(|viewer| viewer != prior.viewer)
            || self
                .ready
                .is_some_and(|ready| ready != (prior.paint.owner, prior.paint.image))
        {
            return Err(HoldLoss::Build);
        }
        Ok((prior.viewer, prior.paint, FrameSource::Retained))
    }
}

fn next_target(
    probe: &Prepared,
    state: &mut State,
    draw: Draw,
) -> Result<(Target, FrameSource), HoldLoss> {
    let prior = state.frame.prior();
    let (viewer, paint, source, listener) = if let Some((viewer, source)) =
        draw.linked_selection(prior)
    {
        // A linked animation can be presented directly by the compositor.
        // Recheck both media handlers even on retained draws. A cached
        // rectangle alone is never permission to start or continue a hold.
        let (listener, fitted) = press::linked_surface(
            &probe.press,
            draw.window,
            viewer.key,
            viewer.map,
            viewer.linked_rect.ok_or(HoldLoss::Geometry)?,
        )
        .map_err(|why| {
            if source == FrameSource::Fresh {
                state.last_photo = Some(why);
            }
            increment(&mut state.receipt.missing_listener);
            HoldLoss::Listener
        })?;
        let [x, y] = fitted.origin;
        let [w, h] = fitted.size;
        let visible = Rect::new([x, y, w, h]).ok_or(HoldLoss::Geometry)?;
        let paint = Paint {
            fitted,
            tile: fitted,
            visible,
            clip: None,
            owner: 0,
            image: 0,
            animation_index: None,
        };
        (viewer, paint, source, listener)
    } else {
        let (viewer, paint, source) = draw.image(prior)?;
        if viewer.alternate_layout && !paint.fully_visible() {
            state.last_photo =
                Some("The image extends beyond its visible area. Return to fit size.");
            return Err(HoldLoss::Geometry);
        }
        paint::note(1 << 13);
        let Some(listener) = press::rendered_listener(
            &probe.press,
            draw.window,
            viewer.key,
            viewer.map,
            paint.fitted,
        ) else {
            // Closing the viewer produces a retained pass with no viewer listener.
            // Never allow that teardown to replace the last actual image result.
            if source == FrameSource::Fresh {
                state.last_photo = Some("The last image loaded without a matching mouse target.");
            }
            increment(&mut state.receipt.missing_listener);
            return Err(HoldLoss::Listener);
        };
        (viewer, paint, source, listener)
    };
    paint::note(1 << 14);
    let platform = Platform::read(draw.window, &probe.platform).ok_or_else(|| {
        if source == FrameSource::Fresh {
            state.last_photo = Some("Focus the image viewer to use the lens.");
        }
        HoldLoss::Platform
    })?;
    paint::note(1 << 15);
    let next = Target {
        viewer,
        platform,
        listener,
        paint,
    };
    if source == FrameSource::Retained {
        next.continues(prior.ok_or(HoldLoss::Draw)?, source)?;
    }
    Ok((next, source))
}

pub(super) fn end_draw(window: usize) {
    let Some(probe) = PROBE.get().filter(|_| guard()) else {
        return;
    };
    let receipt = STATE.with_borrow_mut(|state| {
        let retired = state.receipt.retired_frames;
        let missing = state.receipt.missing_listener;
        let magnified = state.drawing.as_mut().and_then(|d| d.magnified.take());
        let joined = state
            .drawing
            .take()
            .filter(|draw| draw.window == window)
            .ok_or(HoldLoss::Draw)
            .and_then(|draw| next_target(probe, state, draw));
        let (target, source) = match joined {
            Ok(joined) => joined,
            Err(reason) => {
                let canceled = state.retire(reason);
                return (canceled
                    || retired != state.receipt.retired_frames
                    || (missing == 0 && state.receipt.missing_listener > 0))
                    .then_some(state.snapshot());
            }
        };
        if source == FrameSource::Fresh && !state.frame.holding() {
            state.last_photo = Some(if target.paint.animation_index.is_some() {
                "The last animated image was ready for a lens hold."
            } else {
                "The last image was ready for a lens hold."
            });
        }
        let captured = state.frame.holding() && target.platform.has_capture();
        let hold_changed = state.publish_frame(target, source, captured);
        // Only a completed fresh join can install a new raster. Retained
        // draws can reuse it for the identical lens and geometry only.
        if source == FrameSource::Fresh
            && let Some(held) = state.frame.held_mut()
        {
            held.magnified = magnified;
        }
        // Only a freshly observed stock paint with completed listener
        // membership counts as a frame carrying a paintable lens sample.
        if source == FrameSource::Fresh && state.sample().is_some() {
            increment(&mut state.receipt.fresh_lens_samples);
        }
        let counter = match source {
            FrameSource::Fresh => &mut state.receipt.fresh_frames,
            FrameSource::Retained => &mut state.receipt.retained_frames,
        };
        let first = *counter == 0;
        increment(counter);
        state.last_window = Some(target.platform.hwnd);
        (first || hold_changed).then_some(state.snapshot())
    });
    if let Some(receipt) = receipt {
        if input::window_probe_attached() || input::reconcile_current_thread() {
            record(receipt);
        } else {
            STATE.with_borrow_mut(|state| {
                state.retire(HoldLoss::Scope);
                state.receipt.fresh_frames = 0;
                state.receipt.retained_frames = 0;
            });
        }
    }
    if STATE.with_borrow(|state| state.frame.holding() || state.receipt.composed_visible) {
        compose();
    }
}

fn observe(event: WindowPointer) {
    if super::composed::own_popup(event.window) || !guard() {
        return;
    }
    if matches!(
        event.action,
        PointerAction::Move { .. } | PointerAction::Wheel { .. }
    ) {
        let mut captured = None;
        let redraw = STATE.with_borrow_mut(|state| {
            #[cfg(not(feature = "native-development-hooks"))]
            {
                state.wheel_change = None;
            }
            state.update_held(
                event,
                |platform| {
                    if !platform.is_current() {
                        return Err(HoldLoss::Platform);
                    }
                    if !platform.has_capture() {
                        return Err(HoldLoss::Capture);
                    }
                    Ok(())
                },
                |held| {
                    captured = config::active_profile("ImageZoom");
                    wheel_options(held, captured.as_deref())
                },
            )
        });
        #[cfg(not(feature = "native-development-hooks"))]
        if let Some(profile) = captured
            && let Some(value) = STATE.with_borrow_mut(|state| state.wheel_change.take())
            && crate::gpui::image_zoom_save::save_image_zoom_wheel(&profile, value).is_err()
        {
            log::warn!("ImageZoom could not save the changed wheel setting");
        }
        if let Some(platform) = redraw {
            compose();
            platform.redraw();
        } else if STATE
            .with_borrow(|state| state.receipt.composed_visible && !state.frame.holding())
        {
            compose();
        }
        return;
    }
    let receipt = STATE.with_borrow_mut(|state| {
        let foreign = state.last_window != Some(event.window);
        // Win32 can deliver WM_CAPTURECHANGED as the native handler
        // releases capture before bubbling the same queued MouseUp. The
        // lens must already be closed. Preserve only that one release.
        if !foreign
            && matches!(event.action, PointerAction::CaptureEnded)
            && !state.frame.holding()
            && state.release.is_some()
        {
            paint::note(1 << 29);
            return None;
        }
        if foreign
            || matches!(
                event.action,
                PointerAction::Cancel | PointerAction::CaptureEnded
            )
        {
            let previous_pending = state.receipt.canceled_before_press;
            let previous_retired = state.receipt.retired_frames;
            let reason = if foreign {
                HoldLoss::Scope
            } else {
                HoldLoss::NativeCancel
            };
            let canceled = state.retire(reason);
            return (canceled
                || previous_pending != state.receipt.canceled_before_press
                || previous_retired != state.receipt.retired_frames)
                .then_some(state.snapshot());
        }

        // Every new button edge consumes an unconfirmed pending arm.
        state.cancel_pending();
        let target = state
            .frame
            .input_target()
            .filter(|target| target.platform.is_current());
        if !event.queued {
            increment(&mut state.receipt.sent_buttons);
            state.cancel_hold(HoldLoss::Button);
            return Some(state.snapshot());
        }
        match event.action {
            PointerAction::Press(point) => {
                increment(&mut state.receipt.queued_down);
                state.cancel_hold(HoldLoss::Button);
                if let Some(target) = target {
                    increment(&mut state.receipt.eligible_down);
                    let point = target.platform.logical(point);
                    if target.contains(point) {
                        state.pending = Some(point);
                    } else {
                        increment(&mut state.receipt.outside_refused);
                    }
                }
            }
            PointerAction::Release(point) => {
                increment(&mut state.receipt.queued_up);
                if let Some(target) = target {
                    increment(&mut state.receipt.eligible_up);
                    let captured = target.platform.has_capture();
                    if state.finish_hold(target, target.platform.logical(point), captured) {
                        increment(&mut state.receipt.cleared);
                        if captured
                            && target.platform.contains_client(point)
                            && !target.contains(target.platform.logical(point))
                        {
                            increment(&mut state.receipt.queued_outside_release);
                        }
                    }
                } else {
                    state.cancel_hold(HoldLoss::Platform);
                }
            }
            PointerAction::Cancel
            | PointerAction::CaptureEnded
            | PointerAction::Move { .. }
            | PointerAction::Wheel { .. } => {
                return None;
            }
        }
        Some(state.snapshot())
    });
    if receipt.is_some() {
        compose();
        record(STATE.with_borrow(State::snapshot));
    }
}

fn claim_release(release: &press::Release) -> bool {
    paint::note(1 << 30);
    let Some((target, point)) = STATE.with_borrow_mut(|state| state.release.take()) else {
        return false;
    };
    let viewer = target.viewer;
    if !guard()
        || !target.platform.is_current()
        || !release.matches(
            viewer.window,
            viewer.key,
            viewer.map,
            viewer.still,
            target.listener,
            point,
        )
    {
        return false;
    }
    record(STATE.with_borrow_mut(|state| {
        state.last_gesture = Some(if state.animation_advanced {
            "The last lens followed a moving image."
        } else if state.nearest_shown {
            "The last lens used Nearest Neighbour."
        } else if viewer.still.linked() {
            "The last lens followed a linked image."
        } else {
            "The lens opened and closed on the last image."
        });
        increment(&mut state.receipt.lens_releases);
        state.snapshot()
    }));
    true
}

unsafe fn observe_press(args: &Arguments) {
    let Some(probe) = PROBE.get().filter(|_| guard()) else {
        return;
    };
    STATE.with_borrow_mut(|state| {
        increment(&mut state.receipt.typed_down_entered);
        // Keep the outcome of the pressed image through a subsequent
        // native zoom transition or status-panel repaint.
        state.last_gesture = state.last_photo;
        if let Some(point) = state.pending.take()
            && let Some(target) = state.frame.input_target()
        {
            admit_press(probe, state, args, target, point);
        }
    });
    compose();
    if let Some(target) = STATE.with_borrow(|s| {
        s.sample()
            .filter(|l| l.nearest_neighbour)
            .and_then(|_| s.frame.input_target())
    }) {
        target.platform.redraw();
    }
    record(STATE.with_borrow(State::snapshot));
}

fn admit_press(
    probe: &Prepared,
    state: &mut State,
    args: &Arguments,
    target: Target,
    queued_point: [f32; 2],
) {
    let viewer = target.viewer;
    let Some(media) = press::borrowed_press(&probe.press, args, viewer.window, target.listener)
    else {
        return;
    };
    increment(&mut state.receipt.return_chain);
    if media.entity != viewer.key
        || media.map != viewer.map
        || unobscured_still(media.viewer) != Some(viewer.still)
        || Platform::read(viewer.window, &probe.platform) != Some(target.platform)
    {
        return;
    }
    increment(&mut state.receipt.same_viewer);
    if press::current_listener(&probe.press, args, viewer.window, target.listener, &media).is_none()
    {
        return;
    }
    increment(&mut state.receipt.same_hitbox);
    if media.point != queued_point || !target.contains(media.point) {
        return;
    }
    increment(&mut state.receipt.same_point);
    if !target.platform.has_capture() {
        return;
    }
    increment(&mut state.receipt.captured);
    // The command attachment primes this shared config before enabling the guard.
    let profile = config::policy_snapshot().ok();
    let Some(held) = Held::press(target, media.point, profile.as_deref()) else {
        return;
    };
    state.last_gesture = Some("The lens started on the current image.");
    state.animation_advanced = false;
    state.nearest_shown = false;
    state.frame.hold(held);
    increment(&mut state.receipt.inside_press);
}

#[cfg(not(feature = "native-development-hooks"))]
fn record(_: Receipt) {}

#[cfg(feature = "native-development-hooks")]
fn record(receipt: Receipt) {
    if let Ok(directory) = embercord_core::data_directory() {
        let canceled = |reason: HoldLoss| receipt.hold_losses[reason as usize];
        let mut data = serde_json::json!({
            "qualified_frame": receipt.fresh_frames > 0,
            "fresh_frames": receipt.fresh_frames,
            "retained_frames": receipt.retained_frames,
            "missing_listener": receipt.missing_listener,
            "different_window": receipt.different_window,
            "retired_frames": receipt.retired_frames,
            "queued_down": receipt.queued_down,
            "queued_up": receipt.queued_up,
            "eligible_down": receipt.eligible_down,
            "eligible_up": receipt.eligible_up,
            "sent_buttons": receipt.sent_buttons,
            "canceled_before_press": receipt.canceled_before_press,
            "typed_down_entered": receipt.typed_down_entered,
            "return_chain": receipt.return_chain,
            "same_viewer": receipt.same_viewer,
            "same_hitbox": receipt.same_hitbox,
            "same_point": receipt.same_point,
            "captured": receipt.captured,
            "inside_press": receipt.inside_press,
            "queued_outside_release": receipt.queued_outside_release,
            "outside_refused": receipt.outside_refused,
            "cleared": receipt.cleared,
            "lens_releases": receipt.lens_releases,
            "moved_lens_samples": receipt.moved_lens_samples,
            "hidden_lens_samples": receipt.hidden_lens_samples,
            "fresh_lens_samples": receipt.fresh_lens_samples,
            "lens_sample_visible": receipt.lens_sample_visible,
            "fresh_listener_handoffs": receipt.fresh_listener_handoffs,
            "hold_canceled_guard": canceled(HoldLoss::Guard),
            "hold_canceled_native_event": canceled(HoldLoss::NativeCancel),
            "hold_canceled_scope": canceled(HoldLoss::Scope),
            "hold_canceled_draw": canceled(HoldLoss::Draw),
            "hold_canceled_build": canceled(HoldLoss::Build),
            "hold_canceled_missing_listener": canceled(HoldLoss::Listener),
            "hold_canceled_retained_listener": canceled(HoldLoss::RetainedListener),
            "hold_canceled_viewer": canceled(HoldLoss::Viewer),
            "hold_canceled_platform": canceled(HoldLoss::Platform),
            "hold_canceled_image": canceled(HoldLoss::Image),
            "hold_canceled_geometry": canceled(HoldLoss::Geometry),
            "hold_canceled_capture": canceled(HoldLoss::Capture),
            "hold_canceled_button": canceled(HoldLoss::Button),
        });
        data["wheel_lens_samples"] = receipt.wheel_lens_samples.into();
        data["composed_shown"] = receipt.composed_shown.into();
        data["composed_visible"] = receipt.composed_visible.into();
        data["shift_wheel_lens_samples"] = receipt.shift_wheel_lens_samples.into();
        data["wheel_zoom_save_intents"] = receipt.wheel_zoom_save_intents.into();
        data["wheel_size_save_intents"] = receipt.wheel_size_save_intents.into();
        let _ = std::fs::write(
            directory.join("image-zoom-pointer-probe.json"),
            data.to_string(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        let fitted = press::Bounds {
            origin: [0.0, 0.0],
            size: [400.0, 250.0],
        };
        let tile = [0.0_f32, 0.0, 400.0, 250.0];
        let mut window = [0; 0x3998];
        window[0x3990..0x3994].copy_from_slice(&800.0_f32.to_le_bytes());
        window[0x3994..0x3998].copy_from_slice(&600.0_f32.to_le_bytes());
        let visible = native_paint::visible_region(
            window.as_ptr() as usize,
            tile.as_ptr() as usize,
            tile.as_ptr() as usize,
        )
        .unwrap();
        Target {
            viewer: Viewer {
                alternate_layout: false,
                linked_rect: None,
                window: 0x100,
                key: 0x200,
                map: 0x300,
                still: Still {
                    presentation: 0,
                    kind: 3,
                    provider: (0, 0),
                    paired: false,
                    selection: 2,
                    count: 4,
                    items: 0x400,
                },
            },
            platform: Platform {
                hwnd: 0x500,
                owner: 0x600,
                window_key: 0x700,
                scale: 1.0,
                viewport: [0; 8],
            },
            listener: press::Listener::fixture(8, fitted),
            paint: Paint {
                fitted,
                tile: fitted,
                visible,
                clip: None,
                owner: 0x800,
                image: 0x900,
                animation_index: None,
            },
        }
    }

    #[test]
    fn only_a_selected_linked_surface_can_use_the_compositor_without_a_bitmap() {
        let mut t = target();
        let mut draw = Draw {
            window: t.viewer.window,
            viewer: Some(t.viewer),
            ..Default::default()
        };
        assert!(draw.linked_selection(None).is_none());
        t.viewer.still.presentation = 2;
        draw.viewer = Some(t.viewer);
        assert!(draw.linked_selection(None).is_none());
        t.viewer.alternate_layout = true;
        draw.viewer = Some(t.viewer);
        assert!(draw.linked_selection(None).is_none());
        t.viewer.linked_rect = Some(t.paint.fitted);
        draw.viewer = Some(t.viewer);
        assert!(draw.linked_selection(None) == Some((t.viewer, FrameSource::Fresh)));
        draw.waiting_for_paint = true;
        assert!(draw.linked_selection(None).is_none());
        draw.waiting_for_paint = false;
        draw.refused = true;
        assert!(draw.linked_selection(None).is_none());
        draw.refused = false;
        draw.ready = Some((t.paint.owner, t.paint.image));
        assert!(draw.linked_selection(None).is_none());
        draw.ready = None;
        draw.paint = Some(t.paint);
        assert!(draw.linked_selection(None).is_none());
        draw.paint = None;
        draw.viewer = None;
        assert!(draw.linked_selection(Some(t)).is_none());
        t.paint.owner = 0;
        t.paint.image = 0;
        assert!(draw.linked_selection(Some(t)) == Some((t.viewer, FrameSource::Retained)));
        assert!(draw.image(Some(t)).is_err());
        let mut other = t;
        other.viewer.still.kind += 1;
        assert_eq!(
            other.continues(t, FrameSource::Fresh),
            Err(HoldLoss::Viewer)
        );
        draw.window += 1;
        assert!(draw.linked_selection(Some(t)).is_none());
    }

    fn move_event(window: isize, point: [i16; 2], primary_down: bool) -> WindowPointer {
        WindowPointer {
            window,
            action: PointerAction::Move {
                point,
                primary_down,
            },
            queued: true,
        }
    }

    impl State {
        fn moved(
            &mut self,
            window: isize,
            point: [i16; 2],
            primary_down: bool,
            verify: impl FnOnce(Platform) -> Result<(), HoldLoss>,
        ) -> Option<Platform> {
            self.update_held(move_event(window, point, primary_down), verify, |_| {
                panic!("movement must not read wheel preferences")
            })
        }
    }

    fn wheel_event(window: isize, point: [i16; 2], delta_y: f64, shift: bool) -> WindowPointer {
        WindowPointer {
            window,
            action: PointerAction::Wheel {
                point,
                primary_down: true,
                delta_y,
                shift,
            },
            queued: true,
        }
    }

    fn admitted(target: Target) -> State {
        admitted_with_profile(target, None)
    }

    fn admitted_with_profile(target: Target, profile: Option<&Profile>) -> State {
        let mut state = State::default();
        state.frame.begin(true);
        assert!(!state.publish_frame(target, FrameSource::Fresh, false));
        state.last_window = Some(target.platform.hwnd);
        state
            .frame
            .hold(Held::press(target, [200.0, 125.0], profile).unwrap());
        state
    }

    #[test]
    fn only_a_shown_captured_hold_arms_one_stock_zoom_release() {
        let target = target();
        for (shown, captured, point, expected) in [
            (true, true, [200., 125.], true),
            (false, true, [200., 125.], false),
            (true, false, [200., 125.], false),
            (true, true, [-1., 125.], false),
        ] {
            let mut state = admitted(target);
            state.receipt.composed_visible = shown;
            assert!(state.finish_hold(target, point, captured));
            assert_eq!(state.release.is_some(), expected);
            state.cancel_pending();
            assert!(state.release.is_none());
            assert!(!state.finish_hold(target, point, captured));
            assert!(state.release.is_none());
        }
    }

    #[test]
    fn fresh_listener_handoff_keeps_the_admitted_lens_through_retained_draw_and_release() {
        let first = target();
        let mut state = admitted(first);
        let rebuilt = Target {
            listener: press::Listener::fixture(9, first.paint.fitted),
            ..first
        };
        assert_eq!(rebuilt.continues(first, FrameSource::Fresh), Ok(true));

        state.frame.begin(true);
        assert!(state.frame.input_target().is_none());
        assert!(state.publish_frame(rebuilt, FrameSource::Fresh, true));
        assert_eq!(state.receipt.fresh_listener_handoffs, 1);
        assert!(
            state
                .receipt
                .hold_losses
                .into_iter()
                .all(|count| count == 0)
        );

        state.frame.begin(true);
        assert!(!state.publish_frame(rebuilt, FrameSource::Retained, true));
        assert!(
            state
                .frame
                .input_target()
                .is_some_and(|target| target.listener == rebuilt.listener)
        );
        assert!(state.frame.release().is_some());
        assert!(state.frame.release().is_none());
    }

    #[test]
    fn raster_requires_the_current_held_source_and_identical_clip() {
        let t = target();
        let (window, owner, image) = (t.viewer.window, t.paint.owner, t.paint.image);
        let mut d = Draw {
            window,
            viewer: Some(t.viewer),
            paint: Some(t.paint),
            ready: Some((owner, image)),
            ..Draw::default()
        };
        assert!(t.confirms_source(&d, window, owner, image));
        assert!(!t.confirms_source(&d, window + 1, owner, image));
        assert!(!t.confirms_source(&d, window, owner + 8, image));
        assert!(!t.confirms_source(&d, window, owner, image + 1));
        d.waiting_for_paint = true;
        assert!(!t.confirms_source(&d, window, owner, image));
        d.waiting_for_paint = false;
        d.paint.as_mut().unwrap().clip = Some([0; 16]);
        assert!(!t.confirms_source(&d, window, owner, image));
        d.paint = Some(t.paint);
        d.viewer.as_mut().unwrap().still.selection += 1;
        assert!(!t.confirms_source(&d, window, owner, image));
    }

    #[test]
    fn alternate_layout_requires_the_visible_fit_and_cannot_inherit_a_hold() {
        let original = target();
        let mut linked = original;
        linked.viewer.alternate_layout = true;
        assert!(linked.paint.fully_visible());
        assert_eq!(
            linked.continues(original, FrameSource::Fresh),
            Err(HoldLoss::Viewer)
        );
        linked.paint.fitted.origin[0] = 0.25;
        assert!(linked.paint.fully_visible());
        linked.paint.fitted.origin[0] = -20.0;
        assert!(!linked.paint.fully_visible());
        linked.paint.fitted.origin[0] = 0.0;
        linked.paint.fitted.size[1] *= 2.5;
        assert!(!linked.paint.fully_visible());
    }

    #[test]
    fn direct_animation_requires_a_fresh_selected_viewer_and_no_pending_image() {
        let t = target();
        let window = t.viewer.window;
        let mut draw = Draw {
            window,
            ..Draw::default()
        };
        assert!(!draw.select_animation(window, t.paint.owner, t.paint.image));
        draw.viewer = Some(t.viewer);
        assert!(!draw.select_animation(window + 8, t.paint.owner, t.paint.image));
        draw.waiting_for_paint = true;
        assert!(!draw.select_animation(window, t.paint.owner, t.paint.image));
        draw.waiting_for_paint = false;
        draw.refused = true;
        assert!(!draw.select_animation(window, t.paint.owner, t.paint.image));
        draw.refused = false;
        assert!(draw.select_animation(window, t.paint.owner, t.paint.image));
        assert!(!draw.select_animation(window, t.paint.owner, t.paint.image));
        assert!(draw.image(None).is_err());
    }

    #[test]
    fn animation_repaint_keeps_only_the_same_live_source_through_a_held_frame() {
        let mut old = target();
        let window = old.viewer.window;
        let (owner, image) = (old.paint.owner, old.paint.image);
        let mut draw = Draw {
            window,
            ..Draw::default()
        };
        assert!(!draw.rejoin_animation(old, window, owner, image));
        old.paint.animation_index = Some(2);
        assert!(!draw.rejoin_animation(old, window, owner, image + 1));
        assert!(!draw.rejoin_animation(old, window, owner + 8, image));
        assert!(!draw.rejoin_animation(old, window + 8, owner, image));
        draw.waiting_for_paint = true;
        assert!(!draw.rejoin_animation(old, window, owner, image));
        draw.waiting_for_paint = false;
        assert!(draw.rejoin_animation(old, window, owner, image));
        assert!(!draw.rejoin_animation(old, window, owner, image));
        let mut state = admitted(old);
        state.receipt.composed_visible = true;
        let mut next = old;
        next.paint.animation_index = Some(0);
        state.frame.begin(true);
        state.publish_frame(next, FrameSource::Fresh, true);
        assert!(state.animation_advanced && state.frame.holding());
        next.viewer.still.paired = true;
        state.frame.begin(true);
        state.publish_frame(next, FrameSource::Fresh, true);
        assert!(!state.frame.holding());
    }

    #[test]
    fn unresolved_draw_does_not_inherit_the_last_images_listener() {
        let target = target();
        let draw = Draw {
            window: target.viewer.window,
            viewer: Some(target.viewer),
            waiting_for_paint: true,
            ..Draw::default()
        };
        assert!(matches!(draw.image(Some(target)), Err(HoldLoss::Build)));
    }

    #[test]
    fn rejected_viewer_paint_cannot_reuse_a_cached_image() {
        let first = target();
        let mut state = admitted(first);
        let window = first.viewer.window;
        state.frame.begin(true);
        state.drawing = Some(Draw {
            window,
            viewer: Some(first.viewer),
            ready: Some((first.paint.owner, first.paint.image)),
            ..Draw::default()
        });

        state.reject_paint(window + 1);
        assert!(matches!(
            state.drawing.as_ref().unwrap().image(state.frame.prior()),
            Ok((_, _, FrameSource::Retained))
        ));
        state.reject_paint(window);
        let reason = state
            .drawing
            .as_ref()
            .unwrap()
            .image(state.frame.prior())
            .err()
            .unwrap();
        assert_eq!(reason, HoldLoss::Build);
        assert!(state.retire(reason));
        assert!(state.sample().is_none());
        assert!(!state.frame.holding());

        state.frame.begin(true);
        state.publish_frame(first, FrameSource::Fresh, true);
        assert!(state.sample().is_none());
    }

    #[test]
    fn cached_replacement_revokes_instead_of_waiting_for_a_later_fresh_paint() {
        let first = target();
        let rebuilt = Target {
            listener: press::Listener::fixture(9, first.paint.fitted),
            ..first
        };
        assert_eq!(
            rebuilt.continues(first, FrameSource::Retained),
            Err(HoldLoss::RetainedListener)
        );

        let mut state = admitted(first);
        state.frame.begin(true);
        assert!(state.retire(HoldLoss::RetainedListener));
        assert!(!state.retire(HoldLoss::NativeCancel));
        assert_eq!(
            state.receipt.hold_losses[HoldLoss::RetainedListener as usize],
            1
        );
        assert_eq!(
            state.receipt.hold_losses[HoldLoss::NativeCancel as usize],
            0
        );
        state.frame.begin(true);
        assert!(!state.publish_frame(rebuilt, FrameSource::Fresh, true));
        assert!(state.frame.release().is_none());
    }

    #[test]
    fn fresh_replacement_requires_the_same_scope_still_geometry_and_capture() {
        let first = target();
        let rebuilt = Target {
            listener: press::Listener::fixture(9, first.paint.fitted),
            ..first
        };
        let mut changed_scope = rebuilt;
        changed_scope.platform.scale = 1.25;
        let mut changed_still = rebuilt;
        changed_still.viewer.still.selection += 1;
        let mut changed_image = rebuilt;
        changed_image.paint.image += 1;
        let mut changed_region = rebuilt;
        changed_region.listener = press::Listener::fixture(
            9,
            press::Bounds {
                origin: [1.0, 0.0],
                ..first.paint.fitted
            },
        );
        let mut changed_fit = rebuilt;
        changed_fit.paint.fitted.origin[0] = 1.0;

        for (next, captured, reason) in [
            (changed_scope, true, HoldLoss::Platform),
            (changed_still, true, HoldLoss::Viewer),
            (changed_image, true, HoldLoss::Image),
            (changed_region, true, HoldLoss::Geometry),
            (changed_fit, true, HoldLoss::Geometry),
            (rebuilt, false, HoldLoss::Capture),
        ] {
            let mut state = admitted(first);
            state.frame.begin(true);
            assert!(state.publish_frame(next, FrameSource::Fresh, captured));
            assert_eq!(state.receipt.fresh_listener_handoffs, 0);
            assert_eq!(state.receipt.hold_losses[reason as usize], 1);
            assert!(state.frame.release().is_none());
        }
    }

    #[test]
    fn held_motion_updates_the_sample_only_when_visible_geometry_changes() {
        let target = target();
        let hwnd = target.platform.hwnd;
        let mut state = admitted(target);
        assert_eq!(state.sample().unwrap().origin, [150.0, 75.0]);

        assert_eq!(
            state
                .moved(hwnd, [220, 140], true, |_| Ok(()))
                .map(|p| p.hwnd),
            Some(hwnd)
        );
        assert_eq!(state.sample().unwrap().origin, [170.0, 90.0]);
        assert!(state.moved(hwnd, [220, 140], true, |_| Ok(())).is_none());
        assert_eq!(state.snapshot().moved_lens_samples, 1);

        state.frame.begin(true);
        assert!(state.sample().is_none());
        state.publish_frame(target, FrameSource::Fresh, true);
        assert_eq!(state.sample().unwrap().origin, [170.0, 90.0]);

        assert!(state.moved(hwnd, [450, 140], true, |_| Ok(())).is_some());
        assert!(state.frame.holding());
        assert!(state.sample().is_none());
        assert!(state.moved(hwnd, [460, 140], true, |_| Ok(())).is_none());
        assert_eq!(state.snapshot().hidden_lens_samples, 1);

        assert!(state.moved(hwnd, [180, 90], true, |_| Ok(())).is_some());
        assert_eq!(state.sample().unwrap().origin, [130.0, 40.0]);
        assert!(state.frame.release().is_some());
        assert!(!state.snapshot().lens_sample_visible);
        assert!(
            state
                .moved(hwnd, [200, 125], true, |_| panic!("unheld move"))
                .is_none()
        );
    }

    #[test]
    fn foreign_and_pre_admission_motion_leave_the_current_press_alone() {
        let target = target();
        let hwnd = target.platform.hwnd;
        let mut state = admitted(target);
        let sample = state.sample();
        assert!(
            state
                .moved(hwnd + 1, [220, 140], false, |_| panic!("foreign move"))
                .is_none()
        );
        assert_eq!(state.sample(), sample);
        assert_eq!(state.snapshot().moved_lens_samples, 0);
        state.frame.release();

        state.pending = Some([200.0, 125.0]);
        assert!(
            state
                .moved(hwnd, [220, 140], true, |_| panic!("pending press move"))
                .is_none()
        );
        assert!(state.sample().is_none());
        assert_eq!(state.pending, Some([200.0, 125.0]));
        assert_eq!(state.snapshot().canceled_before_press, 0);
    }

    #[test]
    fn lost_primary_or_capture_clears_the_sample_and_cannot_rearm_on_motion() {
        let target = target();
        let hwnd = target.platform.hwnd;
        let mut state = admitted(target);
        assert!(state.moved(hwnd, [200, 125], false, |_| Ok(())).is_some());
        assert!(state.sample().is_none());
        assert_eq!(state.snapshot().hold_losses[HoldLoss::Button as usize], 1);
        assert!(
            state
                .moved(hwnd, [220, 140], true, |_| panic!("lost primary"))
                .is_none()
        );

        let mut state = admitted(target);
        assert!(
            state
                .moved(hwnd, [200, 125], true, |_| Err(HoldLoss::Capture))
                .is_some()
        );
        assert!(state.sample().is_none());
        assert_eq!(state.snapshot().hold_losses[HoldLoss::Capture as usize], 1);
    }

    #[test]
    fn saved_image_zoom_options_reach_the_guarded_hold_and_wheel_after_restart() {
        use crate::{gpui, plugin_settings::private_restart};

        const ID: &str = "ImageZoom";
        let size = f64::from(369.7_f32);
        let speed = f64::from(0.85_f32);
        let center = [200, 125];
        let target = target();
        let press = || admitted_with_profile(target, config::policy_snapshot().as_deref().ok());
        let wheel = |state: &mut State, delta_y, shift| {
            assert!(
                state
                    .update_held(
                        wheel_event(target.platform.hwnd, center, delta_y, shift),
                        |_| Ok(()),
                        |held| wheel_options(held, config::policy_snapshot().as_deref().ok()),
                    )
                    .is_some()
            );
        };

        private_restart::isolated(
            "image_zoom_observation::pointer::tests::saved_image_zoom_options_reach_the_guarded_hold_and_wheel_after_restart",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    let mut seed = Profile::default();
                    seed.preference_or_insert(ID, true);
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    seed.save(&path).unwrap();

                    let defaults = press().sample().unwrap();
                    assert_eq!((defaults.size, defaults.corner_radius), (100.0, 50.0));
                    for (key, value) in [
                        ("size", size.into()),
                        ("zoomSpeed", speed.into()),
                        ("square", true.into()),
                    ] {
                        assert!(gpui::set_plugin_setting(ID, key, value));
                    }
                }

                let mut state = press();
                let initial = state.sample().unwrap();
                assert_eq!((initial.size, initial.corner_radius), (size, 0.0));

                wheel(&mut state, -100.0, false);
                let zoom = 2.0 + speed;
                assert_eq!(
                    state.sample().unwrap().image_size,
                    [400.0 * zoom, 250.0 * zoom]
                );
                assert_eq!(state.wheel_saves.zoom, (!restarted).then_some((zoom, 1)));

                if !restarted {
                    // This setting is read again for the next eligible wheel of the same hold.
                    assert!(gpui::set_plugin_setting(ID, "saveZoomValues", false.into()));
                }
                let committed = config::policy_snapshot().unwrap();
                let saved = &committed.plugins[ID].settings;
                assert_eq!(saved["zoomSpeed"].as_f64(), Some(speed));
                assert_eq!(saved["saveZoomValues"].as_bool(), Some(false));

                wheel(&mut state, -32.0, true);
                let adjusted = state.sample().unwrap();
                assert_eq!(
                    (adjusted.size, adjusted.corner_radius),
                    (size + 32.0 * speed, 0.0)
                );
                assert!(state.wheel_saves.size.is_none());

                assert!(state.frame.release().is_some());
                assert_eq!(press().sample(), Some(initial));
                assert_eq!(*config::policy_snapshot().unwrap(), *committed);
                assert_eq!(Profile::load_existing(&path).unwrap(), *committed);
            },
        );
    }

    #[test]
    fn held_wheel_uses_current_direction_and_speed_without_resetting_the_lens() {
        let target = target();
        let hwnd = target.platform.hwnd;
        let mut profile = Profile::default();
        profile.preference_or_insert("ImageZoom", true).settings =
            serde_json::from_value(serde_json::json!({
                "saveZoomValues": false,
                "invertScroll": false,
                "nearestNeighbour": true,
                "square": true,
                "zoom": 4.0,
                "size": 120.0,
                "zoomSpeed": 1.25
            }))
            .unwrap();

        let mut state = admitted_with_profile(target, Some(&profile));
        let initial = state.sample().unwrap();
        assert_eq!(initial.origin, [140.0, 65.0]);
        assert_eq!(initial.image_size, [1600.0, 1000.0]);
        assert_eq!(initial.corner_radius, 0.0);
        assert!(initial.nearest_neighbour);
        assert!(!guarded_options(Some(&profile)).save_zoom_values);

        profile.preference_or_insert("ImageZoom", true).settings =
            serde_json::from_value(serde_json::json!({
                "saveZoomValues": false,
                "invertScroll": true,
                "zoom": 3.5,
                "size": 180.0,
                "zoomSpeed": 0.75
            }))
            .unwrap();

        assert!(state.moved(hwnd, [220, 140], true, |_| Ok(())).is_some());
        assert_eq!(state.sample().unwrap().origin, [160.0, 80.0]);
        assert!(
            state
                .update_held(
                    wheel_event(hwnd, [220, 140], 100.0, false),
                    |_| Ok(()),
                    |held| wheel_options(held, Some(&profile))
                )
                .is_some()
        );
        let zoomed = state.sample().unwrap();
        assert_eq!(zoomed.image_size, [1300.0, 812.5]);
        assert_eq!(zoomed.size, 120.0);

        profile
            .preference_or_insert("ImageZoom", true)
            .settings
            .insert("zoomSpeed".into(), serde_json::json!(0.25));
        let committed = profile.clone();
        assert!(
            state
                .update_held(
                    wheel_event(hwnd, [220, 140], 40.0, true),
                    |_| Ok(()),
                    |held| wheel_options(held, Some(&profile))
                )
                .is_some()
        );
        let updated = state.sample().unwrap();
        assert_eq!(updated.image_size, [1300.0, 812.5]);
        assert_eq!(updated.size, 110.0);
        assert_eq!(updated.corner_radius, 0.0);
        assert!(updated.nearest_neighbour);
        assert!(state.wheel_saves.zoom.is_none() && state.wheel_saves.size.is_none());

        assert!(state.frame.release().is_some());
        assert!(state.sample().is_none());
        state
            .frame
            .hold(Held::press(target, [200.0, 125.0], Some(&profile)).unwrap());
        let next = state.sample().unwrap();
        assert_eq!(next.image_size, [1400.0, 875.0]);
        assert_eq!(next.size, 180.0);
        assert_eq!(next.corner_radius, 90.0);
        assert!(!next.nearest_neighbour);
        assert!(
            state
                .update_held(
                    wheel_event(hwnd, [200, 125], -100.0, false),
                    |_| Ok(()),
                    |held| wheel_options(held, Some(&profile))
                )
                .is_some()
        );
        assert_eq!(state.sample().unwrap().image_size, [1500.0, 937.5]);
        assert_eq!(profile, committed);
    }

    #[test]
    fn malformed_choices_use_typed_defaults_and_saved_wheel_values_can_exceed_sliders() {
        let mut profile = Profile::default();
        profile.preference_or_insert("ImageZoom", true).settings =
            serde_json::from_value(serde_json::json!({
                "saveZoomValues": "false",
                "invertScroll": "false",
                "nearestNeighbour": 1,
                "square": true,
                "zoom": "8",
                "size": 49,
                "zoomSpeed": 6
            }))
            .unwrap();
        let options = guarded_options(Some(&profile));
        let defaults = Options::default();
        assert_eq!(options.zoom, defaults.zoom);
        assert_eq!(options.size, defaults.size);
        assert_eq!(options.zoom_speed, defaults.zoom_speed);
        assert_eq!(options.invert_scroll, defaults.invert_scroll);
        assert_eq!(options.nearest_neighbour, defaults.nearest_neighbour);
        assert!(options.square);
        assert_eq!(options.save_zoom_values, defaults.save_zoom_values);

        let settings = &mut profile.preference_or_insert("ImageZoom", true).settings;
        settings.insert("zoom".into(), serde_json::json!(75));
        settings.insert("size".into(), serde_json::json!(1200));
        let state = admitted_with_profile(target(), Some(&profile));
        let sample = state.sample().unwrap();
        assert_eq!(sample.image_size, [30000.0, 18750.0]);
        assert_eq!(sample.size, 1200.0);
    }

    #[test]
    fn held_wheels_record_immediate_typed_saves_without_writing_preferences() {
        let target = target();
        let hwnd = target.platform.hwnd;
        let center = [200, 125];
        let mut profile = Profile::default();
        let save_key = "saveZoomValues";
        profile
            .preference_or_insert("ImageZoom", true)
            .settings
            .insert(save_key.into(), true.into());
        let wheel = wheel_event(hwnd, center, -100.0, false);

        let mut inactive = State::default();
        assert!(
            inactive
                .update_held(wheel, |_| panic!("inactive"), |_| panic!("inactive save"))
                .is_none()
        );
        assert_eq!(inactive.snapshot().wheel_zoom_save_intents, 0);

        let mut state = admitted_with_profile(target, Some(&profile));
        let before = profile.clone();
        assert!(
            state
                .update_held(
                    wheel,
                    |_| Ok(()),
                    |held| wheel_options(held, Some(&profile))
                )
                .is_some()
        );
        assert!(
            state
                .update_held(
                    wheel_event(hwnd, center, -100.0, true),
                    |_| Ok(()),
                    |held| wheel_options(held, Some(&profile))
                )
                .is_some()
        );
        assert_eq!(state.wheel_saves.zoom, Some((2.5, 1)));
        assert_eq!(state.wheel_saves.size, Some((150.0, 1)));
        assert_eq!(profile, before);

        profile
            .preference_or_insert("ImageZoom", true)
            .settings
            .insert(save_key.into(), false.into());
        assert!(
            state
                .update_held(
                    wheel,
                    |_| Ok(()),
                    |held| wheel_options(held, Some(&profile))
                )
                .is_some()
        );
        assert_eq!(state.sample().unwrap().image_size, [1200.0, 750.0]);
        assert_eq!(state.wheel_saves.zoom, Some((2.5, 1)));

        profile
            .preference_or_insert("ImageZoom", true)
            .settings
            .insert(save_key.into(), true.into());
        let clamp = wheel_event(hwnd, center, 500.0, true);
        assert!(
            state
                .update_held(
                    clamp,
                    |_| Ok(()),
                    |held| wheel_options(held, Some(&profile))
                )
                .is_some()
        );
        // A clamped wheel still requests a source save, even without a redraw.
        assert!(
            state
                .update_held(
                    clamp,
                    |_| Ok(()),
                    |held| wheel_options(held, Some(&profile))
                )
                .is_none()
        );
        assert_eq!(state.wheel_saves.size, Some((50.0, 3)));
        let receipt = state.snapshot();
        assert_eq!(
            (
                receipt.wheel_zoom_save_intents,
                receipt.wheel_size_save_intents
            ),
            (1, 3)
        );
        assert_eq!(profile, before);

        assert!(state.frame.release().is_some());
        assert!(
            state
                .update_held(wheel, |_| panic!("released"), |_| panic!("released save"))
                .is_none()
        );
        assert_eq!(state.snapshot().wheel_zoom_save_intents, 1);
    }

    #[test]
    fn held_wheel_zooms_and_shift_wheel_resizes_only_on_visible_change() {
        let target = target();
        let hwnd = target.platform.hwnd;
        let mut state = admitted(target);
        let center = [200, 125];
        assert!(
            state
                .update_held(
                    wheel_event(hwnd, center, -100.0, false),
                    |_| Ok(()),
                    |held| wheel_options(held, None)
                )
                .is_some()
        );
        let zoomed = state.sample().unwrap();
        assert_eq!(zoomed.size, 100.0);
        assert_eq!(zoomed.image_size, [1000.0, 625.0]);
        assert!(
            state
                .update_held(
                    wheel_event(hwnd, center, -100.0, true),
                    |_| Ok(()),
                    |held| wheel_options(held, None)
                )
                .is_some()
        );
        let resized = state.sample().unwrap();
        assert_eq!(resized.size, 150.0);
        assert_eq!(resized.image_size, zoomed.image_size);
        assert_eq!(resized.origin, [125.0, 50.0]);
        assert!(
            state
                .update_held(
                    wheel_event(hwnd, center, 0.0, true),
                    |_| Ok(()),
                    |held| wheel_options(held, None)
                )
                .is_none()
        );
        assert!(
            state
                .update_held(
                    wheel_event(hwnd, center, f64::NAN, false),
                    |_| Ok(()),
                    |_| panic!("invalid wheel")
                )
                .is_none()
        );
        assert_eq!(state.sample(), Some(resized));
        assert_eq!(state.snapshot().wheel_lens_samples, 1);
        assert_eq!(state.snapshot().shift_wheel_lens_samples, 1);
    }

    #[test]
    fn outside_wheel_hides_without_applying_and_release_prevents_reentry() {
        let target = target();
        let hwnd = target.platform.hwnd;
        let mut state = admitted(target);
        let initial = state.sample();
        let outside = wheel_event(hwnd, [450, 140], -600.0, true);

        assert!(
            state
                .update_held(outside, |_| Ok(()), |_| panic!("outside wheel"))
                .is_some()
        );
        assert!(state.frame.holding());
        assert!(state.sample().is_none());
        assert!(
            state
                .update_held(outside, |_| Ok(()), |_| panic!("outside wheel"))
                .is_none()
        );
        assert_eq!(state.snapshot().hidden_lens_samples, 1);
        assert_eq!(state.snapshot().shift_wheel_lens_samples, 0);
        assert!(state.moved(hwnd, [200, 125], true, |_| Ok(())).is_some());
        assert_eq!(state.sample(), initial);
        state.frame.release();
        assert!(
            state
                .update_held(
                    wheel_event(hwnd, [200, 125], -100.0, false),
                    |_| { panic!("released wheel must not inspect the platform") },
                    |_| panic!("released wheel must not read the preference")
                )
                .is_none()
        );
        assert!(state.sample().is_none());
        assert_eq!(state.snapshot().wheel_lens_samples, 0);
        assert_eq!(state.snapshot().wheel_zoom_save_intents, 0);
        assert_eq!(state.snapshot().wheel_size_save_intents, 0);
    }

    #[test]
    fn wheel_refuses_foreign_sent_and_stale_input_and_retires_lost_hold() {
        let target = target();
        let hwnd = target.platform.hwnd;
        let point = [200, 125];
        let wheel = wheel_event(hwnd, point, -100.0, false);
        let mut state = admitted(target);
        let initial = state.sample();
        for rejected in [
            WindowPointer {
                queued: false,
                ..wheel
            },
            WindowPointer {
                window: hwnd + 1,
                ..wheel
            },
        ] {
            assert!(
                state
                    .update_held(
                        rejected,
                        |_| panic!("unscoped wheel"),
                        |_| panic!("unscoped save")
                    )
                    .is_none()
            );
        }
        assert_eq!(state.sample(), initial);
        assert_eq!(state.snapshot().wheel_lens_samples, 0);
        let lost = WindowPointer {
            action: PointerAction::Wheel {
                point,
                primary_down: false,
                delta_y: -100.0,
                shift: false,
            },
            ..wheel
        };
        assert!(
            state
                .update_held(lost, |_| Ok(()), |_| panic!("lost primary"))
                .is_some()
        );
        assert!(state.sample().is_none());
        assert_eq!(state.snapshot().hold_losses[HoldLoss::Button as usize], 1);

        let mut state = admitted(target);
        state.frame.begin(true);
        assert!(
            state
                .update_held(wheel, |_| panic!("stale frame"), |_| panic!("stale save"))
                .is_none()
        );
        assert!(!state.frame.holding());
        assert_eq!(state.snapshot().hold_losses[HoldLoss::Draw as usize], 1);

        let mut state = admitted(target);
        assert!(
            state
                .update_held(
                    wheel,
                    |_| Err(HoldLoss::Capture),
                    |_| panic!("canceled save")
                )
                .is_some()
        );
        assert!(state.sample().is_none());
        assert_eq!(state.snapshot().hold_losses[HoldLoss::Capture as usize], 1);
        assert_eq!(state.snapshot().wheel_zoom_save_intents, 0);
        assert_eq!(state.snapshot().wheel_size_save_intents, 0);
    }
}

