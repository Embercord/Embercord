//! Isolated still attachment preview and its hover state.
pub(super) use crate::input::motion::MOTION;
use crate::{
    gpui, input, message_logger_fixture as fixture,
    message_logger_ui::Scope,
    native_ready_image::{append_pixels, available},
};
use embercord_features::message_logger::{
    MessageKey,
    media::{Frame, Hover},
};
use std::{cell::Cell, ffi::c_void, time::Instant};

const SIDE: usize = 32;
const PIXEL_BYTES: usize = SIDE * SIDE * 4;
type Owner = (Scope, MessageKey);

thread_local! {
    static PREVIEW: Cell<Option<(Owner, Hover)>> = const { Cell::new(None) };
    static REQUESTED: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn observe_scope(scope: Option<Scope>) {
    if !available() {
        return;
    }
    REQUESTED.set(false);
    if PREVIEW.get().is_some_and(|((owner, key), _)| {
        Some(owner) != scope || !fixture::has_still_fixture(owner, key)
    }) {
        PREVIEW.set(None);
    }
}

fn request_frame() {
    if !REQUESTED.replace(true) {
        crate::refresh::redraw();
    }
}

static MOVE: gpui::RcFnVtbl = gpui::RcFnVtbl {
    drop_in_place: super::discard as *const c_void,
    size: 0,
    align: 1,
    call_once: motion as *const c_void,
    call_mut: motion as *const c_void,
    call: motion as *const c_void,
    extra: std::ptr::null(),
};

unsafe extern "C" fn motion(
    _: *const u8,
    _: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *const c_void,
    _: *mut c_void,
) {
    if phase != 1 {
        return;
    }
    fixture::still_hover(64);
    unsafe { update_hover(hitbox, window) };
}

/// # Safety
/// Called only at the verified Div paint before draining the three native
/// mouse listener vectors. The hitbox and window live for the entire call.
pub(super) unsafe fn paint(interactivity: *const u8, hitbox: *const u8, window: *const c_void) {
    if PREVIEW.get().is_none() {
        return;
    }
    let vector = unsafe { interactivity.add(MOTION) };
    if unsafe { vector.add(16).cast::<usize>().read_unaligned() } != 1 {
        return;
    }
    // A single owned Box fat pointer is initialized. Compare only its vtable.
    let pair = unsafe {
        vector
            .add(8)
            .cast::<*const *const gpui::RcFnVtbl>()
            .read_unaligned()
    };
    if pair.is_null() || !std::ptr::eq(unsafe { pair.add(1).read_unaligned() }, &MOVE) {
        return;
    }
    fixture::still_hover(128);
    unsafe { update_hover(hitbox.cast(), window) };
}

unsafe fn update_hover(hitbox: *const c_void, window: *const c_void) {
    if hitbox.is_null() || window.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let Some((owner, mut hover)) = PREVIEW.get() else {
            return;
        };
        if fixture::current_still() != Some(owner) {
            PREVIEW.set(None);
            return;
        }
        // SAFETY: the Div painter passes the same Hitbox identity and Window
        // to both verified dispatch wrappers. No Hitbox or Window is retained.
        let entered = unsafe { input::mouse_hitbox_hovered(hitbox, window) };
        if hover.set(entered, Instant::now()) {
            PREVIEW.set(Some((owner, hover)));
            fixture::still_hover(if entered { 2 } else { 16 });
            request_frame();
        }
    });
}

fn fixture_pixels(frame: Frame) -> [u8; PIXEL_BYTES] {
    let colors = [
        [248, 196, 48, 255],
        [16, 104, 223, 255],
        [176, 21, 65, 255],
        [24, 200, 136, 255],
    ]
    .map(|rgba| {
        // The native ready image consumes BGRA. Compute luminance in source
        // RGBA order and convert only when handing pixels to the renderer.
        let [red, green, blue, alpha] = frame.rgba(rgba);
        [blue, green, red, alpha]
    });
    let mut pixels = [0; PIXEL_BYTES];
    for (i, pixel) in pixels.chunks_exact_mut(4).enumerate() {
        let index = usize::from(i % SIDE >= 11) + 2 * usize::from(i / SIDE >= 19);
        pixel.copy_from_slice(&colors[index]);
    }
    pixels
}

#[test]
fn still_uses_native_channel_order_only_after_grayscale() {
    let pixels = |color| {
        fixture_pixels(Frame {
            color,
            animating: false,
        })
    };
    let colored = pixels(1.0);
    for (x, y, expected) in [
        (0, 0, [48, 196, 248, 255]),
        (11, 0, [223, 104, 16, 255]),
        (0, 19, [65, 21, 176, 255]),
        (31, 31, [136, 200, 24, 255]),
    ] {
        let i = (y * SIDE + x) * 4;
        assert_eq!(&colored[i..i + 4], &expected);
    }
    let gray = pixels(0.0);
    assert_eq!(&gray[..4], &[196, 196, 196, 255]);
    assert!(
        gray.chunks_exact(4)
            .all(|p| p[0] == p[1] && p[1] == p[2] && p[3] == 255)
    );
}

/// Append one ready image during the guarded fixture's synchronous GPUI render.
///
/// # Safety
/// The caller supplies a complete live Div in the guard's current render and
/// keeps its owner armed. Calls are confined to the installed client's UI thread.
pub(super) unsafe fn append_fixture(parent: &mut gpui::RawDiv) -> bool {
    let Some(owner) = fixture::current_still() else {
        return false;
    };
    // SAFETY: verified against this painter before attachment. The isolated
    // fixture creates one visible, non-spoiler preview and no clickable action.
    if !unsafe { input::bind_mouse_phase_stateless(parent, MOTION, &MOVE) } {
        return false;
    }
    let hover = PREVIEW
        .get()
        .filter(|(prior, _)| *prior == owner)
        .map_or_else(Hover::default, |(_, hover)| hover);
    PREVIEW.set(Some((owner, hover)));
    let Some(frame) = hover.visible_frame(false, Instant::now()) else {
        return false;
    };
    let pixels = fixture_pixels(frame);
    let pushed = unsafe { append_pixels(parent, SIDE, &pixels) };
    if pushed {
        fixture::still_hover(match (hover.entered(), frame.animating) {
            (true, true) => 4,
            (true, false) => 8,
            (false, true) => 32,
            (false, false) => 1,
        });
        if frame.animating {
            request_frame();
        }
    }
    pushed
}
