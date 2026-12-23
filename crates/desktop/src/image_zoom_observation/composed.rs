//! A transient, non-activating magnifier for the already painted viewer.
//! The compositor displays a bounded viewer crop or the caller's sampled pixels.
mod raster;

use super::viewport::Projection;
use std::{cell::Cell, ptr};
use windows_sys::{
    Win32::{
        Foundation::{HWND, POINT, RECT},
        Graphics::{Dwm::*, Gdi::*},
        System::Threading::{GetCurrentProcessId, GetCurrentThreadId},
        UI::WindowsAndMessaging::*,
    },
    core::w,
};

thread_local! {
    static LIVE: Cell<Option<Lens>> = const { Cell::new(None) };
    static POPUP: Cell<HWND> = const { Cell::new(ptr::null_mut()) };
    static CREATING_FOR: Cell<HWND> = const { Cell::new(ptr::null_mut()) };
    static BUSY: Cell<bool> = const { Cell::new(false) };
    static RETIRE: Cell<bool> = const { Cell::new(false) };
}

fn rect([left, top, right, bottom]: [i32; 4]) -> RECT {
    RECT {
        left,
        top,
        right,
        bottom,
    }
}

fn inside_client([left, top, right, bottom]: [i32; 4], [width, height]: [i32; 2]) -> bool {
    left >= 0 && top >= 0 && right <= width && bottom <= height && left < right && top < bottom
}

pub(super) fn client(hwnd: isize) -> Option<[i32; 2]> {
    let hwnd = hwnd as HWND;
    let mut process = 0;
    let mut size = RECT::default();
    // SAFETY: query only the window identified by the existing viewer input
    // owner. A foreign process or a different UI thread can never be a source.
    unsafe {
        if hwnd.is_null()
            || GetWindowThreadProcessId(hwnd, &mut process) != GetCurrentThreadId()
            || process != GetCurrentProcessId()
            || GetAncestor(hwnd, GA_ROOT) != hwnd
            || IsWindowVisible(hwnd) == 0
            || IsIconic(hwnd) != 0
            || GetClientRect(hwnd, &mut size) == 0
            || size.right <= 0
            || size.bottom <= 0
        {
            return None;
        }
    }
    Some([size.right, size.bottom])
}

/// A disabled thumbnail popup can still receive WM_MOUSEWHEEL when Windows
/// routes scrolling to the surface under the cursor. Only our already visible
/// popup can share its owner's queued wheel. Leave the native MSG untouched.
pub(crate) fn wheel_target(recipient: isize, captured: isize) -> Option<isize> {
    wheel_route(recipient, captured, POPUP.get() as isize, || {
        // SAFETY: this is the current UI thread's exact published lens.
        let popup = recipient as HWND;
        unsafe {
            !BUSY.get()
                && IsWindowVisible(popup) != 0
                && GetWindow(popup, GW_OWNER) == captured as HWND
                && GetForegroundWindow() == captured as HWND
        }
    })
}

fn wheel_route(
    recipient: isize,
    captured: isize,
    popup: isize,
    owned: impl FnOnce() -> bool,
) -> Option<isize> {
    (captured != 0
        && captured != popup
        && (recipient == captured || (recipient == popup && popup != 0 && owned())))
    .then_some(captured)
}

#[test]
fn queued_wheel_only_accepts_capture_or_its_exact_live_lens() {
    assert_eq!(wheel_route(7, 7, 9, || panic!()), Some(7));
    assert_eq!(wheel_route(9, 7, 9, || true), Some(7));
    assert_eq!(wheel_route(9, 7, 9, || false), None);
    for (recipient, capture, popup) in [(0, 0, 0), (0, 7, 0), (9, 0, 9), (8, 7, 9), (9, 9, 9)] {
        assert_eq!(wheel_route(recipient, capture, popup, || panic!()), None);
    }
}

pub(super) fn own_popup(hwnd: isize) -> bool {
    if hwnd == 0 || POPUP.get() as isize == hwnd {
        return hwnd != 0;
    }
    // The first WM_SIZE can arrive before CreateWindowExW returns.
    let owner = CREATING_FOR.get();
    let mask = WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT;
    !owner.is_null()
        && unsafe {
            GetWindow(hwnd as HWND, GW_OWNER) == owner
                && GetWindowLongW(hwnd as HWND, GWL_EXSTYLE) as u32 & mask == mask
                && GetWindowLongW(hwnd as HWND, GWL_STYLE) as u32 & WS_DISABLED != 0
        }
}

struct Lens {
    owner: HWND,
    window: HWND,
    thumbnail: isize,
    previous: Option<(Projection, [i32; 2])>,
}

enum Content<'a> {
    Thumbnail,
    Raster(raster::Frame<'a>),
}

impl Drop for Lens {
    fn drop(&mut self) {
        // SAFETY: owned resources, released on the creating thread. Owned
        // windows can already have been destroyed by an owner shutdown.
        unsafe {
            if self.thumbnail != 0 {
                DwmUnregisterThumbnail(self.thumbnail);
            }
            if self.owns_popup() {
                DestroyWindow(self.window);
            }
        }
        let _ = POPUP.try_with(|slot| {
            if slot.get() == self.window {
                slot.set(ptr::null_mut());
            }
        });
    }
}

impl Lens {
    fn owns_popup(&self) -> bool {
        unsafe {
            GetWindow(self.window, GW_OWNER) == self.owner
                && GetWindowThreadProcessId(self.window, ptr::null_mut()) == GetCurrentThreadId()
        }
    }

    fn create(owner: HWND, layered: bool) -> Option<Self> {
        client(owner as isize)?;
        CREATING_FOR.set(owner);
        let style = WS_EX_TOOLWINDOW
            | WS_EX_NOACTIVATE
            | WS_EX_TRANSPARENT
            | if layered { WS_EX_LAYERED } else { 0 };
        // SAFETY: STATIC is a system class. The hidden, disabled popup takes
        // no focus, capture, input, taskbar slot or window of its own in Alt-Tab.
        let window = unsafe {
            CreateWindowExW(
                style,
                w!("STATIC"),
                w!("Embercord ImageZoom"),
                WS_POPUP | WS_DISABLED,
                0,
                0,
                1,
                1,
                owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        CREATING_FOR.set(ptr::null_mut());
        if window.is_null() {
            return None;
        }
        POPUP.set(window);
        let mut lens = Self {
            owner,
            window,
            thumbnail: 0,
            previous: None,
        };
        // SAFETY: both top-level windows belong to the same process.
        if !layered
            && (unsafe { DwmRegisterThumbnail(window, owner, &mut lens.thumbnail) } < 0
                || lens.thumbnail == 0)
        {
            return None;
        }
        Some(lens)
    }

    fn present(&mut self, view: Projection, content: Content<'_>) -> Option<()> {
        let client = client(self.owner as isize)?;
        let thumbnail = matches!(content, Content::Thumbnail);
        if !inside_client(view.bounds, client) || (thumbnail && !inside_client(view.source, client))
        {
            return None;
        }
        let [x, y, right, bottom] = view.bounds;
        let (width, height) = (right - x, bottom - y);
        let mut origin = POINT { x, y };
        // SAFETY: bounded source and destination coordinates, same-thread
        // owned popup. No desktop DC, readback or copied texture is needed.
        unsafe {
            if !self.owns_popup() || ClientToScreen(self.owner, &mut origin) == 0 {
                return None;
            }
            let position = [origin.x, origin.y];
            if thumbnail && self.previous == Some((view, position)) {
                return Some(());
            }
            let shape = (view.shape, view.round);
            if self
                .previous
                .is_none_or(|(last, _)| (last.shape, last.round) != shape)
            {
                let region = if view.round {
                    // GDI omits the lower and right edges of the ellipse.
                    // Include the last projected pixel on both axes.
                    let mut bounds = rect(view.shape);
                    bounds.right = bounds.right.checked_add(1)?;
                    bounds.bottom = bounds.bottom.checked_add(1)?;
                    let r = CreateEllipticRgnIndirect(&bounds);
                    if r.is_null() {
                        return None;
                    }
                    r
                } else {
                    ptr::null_mut()
                };
                // SetWindowRgn takes ownership on success only.
                if SetWindowRgn(self.window, region, 0) == 0 {
                    if !region.is_null() {
                        DeleteObject(region);
                    }
                    return None;
                }
            }
            if RETIRE.get() || !self.owns_popup() {
                return None;
            }
            let position_flags = match content {
                Content::Thumbnail => {
                    let properties = DWM_THUMBNAIL_PROPERTIES {
                        dwFlags: DWM_TNP_VISIBLE
                            | DWM_TNP_RECTDESTINATION
                            | DWM_TNP_RECTSOURCE
                            | DWM_TNP_SOURCECLIENTAREAONLY
                            | DWM_TNP_OPACITY,
                        rcDestination: rect([0, 0, width, height]),
                        rcSource: rect(view.source),
                        opacity: 255,
                        fVisible: 1,
                        fSourceClientAreaOnly: 1,
                    };
                    if DwmUpdateThumbnailProperties(self.thumbnail, &properties) < 0 {
                        return None;
                    }
                    0
                }
                Content::Raster(frame) => {
                    frame.present(self.window, &origin)?;
                    // The layered window update already moved and sized the popup.
                    SWP_NOMOVE | SWP_NOSIZE
                }
            };
            if RETIRE.get()
                || !self.owns_popup()
                || SetWindowPos(
                    self.window,
                    HWND_TOP,
                    origin.x,
                    origin.y,
                    width,
                    height,
                    position_flags | SWP_NOACTIVATE | SWP_NOOWNERZORDER | SWP_SHOWWINDOW,
                ) == 0
            {
                return None;
            }
            self.previous = Some((view, position));
        }
        Some(())
    }
}

pub(super) fn publish(sample: Option<(isize, Projection)>) -> bool {
    publish_content(sample.map(|(owner, projection)| (owner, projection, Content::Thumbnail)))
}

/// Present tightly packed, top-down straight-alpha BGRA for the projection's
/// destination. On failure retire the popup and let the caller decide on a fallback.
pub(super) fn publish_raster(owner: isize, projection: Projection, pixels: &[u8]) -> bool {
    publish_content(
        raster::Frame::new(projection.bounds, pixels)
            .map(|frame| (owner, projection, Content::Raster(frame))),
    )
}

/// User32 sends window messages synchronously. Keep no RefCell borrow
/// across those calls. Cancellation during a move wins over presentation.
fn publish_content(sample: Option<(isize, Projection, Content<'_>)>) -> bool {
    if BUSY.replace(true) {
        if sample.is_none() {
            RETIRE.set(true);
        }
        return false;
    }
    RETIRE.set(false);
    let old = LIVE.take();
    let candidate = sample.and_then(|(owner, projection, content)| {
        let layered = matches!(content, Content::Raster(_));
        let mut lens = old
            .filter(|lens| lens.owner as isize == owner && layered == (lens.thumbnail == 0))
            .or_else(|| Lens::create(owner as HWND, layered))?;
        lens.present(projection, content)?;
        Some(lens)
    });
    let next = candidate.filter(|_| !RETIRE.get());
    let visible = next.is_some();
    LIVE.set(next);
    BUSY.set(false);
    visible
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raster_rejects_invalid_input_without_opening_a_window() {
        let view = Projection {
            source: [0; 4],
            bounds: [0, 0, 1, 1],
            shape: [0, 0, 1, 1],
            round: false,
        };
        assert!(!publish_raster(0, view, &[0; 3]));
        assert!(!publish_raster(0, view, &[0; 4]));
        assert!(!publish(None));
        assert!(POPUP.get().is_null());
    }

    #[test]
    #[ignore = "opens a temporary Windows compositor test pattern on the interactive desktop"]
    fn windows_composed_sample() {
        use std::time::{Duration, Instant};
        struct TestWindow(HWND);
        impl Drop for TestWindow {
            fn drop(&mut self) {
                publish(None);
                unsafe {
                    DestroyWindow(self.0);
                }
            }
        }
        // Only this disposable, self-painted window can be the source.
        // Four unequal color blocks with a thin white cross distinguish
        // magnification and correct cropping from a full-window preview.
        unsafe {
            let source = CreateWindowExW(
                WS_EX_NOACTIVATE,
                w!("STATIC"),
                w!("Embercord lens calibration"),
                WS_POPUP | WS_VISIBLE,
                100,
                105,
                480,
                300,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            );
            assert!(!source.is_null());
            let _window = TestWindow(source);
            let pump = |ms| {
                let until = Instant::now() + Duration::from_millis(ms);
                while Instant::now() < until {
                    let mut msg = MSG::default();
                    while PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    std::thread::sleep(Duration::from_millis(16));
                }
            };
            pump(100);
            let hwnd = source as isize;
            assert_eq!(client(hwnd), Some([480, 300]));
            let dc = GetDC(source);
            assert!(!dc.is_null());
            for (bounds, color) in [
                ([0, 0, 480, 300], 0x26211f),
                ([52, 48, 172, 168], 0xffffff),
                ([52, 48, 104, 119], 0x3479ec),
                ([107, 48, 172, 119], 0x5ac14d),
                ([52, 122, 104, 168], 0xe68b48),
                ([107, 122, 172, 168], 0x559ff9),
            ] {
                let brush = CreateSolidBrush(color);
                assert_ne!(FillRect(dc, &rect(bounds), brush), 0);
                DeleteObject(brush);
            }
            ReleaseDC(source, dc);
            assert!(DwmFlush() >= 0);
            let foreground = GetForegroundWindow();
            let view = Projection {
                source: [85, 88, 135, 138],
                bounds: [230, 48, 430, 248],
                shape: [0, 0, 200, 200],
                round: true,
            };
            assert!(publish(Some((hwnd, view))));
            let popup = POPUP.get();
            assert!(!popup.is_null());
            assert_eq!(foreground, GetForegroundWindow());
            assert_ne!(IsWindowVisible(popup), 0);
            assert_ne!(GetWindowLongW(popup, GWL_STYLE) as u32 & WS_DISABLED, 0);
            let mut r = RECT::default();
            assert_ne!(GetWindowRgnBox(popup, &mut r), 0);
            assert_eq!([r.right, r.bottom], [200, 200]);
            assert!(DwmFlush() >= 0);
            pump(12000);
            assert!(publish(Some((
                hwnd,
                Projection {
                    round: false,
                    ..view
                }
            ))));
            assert_eq!(popup, POPUP.get());
            pump(300);
            assert!(!publish(Some((
                hwnd,
                Projection {
                    source: [-1, 0, 10, 10],
                    ..view
                }
            ))));
            assert_eq!(IsWindow(popup), 0);
            assert!(publish(Some((hwnd, view))));
            let next = POPUP.get();
            assert!(!publish(None));
            assert!(POPUP.get().is_null());
            assert_eq!(IsWindow(next), 0);
        }
    }
}
