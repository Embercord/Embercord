//! Native redraw binding adapted from Sunbird (MIT); see THIRD_PARTY_NOTICES.md.
use phoenix_hook::x86;
use std::{
    ffi::c_void,
    sync::atomic::{AtomicUsize, Ordering},
};
static VALIDATION: AtomicUsize = AtomicUsize::new(0);
pub fn set_validation_offset(offset: usize) {
    VALIDATION.store(offset, Ordering::Release);
}
#[link(name = "user32")]
unsafe extern "system" {
    fn EnumWindows(cb: unsafe extern "system" fn(isize, isize) -> i32, param: isize) -> i32;
    fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
    fn IsWindowVisible(hwnd: isize) -> i32;
    fn GetClassNameW(hwnd: isize, buf: *mut u16, len: i32) -> i32;
    fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
    fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn InvalidateRect(hwnd: isize, rect: *const c_void, erase: i32) -> i32;
}
pub fn redraw() {
    let target = (std::process::id(), VALIDATION.load(Ordering::Acquire));
    // SAFETY: target remains live for the synchronous window enumeration.
    unsafe { EnumWindows(redraw_window, (&raw const target).addr().cast_signed()) };
}
unsafe extern "system" fn redraw_window(hwnd: isize, param: isize) -> i32 {
    // SAFETY: caller passes the live tuple above, and Win32 queries accept these window handles.
    unsafe {
        let (want, offset) = *(param as *const (u32, usize));
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, &raw mut pid);
        if pid != want || IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut cls = [0u16; 32];
        let len = GetClassNameW(hwnd, cls.as_mut_ptr(), 32).cast_unsigned() as usize;
        if offset != 0
            && cls
                .get(..len)
                .is_some_and(|s| String::from_utf16_lossy(s) == "Zed::Window")
        {
            let data = GetWindowLongPtrW(hwnd, -21).cast_unsigned();
            let word = |at| {
                x86::read_memory(at, 8)
                    .and_then(|v| v.try_into().ok())
                    .map(usize::from_le_bytes)
            };
            let ptr = |at| word(at).filter(|v| *v != 0 && *v != usize::MAX);
            if let Some(rc) = ptr(data)
                && ptr(rc).is_some()
                && let Some(token) = rc.checked_add(offset).and_then(word)
            {
                PostMessageW(hwnd, 0x0405, token, 0);
                return 1;
            }
        }
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
    1
}
