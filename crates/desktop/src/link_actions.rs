//! Minimal Windows clipboard and external-opening actions. No requests are issued by Embercord.
use std::{ffi::c_void, ptr};
#[link(name = "user32")]
unsafe extern "system" {
    fn OpenClipboard(owner: isize) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(format: u32, memory: *mut c_void) -> *mut c_void;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn GlobalLock(memory: *mut c_void) -> *mut c_void;
    fn GlobalUnlock(memory: *mut c_void) -> i32;
    fn GlobalFree(memory: *mut c_void) -> *mut c_void;
}
#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: *mut c_void,
        operation: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
    ) -> isize;
}
pub fn copy(text: &str) -> bool {
    let text: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    // SAFETY: all handles are owned here until successful clipboard transfer; UTF16 buffer is bounded.
    unsafe {
        if OpenClipboard(0) == 0 {
            return false;
        }
        let memory = GlobalAlloc(2, text.len() * 2);
        if memory.is_null() {
            CloseClipboard();
            return false;
        }
        let target = GlobalLock(memory).cast::<u16>();
        if target.is_null() {
            GlobalFree(memory);
            CloseClipboard();
            return false;
        }
        ptr::copy_nonoverlapping(text.as_ptr(), target, text.len());
        GlobalUnlock(memory);
        let success = EmptyClipboard() != 0 && !SetClipboardData(13, memory).is_null();
        if !success {
            GlobalFree(memory);
        }
        CloseClipboard();
        success
    }
}
pub fn open(url: &str) -> bool {
    if url.contains('\0') {
        return false;
    }
    let url: Vec<u16> = url.encode_utf16().chain(Some(0)).collect();
    let verb: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
    // SAFETY: NUL-terminated strings remain alive throughout the synchronous shell call.
    unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            url.as_ptr(),
            ptr::null(),
            ptr::null(),
            1,
        ) > 32
    }
}
