//! One synchronous native draw activation. Epochs are owned scalars, never saved UI leases.
use crate::composer_lifecycle_locators::DrawFrame;
use phoenix_hook::{image::Image, pattern::Pattern};
use std::{
    cell::Cell,
    ffi::c_void,
    sync::atomic::{AtomicUsize, Ordering},
};

type Finish = unsafe fn(*mut c_void, *mut c_void);
static FINISH: std::sync::OnceLock<Finish> = std::sync::OnceLock::new();
static DRAW_SITE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
#[unsafe(no_mangle)]
static EMBERCORD_COMPOSER_DRAW: AtomicUsize = AtomicUsize::new(0);
#[derive(Clone, Copy)]
struct Frame {
    epoch: u64,
    window: usize,
    app: usize,
}
thread_local! {
    static CURRENT:Cell<Option<Frame>>=const{Cell::new(None)};
    static NEXT:Cell<u64>=const{Cell::new(0)};
    static DEPTH:Cell<u32>=const{Cell::new(0)};
}
pub(super) fn current(window: *mut c_void, app: *mut c_void) -> Option<u64> {
    CURRENT
        .get()
        .filter(|f| f.window == window as usize && f.app == app as usize)
        .map(|f| f.epoch)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) fn observation_epoch() -> Option<u64> {
    CURRENT.get().map(|frame| frame.epoch)
}
// Keep the original native argument registers and return registers intact. The draw's original
// Window/App borrows live only on this stack; no deferred callback receives either pointer.
core::arch::global_asm!(
    ".text",
    ".globl embercord_composer_draw",
    ".seh_proc embercord_composer_draw",
    "embercord_composer_draw:",
    "sub rsp,0x68",
    ".seh_stackalloc 0x68",
    ".seh_endprologue",
    "mov [rsp+0x20],rcx",
    "mov [rsp+0x28],rdx",
    "mov [rsp+0x30],r8",
    "mov [rsp+0x38],r9",
    "call embercord_composer_frame_enter",
    "mov rcx,[rsp+0x20]",
    "mov rdx,[rsp+0x28]",
    "mov r8,[rsp+0x30]",
    "mov r9,[rsp+0x38]",
    "call qword ptr [rip+EMBERCORD_COMPOSER_DRAW]",
    "mov [rsp+0x40],rax",
    "mov [rsp+0x48],rdx",
    "movdqu [rsp+0x50],xmm0",
    "mov rcx,[rsp+0x20]",
    "mov rdx,[rsp+0x28]",
    "call embercord_composer_frame_exit",
    "mov rax,[rsp+0x40]",
    "mov rdx,[rsp+0x48]",
    "movdqu xmm0,[rsp+0x50]",
    "add rsp,0x68",
    "ret",
    ".seh_endproc",
);
unsafe extern "C" {
    fn embercord_composer_draw();
}
#[unsafe(no_mangle)]
extern "C" fn embercord_composer_frame_enter(window: *mut c_void, app: *mut c_void) {
    let _ = std::panic::catch_unwind(|| {
        crate::input_dispatch::invalidate_hover_prefix();
        unsafe { crate::chat_hitbox::begin_draw(window, app) };
        crate::composer_focus_event::clear_pending();
        let depth = DEPTH.get();
        DEPTH.set(depth.saturating_add(1));
        #[cfg(target_arch = "x86_64")]
        crate::image_zoom_observation::begin_draw(window as usize, depth == 0);
        // Reentrant draw invalidates both activations, rather than restoring an older membership.
        CURRENT.set(None);
        super::clear_frame();
        if depth != 0 || window.is_null() || app.is_null() {
            return;
        }
        if let Some(epoch) = NEXT.get().checked_add(1) {
            NEXT.set(epoch);
            CURRENT.set(Some(Frame {
                epoch,
                window: window as usize,
                app: app as usize,
            }));
        }
    });
}
#[unsafe(no_mangle)]
unsafe extern "C" fn embercord_composer_frame_exit(window: *mut c_void, app: *mut c_void) {
    #[cfg(all(windows, target_arch = "x86_64"))]
    crate::message_logger_edited_marker::named::clear();
    // The original native draw has returned. Seal its structural frame before completing
    // priority/history and delayed insertion; CURRENT stays live through those operations.
    if std::panic::catch_unwind(|| unsafe { crate::chat_hitbox::end_draw(window, app) }).is_err() {
        crate::chat_hitbox::invalidate_generation(0);
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    if let Some(epoch) = current(window, app) {
        let _ = std::panic::catch_unwind(|| unsafe {
            crate::valid_reply::native::finish_frame(window, app, epoch);
            #[cfg(feature = "native-development-hooks")]
            crate::message_logger_rows::finish_hover(epoch);
        });
    }
    let _ = std::panic::catch_unwind(|| {
        if current(window, app).is_some() {
            #[cfg(target_arch = "x86_64")]
            crate::image_zoom_observation::end_draw(window as usize);
            if let Some(finish) = FINISH.get() {
                unsafe { finish(window, app) }
            }
        }
    });
    crate::composer_focus_event::clear_pending();
    CURRENT.set(None);
    super::clear_frame();
    DEPTH.set(DEPTH.get().saturating_sub(1));
}
/// # Safety
/// Suspended pre-entry only; the installed DLL remains process-pinned.
pub(super) unsafe fn attach(
    image: &Image<'static>,
    metadata: DrawFrame,
    finish: Finish,
) -> Result<(), String> {
    FINISH
        .set(finish)
        .map_err(|_| "Native composer frame observer already attached")?;
    // SAFETY: this is the same suspended native draw activation.
    unsafe { attach_draw(image, metadata) }
}

/// # Safety
/// This shares one verified activation between consumers during suspended startup.
pub(crate) unsafe fn attach_draw(
    image: &Image<'static>,
    metadata: DrawFrame,
) -> Result<(), String> {
    if let Some(&installed) = DRAW_SITE.get() {
        return (installed == metadata.draw)
            .then_some(())
            .ok_or_else(|| "Shared native draw activation changed".into());
    }
    let original = unsafe {
        image.hook_entry(
            metadata.draw,
            Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??"),
            19,
            embercord_composer_draw as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    DRAW_SITE
        .set(metadata.draw)
        .map_err(|_| "Native draw frame already attached")?;
    EMBERCORD_COMPOSER_DRAW.store(original, Ordering::Release);
    Ok(())
}
