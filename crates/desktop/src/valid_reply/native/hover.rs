//! GPUI sometimes redraws a hovered quote without dispatching a move.
//! Observe only our own tagged context or undrained listener. Keep the native hitbox in the
//! painter and the Store borrow in the completion of that same draw.
use serde::{Deserialize, Serialize};
use super::{Binding, HAS_QUOTES, HOST, MOVE, lane, resolve};
use crate::{
    composer_lifecycle::mounted,
    composer_lifecycle_locators::{self, DrawFrame},
    input,
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::{cell::Cell, ffi::c_void, panic::catch_unwind, sync::atomic::Ordering};

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    draw: DrawFrame,
    paint: input::paint::Prepared,
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    Some(Prepared {
        draw: composer_lifecycle_locators::locate_draw_frame(scan).ok()?,
        paint: input::paint::prepare(scan)?,
    })
}

impl Prepared {
    pub(super) fn matches(self, image: &Image<'_>) -> bool {
        self.paint.matches(image)
    }

    pub(super) fn attach(self, image: &Image<'static>) -> Result<(), String> {
        // SAFETY: native startup is suspended and the frame matches the verified quote.
        unsafe { mounted::frame::attach_draw(image, self.draw)? };
        self.paint.attach(image)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Candidate {
    epoch: u64,
    hit: Option<Binding>,
}
fn merge(previous: Option<Candidate>, epoch: u64, binding: Binding) -> Candidate {
    let hit = match previous {
        Some(prior) if prior.epoch == epoch => prior.hit.filter(|b| *b == binding),
        _ => Some(binding),
    };
    Candidate { epoch, hit }
}
thread_local! {
    static PENDING:Cell<Option<Candidate>>=const{Cell::new(None)};
}

pub(crate) unsafe fn observe_paint<const SITE: u32>(
    owner: *mut u8,
    hitbox: *const u8,
    window: *mut c_void,
    app: *mut c_void,
) {
    if HAS_QUOTES.load(Ordering::Acquire) && !owner.is_null() && !hitbox.is_null() {
        let _ = catch_unwind(|| unsafe {
            let host = HOST.get()?;
            // A private tag is assigned only after the two stock IDs and
            // unloaded state agree. The painter can rebuild its listener
            // collection while retaining the context. Revalidate it here.
            let tagged = host.quote.private_base(owner);
            let payload = input::owned_mouse_phase_payload::<Binding>(
                owner as usize,
                input::motion::MOTION,
                &MOVE,
            )
            .ok()?;
            let id = tagged.or_else(|| payload.map(|p| p.current.key.base.message))?;
            #[cfg(feature = "native-development-hooks")]
            if host.fixture.is_some() {
                super::receipt(1 << (25 + SITE));
            }
            let current = lane(|rows| rows.unloaded(id))?;
            if payload.is_some_and(|p| p != current) {
                return None;
            }
            let binding = current;
            #[cfg(feature = "native-development-hooks")]
            if super::FIXTURE.get() == Some(&binding.current) {
                super::receipt(if payload.is_some() { 1 << 29 } else { 1 << 30 });
            }
            let epoch = mounted::current_frame(window, app)?;
            let inside = input::mouse_hitbox_hovered(hitbox.cast(), window);
            #[cfg(feature = "native-development-hooks")]
            if super::FIXTURE.get() == Some(&binding.current) {
                super::receipt(if inside { 8388608 } else { 4194304 });
            }
            super::late::ARRIVAL.sample(binding, inside, epoch);
            if lane(|rows| rows.sample_hitbox(binding, inside)) {
                PENDING.set(Some(merge(PENDING.get(), epoch, binding)));
            }
            Some(())
        });
    }
}

/// # Safety
/// Caller lends Window and App at the completion of their verified draw.
/// Reentrant or expired frames cannot perform a read.
pub(crate) unsafe fn finish(window: *mut c_void, app: *mut c_void, epoch: u64) {
    let retry = super::late::ARRIVAL.finish(epoch);
    let pending = PENDING.take();
    if pending.is_none()
        && let Some(retry) = retry
    {
        if mounted::current_frame(window, app) == Some(epoch) {
            unsafe { resolve(retry.binding, true, window, app, Some(retry)) };
        }
        return;
    }
    let Some(Candidate {
        epoch: source,
        hit: Some(binding),
    }) = pending
    else {
        return;
    };
    if source != epoch
        || mounted::current_frame(window, app) != Some(epoch)
        || !lane(|rows| rows.hit_current(binding))
    {
        return;
    }
    #[cfg(feature = "native-development-hooks")]
    if super::FIXTURE.get() == Some(&binding.current) {
        super::receipt(16777216);
    }
    unsafe { resolve(binding, true, window, app, None) }
}
