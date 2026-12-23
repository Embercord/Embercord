//! One bounded wait on the existing initialization thread, after the child health decision.
//! A signalled event is only an ordering hint; callers must authenticate settled store state.

use embercord_core::launch_commit::{self, Descriptor};
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicU8, Ordering},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{OpenEventW, SYNCHRONIZATION_SYNCHRONIZE, WaitForSingleObject},
};

const NOT_PENDING: u8 = 0;
const UNAVAILABLE: u8 = 1;
const READY: u8 = 2;
const WAITING: u8 = 3;
const CONFIRMED: u8 = 4;
const TIMED_OUT: u8 = 5;
static PHASE: AtomicU8 = AtomicU8::new(NOT_PENDING);
static COMMIT: OnceLock<Option<Mutex<Option<Commit>>>> = OnceLock::new();

struct Event(usize);
impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: this guard owns one successful, non-inherited OpenEventW result.
        unsafe { CloseHandle(self.0 as HANDLE) };
    }
}
struct Commit {
    event: Event,
    descriptor: Descriptor,
}

pub(crate) enum Outcome {
    NotPending,
    Confirmed(Descriptor),
    Unavailable,
    TimedOut,
}

pub(crate) fn required() -> bool {
    super::startup_health::was_requested() && !super::startup_health::guard_only()
}

/// Call once after startup_health::capture. No health request means no event lookup or wait.
pub(crate) fn capture() {
    COMMIT.get_or_init(|| {
        if !required() {
            return None;
        }
        PHASE.store(UNAVAILABLE, Ordering::Release);
        let encoded = std::env::var(launch_commit::ENV_KEY).ok()?;
        let descriptor = launch_commit::decode(&encoded).ok()?;
        let name: Vec<u16> = descriptor
            .event_name()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // SAFETY: name is bounded and NUL terminated. Only wait access is requested; this handle
        // is explicitly non-inheritable and never authorizes modifying or trusting store state.
        let event = unsafe { OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
        if event.is_null() {
            return None;
        }
        PHASE.store(READY, Ordering::Release);
        Some(Mutex::new(Some(Commit {
            event: Event(event as usize),
            descriptor,
        })))
    });
}

/// Sanitized coarse diagnostics only: never expose descriptors, identifiers or event names.
pub(crate) fn state() -> &'static str {
    match PHASE.load(Ordering::Acquire) {
        NOT_PENDING => "not pending",
        READY => "ready",
        WAITING => "waiting",
        CONFIRMED => "confirmed",
        TIMED_OUT => "timed out",
        _ => "unavailable",
    }
}

/// Invoke once on the existing initialization thread; never from a native UI callback. False
/// closes the capability immediately. A timeout or failure cannot revive this captured attempt.
pub(crate) fn wait_after_initialization(success: bool) -> Outcome {
    if !required() {
        return Outcome::NotPending;
    }
    let Some(Some(commit)) = COMMIT.get() else {
        PHASE.store(UNAVAILABLE, Ordering::Release);
        return Outcome::Unavailable;
    };
    let mut slot = match commit.lock() {
        Ok(slot) => slot,
        Err(poisoned) => {
            poisoned.into_inner().take();
            PHASE.store(UNAVAILABLE, Ordering::Release);
            return Outcome::Unavailable;
        }
    };
    let Some(commit) = slot.take() else {
        return Outcome::Unavailable;
    };
    drop(slot);
    if !success {
        PHASE.store(UNAVAILABLE, Ordering::Release);
        return Outcome::Unavailable;
    }
    PHASE.store(WAITING, Ordering::Release);
    // SAFETY: this owned synchronization-only event remains live through this single finite wait.
    let waited = unsafe { WaitForSingleObject(commit.event.0 as HANDLE, 60_000) };
    match waited {
        WAIT_OBJECT_0 => {
            PHASE.store(CONFIRMED, Ordering::Release);
            Outcome::Confirmed(commit.descriptor)
        }
        WAIT_TIMEOUT => {
            PHASE.store(TIMED_OUT, Ordering::Release);
            Outcome::TimedOut
        }
        _ => {
            PHASE.store(UNAVAILABLE, Ordering::Release);
            Outcome::Unavailable
        }
    }
}
