//! Optional inherited startup-health capability. No status-file, polling or update authentication.
use embercord_core::launch_health;
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation,
    },
    System::Threading::SetEvent,
};

static HEALTH: OnceLock<Option<Mutex<Health>>> = OnceLock::new();
static REQUESTED: AtomicBool = AtomicBool::new(false);
/// The launcher's untested-host start key (release id, Phoenix executable hash), if any.
static UNTESTED: OnceLock<Option<(String, String)>> = OnceLock::new();

fn untested_key() -> Option<&'static (String, String)> {
    UNTESTED
        .get_or_init(|| {
            let value = std::env::var(embercord_core::untested_host::ENV_KEY).ok()?;
            let (release, phoenix) = embercord_core::untested_host::decode_key(&value)?;
            Some((release.to_owned(), phoenix.to_owned()))
        })
        .as_ref()
}

/// True when the launcher reported that the signed release does not list this Discord build.
/// Features still attach only where their own locators validate; this only relaxes the
/// all-requested-services gate into a warning and arms the launcher's crash-loop guard.
pub(crate) fn untested_host() -> bool {
    untested_key().is_some()
}

/// An untested start carries a health event for the crash-loop guard only. Without a commit
/// descriptor it is not a pending update and must not take the pending-update paths.
pub(crate) fn guard_only() -> bool {
    untested_host() && std::env::var_os(embercord_core::launch_commit::ENV_KEY).is_none()
}

/// Settle the launcher's pending untested start, also after the launcher stopped waiting.
fn settle_untested_start() {
    let Some((release, phoenix)) = untested_key() else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("embercord-untested-settle".into())
        .spawn(move || {
            if let Ok(dir) = embercord_core::data_directory() {
                let _ = embercord_core::untested_host::healthy(&dir, release, phoenix);
            }
        });
}

struct Event(usize);
impl Event {
    fn capture(value: usize) -> Option<Self> {
        let handle = value as HANDLE;
        let mut flags = 0;
        // SAFETY: this query validates the numeric local capability without consuming it.
        if unsafe { GetHandleInformation(handle, &raw mut flags) } == 0
            || flags & HANDLE_FLAG_INHERIT == 0
        {
            return None;
        }
        // The launcher allowlists this inherited EVENT_MODIFY_STATE duplicate. Claim ownership
        // only after the inherited-handle witness; never close an arbitrary non-inherited handle.
        let event = Self(value);
        // SAFETY: the validated inherited handle is owned here and must not leak to descendants.
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return None; // Event drops the received capability without signalling.
        }
        Some(event)
    }
}
impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: this guard owns one inherited handle, consumed exactly once on every path.
        unsafe { CloseHandle(self.0 as HANDLE) };
    }
}

#[derive(Clone, Copy)]
enum Observation {
    InitializationSucceeded,
    Failed,
    VerifiedFrame,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    None,
    Signal,
    Close,
}
#[derive(Default)]
struct Gate {
    initialized: bool,
    frame: bool,
    terminal: bool,
}
impl Gate {
    fn observe(&mut self, observation: Observation) -> Action {
        if self.terminal {
            return Action::None;
        }
        match observation {
            Observation::InitializationSucceeded => self.initialized = true,
            Observation::VerifiedFrame => self.frame = true,
            Observation::Failed => {
                self.terminal = true;
                return Action::Close;
            }
        }
        if self.initialized && self.frame {
            self.terminal = true;
            Action::Signal
        } else {
            Action::None
        }
    }
}
struct Health {
    gate: Gate,
    event: Option<Event>,
}

/// Capture once during pre-entry initialization. Missing, non-Unicode, oversized, malformed or
/// unavailable inherited descriptors are a permanent no-op, never a client startup failure.
/// The descriptor is local capability metadata, not authentication or an independent type proof.
pub(crate) fn capture() -> bool {
    HEALTH
        .get_or_init(|| {
            REQUESTED.store(
                std::env::var_os(launch_health::ENV_KEY).is_some(),
                Ordering::Release,
            );
            let _ = untested_key();
            let encoded = std::env::var(launch_health::ENV_KEY).ok()?;
            let descriptor = launch_health::decode(&encoded).ok()?;
            let event = Event::capture(descriptor.event_handle())?;
            Some(Mutex::new(Health {
                gate: Gate::default(),
                event: Some(event),
            }))
        })
        .is_some()
}
/// Preserve the distinction between an ordinary launch and an unavailable requested capability.
pub(crate) fn was_requested() -> bool {
    REQUESTED.load(Ordering::Acquire)
}
fn observe(observation: Observation) {
    let Some(Some(health)) = HEALTH.get() else {
        return;
    };
    let (mut health, observation) = match health.lock() {
        Ok(health) => (health, observation),
        Err(poisoned) => (poisoned.into_inner(), Observation::Failed),
    };
    // A terminal native writer failure can never be acknowledged as startup health.
    let observation = if phoenix_hook::image::unrecovered_code_write_failure()
        || phoenix_hook::image::unrecovered_word_write_failure()
    {
        Observation::Failed
    } else {
        observation
    };
    let action = health.gate.observe(observation);
    if action == Action::None {
        return;
    }
    if let Some(event) = health.event.take() {
        if action == Action::Signal {
            // SAFETY: launcher supplies a dedicated inherited EVENT_MODIFY_STATE capability.
            // Keep this tiny state lock through signal/close so concurrent terminal notifications
            // cannot overtake the decision. No plugin/native UI callback runs under this lock.
            let _ = unsafe { SetEvent(event.0 as HANDLE) };
            settle_untested_start();
        }
        // Also closes on SetEvent failure; neither a retry nor a second signal is permitted.
        drop(event);
    }
}

/// The caller combines required settings/hook initialization with the initial typed custom-
/// package readiness. False is terminal. A later successful retry cannot revive this attempt.
pub(crate) fn initialization_finished(success: bool) {
    observe(if success {
        Observation::InitializationSucceeded
    } else {
        Observation::Failed
    });
}
/// Cheap demand check for an existing render callback. Normal launches never perform health-
/// specific Workspace owner reads; no timer, worker or repeated readiness probe is installed.
pub(crate) fn needs_frame() -> bool {
    let Some(Some(health)) = HEALTH.get() else {
        return false;
    };
    match health.lock() {
        Ok(health) => !health.gate.terminal && !health.gate.frame && health.event.is_some(),
        Err(poisoned) => {
            drop(poisoned.into_inner());
            fail();
            false
        }
    }
}
/// Invoke only after a verified original native Workspace renderer has returned successfully.
/// This can precede or follow initialization_finished; visible UI or a timer is insufficient.
pub(crate) fn verified_frame() {
    crate::startup_diagnostics::note_first_frame();
    observe(Observation::VerifiedFrame);
}
/// Explicit terminal failure closes an owned capability without signalling it.
pub(crate) fn fail() {
    observe(Observation::Failed);
}

#[cfg(test)]
mod tests {
    use super::{Action, Gate, Observation};

    #[test]
    fn inherited_event_capture_clears_inheritance_signals_and_closes_only_owned_duplicate() {
        use super::Event;
        use std::ptr;
        use windows_sys::Win32::{
            Foundation::{
                CloseHandle, DuplicateHandle, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
                WAIT_OBJECT_0, WAIT_TIMEOUT,
            },
            System::Threading::{
                CreateEventW, EVENT_MODIFY_STATE, GetCurrentProcess, ResetEvent, SetEvent,
                WaitForSingleObject,
            },
        };

        // SAFETY: fixture-local unnamed manual-reset event, initially unsignalled/noninherited.
        let parent = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        assert!(!parent.is_null());
        let parent = Event(parent as usize);
        assert!(Event::capture(parent.0).is_none());
        // Rejection must not claim/close the noninherited parent capability.
        assert_ne!(unsafe { SetEvent(parent.0 as HANDLE) }, 0);
        assert_eq!(
            unsafe { WaitForSingleObject(parent.0 as HANDLE, 0) },
            WAIT_OBJECT_0
        );
        assert_ne!(unsafe { ResetEvent(parent.0 as HANDLE) }, 0);
        assert_eq!(
            unsafe { WaitForSingleObject(parent.0 as HANDLE, 0) },
            WAIT_TIMEOUT
        );

        let mut duplicate = ptr::null_mut();
        // SAFETY: duplicate only this fixture's event in this same process, signalling-only.
        assert_ne!(
            unsafe {
                DuplicateHandle(
                    GetCurrentProcess(),
                    parent.0 as HANDLE,
                    GetCurrentProcess(),
                    &raw mut duplicate,
                    EVENT_MODIFY_STATE,
                    1,
                    0,
                )
            },
            0
        );
        let child = match Event::capture(duplicate as usize) {
            Some(child) => child,
            None => {
                // Capture closes a claimed handle if clearing inheritance fails; otherwise the
                // fixture still owns it. Clean up only a still-valid fixture-local duplicate.
                let mut flags = 0;
                if unsafe { GetHandleInformation(duplicate, &raw mut flags) } != 0 {
                    unsafe { CloseHandle(duplicate) };
                }
                panic!("fixture inherited event was not captured");
            }
        };
        let mut flags = 0;
        assert_ne!(
            unsafe { GetHandleInformation(duplicate, &raw mut flags) },
            0
        );
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        assert_ne!(unsafe { SetEvent(child.0 as HANDLE) }, 0);
        assert_eq!(
            unsafe { WaitForSingleObject(parent.0 as HANDLE, 0) },
            WAIT_OBJECT_0
        );
        drop(child);
        assert_eq!(
            unsafe { GetHandleInformation(duplicate, &raw mut flags) },
            0
        );
        // The parent's independent wait capability remains usable after duplicate destruction.
        assert_ne!(unsafe { ResetEvent(parent.0 as HANDLE) }, 0);
        assert_eq!(
            unsafe { WaitForSingleObject(parent.0 as HANDLE, 0) },
            WAIT_TIMEOUT
        );
    }

    #[test]
    fn startup_gate_accepts_either_order_and_failure_is_terminal() {
        for order in [
            [
                Observation::InitializationSucceeded,
                Observation::VerifiedFrame,
            ],
            [
                Observation::VerifiedFrame,
                Observation::InitializationSucceeded,
            ],
        ] {
            let mut gate = Gate::default();
            assert_eq!(gate.observe(order[0]), Action::None);
            assert_eq!(gate.observe(order[0]), Action::None);
            assert_eq!(gate.observe(order[1]), Action::Signal);
            assert_eq!(gate.observe(order[1]), Action::None);
            assert_eq!(gate.observe(Observation::Failed), Action::None);
        }
        for first in [
            Observation::InitializationSucceeded,
            Observation::VerifiedFrame,
            Observation::Failed,
        ] {
            let mut gate = Gate::default();
            let _ = gate.observe(first);
            assert_eq!(
                gate.observe(Observation::Failed),
                if matches!(first, Observation::Failed) {
                    Action::None
                } else {
                    Action::Close
                }
            );
            assert_eq!(
                gate.observe(Observation::InitializationSucceeded),
                Action::None
            );
            assert_eq!(gate.observe(Observation::VerifiedFrame), Action::None);
        }
    }
}
