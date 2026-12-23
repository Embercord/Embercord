//! Synchronous native composer operations. Caller supplies a live UI-thread Entity lease.
//! This module does not select a composer, retain App/Window or schedule work on another thread.
use crate::{
    composer_locators::Insertion,
    gpui::RcFnVtbl,
    native_entities::{RawEntity, WeakContext},
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    ffi::c_void,
    ptr,
    sync::OnceLock,
    time::{Duration, Instant},
};

/// Resolve the actual last live subscriber NOW and insert under a synchronous native UI lease.
/// The resolver must not substitute a saved opening channel or a last-rendered field.
pub type InsertCurrent = unsafe fn(&str, *mut c_void, *mut c_void) -> Result<Inserted, String>;
static INSERTER: OnceLock<InsertCurrent> = OnceLock::new();
/// Owned native identities only: a channel switch or receiver replacement invalidates a deferred
/// intermediate insertion even when the same Window continues rendering.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DispatchTicket {
    /// One actual native draw activation; cached owners cannot revive an older ticket.
    pub frame: u64,
    pub workspace: [u32; 2],
    pub receiver: [u32; 2],
    pub channel: u64,
}

/// Bind a delayed operation to a specific receiver at panel open. A replacement
/// receiver on the same channel cannot inherit the user's original selection.
#[derive(Clone, Copy)]
pub(crate) struct ReceiverScope {
    pub opening: DispatchTicket,
    pub generation: u64,
}

impl ReceiverScope {
    pub(crate) fn permits(self, current: DispatchTicket, generation: Option<u64>) -> bool {
        generation == Some(self.generation)
            && current.workspace == self.opening.workspace
            && current.channel == self.opening.channel
            && current.receiver == self.opening.receiver
    }
}

#[cfg(feature = "native-development-hooks")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReceiverFocus {
    Matched,
    Mismatched,
    Unavailable,
}

#[cfg(feature = "native-development-hooks")]
impl ReceiverFocus {
    pub(crate) fn from_observation(
        observation: Option<crate::composer_focus::ModelObservation>,
    ) -> Self {
        use crate::composer_focus::ModelObservation;

        match observation {
            Some(ModelObservation {
                window_enabled: true,
                current_key_match: true,
            }) => Self::Matched,
            Some(ModelObservation {
                window_enabled: true,
                current_key_match: false,
            }) => Self::Mismatched,
            _ => Self::Unavailable,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Mismatched => "mismatched",
            Self::Unavailable => "unavailable",
        }
    }
}

/// The panel keeps only the owned identity of its verified opening route.
#[derive(Clone, Copy)]
pub(crate) enum InsertDestination {
    Current,
    Receiver {
        scope: ReceiverScope,
        opening_window: u64,
        // A synchronous, read-only check for the still-visible registration.
        active_generation: fn() -> Option<u64>,
    },
    /// Exercise the ordinary timer and completed draw with an isolated text
    /// selection. The recorder never receives the Window, App or stock writer.
    #[cfg(feature = "native-development-hooks")]
    ReceiverFixture {
        scope: ReceiverScope,
        active_generation: fn() -> Option<u64>,
        panel: u64,
        record: fn(u64, &str) -> bool,
    },
    Workspace {
        owner: [u32; 2],
        channel: u64,
        about_panel: Option<u64>,
    },
}

pub enum DispatchBoundary {
    /// Current UI callback is outside a proved draw; leave the job unarmed for its first frame.
    Unscoped,
    Await(DispatchTicket),
    Ready(DispatchTicket),
}
pub type BoundaryCheck = unsafe fn(*mut c_void, *mut c_void) -> Result<DispatchBoundary, String>;
static BOUNDARY: OnceLock<BoundaryCheck> = OnceLock::new();
const MAX_QUEUED: usize = 8;
const MAX_DISPATCH_WAIT: Duration = Duration::from_secs(2);
const INSERT_DELAY: Duration = Duration::from_millis(100);
const SETTINGS_WAIT: Duration = Duration::from_secs(30);
struct Delayed {
    timer: usize,
    not_before: Instant,
    text: String,
    destination: InsertDestination,
    cancelling: bool,
    cancel_failure_reported: bool,
}
struct Ready {
    text: String,
    destination: InsertDestination,
    expires: Instant,
    ticket: Option<DispatchTicket>,
}
impl Ready {
    fn check_receiver_window(&self, current: Option<u64>) -> Result<(), String> {
        if let InsertDestination::Receiver { opening_window, .. } = self.destination
            && (opening_window == 0 || current != Some(opening_window))
        {
            return Err("Native insertion lost its opening window".into());
        }
        Ok(())
    }

    #[cfg(feature = "native-development-hooks")]
    fn require_guard(guarded: bool) -> Result<(), String> {
        guarded
            .then_some(())
            .ok_or_else(|| "Native insertion lost its no-send guard".into())
    }

    unsafe fn boundary(
        &self,
        check: BoundaryCheck,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Result<DispatchBoundary, String> {
        if matches!(self.destination, InsertDestination::Receiver { .. }) {
            #[cfg(feature = "native-development-hooks")]
            Self::require_guard(crate::command_runtime::no_send_guard_status().0)?;
            self.check_receiver_window(crate::composer_lifecycle::window_key(window))?;
        }
        if let InsertDestination::Workspace {
            owner,
            channel,
            about_panel: Some(panel),
        } = self.destination
            && !unsafe {
                crate::composer_lifecycle::official::settings_released(
                    window, app, panel, owner, channel,
                )
            }?
        {
            // Reuse the unarmed job until the user dismisses the originating shell.
            // No timer retry, stale model ticket or bypass of the completed-tree check.
            return Ok(DispatchBoundary::Unscoped);
        }
        unsafe { check(window, app) }
    }

    fn permits(&self, ticket: DispatchTicket) -> bool {
        let same_destination = match self.destination {
            InsertDestination::Current => true,
            InsertDestination::Receiver {
                scope,
                active_generation,
                ..
            } => scope.permits(ticket, active_generation()),
            #[cfg(feature = "native-development-hooks")]
            InsertDestination::ReceiverFixture {
                scope,
                active_generation,
                ..
            } => scope.permits(ticket, active_generation()),
            InsertDestination::Workspace { owner, channel, .. } => {
                ticket.workspace == owner && ticket.channel == channel
            }
        };
        same_destination && self.ticket.is_none_or(|old| old == ticket)
    }

    fn deliver(
        self,
        insert: impl FnOnce(&str) -> Result<Inserted, String>,
        #[cfg(feature = "native-development-hooks")] focus: impl FnOnce(DispatchTicket) -> ReceiverFocus,
    ) -> Option<Result<Inserted, String>> {
        #[cfg(feature = "native-development-hooks")]
        if let InsertDestination::ReceiverFixture { panel, record, .. } = self.destination {
            let applied = self
                .ticket
                .filter(|ticket| self.permits(*ticket))
                .filter(|_| record(panel, &self.text));
            let focus = applied.map(focus);
            crate::composer_lifecycle::observation::dispatch_status_with_focus(
                if applied.is_some() {
                    "fixture_applied"
                } else {
                    "fixture_rejected"
                },
                None,
                focus.map(ReceiverFocus::as_str),
            );
            // Neither a failed nor a successful local fixture is a stock operation.
            return None;
        }
        Some(insert(&self.text))
    }
}
thread_local! {
    static DELAYED:RefCell<Vec<Delayed>>=const {RefCell::new(Vec::new())};
    static READY:RefCell<VecDeque<Ready>>=const {RefCell::new(VecDeque::new())};
    static DRAINING:Cell<bool>=const {Cell::new(false)};
    static IN_FLIGHT:Cell<usize>=const {Cell::new(0)};
}
#[link(name = "user32")]
unsafe extern "system" {
    fn SetTimer(
        window: *mut c_void,
        id: usize,
        milliseconds: u32,
        callback: Option<unsafe extern "system" fn(*mut c_void, u32, usize, u32)>,
    ) -> usize;
    fn KillTimer(window: *mut c_void, id: usize) -> i32;
}
/// Publish only after the native subscriber identity/lifecycle resolver has been validated.
pub fn publish_inserter(inserter: InsertCurrent) -> Result<(), String> {
    INSERTER
        .set(inserter)
        .map_err(|_| "Native composer insertion resolver was already published".into())
}
/// Optional strict intermediate adapter. Publish before the inserter, after proving its current
/// Workspace/primary model identity and actual-render boundary. This adds no hook or scheduler.
pub fn publish_boundary(check: BoundaryCheck) -> Result<(), String> {
    BOUNDARY
        .set(check)
        .map_err(|_| "Native insertion boundary was already published".into())
}
/// Allows the actual-RTE wrapper to skip native ownership work when no 100ms job is ready.
pub fn insertion_ready_pending() -> bool {
    !DRAINING.get() && READY.with(|s| !s.borrow().is_empty())
}
pub fn insertion_available() -> bool {
    INSERTER.get().is_some()
}
/// Called on the UI thread after closing the panel. Each accepted owned payload gets one 100ms
/// message-loop timer. Receiver-bound jobs check the active registration on delivery.
pub(crate) fn queue_insert(text: String, destination: InsertDestination) -> Result<(), String> {
    crate::composer_lifecycle::observation::dispatch_status("requested", None);
    let needs_boundary = !matches!(destination, InsertDestination::Current);
    if !insertion_available()
        || text.len() > MAX_TEXT
        || (needs_boundary && BOUNDARY.get().is_none())
    {
        return Err("Native composer insertion is unavailable".into());
    }
    let queued =
        DELAYED.with(|s| s.borrow().len()) + READY.with(|s| s.borrow().len()) + IN_FLIGHT.get();
    if queued >= MAX_QUEUED {
        return Err("Native composer insertion queue is full".into());
    }
    let not_before = Instant::now() + INSERT_DELAY;
    // SAFETY: null HWND requests a timer on this caller's UI message loop; callback carries only
    // its OS-generated ID. The DLL and callback remain loaded for the client process lifetime.
    let timer = unsafe { SetTimer(ptr::null_mut(), 0, 100, Some(timer_ready)) };
    if timer == 0 {
        return Err("Native composer insertion could not be scheduled".into());
    }
    DELAYED.with(|s| {
        s.borrow_mut().push(Delayed {
            timer,
            not_before,
            text,
            destination,
            cancelling: false,
            cancel_failure_reported: false,
        })
    });
    crate::composer_lifecycle::observation::dispatch_status("queued", None);
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TimerAdvance {
    Ignored,
    CancelFailed { first_report: bool },
    Promoted,
}

/// Keep the accepted text and exact timer ID owned until cancellation succeeds. KillTimer is
/// invoked outside both queue borrows; a nested callback sees the in-flight marker and cannot
/// cancel/promote the same row again. On failure the periodic native callback may retry that same
/// retained registration, without creating another timer or repeating insertion.
fn advance_delayed_timer(
    delayed: &RefCell<Vec<Delayed>>,
    ready: &RefCell<VecDeque<Ready>>,
    timer: usize,
    mut now: impl FnMut() -> Instant,
    mut kill: impl FnMut(usize) -> bool,
) -> TimerAdvance {
    let current = now();
    {
        let mut jobs = delayed.borrow_mut();
        let Some(job) = jobs.iter_mut().find(|job| job.timer == timer) else {
            return TimerAdvance::Ignored;
        };
        // A stale WM_TIMER may survive cancellation and its OS ID may be reused. Respect the
        // replacement job's own delay; never consume it from an earlier queued callback.
        if current < job.not_before || job.cancelling {
            return TimerAdvance::Ignored;
        }
        job.cancelling = true;
    }
    let cancelled =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| kill(timer))).unwrap_or(false);
    if !cancelled {
        let mut jobs = delayed.borrow_mut();
        let Some(job) = jobs
            .iter_mut()
            .find(|job| job.timer == timer && job.cancelling)
        else {
            return TimerAdvance::Ignored;
        };
        job.cancelling = false;
        let first_report = !job.cancel_failure_reported;
        job.cancel_failure_reported = true;
        return TimerAdvance::CancelFailed { first_report };
    }
    let Delayed {
        text,
        destination,
        not_before,
        ..
    } = {
        let mut jobs = delayed.borrow_mut();
        let Some(index) = jobs
            .iter()
            .position(|job| job.timer == timer && job.cancelling)
        else {
            return TimerAdvance::Ignored;
        };
        jobs.remove(index)
    };
    let expires = match destination {
        InsertDestination::Workspace {
            about_panel: Some(_),
            ..
        } => not_before - INSERT_DELAY + SETTINGS_WAIT,
        _ => now() + MAX_DISPATCH_WAIT,
    };
    ready.borrow_mut().push_back(Ready {
        text,
        destination,
        expires,
        ticket: None,
    });
    TimerAdvance::Promoted
}

unsafe extern "system" fn timer_ready(
    _window: *mut c_void,
    _message: u32,
    timer: usize,
    _time: u32,
) {
    let _ = std::panic::catch_unwind(|| {
        let advance = DELAYED.with(|delayed| {
            READY.with(|ready| {
                advance_delayed_timer(delayed, ready, timer, Instant::now, |timer| {
                    // SAFETY: this exact returned ID belongs to this UI thread's retained row.
                    unsafe { KillTimer(ptr::null_mut(), timer) != 0 }
                })
            })
        });
        match advance {
            TimerAdvance::Promoted => {
                crate::composer_lifecycle::observation::dispatch_status("timer_ready", None);
                crate::refresh::redraw();
            }
            TimerAdvance::CancelFailed { first_report: true } => {
                crate::composer_lifecycle::observation::dispatch_status(
                    "timer_cancel_failed",
                    Some("Native insertion timer cancellation is pending; payload remains owned"),
                );
            }
            TimerAdvance::Ignored
            | TimerAdvance::CancelFailed {
                first_report: false,
            } => {}
        }
    });
}

#[cfg(test)]
mod insertion_timer_tests {
    use super::*;

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn a_disconnected_receiver_cannot_fall_through_to_the_stock_writer() {
        let opening = DispatchTicket {
            frame: 1,
            workspace: [1, 2],
            channel: 3,
            receiver: [4, 5],
        };
        let scope = ReceiverScope {
            opening,
            generation: 6,
        };
        let current = DispatchTicket {
            frame: 2,
            ..opening
        };
        let job = |ticket, record| Ready {
            text: "<t:100:t> ".to_owned(),
            destination: InsertDestination::ReceiverFixture {
                scope,
                active_generation: || Some(6),
                panel: 7,
                record,
            },
            expires: Instant::now() + MAX_DISPATCH_WAIT,
            ticket,
        };
        fn stock(_: &str) -> Result<Inserted, String> {
            panic!("fixture reached stock writer")
        }
        for ticket in [
            None,
            Some(DispatchTicket {
                channel: 8,
                ..current
            }),
        ] {
            let stale = job(ticket, |_, _| panic!("unverified receiver"));
            assert!(
                stale
                    .deliver(stock, |_| panic!("unverified focus read"))
                    .is_none()
            );
        }
        for applied in [true, false] {
            let ready = job(
                Some(current),
                if applied {
                    |panel, text| {
                        assert_eq!((panel, text), (7, "<t:100:t> "));
                        true
                    }
                } else {
                    |_, _| false
                },
            );
            let reads = Cell::new(0);
            assert!(
                ready
                    .deliver(stock, |ticket| {
                        assert!(ticket == current);
                        reads.set(reads.get() + 1);
                        ReceiverFocus::Unavailable
                    })
                    .is_none()
            );
            assert_eq!(reads.get(), usize::from(applied));
        }
        let current_job = Ready {
            text: "ordinary".to_owned(),
            destination: InsertDestination::Current,
            expires: Instant::now() + MAX_DISPATCH_WAIT,
            ticket: Some(current),
        };
        assert!(matches!(
            current_job.deliver(
                |text| {
                    assert_eq!(text, "ordinary");
                    Ok(Inserted::Applied)
                },
                |_| panic!("ordinary insertion reached fixture observer"),
            ),
            Some(Ok(Inserted::Applied))
        ));
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn picker_focus_requires_a_stable_enabled_window_observation() {
        use crate::composer_focus::ModelObservation;

        assert_eq!(
            ReceiverFocus::from_observation(None),
            ReceiverFocus::Unavailable
        );
        for (window_enabled, current_key_match, expected) in [
            (true, true, ReceiverFocus::Matched),
            (true, false, ReceiverFocus::Mismatched),
            (false, true, ReceiverFocus::Unavailable),
            (false, false, ReceiverFocus::Unavailable),
        ] {
            assert_eq!(
                ReceiverFocus::from_observation(Some(ModelObservation {
                    window_enabled,
                    current_key_match,
                })),
                expected
            );
        }
    }

    #[test]
    fn picker_delivery_rechecks_receiver_registration_and_the_armed_draw() {
        let opening = DispatchTicket {
            frame: 11,
            workspace: [1, 2],
            channel: 4,
            receiver: [5, 6],
        };
        let scope = ReceiverScope {
            opening,
            generation: 9,
        };
        let ready = |active_generation: fn() -> Option<u64>| Ready {
            text: "<t:100:t> ".to_owned(),
            destination: InsertDestination::Receiver {
                scope,
                active_generation,
                opening_window: 7,
            },
            expires: Instant::now() + MAX_DISPATCH_WAIT,
            ticket: None,
        };
        let current = DispatchTicket {
            frame: 12,
            ..opening
        };
        let mut job = ready(|| Some(9));
        assert!(job.check_receiver_window(Some(7)).is_ok());
        #[cfg(feature = "native-development-hooks")]
        {
            assert!(Ready::require_guard(true).is_ok());
            assert!(Ready::require_guard(false).is_err());
        }
        assert!(job.check_receiver_window(Some(8)).is_err());
        assert!(job.check_receiver_window(None).is_err());
        assert!(job.permits(current));
        assert!(!ready(|| None).permits(current));
        assert!(!ready(|| Some(10)).permits(current));
        assert!(!job.permits(DispatchTicket {
            receiver: [5, 7],
            ..current
        }));
        job.ticket = Some(current);
        assert!(job.permits(current));
        assert!(!job.permits(DispatchTicket {
            frame: 13,
            ..current
        }));
    }

    #[test]
    fn settings_deadline_is_fixed_at_click_even_if_the_timer_is_late() {
        let click = Instant::now();
        let delayed = RefCell::new(vec![Delayed {
            timer: 9,
            not_before: click + INSERT_DELAY,
            text: "saved".into(),
            destination: InsertDestination::Workspace {
                owner: [1, 2],
                channel: 7,
                about_panel: Some(4),
            },
            cancelling: false,
            cancel_failure_reported: false,
        }]);
        let ready = RefCell::new(VecDeque::new());
        let late = click + SETTINGS_WAIT + Duration::from_secs(1);
        assert_eq!(
            advance_delayed_timer(&delayed, &ready, 9, || late, |_| true),
            TimerAdvance::Promoted
        );
        assert_eq!(ready.borrow()[0].expires, click + SETTINGS_WAIT);
    }

    #[test]
    fn cancellation_failure_retains_owned_payload_until_success_without_reentrant_delivery() {
        let due = Instant::now() + Duration::from_millis(100);
        let delayed = RefCell::new(vec![Delayed {
            timer: 17,
            not_before: due,
            text: "accepted fixture text".into(),
            destination: InsertDestination::Workspace {
                owner: [1, 2],
                channel: 7,
                about_panel: None,
            },
            cancelling: false,
            cancel_failure_reported: false,
        }]);
        let ready = RefCell::new(VecDeque::new());
        let failures = || {
            assert!(delayed.try_borrow_mut().is_ok());
            assert!(ready.try_borrow_mut().is_ok());
            assert_eq!(
                advance_delayed_timer(
                    &delayed,
                    &ready,
                    17,
                    || due,
                    |_| panic!("reentrant cancellation must be suppressed")
                ),
                TimerAdvance::Ignored
            );
            false
        };
        assert_eq!(
            advance_delayed_timer(&delayed, &ready, 17, || due, |_| failures()),
            TimerAdvance::CancelFailed { first_report: true }
        );
        assert_eq!(
            advance_delayed_timer(&delayed, &ready, 17, || due, |_| failures()),
            TimerAdvance::CancelFailed {
                first_report: false
            }
        );
        assert_eq!(delayed.borrow().len(), 1);
        assert_eq!(delayed.borrow()[0].text, "accepted fixture text");
        assert!(!delayed.borrow()[0].cancelling);
        assert!(ready.borrow().is_empty());

        let completion = due + Duration::from_secs(1);
        let mut clock = [due, completion].into_iter();
        assert_eq!(
            advance_delayed_timer(
                &delayed,
                &ready,
                17,
                || clock.next().unwrap(),
                |id| {
                    assert_eq!(id, 17);
                    assert!(delayed.try_borrow_mut().is_ok());
                    assert!(ready.try_borrow_mut().is_ok());
                    true
                }
            ),
            TimerAdvance::Promoted
        );
        assert!(delayed.borrow().is_empty());
        let mut payload = ready.borrow_mut().pop_front().unwrap();
        assert_eq!(payload.text, "accepted fixture text");
        assert_eq!(payload.expires, completion + MAX_DISPATCH_WAIT);
        let opening_route = DispatchTicket {
            frame: 1,
            workspace: [1, 2],
            receiver: [3, 4],
            channel: 7,
        };
        assert!(payload.permits(opening_route));
        assert!(!payload.permits(DispatchTicket {
            channel: 8,
            ..opening_route
        }));
        assert!(!payload.permits(DispatchTicket {
            workspace: [9, 2],
            ..opening_route
        }));
        payload.ticket = Some(opening_route);
        assert!(!payload.permits(DispatchTicket {
            frame: 2,
            ..opening_route
        }));
        assert_eq!(
            advance_delayed_timer(
                &delayed,
                &ready,
                17,
                || completion,
                |_| panic!("stale callback owns no timer")
            ),
            TimerAdvance::Ignored
        );
        assert!(ready.borrow().is_empty());

        // Reusing the OS ID does not let an old queued callback bypass the new job's 100ms delay.
        let next_due = completion + Duration::from_millis(100);
        delayed.borrow_mut().push(Delayed {
            timer: 17,
            not_before: next_due,
            text: "replacement fixture".into(),
            destination: InsertDestination::Current,
            cancelling: false,
            cancel_failure_reported: false,
        });
        assert_eq!(
            advance_delayed_timer(
                &delayed,
                &ready,
                17,
                || completion,
                |_| panic!("replacement not due")
            ),
            TimerAdvance::Ignored
        );
        assert_eq!(
            advance_delayed_timer(&delayed, &ready, 17, || next_due, |_| true),
            TimerAdvance::Promoted
        );
        assert_eq!(ready.borrow().len(), 1);
    }
}
/// Drain from a verified UI render callback after native modal close/focus restoration. Resolves
/// each destination at execution time; already queued inserts survive feature disable as source.
/// # Safety
/// Window/App belong to this current native UI callback, and the published resolver must uphold
/// its own live Entity/subscriber lease. Neither pointer is stored or sent to another thread.
pub unsafe fn drain(window: *mut c_void, app: *mut c_void) -> Vec<Result<Inserted, String>> {
    if window.is_null() || app.is_null() {
        return Vec::new();
    }
    let Some(inserter) = INSERTER.get() else {
        return Vec::new();
    };
    if DRAINING.replace(true) {
        return Vec::new();
    }
    struct DrainScope;
    impl Drop for DrainScope {
        fn drop(&mut self) {
            IN_FLIGHT.set(0);
            DRAINING.set(false);
        }
    }
    let _scope = DrainScope;
    let mut results = Vec::new();
    for _ in 0..MAX_QUEUED {
        let Some(mut job) = READY.with(|s| s.borrow_mut().pop_front()) else {
            break;
        };
        IN_FLIGHT.set(1);
        if let Some(check) = BOUNDARY.get() {
            // Expiration is event-driven. An inactive window can retain bounded stale text until
            // the next UI callback, but it can never deliver that text to a later receiver.
            if Instant::now() >= job.expires {
                results.push(Err(
                    "Native insertion render boundary was unavailable before its deadline".into(),
                ));
                IN_FLIGHT.set(0);
                continue;
            }
            // SAFETY: callbacks receive current UI borrows outside all queue borrows. They return
            // owned identities only, never a native Entity/App/Window reference.
            let boundary = match unsafe { job.boundary(*check, window, app) } {
                Ok(boundary) => boundary,
                Err(error) => {
                    results.push(Err(error));
                    IN_FLIGHT.set(0);
                    continue;
                }
            };
            let ticket = match boundary {
                DispatchBoundary::Unscoped => {
                    READY.with(|s| s.borrow_mut().push_front(job));
                    IN_FLIGHT.set(0);
                    break;
                }
                DispatchBoundary::Await(t) | DispatchBoundary::Ready(t) => t,
            };
            if !job.permits(ticket) {
                results.push(Err(
                    "Native insertion scope changed before the receiver rendered".into(),
                ));
                IN_FLIGHT.set(0);
                continue;
            }
            job.ticket = Some(ticket);
            if matches!(boundary, DispatchBoundary::Await(_)) {
                READY.with(|s| s.borrow_mut().push_front(job));
                IN_FLIGHT.set(0);
                break;
            }
        }
        // SAFETY: native actions happen only now, inside the optional proved actual-render scope.
        if let Some(result) = job.deliver(
            |text| unsafe { inserter(text, window, app) },
            #[cfg(feature = "native-development-hooks")]
            |ticket| unsafe {
                crate::composer_lifecycle::official::fixture_receiver_focus(ticket, window, app)
            },
        ) {
            results.push(result);
        }
        IN_FLIGHT.set(0);
    }
    for result in &results {
        let (phase, reason) = match result {
            Ok(Inserted::Applied) => ("applied", None),
            Ok(Inserted::Disabled) => ("disabled", None),
            Err(error) => ("rejected", Some(error.as_str())),
        };
        crate::composer_lifecycle::observation::dispatch_status(phase, reason);
    }
    results
}

static SERVICE: OnceLock<Composer> = OnceLock::new();
// Rust's native Option<u64> returns in RAX/RDX here, not the Win64 C aggregate-return ABI. This
// tiny unwind-described bridge captures both registers without pretending it is an extern-C tuple.
core::arch::global_asm!(
    ".text",
    ".globl embercord_composer_remembered",
    ".def embercord_composer_remembered; .scl 2; .type 32; .endef",
    ".seh_proc embercord_composer_remembered",
    "embercord_composer_remembered:",
    "sub rsp, 0x38",
    ".seh_stackalloc 0x38",
    ".seh_endprologue",
    "mov [rsp+0x20], rcx",
    "mov rax, rdx",
    "mov rcx, r8",
    "mov rdx, r9",
    "call rax",
    "mov r8, [rsp+0x20]",
    "mov [r8], rax",
    "mov [r8+8], rdx",
    "add rsp, 0x38",
    "ret",
    ".seh_endproc",
);
unsafe extern "C" {
    fn embercord_composer_remembered(
        out: *mut RawRemembered,
        function: usize,
        store: *const c_void,
        guild: *const u64,
    );
}
#[repr(C)]
struct RawRemembered {
    tag: u64,
    channel: std::mem::MaybeUninit<u64>,
}
/// Read a guild's remembered ID directly; this imposes no type/VIEW_CHANNEL/default selection.
/// It is a primitive only, not the source no-argument SelectedChannelStore provider.
/// # Safety
/// Window/App are current synchronous UI borrows, with no native Store/UI lock held.
pub unsafe fn remembered_channel(
    guild: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Option<u64>, String> {
    let service = SERVICE
        .get()
        .ok_or("Native composer service is unavailable")?;
    let function = service
        .symbols
        .remembered_channel
        .ok_or("Native remembered channel read is unavailable")?;
    if guild == 0 {
        return Err("Native guild identity is unavailable".into());
    }
    // SAFETY: the named API path proves StoreArcRef and &guild input, and the raw getter's
    // return-register layout; enclosing context keeps Store alive until the scalar copy finishes.
    unsafe {
        crate::local_bot::with_store(service.symbols.store_ref, window as usize, app, |store| {
            let mut output = RawRemembered {
                tag: 2,
                channel: std::mem::MaybeUninit::uninit(),
            };
            embercord_composer_remembered(&raw mut output, function, store, &guild);
            match output.tag {
                0 => Ok(None),
                1 => {
                    let channel = output.channel.assume_init();
                    (channel != 0)
                        .then_some(Some(channel))
                        .ok_or_else(|| "Native remembered channel identity is invalid".into())
                }
                _ => Err("Native remembered channel tag changed".into()),
            }
        })
    }
}
/// Read-only discovery belongs to the caller's shared preflight scan, before any hook write.
pub fn prepare(
    scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    submit: &crate::command_locators::ComposerSubmit,
) -> Result<Composer, String> {
    let found = crate::composer_locators::locate(scan, submit)?;
    Ok(Composer::new(
        found,
        submit.text_pointer_offset,
        submit.text_length_offset,
    ))
}
pub fn publish(service: Composer) -> Result<(), String> {
    SERVICE
        .set(service)
        .map_err(|_| "Native composer service was already published".into())
}
pub fn available() -> bool {
    SERVICE.get().is_some()
}
pub fn draft_available() -> bool {
    SERVICE
        .get()
        .is_some_and(|s| crate::local_bot::store_available(s.symbols.store_ref))
}
/// Authoritative Home, Guild and Favorites paths with unique-minimum collection fallbacks.
/// Equal minima and unknown branches remain explicit unsupported states.
pub fn selected_channel_available() -> bool {
    draft_available()
        && crate::workspace_route::available()
        && SERVICE
            .get()
            .is_some_and(|s| s.symbols.remembered_channel.is_some())
}
/// Resolve the source's current selection independently of the submitting/sidebar composer,
/// then return its remembered ID directly or apply the source policy to complete owned rows.
/// No preview, global last-selected or numeric-ID tie fallback is substituted.
/// # Safety
/// Current native UI-thread Window/App borrows; no native Entity/Store or Embercord lock is held.
pub unsafe fn selected_channel(
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Option<u64>, String> {
    use crate::workspace_route::{Page, Place};
    if !selected_channel_available() {
        return Err("Native source selected-channel service is unavailable".into());
    }
    // SAFETY: checked current-window native owner/type/generation scope returns owned scalar
    // facts and releases its owners before any Store/context acquisition below.
    let current = unsafe { crate::workspace_route::current(window, app) }?;
    if current.favorites {
        // Current Favorites mode is independent of the underlying Home/Guild place. The raw
        // remembered entry must bypass the host convenience getter's eligibility filtering.
        return unsafe { remembered_or_default_favorite_channel(window, app) };
    }
    match current.place {
        Place::Home => match current.page {
            Page::Unspecified => Ok(None),
            Page::Channel(channel) => Ok(Some(channel)),
            Page::Unsupported(_) => {
                Err("This home page has no proven source selected-channel mapping".into())
            }
        },
        Place::Guild(guild) => {
            // Public source also recognizes the legacy numeric Favorites guild, whose ordered
            // rows are transformed FavoriteStore entries rather than ordinary guild channels.
            if guild == 373 {
                return Err(
                    "Source virtual Favorites guild requires current Favorites mode".into(),
                );
            }
            // Source getChannelId returns a present remembered entry without type or permission
            // checks. Native Workspace's temporary overlay is deliberately not used as a guild.
            unsafe { remembered_or_default_channel(guild, window, app) }
        }
        Place::Unsupported(_) => {
            Err("This navigation scope has no proven source selected-channel mapping".into())
        }
    }
}
pub fn host_selection_available() -> bool {
    draft_available() && SERVICE.get().is_some_and(|s| s.last_selected.is_some())
}
/// Full native selected record, including a guild-only selection and native favorites scope.
/// This still supplies host inputs only; it does not implement the source remembered/default map.
#[derive(Clone, Copy)]
pub struct HostSelectionState {
    pub guild_id: Option<u64>,
    pub channel_id: Option<u64>,
    pub favorites: bool,
}
/// # Safety
/// Synchronous live UI Window/App; no UI registry or native Store lock is held by the caller.
pub unsafe fn host_selection_state(
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Option<HostSelectionState>, String> {
    let service = SERVICE
        .get()
        .ok_or("Native composer service is unavailable")?;
    let (read, offset) = service
        .selection_state
        .ok_or("Native selected-state query is unavailable")?;
    // SAFETY: exact StoreArcRef identity/lifetime is established by the common facade. The native
    // last_selected wrapper independently follows this same Store→cache→reader path.
    unsafe {
        crate::local_bot::with_store(service.symbols.store_ref, window as usize, app, |store| {
            let owner = store.cast::<*const u8>().read();
            if owner.is_null() {
                return Err("Native selection owner is unavailable".into());
            }
            let cache = owner.add(offset).cast::<*mut c_void>().read_unaligned();
            if cache.is_null() {
                return Err("Native selected-state cache is unavailable".into());
            }
            let mut out = RawSelectionState {
                tag: 2,
                guild: std::mem::MaybeUninit::uninit(),
                channel_tag: std::mem::MaybeUninit::uninit(),
                channel: std::mem::MaybeUninit::uninit(),
                favorites: std::mem::MaybeUninit::uninit(),
                padding: [std::mem::MaybeUninit::uninit(); 7],
            };
            read(&raw mut out, cache);
            if out.tag == 2 {
                return Ok(None);
            }
            if out.tag > 1 {
                return Err("Native selected-state tuple is unavailable".into());
            }
            let guild = if out.tag == 1 {
                Some(out.guild.assume_init())
            } else {
                None
            };
            let channel = match out.channel_tag.assume_init() {
                0 => None,
                1 => Some(out.channel.assume_init()),
                _ => return Err("Native selected channel tag is unavailable".into()),
            };
            let favorites = match out.favorites.assume_init() {
                0 => false,
                1 => true,
                _ => return Err("Native selected scope is unavailable".into()),
            };
            if guild == Some(0) || channel == Some(0) {
                return Err("Native selected identity is unavailable".into());
            }
            Ok(Some(HostSelectionState {
                guild_id: guild,
                channel_id: channel,
                favorites,
            }))
        })
    }
}
/// The native host's scalar selection.last_selected record. This is a primitive, not a claim of
/// source SelectedChannelStore.getChannelId() semantics: remembered/default policy is separate.
#[derive(Clone, Copy)]
pub struct HostSelection {
    pub guild_id: Option<u64>,
    pub channel_id: u64,
}
/// Read native global selection state without a composer, analytics map or metadata fallback.
/// # Safety
/// UI thread, live Window/App, with no Embercord UI lock or competing native Store lock held.
pub unsafe fn host_selection(
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Option<HostSelection>, String> {
    let service = SERVICE
        .get()
        .ok_or("Native composer service is unavailable")?;
    let last_selected = service
        .last_selected
        .ok_or("Native host selection query is unavailable")?;
    // SAFETY: shared facade checks exact StoreArcRef representation and owns the cloned Context.
    unsafe {
        crate::local_bot::with_store(service.symbols.store_ref, window as usize, app, |store| {
            let mut out = RawSelection {
                tag: 2,
                guild: std::mem::MaybeUninit::uninit(),
                channel: std::mem::MaybeUninit::uninit(),
            };
            let returned = last_selected(&raw mut out, store);
            if !std::ptr::eq(returned, &raw mut out) {
                return Err("Native selection getter output changed".into());
            }
            if out.tag == 2 {
                return Ok(None);
            }
            if out.tag > 1 {
                return Err("Native selection tuple is unavailable".into());
            }
            // Native Option payloads are unspecified for None. Do not read the guild word in the
            // private/home variant, or either payload in the absent-selection variant.
            let channel = out.channel.assume_init();
            let guild = if out.tag == 1 {
                Some(out.guild.assume_init())
            } else {
                None
            };
            if channel == 0 || guild == Some(0) {
                return Err("Native selection tuple is unavailable".into());
            }
            Ok(Some(HostSelection {
                guild_id: guild,
                channel_id: channel,
            }))
        })
    }
}
/// Read the opening channel's standard draft at actual UI mount, after command cleanup. This
/// queries that channel even if it is no longer mounted; an absent native draft becomes empty.
/// # Safety
/// UI thread only, with current Window/App; no Embercord UI/registry or native Store lock is held.
pub unsafe fn per_channel_draft(
    channel: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<String, String> {
    let service = SERVICE
        .get()
        .ok_or("Native composer service is unavailable")?;
    if channel == 0 {
        return Err("Native opening channel is unavailable".into());
    }
    // SAFETY: StoreArcRef identity is checked before borrowing; no native value leaves the closure.
    unsafe {
        crate::local_bot::with_store(service.symbols.store_ref, window as usize, app, |store| {
            service.read_draft(store, channel)
        })
    }
}
pub fn capture_channel(composer: *const u8) -> Option<u64> {
    SERVICE.get()?.capture_channel(composer)
}
/// Complete canonical guild-channel metadata. Native backing order is not a source tie order.
/// # Safety
/// Window/App are this current synchronous UI callback's borrows. No Store/UI lock is held.
pub unsafe fn guild_channels(
    guild: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Vec<crate::message_actions::OrderedChannel>, String> {
    let service = SERVICE
        .get()
        .ok_or("Native composer service is unavailable")?;
    let accessor = service.symbols.store_ref;
    if !crate::message_actions::canonical_channels_available(accessor) {
        return Err("Native canonical guild channel projection is unavailable".into());
    }
    // SAFETY: both facades check the same independently witnessed accessor identity. The inner
    // immutable read guard is released before the outer retained client Context is dropped.
    unsafe {
        crate::local_bot::with_store(accessor, window as usize, app, |store| {
            crate::message_actions::with_store_read(accessor, store, |lease| {
                lease.canonical_guild_channels(guild)
            })?
            .ok_or_else(|| "Native guild channel projection is unavailable".into())
        })
    }
}
/// Raw Favorites remembered entry. A present ID passes through without eligibility checks.
/// # Safety
/// Window/App are this synchronous UI callback's current borrows. No Store/UI lock is held.
pub unsafe fn favorite_remembered(
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Option<u64>, String> {
    let service = SERVICE
        .get()
        .ok_or("Native composer service is unavailable")?;
    let accessor = service.symbols.store_ref;
    if !crate::message_actions::favorites_available(accessor) {
        return Err("Native Favorites projection is unavailable".into());
    }
    // SAFETY: the facade verifies the same accessor before calling the raw getter. The retained
    // StoreArcRef outlives this synchronous read; the getter manages its own settings/cache locks.
    unsafe {
        crate::local_bot::with_store(accessor, window as usize, app, |store| {
            crate::message_actions::favorite_remembered(accessor, store)
        })
    }
}
/// Complete owned Favorites rows; collection order is not a source insertion-order witness.
/// # Safety
/// Window/App are this synchronous UI callback's current borrows. No Store/UI lock is held.
pub unsafe fn favorite_channels(
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Vec<crate::message_actions::FavoriteChannel>, String> {
    let service = SERVICE
        .get()
        .ok_or("Native composer service is unavailable")?;
    let accessor = service.symbols.store_ref;
    if !crate::message_actions::favorites_available(accessor) {
        return Err("Native Favorites projection is unavailable".into());
    }
    // SAFETY: matching accessor identity ties the retained StoreArcRef to this canonical-cache
    // lease. All collection, channel/permission reads and native cleanup finish inside the lease.
    unsafe {
        crate::local_bot::with_store(accessor, window as usize, app, |store| {
            crate::message_actions::with_store_read(accessor, store, |lease| {
                lease.favorite_channels()
            })?
            .ok_or_else(|| "Native Favorites projection is unavailable".into())
        })
    }
}
// Public body f_0009ff: 808728 classifies both collections with 95701.tr, which tests
// this full set. Ordinary guild storage excludes private channels and threads (478437).
const SOURCE_SELECTABLE: u64 = 0x21dc6b;
const SOURCE_SELECTABLE_GUILD: u64 = 0x21c061;
fn source_selectable(kind: u16, can_view: bool, mask: u64) -> bool {
    can_view && kind < 64 && mask & (1 << kind) != 0
}
fn unambiguous_position_channel<P: Ord + Copy>(
    channels: impl Iterator<Item = (u64, P)>,
) -> Result<Option<u64>, String> {
    let mut best: Option<(u64, P)> = None;
    let mut ambiguous = false;
    for (id, position) in channels {
        match best {
            None => best = Some((id, position)),
            Some((_, old)) if position < old => {
                best = Some((id, position));
                ambiguous = false;
            }
            Some((old_id, old)) if position == old && id != old_id => ambiguous = true,
            _ => {}
        }
    }
    if ambiguous {
        Err("Source default-channel equal-position ordering is not yet supported".into())
    } else {
        Ok(best.map(|(id, _)| id))
    }
}
/// Source default policy over a caller-proved cache insertion order. A lower ID is deliberately
/// not a tie-breaker: JavaScript's position-only stable sort preserves the first equal position.
/// This helper does not establish that the native vector has the required source cache order.
pub fn default_channel_in_order(
    channels: &[crate::message_actions::OrderedChannel],
) -> Option<u64> {
    let mut selected: Option<&crate::message_actions::OrderedChannel> = None;
    for channel in channels {
        if !source_selectable(channel.kind, channel.can_view, SOURCE_SELECTABLE_GUILD) {
            continue;
        }
        if selected.is_none_or(|old| channel.position < old.position) {
            selected = Some(channel);
        }
    }
    selected.map(|channel| channel.id)
}
/// Order-independent subset of the source default policy. Equal minima with different IDs remain
/// unsupported until native/source cache insertion-order equivalence is established.
pub fn unambiguous_default_channel(
    channels: &[crate::message_actions::OrderedChannel],
) -> Result<Option<u64>, String> {
    unambiguous_position_channel(
        channels
            .iter()
            .filter(|channel| {
                source_selectable(channel.kind, channel.can_view, SOURCE_SELECTABLE_GUILD)
            })
            .map(|channel| (channel.id, channel.position)),
    )
}
/// Same source default policy on favorite-order positions, preserving their native unsigned range.
/// Source classifies transformed records by channel type, not the native favorite category flag.
/// Equal minima remain unavailable until source-compatible insertion order is proved.
pub fn unambiguous_favorite_channel(
    channels: &[crate::message_actions::FavoriteChannel],
) -> Result<Option<u64>, String> {
    unambiguous_position_channel(
        channels
            .iter()
            .filter(|channel| source_selectable(channel.kind, channel.can_view, SOURCE_SELECTABLE))
            .map(|channel| (channel.id, channel.position)),
    )
}
/// Compose the ordinary guild branch without filtering a remembered ID. Complete canonical rows
/// make a unique minimum independent of cache insertion order; equal minima stay unsupported.
/// # Safety
/// Window/App are live synchronous UI borrows, and no native Store/UI lock is held.
pub unsafe fn remembered_or_default_channel(
    guild: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Option<u64>, String> {
    // SAFETY: both reads are synchronous owned scalar projections; their guards finish before
    // returning and no event-loop yield occurs between the remembered read and default read.
    unsafe {
        if let Some(channel) = remembered_channel(guild, window, app)? {
            return Ok(Some(channel));
        }
        let rows = guild_channels(guild, window, app)?;
        unambiguous_default_channel(&rows)
    }
}
/// Compose the Favorites branch without filtering a remembered ID. Owned native rows supply
/// the source SELECTABLE/VIEW_CHANNEL policy only when that raw remembered entry is absent.
/// Equal minima remain unsupported because native collection order adds source-incompatible ties.
/// # Safety
/// Window/App are live synchronous UI borrows, and no native Store/UI lock is held.
pub unsafe fn remembered_or_default_favorite_channel(
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Option<u64>, String> {
    // SAFETY: each synchronous read releases its native owners before returning. No event-loop
    // yield occurs between reading the raw remembered scalar and collecting owned fallback rows.
    unsafe {
        if let Some(channel) = favorite_remembered(window, app)? {
            return Ok(Some(channel));
        }
        let rows = favorite_channels(window, app)?;
        unambiguous_favorite_channel(&rows)
    }
}

#[cfg(test)]
mod default_channel_tests {
    use super::*;
    #[test]
    fn favorites_keep_private_and_thread_kinds_and_unsigned_order() {
        let row = |id, kind, position| crate::message_actions::FavoriteChannel {
            id,
            kind,
            position,
            can_view: true,
            category: false,
        };
        assert_eq!(
            unambiguous_favorite_channel(&[
                row(1, 2, 0), // Voice is outside source SELECTABLE.
                row(2, 4, 0), // Categories are classified by type, not the native flag.
                row(3, 1, u32::MAX),
                row(4, 12, 0x80000000),
            ]),
            Ok(Some(4))
        );
        assert_eq!(unambiguous_favorite_channel(&[row(3, 1, 0)]), Ok(Some(3)));
        assert!(unambiguous_favorite_channel(&[row(3, 1, 1), row(4, 3, 1)]).is_err());
    }
    #[test]
    fn stable_position_order_keeps_first_equal_position_instead_of_lowest_id() {
        let row = |id, kind, position, can_view| crate::message_actions::OrderedChannel {
            id,
            kind,
            position,
            can_view,
        };
        assert_eq!(
            default_channel_in_order(&[
                row(2, 2, -2, true), // Voice is excluded by getDefaultChannel's default argument.
                row(3, 0, -1, false),
                row(900, 0, 4, true),
                row(7, 0, 4, true),
            ]),
            Some(900)
        );
        assert!(unambiguous_default_channel(&[row(900, 0, 4, true), row(7, 0, 4, true),]).is_err());
        assert_eq!(
            unambiguous_default_channel(&[
                row(2, 2, -2, true),
                row(3, 0, -1, false),
                row(900, 0, 3, true),
                row(7, 0, 4, true),
            ]),
            Ok(Some(900))
        );
    }
}
/// # Safety
/// Synchronous UI-thread lease of a live standard RichText Entity and this callback's App.
pub unsafe fn snapshot(entity: &RawEntity, app: *mut c_void) -> Result<String, String> {
    let service = SERVICE
        .get()
        .ok_or("Native composer service is unavailable")?;
    // SAFETY: the caller supplies the same live UI lease required by the instance operation.
    unsafe { service.snapshot(entity, app) }
}
/// # Safety
/// Caller proves this is the last-subscribed ChatInput equivalent at execution time, and supplies a
/// live synchronous UI-thread Entity, Window and App lease. Never use retained callback pointers.
pub unsafe fn insert(
    entity: &RawEntity,
    text: &str,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Inserted, String> {
    let service = SERVICE
        .get()
        .ok_or("Native composer service is unavailable")?;
    // SAFETY: caller proves the exact live UI ownership and identity required by this operation.
    unsafe { service.insert(entity, text, window, app) }
}

const TYPE: &[u8] = b"mana_gpui::components::rich_text::state::RichTextState";
const MAX_TEXT: usize = 1024 * 1024;
type Update = unsafe extern "C" fn(
    *mut c_void,
    *const RawEntity,
    *const u8,
    usize,
    *mut c_void,
    *const RcFnVtbl,
);
type Replace = unsafe extern "C" fn(
    *mut c_void,
    *const [usize; 3],
    *const u8,
    usize,
    *mut c_void,
    *mut c_void,
);
type Focus = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
type NativeType = unsafe extern "C" fn(*mut [u64; 2], *mut c_void) -> *mut [u64; 2];
#[repr(C, align(8))]
struct NativeDraft([std::mem::MaybeUninit<usize>; 11]);
type DraftGet = unsafe extern "C" fn(*mut NativeDraft, *const c_void, u64, u8) -> *mut NativeDraft;
type DraftDrop = unsafe extern "C" fn(*mut NativeDraft);
#[repr(C)]
struct RawSelection {
    tag: u64,
    guild: std::mem::MaybeUninit<u64>,
    channel: std::mem::MaybeUninit<u64>,
}
type LastSelected = unsafe extern "C" fn(*mut RawSelection, *const c_void) -> *mut RawSelection;
#[repr(C)]
struct RawSelectionState {
    tag: u64,
    guild: std::mem::MaybeUninit<u64>,
    channel_tag: std::mem::MaybeUninit<u64>,
    channel: std::mem::MaybeUninit<u64>,
    favorites: std::mem::MaybeUninit<u8>,
    padding: [std::mem::MaybeUninit<u8>; 7],
}
type SelectionRead = unsafe extern "C" fn(*mut RawSelectionState, *mut c_void);
struct OwnedDraft {
    raw: NativeDraft,
    drop: DraftDrop,
}
impl Drop for OwnedDraft {
    fn drop(&mut self) {
        // SAFETY: construction initializes this tag; the getter writes it for Some and None.
        if unsafe { self.raw.0[0].assume_init() } != usize::MAX {
            // SAFETY: the native getter produced one owned Some(Draft); its paired drop consumes
            // the first String and remaining optional fields once, including on Rust unwind.
            unsafe { (self.drop)(&raw mut self.raw) };
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Inserted {
    Applied,
    Disabled,
}
pub struct Composer {
    symbols: Insertion,
    text_pointer: usize,
    text_length: usize,
    update: Update,
    replace: Replace,
    focus: Focus,
    downgrade: crate::native_entities::Downgrade,
    weak_drop: crate::native_entities::WeakDrop,
    draft_get: DraftGet,
    draft_drop: DraftDrop,
    last_selected: Option<LastSelected>,
    selection_state: Option<(SelectionRead, usize)>,
}
impl Composer {
    /// Read-only preparation metadata, for other adapters sharing this exact locator pass.
    pub fn symbols(&self) -> Insertion {
        self.symbols
    }
    /// Copy only the channel in the native standard-channel branch. This does not grant a lease
    /// on the composer and must not be used to reconstruct its Entity or delay a native pointer.
    pub fn capture_channel(&self, composer: *const u8) -> Option<u64> {
        let tag = phoenix_hook::x86::read_memory(composer as usize, 4)?;
        if u32::from_le_bytes(tag.try_into().ok()?) != self.symbols.channel_tag {
            return None;
        }
        let address = (composer as usize).checked_add(self.symbols.channel_offset)?;
        let bytes = phoenix_hook::x86::read_memory(address, 8)?;
        let channel = u64::from_le_bytes(bytes.try_into().ok()?);
        (channel != 0).then_some(channel)
    }
    /// Addresses and field offsets must come from the immutable-image composer locators.
    fn new(symbols: Insertion, text_pointer: usize, text_length: usize) -> Self {
        // SAFETY: discovery independently validates native callback and paste-call ABI witnesses.
        unsafe {
            Self {
                symbols,
                text_pointer,
                text_length,
                update: std::mem::transmute::<usize, Update>(symbols.update),
                replace: std::mem::transmute::<usize, Replace>(symbols.replace_selection),
                focus: std::mem::transmute::<usize, Focus>(symbols.focus),
                downgrade: std::mem::transmute::<usize, crate::native_entities::Downgrade>(
                    symbols.downgrade,
                ),
                weak_drop: std::mem::transmute::<usize, crate::native_entities::WeakDrop>(
                    symbols.weak_drop,
                ),
                draft_get: std::mem::transmute::<usize, DraftGet>(symbols.draft_get),
                draft_drop: std::mem::transmute::<usize, DraftDrop>(symbols.draft_drop),
                last_selected: symbols
                    .last_selected
                    .map(|f| std::mem::transmute::<usize, LastSelected>(f)),
                selection_state: symbols.selection_state.map(|s| {
                    (
                        std::mem::transmute::<usize, SelectionRead>(s.read),
                        s.cache_offset,
                    )
                }),
            }
        }
    }
    unsafe fn read_draft(&self, store: *const c_void, channel: u64) -> Result<String, String> {
        let mut draft = OwnedDraft {
            raw: NativeDraft([std::mem::MaybeUninit::uninit(); 11]),
            drop: self.draft_drop,
        };
        draft.raw.0[0].write(usize::MAX);
        // SAFETY: the caller owns the exact native StoreArcRef lease verified against cleanup.
        let returned = unsafe { (self.draft_get)(&raw mut draft.raw, store, channel, 0) };
        if !std::ptr::eq(returned, &raw mut draft.raw) {
            return Err("Native draft getter output changed".into());
        }
        // SAFETY: both variants initialize the cap/niche; optional command-tail payloads remain
        // opaque MaybeUninit and are consumed only by the native whole-Draft drop.
        let capacity = unsafe { draft.raw.0[0].assume_init() };
        if capacity == usize::MAX {
            return Ok(String::new());
        }
        // SAFETY: Some(Draft) contains an initialized first String in the independently witnessed
        // native channel-switch path. Do not read any other optional payload or padding.
        let (pointer, length) =
            unsafe { (draft.raw.0[1].assume_init(), draft.raw.0[2].assume_init()) };
        if length > MAX_TEXT || length > capacity || (length != 0 && pointer == 0) {
            return Err("Native channel draft exceeds validated bounds".into());
        }
        let bytes = if length == 0 {
            Vec::new()
        } else {
            phoenix_hook::x86::read_memory(pointer, length)
                .ok_or("Native channel draft is unreadable")?
        };
        String::from_utf8(bytes).map_err(|_| "Native channel draft is not UTF-8".into())
    }
    /// Copy current raw model text while its native entity is borrowed synchronously. Invoke before
    /// local-command cleanup. Channel/type identity must separately be proven by the caller.
    /// # Safety
    /// UI thread only. Entity owns a live RichTextState reference and App belongs to this UI call.
    pub unsafe fn snapshot(&self, entity: &RawEntity, app: *mut c_void) -> Result<String, String> {
        let mut operation = Operation::Read(None);
        // SAFETY: same synchronous live lease required by this method's caller.
        unsafe { self.run(entity, app, ptr::null_mut(), &mut operation)? };
        match operation {
            Operation::Read(Some(text)) => Ok(text),
            _ => Err("Native composer text is unavailable".into()),
        }
    }
    /// Replace the current native selection with exact raw/plain text, with no appended space.
    /// Native readonly/filter/undo/inline-range handling remains inside the original model method.
    /// # Safety
    /// UI thread only; Entity is the proven last-subscribed ChatInput equivalent NOW, Window and App
    /// are current live callback borrows. Never retain these pointers in a delayed job.
    pub unsafe fn insert(
        &self,
        entity: &RawEntity,
        text: &str,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Result<Inserted, String> {
        if window.is_null() || text.len() > MAX_TEXT {
            return Err("Native composer insertion is unavailable".into());
        }
        let mut operation = Operation::Insert(text, None);
        // SAFETY: caller supplies a current native lease, not a previously saved callback frame.
        unsafe { self.run(entity, app, window, &mut operation)? };
        match operation {
            Operation::Insert(_, Some(result)) => Ok(result),
            _ => Err("Native composer insertion was not applied".into()),
        }
    }
    unsafe fn run(
        &self,
        entity: &RawEntity,
        app: *mut c_void,
        window: *mut c_void,
        operation: &mut Operation<'_>,
    ) -> Result<(), String> {
        if app.is_null() || entity.lo == 0 {
            return Err("Native composer is unavailable".into());
        }
        let mut env = Environment {
            service: self,
            entity,
            window,
            operation,
            valid: false,
        };
        // SAFETY: native App.update invokes this callback synchronously while owning the model borrow.
        unsafe {
            (self.update)(
                app,
                entity,
                TYPE.as_ptr(),
                TYPE.len(),
                (&raw mut env).cast(),
                &CALLBACK,
            )
        };
        if env.valid {
            Ok(())
        } else {
            Err("Native composer model is unavailable".into())
        }
    }
}
enum Operation<'a> {
    Read(Option<String>),
    Insert(&'a str, Option<Inserted>),
}
struct Environment<'a, 'text> {
    service: &'a Composer,
    entity: &'a RawEntity,
    window: *mut c_void,
    operation: &'a mut Operation<'text>,
    valid: bool,
}
static CALLBACK: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Environment<'static, 'static>>(),
    align: align_of::<Environment<'static, 'static>>(),
    call_once: apply as *const c_void,
    call_mut: apply as *const c_void,
    call: apply as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn apply(
    env: *mut Environment<'_, '_>,
    model: *mut c_void,
    metadata: *const u8,
    app: *mut c_void,
) {
    if env.is_null() || model.is_null() || metadata.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        let env = &mut *env;
        let native_type = std::mem::transmute::<usize, NativeType>(
            metadata.add(24).cast::<usize>().read_unaligned(),
        );
        let mut actual = [0; 2];
        native_type(&raw mut actual, model);
        if actual != env.service.symbols.model_type {
            return;
        }
        match env.operation {
            Operation::Read(out) => {
                let pointer = model
                    .cast::<u8>()
                    .add(env.service.text_pointer)
                    .cast::<*const u8>()
                    .read_unaligned();
                let length = model
                    .cast::<u8>()
                    .add(env.service.text_length)
                    .cast::<usize>()
                    .read_unaligned();
                if length > MAX_TEXT || (length != 0 && pointer.is_null()) {
                    return;
                }
                let bytes = if length == 0 {
                    &[]
                } else {
                    std::slice::from_raw_parts(pointer, length)
                };
                let Ok(text) = std::str::from_utf8(bytes) else {
                    return;
                };
                *out = Some(text.to_owned());
            }
            Operation::Insert(text, out) => {
                if model.cast::<u8>().add(env.service.symbols.readonly).read() != 0 {
                    *out = Some(Inserted::Disabled);
                    env.valid = true;
                    return;
                }
                let Some(mut context) = WeakContext::new(
                    env.entity,
                    app,
                    env.service.downgrade,
                    env.service.weak_drop,
                    env.service.symbols.weak_pointer,
                ) else {
                    return;
                };
                let no_explicit_range = [0; 3];
                (env.service.replace)(
                    model,
                    &no_explicit_range,
                    text.as_ptr(),
                    text.len(),
                    env.window,
                    context.as_mut_ptr().cast(),
                );
                (env.service.focus)(model, env.window, app);
                *out = Some(Inserted::Applied);
            }
        }
        env.valid = true;
    }));
}
