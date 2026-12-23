//! Guarded one-editor isolation of the native RichText change publication.
use super::{Class, STATE, classification_ready, matches_app_model};
use crate::{
    command_runtime,
    native_entities::{RawContext, RawEntity},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, pattern::Pattern};
use std::{
    cell::Cell,
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

#[path = "typing_isolation_locators.rs"]
mod locators;
pub(crate) use locators::Prepared;

const OPT_IN: &str = "EMBERCORD_OFFICIAL_TIMESTAMP_ISOLATION";
// Four pushes, a stack allocation, the frame pointer setup and a complete sentinel store.
const NOTIFY_PREFIX: &str = "55 56 57 53 48 83 EC 38 48 8D 6C 24 30 48 C7 45 00 FE FF FF FF";
const DISPLACED: usize = 0x15;

static ATTACHED: OnceLock<Prepared> = OnceLock::new();
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
static ARMED: AtomicBool = AtomicBool::new(false);
static SUPPRESSED: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Trial {
    app: usize,
    editor: RawEntity,
}

impl Trial {
    fn matches(self, app: usize, editor: &RawEntity) -> bool {
        app == self.app && *editor == self.editor
    }
}

thread_local! {
    static TRIAL: Cell<Option<Trial>> = const { Cell::new(None) };
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Status {
    pub attached: bool,
    pub armed: bool,
    pub suppressed: usize,
}

pub(crate) fn status() -> Status {
    Status {
        attached: ATTACHED.get().is_some(),
        armed: ARMED.load(Ordering::Acquire),
        suppressed: SUPPRESSED.load(Ordering::Relaxed),
    }
}

pub(crate) fn requested() -> bool {
    std::env::var(OPT_IN).as_deref() == Ok("1")
}

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    lifecycle: &super::Lifecycle,
    replacement: crate::composer_insertion_locators::Metadata,
) -> Result<Option<Prepared>, String> {
    requested()
        .then(|| locators::locate(scan, lifecycle, replacement))
        .transpose()
}

/// # Safety
/// Attach before App startup with exclusive access to the live image. The original host and
/// this development runtime both remain mapped for the process lifetime.
pub(crate) unsafe fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if !requested()
        || !command_runtime::ready()
        || !command_runtime::no_send_guard_status().0
        || ORIGINAL.load(Ordering::Acquire) != 0
    {
        return Err(
            "Timestamp editor isolation requires a fresh guarded development startup".into(),
        );
    }
    // SAFETY: the official notifier takes the editor and its borrowed typed Context. The
    // validated relocatable prefix preserves the original ABI and the attach is pre-entry.
    let original = unsafe {
        image.hook_entry(
            prepared.notify,
            Pattern::new(NOTIFY_PREFIX),
            DISPLACED,
            notify_change as *const () as usize,
        )
    }
    .map_err(|error| error.to_string())?;
    ORIGINAL.store(original, Ordering::Release);
    ATTACHED
        .set(prepared)
        .map_err(|_| "Timestamp editor isolation was already attached".into())
}

/// Arm before any synthetic edit, including seeding. The caller must supply the exact ordinary
/// main receiver from the completed draw, confirm an idle empty editor and restore the empty
/// state in the same native update. The scope stays on that editor until process exit.
pub(crate) fn begin_trial(app: *mut c_void, editor: &RawEntity) -> Result<(), &'static str> {
    let prepared = ATTACHED.get().ok_or("unattached")?;
    if !command_runtime::ready()
        || !command_runtime::no_send_guard_status().0
        || !super::mounted::completed()
    {
        return Err("unavailable");
    }
    if !matches_app_model(app, editor) {
        return Err("model_mismatch");
    }
    let state = STATE.get().ok_or("unavailable")?;
    // The completed frame proves there is a single editor. A subscription
    // is not an editor: multiple observers may be listening to the same
    // source. Require its specific validated main ChatPane subscriber.
    // The disconnection precedes publication to *all* its observers.
    {
        let captures = state.captures.lock().map_err(|_| "unavailable")?;
        let mut main = captures.iter().filter(|capture| {
            capture.active.load(Ordering::Acquire)
                && capture.model.raw == *editor
                && capture.class == Class::Ordinary
                && state
                    .tables
                    .get(capture.table_index)
                    .is_some_and(|table| table.original == prepared.main_table)
        });
        if main.next().is_none() {
            return Err("missing_main");
        }
        if main.next().is_some() {
            return Err("multiple_main");
        }
    }
    if !classification_ready() {
        return Err("lost_classification");
    }
    let scope = Trial {
        app: app as usize,
        editor: *editor,
    };
    TRIAL
        .try_with(|trial| {
            if let Some(current) = trial.get() {
                return current == scope;
            }
            if ARMED.swap(true, Ordering::AcqRel) {
                return false;
            }
            trial.set(Some(scope));
            true
        })
        .unwrap_or(false)
        .then_some(())
        .ok_or("changed_receiver")
}

pub(crate) fn armed_for(app: *mut c_void, editor: &RawEntity) -> bool {
    command_runtime::no_send_guard_status().0
        && TRIAL
            .try_with(Cell::get)
            .ok()
            .flatten()
            .is_some_and(|trial| trial.matches(app as usize, editor))
}

type Notify = unsafe extern "C" fn(*mut c_void, *const RawContext);

unsafe extern "C" fn notify_change(model: *mut c_void, context: *const RawContext) {
    if TRIAL
        .try_with(Cell::get)
        .ok()
        .flatten()
        .is_some_and(|trial| {
            // SAFETY: all callers of the exact official notifier provide this borrowed Context.
            unsafe { context.as_ref() }
                .is_some_and(|context| trial.matches(context.app as usize, &context.weak))
        })
    {
        SUPPRESSED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let original = ORIGINAL.load(Ordering::Acquire);
    // SAFETY: the trampoline has the notifier's exact ABI and is published before App startup.
    let original: Notify = unsafe { std::mem::transmute(original) };
    unsafe { original(model, context) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_armed_editor_is_isolated() {
        let editor = RawEntity {
            lo: 2,
            hi: 3,
            rest: [4, 5, 6],
        };
        let trial = Trial { app: 1, editor };
        assert!(trial.matches(1, &editor));
        for other in [
            RawEntity { lo: 3, ..editor },
            RawEntity { hi: 4, ..editor },
            RawEntity {
                rest: [5, 5, 6],
                ..editor
            },
            RawEntity {
                rest: [4, 6, 6],
                ..editor
            },
            RawEntity {
                rest: [4, 5, 7],
                ..editor
            },
        ] {
            assert!(!trial.matches(1, &other));
        }
        assert!(!trial.matches(2, &editor));
    }
}
