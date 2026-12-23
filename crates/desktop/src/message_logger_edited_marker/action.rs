//! A local action on the existing edited label. The native element keeps
//! its original name and tooltip. Only an owned route and key enter the Rc.
use super::mark;
use crate::{
    composer_lifecycle::mounted::observation_epoch,
    gpui::RcFnVtbl,
    input,
    message_logger_background::HistorySource,
    message_logger_ui::{self, Scope},
};
use embercord_features::message_logger::MessageKey;
use std::{cell::Cell, ffi::c_void, ptr};

const REVISIONS: u32 = 1 << 18;
const CURRENT_PANE: u32 = 1 << 19;
const ATTACHED: u32 = 1 << 20;
const DELIVERED: u32 = 1 << 21;
const QUEUED: u32 = 1 << 22;
const RECHECKED: u32 = 1 << 23;
const NO_REVISIONS: u32 = 1 << 24;
const UNBOUND_AFTER_CLEAR: u32 = 1 << 25;
const CURRENT_ONLY: u32 = 1 << 26;
const CALLBACK_ENTERED: u32 = 1 << 30;
// Separate stock-caption receipt, outside the existing source-path bits.
#[cfg(feature = "native-development-hooks")]
const PARTIAL_DRAW_BIND: u32 = 1 << 12;

// Only report an eligible conversion's outcome on its same-draw short-name
// hover. A successful bind during measurement alone is not a painted action.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Binding {
    Attached,
    UnverifiedPane,
    Refused,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Primary {
    epoch: u64,
    scope: Scope,
    pane: [u32; 2],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) scope: Scope,
    pub(crate) key: MessageKey,
    pub(crate) source: HistorySource,
    pane: [u32; 2],
}

thread_local! {
    static PRIMARY: Cell<Option<Primary>> = const { Cell::new(None) };
    static OPENED: Cell<Option<Target>> = const { Cell::new(None) };
}

fn enabled() -> bool {
    super::PROBE.get().is_some_and(|probe| probe.action) && super::admitted()
}

pub(crate) fn observe_scope(scope: Option<Scope>, pane: impl FnOnce() -> Option<[u32; 2]>) {
    if !enabled() {
        PRIMARY.set(None);
        OPENED.set(None);
        return;
    }
    let current = scope.and_then(|scope| {
        Some(Primary {
            epoch: observation_epoch()?,
            scope,
            pane: pane()?,
        })
    });
    PRIMARY.set(current);
    if OPENED
        .get()
        .is_some_and(|target| Some(target.scope) != scope)
    {
        OPENED.set(None);
    }
}

impl Target {
    // Phoenix can rebuild a single row without rendering Workspace. Retain
    // just the last confirmed pane key and scope across those draws. This
    // authorizes attaching a listener, never opening or handling a click.
    // Every Workspace observation, including a failed one, replaces PRIMARY.
    fn same_owner(self, active: Primary) -> bool {
        self.scope.channel == self.key.channel()
            && self.pane[0] != 0
            && active.pane == self.pane
            && active.scope == self.scope
    }

    fn can_bind(self, primary: Option<Primary>, epoch: Option<u64>) -> bool {
        primary
            .zip(epoch)
            .is_some_and(|(active, draw)| active.epoch <= draw && self.same_owner(active))
    }

    fn matches(self, primary: Option<Primary>, epoch: Option<u64>) -> bool {
        primary.is_some_and(|active| Some(active.epoch) == epoch && self.same_owner(active))
    }

    pub(crate) fn ready_in_workspace(self) -> bool {
        enabled()
            && self.matches(PRIMARY.get(), observation_epoch())
            && self.scope.stock_caption(self.key) == Some(self.source)
    }

    pub(crate) fn rechecked(self) {
        OPENED.set(Some(self));
        mark(RECHECKED);
    }
}

static OPEN: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<Target>(),
    align: align_of::<Target>(),
    call_once: activate as *const c_void,
    call_mut: activate as *const c_void,
    call: activate as *const c_void,
    extra: ptr::null(),
};

/// # Safety
/// The caller lends exclusive Interactivity for the verified stock caption
/// before its first prepaint.
pub(super) unsafe fn bind(
    owner: *mut u8,
    scope: Scope,
    key: MessageKey,
    pane: [u32; 2],
) -> Option<Binding> {
    if !enabled() {
        return None;
    }
    let source = scope.stock_caption(key);
    if OPENED.get().is_some_and(|prior| {
        prior.scope == scope
            && prior.key == key
            && prior.pane == pane
            && matches!(prior.source, HistorySource::Menu(_))
            && source != Some(prior.source)
    }) {
        OPENED.set(None);
        mark(UNBOUND_AFTER_CLEAR);
    }
    let Some(source) = source else {
        mark(NO_REVISIONS);
        return None;
    };
    let target = Target {
        scope,
        key,
        pane,
        source,
    };
    mark(if matches!(source, HistorySource::CurrentMarker(_)) {
        CURRENT_ONLY
    } else {
        REVISIONS
    });
    let active = PRIMARY.get();
    let draw = observation_epoch();
    if !target.can_bind(active, draw) {
        return Some(Binding::UnverifiedPane);
    }
    let current = target.matches(active, draw);
    if current {
        mark(CURRENT_PANE);
    }
    let exact = |name: &[u8]| super::named::matches_name(name, key.message().get());
    if unsafe { input::bind_named_click(owner, exact, &OPEN, target) } {
        #[cfg(feature = "native-development-hooks")]
        if !current {
            crate::message_logger_fixture::stock_caption_checks(PARTIAL_DRAW_BIND);
        }
        mark(ATTACHED);
        Some(Binding::Attached)
    } else {
        Some(Binding::Refused)
    }
}

unsafe extern "C" fn activate(
    payload: *const Target,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| unsafe {
        if !enabled() {
            return;
        }
        mark(CALLBACK_ENTERED);
        if payload.is_null()
            || window.is_null()
            || app.is_null()
            || input::completed_click(event).is_none()
        {
            return;
        }
        mark(DELIVERED);
        let target = payload.read();
        let scope = target.scope;
        if message_logger_ui::retained_scope_for_current_session() == Some(scope)
            && scope.stock_caption(target.key) == Some(target.source)
            && caption_pane_current(window, app, target.pane)
            && message_logger_ui::authenticate_row(
                window,
                app,
                scope.workspace,
                scope.account,
                scope.channel,
            )
            && message_logger_ui::request_stock_marker(target)
        {
            input::stop_propagation(app);
            mark(QUEUED);
        }
    });
}

#[cfg(feature = "native-development-hooks")]
use crate::message_logger_rows::caption_pane_current;

#[cfg(not(feature = "native-development-hooks"))]
unsafe fn caption_pane_current(window: *mut c_void, app: *mut c_void, pane: [u32; 2]) -> bool {
    super::PROBE
        .get()
        .and_then(|p| p.normal.as_ref())
        .is_some_and(|normal| unsafe { normal.primary.matches_primary_key(window, app, pane) })
}

#[test]
fn caption_requires_current_draw_primary_and_session_for_its_message() {
    let key = MessageKey::new(4, 17).unwrap();
    let scope = Scope::for_marker_test(key.channel(), 1);
    let target = Target {
        scope,
        key,
        source: HistorySource::OrdinaryMarker,
        pane: [11, 12],
    };
    let active = Primary {
        scope,
        epoch: 5,
        pane: target.pane,
    };
    assert!(target.matches(Some(active), Some(5)));
    assert!(!target.matches(None, Some(5)));
    assert!(!target.matches(Some(active), None));
    assert!(!target.matches(Some(active), Some(6)));
    assert!(target.can_bind(Some(active), Some(6)));
    assert!(!target.can_bind(Some(active), Some(4)));
    assert!(!target.can_bind(None, Some(6)));
    assert!(!target.can_bind(Some(active), None));
    let mut other_workspace = scope;
    other_workspace.workspace = [7, 10];
    for changed in [
        Primary {
            pane: [11, 13],
            ..active
        },
        Primary {
            pane: [12, 12],
            ..active
        },
        Primary {
            scope: Scope::for_marker_test(key.channel(), 2),
            ..active
        },
        Primary {
            scope: other_workspace,
            ..active
        },
    ] {
        assert!(!target.matches(Some(changed), Some(5)));
        assert!(!target.can_bind(Some(changed), Some(6)));
    }
    let wrong = Target {
        key: MessageKey::new(5, 17).unwrap(),
        ..target
    };
    assert!(!wrong.matches(Some(active), Some(5)));
    assert!(!wrong.can_bind(Some(active), Some(6)));
}
