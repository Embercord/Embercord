//! Priority for a qualified official main-to-inline transition.
use super::{Candidate, Prepared, retain_pane};
use crate::{
    composer_lifecycle::{mounted, priority, window_key},
    composer_service::DispatchTicket,
    native_entities::RawEntity,
};
use std::{cell::Cell, ffi::c_void};

thread_local! {
    static HISTORY: Cell<priority::History> = const { Cell::new(priority::History::EMPTY) };
}

struct Snapshot {
    frame: priority::Frame,
    inline: Option<RawEntity>,
}

fn identity(model: RawEntity) -> priority::Identity {
    let [owner, first, second] = model.rest;
    priority::Identity {
        generation: [model.lo, model.hi],
        owner,
        kind: [first, second],
    }
}

fn snapshot(receiver: &Prepared, window: *mut c_void, app: *mut c_void) -> Option<Snapshot> {
    let epoch = mounted::current_frame(window, app)?;
    let summary = mounted::frame_summary()?;
    if !mounted::completed()
        || !summary.retained_read_ok
        || !summary.source_observer_ready
        || summary.over_candidate_cap
        || summary.domain_models_truncated
        || summary.unknown_count != 0
        || !(1..=2).contains(&summary.retained_count)
    {
        return None;
    }
    let window_key = window_key(window)?;
    // SAFETY: this is the current completed UI draw. All Workspace, ChatPane and Editing leases
    // end in this function. The projections are compared against independently retained members.
    let (selection, channel, pane) = unsafe { retain_pane(receiver, window, app) }.ok()?;
    if !receiver.scope.matches_inline_route(selection) {
        return None;
    }
    let (main, inline) = unsafe {
        crate::message_click_runtime::official_ordinary_composers(
            &pane,
            window,
            app,
            channel,
            receiver.model_offset,
        )
    }?;
    drop(pane);
    if mounted::current_frame(window, app) != Some(epoch) {
        return None;
    }
    let membership = match inline {
        None if summary.retained_count == 1
            && summary.ordinary_count == 1
            && mounted::matches_proved_ordinary(&main) =>
        {
            priority::Membership::MainOnly
        }
        Some(inline) if mounted::matches_exact_ordinary_pair(&main, &inline) => {
            priority::Membership::ExactPair(identity(inline))
        }
        _ => return None,
    };
    Some(Snapshot {
        inline,
        frame: priority::Frame {
            epoch,
            membership,
            scope: priority::Scope {
                window: window as usize,
                window_key,
                app: app as usize,
                workspace: selection.workspace,
                channel,
                main: identity(main),
            },
        },
    })
}

pub(super) fn observe(receiver: &Prepared, window: *mut c_void, app: *mut c_void) {
    let frame = snapshot(receiver, window, app).map(|snapshot| snapshot.frame);
    let mut history = HISTORY.get();
    history.observe(frame);
    HISTORY.set(history);
}

pub(super) fn select(
    receiver: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Candidate, String> {
    if crate::modal::has_open_panel() {
        return Err("The ordinary composer is unavailable while an Embercord panel is open".into());
    }
    let snapshot = snapshot(receiver, window, app)
        .ok_or("The completed official draw has no exact composer membership")?;
    let model = snapshot
        .inline
        .ok_or("The official inline editor expired")?;
    let expected = priority::Listener {
        identity: identity(model),
        winner: priority::Winner::Inline,
    };
    if HISTORY.get().selection_for(snapshot.frame) != Some(expected) {
        return Err("The official inline subscriber order is unavailable".into());
    }
    Ok(Candidate {
        model,
        ticket: DispatchTicket {
            frame: snapshot.frame.epoch,
            workspace: snapshot.frame.scope.workspace,
            receiver: [model.lo, model.hi],
            channel: snapshot.frame.scope.channel,
        },
    })
}
