//! Guarded development only. No account IDs, real setting values or labels
//! are recorded. No production dispatch functions are linked into this path.
use super::binding::{Identity, Snapshot};
use embercord_features::game_activity_toggle::{AccountProvider, ConnectedAccount, SpotifyError};
use serde::Serialize;
use std::{
    cell::RefCell,
    sync::atomic::{AtomicBool, Ordering},
};

static READY: AtomicBool = AtomicBool::new(false);
pub(super) fn requested() -> bool {
    std::env::var("EMBERCORD_OFFICIAL_GAME_ACTIVITY_RECORDER").as_deref() == Ok("1")
}
#[derive(Default, Serialize, Clone, Copy)]
struct Receipt {
    ready: bool,
    panel: bool,
    row: u8,
    owner: bool,
    read: ReadSteps,
    rendered: bool,
    gesture: &'static str,
    toggles: u32,
    spotify: u32,
    toolbox: bool,
    legacy: bool,
}
impl Receipt {
    fn save(self) {
        if let Ok(dir) = embercord_core::data_directory()
            && let Ok(json) = serde_json::to_vec(&self)
        {
            let _ = std::fs::write(dir.join("game-activity-receipt.json"), json);
        }
    }
}
/// Only capture which native read succeeded. Save after releasing all host
/// leases and only when a new step is reached, even on repeated paints.
#[derive(Default, Serialize, Clone, Copy, PartialEq, Eq)]
struct ReadSteps {
    window: bool,
    workspace: bool,
    store: bool,
    lease: bool,
}
#[derive(Default)]
pub(super) struct ReadTrace {
    pub window: bool,
    pub workspace: bool,
    pub store: bool,
    pub lease: bool,
}
impl Drop for ReadTrace {
    fn drop(&mut self) {
        if !ready() {
            return;
        }
        STATE.with_borrow_mut(|state| {
            let r = &mut state.receipt;
            let old = r.read;
            r.read.window |= self.window;
            r.read.workspace |= self.workspace;
            r.read.store |= self.store;
            r.read.lease |= self.lease;
            if old != r.read {
                r.ready = true;
                r.save();
            }
        });
    }
}
#[derive(Default)]
struct Fixture {
    owner: Option<Identity>,
    sharing: bool,
    spotify: bool,
    receipt: Receipt,
}
thread_local! {static STATE: RefCell<Fixture>=RefCell::new(Fixture::default());}
pub(super) fn begin() -> Result<(), String> {
    if !requested() || !crate::command_runtime::no_send_guard_status().0 {
        return Err("The activity fixture requires disconnected delivery".into());
    }
    Receipt {
        ready: true,
        ..Default::default()
    }
    .save();
    READY.store(true, Ordering::Release);
    Ok(())
}
pub(super) fn ready() -> bool {
    READY.load(Ordering::Acquire)
}
/// Only the six startup milestones can write, never a repeated frame.
/// These are layout checks only. No native labels or identities are saved.
pub(super) fn row_step(step: u8) {
    use std::sync::atomic::AtomicU8;
    static SEEN: AtomicU8 = AtomicU8::new(0);
    if SEEN.load(Ordering::Relaxed) >= step || !ready() {
        return;
    }
    if SEEN.fetch_max(step, Ordering::Relaxed) < step {
        let _ = std::panic::catch_unwind(|| {
            STATE.with_borrow_mut(|f| {
                f.receipt.ready = true;
                f.receipt.row = step;
                f.receipt.save();
            })
        });
    }
}
pub(super) fn render_started() {
    if ready() {
        STATE.with_borrow_mut(|s| {
            if !s.receipt.panel {
                s.receipt.ready = true;
                s.receipt.panel = true;
                s.receipt.save();
            }
        });
    }
}
pub(super) fn substitute(s: &mut Snapshot) {
    if ready() {
        STATE.with_borrow_mut(|fixture| {
            if fixture.owner != Some(s.id) {
                fixture.owner = Some(s.id);
                fixture.sharing = true;
                fixture.spotify = false;
                fixture.receipt.owner = true;
                fixture.receipt.save();
            }
            s.sharing = fixture.sharing;
            s.accounts = Some([ConnectedAccount {
                key: (),
                provider: AccountProvider::Spotify,
                revoked: false,
                show_activity: fixture.spotify,
            }]);
        });
    }
}
pub(super) fn rendered(toolbox: bool, legacy: bool) {
    if ready() {
        STATE.with_borrow_mut(|f| {
            let r = &mut f.receipt;
            if !r.rendered || (toolbox && !r.toolbox) || (legacy && !r.legacy) {
                r.rendered = true;
                r.toolbox |= toolbox;
                r.legacy |= legacy;
                r.save();
            }
        });
    }
}
pub(super) fn gesture(stage: &'static str) {
    if ready() {
        STATE.with_borrow_mut(|f| {
            f.receipt.gesture = stage;
            f.receipt.save();
        });
    }
}
pub(super) fn set_sharing(owner: Identity, value: bool) -> bool {
    if !ready() || !crate::command_runtime::no_send_guard_status().0 {
        return false;
    }
    STATE.with_borrow_mut(|s| {
        if s.owner != Some(owner) || s.sharing == value {
            return false;
        }
        s.sharing = value;
        s.receipt.toggles += 1;
        s.receipt.save();
        true
    })
}
pub(super) fn set_spotify(owner: Identity, value: bool) -> Result<(), SpotifyError> {
    if !ready() || !crate::command_runtime::no_send_guard_status().0 {
        return Err(SpotifyError::Unavailable);
    }
    STATE.with_borrow_mut(|s| {
        if s.owner != Some(owner) {
            return Err(SpotifyError::Cancelled);
        }
        s.spotify = value;
        s.receipt.spotify += 1;
        s.receipt.save();
        Ok(())
    })
}
