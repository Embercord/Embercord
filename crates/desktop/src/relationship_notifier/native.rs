//! Native session boundary. The event observer owns only a bounded queue of
//! typed changes. Render borrows copy data from one clean account Store. One
//! finite background job at a time commits it before any UI delivery.
use serde::{Deserialize, Serialize};
use super::{
    events::Change,
    lifecycle::{Batch, State},
    *,
};
use crate::{
    backup_task::TaskSlot,
    composer_draft::WorkspacePrepared,
    config, input,
    message_actions::official_store::{self, Lease},
    message_click_runtime as messages,
    message_policy_official::AccountReader,
    reference_scan::ReferenceScan,
    workspace_route,
};
use phoenix_hook::image::Image;
use std::{
    cell::RefCell,
    ffi::c_void,
    num::NonZeroU64 as Id,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    pub(crate) routes: Option<events::Routes>,
    host: Host,
    local: local::Prepared,
    paint: input::paint::Prepared,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    projection: projection::Prepared,
    workspace: WorkspacePrepared,
    profile: profile::Prepared,
}
static HOST: OnceLock<Host> = OnceLock::new();
pub(crate) fn requested() -> bool {
    #[cfg(feature = "native-development-hooks")]
    {
        return trial::requested();
    }
    #[cfg(not(feature = "native-development-hooks"))]
    config::active_profile(ID).is_some()
}
pub(crate) fn attached() -> bool {
    HOST.get().is_some()
}
pub(crate) fn notice(checked: bool) -> Option<&'static str> {
    if checked && crate::settings_official::plugin_skipped(super::ID) {
        return Some(crate::settings_official::SKIPPED_NOTICE);
    }
    (checked && !attached()).then_some("Restart Discord to enable.")
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    store: &official_store::Prepared,
    accounts: AccountReader,
    workspace: WorkspacePrepared,
    slot: usize,
    shared_logout: bool,
) -> Result<Prepared, String> {
    input::secondary_button(scan).ok_or("RelationshipNotifier secondary input unavailable")?;
    let paint =
        input::paint::prepare(scan).ok_or("RelationshipNotifier pointer tracking unavailable")?;
    let routes = events::Routes::prepare(scan, slot, accounts, shared_logout)?;
    let projection = projection::Prepared::prepare(scan, store, accounts)?;
    let local =
        local::prepare(scan).ok_or("RelationshipNotifier confirmation callbacks changed")?;
    let profile =
        profile::prepare(scan).ok_or("RelationshipNotifier profile action unavailable")?;
    Ok(Prepared {
        routes: Some(routes),
        host: Host {
            workspace,
            projection,
            profile,
        },
        local,
        paint,
    })
}
/// The gateway routes must already be taken by the shared dispatch observer. Checked before
/// any hook, so a failure can skip the plugin and leave Discord unchanged.
pub(crate) fn prerequisites(prepared: &Prepared) -> Result<(), String> {
    if prepared.routes.is_some() {
        return Err("RelationshipNotifier dispatch unavailable".into());
    }
    Ok(())
}
pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    prerequisites(&prepared)?;
    prepared.paint.attach(image)?;
    // SAFETY: suspended stock startup, checked call sites and shared observer.
    unsafe { local::install(image, prepared.local, local_intent)? };
    HOST.set(prepared.host)
        .map_err(|_| "RelationshipNotifier already attached".to_owned())?;
    mark(0);
    // Source startup fallback for a resumed, already published Workspace.
    // The timer only requests one UI read, never touching the native Store.
    std::thread::Builder::new()
        .name("embercord-relationship-start".into())
        .spawn(|| {
            std::thread::sleep(Duration::from_secs(5));
            if listening() && INBOX.lock().is_ok_and(|i| !i.ready && i.epoch <= 2) {
                START_DUE.store(true, Ordering::Release);
                wake();
            }
        })
        .map_err(|_| "RelationshipNotifier startup check unavailable")?;
    Ok(())
}

pub(super) fn listening() -> bool {
    attached() && config::active_profile(ID).is_some() && {
        #[cfg(feature = "native-development-hooks")]
        {
            trial::ready()
        }
        #[cfg(not(feature = "native-development-hooks"))]
        {
            true
        }
    }
}
const LIMIT: usize = 4096;
struct Inbox {
    account: Option<Id>,
    epoch: u64,
    changes: Vec<Change>,
    ready: bool,
}
impl Inbox {
    fn reset(&mut self, account: Option<Id>) {
        self.account = account;
        self.epoch = self.epoch.wrapping_add(1);
        self.changes.clear();
        self.ready = false;
    }
    fn push(&mut self, account: Id, change: Change) {
        if self.account != Some(account) {
            if self.account.is_some() && !matches!(change, Change::Login | Change::Reconnect) {
                return;
            }
            self.reset(Some(account));
        }
        self.ready |= matches!(change, Change::Login | Change::Reconnect);
        if self.changes.len() >= LIMIT {
            // Recover from a burst with a fresh projection. Losing an intent
            // must never turn a voluntary leave into an offline notification.
            self.changes.clear();
            self.changes.push(Change::Refresh);
        }
        self.changes.push(change);
    }
}
static INBOX: Mutex<Inbox> = Mutex::new(Inbox {
    account: None,
    epoch: 1,
    changes: Vec::new(),
    ready: false,
});
static START_DUE: AtomicBool = AtomicBool::new(false);
static RETRY_WAKES: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Called under the profile publication lock. No UI, file or config calls.
pub(crate) fn activation_changed(enabled: bool) {
    if !attached() {
        return;
    }
    if let Ok(mut inbox) = INBOX.lock() {
        inbox.reset(None);
        START_DUE.store(enabled, Ordering::Release);
        DIRTY.store(true, Ordering::Release);
        RETRY_WAKES.store(0, Ordering::Release);
    }
}
static DIRTY: AtomicBool = AtomicBool::new(true);
static WAKE: AtomicBool = AtomicBool::new(false);
fn wake() {
    DIRTY.store(true, Ordering::Release);
    if !WAKE.swap(true, Ordering::AcqRel) {
        crate::refresh::redraw();
    }
}
pub(super) fn enqueue(account: Id, change: Change) {
    mark(7);
    RETRY_WAKES.store(0, Ordering::Release);
    if let Ok(mut inbox) = INBOX.lock() {
        inbox.push(account, change);
    }
    wake();
}
pub(crate) fn signed_out(account: Id) {
    START_DUE.store(false, Ordering::Release);
    if let Ok(mut inbox) = INBOX.lock()
        && inbox.account == Some(account)
    {
        inbox.reset(None);
        drop(inbox);
        wake();
    }
}
fn local_intent(app: usize, target: Target<Id>) {
    if !listening() {
        return;
    }
    if let Some(owner) = active_owner()
        && owner.app == app
        && owner.valid()
    {
        enqueue(owner.account, Change::Local(target));
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    account: Id,
    workspace: [u32; 2],
    window: u64,
    app: usize,
    epoch: u64,
}
impl Owner {
    fn valid(self) -> bool {
        INBOX
            .lock()
            .is_ok_and(|i| i.ready && i.account == Some(self.account) && i.epoch == self.epoch)
    }
}
struct Active {
    owner: Owner,
    state: State,
}
thread_local! {
    static ACTIVE:RefCell<Option<Active>>=const{RefCell::new(None)};
    static RETRY:std::cell::Cell<Option<Instant>>=const{std::cell::Cell::new(None)};
}
fn active_owner() -> Option<Owner> {
    ACTIVE.with(|a| Some(a.try_borrow().ok()?.as_ref()?.owner))
}
fn retire() {
    let retired = ACTIVE.with(|a| a.try_borrow_mut().ok()?.take());
    if let Some(mut old) = retired {
        old.state.observer.stop();
        presentation::clear();
    }
}

fn with_owner<T>(
    window: *mut c_void,
    app: *mut c_void,
    read: impl FnOnce(&Host, Owner, &Lease<'_>) -> Option<T>,
) -> Option<T> {
    let host = HOST.get()?;
    let key = messages::official_window_key(window)?;
    mark(9);
    // SAFETY: only called from current verified Window/App callbacks. The
    // identity fields are equality keys only. No host borrow escapes.
    unsafe {
        workspace_route::with_account_workspace(window, app, |workspace, context| {
            mark(10);
            host.workspace.with_store(context, |arc| {
                mark(11);
                messages::with_account_messages(arc, |account, lease| {
                    mark(12);
                    let epoch = {
                        let mut i = INBOX.lock().ok()?;
                        if !i.ready
                            && START_DUE.swap(false, Ordering::AcqRel)
                            && i.account.is_none_or(|current| current == account)
                        {
                            i.push(account, Change::Login);
                            mark(13);
                        }
                        if i.account != Some(account) || !i.ready {
                            return None;
                        }
                        i.epoch
                    };
                    read(
                        host,
                        Owner {
                            account,
                            workspace,
                            window: key,
                            app: app as usize,
                            epoch,
                        },
                        lease,
                    )
                })
            })?
        })
    }
}
pub(crate) fn active_presentation_session(
    window: *mut c_void,
    app: *mut c_void,
) -> Option<(Session, [u32; 2])> {
    if !listening() {
        return None;
    }
    let current = with_owner(window, app, |_, owner, _| Some(owner))?;
    ACTIVE.with(|a| {
        let guard = a.try_borrow().ok()?;
        let active = guard.as_ref()?;
        (active.owner == current && current.valid())
            .then(|| (active.state.session.clone(), current.workspace))
    })
}
pub(crate) fn notification_log_account(window: *mut c_void, app: *mut c_void) -> Option<Id> {
    Some(active_presentation_session(window, app)?.0.account)
}
pub(crate) fn open_presentation_profile(
    session: &Session,
    action: &OpenProfile,
    window: *mut c_void,
    app: *mut c_void,
) -> bool {
    let Some((current, workspace)) = active_presentation_session(window, app) else {
        return false;
    };
    if !current.matches(session) {
        return false;
    }
    let Some(user) = ACTIVE.with(|a| {
        a.try_borrow()
            .ok()?
            .as_ref()?
            .state
            .observer
            .profile_target(action)
    }) else {
        return false;
    };
    #[cfg(feature = "native-development-hooks")]
    if user != session.account {
        return false;
    }
    // SAFETY: exact Workspace, account and origin session checked again on
    // activation. No native Store lease or callback queue borrow remains.
    HOST.get()
        .is_some_and(|host| unsafe { host.profile.open(window, app, workspace, user) })
}

struct Completion {
    owner: Owner,
    batch: Batch,
    result: Result<Option<AccountCheckpoint>, ()>,
}
static TASK: TaskSlot<Completion> = TaskSlot::new();
fn commit(
    owner: Owner,
    batch: &mut Batch,
    first: bool,
) -> std::io::Result<Option<AccountCheckpoint>> {
    if !owner.valid() || !listening() {
        return Err(std::io::Error::other("Expired notification session"));
    }
    #[cfg(feature = "native-development-hooks")]
    let mut store = trial::store()?;
    #[cfg(not(feature = "native-development-hooks"))]
    let mut store = embercord_core::plugin_data::PluginData::open()?;
    #[cfg(feature = "native-development-hooks")]
    trial::substitute(&mut store, batch, first)?;
    let previous = checkpoint::commit(&mut store, &mut batch.current)?;
    if first {
        let reopened = checkpoint::round_trip(&store, &batch.current);
        if let Ok(dir) = embercord_core::data_directory() {
            let receipt = serde_json::json!({"ready":true,"complete":true,"committed":true,
                "previous":previous.is_some(),"reopened":reopened});
            let _ = std::fs::write(
                dir.join("relationship-notifier-status.json"),
                receipt.to_string(),
            );
        }
    }
    Ok(previous)
}
fn launch(owner: Owner, mut batch: Batch, first: bool) {
    if !TASK.try_start() {
        return;
    }
    let backup = batch.changes.clone();
    if std::thread::Builder::new()
        .name("embercord-relationship-save".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                commit(owner, &mut batch, first)
            }))
            .ok()
            .and_then(Result::ok)
            .ok_or(());
            TASK.complete(Completion {
                owner,
                batch,
                result,
            });
            wake();
        })
        .is_err()
    {
        TASK.abort_start();
        retry(owner, backup);
    }
}
/// A failed read or commit may be the last event on an idle Workspace.
/// Retry at most twice per external change. A timer only requests a frame.
fn defer(delay: Duration) {
    RETRY.set(Some(Instant::now() + delay));
    DIRTY.store(true, Ordering::Release);
    if RETRY_WAKES
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < 2).then_some(n + 1)
        })
        .is_ok()
    {
        let _ = std::thread::Builder::new()
            .name("embercord-relationship-retry".into())
            .spawn(move || {
                std::thread::sleep(delay);
                if DIRTY.load(Ordering::Acquire) && listening() {
                    wake();
                }
            });
    }
}
fn retry(owner: Owner, mut changes: Vec<Change>) {
    if let Ok(mut i) = INBOX.lock()
        && i.epoch == owner.epoch
        && i.account == Some(owner.account)
    {
        changes.append(&mut i.changes);
        changes.truncate(LIMIT);
        i.changes = changes;
        drop(i);
        defer(Duration::from_secs(5));
    }
}
fn finish(done: Completion, profile: &Profile) -> Option<(Session, lifecycle::Output)> {
    if !done.owner.valid() {
        return None;
    }
    let Ok(previous) = done.result else {
        retry(done.owner, done.batch.changes);
        return None;
    };
    ACTIVE.with(|a| {
        let mut guard = a.try_borrow_mut().ok()?;
        let active = guard.as_mut()?;
        if active.owner != done.owner {
            return None;
        }
        let output = active.state.apply(done.batch, previous, profile);
        Some((active.state.session.clone(), output))
    })
}

/// Workspace overlay render. Read only on a readiness edge or queued work,
/// never walk people or servers on ordinary pointer motion.
pub(crate) fn observe(window: *mut c_void, app: *mut c_void) {
    if !attached() {
        return;
    }
    mark(1);
    if !listening() {
        if active_owner().is_some() {
            retire();
        }
        let _ = TASK.take();
        return;
    }
    mark(2);
    if !DIRTY.load(Ordering::Acquire) || RETRY.get().is_some_and(|at| Instant::now() < at) {
        return;
    }
    RETRY.set(None);
    if active_owner().is_some_and(|owner| !owner.valid()) {
        retire();
    }
    if !INBOX.lock().is_ok_and(|i| i.ready) && !START_DUE.load(Ordering::Acquire) {
        return;
    }
    let Some(profile) = config::active_profile(ID) else {
        return;
    };
    mark(8);
    let Some((owner, completion)) = with_owner(window, app, |host, owner, lease| {
        mark(14);
        let completion = TASK.take().map(|mut done| {
            if done.owner == owner
                && let Ok(Some(previous)) = &done.result
            {
                for &user in previous.relationships.keys() {
                    if !done.batch.current.relationships.contains_key(&user)
                        && !done.batch.users.contains_key(&user)
                        && let Some(display) = host.projection.user(lease, owner.account, user)
                    {
                        done.batch.users.insert(user, display);
                    }
                }
            }
            done
        });
        Some((owner, completion))
    }) else {
        defer(Duration::from_millis(350));
        return;
    };
    if active_owner() != Some(owner) {
        retire();
        ACTIVE.with(|a| {
            a.replace(Some(Active {
                owner,
                state: State::new(owner.account),
            }))
        });
    }
    if let Some(done) = completion
        && let Some((session, output)) = finish(done, &profile)
        && owner.valid()
    {
        RETRY_WAKES.store(0, Ordering::Release);
        mark(18);
        if !output.notifications.is_empty() {
            mark(19);
        }
        presentation::publish(&session, &profile, output.notices, output.notifications);
    }
    if TASK.is_active() || RETRY.get().is_some() {
        return;
    }
    let first = ACTIVE.with(|a| {
        a.borrow()
            .as_ref()
            .is_some_and(|active| active.state.first())
    });
    let Ok(inbox) = INBOX.lock() else {
        return;
    };
    if inbox.changes.is_empty() && !first {
        DIRTY.store(false, Ordering::Release);
        return;
    }
    let count = inbox.changes.len();
    drop(inbox);
    let Some(batch) = with_owner(window, app, |host, current, lease| {
        if current != owner {
            return None;
        }
        mark(15);
        let projected = host.projection.read(lease, owner.account)?;
        mark(16);
        let mut inbox = INBOX.lock().ok()?;
        if inbox.epoch != owner.epoch || inbox.changes.len() != count {
            return None;
        }
        let changes = std::mem::take(&mut inbox.changes);
        DIRTY.store(false, Ordering::Release);
        Some(Batch {
            current: projected.snapshot.into_policy(),
            users: projected.users,
            changes,
        })
    }) else {
        defer(Duration::from_millis(350));
        return;
    };
    mark(17);
    launch(owner, batch, first);
}

/// Wake the Workspace even when a cached frame did not run its overlay.
pub(crate) fn drain(window: *mut c_void, app: *mut c_void) {
    #[cfg(feature = "native-development-hooks")]
    trial::flush();
    if !WAKE.swap(false, Ordering::AcqRel) || !DIRTY.load(Ordering::Acquire) {
        return;
    }
    if let Some(workspace) =
        unsafe { workspace_route::with_account_workspace(window, app, |owner, _| Some(owner)) }
    {
        crate::modal::notify_owner(window, app, workspace);
    }
}


#[cfg(test)]
mod signed {
    use super::*;

    /// File-only: every RelationshipNotifier startup piece except the live
    /// Workspace. No hook, native call, Store lease or account data.
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn signed_relationship_notifier_pieces() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let seed =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        let reply =
            crate::message_actions::official_locators::locate_scanned(&scan, &menu, &seed)
                .unwrap();
        let store = official_store::prepare_scanned(&scan, &reply).unwrap();
        let accounts =
            crate::message_policy_official::prepare_scanned(&scan, store.metadata(), &reply)
                .unwrap()
                .account_reader();
        let slot = crate::gateway_message_create_locators::locate_scanned(&scan)
            .unwrap()
            .indirect_dispatch_slot;
        let mut errors = Vec::new();
        if input::secondary_button(&scan).is_none() {
            errors.push("secondary input".to_owned());
        }
        if input::paint::prepare(&scan).is_none() {
            errors.push("pointer tracking".to_owned());
        }
        if let Err(error) = events::Routes::prepare(&scan, slot, accounts, false) {
            errors.push(format!("routes: {error}"));
        }
        if let Err(error) = projection::Prepared::prepare(&scan, &store, accounts) {
            errors.push(format!("projection: {error}"));
        }
        if local::prepare(&scan).is_none() {
            errors.push("confirmation callbacks".to_owned());
        }
        if profile::prepare(&scan).is_none() {
            errors.push("profile action".to_owned());
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }
}
