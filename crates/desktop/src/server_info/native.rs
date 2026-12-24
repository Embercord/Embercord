//! The menu lends a guild id, never a pointer to a retained native row.
//! Only the synchronous projection sees the Workspace and Store.
use serde::{Deserialize, Serialize};
use super::{ImageKind, OpenImage, RequestedSize, Tab, art, display, guild, panel::*, people};
use crate::{
    composer_draft::WorkspacePrepared,
    context_menu::official::server,
    dynamic_image_modal::Dimensions,
    gpui::{self, RawDiv},
    message_actions::official_store,
    message_click_runtime as messages, modal,
    native_entities::RawContext,
    reference_scan::ReferenceScan,
    refresh, workspace_route,
};
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    hash::{BuildHasher, RandomState},
    num::NonZeroU64,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

crate::fn_ptr_addr!(unsafe extern "C" fn(*mut RawContext), notify_addr);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    workspace: WorkspacePrepared,
    guild: guild::Reader,
    people: people::People,
    #[serde(with = "notify_addr")]
    notify: unsafe extern "C" fn(*mut RawContext),
}
static HOST: OnceLock<Prepared> = OnceLock::new();
static NEXT: AtomicU64 = AtomicU64::new(1);

pub(crate) fn requested() -> bool {
    crate::config::active_profile("ServerInfo").is_some()
}
pub(crate) fn attached() -> bool {
    HOST.get().is_some()
}
pub(crate) fn notice(checked: bool) -> Option<&'static str> {
    if checked && crate::settings_official::plugin_skipped("ServerInfo") {
        return Some(crate::settings_official::SKIPPED_NOTICE);
    }
    (checked && !attached()).then_some("Restart Discord to enable.")
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    store: &official_store::Prepared,
    workspace: WorkspacePrepared,
    context_notify: usize,
) -> Result<Prepared, String> {
    // The verified Commands service resolves the generic Context notification.
    // Require the App and both entity id halves to be the thunk's only inputs.
    if !scan.is_code(context_notify)
        || scan.read(context_notify, 14)
            != Some(&[
                0x48, 0x8b, 0x01, 0x8b, 0x51, 0x08, 0x44, 0x8b, 0x41, 0x0c, 0x48, 0x89, 0xc1, 0xe9,
            ])
    {
        return Err("ServerInfo Workspace notification unavailable".into());
    }
    // SAFETY: the prepared host proves this synchronous, type-independent thunk.
    let notify = unsafe {
        std::mem::transmute::<usize, unsafe extern "C" fn(*mut RawContext)>(context_notify)
    };
    let people = people::People::locate(scan, store.metadata())?;
    if !people.supports_tabs() {
        return Err("ServerInfo relationship or user reader unavailable".into());
    }
    Ok(Prepared {
        workspace,
        guild: guild::prepare(scan, store)?,
        notify,
        people,
    })
}
pub(crate) fn attach(prepared: Prepared) -> Result<(), String> {
    if !server::register(open) {
        return Err("ServerInfo menu unavailable".into());
    }
    HOST.set(prepared)
        .map_err(|_| "ServerInfo reader already registered".into())
}

struct Viewer {
    id: u64,
    content: Detail,
}
enum Detail {
    Artwork(OpenImage<String>),
    Member(u64),
}
// The close callback must supply the same App as the mounted panel. Keep
// only an equality check. Never keep a borrowed App pointer for later use.
fn app_identity(app: *mut c_void, parent: u64) -> u64 {
    thread_local! {
        static KEYS: RandomState = RandomState::new();
    }
    KEYS.with(|keys| keys.hash_one((parent, app.addr())))
}

struct Session {
    panel: Panel,
    app_identity: u64,
    actions: Vec<(u64, ActionKind)>,
    child: Option<Viewer>,
}
thread_local! {
    static STATE: RefCell<Option<Session>> = const { RefCell::new(None) };
    static FIRST: Cell<Option<(u64,Target)>> = const { Cell::new(None) };
}
pub(super) fn panel_open() -> bool {
    FIRST.get().is_some() || STATE.with_borrow(Option::is_some)
}

#[derive(Clone, Copy)]
struct Target {
    first: usize,
    guild: NonZeroU64,
    tab: Tab,
    window: u64,
}
impl Target {
    // SAFETY: the owner overlay lends the Window/App for this render only.
    unsafe fn snapshot(
        self,
        artwork: bool,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Result<Snapshot, &'static str> {
        let host = HOST.get().ok_or("Server Info is unavailable.")?;
        if !requested()
            || messages::official_window_key(window) != Some(self.window)
            || app.is_null()
        {
            return Err("The active window changed.");
        }
        let failure = Cell::new("This server is unavailable.");
        let data = unsafe {
            workspace_route::with_current_render_context(window, app, |context: *mut RawContext| {
                let owner = (*context).weak;
                let guild = self.guild.get();
                let data = host
                    .workspace
                    .with_store(context, |arc| {
                        failure.set("The current account is unavailable.");
                        messages::with_account_messages(arc, |account, lease| {
                            let scope = Scope {
                                account,
                                workspace: [owner.lo, owner.hi],
                                window: self.window,
                                guild: self.guild,
                            };
                            failure.set("Server details are unavailable in the local cache.");
                            let info = self.tab == Tab::Info;
                            let record =
                                host.guild
                                    .project(lease, guild, info && !artwork, &failure)?;
                            let owner = if info {
                                host.people.owner(lease, guild, record.owner)
                            } else {
                                None
                            };
                            let relationships = match self.tab {
                                Tab::Relationships(kind) if !artwork => {
                                    host.people.relationships(lease, guild, kind, self.first)
                                }
                                _ => None,
                            };
                            Some(Snapshot {
                                scope,
                                guild: record,
                                owner,
                                relationships,
                            })
                        })
                    })
                    .flatten();
                Ok(data)
            })
        }
        .map_err(|_| "This window no longer has an active workspace.")?;
        data.ok_or(failure.get())
    }
}

fn open(guild: NonZeroU64, window: *mut c_void, app: *mut c_void) {
    if !app.is_null()
        && let Some(key) = messages::official_window_key(window)
    {
        open_in(guild, key);
    }
}

/// A menu may run inside the Workspace update. Wait for the owner's next
/// native overlay instead of looking it up recursively through the App.
/// Only the clicked guild and exact window key survive the menu callback.
pub(crate) fn open_in(guild: NonZeroU64, window_key: u64) {
    if !attached() || !requested() || modal::has_open_panel() || panel_open() {
        return;
    }
    let target = Target {
        first: 0,
        guild,
        tab: Tab::Info,
        window: window_key,
    };
    modal::open_with_width("Server Info", render, closed, 704.0);
    if let Some(id) = modal::active_id() {
        FIRST.set(Some((id, target))); // open_with_width has already posted the redraw.
    }
}

fn closed() {
    FIRST.take();
    display::clear_images();
    if let Some(session) = STATE.take() {
        art::clear(session.panel.parent.generation)
    }
}
fn child_closed() {
    STATE.with_borrow_mut(|state| {
        if let Some(s) = state
            && let Some(viewer) = s.child.take()
        {
            if let Detail::Artwork(request) = viewer.content {
                s.panel.viewer.image_closed(&request.ticket);
            }
        }
    });
}
fn target(id: u64, child: bool) -> Option<Target> {
    STATE.with_borrow(|state| {
        let s = state.as_ref()?;
        if child {
            if s.child.as_ref()?.id != id {
                return None;
            }
        } else if s.child.is_some() || s.panel.parent.generation != id {
            return None;
        }
        let scope = s.panel.scope;
        Some(Target {
            first: s.panel.first,
            guild: scope.guild,
            window: scope.window,
            tab: s.panel.tab,
        })
    })
}

fn render(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let id = modal::active_id()?;
    let first = FIRST.get().filter(|(parent, _)| *parent == id);
    let active = first
        .map(|(_, active)| active)
        .or_else(|| target(id, false))?;
    if messages::official_window_key(window)? != active.window {
        return None;
    }
    // SAFETY: the verified owner overlay lends the live context now. No native
    // references escape the following projection or cross the GPUI calls below.
    let snap = match unsafe { active.snapshot(false, window, app) } {
        Ok(snapshot) => snapshot,
        Err(reason) => {
            STATE.with_borrow_mut(|s| {
                if let Some(s) = s {
                    s.actions.clear()
                }
            });
            return gpui::label(reason, 14.0);
        }
    };
    if first.is_some() {
        let Some(panel) = Panel::new(snap.scope, id) else {
            return gpui::label("This window cannot open the viewer.", 14.0);
        };
        FIRST.take();
        STATE.replace(Some(Session {
            panel,
            app_identity: app_identity(app, id),
            actions: Vec::new(),
            child: None,
        }));
    }
    let view = STATE.with_borrow_mut(|state| {
        let s = state.as_mut()?;
        if s.panel.parent.generation != id {
            return None;
        }
        let view = s.panel.update(snap);
        if view.is_none() {
            s.actions.clear()
        }
        view
    });
    let Some(view) = view else {
        return gpui::label("This server is unavailable.", 14.0);
    };
    // Keep an identical handler stable while a native press is in progress.
    let mut actions = Vec::new();
    art::begin_frame(id);
    let result = display::body(id, &view, |kind| {
        let old = STATE.with_borrow(|s| {
            s.as_ref()?
                .actions
                .iter()
                .find(|(_, k)| *k == kind)
                .map(|p| p.0)
        });
        let key = old.unwrap_or_else(|| NEXT.fetch_add(1, Ordering::Relaxed));
        actions.push((key, kind));
        key
    });
    STATE.with_borrow_mut(|state| {
        if let Some(s) = state
            && s.panel.parent.generation == id
        {
            s.actions = actions
        }
    });
    result.or_else(|| gpui::label("Server Info could not draw the current tab.", 14.0))
}

fn preview(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let id = modal::active_id()?;
    // SAFETY: validate this child against the live parent account and workspace.
    let active = target(id, true)?;
    if messages::official_window_key(window)? != active.window {
        return None;
    }
    let snap = unsafe { active.snapshot(true, window, app) }.ok();
    let image = STATE.with_borrow(|state| {
        let s = state.as_ref()?;
        let view = s.child.as_ref()?;
        let snap = snap?;
        if s.panel.scope != snap.scope || view.id != id {
            return None;
        }
        let Detail::Artwork(request) = &view.content else {
            return None;
        };
        let source = &request.image.source;
        if ![
            snap.guild.icon.as_ref(),
            snap.guild.banner.as_ref(),
            snap.owner.as_ref().and_then(|o| o.owner.avatar()),
        ]
        .contains(&Some(source))
        {
            return None;
        }
        Some((
            s.panel.parent.generation,
            source.clone(),
            request.image.size,
        ))
    });
    let Some((parent, url, size)) = image else {
        return gpui::label("This image is unavailable.", 14.0);
    };
    art::begin_frame(parent);
    let shape = match size {
        RequestedSize::Exact(d) => art::Shape::Fit(d.width.get() as usize, d.height.get() as usize),
        _ => art::Shape::Fit(904, 664),
    };
    let Some(pixels) = art::pixels(parent, &url, shape) else {
        let status = if art::failed(parent, &url, shape) {
            "Image unavailable."
        } else {
            "Loading image…"
        };
        return gpui::label(status, 14.0);
    };
    if let Some(intrinsic) = Dimensions::new(pixels.intrinsic.0, pixels.intrinsic.1) {
        STATE.with_borrow_mut(|state| {
            if let Some(s) = state
                && let Some(v) = &s.child
                && v.id == id
            {
                if let Detail::Artwork(request) = &v.content {
                    s.panel.viewer.image_ready(&request.ticket, intrinsic);
                }
            }
        });
    }
    display::preview(&pixels).or_else(|| gpui::label("Image preview is unavailable.", 14.0))
}

// Native read-only member card, scoped to this server and tab. A user who
// disappears from the current list cannot leave behind a stale card.
fn member(window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let id = modal::active_id()?;
    let active = target(id, true)?;
    if messages::official_window_key(window)? != active.window {
        return None;
    }
    // SAFETY: this is the current Workspace overlay for the owner window.
    let snap = unsafe { active.snapshot(false, window, app) }.ok();
    let data = STATE.with_borrow_mut(|state| {
        let s = state.as_mut()?;
        let child = s.child.as_ref()?;
        let Detail::Member(user) = child.content else {
            return None;
        };
        if child.id != id {
            return None;
        }
        let view = s.panel.update(snap?)?;
        Some((s.panel.parent.generation, view.member(user)?))
    });
    let Some((parent, member)) = data else {
        return gpui::label("This member is unavailable.", 14.0);
    };
    art::begin_frame(parent);
    display::member(parent, &member)
}

fn owns_panel(parent: u64, child: Option<u64>, active: u64) -> bool {
    active != 0 && child.unwrap_or(parent) == active
}

/// Only a real event for this modal (or its current child) can invalidate its owner.
/// Copy scalar identity first and release the state borrow before going into GPUI.
pub(crate) fn notify_event(window: *mut c_void, app: *mut c_void) -> Option<()> {
    let host = HOST.get()?;
    let id = modal::active_id()?;
    let scope = STATE.with_borrow(|state| {
        let s = state.as_ref()?;
        if s.app_identity != app_identity(app, s.panel.parent.generation) {
            return None;
        }
        owns_panel(
            s.panel.parent.generation,
            s.child.as_ref().map(|v| v.id),
            id,
        )
        .then_some(s.panel.scope)
    })?;
    if app.is_null() || messages::official_window_key(window)? != scope.window {
        return None;
    }
    // SAFETY: called only during a live input callback, outside projection and rendering.
    unsafe { workspace_route::notify_workspace(window, app, scope.workspace, host.notify) }
}

pub(super) fn fire(token: u64, window: *mut c_void, app: *mut c_void) -> Option<()> {
    let id = modal::active_id()?;
    let target = target(id, false)?;
    let action = STATE.with_borrow(|state| {
        state
            .as_ref()?
            .actions
            .iter()
            .find(|(k, _)| *k == token)
            .map(|p| p.1)
    })?;
    // The token came from the last successful render of this exact panel.
    // The next parent or child render revalidates the live Store before any
    // information is shown, including membership or the requested image.
    if app.is_null() || !requested() || messages::official_window_key(window)? != target.window {
        return None;
    }
    let content = STATE.with_borrow_mut(|state| -> Option<Option<Detail>> {
        let s = state.as_mut()?;
        if s.panel.parent.generation != id || s.child.is_some() {
            return None;
        }
        let command = match action {
            ActionKind::Image(kind) => {
                let request =
                    s.panel
                        .modal
                        .open_image(&s.panel.opened, kind, &mut s.panel.viewer)?;
                Some(Some(Detail::Artwork(request)))
            }
            ActionKind::Profile(user) => Some(Some(Detail::Member(user))),
            _ => s.panel.navigate(action).then_some(None),
        }?;
        s.actions.clear();
        Some(command)
    })?;
    if let Some(content) = content {
        let width = if matches!(action, ActionKind::Image(ImageKind::Banner)) {
            1080.0
        } else {
            568.0
        };
        match &content {
            Detail::Artwork(_) => modal::open_with_width("Image", preview, child_closed, width),
            Detail::Member(_) => {
                modal::open_with_width("Member Profile", member, child_closed, 410.0)
            }
        }
        let id = modal::active_id()?;
        STATE.with_borrow_mut(|s| {
            if let Some(s) = s {
                s.child = Some(Viewer { id, content })
            }
        });
    }
    // New children already have a platform repaint pending. Plain navigation
    // needs that fallback only when the verified native owner isn't available.
    if notify_event(window, app).is_none() && modal::active_id() == Some(id) {
        refresh::redraw();
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_requires_the_app_from_the_same_mount() {
        let mut apps = [0_u8; 2];
        let first = apps.as_mut_ptr().cast();
        let other = (&raw mut apps[1]).cast();
        let mounted = app_identity(first, 9);
        assert_eq!(mounted, app_identity(first, 9));
        assert_ne!(mounted, app_identity(other, 9));
        assert_ne!(mounted, app_identity(first, 10));
    }

    #[test]
    fn only_the_front_server_panel_can_wake_its_workspace() {
        assert!(owns_panel(8, None, 8));
        assert!(owns_panel(8, Some(9), 9));
        assert!(!owns_panel(8, Some(9), 8));
        assert!(!owns_panel(8, Some(11), 9));
        assert!(!owns_panel(8, None, 9));
        assert!(!owns_panel(0, None, 0));
    }
}

