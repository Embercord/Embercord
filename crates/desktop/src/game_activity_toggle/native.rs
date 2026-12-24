//! Native GameActivityToggle. Resolve values under the current Workspace's
//! verified Store lease, release that lease, then deliver an explicit action.
use serde::{Deserialize, Serialize};
use super::{
    HostSurfaces,
    binding::{Binding, Frame, Identity, Snapshot},
    connections, display, panel,
    title_bar, visibility,
};
use crate::{
    app_refresh::Refresh,
    composer_draft::WorkspacePrepared,
    config,
    context_menu::{self, Contribution},
    gpui::{self, RawDiv},
    input,
    message_actions::official_store,
    message_click_runtime as messages,
    reference_scan::ReferenceScan,
    workspace_route,
};
use embercord_features::{
    game_activity_toggle::{SpotifyError, Surface},
    user_settings::UpdateError,
};
use phoenix_hook::image::Image;
use phoenix_sigs::desktop::Gpui;
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    sync::OnceLock,
};

const ID: &str = "GameActivityToggle";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    panel: panel::Prepared,
    title_bar: title_bar::Prepared,
    host: Host,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    refresh: Refresh,
    workspace: WorkspacePrepared,
    game: visibility::Prepared,
    checkmark: context_menu::checkmark::Prepared,
    connections: connections::Prepared,
    #[cfg(not(feature = "native-development-hooks"))]
    spotify: connections::PreparedAction,
}
static HOST: OnceLock<Host> = OnceLock::new();
thread_local! {
    static MODEL: RefCell<Binding>=RefCell::new(Binding::default());
    static REPAINT: Cell<Option<Repaint>> = const { Cell::new(None) };
    static OPENED_ON_PRESS: Cell<Option<(u64,std::time::Instant)>> = const { Cell::new(None) };
}

pub(crate) fn requested() -> bool {
    #[cfg(feature = "native-development-hooks")]
    {
        return super::recorder::requested();
    }
    #[cfg(not(feature = "native-development-hooks"))]
    config::active_profile(ID).is_some()
}
pub(crate) fn attached() -> bool {
    HOST.get().is_some()
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Repaint {
    Panel,
    Placement,
}

pub(crate) fn preferences_changed(key: &str) {
    if attached() && REPAINT.get() != Some(Repaint::Placement) {
        REPAINT.set(Some(if key == "location" {
            Repaint::Placement
        } else {
            Repaint::Panel
        }));
    }
}

/// # Safety
/// Called from a verified Workspace or settings render with this frame's
/// Window and App. Settings can repaint without invalidating the title bar.
pub(crate) unsafe fn after_settings_change(window: *mut c_void, app: *mut c_void) {
    if app.is_null() || window.is_null() {
        return;
    }
    match REPAINT.take() {
        None => return,
        Some(Repaint::Placement) => {
            if let Some(host) = HOST.get() {
                // SAFETY: this is the current post-render UI callback. Consume the
                // request before queuing the effect to avoid repeated redraws.
                unsafe { host.refresh.enqueue(app) };
            }
            return;
        }
        Some(Repaint::Panel) => {}
    }
    if unsafe { workspace_route::with_current_render_context(window, app, |_| Ok(())) }.is_ok() {
        unsafe { crate::modal::notify_after_commit(window, app) };
    } else if let Some(owner) =
        unsafe { workspace_route::with_account_workspace(window, app, |owner, _| Some(owner)) }
    {
        crate::modal::notify_owner(window, app, owner);
    }
}
pub(crate) fn notice(checked: bool) -> Option<&'static str> {
    if checked && crate::settings_official::plugin_skipped(ID) {
        return Some(crate::settings_official::SKIPPED_NOTICE);
    }
    (checked && !attached()).then_some("Restart Discord to enable.")
}
pub(crate) fn toolbox_available() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if super::recorder::ready() {
        return true;
    }
    (attached() || cfg!(test)) && config::effective_enable_snapshot().enabled("VencordToolbox")
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    builders: &Gpui,
    store: &official_store::Prepared,
    workspace: WorkspacePrepared,
) -> Result<Prepared, String> {
    input::secondary_button(scan).ok_or("Activity menu input unavailable")?;
    // Resolve independent bindings together. A failed stage reports every
    // incompatible surface while still rejecting the full startup plan.
    let refresh = Refresh::prepare(scan)
        .ok_or_else(|| "Activity location refresh did not validate".to_owned());
    let panel = panel::prepare(scan, builders);
    let title_bar = title_bar::prepare(scan, builders);
    let game = visibility::prepare(scan, store.metadata());
    let connections = connections::prepare(scan, store.metadata())
        .ok_or_else(|| "Connections provider did not validate".to_owned());
    #[cfg(not(feature = "native-development-hooks"))]
    let spotify = connections
        .as_ref()
        .ok()
        .and_then(|reader| connections::PreparedAction::prepare(scan, reader))
        .ok_or_else(|| "Connections activity action did not validate".to_owned());
    let checkmark = context_menu::checkmark::prepare(scan)
        .ok_or_else(|| "Workspace checkbox did not validate".to_owned());
    let failures = [
        refresh.as_ref().err(),
        checkmark.as_ref().err(),
        #[cfg(not(feature = "native-development-hooks"))]
        spotify.as_ref().err(),
        panel.as_ref().err(),
        title_bar.as_ref().err(),
        game.as_ref().err(),
        connections.as_ref().err(),
    ]
    .into_iter()
    .flatten()
    .map(String::as_str)
    .collect::<Vec<_>>();
    if !failures.is_empty() {
        return Err(failures.join(". "));
    }
    let game = game?;
    let connections = connections?;
    Ok(Prepared {
        panel: panel?,
        title_bar: title_bar?,
        host: Host {
            refresh: refresh?,
            workspace,
            checkmark: checkmark?,
            #[cfg(not(feature = "native-development-hooks"))]
            spotify: spotify?,
            game,
            connections,
        },
    })
}
/// Everything attach needs that this plugin does not install itself. Checked before any hook,
/// so a failure can skip the plugin and leave Discord unchanged.
pub(crate) fn prerequisites() -> Result<(), String> {
    let (_, glyphs) = gpui::native_button_metadata().ok_or("Activity button metadata")?;
    if !input::clicks_ready()
        || !input::owned_mouse_down_available()
        || !messages::available()
        || !crate::composer_ui::tooltip_available()
        || !crate::command_runtime::ready()
        || glyphs.chat.controller.is_none()
        || glyphs.chat.wrench.is_none()
        || crate::message_events::current_div_owner().is_none()
    {
        return Err("Activity toggle requires the native Workspace, button and tooltip".into());
    }
    Ok(())
}
pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    prerequisites()?;
    #[cfg(feature = "native-development-hooks")]
    super::recorder::begin()?;
    prepared.panel.attach(image, render_panel_button)?;
    prepared.title_bar.attach(image, render_toolbox_button)?;
    HOST.set(prepared.host)
        .map_err(|_| "Activity toggle already attached".into())
}

unsafe fn snapshot(window: *mut c_void, app: *mut c_void) -> Option<Snapshot> {
    let host = HOST.get()?;
    #[cfg(feature = "native-development-hooks")]
    let mut trace = super::recorder::ReadTrace::default();
    let key = messages::official_window_key(window)?;
    #[cfg(feature = "native-development-hooks")]
    {
        trace.window = true;
    }
    // SAFETY: only called from a verified UI callback. Every host borrow
    // ends before returning owned state. The projection holds no user IDs
    // for any connected account and keeps no host pointers.
    unsafe {
        workspace_route::with_account_workspace(window, app, |workspace, context| {
            #[cfg(feature = "native-development-hooks")]
            {
                trace.workspace = true;
            }
            host.workspace.with_store(context, |arc| {
                #[cfg(feature = "native-development-hooks")]
                {
                    trace.store = true;
                }
                messages::with_account_messages(arc, |account, lease| {
                    #[cfg(feature = "native-development-hooks")]
                    {
                        trace.lease = true;
                    }
                    Some(Snapshot {
                        id: Identity {
                            window: key,
                            workspace,
                            account,
                        },
                        sharing: host.game.read(lease)?,
                        accounts: host.connections.accounts(lease).flatten(),
                    })
                })
            })?
        })
    }
}

unsafe fn read_frame(window: *mut c_void, app: *mut c_void) -> Option<(Frame, Snapshot)> {
    let Some(s) = (unsafe { snapshot(window, app) }) else {
        MODEL.with(|state| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.retire()
            }
        });
        return None;
    };
    #[cfg(feature = "native-development-hooks")]
    let s = {
        let mut s = s;
        super::recorder::substitute(&mut s);
        s
    };
    let profile = config::policy_snapshot().ok()?;
    let host = HostSurfaces {
        game_activity_enabled: requested(),
        toolbox_available: toolbox_available(),
        nameplate_present: false,
    };
    // If a stock action synchronously requests layout, let the post-action
    // notification repaint after its controller borrow has ended.
    let current = MODEL.with(|state| state.try_borrow_mut().ok()?.sync(&s, &profile, host))?;
    Some((current, s))
}

unsafe fn render_panel_button(window: usize, app: usize) -> Option<RawDiv> {
    #[cfg(feature = "native-development-hooks")]
    super::recorder::render_started();
    let (frame, _) = unsafe { read_frame(window as *mut _, app as *mut _) }?;
    let result = unsafe { display::render(frame, Surface::ProfileBar) }?;
    #[cfg(feature = "native-development-hooks")]
    super::recorder::rendered(
        false,
        frame.panel.is_some_and(|p| {
            p.slash == Some(embercord_features::game_activity_toggle::SlashStyle::Legacy)
        }),
    );
    Some(result)
}

unsafe fn render_toolbox_button(window: usize, app: usize) -> Option<RawDiv> {
    if !toolbox_available() || !requested() {
        return None;
    }
    let profile = config::policy_snapshot().ok()?;
    if super::committed_options(&profile).ok()?.location != super::Location::Toolbox {
        return None;
    }
    let (frame, _) = unsafe { read_frame(window as *mut _, app as *mut _) }?;
    let result = unsafe { display::render(frame, Surface::Toolbox) }?;
    #[cfg(feature = "native-development-hooks")]
    super::recorder::rendered(true, false);
    Some(result)
}

pub(super) unsafe fn toolbox_press(
    key: u64,
    window: *mut c_void,
    app: *mut c_void,
    [x, y]: [f32; 2],
) -> bool {
    if !toolbox_available() || !MODEL.with_borrow(|state| state.is_toolbox(key)) {
        return false;
    }
    #[cfg(feature = "native-development-hooks")]
    super::recorder::gesture("toolbox-press");
    let Some((frame, s)) = (unsafe { read_frame(window, app) }) else {
        return false;
    };
    if key != frame.key {
        return false;
    }
    let position = [(x - 190.).max(0.), y + 16.];
    let opened = unsafe { open_toolbox(frame, &s, window, app, position) };
    if opened {
        OPENED_ON_PRESS.set(Some((key, std::time::Instant::now())));
    }
    opened
}

pub(super) unsafe fn activate(key: u64, window: *mut c_void, app: *mut c_void) {
    if crate::modal::has_open_panel() {
        return;
    }
    if OPENED_ON_PRESS.take().is_some_and(|(previous, when)| {
        key == previous && when.elapsed() < std::time::Duration::from_secs(1)
    }) {
        return;
    }
    #[cfg(feature = "native-development-hooks")]
    super::recorder::gesture("button-click");
    let Some((frame, s)) = (unsafe { read_frame(window, app) }) else {
        return;
    };
    if key != frame.key {
        return;
    }
    if frame.toolbox.is_some() {
        // Keyboard activation has no mouse-down event.
        let Some((_, [width, _])) = input::foreground_client_size() else {
            return;
        };
        unsafe { open_toolbox(frame, &s, window, app, [(width - 360.).max(0.), 32.]) };
    } else if frame.panel.is_some() {
        unsafe { commit(key, Surface::ProfileBar, &s, window, app) };
    }
}

unsafe fn open_toolbox(
    frame: Frame,
    s: &Snapshot,
    window: *mut c_void,
    app: *mut c_void,
    position: [f32; 2],
) -> bool {
    let (Some(menu), Some(host)) = (frame.toolbox, HOST.get()) else {
        return false;
    };
    let key = frame.key;
    let action = Contribution::action_static(menu.id, menu.label, move |window, app| {
        unsafe { toggle(key, Surface::Toolbox, window, app) };
    })
    .checkbox(&host.checkmark, menu.checked);
    let menu = context_menu::popup::Menu {
        id: b"embercord-toolbox",
        title: "Embercord Toolbox",
        fill: fill_activity_menu,
    };
    unsafe { show_menu(window, app, s.id.workspace, position, menu, action) }
}

unsafe fn fill_activity_menu(
    out: *mut context_menu::RawMenuVec,
    children: Vec<Contribution>,
) -> bool {
    let filled = unsafe { context_menu::official::workspace_popup_children(out, children) };
    #[cfg(feature = "native-development-hooks")]
    super::recorder::gesture(if filled { "item-built" } else { "item-refused" });
    filled
}

unsafe fn show_menu(
    window: *mut c_void,
    app: *mut c_void,
    workspace: [u32; 2],
    position: [f32; 2],
    menu: context_menu::popup::Menu,
    action: Contribution,
) -> bool {
    #[cfg(feature = "native-development-hooks")]
    super::recorder::gesture("request-popup");
    let opened =
        unsafe { context_menu::popup::open(window, app, workspace, position, menu, vec![action]) };
    if opened {
        #[cfg(feature = "native-development-hooks")]
        super::recorder::gesture("popup-presented");
        crate::modal::notify_owner(window, app, workspace);
    }
    opened
}

unsafe fn toggle(key: u64, from: Surface, window: *mut c_void, app: *mut c_void) {
    let Some((frame, s)) = (unsafe { read_frame(window, app) }) else {
        return;
    };
    if key == frame.key {
        unsafe { commit(key, from, &s, window, app) };
    }
}

unsafe fn commit(key: u64, from: Surface, s: &Snapshot, window: *mut c_void, app: *mut c_void) {
    let Some(request) = MODEL.with_borrow(|state| state.request(key, from)) else {
        return;
    };
    request.apply(s.sharing, |next, done| {
        let result = if unsafe { set_sharing(window, app, s.id, next) } {
            Ok(())
        } else {
            Err(UpdateError::Rejected)
        };
        done(result);
    });
    crate::modal::notify_owner(window, app, s.id.workspace);
}

pub(super) unsafe fn spotify_popup(
    key: u64,
    window: *mut c_void,
    app: *mut c_void,
    [x, y]: [f32; 2],
) -> bool {
    let Some((frame, s)) = (unsafe { read_frame(window, app) }) else {
        return false;
    };
    if frame.key != key {
        return false;
    }
    let Some((menu, view)) = MODEL.with_borrow(|state| state.open_spotify(key)) else {
        return false;
    };
    let popup = context_menu::popup::Menu {
        id: view.menu_id.as_bytes(),
        title: view.label,
        fill: fill_activity_menu,
    };
    let Some(host) = HOST.get() else { return false };
    let action = Contribution::action_static(view.checkbox_id, view.label, move |window, app| {
        let Some((frame, s)) = (unsafe { read_frame(window, app) }) else {
            return;
        };
        if key != frame.key {
            return;
        }
        let result = MODEL.with_borrow(|state| {
            state.spotify(key, &menu, &s, |value| unsafe {
                set_spotify(window, app, s.id, value)
            })
        });
        if result.is_ok() {
            crate::modal::notify_owner(window, app, s.id.workspace);
        }
    })
    .checkbox(&host.checkmark, view.checked);
    unsafe {
        show_menu(
            window,
            app,
            s.id.workspace,
            [(x - 16.).max(0.), (y - 72.).max(0.)],
            popup,
            action,
        )
    }
}

#[cfg(feature = "native-development-hooks")]
unsafe fn set_sharing(_: *mut c_void, _: *mut c_void, id: Identity, value: bool) -> bool {
    super::recorder::set_sharing(id, value)
}
#[cfg(feature = "native-development-hooks")]
unsafe fn set_spotify(
    _: *mut c_void,
    _: *mut c_void,
    id: Identity,
    value: bool,
) -> Result<(), SpotifyError> {
    super::recorder::set_spotify(id, value)
}
#[cfg(not(feature = "native-development-hooks"))]
unsafe fn set_sharing(window: *mut c_void, app: *mut c_void, id: Identity, value: bool) -> bool {
    let Some(host) = HOST.get() else {
        return false;
    };
    if !host.game.write_available() || messages::official_window_key(window) != Some(id.window) {
        return false;
    }
    // SAFETY: this is the synchronous, completed user activation. Validate
    // both the active identity and the input to the transform again on the
    // same retained Store used by the native writer. If another action
    // intervened the stale request is cancelled instead of undoing it.
    unsafe {
        workspace_route::with_account_workspace(window, app, |workspace, context| {
            if id.workspace != workspace {
                return None;
            }
            host.workspace.with_store(context, |arc| {
                let current = messages::with_account_messages(arc, |account, lease| {
                    (account == id.account).then_some(())?;
                    host.game.read(lease)
                })?;
                // No read lease is held during the stock settings update.
                if current == value || messages::official_account(arc)?? != id.account {
                    return None;
                }
                Some(host.game.set(arc, value))
            })?
        })
    }
    .unwrap_or(false)
}
#[cfg(not(feature = "native-development-hooks"))]
unsafe fn set_spotify(
    window: *mut c_void,
    app: *mut c_void,
    id: Identity,
    value: bool,
) -> Result<(), SpotifyError> {
    let host = HOST.get().ok_or(SpotifyError::Unavailable)?;
    // SAFETY: this is an explicit action from a current eligible Spotify
    // popup. The host resolves the unique account again under a fresh lease.
    unsafe {
        host.spotify.submit(
            &host.connections,
            &host.workspace,
            window,
            app,
            id.window,
            id.workspace,
            id.account,
            value,
        )
    }
}


#[cfg(test)]
mod offline_tests {
    use crate::{message_actions::official_store, reference_scan::ReferenceScan};

    /// Every GameActivityToggle startup piece against one immutable signed file.
    /// No native calls or hooks. All failures are reported together.
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn signed_activity_toggle_pieces_prepare_without_running_phoenix() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let builders = phoenix_sigs::desktop::gpui(image).unwrap();
        let scan = ReferenceScan::new(image);
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let seed =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        let reply =
            crate::message_actions::official_locators::locate_scanned(&scan, &menu, &seed)
                .unwrap();
        let store = official_store::prepare_scanned(&scan, &reply).unwrap();
        let mut errors = Vec::new();
        let mut check = |label: &str, ok: bool| {
            if !ok {
                errors.push(label.to_owned());
            }
        };
        check("menu input", crate::input::secondary_button(&scan).is_some());
        check("refresh", crate::app_refresh::Refresh::prepare(&scan).is_some());
        check("workspace popup", crate::context_menu::popup::prepare(&scan).is_some());
        check("checkbox", crate::context_menu::checkmark::prepare(&scan).is_some());
        if let Err(error) = super::panel::prepare(&scan, &builders) {
            errors.push(error);
        }
        if let Err(error) = super::title_bar::prepare(&scan, &builders) {
            errors.push(error);
        }
        if let Err(error) = super::visibility::prepare(&scan, store.metadata()) {
            errors.push(error);
        }
        let connections = super::connections::prepare(&scan, store.metadata());
        if connections.is_none() {
            errors.push("connections provider".into());
        }
        #[cfg(not(feature = "native-development-hooks"))]
        if let Some(reader) = &connections
            && super::connections::PreparedAction::prepare(&scan, reader).is_none()
        {
            errors.push("connections activity action".into());
        }
        assert!(errors.is_empty(), "{}", errors.join(". "));
    }
}
