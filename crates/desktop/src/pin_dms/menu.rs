//! Direct and group-DM menu ownership. The stock menu contains a static label
//! only. Read category names and commit changes on a verified Workspace.
use super::{ID, editor, trial};
use crate::{
    composer_draft::WorkspacePrepared, config, context_menu::Contribution,
    message_actions::official_store::MenuChannel, message_click_runtime, modal,
    native_entities::RawContext, refresh, workspace_route,
};
use embercord_core::Profile;
use std::{
    cell::RefCell,
    ffi::c_void,
    num::NonZeroU64,
    sync::{Arc, OnceLock, Weak},
};

static READER: OnceLock<WorkspacePrepared> = OnceLock::new();

pub(crate) fn register(reader: WorkspacePrepared) {
    let _ = READER.set(reader);
}

pub(crate) fn available() -> bool {
    READER.get().is_some()
        && crate::context_menu::official::conversation::local_available()
        && crate::message_click_runtime::available()
        && modal::available()
}

pub(super) fn window_key(window: *mut c_void) -> Option<u64> {
    message_click_runtime::official_window_key(window)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Binding {
    Live {
        window: u64,
        generation: u64,
    },
    #[cfg(feature = "native-development-hooks")]
    Guarded(crate::message_logger_ui::MenuOwner),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Owner {
    pub(super) workspace: [u32; 2],
    pub(super) account: NonZeroU64,
    binding: Binding,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct MenuRoute {
    pub(super) owner: Owner,
    pub(super) selected: Option<NonZeroU64>,
}

#[cfg(feature = "native-development-hooks")]
impl From<crate::message_logger_ui::MenuRoute> for MenuRoute {
    fn from(route: crate::message_logger_ui::MenuRoute) -> Self {
        Self {
            owner: Owner {
                workspace: route.owner.workspace,
                account: route.owner.account,
                binding: Binding::Guarded(route.owner),
            },
            selected: route.selected,
        }
    }
}

#[cfg(test)]
impl MenuRoute {
    pub(super) fn for_test(selected: Option<NonZeroU64>, generation: u64) -> Self {
        Self {
            owner: Owner {
                workspace: [7, 9],
                account: NonZeroU64::MIN,
                binding: Binding::Live {
                    window: 4,
                    generation,
                },
            },
            selected,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct View {
    workspace: [u32; 2],
    account: NonZeroU64,
    selected: Option<NonZeroU64>,
    window: u64,
}

#[derive(Clone)]
struct Offer {
    route: MenuRoute,
    target: NonZeroU64,
    profile: Weak<Profile>,
}

impl Offer {
    fn current(&self, route: Option<MenuRoute>, window: u64, profile: &Arc<Profile>) -> bool {
        route == Some(self.route)
            && matches!(self.route.owner.binding, Binding::Live {window: owner, ..} if owner == window)
            && self.profile.ptr_eq(&Arc::downgrade(profile))
    }
}

#[derive(Default)]
struct State {
    view: Option<View>,
    generation: u64,
    opening: Option<(Offer, &'static str)>,
    active_target: Option<NonZeroU64>,
}

impl State {
    fn route(&self) -> Option<MenuRoute> {
        let view = self.view?;
        Some(MenuRoute {
            owner: Owner {
                workspace: view.workspace,
                account: view.account,
                binding: Binding::Live {
                    window: view.window,
                    generation: self.generation,
                },
            },
            selected: view.selected,
        })
    }

    fn publish(&mut self, view: Option<View>) {
        if self.view != view {
            self.opening = None;
            self.active_target = None;
            self.view = None;
            if let Some(next) = self.generation.checked_add(1) {
                self.generation = next;
                self.view = view;
            }
        }
    }
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// Category headers belong to the authenticated list, including on Friends
/// and for empty categories. No conversation menu needs to be open.
pub(super) fn workspace_route() -> Option<MenuRoute> {
    STATE.with_borrow(State::route)
}

pub(super) fn workspace_route_for_window(window: *mut c_void) -> Option<MenuRoute> {
    let active = window_key(window)?;
    workspace_route().filter(
        |route| matches!(route.owner.binding, Binding::Live {window: owner, ..} if owner == active),
    )
}

pub(super) fn active_route(target: NonZeroU64) -> Option<MenuRoute> {
    STATE.with_borrow(|state| {
        (state.active_target == Some(target)).then_some(())?;
        state.route()
    })
}

/// The native submenu is lazy. Bind it to the same account, row and
/// publication as the parent. Resolve membership again on delivery.
pub(crate) fn children(target: NonZeroU64) -> Option<impl Fn() -> Vec<Contribution>> {
    let owner = Offer {
        route: workspace_route()?,
        target,
        profile: Arc::downgrade(&config::active_profile(ID)?),
    };
    Some(move || {
        let Some(profile) = config::active_profile(ID) else {
            return Vec::new();
        };
        if workspace_route() != Some(owner.route)
            || !owner.profile.ptr_eq(&Arc::downgrade(&profile))
        {
            return Vec::new();
        }
        let once = std::rc::Rc::new(std::cell::Cell::new(false));
        trial::preview_commands(owner.route, target, &profile)
            .into_iter()
            .map(|command| {
                let offer = owner.clone();
                let once = once.clone();
                let control = command.id;
                let danger = command.danger();
                let label = command.child_label().to_owned();
                let item = Contribution::action(control, label, move |window, _| {
                    if once.replace(true) || modal::has_open_panel() {
                        return;
                    }
                    let (Some(key), Some(current)) =
                        (window_key(window), config::active_profile(ID))
                    else {
                        return;
                    };
                    STATE.with_borrow_mut(|state| {
                        if state.opening.is_none() && offer.current(state.route(), key, &current) {
                            state.opening = Some((offer.clone(), control));
                        }
                    });
                });
                if danger { item.danger() } else { item }
            })
            .collect()
    })
}

#[derive(Clone, Copy)]
enum Source {
    Overlay,
    Input,
    Action(*const c_void, *mut RawContext),
}

/// # Safety
/// All arguments come from this same synchronous native callback. No UI or
/// action state is borrowed while resolving the account and DM membership.
unsafe fn read_view(
    reader: &WorkspacePrepared,
    window: *mut c_void,
    app: *mut c_void,
    target: Option<NonZeroU64>,
    source: Source,
) -> Result<Option<View>, String> {
    let key = window_key(window).ok_or("Private window unavailable")?;
    unsafe {
        let project = |selected: workspace_route::OfficialSelection, context| {
            let account = reader
                .with_store(context, |arc| {
                    message_click_runtime::menu_account(arc, target.map(MenuChannel::Private))
                })
                .flatten();
            Ok(account.map(|account| View {
                workspace: selected.workspace,
                account,
                selected: selected.channel.and_then(NonZeroU64::new),
                window: key,
            }))
        };
        match source {
            Source::Overlay => workspace_route::with_current_render_context(window, app, |cx| {
                project(workspace_route::official_selection(window, app)?, cx)
            }),
            Source::Action(model, cx)
                if workspace_route::is_active_workspace_context(window, cx) =>
            {
                let selection = workspace_route::action_selection(model, cx)
                    .ok_or("Private menu Workspace unavailable")?;
                project(selection, cx)
            }
            // A menu-owned update lends a different model. Resolve the
            // current Workspace the same way as an ordinary input callback.
            Source::Input | Source::Action(..) => {
                workspace_route::with_official_context(window, app, project)
            }
        }
    }
}

/// # Safety
/// Called once after the official Workspace returned its owned render result.
pub(crate) unsafe fn observe(window: *mut c_void, app: *mut c_void) {
    unsafe { reconcile(window, app, Source::Overlay) }
}

/// Drain before the caller notifies GPUI. Otherwise the list has already
/// compared its saved profile by the time the Workspace overlay commits.
pub(super) fn finish_input(window: *mut c_void, app: *mut c_void) {
    if window.is_null() || app.is_null() || !trial::normal_pending() {
        return;
    }
    // SAFETY: only the synchronous header and editor click handlers call here,
    // after releasing their own field and panel borrows.
    unsafe { reconcile(window, app, Source::Input) }
}

/// # Safety
/// The verified PinDMs Action2 callback still holds its typed update lease.
pub(crate) unsafe fn finish_action(model: *const c_void, window: *mut c_void, cx: *mut RawContext) {
    if !STATE.with_borrow(|s| s.opening.is_some()) && !trial::normal_pending() {
        return;
    }
    let Some(route) = workspace_route_for_window(window) else {
        return;
    };
    let app = unsafe { (*cx).app };
    if app.is_null() {
        return;
    }
    unsafe { reconcile(window, app, Source::Action(model, cx)) };
    modal::notify_owner(window, app, route.owner.workspace);
    refresh::redraw();
}

unsafe fn reconcile(window: *mut c_void, app: *mut c_void, source: Source) {
    let Some(reader) = READER.get() else { return };
    if !available() {
        return;
    }
    let profile = config::active_profile(ID);
    let target = STATE.with_borrow(|state| {
        state
            .opening
            .as_ref()
            .map(|(offer, _)| offer.target)
            .or(state.active_target)
    });
    let overlay = matches!(source, Source::Overlay);
    let view = if profile.is_some() {
        match unsafe { read_view(reader, window, app, target, source) } {
            Ok(view) => view,
            // A temporarily unavailable native borrow leaves the request for
            // the verified overlay. A rejected account/target returns Ok(None)
            // and retires it immediately, as does a failed overlay read.
            Err(_) if !overlay => return,
            Err(_) => None,
        }
    } else {
        None
    };
    let (route, opening, changed) = STATE.with_borrow_mut(|state| {
        let changed = state.view != view;
        state.publish(view);
        (state.route(), state.opening.take(), changed)
    });
    if changed {
        // A sidebar pass can precede this Workspace overlay on the first frame.
        // Reconcile exactly once when its verified owner or selection changes.
        refresh::redraw();
    }
    // The Store and Workspace reads ended. An invalid target or view change
    // retires the pending request before the settings writer can be called.
    // A header action may be pending without an active conversation menu.
    let mut committed = trial::observe_normal(route);
    if overlay {
        // The editor's own button still needs its mounted panel to notify
        // the Workspace before closing it on this input dispatch.
        editor::dismiss_stale();
    }
    if let (Some((offer, control)), Some(profile), Some(view)) = (opening, profile, view)
        && !modal::has_open_panel()
        && offer.current(route, view.window, &profile)
    {
        STATE.with_borrow_mut(|state| state.active_target = Some(offer.target));
        let commands = trial::menu_commands(offer.route, offer.target, &profile);
        if let Some(command) = commands.into_iter().find(|c| c.id == control) {
            command.activate(window);
            // Non-editor commands can commit during this verified frame.
            committed |= trial::observe_normal(route);
            refresh::redraw();
        }
    }
    if !modal::has_open_panel()
        && STATE.with_borrow_mut(|state| state.active_target.take().is_some())
    {
        // Retire only a closed conversation menu. A list header remains
        // mounted across Workspace draws without an active menu.
        trial::observe_normal(None);
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    if committed {
        // Invalidate the sidebar's independent cache even if the command
        // completed inside Action2, before the next overlay sees the edit.
        unsafe { super::sidebar::after_edit(app) };
    }
    #[cfg(target_arch = "x86_64")]
    if overlay && (committed || changed) {
        // A new route or profile is visible only after the current list pass.
        // Leave unchanged frames alone, including rejected or cancelled edits.
        unsafe { modal::notify_after_commit(window, app) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_collapse_reindexes_the_same_selected_stock_row_across_restart() {
        use super::super::index::{SlotKind, StockRow};
        use crate::plugin_settings::private_restart;
        use serde_json::json;
        private_restart::isolated(
            "pin_dms::menu::tests::header_collapse_reindexes_the_same_selected_stock_row_across_restart",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    let mut seed = Profile::default();
                    let settings = &mut seed.preference_or_insert(ID, true).settings;
                    settings.insert("pinOrder".into(), json!(1));
                    settings.insert(
                        "userBasedCategoryList".into(),
                        json!({
                            "1":[
                                {"id":"first","name":"Reading","color":1,"channels":["101","102"]},
                                {"id":"next","name":"Work","color":2,"channels":["103"]}
                            ]
                        }),
                    );
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    seed.save(&path).unwrap();
                }
                let row = |id, ordinal, height| StockRow {
                    channel: NonZeroU64::new(id).unwrap(),
                    ordinal,
                    height,
                };
                let stock = [row(103, 4, 43.0), row(102, 5, 45.0), row(101, 6, 47.5)];
                let view = View {
                    workspace: [7, 9],
                    account: NonZeroU64::MIN,
                    selected: Some(stock[1].channel),
                    window: 4,
                };
                STATE.with_borrow_mut(|state| state.publish(Some(view)));
                let route = workspace_route().unwrap();
                let layout = || trial::sidebar_index(route, &stock, 112.0).unwrap();
                let verify = |collapsed: bool| {
                    let index = layout();
                    let slots = index
                        .slots
                        .iter()
                        .filter_map(|s| match s.kind {
                            SlotKind::Channel { stock_ordinal, .. } => Some(stock_ordinal),
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    let next = index
                        .slots
                        .iter()
                        .find(|s| matches!(&s.kind,SlotKind::Category{id,..} if id=="next"))
                        .unwrap();
                    if collapsed {
                        assert_eq!(slots, [5, 4]);
                        assert_eq!(index.selected_top, Some(152.0));
                        assert_eq!(index.navigation, [stock[0].channel]);
                        assert_eq!(next.top, 197.0);
                    } else {
                        assert_eq!(slots, [6, 5, 4]);
                        assert_eq!(index.selected_top, Some(199.5));
                        assert_eq!(next.top, 244.5);
                    }
                };
                verify(restarted);
                let toggle = trial::header(route, "first").unwrap();
                assert!(toggle.set_collapsed(!restarted));
                assert!(!toggle.set_collapsed(!restarted));
                assert!(trial::observe_normal(workspace_route()));
                assert!(!trial::observe_normal(workspace_route()));
                verify(!restarted);
                assert!(toggle.display().is_none());
                let prior = trial::header(route, "first").unwrap();
                STATE.with_borrow_mut(|s| s.publish(None));
                assert!(trial::sidebar_index(route, &stock, 112.0).is_none());
                assert!(!prior.remove_category());
            },
        );
    }

    #[test]
    fn normal_pin_menu_commits_only_after_same_account_and_target_return() {
        use crate::plugin_settings::private_restart;
        use serde_json::json;
        private_restart::isolated(
            "pin_dms::menu::tests::normal_pin_menu_commits_only_after_same_account_and_target_return",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    let mut seed = Profile::default();
                    let pref = seed.preference_or_insert(ID, true);
                    pref.settings.insert(
                        "userBasedCategoryList".into(),
                        json!({
                            "1": [{"id":"a","name":"Reading","color":1,"channels":["101"]}],
                            "2": [{"id":"b","name":"Work","color":2,"channels":["103"]}]
                        }),
                    );
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    seed.save(&path).unwrap();
                }
                let friends = View {
                    workspace: [7, 9],
                    account: NonZeroU64::MIN,
                    selected: None,
                    window: 4,
                };
                let target = NonZeroU64::new(102).unwrap();
                let open = || {
                    let route = STATE.with_borrow_mut(|state| {
                        state.publish(Some(friends));
                        state.active_target = Some(target);
                        state.route().unwrap()
                    });
                    trial::menu_commands(route, target, &config::active_profile(ID).unwrap())
                };
                let deliver = || trial::observe_normal(STATE.with_borrow(State::route));
                let members = |account| {
                    super::super::read_account(
                        &Profile::load_existing(&path).unwrap(),
                        NonZeroU64::new(account).unwrap(),
                    )
                    .unwrap()
                    .remove(0)
                    .channels
                };
                if !restarted {
                    let choices = open();
                    assert_eq!(choices.len(), 2);
                    assert_eq!(choices[0].title, "Add Category");
                    assert_eq!(choices[1].title, "Pin to Reading");
                    assert!(choices[1].current());
                    choices[1].activate(std::ptr::null_mut());
                    assert!(!choices[1].current());
                    assert_eq!(members(1), ["101"]);
                    STATE.with_borrow_mut(|state| {
                        state.publish(Some(View {
                            account: NonZeroU64::new(2).unwrap(),
                            ..friends
                        }))
                    });
                    assert!(!deliver());
                    assert_eq!(members(1), ["101"]);
                    let fresh = open();
                    assert!(!choices[1].current());
                    fresh[1].activate(std::ptr::null_mut());
                    STATE.with_borrow_mut(|state| state.active_target = NonZeroU64::new(103));
                    assert!(!deliver());
                    assert_eq!(members(1), ["101"]);
                    open()[1].activate(std::ptr::null_mut());
                    assert!(deliver());
                    assert!(!deliver());
                }
                assert_eq!(members(1), ["101", "102"]);
                assert_eq!(members(2), ["103"]);
                let pinned = open();
                assert_eq!(pinned.len(), 1);
                assert_eq!(pinned[0].title, "Unpin DM");
                if restarted {
                    pinned[0].activate(std::ptr::null_mut());
                    deliver();
                    assert_eq!(members(1), ["101"]);
                    assert_eq!(members(2), ["103"]);
                }
            },
        );
    }

    #[test]
    fn submenu_uses_owned_category_names_and_keeps_the_foreign_account_out() {
        let mut profile = Profile::default();
        profile.preference_or_insert(ID, true).settings.insert(
            "userBasedCategoryList".into(),
            serde_json::json!({
                "1": [{"id":"a","name":"Reading","color":1,"channels":["101"]},
                      {"id":"b","name":"Pin to Work","color":2,"channels":[]}],
                "2": [{"id":"z","name":"Foreign","color":2,"channels":["102"]}]
            }),
        );
        let route = MenuRoute::for_test(None, 1);
        let saved = Arc::new(profile);
        let preview =
            |target| trial::preview_commands(route, NonZeroU64::new(target).unwrap(), &saved);
        let choices = preview(102);
        assert_eq!(
            choices.iter().map(|c| c.child_label()).collect::<Vec<_>>(),
            ["Add Category", "Reading", "Pin to Work"]
        );
        assert_eq!(choices[1].id, "pin-dms-target-0");
        let choices = preview(101);
        assert_eq!(choices.len(), 1);
        assert!(choices[0].danger());
        assert_eq!(choices[0].child_label(), "Unpin DM");
    }

    #[test]
    fn private_menu_rejects_unknown_guild_and_other_channels() {
        use crate::message_actions::official_store::CachedChannel;
        let target = MenuChannel::Private(NonZeroU64::new(102).unwrap());
        assert!(target.matches(Some(CachedChannel::Cached {
            id: 102,
            guild: None
        })));
        for value in [
            None,
            Some(CachedChannel::NotCached),
            Some(CachedChannel::Cached {
                id: 102,
                guild: Some(12),
            }),
            Some(CachedChannel::Cached {
                id: 101,
                guild: None,
            }),
        ] {
            assert!(!target.matches(value));
        }
    }

    #[test]
    fn private_menu_expires_on_view_loss_account_change_window_or_republication() {
        let original = View {
            workspace: [7, 9],
            account: NonZeroU64::MIN,
            selected: None,
            window: 4,
        };
        let profile = Arc::new(Profile::default());
        let target = NonZeroU64::new(102).unwrap();
        for next in [
            None,
            Some(View {
                window: 5,
                ..original
            }),
            Some(View {
                account: NonZeroU64::new(2).unwrap(),
                ..original
            }),
            Some(View {
                workspace: [7, 10],
                ..original
            }),
            Some(View {
                selected: NonZeroU64::new(101),
                ..original
            }),
        ] {
            let mut state = State::default();
            state.publish(Some(original));
            let offer = Offer {
                route: state.route().unwrap(),
                target,
                profile: Arc::downgrade(&profile),
            };
            state.publish(Some(original));
            assert!(offer.current(state.route(), 4, &profile));
            assert!(!offer.current(state.route(), 5, &profile));
            assert!(!offer.current(state.route(), 4, &Arc::new(Profile::default())));
            state.active_target = Some(target);
            state.publish(next);
            assert!(state.active_target.is_none());
            state.publish(Some(original));
            assert!(!offer.current(state.route(), 4, &profile));
        }
    }
}
