//! Local menu transactions. Fixture entries are limited to the guarded development path.
use super::{
    editor,
    menu::{self, MenuRoute},
};
#[cfg(feature = "native-development-hooks")]
use crate::{command_runtime, message_logger_background, message_logger_ui};
use crate::{context_menu::Contribution, refresh};
use embercord_core::Profile;
use embercord_features::pin_dms::{
    Category, DEFAULT_COLOR, Direction, PinDms, PinOrder, Session, settings,
};
#[cfg(feature = "native-development-hooks")]
use std::sync::{
    LazyLock,
    atomic::{AtomicU32, Ordering},
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    ffi::c_void,
    num::NonZeroU64,
    rc::Rc,
    sync::{Arc, Weak},
};

const CATEGORY: &str = "test-category";
const CHANNEL: &str = "synthetic-dm";

#[cfg(feature = "native-development-hooks")]
static REQUESTED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var_os("EMBERCORD_OFFICIAL_PIN_DMS_TEST_CATEGORY").is_some_and(|value| value == "1")
});
#[cfg(feature = "native-development-hooks")]
static EDITOR: LazyLock<bool> = LazyLock::new(|| {
    std::env::var_os("EMBERCORD_OFFICIAL_PIN_DMS_EDITOR").is_some_and(|value| value == "1")
});
#[cfg(feature = "native-development-hooks")]
static SAVED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var_os("EMBERCORD_OFFICIAL_PIN_DMS_SAVED_CATEGORIES")
        .is_some_and(|value| value == "1")
});
#[cfg(feature = "native-development-hooks")]
static COUNTS: [AtomicU32; 6] = [const { AtomicU32::new(0) }; 6];

thread_local! {
    static TRIAL: RefCell<Trial> = RefCell::new(Trial::default());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Edit {
    Pin,
    Unpin,
    Create,
    Update,
    Up,
    Down,
    SetCollapsed(bool),
    MoveCategory(Direction),
    RemoveCategory,
}

impl Edit {
    fn label(self) -> &'static str {
        match self {
            Self::Pin => "Pin to Test Category",
            Self::Unpin => "Unpin from Test Category",
            Self::Create => "Add Category",
            Self::Update => "Edit Category",
            Self::Up | Self::MoveCategory(Direction::Up) => "Move Up",
            Self::Down | Self::MoveCategory(Direction::Down) => "Move Down",
            Self::SetCollapsed(true) => "Collapse Category",
            Self::SetCollapsed(false) => "Expand Category",
            Self::RemoveCategory => "Delete Category",
        }
    }
}

#[derive(Clone, Copy)]
enum Target {
    // The menu target can differ from the Workspace's selected conversation.
    Conversation(NonZeroU64),
    Category,
}

impl Target {
    fn live_route(self) -> Option<MenuRoute> {
        match self {
            Self::Conversation(channel) => menu::active_route(channel),
            Self::Category => menu::workspace_route(),
        }
    }
}

#[derive(Clone)]
pub(super) struct Request {
    generation: Rc<()>,
    target: Target,
    edit: Edit,
    category: String,
    pub(super) draft: Option<editor::Draft>,
}

struct Active {
    scope: MenuRoute,
    generation: Rc<()>,
    pins: PinDms<String>,
    session: Session,
    // Keep only this account's categories, never a strong reference to a retired profile.
    published: Option<Weak<Profile>>,
}

impl Active {
    fn new(scope: MenuRoute, editor: bool) -> Self {
        let category = Category {
            id: CATEGORY.into(),
            name: "Test Category".into(),
            color: DEFAULT_COLOR,
            channels: Vec::new(),
            collapsed: false,
        };
        let initial = if editor { Vec::new() } else { vec![category] };
        Self::from_categories(scope, initial, None)
    }

    fn from_categories(
        scope: MenuRoute,
        initial: Vec<Category>,
        published: Option<Weak<Profile>>,
    ) -> Self {
        let account = scope.owner.account.to_string();
        let mut pins = PinDms::new(BTreeMap::from([(account.clone(), initial)]));
        let session = pins
            .bind_account(Some(account))
            .expect("verified account exists");
        Self {
            scope,
            generation: Rc::new(()),
            pins,
            session,
            published,
        }
    }

    fn category(&self, id: &str) -> Option<&Category> {
        self.pins
            .categories(&self.session)?
            .iter()
            .find(|category| category.id == id)
    }

    fn matches_profile(&self, profile: &Arc<Profile>) -> bool {
        self.published
            .as_ref()
            .is_some_and(|owner| owner.ptr_eq(&Arc::downgrade(profile)))
    }
}

#[derive(Default)]
struct Trial {
    active: Option<Active>,
    pending: Option<Request>,
    editor: bool,
}

impl Trial {
    /// A menu or header captures the saved categories for this owner. An
    /// unchanged publication shares the generation across repeated layouts.
    fn saved_context(
        &mut self,
        current: MenuRoute,
        profile: &Arc<Profile>,
    ) -> Option<(&Active, PinOrder)> {
        let retained = self
            .active
            .as_ref()
            .is_some_and(|active| active.scope == current && active.matches_profile(profile));
        if !retained {
            // A new menu can see the publication or owner change before Workspace observation.
            self.pending = None;
            self.active = None;
        }
        if self.pending.is_some() {
            return None;
        }
        let order = match profile.plugins.get(super::ID) {
            None => PinOrder::default(),
            Some(pref) => settings::read_options(&pref.settings).ok()?.pin_order,
        };
        if !retained {
            let categories = super::read_account(profile, current.owner.account).ok()?;
            self.editor = true;
            self.active = Some(Active::from_categories(
                current,
                categories,
                Some(Arc::downgrade(profile)),
            ));
        }
        Some((self.active.as_ref()?, order))
    }

    fn saved_commands(
        &mut self,
        current: MenuRoute,
        target: NonZeroU64,
        profile: &Arc<Profile>,
    ) -> Vec<Command> {
        let Some((_, order)) = self.saved_context(current, profile) else {
            return Vec::new();
        };
        self.commands_for(current, target, order)
    }

    fn saved_header(
        &mut self,
        current: MenuRoute,
        id: &str,
        profile: &Arc<Profile>,
    ) -> Option<Header> {
        let (active, _) = self.saved_context(current, profile)?;
        active.category(id)?;
        Some(Header {
            generation: active.generation.clone(),
            category: id.to_owned(),
        })
    }

    /// Detach the edited copy before calling the native settings owner. A
    /// rejected save or a concurrent change must never appear in the next menu.
    fn take_saved_edit(
        &mut self,
        current: Option<MenuRoute>,
        profile: Option<&Arc<Profile>>,
    ) -> Option<(Edit, Active)> {
        let valid = self.active.as_ref().is_some_and(|active| {
            Some(active.scope) == current
                && profile.is_some_and(|value| active.matches_profile(value))
        });
        if !valid {
            self.pending = None;
            self.active = None;
            return None;
        }
        self.pending.as_ref()?;
        let order = profile?
            .plugins
            .get(super::ID)
            .and_then(|pref| settings::read_options(&pref.settings).ok())
            .map(|options| options.pin_order);
        let edit = self.observe_with_order(current, order);
        let active = self.active.take()?;
        Some((edit?, active))
    }

    #[cfg(test)]
    fn offer(&self, current: MenuRoute) -> Option<Request> {
        self.offer_for(current, current.selected?)
    }

    fn offer_for(&self, current: MenuRoute, target: NonZeroU64) -> Option<Request> {
        let active = self
            .active
            .as_ref()
            .filter(|active| active.scope == current)?;
        let categories = active.pins.categories(&active.session)?;
        if self.editor {
            let channel = target.to_string();
            let selected = categories
                .iter()
                .find(|category| category.channels.contains(&channel));
            let (edit, name, color) = match selected {
                Some(category) => (Edit::Update, category.name.clone(), category.color),
                None => (
                    Edit::Create,
                    active.pins.next_category_name(&active.session)?,
                    DEFAULT_COLOR,
                ),
            };
            return Some(Request {
                target: Target::Conversation(target),
                generation: active.generation.clone(),
                edit,
                category: selected
                    .map(|category| category.id.clone())
                    .unwrap_or_default(),
                draft: Some(editor::Draft::new(selected.is_some(), name, color)),
            });
        }
        if Some(target) != current.selected {
            return None;
        }
        let category = categories.first()?;
        let edit = if category.channels.iter().any(|channel| channel == CHANNEL) {
            Edit::Unpin
        } else {
            Edit::Pin
        };
        Some(Request {
            target: Target::Conversation(target),
            generation: active.generation.clone(),
            edit,
            category: category.id.clone(),
            draft: None,
        })
    }

    #[cfg(test)]
    fn commands(&self, current: MenuRoute, order: PinOrder) -> Vec<Command> {
        self.commands_for(current, current.selected.unwrap(), order)
    }

    fn commands_for(
        &self,
        current: MenuRoute,
        target: NonZeroU64,
        order: PinOrder,
    ) -> Vec<Command> {
        let Some(primary) = self.offer_for(current, target) else {
            return Vec::new();
        };
        let mut result = Vec::new();
        if !self.editor {
            result.push(Command::new(
                "embercord-pin-dms-test",
                primary.edit.label(),
                primary,
            ));
            return result;
        }
        let Some(active) = self.active.as_ref() else {
            return result;
        };
        let Some(categories) = active.pins.categories(&active.session) else {
            return result;
        };
        let action = |edit, category: &str| Request {
            target: Target::Conversation(target),
            generation: active.generation.clone(),
            edit,
            category: category.to_owned(),
            draft: None,
        };
        if primary.edit == Edit::Create {
            result.push(Command::new(
                "pin-dms-create",
                primary.edit.label(),
                primary,
            ));
            for (position, category) in categories.iter().enumerate() {
                // Only ordinal control keys are interned. Names and UUIDs remain owned.
                let id = crate::gpui::intern_str(&format!("pin-dms-target-{position}"));
                result.push(Command::new(
                    id,
                    format!("Pin to {}", category.name),
                    action(Edit::Pin, &category.id),
                ));
            }
        } else {
            let category = &primary.category;
            result.push(Command::new(
                "pin-dms-unpin",
                "Unpin DM",
                action(Edit::Unpin, category),
            ));
            let channel = target.to_string();
            for (id, edit, direction) in [
                ("pin-dms-up", Edit::Up, Direction::Up),
                ("pin-dms-down", Edit::Down, Direction::Down),
            ] {
                if active
                    .pins
                    .can_move_channel(&active.session, &channel, order, direction)
                {
                    result.push(Command::new(id, edit.label(), action(edit, category)));
                }
            }
            // Until the stock private-list header is owned, keep its editor testable here.
            result.push(Command::new("pin-dms-edit", primary.edit.label(), primary));
        }
        result
    }

    fn enqueue(&mut self, current: MenuRoute, request: &Request) -> bool {
        if self.pending.is_some()
            || !self.active.as_ref().is_some_and(|active| {
                active.scope == current && Rc::ptr_eq(&active.generation, &request.generation)
            })
        {
            return false;
        }
        self.pending = Some(request.clone());
        true
    }

    #[cfg(test)]
    fn observe(&mut self, current: Option<MenuRoute>) -> Option<Edit> {
        self.observe_with_order(current, None)
    }

    fn observe_with_order(
        &mut self,
        current: Option<MenuRoute>,
        order: Option<PinOrder>,
    ) -> Option<Edit> {
        if self.active.as_ref().map(|active| active.scope) != current {
            self.pending = None;
            if self.editor
                && let Some(scope) = current
                && let Some(active) = &mut self.active
                && scope.owner == active.scope.owner
            {
                active.scope = scope;
                active.generation = Rc::new(());
                return None;
            }
            self.active = current.map(|scope| Active::new(scope, self.editor));
            return None;
        }
        let request = self.pending.take()?;
        let active = self.active.as_mut()?;
        if !Rc::ptr_eq(&active.generation, &request.generation) {
            return None;
        }
        let channel = || match request.target {
            Target::Conversation(target) if self.editor => Some(target.to_string()),
            Target::Conversation(_) => Some(CHANNEL.into()),
            Target::Category => None,
        };
        // Enqueue and observe occur on the same thread. A change of route clears the request above.
        let changed = match request.edit {
            Edit::Pin => active
                .pins
                .pin(&active.session, &request.category, channel()?),
            Edit::Unpin => active.pins.unpin(&active.session, &channel()?),
            Edit::Up | Edit::Down => {
                let direction = if request.edit == Edit::Up {
                    Direction::Up
                } else {
                    Direction::Down
                };
                active
                    .pins
                    .move_channel(&active.session, &channel()?, order?, direction)
            }
            Edit::Create | Edit::Update => {
                let draft = request.draft?;
                let color = draft.valid_color()?;
                if request.edit == Edit::Create {
                    active.pins.create_category(
                        &active.session,
                        crate::notification_identity::fresh_uuid_v4()?,
                        draft.name,
                        color,
                        channel()?,
                    )
                } else {
                    active
                        .pins
                        .edit_category(&active.session, &request.category, draft.name, color)
                }
            }
            Edit::SetCollapsed(collapsed) => {
                active
                    .pins
                    .set_collapsed(&active.session, &request.category, collapsed)
            }
            Edit::MoveCategory(direction) => {
                active
                    .pins
                    .move_category(&active.session, &request.category, direction)
            }
            Edit::RemoveCategory => active
                .pins
                .remove_category(&active.session, &request.category),
        };
        if !changed {
            return None;
        }
        active.generation = Rc::new(());
        Some(request.edit)
    }
}

#[cfg(feature = "native-development-hooks")]
fn guard_ready() -> bool {
    requested() && command_runtime::ready() && command_runtime::no_send_guard_status().0
}

#[cfg(feature = "native-development-hooks")]
fn requested() -> bool {
    match (*REQUESTED, *SAVED) {
        (true, false) => true,
        (false, true) => *EDITOR,
        _ => false,
    }
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn editor_requested() -> bool {
    requested() && *EDITOR
}

fn checked_route(generation: &Rc<()>, target: Target) -> Option<MenuRoute> {
    let active = TRIAL.with_borrow(|trial| {
        let active = trial.active.as_ref()?;
        (trial.pending.is_none() && Rc::ptr_eq(&active.generation, generation))
            .then_some((active.scope, active.published.clone()))
    })?;
    let (scope, published) = active;
    #[cfg(feature = "native-development-hooks")]
    if requested() {
        if matches!(target, Target::Category)
            || !guard_ready()
            || message_logger_ui::conversation_route().map(Into::into) != Some(scope)
        {
            return None;
        }
        if !*SAVED {
            return published.is_none().then_some(scope);
        }
        return same_profile(scope, published);
    }
    if target.live_route() != Some(scope) {
        return None;
    }
    same_profile(scope, published)
}

fn same_profile(scope: MenuRoute, published: Option<Weak<Profile>>) -> Option<MenuRoute> {
    let profile = crate::config::active_profile(super::ID)?;
    published?
        .ptr_eq(&Arc::downgrade(&profile))
        .then_some(scope)
}

pub(super) fn current(request: &Request) -> bool {
    checked_route(&request.generation, request.target).is_some()
}

pub(super) fn submit(request: &Request) -> bool {
    if let Some(scope) = checked_route(&request.generation, request.target)
        && TRIAL.with_borrow_mut(|trial| trial.enqueue(scope, request))
    {
        refresh::redraw();
        return true;
    }
    false
}

#[derive(Clone)]
pub(crate) struct Header {
    generation: Rc<()>,
    category: String,
}

pub(crate) struct HeaderDisplay {
    pub(crate) name: String,
    pub(crate) color: u32,
    pub(crate) collapsed: bool,
}

/// Build the list and its header actions from a single committed profile.
/// No borrow of the host or the writer may span a row builder callback.
pub(super) fn sidebar_index(
    current: MenuRoute,
    stock: &[super::index::StockRow],
    shortcut_extent: f32,
) -> Option<super::index::Index> {
    #[cfg(feature = "native-development-hooks")]
    if requested() {
        return None;
    }
    if menu::workspace_route() != Some(current) {
        return None;
    }
    let profile = crate::config::active_profile(super::ID)?;
    let options = settings::read_options(&profile.plugins.get(super::ID)?.settings).ok()?;
    TRIAL.with_borrow_mut(|trial| {
        let (active, _) = trial.saved_context(current, &profile)?;
        if active.pins.categories(&active.session)?.is_empty() && !options.can_collapse_dm_section {
            return None;
        }
        super::index::build(
            &active.pins,
            &active.session,
            options,
            stock,
            shortcut_extent,
            current.selected,
        )
    })
}

/// Capture the category on the current authenticated Workspace frame.
pub(crate) fn header(current: MenuRoute, category_id: &str) -> Option<Header> {
    #[cfg(feature = "native-development-hooks")]
    if requested() {
        return None;
    }
    if menu::workspace_route() != Some(current) {
        return None;
    }
    let profile = crate::config::active_profile(super::ID)?;
    TRIAL.with_borrow_mut(|trial| trial.saved_header(current, category_id, &profile))
}

impl Header {
    fn request(&self, edit: Edit, draft: Option<editor::Draft>) -> Request {
        Request {
            generation: self.generation.clone(),
            target: Target::Category,
            edit,
            category: self.category.clone(),
            draft,
        }
    }

    fn edit_request(&self, category: &Category) -> Request {
        self.request(
            Edit::Update,
            Some(editor::Draft::new(
                true,
                category.name.clone(),
                category.color,
            )),
        )
    }

    fn inspect<T>(&self, inspect: impl FnOnce(&Active, &Category) -> T) -> Option<T> {
        let scope = checked_route(&self.generation, Target::Category)?;
        TRIAL.with_borrow(|trial| {
            let active = trial.active.as_ref().filter(|active| {
                active.scope == scope && Rc::ptr_eq(&active.generation, &self.generation)
            })?;
            let category = active.category(&self.category)?;
            Some(inspect(active, category))
        })
    }

    pub(crate) fn display(&self) -> Option<HeaderDisplay> {
        self.inspect(|_, category| HeaderDisplay {
            name: category.name.clone(),
            color: category.color,
            collapsed: category.collapsed,
        })
    }

    pub(crate) fn can_move(&self, direction: Direction) -> bool {
        self.inspect(|active, category| {
            active
                .pins
                .can_move_category(&active.session, &category.id, direction)
        })
        .unwrap_or(false)
    }

    /// Return whether the edit was queued for the next verified Workspace frame.
    pub(crate) fn set_collapsed(&self, collapsed: bool) -> bool {
        self.inspect(|_, category| category.collapsed != collapsed) == Some(true)
            && submit(&self.request(Edit::SetCollapsed(collapsed), None))
    }

    pub(crate) fn move_category(&self, direction: Direction) -> bool {
        self.can_move(direction) && submit(&self.request(Edit::MoveCategory(direction), None))
    }

    pub(crate) fn remove_category(&self) -> bool {
        submit(&self.request(Edit::RemoveCategory, None))
    }

    pub(super) fn commands(&self, current: MenuRoute) -> Vec<Command> {
        self.inspect(|active, category| {
            if active.scope == current {
                self.commands_for(active, category)
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default()
    }

    fn commands_for(&self, active: &Active, category: &Category) -> Vec<Command> {
        let mut commands = vec![Command::new(
            "pin-dms-category-edit",
            Edit::Update.label(),
            self.edit_request(category),
        )];
        for (id, direction) in [
            ("pin-dms-category-up", Direction::Up),
            ("pin-dms-category-down", Direction::Down),
        ] {
            if active
                .pins
                .can_move_category(&active.session, &category.id, direction)
            {
                let edit = Edit::MoveCategory(direction);
                commands.push(Command::new(id, edit.label(), self.request(edit, None)));
            }
        }
        let edit = Edit::RemoveCategory;
        commands.push(Command::new(
            "pin-dms-category-delete",
            edit.label(),
            self.request(edit, None),
        ));
        commands
    }

    /// # Safety
    /// The callback lends its live Window on the native UI thread.
    pub(crate) unsafe fn edit(&self, window: *mut c_void) {
        let Some((scope, request)) =
            self.inspect(|active, category| (active.scope, self.edit_request(category)))
        else {
            return;
        };
        if menu::workspace_route_for_window(window) == Some(scope) {
            editor::open(window, request);
        }
    }
}

#[derive(Clone)]
pub(super) struct Command {
    pub(super) id: &'static str,
    pub(super) title: String,
    request: Request,
}

impl Command {
    fn new(id: &'static str, title: impl Into<String>, request: Request) -> Self {
        Self {
            id,
            title: title.into(),
            request,
        }
    }

    pub(super) fn current(&self) -> bool {
        current(&self.request)
    }

    pub(super) fn child_label(&self) -> &str {
        if self.request.edit == Edit::Pin {
            self.title.strip_prefix("Pin to ").unwrap_or(&self.title)
        } else {
            &self.title
        }
    }

    pub(super) fn danger(&self) -> bool {
        matches!(self.request.edit, Edit::Unpin | Edit::RemoveCategory)
    }

    pub(super) fn requires_danger_style(&self) -> bool {
        self.request.edit == Edit::RemoveCategory
    }

    pub(super) fn activate(&self, window: *mut std::ffi::c_void) {
        if self.request.draft.is_some() {
            editor::open(window, self.request.clone());
        } else {
            submit(&self.request);
        }
    }

    #[cfg(feature = "native-development-hooks")]
    fn into_contribution(self) -> Contribution {
        let Self { id, title, request } = self;
        let danger = request.edit == Edit::Unpin && *EDITOR;
        let action = Contribution::action(id, title, move |window, _| {
            if request.draft.is_some() {
                editor::open(window, request.clone());
            } else {
                submit(&request);
            }
        });
        if danger { action.danger() } else { action }
    }
}

#[cfg(feature = "native-development-hooks")]
fn pin_order() -> Option<PinOrder> {
    let preference = crate::gpui::plugin_preference(super::ID);
    settings::read_options(&preference.settings)
        .ok()
        .map(|options| options.pin_order)
}

/// The caller proved the private conversation kind and insertion point.
/// The active Workspace proves the owner. The right-clicked target supplies membership.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn offers(target: NonZeroU64) -> Vec<Contribution> {
    if !guard_ready() {
        return Vec::new();
    }
    let Some(current) = message_logger_ui::conversation_route().map(MenuRoute::from) else {
        return Vec::new();
    };
    let commands = if *SAVED {
        let Some(profile) = crate::config::active_profile(super::ID) else {
            return Vec::new();
        };
        TRIAL.with_borrow_mut(|trial| trial.saved_commands(current, target, &profile))
    } else {
        let order = pin_order().unwrap_or_default();
        TRIAL.with_borrow(|trial| trial.commands_for(current, target, order))
    };
    commands
        .into_iter()
        .map(Command::into_contribution)
        .collect()
}

/// Inspect choices without retiring the current list or a pending editor.
/// Delivery re-creates the same command after validating membership.
pub(super) fn preview_commands(
    current: MenuRoute,
    target: NonZeroU64,
    profile: &Arc<Profile>,
) -> Vec<Command> {
    let mut commands = Trial::default().saved_commands(current, target, profile);
    commands.retain(|c| c.request.edit != Edit::Update);
    commands
}

pub(super) fn header_contributions(header: &Header) -> Vec<Contribution> {
    let Some(route) = menu::workspace_route() else {
        return Vec::new();
    };
    header
        .commands(route)
        .into_iter()
        .map(|command| {
            let danger = command.danger();
            let item =
                Contribution::action(command.id, command.title.clone(), move |window, app| {
                    if menu::workspace_route_for_window(window) == Some(route) && command.current()
                    {
                        command.activate(window);
                        if command.request.draft.is_some() {
                            crate::modal::notify_owner(window, app, route.owner.workspace);
                        }
                    }
                });
            if danger { item.danger() } else { item }
        })
        .collect()
}

/// Only a real header offers the category editor in the normal client.
pub(super) fn menu_commands(
    current: MenuRoute,
    target: NonZeroU64,
    profile: &Arc<Profile>,
) -> Vec<Command> {
    TRIAL.with_borrow_mut(|trial| {
        *trial = Trial::default();
        let mut commands = trial.saved_commands(current, target, profile);
        commands.retain(|command| command.request.edit != Edit::Update);
        commands
    })
}

pub(super) fn normal_pending() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if requested() {
        return false;
    }
    TRIAL.with_borrow(|trial| trial.pending.is_some())
}

pub(super) fn observe_normal(current: Option<MenuRoute>) -> bool {
    let pending = TRIAL.with_borrow(|trial| trial.pending.as_ref().map(|request| request.target));
    let current =
        current.filter(|scope| pending.is_none_or(|target| target.live_route() == Some(*scope)));
    let committed = observe_saved(current).is_some();
    if committed || matches!(pending, Some(Target::Category)) {
        refresh::redraw();
    }
    committed
}

fn observe_saved(current: Option<MenuRoute>) -> Option<Edit> {
    if !TRIAL.with_borrow(|trial| trial.active.is_some()) {
        return None;
    }
    let profile = crate::config::active_profile(super::ID);
    let (edit, active) =
        TRIAL.with_borrow_mut(|trial| trial.take_saved_edit(current, profile.as_ref()))?;
    let profile = profile?;
    let before = super::read_account(&profile, active.scope.owner.account).ok()?;
    crate::gpui::save_pin_categories(&profile, &active.pins, &active.session, &before)
        .then_some(edit)
}

/// Call after the Workspace publishes its fresh scope, including an absent route.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn observe(current: Option<MenuRoute>) {
    if !requested() {
        return;
    }
    let current = current.filter(|current| {
        guard_ready() && message_logger_ui::conversation_route().map(Into::into) == Some(*current)
    });
    let result = if *SAVED {
        observe_saved(current)
    } else {
        // Read options only on menu open or a pending move, never for ordinary frames.
        let moving = TRIAL.with_borrow(|trial| {
            trial
                .pending
                .as_ref()
                .is_some_and(|request| matches!(request.edit, Edit::Up | Edit::Down))
        });
        let order = if moving { pin_order() } else { None };
        TRIAL.with_borrow_mut(|trial| {
            trial.editor = *EDITOR;
            trial.observe_with_order(current, order)
        })
    };
    if *EDITOR {
        editor::dismiss_stale();
    }
    let Some(edit) = result else {
        return;
    };
    let slot = match edit {
        Edit::Pin => 0,
        Edit::Unpin => 1,
        Edit::Create => 2,
        Edit::Update => 3,
        Edit::Up => 4,
        Edit::Down => 5,
        Edit::SetCollapsed(_) | Edit::MoveCategory(_) | Edit::RemoveCategory => return,
    };
    let _ = COUNTS[slot].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
        count.checked_add(1)
    });
    message_logger_background::receipt_changed();
    refresh::redraw();
}

/// Pins, unpins, creations, edits, moves up and moves down. No field content.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn receipt() -> [u32; 6] {
    COUNTS.each_ref().map(|count| count.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(channel: u64, generation: u64) -> MenuRoute {
        MenuRoute::for_test(NonZeroU64::new(channel), generation)
    }

    fn titles(trial: &Trial, scope: MenuRoute, order: PinOrder) -> Vec<String> {
        trial
            .commands(scope, order)
            .into_iter()
            .map(|command| command.title)
            .collect()
    }

    #[test]
    fn saved_menu_publishes_only_after_the_settings_writer_and_survives_restart() {
        use crate::plugin_settings::private_restart;
        use serde_json::json;
        private_restart::isolated(
            "pin_dms::trial::tests::saved_menu_publishes_only_after_the_settings_writer_and_survives_restart",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                let id = super::super::ID;
                if !restarted {
                    let mut seed = Profile::default();
                    let pref = seed.preference_or_insert(id, true);
                    pref.settings.insert("pinOrder".into(), json!(1));
                    pref.settings.insert(
                        "userBasedCategoryList".into(),
                        json!({
                            "1": [{"id":"cat-a","name":"Chats","color":10,"channels":["101"]}],
                            "2": [{"id":"cat-b","name":"Other","color":20,"channels":["103"]}]
                        }),
                    );
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    seed.save(&path).unwrap();
                }
                let selected = scope(101, 3);
                let target = scope(102, 3).selected.unwrap();
                let menu = || {
                    let profile = crate::config::active_profile(id).unwrap();
                    TRIAL.with_borrow_mut(|trial| trial.saved_commands(selected, target, &profile))
                };
                let apply = |action: Command| {
                    assert!(
                        TRIAL.with_borrow_mut(|trial| trial.enqueue(selected, &action.request))
                    );
                    observe_saved(Some(selected))
                };
                if !restarted {
                    let mut actions = menu();
                    assert_eq!(actions[1].title, "Pin to Chats");
                    assert!(matches!(apply(actions.remove(1)), Some(Edit::Pin)));

                    let stale_move = menu().remove(1);
                    assert_eq!(stale_move.title, "Move Up");
                    assert!(
                        TRIAL.with_borrow_mut(|trial| trial.enqueue(selected, &stale_move.request))
                    );
                    assert!(menu().is_empty());
                    assert!(crate::gpui::set_plugin_setting(id, "pinOrder", json!(0)));
                    // Reopen before Workspace observation delivers the previously queued move.
                    let recent_actions = menu();
                    assert_eq!(
                        recent_actions
                            .iter()
                            .map(|action| action.title.as_str())
                            .collect::<Vec<_>>(),
                        ["Unpin DM", "Edit Category"]
                    );
                    assert!(
                        !TRIAL
                            .with_borrow_mut(|trial| trial.enqueue(selected, &stale_move.request))
                    );
                    assert!(observe_saved(Some(selected)).is_none());
                    let unchanged = Profile::load_existing(&path).unwrap();
                    assert_eq!(unchanged.plugins[id].settings["pinOrder"], json!(0));
                    assert_eq!(
                        unchanged.plugins[id].settings["userBasedCategoryList"]["1"][0]["channels"],
                        json!(["101", "102"])
                    );

                    assert!(crate::gpui::set_plugin_setting(id, "pinOrder", json!(1)));
                    assert_eq!(menu()[1].title, "Move Up");
                    assert!(matches!(apply(menu().remove(1)), Some(Edit::Up)));
                }
                let actions = menu();
                assert_eq!(actions[0].title, "Unpin DM");
                assert_eq!(actions[1].title, "Move Down");
                let committed = crate::config::active_profile(id).unwrap();
                assert_eq!(Profile::load_existing(&path).unwrap(), *committed);
                let lists = &committed.plugins[id].settings["userBasedCategoryList"];
                assert_eq!(lists["1"][0]["channels"], json!(["102", "101"]));
                assert_eq!(lists["2"][0]["channels"], json!(["103"]));
                if restarted {
                    assert!(matches!(apply(menu().remove(0)), Some(Edit::Unpin)));
                    assert_eq!(menu()[1].title, "Pin to Chats");
                }
            },
        );
    }

    #[test]
    fn header_choices_order_available_moves_and_refuse_retired_actions() {
        let initial = MenuRoute::for_test(None, 1);
        let rebound = MenuRoute::for_test(None, 2);
        let profile = Arc::new(Profile::default());
        let category = |id: &str| Category {
            id: id.into(),
            name: id.into(),
            color: DEFAULT_COLOR,
            channels: Vec::new(),
            collapsed: false,
        };
        let active = |scope| {
            Active::from_categories(
                scope,
                vec![category("first"), category("last")],
                Some(Arc::downgrade(&profile)),
            )
        };
        let mut trial = Trial {
            active: Some(active(initial)),
            editor: true,
            ..Trial::default()
        };
        let mut old = Vec::new();
        for (id, expected_move) in [("first", "Move Down"), ("last", "Move Up")] {
            let header = trial.saved_header(initial, id, &profile).unwrap();
            let active = trial.active.as_ref().unwrap();
            let commands = header.commands_for(active, active.category(id).unwrap());
            assert_eq!(
                commands
                    .iter()
                    .map(|command| command.title.as_str())
                    .collect::<Vec<_>>(),
                ["Edit Category", expected_move, "Delete Category"]
            );
            assert!(commands[0].request.draft.is_some());
            assert!(!commands[1].danger());
            assert!(commands[2].requires_danger_style() && commands[2].danger());
            old.extend(commands);
        }
        assert!(trial.enqueue(initial, &old[1].request));
        assert!(
            trial
                .take_saved_edit(Some(rebound), Some(&profile))
                .is_none()
        );
        trial.active = Some(active(rebound));
        assert!(
            old.iter()
                .all(|command| !trial.enqueue(rebound, &command.request))
        );
    }

    #[test]
    fn saved_header_actions_use_the_workspace_and_retire_stale_categories() {
        use crate::plugin_settings::private_restart;
        use serde_json::json;

        private_restart::isolated(
            "pin_dms::trial::tests::saved_header_actions_use_the_workspace_and_retire_stale_categories",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                let id = super::super::ID;
                if !restarted {
                    let mut seed = Profile::default();
                    let settings = &mut seed.preference_or_insert(id, true).settings;
                    settings.insert("pinOrder".into(), json!(1));
                    settings.insert(
                        "userBasedCategoryList".into(),
                        json!({
                            "1": [
                                {"id":"cat-a","name":"Empty","color":10,"channels":[]},
                                {"id":"cat-b","name":"Chats","color":20,"channels":["101"]}
                            ],
                            "2": [{"id":"cat-a","name":"Other","color":30,"channels":[]}]
                        }),
                    );
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    seed.save(&path).unwrap();
                }

                let route = MenuRoute::for_test(None, 3);
                let mut other = route;
                other.owner.account = NonZeroU64::new(2).unwrap();
                let capture = |category| {
                    let profile = crate::config::active_profile(id).unwrap();
                    TRIAL.with_borrow_mut(|trial| trial.saved_header(route, category, &profile))
                };
                let enqueue = |header: &Header, edit| {
                    TRIAL.with_borrow_mut(|trial| trial.enqueue(route, &header.request(edit, None)))
                };
                let categories = |account| {
                    let disk = Profile::load_existing(&path).unwrap();
                    super::super::read_account(&disk, account).unwrap()
                };
                let saved = categories(route.owner.account);
                assert!(saved[0].channels.is_empty());
                assert_eq!(saved[0].collapsed, restarted);
                let original = capture("cat-a").unwrap();
                assert!(capture("missing").is_none());
                if !restarted {
                    assert!(enqueue(&original, Edit::SetCollapsed(true)));
                    assert!(!categories(route.owner.account)[0].collapsed);
                    assert!(matches!(
                        observe_saved(Some(route)),
                        Some(Edit::SetCollapsed(true))
                    ));
                    assert!(categories(route.owner.account)[0].collapsed);
                    assert!(!enqueue(&original, Edit::SetCollapsed(false)));
                    return;
                }

                assert!(enqueue(&original, Edit::SetCollapsed(false)));
                let before_account_change = std::fs::read(&path).unwrap();
                assert!(observe_saved(Some(other)).is_none());
                assert_eq!(std::fs::read(&path).unwrap(), before_account_change);
                assert!(!enqueue(&original, Edit::RemoveCategory));

                let before_setting = capture("cat-a").unwrap();
                assert!(enqueue(&before_setting, Edit::SetCollapsed(false)));
                assert!(crate::gpui::set_plugin_setting(id, "pinOrder", json!(0)));
                let after_setting = std::fs::read(&path).unwrap();
                assert!(observe_saved(Some(route)).is_none());
                assert_eq!(std::fs::read(&path).unwrap(), after_setting);
                let before_move = capture("cat-a").unwrap();
                assert!(!enqueue(&before_setting, Edit::RemoveCategory));
                assert!(enqueue(&before_move, Edit::MoveCategory(Direction::Down)));
                assert!(matches!(
                    observe_saved(Some(route)),
                    Some(Edit::MoveCategory(Direction::Down))
                ));

                let moved = categories(route.owner.account);
                assert_eq!(moved[0].id, "cat-b");
                assert_eq!(moved[0].channels, ["101"]);
                assert_eq!(moved[1].id, "cat-a");
                assert!(moved[1].collapsed);
                let edit = capture("cat-a").unwrap().request(
                    Edit::Update,
                    Some(editor::Draft::new(true, "Renamed".into(), 15)),
                );
                assert!(TRIAL.with_borrow_mut(|trial| trial.enqueue(route, &edit)));
                assert!(matches!(observe_saved(Some(route)), Some(Edit::Update)));
                let renamed = categories(route.owner.account);
                assert_eq!(
                    (renamed[1].name.as_str(), renamed[1].color),
                    ("Renamed", 15)
                );
                assert!(renamed[1].collapsed && renamed[1].channels.is_empty());

                let before_removal = capture("cat-a").unwrap();
                assert!(enqueue(&before_removal, Edit::RemoveCategory));
                assert!(matches!(
                    observe_saved(Some(route)),
                    Some(Edit::RemoveCategory)
                ));
                assert!(capture("cat-a").is_none());
                let after_removal = std::fs::read(&path).unwrap();
                assert!(!enqueue(&before_removal, Edit::SetCollapsed(false)));
                assert!(observe_saved(Some(route)).is_none());
                assert_eq!(std::fs::read(&path).unwrap(), after_removal);
                assert_eq!(categories(route.owner.account)[0].channels, ["101"]);
                assert_eq!(categories(other.owner.account)[0].name, "Other");
            },
        );
    }

    #[test]
    fn saved_menu_reloads_unselected_membership_order_and_rejects_stale_publications() {
        use embercord_core::backups::commit_preference_change;
        use serde_json::json;
        let fixture = super::super::tests::Fixture::new();
        let path = fixture.profile_path();
        let mut profile = Profile::default();
        let pref = profile.preference_or_insert(super::super::ID, true);
        pref.settings.insert("pinOrder".into(), json!(1));
        pref.settings.insert(
            "userBasedCategoryList".into(),
            json!({
                "1": [{"id":"cat-a", "name":"Chats", "color":10, "channels":["101"]}],
                "2": [{"id":"cat-a", "name":"Other", "color":20, "channels":["103"]}]
            }),
        );
        profile.save(&path).unwrap();
        let selected = scope(101, 3);
        let target = scope(102, 3).selected.unwrap();
        let load = || Arc::new(Profile::load_existing(&path).unwrap());
        let mut trial = Trial::default();
        let profile = load();
        let stale = trial.saved_commands(selected, target, &profile).remove(1);
        assert_eq!(stale.title, "Pin to Chats");
        assert!(trial.enqueue(selected, &stale.request));
        let replacement = load();
        assert!(
            trial
                .take_saved_edit(Some(selected), Some(&replacement))
                .is_none()
        );
        assert!(trial.active.is_none());
        let mut published = replacement;
        for (index, label, expected) in [
            (1, "Pin to Chats", vec!["101", "102"]),
            (1, "Move Up", vec!["102", "101"]),
            (0, "Unpin DM", vec!["101"]),
        ] {
            let mut menu = trial.saved_commands(selected, target, &published);
            assert!(!trial.enqueue(selected, &stale.request));
            let action = menu.remove(index);
            assert_eq!(action.title, label);
            assert!(trial.enqueue(selected, &action.request));
            let (_, active) = trial
                .take_saved_edit(Some(selected), Some(&published))
                .unwrap();
            assert!(trial.active.is_none());
            let before = super::super::read_account(&published, selected.owner.account).unwrap();
            let mut committed = published.as_ref().clone();
            let mut pending = committed.clone();
            assert_eq!(
                super::super::stage_categories(
                    &mut pending,
                    &active.pins,
                    &active.session,
                    &before
                ),
                Ok(true)
            );
            commit_preference_change(&mut pending, &mut committed, &path).unwrap();
            published = load();
            assert_eq!(
                super::super::read_account(&published, selected.owner.account).unwrap()[0].channels,
                expected
            );
            assert_eq!(
                super::super::read_account(&published, NonZeroU64::new(2).unwrap()).unwrap()[0]
                    .channels,
                ["103"]
            );
        }
        let action = trial.saved_commands(selected, target, &published).remove(1);
        assert!(trial.enqueue(selected, &action.request));
        assert!(trial.take_saved_edit(Some(selected), None).is_none());
        assert_eq!(*load(), profile.as_ref().clone());
    }

    #[test]
    fn friends_can_target_a_dm_without_retaining_a_previous_conversation() {
        let friends = MenuRoute::for_test(None, 3);
        let selected = scope(101, 3);
        let clicked = NonZeroU64::new(102).unwrap();
        let mut trial = Trial {
            editor: true,
            ..Trial::default()
        };
        trial.observe(Some(friends));
        assert!(trial.offer(friends).is_none());
        let create = trial.offer_for(friends, clicked).unwrap();
        assert!(trial.enqueue(friends, &create));
        assert!(matches!(trial.observe(Some(friends)), Some(Edit::Create)));
        let unpin = trial
            .commands_for(friends, clicked, PinOrder::Custom)
            .remove(0);
        assert_eq!(unpin.title, "Unpin DM");
        assert!(trial.enqueue(friends, &unpin.request));
        assert!(trial.observe(Some(selected)).is_none());
        assert_eq!(trial.offer(selected).unwrap().edit.label(), "Add Category");
        trial.observe(Some(friends));
        assert!(!trial.enqueue(friends, &unpin.request));
        assert_eq!(
            trial.commands_for(friends, clicked, PinOrder::Custom)[0].title,
            "Unpin DM"
        );
        trial.observe(None);
        trial.observe(Some(friends));
        assert_eq!(
            trial.commands_for(friends, clicked, PinOrder::Custom).len(),
            1
        );
        assert_eq!(
            trial.offer_for(friends, clicked).unwrap().edit.label(),
            "Add Category"
        );
    }

    #[test]
    fn unselected_menu_pins_moves_and_unpins_only_its_captured_target() {
        let selected = scope(101, 3);
        let other = scope(102, 3);
        let mut trial = Trial::default();
        trial.observe(Some(selected));
        assert!(trial.offer_for(selected, other.selected.unwrap()).is_none());
        trial.editor = true;
        trial.observe(None);
        trial.observe(Some(selected));
        let commands = |trial: &Trial, target: MenuRoute| {
            trial.commands_for(selected, target.selected.unwrap(), PinOrder::Custom)
        };
        let create = commands(&trial, other).remove(0).request;
        assert!(trial.enqueue(selected, &create));
        assert!(matches!(trial.observe(Some(selected)), Some(Edit::Create)));
        assert_eq!(commands(&trial, selected)[0].title, "Add Category");
        assert_eq!(commands(&trial, other)[0].title, "Unpin DM");
        let pin = commands(&trial, selected).remove(1).request;
        assert!(trial.enqueue(selected, &pin));
        assert!(matches!(trial.observe(Some(selected)), Some(Edit::Pin)));
        let down = commands(&trial, other).remove(1);
        assert_eq!(down.title, "Move Down");
        assert!(trial.enqueue(selected, &down.request));
        assert!(matches!(
            trial.observe_with_order(Some(selected), Some(PinOrder::Custom)),
            Some(Edit::Down)
        ));
        assert_eq!(commands(&trial, other)[1].title, "Move Up");
        let unpin = commands(&trial, other).remove(0).request;
        assert!(trial.enqueue(selected, &unpin));
        assert!(matches!(trial.observe(Some(selected)), Some(Edit::Unpin)));
        assert_eq!(commands(&trial, selected)[0].title, "Unpin DM");
        assert_eq!(commands(&trial, other)[0].title, "Add Category");
        let stale = commands(&trial, other).remove(1).request;
        assert!(trial.enqueue(selected, &stale));
        assert!(trial.observe(Some(other)).is_none());
        assert!(!trial.enqueue(other, &stale));
        assert_eq!(trial.offer(other).unwrap().edit.label(), "Add Category");
    }

    #[test]
    fn pin_dms_named_choices_follow_session_and_recheck_custom_order_before_moving() {
        let a = scope(101, 3);
        let b = scope(102, 3);
        let mut trial = Trial {
            editor: true,
            ..Trial::default()
        };
        let recent = PinOrder::LastMessage;
        let manual = PinOrder::Custom;
        trial.observe(Some(a));
        let mut create = trial.offer(a).unwrap();
        create.draft.as_mut().unwrap().name = "Chats".into();
        assert!(trial.enqueue(a, &create));
        assert!(matches!(trial.observe(Some(a)), Some(Edit::Create)));
        let old_a = trial.commands(a, manual).remove(0).request;
        trial.observe(Some(b));
        assert!(trial.commands(a, manual).is_empty());
        assert_eq!(titles(&trial, b, manual), ["Add Category", "Pin to Chats"]);
        let pin = trial.commands(b, manual).remove(1).request;
        assert!(trial.enqueue(b, &pin));
        assert!(matches!(trial.observe(Some(b)), Some(Edit::Pin)));
        assert_eq!(titles(&trial, b, recent), ["Unpin DM", "Edit Category"]);
        assert_eq!(
            titles(&trial, b, manual),
            ["Unpin DM", "Move Up", "Edit Category"]
        );
        let up = trial.commands(b, manual).remove(1).request;
        assert!(trial.enqueue(b, &up));
        assert!(trial.observe_with_order(Some(b), Some(recent)).is_none());
        assert_eq!(titles(&trial, b, manual)[1], "Move Up");
        let up = trial.commands(b, manual).remove(1).request;
        assert!(trial.enqueue(b, &up));
        assert!(matches!(
            trial.observe_with_order(Some(b), Some(manual)),
            Some(Edit::Up)
        ));
        assert_eq!(titles(&trial, b, manual)[1], "Move Down");
        trial.observe(Some(a));
        assert!(!trial.enqueue(a, &old_a));
        assert_eq!(titles(&trial, a, manual)[1], "Move Up");
        let unpin = trial.commands(a, manual).remove(0).request;
        assert!(trial.enqueue(a, &unpin));
        assert!(matches!(trial.observe(Some(a)), Some(Edit::Unpin)));
        assert_eq!(titles(&trial, a, manual), ["Add Category", "Pin to Chats"]);
        trial.observe(Some(b));
        assert_eq!(titles(&trial, b, manual), ["Unpin DM", "Edit Category"]);
        let reopened = scope(102, 4);
        trial.observe(Some(reopened));
        assert_eq!(titles(&trial, reopened, manual), ["Add Category"]);
    }

    #[test]
    fn pin_dms_multiple_named_choices_pin_by_id_even_with_equal_names() {
        let mut trial = Trial {
            editor: true,
            ..Trial::default()
        };
        for id in [21, 22] {
            let current = scope(id, 1);
            trial.observe(Some(current));
            let mut create = trial.offer(current).unwrap();
            create.draft.as_mut().unwrap().name = "Same".into();
            assert!(trial.enqueue(current, &create));
            assert!(matches!(trial.observe(Some(current)), Some(Edit::Create)));
        }
        let third = scope(23, 1);
        trial.observe(Some(third));
        let choices = trial.commands(third, PinOrder::LastMessage);
        assert_eq!(choices.len(), 3);
        assert_ne!(choices[1].id, choices[2].id);
        assert_eq!(choices[1].title, choices[2].title);
        assert!(trial.enqueue(third, &choices[2].request));
        assert!(matches!(trial.observe(Some(third)), Some(Edit::Pin)));
        let active = trial.active.as_ref().unwrap();
        let categories = active.pins.categories(&active.session).unwrap();
        assert_eq!(categories[0].channels, ["21"]);
        assert_eq!(categories[1].channels, ["22", "23"]);
        let mut replaced = third;
        replaced.owner.workspace[1] += 1;
        trial.observe(Some(replaced));
        assert_eq!(titles(&trial, replaced, PinOrder::Custom), ["Add Category"]);
    }

    #[test]
    fn pin_dms_editor_cancels_then_creates_and_edits_only_on_the_original_session() {
        let current = scope(11, 1);
        let mut trial = Trial {
            editor: true,
            ..Trial::default()
        };
        trial.observe(Some(current));
        let mut cancelled = trial.offer(current).unwrap();
        cancelled.draft.as_mut().unwrap().name.clear();
        drop(cancelled);
        let request = trial.offer(current).unwrap();
        assert_eq!(request.edit.label(), "Add Category");
        let draft = request.draft.as_ref().unwrap();
        assert_eq!(draft.name, "Pin Category 1");
        assert_eq!(draft.valid_color(), Some(DEFAULT_COLOR));
        assert!(trial.enqueue(current, &request));
        assert!(matches!(trial.observe(Some(current)), Some(Edit::Create)));
        assert!(!trial.enqueue(current, &request));
        let mut update = trial.offer(current).unwrap();
        assert_eq!(update.edit.label(), "Edit Category");
        update.draft = Some(editor::Draft::new(true, "Friends".into(), 0xabcdef));
        assert!(trial.enqueue(current, &update));
        assert!(matches!(trial.observe(Some(current)), Some(Edit::Update)));
        let active = trial.active.as_ref().unwrap();
        let categories = active.pins.categories(&active.session).unwrap();
        assert_eq!(categories.len(), 1);
        assert_eq!(categories[0].name, "Friends");
        assert_eq!(categories[0].color, 0xabcdef);
        assert_eq!(categories[0].channels, ["11"]);
        assert_eq!(categories[0].id.len(), 36);
        assert_eq!(&categories[0].id[14..15], "4");
        let stale = trial.offer(current).unwrap();
        assert!(trial.enqueue(current, &stale));
        assert!(trial.observe(None).is_none());
        trial.observe(Some(current));
        assert!(!trial.enqueue(current, &stale));
        assert_eq!(trial.offer(current).unwrap().edit.label(), "Add Category");
    }

    #[test]
    fn pin_dms_trial_commits_one_pin_and_one_unpin_and_rejects_old_actions() {
        let current = scope(11, 1);
        let mut trial = Trial::default();
        assert!(trial.offer(current).is_none());
        assert!(trial.observe(Some(current)).is_none());
        let pin = trial.offer(current).unwrap();
        assert_eq!(pin.edit.label(), "Pin to Test Category");
        assert!(trial.enqueue(current, &pin));
        assert!(!trial.enqueue(current, &pin));
        assert!(matches!(trial.observe(Some(current)), Some(Edit::Pin)));
        assert!(trial.observe(Some(current)).is_none());

        let unpin = trial.offer(current).unwrap();
        assert_eq!(unpin.edit.label(), "Unpin from Test Category");
        assert!(!trial.enqueue(current, &pin));
        assert!(trial.enqueue(current, &unpin));
        assert!(matches!(trial.observe(Some(current)), Some(Edit::Unpin)));
        assert!(!trial.enqueue(current, &pin));
        assert!(!trial.enqueue(current, &unpin));
        assert_eq!(
            trial.offer(current).unwrap().edit.label(),
            "Pin to Test Category"
        );
    }

    #[test]
    fn pin_dms_trial_discards_pending_actions_on_route_loss_change_and_aba() {
        let original = scope(11, 1);
        for interruption in [None, Some(scope(12, 1)), Some(scope(11, 2))] {
            let mut trial = Trial::default();
            trial.observe(Some(original));
            let stale = trial.offer(original).unwrap();
            assert!(trial.offer(scope(12, 1)).is_none());
            assert!(!trial.enqueue(scope(12, 1), &stale));
            assert!(trial.enqueue(original, &stale));
            assert!(trial.observe(interruption).is_none());
            assert!(trial.observe(Some(original)).is_none());
            assert!(!trial.enqueue(original, &stale));
            let fresh = trial.offer(original).unwrap();
            assert!(trial.enqueue(original, &fresh));
            assert!(matches!(trial.observe(Some(original)), Some(Edit::Pin)));
            assert!(trial.observe(interruption).is_none());
            assert!(trial.observe(Some(original)).is_none());
            assert_eq!(
                trial.offer(original).unwrap().edit.label(),
                "Pin to Test Category"
            );
        }
    }
}
