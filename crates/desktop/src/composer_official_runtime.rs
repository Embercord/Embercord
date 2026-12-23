//! Official composer insertion through one verified primary editor on the completed native draw.
use serde::{Deserialize, Serialize};
use super::{NativeWeak, Prepared as Lifecycle, STATE, mounted, window_key};
use crate::{
    command_runtime::official_locators::Composer,
    composer_insertion_locators::NativeFocus,
    composer_lifecycle_locators::{EditorSubscription, LifecycleFacts},
    composer_service::{self, InsertDestination},
    message_actions::official_locators::TypedContext,
    native_entities::{Downgrade, OwnedStrong},
    reference_scan::ReferenceScan,
    workspace_route::OfficialSelection,
};
use phoenix_hook::image::Image;
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    rc::Rc,
};

#[path = "composer_official_receiver.rs"]
mod insertion;
#[cfg(feature = "native-development-hooks")]
pub(super) use insertion::focus_input;
#[cfg(feature = "native-development-hooks")]
pub(crate) use insertion::insert_local_preview;
#[cfg(feature = "native-development-hooks")]
#[path = "composer_official_main_pointer.rs"]
mod main_pointer;
#[cfg(feature = "native-development-hooks")]
#[path = "composer_official_observation.rs"]
pub(crate) mod observation;
#[cfg(feature = "native-development-hooks")]
#[path = "composer_official_provider_observation.rs"]
mod provider_observation;

fn result_str<'de, D, T>(deserializer: D) -> Result<Result<Option<T>, &'static str>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    let value = Result::<Option<T>, String>::deserialize(deserializer)?;
    Ok(value.map_err(|message| {
        let leaked: &'static str = Box::leak(message.into_boxed_str());
        leaked
    }))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    lifecycle: Lifecycle,
    #[cfg(feature = "native-development-hooks")]
    search_read: Option<crate::composer_insertion_locators::Metadata>,
    mounted: mounted::Prepared,
    #[cfg(feature = "native-development-hooks")]
    model_type: [u64; 2],
    #[cfg(feature = "native-development-hooks")]
    #[serde(deserialize_with = "result_str")]
    thread_body: Result<Option<observation::ThreadBody>, &'static str>,
    #[cfg(feature = "native-development-hooks")]
    #[serde(deserialize_with = "result_str")]
    provider: Result<Option<provider_observation::Prepared>, &'static str>,
    #[cfg(feature = "native-development-hooks")]
    #[serde(deserialize_with = "result_str")]
    main_pointer: Result<Option<main_pointer::Prepared>, &'static str>,
    #[cfg(feature = "native-development-hooks")]
    #[serde(deserialize_with = "result_str")]
    thread_focus: Result<Option<observation::ThreadFocus>, &'static str>,
    insertion: Option<insertion::Prepared>,
}

#[cfg(all(test, feature = "native-development-hooks"))]
impl Prepared {
    pub(crate) fn check_search_observation(&self) {
        if observation::requested() && crate::better_search::observation_requested() {
            let header = self.lifecycle.search.guild_table;
            assert_ne!(header, 0);
            let search = self.search_read.as_ref().expect("typed HeaderSearch caret");
            assert_eq!(
                Some(search.seed.entity_read),
                self.lifecycle.search.guild_reader
            );
            assert_ne!(search.caret_fields[0], search.caret_fields[1]);
            assert!(!self.lifecycle.domains.ordinary.contains(&header));
            if requested_scope().is_none() {
                assert!(self.insertion.is_none());
                println!("read-only header search prepared without insertion");
            }
        }
    }

    pub(crate) fn require_picker_field(&self, fields: &crate::fields::Prepared) {
        let lifecycle = &self.lifecycle;
        assert!(lifecycle.domains.field_state_type.is_some());
        assert_ne!(lifecycle.symbols.strong_drop, 0);
        assert!(
            self.insertion
                .as_ref()
                .is_some_and(|insertion| insertion.fixture_focus.is_some())
        );
        fields.require_picker_field(
            lifecycle.field_update,
            lifecycle.symbols.weak_clone,
            lifecycle.symbols.weak_drop,
        );
    }

    pub(crate) fn require_requested_thread_focus(&self) -> Result<(), &'static str> {
        if observation::thread_focus_requested() {
            self.thread_focus
                .as_ref()
                .map_err(|reason| *reason)?
                .as_ref()
                .ok_or("Official thread focus prepared no endpoint")?;
        }
        Ok(())
    }
}

#[cfg(not(feature = "native-development-hooks"))]
fn requested_scope() -> Option<insertion::Scope> {
    // The settings switch can turn on after startup. Prepare the receiver once,
    // leaving both drawing and insertion idle until an enabled button requests work.
    insertion::Scope::requested()
}

#[cfg(feature = "native-development-hooks")]
fn requested_scope() -> Option<insertion::Scope> {
    let scope = insertion::Scope::requested()?;
    (crate::draft_runtime::in_scope()
        || independent_receiver(scope, crate::settings_official::no_send_trial_requested()))
        .then_some(scope)
}

#[cfg(feature = "native-development-hooks")]
fn independent_receiver(scope: insertion::Scope, guarded: bool) -> bool {
    guarded && matches!(scope, insertion::Scope::DirectMessage)
}

pub(crate) fn requested() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if observation::requested()
        && (crate::draft_runtime::in_scope() || crate::better_search::observation_requested())
    {
        return true;
    }
    requested_scope().is_some()
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn insertion_requested() -> bool {
    requested_scope().is_some()
}

/// # Safety
/// The current Workspace draft reader lends its retained Store after the draft getter returns.
pub(crate) unsafe fn destination(
    selection: OfficialSelection,
    arc: &crate::message_actions::official_store::BorrowedArcRef<'_>,
    about_panel: Option<u64>,
) -> Option<InsertDestination> {
    #[cfg(feature = "native-development-hooks")]
    if about_panel.is_some() {
        unsafe { observation::observe_thread_policy(selection, arc) };
    }
    if !insertion::available_in(selection) || !composer_service::insertion_available() {
        return None;
    }
    permitted_destination(selection, about_panel, |channel, guild| unsafe {
        crate::message_click_runtime::official_guild_can_send(arc, channel, guild)
    })
}

// Scope proves the route class only. A read-only guild route can still have a selected
// channel and a persisted draft. Keep its saved rows usable without granting Insert.
fn permitted_destination(
    selection: OfficialSelection,
    about_panel: Option<u64>,
    guild_can_send: impl FnOnce(u64, u64) -> Option<bool>,
) -> Option<InsertDestination> {
    let channel = selection.channel?;
    if let Some(guild) = selection.guild {
        match guild_can_send(channel, guild) {
            Some(true) => {}
            Some(false) => return None,
            None => {
                log::warn!("DraftWorkspace Insert unavailable: guild permission unknown");
                return None;
            }
        }
    }
    Some(InsertDestination::Workspace {
        owner: selection.workspace,
        channel,
        about_panel,
    })
}

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    context: TypedContext,
    editor: &EditorSubscription,
    pane_type: [u64; 2],
    composer: &Composer,
    focus: Option<([u64; 2], NativeFocus)>,
    _focus_state: crate::focus_locators::FocusState,
    #[cfg(feature = "native-development-hooks")] focus_handle: Option<([u64; 2], usize)>,
) -> Result<Prepared, String> {
    let entities = mounted::EntityOwnership {
        upgrade: context.upgrade,
        weak_clone: context.weak_clone,
        weak_drop: context.weak_drop,
        strong_drop: context.strong_drop,
    };
    let lifecycle = super::prepare_from_facts(
        scan,
        LifecycleFacts {
            weak_drop: entities.weak_drop,
            update: context.update,
            downgrade: entities.weak_clone,
            upgrade: entities.upgrade,
        },
        editor,
    )?;
    let mounted = mounted::prepare(scan, editor.editor_type, entities)?;
    let insertion = requested_scope()
        .map(|scope| {
            let focus = focus.ok_or("Official RichText focus is unavailable")?;
            #[cfg(feature = "native-development-hooks")]
            let fixture_focus = focus_handle
                .filter(|_| {
                    crate::send_timestamps::panel::selection_fixture_requested()
                        || super::typing_isolation::requested()
                        || crate::pin_dms::trial::editor_requested()
                })
                .and_then(|handle| {
                    crate::composer_focus::prepare_official(
                        mounted.render_metadata(),
                        handle,
                        _focus_state,
                    )
                    .ok()
                });
            insertion::prepare(
                scan,
                scope,
                composer,
                &lifecycle.symbols,
                &context,
                pane_type,
                focus,
                #[cfg(feature = "native-development-hooks")]
                fixture_focus,
            )
        })
        .transpose()?;
    #[cfg(feature = "native-development-hooks")]
    let thread_body = observation::prepare_thread_body(
        scan,
        editor.editor_type,
        entities,
        lifecycle.domains.field_state_type,
    );
    #[cfg(feature = "native-development-hooks")]
    let thread_focus =
        observation::prepare_thread_focus(scan, &mounted, focus_handle, _focus_state);
    #[cfg(feature = "native-development-hooks")]
    let main_pointer = main_pointer::prepare(scan, mounted.render_metadata(), &context);
    #[cfg(feature = "native-development-hooks")]
    let search_read = (observation::requested() && crate::better_search::observation_requested())
        .then(|| {
            use crate::composer_insertion_locators::{Seed, locate};
            let clear =
                crate::command_runtime::official_locators::composer_clear_target(scan, composer)?;
            let read = locate(
                scan,
                Seed {
                    clear,
                    // Use the reader reached by both HeaderSearch render and
                    // its own subscription, even when other components have
                    // separately compiled RichText readers. locate() still
                    // checks the complete type and the command layout.
                    entity_read: lifecycle
                        .search
                        .guild_reader
                        .ok_or("Missing HeaderSearch reader")?,
                    text_pointer: composer.text_pointer_offset,
                    text_length: composer.text_length_offset,
                },
            )?;
            if lifecycle.symbols.model_type != read.model_type
                || editor.editor_type != read.model_type
            {
                return Err(String::from("HeaderSearch editor model type changed"));
            }
            if read.caret_fields[0] == read.caret_fields[1] {
                return Err(String::from("HeaderSearch selection endpoints alias"));
            }
            Ok(read)
        })
        .transpose()?;
    Ok(Prepared {
        lifecycle,
        #[cfg(feature = "native-development-hooks")]
        search_read,
        mounted,
        #[cfg(feature = "native-development-hooks")]
        model_type: editor.editor_type,
        #[cfg(feature = "native-development-hooks")]
        thread_body,
        #[cfg(feature = "native-development-hooks")]
        provider: provider_observation::prepare(scan),
        #[cfg(feature = "native-development-hooks")]
        main_pointer,
        #[cfg(feature = "native-development-hooks")]
        thread_focus,
        insertion,
    })
}

#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn fixture_receiver_focus(
    ticket: composer_service::DispatchTicket,
    window: *mut c_void,
    app: *mut c_void,
) -> composer_service::ReceiverFocus {
    unsafe { insertion::fixture_focus(ticket, window, app) }
}

pub(crate) fn attach(image: &Image<'static>, prepared: Result<Prepared, String>) {
    let attached = prepared.and_then(|prepared| {
        unsafe {
            super::attach_prepared(image, prepared.lifecycle)?;
            mounted::attach_prepared(
                image,
                prepared.mounted,
                demand,
                Some(insertion::inline_demand),
                completed,
                no_creation,
            )?;
        }
        #[cfg(feature = "native-development-hooks")]
        {
            observation::activate(prepared.model_type)?;
            if let Some(read) = prepared.search_read {
                crate::better_search::prepare_observation(read);
            }
            observation::attach_thread_body(image, prepared.thread_body);
            provider_observation::attach(image, prepared.provider);
            main_pointer::attach(
                image,
                prepared.main_pointer,
                provider_observation::editor_pointer,
            );
            observation::attach_thread_focus(image, prepared.thread_focus);
        }
        if let Some(insertion) = prepared.insertion {
            #[cfg(feature = "native-development-hooks")]
            if let Some(plan) = insertion.isolation {
                // SAFETY: still in suspended pre-entry attachment after Commands.
                unsafe { super::typing_isolation::attach(image, plan)? };
            }
            insertion::publish(insertion)?;
        }
        Ok::<(), String>(())
    });
    if let Err(error) = &attached {
        log::warn!("Official composer insertion unavailable: {error}");
    }
    #[cfg(feature = "native-development-hooks")]
    observation::write(
        serde_json::json!({"phase": if attached.is_ok() {"attached"} else {"unavailable"}}),
    );
}

fn demand() -> bool {
    if PICKER_DRAW.get().is_some() {
        return true;
    }
    #[cfg(feature = "native-development-hooks")]
    if observation::demand() || provider_observation::active() || observation::thread_focus_demand()
    {
        return true;
    }
    composer_service::insertion_ready_pending()
}

fn opening_permitted(button: &str) -> bool {
    if button != embercord_features::send_timestamps::ID {
        return false;
    }
    #[cfg(feature = "native-development-hooks")]
    {
        crate::command_runtime::no_send_guard_status().0
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        crate::send_timestamps::panel::composer_profile_enabled()
    }
}

#[derive(Clone, Copy)]
struct OpeningIdentity {
    workspace: [u32; 2],
    channel: u64,
    receiver: [u32; 2],
}

#[derive(Clone, Copy)]
enum PickerAction {
    Show(fn(composer_service::DispatchTicket, u64, u64)),
    #[cfg(not(feature = "native-development-hooks"))]
    ReturnFocus,
}

#[derive(Clone, Copy)]
struct PickerDraw {
    window: u64,
    target: OpeningIdentity,
    button: &'static str,
    generation: u64,
    opened: std::time::Instant,
    action: PickerAction,
}

thread_local! {
    static PICKER_DRAW: Cell<Option<PickerDraw>> = const { Cell::new(None) };
}

impl PickerDraw {
    fn complete(
        self,
        window: Option<u64>,
        generation: Option<u64>,
        ticket: Option<composer_service::DispatchTicket>,
        now: std::time::Instant,
    ) -> Option<composer_service::DispatchTicket> {
        if window != Some(self.window)
            || generation != Some(self.generation)
            || now.saturating_duration_since(self.opened) >= std::time::Duration::from_secs(2)
        {
            return None;
        }
        ticket.filter(|ticket| {
            ticket.channel == self.target.channel
                && ticket.workspace == self.target.workspace
                && ticket.receiver == self.target.receiver
        })
    }
}

/// A cancellation arms at most the next draw, never an editor write.
/// Don't replace another opening or take focus from a different panel.
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn request_picker_focus(scope: composer_service::ReceiverScope, opening_window: u64) {
    let button = embercord_features::send_timestamps::ID;
    if opening_window == 0
        || PICKER_DRAW.get().is_some()
        || crate::modal::has_open_panel()
        || composer_service::insertion_ready_pending()
        || crate::composer_ui::active_generation(button) != Some(scope.generation)
    {
        return;
    }
    PICKER_DRAW.set(Some(PickerDraw {
        window: opening_window,
        target: OpeningIdentity {
            channel: scope.opening.channel,
            workspace: scope.opening.workspace,
            receiver: scope.opening.receiver,
        },
        button,
        generation: scope.generation,
        opened: std::time::Instant::now(),
        action: PickerAction::ReturnFocus,
    }));
    // close_top already requests a redraw after the dismissal callback.
}

/// Arm exactly one ordinary composer draw. Nothing writes to the editor here.
/// # Safety
/// Called from a currently registered button's synchronous native click.
pub(crate) unsafe fn request_opening(
    button: &'static str,
    channel: u64,
    window: *mut c_void,
    app: *mut c_void,
    show: fn(composer_service::DispatchTicket, u64, u64),
) -> Option<()> {
    if !opening_permitted(button) || PICKER_DRAW.get().is_some() {
        return None;
    }
    let key = window_key(window)?;
    let generation = crate::composer_ui::active_generation(button)?;
    let target = unsafe { insertion::opening_identity(window, app) }?;
    if target.channel != channel
        || channel == 0
        || target.receiver[0] == 0
        || target.workspace[0] == 0
        || PICKER_DRAW.get().is_some()
    {
        return None;
    }
    PICKER_DRAW.set(Some(PickerDraw {
        window: key,
        target,
        button,
        generation,
        opened: std::time::Instant::now(),
        action: PickerAction::Show(show),
    }));
    crate::refresh::redraw();
    Some(())
}

struct SettingsShell {
    window: u64,
    user: NativeWeak,
    about: Cell<Option<u64>>,
}
thread_local! {
    static SETTINGS: RefCell<Option<Rc<SettingsShell>>> = const { RefCell::new(None) };
}

/// # Safety
/// The typed settings renderer supplies the current Window and retained UserSettings owner.
pub(crate) unsafe fn observe_settings(window: *mut c_void, user: &OwnedStrong) {
    let (Some(key), Some(state)) = (window_key(window), STATE.get()) else {
        return;
    };
    if SETTINGS.with_borrow(|held| {
        held.as_ref()
            .is_some_and(|s| s.window == key && s.user.raw == *user.as_raw())
    }) {
        return;
    }
    // The verified GPUI Entity functions retain only the native weak map reference.
    // No strong Settings owner, borrowed Window, App or model crosses the draw.
    let mut raw = Default::default();
    let clone: Downgrade = unsafe { std::mem::transmute(state.symbols.weak_clone) };
    unsafe { clone(&raw mut raw, user.as_raw()) };
    let owner = NativeWeak {
        raw,
        drop: unsafe { std::mem::transmute(state.symbols.weak_drop) },
    };
    // A replacement UserSettings never inherits the preceding panel's insertion.
    SETTINGS.replace(Some(Rc::new(SettingsShell {
        window: key,
        user: owner,
        about: Cell::new(None),
    })));
}

fn settings_owner(window: *mut c_void) -> Option<(Rc<SettingsShell>, bool)> {
    let shell = SETTINGS.with_borrow(Clone::clone)?;
    if window_key(window)? != shell.window {
        return None;
    }
    let state = STATE.get()?;
    // SAFETY: Rc keeps the retained weak Entity live through the paired upgrade/drop.
    let strong = unsafe {
        OwnedStrong::upgrade(
            (&raw const shell.user.raw).cast(),
            std::mem::transmute(state.symbols.upgrade),
            std::mem::transmute(state.symbols.strong_drop),
        )
    };
    let live = match strong {
        Some(strong) if *strong.as_raw() == shell.user.raw => true,
        Some(_) => return None,
        None => false,
    };
    Some((shell, live))
}

/// Bind only the About instance whose native Open callback owns this window.
pub(crate) fn bind_settings(window: *mut c_void, panel: u64) {
    if let Some((shell, true)) = settings_owner(window) {
        shell.about.set(Some(panel));
    }
}

/// # Safety
/// Only the completed native draw may resolve the current Workspace. The Settings
/// shell can delay selection, but its expiry alone never authorizes an insertion.
pub(crate) unsafe fn settings_released(
    window: *mut c_void,
    app: *mut c_void,
    panel: u64,
    workspace: [u32; 2],
    channel: u64,
) -> Result<bool, String> {
    if !mounted::completed() || mounted::current_frame(window, app).is_none() {
        return Ok(false);
    }
    let (shell, live) = settings_owner(window).ok_or("Draft Workspace settings owner changed")?;
    let route = unsafe { crate::workspace_route::official_selection(window, app) }?;
    settings_gate(
        panel,
        shell.about.get(),
        live,
        crate::modal::has_open_panel(),
        workspace,
        channel,
        route,
    )
}

fn settings_gate(
    panel: u64,
    bound: Option<u64>,
    live: bool,
    other_panel: bool,
    workspace: [u32; 2],
    channel: u64,
    route: OfficialSelection,
) -> Result<bool, String> {
    if bound != Some(panel)
        || other_panel
        || workspace != route.workspace
        || Some(channel) != route.channel
    {
        return Err("Draft Workspace settings or channel changed before insertion".into());
    }
    Ok(!live)
}

unsafe fn no_creation(_: *mut c_void, _: *mut c_void) -> mounted::CreationContext {
    // The verified primary composer uses native subscription classification.
    // Other domains stay unclassified.
    Ok(None)
}

unsafe fn completed(window: *mut c_void, app: *mut c_void, _: mounted::CreationContext) {
    #[cfg(feature = "native-development-hooks")]
    {
        provider_observation::completed(window, app);
        unsafe { crate::composer_focus_event::finish_frame(window, app) };
    }
    insertion::observe_priority(window, app);
    if let Some(opening) = PICKER_DRAW.take()
        && opening_permitted(opening.button)
        && window_key(window) == Some(opening.window)
        && !composer_service::insertion_ready_pending()
    {
        // The native receiver is borrowed only while projecting its owned
        // ticket. Drop that borrow before invoking plugin or panel code.
        let ticket = unsafe { insertion::opening_ticket(window, app) };
        if let Some(ticket) = opening.complete(
            window_key(window),
            crate::composer_ui::active_generation(opening.button),
            ticket,
            std::time::Instant::now(),
        ) {
            match opening.action {
                PickerAction::Show(show) => show(ticket, opening.generation, opening.window),
                #[cfg(not(feature = "native-development-hooks"))]
                PickerAction::ReturnFocus => unsafe {
                    insertion::focus_cancelled_picker(ticket, window, app)
                },
            }
        }
    }
    if composer_service::insertion_ready_pending() {
        for result in unsafe { composer_service::drain(window, app) } {
            if let Err(error) = result {
                log::warn!("Official draft insertion refused: {error}");
            }
        }
    }
    #[cfg(feature = "native-development-hooks")]
    observation::completed(window, app);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn normal_receiver_is_prepared_even_before_the_first_enable() {
        assert!(matches!(requested_scope(), Some(insertion::Scope::Ordinary)));
    }

    #[cfg(feature = "native-development-hooks")]
    #[test]
    fn development_receiver_requires_a_guarded_direct_message() {
        use insertion::Scope;
        assert!(independent_receiver(Scope::DirectMessage, true));
        assert!(!independent_receiver(Scope::DirectMessage, false));
        for scope in [Scope::DirectInline, Scope::GuildChannel, Scope::GuildInline] {
            assert!(!independent_receiver(scope, true));
        }
    }

    #[test]
    fn timestamp_opening_requires_the_same_completed_receiver_once_before_expiry() {
        use composer_service::DispatchTicket;
        assert!(!opening_permitted("other-button"));
        let now = std::time::Instant::now();
        let target = OpeningIdentity {
            workspace: [1, 2],
            channel: 3,
            receiver: [4, 5],
        };
        let ticket = DispatchTicket {
            frame: 6,
            workspace: target.workspace,
            channel: target.channel,
            receiver: target.receiver,
        };
        let job = PickerDraw {
            window: 7,
            target,
            button: "test",
            generation: 8,
            opened: now,
            action: PickerAction::Show(|_, _, _| panic!("unexpected callback")),
        };
        for stale in [
            None,
            Some(DispatchTicket {
                channel: 9,
                ..ticket
            }),
            Some(DispatchTicket {
                receiver: [4, 9],
                ..ticket
            }),
            Some(DispatchTicket {
                workspace: [1, 9],
                ..ticket
            }),
        ] {
            assert!(job.complete(Some(7), Some(8), stale, now).is_none());
        }
        assert!(job.complete(Some(9), Some(8), Some(ticket), now).is_none());
        assert!(job.complete(Some(7), None, Some(ticket), now).is_none());
        assert!(job.complete(Some(7), Some(9), Some(ticket), now).is_none());
        assert!(
            job.complete(
                Some(7),
                Some(8),
                Some(ticket),
                now + std::time::Duration::from_secs(2),
            )
            .is_none()
        );
        PICKER_DRAW.set(Some(job));
        let next = PICKER_DRAW.take().unwrap();
        assert!(next.complete(Some(7), Some(8), Some(ticket), now) == Some(ticket));
        assert!(PICKER_DRAW.take().is_none());
        #[cfg(not(feature = "native-development-hooks"))]
        {
            let cancel = PickerDraw {
                action: PickerAction::ReturnFocus,
                ..job
            };
            let replaced = DispatchTicket {
                receiver: [4, 9],
                ..ticket
            };
            assert!(
                cancel
                    .complete(Some(7), Some(8), Some(replaced), now)
                    .is_none()
            );
            assert!(cancel.complete(Some(7), Some(8), Some(ticket), now) == Some(ticket));
        }
    }

    #[test]
    fn settings_waits_for_exact_shell_exit_and_refuses_replacement_or_navigation() {
        let route = OfficialSelection {
            workspace: [7, 9],
            channel: Some(23),
            guild: Some(17),
        };
        let gate =
            |bound, live, panel, route| settings_gate(4, bound, live, panel, [7, 9], 23, route);
        assert_eq!(gate(Some(4), true, false, route), Ok(false));
        assert_eq!(gate(Some(4), false, false, route), Ok(true));
        for bound in [None, Some(5)] {
            assert!(gate(bound, false, false, route).is_err());
        }
        assert!(gate(Some(4), false, true, route).is_err());
        let changed = OfficialSelection {
            channel: Some(24),
            ..route
        };
        assert!(gate(Some(4), true, false, changed).is_err());
        let changed = OfficialSelection {
            workspace: [7, 10],
            ..route
        };
        assert!(gate(Some(4), false, false, changed).is_err());
    }

    #[test]
    fn insert_requires_positive_guild_permission_but_direct_routes_skip_the_read() {
        let mut selection = OfficialSelection {
            workspace: [7, 9],
            channel: Some(23),
            guild: Some(17),
        };
        for result in [Some(false), None] {
            assert!(permitted_destination(selection, None, |_, _| result).is_none());
        }
        assert!(matches!(
            permitted_destination(selection, None, |channel, guild| {
                ((channel, guild) == (23, 17)).then_some(true)
            }),
            Some(InsertDestination::Workspace {
                owner: [7, 9],
                channel: 23,
                about_panel: None,
            })
        ));
        selection.guild = None;
        assert!(permitted_destination(selection, None, |_, _| unreachable!()).is_some());
        selection.channel = None;
        assert!(permitted_destination(selection, None, |_, _| unreachable!()).is_none());
    }
}
