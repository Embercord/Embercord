//! One measured server-rail contribution. Rendering reads only the owner.
//! Store enumeration happens once, on a completed native button action.
use serde::{Deserialize, Serialize};
use super::{
    ActionScope, Button, Contribution, Position, Registry, bulk, guilds, policy, rail, threads,
    unread,
};
use crate::{
    composer_draft::WorkspacePrepared,
    gpui::{self, BtnSize, BtnVariant, RawDiv, RcFnVtbl},
    input,
    message_actions::official_store,
    message_click_runtime as messages,
    reference_scan::ReferenceScan,
    workspace_route,
};
use phoenix_hook::image::Image;
use phoenix_sigs::desktop::Gpui;
use std::{cell::RefCell, ffi::c_void, num::NonZeroU64, ptr, sync::OnceLock};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    rail: rail::Prepared,
    host: Host,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    workspace: WorkspacePrepared,
    guilds: guilds::Prepared,
    threads: threads::Prepared,
    unread: unread::Prepared,
    action: bulk::StockReadAction,
}

static HOST: OnceLock<Host> = OnceLock::new();
pub(crate) fn requested() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if super::recorder::requested() {
        return true;
    }
    crate::config::active_profile(policy::ID).is_some()
}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn attached() -> bool {
    HOST.get().is_some()
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn notice(checked: bool) -> Option<&'static str> {
    if !checked {
        mount(None);
    }
    if checked && crate::settings_official::plugin_skipped("ReadAllNotificationsButton") {
        return Some(crate::settings_official::SKIPPED_NOTICE);
    }
    (checked && !attached()).then_some("Restart Discord to enable.")
}

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    builders: &Gpui,
    store: &official_store::Prepared,
    workspace: WorkspacePrepared,
) -> Result<Prepared, String> {
    Ok(Prepared {
        rail: rail::prepare(scan, builders)?,
        host: Host {
            workspace,
            guilds: guilds::Prepared::locate(scan, store)?,
            threads: threads::locate(scan, store.metadata())?,
            unread: unread::Prepared::locate(scan, store.metadata())?,
            action: bulk::StockReadAction::locate(scan)
                .ok_or("Read All bulk service unavailable")?,
        },
    })
}
/// Services attach needs from the rest of Embercord, checked before any hook.
pub(crate) fn prerequisites() -> Result<(), String> {
    if !input::clicks_ready() || !messages::available() || !crate::command_runtime::ready() {
        return Err("Read All requires native input and workspace services".into());
    }
    Ok(())
}
pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    prerequisites()?;
    #[cfg(feature = "native-development-hooks")]
    if super::recorder::requested() {
        super::recorder::begin()?;
    }
    prepared.rail.attach(image, render)?;
    HOST.set(prepared.host)
        .map_err(|_| "Read All already attached".into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    window: u64,
    workspace: [u32; 2],
    account: NonZeroU64,
}

thread_local! {
    static MOUNT: RefCell<(Option<Owner>, Contribution)> = RefCell::new((None, Contribution::default()));
    static LIST: Registry<Button> = const { Registry::new() };
}

fn mount(next: Option<Owner>) -> Option<Button> {
    LIST.with(|rail| {
        MOUNT.with_borrow_mut(|(owner, entry)| {
            if *owner != next {
                // A workspace change under the same account retires the old click token too.
                entry.reconcile(rail, None, button);
                entry.reconcile(rail, next.map(|o| o.account), button);
                *owner = next;
            }
        });
        next?;
        rail.compose(Position::Above, Vec::new()).into_iter().next()
    })
}
fn button() -> Option<Button> {
    MOUNT.with_borrow(|(_, entry)| entry.button())
}
fn scope(expected: Owner) -> Option<ActionScope> {
    if !requested() {
        return None;
    }
    MOUNT.with_borrow(|(owner, entry)| (*owner == Some(expected)).then(|| entry.scope()).flatten())
}

static CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<u64>(),
    align: align_of::<u64>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};

unsafe fn render(window: usize, app: usize) -> Option<RawDiv> {
    let host = HOST.get()?;
    if !requested() {
        mount(None);
        return None;
    }
    let window = window as *mut c_void;
    let app = app as *mut c_void;
    // SAFETY: the rail lends this Window/App for just the native row render.
    let owner = unsafe {
        workspace_route::with_account_workspace(window, app, |workspace, context| {
            let account = host
                .workspace
                .with_store(context, |arc| messages::official_account(arc))???;
            Some(Owner {
                window: messages::official_window_key(window)?,
                workspace,
                account,
            })
        })
    };
    #[cfg(feature = "native-development-hooks")]
    super::recorder::render(owner.is_some());
    let button = mount(owner)?;
    let appearance = Button::APPEARANCE;
    // The host's secondary button supplies the current theme's text, hover,
    // keyboard activation, disabled state, drag cancellation and focus behavior.
    let mut row = gpui::h_row(0.0, false)?;
    gpui::style_div(&mut row, |s| {
        s.length(s.at.size[0], gpui::W_FULL);
        s.length(s.at.min_size[0], gpui::gpui_px(0.0));
        s.lengths(
            &[s.at.padding[0], s.at.padding[2]],
            gpui::gpui_px(f32::from(appearance.vertical_padding_px)),
        );
        s.length(s.at.font_size, gpui::gpui_px(f32::from(appearance.font_px)));
        s.line_clamp(1);
        s.set(s.at.justify_content, 4);
    });
    let mut control = gpui::build_raw_button(
        "embercord-read-all",
        appearance.label,
        BtnVariant::Secondary,
        BtnSize::Small,
        &CLICK,
        button.scope.button_generation.get(),
    )?;
    if let Some((compact, _)) = gpui::native_button_metadata() {
        // Keep the compact preset's side padding so the full label fits the rail.
        // The native height override sets the hit area independently of the preset.
        control.put(compact.size_field, compact.extra_small);
        control.put(compact.min_width, [1u32, 0f32.to_bits()]);
        control.put(compact.height, [1u32, 32f32.to_bits()]);
    }
    Some(gpui::push_raw_button(row, control))
}

unsafe extern "C" fn clicked(
    key: *const u64,
    _event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        if key.is_null() || app.is_null() || window.is_null() {
            return;
        }
        // SAFETY: the native Button owns this scalar. GPUI has already identified
        // the action as its completed activation, including keyboard activation.
        let token = unsafe { key.read_unaligned() };
        unsafe { input::stop_propagation(app) };
        #[cfg(feature = "native-development-hooks")]
        super::recorder::stage("window");
        let outcome = unsafe { activate(token, window, app) };
        #[cfg(feature = "native-development-hooks")]
        super::recorder::outcome(outcome);
        #[cfg(not(feature = "native-development-hooks"))]
        let _ = outcome;
    });
}

unsafe fn activate(token: u64, window: *mut c_void, app: *mut c_void) -> Option<()> {
    let host = HOST.get()?;
    let button = button()?;
    if token != button.scope.button_generation.get() || !requested() {
        return None;
    }
    let key = messages::official_window_key(window)?;
    // SAFETY: a new workspace owner and Store are acquired on this UI callback.
    // The read lease ends before the stock consumer is allowed to run.
    unsafe {
        workspace_route::with_account_workspace(window, app, |workspace, context| {
            host.workspace.with_store(context, |arc| {
                let (owner, request, batch) =
                    messages::with_account_messages(arc, |account, lease| {
                        let owner = Owner {
                            window: key,
                            workspace,
                            account,
                        };
                        if scope(owner) != Some(button.scope) {
                            return None;
                        }
                        #[cfg(feature = "native-development-hooks")]
                        super::recorder::stage("channels");
                        let guilds = host.guilds.capture(lease, |guild, id| {
                            host.threads.active_joined(lease, guild, id)
                        })?;
                        #[cfg(feature = "native-development-hooks")]
                        super::recorder::stage("unread");
                        let request = guilds
                            .collect(
                                button,
                                || scope(owner),
                                |guild, id| {
                                    let state = host.unread.read(lease, guild, id)?;
                                    Ok((state.unread, state.last_message_id))
                                },
                            )
                            .ok()??;
                        #[cfg(feature = "native-development-hooks")]
                        super::recorder::stage("bulk");
                        let batch = host.action.capture(lease, &request)?;
                        Some((owner, request, batch))
                    })?;
                #[cfg(feature = "native-development-hooks")]
                super::recorder::stage("current owner");
                if scope(owner) != Some(button.scope)
                    || messages::official_account(arc)?? != owner.account
                {
                    return None;
                }
                #[cfg(feature = "native-development-hooks")]
                super::recorder::stage("workspace");
                if !host.action.owns_context(context, arc)
                    || !batch
                        .channels()
                        .iter()
                        .copied()
                        .eq(request.channels.iter().map(|ack| ack.channel_id))
                {
                    return None;
                }
                #[cfg(feature = "native-development-hooks")]
                {
                    super::recorder::record(&request)
                }
                #[cfg(not(feature = "native-development-hooks"))]
                {
                    drop(request);
                    host.action.submit(context, arc, batch).then_some(())
                }
            })?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remeasurement_keeps_one_button_and_other_workspaces_revoke_it() {
        let mut owner = Owner {
            account: NonZeroU64::new(1).unwrap(),
            workspace: [2, 3],
            window: 4,
        };
        let shown = mount(Some(owner)).unwrap();
        assert_eq!(mount(Some(owner)), Some(shown));
        owner.workspace[1] += 1;
        let next = mount(Some(owner)).unwrap();
        assert_ne!(shown, next);
        owner.window += 1;
        let other = mount(Some(owner)).unwrap();
        assert_ne!(next, other);
        assert!(mount(None).is_none());
        assert!(button().is_none());
        assert_ne!(mount(Some(owner)), Some(other));
        mount(None);
    }
}


#[cfg(test)]
mod signed {
    use super::*;

    /// File-only: every Read All startup piece except the live Workspace.
    /// No native call, hook, Store lease or account data.
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn signed_read_all_pieces() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let builders = phoenix_sigs::desktop::gpui(file.image()).unwrap();
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let seed =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        let reply =
            crate::message_actions::official_locators::locate_scanned(&scan, &menu, &seed)
                .unwrap();
        let store = official_store::prepare_scanned(&scan, &reply).unwrap();
        let mut errors = Vec::new();
        if let Err(error) = rail::prepare(&scan, &builders) {
            errors.push(format!("rail: {error}"));
        }
        if let Err(error) = guilds::Prepared::locate(&scan, &store) {
            errors.push(format!("guilds: {error}"));
        }
        if let Err(error) = threads::locate(&scan, store.metadata()) {
            errors.push(format!("threads: {error}"));
        }
        if let Err(error) = unread::Prepared::locate(&scan, store.metadata()) {
            errors.push(format!("unread: {error}"));
        }
        if bulk::StockReadAction::locate(&scan).is_none() {
            errors.push("bulk: unavailable".into());
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }
}
