//! The verified stock click lends all context for one decision. Only the
//! original caller can continue an action, after every UI and Store borrow
//! in this module has ended.
use serde::{Deserialize, Serialize};
use super::{
    ChannelId, ChannelKind, Decision,
    dispatch::{Click, Dispatch, Owner, Target},
    fallback, mentions, rows, selected,
};
use crate::{
    composer_draft::WorkspacePrepared, message_actions::official_store::ChannelType,
    message_click_runtime as messages, native_entities::RawContext, reference_scan::ReferenceScan,
    workspace_route,
};
use phoenix_hook::image::Image;
use std::{ffi::c_void, panic::catch_unwind, sync::OnceLock, time::Instant};

pub(crate) const ID: &str = "VoiceChatDoubleClick";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    workspace: WorkspacePrepared,
    types: ChannelType,
    selection: selected::Prepared,
    rows: rows::Prepared,
    fallback: fallback::Prepared,
    mentions: mentions::Prepared,
    body: mentions::RichPrepared,
    span: mentions::SpanPrepared,
    mapping: mentions::MappingPrepared,
    primary: crate::input::primary::Prepared,
    #[cfg(feature = "native-development-hooks")]
    recording: bool,
}

static HOST: OnceLock<Prepared> = OnceLock::new();
thread_local! {
    static POLICY: Dispatch = Dispatch::default();
    static BEGIN: Instant = Instant::now();
}

pub(crate) fn requested() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if super::recorder::requested() {
        return true;
    }
    crate::config::active_profile(ID).is_some()
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn attached() -> bool {
    HOST.get().is_some()
}

pub(crate) fn notice(checked: bool) -> Option<&'static str> {
    if checked && crate::settings_official::plugin_skipped(ID) {
        return Some(crate::settings_official::SKIPPED_NOTICE);
    }
    (checked != HOST.get().is_some()).then_some("Restart Discord to apply.")
}

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    workspace: WorkspacePrepared,
    downgrade: usize,
) -> Result<Prepared, String> {
    Ok(Prepared {
        workspace,
        types: ChannelType::locate(scan)?,
        selection: selected::prepare(scan)?,
        rows: rows::prepare(scan, downgrade)?,
        fallback: fallback::prepare(scan)?,
        mentions: mentions::prepare(scan)?,
        body: mentions::prepare_rich(scan)?,
        span: mentions::prepare_span(scan)?,
        mapping: mentions::prepare_mapping(scan)?,
        primary: crate::input::primary::prepare(scan)?,
        #[cfg(feature = "native-development-hooks")]
        recording: super::recorder::requested(),
    })
}

/// The official launcher keeps the client suspended during this entire
/// operation. No UI action can run between verification and publication.
/// Services attach needs from the rest of Embercord, checked before any hook.
pub(crate) fn prerequisites() -> Result<(), String> {
    if !crate::input::clicks_ready() || !messages::available() || !crate::command_runtime::ready() {
        return Err("VoiceChatDoubleClick needs completed input, messages and commands".into());
    }
    Ok(())
}
pub(crate) fn attach(image: &Image<'static>, host: Prepared) -> Result<(), String> {
    prerequisites()?;
    #[cfg(feature = "native-development-hooks")]
    if host.recording && !crate::command_runtime::no_send_guard_status().0 {
        return Err("Voice click recording requires the no-send guard".into());
    }
    host.rows.verify(image)?;
    host.fallback.verify(image)?;
    host.mentions.verify(image)?;
    host.body.verify(image)?;
    host.span.verify(image)?;
    host.mapping.verify(image)?;
    host.primary.verify(image)?;
    if HOST.get().is_some() {
        return Err("Voice click bindings already published".into());
    }
    host.rows.attach(image)?;
    // The full markup renderer is pinned again by the listener. Only
    // change its alternate constructor after that final verification.
    host.mentions.attach(image)?;
    host.body.attach(image)?;
    host.span.attach(image)?;
    host.mapping.attach(image)?;
    host.primary.attach(image)?;
    host.fallback.attach(image)?;
    #[cfg(feature = "native-development-hooks")]
    let recording = host.recording;
    HOST.set(host)
        .map_err(|_| "Voice click publication raced")?;
    #[cfg(feature = "native-development-hooks")]
    if recording {
        super::recorder::ready(image)?;
    }
    Ok(())
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn recording() -> bool {
    HOST.get().is_some_and(|host| host.recording)
}

#[cfg(feature = "native-development-hooks")]
pub(super) fn reject_ambiguous() {
    if recording() {
        let _ = super::recorder::record(None, BEGIN.with(Instant::elapsed));
    }
}

/// # Safety
/// The caller must be on the synchronous UI dispatch thread while
/// processing this action. Never cache or reconstruct a previous event.
pub(super) unsafe fn current_detail() -> Option<i32> {
    unsafe { HOST.get()?.rows.current_detail() }
}

pub(super) fn note_mapped_mention(message: usize, channel: u64) {
    let _scoped = crate::input::primary::note_action(message, channel);
    #[cfg(feature = "native-development-hooks")]
    if recording() {
        super::recorder::mapped(_scoped);
    }
}
pub(super) fn take_mapped_mention(message: usize, channel: u64) -> bool {
    crate::input::primary::take_action(message, channel)
}

/// This form could be an ordinary URL. Only count the click bin.
/// No identity, content or URL is inspected or saved.
#[cfg(feature = "native-development-hooks")]
pub(super) unsafe fn observe_fallback(_channel: u64, _window: *mut c_void, _app: *mut c_void) {
    if recording() {
        super::recorder::ambiguous(
            crate::input::primary::detail(_window, _app).or_else(|| unsafe { current_detail() }),
        );
    }
}

/// A direct element can synchronously relay to the typed message body.
/// Lend the completed detail to that same channel and UI context only.
/// A nested element hides the outer scope even if it is unrelated.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Relayed {
    channel: u64,
    detail: i32,
    window: usize,
    app: usize,
}
thread_local! {
    static RELAY:std::cell::Cell<Option<Relayed>>=const{std::cell::Cell::new(None)};
}

pub(super) fn during_element<R>(
    action: Option<(u64, i32)>,
    window: *mut c_void,
    app: *mut c_void,
    original: impl FnOnce() -> R,
) -> R {
    struct Restore(Option<Relayed>);
    impl Drop for Restore {
        fn drop(&mut self) {
            RELAY.set(self.0)
        }
    }
    let scoped = action.map(|(channel, detail)| Relayed {
        channel,
        detail,
        window: window as usize,
        app: app as usize,
    });
    let _restore = Restore(RELAY.replace(scoped));
    original()
}

fn relayed_detail(channel: u64, window: *mut c_void, app: *mut c_void) -> Option<i32> {
    let current = RELAY.get()?;
    (current.channel == channel && current.window == window as usize && current.app == app as usize)
        .then_some(current.detail)
}

/// # Safety
/// Only the borrowed ordinary row handler may lend these live pointers.
pub(super) unsafe fn body_mention(channel: u64, window: *mut c_void, app: *mut c_void) -> bool {
    let detail = relayed_detail(channel, window, app)
        .or_else(|| crate::input::primary::detail(window, app))
        .or_else(|| unsafe { current_detail() })
        .unwrap_or(0);
    unsafe { mention(channel, detail, window, app) }
}

enum Source {
    Row(*mut RawContext),
    Mention { detail: i32, app: *mut c_void },
}

// Only fixed labels may enter the development summary. They identify
// the failed projection without retaining a host pointer, ID or error.
fn checked<T>(value: Option<T>, _stage: &'static str) -> Option<T> {
    #[cfg(feature = "native-development-hooks")]
    if value.is_none() && recording() {
        super::recorder::unresolved(_stage);
    }
    value
}
impl Prepared {
    /// Each stock action lends its original UI context. The row action is
    /// already inside a Workspace update. Never try to borrow its object
    /// again from the App. A mention arrives before its navigation update.
    unsafe fn project(&self, channel: u64, window: *mut c_void, source: Source) -> Option<Click> {
        if channel == 0 || window.is_null() {
            return None;
        }
        let window_key = checked(messages::official_window_key(window), "window")?;
        let read = |context: *mut RawContext, detail: Option<i32>| unsafe {
            let identity = (*context).weak;
            checked(
                self.workspace.with_store(context, |arc| {
                    let (account, kind) = checked(
                        messages::with_account_messages(arc, |account, lease| {
                            Some((
                                account,
                                self.types
                                    .read(lease, channel)?
                                    .map(ChannelKind::from_wire_type),
                            ))
                        }),
                        "channel_read",
                    )?;
                    // This getter can take its own lock. The shared Store lease
                    // has ended before it may be invoked.
                    let target = match detail {
                        Some(detail) => Target::Mention { kind, detail },
                        None => {
                            let kind = checked(kind, "row_channel")?;
                            let selected = match kind {
                                ChannelKind::Other => {
                                    // Exercise the same stock selection read on a safe
                                    // text-only trial. Discard its value immediately.
                                    #[cfg(feature = "native-development-hooks")]
                                    if self.recording {
                                        let _ = checked(self.selection.read(arc), "selection")?;
                                        super::recorder::selected_reader();
                                    }
                                    None
                                }
                                ChannelKind::Voice | ChannelKind::Stage => {
                                    self.selection.read(arc)?.map(ChannelId)
                                }
                            };
                            Target::Row { kind, selected }
                        }
                    };
                    Some(Click {
                        owner: Owner {
                            account,
                            window: window_key,
                            workspace: [identity.lo, identity.hi],
                        },
                        channel: ChannelId(channel),
                        target,
                    })
                }),
                "workspace_store",
            )
            .flatten()
        };
        match source {
            Source::Row(context) => {
                if !unsafe { workspace_route::is_active_workspace_context(window, context) } {
                    return checked(None, "row_context");
                }
                read(context, None)
            }
            Source::Mention { detail, app } => unsafe {
                checked(
                    workspace_route::with_official_context(window, app, |_, context| {
                        Ok(read(context, Some(detail)))
                    })
                    .ok(),
                    "mention_context",
                )
                .flatten()
            },
        }
    }
}

unsafe fn allow(channel: u64, window: *mut c_void, source: Source) -> bool {
    catch_unwind(|| {
        let Some(host) = HOST.get() else {
            return false;
        };
        let time = BEGIN.with(Instant::elapsed);
        let facts = unsafe { host.project(channel, window, source) };
        #[cfg(feature = "native-development-hooks")]
        if host.recording {
            // The dev recorder is a sink, never a continuation provider.
            // Ignore its result even if the comparison decision is allow.
            let _ = super::recorder::record(facts, time);
            return false;
        }
        POLICY.with(|policy| match facts {
            Some(click) => policy.decide(click, true, time) == Decision::Continue,
            None => {
                policy.reset();
                false
            }
        })
    })
    .unwrap_or(false)
}

/// # Safety
/// Only the verified row selection calls inside the stock Workspace
/// update can supply this borrowed Context.
pub(super) unsafe fn row(channel: u64, window: *mut c_void, context: *mut RawContext) -> bool {
    unsafe { allow(channel, window, Source::Row(context)) }
}

/// # Safety
/// The completed in-content click lends its Window and App prior to
/// navigation. The detail belongs to this same click.
pub(super) unsafe fn mention(
    channel: u64,
    detail: i32,
    window: *mut c_void,
    app: *mut c_void,
) -> bool {
    unsafe { allow(channel, window, Source::Mention { detail, app }) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config, plugin_settings::private_restart};
    use embercord_core::{Profile, backups::commit_preference_change};

    #[test]
    fn detail_is_borrowed_only_during_the_matching_ui_action() {
        let w = std::ptr::dangling_mut::<u8>().cast();
        let a = std::ptr::dangling_mut::<u64>().cast();
        during_element(Some((42, 2)), w, a, || {
            assert_eq!(relayed_detail(42, w, a), Some(2));
            assert_eq!(relayed_detail(43, w, a), None);
            assert_eq!(relayed_detail(42, a, w), None);
            during_element(None, w, a, || assert_eq!(relayed_detail(42, w, a), None));
            assert_eq!(relayed_detail(42, w, a), Some(2));
        });
        assert_eq!(relayed_detail(42, w, a), None);
    }

    #[test]
    fn disabled_by_default_and_saved_activation_survives_restart() {
        private_restart::isolated(
            "voice_chat_double_click::native::tests::disabled_by_default_and_saved_activation_survives_restart",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    Profile::default().save(&path).unwrap();
                }
                assert_eq!(requested(), restarted);
                let mut previous = Profile::load_existing(&path).unwrap();
                let mut changed = previous.clone();
                changed.preference_or_insert(ID, false).requested_enabled = !restarted;
                commit_preference_change(&mut changed, &mut previous, &path).unwrap();
                config::publish(previous);
                assert_eq!(requested(), !restarted);
                assert_eq!(
                    Profile::load_existing(&path).unwrap().plugins[ID].requested_enabled,
                    !restarted
                );
                // No hooks have been attached in this process.
                assert!(notice(false).is_none());
                assert!(notice(true).is_some());
            },
        );
    }
}
