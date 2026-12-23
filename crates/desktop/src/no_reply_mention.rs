//! NoReplyMention policy at the ordinary native reply callsite; direct MCA replies bypass it.
//! Source: Vencord NoReplyMention, copyright 2022 Vendicated and contributors, GPL-3.0-or-later.
use serde::{Deserialize, Serialize};
use crate::{
    config,
    message_action_locators::OrdinaryReply,
    message_actions::{
        self,
        official_locators::{ReplyAbi, TupleReply},
    },
};
use embercord_core::{Preference, Profile};
use embercord_features::no_reply_mention::{self as policy, Options};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

const ID: &str = "NoReplyMention";
type Reply = unsafe extern "C" fn(*mut c_void, u64, bool, bool, *mut c_void, *mut c_void);
enum Original {
    Explicit(Reply),
    Tuple(TupleReply),
}
struct Symbols {
    original: Original,
    window_shift: usize,
    source: Source,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);
#[derive(Serialize, Deserialize)]
enum Source {
    Legacy,
    Official(message_actions::official_reply::Prepared),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    ordinary: OrdinaryReply,
    source: Source,
}
impl Prepared {
    pub(crate) fn ordinary_reply(&self) -> OrdinaryReply {
        self.ordinary
    }
}

pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

pub fn enabled(profile: &Profile) -> bool {
    profile.plugins.get(ID).map_or_else(
        || config::default_enabled(ID),
        |preference| preference.requested_enabled,
    )
}
fn boolean(preference: Option<&Preference>, name: &str, default: bool) -> bool {
    preference
        .and_then(|p| p.settings.get(name))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(default)
}
fn text<'a>(preference: Option<&'a Preference>, name: &str, default: &'a str) -> &'a str {
    preference
        .and_then(|p| p.settings.get(name))
        .and_then(serde_json::Value::as_str)
        .unwrap_or(default)
}

/// Read-only cache projection needed by the source policy. Implementations must keep their native
/// lease alive while reading; only owned role IDs leave that lease. No lookup may issue a request.
/// Outer None means unsupported/unavailable; an absent cached guild/member is a known empty value.
pub trait ReplyStore {
    fn guild(&self, channel_id: u64) -> Option<Option<u64>>;
    fn roles(&self, guild_id: u64, user_id: u64) -> Option<Vec<String>>;
}
impl ReplyStore for message_actions::StoreLease<'_> {
    fn guild(&self, channel_id: u64) -> Option<Option<u64>> {
        message_actions::StoreLease::guild(self, channel_id)
    }
    fn roles(&self, guild_id: u64, user_id: u64) -> Option<Vec<String>> {
        message_actions::StoreLease::roles(self, guild_id, user_id)
    }
}

/// Shared by ordinary reply and MCA. `shift` is the caller's source-equivalent Shift argument;
/// ordinary reply supplies the raw native modifier, while MCA applies its own requireModifier rule.
/// No profile snapshot, Store lease or native Message is acquired by this borrowed policy helper.
pub fn should_mention<S: ReplyStore + ?Sized>(
    profile: &Profile,
    author: u64,
    channel_id: u64,
    store: &S,
    shift: bool,
) -> Option<bool> {
    if !enabled(profile) {
        return None;
    }
    let preference = profile.plugins.get(ID);
    let defaults = Options::default();
    let options = Options {
        user_list: text(preference, "userList", defaults.user_list),
        role_list: text(preference, "roleList", defaults.role_list),
        should_ping_listed: boolean(preference, "shouldPingListed", defaults.should_ping_listed),
        inverse_shift_reply: boolean(
            preference,
            "inverseShiftReply",
            defaults.inverse_shift_reply,
        ),
    };
    let author_id = author.to_string();
    // Source String.includes is deliberately not tokenized or normalized. Listed users and DMs
    // never fetch member roles; a missing cached guild/member supplies an empty explicit-role list.
    let (guild, roles) = if options.user_list.contains(&author_id) {
        (false, Vec::new())
    } else if let Some(guild) = store.guild(channel_id)? {
        (true, store.roles(guild, author)?)
    } else {
        (false, Vec::new())
    };
    Some(policy::should_mention(
        options,
        &author_id,
        guild,
        shift,
        || roles.iter().map(String::as_str),
    ))
}

/// Consume already validated shared metadata, without rescanning or native calls.
pub(crate) fn prepare(image: &Image<'_>, found: OrdinaryReply) -> Result<Prepared, String> {
    let call = image
        .read(found.call, 5)
        .ok_or("ordinary reply call unavailable")?;
    if x86::call_target(image, call, found.call).map(|(_, target)| target) != Some(found.target)
        || !image.is_function(found.target)
        || found.window_shift == 0
        || found.window_shift > 1024 * 1024
    {
        return Err("ordinary reply call or Shift metadata changed".into());
    }
    Ok(Prepared {
        ordinary: found,
        source: Source::Legacy,
    })
}

/// Attach once during the shared suspended startup phase, after reference discovery is released.
pub(crate) fn attach_prepared(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if SYMBOLS.get().is_some() {
        return Err("NoReplyMention already installed".into());
    }
    let Prepared {
        ordinary: found,
        source,
    } = prepared;
    // SAFETY: shared metadata validates the ABI for the selected ordinary callsite.
    // MCA calls the original entry directly.
    let (original, hook) = unsafe {
        match &source {
            Source::Official(official) if official.metadata().abi == ReplyAbi::Tuple => (
                Original::Tuple(std::mem::transmute::<usize, TupleReply>(found.target)),
                replied_tuple as *const () as usize,
            ),
            _ => (
                Original::Explicit(std::mem::transmute::<usize, Reply>(found.target)),
                replied as *const () as usize,
            ),
        }
    };
    SYMBOLS
        .set(Symbols {
            original,
            window_shift: found.window_shift,
            source,
        })
        .map_err(|_| "NoReplyMention already installed")?;
    // SAFETY: startup owns this validated callsite and no client thread executes it during patching.
    unsafe { image.hook_call(found.call, &[], hook) }.map_err(|error| error.to_string())?;
    READY.store(true, Ordering::Release);
    Ok(())
}

/// Prepare the additive official shared projection without attachment/publication.
pub(crate) fn prepare_official_scanned(
    scan: &crate::reference_scan::ReferenceScan<'_, '_>,
    menu: &crate::context_menu_official_locators::Metadata,
    contribution: &crate::context_menu_official_locators::ContributionMetadata,
) -> Result<Prepared, String> {
    let official = message_actions::official_reply::prepare_scanned(scan, menu, contribution)?;
    let mut prepared = prepare(scan, official.metadata().ordinary_reply)?;
    prepared.source = Source::Official(official);
    Ok(prepared)
}

fn forward_resolved(
    original_mention: bool,
    resolve: impl FnOnce() -> Option<bool>,
    forward: impl FnOnce(bool),
) {
    let mention = catch_unwind(AssertUnwindSafe(resolve))
        .ok()
        .flatten()
        .unwrap_or(original_mention);
    // Resolver/profile/native leases have all ended, including unwind.
    forward(mention);
}

/// SAFETY: `target` comes from the original ordinary reply under its native UI lease.
unsafe fn resolve_mention(
    symbols: &Symbols,
    [view, window, context]: [*mut c_void; 3],
    message_id: u64,
) -> Option<bool> {
    let profile = config::snapshot();
    if !enabled(&profile) || window.is_null() {
        return None;
    }
    // Ordinary reply uses its original raw native Shift bit. MCA keeps its existing
    // normalized Shift policy and calls the original entry directly.
    let shift = unsafe { window.cast::<u8>().add(symbols.window_shift).read() } & 1 != 0;
    match &symbols.source {
        Source::Legacy => unsafe {
            message_actions::with_borrowed_chat_pane(view, window, context, |pane| {
                let facts = pane.rendered_facts(message_id)?;
                pane.with_store(|store| {
                    should_mention(&profile, facts.author, facts.channel_id, store, shift)
                })?
            })
            .flatten()
        },
        Source::Official(official) => unsafe {
            official
                .with_policy(view, window, context, message_id, |facts, store| {
                    should_mention(&profile, facts.author_id, facts.channel_id, store, shift)
                })
                .flatten()
        },
    }
}
unsafe extern "C" fn replied(
    view: *mut c_void,
    message_id: u64,
    original_mention: bool,
    show_toggle: bool,
    window: *mut c_void,
    context: *mut c_void,
) {
    let Some(
        symbols @ Symbols {
            original: Original::Explicit(original),
            ..
        },
    ) = SYMBOLS.get()
    else {
        return;
    };
    // SAFETY: this hook replaces the verified six-argument call only.
    forward_resolved(
        original_mention,
        || unsafe { resolve_mention(symbols, [view, window, context], message_id) },
        |mention| unsafe { original(view, message_id, mention, show_toggle, window, context) },
    );
}

unsafe extern "C" fn replied_tuple(
    tuple: *const [*mut c_void; 3],
    message_id: u64,
    original_mention: bool,
    show_toggle: bool,
) {
    let Some(
        symbols @ Symbols {
            original: Original::Tuple(original),
            ..
        },
    ) = SYMBOLS.get()
    else {
        return;
    };
    // SAFETY: the current ordinary dispatcher lends the complete three-pointer tuple.
    // Keep its address and all original inputs apart from the resolved mention flag.
    forward_resolved(
        original_mention,
        || unsafe { resolve_mention(symbols, *tuple.as_ref()?, message_id) },
        |mention| unsafe { original(tuple, message_id, mention, show_toggle) },
    );
}

#[cfg(test)]
mod official_forward_tests {
    use super::*;
    use std::cell::RefCell;
    #[derive(Debug, PartialEq, Eq)]
    struct Forwarded {
        view: usize,
        id: u64,
        mention: bool,
        toggle: bool,
        window: usize,
        context: usize,
    }
    thread_local! {static CALLS:RefCell<Vec<Forwarded>>=const{RefCell::new(Vec::new())};static ORDER:RefCell<Vec<&'static str>>=const{RefCell::new(Vec::new())};}
    unsafe extern "C" fn original(
        view: *mut c_void,
        id: u64,
        mention: bool,
        toggle: bool,
        window: *mut c_void,
        context: *mut c_void,
    ) {
        ORDER.with(|o| o.borrow_mut().push("original"));
        CALLS.with(|c| {
            c.borrow_mut().push(Forwarded {
                view: view as usize,
                id,
                mention,
                toggle,
                window: window as usize,
                context: context as usize,
            })
        });
    }
    struct Lease;
    impl Drop for Lease {
        fn drop(&mut self) {
            ORDER.with(|o| o.borrow_mut().push("release"));
        }
    }
    #[test]
    fn ordinary_forward_preserves_arguments_and_falls_back_after_release() {
        CALLS.with(|c| c.borrow_mut().clear());
        ORDER.with(|o| o.borrow_mut().clear());
        let mut tokens = [0u64; 3];
        let [view, window, context] = tokens.each_mut().map(|token| (token as *mut u64).cast());
        let forward = |mention| unsafe { original(view, 17, mention, false, window, context) };
        forward_resolved(
            true,
            || {
                let _lease = Lease;
                Some(false)
            },
            forward,
        );
        forward_resolved(true, || None, forward);
        forward_resolved(
            true,
            || {
                let _lease = Lease;
                panic!("fixture unavailable policy")
            },
            forward,
        );
        let expected = |mention| Forwarded {
            view: view as usize,
            id: 17,
            mention,
            toggle: false,
            window: window as usize,
            context: context as usize,
        };
        CALLS.with(|c| {
            assert_eq!(
                &*c.borrow(),
                &[expected(false), expected(true), expected(true)]
            )
        });
        ORDER.with(|o| {
            assert_eq!(
                &*o.borrow(),
                &["release", "original", "original", "release", "original"]
            )
        });
    }
}

