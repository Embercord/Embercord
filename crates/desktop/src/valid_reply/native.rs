//! Native quote context and UI-lane read. No message bodies or native owners
//! are retained. The renderer rechecks each source before it may use it.
mod hover;
mod late;
mod model;
use serde::{Deserialize, Serialize};
use super::{
    Reference,
    cache::{self, Projection, QuoteState},
    lane::{Binding, Current, Lane, Owner, Source},
    quote::{self, QuoteContext},
    render::{self, Key, Render, Renderer},
};
use crate::{
    composer_draft::WorkspacePrepared,
    gpui::RcFnVtbl,
    input,
    message_actions::official_store::{Lease, MessageReadError, MessageReader, MessageState},
    message_click_runtime as messages,
    message_logger_edited_marker::conversion,
    message_policy_official::AccountReader,
    reference_scan::ReferenceScan,
    workspace_route,
};
pub(crate) use hover::{finish as finish_frame, observe_paint};
use phoenix_hook::image::Image;
use std::num::NonZeroU64;
use std::{
    ffi::c_void,
    panic::catch_unwind,
    ptr,
    sync::{
        LazyLock, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

type Context = unsafe extern "C" fn(*mut u8, *mut u8, *mut u8) -> *mut u8;
type Builder = unsafe extern "C" fn(*mut u8, *mut u8) -> *mut u8;
type Fallback = unsafe extern "C" fn(*mut u8, *const c_void, *const u8) -> *mut u8;
crate::fn_ptr_addr!(Fallback, fallback_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    projection: Projection,
    hover: hover::Prepared,
    model: model::Prepared,
    renderer: Renderer,
    quote: QuoteContext,
    #[serde(with = "fallback_addr")]
    fallback: Fallback,
    conversion: conversion::Prepared,
    workspace: WorkspacePrepared,
    messages: MessageReader,
    account: AccountReader,
    #[cfg(feature = "native-development-hooks")]
    fixture: Option<NonZeroU64>,
    #[cfg(feature = "native-development-hooks")]
    negative_trial: bool,
}

static HOST: OnceLock<Prepared> = OnceLock::new();
// Quote preparation may precede the UI callback on a different thread.
// Keep only checked IDs in the shared index. No native calls under its lock.
static ROWS: LazyLock<Mutex<Lane>> = LazyLock::new(|| Mutex::new(Lane::new(true)));
static HAS_QUOTES: AtomicBool = AtomicBool::new(false);
fn lane<T>(f: impl FnOnce(&mut Lane) -> T) -> T {
    f(&mut ROWS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner))
}
#[cfg(feature = "native-development-hooks")]
static FIXTURE: OnceLock<Current> = OnceLock::new();
#[cfg(feature = "native-development-hooks")]
static SETTLED: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "native-development-hooks")]
fn trial_minute() -> Option<NonZeroU64> {
    std::env::var("EMBERCORD_OFFICIAL_VALID_REPLY_FIXTURE")
        .ok()?
        .parse()
        .ok()
}

pub(crate) fn requested() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if trial_minute().is_some() {
        return true;
    }
    crate::config::active_profile(embercord_features::valid_reply::ID).is_some()
}

pub(crate) fn notice(checked: bool) -> Option<&'static str> {
    (checked != HOST.get().is_some()).then_some("Restart Phoenix to apply this change.")
}

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    messages: &messages::Prepared,
    workspace: WorkspacePrepared,
) -> Result<Prepared, String> {
    let (projection, renderer) = messages
        .quote_projection(scan)
        .ok_or("ValidReply message or clone layout changed")?;
    let quote = quote::prepare_scanned(scan)?;
    let target = crate::native_layout_read::call(scan, renderer.call_site(), 0)
        .ok_or("ValidReply stock fallback changed")?;
    let account = messages
        .account_reader()
        .ok_or("Quote account projection unavailable")?;
    let messages = messages
        .message_reader()
        .ok_or("Quote source unavailable")?;
    Ok(Prepared {
        // SAFETY: the two independent complete callers and callees are
        // validated by renderer and quote before an ABI is constructed.
        fallback: unsafe { std::mem::transmute::<usize, Fallback>(target) },
        conversion: conversion::prepare(scan).ok_or("Shared quote conversion unavailable")?,
        projection,
        hover: hover::prepare(scan).ok_or("ValidReply hit testing unavailable")?,
        model: model::prepare(scan, renderer.call_site())
            .ok_or("ValidReply row reuse unavailable")?,
        renderer,
        quote,
        workspace,
        messages,
        account,
        #[cfg(feature = "native-development-hooks")]
        fixture: trial_minute(),
        #[cfg(feature = "native-development-hooks")]
        negative_trial: trial_minute().is_some()
            && std::env::var("EMBERCORD_OFFICIAL_VALID_REPLY_NEGATIVE").as_deref() == Ok("1"),
    })
}

pub(crate) fn attach(image: &Image<'static>, host: Prepared) -> Result<(), String> {
    if !input::owned_mouse_down_available()
        || !messages::available()
        || !crate::command_runtime::ready()
    {
        return Err("ValidReply requires native input, messages and commands".into());
    }
    #[cfg(feature = "native-development-hooks")]
    if host.fixture.is_some() && !crate::command_runtime::no_send_guard_status().0 {
        return Err("ValidReply test preview requires the no-send guard".into());
    }
    let site = host.renderer.call_site();
    let target = host.fallback as usize;
    let bytes = image.read(site, 5).ok_or("Missing quote call")?;
    if phoenix_hook::x86::call_target(image, bytes, site) != Some((5, target)) {
        return Err("Stock quote continuation changed".into());
    }
    let plain = host.quote.plain_site;
    let original = host.quote.plain_target;
    if crate::native_layout_read::call_at(image, plain) != Some(original) {
        return Err("Stock passive quote continuation changed".into());
    }
    let group = host.quote.site();
    let setter = host.quote.target();
    if crate::native_layout_read::call_at(image, group) != Some(setter) {
        return Err("Stock quote context changed".into());
    }
    let model = host.model;
    if !model.matches(image) {
        return Err("ValidReply cached rows already in use".into());
    }
    let hover = host.hover;
    if !hover.matches(image) {
        return Err("ValidReply hit testing already in use".into());
    }
    host.conversion.attach(image)?;
    #[cfg(feature = "native-development-hooks")]
    if host.fixture.is_some() {
        receipt(1);
    }
    HOST.set(host)
        .map_err(|_| "Quote handler already installed")?;
    hover.attach(image)?;
    model.attach(image)?;
    // SAFETY: all signed call sites are unchanged and startup is still suspended.
    if unsafe { image.hook_call(group, &[], context as *const () as usize) }
        .map_err(|e| e.to_string())?
        != setter
    {
        return Err("Quote context changed during startup".into());
    }
    if unsafe { image.hook_call(plain, &[], passive as *const () as usize) }
        .map_err(|e| e.to_string())?
        != original
    {
        return Err("Passive quote changed during startup".into());
    }
    if unsafe { image.hook_call(site, &[], fallback as *const () as usize) }
        .map_err(|e| e.to_string())?
        != target
    {
        return Err("Stock quote changed during startup".into());
    }
    Ok(())
}

// The actual stock result wins. A positive lookup discovered after this
// quote was built may supply a temporary owned clone only on a native miss.
unsafe extern "C" fn fallback(
    output: *mut u8,
    state: *const c_void,
    original: *const u8,
) -> *mut u8 {
    let host = HOST.get().expect("prepared before attachment");
    #[cfg(feature = "native-development-hooks")]
    if let Some(minute) = host.fixture
        && !output.is_null()
        && !original.is_null()
        && !state.is_null()
        && crate::command_runtime::no_send_guard_status().0
        && catch_unwind(|| unsafe { host.local_preview(minute, output, state, original) })
            .ok()
            .flatten()
            .is_some()
    {
        return output;
    }
    let result = unsafe { (host.fallback)(output, state, original) };
    if result != output || output.is_null() || original.is_null() || state.is_null() {
        return result;
    }
    let _ = catch_unwind(|| unsafe {
        let base = cache::identity(original)?;
        let account = host.account.read(state)?;
        let miss = output.cast::<u64>().read_unaligned() == 2;
        let effective = if miss { original } else { output.cast_const() };
        let Some(quote) = host
            .projection
            .inspect_original(effective, base)
            .filter(|q| q.reference.channel == base.channel && q.reference != base)
        else {
            lane(|lane| lane.unmount(base));
            return None;
        };
        let key = Key {
            base,
            reference: quote.reference,
        };
        let current = Current { account, key };
        if quote.state == QuoteState::Loaded {
            late::ARRIVAL.observe(|| Some(quote.reference));
        }
        let published = lane(|lane| lane.publication(current));
        if miss
            && quote.state == QuoteState::Unloaded
            && published == Some(Source::ConfirmedUnavailable)
            && host
                .messages
                .with_canonical_message(state, base.channel.get(), base.message.get(), |fresh| {
                    host.renderer.unavailable(
                        &host.projection,
                        Render { original, output },
                        key,
                        fresh,
                    )
                })
                .ok()
                .flatten()
                .is_some()
        {
            lane(|lane| lane.rendered(current));
            return Some(());
        }
        if miss
            && quote.state == QuoteState::Unloaded
            && let Some(Source::Quote(donor)) = published
            && host
                .messages
                .with_canonical_message(state, donor.channel.get(), donor.message.get(), |source| {
                    host.renderer.recover(
                        &host.projection,
                        Render { original, output },
                        key,
                        source,
                        donor,
                    )
                })
                .ok()
                .flatten()
                .is_some()
        {
            lane(|lane| lane.rendered(current));
            return Some(());
        }
        #[cfg(feature = "native-development-hooks")]
        if SETTLED.load(Ordering::Acquire)
            && FIXTURE.get() == Some(&current)
            && quote.state == QuoteState::Loaded
        {
            receipt(128);
        }
        lane(|lane| lane.observe(current, quote.state))?;
        if quote.state == QuoteState::Unloaded {
            HAS_QUOTES.store(true, Ordering::Release);
        }
        Some(())
    });
    result
}

/// # Safety
/// The shared 101989 finalizer lends this input only until the original
/// call. Return a copied snowflake, never an address into the element.
pub(crate) unsafe fn pending(args: *const u8) -> Option<NonZeroU64> {
    let host = HOST.get()?;
    if args.is_null() || !HAS_QUOTES.load(Ordering::Acquire) {
        return None;
    }
    catch_unwind(|| unsafe {
        let base = pending_name(&host.quote, args)?;
        #[cfg(feature = "native-development-hooks")]
        if host.fixture.is_some() {
            receipt(1024);
        }
        Some(base)
    })
    .ok()
    .flatten()
}

pub(super) unsafe fn pending_name(quote: &QuoteContext, args: *const u8) -> Option<NonZeroU64> {
    let payload = unsafe { args.add(0x70).cast::<*const u8>().read_unaligned() };
    if payload.is_null() {
        return None;
    }
    let interaction = unsafe { payload.add(0x70).cast::<*const u8>().read_unaligned() };
    if interaction.is_null() {
        return None;
    }
    unsafe { quote.read_name(interaction.add(0x168)) }
}

// This branch builds the parent of the localized reply text without the
// usual named wrapper. Join only to a currently unloaded base. The signed
// helper can replace the parent while applying the reference variant.
unsafe extern "C" fn passive(node: *mut u8, bundle: *mut u8) -> *mut u8 {
    let host = HOST.get().expect("prepared before attachment");
    let original = unsafe { std::mem::transmute::<usize, Builder>(host.quote.plain_target) };
    #[cfg(feature = "native-development-hooks")]
    if host.fixture.is_some() && HAS_QUOTES.load(Ordering::Acquire) {
        receipt(262144);
    }
    let preview = if HAS_QUOTES.load(Ordering::Acquire) {
        unsafe { quote::passive_id(bundle) }
    } else {
        None
    };
    let result = unsafe { original(node, bundle) };
    let Some(preview) = preview.filter(|_| !result.is_null()) else {
        return result;
    };
    let id = preview.base;
    let insertion = catch_unwind(|| {
        #[cfg(feature = "native-development-hooks")]
        if host.fixture.is_some() {
            receipt(16384);
            if let Some(selected) = FIXTURE.get() {
                if id == selected.key.base.message {
                    receipt(32768);
                }
                if preview.target == selected.key.reference.message {
                    receipt(524288);
                }
            }
        }
        lane(|lane| lane.unloaded(id)).filter(|binding| preview.matches(binding.current.key))?;
        let tag = quote::passive_tag(id);
        Some((tag, crate::gpui::alloc_bytes(1, tag.len())?))
    })
    .ok()
    .flatten();
    let Some((tag, bytes)) = insertion else {
        return result;
    };
    // SAFETY: the stock group setter consumes one native String and the
    // fresh parent. Its inline context tag is independent of localized text.
    let mut name = [tag.len(), bytes as usize, tag.len()];
    let setter = unsafe { std::mem::transmute::<usize, Builder>(host.quote.setter) };
    let named = unsafe {
        ptr::copy_nonoverlapping(tag.as_ptr(), bytes, tag.len());
        setter(result, name.as_mut_ptr().cast())
    };
    #[cfg(feature = "native-development-hooks")]
    if host.fixture.is_some() {
        receipt(65536);
    }
    named
}

// The group branch may perform an earlier conversion. Borrow its
// SharedString before ownership moves. The finalizer also checks for an
// existing listener, so the two paths cannot double-register on one Div.
unsafe extern "C" fn context(output: *mut u8, source: *mut u8, name: *mut u8) -> *mut u8 {
    let host = HOST.get().expect("prepared before attachment");
    let original = unsafe { std::mem::transmute::<usize, Context>(host.quote.target()) };
    let id = if HAS_QUOTES.load(Ordering::Acquire) && !name.is_null() {
        catch_unwind(|| unsafe { host.quote.read_name(name) })
            .ok()
            .flatten()
    } else {
        None
    };
    let result = unsafe { original(output, source, name) };
    if result == output && id.is_some() {
        #[cfg(feature = "native-development-hooks")]
        if host.fixture.is_some() {
            receipt(2097152);
        }
        unsafe { converted(id, output) };
    }
    result
}

/// # Safety
/// Only the completed output of the signed finalizer may be passed here.
/// It is still exclusively held by its builder, before native hit testing.
pub(crate) unsafe fn converted(pending: Option<NonZeroU64>, out: *mut u8) {
    let Some(host) = HOST.get() else { return };
    if out.is_null() || !HAS_QUOTES.load(Ordering::Acquire) {
        return;
    }
    let _ = catch_unwind(|| unsafe {
        let layout = &crate::gpui::layout()?.div;
        if layout.size != conversion::DIV_BYTES || layout.interactivity != 8 {
            return None;
        }
        #[cfg(feature = "native-development-hooks")]
        if host.fixture.is_some() {
            receipt(512);
        }
        let owner = out
            .add(layout.interactivity)
            .cast::<*mut u8>()
            .read_unaligned();
        if owner.is_null() {
            return None;
        }
        let group = host.quote.base(owner);
        let element = input::named_element(owner, quote::parse_name).flatten();
        // The stock element ID alone can also name a loaded rich preview.
        let id = pending.or(group)?;
        if [pending, group, element]
            .into_iter()
            .flatten()
            .any(|other| other != id)
        {
            return None;
        }
        #[cfg(feature = "native-development-hooks")]
        if host.fixture.is_some() {
            if group.is_some() {
                receipt(2048);
            }
        }
        let binding = lane(|lane| lane.unloaded(id))?;
        #[cfg(feature = "native-development-hooks")]
        if FIXTURE.get() == Some(&binding.current) {
            receipt(8192);
        }
        let attached = input::bind_move_before_prepaint(owner, &MOVE, binding);
        #[cfg(feature = "native-development-hooks")]
        if attached && FIXTURE.get() == Some(&binding.current) {
            receipt(8);
        }
        Some(attached)
    });
}

unsafe extern "C" fn discard(_: *mut Binding) {}
static MOVE: RcFnVtbl = RcFnVtbl {
    drop_in_place: discard as *const c_void,
    size: size_of::<Binding>(),
    align: align_of::<Binding>(),
    call_once: motion as *const c_void,
    call_mut: motion as *const c_void,
    call: motion as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn motion(
    binding: *const Binding,
    _: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if phase != 1 || binding.is_null() || hitbox.is_null() || window.is_null() || app.is_null() {
        return;
    }
    let _ = catch_unwind(|| unsafe {
        let binding = binding.read();
        let inside = input::mouse_hitbox_hovered(hitbox, window);
        #[cfg(feature = "native-development-hooks")]
        if FIXTURE.get() == Some(&binding.current) {
            receipt(if inside { 32 } else { 16 });
        }
        resolve(binding, inside, window, app, None);
    });
}

unsafe fn resolve(
    binding: Binding,
    inside: bool,
    window: *mut c_void,
    app: *mut c_void,
    retry: Option<late::Retry>,
) {
    let _ = catch_unwind(|| unsafe {
        if !inside {
            late::ARRIVAL.leave(binding);
            lane(|lane| lane.leave(binding));
            return None;
        }
        if retry.is_none() && !lane(|lane| lane.can_enter(binding)) {
            return None;
        }
        // Verify the live route before reserving. Keep the reservation outside
        // all native borrows so even a failed read releases it exactly once.
        let mut pending = None;
        let result = catch_unwind(std::panic::AssertUnwindSafe(|| {
            HOST.get()?
                .lookup(window, app, binding, retry, &mut pending)
        }))
        .unwrap_or(None);
        let read = pending?;
        // Never reuse the initiating window's selection for publication.
        // Acquire fresh scalar facts and release the Store before settling.
        let live = catch_unwind(|| {
            HOST.get()?
                .with_live(window, app, binding.current, |owner, _| Some(owner))
        })
        .unwrap_or(None);
        let found = match result {
            Some(Lookup::Found(source)) => Some(source),
            Some(Lookup::Missing) if retry.is_none() => {
                if let Some(owner) = live {
                    let route = read.request.preview().view.route;
                    late::ARRIVAL.arm(late::Retry {
                        binding,
                        owner,
                        route,
                    });
                }
                None
            }
            _ => None,
        };
        let redraw = lane(|lane| {
            #[cfg(feature = "native-development-hooks")]
            if HOST.get().is_some_and(|host| host.negative_trial)
                && FIXTURE.get() == Some(&binding.current)
                && found == Some(Source::Quote(binding.current.key.base))
            {
                use super::{AroundItem, AroundResponse};
                static FIRST: AtomicBool = AtomicBool::new(true);
                if FIRST.swap(false, Ordering::AcqRel) {
                    receipt(1048576);
                    // A borrowed, unrelated first ID. It must not be used
                    // as a substitute and cannot establish unavailability.
                    let unrelated = AroundItem {
                        reference: binding.current.key.base,
                        message: Source::Ring,
                    };
                    return lane.settle_response(
                        binding,
                        read,
                        live,
                        AroundResponse::Items(vec![Some(unrelated)]),
                    );
                }
                return lane.settle(binding, read, live, Some(Source::ConfirmedUnavailable));
            }
            lane.settle(binding, read, live, found)
        });
        #[cfg(feature = "native-development-hooks")]
        if FIXTURE.get() == Some(&binding.current) {
            if redraw {
                SETTLED.store(true, Ordering::Release);
            }
            receipt(if redraw { 64 } else { 256 });
        }
        if redraw {
            model::PUBLISHED.store(true, Ordering::Release);
            crate::refresh::redraw();
        }
        Some(())
    });
}

enum Lookup {
    Found(Source),
    Missing,
}

impl Prepared {
    // All pointers are fresh from a GPUI event or its finished draw. Each
    // closure returns a scalar source only, releasing its borrow in order.
    unsafe fn lookup(
        &self,
        window: *mut c_void,
        app: *mut c_void,
        binding: Binding,
        retry: Option<late::Retry>,
        pending: &mut Option<super::AroundRead>,
    ) -> Option<Lookup> {
        let current = binding.current;
        let key = current.key;
        unsafe {
            self.with_live(window, app, current, |owner, lease| {
                let read = lane(|lane| {
                    if let Some(retry) = retry
                        && (retry.binding != binding
                            || retry.owner != owner
                            || !lane.resume(binding, owner, retry.route))
                    {
                        return None;
                    }
                    lane.enter(binding, owner)
                })?;
                let valid = read.limit == 1
                    && read.retries == 2
                    && read.request.reference() == key.reference;
                *pending = Some(read);
                if !valid {
                    return None;
                }
                let candidates = lane(|lane| lane.candidates(binding));
                self.find(current, lease, &candidates)
            })
        }
    }

    /// Keep a live Window and App for this call only. A missing selection,
    /// mismatched account or inaccessible store cannot validate the owner.
    unsafe fn with_live<R>(
        &self,
        window: *mut c_void,
        app: *mut c_void,
        current: Current,
        project: impl FnOnce(Owner, &Lease<'_>) -> Option<R>,
    ) -> Option<R> {
        let key = current.key;
        let window_key = messages::official_window_key(window)?;
        unsafe {
            workspace_route::with_official_context(window, app, |selection, context| {
                if selection.channel != Some(key.base.channel.get()) {
                    return Ok(None);
                }
                Ok(self
                    .workspace
                    .with_store(context, |arc| {
                        messages::with_account_messages(arc, |account, lease| {
                            if account != current.account {
                                return None;
                            }
                            let owner = Owner {
                                window: window_key,
                                workspace: selection.workspace,
                                channel: key.base.channel,
                            };
                            project(owner, lease)
                        })
                    })
                    .flatten())
            })
            .ok()
            .flatten()
        }
    }

    fn find(
        &self,
        current: Current,
        lease: &Lease<'_>,
        candidates: &[Reference],
    ) -> Option<Lookup> {
        let key = current.key;
        let quote = self.projection.inspect(lease, key.base)?;
        if quote.reference != key.reference || key.base.channel != key.reference.channel {
            return None;
        }
        // A newly resolved canonical copy can arrive after this row
        // was built. Recheck the nested target before publishing a hint.
        if quote.state == QuoteState::Loaded {
            return self
                .exact_nested(lease, key.base, key.reference)
                .then_some(Lookup::Found(Source::Quote(key.base)));
        }
        if quote.state == QuoteState::Deleted {
            return Some(Lookup::Found(Source::ConfirmedUnavailable));
        }
        if quote.state != QuoteState::Unloaded {
            return None;
        }
        if self
            .projection
            .cached_target(lease, key.base, key.reference)
            .is_some()
        {
            return Some(Lookup::Found(Source::Ring));
        }
        if let Some(base) = candidates
            .iter()
            .copied()
            .find(|&base| base != key.base && self.exact_nested(lease, base, key.reference))
        {
            return Some(Lookup::Found(Source::Quote(base)));
        }
        // Only a genuine absence can wait for an arrival. An invalid,
        // mismatched or unsent record is not a cache miss.
        // SAFETY: exactly the same canonical reader and clean immutable
        // Store lease as the projection. No native value leaves the call.
        let result = unsafe {
            self.messages.with_canonical_message(
                lease.source_state(),
                key.reference.channel.get(),
                key.reference.message.get(),
                |_| (),
            )
        };
        matches!(result, Err(MessageReadError::NotCached)).then_some(Lookup::Missing)
    }

    fn exact_nested(&self, lease: &Lease<'_>, base: Reference, reference: Reference) -> bool {
        if base.channel != reference.channel {
            return false;
        }
        // SAFETY: native pointer is inspected only under the current reader's lease.
        unsafe {
            lease
                .with_message(base.channel.get(), base.message.get(), |source, message| {
                    if message.state != MessageState::Sent {
                        return None;
                    }
                    render::loaded_target(&self.projection, source, base, reference)?;
                    Some(())
                })
                .is_some()
        }
    }
}

// Development records contain only which stages ran. Never serialize
// the account, selected minute, channel, base, reference or quote text.
#[cfg(feature = "native-development-hooks")]
fn receipt(bit: u32) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEEN: AtomicU32 = AtomicU32::new(0);
    let previous = SEEN.fetch_or(bit, Ordering::Relaxed);
    if previous & bit == 0
        && let Ok(dir) = embercord_core::data_directory()
    {
        let _ = std::fs::write(
            dir.join("valid-reply-trial.json"),
            (previous | bit).to_string(),
        );
    }
}

#[cfg(feature = "native-development-hooks")]
impl Prepared {
    /// One local, already-renderable reply chosen by its visible minute.
    /// No clipboard, message content or identifier is needed at launch.
    unsafe fn local_preview(
        &self,
        minute: NonZeroU64,
        output: *mut u8,
        state: *const c_void,
        original: *const u8,
    ) -> Option<()> {
        let base = unsafe { cache::identity(original) }?;
        let timestamp = (base.message.get() >> 22).checked_add(1_420_070_400_000)?;
        if timestamp / 60_000 != minute.get() {
            return None;
        }
        receipt(2);
        let account = unsafe { self.account.read(state) }?;
        let quote = unsafe { self.projection.inspect_original(original, base) }?;
        if quote.reference.channel != base.channel || quote.reference == base {
            return None;
        }
        let key = Key {
            base,
            reference: quote.reference,
        };
        let current = Current { account, key };
        if FIXTURE.get().is_some_and(|bound| *bound != current) {
            return None;
        }
        if SETTLED.load(Ordering::Acquire) {
            receipt(131072);
            if quote.state == QuoteState::Unloaded {
                return None;
            }
            if lane(|rows| rows.publication(current)) == Some(Source::Quote(base)) {
                receipt(4096);
            }
        }
        match quote.state {
            QuoteState::Deleted => return None,
            QuoteState::Loaded => {
                let expected = if self.negative_trial {
                    Source::ConfirmedUnavailable
                } else {
                    Source::Quote(base)
                };
                if SETTLED.load(Ordering::Acquire)
                    && lane(|lane| lane.publication(current)) == Some(expected)
                    && unsafe {
                        self.messages.with_canonical_message(
                            state,
                            base.channel.get(),
                            base.message.get(),
                            |source| {
                                if self.negative_trial {
                                    return self.renderer.reconcile_unavailable(
                                        &self.projection,
                                        Render { original, output },
                                        key,
                                        source,
                                    );
                                }
                                self.renderer.reconcile_preview(
                                    &self.projection,
                                    Render { original, output },
                                    key,
                                    source,
                                )
                            },
                        )
                    }
                    .ok()
                    .flatten()
                    .is_some()
                {
                    lane(|lane| lane.rendered(current));
                    receipt(if self.negative_trial { 4096 } else { 1048576 });
                    return Some(());
                }
                unsafe {
                    self.renderer.placeholder(
                        &self.projection,
                        Render { original, output },
                        key,
                        false,
                    )
                }?;
            }
            QuoteState::Unloaded => {
                // Test a late cache fill. Lend the unmodified unloaded base
                // for this frame only if the real exact target is present.
                unsafe {
                    self.messages
                        .with_canonical_message(
                            state,
                            key.reference.channel.get(),
                            key.reference.message.get(),
                            |_| (),
                        )
                        .ok()?;
                    output.cast::<u64>().write_unaligned(2);
                }
            }
        }
        let _ = FIXTURE.set(current);
        lane(|lane| lane.observe(current, QuoteState::Unloaded));
        HAS_QUOTES.store(true, Ordering::Release);
        receipt(4);
        Some(())
    }
}

