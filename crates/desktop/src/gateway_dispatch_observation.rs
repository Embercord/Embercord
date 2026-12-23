//! Memory-only MessageLogger delivery for an enabled profile. Development
//! builds opt into observations separately and own all diagnostic writes.
//! The edit fixture can also join a proved accepted update to a visible native row.

use crate::{
    context_menu_official_locators::SelectedMessage,
    gateway_dispatch_locators,
    gateway_message_create::Forward,
    gateway_message_create_locators,
    message_actions::official_store::{ChannelContextReader, MessageReadError, MessageReader},
    message_click_runtime, message_logger_attachment_snapshot,
    message_logger_background::{self, CaptureOptions, DeleteBaseline, Delivery, EditBaseline},
    message_logger_logout,
    message_policy_official::AccountReader,
    reference_scan::ReferenceScan,
};
#[cfg(feature = "native-development-hooks")]
use crate::{
    message_logger_attachment_replay, message_logger_fixture,
    message_logger_watch::{Edit, EditOutcome},
};
use embercord_features::message_logger::{ChannelContext, MessageKey, OptionalSnowflake};
use phoenix_hook::{image::Image, x86};
use serde::{Deserialize, Serialize};
#[cfg(any(test, feature = "native-development-hooks"))]
use serde::de::IgnoredAny;
#[cfg(feature = "native-development-hooks")]
use std::sync::{
    Mutex,
    atomic::{AtomicU16, Ordering},
};
use std::{
    ffi::c_void,
    num::NonZeroU64,
    sync::{OnceLock, atomic::AtomicU8},
};
#[path = "gateway_dispatch_observation/current.rs"]
mod current;

#[cfg(feature = "native-development-hooks")]
const FLAG: &str = "EMBERCORD_OFFICIAL_GATEWAY_DISPATCH_OBSERVATION";
#[cfg(feature = "native-development-hooks")]
const UPDATE_ENVELOPE: &str = "EMBERCORD_OFFICIAL_GATEWAY_UPDATE_ENVELOPE";
#[cfg(feature = "native-development-hooks")]
const UPDATE_SNAPSHOT: &str = "EMBERCORD_OFFICIAL_GATEWAY_UPDATE_SNAPSHOT";
const DISPATCH: u8 = 1;
const CREATE: u8 = 2;
const DELETE: u8 = 4;
const UPDATE: u8 = 8;
#[cfg(feature = "native-development-hooks")]
const UPDATE_FORWARDED: u8 = 16;
const UPDATE_ACCEPTED: u8 = 32;
#[cfg(feature = "native-development-hooks")]
const UPDATE_IDENTIFIED: u8 = 64;
#[cfg(feature = "native-development-hooks")]
const UPDATE_EDIT_FIELDS: u8 = 128;
const UPDATE_SUCCESS: u64 = u64::MAX - 1;
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
#[cfg(feature = "native-development-hooks")]
const SNAPSHOT_CHANGED: u8 = 128;
#[cfg(any(test, feature = "native-development-hooks"))]
const READ_OUTCOMES: usize = MessageReadError::Panicked as usize + 1;

static MARKS: AtomicU8 = AtomicU8::new(0);
#[cfg(feature = "native-development-hooks")]
static SNAPSHOT_PROGRESS: AtomicU8 = AtomicU8::new(0);
#[cfg(feature = "native-development-hooks")]
static SNAPSHOTS: Mutex<SnapshotCounts> = Mutex::new(SnapshotCounts::EMPTY);
#[cfg(feature = "native-development-hooks")]
static WRITTEN: AtomicU16 = AtomicU16::new(0);
static UPDATE_INVOCATION: OnceLock<UpdateInvocation> = OnceLock::new();
static CREATE_INVOCATION: OnceLock<(Forward, AccountReader)> = OnceLock::new();
static DELETE_INVOCATION: OnceLock<(Forward, Background)> = OnceLock::new();

#[cfg(feature = "native-development-hooks")]
/// # Safety
/// The explicitly armed row fixture lends its retained native Message.
pub(crate) unsafe fn fixture_attachment_snapshot(
    message: *const u8,
    key: MessageKey,
) -> message_logger_fixture::AttachmentProbe {
    use message_logger_fixture::AttachmentProbe;
    let Some(invocation) = UPDATE_INVOCATION.get() else {
        return AttachmentProbe::Unavailable;
    };
    let Some(source) = invocation.background else {
        return AttachmentProbe::Unavailable;
    };
    // SAFETY: the armed fixture lends its complete immutable native Message.
    let Some(attachments) = (unsafe { source.attachments.copy(message, key) })
        .filter(|attachments| !attachments.is_empty())
    else {
        return AttachmentProbe::Unavailable;
    };
    if let Some(replay) = invocation.attachment_replay
        && unsafe {
            replay.with_attachments(key, &attachments, |vector| !vector.as_ptr().is_null())
        } == Some(true)
    {
        AttachmentProbe::Decoded
    } else {
        AttachmentProbe::Copied
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Background {
    account: AccountReader,
    messages: MessageReader,
    deletion_facts: crate::message::DeletionFacts,
    channels: Option<ChannelContextReader>,
    attachments: message_logger_attachment_snapshot::Reader,
}

struct UpdateInvocation {
    original: Forward,
    #[cfg(feature = "native-development-hooks")]
    snapshot: Option<MessageReader>,
    #[cfg(feature = "native-development-hooks")]
    watch: Option<AccountReader>,
    background: Option<Background>,
    #[cfg(feature = "native-development-hooks")]
    attachment_replay: Option<message_logger_attachment_replay::Prepared>,
    #[cfg(feature = "native-development-hooks")]
    snapshots_remaining: AtomicU8,
}

#[cfg(any(test, feature = "native-development-hooks"))]
#[derive(Clone, Copy)]
struct SnapshotCounts {
    accepted: u8,
    changed: bool,
    prior: [u8; READ_OUTCOMES],
    current: [u8; READ_OUTCOMES],
}

#[cfg(any(test, feature = "native-development-hooks"))]
impl SnapshotCounts {
    const EMPTY: Self = Self {
        accepted: 0,
        changed: false,
        prior: [0; READ_OUTCOMES],
        current: [0; READ_OUTCOMES],
    };

    fn record(
        &mut self,
        prior: Option<MessageReadError>,
        current: Option<MessageReadError>,
        changed: bool,
    ) {
        let prior_index = prior.map_or(0, |error| error as usize);
        let current_index = current.map_or(0, |error| error as usize);
        self.prior[prior_index] = self.prior[prior_index].saturating_add(1);
        self.current[current_index] = self.current[current_index].saturating_add(1);
        self.accepted = self.accepted.saturating_add(1);
        self.changed |= changed;
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    site: usize,
    slot: usize,
    dispatcher: usize,
    handlers: [(usize, u8); 3],
    update_envelope: Option<usize>,
    create_envelope: Option<usize>,
    delete_envelope: Option<usize>,
    snapshot: Option<MessageReader>,
    watch: Option<AccountReader>,
    background: Option<Background>,
    logout: Option<message_logger_logout::Prepared>,
    #[cfg(feature = "native-development-hooks")]
    attachment_render_probe: Option<message_logger_attachment_snapshot::RenderProbe>,
    #[cfg(feature = "native-development-hooks")]
    attachment_replay: Option<message_logger_attachment_replay::Prepared>,
}

#[cfg(all(test, not(feature = "native-development-hooks")))]
impl Prepared {
    pub(crate) fn assert_normal_history(&self) {
        let source = self.background.expect("MessageLogger passive readers");
        assert!(source.channels.is_some(), "Channel and parent reader");
        assert!(self.logout.is_some(), "MessageLogger logout");
        assert!(self.create_envelope.is_some());
        assert!(self.update_envelope.is_some());
        assert!(self.delete_envelope.is_some());
        assert!(self.watch.is_none() && self.snapshot.is_none());
    }
}

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    dispatcher_slot: usize,
    message_click: Option<&message_click_runtime::Prepared>,
    selected: &SelectedMessage,
) -> Result<Option<Prepared>, String> {
    #[cfg(feature = "native-development-hooks")]
    let (watch_requested, background_requested) = {
        let watch_requested = message_logger_fixture::watch_requested();
        let background_requested = message_logger_background::requested();
        if !watch_requested
            && !background_requested
            && std::env::var_os(FLAG).is_none_or(|value| value != "1")
        {
            return Ok(None);
        }
        (watch_requested, background_requested)
    };
    #[cfg(not(feature = "native-development-hooks"))]
    // Normal startup calls us only for an enabled, verified workspace.
    // Delivery::begin checks the committed profile again before any reads.
    let (watch_requested, background_requested) = (false, true);
    let invocation =
        gateway_message_create_locators::locate_with_dispatch_slot(scan, dispatcher_slot)?;
    let ([create, delete, _, update], _) = gateway_dispatch_locators::gateway_messages(scan)?;
    if invocation.create_handler != create {
        return Err("gateway event discovery disagrees on the registered handler".into());
    }
    #[cfg(feature = "native-development-hooks")]
    let update_requested = std::env::var_os(UPDATE_ENVELOPE).is_some_and(|value| value == "1");
    #[cfg(feature = "native-development-hooks")]
    let snapshot_requested = std::env::var_os(UPDATE_SNAPSHOT).is_some_and(|value| value == "1");
    #[cfg(not(feature = "native-development-hooks"))]
    let (update_requested, snapshot_requested) = (false, false);
    let mut snapshot = None;
    let mut watch = None;
    let mut background = None;
    if update_requested || snapshot_requested || watch_requested || background_requested {
        let body = gateway_update_body(scan, update)
            .ok_or("gateway MESSAGE_UPDATE arguments and completion changed")?;
        let state = (snapshot_requested || watch_requested || background_requested)
            .then(|| {
                prove_snapshot_state(scan, &body)
                    .ok_or("gateway update State cache witness changed")
            })
            .transpose()?;
        if background_requested {
            let source =
                message_click.ok_or("background authenticated State profile unavailable")?;
            if invocation.create_success_niche != UPDATE_SUCCESS {
                return Err("background MESSAGE_CREATE output contract changed".into());
            }
            if !state.is_some_and(|state| prove_delete_return(scan, delete, state)) {
                return Err("background MESSAGE_DELETE arguments and completion changed".into());
            }
            let channels = source
                .channel_context_reader(scan)
                .map_err(|error| {
                    log::warn!("MessageLogger channel parent profile unavailable: {error}");
                })
                .ok();
            background = Some(Background {
                account: source
                    .account_reader()
                    .ok_or("background account reader unavailable")?,
                messages: source
                    .message_reader()
                    .ok_or("background message reader unavailable")?,
                deletion_facts: source.deletion_facts(scan)?,
                channels,
                attachments: message_logger_attachment_snapshot::prepare(scan, selected)
                    .ok_or("MessageLogger canonical attachment serializer changed")?,
            });
        }
        if snapshot_requested {
            snapshot = Some(
                message_click
                    .and_then(message_click_runtime::Prepared::message_reader)
                    .ok_or("gateway canonical Message reader unavailable")?,
            );
        }
        if watch_requested {
            watch = Some(
                message_click
                    .and_then(message_click_runtime::Prepared::account_reader)
                    .ok_or("gateway authenticated State reader unavailable")?,
            );
        }
    }
    let logout = background
        .map(|source| message_logger_logout::prepare(scan, source.account))
        .transpose()?;
    #[cfg(feature = "native-development-hooks")]
    let attachment_render_probe = (background_requested
        && message_logger_fixture::enabled()
        && crate::settings_official::no_send_trial_requested())
    .then(|| message_logger_attachment_snapshot::prepare_render_probe(scan, selected))
    .transpose()?;
    #[cfg(feature = "native-development-hooks")]
    let attachment_replay = if attachment_render_probe.is_some() {
        Some(
            message_logger_attachment_replay::prepare(scan)
                .ok_or("MessageLogger native attachment decoder changed")?,
        )
    } else {
        None
    };
    Ok(Some(Prepared {
        site: invocation.invoke_site,
        slot: invocation.indirect_dispatch_slot,
        dispatcher: invocation.indirect_dispatch_stub,
        handlers: [(create, CREATE), (delete, DELETE), (update, UPDATE)],
        update_envelope: (update_requested
            || snapshot_requested
            || watch_requested
            || background_requested)
            .then_some(update),
        create_envelope: background_requested.then_some(create),
        delete_envelope: background_requested.then_some(delete),
        snapshot,
        watch,
        background,
        logout,
        #[cfg(feature = "native-development-hooks")]
        attachment_render_probe,
        #[cfg(feature = "native-development-hooks")]
        attachment_replay,
    }))
}

pub(crate) fn pinned_body(
    scan: &ReferenceScan<'_, '_>,
    address: usize,
    length: usize,
    hash: &str,
) -> Option<Vec<x86::Line>> {
    let (begin, end) = scan.function_bounds(address)?;
    if begin != address || end.checked_sub(begin) != Some(length) {
        return None;
    }
    let bytes = scan.read(begin, length)?;
    (embercord_core::install::sha256(bytes) == hash)
        .then(|| x86::disasm(bytes, address, usize::MAX))
}

pub(crate) fn gateway_update_body(
    scan: &ReferenceScan<'_, '_>,
    gateway: usize,
) -> Option<Vec<x86::Line>> {
    current::update_body(scan, gateway).or_else(|| {
        pinned_body(
            scan,
            gateway,
            0x439d,
            "03f4e9713549ceba6ad738901a1a2fdc4b8a997c66f47011ca28c86dc102d63e",
        )
    })
}

enum SnapshotState {
    Legacy,
    Current(current::CacheLookup),
}

fn prove_delete_return(scan: &ReferenceScan<'_, '_>, delete: usize, state: SnapshotState) -> bool {
    if let SnapshotState::Current(cache) = state {
        return current::delete(scan, delete, cache).is_some();
    }
    let Some((a, b)) = scan.function_bounds(delete) else {
        return false;
    };
    if a != delete || b.checked_sub(a) != Some(12898) {
        return false;
    }
    let Some(bytes) = scan.read(a, b - a) else {
        return false;
    };
    let body = x86::disasm(bytes, a, usize::MAX);
    let sequence = |expected: &[&str]| {
        body.windows(expected.len())
            .filter(|window| {
                window
                    .iter()
                    .map(|line| line.text.as_str())
                    .eq(expected.iter().copied())
            })
            .count()
            == 1
    };
    // Both names select this one handler. Its saved RDX State supplies the same
    // canonical message table fields that the independently proved reader uses.
    let Some(state_input) = body.iter().position(|line| line.text == "mov r15,rdx") else {
        return false;
    };
    let Some(state_slot) = body
        .iter()
        .position(|line| line.text == "mov [rbp+978h],r15")
    else {
        return false;
    };
    let state_unmodified = state_input < state_slot
        && !body[state_input + 1..state_slot].iter().any(|line| {
            line.text.split_once(' ').is_some_and(|(_, operands)| {
                matches!(
                    operands.split(',').next(),
                    Some("r15" | "r15d" | "r15w" | "r15b")
                )
            })
        })
        && body
            .iter()
            .filter(|line| line.text.contains("[rbp+978h],"))
            .count()
            == 1;
    // Follow the saved RCX output through parser success into the single native return.
    state_unmodified
        && sequence(&[
            "mov rbx,r9",
            "mov rdi,r8",
            "mov r15,rdx",
            "mov rsi,rcx",
            "lea rcx,[rbp+528h]",
            "mov rdx,r8",
        ])
        && sequence(&["mov [rbp+930h],rbx", "mov [rbp+8C0h],rsi"])
        && sequence(&[
            "mov rax,[rbp+978h]",
            "lea rcx,[rax+0AB08h]",
            "mov byte ptr [rbp+987h],1",
        ])
        && sequence(&[
            "mov rcx,[rbp+978h]",
            "mov rdx,[rcx+0AAE8h]",
            "mov r9,[rcx+0AAF0h]",
        ])
        && sequence(&[
            "mov rsi,[rbp+8C0h]",
            "mov qword ptr [rsi],0FFFFFFFFFFFFFFFEh",
            "mov rax,rsi",
        ])
        && sequence(&["pop r14", "pop r15", "pop rbp", "ret"])
}

fn prove_snapshot_state(
    scan: &ReferenceScan<'_, '_>,
    handler: &[x86::Line],
) -> Option<SnapshotState> {
    if let Some(cache) = current::snapshot(scan, handler) {
        return Some(SnapshotState::Current(cache));
    }
    // The pinned handler stores RDX as its mutable State. Prove that the owned
    // lookup actually receives that same State and uses the canonical message map.
    let lookup = handler.windows(4).find_map(|lines| {
        (lines[0].text == "lea rcx,[rbp+1238h]"
            && lines[1].text == "lea rdx,[rbp+1240h]"
            && lines[2].text == "mov r8,[rbp+1348h]"
            && lines[3].text.starts_with("call "))
        .then_some(lines[3].target)
        .flatten()
    })?;
    let (begin, end) = scan.function_bounds(lookup)?;
    if begin != lookup || end.checked_sub(begin)? != 0x21d {
        return None;
    }
    let body = x86::disasm(scan.read(begin, end - begin)?, begin, usize::MAX);
    [
        "cmp qword ptr [r8+0AB00h],0",
        "lea rcx,[r8+0AB08h]",
        "mov r14,r8",
        "mov rbx,[r14+0AAE8h]",
        "mov r14,[r14+0AAF0h]",
        "imul rbp,rcx,2A8h",
        "cmp [r9+1F8h],rsi",
    ]
    .iter()
    .all(|text| body.iter().any(|line| line.text == *text))
    .then_some(SnapshotState::Legacy)
}

fn mark_once(code: &mut Vec<u8>, mask: u8) {
    // test byte ptr [r11], mask; jnz past the 5-byte lock or byte ptr [r11], mask
    code.extend([
        0x41, 0xf6, 0x03, mask, 0x75, 5, 0xf0, 0x41, 0x80, 0x0b, mask,
    ]);
}

fn compare_handler(code: &mut Vec<u8>, handler: usize, skip: u8) {
    code.extend([0x49, 0xba]); // mov r10, handler
    code.extend(handler.to_le_bytes());
    // cmp rax, r10; jne skip. RAX still carries the native handler.
    code.extend([0x4c, 0x39, 0xd0, 0x75, skip]);
}

fn prefix(
    handlers: [(usize, u8); 3],
    update_envelope: Option<usize>,
    create_envelope: Option<usize>,
    delete_envelope: Option<usize>,
) -> Vec<u8> {
    let mut code = vec![0x49, 0xbb]; // mov r11, &MARKS
    code.extend((&raw const MARKS as usize).to_le_bytes());
    mark_once(&mut code, DISPATCH);
    for (handler, mask) in handlers {
        compare_handler(&mut code, handler, 11);
        mark_once(&mut code, mask);
    }
    for (handler, thunk) in [
        (update_envelope, observe_update as Forward),
        (create_envelope, observe_create as Forward),
        (delete_envelope, observe_delete as Forward),
    ] {
        if let Some(handler) = handler {
            append_handler(&mut code, handler, thunk);
        }
    }
    code
}

impl Prepared {
    pub(crate) fn owns_logout(&self) -> bool { self.logout.is_some() }
}

pub(crate) fn attach(
    image: &Image<'static>,
    messages: Option<Prepared>,
    mut relationships: Option<crate::relationship_notifier::events::Routes>,
) -> Result<(), String> {
    let identity = messages.as_ref().map(|plan| (plan.site, plan.slot, plan.dispatcher));
    let extra = relationships.as_ref().map(|plan| (plan.site, plan.slot, plan.dispatcher));
    if identity.is_some() && extra.is_some() && identity != extra {
        return Err("Workspace event sources disagree on their shared owner".into());
    }
    let Some((site, slot, dispatcher)) = identity.or(extra) else { return Ok(()) };
    let mut code = if let Some(prepared) = messages {
        bind_messages(image, prepared)?
    } else {
        Vec::new()
    };
    if let Some(logout) = relationships.as_mut().and_then(|r| r.logout.take()) {
        message_logger_logout::attach(image, logout)?;
    }
    if let Some(routes) = relationships {
        for (handler, callback) in routes.bind()? {
            append_handler(&mut code, handler, callback);
        }
    }
    if !crate::native_code::executable_pointer(dispatcher) {
        return Err("Workspace event dispatcher unavailable".into());
    }
    // SAFETY: all consumers share a single verified four-argument invoker.
    // Unrelated handlers retain their ordinary native continuation.
    let original = unsafe {
        image.hook_indirect_call_checked(site, slot, dispatcher, &code, dispatcher)
    }.map_err(|error| error.to_string())?;
    if original != dispatcher {
        return Err("gateway dispatcher changed before attachment".into());
    }
    #[cfg(feature = "native-development-hooks")]
    if identity.is_some() { write(0)?; }
    Ok(())
}

fn append_handler(code: &mut Vec<u8>, handler: usize, thunk: Forward) {
    compare_handler(code, handler, 14);
    code.extend([0xff, 0x25, 0, 0, 0, 0]);
    code.extend((thunk as *const () as usize).to_le_bytes());
}

fn bind_messages(image: &Image<'static>, prepared: Prepared) -> Result<Vec<u8>, String> {
    if !crate::native_code::executable_pointer(prepared.dispatcher) {
        return Err("gateway loader dispatcher is not executable".into());
    }
    if let Some(logout) = prepared.logout {
        message_logger_logout::attach(image, logout)?;
        message_logger_background::configure_attachments(&crate::config::snapshot());
    }
    #[cfg(feature = "native-development-hooks")]
    if let Some(probe) = prepared.attachment_render_probe {
        message_logger_attachment_snapshot::attach_render_probe(image, probe)?;
    }
    if let Some(update) = prepared.update_envelope {
        // SAFETY: the matching native handler body and initialized four-pointer invoker
        // are proved by prepare. This function pointer never calls the CFG dispatcher.
        let original = unsafe { std::mem::transmute::<usize, Forward>(update) };
        UPDATE_INVOCATION
            .set(UpdateInvocation {
                original,
                #[cfg(feature = "native-development-hooks")]
                snapshot: prepared.snapshot,
                #[cfg(feature = "native-development-hooks")]
                watch: prepared.watch,
                background: prepared.background,
                #[cfg(feature = "native-development-hooks")]
                attachment_replay: prepared.attachment_replay,
                #[cfg(feature = "native-development-hooks")]
                snapshots_remaining: AtomicU8::new(32),
            })
            .map_err(|_| "gateway Update is already configured")?;
    }
    if let Some(create) = prepared.create_envelope {
        let account = prepared
            .background
            .ok_or("background CREATE account profile unavailable")?
            .account;
        // SAFETY: prepare joined this exact CREATE and its output to the shared four-pointer invoker.
        let original = unsafe { std::mem::transmute::<usize, Forward>(create) };
        CREATE_INVOCATION
            .set((original, account))
            .map_err(|_| "gateway Create is already configured")?;
    }
    if let Some(delete) = prepared.delete_envelope {
        let background = prepared
            .background
            .ok_or("background DELETE source profile unavailable")?;
        // SAFETY: prepare joined both registered deletion names to this exact typed handler.
        let original = unsafe { std::mem::transmute::<usize, Forward>(delete) };
        DELETE_INVOCATION
            .set((original, background))
            .map_err(|_| "gateway Delete is already configured")?;
    }
    Ok(prefix(
        prepared.handlers,
        prepared.update_envelope,
        prepared.create_envelope,
        prepared.delete_envelope,
    ))
}

#[repr(C)]
struct BorrowedEvent {
    name: *const u8,
    name_len: usize,
    payload: *const u8,
    payload_len: usize,
}

#[cfg(any(test, feature = "native-development-hooks"))]
#[derive(Deserialize)]
struct UpdateFields<'a> {
    id: &'a str,
    channel_id: &'a str,
    content: Option<IgnoredAny>,
    edited_timestamp: Option<&'a str>,
}

#[cfg(any(test, feature = "native-development-hooks"))]
#[derive(Clone, Copy)]
struct IdentifiedUpdate {
    id: NonZeroU64,
    channel: NonZeroU64,
    has_edit_fields: bool,
}

#[cfg(any(test, feature = "native-development-hooks"))]
fn update_fields(bytes: &[u8]) -> Option<IdentifiedUpdate> {
    let fields = serde_json::from_slice::<UpdateFields<'_>>(bytes).ok()?;
    Some(IdentifiedUpdate {
        id: fields.id.parse().ok()?,
        channel: fields.channel_id.parse().ok()?,
        has_edit_fields: fields.content.is_some()
            && fields.edited_timestamp.is_some_and(|ts| !ts.is_empty()),
    })
}

pub(crate) unsafe fn event_payload<'a>(event: *const c_void, name: &[u8]) -> Option<&'a [u8]> {
    let event = (unsafe { event.cast::<BorrowedEvent>().as_ref() })?;
    if event.name_len != name.len()
        || event.name.is_null()
        || event.payload.is_null()
        || event.payload_len > MAX_PAYLOAD_BYTES
    {
        return None;
    }
    // SAFETY: the exact native invoker initialized both borrowed slices for this handler.
    let actual = unsafe { std::slice::from_raw_parts(event.name, event.name_len) };
    if actual != name {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(event.payload, event.payload_len) })
}

pub(crate) unsafe fn accepted(out: *mut c_void, returned: *mut c_void) -> bool {
    returned == out
        && !out.is_null()
        && unsafe { out.cast::<u64>().read_unaligned() } == UPDATE_SUCCESS
}

unsafe extern "C" fn observe_create(
    out: *mut c_void,
    state: *mut c_void,
    event: *const c_void,
    deltas: *mut c_void,
) -> *mut c_void {
    let (original, accounts) = CREATE_INVOCATION
        .get()
        .expect("Create thunk published before attachment");
    // SAFETY: the same proved invoker lends State and initialized raw event slices.
    forward_create(
        || unsafe { accounts.read(state) },
        || unsafe { event_payload(event, b"MESSAGE_CREATE") },
        || unsafe { original(out, state, event, deltas) },
        |returned| unsafe { accepted(out, returned) },
    )
}

pub(super) fn forward_create<'a, T: Copy>(
    account: impl Fn() -> Option<NonZeroU64>,
    payload: impl FnOnce() -> Option<&'a [u8]>,
    original: impl FnOnce() -> T,
    accepted: impl FnOnce(T) -> bool,
) -> T {
    let pending = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let delivery = Delivery::begin(&account)?;
        let message = message_logger_background::decode(payload()?)?;
        Some((delivery, message))
    }))
    .ok()
    .flatten();
    let returned = original();
    if let Some((delivery, message)) = pending
        && accepted(returned)
        && let Some(delivery) = delivery.finish(account())
    {
        let _ = std::panic::catch_unwind(|| {
            message_logger_background::accepted_create(delivery, message)
        });
    }
    returned
}

unsafe extern "C" fn observe_delete(
    out: *mut c_void,
    state: *mut c_void,
    event: *const c_void,
    deltas: *mut c_void,
) -> *mut c_void {
    let (original, source) = DELETE_INVOCATION
        .get()
        .expect("Delete thunk published before attachment");
    let pending = std::panic::catch_unwind(|| {
        // SAFETY: this exact native invoker lends all four validated arguments.
        let delivery = Delivery::begin(|| unsafe { source.account.read(state) })?;
        let account = delivery.session.account;
        let deletion = if let Some(payload) = unsafe { event_payload(event, b"MESSAGE_DELETE") } {
            message_logger_background::decode_delete(payload, false)?
        } else {
            let payload = unsafe { event_payload(event, b"MESSAGE_DELETE_BULK") }?;
            message_logger_background::decode_delete(payload, true)?
        };
        let options = message_logger_background::capture_options(&delivery.profile);
        let channel = unsafe {
            message_channel_context(source, state, *deletion.keys.first()?, deletion.guild)
        };
        let keys = deletion
            .keys
            .into_iter()
            .map(|key| {
                // SAFETY: the delete State witness was proved before this thunk was attached.
                let baseline = unsafe {
                    capture_delete_baseline(source, state, account, key, channel, &options)
                };
                (key, baseline)
            })
            .collect();
        Some((delivery, keys, channel))
    })
    .ok()
    .flatten();
    let returned = unsafe { original(out, state, event, deltas) };
    if let Some((delivery, keys, channel)) = pending
        && unsafe { accepted(out, returned) }
        && let Some(delivery) = delivery.finish(unsafe { source.account.read(state) })
    {
        let _ = std::panic::catch_unwind(|| {
            let options = message_logger_background::capture_options(&delivery.profile);
            message_logger_background::accepted_delete(delivery.session, keys, &options, channel)
        });
    }
    returned
}

/// # Safety
/// The current gateway handler lends the same verified live State for this event.
unsafe fn message_channel_context(
    source: &Background,
    state: *const c_void,
    key: MessageKey,
    wire_guild: OptionalSnowflake,
) -> ChannelContext {
    let mut channel = source
        .channels
        .and_then(|reader| unsafe { reader.read(state, key.channel().get()) })
        .unwrap_or_default();
    if channel.guild == OptionalSnowflake::Missing {
        channel.guild = wire_guild;
    }
    channel
}

/// # Safety
/// The verified delete invoker lends this exact State before the native removal.
unsafe fn capture_delete_baseline(
    source: &Background,
    state: *const c_void,
    account: NonZeroU64,
    key: MessageKey,
    channel: ChannelContext,
    options: &CaptureOptions<'_>,
) -> DeleteBaseline {
    if !options.log_deletes {
        return DeleteBaseline::Owned;
    }
    let (missing_message, missing_attachments) =
        message_logger_background::needs_deletion_snapshot(account, key);
    if !missing_message && !missing_attachments {
        return DeleteBaseline::Owned;
    }
    let id = key.message().get();
    let snapshot = unsafe {
        source
            .messages
            .with_canonical_message(state, key.channel().get(), id, |message| {
                let Some(metadata) = source.deletion_facts.copy(message, id) else {
                    return DeleteBaseline::NativeRefused;
                };
                let metadata = metadata.with_channel(channel);
                if !metadata.eligible_for_deletion(key, &options.edits, account) {
                    return DeleteBaseline::NativeFiltered;
                }
                if !crate::message::official_ready() {
                    return DeleteBaseline::NativeRefused;
                }
                match crate::message::content(message, id) {
                    Some(content) => DeleteBaseline::Native {
                        content,
                        metadata,
                        attachments: missing_attachments
                            .then(|| source.attachments.copy(message, key))
                            .flatten(),
                    },
                    None => DeleteBaseline::NativeRefused,
                }
            })
    };
    match snapshot {
        Ok(baseline) => baseline,
        Err(MessageReadError::NotCached) => DeleteBaseline::NativeMiss,
        Err(_) => DeleteBaseline::NativeRefused,
    }
}

unsafe extern "C" fn observe_update(
    out: *mut c_void,
    state: *mut c_void,
    event: *const c_void,
    deltas: *mut c_void,
) -> *mut c_void {
    let invocation = UPDATE_INVOCATION
        .get()
        .expect("Update thunk published before attachment");
    #[cfg(feature = "native-development-hooks")]
    let snapshot = invocation.snapshot.filter(|_| {
        SNAPSHOT_PROGRESS.load(Ordering::Acquire) & SNAPSHOT_CHANGED == 0
            && invocation.snapshots_remaining.load(Ordering::Relaxed) != 0
    });
    #[cfg(feature = "native-development-hooks")]
    let (fields, candidate) = if snapshot.is_some()
        || invocation.watch.is_some()
        || (invocation.background.is_none()
            && MARKS.load(Ordering::Acquire) & UPDATE_EDIT_FIELDS == 0)
    {
        std::panic::catch_unwind(|| {
            // SAFETY: this invocation lends the verified event and State until original runs.
            let Some(payload) = (unsafe { event_payload(event, b"MESSAGE_UPDATE") }) else {
                return (None, None);
            };
            let fields = update_fields(payload);
            let candidate = (|| {
                let reader = invocation.watch?;
                let update = fields.filter(|update| update.has_edit_fields)?;
                let key = MessageKey::new(update.channel.get(), update.id.get())?;
                let view = message_logger_fixture::gateway_view(key)?;
                let edit = view.eligibility.and_then(|()| {
                    let account =
                        unsafe { reader.read(state) }.ok_or(EditOutcome::AccountUnavailable)?;
                    if account != view.account {
                        return Err(EditOutcome::AccountMismatch);
                    }
                    Edit::decode(view.token.clone(), key, view.guild, payload)
                        .ok_or(EditOutcome::PayloadRefused)
                });
                Some((reader, view, edit))
            })();
            (fields, candidate)
        })
        .unwrap_or((None, None))
    } else {
        (None, None)
    };
    #[cfg(feature = "native-development-hooks")]
    let edit = fields.filter(|fields| fields.has_edit_fields);
    #[cfg(feature = "native-development-hooks")]
    let snapshot = snapshot.zip(edit).filter(|_| {
        invocation
            .snapshots_remaining
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
    });
    #[cfg(feature = "native-development-hooks")]
    let copy_content = |reader: MessageReader, update: IdentifiedUpdate| {
        // SAFETY: the initialized native invocation lends this exact State for both
        // observations. The independent reader returns only owned data.
        std::panic::catch_unwind(|| unsafe {
            reader.copy_content(state, update.channel.get(), update.id.get())
        })
        .unwrap_or(Err(MessageReadError::Panicked))
    };
    #[cfg(feature = "native-development-hooks")]
    let prior = snapshot.map(|(reader, update)| copy_content(reader, update));
    let background = std::panic::catch_unwind(|| {
        let source = invocation.background?;
        // SAFETY: both readers are proved for this native invocation's exclusive State.
        let delivery = Delivery::begin(|| unsafe { source.account.read(state) })?;
        let account = delivery.session.account;
        let payload = unsafe { event_payload(event, b"MESSAGE_UPDATE") }?;
        let event = message_logger_background::decode(payload)?;
        let message = &event.edit;
        if message.content.is_none()
            && message.edited_at_ms.is_none()
            && event.attachments.is_none()
        {
            return None;
        }
        let context =
            unsafe { message_channel_context(&source, state, message.key, message.metadata.guild) };
        let (missing_message, missing_attachments) = message_logger_background::needs_edit_snapshot(
            account,
            &event,
            context,
            &delivery.profile,
        );
        let copy_message =
            missing_message && (message.edited_at_ms.is_some() || event.attachments.is_some());
        let copy_attachments = missing_attachments
            && event.attachments.is_some()
            && message_logger_background::retain_removed_attachments_enabled();
        let prior = if copy_message || copy_attachments {
            let id = message.key.message().get();
            let channel = message.key.channel().get();
            unsafe {
                source
                    .messages
                    .with_canonical_message(state, channel, id, |canonical| {
                        let content = (copy_message && crate::message::official_ready())
                            .then(|| crate::message::content(canonical, id))
                            .flatten();
                        let metadata = content
                            .as_ref()
                            .and_then(|_| source.deletion_facts.copy(canonical, id))
                            .map(|metadata| metadata.with_channel(context));
                        EditBaseline {
                            content,
                            metadata,
                            attachments: copy_attachments
                                .then(|| source.attachments.copy(canonical, message.key))
                                .flatten(),
                        }
                    })
            }
            .ok()
        } else {
            None
        };
        Some((source.account, delivery, event, prior, context))
    })
    .ok()
    .flatten();
    // No borrows into the event or cached Message survive the original call.
    let returned = unsafe { (invocation.original)(out, state, event, deltas) };
    let accepted = if unsafe { accepted(out, returned) } {
        UPDATE_ACCEPTED
    } else {
        0
    };
    if let Some((reader, delivery, message, prior, context)) = background
        && accepted == UPDATE_ACCEPTED
        && let Some(delivery) = delivery.finish(unsafe { reader.read(state) })
    {
        let _ = std::panic::catch_unwind(|| {
            message_logger_background::accepted_update(delivery, message, prior, context)
        });
    }
    #[cfg(feature = "native-development-hooks")]
    {
        let identified = if fields.is_some() {
            UPDATE_IDENTIFIED
        } else {
            0
        };
        let accepted_edit_fields = if accepted == UPDATE_ACCEPTED && edit.is_some() {
            UPDATE_EDIT_FIELDS
        } else {
            0
        };
        if accepted_edit_fields != 0
            && let Some((reader, view, edit)) = candidate
        {
            let _ = std::panic::catch_unwind(|| {
                let edit = edit.and_then(|edit| {
                    // SAFETY: the invoker still lends the same exclusive State after acceptance.
                    (unsafe { reader.read(state) } == Some(view.account))
                        .then_some(edit)
                        .ok_or(EditOutcome::AccountChanged)
                });
                message_logger_fixture::accepted_gateway_edit(&view.token, edit);
            });
        }
        if let Some(((reader, update), prior)) =
            snapshot.zip(prior).filter(|_| accepted == UPDATE_ACCEPTED)
        {
            let current = copy_content(reader, update);
            let changed =
                matches!((&prior, &current), (Ok(prior), Ok(current)) if prior != current);
            let prior_status = prior.err();
            let current_status = current.err();
            if let Ok(mut snapshots) = SNAPSHOTS.lock() {
                snapshots.record(prior_status, current_status, changed);
                let changed = if snapshots.changed {
                    SNAPSHOT_CHANGED
                } else {
                    0
                };
                SNAPSHOT_PROGRESS.store(snapshots.accepted | changed, Ordering::Release);
            }
        }
        MARKS.fetch_or(
            UPDATE_FORWARDED | accepted | identified | accepted_edit_fields,
            Ordering::Release,
        );
    }
    returned
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn flush() {
    message_logger_background::flush();
    let marks = u16::from_le_bytes([
        MARKS.load(Ordering::Acquire),
        SNAPSHOT_PROGRESS.load(Ordering::Acquire),
    ]);
    if marks != WRITTEN.load(Ordering::Acquire) && write(marks).is_ok() {
        WRITTEN.store(marks, Ordering::Release);
    }
}

#[cfg(feature = "native-development-hooks")]
fn write(combined: u16) -> Result<(), String> {
    let [marks, _] = combined.to_le_bytes();
    let snapshots = *SNAPSHOTS.lock().map_err(|error| error.to_string())?;
    let outcomes = |counts: [u8; READ_OUTCOMES]| {
        serde_json::json!({
            "copied": counts[0],
            "invalid_input": counts[MessageReadError::InvalidInput as usize],
            "not_cached": counts[MessageReadError::NotCached as usize],
            "identity_mismatch": counts[MessageReadError::IdentityMismatch as usize],
            "content_profile_unavailable": counts[MessageReadError::ContentProfileUnavailable as usize],
            "unreadable_content": counts[MessageReadError::UnreadableContent as usize],
            "panicked": counts[MessageReadError::Panicked as usize],
        })
    };
    let receipt = serde_json::json!({
        "attached": true,
        "dispatch_reached": marks & DISPATCH != 0,
        "message_create_target": marks & CREATE != 0,
        "message_delete_target": marks & DELETE != 0,
        "message_update_target": marks & UPDATE != 0,
        "message_update_forwarded": marks & UPDATE_FORWARDED != 0,
        "message_update_accepted": marks & UPDATE_ACCEPTED != 0,
        "message_update_identified": marks & UPDATE_IDENTIFIED != 0,
        "accepted_message_update_with_edit_fields": marks & UPDATE_EDIT_FIELDS != 0,
        "accepted_edit_snapshot_attempts": snapshots.accepted,
        "accepted_edit_prior": outcomes(snapshots.prior),
        "accepted_edit_current": outcomes(snapshots.current),
        "accepted_edit_canonical_text_changed": snapshots.changed,
    });
    let directory = embercord_core::data_directory().map_err(|error| error.to_string())?;
    let bytes = serde_json::to_vec_pretty(&receipt).map_err(|error| error.to_string())?;
    std::fs::write(directory.join("gateway-dispatch-observation.json"), bytes)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_counts_distinguish_repeated_cache_misses_from_other_failures() {
        let mut counts = SnapshotCounts::EMPTY;
        for _ in 0..2 {
            counts.record(Some(MessageReadError::NotCached), None, false);
        }
        counts.record(Some(MessageReadError::UnreadableContent), None, false);
        assert_eq!(counts.accepted, 3);
        assert_eq!(counts.prior[MessageReadError::NotCached as usize], 2);
        assert_eq!(
            counts.prior[MessageReadError::UnreadableContent as usize],
            1
        );
        assert_eq!(counts.current[0], 3);
        assert!(!counts.changed);
        counts.record(None, None, true);
        assert!(counts.changed);
    }

    #[test]
    fn each_branch_continues_at_the_next_target_check_or_native_dispatch() {
        let start = 0x1000;
        let code = prefix(
            [(0x10100, CREATE), (0x10200, DELETE), (0x10300, UPDATE)],
            None,
            None,
            None,
        );
        let lines = phoenix_hook::x86::disasm(&code, start, usize::MAX);
        let branches = lines
            .iter()
            .filter(|line| line.text.starts_with("jne "))
            .map(|line| line.target.unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            branches,
            [21, 47, 47, 73, 73, 99, 99].map(|offset| start + offset)
        );
        assert_eq!(start + code.len(), *branches.last().unwrap());
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.text.starts_with("lock or "))
                .count(),
            4
        );

        let typed = prefix(
            [(0x10100, CREATE), (0x10200, DELETE), (0x10300, UPDATE)],
            Some(0x10300),
            None,
            None,
        );
        let tail = phoenix_hook::x86::disasm(
            &typed[code.len()..typed.len() - 8],
            start + code.len(),
            usize::MAX,
        );
        assert_eq!(tail[2].target, Some(start + typed.len()));
        assert!(tail[3].text.starts_with("jmp qword ptr ["));
    }

    #[test]
    fn update_fields_distinguish_partial_updates_without_retaining_text() {
        let embed = update_fields(br#"{"id":"7","channel_id":"9","embeds":[]}"#).unwrap();
        assert_eq!((embed.id.get(), embed.channel.get()), (7, 9));
        assert!(!embed.has_edit_fields);
        assert!(update_fields(br#"{"id":"7","channel_id":"9","content":"","edited_timestamp":"2026-12-13T17:00:00Z"}"#).unwrap().has_edit_fields);
        assert!(update_fields(br#"{"id":"0","channel_id":"9","content":"unused"}"#).is_none());
    }
}

