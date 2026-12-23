//! Owned MESSAGE_CREATE input for the shared native gateway and NotificationRules coordinator.
//! No hook, startup publication, Store projection, account request or notification is installed.
//!
//! Native input flow proof lives in gateway_dispatch_locators::locate_gateway_create: the entry
//! consumes the borrowed event's JSON pointer/length before any mutation, and reads its borrowed
//! name on parse failure. The later hook owner must additionally prove its caller initializes all
//! four borrowed fields before capture; locator preparation alone is not that caller proof.
//! Native output is an
//! opaque sret pointer: success initializes only its first niche word, never an entire96-byte value.

use crate::{gateway_dispatch_locators, notification_runtime};
use embercord_features::notification_rules as rules;
use phoenix_hook::image::Image;
use serde_json::Value;
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProjectionError {
    InvalidJson,
    UnsupportedField(&'static str),
    InvalidBorrowedSlice,
    AllocationFailed,
    ProjectionPanicked,
    WrongEvent,
    OptimisticProvenanceUnavailable,
    StickerMappingUnavailable,
    ChannelIdentityMismatch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnedContent {
    Text(String),
    Missing,
    NonString { truthy: bool },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedAuthor {
    pub id: String,
    pub username: String,
    pub global_name: Option<String>,
    pub bot: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedMessageCreate {
    pub message_id: String,
    pub channel_id: String,
    pub author: Option<OwnedAuthor>,
    pub content: OwnedContent,
    pub attachments: usize,
    pub embeds: usize,
    /// Raw wire field count, not yet proof of Vencord Message.stickerItems normalization.
    pub wire_sticker_items: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedChannel {
    pub id: String,
    pub guild_id: Option<String>,
    pub name: Option<String>,
    pub guild_name: Option<String>,
}

/// A separate source-bound provider supplies these owned cached facts after native forwarding.
/// None means the lookup actually returned missing, not that no provider was available. Never
/// construct this by casting the gateway's RDX Store pointer or by keeping a native read lease.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreFacts {
    pub current_user_id: Option<String>,
    pub channel: Option<OwnedChannel>,
    /// Resolved source-equivalent getAvatarURL(channel.guild_id,128,false), if available.
    pub author_avatar_url: Option<String>,
}

/// Required source facts, deliberately not inferred from arbitrary JSON keys or pointer width.
/// Current gateway metadata alone proves neither the Flux wrapper's optimistic classification nor
/// wire sticker_items -> Message.stickerItems normalization. Default cannot activate consumption.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Provenance {
    pub optimistic: Option<bool>,
    pub wire_sticker_items_matches_source: bool,
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

fn required_string(value: Option<&Value>, field: &'static str) -> Result<String, ProjectionError> {
    value
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(ProjectionError::UnsupportedField(field))
}

fn optional_string(
    value: Option<&Value>,
    field: &'static str,
) -> Result<Option<String>, ProjectionError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        _ => Err(ProjectionError::UnsupportedField(field)),
    }
}

fn count(value: Option<&Value>, field: &'static str) -> Result<usize, ProjectionError> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Array(values)) => Ok(values.len()),
        _ => Err(ProjectionError::UnsupportedField(field)),
    }
}

/// Parse raw dispatch data, not a Gateway envelope or a Vencord Message object. No IDs are parsed
/// numerically, no string/media counts are truncated, and malformed/nonrepresentable JSON is an
/// explicit error. serde_json's supported JSON/depth range applies; it is not an ignored event.
pub fn project_json(bytes: &[u8]) -> Result<OwnedMessageCreate, ProjectionError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| ProjectionError::InvalidJson)?;
    let object = value
        .as_object()
        .ok_or(ProjectionError::UnsupportedField("message"))?;
    let author = match object.get("author") {
        None | Some(Value::Null) => None,
        Some(Value::Object(author)) => Some(OwnedAuthor {
            id: required_string(author.get("id"), "author.id")?,
            username: required_string(author.get("username"), "author.username")?,
            global_name: optional_string(author.get("global_name"), "author.global_name")?,
            bot: author.get("bot").is_some_and(truthy),
        }),
        _ => return Err(ProjectionError::UnsupportedField("author")),
    };
    let content = match object.get("content") {
        None => OwnedContent::Missing,
        Some(Value::String(value)) => OwnedContent::Text(value.clone()),
        Some(value) => OwnedContent::NonString {
            truthy: truthy(value),
        },
    };
    Ok(OwnedMessageCreate {
        message_id: required_string(object.get("id"), "id")?,
        channel_id: required_string(object.get("channel_id"), "channel_id")?,
        author,
        content,
        attachments: count(object.get("attachments"), "attachments")?,
        embeds: count(object.get("embeds"), "embeds")?,
        wire_sticker_items: count(object.get("sticker_items"), "sticker_items")?,
    })
}

impl OwnedMessageCreate {
    /// The callback borrows only Rust-owned projection/provider data for this synchronous receipt.
    /// No native pointer, callback context or Store lease escapes into plugin code.
    pub fn with_rules_event<T>(
        &self,
        facts: &StoreFacts,
        provenance: Provenance,
        consume: impl FnOnce(rules::MessageCreate<'_>) -> T,
    ) -> Result<T, ProjectionError> {
        let optimistic = provenance
            .optimistic
            .ok_or(ProjectionError::OptimisticProvenanceUnavailable)?;
        // Even absence/empty raw data cannot establish the transformed Message field without its
        // actual normalizer. Do not silently substitute zero for an unavailable source fact.
        if !provenance.wire_sticker_items_matches_source {
            return Err(ProjectionError::StickerMappingUnavailable);
        }
        if facts
            .channel
            .as_ref()
            .is_some_and(|channel| channel.id != self.channel_id)
        {
            return Err(ProjectionError::ChannelIdentityMismatch);
        }
        let author = self.author.as_ref().map(|author| rules::Author {
            id: &author.id,
            username: &author.username,
            global_name: author.global_name.as_deref(),
            bot: author.bot,
            avatar_url: facts.author_avatar_url.as_deref(),
        });
        let channel = facts.channel.as_ref().map(|channel| rules::Channel {
            id: &channel.id,
            guild_id: channel.guild_id.as_deref(),
            name: channel.name.as_deref(),
            guild_name: channel.guild_name.as_deref(),
        });
        let content = match &self.content {
            OwnedContent::Text(text) => rules::Content::Text(text),
            OwnedContent::Missing => rules::Content::Missing,
            OwnedContent::NonString { truthy } => rules::Content::NonString { truthy: *truthy },
        };
        Ok(consume(rules::MessageCreate {
            optimistic,
            author,
            current_user_id: facts.current_user_id.as_deref(),
            channel,
            channel_id: &self.channel_id,
            message_id: &self.message_id,
            content,
            attachments: self.attachments,
            embeds: self.embeds,
            stickers: self.wire_sticker_items,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_notification_rules(
        &self,
        facts: &StoreFacts,
        provenance: Provenance,
        coordinator: &mut notification_runtime::Coordinator,
        generation: notification_runtime::Generation,
        options: &rules::Options,
        now_ms: f64,
        local_minutes: u16,
    ) -> Result<notification_runtime::Outcome, ConsumeError> {
        self.with_rules_event(facts, provenance, |event| {
            coordinator.on_message_create(generation, options, event, now_ms, local_minutes)
        })
        .map_err(ConsumeError::Projection)?
        .map_err(ConsumeError::Runtime)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsumeError {
    Projection(ProjectionError),
    Runtime(notification_runtime::Error),
}

/// Explicit out-pointer ABI proved by the locator. It neither owns nor materializes output bytes.
pub type Forward =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void, *mut c_void) -> *mut c_void;

#[derive(Debug, Eq, PartialEq)]
pub enum Delivery {
    NativeRejected,
    OriginalOutputChanged,
    ProjectionRejected(ProjectionError),
    Observed,
    ObserverPanicked,
}

#[derive(Debug)]
pub struct ForwardResult {
    pub returned: *mut c_void,
    pub delivery: Delivery,
}

pub struct Prepared {
    metadata: gateway_dispatch_locators::GatewayCreate,
}

/// Immutable image-only preparation. No native function address is cast, called or attached.
pub fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    Ok(Prepared {
        metadata: gateway_dispatch_locators::locate_gateway_create(image)?,
    })
}

impl Prepared {
    #[cfg(test)]
    pub(crate) fn fixture(metadata: gateway_dispatch_locators::GatewayCreate) -> Self {
        Self { metadata }
    }

    unsafe fn copy_input(&self, event: *const c_void) -> Result<Vec<u8>, ProjectionError> {
        if event.is_null() {
            return Err(ProjectionError::InvalidBorrowedSlice);
        }
        let event = event.cast::<u8>();
        // SAFETY: caller separately guarantees initialized, live input fields in addition to the
        // locator's source/offset proof. Never read rest/padding/an entire GatewayEvent value.
        let (name, name_len, json, json_len) = unsafe {
            (
                ptr::read_unaligned(event.add(self.metadata.name_pointer).cast::<*const u8>()),
                ptr::read_unaligned(event.add(self.metadata.name_length).cast::<usize>()),
                ptr::read_unaligned(event.add(self.metadata.json_pointer).cast::<*const u8>()),
                ptr::read_unaligned(event.add(self.metadata.json_length).cast::<usize>()),
            )
        };
        if name_len != b"MESSAGE_CREATE".len() {
            return Err(ProjectionError::WrongEvent);
        }
        if name.is_null() || (json_len != 0 && json.is_null()) || json_len > isize::MAX as usize {
            return Err(ProjectionError::InvalidBorrowedSlice);
        }
        // SAFETY: these exact slice pointers/lengths are the native parser/error-name inputs.
        if unsafe { std::slice::from_raw_parts(name, name_len) } != b"MESSAGE_CREATE" {
            return Err(ProjectionError::WrongEvent);
        }
        let mut copied = Vec::new();
        copied
            .try_reserve_exact(json_len)
            .map_err(|_| ProjectionError::AllocationFailed)?;
        if json_len != 0 {
            // SAFETY: copied capacity was reserved; source stays borrowed until original begins.
            copied.extend_from_slice(unsafe { std::slice::from_raw_parts(json, json_len) });
        }
        Ok(copied)
    }

    /// Unhooked forwarding primitive. The observer runs only after successful native completion,
    /// and receives an owned projection. Parse/copy/observer failures never repeat or skip native.
    ///
    /// # Safety
    /// original must be this image's proved gateway entry/trampoline with the explicit four-pointer
    /// ABI. All four pointers retain their native call contracts; the caller must additionally
    /// prove event's name/JSON pointer+length fields are initialized and their slices live before
    /// capture, including successful inputs where native may not read name. out must expose the
    /// initialized first word after original returns. No native input/error allocation is owned or
    /// dropped here; all original ownership stays native. Nothing
    /// here proves a Store projection, native hook ownership, optimistic provenance or UI affinity.
    pub unsafe fn forward_once(
        &self,
        original: Forward,
        out: *mut c_void,
        store: *mut c_void,
        event: *const c_void,
        context: *mut c_void,
        observer: impl FnOnce(OwnedMessageCreate),
    ) -> ForwardResult {
        let captured = catch_unwind(AssertUnwindSafe(|| unsafe { self.copy_input(event) }))
            .unwrap_or(Err(ProjectionError::ProjectionPanicked));
        // SAFETY: forward exactly once, preserving native opaque output and every argument.
        let returned = unsafe { original(out, store, event, context) };
        let delivery = if returned != out || out.is_null() {
            Delivery::OriginalOutputChanged
        } else if unsafe { ptr::read_unaligned(out.cast::<u64>()) } != self.metadata.success_niche {
            Delivery::NativeRejected
        } else {
            let projected = captured.and_then(|bytes| {
                catch_unwind(AssertUnwindSafe(|| project_json(&bytes)))
                    .unwrap_or(Err(ProjectionError::ProjectionPanicked))
            });
            match projected {
                Err(error) => Delivery::ProjectionRejected(error),
                Ok(message) => {
                    if catch_unwind(AssertUnwindSafe(|| observer(message))).is_ok() {
                        Delivery::Observed
                    } else {
                        Delivery::ObserverPanicked
                    }
                }
            }
        };
        ForwardResult { returned, delivery }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        mem::MaybeUninit,
    };

    const MESSAGE: &[u8] = br#"{"id":"message:opaque","channel_id":"channel:opaque","author":{"id":"user:opaque","username":"User","global_name":"","bot":false},"content":"hello","attachments":[{}],"embeds":[],"sticker_items":[]}"#;

    fn facts() -> StoreFacts {
        StoreFacts {
            current_user_id: Some("self".into()),
            channel: Some(OwnedChannel {
                id: "channel:opaque".into(),
                guild_id: None,
                name: None,
                guild_name: None,
            }),
            author_avatar_url: None,
        }
    }

    #[test]
    fn owned_projection_preserves_content_shapes_and_requires_missing_source_facts() {
        let message = project_json(MESSAGE).unwrap();
        assert_eq!(
            message.author.as_ref().unwrap().global_name.as_deref(),
            Some("")
        );
        assert_eq!(message.attachments, 1);
        assert_eq!(
            message.with_rules_event(&facts(), Provenance::default(), |_| ()),
            Err(ProjectionError::OptimisticProvenanceUnavailable)
        );
        let provenance = Provenance {
            optimistic: Some(false),
            ..Default::default()
        };
        assert_eq!(
            message.with_rules_event(&facts(), provenance, |_| ()),
            Err(ProjectionError::StickerMappingUnavailable)
        );
        for (content, expected) in [
            (None, OwnedContent::Missing),
            (Some(Value::Null), OwnedContent::NonString { truthy: false }),
            (
                Some(Value::Bool(false)),
                OwnedContent::NonString { truthy: false },
            ),
            (
                Some(serde_json::json!([])),
                OwnedContent::NonString { truthy: true },
            ),
            (
                Some(Value::String("x".repeat(4097))),
                OwnedContent::Text("x".repeat(4097)),
            ),
        ] {
            let mut raw: Value = serde_json::from_slice(MESSAGE).unwrap();
            let object = raw.as_object_mut().unwrap();
            if let Some(content) = content {
                object.insert("content".into(), content);
            } else {
                object.remove("content");
            }
            let projected = project_json(&serde_json::to_vec(&raw).unwrap()).unwrap();
            assert_eq!(projected.content, expected);
        }
        let mut stickers = message.clone();
        stickers.wire_sticker_items = 1;
        assert_eq!(
            stickers.with_rules_event(&facts(), provenance, |_| ()),
            Err(ProjectionError::StickerMappingUnavailable)
        );
        assert_eq!(
            stickers.with_rules_event(
                &facts(),
                Provenance {
                    wire_sticker_items_matches_source: true,
                    ..provenance
                },
                |event| event.stickers
            ),
            Ok(1)
        );
        assert!(matches!(
            project_json(br#"{"id":42,"channel_id":"x"}"#),
            Err(ProjectionError::UnsupportedField("id"))
        ));
    }

    #[test]
    fn owned_message_calls_real_notification_coordinator_with_own_and_optimistic_facts() {
        let message = project_json(MESSAGE).unwrap();
        let mut coordinator = notification_runtime::Coordinator::default();
        let generation = coordinator.set_enabled(true, 0.0).unwrap().unwrap();
        let mut options = rules::Options::default();
        options.watched_user_ids = "user:opaque".into();
        options.cooldown_seconds = 0.0;
        let provenance = Provenance {
            optimistic: Some(false),
            wire_sticker_items_matches_source: true,
        };
        let outcome = message
            .consume_notification_rules(
                &facts(),
                provenance,
                &mut coordinator,
                generation,
                &options,
                1000.0,
                0,
            )
            .unwrap();
        let notification_runtime::Outcome::Notification(effect) = outcome else {
            panic!("expected a real coordinator delivery request");
        };
        assert_eq!(
            effect.notification.jump.unwrap().message_id,
            "message:opaque"
        );
        let mut own = facts();
        own.current_user_id = Some("user:opaque".into());
        assert_eq!(
            message
                .consume_notification_rules(
                    &own,
                    provenance,
                    &mut coordinator,
                    generation,
                    &options,
                    1001.0,
                    0
                )
                .unwrap(),
            notification_runtime::Outcome::Ignored
        );
        assert_eq!(
            message
                .consume_notification_rules(
                    &facts(),
                    Provenance {
                        optimistic: Some(true),
                        ..provenance
                    },
                    &mut coordinator,
                    generation,
                    &options,
                    1002.0,
                    0
                )
                .unwrap(),
            notification_runtime::Outcome::Ignored
        );
        own.channel.as_mut().unwrap().id = "wrong-channel".into();
        assert!(matches!(
            message.consume_notification_rules(
                &own,
                provenance,
                &mut coordinator,
                generation,
                &options,
                1003.0,
                0
            ),
            Err(ConsumeError::Projection(
                ProjectionError::ChannelIdentityMismatch
            ))
        ));
    }

    #[repr(C)]
    struct Event {
        name: *const u8,
        name_len: usize,
        json: *const u8,
        json_len: usize,
    }
    struct OriginalState {
        bytes: RefCell<Vec<u8>>,
        calls: Cell<usize>,
        arguments_unchanged: Cell<bool>,
        expected_event: Cell<*const c_void>,
        native_error: bool,
    }
    unsafe extern "C" fn original(
        out: *mut c_void,
        store: *mut c_void,
        event: *const c_void,
        context: *mut c_void,
    ) -> *mut c_void {
        let state = unsafe { &*context.cast::<OriginalState>() };
        state.calls.set(state.calls.get() + 1);
        state
            .arguments_unchanged
            .set(store == ptr::dangling_mut::<u8>().cast() && event == state.expected_event.get());
        // Destroy the complete borrowed allocation before the observer can run.
        drop(state.bytes.replace(Vec::new()));
        // Initialize ONLY the active niche; the other eleven words remain uninitialized.
        unsafe {
            ptr::write_unaligned(
                out.cast::<u64>(),
                if state.native_error {
                    u64::MAX
                } else {
                    u64::MAX - 1
                },
            );
        }
        out
    }
    fn prepared() -> Prepared {
        Prepared {
            metadata: gateway_dispatch_locators::GatewayCreate {
                handler: 0,
                table_slots: Vec::new(),
                parse_json: 0,
                name_pointer: 0,
                name_length: 8,
                json_pointer: 16,
                json_length: 24,
                success_niche: u64::MAX - 1,
                parser_fields: 0,
            },
        }
    }

    #[test]
    fn original_once_preserves_opaque_output_and_owned_lifetime_on_all_observer_paths() {
        for (name, bytes, native_error, observer_panics, expected) in [
            (b"MESSAGE_CREATE", MESSAGE, false, false, Delivery::Observed),
            (
                b"MESSAGE_CREATE",
                MESSAGE,
                true,
                false,
                Delivery::NativeRejected,
            ),
            (
                b"MESSAGE_CREATE",
                b"not json".as_slice(),
                false,
                false,
                Delivery::ProjectionRejected(ProjectionError::InvalidJson),
            ),
            (
                b"MESSAGE_CREATE",
                MESSAGE,
                false,
                true,
                Delivery::ObserverPanicked,
            ),
            (
                b"MESSAGE_UPDATE",
                MESSAGE,
                false,
                false,
                Delivery::ProjectionRejected(ProjectionError::WrongEvent),
            ),
        ] {
            let state = OriginalState {
                bytes: RefCell::new(bytes.to_vec()),
                calls: Cell::new(0),
                arguments_unchanged: Cell::new(false),
                expected_event: Cell::new(ptr::null()),
                native_error,
            };
            let event = {
                let bytes = state.bytes.borrow();
                Event {
                    name: name.as_ptr(),
                    name_len: name.len(),
                    json: bytes.as_ptr(),
                    json_len: bytes.len(),
                }
            };
            state.expected_event.set((&raw const event).cast());
            let mut out = MaybeUninit::<[u64; 12]>::uninit();
            let pointer = out.as_mut_ptr().cast();
            let observed = Cell::new(false);
            let result = unsafe {
                prepared().forward_once(
                    original,
                    pointer,
                    ptr::dangling_mut::<u8>().cast(),
                    (&raw const event).cast(),
                    (&raw const state).cast_mut().cast(),
                    |message| {
                        assert_eq!(state.calls.get(), 1);
                        assert!(state.bytes.borrow().is_empty());
                        assert_eq!(message.content, OwnedContent::Text("hello".into()));
                        observed.set(true);
                        if observer_panics {
                            panic!("observer fixture");
                        }
                    },
                )
            };
            assert_eq!(result.returned, pointer);
            assert_eq!(result.delivery, expected);
            assert_eq!(state.calls.get(), 1);
            assert!(state.arguments_unchanged.get());
            assert_eq!(
                observed.get(),
                matches!(expected, Delivery::Observed | Delivery::ObserverPanicked)
            );
            // Deliberately never assume_init/read/copy the opaque aggregate.
        }
    }
}
