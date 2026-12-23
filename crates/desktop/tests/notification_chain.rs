//! Synthetic gateway-to-provider chain only; no hook, client, account, timer or OS notification.
#![allow(dead_code)]

#[path = "../src/string_records.rs"]
mod string_records;
#[path = "../src/gateway_dispatch_locators.rs"]
mod gateway_dispatch_locators;
#[path = "../src/gateway_message_create.rs"]
mod gateway_message_create;
#[path = "../src/notification_log.rs"]
mod notification_log;
#[path = "../src/notification_runtime.rs"]
mod notification_runtime;
#[path = "../src/shared_ui_timer.rs"]
mod shared_ui_timer;

use embercord_features::{notification_log_codec, notification_rules as rules, notifications};
use gateway_message_create::{Delivery, OwnedChannel, Provenance, StoreFacts};
use notification_runtime::{Coordinator, Generation, NavigationEffect, Outcome};
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    io,
    mem::MaybeUninit,
    ptr,
    sync::Mutex,
};

#[repr(C)]
struct BorrowedEvent {
    name: *const u8,
    name_len: usize,
    json: *const u8,
    json_len: usize,
}

struct Original {
    bytes: RefCell<Vec<u8>>,
    calls: Cell<usize>,
    event: Cell<*const c_void>,
    arguments_match: Cell<bool>,
}

unsafe extern "C" fn forward_original(
    out: *mut c_void,
    store: *mut c_void,
    event: *const c_void,
    context: *mut c_void,
) -> *mut c_void {
    // SAFETY: this test invokes only its own Rust stub with a live Original context/output.
    let original = unsafe { &*context.cast::<Original>() };
    original.calls.set(original.calls.get() + 1);
    original
        .arguments_match
        .set(event == original.event.get() && store == ptr::dangling_mut::<u8>().cast());
    // The observer must consume the pre-forward owned copy, never this native borrowed source.
    drop(original.bytes.replace(Vec::new()));
    unsafe { ptr::write_unaligned(out.cast::<u64>(), u64::MAX - 1) };
    out
}

fn receive(
    coordinator: &Mutex<Coordinator>,
    generation: Generation,
    options: &rules::Options,
    message_id: &str,
    now_ms: f64,
) -> Outcome {
    let original = Original {
        bytes: RefCell::new(
            serde_json::to_vec(&serde_json::json!({
                "id": message_id,
                "channel_id": "synthetic-channel",
                "author": {"id":"synthetic-author","username":"Synthetic sender"},
                "content": "synthetic hello",
                "attachments": [], "embeds": [], "sticker_items": [],
            }))
            .unwrap(),
        ),
        calls: Cell::new(0),
        event: Cell::new(ptr::null()),
        arguments_match: Cell::new(false),
    };
    let event = {
        let bytes = original.bytes.borrow();
        BorrowedEvent {
            name: b"MESSAGE_CREATE".as_ptr(),
            name_len: b"MESSAGE_CREATE".len(),
            json: bytes.as_ptr(),
            json_len: bytes.len(),
        }
    };
    original.event.set((&raw const event).cast());
    let prepared =
        gateway_message_create::Prepared::fixture(gateway_dispatch_locators::GatewayCreate {
            handler: 0,
            table_slots: Vec::new(),
            parse_json: 0,
            name_pointer: 0,
            name_length: 8,
            json_pointer: 16,
            json_length: 24,
            success_niche: u64::MAX - 1,
            parser_fields: 0,
        });
    let facts = StoreFacts {
        current_user_id: Some("synthetic-self".into()),
        channel: Some(OwnedChannel {
            id: "synthetic-channel".into(),
            guild_id: None,
            name: None,
            guild_name: None,
        }),
        author_avatar_url: None,
    };
    let mut out = MaybeUninit::<[u64; 12]>::uninit();
    let out_pointer = out.as_mut_ptr().cast();
    let mut received = None;
    let result = unsafe {
        prepared.forward_once(
            forward_original,
            out_pointer,
            ptr::dangling_mut::<u8>().cast(),
            (&raw const event).cast(),
            (&raw const original).cast_mut().cast(),
            |message| {
                assert!(original.bytes.borrow().is_empty());
                let mut coordinator = coordinator.lock().unwrap();
                received = Some(
                    message
                        .consume_notification_rules(
                            &facts,
                            Provenance {
                                optimistic: Some(false),
                                wire_sticker_items_matches_source: true,
                            },
                            &mut coordinator,
                            generation,
                            options,
                            now_ms,
                            600,
                        )
                        .unwrap(),
                );
            },
        )
    };
    assert_eq!(original.calls.get(), 1);
    assert!(original.arguments_match.get());
    assert_eq!(result.returned, out_pointer);
    assert_eq!(result.delivery, Delivery::Observed);
    // Only the initialized niche was observed; the rest of the output remains opaque/unread.
    received.unwrap()
}

struct Provider<'a> {
    coordinator: &'a Mutex<Coordinator>,
    calls: Vec<&'static str>,
    log: notification_log::LogProvider,
    native: Vec<notifications::NativeNotification<NavigationEffect>>,
}

impl notifications::Provider<NavigationEffect> for Provider<'_> {
    type Error = notification_log::Failure;

    fn submit_log(
        &mut self,
        request: notifications::LogRequest,
    ) -> Result<(), notifications::ProviderError<Self::Error>> {
        assert!(self.coordinator.try_lock().is_ok());
        self.calls.push("log");
        <notification_log::LogProvider as notifications::Provider<NavigationEffect>>::submit_log(
            &mut self.log,
            request,
        )
    }

    fn submit_native(
        &mut self,
        notification: notifications::NativeNotification<NavigationEffect>,
    ) -> Result<(), notifications::ProviderError<Self::Error>> {
        assert!(self.coordinator.try_lock().is_ok());
        self.calls.push("native");
        self.native.push(notification);
        Ok(())
    }

    fn enqueue(
        &mut self,
        _: notifications::Notification<NavigationEffect>,
    ) -> Result<(), notifications::ProviderError<Self::Error>> {
        self.calls.push("unexpected queue");
        Err(notifications::ProviderError::Unavailable)
    }
}

#[derive(Default)]
struct MemoryStore(Option<Vec<u8>>);
impl notification_log::LogStore for MemoryStore {
    fn update<T>(
        &mut self,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T> {
        let (after, result) = update(self.0.as_deref())?;
        self.0 = Some(after);
        Ok(result)
    }
}

fn commit_log(provider: &mut Provider<'_>, store: &mut MemoryStore, sequence: i64) {
    let job = provider.log.take_job().unwrap();
    assert!(provider.log.take_job().is_none());
    let completion = job.execute_with(store, &mut || {
        Ok(notifications::LogIdentity {
            timestamp_ms: sequence,
            id: format!("synthetic-local-log-{sequence}"),
        })
    });
    assert_eq!(
        provider.log.complete(completion),
        Some(Ok(notifications::LogCompletion::NotifyObservers)),
    );
    assert!(provider.log.take_job().is_none());
}

#[test]
fn owned_gateway_receipts_preserve_attempts_and_callbacks_through_shared_delivery() {
    let coordinator = Mutex::new(Coordinator::default());
    let generation = coordinator
        .lock()
        .unwrap()
        .set_enabled(true, 0.0)
        .unwrap()
        .unwrap();
    let mut options = rules::Options {
        watched_user_ids: "synthetic-author".into(),
        digest_interval_minutes: 1.0,
        ..rules::Options::default()
    };
    let settings = notifications::Settings::default();
    let facts = notifications::Facts {
        focused: false,
        native_available: true,
        permission: notifications::Permission::Default,
    };
    let mut provider = Provider {
        coordinator: &coordinator,
        calls: Vec::new(),
        log: notification_log::LogProvider::default(),
        native: Vec::new(),
    };
    let mut store = MemoryStore::default();
    let Outcome::Notification(effect) =
        receive(&coordinator, generation, &options, "rejected", 20_000.0)
    else {
        panic!("the watched synthetic sender must match");
    };
    let report = effect.dispatch(settings, facts, &mut provider);
    assert!(matches!(report.log, notifications::LogSubmission::Accepted));
    let notifications::Delivery::PermissionRequired(pending) = report.delivery else {
        panic!("native permission must remain an owned continuation");
    };
    assert!(matches!(
        notification_runtime::permission_resolved(
            pending,
            Err(notifications::ProviderError::Failed(
                notification_log::Failure::Storage
            )),
            &mut provider,
        ),
        notifications::Delivery::Failed(notifications::ProviderError::Failed(_)),
    ));
    assert_eq!(provider.calls, ["log"]);
    // Permission failure does not revoke the already-owned log job, nor submit it twice.
    assert!(store.0.is_none());
    commit_log(&mut provider, &mut store, 1);
    assert_eq!(
        notification_log_codec::decode(store.0.as_ref().unwrap())
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        receive(&coordinator, generation, &options, "no-retry", 20_001.0),
        Outcome::Ignored,
    );

    options.digest_mode = true;
    for (message, pending) in [("digest-first", 1), ("digest-latest", 2)] {
        assert_eq!(
            receive(&coordinator, generation, &options, message, 90_000.0),
            Outcome::QueuedDigest { pending },
        );
    }
    let Outcome::Notification(effect) = coordinator
        .lock()
        .unwrap()
        .tick(generation, &options, 120_000.0)
    else {
        panic!("the source cadence must remove the due digest before delivery");
    };
    assert_eq!(
        effect.notification.title,
        "Notification Rules · 2 new matches"
    );
    assert_eq!(
        effect.navigation().unwrap().target.message_id,
        "digest-latest"
    );
    let report = effect.dispatch(
        settings,
        notifications::Facts {
            permission: notifications::Permission::Granted,
            ..facts
        },
        &mut notifications::Unavailable,
    );
    assert!(matches!(
        report.log,
        notifications::LogSubmission::Failed(notifications::ProviderError::Unavailable)
    ));
    assert!(matches!(
        report.delivery,
        notifications::Delivery::Failed(notifications::ProviderError::Unavailable)
    ));
    assert_eq!(
        coordinator
            .lock()
            .unwrap()
            .tick(generation, &options, 180_000.0),
        Outcome::Ignored
    );

    options.digest_mode = false;
    let Outcome::Notification(effect) =
        receive(&coordinator, generation, &options, "after-stop", 200_000.0)
    else {
        panic!("a later independent receipt must match");
    };
    let report = effect.dispatch(settings, facts, &mut provider);
    let notifications::Delivery::PermissionRequired(pending) = report.delivery else {
        panic!("the permission continuation must retain its captured callback");
    };
    assert!(coordinator.lock().unwrap().stop(generation));
    assert!(matches!(
        notification_runtime::permission_resolved(pending, Ok(true), &mut provider),
        notifications::Delivery::NativeAccepted
    ));
    assert_eq!(provider.calls, ["log", "log", "native"]);
    let captured = provider.native.pop().unwrap().on_click.unwrap();
    struct Navigation(Vec<String>);
    impl notification_runtime::NavigationProvider for Navigation {
        fn transition_to(
            &mut self,
            path: &str,
        ) -> Result<(), notification_runtime::NavigationError> {
            self.0.push(path.into());
            Ok(())
        }
        fn focus_client(&mut self) -> Result<(), notification_runtime::NavigationError> {
            self.0.push("focus".into());
            Ok(())
        }
    }
    let mut navigation = Navigation(Vec::new());
    captured.dispatch(&mut navigation).unwrap();
    assert_eq!(
        navigation.0,
        ["/channels/@me/synthetic-channel/after-stop", "focus"]
    );
    commit_log(&mut provider, &mut store, 2);
    let entries = notification_log_codec::decode(store.0.as_ref().unwrap()).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].identity.id, "synthetic-local-log-2");
    assert!(
        entries
            .iter()
            .all(|entry| !entry.to_json().contains("on_click"))
    );
}
