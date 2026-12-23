//! Shared notification delivery/log policy for NotificationRules and VoiceSessionToolkit.
//! Vencord contributors, 2023, GPL-3.0-or-later. Public source SHA256:
//! Notifications.tsx 59bcf4bbd7106d2234a22c5918c35f4a1ddfc754d04506a81714fa3ee589b5a0;
//! notificationLog.tsx 59cca56722755ee7681c85cffbdd55ec4404877eda65784b076ed83c9af9c9c7;
//! NotificationComponent.tsx 594aff398079012262154788671401e052ca2b2c880b15201cbc174f3ebcd0e8.
//! Settings.ts defaults b440ae162831f63cbbebdb704ab9e7586b3bb5829294aaf34688762d5bcbca9d.
//!
//! This is callable domain policy, not Windows/GPUI delivery, permission, storage or a timer.
//! Providers must own their submitted payloads, keep callbacks alive independently of plugin stop,
//! serialize log updates, and advance their existing in-app queue only after successful close.
//! No queue/history cap is invented here. The source log setting 200 means unlimited, not 200.

pub use crate::notification_rules::{NativeMode, Permission, Route};
use crate::notification_rules::{notification_route, permission_result};

pub const LOG_KEY: &str = "notification-log";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Position {
    TopRight,
    BottomRight,
}

/// A fresh projection of shared notification settings, not a second settings store.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub native_mode: NativeMode,
    pub log_limit: f64,
    pub timeout_ms: f64,
    pub position: Position,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            native_mode: NativeMode::NotFocused,
            log_limit: 50.0,
            timeout_ms: 5000.0,
            position: Position::BottomRight,
        }
    }
}

/// Current provider facts at the dispatch boundary. No native handle crosses this interface.
#[derive(Clone, Copy, Debug)]
pub struct Facts {
    pub focused: bool,
    pub native_available: bool,
    pub permission: Permission,
}

/// UTF-16 retains JS strings, including a preview ending in an unpaired surrogate. A provider whose
/// API requires UTF-8 must explicitly choose a conversion policy, not silently lose source data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisplayData {
    pub title: String,
    pub body: Vec<u16>,
    pub icon: Option<String>,
    pub image: Option<String>,
    pub color: Option<String>,
}

/// Action and rich-body tokens are owned by the caller/provider, never serialized into the log.
/// NotificationRules supplies its captured jump target; VoiceSessionToolkit supplies its completed
/// session copy action. No callback is re-gated against plugin enablement when clicked later.
#[derive(Debug)]
pub struct Notification<Action, Rich = ()> {
    pub data: DisplayData,
    pub on_click: Option<Action>,
    pub on_close: Option<Action>,
    pub rich_body: Option<Rich>,
    pub permanent: bool,
    pub no_persist: bool,
    pub dismiss_on_click: bool,
}
impl<Action, Rich> Notification<Action, Rich> {
    pub fn plain(title: String, body: Vec<u16>) -> Self {
        Self {
            data: DisplayData {
                title,
                body,
                icon: None,
                image: None,
                color: None,
            },
            on_click: None,
            on_close: None,
            rich_body: None,
            permanent: false,
            no_persist: false,
            dismiss_on_click: true,
        }
    }
}

impl From<crate::notification_rules::Notification>
    for Notification<crate::notification_rules::JumpTarget>
{
    fn from(value: crate::notification_rules::Notification) -> Self {
        let mut notification = Self::plain(value.title, value.body);
        notification.data.icon = value.icon;
        notification.on_click = value.jump;
        notification
    }
}

/// The native constructor receives the plain body and these callbacks only. Rich content, color,
/// permanent and dismiss-on-click are in-app properties and do not control the native API.
#[derive(Debug)]
pub struct NativeNotification<Action> {
    pub title: String,
    pub body: Vec<u16>,
    pub icon: Option<String>,
    pub image: Option<String>,
    pub on_click: Option<Action>,
    pub on_close: Option<Action>,
}
impl<Action, Rich> From<Notification<Action, Rich>> for NativeNotification<Action> {
    fn from(value: Notification<Action, Rich>) -> Self {
        Self {
            title: value.data.title,
            body: value.data.body,
            icon: value.data.icon,
            image: value.data.image,
            on_click: value.on_click,
            on_close: value.on_close,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LogRequest {
    pub data: DisplayData,
    /// Captured before asynchronous storage begins, as in persistNotification.
    pub limit: f64,
}

/// Issue timestamp and a fresh cryptographically random local UUID inside the provider's atomic
/// log-update callback, not at notification enqueue time. This ID belongs only to the local log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogIdentity {
    pub timestamp_ms: i64,
    pub id: String,
}

/// Source schema: title/body, optional icon/image/color, timestamp (epoch ms), id. No executable
/// callback, rich body, permanence, noPersist or dismissOnClick is retained.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogEntry {
    pub data: DisplayData,
    pub identity: LogIdentity,
}
impl LogEntry {
    /// JSON string encoding keeps the source's UTF-16 body even if it ends in a lone surrogate.
    /// Storage providers may use an equivalent native string codec; never serialize body as an array.
    pub fn to_json(&self) -> String {
        let mut body = String::from("\"");
        for unit in &self.data.body {
            use std::fmt::Write;
            write!(&mut body, "\\u{unit:04x}").expect("writing to String cannot fail");
        }
        body.push('"');
        let mut fields = vec![
            format!(
                "\"title\":{}",
                serde_json::to_string(&self.data.title).unwrap()
            ),
            format!("\"body\":{body}"),
        ];
        for (name, value) in [
            ("icon", &self.data.icon),
            ("image", &self.data.image),
            ("color", &self.data.color),
        ] {
            if let Some(value) = value {
                fields.push(format!(
                    "\"{name}\":{}",
                    serde_json::to_string(value).unwrap()
                ));
            }
        }
        fields.push(format!("\"timestamp\":{}", self.identity.timestamp_ms));
        fields.push(format!(
            "\"id\":{}",
            serde_json::to_string(&self.identity.id).unwrap()
        ));
        format!("{{{}}}", fields.join(","))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogError {
    /// Mirrors assigning a fractional, negative or oversized JS Array.length; do not silently clamp
    /// unsupported imported limits. NaN/+infinity never meet the source's length > limit condition.
    InvalidArrayLength,
}

/// Execute inside the provider's serialized storage update, then commit before signaling observers.
/// Disabled logging leaves the existing log intact. Entry order is newest first; 200 is unlimited.
pub fn apply_log(
    entries: &mut Vec<LogEntry>,
    request: LogRequest,
    identity: LogIdentity,
) -> Result<bool, LogError> {
    if request.limit == 0.0 {
        return Ok(false);
    }
    let length = entries.len() as f64 + 1.0;
    let truncate = if length > request.limit && request.limit != 200.0 {
        if request.limit < 0.0 || request.limit > u32::MAX as f64 || request.limit.fract() != 0.0 {
            return Err(LogError::InvalidArrayLength);
        }
        Some(request.limit as usize)
    } else {
        None
    };
    entries.insert(
        0,
        LogEntry {
            data: request.data,
            identity,
        },
    );
    if let Some(limit) = truncate {
        entries.truncate(limit);
    }
    Ok(true)
}

/// Source removes the first matching ID and signals observers only when one was found and the
/// provider's store update succeeded. This does not dismiss an already delivered notification.
pub fn delete_log_entry(entries: &mut Vec<LogEntry>, id: &str) -> bool {
    let Some(index) = entries.iter().position(|entry| entry.identity.id == id) else {
        return false;
    };
    entries.remove(index);
    true
}

#[derive(Debug, Eq, PartialEq)]
pub enum ProviderError<E> {
    Unavailable,
    Failed(E),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogCompletion {
    NotifyObservers,
    Unchanged,
}

/// Call only after the actual atomic store update completes. Failed commits never notify; a
/// missing deletion never notifies. This result cannot change a delivery already submitted.
pub fn log_update_completed<E>(
    result: Result<bool, ProviderError<E>>,
) -> Result<LogCompletion, ProviderError<E>> {
    result.map(|changed| {
        if changed {
            LogCompletion::NotifyObservers
        } else {
            LogCompletion::Unchanged
        }
    })
}

/// Methods submit owned effects and must return without waiting for user permission, notification
/// close or log IO. Accepted log submission is not a successful commit. Its eventual result is
/// independent of delivery. enqueue owns one FIFO item until its close wrapper completes; no cap.
/// submit_native succeeds only after construction and callback registration, and never waits for
/// user dismissal. enqueue uses the current shared timeout/position when displayed, not a stale
/// dispatch snapshot. Native creation, queue admission, eventual close and log commit are distinct.
pub trait Provider<Action, Rich = ()> {
    type Error;
    fn submit_log(&mut self, request: LogRequest) -> Result<(), ProviderError<Self::Error>>;
    fn submit_native(
        &mut self,
        notification: NativeNotification<Action>,
    ) -> Result<(), ProviderError<Self::Error>>;
    fn enqueue(
        &mut self,
        notification: Notification<Action, Rich>,
    ) -> Result<(), ProviderError<Self::Error>>;
}

/// Explicit dormant provider for consumers before native/storage/queue services are proven.
pub struct Unavailable;
impl<Action, Rich> Provider<Action, Rich> for Unavailable {
    type Error = std::convert::Infallible;
    fn submit_log(&mut self, _: LogRequest) -> Result<(), ProviderError<Self::Error>> {
        Err(ProviderError::Unavailable)
    }
    fn submit_native(
        &mut self,
        _: NativeNotification<Action>,
    ) -> Result<(), ProviderError<Self::Error>> {
        Err(ProviderError::Unavailable)
    }
    fn enqueue(&mut self, _: Notification<Action, Rich>) -> Result<(), ProviderError<Self::Error>> {
        Err(ProviderError::Unavailable)
    }
}

#[derive(Debug)]
pub enum LogSubmission<E> {
    Skipped,
    Accepted,
    Failed(ProviderError<E>),
}

#[derive(Debug)]
pub struct PendingPermission<Action, Rich = ()> {
    notification: Notification<Action, Rich>,
}

#[derive(Debug)]
pub enum Delivery<Action, Rich, E> {
    NativeAccepted,
    InAppQueued,
    PermissionRequired(PendingPermission<Action, Rich>),
    Failed(ProviderError<E>),
}

#[derive(Debug)]
pub struct DispatchReport<Action, Rich, E> {
    pub log: LogSubmission<E>,
    pub delivery: Delivery<Action, Rich, E>,
}

/// Submit persistence first, independently and without awaiting it; then use the existing exact
/// route policy. The report never equates delivery acceptance, notification close and persistence.
pub fn dispatch<Action, Rich, P: Provider<Action, Rich>>(
    notification: Notification<Action, Rich>,
    settings: Settings,
    facts: Facts,
    provider: &mut P,
) -> DispatchReport<Action, Rich, P::Error> {
    let log = if notification.no_persist || settings.log_limit == 0.0 {
        LogSubmission::Skipped
    } else {
        match provider.submit_log(LogRequest {
            data: notification.data.clone(),
            limit: settings.log_limit,
        }) {
            Ok(()) => LogSubmission::Accepted,
            Err(error) => LogSubmission::Failed(error),
        }
    };
    let route = notification_route(
        settings.native_mode,
        facts.focused,
        facts.native_available,
        facts.permission,
    );
    DispatchReport {
        log,
        delivery: deliver(notification, route, provider),
    }
}

fn deliver<Action, Rich, P: Provider<Action, Rich>>(
    notification: Notification<Action, Rich>,
    route: Route,
    provider: &mut P,
) -> Delivery<Action, Rich, P::Error> {
    match route {
        Route::RequestPermission => {
            Delivery::PermissionRequired(PendingPermission { notification })
        }
        Route::Native => match provider.submit_native(notification.into()) {
            Ok(()) => Delivery::NativeAccepted,
            Err(error) => Delivery::Failed(error),
        },
        Route::InAppQueue => match provider.enqueue(notification) {
            Ok(()) => Delivery::InAppQueued,
            Err(error) => Delivery::Failed(error),
        },
    }
}

/// Consume the captured permission request once. Do not re-read focus/mode or persist a second
/// entry after the asynchronous answer. Rejection and native construction failure do not queue.
pub fn resume_permission<Action, Rich, P: Provider<Action, Rich>>(
    pending: PendingPermission<Action, Rich>,
    result: Result<bool, ProviderError<P::Error>>,
    provider: &mut P,
) -> Delivery<Action, Rich, P::Error> {
    match permission_result(result) {
        Ok(route) => deliver(pending.notification, route, provider),
        Err(error) => Delivery::Failed(error),
    }
}

/// Invoke the captured click first. If it throws/fails, the source never reaches auto-dismiss.
/// Native clicks invoke only their action; native close behavior belongs to the actual API.
pub fn in_app_click<Action, E>(
    notification: &Notification<Action, impl Sized>,
    invoke: impl FnOnce(&Action) -> Result<(), E>,
) -> Result<bool, E> {
    if let Some(action) = &notification.on_click {
        invoke(action)?;
    }
    Ok(notification.dismiss_on_click)
}

/// Close button/context menu/timeout call only onClose. Clear the displayed item and resolve its
/// queue promise after this succeeds. A callback failure must not be reported as a successful close.
pub fn in_app_close<Action, E>(
    notification: &Notification<Action, impl Sized>,
    invoke: impl FnOnce(&Action) -> Result<(), E>,
) -> Result<(), E> {
    if let Some(action) = &notification.on_close {
        invoke(action)?;
    }
    Ok(())
}

/// The provider resets elapsed to zero while paused and starts a fresh timeout on hover/focus or
/// timeout-setting changes. There is no accumulated background lifetime and no timer here.
pub fn in_app_timeout_runs(timeout_ms: f64, hovered: bool, focused: bool, permanent: bool) -> bool {
    !hovered && focused && timeout_ms != 0.0 && !permanent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fixture {
        calls: Vec<&'static str>,
        fail_log: bool,
        fail_native: bool,
        clicked: Option<String>,
    }
    impl Provider<String> for Fixture {
        type Error = &'static str;
        fn submit_log(&mut self, _: LogRequest) -> Result<(), ProviderError<Self::Error>> {
            self.calls.push("log");
            if self.fail_log {
                Err(ProviderError::Failed("log"))
            } else {
                Ok(())
            }
        }
        fn submit_native(
            &mut self,
            notification: NativeNotification<String>,
        ) -> Result<(), ProviderError<Self::Error>> {
            self.calls.push("native");
            self.clicked = notification.on_click;
            if self.fail_native {
                Err(ProviderError::Failed("native"))
            } else {
                Ok(())
            }
        }
        fn enqueue(
            &mut self,
            notification: Notification<String>,
        ) -> Result<(), ProviderError<Self::Error>> {
            self.calls.push("queue");
            self.clicked = notification.on_click;
            Ok(())
        }
    }
    fn notification() -> Notification<String> {
        let mut value = Notification::plain("title".into(), "body".encode_utf16().collect());
        value.on_click = Some("captured jump or completed session".into());
        value
    }
    fn native_facts(permission: Permission) -> Facts {
        Facts {
            focused: false,
            native_available: true,
            permission,
        }
    }

    #[test]
    fn logging_is_independent_and_permission_continuation_does_not_repeat_it() {
        let mut provider = Fixture {
            fail_log: true,
            ..Fixture::default()
        };
        let report = dispatch(
            notification(),
            Settings::default(),
            native_facts(Permission::Default),
            &mut provider,
        );
        assert!(matches!(
            report.log,
            LogSubmission::Failed(ProviderError::Failed("log"))
        ));
        let Delivery::PermissionRequired(pending) = report.delivery else {
            panic!("permission is asynchronous")
        };
        assert_eq!(provider.calls, ["log"]);
        assert!(matches!(
            resume_permission(pending, Ok(false), &mut provider),
            Delivery::InAppQueued
        ));
        assert_eq!(provider.calls, ["log", "queue"]);
        assert_eq!(
            provider.clicked.as_deref(),
            Some("captured jump or completed session")
        );

        let mut provider = Fixture {
            fail_native: true,
            ..Fixture::default()
        };
        let report = dispatch(
            notification(),
            Settings::default(),
            native_facts(Permission::Granted),
            &mut provider,
        );
        assert!(matches!(
            report.delivery,
            Delivery::Failed(ProviderError::Failed("native"))
        ));
        assert_eq!(provider.calls, ["log", "native"]); // No invented queue fallback.
        let report = dispatch(
            notification(),
            Settings::default(),
            native_facts(Permission::Default),
            &mut provider,
        );
        let Delivery::PermissionRequired(pending) = report.delivery else {
            panic!()
        };
        assert!(matches!(
            resume_permission(
                pending,
                Err(ProviderError::Failed("permission")),
                &mut provider
            ),
            Delivery::Failed(ProviderError::Failed("permission"))
        ));
        assert_eq!(provider.calls, ["log", "native", "log"]);
        let report = dispatch(
            notification(),
            Settings::default(),
            native_facts(Permission::Granted),
            &mut Unavailable,
        );
        assert!(matches!(
            report.delivery,
            Delivery::Failed(ProviderError::Unavailable)
        ));

        provider.calls.clear();
        let mut no_persist = notification();
        no_persist.no_persist = true;
        let report = dispatch(
            no_persist,
            Settings::default(),
            native_facts(Permission::Denied),
            &mut provider,
        );
        assert!(matches!(report.log, LogSubmission::Skipped));
        assert_eq!(provider.calls, ["queue"]);
        provider.calls.clear();
        let report = dispatch(
            notification(),
            Settings {
                log_limit: 0.0,
                ..Settings::default()
            },
            native_facts(Permission::Denied),
            &mut provider,
        );
        assert!(matches!(report.log, LogSubmission::Skipped));
        assert_eq!(provider.calls, ["queue"]);
    }

    #[test]
    fn log_schema_omits_actions_and_limits_preserve_unlimited_and_disabled_meanings() {
        let data = notification().data;
        let mut entries = Vec::new();
        for id in 0..205 {
            assert!(
                apply_log(
                    &mut entries,
                    LogRequest {
                        data: data.clone(),
                        limit: 200.0
                    },
                    LogIdentity {
                        timestamp_ms: id,
                        id: id.to_string()
                    }
                )
                .unwrap()
            );
        }
        assert_eq!(entries.len(), 205);
        assert_eq!(entries[0].identity.id, "204");
        assert!(
            !apply_log(
                &mut entries,
                LogRequest {
                    data: data.clone(),
                    limit: 0.0
                },
                LogIdentity {
                    timestamp_ms: 999,
                    id: "disabled".into()
                }
            )
            .unwrap()
        );
        assert_eq!(entries.len(), 205);
        apply_log(
            &mut entries,
            LogRequest { data, limit: 2.0 },
            LogIdentity {
                timestamp_ms: 1000,
                id: "latest".into(),
            },
        )
        .unwrap();
        assert_eq!(entries.len(), 2);
        let json: serde_json::Value = serde_json::from_str(&entries[0].to_json()).unwrap();
        assert_eq!(json["body"], "body");
        assert_eq!(json["timestamp"], 1000);
        assert_eq!(json.as_object().unwrap().len(), 4);
        assert!(!delete_log_entry(&mut entries, "missing"));
        assert!(delete_log_entry(&mut entries, "latest"));
        assert_eq!(
            log_update_completed::<()>(Ok(false)),
            Ok(LogCompletion::Unchanged)
        );
        assert_eq!(
            log_update_completed::<()>(Ok(true)),
            Ok(LogCompletion::NotifyObservers)
        );
        assert_eq!(
            log_update_completed(Err(ProviderError::Failed("disk"))),
            Err(ProviderError::Failed("disk"))
        );
        entries[0].data.body = vec![0xd83d];
        assert!(entries[0].to_json().contains("\"body\":\"\\ud83d\""));
    }

    #[test]
    fn captured_clicks_and_close_failures_remain_distinct_from_dismissal() {
        let mut value = notification();
        assert_eq!(in_app_click(&value, |_| Ok::<_, ()>(())), Ok(true));
        assert_eq!(in_app_click(&value, |_| Err("callback")), Err("callback"));
        value.dismiss_on_click = false;
        assert_eq!(in_app_click(&value, |_| Ok::<_, ()>(())), Ok(false));
        value.on_close = Some("close".into());
        assert_eq!(in_app_close(&value, |_| Err("close")), Err("close"));
        assert!(!in_app_timeout_runs(5000.0, true, true, false));
        assert!(!in_app_timeout_runs(5000.0, false, false, false));
        assert!(!in_app_timeout_runs(0.0, false, true, false));
        assert!(in_app_timeout_runs(5000.0, false, true, false));
    }
}
