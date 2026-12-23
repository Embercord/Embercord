//! Explicit development-only stage receipt for silent message-click refusals.
//! The API accepts only fixed stages: no native pointers, identities or content.
#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
#[path = "message_row_selection.rs"]
pub(crate) mod selection;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Stage {
    Subscribed,
    Unsubscribed,
    RowEntry,
    RowWanted,
    RowServiceIdentityMismatch,
    RowMessageIdentityMismatch,
    RowRetained,
    RowOutputMismatch,
    RowDivReady,
    RowBindingFailed,
    RowBound,
    RowWrapped,
    RowPanic,
    ClickEntry,
    ClickInvalid,
    ClickParsed,
    ConsumerEntry,
    ConsumerDisabled,
    GestureRejected,
    ScopeAttempt,
    ScopeAbsent,
    ScopeIdentityMismatch,
    ScopeUpgradeFailed,
    ScopeEntered,
    StoreEntered,
    CanonicalFound,
    PolicyCopied,
    GuildPermissionUnknown,
    ActionIgnored,
    RequestPrepared,
    RenderedSnapshotFound,
    OperationIgnored,
    OperationUnavailable,
    MissingLiveMessage,
    InvalidMessage,
    NativeEditRejected,
    RenderedMessageUnavailable,
    RenderedMessageChanged,
    OtherOperationError,
    RequestedReply,
    RequestedEdit,
    RequestedDelete,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    DeleteFixtureAccepted,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    DeleteFixtureDenied,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    DeleteFixtureReleasedInput,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    ReviewedAuthor,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    ReviewedModerator,
    #[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
    ReviewedUserInstall,
    #[cfg(feature = "native-development-hooks")]
    RetainedBound,
    #[cfg(feature = "native-development-hooks")]
    RetainedBindingFailed,
    #[cfg(feature = "native-development-hooks")]
    RetainedClickEntered,
    #[cfg(feature = "native-development-hooks")]
    RetainedClickBlocked,
    #[cfg(feature = "native-development-hooks")]
    RetainedClickInvalid,
    #[cfg(feature = "native-development-hooks")]
    RetainedTimestamp,
    #[cfg(feature = "native-development-hooks")]
    RetainedGuildTag,
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn review_requested() -> bool {
    static REQUESTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *REQUESTED.get_or_init(|| {
        std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_CLICK_REVIEW").is_some_and(|v| v == "1")
    })
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn delete_fixture_enabled() -> bool {
    static REQUESTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    crate::command_runtime::no_send_guard_status().0
        && *REQUESTED.get_or_init(|| {
            std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_CLICK_DELETE_FIXTURE")
                .is_some_and(|value| value == "1")
        })
}

#[cfg(any(feature = "native-development-hooks", test))]
pub(crate) fn record(stage: Stage) {
    use std::{
        collections::BTreeSet,
        sync::{Mutex, OnceLock},
    };
    static SEEN: OnceLock<Option<Mutex<BTreeSet<Stage>>>> = OnceLock::new();
    let _ = std::panic::catch_unwind(|| {
        let Some(seen) = SEEN.get_or_init(|| {
            std::env::var_os("EMBERCORD_MESSAGE_CLICK_DIAGNOSTICS")
                .is_some_and(|value| value == "1")
                .then(|| Mutex::new(BTreeSet::new()))
        }) else {
            return;
        };
        let Ok(mut seen) = seen.try_lock() else {
            return;
        };
        if !seen.insert(stage) {
            return;
        }
        // At most one write per fixed stage, with no background worker or frame polling.
        // This diagnostic mutex is never held across a native call.
        if let Ok(directory) = embercord_core::data_directory()
            && let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
                "enabled": true,
                "stages": seen.iter().map(|stage| format!("{stage:?}")).collect::<Vec<_>>(),
            }))
        {
            let _ = std::fs::write(directory.join("message-click-diagnostics.json"), bytes);
        }
    });
}

#[cfg(not(any(feature = "native-development-hooks", test)))]
pub(crate) fn record(_: Stage) {}
