//! Finite append jobs for account-owned notifications and the isolated preview.
use crate::{
    backup_task::TaskSlot,
    notification_identity::WindowsIdentity,
    notification_log::{Completion, Failure, LogStore, StorageJob},
};
use embercord_core::{platform_settings::MAX_DOCUMENT_BYTES, plugin_data::PluginData};
use embercord_features::notifications::LOG_KEY;
use std::{io, num::NonZeroU64, panic::UnwindSafe};

const RECORD_FLAG: &str = "EMBERCORD_OFFICIAL_RELATIONSHIP_LOG_RECORD";
const FIXTURE_TAG: &str = "EMBERCORD_OFFICIAL_DISPOSABLE_PROFILE";

static TASK: TaskSlot<Completion> = TaskSlot::new();

fn recording_tag() -> Option<String> {
    if !std::env::var_os(RECORD_FLAG).is_some_and(|value| value == "1")
        || !crate::notification_log_preview::preview_enabled()
    {
        return None;
    }
    let tag = std::env::var(FIXTURE_TAG).ok()?;
    ((1..=48).contains(&tag.len()) && tag.bytes().all(|byte| byte.is_ascii_alphanumeric()))
        .then_some(tag)
}

pub(crate) fn enabled() -> bool {
    recording_tag().is_some()
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Scope {
    Account(NonZeroU64),
    GuardedAccount(String, NonZeroU64),
    Preview(String),
}

impl Scope {
    pub(crate) fn account(account: NonZeroU64) -> Option<Self> {
        let tag = std::env::var_os(FIXTURE_TAG);
        match tag {
            None if !crate::command_runtime::no_send_guard_status().0 => {
                Some(Self::Account(account))
            }
            #[cfg(feature = "native-development-hooks")]
            Some(tag)
                if crate::command_runtime::ready()
                    && crate::command_runtime::no_send_guard_status().0 =>
            {
                Some(Self::GuardedAccount(tag.into_string().ok()?, account))
            }
            _ => None,
        }
    }

    pub(crate) fn preview() -> Option<Self> {
        crate::notification_log_preview::preview_enabled()
            .then(|| std::env::var(FIXTURE_TAG).ok())
            .flatten()
            .map(Self::Preview)
    }

    pub(crate) fn store(&self) -> io::Result<(PluginData, String)> {
        let unavailable = || io::Error::other("Notification log owner unavailable");
        match self {
            Self::Account(account) if Self::account(*account).as_ref() == Some(self) => {
                Ok((PluginData::open()?, private_log_key(*account)))
            }
            #[cfg(feature = "native-development-hooks")]
            Self::GuardedAccount(tag, account)
                if Self::account(*account).as_ref() == Some(self) =>
            {
                Ok((PluginData::open_fixture(tag)?, private_log_key(*account)))
            }
            #[cfg(feature = "native-development-hooks")]
            Self::Preview(tag) if Self::preview().as_ref() == Some(self) => {
                Ok((PluginData::open_fixture(tag)?, LOG_KEY.into()))
            }
            _ => Err(unavailable()),
        }
    }
}

pub(crate) fn private_log_key(account: NonZeroU64) -> String {
    format!("{LOG_KEY}-{account}")
}

/// Return the provider's failure completion to the caller if no worker starts.
pub(crate) fn start(job: StorageJob, scope: Option<Scope>) -> Result<(), Completion> {
    if !job.is_append() {
        return Err(job.failed(Failure::Storage));
    }
    let scope = match scope {
        Some(Scope::Preview(tag)) if recording_tag().as_deref() == Some(tag.as_str()) => {
            Scope::Preview(tag)
        }
        Some(scope @ (Scope::Account(_) | Scope::GuardedAccount(_, _))) => scope,
        _ => return Err(job.failed(Failure::Storage)),
    };
    if !TASK.try_start() {
        return Err(job.failed(Failure::Storage));
    }
    let startup_failure = job.failure_receipt(Failure::Storage);
    let started = std::thread::Builder::new()
        .name("embercord-notification-log-record".into())
        .spawn(move || {
            let completion = run_catching(job, |job| record(job, &scope));
            TASK.complete(completion);
            crate::refresh::redraw();
        });
    match started {
        Ok(thread) => {
            drop(thread);
            Ok(())
        }
        Err(_) => {
            TASK.abort_start();
            Err(startup_failure)
        }
    }
}

pub(crate) fn take() -> Option<Completion> {
    busy().then(|| TASK.take()).flatten()
}

pub(crate) fn busy() -> bool {
    TASK.is_active()
}

fn run_catching(
    job: StorageJob,
    execute: impl FnOnce(StorageJob) -> Completion + UnwindSafe,
) -> Completion {
    let failure = job.failure_receipt(Failure::Storage);
    std::panic::catch_unwind(|| execute(job)).unwrap_or(failure)
}

fn record(job: StorageJob, scope: &Scope) -> Completion {
    let Ok((data, key)) = scope.store() else {
        return job.failed(Failure::Storage);
    };
    job.execute_with(&mut OwnedLog { data, key }, &mut WindowsIdentity)
}

struct OwnedLog {
    data: PluginData,
    key: String,
}

impl LogStore for OwnedLog {
    fn update<T>(
        &mut self,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T> {
        self.data
            .update_bytes_bounded(&self.key, MAX_DOCUMENT_BYTES, update)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notification_log::LogProvider;
    use embercord_features::notifications::{LogRequest, Notification, Provider};

    #[test]
    fn notification_log_record_refuses_delete_and_returns_its_receipt() {
        let mut provider = LogProvider::default();
        provider.delete("synthetic-id".into()).unwrap();
        let job = provider.take_job().unwrap();
        let Err(completion) = start(job, None) else {
            panic!("a guarded recording worker cannot accept a delete");
        };
        assert_eq!(provider.complete(completion), Some(Err(Failure::Storage)));
    }

    #[test]
    fn notification_log_record_worker_panic_releases_the_owning_provider() {
        let mut provider = LogProvider::default();
        for title in ["first", "second"] {
            <LogProvider as Provider<(), ()>>::submit_log(
                &mut provider,
                LogRequest {
                    data: Notification::<()>::plain(title.into(), vec![]).data,
                    limit: 50.0,
                },
            )
            .unwrap();
        }

        let job = provider.take_job().unwrap();
        assert!(provider.take_job().is_none());
        let completion = run_catching(job, |_| panic!("synthetic worker failure"));
        assert_eq!(provider.complete(completion), Some(Err(Failure::Storage)));
        assert!(provider.take_job().is_some());
    }
}
