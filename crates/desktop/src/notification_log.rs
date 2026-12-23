//! Shared private notification-log jobs for NotificationRules and VoiceSessionToolkit.
//! No thread, worker, timer, native notification, profile access or startup registration is created.
//! One caller-owned LogProvider must serve both consumers. The caller's existing executor takes,
//! executes and completes its jobs in order; provider callbacks never perform storage IO.
//! Plugin stop does not clear accepted log jobs. Presentation belongs to the calling service.

use embercord_core::plugin_data::PluginData;
use embercord_features::{
    notification_log_codec,
    notifications::{self, LogCompletion, LogIdentity, LogRequest, ProviderError},
};
use std::{collections::VecDeque, io};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Storage,
    UnsupportedLog,
    InvalidLimit,
    Identity,
    SequenceExhausted,
}

/// Issue Date.now-equivalent epoch milliseconds and a fresh cryptographic local UUID inside the
/// atomic update callback. The ID never leaves private notification-log storage. Production must
/// supply a proved OS-random/time provider; fixture closures are not production identity sources.
pub trait IdentitySource {
    fn issue(&mut self) -> Result<LogIdentity, Failure>;
}
impl<F: FnMut() -> Result<LogIdentity, Failure>> IdentitySource for F {
    fn issue(&mut self) -> Result<LogIdentity, Failure> {
        self()
    }
}

/// This narrow adapter uses the existing PluginData raw atomic transaction. Implementations must
/// retain their storage lock through read, callback, atomic commit and failure rollback; callback
/// output may be returned only after commit. No cached log snapshot authorizes a later overwrite.
pub trait LogStore {
    fn update<T>(
        &mut self,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T>;
}
impl LogStore for PluginData {
    fn update<T>(
        &mut self,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T> {
        self.update_bytes(notifications::LOG_KEY, update)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JobId(u64);

enum Operation {
    Append(LogRequest),
    Delete(String),
}

pub struct StorageJob {
    id: JobId,
    operation: Operation,
}

pub struct Completion {
    id: JobId,
    result: Result<LogCompletion, Failure>,
}

impl StorageJob {
    #[cfg(any(test, target_arch = "x86_64"))]
    pub(crate) fn is_append(&self) -> bool {
        matches!(self.operation, Operation::Append(_))
    }

    /// Run only on the existing caller-owned storage executor. This resolves private PluginData
    /// there, not while dispatching a borrowed UI/gateway event. No identity fallback is invented.
    pub fn execute(self, identity: &mut impl IdentitySource) -> Completion {
        match PluginData::open() {
            Ok(mut store) => self.execute_with(&mut store, identity),
            Err(_) => self.failed(Failure::Storage),
        }
    }

    pub fn failed(self, failure: Failure) -> Completion {
        self.failure_receipt(failure)
    }

    /// Retain the same completion identity across a fallible handoff of the job.
    pub(crate) fn failure_receipt(&self, failure: Failure) -> Completion {
        Completion {
            id: self.id,
            result: Err(failure),
        }
    }

    pub fn execute_with(
        self,
        store: &mut impl LogStore,
        identity: &mut impl IdentitySource,
    ) -> Completion {
        let mut callback_failure = None;
        let result = store.update(|before| {
            let apply = || -> Result<(Vec<u8>, bool), Failure> {
                let mut entries = match before {
                    Some(bytes) => notification_log_codec::decode(bytes)
                        .map_err(|_| Failure::UnsupportedLog)?,
                    None => Vec::new(),
                };
                let changed = match self.operation {
                    Operation::Append(request) => {
                        let identity = identity.issue()?;
                        notifications::apply_log(&mut entries, request, identity)
                            .map_err(|_| Failure::InvalidLimit)?
                    }
                    Operation::Delete(id) => notifications::delete_log_entry(&mut entries, &id),
                };
                Ok((notification_log_codec::encode(&entries), changed))
            };
            apply().map_err(|failure| {
                callback_failure = Some(failure);
                io::Error::other("notification log update could not be prepared")
            })
        });
        let result = match result {
            Ok(changed) => notifications::log_update_completed::<Failure>(Ok(changed))
                .map_err(|_| Failure::Storage),
            Err(_) => Err(callback_failure.unwrap_or(Failure::Storage)),
        };
        Completion {
            id: self.id,
            result,
        }
    }
}

#[derive(Default)]
pub struct LogProvider {
    sequence: u64,
    pending: VecDeque<StorageJob>,
    in_flight: Option<JobId>,
}
impl LogProvider {
    fn queue(&mut self, operation: Operation) -> Result<(), Failure> {
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(Failure::SequenceExhausted)?;
        self.sequence = sequence;
        self.pending.push_back(StorageJob {
            id: JobId(sequence),
            operation,
        });
        Ok(())
    }

    /// Source log UI removes only the first matching ID. Absence still commits the unchanged
    /// value, but produces no observer notification. This does not close an existing toast.
    pub fn delete(&mut self, id: String) -> Result<(), Failure> {
        self.queue(Operation::Delete(id))
    }

    /// At most one job is issued until its committed/failed completion is consumed. The queue is
    /// caller-owned and has no invented cap; sharing one provider preserves cross-plugin order.
    pub fn take_job(&mut self) -> Option<StorageJob> {
        if self.in_flight.is_some() {
            return None;
        }
        let job = self.pending.pop_front()?;
        self.in_flight = Some(job.id);
        Some(job)
    }

    /// Publish this result on the caller's existing UI completion boundary. Observers are signaled
    /// only for NotifyObservers, which can occur only after a successful storage commit.
    pub fn complete(&mut self, completion: Completion) -> Option<Result<LogCompletion, Failure>> {
        if self.in_flight != Some(completion.id) {
            return None;
        }
        self.in_flight = None;
        Some(completion.result)
    }
}

impl<Action, Rich> notifications::Provider<Action, Rich> for LogProvider {
    type Error = Failure;
    fn submit_log(&mut self, request: LogRequest) -> Result<(), ProviderError<Self::Error>> {
        if request.limit == 0.0 {
            return Ok(()); // Defensive source disable gate; dispatch normally skips this call.
        }
        self.queue(Operation::Append(request))
            .map_err(ProviderError::Failed)
    }
    fn submit_native(
        &mut self,
        _: notifications::NativeNotification<Action>,
    ) -> Result<(), ProviderError<Self::Error>> {
        Err(ProviderError::Unavailable)
    }
    fn enqueue(
        &mut self,
        _: notifications::Notification<Action, Rich>,
    ) -> Result<(), ProviderError<Self::Error>> {
        Err(ProviderError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct TempStore {
        path: PathBuf,
        fail_commit: bool,
    }
    impl LogStore for TempStore {
        fn update<T>(
            &mut self,
            update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
        ) -> io::Result<T> {
            let before = match fs::read(&self.path) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            let (after, result) = update(before.as_deref())?;
            if self.fail_commit {
                return Err(io::Error::other("synthetic commit failure"));
            }
            let staged = self.path.with_extension("next");
            fs::write(&staged, after)?;
            fs::rename(staged, &self.path)?;
            Ok(result)
        }
    }
    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
            let _ = fs::remove_file(self.path.with_extension("next"));
            let _ = fs::remove_dir(self.path.parent().unwrap());
        }
    }
    fn fixture() -> TempStore {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir();
        let root = loop {
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = temp.join(format!(
                "embercord-notification-log-{}-{sequence}",
                std::process::id()
            ));
            match fs::create_dir(&root) {
                Ok(()) => break root,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("could not create notification log test directory: {error}"),
            }
        };
        TempStore {
            path: root.join("log.json"),
            fail_commit: false,
        }
    }
    fn settings(limit: f64) -> notifications::Settings {
        notifications::Settings {
            log_limit: limit,
            ..Default::default()
        }
    }
    fn facts() -> notifications::Facts {
        notifications::Facts {
            focused: true,
            native_available: false,
            permission: notifications::Permission::Denied,
        }
    }
    fn submit(provider: &mut LogProvider, body: Vec<u16>, limit: f64) {
        let report = notifications::dispatch(
            notifications::Notification::<String>::plain("source notification".into(), body),
            settings(limit),
            facts(),
            provider,
        );
        assert!(matches!(report.log, notifications::LogSubmission::Accepted));
        assert!(matches!(
            report.delivery,
            notifications::Delivery::Failed(ProviderError::Unavailable)
        ));
    }

    #[test]
    fn shared_dispatch_preserves_utf16_and_commits_serial_jobs_before_observers() {
        let mut provider = LogProvider::default();
        let mut store = fixture();
        let mut issued = 0;
        let mut identity = || {
            issued += 1;
            Ok(LogIdentity {
                timestamp_ms: 1000 + issued,
                id: format!("fixture-local-{issued}"),
            })
        };
        submit(&mut provider, vec![0xd83d], 200.0);
        submit(&mut provider, "second".encode_utf16().collect(), 200.0);
        let first = provider.take_job().unwrap();
        assert!(provider.take_job().is_none());
        assert!(!store.path.exists()); // Dispatch admission performs no IO.
        let complete = first.execute_with(&mut store, &mut identity);
        assert_eq!(
            provider.complete(complete),
            Some(Ok(LogCompletion::NotifyObservers))
        );
        let complete = provider
            .take_job()
            .unwrap()
            .execute_with(&mut store, &mut identity);
        assert_eq!(
            provider.complete(complete),
            Some(Ok(LogCompletion::NotifyObservers))
        );
        let bytes = fs::read(&store.path).unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("\\ud83d"));
        let entries = notification_log_codec::decode(&bytes).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].identity.id, "fixture-local-2");
        assert_eq!(entries[1].data.body, [0xd83d]);

        store.fail_commit = true;
        submit(&mut provider, "failed".encode_utf16().collect(), 1.0);
        let complete = provider
            .take_job()
            .unwrap()
            .execute_with(&mut store, &mut identity);
        assert_eq!(provider.complete(complete), Some(Err(Failure::Storage)));
        assert_eq!(fs::read(&store.path).unwrap(), bytes);
        store.fail_commit = false;
        provider.delete("missing".into()).unwrap();
        let complete = provider
            .take_job()
            .unwrap()
            .execute_with(&mut store, &mut identity);
        assert_eq!(
            provider.complete(complete),
            Some(Ok(LogCompletion::Unchanged))
        );
    }

    #[test]
    fn disabled_logging_and_unsupported_existing_data_never_overwrite_private_log() {
        let mut provider = LogProvider::default();
        let report = notifications::dispatch(
            notifications::Notification::<String>::plain("disabled".into(), Vec::new()),
            settings(0.0),
            facts(),
            &mut provider,
        );
        assert!(matches!(report.log, notifications::LogSubmission::Skipped));
        assert!(provider.take_job().is_none());
        let mut store = fixture();
        fs::write(&store.path, b"[{\"future-field\":true}]").unwrap();
        submit(&mut provider, Vec::new(), 200.0);
        let completion = provider
            .take_job()
            .unwrap()
            .execute_with(&mut store, &mut || {
                panic!("unsupported data must fail before generating identity")
            });
        assert_eq!(
            provider.complete(completion),
            Some(Err(Failure::UnsupportedLog))
        );
        assert_eq!(fs::read(&store.path).unwrap(), b"[{\"future-field\":true}]");
    }
}
