//! A cooperating sender may ask for a veto on one existing optional report.
//! This interface never grants permission to collect data or provides a transport.
use crate::HostV1;
use std::collections::VecDeque;
use std::ffi::c_void;

/// Wire IDs are stable. Only a u32 crosses the ABI, never an unchecked Rust enum.
/// Use Analytics for an inseparable batch, a non-badge event or an incoming stream.
/// Only identify an outgoing event when the source has verified the badge conditions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum OptionalReport {
    Unclassified = 0,
    Analytics = 1,
    GameLaunch = 2,
    GameHeartbeat = 3,
    OutgoingStreamJoin = 4,
    OutgoingStreamStart = 5,
    OutgoingStreamEnd = 6,
    Metrics = 7,
    Crash = 8,
    Sentry = 9,
}

/// Only 1 means no veto. Other results cancel this attempt locally.
pub type CheckReport = unsafe extern "C" fn(context: *mut c_void, kind: u32) -> u32;

/// Append-only ABI 1 extension. Keep the original prefix intact for existing plugins.
#[repr(C)]
pub struct HostWithPrivacyV1 {
    pub base: HostV1,
    pub check_report: Option<CheckReport>,
}

impl OptionalReport {
    /// Validate the numeric ABI value before giving it to the policy.
    pub fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Analytics,
            2 => Self::GameLaunch,
            3 => Self::GameHeartbeat,
            4 => Self::OutgoingStreamJoin,
            5 => Self::OutgoingStreamStart,
            6 => Self::OutgoingStreamEnd,
            7 => Self::Metrics,
            8 => Self::Crash,
            9 => Self::Sentry,
            _ => Self::Unclassified,
        }
    }

    /// Ask just before submission, and again on every retry. Never cache the answer.
    /// A missing or older host, a missing callback or an unknown result vetoes the report.
    ///
    /// # Safety
    /// Pass the original host pointer received by initialize. The requirements of
    /// HostV1::from_raw apply. For a compatible extension the pointer must cover
    /// a complete immutable HostWithPrivacyV1 with a live context and callable code.
    #[must_use]
    pub unsafe fn may_continue(self, host: *const HostV1) -> bool {
        if self == Self::Unclassified {
            return false;
        }
        // SAFETY: the caller guarantees the initialized prefix when present.
        let Some(base) = (unsafe { HostV1::from_raw(host) }) else {
            return false;
        };
        if (base.struct_size as usize) < size_of::<HostWithPrivacyV1>()
            || base.context.is_null()
            || !host.cast::<HostWithPrivacyV1>().is_aligned()
        {
            return false;
        }
        // SAFETY: use the original pointer and only access the tail after size/version checks.
        let Some(check) = (unsafe { (*host.cast::<HostWithPrivacyV1>()).check_report }) else {
            return false;
        };
        // SAFETY: callable code and its exact context are supplied together by the host.
        unsafe { check(base.context, self as u32) == 1 }
    }
}

/// The class is taken from the queued item itself. Cancellation must complete
/// local bookkeeping once, without requeueing or claiming a successful upload.
pub trait PendingReport {
    fn kind(&self) -> OptionalReport;
    fn cancel(self);
}

/// A producer with an existing Rust policy can skip classification entirely
/// when all reporting is disabled. Read current consent on every call.
pub trait ReportPolicy {
    fn allows(&self, classify: impl FnOnce() -> OptionalReport) -> bool;
}

pub struct HostPolicy(*const HostV1);

impl ReportPolicy for HostPolicy {
    fn allows(&self, classify: impl FnOnce() -> OptionalReport) -> bool {
        // SAFETY: only the unsafe host constructor creates a HostPolicy.
        unsafe { classify().may_continue(self.0) }
    }
}

/// A bounded sender for a cooperating producer's existing optional reports.
/// Keep inseparable batches as a single Analytics item. Never mix reports with
/// normal application operations. The transport remains owned by the producer.
pub struct ReportSender<T: PendingReport, P = HostPolicy> {
    policy: P,
    queue: VecDeque<T>,
    limit: usize,
}

impl<T: PendingReport> ReportSender<T> {
    /// # Safety
    /// The original initialize pointer, host and context must meet the requirements
    /// of OptionalReport::may_continue for the sender's lifetime. Drop on shutdown.
    pub unsafe fn new(host: *const HostV1, limit: usize) -> Self {
        Self::with_policy(HostPolicy(host), limit)
    }
}

impl<T: PendingReport, P: ReportPolicy> ReportSender<T, P> {
    /// Native Rust callers supply their own consent reader. No plugin or DLL required.
    pub fn with_policy(policy: P, limit: usize) -> Self {
        Self {
            policy,
            queue: VecDeque::new(),
            limit,
        }
    }

    /// An immediate producer already owns the queue. Decline locally or move
    /// the item into its existing send operation without making a second queue.
    #[must_use]
    pub fn admit(&self, item: T) -> Option<T> {
        if self.policy.allows(|| item.kind()) {
            Some(item)
        } else {
            item.cancel();
            None
        }
    }

    /// Returns false after cancelling a denied item or an item over capacity.
    #[must_use]
    pub fn enqueue(&mut self, item: T) -> bool {
        if self.queue.len() >= self.limit {
            item.cancel();
            return false;
        }
        let Some(item) = self.admit(item) else { return false };
        self.queue.push_back(item);
        true
    }

    /// Check before constructing each request, even on retry. A transport error
    /// retains the failed item at the front. Recheck all remaining items because
    /// consent can change during delivery of a previous item.
    pub fn flush<E>(&mut self, mut deliver: impl FnMut(&T) -> Result<(), E>) -> Result<(), E> {
        while let Some(item) = self.queue.front() {
            if self.policy.allows(|| item.kind()) {
                deliver(item)?;
                self.queue.pop_front();
            } else if let Some(item) = self.queue.pop_front() {
                item.cancel();
            }
        }
        Ok(())
    }
}

impl<T: PendingReport, P> Drop for ReportSender<T, P> {
    fn drop(&mut self) {
        for item in self.queue.drain(..) {
            item.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ABI_VERSION;

    unsafe extern "C" fn settings(_: *mut c_void, _: *mut u8, _: usize) -> usize {
        0
    }
    unsafe extern "C" fn reply(_: *mut c_void, kind: u32) -> u32 {
        kind
    }

    #[test]
    fn sender_rechecks_each_item_and_cancels_once_on_overflow_retry_and_drop() {
        use std::cell::{Cell, RefCell};
        struct Record<'a>(u32, &'a RefCell<Vec<u32>>);
        impl PendingReport for Record<'_> {
            fn kind(&self) -> OptionalReport {
                OptionalReport::Analytics
            }
            fn cancel(self) {
                self.1.borrow_mut().push(self.0);
            }
        }
        unsafe extern "C" fn consent(context: *mut c_void, _: u32) -> u32 {
            // SAFETY: the test supplies a single-threaded Cell that outlives the sender.
            unsafe { &*context.cast::<Cell<u32>>() }.get()
        }
        let current = Cell::new(1u32);
        let host = HostWithPrivacyV1 {
            base: HostV1 {
                struct_size: size_of::<HostWithPrivacyV1>() as u32,
                api_version: ABI_VERSION,
                context: std::ptr::from_ref(&current).cast_mut().cast(),
                settings_json: settings,
            },
            check_report: Some(consent),
        };
        let cancelled = RefCell::new(Vec::new());
        // SAFETY: both the host and backing cell outlive this sender.
        let mut sender = unsafe { ReportSender::new(std::ptr::from_ref(&host).cast(), 2) };
        assert!(sender.enqueue(Record(1, &cancelled)));
        assert!(sender.enqueue(Record(2, &cancelled)));
        assert!(!sender.enqueue(Record(3, &cancelled)));
        assert_eq!(sender.flush(|r| Err(r.0)), Err(1));
        current.set(0);
        sender
            .flush::<()>(|_| panic!("revoked retry reached transport"))
            .unwrap();
        assert!(!sender.enqueue(Record(4, &cancelled)));
        current.set(1);
        assert!(sender.enqueue(Record(5, &cancelled)));
        assert!(sender.enqueue(Record(6, &cancelled)));
        sender
            .flush::<()>(|r| {
                assert_eq!(r.0, 5);
                current.set(0);
                Ok(())
            })
            .unwrap();
        current.set(1);
        assert!(sender.enqueue(Record(7, &cancelled)));
        drop(sender);
        assert_eq!(cancelled.into_inner(), [3, 1, 2, 4, 6, 7]);
    }

    #[test]
    fn older_hosts_short_extensions_and_unknown_responses_veto() {
        assert_eq!(std::mem::offset_of!(HostWithPrivacyV1, base), 0);
        assert_eq!(
            std::mem::offset_of!(HostWithPrivacyV1, check_report),
            size_of::<HostV1>()
        );
        let mut token = 0u32;
        let old = HostV1 {
            struct_size: size_of::<HostV1>() as u32,
            api_version: ABI_VERSION,
            context: (&raw mut token).cast(),
            settings_json: settings,
        };
        let kind = OptionalReport::Analytics;
        // SAFETY: the old host is exactly one initialized prefix, without any tail.
        assert!(!unsafe { kind.may_continue(&old) });
        let mut host = HostWithPrivacyV1 {
            base: old,
            check_report: None,
        };
        let query = |h: &HostWithPrivacyV1, k: OptionalReport| {
            // SAFETY: the full extension, callback and backing token outlive this query.
            unsafe { k.may_continue(std::ptr::from_ref(h).cast()) }
        };
        host.base.struct_size = size_of::<HostWithPrivacyV1>() as u32;
        assert!(!query(&host, kind));
        host.check_report = Some(reply);
        assert!(query(&host, kind));
        assert!(!query(&host, OptionalReport::GameLaunch));
        host.base.struct_size -= 1;
        assert!(!query(&host, kind));
        host.base.struct_size += 1;
        host.base.api_version += 1;
        assert!(!query(&host, kind));
        host.base.api_version = ABI_VERSION;
        host.base.context = std::ptr::null_mut();
        assert!(!query(&host, kind));
    }
}
