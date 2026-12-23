//! Consent at the point where a cooperating host hands optional reports to a sender.
//! This module does not own a connection, inspect general application traffic or log payloads.
//! The caller supplies its normal transport and retains its own error and retry types.

use super::{BadgeProperties, Options, analytics_kind};
use embercord_plugin_api::privacy::{OptionalReport as Kind, PendingReport, ReportPolicy, ReportSender};

/// Only optional reporting belongs here. Ordinary client traffic stays outside this API.
/// Classify the record being submitted, never a separate, caller-supplied list of names.
#[derive(Clone, Copy)]
pub enum Submission<'a> {
    Analytics {
        name: &'a [u8],
        properties: BadgeProperties<'a>,
    },
    /// Known optional analytics that the sender can only submit as a whole.
    /// No event payload is needed to decide this case.
    IndivisibleAnalytics,
    Metrics,
    CrashReport,
    Sentry,
    /// Missing metadata, failed decoding or a new type of optional report.
    Unclassified,
}

/// The view borrows the actual record for exactly one decision. Never retain report data
/// or a permission from a previous run. For a failed read use Unclassified, not a missing field.
pub trait OptionalReport {
    fn submission(&self) -> Submission<'_>;

    /// Resolve any completion waiting on this record before the host drops it.
    /// This is a local cancellation. Do not retry it or report a successful upload.
    fn suppressed(&mut self);
}

/// Forwarded contains the sender's unmodified return value, including any error or future.
/// A fully suppressed batch does not construct a request or call the sender.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum Dispatch<R> {
    Suppressed,
    Forwarded(R),
}

impl Submission<'_> {
    /// Only a numeric category leaves the owner of the record.
    pub fn kind(self) -> Kind {
        match self {
            Self::Analytics { name, properties } => analytics_kind(name, || properties),
            Self::IndivisibleAnalytics => Kind::Analytics,
            Self::Metrics => Kind::Metrics,
            Self::CrashReport => Kind::Crash,
            Self::Sentry => Kind::Sentry,
            Self::Unclassified => Kind::Unclassified,
        }
    }
}

impl ReportPolicy for Options {
    fn allows(&self, classify: impl FnOnce() -> Kind) -> bool {
        if self.blocks_all_analytics() {
            return false;
        }
        match classify() {
            Kind::Analytics => !self.disable_analytics,
            Kind::GameLaunch | Kind::GameHeartbeat | Kind::OutgoingStreamJoin
            | Kind::OutgoingStreamStart | Kind::OutgoingStreamEnd => true,
            Kind::Metrics | Kind::Crash | Kind::Sentry | Kind::Unclassified => false,
        }
    }
}

/// Borrow while deciding. Ownership stays with the original producer and its
/// batch, so neither the native SDK nor the plugin receives any report data.
struct Borrowed<'a, T>(&'a mut T);
impl<T: OptionalReport> PendingReport for Borrowed<'_, T> {
    fn kind(&self) -> Kind {
        self.0.submission().kind()
    }
    fn cancel(self) {
        self.0.suppressed();
    }
}

impl Options {
    pub fn permits(self, submission: Submission<'_>) -> bool {
        self.allows(|| submission.kind())
    }

    /// Check before enqueue or immediate submission. Construct the request inside send.
    pub fn dispatch<T: OptionalReport, R>(
        self,
        mut item: T,
        send: impl FnOnce(T) -> R,
    ) -> Dispatch<R> {
        let sender = ReportSender::with_policy(self, 0);
        if sender.admit(Borrowed(&mut item)).is_some() {
            Dispatch::Forwarded(send(item))
        } else {
            Dispatch::Suppressed
        }
    }

    /// Filter in place before serializing a batch, including a restored queue or retry.
    /// Preserve the order and ownership of survivors. Re-enter with the current startup
    /// policy for each attempt, even if a previous attempt returned the same records.
    pub fn dispatch_batch<T: OptionalReport, R>(
        self,
        mut items: Vec<T>,
        send: impl FnOnce(Vec<T>) -> R,
    ) -> Dispatch<R> {
        items.retain_mut(|item| ReportSender::with_policy(self, 0).admit(Borrowed(item)).is_some());
        if items.is_empty() {
            Dispatch::Suppressed
        } else {
            Dispatch::Forwarded(send(items))
        }
    }
}
