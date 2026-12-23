//! Presentation sink for the accepted-event owner. Payloads contain owned source data only.

use super::{OpenProfile, Session};
use embercord_core::Profile;
use embercord_features::notifications::Notification;
use std::num::NonZeroU64;

pub(crate) fn account(session: &Session) -> NonZeroU64 {
    session.account
}

pub(crate) fn matches(session: &Session, other: &Session) -> bool {
    session.matches(other)
}

/// Call on the verified UI thread after releasing the observer and any native Store lease.
pub(crate) fn publish(
    session: &Session,
    profile: &Profile,
    notices: Vec<(String, &'static str)>,
    notifications: Vec<Notification<OpenProfile>>,
) {
    crate::modal::publish_relationship(session, profile, notices, notifications);
}

/// Revoke visible and queued presentation when the accepted-event owner ends.
pub(crate) fn clear() {
    crate::modal::clear_relationship();
}
