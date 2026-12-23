//! Shared source input policy, independent of native model ownership and provider ordering.
//! Input behavior recorded in docs/THREAD_INPUT_SOURCE.md. Repository code: GPL-3.0-or-later.

/// The actual thread-creation caller supplies no disabled prop and requires create-thread
/// permission, with no SEND_MESSAGES requirement. Native adapters must prove private/type facts
/// and preserve unavailable membership/thread state instead of converting it to false.
/// A selected disabled receiver consumes INSERT_TEXT without mutation or focus/fallback.
pub fn thread_creation_disabled(
    pending_member: Option<bool>,
    parent_is_private: bool,
    can_create_threads: bool,
    thread_restricted: Option<bool>,
) -> Option<bool> {
    if pending_member == Some(true)
        || (!parent_is_private && !can_create_threads)
        || thread_restricted == Some(true)
    {
        Some(true)
    } else if pending_member == Some(false) && thread_restricted == Some(false) {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creation_disabled_keeps_unknowns_and_never_requires_send_messages() {
        assert_eq!(
            thread_creation_disabled(Some(false), false, true, Some(false)),
            Some(false)
        );
        assert_eq!(
            thread_creation_disabled(Some(true), false, true, Some(false)),
            Some(true)
        );
        assert_eq!(
            thread_creation_disabled(None, false, true, Some(false)),
            None
        );
        assert_eq!(
            thread_creation_disabled(None, false, false, Some(false)),
            Some(true)
        );
        assert_eq!(
            thread_creation_disabled(Some(false), true, false, Some(false)),
            Some(false)
        );
        assert_eq!(
            thread_creation_disabled(Some(false), false, true, None),
            None
        );
        assert_eq!(
            thread_creation_disabled(Some(false), false, true, Some(true)),
            Some(true)
        );
    }
}
