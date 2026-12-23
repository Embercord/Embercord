//! Evidence of source requests in this runtime. No media or native handles.
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};

const OPTIMIZED: u8 = 1;
const ORIGINAL: u8 = 2;

/// Keep only the last successful chat mode and whether the viewer used an
/// override. Neither flag publishes any other data.
#[derive(Default)]
pub(super) struct Status {
    chat: AtomicU8,
    viewer: AtomicBool,
}

impl Status {
    pub(super) fn chat(&self, original: bool) {
        self.chat
            .store(if original { ORIGINAL } else { OPTIMIZED }, Relaxed);
    }

    pub(super) fn viewer(&self) {
        self.viewer.store(true, Relaxed);
    }

    /// Saving a new chat preference does not evict Discord's existing media.
    /// Keep a previous request from appearing to confirm the new setting.
    pub(super) fn for_setting(&self, original: bool) -> Option<&'static str> {
        let chat = self.chat.load(Relaxed);
        let viewer = self.viewer.load(Relaxed);
        match (chat, original, viewer) {
            (OPTIMIZED, true, false) => Some("Originals selected. No new chat request yet."),
            (ORIGINAL, false, false) => Some("Optimized sizes selected. No new chat request yet."),
            (OPTIMIZED, true, true) => {
                Some("Originals selected. No new chat request yet. Viewer requested originals.")
            }
            (ORIGINAL, false, true) => Some(
                "Optimized sizes selected. No new chat request yet. Viewer requested originals.",
            ),
            _ => Self::requests(chat, viewer),
        }
    }

    #[cfg(test)]
    pub(super) fn line(&self) -> Option<&'static str> {
        Self::requests(self.chat.load(Relaxed), self.viewer.load(Relaxed))
    }

    fn requests(chat: u8, viewer: bool) -> Option<&'static str> {
        match (chat, viewer) {
            (OPTIMIZED, false) => Some("Chat requested optimized images."),
            (ORIGINAL, false) => Some("Chat requested originals."),
            (0, true) => Some("Viewer requested originals."),
            (OPTIMIZED, true) => {
                Some("Chat requested optimized images. Viewer requested originals.")
            }
            (ORIGINAL, true) => Some("Chat and viewer requested originals."),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saving_a_preference_does_not_confirm_a_new_request_or_reset_the_viewer() {
        let status = Status::default();
        assert_eq!(status.for_setting(true), None);
        status.chat(false);
        assert_eq!(
            status.for_setting(true),
            Some("Originals selected. No new chat request yet.")
        );
        status.viewer();
        assert_eq!(
            status.for_setting(true),
            Some("Originals selected. No new chat request yet. Viewer requested originals.")
        );
        status.chat(true);
        assert_eq!(
            status.for_setting(true),
            Some("Chat and viewer requested originals.")
        );
        assert_eq!(
            status.for_setting(false),
            Some("Optimized sizes selected. No new chat request yet. Viewer requested originals.")
        );
        status.chat(false);
        assert_eq!(
            status.for_setting(false),
            Some("Chat requested optimized images. Viewer requested originals.")
        );
    }
    #[test]
    fn viewer_survives_changes_in_the_last_successful_chat_mode() {
        let status = Status::default();
        assert_eq!(status.line(), None);
        status.viewer();
        assert_eq!(status.line(), Some("Viewer requested originals."));
        status.chat(false);
        assert_eq!(
            status.line(),
            Some("Chat requested optimized images. Viewer requested originals.")
        );
        status.chat(true);
        assert_eq!(status.line(), Some("Chat and viewer requested originals."));
        assert_eq!(Status::default().line(), None);
    }
}
