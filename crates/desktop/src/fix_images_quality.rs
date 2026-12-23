//! Image source selection at the native chat and viewer boundaries.
//! The caller owns the verified current media borrow and any host loading.

use embercord_core::Preference;
use embercord_features::fix_images_quality::{ImageSource, Options, Surface};
#[cfg(test)]
use embercord_features::{fix_images_quality::select_source, message_logger::MessageKey};
#[cfg(test)]
use std::num::NonZeroU64;

#[cfg(test)]
mod attachment;
#[cfg(all(test, target_arch = "x86_64", feature = "native-development-hooks"))]
mod canonical;
#[cfg(all(test, target_arch = "x86_64"))]
mod chat;
#[cfg(target_arch = "x86_64")]
mod delivery;
#[cfg(target_arch = "x86_64")]
mod lookup;
#[cfg(target_arch = "x86_64")]
mod owner;
#[cfg(target_arch = "x86_64")]
mod producer;
#[cfg(target_arch = "x86_64")]
pub(crate) mod runtime;
#[cfg(all(test, target_arch = "x86_64"))]
mod tile;
#[cfg(target_arch = "x86_64")]
mod variants;
#[cfg(target_arch = "x86_64")]
use crate::selected_image_viewer as viewer;

const PLUGIN: &str = "FixImagesQuality";
const ORIGINAL_IN_CHAT: &str = "originalImagesInChat";

/// Compare-only evidence from the typed viewer and its selected still.
/// The resolver supplies a fresh generation for every selection lifetime.
#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct SelectedStill {
    pub(crate) window: usize,
    pub(crate) viewer_key: usize,
    pub(crate) viewer_map: usize,
    pub(crate) items: usize,
    pub(crate) count: usize,
    pub(crate) selection: usize,
    pub(crate) generation: NonZeroU64,
}

#[cfg(test)]
impl SelectedStill {
    fn valid(self) -> bool {
        self.window != 0
            && self.viewer_key != 0
            && self.viewer_map != 0
            && self.items != 0
            && self.selection < self.count
    }
}

/// Compare-only evidence from the current chat media owner.
/// Its generation changes when the source is replaced or the same item reopens.
#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ChatAttachment {
    pub(crate) message: MessageKey,
    pub(crate) attachment: NonZeroU64,
    pub(crate) generation: NonZeroU64,
}

#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Route {
    Chat(ChatAttachment),
    Viewer(SelectedStill),
}

pub(crate) struct Handoff {
    enabled_at_startup: bool,
}

impl Handoff {
    /// Capture effective activation at startup. Option changes are read
    /// independently for each subsequent lookup.
    pub(crate) fn at_startup() -> Self {
        Self {
            enabled_at_startup: crate::config::active_profile(PLUGIN).is_some(),
        }
    }
}

#[cfg(test)]
impl Handoff {
    /// Hand a candidate to a disconnected recorder while the original
    /// lookup is live. Resolve current ownership during this synchronous call.
    /// False leaves the stock resolver in charge.
    pub(crate) fn record_candidate(
        &self,
        route: Route,
        source: ImageSource<'_>,
        current_route: impl FnOnce() -> Option<Route>,
        recorder: impl FnOnce(&str),
    ) -> bool {
        self.record_with(
            route,
            source,
            committed_original_in_chat,
            current_route,
            recorder,
        )
    }

    fn record_with(
        &self,
        route: Route,
        source: ImageSource<'_>,
        read_committed_option: impl FnOnce() -> Option<bool>,
        current_route: impl FnOnce() -> Option<Route>,
        recorder: impl FnOnce(&str),
    ) -> bool {
        let surface = match route {
            Route::Chat(_) => Surface::Chat,
            Route::Viewer(_) => Surface::Viewer,
        };
        if !self.enabled_at_startup || source.surface != surface {
            return false;
        }
        let Some(original_images_in_chat) = read_committed_option() else {
            return false;
        };
        let Some(candidate) = select_source(
            source,
            Options {
                enabled: self.enabled_at_startup,
                original_images_in_chat,
            },
        ) else {
            return false;
        };

        // This is the last operation before handoff. The source and evidence
        // belong to one synchronous lookup, with no pending URL to replay.
        if let Route::Viewer(expected) = route
            && !expected.valid()
        {
            return false;
        }
        if current_route() != Some(route) {
            return false;
        }
        recorder(candidate.as_str());
        true
    }
}

fn committed_original_in_chat() -> Option<bool> {
    let profile = crate::config::policy_snapshot().ok()?;
    Some(original_in_chat(profile.plugins.get(PLUGIN)))
}

fn original_in_chat(preference: Option<&Preference>) -> bool {
    preference
        .and_then(|preference| preference.settings.get(ORIGINAL_IN_CHAT))
        .is_some_and(crate::config::source_condition)
}

#[cfg(test)]
#[path = "fix_images_quality/tests.rs"]
mod tests;
