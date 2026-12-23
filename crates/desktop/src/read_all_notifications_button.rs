//! Account-scoped Read All contribution to the shared server rail.

#[cfg(target_arch = "x86_64")]
pub(crate) mod guilds;
#[cfg(target_arch = "x86_64")]
mod bulk;
#[cfg(target_arch = "x86_64")]
pub(crate) mod native;
#[cfg(target_arch = "x86_64")]
mod rail;
#[cfg(target_arch = "x86_64")]
mod threads;
#[cfg(target_arch = "x86_64")]
mod unread;
#[cfg(all(target_arch = "x86_64", feature = "native-development-hooks"))]
mod recorder;

use crate::server_list::{Position, Registry, RenderItem};
use embercord_features::read_all_notifications_button::{
    self as policy, ActionScope, BulkAck, ReadStates, Snapshot,
};
use std::{
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};

// Rendered buttons may outlive their rail. A replacement rail has new generations too.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Keep one contribution per shared rail. Reconcile on activation, owner change and teardown.
#[derive(Default)]
pub(crate) struct Contribution {
    current: Option<ActionScope>,
}

impl Contribution {
    /// `active_owner` is the authenticated account session when enabled. Returns whether to
    /// invalidate the rail, including when a new owner takes over an existing placement.
    pub(crate) fn reconcile<T>(
        &mut self,
        rail: &Registry<T>,
        active_owner: Option<NonZeroU64>,
        render: RenderItem<T>,
    ) -> bool {
        if self.current.map(|scope| scope.account_session) == active_owner {
            return false;
        }

        let next = active_owner.and_then(|account_session| {
            let generation = NEXT_GENERATION
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                    value.checked_add(1)
                })
                .ok()?;
            Some(ActionScope {
                account_session,
                button_generation: NonZeroU64::new(generation)?,
            })
        });
        let Some(next) = next else {
            if self.current.take().is_some() {
                rail.remove(Position::Above, policy::ID);
                return true;
            }
            return false;
        };

        if self.current.is_none() && !rail.add(Position::Above, policy::ID, render) {
            return false;
        }
        self.current = Some(next);
        true
    }

    pub(crate) fn scope(&self) -> Option<ActionScope> {
        self.current
    }

    pub(crate) fn button(&self) -> Option<Button> {
        self.current.map(|scope| Button { scope })
    }
}

/// Render as a secondary text button. The source supplies no tooltip. Single-line sizing
/// includes padding in the full button width.
pub(crate) struct Appearance {
    pub(crate) label: &'static str,
    pub(crate) variant: &'static str,
    pub(crate) tooltip: Option<&'static str>,
    pub(crate) font_px: u8,
    pub(crate) full_width: bool,
    pub(crate) margin_left_px: u8,
    pub(crate) vertical_padding_px: u8,
    pub(crate) horizontal_padding_em: f32,
    pub(crate) wrap: bool,
    pub(crate) border_box: bool,
    pub(crate) color: &'static str,
    pub(crate) hover_color: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Button {
    scope: ActionScope,
}

impl Button {
    pub(crate) const APPEARANCE: Appearance = Appearance {
        label: policy::BUTTON_LABEL,
        variant: "secondary",
        tooltip: None,
        font_px: 14,
        full_width: true,
        margin_left_px: 0,
        vertical_padding_px: 6,
        horizontal_padding_em: 0.5,
        wrap: false,
        border_box: true,
        color: "--interactive-icon-default",
        hover_color: "--interactive-icon-active",
    };

    /// Run on the rail owner. Resolve `current` afresh against the enabled account, then capture
    /// all guilds and read states under the verified scope. An incomplete capture is an error.
    pub(crate) fn click<'a, R: ReadStates>(
        self,
        current: impl FnMut() -> Option<ActionScope>,
        capture: impl FnOnce() -> Result<Snapshot<'a, R>, R::Error>,
        record: impl FnOnce(BulkAck),
    ) -> Result<bool, R::Error> {
        policy::click(self.scope, current, capture, record)
    }
}

#[cfg(test)]
#[path = "read_all_notifications_button/tests.rs"]
mod tests;
