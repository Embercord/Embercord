//! Voice and stage click policy from Vencord VoiceChatDoubleClick (2022
//! Vendicated and contributors, GPL-3.0-or-later).
//! The native adapter owns current scope, selection lookup, and continuation delivery.

use std::{collections::HashMap, time::Duration};

const ROW_WINDOW: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ChannelId(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelKind {
    Voice,
    Stage,
    Other,
}

impl ChannelKind {
    pub fn from_discord_type(channel_type: u8) -> Self {
        Self::from_wire_type(u16::from(channel_type))
    }

    /// Phoenix retains the complete unsigned word from its channel schema.
    pub fn from_wire_type(channel_type: u16) -> Self {
        match channel_type {
            2 => Self::Voice,
            13 => Self::Stage,
            _ => Self::Other,
        }
    }

    fn is_voice(self) -> bool {
        matches!(self, Self::Voice | Self::Stage)
    }
}

/// A verified native activation generation supplied by the adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Continue,
    Suppress,
}

#[derive(Default)]
pub struct VoiceChatDoubleClick {
    scope: Option<Scope>,
    pending: HashMap<ChannelId, Duration>,
}

impl VoiceChatDoubleClick {
    /// Set the active scope. Disable or replacement discards every pending pair.
    pub fn set_scope(&mut self, scope: Option<Scope>) {
        if self.scope != scope {
            self.pending.clear();
            self.scope = scope;
        }
    }

    /// The adapter reads the selected voice channel on this click. Supply
    /// monotonically increasing elapsed time from the same clock for the scope.
    pub fn row_click(
        &mut self,
        scope: Scope,
        channel: ChannelId,
        kind: ChannelKind,
        selected_voice: Option<ChannelId>,
        now: Duration,
    ) -> Decision {
        let Some(active) = self.scope else {
            return Decision::Continue;
        };
        if active != scope {
            return Decision::Suppress;
        }
        // Expiry is lazy. It never schedules a callback or invokes the
        // original action, and a click at the deadline starts a new pair.
        self.pending.retain(|_, started| {
            now.checked_sub(*started)
                .is_some_and(|elapsed| elapsed < ROW_WINDOW)
        });
        if !kind.is_voice() || selected_voice == Some(channel) {
            return Decision::Continue;
        }
        if self.pending.remove(&channel).is_some() {
            Decision::Continue
        } else {
            self.pending.insert(channel, now);
            Decision::Suppress
        }
    }

    /// The mention handler is independent of the row timer and selected voice.
    /// None represents a channel lookup that found no record.
    pub fn mention_click(
        &self,
        scope: Scope,
        kind: Option<ChannelKind>,
        click_detail: i32,
    ) -> Decision {
        match self.scope {
            None => Decision::Continue,
            Some(active) if active != scope => Decision::Suppress,
            Some(_) if kind.is_some_and(ChannelKind::is_voice) && click_detail < 2 => {
                Decision::Suppress
            }
            Some(_) => Decision::Continue,
        }
    }
}

#[cfg(test)]
#[path = "voice_chat_double_click/tests.rs"]
mod tests;
