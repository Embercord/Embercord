//! Synchronous policy at Phoenix's original click boundary. This layer
//! accepts copied facts only and never retains or calls a voice action.
use super::{ChannelId, ChannelKind, Decision, DesktopVoiceChatDoubleClick, Mention, Row, Scope};
use std::{cell::Cell, num::NonZeroU64, time::Duration};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Owner {
    pub account: NonZeroU64,
    pub window: u64,
    pub workspace: [u32; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Target {
    Row {
        kind: ChannelKind,
        selected: Option<ChannelId>,
    },
    Mention {
        kind: Option<ChannelKind>,
        detail: i32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Click {
    pub owner: Owner,
    pub channel: ChannelId,
    pub target: Target,
}

#[derive(Default)]
pub(super) struct Dispatch {
    owner: Cell<Option<Owner>>,
    epoch: Cell<u64>,
    adapter: DesktopVoiceChatDoubleClick,
}

impl Dispatch {
    pub fn reset(&self) {
        self.owner.set(None);
        self.adapter.reconcile(None, false);
    }

    /// The original callback already identifies the current row or mention.
    /// No captured pointer, continuation or click object outlives that callback.
    pub fn decide(&self, click: Click, enabled: bool, now: Duration) -> Decision {
        if click.channel.0 == 0 {
            self.reset();
            return Decision::Suppress;
        }
        if self.owner.get() != Some(click.owner) {
            self.reset();
            let Some(epoch) = self.epoch.get().checked_add(1) else {
                return Decision::Suppress;
            };
            self.epoch.set(epoch);
            self.owner.set(Some(click.owner));
        }
        let generation = self.epoch.get();
        let owner = Scope(generation);
        self.adapter.reconcile(Some(owner), enabled);
        match click.target {
            Target::Row { kind, selected } => {
                let row = Row {
                    owner,
                    generation,
                    channel: click.channel,
                    kind,
                };
                self.adapter
                    .row_click(row, Some(row), now, || selected, || {})
            }
            Target::Mention { kind, detail } => {
                let mention = Mention {
                    owner,
                    generation,
                    channel: click.channel,
                };
                self.adapter
                    .mention_click(mention, Some(mention), detail, |_| kind, || {})
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::{Continue, Suppress};

    fn row() -> Click {
        Click {
            owner: Owner {
                account: NonZeroU64::MIN,
                workspace: [1, 2],
                window: 10,
            },
            channel: ChannelId(37),
            target: Target::Row {
                kind: ChannelKind::Stage,
                selected: None,
            },
        }
    }

    #[test]
    fn pairs_never_cross_account_window_workspace_or_lost_owner() {
        let d = Dispatch::default();
        for change in 0..5 {
            d.reset();
            let mut next = row();
            assert_eq!(d.decide(row(), true, Duration::ZERO), Suppress);
            match change {
                0 => next.owner.account = NonZeroU64::new(5).unwrap(),
                1 => next.owner.window += 1,
                2 => next.owner.workspace[1] += 1,
                3 => d.reset(),
                _ => assert_eq!(d.decide(row(), false, Duration::ZERO), Continue),
            }
            assert_eq!(d.decide(next, true, Duration::from_millis(100)), Suppress);
            assert_eq!(d.decide(next, true, Duration::from_millis(150)), Continue);
        }
    }

    #[test]
    fn selection_and_mentions_leave_an_armed_pair_intact() {
        let d = Dispatch::default();
        let mut current = row();
        assert_eq!(d.decide(current, true, Duration::ZERO), Suppress);
        current.target = Target::Row {
            kind: ChannelKind::Stage,
            selected: Some(current.channel),
        };
        assert_eq!(d.decide(current, true, Duration::from_millis(20)), Continue);
        for (kind, detail, expected) in [
            (None, 1, Continue),
            (Some(ChannelKind::Other), 1, Continue),
            (Some(ChannelKind::Stage), 1, Suppress),
            (Some(ChannelKind::Voice), 2, Continue),
            (Some(ChannelKind::Stage), 3, Continue),
        ] {
            current.target = Target::Mention { kind, detail };
            assert_eq!(d.decide(current, true, Duration::from_millis(50)), expected);
        }
        assert_eq!(d.decide(row(), true, Duration::from_millis(499)), Continue);
        assert_eq!(d.decide(row(), true, Duration::from_millis(500)), Suppress);
    }
}
