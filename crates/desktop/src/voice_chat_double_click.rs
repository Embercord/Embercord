//! Desktop bridge for the shared voice and stage click policy.
//! The caller supplies committed activation, current native identities and the on-stack continuation.

use embercord_features::voice_chat_double_click::{
    ChannelId, ChannelKind, Decision, Scope, VoiceChatDoubleClick,
};
use std::{
    cell::{Cell, RefCell},
    time::Duration,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Row {
    pub owner: Scope,
    pub generation: u64,
    pub channel: ChannelId,
    pub kind: ChannelKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Mention {
    pub owner: Scope,
    pub generation: u64,
    pub channel: ChannelId,
}

#[derive(Default)]
pub(crate) struct DesktopVoiceChatDoubleClick {
    activation: Cell<(Option<Scope>, bool, u64)>,
    policy: RefCell<VoiceChatDoubleClick>,
}

impl DesktopVoiceChatDoubleClick {
    /// Supply the effective committed activation from the runtime attachment owner.
    /// The caller advances the owner scope when the native owner is replaced.
    pub fn reconcile(&self, owner: Option<Scope>, committed_enabled: bool) {
        let (old, enabled, epoch) = self.activation.get();
        if (old, enabled) == (owner, committed_enabled) {
            return;
        }
        self.policy
            .borrow_mut()
            .set_scope(owner.filter(|_| committed_enabled));
        // The same scope may be disabled and re-enabled inside a synchronous lookup.
        self.activation
            .set((owner, committed_enabled, epoch.wrapping_add(1)));
    }

    /// The current row comes from the live owner on the completed-click lane.
    /// Both host callbacks run outside the policy borrow.
    pub fn row_click(
        &self,
        captured: Row,
        current: Option<Row>,
        now: Duration,
        selected_voice: impl FnOnce() -> Option<ChannelId>,
        continuation: impl FnOnce(),
    ) -> Decision {
        let start @ (owner, enabled, _) = self.activation.get();
        if owner != Some(captured.owner) || current != Some(captured) {
            return Decision::Suppress;
        }
        let selected = if enabled && captured.kind != ChannelKind::Other {
            selected_voice()
        } else {
            None
        };
        if self.activation.get() != start {
            return Decision::Suppress;
        }
        let decision = self.policy.borrow_mut().row_click(
            captured.owner,
            captured.channel,
            captured.kind,
            selected,
            now,
        );
        deliver(decision, continuation)
    }

    /// The caller supplies completed-click detail and an approved current channel lookup.
    pub fn mention_click(
        &self,
        captured: Mention,
        current: Option<Mention>,
        click_detail: i32,
        channel_kind: impl FnOnce(ChannelId) -> Option<ChannelKind>,
        continuation: impl FnOnce(),
    ) -> Decision {
        let start @ (owner, enabled, _) = self.activation.get();
        if owner != Some(captured.owner) || current != Some(captured) {
            return Decision::Suppress;
        }
        let kind = if enabled {
            channel_kind(captured.channel)
        } else {
            None
        };
        if self.activation.get() != start {
            return Decision::Suppress;
        }
        let decision = self
            .policy
            .borrow()
            .mention_click(captured.owner, kind, click_detail);
        deliver(decision, continuation)
    }
}

fn deliver(decision: Decision, continuation: impl FnOnce()) -> Decision {
    if decision == Decision::Continue {
        continuation();
    }
    decision
}

#[cfg(target_arch = "x86_64")]
mod dispatch;
#[cfg(target_arch = "x86_64")]
mod fallback;
#[cfg(target_arch = "x86_64")]
mod mentions;
#[cfg(target_arch = "x86_64")]
pub(crate) mod native;
#[cfg(all(
    target_arch = "x86_64",
    any(test, feature = "native-development-hooks")
))]
mod recorder;
#[cfg(target_arch = "x86_64")]
mod rows;
#[cfg(target_arch = "x86_64")]
mod selected;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod reentry_tests {
    use super::*;

    const ROW: Row = Row {
        owner: Scope(1),
        generation: 10,
        channel: ChannelId(20),
        kind: ChannelKind::Voice,
    };
    const MENTION: Mention = Mention {
        owner: ROW.owner,
        generation: 11,
        channel: ChannelId(21),
    };

    #[test]
    fn original_callbacks_can_reenter_the_same_row_and_mention_policy() {
        let adapter = DesktopVoiceChatDoubleClick::default();
        adapter.reconcile(Some(ROW.owner), true);
        let calls = RefCell::new(Vec::new());
        let tick = Duration::from_millis;
        let suppressed = || panic!("a first click must not continue");

        assert_eq!(
            adapter.row_click(ROW, Some(ROW), tick(0), || None, suppressed),
            Decision::Suppress
        );
        assert_eq!(
            adapter.row_click(
                ROW,
                Some(ROW),
                tick(1),
                || None,
                || {
                    calls.borrow_mut().push(ROW.channel);
                    assert_eq!(
                        adapter.mention_click(
                            MENTION,
                            Some(MENTION),
                            2,
                            |channel| {
                                assert_eq!(channel, MENTION.channel);
                                Some(ChannelKind::Stage)
                            },
                            || {
                                calls.borrow_mut().push(MENTION.channel);
                                assert_eq!(
                                    adapter.row_click(ROW, Some(ROW), tick(2), || None, suppressed),
                                    Decision::Suppress
                                );
                            }
                        ),
                        Decision::Continue
                    );
                }
            ),
            Decision::Continue
        );
        assert_eq!(
            adapter.row_click(
                ROW,
                Some(ROW),
                tick(3),
                || None,
                || {
                    calls.borrow_mut().push(ROW.channel);
                }
            ),
            Decision::Continue
        );
        assert_eq!(*calls.borrow(), [ROW.channel, MENTION.channel, ROW.channel]);
    }

    #[test]
    fn reactivation_during_lookup_revokes_the_previous_click() {
        let adapter = DesktopVoiceChatDoubleClick::default();
        adapter.reconcile(Some(ROW.owner), true);
        let reset = || {
            adapter.reconcile(Some(ROW.owner), false);
            adapter.reconcile(Some(ROW.owner), true);
        };
        let stale = || panic!("a retired activation must not continue a click");
        let row = adapter.row_click(
            ROW,
            Some(ROW),
            Duration::ZERO,
            || {
                reset();
                Some(ROW.channel)
            },
            stale,
        );
        assert_eq!(row, Decision::Suppress);
        let mention = adapter.mention_click(
            MENTION,
            Some(MENTION),
            2,
            |_| {
                reset();
                Some(ChannelKind::Voice)
            },
            stale,
        );
        assert_eq!(mention, Decision::Suppress);
    }

    #[test]
    fn ownership_changed_during_a_host_read_rejects_the_original_click() {
        let adapter = DesktopVoiceChatDoubleClick::default();
        adapter.reconcile(Some(ROW.owner), true);
        let stale = || panic!("a stale click must not continue");

        assert_eq!(
            adapter.row_click(
                ROW,
                Some(ROW),
                Duration::ZERO,
                || {
                    adapter.reconcile(Some(Scope(2)), true);
                    Some(ROW.channel)
                },
                stale,
            ),
            Decision::Suppress
        );
        let mention = Mention {
            owner: Scope(2),
            ..MENTION
        };
        assert_eq!(
            adapter.mention_click(
                mention,
                Some(mention),
                2,
                |_| {
                    adapter.reconcile(Some(Scope(3)), true);
                    Some(ChannelKind::Stage)
                },
                stale,
            ),
            Decision::Suppress
        );
        let current = Mention {
            owner: Scope(3),
            ..mention
        };
        let calls = Cell::new(0);
        assert_eq!(
            adapter.mention_click(
                current,
                Some(current),
                2,
                |_| Some(ChannelKind::Stage),
                || calls.set(calls.get() + 1),
            ),
            Decision::Continue
        );
        assert_eq!(calls.get(), 1);
    }
}
