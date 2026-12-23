use super::*;

const SESSION: Scope = Scope(1);
const VOICE: ChannelId = ChannelId(1);
const STAGE: ChannelId = ChannelId(2);

#[derive(Default)]
struct FakeClock(Duration);

impl FakeClock {
    fn advance(&mut self, millis: u64) {
        self.0 += Duration::from_millis(millis);
    }

    fn now(&self) -> Duration {
        self.0
    }
}

#[derive(Default)]
struct DisconnectedContinuations {
    rows: Vec<ChannelId>,
    mentions: Vec<Option<ChannelKind>>,
}

impl DisconnectedContinuations {
    fn row(&mut self, channel: ChannelId, decision: Decision) {
        if decision == Decision::Continue {
            self.rows.push(channel);
        }
    }

    fn mention(&mut self, kind: Option<ChannelKind>, decision: Decision) {
        if decision == Decision::Continue {
            self.mentions.push(kind);
        }
    }
}

#[derive(Default)]
struct Fixture {
    policy: VoiceChatDoubleClick,
    clock: FakeClock,
    continuation: DisconnectedContinuations,
}

impl Fixture {
    fn active() -> Self {
        let mut fixture = Self::default();
        fixture.policy.set_scope(Some(SESSION));
        fixture
    }

    fn row(&mut self, channel: ChannelId, kind: ChannelKind, selected_voice: Option<ChannelId>) {
        self.row_in(SESSION, channel, kind, selected_voice);
    }

    fn row_in(
        &mut self,
        scope: Scope,
        channel: ChannelId,
        kind: ChannelKind,
        selected_voice: Option<ChannelId>,
    ) {
        let decision =
            self.policy
                .row_click(scope, channel, kind, selected_voice, self.clock.now());
        self.continuation.row(channel, decision);
    }

    fn mention(&mut self, kind: Option<ChannelKind>, detail: i32) {
        let decision = self.policy.mention_click(SESSION, kind, detail);
        self.continuation.mention(kind, decision);
    }
}

#[test]
fn selected_voice_is_read_on_each_row_click() {
    let mut f = Fixture::active();
    f.row(STAGE, ChannelKind::Stage, Some(VOICE));
    f.row(VOICE, ChannelKind::Voice, Some(VOICE));
    assert_eq!(f.continuation.rows, [VOICE]);

    f.clock.advance(100);
    f.row(STAGE, ChannelKind::Stage, Some(STAGE));
    // The selected-row bypass left the earlier unselected stage click pending.
    f.row(STAGE, ChannelKind::Stage, None);
    assert_eq!(f.continuation.rows, [VOICE, STAGE, STAGE]);
    f.row(VOICE, ChannelKind::Voice, None);
    assert_eq!(f.continuation.rows, [VOICE, STAGE, STAGE]);
}

#[test]
fn voice_and_stage_pairs_are_independent_and_reset_after_admission() {
    let mut f = Fixture::active();
    f.row(VOICE, ChannelKind::Voice, None);
    f.clock.advance(100);
    f.row(STAGE, ChannelKind::Stage, None);
    assert!(f.continuation.rows.is_empty());

    f.clock.advance(399);
    f.row(VOICE, ChannelKind::Voice, None);
    f.row(VOICE, ChannelKind::Voice, None);
    assert_eq!(f.continuation.rows, [VOICE]);

    f.clock.advance(100);
    f.row(STAGE, ChannelKind::Stage, None);
    assert_eq!(f.continuation.rows, [VOICE, STAGE]);
}

#[test]
fn the_500_ms_deadline_expires_without_a_continuation() {
    let mut f = Fixture::active();
    f.row(VOICE, ChannelKind::Voice, None);
    f.clock.advance(500);
    assert!(f.continuation.rows.is_empty());
    f.row(VOICE, ChannelKind::Voice, None);
    assert!(f.continuation.rows.is_empty());

    f.clock.advance(499);
    f.row(VOICE, ChannelKind::Voice, None);
    assert_eq!(f.continuation.rows, [VOICE]);
}

#[test]
fn full_wire_type_does_not_alias_voice_or_stage() {
    assert_eq!(ChannelKind::from_wire_type(2), ChannelKind::Voice);
    assert_eq!(ChannelKind::from_wire_type(13), ChannelKind::Stage);
    for kind in [0, 1, 3, 0x102, 0x10d, u16::MAX] {
        assert_eq!(ChannelKind::from_wire_type(kind), ChannelKind::Other);
    }
}

#[test]
fn mentions_apply_native_click_detail_without_arming_or_consuming_a_row_pair() {
    let mut f = Fixture::active();
    let voice = Some(ChannelKind::from_discord_type(2));
    let stage = Some(ChannelKind::from_discord_type(13));
    let other = Some(ChannelKind::from_discord_type(0));

    f.row(VOICE, ChannelKind::Voice, None);
    for kind in [voice, stage] {
        for detail in [-1, 0, 1] {
            f.mention(kind, detail);
        }
    }
    assert!(f.continuation.mentions.is_empty());
    for kind in [voice, stage] {
        for detail in [2, 3] {
            f.mention(kind, detail);
        }
    }
    f.mention(other, 1);
    f.mention(None, 0);
    assert_eq!(
        f.continuation.mentions,
        [voice, voice, stage, stage, other, None]
    );

    f.row(STAGE, ChannelKind::Stage, None);
    assert!(f.continuation.rows.is_empty());
    f.row(VOICE, ChannelKind::Voice, None);
    f.row(STAGE, ChannelKind::Stage, Some(STAGE));
    assert_eq!(f.continuation.rows, [VOICE, STAGE]);

    let mentions = f.continuation.mentions.len();
    f.mention(stage, 1);
    assert_eq!(f.continuation.mentions.len(), mentions);
}

#[test]
fn replacing_or_disabling_the_scope_discards_pending_pairs() {
    let mut f = Fixture::active();
    let next = Scope(2);
    f.row(VOICE, ChannelKind::Voice, None);
    f.row(STAGE, ChannelKind::Stage, None);
    f.policy.set_scope(Some(next));

    f.row_in(SESSION, VOICE, ChannelKind::Voice, None);
    assert_eq!(
        f.policy.mention_click(SESSION, Some(ChannelKind::Voice), 2),
        Decision::Suppress
    );
    f.row_in(next, VOICE, ChannelKind::Voice, None);
    f.row_in(next, STAGE, ChannelKind::Stage, None);
    assert!(f.continuation.rows.is_empty());
    f.policy.set_scope(Some(next));
    f.row_in(next, VOICE, ChannelKind::Voice, None);
    assert_eq!(f.continuation.rows, [VOICE]);

    f.policy.set_scope(None);
    f.policy.set_scope(Some(next));
    f.row_in(next, STAGE, ChannelKind::Stage, None);
    assert_eq!(f.continuation.rows, [VOICE]);
}

#[test]
fn disabled_and_non_voice_branches_use_the_disconnected_stock_continuation() {
    let mut f = Fixture::default();
    let ordinary = ChannelId(3);
    f.row(VOICE, ChannelKind::Voice, None);
    f.mention(Some(ChannelKind::Voice), 1);
    f.policy.set_scope(Some(SESSION));
    f.row(VOICE, ChannelKind::Voice, None);
    f.row(ordinary, ChannelKind::Other, None);
    assert_eq!(f.continuation.rows, [VOICE, ordinary]);
    assert_eq!(f.continuation.mentions, [Some(ChannelKind::Voice)]);
}
