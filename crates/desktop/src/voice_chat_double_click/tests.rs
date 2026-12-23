use super::*;
use std::cell::{Cell, RefCell};

const OWNER: Scope = Scope(1);
const VOICE: Row = Row {
    owner: OWNER,
    generation: 10,
    channel: ChannelId(20),
    kind: ChannelKind::Voice,
};
const STAGE: Row = Row {
    owner: OWNER,
    generation: 11,
    channel: ChannelId(21),
    kind: ChannelKind::Stage,
};
const OTHER: Row = Row {
    owner: OWNER,
    generation: 12,
    channel: ChannelId(22),
    kind: ChannelKind::Other,
};

fn active() -> DesktopVoiceChatDoubleClick {
    let adapter = DesktopVoiceChatDoubleClick::default();
    adapter.reconcile(Some(OWNER), true);
    adapter
}

#[derive(Default)]
struct RecordingHost {
    selected: Cell<Option<ChannelId>>,
    selected_reads: Cell<usize>,
    rows: RefCell<Vec<ChannelId>>,
    lookup_kind: Cell<Option<ChannelKind>>,
    lookups: RefCell<Vec<ChannelId>>,
    mentions: RefCell<Vec<ChannelId>>,
}

impl RecordingHost {
    fn row(&self, adapter: &mut DesktopVoiceChatDoubleClick, row: Row, ms: u64) -> Decision {
        adapter.row_click(
            row,
            Some(row),
            Duration::from_millis(ms),
            || {
                self.selected_reads.set(self.selected_reads.get() + 1);
                self.selected.get()
            },
            || self.rows.borrow_mut().push(row.channel),
        )
    }

    fn mention(
        &self,
        adapter: &DesktopVoiceChatDoubleClick,
        mention: Mention,
        detail: i32,
    ) -> Decision {
        adapter.mention_click(
            mention,
            Some(mention),
            detail,
            |channel| {
                self.lookups.borrow_mut().push(channel);
                self.lookup_kind.get()
            },
            || self.mentions.borrow_mut().push(mention.channel),
        )
    }
}

#[test]
fn disconnected_voice_and_stage_pairs_and_fresh_selected_bypass_deliver_once_each() {
    let mut adapter = active();
    let host = RecordingHost::default();
    assert_eq!(host.row(&mut adapter, VOICE, 0), Decision::Suppress);
    assert_eq!(host.row(&mut adapter, STAGE, 10), Decision::Suppress);
    assert!(host.rows.borrow().is_empty());

    host.selected.set(Some(STAGE.channel));
    assert_eq!(host.row(&mut adapter, STAGE, 100), Decision::Continue);
    assert_eq!(*host.rows.borrow(), [STAGE.channel]);

    host.selected.set(None);
    assert_eq!(host.row(&mut adapter, STAGE, 200), Decision::Continue);
    assert_eq!(host.row(&mut adapter, VOICE, 250), Decision::Continue);
    assert_eq!(host.row(&mut adapter, VOICE, 251), Decision::Suppress);
    assert_eq!(
        *host.rows.borrow(),
        [STAGE.channel, STAGE.channel, VOICE.channel]
    );
    assert_eq!(host.selected_reads.get(), 6);
}

#[test]
fn expired_pair_delivers_nothing_and_a_non_voice_row_continues() {
    let mut adapter = active();
    let host = RecordingHost::default();
    assert_eq!(host.row(&mut adapter, VOICE, 0), Decision::Suppress);
    assert_eq!(host.row(&mut adapter, VOICE, 500), Decision::Suppress);
    assert!(host.rows.borrow().is_empty());

    assert_eq!(host.row(&mut adapter, OTHER, 501), Decision::Continue);
    assert_eq!(host.row(&mut adapter, VOICE, 999), Decision::Continue);
    assert_eq!(*host.rows.borrow(), [OTHER.channel, VOICE.channel]);
    assert_eq!(host.selected_reads.get(), 3);
}

#[test]
fn mentions_resolve_the_channel_each_time_and_follow_completed_click_detail() {
    let adapter = active();
    let host = RecordingHost::default();
    let mention = Mention {
        owner: OWNER,
        generation: 15,
        channel: VOICE.channel,
    };
    host.selected.set(Some(VOICE.channel));

    for (kind, detail, expected) in [
        (Some(ChannelKind::Voice), 1, Decision::Suppress),
        (Some(ChannelKind::Voice), 2, Decision::Continue),
        (Some(ChannelKind::Stage), 1, Decision::Suppress),
        (Some(ChannelKind::Stage), 3, Decision::Continue),
        (Some(ChannelKind::Other), 1, Decision::Continue),
        (None, 0, Decision::Continue),
    ] {
        host.lookup_kind.set(kind);
        assert_eq!(host.mention(&adapter, mention, detail), expected);
    }
    assert_eq!(*host.lookups.borrow(), [mention.channel; 6]);
    assert_eq!(*host.mentions.borrow(), [mention.channel; 4]);
    assert_eq!(host.selected_reads.get(), 0);
    assert!(host.rows.borrow().is_empty());
}

#[test]
fn disabled_current_events_pass_through_and_old_owners_are_refused() {
    let mut adapter = active();
    let host = RecordingHost::default();
    let mention = Mention {
        owner: OWNER,
        generation: 15,
        channel: VOICE.channel,
    };
    assert_eq!(host.row(&mut adapter, VOICE, 0), Decision::Suppress);

    adapter.reconcile(Some(OWNER), false);
    assert_eq!(host.row(&mut adapter, VOICE, 10), Decision::Continue);
    assert_eq!(host.mention(&adapter, mention, 1), Decision::Continue);
    assert_eq!(host.selected_reads.get(), 1);
    assert!(host.lookups.borrow().is_empty());

    adapter.reconcile(Some(OWNER), true);
    assert_eq!(host.row(&mut adapter, VOICE, 20), Decision::Suppress);
    adapter.reconcile(Some(Scope(2)), false);
    assert_eq!(host.row(&mut adapter, VOICE, 30), Decision::Suppress);
    assert_eq!(host.mention(&adapter, mention, 2), Decision::Suppress);
    assert_eq!(host.selected_reads.get(), 2);
    assert!(host.lookups.borrow().is_empty());
    assert_eq!(*host.rows.borrow(), [VOICE.channel]);
    assert_eq!(*host.mentions.borrow(), [mention.channel]);
}

#[test]
fn row_replacement_and_missing_mention_context_do_not_read_or_continue() {
    let adapter = active();
    let replaced_row = Row {
        generation: 99,
        ..VOICE
    };
    assert_eq!(
        adapter.row_click(
            VOICE,
            Some(replaced_row),
            Duration::ZERO,
            || panic!("stale row must not read selection"),
            || panic!("stale row must not continue"),
        ),
        Decision::Suppress
    );
    let mention = Mention {
        owner: OWNER,
        generation: 15,
        channel: VOICE.channel,
    };
    assert_eq!(
        adapter.mention_click(
            mention,
            None,
            2,
            |_| panic!("closed mention must not read the channel"),
            || panic!("closed mention must not continue"),
        ),
        Decision::Suppress
    );
}
