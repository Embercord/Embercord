use super::*;
use policy::{ChannelAck, GuildChannels};
use std::cell::RefCell;

thread_local! {
    static CONTRIBUTION: RefCell<Contribution> = RefCell::default();
}

#[derive(Debug, Eq, PartialEq)]
enum RailItem {
    Stock,
    Neighbor,
    ReadAll(Button),
}

fn render() -> Option<RailItem> {
    CONTRIBUTION.with_borrow(|state| state.button().map(RailItem::ReadAll))
}

fn neighbor() -> Option<RailItem> {
    Some(RailItem::Neighbor)
}

fn id(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn reconcile(rail: &Registry<RailItem>, owner: Option<u64>) -> bool {
    CONTRIBUTION.with_borrow_mut(|state| state.reconcile(rail, owner.map(id), render))
}

fn scope() -> Option<ActionScope> {
    CONTRIBUTION.with_borrow(Contribution::scope)
}

fn button(rail: &Registry<RailItem>) -> Button {
    let items = rail.compose(Position::Above, vec![RailItem::Stock]);
    let [
        RailItem::Stock,
        RailItem::ReadAll(button),
        RailItem::Neighbor,
    ] = items.as_slice()
    else {
        panic!("expected one Read All between the stock item and its neighbor, got {items:?}");
    };
    *button
}

#[derive(Debug, Eq, PartialEq)]
enum Read {
    Unread(u64),
    Last(u64),
}

struct ReadFixture<'a> {
    reads: &'a RefCell<Vec<Read>>,
    unread: &'a [(u64, Option<u64>)],
    fail: Option<u64>,
}

impl ReadStates for ReadFixture<'_> {
    type Error = &'static str;

    fn has_unread(&mut self, channel: NonZeroU64) -> Result<bool, Self::Error> {
        self.reads.borrow_mut().push(Read::Unread(channel.get()));
        if self.fail == Some(channel.get()) {
            return Err("unavailable read state");
        }
        Ok(self
            .unread
            .iter()
            .any(|&(unread, _)| unread == channel.get()))
    }

    fn last_message_id(&mut self, channel: NonZeroU64) -> Result<Option<NonZeroU64>, Self::Error> {
        self.reads.borrow_mut().push(Read::Last(channel.get()));
        let (_, message) = self
            .unread
            .iter()
            .find(|&&(unread, _)| unread == channel.get())
            .expect("last message queried only for unread channels");
        Ok(message.map(id))
    }
}

#[test]
fn source_appearance_and_ordered_projection_emit_one_record() {
    let rail = Registry::new();
    assert!(!reconcile(&rail, None));
    assert!(reconcile(&rail, Some(1)));
    assert!(!reconcile(&rail, Some(1)));
    assert!(rail.add(Position::Above, "neighbor", neighbor));
    assert_eq!(
        rail.compose(Position::In, vec![RailItem::Stock]),
        [RailItem::Stock]
    );
    let button = button(&rail);

    let appearance = Button::APPEARANCE;
    assert_eq!(appearance.label, "Read All");
    assert_eq!(appearance.variant, "secondary");
    assert_eq!(appearance.tooltip, None);
    assert_eq!(appearance.font_px, 14);
    assert!(appearance.full_width);
    assert_eq!(appearance.margin_left_px, 0);
    assert_eq!(appearance.vertical_padding_px, 6);
    assert_eq!(appearance.horizontal_padding_em, 0.5);
    assert!(!appearance.wrap);
    assert!(appearance.border_box);
    assert_eq!(appearance.color, "--interactive-icon-default");
    assert_eq!(appearance.hover_color, "--interactive-icon-active");

    let guilds = [
        GuildChannels {
            selectable: &[id(10), id(11)],
            vocal: &[id(20), id(10)],
            active_joined_threads: &[&[id(30), id(31)], &[], &[id(40), id(20)]],
        },
        GuildChannels {
            selectable: &[id(60)],
            vocal: &[],
            active_joined_threads: &[&[id(70)]],
        },
    ];
    let reads = RefCell::new(Vec::new());
    let mut records = Vec::new();
    assert_eq!(
        button.click(
            scope,
            || Ok(Snapshot {
                scope: scope().unwrap(),
                guilds: &guilds,
                read_states: ReadFixture {
                    reads: &reads,
                    unread: &[
                        (10, Some(100)),
                        (20, None),
                        (31, Some(310)),
                        (40, None),
                        (70, Some(700))
                    ],
                    fail: None,
                },
            }),
            |record| records.push(record),
        ),
        Ok(true),
    );
    assert_eq!(
        reads.into_inner(),
        [
            Read::Unread(10),
            Read::Last(10),
            Read::Unread(11),
            Read::Unread(20),
            Read::Last(20),
            Read::Unread(10),
            Read::Last(10),
            Read::Unread(30),
            Read::Unread(31),
            Read::Last(31),
            Read::Unread(40),
            Read::Last(40),
            Read::Unread(20),
            Read::Last(20),
            Read::Unread(60),
            Read::Unread(70),
            Read::Last(70),
        ],
    );
    let [record] = records.as_slice() else {
        panic!("expected one recorded bulk action");
    };
    assert_eq!(record.context.name(), "APP");
    assert_eq!(policy::EVENT, "BULK_ACK");
    let ack = |channel, message: Option<u64>| ChannelAck {
        channel_id: id(channel),
        message_id: message.map(id),
        read_state_type: 0,
    };
    assert_eq!(
        record.channels,
        [
            ack(10, Some(100)),
            ack(20, None),
            ack(10, Some(100)),
            ack(31, Some(310)),
            ack(40, None),
            ack(20, None),
            ack(70, Some(700))
        ],
    );
}

#[test]
fn same_rendered_button_captures_current_guilds_and_read_states_on_each_click() {
    let rail = Registry::new();
    assert!(reconcile(&rail, Some(1)));
    assert!(rail.add(Position::Above, "neighbor", neighbor));
    let button = button(&rail);
    let active_scope = scope().unwrap();
    let mut records = Vec::new();

    for (selectable, unread) in [
        (
            [id(10), id(20)],
            [(10, Some(100)), (20, None), (90, Some(900))],
        ),
        (
            [id(10), id(30)],
            [(10, Some(101)), (20, None), (90, Some(900))],
        ),
    ] {
        let guilds = [GuildChannels {
            selectable: &selectable,
            ..Default::default()
        }];
        let reads = RefCell::new(Vec::new());
        assert_eq!(
            button.click(
                scope,
                || Ok(Snapshot {
                    scope: active_scope,
                    guilds: &guilds,
                    read_states: ReadFixture {
                        reads: &reads,
                        unread: &unread,
                        fail: Some(90), // An unread DM is outside the guild snapshot.
                    },
                }),
                |record| records.push(record),
            ),
            Ok(true)
        );
        assert_eq!(scope(), Some(active_scope));
    }

    let [first, second] = records.as_slice() else {
        panic!("expected one bulk action per click");
    };
    let ack = |channel, message: Option<u64>| ChannelAck {
        channel_id: id(channel),
        message_id: message.map(id),
        read_state_type: 0,
    };
    assert_eq!(first.channels, [ack(10, Some(100)), ack(20, None)]);
    assert_eq!(second.channels, [ack(10, Some(101))]);
}

fn assert_revoked(button: Button) {
    assert_eq!(
        button.click::<ReadFixture<'_>>(
            scope,
            || panic!("a revoked button cannot capture a snapshot"),
            |_| panic!("a revoked button cannot record an action"),
        ),
        Ok(false),
    );
}

#[test]
fn owner_change_and_stop_revoke_old_buttons_without_moving_the_neighbor() {
    let rail = Registry::new();
    assert!(reconcile(&rail, Some(1)));
    assert!(rail.add(Position::Above, "neighbor", neighbor));
    let original = button(&rail);

    assert!(reconcile(&rail, Some(2)));
    assert_revoked(original);
    let replacement = button(&rail);
    assert!(reconcile(&rail, None));
    assert_revoked(replacement);
    assert!(!reconcile(&rail, None));
    assert_eq!(
        rail.compose(Position::Above, vec![RailItem::Stock]),
        [RailItem::Stock, RailItem::Neighbor]
    );

    assert!(reconcile(&rail, Some(2)));
    assert_revoked(replacement);
    assert!(matches!(
        rail.compose(Position::Above, vec![RailItem::Stock])
            .as_slice(),
        [RailItem::Stock, RailItem::Neighbor, RailItem::ReadAll(_)]
    ));

    assert!(reconcile(&rail, None));
    CONTRIBUTION.set(Contribution::default());
    let new_rail = Registry::new();
    assert!(reconcile(&new_rail, Some(1)));
    assert_revoked(original);
}

#[test]
fn unavailable_or_changed_owner_has_no_record_but_complete_empty_records_once() {
    let rail = Registry::new();
    assert!(reconcile(&rail, Some(1)));
    assert!(rail.add(Position::Above, "neighbor", neighbor));
    let old = button(&rail);
    let reads = RefCell::new(Vec::new());
    let guilds = [GuildChannels {
        selectable: &[id(10), id(20)],
        ..Default::default()
    }];
    let original_scope = scope().unwrap();
    let mut records = Vec::new();
    assert_eq!(
        old.click(
            scope,
            || Ok(Snapshot {
                scope: original_scope,
                guilds: &guilds,
                read_states: ReadFixture {
                    reads: &reads,
                    unread: &[(10, None)],
                    fail: Some(20)
                },
            }),
            |record| records.push(record),
        ),
        Err("unavailable read state"),
    );
    assert_eq!(
        *reads.borrow(),
        [Read::Unread(10), Read::Last(10), Read::Unread(20)]
    );
    assert!(records.is_empty());
    assert_eq!(
        old.click(
            scope,
            || {
                assert!(reconcile(&rail, Some(2)));
                Ok(Snapshot {
                    scope: original_scope,
                    guilds: &[],
                    read_states: ReadFixture {
                        reads: &reads,
                        unread: &[],
                        fail: None,
                    },
                })
            },
            |record| records.push(record),
        ),
        Ok(false),
    );
    assert!(records.is_empty());

    assert_eq!(
        button(&rail).click(
            scope,
            || Ok(Snapshot {
                scope: scope().unwrap(),
                guilds: &[],
                read_states: ReadFixture {
                    reads: &reads,
                    unread: &[],
                    fail: None
                },
            }),
            |record| records.push(record),
        ),
        Ok(true),
    );
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].context.name(), "APP");
    assert!(records[0].channels.is_empty());
}
