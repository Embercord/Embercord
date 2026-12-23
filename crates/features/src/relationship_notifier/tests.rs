use super::*;

#[test]
fn group_titles_use_explicit_names_or_ordered_recipient_slots() {
    let recipients = [
        Some("Zed".into()),
        None,
        Some(String::new()),
        Some("Ada".into()),
    ];
    for (name, expected) in [
        (None, "Zed, , , Ada"),
        (Some(""), "Zed, , , Ada"),
        (Some("Named"), "Named"),
        (Some(" "), " "),
    ] {
        let display = DisplayName::group(name.map(str::to_owned), &recipients, Some("icon".into()));
        assert_eq!(display.name, expected);
        assert_eq!(display.icon.as_deref(), Some("icon"));
    }
    assert_eq!(DisplayName::group(None, &[], None).name, "");
}

const ACCOUNT: u16 = 1;
const GROUP: u16 = 2;
const GUILD: u16 = 3;
const FRIEND: u16 = 4;
const REQUEST: u16 = 5;

type State = RelationshipNotifier<u16, u16>;
type FixtureSnapshot = Snapshot<u16, u16>;

#[derive(Default)]
struct RecordingSink(Vec<Delivery<u16>>);

impl RecordingSink {
    fn record(&mut self, decisions: Vec<Delivery<u16>>) {
        self.0.extend(decisions);
    }
}

fn display(name: &str, icon: &str) -> DisplayName {
    DisplayName {
        name: name.into(),
        icon: Some(icon.into()),
    }
}

fn user(id: &u16) -> Option<DisplayName> {
    match *id {
        FRIEND => Some(display("fixture friend", "fixture-friend-icon")),
        REQUEST => Some(display("fixture requester", "fixture-request-icon")),
        _ => None,
    }
}

fn snapshot() -> FixtureSnapshot {
    let mut snapshot = Snapshot::new(ACCOUNT);
    snapshot
        .groups
        .insert(GROUP, display("fixture group", "fixture-group-icon"));
    snapshot
        .guilds
        .insert(GUILD, display("fixture server", "fixture-server-icon"));
    snapshot.relationships.insert(FRIEND, Relationship::Friend);
    snapshot
        .relationships
        .insert(REQUEST, Relationship::IncomingRequest);
    snapshot
}

fn start(options: Options) -> (State, Session) {
    let mut notifier = State::new(options);
    let session = notifier.start(ACCOUNT);
    assert!(
        notifier
            .reconcile(&session, 0, snapshot(), None, user)
            .is_empty()
    );
    (notifier, session)
}

fn delete_group() -> AcceptedEvent<u16> {
    AcceptedEvent::ChannelDeleted {
        id: GROUP,
        kind: ChannelKind::GroupDm,
    }
}

fn notification(body: &str, icon: &str, open_profile: Option<u16>) -> Delivery<u16> {
    Delivery::Notification {
        title: "Relationship Notifier",
        body: body.into(),
        icon: Some(icon.into()),
        open_profile,
    }
}

#[test]
fn group_dm_removal_records_once_and_the_optional_notice_precedes_notification() {
    for notices in [false, true] {
        let options = Options {
            notices,
            ..Options::default()
        };
        let (mut notifier, session) = start(options);
        let mut sink = RecordingSink::default();
        sink.record(notifier.on_event(
            &session,
            1,
            AcceptedEvent::ChannelDeleted {
                id: GROUP,
                kind: ChannelKind::Other,
            },
            user,
        ));
        assert!(sink.0.is_empty());

        sink.record(notifier.on_event(&session, 2, delete_group(), user));
        sink.record(notifier.on_event(&session, 2, delete_group(), user));
        sink.record(notifier.on_event(&session, 3, delete_group(), user));
        let mut current = snapshot();
        current.groups.clear();
        sink.record(notifier.reconcile(&session, 4, current, Some(snapshot()), user));
        let body = "You were removed from the group fixture group.";
        let mut expected = Vec::new();
        if notices {
            expected.push(Delivery::Notice {
                body: body.into(),
                button: "OK",
            });
        }
        expected.push(notification(body, "fixture-group-icon", None));
        assert_eq!(sink.0, expected);
        assert!(notifier.checkpoint(&session).unwrap().groups.is_empty());
    }
}

#[test]
fn disabled_manual_and_stale_group_events_have_no_effect() {
    let (mut notifier, session) = start(Options {
        groups: false,
        ..Options::default()
    });
    let mut sink = RecordingSink::default();

    sink.record(notifier.on_event(&session, 5, delete_group(), user));
    notifier.set_options(Options::default());
    sink.record(notifier.on_event(&session, 6, delete_group(), user));
    sink.record(notifier.on_event(
        &session,
        7,
        AcceptedEvent::GroupCreated {
            id: GROUP,
            group: display("current group", "current-icon"),
        },
        user,
    ));
    sink.record(notifier.on_event(&session, 5, delete_group(), user));
    assert!(
        notifier
            .checkpoint(&session)
            .unwrap()
            .groups
            .contains_key(&GROUP)
    );

    sink.record(notifier.on_event(
        &session,
        8,
        AcceptedEvent::LocalIntent(Target::Group(GROUP)),
        user,
    ));
    sink.record(notifier.on_event(
        &session,
        9,
        AcceptedEvent::LocalIntent(Target::Group(GROUP)),
        user,
    ));
    sink.record(notifier.on_event(
        &session,
        10,
        AcceptedEvent::LocalIntentCancelled {
            target: Target::Group(GROUP),
            intent_order: 8,
        },
        user,
    ));
    sink.record(notifier.on_event(&session, 11, delete_group(), user));
    assert!(sink.0.is_empty());

    notifier.on_event(
        &session,
        12,
        AcceptedEvent::GroupCreated {
            id: GROUP,
            group: display("current group", "current-icon"),
        },
        user,
    );
    notifier.on_event(
        &session,
        13,
        AcceptedEvent::LocalIntent(Target::Group(GROUP)),
        user,
    );
    notifier.on_event(
        &session,
        14,
        AcceptedEvent::LocalIntentCancelled {
            target: Target::Group(GROUP),
            intent_order: 13,
        },
        user,
    );
    sink.record(notifier.on_event(&session, 15, delete_group(), user));
    assert_eq!(
        sink.0,
        [notification(
            "You were removed from the group current group.",
            "current-icon",
            None
        )]
    );
}

#[test]
fn guild_outage_manual_leave_and_disabled_guilds_do_not_notify() {
    let (mut notifier, session) = start(Options::default());
    let mut sink = RecordingSink::default();
    let deleted = |unavailable| AcceptedEvent::GuildDeleted {
        id: GUILD,
        unavailable,
    };

    sink.record(notifier.on_event(&session, 1, deleted(true), user));
    sink.record(notifier.on_event(&session, 2, deleted(false), user));
    assert!(
        notifier
            .checkpoint(&session)
            .unwrap()
            .guilds
            .contains_key(&GUILD)
    );
    notifier.on_event(
        &session,
        3,
        AcceptedEvent::GuildAvailability {
            id: GUILD,
            unavailable: false,
        },
        user,
    );
    sink.record(notifier.on_event(&session, 4, deleted(false), user));
    assert_eq!(
        sink.0,
        [notification(
            "You were removed from the server fixture server.",
            "fixture-server-icon",
            None
        )]
    );

    let mut sink = RecordingSink::default();
    notifier.on_event(
        &session,
        5,
        AcceptedEvent::GuildCreated {
            id: GUILD,
            guild: display("fixture server", "fixture-server-icon"),
        },
        user,
    );
    notifier.on_event(
        &session,
        6,
        AcceptedEvent::LocalIntent(Target::Guild(GUILD)),
        user,
    );
    sink.record(notifier.on_event(&session, 7, deleted(false), user));
    notifier.on_event(
        &session,
        8,
        AcceptedEvent::GuildCreated {
            id: GUILD,
            guild: display("fixture server", "fixture-server-icon"),
        },
        user,
    );
    notifier.set_options(Options {
        servers: false,
        ..Options::default()
    });
    sink.record(notifier.on_event(&session, 9, deleted(false), user));
    assert!(sink.0.is_empty());
    assert!(notifier.checkpoint(&session).unwrap().guilds.is_empty());
}

#[test]
fn relationship_events_use_the_accepted_kind_and_available_profile() {
    let (mut notifier, session) = start(Options::default());
    let remove = |id, kind| AcceptedEvent::RelationshipRemoved { id, kind };
    let mut sink = RecordingSink::default();

    sink.record(notifier.on_event(
        &session,
        1,
        remove(FRIEND, Relationship::IncomingRequest),
        user,
    ));
    sink.record(notifier.on_event(&session, 2, remove(FRIEND, Relationship::Friend), user));
    sink.record(notifier.on_event(&session, 3, remove(FRIEND, Relationship::Friend), user));
    sink.record(notifier.on_event(
        &session,
        4,
        remove(REQUEST, Relationship::IncomingRequest),
        user,
    ));
    assert_eq!(
        sink.0,
        [
            notification(
                "fixture friend removed you as a friend.",
                "fixture-friend-icon",
                Some(FRIEND)
            ),
            notification(
                "A friend request from fixture requester has been removed.",
                "fixture-request-icon",
                Some(REQUEST)
            ),
        ]
    );

    let mut sink = RecordingSink::default();
    notifier.on_event(
        &session,
        5,
        AcceptedEvent::RelationshipChanged {
            id: FRIEND,
            kind: Relationship::Friend,
        },
        user,
    );
    notifier.on_event(
        &session,
        6,
        AcceptedEvent::LocalIntent(Target::Relationship(FRIEND)),
        user,
    );
    sink.record(
        notifier.on_event(&session, 7, remove(FRIEND, Relationship::Friend), |_| {
            panic!("manual removal")
        }),
    );
    notifier.on_event(
        &session,
        8,
        AcceptedEvent::RelationshipChanged {
            id: FRIEND,
            kind: Relationship::Friend,
        },
        user,
    );
    sink.record(notifier.on_event(&session, 9, remove(FRIEND, Relationship::Friend), |_| None));
    notifier.on_event(
        &session,
        10,
        AcceptedEvent::RelationshipChanged {
            id: REQUEST,
            kind: Relationship::IncomingRequest,
        },
        user,
    );
    notifier.set_options(Options {
        friend_request_cancels: false,
        friends: false,
        ..Options::default()
    });
    sink.record(notifier.on_event(
        &session,
        11,
        remove(REQUEST, Relationship::IncomingRequest),
        |_| panic!("disabled requests"),
    ));
    notifier.on_event(
        &session,
        12,
        AcceptedEvent::RelationshipChanged {
            id: FRIEND,
            kind: Relationship::Friend,
        },
        user,
    );
    sink.record(
        notifier.on_event(&session, 13, remove(FRIEND, Relationship::Friend), |_| {
            panic!("disabled friends")
        }),
    );
    assert!(sink.0.is_empty());
}

#[test]
fn offline_comparison_preserves_category_order_and_suppresses_unavailable_or_resolved_entries() {
    let mut notifier = State::new(Options::default());
    let session = notifier.start(ACCOUNT);
    let mut previous = snapshot();
    const UNAVAILABLE: u16 = 8;
    previous.guilds.insert(
        UNAVAILABLE,
        display("fixture outage", "fixture-outage-icon"),
    );
    const REQUEST_SUPPRESSIONS: [u16; 3] = [9, 10, 11];
    for id in REQUEST_SUPPRESSIONS {
        previous
            .relationships
            .insert(id, Relationship::IncomingRequest);
    }

    let mut current = Snapshot::new(ACCOUNT);
    current.unavailable_guilds.insert(UNAVAILABLE);
    for (id, kind) in REQUEST_SUPPRESSIONS.into_iter().zip([
        Relationship::Friend,
        Relationship::Blocked,
        Relationship::OutgoingRequest,
    ]) {
        current.relationships.insert(id, kind);
    }

    let mut sink = RecordingSink::default();
    sink.record(
        notifier.reconcile(&session, 1, current, Some(previous), |id| {
            assert!(
                !REQUEST_SUPPRESSIONS.contains(id),
                "resolved request was looked up"
            );
            user(id)
        }),
    );
    assert_eq!(
        sink.0,
        [
            notification(
                "You are no longer in the group fixture group.",
                "fixture-group-icon",
                None
            ),
            notification(
                "You are no longer in the server fixture server.",
                "fixture-server-icon",
                None
            ),
            notification(
                "You are no longer friends with fixture friend.",
                "fixture-friend-icon",
                Some(FRIEND)
            ),
            notification(
                "Friend request from fixture requester has been revoked.",
                "fixture-request-icon",
                Some(REQUEST)
            ),
        ]
    );
    let checkpoint = notifier.checkpoint(&session).unwrap();
    assert!(checkpoint.unavailable_guilds.is_empty());
    assert_eq!(
        checkpoint.relationships,
        BTreeMap::from([(9, Relationship::Friend)])
    );
}

#[test]
fn disabled_offline_comparisons_and_local_intents_do_not_replay() {
    let (mut notifier, session) = start(Options {
        offline_removals: false,
        ..Options::default()
    });
    let mut sink = RecordingSink::default();
    sink.record(
        notifier.reconcile(&session, 1, Snapshot::new(ACCOUNT), None, |_| {
            panic!("offline disabled")
        }),
    );
    notifier.set_options(Options::default());
    sink.record(notifier.reconcile(&session, 2, Snapshot::new(ACCOUNT), Some(snapshot()), user));
    assert!(sink.0.is_empty());

    notifier.reconcile(&session, 3, snapshot(), None, user);
    notifier.on_event(
        &session,
        4,
        AcceptedEvent::LocalIntent(Target::Group(GROUP)),
        user,
    );
    let mut current = snapshot();
    current.groups.clear();
    sink.record(notifier.reconcile(&session, 5, current, None, user));
    sink.record(notifier.on_event(&session, 6, delete_group(), user));
    assert!(sink.0.is_empty());
}

#[test]
fn account_and_session_fences_reject_old_inputs_and_do_not_advance_the_cursor() {
    let (mut notifier, first) = start(Options::default());
    notifier.on_event(
        &first,
        1,
        AcceptedEvent::LocalIntent(Target::Group(GROUP)),
        user,
    );
    const OTHER_ACCOUNT: u16 = 54;
    let other = notifier.start(OTHER_ACCOUNT);
    let mut other_current = snapshot();
    other_current.account = OTHER_ACCOUNT;
    assert!(
        notifier
            .reconcile(&other, 1, other_current, Some(snapshot()), user)
            .is_empty()
    );
    assert!(notifier.checkpoint(&first).is_none());
    assert!(
        notifier
            .on_event(&first, 500, delete_group(), user)
            .is_empty()
    );
    assert!(
        notifier
            .reconcile(&other, 500, snapshot(), None, user)
            .is_empty()
    );

    let decisions = notifier.on_event(&other, 2, delete_group(), user);
    assert_eq!(
        decisions,
        [notification(
            "You were removed from the group fixture group.",
            "fixture-group-icon",
            None
        )]
    );
    notifier.stop();
    assert!(notifier.checkpoint(&other).is_none());
    assert!(
        notifier
            .on_event(&other, 3, delete_group(), user)
            .is_empty()
    );

    let restarted = notifier.start(OTHER_ACCOUNT);
    let mut current = snapshot();
    current.account = OTHER_ACCOUNT;
    assert!(
        notifier
            .reconcile(&restarted, 1, current, None, user)
            .is_empty()
    );
    assert!(
        notifier
            .on_event(&other, 500, delete_group(), user)
            .is_empty()
    );
    assert_eq!(
        notifier.on_event(&restarted, 2, delete_group(), user).len(),
        1
    );
}
