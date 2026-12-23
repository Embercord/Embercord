use super::*;
use embercord_features::notifications::{
    self, LogRequest, NativeNotification, Provider, ProviderError,
};
use std::{cell::RefCell, io};

const GROUP: NonZeroU64 = NonZeroU64::new(21).unwrap();
const ACCOUNT: NonZeroU64 = NonZeroU64::new(11).unwrap();
const OTHER_ACCOUNT: NonZeroU64 = NonZeroU64::new(12).unwrap();
const FRIEND: NonZeroU64 = NonZeroU64::new(31).unwrap();
const REQUEST: NonZeroU64 = NonZeroU64::new(32).unwrap();
const SERVER: NonZeroU64 = NonZeroU64::new(41).unwrap();
const OTHER_SERVER: NonZeroU64 = NonZeroU64::new(42).unwrap();
const UNKNOWN_SERVER: NonZeroU64 = NonZeroU64::new(43).unwrap();

#[derive(Debug, Eq, PartialEq)]
enum Seen {
    Notice { body: String, button: &'static str },
    Log,
    Notification(notifications::DisplayData),
}

#[derive(Default)]
struct RecordingSinks(RefCell<Vec<Seen>>, RefCell<Vec<OpenProfile>>);

struct RecordingNotifications<'a> {
    seen: &'a RefCell<Vec<Seen>>,
    profiles: &'a RefCell<Vec<OpenProfile>>,
}

impl Provider<OpenProfile> for RecordingNotifications<'_> {
    type Error = ();

    fn submit_log(&mut self, _: LogRequest) -> Result<(), ProviderError<Self::Error>> {
        self.seen.borrow_mut().push(Seen::Log);
        Ok(())
    }

    fn submit_native(
        &mut self,
        _: NativeNotification<OpenProfile>,
    ) -> Result<(), ProviderError<Self::Error>> {
        panic!("this fixture uses the inert in-app recording sink")
    }

    fn enqueue(
        &mut self,
        notification: Notification<OpenProfile>,
    ) -> Result<(), ProviderError<Self::Error>> {
        if let Some(action) = notification.on_click {
            self.profiles.borrow_mut().push(action);
        }
        assert!(notification.on_close.is_none());
        self.seen
            .borrow_mut()
            .push(Seen::Notification(notification.data));
        Ok(())
    }
}

impl RecordingSinks {
    fn accept(
        &self,
        observer: &mut Observer,
        session: &Session,
        order: u64,
        event: GroupEvent,
        profile: &Profile,
    ) {
        observer.accepted_group_event(
            session,
            order,
            event,
            profile,
            |body, button| self.0.borrow_mut().push(Seen::Notice { body, button }),
            |notification| self.dispatch(notification),
        );
    }

    fn accept_relationship(
        &self,
        observer: &mut Observer,
        session: &Session,
        order: u64,
        event: RelationshipEvent,
        profile: &Profile,
    ) {
        observer.accepted_relationship_event(
            session,
            order,
            event,
            profile,
            |body, button| self.0.borrow_mut().push(Seen::Notice { body, button }),
            |notification| self.dispatch(notification),
        );
    }

    fn accept_guild(
        &self,
        observer: &mut Observer,
        session: &Session,
        order: u64,
        event: GuildEvent,
        profile: &Profile,
    ) {
        observer.accepted_guild_event(
            session,
            order,
            event,
            profile,
            |body, button| self.0.borrow_mut().push(Seen::Notice { body, button }),
            |notification| self.dispatch(notification),
        );
    }

    fn start_comparison(
        &self,
        observer: &mut Observer,
        comparison: SnapshotComparison<'_>,
        resolve: impl FnMut(&Session, NonZeroU64) -> Option<UserFacts>,
    ) -> Session {
        observer.start_comparison(
            comparison,
            resolve,
            |body, button| self.0.borrow_mut().push(Seen::Notice { body, button }),
            |notification| self.dispatch(notification),
        )
    }

    fn reconcile(
        &self,
        observer: &mut Observer,
        session: &Session,
        comparison: SnapshotComparison<'_>,
        resolve: impl FnMut(&Session, NonZeroU64) -> Option<UserFacts>,
    ) {
        observer.reconcile_comparison(
            session,
            comparison,
            resolve,
            |body, button| self.0.borrow_mut().push(Seen::Notice { body, button }),
            |notification| self.dispatch(notification),
        );
    }

    fn compare_checkpoint(
        &self,
        observer: &mut Observer,
        session: &Session,
        complete: Option<(u64, AccountSnapshot)>,
        profile: &Profile,
        store: &mut impl checkpoint::Store,
    ) -> checkpoint::Status {
        observer.compare_checkpoint(
            session,
            complete,
            profile,
            store,
            |owner, user| Some(fact(owner, user)),
            |body, button| self.0.borrow_mut().push(Seen::Notice { body, button }),
            |notification| self.dispatch(notification),
        )
    }

    fn dispatch(&self, notification: Notification<OpenProfile>) {
        let report = notifications::dispatch(
            notification,
            notifications::Settings::default(),
            notifications::Facts {
                focused: true,
                native_available: false,
                permission: notifications::Permission::Denied,
            },
            &mut RecordingNotifications {
                seen: &self.0,
                profiles: &self.1,
            },
        );
        assert!(matches!(
            report.delivery,
            notifications::Delivery::InAppQueued
        ));
    }
}

fn group_snapshot(account: NonZeroU64, name: &str) -> AccountSnapshot {
    AccountSnapshot {
        account,
        groups: vec![group_record(Some(name), &[])],
        guilds: Vec::new(),
        unavailable_guilds: BTreeSet::new(),
        relationships: BTreeMap::new(),
    }
}

fn group_record(name: Option<&str>, usernames: &[Option<&str>]) -> GroupChannel {
    GroupChannel {
        id: GROUP,
        name: name.map(str::to_owned),
        recipient_usernames: usernames
            .iter()
            .map(|name| name.map(str::to_owned))
            .collect(),
        icon: Some("fixture-icon".into()),
    }
}

fn delete(channel_type: u32) -> GroupEvent {
    GroupEvent::ChannelDeleted {
        channel: DeletedChannel {
            id: GROUP,
            channel_type,
        },
    }
}

fn notification(body: &str) -> Seen {
    Seen::Notification(notifications::DisplayData {
        title: "Relationship Notifier".into(),
        body: body.encode_utf16().collect(),
        icon: Some("fixture-icon".into()),
        image: None,
        color: None,
    })
}

#[test]
fn one_accepted_group_delete_delivers_once_and_notice_precedes_notification() {
    for notices in [false, true] {
        let mut profile = Profile::default();
        profile
            .preference_or_insert(ID, true)
            .settings
            .insert("notices".into(), notices.into());
        let mut observer = Observer::default();
        let session = observer.start(1, group_snapshot(ACCOUNT, "Fixture Group"));
        let sinks = RecordingSinks::default();

        sinks.accept(&mut observer, &session, 2, delete(1), &profile);
        assert!(sinks.0.borrow().is_empty());
        sinks.accept(&mut observer, &session, 3, delete(3), &profile);
        sinks.accept(&mut observer, &session, 3, delete(3), &profile);
        sinks.accept(&mut observer, &session, 4, delete(3), &profile);

        let body = "You were removed from the group Fixture Group.";
        let mut expected = Vec::new();
        if notices {
            expected.push(Seen::Notice {
                body: body.into(),
                button: "OK",
            });
        }
        expected.extend([Seen::Log, notification(body)]);
        assert_eq!(*sinks.0.borrow(), expected);
        assert!(sinks.1.borrow().is_empty());
    }
}

#[test]
fn group_titles_flow_from_scoped_snapshot_and_accepted_creation_to_removal() {
    let mut profile = Profile::default();
    profile
        .preference_or_insert(ID, true)
        .settings
        .insert("notices".into(), true.into());
    let mut observer = Observer::default();
    let expired = observer.start(1, group_snapshot(ACCOUNT, "Expired owner"));
    let current = observer.start(
        1,
        AccountSnapshot {
            account: ACCOUNT,
            guilds: Vec::new(),
            unavailable_guilds: BTreeSet::new(),
            relationships: BTreeMap::new(),
            groups: vec![group_record(
                None,
                &[Some("Zed"), None, Some(""), Some("Ada"), Some("Zed")],
            )],
        },
    );
    let sinks = RecordingSinks::default();

    sinks.accept(
        &mut observer,
        &expired,
        98,
        GroupEvent::GroupCreated {
            group: group_record(Some("Wrong name"), &[]),
        },
        &profile,
    );
    sinks.accept(&mut observer, &expired, 99, delete(GROUP_DM), &profile);
    assert!(sinks.0.borrow().is_empty());
    sinks.accept(&mut observer, &current, 2, delete(GROUP_DM), &profile);
    sinks.accept(&mut observer, &current, 2, delete(GROUP_DM), &profile);
    sinks.accept(&mut observer, &current, 3, delete(GROUP_DM), &profile);

    for (order, group) in [
        (
            4,
            group_record(Some("Named group"), &[Some("Ignored"), Some("Names")]),
        ),
        (6, group_record(Some(""), &[Some("Later"), Some("Member")])),
    ] {
        sinks.accept(
            &mut observer,
            &current,
            order,
            GroupEvent::GroupCreated { group },
            &profile,
        );
        sinks.accept(
            &mut observer,
            &current,
            order + 1,
            delete(GROUP_DM),
            &profile,
        );
    }

    let expected = ["Zed, , , Ada, Zed", "Named group", "Later, Member"]
        .map(|title| {
            let body = format!("You were removed from the group {title}.");
            [
                Seen::Notice {
                    body: body.clone(),
                    button: "OK",
                },
                Seen::Log,
                notification(&body),
            ]
        })
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(*sinks.0.borrow(), expected);
}

fn people_snapshot(account: NonZeroU64) -> AccountSnapshot {
    AccountSnapshot {
        relationships: BTreeMap::from([
            (FRIEND, Relationship::Friend),
            (REQUEST, Relationship::IncomingRequest),
        ]),
        ..group_snapshot(account, "Fixture Group")
    }
}

fn empty_snapshot(account: NonZeroU64) -> AccountSnapshot {
    AccountSnapshot {
        account,
        groups: Vec::new(),
        guilds: Vec::new(),
        unavailable_guilds: BTreeSet::new(),
        relationships: BTreeMap::new(),
    }
}

fn fact(session: &Session, user: NonZeroU64) -> UserFacts {
    UserFacts {
        session: session.clone(),
        user,
        display: DisplayName {
            name: if user == FRIEND {
                "Synthetic Friend"
            } else {
                "Synthetic Request"
            }
            .into(),
            icon: Some("fixture-icon".into()),
        },
    }
}

#[test]
fn startup_comparison_uses_checkpoint_order_and_only_exact_current_owner_facts() {
    let mut profile = Profile::default();
    profile
        .preference_or_insert(ID, true)
        .settings
        .insert("notices".into(), true.into());
    let mut observer = Observer::default();
    let old_friend = NonZeroU64::new(33).unwrap();
    let unresolved_request = NonZeroU64::new(34).unwrap();
    let mut previous = people_snapshot(ACCOUNT);
    previous
        .guilds
        .push(guild_record(SERVER, Some(ACCOUNT), "Synthetic Server"));
    previous.guilds.push(guild_record(
        OTHER_SERVER,
        Some(ACCOUNT),
        "Unavailable Server",
    ));
    previous
        .relationships
        .insert(old_friend, Relationship::Friend);
    previous
        .relationships
        .insert(unresolved_request, Relationship::IncomingRequest);
    let expired = observer.start(1, previous);
    let checkpoint = observer.checkpoint(&expired).unwrap();
    observer.stop();
    let sinks = RecordingSinks::default();
    let mut resolved = Vec::new();
    let session = sinks.start_comparison(
        &mut observer,
        SnapshotComparison {
            order: 10,
            current: AccountSnapshot {
                unavailable_guilds: BTreeSet::from([OTHER_SERVER]),
                ..empty_snapshot(ACCOUNT)
            },
            checkpoint: Some(checkpoint),
            profile: &profile,
        },
        |owner, user| {
            resolved.push(user);
            match user {
                FRIEND | REQUEST => Some(fact(owner, user)),
                id if id == old_friend => Some(fact(&expired, user)),
                _ => None,
            }
        },
    );
    assert_eq!(resolved, [FRIEND, old_friend, REQUEST, unresolved_request]);
    let expected = [
        "You are no longer in the group Fixture Group.",
        "You are no longer in the server Synthetic Server.",
        "You are no longer friends with Synthetic Friend.",
        "Friend request from Synthetic Request has been revoked.",
    ]
    .into_iter()
    .flat_map(|body| {
        [
            Seen::Notice {
                body: body.into(),
                button: "OK",
            },
            Seen::Log,
            notification(body),
        ]
    })
    .collect::<Vec<_>>();
    assert_eq!(*sinks.0.borrow(), expected);
    assert_eq!(
        sinks
            .1
            .borrow()
            .iter()
            .map(|action| observer.profile_target(action))
            .collect::<Vec<_>>(),
        [Some(FRIEND), Some(REQUEST)]
    );
    assert!(observer.checkpoint(&expired).is_none());
    let current = observer.checkpoint(&session).unwrap();
    assert!(
        current.groups.is_empty() && current.guilds.is_empty() && current.relationships.is_empty()
    );
}

#[test]
fn reconnect_advances_disabled_baseline_and_refuses_foreign_or_replayed_inputs() {
    let mut profile = Profile::default();
    let set_offline = |profile: &mut Profile, on: bool| {
        profile
            .preference_or_insert(ID, true)
            .settings
            .insert("offlineRemovals".into(), on.into());
    };
    let mut observer = Observer::default();
    let stale = observer.start(1, group_snapshot(OTHER_ACCOUNT, "Foreign Group"));
    let foreign = observer.checkpoint(&stale).unwrap();
    let sinks = RecordingSinks::default();
    let no_users =
        |_: &Session, _: NonZeroU64| panic!("these group comparisons require no user facts");
    let session = sinks.start_comparison(
        &mut observer,
        SnapshotComparison {
            order: 1,
            current: empty_snapshot(ACCOUNT),
            checkpoint: Some(foreign),
            profile: &profile,
        },
        no_users,
    );
    assert!(sinks.0.borrow().is_empty());

    fn comparison(
        order: u64,
        current: AccountSnapshot,
        checkpoint: Option<AccountCheckpoint>,
        profile: &Profile,
    ) -> SnapshotComparison<'_> {
        SnapshotComparison {
            order,
            current,
            checkpoint,
            profile,
        }
    }
    sinks.reconcile(
        &mut observer,
        &session,
        comparison(2, group_snapshot(ACCOUNT, "Muted Group"), None, &profile),
        no_users,
    );
    let early = observer.checkpoint(&session).unwrap();
    sinks.reconcile(
        &mut observer,
        &stale,
        comparison(98, empty_snapshot(ACCOUNT), None, &profile),
        no_users,
    );
    sinks.reconcile(
        &mut observer,
        &session,
        comparison(99, empty_snapshot(OTHER_ACCOUNT), None, &profile),
        no_users,
    );
    assert!(sinks.0.borrow().is_empty());

    set_offline(&mut profile, false);
    sinks.reconcile(
        &mut observer,
        &session,
        comparison(3, empty_snapshot(ACCOUNT), None, &profile),
        no_users,
    );
    assert!(observer.checkpoint(&session).unwrap().groups.is_empty());
    set_offline(&mut profile, true);
    sinks.reconcile(
        &mut observer,
        &session,
        comparison(4, empty_snapshot(ACCOUNT), Some(early), &profile),
        no_users,
    );
    sinks.reconcile(
        &mut observer,
        &session,
        comparison(3, group_snapshot(ACCOUNT, "Replay Group"), None, &profile),
        no_users,
    );
    assert!(sinks.0.borrow().is_empty());

    sinks.reconcile(
        &mut observer,
        &session,
        comparison(5, group_snapshot(ACCOUNT, "Later Group"), None, &profile),
        no_users,
    );
    let later = observer.checkpoint(&session).unwrap();
    sinks.reconcile(
        &mut observer,
        &session,
        comparison(6, empty_snapshot(ACCOUNT), None, &profile),
        no_users,
    );
    sinks.reconcile(
        &mut observer,
        &session,
        comparison(7, empty_snapshot(ACCOUNT), Some(later), &profile),
        no_users,
    );
    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Log,
            notification("You are no longer in the group Later Group.")
        ]
    );
    assert!(sinks.1.borrow().is_empty());
}

#[test]
fn shared_queue_orders_group_and_person_cards_and_rejects_a_retired_profile() {
    use crate::{
        notification_renderer::Card,
        notification_service::{Service, SharedAction},
    };
    let mut observer = Observer::default();
    let session = observer.start(1, people_snapshot(ACCOUNT));
    let mut profile = Profile::default();
    profile.preference_or_insert(ID, true);
    let mut service = Service::default();
    let settings = notifications::Settings::default();
    let facts = notifications::Facts {
        focused: true,
        native_available: false,
        permission: notifications::Permission::Denied,
    };
    let mut accepted = 0;
    let mut dispatch = |intent| {
        let report = service.dispatch_relationship(intent, settings, facts);
        assert!(matches!(
            report.delivery,
            notifications::Delivery::InAppQueued
        ));
        assert!(matches!(report.log, notifications::LogSubmission::Accepted));
        accepted += 1;
    };
    for order in [2, 3] {
        observer.accepted_group_event(
            &session,
            order,
            delete(GROUP_DM),
            &profile,
            |_, _| panic!("notices disabled"),
            &mut dispatch,
        );
    }
    for (order, user, kind) in [
        (4, FRIEND, Relationship::Friend),
        (5, REQUEST, Relationship::IncomingRequest),
    ] {
        observer.accepted_relationship_event(
            &session,
            order,
            RelationshipEvent::Removed {
                user,
                kind,
                facts: Some(fact(&session, user)),
            },
            &profile,
            |_, _| panic!("notices disabled"),
            &mut dispatch,
        );
    }
    assert_eq!(accepted, 3);
    let pending = service.take_log_job().unwrap();
    assert!(pending.is_append() && service.take_log_job().is_none());
    let mut opened = Vec::new();
    let mut retired = None;
    for (index, display) in [
        "Fixture Group",
        "Synthetic Friend",
        "Synthetic Request",
        "Synthetic Friend",
    ]
    .into_iter()
    .enumerate()
    {
        let frame = service
            .queue_mut()
            .display_next(settings, true, index as f64)
            .unwrap();
        let id = frame.id.clone();
        let card = Card::from_queue(service.queue(), frame).unwrap();
        assert!(card.body_text.contains(display));
        assert_eq!(card.data.icon.as_deref(), Some("fixture-icon"));
        if index == 2 {
            observer.start(6, empty_snapshot(OTHER_ACCOUNT));
            let fresh = observer.start(7, people_snapshot(ACCOUNT));
            retired = Some(id.clone());
            observer.accepted_relationship_event(
                &fresh,
                8,
                RelationshipEvent::Removed {
                    user: FRIEND,
                    kind: Relationship::Friend,
                    facts: Some(fact(&fresh, FRIEND)),
                },
                &profile,
                |_, _| panic!("notices disabled"),
                |intent| {
                    let report = service.dispatch_relationship(intent, settings, facts);
                    assert!(matches!(
                        report.delivery,
                        notifications::Delivery::InAppQueued
                    ));
                },
            );
        } else if index == 3 {
            assert_eq!(opened, [FRIEND]);
            assert_eq!(
                service.queue_mut().click::<()>(
                    retired.as_ref().unwrap(),
                    |_| panic!("retired click ran"),
                    |_| panic!("retired click dismissed its successor"),
                ),
                Ok(false)
            );
            assert!(service.queue().view(&id).is_some());
        }
        assert_eq!(
            service.queue_mut().click(
                &id,
                |action| {
                    let SharedAction::OpenProfile(action) = action else {
                        panic!("unexpected callback")
                    };
                    if let Some(user) = observer.profile_target(action) {
                        opened.push(user);
                    }
                    Ok::<_, ()>(())
                },
                |_| Ok(()),
            ),
            Ok(true)
        );
        assert!(service.queue().view(&id).is_none());
    }
    assert_eq!(opened, [FRIEND, FRIEND]);
    assert!(
        service
            .queue_mut()
            .display_next(settings, true, 10.0)
            .is_none()
    );
}

#[test]
fn friend_and_incoming_removals_share_group_order_and_offer_owned_profile_targets() {
    let mut profile = Profile::default();
    profile
        .preference_or_insert(ID, true)
        .settings
        .insert("notices".into(), true.into());
    let mut observer = Observer::default();
    let session = observer.start(10, people_snapshot(ACCOUNT));
    let sinks = RecordingSinks::default();
    sinks.accept(
        &mut observer,
        &session,
        12,
        GroupEvent::GroupCreated {
            group: group_record(Some("Updated Group"), &[]),
        },
        &profile,
    );
    for (order, user, kind) in [
        (11, FRIEND, Relationship::Friend),
        (13, FRIEND, Relationship::Friend),
        (14, REQUEST, Relationship::IncomingRequest),
        (14, REQUEST, Relationship::IncomingRequest),
        (15, FRIEND, Relationship::Friend),
    ] {
        sinks.accept_relationship(
            &mut observer,
            &session,
            order,
            RelationshipEvent::Removed {
                user,
                kind,
                facts: Some(fact(&session, user)),
            },
            &profile,
        );
    }
    let expected = [
        "Synthetic Friend removed you as a friend.",
        "A friend request from Synthetic Request has been removed.",
    ]
    .into_iter()
    .flat_map(|body| {
        [
            Seen::Notice {
                body: body.into(),
                button: "OK",
            },
            Seen::Log,
            notification(body),
        ]
    })
    .collect::<Vec<_>>();
    assert_eq!(*sinks.0.borrow(), expected);
    let actions = sinks.1.borrow();
    assert_eq!(
        actions
            .iter()
            .map(|action| observer.profile_target(action))
            .collect::<Vec<_>>(),
        [Some(FRIEND), Some(REQUEST)]
    );
    observer.stop();
    assert!(
        actions
            .iter()
            .all(|action| observer.profile_target(action).is_none())
    );
    observer.start(20, people_snapshot(ACCOUNT));
    assert!(
        actions
            .iter()
            .all(|action| observer.profile_target(action).is_none())
    );
}

#[test]
fn person_removals_consume_local_unresolved_and_disabled_events_without_replay() {
    let mut profile = Profile::default();
    let mut observer = Observer::default();
    let expired = observer.start(1, people_snapshot(ACCOUNT));
    let session = observer.start(1, people_snapshot(ACCOUNT));
    let sinks = RecordingSinks::default();
    let removed = |user, kind, facts| RelationshipEvent::Removed { user, kind, facts };
    let friend = Relationship::Friend;
    let request = Relationship::IncomingRequest;

    sinks.accept_relationship(
        &mut observer,
        &expired,
        100,
        removed(FRIEND, friend, Some(fact(&expired, FRIEND))),
        &profile,
    );
    sinks.accept_relationship(
        &mut observer,
        &session,
        2,
        RelationshipEvent::LocalRemove { user: FRIEND },
        &profile,
    );
    sinks.accept_relationship(
        &mut observer,
        &session,
        3,
        removed(FRIEND, friend, Some(fact(&session, FRIEND))),
        &profile,
    );

    let mut order = 4;
    for unavailable in [
        None,
        Some(fact(&expired, FRIEND)),
        Some(fact(&session, REQUEST)),
    ] {
        sinks.accept_relationship(
            &mut observer,
            &session,
            order,
            RelationshipEvent::Changed {
                user: FRIEND,
                kind: friend,
            },
            &profile,
        );
        sinks.accept_relationship(
            &mut observer,
            &session,
            order + 1,
            removed(FRIEND, friend, unavailable),
            &profile,
        );
        sinks.accept_relationship(
            &mut observer,
            &session,
            order + 2,
            removed(FRIEND, friend, Some(fact(&session, FRIEND))),
            &profile,
        );
        order += 3;
    }

    for (user, kind, setting) in [
        (FRIEND, friend, "friends"),
        (REQUEST, request, "friendRequestCancels"),
    ] {
        sinks.accept_relationship(
            &mut observer,
            &session,
            order,
            RelationshipEvent::Changed { user, kind },
            &profile,
        );
        profile
            .preference_or_insert(ID, true)
            .settings
            .insert(setting.into(), false.into());
        sinks.accept_relationship(
            &mut observer,
            &session,
            order + 1,
            removed(user, kind, Some(fact(&session, user))),
            &profile,
        );
        profile
            .preference_or_insert(ID, true)
            .settings
            .insert(setting.into(), true.into());
        sinks.accept_relationship(
            &mut observer,
            &session,
            order + 2,
            removed(user, kind, Some(fact(&session, user))),
            &profile,
        );
        order += 3;
    }
    assert!(sinks.0.borrow().is_empty());
    assert!(sinks.1.borrow().is_empty());
}

fn guild_record(guild: NonZeroU64, member: Option<NonZeroU64>, name: &str) -> GuildMembership {
    GuildMembership {
        guild,
        member,
        display: DisplayName {
            name: name.into(),
            icon: Some("fixture-icon".into()),
        },
    }
}

fn guild_delete(guild: NonZeroU64, unavailable: bool, store_unavailable: bool) -> GuildEvent {
    GuildEvent::Deleted {
        guild,
        unavailable,
        store_unavailable,
    }
}

#[test]
fn server_removal_waits_for_current_owner_membership_and_both_availability_checks() {
    let mut profile = Profile::default();
    profile
        .preference_or_insert(ID, true)
        .settings
        .insert("notices".into(), true.into());
    let mut observer = Observer::default();
    let expired = observer.start(1, group_snapshot(ACCOUNT, "Old Group"));
    let session = observer.start(
        1,
        AccountSnapshot {
            guilds: vec![
                guild_record(SERVER, Some(ACCOUNT), "Current Server"),
                guild_record(
                    OTHER_SERVER,
                    Some(OTHER_ACCOUNT),
                    "Another Account's Server",
                ),
                guild_record(UNKNOWN_SERVER, None, "Unconfirmed Server"),
            ],
            unavailable_guilds: BTreeSet::from([SERVER]),
            ..group_snapshot(ACCOUNT, "Fixture Group")
        },
    );
    let sinks = RecordingSinks::default();
    let availability = |unavailable| GuildEvent::Availability {
        guild: SERVER,
        unavailable,
    };
    let remove = || guild_delete(SERVER, false, false);

    sinks.accept_guild(&mut observer, &expired, 99, availability(false), &profile);
    for (order, event) in [
        (2, guild_delete(OTHER_SERVER, false, false)),
        (3, guild_delete(UNKNOWN_SERVER, false, false)),
        (4, remove()), // Already unavailable in the startup snapshot.
        (5, availability(false)),
        (6, guild_delete(SERVER, true, false)),
        (7, remove()),
        (8, availability(false)),
        (9, guild_delete(SERVER, false, true)),
        (10, remove()),
    ] {
        sinks.accept_guild(&mut observer, &session, order, event, &profile);
    }
    sinks.accept(&mut observer, &session, 12, delete(1), &profile);
    sinks.accept_guild(&mut observer, &session, 11, availability(false), &profile);
    sinks.accept_guild(&mut observer, &session, 13, remove(), &profile);
    assert!(sinks.0.borrow().is_empty());

    for (order, event) in [
        (14, availability(false)),
        (15, availability(true)),
        (16, remove()),
        (17, availability(false)),
        (18, remove()),
        (18, remove()),
        (19, remove()),
    ] {
        sinks.accept_guild(&mut observer, &session, order, event, &profile);
    }
    let body = "You were removed from the server Current Server.";
    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Notice {
                body: body.into(),
                button: "OK"
            },
            Seen::Log,
            notification(body),
        ]
    );
    assert!(sinks.1.borrow().is_empty());
}

#[test]
fn local_and_disabled_server_removals_consume_membership_without_replay() {
    let mut profile = Profile::default();
    let mut observer = Observer::default();
    let session = observer.start(
        1,
        AccountSnapshot {
            guilds: vec![guild_record(SERVER, Some(ACCOUNT), "Initial Server")],
            ..group_snapshot(ACCOUNT, "Fixture Group")
        },
    );
    let sinks = RecordingSinks::default();
    let create = |member, name| GuildEvent::Created {
        membership: guild_record(SERVER, Some(member), name),
    };
    let remove = || guild_delete(SERVER, false, false);
    for (order, event) in [
        (2, GuildEvent::LocalLeave { guild: SERVER }),
        (3, remove()),
        (4, remove()),
        (5, create(ACCOUNT, "Muted Server")),
    ] {
        sinks.accept_guild(&mut observer, &session, order, event, &profile);
    }
    profile
        .preference_or_insert(ID, true)
        .settings
        .insert("servers".into(), false.into());
    sinks.accept_guild(&mut observer, &session, 6, remove(), &profile);
    profile
        .preference_or_insert(ID, true)
        .settings
        .insert("servers".into(), true.into());
    sinks.accept_guild(&mut observer, &session, 7, remove(), &profile);
    sinks.accept_guild(
        &mut observer,
        &session,
        8,
        create(OTHER_ACCOUNT, "Foreign Server"),
        &profile,
    );
    sinks.accept_guild(&mut observer, &session, 9, remove(), &profile);
    assert!(sinks.0.borrow().is_empty());

    sinks.accept_guild(
        &mut observer,
        &session,
        10,
        create(ACCOUNT, "Rejoined Server"),
        &profile,
    );
    sinks.accept_guild(&mut observer, &session, 11, remove(), &profile);
    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Log,
            notification("You were removed from the server Rejoined Server.")
        ]
    );
    assert!(sinks.1.borrow().is_empty());
}

#[test]
fn matching_local_cancellations_restore_group_server_and_friend_alerts() {
    let profile = Profile::default();
    let mut observer = Observer::default();
    let session = observer.start(
        1,
        AccountSnapshot {
            guilds: vec![guild_record(SERVER, Some(ACCOUNT), "Fixture Server")],
            ..people_snapshot(ACCOUNT)
        },
    );
    let sinks = RecordingSinks::default();

    for (order, event) in [
        (2, GroupEvent::LocalLeave { channel: GROUP }),
        (
            3,
            GroupEvent::LocalLeaveCancelled {
                channel: GROUP,
                intent_order: 2,
            },
        ),
        (4, delete(GROUP_DM)),
    ] {
        sinks.accept(&mut observer, &session, order, event, &profile);
    }
    for (order, event) in [
        (5, GuildEvent::LocalLeave { guild: SERVER }),
        (
            6,
            GuildEvent::LocalLeaveCancelled {
                guild: SERVER,
                intent_order: 5,
            },
        ),
        (7, guild_delete(SERVER, false, false)),
    ] {
        sinks.accept_guild(&mut observer, &session, order, event, &profile);
    }
    for (order, event) in [
        (8, RelationshipEvent::LocalRemove { user: FRIEND }),
        (
            9,
            RelationshipEvent::LocalRemoveCancelled {
                user: FRIEND,
                intent_order: 8,
            },
        ),
        (
            10,
            RelationshipEvent::Removed {
                user: FRIEND,
                kind: Relationship::Friend,
                facts: Some(fact(&session, FRIEND)),
            },
        ),
    ] {
        sinks.accept_relationship(&mut observer, &session, order, event, &profile);
    }

    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Log,
            notification("You were removed from the group Fixture Group."),
            Seen::Log,
            notification("You were removed from the server Fixture Server."),
            Seen::Log,
            notification("Synthetic Friend removed you as a friend."),
        ]
    );
    assert_eq!(
        sinks
            .1
            .borrow()
            .iter()
            .map(|action| observer.profile_target(action))
            .collect::<Vec<_>>(),
        [Some(FRIEND)]
    );
}

#[test]
fn old_intent_order_stale_event_and_foreign_session_cannot_cancel_current_actions() {
    let profile = Profile::default();
    let mut observer = Observer::default();
    let expired = observer.start(1, people_snapshot(OTHER_ACCOUNT));
    let session = observer.start(
        1,
        AccountSnapshot {
            guilds: vec![guild_record(SERVER, Some(ACCOUNT), "Fixture Server")],
            ..people_snapshot(ACCOUNT)
        },
    );
    let sinks = RecordingSinks::default();
    sinks.accept(
        &mut observer,
        &session,
        2,
        GroupEvent::LocalLeave { channel: GROUP },
        &profile,
    );
    sinks.accept(
        &mut observer,
        &session,
        3,
        GroupEvent::LocalLeave { channel: GROUP },
        &profile,
    );
    sinks.accept_guild(
        &mut observer,
        &session,
        4,
        GuildEvent::LocalLeave { guild: SERVER },
        &profile,
    );
    sinks.accept_relationship(
        &mut observer,
        &session,
        5,
        RelationshipEvent::LocalRemove { user: REQUEST },
        &profile,
    );

    sinks.accept_relationship(
        &mut observer,
        &expired,
        90,
        RelationshipEvent::LocalRemoveCancelled {
            user: REQUEST,
            intent_order: 5,
        },
        &profile,
    );
    sinks.accept_guild(
        &mut observer,
        &session,
        4,
        GuildEvent::LocalLeaveCancelled {
            guild: SERVER,
            intent_order: 4,
        },
        &profile,
    );
    sinks.accept(
        &mut observer,
        &session,
        6,
        GroupEvent::LocalLeaveCancelled {
            channel: GROUP,
            intent_order: 2,
        },
        &profile,
    );

    sinks.accept(&mut observer, &session, 7, delete(GROUP_DM), &profile);
    sinks.accept_guild(
        &mut observer,
        &session,
        8,
        guild_delete(SERVER, false, false),
        &profile,
    );
    sinks.accept_relationship(
        &mut observer,
        &session,
        9,
        RelationshipEvent::Removed {
            user: REQUEST,
            kind: Relationship::IncomingRequest,
            facts: Some(fact(&session, REQUEST)),
        },
        &profile,
    );
    assert!(sinks.0.borrow().is_empty());

    // The failed cancellations did not block the genuine events from updating membership.
    let checkpoint = observer.checkpoint(&session).unwrap();
    assert!(!checkpoint.groups.contains_key(&GROUP));
    assert!(!checkpoint.guilds.contains_key(&SERVER));
    assert!(!checkpoint.relationships.contains_key(&REQUEST));
}

#[test]
fn matching_local_leave_and_stopped_session_never_reach_either_sink() {
    let mut profile = Profile::default();
    profile
        .preference_or_insert(ID, true)
        .settings
        .insert("notices".into(), true.into());
    let mut observer = Observer::default();
    let session = observer.start(1, group_snapshot(ACCOUNT, "Fixture Group"));
    let sinks = RecordingSinks::default();

    sinks.accept(
        &mut observer,
        &session,
        2,
        GroupEvent::LocalLeave { channel: GROUP },
        &profile,
    );
    sinks.accept(&mut observer, &session, 3, delete(3), &profile);
    assert!(sinks.0.borrow().is_empty());

    let session = observer.start(4, group_snapshot(ACCOUNT, "Fixture Group"));
    observer.stop();
    sinks.accept(&mut observer, &session, 5, delete(3), &profile);
    assert!(sinks.0.borrow().is_empty());
}

#[test]
fn changed_owner_discards_old_events_even_if_the_group_and_account_id_return() {
    let mut profile = Profile::default();
    profile.preference_or_insert(ID, true);
    let sinks = RecordingSinks::default();
    let mut observer = Observer::default();

    let old = observer.start(1, group_snapshot(ACCOUNT, "Old Group"));
    let next = observer.start(5, group_snapshot(OTHER_ACCOUNT, "Other Group"));
    sinks.accept(&mut observer, &old, 99, delete(3), &profile);
    assert!(sinks.0.borrow().is_empty());
    sinks.accept(&mut observer, &next, 6, delete(3), &profile);
    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Log,
            notification("You were removed from the group Other Group.")
        ]
    );

    sinks.0.borrow_mut().clear();
    let current = observer.start(1, group_snapshot(ACCOUNT, "Current Group"));
    sinks.accept(&mut observer, &old, 100, delete(3), &profile);
    assert!(sinks.0.borrow().is_empty());
    sinks.accept(&mut observer, &current, 2, delete(3), &profile);
    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Log,
            notification("You were removed from the group Current Group.")
        ]
    );
}

#[test]
fn disabled_group_option_updates_membership_and_does_not_replay_when_enabled() {
    let mut profile = Profile::default();
    let mut observer = Observer::default();
    let session = observer.start(1, group_snapshot(ACCOUNT, "Fixture Group"));
    let sinks = RecordingSinks::default();
    profile
        .preference_or_insert(ID, true)
        .settings
        .insert("groups".into(), false.into());

    sinks.accept(&mut observer, &session, 2, delete(3), &profile);
    assert!(sinks.0.borrow().is_empty());

    profile
        .preference_or_insert(ID, true)
        .settings
        .insert("groups".into(), true.into());
    sinks.accept(&mut observer, &session, 3, delete(3), &profile);
    assert!(sinks.0.borrow().is_empty());
}

#[test]
fn committed_options_accept_only_source_boolean_fields() {
    let mut profile = Profile::default();
    assert_eq!(options(&profile), Options::default());
    let settings = &mut profile.preference_or_insert(ID, true).settings;
    settings.insert("notices".into(), true.into());
    settings.insert("offlineRemovals".into(), false.into());
    settings.insert("friends".into(), "false".into());
    settings.insert("friendRequestCancels".into(), false.into());
    settings.insert("servers".into(), false.into());
    settings.insert("groups".into(), false.into());
    assert_eq!(
        options(&profile),
        Options {
            notices: true,
            offline_removals: false,
            friends: true,
            friend_request_cancels: false,
            servers: false,
            groups: false,
        }
    );
}

#[cfg(feature = "native-development-hooks")]
#[test]
fn saved_removal_options_reach_checkpoint_and_live_observer_after_restart() {
    use crate::{config, gpui, plugin_settings::private_restart::isolated};
    use checkpoint::Status::Committed;
    use embercord_core::plugin_data::PluginData;
    use std::fs;

    isolated(
        "relationship_notifier::tests::saved_removal_options_reach_checkpoint_and_live_observer_after_restart",
        |restarted| {
            if !restarted {
                let root = embercord_core::data_directory().unwrap();
                fs::create_dir_all(&root).unwrap();
                let mut initial = Profile::default();
                initial.preference_or_insert(ID, true);
                initial.save(&root.join("profile.json")).unwrap();
            }

            // The test supplies accepted events. A production subscription still has to
            // acquire the committed profile and the account-scoped event stream.
            let profile = config::active_profile(ID).unwrap();
            let sinks = RecordingSinks::default();
            let mut store = PluginData::open().unwrap();
            let mut observer = Observer::default();
            let session = observer.begin(ACCOUNT);
            if !restarted {
                let previous = AccountSnapshot {
                    guilds: vec![guild_record(SERVER, Some(ACCOUNT), "Offline Server")],
                    ..group_snapshot(ACCOUNT, "Offline Group")
                };
                assert_eq!(
                    sinks.compare_checkpoint(
                        &mut observer,
                        &session,
                        Some((1, previous)),
                        &profile,
                        &mut store
                    ),
                    Committed,
                );
                assert!(sinks.0.borrow().is_empty());
                assert!(gpui::set_plugin_setting(
                    ID,
                    "offlineRemovals",
                    false.into()
                ));
                assert!(gpui::set_plugin_setting(ID, "groups", false.into()));
                return;
            }

            let key = format!("relationship-notifier-checkpoint-{ACCOUNT}");
            let saved = store.get::<serde_json::Value>(&key).unwrap().unwrap();
            assert_eq!(saved["guilds"][0]["id"].as_u64(), Some(SERVER.get()));
            assert_eq!(
                sinks.compare_checkpoint(
                    &mut observer,
                    &session,
                    Some((1, empty_snapshot(ACCOUNT))),
                    &profile,
                    &mut store,
                ),
                Committed,
            );
            assert!(sinks.0.borrow().is_empty());

            sinks.accept(
                &mut observer,
                &session,
                2,
                GroupEvent::GroupCreated {
                    group: group_record(Some("Live Group"), &[]),
                },
                &profile,
            );
            sinks.accept_guild(
                &mut observer,
                &session,
                3,
                GuildEvent::Created {
                    membership: guild_record(SERVER, Some(ACCOUNT), "Live Server"),
                },
                &profile,
            );
            sinks.accept(&mut observer, &session, 4, delete(GROUP_DM), &profile);
            sinks.accept_guild(
                &mut observer,
                &session,
                5,
                guild_delete(SERVER, false, false),
                &profile,
            );
            let settings = &profile.plugins[ID].settings;
            assert!(!settings.contains_key("servers"));
            assert!(!settings.contains_key("notices"));
            assert_eq!(
                *sinks.0.borrow(),
                [
                    Seen::Log,
                    notification("You were removed from the server Live Server."),
                ],
            );
        },
    );
}

#[derive(Default)]
struct MemoryCheckpoints {
    records: BTreeMap<String, Vec<u8>>,
    attempts: usize,
    commits: usize,
    fail_commit: bool,
}

impl checkpoint::Store for MemoryCheckpoints {
    fn update<T>(
        &mut self,
        key: &str,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T> {
        self.attempts += 1;
        let (bytes, result) = update(self.records.get(key).map(Vec::as_slice))?;
        if self.fail_commit {
            return Err(io::Error::other("synthetic commit failure"));
        }
        self.records.insert(key.to_owned(), bytes);
        self.commits += 1;
        Ok(result)
    }
}

#[test]
fn native_checkpoint_keeps_verified_guild_display_through_an_outage_and_failed_write() {
    let mut store = MemoryCheckpoints::default();
    let mut baseline = AccountCheckpoint::new(ACCOUNT);
    let known = DisplayName {
        name: "Fixture Realm".into(),
        icon: None,
    };
    baseline.guilds.insert(SERVER, known.clone());
    assert!(
        checkpoint::commit(&mut store, &mut baseline)
            .unwrap()
            .is_none()
    );
    let mut outage = AccountCheckpoint::new(ACCOUNT);
    outage.unavailable_guilds.insert(SERVER);
    let previous = checkpoint::commit(&mut store, &mut outage)
        .unwrap()
        .unwrap();
    assert_eq!(previous.guilds.get(&SERVER), Some(&known));
    assert_eq!(outage.guilds.get(&SERVER), Some(&known));
    let mut missing = AccountCheckpoint::new(ACCOUNT);
    store.fail_commit = true;
    assert!(checkpoint::commit(&mut store, &mut missing).is_err());
    store.fail_commit = false;
    let previous = checkpoint::commit(&mut store, &mut missing)
        .unwrap()
        .unwrap();
    assert_eq!(previous.guilds.get(&SERVER), Some(&known));
    assert!(
        checkpoint::commit(&mut store, &mut missing)
            .unwrap()
            .unwrap()
            .guilds
            .is_empty()
    );
    assert_eq!(store.commits, 4);
}

#[test]
fn checkpoint_private_store_round_trip() {
    use checkpoint::Status::{Committed, InvalidRecord};
    use embercord_core::plugin_data::PluginData;
    use std::{env, fs, process::Command, time::SystemTime};

    // Redirect only this executable's one test in a child. Other tests can
    // run concurrently without ever observing a changed APPDATA.
    const CHILD: &str = "EMBERCORD_CHECKPOINT_TEST_ROOT";
    let Some(path) = env::var_os(CHILD) else {
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = env::temp_dir().join(format!(
            "embercord-checkpoint-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let result = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "relationship_notifier::tests::checkpoint_private_store_round_trip",
            ])
            .env(CHILD, &root)
            .env("APPDATA", &root)
            .output()
            .unwrap();
        let passed = root.join("finished").is_file();
        fs::remove_dir_all(&root).unwrap();
        assert!(
            result.status.success() && passed,
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        return;
    };
    let root = std::path::PathBuf::from(path);
    assert_eq!(root.parent(), Some(env::temp_dir().as_path()));
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("embercord-checkpoint-")
    );
    assert_eq!(
        embercord_core::data_directory().unwrap(),
        root.join("Embercord")
    );
    assert!(!root.join("Embercord").exists());
    let sinks = RecordingSinks::default();
    let profile = Profile::default();
    let compare = |snapshot: AccountSnapshot| {
        let mut observer = Observer::default();
        let session = observer.begin(snapshot.account);
        sinks.compare_checkpoint(
            &mut observer,
            &session,
            Some((1, snapshot)),
            &profile,
            &mut PluginData::open().unwrap(),
        )
    };
    assert_eq!(compare(group_snapshot(ACCOUNT, "Offline Group")), Committed);
    assert_eq!(compare(empty_snapshot(OTHER_ACCOUNT)), Committed);
    assert!(sinks.0.borrow().is_empty());
    assert_eq!(compare(empty_snapshot(ACCOUNT)), Committed);
    assert_eq!(compare(empty_snapshot(ACCOUNT)), Committed);
    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Log,
            notification("You are no longer in the group Offline Group.")
        ]
    );
    let key = format!("relationship-notifier-checkpoint-{ACCOUNT}");
    let store = PluginData::open().unwrap();
    let error = store
        .update_bytes_bounded::<()>(&key, 1, |_| panic!("read past bound"))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    let invalid = serde_json::json!({"version": 1, "account": OTHER_ACCOUNT});
    store.set(&key, &invalid).unwrap();
    assert_eq!(compare(empty_snapshot(ACCOUNT)), InvalidRecord);
    assert_eq!(store.get::<serde_json::Value>(&key).unwrap(), Some(invalid));
    assert_eq!(sinks.0.borrow().len(), 2);
    assert!(!root.join("Embercord/profile.json").exists());
    fs::write(root.join("finished"), []).unwrap();
}

#[test]
fn checkpoint_round_trips_source_fields_and_reconnect_uses_the_active_baseline() {
    use checkpoint::Status::Committed;

    let profile = Profile::default();
    let sinks = RecordingSinks::default();
    let mut store = MemoryCheckpoints::default();
    let mut original = Observer::default();
    let session = original.begin(ACCOUNT);
    let mut previous = people_snapshot(ACCOUNT);
    previous.groups = vec![group_record(None, &[Some("Fixture"), Some("Recipient")])];
    previous
        .guilds
        .push(guild_record(SERVER, Some(ACCOUNT), "Fixture Server"));
    previous.guilds.push(guild_record(
        OTHER_SERVER,
        Some(OTHER_ACCOUNT),
        "Other Owner",
    ));
    previous.unavailable_guilds.insert(OTHER_SERVER);
    previous
        .relationships
        .insert(OTHER_ACCOUNT, Relationship::Blocked);
    assert_eq!(
        sinks.compare_checkpoint(
            &mut original,
            &session,
            Some((1, previous)),
            &profile,
            &mut store
        ),
        Committed
    );
    assert!(sinks.0.borrow().is_empty());
    drop(original);

    let key = format!("relationship-notifier-checkpoint-{ACCOUNT}");
    let stored: serde_json::Value = serde_json::from_slice(&store.records[&key]).unwrap();
    assert_eq!(
        stored,
        serde_json::json!({
            "version": 1,
            "account": ACCOUNT,
            "groups": [{"id": GROUP, "name": "Fixture, Recipient", "icon": "fixture-icon"}],
            "guilds": [{"id": SERVER, "name": "Fixture Server", "icon": "fixture-icon"}],
            "friends": [FRIEND],
            "incoming_requests": [REQUEST],
        }),
    );

    let mut reopened = Observer::default();
    let session = reopened.begin(ACCOUNT);
    assert_eq!(
        sinks.compare_checkpoint(
            &mut reopened,
            &session,
            Some((2, empty_snapshot(ACCOUNT))),
            &profile,
            &mut store,
        ),
        Committed
    );
    sinks.accept(
        &mut reopened,
        &session,
        3,
        GroupEvent::GroupCreated {
            group: group_record(Some("Active Group"), &[]),
        },
        &profile,
    );
    for order in [4, 5] {
        assert_eq!(
            sinks.compare_checkpoint(
                &mut reopened,
                &session,
                Some((order, empty_snapshot(ACCOUNT))),
                &profile,
                &mut store,
            ),
            Committed
        );
    }
    let alerts = [
        "You are no longer in the group Fixture, Recipient.",
        "You are no longer in the server Fixture Server.",
        "You are no longer friends with Synthetic Friend.",
        "Friend request from Synthetic Request has been revoked.",
        "You are no longer in the group Active Group.",
    ];
    assert_eq!(
        *sinks.0.borrow(),
        alerts
            .into_iter()
            .flat_map(|body| [Seen::Log, notification(body)])
            .collect::<Vec<_>>(),
    );
    assert_eq!(store.commits, 4);
}

#[test]
fn checkpoint_never_touches_storage_for_partial_foreign_stale_or_stopped_inputs() {
    use checkpoint::Status::{Committed, Skipped};

    let profile = Profile::default();
    let sinks = RecordingSinks::default();
    let mut store = MemoryCheckpoints::default();
    let mut observer = Observer::default();
    let old = observer.begin(ACCOUNT);
    let current = observer.start(3, group_snapshot(ACCOUNT, "Current Group"));
    sinks.accept(
        &mut observer,
        &current,
        5,
        GroupEvent::LocalLeave { channel: GROUP },
        &profile,
    );
    for (session, input) in [
        (&current, None),
        (&current, Some((4, empty_snapshot(ACCOUNT)))),
        (&current, Some((5, empty_snapshot(ACCOUNT)))),
        (&current, Some((99, empty_snapshot(OTHER_ACCOUNT)))),
        (&old, Some((100, empty_snapshot(ACCOUNT)))),
    ] {
        assert_eq!(
            sinks.compare_checkpoint(&mut observer, session, input, &profile, &mut store),
            Skipped,
        );
    }
    assert_eq!(store.attempts, 0);
    assert!(sinks.0.borrow().is_empty());
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &current,
            Some((6, empty_snapshot(ACCOUNT))),
            &profile,
            &mut store,
        ),
        Committed,
    );
    assert!(sinks.0.borrow().is_empty());
    observer.stop();
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &current,
            Some((101, group_snapshot(ACCOUNT, "Expired Group"))),
            &profile,
            &mut store,
        ),
        Skipped,
    );
    assert_eq!(store.attempts, 1);
    assert_eq!(store.commits, 1);
}

#[test]
fn checkpoint_rejects_bad_records_and_failed_commits_without_alerting_on_startup() {
    use checkpoint::Status::{Committed, InvalidRecord, StorageUnavailable};

    let profile = Profile::default();
    let sinks = RecordingSinks::default();
    let mut store = MemoryCheckpoints::default();
    let mut observer = Observer::default();
    let foreign = observer.begin(OTHER_ACCOUNT);
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &foreign,
            Some((1, group_snapshot(OTHER_ACCOUNT, "Foreign Group"))),
            &profile,
            &mut store,
        ),
        Committed,
    );
    let other_key = format!("relationship-notifier-checkpoint-{OTHER_ACCOUNT}");
    let key = format!("relationship-notifier-checkpoint-{ACCOUNT}");
    let foreign = store.records[&other_key].clone();
    let incomplete = br#"{"version":1,"account":11,"groups":[],"guilds":[]}"#.to_vec();
    let duplicate = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "account": ACCOUNT,
        "groups": [],
        "guilds": [],
        "friends": [FRIEND],
        "incoming_requests": [FRIEND],
    }))
    .unwrap();
    for rejected in [
        foreign.clone(),
        incomplete,
        duplicate,
        b"{truncated".to_vec(),
    ] {
        store.records.insert(key.clone(), rejected.clone());
        let account = observer.begin(ACCOUNT);
        assert_eq!(
            sinks.compare_checkpoint(
                &mut observer,
                &account,
                Some((1, empty_snapshot(ACCOUNT))),
                &profile,
                &mut store,
            ),
            InvalidRecord,
        );
        assert!(observer.checkpoint(&account).unwrap().groups.is_empty());
        assert_eq!(store.records[&key], rejected);
    }
    assert_eq!(store.records[&other_key], foreign);
    assert_eq!(store.commits, 1);
    assert!(sinks.0.borrow().is_empty());

    store.records.remove(&key);
    let account = observer.begin(ACCOUNT);
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &account,
            Some((1, group_snapshot(ACCOUNT, "Committed Group"))),
            &profile,
            &mut store,
        ),
        Committed,
    );
    let latest = store.records[&key].clone();
    store.fail_commit = true;
    let account = observer.begin(ACCOUNT);
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &account,
            Some((1, empty_snapshot(ACCOUNT))),
            &profile,
            &mut store,
        ),
        StorageUnavailable,
    );
    assert_eq!(store.records[&key], latest);
    assert!(sinks.0.borrow().is_empty());
    store.fail_commit = false;
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &account,
            Some((2, empty_snapshot(ACCOUNT))),
            &profile,
            &mut store,
        ),
        Committed,
    );
    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Log,
            notification("You are no longer in the group Committed Group."),
        ],
    );
}

#[test]
fn checkpoint_failed_reconnect_waits_for_a_commit_and_does_not_repeat_after_restart() {
    use checkpoint::Status::{Committed, Skipped, StorageUnavailable};

    let profile = Profile::default();
    let sinks = RecordingSinks::default();
    let mut store = MemoryCheckpoints::default();
    let mut observer = Observer::default();
    let session = observer.begin(ACCOUNT);
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &session,
            Some((1, group_snapshot(ACCOUNT, "Fixture Group"))),
            &profile,
            &mut store,
        ),
        Committed,
    );
    let records = store.records.clone();

    store.fail_commit = true;
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &session,
            Some((2, empty_snapshot(ACCOUNT))),
            &profile,
            &mut store,
        ),
        StorageUnavailable,
    );
    assert_eq!(store.records, records);
    assert!(sinks.0.borrow().is_empty());
    assert!(
        observer
            .checkpoint(&session)
            .unwrap()
            .groups
            .contains_key(&GROUP)
    );

    store.fail_commit = false;
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &session,
            Some((2, empty_snapshot(ACCOUNT))),
            &profile,
            &mut store,
        ),
        Skipped,
    );
    assert_eq!(store.attempts, 2);
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &session,
            Some((3, empty_snapshot(ACCOUNT))),
            &profile,
            &mut store,
        ),
        Committed,
    );
    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Log,
            notification("You are no longer in the group Fixture Group."),
        ],
    );

    observer.stop();
    let mut reopened = Observer::default();
    let session = reopened.begin(ACCOUNT);
    let sinks = RecordingSinks::default();
    assert_eq!(
        sinks.compare_checkpoint(
            &mut reopened,
            &session,
            Some((1, empty_snapshot(ACCOUNT))),
            &profile,
            &mut store,
        ),
        Committed,
    );
    assert!(sinks.0.borrow().is_empty());
    assert_eq!(store.commits, 3);
}

#[test]
fn checkpoint_oversized_projection_preserves_the_baseline_for_a_fresh_snapshot() {
    use checkpoint::Status::{Committed, InvalidSnapshot};

    let profile = Profile::default();
    let sinks = RecordingSinks::default();
    let mut store = MemoryCheckpoints::default();
    let mut observer = Observer::default();
    let session = observer.begin(ACCOUNT);
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &session,
            Some((1, group_snapshot(ACCOUNT, "Retained Group"))),
            &profile,
            &mut store,
        ),
        Committed,
    );
    let records = store.records.clone();

    let mut oversized = empty_snapshot(ACCOUNT);
    // Escaping these newlines takes four MiB before the enclosing record is counted.
    let name = "\n".repeat(2 * 1024 * 1024);
    oversized
        .guilds
        .push(guild_record(SERVER, Some(ACCOUNT), &name));
    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &session,
            Some((2, oversized)),
            &profile,
            &mut store,
        ),
        InvalidSnapshot,
    );
    assert_eq!(store.attempts, 1);
    assert_eq!(store.records, records);
    assert!(sinks.0.borrow().is_empty());
    let baseline = observer.checkpoint(&session).unwrap();
    assert!(baseline.groups.contains_key(&GROUP));
    assert!(baseline.guilds.is_empty());

    assert_eq!(
        sinks.compare_checkpoint(
            &mut observer,
            &session,
            Some((3, empty_snapshot(ACCOUNT))),
            &profile,
            &mut store,
        ),
        Committed,
    );
    assert_eq!(store.commits, 2);
    assert_eq!(
        *sinks.0.borrow(),
        [
            Seen::Log,
            notification("You are no longer in the group Retained Group."),
        ],
    );
}
