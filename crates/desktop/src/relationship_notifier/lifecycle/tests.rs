use super::super::{AccountCheckpoint, DisplayName, ID, Profile, Relationship, Target};
use super::{Batch, Change, Id, Output, State, Users};

const ACCOUNT: Id = Id::new(1).unwrap();
const OTHER_ACCOUNT: Id = Id::new(2).unwrap();
const GROUP: Id = Id::new(3).unwrap();
const SERVER: Id = Id::new(4).unwrap();
const OTHER_SERVER: Id = Id::new(5).unwrap();
const FRIEND: Id = Id::new(6).unwrap();
const REQUEST: Id = Id::new(7).unwrap();
const OFFLINE_GROUP: Id = Id::new(8).unwrap();

fn display(name: &str) -> DisplayName {
    DisplayName {
        name: name.into(),
        icon: None,
    }
}

fn membership() -> AccountCheckpoint {
    let mut snapshot = AccountCheckpoint::new(ACCOUNT);
    snapshot.groups.insert(GROUP, display("Fixture Group"));
    snapshot.guilds.insert(SERVER, display("Fixture Server"));
    snapshot.relationships.extend([
        (FRIEND, Relationship::Friend),
        (REQUEST, Relationship::IncomingRequest),
    ]);
    snapshot
}

fn users() -> Users {
    Users::from([
        (FRIEND, display("Fixture Friend")),
        (REQUEST, display("Fixture Request")),
    ])
}

fn profile(settings: &[(&str, bool)]) -> Profile {
    let mut profile = Profile::default();
    profile.preference_or_insert(ID, true).settings.extend(
        settings
            .iter()
            .map(|&(name, value)| (name.to_owned(), value.into())),
    );
    profile
}

fn apply<const N: usize>(
    state: &mut State,
    profile: &Profile,
    current: AccountCheckpoint,
    users: Users,
    changes: [Change; N],
) -> Output {
    state.apply(
        Batch {
            current,
            users,
            changes: Vec::from(changes),
        },
        None,
        profile,
    )
}

fn assert_output(output: &Output, notices: bool, bodies: &[&str]) {
    let actual = output
        .notifications
        .iter()
        .map(|notice| {
            assert_eq!(notice.data.title, "Relationship Notifier");
            assert!(notice.on_close.is_none());
            String::from_utf16(&notice.data.body).unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        bodies
            .iter()
            .map(|body| body.to_string())
            .collect::<Vec<_>>()
    );
    if notices {
        assert_eq!(
            output.notices,
            bodies
                .iter()
                .map(|&body| (body.to_owned(), "OK"))
                .collect::<Vec<_>>(),
        );
    } else {
        assert!(output.notices.is_empty());
    }
}

#[test]
fn repeated_live_removals_use_preceding_labels_and_expire_profile_targets() {
    let profile = profile(&[("notices", true)]);
    let mut state = State::new(ACCOUNT);
    let seeded = apply(&mut state, &profile, membership(), users(), [Change::Login]);
    assert_output(&seeded, true, &[]);

    let output = apply(
        &mut state,
        &profile,
        AccountCheckpoint::new(ACCOUNT),
        Users::new(),
        [
            Change::Group(GROUP),
            Change::Group(GROUP),
            Change::Removed(FRIEND, Some(Relationship::IncomingRequest)),
            Change::Removed(FRIEND, Some(Relationship::Friend)),
            Change::Removed(FRIEND, None),
            Change::Removed(REQUEST, None),
            Change::Removed(REQUEST, None),
        ],
    );
    assert_output(
        &output,
        true,
        &[
            "You were removed from the group Fixture Group.",
            "Fixture Friend removed you as a friend.",
            "A friend request from Fixture Request has been removed.",
        ],
    );
    assert!(output.notifications[0].on_click.is_none());
    let friend = output.notifications[1].on_click.as_ref().unwrap();
    let request = output.notifications[2].on_click.as_ref().unwrap();
    assert_eq!(state.observer.profile_target(friend), Some(FRIEND));
    assert_eq!(state.observer.profile_target(request), Some(REQUEST));
    let reopened = State::new(ACCOUNT);
    assert_eq!(reopened.observer.profile_target(friend), None);
    assert_eq!(reopened.observer.profile_target(request), None);
    state.observer.stop();
    assert_eq!(state.observer.profile_target(friend), None);
    assert_eq!(state.observer.profile_target(request), None);
}

#[test]
fn local_actions_suppress_only_their_corresponding_removals() {
    let profile = profile(&[("notices", true)]);
    let mut state = State::new(ACCOUNT);
    apply(&mut state, &profile, membership(), users(), [Change::Login]);

    let output = apply(
        &mut state,
        &profile,
        AccountCheckpoint::new(ACCOUNT),
        Users::new(),
        [
            Change::Local(Target::Group(GROUP)),
            Change::Local(Target::Guild(SERVER)),
            Change::Local(Target::Relationship(FRIEND)),
            Change::Group(GROUP),
            Change::Guild(SERVER, false),
            Change::Removed(FRIEND, None),
            Change::Removed(REQUEST, None),
            Change::Reconnect,
        ],
    );
    assert_output(
        &output,
        true,
        &["A friend request from Fixture Request has been removed."],
    );
}

#[test]
fn outage_in_either_source_stays_silent_until_available_membership_is_removed() {
    let profile = Profile::default();
    let mut state = State::new(ACCOUNT);
    let guilds = || {
        let mut current = AccountCheckpoint::new(ACCOUNT);
        current.guilds.extend([
            (SERVER, display("Event Outage")),
            (OTHER_SERVER, display("Store Outage")),
        ]);
        current
    };
    apply(
        &mut state,
        &profile,
        guilds(),
        Users::new(),
        [Change::Login],
    );

    // The complete projection retains the last display for unavailable servers.
    let mut unavailable = guilds();
    unavailable.unavailable_guilds.insert(OTHER_SERVER);
    let outage = apply(
        &mut state,
        &profile,
        unavailable,
        Users::new(),
        [
            Change::Guild(SERVER, true),
            Change::Guild(OTHER_SERVER, false),
            Change::Reconnect,
        ],
    );
    assert_output(&outage, false, &[]);

    apply(
        &mut state,
        &profile,
        guilds(),
        Users::new(),
        [Change::Refresh],
    );
    let removal = apply(
        &mut state,
        &profile,
        AccountCheckpoint::new(ACCOUNT),
        Users::new(),
        [
            Change::Guild(SERVER, false),
            Change::Guild(SERVER, false),
            Change::Guild(OTHER_SERVER, false),
        ],
    );
    assert_output(
        &removal,
        false,
        &[
            "You were removed from the server Event Outage.",
            "You were removed from the server Store Outage.",
        ],
    );
}

#[test]
fn disabled_removals_update_the_baseline_without_replaying_after_enable() {
    let disabled = profile(&[
        ("notices", true),
        ("offlineRemovals", false),
        ("groups", false),
        ("friends", false),
        ("friendRequestCancels", false),
        ("servers", false),
    ]);
    let mut state = State::new(ACCOUNT);
    let mut baseline = membership();
    baseline
        .guilds
        .insert(OTHER_SERVER, display("Other Server"));
    apply(&mut state, &disabled, baseline, users(), [Change::Login]);
    let output = apply(
        &mut state,
        &disabled,
        AccountCheckpoint::new(ACCOUNT),
        Users::new(),
        [
            Change::Reconnect,
            Change::Group(GROUP),
            Change::Guild(OTHER_SERVER, false),
            Change::Removed(FRIEND, None),
            Change::Removed(REQUEST, None),
        ],
    );
    assert_output(&output, true, &[]);
    let replay = apply(
        &mut state,
        &Profile::default(),
        AccountCheckpoint::new(ACCOUNT),
        users(),
        [
            Change::Reconnect,
            Change::Group(GROUP),
            Change::Guild(SERVER, false),
            Change::Guild(OTHER_SERVER, false),
            Change::Removed(FRIEND, None),
            Change::Removed(REQUEST, None),
        ],
    );
    assert_output(&replay, false, &[]);
}

#[test]
fn earlier_checkpoint_seeds_first_live_events_before_offline_comparison() {
    let profile = Profile::default();
    let mut state = State::new(ACCOUNT);
    let earlier = || {
        let mut prior = membership();
        prior.groups.insert(OFFLINE_GROUP, display("Offline Group"));
        prior
    };
    let mut current = AccountCheckpoint::new(ACCOUNT);
    current.guilds.insert(SERVER, display("Fixture Server"));
    current
        .relationships
        .insert(REQUEST, Relationship::IncomingRequest);
    let output = state.apply(
        Batch {
            current,
            users: users(),
            changes: vec![
                Change::Login,
                Change::Group(GROUP),
                Change::Removed(FRIEND, None),
                Change::Reconnect,
            ],
        },
        Some(earlier()),
        &profile,
    );
    assert_output(
        &output,
        false,
        &[
            "You were removed from the group Fixture Group.",
            "Fixture Friend removed you as a friend.",
            "You are no longer in the group Offline Group.",
        ],
    );
    let foreign = apply(
        &mut state,
        &profile,
        AccountCheckpoint::new(OTHER_ACCOUNT),
        Users::new(),
        [Change::Removed(REQUEST, None)],
    );
    assert_output(&foreign, false, &[]);
    let reconnect = state.apply(
        Batch {
            current: AccountCheckpoint::new(ACCOUNT),
            users: users(),
            changes: vec![Change::Reconnect, Change::Removed(REQUEST, None)],
        },
        Some(earlier()),
        &profile,
    );
    assert_output(
        &reconnect,
        false,
        &[
            "A friend request from Fixture Request has been removed.",
            "You are no longer in the server Fixture Server.",
        ],
    );
}
