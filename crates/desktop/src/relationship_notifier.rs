//! Account-owned RelationshipNotifier delivery for accepted removal events.

use embercord_core::Profile;
use embercord_features::{
    notifications::Notification,
    relationship_notifier::{
        AcceptedEvent, ChannelKind, Delivery, DisplayName, Options, Relationship,
        RelationshipNotifier, Session as PolicySession, Snapshot, Target,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    rc::Rc,
};

#[cfg(target_arch = "x86_64")]
pub(crate) mod events;
#[cfg(target_arch = "x86_64")]
mod lifecycle;
#[cfg(target_arch = "x86_64")]
mod local;
#[cfg(target_arch = "x86_64")]
pub(crate) mod native;
#[cfg(target_arch = "x86_64")]
pub(crate) mod presentation;
#[cfg(target_arch = "x86_64")]
mod profile;
#[cfg(target_arch = "x86_64")]
mod projection;
#[cfg(all(target_arch = "x86_64", feature = "native-development-hooks"))]
mod trial;
#[cfg(target_arch = "x86_64")]
pub(crate) use native::{
    active_presentation_session, notification_log_account, open_presentation_profile,
};

pub(crate) const ID: &str = "RelationshipNotifier";
const GROUP_DM: u32 = 3;

#[inline]
fn mark(_bit: u8) {
    #[cfg(all(target_arch = "x86_64", feature = "native-development-hooks"))]
    trial::mark(_bit);
}

#[path = "relationship_notifier/checkpoint.rs"]
pub(crate) mod checkpoint;

#[cfg(feature = "native-development-hooks")]
#[path = "relationship_notifier/preview.rs"]
mod preview;
#[cfg(feature = "native-development-hooks")]
pub(crate) use preview::{preview_notices, preview_notifications};

/// A Group DM projection from the current account's channel store. Usernames follow raw recipient order.
pub(crate) struct GroupChannel {
    pub(crate) id: NonZeroU64,
    pub(crate) name: Option<String>,
    pub(crate) recipient_usernames: Vec<Option<String>>,
    pub(crate) icon: Option<String>,
}

impl GroupChannel {
    fn into_display(self) -> (NonZeroU64, DisplayName) {
        (
            self.id,
            DisplayName::group(self.name, &self.recipient_usernames, self.icon),
        )
    }
}

pub(crate) struct AccountSnapshot {
    pub(crate) account: NonZeroU64,
    pub(crate) groups: Vec<GroupChannel>,
    pub(crate) guilds: Vec<GuildMembership>,
    pub(crate) unavailable_guilds: BTreeSet<NonZeroU64>,
    pub(crate) relationships: BTreeMap<NonZeroU64, Relationship>,
}

impl AccountSnapshot {
    fn into_policy(self) -> Snapshot<NonZeroU64, NonZeroU64> {
        let mut current = Snapshot::new(self.account);
        current
            .groups
            .extend(self.groups.into_iter().map(GroupChannel::into_display));
        current.guilds.extend(
            self.guilds
                .into_iter()
                .filter_map(|guild| guild.into_display(self.account)),
        );
        current.unavailable_guilds = self.unavailable_guilds;
        current.relationships = self.relationships;
        current
    }
}

pub(crate) type AccountCheckpoint = Snapshot<NonZeroU64, NonZeroU64>;

/// A complete readiness or reconnect snapshot and the source order it was observed at.
pub(crate) struct SnapshotComparison<'a> {
    pub(crate) order: u64,
    pub(crate) current: AccountSnapshot,
    pub(crate) checkpoint: Option<AccountCheckpoint>,
    pub(crate) profile: &'a Profile,
}

/// Guild display and the account for which membership was confirmed in that guild.
pub(crate) struct GuildMembership {
    pub(crate) guild: NonZeroU64,
    pub(crate) member: Option<NonZeroU64>,
    pub(crate) display: DisplayName,
}

impl GuildMembership {
    fn into_display(self, account: NonZeroU64) -> Option<(NonZeroU64, DisplayName)> {
        (self.member == Some(account)).then_some((self.guild, self.display))
    }
}

/// Values projected from the accepted channel record, including its canonical ChannelType.
pub(crate) struct DeletedChannel {
    pub(crate) id: NonZeroU64,
    pub(crate) channel_type: u32,
}

pub(crate) enum GroupEvent {
    GroupCreated {
        group: GroupChannel,
    },
    ChannelDeleted {
        channel: DeletedChannel,
    },
    LocalLeave {
        channel: NonZeroU64,
    },
    LocalLeaveCancelled {
        channel: NonZeroU64,
        intent_order: u64,
    },
}

pub(crate) enum GuildEvent {
    Created {
        membership: GuildMembership,
    },
    Availability {
        guild: NonZeroU64,
        unavailable: bool,
    },
    Deleted {
        guild: NonZeroU64,
        unavailable: bool,
        store_unavailable: bool,
    },
    LocalLeave {
        guild: NonZeroU64,
    },
    LocalLeaveCancelled {
        guild: NonZeroU64,
        intent_order: u64,
    },
}

#[derive(Clone)]
pub(crate) struct Session {
    policy: Rc<PolicySession>,
    account: NonZeroU64,
}

impl Session {
    fn matches(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.policy, &other.policy)
    }
}

/// Available user display facts projected by the accepted event's account owner.
pub(crate) struct UserFacts {
    pub(crate) session: Session,
    pub(crate) user: NonZeroU64,
    pub(crate) display: DisplayName,
}

impl UserFacts {
    fn into_display(self, session: &Session, user: NonZeroU64) -> Option<DisplayName> {
        (self.session.matches(session) && self.user == user).then_some(self.display)
    }
}

pub(crate) enum RelationshipEvent {
    Changed {
        user: NonZeroU64,
        kind: Relationship,
    },
    Removed {
        user: NonZeroU64,
        kind: Relationship,
        facts: Option<UserFacts>,
    },
    LocalRemove {
        user: NonZeroU64,
    },
    LocalRemoveCancelled {
        user: NonZeroU64,
        intent_order: u64,
    },
}

pub(crate) use crate::notification_service::OpenProfile;

fn options(profile: &Profile) -> Options {
    let defaults = Options::default();
    let Some(preference) = profile.plugins.get(ID) else {
        return defaults;
    };
    let boolean = |key, default| {
        preference
            .settings
            .get(key)
            .and_then(|value| value.as_bool())
            .unwrap_or(default)
    };
    Options {
        notices: boolean("notices", defaults.notices),
        offline_removals: boolean("offlineRemovals", defaults.offline_removals),
        friends: boolean("friends", defaults.friends),
        friend_request_cancels: boolean("friendRequestCancels", defaults.friend_request_cancels),
        servers: boolean("servers", defaults.servers),
        groups: boolean("groups", defaults.groups),
    }
}

/// Keep this on the accepted-event owner. The shared lifecycle starts and stops its subscription.
pub(crate) struct Observer {
    policy: RelationshipNotifier<NonZeroU64, NonZeroU64>,
    owner: Option<Owner>,
}

struct Owner {
    session: Session,
    last_order: Option<u64>,
}

impl Default for Observer {
    fn default() -> Self {
        Self {
            policy: RelationshipNotifier::new(Options::default()),
            owner: None,
        }
    }
}

impl Observer {
    /// Seed the current account at a verified readiness boundary. A new owner invalidates the
    /// previous session even when the account ID is the same.
    pub(crate) fn start(&mut self, order: u64, snapshot: AccountSnapshot) -> Session {
        let session = self.begin(snapshot.account);
        if let Some(snapshot) = self.accept_snapshot(&session, order, snapshot) {
            self.policy
                .reconcile(&session.policy, order, snapshot, None, |_| None);
        }
        session
    }

    pub(crate) fn begin(&mut self, account: NonZeroU64) -> Session {
        let session = Session {
            policy: Rc::new(self.policy.start(account)),
            account,
        };
        self.owner = Some(Owner {
            session: session.clone(),
            last_order: None,
        });
        session
    }

    /// Begin a fresh owner and compare its first observed snapshot with a supplied checkpoint.
    pub(crate) fn start_comparison(
        &mut self,
        comparison: SnapshotComparison<'_>,
        resolve_user: impl FnMut(&Session, NonZeroU64) -> Option<UserFacts>,
        notice: impl FnMut(String, &'static str),
        notification: impl FnMut(Notification<OpenProfile>),
    ) -> Session {
        let session = self.begin(comparison.current.account);
        self.reconcile_comparison(&session, comparison, resolve_user, notice, notification);
        session
    }

    pub(crate) fn checkpoint(&self, session: &Session) -> Option<AccountCheckpoint> {
        self.policy.checkpoint(&session.policy)
    }

    /// Reconcile an active owner's snapshot in the same order as live removals. The resolver
    /// supplies display facts already projected under that exact session.
    pub(crate) fn reconcile_comparison(
        &mut self,
        session: &Session,
        comparison: SnapshotComparison<'_>,
        resolve_user: impl FnMut(&Session, NonZeroU64) -> Option<UserFacts>,
        notice: impl FnMut(String, &'static str),
        notification: impl FnMut(Notification<OpenProfile>),
    ) {
        let Some(current) = self.accept_snapshot(session, comparison.order, comparison.current)
        else {
            return;
        };
        let deliveries = self.compare_accepted(
            session,
            comparison.order,
            current,
            comparison.checkpoint,
            comparison.profile,
            resolve_user,
        );
        deliver_with_profiles(session, deliveries, notice, notification);
    }

    fn accept_snapshot(
        &mut self,
        session: &Session,
        order: u64,
        snapshot: AccountSnapshot,
    ) -> Option<AccountCheckpoint> {
        (snapshot.account == session.account && self.accepts(session, order))
            .then(|| snapshot.into_policy())
    }

    fn compare_accepted(
        &mut self,
        session: &Session,
        order: u64,
        current: AccountCheckpoint,
        checkpoint: Option<AccountCheckpoint>,
        profile: &Profile,
        mut resolve_user: impl FnMut(&Session, NonZeroU64) -> Option<UserFacts>,
    ) -> Vec<Delivery<NonZeroU64>> {
        self.policy.set_options(options(profile));
        self.policy
            .reconcile(&session.policy, order, current, checkpoint, |user| {
                resolve_user(session, *user).and_then(|facts| facts.into_display(session, *user))
            })
    }

    pub(crate) fn stop(&mut self) {
        self.owner = None;
        self.policy.stop();
    }

    pub(crate) fn profile_target(&self, action: &OpenProfile) -> Option<NonZeroU64> {
        action.target(&self.owner.as_ref()?.session.policy)
    }

    fn accepts(&mut self, session: &Session, order: u64) -> bool {
        let Some(owner) = self.owner.as_mut() else {
            return false;
        };
        if !owner.session.matches(session) || owner.last_order.is_some_and(|last| order <= last) {
            return false;
        }
        owner.last_order = Some(order);
        true
    }

    /// The caller passes the session captured when the host accepted the event, and its source
    /// order. A notice sink owns native OK dismissal; the normal notification uses shared policy.
    pub(crate) fn accepted_group_event<Action>(
        &mut self,
        session: &Session,
        order: u64,
        event: GroupEvent,
        profile: &Profile,
        notice: impl FnMut(String, &'static str),
        notification: impl FnMut(Notification<Action>),
    ) {
        let event = match event {
            GroupEvent::GroupCreated { group } => {
                let (id, group) = group.into_display();
                AcceptedEvent::GroupCreated { id, group }
            }
            GroupEvent::ChannelDeleted { channel } => AcceptedEvent::ChannelDeleted {
                id: channel.id,
                kind: if channel.channel_type == GROUP_DM {
                    ChannelKind::GroupDm
                } else {
                    ChannelKind::Other
                },
            },
            GroupEvent::LocalLeave { channel } => {
                AcceptedEvent::LocalIntent(Target::Group(channel))
            }
            GroupEvent::LocalLeaveCancelled {
                channel,
                intent_order,
            } => AcceptedEvent::LocalIntentCancelled {
                target: Target::Group(channel),
                intent_order,
            },
        };
        deliver(
            self.accept(session, order, event, profile, |_| None),
            |_| None,
            notice,
            notification,
        );
    }

    pub(crate) fn accepted_relationship_event(
        &mut self,
        session: &Session,
        order: u64,
        event: RelationshipEvent,
        profile: &Profile,
        notice: impl FnMut(String, &'static str),
        notification: impl FnMut(Notification<OpenProfile>),
    ) {
        let (event, facts) = match event {
            RelationshipEvent::Changed { user, kind } => {
                (AcceptedEvent::RelationshipChanged { id: user, kind }, None)
            }
            RelationshipEvent::Removed { user, kind, facts } => {
                (AcceptedEvent::RelationshipRemoved { id: user, kind }, facts)
            }
            RelationshipEvent::LocalRemove { user } => {
                (AcceptedEvent::LocalIntent(Target::Relationship(user)), None)
            }
            RelationshipEvent::LocalRemoveCancelled { user, intent_order } => (
                AcceptedEvent::LocalIntentCancelled {
                    target: Target::Relationship(user),
                    intent_order,
                },
                None,
            ),
        };
        let deliveries = self.accept(session, order, event, profile, |user| {
            facts.and_then(|facts| facts.into_display(session, *user))
        });
        deliver_with_profiles(session, deliveries, notice, notification);
    }

    pub(crate) fn accepted_guild_event<Action>(
        &mut self,
        session: &Session,
        order: u64,
        event: GuildEvent,
        profile: &Profile,
        notice: impl FnMut(String, &'static str),
        notification: impl FnMut(Notification<Action>),
    ) {
        let event = match event {
            GuildEvent::Created { membership } => {
                let Some((id, guild)) = membership.into_display(session.account) else {
                    return;
                };
                AcceptedEvent::GuildCreated { id, guild }
            }
            GuildEvent::Availability { guild, unavailable } => AcceptedEvent::GuildAvailability {
                id: guild,
                unavailable,
            },
            GuildEvent::Deleted {
                guild,
                unavailable,
                store_unavailable,
            } => AcceptedEvent::GuildDeleted {
                id: guild,
                unavailable: unavailable || store_unavailable,
            },
            GuildEvent::LocalLeave { guild } => AcceptedEvent::LocalIntent(Target::Guild(guild)),
            GuildEvent::LocalLeaveCancelled {
                guild,
                intent_order,
            } => AcceptedEvent::LocalIntentCancelled {
                target: Target::Guild(guild),
                intent_order,
            },
        };
        deliver(
            self.accept(session, order, event, profile, |_| None),
            |_| None,
            notice,
            notification,
        );
    }

    fn accept(
        &mut self,
        session: &Session,
        order: u64,
        event: AcceptedEvent<NonZeroU64>,
        profile: &Profile,
        resolve_user: impl FnOnce(&NonZeroU64) -> Option<DisplayName>,
    ) -> Vec<Delivery<NonZeroU64>> {
        if !self.accepts(session, order) {
            return Vec::new();
        }
        self.policy.set_options(options(profile));
        self.policy
            .on_event(&session.policy, order, event, resolve_user)
    }
}

fn deliver_with_profiles(
    session: &Session,
    deliveries: Vec<Delivery<NonZeroU64>>,
    notice: impl FnMut(String, &'static str),
    notification: impl FnMut(Notification<OpenProfile>),
) {
    deliver(
        deliveries,
        |user| Some(OpenProfile::new(&session.policy, user)),
        notice,
        notification,
    );
}

fn deliver<Action>(
    deliveries: Vec<Delivery<NonZeroU64>>,
    profile_action: impl Fn(NonZeroU64) -> Option<Action>,
    mut notice: impl FnMut(String, &'static str),
    mut notification: impl FnMut(Notification<Action>),
) {
    for delivery in deliveries {
        match delivery {
            Delivery::Notice { body, button } => notice(body, button),
            Delivery::Notification {
                title,
                body,
                icon,
                open_profile,
            } => {
                let mut request = Notification::plain(title.into(), body.encode_utf16().collect());
                request.data.icon = icon;
                request.on_click = open_profile.and_then(&profile_action);
                notification(request);
            }
        }
    }
}

#[cfg(test)]
#[path = "relationship_notifier/tests.rs"]
mod tests;
