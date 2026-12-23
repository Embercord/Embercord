//! Serialize accepted changes against the last committed projection. All policy,
//! callbacks and profile targets stay on the owning UI thread.
use super::{events::Change, *};
use std::num::NonZeroU64 as Id;
#[cfg(test)]
mod tests;

pub(super) type Users = BTreeMap<Id, DisplayName>;

pub(super) struct Batch {
    pub current: AccountCheckpoint,
    pub users: Users,
    pub changes: Vec<Change>,
}
pub(super) struct Output {
    pub notices: Vec<(String, &'static str)>,
    pub notifications: Vec<Notification<OpenProfile>>,
}
pub(super) struct State {
    pub session: Session,
    pub observer: Observer,
    order: u64,
    users: Users,
    kinds: BTreeMap<Id, Relationship>,
}
impl State {
    pub fn new(account: Id) -> Self {
        let mut observer = Observer::default();
        let session = observer.begin(account);
        Self {
            session,
            observer,
            order: 0,
            users: Users::new(),
            kinds: BTreeMap::new(),
        }
    }
    pub fn first(&self) -> bool {
        self.order == 0
    }
    pub fn apply(
        &mut self,
        batch: Batch,
        previous: Option<AccountCheckpoint>,
        profile: &Profile,
    ) -> Output {
        let mut output = Output {
            notices: Vec::new(),
            notifications: Vec::new(),
        };
        let Batch {
            current,
            users,
            changes,
        } = batch;
        if self.session.account != current.account {
            return output;
        }
        let compare = self.first()
            || changes
                .iter()
                .any(|e| matches!(e, Change::Login | Change::Reconnect));
        if self.first()
            && let Some(previous) = previous.filter(|p| p.account == current.account)
        {
            self.kinds = previous.relationships.clone();
            self.order += 1;
            self.observer.accepts(&self.session, self.order);
            self.observer.policy.reconcile(
                &self.session.policy,
                self.order,
                previous,
                None,
                |_| None,
            );
        }
        let name = |user: &Id| users.get(user).or_else(|| self.users.get(user)).cloned();
        let mut deliveries = Vec::new();
        for change in changes {
            let event = match change {
                Change::Login | Change::Reconnect | Change::Refresh => continue,
                Change::Local(target) => AcceptedEvent::LocalIntent(target),
                Change::Relationship(id, kind) => {
                    self.kinds.insert(id, kind);
                    AcceptedEvent::RelationshipChanged { id, kind }
                }
                Change::Removed(id, hint) => {
                    let Some(kind) = self.kinds.get(&id).copied() else {
                        continue;
                    };
                    if hint.is_some_and(|k| k != kind) {
                        continue;
                    }
                    self.kinds.remove(&id);
                    AcceptedEvent::RelationshipRemoved { id, kind }
                }
                Change::Group(id) => AcceptedEvent::ChannelDeleted {
                    id,
                    kind: ChannelKind::GroupDm,
                },
                Change::Guild(id, unavailable) => AcceptedEvent::GuildDeleted {
                    id,
                    unavailable: unavailable || current.unavailable_guilds.contains(&id),
                },
            };
            self.order += 1;
            deliveries.extend(self.observer.accept(
                &self.session,
                self.order,
                event,
                profile,
                name,
            ));
        }
        self.kinds = current.relationships.clone();
        let mut policy = options(profile);
        policy.offline_removals &= compare;
        self.observer.policy.set_options(policy);
        self.order += 1;
        if self.observer.accepts(&self.session, self.order) {
            deliveries.extend(self.observer.policy.reconcile(
                &self.session.policy,
                self.order,
                current,
                None,
                name,
            ));
        }
        self.users = users;
        deliver_with_profiles(
            &self.session,
            deliveries,
            |body, button| output.notices.push((body, button)),
            |card| output.notifications.push(card),
        );
        output
    }
}
