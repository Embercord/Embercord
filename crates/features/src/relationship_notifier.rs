//! RelationshipNotifier decision logic from Vencord.
//! Copyright (c) 2023 Vendicated and contributors, GPL-3.0-or-later.
//! The caller owns authenticated observation, display, and any account-scoped persistence.

use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

mod delivery;
pub use delivery::{Delivery, DisplayName};
use delivery::{Removal, Timing};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Options {
    pub notices: bool,
    pub offline_removals: bool,
    pub friends: bool,
    pub friend_request_cancels: bool,
    pub servers: bool,
    pub groups: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            notices: false,
            offline_removals: true,
            friends: true,
            friend_request_cancels: true,
            servers: true,
            groups: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Relationship {
    Friend,
    IncomingRequest,
    OutgoingRequest,
    Blocked,
    Other,
}

impl Relationship {
    fn tracks_removal(self) -> bool {
        matches!(self, Self::Friend | Self::IncomingRequest)
    }
}

/// A complete, account-owned store projection observed at an accepted event boundary.
/// Instances of this type should be kept within the account's private adapter.
pub struct Snapshot<A, K> {
    pub account: A,
    pub groups: BTreeMap<K, DisplayName>,
    pub guilds: BTreeMap<K, DisplayName>,
    pub relationships: BTreeMap<K, Relationship>,
    pub unavailable_guilds: BTreeSet<K>,
}

impl<A, K> Snapshot<A, K> {
    pub fn new(account: A) -> Self {
        Self {
            account,
            groups: BTreeMap::new(),
            guilds: BTreeMap::new(),
            relationships: BTreeMap::new(),
            unavailable_guilds: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub enum Target<K> {
    Group(K),
    Guild(K),
    Relationship(K),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelKind {
    GroupDm,
    Other,
}

pub enum AcceptedEvent<K> {
    LocalIntent(Target<K>),
    LocalIntentCancelled {
        target: Target<K>,
        intent_order: u64,
    },
    GroupCreated {
        id: K,
        group: DisplayName,
    },
    ChannelDeleted {
        id: K,
        kind: ChannelKind,
    },
    GuildCreated {
        id: K,
        guild: DisplayName,
    },
    GuildDeleted {
        id: K,
        unavailable: bool,
    },
    GuildAvailability {
        id: K,
        unavailable: bool,
    },
    RelationshipChanged {
        id: K,
        kind: Relationship,
    },
    RelationshipRemoved {
        id: K,
        kind: Relationship,
    },
}

/// An opaque session fence. Starting again creates a fresh fence even for the same account.
#[derive(Clone)]
pub struct Session(Rc<()>);

struct Active<A, K> {
    account: A,
    session: Session,
    last_order: Option<u64>,
    snapshot: Option<Snapshot<A, K>>,
    local_intents: BTreeMap<Target<K>, u64>,
}

pub struct RelationshipNotifier<A, K> {
    options: Options,
    active: Option<Active<A, K>>,
}

impl<A: Clone + Eq, K: Clone + Ord> RelationshipNotifier<A, K> {
    pub fn new(options: Options) -> Self {
        Self {
            options,
            active: None,
        }
    }

    pub fn start(&mut self, account: A) -> Session {
        let session = Session(Rc::new(()));
        self.active = Some(Active {
            account,
            session: session.clone(),
            last_order: None,
            snapshot: None,
            local_intents: BTreeMap::new(),
        });
        session
    }

    pub fn stop(&mut self) {
        self.active = None;
    }

    pub fn set_options(&mut self, options: Options) {
        self.options = options;
    }

    /// The caller can checkpoint this minimal state after accepting the input. The first
    /// reconciliation uses its supplied checkpoint only if it belongs to the same account.
    pub fn checkpoint(&self, session: &Session) -> Option<Snapshot<A, K>> {
        let active = self.active.as_ref().filter(|active| active.owns(session))?;
        let current = active.snapshot.as_ref()?;
        let mut checkpoint = Snapshot::new(current.account.clone());
        checkpoint.groups.clone_from(&current.groups);
        checkpoint.guilds.clone_from(&current.guilds);
        checkpoint.relationships.extend(
            current
                .relationships
                .iter()
                .filter(|(_, kind)| kind.tracks_removal())
                .map(|(id, kind)| (id.clone(), *kind)),
        );
        Some(checkpoint)
    }

    /// Feed the complete snapshot at startup or reconnect in the same source order as events.
    /// User labels must come from an already available, owner-scoped lookup.
    pub fn reconcile(
        &mut self,
        session: &Session,
        order: u64,
        current: Snapshot<A, K>,
        checkpoint: Option<Snapshot<A, K>>,
        resolve_user: impl FnMut(&K) -> Option<DisplayName>,
    ) -> Vec<Delivery<K>> {
        let Some(active) = self.active.as_mut() else {
            return Vec::new();
        };
        if active.account != current.account || !active.accepts(session, order) {
            return Vec::new();
        }

        let previous = active
            .snapshot
            .take()
            .or_else(|| checkpoint.filter(|checkpoint| checkpoint.account == active.account));
        let current = active.snapshot.insert(current);

        let deliveries = previous
            .filter(|_| self.options.offline_removals)
            .map_or_else(Vec::new, |previous| {
                delivery::offline(
                    previous,
                    current,
                    &active.local_intents,
                    self.options,
                    resolve_user,
                )
            });

        active
            .local_intents
            .retain(|target, _| current.contains(target));
        deliveries
    }

    /// Call in accepted host order, after the initiating local action and before any snapshot can
    /// overwrite a removal's pre-event record. Lookup is synchronous and only needed for people.
    pub fn on_event(
        &mut self,
        session: &Session,
        order: u64,
        event: AcceptedEvent<K>,
        resolve_user: impl FnOnce(&K) -> Option<DisplayName>,
    ) -> Vec<Delivery<K>> {
        let Some(active) = self.active.as_mut() else {
            return Vec::new();
        };
        if !active.accepts(session, order) {
            return Vec::new();
        }
        let Some(snapshot) = active.snapshot.as_mut() else {
            return Vec::new();
        };

        let removal = match event {
            AcceptedEvent::LocalIntent(target) => {
                if snapshot.contains(&target) {
                    active.local_intents.insert(target, order);
                }
                None
            }
            AcceptedEvent::LocalIntentCancelled {
                target,
                intent_order,
            } => {
                if active.local_intents.get(&target) == Some(&intent_order) {
                    active.local_intents.remove(&target);
                }
                None
            }
            AcceptedEvent::GroupCreated { id, group } => {
                snapshot.groups.insert(id, group);
                None
            }
            AcceptedEvent::ChannelDeleted {
                id,
                kind: ChannelKind::GroupDm,
            } => {
                let display = snapshot.groups.remove(&id);
                let local = active.local_intents.remove(&Target::Group(id)).is_some();
                display
                    .filter(|_| self.options.groups && !local)
                    .map(Removal::Group)
            }
            AcceptedEvent::ChannelDeleted {
                kind: ChannelKind::Other,
                ..
            } => None,
            AcceptedEvent::GuildCreated { id, guild } => {
                snapshot.unavailable_guilds.remove(&id);
                snapshot.guilds.insert(id, guild);
                None
            }
            AcceptedEvent::GuildAvailability { id, unavailable } => {
                if unavailable {
                    snapshot.unavailable_guilds.insert(id);
                } else {
                    snapshot.unavailable_guilds.remove(&id);
                }
                None
            }
            AcceptedEvent::GuildDeleted { id, unavailable } => {
                if unavailable {
                    snapshot.unavailable_guilds.insert(id);
                    return Vec::new();
                }
                if snapshot.unavailable_guilds.contains(&id) {
                    return Vec::new();
                }
                let display = snapshot.guilds.remove(&id);
                let local = active.local_intents.remove(&Target::Guild(id)).is_some();
                display
                    .filter(|_| self.options.servers && !local)
                    .map(Removal::Guild)
            }
            AcceptedEvent::RelationshipChanged { id, kind } => {
                if snapshot.relationships.insert(id.clone(), kind) != Some(kind) {
                    active.local_intents.remove(&Target::Relationship(id));
                }
                None
            }
            AcceptedEvent::RelationshipRemoved { id, kind } => {
                if snapshot.relationships.get(&id) != Some(&kind) {
                    return Vec::new();
                }
                snapshot.relationships.remove(&id);
                let local = active
                    .local_intents
                    .remove(&Target::Relationship(id.clone()))
                    .is_some();
                if local {
                    return Vec::new();
                }
                match kind {
                    Relationship::Friend if self.options.friends => {
                        resolve_user(&id).map(|display| Removal::Friend(id, display))
                    }
                    Relationship::IncomingRequest if self.options.friend_request_cancels => {
                        resolve_user(&id).map(|display| Removal::Request(id, display))
                    }
                    _ => None,
                }
            }
        };
        removal.map_or_else(Vec::new, |removal| {
            removal.deliver(Timing::Live, self.options.notices)
        })
    }
}

impl<A, K> Active<A, K> {
    fn owns(&self, session: &Session) -> bool {
        Rc::ptr_eq(&self.session.0, &session.0)
    }

    fn accepts(&mut self, session: &Session, order: u64) -> bool {
        if !self.owns(session)
            || self
                .last_order
                .is_some_and(|last_order| order <= last_order)
        {
            return false;
        }
        self.last_order = Some(order);
        true
    }
}

impl<A, K: Ord> Snapshot<A, K> {
    fn contains(&self, target: &Target<K>) -> bool {
        match target {
            Target::Group(id) => self.groups.contains_key(id),
            Target::Guild(id) => {
                self.guilds.contains_key(id) || self.unavailable_guilds.contains(id)
            }
            Target::Relationship(id) => self
                .relationships
                .get(id)
                .is_some_and(|kind| kind.tracks_removal()),
        }
    }
}

#[cfg(test)]
mod tests;
