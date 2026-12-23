use std::collections::BTreeMap;

use super::{Options, Relationship, Snapshot, Target};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisplayName {
    pub name: String,
    /// An owner-scoped presentation reference resolved by the adapter.
    pub icon: Option<String>,
}

impl DisplayName {
    /// Resolve a Group DM title from its pre-removal channel projection.
    /// Missing usernames occupy the same slots as JavaScript's array join.
    pub fn group(
        name: Option<String>,
        recipient_usernames: &[Option<String>],
        icon: Option<String>,
    ) -> Self {
        let name = name.filter(|name| !name.is_empty()).unwrap_or_else(|| {
            recipient_usernames
                .iter()
                .map(|username| username.as_deref().unwrap_or_default())
                .collect::<Vec<_>>()
                .join(", ")
        });
        Self { name, icon }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Delivery<K> {
    Notice {
        body: String,
        button: &'static str,
    },
    Notification {
        title: &'static str,
        body: String,
        icon: Option<String>,
        open_profile: Option<K>,
    },
}

pub(super) enum Timing {
    Live,
    Offline,
}

pub(super) enum Removal<K> {
    Group(DisplayName),
    Guild(DisplayName),
    Friend(K, DisplayName),
    Request(K, DisplayName),
}

impl<K> Removal<K> {
    pub(super) fn deliver(self, timing: Timing, notices: bool) -> Vec<Delivery<K>> {
        let mut deliveries = Vec::new();
        self.append(&mut deliveries, timing, notices);
        deliveries
    }

    fn append(self, deliveries: &mut Vec<Delivery<K>>, timing: Timing, notices: bool) {
        let (body, icon, open_profile) = match self {
            Self::Group(display) => {
                let body = match timing {
                    Timing::Live => format!("You were removed from the group {}.", display.name),
                    Timing::Offline => format!("You are no longer in the group {}.", display.name),
                };
                (body, display.icon, None)
            }
            Self::Guild(display) => {
                let body = match timing {
                    Timing::Live => format!("You were removed from the server {}.", display.name),
                    Timing::Offline => format!("You are no longer in the server {}.", display.name),
                };
                (body, display.icon, None)
            }
            Self::Friend(id, display) => {
                let body = match timing {
                    Timing::Live => format!("{} removed you as a friend.", display.name),
                    Timing::Offline => format!("You are no longer friends with {}.", display.name),
                };
                (body, display.icon, Some(id))
            }
            Self::Request(id, display) => {
                let body = match timing {
                    Timing::Live => {
                        format!("A friend request from {} has been removed.", display.name)
                    }
                    Timing::Offline => {
                        format!("Friend request from {} has been revoked.", display.name)
                    }
                };
                (body, display.icon, Some(id))
            }
        };
        if notices {
            deliveries.push(Delivery::Notice {
                body: body.clone(),
                button: "OK",
            });
        }
        deliveries.push(Delivery::Notification {
            title: "Relationship Notifier",
            body,
            icon,
            open_profile,
        });
    }
}

pub(super) fn offline<A, K: Clone + Ord>(
    previous: Snapshot<A, K>,
    current: &Snapshot<A, K>,
    local_intents: &BTreeMap<Target<K>, u64>,
    options: Options,
    mut resolve_user: impl FnMut(&K) -> Option<DisplayName>,
) -> Vec<Delivery<K>> {
    let mut deliveries = Vec::new();
    if options.groups {
        for (id, name) in previous.groups {
            if !current.groups.contains_key(&id) && !local_intents.contains_key(&Target::Group(id))
            {
                Removal::Group(name).append(&mut deliveries, Timing::Offline, options.notices);
            }
        }
    }
    if options.servers {
        for (id, name) in previous.guilds {
            if !current.guilds.contains_key(&id)
                && !current.unavailable_guilds.contains(&id)
                && !local_intents.contains_key(&Target::Guild(id))
            {
                Removal::Guild(name).append(&mut deliveries, Timing::Offline, options.notices);
            }
        }
    }
    if options.friends {
        for (id, kind) in &previous.relationships {
            if *kind == Relationship::Friend
                && current.relationships.get(id) != Some(&Relationship::Friend)
                && !local_intents.contains_key(&Target::Relationship(id.clone()))
                && let Some(display) = resolve_user(id)
            {
                Removal::Friend(id.clone(), display).append(
                    &mut deliveries,
                    Timing::Offline,
                    options.notices,
                );
            }
        }
    }
    if options.friend_request_cancels {
        for (id, kind) in previous.relationships {
            if kind == Relationship::IncomingRequest
                && !matches!(
                    current.relationships.get(&id),
                    Some(
                        Relationship::IncomingRequest
                            | Relationship::Friend
                            | Relationship::Blocked
                            | Relationship::OutgoingRequest
                    )
                )
                && !local_intents.contains_key(&Target::Relationship(id.clone()))
                && let Some(display) = resolve_user(&id)
            {
                Removal::Request(id, display).append(
                    &mut deliveries,
                    Timing::Offline,
                    options.notices,
                );
            }
        }
    }
    deliveries
}
