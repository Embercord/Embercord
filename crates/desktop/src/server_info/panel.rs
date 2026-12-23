//! Owned view state. The live reader copies one guild and the selected tab
//! under a single Store lease. No native reference survives the read.
use super::{
    people::{OwnerFacts, RelationshipFacts},
    *,
};
use embercord_features::server_info::GuildMark;
use std::num::NonZeroU64;

pub(super) const PAGE: usize = 8;

/// Keep the model and native projection on the same page if membership shrinks.
pub(super) fn visible_rows(first: usize, total: usize) -> std::ops::Range<usize> {
    let first = first.min(total.saturating_sub(1) / PAGE * PAGE);
    first..first.saturating_add(PAGE).min(total)
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Scope {
    pub account: NonZeroU64,
    pub window: u64,
    pub workspace: [u32; 2],
    pub guild: NonZeroU64,
}

pub(super) struct Snapshot {
    pub scope: Scope,
    pub guild: Guild<u64, String>,
    pub owner: Option<OwnerFacts>,
    pub relationships: Option<RelationshipFacts>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ActionKind {
    Tab(Tab),
    Image(ImageKind),
    Previous,
    Next,
    Profile(u64),
}

pub(super) struct PageRow {
    pub username: Option<String>,
    pub id: u64,
    pub name: String,
    pub avatar: Option<String>,
    pub status: String,
}

pub(super) struct Page {
    pub total: usize,
    pub first: usize,
    pub rows: Vec<PageRow>,
}

pub(super) struct Info {
    pub fields: [(&'static str, String); 9],
    pub banner: Option<String>,
    pub avatar: Option<String>,
    pub owner: Option<u64>,
}

pub(super) struct View {
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub acronym: String,
    pub selected: Tab,
    pub labels: [String; 4],
    pub info: Option<Info>,
    pub page: Option<Page>,
}

pub(super) struct Panel {
    pub scope: Scope,
    pub parent: Parent,
    pub tab: Tab,
    pub modal: ServerInfoModal,
    pub opened: Opened,
    pub viewer: DynamicImageModal,
    revision: u64,
    pub first: usize,
    rows: usize,
}

fn time(value: u64) -> String {
    i64::try_from(value).map_or_else(|_| "-".into(), crate::message_logger_ui::timestamp)
}

impl Panel {
    pub fn new(scope: Scope, id: u64) -> Option<Self> {
        let parent = Parent {
            window: scope.window,
            generation: id,
        };
        let mut modal = ServerInfoModal::default();
        let mut viewer = DynamicImageModal::default();
        let action = menu_action(MenuSurface::GuildContext, true, Some(scope.guild.get()))?;
        let opened = modal.activate(action, parent, &mut viewer)?.modal;
        Some(Self {
            scope,
            parent,
            tab: Tab::Info,
            modal,
            opened,
            viewer,
            first: 0,
            rows: 0,
            revision: 0,
        })
    }

    pub fn navigate(&mut self, action: ActionKind) -> bool {
        match action {
            ActionKind::Tab(tab) if self.tab != tab => {
                self.tab = tab;
                self.first = 0;
                self.rows = 0;
            }
            ActionKind::Previous if self.first > 0 => self.first = self.first.saturating_sub(PAGE),
            ActionKind::Next if self.first + PAGE < self.rows => self.first += PAGE,
            _ => return false,
        }
        true
    }

    pub fn update(&mut self, snapshot: Snapshot) -> Option<View> {
        if self.scope != snapshot.scope {
            return None;
        }
        self.revision = self.revision.checked_add(1)?;
        let revision = self.revision;
        let guild = self.scope.guild.get();
        if !self.modal.accept_guild(
            &self.opened,
            StoreSnapshot {
                guild,
                revision,
                data: snapshot.guild,
            },
        ) {
            return None;
        }
        let visit = self.modal.select_tab(&self.opened, self.tab)?;
        let mut owner_name = None;
        if let Some(owner) = snapshot.owner
            && self.modal.accept_owner(
                &visit,
                revision,
                StoreSnapshot {
                    guild,
                    revision,
                    data: owner.owner,
                },
            )
        {
            owner_name = Some(owner.display_name);
        }
        let selection = self.opened.selection();
        let page = if let Some(facts) = snapshot.relationships {
            if !self.modal.accept_relationships(
                &visit,
                StoreSnapshot {
                    guild,
                    revision,
                    data: facts.relationships,
                },
            ) {
                return None;
            }
            let rows = self.modal.model().rows(selection)?;
            self.rows = rows.len();
            let visible = visible_rows(self.first, self.rows);
            self.first = visible.start;
            Some(Page {
                total: rows.len(),
                first: self.first,
                rows: rows[visible]
                    .iter()
                    .map(|row| {
                        let user = facts.users.get(&row.user);
                        PageRow {
                            id: row.user,
                            username: user.and_then(|p| p.username.clone()),
                            name: user.map_or_else(
                                || "Loading...".to_owned(),
                                |p| p.display_name.clone(),
                            ),
                            status: row.status.clone(),
                            avatar: user.and_then(|p| p.avatar.clone()),
                        }
                    })
                    .collect(),
            })
        } else {
            None
        };
        let model = self.modal.model();
        let header = model.header(selection)?;
        let (icon, acronym) = match header.mark {
            GuildMark::Acronym(a) => (None, a),
            GuildMark::Icon(url) => (
                Some(url.clone()),
                header
                    .name
                    .split_whitespace()
                    .filter_map(|s| s.chars().next())
                    .take(4)
                    .collect(),
            ),
        };
        let info = model.details(selection).map(|details| {
            let owner = details.owner.filter(|_| owner_name.is_some());
            Info {
                banner: details.banner.map(String::from),
                avatar: owner.and_then(|o| o.avatar()).cloned(),
                owner: owner.map(|o| o.user),
                fields: [
                    (
                        "Server Owner",
                        owner_name.unwrap_or_else(|| "Loading...".into()),
                    ),
                    ("Created At", time(details.created_at_ms)),
                    (
                        "Joined At",
                        details.joined_at_ms.map_or_else(|| "-".into(), time),
                    ),
                    (
                        "Vanity Link",
                        details.vanity_link_text.unwrap_or_else(|| "-".into()),
                    ),
                    (
                        "Preferred Locale",
                        details.preferred_locale.unwrap_or("-").into(),
                    ),
                    ("Verification Level", details.verification.into()),
                    (
                        "Server Boosts",
                        format!("{} (Level {})", details.boost_count, details.boost_tier),
                    ),
                    (
                        "Channels",
                        details
                            .channels
                            .map_or_else(|| "?".into(), |n| n.to_string()),
                    ),
                    ("Roles", details.roles.to_string()),
                ],
            }
        });
        Some(View {
            name: header.name.to_string(),
            description: header.description.map(str::to_owned),
            icon,
            acronym,
            selected: self.tab,
            labels: Tab::ORDER.map(|t| model.tab_label(selection, t).unwrap_or_default()),
            info,
            page,
        })
    }
}

impl Drop for Panel {
    fn drop(&mut self) {
        self.modal.close(&self.opened, &mut self.viewer);
    }
}

pub(super) struct Member {
    pub username: Option<String>,
    pub name: String,
    pub guild: String,
    pub detail: String,
    pub avatar: Option<String>,
}
impl View {
    pub fn member(&self, id: u64) -> Option<Member> {
        if let Some(info) = &self.info
            && info.owner == Some(id)
        {
            return Some(Member {
                username: None,
                name: info.fields[0].1.clone(),
                guild: self.name.clone(),
                detail: "Server Owner".into(),
                avatar: info.avatar.clone(),
            });
        }
        let row = self.page.as_ref()?.rows.iter().find(|r| r.id == id)?;
        Some(Member {
            username: row.username.clone(),
            name: row.name.clone(),
            guild: self.name.clone(),
            detail: row.status.clone(),
            avatar: row.avatar.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::server_info::RelationshipKind;
    fn scope() -> Scope {
        Scope {
            window: 10,
            workspace: [1, 2],
            account: NonZeroU64::new(1).unwrap(),
            guild: NonZeroU64::new(9).unwrap(),
        }
    }
    fn data(scope: Scope, kind: Option<RelationshipKind>, total: u64) -> Snapshot {
        Snapshot {
            scope,
            guild: Guild {
                name: "Demo Server".into(),
                description: None,
                icon: None,
                banner: None,
                owner: 3,
                created_at_ms: 1_620_000_000_000,
                joined_at_ms: None,
                vanity_code: None,
                preferred_locale: Some("en".into()),
                verification_level: 4,
                boost_count: None,
                boost_tier: None,
                channel_count_with_null_category: Some(10),
                role_count_with_everyone: 4,
            },
            owner: Some(OwnerFacts {
                display_name: "Sample".into(),
                owner: Owner {
                    user: 3,
                    guild_avatar: Some("member".into()),
                    account_avatar: Some("user".into()),
                },
            }),
            relationships: kind.map(|kind| RelationshipFacts {
                relationships: Relationships {
                    kind,
                    related_ids: (1..=total).rev().collect(),
                    guild_members: (1..=total).collect(),
                    statuses: Default::default(),
                },
                users: Default::default(),
            }),
        }
    }
    #[test]
    fn pages_and_cards_keep_the_right_handle_for_matching_display_names() {
        let mut panel = Panel::new(scope(), 10).unwrap();
        let kind = RelationshipKind::Friends;
        assert!(panel.navigate(ActionKind::Tab(Tab::Relationships(kind))));
        let page = |total: u64| {
            let mut snapshot = data(scope(), Some(kind), total);
            let facts = snapshot.relationships.as_mut().unwrap();
            // The first related account is outside the guild, the last guild member
            // has no relationship. Neither is allowed to displace a displayed row.
            facts.relationships.related_ids.insert(0, 101);
            facts.relationships.guild_members.insert(102);
            for id in 1..=total {
                facts.users.insert(
                    id,
                    crate::server_info::people::UserFacts {
                        display_name: "Same Name".into(),
                        username: Some(format!("account{id}")),
                        avatar: Some(format!("picture{id}")),
                    },
                );
            }
            snapshot
        };
        let first = panel.update(page(10)).unwrap();
        assert_eq!(first.page.as_ref().unwrap().total, 10);
        assert!(first.member(101).is_none() && first.member(102).is_none());
        assert_eq!(
            first.member(10).unwrap().username.as_deref(),
            Some("account10")
        );
        assert!(panel.navigate(ActionKind::Next));
        let next = panel.update(page(10)).unwrap();
        let card = next.member(2).unwrap();
        assert_eq!(card.username.as_deref(), Some("account2"));
        assert_eq!(card.avatar.as_deref(), Some("picture2"));
        assert!(next.member(10).is_none());
        assert_eq!(visible_rows(PAGE, 10), 8..10);
        assert_eq!(visible_rows(PAGE, 7), 0..7);
        assert_eq!(visible_rows(PAGE, 0), 0..0);
        let shorter = panel.update(page(7)).unwrap();
        assert_eq!(shorter.page.unwrap().first, 0);
    }

    #[test]
    fn exact_scope_and_live_tab_counts_survive_viewer_return() {
        let mut panel = Panel::new(scope(), 10).unwrap();
        let other = Scope {
            window: 20,
            ..scope()
        };
        assert!(panel.update(data(other, None, 0)).is_none());
        let header = panel.update(data(scope(), None, 0)).unwrap();
        assert_eq!(header.member(3).unwrap().avatar.as_deref(), Some("member"));
        let info = header.info.unwrap();
        assert_eq!(info.fields[7].1, "9");
        assert_eq!(info.fields[8].1, "3");
        let preview = panel
            .modal
            .open_image(&panel.opened, ImageKind::OwnerAvatar, &mut panel.viewer)
            .unwrap();
        assert_eq!(
            panel.viewer.image_closed(&preview.ticket),
            Some(panel.parent)
        );
        let friends = RelationshipKind::Friends;
        assert!(panel.navigate(ActionKind::Tab(Tab::Relationships(friends))));
        let page = panel
            .update(data(scope(), Some(friends), 10))
            .unwrap()
            .page
            .unwrap();
        assert_eq!(page.rows[0].id, 10);
        assert!(panel.navigate(ActionKind::Next));
        let last = panel.update(data(scope(), Some(friends), 10)).unwrap();
        assert!(last.member(1).is_some());
        assert!(last.member(10).is_none());
        let empty = panel.update(data(scope(), Some(friends), 0)).unwrap();
        assert_eq!(empty.page.unwrap().first, 0);
        assert!(panel.navigate(ActionKind::Tab(Tab::Info)));
        assert_eq!(
            panel.update(data(scope(), None, 0)).unwrap().labels[1],
            "Friends (0)"
        );
    }
}
