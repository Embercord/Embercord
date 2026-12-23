//! ServerInfo decisions from Vencord, copyright (c) 2023 Vendicated and contributors.
//! GPL-3.0-or-later. See docs/SERVER_INFO_CONTRACT.md for source pins and adapter boundaries.

use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MenuSurface {
    GuildContext,
    GuildHeader,
}

#[derive(Debug, Eq, PartialEq)]
pub struct MenuItem<G> {
    pub guild: G,
    pub id: &'static str,
    pub label: &'static str,
    pub show_info_icon: bool,
}

pub fn menu_item<G>(
    surface: MenuSurface,
    has_privacy_group: bool,
    context_guild: Option<G>,
) -> Option<MenuItem<G>> {
    if !has_privacy_group {
        return None;
    }
    Some(MenuItem {
        guild: context_guild?,
        id: "vc-server-info",
        label: "Server Info",
        show_info_icon: surface == MenuSurface::GuildHeader,
    })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RelationshipKind {
    Friends,
    Blocked,
    Ignored,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tab {
    Info,
    Relationships(RelationshipKind),
}

impl Tab {
    pub const ORDER: [Self; 4] = [
        Self::Info,
        Self::Relationships(RelationshipKind::Friends),
        Self::Relationships(RelationshipKind::Blocked),
        Self::Relationships(RelationshipKind::Ignored),
    ];

    fn title(self) -> &'static str {
        match self {
            Self::Info => "Server Info",
            Self::Relationships(RelationshipKind::Friends) => "Friends",
            Self::Relationships(RelationshipKind::Blocked) => "Blocked Users",
            Self::Relationships(RelationshipKind::Ignored) => "Ignored Users",
        }
    }
}

/// A projection of one available, owner-scoped store. A missing capability supplies no snapshot.
pub struct StoreSnapshot<G, T> {
    pub guild: G,
    pub revision: u64,
    pub data: T,
}

pub struct Guild<U, I> {
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<I>,
    pub banner: Option<I>,
    pub owner: U,
    pub created_at_ms: u64,
    pub joined_at_ms: Option<u64>,
    pub vanity_code: Option<String>,
    pub preferred_locale: Option<String>,
    pub verification_level: u8,
    pub boost_count: Option<u32>,
    pub boost_tier: Option<u8>,
    pub channel_count_with_null_category: Option<u32>,
    pub role_count_with_everyone: u32,
}

pub struct Owner<U, I> {
    pub user: U,
    pub guild_avatar: Option<I>,
    pub account_avatar: Option<I>,
}

impl<U, I> Owner<U, I> {
    pub fn avatar(&self) -> Option<&I> {
        self.guild_avatar.as_ref().or(self.account_avatar.as_ref())
    }
}

pub struct Relationships<U> {
    pub kind: RelationshipKind,
    pub related_ids: Vec<U>,
    pub guild_members: BTreeSet<U>,
    pub statuses: BTreeMap<U, String>,
}

/// Local intent corresponding to the source tab's `GUILD_MEMBERS_REQUEST`.
#[derive(Debug, Eq, PartialEq)]
pub struct MemberRequestIntent<G, U> {
    pub guild: G,
    pub kind: RelationshipKind,
    pub user_ids: Vec<U>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct RelationshipRow<U> {
    pub user: U,
    pub status: String,
}

#[derive(Debug, Eq, PartialEq)]
pub enum GuildMark<'a, I> {
    Icon(&'a I),
    Acronym(String),
}

pub struct Header<'a, I> {
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub mark: GuildMark<'a, I>,
}

pub struct Details<'a, U, I> {
    pub owner: Option<&'a Owner<U, I>>,
    pub created_at_ms: u64,
    pub joined_at_ms: Option<u64>,
    pub vanity_link_text: Option<String>,
    pub preferred_locale: Option<&'a str>,
    pub verification: &'static str,
    pub boost_count: u32,
    pub boost_tier: u8,
    pub channels: Option<i64>,
    pub roles: i64,
    pub banner: Option<&'a I>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageKind {
    GuildIcon,
    Banner,
    OwnerAvatar,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dimensions {
    WidthAndHeight { width: u16, height: u16 },
    WidthOnly { width: u16 },
}

pub struct ViewerItem<'a, I> {
    pub asset: &'a I,
    pub dimensions: Dimensions,
}

/// Stand-in for the shared native viewer. It consumes resolved image references.
pub trait ImageViewer<I> {
    fn open(&mut self, item: ViewerItem<'_, I>);
}

/// A context-menu selection is unique even when reopening the same guild.
#[derive(Clone)]
pub struct Selection<G> {
    guild: G,
    token: Rc<()>,
}

impl<G> Selection<G> {
    pub fn guild(&self) -> &G {
        &self.guild
    }
}

pub struct TabVisit<G> {
    selection: Selection<G>,
    token: Rc<()>,
}

struct Modal<G, U, I> {
    selection: Selection<G>,
    guild: Option<StoreSnapshot<G, Guild<U, I>>>,
    owner: Option<StoreSnapshot<G, Owner<U, I>>>,
    tab: Tab,
    visit_token: Rc<()>,
    counts: BTreeMap<RelationshipKind, usize>,
    requested_members: BTreeSet<RelationshipKind>,
    rows: Option<(u64, Vec<RelationshipRow<U>>)>,
}

pub struct ServerInfo<G, U, I> {
    modal: Option<Modal<G, U, I>>,
}

impl<G, U, I> Default for ServerInfo<G, U, I> {
    fn default() -> Self {
        Self { modal: None }
    }
}

impl<G: Clone + Eq, U: Clone + Ord, I> ServerInfo<G, U, I> {
    pub fn open(&mut self, context_guild: G) -> Selection<G> {
        let selection = Selection {
            guild: context_guild,
            token: Rc::new(()),
        };
        self.modal = Some(Modal {
            selection: selection.clone(),
            guild: None,
            owner: None,
            tab: Tab::Info,
            visit_token: Rc::new(()),
            counts: BTreeMap::new(),
            requested_members: BTreeSet::new(),
            rows: None,
        });
        selection
    }

    pub fn close(&mut self, selection: &Selection<G>) -> bool {
        if self
            .modal
            .as_ref()
            .is_some_and(|modal| modal.matches(selection))
        {
            self.modal = None;
            true
        } else {
            false
        }
    }

    pub fn accept_guild(
        &mut self,
        selection: &Selection<G>,
        snapshot: StoreSnapshot<G, Guild<U, I>>,
    ) -> bool {
        let Some(modal) = self.modal.as_mut().filter(|modal| modal.matches(selection)) else {
            return false;
        };
        if snapshot.guild != selection.guild
            || modal
                .guild
                .as_ref()
                .is_some_and(|old| old.revision >= snapshot.revision)
        {
            return false;
        }
        if modal
            .owner
            .as_ref()
            .is_some_and(|owner| owner.data.user != snapshot.data.owner)
        {
            modal.owner = None;
        }
        modal.guild = Some(snapshot);
        true
    }

    pub fn accept_owner(
        &mut self,
        visit: &TabVisit<G>,
        guild_revision: u64,
        snapshot: StoreSnapshot<G, Owner<U, I>>,
    ) -> bool {
        let Some(modal) = self
            .modal
            .as_mut()
            .filter(|modal| modal.matches_visit(visit))
        else {
            return false;
        };
        if modal.tab != Tab::Info
            || snapshot.guild != visit.selection.guild
            || !modal.guild.as_ref().is_some_and(|guild| {
                guild.revision == guild_revision && guild.data.owner == snapshot.data.user
            })
            || modal
                .owner
                .as_ref()
                .is_some_and(|old| old.revision >= snapshot.revision)
        {
            return false;
        }
        modal.owner = Some(snapshot);
        true
    }

    pub fn select_tab(&mut self, selection: &Selection<G>, tab: Tab) -> Option<TabVisit<G>> {
        let modal = self
            .modal
            .as_mut()
            .filter(|modal| modal.matches(selection))?;
        if modal.tab != tab {
            modal.tab = tab;
            modal.visit_token = Rc::new(());
            modal.rows = None;
        }
        Some(TabVisit {
            selection: selection.clone(),
            token: modal.visit_token.clone(),
        })
    }

    pub fn accept_relationships(
        &mut self,
        visit: &TabVisit<G>,
        snapshot: StoreSnapshot<G, Relationships<U>>,
    ) -> bool {
        self.accept_relationships_with_request(visit, snapshot, |_| {})
    }

    /// Record the first nonempty missing-member list for a tab type. Only the first
    /// valid snapshot in each visit can produce it, matching the source mount effect.
    pub fn accept_relationships_with_request(
        &mut self,
        visit: &TabVisit<G>,
        snapshot: StoreSnapshot<G, Relationships<U>>,
        record: impl FnOnce(MemberRequestIntent<G, U>),
    ) -> bool {
        let Some(modal) = self
            .modal
            .as_mut()
            .filter(|modal| modal.matches_visit(visit))
        else {
            return false;
        };
        let relationships = snapshot.data;
        if snapshot.guild != visit.selection.guild
            || modal.tab != Tab::Relationships(relationships.kind)
            || modal
                .rows
                .as_ref()
                .is_some_and(|(revision, _)| *revision >= snapshot.revision)
        {
            return false;
        }

        let capture_missing =
            modal.rows.is_none() && !modal.requested_members.contains(&relationships.kind);
        let mut missing = Vec::new();
        let rows: Vec<_> = relationships
            .related_ids
            .into_iter()
            .filter_map(|user| {
                if !relationships.guild_members.contains(&user) {
                    if capture_missing {
                        missing.push(user);
                    }
                    return None;
                }
                let status = relationships
                    .statuses
                    .get(&user)
                    .filter(|status| !status.is_empty())
                    .map_or_else(|| "offline".to_owned(), String::clone);
                Some(RelationshipRow { user, status })
            })
            .collect();
        modal.counts.insert(relationships.kind, rows.len());
        modal.rows = Some((snapshot.revision, rows));
        if !missing.is_empty() {
            modal.requested_members.insert(relationships.kind);
            record(MemberRequestIntent {
                guild: snapshot.guild,
                kind: relationships.kind,
                user_ids: missing,
            });
        }
        true
    }

    pub fn tab_label(&self, selection: &Selection<G>, tab: Tab) -> Option<String> {
        let modal = self
            .modal
            .as_ref()
            .filter(|modal| modal.matches(selection))?;
        if let Tab::Relationships(kind) = tab
            && let Some(count) = modal.counts.get(&kind)
        {
            return Some(format!("{} ({count})", tab.title()));
        }
        Some(tab.title().to_owned())
    }

    pub fn rows(&self, selection: &Selection<G>) -> Option<&[RelationshipRow<U>]> {
        self.modal
            .as_ref()
            .filter(|modal| modal.matches(selection))?
            .rows
            .as_ref()
            .map(|(_, rows)| rows.as_slice())
    }

    pub fn header(&self, selection: &Selection<G>) -> Option<Header<'_, I>> {
        let guild = &self
            .modal
            .as_ref()
            .filter(|modal| modal.matches(selection))?
            .guild
            .as_ref()?
            .data;
        Some(Header {
            name: &guild.name,
            description: text(&guild.description),
            mark: guild.icon.as_ref().map_or_else(
                || GuildMark::Acronym(guild_acronym(&guild.name)),
                GuildMark::Icon,
            ),
        })
    }

    pub fn details(&self, selection: &Selection<G>) -> Option<Details<'_, U, I>> {
        let modal = self
            .modal
            .as_ref()
            .filter(|modal| modal.matches(selection) && modal.tab == Tab::Info)?;
        let guild = &modal.guild.as_ref()?.data;
        Some(Details {
            owner: modal.owner.as_ref().map(|owner| &owner.data),
            created_at_ms: guild.created_at_ms,
            joined_at_ms: guild.joined_at_ms,
            vanity_link_text: text(&guild.vanity_code).map(|code| format!("discord.gg/{code}")),
            preferred_locale: text(&guild.preferred_locale),
            verification: ["None", "Low", "Medium", "High", "Highest"]
                .get(usize::from(guild.verification_level))
                .copied()
                .unwrap_or("?"),
            boost_count: guild.boost_count.unwrap_or_default(),
            boost_tier: guild.boost_tier.unwrap_or_default(),
            channels: guild
                .channel_count_with_null_category
                .map(|count| i64::from(count) - 1)
                .filter(|count| *count != 0),
            roles: i64::from(guild.role_count_with_everyone) - 1,
            banner: guild.banner.as_ref(),
        })
    }

    pub fn open_image(
        &self,
        selection: &Selection<G>,
        kind: ImageKind,
        viewer: &mut impl ImageViewer<I>,
    ) -> bool {
        let Some(modal) = self.modal.as_ref().filter(|modal| modal.matches(selection)) else {
            return false;
        };
        let Some(guild) = modal.guild.as_ref() else {
            return false;
        };
        let square = Dimensions::WidthAndHeight {
            width: 512,
            height: 512,
        };
        let (asset, dimensions) = match kind {
            ImageKind::GuildIcon => (guild.data.icon.as_ref(), square),
            ImageKind::Banner if modal.tab == Tab::Info => (
                guild.data.banner.as_ref(),
                Dimensions::WidthOnly { width: 1024 },
            ),
            ImageKind::OwnerAvatar if modal.tab == Tab::Info => (
                modal.owner.as_ref().and_then(|owner| owner.data.avatar()),
                square,
            ),
            _ => return false,
        };
        let Some(asset) = asset else {
            return false;
        };

        viewer.open(ViewerItem { asset, dimensions });
        true
    }
}

impl<G, U, I> Modal<G, U, I> {
    fn matches(&self, selection: &Selection<G>) -> bool {
        Rc::ptr_eq(&self.selection.token, &selection.token)
    }

    fn matches_visit(&self, visit: &TabVisit<G>) -> bool {
        self.matches(&visit.selection) && Rc::ptr_eq(&self.visit_token, &visit.token)
    }
}

fn text(field: &Option<String>) -> Option<&str> {
    field.as_deref().filter(|value| !value.is_empty())
}

fn guild_acronym(name: &str) -> String {
    let mut acronym = String::new();
    let mut in_word = false;
    for character in name.replace("'s ", " ").chars() {
        let word = character.is_ascii_alphanumeric() || character == '_';
        let space = matches!(character,
            '\u{0009}'..='\u{000d}' | ' ' | '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' |
            '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}');
        if (word && !in_word) || (!word && !space) {
            acronym.push(character);
        }
        in_word = word;
    }
    acronym
}

#[cfg(test)]
mod tests;
