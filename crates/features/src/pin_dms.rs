//! PinDMs category and ordering behavior from Vencord, copyright (c) 2024
//! Vendicated and contributors, GPL-3.0-or-later.
//! The caller owns authenticated session events, private storage and native rows.

use std::{
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    rc::Rc,
};

mod layout;
pub use layout::{CategoryRows, Layout, UncategorizedRows};
pub mod settings;

pub const DEFAULT_COLOR: u32 = 10_070_709;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PinOrder {
    #[default]
    LastMessage,
    Custom,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Options {
    pub pin_order: PinOrder,
    pub can_collapse_dm_section: bool,
    pub dm_section_collapsed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Up,
    Down,
}

/// Opaque IDs and display values belong to the account that owns this category.
#[derive(Clone, Eq, PartialEq)]
pub struct Category {
    pub id: String,
    pub name: String,
    pub color: u32,
    pub channels: Vec<String>,
    pub collapsed: bool,
}

pub type SavedCategories<A> = BTreeMap<A, Vec<Category>>;

/// A fresh session for each account transition, including a return to the same account.
#[derive(Clone)]
pub struct Session(Rc<()>);

struct Active<A> {
    account: A,
    session: Session,
}

impl<A> Active<A> {
    fn owns(&self, session: &Session) -> bool {
        Rc::ptr_eq(&self.session.0, &session.0)
    }
}

pub struct PinDms<A> {
    saved: SavedCategories<A>,
    active: Option<Active<A>>,
}

impl<A: Clone + Ord> PinDms<A> {
    pub fn new(saved: SavedCategories<A>) -> Self {
        Self {
            saved: saved
                .into_iter()
                .map(|(account, categories)| (account, normalize(categories)))
                .collect(),
            active: None,
        }
    }

    /// Keep the current session on a verified reconnect. Clear it on logout, disable, or
    /// unknown owner. To begin a new login to the same account, first clear the old session.
    pub fn bind_account(&mut self, account: Option<A>) -> Option<Session> {
        let Some(account) = account else {
            self.active = None;
            return None;
        };
        if let Some(active) = &self.active
            && active.account == account
        {
            return Some(active.session.clone());
        }
        let session = Session(Rc::new(()));
        self.saved.entry(account.clone()).or_default();
        self.active = Some(Active {
            account,
            session: session.clone(),
        });
        Some(session)
    }

    /// Intended for the caller's private local settings.
    pub fn saved_categories(&self) -> &SavedCategories<A> {
        &self.saved
    }

    pub fn categories(&self, session: &Session) -> Option<&[Category]> {
        let active = self.active.as_ref().filter(|active| active.owns(session))?;
        self.saved.get(&active.account).map(Vec::as_slice)
    }

    pub fn next_category_name(&self, session: &Session) -> Option<String> {
        Some(format!(
            "Pin Category {}",
            self.categories(session)?.len() + 1
        ))
    }

    /// Commit the modal in one edit. An already pinned channel may have won a competing action.
    pub fn create_category(
        &mut self,
        session: &Session,
        id: String,
        name: String,
        color: u32,
        initial_channel: String,
    ) -> bool {
        let Some(categories) = self.categories_mut(session) else {
            return false;
        };
        if id.is_empty()
            || initial_channel.is_empty()
            || !valid_header(&name, color)
            || categories.iter().any(|category| category.id == id)
            || membership(categories, &initial_channel).is_some()
        {
            return false;
        }
        categories.push(Category {
            id,
            name,
            color,
            channels: vec![initial_channel],
            collapsed: false,
        });
        true
    }

    pub fn edit_category(&mut self, session: &Session, id: &str, name: String, color: u32) -> bool {
        let Some(category) = self.category_mut(session, id) else {
            return false;
        };
        if !valid_header(&name, color) || (category.name == name && category.color == color) {
            return false;
        }
        category.name = name;
        category.color = color;
        true
    }

    pub fn set_collapsed(&mut self, session: &Session, id: &str, collapsed: bool) -> bool {
        let Some(category) = self.category_mut(session, id) else {
            return false;
        };
        if category.collapsed == collapsed {
            return false;
        }
        category.collapsed = collapsed;
        true
    }

    pub fn remove_category(&mut self, session: &Session, id: &str) -> bool {
        let Some(categories) = self.categories_mut(session) else {
            return false;
        };
        let Some(index) = category_index(categories, id) else {
            return false;
        };
        categories.remove(index);
        true
    }

    pub fn pin(&mut self, session: &Session, category: &str, channel: String) -> bool {
        let Some(categories) = self.categories_mut(session) else {
            return false;
        };
        let Some(target) = category_index(categories, category) else {
            return false;
        };
        if channel.is_empty() || membership(categories, &channel).is_some() {
            return false;
        }
        categories[target].channels.push(channel);
        true
    }

    pub fn unpin(&mut self, session: &Session, channel: &str) -> bool {
        let Some(categories) = self.categories_mut(session) else {
            return false;
        };
        let Some((category, member)) = membership(categories, channel) else {
            return false;
        };
        categories[category].channels.remove(member);
        true
    }

    pub fn can_move_category(&self, session: &Session, id: &str, direction: Direction) -> bool {
        self.categories(session)
            .and_then(|categories| category_move(categories, id, direction))
            .is_some()
    }

    pub fn move_category(&mut self, session: &Session, id: &str, direction: Direction) -> bool {
        let Some(categories) = self.categories_mut(session) else {
            return false;
        };
        let Some((from, to)) = category_move(categories, id, direction) else {
            return false;
        };
        categories.swap(from, to);
        true
    }

    pub fn can_move_channel(
        &self,
        session: &Session,
        channel: &str,
        order: PinOrder,
        direction: Direction,
    ) -> bool {
        self.categories(session)
            .and_then(|categories| channel_move(categories, channel, order, direction))
            .is_some()
    }

    pub fn move_channel(
        &mut self,
        session: &Session,
        channel: &str,
        order: PinOrder,
        direction: Direction,
    ) -> bool {
        let Some(categories) = self.categories_mut(session) else {
            return false;
        };
        let Some((category, from, to)) = channel_move(categories, channel, order, direction) else {
            return false;
        };
        categories[category].channels.swap(from, to);
        true
    }

    fn categories_mut(&mut self, session: &Session) -> Option<&mut Vec<Category>> {
        let active = self.active.as_ref().filter(|active| active.owns(session))?;
        self.saved.get_mut(&active.account)
    }

    fn category_mut(&mut self, session: &Session, id: &str) -> Option<&mut Category> {
        self.categories_mut(session)?
            .iter_mut()
            .find(|category| category.id == id)
    }
}

fn valid_header(name: &str, color: u32) -> bool {
    !name.is_empty() && color <= 0xff_ffff
}

fn category_index(categories: &[Category], id: &str) -> Option<usize> {
    categories.iter().position(|category| category.id == id)
}

fn membership(categories: &[Category], channel: &str) -> Option<(usize, usize)> {
    categories.iter().enumerate().find_map(|(index, category)| {
        category
            .channels
            .iter()
            .position(|member| member == channel)
            .map(|member| (index, member))
    })
}

fn adjacent(index: usize, len: usize, direction: Direction) -> Option<usize> {
    let next = match direction {
        Direction::Up => index.checked_sub(1)?,
        Direction::Down => index.checked_add(1)?,
    };
    (next < len).then_some(next)
}

fn category_move(
    categories: &[Category],
    id: &str,
    direction: Direction,
) -> Option<(usize, usize)> {
    let from = category_index(categories, id)?;
    let to = adjacent(from, categories.len(), direction)?;
    Some((from, to))
}

fn channel_move(
    categories: &[Category],
    channel: &str,
    order: PinOrder,
    direction: Direction,
) -> Option<(usize, usize, usize)> {
    if order != PinOrder::Custom {
        return None;
    }
    let (category, from) = membership(categories, channel)?;
    let to = adjacent(from, categories[category].channels.len(), direction)?;
    Some((category, from, to))
}

fn normalize(categories: Vec<Category>) -> Vec<Category> {
    let mut normalized: Vec<Category> = Vec::new();
    let mut category_indices: HashMap<String, usize> = HashMap::new();
    let mut pinned = HashSet::new();
    for mut category in categories {
        if category.id.is_empty() {
            continue;
        }
        // Keep the first assignment of each channel, including closed DMs. Merge duplicate
        // category IDs into the first category with that ID and retain its header and position.
        category
            .channels
            .retain(|channel| !channel.is_empty() && pinned.insert(channel.clone()));
        match category_indices.entry(category.id.clone()) {
            Entry::Occupied(index) => normalized[*index.get()].channels.extend(category.channels),
            Entry::Vacant(slot) => {
                slot.insert(normalized.len());
                normalized.push(category);
            }
        }
    }
    normalized
}

#[cfg(test)]
mod tests;
