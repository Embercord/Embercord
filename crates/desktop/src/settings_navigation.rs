//! Virtual settings pages independent of the host's native page enum.
//! The native adapter must supply an owned entity key retaining its map/generation lifetime;
//! a recycled Self pointer alone is not an owner. This module never writes native state.
use crate::sidebar::{Position, Tab};
use std::borrow::Borrow;

const MAX_OWNERS: usize = 16;
pub(crate) const INSERTED_ROWS: usize = Tab::ALL.len() + 2;
struct Entry<K> {
    owner: K,
    native_page: u8,
    tab: Tab,
    reset_pending: bool,
}
pub(crate) struct Routes<K> {
    entries: Vec<Entry<K>>,
}
impl<K> Default for Routes<K> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}
impl<K: Eq> Routes<K> {
    /// Activate/switch a virtual page while leaving the host's page byte unchanged.
    /// An existing owned key stays retained; a temporary equivalent key is dropped normally.
    pub fn select(&mut self, owner: K, native_page: u8, tab: Tab) -> bool {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.owner == owner) {
            entry.reset_pending |= entry.native_page != native_page || entry.tab != tab;
            entry.native_page = native_page;
            entry.tab = tab;
            return true;
        }
        if self.entries.len() >= MAX_OWNERS {
            return false;
        }
        self.entries.push(Entry {
            owner,
            native_page,
            tab,
            reset_pending: true,
        });
        true
    }
    /// A delayed redraw carries a cached page number. Only a fresh render can
    /// observe navigation, so a mismatch here must leave newer routes intact.
    pub fn matches_selection<Q: Eq + ?Sized>(&self, owner: &Q, page: u8, tab: Tab) -> bool
    where
        K: Borrow<Q>,
    {
        self.entries.iter().any(|entry| {
            entry.owner.borrow() == owner && entry.native_page == page && entry.tab == tab
        })
    }

    /// Observe the real page on each render. A change outside the setter invalidates our route.
    pub fn selected<Q: Eq + ?Sized>(&mut self, owner: &Q, observed_native_page: u8) -> Option<Tab>
    where
        K: Borrow<Q>,
    {
        let at = self
            .entries
            .iter()
            .position(|e| e.owner.borrow() == owner)?;
        if self.entries[at].native_page != observed_native_page {
            self.entries.remove(at);
            return None;
        }
        Some(self.entries[at].tab)
    }
    /// Consumed by a validated matching Scroller, once per virtual page transition.
    pub fn take_scroll_reset<Q: Eq + ?Sized>(
        &mut self,
        owner: &Q,
        native_page: u8,
        tab: Tab,
    ) -> bool
    where
        K: Borrow<Q>,
    {
        if self.selected(owner, native_page) != Some(tab) {
            return false;
        }
        self.entries
            .iter_mut()
            .find(|e| e.owner.borrow() == owner)
            .is_some_and(|entry| std::mem::take(&mut entry.reset_pending))
    }
    /// Call on every native navigation attempt, even if it selects the same underlying page.
    /// Also used when the retained settings entity closes or its weak handle expires.
    pub fn native_navigation<Q: Eq + ?Sized>(&mut self, owner: &Q)
    where
        K: Borrow<Q>,
    {
        self.entries.retain(|entry| entry.owner.borrow() != owner);
    }
    pub fn retain_live(&mut self, mut live: impl FnMut(&K) -> bool) {
        self.entries.retain(|entry| live(&entry.owner));
    }
}

/// Official insertion adds a header, six tabs and a divider. It removes no native row.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Insertion {
    at: usize,
    native_len: usize,
}
/// Locate the section among visible native group headers. Filtering may omit groups,
/// A visible developer group and the final utility footer can both use group5.
pub(crate) fn insertion_at(
    headers: &[(usize, usize)],
    position: Position,
    native_len: usize,
) -> Option<usize> {
    if headers
        .iter()
        .any(|&(row, group)| row >= native_len || group >= 6)
        || !headers.windows(2).all(|pair| {
            pair[0].0 < pair[1].0 && (pair[0].1 < pair[1].1 || pair[0].1 == 5 && pair[1].1 == 5)
        })
        || headers.iter().filter(|&&(_, group)| group == 5).count() > 2
    {
        return None;
    }
    let group = |id| headers.iter().position(|&(_, group)| group == id);
    let after = |index: usize| headers.get(index + 1).map_or(native_len, |&(row, _)| row);
    match position {
        Position::Top => Some(0),
        Position::Bottom => headers
            .iter()
            .rfind(|&&(_, group)| group == 5)
            .map(|&(row, _)| row),
        Position::AboveNitro => group(1).map(|index| headers[index].0),
        Position::BelowNitro => group(1).map(after),
        Position::AboveActivity => group(3).map(|index| headers[index].0),
        Position::BelowActivity => group(3).map(after),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Row {
    Native(usize),
    Header,
    Virtual(Tab),
    Divider,
}
impl Insertion {
    pub fn new(at: usize, native_len: usize) -> Option<Self> {
        (at <= native_len && native_len.checked_add(INSERTED_ROWS)? <= 256)
            .then_some(Self { at, native_len })
    }
    pub fn native_row(self, index: usize) -> Option<usize> {
        (index < self.native_len)
            .then_some(index + if index >= self.at { INSERTED_ROWS } else { 0 })
    }
    pub fn virtual_row(self, tab: Tab) -> usize {
        self.at + 1 + tab as usize
    }
    /// Map selection only; a virtual page never changes the native page discriminator.
    pub fn selected_row(self, native: Option<usize>, tab: Option<Tab>) -> Option<usize> {
        match tab {
            Some(tab) => Some(self.virtual_row(tab)),
            None => self.native_row(native?),
        }
    }
    /// Inverse mapping for keyboard/scroll consumers. Structural rows are not routes.
    pub fn row(self, index: usize) -> Option<Row> {
        if index >= self.native_len + INSERTED_ROWS {
            return None;
        }
        if index < self.at {
            Some(Row::Native(index))
        } else if index == self.at {
            Some(Row::Header)
        } else if index < self.at + 1 + Tab::ALL.len() {
            Some(Row::Virtual(Tab::ALL[index - self.at - 1]))
        } else if index == self.at + INSERTED_ROWS - 1 {
            Some(Row::Divider)
        } else {
            Some(Row::Native(index - INSERTED_ROWS))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn virtual_routes_preserve_native_pages_and_entity_lifetimes() {
        // Distinct full entity generations must remain separate, even at the same native page.
        let mut routes = Routes::default();
        let first = (17u64, 1u32);
        let second = (17u64, 2u32);
        assert!(routes.select(first, 24, Tab::Plugins));
        assert!(routes.select(second, 24, Tab::Themes));
        assert!(!routes.matches_selection(&first, 23, Tab::Updater));
        assert!(routes.matches_selection(&first, 24, Tab::Plugins));
        assert_eq!(routes.selected(&first, 24), Some(Tab::Plugins));
        assert!(!routes.take_scroll_reset(&first, 24, Tab::Main));
        assert!(routes.take_scroll_reset(&first, 24, Tab::Plugins));
        assert!(!routes.take_scroll_reset(&first, 24, Tab::Plugins));
        assert!(routes.select(first, 24, Tab::Plugins)); // Query/redraw or same-page click does not rearm.
        assert!(!routes.take_scroll_reset(&first, 24, Tab::Plugins));
        assert!(routes.select(first, 24, Tab::Main));
        assert!(routes.take_scroll_reset(&first, 24, Tab::Main));
        assert_eq!(routes.selected(&second, 24), Some(Tab::Themes));
        routes.native_navigation(&first); // Native Phoenix selected, including the same page24.
        assert_eq!(routes.selected(&first, 24), None);
        assert_eq!(routes.selected(&second, 25), None); // Unobserved navigation also revokes.
        assert!(routes.select(first, 1, Tab::Main));
        routes.retain_live(|_| false);
        assert_eq!(routes.selected(&first, 1), None);
        for at in [0, 3, 10] {
            let insertion = Insertion::new(at, 10).unwrap();
            let mapped = (0..10)
                .map(|row| insertion.native_row(row).unwrap())
                .collect::<Vec<_>>();
            assert!(mapped.windows(2).all(|pair| pair[0] < pair[1]));
            assert_eq!(mapped.len(), 10);
            for tab in Tab::ALL {
                assert!(!mapped.contains(&insertion.virtual_row(tab)));
            }
            assert_eq!(insertion.native_row(10), None);
            for native in 0..10 {
                let selected = insertion.selected_row(Some(native), None).unwrap();
                assert_eq!(insertion.row(selected), Some(Row::Native(native)));
            }
            for tab in Tab::ALL {
                let selected = insertion.selected_row(None, Some(tab)).unwrap();
                assert_eq!(insertion.row(selected), Some(Row::Virtual(tab)));
            }
            assert_eq!(insertion.row(at), Some(Row::Header));
            assert_eq!(insertion.row(at + INSERTED_ROWS - 1), Some(Row::Divider));
            assert_eq!(insertion.row(10 + INSERTED_ROWS), None);
            assert_eq!(insertion.selected_row(None, None), None);
        }
        let headers = [(0, 0), (3, 1), (6, 3), (9, 5)];
        for (position, expected) in [
            (Position::Top, 0),
            (Position::AboveNitro, 3),
            (Position::BelowNitro, 6),
            (Position::AboveActivity, 6),
            (Position::BelowActivity, 9),
            (Position::Bottom, 9),
        ] {
            assert_eq!(insertion_at(&headers, position, 10), Some(expected));
        }
        assert_eq!(insertion_at(&[(0, 0), (3, 0)], Position::Top, 10), None);
        assert_eq!(insertion_at(&[(10, 5)], Position::Bottom, 10), None);
        let developer_and_footer = [(0, 0), (3, 1), (6, 3), (9, 5), (12, 5)];
        assert_eq!(
            insertion_at(&developer_and_footer, Position::Bottom, 16),
            Some(12)
        );
        assert_eq!(
            insertion_at(&developer_and_footer, Position::BelowActivity, 16),
            Some(9)
        );
    }
}
