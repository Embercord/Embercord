//! ServerListAPI contribution ordering from Vencord (2022 Vendicated and
//! contributors, GPL-3.0-or-later). Native rail bindings own widget and action lifetimes.

use std::{
    panic::catch_unwind,
    sync::{Mutex, PoisonError},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Position {
    Above,
    In,
}

pub(crate) type RenderItem<T> = fn() -> Option<T>;

struct Contribution<T> {
    id: &'static str,
    render: RenderItem<T>,
}

/// One ordered set of component identities per position. An identity names a
/// component, so repeated registration cannot replace its original factory.
/// Factories produce owned render items without accepting rail or action state.
pub(crate) struct Registry<T> {
    above: Mutex<Vec<Contribution<T>>>,
    in_list: Mutex<Vec<Contribution<T>>>,
}

impl<T> Registry<T> {
    pub(crate) const fn new() -> Self {
        Self {
            above: Mutex::new(Vec::new()),
            in_list: Mutex::new(Vec::new()),
        }
    }

    fn at(&self, position: Position) -> &Mutex<Vec<Contribution<T>>> {
        match position {
            Position::Above => &self.above,
            Position::In => &self.in_list,
        }
    }

    /// Returns true on insertion so the consumer can invalidate the rail.
    pub(crate) fn add(&self, position: Position, id: &'static str, render: RenderItem<T>) -> bool {
        let mut entries = self
            .at(position)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if entries.iter().any(|entry| entry.id == id) {
            return false;
        }
        entries.push(Contribution { id, render });
        true
    }

    /// Removes only the named component at this position.
    pub(crate) fn remove(&self, position: Position, id: &str) -> bool {
        let mut entries = self
            .at(position)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(index) = entries.iter().position(|entry| entry.id == id) else {
            return false;
        };
        entries.remove(index);
        true
    }

    /// Compose one stock rail segment. Above appends after stock top items
    /// and In prepends before the stock server list. Each factory runs outside
    /// the lock. Registration changes during rendering apply to the next pass.
    pub(crate) fn compose(&self, position: Position, mut stock: Vec<T>) -> Vec<T> {
        let snapshot: Vec<_> = self
            .at(position)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|entry| entry.render)
            .collect();
        let contributed = snapshot
            .into_iter()
            .filter_map(|render| catch_unwind(render).ok().flatten());

        match position {
            Position::Above => {
                stock.extend(contributed);
                stock
            }
            Position::In => contributed.chain(stock).collect(),
        }
    }
}

#[cfg(test)]
#[path = "server_list/tests.rs"]
mod tests;
