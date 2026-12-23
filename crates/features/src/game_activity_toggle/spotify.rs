use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountProvider {
    Spotify,
    Other,
}

/// Use unit keys in observed metadata. Real action keys only enter in an activation snapshot.
pub struct ConnectedAccount<K = ()> {
    pub provider: AccountProvider,
    pub key: K,
    pub revoked: bool,
    pub show_activity: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpotifyError {
    Cancelled,
    Unavailable,
    Rejected,
}

pub struct SpotifyMenu(Rc<()>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpotifyMenuView {
    pub menu_id: &'static str,
    pub checkbox_id: &'static str,
    pub label: &'static str,
    pub checked: bool,
}

pub(super) struct SpotifyPanel {
    available: Cell<bool>,
    checked: Cell<bool>,
    open: RefCell<Option<Weak<()>>>,
}

impl SpotifyPanel {
    pub(super) fn new(accounts: &[ConnectedAccount]) -> Self {
        let mut eligible = eligible_accounts(accounts);
        let first = eligible.next();
        Self {
            available: Cell::new(first.is_some() && eligible.next().is_none()),
            checked: Cell::new(first.is_some_and(|account| account.show_activity)),
            open: RefCell::default(),
        }
    }

    pub(super) fn observe(&self, accounts: &[ConnectedAccount]) -> bool {
        let available = unique_account(accounts).is_some();
        if !available {
            self.close();
        }
        self.available.replace(available) != available
    }

    pub(super) fn available(&self) -> bool {
        self.available.get()
    }

    pub(super) fn open(&self) -> Option<SpotifyMenu> {
        if !self.available() {
            return None;
        }
        let menu = Rc::new(());
        self.open.replace(Some(Rc::downgrade(&menu)));
        Some(SpotifyMenu(menu))
    }

    pub(super) fn view(&self, menu: &SpotifyMenu) -> Option<SpotifyMenuView> {
        self.is_open(menu).then(|| SpotifyMenuView {
            menu_id: "vc-gameActivityToggle-menu",
            checkbox_id: "vc-toggle-spotify",
            label: "Share Spotify Activity",
            checked: self.checked.get(),
        })
    }

    pub(super) fn dismiss(&self, menu: &SpotifyMenu) {
        if self.is_open(menu) {
            self.close();
        }
    }

    pub(super) fn close(&self) {
        self.open.take();
    }

    pub(super) fn activate<K>(
        &self,
        menu: &SpotifyMenu,
        accounts: &[ConnectedAccount<K>],
        dispatch: impl FnOnce(AccountProvider, &K, bool) -> Result<(), SpotifyError>,
    ) -> Result<(), SpotifyError> {
        if !self.is_open(menu) {
            return Err(SpotifyError::Cancelled);
        }
        let account = unique_account(accounts).ok_or(SpotifyError::Unavailable)?;
        let new_value = !self.checked.get();
        dispatch(account.provider, &account.key, new_value)?;
        self.checked.set(new_value);
        Ok(())
    }

    fn is_open(&self, menu: &SpotifyMenu) -> bool {
        self.open
            .borrow()
            .as_ref()
            .is_some_and(|open| open.ptr_eq(&Rc::downgrade(&menu.0)))
    }
}

fn eligible_accounts<K>(
    accounts: &[ConnectedAccount<K>],
) -> impl Iterator<Item = &ConnectedAccount<K>> {
    accounts
        .iter()
        .filter(|account| account.provider == AccountProvider::Spotify && !account.revoked)
}

fn unique_account<K>(accounts: &[ConnectedAccount<K>]) -> Option<&ConnectedAccount<K>> {
    let mut eligible = eligible_accounts(accounts);
    let account = eligible.next()?;
    eligible.next().is_none().then_some(account)
}
