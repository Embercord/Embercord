//! Project the active Workspace account into the updater's private local scope.

use serde::{Deserialize, Serialize};
use crate::{
    composer_draft::WorkspacePrepared, message_logger_logout, update_task::ActiveUpdateScope,
};
use embercord_core::{runtime_selection::RunningRelease, update_cooldown::AccountDirectories};
use std::{
    ffi::c_void,
    io,
    num::NonZeroU64,
    path::PathBuf,
    sync::{Mutex, OnceLock, PoisonError},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    pub(crate) workspace: WorkspacePrepared,
    pub(crate) logout: Option<message_logger_logout::Prepared>,
}

struct Installation {
    directories: AccountDirectories,
    release_root: PathBuf,
}

impl Installation {
    fn scope(&self, account: NonZeroU64) -> Option<ActiveUpdateScope> {
        ActiveUpdateScope::new(
            self.directories.directory_for(account),
            self.release_root.clone(),
        )
        .ok()
    }
}

static WORKSPACE: OnceLock<WorkspacePrepared> = OnceLock::new();
static INSTALLATION: OnceLock<Installation> = OnceLock::new();
static ACCOUNT: Mutex<Account> = Mutex::new(Account::new());

pub(crate) fn register_workspace(workspace: WorkspacePrepared) {
    let _ = WORKSPACE.set(workspace);
}

/// Existing initialization thread, after the launcher has settled startup. No account or native
/// UI reference is needed. The process's actual authenticated release determines the store root.
pub(crate) fn register_installation(release: &RunningRelease) -> io::Result<()> {
    if WORKSPACE.get().is_none() {
        return Ok(());
    }
    let directories = AccountDirectories::open(
        &embercord_core::data_directory()?,
        &release.root().canonicalize()?,
        || {
            let mut bytes = [0; 16];
            crate::notification_identity::random_bytes(&mut bytes)
                .map_err(|_| io::Error::other("private updater namespace unavailable"))?;
            Ok(bytes)
        },
    )?;
    let _ = INSTALLATION.set(Installation {
        directories,
        release_root: release.root().to_owned(),
    });
    crate::refresh::redraw();
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    workspace: [u32; 2],
    account: NonZeroU64,
}

struct Account {
    revision: u64,
    active: Option<Owner>,
    last_verified: Option<Owner>,
    retired: Option<Owner>,
}

#[derive(Clone, Copy)]
pub(crate) struct LogoutObservation {
    revision: u64,
    had_owner: bool,
}

impl Account {
    const fn new() -> Self {
        Self {
            revision: 0,
            active: None,
            last_verified: None,
            retired: None,
        }
    }

    fn observe(&mut self, revision: u64, next: Option<Owner>) -> bool {
        if self.revision != revision {
            return false;
        }
        let next = next.filter(|owner| Some(*owner) != self.retired);
        if next == self.active {
            return false;
        }
        let scope_changed =
            self.active.map(|owner| owner.account) != next.map(|owner| owner.account);
        if next.is_some() {
            self.retired = None;
            self.last_verified = next;
        }
        self.active = next;
        self.revision = self.revision.wrapping_add(1);
        scope_changed
    }

    fn before_logout(&self) -> LogoutObservation {
        LogoutObservation {
            revision: self.revision,
            had_owner: self.active.is_some(),
        }
    }

    fn sign_out(&mut self, prior: LogoutObservation, account: NonZeroU64) -> bool {
        // A first projection can race the native swap. Revoke that account too, while a
        // later account or same-account replacement must retain its own scope.
        let just_observed = !prior.had_owner
            && self.revision == prior.revision.wrapping_add(1)
            && self.active.is_some_and(|owner| owner.account == account);
        let just_lost = prior.had_owner
            && self.revision == prior.revision.wrapping_add(1)
            && self.active.is_none()
            && self
                .last_verified
                .is_some_and(|owner| owner.account == account);
        if (self.revision != prior.revision && !just_observed && !just_lost)
            || self.active.is_some_and(|owner| owner.account != account)
        {
            return false;
        }
        if self
            .last_verified
            .is_some_and(|owner| owner.account == account)
        {
            self.retired = self.last_verified;
        }
        self.revision = self.revision.wrapping_add(1);
        self.active.take().is_some()
    }
}

/// Re-read the current native account before scheduling or acting on a displayed offer. The
/// normal Workspace callback can revoke an unavailable owner. A detached Settings window can
/// publish an account only if its Window resolves to the actual active Workspace.
/// # Safety
/// The UI owner lends the current Window and App without any entity-map or Store borrow.
pub(crate) unsafe fn observe(window: *mut c_void, app: *mut c_void, workspace_render: bool) {
    let (Some(installation), Some(reader)) = (INSTALLATION.get(), WORKSPACE.get()) else {
        return;
    };
    let revision = ACCOUNT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .revision;
    // SAFETY: the existing owner traversal verifies the Workspace for these live UI borrows.
    // The Store and native Context are both released before scope publication or redraw.
    let observation = unsafe {
        crate::workspace_route::with_account_workspace(window, app, |workspace, context| {
            let account = reader.with_store(context, |arc| {
                crate::message_click_runtime::official_account(arc)
            })??;
            Some(account.map(|account| Owner { workspace, account }))
        })
    };
    if observation.is_none() && !workspace_render {
        return;
    }
    let mut account = ACCOUNT.lock().unwrap_or_else(PoisonError::into_inner);
    if account.observe(revision, observation.flatten()) {
        let scope = account
            .active
            .and_then(|owner| installation.scope(owner.account));
        // Serialize with native logout until the prior scope's tasks and offers are invalidated.
        crate::update_ui::set_active_update_scope(scope);
    }
}

/// Snapshot before the stock logout transition. A delayed result must not revoke a replacement
/// Workspace or let an observation taken before logout publish afterward.
pub(crate) fn before_logout() -> Option<LogoutObservation> {
    INSTALLATION.get()?;
    Some(
        ACCOUNT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .before_logout(),
    )
}

pub(crate) fn signed_out(prior: LogoutObservation, id: NonZeroU64) {
    let mut account = ACCOUNT.lock().unwrap_or_else(PoisonError::into_inner);
    if account.sign_out(prior, id) {
        crate::update_ui::set_active_update_scope(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(workspace: u32, account: u64) -> Owner {
        Owner {
            workspace: [workspace, 0],
            account: NonZeroU64::new(account).unwrap(),
        }
    }

    #[test]
    fn missing_account_never_admits_a_scope_and_switch_requires_a_fresh_projection() {
        let mut state = Account::new();
        assert!(!state.observe(0, None));
        let first = owner(1, 100);
        let second = owner(2, 200);
        assert!(state.observe(0, Some(first)));
        let first_revision = state.revision;
        let first_logout = state.before_logout();
        assert!(!state.observe(first_revision, Some(first)));
        assert!(state.observe(first_revision, Some(second)));
        assert!(!state.sign_out(first_logout, first.account));
        assert!(!state.observe(first_revision, Some(first)));
        assert!(state.active == Some(second));
        assert!(state.observe(state.revision, None));
        assert!(state.active.is_none());
    }

    #[test]
    fn logout_rejects_stale_workspace_and_allows_the_same_account_to_sign_in_again() {
        let mut state = Account::new();
        let signed_in = owner(3, 100);
        assert!(state.observe(0, Some(signed_in)));
        let revision = state.revision;
        let logout = state.before_logout();
        assert!(state.sign_out(logout, signed_in.account));
        assert!(!state.observe(revision, Some(signed_in)));
        assert!(!state.observe(state.revision, Some(signed_in)));
        assert!(state.active.is_none());
        let new_workspace = owner(4, 100);
        assert!(state.observe(state.revision, Some(new_workspace)));
        assert!(!state.sign_out(logout, signed_in.account));
        assert!(state.active == Some(new_workspace));
    }

    #[test]
    fn first_account_observation_racing_logout_is_revoked() {
        let mut state = Account::new();
        let logout = state.before_logout();
        let prior = owner(5, 100);
        assert!(state.observe(0, Some(prior)));
        assert!(state.sign_out(logout, prior.account));
        assert!(!state.observe(state.revision, Some(prior)));
        assert!(state.active.is_none());
    }

    #[test]
    fn account_loss_racing_logout_still_retires_the_previous_workspace() {
        let mut state = Account::new();
        let prior = owner(5, 100);
        assert!(state.observe(0, Some(prior)));
        let logout = state.before_logout();
        assert!(state.observe(state.revision, None));
        assert!(!state.sign_out(logout, prior.account));
        assert!(!state.observe(state.revision, Some(prior)));
        assert!(state.observe(state.revision, Some(owner(6, 100))));
    }
}
