//! Native capability for the host-owned `status.showCurrentGame` boolean.
//! Source semantics: Vencord's UserSettingsAPI and GameActivityToggle,
//! copyright (c) 2022–2023 Vendicated and contributors, GPL-3.0-or-later.

use std::{
    cell::Cell,
    rc::{Rc, Weak},
};

pub const SHOW_CURRENT_GAME: (&str, &str) = ("status", "showCurrentGame");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingUnavailable {
    Unavailable,
    NotFound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateError {
    Cancelled,
    Unavailable(SettingUnavailable),
    Rejected,
}

pub type Observation = Result<bool, SettingUnavailable>;
pub type UpdateResult = Result<(), UpdateError>;
pub type UpdateCompletion = Box<dyn FnOnce(UpdateResult)>;

/// The adapter binds this provider to a single host owner on the profile bar's event loop.
/// Callbacks and activation run on that loop with no provider lock held.
pub trait ShowCurrentGameProvider {
    /// Dropping the subscription releases its registration.
    type Subscription;

    /// Subscribe and take the current value in one operation. Changes after the snapshot arrive
    /// in order after this call returns. An error event permanently invalidates this binding.
    fn observe(
        &self,
        on_change: Rc<dyn Fn(Observation)>,
    ) -> Result<(bool, Self::Subscription), SettingUnavailable>;

    /// Apply this request once the provider can transform its current value on the owning loop.
    /// The provider may defer the entire request and may complete the write asynchronously.
    /// Resolve it with `apply` or `reject` on the same event loop.
    fn update(&self, request: ShowCurrentGameUpdate);
}

/// Own this for the lifetime of the mounted control. Drop it on invalidation or before changing owners.
pub struct ShowCurrentGame<P: ShowCurrentGameProvider> {
    // Release the registration before dropping the provider.
    _subscription: P::Subscription,
    provider: Rc<P>,
    active: Rc<Cell<bool>>,
}

impl<P: ShowCurrentGameProvider> ShowCurrentGame<P> {
    pub fn observe(
        provider: Rc<P>,
        on_change: impl Fn(Observation) + 'static,
    ) -> Result<(Self, bool), SettingUnavailable> {
        let active = Rc::new(Cell::new(true));
        let lifetime = Rc::downgrade(&active);
        let (current, subscription) = provider.observe(Rc::new(move |observation| {
            let Some(active) = lifetime.upgrade().filter(|active| active.get()) else {
                return;
            };
            if observation.is_err() {
                active.set(false);
            }
            on_change(observation);
        }))?;

        Ok((
            Self {
                _subscription: subscription,
                provider,
                active,
            },
            current,
        ))
    }

    pub fn toggle_action(&self) -> ShowCurrentGameAction<P> {
        ShowCurrentGameAction {
            provider: Rc::downgrade(&self.provider),
            lifetime: Rc::downgrade(&self.active),
        }
    }
}

impl<P: ShowCurrentGameProvider> Drop for ShowCurrentGame<P> {
    fn drop(&mut self) {
        self.active.set(false);
    }
}

/// A renderer can retain this action between redraws without retaining the binding or provider.
pub struct ShowCurrentGameAction<P> {
    provider: Weak<P>,
    lifetime: Weak<Cell<bool>>,
}

impl<P: ShowCurrentGameProvider> ShowCurrentGameAction<P> {
    /// A successful dispatch reports its outcome through the callback while the binding is active.
    pub fn activate(
        &self,
        on_complete: impl FnOnce(UpdateResult) + 'static,
    ) -> Result<(), UpdateError> {
        if !is_active(&self.lifetime) {
            return Err(UpdateError::Cancelled);
        }
        let provider = self.provider.upgrade().ok_or(UpdateError::Cancelled)?;
        provider.update(ShowCurrentGameUpdate {
            lifetime: self.lifetime.clone(),
            on_complete: Box::new(on_complete),
        });
        Ok(())
    }
}

#[must_use]
pub struct ShowCurrentGameUpdate {
    lifetime: Weak<Cell<bool>>,
    on_complete: UpdateCompletion,
}

impl ShowCurrentGameUpdate {
    /// Read `current` within the provider's serialized update operation and start the write
    /// immediately in `commit`. A stale request skips the write. Completion can arrive later,
    /// and is ignored if the control has unmounted or its observation has become unavailable.
    pub fn apply(self, current: bool, commit: impl FnOnce(bool, UpdateCompletion)) {
        if !is_active(&self.lifetime) {
            return;
        }
        commit(!current, Box::new(move |result| self.complete(result)));
    }

    /// Resolve a live request when the provider cannot start a write.
    pub fn reject(self, error: UpdateError) {
        self.complete(Err(error));
    }

    fn complete(self, result: UpdateResult) {
        if is_active(&self.lifetime) {
            (self.on_complete)(result);
        }
    }
}

fn is_active(lifetime: &Weak<Cell<bool>>) -> bool {
    lifetime.upgrade().is_some_and(|active| active.get())
}

#[cfg(test)]
pub(crate) mod tests;
