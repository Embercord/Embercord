use std::{cell::RefCell, collections::VecDeque};

use super::*;

type Observer = Rc<dyn Fn(Observation)>;
type ObserverSlot = RefCell<Option<Observer>>;

#[derive(Default)]
pub(crate) struct FakeProvider {
    current: Cell<bool>,
    read_error: Cell<Option<SettingUnavailable>>,
    observer: Rc<ObserverSlot>,
    unregisters: Rc<Cell<usize>>,
    pending_updates: RefCell<VecDeque<ShowCurrentGameUpdate>>,
    pub(crate) writes: RefCell<Vec<(bool, bool)>>,
    completions: RefCell<VecDeque<UpdateCompletion>>,
}

impl FakeProvider {
    pub(crate) fn notify(&self, observation: Observation) {
        let observer = self.observer.borrow().clone();
        if let Some(observer) = observer {
            observer(observation);
        }
    }

    pub(crate) fn set_externally(&self, current: bool) {
        self.current.set(current);
        self.notify(Ok(current));
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.pending_updates.borrow().len()
    }

    fn next_update(&self) -> ShowCurrentGameUpdate {
        self.pending_updates.borrow_mut().pop_front().unwrap()
    }

    pub(crate) fn apply_next(&self) {
        let current = self.current.get();
        self.next_update().apply(current, |replacement, complete| {
            self.writes.borrow_mut().push((current, replacement));
            self.current.set(replacement);
            self.completions.borrow_mut().push_back(complete);
        });
    }

    pub(crate) fn finish_next(&self, result: UpdateResult) {
        let completion = self.completions.borrow_mut().pop_front().unwrap();
        completion(result);
    }
}

impl ShowCurrentGameProvider for FakeProvider {
    type Subscription = FakeSubscription;

    fn observe(
        &self,
        on_change: Rc<dyn Fn(Observation)>,
    ) -> Result<(bool, Self::Subscription), SettingUnavailable> {
        if let Some(error) = self.read_error.get() {
            return Err(error);
        }
        assert!(self.observer.replace(Some(on_change)).is_none());
        Ok((
            self.current.get(),
            FakeSubscription {
                slot: Rc::downgrade(&self.observer),
                unregisters: self.unregisters.clone(),
            },
        ))
    }

    fn update(&self, request: ShowCurrentGameUpdate) {
        self.pending_updates.borrow_mut().push_back(request);
    }
}

pub(crate) struct FakeSubscription {
    slot: Weak<ObserverSlot>,
    unregisters: Rc<Cell<usize>>,
}

impl Drop for FakeSubscription {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.upgrade()
            && let Some(observer) = slot.take()
        {
            self.unregisters.set(self.unregisters.get() + 1);
            // Exercise a callback already in flight as teardown begins.
            observer(Ok(false));
        }
    }
}

#[test]
fn observer_gets_the_snapshot_and_ordered_host_changes() {
    let provider = Rc::new(FakeProvider::default());
    let redraws = Rc::new(RefCell::new(Vec::new()));
    let (_binding, initial) = ShowCurrentGame::observe(provider.clone(), {
        let redraws = redraws.clone();
        move |view| redraws.borrow_mut().push(view.unwrap())
    })
    .unwrap();

    assert!(!initial);

    provider.set_externally(true);
    provider.set_externally(false);
    assert_eq!(*redraws.borrow(), [true, false]);
    assert_eq!(provider.pending_count(), 0);
}

#[test]
fn stale_render_action_toggles_the_current_host_value_once() {
    let provider = Rc::new(FakeProvider::default());
    let redraws = Rc::new(Cell::new(0));
    let (binding, initial) = ShowCurrentGame::observe(provider.clone(), {
        let redraws = redraws.clone();
        move |_| redraws.set(redraws.get() + 1)
    })
    .unwrap();
    let action = binding.toggle_action();

    assert!(!initial);
    provider.set_externally(true);
    let completed = Rc::new(Cell::new(None));
    action
        .activate({
            let completed = completed.clone();
            move |result| completed.set(Some(result))
        })
        .unwrap();

    assert_eq!(provider.pending_count(), 1);
    assert!(provider.writes.borrow().is_empty());
    assert_eq!(redraws.get(), 1);
    provider.apply_next();
    assert_eq!(*provider.writes.borrow(), [(true, false)]);
    assert_eq!(completed.get(), None);
    assert_eq!(redraws.get(), 1);

    provider.finish_next(Ok(()));
    assert_eq!(completed.get(), Some(Ok(())));
    assert_eq!(redraws.get(), 1);
    provider.notify(Ok(provider.current.get()));
    assert_eq!(redraws.get(), 2);
}

#[test]
fn queued_activations_each_transform_the_value_at_their_own_write() {
    let provider = Rc::new(FakeProvider::default());
    let (binding, _) = ShowCurrentGame::observe(provider.clone(), |_| {}).unwrap();
    let action = binding.toggle_action();

    action.activate(|_| {}).unwrap();
    action.activate(|_| {}).unwrap();
    provider.set_externally(true);
    provider.apply_next();
    provider.apply_next();

    assert_eq!(*provider.writes.borrow(), [(true, false), (false, true)]);
    assert!(provider.current.get());
}

#[test]
fn missing_and_unavailable_settings_fail_before_an_action_exists() {
    for error in [
        SettingUnavailable::NotFound,
        SettingUnavailable::Unavailable,
    ] {
        let provider = Rc::new(FakeProvider::default());
        provider.read_error.set(Some(error));

        assert!(matches!(
            ShowCurrentGame::observe(provider.clone(), |_| panic!("unexpected redraw")),
            Err(actual) if actual == error
        ));
        assert!(provider.observer.borrow().is_none());
        assert_eq!(provider.pending_count(), 0);
    }
}

#[test]
fn cancelled_and_failed_live_requests_leave_the_observed_view_alone() {
    let provider = Rc::new(FakeProvider::default());
    let (binding, initial) =
        ShowCurrentGame::observe(provider.clone(), |_| panic!("unexpected redraw")).unwrap();
    let outcomes = Rc::new(RefCell::new(Vec::new()));

    let report = {
        let outcomes = outcomes.clone();
        move |result| outcomes.borrow_mut().push(result)
    };
    let action = binding.toggle_action();

    action.activate(report.clone()).unwrap();
    provider.next_update().reject(UpdateError::Cancelled);
    action.activate(report.clone()).unwrap();
    let unavailable = UpdateError::Unavailable(SettingUnavailable::Unavailable);
    provider.next_update().reject(unavailable);
    action.activate(report).unwrap();
    provider
        .next_update()
        .apply(provider.current.get(), |replacement, complete| {
            assert!(replacement);
            provider.completions.borrow_mut().push_back(complete);
        });
    provider.finish_next(Err(UpdateError::Rejected));

    assert_eq!(
        *outcomes.borrow(),
        [
            Err(UpdateError::Cancelled),
            Err(unavailable),
            Err(UpdateError::Rejected)
        ]
    );
    assert!(!initial);
    assert!(!provider.current.get());
    assert!(provider.writes.borrow().is_empty());
    assert_eq!(provider.pending_count(), 0);
}

#[test]
fn stopping_disposes_observation_and_fences_old_action_and_events() {
    let provider = Rc::new(FakeProvider::default());
    let (binding, _) =
        ShowCurrentGame::observe(provider.clone(), |_| panic!("stale redraw")).unwrap();
    let old_observer = provider.observer.borrow().clone().unwrap();
    let old_action = binding.toggle_action();

    old_action.activate(|_| panic!("stale completion")).unwrap();
    drop(binding);
    assert!(provider.observer.borrow().is_none());
    assert_eq!(provider.unregisters.get(), 1);

    // Remount using another synthetic provider. An old callback cannot target the new owner.
    let replacement = Rc::new(FakeProvider::default());
    replacement.current.set(true);
    let (_new_binding, new_view) =
        ShowCurrentGame::observe(replacement.clone(), |_| panic!("unexpected redraw")).unwrap();
    old_observer(Ok(true));
    assert_eq!(
        old_action.activate(|_| panic!("stale completion")),
        Err(UpdateError::Cancelled)
    );
    provider.apply_next();

    assert!(new_view);
    assert!(provider.writes.borrow().is_empty());
    assert!(replacement.writes.borrow().is_empty());
    assert_eq!(replacement.pending_count(), 0);
}

#[test]
fn losing_the_host_binding_fences_pending_completions_and_observations() {
    let provider = Rc::new(FakeProvider::default());
    let redraws = Rc::new(RefCell::new(Vec::new()));
    let (binding, _) = ShowCurrentGame::observe(provider.clone(), {
        let redraws = redraws.clone();
        move |view| redraws.borrow_mut().push(view)
    })
    .unwrap();

    let action = binding.toggle_action();
    action.activate(|_| panic!("stale completion")).unwrap();
    provider.apply_next();
    let error = SettingUnavailable::Unavailable;
    provider.notify(Err(error));
    provider.finish_next(Ok(()));
    provider.notify(Ok(true));

    assert_eq!(*redraws.borrow(), [Err(error)]);
    assert_eq!(
        action.activate(|_| panic!("stale completion")),
        Err(UpdateError::Cancelled)
    );
    drop(binding);
    assert_eq!(provider.unregisters.get(), 1);
}

#[test]
fn binding_keeps_provider_alive_through_subscription_teardown() {
    let provider = Rc::new(FakeProvider::default());
    let unregisters = provider.unregisters.clone();
    let (binding, _) = ShowCurrentGame::observe(provider, |_| panic!("stale redraw")).unwrap();

    drop(binding);

    assert_eq!(unregisters.get(), 1);
}
