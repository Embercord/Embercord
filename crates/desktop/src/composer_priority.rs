//! Conservative source priority history. All values are compare-only identity scalars;
//! no native reference, pointer to dereference, or strong/weak Entity lease is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Identity {
    pub generation: [u32; 2],
    pub owner: u64,
    pub kind: [u64; 2],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Scope {
    pub window: usize,
    pub window_key: u64,
    pub app: usize,
    pub workspace: [u32; 2],
    pub channel: u64,
    pub main: Identity,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Membership {
    MainOnly,
    ExactPair(Identity),
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Frame {
    pub epoch: u64,
    pub scope: Scope,
    pub membership: Membership,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Winner {
    Main,
    Inline,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Listener {
    pub identity: Identity,
    pub winner: Winner,
}
/// One supported logical provider. Local subscription order survives whole-group priority bumps.
#[derive(Clone, Copy)]
struct MainGroup {
    local: [Option<Listener>; 2],
    dispatch: [Option<Listener>; 2],
}
impl MainGroup {
    const EMPTY: Self = Self {
        local: [None; 2],
        dispatch: [None; 2],
    };
    fn subscribe(&mut self, listener: Listener) -> bool {
        if self
            .local
            .iter()
            .flatten()
            .any(|old| old.identity == listener.identity)
        {
            return false;
        }
        let Some(local) = self.local.iter_mut().find(|slot| slot.is_none()) else {
            return false;
        };
        let Some(dispatch) = self.dispatch.iter_mut().find(|slot| slot.is_none()) else {
            return false;
        };
        *local = Some(listener);
        *dispatch = Some(listener);
        true
    }
    fn unsubscribe(&mut self, identity: Identity) {
        for list in [&mut self.local, &mut self.dispatch] {
            if let Some(index) = list
                .iter()
                .position(|slot| slot.is_some_and(|l| l.identity == identity))
            {
                if index == 0 {
                    list[0] = list[1];
                }
                list[1] = None;
            }
        }
    }
    #[cfg(any(feature = "native-development-hooks", test))]
    fn bump(&mut self) {
        self.dispatch = self.local;
    }
    fn last(&self) -> Option<Listener> {
        self.dispatch.iter().rev().flatten().next().copied()
    }
}
#[derive(Clone, Copy)]
pub(super) struct History {
    previous: Option<Frame>,
    group: Option<MainGroup>,
}
impl History {
    pub const EMPTY: Self = Self {
        previous: None,
        group: None,
    };

    /// Selection may read an established winner only for this exact completed activation.
    pub fn winner_for(&self, frame: Frame) -> Option<Winner> {
        self.selection_for(frame).map(|listener| listener.winner)
    }
    pub fn selection_for(&self, frame: Frame) -> Option<Listener> {
        (self.previous == Some(frame))
            .then(|| self.group.and_then(|group| group.last()))
            .flatten()
    }
    /// Input supplies fresh owner/membership scalars, never a borrowed or remembered draw lease.
    /// A bump preserves known local order; it cannot establish an initial pair's unknown order.
    #[cfg(any(feature = "native-development-hooks", test))]
    pub fn bump_for(&mut self, scope: Scope, membership: Membership) -> bool {
        if !self
            .previous
            .is_some_and(|frame| frame.scope == scope && frame.membership == membership)
        {
            return false;
        }
        let Some(group) = self.group.as_mut() else {
            return false;
        };
        group.bump();
        true
    }

    /// Every demanded completed frame must arrive here, including unchanged/cached frames.
    /// Missing epochs include invalidated reentrant draws and unobserved demand gaps.
    pub fn observe(&mut self, frame: Option<Frame>) -> Option<Winner> {
        let Some(frame) = frame else {
            *self = Self::EMPTY;
            return None;
        };
        let previous = self.previous.filter(|previous| {
            previous.epoch.checked_add(1) == Some(frame.epoch) && previous.scope == frame.scope
        });
        let group = match frame.membership {
            Membership::MainOnly => {
                let mut group = previous.and(self.group).unwrap_or(MainGroup::EMPTY);
                if let Some(Membership::ExactPair(inline)) = previous.map(|f| f.membership) {
                    group.unsubscribe(inline);
                }
                let main = Listener {
                    identity: frame.scope.main,
                    winner: Winner::Main,
                };
                (group.last().is_some() || group.subscribe(main)).then_some(group)
            }
            Membership::ExactPair(inline) => {
                previous.and_then(|previous| match previous.membership {
                    Membership::MainOnly => {
                        let mut group = self.group?;
                        group
                            .subscribe(Listener {
                                identity: inline,
                                winner: Winner::Inline,
                            })
                            .then_some(group)
                    }
                    Membership::ExactPair(old) if old == inline => self.group,
                    // Initial/simultaneous pairs and replacements without a main-only observation
                    // cannot establish listener chronology, even when their census is exact.
                    _ => None,
                })
            }
        };
        self.previous = Some(frame);
        self.group = group;
        self.winner_for(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_observed_stable_main_transition_establishes_inline_priority() {
        let identity = |generation| Identity {
            generation: [1, generation],
            owner: 2,
            kind: [3, 4],
        };
        let scope = Scope {
            window: 1,
            window_key: (1 << 32) | 1,
            app: 2,
            workspace: [3, 4],
            channel: 5,
            main: identity(1),
        };
        let main = Listener {
            identity: scope.main,
            winner: Winner::Main,
        };
        let inline = Listener {
            identity: identity(2),
            winner: Winner::Inline,
        };
        let mut group = MainGroup::EMPTY;
        assert!(group.subscribe(main));
        assert!(!group.subscribe(main));
        assert!(group.subscribe(inline));
        group.bump();
        assert_eq!(group.local, [Some(main), Some(inline)]);
        assert_eq!(group.last(), Some(inline));
        group.unsubscribe(main.identity);
        assert!(group.subscribe(main));
        group.bump();
        assert_eq!(group.local, [Some(inline), Some(main)]);
        assert_eq!(group.last(), Some(main));
        let mut history = History::EMPTY;
        let mut epoch = 0;
        let mut step = |scope, membership, expected| {
            epoch += 1;
            let frame = Frame {
                epoch,
                scope,
                membership,
            };
            assert_eq!(history.observe(Some(frame)), expected);
            assert_eq!(history.winner_for(frame), expected);
            assert!(!history.bump_for(
                Scope {
                    channel: scope.channel + 1,
                    ..scope
                },
                membership
            ));
            assert!(!history.bump_for(
                Scope {
                    main: identity(99),
                    ..scope
                },
                membership
            ));
            assert!(!history.bump_for(
                Scope {
                    window_key: scope.window_key + 2,
                    ..scope
                },
                membership
            ));
            let other = match membership {
                Membership::MainOnly => Membership::ExactPair(identity(99)),
                Membership::ExactPair(_) => Membership::MainOnly,
            };
            assert!(!history.bump_for(scope, other));
            assert_eq!(history.bump_for(scope, membership), expected.is_some());
            assert_eq!(history.winner_for(frame), expected);
            assert_eq!(
                history
                    .selection_for(frame)
                    .map(|listener| listener.identity),
                expected.map(|winner| match (winner, membership) {
                    (Winner::Inline, Membership::ExactPair(inline)) => inline,
                    (Winner::Main, _) => scope.main,
                    _ => unreachable!(),
                })
            );
            assert_eq!(
                history.winner_for(Frame {
                    epoch: epoch + 1,
                    ..frame
                }),
                None
            );
        };
        let pair = Membership::ExactPair(identity(2));
        step(scope, pair, None); // The first exact pair does not prove order.
        step(scope, pair, None);
        step(scope, Membership::MainOnly, Some(Winner::Main));
        step(scope, Membership::MainOnly, Some(Winner::Main)); // Cached main remains armed.
        step(scope, pair, Some(Winner::Inline));
        step(scope, pair, Some(Winner::Inline)); // Cached pair preserves its established winner.
        let replacement = Membership::ExactPair(identity(3));
        step(scope, replacement, None);
        step(scope, replacement, None);
        step(scope, Membership::MainOnly, Some(Winner::Main));
        step(scope, replacement, Some(Winner::Inline));
        let reused_window = Scope {
            window_key: scope.window_key + 2,
            ..scope
        };
        step(reused_window, replacement, None);
        step(scope, Membership::MainOnly, Some(Winner::Main));
        step(scope, replacement, Some(Winner::Inline));
        let remount = Scope {
            main: identity(4),
            ..scope
        };
        step(remount, replacement, None);
        drop(step);
        assert_eq!(history.observe(None), None);
        epoch += 1;
        assert_eq!(
            history.observe(Some(Frame {
                epoch,
                scope,
                membership: pair
            })),
            None
        );
        epoch += 1;
        history.observe(Some(Frame {
            epoch,
            scope,
            membership: Membership::MainOnly,
        }));
        epoch += 2; // A missed or reentrant draw invalidates chronology.
        assert_eq!(
            history.observe(Some(Frame {
                epoch,
                scope,
                membership: pair
            })),
            None
        );
    }
}
