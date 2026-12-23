use super::*;
use std::collections::{BTreeMap, BTreeSet};

fn id(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn mention(user: u64) -> Mention {
    Mention {
        view: View {
            route: Route {
                account_session: id(1),
                route_generation: id(2),
            },
            generation: id(user),
        },
        channel: Some(id(3)),
        user: id(user),
    }
}

fn running() -> Lookups {
    let mut lookups = Lookups::start(true);
    lookups.bind_route(Some(mention(4).view.route));
    lookups
}

fn millis(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn request(lookups: &mut Lookups, now: Duration) -> Request {
    match lookups.advance(now) {
        Work::CheckCache(request) => request,
        _ => panic!("a cache check must be ready"),
    }
}

#[derive(Default)]
struct User {
    flags: Vec<String>,
}

fn found(id: NonZeroU64) -> StockUser<User> {
    StockUser::Found(FoundUser {
        id,
        record: User {
            flags: vec!["ACTIVE_DEVELOPER".into()],
        },
        raw_profile: RawProfile {
            fields: ProfileFields {
                accent_color: Some(0x123456),
                banner: Some("synthetic-banner".into()),
                premium_type: Some(0),
            },
            ..RawProfile::default()
        },
    })
}

#[derive(Debug, Eq, PartialEq)]
enum Event {
    Stored(NonZeroU64),
    InitializeSlot(NonZeroU64),
    Reread(NonZeroU64),
    Profile(NonZeroU64, Projection),
    Redrawn(Mention),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CacheFailure {
    Store,
    InitializeSlot,
    Reread,
    Profile,
}

#[derive(Default)]
struct Cache {
    users: BTreeMap<NonZeroU64, User>,
    profile_slots: BTreeSet<NonZeroU64>,
    allow_profile_slot: bool,
    events: Vec<Event>,
    failure: Option<CacheFailure>,
}

impl UserCache<User> for Cache {
    type Error = CacheFailure;

    fn user_cached(&mut self, id: NonZeroU64) -> bool {
        self.users.contains_key(&id)
    }

    fn store_user(&mut self, id: NonZeroU64, user: User) -> Result<(), Self::Error> {
        if self.failure == Some(CacheFailure::Store) {
            return Err(CacheFailure::Store);
        }
        self.events.push(Event::Stored(id));
        self.users.insert(id, user);
        Ok(())
    }

    fn initialize_local_profile_slot(&mut self, id: NonZeroU64) -> Result<(), Self::Error> {
        assert!(self.users.contains_key(&id));
        if self.failure == Some(CacheFailure::InitializeSlot) {
            return Err(CacheFailure::InitializeSlot);
        }
        self.events.push(Event::InitializeSlot(id));
        if self.allow_profile_slot {
            self.profile_slots.insert(id);
        }
        Ok(())
    }

    fn stored_flags(&mut self, id: NonZeroU64) -> Result<Option<Vec<String>>, Self::Error> {
        if self.failure == Some(CacheFailure::Reread) {
            return Err(CacheFailure::Reread);
        }
        self.events.push(Event::Reread(id));
        Ok(self.users.get(&id).map(|user| user.flags.clone()))
    }

    fn update_existing_profile(
        &mut self,
        id: NonZeroU64,
        projection: Projection,
    ) -> Result<(), Self::Error> {
        if self.failure == Some(CacheFailure::Profile) {
            return Err(CacheFailure::Profile);
        }
        if self.profile_slots.contains(&id) {
            self.events.push(Event::Profile(id, projection));
        }
        Ok(())
    }

    fn redraw_mention(&mut self, mention: Mention) {
        self.events.push(Event::Redrawn(mention));
    }
}

#[test]
fn fallback_extracts_the_first_exact_token_with_ascii_digits() {
    assert_eq!(mention_token("start <@!00123> then <@456>"), Some("00123"));
    assert_eq!(mention_token("bad <@ 12> then <@44>"), Some("44"));
    assert_eq!(mention_token("bad <@!> <@１２３> <@12x> <@"), None);
}

#[test]
fn hover_deduplicates_before_cache_check_and_publishes_in_stock_order() {
    let item = mention(4);
    let mut lookups = running();
    let mut disabled = Lookups::start(false);
    disabled.bind_route(Some(item.view.route));
    let mut cache = Cache {
        allow_profile_slot: true,
        ..Cache::default()
    };

    assert!(matches!(
        disabled.hover(item, |_| panic!("disabled")),
        Admission::Ignored
    ));
    assert!(matches!(lookups.advance(millis(0)), Work::Idle));
    assert!(matches!(
        lookups.hover(item, |id| cache.user_cached(id)),
        Admission::Queued
    ));
    let duplicate = Mention {
        view: View {
            generation: id(21),
            ..item.view
        },
        ..item
    };
    assert!(matches!(
        lookups.hover(duplicate, |_| panic!("duplicate")),
        Admission::Ignored
    ));
    let mut stock_reads = Vec::new();
    let read = request(&mut lookups, millis(0));
    if !cache.user_cached(read.mention().user) {
        stock_reads.push(read.mention());
    }
    assert_eq!(stock_reads, [item]);
    let publication = lookups
        .complete(&read, found(item.user), millis(1))
        .unwrap();
    assert!(publication.publish(Some(item), &mut cache).unwrap());

    assert!(cache.profile_slots.contains(&item.user));
    assert_eq!(cache.events.len(), 5);
    assert_eq!(cache.events[0], Event::Stored(item.user));
    assert_eq!(cache.events[1], Event::InitializeSlot(item.user));
    assert_eq!(cache.events[2], Event::Reread(item.user));
    let Event::Profile(id, projected) = &cache.events[3] else {
        panic!("profile slot must follow the store reread");
    };
    assert_eq!(*id, item.user);
    assert_eq!(projected.fields.accent_color, Some(0x123456));
    assert_eq!(projected.fields.banner.as_deref(), Some("synthetic-banner"));
    assert_eq!(projected.fields.premium_type, Some(0));
    assert_eq!(
        projected
            .badges
            .iter()
            .map(|badge| badge.id)
            .collect::<Vec<_>>(),
        ["active_developer", "premium"]
    );
    assert_eq!(cache.events[4], Event::Redrawn(item));

    let Admission::Cached(cached) = lookups.hover(duplicate, |id| cache.user_cached(id)) else {
        panic!("later hover must use the stored user");
    };
    assert!(redraw_cached(cached, Some(duplicate), &mut cache));
    assert_eq!(cache.events[5], Event::Redrawn(duplicate));
    assert!(matches!(lookups.advance(millis(1_000)), Work::Idle));
}

#[test]
fn a_new_cache_hit_while_waiting_does_not_read_or_update_a_profile() {
    let item = mention(4);
    let mut lookups = running();
    let mut cache = Cache::default();
    assert!(matches!(
        lookups.hover(item, |id| cache.user_cached(id)),
        Admission::Queued
    ));
    cache.users.insert(item.user, User::default());
    let read = request(&mut lookups, millis(0));
    let result = if cache.user_cached(read.mention().user) {
        StockUser::Cached
    } else {
        panic!("a queued cache hit must not delegate to stock read");
    };
    let publication = lookups.complete(&read, result, millis(0)).unwrap();
    assert!(publication.publish(Some(item), &mut cache).unwrap());
    assert_eq!(cache.events, [Event::Redrawn(item)]);
}

#[test]
fn denied_mismatch_or_unavailable_clears_the_reservation_without_publication() {
    let item = mention(4);
    let mut lookups = running();
    for (time, result) in [
        (0, StockUser::Denied),
        (300, found(id(99))),
        (600, StockUser::Unavailable),
    ] {
        assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
        let read = request(&mut lookups, millis(time));
        assert!(lookups.complete(&read, result, millis(time)).is_none());
    }
    assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
}

#[test]
fn account_and_route_switch_revoke_old_work_and_keep_the_serial_read_slot() {
    let before = mention(4);
    for route in [
        Route {
            account_session: id(21),
            ..before.view.route
        },
        Route {
            route_generation: id(22),
            ..before.view.route
        },
    ] {
        let mut lookups = running();
        assert!(matches!(
            lookups.hover(before, |_| false),
            Admission::Queued
        ));
        let stale = request(&mut lookups, millis(0));
        assert!(matches!(
            lookups.hover(mention(5), |_| false),
            Admission::Queued
        ));
        lookups.bind_route(Some(route));
        let new = Mention {
            view: View {
                route,
                ..before.view
            },
            ..before
        };
        assert!(matches!(
            lookups.hover(before, |_| false),
            Admission::Ignored
        ));
        let same_account = route.account_session == before.view.route.account_session;
        assert!(matches!(
            (same_account, lookups.hover(new, |_| false)),
            (true, Admission::Ignored) | (false, Admission::Queued)
        ));
        assert!(matches!(lookups.advance(millis(0)), Work::Idle));
        assert!(
            lookups
                .complete(&stale, found(before.user), millis(0))
                .is_none()
        );
        if same_account {
            assert!(matches!(lookups.hover(new, |_| false), Admission::Queued));
        }

        let live = request(&mut lookups, millis(300));
        assert_eq!(live.mention(), new);
        assert!(
            lookups
                .complete(&stale, found(before.user), millis(300))
                .is_none()
        );
        let publication = lookups
            .complete(&live, found(new.user), millis(300))
            .unwrap();
        let mut cache = Cache::default();
        assert!(!publication.publish(Some(before), &mut cache).unwrap());
        assert!(cache.events.is_empty());
        assert!(matches!(lookups.advance(millis(1_000)), Work::Idle));
    }
}

#[test]
fn closed_view_revokes_pending_publication_and_skips_a_retry() {
    let item = mention(4);
    let mut lookups = running();
    assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
    let stale = request(&mut lookups, millis(0));
    lookups.release_view(item.view);
    assert!(
        lookups
            .complete::<User>(
                &stale,
                StockUser::RateLimited { retry_after: None },
                millis(0)
            )
            .is_none()
    );
    assert!(matches!(lookups.advance(millis(2_000)), Work::Idle));

    let reopened = Mention {
        view: View {
            generation: id(22),
            ..item.view
        },
        ..item
    };
    assert!(matches!(
        lookups.hover(reopened, |_| false),
        Admission::Queued
    ));
    let live = request(&mut lookups, millis(2_000));
    let publication = lookups
        .complete(&live, found(reopened.user), millis(2_000))
        .unwrap();
    let mut cache = Cache::default();
    assert!(!publication.publish(None, &mut cache).unwrap());
    assert!(cache.events.is_empty());
}

#[test]
fn queue_keeps_five_latest_waiters_and_an_evicted_id_can_be_reconsidered() {
    let mut lookups = running();
    assert!(matches!(
        lookups.hover(mention(4), |_| false),
        Admission::Queued
    ));
    let active = request(&mut lookups, millis(0));
    for user in 5..=10 {
        assert!(matches!(
            lookups.hover(mention(user), |_| false),
            Admission::Queued
        ));
    }
    assert_eq!(lookups.waiting.len(), WAITING_CAPACITY);
    assert!(matches!(
        lookups.hover(mention(5), |_| false),
        Admission::Queued
    ));
    assert!(matches!(lookups.advance(millis(0)), Work::Idle));
    assert!(
        lookups
            .complete::<User>(&active, StockUser::Unavailable, millis(0))
            .is_none()
    );

    let mut order = Vec::new();
    for slot in 1..=5 {
        let now = millis(slot * 300);
        let work = request(&mut lookups, now);
        order.push(work.mention().user.get());
        assert!(
            lookups
                .complete::<User>(&work, StockUser::Unavailable, now)
                .is_none()
        );
    }
    assert_eq!(order, [5, 10, 9, 8, 7]);
    assert!(matches!(lookups.advance(millis(2_000)), Work::Idle));
}

#[test]
fn backoff_waits_for_cooldown_then_holds_the_slot_until_its_deadline() {
    let item = mention(4);
    for (delay, expected) in [(Some(millis(25)), 25), (None, 1_000)] {
        let mut lookups = running();
        assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
        let first = request(&mut lookups, millis(0));
        assert!(
            lookups
                .complete::<User>(
                    &first,
                    StockUser::RateLimited { retry_after: delay },
                    millis(10)
                )
                .is_none()
        );
        assert!(matches!(
            lookups.hover(item, |_| panic!("retry is pending")),
            Admission::Ignored
        ));
        assert!(matches!(lookups.advance(millis(309)), Work::WakeAt(at) if at == millis(310)));
        let until = millis(310 + expected);
        assert!(matches!(lookups.advance(millis(310)), Work::WakeAt(at) if at == until));
        assert!(matches!(
            lookups.hover(mention(5), |_| false),
            Admission::Queued
        ));
        assert!(matches!(lookups.advance(until - millis(1)), Work::WakeAt(at) if at == until));
        let retry = request(&mut lookups, until);
        assert_eq!(retry.mention(), item);
        assert!(lookups.complete(&first, found(item.user), until).is_none());
        assert!(lookups.complete(&retry, found(item.user), until).is_some());
        assert!(matches!(lookups.advance(until), Work::WakeAt(at) if at == until + LOOKUP_PAUSE));
    }
}

#[test]
fn profile_projection_preserves_host_order_aliases_and_display_only_premium_inference() {
    let result = project_profile(
        RawProfile {
            avatar: Some("a_synthetic".into()),
            ..RawProfile::default()
        },
        [
            "VERIFIED_DEVELOPER",
            "UNMAPPED",
            "BUG_HUNTER_LEVEL_2",
            "DISCORD_EMPLOYEE",
            "STAFF",
            "BUG_HUNTER_LEVEL_1",
            "PREMIUM",
        ],
    );
    assert_eq!(
        result
            .badges
            .iter()
            .map(|badge| badge.id)
            .collect::<Vec<_>>(),
        [
            "verified_developer",
            "bug_hunter_level_2",
            "staff",
            "staff",
            "bug_hunter_level_1",
            "premium",
            "premium"
        ]
    );
    assert_eq!(result.badges[2], result.badges[3]);
    assert_ne!(result.badges[1].icon, result.badges[4].icon);
    assert_eq!(result.badges[0].link, None);
    assert!(
        project_profile(
            RawProfile {
                bot: true,
                avatar: Some("a_synthetic".into()),
                ..RawProfile::default()
            },
            []
        )
        .badges
        .is_empty()
    );
    assert_eq!(
        project_profile(
            RawProfile {
                bot: true,
                fields: ProfileFields {
                    premium_type: Some(1),
                    ..ProfileFields::default()
                },
                ..RawProfile::default()
            },
            []
        )
        .badges[0]
            .id,
        "premium"
    );
}

#[test]
fn stop_releases_waiters_and_an_overflowing_backoff_deadline() {
    let item = mention(4);
    let mut lookups = running();
    let now = Duration::MAX - millis(400);
    assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
    let attempt = request(&mut lookups, now);
    assert!(
        lookups
            .complete::<User>(&attempt, StockUser::RateLimited { retry_after: None }, now)
            .is_none()
    );
    assert!(matches!(lookups.advance(now + LOOKUP_PAUSE), Work::WakeAt(at) if at == Duration::MAX));
    assert!(matches!(
        lookups.hover(mention(5), |_| false),
        Admission::Queued
    ));
    lookups.stop();
    assert!(lookups.waiting.is_empty());
    assert!(matches!(lookups.advance(Duration::MAX), Work::Idle));
    lookups.bind_route(Some(item.view.route));
    assert!(matches!(
        lookups.hover(item, |_| panic!("stopped")),
        Admission::Ignored
    ));
}

#[test]
fn an_evicted_retry_keeps_its_deadline_for_a_later_same_id_hover() {
    let item = mention(4);
    let mut lookups = running();
    assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
    let active = request(&mut lookups, millis(0));
    assert!(
        lookups
            .complete::<User>(
                &active,
                StockUser::RateLimited {
                    retry_after: Some(millis(700))
                },
                millis(10),
            )
            .is_none()
    );
    for user in 5..=9 {
        assert!(matches!(
            lookups.hover(mention(user), |_| false),
            Admission::Queued
        ));
    }
    assert_eq!(lookups.waiting.len(), WAITING_CAPACITY);
    assert!(!lookups.pending(item.user));
    assert!(matches!(
        lookups.hover(mention(100), |_| true),
        Admission::Cached(cached) if cached == mention(100)
    ));

    let reopened = Mention {
        view: View {
            generation: id(20),
            ..item.view
        },
        ..item
    };
    assert!(matches!(
        lookups.hover(reopened, |_| false),
        Admission::Queued
    ));
    assert_eq!(lookups.waiting.len(), WAITING_CAPACITY);
    for now in [millis(309), millis(310), millis(1009)] {
        assert!(matches!(lookups.advance(now), Work::WakeAt(at) if at == millis(1010)));
    }
    let retry = request(&mut lookups, millis(1010));
    assert_eq!(retry.mention(), reopened);
    assert!(lookups.retained_backoff.is_none());
}

#[test]
fn abandoning_an_active_backoff_keeps_only_the_same_account_deadline() {
    for different_account in [false, true] {
        let item = mention(4);
        let mut lookups = running();
        assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
        let active = request(&mut lookups, millis(0));
        lookups.complete::<User>(
            &active,
            StockUser::RateLimited { retry_after: None },
            millis(0),
        );
        assert!(matches!(lookups.advance(millis(300)), Work::WakeAt(at) if at == millis(1300)));

        lookups.bind_route(None);
        let route = Route {
            account_session: if different_account {
                id(20)
            } else {
                item.view.route.account_session
            },
            route_generation: id(21),
        };
        lookups.bind_route(Some(route));
        let reopened = Mention {
            view: View { route, ..item.view },
            ..item
        };
        assert!(matches!(
            lookups.hover(reopened, |_| false),
            Admission::Queued
        ));
        let now = if different_account {
            millis(301)
        } else {
            assert!(matches!(lookups.advance(millis(301)), Work::WakeAt(at) if at == millis(1300)));
            millis(1300)
        };
        assert_eq!(request(&mut lookups, now).mention(), reopened);
    }
}

#[test]
fn a_rate_limit_settling_a_released_view_still_delays_the_same_account() {
    let item = mention(4);
    let mut lookups = running();
    assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
    let active = request(&mut lookups, millis(0));
    lookups.release_view(item.view);
    let reopened = Mention {
        view: View {
            generation: id(20),
            ..item.view
        },
        ..item
    };
    assert!(matches!(
        lookups.hover(reopened, |_| panic!("the retired read is still pending")),
        Admission::Ignored
    ));

    assert!(
        lookups
            .complete::<User>(
                &active,
                StockUser::RateLimited {
                    retry_after: Some(millis(200))
                },
                millis(10),
            )
            .is_none()
    );
    assert!(matches!(
        lookups.hover(reopened, |_| false),
        Admission::Queued
    ));
    assert!(matches!(lookups.advance(millis(509)), Work::WakeAt(at) if at == millis(510)));
    assert_eq!(request(&mut lookups, millis(510)).mention(), reopened);
}

#[test]
fn an_absent_profile_slot_still_redraws_the_mention_after_the_user_reread() {
    let item = mention(4);
    let mut lookups = running();
    assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
    let active = request(&mut lookups, millis(0));
    let publication = lookups
        .complete(&active, found(item.user), millis(0))
        .unwrap();

    let mut cache = Cache::default();
    assert_eq!(publication.publish(Some(item), &mut cache), Ok(true));
    assert!(cache.profile_slots.is_empty());
    assert_eq!(
        cache.events,
        [
            Event::Stored(item.user),
            Event::InitializeSlot(item.user),
            Event::Reread(item.user),
            Event::Redrawn(item)
        ]
    );
}

#[test]
fn publication_failure_stops_at_the_failed_stage_and_releases_the_lookup() {
    let item = mention(4);
    let cases: [(CacheFailure, &[Event]); 4] = [
        (CacheFailure::Store, &[]),
        (CacheFailure::InitializeSlot, &[Event::Stored(item.user)]),
        (
            CacheFailure::Reread,
            &[Event::Stored(item.user), Event::InitializeSlot(item.user)],
        ),
        (
            CacheFailure::Profile,
            &[
                Event::Stored(item.user),
                Event::InitializeSlot(item.user),
                Event::Reread(item.user),
            ],
        ),
    ];
    for (failure, completed) in cases {
        let mut lookups = running();
        assert!(matches!(lookups.hover(item, |_| false), Admission::Queued));
        let active = request(&mut lookups, millis(0));
        let publication = lookups
            .complete(&active, found(item.user), millis(0))
            .unwrap();
        let mut cache = Cache {
            failure: Some(failure),
            ..Cache::default()
        };
        cache.profile_slots.insert(item.user);

        assert_eq!(publication.publish(Some(item), &mut cache), Err(failure));
        assert_eq!(cache.events, completed);
        assert!(cache.profile_slots.contains(&item.user));
        let later_hover = lookups.hover(item, |id| cache.user_cached(id));
        if failure == CacheFailure::Store {
            assert!(matches!(later_hover, Admission::Queued));
        } else {
            assert!(matches!(later_hover, Admission::Cached(cached) if cached == item));
        }
    }
}
