use super::*;
use embercord_features::valid_user::{FoundUser, ProfileFields, Projection, RawProfile};
use std::collections::{BTreeMap, BTreeSet};

fn token(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn unresolved() -> Mention {
    Mention {
        view: View {
            route: Route {
                account_session: token(1),
                route_generation: token(2),
            },
            generation: token(3),
        },
        channel: Some(token(4)),
        user: token(5),
    }
}

fn adapter(enabled: bool, mention: Mention) -> DesktopUser {
    let mut adapter = DesktopUser::new(enabled);
    adapter.bind_route(Some(mention.view.route));
    adapter
}

struct SyntheticUser;

fn found(mention: Mention) -> StockUser<SyntheticUser> {
    StockUser::Found(FoundUser {
        id: mention.user,
        record: SyntheticUser,
        raw_profile: RawProfile {
            fields: ProfileFields {
                accent_color: Some(0x123456),
                ..ProfileFields::default()
            },
            ..RawProfile::default()
        },
    })
}

#[derive(Default)]
struct ReadRecorder(Vec<Request>);

impl ReadRecorder {
    fn record(&mut self, request: Request) -> bool {
        self.0.push(request);
        true
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Effect {
    UserStored(NonZeroU64),
    InitializeSlot(NonZeroU64),
    UserReread(NonZeroU64),
    Profile(NonZeroU64, Projection),
    Redrawn(Mention),
}

#[derive(Default)]
struct CacheRecorder {
    users: BTreeMap<NonZeroU64, SyntheticUser>,
    profile_slots: BTreeSet<NonZeroU64>,
    allow_profile_slot: bool,
    fail_initialization: bool,
    fail_profile: bool,
    effects: Vec<Effect>,
}

impl UserCache<SyntheticUser> for CacheRecorder {
    type Error = &'static str;

    fn user_cached(&mut self, id: NonZeroU64) -> bool {
        self.users.contains_key(&id)
    }

    fn store_user(&mut self, id: NonZeroU64, user: SyntheticUser) -> Result<(), Self::Error> {
        self.users.insert(id, user);
        self.effects.push(Effect::UserStored(id));
        Ok(())
    }

    fn initialize_local_profile_slot(&mut self, id: NonZeroU64) -> Result<(), Self::Error> {
        assert!(self.users.contains_key(&id));
        if self.fail_initialization {
            return Err("profile slot initialization failed");
        }
        self.effects.push(Effect::InitializeSlot(id));
        if self.allow_profile_slot {
            self.profile_slots.insert(id);
        }
        Ok(())
    }

    fn stored_flags(&mut self, id: NonZeroU64) -> Result<Option<Vec<String>>, Self::Error> {
        self.effects.push(Effect::UserReread(id));
        Ok(self
            .users
            .contains_key(&id)
            .then(|| vec!["ACTIVE_DEVELOPER".into()]))
    }

    fn update_existing_profile(
        &mut self,
        id: NonZeroU64,
        projection: Projection,
    ) -> Result<(), Self::Error> {
        if self.fail_profile {
            return Err("profile publication failed");
        }
        if self.profile_slots.contains(&id) {
            self.effects.push(Effect::Profile(id, projection));
        }
        Ok(())
    }

    fn redraw_mention(&mut self, mention: Mention) {
        self.effects.push(Effect::Redrawn(mention));
    }
}

fn start_read(
    adapter: &mut DesktopUser,
    mention: Mention,
    now: Duration,
    cache: &mut CacheRecorder,
    reads: &mut ReadRecorder,
) -> Request {
    assert!(adapter.hover(Some(mention), |_| panic!("cache miss"), cache));
    assert_eq!(
        adapter.drive(
            now,
            |_| Some(mention),
            cache,
            |request| reads.record(request)
        ),
        Ok(None)
    );
    reads.0.last().unwrap().clone()
}

#[test]
fn disconnected_hover_initializes_a_local_slot_before_flags_and_redraw() {
    let mention = unresolved();
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder {
        allow_profile_slot: true,
        ..CacheRecorder::default()
    };

    let mut off = adapter(false, mention);
    assert!(!off.hover(Some(mention), |_| panic!("disabled"), &mut cache));
    assert_eq!(
        off.drive(
            Duration::ZERO,
            |_| panic!("disabled"),
            &mut cache,
            |request| reads.record(request)
        ),
        Ok(None)
    );

    let mut on = adapter(true, mention);
    assert!(!on.hover(None, |_| panic!("no unresolved mention"), &mut cache));
    assert!(reads.0.is_empty());
    assert!(cache.effects.is_empty());

    let request = start_read(&mut on, mention, Duration::ZERO, &mut cache, &mut reads);
    assert_eq!(request.mention(), mention);
    assert_eq!(reads.0.len(), 1);
    assert_eq!(
        on.complete(
            &request,
            found(mention),
            Duration::ZERO,
            |view| {
                assert_eq!(view, mention.view);
                Some(mention)
            },
            &mut cache
        ),
        Ok(true)
    );
    let [
        Effect::UserStored(stored),
        Effect::InitializeSlot(initialized),
        Effect::UserReread(reread),
        Effect::Profile(profile, fields),
        Effect::Redrawn(redrawn),
    ] = &cache.effects[..]
    else {
        panic!("user and profile publication must precede redraw");
    };
    assert_eq!(
        (*stored, *initialized, *reread, *profile),
        (mention.user, mention.user, mention.user, mention.user)
    );
    assert!(cache.profile_slots.contains(&mention.user));
    assert_eq!(fields.fields.accent_color, Some(0x123456));
    assert_eq!(
        fields
            .badges
            .iter()
            .map(|badge| badge.id)
            .collect::<Vec<_>>(),
        ["active_developer"]
    );
    assert_eq!(*redrawn, mention);

    let second = Mention {
        view: View {
            generation: token(6),
            ..mention.view
        },
        channel: Some(token(7)),
        ..mention
    };
    assert!(on.hover(
        Some(second),
        |view| {
            assert_eq!(view, second.view);
            Some(second)
        },
        &mut cache
    ));
    assert_eq!(
        on.drive(
            Duration::ZERO,
            |_| panic!("cache hit"),
            &mut cache,
            |request| reads.record(request)
        ),
        Ok(None)
    );
    assert_eq!(reads.0.len(), 1);
    assert_eq!(cache.effects.len(), 6);
    assert_eq!(cache.effects[5], Effect::Redrawn(second));
}

#[test]
fn missing_profile_slot_still_redraws_and_failed_publication_keeps_the_mention_unresolved() {
    let mention = unresolved();
    for fail_profile in [false, true] {
        let mut on = adapter(true, mention);
        let mut reads = ReadRecorder::default();
        let mut cache = CacheRecorder {
            fail_profile,
            ..CacheRecorder::default()
        };
        if fail_profile {
            cache.profile_slots.insert(mention.user);
        }

        let request = start_read(&mut on, mention, Duration::ZERO, &mut cache, &mut reads);
        let result = on.complete(
            &request,
            found(mention),
            Duration::ZERO,
            |_| Some(mention),
            &mut cache,
        );
        let mut expected = vec![
            Effect::UserStored(mention.user),
            Effect::InitializeSlot(mention.user),
            Effect::UserReread(mention.user),
        ];
        if fail_profile {
            assert_eq!(result, Err("profile publication failed"));
        } else {
            assert_eq!(result, Ok(true));
            expected.push(Effect::Redrawn(mention));
            assert!(cache.profile_slots.is_empty());
        }
        assert_eq!(cache.effects, expected);
        assert!(cache.users.contains_key(&mention.user));
    }
}

#[test]
fn initialization_failure_keeps_the_stored_user_without_reread_or_redraw() {
    let mention = unresolved();
    let mut on = adapter(true, mention);
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder {
        allow_profile_slot: true,
        fail_initialization: true,
        ..CacheRecorder::default()
    };
    let request = start_read(&mut on, mention, Duration::ZERO, &mut cache, &mut reads);
    assert_eq!(
        on.complete(
            &request,
            found(mention),
            Duration::ZERO,
            |_| Some(mention),
            &mut cache
        ),
        Err("profile slot initialization failed")
    );
    assert_eq!(cache.effects, [Effect::UserStored(mention.user)]);
    assert!(cache.profile_slots.is_empty());
    assert!(cache.users.contains_key(&mention.user));

    assert!(on.hover(Some(mention), |_| Some(mention), &mut cache));
    assert_eq!(
        cache.effects,
        [Effect::UserStored(mention.user), Effect::Redrawn(mention)]
    );
    assert_eq!(reads.0.len(), 1);
}

#[test]
fn denied_released_and_rebound_completions_leave_no_publication() {
    let mention = unresolved();
    let mut on = adapter(true, mention);
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder {
        allow_profile_slot: true,
        ..CacheRecorder::default()
    };

    let denied = start_read(&mut on, mention, Duration::ZERO, &mut cache, &mut reads);
    assert_eq!(
        on.complete(
            &denied,
            StockUser::Denied,
            Duration::ZERO,
            |_| panic!("denied read"),
            &mut cache
        ),
        Ok(false)
    );
    let now = Duration::from_secs(1);
    let stale = start_read(&mut on, mention, now, &mut cache, &mut reads);
    on.release_view(mention.view);
    assert_eq!(
        on.complete(
            &stale,
            found(mention),
            now,
            |_| panic!("released view"),
            &mut cache
        ),
        Ok(false)
    );

    let now = Duration::from_secs(2);
    let rebound = start_read(&mut on, mention, now, &mut cache, &mut reads);
    let changed_channel = Mention {
        channel: Some(token(10)),
        ..mention
    };
    assert_eq!(
        on.complete(
            &rebound,
            found(mention),
            now,
            |_| Some(changed_channel),
            &mut cache
        ),
        Ok(false)
    );
    assert!(cache.effects.is_empty());
    assert!(cache.users.is_empty());
    assert!(cache.profile_slots.is_empty());
}

#[test]
fn same_account_remount_ignores_hover_until_the_read_settles() {
    for replace_route in [false, true] {
        let mention = unresolved();
        let mut on = adapter(true, mention);
        let mut reads = ReadRecorder::default();
        let mut cache = CacheRecorder::default();
        let old = start_read(&mut on, mention, Duration::ZERO, &mut cache, &mut reads);
        on.release_view(mention.view);
        let mut view = View {
            generation: token(20),
            ..mention.view
        };
        if replace_route {
            view.route.route_generation = token(21);
            on.bind_route(Some(view.route));
        }
        let remounted = Mention {
            view,
            channel: Some(token(22)),
            ..mention
        };
        let hover = |on: &mut DesktopUser, cache: &mut CacheRecorder| {
            on.hover_fallback(
                FallbackMention {
                    view: remounted.view,
                    channel: remounted.channel,
                    first_text: Some("<@5>"),
                },
                |_| Some(remounted.user),
                |_| Some(remounted),
                cache,
            )
        };
        assert!(!hover(&mut on, &mut cache));
        cache.users.insert(mention.user, SyntheticUser);
        assert!(!hover(&mut on, &mut cache));
        assert!(cache.effects.is_empty());

        assert_eq!(
            on.complete(
                &old,
                found(mention),
                Duration::ZERO,
                |_| panic!("retired mention"),
                &mut cache,
            ),
            Ok(false)
        );
        assert_eq!(
            on.drive(
                Duration::from_secs(1),
                |_| Some(remounted),
                &mut cache,
                |request| { reads.record(request) }
            ),
            Ok(None)
        );
        assert!(cache.effects.is_empty());
        assert!(hover(&mut on, &mut cache));
        assert_eq!(cache.effects, [Effect::Redrawn(remounted)]);
        assert_eq!(reads.0.len(), 1);
    }
}

#[test]
fn fallback_hover_decodes_only_the_first_token_and_preserves_its_context() {
    let mention = unresolved();
    let fallback = |first_text| FallbackMention {
        view: mention.view,
        channel: mention.channel,
        first_text,
    };
    let text = "malformed <@ 12> then <@!0005> and <@999>";
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder::default();
    let mut off = adapter(false, mention);
    assert!(!off.hover_fallback(
        fallback(Some(text)),
        |_| panic!("disabled"),
        |_| panic!("disabled"),
        &mut cache,
    ));

    let mut on = adapter(true, mention);
    let foreign = View {
        route: Route {
            route_generation: token(20),
            ..mention.view.route
        },
        ..mention.view
    };
    assert!(!on.hover_fallback(
        FallbackMention {
            view: foreign,
            ..fallback(Some(text))
        },
        |_| panic!("stale route"),
        |_| panic!("stale route"),
        &mut cache,
    ));
    for first_text in [None, Some("ordinary text")] {
        assert!(!on.hover_fallback(
            fallback(first_text),
            |_| panic!("first parsed child has no token"),
            |_| panic!("no mention"),
            &mut cache,
        ));
    }
    assert!(!on.hover_fallback(
        fallback(Some(text)),
        |_| None,
        |_| panic!("decoder rejected the first token"),
        &mut cache,
    ));
    assert!(on.hover_fallback(
        fallback(Some(text)),
        |digits| {
            assert_eq!(digits, "0005");
            Some(mention.user)
        },
        |_| panic!("cache miss"),
        &mut cache,
    ));
    assert_eq!(
        on.drive(
            Duration::ZERO,
            |_| Some(mention),
            &mut cache,
            |request| reads.record(request),
        ),
        Ok(None)
    );
    assert_eq!(reads.0.len(), 1);
    assert_eq!(reads.0[0].mention(), mention);
    assert!(cache.effects.is_empty());
}

#[test]
fn queued_work_checks_the_current_view_and_cache_before_starting_a_read() {
    let mention = unresolved();
    for current in [None, Some(mention)] {
        let mut on = adapter(true, mention);
        let mut reads = ReadRecorder::default();
        let mut cache = CacheRecorder::default();
        assert!(on.hover(Some(mention), |_| panic!("cache miss"), &mut cache));
        if current.is_some() {
            cache.users.insert(mention.user, SyntheticUser);
        }

        assert_eq!(
            on.drive(
                Duration::ZERO,
                |_| current,
                &mut cache,
                |request| reads.record(request)
            ),
            Ok(None)
        );
        assert!(reads.0.is_empty());
        if current.is_some() {
            assert_eq!(cache.effects, [Effect::Redrawn(mention)]);
        } else {
            assert!(cache.effects.is_empty());
        }

        on.stop();
        assert!(!on.hover(Some(mention), |_| panic!("stopped"), &mut cache));
    }
}
