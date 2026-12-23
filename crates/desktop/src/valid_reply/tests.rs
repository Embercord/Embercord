use super::*;

use std::num::NonZeroU64;

fn token(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn unloaded() -> UnloadedPreview {
    UnloadedPreview {
        view: View {
            route: Route {
                account_session: token(1),
                route_generation: token(2),
            },
            generation: token(3),
        },
        reference: Reference {
            channel: token(4),
            message: token(5),
        },
    }
}

fn adapter(enabled: bool, preview: UnloadedPreview) -> DesktopReply {
    let mut adapter = DesktopReply::new(enabled);
    adapter.bind_route(Some(preview.view.route));
    adapter
}

type SyntheticRecord = &'static str;

fn item(reference: Reference, message: SyntheticRecord) -> Option<AroundItem<SyntheticRecord>> {
    Some(AroundItem { reference, message })
}

fn found(reference: Reference) -> AroundResponse<SyntheticRecord> {
    AroundResponse::Items(vec![item(reference, "synthetic quote")])
}

#[derive(Default)]
struct ReadRecorder(Vec<AroundRead>);

impl ReadRecorder {
    fn record(&mut self, request: AroundRead) -> Result<(), &'static str> {
        self.0.push(request);
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Effect {
    Loaded(Reference, SyntheticRecord),
    UnavailablePreview(Reference),
    Redrawn(UnloadedPreview),
}

#[derive(Default)]
struct CacheRecorder(Vec<Effect>);

impl ReplyCache<SyntheticRecord> for CacheRecorder {
    type Error = &'static str;

    fn store_loaded(
        &mut self,
        reference: Reference,
        message: SyntheticRecord,
    ) -> Result<(), Self::Error> {
        self.0.push(Effect::Loaded(reference, message));
        Ok(())
    }

    fn store_unavailable_preview(&mut self, reference: Reference) -> Result<bool, Self::Error> {
        self.0.push(Effect::UnavailablePreview(reference));
        Ok(true)
    }

    fn redraw_preview(&mut self, preview: UnloadedPreview) {
        self.0.push(Effect::Redrawn(preview));
    }
}

#[test]
fn disconnected_hover_starts_once_and_stores_the_exact_quote_before_redraw() {
    let preview = unloaded();
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder::default();
    let mut off = adapter(false, preview);
    assert_eq!(
        off.hover(Some(preview), |read| reads.record(read)),
        Ok(false)
    );
    assert!(reads.0.is_empty());
    assert!(cache.0.is_empty());

    let mut on = adapter(true, preview);
    assert!(reads.0.is_empty());
    assert_eq!(on.hover(None, |read| reads.record(read)), Ok(false));
    assert_eq!(on.hover(Some(preview), |read| reads.record(read)), Ok(true));
    assert_eq!(
        on.hover(Some(preview), |read| reads.record(read)),
        Ok(false)
    );
    assert_eq!(reads.0.len(), 1);
    assert!(cache.0.is_empty());

    let read = reads.0.pop().unwrap();
    assert_eq!(read.request.preview(), preview);
    assert_eq!((read.limit, read.retries), (1, 2));
    assert_eq!(
        on.complete(
            &read.request,
            AroundResponse::Items(vec![
                item(preview.reference, "synthetic quote"),
                item(preview.reference, "wrong later body"),
            ]),
            |view| {
                assert_eq!(view, preview.view);
                Some(preview)
            },
            &mut cache,
        ),
        Ok(true)
    );
    assert_eq!(
        cache.0,
        [
            Effect::Loaded(preview.reference, "synthetic quote"),
            Effect::Redrawn(preview),
        ]
    );
    assert_eq!(
        on.complete(
            &read.request,
            found(preview.reference),
            |_| panic!("already settled"),
            &mut cache
        ),
        Ok(false)
    );
    assert_eq!(cache.0.len(), 2);
}

#[test]
fn stock_confirmed_unavailable_updates_only_the_current_quote_before_redraw() {
    let preview = unloaded();
    let mut on = adapter(true, preview);
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder::default();

    assert_eq!(on.hover(Some(preview), |read| reads.record(read)), Ok(true));
    let read = reads.0.pop().unwrap();
    assert_eq!(
        on.complete(
            &read.request,
            AroundResponse::ConfirmedUnavailable(preview.reference),
            |view| {
                assert_eq!(view, preview.view);
                Some(preview)
            },
            &mut cache,
        ),
        Ok(true)
    );
    assert_eq!(
        cache.0,
        [
            Effect::UnavailablePreview(preview.reference),
            Effect::Redrawn(preview),
        ]
    );
    assert_eq!(
        on.complete(
            &read.request,
            AroundResponse::ConfirmedUnavailable(preview.reference),
            |_| panic!("already settled"),
            &mut cache
        ),
        Ok(false)
    );
    assert_eq!(cache.0.len(), 2);
    assert!(reads.0.is_empty());
}

#[test]
fn a_later_match_empty_result_or_mismatched_confirmation_leaves_the_quote_untouched() {
    let preview = unloaded();
    let mut on = adapter(true, preview);
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder::default();
    let neighbor = Reference {
        message: token(8),
        ..preview.reference
    };

    let other_channel = Reference {
        channel: token(9),
        ..preview.reference
    };
    let exact = || item(preview.reference, "synthetic quote");
    for result in [
        AroundResponse::Items(vec![item(neighbor, "neighbor"), exact()]),
        AroundResponse::Items(vec![item(other_channel, "wrong channel"), exact()]),
        AroundResponse::Items(vec![None, exact()]),
        AroundResponse::Items(vec![]),
        AroundResponse::ConfirmedUnavailable(neighbor),
        AroundResponse::ConfirmedUnavailable(other_channel),
        AroundResponse::Denied,
        AroundResponse::Unavailable,
    ] {
        assert_eq!(on.hover(Some(preview), |read| reads.record(read)), Ok(true));
        let read = reads.0.pop().unwrap();
        assert_eq!(
            on.complete(
                &read.request,
                result,
                |_| panic!("no publishable result"),
                &mut cache
            ),
            Ok(false)
        );
    }
    assert!(cache.0.is_empty());
    assert_eq!(on.hover(Some(preview), |read| reads.record(read)), Ok(true));
}

#[test]
fn same_account_route_replacement_keeps_one_read_until_settlement() {
    for close_first in [false, true] {
        let preview = unloaded();
        let mut on = adapter(true, preview);
        let mut reads = ReadRecorder::default();
        let mut cache = CacheRecorder::default();
        assert_eq!(on.hover(Some(preview), |read| reads.record(read)), Ok(true));
        let old = reads.0.pop().unwrap();

        let next = UnloadedPreview {
            view: View {
                route: Route {
                    route_generation: token(9),
                    ..preview.view.route
                },
                generation: token(10),
            },
            ..preview
        };
        if close_first {
            on.release_view(preview.view);
            on.bind_route(None);
        }
        on.bind_route(Some(next.view.route));
        assert_eq!(on.hover(Some(next), |read| reads.record(read)), Ok(false));
        assert!(reads.0.is_empty());

        assert_eq!(
            on.complete(
                &old.request,
                found(preview.reference),
                |_| panic!("retired route"),
                &mut cache,
            ),
            Ok(false)
        );
        assert!(cache.0.is_empty());
        assert_eq!(on.hover(Some(next), |read| reads.record(read)), Ok(true));
        let current = reads.0.pop().unwrap();
        assert_eq!(
            on.complete(
                &current.request,
                found(next.reference),
                |_| Some(next),
                &mut cache,
            ),
            Ok(true)
        );
        assert_eq!(
            cache.0,
            [
                Effect::Loaded(next.reference, "synthetic quote"),
                Effect::Redrawn(next),
            ]
        );
    }
}

#[test]
fn released_reservation_cannot_publish_or_clear_a_replacement_for_the_same_reference() {
    let preview = unloaded();
    let mut on = adapter(true, preview);
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder::default();
    assert_eq!(on.hover(Some(preview), |read| reads.record(read)), Ok(true));
    let old = reads.0.pop().unwrap();

    on.release_view(preview.view);
    let next = UnloadedPreview {
        view: View {
            generation: token(9),
            ..preview.view
        },
        ..preview
    };
    assert_eq!(on.hover(Some(next), |read| reads.record(read)), Ok(false));
    assert_eq!(
        on.complete(
            &old.request,
            found(preview.reference),
            |_| panic!("released owner"),
            &mut cache
        ),
        Ok(false)
    );
    assert_eq!(on.hover(Some(next), |read| reads.record(read)), Ok(true));
    let fresh = reads.0.pop().unwrap();
    assert_eq!(
        on.complete(
            &old.request,
            found(preview.reference),
            |_| panic!("already settled"),
            &mut cache
        ),
        Ok(false)
    );
    assert_eq!(on.hover(Some(next), |read| reads.record(read)), Ok(false));
    assert!(cache.0.is_empty());

    let rebound = UnloadedPreview {
        reference: Reference {
            channel: token(10),
            ..next.reference
        },
        ..next
    };
    assert_eq!(
        on.complete(
            &fresh.request,
            found(next.reference),
            |_| Some(rebound),
            &mut cache
        ),
        Ok(false)
    );
    assert!(cache.0.is_empty());
    assert_eq!(on.hover(Some(rebound), |read| reads.record(read)), Ok(true));
}

#[test]
fn stale_unavailable_confirmation_cannot_write_or_redraw() {
    let preview = unloaded();
    let mut on = adapter(true, preview);
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder::default();

    assert_eq!(on.hover(Some(preview), |read| reads.record(read)), Ok(true));
    let released = reads.0.pop().unwrap();
    on.release_view(preview.view);
    let next = UnloadedPreview {
        view: View {
            generation: token(10),
            ..preview.view
        },
        ..preview
    };
    assert_eq!(on.hover(Some(next), |read| reads.record(read)), Ok(false));
    assert_eq!(
        on.complete(
            &released.request,
            AroundResponse::ConfirmedUnavailable(preview.reference),
            |_| panic!("released owner"),
            &mut cache
        ),
        Ok(false)
    );
    assert_eq!(on.hover(Some(next), |read| reads.record(read)), Ok(true));
    let current = reads.0.pop().unwrap();
    let changed = UnloadedPreview {
        reference: Reference {
            message: token(11),
            ..next.reference
        },
        ..next
    };
    assert_eq!(
        on.complete(
            &current.request,
            AroundResponse::ConfirmedUnavailable(next.reference),
            |_| Some(changed),
            &mut cache
        ),
        Ok(false)
    );
    assert!(cache.0.is_empty());
    assert_eq!(on.hover(Some(changed), |read| reads.record(read)), Ok(true));
}

#[test]
fn refused_read_can_retry_and_stopping_retires_pending_work() {
    let preview = unloaded();
    let mut on = adapter(true, preview);
    let mut reads = ReadRecorder::default();
    let mut cache = CacheRecorder::default();
    assert_eq!(on.hover(Some(preview), |_| Err("refused")), Err("refused"));
    assert_eq!(on.hover(Some(preview), |read| reads.record(read)), Ok(true));
    let accepted = reads.0.pop().unwrap();
    on.stop();
    assert_eq!(
        on.complete(
            &accepted.request,
            found(preview.reference),
            |_| panic!("stopped"),
            &mut cache
        ),
        Ok(false)
    );
    assert_eq!(
        on.hover(Some(preview), |read| reads.record(read)),
        Ok(false)
    );
    assert!(cache.0.is_empty());
}
