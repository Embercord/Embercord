use super::*;

fn id(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn preview() -> UnloadedPreview {
    UnloadedPreview {
        view: View {
            route: Route {
                account_session: id(1),
                route_generation: id(2),
            },
            generation: id(3),
        },
        reference: Reference {
            channel: id(4),
            message: id(5),
        },
    }
}

fn running(preview: UnloadedPreview) -> Lookups {
    let mut lookups = Lookups::start(true);
    lookups.bind_route(Some(preview.view.route));
    lookups
}

struct Message(&'static str);

fn found(reference: Reference) -> StockReply<Message> {
    StockReply::Found {
        reference,
        message: Message("synthetic reply"),
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Event {
    Stored(Reference, &'static str),
    PreviewUnavailable(Reference),
    Redrawn(UnloadedPreview),
}

#[derive(Default)]
struct Cache {
    fail: bool,
    supports_unavailable: bool,
    events: Vec<Event>,
}

impl ReplyCache<Message> for Cache {
    type Error = &'static str;

    fn store_loaded(&mut self, reference: Reference, message: Message) -> Result<(), Self::Error> {
        if self.fail {
            return Err("unavailable cache");
        }
        self.events.push(Event::Stored(reference, message.0));
        Ok(())
    }

    fn store_unavailable_preview(&mut self, reference: Reference) -> Result<bool, Self::Error> {
        if self.fail {
            return Err("unavailable cache");
        }
        if self.supports_unavailable {
            self.events.push(Event::PreviewUnavailable(reference));
        }
        Ok(self.supports_unavailable)
    }

    fn redraw_preview(&mut self, preview: UnloadedPreview) {
        self.events.push(Event::Redrawn(preview));
    }
}

#[derive(Default)]
struct StockRead {
    requests: Vec<(Request, u8, u8)>,
}

impl StockRead {
    fn hover(&mut self, lookups: &mut Lookups, preview: UnloadedPreview) {
        if let Some(request) = lookups.hover(preview) {
            self.requests.push((request, AROUND_LIMIT, HOST_RETRIES));
        }
    }
}

#[test]
fn enabled_hover_deduplicates_by_message_id_and_publishes_cache_before_redraw() {
    let preview = preview();
    let mut stock = StockRead::default();
    let mut disabled = Lookups::start(false);
    disabled.bind_route(Some(preview.view.route));
    stock.hover(&mut disabled, preview);
    assert!(stock.requests.is_empty());

    let mut lookups = running(preview);
    let mut duplicate = preview;
    duplicate.reference.channel = id(6);
    stock.hover(&mut lookups, preview);
    stock.hover(&mut lookups, preview);
    stock.hover(&mut lookups, duplicate);
    assert_eq!(stock.requests.len(), 1);
    let (request, limit, retries) = stock.requests.pop().unwrap();
    assert_eq!(request.preview(), preview);
    assert_eq!((limit, retries), (1, 2));

    let mut cache = Cache::default();
    let publication = lookups
        .complete(&request, found(preview.reference))
        .unwrap();
    assert_eq!(publication.publish(Some(preview), &mut cache), Ok(true));
    assert_eq!(
        cache.events,
        [
            Event::Stored(preview.reference, "synthetic reply"),
            Event::Redrawn(preview),
        ]
    );
    assert!(
        lookups
            .complete(&request, found(preview.reference))
            .is_none()
    );
}

#[test]
fn denied_empty_neighbor_or_wrong_channel_leaves_the_preview_unloaded_and_retryable() {
    let preview = preview();
    let mut lookups = running(preview);
    for result in [
        StockReply::Denied,
        StockReply::Empty,
        StockReply::Unavailable,
        StockReply::ConfirmedUnavailable {
            reference: Reference {
                message: id(6),
                ..preview.reference
            },
        },
        StockReply::ConfirmedUnavailable {
            reference: Reference {
                channel: id(7),
                ..preview.reference
            },
        },
        found(Reference {
            message: id(6),
            ..preview.reference
        }),
        found(Reference {
            channel: id(7),
            ..preview.reference
        }),
    ] {
        let request = lookups.hover(preview).unwrap();
        assert!(lookups.complete(&request, result).is_none());
    }
    assert!(lookups.hover(preview).is_some());
}

#[test]
fn switched_account_cannot_publish_or_clear_a_new_request() {
    let before = preview();
    let new_route = Route {
        account_session: id(10),
        ..before.view.route
    };
    let mut lookups = running(before);
    let old = lookups.hover(before).unwrap();
    lookups.bind_route(Some(new_route));
    assert!(lookups.hover(before).is_none());
    let next = UnloadedPreview {
        view: View {
            route: new_route,
            ..before.view
        },
        ..before
    };
    let request = lookups.hover(next).unwrap();
    assert!(!lookups.cancel(&old));
    assert!(lookups.complete(&old, found(before.reference)).is_none());
    assert!(lookups.hover(next).is_none());
    assert!(lookups.complete(&request, found(next.reference)).is_some());
}

#[test]
fn a_publication_requires_the_same_live_unloaded_preview() {
    let preview = preview();
    let mut lookups = running(preview);
    let mut cache = Cache::default();
    let mut replaced = preview;
    replaced.view.generation = id(11);
    let mut changed_reference = preview;
    changed_reference.reference.message = id(12);
    for current in [None, Some(replaced), Some(changed_reference)] {
        let request = lookups.hover(preview).unwrap();
        let publication = lookups
            .complete(&request, found(preview.reference))
            .unwrap();
        assert_eq!(publication.publish(current, &mut cache), Ok(false));
    }
    assert!(cache.events.is_empty());
}

#[test]
fn refused_or_cancelled_read_releases_only_its_own_reservation() {
    let before = preview();
    let mut other = before;
    other.view.generation = id(20);
    other.reference.message = id(21);

    let mut lookups = running(before);
    let refused = lookups.hover(before).unwrap();
    assert!(lookups.cancel(&refused));
    let stale = lookups.hover(before).unwrap();
    let survivor = lookups.hover(other).unwrap();
    lookups.release_view(before.view);
    assert!(lookups.hover(before).is_none());
    assert!(lookups.cancel(&stale));
    let fresh = lookups.hover(before).unwrap();
    assert!(!lookups.cancel(&refused));
    assert!(!lookups.cancel(&stale));
    assert!(lookups.hover(other).is_none());
    assert!(lookups.cancel(&survivor));

    lookups.stop();
    lookups.bind_route(Some(before.view.route));
    assert!(lookups.complete(&fresh, found(before.reference)).is_none());
    assert!(lookups.hover(before).is_none());
}

#[test]
fn failed_cache_write_skips_redraw_and_allows_later_hover() {
    let preview = preview();
    let mut lookups = running(preview);
    let request = lookups.hover(preview).unwrap();
    let publication = lookups
        .complete(&request, found(preview.reference))
        .unwrap();
    let mut cache = Cache {
        fail: true,
        ..Cache::default()
    };
    assert_eq!(
        publication.publish(Some(preview), &mut cache),
        Err("unavailable cache")
    );
    assert!(cache.events.is_empty());
    assert!(lookups.hover(preview).is_some());
}

#[test]
fn confirmed_unavailable_updates_only_the_current_reference_preview() {
    let preview = preview();
    let mut lookups = running(preview);
    let mut cache = Cache {
        supports_unavailable: true,
        ..Cache::default()
    };
    let request = lookups.hover(preview).unwrap();
    let publication = lookups
        .complete(
            &request,
            StockReply::ConfirmedUnavailable {
                reference: preview.reference,
            },
        )
        .unwrap();

    assert_eq!(publication.publish(Some(preview), &mut cache), Ok(true));
    assert_eq!(
        cache.events,
        [
            Event::PreviewUnavailable(preview.reference),
            Event::Redrawn(preview)
        ]
    );
}

#[test]
fn confirmed_unavailable_skips_redraw_when_stale_unsupported_or_rejected() {
    let preview = preview();
    let mut lookups = running(preview);
    let replaced = UnloadedPreview {
        view: View {
            generation: id(24),
            ..preview.view
        },
        ..preview
    };
    let changed_reference = UnloadedPreview {
        reference: Reference {
            message: id(25),
            ..preview.reference
        },
        ..preview
    };
    for (current, supports, fail, expected) in [
        (None, true, true, Ok(false)),
        (Some(replaced), true, true, Ok(false)),
        (Some(changed_reference), true, true, Ok(false)),
        (Some(preview), false, false, Ok(false)),
        (Some(preview), true, true, Err("unavailable cache")),
    ] {
        let request = lookups.hover(preview).unwrap();
        let publication = lookups
            .complete(
                &request,
                StockReply::ConfirmedUnavailable {
                    reference: preview.reference,
                },
            )
            .unwrap();
        let mut cache = Cache {
            supports_unavailable: supports,
            fail,
            ..Cache::default()
        };
        assert_eq!(publication.publish(current, &mut cache), expected);
        assert!(cache.events.is_empty());
    }
    assert!(lookups.hover(preview).is_some());
}
