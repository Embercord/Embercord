//! Only synthetic records and numeric markers. No client, profile, environment URL or payload.
use embercord_features::no_track::{
    BadgeProperties, Options,
    delivery::{Dispatch, OptionalReport, Submission},
};
use std::cell::RefCell;

struct Record<'a> {
    marker: u8,
    kind: Submission<'static>,
    cancelled: &'a RefCell<Vec<u8>>,
}

impl OptionalReport for Record<'_> {
    fn submission(&self) -> Submission<'_> {
        self.kind
    }

    fn suppressed(&mut self) {
        self.cancelled.borrow_mut().push(self.marker);
    }
}

fn reports(cancelled: &RefCell<Vec<u8>>) -> Vec<Record<'_>> {
    use Submission::*;
    let stream = |participant_type| Analytics {
        name: b"video_stream_started",
        properties: BadgeProperties {
            context: Some(b"stream"),
            participant_type,
        },
    };
    [
        Analytics {
            name: b"launch_game",
            properties: BadgeProperties::default(),
        },
        Metrics,
        stream(Some(b"receiver")),
        CrashReport,
        stream(Some(b"sender")),
        Sentry,
        Analytics {
            name: b"unrelated",
            properties: BadgeProperties::default(),
        },
        Unclassified,
        stream(None),
        IndivisibleAnalytics,
    ]
    .into_iter()
    .zip(1..)
    .map(|(kind, marker)| Record {
        marker,
        kind,
        cancelled,
    })
    .collect()
}

#[test]
fn retry_uses_current_policy_and_cancels_each_rejected_item_once() {
    let cancelled = RefCell::new(Vec::new());
    let open = Options {
        disable_analytics: false,
        ..Options::default()
    };
    let failed = open.dispatch_batch(reports(&cancelled), |items| {
        assert_eq!(
            items.iter().map(|r| r.marker).collect::<Vec<_>>(),
            [1, 3, 5, 7, 9, 10]
        );
        Err::<(), _>(("temporary failure", items))
    });
    let Dispatch::Forwarded(Err(("temporary failure", retry))) = failed else {
        panic!("lost sender error or retry records")
    };
    assert_eq!(*cancelled.borrow(), [2, 4, 6, 8]);
    let Dispatch::Forwarded(survivors) = Options::default().dispatch_batch(retry, |r| r) else {
        panic!("valid badge events were lost")
    };
    assert_eq!(
        survivors.iter().map(|r| r.marker).collect::<Vec<_>>(),
        [1, 5, 9]
    );
    assert_eq!(*cancelled.borrow(), [2, 4, 6, 8, 3, 7, 10]);
    let strict = Options {
        allow_badge_tracking: false,
        ..Options::default()
    };
    assert_eq!(
        strict.dispatch_batch(survivors, |_| -> () {
            panic!("opened sender after opt-out")
        }),
        Dispatch::Suppressed
    );
    assert_eq!(*cancelled.borrow(), [2, 4, 6, 8, 3, 7, 10, 1, 5, 9]);
    assert_eq!(
        open.dispatch_batch(Vec::<Record>::new(), |_| -> () {
            panic!("sent an empty batch")
        }),
        Dispatch::Suppressed
    );
}

#[test]
fn whole_batch_fallback_does_not_change_the_saved_badge_exception() {
    let policy = Options::default();
    let cancelled = RefCell::new(Vec::new());
    let batch = Record {
        marker: 10,
        kind: Submission::IndivisibleAnalytics,
        cancelled: &cancelled,
    };
    assert_eq!(policy.dispatch(batch, |_| "sent"), Dispatch::Suppressed);
    assert_eq!(*cancelled.borrow(), [10]);
    assert!(policy.allow_badge_tracking);
    assert!(policy.permits(Submission::Analytics {
        name: b"launch_game",
        properties: BadgeProperties::default(),
    }));
}

#[test]
fn full_block_does_not_read_event_metadata_even_on_a_retry() {
    struct Opaque<'a>(&'a std::cell::Cell<usize>);
    impl OptionalReport for Opaque<'_> {
        fn submission(&self) -> Submission<'_> {
            panic!("full blocking must not inspect a payload")
        }
        fn suppressed(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let complete = std::cell::Cell::new(0);
    let policy = Options {
        disable_analytics: true,
        allow_badge_tracking: false,
    };
    assert_eq!(
        policy.dispatch(Opaque(&complete), |_| true),
        Dispatch::Suppressed
    );
    let retry = vec![Opaque(&complete), Opaque(&complete)];
    assert_eq!(policy.dispatch_batch(retry, |_| true), Dispatch::Suppressed);
    assert_eq!(complete.get(), 3);
}

#[test]
fn cancellation_precedes_drop_and_never_appears_as_upload_success() {
    struct Pending<'a>(&'a RefCell<Vec<&'static str>>);
    impl OptionalReport for Pending<'_> {
        fn submission(&self) -> Submission<'_> {
            Submission::Unclassified
        }
        fn suppressed(&mut self) {
            self.0.borrow_mut().push("cancelled");
        }
    }
    impl Drop for Pending<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push("dropped");
        }
    }
    let log = RefCell::new(vec![]);
    let status = Options::default().dispatch(Pending(&log), |_| "uploaded");
    assert_eq!(status, Dispatch::Suppressed);
    assert_eq!(*log.borrow(), ["cancelled", "dropped"]);
}

#[test]
#[ignore = "explicit, local TCP receiver only"]
fn loopback_sender_receives_only_permitted_records() {
    use std::{
        io::{Read, Write},
        net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
        time::Duration,
    };
    let timeout = Duration::from_secs(3);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut tx = TcpStream::connect_timeout(&listener.local_addr().unwrap(), timeout).unwrap();
    tx.set_write_timeout(Some(timeout)).unwrap();
    let (rx, peer) = listener.accept().unwrap();
    assert_eq!(peer, tx.local_addr().unwrap());
    drop(listener);
    rx.set_read_timeout(Some(timeout)).unwrap();
    let mut expected = Vec::new();
    let mut forwarded = 0;
    for (block, badges, allowed) in [
        (true, true, &[1, 5, 9][..]),
        (true, false, &[][..]),
        (false, true, &[1, 3, 5, 7, 9, 10][..]),
        (false, false, &[1, 3, 5, 7, 9, 10][..]),
    ] {
        let options = Options {
            disable_analytics: block,
            allow_badge_tracking: badges,
        };
        let cancelled = RefCell::new(vec![]);
        for item in reports(&cancelled) {
            let marker = item.marker;
            let outcome = options.dispatch(item, |item| tx.write_all(&[item.marker]));
            match outcome {
                Dispatch::Forwarded(result) => {
                    result.unwrap();
                    assert!(allowed.contains(&marker));
                }
                Dispatch::Suppressed => assert!(!allowed.contains(&marker)),
            }
        }
        let outcome = options.dispatch_batch(reports(&cancelled), |batch| {
            assert!(!batch.is_empty());
            let bytes: Vec<_> = batch.into_iter().map(|r| r.marker).collect();
            tx.write_all(&bytes)
        });
        match outcome {
            Dispatch::Forwarded(result) => result.unwrap(),
            Dispatch::Suppressed => assert!(allowed.is_empty()),
        }
        assert_eq!(cancelled.borrow().len(), 2 * (10 - allowed.len()));
        // Independent expected bytes for one-at-a-time and batched delivery.
        expected.extend_from_slice(allowed);
        expected.extend_from_slice(allowed);
        forwarded += 2 * allowed.len();
        // Positive boundary marker, including the case with no permitted records.
        tx.write_all(&[0xff]).unwrap();
        expected.push(0xff);
    }
    tx.shutdown(Shutdown::Write).unwrap();
    let mut received = Vec::new();
    rx.take(128).read_to_end(&mut received).unwrap();
    assert_eq!(received, expected);
    assert_eq!(forwarded, 30);
    eprintln!(
        "127.0.0.1: 80 synthetic records, 30 allowed, 50 suppressed, 4 controls. Indivisible analytics suppressed with either badge setting when blocking is on."
    );
}
