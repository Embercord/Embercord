//! Synthetic, host-owned event bodies. These tests never open a Discord connection.
use embercord_features::no_track::{
    Options,
    analytics_json::AnalyticsJson::{self, Batch, Event},
    delivery::Dispatch,
};
use std::borrow::Cow;

const LAUNCH: &str =
    r#"{"type":"launch_game","properties":{"label":"\u0061","n":1234567890123456789012345}}"#;
const OTHER: &str = r#"{"type":"unrelated","properties":{"context":"stream"}}"#;
const SENDER: &str = r#"{"type":"video_stream_started","properties":{"context":"stream","participant_type":"sender"}}"#;
const RECEIVER: &str = r#"{"type":"video_stream_ended","properties":{"context":"stream","participant_type":"receiver"}}"#;

fn body(events: &[&str]) -> String {
    format!(
        r#"{{ "format":1, "events": [ {} ], "end":true }}"#,
        events.join(" , ")
    )
}

fn expected() -> String {
    format!(r#"{{ "format":1, "events": [{LAUNCH},{SENDER}], "end":true }}"#)
}

fn denied(options: Options, input: AnalyticsJson<'_>) {
    let result = options.dispatch_analytics_json(input, |_| -> () { panic!("sender called") });
    assert_eq!(result, Dispatch::Suppressed);
}

#[test]
fn mixed_batch_keeps_only_the_badge_records_and_rechecks_after_opt_out() {
    let text = body(&[OTHER, LAUNCH, RECEIVER, SENDER, OTHER]);
    let policy = Options::default();
    let result = policy.dispatch_analytics_json(Batch(&text), |filtered| {
        assert_eq!(filtered, expected());
        Err::<(), _>(filtered.into_owned())
    });
    let Dispatch::Forwarded(Err(retry)) = result else {
        panic!("lost retry")
    };
    assert!(matches!(
        policy.dispatch_analytics_json(Batch(&retry), |s| s),
        Dispatch::Forwarded(Cow::Borrowed(s)) if s == retry
    ));
    let strict = Options {
        allow_badge_tracking: false,
        ..policy
    };
    denied(strict, Batch(&retry));
    denied(strict, Event(LAUNCH));
    for badges in [true, false] {
        let open = Options {
            disable_analytics: false,
            allow_badge_tracking: badges,
        };
        assert!(matches!(
            open.dispatch_analytics_json(Batch(&text), |s| s),
            Dispatch::Forwarded(Cow::Borrowed(s)) if s == text
        ));
    }
}

#[test]
fn reject_ambiguous_malformed_or_empty_reports_without_constructing_a_request() {
    let policy = Options::default();
    for invalid in [
        "",
        "{}",
        "null",
        r#"{"events":[]}"#,
        r#"{"events":"launch_game"}"#,
        r#"{"events":[null, 27, false]}"#,
        r#"{"events":[{"type":"launch_game"}],"\u0065vents":[]}"#,
        r#"{"events":[{"type":"launch_game"}],"end":true} trailing"#,
        r#"[[{"type":"launch_game"}]]"#,
        r#"{"events":[{"type":"launch_game"}"#,
    ] {
        denied(policy, Batch(invalid));
    }
    for invalid in [
        OTHER,
        RECEIVER,
        r#"["launch_game",{},null]"#,
        r#"{"type":"launch_game","events":[{"type":"unrelated"}]}"#,
        r#"{"type":"launch_game","t\u0079pe":"unrelated"}"#,
        r#"{"type":"launch_game","properties":{},"properties":{}}"#,
        r#"{"type":"media_session_joined","properties":{"context":"stream","context":"call"}}"#,
        r#"{"type":"media_session_joined","properties":{"context":"stream","participant_type":"sender","participant_type":"receiver"}}"#,
        r#"{"type":"video_stream_started","properties":["stream"]}"#,
        r#"{"type":"video_stream_started","properties":{"context":"stream","participant_type":"\u0072eceiver"}}"#,
    ] {
        denied(policy, Event(invalid));
        denied(policy, Batch(&body(&[invalid])));
    }
}

#[test]
fn exact_stream_conditions_and_game_names_match_in_both_formats() {
    let policy = Options::default();
    let verify = |event: &str, allow: bool| {
        let batch = body(&[event]);
        for (input, exact) in [(Event(event), event), (Batch(&batch), batch.as_str())] {
            match policy.dispatch_analytics_json(input, |s| s) {
                Dispatch::Forwarded(Cow::Borrowed(s)) => assert!(allow && s == exact),
                Dispatch::Suppressed => assert!(!allow),
                _ => panic!("rewrote an untouched record"),
            }
        }
    };
    verify(LAUNCH, true);
    verify(r#"{"type":"running_game_heartbeat"}"#, true);
    verify(r#"{"type":"Launch_game"}"#, false);
    for name in [
        "media_session_joined",
        "video_stream_started",
        "video_stream_ended",
    ] {
        for (fields, allow) in [
            (r#"{"context":"stream"}"#, true),
            (r#"{"context":"stream","participant_type":"sender"}"#, true),
            (
                r#"{"context":"stream","participant_type":"receiver"}"#,
                false,
            ),
            (r#"{"context":"stream","participant_type":null}"#, true),
            (r#"{"context":"stream","participant_type":1}"#, true),
            (r#"{"context":"call"}"#, false),
            (r#"{"context":"Stream"}"#, false),
            (r#"{"context":null}"#, false),
            ("{}", false),
        ] {
            verify(
                &format!(r#"{{"type":"{name}","properties":{fields}}}"#),
                allow,
            );
        }
    }
}

#[test]
#[ignore = "explicit synthetic batch check with a local TCP receiver"]
fn loopback_receives_the_exact_filtered_json() {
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
    let text = body(&[OTHER, LAUNCH, RECEIVER, SENDER, OTHER]);
    let strict = Options {
        allow_badge_tracking: false,
        ..Options::default()
    };
    let open = Options {
        disable_analytics: false,
        ..Options::default()
    };
    for (options, input, pass) in [
        (Options::default(), Batch(&text), true),
        (strict, Batch(&text), false),
        (Options::default(), Event(RECEIVER), false),
        (Options::default(), Event(SENDER), true),
        (open, Batch(&text), true),
    ] {
        match options.dispatch_analytics_json(input, |s| writeln!(tx, "{s}")) {
            Dispatch::Forwarded(result) => {
                assert!(pass);
                result.unwrap();
            }
            Dispatch::Suppressed => assert!(!pass),
        }
    }
    tx.shutdown(Shutdown::Write).unwrap();
    let mut delivered = String::new();
    rx.take(8192).read_to_string(&mut delivered).unwrap();
    assert_eq!(delivered, format!("{}\n{SENDER}\n{text}\n", expected()));
    eprintln!(
        "127.0.0.1 exact JSON match: mixed 5 -> 2, opt-out 5 -> 0, receiver 0, sender 1, blocking off 5 -> 5"
    );
}
