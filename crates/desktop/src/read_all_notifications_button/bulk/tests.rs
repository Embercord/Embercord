use super::*;
use embercord_features::read_all_notifications_button::ChannelAck;

fn ack(channel: u64, message: Option<u64>) -> ChannelAck {
    ChannelAck {
        channel_id: NonZeroU64::new(channel).unwrap(),
        message_id: message.and_then(NonZeroU64::new),
        read_state_type: CHANNEL_READ_STATE,
    }
}

#[test]
fn compares_native_concrete_pairs_without_rewriting_the_input_order() {
    let request = BulkAck {
        context: Context::App,
        channels: vec![
            ack(8, Some(21)),
            ack(4, None),
            ack(8, Some(21)),
            ack(2, Some(13)),
        ],
    };
    let (channels, pairs) = captured_channels(&request).unwrap();
    assert_eq!(
        channels.iter().map(|id| id.get()).collect::<Vec<_>>(),
        [8, 4, 8, 2]
    );
    assert!(matches_projection(
        &pairs,
        &[
            ChannelMessage {
                channel: 2,
                message: 13
            },
            ChannelMessage {
                channel: 8,
                message: 21
            },
        ]
    ));
    assert!(!matches_projection(
        &pairs,
        &[
            ChannelMessage {
                channel: 8,
                message: 21
            },
            ChannelMessage {
                channel: 8,
                message: 21
            },
        ]
    ));
}

#[test]
fn rejects_changed_missing_or_newly_concrete_last_messages() {
    let request = BulkAck {
        context: Context::App,
        channels: vec![ack(8, Some(21)), ack(4, None)],
    };
    let (_, pairs) = captured_channels(&request).unwrap();
    assert!(!matches_projection(&pairs, &[]));
    assert!(!matches_projection(
        &pairs,
        &[ChannelMessage {
            channel: 8,
            message: 22
        }]
    ));
    assert!(!matches_projection(
        &pairs,
        &[
            ChannelMessage {
                channel: 8,
                message: 21
            },
            ChannelMessage {
                channel: 4,
                message: 30
            },
        ]
    ));
}

#[test]
fn preserves_empty_input_and_rejects_other_read_state_kinds() {
    let mut request = BulkAck {
        context: Context::App,
        channels: Vec::new(),
    };
    let (ids, expected) = captured_channels(&request).unwrap();
    assert!(ids.is_empty());
    assert!(matches_projection(&expected, &[]));

    let mut wrong_kind = ack(4, None);
    wrong_kind.read_state_type = 1;
    request.channels.push(wrong_kind);
    assert!(captured_channels(&request).is_none());
}
