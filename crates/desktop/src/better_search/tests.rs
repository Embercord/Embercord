use super::*;
use embercord_features::better_search::QueryValue;
use std::cell::Cell;

const EDITOR: EditorOwner = EditorOwner {
    window: 10,
    editor: 20,
    map: 30,
    generation: NonZeroU64::MIN,
};
const ACTIVE: Handoff = Handoff {
    enabled_at_startup: true,
};
const DISABLED: Handoff = Handoff {
    enabled_at_startup: false,
};

#[test]
fn retained_header_rules_exclude_friends_chat_and_replaced_editors() {
    let model = RawEntity {
        lo: 7,
        hi: 2,
        rest: [12, 3, 4],
    };
    let evidence = ModelEvidence {
        class: Evidence::KnownSearch,
        callback_bits: 1,
        healthy: true,
        header_search: true,
    };
    let owner = header_owner(11, 5, &model, evidence).unwrap();
    assert!(evidence.class.is_known_ineligible());
    let list = ACTIVE.filter_suggestions(owner, || header_owner(11, 5, &model, evidence));
    assert_eq!(list.len(), 10);
    assert_eq!(list, FILTERS);
    for other in [
        ModelEvidence {
            header_search: false,
            ..evidence
        },
        ModelEvidence {
            class: Evidence::ProvedOrdinary,
            ..evidence
        },
        ModelEvidence {
            class: Evidence::OwnedNativeField,
            ..evidence
        },
        ModelEvidence {
            healthy: false,
            ..evidence
        },
    ] {
        assert!(header_owner(11, 5, &model, other).is_none());
    }
    for next in [
        header_owner(12, 5, &model, evidence),
        header_owner(11, 6, &model, evidence),
        header_owner(11, 5, &RawEntity { hi: 3, ..model }, evidence),
        header_owner(
            11,
            5,
            &RawEntity {
                rest: [13, 3, 4],
                ..model
            },
            evidence,
        ),
        header_owner(11, 0, &model, evidence),
    ] {
        assert!(ACTIVE.filter_suggestions(owner, || next).is_empty());
    }
    assert!(
        DISABLED
            .filter_suggestions(owner, || Some(owner))
            .is_empty()
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stock<'a> {
    HasLink,
    FreeText(&'a str),
}

#[derive(Default)]
struct Recorder<'a>(Vec<Vec<QueryTerm<'a, Stock<'a>>>>);

impl<'a> Recorder<'a> {
    fn record(&mut self, terms: Vec<QueryTerm<'a, Stock<'a>>>) {
        self.0.push(terms);
    }
}

fn current() -> Option<EditorOwner> {
    Some(EDITOR)
}

fn answer(input: &str) -> AnswerToken<'_> {
    let (filter, _) = ACTIVE.filter_at(EDITOR, input, current).unwrap();
    ACTIVE.answer_at(filter, current).unwrap().0
}

#[test]
fn the_mixed_editor_hands_off_stock_and_exact_custom_query_types_once() {
    // The host fixture already recognized has:link and owns the free text.
    let input = "has:link includeNSFW:TRUE slop:0 commandId:00123456789012345678 example";
    let tail = input.strip_prefix("has:link ").unwrap();
    assert!(ACTIVE.filter_at(EDITOR, input, current).is_none());
    let mut tokens = vec![EditorToken::Stock(Stock::HasLink)];
    let mut cursor = tail;
    for (key, answer_type, text) in [
        ("includeNSFW:", "ANSWER_INCLUDE_NSFW", "TRUE"),
        ("slop:", "ANSWER_SLOP", "0"),
        ("commandId:", "ANSWER_COMMAND_ID", "00123456789012345678"),
    ] {
        let (filter, _) = ACTIVE.filter_at(EDITOR, cursor, current).unwrap();
        assert_eq!(filter.text(), key);
        let (answer, rest) = ACTIVE.answer_at(filter, current).unwrap();
        assert_eq!((answer.answer_type(), answer.text()), (answer_type, text));
        tokens.push(EditorToken::Custom(answer));
        cursor = rest.strip_prefix(' ').unwrap();
    }
    tokens.push(EditorToken::Stock(Stock::FreeText(cursor)));

    let mut recorder = Recorder::default();
    assert!(ACTIVE.record_query(EDITOR, tokens, current, |terms| recorder.record(terms)));
    assert_eq!(
        recorder.0,
        [vec![
            QueryTerm::Stock(Stock::HasLink),
            QueryTerm::Custom(QueryField {
                key: "include_nsfw",
                value: QueryValue::Boolean(false)
            }),
            QueryTerm::Custom(QueryField {
                key: "slop",
                value: QueryValue::Number(0)
            }),
            QueryTerm::Custom(QueryField {
                key: "command_id",
                value: QueryValue::Text("00123456789012345678"),
            }),
            QueryTerm::Stock(Stock::FreeText("example")),
        ]]
    );
}

#[test]
fn custom_matching_leaves_suffixes_and_incomplete_answers_to_the_host() {
    let (filter, rest) = ACTIVE
        .filter_at(EDITOR, "SlOp: \t0.5 has:link", current)
        .unwrap();
    assert_eq!(filter.rule().filter_type, "FILTER_SLOP");
    assert_eq!(rest, " \t0.5 has:link");
    let (answer, tail) = ACTIVE.answer_at(filter, current).unwrap();
    assert_eq!(answer.text(), " \t0");
    assert_eq!(tail, ".5 has:link");

    let (incomplete, tail) = ACTIVE
        .filter_at(EDITOR, "commandId: has:link", current)
        .unwrap();
    assert_eq!(tail, " has:link");
    assert!(ACTIVE.answer_at(incomplete, current).is_none());
}

#[test]
fn active_autocomplete_keeps_source_order_and_scope() {
    let filters = ACTIVE.filter_suggestions(EDITOR, current);
    assert_eq!(filters, FILTERS);
    assert_eq!(filters.len(), 10);
    let (embed, _) = ACTIVE.filter_at(EDITOR, "embedType:VI", current).unwrap();
    assert_eq!(
        ACTIVE.answer_suggestions(embed, "VI", 5, current),
        ["video"]
    );
    let (boolean, _) = ACTIVE.filter_at(EDITOR, "includeNsfw:", current).unwrap();
    assert_eq!(
        ACTIVE.answer_suggestions(boolean, "unrelated", 0, current),
        ["true", "false"]
    );

    let changed = EditorOwner {
        editor: 21,
        ..EDITOR
    };
    assert!(
        ACTIVE
            .filter_suggestions(EDITOR, || Some(changed))
            .is_empty()
    );
    assert!(
        ACTIVE
            .answer_suggestions(embed, "VI", 5, || Some(changed))
            .is_empty()
    );
    assert!(ACTIVE.answer_at(embed, || Some(changed)).is_none());
    assert!(
        DISABLED
            .answer_suggestions(embed, "VI", 5, || panic!("disabled"))
            .is_empty()
    );
}

#[test]
fn disabled_editor_retains_the_stock_path_without_custom_terms() {
    assert!(
        DISABLED
            .filter_at(EDITOR, "slop:0", || panic!("disabled"))
            .is_none()
    );
    assert!(
        DISABLED
            .filter_suggestions(EDITOR, || panic!("disabled"))
            .is_empty()
    );
    let stock = [
        EditorToken::Stock(Stock::HasLink),
        EditorToken::Custom(answer("slop:0")),
    ];
    let mut recorder = Recorder::default();
    assert!(DISABLED.record_query(EDITOR, stock, current, |terms| recorder.record(terms)));
    assert_eq!(recorder.0, [vec![QueryTerm::Stock(Stock::HasLink)]]);
}

#[test]
fn owner_change_before_recording_or_older_tokens_cannot_reach_the_recorder() {
    let newer = EditorOwner {
        generation: NonZeroU64::new(2).unwrap(),
        ..EDITOR
    };
    let other_window = EditorOwner {
        window: 11,
        ..EDITOR
    };
    let other_map = EditorOwner { map: 31, ..EDITOR };
    let candidate = answer("slop:0");
    for owner in [None, Some(other_window), Some(other_map)] {
        assert!(!ACTIVE.record_query(
            EDITOR,
            [
                EditorToken::Stock(Stock::HasLink),
                EditorToken::Custom(candidate)
            ],
            || owner,
            |_| panic!("different current scope"),
        ));
    }
    let live = Cell::new(Some(EDITOR));
    let tokens = [
        EditorToken::Stock(Stock::HasLink),
        EditorToken::Custom(candidate),
    ];
    let tokens = tokens.into_iter().inspect(|_| live.set(Some(newer)));
    assert!(!ACTIVE.record_query(EDITOR, tokens, || live.get(), |_| panic!("stale revision")));
    assert!(!ACTIVE.record_query(
        newer,
        [
            EditorToken::Stock(Stock::HasLink),
            EditorToken::Custom(candidate)
        ],
        || live.get(),
        |_| panic!("old token"),
    ));
}

#[test]
fn duplicate_custom_terms_reach_the_host_in_order_for_its_collection_rules() {
    let first = answer("embedProvider:YouTube");
    let second = answer("embedProvider:Vimeo");
    let tokens = [
        EditorToken::Custom(first),
        EditorToken::Stock(Stock::HasLink),
        EditorToken::Custom(second),
        EditorToken::Custom(first),
    ];
    let mut recorder = Recorder::default();
    assert!(ACTIVE.record_query(EDITOR, tokens, current, |terms| recorder.record(terms)));
    assert_eq!(
        recorder.0,
        [vec![
            QueryTerm::Custom(QueryField {
                key: "embed_provider",
                value: QueryValue::Text("YouTube")
            }),
            QueryTerm::Stock(Stock::HasLink),
            QueryTerm::Custom(QueryField {
                key: "embed_provider",
                value: QueryValue::Text("Vimeo")
            }),
            QueryTerm::Custom(QueryField {
                key: "embed_provider",
                value: QueryValue::Text("YouTube")
            }),
        ]]
    );
}
