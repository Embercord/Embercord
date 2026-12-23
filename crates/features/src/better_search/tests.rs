use super::*;

fn filter(input: &str) -> &'static Filter {
    match_filter(input).unwrap().0
}

#[test]
fn filter_metadata_and_anchored_keys_match_the_recovered_order() {
    let rules: Vec<_> = FILTERS
        .iter()
        .map(|filter| {
            (
                filter.filter_type,
                filter.answer_type,
                filter.filter_key,
                filter.query_key,
            )
        })
        .collect();
    assert_eq!(
        rules,
        [
            (
                "FILTER_INCLUDE_NSFW",
                "ANSWER_INCLUDE_NSFW",
                "includeNsfw:",
                "include_nsfw"
            ),
            (
                "FILTER_REPLIED_TO_MESSAGE_ID",
                "ANSWER_REPLIED_TO_MESSAGE_ID",
                "repliedToMessageId:",
                "replied_to_message_id"
            ),
            (
                "FILTER_REPLIED_TO_USER_ID",
                "ANSWER_REPLIED_TO_USER_ID",
                "repliedToUserId:",
                "replied_to_user_id"
            ),
            (
                "FILTER_MENTIONS_ROLE_ID",
                "ANSWER_MENTIONS_ROLE_ID",
                "mentionsRoleId:",
                "mentions_role_id"
            ),
            (
                "FILTER_MENTION_EVERYONE",
                "ANSWER_MENTION_EVERYONE",
                "mentionEveryone:",
                "mention_everyone"
            ),
            (
                "FILTER_EMBED_TYPE",
                "ANSWER_EMBED_TYPE",
                "embedType:",
                "embed_type"
            ),
            (
                "FILTER_EMBED_PROVIDER",
                "ANSWER_EMBED_PROVIDER",
                "embedProvider:",
                "embed_provider"
            ),
            (
                "FILTER_COMMAND_ID",
                "ANSWER_COMMAND_ID",
                "commandId:",
                "command_id"
            ),
            (
                "FILTER_COMMAND_NAME",
                "ANSWER_COMMAND_NAME",
                "commandName:",
                "command_name"
            ),
            ("FILTER_SLOP", "ANSWER_SLOP", "slop:", "slop"),
        ]
    );
    for filter in FILTERS {
        assert_eq!(filter.filter_key.strip_suffix(':'), Some(filter.plain_text));
    }
    let (active, rest) = match_filter("InClUdEnSfW: true has:link").unwrap();
    assert_eq!(active.plain_text, "includeNsfw");
    assert_eq!(rest, " true has:link");
    assert!(match_filter(" includeNsfw:true").is_none());
    assert!(match_filter("includeNsfw").is_none());
    assert!(match_filter("has:link").is_none());
}

#[test]
fn boolean_regex_is_case_insensitive_but_lowercase_true_is_the_only_true_value() {
    let nsfw = filter("includeNsfw:");
    assert_eq!(nsfw.match_answer(" \tTRUEish"), Some(" \tTRUE"));
    assert_eq!(nsfw.match_answer("fAlSe-other"), Some("fAlSe"));
    assert_eq!(nsfw.match_answer("truth"), None);
    for (matched, value) in [
        (" true ", true),
        ("TRUE", false),
        ("True", false),
        ("false", false),
    ] {
        assert_eq!(
            project_custom(true, nsfw.answer_type, matched),
            Some(QueryField {
                key: "include_nsfw",
                value: QueryValue::Boolean(value)
            })
        );
    }
    assert!(project_custom(true, nsfw.answer_type, "trueish").is_none());
    assert!(project_custom(true, "answer_include_nsfw", "true").is_none());
}

#[test]
fn id_and_word_answers_preserve_text_and_source_whitespace() {
    let id = filter("commandId:");
    assert_eq!(
        id.match_answer(" 00123456789012345678,after"),
        Some(" 00123456789012345678")
    );
    assert_eq!(
        id.match_answer("12345678901234567é"),
        Some("12345678901234567")
    );
    for input in [
        "1234567890123456",
        "123456789012345678901",
        "12345678901234567A",
        "12345678901234567_",
        "１２３４５６７８９０１２３４５６７",
    ] {
        assert_eq!(id.match_answer(input), None, "{input:?}");
    }
    assert_eq!(
        project_custom(true, id.answer_type, "\u{FEFF}00123456789012345678\u{00A0}"),
        Some(QueryField {
            key: "command_id",
            value: QueryValue::Text("00123456789012345678")
        })
    );

    let word = filter("embedProvider:");
    assert_eq!(
        word.match_answer("\u{00A0}YouTube:HD\u{2028}other"),
        Some("\u{00A0}YouTube:HD")
    );
    assert_eq!(
        word.match_answer("\u{FEFF}Mixed\u{0085}Case"),
        Some("\u{FEFF}Mixed\u{0085}Case")
    );
    assert_eq!(word.match_answer("\u{FEFF}\u{2028}"), None);
    assert_eq!(
        project_custom(true, word.answer_type, " YouTube:HD "),
        Some(QueryField {
            key: "embed_provider",
            value: QueryValue::Text("YouTube:HD")
        })
    );
}

#[test]
fn slop_requires_the_exact_range_and_source_word_boundary() {
    let slop = filter("slop:");
    for value in ["0", "1", "9", "10", "99", "100"] {
        assert_eq!(slop.match_answer(value), Some(value));
        assert_eq!(
            project_custom(true, slop.answer_type, value),
            Some(QueryField {
                key: "slop",
                value: QueryValue::Number(value.parse().unwrap())
            })
        );
    }
    for value in ["-1", "+1", "00", "01", "101", "1000", "0a", "10_"] {
        assert_eq!(slop.match_answer(value), None, "{value:?}");
    }
    assert_eq!(slop.match_answer(" 0.5"), Some(" 0"));
    assert_eq!(slop.match_answer("100, has:link"), Some("100"));
    assert_eq!(slop.match_answer("99ß"), Some("99"));
}

#[test]
fn boolean_and_embed_completions_keep_their_distinct_source_rules() {
    for name in ["includeNsfw:", "mentionEveryone:"] {
        assert_eq!(filter(name).completions("no-match", 0), ["true", "false"]);
        assert_eq!(filter(name).completions("FALSE", 1), ["true", "false"]);
    }
    let embed = filter("embedType:");
    assert_eq!(
        embed.completions("", 10),
        ["image", "video", "gif", "sound", "article"]
    );
    assert_eq!(embed.completions("", 2), ["image", "video"]);
    assert_eq!(embed.completions("", -2), ["image", "video", "gif"]);
    assert_eq!(embed.completions("VI", 5), ["video"]);
    assert!(embed.completions(" VI", 5).is_empty());
    assert!(embed.completions("i", 0).is_empty());
    for name in [
        "repliedToMessageId:",
        "repliedToUserId:",
        "mentionsRoleId:",
        "embedProvider:",
        "commandId:",
        "commandName:",
        "slop:",
    ] {
        assert!(filter(name).completions("", 10).is_empty());
    }
}

#[test]
fn mixed_stock_and_custom_query_keeps_order_and_typed_values() {
    #[derive(Debug, Eq, PartialEq)]
    enum Field<'a> {
        StockAuthor(u64),
        StockHasLink,
        Custom(QueryField<'a>),
    }

    fn custom(input: &str) -> Field<'_> {
        let (rule, rest) = match_filter(input).unwrap();
        let matched = rule.match_answer(rest).unwrap();
        Field::Custom(project_custom(true, rule.answer_type, matched).unwrap())
    }

    let tokens = [
        Some(Field::StockAuthor(12345678901234567)),
        Some(custom("includeNSFW:TRUE has:link")),
        project_custom(true, "ANSWER_HAS", "link")
            .map(Field::Custom)
            .or(Some(Field::StockHasLink)),
        Some(custom("slop:0")),
        Some(custom("commandId:00123456789012345678")),
        Some(custom("commandName:Do.It")),
        Some(custom("mentionEveryone:true")),
    ];
    assert_eq!(
        tokens.into_iter().flatten().collect::<Vec<_>>(),
        [
            Field::StockAuthor(12345678901234567),
            Field::Custom(QueryField {
                key: "include_nsfw",
                value: QueryValue::Boolean(false)
            }),
            Field::StockHasLink,
            Field::Custom(QueryField {
                key: "slop",
                value: QueryValue::Number(0)
            }),
            Field::Custom(QueryField {
                key: "command_id",
                value: QueryValue::Text("00123456789012345678")
            }),
            Field::Custom(QueryField {
                key: "command_name",
                value: QueryValue::Text("Do.It")
            }),
            Field::Custom(QueryField {
                key: "mention_everyone",
                value: QueryValue::Boolean(true)
            }),
        ]
    );
    assert!(project_custom(false, "ANSWER_INCLUDE_NSFW", "true").is_none());
    assert!(project_custom(true, "ANSWER_SLOP", "101").is_none());
}
