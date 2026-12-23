use super::*;

const HOUR_MS: i64 = 3_600_000;

struct FixedClock {
    now: i64,
    day_length: i64,
    reads: usize,
}

impl Default for FixedClock {
    fn default() -> Self {
        Self {
            now: 12 * HOUR_MS,
            day_length: 24 * HOUR_MS,
            reads: 0,
        }
    }
}

impl ShortcutClock for FixedClock {
    fn now_millis(&mut self) -> i64 {
        self.reads += 1;
        self.now
    }

    fn resolve_local(
        &mut self,
        reference_millis: i64,
        time: LocalTime,
        next_day: bool,
    ) -> Option<i64> {
        assert_eq!(reference_millis, self.now);
        let same_day = i64::from(time.hour) * HOUR_MS + i64::from(time.minute) * 60_000;
        Some(same_day + if next_day { self.day_length } else { 0 })
    }

    fn following_local_date(&mut self, instant_millis: i64) -> Option<i64> {
        Some(instant_millis + self.day_length)
    }
}

#[test]
fn formats_keep_source_order_case_and_omission() {
    let mut picker = Picker::default();
    let preview = picker.render(Some(1_774_782_000_000), || panic!("explicit date"));
    assert_eq!(preview.seconds(), 1_774_782_000);
    assert_eq!(picker.format().token(), "");
    assert_eq!(preview.markup(), "<t:1774782000>");
    assert_eq!(
        Format::ALL.map(Format::token),
        ["", "t", "T", "d", "D", "f", "F", "s", "S", "R"]
    );
    for format in Format::ALL.into_iter().skip(1) {
        assert_eq!(Format::from_token(format.token()), Some(format));
        assert_eq!(
            preview.sample(format),
            format!("<t:1774782000:{}>", format.token())
        );
    }
    assert_eq!(Format::from_token("r"), None);
    assert_eq!(Format::from_token(" t"), None);
}

#[test]
fn picker_inserts_the_displayed_time_at_the_current_selection_and_cancels_cleanly() {
    let mut picker = Picker::default();
    picker.select_format(Format::SHORT_TIME);
    assert_eq!(
        picker
            .render(Some(1_774_782_000_000), || panic!("explicit date"))
            .markup(),
        "<t:1774782000:t>"
    );

    // A later format selection that has not rendered must not change the displayed receipt.
    picker.select_format(Format::from_token("T").unwrap());
    let mut draft = String::from("before selected!");
    let mut inserts = 0;
    assert_eq!(
        picker.finish(PickerAction::Insert, |text| {
            assert_eq!(text, "<t:1774782000:t> ");
            draft.replace_range(7..15, &text);
            inserts += 1;
        }),
        Some(())
    );
    assert_eq!(draft, "before <t:1774782000:t> !");
    assert_eq!(inserts, 1);

    let mut reopened = Picker::default();
    assert_eq!(reopened.render(None, || 70_000).markup(), "<t:70>");
    assert_eq!(
        reopened.finish(PickerAction::Cancel, |_| panic!("cancel must not insert")),
        None::<()>
    );
    assert_eq!(draft, "before <t:1774782000:t> !");
    assert_eq!(
        Picker::default().finish(PickerAction::Insert, |_| panic!("nothing was displayed")),
        None::<()>
    );
}

#[test]
fn picker_fallback_and_rounding_match_date_milliseconds() {
    let mut picker = Picker::default();
    assert_eq!(picker.render(None, || 12_499).markup(), "<t:12>");
    assert_eq!(picker.render(Some(0), || 12_500).markup(), "<t:13>");
    assert_eq!(
        picker
            .render(Some(-1_500), || panic!("negative date"))
            .markup(),
        "<t:-1>"
    );
    assert_eq!(
        picker
            .render(Some(-1_501), || panic!("negative date"))
            .markup(),
        "<t:-2>"
    );
}

#[test]
fn only_normal_and_sidebar_composers_offer_the_active_button() {
    assert!(show_button(true, "normal"));
    assert!(show_button(true, "sidebar"));
    assert!(!show_button(true, "inline"));
    assert!(!show_button(true, "Normal"));
    assert!(!show_button(false, "normal"));
}

#[test]
fn parsed_content_uses_the_source_matcher_and_reaches_the_recording_continuation() {
    struct Parsed {
        content: String,
        nonce: u64,
    }
    let draft = "é 9:00 <t:42:t> `12:00` `9:00` `99:30` ``9:00`` `24:00` `0:13pM` `12:00 AM` `3:51 ` `3:51  ` `１２:００`";
    let mut parsed = Parsed {
        content: draft.to_owned(),
        nonce: 42,
    };
    let mut clock = FixedClock::default();
    if let Cow::Owned(content) =
        replace_shortcuts(&parsed.content, true, Options::default(), &mut clock)
    {
        parsed.content = content;
    }
    let mut recorded = Vec::new();
    let mut continuation = |parsed: Parsed| recorded.push((parsed.content, parsed.nonce));
    continuation(parsed);

    assert_eq!(
        recorded,
        [(
            "é 9:00 <t:42:t> <t:43200:t> <t:118800:t> `99:30` `<t:118800:t>` <t:86400:t> <t:43980:t> <t:86400:t> <t:100260:t> `3:51  ` `１２:００`".into(),
            42
        )]
    );
    assert_eq!(clock.reads, 15); // Two clock samples per valid match and one for the invalid time.
}

#[test]
fn disabled_switch_or_unmatched_input_keeps_the_original_borrow() {
    let mut clock = FixedClock::default();
    assert!(matches!(
        replace_shortcuts("`9:00`", false, Options::default(), &mut clock),
        Cow::Borrowed("`9:00`")
    ));
    let options = Options {
        replace_message_contents: false,
    };
    assert!(matches!(
        replace_shortcuts("`9:00`", true, options, &mut clock),
        Cow::Borrowed("`9:00`")
    ));
    assert!(matches!(
        replace_shortcuts("9:00 or `9:5`", true, Options::default(), &mut clock),
        Cow::Borrowed("9:00 or `9:5`")
    ));
    assert_eq!(clock.reads, 0);
}

#[test]
fn invalid_full_match_consumes_its_backticks_but_later_matches_still_replace() {
    assert_eq!(
        replace_shortcuts(
            "`25:00`9:00` then `9:00`",
            true,
            Options::default(),
            &mut FixedClock::default()
        ),
        "`25:00`9:00` then <t:118800:t>"
    );
}

#[test]
fn shortcut_minutes_match_legacy_date_parsing() {
    for (input, expected) in [
        ("`09:59`", "<t:122340:t>"),
        ("`09:60`", "<t:118800:t>"),
        ("`09:61`", "<t:118800:t>"),
        ("`09:99`", "<t:118800:t>"),
        ("`24:59`", "`24:59`"),
        ("`24:60`", "<t:86400:t>"),
        ("`24:61`", "<t:86400:t>"),
        ("`24:99`", "<t:86400:t>"),
        ("`12:59 AM`", "<t:89940:t>"),
        ("`12:60 AM`", "<t:86400:t>"),
        ("`12:61PM`", "<t:43200:t>"),
        ("`0:99 pM`", "<t:43200:t>"),
        ("`25:60`", "`25:60`"),
        ("`13:60 AM`", "`13:60 AM`"),
        (
            "09:60 `9:6` `9:060` `9:60  AM` <t:5:t>",
            "09:60 `9:6` `9:060` `9:60  AM` <t:5:t>",
        ),
    ] {
        assert_eq!(
            replace_shortcuts(input, true, Options::default(), &mut FixedClock::default()),
            expected,
            "{input}"
        );
    }
}

#[test]
fn rollover_uses_civil_day_length_and_keeps_equal_instants() {
    for (hours, expected) in [(23, "<t:115200:t>"), (25, "<t:122400:t>")] {
        let mut clock = FixedClock {
            day_length: hours * HOUR_MS,
            ..FixedClock::default()
        };
        assert_eq!(
            replace_shortcuts("`9:00`", true, Options::default(), &mut clock),
            expected
        );
        clock.now = 9 * HOUR_MS;
        assert_eq!(
            replace_shortcuts("`9:00`", true, Options::default(), &mut clock),
            "<t:32400:t>"
        );
    }
}
