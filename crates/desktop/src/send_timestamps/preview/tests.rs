use super::*;
use embercord_features::send_timestamps::{LocalTime, Picker};
use std::cell::Cell;

#[test]
fn picker_labels_and_preview_use_the_same_rounded_fallback_instant() {
    let mut cache = DisplayCache::default();
    let mut picker = Picker::default();
    let now = 100_600;
    let selected = picker.render(None, || now);
    let mut absolute_formats = Vec::new();
    let display = cache.render(selected, picker.format(), now, |seconds, format| {
        assert_eq!(seconds, 101);
        absolute_formats.push(format.token());
        Some(format!("Locale {seconds} {}", format_key(format)))
    });
    assert_eq!(
        display.choices.each_ref().map(|(key, _)| key.as_str()),
        ["default", "t", "T", "d", "D", "f", "F", "s", "S", "R"]
    );
    assert_eq!(
        absolute_formats,
        ["", "t", "T", "d", "D", "f", "F", "s", "S"]
    );
    assert_eq!(display.choices[0].1, "Locale 101 default");
    assert_eq!(display.choices[1].1, "Locale 101 t");
    assert_eq!(display.choices[2].1, "Locale 101 T");
    assert_eq!(display.choices[9].1, "now");
    assert_eq!(&*display.text, "Locale 101 default (<t:101>)");
}

#[test]
fn relative_preview_keeps_the_rounded_markup_for_blank_and_epoch_zero_dates() {
    let mut cache = DisplayCache::default();
    let mut picker = Picker::default();
    let format = Format::from_token("R").unwrap();
    picker.select_format(format);
    for (date, now, seconds) in [
        (None, 100_499, 100),
        (None, 100_500, 101),
        (Some(0), 100_999, 101),
        (None, -1_500, -1),
        (None, -1_501, -2),
    ] {
        let preview = picker.render(date, || now);
        let display = cache.render(preview, format, now, |_, _| None);
        assert_eq!(display.choices[9].1, "now");
        assert_eq!(&*display.text, format!("now (<t:{seconds}:R>)"));
        assert_eq!(preview.insertion_text(), format!("<t:{seconds}:R> "));
    }
}

#[test]
fn absolute_formats_select_the_expected_locale_fields() {
    let display = |format| {
        absolute_text(
            format,
            |style| {
                Some(match style {
                    DateStyle::Short => "short date".into(),
                    DateStyle::Long => "long date".into(),
                    DateStyle::Weekday => "weekday date".into(),
                })
            },
            |style| {
                Some(match style {
                    TimeStyle::Short => "short time".into(),
                    TimeStyle::Long => "long time".into(),
                })
            },
        )
    };
    let expected = [
        "long date, short time",
        "short time",
        "long time",
        "short date",
        "long date",
        "long date, short time",
        "weekday date, short time",
        "short date, short time",
        "short date, long time",
    ];
    for (format, expected) in Format::ALL.into_iter().zip(expected) {
        assert_eq!(
            display(format).as_deref(),
            Some(expected),
            "{}",
            format.token()
        );
    }
    assert_eq!(display(Format::from_token("R").unwrap()), None);
}

#[test]
fn windows_long_date_pattern_preserves_literals_when_adjusting_weekday() {
    let long = |value: &str| date_pattern(value.to_owned(), DateStyle::Long);
    assert_eq!(long("dddd, MMMM d, yyyy"), "MMMM d, yyyy");
    assert_eq!(long("d MMMM yyyy 'г.' ddd"), "d MMMM yyyy 'г.'");
    assert_eq!(long("d 'dddd' MMMM"), "d 'dddd' MMMM");
    assert_eq!(
        date_pattern("d MMMM yyyy".into(), DateStyle::Weekday),
        "dddd, d MMMM yyyy"
    );
    assert_eq!(
        date_pattern("dddd, MMMM d, yyyy".into(), DateStyle::Weekday),
        "dddd, MMMM d, yyyy"
    );
}

#[test]
fn formatting_cache_reuses_choices_on_selection_and_refreshes_for_a_new_instant() {
    let calls = Cell::new(0);
    let absolute = |seconds, format: Format| {
        calls.set(calls.get() + 1);
        Some(format!("Locale {seconds} {}", format.token()))
    };
    let mut cache = DisplayCache::default();
    let mut picker = Picker::default();
    let format = Format::SHORT_TIME;
    picker.select_format(format);
    let preview = picker.render(Some(100_500), || unreachable!());
    let first = cache.render(preview, format, 50_000, absolute);
    assert_eq!(&*first.text, "Locale 101 t (<t:101:t>)");
    let unchanged = cache.render(preview, format, 50_000, absolute);
    assert!(Rc::ptr_eq(&first.choices, &unchanged.choices));
    assert!(Rc::ptr_eq(&first.text, &unchanged.text));
    assert_eq!(calls.get(), 9);

    let format = Format::from_token("T").unwrap();
    picker.select_format(format);
    let preview = picker.render(Some(100_500), || unreachable!());
    let switched = cache.render(preview, format, 50_000, absolute);
    assert_eq!(&*switched.text, "Locale 101 T (<t:101:T>)");
    assert!(Rc::ptr_eq(&first.choices, &switched.choices));
    assert_eq!(calls.get(), 9);
    let preview = picker.render(Some(101_500), || unreachable!());
    let later = cache.render(preview, format, 50_000, absolute);
    assert_eq!(later.choices[2].1, "Locale 102 T");
    assert_eq!(&*later.text, "Locale 102 T (<t:102:T>)");
    assert_eq!(calls.get(), 18);

    let preview = picker.render(Some(102_500), || unreachable!());
    let raw = cache.render(preview, format, 50_000, |_, _| None);
    assert_eq!(raw.choices[2].1, "<t:103:T>");
    assert_eq!(&*raw.text, "<t:103:T>");
}

#[test]
fn relative_choice_and_preview_update_the_same_bucket_without_reformatting_absolute_choices() {
    let mut cache = DisplayCache::default();
    let mut picker = Picker::default();
    let format = Format::from_token("R").unwrap();
    picker.select_format(format);
    let preview = picker.render(Some(180_000), || unreachable!());
    let future = cache.render(preview, format, 61_000, |_, _| Some("Locale".into()));
    assert_eq!(future.choices[9].1, "in 1 minute");
    assert_eq!(&*future.text, "in 1 minute (<t:180:R>)");
    let display =
        |cache: &mut DisplayCache, now| cache.render(preview, format, now, |_, _| unreachable!());
    let same_bucket = display(&mut cache, 119_000);
    assert!(Rc::ptr_eq(&future.choices, &same_bucket.choices));
    assert!(Rc::ptr_eq(&future.text, &same_bucket.text));
    let second_away = display(&mut cache, 179_000);
    assert_eq!(&*second_away.text, "in 1 second (<t:180:R>)");
    let nearly_current = display(&mut cache, 179_001);
    assert_eq!(&*nearly_current.text, "now (<t:180:R>)");
    let current = display(&mut cache, 180_000);
    assert_eq!(current.choices[9].1, "now");
    assert_eq!(&*current.text, "now (<t:180:R>)");
    let still_current = display(&mut cache, 180_999);
    assert!(Rc::ptr_eq(&current.text, &still_current.text));
    let second_ago = display(&mut cache, 181_000);
    assert_eq!(&*second_ago.text, "1 second ago (<t:180:R>)");
    let past = display(&mut cache, 300_000);
    assert_eq!(past.choices[9].1, "2 minutes ago");
    assert_eq!(&*past.text, "2 minutes ago (<t:180:R>)");
    assert_eq!(future.choices[9].1, "in 1 minute");
    assert_eq!(past.choices[..9], future.choices[..9]);
}

struct FixedClock;

impl ShortcutClock for FixedClock {
    fn now_millis(&mut self) -> i64 {
        43_200_000
    }

    fn resolve_local(&mut self, _: i64, time: LocalTime, next_day: bool) -> Option<i64> {
        Some(
            i64::from(next_day) * 86_400_000
                + i64::from(time.hour) * 3_600_000
                + i64::from(time.minute) * 60_000,
        )
    }

    fn following_local_date(&mut self, instant: i64) -> Option<i64> {
        Some(instant + 86_400_000)
    }
}

#[test]
fn about_examples_use_all_six_source_shortcuts_and_their_resolved_times() {
    let examples = examples(&mut FixedClock, |_, seconds| Some(seconds.to_string()));
    for ((sample, formatted), (expected_sample, seconds)) in examples.into_iter().zip([
        ("`12:00`", "43200"),
        ("`3:51`", "100260"),
        ("`17:59`", "64740"),
        ("`24:00`", "86400"),
        ("`12:00 AM`", "86400"),
        ("`0:13PM`", "43980"),
    ]) {
        assert_eq!(sample, expected_sample);
        assert_eq!(formatted, seconds);
    }
}
