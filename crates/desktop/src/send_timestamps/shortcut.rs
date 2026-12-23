//! SendTimestamps consumer of the ordinary parsed-message pre-send event.

use super::local_time::WindowsLocalClock;
use embercord_core::Profile;
use embercord_features::send_timestamps::{
    ID, Options, REPLACE_CONTENTS_KEY, ShortcutClock, replace_shortcuts,
};
use std::borrow::Cow;

pub(super) fn replacement(profile: &Profile, content: &str) -> Option<String> {
    replacement_with_clock(true, profile, content, WindowsLocalClock::new)
}

pub(super) fn replacement_with_clock<C: ShortcutClock>(
    active: bool,
    profile: &Profile,
    parsed_content: &str,
    clock: impl FnOnce() -> C,
) -> Option<String> {
    if !active {
        return None;
    }
    let options = Options {
        replace_message_contents: profile
            .plugins
            .get(ID)
            .and_then(|preference| preference.settings.get(REPLACE_CONTENTS_KEY))
            .map(crate::config::source_condition)
            .unwrap_or(Options::default().replace_message_contents),
    };
    if !options.replace_message_contents || !parsed_content.contains('`') {
        return None;
    }

    match replace_shortcuts(parsed_content, active, options, &mut clock()) {
        Cow::Borrowed(_) => None,
        Cow::Owned(replacement) => Some(replacement),
    }
}

#[cfg(test)]
fn before_send_with_clock<C: ShortcutClock>(
    active: bool,
    profile: &Profile,
    parsed_content: &mut String,
    clock: impl FnOnce() -> C,
) {
    if let Some(next) = replacement_with_clock(active, profile, parsed_content, clock) {
        *parsed_content = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::send_timestamps::LocalTime;

    struct FixedClock;

    impl ShortcutClock for FixedClock {
        fn now_millis(&mut self) -> i64 {
            43_200_000
        }

        fn resolve_local(
            &mut self,
            reference_millis: i64,
            time: LocalTime,
            next_day: bool,
        ) -> Option<i64> {
            assert_eq!(reference_millis, 43_200_000);
            assert!(!next_day);
            Some(i64::from(time.hour) * 3_600_000 + i64::from(time.minute) * 60_000)
        }

        fn following_local_date(&mut self, instant_millis: i64) -> Option<i64> {
            Some(instant_millis + 86_400_000)
        }
    }

    #[test]
    fn only_parsed_content_changes() {
        let draft = String::from("Meet at `9:00` and `12:00`.");
        let send_props_content = draft.clone();
        let mut parsed = (draft.clone(), true);

        before_send_with_clock(true, &Profile::default(), &mut parsed.0, || FixedClock);

        assert_eq!(parsed.0, "Meet at <t:118800:t> and <t:43200:t>.");
        assert!(parsed.1);
        assert_eq!(send_props_content, "Meet at `9:00` and `12:00`.");
        assert_eq!(draft, send_props_content);
    }

    #[test]
    fn inactive_and_explicitly_disabled_skip_the_clock_and_keep_the_allocation() {
        fn should_skip_clock() -> FixedClock {
            panic!("disabled shortcut replacement must not open the clock");
        }

        let mut profile = Profile::default();
        profile
            .preference_or_insert(ID, true)
            .settings
            .insert(REPLACE_CONTENTS_KEY.into(), true.into());
        let mut content = String::from("`9:00`");
        let storage = (content.as_ptr(), content.capacity());

        assert_eq!(
            replacement_with_clock(false, &profile, &content, should_skip_clock),
            None
        );
        before_send_with_clock(false, &profile, &mut content, should_skip_clock);
        assert_eq!(content, "`9:00`");
        assert_eq!((content.as_ptr(), content.capacity()), storage);

        profile
            .preference_or_insert(ID, true)
            .settings
            .insert(REPLACE_CONTENTS_KEY.into(), false.into());
        before_send_with_clock(true, &profile, &mut content, should_skip_clock);
        assert_eq!(content, "`9:00`");
        assert_eq!((content.as_ptr(), content.capacity()), storage);
    }

    #[test]
    fn plain_text_never_opens_the_system_clock() {
        let mut content = "ordinary text <t:5:t>".to_owned();
        before_send_with_clock(true, &Profile::default(), &mut content, || -> FixedClock {
            panic!("there are no shortcut delimiters")
        });
        assert_eq!(content, "ordinary text <t:5:t>");
    }

    #[test]
    fn imported_values_use_the_source_condition_only_when_present() {
        let mut profile = Profile::default();
        for (imported, expected) in [
            (serde_json::Value::Null, "`9:00`"),
            (0.into(), "`9:00`"),
            ("".into(), "`9:00`"),
            ((-1).into(), "<t:118800:t>"),
            ("false".into(), "<t:118800:t>"),
            (serde_json::json!([]), "<t:118800:t>"),
            (serde_json::json!({}), "<t:118800:t>"),
        ] {
            profile
                .preference_or_insert(ID, true)
                .settings
                .insert(REPLACE_CONTENTS_KEY.into(), imported);
            let mut content = String::from("`9:00`");

            before_send_with_clock(true, &profile, &mut content, || FixedClock);

            assert_eq!(content, expected);
        }
    }

    #[test]
    fn an_unmatched_or_invalid_shortcut_keeps_the_original_allocation() {
        let mut content = String::with_capacity(96);
        content.push_str("9:00 <t:123:t> `9:5` `25:00`");
        let storage = (content.as_ptr(), content.capacity());

        before_send_with_clock(true, &Profile::default(), &mut content, || FixedClock);

        assert_eq!(content, "9:00 <t:123:t> `9:5` `25:00`");
        assert_eq!((content.as_ptr(), content.capacity()), storage);
    }
}
