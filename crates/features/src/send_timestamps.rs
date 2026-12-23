//! Behavior port of Vencord SendTimestamps (2023, Vendicated and contributors, GPL-3.0-or-later).
//! See docs/SEND_TIMESTAMPS_CONTRACT.md for provenance and native adapter boundaries.

use std::{borrow::Cow, fmt::Write};

pub const ID: &str = "SendTimestamps";
pub const REPLACE_CONTENTS_KEY: &str = "replaceMessageContents";
pub const BUTTON_LABEL: &str = "Insert Timestamp";
pub const PICKER_TITLE: &str = "Timestamp Picker";
pub const FORMAT_LABEL: &str = "Timestamp Format";
pub const PREVIEW_LABEL: &str = "Preview";
pub const INSERT_LABEL: &str = "Insert";
pub const ABOUT_SAMPLES: [&str; 6] = [
    "`12:00`",
    "`3:51`",
    "`17:59`",
    "`24:00`",
    "`12:00 AM`",
    "`0:13PM`",
];

#[derive(Clone, Copy)]
pub struct Options {
    pub replace_message_contents: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            replace_message_contents: true,
        }
    }
}

/// The shared composer provider applies its own row, disabled-state and visibility checks.
pub fn show_button(active: bool, analytics_name: &str) -> bool {
    active && matches!(analytics_name, "normal" | "sidebar")
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Format(&'static str);

impl Format {
    pub const SHORT_TIME: Self = Self("t");
    pub const ALL: [Self; 10] = [
        Self(""),
        Self::SHORT_TIME,
        Self("T"),
        Self("d"),
        Self("D"),
        Self("f"),
        Self("F"),
        Self("s"),
        Self("S"),
        Self("R"),
    ];

    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.0 == token)
    }

    pub fn token(self) -> &'static str {
        self.0
    }
}

fn round_seconds(millis: i64) -> i64 {
    // Match Math.round, including ties on negative timestamps.
    millis.div_euclid(1_000) + i64::from(millis.rem_euclid(1_000) >= 500)
}

fn append_timestamp(output: &mut String, seconds: i64, format: Format) {
    let written = if format.0.is_empty() {
        write!(output, "<t:{seconds}>")
    } else {
        write!(output, "<t:{seconds}:{}>", format.0)
    };
    written.expect("writing to a String cannot fail");
}

/// All dropdown examples and the selected preview use this one render's instant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Preview {
    seconds: i64,
    format: Format,
}

impl Preview {
    /// Use the same rounded instant for the visible sample and the inserted markup.
    pub fn seconds(self) -> i64 {
        self.seconds
    }

    pub fn markup(self) -> String {
        self.sample(self.format)
    }

    pub fn insertion_text(self) -> String {
        let mut text = self.markup();
        text.push(' ');
        text
    }

    pub fn sample(self, format: Format) -> String {
        let mut markup = String::new();
        append_timestamp(&mut markup, self.seconds, format);
        markup
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PickerAction {
    Insert,
    Cancel,
}

#[derive(Default)]
pub struct Picker {
    format: Format,
    displayed: Option<Preview>,
}

impl Picker {
    pub fn format(&self) -> Format {
        self.format
    }

    pub fn select_format(&mut self, format: Format) {
        self.format = format;
    }

    /// The date field adapter resolves its local wall time to milliseconds. An empty field or
    /// invalid local value is None. A parsed epoch zero also uses the source's now fallback.
    pub fn render(
        &mut self,
        local_millis: Option<i64>,
        now_millis: impl FnOnce() -> i64,
    ) -> Preview {
        let millis = local_millis
            .filter(|millis| *millis != 0)
            .unwrap_or_else(now_millis);
        let preview = Preview {
            seconds: round_seconds(millis),
            format: self.format,
        };
        self.displayed = Some(preview);
        preview
    }

    /// Consumes the picker so Insert can request its displayed text at most once. The UI owns
    /// modal closure and resolves the current insertion receiver when the request is delivered.
    pub fn finish<T>(
        self,
        action: PickerAction,
        insert_current: impl FnOnce(String) -> T,
    ) -> Option<T> {
        match action {
            PickerAction::Insert => self
                .displayed
                .map(|preview| insert_current(preview.insertion_text())),
            PickerAction::Cancel => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalTime {
    pub hour: u8,
    pub minute: u8,
}

pub trait ShortcutClock {
    fn now_millis(&mut self) -> i64;

    /// Resolve a wall time on the sampled local date, or the next local date for 24:00.
    /// Use the earlier instant in a fold and move forward by the offset change in a gap.
    fn resolve_local(
        &mut self,
        reference_millis: i64,
        time: LocalTime,
        next_day: bool,
    ) -> Option<i64>;

    /// Convert the instant to its resolved local time, advance the civil date by one, and
    /// resolve again. The resulting epoch interval can differ from 24 hours.
    fn following_local_date(&mut self, instant_millis: i64) -> Option<i64>;
}

enum Meridiem {
    Am,
    Pm,
}

struct Shortcut {
    hour: u8,
    minute: u8,
    meridiem: Option<Meridiem>,
}

fn ascii_number(text: &str) -> Option<u8> {
    if text.is_empty() || text.len() > 2 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

impl Shortcut {
    fn parse(body: &str) -> Option<Self> {
        let (hour, rest) = body.split_once(':')?;
        let (minute, suffix) = rest.split_at_checked(2)?;
        let suffix = suffix.strip_prefix(' ').unwrap_or(suffix);
        let meridiem = if suffix.is_empty() {
            None
        } else if suffix.eq_ignore_ascii_case("am") {
            Some(Meridiem::Am)
        } else if suffix.eq_ignore_ascii_case("pm") {
            Some(Meridiem::Pm)
        } else {
            return None;
        };
        Some(Self {
            hour: ascii_number(hour)?,
            minute: ascii_number(minute)?,
            meridiem,
        })
    }

    fn seconds(self, clock: &mut impl ShortcutClock) -> Option<i64> {
        let reference = clock.now_millis();
        // Vencord's V8 Date string form uses zero for two-digit minutes above 59.
        let minute = if self.minute < 60 { self.minute } else { 0 };
        let (hour, next_day) = match self.meridiem {
            Some(Meridiem::Am) if self.hour <= 12 => (self.hour % 12, false),
            Some(Meridiem::Pm) if self.hour <= 12 => (self.hour % 12 + 12, false),
            None if self.hour < 24 => (self.hour, false),
            None if self.hour == 24 && minute == 0 => (0, true),
            _ => return None,
        };
        let time = LocalTime { hour, minute };
        let mut candidate = clock.resolve_local(reference, time, next_day)?;
        if clock.now_millis() > candidate {
            candidate = clock.following_local_date(candidate)?;
        }
        Some(round_seconds(candidate))
    }
}

/// Produces replacement content for the parsed-content field of an ordinary pre-send event.
/// The shared MessageEvents service owns the parsed message and its continuation.
pub fn replace_shortcuts<'a>(
    content: &'a str,
    active: bool,
    options: Options,
    clock: &mut impl ShortcutClock,
) -> Cow<'a, str> {
    if !active || !options.replace_message_contents {
        return Cow::Borrowed(content);
    }

    let mut output = String::new();
    let mut copied = 0;
    let mut backticks = content.match_indices('`').map(|(index, _)| index);
    let Some(mut opening) = backticks.next() else {
        return Cow::Borrowed(content);
    };
    while let Some(closing) = backticks.next() {
        if let Some(shortcut) = Shortcut::parse(&content[opening + 1..closing]) {
            if let Some(seconds) = shortcut.seconds(clock) {
                output.push_str(&content[copied..opening]);
                append_timestamp(&mut output, seconds, Format::SHORT_TIME);
                copied = closing + 1;
            }
            // The regex consumes the full syntactic match even if its time is invalid.
            let Some(next_opening) = backticks.next() else {
                break;
            };
            opening = next_opening;
        } else {
            // An unmatched closing backtick can open the next match, including inside fences.
            opening = closing;
        }
    }

    if copied == 0 {
        Cow::Borrowed(content)
    } else {
        output.push_str(&content[copied..]);
        Cow::Owned(output)
    }
}

#[cfg(test)]
#[path = "send_timestamps/tests.rs"]
mod tests;
