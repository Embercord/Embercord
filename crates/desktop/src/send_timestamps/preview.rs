//! Windows preview for the local picker and Settings examples. Phoenix's timestamp renderer
//! has no verified callable service. Absolute fields use the Windows locale and captured zone.
//! Date/time joining, the English relative labels and their thresholds approximate Discord.

use super::local_time::WindowsLocalClock;
#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
use embercord_features::send_timestamps::Preview;
use embercord_features::send_timestamps::{
    ABOUT_SAMPLES, Format, Options, ShortcutClock, replace_shortcuts,
};
#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
use std::rc::Rc;
use std::{ops::Range, ptr};
use windows_sys::Win32::{
    Foundation::SYSTEMTIME,
    Globalization::{
        DATE_SHORTDATE, GetDateFormatEx, GetLocaleInfoEx, GetTimeFormatEx, LOCALE_NOUSEROVERRIDE,
        LOCALE_SLONGDATE, TIME_NOSECONDS,
    },
};

/// Native select keys are fixed independently of the visible timestamp.
#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
pub(super) fn format_key(format: Format) -> &'static str {
    match format.token() {
        "" => "default",
        token => token,
    }
}

#[derive(Clone, Copy)]
enum DateStyle {
    Short,
    Long,
    Weekday,
}

#[derive(Clone, Copy)]
enum TimeStyle {
    Short,
    Long,
}

fn absolute_text(
    format: Format,
    date: impl FnOnce(DateStyle) -> Option<String>,
    time: impl FnOnce(TimeStyle) -> Option<String>,
) -> Option<String> {
    let (date_style, time_style) = match format.token() {
        "t" => return time(TimeStyle::Short),
        "T" => return time(TimeStyle::Long),
        "d" => return date(DateStyle::Short),
        "D" => return date(DateStyle::Long),
        "" | "f" => (DateStyle::Long, TimeStyle::Short),
        "F" => (DateStyle::Weekday, TimeStyle::Short),
        "s" => (DateStyle::Short, TimeStyle::Short),
        "S" => (DateStyle::Short, TimeStyle::Long),
        _ => return None,
    };
    Some(format!("{}, {}", date(date_style)?, time(time_style)?))
}

pub(super) fn absolute(clock: &WindowsLocalClock, seconds: i64, format: Format) -> Option<String> {
    let local = clock.local_system_time(seconds.checked_mul(1_000)?)?;
    absolute_text(
        format,
        |style| date(&local, style),
        |style| time(&local, style),
    )
}

fn output_text(buffer: &[u16], length: i32) -> Option<String> {
    let length = usize::try_from(length).ok()?;
    (length > 1 && length <= buffer.len()).then(|| String::from_utf16_lossy(&buffer[..length - 1]))
}

fn weekday_field(pattern: &str) -> Option<Range<usize>> {
    let mut chars = pattern.char_indices().peekable();
    let mut quoted = false;
    while let Some((start, character)) = chars.next() {
        if character == '\'' {
            quoted = !quoted;
        } else if character == 'd' && !quoted {
            while chars.next_if(|&(_, character)| character == 'd').is_some() {}
            let end = chars.peek().map_or(pattern.len(), |&(index, _)| index);
            if end - start >= 3 {
                return Some(start..end);
            }
        }
    }
    None
}

fn date_pattern(pattern: String, style: DateStyle) -> String {
    match (style, weekday_field(&pattern)) {
        (DateStyle::Weekday, None) => format!("dddd, {pattern}"),
        (DateStyle::Long, Some(field)) => {
            let separator =
                |c: char| c.is_whitespace() || matches!(c, ',' | '.' | '-' | '،' | '、');
            let before = pattern[..field.start].trim_end_matches(separator);
            let after = pattern[field.end..].trim_start_matches(separator);
            if before.is_empty() || after.is_empty() {
                format!("{before}{after}")
            } else {
                format!("{before} {after}")
            }
        }
        _ => pattern,
    }
}

fn date(local: &SYSTEMTIME, style: DateStyle) -> Option<String> {
    let mut buffer = [0; 128];
    let pattern: Vec<u16>;
    let (flags, format) = match style {
        DateStyle::Short => (DATE_SHORTDATE | LOCALE_NOUSEROVERRIDE, ptr::null()),
        DateStyle::Long | DateStyle::Weekday => {
            // SAFETY: null selects the user locale. The writable buffer has the given length.
            let length = unsafe {
                GetLocaleInfoEx(
                    ptr::null(),
                    LOCALE_SLONGDATE | LOCALE_NOUSEROVERRIDE,
                    buffer.as_mut_ptr(),
                    buffer.len() as i32,
                )
            };
            pattern = date_pattern(output_text(&buffer, length)?, style)
                .encode_utf16()
                .chain([0])
                .collect();
            (0, pattern.as_ptr())
        }
    };
    // SAFETY: the local fields, optional terminated pattern and output buffer live for the call.
    let length = unsafe {
        GetDateFormatEx(
            ptr::null(),
            flags,
            local,
            format,
            buffer.as_mut_ptr(),
            buffer.len() as i32,
            ptr::null(),
        )
    };
    output_text(&buffer, length)
}

fn time(local: &SYSTEMTIME, style: TimeStyle) -> Option<String> {
    let mut buffer = [0; 128];
    let flags = match style {
        TimeStyle::Short => LOCALE_NOUSEROVERRIDE | TIME_NOSECONDS,
        TimeStyle::Long => LOCALE_NOUSEROVERRIDE,
    };
    // SAFETY: the input and output buffers remain live for the native locale call.
    let length = unsafe {
        GetTimeFormatEx(
            ptr::null(),
            flags,
            local,
            ptr::null(),
            buffer.as_mut_ptr(),
            buffer.len() as i32,
        )
    };
    output_text(&buffer, length)
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Relative {
    Now,
    Offset {
        future: bool,
        count: u128,
        unit: &'static str,
    },
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
impl Relative {
    fn new(seconds: i64, now_millis: i64) -> Self {
        // The markup instant is already rounded. Measure whole seconds from the
        // sampled clock so rounding the current-time fallback cannot imply a delay.
        let delta = i128::from(seconds) * 1_000 - i128::from(now_millis);
        let distance = delta.unsigned_abs() / 1_000;
        if distance == 0 {
            return Self::Now;
        }
        const UNITS: [(u128, &str); 6] = [
            (31_536_000, "year"),
            (2_592_000, "month"),
            (86_400, "day"),
            (3_600, "hour"),
            (60, "minute"),
            (1, "second"),
        ];
        let (size, unit) = UNITS
            .into_iter()
            .find(|&(size, _)| distance >= size)
            .unwrap();
        Self::Offset {
            future: delta > 0,
            count: distance / size,
            unit,
        }
    }

    fn text(self) -> String {
        match self {
            Self::Now => "now".into(),
            Self::Offset {
                future,
                count,
                unit,
            } => {
                let plural = if count == 1 { "" } else { "s" };
                if future {
                    format!("in {count} {unit}{plural}")
                } else {
                    format!("{count} {unit}{plural} ago")
                }
            }
        }
    }
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
struct Displayed {
    preview: Preview,
    relative: Option<Relative>,
    text: Rc<str>,
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
type Choices = [(String, String); Format::ALL.len()];

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
struct CachedChoices {
    seconds: i64,
    relative: Relative,
    options: Rc<Choices>,
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
pub(super) struct PickerDisplay {
    pub(super) choices: Rc<Choices>,
    pub(super) text: Rc<str>,
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
#[derive(Default)]
pub(super) struct DisplayCache {
    choices: Option<CachedChoices>,
    displayed: Option<Displayed>,
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
impl DisplayCache {
    /// Keep the exact insertion instant and labels together. Only the relative label
    /// can change on a redraw that keeps the same rounded instant.
    pub(super) fn render(
        &mut self,
        preview: Preview,
        format: Format,
        now: i64,
        mut absolute: impl FnMut(i64, Format) -> Option<String>,
    ) -> PickerDisplay {
        let seconds = preview.seconds();
        let relative = Relative::new(seconds, now);
        let choices = match &mut self.choices {
            Some(cached) if cached.seconds == seconds => {
                if cached.relative != relative {
                    if let Some((_, label)) = Rc::make_mut(&mut cached.options)
                        .iter_mut()
                        .find(|(key, _)| key == "R")
                    {
                        *label = relative.text();
                    }
                    cached.relative = relative;
                }
                Rc::clone(&cached.options)
            }
            _ => {
                let options = Rc::new(Format::ALL.map(|choice| {
                    let label = if choice.token() == "R" {
                        relative.text()
                    } else {
                        absolute(seconds, choice).unwrap_or_else(|| preview.sample(choice))
                    };
                    (format_key(choice).to_owned(), label)
                }));
                self.choices = Some(CachedChoices {
                    seconds,
                    relative,
                    options: Rc::clone(&options),
                });
                options
            }
        };
        let relative = (format.token() == "R").then_some(relative);
        if let Some(last) = &self.displayed
            && last.preview == preview
            && last.relative == relative
        {
            return PickerDisplay {
                choices,
                text: Rc::clone(&last.text),
            };
        }
        let raw = preview.markup();
        let human = choices
            .iter()
            .find_map(|(key, label)| (key == format_key(format) && label != &raw).then_some(label));
        let text: Rc<str> = match human {
            Some(label) => format!("{label} ({raw})"),
            None => raw,
        }
        .into();
        self.displayed = Some(Displayed {
            preview,
            relative,
            text: Rc::clone(&text),
        });
        PickerDisplay { choices, text }
    }
}

/// Compute once when the plugin About view opens and retain the six owned results on that view.
pub(crate) fn about_examples() -> [(&'static str, String); ABOUT_SAMPLES.len()] {
    examples(&mut WindowsLocalClock::new(), |clock, seconds| {
        absolute(clock, seconds, Format::SHORT_TIME)
    })
}

fn examples<C: ShortcutClock>(
    clock: &mut C,
    mut short_time: impl FnMut(&C, i64) -> Option<String>,
) -> [(&'static str, String); ABOUT_SAMPLES.len()] {
    ABOUT_SAMPLES.map(|sample| {
        let markup = replace_shortcuts(sample, true, Options::default(), clock);
        let seconds = markup
            .strip_prefix("<t:")
            .and_then(|value| value.strip_suffix(":t>"));
        let text = seconds.and_then(|seconds| short_time(clock, seconds.parse().ok()?));
        (sample, text.unwrap_or_else(|| markup.into_owned()))
    })
}

#[cfg(test)]
#[path = "preview/tests.rs"]
mod tests;
