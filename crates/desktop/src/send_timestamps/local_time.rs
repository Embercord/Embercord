//! Local civil-time interpretation for the SendTimestamps picker and shortcuts.

use embercord_features::send_timestamps::{LocalTime, ShortcutClock};
use std::{
    mem::MaybeUninit,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};

pub(super) const MIN_YEAR: u16 = 1601;
pub(super) const MAX_YEAR: u16 = 30_827;
const FILETIME_EPOCH_MILLIS: i64 = 11_644_473_600_000;
const MILLIS_PER_MINUTE: i64 = 60_000;
const MILLIS_PER_DAY: i64 = 86_400_000;

#[repr(C)]
struct TimeZoneInformation {
    bias: i32,
    standard_name: [u16; 32],
    standard_date: SYSTEMTIME,
    standard_bias: i32,
    daylight_name: [u16; 32],
    daylight_date: SYSTEMTIME,
    daylight_bias: i32,
}

#[repr(C)]
struct DynamicTimeZoneInformation {
    information: TimeZoneInformation,
    key_name: [u16; 128],
    dynamic_daylight_time_disabled: u8,
}

const _: () = {
    assert!(size_of::<TimeZoneInformation>() == 172);
    assert!(size_of::<DynamicTimeZoneInformation>() == 432);
};

// Same Win32 civil conversion used by the desktop's local timestamp renderer. Declaring
// the kernel32 entries here also makes the picker usable outside development builds.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetDynamicTimeZoneInformation(zone: *mut DynamicTimeZoneInformation) -> u32;
    fn GetTimeZoneInformationForYear(
        year: u16,
        zone: *const DynamicTimeZoneInformation,
        rules: *mut TimeZoneInformation,
    ) -> i32;
    fn SystemTimeToTzSpecificLocalTimeEx(
        zone: *const DynamicTimeZoneInformation,
        utc: *const SYSTEMTIME,
        local: *mut SYSTEMTIME,
    ) -> i32;
    fn FileTimeToSystemTime(file: *const FILETIME, system: *mut SYSTEMTIME) -> i32;
    fn SystemTimeToFileTime(system: *const SYSTEMTIME, file: *mut FILETIME) -> i32;
}

// These two helpers use a UTC-like serial solely for arithmetic on local calendar fields.
// An interpreted instant is produced only after applying and checking the zone's bias.
fn civil_at(millis: i64) -> Option<SYSTEMTIME> {
    let ticks = u64::try_from(millis.checked_add(FILETIME_EPOCH_MILLIS)?)
        .ok()?
        .checked_mul(10_000)?;
    let file = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut system = SYSTEMTIME::default();
    // SAFETY: Windows receives initialized input and an exclusive fixed-size output.
    (unsafe { FileTimeToSystemTime(&file, &mut system) } != 0).then_some(system)
}

fn civil_serial(system: &SYSTEMTIME) -> Option<i64> {
    if !(MIN_YEAR..=MAX_YEAR).contains(&system.wYear) {
        return None;
    }
    let mut file = FILETIME::default();
    // SAFETY: Windows receives initialized input and an exclusive fixed-size output.
    if unsafe { SystemTimeToFileTime(system, &mut file) } == 0 {
        return None;
    }
    let ticks = (u64::from(file.dwHighDateTime) << 32) | u64::from(file.dwLowDateTime);
    Some(i64::try_from(ticks / 10_000).ok()? - FILETIME_EPOCH_MILLIS)
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
fn ascii_digits(text: &str, width: usize) -> Option<u16> {
    if text.len() != width || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum PickerDate {
    #[default]
    Fallback,
    Exact(i64),
    Unsupported,
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
pub(super) struct WallTime {
    year: u32,
    pub(super) month: u16,
    pub(super) day: u16,
    pub(super) hour: u16,
    pub(super) minute: u16,
    second: u16,
    millisecond: u16,
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
impl WallTime {
    pub(super) fn supported_year(&self) -> Option<u16> {
        let year = u16::try_from(self.year).ok()?;
        (MIN_YEAR..=MAX_YEAR).contains(&year).then_some(year)
    }
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
pub(super) fn days_in_month(year: u32, month: u16) -> u16 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap =
                year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
            28 + u16::from(leap)
        }
        _ => 0,
    }
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
pub(super) fn parse_wall_fields(text: &str) -> Option<WallTime> {
    let (date, time) = text.split_once('T')?;
    let (year, date) = date.split_once('-')?;
    let (month, day) = date.split_once('-')?;
    let (hour, time) = time.split_once(':')?;
    let (minute, seconds) = time
        .split_once(':')
        .map_or((time, None), |(minute, seconds)| (minute, Some(seconds)));
    let (second, millisecond) = match seconds {
        None => (0, 0),
        Some(seconds) => {
            let (second, fraction) = seconds
                .split_once('.')
                .map_or((seconds, None), |(second, fraction)| {
                    (second, Some(fraction))
                });
            let fraction = match fraction {
                None => 0,
                Some(fraction) => {
                    let width = fraction.len();
                    if !(1..=3).contains(&width) {
                        return None;
                    }
                    ascii_digits(fraction, width)? * 10_u16.pow((3 - width) as u32)
                }
            };
            (ascii_digits(second, 2)?, fraction)
        }
    };
    if year.len() < 4 || !year.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let year: u32 = year.parse().ok()?;
    let month = ascii_digits(month, 2)?;
    let day = ascii_digits(day, 2)?;
    let hour = ascii_digits(hour, 2)?;
    let minute = ascii_digits(minute, 2)?;
    let month_days = days_in_month(year, month);
    (year != 0 && (1..=month_days).contains(&day) && hour < 24 && minute < 60 && second < 60)
        .then_some(WallTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            millisecond,
        })
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
fn picker_date(text: &str, resolve: impl FnOnce(&SYSTEMTIME) -> Option<i64>) -> PickerDate {
    let Some(wall) = parse_wall_fields(text) else {
        return PickerDate::Fallback;
    };
    let Some(year) = wall.supported_year() else {
        return PickerDate::Unsupported;
    };
    let system = SYSTEMTIME {
        wYear: year,
        wMonth: wall.month,
        wDay: wall.day,
        wHour: wall.hour,
        wMinute: wall.minute,
        wSecond: wall.second,
        wMilliseconds: wall.millisecond,
        ..SYSTEMTIME::default()
    };
    resolve(&system).map_or(PickerDate::Unsupported, PickerDate::Exact)
}

#[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
fn checked_wall_serial(system: &SYSTEMTIME) -> Option<i64> {
    let millis = civil_serial(system)?;
    let checked = civil_at(millis)?;
    // Reject invalid fields even if the native calendar conversion normalizes them.
    (checked.wYear == system.wYear
        && checked.wMonth == system.wMonth
        && checked.wDay == system.wDay
        && checked.wHour == system.wHour
        && checked.wMinute == system.wMinute
        && checked.wSecond == system.wSecond
        && checked.wMilliseconds == system.wMilliseconds)
        .then_some(millis)
}

trait LocalZone {
    /// Windows bias minutes are added to wall time to obtain UTC.
    fn biases(&self, year: u16) -> Option<[i32; 3]>;
    fn wall_at(&self, instant: i64) -> Option<i64>;
}

struct WindowsZone(DynamicTimeZoneInformation);

impl WindowsZone {
    fn current() -> Option<Self> {
        let mut zone = MaybeUninit::<DynamicTimeZoneInformation>::zeroed();
        // SAFETY: this is the exact writable Win32 zone record. A successful call fills it.
        (unsafe { GetDynamicTimeZoneInformation(zone.as_mut_ptr()) } != u32::MAX)
            .then(|| Self(unsafe { zone.assume_init() }))
    }

    fn local_system_time(&self, instant: i64) -> Option<SYSTEMTIME> {
        let utc = civil_at(instant)?;
        let mut wall = SYSTEMTIME::default();
        // SAFETY: both times and the captured dynamic zone remain alive during the call.
        (unsafe { SystemTimeToTzSpecificLocalTimeEx(&self.0, &utc, &mut wall) } != 0)
            .then_some(wall)
    }
}

impl LocalZone for WindowsZone {
    fn biases(&self, year: u16) -> Option<[i32; 3]> {
        let mut rules = MaybeUninit::<TimeZoneInformation>::zeroed();
        // SAFETY: the saved zone and the exclusive output are the expected Win32 records.
        if unsafe { GetTimeZoneInformationForYear(year, &self.0, rules.as_mut_ptr()) } == 0 {
            return None;
        }
        let rules = unsafe { rules.assume_init() };
        Some([
            rules.bias,
            rules.bias.checked_add(rules.standard_bias)?,
            rules.bias.checked_add(rules.daylight_bias)?,
        ])
    }

    fn wall_at(&self, instant: i64) -> Option<i64> {
        civil_serial(&self.local_system_time(instant)?)
    }
}

fn resolve_wall(zone: &impl LocalZone, wall: i64) -> Option<i64> {
    let date = civil_at(wall)?;
    // Bias candidates can cross the UTC year boundary. Check the adjacent rule year there.
    let adjacent = match (date.wMonth, date.wDay) {
        (1, 1) if date.wYear > MIN_YEAR => Some(date.wYear - 1),
        (12, 31) if date.wYear < MAX_YEAR => Some(date.wYear + 1),
        _ => None,
    };
    let mut exact = None;
    let mut gap = None;
    for year in [Some(date.wYear), adjacent].into_iter().flatten() {
        let Some(biases) = zone.biases(year) else {
            continue;
        };
        for bias in biases {
            if bias.unsigned_abs() > 1_440 {
                continue;
            }
            let candidate = wall + i64::from(bias) * MILLIS_PER_MINUTE;
            let Some(actual_wall) = zone.wall_at(candidate) else {
                continue;
            };
            let delta = actual_wall - wall;
            if delta == 0 {
                // Both candidates round-trip in a fold. The earlier instant is compatible.
                exact = Some(exact.map_or(candidate, |old: i64| old.min(candidate)));
            } else if delta > 0 && zone.wall_at(candidate - delta) == Some(wall - delta) {
                // An actual gap reflects at both offsets. Ignore an unused bias that would
                // give a later wall time without a corresponding earlier one.
                let shifted = (delta, candidate);
                gap = Some(gap.map_or(shifted, |old: (i64, i64)| old.min(shifted)));
            }
        }
    }
    exact.or_else(|| gap.map(|(_, candidate)| candidate))
}

fn resolve_reference(
    zone: &impl LocalZone,
    reference_millis: i64,
    time: LocalTime,
    next_day: bool,
) -> Option<i64> {
    if time.hour >= 24 || time.minute >= 60 {
        return None;
    }
    let mut wall = civil_at(zone.wall_at(reference_millis)?)?;
    wall.wHour = u16::from(time.hour);
    wall.wMinute = u16::from(time.minute);
    wall.wSecond = 0;
    wall.wMilliseconds = 0;
    let serial = civil_serial(&wall)? + i64::from(next_day) * MILLIS_PER_DAY;
    resolve_wall(zone, serial)
}

fn advance_civil_date(zone: &impl LocalZone, instant: i64) -> Option<i64> {
    resolve_wall(zone, zone.wall_at(instant)? + MILLIS_PER_DAY)
}

pub(crate) struct WindowsLocalClock {
    zone: Option<WindowsZone>,
}

impl WindowsLocalClock {
    /// Capture the system zone. If it is unavailable the picker can still sample now.
    pub(crate) fn new() -> Self {
        Self {
            zone: WindowsZone::current(),
        }
    }

    /// Validate the civil fields before asking Windows to resolve the local instant.
    #[cfg(any(test, feature = "native-development-hooks", target_arch = "x86_64"))]
    pub(super) fn parse_datetime_local(&self, text: &str) -> PickerDate {
        picker_date(text, |system| {
            resolve_wall(self.zone.as_ref()?, checked_wall_serial(system)?)
        })
    }

    pub(super) fn local_system_time(&self, instant: i64) -> Option<SYSTEMTIME> {
        self.zone.as_ref()?.local_system_time(instant)
    }
}

impl ShortcutClock for WindowsLocalClock {
    fn now_millis(&mut self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => i64::try_from(duration.as_millis()).unwrap_or(i64::MAX),
            Err(error) => -i64::try_from(error.duration().as_millis()).unwrap_or(i64::MAX),
        }
    }

    fn resolve_local(
        &mut self,
        reference_millis: i64,
        time: LocalTime,
        next_day: bool,
    ) -> Option<i64> {
        resolve_reference(self.zone.as_ref()?, reference_millis, time, next_day)
    }

    fn following_local_date(&mut self, instant_millis: i64) -> Option<i64> {
        advance_civil_date(self.zone.as_ref()?, instant_millis)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::send_timestamps::{Options, replace_shortcuts};

    // The fake zone uses UTC transition instants and real local offset minutes.
    struct FixedZone {
        initial_offset: i32,
        transitions: Vec<(i64, i32)>,
        candidate_biases: [i32; 3],
    }

    impl LocalZone for FixedZone {
        fn biases(&self, _: u16) -> Option<[i32; 3]> {
            Some(self.candidate_biases)
        }

        fn wall_at(&self, instant: i64) -> Option<i64> {
            let offset = self
                .transitions
                .iter()
                .rfind(|(transition, _)| instant >= *transition)
                .map_or(self.initial_offset, |(_, offset)| *offset);
            Some(instant + i64::from(offset) * MILLIS_PER_MINUTE)
        }
    }

    fn wall(text: &str) -> i64 {
        match picker_date(text, checked_wall_serial) {
            PickerDate::Exact(millis) => millis,
            other => panic!("fixture wall time must be exact: {text}, {other:?}"),
        }
    }

    fn berlin() -> FixedZone {
        FixedZone {
            initial_offset: 60,
            transitions: vec![
                (wall("2026-03-29T01:00"), 120),
                (wall("2026-10-25T01:00"), 60),
            ],
            candidate_biases: [-60, -120, 0],
        }
    }

    struct FixedClock {
        now: i64,
        zone: FixedZone,
    }

    impl ShortcutClock for FixedClock {
        fn now_millis(&mut self) -> i64 {
            self.now
        }

        fn resolve_local(
            &mut self,
            reference_millis: i64,
            time: LocalTime,
            next_day: bool,
        ) -> Option<i64> {
            resolve_reference(&self.zone, reference_millis, time, next_day)
        }

        fn following_local_date(&mut self, instant_millis: i64) -> Option<i64> {
            advance_civil_date(&self.zone, instant_millis)
        }
    }

    #[test]
    fn datetime_local_accepts_exact_calendar_fields_and_preserves_epoch_zero() {
        assert_eq!(wall("1970-01-01T00:00"), 0);
        assert_eq!(wall("1970-01-01T00:00:01.2"), 1_200);
        assert_eq!(wall("1970-01-01T00:00:01.02"), 1_020);
        assert_eq!(wall("1969-12-31T23:59:59.999"), -1);
        assert!(wall("2000-02-29T12:15:03") > 0);
        for malformed in [
            "",
            "1900-02-29T12:15",
            "2026-02-30T12:15",
            "2026-03-29T24:00",
            "2026-03-29T02:60",
            "2026-03-29T02:30:60",
            "2026-03-29T02:30:00.0001",
            "2026-03-29T02:30:00.",
            "2026-03-29T02:30Z",
            "2026-03-29T02:30+01:00",
            "2026-03-29T2:30",
            " 2026-03-29T02:30",
            "2026-3-29T02:30",
            "0000-01-01T00:00",
        ] {
            assert_eq!(
                picker_date(malformed, |_| panic!(
                    "malformed input must not reach Windows"
                )),
                PickerDate::Fallback,
                "{malformed}"
            );
        }
    }

    #[test]
    fn ambiguous_fold_uses_earlier_match_and_gap_advances_by_the_transition() {
        let zone = berlin();
        let gap = resolve_wall(&zone, wall("2026-03-29T02:30:00.125")).unwrap();
        assert_eq!(gap, wall("2026-03-29T01:30:00.125"));
        assert_eq!(zone.wall_at(gap), Some(wall("2026-03-29T03:30:00.125")));
        assert_eq!(
            resolve_wall(&zone, wall("2026-10-25T02:30")),
            Some(wall("2026-10-25T00:30"))
        );
        assert_eq!(
            resolve_wall(&zone, wall("2026-04-04T02:30")),
            Some(wall("2026-04-04T00:30"))
        );
        assert_eq!(
            advance_civil_date(&zone, gap),
            Some(wall("2026-03-30T01:30:00.125"))
        );
    }

    #[test]
    fn a_gap_can_be_thirty_minutes() {
        let zone = FixedZone {
            initial_offset: 630,
            transitions: vec![(wall("2026-10-03T15:30"), 660)],
            candidate_biases: [-630, -660, 0],
        };
        let gap = resolve_wall(&zone, wall("2026-10-04T02:15")).unwrap();
        assert_eq!(gap, wall("2026-10-03T15:45"));
        assert_eq!(zone.wall_at(gap), Some(wall("2026-10-04T02:45")));
    }

    #[test]
    fn spring_transition_changes_only_the_parsed_text_at_the_recording_boundary() {
        use crate::message_events::parsed::{ContentListeners, Listener, ParsedSend};
        use std::num::NonZeroU64;
        static SPRING: Listener = Listener(|profile, content| {
            super::super::shortcut::replacement_with_clock(true, profile, content, || FixedClock {
                now: wall("2026-03-28T11:00"),
                zone: berlin(),
            })
        });
        let draft = String::from("Meet `9:00` and `15:30`, keep `9:5` and <t:5:t>.");
        let props = draft.clone();
        let input = ParsedSend {
            channel: NonZeroU64::MIN,
            content: draft.clone(),
            rest: (true, vec![7, 9], "chat_input", props),
        };
        let mut listeners = ContentListeners::default();
        listeners.add(&SPRING);
        let record = listeners.apply(&embercord_core::Profile::default(), input);
        assert_eq!(record.channel, NonZeroU64::MIN);
        assert_eq!(record.rest, (true, vec![7, 9], "chat_input", draft));
        assert_eq!(
            record.content,
            format!(
                "Meet <t:{}:t> and <t:{}:t>, keep `9:5` and <t:5:t>.",
                wall("2026-03-29T07:00") / 1_000,
                wall("2026-03-28T14:30") / 1_000
            )
        );
    }

    #[test]
    fn shortcuts_roll_by_twenty_three_or_twenty_five_hours() {
        for (now, before, expected, hours) in [
            (
                "2026-03-28T11:00",
                "2026-03-28T08:00",
                "2026-03-29T07:00",
                23,
            ),
            (
                "2026-10-24T10:00",
                "2026-10-24T07:00",
                "2026-10-25T08:00",
                25,
            ),
        ] {
            let mut clock = FixedClock {
                now: wall(now),
                zone: berlin(),
            };
            assert_eq!(
                clock.following_local_date(wall(before)),
                Some(wall(before) + hours * 3_600_000)
            );
            assert_eq!(
                replace_shortcuts("`9:00`", true, Options::default(), &mut clock),
                format!("<t:{}:t>", wall(expected) / 1_000)
            );
        }
    }

    #[test]
    fn next_midnight_and_ordinary_advance_cross_the_calendar_year() {
        let zone = berlin();
        let reference = wall("2026-12-31T09:00");
        assert_eq!(
            resolve_reference(&zone, reference, LocalTime { hour: 0, minute: 0 }, true),
            Some(wall("2026-12-31T23:00"))
        );
        assert_eq!(
            advance_civil_date(&zone, reference),
            Some(wall("2027-01-01T09:00"))
        );
    }

    #[test]
    fn new_year_wall_time_can_require_the_previous_utc_year_bias() {
        struct NewYearZone(FixedZone);

        impl LocalZone for NewYearZone {
            fn biases(&self, year: u16) -> Option<[i32; 3]> {
                match year {
                    2026 => Some([-60; 3]),
                    2027 => Some([-120; 3]),
                    _ => None,
                }
            }

            fn wall_at(&self, instant: i64) -> Option<i64> {
                self.0.wall_at(instant)
            }
        }

        let zone = NewYearZone(FixedZone {
            initial_offset: 60,
            transitions: vec![(wall("2027-01-01T00:00"), 120)],
            candidate_biases: [0; 3],
        });
        assert_eq!(
            resolve_wall(&zone, wall("2027-01-01T00:30")),
            Some(wall("2026-12-31T23:30"))
        );
    }
    #[test]
    fn unsupported_civil_dates_are_distinct_from_malformed_input_and_epoch_zero() {
        for date in [
            "0001-01-01T00:00",
            "1600-02-29T12:00",
            "30828-01-01T00:00",
            "100000-01-01T00:00",
        ] {
            assert_eq!(
                picker_date(date, |_| panic!("outside Windows year range")),
                PickerDate::Unsupported,
                "{date}"
            );
        }
        for date in [
            "1500-02-29T00:00",
            "30828-04-31T00:00",
            "100000-01-01T25:00",
        ] {
            assert_eq!(
                picker_date(date, |_| panic!("malformed civil fields")),
                PickerDate::Fallback,
                "{date}"
            );
        }
        for (date, year) in [("1601-01-01T00:00", 1601), ("30827-01-01T00:00", 30_827)] {
            assert_eq!(
                picker_date(date, |system| {
                    assert_eq!(system.wYear, year);
                    None
                }),
                PickerDate::Unsupported
            );
        }
        assert_eq!(
            picker_date("1970-01-01T00:00", |_| Some(0)),
            PickerDate::Exact(0)
        );
    }

    #[test]
    fn an_unavailable_timezone_leaves_local_input_unresolved() {
        // Keep the production constructor linked without querying the host zone in fixtures.
        let _constructor: fn() -> WindowsLocalClock = WindowsLocalClock::new;
        let mut clock = WindowsLocalClock { zone: None };
        assert_eq!(
            clock.parse_datetime_local("2026-03-29T02:30"),
            PickerDate::Unsupported
        );
        assert_eq!(clock.parse_datetime_local(""), PickerDate::Fallback);
        assert_eq!(
            clock.resolve_local(0, LocalTime { hour: 9, minute: 0 }, false),
            None
        );
    }
}
