use chrono::{DateTime, Datelike, Timelike, Utc};
use std::ptr;
#[cfg(any(test, feature = "native-development-hooks"))]
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::{
    Foundation::SYSTEMTIME,
    Globalization::{
        DATE_SHORTDATE, GetDateFormatEx, GetTimeFormatEx, LOCALE_NOUSEROVERRIDE, TIME_NOSECONDS,
    },
    System::Time::SystemTimeToTzSpecificLocalTimeEx,
};

pub(crate) fn timestamp(ms: i64) -> String {
    let Some(utc) = DateTime::from_timestamp_millis(ms) else {
        return "Unknown time".into();
    };
    local_timestamp(utc).unwrap_or_else(|| format!("{} UTC", utc.format("%Y-%m-%d %H:%M:%S")))
}

fn local_timestamp(utc: DateTime<Utc>) -> Option<String> {
    local_display(utc, None)
}

#[cfg(any(test, feature = "native-development-hooks"))]
pub(crate) fn message_timestamp(ms: i64) -> Option<String> {
    let utc = DateTime::from_timestamp_millis(ms)?;
    let mut today = SYSTEMTIME::default();
    // SAFETY: GetLocalTime fills the caller's SYSTEMTIME on the current thread.
    unsafe { GetLocalTime(&raw mut today) };
    local_display(utc, Some(&today))
}

/// Message creation time is encoded in the upper 42 bits of a Discord
/// snowflake. Use only for real retained messages with no original time.
pub(crate) fn original_time(sent: Option<i64>, message: u64, real: bool) -> Option<i64> {
    sent.or_else(|| {
        let millis = message >> 22;
        (real && millis != 0).then_some(1_420_070_400_000 + millis as i64)
    })
}

fn local_time(utc: DateTime<Utc>) -> Option<SYSTEMTIME> {
    if !(1601..=9999).contains(&utc.year()) {
        return None;
    }
    let utc = SYSTEMTIME {
        wYear: utc.year() as u16,
        wMonth: utc.month() as u16,
        wDay: utc.day() as u16,
        wHour: utc.hour() as u16,
        wMinute: utc.minute() as u16,
        wSecond: utc.second() as u16,
        ..SYSTEMTIME::default()
    };
    let mut local = SYSTEMTIME::default();
    // SAFETY: The null time zone uses the active zone's dynamic rules for
    // the supplied timestamp. Windows writes into the local SYSTEMTIME.
    (unsafe { SystemTimeToTzSpecificLocalTimeEx(ptr::null(), &utc, &raw mut local) } != 0)
        .then_some(local)
}

fn local_display(utc: DateTime<Utc>, header_today: Option<&SYSTEMTIME>) -> Option<String> {
    let local = local_time(utc)?;
    let mut time = [0; 128];
    // SAFETY: local is fully initialized, and time is the stated number of UTF-16 units.
    let time_len = unsafe {
        GetTimeFormatEx(
            ptr::null(),
            // The history panel distinguishes edits within a minute. Row headers do not.
            if header_today.is_some() {
                TIME_NOSECONDS
            } else {
                LOCALE_NOUSEROVERRIDE
            },
            &local,
            ptr::null(),
            time.as_mut_ptr(),
            time.len() as i32,
        )
    };
    if time_len <= 1 {
        return None;
    }
    let time = String::from_utf16_lossy(&time[..time_len as usize - 1]);
    // Compare the local calendar dates after conversion, including on DST boundaries.
    if header_today.is_some_and(|today| same_day(today, &local)) {
        return Some(time);
    }
    let mut date = [0; 128];
    // SAFETY: local is fully initialized, and date is the stated number of UTF-16 units.
    let date_len = unsafe {
        GetDateFormatEx(
            ptr::null(),
            DATE_SHORTDATE,
            &local,
            ptr::null(),
            date.as_mut_ptr(),
            date.len() as i32,
            ptr::null(),
        )
    };
    if date_len <= 1 {
        return None;
    }
    let date = String::from_utf16_lossy(&date[..date_len as usize - 1]);
    Some(if header_today.is_some() {
        format!("{date} {time}")
    } else {
        format!("{date}, {time}")
    })
}

fn same_day(left: &SYSTEMTIME, right: &SYSTEMTIME) -> bool {
    (left.wYear, left.wMonth, left.wDay) == (right.wYear, right.wMonth, right.wDay)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_message_dates_use_only_a_real_messages_timestamp_bits() {
        let message = ((1_704_110_400_000_u64 - 1_420_070_400_000) << 22) | 0x3f_ffff;
        assert_eq!(original_time(None, message, true), Some(1_704_110_400_000));
        assert_eq!(original_time(Some(77), message, true), Some(77));
        assert_eq!(original_time(None, message, false), None);
        assert_eq!(original_time(None, 1, true), None);
    }

    #[test]
    fn only_a_current_local_day_header_omits_the_date() {
        let instant = DateTime::from_timestamp_millis(1_704_067_100_000).unwrap();
        let today = local_time(instant).unwrap();
        let time = local_display(instant, Some(&today)).unwrap();
        let history = local_display(instant, None).unwrap();
        assert!(history.contains(", "));
        for date in [
            SYSTEMTIME {
                wYear: today.wYear - 1,
                ..today
            },
            SYSTEMTIME {
                wMonth: today.wMonth % 12 + 1,
                ..today
            },
            SYSTEMTIME {
                wDay: today.wDay % 28 + 1,
                ..today
            },
        ] {
            let dated = local_display(instant, Some(&date)).unwrap();
            assert!(dated.len() > time.len() && dated.ends_with(&time));
        }
    }

    #[test]
    fn native_format_distinguishes_seconds_within_one_minute() {
        let format = |ms| local_timestamp(DateTime::from_timestamp_millis(ms).unwrap()).unwrap();
        assert_ne!(format(1_684_152_011_000), format(1_684_152_012_000));
        assert_eq!(
            message_timestamp(1_684_152_011_000),
            message_timestamp(1_684_152_012_000)
        );
        assert_ne!(
            message_timestamp(1_684_152_011_000),
            message_timestamp(1_684_152_071_000)
        );
        assert_eq!(message_timestamp(i64::MAX), None);
    }

    #[test]
    fn dates_before_the_windows_epoch_use_utc() {
        assert_eq!(timestamp(-11_644_473_600_001), "1600-12-31 23:59:59 UTC");
        assert_eq!(timestamp(i64::MAX), "Unknown time");
    }
}
