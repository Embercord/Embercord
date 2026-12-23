use super::super::local_time::{MAX_YEAR, MIN_YEAR, days_in_month, parse_wall_fields};

/// Local calendar selection. The picker resolves the resulting text with its local clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Civil {
    pub year: u16,
    pub month: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
}

impl Civil {
    pub(super) fn from_text(text: &str) -> Option<Self> {
        let wall = parse_wall_fields(text)?;
        Some(Self {
            year: wall.supported_year()?,
            month: wall.month,
            day: wall.day,
            hour: wall.hour,
            minute: wall.minute,
        })
    }

    pub(super) fn iso(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute
        )
    }

    pub(super) fn days(self) -> u16 {
        days_in_month(u32::from(self.year), self.month)
    }

    pub(super) fn choose(mut self, key: &str) -> Option<Self> {
        let (field, digits) = key.split_at_checked(1)?;
        if (digits.len() > 1 && digits.starts_with('0'))
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let value: u16 = digits.parse().ok()?;
        match field {
            "y" if (MIN_YEAR..=MAX_YEAR).contains(&value) => self.year = value,
            "m" if (1..=12).contains(&value) => self.month = value,
            "d" if (1..=self.days()).contains(&value) => self.day = value,
            "h" if value < 24 => self.hour = value,
            "i" if value < 60 => self.minute = value,
            _ => return None,
        }
        self.day = self.day.min(self.days());
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_uses_local_fields_with_minute_precision() {
        let date = Civil::from_text("2026-03-29T02:05:12.345").unwrap();
        assert_eq!(date.iso(), "2026-03-29T02:05");
        assert_eq!(Civil::from_text(&date.iso()), Some(date));
        for invalid in [
            "",
            "2026-03-29T02:05Z",
            "2026-03-29T02:05:60",
            "2026-02-29T02:05",
            "1600-01-01T00:00",
            "30828-01-01T00:00",
        ] {
            assert_eq!(Civil::from_text(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn month_and_year_choices_clamp_the_day() {
        let january = Civil::from_text("2000-01-31T12:15").unwrap();
        assert_eq!(january.days(), 31);
        let april = january.choose("m4").unwrap();
        assert_eq!(april.days(), 30);
        assert_eq!(april.iso(), "2000-04-30T12:15");
        let leap = january.choose("m2").unwrap();
        assert_eq!(leap.days(), 29);
        assert_eq!(leap.iso(), "2000-02-29T12:15");
        let century = leap.choose("y1900").unwrap();
        assert_eq!(century.days(), 28);
        assert_eq!(century.iso(), "1900-02-28T12:15");
        assert_eq!(leap.choose("y2001").unwrap().day, 28);
        assert_eq!(leap.choose("y2004").unwrap().day, 29);
    }

    #[test]
    fn choices_accept_canonical_keys_and_reject_invalid_values() {
        let date = Civil::from_text("2026-02-15T12:15").unwrap();
        for (key, expected) in [
            ("y1601", "1601-02-15T12:15"),
            ("y30827", "30827-02-15T12:15"),
            ("m12", "2026-12-15T12:15"),
            ("d28", "2026-02-28T12:15"),
            ("h0", "2026-02-15T00:15"),
            ("h23", "2026-02-15T23:15"),
            ("i0", "2026-02-15T12:00"),
            ("i59", "2026-02-15T12:59"),
        ] {
            assert_eq!(date.choose(key).unwrap().iso(), expected);
        }
        for invalid in [
            "", "m", "é2", "m٢", "M2", "a1", "m+2", "m-2", "m2 ", "m02", "y02026", "d01", "h00",
            "i09", "y1600", "y30828", "y65536", "m0", "m13", "d0", "d29", "h24", "i60",
        ] {
            assert_eq!(date.choose(invalid), None, "{invalid}");
        }
    }
}
