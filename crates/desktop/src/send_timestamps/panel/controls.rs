//! Native date and time controls for the timestamp picker.

use super::super::local_time::{MAX_YEAR, MIN_YEAR};
use super::calendar::Civil;
use crate::{
    gpui::{self, RawDiv, gpui_px},
    native_controls,
};
use std::{cell::RefCell, ops::RangeInclusive, rc::Rc, sync::LazyLock};

type Choice = (String, String);

const YEAR_RADIUS: u16 = 15;

static DAYS: LazyLock<Vec<Choice>> = LazyLock::new(|| numeric_choices('d', 1..=31, 2).collect());
static MONTHS: LazyLock<Vec<Choice>> = LazyLock::new(|| {
    [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .into_iter()
    .enumerate()
    .map(|(index, name)| (format!("m{}", index + 1), name.to_owned()))
    .collect()
});
static HOURS: LazyLock<Vec<Choice>> = LazyLock::new(|| numeric_choices('h', 0..=23, 2).collect());
static MINUTES: LazyLock<Vec<Choice>> = LazyLock::new(|| numeric_choices('i', 0..=59, 2).collect());

#[derive(Clone)]
struct Years {
    first: u16,
    choices: Rc<[Choice]>,
}

thread_local! {
    static YEARS: RefCell<Option<Years>> = const { RefCell::new(None) };
}

fn numeric_choices(
    prefix: char,
    numbers: RangeInclusive<u16>,
    digits: usize,
) -> impl Iterator<Item = Choice> {
    numbers.map(move |number| (format!("{prefix}{number}"), format!("{number:0digits$}")))
}

fn year_choices(year: u16) -> Years {
    let span = 2 * YEAR_RADIUS;
    let first = year
        .saturating_sub(YEAR_RADIUS)
        .clamp(MIN_YEAR, MAX_YEAR - span);
    YEARS.with_borrow_mut(|cached| {
        if let Some(years) = cached.as_ref().filter(|years| years.first == first) {
            return years.clone();
        }
        let years = Years {
            first,
            choices: numeric_choices('y', first..=first + span, 4).collect(),
        };
        *cached = Some(years.clone());
        years
    })
}

pub(super) fn label(text: &str, pixels: f32) -> Option<RawDiv> {
    let mut label = gpui::private_label(text, pixels)?;
    gpui::style_div(&mut label, |style| {
        // The native TextBlock fallback reserves an empty subtitle.
        let line_height = gpui_px(pixels + 6.0);
        style.length(style.at.font_size, gpui_px(pixels));
        style.length(style.at.line_height, line_height);
        style.length(style.at.size[1], line_height);
    });
    Some(label)
}

pub(super) fn render(id: u64, civil: Civil, callback: fn(u64, &str)) -> Option<RawDiv> {
    if !gpui::supports_push_any() || !native_controls::owned_select_available() {
        return None;
    }

    let years = year_choices(civil.year);
    let columns = [
        (
            "embercord-timestamp-day",
            "Day",
            124.0,
            DAYS.get(..usize::from(civil.days()))?,
            civil.day.checked_sub(1)?,
        ),
        (
            "embercord-timestamp-month",
            "Month",
            146.0,
            MONTHS.as_slice(),
            civil.month.checked_sub(1)?,
        ),
        (
            "embercord-timestamp-year",
            "Year",
            144.0,
            years.choices.as_ref(),
            civil.year.checked_sub(years.first)?,
        ),
        (
            "embercord-timestamp-hour",
            "Hour",
            211.0,
            HOURS.as_slice(),
            civil.hour,
        ),
        (
            "embercord-timestamp-minute",
            "Minute",
            211.0,
            MINUTES.as_slice(),
            civil.minute,
        ),
    ];

    // The native menu reserves a checkmark and scrollbar in addition to
    // the closed select's chevron. Use a full 430 px row for each group.
    let mut groups = gpui::v_stack(10.0)?;
    let mut row = gpui::h_row(8.0, false)?;
    gpui::style_div(&mut row, |style| {
        style.length(style.at.size[0], gpui::W_FULL)
    });
    for (position, (control, caption, width, choices, index)) in columns.into_iter().enumerate() {
        if position == 3 {
            groups = gpui::push_div(groups, row);
            row = gpui::h_row(8.0, false)?;
        }
        let current = &choices.get(usize::from(index))?.0;
        let mut select =
            native_controls::select_owned_labels(control, choices, current, id, callback)?;
        let mut column = gpui::push_div(gpui::v_stack(4.0)?, label(caption, 12.0)?);
        gpui::style_div(&mut column, |style| {
            style.length(style.at.size[0], gpui_px(width))
        });
        gpui::push_any(&mut column, &mut select).then_some(())?;
        row = gpui::push_div(row, column);
    }
    Some(gpui::push_div(groups, row))
}
