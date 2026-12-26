//! Creates the database, the table and the partitions that are missing.
//!
//! Nothing of an event goes into a statement here but the numbers of its day.

use std::fmt::Write;

use super::event::{ColumnType, columns};

pub(super) const DATABASE: &str = "i2datatubeschemasecurityeventlogsv03";

/// The errors of a statement that creates something, if another connection was faster: the database or the
/// table is there, or its name was taken at the same time. `42710` is about the type that each table has. It
/// occurs if the table appears after its own name was looked up. Go does not take it as this case.
pub(super) const ALREADY_THERE: [&str; 4] = ["42P04", "42P07", "23505", "42710"];

pub(super) fn create_database() -> String {
    format!("CREATE DATABASE {DATABASE}")
}

pub(super) fn create_table() -> String {
    let mut sql = String::from("CREATE TABLE appsec (");
    for (index, column) in columns().iter().enumerate() {
        let name = column.name;
        let kind = match column.column_type {
            ColumnType::Text => "TEXT",
            ColumnType::Int => "INT",
            ColumnType::Timestamp => "TIMESTAMP",
            ColumnType::TextArray => "TEXT[]",
        };
        let before = if index == 0 { "" } else { ", " };
        // A `String` takes everything.
        let _ = write!(sql, "{before}{name} {kind}");
    }
    sql.push_str(") PARTITION BY RANGE(eventTime)");
    sql
}

/// A day that exists.
#[derive(Clone, Copy)]
struct Day {
    year: u32,
    month: u32,
    day: u32,
}

impl Day {
    fn length_of_month(self) -> u32 {
        let leap = self.year.is_multiple_of(4)
            && (!self.year.is_multiple_of(100) || self.year.is_multiple_of(400));
        match self.month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        }
    }

    fn next(self) -> Self {
        let Self { year, month, day } = self;
        if day < self.length_of_month() {
            let day = day.saturating_add(1);
            Self { year, month, day }
        } else if month < 12 {
            let month = month.saturating_add(1);
            Self {
                year,
                month,
                day: 1,
            }
        } else {
            Self {
                year: year.saturating_add(1),
                month: 1,
                day: 1,
            }
        }
    }
}

/// The statement for the partition of the day of a time. It is `None` if the time does not have the form
/// `2006-01-02T15:04:05.000`.
pub(super) fn create_partition(time: &str) -> Option<String> {
    let from = day(time)?;
    let to = from.next();
    let Day { year, month, day } = to;
    let bound = |Day { year, month, day }| format!("{year:04}-{month:02}-{day:02}");
    // The name has the end of the partition.
    Some(format!(
        "CREATE TABLE appsec_{year}_{month}_{day} PARTITION OF appsec FOR VALUES FROM ('{}') TO ('{}')",
        bound(from),
        bound(to)
    ))
}

fn day(time: &str) -> Option<Day> {
    let (date, time) = time.split_once('T')?;
    let (year, date) = date.split_once('-')?;
    let (month, day) = date.split_once('-')?;
    let date = Day {
        year: number(year, 4)?,
        month: number(month, 2)?,
        day: number(day, 2)?,
    };
    let (hour, time) = time.split_once(':')?;
    let (minute, time) = time.split_once(':')?;
    let (second, milliseconds) = time.split_once(['.', ','])?;
    let hour = number(hour, 1).or_else(|| number(hour, 2))?;
    let valid = (1..=12).contains(&date.month)
        && (1..=date.length_of_month()).contains(&date.day)
        && hour < 24
        && number(minute, 2)? < 60
        && number(second, 2)? < 60
        && are_milliseconds(milliseconds);
    valid.then_some(date)
}

/// A number with exactly this many digits.
fn number(text: &str, digits: usize) -> Option<u32> {
    let right = text.len() == digits && text.bytes().all(|byte| byte.is_ascii_digit());
    right.then(|| text.parse().ok()).flatten()
}

/// Three digits. As in Go, a sign can be in the place of the first one, if the number is not below 0.
fn are_milliseconds(text: &str) -> bool {
    let after = |sign| text.strip_prefix(sign).and_then(|rest| number(rest, 2));
    number(text, 3).is_some() || after('+').is_some() || after('-') == Some(0)
}
