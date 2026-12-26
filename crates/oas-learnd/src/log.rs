//! Writes the log, one JSON object per line.
//!
//! A message can name files, sizes and kinds of errors. It never has content: no values, no sources,
//! no bodies and no passwords.

use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warning,
    Info,
    Debug,
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);

/// From now on, [`write`] leaves out what is less important than `level`. At first it is `Info`.
pub fn set_level(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

/// Writes one line to standard error.
pub fn write(level: Level, message: fmt::Arguments<'_>) {
    if level as u8 > LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let mut line = line(level, SystemTime::now(), &message.to_string());
    line.push('\n');
    // There is no other place that could take the error.
    let _ = io::stderr().lock().write_all(line.as_bytes());
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Line<'a> {
    event_time: String,
    event_name: &'a str,
    event_type: &'a str,
    event_audience: &'a str,
    event_audience_team: &'a str,
    event_frequency: &'a str,
    event_log_level: &'a str,
    event_priority: &'a str,
    event_severity: &'a str,
    event_tags: [&'a str; 0],
    event_source: Source<'a>,
    event_data: Data<'a>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Source<'a> {
    event_trace_id: &'a str,
    tenant_id: &'a str,
    agent_id: &'a str,
    issuing_function: &'a str,
    issuing_file: &'a str,
    issuing_line: &'a str,
    code_label: &'a str,
    event_span_id: &'a str,
    event_id: &'a str,
    fog_id: &'a str,
    fog_type: &'a str,
    calling_service: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Data<'a> {
    event_message: &'a str,
    message_data: MessageData,
    state_key: &'a str,
}

/// An object, as in Go. It has no fields, because a line has no other data than its message.
#[derive(Serialize)]
struct MessageData {}

/// One line of the log, without the line feed at its end.
#[must_use]
pub fn line(level: Level, now: SystemTime, message: &str) -> String {
    let (name, severity) = match level {
        Level::Error => ("error", "Critical"),
        Level::Warning => ("warning", "High"),
        Level::Info => ("info", "Info"),
        Level::Debug => ("debug", "Info"),
    };
    let time = utc(now);
    let line = Line {
        event_time: format!("{time}.{:03}Z", time.nanos / 1_000_000),
        event_name: "log",
        event_type: "Code Related",
        event_audience: "Internal",
        event_audience_team: "",
        event_frequency: "",
        event_log_level: name,
        event_priority: "Medium",
        event_severity: severity,
        event_tags: [],
        event_source: Source::default(),
        event_data: Data {
            event_message: message,
            message_data: MessageData {},
            state_key: "",
        },
    };
    // Texts, lists of texts and empty objects always have a form in JSON.
    serde_json::to_string(&line).unwrap_or_default()
}

/// A date and time in UTC. As a text it has whole seconds and no zone: `2026-01-02T03:04:05`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Utc {
    pub year: i64,
    /// From 1.
    pub month: u8,
    /// From 1.
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanos: u32,
}

impl fmt::Display for Utc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            year, month, day, ..
        } = self;
        let Self {
            hour,
            minute,
            second,
            ..
        } = self;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )
    }
}

/// The date and time in UTC. A time before 1970 counts as the beginning of 1970.
#[must_use]
pub fn utc(time: SystemTime) -> Utc {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let small = |value: u64| u8::try_from(value).unwrap_or(u8::MAX);

    // Counts from 0000-03-01, so that a leap day is the last day of its year. An era has 400 years.
    let days = (seconds / 86_400).saturating_add(719_468);
    let day = days % 146_097;
    let year = day
        .saturating_sub(day / 1_460)
        .saturating_add(day / 36_524)
        .saturating_sub(day / 146_096)
        / 365;
    let before = year
        .saturating_mul(365)
        .saturating_add(year / 4)
        .saturating_sub(year / 100);
    let day = day.saturating_sub(before);
    // Months from March. Five of them always have 153 days.
    let month = day.saturating_mul(5).saturating_add(2) / 153;
    let day = day.saturating_sub(month.saturating_mul(153).saturating_add(2) / 5);
    let year = (days / 146_097).saturating_mul(400).saturating_add(year);
    let (year, month) = if month < 10 {
        (year, month.saturating_add(3))
    } else {
        (year.saturating_add(1), month.saturating_sub(9))
    };
    Utc {
        year: i64::try_from(year).unwrap_or(i64::MAX),
        month: small(month),
        day: small(day.saturating_add(1)),
        hour: small(seconds / 3600 % 24),
        minute: small(seconds / 60 % 60),
        second: small(seconds % 60),
        nanos: since.subsec_nanos(),
    }
}
