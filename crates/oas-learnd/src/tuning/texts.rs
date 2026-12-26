//! The texts of the answers.
//!
//! They are the ones of the service in Go, letter by letter, because the user interface shows them and
//! `logQuery` is compared byte by byte.

use super::collapse::FindingKind;
use super::level::{needs, whole_hours};

const PROTECTED: &str =
    "Well done! The asset is protected and critical severity events will be blocked!";

/// The name of a level, empty for a number outside of 0 to 6.
pub fn level_name(level: i64) -> &'static str {
    match level {
        0 => "No Data",
        1 => "Kindergarten",
        2 => "Primary School",
        3 => "High School",
        4 => "Graduate",
        5 => "Master",
        6 => "PHD",
        _ => "",
    }
}

/// What is missing for the next level. 0 means nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Missing {
    pub requests: i64,
    pub hours: i64,
    pub sources: i64,
}

impl Missing {
    /// `level` and `previous` are the new ones of the run.
    pub fn new(
        level: i64,
        hours: f64,
        requests: i64,
        previous: i64,
        trusted: i64,
        wanted: i64,
    ) -> Self {
        let Some(needs) = needs(level) else {
            return Self::default();
        };
        let wanted_requests = match level {
            1 => needs.requests,
            _ => needs.requests.max(previous.saturating_mul(2)),
        };
        let missing_hours = needs.hours.saturating_sub(whole_hours(hours));
        let sources = needs.sources.map_or(0, |more| {
            wanted.saturating_add(more).saturating_sub(trusted)
        });
        Self {
            requests: wanted_requests.saturating_sub(requests).max(0),
            hours: missing_hours.max(0),
            sources: sources.max(0),
        }
    }
}

/// The text for what is missing for the next level.
pub fn level_tooltip(
    level: i64,
    hours: f64,
    requests: i64,
    previous: i64,
    trusted: i64,
    wanted: i64,
) -> String {
    let (begin, ready) = match level {
        0 => return "At least one HTTP request is required".to_owned(),
        1 => (
            "To advance to the next level",
            "ready to proceed to primary school",
        ),
        2 => (
            "To advance to the next level",
            "ready to proceed to high school",
        ),
        3 => ("To graduate", "ready to graduate"),
        4 => ("To become a master", "ready to proceed to Master"),
        5 => ("To get your PhD", "ready to proceed to PhD"),
        _ => return String::new(),
    };
    let missing = Missing::new(level, hours, requests, previous, trusted, wanted);
    let mut parts = Vec::new();
    if missing.requests > 0 {
        let requests = missing.requests;
        parts.push(format!("at least {requests} additional HTTP requests"));
    }
    if missing.hours > 0 {
        parts.push(format!("{} additional learning hours", missing.hours));
    }
    if missing.sources > 0 {
        let sources = missing.sources;
        parts.push(format!(
            "configuration of at least {sources} additional trusted sources"
        ));
    }
    if parts.is_empty() {
        return ready.to_owned();
    }
    format!("{begin}, {} are required", parts.join(" and "))
}

/// The settings of the practice of an asset.
#[derive(Clone, Copy)]
pub enum Practice<'a> {
    /// The stored values, or else those of the policy.
    Known { mode: &'a str, level: &'a str },
    /// No mode is stored, and the policy was asked and has nothing for the asset. It is asked from
    /// level 4 on.
    Missing,
}

/// What the user can do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recommendation {
    /// 0 to 5, or -1 for a level below 0.
    pub number: i64,
    pub name: &'static str,
    pub tooltip: String,
}

/// The recommendation for the new level of a run.
///
/// `missing` is what [`Missing::new`] gives for the same level. `critical` is the number of suggestions
/// with the severity `critical`.
pub fn recommendation(
    level: i64,
    missing: &Missing,
    suggestions: u64,
    critical: u64,
    practice: &Practice<'_>,
) -> Recommendation {
    let (number, name) = match level {
        0 => (0, "Send Traffic"),
        4 | 5 if critical > 0 => (2, "Review Tuning Suggestions With Critical Severity"),
        4 | 5 => (3, "Prevent Critical Severity"),
        6 if suggestions > 0 => (4, "Review Tuning Suggestions"),
        6 => (5, "Prevent High Severity And Above"),
        ..0 => (-1, ""),
        // 1 to 3, and above 6
        _ => (1, "Keep Learning"),
    };
    Recommendation {
        number,
        name,
        tooltip: recommendation_tooltip(level, number, missing, practice),
    }
}

fn recommendation_tooltip(
    level: i64,
    number: i64,
    missing: &Missing,
    practice: &Practice<'_>,
) -> String {
    let (mode, practice_level) = match *practice {
        Practice::Missing if level >= 4 => return PROTECTED.to_owned(),
        Practice::Missing => ("", ""),
        Practice::Known { mode, level } => (mode, level),
    };
    let text = match number {
        0 => "Verify agent installation",
        1 => {
            let what = match (missing.requests > 0, missing.hours > 0) {
                (true, true) => "HTTP requests and time",
                (true, false) => "HTTP requests",
                (false, _) => "time",
            };
            return format!("The learning mechanism requires additional {what}");
        }
        2 => {
            "The learning mechanism generated critical tuning suggestions, review them and decide \
             whether the events are malicious or benign"
        }
        3 if mode == "Detect" => {
            "The system is ready to prevent critical severity events. Please navigate to threat \
             prevention tab and change the web attacks practice settings. We will recommend to \
             prevent high severity events upon getting a PhD"
        }
        3 if practice_level == "Critical" => {
            return format!(
                "{PROTECTED} We will recommend to prevent high severity events upon getting a PhD"
            );
        }
        3 => PROTECTED,
        4 => {
            "The learning mechanism generated tuning suggestions, review them and decide whether \
             the events are malicious or benign"
        }
        5 if mode == "Detect" || practice_level == "Critical" => {
            "The system is ready to prevent high and critical severity events. Please navigate to \
             threat prevention tab and change the web attacks practice settings"
        }
        5 => {
            "Well done! The asset is protected and high and critical severity events will be blocked!"
        }
        _ => "",
    };
    text.to_owned()
}

/// The columns of the logs of a suggestion, each with its title.
pub const LOG_COLUMNS: [(&str, &str); 27] = [
    ("eventTime", "Event Time"),
    ("eventName", "Event Name"),
    ("eventReferenceId", "Event Reference ID"),
    ("eventSeverity", "Event Severity"),
    ("eventConfidence", "Event Confidence"),
    ("eventLevel", "Event Level"),
    ("agentId", "Agent UUID"),
    ("practiceType", "Practice Type"),
    ("practiceSubType", "Practice SubType"),
    ("httpSourceId", "Source Identifier"),
    ("httpHostName", "HTTP Host"),
    ("httpMethod", "HTTP Method"),
    ("httpUriPath", "HTTP URI Path"),
    ("httpUriQuery", "HTTP URI Query"),
    ("waapIncidentType", "AppSec Incident Type"),
    ("waapUserReputation", "AppsSec User Reputation"),
    ("matchedLocation", "Matched Location"),
    ("matchedParameter", "Matched Parameter"),
    ("matchedSample", "Matched Sample"),
    ("waapFoundIndicators", "Found Indicators"),
    ("waapOverride", "AppSec Override"),
    ("securityAction", "Security Action"),
    ("ruleName", "Rule Name"),
    ("assetName", "Asset Name"),
    ("practiceName", "Practice Name"),
    ("sourceIp", "Source IP"),
    ("sourcePort", "Source Port"),
];

/// The text of `logQuery`. It is stored and shown, and not used to ask the database.
pub fn log_query(kind: FindingKind, title: &str, severity: &str, asset: &str) -> String {
    let columns = LOG_COLUMNS.map(|(column, title)| format!("{column} as \"{title}\""));
    let mut conditions = vec![format!("eventseverity={}", literal(&capital(severity)))];
    if !asset.is_empty() {
        conditions.push(format!("assetid={}", literal(asset)));
    }
    conditions.push("eventtime::timestamp >= CURRENT_TIMESTAMP - interval '7 days'".to_owned());
    conditions.push(format!("{}={}", log_column(kind), literal(title)));
    let (columns, conditions) = (columns.join(", "), conditions.join(" and "));
    format!("select {columns} from appsec where {conditions}")
}

/// The column that has the title of a finding.
pub(super) fn log_column(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::Source => "httpsourceid",
        FindingKind::Url => "httpuripath",
        FindingKind::ParameterName => "matchedparameter",
        FindingKind::ParameterValue => "matchedsample",
    }
}

/// The text with a capital first letter in each word, as the severity is in the table.
///
/// A word ends at white space, and at each sign of ASCII but `_`.
pub(super) fn capital(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut inside = false;
    for character in text.chars() {
        if inside {
            result.push(character);
        } else {
            result.extend(character.to_uppercase());
        }
        inside = if character.is_ascii() {
            character.is_ascii_alphanumeric() || character == '_'
        } else {
            !character.is_whitespace()
        };
    }
    result
}

/// A text as a literal of PostgreSQL.
fn literal(text: &str) -> String {
    let text = text.replace('\'', "''");
    if text.contains('\\') {
        format!(" E'{}'", text.replace('\\', "\\\\"))
    } else {
        format!("'{text}'")
    }
}
