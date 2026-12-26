//! How far the learning of an asset is.
//!
//! The level is a number from 0 to 6 with the names in [`super::texts::level_name`]. A run goes up by
//! one level at most, except from level 0 for an asset that has learned long enough already. The level
//! is no enum, because a stored number outside of this range has rules of its own.

/// What the level depends on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LevelInput {
    /// The level so far.
    pub level: i64,
    /// Since the first telemetry.
    pub hours: f64,
    /// All requests since then.
    pub requests: i64,
    /// The number of requests at the last step.
    pub previous: i64,
    /// The web requests of the last 7 days.
    pub web_requests_7d: i64,
    pub learn_ratio: f64,
    /// How many of the suggestions have the severity `critical`.
    pub critical_suggestions: u64,
    pub suggestions: u64,
    pub decisions: u64,
    /// The trusted sources there are, see [`trusted_sources`].
    pub trusted: i64,
    /// The trusted sources that the policy asks for.
    pub trusted_wanted: i64,
}

/// The new level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub level: i64,
    /// The number of requests that the next step is compared with.
    pub previous: i64,
    /// If the level was set directly. Then `startupTime` becomes the begin of the telemetry.
    pub recovered: bool,
}

/// What the next level needs in any case. Some conditions allow fewer hours.
pub(super) struct Needs {
    pub requests: i64,
    pub hours: i64,
    /// Trusted sources above the number that the policy asks for.
    pub sources: Option<i64>,
}

/// The needs for the step up from the levels 1 to 5.
pub(super) fn needs(level: i64) -> Option<Needs> {
    let (requests, hours, sources) = match level {
        1 => (1000, 6, None),
        2 => (10_000, 24, None),
        3 => (50_000, 72, None),
        4 => (1_000_000, 168, Some(2)),
        5 => (10_000_000, 216, Some(5)),
        _ => return None,
    };
    Some(Needs {
        requests,
        hours,
        sources,
    })
}

/// Makes one step, or sets the level of an asset that has none but has learned for more than 6 hours.
pub fn next_level(now: &LevelInput) -> Step {
    if now.level < -1 {
        return Step {
            level: -1,
            previous: now.requests,
            recovered: false,
        };
    }
    if now.level == 0 && now.hours > 6.0 && now.requests > 1000 {
        return recovered(now);
    }
    if goes_up(now) {
        return Step {
            level: now.level.saturating_add(1),
            previous: now.requests,
            recovered: false,
        };
    }
    Step {
        level: now.level,
        previous: now.previous,
        recovered: false,
    }
}

/// If a source is missing for the step up from this level.
fn sources_missing(now: &LevelInput, more: i64) -> bool {
    now.trusted < now.trusted_wanted.saturating_add(more)
}

fn recovered(now: &LevelInput) -> Step {
    let before = |hours: f64, requests| now.hours < hours || now.requests < requests;
    let (level, previous) = if before(24.0, 10_000) {
        (2, now.requests)
    } else if before(72.0, 50_000) {
        (3, now.requests)
    } else if before(168.0, 1_000_000) || sources_missing(now, 2) {
        (4, now.web_requests_7d)
    } else if before(216.0, 10_000_000) || sources_missing(now, 5) {
        (5, now.web_requests_7d)
    } else {
        (6, now.requests)
    };
    Step {
        level,
        previous,
        recovered: true,
    }
}

fn goes_up(now: &LevelInput) -> bool {
    if now.level == 0 {
        return now.requests > 0;
    }
    let Some(needs) = needs(now.level) else {
        return false;
    };
    if now.requests < needs.requests
        || (now.level >= 2 && now.requests < now.previous.saturating_mul(2))
        || needs.sources.is_some_and(|more| sources_missing(now, more))
    {
        return false;
    }
    let hours = whole_hours(now.hours);
    if hours >= needs.hours {
        return true;
    }
    match now.level {
        2 => hours >= 18 && now.learn_ratio >= 0.1 && now.requests >= 25_000,
        3 => hours >= 48 && now.learn_ratio >= 0.3,
        4 => now.critical_suggestions <= 1 && (hours >= 120 || (hours >= 72 && now.decisions > 0)),
        5 => now.suggestions <= 1 && (hours >= 168 || (hours >= 96 && now.learn_ratio > 0.5)),
        _ => false,
    }
}

/// 23.9 is 23.
#[allow(clippy::cast_possible_truncation)]
pub(super) fn whole_hours(hours: f64) -> i64 {
    hours as i64
}

/// The learned values for each value with a high level, from the file of the agent.
#[allow(clippy::cast_precision_loss)]
pub fn learn_ratio(learned: u64, levels: u64) -> f64 {
    learned as f64 / levels.saturating_add(1) as f64
}

/// Counts the trusted sources in the values of a policy. A network counts with all of its addresses.
pub fn trusted_sources<'a>(values: impl Iterator<Item = &'a str>) -> i64 {
    values.map(sources_in).fold(0, add)
}

/// The sum, or the largest number.
fn add(a: i64, b: i64) -> i64 {
    a.saturating_add(b)
}

/// The sources that a value stands for. Only the first address in it counts.
fn sources_in(value: &str) -> i64 {
    match network(value) {
        Some(None) => 1,
        // 2^(32-n) without its fraction. A length that is no number of 64 bits counts nothing.
        Some(Some(length)) => match length.parse::<i64>() {
            Ok(length) => u32::try_from(32_i64.saturating_sub(length))
                .ok()
                .and_then(|bits| 1_i64.checked_shl(bits))
                .unwrap_or(0),
            Err(_) => 0,
        },
        None if value.contains('*') => 5,
        None => 1,
    }
}

/// Finds the first `(?:\d+\.){3}\d+(/\d+)?` and gives the digits after the `/`.
///
/// It goes over the text once: an address is four groups of digits with one `.` between each two.
fn network(value: &str) -> Option<Option<&str>> {
    let mut groups = 0_u32;
    let mut rest = value;
    loop {
        let start = rest.find(|c: char| c.is_ascii_digit())?;
        // Anything but a single `.` begins a new address.
        if rest.get(..start) != Some(".") {
            groups = 0;
        }
        rest = rest
            .get(start..)?
            .trim_start_matches(|c: char| c.is_ascii_digit());
        groups = groups.saturating_add(1);
        if groups == 4 {
            break;
        }
    }
    let Some(after) = rest.strip_prefix('/') else {
        return Some(None);
    };
    let digits = after.trim_start_matches(|c: char| c.is_ascii_digit());
    let digits = after.strip_suffix(digits).unwrap_or_default();
    Some(Some(digits).filter(|digits| !digits.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sum_stops_at_the_largest_number() {
        assert_eq!(add(i64::MAX, 1), i64::MAX);
        assert_eq!(add(i64::MAX - 1, 1), i64::MAX);
        assert_eq!(add(1, 2), 3);
    }
}
