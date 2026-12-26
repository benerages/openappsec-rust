//! The list of the differences that are intended, `docs/learnd/differences.md`.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

const LABELS: [&str; 6] = ["Where", "Go", "Rust", "Reason", "Example", "Consent"];
const PLACES: [&str; 5] = ["files", "answers", "rows", "frame", "process"];

/// The entries of the list by their ids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowed {
    entries: BTreeMap<String, Entry>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Entry {
    /// Whether `Where:` names `files`.
    files: bool,
    /// Whether the consent is given.
    given: bool,
}

/// The number of the line that does not have the form of the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListError {
    pub line: usize,
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: the list has another form there", self.line)
    }
}

impl Error for ListError {}

fn is_id(id: &str) -> bool {
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    !id.is_empty() && id.chars().all(allowed)
}

fn is_date(text: &str) -> bool {
    let mut parts = text.split('-');
    let mut digits = |count: usize| {
        let part = parts.next().unwrap_or_default();
        part.len() == count && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    digits(4) && digits(2) && digits(2) && parts.next().is_none()
}

/// Whether the consent is given, or `None` for another form.
fn consent(text: &str) -> Option<bool> {
    if text == "open" {
        return Some(false);
    }
    let base = text.strip_prefix("given, ")?;
    let is_decision = |part: &str| {
        let number = part.strip_prefix('D').unwrap_or_default();
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    };
    let decisions = base.split(", ").all(is_decision);
    let person = base
        .rsplit_once(", ")
        .is_some_and(|(name, date)| !name.trim().is_empty() && is_date(date));
    (decisions || person).then_some(true)
}

impl Allowed {
    /// Reads the list. Its form is described at its beginning.
    ///
    /// # Errors
    ///
    /// The first line that does not have this form.
    pub fn read(text: &str) -> Result<Self, ListError> {
        let mut entries = BTreeMap::new();
        let mut lines = text
            .lines()
            .enumerate()
            .map(|(place, line)| (place.saturating_add(1), line))
            .skip_while(|(_, line)| !line.starts_with("## "))
            .peekable();
        let mut last = 0;
        while let Some((line, heading)) = lines.next() {
            let id = heading.strip_prefix("## ").filter(|id| is_id(id));
            let Some(id) = id else {
                return Err(ListError { line });
            };
            last = line;
            let mut entry = Entry::default();
            for label in LABELS {
                let empty = lines.next();
                let next = lines.next();
                let (Some((_, "")), Some((line, next))) = (empty, next) else {
                    let line = last.saturating_add(1);
                    return Err(ListError { line });
                };
                last = line;
                let text = next
                    .strip_prefix(label)
                    .and_then(|rest| rest.strip_prefix(": "))
                    .filter(|text| !text.trim().is_empty())
                    .ok_or(ListError { line })?;
                match label {
                    "Where" => {
                        let mut places = text.split(", ");
                        if !places.all(|place| PLACES.contains(&place)) {
                            return Err(ListError { line });
                        }
                        entry.files = text.split(", ").any(|place| place == "files");
                    }
                    "Consent" => entry.given = consent(text).ok_or(ListError { line })?,
                    _ => {}
                }
            }
            if entries.insert(id.to_owned(), entry).is_some() {
                return Err(ListError { line });
            }
            // an empty line before the next heading
            if let Some((line, next)) = lines.next()
                && (!next.is_empty() || lines.peek().is_none())
            {
                return Err(ListError { line });
            }
        }
        if entries.is_empty() && last > 0 {
            return Err(ListError { line: last });
        }
        Ok(Self { entries })
    }

    /// Whether an entry can explain a difference in files.
    #[must_use]
    pub fn explains_files(&self, id: &str) -> bool {
        self.entries.get(id).is_some_and(|entry| entry.files)
    }

    #[must_use]
    pub fn is_given(&self, id: &str) -> bool {
        self.entries.get(id).is_some_and(|entry| entry.given)
    }
}
