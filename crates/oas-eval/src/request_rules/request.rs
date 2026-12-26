//! Differences in whole requests.
//!
//! [`explain`] finds all values of a request again, once for Rust and once for C++ with the listed
//! differences, and compares them with what both sides have. [`Walk`] takes each value apart, and
//! [`is_examined`] scans and scores the ones of Rust again. This module has the order of the values
//! in URI and headers.

use std::collections::{BTreeMap, BTreeSet};

use oas_decode::{
    Budget, ContentType, ContentTypeHeader, LearnedTypes, Limits, Location, TypeSet, base64, detect,
};
use oas_engine::CleanHeaders;

use super::deep::{
    About, CPP_PART_BYTES, EIGHTH_LAYER, Found, Kind, LONG_VALUE_PARTS, OF_VALUES, PART_BYTES,
    Rules, Value, Walk,
};
use super::examine::{is_examined, unsigned_head};
use crate::compare::Allowed;
use crate::compare_requests::{RecordedValue, RequestDifference, Setup};
use crate::oracle::{BlockPlace, Record};
use crate::policy::Keys;
use crate::requests::RequestCase;

// The golden files show neither of these two, so tests of `oas-engine` do.
/// `tests/inspect.rs`, `two_exceptions_on_one_field_both_count`.
const EXCEPTION_UNION: &str = "exception-union";
/// `tests/headers.rs`, `the_whole_prefix_of_negotiate_is_compared`.
const NEGOTIATE_PREFIX: &str = "negotiate-prefix";
/// A rest of the URI that begins with a NUL byte.
const QUERY_NUL: &str = "query-nul";

pub(crate) const IDS: &[&str] = &[EXCEPTION_UNION, NEGOTIATE_PREFIX, QUERY_NUL];

/// The listed differences that account for every value on both sides, or none.
///
/// Whether the segments of a path were examined and whether the head was blocked depends on scores,
/// so this is taken from the two sides. Both must have examined the same segments.
pub(crate) fn explain(
    difference: &RequestDifference<'_>,
    allowed: &Allowed,
    setup: &Setup<'_>,
) -> BTreeSet<&'static str> {
    let request = Request::new(difference.case, setup);
    let all = OF_VALUES.iter().chain([&QUERY_NUL]).copied();
    explain_with(
        &request,
        difference,
        all.filter(|id| allowed.contains(id)).collect(),
    )
    .unwrap_or_default()
}

fn explain_with(
    request: &Request<'_>,
    difference: &RequestDifference<'_>,
    allowed: BTreeSet<&'static str>,
) -> Option<BTreeSet<&'static str>> {
    let (cpp, ours) = (difference.cpp, difference.ours);
    let rescans =
        |of: &dyn Fn(&str) -> bool| [Location::Url, Location::Referer].map(|l| of(l.name()));
    let of_ours = rescans(&|location| {
        let mut values = ours.values.iter();
        values.any(|value| value.rescan && value.location.name() == location)
    });
    let of_cpp = rescans(&|location| {
        let mut values = cpp.values.iter();
        // The location can have changed, the name of the segments is the same text.
        values.any(|value| value.rescan && value.name.starts_with(location.as_bytes()))
    });
    if of_ours != of_cpp {
        return None;
    }
    let is_blocked = ours.end.is_none() && ours.verdicts.critical;
    let expected = request.values(None, of_ours, !is_blocked)?;
    if !is_ours(&expected, &ours.values) || !is_examined(request, &expected, ours, !is_blocked) {
        return None;
    }
    let has_eighth_layer = expected.iter().any(|found| found.eighth_layer);
    if has_eighth_layer && !allowed.contains(EIGHTH_LAYER) {
        return None;
    }

    let is_blocked = cpp.blocked_at.critical == Some(BlockPlace::Head);
    let solve = |allowed: &BTreeSet<&'static str>| {
        let rules = Rules::new(allowed.clone());
        let expected = request.values(Some(&rules), of_cpp, !is_blocked)?;
        is_cpp(&expected, &cpp.values, &rules).then(|| rules.used.take())
    };
    // A rule that is not needed is not named.
    let mut rules = solve(&allowed)?;
    for id in rules.clone() {
        rules.remove(id);
        if solve(&rules).is_none() {
            rules.insert(id);
        }
    }
    if has_eighth_layer {
        rules.insert(EIGHTH_LAYER);
    }
    Some(rules)
}

/// Rust has exactly these values, a long one in parts of the same length.
fn is_ours(expected: &[Found], ours: &[RecordedValue]) -> bool {
    let values = expected.iter().filter(|found| found.kind != Kind::Token);
    let parts = values.flat_map(|found| {
        let empty = found.value.is_empty().then_some(&b""[..]);
        let parts = empty.into_iter().chain(found.value.chunks(PART_BYTES));
        parts.map(move |part| (found, part))
    });
    parts.clone().count() == ours.len()
        && parts.zip(ours).all(|((found, part), ours)| {
            (&*found.location, &*found.name, found.rescan)
                == (ours.location.name().as_bytes(), &*ours.name, ours.rescan)
                && part == ours.value
        })
}

/// C++ has exactly these values. It can have a long one in parts with other borders.
fn is_cpp(expected: &[Found], cpp: &[Record], rules: &Rules) -> bool {
    let mut records = cpp.iter().peekable();
    for found in expected {
        let is_part = |record: &&Record| {
            (record.location.as_bytes(), &*record.name, record.rescan)
                == (&*found.location, &*found.name, found.rescan)
        };
        let mut rest = &*found.value;
        let mut lengths = Vec::new();
        loop {
            let Some(record) = records.next_if(is_part) else {
                return false;
            };
            let Some(after) = rest.strip_prefix(&*record.value) else {
                return false;
            };
            lengths.push(record.value.len());
            rest = after;
            if rest.is_empty() {
                break;
            }
            // Only a long value has more than one part.
            if record.value.len() < CPP_PART_BYTES {
                return false;
            }
        }
        let has_other_borders = lengths != part_lengths(found.value.len());
        if has_other_borders && !rules.uses(LONG_VALUE_PARTS) {
            return false;
        }
    }
    records.next().is_none()
}

/// The lengths of the parts of Rust.
fn part_lengths(length: usize) -> Vec<usize> {
    let mut lengths = Vec::new();
    let mut rest = length;
    while rest > PART_BYTES {
        lengths.push(PART_BYTES);
        rest = rest.saturating_sub(PART_BYTES);
    }
    lengths.push(rest);
    lengths
}

/// A request, and what decides about its values besides it.
pub(super) struct Request<'a> {
    pub(super) case: &'a RequestCase,
    pub(super) setup: &'a Setup<'a>,
    pub(super) keys: Keys,
    content_type: ContentType,
    boundary: Option<Vec<u8>>,
}

impl LearnedTypes for Request<'_> {
    fn learned(&self, location: Location, name: &[u8]) -> TypeSet {
        self.setup.learned.types(&self.keys.of(location, name))
    }
}

impl<'a> Request<'a> {
    fn new(case: &'a RequestCase, setup: &'a Setup<'a>) -> Self {
        let header = case.header("content-type").and_then(|value| {
            ContentTypeHeader::parse(value, &mut Budget::new(Limits::default())).ok()
        });
        let content_type = header
            .as_ref()
            .map(|header| header.kind)
            .unwrap_or_default();
        let boundary = header.and_then(|header| header.boundary);
        Self {
            case,
            setup,
            keys: Keys::new(case),
            content_type,
            boundary: boundary.filter(|_| content_type == ContentType::Multipart),
        }
    }

    pub(super) fn is_wbxml_type(&self) -> bool {
        self.content_type == ContentType::Wbxml
    }

    /// All values in their order. `None` if a value has something that [`Walk`] cannot follow.
    fn values(
        &self,
        rules: Option<&Rules>,
        rescans: [bool; 2],
        has_body: bool,
    ) -> Option<Vec<Found>> {
        let about = About {
            content_type: self.content_type,
            boundary: self.boundary.as_deref(),
            samples: &self.setup.model.signatures,
            learned: self,
        };
        let mut walk = Walk::new(about, rules);
        let [of_url, of_referer] = rescans;
        let places = [Location::Url, Location::UrlParam];
        self.uri(&mut walk, &self.case.uri, places, of_url);
        // The last value of each name counts.
        let headers = self.case.headers.iter();
        let headers = headers.map(|(name, value)| (name.to_ascii_lowercase(), &**value));
        for (name, value) in headers.collect::<BTreeMap<_, _>>() {
            match &*name {
                b"host" => {}
                b"cookie" => {
                    let pairs = walk.pairs(value, b';', false);
                    walk.part(Location::Cookie, |walk| {
                        for (name, value) in &pairs {
                            let name = name.trim_ascii_start();
                            walk.value(Value::new(Location::Cookie, Some(name), value));
                        }
                    });
                }
                b"referer" => {
                    let places = [Location::Referer, Location::RefererParam];
                    self.uri(&mut walk, value, places, of_referer);
                }
                _ => self.header(&mut walk, &name, value),
            }
        }
        if has_body {
            let body = self.case.body();
            let ends = piece_ends(&self.case.chunks);
            walk.part(Location::Body, |walk| walk.value(Value::body(&body, &ends)));
        }
        walk.finish()
    }

    fn uri(
        &self,
        walk: &mut Walk<'_>,
        uri: &[u8],
        [of_base, of_parameters]: [Location; 2],
        has_rescan: bool,
    ) {
        let (base, rest) = uri_parts(uri);
        if !base.is_empty() {
            walk.part(of_base, |walk| walk.value(Value::new(of_base, None, base)));
        }
        if has_rescan {
            let mut path = Vec::new();
            if detect::is_url_encoded(base) {
                detect::unquote(base, false, &mut path);
            } else {
                path.extend_from_slice(base);
            }
            let name = of_base.name().as_bytes();
            let segments = path.strip_prefix(b"/").unwrap_or(&path);
            for segment in segments.split(|byte| *byte == b'/') {
                walk.rescan(of_base, |walk| {
                    walk.value(Value::new(of_base, Some(name), segment));
                });
            }
        }
        let Some((rest, separator)) = rest else {
            return;
        };
        if rest.starts_with(b"\0") && walk.uses(QUERY_NUL) {
            return;
        }
        let percent = detect::is_url_encoded(rest) && !detect::has_bad_utf8(rest);
        let pairs = walk.pairs(rest, separator, percent);
        walk.part(of_parameters, |walk| {
            for (name, value) in &pairs {
                walk.value(Value::new(of_parameters, Some(name), value));
            }
        });
    }

    fn header(&self, walk: &mut Walk<'_>, name: &[u8], value: &[u8]) {
        let signatures = &self.setup.model.signatures;
        let mut examine = |value: &[u8]| {
            walk.part(Location::Header, |walk| {
                walk.value(Value::new(Location::Header, Some(name), value));
            });
        };
        if name == b"authorization" {
            if let Some(head) = unsigned_head(value) {
                walk.token(name, &[name, b": ", &head].concat());
                return;
            }
            if is_examined_token(value) {
                examine(value);
            }
            return;
        }
        let is_clean = if name.starts_with(b"x-newrelic-") {
            matches!(name, b"x-newrelic-id" | b"x-newrelic-transaction") && is_one_run(value)
        } else {
            signatures.header_is_clean(name, value, CleanHeaders::Model) == Some(true)
        };
        if is_clean {
            return;
        }
        if !signatures.name_is_harmless(name) {
            examine(name);
        }
        let value = if name == b"user-agent" {
            signatures.without_agent_prefix(value)
        } else {
            value
        };
        if !value.is_empty() {
            examine(value);
        }
    }
}

/// The base, and the rest with its separator.
fn uri_parts(uri: &[u8]) -> (&[u8], Option<(&[u8], u8)>) {
    let end = uri.iter().position(|byte| *byte == 0).unwrap_or(uri.len());
    let start = uri.iter().position(|byte| b"?;".contains(byte));
    let Some((base, [sign, rest @ ..])) = start
        .filter(|at| *at < end)
        .and_then(|at| uri.split_at_checked(at))
    else {
        return (uri, None);
    };
    if rest.is_empty() {
        return (base, None);
    }
    if *sign == b'?' {
        return (base, Some((rest, b'&')));
    }
    let mut pair = rest.splitn(2, |byte| *byte == b'=');
    let (name, value) = (pair.next().unwrap_or_default(), pair.next());
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"_*-".contains(byte);
    let Some(value) = value.filter(|_| name.iter().all(is_name)) else {
        return (uri, None);
    };
    let separator = value.iter().position(|byte| b"&;".contains(byte));
    let is_last = separator.is_some_and(|at| at.saturating_add(1) == value.len());
    let separator = separator.filter(|_| !is_last).and_then(|at| value.get(at));
    (base, Some((rest, separator.copied().unwrap_or(b'&'))))
}

/// Whether all of the text is one run of Base64 that leaves no text.
fn is_one_run(value: &[u8]) -> bool {
    let replaced = base64::replace(value, &mut Budget::new(Limits::default()));
    replaced.is_ok_and(|replaced| {
        replaced.text.is_empty() && replaced.decoded.saturating_add(replaced.deleted) == 1
    })
}

/// Whether the value of `authorization` is examined.
fn is_examined_token(value: &[u8]) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.starts_with(b"bearer ") {
        let token = value.get(7..).unwrap_or_default();
        let mut parts = token.splitn(2, |byte| *byte == b'.');
        let head = base64::align(parts.next().unwrap_or_default());
        let text = base64::replace(&head, &mut Budget::new(Limits::default()));
        return parts.next().is_some() && text.is_ok_and(|replaced| replaced.text.is_empty());
    }
    let token = value.get(10..).unwrap_or_default();
    lower.starts_with(b"negotiate ") && !is_one_run(&base64::align(token))
}

/// Where the pieces of a body end that C++ examines one after the other. It waits until a piece is
/// long enough.
fn piece_ends(chunks: &[Vec<u8>]) -> Vec<usize> {
    let (mut ends, mut end, mut length) = (Vec::new(), 0_usize, 0_usize);
    for chunk in chunks {
        end = end.saturating_add(chunk.len());
        length = length.saturating_add(chunk.len());
        if length >= CPP_PART_BYTES {
            ends.push(end);
            length = 0;
        }
    }
    if length > 0 {
        ends.push(end);
    }
    ends
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use std::fs::File;
    use std::io::Read;
    use std::path::Path;
    use std::sync::LazyLock;

    use flate2::read::GzDecoder;
    use oas_engine::{FieldScore, Finding, Findings, Model, ScanOf, SkipReason};
    use oas_learn::AssetState;

    use super::*;
    use crate::compare_requests::{Level, Recorded, RecordedScan, record};
    use crate::golden::read_lines;
    use crate::learned::TestLearned;
    use crate::oracle::OracleRequest;
    use crate::policy::TestPolicy;

    static MODEL: LazyLock<Model> = LazyLock::new(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
        let mut data = Vec::new();
        let mut file = GzDecoder::new(File::open(path).unwrap());
        file.read_to_end(&mut data).unwrap();
        Model::load(&data).unwrap()
    });

    fn all_ids() -> BTreeSet<&'static str> {
        OF_VALUES.iter().chain([&QUERY_NUL]).copied().collect()
    }

    fn explained(
        case: &RequestCase,
        cpp: &OracleRequest,
        ours: &Recorded,
        allowed: BTreeSet<&'static str>,
    ) -> Option<BTreeSet<&'static str>> {
        let setup = Setup::new(&MODEL);
        let difference = RequestDifference {
            case,
            cpp,
            ours,
            first: Level::Values,
            at: 0,
        };
        explain_with(&Request::new(case, &setup), &difference, allowed)
    }

    fn no_score() -> FieldScore {
        FieldScore {
            score: 0.0,
            score_unfiltered: 0.0,
            keywords: Vec::new(),
            scored: Vec::new(),
            filtered: Vec::new(),
            parts: Vec::new(),
            pairs: Vec::new(),
        }
    }

    fn each_scan(values: &mut [RecordedValue], at: usize, change: fn(&mut RecordedScan)) {
        values[at].scans.iter_mut().for_each(change);
    }

    /// A request of the golden file `request` for each rule. Some need more than one.
    const KNOWN: [(&str, u64); 19] = [
        ("depth-lost", 4491),
        ("eighth-layer", 3129),
        ("empty-part", 3675),
        ("long-name", 3079),
        ("long-value-parts", 3655),
        ("name-restored", 3871),
        ("nosql-prefix", 1887),
        ("value-not-lost", 3116),
        ("value-not-lost", 3115),
        ("json-empty-name", 3084),
        ("percent-cut-escape", 782),
        ("percent-raw-byte", 1605),
        ("url-cut-escape", 3053),
        ("url-raw-byte", 4119),
        ("utf16-high-byte", 3138),
        ("xml-after-error", 268),
        ("xml-after-error", 4008),
        ("xml-reference-kept", 1575),
        ("query-nul", 3059),
    ];

    /// The same for the golden file `request_pieces`.
    const KNOWN_IN_PIECES: [(&str, u64); 9] = [
        ("confluence-trailing-byte", 1),
        ("json-cut-end", 2),
        ("empty-part", 5),
        ("url-raw-byte", 8),
        ("empty-part", 9),
        ("long-value-parts", 13),
        ("long-value-parts", 14),
        ("long-value-parts", 15),
        ("json-control-byte", 16),
    ];

    #[test]
    fn a_rule_explains_only_its_own_difference() {
        let ids = KNOWN.iter().chain(&KNOWN_IN_PIECES).map(|(id, _)| *id);
        assert_eq!(ids.collect::<BTreeSet<_>>(), all_ids());
        only_its_own("request", &KNOWN);
        only_its_own("request_pieces", &KNOWN_IN_PIECES);
    }

    fn only_its_own(file: &str, known: &[(&str, u64)]) {
        let cases: Vec<RequestCase> = read_lines(&format!("{file}.cases"));
        let answers: Vec<OracleRequest> = read_lines(&format!("{file}.oracle"));
        for (id, number) in known.iter().copied() {
            let at = usize::try_from(number).unwrap() - 1;
            let (case, cpp) = (&cases[at], &answers[at]);
            assert_eq!((case.id, cpp.id), (number, number));
            let ours = record(case, cpp, &Setup::new(&MODEL), &mut AssetState::new());
            let found = explained(case, cpp, &ours, all_ids()).unwrap();
            assert!(found.contains(id), "{number}: {found:?}");
            // Each entry is needed, and no other one.
            assert_eq!(
                explained(case, cpp, &ours, found.clone()),
                Some(found.clone())
            );
            for needed in &found {
                let mut others = all_ids();
                others.remove(needed);
                if *needed == QUERY_NUL {
                    // A NUL byte also is one that has to be escaped.
                    others.remove("url-raw-byte");
                }
                assert_eq!(
                    explained(case, cpp, &ours, others),
                    None,
                    "{number} {needed}"
                );
            }

            // A changed value, name or location, a missing record and one too many.
            for at in 0..cpp.values.len() {
                let changes: [fn(&mut Vec<Record>, usize); 6] = [
                    |values, at| values[at].value.push(b'x'),
                    |values, at| values[at].name.push(b'x'),
                    |values, at| values[at].location.push('x'),
                    |values, at| values[at].rescan ^= true,
                    |values, at| drop(values.remove(at)),
                    |values, at| values.insert(at, values[at].clone()),
                ];
                for (number_of_change, change) in changes.iter().enumerate() {
                    let mut changed = cpp.clone();
                    change(&mut changed.values, at);
                    let found = explained(case, &changed, &ours, all_ids());
                    assert_eq!(found, None, "{number}, C++, {at}: {number_of_change}");
                }
            }
            // A changed best finding.
            let finding = Finding {
                location: Location::Url,
                name: Vec::new(),
                text: b"x".to_vec(),
                score: no_score(),
                patterns: BTreeMap::new(),
                attack_types: BTreeSet::new(),
            };
            let changes: [fn(&mut Option<Finding>, &Finding); 5] = [
                |best, other| {
                    *best = match best {
                        Some(_) => None,
                        None => Some(other.clone()),
                    }
                },
                |best, _| best.iter_mut().for_each(|best| best.text.push(b'x')),
                |best, _| best.iter_mut().for_each(|best| best.name.push(b'x')),
                |best, _| best.iter_mut().for_each(|best| best.score.score += 1.0),
                |best, _| best.iter_mut().for_each(|best| best.score.keywords.clear()),
            ];
            for (number_of_change, change) in changes.iter().enumerate() {
                for is_head in [true, false] {
                    let mut changed = ours.clone();
                    let best = if is_head {
                        &mut changed.best_head
                    } else {
                        &mut changed.best_end
                    };
                    change(best, &finding);
                    if changed == ours {
                        continue;
                    }
                    let found = explained(case, cpp, &changed, all_ids());
                    assert_eq!(found, None, "{number}, best, {is_head}: {number_of_change}");
                }
            }
            // For values, scans, findings and scores.
            for at in 0..ours.values.len() {
                let changes: [fn(&mut Vec<RecordedValue>, usize); 14] = [
                    |values, at| values[at].value.push(b'x'),
                    |values, at| values[at].name.push(b'x'),
                    |values, at| values[at].location = Location::RefererParam,
                    |values, at| values[at].rescan ^= true,
                    |values, at| values[at].scans.clear(),
                    |values, at| drop(values.remove(at)),
                    |values, at| values.insert(at, values[at].clone()),
                    |values, at| values[at].skipped = Some(SkipReason::OwnCookie),
                    |values, at| {
                        let more = values[at].scans.clone();
                        values[at].scans.extend(more);
                    },
                    |values, at| each_scan(values, at, |scan| scan.of = ScanOf::Name),
                    |values, at| {
                        // As if the text was not suspicious, and the other way round.
                        each_scan(values, at, |scan| {
                            scan.findings = match &scan.findings {
                                Some(_) => None,
                                None => Some(Findings::default()),
                            };
                        });
                    },
                    |values, at| {
                        each_scan(values, at, |scan| {
                            if let Some(findings) = &mut scan.findings {
                                findings.keywords.push(b"x".to_vec());
                            }
                        });
                    },
                    |values, at| {
                        each_scan(values, at, |scan| {
                            scan.scored = match &scan.scored {
                                Some(_) => None,
                                None => Some(no_score()),
                            };
                        });
                    },
                    |values, at| {
                        each_scan(values, at, |scan| {
                            if let Some(score) = &mut scan.scored {
                                score.score += 1.0;
                            }
                        });
                    },
                ];
                for (number_of_change, change) in changes.iter().enumerate() {
                    let mut changed = ours.clone();
                    change(&mut changed.values, at);
                    if changed == ours {
                        continue;
                    }
                    let found = explained(case, cpp, &changed, all_ids());
                    assert_eq!(found, None, "{number}, Rust, {at}: {number_of_change}");
                }
            }
        }
    }

    /// The walk is only a proof if it finds the same as the inspection where nothing differs.
    #[test]
    fn the_walk_finds_what_the_inspection_finds() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
        let read = |name| std::fs::read(folder.join(name)).unwrap();
        let learned = TestLearned::from_json(&read("learned.json")).unwrap();
        let policy = TestPolicy::from_json(&read("policy.json")).unwrap();
        let mut without_answer = Vec::new();
        // The kinds of values that `examine` knows. Each of them must occur.
        let mut seen = [0; 8];
        for name in ["request", "request_policy", "request_learned"] {
            let mut setup = Setup::new(&MODEL);
            if name == "request_learned" {
                setup.learned = &learned;
            }
            if name == "request_policy" {
                setup.policy = Some(&policy);
            }
            let cases: Vec<RequestCase> = read_lines(&format!("{name}.cases"));
            let answers: Vec<OracleRequest> = read_lines(&format!("{name}.oracle"));
            for (case, cpp) in cases.iter().zip(&answers) {
                let ours = record(case, cpp, &setup, &mut AssetState::new());
                if ours.limit.is_some() || cpp.limits.which.is_some() {
                    continue;
                }
                let rescans = [Location::Url, Location::Referer].map(|location| {
                    let mut values = ours.values.iter();
                    values.any(|value| value.rescan && value.location == location)
                });
                let has_body = ours.end.is_some();
                let request = Request::new(case, &setup);
                let is_blocked = !has_body && ours.verdicts.critical;
                let Some(expected) = request.values(None, rescans, !is_blocked) else {
                    without_answer.push((name, case.id));
                    continue;
                };
                assert!(is_ours(&expected, &ours.values), "{name} {}", case.id);
                let is_examined = is_examined(&request, &expected, &ours, !is_blocked);
                assert!(is_examined, "{name} {}", case.id);
                let of_skip = |why| ours.values.iter().any(|value| value.skipped == Some(why));
                let any = |test: &dyn Fn(&Found) -> bool| expected.iter().any(test);
                for (seen, is_there) in seen.iter_mut().zip([
                    any(&|found| found.kind == Kind::Token),
                    any(&|found| found.kind == Kind::Content),
                    any(&|found| found.split.is_some()),
                    any(&|found| found.binary),
                    any(&|found| found.rescan),
                    any(&|found| found.key.starts_with(b"csp-report.")),
                    of_skip(SkipReason::FixedFinding),
                    of_skip(SkipReason::AnalyticsCookie),
                ]) {
                    *seen += i32::from(is_there);
                }
            }
        }
        assert!(seen.iter().all(|count| *count > 0), "{seen:?}");
        assert_eq!(without_answer, []);
    }
}
