//! What Rust must find in the values of a request.
//!
//! The values come from [`Walk`](super::deep::Walk). Each is given to `scan` and `score_field`
//! directly, and the steps around these two are written a second time here. So a record of the
//! inspection counts only if it has the findings, the score and the best finding of this.

use std::collections::{BTreeMap, BTreeSet};

use oas_decode::{
    Budget, Format, LearnedTypes, Limits, Location, Outcome, SampleType, Split, base64, detect,
};
use oas_engine::{
    FieldExceptions, FieldRule, FieldScore, Finding, Findings, Hit, Sample, ScanOf, Scratch,
    SkipReason, Stage, Switches, scan, score_field, unescape,
};

use super::deep::{ENTITY, Found, Kind, PART_BYTES};
use super::request::Request;
use crate::compare_requests::{Recorded, RecordedScan, RecordedValue, merge};
use crate::policy::TestPolicy;

/// Whether the inspection recorded for these values what it must record. `expected` has all of
/// them. Without `has_end` the request ended after the headers.
pub(super) fn is_examined(
    request: &Request<'_>,
    expected: &[Found],
    ours: &Recorded,
    has_end: bool,
) -> bool {
    examine(request, expected, ours, has_end).unwrap_or(false)
}

/// `None` at a limit.
fn examine(
    request: &Request<'_>,
    expected: &[Found],
    ours: &Recorded,
    has_end: bool,
) -> Option<bool> {
    let mut examiner = Examiner::new(request);
    let mut records = ours.values.iter();
    let mut best_head = None;
    let mut is_head = true;
    // The best finding of a path while its segments are examined.
    let mut of_path = None;
    for found in expected {
        if found.rescan && of_path.is_none() {
            of_path = examiner.best.take();
            let is_reason = |best: &Finding| {
                let mut keywords = best.score.keywords.iter();
                best.location.name().as_bytes() == found.location
                    && best.score.score != 0.0
                    && !keywords.any(|keyword| keyword.starts_with(b"/"))
            };
            if !of_path.as_ref().is_some_and(is_reason) {
                return Some(false);
            }
        } else if !found.rescan {
            examiner.end_segments(&mut of_path);
        }
        if is_head && found.location == b"body" {
            best_head.clone_from(&examiner.best);
            is_head = false;
        }
        if found.kind == Kind::Token {
            examiner.unsigned_token(found);
            continue;
        }
        let empty = found.value.is_empty().then_some(&b""[..]);
        for part in empty.into_iter().chain(found.value.chunks(PART_BYTES)) {
            let expected = examiner.part(found, part)?;
            let is_same = |ours: &RecordedValue| {
                ours.skipped == expected.skipped && ours.scans == expected.scans
            };
            if !records.next().is_some_and(is_same) {
                return Some(false);
            }
        }
    }
    examiner.end_segments(&mut of_path);
    if is_head {
        best_head.clone_from(&examiner.best);
    }
    let best_end = examiner.best.filter(|_| has_end);
    Some(records.next().is_none() && ours.best_head == best_head && ours.best_end == best_end)
}

#[derive(Default)]
struct Expected {
    skipped: Option<SkipReason>,
    scans: Vec<RecordedScan>,
}

struct Examiner<'a> {
    request: &'a Request<'a>,
    policy: Option<TestPolicy>,
    is_wbxml: bool,
    scratch: Scratch,
    best: Option<Finding>,
}

impl<'a> Examiner<'a> {
    fn new(request: &'a Request<'a>) -> Self {
        let policy = request.setup.policy;
        Self {
            request,
            policy: policy.map(|policy| policy.for_case(request.case)),
            is_wbxml: detect::is_wbxml(&request.case.body()),
            scratch: Scratch::default(),
            best: None,
        }
    }

    /// The finding in the whole path stays if a segment has one too.
    fn end_segments(&mut self, of_path: &mut Option<Finding>) {
        if let Some(of_path) = of_path.take()
            && self.best.is_some()
        {
            self.best = Some(of_path);
        }
    }

    /// Examines a value, or a part of a long one. `None` at a limit.
    fn part(&mut self, found: &Found, part: &[u8]) -> Option<Expected> {
        let mut expected = Expected::default();
        if found.kind == Kind::Content {
            expected.scans.push(recorded(ScanOf::Value, None, None));
            return Some(expected);
        }
        let location = found.place()?;
        let mut value = part;
        if location == Location::Cookie {
            expected.skipped = skipped_cookie(&found.name);
            if expected.skipped.is_some() {
                return Some(expected);
            }
            if found.depth == 0 && found.value.len() <= PART_BYTES {
                value = inside_quotes(value);
            }
        }
        let policy = self.policy.as_ref();
        if !policy.is_some_and(|policy| policy.skips(location, &found.name, value))
            && let Some((text, keyword, attack_type)) = self.fixed(location, &found.name, value)
        {
            expected.skipped = Some(SkipReason::FixedFinding);
            let score = fixed_score(10.0, keyword, Vec::new());
            self.offer(fixed_finding(found, location, text, score, attack_type));
            return Some(expected);
        }

        let mut of_name = None;
        if self.has_unusual_name(found, location, value) {
            of_name = self.scan(location, &found.key, false, None)?;
            let scored = match &of_name {
                Some(name) => Some(self.judge(found, location, name, &name.unescaped)?),
                None => None,
            };
            let scan = recorded(ScanOf::Name, of_name.clone(), scored);
            expected.scans.push(scan);
        }
        let of_value = self.scan(location, value, found.binary, found.split)?;
        let mut scored = None;
        if let Some(of_value) = &of_value {
            let mut all = of_value.clone();
            let mut text = of_value.unescaped.clone();
            if location == Location::UrlParam
                && let Some(name) = of_name
                && !name.keywords.is_empty()
                && !all.keywords.is_empty()
            {
                text = [&*name.unescaped, b"?", &text].concat();
                merge(&mut all, name);
            }
            scored = Some(self.judge(found, location, &all, &text)?);
        }
        let scan = recorded(ScanOf::Value, of_value, scored);
        expected.scans.push(scan);
        Some(expected)
    }

    /// Text, keyword and attack type of a value that needs no scan.
    fn fixed<'v>(
        &self,
        location: Location,
        name: &[u8],
        value: &'v [u8],
    ) -> Option<(&'v [u8], &'static str, &'static str)> {
        if value == ENTITY {
            return Some((b"<!ENTITY", "xml_entity", "XML External Entity"));
        }
        let is_url = value.starts_with(b"http://") || value.starts_with(b"https://");
        let types = self.request.learned(location, name);
        (is_url && types.iter().eq([SampleType::LocalFilePath])).then_some((
            value,
            "url_instead_of_file",
            "URL instead of file",
        ))
    }

    fn has_unusual_name(&self, found: &Found, location: Location, value: &[u8]) -> bool {
        let key = &*found.key;
        let signatures = &self.request.setup.model.signatures;
        let is_place = !matches!(
            location,
            Location::Url | Location::Referer | Location::Header
        );
        let is_strange = found.depth == 0 && is_place && !signatures.name_is_harmless(key);
        let is_encoded = || {
            let (mut plain, mut rest) = (Vec::new(), Vec::new());
            let done = unescape(key, &mut plain, &mut rest, &mut budget());
            done.is_err() || plain != key
        };
        let is_segment = location == Location::Url && !key.is_empty() && key != b"url.id";
        let is_escaped = location == Location::UrlParam
            && !(detect::is_url_encoded(key) && detect::is_url_encoded(value))
            && is_encoded();
        is_strange || (found.key_depth == 2 && (is_segment || is_escaped))
    }

    /// The findings in a text. The outer `None` means that a limit was hit.
    fn scan(
        &mut self,
        location: Location,
        text: &[u8],
        binary: bool,
        split: Option<Split>,
    ) -> Option<Option<Findings>> {
        let sample = Sample {
            value: text,
            stage: Stage::from(location),
            binary,
            split,
        };
        let scanned = scan(
            &sample,
            &self.request.setup.model.signatures,
            Switches::CPP.value_work,
            &mut self.scratch,
            &mut budget(),
        );
        (scanned.outcome == Outcome::Complete).then_some(scanned.findings)
    }

    /// Scores what was found and offers it as the best finding.
    fn judge(
        &mut self,
        found: &Found,
        location: Location,
        findings: &Findings,
        text: &[u8],
    ) -> Option<FieldScore> {
        let setup = self.request.setup;
        let name = &*found.name;
        let rule = match &self.policy {
            Some(policy) => policy.rule(location, name, findings),
            None => FieldRule::default(),
        };
        let has_type = self.request.is_wbxml_type() && found.depth == 0;
        let hit = Hit {
            location,
            name,
            filter_key: &self.request.keys.of(location, name),
            findings,
            ignored: &rule.ignored_indicators,
            types: self.request.learned(location, name),
            wbxml: location == Location::Body && (self.is_wbxml || has_type),
            any_score: found.rescan,
        };
        let model = setup.model;
        let score = score_field(
            &model.scores,
            setup.learned,
            &model.lists,
            &hit,
            &mut budget(),
        );
        let score = score.ok()?;
        let is_finding = found.rescan || score.score >= f64::from(1.4_f32);
        if is_finding && rule.ignore.is_none() && !is_csp_report(found, text, score.score) {
            let names = findings.patterns.keys();
            let types = names.flat_map(|name| model.signatures.attack_types(name));
            let mut attack_types: BTreeSet<String> = types.cloned().collect();
            if attack_types.len() > 1 {
                attack_types.remove("General");
            }
            self.offer(Finding {
                location,
                name: name.to_vec(),
                text: text.to_vec(),
                score: score.clone(),
                patterns: findings.patterns.clone(),
                attack_types,
            });
        }
        Some(score)
    }

    /// Of two equal scores the first stays.
    fn offer(&mut self, finding: Finding) {
        let best = self.best.as_ref();
        if best.is_none_or(|best| best.score.score < finding.score.score) {
            self.best = Some(finding);
        }
    }

    /// A token without a signature is merged into the best finding, which keeps its score.
    fn unsigned_token(&mut self, found: &Found) {
        let score = fixed_score(9.0, "alg:none", vec![9.0]);
        let new = fixed_finding(found, Location::Header, &found.value, score, "JWT");
        let Some(best) = &mut self.best else {
            self.best = Some(new);
            return;
        };
        let after = if best.text.is_empty() {
            &new.text
        } else {
            &best.text
        };
        best.text = [&*new.text, b"?", after].concat();
        best.location = new.location;
        best.name = new.name;
        if !best.score.keywords.contains(&b"alg:none".to_vec()) {
            best.score.keywords.push(b"alg:none".to_vec());
        }
        if !best.score.parts.contains(&9.0) {
            best.score.parts.push(9.0);
        }
        best.attack_types.insert("JWT".to_owned());
        best.attack_types.remove("General");
    }
}

/// Each step gets its own. Rust was not over a limit.
fn budget() -> Budget {
    Budget::new(Limits::default())
}

fn recorded(of: ScanOf, findings: Option<Findings>, scored: Option<FieldScore>) -> RecordedScan {
    RecordedScan {
        of,
        findings,
        scored,
    }
}

fn fixed_score(score: f64, keyword: &str, parts: Vec<f64>) -> FieldScore {
    FieldScore {
        score,
        score_unfiltered: score,
        keywords: vec![keyword.into()],
        scored: Vec::new(),
        filtered: Vec::new(),
        parts,
        pairs: Vec::new(),
    }
}

fn fixed_finding(
    found: &Found,
    location: Location,
    text: &[u8],
    score: FieldScore,
    attack_type: &str,
) -> Finding {
    Finding {
        location,
        name: found.name.clone(),
        text: text.to_vec(),
        score,
        patterns: BTreeMap::new(),
        attack_types: BTreeSet::from([attack_type.to_owned()]),
    }
}

fn contains(text: &[u8], part: &[u8]) -> bool {
    position(text, part).is_some()
}

fn position(text: &[u8], part: &[u8]) -> Option<usize> {
    text.windows(part.len()).position(|bytes| bytes == part)
}

fn skipped_cookie(name: &[u8]) -> Option<SkipReason> {
    if [&b"fnserr"[..], b"__fn1522082288", b"_fn_nsess"]
        .iter()
        .any(|part| contains(name, part))
    {
        return Some(SkipReason::OwnCookie);
    }
    // `_gat` begins with `_ga`.
    (contains(name, b"_ga") || contains(name, b"_gid")).then_some(SkipReason::AnalyticsCookie)
}

fn inside_quotes(value: &[u8]) -> &[u8] {
    [b"\"", b"'"]
        .iter()
        .find_map(|quote| value.strip_prefix(*quote)?.strip_suffix(*quote))
        .unwrap_or(value)
}

fn is_csp_report(found: &Found, text: &[u8], score: f64) -> bool {
    if score >= 8.0 || found.location != b"body" || found.root != Some(Format::Json) {
        return false;
    }
    match &*found.key {
        b"csp-report.blocked-uri" | b"csp-report.script-sample" => true,
        b"csp-report.original-policy" => is_csp_policy(text),
        _ => false,
    }
}

/// `default-src\s+[^\w]+.*report-uri\s+[^\w]+`, where `.` is no line feed.
fn is_csp_policy(text: &[u8]) -> bool {
    let is_word = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    let after = |text: &[u8], word: &[u8]| position(text, word)?.checked_add(word.len());
    // Where a space and the bytes behind it that belong to no word end.
    let end_of_signs = |rest: &[u8]| {
        let [b' ' | b'\t'..=b'\r', signs @ ..] = rest else {
            return None;
        };
        let count = signs.iter().take_while(|byte| !is_word(byte)).count();
        (count > 0).then(|| count.saturating_add(1))
    };
    let mut rest = text;
    while let Some(at) = after(rest, b"default-src") {
        rest = rest.get(at..).unwrap_or_default();
        let Some(end) = end_of_signs(rest) else {
            continue;
        };
        let after_signs = rest.get(end..).unwrap_or_default();
        let line_end = after_signs.iter().position(|byte| *byte == b'\n');
        let line_end = line_end.unwrap_or(after_signs.len());
        let mut start = 0_usize;
        while let Some(at) = after(after_signs.get(start..).unwrap_or_default(), b"report-uri") {
            start = start.saturating_add(at);
            if start > line_end {
                break;
            }
            if end_of_signs(after_signs.get(start..).unwrap_or_default()).is_some() {
                return true;
            }
        }
    }
    false
}

/// The decoded head of a token in lower case, if it says that there is no signature.
pub(super) fn unsigned_head(value: &[u8]) -> Option<Vec<u8>> {
    let (prefix, token) = value.split_at_checked(7)?;
    let end = token.iter().position(|byte| *byte == b'.')?;
    let head = base64::align(token.get(..end)?);
    let text = base64::replace(&head, &mut budget()).ok()?.text;
    let text = text.to_ascii_lowercase();
    let after_spaces = |rest: &[u8]| -> Vec<u8> {
        let is_space = |byte: &&u8| matches!(byte, b' ' | b'\t'..=b'\r');
        rest.iter().skip_while(is_space).copied().collect()
    };
    let mut rest = &*text;
    let mut is_unsigned = false;
    while let Some(at) = position(rest, b"\"alg\"") {
        rest = rest.get(at.saturating_add(5)..).unwrap_or_default();
        let value = after_spaces(rest);
        let value = value.strip_prefix(b":").map(after_spaces);
        is_unsigned |= value.is_some_and(|value| value.starts_with(b"\"none\""));
    }
    (prefix.eq_ignore_ascii_case(b"bearer ") && is_unsigned).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_has_two_words_and_signs_behind_each() {
        for (text, expected) in [
            ("default-src 'self'; report-uri /a", true),
            ("default-src  * report-uri\t\"", true),
            (
                "default-src default-src 'a' report-uri b report-uri /",
                true,
            ),
            ("default-src '\n; report-uri /a", true),
            ("default-src 'a'\n; report-uri /a", false),
            ("default-src a; report-uri /a", false),
            ("default-src 'a'; report-uri a", false),
            ("report-uri /a; default-src 'a'", false),
            ("default-src 'a'; report-uri ", false),
            ("", false),
        ] {
            assert_eq!(is_csp_policy(text.as_bytes()), expected, "{text}");
        }
    }

    #[test]
    fn only_a_head_that_names_no_algorithm_is_unsigned() {
        use ::base64::{Engine as _, prelude::BASE64_STANDARD_NO_PAD};
        let of = |head: &str| {
            let token = format!("Bearer {}.a.b", BASE64_STANDARD_NO_PAD.encode(head));
            unsigned_head(token.as_bytes())
        };
        let head = "{\"typ\":\"JWT\",\"alg\" : \"NONE\"}";
        assert_eq!(of(head), Some(head.to_ascii_lowercase().into_bytes()));
        assert_eq!(of("{\"typ\":\"JWT\",\"alg\":\"HS256\"}"), None);
        assert_eq!(unsigned_head(b"Bearer abc"), None);
        assert_eq!(unsigned_head(b""), None);
    }
}
