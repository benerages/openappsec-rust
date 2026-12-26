//! From a decoded value to a finding.
//!
//! The steps are in `docs/behaviour/request.md`.

use std::borrow::Cow;
use std::collections::{BTreeSet, VecDeque};
use std::mem;
use std::sync::LazyLock;

use oas_decode::{
    Budget, Format, Leaf, LeafSink, LearnedTypes, LimitKind, Limits, Location, Note, Outcome,
    SampleType, Skipped, TypeSet, Window, detect,
};
use regex::bytes::Regex;

use crate::best::{Fixed, finding, is_better, unite, unite_patterns};
use crate::scan::{Usage, scan_within};
use crate::switches::ValueLimits;
use crate::{
    Engine, FieldScore, Finding, Findings, Gap, Hit, Learned, Reason, Sample, Scan, ScanEvent,
    ScanOf, Scratch, SkipReason, Stage, Trace, filter_key, score_field, unescape,
};

/// Stands for an entity with a system id.
const ENTITY: &[u8] = b"08a80340-06d3-11ea-9f87-0242ac11000f";
const ENTITY_TEXT: &[u8] = b"<!ENTITY";
const CSRF_TOKEN: &[u8] = b"x-chkp-csrf-token";
/// From this score on a CSP report is a finding.
const CSP_SCORE: f64 = 8.0;

static CSP_POLICY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?-u)default-src\s+[^\w]+.*report-uri\s+[^\w]+").ok());

/// The keys of the fields of a request, and what was learned for them.
///
/// The keys of `url`, `referer` and of a body without a name are paths, which every field there
/// has. So they are made only once.
pub(crate) struct Keys<'a> {
    learned: &'a dyn Learned,
    url: (Vec<u8>, TypeSet),
    referer: (Vec<u8>, TypeSet),
    body: (Vec<u8>, TypeSet),
}

impl<'a> Keys<'a> {
    pub(crate) fn new(learned: &'a dyn Learned, uri: &[u8], referer_path: &[u8]) -> Self {
        let of = |location| {
            let key = filter_key(location, b"", uri, referer_path);
            let types = learned.types(&key);
            (key, types)
        };
        Self {
            learned,
            url: of(Location::Url),
            referer: of(Location::Referer),
            body: of(Location::Body),
        }
    }

    fn fixed(&self, location: Location, name: &[u8]) -> Option<&(Vec<u8>, TypeSet)> {
        match location {
            Location::Url => Some(&self.url),
            Location::Referer => Some(&self.referer),
            Location::Body if name.is_empty() => Some(&self.body),
            _ => None,
        }
    }

    fn of(&self, location: Location, name: &[u8]) -> (Cow<'_, [u8]>, TypeSet) {
        if let Some((key, types)) = self.fixed(location, name) {
            return (Cow::Borrowed(key), *types);
        }
        let key = filter_key(location, name, b"", b"");
        let types = self.learned.types(&key);
        (Cow::Owned(key), types)
    }
}

impl LearnedTypes for Keys<'_> {
    fn learned(&self, location: Location, name: &[u8]) -> TypeSet {
        self.of(location, name).1
    }
}

/// Something that the decoder noted. It is handled before the next leaf, because that needs the
/// budget.
struct Noted {
    location: Location,
    name: Vec<u8>,
    what: What,
}

enum What {
    Entity,
    Sample(Vec<u8>),
    Skipped(Skipped),
}

/// So many scans of names are kept. All parts of a long value have the same name, but a part that
/// was decoded has `#base64` at its end.
const KEPT_NAMES: usize = 2;

/// A name that was scanned, with the result.
struct ScannedName {
    stage: Stage,
    name: Vec<u8>,
    scan: Scan,
}

/// What the scans of a request may still use.
struct ScansLeft {
    limits: ValueLimits,
    work: u64,
    /// A part of `work`.
    names_work: u64,
    texts: u64,
}

impl ScansLeft {
    fn new(limits: ValueLimits) -> Self {
        Self {
            limits,
            work: limits.request_work,
            names_work: limits.names_work,
            texts: limits.request_texts,
        }
    }

    /// The most that a scan of so many bytes may use.
    fn most(&self, of: ScanOf, bytes: usize) -> Usage {
        let work = match of {
            ScanOf::Name => self.work.min(self.names_work),
            ScanOf::Value => self.work,
        };
        Usage {
            work: self.limits.scan_work(bytes).min(work),
            texts: self.limits.scan_texts(bytes).min(self.texts),
        }
    }

    fn count(&mut self, of: ScanOf, used: Usage) {
        self.work = self.work.saturating_sub(used.work);
        self.texts = self.texts.saturating_sub(used.texts);
        if of == ScanOf::Name {
            self.names_work = self.names_work.saturating_sub(used.work);
        }
    }
}

/// Examines the leaves and keeps what was found in the request so far.
pub(crate) struct Scanner<'a, T: Trace> {
    engine: &'a Engine<'a>,
    trace: &'a mut T,
    scratch: Scratch,
    /// `None` without limits for the scans.
    left: Option<ScansLeft>,
    /// The last names that were scanned. A name can be long and stand before many parts or values.
    names: VecDeque<ScannedName>,
    pub(crate) best: Option<Finding>,
    pub(crate) events: Vec<ScanEvent>,
    pub(crate) gaps: Vec<Gap>,
    /// `add_limit` was called.
    pub(crate) has_hit_a_limit: bool,
    /// The segments of a path are examined, and every score counts.
    pub(crate) rescan: bool,
    /// The content type is WBXML.
    pub(crate) has_wbxml_type: bool,
    is_wbxml: bool,
    /// The first limit that a scan or a score hit in the open value.
    limit: Option<LimitKind>,
    noted: Vec<Noted>,
    /// The length of all names that were noted, and how much of it the budget has not counted yet.
    noted_bytes: usize,
    owed: usize,
}

/// A leaf with what is learned about its field.
#[derive(Clone, Copy)]
struct Field<'a> {
    leaf: &'a Leaf<'a>,
    key: &'a [u8],
    types: TypeSet,
}

impl<'a, T: Trace> Scanner<'a, T> {
    pub(crate) fn new(engine: &'a Engine<'a>, trace: &'a mut T) -> Self {
        Self {
            engine,
            trace,
            scratch: Scratch::default(),
            left: engine.switches.value_work.limits().map(ScansLeft::new),
            names: VecDeque::new(),
            best: None,
            events: Vec::new(),
            gaps: Vec::new(),
            has_hit_a_limit: false,
            rescan: false,
            has_wbxml_type: false,
            is_wbxml: false,
            limit: None,
            noted: Vec::new(),
            noted_bytes: 0,
            owed: 0,
        }
    }

    pub(crate) fn sink<'s>(&'s mut self, keys: &'s Keys<'a>) -> LeafScanner<'s, 'a, T> {
        LeafScanner {
            scanner: self,
            keys,
        }
    }

    /// Adds a gap, unless the last one is the same.
    pub(crate) fn add_limit(&mut self, location: Location, name: &[u8], kind: LimitKind) {
        self.has_hit_a_limit = true;
        let gap = Gap {
            location,
            name: name.to_vec(),
            reason: Reason::Limit(kind),
        };
        if self.gaps.last() != Some(&gap) {
            self.gaps.push(gap);
        }
    }

    /// Ends a value of the request, which has this name.
    pub(crate) fn value_ended(
        &mut self,
        location: Location,
        name: &[u8],
        outcome: Outcome,
        keys: &Keys<'_>,
        budget: &mut Budget,
    ) {
        self.handle_notes(keys, budget);
        let of_decoder = match outcome {
            Outcome::Incomplete(kind) => Some(kind),
            Outcome::Complete | Outcome::Malformed { .. } => None,
        };
        let of_scan = self.limit.take().filter(|kind| Some(*kind) != of_decoder);
        for kind in [of_decoder, of_scan].into_iter().flatten() {
            self.add_limit(location, name, kind);
        }
    }

    /// Remembers the first limit.
    fn check<R>(&mut self, result: Result<R, LimitKind>) -> Option<R> {
        if let Err(kind) = &result {
            self.limit.get_or_insert(*kind);
        }
        result.ok()
    }

    fn note(&mut self, location: Location, name: &[u8], what: What) {
        self.noted_bytes = self.noted_bytes.saturating_add(name.len());
        self.owed = self.owed.saturating_add(name.len());
        // The names that do not fit are not copied. The budget is over its limit as soon as it
        // counts them.
        let noted = u64::try_from(self.noted_bytes).unwrap_or(u64::MAX);
        if noted <= self.engine.limits.work_bytes {
            self.noted.push(Noted {
                location,
                name: name.to_vec(),
                what,
            });
        }
    }

    /// What was noted since the last leaf.
    fn handle_notes(&mut self, keys: &Keys<'_>, budget: &mut Budget) {
        let owed = budget.work(mem::take(&mut self.owed));
        self.check(owed);
        for Noted {
            location,
            name,
            what,
        } in mem::take(&mut self.noted)
        {
            match what {
                What::Entity => {
                    let entity = Leaf {
                        location,
                        name: &name,
                        key: &name,
                        value: ENTITY,
                        depth: 1,
                        key_depth: 1,
                        split: None,
                        binary: false,
                        root: Some(Format::Xml),
                        window: Window::Only,
                    };
                    self.leaf(&entity, keys, budget);
                }
                What::Sample(value) => {
                    let key = keys.of(location, &name).0;
                    let is_counted = budget.work(key.len());
                    if self.check(is_counted).is_some()
                        && !self.engine.exceptions.skips(location, &name, &value)
                    {
                        let key = key.into_owned();
                        self.events.push(ScanEvent::TypeSample { key, value });
                    }
                }
                What::Skipped(what) => {
                    self.trace.content(location, &name, what, self.rescan);
                    self.gaps.push(Gap {
                        location,
                        name,
                        reason: Reason::SkippedContent(what),
                    });
                }
            }
        }
    }

    fn leaf(&mut self, leaf: &Leaf<'_>, keys: &Keys<'_>, budget: &mut Budget) {
        self.trace.value(leaf, self.rescan);
        // A name can be long and stand before many values.
        let is_counted = budget.work(leaf.name.len());
        if self.check(is_counted).is_none() {
            return;
        }
        let Leaf {
            location,
            name,
            mut value,
            ..
        } = *leaf;
        if location == Location::Cookie {
            if let Some(why) = skipped_cookie(name) {
                self.trace.skipped(why);
                return;
            }
            if leaf.depth == 0 && leaf.window == Window::Only {
                value = without_quotes(value);
            }
        }
        if name == CSRF_TOKEN
            && matches!(
                location,
                Location::Cookie | Location::Header | Location::Body
            )
        {
            let value = value.to_vec();
            self.events.push(ScanEvent::CsrfToken { location, value });
        }

        // The events have the key, and that of a path can be long too.
        let (key, types) = keys.of(location, name);
        let is_counted = budget.work(key.len());
        if self.check(is_counted).is_none() {
            return;
        }
        if !self.engine.exceptions.skips(location, name, value) {
            let key = key.to_vec();
            self.events.push(ScanEvent::ParamHit { key });
            if let Some((fixed, text)) = fixed_finding(value, types) {
                self.trace.skipped(SkipReason::FixedFinding);
                let found = fixed.finding(location, name, text.to_vec());
                if is_better(found.score.score, self.best.as_ref(), self.any_score()) {
                    self.best = Some(found);
                }
                return;
            }
        }
        let field = Field {
            leaf,
            key: &key,
            types,
        };
        self.scan_field(field, value, budget);
    }

    /// Scans the name, if it is unusual, and the value.
    fn scan_field(&mut self, field: Field<'_>, value: &[u8], budget: &mut Budget) {
        let leaf = field.leaf;
        let has_unusual_name = self.has_unusual_name(leaf, value, budget);
        let mut of_name = None;
        if self.check(has_unusual_name).unwrap_or(true) {
            let name = Sample {
                value: leaf.key,
                stage: Stage::from(leaf.location),
                binary: false,
                split: None,
            };
            of_name = self.scan(ScanOf::Name, &name, budget);
            if let Some(found) = &of_name {
                self.judge(field, found, &found.unescaped, budget);
            }
        }
        let sample = Sample {
            value,
            stage: Stage::from(leaf.location),
            binary: leaf.binary,
            split: leaf.split,
        };
        let Some(mut found) = self.scan(ScanOf::Value, &sample, budget) else {
            return;
        };
        let has_keywords = |found: &Findings| !found.keywords.is_empty();
        let merged = of_name.filter(|name| {
            leaf.location == Location::UrlParam && has_keywords(name) && has_keywords(&found)
        });
        if let Some(name) = merged {
            let text = [&*name.unescaped, &found.unescaped].join(&b'?');
            unite(&mut found.keywords, name.keywords);
            unite(&mut found.regexes, name.regexes);
            unite_patterns(&mut found.patterns, name.patterns);
            self.judge(field, &found, &text, budget);
        } else {
            self.judge(field, &found, &found.unescaped, budget);
        }
    }

    /// Whether the name is scanned too.
    fn has_unusual_name(
        &self,
        leaf: &Leaf<'_>,
        value: &[u8],
        budget: &mut Budget,
    ) -> Result<bool, LimitKind> {
        let key = leaf.key;
        let has_harmless_name = || self.engine.model.signatures.name_is_harmless(key);
        let is_examined = matches!(
            leaf.location,
            Location::Cookie | Location::RefererParam | Location::UrlParam | Location::Body
        );
        if leaf.depth == 0 && is_examined && !has_harmless_name() {
            return Ok(true);
        }
        if leaf.key_depth != 2 {
            return Ok(false);
        }
        match leaf.location {
            Location::Url => Ok(!key.is_empty() && key != b"url.id"),
            Location::UrlParam => {
                if detect::is_url_encoded(key) && detect::is_url_encoded(value) {
                    return Ok(false);
                }
                let (mut plain, mut scratch) = (Vec::new(), Vec::new());
                unescape(key, &mut plain, &mut scratch, budget)?;
                Ok(plain != key)
            }
            _ => Ok(false),
        }
    }

    /// Scans a name or a value. A text that was scanned as a name just before has the same result.
    /// But names have less work left than values, so with limits for the scans a value does not take
    /// the result of a name that ended at one.
    fn scan(&mut self, of: ScanOf, sample: &Sample<'_>, budget: &mut Budget) -> Option<Findings> {
        let is_plain = !sample.binary && sample.split.is_none();
        let is_bounded = self.left.is_some();
        let known = self.names.iter().find(|known| {
            let is_usable = of == ScanOf::Name || known.scan.outcome == Outcome::Complete;
            is_plain
                && known.stage == sample.stage
                && known.name == sample.value
                && (is_usable || !is_bounded)
        });
        let result = if let Some(known) = known {
            known.scan.clone()
        } else {
            let signatures = &self.engine.model.signatures;
            let most = self.left.as_ref();
            let most = most.map(|left| left.most(of, sample.value.len()));
            let (result, used) = scan_within(sample, signatures, most, &mut self.scratch, budget);
            if let Some(left) = &mut self.left {
                left.count(of, used);
            }
            if of == ScanOf::Name {
                self.names.truncate(KEPT_NAMES.saturating_sub(1));
                self.names.push_front(ScannedName {
                    stage: sample.stage,
                    name: sample.value.to_vec(),
                    scan: result.clone(),
                });
            }
            result
        };
        self.trace.scan(of, sample.value, &result);
        if let Outcome::Incomplete(kind) = result.outcome {
            self.limit.get_or_insert(kind);
        }
        result.findings
    }

    fn any_score(&self) -> bool {
        self.rescan || self.engine.any_score
    }

    /// From a scan to a finding.
    fn judge(&mut self, field: Field<'_>, found: &Findings, text: &[u8], budget: &mut Budget) {
        let Field { leaf, key, types } = field;
        let (location, name) = (leaf.location, leaf.name);
        let rule = self.engine.exceptions.rule(location, name, found);
        let hit = Hit {
            location,
            name,
            filter_key: key,
            findings: found,
            ignored: &rule.ignored_indicators,
            types,
            wbxml: location == Location::Body
                && (self.is_wbxml || (self.has_wbxml_type && leaf.depth == 0)),
            any_score: self.any_score(),
        };
        let words = all_words(found);
        let score = self.score(&hit, &words, budget);
        // Name and key are copied into the events.
        let is_counted = budget.work(key.len().saturating_add(name.len()));
        let has_events = self.check(is_counted).is_some();
        if has_events && rule.ignore.is_none() {
            self.events.push(ScanEvent::Indicators {
                key: key.to_vec(),
                keywords: words.into_iter().map(<[u8]>::to_vec).collect(),
            });
        }
        if let Some(id) = &rule.ignore {
            self.events.push(ScanEvent::ExceptionUsed {
                id: id.clone(),
                score: score.score,
                score_unfiltered: score.score_unfiltered,
            });
        }
        if has_events && score.score > 1.0 {
            self.events.push(ScanEvent::Detection {
                location,
                name: name.to_vec(),
                score: score.score,
            });
        }
        if rule.ignore.is_some() || is_csp_report(leaf, text, score.score) {
            self.trace.scored(&score, None);
            return;
        }
        let is_best = is_better(score.score, self.best.as_ref(), self.any_score());
        self.trace.scored(&score, Some(is_best));
        if is_best {
            let signatures = &self.engine.model.signatures;
            let text = text.to_vec();
            self.best = Some(finding(location, name, text, found, score, signatures));
        }
    }

    fn score(&mut self, hit: &Hit<'_>, words: &BTreeSet<&[u8]>, budget: &mut Budget) -> FieldScore {
        let model = self.engine.model;
        let learned = self.engine.learned;
        let of = |hit: &Hit<'_>, budget: &mut Budget| {
            score_field(&model.scores, learned, &model.lists, hit, budget)
        };
        let score = of(hit, budget);
        if let Some(score) = self.check(score) {
            return score;
        }
        // The highest score that one of the words has alone. All of these together take a time that
        // is linear in the words.
        let of_words = |keywords: Vec<Vec<u8>>| {
            let findings = Findings {
                keywords,
                ..Findings::default()
            };
            let limits = Limits {
                work_bytes: u64::MAX,
                ..self.engine.limits
            };
            let hit = Hit {
                findings: &findings,
                ..*hit
            };
            of(&hit, &mut Budget::new(limits)).ok()
        };
        let mut highest = FieldScore {
            score: 0.0,
            score_unfiltered: 0.0,
            keywords: Vec::new(),
            scored: Vec::new(),
            filtered: Vec::new(),
            parts: Vec::new(),
            pairs: Vec::new(),
        };
        // If no word counts, the score is the one of an empty list.
        let empty = std::iter::once(Vec::new());
        let single = words.iter().map(|word| vec![word.to_vec()]);
        for score in empty.chain(single).filter_map(of_words) {
            highest.score = highest.score.max(score.score);
            highest.score_unfiltered = highest.score_unfiltered.max(score.score_unfiltered);
            highest.keywords.extend(score.keywords);
            highest.filtered.extend(score.filtered);
        }
        highest
    }
}

/// The scanner together with the keys, for one value.
pub(crate) struct LeafScanner<'s, 'a, T: Trace> {
    scanner: &'s mut Scanner<'a, T>,
    keys: &'s Keys<'a>,
}

impl<T: Trace> LeafSink for LeafScanner<'_, '_, T> {
    fn leaf(&mut self, leaf: &Leaf<'_>, budget: &mut Budget) {
        self.scanner.handle_notes(self.keys, budget);
        self.scanner.leaf(leaf, self.keys, budget);
    }

    fn note(&mut self, location: Location, note: &Note<'_>) {
        let (name, what) = match note {
            Note::Wbxml => {
                self.scanner.is_wbxml = true;
                return;
            }
            Note::XmlEntity { name } => (name, What::Entity),
            Note::TypeSample { name, value } => (name, What::Sample(value.to_vec())),
            Note::Skipped { name, what, .. } => (name, What::Skipped(*what)),
        };
        self.scanner.note(location, name, what);
    }
}

/// Cookies of the agent and of some services for statistics are not scanned.
fn skipped_cookie(name: &[u8]) -> Option<SkipReason> {
    let has = |part: &&[u8]| name.windows(part.len()).any(|bytes| bytes == *part);
    let own: [&[u8]; 3] = [b"fnserr", b"__fn1522082288", b"_fn_nsess"];
    let analytics: [&[u8]; 3] = [b"_ga", b"_gid", b"_gat"];
    if own.iter().any(has) {
        Some(SkipReason::OwnCookie)
    } else if analytics.iter().any(has) {
        Some(SkipReason::AnalyticsCookie)
    } else {
        None
    }
}

/// Removes a pair of equal quotes around the value.
fn without_quotes(value: &[u8]) -> &[u8] {
    match value {
        [b'"', inner @ .., b'"'] | [b'\'', inner @ .., b'\''] => inner,
        _ => value,
    }
}

/// The finding of a value that needs no scan, and its text.
fn fixed_finding(value: &[u8], types: TypeSet) -> Option<(Fixed, &[u8])> {
    let is_url = value.starts_with(b"http://") || value.starts_with(b"https://");
    if is_url && types.is_only(SampleType::LocalFilePath) {
        Some((Fixed::UrlInsteadOfFile, value))
    } else if value == ENTITY {
        Some((Fixed::XmlEntity, ENTITY_TEXT))
    } else {
        None
    }
}

/// Browsers report values that a policy forbids. These are no attacks.
fn is_csp_report(leaf: &Leaf<'_>, text: &[u8], score: f64) -> bool {
    let is_report =
        score < CSP_SCORE && leaf.location == Location::Body && leaf.root == Some(Format::Json);
    is_report
        && match leaf.key {
            b"csp-report.blocked-uri" | b"csp-report.script-sample" => true,
            b"csp-report.original-policy" => CSP_POLICY
                .as_ref()
                .is_some_and(|regex| regex.is_match(text)),
            _ => false,
        }
}

/// The keywords, and the name of each pattern that has no keyword among its texts. Nothing is
/// filtered yet.
fn all_words(found: &Findings) -> BTreeSet<&[u8]> {
    let keywords: BTreeSet<&[u8]> = found.keywords.iter().map(Vec::as_slice).collect();
    let mut words = keywords.clone();
    for (name, texts) in &found.patterns {
        if !texts.iter().any(|text| keywords.contains(text.as_slice())) {
            words.insert(name.as_bytes());
        }
    }
    words
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Read;
    use std::path::Path;

    use flate2::read::GzDecoder;

    use super::*;
    use crate::{NoExceptions, NoTrace, NothingLearned, Switches, ValueWork};

    /// Texts that are all different and make many steps of a scan run.
    fn text(number: usize) -> Vec<u8> {
        let start = b"[aa]'* id //c\n ../..2f \" \" %g1 %c0%ae \"a\",\"b\" 0x41/ ^sele^ct \t/* ";
        let filler = b"a ".repeat(30_000);
        [&start[..], &filler, number.to_string().as_bytes()].concat()
    }

    fn model() -> crate::Model {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
        let mut data = Vec::new();
        let mut file = GzDecoder::new(File::open(path).unwrap());
        file.read_to_end(&mut data).unwrap();
        crate::Model::load(&data).unwrap()
    }

    fn bounded(model: &crate::Model) -> Engine<'_> {
        Engine {
            model,
            learned: &NothingLearned,
            exceptions: &NoExceptions,
            limits: Limits::default(),
            switches: Switches {
                value_work: ValueWork::Bounded,
                ..Switches::CPP
            },
            any_score: false,
        }
    }

    #[test]
    fn texts_that_are_not_kept_count_for_the_score() {
        let model = model();
        let engine = bounded(&model);
        let start = b"1 union select a /* ";
        let end = b" $a . b }} } %> ' \" ) ` from a.b where c -- \n";
        let value = [&start[..], &b"{a".repeat(30_000), end].concat();
        let keys = Keys::new(&NothingLearned, b"", b"");
        let leaf = Leaf {
            location: Location::Body,
            name: b"",
            key: b"",
            value: &value,
            depth: 0,
            key_depth: 0,
            split: None,
            binary: false,
            root: None,
            window: Window::Only,
        };
        let examined = |texts| {
            let mut trace = NoTrace;
            let mut scanner = Scanner::new(&engine, &mut trace);
            scanner.left.as_mut().unwrap().texts = texts;
            scanner.leaf(&leaf, &keys, &mut Budget::new(engine.limits));
            (scanner.limit, scanner.best.unwrap())
        };
        let (limit, all) = examined(u64::MAX);
        assert_eq!(limit, None);
        for texts in [0, 100_000] {
            let (limit, ours) = examined(texts);
            assert_eq!(limit, Some(LimitKind::Output));
            assert_eq!(ours.score, all.score);
            assert_eq!(ours.attack_types, all.attack_types);
        }
    }

    #[test]
    fn the_scans_of_a_request_count_at_most_their_limits() {
        let model = model();
        let engine = bounded(&model);
        let limits = ValueWork::Bounded.limits().unwrap();
        let mut trace = NoTrace;
        let mut scanner = Scanner::new(&engine, &mut trace);
        let mut budget = Budget::new(engine.limits);
        let mut scan_all = |of, count: usize| {
            let before = budget.work_used();
            for number in 0..count {
                let value = text(number);
                let sample = Sample {
                    value: &value,
                    stage: Stage::Other,
                    binary: false,
                    split: None,
                };
                scanner.scan(of, &sample, &mut budget);
            }
            budget.work_used() - before
        };
        // What is left is always less than one more pass needs.
        let pass = 61_000;
        let of_names = scan_all(ScanOf::Name, 20);
        assert!(of_names <= limits.names_work && of_names + pass > limits.names_work);
        // The names are a part of the whole, and the values have the rest.
        let of_values = scan_all(ScanOf::Value, 60);
        let all = of_names + of_values;
        assert!(all <= limits.request_work && all + pass > limits.request_work);
        assert_eq!(scan_all(ScanOf::Name, 2) + scan_all(ScanOf::Value, 2), 0);
    }
}
