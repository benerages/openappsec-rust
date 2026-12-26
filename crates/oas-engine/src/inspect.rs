//! Examines a whole request.
//!
//! The order of the values and all rules are in `docs/behaviour/request.md`.

use std::collections::HashSet;
use std::mem;
use std::ops::Range;

use oas_decode::{
    Budget, ContentType, ContentTypeHeader, Context, Decoder, Deep, Location, Outcome, Sink,
    Skipped, UrlEncoded, ValueKind, detect,
};

use crate::best::{Fixed, merge};
use crate::headers::{Headers, Token, Values, is_clean};
use crate::scanner::{Keys, Scanner};
use crate::uri::{referer_path, segments, uri_parts};
use crate::{CleanHeaders, Engine, Finding, Gap, NoTrace, Report, RequestHead, Trace};

/// So many bytes of work count for a header and for a segment of a path, besides their length. A
/// value takes time also if it is empty.
const VALUE_WORK: usize = 4096;

/// So many bytes of work count for the search for an equal value of a repeated header, besides the
/// length of the value.
const LOOKUP_WORK: usize = 32;

/// What is the same for all values of a request.
struct Setting<'a> {
    engine: &'a Engine<'a>,
    keys: Keys<'a>,
    content_type: ContentType,
    /// Only for multipart.
    boundary: Option<Vec<u8>>,
}

impl Setting<'_> {
    fn context(&self, location: Location) -> Context<'_> {
        Context {
            location,
            content_type: self.content_type,
            boundary: self.boundary.as_deref(),
            samples: &self.engine.model.signatures,
            learned: &self.keys,
            long_values: self.engine.switches.long_values,
            part_headers: self.engine.switches.part_headers,
        }
    }
}

/// The inspection of one request. The body can arrive in any pieces.
pub struct Inspection<'a, T: Trace> {
    setting: Setting<'a>,
    budget: Budget,
    scanner: Scanner<'a, T>,
    best_after_head: Option<Finding>,
    body: Option<Deep>,
}

impl<'a, T: Trace> Inspection<'a, T> {
    /// Examines URL and headers.
    pub fn head(engine: &'a Engine<'a>, head: &RequestHead<'_>, trace: &'a mut T) -> Self {
        let headers = Headers::new(head.headers, engine.switches.header_values);
        let referer = headers.last(b"referer").unwrap_or_default();
        let host = headers.last(b"host").unwrap_or_default();
        let (base, _) = uri_parts(head.uri);
        let mut inspection = Self {
            setting: Setting {
                engine,
                keys: Keys::new(engine.learned, base, referer_path(referer, host)),
                content_type: ContentType::default(),
                boundary: None,
            },
            budget: Budget::new(engine.limits),
            scanner: Scanner::new(engine, trace),
            best_after_head: None,
            body: None,
        };
        inspection.read_content_type(&headers);
        inspection.uri(head.uri, Location::Url, Location::UrlParam);
        for values in headers.by_name() {
            inspection.headers(&values);
        }
        inspection
            .best_after_head
            .clone_from(&inspection.scanner.best);
        inspection
    }

    /// The best finding so far.
    pub fn best(&self) -> Option<&Finding> {
        self.scanner.best.as_ref()
    }

    /// What was not examined so far.
    pub fn gaps(&self) -> &[Gap] {
        &self.scanner.gaps
    }

    /// Examines the next piece of the body.
    pub fn body(&mut self, part: &[u8]) {
        let deep = self.body.get_or_insert_with(|| {
            self.budget.begin_body();
            Deep::new(b"")
        });
        let context = self.setting.context(Location::Body);
        let sink = &mut self.scanner.sink(&self.setting.keys);
        // `finish` names the limit too.
        let _ = deep.push(&context, part, &mut self.budget, sink);
    }

    pub fn finish(mut self) -> Report {
        if let Some(deep) = self.body.take() {
            self.end_value(deep, Location::Body, b"");
        }
        Report {
            best_after_head: self.best_after_head,
            best: self.scanner.best,
            events: self.scanner.events,
            gaps: self.scanner.gaps,
        }
    }

    fn read_content_type(&mut self, headers: &Headers<'_>) {
        let name = b"content-type";
        let Some(value) = headers.last(name) else {
            return;
        };
        match ContentTypeHeader::parse(value, &mut self.budget) {
            Ok(header) => {
                self.setting.content_type = header.kind;
                let is_used = header.kind == ContentType::Multipart;
                self.setting.boundary = header.boundary.filter(|_| is_used);
                self.scanner.has_wbxml_type = header.kind == ContentType::Wbxml;
            }
            Err(kind) => self.scanner.add_limit(Location::Header, name, kind),
        }
    }

    /// Examines one value of the head.
    fn value(&mut self, location: Location, name: &[u8], value: &[u8]) {
        let mut deep = Deep::new(name);
        let context = self.setting.context(location);
        let sink = &mut self.scanner.sink(&self.setting.keys);
        let _ = deep.push(&context, value, &mut self.budget, sink);
        self.end_value(deep, location, name);
    }

    fn end_value(&mut self, deep: Deep, location: Location, name: &[u8]) {
        let context = self.setting.context(location);
        let sink = &mut self.scanner.sink(&self.setting.keys);
        let outcome = deep.finish(&context, &mut self.budget, sink);
        self.scanner.value_ended(
            location,
            name,
            outcome,
            &self.setting.keys,
            &mut self.budget,
        );
    }

    /// Counts the work for a value that may be empty. `false` if nothing is left for it.
    fn begin_value(&mut self, location: Location, name: &[u8], bytes: usize) -> bool {
        let work = self.budget.work(bytes.saturating_add(VALUE_WORK));
        if let Err(kind) = work {
            self.scanner.add_limit(location, name, kind);
        }
        work.is_ok()
    }

    /// Examines a URI: the base, its segments and the parameters.
    fn uri(&mut self, uri: &[u8], location: Location, of_parameters: Location) {
        let (base, rest) = uri_parts(uri);
        if !base.is_empty() {
            self.value(location, b"", base);
            self.segments(base, location);
        }
        if let Some((rest, separator)) = rest {
            let percent = detect::is_url_encoded(rest) && !detect::has_bad_utf8(rest);
            let decoder = UrlEncoded::with_decoding(separator, percent, false);
            self.pairs(decoder, rest, of_parameters);
        }
    }

    /// Examines each pair of a query or a cookie.
    fn pairs(&mut self, mut decoder: UrlEncoded, text: &[u8], location: Location) {
        let mut pairs = Pairs::default();
        // `finish` names the limit too.
        let _ = decoder.push(text, &mut self.budget, &mut pairs);
        let outcome = decoder.finish(&mut self.budget, &mut pairs);
        for (name, value) in pairs.iter() {
            let name = if location == Location::Cookie {
                // The `; ` between two cookies.
                without_leading_space(name)
            } else {
                name
            };
            self.value(location, name, value);
        }
        if let Outcome::Incomplete(kind) = outcome {
            self.scanner.add_limit(location, b"", kind);
            // What was not divided is examined as it is.
            self.value(location, b"", text);
        }
    }

    /// Examines the segments of a path, if there is a finding in the whole of it. It stays only if
    /// a segment has one too.
    fn segments(&mut self, base: &[u8], location: Location) {
        let is_of_path = |best: &mut Finding| {
            let mut keywords = best.score.keywords.iter();
            best.location == location
                && best.score.score != 0.0
                && !keywords.any(|keyword| keyword.starts_with(b"/"))
        };
        let Some(of_path) = self.scanner.best.take_if(is_of_path) else {
            return;
        };
        let mut path = base.to_vec();
        if detect::is_url_encoded(base) {
            path.clear();
            detect::unquote(base, false, &mut path);
        }
        let before = mem::take(&mut self.scanner.has_hit_a_limit);
        self.scanner.rescan = true;
        let segments = segments(&path);
        let is_divided = segments.is_some();
        let name = location.name().as_bytes();
        for segment in segments.into_iter().flatten() {
            if !self.begin_value(location, name, segment.len()) {
                break;
            }
            self.value(location, name, segment);
        }
        self.scanner.rescan = false;
        // A limit is no proof that there is nothing.
        if !is_divided || self.scanner.has_hit_a_limit || self.scanner.best.is_some() {
            self.scanner.best = Some(of_path);
        }
        self.scanner.has_hit_a_limit |= before;
    }

    /// Examines the headers of one name. Equal values are examined once.
    fn headers(&mut self, values: &Values<'_, '_>) {
        let name = values.name();
        let rules = self.setting.engine.switches.clean_headers;
        if name == b"host" && rules != CleanHeaders::None {
            return;
        }
        let are_several = values.are_several();
        // Each value in it was counted as work, so the limit bounds the memory too.
        let mut examined = HashSet::new();
        for value in values.iter() {
            if are_several {
                let work = value.len().saturating_add(LOOKUP_WORK);
                if let Err(kind) = self.budget.work(work) {
                    self.scanner.add_limit(Location::Header, name, kind);
                    return;
                }
                if !examined.insert(value) {
                    continue;
                }
            }
            // The segments of a referer can drop the best finding, and a token without a signature
            // takes the score of the one it is merged into. So what earlier values gave is put
            // aside. An earlier token can have been merged into the finding of another header.
            let earlier = self.scanner.best.take_if(|best| {
                let is_of_token = name == b"authorization"
                    && best.location == Location::Header
                    && best.name.starts_with(name);
                (are_several && name == b"referer") || is_of_token
            });
            self.header(name, value);
            let best = &mut self.scanner.best;
            if let Some(earlier) = earlier
                && best
                    .as_ref()
                    .is_none_or(|best| best.score.score <= earlier.score.score)
            {
                *best = Some(earlier);
            }
        }
    }

    /// Examines a header. The name is in lower case.
    fn header(&mut self, name: &[u8], value: &[u8]) {
        let location = Location::Header;
        if !self.begin_value(location, name, name.len()) {
            return;
        }
        match name {
            b"cookie" => {
                let decoder = UrlEncoded::with_decoding(b';', false, false);
                return self.pairs(decoder, value, Location::Cookie);
            }
            b"referer" => return self.uri(value, Location::Referer, Location::RefererParam),
            b"authorization" => return self.authorization(name, value),
            _ => {}
        }
        let signatures = &self.setting.engine.model.signatures;
        let switches = self.setting.engine.switches;
        match is_clean(name, value, signatures, switches, &mut self.budget) {
            Ok(true) => return,
            Ok(false) => {}
            Err(kind) => self.scanner.add_limit(location, name, kind),
        }
        if !signatures.name_is_harmless(name) {
            self.value(location, name, name);
        }
        let value = if name == b"user-agent" {
            signatures.without_agent_prefix(value)
        } else {
            value
        };
        if !value.is_empty() {
            self.value(location, name, value);
        }
    }

    fn authorization(&mut self, name: &[u8], value: &[u8]) {
        let location = Location::Header;
        match Token::of(value, &mut self.budget) {
            Ok(Token::Usual) => {}
            Ok(Token::Unusual) => self.value(location, name, value),
            Ok(Token::Unsigned(head)) => {
                let text = [name, &*head].join(&b": "[..]);
                let found = Fixed::UnsignedToken.finding(location, name, text);
                merge(&mut self.scanner.best, found);
            }
            Err(kind) => {
                self.scanner.add_limit(location, name, kind);
                self.value(location, name, value);
            }
        }
    }
}

fn without_leading_space(name: &[u8]) -> &[u8] {
    let is_space = |byte: &u8| matches!(byte, b' ' | b'\t'..=b'\r');
    let start = name.iter().position(|byte| !is_space(byte));
    start.and_then(|at| name.get(at..)).unwrap_or_default()
}

/// Names and values one after the other. They wait here because the decoder has the budget.
#[derive(Default)]
struct Pairs {
    bytes: Vec<u8>,
    pairs: Vec<(Range<usize>, Range<usize>)>,
}

impl Pairs {
    fn add(&mut self, bytes: &[u8]) -> Range<usize> {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(bytes);
        start..self.bytes.len()
    }

    fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let bytes = |range: &Range<usize>| self.bytes.get(range.clone()).unwrap_or_default();
        self.pairs
            .iter()
            .map(move |(name, value)| (bytes(name), bytes(value)))
    }
}

impl Sink for Pairs {
    fn field(&mut self, path: &[u8], value: &[u8], _kind: ValueKind) {
        let pair = (self.add(path), self.add(value));
        self.pairs.push(pair);
    }

    // The decoder for pairs reports neither of these.
    fn skipped(&mut self, _what: Skipped, _bytes: u64) {}

    fn external_entity(&mut self, _path: &[u8]) {}
}

/// Examines a request whose body is there as a whole.
pub fn inspect(engine: &Engine<'_>, head: &RequestHead<'_>, body: &[u8]) -> Report {
    let mut trace = NoTrace;
    let mut inspection = Inspection::head(engine, head, &mut trace);
    inspection.body(body);
    inspection.finish()
}
