//! Exceptions for comparisons.
//!
//! The format is the one that the C++ tool reads. The rules are in `docs/behaviour/request.md`.
//! This is no policy for production: it knows the keys and the patterns that the comparisons use,
//! and everything else is an error.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use oas_decode::{Budget, Limits, Location};
use oas_engine::{
    FieldExceptions, FieldRule, Findings, RequestExceptions, RequestHead, filter_key, unescape,
};
use serde::Deserialize;

use crate::requests::{RequestCase, last_header};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    exceptions: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(rename = "match")]
    matching: Node,
    behavior: Behavior,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Node {
    Condition {
        op: Comparison,
        key: Key,
        value: Vec<String>,
    },
    Operator {
        op: Operator,
        items: Vec<Node>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Comparison {
    Equals,
    NotEquals,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operator {
    And,
    Or,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
enum Key {
    #[serde(rename = "paramName")]
    ParamName,
    #[serde(rename = "paramValue")]
    ParamValue,
    #[serde(rename = "paramLocation")]
    ParamLocation,
    #[serde(rename = "url")]
    Url,
    #[serde(rename = "hostName")]
    HostName,
    #[serde(rename = "method")]
    Method,
    #[serde(rename = "headerName")]
    HeaderName,
    #[serde(rename = "headerValue")]
    HeaderValue,
    #[serde(rename = "sourceIP")]
    SourceIp,
    #[serde(rename = "sourceIdentifier")]
    SourceIdentifier,
    #[serde(rename = "indicator")]
    Indicator,
    #[serde(rename = "keyword")]
    Keyword,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Behavior {
    id: String,
    key: BehaviorKey,
    value: BehaviorValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum BehaviorKey {
    Action,
    Log,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum BehaviorValue {
    Ignore,
    Accept,
    Reject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Ignore,
    Accept,
    Reject,
    NoLog,
}

/// What has to match. The depth is bounded: `serde_json` refuses more than 128 levels.
#[derive(Debug)]
enum Condition {
    Test {
        key: Key,
        negated: bool,
        values: Values,
    },
    All(Vec<Condition>),
    Any(Vec<Condition>),
}

#[derive(Debug)]
enum Values {
    Patterns(Vec<Pattern>),
    Networks(Vec<Network>),
}

impl Condition {
    fn new(node: Node) -> Result<Self, String> {
        match node {
            Node::Condition { op, key, value } => {
                let values = if key == Key::SourceIp {
                    let networks = value.iter().map(|text| Network::new(text));
                    Values::Networks(networks.collect::<Result<_, _>>()?)
                } else {
                    let patterns = value.iter().map(|text| Pattern::new(text));
                    Values::Patterns(patterns.collect::<Result<_, _>>()?)
                };
                Ok(Self::Test {
                    key,
                    negated: op == Comparison::NotEquals,
                    values,
                })
            }
            Node::Operator { op, items } => {
                let items = items.into_iter().map(Self::new).collect::<Result<_, _>>()?;
                Ok(match op {
                    Operator::And => Self::All(items),
                    Operator::Or => Self::Any(items),
                })
            }
        }
    }

    fn uses(&self, wanted: &[Key]) -> bool {
        match self {
            Self::Test { key, .. } => wanted.contains(key),
            Self::All(items) | Self::Any(items) => items.iter().any(|item| item.uses(wanted)),
        }
    }

    fn matches(&self, facts: &Facts<'_>) -> bool {
        match self {
            Self::Test {
                key,
                negated,
                values,
            } => {
                let found = match values {
                    Values::Networks(networks) => facts
                        .source
                        .map(|source| networks.iter().any(|network| network.contains(source))),
                    Values::Patterns(patterns) => {
                        let texts = facts.texts(*key);
                        let mut pairs = texts
                            .iter()
                            .flat_map(|text| patterns.iter().map(move |pattern| (text, pattern)));
                        let is_match = pairs.any(|(text, pattern)| pattern.matches(text));
                        (!texts.is_empty()).then_some(is_match)
                    }
                };
                // Without a value nothing matches, also if the condition is negated.
                found.is_some_and(|found| found != *negated)
            }
            Self::All(items) => items.iter().all(|item| item.matches(facts)),
            Self::Any(items) => items.iter().any(|item| item.matches(facts)),
        }
    }
}

/// What the conditions are compared with. An empty list means that there is no value.
#[derive(Clone, Debug, Default)]
struct Facts<'a> {
    names: Vec<&'a [u8]>,
    value: Option<&'a [u8]>,
    location: Option<Location>,
    url: Option<&'a [u8]>,
    host: Option<&'a [u8]>,
    method: Option<&'a [u8]>,
    header: Option<(&'a [u8], &'a [u8])>,
    source: Option<IpAddr>,
    client: Option<&'a [u8]>,
    indicator: Option<&'a [u8]>,
}

impl<'a> Facts<'a> {
    fn texts(&self, key: Key) -> Vec<&'a [u8]> {
        let one = match key {
            Key::ParamName => return self.names.clone(),
            Key::ParamValue => self.value,
            Key::ParamLocation => self.location.map(|location| location.name().as_bytes()),
            Key::Url => self.url,
            Key::HostName => self.host,
            Key::Method => self.method,
            Key::HeaderName => self.header.map(|(name, _)| name),
            Key::HeaderValue => self.header.map(|(_, value)| value),
            Key::SourceIp => None, // Compared as an address.
            Key::SourceIdentifier => self.client,
            Key::Indicator | Key::Keyword => self.indicator,
        };
        one.into_iter().collect()
    }
}

#[derive(Debug)]
struct Exception {
    id: String,
    action: Action,
    condition: Condition,
}

impl Exception {
    fn new(entry: Entry) -> Result<Self, String> {
        let Behavior { id, key, value } = entry.behavior;
        let action = match (key, value) {
            (BehaviorKey::Action, BehaviorValue::Ignore) => Action::Ignore,
            (BehaviorKey::Action, BehaviorValue::Accept) => Action::Accept,
            (BehaviorKey::Action, BehaviorValue::Reject) => Action::Reject,
            (BehaviorKey::Log, BehaviorValue::Ignore) => Action::NoLog,
            (BehaviorKey::Log, _) => return Err(format!("{id}: log can only be ignore")),
        };
        let condition = Condition::new(entry.matching).map_err(|error| format!("{id}: {error}"))?;
        Ok(Self {
            id,
            action,
            condition,
        })
    }

    /// Whether it takes out single words and not the field.
    fn is_for_indicators(&self) -> bool {
        self.condition.uses(&[Key::Indicator, Key::Keyword])
    }

    /// Whether it matches with one of the headers. Name and value have to be of the same one.
    fn matches(&self, facts: &Facts<'_>, headers: &[(&[u8], &[u8])]) -> bool {
        if headers.is_empty() || !self.condition.uses(&[Key::HeaderName, Key::HeaderValue]) {
            return self.condition.matches(facts);
        }
        headers.iter().any(|(name, value)| {
            // The agent has names and values of headers in lower case here.
            let (name, value) = (name.to_ascii_lowercase(), value.to_ascii_lowercase());
            self.condition.matches(&Facts {
                header: Some((&name, &value)),
                ..facts.clone()
            })
        })
    }
}

/// The exceptions of a file, for one request.
///
/// Without [`TestPolicy::for_case`] it knows nothing about a request, and conditions on it do not
/// match a field.
#[derive(Clone, Debug, Default)]
pub struct TestPolicy {
    exceptions: Arc<[Exception]>,
    case: Option<Arc<RequestCase>>,
}

impl TestPolicy {
    pub fn from_json(text: &[u8]) -> Result<Self, String> {
        let file: File = serde_json::from_slice(text).map_err(|error| error.to_string())?;
        let exceptions = file.exceptions.into_iter().map(Exception::new);
        Ok(Self {
            exceptions: exceptions.collect::<Result<_, _>>()?,
            case: None,
        })
    }

    /// The same exceptions for the fields and the client of this request.
    pub fn for_case(&self, case: &RequestCase) -> Self {
        Self {
            exceptions: Arc::clone(&self.exceptions),
            case: Some(Arc::new(case.clone())),
        }
    }

    /// The exceptions that match the whole request.
    ///
    /// Names of parameters are those in the query of the URI and in the cookies. Those in the body
    /// are not known here.
    pub fn for_request(&self, head: &RequestHead<'_>) -> RequestExceptions {
        let facts = self.facts(head);
        let parameters = names_in_head(head);
        let mut found = RequestExceptions::default();
        for exception in self.exceptions.iter() {
            let matches = |names: &[&[u8]]| {
                let facts = Facts {
                    names: names.to_vec(),
                    ..facts.clone()
                };
                exception.matches(&facts, head.headers)
            };
            let uses_names = exception.condition.uses(&[Key::ParamName]);
            let is_match = if uses_names && !parameters.is_empty() {
                parameters.iter().any(|name| matches(&[name]))
            } else {
                matches(&[])
            };
            match exception.action {
                Action::Ignore => continue,
                _ if !is_match => continue,
                Action::Accept => found.accept = true,
                Action::Reject => found.reject = true,
                Action::NoLog => found.no_log = true,
            }
            found.ids.insert(exception.id.clone());
        }
        found
    }

    fn facts<'a>(&'a self, head: &RequestHead<'a>) -> Facts<'a> {
        let case = self.case.as_deref();
        Facts {
            url: Some(uri_base(head.uri)),
            host: last_header(head.headers.iter().copied(), "host"),
            method: Some(head.method),
            source: case.and_then(|case| case.source.parse().ok()),
            client: case.map(RequestCase::client),
            ..Facts::default()
        }
    }

    /// Calls `each` with the exceptions that can ignore something in this field, and with a test
    /// for a word.
    fn for_field(
        &self,
        location: Location,
        name: &[u8],
        value: &[u8],
        mut each: impl FnMut(&Exception, &dyn Fn(Option<&[u8]>) -> bool),
    ) {
        let case = self.case.as_deref();
        let headers: Vec<_> = case
            .iter()
            .flat_map(|case| &case.headers)
            .map(|(name, value)| (&**name, &**value))
            .collect();
        let mut facts = match case {
            Some(case) => self.facts(&RequestHead {
                method: &case.method,
                uri: &case.uri,
                headers: &headers,
            }),
            None => Facts::default(),
        };
        let key = case.map(|case| key_of(case, location, name));
        facts.names = vec![name];
        facts.names.extend(key.as_deref().and_then(name_in_key));
        facts.value = Some(value);
        facts.location = Some(location);
        let ignoring = self.exceptions.iter();
        for exception in ignoring.filter(|exception| exception.action == Action::Ignore) {
            each(exception, &|indicator| {
                let facts = Facts {
                    indicator,
                    ..facts.clone()
                };
                exception.matches(&facts, &headers)
            });
        }
    }
}

impl FieldExceptions for TestPolicy {
    fn skips(&self, location: Location, name: &[u8], value: &[u8]) -> bool {
        let (mut unescaped, mut rest) = (Vec::new(), Vec::new());
        let mut budget = Budget::new(Limits::default());
        // After a limit, the value counts as it is.
        let value = match unescape(value, &mut unescaped, &mut rest, &mut budget) {
            Ok(()) => &unescaped,
            Err(_) => value,
        };
        let mut skips = false;
        self.for_field(location, name, value, |exception, matches| {
            skips |= !exception.is_for_indicators() && matches(None);
        });
        skips
    }

    fn rule(&self, location: Location, name: &[u8], findings: &Findings) -> FieldRule {
        let mut rule = FieldRule::default();
        let words = || {
            let names = findings.patterns.keys().map(String::as_bytes);
            findings.keywords.iter().map(Vec::as_slice).chain(names)
        };
        self.for_field(location, name, &findings.unescaped, |exception, matches| {
            if exception.is_for_indicators() {
                let ignored = words().filter(|word| matches(Some(word)));
                rule.ignored_indicators.extend(ignored.map(<[u8]>::to_vec));
            } else if rule.ignore.is_none() && matches(None) {
                rule.ignore = Some(exception.id.clone());
            }
        });
        rule
    }
}

/// The key of a field for what was learned.
pub(crate) fn key_of(case: &RequestCase, location: Location, name: &[u8]) -> Vec<u8> {
    let referer = case.header("referer").unwrap_or_default();
    let host = case.header("host").unwrap_or_default();
    filter_key(
        location,
        name,
        uri_base(&case.uri),
        referer_path(referer, host),
    )
}

/// What follows the location in a key.
fn name_in_key(key: &[u8]) -> Option<&[u8]> {
    let at = key.iter().position(|byte| *byte == b'#')?;
    key.get(at.checked_add(1)?..)
}

/// The URI up to its parameters.
fn uri_base(uri: &[u8]) -> &[u8] {
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"_*-".contains(byte);
    let mut rest = uri.iter().enumerate();
    match rest.find(|(_, byte)| b"?;".contains(byte)) {
        Some((at, b'?')) => uri.get(..at).unwrap_or(uri),
        Some((at, _))
            if rest.find(|(_, byte)| !is_name(byte)).map(|(_, byte)| byte) == Some(&b'=') =>
        {
            uri.get(..at).unwrap_or(uri)
        }
        _ => uri,
    }
}

/// The referer without its scheme, and without its host if that is the host of the request.
fn referer_path<'a>(referer: &'a [u8], host: &[u8]) -> &'a [u8] {
    let start = referer.windows(3).position(|bytes| bytes == b"://");
    let rest = start
        .and_then(|at| referer.get(at.checked_add(3)?..))
        .unwrap_or(referer);
    match rest.strip_prefix(host) {
        Some(path) if path.starts_with(b"/") => path,
        _ => rest,
    }
}

/// The names in the query of the URI and in the cookies, as they are.
fn names_in_head<'a>(head: &RequestHead<'a>) -> BTreeSet<&'a [u8]> {
    let query = head.uri.splitn(2, |byte| *byte == b'?').nth(1);
    let query = query.unwrap_or_default().split(|byte| *byte == b'&');
    let headers = head.headers.iter();
    let cookies = headers.filter(|(name, _)| name.eq_ignore_ascii_case(b"cookie"));
    let cookies = cookies.flat_map(|(_, value)| value.split(|byte| *byte == b';'));
    query
        .chain(cookies)
        .filter_map(|pair| pair.split(|byte| *byte == b'=').next())
        .map(<[u8]>::trim_ascii)
        .filter(|name| !name.is_empty())
        .collect()
}

#[derive(Clone, Copy, Debug)]
struct Network {
    address: IpAddr,
    prefix: u32,
}

impl Network {
    /// An address, or one with the length of a prefix: `192.0.2.0/24`.
    fn new(text: &str) -> Result<Self, String> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("{text} is not an address or a network"))?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.map_or(Ok(bits), str::parse);
        match prefix {
            Ok(prefix) if prefix <= bits => Ok(Self { address, prefix }),
            _ => Err(format!("{text} is not an address or a network")),
        }
    }

    fn contains(&self, address: IpAddr) -> bool {
        let shift = |bits: u32| bits.saturating_sub(self.prefix);
        match (self.address, address) {
            (IpAddr::V4(own), IpAddr::V4(other)) => {
                let different = own.to_bits() ^ other.to_bits();
                different.checked_shr(shift(32)).unwrap_or(0) == 0
            }
            (IpAddr::V6(own), IpAddr::V6(other)) => {
                let different = own.to_bits() ^ other.to_bits();
                different.checked_shr(shift(128)).unwrap_or(0) == 0
            }
            _ => false,
        }
    }
}

/// A step of a pattern. The numbers are distances to the next step.
#[derive(Clone, Copy, Debug)]
enum Step {
    Byte(u8),
    /// Every byte but LF.
    Any,
    /// Goes on at both places.
    Either(isize, isize),
    Jump(isize),
}

/// A pattern for a whole text: bytes, `.`, `\` before a byte that is no letter or digit, groups,
/// `|`, `*`, `+` and `?`. The time to match is at most the length of the text times that of the
/// pattern.
#[derive(Debug)]
struct Pattern(Vec<Step>);

/// A part of a pattern that is still open.
#[derive(Default)]
struct Open {
    /// Before the last `|`.
    others: Option<Vec<Step>>,
    before: Vec<Step>,
    /// What `*`, `+` or `?` would apply to.
    last: Option<Vec<Step>>,
}

impl Open {
    fn push(&mut self, atom: Vec<Step>) {
        self.end_atom();
        self.last = Some(atom);
    }

    fn end_atom(&mut self) {
        self.before.extend(self.last.take().unwrap_or_default());
    }

    fn end_alternative(&mut self) {
        self.end_atom();
        let new = std::mem::take(&mut self.before);
        self.others = Some(match self.others.take() {
            None => new,
            Some(others) => {
                let mut both = vec![Step::Either(1, distance(&others, 2))];
                both.extend(others);
                both.push(Step::Jump(distance(&new, 1)));
                both.extend(new);
                both
            }
        });
    }

    fn close(mut self) -> Vec<Step> {
        self.end_alternative();
        self.others.unwrap_or_default()
    }
}

/// The length and `more`.
fn distance(steps: &[Step], more: usize) -> isize {
    isize::try_from(steps.len().saturating_add(more)).unwrap_or(isize::MAX)
}

impl Pattern {
    fn new(text: &str) -> Result<Self, String> {
        let error = || format!("the pattern {text:?} is not supported here");
        let mut outer = Vec::new();
        let mut open = Open::default();
        let mut bytes = text.bytes().peekable();
        while let Some(byte) = bytes.next() {
            match byte {
                b'(' => {
                    // `(?` starts something else than a group.
                    if bytes.peek() == Some(&b'?') {
                        return Err(error());
                    }
                    outer.push(std::mem::take(&mut open));
                }
                b')' => {
                    let around = outer.pop().ok_or_else(error)?;
                    let group = std::mem::replace(&mut open, around).close();
                    open.push(group);
                }
                b'|' => open.end_alternative(),
                b'*' | b'+' | b'?' => {
                    let atom = open.last.take().ok_or_else(error)?;
                    let back = distance(&atom, 0).saturating_neg();
                    let repeated = match byte {
                        b'+' => {
                            let mut steps = atom;
                            steps.push(Step::Either(back, 1));
                            steps
                        }
                        b'?' => {
                            let mut steps = vec![Step::Either(1, distance(&atom, 1))];
                            steps.extend(atom);
                            steps
                        }
                        _ => {
                            let mut steps = vec![Step::Either(1, distance(&atom, 2))];
                            steps.extend(atom);
                            steps.push(Step::Jump(back.saturating_sub(1)));
                            steps
                        }
                    };
                    // Not `last`: a second sign would mean something else.
                    open.before.extend(repeated);
                }
                b'.' => open.push(vec![Step::Any]),
                b'\\' => match bytes.next() {
                    Some(byte) if !byte.is_ascii_alphanumeric() => {
                        open.push(vec![Step::Byte(byte)]);
                    }
                    _ => return Err(error()),
                },
                b'[' | b']' | b'{' | b'}' | b'^' | b'$' => return Err(error()),
                _ => open.push(vec![Step::Byte(byte)]),
            }
        }
        if outer.is_empty() {
            Ok(Self(open.close()))
        } else {
            Err(error())
        }
    }

    fn matches(&self, text: &[u8]) -> bool {
        let mut places = Places::default();
        places.add(&self.0, 0);
        for byte in text {
            let before = std::mem::take(&mut places);
            for at in before.0 {
                let is_match = match self.0.get(at) {
                    Some(Step::Byte(expected)) => expected == byte,
                    Some(Step::Any) => *byte != b'\n',
                    _ => false,
                };
                if is_match {
                    places.add(&self.0, at.saturating_add(1));
                }
            }
        }
        places.0.contains(&self.0.len())
    }
}

/// The places in a pattern that a text can have reached.
#[derive(Default)]
struct Places(BTreeSet<usize>);

impl Places {
    /// Adds a place and all that follow without a byte.
    fn add(&mut self, steps: &[Step], at: usize) {
        let mut open = vec![at];
        while let Some(at) = open.pop() {
            if !self.0.insert(at) {
                continue;
            }
            let distances = match steps.get(at) {
                Some(Step::Either(one, other)) => [Some(*one), Some(*other)],
                Some(Step::Jump(one)) => [Some(*one), None],
                _ => [None, None],
            };
            let next = distances.into_iter().flatten();
            open.extend(next.filter_map(|distance| at.checked_add_signed(distance)));
        }
    }
}
