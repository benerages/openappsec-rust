//! Differences in serialised PHP.

use std::collections::BTreeSet;
use std::mem;

use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared, Field, without};

const COUNT: &str = "php-count";
const TOP_LEVEL: &str = "php-top-level";
const CLASS: &str = "php-class";
/// After a class with data, C++ finds a field that the decoder does not find.
const CLASS_FIELD: &str = "php-class-field";

pub(crate) const IDS: &[&str] = &[COUNT, TOP_LEVEL, CLASS, CLASS_FIELD];

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let Some(cpp) = find_cpp(c.input) else {
        return BTreeSet::new();
    };
    let is_same = cpp.fields == c.cpp && cpp.has_error == c.cpp_error;
    // There is one id, for the place where the difference begins. What C++ does after it follows
    // from that.
    cpp.id
        .map(|id| {
            if id == CLASS && !without(c.cpp, &c.ours.fields).is_empty() {
                CLASS_FIELD
            } else {
                id
            }
        })
        .filter(|id| is_same && allowed.contains(id))
        .into_iter()
        .collect()
}

/// Why a value could not be read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// The input ends before it is known whether the value fits.
    End,
    DoesNotFit,
}

/// A value up to its last byte, or a container up to its brace.
enum Value {
    Simple {
        /// The path outside of a container.
        name: &'static [u8],
        text: Vec<u8>,
        /// The length of a string.
        len: Option<i64>,
    },
    Container {
        kind: u8,
        /// The name of a class.
        name: Option<Vec<u8>>,
        /// Elements, or the bytes of the data.
        len: i64,
    },
}

fn is_container(letter: u8) -> bool {
    matches!(letter.to_ascii_lowercase(), b'a' | b'o' | b'c')
}

fn is_simple(letter: u8) -> bool {
    matches!(
        letter.to_ascii_lowercase(),
        b'n' | b'i' | b'd' | b'r' | b'b' | b's'
    )
}

/// Reads the value at the start. Also returns what follows it.
fn value(input: &[u8]) -> Result<(Value, &[u8]), Stop> {
    let (&letter, rest) = input.split_first().ok_or(Stop::End)?;
    let kind = letter.to_ascii_lowercase();
    let simple = |name, text, len| Value::Simple { name, text, len };
    if kind == b'n' {
        return Ok((simple(b"Null", Vec::new(), None), literal(b";", rest)?));
    }
    if !is_simple(kind) && !is_container(kind) {
        return Err(Stop::DoesNotFit);
    }
    let rest = literal(b":", rest)?;
    Ok(match kind {
        b'i' | b'd' | b'r' => {
            let (text, rest) = up_to(b';', rest)?;
            let name: &[u8] = if kind == b'r' {
                b"Reference"
            } else {
                b"Integer"
            };
            (simple(name, text.to_vec(), None), rest)
        }
        b'b' => match rest {
            [] => return Err(Stop::End),
            [digit @ (b'0' | b'1'), rest @ ..] => {
                (simple(b"Boolean", vec![*digit], None), literal(b";", rest)?)
            }
            _ => return Err(Stop::DoesNotFit),
        },
        b's' => {
            let (text, len, rest) = string(rest)?;
            (simple(b"String", text, Some(len)), literal(b";", rest)?)
        }
        _ => {
            let (name, rest) = if kind == b'a' {
                (None, rest)
            } else {
                let (name, _, rest) = string(rest)?;
                (Some(name), literal(b":", rest)?)
            };
            let (len, rest) = length(rest)?;
            let rest = literal(b"{", rest)?;
            (Value::Container { kind, name, len }, rest)
        }
    })
}

/// What follows `expected`.
fn literal<'a>(expected: &[u8], input: &'a [u8]) -> Result<&'a [u8], Stop> {
    match input.strip_prefix(expected) {
        Some(rest) => Ok(rest),
        None if input.is_empty() => Err(Stop::End),
        None => Err(Stop::DoesNotFit),
    }
}

/// What is before the byte and after it.
fn up_to(byte: u8, input: &[u8]) -> Result<(&[u8], &[u8]), Stop> {
    let mut parts = input.splitn(2, |b| *b == byte);
    let before = parts.next().unwrap_or_default();
    Ok((before, parts.next().ok_or(Stop::End)?))
}

/// A number up to its colon.
fn length(input: &[u8]) -> Result<(i64, &[u8]), Stop> {
    let (text, rest) = up_to(b':', input)?;
    if text.is_empty() {
        return Ok((0, rest));
    }
    let is_space = |byte: &u8| matches!(byte, b' ' | 0x09..=0x0d);
    let spaces = text.iter().take_while(|byte| is_space(byte)).count();
    let text = text.get(spaces..).unwrap_or_default();
    let (is_negative, digits) = match text {
        [sign @ (b'+' | b'-'), digits @ ..] => (*sign == b'-', digits),
        _ => (false, text),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(Stop::DoesNotFit);
    }
    // Nothing is as long as a number that does not fit in here.
    let number = str::from_utf8(digits)
        .ok()
        .and_then(|text| text.parse().ok());
    let number: i64 = number.unwrap_or(i64::MAX);
    let number = if is_negative {
        number.saturating_neg()
    } else {
        number
    };
    Ok((number, rest))
}

/// A length and a string up to its last quote: the text, the length and what follows.
fn string(input: &[u8]) -> Result<(Vec<u8>, i64, &[u8]), Stop> {
    let (len, rest) = length(input)?;
    let mut rest = literal(b"\"", rest)?;
    let mut text = Vec::new();
    let mut units = 0_i64;
    loop {
        // How many bytes these are, how many units, and what they mean if not themselves.
        let (bytes, count, meaning): (usize, i64, Option<&[u8]>) = match rest {
            [b'"', rest @ ..] if units == len => return Ok((text, len, rest)),
            [b'"', ..] => return Err(Stop::DoesNotFit),
            [b'\\', b'0', ..] => (2, 1, Some(b"@")),
            [b'\\', b'x', b'0', b'0', ..] => (4, 1, Some(b"@")),
            [b'\\', b'x', b'0', _, ..] => (4, 4, None),
            [] | [b'\\'] | [b'\\', b'x'] | [b'\\', b'x', b'0'] => return Err(Stop::End),
            [b'\\', b'x', ..] => (3, 3, None),
            [b'\\', ..] => (2, 2, None),
            _ => (1, 1, None),
        };
        let (part, after) = rest.split_at_checked(bytes).ok_or(Stop::End)?;
        text.extend_from_slice(meaning.unwrap_or(part));
        units = units.saturating_add(count);
        rest = after;
    }
}

/// An open container.
struct Level {
    /// The letter of its type.
    kind: u8,
    seen: i64,
    expected: i64,
}

fn count_element(levels: &mut [Level]) {
    if let Some(level) = levels.last_mut() {
        level.seen = level.seen.saturating_add(1);
    }
}

/// The path of an element with this key.
fn path(levels: &[Level], key: &[u8]) -> Vec<u8> {
    let names = levels.iter().skip(1).map(|level| match level.kind {
        b'a' => &b"array."[..],
        _ => b"Object.",
    });
    names.chain([key]).collect::<Vec<_>>().concat()
}

/// The whole input, or the data of a class.
struct Part<'a> {
    /// The name of the class.
    class: Option<Vec<u8>>,
    all: &'a [u8],
    rest: &'a [u8],
    levels: Vec<Level>,
    key: Option<Vec<u8>>,
    /// A container has ended at the top level.
    has_ended: bool,
    is_valid: bool,
    /// The byte after the data of a class does not fit.
    stops: bool,
}

/// What happens after a step in a part.
enum Next<'a> {
    GoOn,
    /// The data of this class comes next.
    Data(Vec<u8>, &'a [u8]),
    End,
}

impl<'a> Part<'a> {
    fn new(class: Option<Vec<u8>>, all: &'a [u8]) -> Self {
        Self {
            class,
            all,
            rest: all,
            levels: Vec::new(),
            key: None,
            has_ended: false,
            is_valid: true,
            stops: false,
        }
    }

    fn close(&mut self) {
        self.has_ended |= self.levels.len() == 1;
        self.levels.pop();
    }

    fn step(&mut self, fields: &mut Vec<Field>) -> Next<'a> {
        let first = self.rest.first().copied().filter(|_| !self.stops);
        // The value of a key that begins with something else is not reported at the key.
        if !first.is_some_and(is_simple)
            && let Some(key) = &self.key
        {
            fields.push((path(&self.levels, key), Vec::new()));
        }
        let Some(first) = first else {
            self.is_valid &= self.levels.is_empty() && !self.stops;
            return Next::End;
        };
        let has_key = self.key.is_some();
        if first == b'}' {
            let is_full = |level: &Level| level.seen == level.expected;
            self.is_valid &= !has_key && self.levels.last().is_some_and(is_full);
            self.key = None;
            self.close();
            self.rest = self.rest.get(1..).unwrap_or_default();
            return Next::GoOn;
        }
        let is_no_key = is_container(first) || first.eq_ignore_ascii_case(&b'b');
        if !has_key {
            if let Some(level) = self.levels.last() {
                self.is_valid &= level.seen < level.expected;
                if is_no_key {
                    self.is_valid = false;
                    return Next::End;
                }
            } else {
                self.is_valid &= !(self.has_ended && is_no_key);
            }
        }
        let Ok((value, rest)) = value(self.rest) else {
            self.is_valid = false;
            return Next::End;
        };
        self.rest = rest;
        match value {
            Value::Simple { name, text, .. } => {
                if let Some(key) = self.key.take() {
                    fields.push((path(&self.levels, &key), text));
                    count_element(&mut self.levels);
                } else if self.levels.is_empty() {
                    fields.push((name.to_vec(), text));
                } else {
                    self.key = Some(text);
                }
                Next::GoOn
            }
            Value::Container { kind, name, len } => {
                self.key = None;
                count_element(&mut self.levels);
                self.levels.push(Level {
                    kind,
                    seen: 0,
                    expected: len,
                });
                let Some(name) = name else {
                    return Next::GoOn;
                };
                fields.push((name.clone(), Vec::new()));
                if kind != b'c' {
                    return Next::GoOn;
                }
                self.is_valid = false;
                let data = usize::try_from(len).ok();
                match data.and_then(|len| rest.split_at_checked(len)) {
                    Some((data, [after, rest @ ..])) => {
                        self.stops = *after != b'}';
                        self.rest = rest;
                        self.close();
                        Next::Data(name, data)
                    }
                    _ => Next::End,
                }
            }
        }
    }
}

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    let mut fields = Vec::new();
    let mut open = vec![Part::new(None, input)];
    let mut is_complete = true;
    while let Some(part) = open.last_mut() {
        match part.step(&mut fields) {
            Next::GoOn => {}
            Next::Data(name, data) => open.push(Part::new(Some(name), data)),
            Next::End => {
                is_complete = part.is_valid;
                if let (Some(name), false) = (part.class.take(), is_complete) {
                    fields.push((name, part.all.to_vec()));
                }
                open.pop();
            }
        }
    }
    Some(Found {
        fields,
        is_complete,
    })
}

/// What C++ makes of an input.
struct Cpp {
    fields: Vec<Field>,
    has_error: bool,
    /// Where the difference to the decoder begins.
    id: Option<&'static str>,
}

/// The machine of C++ for the input or for the data of a class.
struct Machine<'a> {
    class: Option<Vec<u8>>,
    all: &'a [u8],
    rest: &'a [u8],
    /// The units of the last string, or the elements of the last container. A key, a value and the
    /// start of a container set it to 0.
    have: i64,
    /// The length or count that was read last.
    want: i64,
    levels: Vec<Level>,
    key: Option<Vec<u8>>,
    /// Keys that got no value. They stand in front of the next path.
    waiting: Vec<u8>,
    expects_key: bool,
    /// The last counted element was no container. Only the end of the container fits now.
    is_full: bool,
}

/// What C++ does after a step.
enum CppNext<'a> {
    GoOn,
    Data(Vec<u8>, &'a [u8]),
    /// The input ends where C++ can end.
    End,
    /// The input ends elsewhere. This is no error in the data of a class.
    Cut,
    Error,
    /// Nobody knows what C++ makes of this number.
    Unknown,
}

impl<'a> Machine<'a> {
    fn new(class: Option<Vec<u8>>, all: &'a [u8]) -> Self {
        Self {
            class,
            all,
            rest: all,
            have: 0,
            want: 0,
            levels: Vec::new(),
            key: None,
            waiting: Vec::new(),
            expects_key: false,
            is_full: false,
        }
    }

    fn report(&mut self, fields: &mut Vec<Field>, path: &[u8], value: Vec<u8>) {
        let mut whole = mem::take(&mut self.waiting);
        whole.extend_from_slice(path);
        fields.push((whole, value));
    }

    /// The difference if C++ does something else than the decoder here.
    fn id(&self, had_class: bool) -> &'static str {
        if had_class {
            CLASS
        } else if self.levels.is_empty() {
            TOP_LEVEL
        } else {
            COUNT
        }
    }

    /// Ends the innermost container. Without one, only the numbers are 0 again.
    fn close(&mut self) {
        let level = self.levels.pop();
        self.expects_key |= level.is_some();
        (self.have, self.want) = level.map_or((0, 0), |level| (level.seen, level.expected));
        self.is_full = false;
    }

    fn step(&mut self, cpp: &mut Cpp, had_class: &mut bool) -> CppNext<'a> {
        let first = self.rest.first().copied();
        if first == Some(b'}') && (self.is_full || self.have == self.want) {
            if let Some(key) = self.key.take() {
                cpp.id.get_or_insert(self.id(*had_class));
                self.waiting.extend_from_slice(&path(&self.levels, &key));
            }
            self.close();
            self.rest = self.rest.get(1..).unwrap_or_default();
            return CppNext::GoOn;
        }
        if !first.is_some_and(is_simple)
            && let Some(key) = &self.key
        {
            let path = path(&self.levels, key);
            self.report(&mut cpp.fields, &path, Vec::new());
        }
        let Some(first) = first else {
            return if self.is_full {
                CppNext::Cut
            } else {
                CppNext::End
            };
        };
        let is_no_key = is_container(first) || first.eq_ignore_ascii_case(&b'b');
        if self.is_full || (self.expects_key && is_no_key) {
            return CppNext::Error;
        }
        *had_class |= first.eq_ignore_ascii_case(&b'c');
        let (value, rest) = match value(self.rest) {
            Ok(read) => read,
            Err(Stop::End) => return CppNext::Cut,
            Err(Stop::DoesNotFit) => return CppNext::Error,
        };
        self.rest = rest;
        self.have = 0;
        match value {
            Value::Simple { name, text, len } => {
                self.want = len.unwrap_or(self.want);
                if let Some(key) = self.key.take() {
                    let path = path(&self.levels, &key);
                    self.report(&mut cpp.fields, &path, text);
                    count_element(&mut self.levels);
                    let level = self.levels.last();
                    self.is_full = level.is_some_and(|level| level.seen == level.expected);
                    self.expects_key = true;
                } else if self.levels.is_empty() {
                    self.report(&mut cpp.fields, name, text);
                } else {
                    self.key = Some(text);
                    self.expects_key = false;
                }
                CppNext::GoOn
            }
            Value::Container { kind, name, len } => {
                if i32::try_from(len).is_err() {
                    return CppNext::Unknown;
                }
                self.key = None;
                self.want = len;
                if let Some(name) = &name {
                    self.report(&mut cpp.fields, name, Vec::new());
                }
                count_element(&mut self.levels);
                self.expects_key = true;
                let (Some(name), b'c') = (name, kind) else {
                    self.levels.push(Level {
                        kind,
                        seen: 0,
                        expected: len,
                    });
                    return CppNext::GoOn;
                };
                match usize::try_from(len) {
                    Ok(0) => {
                        self.want = 0;
                        // C++ takes any two bytes here: the brace and the one after the data.
                        match rest {
                            [_, _, rest @ ..] => {
                                self.rest = rest;
                                CppNext::GoOn
                            }
                            _ => CppNext::Cut,
                        }
                    }
                    Ok(len) => match rest.split_at_checked(len) {
                        Some((data, [_, ..])) => CppNext::Data(name, data),
                        _ => CppNext::Cut,
                    },
                    Err(_) => CppNext::Unknown,
                }
            }
        }
    }
}

/// What C++ finds in the input. `None` if this is not known.
fn find_cpp(input: &[u8]) -> Option<Cpp> {
    let mut cpp = Cpp {
        fields: Vec::new(),
        has_error: false,
        id: None,
    };
    let mut had_class = false;
    let mut open = vec![Machine::new(None, input)];
    while let Some(machine) = open.last_mut() {
        let has_error = match machine.step(&mut cpp, &mut had_class) {
            CppNext::GoOn => continue,
            CppNext::Data(name, data) => {
                open.push(Machine::new(Some(name), data));
                continue;
            }
            CppNext::End => false,
            CppNext::Cut => machine.class.is_none(),
            CppNext::Error => true,
            CppNext::Unknown => return None,
        };
        cpp.id.get_or_insert(machine.id(had_class));
        cpp.has_error = has_error;
        if let Some(name) = machine.class.take() {
            if has_error {
                cpp.fields.push((name, machine.all.to_vec()));
            }
            // C++ reports an error after data that is not empty, so the class around it has one.
            open.pop();
            for outer in open.drain(1..).rev() {
                cpp.fields.push((outer.class?, outer.all.to_vec()));
            }
            cpp.has_error = true;
        }
        break;
    }
    Some(cpp)
}

#[cfg(test)]
mod tests {
    use oas_decode::Outcome;
    use serde_json::Value as Json;

    use super::*;
    use crate::compare::{Consent, Parser, decode, from_base64};
    use crate::golden::read_lines;

    fn field(path: &str, value: &str) -> Field {
        (path.into(), value.into())
    }

    /// The model of C++ is right for every golden input, also for those without a difference.
    #[test]
    fn the_machine_finds_what_cpp_finds() {
        let cases: Vec<Json> = read_lines("php.cases");
        let answers: Vec<Json> = read_lines("php.oracle");
        let bytes = |text: &Json| from_base64::<serde_json::Error>(text.as_str().unwrap()).unwrap();
        let mut faults = Vec::new();
        for (case, answer) in cases.iter().zip(&answers) {
            let chunks = case["chunks"].as_array().unwrap();
            let input: Vec<u8> = chunks.iter().flat_map(bytes).collect();
            let fields = answer["fields"].as_array().unwrap().iter();
            let fields: Vec<_> = fields.map(|f| (bytes(&f[0]), bytes(&f[1]))).collect();
            let found = find_cpp(&input).map(|cpp| (cpp.fields, cpp.has_error));
            if found != Some((fields, answer["error"] == true)) {
                faults.push(format!("{} {found:?} {answer}", input.escape_ascii()));
            }
        }
        assert!(
            faults.is_empty(),
            "{}: {:#?}",
            faults.len(),
            &faults[..faults.len().min(12)]
        );
    }

    /// Both must agree on every row of these pieces, whether it is well-formed or not.
    #[test]
    fn the_decoder_finds_the_same() {
        let pieces = [
            "i:5;",
            "N;",
            "b:1;",
            "s:1:\"k\";",
            "a:0:{",
            "a:1:{",
            "O:1:\"A\":1:{",
            "C:1:\"B\":0:{",
            "C:1:\"B\":4:{",
            "C:1:\"B\":9:{",
            "}",
            "x",
            "\"",
            "s:3:\"",
            "\\",
            "x0",
            "0",
            "a:-1:{",
            "a:",
            "R:;",
            "s: +1:\"",
        ];
        let mut rows = vec![String::new()];
        rows.push("a:2:{i:0;a:1:{".into());
        rows.push("C:1:\"D\":13:{".into());
        for _ in 0..4 {
            rows = rows
                .iter()
                .flat_map(|row| pieces.iter().map(move |piece| format!("{row}{piece}")))
                .collect();
            for row in &rows {
                let args = Args::default();
                let found = find(&args, row.as_bytes()).unwrap();
                let decoded = decode(Parser::Php, &args, &[row.as_bytes()]);
                let is_complete = decoded.outcome == Outcome::Complete;
                assert_eq!(found.fields, decoded.fields, "{row}");
                assert_eq!(found.is_complete, is_complete, "{row}");
            }
        }
    }

    #[test]
    fn a_difference_has_the_id_of_the_place_where_it_begins() {
        let all = || Allowed(IDS.iter().map(|id| (*id, Consent::Open)).collect());
        for (input, cpp, cpp_error, id) in [
            (
                "a:1:{i:0;s:1:\"x\";i:1;i:2;}",
                &[("0", "x")][..],
                true,
                COUNT,
            ),
            (
                "a:1:{i:0;i:1;}a:1:{i:2;i:3;}",
                &[("0", "1")],
                true,
                TOP_LEVEL,
            ),
            ("a:0:{}b:1;", &[], true, TOP_LEVEL),
            (
                "C:3:\"Foo\":5:{i:1;}}",
                &[("Foo", ""), ("Integer", "1")],
                true,
                CLASS,
            ),
            // The class comes first.
            ("C:1:\"A\":0:{}xa:0:{}b:1;", &[("A", "")], true, CLASS),
            // C++ reads on after the byte behind an empty class, the decoder stops there.
            (
                "C:3:\"Foo\":0:{}xi:1;",
                &[("Foo", ""), ("Integer", "1")],
                false,
                CLASS_FIELD,
            ),
            (
                "a:2:{i:0;C:1:\"A\":0:{}xi:1;i:5;}i:7;",
                &[("0", ""), ("A", ""), ("1", "5"), ("Integer", "7")],
                false,
                CLASS_FIELD,
            ),
        ] {
            let cpp: Vec<_> = cpp.iter().map(|(p, v)| field(p, v)).collect();
            let args = Args::default();
            let ours = decode(Parser::Php, &args, &[input.as_bytes()]);
            let explained = |cpp: &[Field], cpp_error, allowed: &Allowed| {
                let compared = Compared {
                    parser: Parser::Php,
                    input: input.as_bytes(),
                    chunks: &[input.into()],
                    args: &args,
                    cpp,
                    cpp_error,
                    ours: &ours,
                };
                explain(&compared, allowed)
            };
            assert_eq!(
                explained(&cpp, cpp_error, &all()),
                BTreeSet::from([id]),
                "{input}"
            );
            assert!(explained(&cpp, !cpp_error, &all()).is_empty(), "{input}");
            let more = [&cpp[..], &[field("z", "9")]].concat();
            assert!(explained(&more, cpp_error, &all()).is_empty(), "{input}");
            let mut others = all();
            others.0.remove(id);
            assert!(explained(&cpp, cpp_error, &others).is_empty(), "{input}");
        }
    }
}
