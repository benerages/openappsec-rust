//! Decodes values inside values.
//!
//! `docs/behaviour/deep.md` has the steps, the names and the examples.
//!
//! The open values are on a stack, so nothing here is recursive. A decoder writes the fields of one
//! part into a queue. They are examined one after the other before the decoder gets the next part.

use std::mem;
use std::ops::Range;

use crate::base64::{self, Finding};
use crate::detect::{
    decode_entities, has_bare_utf8, is_nosql_key, is_wbxml, json_param, unquote, utf16_to_utf8,
};
use crate::window::{Cut, Parts};
use crate::{
    BinaryText, Budget, Choice, Confluence, Context, Decoder, Delimited, FileTail, FileType,
    Format, GraphQl, Gzip, Html, Json, LimitKind, Location, Multipart, Outcome, Pairs, PdfTail,
    Percent, Php, Place, ScreenedJson, SensorData, Sink, Skipped, Split, Stats, UrlEncoded,
    ValueKind, Window, Xml, select,
};

/// The own name of a decoded Base64 text.
const BASE64: &[u8] = b"#base64";
/// Its value is not taken apart in `cookie`, `header` and `body`.
const CSRF_TOKEN: &[u8] = b"x-chkp-csrf-token";
/// Its value is not taken apart in `cookie`.
const OWN_COOKIE: &[u8] = b"__fn1522082288";
/// So many bytes of work count for the search for the name of an entity.
const REFERENCE_WORK: usize = 192;
/// From this length on the statistics are made in the faster way.
const LONG_TEXT: usize = 128;

/// A value that is not decoded any further.
#[derive(Clone, Copy, Debug)]
pub struct Leaf<'a> {
    pub location: Location,
    /// The names around the value and its own one, joined with dots.
    pub name: &'a [u8],
    /// The name that the caller gave if the depth is 0, otherwise the same as `name`. So it is `q`
    /// where the name is `q.#base64`.
    pub key: &'a [u8],
    pub value: &'a [u8],
    /// The number of values around it.
    pub depth: u8,
    /// The number of names in the path, plus 1 for the location.
    pub key_depth: u16,
    pub split: Option<Split>,
    /// It comes from binary data.
    pub binary: bool,
    /// What the whole value was decoded as, also if this ended with an error.
    pub root: Option<Format>,
    pub window: Window,
}

/// What else was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note<'a> {
    XmlEntity {
        name: &'a [u8],
    },
    Wbxml,
    TypeSample {
        name: &'a [u8],
        value: &'a [u8],
    },
    Skipped {
        name: &'a [u8],
        what: Skipped,
        bytes: u64,
    },
}

pub trait LeafSink {
    /// `budget` is the one of the request. What the sink does with the leaf counts there too.
    fn leaf(&mut self, leaf: &Leaf<'_>, budget: &mut Budget);
    fn note(&mut self, location: Location, note: &Note<'_>);
}

/// Decodes a value and everything in it. Holds no borrowed data: the caller gives the same context
/// on each call.
///
/// - A value from 65,537 bytes on is examined in parts. How the input is cut does not matter.
///   `Context::long_values` tells whether a leaf also has the end of the part before.
///   A part that is taken apart gives a leaf for the text around that border then.
/// - After an error of a decoder the value itself is a leaf too. So the outcome is `Complete` or
///   `Incomplete`, never `Malformed`.
/// - After a limit was hit, `push` returns the first one each time but goes on: what is not taken
///   apart any more is a leaf as it is. `finish` has to be called in every case.
#[derive(Debug)]
pub struct Deep {
    /// The name that the caller gave, until the value is open.
    own: Vec<u8>,
    /// The input that is in no part yet.
    input: Parts,
    /// The full name of the innermost open value. Each open value knows its part of it.
    name: Vec<u8>,
    /// The open values, from the outermost one on.
    open: Vec<Value>,
    root: Option<Format>,
    /// The first limit that was hit.
    limit: Option<LimitKind>,
}

/// What stays the same during a call.
struct Env<'a> {
    context: &'a Context<'a>,
    budget: &'a mut Budget,
    sink: &'a mut dyn LeafSink,
}

/// An open value.
#[derive(Debug)]
struct Value {
    /// The bytes in no part yet. `None` for the value of the caller, whose parts come with `push`.
    rest: Option<Parts>,
    /// Where the own name stands in the full name.
    own: Range<usize>,
    /// Whether there is a name up to here, also an empty one. Then a dot comes before the next one.
    has_name: bool,
    key_depth: u16,
    split: Option<Split>,
    /// It is a file name or a header of a part in a multipart body.
    of_part_header: bool,
    /// A decoder for binary data is open around it.
    in_binary: bool,
    /// It has a layer of the budget.
    has_layer: bool,
    /// It is not taken apart.
    as_is: bool,
    decoding: Decoding,
    /// Where the values in the queue come from.
    source: Option<Format>,
    /// `%XX` and `+` are decoded before the decoder gets the text.
    is_escaped: bool,
    /// The parts that the decoder got, if there is more than one.
    kept: Vec<Kept>,
    /// The first part of a long body that can be decoded a second time.
    first: Option<(Vec<u8>, Stats)>,
    queue: Queue,
    /// The part that is examined now, and what to do with it once the queue is empty.
    part: Option<(Part, Step)>,
}

#[derive(Debug)]
enum Decoding {
    /// The first part decides.
    NotChosen,
    None,
    Open(Box<AnyDecoder>),
    /// It ended with an error or at a limit, or a limit was hit before there was one. The later
    /// parts are leaves.
    Failed,
}

/// One part of a value.
#[derive(Debug)]
struct Part {
    window: Window,
    /// The raw end of the part before. Only a leaf gets it, in front of its text.
    overlap: Vec<u8>,
    /// The raw start of a decoded part that has an overlap, otherwise empty. It is not longer than
    /// the overlap.
    start: Vec<u8>,
    value: Vec<u8>,
    /// What takes the place of the value for the decoder and as a leaf.
    text: Option<Vec<u8>>,
    stats: Stats,
    /// The length of the full name, with `#base64` if the part was decoded.
    name_len: usize,
    has_name: bool,
    file: Option<FileType>,
}

impl Part {
    fn text(&self) -> &[u8] {
        self.text.as_ref().unwrap_or(&self.value)
    }

    /// The raw bytes behind the border to the part before, at most as many as in the overlap.
    fn after_border(&self) -> &[u8] {
        if self.start.is_empty() {
            self.value.get(..self.overlap.len()).unwrap_or(&self.value)
        } else {
            &self.start
        }
    }
}

#[derive(Debug)]
struct Kept {
    window: Window,
    overlap: Vec<u8>,
    /// The same as in `Part`.
    start: Vec<u8>,
    text: Vec<u8>,
    /// Its name ends with `#base64`.
    is_decoded: bool,
}

/// What comes next for a part. The queue is always empty then.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// Steps 3 and 4 of the text.
    Begin,
    /// Steps 5 to 9.
    Examine,
    /// The decoder has the part.
    Decoded {
        is_hit: bool,
    },
    /// The decoder has ended, step 10.
    Finished(Outcome),
    /// The second decoder has ended.
    FinishedAgain(Outcome),
    /// Steps 11 to 13.
    Itself,
    /// The part is a leaf as it is.
    Leaf,
    End,
}

impl Deep {
    /// An empty name is a name too, but not for `url`, `referer` and `body`.
    pub fn new(name: &[u8]) -> Self {
        Self {
            own: name.to_vec(),
            input: Parts::default(),
            name: Vec::new(),
            open: Vec::new(),
            root: None,
            limit: None,
        }
    }

    pub fn push(
        &mut self,
        context: &Context<'_>,
        mut part: &[u8],
        budget: &mut Budget,
        sink: &mut dyn LeafSink,
    ) -> Result<(), LimitKind> {
        let mut env = Env {
            context,
            budget,
            sink,
        };
        while !part.is_empty() {
            part = self.input.fill(part);
            if let Some(cut) = self.input.cut(context.long_values) {
                self.examine(cut, &mut env);
            }
        }
        self.limit.map_or(Ok(()), Err)
    }

    pub fn finish(
        mut self,
        context: &Context<'_>,
        budget: &mut Budget,
        sink: &mut dyn LeafSink,
    ) -> Outcome {
        let mut env = Env {
            context,
            budget,
            sink,
        };
        let last = self.input.last();
        self.examine(last, &mut env);
        self.limit.map_or(Outcome::Complete, Outcome::Incomplete)
    }

    /// One part of the value of the caller.
    fn examine(&mut self, cut: Cut, env: &mut Env<'_>) {
        // For each part and not in `push`, so that the cut of the input changes nothing.
        env.budget.give(cut.bytes.len());
        if self.open.is_empty() {
            let own = mem::take(&mut self.own);
            let has_base = matches!(
                env.context.location,
                Location::Url | Location::Referer | Location::Body
            );
            let is_named = !own.is_empty() || !has_base;
            let mut root = self.value(None, &own, is_named, false, env);
            if own.is_empty() && cut.bytes.is_empty() {
                root.close(env.budget);
                return;
            }
            root.start(cut);
            self.open.push(root);
        } else if let Some(root) = self.open.last_mut() {
            root.start(cut);
        }
        self.run(env);
    }

    /// Goes on until the value of the caller needs its next part or is closed.
    fn run(&mut self, env: &mut Env<'_>) {
        while let Some(mut value) = self.open.pop() {
            if let Some(item) = value.queue.next() {
                let inner = self.item(&value, item, env);
                self.open.push(value);
                self.open.extend(inner);
                continue;
            }
            if value.part.is_none()
                && let Some(rest) = &mut value.rest
            {
                let cut = rest.cut(env.context.long_values);
                let cut = cut.unwrap_or_else(|| rest.last());
                value.start(cut);
            }
            let Some((mut part, step)) = value.part.take() else {
                self.open.push(value);
                return;
            };
            match self.step(&mut value, &mut part, step, env) {
                Step::End if value.queue.is_empty() => {
                    if part.window.is_end() {
                        value.close(env.budget);
                    } else {
                        self.open.push(value);
                    }
                }
                next => {
                    value.part = Some((part, next));
                    self.open.push(value);
                }
            }
        }
    }

    /// Handles what a value has in its queue. Gives the value that is open now.
    fn item(&mut self, outer: &Value, item: Item, env: &mut Env<'_>) -> Option<Value> {
        let location = env.context.location;
        let name_len = outer.name_len();
        match item {
            Item::Value {
                name,
                value,
                split,
                of_part_header,
            } => {
                let own = outer.queue.bytes(name);
                let bytes = outer.queue.bytes(value);
                let is_repeated = self.is_repeated(outer, own, bytes, env);
                let mut inner = self.value(Some(outer), own, true, is_repeated, env);
                if own.is_empty() && bytes.is_empty() {
                    inner.close(env.budget);
                    return None;
                }
                inner.rest = Some(Parts::of(bytes.to_vec()));
                inner.split = split;
                inner.of_part_header = of_part_header;
                return Some(inner);
            }
            Item::Skipped(what, bytes) => {
                let name = self.name.get(..name_len).unwrap_or_default();
                let note = Note::Skipped { name, what, bytes };
                env.sink.note(location, &note);
            }
            Item::Entity(path) => {
                self.name.truncate(name_len);
                add_name(&mut self.name, outer.has_name(), outer.queue.bytes(path));
                let name = &self.name;
                env.sink.note(location, &Note::XmlEntity { name });
            }
        }
        None
    }

    /// Whether no layer is left, but one more would only give the same value again.
    ///
    /// Then everything that decides about the value is the same as for the one around it. In every
    /// other case the value counts as not decoded.
    fn is_repeated(&self, outer: &Value, own: &[u8], bytes: &[u8], env: &mut Env<'_>) -> bool {
        // At depth 1 and 2 the choice of a decoder depends on the depth. `Binary` is chosen only
        // there, so further inside `in_binary` does not change.
        if env.budget.has_layer_left() || self.depth() <= 2 {
            return false;
        }
        let Some((part, _)) = &outer.part else {
            return false;
        };
        // A decoded Base64 text took the place of the value, and nobody has tested it for Base64.
        if part.window != Window::Only || outer.is_decoded(part) || part.value.len() != bytes.len()
        {
            return false;
        }
        let outer_own = self.name.get(outer.own.clone()).unwrap_or_default();
        if !own.is_empty() && own != outer_own {
            return false;
        }
        if env.budget.work(bytes.len()).is_err() || part.value != bytes {
            return false;
        }
        if own.is_empty() {
            return true;
        }
        // The types that were learned depend on the full name, which gets longer.
        let outer_name = self.name.get(..part.name_len).unwrap_or_default();
        let both = outer_name.len().saturating_mul(2).saturating_add(own.len());
        if env.budget.work(both).is_err() {
            return false;
        }
        let mut name = outer_name.to_vec();
        add_name(&mut name, part.has_name, own);
        let learned = |name: &[u8]| env.context.learned.learned(env.context.location, name);
        learned(outer_name) == learned(&name)
    }

    /// Opens a value, steps 1 and 3. `is_named` is false if it has no own name at all.
    /// `is_repeated`: it needs no layer, because it is a leaf anyway.
    fn value(
        &mut self,
        outer: Option<&Value>,
        own: &[u8],
        is_named: bool,
        is_repeated: bool,
        env: &mut Env<'_>,
    ) -> Value {
        let has_layer = !is_repeated && {
            let layer = env.budget.enter_layer();
            self.note_limit(layer);
            layer.is_ok()
        };
        let has_outer_name = outer.is_some_and(Value::has_name);
        self.name.truncate(outer.map_or(0, Value::name_len));
        add_name(&mut self.name, has_outer_name, own);
        let end = self.name.len();
        let key_depth = outer.map_or(1, |outer| outer.key_depth);
        let is_binary = |outer: &Value| outer.in_binary || outer.source == Some(Format::Binary);
        let is_fixed = match env.context.location {
            Location::Cookie if outer.is_none() => {
                self.name == CSRF_TOKEN || self.name == OWN_COOKIE
            }
            Location::Header if outer.is_none() => self.name == CSRF_TOKEN,
            Location::Body => self.name == CSRF_TOKEN,
            _ => false,
        };
        Value {
            rest: None,
            own: end.saturating_sub(own.len())..end,
            has_name: has_outer_name || is_named,
            key_depth: key_depth.saturating_add(is_named.into()),
            split: None,
            of_part_header: false,
            in_binary: outer.is_some_and(is_binary),
            has_layer,
            as_is: !has_layer || is_fixed,
            decoding: Decoding::NotChosen,
            source: None,
            is_escaped: false,
            kept: Vec::new(),
            first: None,
            queue: Queue::default(),
            part: None,
        }
    }

    /// Makes the full name the one of a part of `value` again, and gives its length. The names of
    /// the values inside may have taken its place.
    fn set_name(&mut self, value: &Value, is_decoded: bool) -> usize {
        self.name.truncate(value.own.end);
        if is_decoded {
            add_name(&mut self.name, value.has_name, BASE64);
        }
        self.name.len()
    }

    fn note_limit(&mut self, result: Result<(), LimitKind>) {
        self.limit = self.limit.or(result.err());
    }

    /// The number of values around `value`, plus 1. It is not on the stack during its steps.
    fn depth(&self) -> u8 {
        u8::try_from(self.open.len().saturating_add(1)).unwrap_or(u8::MAX)
    }

    fn step(&mut self, value: &mut Value, part: &mut Part, step: Step, env: &mut Env<'_>) -> Step {
        let next = match step {
            Step::Begin if value.as_is => Ok(Step::Leaf),
            Step::Begin => self.base64(value, part, env),
            Step::Examine => self.decode(value, part, env),
            Step::Decoded { is_hit } if is_hit || part.window.is_end() => {
                Ok(self.finish_decoder(value, is_hit, env.budget))
            }
            Step::Decoded { .. } => Ok(Step::End),
            Step::Finished(Outcome::Complete) => Ok(Step::End),
            Step::Finished(Outcome::Malformed { .. }) => self.decode_again(value, part, env),
            // It is decoded only once if there is one part. A longer one is a leaf in addition.
            Step::FinishedAgain(Outcome::Complete) if part.window == Window::Only => Ok(Step::End),
            Step::Finished(_) | Step::FinishedAgain(_) => Ok(Step::Itself),
            Step::Itself => self.itself(value, part, env),
            Step::Leaf => {
                if !part.start.is_empty() {
                    self.border_leaf(value, part.window, &part.overlap, &part.start, env);
                }
                let overlap = &part.overlap;
                self.long_leaf(value, part.window, part.name_len, overlap, part.text(), env);
                Ok(Step::End)
            }
            Step::End => Ok(Step::End),
        };
        next.unwrap_or_else(|kind| {
            self.note_limit(Err(kind));
            if let Decoding::Open(_) = value.decoding {
                // The parts before it are leaves too, and they come first.
                value.keep(part);
                return Step::Decoded { is_hit: true };
            }
            value.decoding = Decoding::Failed;
            // The kept parts have the text of this one too.
            if value.kept.is_empty() {
                Step::Leaf
            } else {
                Step::Itself
            }
        })
    }

    /// Step 4.
    fn base64(
        &mut self,
        value: &mut Value,
        part: &mut Part,
        env: &mut Env<'_>,
    ) -> Result<Step, LimitKind> {
        let (location, budget) = (env.context.location, &mut *env.budget);
        // The types that were learned are looked up with the full name.
        budget.work(part.name_len)?;
        let is_outermost = self.open.is_empty();
        let own = self.name.get(value.own.clone()).unwrap_or_default();
        if is_outermost
            && matches!(location, Location::UrlParam | Location::RefererParam)
            && part.window == Window::Only
            && matches!(&*part.value, b"" | b"=")
            && !own.is_empty()
        {
            part.value = own.to_vec();
        }
        if part.window == Window::Middle && is_outermost && value.key_depth == 1 {
            return Ok(Step::Examine);
        }
        let is_path = is_outermost && location == Location::Url && part.value.starts_with(b"/");
        let test = base64::test(&part.value, is_path.into(), budget)?;
        let slash: &[u8] = if is_path { b"/" } else { b"" };
        part.file = test.file;
        match test.finding {
            Finding::Single { value: text } => {
                budget.field()?;
                part.start = part.after_border().to_vec();
                part.value = [slash, &text].concat();
                part.name_len = self.set_name(value, true);
                part.has_name = true;
            }
            Finding::KeyValue { key, value: text } if !text.is_empty() => {
                budget.field()?;
                value.queue.value(&[slash, key], &text, None);
                // Also with a decoder, because it does not get this part.
                self.border_leaf(value, part.window, &part.overlap, part.after_border(), env);
                if let Decoding::Open(_) = value.decoding {
                    value.keep(part);
                    return Ok(Step::Decoded { is_hit: false });
                }
                if let Decoding::NotChosen = value.decoding {
                    value.decoding = Decoding::None;
                }
                return Ok(Step::End);
            }
            Finding::Dual { value: text, .. } if !text.is_empty() => {
                budget.field()?;
                value.queue.value(&[BASE64], &text, None);
            }
            _ => {}
        }
        Ok(Step::Examine)
    }

    /// Steps 5 to 9.
    fn decode(
        &mut self,
        value: &mut Value,
        part: &mut Part,
        env: &mut Env<'_>,
    ) -> Result<Step, LimitKind> {
        let location = env.context.location;
        part.stats = stats(&part.value, env.budget)?;
        let name = self.name.get(..part.name_len).unwrap_or_default();
        if part.stats.can_split_semicolon || part.stats.can_split_pipe {
            let value = &part.value;
            env.sink.note(location, &Note::TypeSample { name, value });
        }
        if let Some(endian) = part.stats.utf16 {
            part.text = Some(utf16_to_utf8(&part.value, endian, env.budget)?);
        }
        if value.is_escaped {
            part.unquote(env.budget)?;
        }

        let mut offset = 0;
        if let Decoding::NotChosen = value.decoding {
            if location == Location::Body
                && self.open.is_empty()
                && part.stats.utf16.is_none()
                && is_wbxml(&part.value)
            {
                env.sink.note(location, &Note::Wbxml);
            }
            let choice = self.choose(value, part, env)?;
            value.decoding = Decoding::None;
            if let Some(choice) = choice {
                offset = choice.offset;
                value.open(choice.format, env.context);
                if self.open.is_empty() {
                    self.root = Some(choice.format);
                }
            }
        }

        let own = self.name.get(value.own.clone()).unwrap_or_default();
        if part.window == Window::Only && is_nosql_key(own) {
            let with_name = |text: &[u8]| [own, b"=", text].concat();
            if let Decoding::Open(_) = value.decoding {
                let text = with_name(&part.value);
                if let Err(kind) = env.budget.field().and(env.budget.output(text.len())) {
                    value.decoding = Decoding::Failed;
                    return Err(kind);
                }
                self.leaf(value, part.window, part.name_len, &text, env);
            } else {
                let text = with_name(part.text());
                env.budget.output(text.len())?;
                part.text = Some(text);
            }
        }

        match &mut value.decoding {
            Decoding::Open(decoder) => {
                let text = part.text().get(offset..).unwrap_or_default();
                let queued = value.queue.items.len();
                let result = decoder.push(text, env.budget, &mut value.queue);
                if let AnyDecoder::Multipart(decoder) = &mut **decoder {
                    value.queue.set_origins(queued, decoder.take_origins());
                }
                self.note_limit(result);
                value.keep(part);
                Ok(Step::Decoded {
                    is_hit: result.is_err(),
                })
            }
            Decoding::Failed => Ok(Step::Leaf),
            Decoding::None | Decoding::NotChosen => Ok(Step::Itself),
        }
    }

    /// Step 7.
    fn choose(
        &self,
        value: &mut Value,
        part: &mut Part,
        env: &mut Env<'_>,
    ) -> Result<Option<Choice>, LimitKind> {
        let context = env.context;
        let place = self.place(value, part.window, part.name_len, part.file);
        let choice = select(&part.value, &part.stats, &place, context, env.budget)?;
        if value.can_decode_again(context) && part.window == Window::First && self.open.is_empty() {
            value.first = Some((part.value.clone(), part.stats));
        }
        if choice.is_some() || context.location != Location::Cookie || !part.stats.percent {
            return Ok(choice);
        }
        let mut decoded = Vec::new();
        env.budget.work(part.value.len())?;
        unquote(&part.value, true, &mut decoded);
        let choice = select(&decoded, &part.stats, &place, context, env.budget)?;
        if choice.is_some() {
            value.is_escaped = true;
            part.unquote(env.budget)?;
        }
        Ok(choice)
    }

    fn place(
        &self,
        value: &Value,
        window: Window,
        name_len: usize,
        file: Option<FileType>,
    ) -> Place<'_> {
        let is_form = |root: &Value| root.source == Some(Format::Multipart);
        Place {
            depth: self.depth(),
            key_depth: value.key_depth,
            key: self.name.get(value.own.clone()).unwrap_or_default(),
            name: self.name.get(..name_len).unwrap_or_default(),
            whole: window == Window::Only,
            // A file name or a header is never the content of a file.
            below_multipart: !value.of_part_header && self.open.first().is_some_and(is_form),
            in_binary: value.in_binary,
            file,
        }
    }

    fn finish_decoder(&mut self, value: &mut Value, is_hit: bool, budget: &mut Budget) -> Step {
        match mem::replace(&mut value.decoding, Decoding::Failed) {
            Decoding::Open(decoder) => {
                let outcome = decoder.finish(budget, &mut value.queue);
                self.note_outcome(outcome);
                // After a limit it did not get everything, whatever it says about the rest.
                if is_hit {
                    Step::Itself
                } else {
                    Step::Finished(outcome)
                }
            }
            _ => Step::Itself,
        }
    }

    fn note_outcome(&mut self, outcome: Outcome) {
        if let Outcome::Incomplete(kind) = outcome {
            self.note_limit(Err(kind));
        }
    }

    /// Step 10. The first part decides also if there are more.
    fn decode_again(
        &mut self,
        value: &mut Value,
        part: &Part,
        env: &mut Env<'_>,
    ) -> Result<Step, LimitKind> {
        let first = value.first.take();
        let (bytes, stats) = match &first {
            Some((bytes, stats)) => (bytes, stats),
            None => (&part.value, &part.stats),
        };
        let is_form = self.open.is_empty()
            && value.can_decode_again(env.context)
            && !stats.space
            && stats.amp
            && stats.two_equal
            && !value.in_binary
            && !has_bare_utf8(bytes);
        if !is_form {
            return Ok(Step::Itself);
        }
        let context = Context {
            boundary: None,
            ..*env.context
        };
        let is_decoded = value.is_decoded(part);
        let of_first = value.kept.first().map(|kept| kept.is_decoded);
        let name_len = self.set_name(value, of_first.unwrap_or(is_decoded));
        let place = self.place(value, part.window, name_len, part.file);
        let choice = select(bytes, stats, &place, &context, env.budget);
        // The fields of the decoder are inside the last part.
        self.set_name(value, is_decoded);
        let Some(choice) = choice? else {
            return Ok(Step::Itself);
        };
        // The bytes counted as input before. In a further layer they count only as work.
        env.budget.enter_layer()?;
        self.root = Some(choice.format);
        value.source = Some(choice.format);
        let mut decoder = AnyDecoder::new(choice.format, &context);
        let mut offset = choice.offset;
        let only = value.kept.is_empty().then(|| part.text());
        let kept = value.kept.iter().map(|kept| &*kept.text);
        for text in only.into_iter().chain(kept) {
            let text = text.get(offset..).unwrap_or_default();
            offset = 0;
            if decoder.push(text, env.budget, &mut value.queue).is_err() {
                break;
            }
        }
        let outcome = decoder.finish(env.budget, &mut value.queue);
        env.budget.leave_layer();
        self.note_outcome(outcome);
        Ok(Step::FinishedAgain(outcome))
    }

    /// Steps 11 to 13. The parts of a long value that had a decoder are leaves as they are.
    fn itself(
        &mut self,
        value: &mut Value,
        part: &Part,
        env: &mut Env<'_>,
    ) -> Result<Step, LimitKind> {
        value.source = None;
        if !value.kept.is_empty() {
            for kept in mem::take(&mut value.kept) {
                if !kept.start.is_empty() {
                    self.border_leaf(value, kept.window, &kept.overlap, &kept.start, env);
                }
                let name_len = self.set_name(value, kept.is_decoded);
                self.long_leaf(value, kept.window, name_len, &kept.overlap, &kept.text, env);
            }
            return Ok(Step::End);
        }
        let (budget, stats) = (&mut *env.budget, &part.stats);
        let bytes = &*part.value;
        if env.context.location != Location::Url && !bytes.is_empty() {
            let sem = stats.can_split_semicolon && stats.semicolon;
            if sem && value.split(semicolon_pieces(bytes), Split::Semicolon, bytes, budget)? {
                self.border_leaf(value, part.window, &part.overlap, part.after_border(), env);
                return Ok(Step::End);
            }
            let pipe = stats.can_split_pipe && stats.pipe;
            if pipe && value.split(pipe_pieces(bytes), Split::Pipe, bytes, budget)? {
                self.border_leaf(value, part.window, &part.overlap, part.after_border(), env);
                return Ok(Step::End);
            }
        }
        let text = part.text();
        budget.work(text.len())?;
        if let Some(Some((name, inner))) = json_param(text)
            && !(name.is_empty() && inner.is_empty())
        {
            budget.field()?;
            budget.output(name.len().saturating_add(inner.len()))?;
            value.queue.value(&[name], inner, None);
            self.border_leaf(value, part.window, &part.overlap, part.after_border(), env);
            return Ok(Step::End);
        }
        Ok(Step::Leaf)
    }

    /// A leaf that can be a part of a long value. It begins with the end of the part before.
    ///
    /// These bytes are there also after a limit, so that nothing on the border is lost.
    fn long_leaf(
        &mut self,
        value: &Value,
        window: Window,
        name_len: usize,
        overlap: &[u8],
        text: &[u8],
        env: &mut Env<'_>,
    ) {
        if overlap.is_empty() {
            return self.leaf(value, window, name_len, text, env);
        }
        let work = env.budget.work(overlap.len());
        // They were in a leaf or a field before, so they do not count for `ratio`.
        let output = env.budget.repeat(overlap.len());
        self.note_limit(work.and(output));
        let text = [overlap, text].concat();
        self.leaf(value, window, name_len, &text, env);
    }

    /// The raw text around the border to the part before, for a part whose own leaf does not have it.
    fn border_leaf(
        &mut self,
        value: &Value,
        window: Window,
        overlap: &[u8],
        start: &[u8],
        env: &mut Env<'_>,
    ) {
        if overlap.is_empty() {
            return;
        }
        // The bytes of the overlap count in `long_leaf`.
        let work = env.budget.work(start.len());
        let output = env.budget.repeat(start.len());
        self.note_limit(work.and(output));
        // It is raw, so its name is the one without `#base64`.
        self.long_leaf(value, window, value.own.end, overlap, start, env);
    }

    /// Step 13.
    fn leaf(&self, value: &Value, window: Window, name_len: usize, text: &[u8], env: &mut Env<'_>) {
        let name = self.name.get(..name_len).unwrap_or_default();
        if name.is_empty() && text.is_empty() {
            return;
        }
        let depth = self.depth().saturating_sub(1);
        let key = if depth == 0 {
            self.name.get(value.own.clone()).unwrap_or_default()
        } else {
            name
        };
        let leaf = Leaf {
            location: env.context.location,
            name,
            key,
            value: text,
            depth,
            key_depth: value.key_depth,
            split: value.split,
            binary: value.in_binary,
            root: self.root,
            window,
        };
        env.sink.leaf(&leaf, env.budget);
    }
}

impl Value {
    fn start(&mut self, cut: Cut) {
        let part = Part {
            window: cut.window,
            overlap: cut.overlap,
            start: Vec::new(),
            value: cut.bytes,
            text: None,
            stats: Stats::default(),
            name_len: self.own.end,
            has_name: self.has_name,
            file: None,
        };
        self.part = Some((part, Step::Begin));
    }

    fn close(&self, budget: &mut Budget) {
        if self.has_layer {
            budget.leave_layer();
        }
    }

    /// The length of the full name for what is inside the open part.
    fn name_len(&self) -> usize {
        let part = self.part.as_ref();
        part.map_or(self.own.end, |(part, _)| part.name_len)
    }

    /// Whether a decoded Base64 text took the place of `part`.
    fn is_decoded(&self, part: &Part) -> bool {
        part.name_len != self.own.end
    }

    fn has_name(&self) -> bool {
        let part = self.part.as_ref();
        part.map_or(self.has_name, |(part, _)| part.has_name)
    }

    fn open(&mut self, format: Format, context: &Context<'_>) {
        self.source = Some(format);
        self.decoding = Decoding::Open(Box::new(AnyDecoder::new(format, context)));
    }

    fn can_decode_again(&self, context: &Context<'_>) -> bool {
        context.location == Location::Body && context.boundary.is_some()
    }

    /// Keeps a part of a long value until the decoder has ended without an error.
    fn keep(&mut self, part: &mut Part) {
        if part.window != Window::Only {
            let is_decoded = self.is_decoded(part);
            let text = part.text.take();
            self.kept.push(Kept {
                window: part.window,
                overlap: mem::take(&mut part.overlap),
                start: mem::take(&mut part.start),
                text: text.unwrap_or_else(|| mem::take(&mut part.value)),
                is_decoded,
            });
        }
    }

    /// Step 11. Whether there was a piece, also an empty one.
    fn split<'a>(
        &mut self,
        pieces: impl Iterator<Item = &'a [u8]>,
        split: Split,
        bytes: &[u8],
        budget: &mut Budget,
    ) -> Result<bool, LimitKind> {
        budget.work(bytes.len())?;
        let name: &[u8] = match split {
            Split::Semicolon => b"sem",
            Split::Pipe => b"pipe",
        };
        let mut is_first = true;
        for piece in pieces {
            if !piece.is_empty() {
                budget.field()?;
                budget.output(piece.len())?;
                let split = (!is_first).then_some(split);
                self.queue.value(&[name], piece, split);
            }
            is_first = false;
        }
        Ok(!is_first)
    }
}

impl Part {
    /// Decodes the text of a cookie, and tests it once more for UTF-16.
    fn unquote(&mut self, budget: &mut Budget) -> Result<(), LimitKind> {
        budget.work(self.text().len())?;
        let mut text = Vec::new();
        unquote(self.text(), true, &mut text);
        if let Some(endian) = stats(&text, budget)?.utf16 {
            text = utf16_to_utf8(&text, endian, budget)?;
        }
        self.text = Some(text);
        Ok(())
    }
}

/// The statistics of the text with decoded entities.
fn stats(value: &[u8], budget: &mut Budget) -> Result<Stats, LimitKind> {
    budget.work(value.len())?;
    // Each reference ends with a `;` or begins with `&#`. Without them the text stays the same.
    if !value.contains(&b'&') || !(value.contains(&b';') || value.contains(&b'#')) {
        budget.work(value.len())?;
        return Ok(stats_of(value));
    }
    let references = value.iter().filter(|byte| **byte == b'&').count();
    budget.work(references.saturating_mul(REFERENCE_WORK))?;
    let mut text = Vec::new();
    decode_entities(value, &mut text);
    budget.work(text.len())?;
    Ok(stats_of(&text))
}

/// The same as `Stats::of`, but faster for a long text, which can be read again in each layer.
///
/// Nearly all that `Stats` has depends only on which bytes there are, and whether there are two
/// `=`. So it is enough to look at each byte once.
fn stats_of(text: &[u8]) -> Stats {
    if text.len() < LONG_TEXT || text.starts_with(b"\x1f\x8b") || can_be_utf16(text) {
        return Stats::of(text);
    }
    let mut has = [false; 256];
    for byte in text {
        if let Some(has) = has.get_mut(usize::from(*byte)) {
            *has = true;
        }
    }
    // From the highest byte on, so that this does not start like gzip.
    let bytes = (0..=u8::MAX).rev().zip(has.iter().rev());
    let mut once: Vec<u8> = bytes
        .filter_map(|(byte, has)| (*has && byte != b'%').then_some(byte))
        .collect();
    if text.iter().filter(|byte| **byte == b'=').nth(1).is_some() {
        once.push(b'=');
    }
    // At the end it begins no escape that could be wrong.
    if text.contains(&b'%') {
        once.push(b'%');
    }
    let stats = Stats::of(&once);
    Stats {
        // A byte that is not allowed outside an escape is allowed nowhere, so only the escapes are
        // left to test.
        url_encoded: stats.url_encoded && has_only_escapes(text),
        utf16: None,
        ..stats
    }
}

/// Whether two hexadecimal digits or another `%` follow each `%`. The last escape can be cut off.
fn has_only_escapes(text: &[u8]) -> bool {
    let is_wrong = |second: u8, third: u8| {
        second != b'%' && !(second.is_ascii_hexdigit() && third.is_ascii_hexdigit())
    };
    // To look at all bytes is faster than to stop at the first wrong escape.
    let has_wrong = text.windows(3).fold(false, |has, bytes| {
        has | matches!(bytes, [b'%', second, third] if is_wrong(*second, *third))
    });
    // At the end one digit is enough.
    !has_wrong && !matches!(text, [.., b'%', last] if is_wrong(*last, b'0'))
}

/// False for nearly every text that is not UTF-16, see `docs/behaviour/detect.md`: three NUL bytes
/// must stand at every other place, and none of the units before the last one is NUL.
fn can_be_utf16(text: &[u8]) -> bool {
    let (units, []) = text.as_chunks::<2>() else {
        return false;
    };
    let before_last = units.split_last().map_or(units, |(_, before)| before);
    text.contains(&0)
        && !before_last.contains(&[0, 0])
        && text
            .windows(5)
            .any(|bytes| matches!(bytes, [0, _, 0, _, 0]))
}

/// An empty name adds nothing, not even a dot.
fn add_name(full: &mut Vec<u8>, has_name: bool, name: &[u8]) {
    if has_name && !name.is_empty() {
        full.push(b'.');
    }
    full.extend_from_slice(name);
}

/// The groups of all matches of `([\w\=\-\_\.\,\(\)\%]+?);|([\w\=\-\_\.\,\(\)\%]+)|;()`.
///
/// Each run of bytes of the class is a piece and takes one `;` behind it. Each other `;` is an
/// empty piece, and all other bytes are left out.
fn semicolon_pieces(mut value: &[u8]) -> impl Iterator<Item = &[u8]> {
    let is_text = |byte: &u8| byte.is_ascii_alphanumeric() || b"_=-.,()%".contains(byte);
    std::iter::from_fn(move || {
        let start = value
            .iter()
            .position(|byte| *byte == b';' || is_text(byte))?;
        let rest = value.get(start..)?;
        let end = rest.iter().position(|byte| !is_text(byte));
        let (piece, after) = rest.split_at_checked(end.unwrap_or(rest.len()))?;
        value = after.strip_prefix(b";").unwrap_or(after);
        Some(piece)
    })
}

/// The groups of all matches of `([^|]*)\||([^|]+)|\|()` in a value that is not empty.
fn pipe_pieces(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    let value = value.strip_suffix(b"|").unwrap_or(value);
    value.split(|byte| *byte == b'|')
}

/// What was found in a part and is not examined yet.
#[derive(Debug, Default)]
struct Queue {
    /// Names and values one after the other.
    bytes: Vec<u8>,
    items: Vec<Item>,
    /// So many items were taken.
    taken: usize,
}

#[derive(Clone, Debug)]
enum Item {
    Value {
        name: Range<usize>,
        value: Range<usize>,
        split: Option<Split>,
        of_part_header: bool,
    },
    Skipped(Skipped, u64),
    Entity(Range<usize>),
}

impl Queue {
    /// The next item. Its bytes stay until this gives `None`.
    fn next(&mut self) -> Option<Item> {
        let item = self.items.get(self.taken).cloned();
        self.taken = self.taken.saturating_add(1);
        if item.is_none() {
            self.bytes.clear();
            self.items.clear();
            self.taken = 0;
        }
        item
    }

    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn bytes(&self, range: Range<usize>) -> &[u8] {
        self.bytes.get(range).unwrap_or_default()
    }

    fn add(&mut self, bytes: &[u8]) -> Range<usize> {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(bytes);
        start..self.bytes.len()
    }

    /// The name is given in pieces.
    fn value(&mut self, name: &[&[u8]], value: &[u8], split: Option<Split>) {
        let start = self.bytes.len();
        for piece in name {
            self.bytes.extend_from_slice(piece);
        }
        let name = start..self.bytes.len();
        let value = self.add(value);
        self.items.push(Item::Value {
            name,
            value,
            split,
            of_part_header: false,
        });
    }

    /// Notes which of the items from `start` on are file names or headers of a part.
    fn set_origins(&mut self, start: usize, origins: Vec<bool>) {
        for (item, is_header) in self.items.iter_mut().skip(start).zip(origins) {
            if let Item::Value { of_part_header, .. } = item {
                *of_part_header = is_header;
            }
        }
    }
}

impl Sink for Queue {
    fn field(&mut self, path: &[u8], value: &[u8], _kind: ValueKind) {
        self.value(&[path], value, None);
    }

    fn skipped(&mut self, what: Skipped, bytes: u64) {
        self.items.push(Item::Skipped(what, bytes));
    }

    fn external_entity(&mut self, path: &[u8]) {
        let path = self.add(path);
        self.items.push(Item::Entity(path));
    }
}

/// A decoder for one of the formats.
#[derive(Debug)]
enum AnyDecoder {
    ScreenedJson(ScreenedJson),
    SensorData(SensorData),
    Json(Json),
    Html(Html),
    Gzip(Gzip),
    Php(Php),
    GraphQl(GraphQl),
    Confluence(Confluence),
    Percent(Percent),
    Xml(Xml),
    Multipart(Multipart),
    Pdf(PdfTail),
    File(FileTail),
    Binary(BinaryText),
    UrlEncoded(UrlEncoded),
    Delimited(Delimited),
    Pairs(Pairs),
}

/// Does the same with every decoder.
macro_rules! with_decoder {
    ($any:expr, $decoder:ident => $body:expr) => {
        match $any {
            AnyDecoder::ScreenedJson($decoder) => $body,
            AnyDecoder::SensorData($decoder) => $body,
            AnyDecoder::Json($decoder) => $body,
            AnyDecoder::Html($decoder) => $body,
            AnyDecoder::Gzip($decoder) => $body,
            AnyDecoder::Php($decoder) => $body,
            AnyDecoder::GraphQl($decoder) => $body,
            AnyDecoder::Confluence($decoder) => $body,
            AnyDecoder::Percent($decoder) => $body,
            AnyDecoder::Xml($decoder) => $body,
            AnyDecoder::Multipart($decoder) => $body,
            AnyDecoder::Pdf($decoder) => $body,
            AnyDecoder::File($decoder) => $body,
            AnyDecoder::Binary($decoder) => $body,
            AnyDecoder::UrlEncoded($decoder) => $body,
            AnyDecoder::Delimited($decoder) => $body,
            AnyDecoder::Pairs($decoder) => $body,
        }
    };
}

impl AnyDecoder {
    fn new(format: Format, context: &Context<'_>) -> Self {
        match format {
            Format::ScreenedJson => Self::ScreenedJson(ScreenedJson::new()),
            Format::SensorData => Self::SensorData(SensorData::new()),
            Format::Json => Self::Json(Json::new(b"")),
            Format::Html => Self::Html(Html::new()),
            Format::Gzip => Self::Gzip(Gzip::new()),
            Format::Php => Self::Php(Php::new()),
            Format::GraphQl => Self::GraphQl(GraphQl::new()),
            Format::Confluence => Self::Confluence(Confluence::new()),
            Format::Percent => Self::Percent(Percent::new()),
            Format::Xml => Self::Xml(Xml::new()),
            // `select` chooses it only with a boundary.
            Format::Multipart => Self::Multipart(Multipart::with_part_headers(
                context.boundary.unwrap_or_default(),
                context.part_headers,
            )),
            Format::Pdf => Self::Pdf(PdfTail::new()),
            Format::File(kind) => Self::File(FileTail::new(kind)),
            Format::Binary => Self::Binary(BinaryText::new()),
            Format::UrlEncoded {
                separator,
                percent,
                plus,
            } => Self::UrlEncoded(UrlEncoded::with_decoding(separator, percent, plus)),
            Format::Delimited { separator, name } => {
                Self::Delimited(Delimited::new(separator, name))
            }
            Format::Pairs => Self::Pairs(Pairs::new()),
        }
    }

    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        with_decoder!(self, decoder => decoder.push(data, budget, sink))
    }

    fn finish(self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        with_decoder!(self, decoder => decoder.finish(budget, sink))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use regex::bytes::Regex;

    use super::*;
    use crate::detect::is_url_encoded;

    /// The groups of all matches of `pattern`. In each match exactly one took part.
    fn groups<'a>(pattern: &Regex, value: &'a [u8]) -> Vec<&'a [u8]> {
        let matches = pattern.captures_iter(value);
        matches
            .map(|groups| {
                let mut groups = groups.iter().skip(1).flatten();
                let group = groups.next().unwrap();
                assert!(groups.next().is_none());
                group.as_bytes()
            })
            .collect()
    }

    /// Calls `check` with every text of up to `length` bytes of `alphabet`.
    fn texts(alphabet: &[u8], length: u32, mut check: impl FnMut(&[u8])) {
        for length in 0..=length {
            for mut number in 0..alphabet.len().pow(length) {
                let mut text = Vec::new();
                for _ in 0..length {
                    text.push(alphabet[number % alphabet.len()]);
                    number /= alphabet.len();
                }
                check(&text);
            }
        }
    }

    /// Texts of any length from a few fragments, with a fixed start.
    #[test]
    fn the_faster_statistics_are_the_same() {
        let fragments: [&[u8]; 24] = [
            b"a",
            b"=",
            b"&",
            b";",
            b"|",
            b"%41",
            b"%",
            b"#",
            b"&#59;",
            b"&#x3d;",
            b"&lt;",
            b"&amp;",
            b"&am",
            b" ",
            b"/",
            b":",
            b"\"",
            b"<",
            b"\0",
            b"\0a\0a\0a",
            b"\x1f\x8b",
            b"\xc3\xbc",
            b"{",
            b"&#61",
        ];
        let mut number = 22_u64;
        let mut random = |n: usize| {
            number = number
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            usize::try_from(number >> 33).unwrap() % n
        };
        for _ in 0..20_000 {
            // Few kinds of fragments, so that some are missing.
            let some = [(); 4].map(|()| fragments[random(fragments.len())]);
            let mut text = Vec::new();
            for _ in 0..random(120) {
                text.extend_from_slice(some[random(some.len())]);
            }
            let mut decoded = Vec::new();
            decode_entities(&text, &mut decoded);
            let budget = &mut Budget::new(crate::Limits::default());
            let expected = Stats::of(&decoded);
            assert_eq!(
                stats(&text, budget),
                Ok(expected),
                "{}",
                text.escape_ascii()
            );
        }
    }

    #[test]
    fn the_escapes_decide_if_all_bytes_can_be_in_a_url() {
        texts(b"%4fg+", 8, |text| {
            let expected = is_url_encoded(text);
            let has_percent = text.contains(&b'%');
            let context = text.escape_ascii();
            assert_eq!(has_percent && has_only_escapes(text), expected, "{context}");
        });
    }

    #[test]
    fn the_pieces_are_the_groups_of_the_patterns() {
        let class = r"[\w\=\-\_\.\,\(\)\%]+";
        let sem = Regex::new(&format!("(?-u)({class}?);|({class})|;()")).unwrap();
        let pipe = Regex::new(r"(?-u)([^|]*)\||([^|]+)|\|()").unwrap();
        texts(b"a%;&#|", 7, |text| {
            let pieces: Vec<_> = semicolon_pieces(text).collect();
            assert_eq!(pieces, groups(&sem, text), "{}", text.escape_ascii());
            if !text.is_empty() {
                let pieces: Vec<_> = pipe_pieces(text).collect();
                assert_eq!(pieces, groups(&pipe, text), "{}", text.escape_ascii());
            }
        });
        let pieces: Vec<_> = semicolon_pieces(b"a&#59;b").collect();
        assert_eq!(pieces, [&b"a"[..], b"59", b"b"]);
        // Every byte belongs to the same class.
        for byte in 0..=u8::MAX {
            let text = [b'a', byte, b'a'];
            let pieces: Vec<_> = semicolon_pieces(&text).collect();
            assert_eq!(pieces, groups(&sem, &text), "{byte}");
        }
    }
}
