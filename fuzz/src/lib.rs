//! What the fuzz targets have in common.

use std::fs::File;
use std::io::Read;
use std::sync::OnceLock;

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use oas_decode::{
    Budget, ContentType, Context, Decoder, Deep, Leaf, LeafSink, LearnedTypes, LimitKind, Limits,
    Location, LongValues, Note, Outcome, PartHeaders, Samples, Sink, Skipped, TypeSet, ValueKind,
};
use oas_engine::{
    Engine, Inspection, Model, NoExceptions, NoTrace, NothingLearned, Report, RequestHead,
    Switches, inspect,
};

/// What the fuzzer chooses.
#[derive(Arbitrary, Debug)]
pub struct Input<'a> {
    /// Sizes of the pieces, used again from the start when they are used up. 0 is an empty piece.
    sizes: [u8; 4],
    limits: Option<SmallLimits>,
    /// Comes last, because the last field gets all bytes that are left.
    data: &'a [u8],
}

/// Limits that short inputs can hit.
#[derive(Arbitrary, Clone, Copy, Debug)]
struct SmallLimits {
    body_bytes: u8,
    depth: u8,
    fields: u8,
    layers: u8,
    output_bytes: u8,
    work_bytes: u8,
}

impl From<SmallLimits> for Limits {
    fn from(small: SmallLimits) -> Self {
        Self {
            body_bytes: small.body_bytes.into(),
            depth: small.depth.into(),
            fields: small.fields.into(),
            layers: small.layers,
            output_bytes: small.output_bytes.into(),
            work_bytes: small.work_bytes.into(),
            ..Self::default()
        }
    }
}

/// Fails if the result depends on how the input is cut into pieces, or if the decoder reports
/// more than the limits allow.
pub fn check<D: Decoder>(input: &Input, new: impl Fn() -> D) {
    let limits = input.limits.map_or_else(Limits::default, Limits::from);
    let whole = decode(new(), [input.data], limits);
    let pieces = decode(new(), pieces(input.data, input.sizes), limits);
    assert_eq!(whole, pieces, "the whole input and its pieces");

    let output: usize = whole
        .fields
        .found
        .iter()
        .map(|(p, v, _)| p.len() + v.len())
        .sum();
    assert!(
        output as u64 <= limits.output_bytes,
        "{output} bytes of output"
    );
    assert!(whole.fields.found.len() as u64 <= u64::from(limits.fields));
}

/// All that a decoder said about an input.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    fields: Fields,
    pushed: Result<(), LimitKind>,
    outcome: Outcome,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Fields {
    found: Vec<(Vec<u8>, Vec<u8>, ValueKind)>,
    skipped: Vec<(Skipped, u64)>,
    entities: Vec<Vec<u8>>,
}

impl Sink for Fields {
    fn field(&mut self, path: &[u8], value: &[u8], kind: ValueKind) {
        self.found.push((path.to_vec(), value.to_vec(), kind));
    }

    fn skipped(&mut self, what: Skipped, bytes: u64) {
        self.skipped.push((what, bytes));
    }

    fn external_entity(&mut self, path: &[u8]) {
        self.entities.push(path.to_vec());
    }
}

fn decode<'a, D: Decoder>(
    mut decoder: D,
    pieces: impl IntoIterator<Item = &'a [u8]>,
    limits: Limits,
) -> Found {
    let mut budget = Budget::new(limits);
    let mut fields = Fields::default();
    let mut pushed = Ok(());
    // Goes on after an error: this must give the same error again and no more fields.
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut fields);
        assert!(
            pushed.is_ok() || result == pushed,
            "{pushed:?}, then {result:?}"
        );
        pushed = result;
    }
    let outcome = decoder.finish(&mut budget, &mut fields);
    Found {
        fields,
        pushed,
        outcome,
    }
}

fn pieces(mut data: &[u8], sizes: [u8; 4]) -> Vec<&[u8]> {
    let mut pieces = Vec::new();
    // Without this, only empty pieces would never end.
    if sizes != [0; 4] {
        for size in sizes.into_iter().cycle() {
            if data.is_empty() {
                break;
            }
            let (piece, rest) = data.split_at(data.len().min(size.into()));
            pieces.push(piece);
            data = rest;
        }
    }
    pieces.push(data);
    pieces
}

/// Knows no type.
struct NoTypes;

impl Samples for NoTypes {
    fn types(&self, _value: &[u8]) -> TypeSet {
        TypeSet::default()
    }

    fn is_binary(&self, _value: &[u8]) -> bool {
        false
    }
}

impl LearnedTypes for NoTypes {
    fn learned(&self, _location: Location, _name: &[u8]) -> TypeSet {
        TypeSet::default()
    }
}

/// Every leaf and note as text.
#[derive(Debug, Default, PartialEq, Eq)]
struct Leaves(Vec<String>);

impl LeafSink for Leaves {
    fn leaf(&mut self, leaf: &Leaf<'_>, _budget: &mut Budget) {
        self.0.push(format!("{leaf:?}"));
    }

    fn note(&mut self, location: Location, note: &Note<'_>) {
        self.0.push(format!("{location:?} {note:?}"));
    }
}

/// Fails if the leaves depend on how the input is cut into pieces.
pub fn check_deep(input: &Input) {
    let limits = input.limits.map_or_else(Limits::default, Limits::from);
    let context = Context {
        location: Location::Body,
        content_type: ContentType::Unknown,
        boundary: Some(b"B"),
        samples: &NoTypes,
        learned: &NoTypes,
        long_values: LongValues::Parts,
        part_headers: PartHeaders::Ignored,
    };
    let decode = |pieces: Vec<&[u8]>| {
        let mut budget = Budget::new(limits);
        let mut leaves = Leaves::default();
        let mut deep = Deep::new(b"");
        for piece in pieces {
            let _ = deep.push(&context, piece, &mut budget, &mut leaves);
        }
        let outcome = deep.finish(&context, &mut budget, &mut leaves);
        (leaves, outcome)
    };
    let whole = decode(vec![input.data]);
    let cut = decode(pieces(input.data, input.sizes));
    assert_eq!(whole, cut, "the whole input and its pieces");
}

/// The model from `testdata`.
// Stub: task 25. Until the loader is finished there is none, and the targets that need it do
// nothing. After that a missing model must be an error.
pub fn model() -> Option<&'static Model> {
    static MODEL: OnceLock<Option<Model>> = OnceLock::new();
    let load = || {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/waap.data.gz");
        let mut data = Vec::new();
        let mut file = flate2::read::GzDecoder::new(File::open(path).ok()?);
        file.read_to_end(&mut data).ok()?;
        Model::load(&data).ok()
    };
    MODEL.get_or_init(load).as_ref()
}

/// Uses the input as URI, header and body. Fails if the report depends on how the body is cut.
pub fn check_inspect(input: &Input) {
    let Some(model) = model() else {
        return;
    };
    let engine = Engine {
        model,
        learned: &NothingLearned,
        exceptions: &NoExceptions,
        limits: input.limits.map_or_else(Limits::default, Limits::from),
        switches: Switches::CPP,
        any_score: true,
    };
    let head = RequestHead {
        method: b"POST",
        uri: input.data,
        headers: &[(b"cookie", input.data), (b"x-a", input.data)],
    };
    let whole = inspect(&engine, &head, input.data);
    let cut: Report = {
        let mut trace = NoTrace;
        let mut inspection = Inspection::head(&engine, &head, &mut trace);
        for piece in pieces(input.data, input.sizes) {
            inspection.body(piece);
        }
        inspection.finish()
    };
    assert_eq!(whole, cut, "the whole body and its pieces");
}
