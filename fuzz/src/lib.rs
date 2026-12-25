//! What the fuzz targets of the decoders have in common.

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use oas_decode::{Budget, Json, LimitKind, Limits, Outcome, Sink, UrlEncoded, ValueKind};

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
    output_bytes: u8,
    work_bytes: u8,
}

impl From<SmallLimits> for Limits {
    fn from(small: SmallLimits) -> Self {
        Self {
            body_bytes: small.body_bytes.into(),
            depth: small.depth.into(),
            fields: small.fields.into(),
            output_bytes: small.output_bytes.into(),
            work_bytes: small.work_bytes.into(),
            ..Self::default()
        }
    }
}

pub trait Decoder {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind>;
    fn finish(self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome;
}

macro_rules! impl_decoder {
    ($($name:ty),*) => {$(
        impl Decoder for $name {
            fn push(
                &mut self,
                data: &[u8],
                budget: &mut Budget,
                sink: &mut dyn Sink,
            ) -> Result<(), LimitKind> {
                self.push(data, budget, sink)
            }

            fn finish(self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
                self.finish(budget, sink)
            }
        }
    )*};
}
impl_decoder!(Json, UrlEncoded);

/// Fails if the result depends on how the input is cut into pieces, or if the decoder reports
/// more than the limits allow.
pub fn check<D: Decoder>(input: &Input, new: impl Fn() -> D) {
    let limits = input.limits.map_or_else(Limits::default, Limits::from);
    let whole = decode(new(), [input.data], limits);
    let pieces = decode(new(), pieces(input.data, input.sizes), limits);
    assert_eq!(whole, pieces, "the whole input and its pieces");

    let output: usize = whole
        .fields
        .0
        .iter()
        .map(|(p, v, _)| p.len() + v.len())
        .sum();
    assert!(
        output as u64 <= limits.output_bytes,
        "{output} bytes of output"
    );
    assert!(whole.fields.0.len() as u64 <= u64::from(limits.fields));
}

/// All that a decoder said about an input.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    fields: Fields,
    pushed: Result<(), LimitKind>,
    outcome: Outcome,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Fields(Vec<(Vec<u8>, Vec<u8>, ValueKind)>);

impl Sink for Fields {
    fn field(&mut self, path: &[u8], value: &[u8], kind: ValueKind) {
        self.0.push((path.to_vec(), value.to_vec(), kind));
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
