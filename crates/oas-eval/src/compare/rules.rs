//! The known ways in which the C++ parsers differ from the decoders, one module for each decoder.
//!
//! A difference is explained only if both sides are accounted for. A field that is missing or wrong
//! for another reason must never be explained.
//!
//! **The side of the decoder.** The decoder must have found what is in the input. Its own result is
//! no proof of that, and neither is a second run: a fault can be in both. So every module has a
//! function `find`, which finds the fields again in the simplest way and calls nothing in
//! `oas_decode` that finds or decodes. It gets only the arguments and the input. It also says
//! whether the input is malformed. `explain` here compares this with the decoder before it asks the
//! module. As long as `find` gives `None`, nothing is explained.
//!
//! **The side of C++.** The module says exactly what C++ makes of the input, under the listed rules
//! only: which fields, in which order, with which bytes, and whether it reports an error. For that
//! it changes the input as the rules say ([`Rewritten`]) and calls `find`, never the decoder, on
//! the result. What no input can express, such as a name that C++ cuts, it changes in the fields
//! after that. Then [`Rewritten::explains`] wants the fields of C++ to be equal to these. A
//! comparison that only wants a part of a field to be equal is too weak: say which part C++ keeps
//! and why.
//!
//! A module for a new parser needs:
//!
//! 1. `find`, with a test that it agrees with the decoder on every row of a few short pieces of
//!    input, well-formed or not, as in `fields.rs`.
//! 2. One id for each rule. A rule asks [`Rewritten::uses`] at the place where it changes
//!    something, so that a rule that is not listed changes nothing and one without effect is not
//!    named.
//! 3. A reason for an error of C++: a used rule by which C++ stops, or malformed input.
//! 4. [`are_in_place`], if a rule changes the form of single fields and not their number. It keeps
//!    a rule for one field from explaining a fault in another.
//! 5. An input with each rule in `KNOWN` in the tests of `compare.rs`. These change every field of
//!    the decoder, and no change may be explained.

pub(super) mod binary;
pub(super) mod confluence;
pub(super) mod content_type;
pub(super) mod delimited;
pub(super) mod graphql;
pub(super) mod gzip;
pub(super) mod header_value;
pub(super) mod html;
pub(super) mod json;
pub(super) mod multipart;
pub(super) mod pairs;
pub(super) mod percent;
pub(super) mod php;
pub(super) mod screened;
pub(super) mod skipped;
pub(super) mod url;
pub(super) mod xml;

use std::collections::BTreeSet;

use oas_decode::Outcome;

use super::{Allowed, Compared, Field, Parser, fields};

/// The ids of all modules.
pub(super) fn ids() -> impl Iterator<Item = &'static str> {
    let all: [&[&str]; 17] = [
        binary::IDS,
        confluence::IDS,
        content_type::IDS,
        delimited::IDS,
        graphql::IDS,
        gzip::IDS,
        header_value::IDS,
        html::IDS,
        json::IDS,
        multipart::IDS,
        pairs::IDS,
        percent::IDS,
        php::IDS,
        screened::IDS,
        skipped::IDS,
        url::IDS,
        xml::IDS,
    ];
    all.into_iter().flatten().copied()
}

/// The listed ids that explain the whole difference, or none.
pub(super) fn explain(
    parser: Parser,
    c: &Compared<'_>,
    allowed: &Allowed,
) -> BTreeSet<&'static str> {
    if !is_right(parser, c) {
        return BTreeSet::new();
    }
    let explain = match parser {
        Parser::Json => json::explain,
        Parser::Urlencoded => url::explain,
        Parser::Pairs => pairs::explain,
        Parser::Percent => percent::explain,
        Parser::Delimiter => delimited::explain,
        Parser::Multipart => multipart::explain,
        Parser::Xml => xml::explain,
        Parser::Html => html::explain,
        Parser::Confluence => confluence::explain,
        Parser::Pdf | Parser::File | Parser::Sensor => skipped::explain,
        Parser::Binary => binary::explain,
        Parser::Gzip => gzip::explain,
        Parser::ScreenedJson => screened::explain,
        Parser::Php => php::explain,
        Parser::Graphql => graphql::explain,
        Parser::HeaderValue => header_value::explain,
        Parser::ContentType => content_type::explain,
    };
    explain(c, allowed)
}

/// Whether the decoder found what is in the input. The decoder is not asked again: a fault can be
/// in all of its results.
fn is_right(parser: Parser, c: &Compared<'_>) -> bool {
    let is_complete = match c.ours.outcome {
        Outcome::Complete => true,
        Outcome::Malformed { .. } => false,
        Outcome::Incomplete(_) => return false,
    };
    fields::find(parser, c.args, c.input)
        .is_some_and(|found| found.fields == c.ours.fields && found.is_complete == is_complete)
}

/// The input, changed by the listed rules so that its fields are what C++ finds in the original.
struct Rewritten {
    input: Vec<u8>,
    /// The rules that changed something.
    used: BTreeSet<&'static str>,
}

impl Rewritten {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            input: Vec::with_capacity(capacity),
            used: BTreeSet::new(),
        }
    }

    /// Whether the rule `id` applies. It counts as used then.
    fn uses(&mut self, id: &'static str, allowed: &Allowed) -> bool {
        let is_listed = allowed.contains(id);
        if is_listed {
            self.used.insert(id);
        }
        is_listed
    }

    /// The used rules if C++ found exactly the `expected` fields, or none.
    fn explains(self, c: &Compared<'_>, expected: &[Field]) -> BTreeSet<&'static str> {
        if c.cpp == expected {
            self.used
        } else {
            BTreeSet::new()
        }
    }
}

/// Whether each field of C++ has its own of the decoder at the same place, and `is_form` agrees to
/// both. The decoder may have more fields after them only if C++ `stops` by a used rule.
fn are_in_place(
    cpp: &[Field],
    ours: &[Field],
    stops: bool,
    is_form: impl Fn(&Field, &Field) -> bool,
) -> bool {
    (cpp.len() == ours.len() || (stops && cpp.len() < ours.len()))
        && cpp.iter().zip(ours).all(|(cpp, ours)| is_form(cpp, ours))
}
