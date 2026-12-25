//! The known ways in which the C++ parsers differ from the decoders, one module for each decoder.
//!
//! `explain` names the listed ids that explain the whole difference, or none. A field that is
//! missing for another reason must never be explained.

mod binary;
mod confluence;
mod content_type;
mod delimited;
mod graphql;
mod gzip;
mod header_value;
mod html;
mod json;
mod multipart;
mod pairs;
mod percent;
mod php;
mod screened;
mod skipped;
mod url;
mod xml;

use std::collections::BTreeSet;

use super::{Allowed, Compared, Field, Parser, is_cut};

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

pub(super) fn explain(
    parser: Parser,
    c: &Compared<'_>,
    allowed: &Allowed,
) -> BTreeSet<&'static str> {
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

/// How the fields in the rewritten input relate to the ones C++ found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Match {
    Equal,
    /// C++ stopped inside the last field and reports only its beginning, which can be empty.
    LastIsCut,
}

/// The input, changed so that the decoder finds in it what C++ finds in the original. A difference
/// is explained only if the decoder then finds the same fields as C++.
struct Rewritten {
    input: Vec<u8>,
    matches: Match,
    /// The rules that changed something.
    used: BTreeSet<&'static str>,
}

impl Rewritten {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            input: Vec::with_capacity(capacity),
            matches: Match::Equal,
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

    /// The used rules if the fields of C++ are the expected ones, or none.
    fn explains(self, cpp: &[Field], expected: &[Field]) -> BTreeSet<&'static str> {
        let explained = match self.matches {
            Match::Equal => cpp == expected,
            Match::LastIsCut => is_cut(cpp, expected),
        };
        if explained {
            self.used
        } else {
            BTreeSet::new()
        }
    }
}
