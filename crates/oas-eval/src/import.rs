//! Reads the format of the public corpus: a JSON array of
//! `{"method", "url", "headers", "data"}`, where `headers` is an object.

use std::fmt;
use std::io::{self, Read, Write};

use serde::Deserialize;
use serde::de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

use crate::corpus::{Case, write_case};

#[derive(Deserialize)]
struct Entry {
    method: String,
    url: String,
    headers: Headers,
    data: String,
}

/// A map type would lose the order and repeated names.
struct Headers(Vec<(Vec<u8>, Vec<u8>)>);

impl<'de> Deserialize<'de> for Headers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Pairs;
        impl<'de> Visitor<'de> for Pairs {
            type Value = Headers;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of headers")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Headers, A::Error> {
                let mut headers = Vec::new();
                while let Some((name, value)) = map.next_entry::<String, String>()? {
                    headers.push((name.into_bytes(), value.into_bytes()));
                }
                Ok(Headers(headers))
            }
        }
        deserializer.deserialize_map(Pairs)
    }
}

/// Converts entry by entry, because the files are larger than what should be in memory.
struct Converter<'a, W> {
    out: W,
    site: &'a str,
    class: &'a str,
    first_id: u64,
}

impl<'de, W: Write> Visitor<'de> for Converter<'_, W> {
    type Value = u64;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of requests")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<u64, A::Error> {
        let mut count: u64 = 0;
        while let Some(entry) = seq.next_element::<Entry>()? {
            let id = self.first_id.checked_add(count);
            let case = Case {
                id: id.ok_or_else(|| A::Error::custom("the ids are too large"))?,
                class: self.class.to_owned(),
                site: self.site.to_owned(),
                method: entry.method,
                uri: entry.url.into_bytes(),
                headers: entry.headers.0,
                body: entry.data.into_bytes(),
            };
            write_case(&mut self.out, &case)
                .map_err(|error| A::Error::custom(format_args!("cannot write: {error}")))?;
            count = count.saturating_add(1);
        }
        Ok(count)
    }
}

/// Writes every request as a case and returns their number. Ids count up from `first_id`.
pub fn import(
    input: impl Read,
    out: impl Write,
    site: &str,
    class: &str,
    first_id: u64,
) -> io::Result<u64> {
    let mut json = serde_json::Deserializer::from_reader(input);
    let count = json.deserialize_seq(Converter {
        out,
        site,
        class,
        first_id,
    })?;
    json.end()?;
    Ok(count)
}
