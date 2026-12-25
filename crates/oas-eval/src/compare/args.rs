//! The arguments that a parser of the C++ agent gets besides its input.

use oas_decode::FileType;
use serde::{Deserialize, Deserializer};

use super::{Parser, from_base64};

/// All of them are optional here, `check` knows which ones a parser needs.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Args {
    /// One ASCII character.
    #[serde(default, deserialize_with = "separator")]
    separator: Option<u8>,
    percent: Option<bool>,
    plus: Option<bool>,
    name: Option<ListName>,
    /// In Base64.
    #[serde(default, deserialize_with = "boundary")]
    boundary: Option<Vec<u8>>,
    #[serde(rename = "type")]
    file_type: Option<FileName>,
    /// What the skipped data comes from. There is only one source, so nothing depends on it.
    source: Option<String>,
}

/// The names that the C++ agent gives to lists.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ListName {
    Pipe,
    Sem,
    Asterisk,
    Comma,
    Amp,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FileName {
    Png,
    Jpeg,
    Pdf,
}

fn separator<'de, D: Deserializer<'de>>(from: D) -> Result<Option<u8>, D::Error> {
    let text = String::deserialize(from)?;
    match text.as_bytes() {
        [byte] => Ok(Some(*byte)),
        _ => Err(serde::de::Error::custom("the separator is not one byte")),
    }
}

fn boundary<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Vec<u8>>, D::Error> {
    let text = String::deserialize(from)?;
    from_base64(&text)
        .map(Some)
        .map_err(|error: D::Error| serde::de::Error::custom(format!("boundary: {error}")))
}

impl Args {
    /// Fails if an argument is missing or has no effect.
    pub fn check(&self, parser: Parser) -> Result<(), String> {
        let given = [
            ("separator", self.separator.is_some()),
            ("percent", self.percent.is_some()),
            ("plus", self.plus.is_some()),
            ("name", self.name.is_some()),
            ("boundary", self.boundary.is_some()),
            ("type", self.file_type.is_some()),
            ("source", self.source.is_some()),
        ];
        let (needed, optional): (&[&str], &[&str]) = match parser {
            Parser::Urlencoded => (&[], &["separator", "percent", "plus"]),
            Parser::Pairs => (&[], &["separator", "percent"]),
            Parser::Delimiter => (&["separator", "name"], &[]),
            Parser::Multipart => (&["boundary"], &[]),
            Parser::File => (&["type"], &[]),
            Parser::Sensor => (&[], &["source"]),
            _ => (&[], &[]),
        };
        for (name, is_given) in given {
            if needed.contains(&name) && !is_given {
                return Err(format!("{parser} needs the argument {name}"));
            }
            if is_given && !needed.contains(&name) && !optional.contains(&name) {
                return Err(format!("{parser} has no argument {name}"));
            }
        }
        // `Pairs` has no other form.
        if parser == Parser::Pairs {
            if self.separator.is_some_and(|separator| separator != b'&') {
                return Err("pairs only has the separator &".to_owned());
            }
            if self.percent == Some(true) {
                return Err("pairs only has percent false".to_owned());
            }
        }
        Ok(())
    }

    /// The separator, and whether `%XX` and `+` are decoded.
    pub fn url_encoded(&self) -> (u8, bool, bool) {
        (
            self.separator.unwrap_or(b'&'),
            self.percent.unwrap_or(true),
            self.plus.unwrap_or(true),
        )
    }

    pub fn delimiter(&self) -> (u8, &'static [u8]) {
        let name: &[u8] = match self.name {
            Some(ListName::Pipe) => b"pipe",
            Some(ListName::Sem) => b"sem",
            Some(ListName::Asterisk) => b"asterisk",
            Some(ListName::Comma) => b"comma",
            Some(ListName::Amp) => b"amp",
            None => b"",
        };
        (self.separator.unwrap_or_default(), name)
    }

    pub fn boundary(&self) -> &[u8] {
        self.boundary.as_deref().unwrap_or_default()
    }

    pub fn file_type(&self) -> FileType {
        match self.file_type {
            Some(FileName::Jpeg) => FileType::Jpeg,
            Some(FileName::Pdf) => FileType::Pdf,
            Some(FileName::Png) | None => FileType::Png,
        }
    }
}
