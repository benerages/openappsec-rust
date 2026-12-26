//! The names that an asset has for Go, in the address of a file and in that of a list.
//!
//! Go writes the asset into both as it is. `docs/learnd/behaviour/http.md` says what the storage then
//! makes of it, in "How an asset id gets into the path".

use std::collections::BTreeSet;

use super::memory::clean;

/// The names for the files of one asset.
pub struct GoNames {
    /// `T/<asset>/`, decoded once as in our code.
    ours: Vec<u8>,
    /// The same as Go writes it into an address.
    raw: Vec<u8>,
    /// All names from lists. Go reads a file from a list by the name that it has there.
    listed: BTreeSet<Vec<u8>>,
}

/// The part before the first byte of this kind.
fn before(text: &[u8], end: u8) -> &[u8] {
    text.split(|byte| *byte == end).next().unwrap_or_default()
}

/// Decodes the percent escapes once. `None` for a broken one.
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let (high, low) = (digit(bytes.next()?)?, digit(bytes.next()?)?);
            out.push(u8::try_from(high << 4 | low).ok()?);
        } else {
            out.push(byte);
        }
    }
    Some(out)
}

/// The address without its fragment. `None` for one that cannot be read.
fn address(raw: &[u8]) -> Option<&[u8]> {
    let address = before(raw, b'#');
    (!address.iter().any(u8::is_ascii_control)).then_some(address)
}

impl GoNames {
    /// The asset as it is in the report, and decoded.
    pub fn new(tenant: &str, asset: &str, decoded: &str) -> Self {
        let mut ours = clean(format!("{tenant}/{decoded}").as_bytes()).unwrap_or_default();
        ours.push(b'/');
        Self {
            ours,
            raw: format!("{tenant}/{asset}/").into_bytes(),
            listed: BTreeSet::new(),
        }
    }

    fn raw(&self, path: &[u8]) -> Vec<u8> {
        match path.strip_prefix(self.ours.as_slice()) {
            Some(rest) => [&self.raw, rest].concat(),
            None => path.to_vec(),
        }
    }

    /// The file that Go reads or writes where our code uses this path. `None` if it has no address.
    pub fn file(&self, path: &[u8]) -> Option<Vec<u8>> {
        // the name of data that waits never comes from a list
        let is_listed = self.listed.contains(path) && !path.ends_with(b"/msrv/carry-on.data");
        let raw = if is_listed {
            path.to_vec()
        } else {
            self.raw(path)
        };
        clean(&decode(before(address(&raw)?, b'?'))?)
    }

    /// The prefix whose names Go gets where our code lists this one. `None` if it has no address.
    pub fn prefix(&self, prefix: &[u8]) -> Option<Vec<u8>> {
        let query = [&b"prefix="[..], &self.raw(prefix)].concat();
        let query = address(&query)?;
        if query.contains(&b' ') {
            return None;
        }
        let mut fields = query.split(|byte| *byte == b'&');
        let found = fields.find_map(|field| {
            let value = field.strip_prefix(b"prefix=")?;
            let spaces = value.iter().map(|b| if *b == b'+' { b' ' } else { *b });
            let value: Vec<u8> = spaces.collect();
            decode(&value).filter(|_| !field.contains(&b';'))
        });
        Some(found.unwrap_or_default()) // without a prefix, all files are listed
    }

    pub fn keep_list(&mut self, names: &[Vec<u8>]) {
        self.listed.extend(names.iter().cloned());
    }
}
