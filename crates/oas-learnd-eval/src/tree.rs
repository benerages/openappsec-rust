//! All files below a directory, in the form in which the oracle lists what was written.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::read::MultiGzDecoder;
use serde_json::{Value, json};

use crate::generate::Written;

/// The largest file that is read, packed and unpacked.
const FILE_BYTES: u64 = 256 << 20;
/// The most files and directories below one directory.
const ENTRIES: usize = 100_000;

fn unpacked(content: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let limit = FILE_BYTES.saturating_add(1);
    MultiGzDecoder::new(content)
        .take(limit)
        .read_to_end(&mut out)
        .ok()?;
    (u64::try_from(out.len()).ok()? <= FILE_BYTES).then_some(out)
}

/// The encoding of a file and its JSON value. A file that is no JSON has the value `{"base64":"..."}`
/// with its bytes as they are.
#[must_use]
pub fn value_of(content: &[u8]) -> (&'static str, Value) {
    let packed = content.starts_with(b"\x1f\x8b");
    let value = if packed {
        unpacked(content).and_then(|plain| serde_json::from_slice(&plain).ok())
    } else {
        serde_json::from_slice(content).ok()
    };
    let value = value.unwrap_or_else(|| json!({"base64": STANDARD.encode(content)}));
    (if packed { "gzip" } else { "plain" }, value)
}

/// A file with its size and the time of its last change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The name below the directory, with `/` between its parts.
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub modified: Option<SystemTime>,
}

/// The files below a directory, sorted by their names. Links are left out, and so is what disappears
/// meanwhile. A directory that does not exist has no files.
///
/// # Errors
///
/// The error of the file system, or [`io::ErrorKind::FileTooLarge`] for too many files.
pub fn files(directory: &Path) -> io::Result<Vec<Found>> {
    let mut found = Vec::new();
    let mut open = vec![(directory.to_path_buf(), String::new())];
    let mut seen: usize = 0;
    while let Some((path, prefix)) = open.pop() {
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            seen = seen.saturating_add(1);
            if seen > ENTRIES {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            // the data of the entry itself, also for a link
            let data = match entry.metadata() {
                Ok(data) => data,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if data.is_dir() {
                open.push((entry.path(), format!("{name}/")));
            } else if data.is_file() {
                found.push(Found {
                    name,
                    path: entry.path(),
                    bytes: data.len(),
                    modified: data.modified().ok(),
                });
            }
        }
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

/// The content of all files below a directory. `prefix` goes before their names.
///
/// # Errors
///
/// As for [`files`], also for a file that is too large.
pub fn read(directory: &Path, prefix: &str) -> io::Result<Vec<Written>> {
    let mut all = Vec::new();
    for found in files(directory)? {
        let mut content = Vec::new();
        let file = match File::open(&found.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        file.take(FILE_BYTES.saturating_add(1))
            .read_to_end(&mut content)?;
        if u64::try_from(content.len()).unwrap_or(u64::MAX) > FILE_BYTES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let (encoding, value) = value_of(&content);
        let name = format!("{prefix}{}", found.name);
        all.push(Written(name, encoding.to_owned(), value));
    }
    Ok(all)
}
