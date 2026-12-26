//! A storage in memory that lists like the real one and fails when a step asks for it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Cursor, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use oas_learnd::storage::{Entry, Storage, StoreError, StorePath};

use super::go_names::GoNames;
use crate::generate::{Fault, FaultKind, On};

/// The files of one sequence.
#[derive(Default)]
pub struct Memory {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    files: BTreeMap<Vec<u8>, Vec<u8>>,
    faults: Vec<Fault>,
    /// What was stored since the last call of [`Memory::take_written`].
    written: BTreeSet<Vec<u8>>,
    /// The files that were asked for and are not there, since the same call.
    missed: BTreeSet<Vec<u8>>,
    /// If it is there, each path becomes the name that Go would use.
    names: Option<GoNames>,
}

impl Inner {
    /// The name of the file for a path.
    fn file(&self, path: &[u8]) -> Result<Vec<u8>, StoreError> {
        let name = match &self.names {
            Some(names) => names.file(path),
            None => Some(path.to_vec()),
        };
        name.ok_or(StoreError::Io(io::ErrorKind::InvalidInput))
    }

    fn has_fault(&self, on: On, path: &[u8], kind: FaultKind) -> bool {
        let same =
            |fault: &Fault| fault.on == on && fault.kind == kind && fault.path.as_bytes() == path;
        self.faults.iter().any(same)
    }

    /// Whether something is below this name.
    fn is_directory(&self, path: &[u8]) -> bool {
        let below = [path, b"/"].concat();
        let mut after = self.files.range(below.clone()..);
        after
            .next()
            .is_some_and(|(name, _)| name.starts_with(&below))
    }

    fn is_below_a_file(&self, path: &[u8]) -> bool {
        let slashes = path.iter().enumerate().filter(|(_, byte)| **byte == b'/');
        let mut above = slashes.map(|(end, _)| path.get(..end).unwrap_or_default());
        above.any(|name| self.files.contains_key(name))
    }
}

/// The cleaned path below the root, empty for the root itself, or `None` if it leaves the root.
pub(super) fn clean(path: &[u8]) -> Option<Vec<u8>> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    (parts.first() != Some(&&b".unfinished"[..])).then(|| parts.join(&b'/'))
}

impl Memory {
    /// A storage in which the files have the names that Go gives them.
    pub(super) fn with_names(names: GoNames) -> Self {
        Self {
            inner: Mutex::new(Inner {
                names: Some(names),
                ..Inner::default()
            }),
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        // a panic in another thread does not matter: every change is a single call
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts a file there, without faults and without counting it as written.
    pub(crate) fn put_file(&self, path: &str, content: &[u8]) {
        let mut inner = self.inner();
        inner
            .files
            .insert(path.as_bytes().to_vec(), content.to_vec());
    }

    pub(crate) fn delete(&self, path: &str) {
        self.inner().files.remove(path.as_bytes());
    }

    pub(crate) fn add_fault(&self, fault: Fault) {
        self.inner().faults.push(fault);
    }

    pub(crate) fn clear_faults(&self) {
        self.inner().faults.clear();
    }

    /// Whether a file was asked for that is not there.
    pub(crate) fn has_missed(&self, path: &str) -> bool {
        self.inner().missed.contains(path.as_bytes())
    }

    /// The files that were stored since the last call, sorted by path.
    pub(crate) fn take_written(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut inner = self.inner();
        inner.missed.clear();
        let written = std::mem::take(&mut inner.written);
        let files = written.into_iter().filter_map(|path| {
            let content = inner.files.get(&path)?.clone();
            Some((path, content))
        });
        files.collect()
    }

    /// Reads a file.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if it is not there, also through a fault, else the fault.
    pub fn load(&self, path: &[u8]) -> Result<Vec<u8>, StoreError> {
        let mut inner = self.inner();
        let asked = path;
        let path = &*inner.file(path)?;
        if inner.has_fault(On::Get, path, FaultKind::Error) {
            return Err(StoreError::Io(io::ErrorKind::Other));
        }
        let missing = inner.has_fault(On::Get, path, FaultKind::Missing);
        if !missing && let Some(content) = inner.files.get(path) {
            return Ok(content.clone());
        }
        if !missing && inner.is_directory(path) {
            return Err(StoreError::Io(io::ErrorKind::IsADirectory));
        }
        if !missing && inner.is_below_a_file(path) {
            return Err(StoreError::Io(io::ErrorKind::NotADirectory));
        }
        inner.missed.insert(asked.to_vec());
        Err(StoreError::NotFound)
    }

    /// Stores a file.
    ///
    /// # Errors
    ///
    /// The fault for this path, or that the name belongs to a directory or lies below a file.
    pub fn store(&self, path: &[u8], content: &[u8]) -> Result<(), StoreError> {
        let mut inner = self.inner();
        let path = &*inner.file(path)?;
        if inner.has_fault(On::Put, path, FaultKind::Error) {
            return Err(StoreError::Io(io::ErrorKind::Other));
        }
        if path.is_empty() || inner.is_directory(path) {
            return Err(StoreError::Io(io::ErrorKind::IsADirectory));
        }
        if inner.is_below_a_file(path) {
            return Err(StoreError::Io(io::ErrorKind::NotADirectory));
        }
        inner.files.insert(path.to_vec(), content.to_vec());
        inner.written.insert(path.to_vec());
        Ok(())
    }

    /// The names that start with a prefix, in the order of the real storage.
    ///
    /// # Errors
    ///
    /// The fault for this prefix, or that it leaves the root.
    pub fn names(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut inner = self.inner();
        if inner.has_fault(On::List, prefix, FaultKind::Missing) {
            return Err(StoreError::NotFound);
        }
        if inner.has_fault(On::List, prefix, FaultKind::Error) {
            return Err(StoreError::Io(io::ErrorKind::Other));
        }
        let prefix = &*match &inner.names {
            Some(names) => names.prefix(prefix),
            None => Some(prefix.to_vec()),
        }
        .ok_or(StoreError::Io(io::ErrorKind::InvalidInput))?;
        let end = prefix.iter().rposition(|byte| *byte == b'/');
        let (directory, rest) = prefix.split_at(end.map_or(0, |end| end.saturating_add(1)));
        // `.` and `..` at the end are directories too
        let (directory, rest) = if rest == b"." || rest == b".." {
            (prefix, &b""[..])
        } else {
            (directory, rest)
        };
        let outside = StoreError::Io(io::ErrorKind::InvalidInput);
        let mut start = clean(directory).ok_or(outside)?;
        if !start.is_empty() {
            start.push(b'/');
        }
        start.extend_from_slice(rest);

        // a file that is gone for a reader is still in a list
        let missing = inner
            .faults
            .iter()
            .filter(|fault| fault.on == On::Get && fault.kind == FaultKind::Missing);
        let mut names: BTreeSet<&[u8]> = missing.map(|fault| fault.path.as_bytes()).collect();
        names.extend(inner.files.keys().map(Vec::as_slice));
        names.retain(|name| name.starts_with(&start));
        let mut names: Vec<Vec<u8>> = names.into_iter().map(<[u8]>::to_vec).collect();
        let is_slash = |byte: &u8| *byte == b'/';
        names.sort_by(|a, b| a.split(is_slash).cmp(b.split(is_slash)));
        if let Some(own) = &mut inner.names {
            own.keep_list(&names);
        }
        Ok(names)
    }
}

impl Storage for Memory {
    fn open(&self, path: &StorePath) -> Result<Box<dyn BufRead + Send>, StoreError> {
        let content = self.load(path.as_bytes())?;
        Ok(Box::new(Cursor::new(content)))
    }

    fn put(
        &self,
        path: &StorePath,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> Result<(), StoreError> {
        let mut content = Vec::new();
        write(&mut content).map_err(|error| StoreError::Io(error.kind()))?;
        self.store(path.as_bytes(), &content)
    }

    fn list(&self, prefix: &[u8]) -> Result<Vec<Entry>, StoreError> {
        let entry = |path| Entry {
            path,
            modified: SystemTime::UNIX_EPOCH,
        };
        Ok(self.names(prefix)?.into_iter().map(entry).collect())
    }
}
