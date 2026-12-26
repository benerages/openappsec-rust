//! A storage in a directory.
//!
//! An upload goes to a file in `.unfinished` and gets its name when it is complete. So a reader sees
//! the whole old file or the whole new one, and after an error the old one is still there.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, BufRead, BufReader, BufWriter, ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf, absolute};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use uuid::Uuid;

use super::expiry::{Expiry, full, join, warn};
use super::path::UNFINISHED;
use super::{Entry, Storage, StoreError, StorePath};

/// The most entries of a list.
const ENTRIES: usize = 100_000;
/// The most bytes of all paths of a list, with those of the directories in it.
const LIST_BYTES: usize = 64 << 20;
const BUFFER: usize = 64 * 1024;

/// Files in a directory. The temporary ones are removed after some time.
pub struct Local {
    root: PathBuf,
    disk: Disk,
    expiry: Arc<Expiry>,
    thread: Option<JoinHandle<()>>,
}

impl Local {
    /// Uses the directory `root`. Files that are not permanent are removed when they were not written
    /// for the time `life`.
    ///
    /// # Errors
    ///
    /// The error of the file system, also if this user cannot write in `root`. If only the space is used
    /// up, there is a warning in the log and no error.
    pub fn new(root: &Path, life: Duration) -> io::Result<Self> {
        let mut storage = Self::prepare(root, life)?;
        let expiry = Arc::clone(&storage.expiry);
        let thread = thread::Builder::new().name("expiry".to_owned());
        storage.thread = Some(thread.spawn(move || expiry.work())?);
        Ok(storage)
    }

    /// As [`Self::new`], but without the thread. Files are removed only by [`Expiry::run`].
    ///
    /// # Errors
    ///
    /// As for [`Self::new`].
    pub fn prepare(root: &Path, life: Duration) -> io::Result<Self> {
        let root = clean_root(root)?;
        create_directories(&root, 0o755)?;
        let storage = Self {
            disk: Disk::default(),
            expiry: Arc::new(Expiry::new(root.clone(), life)),
            thread: None,
            root,
        };
        match storage.try_to_write() {
            // Files that expire make space again.
            Err(error) if error.kind() == ErrorKind::StorageFull => {
                let root = storage.root.as_os_str().as_bytes();
                warn("nothing can be written until files expire in", root, &error);
            }
            result => result?,
        }
        Ok(storage)
    }

    fn try_to_write(&self) -> io::Result<()> {
        let (file, unfinished) = self.create()?;
        self.disk.write(&file, &mut |out| out.write_all(b"1"))?;
        unfinished.remove()
    }

    /// The queue of the files that are removed later.
    #[must_use]
    pub fn expiry(&self) -> &Expiry {
        &self.expiry
    }

    /// The file and its length, for an answer.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if there is no such file.
    pub fn file(&self, path: &StorePath) -> Result<(File, u64), StoreError> {
        let mut full = full(&self.root, path.as_bytes());
        if path.is_directory() {
            full.push(""); // a `/` at the end, so that the system wants a directory
        }
        let file = File::open(full).map_err(read_error)?;
        let metadata = file.metadata().map_err(read_error)?;
        if metadata.is_dir() {
            return Err(StoreError::Io(ErrorKind::IsADirectory));
        }
        Ok((file, metadata.len()))
    }

    /// A new file for an upload.
    fn create(&self) -> io::Result<(File, Unfinished)> {
        let directory = full(&self.root, UNFINISHED);
        let path = directory.join(Uuid::new_v4().to_string());
        let create = || {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true).mode(0o600).open(&path)
        };
        let file = match create() {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                create_directories(&directory, 0o750)?;
                create()?
            }
            result => result?,
        };
        Ok((file, Unfinished(Some(path))))
    }

    fn upload(
        &self,
        path: &StorePath,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        let (file, unfinished) = self.create()?;
        self.disk.write(&file, write)?;
        self.disk.set_mode(&file)?;
        if !path.is_temporary() {
            self.disk.sync(&file)?;
        }
        drop(file);
        let target = full(&self.root, path.as_bytes());
        self.expiry.place(path, Instant::now(), || {
            if path.is_directory() || path.as_bytes().is_empty() {
                create_directories(&target, 0o750)?;
                return Err(ErrorKind::IsADirectory.into());
            }
            if let Some(directory) = target.parent() {
                create_directories(directory, 0o750)?;
            }
            unfinished.rename(&self.disk, &target)
        })
    }

    /// The names in `directory` that begin with `start`, sorted by their bytes. `total` counts for the
    /// whole list.
    fn names(
        &self,
        directory: &[u8],
        start: &[u8],
        total: &mut Total,
    ) -> Result<Vec<Found>, ListError> {
        let mut directories = 0_usize;
        let mut found = Vec::new();
        for entry in fs::read_dir(full(&self.root, directory))? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.as_bytes();
            if !name.starts_with(start) || (directory.is_empty() && name == UNFINISHED) {
                continue;
            }
            let is_directory = match entry.file_type() {
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                kind => kind?.is_dir(),
            };
            let count = if is_directory {
                &mut directories
            } else {
                &mut total.files
            };
            *count = count.saturating_add(1);
            let path = join(directory, name);
            total.bytes = total.bytes.saturating_add(path.len());
            if *count > ENTRIES || total.bytes > LIST_BYTES {
                return Err(ListError::Limit);
            }
            found.push(Found { path, is_directory });
        }
        found.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        Ok(found)
    }
}

impl Drop for Local {
    fn drop(&mut self) {
        self.expiry.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Storage for Local {
    fn open(&self, path: &StorePath) -> Result<Box<dyn BufRead + Send>, StoreError> {
        let (file, _) = self.file(path)?;
        Ok(Box::new(BufReader::with_capacity(BUFFER, file)))
    }

    fn put(
        &self,
        path: &StorePath,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> Result<(), StoreError> {
        let result = self.upload(path, write);
        result.map_err(|error| StoreError::Io(error.kind()))
    }

    fn list(&self, prefix: &[u8]) -> Result<Vec<Entry>, StoreError> {
        let prefix = StorePath::new(prefix).ok_or(StoreError::Io(ErrorKind::InvalidInput))?;
        let (directory, start) = split(&prefix);
        let mut total = Total::default();
        let mut waiting = match self.names(directory, start, &mut total) {
            Err(ListError::Io(error)) if is_gone(&error) => return Ok(Vec::new()),
            result => result?,
        };
        waiting.reverse(); // the first one is at the end
        let mut entries = Vec::new();
        while let Some(found) = waiting.pop() {
            if found.is_directory {
                match self.names(&found.path, b"", &mut total) {
                    Ok(names) => waiting.extend(names.into_iter().rev()),
                    Err(ListError::Io(error)) if is_gone(&error) => {}
                    // only below what was asked for
                    Err(ListError::Io(error))
                        if error.kind() == ErrorKind::PermissionDenied
                            && found.path != prefix.as_bytes() =>
                    {
                        warn("a list skips the directory", &found.path, &error);
                    }
                    Err(error) => return Err(error.into()),
                }
                continue;
            }
            let metadata = fs::symlink_metadata(full(&self.root, &found.path));
            match metadata.and_then(|metadata| metadata.modified()) {
                Ok(modified) => entries.push(Entry {
                    path: found.path,
                    modified,
                }),
                Err(error) if is_gone(&error) => {}
                Err(error) => return Err(StoreError::Io(error.kind())),
            }
        }
        Ok(entries)
    }
}

/// What a list has found.
#[derive(Default)]
struct Total {
    files: usize,
    bytes: usize,
}

struct Found {
    path: Vec<u8>,
    is_directory: bool,
}

enum ListError {
    Io(io::Error),
    Limit,
}

impl From<io::Error> for ListError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ListError> for StoreError {
    fn from(error: ListError) -> Self {
        match error {
            ListError::Io(error) => Self::Io(error.kind()),
            ListError::Limit => Self::Limit,
        }
    }
}

/// The directory of a prefix, and how the names in it begin.
fn split(prefix: &StorePath) -> (&[u8], &[u8]) {
    let path = prefix.as_bytes();
    if prefix.is_directory() {
        return (path, b"");
    }
    let mut parts = path.rsplitn(2, |byte| *byte == b'/');
    let start = parts.next().unwrap_or_default();
    (parts.next().unwrap_or_default(), start)
}

/// Whether there is nothing at this path, or a file where a directory should be.
fn is_gone(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

// For `map_err`, which gives the error itself.
#[allow(clippy::needless_pass_by_value)]
fn read_error(error: io::Error) -> StoreError {
    match error.kind() {
        ErrorKind::NotFound => StoreError::NotFound,
        kind => StoreError::Io(kind),
    }
}

/// Makes the path absolute without looking at the file system: `..` removes the name before it.
fn clean_root(root: &Path) -> io::Result<PathBuf> {
    let mut clean = PathBuf::new();
    for component in absolute(root)?.components() {
        if component == Component::ParentDir {
            clean.pop();
        } else {
            clean.push(component);
        }
    }
    Ok(clean)
}

fn create_directories(path: &Path, mode: u32) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(mode).create(path)
}

/// A file in `.unfinished`. It is removed when it does not get a name.
struct Unfinished(Option<PathBuf>);

impl Unfinished {
    fn rename(mut self, disk: &Disk, target: &Path) -> io::Result<()> {
        if let Some(path) = &self.0 {
            disk.rename(path, target)?;
        }
        self.0 = None;
        Ok(())
    }

    fn remove(mut self) -> io::Result<()> {
        self.0.take().map_or(Ok(()), fs::remove_file)
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

/// The calls for the content of an upload. In tests it notes them.
#[derive(Default)]
struct Disk {
    #[cfg(test)]
    calls: std::sync::Mutex<Vec<&'static str>>,
}

impl Disk {
    fn write(
        &self,
        file: &File,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        self.note("write");
        let mut out = BufWriter::with_capacity(BUFFER, file);
        let result = write(&mut out).and_then(|()| out.flush());
        // What an error leaves in the buffer is not written.
        let _ = out.into_parts();
        result
    }

    fn set_mode(&self, file: &File) -> io::Result<()> {
        self.note("mode");
        file.set_permissions(Permissions::from_mode(0o644))
    }

    fn sync(&self, file: &File) -> io::Result<()> {
        self.note("sync");
        file.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.note("rename");
        fs::rename(from, to)
    }

    #[cfg(test)]
    fn note(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    fn note(&self, _call: &'static str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permanent_files_are_synced() {
        let root = std::env::temp_dir().join(format!("oas-learnd-{}", Uuid::new_v4()));
        let storage = Local::prepare(&root, Duration::from_secs(60)).unwrap();
        for (name, calls) in [
            (
                "T/A/remote/x",
                ["write", "mode", "sync", "rename"].as_slice(),
            ),
            ("T/A/window_1_1/x", &["write", "mode", "rename"]),
        ] {
            storage.disk.calls.lock().unwrap().clear();
            let path = StorePath::new(name.as_bytes()).unwrap();
            storage.put(&path, &mut |out| out.write_all(b"1")).unwrap();
            assert_eq!(*storage.disk.calls.lock().unwrap(), calls, "{name}");
        }
        drop(storage);
        fs::remove_dir_all(root).unwrap();
    }
}
