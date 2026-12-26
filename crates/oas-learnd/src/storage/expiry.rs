//! Removes files that nobody has written for some time.
//!
//! [`Expiry`] has one queue for all files. It gets the time as an argument, so it never waits.
//! `Expiry::work` is the loop of the one thread that waits.
//!
//! A path is in the queue once, however often it is written: its check reads the modification time
//! and puts the path back for the rest of its life. The queue and all changes of names in the file
//! system share a lock. So a file that is written again is not removed, nor is a directory between
//! its creation and the file in it.

use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BinaryHeap, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use super::StorePath;
use super::path::{UNFINISHED, is_temporary};
use crate::log::{self, Level};

/// Data that waits for more sources is used for up to 24 hours. These are the last names of its path.
const CARRY_ON: &[u8] = b"msrv/carry-on.data";
const CARRY_ON_LIFE: Duration = Duration::from_secs(28 * 60 * 60);
/// No wait is longer, so that the sum of a time and a wait exists.
const LONGEST_WAIT: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// One moment on two clocks.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    /// Nobody can set this clock. It says how long to wait.
    pub steady: Instant,
    /// The clock of the modification times. It says how old a file is.
    pub clock: SystemTime,
}

impl Now {
    #[must_use]
    pub fn read() -> Self {
        Self {
            steady: Instant::now(),
            clock: SystemTime::now(),
        }
    }
}

/// The temporary files below a directory, and when to check them.
pub struct Expiry {
    root: PathBuf,
    life: Duration,
    state: Mutex<State>,
    /// The first check is earlier than before, or the thread has to end.
    changed: Condvar,
    stopped: AtomicBool,
}

#[derive(Default)]
struct State {
    checks: BinaryHeap<Reverse<(Instant, Arc<[u8]>)>>,
    /// Each path in `checks`. If its modification time was in the future, with this time.
    files: HashMap<Arc<[u8]>, Option<SystemTime>>,
    /// The directories from before the start, the outer ones first, and when to look at them.
    directories: Vec<Vec<u8>>,
    directories_at: Option<Instant>,
    wakes: u64,
}

impl State {
    fn next(&self) -> Option<Instant> {
        let file = self.checks.peek().map(|Reverse((at, _))| *at);
        file.into_iter().chain(self.directories_at).min()
    }

    /// Returns whether the file is new in the queue.
    fn add(&mut self, path: &[u8], at: Instant) -> bool {
        let path: Arc<[u8]> = path.into();
        let Entry::Vacant(entry) = self.files.entry(Arc::clone(&path)) else {
            return false; // its check sees the new time
        };
        entry.insert(None);
        self.checks.push(Reverse((at, path)));
        true
    }
}

impl Expiry {
    /// The files below `root`, with the life of an ordinary file.
    #[must_use]
    pub fn new(root: PathBuf, life: Duration) -> Self {
        Self {
            root,
            life,
            state: Mutex::default(),
            changed: Condvar::new(),
            stopped: AtomicBool::new(false),
        }
    }

    /// Gives a file its place with `rename`, and checks it later if it is temporary.
    ///
    /// # Errors
    ///
    /// The error of `rename`.
    pub fn place(
        &self,
        path: &StorePath,
        now: Instant,
        rename: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let mut state = self.lock();
        rename()?;
        if path.is_temporary() {
            let first = state.next();
            let at = after(now, self.life_of(path.as_bytes()));
            if state.add(path.as_bytes(), at) && first.is_none_or(|first| at < first) {
                self.changed.notify_all();
            }
        }
        Ok(())
    }

    /// Notes the files and directories of an earlier run. They are checked one life after `now`.
    pub fn walk(&self, now: Now) {
        let at = after(now.steady, self.life);
        let mut waiting = vec![Vec::new()];
        while let Some(directory) = waiting.pop() {
            let entries = match fs::read_dir(self.full(&directory)) {
                Ok(entries) => Some(entries),
                Err(error) => {
                    warn("the start skips a directory", &directory, &error);
                    None
                }
            };
            for entry in entries.into_iter().flatten() {
                if self.is_stopped() {
                    return;
                }
                let found = entry.and_then(|entry| Ok((entry.file_type()?, entry.file_name())));
                match found {
                    Ok((kind, name)) => {
                        let path = join(&directory, name.as_bytes());
                        if kind.is_dir() {
                            waiting.push(path);
                        } else if is_temporary(&[b"/", path.as_slice()].concat()) {
                            self.lock().add(&path, at);
                        }
                    }
                    Err(error) => warn("the start skips a file in", &directory, &error),
                }
            }
            if may_go(&directory) {
                let mut state = self.lock();
                state.directories.push(directory);
                state.directories_at = Some(at);
            }
        }
    }

    /// Checks all files whose time has come, and returns when to do this again.
    pub fn run(&self, now: Now) -> Option<Instant> {
        // The lock is free between two files, so that uploads go on.
        while self.check_file(now) {}
        while self.check_directory(now) {}
        self.lock().next()
    }

    /// Runs until [`Self::stop`]. Only one thread does this.
    pub(super) fn work(&self) {
        self.walk(Now::read());
        while !self.is_stopped() {
            self.run(Now::read());
            let mut state = self.lock();
            while !self.is_stopped() {
                state.wakes = state.wakes.saturating_add(1);
                let wait = match state.next() {
                    Some(at) => at.saturating_duration_since(Instant::now()),
                    None => LONGEST_WAIT,
                };
                if wait.is_zero() {
                    break;
                }
                let result = self.changed.wait_timeout(state, wait);
                state = result.unwrap_or_else(PoisonError::into_inner).0;
            }
        }
    }

    pub(super) fn stop(&self) {
        // With the lock, the thread is either waiting or sees the change before it waits.
        let _state = self.lock();
        self.stopped.store(true, Ordering::Relaxed);
        self.changed.notify_all();
    }

    /// The number of files in the queue.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().files.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How often the thread has looked at the queue.
    #[must_use]
    pub fn wakes(&self) -> u64 {
        self.lock().wakes
    }

    /// Checks one file. Returns whether there can be another one.
    fn check_file(&self, now: Now) -> bool {
        let mut state = self.lock();
        let due = state
            .checks
            .peek()
            .is_some_and(|Reverse((at, _))| *at <= now.steady);
        if !due || self.is_stopped() {
            return false;
        }
        let Some(Reverse((_, path))) = state.checks.pop() else {
            return false;
        };
        let full = self.full(&path);
        let modified = fs::metadata(&full).and_then(|metadata| metadata.modified());
        let result = match modified {
            Ok(modified) => {
                let life = self.life_of(&path);
                let wait = match now.clock.duration_since(modified) {
                    Ok(age) => life.saturating_sub(age),
                    // The clock was set back. The life begins when this is seen.
                    Err(_) => match state.files.get_mut(&path) {
                        Some(seen) if *seen != Some(modified) => {
                            *seen = Some(modified);
                            life
                        }
                        _ => Duration::ZERO,
                    },
                };
                if !wait.is_zero() {
                    let at = after(now.steady, wait);
                    state.checks.push(Reverse((at, path)));
                    return true;
                }
                fs::remove_file(&full)
            }
            Err(error) => Err(error),
        };
        state.files.remove(&path);
        let mut directory = parent(&path);
        while may_go(directory) && fs::remove_dir(self.full(directory)).is_ok() {
            directory = parent(directory);
        }
        drop(state); // the log can be slow
        if let Err(error) = result
            && error.kind() != io::ErrorKind::NotFound
        {
            warn("an old file stays", &path, &error);
        }
        true
    }

    /// Removes one directory from before the start if it is empty, the inner ones first.
    fn check_directory(&self, now: Now) -> bool {
        let mut state = self.lock();
        if state.directories_at.is_none_or(|at| at > now.steady) || self.is_stopped() {
            return false;
        }
        let Some(directory) = state.directories.pop() else {
            state.directories = Vec::new();
            state.directories_at = None;
            return false;
        };
        // This only works if it is empty.
        let _ = fs::remove_dir(self.full(&directory));
        true
    }

    fn life_of(&self, path: &[u8]) -> Duration {
        let before = path.strip_suffix(CARRY_ON);
        if before.is_some_and(|before| before.is_empty() || before.ends_with(b"/")) {
            self.life.max(CARRY_ON_LIFE)
        } else {
            self.life
        }
    }

    fn full(&self, path: &[u8]) -> PathBuf {
        full(&self.root, path)
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A clean path below the root as a path of the system.
pub(super) fn full(root: &Path, path: &[u8]) -> PathBuf {
    root.join(OsStr::from_bytes(path))
}

/// The path of a name in a directory below the root, which is empty for the root.
pub(super) fn join(directory: &[u8], name: &[u8]) -> Vec<u8> {
    if directory.is_empty() {
        name.to_vec()
    } else {
        [directory, name].join(&b'/')
    }
}

/// Whether a directory goes when it is empty: not the root, and not what belongs to uploads or to the
/// file system.
fn may_go(directory: &[u8]) -> bool {
    !directory.is_empty() && directory != UNFINISHED && directory != b"lost+found"
}

fn parent(path: &[u8]) -> &[u8] {
    let end = path.iter().rposition(|byte| *byte == b'/').unwrap_or(0);
    path.get(..end).unwrap_or_default()
}

fn after(now: Instant, wait: Duration) -> Instant {
    now.checked_add(wait.min(LONGEST_WAIT)).unwrap_or(now)
}

pub(super) fn warn(what: &str, path: &[u8], error: &io::Error) {
    let (path, kind) = (path.escape_ascii(), error.kind());
    log::write(Level::Warning, format_args!("{what} {path}: {kind}"));
}
