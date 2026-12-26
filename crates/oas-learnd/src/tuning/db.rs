//! Connections to the database.
//!
//! A [`Database`] keeps at most [`CONNECTIONS`] connections for the work of its calls. One that nobody used
//! for [`UNUSED`] is closed. A connection is only used again if its work is done: if a call is dropped before
//! its end, or takes too long, its query is cancelled in the server and the connection is closed.
//!
//! The text of an error of the server can have a value of a row. So [`DbError`] and the log have only its
//! code.

use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_postgres::config::SslMode;
use tokio_postgres::error::{Severity, SqlState};
use tokio_postgres::{Client, Config, NoTls, Statement};

use super::DatabaseSettings;
use crate::log::{self, Level};

const CONNECTIONS: usize = 10;

/// How long a connection stays open without use.
const UNUSED: Duration = Duration::from_secs(5 * 60);

/// The largest time to open a connection, and to end one that still works.
const OPEN_TIME: Duration = Duration::from_secs(10);

/// The time between two attempts to cancel a query.
const CANCEL_TIME: Duration = Duration::from_millis(500);

/// The values of the session that the driver of the service in Go sets. The time zone is the one of the
/// server.
const SESSION: &str = "-c datestyle=ISO,MDY -c extra_float_digits=2";

/// Exactly the limit is still allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryLimits {
    /// Rows of one query.
    pub rows: u32,
    /// Numbers of logs in all findings of one call.
    pub log_numbers: u64,
}

impl QueryLimits {
    pub const DEFAULT: Self = Self {
        rows: 100_000,
        log_numbers: 5_000_000,
    };
}

/// Why the database did not do what it was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbError {
    /// There is no connection.
    Connect,
    /// The table does not exist.
    NoTable,
    /// The server gave an error. This is its SQLSTATE, five characters.
    Refused(String),
    /// The connection ended.
    Lost,
    /// It took longer than the settings allow.
    Time,
    /// More than [`QueryLimits`] allow.
    Limit,
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect => "there is no connection to the database",
            Self::NoTable => "the table does not exist",
            Self::Refused(code) => return write!(f, "the database gave the error {code}"),
            Self::Lost => "the connection to the database ended",
            Self::Time => "it took too long",
            Self::Limit => "the result is over the limit",
        })
    }
}

impl std::error::Error for DbError {}

/// An error during the work of a connection.
pub(super) struct Failure {
    pub error: DbError,
    /// If the connection cannot be used again.
    lost: bool,
}

impl From<DbError> for Failure {
    fn from(error: DbError) -> Self {
        Self { error, lost: false }
    }
}

impl From<tokio_postgres::Error> for Failure {
    fn from(error: tokio_postgres::Error) -> Self {
        let lost = Self {
            error: DbError::Lost,
            lost: true,
        };
        match error.as_db_error() {
            None => lost,
            Some(error) => match error.parsed_severity() {
                Some(Severity::Fatal | Severity::Panic) => lost,
                _ => refused(error.code()).into(),
            },
        }
    }
}

fn refused(code: &SqlState) -> DbError {
    if *code == SqlState::UNDEFINED_TABLE {
        DbError::NoTable
    } else {
        DbError::Refused(code.code().to_owned())
    }
}

/// The table with the events, and the questions about it.
///
/// Its calls are for the runtime of the network. They do not block.
pub struct Database {
    settings: DatabaseSettings,
    pub(super) limits: QueryLimits,
    pool: Arc<Pool>,
    /// For the connection that creates the database.
    creating: Arc<Semaphore>,
}

struct Pool {
    /// For the connections that work. A new one is only opened if none is unused, so there are never more
    /// than [`CONNECTIONS`].
    places: Arc<Semaphore>,
    unused: Mutex<Unused>,
}

#[derive(Default)]
struct Unused {
    /// The one that was used last is at the end.
    connections: Vec<Connection>,
    /// If a task waits to close them.
    watched: bool,
}

/// An open connection. It ends when `client` goes.
pub(super) struct Connection {
    pub client: Client,
    /// The statement that stores a row, once it was used.
    pub insert: Option<Statement>,
    task: JoinHandle<()>,
    used: Instant,
}

/// A connection for the work of a call. If it goes before [`Lease::end`], its work is cancelled.
pub(super) struct Lease {
    /// It is there until the end.
    connection: Option<Connection>,
    /// It is `None` for a connection that is used once.
    pool: Option<Arc<Pool>>,
    place: Option<OwnedSemaphorePermit>,
    runtime: Handle,
}

impl Database {
    /// Opens no connection. The first call does it.
    #[must_use]
    pub fn new(settings: DatabaseSettings, limits: QueryLimits) -> Self {
        Self {
            settings,
            limits,
            pool: Arc::new(Pool {
                places: Arc::new(Semaphore::new(CONNECTIONS)),
                unused: Mutex::default(),
            }),
            creating: Arc::new(Semaphore::new(1)),
        }
    }

    /// Waits for `work` as long as a query may take, and writes what others should know to the log.
    pub(super) async fn within_time<T>(
        &self,
        name: &str,
        work: impl Future<Output = Result<T, DbError>>,
    ) -> Result<T, DbError> {
        let begin = Instant::now();
        let result = timeout(self.settings.query_time, work).await;
        let result = result.unwrap_or(Err(DbError::Time));
        let time = begin.elapsed();
        if time > self.settings.warning_time {
            let milliseconds = time.as_millis();
            log::write(
                Level::Warning,
                format_args!("database, {name}: it took {milliseconds} ms"),
            );
        }
        if let Err(error) = &result {
            log::write(Level::Warning, format_args!("database, {name}: {error}"));
        }
        result
    }

    /// A connection for one work. It waits until one of the places is free.
    pub(super) async fn lease(&self) -> Result<Lease, DbError> {
        let place = Arc::clone(&self.pool.places).acquire_owned().await;
        // The places are never closed.
        let place = place.map_err(|_| DbError::Connect)?;
        let connection = match self.pool.take() {
            Some(connection) => connection,
            None => self.open(Some(super::schema::DATABASE)).await?,
        };
        Ok(Lease {
            connection: Some(connection),
            pool: Some(Arc::clone(&self.pool)),
            place: Some(place),
            runtime: Handle::current(),
        })
    }

    /// One more connection that names no database, so it is the one with the name of the user.
    pub(super) async fn lease_without_database(&self) -> Result<Lease, DbError> {
        let place = Arc::clone(&self.creating).acquire_owned().await;
        let place = place.map_err(|_| DbError::Connect)?;
        Ok(Lease {
            connection: Some(self.open(None).await?),
            pool: None,
            place: Some(place),
            runtime: Handle::current(),
        })
    }

    async fn open(&self, database: Option<&str>) -> Result<Connection, DbError> {
        let settings = &self.settings;
        let mut config = Config::new();
        config
            .host(&settings.host)
            .port(settings.port)
            .user(&settings.user)
            .password(&settings.password)
            .ssl_mode(SslMode::Disable)
            .options(SESSION);
        if let Some(database) = database {
            config.dbname(database);
        }
        let opened = timeout(OPEN_TIME, config.connect(NoTls)).await;
        let opened = opened.map_err(|_| DbError::Connect)?;
        let (client, connection) = opened.map_err(|error| {
            let code = error
                .as_db_error()
                .map(tokio_postgres::error::DbError::code);
            code.map_or(DbError::Connect, refused)
        })?;
        Ok(Connection {
            client,
            insert: None,
            task: tokio::spawn(async move {
                // The call that uses the connection gets the error too.
                let _ = connection.await;
            }),
            used: Instant::now(),
        })
    }
}

impl Pool {
    fn unused(&self) -> MutexGuard<'_, Unused> {
        self.unused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The connection that was used last, if it is still open.
    fn take(&self) -> Option<Connection> {
        let mut unused = self.unused();
        loop {
            let connection = unused.connections.pop()?;
            if !connection.client.is_closed() {
                return Some(connection);
            }
        }
    }

    fn give_back(self: &Arc<Self>, mut connection: Connection) {
        connection.used = Instant::now();
        let mut unused = self.unused();
        unused.connections.push(connection);
        if !unused.watched {
            unused.watched = true;
            tokio::spawn(close_unused(Arc::downgrade(self)));
        }
    }
}

/// Closes connections that nobody used for a time, until there are none.
async fn close_unused(pool: Weak<Pool>) {
    loop {
        let next = {
            let Some(pool) = pool.upgrade() else { return };
            let mut unused = pool.unused();
            let now = Instant::now();
            unused.connections.retain(|connection| {
                let time = now.saturating_duration_since(connection.used);
                time < UNUSED && !connection.client.is_closed()
            });
            let first = unused.connections.iter().map(|one| one.used).min();
            let next = first.and_then(|used| used.checked_add(UNUSED));
            if next.is_none() {
                unused.watched = false;
            }
            next
        };
        let Some(next) = next else { return };
        sleep_until(next).await;
    }
}

impl Lease {
    pub(super) fn connection(&mut self) -> Result<&mut Connection, Failure> {
        // It only goes at the end.
        self.connection.as_mut().ok_or(DbError::Lost.into())
    }

    /// The work is done, so the connection is free for others.
    pub(super) fn end<T>(mut self, result: Result<T, Failure>) -> Result<T, DbError> {
        let lost = result.as_ref().is_err_and(|failure| failure.lost);
        if let Some(connection) = self.connection.take()
            && let Some(pool) = &self.pool
            && !lost
            && !connection.client.is_closed()
        {
            pool.give_back(connection);
        }
        result.map_err(|failure| failure.error)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            self.runtime.spawn(stop(connection, self.place.take()));
        }
    }
}

/// Cancels what the server still does for a connection and closes it. Until then, its place is not free.
async fn stop(connection: Connection, place: Option<OwnedSemaphorePermit>) {
    let Connection {
        client, mut task, ..
    } = connection;
    let cancel = client.cancel_token();
    drop(client);
    // The task ends after the answers to all that was sent. A query can begin after it was cancelled.
    let stopped = timeout(OPEN_TIME, async {
        loop {
            let _ = timeout(OPEN_TIME, cancel.cancel_query(NoTls)).await;
            if timeout(CANCEL_TIME, &mut task).await.is_ok() {
                return;
            }
        }
    });
    if stopped.await.is_err() {
        task.abort();
    }
    drop(place);
}

/// A call to the database that can be waited for together with others.
pub(super) type Call<'a, T> = Pin<Box<dyn Future<Output = Result<T, DbError>> + Send + 'a>>;

/// Waits for all calls at the same time. The first error ends the others.
pub(super) async fn all<T>(calls: Vec<Call<'_, T>>) -> Result<Vec<T>, DbError> {
    let mut results: Vec<Option<T>> = calls.iter().map(|_| None).collect();
    let mut calls: Vec<_> = calls.into_iter().map(Some).collect();
    std::future::poll_fn(|context| {
        let mut open = false;
        for (call, result) in calls.iter_mut().zip(&mut results) {
            let Some(waiting) = call else { continue };
            match waiting.as_mut().poll(context) {
                std::task::Poll::Pending => open = true,
                std::task::Poll::Ready(Err(error)) => return std::task::Poll::Ready(Err(error)),
                std::task::Poll::Ready(Ok(value)) => {
                    *result = Some(value);
                    *call = None;
                }
            }
        }
        if open {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(Ok(()))
        }
    })
    .await?;
    Ok(results.into_iter().flatten().collect())
}
