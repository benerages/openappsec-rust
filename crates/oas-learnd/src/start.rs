//! Builds the roles, serves until a signal and ends.

use std::ffi::OsString;
use std::future::{Future, pending, poll_fn};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::panic::{self, Location};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use oas_learnd::config::Config;
use oas_learnd::health::HealthRole;
use oas_learnd::http::{self, Role};
use oas_learnd::log::{self, Level};
use oas_learnd::settings::SettingsRole;
use oas_learnd::storage::Storage;
use oas_learnd::storage::local::Local;
use oas_learnd::storage::remote::{Attempts, Remote};
use oas_learnd::storage::routes::StorageRole;
use oas_learnd::sync::JOBS;
use oas_learnd::sync::routes::SyncRole;
use oas_learnd::tuning::routes::TuningRole;
use tokio::runtime::{Builder, Runtime};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, mpsc, watch};

const NETWORK_THREADS: usize = 2;
/// Threads for jobs and queries, besides one for each connection.
const MORE_THREADS: usize = 32;
/// How long running work can take after a signal. `docker stop` waits 10 s.
const END_TIME: Duration = Duration::from_secs(9);
/// The user of our image.
const USER: &str = "10003:10003";

/// How serving ended.
pub enum End {
    /// All work is done.
    Done,
    /// The time was over, or a second signal came.
    Left,
    Failed(io::Error),
}

/// Why the start failed.
pub enum Problem {
    /// Something that the user can set right.
    Setup(String),
    System(io::Error),
}

impl From<io::Error> for Problem {
    fn from(error: io::Error) -> Self {
        Self::System(error)
    }
}

/// Writes a line for each panic with its place, and without its message, as that can have content.
pub fn log_panics() {
    panic::set_hook(Box::new(|panic| {
        let place = panic_line(panic.location());
        log::write(Level::Error, format_args!("{place}"));
    }));
}

fn panic_line(place: Option<&Location<'_>>) -> String {
    match place {
        Some(place) => format!("panic at {}:{}", place.file(), place.line()),
        None => "panic".to_owned(),
    }
}

/// Opens a port for IPv6 and IPv4, or only for IPv4 if the system has no IPv6.
pub fn listen(port: u16) -> io::Result<TcpListener> {
    let listener = match TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)) {
        Err(error)
            if !matches!(
                error.kind(),
                io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
            ) =>
        {
            TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
        }
        result => result,
    }?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// The version, the roles and the ports.
pub fn first_line(config: &Config) -> String {
    let roles = [
        ("storage", config.storage.is_some()),
        ("sync", config.sync.is_some()),
        ("tuning", config.tuning.is_some()),
    ];
    let roles: Vec<_> = roles
        .iter()
        .filter(|(_, on)| *on)
        .map(|(name, _)| *name)
        .collect();
    let ports: Vec<_> = config.ports.iter().map(u16::to_string).collect();
    format!(
        "oas-learnd {} starts, roles: {}, ports: {}",
        env!("CARGO_PKG_VERSION"),
        roles.join(", "),
        ports.join(", ")
    )
}

/// What serving needs besides the roles.
pub struct Prepared {
    runtime: Runtime,
    signals: mpsc::Receiver<()>,
    listeners: Vec<TcpListener>,
}

/// Catches the signals and then opens the ports with `open`, so that a signal counts from here on.
pub fn prepare(
    config: &Config,
    open: impl Fn(u16) -> io::Result<TcpListener>,
) -> Result<Prepared, Problem> {
    let runtime = Builder::new_multi_thread()
        .worker_threads(NETWORK_THREADS)
        .max_blocking_threads(config.http.connections.saturating_add(MORE_THREADS))
        .enable_all()
        .build()?;
    let inside = runtime.enter();
    let signals = signals()?;
    let mut listeners = Vec::new();
    for port in &config.ports {
        let listener = open(*port).map_err(|error| {
            Problem::Setup(format!("port {port} cannot be opened: {}", error.kind()))
        })?;
        listeners.push(listener);
    }
    drop(inside);
    Ok(Prepared {
        runtime,
        signals,
        listeners,
    })
}

/// Builds the roles and serves until a signal comes.
pub fn serve(
    prepared: Prepared,
    config: Config,
    variable: &dyn Fn(&str) -> Option<OsString>,
) -> Result<End, Problem> {
    let Prepared {
        runtime,
        signals,
        listeners,
    } = prepared;
    let limits = config.http;
    let jobs = Arc::new(Semaphore::new(JOBS));
    // The listeners and the schedule of `tuning` need the runtime around them.
    let inside = runtime.enter();
    let roles = Roles::new(config, &jobs, variable).map_err(Problem::Setup)?;
    let listeners = listeners
        .into_iter()
        .map(tokio::net::TcpListener::from_std)
        .collect::<io::Result<Vec<_>>>()?;
    drop(inside);

    let (stop, stopped) = watch::channel(false);
    let list = Arc::clone(&roles.list);
    let server = and_jobs(http::serve(listeners, list, limits, stopped), jobs);
    let work = until_signal(server, signals, || {
        // An error means that the server has ended already.
        let _ = stop.send(true);
        roles.stop();
    });
    Ok(finish(runtime, work))
}

/// Runs `server` until it ends, and then waits for the running jobs. They go on after their request
/// was answered, and each has its place in `jobs` until it is done.
async fn and_jobs(
    server: impl Future<Output = io::Result<()>>,
    jobs: Arc<Semaphore>,
) -> io::Result<()> {
    server.await?;
    let all = u32::try_from(JOBS).unwrap_or(u32::MAX);
    // An error means that nobody can start a job any more.
    let _ = jobs.acquire_many(all).await;
    Ok(())
}

/// The roles in the order in which they are asked, and those that have to be stopped.
struct Roles {
    list: Arc<[Arc<dyn Role>]>,
    sync: Option<Arc<SyncRole>>,
    tuning: Option<Arc<TuningRole>>,
}

impl Roles {
    fn new(
        config: Config,
        jobs: &Arc<Semaphore>,
        variable: &dyn Fn(&str) -> Option<OsString>,
    ) -> Result<Self, String> {
        let legacy = config.legacy;
        // One for all roles.
        let mut local = None;
        let storage = match config.storage {
            None => None,
            Some(storage) => {
                let files = Local::new(&storage.root, storage.life).map_err(|error| {
                    let root = storage.root.display();
                    let kind = error.kind();
                    format!(
                        "the directory {root} cannot be used: {kind}. This can help: chown -R {USER} {root}"
                    )
                })?;
                let files = Arc::new(files);
                local = Some(Arc::clone(&files));
                Some(Arc::new(StorageRole::new(files, storage.settings)))
            }
        };
        let files = |remote: Option<String>, attempts| -> Result<Arc<dyn Storage>, String> {
            match (&local, remote) {
                (Some(local), _) => Ok(Arc::clone(local) as Arc<dyn Storage>),
                (None, Some(base)) => match Remote::new(&base, attempts) {
                    Ok(remote) => Ok(Arc::new(remote)),
                    Err(_) => Err(
                        "SHARED_STORAGE_HOST or RP_BASEURL: a host or an address with http is expected"
                            .to_owned(),
                    ),
                },
                // `Config::read` does not give this.
                (None, None) => Err("a role has no storage".to_owned()),
            }
        };
        let sync = match config.sync {
            None => None,
            Some(sync) => Some(Arc::new(SyncRole::new(
                files(sync.remote, Attempts::Three)?,
                sync.settings,
                sync.time,
                legacy,
                Arc::clone(jobs),
            ))),
        };
        let tuning = match config.tuning {
            None => None,
            Some(tuning) => Some(Arc::new(TuningRole::new(
                files(tuning.remote, Attempts::One)?,
                tuning.settings,
                legacy,
                Arc::clone(jobs),
            ))),
        };

        // The first role with a route answers. `tuning` has exact paths below `/api`, and `storage`
        // has all others there, except for `POST`, so `tuning` goes before `storage` and `sync` can
        // go after it. The words for a missing tenant below `/api` are those of `storage`, which is
        // the other reason why it goes before `sync`.
        let mut list: Vec<Arc<dyn Role>> = vec![Arc::new(HealthRole::new())];
        if let Some(tuning) = &tuning {
            list.push(Arc::clone(tuning) as Arc<dyn Role>);
        }
        if let Some(storage) = storage {
            list.push(storage);
        }
        if let Some(sync) = &sync {
            list.push(Arc::clone(sync) as Arc<dyn Role>);
        }
        if legacy && (sync.is_some() || tuning.is_some()) {
            let settings = SettingsRole::new(variable, sync.is_some(), tuning.is_some());
            list.push(Arc::new(settings));
        }
        Ok(Self {
            list: list.into(),
            sync,
            tuning,
        })
    }

    fn stop(&self) {
        if let Some(sync) = &self.sync {
            sync.stop();
        }
        if let Some(tuning) = &self.tuning {
            tuning.stop();
        }
    }
}

/// Gives `()` for each `SIGTERM` and `SIGINT` from now on. Needs a runtime.
fn signals() -> io::Result<mpsc::Receiver<()>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let (sender, receiver) = mpsc::channel(2);
    tokio::spawn(async move {
        while !sender.is_closed() {
            poll_fn(|context| {
                if terminate.poll_recv(context).is_ready()
                    || interrupt.poll_recv(context).is_ready()
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            // If it is full, two signals wait already, and more of them change nothing.
            let _ = sender.try_send(());
        }
    });
    Ok(receiver)
}

/// Runs `server` until a signal comes. Then calls `stop` and gives the server [`END_TIME`] to finish.
/// A second signal ends this time at once.
async fn until_signal(
    server: impl Future<Output = io::Result<()>>,
    mut signals: mpsc::Receiver<()>,
    stop: impl FnOnce(),
) -> End {
    let mut server = pin!(server);
    match server_or(server.as_mut(), next(&mut signals)).await {
        Some(Ok(())) => {
            return End::Failed(io::Error::other("the server ended without a signal"));
        }
        Some(Err(error)) => return End::Failed(error),
        None => stop(),
    }
    let over = async {
        let _ = tokio::time::timeout(END_TIME, next(&mut signals)).await;
    };
    match server_or(server.as_mut(), over).await {
        Some(Ok(())) => End::Done,
        Some(Err(error)) => End::Failed(error),
        None => End::Left,
    }
}

async fn next(signals: &mut mpsc::Receiver<()>) {
    if signals.recv().await.is_none() {
        // Nobody can send a signal any more.
        pending::<()>().await;
    }
}

/// The result of the server, or `None` if `other` is ready first.
async fn server_or<S: Future>(
    mut server: Pin<&mut S>,
    other: impl Future<Output = ()>,
) -> Option<S::Output> {
    let mut other = pin!(other);
    poll_fn(|context| {
        if let Poll::Ready(result) = server.as_mut().poll(context) {
            return Poll::Ready(Some(result));
        }
        other.as_mut().poll(context).map(|()| None)
    })
    .await
}

/// Waits for `work`, but not for the threads that still run after it. Dropping a runtime would wait
/// for them without an end.
fn finish(runtime: Runtime, work: impl Future<Output = End>) -> End {
    let end = runtime.block_on(work);
    runtime.shutdown_background();
    end
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use std::cell::Cell;
    use std::sync::{Mutex, mpsc as threads};
    use std::thread;

    use tokio::time::{Instant, sleep};

    use super::*;

    fn seconds(count: u64) -> Duration {
        Duration::from_secs(count)
    }

    fn paused() -> Runtime {
        Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    }

    /// Signals at these times after the start.
    fn signals_at(times: &'static [u64]) -> mpsc::Receiver<()> {
        let (sender, receiver) = mpsc::channel(2);
        tokio::spawn(async move {
            let begin = Instant::now();
            for time in times {
                tokio::time::sleep_until(begin + seconds(*time)).await;
                sender.send(()).await.unwrap();
            }
            pending::<()>().await;
        });
        receiver
    }

    /// How a server ends that needs some time after the signal, and when, for signals at `times`.
    fn end_of(work: Option<Duration>, times: &'static [u64]) -> (End, Duration) {
        let time = Cell::new(Duration::ZERO);
        let end = finish(paused(), async {
            let begin = Instant::now();
            let (stop, mut stopped) = watch::channel(false);
            let server = async {
                stopped.wait_for(|stopped| *stopped).await.unwrap();
                match work {
                    Some(work) => sleep(work).await,
                    None => pending().await,
                }
                Ok(())
            };
            let end = until_signal(server, signals_at(times), || {
                stop.send(true).unwrap();
            })
            .await;
            time.set(begin.elapsed());
            end
        });
        (end, time.get())
    }

    /// The timer of tokio counts in milliseconds and can be one of them late.
    fn about(time: Duration, expected: Duration) -> bool {
        time >= expected && time <= expected + Duration::from_millis(5)
    }

    #[test]
    fn sigterm_finishes_running_work_within_ten_seconds() {
        let (end, time) = end_of(Some(seconds(3)), &[100]);
        assert!(matches!(end, End::Done));
        assert!(about(time, seconds(103)), "{time:?}");

        let (end, time) = end_of(None, &[100]);
        assert!(matches!(end, End::Left));
        assert!(about(time, seconds(109)), "{time:?}");

        let (end, time) = end_of(None, &[100, 102]);
        assert!(matches!(end, End::Left));
        assert!(about(time, seconds(102)), "{time:?}");
    }

    #[test]
    fn a_job_can_end_after_the_server() {
        let end_with = |job: Duration| {
            let time = Cell::new(Duration::ZERO);
            let end = finish(paused(), async {
                let begin = Instant::now();
                let jobs = Arc::new(Semaphore::new(JOBS));
                let place = Arc::clone(&jobs).acquire_owned().await.unwrap();
                tokio::spawn(async move {
                    sleep(job).await;
                    drop(place);
                });
                let (stop, mut stopped) = watch::channel(false);
                let server = async move {
                    stopped.wait_for(|stopped| *stopped).await.unwrap();
                    Ok(())
                };
                let end = until_signal(and_jobs(server, jobs), signals_at(&[100]), || {
                    stop.send(true).unwrap();
                })
                .await;
                time.set(begin.elapsed());
                end
            });
            (end, time.get())
        };
        let (end, time) = end_with(seconds(104));
        assert!(matches!(end, End::Done));
        assert!(about(time, seconds(104)), "{time:?}");

        let (end, time) = end_with(seconds(200));
        assert!(matches!(end, End::Left));
        assert!(about(time, seconds(109)), "{time:?}");
    }

    #[test]
    fn work_that_hangs_does_not_hold_the_process() {
        let (release, hang) = threads::channel::<()>();
        let (done, ended) = threads::channel();
        thread::spawn(move || {
            let end = finish(paused(), async {
                let work = tokio::task::spawn_blocking(move || hang.recv());
                // The clock does not go on by itself while a thread for work is busy.
                tokio::spawn(async {
                    for _ in 0..20 {
                        tokio::time::advance(seconds(1)).await;
                        tokio::task::yield_now().await;
                    }
                });
                let server = async {
                    let _ = work.await;
                    Ok(())
                };
                until_signal(server, signals_at(&[1]), || {}).await
            });
            done.send(matches!(end, End::Left)).unwrap();
        });
        // Far above what it needs. Without an end there would be no answer at all.
        assert_eq!(ended.recv_timeout(seconds(60)), Ok(true));
        drop(release);
    }

    #[test]
    fn an_error_of_the_server_ends_the_process() {
        let failed = |result: io::Result<()>, times| {
            let stops = Cell::new(0);
            let end = finish(paused(), async {
                let server = async {
                    sleep(seconds(5)).await;
                    result
                };
                until_signal(server, signals_at(times), || stops.set(1)).await
            });
            assert!(matches!(end, End::Failed(_)));
            stops.get()
        };
        let error = || io::Error::from(io::ErrorKind::ConnectionAborted);
        assert_eq!(failed(Err(error()), &[]), 0);
        assert_eq!(failed(Err(error()), &[1]), 1);
        assert_eq!(failed(Ok(()), &[]), 0);
    }

    /// Every handler of the process gets a signal, so only one test at a time sends some.
    static SIGNALS: Mutex<()> = Mutex::new(());

    #[test]
    fn both_signals_arrive() {
        let _alone = SIGNALS.lock().unwrap();
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let mut signals = signals().unwrap();
            for name in ["-TERM", "-INT"] {
                let status = std::process::Command::new("sh")
                    .args(["-c", r#"kill "$0" "$PPID""#, name])
                    .status()
                    .unwrap();
                assert!(status.success());
                signals.recv().await.unwrap();
            }
        });
    }

    #[test]
    fn a_signal_while_the_ports_open_counts() {
        let _alone = SIGNALS.lock().unwrap();
        let ports = |name: &str| (name == "SERVER_PORT").then(|| "81".into());
        let config = Config::read(&ports).ok().unwrap();
        let open = |port| {
            assert!([81, 8080].contains(&port));
            // without a handler, this ends the process of the tests
            let status = std::process::Command::new("sh")
                .args(["-c", r#"kill -TERM "$PPID""#])
                .status()?;
            assert!(status.success());
            listen(0)
        };
        let mut prepared = prepare(&config, open).ok().unwrap();
        assert_eq!(prepared.listeners.len(), 2);
        // Far above what it needs. If another test has caught signals before, a signal is only lost.
        let signal = async { tokio::time::timeout(seconds(60), prepared.signals.recv()).await };
        assert_eq!(prepared.runtime.block_on(signal), Ok(Some(())));
    }

    #[test]
    fn a_port_takes_ipv4() {
        let port = listen(0).unwrap();
        let number = port.local_addr().unwrap().port();
        std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, number)).unwrap();
        let again = listen(number).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn the_line_of_a_panic_has_only_its_place() {
        let line = panic_line(Some(Location::caller()));
        assert!(line.starts_with("panic at "));
        assert!(line.contains("start.rs:"));
    }
}
