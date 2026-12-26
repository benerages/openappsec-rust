//! A small server and client for HTTP/1.1.
//!
//! The target of a request stays as its bytes came, because the agents do not encode paths.
//!
//! [`serve`] takes the connections of the ports, and a [`Server`] answers the requests of each of
//! them, one after the other. `read` knows the form of heads and bodies, `write` that of answers.
//! [`Role::answer`] runs on a thread for blocking work. It gets the body in parts through a channel
//! with one place, so the threads of the network never wait for a role.

pub mod client;
pub mod read;
pub mod write;

use std::any::Any;
use std::collections::BTreeMap;
use std::fs::File;
use std::future::{Future, pending, poll_fn};
use std::io::{self, ErrorKind, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use rustix::io::Errno;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::{Instant, sleep, timeout};

use self::read::{
    Body, BodyReader, Buffer, Decoded, End, Head, Length, PART, Part, Refused, Shared,
};
use self::write::Connection;
use crate::log::{self, Level};

pub struct Request<'a> {
    pub method: Method,
    /// The path and the query as they were sent. For a target such as `http://example.com/a?b` this is
    /// what follows the host, and `/` if nothing follows it.
    pub target: &'a [u8],
    pub headers: Headers<'a>,
    /// The first of `X-Trace-Id`, `X-Correlation-Id` and `X-Request-Id` that is not empty.
    pub trace: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Put,
    Post,
    Other,
}

#[derive(Clone, Copy)]
pub struct Headers<'a>(pub &'a [httparse::Header<'a>]);

impl<'a> Headers<'a> {
    /// The first header with this name in any case.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a [u8]> {
        self.0
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    }
}

pub struct Reply {
    pub status: u16,
    pub content_type: ContentType,
    pub body: ReplyBody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    /// The answer has no such header.
    None,
    /// `application/json; charset=UTF-8`, also for files, lists and empty answers.
    Json,
    /// `text/plain; charset=utf-8`
    Text,
    /// `text/csv`
    Csv,
}

/// Every answer has `Content-Length`, also an empty one.
pub enum ReplyBody {
    Empty,
    Bytes(Vec<u8>),
    File { file: File, length: u64 },
}

/// A way that a role knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub name: &'static str,
    /// The largest body in bytes.
    pub limit: u64,
    /// How long the answer can take.
    pub time: Duration,
}

pub trait Role: Send + Sync {
    /// `None` if the request is not for this role.
    fn route(&self, request: &Request<'_>) -> Option<Route>;

    /// Asked when no role has a route for the request. A role has one here for a path that it knows
    /// with another method, and for a path below which it checks a header first. The answer is then
    /// 405 or that of the header. Without such a route the answer is 404.
    fn rest(&self, _request: &Request<'_>) -> Option<Route> {
        None
    }

    /// Blocks until the work is done. A `body` over the limit of the route ends with an error.
    fn answer(&self, route: Route, request: &Request<'_>, body: &mut dyn Read) -> Reply;

    /// The answer when the time of the route is over. This runs on a thread of the network, so it
    /// does not block. From then on, reading the body in `answer` ends with an error.
    fn late(&self, route: Route, request: &Request<'_>) -> Reply;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpLimits {
    pub head_bytes: usize,
    pub headers: usize,
    pub connections: usize,
    /// How long a head can take.
    pub head_time: Duration,
    /// How long a connection can wait for the next request.
    pub idle_time: Duration,
}

impl HttpLimits {
    pub const DEFAULT: Self = Self {
        head_bytes: 64 << 10,
        headers: 64,
        connections: 256,
        head_time: Duration::from_secs(10),
        idle_time: Duration::from_secs(60),
    };
}

/// How much of a body is read and dropped after the answer to a `GET`, and to any other request.
const REST_OF_GET: u64 = 1 << 20;
const REST: u64 = 8 << 20;
/// How long, and for how many bytes, a connection waits for its other side at the end. If it was closed
/// with bytes that nobody has read, the other side could lose the answer.
const LAST_TIME: Duration = Duration::from_millis(500);
const LAST_BYTES: usize = 256 << 10;
/// The pause after an error of `accept`.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// Serves until `stop` gets `true`, and then finishes the requests that are running. The first role
/// that has a route for a request answers it. If none has one, the first with a [`Role::rest`] does.
///
/// # Errors
///
/// The error of a listener.
pub async fn serve(
    listeners: Vec<TcpListener>,
    roles: Arc<[Arc<dyn Role>]>,
    limits: HttpLimits,
    stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let server = Arc::new(Server::new(roles, limits, stop));
    // Each connection has a sender, so `ended` has its end when all of them are gone.
    let (running, mut ended) = mpsc::channel::<()>(1);
    let mut ports: Vec<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>> = Vec::new();
    for listener in listeners {
        let listener = registered(listener.into_std()?)?;
        let port = Arc::clone(&server).take_all(listener, running.clone());
        ports.push(Box::pin(port));
    }
    drop(running);
    poll_fn(|context| {
        let mut failed = None;
        ports.retain_mut(|port| match port.as_mut().poll(context) {
            Poll::Pending => true,
            Poll::Ready(result) => {
                failed = failed.take().or(result.err());
                false
            }
        });
        match failed {
            Some(error) => Poll::Ready(Err(error)),
            None if ports.is_empty() => Poll::Ready(Ok(())),
            None => Poll::Pending,
        }
    })
    .await?;
    let _ = ended.recv().await;
    Ok(())
}

/// Answers the requests of connections.
pub struct Server {
    roles: Arc<[Arc<dyn Role>]>,
    limits: HttpLimits,
    stop: watch::Receiver<bool>,
    places: Arc<Semaphore>,
    idle: Mutex<Idle>,
    panics: AtomicU64,
}

/// The connections that wait for a request, also for their first one, and who wants their places.
#[derive(Default)]
struct Idle {
    /// The one that waits longest is the first.
    waiting: BTreeMap<u64, Arc<Notify>>,
    next: u64,
    /// New connections without a place.
    wanted: usize,
    /// Connections that were told to close, and still have their place.
    closing: usize,
}

impl Idle {
    /// Tells the connection that waits longest to close, if one more place is wanted.
    fn close_longest(&mut self) {
        if self.wanted > self.closing
            && let Some((_, longest)) = self.waiting.pop_first()
        {
            self.closing = self.closing.saturating_add(1);
            longest.notify_one();
        }
    }
}

/// A place among the open connections. The thread of a role keeps it until the role is done, so there
/// are never more threads than places.
type Place = Arc<Option<OwnedSemaphorePermit>>;

/// One of two futures that was ready. If both are, it is the first one.
enum Either<A, B> {
    First(A),
    Second(B),
}

async fn either<A, B>(
    first: impl Future<Output = A>,
    second: impl Future<Output = B>,
) -> Either<A, B> {
    let (mut first, mut second) = (pin!(first), pin!(second));
    poll_fn(|context| {
        if let Poll::Ready(result) = first.as_mut().poll(context) {
            return Poll::Ready(Either::First(result));
        }
        second.as_mut().poll(context).map(Either::Second)
    })
    .await
}

/// Lets the runtime tell when a connection waits. A [`TcpListener`] can only tell this by accepting it.
#[allow(deprecated)] // The new form needs unsafe code. A listener of `std` keeps its descriptor.
fn registered(listener: std::net::TcpListener) -> io::Result<AsyncFd<std::net::TcpListener>> {
    AsyncFd::with_interest(listener, Interest::READABLE)
}

/// Ready when the server ends.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    if stop.wait_for(|stop| *stop).await.is_err() {
        // Nobody can stop it any more.
        pending::<()>().await;
    }
}

/// Whether an error of `accept` says that the listener itself cannot be used any more. All others
/// concern one connection or pass.
fn is_final(error: &io::Error) -> bool {
    matches!(
        Errno::from_io_error(error),
        Some(Errno::BADF | Errno::INVAL | Errno::NOTSOCK)
    )
}

/// How an answer is made.
enum Outcome {
    /// The answer of a role, or of the frame in its place.
    Reply(Reply),
    /// The answer, after which the connection is closed.
    Last(Reply),
    /// The body has ended too early. Nobody waits for an answer.
    Gone,
}

fn empty(status: u16) -> Reply {
    Reply {
        status,
        content_type: ContentType::None,
        body: ReplyBody::Empty,
    }
}

fn text(status: u16, body: &str) -> Reply {
    Reply {
        status,
        content_type: ContentType::Text,
        body: ReplyBody::Bytes(body.as_bytes().to_vec()),
    }
}

/// `100 Continue`, if the client waits for it.
struct Continue {
    left: &'static [u8],
    started: bool,
}

/// The receiving side of one request.
struct Incoming<'a> {
    buffer: &'a mut Buffer,
    body: Body,
    proceed: Continue,
    /// How many bytes were decoded for the role.
    given: u64,
}

impl Incoming<'_> {
    /// Gives the body to a role as soon as it reads. Does not end.
    async fn give(
        &mut self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        limit: u64,
        shared: &Shared,
        parts: mpsc::Sender<Part>,
    ) {
        shared.started.notified().await;
        let end = self.give_parts(stream, limit, &parts).await;
        // An error means that the role reads no more.
        let _ = parts.send(Part::End(end)).await;
        pending::<()>().await;
    }

    async fn give_parts(
        &mut self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        limit: u64,
        parts: &mpsc::Sender<Part>,
    ) -> End {
        let cut = |_| ErrorKind::UnexpectedEof;
        while !self.proceed.left.is_empty() {
            self.proceed.started = true;
            let count = stream.write(self.proceed.left).await.map_err(cut)?;
            if count == 0 {
                return Err(ErrorKind::UnexpectedEof);
            }
            self.proceed.left = self.proceed.left.get(count..).unwrap_or_default();
        }
        stream.flush().await.map_err(cut)?;
        loop {
            // The next part is only read when the one before is with the role.
            let Ok(place) = parts.reserve().await else {
                return Ok(());
            };
            let mut part = Vec::new();
            let left = limit.saturating_sub(self.given);
            let room = usize::try_from(left).unwrap_or(usize::MAX).min(PART);
            loop {
                let (used, decoded) = self.body.decode(self.buffer.rest(), room, &mut part);
                self.buffer.consume(used);
                if !part.is_empty() {
                    break;
                }
                match decoded {
                    Decoded::End => return Ok(()),
                    Decoded::Broken => return Err(ErrorKind::InvalidData),
                    Decoded::Full => return Err(ErrorKind::FileTooLarge),
                    Decoded::More => {}
                }
                if stream
                    .read_buf(self.buffer.space(PART))
                    .await
                    .map_err(cut)?
                    == 0
                {
                    return Err(ErrorKind::UnexpectedEof);
                }
            }
            self.given = self.given.saturating_add(part.len() as u64);
            place.send(Part::Data(part));
        }
    }

    /// Reads the rest of the body and drops it. Tells whether the connection can be used again.
    async fn drop_rest(&mut self, stream: &mut (impl AsyncRead + Unpin), limit: u64) -> bool {
        let mut left = limit;
        let mut part = Vec::new();
        loop {
            let room = usize::try_from(left).unwrap_or(usize::MAX).min(PART);
            let (used, decoded) = self.body.decode(self.buffer.rest(), room, &mut part);
            self.buffer.consume(used);
            left = left.saturating_sub(part.len() as u64);
            part.clear();
            match decoded {
                Decoded::End => return true,
                Decoded::Broken => return false,
                Decoded::Full if left == 0 => return false,
                Decoded::Full => {}
                Decoded::More => {
                    let space = self.buffer.space(PART);
                    if !matches!(stream.read_buf(space).await, Ok(1..)) {
                        return false;
                    }
                }
            }
        }
    }
}

impl Server {
    #[must_use]
    pub fn new(
        roles: Arc<[Arc<dyn Role>]>,
        limits: HttpLimits,
        stop: watch::Receiver<bool>,
    ) -> Self {
        Self {
            roles,
            limits,
            stop,
            places: Arc::new(Semaphore::new(limits.connections)),
            idle: Mutex::default(),
            panics: AtomicU64::new(0),
        }
    }

    /// How many panics of roles were caught.
    #[must_use]
    pub fn panics(&self) -> u64 {
        self.panics.load(Ordering::Relaxed)
    }

    fn idle(&self) -> MutexGuard<'_, Idle> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the connections of one port until the server ends.
    async fn take_all(
        self: Arc<Self>,
        mut listener: AsyncFd<std::net::TcpListener>,
        running: mpsc::Sender<()>,
    ) -> io::Result<()> {
        let mut stop = self.stop.clone();
        loop {
            let work = async {
                // Without this, a connection would be accepted for which there is no place.
                drop(listener.readable().await?);
                Ok::<_, io::Error>(self.place().await)
            };
            let place = match either(stopped(&mut stop), work).await {
                Either::First(()) => return Ok(()),
                Either::Second(place) => place?,
            };
            match listener.get_ref().accept() {
                Ok((stream, _)) => {
                    let server = Arc::clone(&self);
                    let running = running.clone();
                    tokio::spawn(async move {
                        if let Ok((stream, silent)) = prepared(stream) {
                            server.answer_all(stream, place, silent).await;
                        }
                        drop(running);
                    });
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) if is_final(&error) => return Err(error),
                Err(error) => {
                    drop(place);
                    let kind = error.kind();
                    log::write(
                        Level::Warning,
                        format_args!("a connection was not accepted: {kind}"),
                    );
                    sleep(ACCEPT_PAUSE).await;
                }
            }
            // A new registration tells whether another connection waits now. The old one would only
            // tell that one has waited before.
            listener = registered(listener.into_inner())?;
        }
    }

    /// Waits for a place. If all are taken, a connection that waits for a request is closed.
    async fn place(&self) -> Option<OwnedSemaphorePermit> {
        if let Ok(place) = Arc::clone(&self.places).try_acquire_owned() {
            return Some(place);
        }
        /// Takes the wish back, also if the server ends before.
        struct Wish<'a>(&'a Server);
        impl Drop for Wish<'_> {
            fn drop(&mut self) {
                let mut idle = self.0.idle();
                idle.wanted = idle.wanted.saturating_sub(1);
            }
        }
        {
            let mut idle = self.idle();
            idle.wanted = idle.wanted.saturating_add(1);
            idle.close_longest();
        }
        let _wish = Wish(self);
        // The semaphore is never closed.
        Arc::clone(&self.places).acquire_owned().await.ok()
    }

    /// Answers the requests of one connection until it ends.
    pub async fn connection(&self, stream: impl AsyncRead + AsyncWrite + Unpin) {
        self.answer_all(stream, None, true).await;
    }

    /// A new connection that is not `silent` has sent something already.
    async fn answer_all(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        place: Option<OwnedSemaphorePermit>,
        silent: bool,
    ) {
        let place = Arc::new(place);
        let mut stop = self.stop.clone();
        let mut buffer = Buffer::default();
        // The first head has its time from here on, and any other one from its first byte.
        let accepted = Instant::now();
        let mut first = true;
        loop {
            if buffer.rest().is_empty() && (silent || !first) {
                buffer.shrink();
                let time = if first {
                    self.limits.head_time
                } else {
                    self.limits.idle_time
                };
                let next = self.next_begins(&mut stream, &mut buffer, &mut stop, time);
                match next.await {
                    Next::Begins => {}
                    Next::Ends => return,
                    Next::PlaceIsWanted => {
                        drop(stream);
                        // Both at once, so that nobody counts on a place that is taken already.
                        let mut idle = self.idle();
                        idle.closing = idle.closing.saturating_sub(1);
                        drop(place);
                        return;
                    }
                }
            }
            let mut time = self.limits.head_time;
            if first {
                time = time.saturating_sub(accepted.elapsed());
            }
            first = false;
            let head = either(
                timeout(time, self.head(&mut stream, &mut buffer)),
                stopped(&mut stop),
            );
            let head = match head.await {
                Either::First(Ok(Some(Ok(head)))) => head,
                Either::First(Ok(Some(Err(refused)))) => {
                    self.refuse(&mut stream, refused).await;
                    return;
                }
                _ => return,
            };
            if !self
                .request(&mut stream, &mut buffer, Arc::new(head), &place, &mut stop)
                .await
            {
                return;
            }
        }
    }

    /// Waits at most for `time` until the first bytes of the next request come.
    async fn next_begins(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        buffer: &mut Buffer,
        stop: &mut watch::Receiver<bool>,
        time: Duration,
    ) -> Next {
        /// The entry in the list. It is taken out also if the task ends.
        struct Entry<'a>(&'a Server, u64);
        impl Drop for Entry<'_> {
            fn drop(&mut self) {
                self.0.idle().waiting.remove(&self.1);
            }
        }
        let wanted = Arc::new(Notify::new());
        let entry = {
            let mut idle = self.idle();
            let number = idle.next;
            idle.next = number.wrapping_add(1);
            idle.waiting.insert(number, Arc::clone(&wanted));
            // If a place is wanted already, it can be this one.
            idle.close_longest();
            Entry(self, number)
        };
        let read = timeout(time, stream.read_buf(buffer.space_for_head()));
        let next = either(read, either(wanted.notified(), stopped(stop))).await;
        let begins = matches!(next, Either::First(Ok(Ok(1..))));
        let mut idle = self.idle();
        // Whoever has taken the entry out waits for this place.
        if idle.waiting.remove(&entry.1).is_none() {
            if !begins {
                return Next::PlaceIsWanted;
            }
            idle.closing = idle.closing.saturating_sub(1);
            idle.close_longest();
        }
        if begins { Next::Begins } else { Next::Ends }
    }

    /// The next head, or `None` if the connection ends before it does.
    async fn head(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        buffer: &mut Buffer,
    ) -> Option<Result<Head, Refused>> {
        loop {
            match buffer.request(&self.limits) {
                Ok(Some(head)) => return Some(Ok(head)),
                Err(refused) => return Some(Err(refused)),
                Ok(None) => {}
            }
            if !matches!(stream.read_buf(buffer.space_for_head()).await, Ok(1..)) {
                return None;
            }
        }
    }

    async fn refuse(&self, stream: &mut (impl AsyncRead + AsyncWrite + Unpin), refused: Refused) {
        match refused {
            Refused::Limit => log::write(
                Level::Warning,
                format_args!("the head of a request is over a limit"),
            ),
            Refused::Form => log::write(
                Level::Debug,
                format_args!("a request has another form than HTTP/1.1"),
            ),
        }
        let body = b"400 Bad Request";
        let mut answer = write::head(
            400,
            ContentType::Text,
            body.len() as u64,
            Connection::Close,
            SystemTime::now(),
        );
        answer.extend_from_slice(body);
        if write::send(stream, &answer, self.limits.idle_time)
            .await
            .is_ok()
        {
            end(stream).await;
        }
    }

    /// Answers one request, and tells whether the connection can be used again.
    async fn request(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        buffer: &mut Buffer,
        head: Arc<Head>,
        place: &Place,
        stop: &mut watch::Receiver<bool>,
    ) -> bool {
        let length = head.length();
        let waits = head.expects && length != Length::Known(0);
        let mut incoming = Incoming {
            buffer,
            body: Body::new(length, &self.limits),
            proceed: Continue {
                left: if waits {
                    b"HTTP/1.1 100 Continue\r\n\r\n"
                } else {
                    b""
                },
                started: false,
            },
            given: 0,
        };
        let shared = Arc::new(Shared::default());
        let mut nosniff = false;
        let outcome = if !head.is_known() {
            Outcome::Reply(empty(405))
        } else if head.is_for_the_server() {
            Outcome::Reply(empty(200))
        } else {
            match self.caught("a role that looks for a route", || self.find(&head)) {
                None => Outcome::Last(empty(500)),
                Some(None) => {
                    nosniff = true;
                    Outcome::Reply(text(404, "404 page not found\n"))
                }
                Some(Some((role, route))) => {
                    self.ask(stream, &mut incoming, &head, (role, route), &shared, place)
                        .await
                }
            }
        };
        let (reply, last) = match outcome {
            Outcome::Reply(reply) => (reply, false),
            Outcome::Last(reply) => (reply, true),
            Outcome::Gone => return false,
        };

        // What the role has not read counts as left, also if it was on its way already. So the result
        // does not depend on the time.
        let taken = shared.taken();
        let limit = match head.method() {
            b"GET" => REST_OF_GET,
            _ => REST,
        };
        let left = limit.saturating_sub(incoming.given.saturating_sub(taken));
        let too_much =
            matches!(length, Length::Known(length) if length.saturating_sub(taken) > limit);
        // Without `100 Continue` it is not known whether the client sends the body.
        let unclear = !incoming.proceed.left.is_empty();
        let close = last
            || too_much
            || unclear
            || !head.keep
            || shared.saw(ErrorKind::InvalidData)
            || *stop.borrow();
        let connection = match (close, head.minor()) {
            (true, 1..) => Connection::Close,
            (false, 0) => Connection::KeepAlive,
            _ => Connection::None,
        };
        let mut answer = Vec::new();
        if incoming.proceed.started {
            answer.extend_from_slice(incoming.proceed.left);
        }
        let without_body = head.method() == b"HEAD";
        if self
            .send(stream, answer, reply, connection, nosniff, without_body)
            .await
            .is_err()
        {
            return false;
        }
        if last || unclear {
            end(stream).await;
            return false;
        }
        let rest = timeout(self.limits.idle_time, incoming.drop_rest(stream, left));
        let whole = matches!(either(rest, stopped(stop)).await, Either::First(Ok(true)));
        if close || !whole {
            end(stream).await;
            return false;
        }
        true
    }

    /// Calls a role on a thread of the network. `None` after a panic.
    fn caught<T>(&self, name: &str, call: impl FnOnce() -> T) -> Option<T> {
        catch_unwind(AssertUnwindSafe(call))
            .map_err(|panic| self.count_panic(name, panic))
            .ok()
    }

    /// The message of the panic can have content, so it is dropped.
    fn count_panic(&self, name: &str, _message: Box<dyn Any + Send>) {
        let number = self
            .panics
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        log::write(
            Level::Error,
            format_args!("panic number {number} in a role: {name}"),
        );
    }

    fn find(&self, head: &Head) -> Option<(Arc<dyn Role>, Route)> {
        head.with(|request| {
            let first = |way: fn(&dyn Role, &Request<'_>) -> Option<Route>| {
                self.roles
                    .iter()
                    .find_map(|role| Some((Arc::clone(role), way(role.as_ref(), request)?)))
            };
            first(|role, request| role.route(request))
                .or_else(|| first(|role, request| role.rest(request)))
        })
    }

    /// Lets the role answer on a thread for blocking work, and gives it the body.
    async fn ask(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        incoming: &mut Incoming<'_>,
        head: &Arc<Head>,
        (role, route): (Arc<dyn Role>, Route),
        shared: &Arc<Shared>,
        place: &Place,
    ) -> Outcome {
        let known_end = match head.length() {
            Length::Known(0) => Some(Ok(())),
            Length::Known(length) if length > route.limit => Some(Err(ErrorKind::FileTooLarge)),
            _ => None,
        };
        let (sender, receiver) = mpsc::channel(1);
        let mut body = BodyReader::new(Arc::clone(shared), receiver, known_end);
        let work = {
            let (role, head, place) = (Arc::clone(&role), Arc::clone(head), Arc::clone(place));
            tokio::task::spawn_blocking(move || {
                let reply = head.with(|request| role.answer(route, request, &mut body));
                drop(place);
                reply
            })
        };
        let give = incoming.give(stream, route.limit, shared, sender);
        let done = match either(work, either(sleep(route.time), give)).await {
            Either::First(done) => done,
            Either::Second(_) => {
                shared.set_late();
                log::write(
                    Level::Warning,
                    format_args!("the time for a request is over: {}", route.name),
                );
                let late = || head.with(|request| role.late(route, request));
                let reply = self.caught(route.name, late);
                return Outcome::Last(reply.unwrap_or_else(|| empty(500)));
            }
        };
        match done {
            Err(error) => {
                if let Ok(panic) = error.try_into_panic() {
                    self.count_panic(route.name, panic);
                }
                Outcome::Last(empty(500))
            }
            Ok(_) if shared.saw(ErrorKind::UnexpectedEof) => Outcome::Gone,
            Ok(_) if shared.saw(ErrorKind::FileTooLarge) => {
                log::write(
                    Level::Warning,
                    format_args!("the body of a request is over its limit: {}", route.name),
                );
                Outcome::Reply(empty(413))
            }
            Ok(reply) => Outcome::Reply(reply),
        }
    }

    /// Sends `before` and then the answer.
    async fn send(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
        before: Vec<u8>,
        reply: Reply,
        connection: Connection,
        nosniff: bool,
        without_body: bool,
    ) -> io::Result<()> {
        let length = match &reply.body {
            ReplyBody::Empty => 0,
            ReplyBody::Bytes(bytes) => bytes.len() as u64,
            ReplyBody::File { length, .. } => *length,
        };
        let mut head = write::head(
            reply.status,
            reply.content_type,
            length,
            connection,
            SystemTime::now(),
        );
        if nosniff {
            write::add_nosniff(&mut head);
        }
        let mut answer = before;
        answer.append(&mut head);
        let idle = self.limits.idle_time;
        match reply.body {
            ReplyBody::File { file, length } if !without_body => {
                write::send_file(stream, answer, file, length, idle).await
            }
            ReplyBody::Bytes(bytes) if !without_body => {
                // A small answer goes out in one part.
                if bytes.len() <= PART {
                    answer.extend_from_slice(&bytes);
                    return write::send(stream, &answer, idle).await;
                }
                write::send(stream, &answer, idle).await?;
                write::send(stream, &bytes, idle).await
            }
            _ => write::send(stream, &answer, idle).await,
        }
    }
}

/// What a connection does after an answer.
enum Next {
    Begins,
    Ends,
    /// Another connection waits for its place.
    PlaceIsWanted,
}

/// Tells also whether nothing has come yet.
fn prepared(stream: std::net::TcpStream) -> io::Result<(TcpStream, bool)> {
    stream.set_nonblocking(true)?;
    stream.set_nodelay(true)?;
    let silent = !matches!(stream.peek(&mut [0]), Ok(1..));
    Ok((TcpStream::from_std(stream)?, silent))
}

/// Ends the sending side, and waits a short time until the other side has read the answer.
async fn end(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    let wait = async {
        stream.shutdown().await?;
        let mut part = vec![0; 4 << 10];
        let mut left = LAST_BYTES;
        while left > 0 {
            match stream.read(&mut part).await? {
                0 => break,
                count => left = left.saturating_sub(count),
            }
        }
        Ok::<_, io::Error>(())
    };
    // The connection is closed in any case.
    let _ = timeout(LAST_TIME, wait).await;
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Waker};

    use super::*;

    fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn a_request_that_has_begun_keeps_its_place() {
        let limits = HttpLimits {
            connections: 0,
            ..HttpLimits::DEFAULT
        };
        let (_sender, mut stop) = watch::channel(false);
        let mut other_stop = stop.clone();
        let server = Server::new(Arc::new([]), limits, stop.clone());
        let time = limits.idle_time;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut near, mut far) = tokio::io::duplex(10);
            let (_other_near, mut other_far) = tokio::io::duplex(10);
            let (mut buffer, mut other_buffer) = (Buffer::default(), Buffer::default());
            let mut longest = pin!(server.next_begins(&mut far, &mut buffer, &mut stop, time));
            let mut other =
                pin!(server.next_begins(&mut other_far, &mut other_buffer, &mut other_stop, time));
            let mut place = pin!(server.place());
            assert!(poll(longest.as_mut()).is_pending());
            assert!(poll(other.as_mut()).is_pending());
            // The request comes just before the place is wanted.
            near.write_all(b"G").await.unwrap();
            assert!(poll(place.as_mut()).is_pending());
            assert!(matches!(poll(longest), Poll::Ready(Next::Begins)));
            assert!(matches!(poll(other), Poll::Ready(Next::PlaceIsWanted)));
        });
    }

    #[test]
    fn a_request_that_is_there_already_keeps_its_place() {
        let limits = HttpLimits {
            connections: 0,
            ..HttpLimits::DEFAULT
        };
        let (_sender, mut stop) = watch::channel(false);
        let server = Server::new(Arc::new([]), limits, stop.clone());
        let time = limits.idle_time;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut place = pin!(server.place());
            assert!(poll(place.as_mut()).is_pending());
            // The place is wanted before these two begin to wait.
            let (mut near, mut far) = tokio::io::duplex(10);
            near.write_all(b"G").await.unwrap();
            let mut buffer = Buffer::default();
            let next = pin!(server.next_begins(&mut far, &mut buffer, &mut stop, time));
            assert!(matches!(poll(next), Poll::Ready(Next::Begins)));
            assert_eq!(buffer.rest(), b"G");
            let mut buffer = Buffer::default();
            let next = pin!(server.next_begins(&mut far, &mut buffer, &mut stop, time));
            assert!(matches!(poll(next), Poll::Ready(Next::PlaceIsWanted)));
        });
    }

    #[test]
    fn a_new_connection_is_silent_until_something_comes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let _inside = runtime.enter();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || {
            let near = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            (near, listener.accept().unwrap().0)
        };
        let (_near, far) = connect();
        assert!(prepared(far).unwrap().1);
        let (mut near, far) = connect();
        io::Write::write_all(&mut near, b"G").unwrap();
        // Waits until it is there.
        assert_eq!(far.peek(&mut [0]).unwrap(), 1);
        assert!(!prepared(far).unwrap().1);
    }

    #[test]
    fn only_a_broken_listener_ends_the_server() {
        let error = |errno: Errno| io::Error::from_raw_os_error(errno.raw_os_error());
        for errno in [
            Errno::CONNABORTED,
            Errno::MFILE,
            Errno::NFILE,
            Errno::NOBUFS,
            Errno::NOMEM,
            Errno::PERM,
            Errno::PROTO,
            Errno::NETDOWN,
        ] {
            assert!(!is_final(&error(errno)), "{errno}");
        }
        for errno in [Errno::BADF, Errno::INVAL, Errno::NOTSOCK] {
            assert!(is_final(&error(errno)), "{errno}");
        }
    }
}
