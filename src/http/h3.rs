//! HTTP/3 to the test servers, over QUIC.
//!
//! This follows the Go client's `protoTransport`. `--http-version 3` sends
//! every request to a test server over HTTP/3 and never falls back. Auto
//! starts on TCP, moves a server to HTTP/3 once it advertises it in Alt-Svc
//! for the same host and port, and moves it back to TCP for good if QUIC then
//! fails or goes silent. The routing itself is `HttpClient::round_trip_h3`.
//!
//! Each QUIC connection has a UDP socket of its own, bound by the options a
//! TCP connection is bound by, as in Go. What the socket sends goes to the
//! client's write meter, the ceiling of the upload total, as over TCP.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Context as _};
use bytes::{Buf, Bytes};
use h3::error::{Code, StreamError};
use http::header::{ALT_SVC, CONTENT_LENGTH};
use http::{HeaderMap, Method, Request, Response};
use http_body_util::BodyExt;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::time::Instant;
use url::Url;

use super::{connector, BindOptions, Body, BodyError, ReqBody, WriteMeter};
use crate::output::Output;

/// The longest auto mode lets a QUIC handshake go without hearing from the
/// server before it falls back to TCP, as Go's `maxH3Handshake`. A network
/// that drops UDP gives no error, only silence.
const MAX_H3_HANDSHAKE: Duration = Duration::from_secs(3);

/// What a forced HTTP/3 gives a handshake: quic-go's default
/// `HandshakeIdleTimeout`, which Go leaves in place for `--http-version 3`.
/// quinn has no handshake timeout of its own apart from the idle timeout.
const FORCED_H3_HANDSHAKE: Duration = Duration::from_secs(5);

/// How long auto mode lets an open connection go without hearing from the
/// server before it falls back to TCP. UDP that stops getting through gives no
/// error, and quinn would wait 30 seconds for it, longer than a test takes.
const MAX_SILENCE: Duration = Duration::from_secs(3);

/// How long a connection is quiet before auto mode asks the server's QUIC
/// stack for a sign of life. It answers while the server takes its time over
/// a request, so only a dead path is silent. It also keeps a server from
/// closing the connection as idle, which would look the same from here.
const KEEP_ALIVE: Duration = Duration::from_millis(500);

/// The receive windows of a stream and of a connection: the largest quic-go
/// grows its windows to. quinn does not grow them, and its defaults would cap
/// a stream at about 100 Mbps at 100 ms.
const STREAM_WINDOW: u32 = 6 << 20;
const CONNECTION_WINDOW: u32 = 15 << 20;

/// How much of a request body quinn may hold that the server has not
/// acknowledged: four congestion windows, within these bounds. Left to itself
/// quinn takes as much as flow control allows, which from a server that grants
/// a few megabytes is the whole upload payload at once. quic-go takes a write
/// only as it puts it into packets. The upload then saw a payload handed over
/// at once, as on a fast link, and a slow uplink ended without a result. Four
/// windows leave a fast link its rate.
const SEND_WINDOW_CWNDS: u64 = 4;
const MIN_SEND_WINDOW: u64 = 64 << 10;
const MAX_SEND_WINDOW: u64 = CONNECTION_WINDOW as u64;

/// The send window for a connection whose congestion window is `cwnd`.
fn send_window(cwnd: u64) -> u64 {
    cwnd.saturating_mul(SEND_WINDOW_CWNDS)
        .clamp(MIN_SEND_WINDOW, MAX_SEND_WINDOW)
}

/// How many later packets have to arrive before a missing one counts as lost
/// and the upload slows down. quinn's default is 3, but on a 1 Gbit/s test link
/// up to 40 packets overtook one and none was lost, so 64 is above that. What
/// is really lost is still found, after 9/8 of a round trip. On a 500 kbit/s
/// uplink that wait cost the server about 5 % of the data, with 20 as with 64,
/// and the reported speed stayed the same. quic-go stops counting once it was
/// wrong, which quinn 0.11 cannot.
const PACKET_THRESHOLD: u32 = 64;

/// quic-go's first guess at the round trip time. quinn starts from 333 ms,
/// and so sends a lost first packet again only after about a second, which is
/// all the handshake gets in auto mode under `--timeout 3`.
const INITIAL_RTT: Duration = Duration::from_millis(100);

/// How many informational (1xx) answers may come before the real one, as in
/// quic-go.
const MAX_1XX: usize = 5;

/// How often in a row h3 has to say that no data follows for an answer to be
/// over. It says so of an empty DATA frame too (hyperium/h3#372), and goes on
/// after that frame if asked again. At the end it says so every time.
const MAX_EMPTY_FRAMES: usize = 16;

/// The largest head of an answer, decoded, that the client takes: quic-go's
/// limit, and net/http's. h3 would take any size, apart from refusing a
/// HEADERS frame of more than 1 MiB as sent.
const MAX_HEAD: u64 = 10 << 20;

/// H3_NO_ERROR, which closes a connection that is no longer wanted.
const H3_NO_ERROR: u32 = 0x100;

/// What a request fails with where nothing came from the server for too long,
/// in quic-go's words.
#[derive(Debug)]
pub(crate) struct Silence;

impl fmt::Display for Silence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("timeout: no recent network activity")
    }
}

impl std::error::Error for Silence {}

/// How long auto mode lets a handshake go without an answer: a third of the
/// client timeout, so that a retry over TCP still fits in it where UDP is
/// dropped, and no more than `MAX_H3_HANDSHAKE`. Go's `handshakeBudget`.
pub(crate) fn handshake_budget(timeout: Duration) -> Duration {
    if !timeout.is_zero() && timeout / 3 < MAX_H3_HANDSHAKE {
        timeout / 3
    } else {
        MAX_H3_HANDSHAKE
    }
}

/// What auto mode knows about a test server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// On TCP, and not seen to advertise HTTP/3 yet.
    Unknown,
    /// Advertised HTTP/3, which it is now reached over.
    H3,
    /// Fell back from HTTP/3, and stays on TCP.
    Tcp,
}

/// What a client and the clients of its transfer workers share: how to open a
/// QUIC connection, and the route auto mode has picked for each server.
struct Shared {
    quic: quinn::ClientConfig,
    bind: BindOptions,
    meter: Arc<WriteMeter>,
    /// How long a handshake may go without hearing from the server.
    handshake: Duration,
    /// Whether a server that goes silent is given up for TCP.
    auto: bool,
    routes: Mutex<HashMap<String, Route>>,
    /// Where the switches between HTTP/3 and TCP are told.
    out: Output,
}

impl Shared {
    /// Whether `conn` went silent for longer than auto mode allows.
    fn gave_up(&self, conn: &quinn::Connection) -> bool {
        self.auto && matches!(conn.close_reason(), Some(quinn::ConnectionError::TimedOut))
    }

    /// Moves a server back to TCP for good and says why, once, as the
    /// requests of several workers can fail together.
    fn fall_back(&self, host: &str, e: &anyhow::Error) {
        let mut routes = self.routes.lock().unwrap();
        if routes.insert(host.to_string(), Route::Tcp) != Some(Route::Tcp) {
            let failure = super::h3_failure(host, e);
            crate::write_ui!(self.out, "{failure}, falling back to TCP\n");
        }
    }
}

/// The HTTP/3 side of a client: what all of them share, and connections of
/// its own, one for each server, opened on first use.
#[derive(Clone)]
pub(crate) struct H3 {
    shared: Arc<Shared>,
    pool: Arc<Mutex<HashMap<String, Slot>>>,
}

/// A server's connection, or none until one is opened. Requests to the server
/// wait while it is dialled, and requests to other servers do not.
type Slot = Arc<tokio::sync::Mutex<Option<Live>>>;

impl H3 {
    /// `auto` is whether `--http-version` is auto, which bounds the handshake
    /// by `timeout` so that the retry over TCP fits in it too, and the silence
    /// after it by `MAX_SILENCE`.
    pub(crate) fn new(
        tls: &super::TlsConfig,
        bind: BindOptions,
        meter: Arc<WriteMeter>,
        auto: bool,
        timeout: Duration,
        out: Output,
    ) -> anyhow::Result<Self> {
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls.quic_config()?)
            .context("cannot set up TLS for QUIC")?;
        let mut transport = quinn::TransportConfig::default();
        if auto {
            transport
                .max_idle_timeout(Some(MAX_SILENCE.try_into()?))
                .keep_alive_interval(Some(KEEP_ALIVE));
        }
        transport
            .stream_receive_window(STREAM_WINDOW.into())
            .receive_window(CONNECTION_WINDOW.into())
            .send_window(MIN_SEND_WINDOW)
            .packet_threshold(PACKET_THRESHOLD)
            .initial_rtt(INITIAL_RTT);
        let mut quic = quinn::ClientConfig::new(Arc::new(crypto));
        quic.transport_config(Arc::new(transport));
        let handshake = if auto {
            handshake_budget(timeout)
        } else {
            FORCED_H3_HANDSHAKE
        };

        Ok(Self {
            shared: Arc::new(Shared {
                quic,
                bind,
                meter,
                handshake,
                auto,
                routes: Mutex::default(),
                out,
            }),
            pool: Arc::default(),
        })
    }

    /// The same, with connections of its own, for a transfer worker.
    pub(crate) fn for_worker(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            pool: Arc::default(),
        }
    }

    pub(crate) fn route(&self, host: &str) -> Route {
        let routes = self.shared.routes.lock().unwrap();
        routes.get(host).copied().unwrap_or(Route::Unknown)
    }

    /// Closes the connections, each once no request is left on it.
    pub(crate) fn forget_connections(&self) {
        self.pool.lock().unwrap().clear();
    }

    /// Moves a server back to TCP for good because of `e`.
    pub(crate) fn fall_back(&self, host: &str, e: &anyhow::Error) {
        self.shared.fall_back(host, e);
    }

    /// Moves a server that advertised HTTP/3 to it, unless it fell back to
    /// TCP meanwhile, which holds for good. Returns where the server is now.
    pub(crate) fn advertised(&self, host: &str) -> Route {
        let mut routes = self.shared.routes.lock().unwrap();
        let route = routes.entry(host.to_string()).or_insert(Route::Unknown);
        if *route == Route::Unknown {
            *route = Route::H3;
            crate::write_debug!(
                self.shared.out,
                "{} advertises HTTP/3, switching to it\n",
                crate::output::sanitize(host)
            );
        }
        *route
    }

    /// Sends `req` to `url` over HTTP/3, opening a connection if none is
    /// open. The body is sent while the answer is awaited, so a server can
    /// refuse an upload before it has all of it.
    ///
    /// As in quic-go, a connection that failed a request is not used again,
    /// and the request is sent once more over a new one where it surely went
    /// unprocessed: its stream did not open, as on a connection the server is
    /// shutting down (GOAWAY), or it had no body and the server refused it
    /// with H3_REQUEST_REJECTED.
    pub(crate) async fn request(
        &self,
        url: &Url,
        req: Request<ReqBody>,
    ) -> anyhow::Result<Response<Body>> {
        let slot = self.slot(&origin(url)?);
        let host = super::host_key(url);
        let (parts, body) = req.into_parts();
        let bodiless = http_body::Body::size_hint(&body).exact() == Some(0);
        let head = head(parts, &body);
        let mut body = Some(body);
        let mut retried = false;
        loop {
            let live = self.live(&slot, url).await?;
            let failure = match send(&self.shared, &host, &live, copy_head(&head), &mut body).await
            {
                Ok(resp) => return Ok(resp),
                Err(failure) => failure,
            };
            live.failed.store(true, Ordering::Relaxed);
            if self.shared.gave_up(&live.conn) {
                bail!(Silence);
            }
            let (unprocessed, e) = match failure {
                Failure::Unopened(e) => (true, e),
                Failure::Rejected(e) => (bodiless, e),
                Failure::Other(e) => (false, e),
            };
            if retried || !unprocessed {
                return Err(e);
            }
            retried = true;
            // If the refused request took it, it was empty.
            body.get_or_insert_with(super::empty_body);
        }
    }

    fn slot(&self, origin: &str) -> Slot {
        let mut pool = self.pool.lock().unwrap();
        pool.entry(origin.to_string()).or_default().clone()
    }

    /// Whether the connection to `url`'s server ended in silence, as while a
    /// download was read from it. A new handshake would only wait through the
    /// same silence. Nothing of a request is sent yet when this is asked, so
    /// one of any method can go over TCP instead.
    pub(crate) async fn went_silent(&self, url: &Url) -> bool {
        let Ok(origin) = origin(url) else {
            return false;
        };
        let slot = self.slot(&origin);
        let slot = slot.lock().await;
        slot.as_ref()
            .is_some_and(|live| self.shared.gave_up(&live.conn))
    }

    /// The connection in `slot`, or a new one where it has none that works.
    async fn live(&self, slot: &Slot, url: &Url) -> anyhow::Result<Live> {
        let mut slot = slot.lock().await;
        if let Some(live) = slot.as_ref().filter(|live| live.usable()) {
            return Ok(live.clone());
        }
        *slot = None;
        let live = self.dial(url).await?;
        *slot = Some(live.clone());
        Ok(live)
    }

    /// Opens a QUIC connection to `url`'s server, trying its addresses in
    /// turn, as Go's `dialQUIC` does. With a source address, the addresses of
    /// the other family are skipped, which that source cannot reach.
    async fn dial(&self, url: &Url) -> anyhow::Result<Live> {
        let host = url.host_str().context("the URL has no host")?;
        let port = url.port_or_known_default().unwrap_or(443);
        let addrs = connector::resolve(host, port, self.shared.bind.family).await?;
        let name = host.trim_start_matches('[').trim_end_matches(']');

        let mut errors = Vec::new();
        for addr in addrs {
            if let Some(src) = self.shared.bind.source {
                if src.is_ipv4() != addr.is_ipv4() {
                    errors.push(format!(
                        "{}: not reachable from source address {src}",
                        addr.ip()
                    ));
                    continue;
                }
            }
            match self.connect(addr, name).await {
                Ok(live) => return Ok(live),
                // A handshake the server closes carries its reason, text of
                // the server's choosing, which some callers print as it is.
                Err(e) => errors.push(format!("{}: {}", addr.ip(), crate::output::error_text(&e))),
            }
        }
        if errors.is_empty() {
            bail!("no address to dial");
        }
        // Go joins them with newlines and prints them on one line.
        bail!("{}", errors.join("; "))
    }

    async fn connect(&self, addr: SocketAddr, name: &str) -> anyhow::Result<Live> {
        let socket = connector::udp_socket(&addr, &self.shared.bind)?;
        let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
        let socket = Arc::new(MeteredSocket {
            inner: runtime.wrap_udp_socket(socket)?,
            meter: self.shared.meter.clone(),
            received: Mutex::new(Instant::now()),
        });
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket.clone(),
            runtime,
        )?;
        let connecting = endpoint.connect_with(self.shared.quic.clone(), addr, name)?;
        let conn = handshake(connecting, &socket, self.shared.handshake).await?;

        let (mut driver, send) = h3::client::builder()
            .max_field_section_size(MAX_HEAD)
            .build(h3_quinn::Connection::new(conn.clone()))
            .await?;
        let driver = tokio::spawn(async move {
            // It ends with the connection, and what ended it is what the
            // requests on it fail with.
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(Live {
            send,
            conn: conn.clone(),
            failed: Arc::default(),
            _closer: Arc::new(Closer {
                conn,
                driver,
                _endpoint: endpoint,
            }),
        })
    }
}

/// Waits for a handshake as quic-go does: it fails once `idle` has passed
/// without anything from the server, or after twice that in all.
async fn handshake(
    connecting: quinn::Connecting,
    socket: &MeteredSocket,
    idle: Duration,
) -> anyhow::Result<quinn::Connection> {
    let give_up = Instant::now() + 2 * idle;
    tokio::pin!(connecting);
    loop {
        let quiet_until = socket.received() + idle;
        match tokio::time::timeout_at(quiet_until.min(give_up), &mut connecting).await {
            // quinn's own idle timeout runs next to this one.
            Ok(Err(quinn::ConnectionError::TimedOut)) => bail!(Silence),
            Ok(conn) => return Ok(conn?),
            Err(_) if Instant::now() >= give_up => {
                bail!("timeout: handshake did not complete in time")
            }
            Err(_) if Instant::now() >= socket.received() + idle => {
                bail!(Silence)
            }
            // Something came meanwhile, which buys the handshake more time.
            Err(_) => {}
        }
    }
}

/// The pool's name for a server: its host and port.
fn origin(url: &Url) -> anyhow::Result<String> {
    let host = url.host_str().context("the URL has no host")?;
    Ok(format!(
        "{host}:{}",
        url.port_or_known_default().unwrap_or(443)
    ))
}

/// An open connection, shared by the requests on it and the bodies they read.
#[derive(Clone)]
struct Live {
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    conn: quinn::Connection,
    /// Whether a request on it failed, after which it takes no new ones.
    failed: Arc<AtomicBool>,
    _closer: Arc<Closer>,
}

impl Live {
    fn usable(&self) -> bool {
        self.conn.close_reason().is_none() && !self.failed.load(Ordering::Relaxed)
    }
}

/// Closes a connection once nothing uses it. The h3 driver holds the
/// connection too, so it would otherwise stay open for as long as the server
/// keeps it.
struct Closer {
    conn: quinn::Connection,
    driver: tokio::task::JoinHandle<()>,
    _endpoint: quinn::Endpoint,
}

impl Drop for Closer {
    fn drop(&mut self) {
        self.conn.close(H3_NO_ERROR.into(), b"");
        self.driver.abort();
    }
}

/// Aborts a task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type SendHalf = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type RecvHalf = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

/// The head of a request, saying how long its body is as hyper does: whenever
/// that is known, apart from an empty body of a method that takes none.
fn head(parts: http::request::Parts, body: &ReqBody) -> Request<()> {
    let mut head = Request::from_parts(parts, ());
    if let Some(len) = http_body::Body::size_hint(body).exact() {
        let takes_body = !matches!(*head.method(), Method::GET | Method::HEAD);
        if len > 0 || takes_body {
            head.headers_mut().insert(CONTENT_LENGTH, len.into());
        }
    }
    head
}

/// A copy of `head` to send, as sending takes it.
fn copy_head(head: &Request<()>) -> Request<()> {
    let mut copy = Request::new(());
    *copy.method_mut() = head.method().clone();
    *copy.uri_mut() = head.uri().clone();
    *copy.version_mut() = head.version();
    *copy.headers_mut() = head.headers().clone();
    copy
}

/// Why a request failed, which decides whether it may be sent again.
enum Failure {
    /// Its stream did not open, so nothing of it went out.
    Unopened(anyhow::Error),
    /// The server refused it unprocessed, with H3_REQUEST_REJECTED.
    Rejected(anyhow::Error),
    Other(anyhow::Error),
}

impl From<StreamError> for Failure {
    /// A refusal can come in place of the answer, or while the head of the
    /// request is still being sent.
    fn from(e: StreamError) -> Self {
        match &e {
            StreamError::RemoteTerminate { code, .. } if *code == Code::H3_REQUEST_REJECTED => {
                Failure::Rejected(e.into())
            }
            _ => Failure::Other(e.into()),
        }
    }
}

/// One request on `live`, a connection to `host`, which takes `body` once its
/// stream is open. The answer's body keeps the connection open.
async fn send(
    shared: &Arc<Shared>,
    host: &str,
    live: &Live,
    head: Request<()>,
    body: &mut Option<ReqBody>,
) -> Result<Response<Body>, Failure> {
    let mut requests = live.send.clone();
    let stream = requests.send_request(head).await.map_err(|e| {
        // A server shutting the connection down (GOAWAY), or a connection
        // that is gone, as quic-go retries when it cannot open a stream. The
        // body is never sent before this returns. Anything else would fail
        // again, such as a head too large for the server, except a refusal.
        if matches!(
            e,
            StreamError::RemoteClosing { .. } | StreamError::ConnectionError { .. }
        ) {
            Failure::Unopened(e.into())
        } else {
            e.into()
        }
    })?;
    let (tx, rx) = stream.split();
    let body = body.take().unwrap_or_else(super::empty_body);
    let sending = Sending {
        tx: Some(tx),
        conn: live.conn.clone(),
        window: 0,
    };
    let sender = AbortOnDrop(tokio::spawn(send_body(sending, body)));
    let mut answer = H3Body {
        rx,
        length: Length(None),
        done: false,
        _sender: sender,
        live: live.clone(),
        shared: shared.clone(),
        host: host.to_string(),
    };
    let resp = answer.recv_head().await?;

    answer.length = Length(
        resp.headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok()),
    );
    let peer = live.conn.remote_address();
    let mut resp = resp.map(|()| Body::h3(answer));
    resp.extensions_mut().insert(connector::PeerAddr(peer));
    Ok(resp)
}

/// Sends a request body, frame by frame as it comes, and ends the stream.
async fn send_body(mut tx: Sending, mut body: ReqBody) {
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            return;
        };
        if let Ok(data) = frame.into_data() {
            if !data.is_empty() && !tx.send(data).await {
                // The server stopped reading, which its answer says why.
                return;
            }
        }
    }
    tx.finish().await;
}

/// The sending half of a request. Dropped before it is finished, by an error
/// of the body or with the request, it resets the stream with
/// H3_REQUEST_CANCELLED, as quic-go does. quinn would end it as if the body
/// were whole.
struct Sending {
    tx: Option<SendHalf>,
    conn: quinn::Connection,
    /// The send window this request last gave the connection, zero before
    /// its first frame.
    window: u64,
}

impl Sending {
    async fn send(&mut self, data: Bytes) -> bool {
        self.pace();
        match &mut self.tx {
            Some(tx) => tx.send_data(data).await.is_ok(),
            None => false,
        }
    }

    /// Sets the connection's send window by its congestion window, and raises
    /// it as that grows. It is not lowered while the body is sent: data
    /// behind a lost packet keeps its place in the window until the loss is
    /// repaired, and a smaller window would hold back new data for that long.
    /// Each change wakes the connection, so a rise of less than an eighth is
    /// left out.
    fn pace(&mut self) {
        let window = send_window(self.conn.stats().path.cwnd);
        if window > self.window + self.window / 8 {
            self.conn.set_send_window(window);
            self.window = window;
        }
    }

    async fn finish(mut self) {
        if let Some(mut tx) = self.tx.take() {
            let _ = tx.finish().await;
        }
    }
}

impl Drop for Sending {
    fn drop(&mut self) {
        if let Some(tx) = &mut self.tx {
            tx.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
    }
}

/// The body of an HTTP/3 answer.
pub(crate) struct H3Body {
    rx: RecvHalf,
    length: Length,
    done: bool,
    /// The request body still being sent, stopped with this body.
    _sender: AbortOnDrop,
    live: Live,
    /// Where the server this comes from is moved to TCP if it goes silent.
    shared: Arc<Shared>,
    host: String,
}

impl H3Body {
    /// Reads the head of the answer, past the informational ones, as quic-go
    /// does.
    async fn recv_head(&mut self) -> Result<Response<()>, Failure> {
        for _ in 0..=MAX_1XX {
            let resp = self.rx.recv_response().await?;
            if !resp.status().is_informational() {
                return Ok(resp);
            }
        }
        Err(Failure::Other(anyhow!(
            "http3: too many 1xx informational responses"
        )))
    }

    /// The next data of the body, or `None` at its end.
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamError>> {
        for _ in 0..MAX_EMPTY_FRAMES {
            if let Some(mut data) = ready!(self.rx.poll_recv_data(cx))? {
                return Poll::Ready(Ok(Some(data.copy_to_bytes(data.remaining()))));
            }
        }
        Poll::Ready(Ok(None))
    }

    pub(crate) fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BodyError>>> {
        if self.done {
            return Poll::Ready(None);
        }
        match ready!(self.poll_data(cx)) {
            Ok(Some(data)) => {
                if let Err(e) = self.length.take(data.len()) {
                    // As quic-go, which stops the stream with H3_MESSAGE_ERROR.
                    self.done = true;
                    self.rx.stop_sending(Code::H3_MESSAGE_ERROR);
                    return Poll::Ready(Some(Err(BodyError::new(e))));
                }
                Poll::Ready(Some(Ok(http_body::Frame::data(data))))
            }
            Ok(None) => {
                self.done = true;
                match self.length.end() {
                    Ok(()) => Poll::Ready(None),
                    Err(e) => Poll::Ready(Some(Err(BodyError::new(e)))),
                }
            }
            Err(e) => {
                self.done = true;
                // At once, as in Go. The next request can be another worker's,
                // whose own connection does not know yet.
                let e = if self.shared.gave_up(&self.live.conn) {
                    self.shared.fall_back(&self.host, &Silence.into());
                    BodyError::new(Silence)
                } else {
                    BodyError::new(e)
                };
                Poll::Ready(Some(Err(e)))
            }
        }
    }

    pub(crate) fn is_end_stream(&self) -> bool {
        self.done
    }

    pub(crate) fn size_hint(&self) -> http_body::SizeHint {
        match self.length.0 {
            _ if self.done => http_body::SizeHint::with_exact(0),
            Some(n) => http_body::SizeHint::with_exact(n),
            None => http_body::SizeHint::default(),
        }
    }
}

/// What Content-Length says is left of a body, if the server sent one. The
/// body must keep to it, as hyper and quic-go hold it to: what comes past it
/// is an error, and so is an end before it.
#[derive(Clone, Copy, Debug)]
struct Length(Option<u64>);

impl Length {
    fn take(&mut self, n: usize) -> io::Result<()> {
        let Some(left) = &mut self.0 else {
            return Ok(());
        };
        *left = left
            .checked_sub(n as u64)
            .ok_or_else(|| io::Error::other("peer sent too much data"))?;
        Ok(())
    }

    fn end(&self) -> io::Result<()> {
        match self.0 {
            Some(1..) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            )),
            _ => Ok(()),
        }
    }
}

impl Drop for H3Body {
    fn drop(&mut self) {
        // Cut off before its end: say so as quic-go does, where quinn would
        // stop the stream with code 0.
        if !self.done {
            self.rx.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
    }
}

/// A UDP socket that adds what it sends to the client's write meter. QUIC
/// headers, encryption and resent packets are counted with the data, so the
/// ceiling is looser than over TCP. It leaves out what quinn still holds in
/// its send buffer.
struct MeteredSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    meter: Arc<WriteMeter>,
    /// When the socket last received anything, or was made if it has not.
    /// quic-go counts a handshake's idle time from it.
    received: Mutex<Instant>,
}

impl MeteredSocket {
    fn received(&self) -> Instant {
        *self.received.lock().unwrap()
    }
}

impl fmt::Debug for MeteredSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl AsyncUdpSocket for MeteredSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)?;
        self.meter.add(transmit.contents.len());
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let polled = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = polled {
            if n > 0 {
                *self.received.lock().unwrap() = Instant::now();
            }
        }
        polled
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Whether an answer from `url` offers HTTP/3 on the same host and port,
/// as Go's `advertisesH3` reads it.
pub(crate) fn advertises_h3(headers: &HeaderMap, url: &Url) -> bool {
    let port = url
        .port()
        .map_or_else(|| "443".to_string(), |p| p.to_string());
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let values: Vec<&str> = headers
        .get_all(ALT_SVC)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    parse_alt_svc(&values).iter().any(|alt| {
        alt.protocol == "h3"
            && (alt.host.is_empty() || alt.host.eq_ignore_ascii_case(host))
            && alt.port == port
    })
}

/// One alternative an Alt-Svc header offers.
#[derive(Debug, PartialEq, Eq)]
struct AltSvc {
    protocol: String,
    host: String,
    port: String,
}

/// Reads Alt-Svc header values (RFC 7838) as Go's `parseAltSvc` does. Any
/// value "clear" leaves no alternative. The ones withdrawn with ma=0 and the
/// malformed ones are skipped.
fn parse_alt_svc(values: &[&str]) -> Vec<AltSvc> {
    let mut alts = Vec::new();
    for value in values {
        for entry in split_unquoted(value, b',') {
            let entry = entry.trim();
            // RFC 7838 spells it in lower case. Any case is taken, as staying
            // on TCP is the safe reading.
            if entry.eq_ignore_ascii_case("clear") {
                return Vec::new();
            }
            let params = split_unquoted(entry, b';');
            let Some((protocol, authority)) = params[0].split_once('=') else {
                continue;
            };
            let Some(authority) = unquote(authority.trim()) else {
                continue;
            };
            let Some((host, port)) = split_host_port(&authority) else {
                continue;
            };
            if parse_digits(port).is_none_or(|p| p == 0 || p > u64::from(u16::MAX)) {
                continue;
            }
            let withdrawn = params[1..].iter().any(|param| {
                let (name, value) = param.trim().split_once('=').unwrap_or((param.trim(), ""));
                if !name.trim().eq_ignore_ascii_case("ma") {
                    return false;
                }
                let value = value.trim();
                let value = unquote(value).unwrap_or_else(|| value.to_string());
                // delta-seconds: ma=00 withdraws it as ma=0 does
                parse_digits(&value) == Some(0)
            });
            if !withdrawn {
                alts.push(AltSvc {
                    protocol: protocol.trim().to_string(),
                    host: host.to_string(),
                    port: port.to_string(),
                });
            }
        }
    }
    alts
}

/// Splits `s` at each `sep` outside a quoted string, so a quoted parameter
/// value cannot end an entry or start a new parameter. Go's `splitUnquoted`.
fn split_unquoted(s: &str, sep: u8) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut quoted, mut escaped, mut start) = (false, false, 0);
    for (i, c) in s.bytes().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && c == b'\\' {
            escaped = true;
        } else if c == b'"' {
            quoted = !quoted;
        } else if !quoted && c == sep {
            parts.push(&s[start..i]);
            start = i + 1;
        }
    }
    parts.push(&s[start..]);
    parts
}

/// The text of a quoted string, its backslash escapes undone, or `None` if
/// `s` is not one. Go reads it with `strconv.Unquote`, which takes Go's own
/// escapes too, such as `\n`. A quoted string in a header has only `\"` and
/// `\\` to stand for a character, and the others are refused here.
fn unquote(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                c @ ('"' | '\\') => out.push(c),
                _ => return None,
            },
            '"' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

/// Splits `host:port`, `[host]:port` or `:port`, as Go's `net.SplitHostPort`.
fn split_host_port(authority: &str) -> Option<(&str, &str)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        let port = rest.strip_prefix(':')?;
        return Some((host, port));
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.contains(':') || host.contains('[') || host.contains(']') {
        return None;
    }
    Some((host, port))
}

/// A decimal number of digits only, as Go's `strconv.ParseUint(s, 10, 64)`
/// reads it.
fn parse_digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's `TestAdvertisesH3`, case for case.
    #[test]
    fn only_an_h3_alternative_on_the_same_host_and_port_counts() {
        let url = Url::parse("https://speed.example.com:8443/").unwrap();
        for (header, want) in [
            (r#"h3=":8443"; ma=60"#, true),
            (r#"h3="speed.example.com:8443""#, true),
            (r#"h3-29=":8443", h3=":8443"; ma=86400"#, true),
            (r#"h3=":8443"; ma=0"#, false),
            (r#"h3=":8443"; ma="0""#, false),
            ("clear", false),
            (r#"h3=":8443", clear"#, false),
            (r#"h3=":443"; ma=60"#, false),
            (r#"h3="other.example.com:8443"; ma=60"#, false),
            (r#"h2=":8443""#, false),
            ("h3=:8443", false),
            (r#"xh3=":8443""#, false),
            (r#"h3=":8443x""#, false),
            (r#"h3=":8443"; ma=00"#, false),
            (r#"h3=":8443"; ma="00""#, false),
            ("Clear", false),
            (r#"h3=":8443", Clear"#, false),
            (r#"h3=":8443"; note="x;ma=0""#, true),
            (r#"h3=":8443"; note="a,clear""#, true),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(ALT_SVC, header.parse().unwrap());
            assert_eq!(advertises_h3(&headers, &url), want, "Alt-Svc: {header}");
        }
    }

    #[test]
    fn the_default_port_and_an_ipv6_host_are_read_as_go_reads_them() {
        let url = Url::parse("https://[2001:db8::1]/").unwrap();
        for (header, want) in [
            (r#"h3=":443""#, true),
            (r#"h3="[2001:db8::1]:443""#, true),
            (r#"h3="[2001:db8::2]:443""#, false),
            (r#"h3="2001:db8::1:443""#, false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(ALT_SVC, header.parse().unwrap());
            assert_eq!(advertises_h3(&headers, &url), want, "Alt-Svc: {header}");
        }
    }

    #[test]
    fn every_alt_svc_header_is_read_and_clear_in_any_of_them_wins() {
        let url = Url::parse("https://h:8443/").unwrap();
        let mut headers = HeaderMap::new();
        headers.append(ALT_SVC, r#"h2=":8443""#.parse().unwrap());
        headers.append(ALT_SVC, r#"h3=":8443""#.parse().unwrap());
        assert!(advertises_h3(&headers, &url));
        headers.append(ALT_SVC, "clear".parse().unwrap());
        assert!(!advertises_h3(&headers, &url));
    }

    #[test]
    fn a_body_keeps_to_its_content_length() {
        let mut length = Length(Some(10));
        length.take(4).unwrap();
        length.take(6).unwrap();
        length.end().unwrap();
        let err = length.take(1).unwrap_err();
        assert_eq!(err.to_string(), "peer sent too much data");

        let mut short = Length(Some(10));
        short.take(9).unwrap();
        let err = short.end().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(err.to_string(), "unexpected EOF");

        let mut unknown = Length(None);
        unknown.take(1 << 20).unwrap();
        unknown.end().unwrap();
    }

    /// Go's `handshakeBudget`: a third of the timeout, at most three seconds,
    /// and three seconds without a timeout.
    #[test]
    fn the_handshake_leaves_two_thirds_of_the_timeout_for_tcp() {
        assert_eq!(handshake_budget(Duration::ZERO), MAX_H3_HANDSHAKE);
        assert_eq!(
            handshake_budget(Duration::from_secs(3)),
            Duration::from_secs(1)
        );
        assert_eq!(handshake_budget(Duration::from_secs(9)), MAX_H3_HANDSHAKE);
        assert_eq!(handshake_budget(Duration::from_secs(15)), MAX_H3_HANDSHAKE);
    }

    #[test]
    fn the_send_window_follows_the_congestion_window_within_bounds() {
        assert_eq!(send_window(0), MIN_SEND_WINDOW);
        assert_eq!(send_window(14_720), MIN_SEND_WINDOW);
        assert_eq!(send_window(1 << 20), 4 << 20);
        assert_eq!(send_window(u64::MAX), MAX_SEND_WINDOW);
    }
}
