//! HTTP client built directly on hyper so that socket binding options
//! (`--source`, `--interface`, `--fwmark`) can be honoured.

pub mod body;
pub mod connector;
#[cfg(feature = "http3")]
pub(crate) mod h3;
pub mod meter;
pub mod tls;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context as _};
use bytes::{Bytes, BytesMut};
use http::header::{HeaderName, HeaderValue, ACCEPT_ENCODING, CONTENT_TYPE, LOCATION, USER_AGENT};
use http::uri::Scheme;
use http::{Extensions, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::client::legacy::connect::{capture_connection, CaptureConnection};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use url::Url;

pub use body::{Body, BodyError};
pub use connector::{BindOptions, IpFamily};
pub use meter::{MeteredConnector, WriteMeter};
pub use tls::{Config as TlsConfig, TlsFacts, TlsSettings};

/// The HTTP version the test servers are reached over (`--http-version`).
///
/// The server list and telemetry are not test servers. They always go over
/// `Auto` on TCP, as the Go client sends them over its default transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpVersion {
    /// HTTP/2 where TLS negotiates it, HTTP/1.1 otherwise. A client of the
    /// test servers moves a server to HTTP/3 where it advertises it, see
    /// `HttpClient::for_test_servers`.
    Auto,
    /// HTTP/1.1 only.
    Http1,
    /// HTTP/2 only, as Go's transport does once it is limited to HTTP/2: the
    /// only protocol offered over TLS, and spoken without asking over plain
    /// HTTP. A TLS server that agrees on no protocol gets HTTP/1.1, as in Go.
    Http2,
    /// HTTP/3 only, which needs https and never falls back to TCP.
    #[cfg(feature = "http3")]
    Http3,
}

impl HttpVersion {
    /// Reads the value of `--http-version`, refusing one this build cannot
    /// speak with a reason rather than with the list of values.
    pub fn parse(value: &str) -> anyhow::Result<Self> {
        match value {
            "auto" => Ok(Self::Auto),
            "1" | "1.1" => Ok(Self::Http1),
            "2" if cfg!(feature = "http2") => Ok(Self::Http2),
            "2" => bail!("this build has no HTTP/2 support, so --http-version 2 cannot be used"),
            #[cfg(feature = "http3")]
            "3" => Ok(Self::Http3),
            #[cfg(not(feature = "http3"))]
            "3" => bail!("this build has no HTTP/3 support, so --http-version 3 cannot be used"),
            _ => bail!(
                "unsupported HTTP version {}, use one of auto, 1.1, 2, 3",
                crate::quote::GoQuote(value.as_bytes())
            ),
        }
    }

    /// Whether h2 can be spoken. A build without the `http2` feature has no
    /// HTTP/2 to offer, and `Auto` falls back to HTTP/1.1 there.
    #[cfg(feature = "http2")]
    fn has_h2(self) -> bool {
        match self {
            Self::Auto | Self::Http2 => true,
            Self::Http1 => false,
            // Its TCP connections are those of auto, see `TlsConfig::connector`.
            #[cfg(feature = "http3")]
            Self::Http3 => true,
        }
    }
}

/// The URI a request to `url` goes to, without the URL's user information.
/// HTTP/1.1 would leave it out anyway, but HTTP/2 would send it in the
/// `:authority` pseudo-header, where a server refuses it. Go turns it into an
/// Authorization header instead. Here it is not sent at all.
fn request_uri(url: &Url) -> anyhow::Result<Uri> {
    let mut url = url.clone();
    // Both fail only for a URL that cannot have user information, which
    // then has none to remove.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.as_str()
        .parse()
        .with_context(|| format!("invalid URL: {url}"))
}

/// Names a response's HTTP version as Go's `Response.Proto` does, which is
/// what the report and the output carry.
fn proto_name(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP",
    }
}

/// What the transport negotiated for a request, read back off its response.
///
/// hyper copies a connection's extras onto every response served over it, so
/// these describe the connection the request actually used -- not a throwaway
/// one opened afterwards to ask, which can differ in address and cipher both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionFacts {
    /// The address the request reached.
    pub peer: Option<std::net::SocketAddr>,
    /// The HTTP version of the answer, named as Go names it.
    pub protocol: &'static str,
    /// Whether the connection was encrypted.
    pub encrypted: bool,
    /// What the TLS handshake settled on, absent over plain HTTP and on a
    /// TLS backend that does not report it.
    pub tls: Option<TlsFacts>,
    /// Whether the request was redirected before this answer.
    pub redirected: bool,
    /// Whether the request gave up on HTTP/3, before this answer or in the
    /// middle of it.
    pub fell_back: bool,
}

impl ConnectionFacts {
    pub fn of<B>(resp: &Response<B>) -> Self {
        Self::from_extras(resp.extensions(), proto_name(resp.version()))
    }

    fn from_extras(extras: &Extensions, protocol: &'static str) -> Self {
        Self {
            peer: extras.get::<connector::PeerAddr>().map(|p| p.0),
            protocol,
            encrypted: extras.get::<Encrypted>().is_some(),
            tls: extras.get::<TlsFacts>().cloned(),
            redirected: extras.get::<Redirected>().is_some(),
            fell_back: extras.get::<FellBack>().is_some(),
        }
    }
}

/// Marks a response that came over TLS. The scheme tells, because not every
/// TLS backend reports `TlsFacts`.
#[derive(Clone, Copy, Debug)]
struct Encrypted;

/// Marks a response that answered a redirected request.
#[derive(Clone, Copy, Debug)]
struct Redirected;

/// Marks a response to a request that gave up on HTTP/3 before it.
#[derive(Clone, Copy, Debug)]
struct FellBack;

/// Learns what a request runs over without its answer, which an upload that is
/// cut off never gets.
#[derive(Clone, Debug, Default)]
pub struct ConnectionTrace(Arc<Mutex<Traced>>);

#[derive(Debug, Default)]
enum Traced {
    /// The request has not been sent yet.
    #[default]
    Nothing,
    /// Sent over TCP, on the connection hyper picked for it.
    Tcp {
        connection: CaptureConnection,
        encrypted: bool,
    },
    #[cfg(feature = "http3")]
    Http3,
}

impl ConnectionTrace {
    fn set(&self, traced: Traced) {
        *self.0.lock().unwrap() = traced;
    }

    /// What the answer would say of the connection, `None` before there is
    /// one. It cannot tell HTTP/1.0 from HTTP/1.1, which only the answer
    /// does, and has no peer over HTTP/3.
    pub fn facts(&self) -> Option<ConnectionFacts> {
        let (extras, protocol) = match &*self.0.lock().unwrap() {
            Traced::Nothing => return None,
            Traced::Tcp {
                connection,
                encrypted,
            } => {
                let connected = connection.connection_metadata();
                let connected = connected.as_ref()?;
                let mut extras = Extensions::new();
                connected.get_extras(&mut extras);
                if *encrypted {
                    extras.insert(Encrypted);
                }
                let h2 = connected.is_negotiated_h2();
                (extras, if h2 { "HTTP/2.0" } else { "HTTP/1.1" })
            }
            #[cfg(feature = "http3")]
            Traced::Http3 => {
                let mut extras = Extensions::new();
                extras.insert(Encrypted);
                (extras, "HTTP/3.0")
            }
        };
        Some(ConnectionFacts::from_extras(&extras, protocol))
    }
}

/// The redirect that is an error instead of being followed, as in Go's
/// `http.Client`: the tenth, so at most ten requests go out.
const MAX_REDIRECTS: usize = 10;

/// Cap on a buffered response body. The server list URL is user-supplied and
/// the entries in it name further hosts, so response sizes are attacker-chosen;
/// without a cap the client will buffer whatever it is fed until it runs out of
/// memory. Transfer test bodies are streamed and never buffered, so this only
/// bounds control-plane responses.
pub const MAX_BUFFERED_RESPONSE: usize = 8 * 1024 * 1024;
/// Telemetry replies are a short `id <n>` string.
pub const MAX_TELEMETRY_RESPONSE: usize = 64 * 1024;

/// HTTP/2 flow-control windows, matching what Go's transport uses
/// (`transportDefaultStreamFlow` / `transportDefaultConnFlow`).
///
/// The protocol default is 64 KiB, which caps a stream at window/RTT: about
/// 105 Mbps at 5 ms and 26 Mbps at 20 ms. Leaving it there would silently
/// understate any link faster than that.
#[cfg(feature = "http2")]
const H2_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
#[cfg(feature = "http2")]
const H2_CONNECTION_WINDOW: u32 = 1024 * 1024 * 1024;

pub type ReqBody = BoxBody<Bytes, io::Error>;

/// What a request sends, which decides what a 307 or 308 can send again.
pub enum RequestBody {
    /// No body.
    Empty,
    /// A body held in memory, sent again when a 307 or 308 asks for it.
    Bytes(Bytes),
    /// A body that can be sent only once, such as the upload stream. A 307 or
    /// 308 is returned instead of followed, as Go does for a body it has no
    /// `GetBody` for.
    Stream(ReqBody),
}

/// Whether two URLs share a scheme, host and effective port.
fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// A URL's origin as an error shows it: no user information, and the port only
/// where it is not the scheme's default.
fn origin_of(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{}://{host}:{port}", url.scheme()),
        None => format!("{}://{host}", url.scheme()),
    }
}

/// A server as the Go client names it: the URL's host, with the port where the
/// URL gives one other than its scheme's.
#[cfg(feature = "http3")]
fn host_key(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

/// A failed HTTP/3 request, as the Go client words it. The error can carry
/// text from the server, such as a certificate name or a close reason, so it
/// is sanitized like the host.
#[cfg(feature = "http3")]
fn h3_failure(host: &str, e: &anyhow::Error) -> String {
    format!(
        "HTTP/3 to {} failed: {}",
        crate::output::sanitize(host),
        crate::output::error_text(e)
    )
}

/// Marks the answer to a request that went over TCP after all.
#[cfg(feature = "http3")]
fn fell_back(mut resp: Response<Body>) -> Response<Body> {
    resp.extensions_mut().insert(FellBack);
    resp
}

/// A GET without a body, made again to go over the other protocol.
#[cfg(feature = "http3")]
fn bodiless_copy(req: &Request<ReqBody>) -> Request<ReqBody> {
    let mut copy = Request::new(empty_body());
    *copy.method_mut() = req.method().clone();
    *copy.uri_mut() = req.uri().clone();
    *copy.version_mut() = req.version();
    *copy.headers_mut() = req.headers().clone();
    copy
}

/// An empty request body.
pub fn empty_body() -> ReqBody {
    Empty::<Bytes>::new().map_err(|e| match e {}).boxed()
}

/// A request body holding the given bytes.
pub fn full_body(b: Bytes) -> ReqBody {
    Full::new(b).map_err(|e| match e {}).boxed()
}

/// Reads a response body, refusing to buffer more than `limit` bytes.
///
/// The cap bounds memory, not time: a peer that stays under it by sending
/// slowly is stopped by the request timeout alone, and `--timeout 0` leaves
/// no time bound at all.
async fn collect_limited(body: Body, limit: usize) -> anyhow::Result<Bytes> {
    let mut body = body;
    let mut out = BytesMut::new();

    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > limit {
                bail!("response body exceeds the {limit} byte limit");
            }
            out.extend_from_slice(data);
        }
    }

    Ok(out.freeze())
}

/// Reads the whole body of a success, up to `limit` bytes. Another status comes
/// with an error page, which is left unread, so one that breaks off does not
/// take the status with it.
async fn success_body(resp: Response<Body>, limit: usize) -> anyhow::Result<(StatusCode, Bytes)> {
    let status = resp.status();
    let body = if status.is_success() {
        collect_limited(resp.into_body(), limit).await?
    } else {
        Bytes::new()
    };
    Ok((status, body))
}

/// Reads a response body without keeping it, returning how many bytes it held.
///
/// Bodies the program does not read still have to be consumed for the
/// connection to be reusable, and buffering them hands a server control of
/// this process's memory.
async fn drain_body(body: Body) -> anyhow::Result<u64> {
    let mut body = body;
    let mut n = 0u64;

    while let Some(frame) = body.frame().await {
        if let Some(data) = frame?.data_ref() {
            n += data.len() as u64;
        }
    }

    Ok(n)
}

/// Keeps the first `limit` bytes of a body and drops the rest unread.
///
/// For deciding what a body *is* rather than reading it: emptiness, or the
/// opening of an error page worth showing. Reading stops once `limit` bytes
/// are kept, so a body that never ends cannot keep the caller waiting.
///
/// The bytes are kept in `out`, so a read that fails, or is dropped when the
/// time runs out, leaves what it got there, as Go's `io.ReadAll` returns it.
/// Frames other than data, such as trailers, are skipped.
async fn body_prefix<B>(body: B, limit: usize, out: &mut BytesMut) -> anyhow::Result<()>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut body = std::pin::pin!(body);

    while out.len() < limit {
        let Some(frame) = body.frame().await else {
            break;
        };
        if let Some(data) = frame?.data_ref() {
            let take = (limit - out.len()).min(data.len());
            out.extend_from_slice(&data[..take]);
        }
    }

    Ok(())
}

/// What a probe got back: the status and connection of the response, and as
/// much of its body as was read.
#[derive(Debug)]
#[non_exhaustive]
pub struct Prefix {
    pub status: StatusCode,
    /// The start of the body, up to the limit asked for. A body that reached
    /// the limit may go on, and the rest is never read.
    pub body: Bytes,
    /// Why the body broke off before its end or the limit, if it did. `None`
    /// does not say the body ended, only that nothing failed before it ended
    /// or reached the limit.
    pub body_error: Option<anyhow::Error>,
    pub facts: ConnectionFacts,
}

/// The hyper client configuration `HttpClient` is built from.
///
/// The HTTP/1 buffers are left at hyper's defaults, upload connections
/// included. Capping them to hyper's minimum of 8 KiB used to be what kept the
/// upload total honest -- a frame hyper has taken but not written was counted
/// as sent, so the less it could hold, the less it could overstate. It cost a
/// write syscall per 16 KiB frame, where uncapped hyper writes sixteen frames
/// in one, and on plain HTTP that is most of the upload path's CPU. The
/// ceiling in `meter` bounds the same error without bounding the buffers.
pub(crate) fn client_builder(
    concurrent: usize,
    version: HttpVersion,
) -> hyper_util::client::legacy::Builder {
    // Room for every concurrent stream, as in the Go version's
    // MaxIdleConnsPerHost/MaxConnsPerHost tuning. The clients of the transfer
    // workers are built from this builder too, one per worker (see
    // `HttpClient::worker`).
    let mut builder = Client::builder(TokioExecutor::new());
    builder.pool_max_idle_per_host(concurrent + 2);
    // An OpenSSL stream takes a single buffer, so hyper would first copy some
    // 400 KiB of the body into one for it. That gains nothing, because OpenSSL
    // writes one TLS record per call either way.
    if tls::OPENSSL {
        builder.http1_writev(true);
    }

    #[cfg(feature = "http2")]
    if version.has_h2() {
        // Which connection speaks h2 is the connector's to say: TLS reports
        // what ALPN agreed on, and a plain connection under `Http2` says h2
        // itself.
        builder
            .http2_initial_stream_window_size(H2_STREAM_WINDOW)
            .http2_initial_connection_window_size(H2_CONNECTION_WINDOW);
    }
    // A build without the `http2` feature has only HTTP/1.1, and refuses
    // `--http-version 2` before it gets here.
    #[cfg(not(feature = "http2"))]
    let _ = version;
    builder
}

/// The program's HTTP client.
#[derive(Clone)]
pub struct HttpClient {
    inner: Client<MeteredConnector<tls::Connector>, ReqBody>,
    /// What the clients of the workers are built from.
    builder: hyper_util::client::legacy::Builder,
    connector: MeteredConnector<tls::Connector>,
    /// The clients of the transfer workers, by worker, made on first use and
    /// kept until `forget_connections`. See `worker`.
    workers: Arc<std::sync::Mutex<Vec<HttpClient>>>,
    /// What this client's connections have written, which the upload total is
    /// not allowed past; see `meter`.
    wire: Arc<WriteMeter>,
    timeout: Duration,
    user_agent: HeaderValue,
    version: HttpVersion,
    /// HTTP/3, for a client of the test servers. See `for_test_servers`.
    #[cfg(feature = "http3")]
    h3: Option<h3::H3>,
}

impl HttpClient {
    pub fn new(
        bind: BindOptions,
        tls: &tls::Config,
        version: HttpVersion,
        timeout: Duration,
        concurrent: usize,
        user_agent: &str,
    ) -> anyhow::Result<Self> {
        let wire = Arc::new(WriteMeter::new());
        let connector = MeteredConnector::new(tls.connector(bind, version)?, wire.clone());
        let builder = client_builder(concurrent, version);

        Ok(Self {
            inner: builder.build(connector.clone()),
            builder,
            connector,
            workers: Arc::default(),
            wire,
            timeout,
            user_agent: HeaderValue::from_str(user_agent)?,
            version,
            #[cfg(feature = "http3")]
            h3: None,
        })
    }

    /// Makes this the client of the test servers, which is the only one that
    /// speaks HTTP/3: under `--http-version 3`, and under auto where a server
    /// advertises it. The server list and telemetry go over a client without
    /// it, as the Go client sends them over TCP. `out` is where a switch is
    /// told. A build without HTTP/3 has nothing to set up.
    pub fn for_test_servers(
        self,
        bind: BindOptions,
        tls: &tls::Config,
        out: crate::output::Output,
    ) -> anyhow::Result<Self> {
        #[cfg(feature = "http3")]
        {
            let mut client = self;
            if matches!(client.version, HttpVersion::Auto | HttpVersion::Http3) {
                client.h3 = Some(h3::H3::new(
                    tls,
                    bind,
                    client.wire.clone(),
                    client.version == HttpVersion::Auto,
                    client.timeout,
                    out,
                )?);
            }
            Ok(client)
        }
        #[cfg(not(feature = "http3"))]
        {
            let _ = (bind, tls, out);
            Ok(self)
        }
    }

    /// The client of transfer worker `worker`, which opens connections of its
    /// own. HTTP/2 and HTTP/3 would otherwise carry the streams of every
    /// worker over one connection with one congestion window, where HTTP/1.1
    /// opens one per stream. The client is kept until `forget_connections`, so
    /// under HTTP/2 the upload goes on over the connections the download
    /// opened. HTTP/1.1 closes a connection whose transfer was cut off, so
    /// there the upload opens new ones. The Go client keeps a transport per
    /// worker for both reasons. What the connections write still goes to the
    /// same meter. Which servers auto mode reaches over HTTP/3 is shared too,
    /// and outlives the workers.
    pub fn worker(&self, worker: usize) -> Self {
        let mut workers = self.workers.lock().unwrap();
        while workers.len() <= worker {
            workers.push(Self {
                inner: self.builder.build(self.connector.clone()),
                builder: self.builder.clone(),
                connector: self.connector.clone(),
                workers: Arc::default(),
                wire: self.wire.clone(),
                timeout: self.timeout,
                user_agent: self.user_agent.clone(),
                version: self.version,
                #[cfg(feature = "http3")]
                h3: self.h3.as_ref().map(h3::H3::for_worker),
            });
        }
        workers[worker].clone()
    }

    /// Drops the clients of the workers, and their connections with them once
    /// no transfer holds one, and this client's QUIC connections. HTTP/2 and
    /// HTTP/3 keep a connection open after a phase ends, and the workers'
    /// pools have no idle timeout, so each worker would otherwise keep one to
    /// every server of the run.
    pub fn forget_connections(&self) {
        self.workers.lock().unwrap().clear();
        #[cfg(feature = "http3")]
        if let Some(h3) = &self.h3 {
            h3.forget_connections();
        }
    }

    /// What this client's connections have written so far.
    ///
    /// The upload test takes this as the ceiling on what it may report as
    /// sent, which is what lets the connections buffer freely; see `meter`.
    pub fn wire(&self) -> Arc<WriteMeter> {
        self.wire.clone()
    }

    /// The configured per-request timeout (`--timeout`).
    ///
    /// Zero means none, as it does in the Go client, which is what a slow link
    /// needs when the transfer legitimately outlasts any sensible limit.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Runs a request under the configured timeout, or without one when it is
    /// zero.
    async fn with_timeout<T>(
        &self,
        fut: impl std::future::Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        self.until(self.deadline(), fut).await
    }

    /// When the configured timeout runs out if it starts now, or `None` when
    /// it is zero or too far off to represent, as `tokio::time::timeout`
    /// treats it.
    fn deadline(&self) -> Option<tokio::time::Instant> {
        if self.timeout.is_zero() {
            return None;
        }
        tokio::time::Instant::now().checked_add(self.timeout)
    }

    /// Runs `fut` until `deadline`, failing it with the timeout's error after.
    async fn until<T>(
        &self,
        deadline: Option<tokio::time::Instant>,
        fut: impl std::future::Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        let Some(deadline) = deadline else {
            return fut.await;
        };

        tokio::time::timeout_at(deadline, fut)
            .await
            .map_err(|_| anyhow::anyhow!("request timed out after {:?}", self.timeout))?
    }

    /// Sends a request and follows its redirects.
    ///
    /// - 301, 302 and 303 are followed with a GET that has no body and no
    ///   Content-Type.
    /// - 307 and 308 are followed with the same method and body, unless the
    ///   request was made with a [`RequestBody::Stream`]: that cannot be sent
    ///   twice, so the 307 or 308 is returned, even when a 303 has already
    ///   dropped the body.
    /// - Any other status, and a redirect with no Location, is returned.
    /// - The tenth redirect is an error, so at most ten requests go out.
    /// - A URL that is neither http nor https is an error, whether the request
    ///   starts at it or a redirect leads to it.
    ///
    /// All of that is what Go's `http.Client` does. Where this differs:
    /// - A redirect from https to http is an error. Without `--secure`, Go
    ///   follows it and leaves the Referer out, except in the upload test.
    /// - A 307 or 308 that would send a [`RequestBody::Bytes`] to another
    ///   origin (scheme, host or port) is an error, where Go sends the body on.
    /// - No Referer is added to the redirected request.
    pub async fn request(
        &self,
        method: Method,
        url: &Url,
        headers: &[(HeaderName, HeaderValue)],
        body: RequestBody,
    ) -> anyhow::Result<Response<Body>> {
        self.send(method, url, headers, body, true, None).await
    }

    /// `request`, or with `follow` false a single request whose redirect is
    /// returned as its answer. `trace` learns what the request runs over.
    async fn send(
        &self,
        method: Method,
        url: &Url,
        headers: &[(HeaderName, HeaderValue)],
        body: RequestBody,
        follow: bool,
        trace: Option<&ConnectionTrace>,
    ) -> anyhow::Result<Response<Body>> {
        // Go decides this on the original request, not on each hop.
        let replayable = !matches!(body, RequestBody::Stream(_));
        // None once a 301, 302 or 303 has dropped the body.
        let mut body = Some(body);
        let mut url = url.clone();
        let mut method = method;
        let mut sent = 0;
        let mut fell_back = false;

        loop {
            // Go's error. The connectors cannot be left to it: hyper-tls
            // sends every scheme but https as plain HTTP.
            if !matches!(url.scheme(), "http" | "https") {
                bail!("unsupported protocol scheme {:?}", url.scheme());
            }
            let uri = request_uri(&url)?;

            let mut builder = Request::builder().method(method.clone()).uri(uri);
            builder = builder.header(USER_AGENT, self.user_agent.clone());
            for (name, value) in headers {
                // With the body dropped, a Content-Type would describe nothing.
                // Go strips it too, and a strict server or a WAF can refuse a
                // GET that claims one.
                if body.is_none() && name == CONTENT_TYPE {
                    continue;
                }
                builder = builder.header(name.clone(), value.clone());
            }
            if let Some(trace) = trace {
                builder = builder.extension(trace.clone());
            }

            // What Go asks again over the other protocol when auto mode moves
            // a server between TCP and HTTP/3.
            let bodiless_get =
                method == Method::GET && matches!(body, Some(RequestBody::Empty) | None);
            let outgoing = match &mut body {
                Some(RequestBody::Bytes(bytes)) => full_body(bytes.clone()),
                // What stays behind is never sent: a 307 or 308 answering a
                // stream is returned, and a 301, 302 or 303 drops the body.
                Some(RequestBody::Stream(stream)) => std::mem::replace(stream, empty_body()),
                Some(RequestBody::Empty) | None => empty_body(),
            };
            let mut resp = self
                .round_trip(&url, builder.body(outgoing)?, bodiless_get)
                .await?;
            sent += 1;
            fell_back |= resp.extensions().get::<FellBack>().is_some();
            let extensions = resp.extensions_mut();
            if url.scheme() == "https" {
                extensions.insert(Encrypted);
            }
            if sent > 1 {
                extensions.insert(Redirected);
            }
            if fell_back {
                extensions.insert(FellBack);
            }
            if !follow {
                return Ok(resp);
            }

            let keeps_body = match resp.status() {
                StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER => false,
                StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT if replayable => {
                    true
                }
                _ => return Ok(resp),
            };

            let Some(location) = resp.headers().get(LOCATION).filter(|l| !l.is_empty()) else {
                return Ok(resp);
            };
            let location = location.to_str().context("invalid Location header")?;
            let next = url.join(location).context("invalid redirect target")?;

            // Never let a redirect drop TLS. Whoever asked for https asked for
            // it for the whole exchange, and a server that answers one with a
            // Location on http would put the rest of it on the wire in clear.
            // Without --secure, Go follows it without the Referer, except in
            // the upload test.
            if url.scheme() == "https" && next.scheme() == "http" {
                bail!("refusing to follow a redirect from https to http");
            }

            if sent == MAX_REDIRECTS {
                bail!("stopped after {MAX_REDIRECTS} redirects");
            }

            if !keeps_body {
                method = Method::GET;
                body = None;
            } else if matches!(body, Some(RequestBody::Bytes(_))) && !same_origin(&url, &next) {
                // Stricter than Go, which would send the body on: the
                // telemetry POST carries the results, the client's IP address
                // and its ISP, and must not go wherever a redirect points. A
                // request without a body has nothing to give away and is
                // followed, as a server list redirected to https needs.
                bail!(
                    "refusing to send a {method} body to another origin ({} -> {})",
                    origin_of(&url),
                    origin_of(&next)
                );
            }
            url = next;
        }
    }

    /// Sends one request, over what reaches its server.
    async fn round_trip(
        &self,
        url: &Url,
        req: Request<ReqBody>,
        bodiless_get: bool,
    ) -> anyhow::Result<Response<Body>> {
        #[cfg(feature = "http3")]
        {
            if let Some(h3) = &self.h3 {
                // Boxed, as the HTTP/3 future takes several KB that every
                // request would carry otherwise, over TCP too. A debug build
                // then overflows the 1 MiB main thread stack on Windows.
                return Box::pin(self.round_trip_h3(h3, url, req, bodiless_get)).await;
            }
            if self.version == HttpVersion::Http3 {
                bail!("HTTP/3 is set up only for the test servers");
            }
        }
        let _ = (url, bodiless_get);
        self.tcp(req).await
    }

    async fn tcp(&self, mut req: Request<ReqBody>) -> anyhow::Result<Response<Body>> {
        if let Some(trace) = req.extensions().get::<ConnectionTrace>().cloned() {
            trace.set(Traced::Tcp {
                encrypted: req.uri().scheme() == Some(&Scheme::HTTPS),
                connection: capture_connection(&mut req),
            });
        }
        Ok(self.inner.request(req).await?.map(Body::hyper))
    }

    #[cfg(feature = "http3")]
    async fn quic(
        &self,
        h3: &h3::H3,
        url: &Url,
        req: Request<ReqBody>,
    ) -> anyhow::Result<Response<Body>> {
        if let Some(trace) = req.extensions().get::<ConnectionTrace>() {
            trace.set(Traced::Http3);
        }
        h3.request(url, req).await
    }

    /// The Go client's `protoTransport.roundTrip`. Under `--http-version 3`
    /// every request goes over HTTP/3, a failure is printed, and nothing falls
    /// back. Under auto a server stays on TCP until an answer advertises
    /// HTTP/3, and goes back to TCP for good when a request over it fails. A
    /// GET without a body is then asked again over the other protocol, so the
    /// probe reports what the test runs over and a failure costs no request.
    #[cfg(feature = "http3")]
    async fn round_trip_h3(
        &self,
        h3: &h3::H3,
        url: &Url,
        req: Request<ReqBody>,
        bodiless_get: bool,
    ) -> anyhow::Result<Response<Body>> {
        let host = host_key(url);
        if self.version == HttpVersion::Http3 {
            if url.scheme() != "https" {
                let e = anyhow::anyhow!("HTTP/3 requires https, try --secure");
                crate::write_error!("{}\n", h3_failure(&host, &e));
                return Err(e);
            }
            return self
                .quic(h3, url, req)
                .await
                .inspect_err(|e| crate::write_error!("{}\n", h3_failure(&host, e)));
        }
        if self.version != HttpVersion::Auto || url.scheme() != "https" {
            return self.tcp(req).await;
        }

        let mut req = req;
        let mut route = h3.route(&host);
        loop {
            if route == h3::Route::H3 {
                if h3.went_silent(url).await {
                    h3.fall_back(&host, &h3::Silence.into());
                    return self.tcp(req).await.map(fell_back);
                }
                let copy = bodiless_get.then(|| bodiless_copy(&req));
                return match self.quic(h3, url, req).await {
                    Ok(resp) => Ok(resp),
                    Err(e) => {
                        h3.fall_back(&host, &e);
                        match copy {
                            Some(copy) => self.tcp(copy).await.map(fell_back),
                            None => Err(e),
                        }
                    }
                };
            }

            let copy = (route == h3::Route::Unknown && bodiless_get).then(|| bodiless_copy(&req));
            let resp = self.tcp(req).await?;
            if route != h3::Route::Unknown || !h3::advertises_h3(resp.headers(), url) {
                return Ok(resp);
            }
            // Another request may have fallen back meanwhile, for good.
            if h3.advertised(&host) != h3::Route::H3 {
                return Ok(resp);
            }
            let Some(copy) = copy else {
                return Ok(resp);
            };
            drop(resp);
            req = copy;
            route = h3::Route::H3;
        }
    }

    /// Performs a GET request and reads the whole body of a success.
    pub async fn get_bytes(&self, url: &Url) -> anyhow::Result<(StatusCode, Bytes)> {
        let fut = async {
            let resp = self
                .request(Method::GET, url, &[], RequestBody::Empty)
                .await?;
            success_body(resp, MAX_BUFFERED_RESPONSE).await
        };

        self.with_timeout(fut).await
    }

    /// Fetches a URL and discards the body, returning the status.
    ///
    /// For requests whose body is never read -- the latency probe fires one of
    /// these `count` times per server -- so a server cannot make the client
    /// hold what it sends.
    pub async fn get_drained(&self, url: &Url) -> anyhow::Result<(StatusCode, ConnectionFacts)> {
        let fut = async {
            let resp = self
                .request(Method::GET, url, &[], RequestBody::Empty)
                .await?;
            let status = resp.status();
            let mut facts = ConnectionFacts::of(&resp);
            if let Err(e) = drain_body(resp.into_body()).await {
                // The next request goes over TCP, so this is not the end.
                if !e.downcast_ref().is_some_and(BodyError::is_silence) {
                    return Err(e);
                }
                facts.fell_back = true;
            }
            Ok::<_, anyhow::Error>((status, facts))
        };

        self.with_timeout(fut).await
    }

    /// Fetches a URL, keeping at most the first `limit` bytes of the body.
    ///
    /// Enough to tell an empty body from a full one and to quote what came
    /// back, without letting its size decide what that costs: reading stops
    /// once `limit` bytes are kept, so an endless body returns too, with no
    /// timeout set. The rest is dropped unread, which closes an HTTP/1.1
    /// connection instead of returning it to the pool. The backend probe can
    /// afford that, because a body at all already marks the backend down.
    ///
    /// The timeout covers the response and its body together, as Go's client
    /// timeout does. Once the response is in, a body that fails or runs out of
    /// time is reported in the result, so its status is not lost. A body that
    /// stalls short of the limit holds the call until the timeout, and for
    /// good with no timeout set, as it holds Go's client.
    pub async fn get_prefix(&self, url: &Url, limit: usize) -> anyhow::Result<Prefix> {
        let deadline = self.deadline();
        let resp = self
            .until(
                deadline,
                self.request(Method::GET, url, &[], RequestBody::Empty),
            )
            .await?;
        let status = resp.status();
        let facts = ConnectionFacts::of(&resp);
        let mut body = BytesMut::new();
        let body_error = self
            .until(deadline, body_prefix(resp.into_body(), limit, &mut body))
            .await
            .err();

        Ok(Prefix {
            status,
            body: body.freeze(),
            body_error,
            facts,
        })
    }

    /// Posts a body and reads the whole answer to a success, used for telemetry.
    pub async fn post_bytes(
        &self,
        url: &Url,
        content_type: &str,
        body: Bytes,
    ) -> anyhow::Result<(StatusCode, Bytes)> {
        let headers = vec![(CONTENT_TYPE, HeaderValue::from_str(content_type)?)];
        let fut = async {
            let resp = self
                .request(Method::POST, url, &headers, RequestBody::Bytes(body))
                .await?;
            success_body(resp, MAX_TELEMETRY_RESPONSE).await
        };

        self.with_timeout(fut).await
    }

    /// Sends a request without buffering the response body, for the transfer tests.
    pub async fn send_streaming(
        &self,
        method: Method,
        url: &Url,
        body: RequestBody,
    ) -> anyhow::Result<Response<Body>> {
        // Speed tests must measure the wire, not a decompressed stream.
        let headers = vec![(ACCEPT_ENCODING, HeaderValue::from_static("identity"))];
        self.request(method, url, &headers, body).await
    }

    /// `send_streaming` without following a redirect: the redirect is the
    /// answer. For the upload, whose body a 301, 302 or 303 would drop and a
    /// 307 or 308 cannot have sent again. `trace` learns what the request
    /// runs over.
    pub async fn send_streaming_once(
        &self,
        method: Method,
        url: &Url,
        body: RequestBody,
        trace: Option<&ConnectionTrace>,
    ) -> anyhow::Result<Response<Body>> {
        let headers = vec![(ACCEPT_ENCODING, HeaderValue::from_static("identity"))];
        self.send(method, url, &headers, body, false, trace).await
    }
}

#[cfg(test)]
mod facts_tests {
    use super::*;

    /// The facts must come off the response the request was served on, which
    /// is how they end up describing that connection rather than another.
    #[test]
    fn facts_are_read_from_the_response_a_request_was_served_on() {
        let peer: std::net::SocketAddr = "192.0.2.7:443".parse().unwrap();
        let mut resp = Response::new(());
        resp.extensions_mut().insert(connector::PeerAddr(peer));
        resp.extensions_mut().insert(TlsFacts {
            version: "TLS 1.3".into(),
            cipher: "TLS_AES_128_GCM_SHA256".into(),
        });

        let facts = ConnectionFacts::of(&resp);
        assert_eq!(facts.peer, Some(peer));
        let tls = facts
            .tls
            .expect("the TLS pair travelled with the connection");
        assert_eq!(tls.version, "TLS 1.3");
        assert_eq!(tls.cipher, "TLS_AES_128_GCM_SHA256");
    }

    /// A plain HTTP response carries no TLS pair, and the report must then
    /// leave the field out rather than invent one.
    #[test]
    fn a_response_without_tls_reports_none() {
        let resp = Response::new(());
        let facts = ConnectionFacts::of(&resp);
        assert!(facts.tls.is_none());
        assert!(facts.peer.is_none());
    }
}

#[cfg(test)]
mod origin_tests {
    use super::*;

    /// Resolves `location` against `from` as `request` does, and says whether
    /// a body may follow it there.
    fn body_may_follow(from: &str, location: &str) -> bool {
        let from = Url::parse(from).unwrap();
        let next = from.join(location).unwrap();
        let same = same_origin(&from, &next);
        assert_eq!(
            same,
            same_origin(&next, &from),
            "{from} and {next} compare differently the other way round"
        );
        same
    }

    #[test]
    fn locations_on_the_same_origin() {
        for (from, location) in [
            // Relative references keep the scheme, host and port.
            ("http://example.com/a/b", "/next"),
            ("http://example.com/a/b", "next"),
            ("http://example.com/a/b", "../next"),
            ("http://example.com/a/b", "?again=1"),
            ("http://example.com:8080/a/b", "//example.com:8080/next"),
            ("http://example.com/a/b", "http:next"),
            // The default port, written out or not, on either side.
            ("http://example.com/", "http://example.com:80/next"),
            ("http://example.com:80/", "http://example.com/next"),
            ("https://example.com/", "https://example.com:443/next"),
            ("https://example.com:443/", "https://example.com/next"),
            ("http://example.com:8080/", "http://example.com:8080/next"),
            // Scheme and host are lowercased when a URL is parsed.
            ("http://example.com/", "http://EXAMPLE.com/next"),
            ("http://Example.COM/", "http://example.com/next"),
            ("http://example.com/", "HTTP://example.com/next"),
            // So are the other spellings of one host made one.
            ("http://example.com/", "http://ex%61mple.com/next"),
            (
                "http://xn--bcher-kva.example/",
                "http://b\u{fc}cher.example/next",
            ),
            ("http://127.0.0.1/", "http://127.1/next"),
            ("http://127.0.0.1/", "http://0x7f.0.0.1/next"),
            ("http://127.0.0.1/", "http://2130706433/next"),
            ("http://[::1]:8080/", "http://[::1]:8080/next"),
            ("http://[::1]:8080/", "http://[0:0:0:0:0:0:0:1]:8080/next"),
            ("http://[2001:db8::a]/", "http://[2001:DB8:0::A]:80/next"),
            // User information is no part of an origin: the host is the same.
            ("http://example.com/", "http://user:secret@example.com/next"),
            ("http://user@example.com/", "http://example.com/next"),
            // The host ends where the path, query or fragment begins, and a
            // backslash begins the path as a slash does.
            ("http://example.com/", "http://example.com/@example.org/"),
            ("http://example.com/", "http://example.com?@example.org/"),
            ("http://example.com/", "http://example.com#@example.org/"),
            ("http://example.com/", "http://example.com\\@example.org/"),
        ] {
            assert!(
                body_may_follow(from, location),
                "{from} -> {location} left the origin"
            );
        }
    }

    #[test]
    fn locations_on_another_origin() {
        for (from, location) in [
            // Another scheme, with the port written out or not.
            ("http://example.com/", "https://example.com/next"),
            ("https://example.com/", "http://example.com/next"),
            ("http://example.com/", "https://example.com:80/next"),
            ("https://example.com/", "http://example.com:443/next"),
            ("http://example.com/", "https:/next"),
            ("http://example.com/", "ftp://example.com/next"),
            ("http://example.com/", "file:///etc/passwd"),
            ("http://example.com/", "data:text/plain,next"),
            // Another port.
            ("http://example.com/", "http://example.com:8080/next"),
            ("http://example.com:8080/", "http://example.com/next"),
            ("http://example.com:8080/", "http://example.com:8081/next"),
            ("http://example.com/", "http://example.com:443/next"),
            ("https://example.com/", "https://example.com:80/next"),
            ("http://[::1]:8080/", "http://[::1]:8081/next"),
            // Another host.
            ("http://example.com/", "http://example.org/next"),
            ("http://example.com/", "http://www.example.com/next"),
            ("http://example.com/", "//example.org/next"),
            ("http://[::1]/", "http://[::2]/next"),
            // A trailing dot is kept, a name is not the address it resolves
            // to, and an IPv4-mapped address is not the IPv4 address.
            ("http://example.com/", "http://example.com./next"),
            ("http://127.0.0.1/", "http://localhost/next"),
            ("http://127.0.0.1/", "http://[::ffff:127.0.0.1]/next"),
            ("http://127.0.0.1/", "http://[::1]/next"),
            // The host is what follows the user information, and backslashes
            // count as slashes.
            ("http://example.com/", "http://example.com@example.org/next"),
            (
                "http://example.com/",
                "http://example.com:80@example.org/next",
            ),
            ("http://example.com/", "/\\example.org/next"),
            ("http://example.com/", "\\\\example.org/next"),
        ] {
            assert!(
                !body_may_follow(from, location),
                "{from} -> {location} stayed on the origin"
            );
        }
    }

    /// `request` turns these into an error before anything is sent on.
    #[test]
    fn locations_that_are_no_url() {
        let from = Url::parse("http://example.com/").unwrap();
        for location in [
            "http://",
            "http://[::1",
            "http://[::1]:port/",
            "http://exa mple.com/",
            "http://example.com:65536/",
            "http://user@/next",
        ] {
            assert!(from.join(location).is_err(), "{location} parsed");
        }
    }
}

#[cfg(test)]
mod request_tests {
    use super::*;

    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const TIMEOUT: Duration = Duration::from_secs(10);

    /// A request as a test server received it.
    #[derive(Clone, Debug, Default)]
    struct Seen {
        method: String,
        path: String,
        content_type: Option<String>,
        authorization: Option<String>,
        body: Vec<u8>,
    }

    type Log = Arc<Mutex<Vec<Seen>>>;
    type Answer = Arc<dyn Fn(&Seen) -> String + Send + Sync>;

    fn client(timeout: Duration) -> HttpClient {
        HttpClient::new(
            BindOptions::default(),
            &crate::http::TlsConfig::new(&TlsSettings {
                ca_cert: None,
                skip_verify: true,
            })
            .unwrap(),
            crate::http::HttpVersion::Http1,
            timeout,
            1,
            "test",
        )
        .unwrap()
    }

    /// A response head with an empty body.
    fn reply(status: u16, location: Option<&str>) -> String {
        let location = location
            .map(|l| format!("Location: {l}\r\n"))
            .unwrap_or_default();
        format!(
            "HTTP/1.1 {status} Test\r\n{location}Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    /// What a request head says: the request without its body, and how long
    /// that body is.
    fn parse_head(head: &[u8]) -> (Seen, usize) {
        let head = String::from_utf8_lossy(head);
        let mut lines = head.lines();
        let mut start = lines.next().unwrap_or_default().split_whitespace();
        let mut seen = Seen {
            method: start.next().unwrap_or_default().to_string(),
            path: start.next().unwrap_or_default().to_string(),
            ..Seen::default()
        };
        let mut length = 0;
        for (name, value) in lines.filter_map(|l| l.split_once(':')) {
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-type") {
                seen.content_type = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("authorization") {
                seen.authorization = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("content-length") {
                length = value.parse().unwrap_or(0);
            }
        }
        (seen, length)
    }

    /// Reads one request: its head and a body of the declared Content-Length.
    async fn read_request(stream: &mut TcpStream) -> io::Result<Seen> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_len = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buf.extend_from_slice(&chunk[..n]);
        };

        let (mut seen, length) = parse_head(&buf[..head_len]);
        seen.body = buf.split_off(head_len);
        while seen.body.len() < length {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            seen.body.extend_from_slice(&chunk[..n]);
        }
        Ok(seen)
    }

    /// A listener on `addr` and the URL it is reached at.
    async fn listen(addr: &str) -> io::Result<(TcpListener, Url)> {
        let listener = TcpListener::bind(addr).await?;
        let url = Url::parse(&format!("http://{}/", listener.local_addr()?)).unwrap();
        Ok((listener, url))
    }

    /// Serves one request per connection on `listener`, logging each before
    /// answering it with `answer`.
    fn serve_on(listener: TcpListener, answer: Answer, log: Log) {
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (answer, log) = (answer.clone(), log.clone());
                tokio::spawn(async move {
                    let Ok(req) = read_request(&mut stream).await else {
                        return;
                    };
                    let response = answer(&req);
                    log.lock().unwrap().push(req);
                    let _ = stream.write_all(response.as_bytes()).await;
                    // Let the client hang up first, so closing cannot reset
                    // the response away.
                    let mut rest = [0u8; 1024];
                    while matches!(stream.read(&mut rest).await, Ok(n) if n > 0) {}
                });
            }
        });
    }

    /// Serves on a local port as `serve_on` does. Returns the server's URL
    /// and its log.
    async fn serve(answer: impl Fn(&Seen) -> String + Send + Sync + 'static) -> (Url, Log) {
        let (listener, url) = listen("127.0.0.1:0").await.unwrap();
        let log = Log::default();
        serve_on(listener, Arc::new(answer), log.clone());
        (url, log)
    }

    fn requests(log: &Log) -> Vec<Seen> {
        log.lock().unwrap().clone()
    }

    const BODY: &[u8] = b"results";

    /// Posts `BODY` the way the telemetry upload does.
    async fn post(url: &Url) -> anyhow::Result<(StatusCode, Bytes)> {
        client(TIMEOUT)
            .post_bytes(url, "text/plain", Bytes::from_static(BODY))
            .await
    }

    /// The host and port of a test server's URL, as a Location spells them.
    fn authority(url: &Url) -> String {
        format!("{}:{}", url.host_str().unwrap(), url.port().unwrap())
    }

    /// The method and path of each logged request, and whether it had a body.
    fn summary(log: &Log) -> Vec<(String, String, bool)> {
        requests(log)
            .into_iter()
            .map(|r| (r.method, r.path, !r.body.is_empty()))
            .collect()
    }

    fn posted(path: &str) -> (String, String, bool) {
        ("POST".into(), path.into(), true)
    }

    fn got(path: &str) -> (String, String, bool) {
        ("GET".into(), path.into(), false)
    }

    /// Asserts that `result` is the refusal to send a body to another origin.
    fn assert_refused(result: anyhow::Result<(StatusCode, Bytes)>, what: &str) {
        let err = match result {
            Ok((status, _)) => panic!("{what}: the body was sent on, ending in {status}"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("another origin"),
            "{what}: {err:#}"
        );
    }

    #[tokio::test]
    async fn a_301_302_or_303_turns_a_post_into_a_get_without_body_or_content_type() {
        for status in [301, 302, 303] {
            let (url, log) = serve(move |req| match req.path.as_str() {
                "/start" => reply(status, Some("/next")),
                _ => reply(200, None),
            })
            .await;

            let (got, _) = client(TIMEOUT)
                .post_bytes(
                    &url.join("start").unwrap(),
                    "text/plain",
                    Bytes::from_static(b"results"),
                )
                .await
                .unwrap();

            assert_eq!(got, StatusCode::OK, "{status} was not followed");
            let seen = requests(&log);
            assert_eq!(seen.len(), 2, "{status}: {seen:?}");
            assert_eq!(seen[0].method, "POST");
            assert_eq!(seen[0].body, b"results");
            assert_eq!(seen[0].content_type.as_deref(), Some("text/plain"));
            assert_eq!(
                (seen[1].method.as_str(), seen[1].path.as_str()),
                ("GET", "/next")
            );
            assert!(seen[1].body.is_empty(), "{status} kept the body");
            assert_eq!(seen[1].content_type, None, "{status} kept the Content-Type");
        }
    }

    #[tokio::test]
    async fn a_307_or_308_sends_a_bytes_body_again_to_the_same_origin() {
        for status in [307, 308] {
            let (url, log) = serve(move |req| match req.path.as_str() {
                "/start" => reply(status, Some("/next")),
                _ => reply(200, None),
            })
            .await;

            let (got, _) = client(TIMEOUT)
                .post_bytes(
                    &url.join("start").unwrap(),
                    "text/plain",
                    Bytes::from_static(b"results"),
                )
                .await
                .unwrap();

            assert_eq!(got, StatusCode::OK, "{status} was not followed");
            let seen = requests(&log);
            assert_eq!(seen.len(), 2, "{status}: {seen:?}");
            assert_eq!(
                (seen[1].method.as_str(), seen[1].path.as_str()),
                ("POST", "/next")
            );
            assert_eq!(seen[1].body, b"results", "{status} lost the body");
            assert_eq!(seen[1].content_type.as_deref(), Some("text/plain"));
        }
    }

    /// Stricter than Go on purpose: a body is not sent to another origin. A
    /// request without one is still followed there.
    #[tokio::test]
    async fn a_307_or_308_does_not_send_a_body_to_another_origin() {
        for status in [307, 308] {
            let (other, other_log) = serve(|_| reply(200, None)).await;
            let target = other.join("next").unwrap().to_string();
            let (url, _) = serve(move |_| reply(status, Some(&target))).await;
            let client = client(TIMEOUT);

            let err = client
                .post_bytes(&url, "text/plain", Bytes::from_static(b"results"))
                .await
                .expect_err("the body was allowed to another origin");
            assert!(
                err.to_string().contains("another origin"),
                "{status}: {err:#}"
            );
            assert!(
                requests(&other_log).is_empty(),
                "{status} reached the other origin"
            );

            let (got, _) = client.get_bytes(&url).await.unwrap();
            assert_eq!(
                got,
                StatusCode::OK,
                "{status} without a body was not followed"
            );
            assert_eq!(requests(&other_log)[0].method, "GET");
        }
    }

    /// An absolute Location naming the origin the request went to is as good
    /// as a relative one, however it spells that origin. User information is
    /// no part of an origin and is sent nowhere: no Authorization header is
    /// made of it, where Go would make one.
    #[tokio::test]
    async fn a_307_or_308_sends_a_body_to_any_spelling_of_the_same_origin() {
        let (listener, url) = listen("127.0.0.1:0").await.unwrap();
        let host = authority(&url);
        let cases = [
            ("/next".to_string(), "/next"),
            ("next".to_string(), "/a/b/next"),
            ("../next".to_string(), "/a/next"),
            ("?again=1".to_string(), "/a/b/start?again=1"),
            (format!("http://{host}/next"), "/next"),
            (format!("HTTP://{host}/next"), "/next"),
            (format!("//{host}/next"), "/next"),
            (format!("http://user:secret@{host}/next"), "/next"),
        ];
        let locations: Vec<String> = cases.iter().map(|(l, _)| l.clone()).collect();
        let log = Log::default();
        let answer = move |req: &Seen| match req.path.strip_prefix("/a/b/start?case=") {
            Some(case) => {
                let (status, i) = case.split_once('-').unwrap();
                let location = &locations[i.parse::<usize>().unwrap()];
                reply(status.parse().unwrap(), Some(location))
            }
            None => reply(200, None),
        };
        serve_on(listener, Arc::new(answer), log.clone());

        for status in [307, 308] {
            for (i, (location, path)) in cases.iter().enumerate() {
                log.lock().unwrap().clear();
                let start = format!("/a/b/start?case={status}-{i}");

                let (got, _) = post(&url.join(&start).unwrap())
                    .await
                    .unwrap_or_else(|e| panic!("{status} to {location}: {e:#}"));

                assert_eq!(got, StatusCode::OK, "{status} to {location}");
                assert_eq!(
                    summary(&log),
                    [posted(&start), posted(path)],
                    "{status} to {location}"
                );
                let seen = requests(&log);
                assert_eq!(seen[1].body, BODY, "{status} to {location}");
                assert_eq!(seen[1].content_type.as_deref(), Some("text/plain"));
                assert_eq!(seen[1].authorization, None, "{status} to {location}");
            }
        }
    }

    /// Go turns the user information of a URL into an Authorization header.
    /// Here it is dropped, from the URL a request starts at as well, so a
    /// Location cannot make the client send credentials either.
    #[tokio::test]
    async fn user_information_in_a_url_is_not_sent() {
        let (url, log) = serve(|_| reply(200, None)).await;
        let mut with_user = url.clone();
        with_user.set_username("user").unwrap();
        with_user.set_password(Some("secret")).unwrap();

        let (got, _) = client(TIMEOUT).get_bytes(&with_user).await.unwrap();

        assert_eq!(got, StatusCode::OK);
        assert_eq!(requests(&log)[0].authorization, None);
    }

    /// HTTP/2 sends the authority of the URI as it is, so the user
    /// information must be gone from the URI itself, not only from what
    /// HTTP/1.1 writes.
    #[test]
    fn a_request_uri_carries_no_user_information() {
        for url in [
            "https://user:secret@example.com:8443/path?q=1",
            "https://user@example.com:8443/path?q=1",
            "https://:secret@example.com:8443/path?q=1",
        ] {
            let uri = request_uri(&Url::parse(url).unwrap()).unwrap();

            assert_eq!(
                uri.to_string(),
                "https://example.com:8443/path?q=1",
                "{url}"
            );
        }
    }

    /// The values the Go client takes, spelled exactly as it takes them.
    #[test]
    fn http_versions_are_read_as_the_go_client_reads_them() {
        assert_eq!(HttpVersion::parse("auto").unwrap(), HttpVersion::Auto);
        assert_eq!(HttpVersion::parse("1.1").unwrap(), HttpVersion::Http1);
        assert_eq!(HttpVersion::parse("1").unwrap(), HttpVersion::Http1);
        #[cfg(feature = "http2")]
        assert_eq!(HttpVersion::parse("2").unwrap(), HttpVersion::Http2);
        #[cfg(feature = "http3")]
        assert_eq!(HttpVersion::parse("3").unwrap(), HttpVersion::Http3);
        #[cfg(not(feature = "http3"))]
        assert!(HttpVersion::parse("3").is_err());
        for refused in ["4", "3.0", "1.0", "2.0", "AUTO", "", " 1.1"] {
            assert!(HttpVersion::parse(refused).is_err(), "{refused:?}");
        }
    }

    /// Every way of naming another origin is refused before anything is sent
    /// there, including the ones that only look like the first origin.
    #[tokio::test]
    async fn a_307_or_308_does_not_send_a_body_to_any_spelling_of_another_origin() {
        let (other, other_log) = serve(|_| reply(200, None)).await;
        let (listener, url) = listen("127.0.0.1:0").await.unwrap();
        let (host, port) = (authority(&url), url.port().unwrap());
        let elsewhere = authority(&other);
        let locations = [
            // Another port, spelled in full and relative to the scheme.
            format!("http://{elsewhere}/next"),
            format!("//{elsewhere}/next"),
            // Backslashes are read as slashes, so these name a host too.
            format!("/\\{elsewhere}/next"),
            format!("\\\\{elsewhere}/next"),
            // The first origin as the user information of another.
            format!("http://{host}@{elsewhere}/next"),
            // The same host and port under another scheme.
            format!("https://{host}/next"),
            format!("ftp://{host}/next"),
            // The same port of the same machine under another name.
            format!("http://localhost:{port}/next"),
            format!("http://[::ffff:127.0.0.1]:{port}/next"),
        ];
        let sent = locations.clone();
        let log = Log::default();
        let answer = move |req: &Seen| match req.path.strip_prefix("/start?case=") {
            Some(case) => {
                let (status, i) = case.split_once('-').unwrap();
                let location = &sent[i.parse::<usize>().unwrap()];
                reply(status.parse().unwrap(), Some(location))
            }
            None => reply(200, None),
        };
        serve_on(listener, Arc::new(answer), log.clone());

        for status in [307, 308] {
            for (i, location) in locations.iter().enumerate() {
                log.lock().unwrap().clear();
                let start = format!("/start?case={status}-{i}");

                let result = post(&url.join(&start).unwrap()).await;

                assert_refused(result, &format!("{status} to {location}"));
                assert_eq!(summary(&log), [posted(&start)], "{status} to {location}");
                assert_eq!(summary(&other_log), [], "{status} to {location}");
            }
        }
    }

    /// The scheme or the port alone can make another origin, so the error
    /// names both origins in full. It was the two hosts, which then read the
    /// same. Nothing else of the Location is repeated.
    #[tokio::test]
    async fn a_refused_redirect_names_both_origins() {
        let (listener, url) = listen("127.0.0.1:0").await.unwrap();
        let host = authority(&url);
        let cases = [
            (format!("https://{host}/next"), format!("https://{host}")),
            (
                "https://user:secret@LOCALHOST:443/next?secret".to_string(),
                "https://localhost".to_string(),
            ),
            ("//[::1]:81/next".to_string(), "http://[::1]:81".to_string()),
        ];
        let locations: Vec<String> = cases.iter().map(|(l, _)| l.clone()).collect();
        let answer = move |req: &Seen| {
            let i: usize = req.path[1..].parse().unwrap();
            reply(307, Some(&locations[i]))
        };
        serve_on(listener, Arc::new(answer), Log::default());

        for (i, (location, origin)) in cases.iter().enumerate() {
            let err = post(&url.join(&i.to_string()).unwrap())
                .await
                .expect_err(location);
            assert_eq!(
                err.to_string(),
                format!(
                    "refusing to send a POST body to another origin (http://{host} -> {origin})"
                )
            );
        }
    }

    /// The same over IPv6, where one address has several spellings.
    #[tokio::test]
    async fn a_307_or_308_compares_ipv6_origins_by_address_and_port() {
        let (Ok((listener, url)), Ok((other_listener, other))) =
            (listen("[::1]:0").await, listen("[::1]:0").await)
        else {
            eprintln!("skipped: cannot listen on [::1]");
            return;
        };
        let (port, other_port) = (url.port().unwrap(), other.port().unwrap());
        let other_log = Log::default();
        serve_on(
            other_listener,
            Arc::new(|_: &Seen| reply(200, None)),
            other_log.clone(),
        );
        let same = [
            format!("http://[::1]:{port}/next"),
            format!("http://[0:0:0:0:0:0:0:1]:{port}/next"),
            format!("http://[0000::0001]:{port}/next"),
        ];
        let different = [
            format!("http://[::1]:{other_port}/next"),
            format!("http://[0:0:0:0:0:0:0:1]:{other_port}/next"),
            format!("http://127.0.0.1:{port}/next"),
        ];
        let locations: Vec<String> = same.iter().chain(&different).cloned().collect();
        let log = Log::default();
        let answer = move |req: &Seen| match req.path.strip_prefix("/start?case=") {
            Some(case) => {
                let (status, i) = case.split_once('-').unwrap();
                let location = &locations[i.parse::<usize>().unwrap()];
                reply(status.parse().unwrap(), Some(location))
            }
            None => reply(200, None),
        };
        serve_on(listener, Arc::new(answer), log.clone());

        for status in [307, 308] {
            for (i, location) in same.iter().chain(&different).enumerate() {
                log.lock().unwrap().clear();
                let start = format!("/start?case={status}-{i}");

                let result = post(&url.join(&start).unwrap()).await;

                if i < same.len() {
                    let (got, _) =
                        result.unwrap_or_else(|e| panic!("{status} to {location}: {e:#}"));
                    assert_eq!(got, StatusCode::OK, "{status} to {location}");
                    assert_eq!(
                        summary(&log),
                        [posted(&start), posted("/next")],
                        "{status} to {location}"
                    );
                } else {
                    assert_refused(result, &format!("{status} to {location}"));
                    assert_eq!(summary(&log), [posted(&start)], "{status} to {location}");
                }
                assert_eq!(summary(&other_log), [], "{status} to {location}");
            }
        }
    }

    /// Listeners on one port of both loopback addresses, or of 127.0.0.1 alone
    /// where ::1 is unavailable, so that `localhost` leads here whichever of
    /// its addresses is dialled.
    async fn listen_on_localhost() -> (Vec<TcpListener>, u16) {
        loop {
            let (v4, url) = listen("127.0.0.1:0").await.unwrap();
            let port = url.port().unwrap();
            match TcpListener::bind(("::1", port)).await {
                Ok(v6) => return (vec![v4, v6], port),
                // Someone else has that port of ::1: take another.
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                Err(_) => return (vec![v4], port),
            }
        }
    }

    /// A host name is lowercased when a URL is parsed, so its case cannot make
    /// another origin of it.
    #[tokio::test]
    async fn a_307_or_308_ignores_the_case_of_a_host_name() {
        let (listeners, port) = listen_on_localhost().await;
        let ours: Vec<std::net::IpAddr> = listeners
            .iter()
            .map(|l| l.local_addr().unwrap().ip())
            .collect();
        let resolved: Vec<std::net::IpAddr> = tokio::net::lookup_host(("localhost", port))
            .await
            .map(|found| found.map(|a| a.ip()).collect())
            .unwrap_or_default();
        if resolved.is_empty() || !resolved.iter().all(|ip| ours.contains(ip)) {
            eprintln!("skipped: localhost resolves to {resolved:?}, listening on {ours:?}");
            return;
        }

        let log = Log::default();
        let answer: Answer = Arc::new(move |req: &Seen| match req.path.as_str() {
            "/307" => reply(307, Some(&format!("http://LOCALHOST:{port}/next"))),
            "/308" => reply(308, Some(&format!("http://LocalHost:{port}/next"))),
            _ => reply(200, None),
        });
        for listener in listeners {
            serve_on(listener, answer.clone(), log.clone());
        }

        for start in ["/307", "/308"] {
            log.lock().unwrap().clear();
            let url = Url::parse(&format!("http://localhost:{port}{start}")).unwrap();

            let (got, _) = post(&url).await.unwrap();

            assert_eq!(got, StatusCode::OK, "from {start}");
            assert_eq!(summary(&log), [posted(start), posted("/next")]);
        }
    }

    /// With a body to send again, a Location that is missing or empty makes
    /// the redirect the response, and one that is no URL makes it an error.
    /// Nothing is sent on in either case.
    #[tokio::test]
    async fn a_307_or_308_with_a_body_and_no_usable_location_goes_nowhere() {
        const BROKEN: [&str; 5] = [
            "http://[::1",
            "http://exa mple.com/",
            "http://127.0.0.1:65536/",
            "http://user@/next",
            "http://",
        ];
        let (url, log) = serve(|req| {
            let (status, case) = req.path[1..].split_once('-').unwrap();
            let status = status.parse().unwrap();
            match case {
                "missing" => reply(status, None),
                "empty" => reply(status, Some("")),
                // Not the visible ASCII a header value is read as text from.
                "unreadable" => reply(status, Some("/n\u{e9}xt")),
                i => reply(status, Some(BROKEN[i.parse::<usize>().unwrap()])),
            }
        })
        .await;

        for status in [307, 308] {
            for case in ["missing", "empty"] {
                let (got, _) = post(&url.join(&format!("{status}-{case}")).unwrap())
                    .await
                    .unwrap();
                assert_eq!(got.as_u16(), status, "{case} Location");
            }

            let err = post(&url.join(&format!("{status}-unreadable")).unwrap())
                .await
                .expect_err("a Location that is not ASCII was followed");
            assert_eq!(err.to_string(), "invalid Location header");

            for (i, location) in BROKEN.iter().enumerate() {
                let err = post(&url.join(&format!("{status}-{i}")).unwrap())
                    .await
                    .expect_err(location);
                assert_eq!(err.to_string(), "invalid redirect target", "{location}");
            }
        }
        let seen = summary(&log);
        assert_eq!(seen.len(), 2 * (3 + BROKEN.len()), "{seen:?}");
        assert!(seen.iter().all(|(_, path, _)| path != "/next"), "{seen:?}");
    }

    /// Each hop is judged against the one before it, so a redirect that stays
    /// on the origin first does not open the way to another origin after it.
    #[tokio::test]
    async fn a_307_or_308_chain_stops_where_it_leaves_the_origin() {
        for status in [307, 308] {
            let (third, third_log) = serve(|_| reply(200, None)).await;
            let (second, second_log) = {
                let target = third.join("third").unwrap().to_string();
                serve(move |_| reply(status, Some(&target))).await
            };
            let target = second.join("second").unwrap().to_string();
            let (first, first_log) = serve(move |req| match req.path.as_str() {
                "/start" => reply(status, Some("/hop")),
                "/hop" => reply(status, Some("/again")),
                _ => reply(status, Some(&target)),
            })
            .await;

            let result = post(&first.join("start").unwrap()).await;

            assert_refused(result, &format!("a {status} chain"));
            assert_eq!(
                summary(&first_log),
                [posted("/start"), posted("/hop"), posted("/again")],
                "{status}"
            );
            assert_eq!(summary(&second_log), [], "{status}");
            assert_eq!(summary(&third_log), [], "{status}");
        }
    }

    /// As in Go: a 301, 302 or 303 may lead anywhere, because what follows it
    /// is a GET with nothing of the POST in it, and that stays so when a 307
    /// or 308 comes next. The body is gone, not held back.
    #[tokio::test]
    async fn a_301_302_or_303_drops_the_body_for_the_rest_of_the_chain() {
        for status in [301, 302, 303] {
            for then in [307, 308] {
                let (third, third_log) = serve(|_| reply(200, None)).await;
                let (second, second_log) = {
                    let target = third.join("third").unwrap().to_string();
                    serve(move |_| reply(then, Some(&target))).await
                };
                let target = second.join("second").unwrap().to_string();
                let (first, first_log) = serve(move |_| reply(status, Some(&target))).await;

                let (end, _) = post(&first.join("start").unwrap())
                    .await
                    .unwrap_or_else(|e| panic!("{status} then {then}: {e:#}"));

                assert_eq!(end, StatusCode::OK, "{status} then {then}");
                assert_eq!(summary(&first_log), [posted("/start")]);
                assert_eq!(summary(&second_log), [got("/second")], "{status}");
                assert_eq!(summary(&third_log), [got("/third")], "{then}");
                for seen in requests(&second_log).iter().chain(&requests(&third_log)) {
                    assert_eq!(seen.content_type, None, "{status} then {then}");
                }
            }
        }
    }

    /// Only http and https are requested, wherever the URL comes from. Left
    /// to the connector, the native-tls build sent these as plain HTTP.
    #[tokio::test]
    async fn a_url_of_another_scheme_is_an_error() {
        let (other, other_log) = serve(|_| reply(200, None)).await;
        let client = client(TIMEOUT);

        for scheme in ["ftp", "ws", "gopher"] {
            let target = format!("{scheme}://{}/next", authority(&other));
            let expected = format!("unsupported protocol scheme {scheme:?}");

            let (url, log) = serve({
                let target = target.clone();
                move |_| reply(302, Some(&target))
            })
            .await;
            let err = client
                .get_bytes(&url)
                .await
                .expect_err("the redirect was followed");
            assert_eq!(err.to_string(), expected);
            assert_eq!(summary(&log), [got("/")]);

            let err = client
                .get_bytes(&Url::parse(&target).unwrap())
                .await
                .expect_err("the URL was requested");
            assert_eq!(err.to_string(), expected);

            assert_eq!(summary(&other_log), [], "{scheme}");
        }
    }

    /// A stream cannot be sent twice, so its 307 or 308 is the response. Go
    /// judges the original request, so that holds after a 303 dropped it too.
    #[tokio::test]
    async fn a_307_or_308_answering_a_stream_body_is_returned() {
        for status in [307, 308] {
            let (url, log) = serve(move |req| match req.path.as_str() {
                "/upload" => reply(status, Some("/elsewhere")),
                "/see-other" => reply(303, Some("/upload")),
                _ => reply(200, None),
            })
            .await;
            let client = client(TIMEOUT);
            let stream = || RequestBody::Stream(full_body(Bytes::from_static(b"upload")));

            for (start, sent) in [("upload", 1), ("see-other", 2)] {
                log.lock().unwrap().clear();
                let resp = client
                    .send_streaming(Method::POST, &url.join(start).unwrap(), stream())
                    .await
                    .unwrap();

                assert_eq!(resp.status().as_u16(), status, "from /{start}");
                let seen = requests(&log);
                assert_eq!(seen.len(), sent, "from /{start}: {seen:?}");
                assert_eq!(seen[0].body, b"upload");
            }
        }
    }

    #[tokio::test]
    async fn the_tenth_redirect_is_an_error() {
        let (url, log) = serve(|req| reply(302, Some(&format!("{}x", req.path)))).await;

        let err = client(TIMEOUT)
            .get_bytes(&url)
            .await
            .expect_err("an endless redirect chain ended");

        assert_eq!(err.to_string(), "stopped after 10 redirects");
        assert_eq!(requests(&log).len(), 10);
    }

    #[tokio::test]
    async fn other_3xx_and_redirects_without_a_location_are_returned() {
        let (url, log) = serve(|req| match req.path.as_str() {
            "/300" => reply(300, Some("/next")),
            "/304" => reply(304, Some("/next")),
            "/empty-location" => reply(302, Some("")),
            "/no-location" => reply(302, None),
            _ => reply(200, None),
        })
        .await;
        let client = client(TIMEOUT);

        for (path, status) in [
            ("300", 300),
            ("304", 304),
            ("empty-location", 302),
            ("no-location", 302),
        ] {
            let (got, _) = client.get_bytes(&url.join(path).unwrap()).await.unwrap();
            assert_eq!(got.as_u16(), status, "/{path} was followed");
        }
        assert_eq!(requests(&log).len(), 4, "{:?}", requests(&log));
    }

    /// A request made over https stays there: the redirect to http is an
    /// error and the plaintext server is never reached, whether the downgrade
    /// is the first hop or comes after one that kept the scheme. Without
    /// `--secure`, Go follows it, except in the upload test.
    #[cfg(feature = "rustls-tls")]
    #[tokio::test]
    async fn a_redirect_from_https_to_http_is_refused() {
        let (plain, plain_log) = serve(|_| reply(200, None)).await;
        let target = plain.join("next").unwrap().to_string();
        let (listener, url) = tls_listen();
        let secure_log = tls_serve_on(listener, move |req| match req.path.as_str() {
            "/hop" => reply(302, Some("/down")),
            _ => reply(302, Some(&target)),
        });

        for (start, hops) in [
            ("start", vec![got("/start")]),
            ("hop", vec![got("/hop"), got("/down")]),
        ] {
            secure_log.lock().unwrap().clear();

            let err = client(TIMEOUT)
                .get_bytes(&url.join(start).unwrap())
                .await
                .expect_err("the downgrade was followed");

            assert_eq!(
                err.to_string(),
                "refusing to follow a redirect from https to http",
                "from /{start}"
            );
            assert_eq!(summary(&secure_log), hops, "from /{start}");
            assert_eq!(summary(&plain_log), [], "from /{start}");
        }
    }

    /// Only the downgrade is refused: a redirect that stays on http is
    /// followed as before, which is every hop of a plaintext backend list.
    #[tokio::test]
    async fn a_redirect_from_http_to_http_is_followed() {
        let (url, log) = serve(|req| match req.path.as_str() {
            "/start" => reply(302, Some("/next")),
            _ => reply(200, None),
        })
        .await;

        let (status, _) = client(TIMEOUT)
            .get_bytes(&url.join("start").unwrap())
            .await
            .unwrap();

        assert_eq!(status, StatusCode::OK);
        assert_eq!(summary(&log), [got("/start"), got("/next")]);
    }

    /// And a redirect that stays on https is followed too.
    #[cfg(feature = "rustls-tls")]
    #[tokio::test]
    async fn a_redirect_from_https_to_https_is_followed() {
        let (listener, url) = tls_listen();
        let absolute = url.join("absolute").unwrap().to_string();
        let log = tls_serve_on(listener, move |req| match req.path.as_str() {
            "/start" => reply(302, Some("/relative")),
            "/relative" => reply(302, Some(&absolute)),
            _ => reply(200, None),
        });

        let (status, _) = client(TIMEOUT)
            .get_bytes(&url.join("start").unwrap())
            .await
            .unwrap();

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            summary(&log),
            [got("/start"), got("/relative"), got("/absolute")]
        );
    }

    /// A self-signed certificate for 127.0.0.1, only for the test server; the
    /// test client skips verification.
    #[cfg(feature = "rustls-tls")]
    const TEST_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBmzCCAUGgAwIBAgIUYO6HUq+LfqLyuDs6KRY13lQEHOEwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MDkxNTA5MjYxOVoYDzIxMjYwODIy
MDkyNjE5WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASKZCFHvCS6BEkimY9mqjPZhDcULO3EZD/4gnUj9TooNmtCjXdP4GAK
xDoCb0FzQoHhDoi8BXY4DFLQYpbnX4Nuo28wbTAdBgNVHQ4EFgQUZgrzyhvx3Uvo
bB/Fanc9qOkc2q0wHwYDVR0jBBgwFoAUZgrzyhvx3UvobB/Fanc9qOkc2q0wDwYD
VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZI
zj0EAwIDSAAwRQIhANiLitk3Rlnv12z50HG/whfDtlrRKDWvxniZExYKrm8HAiAy
4RRR3gvO9obcQwMncVNQLZsC6C6J00O0EcR4TET5zA==
-----END CERTIFICATE-----
";

    #[cfg(feature = "rustls-tls")]
    const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSiYX/YODAAF5OWIE
qQuLN6hmz3baz471Yn8bjYeNL0yhRANCAASKZCFHvCS6BEkimY9mqjPZhDcULO3E
ZD/4gnUj9TooNmtCjXdP4GAKxDoCb0FzQoHhDoi8BXY4DFLQYpbnX4Nu
-----END PRIVATE KEY-----
";

    /// A listener for `tls_serve_on` and the URL it is reached at.
    #[cfg(feature = "rustls-tls")]
    fn tls_listen() -> (std::net::TcpListener, Url) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("https://{}/", listener.local_addr().unwrap())).unwrap();
        (listener, url)
    }

    /// Serves over TLS on a local port as `tls_serve_on` does. Returns the
    /// server's URL and its log.
    #[cfg(feature = "rustls-tls")]
    fn tls_serve(answer: impl Fn(&Seen) -> String + Send + 'static) -> (Url, Log) {
        let (listener, url) = tls_listen();
        (url, tls_serve_on(listener, answer))
    }

    /// Serves one request per connection over TLS, as `serve_on` does over
    /// TCP. Returns the log.
    #[cfg(feature = "rustls-tls")]
    fn tls_serve_on(
        listener: std::net::TcpListener,
        answer: impl Fn(&Seen) -> String + Send + 'static,
    ) -> Log {
        use std::io::{Read, Write};

        use rustls_pki_types::pem::PemObject as _;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer};

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(TEST_CERT.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(TEST_KEY.as_bytes()).unwrap(),
            )
            .unwrap();
        let config = Arc::new(config);

        let log = Log::default();
        let seen = log.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { continue };
                let _ = tcp.set_read_timeout(Some(TIMEOUT));
                let conn = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp);

                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => break,
                    }
                }
                // Not a request: the handshake failed or the client hung up.
                if !head.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let (mut req, length) = parse_head(&head);
                req.body = vec![0; length];
                if tls.read_exact(&mut req.body).is_err() {
                    continue;
                }

                let response = answer(&req);
                seen.lock().unwrap().push(req);
                let _ = tls.write_all(response.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
                // Let the client hang up first, as in `serve`.
                let mut rest = [0u8; 1024];
                while matches!(tls.sock.read(&mut rest), Ok(n) if n > 0) {}
            }
        });
        log
    }

    /// The scheme is part of the origin: a body does not follow a redirect
    /// from http to https, nor to another https port, and the server it was
    /// kept from receives nothing at all. The other way the request never
    /// gets as far as the origins, because leaving https is refused first.
    #[cfg(feature = "rustls-tls")]
    #[tokio::test]
    async fn a_307_or_308_does_not_send_a_body_across_schemes_or_https_ports() {
        for status in [307, 308] {
            let (secure, secure_log) = tls_serve(|_| reply(200, None));
            let target = secure.join("next").unwrap().to_string();
            let (plain, plain_log) = serve(move |_| reply(status, Some(&target))).await;
            let result = post(&plain.join("start").unwrap()).await;
            assert_refused(result, &format!("{status} from http to https"));
            assert_eq!(summary(&plain_log), [posted("/start")]);
            assert_eq!(summary(&secure_log), [], "{status} from http to https");

            let (plain, plain_log) = serve(|_| reply(200, None)).await;
            let target = plain.join("next").unwrap().to_string();
            let (secure, secure_log) = tls_serve(move |_| reply(status, Some(&target)));
            let err = post(&secure.join("start").unwrap())
                .await
                .expect_err("the body was sent on");
            assert_eq!(
                err.to_string(),
                "refusing to follow a redirect from https to http",
                "{status} from https to http"
            );
            assert_eq!(summary(&secure_log), [posted("/start")]);
            assert_eq!(summary(&plain_log), [], "{status} from https to http");

            let (other, other_log) = tls_serve(|_| reply(200, None));
            let target = other.join("next").unwrap().to_string();
            let (secure, secure_log) = tls_serve(move |_| reply(status, Some(&target)));
            let result = post(&secure.join("start").unwrap()).await;
            assert_refused(result, &format!("{status} to another https port"));
            assert_eq!(summary(&secure_log), [posted("/start")]);
            assert_eq!(summary(&other_log), [], "{status} to another https port");
        }
    }

    /// Over https the same origin receives the body again, as over http.
    #[cfg(feature = "rustls-tls")]
    #[tokio::test]
    async fn a_307_or_308_sends_a_body_again_to_the_same_https_origin() {
        for status in [307, 308] {
            let (listener, url) = tls_listen();
            let absolute = url.join("absolute").unwrap().to_string();
            let log = tls_serve_on(listener, move |req| match req.path.as_str() {
                "/start" => reply(status, Some("/relative")),
                "/relative" => reply(status, Some(&absolute)),
                _ => reply(200, None),
            });

            let (got, _) = post(&url.join("start").unwrap()).await.unwrap();

            assert_eq!(got, StatusCode::OK, "{status}");
            assert_eq!(
                summary(&log),
                [posted("/start"), posted("/relative"), posted("/absolute")],
                "{status}"
            );
            assert!(requests(&log).iter().all(|seen| seen.body == BODY));
        }
    }

    /// A 301, 302 or 303 crosses from http to https, as it does in Go, and
    /// what arrives is a GET with nothing of the POST in it. Downwards it is
    /// refused even with the body gone: the request was still made over TLS.
    #[cfg(feature = "rustls-tls")]
    #[tokio::test]
    async fn a_301_302_or_303_is_followed_up_to_https_but_not_down_to_http() {
        for status in [301, 302, 303] {
            let (secure, secure_log) = tls_serve(|_| reply(200, None));
            let target = secure.join("next").unwrap().to_string();
            let (plain, _) = serve(move |_| reply(status, Some(&target))).await;
            let (end, _) = post(&plain.join("start").unwrap()).await.unwrap();
            assert_eq!(end, StatusCode::OK, "{status} from http to https");
            assert_eq!(summary(&secure_log), [got("/next")], "{status}");
            assert_eq!(requests(&secure_log)[0].content_type, None, "{status}");

            let (plain, plain_log) = serve(|_| reply(200, None)).await;
            let target = plain.join("next").unwrap().to_string();
            let (secure, _) = tls_serve(move |_| reply(status, Some(&target)));
            let err = post(&secure.join("start").unwrap())
                .await
                .expect_err("the downgrade was followed");
            assert_eq!(
                err.to_string(),
                "refusing to follow a redirect from https to http",
                "{status} from https to http"
            );
            assert_eq!(summary(&plain_log), [], "{status} from https to http");
        }
    }

    /// With no timeout, only the limit can end the read of an endless body,
    /// and dropping the rest must hang up rather than leave it unread.
    #[tokio::test]
    async fn a_prefix_of_an_endless_body_returns_once_it_has_its_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let (hung_up, closed) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut stream).await;
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            let chunk = format!("1000\r\n{}\r\n", "x".repeat(0x1000));
            let _ = stream.write_all(head.as_bytes()).await;
            while stream.write_all(chunk.as_bytes()).await.is_ok() {}
            let _ = hung_up.send(());
        });

        let client = client(Duration::ZERO);
        let prefix = tokio::time::timeout(TIMEOUT, client.get_prefix(&url, 10_000))
            .await
            .expect("reading a prefix of an endless body did not return")
            .unwrap();

        assert_eq!(prefix.status, StatusCode::OK);
        assert_eq!(prefix.body.len(), 10_000);
        assert!(prefix.body_error.is_none());
        tokio::time::timeout(TIMEOUT, closed)
            .await
            .expect("the connection was not closed")
            .unwrap();
    }

    /// A body that breaks off, by a hang-up or by the timeout, still leaves
    /// the status and the bytes read before it, with the reason beside them.
    #[tokio::test]
    async fn a_prefix_that_breaks_off_keeps_its_status_and_bytes() {
        for hang_up in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_request(&mut stream).await;
                let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 64\r\n\r\n0123456789";
                let _ = stream.write_all(head.as_bytes()).await;
                if !hang_up {
                    tokio::time::sleep(TIMEOUT).await;
                }
            });

            // Long enough for the response head on a busy runner, which the
            // timeout covers too.
            let client = client(Duration::from_secs(1));
            let prefix = tokio::time::timeout(TIMEOUT, client.get_prefix(&url, 512))
                .await
                .expect("a body that broke off did not return")
                .expect("the response itself arrived");

            assert_eq!(prefix.status, StatusCode::NOT_FOUND, "hang up: {hang_up}");
            assert_eq!(&prefix.body[..], b"0123456789", "hang up: {hang_up}");
            let error = prefix.body_error.expect("the break is reported");
            if hang_up {
                // hyper reports a body cut short of its Content-Length as an
                // unexpected end of the connection.
                assert!(
                    error.chain().any(|e| e
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::UnexpectedEof)),
                    "not the hang-up: {error:#}"
                );
            } else {
                assert_eq!(error.to_string(), "request timed out after 1s");
            }
        }
    }

    /// What `body_prefix` keeps of a body arriving in the given frames, and
    /// whether it reported an error.
    async fn prefix_of(frames: Vec<Result<hyper::body::Frame<Bytes>, io::Error>>) -> (usize, bool) {
        let body = http_body_util::StreamBody::new(futures_util::stream::iter(frames));
        let mut out = BytesMut::new();
        let failed = body_prefix(body, 512, &mut out).await.is_err();
        (out.len(), failed)
    }

    fn data(len: usize) -> Result<hyper::body::Frame<Bytes>, io::Error> {
        Ok(hyper::body::Frame::data(Bytes::from(vec![b'x'; len])))
    }

    fn trailers() -> Result<hyper::body::Frame<Bytes>, io::Error> {
        Ok(hyper::body::Frame::trailers(http::HeaderMap::new()))
    }

    fn broken() -> Result<hyper::body::Frame<Bytes>, io::Error> {
        Err(io::Error::from(io::ErrorKind::UnexpectedEof))
    }

    /// The limit holds however the body is cut into frames, and a body that
    /// reaches it is not read further, so what comes after cannot fail it.
    #[tokio::test]
    async fn a_prefix_keeps_the_limit_whatever_the_frames() {
        for (frames, kept, failed, case) in [
            (vec![data(512)], 512, false, "exactly the limit"),
            (vec![data(513)], 512, false, "one byte over"),
            (
                vec![data(300), data(300)],
                512,
                false,
                "over it across two frames",
            ),
            (
                vec![data(100), data(0), data(100)],
                200,
                false,
                "an empty frame between",
            ),
            (
                vec![data(512), broken()],
                512,
                false,
                "a break after the limit",
            ),
            (vec![trailers()], 0, false, "trailers alone"),
            (vec![data(10), trailers()], 10, false, "data, then trailers"),
            (
                vec![data(10), broken()],
                10,
                true,
                "a break after ten bytes",
            ),
            (vec![], 0, false, "no frame at all"),
        ] {
            assert_eq!(prefix_of(frames).await, (kept, failed), "{case}");
        }
    }

    /// The response and its body share one deadline, as under Go's client
    /// timeout: a head that took half the timeout leaves the body the other
    /// half, not a timeout of its own.
    #[tokio::test]
    async fn a_body_gets_only_what_the_head_left_of_the_timeout() {
        // Each half leaves a busy runner a second and a half of slack.
        const LIMIT: Duration = Duration::from_secs(3);
        const HEAD_AFTER: Duration = Duration::from_millis(1500);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut stream).await;
            tokio::time::sleep(HEAD_AFTER).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n0123456789";
            let _ = stream.write_all(head.as_bytes()).await;
            tokio::time::sleep(TIMEOUT).await;
        });

        let client = client(LIMIT);
        let started = std::time::Instant::now();
        let prefix = tokio::time::timeout(TIMEOUT, client.get_prefix(&url, 512))
            .await
            .expect("a stalled body did not return")
            .expect("the head arrived within the timeout");
        let took = started.elapsed();

        let error = prefix.body_error.expect("the stall is reported");
        assert_eq!(error.to_string(), "request timed out after 3s");
        // Timers never fire early, so a timeout of its own for the body would
        // end it no sooner than this.
        assert!(
            took < HEAD_AFTER + LIMIT,
            "the body got a timeout of its own: {took:?}"
        );
    }

    /// Over TLS the meter counts what the TLS session accepted, which is what
    /// makes it comparable with body bytes, and what it excludes is whatever
    /// hyper is still holding.
    ///
    /// What it does not exclude is the transport below: rustls buffers 64 KiB
    /// of plaintext and 64 KiB of records by default, and the kernel socket
    /// buffers take what they take -- on Linux loopback that autotunes into
    /// the megabytes, where a peer that read 64 KiB of a 4 MiB body still let
    /// 2.8 MB leave this process. So there is no portable tight bound here,
    /// and this pins the two ends that are portable: the meter is in the TLS
    /// path at all, and it counts each write once.
    ///
    /// What it catches, proven by reverting each: a meter absent from the
    /// path, and one wrapped below the session, where it would count
    /// ciphertext. What it does not catch: counting what a write offered
    /// rather than what it took, nor counting a write twice -- rustls accepts
    /// a whole buffer up to its limit, and a stalled peer makes hyper wait on
    /// a waker rather than retry, so neither shows here. The upper bound below
    /// is a sanity guard, not a detector for those. What pins the ceiling this
    /// feeds is `an_upload_counts_no_more_than_the_connection_wrote`, whose
    /// transport is a fake one and therefore deterministic.
    #[cfg(feature = "rustls-tls")]
    #[tokio::test]
    async fn the_meter_counts_no_more_than_a_stalled_tls_peer_took() {
        use std::io::Read as _;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use rustls_pki_types::pem::PemObject as _;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer};

        /// Bigger than every buffer in the path together.
        const BODY: usize = 4 * 1024 * 1024;
        /// What the peer reads before it stops.
        const TAKES: usize = 64 * 1024;

        let (listener, url) = tls_listen();
        let taken = Arc::new(AtomicUsize::new(0));
        let read_by_peer = taken.clone();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(TEST_CERT.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(TEST_KEY.as_bytes()).unwrap(),
            )
            .unwrap();
        let config = Arc::new(config);

        std::thread::spawn(move || {
            let Ok((tcp, _)) = listener.accept() else {
                return;
            };
            let conn = rustls::ServerConnection::new(config).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);

            // The head, then part of the body, then nothing: the request is
            // never answered and the connection is held open, so the client
            // goes on writing into a peer that has stopped reading.
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match tls.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => return,
                }
            }
            let mut chunk = vec![0u8; 16 * 1024];
            while read_by_peer.load(Ordering::Relaxed) < TAKES {
                match tls.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        read_by_peer.fetch_add(n, Ordering::Relaxed);
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(30));
        });

        let client = client(Duration::from_secs(2));
        let wire = client.wire();
        let body = Bytes::from(vec![b'x'; BODY]);
        let result = client
            .post_bytes(&url, "application/octet-stream", body)
            .await;
        assert!(result.is_err(), "the stalled peer must not answer");

        let counted = wire.written();
        let took = taken.load(Ordering::Relaxed) as u64;
        assert!(
            counted >= took,
            "the meter counted {counted} but the peer read {took}"
        );
        assert!(
            counted <= BODY as u64 + 4096,
            "the meter counted {counted} of a {BODY}-byte body, so a write was \
             counted more than once"
        );
    }
}
