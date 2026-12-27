//! A speed test server and the measurements performed against it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use bytes::Bytes;
use http::{Method, Response, StatusCode};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use url::Url;

use crate::defs::bytes_counter::{random_data, BytesCounter};
use crate::defs::telemetry::TelemetryLog;
use crate::defs::{leading_address, GetIPResult, RanOver};
use crate::http::tls::OPENSSL;
use crate::http::{Body, ConnectionFacts, ConnectionTrace, HttpClient, IpFamily, RequestBody};
use crate::output::Output;
use crate::ping::{compute_jitter, icmp_rtts, resolve_host};
use crate::quote::GoQuote;
use crate::spinner::Spinner;
use crate::util::{avg, go_duration, go_text, stddev, url_join_path};
use crate::{output, write_debug, write_ui};

/// The stagger between starting concurrent transfer streams.
const RAMP_UP_DELAY: Duration = Duration::from_millis(200);
/// The pause before a failed transfer request is replaced, so that a wrong URL
/// is not asked for as fast as the server can refuse it.
const RETRY_DELAY: Duration = Duration::from_millis(200);
/// How much of a refused transfer's error page is read before it is dropped.
const ERROR_PAGE_LIMIT: u64 = 4 << 10;
/// How long ago an upload request has to have sent its first byte before what
/// it sent stands as a measurement without an answer. A connection that is
/// dropped at once does not get that far.
const SENDING_PROOF: Duration = Duration::from_millis(250);
/// The chunk size the upload body is fed to the connection in. hyper takes a
/// whole chunk whenever its write buffer has room and writes up to sixteen of
/// them at once, so this is the granularity of the upload's write syscalls, not
/// their size. With OpenSSL every chunk is a write of its own, and 16 KiB is as
/// much as a TLS record holds.
const UPLOAD_CHUNK: usize = 16 * 1024;
/// The chunk size of the endless body of `--no-pre-allocate`. hyper writes a
/// chunk header before each and a line end after it. With OpenSSL both are TLS
/// records of their own, so there the chunks are larger.
const FILLER_CHUNK: usize = if OPENSSL { 64 * 1024 } else { UPLOAD_CHUNK };

/// A speed test server, as described by the server list JSON.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Server {
    pub id: i64,
    pub name: String,
    pub server: String,
    #[serde(rename = "dlURL")]
    pub download_url: String,
    #[serde(rename = "ulURL")]
    pub upload_url: String,
    #[serde(rename = "pingURL")]
    pub ping_url: String,
    #[serde(rename = "getIpURL")]
    pub get_ip_url: String,
    #[serde(rename = "sponsorName")]
    pub sponsor_name: String,
    #[serde(rename = "sponsorURL")]
    pub sponsor_url: String,
}

/// Reads a server as the Go client does: the letter case of a key does not
/// matter, the last value of a repeated key counts, a null changes nothing, and
/// a field that is missing is empty. The derived code cannot do the first two.
impl<'de> Deserialize<'de> for Server {
    fn deserialize<D: serde::Deserializer<'de>>(object: D) -> Result<Self, D::Error> {
        use serde::de::{IgnoredAny, MapAccess, Visitor};

        struct ServerVisitor;

        impl<'de> Visitor<'de> for ServerVisitor {
            type Value = Server;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a server")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Server, A::Error> {
                let mut server = Server::default();
                while let Some(key) = object.next_key::<String>()? {
                    match folded(&key).as_str() {
                        "id" => read(&mut object, &mut server.id)?,
                        "name" => read(&mut object, &mut server.name)?,
                        "server" => read(&mut object, &mut server.server)?,
                        "dlurl" => read(&mut object, &mut server.download_url)?,
                        "ulurl" => read(&mut object, &mut server.upload_url)?,
                        "pingurl" => read(&mut object, &mut server.ping_url)?,
                        "getipurl" => read(&mut object, &mut server.get_ip_url)?,
                        "sponsorname" => read(&mut object, &mut server.sponsor_name)?,
                        "sponsorurl" => read(&mut object, &mut server.sponsor_url)?,
                        _ => {
                            object.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(server)
            }
        }

        /// Reads the value of a key into its field. A null leaves the field as
        /// it is, a value of another type is an error.
        fn read<'de, A, T>(object: &mut A, field: &mut T) -> Result<(), A::Error>
        where
            A: MapAccess<'de>,
            T: Deserialize<'de>,
        {
            if let Some(value) = object.next_value()? {
                *field = value;
            }
            Ok(())
        }

        object.deserialize_map(ServerVisitor)
    }
}

/// A key in lower case, the way Go's JSON decoder compares it: the long s,
/// U+017F, counts as an s. Go also takes U+212A for a k, but no name here has one.
fn folded(key: &str) -> String {
    key.chars()
        .map(|c| match c {
            '\u{17f}' => 's',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// Settings shared by the download and upload tests.
#[derive(Debug, Clone)]
pub struct TransferOptions {
    pub out: Output,
    pub use_bytes: bool,
    pub use_mebi: bool,
    pub requests: usize,
    pub chunks: usize,
    pub upload_size: usize,
    pub no_prealloc: bool,
    pub duration: Duration,
    /// Whether the server's probe was redirected. Only such a server is
    /// asked where its upload URL is, see `Server::upload`. One that redirects
    /// the POST of its upload and not the GET of the probe is not asked, so
    /// its upload gets the redirect as its answer and fails.
    pub probe_redirected: bool,
    /// The HTTP version the probe was answered with. Uploads the server never
    /// answers are taken to have it.
    pub probe_protocol: &'static str,
}

impl Server {
    /// Parses the server's base URL.
    pub fn get_url(&self) -> anyhow::Result<Url> {
        // Sanitized here rather than at the print sites: the context outlives
        // this call and is rendered by both `write_error!` in helper.rs and the
        // `{e:#}` chain in main.rs, neither of which is gated on --debug.
        Url::parse(&self.server).with_context(|| {
            format!(
                "invalid server URL: {}",
                crate::output::sanitize(&self.server)
            )
        })
    }

    /// Renders the sponsor line shown in `--list` and before a test.
    pub fn sponsor(&self, out: Output) -> String {
        if self.sponsor_name.is_empty() {
            return String::new();
        }
        let mut msg = self.sponsor_name.clone();
        if !self.sponsor_url.is_empty() {
            // A scheme-less sponsor URL defaults to https, as in the Go version.
            let url = if self.sponsor_url.contains("://") {
                self.sponsor_url.clone()
            } else {
                format!("https://{}", self.sponsor_url)
            };
            // Render the URL as given rather than as re-serialised by the `url`
            // crate, which would append a slash to a bare authority.
            match Url::parse(&url) {
                Ok(_) => msg.push_str(&format!(" @ {url}")),
                Err(_) => write_debug!(
                    out,
                    "Sponsor URL is invalid: {}\n",
                    crate::output::sanitize(&self.sponsor_url)
                ),
            }
        }
        msg
    }

    /// Checks the backend is up: the ping URL must return 200 and an empty body.
    ///
    /// Also reports what this probe's connection negotiated. The transfer
    /// phases open further connections and a reconnect can land on a different
    /// address, so this describes the probe, not necessarily every connection
    /// the run went on to use. What the transfers ran over they return
    /// themselves, see `RanOver`.
    pub async fn is_up(
        &self,
        out: Output,
        client: &HttpClient,
        tlog: &TelemetryLog,
    ) -> ServerStatus {
        let t = Instant::now();

        let url = match self.get_url() {
            Ok(u) => url_join_path(&u, &self.ping_url),
            Err(e) => {
                write_debug!(out, "Failed when creating HTTP request: {e}\n");
                return ServerStatus::down(format!("{e:#}"));
            }
        };

        // Enough of the body to tell empty from not, and to quote what came
        // back; a backend answering the probe with megabytes used to make the
        // client hold all of them, ten servers at a time.
        let result = client.get_prefix(&url, PROBE_BODY_PEEK).await;
        tlog.logf(format!(
            "Check backend is up took {}",
            go_duration(t.elapsed())
        ));

        match result {
            Ok(crate::http::Prefix {
                status,
                body,
                body_error,
                facts,
            }) => {
                // Say what the connection settled on. On hardware without AES
                // acceleration the cipher, not the link, is what bounds the
                // result, and under TLS 1.3 the server picks it from the set
                // offered, so two runs can differ several-fold for a reason
                // the numbers alone do not show.
                match &facts.tls {
                    Some(t) => write_debug!(out, "Negotiated {} with {}\n", t.version, t.cipher),
                    None if facts.protocol == "HTTP/3.0" => write_debug!(
                        out,
                        "Connection is encrypted with TLS 1.3, but quinn does not report the cipher\n"
                    ),
                    None if facts.encrypted => write_debug!(
                        out,
                        "Connection is encrypted, but this TLS backend does not report with what\n"
                    ),
                    None => write_debug!(out, "Connection is not encrypted\n"),
                }

                // A body that broke off is quoted too, with what it got, as
                // the Go client does.
                if body_error.is_some() || !body.is_empty() {
                    write_debug!(
                        out,
                        "Failed when parsing get IP result: {}\n",
                        GoQuote(&body)
                    );
                }
                ServerStatus {
                    redirected: facts.redirected,
                    protocol: facts.protocol,
                    ..ServerStatus::of_answer(status, &body, body_error, facts.tls)
                }
            }
            Err(e) => {
                write_debug!(out, "Error checking for server status: {e:#}\n");
                ServerStatus::down(format!("{e:#}"))
            }
        }
    }

    /// Fetches the client's IP information from the backend's getIP endpoint.
    pub async fn get_ip_info(
        &self,
        out: Output,
        client: &HttpClient,
        tlog: &TelemetryLog,
        distance_unit: &str,
    ) -> anyhow::Result<GetIPResult> {
        let t = Instant::now();

        let mut url = url_join_path(&self.get_url()?, &self.get_ip_url);
        url.query_pairs_mut()
            .append_pair("distance", distance_unit)
            .append_pair("isp", "true");

        let (status, body) = client.get_bytes(&url).await?;
        tlog.logf(format!("Get IP info took {}", go_duration(t.elapsed())));

        let mut info = GetIPResult::default();
        // An error page says nothing about the client's address. The test does
        // not need one, so it goes on without.
        if !status.is_success() {
            no_ip_info(out, &refused("IP info", status));
            return Ok(info);
        }

        // PHP sends the byte order mark of its files ahead of the answer.
        let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&body);
        let text = go_text(body);
        if !text.is_empty() {
            match serde_json::from_str::<GetIPResult>(&text) {
                Ok(v) => info = v,
                Err(e) => {
                    write_debug!(out, "Failed when parsing get IP result: {e}\n");
                    write_debug!(out, "Received payload: {}\n", GoQuote(body));

                    // Some backends send the address as plain text. Any other
                    // text is an error page, even when it comes with HTTP 200.
                    if leading_address(&text).is_some() {
                        info.processed_string = text.into_owned();
                    }
                }
            }
        }
        if info.processed_string.is_empty() && info.ip().is_empty() {
            no_ip_info(out, "the IP info request did not return an address");
        }

        Ok(info)
    }

    /// Measures latency and jitter by repeatedly fetching the ping URL.
    pub async fn ping_and_jitter(
        &self,
        out: Output,
        client: &HttpClient,
        tlog: &TelemetryLog,
        count: usize,
    ) -> anyhow::Result<(f64, f64)> {
        let t = Instant::now();

        let url = url_join_path(&self.get_url()?, &self.ping_url);
        let mut pings = Vec::with_capacity(count);

        // Collect every distinct peer, not just the first. The requests
        // usually share one connection, but a reconnect can land on a
        // different address -- a different family, even -- and reporting only
        // the first would describe a connection the later samples did not use.
        let mut remotes: Vec<(std::net::SocketAddr, &'static str)> = Vec::new();
        for _ in 0..count {
            let start = Instant::now();
            // The reply is timing, not data: read it away rather than into
            // memory, as the Go client does.
            let (_, facts) = client.get_drained(&url).await?;
            let ping = start.elapsed().as_secs_f64() * 1000.0;
            // A ping that gave up on HTTP/3 carries the wait before that,
            // which is no latency. The first one is discarded below.
            if pings.is_empty() || !facts.fell_back {
                pings.push(ping);
            }
            if let Some(peer) = facts.peer {
                if !remotes.iter().any(|(addr, _)| *addr == peer) {
                    remotes.push((peer, facts.protocol));
                }
            }
        }

        // The HTTP version each address was first reached over. The Go client
        // names the one its probe was answered over, usually on the same
        // connection.
        for (addr, protocol) in &remotes {
            write_debug!(
                out,
                "Pinging {addr} over {protocol} ({})\n",
                if addr.is_ipv4() { "IPv4" } else { "IPv6" }
            );
        }

        // Discard the first sample, which carries the handshake overhead.
        if pings.len() > 1 {
            pings.remove(0);
        }

        tlog.logf(format!("TCP ping took {}", go_duration(t.elapsed())));
        Ok((avg(&pings), compute_jitter(&pings)))
    }

    /// Measures latency and jitter with ICMP echos, falling back to HTTP pings
    /// whenever ICMP is unavailable.
    #[allow(clippy::too_many_arguments)]
    pub async fn icmp_ping_and_jitter(
        &self,
        out: Output,
        client: &HttpClient,
        tlog: &TelemetryLog,
        count: usize,
        source: Option<std::net::IpAddr>,
        interface: Option<&str>,
        family: IpFamily,
        no_icmp: bool,
    ) -> anyhow::Result<(f64, f64)> {
        if no_icmp {
            write_debug!(
                out,
                "Skipping ICMP for server {}, will use HTTP ping\n",
                crate::output::sanitize(&self.name)
            );
            return self.ping_and_jitter(out, client, tlog, count + 2).await;
        }

        let t = Instant::now();
        let url = self.get_url()?;
        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("server URL has no host"))?;

        let target = match resolve_host(host, family, source).await {
            Ok(t) => t,
            Err(e) => {
                write_debug!(out, "Failed to resolve ping target: {e}\n");
                write_debug!(out, "Will try TCP ping\n");
                return self.ping_and_jitter(out, client, tlog, count + 2).await;
            }
        };

        let rtts = match icmp_rtts(target, count, source, interface).await {
            Ok(r) => r,
            Err(e) => {
                write_debug!(out, "Failed to ping target host: {e}\n");
                write_debug!(out, "Will try TCP ping\n");
                return self.ping_and_jitter(out, client, tlog, count + 2).await;
            }
        };

        if rtts.is_empty() {
            write_debug!(
                out,
                "No ICMP pings returned for server {} ({}), trying TCP ping\n",
                crate::output::sanitize(&self.name),
                crate::output::sanitize(host)
            );
            return self.ping_and_jitter(out, client, tlog, count + 2).await;
        }

        // Say which address the test actually reached. IPv4 and IPv6 can take
        // different paths through the network, so a result is not fully
        // described by the hostname it was measured against, and --json carries
        // no client address to infer it from.
        write_debug!(
            out,
            "Pinging {} over ICMP ({})\n",
            target,
            if target.is_ipv4() { "IPv4" } else { "IPv6" }
        );

        // A single figure hides how the samples were spread, and the spread is
        // what says whether a link is steady or merely fast on average. Raw
        // counts rather than a loss percentage: a handful of probes is too few
        // for a rate, and ICMP is often policed independently of the data path,
        // so a percentage would say more about the server's ICMP handling than
        // about the network.
        write_debug!(
            out,
            "Ping over ICMP: min {:.2} ms, avg {:.2} ms, max {:.2} ms, stddev {:.2} ms, {}/{} replies\n",
            rtts.iter().copied().fold(f64::INFINITY, f64::min),
            avg(&rtts),
            rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max),
            stddev(&rtts),
            rtts.len(),
            count
        );

        tlog.logf(format!("ICMP ping took {}", go_duration(t.elapsed())));
        Ok((avg(&rtts), compute_jitter(&rtts)))
    }

    /// Runs the download test, returning the average rate in Mbps, the total
    /// number of bytes received and what they ran over.
    ///
    /// A phase in which no request was answered with data is an error, not a
    /// result of 0 Mbps: the last failure, or that nothing was answered.
    pub async fn download(
        &self,
        client: &HttpClient,
        tlog: &TelemetryLog,
        opts: &TransferOptions,
    ) -> anyhow::Result<(f64, u64, RanOver)> {
        let t = Instant::now();
        let out = opts.out;

        let mut counter = BytesCounter::new();
        counter.set_mebi(opts.use_mebi);
        let counter = Arc::new(counter);
        let outcome = Arc::new(Outcome::default());

        let mut url = url_join_path(&self.get_url()?, &self.download_url);
        url.query_pairs_mut()
            .append_pair("ckSize", &opts.chunks.to_string());

        counter.start();
        let spinner = self.start_transfer_spinner("Downloading...  ", opts, &counter);

        // Each worker keeps to connections of its own, see
        // `HttpClient::worker`.
        let clients: Vec<HttpClient> = (0..opts.requests).map(|w| client.worker(w)).collect();
        let download = |worker: usize| {
            download_once(
                out,
                clients[worker].clone(),
                url.clone(),
                counter.clone(),
                outcome.clone(),
                worker,
            )
        };
        let mut tasks: JoinSet<usize> = JoinSet::new();
        for worker in 0..opts.requests {
            tasks.spawn(download(worker));
            tokio::time::sleep(RAMP_UP_DELAY).await;
        }

        // The window is timed from here, after ramp-up: the deadline, and the
        // ticker's seconds and percent, so progress reaches 100 as the window
        // closes. The rate is not. The counter's clock started before ramp-up,
        // as the Go client's does, so every average it reports, the final one
        // included, divides by the ramp-up as well.
        let test_start = Instant::now();
        let ticker =
            Self::start_progress_ticker(out, "download", &counter, opts.duration, test_start);
        // Only the deadline ends the phase. Draining the set used to end it
        // too, so a link that broke every connection finished the test in
        // under a second and divided its bytes by that, reporting a rate many
        // times too high; --duration was also silently cut to --timeout.
        // Dropping the JoinSet afterwards aborts everything still in flight.
        let deadline = tokio::time::Instant::now() + opts.duration;
        loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => break,
                Some(res) = tasks.join_next(), if !tasks.is_empty() => {
                    // Every request is replaced. One that failed has paused
                    // first, so a refusing server is not asked as fast as it
                    // refuses.
                    if let Ok(worker) = res {
                        tasks.spawn(download(worker));
                    }
                }
            }
        }
        // Abort the in-flight transfers and wait for them to unwind before
        // reading the counter, so the reported total cannot change under us.
        tasks.shutdown().await;
        if let Some(ticker) = ticker {
            ticker.stop().await;
        }

        // No request answered with data is not a result of 0 Mbps. Without an
        // error either, they were all still waiting when the test ended.
        let result = if outcome.succeeded() {
            let ran_over = outcome.ran_over.lock().unwrap().clone();
            Ok((counter.avg_mbps(), counter.total(), ran_over))
        } else {
            Err(outcome.failure().unwrap_or_else(|| {
                anyhow::anyhow!("no download request was answered before the test ended")
            }))
        };
        if let Some(spinner) = spinner {
            let line = match result {
                Ok(_) => format_rate("Download rate", opts.use_bytes, &counter),
                Err(_) => String::new(),
            };
            spinner.stop(&line).await;
        }

        tlog.logf(format!("Download took {}", go_duration(t.elapsed())));
        result
    }

    /// Runs the upload test, returning the average rate in Mbps, the total
    /// number of bytes sent and what they ran over.
    ///
    /// A phase in which no request was accepted is an error where the server
    /// refused one, or where no request without an answer had been sending
    /// for a while. What was sent is reported otherwise, as on a slow uplink,
    /// where no payload gets through before the window or the timeout ends
    /// its request, and with --no-pre-allocate, where the body never ends.
    pub async fn upload(
        &self,
        client: &HttpClient,
        tlog: &TelemetryLog,
        opts: &TransferOptions,
    ) -> anyhow::Result<(f64, u64, RanOver)> {
        let t = Instant::now();
        let out = opts.out;

        // The payload has to go where the upload URL is, and a redirect moves
        // it. A server whose probe was redirected is asked for that place. One
        // whose probe was not gets no request it did not get before. This
        // comes before the wire is metered, so that what the lookup writes
        // does not raise the ceiling on the upload total.
        let mut url = url_join_path(&self.get_url()?, &self.upload_url);
        let mut version = opts.probe_protocol;
        if opts.probe_redirected {
            url = match upload_target(out, client, &url, &mut version).await {
                Ok(url) => url,
                Err(e) => {
                    write_debug!(
                        out,
                        "Failed to follow the upload URL: {}\n",
                        output::error_text(&e)
                    );
                    return Err(e);
                }
            };
        }

        let mut counter = BytesCounter::new();
        counter.set_mebi(opts.use_mebi);
        // The body counts frames as hyper takes them, which runs ahead of what
        // the connections have written; this is what keeps the total from
        // reporting the difference as sent.
        counter.set_wire(client.wire());

        // Pre-allocating one random blob and reusing it keeps the CPU out of the
        // measurement; --no-pre-allocate streams endless random data instead.
        let payload = if opts.no_prealloc {
            write_ui!(
                out,
                "Pre-allocation is disabled, performance might be lower!\n"
            );
            None
        } else {
            // Only a payload uses the size. Without one it is not checked, and
            // scaling it to bytes could overflow a 32-bit usize.
            counter.set_upload_size(opts.upload_size);
            Some(Bytes::from(random_data(counter.upload_size())))
        };
        let counter = Arc::new(counter);

        let job = UploadJob {
            out,
            // Each worker keeps to connections of its own, see
            // `HttpClient::worker`.
            clients: (0..opts.requests).map(|w| client.worker(w)).collect(),
            url,
            payload,
            counter: counter.clone(),
            outcome: Arc::new(Outcome::default()),
            unanswered: Arc::default(),
            version: Arc::new(Mutex::new(version)),
            running: (0..opts.requests).map(|_| Mutex::new(None)).collect(),
        };

        counter.start();
        let spinner = self.start_transfer_spinner("Uploading...  ", opts, &counter);

        let mut tasks: JoinSet<usize> = JoinSet::new();
        for worker in 0..opts.requests {
            tasks.spawn(upload_once(job.clone(), worker));
            tokio::time::sleep(RAMP_UP_DELAY).await;
        }

        // The window is timed from here, after ramp-up: the deadline, and the
        // ticker's seconds and percent, so progress reaches 100 as the window
        // closes. The rate is not. The counter's clock started before ramp-up,
        // as the Go client's does, so every average it reports, the final one
        // included, divides by the ramp-up as well.
        let test_start = Instant::now();
        let ticker =
            Self::start_progress_ticker(out, "upload", &counter, opts.duration, test_start);
        // Only the deadline ends the phase; see the download loop.
        let deadline = tokio::time::Instant::now() + opts.duration;
        loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => break,
                Some(res) = tasks.join_next(), if !tasks.is_empty() => {
                    // every request is replaced, see the download loop
                    if let Ok(worker) = res {
                        tasks.spawn(upload_once(job.clone(), worker));
                    }
                }
            }
        }
        // Abort the in-flight transfers and wait for them to unwind before
        // reading the counter, so the reported total cannot change under us.
        tasks.shutdown().await;
        if let Some(ticker) = ticker {
            ticker.stop().await;
        }

        // The requests the window cut off before they had an answer. The Go
        // client asks each of them, as it ends, whether it had been sending.
        for running in job.running.iter() {
            if let Some(sent) = running.lock().unwrap().as_ref() {
                if !sent.settled() && sent.sending(false) {
                    job.outcome.carry();
                }
            }
        }

        // No accepted request is a failure when the server refused one: that
        // is the only answer it gave. Without any answer the upload can still
        // be a measurement, as long as some request had been sending for a
        // while.
        //
        // A server that takes the payload and never answers can look like a
        // slow uplink from here, where the buffers on the way hold the
        // payload. It is told apart only where the payload was handed over at
        // once.
        let outcome = &job.outcome;
        let measured = || (counter.avg_mbps(), counter.total(), job.ran_over());
        let result = if outcome.succeeded() {
            Ok(measured())
        } else if let Some(e) = outcome.refusal() {
            Err(e)
        } else if !outcome.carried() {
            Err(outcome.failure().unwrap_or_else(|| {
                anyhow::anyhow!("no upload request was answered before the test ended")
            }))
        } else {
            Ok(measured())
        };
        if let Some(spinner) = spinner {
            let line = match result {
                Ok(_) => format_rate("Upload rate", opts.use_bytes, &counter),
                Err(_) => String::new(),
            };
            spinner.stop(&line).await;
        }

        tlog.logf(format!("Upload took {}", go_duration(t.elapsed())));
        result
    }

    /// Emits one NDJSON progress event a second while a transfer runs.
    ///
    /// The machine-readable sibling of the spinner: the spinner narrates to a
    /// person on stderr, this reports to a script on stdout, and both read the
    /// same counter.
    fn start_progress_ticker(
        out: Output,
        phase: &'static str,
        counter: &Arc<BytesCounter>,
        duration: Duration,
        started: Instant,
    ) -> Option<ProgressTicker> {
        if !out.stream {
            return None;
        }
        let counter = counter.clone();
        let stop = Arc::new(tokio::sync::Notify::new());
        let wait_for_stop = stop.clone();
        let handle = tokio::spawn(async move {
            // A ticker, not a sleep loop: sleeping a second between events
            // adds each event's own cost to the next interval, so the events
            // drift away from the seconds they claim to report.
            let period = Duration::from_secs(1);
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            // A tick the task was too busy to take is dropped, and the next
            // one lands on the original schedule, rather than firing a burst
            // to catch up.
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_stop.notified() => return,
                    _ = ticker.tick() => {}
                }
                let elapsed = started.elapsed().as_secs_f64();
                // A speed test is bounded by time, not by volume, so percent
                // done is elapsed over the configured duration -- exact, and
                // the only notion of "how much is left" the test has. It is
                // truncated, so the run reads 99 until the window is over.
                let percent = (elapsed / duration.as_secs_f64() * 100.0).min(100.0) as u32;
                let event = crate::report::ProgressEvent {
                    event: "progress",
                    phase,
                    seconds: (elapsed * 10.0).round() / 10.0,
                    mbps: (counter.avg_mbps() * 100.0).round() / 100.0,
                    progress: percent,
                };
                match serde_json::to_string(&event) {
                    Ok(line) => out.stream_event(&line),
                    Err(e) => crate::write_error!("Error generating stream event: {e}\n"),
                }
            }
        });
        Some(ProgressTicker { stop, handle })
    }

    fn start_transfer_spinner(
        &self,
        prefix: &str,
        opts: &TransferOptions,
        counter: &Arc<BytesCounter>,
    ) -> Option<Spinner> {
        if opts.out.quiet {
            return None;
        }
        let counter = counter.clone();
        let use_bytes = opts.use_bytes;
        Some(Spinner::start(opts.out, prefix, move || {
            if use_bytes {
                format!("  {}", counter.avg_humanize())
            } else {
                format!("  {:.2} Mbps", counter.avg_mbps())
            }
        }))
    }
}

fn format_rate(label: &str, use_bytes: bool, counter: &BytesCounter) -> String {
    if use_bytes {
        format!("{label}:\t{}\n", counter.avg_humanize())
    } else {
        format!("{label}:\t{:.2} Mbps\n", counter.avg_mbps())
    }
}

/// How much of a probe response is read. Any body at all means the backend is
/// down, and the Go client reads and quotes the same first 512 bytes.
const PROBE_BODY_PEEK: usize = 512;

/// The reason phrase Go's `http.StatusText` gives a status, as the Go client
/// prints it rather than the one the server sent. The http crate words four
/// codes differently, and for a code neither knows there is none.
pub(crate) fn go_status_text(status: StatusCode) -> Option<&'static str> {
    match status.as_u16() {
        203 => Some("Non-Authoritative Information"),
        413 => Some("Request Entity Too Large"),
        414 => Some("Request URI Too Long"),
        416 => Some("Requested Range Not Satisfiable"),
        _ => status.canonical_reason(),
    }
}

/// Names the status a request was refused with, in the Go client's words.
fn refused(phase: &str, status: StatusCode) -> String {
    let code = status.as_u16();
    match go_status_text(status) {
        Some(text) => format!("the {phase} request returned HTTP {code} {text}"),
        None => format!("the {phase} request returned HTTP {code}"),
    }
}

/// Says why the client's address stays unknown.
fn no_ip_info(out: Output, reason: &str) {
    if out.quiet {
        write_debug!(out, "No IP info: {reason}\n");
    } else {
        write_ui!(out, "No IP info: {reason}\n");
    }
}

/// Whether a backend answered its probe, and what that connection negotiated.
#[derive(Debug)]
pub struct ServerStatus {
    /// Why the backend is down, `None` when it is up: the refused connection,
    /// the unreachable network, the wrong status, a body where none belongs or
    /// a body that broke off.
    pub down_reason: Option<String>,
    /// What the probe's connection negotiated. Kept whatever the status, but
    /// not for an answer that carried a body or broke off.
    pub tls: Option<crate::http::TlsFacts>,
    /// Whether the probe was redirected before its answer.
    pub redirected: bool,
    /// The HTTP version the probe was answered over, named as Go names it,
    /// and empty without an answer.
    pub protocol: &'static str,
}

impl ServerStatus {
    /// Whether the backend answered its probe as one that is up.
    pub fn up(&self) -> bool {
        self.down_reason.is_none()
    }

    fn down(reason: String) -> Self {
        ServerStatus {
            down_reason: Some(reason),
            tls: None,
            redirected: false,
            protocol: "",
        }
    }

    /// What a probe's answer says about its backend, decided as Go's
    /// `CheckUp` decides it.
    fn of_answer(
        status: StatusCode,
        body: &[u8],
        body_error: Option<anyhow::Error>,
        tls: Option<crate::http::TlsFacts>,
    ) -> Self {
        let complete_and_empty = body_error.is_none() && body.is_empty();
        // Status first: a web server's 404 or 500 comes with an error page,
        // and the status names that fault better than the body, or than a
        // body that broke off.
        let down_reason = if status != StatusCode::OK {
            Some(refused("ping", status))
        } else if let Some(e) = body_error {
            Some(format!("reading the ping response: {e:#}"))
        } else if !body.is_empty() {
            Some("the ping request returned a non-empty body".to_string())
        } else {
            None
        };
        ServerStatus {
            down_reason,
            tls: tls.filter(|_| complete_and_empty),
            // Set by the caller, which knows how the answer was reached.
            redirected: false,
            protocol: "",
        }
    }
}

/// A running `--json-stream` progress ticker.
struct ProgressTicker {
    stop: Arc<tokio::sync::Notify>,
    handle: tokio::task::JoinHandle<()>,
}

impl ProgressTicker {
    /// Ends the ticker and waits for it, so a late progress event can never
    /// land after the phase event that follows it.
    async fn stop(self) {
        self.stop.notify_one();
        let _ = self.handle.await;
    }
}

/// What the requests of one transfer phase came to. It is kept outside them,
/// because the phase aborts the requests still running when its window
/// closes, and those report nothing then.
#[derive(Default)]
struct Outcome {
    /// Whether a request was answered with data, or an upload accepted.
    succeeded: AtomicBool,
    /// Whether an upload request without an answer had been sending.
    carried: AtomicBool,
    /// The last refusal of an upload.
    refused_with: Mutex<Option<anyhow::Error>>,
    /// The last other failure.
    failed_with: Mutex<Option<anyhow::Error>>,
    /// What the answered requests whose data counts ran over.
    ran_over: Mutex<RanOver>,
}

impl Outcome {
    fn succeed(&self) {
        self.succeeded.store(true, Ordering::SeqCst);
    }

    fn succeeded(&self) -> bool {
        self.succeeded.load(Ordering::SeqCst)
    }

    fn carry(&self) {
        self.carried.store(true, Ordering::SeqCst);
    }

    fn carried(&self) -> bool {
        self.carried.load(Ordering::SeqCst)
    }

    fn refuse(&self, e: anyhow::Error) {
        *self.refused_with.lock().unwrap() = Some(e);
    }

    fn fail(&self, e: anyhow::Error) {
        *self.failed_with.lock().unwrap() = Some(e);
    }

    fn refusal(&self) -> Option<anyhow::Error> {
        self.refused_with.lock().unwrap().take()
    }

    fn failure(&self) -> Option<anyhow::Error> {
        self.failed_with.lock().unwrap().take()
    }
}

/// A transfer request that `--timeout` ended, which the Go client reports as
/// its client timeout.
#[derive(Debug)]
struct TimedOut(Duration);

impl std::fmt::Display for TimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request timed out after {:?}", self.0)
    }
}

impl std::error::Error for TimedOut {}

/// Downloads once for `worker`, counting every byte received, and returns
/// the worker for its replacement. A request that brings no test data is the
/// phase's last failure, and it pauses before the phase replaces it.
async fn download_once(
    out: Output,
    client: HttpClient,
    url: Url,
    counter: Arc<BytesCounter>,
    outcome: Arc<Outcome>,
    worker: usize,
) -> usize {
    if let Err(e) = fetch(out, &client, &url, &counter, &outcome).await {
        write_debug!(
            out,
            "Download request failed: {}\n",
            crate::output::error_text(&e)
        );
        outcome.fail(e);
        tokio::time::sleep(RETRY_DELAY).await;
    }
    worker
}

/// Makes one download request. An error means it brought no test data: the
/// request failed, or its answer was not a success or had no body.
async fn fetch(
    out: Output,
    client: &HttpClient,
    url: &Url,
    counter: &BytesCounter,
    outcome: &Outcome,
) -> anyhow::Result<()> {
    let deadline = stream_deadline(client);
    let resp = send_request(client, deadline, Method::GET, url, RequestBody::Empty).await?;
    // an error page is not test data, so it is not counted
    let resp = refusal("download", resp, deadline).await?;
    let facts = ConnectionFacts::of(&resp);

    let mut received = 0u64;
    let read = async {
        let mut body = resp.into_body();
        while let Some(frame) = body.frame().await {
            if let Some(data) = frame?.data_ref() {
                if !data.is_empty() {
                    // Noted with the first data and not at the end of the
                    // body, because the phase aborts the requests still
                    // reading when its window closes.
                    if received == 0 {
                        outcome.succeed();
                        let mut ran_over = outcome.ran_over.lock().unwrap();
                        ran_over.add(&facts, Instant::now());
                    }
                    received += data.len() as u64;
                    counter.add(data.len() as u64);
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let read = within(deadline, read).await;

    if received == 0 {
        // success without a single byte is not test data either
        return Err(match read {
            Some(Ok(())) => anyhow::anyhow!("the download request returned no data"),
            Some(Err(e)) => e,
            None => TimedOut(client.timeout()).into(),
        });
    }
    // A body that was cut short counts all the same, whoever cut it: the
    // timeout or the server. What arrived did cross the link, and on a slow
    // link no request gets its whole body.
    if let Some(Err(e)) = read {
        write_debug!(
            out,
            "Failed when reading HTTP response: {}\n",
            crate::output::error_text(&e)
        );
    }
    Ok(())
}

/// What every upload request of a phase shares.
#[derive(Clone)]
struct UploadJob {
    out: Output,
    /// The client of each worker.
    clients: Arc<[HttpClient]>,
    url: Url,
    payload: Option<Bytes>,
    counter: Arc<BytesCounter>,
    outcome: Arc<Outcome>,
    /// What the requests without an answer whose data counts ran over.
    unanswered: Arc<Mutex<RanOver>>,
    /// The HTTP version the server last answered with, or the one it answered
    /// the probe with as long as it has not.
    version: Arc<Mutex<&'static str>>,
    /// What the request of each worker has sent, so that the phase can still
    /// ask after aborting them.
    running: Arc<[Mutex<Option<Arc<SentBytes>>>]>,
}

impl UploadJob {
    /// What the data that counts ran over. Only an answer tells HTTP/1.0 from
    /// HTTP/1.1, so the requests without one are taken to have the version of
    /// the last answer.
    fn ran_over(&self) -> RanOver {
        let mut unanswered = self.unanswered.lock().unwrap().clone();
        if *self.version.lock().unwrap() == "HTTP/1.0" {
            unanswered = unanswered.as_http_10();
        }
        let mut ran_over = self.outcome.ran_over.lock().unwrap().clone();
        ran_over.merge(unanswered);
        ran_over
    }
}

/// Notes what an upload ran over when it is done with, which the end of the
/// phase can bring at any point.
struct Noted<'a> {
    job: &'a UploadJob,
    sent: Arc<SentBytes>,
    trace: ConnectionTrace,
    /// What the answer came over, once there is one.
    answer: Option<ConnectionFacts>,
}

impl Drop for Noted<'_> {
    fn drop(&mut self) {
        if let Some(answer) = &self.answer {
            *self.job.version.lock().unwrap() = answer.protocol;
        }
        let Some(since) = self.sent.counted() else {
            return;
        };
        if let Some(answer) = &self.answer {
            let mut ran_over = self.job.outcome.ran_over.lock().unwrap();
            ran_over.add(answer, since);
        } else if let Some(facts) = self.trace.facts() {
            self.job.unanswered.lock().unwrap().add(&facts, since);
        }
    }
}

/// Uploads once for `worker`, and returns it for its replacement. The body
/// counts itself as hyper takes it, see `UploadBody`.
async fn upload_once(job: UploadJob, worker: usize) -> usize {
    let out = job.out;
    let size = job.payload.as_ref().map_or(0, |p| p.len() as u64);
    let sent = Arc::new(SentBytes::new(job.counter.clone(), size));
    *job.running[worker].lock().unwrap() = Some(sent.clone());

    let client = &job.clients[worker];
    let deadline = stream_deadline(client);
    let body = RequestBody::Stream(BodyExt::boxed(UploadBody::new(
        job.payload.clone(),
        sent.clone(),
    )));
    let mut noted = Noted {
        job: &job,
        sent: sent.clone(),
        trace: ConnectionTrace::default(),
        answer: None,
    };
    let result = send_upload(client, deadline, &job.url, body, &noted.trace).await;
    noted.answer = result.as_ref().ok().map(ConnectionFacts::of);

    // A request that was not accepted has still carried data when it had
    // been sending for a while, however it ended: at the timeout or on a
    // dropped connection. A body that never ends can also be cut by the
    // server, with the status a server sends once it has read as much as it
    // takes. Any other error status is a refusal, however long the request
    // took to get it.
    let timed_out = matches!(&result, Err(e) if e.is::<TimedOut>());
    let cut = job.payload.is_none()
        && matches!(&result, Ok(resp) if resp.status() == StatusCode::PAYLOAD_TOO_LARGE)
        && sent.started();
    let streamed = cut || (result.is_err() && sent.sending(timed_out));
    sent.settle();
    if streamed {
        job.outcome.carry();
    }

    let failure = match result {
        Ok(resp) => match refusal("upload", resp, deadline).await {
            Ok(resp) => {
                // A request is accepted once the server answers it with
                // success: it has the payload then, whatever becomes of the
                // rest of its answer.
                job.outcome.succeed();
                // Discarded frame by frame so the connection can be reused.
                // Collecting it instead retained whatever the server chose to
                // send, per stream, for the whole test.
                let read = async {
                    let mut body = resp.into_body();
                    while let Some(frame) = body.frame().await {
                        frame?;
                    }
                    Ok::<_, anyhow::Error>(())
                };
                if let Some(Err(e)) = within(deadline, read).await {
                    write_debug!(
                        out,
                        "Failed when reading HTTP response: {}\n",
                        crate::output::error_text(&e)
                    );
                }
                None
            }
            Err(e) => Some((e, true)),
        },
        Err(e) => Some((e, false)),
    };

    // The timeout cuts a request off while it is sending on a slow uplink,
    // and with --no-pre-allocate where the body never ends. Such a request
    // has not failed, and the next one follows it at once. Any other error
    // is a failure.
    if let Some((e, answered)) = failure {
        if !(streamed && timed_out) {
            write_debug!(
                out,
                "Upload request failed: {}\n",
                crate::output::error_text(&e)
            );
            if streamed {
                // what was sent before the request was cut stays counted
                job.outcome.fail(e);
            } else if answered {
                // what a refused request sent stays counted as well: it did
                // cross the link
                job.outcome.refuse(e);
            } else if timed_out {
                // The timeout ended a request that had handed its payload
                // over at once, or that sent nothing. What it sent may still
                // be on its way, so it stays counted.
                job.outcome.fail(e);
            } else {
                // A connection that is dropped at once took in no more than
                // the buffers on the way hold. Dropped requests are replaced
                // several times a second, and that would add up.
                job.outcome.fail(e);
                sent.discount();
            }
            tokio::time::sleep(RETRY_DELAY).await;
        }
    }
    worker
}

/// How long `upload_target` may take in all.
const UPLOAD_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Finds where the upload URL is, by sending it a POST without a body and
/// going where the answers point. The upload does not follow a redirect: a
/// 301 or 302 would turn it into a GET without the payload, and a 307 or 308
/// cannot send the stream again. The payload would go to a server that only
/// redirects, and nothing behind it would be measured.
///
/// A 303 is left alone. It answers a POST the server has taken and names a
/// page to read, not another place to send the data to.
///
/// The payload stays with the listed server. A redirect may lead to another
/// path there, and from plain HTTP to HTTPS, which is what the public servers
/// that redirect their upload do. A redirect to another host or port is an
/// error, and so is one from https to http and the tenth redirect, which the
/// client refuses for every request. Nothing is sent to the place such a
/// redirect names.
///
/// Unless the redirects end at a place that takes the empty POST, the test
/// runs against the listed URL as it did before. That POST shows only that
/// the place answers. Whether it reads the payload is not known, just as it is
/// not known for the listed URL.
///
/// It sets `version` to the HTTP version of the last answer, if it gets any.
async fn upload_target(
    out: Output,
    client: &HttpClient,
    listed: &Url,
    version: &mut &'static str,
) -> anyhow::Result<Url> {
    let lookup = async {
        let mut target = listed.clone();
        let mut redirects = 0;
        loop {
            let deadline = stream_deadline(client);
            let resp = match within(
                deadline,
                client.send_streaming_once(Method::POST, &target, RequestBody::Empty, None),
            )
            .await
            .unwrap_or_else(|| Err(TimedOut(client.timeout()).into()))
            {
                Ok(resp) => resp,
                Err(e) => {
                    write_debug!(
                        out,
                        "Could not ask where the upload URL is: {}\n",
                        output::error_text(&e)
                    );
                    return Ok(listed.clone());
                }
            };
            *version = ConnectionFacts::of(&resp).protocol;
            let status = resp.status();
            let location = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .filter(|l| !l.is_empty())
                .map(str::to_string);
            // a short page is read, so that the next hop can use the connection
            let read = async {
                let mut body = resp.into_body();
                let mut read = 0;
                while read < UPLOAD_PROBE_PAGE {
                    match body.frame().await {
                        Some(Ok(frame)) => read += frame.data_ref().map_or(0, |d| d.len()),
                        _ => break,
                    }
                }
            };
            within(deadline, read).await;

            match status {
                StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT => {
                    let Some(next) = location.and_then(|l| target.join(&l).ok()) else {
                        write_debug!(out, "The upload URL redirects without a usable Location\n");
                        return Ok(listed.clone());
                    };
                    let shown = without_query(&next);
                    write_debug!(
                        out,
                        "The upload URL redirects to {}\n",
                        output::sanitize(&shown)
                    );
                    redirects += 1;
                    if target.scheme() == "https" && next.scheme() == "http" {
                        anyhow::bail!(
                            "Post \"{shown}\": refusing to follow a redirect from https to http"
                        );
                    }
                    if redirects == MAX_UPLOAD_REDIRECTS {
                        anyhow::bail!(
                            "Post \"{shown}\": stopped after {MAX_UPLOAD_REDIRECTS} redirects"
                        );
                    }
                    if !same_server(listed, &next) {
                        anyhow::bail!(
                            "Post \"{shown}\": the upload URL redirects to another server"
                        );
                    }
                    target = next;
                }
                _ if status.is_success() => return Ok(target),
                _ => {
                    if redirects > 0 {
                        write_debug!(
                            out,
                            "The upload URL redirects to a place that answers HTTP {}, using the listed one\n",
                            status.as_u16()
                        );
                    }
                    return Ok(listed.clone());
                }
            }
        }
    };
    match tokio::time::timeout(UPLOAD_PROBE_TIMEOUT, lookup).await {
        Ok(result) => result,
        Err(_) => {
            write_debug!(
                out,
                "Could not ask where the upload URL is: no answer within {UPLOAD_PROBE_TIMEOUT:?}\n"
            );
            Ok(listed.clone())
        }
    }
}

/// How much of a page `upload_target` reads before it goes on.
const UPLOAD_PROBE_PAGE: usize = 2 << 10;
/// The redirect `upload_target` stops at, as every request does: the tenth.
const MAX_UPLOAD_REDIRECTS: usize = 10;

/// Whether `next` is at the server of the listed URL: the same host and port,
/// and the same scheme or HTTPS in place of plain HTTP. The URL parser leaves
/// out a scheme's default port, so `http://h` may become `https://h`.
fn same_server(listed: &Url, next: &Url) -> bool {
    listed.host_str() == next.host_str()
        && listed.port() == next.port()
        && (listed.scheme() == next.scheme()
            || (listed.scheme() == "http" && next.scheme() == "https"))
}

/// `url` as a message shows it: without a password, a query or a fragment,
/// any of which can carry a token.
fn without_query(url: &Url) -> String {
    let mut shown = url.clone();
    shown.set_query(None);
    shown.set_fragment(None);
    if shown.password().is_some() {
        let _ = shown.set_password(Some("xxxxx"));
    }
    shown.to_string()
}

/// When `--timeout` runs out for a transfer stream starting now, or `None` when
/// it is zero, which means no timeout, the same as for every other request.
/// One deadline covers the request and the response body, as the Go client's
/// `http.Client.Timeout` does.
fn stream_deadline(client: &HttpClient) -> Option<tokio::time::Instant> {
    let timeout = client.timeout();
    (!timeout.is_zero()).then(|| tokio::time::Instant::now() + timeout)
}

/// Runs `fut` until `deadline`. Returns `None` if the deadline cut it short.
async fn within<T>(
    deadline: Option<tokio::time::Instant>,
    fut: impl std::future::Future<Output = T>,
) -> Option<T> {
    match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, fut).await.ok(),
        None => Some(fut.await),
    }
}

/// Sends a download request and waits for the response head. It follows
/// redirects, as every request but the upload does.
async fn send_request(
    client: &HttpClient,
    deadline: Option<tokio::time::Instant>,
    method: Method,
    url: &Url,
    body: RequestBody,
) -> anyhow::Result<Response<Body>> {
    within(deadline, client.send_streaming(method, url, body))
        .await
        .unwrap_or_else(|| Err(TimedOut(client.timeout()).into()))
}

/// Sends an upload request and waits for the response head, which for an
/// upload normally covers sending the whole body. It follows no redirect: a
/// 301, 302 or 303 would turn it into a GET without the payload, whose answer
/// would count as an accepted upload. A redirect is its answer.
async fn send_upload(
    client: &HttpClient,
    deadline: Option<tokio::time::Instant>,
    url: &Url,
    body: RequestBody,
    trace: &ConnectionTrace,
) -> anyhow::Result<Response<Body>> {
    within(
        deadline,
        client.send_streaming_once(Method::POST, url, body, Some(trace)),
    )
    .await
    .unwrap_or_else(|| Err(TimedOut(client.timeout()).into()))
}

/// The answer to a transfer request if it is a success, which is any 2xx
/// status. Anything else comes with an error page or nothing, not with test
/// data, and that includes a redirect the upload does not follow.
///
/// A short error page is read to its end, so that the retry can use the
/// connection again and does not open a new one each time. A page that does
/// not say how long it is is left alone: reading it could wait for a server
/// that never ends it.
async fn refusal(
    phase: &str,
    resp: Response<Body>,
    deadline: Option<tokio::time::Instant>,
) -> anyhow::Result<Response<Body>> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let short = http_body::Body::size_hint(resp.body())
        .exact()
        .is_some_and(|n| n > 0 && n <= ERROR_PAGE_LIMIT);
    if short {
        let _ = within(deadline, resp.into_body().collect()).await;
    }
    Err(anyhow::anyhow!(refused(phase, status)))
}

use upload_body::{SentBytes, UploadBody};

/// The upload request body, in a module of its own so that its fields are
/// private: `UploadBody::new` is the only way to build one, so every upload
/// gets its filler decided there.
mod upload_body {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use std::sync::Mutex;
    use std::time::Instant;

    use bytes::Bytes;
    use http_body::{Body, Frame, SizeHint};

    use super::{FILLER_CHUNK, SENDING_PROOF, UPLOAD_CHUNK};
    use crate::defs::bytes_counter::{random_data, BytesCounter};

    /// What one upload request has sent, counted into the phase total as
    /// hyper takes it, with the time of its first byte and of the last byte
    /// of its payload. hyper may still poll the body after the request has
    /// failed, so everything is locked.
    pub(in crate::defs::server) struct SentBytes {
        total: Arc<BytesCounter>,
        /// The length of the payload, zero for a body that never ends.
        size: u64,
        state: Mutex<SentState>,
    }

    #[derive(Default)]
    struct SentState {
        n: u64,
        first: Option<Instant>,
        whole: Option<Instant>,
        /// Discounted, so whatever follows is not counted either.
        gone: bool,
        /// The request has its answer or its error, and was judged then.
        settled: bool,
    }

    impl SentBytes {
        pub(in crate::defs::server) fn new(total: Arc<BytesCounter>, size: u64) -> Self {
            Self {
                total,
                size,
                state: Mutex::new(SentState::default()),
            }
        }

        fn add(&self, n: u64) {
            let mut state = self.state.lock().unwrap();
            if state.gone {
                return;
            }
            let now = Instant::now();
            state.first.get_or_insert(now);
            state.n += n;
            if self.size > 0 && state.n >= self.size && state.whole.is_none() {
                state.whole = Some(now);
            }
            self.total.add(n);
        }

        /// Whether the request has sent anything.
        pub(in crate::defs::server) fn started(&self) -> bool {
            self.state.lock().unwrap().first.is_some()
        }

        /// Whether the request has been sending: for `SENDING_PROOF` since
        /// its first byte, or for any time at all when it is known to have
        /// lasted, as one does that the timeout cut off. A payload that was
        /// handed over whole within `SENDING_PROOF` is not being sent any
        /// more. The buffers on the way took it in, or the server did, and
        /// the request has only waited for its answer since.
        pub(in crate::defs::server) fn sending(&self, lasted: bool) -> bool {
            let state = self.state.lock().unwrap();
            let Some(first) = state.first else {
                return false;
            };
            if !lasted && first.elapsed() < SENDING_PROOF {
                return false;
            }
            state
                .whole
                .is_none_or(|whole| whole.duration_since(first) >= SENDING_PROOF)
        }

        /// When the request sent its first byte, `None` if nothing it has
        /// sent is in the phase total.
        pub(in crate::defs::server) fn counted(&self) -> Option<Instant> {
            let state = self.state.lock().unwrap();
            state.first.filter(|_| !state.gone)
        }

        /// Takes what the request has sent back out of the phase total, and
        /// keeps out what it may still send.
        pub(in crate::defs::server) fn discount(&self) {
            let mut state = self.state.lock().unwrap();
            state.gone = true;
            self.total.discount(state.n);
            state.n = 0;
        }

        /// Notes that the request has its answer or its error.
        pub(in crate::defs::server) fn settle(&self) {
            self.state.lock().unwrap().settled = true;
        }

        pub(in crate::defs::server) fn settled(&self) -> bool {
            self.state.lock().unwrap().settled
        }
    }

    /// The request body for the upload test.
    ///
    /// With a payload it sends exactly that blob once; without one it produces
    /// random data indefinitely, until the test duration cancels the request.
    ///
    /// Each frame is added to the upload total as hyper takes it, so the total
    /// is request body bytes, which is what the Go client's TeeReader around
    /// its request body counts: no request heads, chunk framing or TLS
    /// overhead. A frame taken is not yet sent -- hyper takes one whenever its
    /// write buffer has room -- so the phase caps the total at what the
    /// connections have written; see `BytesCounter::set_wire`.
    pub(super) struct UploadBody {
        payload: Option<Bytes>,
        pos: usize,
        /// The block sent over and over when there is no pre-allocated payload,
        /// and empty when there is one.
        filler: Bytes,
        /// What this request has sent, counted into the phase's total.
        sent: Arc<SentBytes>,
    }

    impl UploadBody {
        pub(in crate::defs::server) fn new(payload: Option<Bytes>, sent: Arc<SentBytes>) -> Self {
            // Only the endless stream ever sends the filler.
            let filler = match payload {
                Some(_) => Bytes::new(),
                None => Bytes::from(random_data(FILLER_CHUNK)),
            };
            Self {
                payload,
                pos: 0,
                filler,
                sent,
            }
        }
    }

    impl Body for UploadBody {
        type Data = Bytes;
        type Error = std::io::Error;

        /// Without an exact size hyper frames the POST as `Transfer-Encoding:
        /// chunked`, and a backend whose parser reads fixed blocks rather than
        /// chunk-decoding then waits for a block that never fills: the request
        /// never completes and one payload is all the test ever sends. The Go
        /// client sets Content-Length for the same reason. The endless
        /// `--no-pre-allocate` stream has no length to declare and stays chunked.
        fn size_hint(&self) -> SizeHint {
            match &self.payload {
                Some(payload) => SizeHint::with_exact((payload.len() - self.pos) as u64),
                None => SizeHint::default(),
            }
        }

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();

            let chunk = match &this.payload {
                Some(payload) => {
                    if this.pos >= payload.len() {
                        return Poll::Ready(None);
                    }
                    let end = (this.pos + UPLOAD_CHUNK).min(payload.len());
                    let out = payload.slice(this.pos..end);
                    this.pos = end;
                    out
                }
                // One block per request, resliced, rather than a fresh one per
                // frame. The point of --no-pre-allocate is not to hold the whole
                // payload, which one block does not; generating it again for
                // every frame cost about seventeen times the CPU of the
                // pre-allocated path and saved no memory at all.
                None => this.filler.clone(),
            };

            this.sent.add(chunk.len() as u64);
            Poll::Ready(Some(Ok(Frame::data(chunk))))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The filler is only ever sent without a pre-allocated payload, so a
        /// body that has one must not generate it.
        #[test]
        fn only_a_body_without_a_payload_generates_filler() {
            let sent = Arc::new(SentBytes::new(Arc::new(BytesCounter::new()), 7));
            let with_payload = UploadBody::new(Some(Bytes::from_static(b"payload")), sent.clone());
            assert!(
                with_payload.filler.is_empty(),
                "filler was generated for a pre-allocated payload"
            );
            assert_eq!(UploadBody::new(None, sent).filler.len(), FILLER_CHUNK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sponsor_renders_name_and_url() {
        let s = Server {
            sponsor_name: "Clouvider".into(),
            sponsor_url: "https://www.clouvider.co.uk/".into(),
            ..Default::default()
        };
        assert_eq!(
            s.sponsor(Output::default()),
            "Clouvider @ https://www.clouvider.co.uk/"
        );
    }

    #[test]
    fn sponsor_defaults_to_https() {
        let s = Server {
            sponsor_name: "Example".into(),
            sponsor_url: "example.com".into(),
            ..Default::default()
        };
        assert_eq!(
            s.sponsor(Output::default()),
            "Example @ https://example.com"
        );
    }

    #[test]
    fn sponsor_is_empty_without_a_name() {
        assert_eq!(Server::default().sponsor(Output::default()), "");
    }

    /// The probe's connection is reported whatever the status, but not for an
    /// answer that carried a body or broke off.
    #[test]
    fn a_probe_reports_its_connection_unless_its_answer_had_a_body_or_broke_off() {
        let broke = || Some(anyhow::anyhow!("unexpected EOF"));
        for (status, body, body_error, up, tls) in [
            (StatusCode::OK, &b""[..], None, true, true),
            (StatusCode::NOT_FOUND, b"", None, false, true),
            (StatusCode::OK, b"x", None, false, false),
            (StatusCode::NOT_FOUND, b"x", None, false, false),
            (StatusCode::OK, b"", broke(), false, false),
            (StatusCode::NOT_FOUND, b"x", broke(), false, false),
        ] {
            let case = format!("{status} {body:?} {body_error:?}");
            let facts = crate::http::TlsFacts {
                version: "TLSv1.3".into(),
                cipher: "TLS_AES_128_GCM_SHA256".into(),
            };
            let s = ServerStatus::of_answer(status, body, body_error, Some(facts));
            assert_eq!(s.up(), up, "{case}");
            assert_eq!(s.tls.is_some(), tls, "{case}");
        }
    }

    // Go's net/http status table, where it differs from the http crate's, a
    // few where they agree, and a code neither knows.
    #[test]
    fn status_text_is_gos() {
        for (code, text) in [
            (203, Some("Non-Authoritative Information")),
            (404, Some("Not Found")),
            (413, Some("Request Entity Too Large")),
            (414, Some("Request URI Too Long")),
            (416, Some("Requested Range Not Satisfiable")),
            (422, Some("Unprocessable Entity")),
            (500, Some("Internal Server Error")),
            (599, None),
        ] {
            let status = StatusCode::from_u16(code).unwrap();
            assert_eq!(go_status_text(status), text, "{code}");
        }
    }
}

#[cfg(test)]
mod transfer_tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use hyper_util::client::legacy::connect::{Connected, Connection};

    use super::*;
    use crate::http::{
        client_builder, BindOptions, HttpClient, HttpVersion, MeteredConnector, ReqBody,
        TlsSettings, WriteMeter,
    };

    /// Answers every request only after `delay`, so a stream completes only if
    /// nothing cancels it while it waits. Returns the address it listens on.
    async fn slow_server(delay: Duration) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata")
                        .await;
                    // Read the request away, so closing does not reset it.
                    let mut buf = [0u8; 8192];
                    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        addr
    }

    /// --timeout 0 means no timeout, so it must not cut a transfer stream
    /// short, however long the server takes to answer.
    #[tokio::test]
    async fn a_zero_timeout_does_not_cut_transfer_streams_short() {
        let addr = slow_server(Duration::from_millis(200)).await;
        let url = Url::parse(&format!("http://{addr}/")).unwrap();
        let client = client_with_timeout(Duration::ZERO);

        let counter = Arc::new(BytesCounter::new());
        let outcome = Arc::new(Outcome::default());
        download_once(
            Output::default(),
            client.clone(),
            url.clone(),
            counter.clone(),
            outcome.clone(),
            0,
        )
        .await;
        assert!(
            outcome.succeeded() && outcome.failure().is_none(),
            "the download stream was cut short"
        );
        assert_eq!(counter.total(), 4, "the whole response must be counted");

        let job = upload_job(client, url, Some(Bytes::from_static(&[0; 1024])));
        upload_once(job.clone(), 0).await;
        assert!(
            job.outcome.succeeded() && job.outcome.failure().is_none(),
            "the upload stream was cut short"
        );
    }

    /// One worker's upload, for calling `upload_once` on its own.
    fn upload_job(client: HttpClient, url: Url, payload: Option<Bytes>) -> UploadJob {
        UploadJob {
            out: Output::default(),
            clients: Arc::from([client]),
            url,
            payload,
            counter: Arc::new(BytesCounter::new()),
            outcome: Arc::new(Outcome::default()),
            unanswered: Arc::default(),
            version: Arc::new(Mutex::new("HTTP/1.1")),
            running: std::iter::once(Mutex::new(None)).collect(),
        }
    }

    fn client_with_timeout(timeout: Duration) -> HttpClient {
        HttpClient::new(
            BindOptions::default(),
            &crate::http::TlsConfig::new(&TlsSettings {
                ca_cert: None,
                skip_verify: false,
            })
            .unwrap(),
            crate::http::HttpVersion::Http1,
            timeout,
            3,
            "test",
        )
        .unwrap()
    }

    fn client() -> HttpClient {
        client_with_timeout(Duration::from_secs(5))
    }

    fn opts(duration: Duration) -> TransferOptions {
        TransferOptions {
            out: Output {
                quiet: true,
                ..Output::default()
            },
            use_bytes: false,
            use_mebi: false,
            requests: 3,
            chunks: 1,
            upload_size: 1,
            no_prealloc: false,
            duration,
            probe_redirected: false,
            probe_protocol: "HTTP/1.1",
        }
    }

    /// Accepts every connection and drops it at once, so every stream fails
    /// immediately. Returns the address it listens on.
    async fn hostile_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => drop(stream),
                    Err(_) => return,
                }
            }
        });
        addr
    }

    fn server_at(addr: std::net::SocketAddr) -> Server {
        Server {
            server: format!("http://{addr}/"),
            download_url: "garbage.php".into(),
            upload_url: "empty.php".into(),
            ping_url: "empty.php".into(),
            ..Default::default()
        }
    }

    /// Accepts connections and counts them but never answers, so every
    /// connection a client opens stays open and busy. Returns the address it
    /// listens on, the count and how many the client has closed.
    #[cfg(feature = "http2")]
    async fn silent_server() -> (std::net::SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let (count, gone) = (accepted.clone(), closed.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let gone = gone.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
                    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
                    gone.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        (addr, accepted, closed)
    }

    /// Under HTTP/2 every worker gets a connection of its own, and keeps it
    /// from the download to the upload, as in the Go client. One pool shared
    /// by all of them would carry every stream over a single connection.
    /// The next server starts with new ones.
    #[cfg(feature = "http2")]
    #[tokio::test]
    async fn every_worker_has_its_own_http2_connection_for_a_server() {
        let client = HttpClient::new(
            BindOptions::default(),
            &crate::http::TlsConfig::new(&TlsSettings {
                ca_cert: None,
                skip_verify: false,
            })
            .unwrap(),
            crate::http::HttpVersion::Http2,
            Duration::from_secs(5),
            3,
            "test",
        )
        .unwrap();
        let opts = opts(Duration::from_millis(300));

        let (addr, accepted, closed) = silent_server().await;
        let server = server_at(addr);

        let _ = server.download(&client, &TelemetryLog::new(), &opts).await;
        assert_eq!(accepted.load(Ordering::SeqCst), opts.requests, "download");

        let _ = server.upload(&client, &TelemetryLog::new(), &opts).await;
        assert_eq!(accepted.load(Ordering::SeqCst), opts.requests, "upload");
        assert_eq!(closed.load(Ordering::SeqCst), 0, "closed before the end");

        // The next server's workers start afresh, and these connections go.
        client.forget_connections();
        let deadline = Instant::now() + Duration::from_secs(5);
        while closed.load(Ordering::SeqCst) < opts.requests && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(closed.load(Ordering::SeqCst), opts.requests, "left open");
    }

    /// A phase must run for its whole window even when every stream dies at
    /// once. It used to end when the pool drained, so a link that broke every
    /// connection finished in milliseconds and divided its bytes by that. With
    /// nothing transferred it then fails, as in the Go client, rather than
    /// reporting 0 Mbps.
    #[tokio::test]
    async fn a_download_phase_lasts_its_full_duration_and_fails_if_every_stream_fails() {
        let addr = hostile_server().await;
        let server = server_at(addr);
        let window = Duration::from_secs(2);

        let started = Instant::now();
        let result = server
            .download(&client(), &TelemetryLog::new(), &opts(window))
            .await;
        let elapsed = started.elapsed();

        assert!(
            elapsed >= window,
            "phase ended after {elapsed:?}, before its {window:?} window"
        );
        assert!(
            result.is_err(),
            "a link that carried nothing gave {result:?}"
        );
    }

    /// The same for upload, which has its own copy of the loop. A request
    /// that is dropped at once is not counted either.
    #[tokio::test]
    async fn an_upload_phase_lasts_its_full_duration_and_fails_if_every_stream_fails() {
        let addr = hostile_server().await;
        let server = server_at(addr);
        let window = Duration::from_secs(2);

        let started = Instant::now();
        let result = server
            .upload(&client(), &TelemetryLog::new(), &opts(window))
            .await;

        assert!(
            started.elapsed() >= window,
            "phase ended after {:?}, before its {window:?} window",
            started.elapsed()
        );
        assert!(
            result.is_err(),
            "a link that carried nothing gave {result:?}"
        );
    }

    /// Takes one upload whole, answers it and closes, and refuses every
    /// connection after it. Returns the address and a receiver for the bytes
    /// read.
    async fn one_upload_server() -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Receiver<Vec<u8>>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (report, arrived) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drop(listener);
            let mut arrived = Vec::new();
            let mut buf = [0u8; 8192];
            let complete = |arrived: &[u8]| {
                let head = arrived.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
                let length: usize = String::from_utf8_lossy(&arrived[..head])
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().to_string())
                    })?
                    .parse()
                    .ok()?;
                (arrived.len() >= head + length).then_some(())
            };
            while complete(&arrived).is_none() {
                match stream.read(&mut buf).await {
                    Ok(n) if n > 0 => arrived.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = report.send(arrived);
        });
        (addr, arrived)
    }

    /// The upload total is the request body, each byte counted once, as the Go
    /// client's TeeReader counts it. Counting on the socket also took in the
    /// request head. The requests that follow find the connection refused and
    /// send nothing.
    #[tokio::test]
    async fn the_upload_total_is_the_request_body_and_nothing_else() {
        let (addr, arrived) = one_upload_server().await;
        let mut opts = opts(Duration::from_secs(1));
        opts.requests = 1;
        // KiB: several frames and a short last one, so a frame counted twice
        // or not at all shows.
        opts.upload_size = 50;

        let (_, counted, _) = server_at(addr)
            .upload(&client(), &TelemetryLog::new(), &opts)
            .await
            .expect("an accepted upload is a measurement");
        let arrived = tokio::time::timeout(Duration::from_secs(10), arrived)
            .await
            .expect("the server took the upload")
            .unwrap();

        let head = arrived
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("a request head arrived")
            + 4;
        let body = (arrived.len() - head) as u64;
        assert_eq!(body, 50 * 1024, "one whole payload should have arrived");
        assert_eq!(
            counted, body,
            "the upload total is not the request body ({head} head bytes arrived with it)"
        );
    }

    /// Accepts every connection and reads what arrives on it, but never
    /// answers. Returns the address and the number of connections accepted.
    async fn unanswering_server() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        (addr, accepted)
    }

    /// Answers every request with a head promising a body it never sends.
    async fn stalling_server() -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    if !matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {
                        return;
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
                        .await;
                    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        addr
    }

    /// A request whose timeout runs out before its response head arrives
    /// failed, as it does in the Go client, where the timeout fires inside
    /// `Do`. An upload that handed its payload over at once was not sending
    /// either, so it carried nothing.
    #[tokio::test]
    async fn a_timeout_before_the_response_head_fails_the_request() {
        let (addr, _) = unanswering_server().await;
        let url = Url::parse(&format!("http://{addr}/")).unwrap();
        let client = client_with_timeout(Duration::from_millis(200));

        let outcome = Arc::new(Outcome::default());
        download_once(
            Output::default(),
            client.clone(),
            url.clone(),
            Arc::new(BytesCounter::new()),
            outcome.clone(),
            0,
        )
        .await;
        assert!(!outcome.succeeded(), "download");
        assert!(
            outcome.failure().is_some_and(|e| e.is::<TimedOut>()),
            "download"
        );

        let job = upload_job(client, url, Some(Bytes::from_static(&[0; 1024])));
        upload_once(job.clone(), 0).await;
        let outcome = &job.outcome;
        assert!(!outcome.succeeded() && !outcome.carried(), "upload");
        assert!(
            outcome.failure().is_some_and(|e| e.is::<TimedOut>()),
            "upload"
        );
    }

    /// A download whose timeout runs out before any of its body arrived
    /// brought no data, so it failed. An upload is accepted with its answer,
    /// whatever becomes of the body of that answer.
    #[tokio::test]
    async fn a_timeout_before_any_data_fails_a_download_but_not_an_accepted_upload() {
        let addr = stalling_server().await;
        let url = Url::parse(&format!("http://{addr}/")).unwrap();
        let client = client_with_timeout(Duration::from_millis(200));

        let outcome = Arc::new(Outcome::default());
        download_once(
            Output::default(),
            client.clone(),
            url.clone(),
            Arc::new(BytesCounter::new()),
            outcome.clone(),
            0,
        )
        .await;
        assert!(!outcome.succeeded(), "download");
        assert!(
            outcome.failure().is_some_and(|e| e.is::<TimedOut>()),
            "download"
        );

        let job = upload_job(client, url, Some(Bytes::from_static(&[0; 1024])));
        upload_once(job.clone(), 0).await;
        assert!(job.outcome.succeeded(), "upload");
        assert!(job.outcome.failure().is_none(), "upload");
    }

    /// An upload the server never answers fails with its timeout, and each
    /// one is replaced after a pause, as in the Go client: not as fast as the
    /// timeout runs out.
    #[tokio::test]
    async fn an_upload_that_times_out_unanswered_fails_and_is_replaced_after_a_pause() {
        let (addr, accepted) = unanswering_server().await;
        let mut opts = opts(Duration::from_secs(1));
        opts.requests = 1;

        let result = server_at(addr)
            .upload(
                &client_with_timeout(Duration::from_millis(200)),
                &TelemetryLog::new(),
                &opts,
            )
            .await;

        let err = result.expect_err("an upload nothing answered is no measurement");
        assert!(err.is::<TimedOut>(), "{err:#}");
        // 200 ms of ramp-up and a 1 s window: a timeout and a pause each time
        // make three requests, and without the pause there would be six.
        let accepted = accepted.load(Ordering::SeqCst);
        assert!(
            (2..=4).contains(&accepted),
            "{accepted} requests, want the upload replaced after each timeout and pause"
        );
    }

    /// What the peer of a `Stalled` connection takes before it stops reading.
    /// Not a whole number of the batches hyper queues: a budget ending on that
    /// boundary would leave nothing queued.
    const TAKES: usize = 300_000;

    /// A connection whose peer takes `TAKES` bytes and then nothing more, and
    /// never answers. It is its own connector.
    #[derive(Clone, Default)]
    struct Stalled {
        /// Whether it says that it takes several buffers at once, as a TCP
        /// stream does.
        vectored: bool,
        taken: Arc<AtomicUsize>,
        /// The largest buffer it was handed.
        largest: Arc<AtomicUsize>,
    }

    impl hyper::rt::Read for Stalled {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl hyper::rt::Write for Stalled {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.largest.fetch_max(buf.len(), Ordering::SeqCst);
            let n = buf.len().min(TAKES - self.taken.load(Ordering::SeqCst));
            if n == 0 {
                return Poll::Pending;
            }
            self.taken.fetch_add(n, Ordering::SeqCst);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }
    }

    impl Connection for Stalled {
        fn connected(&self) -> Connected {
            Connected::new()
        }
    }

    impl tower_service::Service<http::Uri> for Stalled {
        type Response = Self;
        type Error = std::io::Error;
        type Future = std::future::Ready<std::io::Result<Self>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: http::Uri) -> Self::Future {
            std::future::ready(Ok(self.clone()))
        }
    }

    /// Uploads `payload`, or an endless body without one, until `connection`
    /// takes no more.
    async fn upload_until_stalled(
        connection: &Stalled,
        meter: &Arc<WriteMeter>,
        counter: &Arc<BytesCounter>,
        payload: Option<Bytes>,
    ) {
        let client = client_builder(1, HttpVersion::Http1)
            .build::<_, ReqBody>(MeteredConnector::new(connection.clone(), meter.clone()));
        let sent = Arc::new(SentBytes::new(counter.clone(), 0));
        let request = http::Request::post("http://stalled.invalid/")
            .body(BodyExt::boxed(UploadBody::new(payload, sent)))
            .unwrap();
        // Nothing ever answers, so this only ends at the timeout.
        let _ = tokio::time::timeout(Duration::from_millis(500), client.request(request)).await;
        assert_eq!(
            connection.taken.load(Ordering::SeqCst),
            TAKES,
            "the connection took less than it could"
        );
    }

    /// hyper takes upload frames while its write buffer has room, which runs
    /// ahead of writing them, and each frame is counted as it is taken. Without
    /// the ceiling that queue is reported as sent: it holds hundreds of
    /// kilobytes, and on a slow uplink filling it is most of what a window
    /// does.
    #[tokio::test]
    async fn an_upload_counts_no_more_than_the_connection_wrote() {
        // The same upload twice: without the ceiling to show the queue is
        // counted, and with it.
        let mut counted = Vec::new();
        for ceiling in [false, true] {
            let connection = Stalled {
                vectored: true,
                ..Stalled::default()
            };
            let meter = Arc::new(WriteMeter::new());
            let mut counter = BytesCounter::new();
            if ceiling {
                counter.set_wire(meter.clone());
            }
            let counter = Arc::new(counter);
            upload_until_stalled(&connection, &meter, &counter, None).await;

            assert_eq!(
                meter.written(),
                TAKES as u64,
                "the meter counted something other than what the peer took"
            );
            counted.push(counter.total());
        }

        assert!(
            counted[0] > TAKES as u64,
            "nothing was queued unsent, so this test cannot show a ceiling working"
        );
        // The peer took the request head and the chunk framing along with the
        // body, so the ceiling is a little above the body bytes it received;
        // what matters is that nothing still in hyper is in the total.
        assert_eq!(
            counted[1], TAKES as u64,
            "{} bytes were counted, more than the {TAKES} the connection wrote",
            counted[1]
        );
    }

    /// Left to itself, hyper copies the body into a buffer of its own for a
    /// connection that takes one buffer at a time. For OpenSSL it must not, see
    /// `client_builder`.
    #[tokio::test]
    async fn an_upload_is_not_copied_into_one_buffer_for_openssl() {
        let payload = Bytes::from(vec![0; 2 * TAKES]);
        for (payload, chunk) in [(Some(payload), UPLOAD_CHUNK), (None, FILLER_CHUNK)] {
            let connection = Stalled::default();
            let meter = Arc::new(WriteMeter::new());
            let counter = Arc::new(BytesCounter::new());
            upload_until_stalled(&connection, &meter, &counter, payload).await;
            let largest = connection.largest.load(Ordering::SeqCst);
            assert_eq!(
                largest > chunk,
                !OPENSSL,
                "the largest write was {largest} bytes with chunks of {chunk}"
            );
        }
    }

    /// The phase asks for the ceiling, which is the half of the accounting the
    /// body cannot do for itself: with the peer no longer reading, the total is
    /// what the connection wrote and not what the body handed over.
    #[tokio::test]
    async fn the_upload_phase_counts_no_more_than_its_connections_wrote() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    // Read the head, then stop reading and hold the connection
                    // open, so the client fills the socket and hyper queues the
                    // rest.
                    let mut seen = Vec::new();
                    let mut buf = [0u8; 8192];
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    std::future::pending::<()>().await;
                });
            }
        });

        let mut opts = opts(Duration::from_secs(1));
        opts.requests = 1;
        // An endless body, so the window closes with the stream mid-transfer
        // and whatever hyper holds is held for good.
        opts.no_prealloc = true;

        let client = client_with_timeout(Duration::ZERO);
        let (_, total, _) = server_at(addr)
            .upload(&client, &TelemetryLog::new(), &opts)
            .await
            .unwrap();

        let written = client.wire().written();
        assert!(total > 0, "nothing was counted at all");
        assert!(
            total <= written,
            "the phase counted {total} bytes, more than the {written} its connections wrote"
        );
    }

    /// What a scripted server does with a request once it has read its head.
    enum Script {
        /// Read the body the head announces, then write this answer and close.
        Answer(&'static [u8]),
        /// Read this many bytes of whatever body comes, then write the answer
        /// and close.
        AnswerAfter(usize, &'static [u8]),
        /// Read the body the head announces and never answer.
        Hang,
        /// Read slowly, a block at a time, and never answer.
        ReadSlowly,
    }

    /// Serves every connection by `script`. Returns the address, the number
    /// of requests and the number of body bytes read.
    async fn scripted_server(
        script: Script,
    ) -> (std::net::SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let body_bytes = Arc::new(AtomicUsize::new(0));
        let script = Arc::new(script);
        let (counted, read) = (requests.clone(), body_bytes.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (counted, read, script) = (counted.clone(), read.clone(), script.clone());
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buf = [0u8; 16384];
                    let head = loop {
                        if let Some(at) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match stream.read(&mut buf).await {
                            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let announced: usize = String::from_utf8_lossy(&seen[..head])
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().to_string())
                        })
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = seen.len() - head;
                    read.fetch_add(body, Ordering::SeqCst);
                    let (wanted, answer) = match *script {
                        Script::Answer(answer) => (announced, Some(answer)),
                        Script::AnswerAfter(n, answer) => (n, Some(answer)),
                        Script::Hang => (announced, None),
                        Script::ReadSlowly => (usize::MAX, None),
                    };
                    while body < wanted {
                        if matches!(*script, Script::ReadSlowly) {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        match stream.read(&mut buf).await {
                            Ok(n) if n > 0 => {
                                body += n;
                                read.fetch_add(n, Ordering::SeqCst);
                            }
                            _ => return,
                        }
                    }
                    match answer {
                        Some(answer) => {
                            let _ = stream.write_all(answer).await;
                            // A server closes its side and reads on for a
                            // while. Closing at once with a body still coming
                            // in resets the connection, and on Windows the
                            // reset takes the answer with it before the
                            // client has read it.
                            let _ = stream.shutdown().await;
                            let rest = async {
                                while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
                            };
                            let _ = tokio::time::timeout(Duration::from_millis(500), rest).await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                });
            }
        });
        (addr, requests, body_bytes)
    }

    /// An error page is not test data. The download fails with the status,
    /// and a refused request is asked again only after a pause.
    #[tokio::test]
    async fn a_download_answered_with_an_error_status_fails_with_it() {
        let (addr, requests, _) = scripted_server(Script::Answer(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
        ))
        .await;
        let mut opts = opts(Duration::from_secs(1));
        opts.requests = 1;

        let err = server_at(addr)
            .download(&client(), &TelemetryLog::new(), &opts)
            .await
            .expect_err("error pages are no measurement");

        assert_eq!(
            err.to_string(),
            "the download request returned HTTP 404 Not Found"
        );
        // 1.2 s of requests with a 200 ms pause after each
        let requests = requests.load(Ordering::SeqCst);
        assert!(
            requests <= 8,
            "{requests} requests, want a pause after each refusal"
        );
    }

    /// A success without a single byte of body is no test data either.
    #[tokio::test]
    async fn a_download_answered_without_data_fails() {
        let (addr, _, _) = scripted_server(Script::Answer(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ))
        .await;
        let mut opts = opts(Duration::from_secs(1));
        opts.requests = 1;

        let err = server_at(addr)
            .download(&client(), &TelemetryLog::new(), &opts)
            .await
            .expect_err("empty answers are no measurement");

        assert_eq!(err.to_string(), "the download request returned no data");
    }

    /// An upload the server refuses fails with the refusal, even though its
    /// payload crossed the link.
    #[tokio::test]
    async fn an_upload_answered_with_an_error_status_fails_with_it() {
        let (addr, _, read) = scripted_server(Script::Answer(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ))
        .await;
        let mut opts = opts(Duration::from_secs(1));
        opts.requests = 1;

        let err = server_at(addr)
            .upload(&client(), &TelemetryLog::new(), &opts)
            .await
            .expect_err("a refused upload is no measurement");

        assert_eq!(
            err.to_string(),
            "the upload request returned HTTP 500 Internal Server Error"
        );
        assert!(read.load(Ordering::SeqCst) > 0, "the payload never arrived");
    }

    /// An upload does not follow a redirect. A 301, 302 or 303 would make it
    /// a GET without the payload, whose answer would count as an accepted
    /// upload, and a 307 or 308 cannot send the stream again. The redirect is
    /// its answer, and nothing reaches the place it names.
    #[tokio::test]
    async fn an_upload_does_not_follow_a_redirect() {
        let (target, target_requests, _) = scripted_server(Script::Answer(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ))
        .await;
        for (status, text) in [
            (301, "Moved Permanently"),
            (302, "Found"),
            (303, "See Other"),
            (307, "Temporary Redirect"),
            (308, "Permanent Redirect"),
        ] {
            let answer = format!(
                "HTTP/1.1 {status} {text}\r\nLocation: http://{target}/empty.php\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let (addr, _, _) = scripted_server(Script::Answer(
                Box::leak(answer.into_boxed_str()).as_bytes(),
            ))
            .await;
            let mut opts = opts(Duration::from_secs(1));
            opts.requests = 1;

            let err = server_at(addr)
                .upload(&client(), &TelemetryLog::new(), &opts)
                .await
                .expect_err("a redirected upload is no measurement");

            assert_eq!(
                err.to_string(),
                format!("the upload request returned HTTP {status} {text}")
            );
            assert_eq!(target_requests.load(Ordering::SeqCst), 0, "{status}");
        }
    }

    /// A server that takes a small payload at once and never answers is not
    /// measured: the payload was handed over within `SENDING_PROOF`, so the
    /// request was waiting, not sending, when the window closed.
    #[tokio::test]
    async fn an_upload_taken_at_once_and_never_answered_fails() {
        let (addr, _, read) = scripted_server(Script::Hang).await;
        let mut opts = opts(Duration::from_secs(1));
        opts.requests = 1;
        opts.upload_size = 16;

        let err = server_at(addr)
            .upload(&client(), &TelemetryLog::new(), &opts)
            .await
            .expect_err("an unanswered upload taken at once is no measurement");

        assert_eq!(
            err.to_string(),
            "no upload request was answered before the test ended"
        );
        assert_eq!(
            read.load(Ordering::SeqCst),
            16 * 1024,
            "the payload never arrived"
        );
    }

    /// On a slow uplink no payload gets through before the window closes.
    /// What was sent is the measurement then, as it always was.
    #[tokio::test]
    async fn an_upload_counts_what_a_slow_uplink_sent() {
        let (addr, _, read) = scripted_server(Script::ReadSlowly).await;
        let mut opts = opts(Duration::from_secs(1));
        opts.requests = 1;
        // far more than the buffers on the way take in a second
        opts.upload_size = 32 * 1024;

        let (_, total, _) = server_at(addr)
            .upload(&client(), &TelemetryLog::new(), &opts)
            .await
            .expect("a request still sending when the window closed is a measurement");

        assert!(total > 0, "nothing was counted");
        assert!(read.load(Ordering::SeqCst) > 0, "nothing arrived");
    }

    /// A body that never ends can be cut by the server with 413 once it has
    /// read as much as it takes. That is how such a request ends, not a
    /// refusal, however soon it comes, and what crossed is counted.
    #[tokio::test]
    async fn an_endless_upload_cut_with_413_counts() {
        let (addr, _, read) = scripted_server(Script::AnswerAfter(
            4 << 20,
            b"HTTP/1.1 413 Request Entity Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ))
        .await;
        let mut opts = opts(Duration::from_secs(1));
        opts.requests = 1;
        opts.no_prealloc = true;

        let (_, total, _) = server_at(addr)
            .upload(&client(), &TelemetryLog::new(), &opts)
            .await
            .expect("a stream the server cut is a measurement");

        assert!(total > 0, "nothing was counted");
        assert!(
            read.load(Ordering::SeqCst) >= 4 << 20,
            "the server did not read 4 MiB"
        );
    }
}

/// The upload's lookup of where its URL is, against servers that move it.
#[cfg(test)]
mod upload_target_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::http::{BindOptions, HttpClient, TlsSettings};

    /// One request as a test server saw it.
    struct Seen<'a> {
        method: &'a str,
        path: &'a str,
        host: &'a str,
        body: usize,
    }

    /// Serves every request with `answer`, which gets the request with its
    /// body read and returns the head to write. Every answer closes its
    /// connection.
    async fn router<F>(answer: F) -> std::net::SocketAddr
    where
        F: Fn(&Seen) -> String + Send + Sync + 'static,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buf = [0u8; 16384];
                    let head = loop {
                        if let Some(at) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match stream.read(&mut buf).await {
                            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    };
                    let text = String::from_utf8_lossy(&seen[..head]).into_owned();
                    let header = |name: &str| {
                        text.lines().find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                        })
                    };
                    let length: usize = header("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let host = header("host").unwrap_or_default();
                    let mut parts = text.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_string();
                    let path = parts.next().unwrap_or_default().to_string();
                    let mut body = seen.len() - head;
                    while body < length {
                        match stream.read(&mut buf).await {
                            Ok(n) if n > 0 => body += n,
                            _ => return,
                        }
                    }
                    let head = answer(&Seen {
                        method: &method,
                        path: &path,
                        host: &host,
                        body,
                    });
                    let _ = stream.write_all(head.as_bytes()).await;
                });
            }
        });
        addr
    }

    fn ok() -> String {
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
    }

    fn redirect(status: u16, to: &str) -> String {
        format!("HTTP/1.1 {status} Moved\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    }

    /// What one place on a test server has seen of uploads.
    #[derive(Default)]
    struct Uploads {
        empty_posts: AtomicUsize,
        payload: AtomicUsize,
        requests: AtomicUsize,
    }

    impl Uploads {
        fn count(&self, seen: &Seen) {
            self.requests.fetch_add(1, Ordering::SeqCst);
            if seen.method != "POST" {
                return;
            }
            if seen.body == 0 {
                self.empty_posts.fetch_add(1, Ordering::SeqCst);
            }
            self.payload.fetch_add(seen.body, Ordering::SeqCst);
        }

        fn get(&self) -> (usize, usize, usize) {
            (
                self.empty_posts.load(Ordering::SeqCst),
                self.payload.load(Ordering::SeqCst),
                self.requests.load(Ordering::SeqCst),
            )
        }
    }

    fn client() -> HttpClient {
        HttpClient::new(
            BindOptions::default(),
            &crate::http::TlsConfig::new(&TlsSettings {
                ca_cert: None,
                skip_verify: false,
            })
            .unwrap(),
            crate::http::HttpVersion::Http1,
            Duration::from_secs(5),
            3,
            "test",
        )
        .unwrap()
    }

    fn opts(probe_redirected: bool) -> TransferOptions {
        TransferOptions {
            out: Output {
                quiet: true,
                ..Output::default()
            },
            use_bytes: false,
            use_mebi: false,
            requests: 2,
            chunks: 1,
            upload_size: 16,
            no_prealloc: false,
            duration: Duration::from_millis(500),
            probe_redirected,
            probe_protocol: "HTTP/1.1",
        }
    }

    fn server_at(addr: std::net::SocketAddr) -> Server {
        Server {
            server: format!("http://{addr}/"),
            download_url: "garbage.php".into(),
            upload_url: "empty.php".into(),
            ping_url: "empty.php".into(),
            ..Default::default()
        }
    }

    /// A server that has moved gets the payload at its new place. Its probe
    /// is redirected, so the upload asks once, with an empty POST, where its
    /// URL is. Sent to the listed URL, the payload would only reach a server
    /// that redirects.
    #[tokio::test]
    async fn an_upload_goes_where_its_url_redirects() {
        for status in [301, 302, 307, 308] {
            let listed = Arc::new(Uploads::default());
            let moved = Arc::new(Uploads::default());
            let (l, m) = (listed.clone(), moved.clone());
            let addr = router(move |seen| {
                if seen.path.starts_with("/moved/") {
                    m.count(seen);
                    return ok();
                }
                l.count(seen);
                redirect(status, &format!("/moved{}", seen.path))
            })
            .await;
            let server = server_at(addr);

            let up = server
                .is_up(Output::default(), &client(), &TelemetryLog::new())
                .await;
            assert!(
                up.up() && up.redirected,
                "{status}: the probe was redirected"
            );
            let (_, total, _) = server
                .upload(&client(), &TelemetryLog::new(), &opts(up.redirected))
                .await
                .unwrap_or_else(|e| panic!("{status}: {e:#}"));

            let (listed_asked, listed_payload, _) = listed.get();
            let (moved_asked, moved_payload, _) = moved.get();
            assert_eq!(
                listed_payload, 0,
                "{status}: payload went to the URL that redirects"
            );
            assert_eq!(
                (listed_asked, moved_asked),
                (1, 1),
                "{status}: one empty POST at each place"
            );
            assert!(
                moved_payload > 0 && total > 0,
                "{status}: no payload at the new place"
            );
        }
    }

    /// A server whose probe is not redirected is asked nothing before the
    /// upload. It gets the requests it always got.
    #[tokio::test]
    async fn a_server_whose_probe_is_not_redirected_is_asked_nothing() {
        let seen = Arc::new(Uploads::default());
        let s = seen.clone();
        let addr = router(move |r| {
            s.count(r);
            ok()
        })
        .await;
        let server = server_at(addr);

        let up = server
            .is_up(Output::default(), &client(), &TelemetryLog::new())
            .await;
        assert!(up.up() && !up.redirected);
        server
            .upload(&client(), &TelemetryLog::new(), &opts(up.redirected))
            .await
            .expect("an accepted upload is a measurement");

        let (asked, payload, _) = seen.get();
        assert_eq!(asked, 0, "the server got POSTs without a body");
        assert!(payload > 0, "nothing was uploaded");
    }

    /// The upload stays with the listed server. A redirect to another port or
    /// another host name ends the test before anything is sent there, not
    /// even the empty POST.
    #[tokio::test]
    async fn an_upload_stays_with_the_listed_server() {
        let elsewhere = Arc::new(Uploads::default());
        let e = elsewhere.clone();
        let other = router(move |seen| {
            e.count(seen);
            ok()
        })
        .await;

        for (place, status) in [("port", 301), ("port", 307), ("host", 301), ("host", 307)] {
            let listed = Arc::new(Uploads::default());
            let (l, e) = (listed.clone(), elsewhere.clone());
            let addr = router(move |seen| {
                if seen.host.starts_with("localhost:") {
                    e.count(seen);
                    return ok();
                }
                l.count(seen);
                let port = seen.host.rsplit(':').next().unwrap_or_default();
                let there = match place {
                    "port" => format!("http://{other}"),
                    _ => format!("http://localhost:{port}"),
                };
                redirect(status, &format!("{there}/moved{}", seen.path))
            })
            .await;

            let err = server_at(addr)
                .upload(&client(), &TelemetryLog::new(), &opts(true))
                .await
                .expect_err("an upload sent elsewhere is no measurement");

            assert!(
                err.to_string()
                    .ends_with("the upload URL redirects to another server"),
                "{place} {status}: {err:#}"
            );
            assert_eq!(
                elsewhere.get().2,
                0,
                "{place} {status}: a request went elsewhere"
            );
            let (asked, payload, _) = listed.get();
            assert_eq!(
                (asked, payload),
                (1, 0),
                "{place} {status}: one empty POST, no payload"
            );
        }
    }

    /// Redirects that lead nowhere end where the client ends them for every
    /// request, and before any payload is sent.
    #[tokio::test]
    async fn the_lookup_stops_following_a_loop() {
        let seen = Arc::new(Uploads::default());
        let s = seen.clone();
        let addr = router(move |r| {
            s.count(r);
            redirect(307, r.path)
        })
        .await;

        let err = server_at(addr)
            .upload(&client(), &TelemetryLog::new(), &opts(true))
            .await
            .expect_err("a loop is no measurement");

        assert!(
            err.to_string().ends_with("stopped after 10 redirects"),
            "{err:#}"
        );
        let (asked, payload, _) = seen.get();
        assert_eq!((asked, payload), (10, 0), "ten empty POSTs and no payload");
    }

    /// Unless the redirects end at a place that takes the empty POST, the
    /// server is tested the way it was before, against the listed URL.
    #[tokio::test]
    async fn the_upload_does_not_depend_on_the_empty_post() {
        let answers: [fn(&Seen) -> String; 3] = [
            |_| {
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            },
            |_| "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            |_| redirect(302, "/elsewhere"),
        ];
        for (i, answer) in answers.into_iter().enumerate() {
            let addr = router(move |seen| match (seen.path, seen.body) {
                ("/empty.php", 0) => answer(seen),
                ("/empty.php", _) => ok(),
                _ => "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            })
            .await;

            let (_, total, _) = server_at(addr)
                .upload(&client(), &TelemetryLog::new(), &opts(true))
                .await
                .unwrap_or_else(|e| panic!("answer {i}: {e:#}"));
            assert!(total > 0, "answer {i}: nothing was uploaded");
        }
    }

    /// The empty POST shows only that a place answers. One that answers
    /// without reading gets the payload all the same, as a listed URL that
    /// does so does.
    #[tokio::test]
    async fn the_upload_goes_where_the_empty_post_is_answered() {
        let moved = Arc::new(Uploads::default());
        let listed = Arc::new(Uploads::default());
        let (m, l) = (moved.clone(), listed.clone());
        let addr = router(move |seen| {
            if seen.path == "/moved/empty.php" {
                m.count(seen);
                return ok();
            }
            l.count(seen);
            redirect(307, "/moved/empty.php")
        })
        .await;

        server_at(addr)
            .upload(&client(), &TelemetryLog::new(), &opts(true))
            .await
            .expect("an accepted upload is a measurement");

        assert!(
            moved.get().1 > 0,
            "no payload went to the place that answered"
        );
        assert_eq!(listed.get().1, 0, "payload went to the listed URL");
    }

    #[test]
    fn same_server_keeps_the_host_and_port_and_may_move_to_https() {
        for (listed, next, want) in [
            ("http://h/empty.php", "/moved/empty.php", true),
            (
                "http://h:8080/empty.php",
                "http://h:8080/moved/empty.php",
                true,
            ),
            (
                "https://h:8443/empty.php",
                "https://h:8443/moved/empty.php",
                true,
            ),
            ("http://h/empty.php", "https://h/empty.php", true),
            ("http://h:8080/empty.php", "https://h:8080/empty.php", true),
            ("http://[::1]/empty.php", "https://[::1]/empty.php", true),
            ("https://h/empty.php", "http://h/empty.php", false),
            ("http://h/empty.php", "http://h:8080/empty.php", false),
            ("http://h:8080/empty.php", "https://h:8443/empty.php", false),
            ("http://h/empty.php", "https://h:8443/empty.php", false),
            ("http://h/empty.php", "http://www.h/empty.php", false),
            ("http://h/empty.php", "http://other/empty.php", false),
            ("http://h/empty.php", "//other/empty.php", false),
            (
                "http://127.0.0.1/empty.php",
                "http://localhost/empty.php",
                false,
            ),
            // The parser leaves out a scheme's default port and lowercases a
            // host name, so these are the same server here. The Go client
            // compares the host as written and refuses them.
            ("http://h:80/empty.php", "https://h/empty.php", true),
            ("http://h/empty.php", "https://h:443/empty.php", true),
            ("http://H/empty.php", "http://h/empty.php", true),
        ] {
            let listed = Url::parse(listed).unwrap();
            let next = listed.join(next).unwrap();
            assert_eq!(same_server(&listed, &next), want, "{listed} -> {next}");
        }
    }

    /// A redirect URL is shown without what can carry a token.
    #[test]
    fn without_query_drops_what_can_carry_a_token() {
        let url = Url::parse("https://user:secret@h/empty.php?token=abc#frag").unwrap();
        assert_eq!(without_query(&url), "https://user:xxxxx@h/empty.php");
    }
}
