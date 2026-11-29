//! A speed test server and the measurements performed against it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use bytes::Bytes;
use http::{Method, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use url::Url;

use crate::defs::bytes_counter::{random_data, BytesCounter};
use crate::defs::telemetry::TelemetryLog;
use crate::defs::GetIPResult;
use crate::http::{HttpClient, IpFamily, RequestBody};
use crate::output::Output;
use crate::ping::{compute_jitter, icmp_rtts, resolve_host};
use crate::quote::GoQuote;
use crate::spinner::Spinner;
use crate::util::{avg, go_duration, stddev, url_join_path};
use crate::{write_debug, write_ui};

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
/// their size.
const UPLOAD_CHUNK: usize = 16 * 1024;

/// A speed test server, as described by the server list JSON.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Server {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub server: String,
    #[serde(rename = "dlURL", default)]
    pub download_url: String,
    #[serde(rename = "ulURL", default)]
    pub upload_url: String,
    #[serde(rename = "pingURL", default)]
    pub ping_url: String,
    #[serde(rename = "getIpURL", default)]
    pub get_ip_url: String,
    #[serde(rename = "sponsorName", default)]
    pub sponsor_name: String,
    #[serde(rename = "sponsorURL", default)]
    pub sponsor_url: String,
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
    /// the run went on to use; the Go client reports the same thing from the
    /// same place.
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
                match (&facts.tls, url.scheme()) {
                    (Some(t), _) => {
                        write_debug!(out, "Negotiated {} with {}\n", t.version, t.cipher)
                    }
                    (None, "https") => write_debug!(
                        out,
                        "Connection is encrypted, but this TLS backend does not report with what\n"
                    ),
                    (None, _) => write_debug!(out, "Connection is not encrypted\n"),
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
                ServerStatus::of_answer(status, &body, body_error, facts.tls)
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

        let (_, body) = client.get_bytes(&url).await?;
        tlog.logf(format!("Get IP info took {}", go_duration(t.elapsed())));

        let mut info = GetIPResult::default();
        if body.is_empty() {
            return Ok(info);
        }

        match serde_json::from_slice::<GetIPResult>(&body) {
            Ok(v) => info = v,
            Err(e) => {
                write_debug!(out, "Failed when parsing get IP result: {e}\n");
                write_debug!(out, "Received payload: {}\n", GoQuote(&body));

                // Reached when the body is not JSON at all, or is JSON that
                // does not fit the schema -- a non-string processedString,
                // say. Either way the raw body shown as the processed string
                // beats losing everything.
                info.processed_string = String::from_utf8_lossy(&body).into_owned();
            }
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
        let mut remotes: Vec<std::net::SocketAddr> = Vec::new();
        for _ in 0..count {
            let start = Instant::now();
            // The reply is timing, not data: read it away rather than into
            // memory, as the Go client does.
            let (_, facts) = client.get_drained(&url).await?;
            pings.push(start.elapsed().as_secs_f64() * 1000.0);
            if let Some(peer) = facts.peer {
                if !remotes.contains(&peer) {
                    remotes.push(peer);
                }
            }
        }

        for addr in &remotes {
            write_debug!(
                out,
                "Pinging {addr} over TCP ({})\n",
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

        let target = match resolve_host(host, family).await {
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

    /// Runs the download test, returning the average rate in Mbps and the total
    /// number of bytes received.
    ///
    /// A phase in which no request was answered with data is an error, not a
    /// result of 0 Mbps: the last failure, or that nothing was answered.
    pub async fn download(
        &self,
        client: &HttpClient,
        tlog: &TelemetryLog,
        opts: &TransferOptions,
    ) -> anyhow::Result<(f64, u64)> {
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

        let download = || {
            download_once(
                out,
                client.clone(),
                url.clone(),
                counter.clone(),
                outcome.clone(),
            )
        };
        let mut tasks: JoinSet<()> = JoinSet::new();
        for _ in 0..opts.requests {
            tasks.spawn(download());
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
                    if res.is_ok() {
                        tasks.spawn(download());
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
            Ok((counter.avg_mbps(), counter.total()))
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

    /// Runs the upload test, returning the average rate in Mbps and the total
    /// number of bytes sent.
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
    ) -> anyhow::Result<(f64, u64)> {
        let t = Instant::now();
        let out = opts.out;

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
            client: client.clone(),
            url: url_join_path(&self.get_url()?, &self.upload_url),
            payload,
            counter: counter.clone(),
            outcome: Arc::new(Outcome::default()),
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
        let result = if outcome.succeeded() {
            Ok((counter.avg_mbps(), counter.total()))
        } else if let Some(e) = outcome.refusal() {
            Err(e)
        } else if !outcome.carried() {
            Err(outcome.failure().unwrap_or_else(|| {
                anyhow::anyhow!("no upload request was answered before the test ended")
            }))
        } else {
            Ok((counter.avg_mbps(), counter.total()))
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
fn go_status_text(status: StatusCode) -> Option<&'static str> {
    match status.as_u16() {
        203 => Some("Non-Authoritative Information"),
        413 => Some("Request Entity Too Large"),
        414 => Some("Request URI Too Long"),
        416 => Some("Requested Range Not Satisfiable"),
        _ => status.canonical_reason(),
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
            let code = status.as_u16();
            Some(match go_status_text(status) {
                Some(text) => format!("the ping request returned HTTP {code} {text}"),
                None => format!("the ping request returned HTTP {code}"),
            })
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

/// Downloads once, counting every byte received. A request that brings no
/// test data is the phase's last failure, and it pauses before the phase
/// replaces it.
async fn download_once(
    out: Output,
    client: HttpClient,
    url: Url,
    counter: Arc<BytesCounter>,
    outcome: Arc<Outcome>,
) {
    if let Err(e) = fetch(out, &client, &url, &counter, &outcome).await {
        write_debug!(
            out,
            "Download request failed: {}\n",
            crate::output::error_text(&e)
        );
        outcome.fail(e);
        tokio::time::sleep(RETRY_DELAY).await;
    }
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

    let mut received = 0u64;
    let read = async {
        let mut body = resp.into_body();
        while let Some(frame) = body.frame().await {
            if let Some(data) = frame?.data_ref() {
                if !data.is_empty() {
                    // Noted with the first data and not at the end of the
                    // body, because the phase aborts the requests still
                    // reading when its window closes.
                    outcome.succeed();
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
    client: HttpClient,
    url: Url,
    payload: Option<Bytes>,
    counter: Arc<BytesCounter>,
    outcome: Arc<Outcome>,
    /// What the request of each worker has sent, so that the phase can still
    /// ask after aborting them.
    running: Arc<[Mutex<Option<Arc<SentBytes>>>]>,
}

/// Uploads once for `worker`, and returns it for its replacement. The body
/// counts itself as hyper takes it, see `UploadBody`.
async fn upload_once(job: UploadJob, worker: usize) -> usize {
    let out = job.out;
    let size = job.payload.as_ref().map_or(0, |p| p.len() as u64);
    let sent = Arc::new(SentBytes::new(job.counter.clone(), size));
    *job.running[worker].lock().unwrap() = Some(sent.clone());

    let deadline = stream_deadline(&job.client);
    let body = RequestBody::Stream(BodyExt::boxed(UploadBody::new(
        job.payload.clone(),
        sent.clone(),
    )));
    let result = send_upload(&job.client, deadline, &job.url, body).await;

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
) -> anyhow::Result<Response<Incoming>> {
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
) -> anyhow::Result<Response<Incoming>> {
    within(
        deadline,
        client.send_streaming_once(Method::POST, url, body),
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
    resp: Response<Incoming>,
    deadline: Option<tokio::time::Instant>,
) -> anyhow::Result<Response<Incoming>> {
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
    let code = status.as_u16();
    Err(match go_status_text(status) {
        Some(text) => anyhow::anyhow!("the {phase} request returned HTTP {code} {text}"),
        None => anyhow::anyhow!("the {phase} request returned HTTP {code}"),
    })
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

    use super::{SENDING_PROOF, UPLOAD_CHUNK};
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
                None => Bytes::from(random_data(UPLOAD_CHUNK)),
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
            assert_eq!(UploadBody::new(None, sent).filler.len(), UPLOAD_CHUNK);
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::http::{BindOptions, HttpClient, TlsSettings};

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
            client,
            url,
            payload,
            counter: Arc::new(BytesCounter::new()),
            outcome: Arc::new(Outcome::default()),
            running: std::iter::once(Mutex::new(None)).collect(),
        }
    }

    fn client_with_timeout(timeout: Duration) -> HttpClient {
        HttpClient::new(
            BindOptions::default(),
            &TlsSettings {
                ca_cert: None,
                skip_verify: false,
                http2: false,
            },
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

        let (_, counted) = server_at(addr)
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

    /// hyper takes upload frames while its write buffer has room, which runs
    /// ahead of writing them, and each frame is counted as it is taken. Without
    /// the ceiling that queue is reported as sent: hyper writes sixteen frames
    /// at a time, and on a slow uplink filling the queue is most of what a
    /// window does.
    #[tokio::test]
    async fn an_upload_counts_no_more_than_the_connection_wrote() {
        use crate::http::MeteredConnector;
        use hyper_util::client::legacy::connect::{Connected, Connection};
        use std::pin::Pin;
        use std::task::{Context, Poll};

        /// What the peer takes before it stops reading. Not a whole number of
        /// 16-frame batches: hyper also stops at 16 queued buffers, and a
        /// budget ending on that boundary would leave nothing queued.
        const TAKES: usize = 300_000;

        /// A connection whose peer takes `TAKES` bytes and then nothing more,
        /// and never answers.
        struct Stalled(Arc<AtomicUsize>);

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
                let n = buf.len().min(TAKES - self.0.load(Ordering::SeqCst));
                if n == 0 {
                    return Poll::Pending;
                }
                self.0.fetch_add(n, Ordering::SeqCst);
                Poll::Ready(Ok(n))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            // As a TCP stream does, so hyper buffers the way it would for one.
            fn is_write_vectored(&self) -> bool {
                true
            }
        }

        impl Connection for Stalled {
            fn connected(&self) -> Connected {
                Connected::new()
            }
        }

        #[derive(Clone)]
        struct Connect(Arc<AtomicUsize>);

        impl tower_service::Service<http::Uri> for Connect {
            type Response = Stalled;
            type Error = std::io::Error;
            type Future = std::future::Ready<std::io::Result<Stalled>>;

            fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, _: http::Uri) -> Self::Future {
                std::future::ready(Ok(Stalled(self.0.clone())))
            }
        }

        // The same upload twice: without the ceiling to show the queue is
        // counted, and with it.
        let mut counted = Vec::new();
        for ceiling in [false, true] {
            let taken = Arc::new(AtomicUsize::new(0));
            let meter = Arc::new(crate::http::WriteMeter::new());
            let client = crate::http::client_builder(1, false).build::<_, crate::http::ReqBody>(
                MeteredConnector::new(Connect(taken.clone()), meter.clone()),
            );
            let mut counter = BytesCounter::new();
            if ceiling {
                counter.set_wire(meter.clone());
            }
            let counter = Arc::new(counter);
            let body = BodyExt::boxed(UploadBody::new(
                None,
                Arc::new(SentBytes::new(counter.clone(), 0)),
            ));
            let request = http::Request::post("http://stalled.invalid/")
                .body(body)
                .unwrap();
            // Nothing ever answers, so this only ends at the timeout.
            let _ = tokio::time::timeout(Duration::from_millis(500), client.request(request)).await;

            let taken = taken.load(Ordering::SeqCst) as u64;
            assert_eq!(
                taken, TAKES as u64,
                "the connection took less than it could"
            );
            assert_eq!(
                meter.written(),
                taken,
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
        let (_, total) = server_at(addr)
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

        let (_, total) = server_at(addr)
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

        let (_, total) = server_at(addr)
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
