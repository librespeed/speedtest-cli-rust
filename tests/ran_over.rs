//! What a test reports to have run over, which can differ from what its probe
//! saw: a download can be redirected to a server that speaks another protocol,
//! and one transfer worker can speak another one than the next. The servers
//! are in this process and speak HTTP/1 or HTTP/2, over TLS or without it.

use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use http::Method;
use http_body_util::BodyExt;
use librespeed_cli::defs::server::TransferOptions;
use librespeed_cli::defs::{Server, TelemetryLog};
use librespeed_cli::http::{
    full_body, BindOptions, ConnectionFacts, ConnectionTrace, HttpClient, HttpVersion, RequestBody,
    TlsConfig, TlsSettings,
};
use librespeed_cli::output::Output;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::runtime::Runtime;

mod common;
use common::{tls_config, CERT, KEY};

/// What a server speaks on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Speaks {
    Http10,
    Http11,
    #[cfg(feature = "http2")]
    Http2,
}
use Speaks::*;

/// A request as a server sees it, without the query of its URL.
#[cfg_attr(not(feature = "http2"), allow(dead_code))]
struct Request<'a> {
    speaks: Speaks,
    method: &'a str,
    path: &'a str,
}

/// What a server does with a request.
enum Answer {
    /// Reads its body, and answers with this status, Location and body.
    Reply(u16, Option<String>, &'static str),
    /// Answers 413 once it has read a megabyte of its body.
    #[cfg_attr(not(feature = "http2"), allow(dead_code))]
    TooLarge,
    /// Reads its body and never answers, or never ends the answer that starts
    /// with this. The flag says when the client has cut it off.
    Hold(&'static str, Arc<AtomicBool>),
}
use Answer::*;

type Handler = Arc<dyn Fn(Request) -> Answer + Send + Sync>;

const TOO_LARGE: u64 = 1 << 20;

/// How long a server takes over each answer, and between two reads of a body
/// that never ends. Without it the clients here ask again at once, and all of
/// them together keep six CPUs busy.
const PACE: Duration = Duration::from_millis(10);

/// Runs every server here. One runtime each would take many threads and files.
static SERVERS: LazyLock<Runtime> = LazyLock::new(|| Runtime::new().unwrap());

/// An empty answer with status 200.
fn ok() -> Answer {
    Reply(200, None, "")
}

/// Holds an answer back.
fn pause(ms: u64) {
    tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(ms)));
}

/// Starts a server and returns its URL. `speaks` says what it speaks on each
/// of its connections, which are counted from 0.
fn serve(
    tls: bool,
    speaks: impl Fn(usize) -> Speaks + Send + 'static,
    handler: impl Fn(Request) -> Answer + Send + Sync + 'static,
) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let scheme = if tls { "https" } else { "http" };
    let url = format!("{scheme}://{}", listener.local_addr().unwrap());
    let handler: Handler = Arc::new(handler);
    SERVERS.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let mut count = 0;
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                // out of files for a moment
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let (speaks, handler) = (speaks(count), handler.clone());
            count += 1;
            tokio::spawn(async move {
                if !tls {
                    return connection(tcp, speaks, handler).await;
                }
                let alpn: &[u8] = match speaks {
                    Http10 | Http11 => b"http/1.1",
                    #[cfg(feature = "http2")]
                    Http2 => b"h2",
                };
                let config = Arc::new(tls_config(&[alpn], (CERT, KEY)));
                if let Ok(tls) = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await {
                    connection(tls, speaks, handler).await;
                }
            });
        }
    });
    url
}

async fn connection(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    speaks: Speaks,
    handler: Handler,
) {
    match speaks {
        Http10 | Http11 => http1(stream, speaks, handler).await,
        #[cfg(feature = "http2")]
        Http2 => http2(stream, handler).await,
    }
}

/// Answers the requests of a connection one after another, or only the first
/// one with HTTP/1.0.
async fn http1(mut stream: impl AsyncRead + AsyncWrite + Unpin, speaks: Speaks, handler: Handler) {
    let mut buf = Vec::new();
    loop {
        let end = loop {
            if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            if !matches!(stream.read_buf(&mut buf).await, Ok(n) if n > 0) {
                return;
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let mut start = head.split([' ', '?']);
        let answer = handler(Request {
            speaks,
            method: start.next().unwrap(),
            path: start.next().unwrap(),
        });

        // A chunked body is one that never ends.
        let head = head.to_ascii_lowercase();
        let length = if head.contains("transfer-encoding: chunked") {
            u64::MAX
        } else {
            head.lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap())
        };
        let wanted = match answer {
            TooLarge => TOO_LARGE,
            _ => length,
        };
        let mut read = (buf.len() - end) as u64;
        while read < wanted {
            buf.clear();
            match stream.read_buf(&mut buf).await {
                Ok(n) if n > 0 => read += n as u64,
                _ => break,
            }
            if wanted == u64::MAX {
                tokio::time::sleep(PACE).await;
            }
        }
        buf.clear();
        tokio::time::sleep(PACE).await;

        let version = if speaks == Http10 { "1.0" } else { "1.1" };
        let (status, location, body, length) = match &answer {
            Reply(status, location, body) => (*status, location.as_deref(), *body, body.len()),
            TooLarge => (413, None, "", 0),
            Hold(start, _) => (200, None, *start, 1 << 20),
        };
        let mut reply = format!("HTTP/{version} {status} Test\r\n");
        if let Some(location) = location {
            reply.push_str(&format!("Location: {location}\r\n"));
        }
        if status != 204 {
            reply.push_str(&format!("Content-Length: {length}\r\n"));
        }
        reply.push_str("\r\n");
        reply.push_str(body);
        if !matches!(answer, Hold("", _)) {
            let _ = stream.write_all(reply.as_bytes()).await;
        }
        if matches!(answer, Reply(..)) && speaks == Http11 {
            continue;
        }

        // Closed only after the client, as closing with a body still coming
        // in resets the connection and can take the answer with it.
        if !matches!(answer, Hold(..)) {
            let _ = stream.shutdown().await;
        }
        let rest = async {
            while matches!(stream.read_buf(&mut buf).await, Ok(n) if n > 0) {
                buf.clear();
            }
        };
        match answer {
            Hold(_, cut) => {
                rest.await;
                cut.store(true, Ordering::SeqCst);
            }
            _ => drop(tokio::time::timeout(Duration::from_millis(500), rest).await),
        }
        return;
    }
}

#[cfg(feature = "http2")]
async fn http2(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, handler: Handler) {
    use std::future::poll_fn;

    let Ok(mut connection) = h2::server::handshake(stream).await else {
        return;
    };
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let answer = handler(Request {
            speaks: Http2,
            method: request.method().as_str(),
            path: request.uri().path(),
        });
        tokio::spawn(async move {
            // It is read whole, and its window handed back as it comes.
            let mut body = request.into_body();
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            tokio::time::sleep(PACE).await;
            let (status, body, cut) = match answer {
                Reply(status, None, body) => (status, body, None),
                Hold(start, cut) => (200, start, Some(cut)),
                _ => unreachable!("only an HTTP/1 server is asked for this"),
            };
            if body.is_empty() && cut.is_some() {
                let _ = poll_fn(|cx| respond.poll_reset(cx)).await;
            } else {
                let head = http::Response::builder().status(status).body(()).unwrap();
                let Ok(mut stream) = respond.send_response(head, false) else {
                    return;
                };
                let _ = stream.send_data(Bytes::from_static(body.as_bytes()), cut.is_none());
                if cut.is_some() {
                    let _ = poll_fn(|cx| stream.poll_reset(cx)).await;
                }
            }
            if let Some(cut) = cut {
                cut.store(true, Ordering::SeqCst);
            }
        });
    }
}

fn client(version: HttpVersion, timeout: Duration) -> HttpClient {
    let tls = TlsConfig::new(&TlsSettings {
        ca_cert: None,
        skip_verify: true,
    })
    .unwrap();
    HttpClient::new(BindOptions::default(), &tls, version, timeout, 2, "test").unwrap()
}

fn server(url: &str) -> Server {
    Server {
        server: url.into(),
        download_url: "garbage.php".into(),
        upload_url: "empty.php".into(),
        ping_url: "empty.php".into(),
        ..Server::default()
    }
}

fn quiet() -> Output {
    Output {
        quiet: true,
        ..Output::default()
    }
}

/// Two workers with small payloads, for a second.
fn opts() -> TransferOptions {
    TransferOptions {
        out: quiet(),
        use_bytes: false,
        use_mebi: false,
        requests: 2,
        chunks: 1,
        upload_size: 1,
        no_prealloc: false,
        duration: Duration::from_secs(1),
        probe_redirected: false,
        probe_protocol: "HTTP/1.1",
    }
}

/// Runs the client against `url` and returns the protocol of its report and
/// whether that names TLS, or what it said when it failed.
fn reported(url: &str, args: &[&str]) -> Result<(String, bool), String> {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let list = std::env::temp_dir().join(format!(
        "librespeed-cli-ran-over-{}-{}.json",
        std::process::id(),
        COUNT.fetch_add(1, Ordering::Relaxed)
    ));
    let json = format!(
        r#"[{{"name":"Test","server":"{url}/","id":1,"dlURL":"garbage.php","ulURL":"empty.php","pingURL":"empty.php","getIpURL":"getIP.php"}}]"#
    );
    std::fs::write(&list, json).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_librespeed-cli"))
        .arg("--local-json")
        .arg(&list)
        .args(["--server", "1", "--skip-cert-verify", "--no-icmp"])
        .args(["--http-version", "auto"])
        .args(["--concurrent", "1", "--json"])
        .args(args)
        .output()
        .expect("run librespeed-cli");
    let _ = std::fs::remove_file(&list);
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    let report: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
    let protocol = report[0]["protocol"].as_str().unwrap_or_default();
    Ok((protocol.to_string(), report[0].get("tls").is_some()))
}

const IP_INFO: &str = r#"{"processedString":"127.0.0.1 - localhost","rawIspInfo":""}"#;

/// Go's `TestARedirectedDownloadReportsItsProtocol`: a download that is
/// redirected to another server is reported with the protocol and the TLS it
/// ran over, and not with those of the redirect.
#[cfg(feature = "http2")]
#[test]
fn a_redirected_download_reports_what_it_ran_over() {
    #[derive(Clone, Copy, Default)]
    struct Case {
        name: &'static str,
        /// Whether the server the download is sent to speaks HTTP/2.
        back_h2: bool,
        probe_redirected: bool,
        /// The status of the first download, which is not redirected.
        first_status: usize,
        /// What becomes of the uploads, which stay with the server that was
        /// asked: "taken", "413" or "unanswered". The last two never end.
        upload: &'static str,
        protocol: &'static str,
        tls: bool,
    }
    let to_h2 = Case {
        back_h2: true,
        protocol: "HTTP/2.0",
        tls: true,
        ..Case::default()
    };
    let plain_upload = Case {
        back_h2: true,
        protocol: "HTTP/2.0+HTTP/1.1",
        ..Case::default()
    };
    let cases = [
        Case {
            name: "to HTTP/2",
            ..to_h2
        },
        Case {
            name: "to HTTP/2 with the probe",
            probe_redirected: true,
            ..to_h2
        },
        Case {
            name: "same version, to TLS",
            back_h2: false,
            protocol: "HTTP/1.1",
            ..to_h2
        },
        Case {
            name: "after a 503",
            first_status: 503,
            ..to_h2
        },
        Case {
            name: "after a 413",
            first_status: 413,
            ..to_h2
        },
        Case {
            name: "after an empty answer",
            first_status: 204,
            ..to_h2
        },
        Case {
            name: "plain upload",
            upload: "taken",
            ..plain_upload
        },
        Case {
            name: "plain upload cut with a 413",
            upload: "413",
            ..plain_upload
        },
        Case {
            name: "plain upload without an answer",
            upload: "unanswered",
            ..plain_upload
        },
    ];

    let check = |case: Case| {
        // How far the downloads got, for when the case fails.
        let progress: Arc<[AtomicUsize; 3]> = Arc::default();
        let count = |step: usize| {
            let progress = progress.clone();
            move || progress[step].fetch_add(1, Ordering::SeqCst)
        };
        let (asked, connected, sent_on) = (count(0), count(1), count(2));
        let speaks = if case.back_h2 { Http2 } else { Http11 };
        let back = serve(
            true,
            move |_| {
                connected();
                speaks
            },
            move |request| match request.path {
                "/garbage.php" => {
                    sent_on();
                    Reply(200, None, "data")
                }
                _ => ok(),
            },
        );
        let first_status = AtomicUsize::new(case.first_status);
        let front = serve(
            false,
            |_| Http11,
            move |request| {
                let redirect = || Reply(302, Some(format!("{back}{}", request.path)), "");
                match (request.method, request.path) {
                    (_, "/garbage.php") => {
                        asked();
                        match first_status.swap(0, Ordering::SeqCst) {
                            0 => redirect(),
                            status => Reply(status as u16, None, ""),
                        }
                    }
                    ("GET", "/empty.php") if case.probe_redirected => redirect(),
                    ("POST", _) if case.upload == "413" => TooLarge,
                    ("POST", _) if case.upload == "unanswered" => Hold("", Arc::default()),
                    (_, "/getIP.php") => Reply(200, None, IP_INFO),
                    _ => ok(),
                }
            },
        );
        // A slow machine needs more than a second for the TLS handshakes of
        // all cases at once, and some of them start with a failed request.
        let mut args = vec!["--duration", "4"];
        match case.upload {
            "" => args.push("--no-upload"),
            "taken" => {}
            _ => args.push("--no-pre-allocate"),
        }
        // The OpenSSL backend does not say what its connections settled on.
        let tls = case.tls && cfg!(feature = "rustls-tls");
        assert_eq!(
            reported(&front, &args),
            Ok((case.protocol.to_string(), tls)),
            "downloads asked for, connections to the other server, downloads it got: {progress:?}"
        );
    };
    std::thread::scope(|scope| {
        for case in cases {
            // A panic then says which case it was.
            let thread = std::thread::Builder::new().name(case.name.into());
            thread.spawn_scoped(scope, move || check(case)).unwrap();
        }
    });
}

/// Go's `TestHTTP10IsReportedAlone`: uploads cut off by the end of the test do
/// not add a version to that of a server that answers with HTTP/1.0.
#[test]
fn http_10_is_reported_alone() {
    let url = serve(
        false,
        |_| Http10,
        |request| match request.path {
            "/garbage.php" => Reply(200, None, "data"),
            "/getIP.php" => Reply(200, None, IP_INFO),
            _ => ok(),
        },
    );
    let (protocol, _) = reported(&url, &["--duration", "1", "--no-pre-allocate"]).unwrap();
    assert_eq!(protocol, "HTTP/1.0");
}

/// Go's `TestConnectionTraceAgreesWithTheAnswer`: what the trace says of a
/// request without an answer is what the answer would have said. tests/h3.rs
/// has the same for HTTP/3.
#[tokio::test(flavor = "multi_thread")]
async fn a_trace_says_what_the_answer_says() {
    for (version, tls, speaks, protocol) in [
        (HttpVersion::Http1, false, Http11, "HTTP/1.1"),
        (HttpVersion::Http1, true, Http11, "HTTP/1.1"),
        #[cfg(feature = "http2")]
        (HttpVersion::Http2, false, Http2, "HTTP/2.0"),
        #[cfg(feature = "http2")]
        (HttpVersion::Auto, true, Http2, "HTTP/2.0"),
    ] {
        let url = serve(tls, move |_| speaks, |_| ok()).parse().unwrap();
        let client = client(version, Duration::from_secs(10));
        // the second request finds the connection open
        for _ in 0..2 {
            let trace = ConnectionTrace::default();
            assert_eq!(trace.facts(), None);
            let body = RequestBody::Stream(full_body(Bytes::from_static(b"x")));
            let resp = client
                .send_streaming_once(Method::POST, &url, body, Some(&trace))
                .await
                .unwrap();
            let answer = ConnectionFacts::of(&resp);
            assert_eq!((answer.protocol, answer.encrypted), (protocol, tls));
            // The OpenSSL backend does not say what it settled on.
            let has_tls = tls && cfg!(feature = "rustls-tls");
            assert_eq!(answer.tls.is_some(), has_tls, "{answer:?}");
            assert_eq!(trace.facts(), Some(answer));
            resp.into_body().collect().await.unwrap();
        }
    }
}

/// Go's `TestProtocolsAreNamedInOrderOfFirstUse`: the worker that has data
/// first is cut off by the end of the test, or gets its answer long after the
/// requests of the other one have ended. Its protocol is still the first one,
/// as with a worker that stays on HTTP/3 when another falls back.
#[cfg(feature = "http2")]
#[tokio::test(flavor = "multi_thread")]
async fn protocols_are_named_in_the_order_they_came_into_use() {
    let answers = Arc::new(AtomicBool::new(false));
    let late = answers.clone();
    let url = serve(
        true,
        |n| if n == 0 { Http2 } else { Http11 },
        move |request| match (request.speaks, request.method) {
            (Http2, "GET") => Hold("data", Arc::default()),
            (Http2, _) if late.load(Ordering::SeqCst) => {
                pause(500);
                ok()
            }
            (Http2, _) => Hold("", Arc::default()),
            _ => Reply(200, None, "data"),
        },
    );
    let (server, log) = (server(&url), TelemetryLog::new());
    let client = client(HttpVersion::Auto, Duration::from_secs(10));

    let (_, _, download) = server.download(&client, &log, &opts()).await.unwrap();
    let (_, _, upload) = server.upload(&client, &log, &opts()).await.unwrap();
    answers.store(true, Ordering::SeqCst);
    let (_, _, answered) = server.upload(&client, &log, &opts()).await.unwrap();
    for (phase, ran_over) in [
        ("download", download),
        ("upload", upload),
        ("answered upload", answered),
    ] {
        let (protocol, _) = ran_over.summary().unwrap();
        assert_eq!(protocol, "HTTP/2.0+HTTP/1.1", "{phase}");
    }
}

/// Go's `TestUnansweredUploadsHaveTheVersionOfTheAnsweredOne`: uploads that
/// are cut off are reported with the HTTP/1 version the answered one came
/// with, whether they ended before it or after it.
#[tokio::test(flavor = "multi_thread")]
async fn unanswered_uploads_have_the_version_of_the_answered_one() {
    for (probe, speaks, upload) in [
        ("HTTP/1.0", Http11, "HTTP/1.1"),
        ("HTTP/1.1", Http10, "HTTP/1.0"),
    ] {
        // the first upload after one that was cut off is answered
        let (before, after) = (Arc::<AtomicBool>::default(), Arc::<AtomicBool>::default());
        let (cut_before, cut_after) = (before.clone(), after.clone());
        let answered = AtomicBool::new(false);
        let url = serve(
            false,
            move |_| speaks,
            move |_| {
                if before.load(Ordering::SeqCst) && !answered.swap(true, Ordering::SeqCst) {
                    return ok();
                }
                let ended = if answered.load(Ordering::SeqCst) {
                    &after
                } else {
                    &before
                };
                Hold("", ended.clone())
            },
        );
        let opts = TransferOptions {
            duration: Duration::from_secs(3),
            probe_protocol: probe,
            ..opts()
        };
        let client = client(HttpVersion::Http1, Duration::from_secs(1));
        let result = server(&url)
            .upload(&client, &TelemetryLog::new(), &opts)
            .await;
        let (_, _, ran_over) = result.unwrap();
        assert!(cut_before.load(Ordering::SeqCst) && cut_after.load(Ordering::SeqCst));
        let (protocol, _) = ran_over.summary().unwrap();
        assert_eq!(protocol, upload, "after a probe with {probe}");
    }
}

/// Go's `TestUploadsWithoutAnyAnswerHaveTheVersionOfTheProbe`: with no answer
/// at all, not even to the question where the upload URL is, the version the
/// probe was answered with stands. An answer to that question replaces it.
#[tokio::test(flavor = "multi_thread")]
async fn uploads_without_any_answer_have_the_version_of_the_probe() {
    for (probe_redirected, answers, upload) in [
        (false, 0, "HTTP/1.0"),
        (true, 0, "HTTP/1.0"),
        (true, 1, "HTTP/1.1"),
    ] {
        let asked = AtomicUsize::new(0);
        let url = serve(
            false,
            |_| Http11,
            move |_| match asked.fetch_add(1, Ordering::SeqCst) {
                n if n < answers => ok(),
                _ => Hold("", Arc::default()),
            },
        );
        let opts = TransferOptions {
            requests: 1,
            no_prealloc: true,
            duration: Duration::from_millis(300),
            probe_redirected,
            probe_protocol: "HTTP/1.0",
            ..opts()
        };
        let client = client(HttpVersion::Http1, Duration::from_millis(400));
        let result = server(&url)
            .upload(&client, &TelemetryLog::new(), &opts)
            .await;
        let (protocol, _) = result.unwrap().2.summary().unwrap();
        assert_eq!(
            protocol, upload,
            "probe redirected: {probe_redirected}, {answers} answers"
        );
    }
}

/// Go's `TestPingsRedirectedNowAndThenAreCounted`: a server that redirects
/// only some of the pings has not fallen back to another protocol, whatever
/// the other server speaks, so all of them count but the first.
#[tokio::test(flavor = "multi_thread")]
async fn pings_that_are_redirected_now_and_then_are_counted() {
    for speaks in [
        Http11,
        #[cfg(feature = "http2")]
        Http2,
    ] {
        let elsewhere = serve(true, move |_| speaks, |_| ok());
        let pings = AtomicUsize::new(0);
        let url = serve(
            false,
            |_| Http11,
            move |_| match pings.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    // what a handshake costs, for one
                    pause(1000);
                    ok()
                }
                n if n % 2 == 1 => Reply(302, Some(elsewhere.clone()), ""),
                _ => ok(),
            },
        );
        let client = client(HttpVersion::Auto, Duration::from_secs(10));
        let (ping, _) = server(&url)
            .ping_and_jitter(quiet(), &client, &TelemetryLog::new(), 12)
            .await
            .unwrap();
        assert!(ping < 500.0, "{speaks:?}: {ping} ms, only the first one");
    }
}
