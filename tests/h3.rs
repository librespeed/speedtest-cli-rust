//! Runs over HTTP/3. The QUIC server is quinn's with the h3 crate, in this
//! process. Next to it, on the same port, a TLS server speaks HTTP/1.1 and
//! can advertise HTTP/3 in Alt-Svc, as a LibreSpeed site behind a web server
//! does. Each logs what it answered, so a test sees which protocol carried
//! which request.

#![cfg(feature = "http3")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use h3::error::{Code, StreamError};
use http::Method;
use librespeed_cli::http::{
    BindOptions, ConnectionFacts, ConnectionTrace, HttpClient, HttpVersion, RequestBody, TlsConfig,
    TlsSettings,
};

mod common;
use common::{tls_config, Identity, CERT, KEY};

const BIN: &str = env!("CARGO_BIN_EXE_librespeed-cli");

/// The size of a download and of an upload here.
const CHUNK: usize = 64 << 10;

/// How long the servers here take over each `CHUNK`. QUIC is slow in a test
/// build. With megabytes and no pause, the tests that run at the same time
/// took nine CPUs, more than a CI runner has.
const PACE: Duration = Duration::from_millis(50);

/// A CA, and two certificates it signed for `SIGNED_KEY`: one for 127.0.0.1,
/// where the servers here are, and one for another address.
const CA: &str = "-----BEGIN CERTIFICATE-----
MIIBajCCARCgAwIBAgIUQcEqdw2VpyQ8dH8IRMFN/iW9LrgwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHdGVzdCBDQTAgFw0yNjEyMjEyMTU3MDlaGA8yMTI2MTEyNzIx
NTcwOVowEjEQMA4GA1UEAwwHdGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABCL5Jr5oxNXURnIjzydvFOOCsh0qDATk1fjBiLmVCBemQziu3+wg22CXZeW+
Xiixc04XmLb85FiP2J7hRIW8zZCjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P
AQH/BAQDAgIEMB0GA1UdDgQWBBQYNRQgigGpZV4gESVp5Dkv5HVoVTAKBggqhkjO
PQQDAgNIADBFAiEAjv7xwIetPMcr4mpQTs9S9EdOJ2Qgx1c2kPJx6DLPt7QCIDga
D279dM6ka+FcN15tGUx7WmL78cHR5zYSR6N4QKOq
-----END CERTIFICATE-----
";
const SITE: &str = "-----BEGIN CERTIFICATE-----
MIIBhTCCASygAwIBAgIUEJ1+OpzycpjBfMTXO2kIkkrWZpYwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHdGVzdCBDQTAgFw0yNjEyMjEyMTU3MDlaGA8yMTI2MTEyNzIx
NTcwOVowDzENMAsGA1UEAwwEc2l0ZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA
BGPWPfn6P8F8BzvMJdAxpy9fk5WTKDetf/WEcFaAd3PKkomzn+fNL9z+jr3tSEDX
iRWvObO9lISDQiZ3AjxrrO2jYTBfMAwGA1UdEwEB/wQCMAAwDwYDVR0RBAgwBocE
fwAAATAdBgNVHQ4EFgQUJ1UvrAoSDeLaWr18bw7XmAL1JOcwHwYDVR0jBBgwFoAU
GDUUIIoBqWVeIBElaeQ5L+R1aFUwCgYIKoZIzj0EAwIDRwAwRAIgdDJ0n+5traid
xSBG7gkHmJX7wsgI6bOlpiyi47i5iZ8CIHPbYDmLl/Lhi70cQmftfQIsU6ZXkcmq
dT48e6UZSygo
-----END CERTIFICATE-----
";
const ELSEWHERE: &str = "-----BEGIN CERTIFICATE-----
MIIBhjCCAS2gAwIBAgIUEJ1+OpzycpjBfMTXO2kIkkrWZpcwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHdGVzdCBDQTAgFw0yNjEyMjEyMTU3MDlaGA8yMTI2MTEyNzIx
NTcwOVowEDEOMAwGA1UEAwwFb3RoZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AARj1j35+j/BfAc7zCXQMacvX5OVkyg3rX/1hHBWgHdzypKJs5/nzS/c/o697UhA
14kVrzmzvZSEg0ImdwI8a6zto2EwXzAMBgNVHRMBAf8EAjAAMA8GA1UdEQQIMAaH
BMAAAgEwHQYDVR0OBBYEFCdVL6wKEg3i2lq9fG8O15gC9STnMB8GA1UdIwQYMBaA
FBg1FCCKAallXiARJWnkOS/kdWhVMAoGCCqGSM49BAMCA0cAMEQCIEjg9Xw2fH2Q
yhS53TUoX4Lsk+JmG+bodME5GqmoRHtZAiByQWYz00l1Fw4ZuDr3MlABrUqYd3xD
VQIJDgUnSV1WTw==
-----END CERTIFICATE-----
";
const SIGNED_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgVMEBKQItG1YucWMy
SP76kMPJAlyBa+3zz2fdI2cAND6hRANCAARj1j35+j/BfAc7zCXQMacvX5OVkyg3
rX/1hHBWgHdzypKJs5/nzS/c/o697UhA14kVrzmzvZSEg0ImdwI8a6zt
-----END PRIVATE KEY-----
";

/// The requests a server answered, as `METHOD /path`. A QUIC server also logs
/// each connection, as `opened` and `closed`.
type Log = Arc<Mutex<Vec<String>>>;

/// Where a request for `/to/{address}/{path}` is sent.
fn redirect(path: &str) -> Option<String> {
    let target = path.strip_prefix("/to/")?;
    Some(format!("https://{target}"))
}

/// What a LibreSpeed backend answers at `path`.
fn payload(path: &str) -> Bytes {
    match path {
        "/getIP.php" => Bytes::from_static(br#"{"processedString":"127.0.0.1","rawIspInfo":""}"#),
        "/garbage.php" => Bytes::from(vec![0; CHUNK]),
        _ => Bytes::new(),
    }
}

/// What a QUIC server does besides answering.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quirk {
    None,
    /// Sends 103 Early Hints before each answer.
    EarlyHints,
    /// Shuts its first connection down (GOAWAY) after the first request.
    GoAway,
    /// The same, once the next request has come in, which it refuses.
    LateGoAway,
    /// The same, with room for only the start of a request, so that the client
    /// is still sending the next one when it is refused.
    NarrowGoAway,
    /// Answers before it reads the body, with a stream window small enough
    /// that an upload is still being sent then.
    AnswerFirst,
    /// Takes five seconds over the IP info.
    SlowIpInfo,
    /// Ends its fifth answer 200 ms after the head of it.
    LateEnd,
    /// The same, and gives a connection up after a second of silence.
    BriefIdle,
    /// Announces five bytes in its fifth answer and sends none.
    ShortAnswer,
    /// Resets its fifth answer after the head of it.
    ResetAnswer,
    /// Puts empty DATA frames before, into and after the body of each answer,
    /// and trailers after them.
    EmptyFrames,
}

/// Starts the QUIC server on `udp` and returns its log. An upload the client
/// cut off is logged a second time, as `POST /path cancelled`, if it came
/// with H3_REQUEST_CANCELLED.
fn quic_server(udp: UdpSocket, quirk: Quirk) -> Log {
    quic_server_as((CERT, KEY), udp, quirk)
}

/// `quic_server` with a certificate of its own.
fn quic_server_as(identity: Identity, udp: UdpSocket, quirk: Quirk) -> Log {
    let log = Log::default();
    let seen = log.clone();
    let shut = Arc::new(AtomicBool::new(false));
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config(&[b"h3"], identity)).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    if quirk == Quirk::AnswerFirst {
        transport.stream_receive_window((16u32 << 10).into());
    }
    if quirk == Quirk::BriefIdle {
        transport.max_idle_timeout(Some(Duration::from_secs(1).try_into().unwrap()));
    }
    config.transport_config(Arc::new(transport));
    let mut narrow = quinn::TransportConfig::default();
    narrow.stream_receive_window(16u32.into());
    let mut narrow_config = config.clone();
    narrow_config.transport_config(Arc::new(narrow));
    let narrow_config = Arc::new(narrow_config);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            udp.set_nonblocking(true).unwrap();
            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(config),
                udp,
                Arc::new(quinn::TokioRuntime),
            )
            .unwrap();
            ready_tx.send(()).unwrap();
            while let Some(incoming) = endpoint.accept().await {
                let seen = seen.clone();
                let goaway = matches!(
                    quirk,
                    Quirk::GoAway | Quirk::LateGoAway | Quirk::NarrowGoAway
                ) && !shut.swap(true, Ordering::SeqCst);
                let connecting = if goaway && quirk == Quirk::NarrowGoAway {
                    incoming.accept_with(narrow_config.clone())
                } else {
                    incoming.accept()
                };
                let Ok(connecting) = connecting else { continue };
                tokio::spawn(async move {
                    let Ok(conn) = connecting.await else { return };
                    seen.lock().unwrap().push("opened".into());
                    let (open, closing, closed) = (conn.clone(), conn.clone(), seen.clone());
                    tokio::spawn(async move {
                        closing.closed().await;
                        closed.lock().unwrap().push("closed".into());
                    });
                    let Ok(mut h3) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
                    else {
                        return;
                    };
                    let mut first = true;
                    while let Ok(Some(resolver)) = h3.accept().await {
                        let seen = seen.clone();
                        tokio::spawn(async move {
                            let Ok((request, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let path = request.uri().path().to_owned();
                            let request = format!("{} {path}", request.method());
                            let nth = {
                                let mut seen = seen.lock().unwrap();
                                seen.push(request.clone());
                                seen.iter().filter(|r| **r == request).count()
                            };
                            if quirk == Quirk::AnswerFirst {
                                tokio::time::sleep(PACE).await;
                                if answer(&mut stream, &path, quirk, nth).await.is_err() {
                                    return;
                                }
                            }
                            let mut read = 0;
                            loop {
                                match stream.recv_data().await {
                                    Ok(Some(mut data)) => {
                                        read += data.remaining();
                                        data.advance(data.remaining());
                                        if read >= CHUNK {
                                            read = 0;
                                            tokio::time::sleep(PACE).await;
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(StreamError::RemoteTerminate { code, .. })
                                        if code == Code::H3_REQUEST_CANCELLED =>
                                    {
                                        seen.lock().unwrap().push(format!("{request} cancelled"));
                                        return;
                                    }
                                    Err(_) => return,
                                }
                            }
                            if quirk == Quirk::SlowIpInfo && path == "/getIP.php" {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                            }
                            if quirk != Quirk::AnswerFirst {
                                let _ = answer(&mut stream, &path, quirk, nth).await;
                            }
                        });
                        if goaway && first {
                            if quirk != Quirk::GoAway {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                            // The requests after this one are refused.
                            let _ = h3.shutdown(0).await;
                        }
                        first = false;
                    }
                    // Dropping `h3` closes the connection at once, and a
                    // refusal that is still to be sent would be lost.
                    open.closed().await;
                });
            }
        });
    });
    ready_rx.recv().unwrap();
    log
}

/// Sends the answer to the `nth` request for `path`, and 103 Early Hints
/// before it if that is the quirk.
async fn answer(
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    path: &str,
    quirk: Quirk,
    nth: usize,
) -> Result<(), StreamError> {
    if quirk == Quirk::EarlyHints {
        let hints = http::Response::builder().status(103).body(()).unwrap();
        stream.send_response(hints).await?;
    }
    let mut response = match redirect(path) {
        Some(target) => http::Response::builder()
            .status(302)
            .header("Location", target),
        None => http::Response::builder().status(200),
    };
    if quirk == Quirk::ShortAnswer && nth == 5 {
        response = response.header("Content-Length", "5");
    }
    stream.send_response(response.body(()).unwrap()).await?;
    let mut body = payload(path);
    if quirk == Quirk::EmptyFrames {
        let (empty, half) = (Bytes::new(), body.split_to(body.len() / 2));
        for data in [&empty, &empty, &half, &empty, &body, &empty] {
            stream.send_data(data.clone()).await?;
        }
        let trailers = http::HeaderMap::from_iter([(
            http::header::SERVER,
            http::HeaderValue::from_static("test"),
        )]);
        stream.send_trailers(trailers).await?;
        return stream.finish().await;
    }
    if !body.is_empty() {
        tokio::time::sleep(PACE).await;
        stream.send_data(body).await?;
    }
    if matches!(quirk, Quirk::LateEnd | Quirk::BriefIdle) && nth == 5 {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if quirk == Quirk::ResetAnswer && nth == 5 {
        // long enough for the head to be read, which a reset overtakes
        tokio::time::sleep(Duration::from_millis(200)).await;
        stream.stop_stream(Code::H3_INTERNAL_ERROR);
        return Ok(());
    }
    stream.finish().await
}

/// A TCP listener and a UDP socket on the same port. The UDP one is taken
/// first, as the clients of the other tests take theirs from the same range,
/// and the TCP one follows it. Windows can reserve whole blocks of TCP ports,
/// and a hundred tries in a row have failed there, so there are as many tries
/// as ports.
fn same_port() -> (TcpListener, UdpSocket) {
    let mut refused = None;
    for _ in 0..1 << 14 {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        match TcpListener::bind(addr) {
            Ok(tcp) => return (tcp, udp),
            Err(e) => refused = Some((addr, e)),
        }
    }
    panic!("no port was free for both TCP and UDP: {refused:?}");
}

/// Starts a TLS server that speaks HTTP/1.1 on a port of its own and returns
/// its address, its log and the UDP socket on the same port, for a QUIC
/// server, or to drop. Answers to the paths in `advertise` carry `alt_svc`
/// in an Alt-Svc header, `{port}` in it standing for the server's port.
fn tcp_server(alt_svc: &str, advertise: &[&str]) -> (SocketAddr, Log, UdpSocket) {
    tcp_server_as((CERT, KEY), alt_svc, advertise)
}

/// `tcp_server` with a certificate of its own.
fn tcp_server_as(
    identity: Identity,
    alt_svc: &str,
    advertise: &[&str],
) -> (SocketAddr, Log, UdpSocket) {
    let (listener, udp) = same_port();
    let addr = listener.local_addr().unwrap();
    let alt_svc = alt_svc.replace("{port}", &addr.port().to_string());
    let advertise: Vec<String> = advertise.iter().map(|p| p.to_string()).collect();
    let config = Arc::new(tls_config(&[b"http/1.1"], identity));
    let log = Log::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { continue };
            let (config, seen) = (config.clone(), seen.clone());
            let (alt_svc, advertise) = (alt_svc.clone(), advertise.clone());
            std::thread::spawn(move || {
                let Ok(conn) = rustls::ServerConnection::new(config) else {
                    return;
                };
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                while let Some((method, path, len)) = read_head(&mut tls) {
                    let mut body = vec![0; len];
                    if tls.read_exact(&mut body).is_err() {
                        return;
                    }
                    seen.lock().unwrap().push(format!("{method} {path}"));
                    let payload = payload(&path);
                    if len + payload.len() > 0 {
                        std::thread::sleep(PACE);
                    }
                    let status = match redirect(&path) {
                        Some(target) => format!("302 Found\r\nLocation: {target}"),
                        None => "200 OK".into(),
                    };
                    let mut head =
                        format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", payload.len());
                    if advertise.contains(&path) {
                        head.push_str(&format!("Alt-Svc: {alt_svc}\r\n"));
                    }
                    head.push_str("\r\n");
                    if tls.write_all(head.as_bytes()).is_err()
                        || tls.write_all(&payload).is_err()
                        || tls.flush().is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (addr, log, udp)
}

/// How many datagrams a `relay` let through for each client, to the server and
/// back.
type Passed = Arc<Mutex<HashMap<SocketAddr, [usize; 2]>>>;

/// Passes datagrams between the clients that send to `udp` and the QUIC server
/// at `server`, until `cut` says to stop. Nothing gets through after that,
/// either way, and nobody hears of it, as where a firewall or a lost path
/// swallows UDP.
fn relay(
    udp: UdpSocket,
    server: SocketAddr,
    cut: impl Fn() -> bool + Clone + Send + 'static,
) -> Passed {
    let passed = Passed::default();
    let counts = passed.clone();
    std::thread::spawn(move || {
        let mut clients: HashMap<SocketAddr, UdpSocket> = HashMap::new();
        let mut buf = [0; 1 << 16];
        while let Ok((n, client)) = udp.recv_from(&mut buf) {
            let upstream = clients.entry(client).or_insert_with(|| {
                let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
                upstream.connect(server).unwrap();
                let (from, to, cut, counts) = (
                    upstream.try_clone().unwrap(),
                    udp.try_clone().unwrap(),
                    cut.clone(),
                    counts.clone(),
                );
                std::thread::spawn(move || {
                    let mut buf = [0; 1 << 16];
                    while let Ok(n) = from.recv(&mut buf) {
                        if !cut() {
                            counts.lock().unwrap().entry(client).or_default()[1] += 1;
                            let _ = to.send_to(&buf[..n], client);
                        }
                    }
                });
                upstream
            });
            if !cut() {
                counts.lock().unwrap().entry(client).or_default()[0] += 1;
                let _ = upstream.send(&buf[..n]);
            }
        }
    });
    passed
}

/// Cuts a `relay` once `log` holds `request` five times and `more` datagrams
/// have passed since.
fn fifth(log: &Log, request: &str, more: usize) -> impl Fn() -> bool + Clone + Send + 'static {
    let (log, left) = (log.clone(), Arc::new(Mutex::new(more)));
    let request = request.to_string();
    move || {
        if count(&log, &request) < 5 {
            return false;
        }
        let mut left = left.lock().unwrap();
        let cut = *left == 0;
        *left = left.saturating_sub(1);
        cut
    }
}

/// Cuts a `relay` between the head and the end of the fifth answer to
/// `request`, which `log` holds. The server has to be one that takes its time
/// between them.
fn fifth_after_its_head(log: &Log, request: &str) -> impl Fn() -> bool + Clone + Send + 'static {
    let (fifth, since) = (fifth(log, request, 0), Arc::new(OnceLock::new()));
    move || fifth() && since.get_or_init(Instant::now).elapsed() >= Duration::from_millis(100)
}

/// Reads a request head: its method, path and Content-Length.
fn read_head(stream: &mut impl Read) -> Option<(String, String, usize)> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let mut lines = head.lines();
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    // without the query, as the QUIC server logs it
    let path = first.next()?.split('?').next()?.to_string();
    let len = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    Some((method, path, len))
}

/// The part of the client that sends its requests to the test servers.
fn http_client(version: HttpVersion) -> HttpClient {
    let tls = TlsConfig::new(&TlsSettings {
        ca_cert: None,
        skip_verify: true,
    })
    .unwrap();
    let timeout = Duration::from_secs(10);
    HttpClient::new(BindOptions::default(), &tls, version, timeout, 1, "test")
        .and_then(|c| c.for_test_servers(BindOptions::default(), &tls, Default::default()))
        .unwrap()
}

/// Runs a test of one second against `https://{addr}/` with `args`.
fn run(addr: SocketAddr, args: &[&str]) -> Output {
    let common = ["--server", "1", "--skip-cert-verify", "--duration", "1"];
    run_list(&[addr], &[&common, args].concat())
}

/// Runs the client with `args` and a list of the servers at `addrs`.
fn run_list(addrs: &[SocketAddr], args: &[&str]) -> Output {
    let list = server_list(addrs);
    client(&list, args).output().expect("run librespeed-cli")
}

/// The client with `args` and the server list `list`.
fn client(list: &TempFile, args: &[&str]) -> Command {
    let mut client = Command::new(BIN);
    client
        .args(["--local-json", list.path(), "--no-icmp"])
        .args(["--upload-size", &(CHUNK >> 10).to_string()])
        .args(args);
    client
}

/// A list of the servers at `addrs`, which are numbered from 1.
fn server_list(addrs: &[SocketAddr]) -> TempFile {
    server_list_with(addrs, "empty.php")
}

/// `server_list` with a ping URL of its own.
fn server_list_with(addrs: &[SocketAddr], ping_url: &str) -> TempFile {
    let servers: Vec<String> = (1..)
        .zip(addrs)
        .map(|(id, addr)| {
            format!(
                r#"{{"name":"H3","server":"https://{addr}/","id":{id},"dlURL":"garbage.php","ulURL":"empty.php","pingURL":"{ping_url}","getIpURL":"getIP.php"}}"#
            )
        })
        .collect();
    TempFile::new("servers.json", &format!("[{}]", servers.join(",")))
}

/// A file in the temporary directory, removed with this.
struct TempFile(std::path::PathBuf);

impl TempFile {
    fn new(name: &str, content: &str) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "librespeed-cli-h3-{}-{}-{name}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, content).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn report(out: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
    report[0].clone()
}

fn has(log: &Log, request: &str) -> bool {
    log.lock().unwrap().iter().any(|r| r == request)
}

fn count(log: &Log, request: &str) -> usize {
    let log = log.lock().unwrap();
    log.iter().filter(|r| *r == request).count()
}

/// The requests of a whole test: the probe, the IP info, the download and
/// the upload. The pings are requests to the probe's URL.
const ALL: [&str; 4] = [
    "GET /empty.php",
    "GET /getIP.php",
    "GET /garbage.php",
    "POST /empty.php",
];

#[test]
fn forced_http3_runs_the_whole_test_over_quic() {
    let (addr, tcp, udp) = tcp_server("", &[]);
    let quic = quic_server(udp, Quirk::None);
    let out = run(addr, &["--http-version", "3", "--json", "--debug"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report = report(&out);

    assert_eq!(report["protocol"], "HTTP/3.0", "{report}");
    assert!(report["download"].as_f64().unwrap() > 0.0, "{report}");
    assert!(report["upload"].as_f64().unwrap() > 0.0, "{report}");
    assert!(report["bytes_sent"].as_u64().unwrap() > 0, "{report}");
    // quinn does not say which cipher it agreed on.
    assert!(report.get("tls").is_none(), "{report}");
    assert!(
        stderr.contains(&format!("Pinging {addr} over HTTP/3.0")),
        "{stderr}"
    );
    for request in ALL {
        assert!(has(&quic, request), "{request}: {:?}", quic.lock().unwrap());
    }
    assert!(tcp.lock().unwrap().is_empty(), "{:?}", tcp.lock().unwrap());
}

/// An informational answer is skipped, as quic-go and hyper skip it, and
/// not taken for the answer.
#[test]
fn early_hints_are_not_taken_for_the_answer() {
    let (addr, tcp, udp) = tcp_server("", &[]);
    let quic = quic_server(udp, Quirk::EarlyHints);
    let out = run(addr, &["--http-version", "3", "--json"]);
    let report = report(&out);

    assert_eq!(report["protocol"], "HTTP/3.0", "{report}");
    assert!(report["download"].as_f64().unwrap() > 0.0, "{report}");
    for request in ALL {
        assert!(has(&quic, request), "{request}: {:?}", quic.lock().unwrap());
    }
    assert!(tcp.lock().unwrap().is_empty(), "{:?}", tcp.lock().unwrap());
}

/// An empty DATA frame does not end an answer, as in quic-go, though h3 says
/// that nothing follows it.
#[tokio::test(flavor = "multi_thread")]
async fn empty_frames_do_not_end_an_answer() {
    let (addr, _, udp) = tcp_server("", &[]);
    quic_server(udp, Quirk::EmptyFrames);
    let client = http_client(HttpVersion::Http3);
    for path in ["/getIP.php", "/garbage.php", "/empty.php"] {
        let url = format!("https://{addr}{path}").parse().unwrap();
        let (_, body) = client.get_bytes(&url).await.unwrap();
        assert!(body == payload(path), "{path}: {} bytes", body.len());
    }
}

/// A server that answers an upload before it has all of it hears that the
/// rest is not coming: the stream is cancelled, as quic-go cancels it, not
/// ended as if the body were whole.
#[test]
fn an_upload_answered_before_its_end_is_cancelled() {
    let (addr, tcp, udp) = tcp_server("", &[]);
    let quic = quic_server(udp, Quirk::AnswerFirst);
    let out = run(addr, &["--http-version", "3", "--no-download"]);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        has(&quic, "POST /empty.php cancelled"),
        "{:?}",
        quic.lock().unwrap()
    );
    assert!(tcp.lock().unwrap().is_empty(), "{:?}", tcp.lock().unwrap());
}

/// A server that shuts a connection down refuses the requests after it, and
/// they go again over a new connection, as in quic-go. Nothing fails, whether
/// the client hears of the shutdown before it sends the next one, while it does
/// or after.
#[test]
fn requests_refused_by_a_closing_connection_go_again_over_a_new_one() {
    for quirk in [Quirk::GoAway, Quirk::LateGoAway, Quirk::NarrowGoAway] {
        let (addr, tcp, udp) = tcp_server("", &[]);
        let quic = quic_server(udp, quirk);
        let out = run(addr, &["--http-version", "3", "--json"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let report = report(&out);

        assert_eq!(report["protocol"], "HTTP/3.0", "{report}");
        assert!(!stderr.contains("failed"), "{stderr}");
        for request in ALL {
            assert!(has(&quic, request), "{request}: {:?}", quic.lock().unwrap());
        }
        assert!(tcp.lock().unwrap().is_empty(), "{:?}", tcp.lock().unwrap());
    }
}

/// Go's `TestAutoUpgradesOnAltSvc`: the probe that finds the Alt-Svc header
/// is asked again over HTTP/3, so what it reports is what the test runs over.
#[test]
fn auto_moves_a_server_that_advertises_http3_to_it() {
    let (addr, tcp, udp) = tcp_server(r#"h3=":{port}"; ma=60"#, &["/empty.php"]);
    let quic = quic_server(udp, Quirk::None);
    let out = run(addr, &["--http-version", "auto", "--json", "--debug"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report = report(&out);

    assert_eq!(report["protocol"], "HTTP/3.0", "{report}");
    assert!(report["upload"].as_f64().unwrap() > 0.0, "{report}");
    assert!(
        stderr.contains(&format!("{addr} advertises HTTP/3, switching to it")),
        "{stderr}"
    );
    assert_eq!(*tcp.lock().unwrap(), ["GET /empty.php"]);
    for request in ALL {
        assert!(has(&quic, request), "{request}: {:?}", quic.lock().unwrap());
    }
}

/// An Alt-Svc header that comes with the download, not with the probe: the
/// probe reports HTTP/1.1, the transfers run over HTTP/3, and the run says
/// so, as the Go client does.
#[test]
fn a_switch_after_the_probe_is_reported_as_the_protocol_of_the_test() {
    let (addr, tcp, udp) = tcp_server(r#"h3=":{port}""#, &["/garbage.php"]);
    let quic = quic_server(udp, Quirk::None);
    let out = run(addr, &["--http-version", "auto"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("Protocol: HTTP/1.1\n"), "{stderr}");
    assert!(
        stderr.contains("Protocol used by the test: HTTP/3.0\n"),
        "{stderr}"
    );
    assert!(has(&tcp, "GET /garbage.php"), "{:?}", tcp.lock().unwrap());
    assert!(has(&quic, "GET /garbage.php"), "{:?}", quic.lock().unwrap());
    assert!(has(&quic, "POST /empty.php"), "{:?}", quic.lock().unwrap());
    assert!(!has(&tcp, "POST /empty.php"), "{:?}", tcp.lock().unwrap());

    let out = run(addr, &["--http-version", "auto", "--json"]);
    assert_eq!(report(&out)["protocol"], "HTTP/3.0");
}

/// Go's `TestUnansweredHTTP3UploadHasItsTLS`, here without the TLS, which quinn
/// does not tell: an upload that ends without an answer is reported with the
/// protocol of its own connection, and not with that of the probe.
#[test]
fn an_upload_without_an_answer_is_reported_over_http3() {
    let (addr, tcp, udp) = tcp_server(r#"h3=":{port}""#, &["/getIP.php"]);
    let quic = quic_server(udp, Quirk::None);
    let out = run(
        addr,
        &[
            "--http-version",
            "auto",
            "--no-download",
            "--no-pre-allocate",
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("Protocol: HTTP/1.1\n"), "{stderr}");
    assert!(
        stderr.contains("Protocol used by the test: HTTP/3.0\n"),
        "{stderr}"
    );
    assert!(has(&quic, "POST /empty.php"), "{:?}", quic.lock().unwrap());
    assert!(!has(&tcp, "POST /empty.php"), "{:?}", tcp.lock().unwrap());
}

/// `a_trace_says_what_the_answer_says` in tests/ran_over.rs, for HTTP/3.
#[tokio::test(flavor = "multi_thread")]
async fn a_trace_says_what_the_answer_says_over_http3() {
    let (addr, _, udp) = tcp_server("", &[]);
    let quic = quic_server(udp, Quirk::None);
    let client = http_client(HttpVersion::Http3);
    let url = format!("https://{addr}/empty.php").parse().unwrap();
    // the second request finds the connection open
    for _ in 0..2 {
        let trace = ConnectionTrace::default();
        let resp = client
            .send_streaming_once(Method::POST, &url, RequestBody::Empty, Some(&trace))
            .await
            .unwrap();
        let answer = ConnectionFacts::of(&resp);
        assert_eq!((answer.protocol, answer.encrypted), ("HTTP/3.0", true));
        let answer = ConnectionFacts {
            peer: None,
            ..answer
        };
        assert_eq!(trace.facts(), Some(answer));
    }
    assert_eq!(count(&quic, "opened"), 1);
}

/// Go's `TestAutoFallsBackWhenQUICFails`: a server that advertises HTTP/3
/// without serving it is reached over TCP, and the probe is asked again.
#[test]
fn auto_falls_back_to_tcp_when_quic_fails() {
    // bound but never read, so no other test's QUIC server takes the port
    let (addr, tcp, _udp) = tcp_server(r#"h3=":{port}""#, &["/empty.php"]);
    let out = run(addr, &["--http-version", "auto", "--timeout", "3"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains(&format!("HTTP/3 to {addr} failed: ")),
        "{stderr}"
    );
    assert!(stderr.contains(", falling back to TCP\n"), "{stderr}");
    assert_eq!(stderr.matches("falling back to TCP").count(), 1, "{stderr}");
    assert!(stderr.contains("Protocol: HTTP/1.1\n"), "{stderr}");
    assert!(!stderr.contains("Protocol used by the test"), "{stderr}");
    for request in ALL {
        assert!(has(&tcp, request), "{request}: {:?}", tcp.lock().unwrap());
    }
}

/// Go's `TestAutoFallsBackWhenUDPIsDropped`: where UDP vanishes the handshake
/// gets a third of the timeout, so the retry over TCP still fits in it.
#[test]
fn auto_gives_a_silent_handshake_a_third_of_the_timeout() {
    // bound but never read: what is sent to it vanishes
    let (addr, tcp, _blackhole) = tcp_server(r#"h3=":{port}""#, &["/empty.php"]);
    let list = server_list(&[addr]);
    // Not a pipe: on macOS the client of another test, started at the same
    // moment, can inherit it, and reading to its end waits for that one too.
    let log = TempFile::new("stderr", "");
    let args = [
        "--server",
        "1",
        "--skip-cert-verify",
        "--http-version",
        "auto",
        "--timeout",
        "3",
        "--no-download",
        "--no-upload",
    ];
    let mut client = client(&list, &args);
    client.stderr(std::fs::File::create(log.path()).unwrap());
    let start = Instant::now();
    let status = client.status().expect("run librespeed-cli");
    let took = start.elapsed();
    let stderr = std::fs::read_to_string(log.path()).unwrap();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("no recent network activity, falling back to TCP"),
        "{stderr}"
    );
    assert!(took < Duration::from_secs(3), "{took:?}: {stderr}");
    assert!(has(&tcp, "GET /getIP.php"), "{:?}", tcp.lock().unwrap());
}

/// Go's `TestAutoFallsBackWhenQUICFails`, its second half: a forced HTTP/3
/// fails where QUIC does, and says why. The handshake gets the five seconds
/// quic-go gives it, so the timeout is longer, or it would end the request
/// first, which says nothing more, as in Go.
#[test]
fn forced_http3_does_not_fall_back() {
    // bound but never read, so no other test's QUIC server takes the port
    let (addr, tcp, _udp) = tcp_server(r#"h3=":{port}""#, &["/empty.php"]);
    let out = run(addr, &["--http-version", "3", "--timeout", "10"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "HTTP/3 to {addr} failed: {}: timeout: no recent network activity",
            addr.ip()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("falling back"), "{stderr}");
    assert!(tcp.lock().unwrap().is_empty(), "{:?}", tcp.lock().unwrap());
}

/// Where UDP stops getting through in the middle of a transfer, auto goes on
/// over TCP and says so once, and not once for each worker. Without that the
/// rest of the test measures nothing, and reports it as a slow link.
#[test]
fn auto_falls_back_when_quic_goes_silent_in_a_transfer() {
    for (request, skip, workers) in [
        // the only worker is reading an answer when it stops coming
        ("GET /garbage.php", "--no-upload", 1),
        // every worker is waiting for its answer, and they fail together
        ("POST /empty.php", "--no-download", 3),
    ] {
        let (addr, tcp, udp) = tcp_server(r#"h3=":{port}""#, &["/empty.php"]);
        let behind = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = behind.local_addr().unwrap();
        let quic = quic_server(behind, Quirk::None);
        // A `CHUNK` takes more datagrams than that, so this is in the middle.
        // The workers start one after another, and one that is cut off while
        // it connects fails first and with another message. So each has to
        // have its connection by then, next to the one the pings use.
        let (fifth, log) = (fifth(&quic, request, 20), quic.clone());
        let passed = relay(udp, server, move || {
            count(&log, "opened") > workers && fifth()
        });

        // three seconds of silence, and time to go on after them where the
        // machine is busy
        let out = run_list(
            &[addr],
            &[
                "--server",
                "1",
                "--skip-cert-verify",
                "--http-version",
                "auto",
                "--duration",
                "10",
                "--concurrent",
                &workers.to_string(),
                skip,
            ],
        );
        let stderr = String::from_utf8_lossy(&out.stderr);

        assert_eq!(out.status.code(), Some(0), "{request}: {stderr}");
        let note = format!(
            "HTTP/3 to {addr} failed: timeout: no recent network activity, falling back to TCP\n"
        );
        assert_eq!(
            stderr.matches(&note).count(),
            1,
            "{request}, {} connections, the relay passed {:?}: {stderr}",
            count(&quic, "opened"),
            passed.lock().unwrap()
        );
        assert!(
            stderr.contains("Protocol used by the test: HTTP/3.0+HTTP/1.1\n"),
            "{request}: {stderr}"
        );
        assert!(has(&tcp, request), "{request}: {:?}", tcp.lock().unwrap());
    }
}

/// Go's `TestPingThatWaitedForASilentServerIsLeftOut`: the ping during which
/// QUIC goes silent waited for seconds before it went over TCP. That is no
/// latency, and it does not count as one. Where the ping is redirected, the
/// last answer does not show the change. The body of a redirect is not read
/// here, so Go's fourth case, a silence after its head, does not arise.
#[test]
fn a_ping_that_waited_for_a_silent_quic_is_left_out() {
    // the silence starts before the fifth answer, or between its head and end
    let check = |answered: bool, redirected: bool| {
        let (elsewhere, _, _udp) = tcp_server("", &[]);
        let ping_url = match redirected {
            true => format!("to/{elsewhere}/empty.php"),
            false => "empty.php".into(),
        };
        let (addr, tcp, udp) = tcp_server(r#"h3=":{port}""#, &[&format!("/{ping_url}")]);
        let behind = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = behind.local_addr().unwrap();
        let quic = quic_server(behind, Quirk::LateEnd);
        let ping = format!("GET /{ping_url}");
        match answered {
            true => relay(udp, server, fifth_after_its_head(&quic, &ping)),
            false => relay(udp, server, fifth(&quic, &ping, 0)),
        };

        let list = server_list_with(&[addr], &ping_url);
        let args = [
            "--server",
            "1",
            "--skip-cert-verify",
            "--http-version",
            "auto",
            "--no-download",
            "--no-upload",
            "--json",
        ];
        let out = client(&list, &args).output().expect("run librespeed-cli");
        let case = format!("answered: {answered}, redirected: {redirected}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{case}: {stderr}");
        let report = report(&out);
        // twelve pings, the first of which never counts, and one of 3 seconds
        assert!(report["ping"].as_f64().unwrap() < 200.0, "{case}: {report}");
        let tcp = tcp.lock().unwrap();
        let pings = tcp.iter().filter(|r| **r == ping).count();
        assert!(pings > 2, "{case}: {tcp:?}");
    };
    std::thread::scope(|scope| {
        for (answered, redirected) in [(false, false), (true, false), (false, true)] {
            scope.spawn(move || check(answered, redirected));
        }
    });
}

/// A request that finds its connection silent has not been sent, so it goes
/// over TCP whole, whatever its method.
#[tokio::test(flavor = "multi_thread")]
async fn a_post_after_the_connection_went_silent_goes_over_tcp() {
    let (addr, tcp, udp) = tcp_server(r#"h3=":{port}""#, &["/empty.php"]);
    let behind = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = behind.local_addr().unwrap();
    let quic = quic_server(behind, Quirk::None);
    let cut = Arc::new(AtomicBool::new(false));
    let is_cut = cut.clone();
    relay(udp, server, move || is_cut.load(Ordering::SeqCst));

    let client = http_client(HttpVersion::Auto);
    let url = format!("https://{addr}/empty.php").parse().unwrap();

    client.get_drained(&url).await.unwrap();
    assert!(has(&quic, "GET /empty.php"), "{:?}", quic.lock().unwrap());
    cut.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let sent = client.post_bytes(&url, "text/plain", "test".into()).await;
    sent.expect("the POST went nowhere");
    assert!(has(&tcp, "POST /empty.php"), "{:?}", tcp.lock().unwrap());
}

/// A connection that goes silent while an answer is read moves its server to
/// TCP at once and for every worker, as the workers have connections of their
/// own. An answer that breaks off otherwise moves nothing, as in Go, and
/// neither does silence where HTTP/3 is forced.
#[tokio::test(flavor = "multi_thread")]
async fn only_silence_in_an_answer_moves_its_server_to_tcp() {
    for (version, quirk, error) in [
        (HttpVersion::Auto, Quirk::LateEnd, None),
        (
            HttpVersion::Auto,
            Quirk::ShortAnswer,
            Some("unexpected EOF"),
        ),
        (
            HttpVersion::Auto,
            Quirk::ResetAnswer,
            Some("Remote reset: H3_INTERNAL_ERROR"),
        ),
        (
            HttpVersion::Http3,
            Quirk::BriefIdle,
            Some("Connection error: Timeout"),
        ),
    ] {
        let (addr, tcp, udp) = tcp_server(r#"h3=":{port}""#, &["/empty.php"]);
        let url = format!("https://{addr}/empty.php").parse().unwrap();
        let client = http_client(version);
        let quic = if matches!(quirk, Quirk::LateEnd | Quirk::BriefIdle) {
            let behind = UdpSocket::bind("127.0.0.1:0").unwrap();
            let server = behind.local_addr().unwrap();
            let quic = quic_server(behind, quirk);
            relay(udp, server, fifth_after_its_head(&quic, "GET /empty.php"));
            quic
        } else {
            quic_server(udp, quirk)
        };

        for _ in 0..4 {
            client.get_drained(&url).await.unwrap();
        }
        match (client.get_drained(&url).await, error) {
            (Ok((_, facts)), None) => assert!(facts.fell_back, "{facts:?}"),
            (Err(e), Some(error)) => assert_eq!(e.to_string(), error),
            (answer, _) => panic!("{error:?}: {answer:?}"),
        }
        if version == HttpVersion::Http3 {
            continue;
        }
        let start = Instant::now();
        let sent = client
            .worker(0)
            .post_bytes(&url, "text/plain", "test".into())
            .await;
        sent.expect("the POST went nowhere");
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(has(&tcp, "POST /empty.php"), error.is_none());
        assert_eq!(has(&quic, "POST /empty.php"), error.is_some());
    }
}

/// A server that takes longer over an answer than auto mode lets it stay
/// silent is not silent: its QUIC stack still answers.
#[test]
fn auto_waits_for_a_slow_answer_over_http3() {
    let (addr, tcp, udp) = tcp_server(r#"h3=":{port}""#, &["/empty.php"]);
    let quic = quic_server(udp, Quirk::SlowIpInfo);
    let out = run(addr, &["--http-version", "auto"]);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(!stderr.contains("failed"), "{stderr}");
    assert!(has(&quic, "GET /getIP.php"), "{:?}", quic.lock().unwrap());
    assert!(!has(&tcp, "GET /getIP.php"), "{:?}", tcp.lock().unwrap());
}

/// The connections to a server are closed once it is done with, and not left
/// open until the run ends: all of them where the next server is tested, and
/// those of the probes where one of several servers was picked.
#[test]
fn connections_to_a_server_are_closed_when_it_is_done_with() {
    // Runs `args` against two servers, and waits for `closed` from the start
    // of the last download on. The end of the run closes connections too, so
    // that has to come well before the three seconds of the download are over.
    let check =
        |args: &[&str], last: &dyn Fn(&[Log; 2]) -> bool, closed: &dyn Fn(&[Log; 2]) -> bool| {
            let (one, _, udp_one) = tcp_server("", &[]);
            let (two, _, udp_two) = tcp_server("", &[]);
            let logs = [
                quic_server(udp_one, Quirk::None),
                quic_server(udp_two, Quirk::None),
            ];
            let common = ["--skip-cert-verify", "--http-version", "3", "--no-upload"];
            let args = [&common, args, &["--duration", "3"]].concat();
            std::thread::scope(|scope| {
                let run = scope.spawn(|| run_list(&[one, two], &args));
                while !last(&logs) && !run.is_finished() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let deadline = Instant::now() + Duration::from_secs(2);
                while !closed(&logs) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let in_time = closed(&logs) && !run.is_finished();
                assert!(in_time, "left open: {logs:?} {:?}", run.join().unwrap());
            });
        };

    check(
        &["--server", "1", "--server", "2"],
        &|logs| has(&logs[1], "GET /garbage.php"),
        &|logs| count(&logs[0], "closed") == count(&logs[0], "opened"),
    );
    check(
        &[],
        &|logs| logs.iter().any(|log| has(log, "GET /garbage.php")),
        &|logs| logs.iter().all(|log| count(log, "closed") > 0),
    );
}

/// Certificates are checked over QUIC as over TCP: one for another address is
/// refused, and so is one that no CA in `--ca-cert` signed.
#[test]
fn certificates_are_checked_over_http3() {
    let (ca, other_ca) = (
        TempFile::new("ca.pem", CA),
        TempFile::new("other.pem", CERT),
    );
    let test = |cert: &'static str, ca: &TempFile| {
        let (addr, _, udp) = tcp_server("", &[]);
        let quic = quic_server_as((cert, SIGNED_KEY), udp, Quirk::None);
        let common = ["--server", "1", "--duration", "1", "--http-version", "3"];
        let out = run_list(&[addr], &[&common[..], &["--ca-cert", ca.path()]].concat());
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code(), stderr, quic)
    };

    let (code, stderr, quic) = test(SITE, &ca);
    assert_eq!(code, Some(0), "{stderr}");
    for request in ALL {
        assert!(has(&quic, request), "{request}: {:?}", quic.lock().unwrap());
    }

    for (cert, ca, why) in [
        (
            ELSEWHERE,
            &ca,
            "invalid peer certificate: certificate not valid for",
        ),
        (SITE, &other_ca, "invalid peer certificate: UnknownIssuer"),
    ] {
        let (code, stderr, quic) = test(cert, ca);
        assert_eq!(code, Some(1), "{stderr}");
        assert!(stderr.contains(why), "{stderr}");
        for request in ALL {
            assert!(!has(&quic, request), "{:?}", quic.lock().unwrap());
        }
    }
}

/// Whoever answers on the UDP port gets nothing under auto either without the
/// server's certificate. The test goes back to TCP, where it is checked too.
#[test]
fn auto_sends_nothing_over_http3_to_a_server_with_a_wrong_certificate() {
    let ca = TempFile::new("ca.pem", CA);
    let (addr, tcp, udp) = tcp_server_as((SITE, SIGNED_KEY), r#"h3=":{port}""#, &["/empty.php"]);
    let quic = quic_server_as((ELSEWHERE, SIGNED_KEY), udp, Quirk::None);
    let out = run_list(
        &[addr],
        &[
            "--server",
            "1",
            "--duration",
            "1",
            "--http-version",
            "auto",
            "--ca-cert",
            ca.path(),
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let note = stderr
        .lines()
        .find(|l| l.ends_with(", falling back to TCP"));
    assert!(
        note.is_some_and(|l| l.contains("invalid peer certificate")),
        "{stderr}"
    );
    for request in ALL {
        assert!(has(&tcp, request), "{request}: {:?}", tcp.lock().unwrap());
        assert!(!has(&quic, request), "{:?}", quic.lock().unwrap());
    }
}

/// The server list goes over TCP whatever `--http-version` says, as in Go,
/// even from a server the test then reaches over HTTP/3.
#[test]
fn the_server_list_is_never_fetched_over_http3() {
    let (addr, tcp, udp) = tcp_server(r#"h3=":{port}""#, &["/servers.json"]);
    let quic = quic_server(udp, Quirk::None);
    let list = format!("https://{addr}/servers.json");
    for version in ["3", "auto"] {
        let out = Command::new(BIN)
            .args(["--server-json", &list, "--list", "--skip-cert-verify"])
            .args(["--http-version", version])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(has(&tcp, "GET /servers.json"), "{version}: {stderr}");
        tcp.lock().unwrap().clear();
    }
    assert!(
        quic.lock().unwrap().is_empty(),
        "{:?}",
        quic.lock().unwrap()
    );
}
