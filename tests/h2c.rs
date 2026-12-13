//! A whole run over HTTP/2 without TLS: `--http-version 2` against an
//! `http://` server, which the client then speaks h2 to without asking. The
//! server is the h2 crate's, in this process, and it speaks nothing else, so
//! every request it logs came over HTTP/2.

#![cfg(feature = "http2")]

use std::net::SocketAddr;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use bytes::Bytes;

const BIN: &str = env!("CARGO_BIN_EXE_librespeed-cli");

/// The requests the server answered, as `METHOD /path`.
type Log = Arc<Mutex<Vec<String>>>;

/// Starts a LibreSpeed backend that speaks only cleartext HTTP/2 and returns
/// its address and the log of what it answered.
fn serve() -> (SocketAddr, Log) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Log::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            while let Ok((tcp, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(tcp).await else {
                        return;
                    };
                    while let Some(Ok((request, respond))) = conn.accept().await {
                        tokio::spawn(answer(request, respond, seen.clone()));
                    }
                });
            }
        });
    });
    (addr, log)
}

async fn answer(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    seen: Log,
) {
    let path = request.uri().path().to_owned();
    seen.lock()
        .unwrap()
        .push(format!("{} {path}", request.method()));

    // An upload is read whole, and its window handed back as it comes.
    let mut body = request.into_body();
    while let Some(Ok(chunk)) = body.data().await {
        let _ = body.flow_control().release_capacity(chunk.len());
    }

    let payload = match path.as_str() {
        "/getIP.php" => Bytes::from_static(br#"{"processedString":"127.0.0.1","rawIspInfo":""}"#),
        "/garbage.php" => Bytes::from(vec![0; 1 << 20]),
        _ => Bytes::new(),
    };
    let response = http::Response::builder().status(200).body(()).unwrap();
    let Ok(mut stream) = respond.send_response(response, payload.is_empty()) else {
        return;
    };
    if !payload.is_empty() {
        // Queued, and sent as the client's window allows.
        let _ = stream.send_data(payload, true);
    }
}

/// Runs a test against the server at `addr` under `--http-version 2`, with
/// `extra` options.
fn run(addr: SocketAddr, extra: &[&str]) -> Output {
    let list = std::env::temp_dir().join(format!(
        "librespeed-cli-h2c-{}-{}.json",
        addr.port(),
        std::process::id()
    ));
    std::fs::write(
        &list,
        format!(
            r#"[{{"name":"H2C","server":"http://{addr}/","id":1,"dlURL":"garbage.php","ulURL":"empty.php","pingURL":"empty.php","getIpURL":"getIP.php"}}]"#
        ),
    )
    .unwrap();

    let out = Command::new(BIN)
        .arg("--local-json")
        .arg(&list)
        .args(["--server", "1", "--no-icmp", "--http-version", "2"])
        .args(["--duration", "1"])
        .args(extra)
        .output()
        .expect("run librespeed-cli");
    let _ = std::fs::remove_file(&list);
    out
}

#[test]
fn a_run_over_http2_without_tls_measures_and_reports_it() {
    let (addr, log) = serve();
    let out = run(addr, &["--json", "--debug"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");

    let report: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
    let report = &report[0];
    assert_eq!(report["protocol"], "HTTP/2.0", "{report}");
    assert!(report["download"].as_f64().unwrap() > 0.0, "{report}");
    assert!(report["upload"].as_f64().unwrap() > 0.0, "{report}");
    assert!(
        stderr.contains(&format!("Pinging {addr} over HTTP/2.0")),
        "{stderr}"
    );

    let seen = log.lock().unwrap();
    for request in [
        "GET /empty.php",
        "GET /getIP.php",
        "GET /garbage.php",
        "POST /empty.php",
    ] {
        assert!(seen.iter().any(|r| r == request), "{request}: {seen:?}");
    }
}

// Telemetry goes over auto whatever --http-version says, as in the Go client,
// and auto speaks HTTP/1.1 to a plain http:// server. This server speaks only
// HTTP/2, so it never sees the telemetry, though the test itself reached it.
#[test]
fn telemetry_does_not_follow_http_version() {
    let (addr, log) = serve();
    let telemetry = format!("http://{addr}");
    let out = run(addr, &["--share", "--telemetry-server", &telemetry]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Error when sending telemetry data"),
        "{stderr}"
    );

    let seen = log.lock().unwrap();
    assert!(seen.iter().any(|r| r == "POST /empty.php"), "{seen:?}");
    assert!(!seen.iter().any(|r| r.contains("telemetry")), "{seen:?}");
}
