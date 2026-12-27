//! End-to-end tests driving the built binary against an in-process LibreSpeed
//! backend, so the full flow — server list, ping, download, upload, telemetry,
//! report rendering — is exercised without touching the network.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const BIN: &str = env!("CARGO_BIN_EXE_librespeed-cli");
const GARBAGE_LEN: usize = 2 * 1024 * 1024;
/// How long a stalled answer stays silent: longer than the tests' one-second
/// timeout, with room for a slow runner.
const STALL: std::time::Duration = std::time::Duration::from_secs(5);

/// A server list with a null and with a Latin-1 letter.
const ODD_LIST: &[u8] =
    b"[{\"id\":2,\"name\":\"Telef\xf3nica\",\"server\":\"http://192.0.2.1/\",\"sponsorName\":null}]";

/// A mock LibreSpeed backend. Dropping it leaves the thread running; tests are
/// short-lived processes, so that is fine.
struct MockBackend {
    addr: SocketAddr,
    telemetry_hits: Arc<AtomicUsize>,
}

impl MockBackend {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock backend");
        let addr = listener.local_addr().expect("mock backend address");
        let telemetry_hits = Arc::new(AtomicUsize::new(0));

        let hits = telemetry_hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let hits = hits.clone();
                std::thread::spawn(move || {
                    let _ = handle(stream, hits);
                });
            }
        });

        Self {
            addr,
            telemetry_hits,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Writes a server list pointing at this backend and returns its path.
    fn server_list(&self, name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "librespeed-cli-test-{name}-{}.json",
            self.addr.port()
        ));
        let json = format!(
            r#"[{{"name":"Mock {name}","server":"{}","id":1,"dlURL":"garbage.php","ulURL":"empty.php","pingURL":"empty.php","getIpURL":"getIP.php","sponsorName":"Mock Sponsor","sponsorURL":"https://example.invalid"}}]"#,
            self.url()
        );
        std::fs::write(&path, json).expect("write server list");
        path
    }
    /// Writes a server list whose text is as hostile as a server list can be,
    /// pointing at the backend's hostile getIP answer.
    fn hostile_server_list(&self, name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "librespeed-cli-test-{name}-hostile-{}.json",
            self.addr.port()
        ));
        // Written with JSON escapes so the file itself stays plain ASCII: an
        // ESC, a C1 control, a bidi override, tag characters, an Arabic letter
        // mark, a soft hyphen, and the characters Go's JSON encoder escapes.
        let json = format!(
            r#"[{{"name":"Evil\u001b[31mRed\u009b1m \u202eTXEN\u202c \udb40\udc41\udb40\udc42tag \u061c\u00ad\u180e & <b>","server":"{}","id":1,"dlURL":"garbage.php","ulURL":"empty.php","pingURL":"empty.php","getIpURL":"getIP-hostile.php","sponsorName":"Spon\u202esor\u001b]0;title\u0007","sponsorURL":"example.invalid"}}]"#,
            self.url()
        );
        std::fs::write(&path, json).expect("write hostile server list");
        path
    }
}

fn handle(mut stream: TcpStream, telemetry_hits: Arc<AtomicUsize>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);

    // Request line.
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(());
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let path = target.split('?').next().unwrap_or_default().to_string();

    // Headers.
    let mut content_length = 0usize;
    let mut chunked = false;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 {
            break;
        }
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        let lower = header.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            chunked = true;
        }
    }

    // Body.
    let mut body = Vec::new();
    if chunked {
        loop {
            let mut size_line = String::new();
            if reader.read_line(&mut size_line)? == 0 {
                break;
            }
            let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
            if size == 0 {
                break;
            }
            let mut chunk = vec![0u8; size];
            if reader.read_exact(&mut chunk).is_err() {
                break;
            }
            body.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if content_length > 0 {
        let mut buf = vec![0u8; content_length];
        reader.read_exact(&mut buf)?;
        body = buf;
    }

    let respond = |stream: &mut TcpStream,
                   body: &[u8],
                   content_type: &str|
     -> std::io::Result<()> {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()
    };
    // What a real web server answers for a missing file or a broken script:
    // the status, with an error page.
    let error_page = |stream: &mut TcpStream, status: &str| -> std::io::Result<()> {
        let page = format!("<html><body><h1>{status}</h1></body></html>\n");
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            page.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(page.as_bytes())?;
        stream.flush()
    };
    // A response that promises 64 bytes and sends only `sent`, then hangs up,
    // or with `stall` goes quiet for longer than the client waits.
    let broken_off =
        |stream: &mut TcpStream, status: &str, sent: &[u8], stall: bool| -> std::io::Result<()> {
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: 64\r\n\r\n");
            stream.write_all(head.as_bytes())?;
            stream.write_all(sent)?;
            stream.flush()?;
            if stall {
                std::thread::sleep(STALL);
            }
            Ok(())
        };

    match (method.as_str(), path.as_str()) {
        (_, "/empty.php") => respond(&mut stream, b"", "text/plain")?,
        ("GET", "/garbage.php") => respond(
            &mut stream,
            &vec![0u8; GARBAGE_LEN],
            "application/octet-stream",
        )?,
        ("GET", "/getIP.php") => {
            let json = br#"{"processedString":"203.0.113.7 - Example ISP","rawIspInfo":{"ip":"203.0.113.7","hostname":"host.example","city":"Testville","region":"Testshire","country":"XX","loc":"0,0","org":"AS64496 Example ISP","postal":"00000","timezone":"UTC","readme":"https://ipinfo.io/missingauth"}}"#;
            respond(&mut stream, json, "application/json")?
        }
        // What a malicious or compromised backend could answer: escape
        // sequences, C1 controls, bidi overrides, invisible tag characters and
        // the HTML delimiters Go's JSON encoder escapes.
        ("GET", "/getIP-hostile.php") => {
            let json = br#"{"processedString":"203.0.113.9\u001b[2J - Evil\u202eISP","rawIspInfo":{"ip":"203.0.113.9\u001b[2J","hostname":"h\u009b31m.example","city":"C\u200bity","region":"R\u061cegion","country":"X\u00adX","loc":"0,0\u180e","org":"=Evil\udb40\udc41ISP & <b>","postal":"0\u007f","timezone":"UTC\u2028","readme":"x"}}"#;
            respond(&mut stream, json, "application/json")?
        }
        ("POST", "/results/telemetry.php") => {
            assert!(
                String::from_utf8_lossy(&body).contains(r#"name="ispinfo""#),
                "telemetry payload must be multipart with an ispinfo field"
            );
            telemetry_hits.fetch_add(1, Ordering::Relaxed);
            respond(&mut stream, b"id 4815162342", "text/plain")?
        }
        ("GET", "/servers-odd.json") => respond(&mut stream, ODD_LIST, "application/json")?,
        ("GET", "/error-page.php") => error_page(&mut stream, "404 Not Found")?,
        ("GET", "/server-error.php") => error_page(&mut stream, "500 Internal Server Error")?,
        // A newer reason phrase than Go's, and a code with none: the error
        // names neither the way the server put it.
        ("GET", "/too-large.php") => error_page(&mut stream, "413 Content Too Large")?,
        ("GET", "/unknown-status.php") => error_page(&mut stream, "599 Made Up")?,
        // A body after a 204, where none can be: the status still decides.
        ("GET", "/no-content.php") => error_page(&mut stream, "204 No Content")?,
        // Answers that break off: ten bytes of a promised 64, then a hang-up
        // or a silence longer than the tests' one-second timeout.
        ("GET", p @ ("/truncated-error-page.php" | "/stalled-error-page.php")) => broken_off(
            &mut stream,
            "404 Not Found",
            b"0123456789",
            p.starts_with("/stalled"),
        )?,
        ("GET", p @ ("/truncated-ping.php" | "/stalled-ping.php")) => broken_off(
            &mut stream,
            "200 OK",
            b"0123456789",
            p.starts_with("/stalled"),
        )?,
        ("GET", "/cut-error-page.php") => broken_off(&mut stream, "404 Not Found", b"", false)?,
        ("GET", "/cut-ping.php") => broken_off(&mut stream, "200 OK", b"", false)?,
        _ => {
            stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
        }
    }

    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("run librespeed-cli")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn version_reports_program_name_and_license() {
    let out = run(&["--version"]);
    assert!(out.status.success());
    let stdout = stdout_of(&out);
    assert!(stdout.starts_with("librespeed-cli v"));
    assert!(stdout.contains("GNU Lesser General Public License v3.0"));

    // The upstream Go client carried a `librespeed.org  Copyright (C)` line
    // that named neither a holder nor a year, and dropped it. A copyright
    // notice with no holder claims nothing, so every line here must have one.
    for line in stdout.lines().filter(|l| l.contains("Copyright (C)")) {
        assert!(
            line.trim_end().len() > line.find("Copyright (C)").unwrap() + "Copyright (C)".len(),
            "copyright line names nobody: {line:?}"
        );
    }
}

#[test]
fn version_has_short_forms() {
    let long = run(&["--version"]);
    for short in ["-v", "-V"] {
        let out = run(&[short]);
        assert!(out.status.success(), "{short}");
        assert_eq!(stdout_of(&out), stdout_of(&long), "{short}");
        assert!(out.stderr.is_empty(), "{short}");
    }
}

#[test]
fn csv_header_matches_the_go_implementation() {
    let out = run(&["--csv-header"]);
    assert!(out.status.success());
    assert_eq!(
        stdout_of(&out).trim_end(),
        "Timestamp,Server Name,Address,Ping,Jitter,Download,Upload,Share,IP"
    );
}

/// Every way of running that prints something to stdout, without a transfer.
#[cfg(unix)]
fn printing_runs(list: &str) -> Vec<Vec<&str>> {
    let measure = [
        "--local-json",
        list,
        "--server",
        "1",
        "--no-icmp",
        "--no-download",
        "--no-upload",
    ];
    let mut runs = vec![
        vec!["--help"],
        vec!["--version"],
        vec!["--csv-header"],
        vec!["--local-json", list, "--list"],
    ];
    for mode in ["--json", "--json-stream", "--csv", "--simple"] {
        let mut args = measure.to_vec();
        args.push(mode);
        runs.push(args);
    }
    runs
}

// A run whose output could not be written, such as to a full disk, does not
// pass for a success. A file that may not grow refuses every write, and so
// does one that is open for reading only.
#[cfg(unix)]
#[test]
fn lost_output_fails_the_run() {
    use std::os::unix::process::CommandExt as _;

    let backend = MockBackend::start();
    let list = backend.server_list("lost-output");
    let file = list.with_extension("out");
    std::fs::write(&file, "").expect("create the output file");
    for args in printing_runs(list.to_str().unwrap()) {
        for read_only in [false, true] {
            let stdout = std::fs::File::options()
                .read(read_only)
                .write(!read_only)
                .open(&file)
                .expect("open the output file");
            let mut command = Command::new(BIN);
            command.args(&args).stdout(stdout);
            // SAFETY: the closure makes two calls that are safe between fork
            // and exec and touches no memory of the test's.
            unsafe {
                command.pre_exec(|| {
                    // The write then fails instead of ending the process.
                    libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                    let none = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    if libc::setrlimit(libc::RLIMIT_FSIZE, &none) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let out = command.output().expect("run librespeed-cli");

            let case = format!("{args:?}, read only: {read_only}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{case}: {stderr}");
            let reasons = stderr
                .matches("Terminated due to error: cannot write the output: ")
                .count();
            assert_eq!(reasons, 1, "{case}: {stderr}");
        }
    }
}

/// Lets a client that is about to start write its `fd` into a pipe that nobody
/// reads, with SIGPIPE blocked or not.
///
/// The pipe is made between fork and exec, so that no client that another test
/// starts at the same time inherits the reader and keeps it open.
#[cfg(unix)]
fn write_to_nobody(fd: libc::c_int, blocked: bool) -> std::io::Result<()> {
    // SAFETY: the calls are safe between fork and exec and get memory of this
    // function only.
    unsafe {
        let mut pipe = [0; 2];
        if libc::pipe(pipe.as_mut_ptr()) == -1 || libc::dup2(pipe[1], fd) == -1 {
            return Err(std::io::Error::last_os_error());
        }
        libc::close(pipe[0]);
        libc::close(pipe[1]);
        if blocked {
            let mut signals = std::mem::zeroed();
            libc::sigemptyset(&mut signals);
            libc::sigaddset(&mut signals, libc::SIGPIPE);
            libc::pthread_sigmask(libc::SIG_BLOCK, &signals, std::ptr::null_mut());
        }
    }
    Ok(())
}

// `librespeed-cli --list | head -1` ends the way it does for the Go client
// and other command line tools, without a message. So does a run whose stderr
// nobody reads, and one started with SIGPIPE blocked.
#[cfg(unix)]
#[test]
fn a_reader_that_went_away_ends_the_run_quietly() {
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};

    let backend = MockBackend::start();
    let list = backend.server_list("closed-pipe");
    let list = list.to_str().unwrap();
    let mut runs: Vec<_> = printing_runs(list)
        .into_iter()
        .map(|args| (args, libc::STDOUT_FILENO))
        .collect();
    // The last two are usage errors, one in Go's words and one in clap's.
    for args in [
        vec!["--local-json", list, "--list"],
        vec!["--bogus"],
        vec!["--json=foo"],
    ] {
        runs.push((args, libc::STDERR_FILENO));
    }
    for (args, fd) in runs {
        for blocked in [false, true] {
            let mut command = Command::new(BIN);
            command.args(&args);
            // SAFETY: see `write_to_nobody`.
            unsafe { command.pre_exec(move || write_to_nobody(fd, blocked)) };
            let out = command.output().expect("run librespeed-cli");

            let case = format!("{args:?}, descriptor {fd} closed, blocked: {blocked}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.status.signal(),
                Some(libc::SIGPIPE),
                "{case}: {} {stderr}",
                out.status
            );
            assert!(out.stdout.is_empty(), "{case}: {}", stdout_of(&out));
            assert!(!stderr.contains("Terminated"), "{case}: {stderr}");
        }
    }
}

#[test]
fn list_renders_id_name_url_and_sponsor() {
    let backend = MockBackend::start();
    let list = backend.server_list("list");

    let out = run(&["--local-json", list.to_str().unwrap(), "--list"]);
    assert!(out.status.success());
    assert_eq!(
        stdout_of(&out).trim_end(),
        format!(
            "1: Mock list ({})  [Sponsor: Mock Sponsor @ https://example.invalid]",
            backend.url()
        )
    );
}

#[test]
fn simple_output_reports_all_three_measurements() {
    let backend = MockBackend::start();
    let list = backend.server_list("simple");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--duration",
        "1",
        "--no-icmp",
        "--simple",
    ]);
    assert!(
        out.status.success(),
        "stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = stdout_of(&out);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "unexpected output: {stdout:?}");
    assert!(lines[0].starts_with("Ping:\t") && lines[0].contains("\tJitter:\t"));
    assert!(lines[1].starts_with("Download rate:\t") && lines[1].ends_with(" Mbps"));
    assert!(lines[2].starts_with("Upload rate:\t") && lines[2].ends_with(" Mbps"));

    // Quiet modes keep stderr free of the interactive UI.
    assert!(
        out.stderr.is_empty(),
        "stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn json_report_has_the_expected_shape() {
    let backend = MockBackend::start();
    let list = backend.server_list("json");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--duration",
        "1",
        "--no-icmp",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = stdout_of(&out);

    // serde_json does not terminate its output. A document that ends mid-line
    // puts the shell prompt on top of it and leaves line-oriented tools with an
    // unterminated last line, so the trailing newline is part of what this
    // command promises -- and exactly one of them, so the output stays a single
    // line that `read` and friends can consume.
    assert!(stdout.ends_with('\n'), "unterminated output: {stdout:?}");
    assert!(!stdout.ends_with("\n\n"), "extra blank line: {stdout:?}");
    assert!(
        !stdout.trim_end_matches('\n').contains('\n'),
        "report is not on one line: {stdout:?}"
    );

    let reports: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let report = &reports[0];

    assert_eq!(report["server"]["name"], "Mock json");
    assert_eq!(report["server"]["url"], backend.url());
    assert_eq!(report["client"]["ip"], "203.0.113.7");
    assert_eq!(report["client"]["org"], "AS64496 Example ISP");
    // `readme` is deliberately stripped from the report.
    assert!(report["client"].get("readme").is_none());

    for key in ["timestamp", "ping", "jitter", "upload", "download", "share"] {
        assert!(report.get(key).is_some(), "missing key {key}");
    }
    // The mock backend speaks HTTP/1.1 without TLS.
    assert_eq!(report["protocol"], "HTTP/1.1");
    assert!(report["bytes_received"].as_u64().unwrap() > 0);
    assert!(report["bytes_sent"].as_u64().unwrap() > 0);
    assert!(report["download"].as_f64().unwrap() > 0.0);
    assert!(report["upload"].as_f64().unwrap() > 0.0);
}

#[test]
fn csv_report_honours_a_custom_delimiter() {
    let backend = MockBackend::start();
    let list = backend.server_list("csv");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--duration",
        "1",
        "--no-icmp",
        "--csv",
        "--csv-delimiter",
        ";",
    ]);
    assert!(
        out.status.success(),
        "stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = stdout_of(&out);
    // Exactly one trailing newline. `--csv-header` ends with one as well, so
    // without this the two modes could not be concatenated into a file a CSV
    // reader will accept -- and the shell prompt would land on the row.
    assert!(stdout.ends_with('\n'), "unterminated row: {stdout:?}");
    assert!(!stdout.ends_with("\n\n"), "extra blank line: {stdout:?}");

    // The row splits into the nine documented columns.
    let fields: Vec<&str> = stdout.trim_end_matches('\n').split(';').collect();
    assert_eq!(fields.len(), 9, "unexpected row: {stdout:?}");
    assert_eq!(fields[1], "Mock csv");
    assert_eq!(fields[2], backend.url());
    assert_eq!(fields[8], "203.0.113.7");
}

// A header and a body written by consecutive runs have to make one valid file;
// that is the point of --csv-header existing separately.
#[test]
fn csv_header_and_rows_concatenate_into_a_valid_file() {
    let backend = MockBackend::start();
    let list = backend.server_list("csvcat");

    let header = run(&["--csv-header"]);
    let body = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--duration",
        "1",
        "--no-icmp",
        "--csv",
    ]);
    assert!(header.status.success() && body.status.success());

    let file = format!("{}{}", stdout_of(&header), stdout_of(&body));
    let lines: Vec<&str> = file.lines().collect();
    assert_eq!(lines.len(), 2, "not two lines: {file:?}");
    assert_eq!(lines[0].split(',').count(), lines[1].split(',').count());
    assert!(file.ends_with('\n'), "unterminated file: {file:?}");
}

#[test]
fn telemetry_produces_a_share_link() {
    let backend = MockBackend::start();
    let list = backend.server_list("telemetry");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--duration",
        "1",
        "--no-icmp",
        "--simple",
        "--telemetry-server",
        &backend.url(),
        "--telemetry-level",
        "full",
    ]);
    assert!(
        out.status.success(),
        "stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = stdout_of(&out);
    assert!(
        stdout.contains(&format!(
            "Share your result: {}/results/?id=4815162342",
            backend.url()
        )),
        "unexpected output: {stdout:?}"
    );
    assert_eq!(backend.telemetry_hits.load(Ordering::Relaxed), 1);
}

// The options on the command line win over the file of --telemetry-json, and a
// level neither of them may have ends the run before anything is measured.
#[test]
fn telemetry_options_override_the_file() {
    let backend = MockBackend::start();
    let list = backend.server_list("telemetry-options");
    let file = std::env::temp_dir().join(format!(
        "librespeed-cli-test-telemetry-{}.json",
        backend.addr.port()
    ));
    let measure = [
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--no-icmp",
        "--no-download",
        "--no-upload",
        // A result meant for the default server must not leave this machine.
        "--source",
        "127.0.0.1",
    ];

    for (level, option, sent, error) in [
        ("basic", None, 1, ""),
        ("", None, 1, ""),
        ("disabled", None, 0, ""),
        ("disabled", Some("basic"), 1, ""),
        ("basic", Some("disabled"), 0, ""),
        ("Basic", None, 0, "Unsupported telemetry level: Basic\n"),
        ("Basic", Some("basic"), 1, ""),
        (
            "basic",
            Some("all"),
            0,
            "Unsupported telemetry level: all\n",
        ),
    ] {
        let settings = format!(
            r#"{{"telemetryLevel":"{level}","server":"{}"}}"#,
            backend.url()
        );
        std::fs::write(&file, settings).expect("write telemetry settings");
        let mut args = measure.to_vec();
        args.extend(["--telemetry-json", file.to_str().unwrap()]);
        if let Some(option) = option {
            args.extend(["--telemetry-level", option]);
        }

        backend.telemetry_hits.store(0, Ordering::Relaxed);
        let out = run(&args);

        let case = format!("{level:?} in the file, option {option:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let hits = backend.telemetry_hits.load(Ordering::Relaxed);
        assert_eq!(hits, sent, "{case}: {stderr}");
        if error.is_empty() {
            assert!(out.status.success(), "{case}: {stderr}");
        } else {
            assert_eq!(out.status.code(), Some(1), "{case}: {stderr}");
            assert_eq!(stderr, error, "{case}");
        }
    }

    // A message alone turns nothing on.
    let mut args = measure.to_vec();
    args.extend(["--telemetry-extra", "hello", "--simple"]);
    let out = run(&args);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// The report's timestamp is on the clock `TZ` describes, and in UTC when it
/// is empty or describes nothing the C library can read, as in the Go
/// client. A POSIX rule is followed as in 1.2.1, where Go writes UTC. Each
/// case is a process of its own, so no two share a `TZ`.
#[cfg(unix)]
#[test]
fn the_report_timestamp_follows_tz() {
    let backend = MockBackend::start();
    let list = backend.server_list("tz");
    let mut cases = vec![
        ("", "Z"),
        ("UTC", "Z"),
        ("garbage", "Z"),
        ("XXX-5:45", "+05:45"),
        ("XXX3:30", "-03:30"),
    ];
    // A zone name needs the system's time zone database.
    if std::path::Path::new("/usr/share/zoneinfo/Asia/Kathmandu").exists() {
        cases.push(("Asia/Kathmandu", "+05:45"));
    }
    for (tz, suffix) in cases {
        let out = Command::new(BIN)
            .args([
                "--local-json",
                list.to_str().unwrap(),
                "--server",
                "1",
                "--no-icmp",
                "--no-download",
                "--no-upload",
                "--json",
            ])
            .env("TZ", tz)
            .output()
            .expect("run librespeed-cli");
        assert!(
            out.status.success(),
            "TZ={tz}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let reports: serde_json::Value =
            serde_json::from_str(&stdout_of(&out)).expect("valid JSON");
        let stamp = reports[0]["timestamp"].as_str().expect("a timestamp");
        assert!(stamp.ends_with(suffix), "TZ={tz}: {stamp}");
    }
}

#[test]
fn no_download_and_no_upload_skip_their_tests() {
    let backend = MockBackend::start();
    let list = backend.server_list("skip");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--duration",
        "1",
        "--no-icmp",
        "--json",
        "--no-download",
        "--no-upload",
    ]);
    assert!(
        out.status.success(),
        "stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let reports: serde_json::Value = serde_json::from_str(&stdout_of(&out)).expect("valid JSON");
    assert_eq!(reports[0]["download"], 0.0);
    assert_eq!(reports[0]["upload"], 0.0);
    assert_eq!(reports[0]["bytes_received"], 0);
    assert_eq!(reports[0]["bytes_sent"], 0);
}

// The stream is NDJSON on stdout: phase and progress events while the test
// runs, and one final event carrying the same reports --json prints. One
// parser handles the whole stream, which is the point of the format.
#[test]
fn json_stream_emits_phases_progress_and_one_result() {
    let backend = MockBackend::start();
    let list = backend.server_list("stream");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--duration",
        "2",
        "--no-icmp",
        "--json-stream",
    ]);
    assert!(
        out.status.success(),
        "stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = stdout_of(&out);
    let events: Vec<serde_json::Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("every line is valid JSON"))
        .collect();

    let names: Vec<&str> = events
        .iter()
        .map(|e| e["event"].as_str().expect("event field"))
        .collect();

    let phases: Vec<&str> = events
        .iter()
        .filter(|e| e["event"] == "phase")
        .map(|e| e["phase"].as_str().unwrap())
        .collect();
    assert_eq!(phases, ["ping", "download", "upload"], "phase order");

    let progress: Vec<&serde_json::Value> =
        events.iter().filter(|e| e["event"] == "progress").collect();
    assert!(!progress.is_empty(), "no progress events in: {stdout}");
    for p in &progress {
        assert!(p["mbps"].as_f64().is_some(), "mbps missing: {p}");
        assert!(p["seconds"].as_f64().unwrap() > 0.0);
        let pct = p["progress"].as_f64().expect("progress missing");
        assert!((0.0..=100.0).contains(&pct), "progress out of range: {pct}");
        assert!(matches!(
            p["phase"].as_str().unwrap(),
            "download" | "upload"
        ));
    }

    assert_eq!(
        names.iter().filter(|n| **n == "result").count(),
        1,
        "exactly one result event"
    );
    assert_eq!(names.last(), Some(&"result"), "result is the last event");

    let report = &events.last().unwrap()["reports"][0];
    assert_eq!(report["server"]["name"], "Mock stream");
    assert!(report["download"].as_f64().unwrap() > 0.0);
}

#[test]
fn json_stream_conflicts_with_json_and_csv() {
    for other in ["--json", "--csv"] {
        let out = run(&["--json-stream", other]);
        assert!(
            !out.status.success(),
            "--json-stream with {other} must be rejected"
        );
    }
}

#[test]
fn unknown_server_id_fails_cleanly() {
    let backend = MockBackend::start();
    let list = backend.server_list("unknown");

    let out = run(&["--local-json", list.to_str().unwrap(), "--server", "999"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("specified server(s) not found"));
}

#[test]
fn out_of_range_numeric_options_are_rejected() {
    // Before the bounds existed a negative value wrapped into a huge unsigned
    // one, so --upload-size=-1 aborted the process with a capacity overflow and
    // --duration=-1 ran effectively forever. The Go client takes both, and
    // panics on the first. They are refused, in Go's words for a bad number.
    for (option, value) in [
        ("duration", "-1"),
        ("chunks", "-1"),
        ("upload-size", "-1"),
        ("timeout", "-1"),
        ("duration", "9223372037"),
    ] {
        let out = run(&[&format!("--{option}"), value, "--list"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "--{option} {value} was accepted"
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("Terminated due to error: invalid value \"{value}\" for flag -{option}: value out of range\n")
        );
    }
}

// Zero is not a number the Go client refuses, apart from --concurrent and
// --upload-size, which it refuses in words of its own.
#[test]
fn concurrent_zero_is_refused_with_the_go_clients_message() {
    let out = run(&["--concurrent", "0", "--list"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Concurrent requests cannot be lower than 1: 0 is given\nTerminated due to error: invalid concurrent requests setting\n"
    );
    assert!(stdout_of(&out).is_empty());
}

// The bounds are checked before any server is asked, so the backend never
// sees a request.
#[test]
fn an_upload_size_out_of_range_is_refused_with_the_go_clients_message() {
    let backend = MockBackend::start();
    let list = backend.server_list("size");
    for (size, line) in [
        ("0", "Upload size cannot be lower than 1 KiB: 0 is given"),
        (
            "2097152",
            "Upload size cannot be more than 2097151 KiB: 2097152 is given",
        ),
    ] {
        let out = run(&[
            "--upload-size",
            size,
            "--local-json",
            list.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(1), "--upload-size {size}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("{line}\nTerminated due to error: invalid upload size setting\n")
        );
        assert!(stdout_of(&out).is_empty());
    }
}

// The size is checked only where a payload is allocated from it.
#[test]
fn an_upload_size_that_is_not_used_is_not_checked() {
    let backend = MockBackend::start();
    let list = backend.server_list("unused");
    for unused in ["--no-upload", "--no-pre-allocate"] {
        for size in ["0", "2097152"] {
            let argv = [
                "--server",
                "1",
                "--no-icmp",
                "--duration",
                "0",
                unused,
                "--upload-size",
                size,
                "--local-json",
                list.to_str().unwrap(),
            ];
            let out = run(&argv);
            assert_eq!(
                out.status.code(),
                Some(0),
                "{argv:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // Listing the servers uploads nothing either.
    for size in ["0", "2097152"] {
        let argv = [
            "--upload-size",
            size,
            "--local-json",
            list.to_str().unwrap(),
            "--list",
        ];
        let out = run(&argv);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// --duration 0 and --chunks 0 run, as they do in the Go client: each phase
// runs only its ramp-up, and the report says what that moved.
#[test]
fn zero_duration_and_chunks_still_produce_a_report() {
    let backend = MockBackend::start();
    let list = backend.server_list("zero");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--no-icmp",
        "--duration",
        "0",
        "--chunks",
        "0",
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reports: serde_json::Value = serde_json::from_str(&stdout_of(&out)).expect("valid JSON");
    assert!(reports[0]["ping"].as_f64().is_some(), "{reports}");
}

#[test]
fn command_lines_the_go_client_accepts_are_not_rejected() {
    // The upper bounds were this port's own invention: a high --concurrent is
    // how a high bandwidth-delay link gets filled, and --timeout 0 means no
    // timeout, which is what a slow link needs.
    //
    // --list, not --help: clap answers --help before it checks for conflicts.
    let backend = MockBackend::start();
    let list = backend.server_list("accepted");
    for args in [
        vec!["--concurrent=100"],
        vec!["--timeout=0"],
        vec!["--upload-size=70000"],
        vec!["--duration=4000"],
        vec!["--chunks=200000"],
    ] {
        let mut argv = args.clone();
        argv.extend(["--local-json", list.to_str().unwrap(), "--list"]);
        let out = run(&argv);
        assert_eq!(out.status.code(), Some(0), "{args:?} was rejected");
    }
}

#[test]
fn contradicting_options_are_refused_with_the_go_clients_message() {
    let backend = MockBackend::start();
    let list = backend.server_list("contradicting");
    for (args, first, second) in [
        (vec!["--ipv4", "--ipv6"], "ipv4", "ipv6"),
        (vec!["-6", "-4"], "ipv4", "ipv6"),
        (vec!["--secure", "--insecure"], "secure", "insecure"),
        (vec!["--simple", "--json"], "simple", "json"),
        (vec!["--csv", "--simple"], "simple", "csv"),
        (vec!["--simple", "--json-stream"], "simple", "json-stream"),
    ] {
        let mut argv = args.clone();
        argv.extend(["--local-json", list.to_str().unwrap(), "--list"]);
        let out = run(&argv);
        assert_eq!(out.status.code(), Some(1), "{args:?} was accepted");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("Terminated due to error: incompatible options '{first}' and '{second}'\n")
        );
        assert!(stdout_of(&out).is_empty(), "{args:?}");
    }
}

#[test]
fn mutually_exclusive_options_are_rejected() {
    for args in [
        vec!["--json", "--json-stream"],
        vec!["--server", "1", "--exclude", "2"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?} was accepted");
        assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
    }
}

// Hostile text from a backend reaches no output at all: not the terminal, not
// the CSV file, and not the JSON report -- which is where the Go client passes
// it through.
#[test]
fn hostile_backend_text_is_stripped_from_every_output() {
    let backend = MockBackend::start();
    let list = backend.hostile_server_list("evil");
    let path = list.to_str().unwrap();

    for mode in [
        vec!["--json"],
        vec!["--csv"],
        vec!["--simple"],
        vec!["--list"],
        vec![],
    ] {
        let mut argv = vec![
            "--local-json",
            path,
            "--server",
            "1",
            "--no-icmp",
            "--duration",
            "1",
            "--no-download",
            "--no-upload",
        ];
        argv.extend(mode.iter().copied());
        let out = run(&argv);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{mode:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let both = format!(
            "{}{}",
            stdout_of(&out),
            String::from_utf8_lossy(&out.stderr)
        );
        for bad in [
            '\u{1b}',
            '\u{7}',
            '\u{9b}',
            '\u{7f}',
            '\u{202e}',
            '\u{202c}',
            '\u{200b}',
            '\u{61c}',
            '\u{ad}',
            '\u{180e}',
            '\u{e0041}',
            '\u{2028}',
        ] {
            assert!(
                !both.contains(bad),
                "{:#x} survived in {mode:?} output: {both:?}",
                bad as u32
            );
        }
    }

    // The fields are still reported, cleaned, and what Go escapes is escaped.
    let out = run(&[
        "--local-json",
        path,
        "--server",
        "1",
        "--no-icmp",
        "--duration",
        "1",
        "--no-download",
        "--no-upload",
        "--json",
    ]);
    let raw = stdout_of(&out);
    assert!(
        raw.contains(r#""name":"Evil[31mRed1m TXEN tag  \u0026 \u003cb\u003e""#),
        "{raw}"
    );
    assert!(raw.contains(r#""ip":"203.0.113.9[2J""#), "{raw}");
    assert!(
        raw.contains(r#""org":"=EvilISP \u0026 \u003cb\u003e""#),
        "{raw}"
    );
    assert!(raw.contains(r#""hostname":"h31m.example""#), "{raw}");
    assert!(raw.contains(r#""timezone":"UTC""#), "{raw}");

    // The CSV row carries the same cleaned text, including the IP column.
    let out = run(&[
        "--local-json",
        path,
        "--server",
        "1",
        "--no-icmp",
        "--duration",
        "1",
        "--no-download",
        "--no-upload",
        "--csv",
    ]);
    let row = stdout_of(&out);
    assert!(row.contains(",Evil[31mRed1m TXEN tag  & <b>,"), "{row}");
    assert!(row.ends_with(",203.0.113.9[2J\n"), "{row}");
}

// A usage error is reported once, on stderr, and exits 1. Nothing goes to
// stdout, where a script reads the results.
#[test]
fn common_usage_errors_are_reported_the_way_the_go_client_reports_them() {
    for (args, message) in [
        (
            vec!["--bogus-flag"],
            "flag provided but not defined: -bogus-flag",
        ),
        (
            vec!["--concurrent", "abc"],
            "invalid value \"abc\" for flag -concurrent: parse error",
        ),
        (vec!["--duration"], "flag needs an argument: -duration"),
        (vec!["--list", "foo"], "unexpected argument: foo"),
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert_eq!(stdout_of(&out), "", "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("Terminated due to error: {message}\n")
        );
    }
}

#[test]
fn an_unknown_server_id_names_every_id_asked_for() {
    let backend = MockBackend::start();
    let list = backend.server_list("missing");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "99",
        "--server",
        "98",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "\nError when fetching server list: specified server(s) not found: [99 98]\n"
        ),
        "{stderr}"
    );
    assert!(
        stderr.ends_with("\nTerminated due to error: specified server(s) not found: [99 98]\n"),
        "{stderr}"
    );
}

// A file that cannot be read is named the way Go's os package names it, inside
// the frame the Go client puts around each of these options.
#[test]
fn unreadable_files_are_reported_the_way_the_go_client_reports_them() {
    let missing = std::env::temp_dir().join("librespeed-cli-test-does-not-exist.json");
    let missing = missing.to_str().unwrap();

    let out = run(&["--local-json", missing, "--list"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "\nError when fetching server list: open {missing}: "
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("\nTerminated due to error: open {missing}: ")),
        "{stderr}"
    );

    let out = run(&["--telemetry-json", missing, "--list"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with(&format!("Cannot read {missing}: open {missing}: ")),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("\nTerminated due to error: open {missing}: ")),
        "{stderr}"
    );

    // An unreadable CA bundle ends the run like any other error.
    let out = run(&["--ca-cert", missing, "--list"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with(&format!("Terminated due to error: open {missing}: ")),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    #[cfg(unix)]
    assert!(
        stderr.ends_with(": no such file or directory\n"),
        "{stderr}"
    );
}

// A bundle without a certificate would fail every HTTPS request, so it ends
// the run, unless verification is off and the bundle is not used. Both TLS
// backends behave alike, and the same as the Go client.
#[test]
fn a_ca_bundle_without_a_certificate_is_refused_unless_verification_is_off() {
    let backend = MockBackend::start();
    let list = backend.server_list("no-certificate");
    let path = list.to_str().unwrap();

    let out = run(&["--ca-cert", path, "--local-json", path, "--list"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.ends_with(&format!(
            "Terminated due to error: no usable PEM certificate found in {path}\n"
        )),
        "{stderr}"
    );
    assert!(stdout_of(&out).is_empty());

    let out = run(&[
        "--ca-cert",
        path,
        "--skip-cert-verify",
        "--local-json",
        path,
        "--list",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!(
            "--skip-cert-verify overrides --ca-cert: {path} is not used\n"
        )),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// The system trust store is loaded after the options are checked, so where it
// is empty a bad option is still reported as such, as in the Go client. The
// rustls build reads the store through rustls-native-certs, which takes only
// SSL_CERT_FILE and SSL_CERT_DIR when either is set.
#[cfg(feature = "rustls-tls")]
#[test]
fn a_bad_option_is_reported_before_an_empty_system_trust_store() {
    let list = write_server_list("empty-trust-store", &[(1, "A", dead_url(), "empty.php")]);
    let list = list.to_str().unwrap();
    let empty = std::env::temp_dir().join(format!(
        "librespeed-cli-test-empty-roots-{}.pem",
        std::process::id()
    ));
    std::fs::write(&empty, "").unwrap();
    let run_without_roots = |args: &[&str]| {
        Command::new(BIN)
            .env("SSL_CERT_FILE", &empty)
            .env_remove("SSL_CERT_DIR")
            .args(args)
            .output()
            .expect("run librespeed-cli")
    };

    let bad_option = run_without_roots(&["--http-version", "1.0", "--local-json", list, "--list"]);
    let no_option = run_without_roots(&["--local-json", list, "--list"]);
    let _ = std::fs::remove_file(&empty);
    let _ = std::fs::remove_file(list);

    let stderr = String::from_utf8_lossy(&bad_option.stderr);
    assert_eq!(bad_option.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(r#"unsupported HTTP version "1.0""#),
        "{stderr}"
    );

    // The store is empty there indeed. Without one a rustls build stops
    // before its first request, even one over plain HTTP, where Go needs the
    // store only for a TLS handshake.
    let stderr = String::from_utf8_lossy(&no_option.stderr);
    assert_eq!(no_option.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("could not load any certificate from the system trust store"),
        "{stderr}"
    );
}

// clap's layout, the Go client's wording for every option but --http-version.
#[test]
fn help_carries_the_go_clients_option_texts() {
    let out = run(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let flat: String = stdout_of(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    for text in [
        "-h, --help show help",
        "Force HTTPS for every test server, whichever scheme the server list gives. Does not affect how the server list itself is fetched",
        "Force HTTP for every test server, whichever scheme the server list gives. Does not affect how the server list itself is fetched; use --server-json with an http:// URL for that",
        "emit newline-delimited JSON events on stdout while the test runs",
        "or read from stdin with \"--local-json -\".",
        "network INTERFACE to bind to",
        "With --bytes, use 1024 bytes as 1 kilobyte instead of 1000",
        "firewall mark to set on socket.",
        "Single character delimiter (CSV_DELIMITER) to use in CSV output.",
        "HTTP TIMEOUT in seconds.",
        "--telemetry-path and --telemetry-share override it. Implies --share",
        "along with the telemetry results. Does not imply --share",
    ] {
        assert!(flat.contains(text), "missing from --help: {text}\n{flat}");
    }
    // --http-version took its place.
    assert!(!flat.contains("--http2"), "{flat}");

    // Go's text for --http-version names HTTP/3 and proxies, so this one says
    // what the build can do instead, and leaves the proxy out.
    #[cfg(feature = "http3")]
    let http_version = "HTTP VERSION for test servers: 1.1, 2, 3, or auto to switch to HTTP/3 when advertised and fall back if it fails. HTTP/3 needs https (see --secure)";
    #[cfg(all(feature = "http2", not(feature = "http3")))]
    let http_version = "HTTP VERSION for test servers: 1.1, 2, or auto to use HTTP/2 where TLS negotiates it. This build has no HTTP/3";
    #[cfg(not(feature = "http2"))]
    let http_version = "HTTP VERSION for test servers: 1.1, or auto, which stays on HTTP/1.1 because this build has no HTTP/2 or HTTP/3";
    assert!(flat.contains(http_version), "{flat}");
    assert!(!flat.contains("PROXY"), "{flat}");
    #[cfg(not(feature = "http3"))]
    assert!(!flat.contains("when advertised"), "{flat}");
}

/// Runs with `--http-version` set to `value` and returns the error line.
fn http_version_error(value: &str) -> String {
    let out = run(&["--http-version", value, "--list"]);
    assert_eq!(out.status.code(), Some(1));
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// The Go client's error, before the server list is fetched.
#[test]
fn an_unknown_http_version_is_refused() {
    let stderr = http_version_error("1.0");
    assert!(
        stderr.contains(r#"unsupported HTTP version "1.0", use one of auto, 1.1, 2, 3"#),
        "{stderr}"
    );
}

// A build without the `http2` feature has no h2 to offer, so it says so
// instead of quietly running the test over HTTP/1.1.
#[cfg(not(feature = "http2"))]
#[test]
fn http_version_2_is_refused_where_http2_is_not_built_in() {
    let stderr = http_version_error("2");
    assert!(
        stderr.contains("this build has no HTTP/2 support, so --http-version 2 cannot be used"),
        "{stderr}"
    );
}

#[cfg(not(feature = "http3"))]
#[test]
fn http_version_3_is_refused_without_http3_support() {
    let stderr = http_version_error("3");
    assert!(
        stderr.contains("this build has no HTTP/3 support, so --http-version 3 cannot be used"),
        "{stderr}"
    );
}

// The debug log carries the Go client's lines and no others, and names the
// address the server list gave rather than a re-serialised URL.
#[test]
fn debug_output_matches_the_go_clients_lines() {
    let backend = MockBackend::start();
    let list = backend.server_list("debug");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--no-icmp",
        "--duration",
        "0",
        "--json",
        "--debug",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        stderr.contains(&format!("Testing against Mock debug ({})\n", backend.url())),
        "{stderr}"
    );
    for absent in ["Loaded ", "server(s) responded", "Fastest:", "Probing "] {
        assert!(
            !stderr.contains(absent),
            "{absent:?} is not a Go line: {stderr}"
        );
    }
}

// Picking the fastest server logs nothing of its own in the Go client: only
// the probe of each server, then the test itself.
#[test]
fn server_selection_logs_only_the_go_clients_lines() {
    let backend = MockBackend::start();
    let list = backend.server_list("select");

    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--no-icmp",
        "--duration",
        "0",
        "--no-download",
        "--no-upload",
        "--json",
        "--debug",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let expected = format!(
        "Connection is not encrypted\nSkipping ICMP for server Mock select, will use HTTP ping\nPinging {} over HTTP/1.1 (IPv4)\nTesting against Mock select ({})\n",
        backend.addr,
        backend.url()
    );
    assert!(stderr.starts_with(&expected), "{stderr}");
}

// A list that arrives but does not parse sends the Go client to the discovery
// endpoint, just as a request that fails outright does.
#[test]
fn an_unparseable_remote_list_is_retried_at_the_discovery_endpoint() {
    let backend = MockBackend::start();
    let out = run(&[
        "--server-json",
        &format!("{}/garbage.php", backend.url()),
        "--list",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Retry with /.well-known/librespeed\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains("\nError when fetching server list: "),
        "{stderr}"
    );
}

// The Go client reads such a list, from a file and from a server alike.
#[test]
fn a_server_list_with_a_null_and_a_wrong_byte_is_read() {
    let backend = MockBackend::start();
    let path = std::env::temp_dir().join(format!(
        "librespeed-cli-test-odd-{}.json",
        backend.addr.port()
    ));
    std::fs::write(&path, ODD_LIST).expect("write server list");

    let url = format!("{}/servers-odd.json", backend.url());
    for list in [
        ["--local-json", path.to_str().unwrap()],
        ["--server-json", &url],
    ] {
        let out = run(&[list[0], list[1], "--list"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{list:?}: {stderr}");
        assert_eq!(
            stdout_of(&out),
            "2: Telef\u{fffd}nica (http://192.0.2.1/) \n",
            "{list:?}"
        );
    }
}

// The error used to end after `client error (Connect)`.
#[test]
fn a_telemetry_error_names_its_cause() {
    let backend = MockBackend::start();
    let list = backend.server_list("telemetry-down");
    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--no-icmp",
        "--no-download",
        "--no-upload",
        "--share",
        "--telemetry-server",
        &dead_url(),
    ]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    // What follows are the words of the operating system.
    let cause = "\nError when sending telemetry data: client error (Connect): ";
    assert!(stderr.contains(cause), "{stderr}");
}

// A step that fails mid-run is reported as the Go client reports it: the step
// and its cause, then the cause alone as the reason the run ended.
#[test]
fn a_failed_step_is_reported_with_its_cause() {
    // The answer of the IP lookup breaks off.
    let backend = MockBackend::start();
    let path = backend.server_list("cut-getip");
    let list = std::fs::read_to_string(&path).expect("read server list");
    std::fs::write(&path, list.replace("getIP.php", "cut-ping.php")).expect("write server list");

    let out = run(&["--local-json", path.to_str().unwrap(), "--server", "1"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stderr.lines().collect();
    let cause = lines
        .iter()
        .find_map(|l| l.strip_prefix("Failed to get IP info: "))
        .unwrap_or_else(|| panic!("no step line in {stderr}"));
    assert_eq!(
        lines.last().copied(),
        Some(format!("Terminated due to error: {cause}").as_str()),
        "{stderr}"
    );
}

/// A URL whose port nothing listens on, below the ephemeral range as with the
/// parity fixture's dead port, so no other test's socket can be given it.
fn dead_url() -> String {
    let first = 20000 + (std::process::id() % 5000) as u16;
    let port = (first..30000)
        .find(|port| TcpListener::bind(("127.0.0.1", *port)).is_ok())
        .expect("a free port");
    format!("http://127.0.0.1:{port}/")
}

/// An address that is no URL.
const WRONG_ADDRESS: &str = "http://[not-an-address";

/// Writes a server list and returns its path; each entry is `(id, name,
/// server URL, ping URL)`.
fn write_server_list(name: &str, servers: &[(i64, &str, String, &str)]) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "librespeed-cli-test-{name}-{}.json",
        std::process::id()
    ));
    let entries: Vec<String> = servers
        .iter()
        .map(|(id, name, url, ping)| {
            format!(
                r#"{{"name":"{name}","server":"{url}","id":{id},"dlURL":"garbage.php","ulURL":"empty.php","pingURL":"{ping}","getIpURL":"getIP.php","sponsorName":"","sponsorURL":""}}"#
            )
        })
        .collect();
    std::fs::write(&path, format!("[{}]", entries.join(","))).expect("write server list");
    path
}

/// The error the run terminated with, from the line main prints for it; panics
/// when stderr has no such line.
fn failure(out: &Output) -> String {
    const PREFIX: &str = "Terminated due to error: ";
    let stderr = String::from_utf8_lossy(&out.stderr);
    stderr
        .lines()
        .find_map(|line| line.strip_prefix(PREFIX))
        .unwrap_or_else(|| panic!("stderr has no {PREFIX:?} line:\n{stderr}"))
        .to_string()
}

// An unreachable server fails the run in every mode: exit 1, the server and the
// cause on stderr, no report on stdout, as with the Go client.
#[test]
fn a_server_that_is_down_fails_the_run_in_every_mode() {
    const DOWN: &str = "Selected server Dead (127.0.0.1) is not responding: ";
    let list = write_server_list("down", &[(1, "Dead", dead_url(), "empty.php")]);
    for mode in [
        &[][..],
        &["--json"],
        &["--json-stream"],
        &["--csv"],
        &["--simple"],
    ] {
        let mut args = vec!["--local-json", list.to_str().unwrap(), "--server", "1"];
        args.extend_from_slice(&["--duration", "1", "--no-icmp"]);
        args.extend_from_slice(mode);
        let out = run(&args);

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{mode:?}: {stderr}");
        assert_eq!(stdout_of(&out), "", "{mode:?}: no report");
        let msg = failure(&out);
        // The cause is worded by hyper and the OS. Only its presence counts.
        let cause = msg
            .strip_prefix(DOWN)
            .unwrap_or_else(|| panic!("{mode:?}: {msg}"));
        assert!(!cause.is_empty(), "{mode:?}: the cause is named: {msg}");
        if mode.is_empty() {
            assert!(
                stderr.contains(
                    "\nSelected server Dead (127.0.0.1) is not responding at the moment, try again later\n"
                ),
                "{stderr}"
            );
        }
    }
}

// A server whose address is wrong counts as one that is down, and the error
// has the address in it.
#[test]
fn a_server_with_a_wrong_address_fails_the_run_like_one_that_is_down() {
    let list = write_server_list(
        "wrong-address",
        &[(1, "Wrong", WRONG_ADDRESS.into(), "empty.php")],
    );
    let out = run(&["--local-json", list.to_str().unwrap(), "--server", "1"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout_of(&out), "");
    let msg = failure(&out);
    let start = format!(
        "Selected server Wrong () is not responding: invalid server URL: {WRONG_ADDRESS}: "
    );
    assert!(msg.starts_with(&start), "{msg}");
}

/// Writes a server list whose entries name their own transfer URLs, `(id,
/// name, server URL, download URL, upload URL)`, and returns its path.
fn write_transfer_list(name: &str, servers: &[(i64, &str, String, &str, &str)]) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "librespeed-cli-test-{name}-{}.json",
        std::process::id()
    ));
    let entries: Vec<String> = servers
        .iter()
        .map(|(id, name, url, dl, ul)| {
            format!(
                r#"{{"name":"{name}","server":"{url}","id":{id},"dlURL":"{dl}","ulURL":"{ul}","pingURL":"empty.php","getIpURL":"getIP.php","sponsorName":"","sponsorURL":""}}"#
            )
        })
        .collect();
    std::fs::write(&path, format!("[{}]", entries.join(","))).expect("write server list");
    path
}

// A server whose download or upload is refused gives no result. With one
// server the run ends with that alone, as in the Go client, with no "Failed to
// get" line before it.
#[test]
fn a_refused_transfer_fails_the_run_with_its_status() {
    let backend = MockBackend::start();
    for (dl, ul, phase, skip) in [
        ("error-page.php", "empty.php", "download", "--no-upload"),
        ("garbage.php", "error-page.php", "upload", "--no-download"),
    ] {
        let list = write_transfer_list("refused", &[(1, "Refusing", backend.url(), dl, ul)]);
        let out = run(&[
            "--local-json",
            list.to_str().unwrap(),
            "--server",
            "1",
            "--no-icmp",
            "--duration",
            "1",
            skip,
            "--json",
        ]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{phase}: {stderr}");
        assert_eq!(stdout_of(&out), "", "{phase}: no report");
        assert_eq!(
            failure(&out),
            format!(
                "Selected server Refusing (127.0.0.1) gave no result: the {phase} request returned HTTP 404 Not Found"
            )
        );
        assert!(!stderr.contains("Failed to get"), "{phase}: {stderr}");
    }
}

// With several servers, one whose transfer is refused is named and the run
// goes on to the next. When none gives a result, each is named with its
// cause.
#[test]
fn a_refused_transfer_moves_the_run_on_to_the_next_server() {
    let backend = MockBackend::start();
    let list = write_transfer_list(
        "refused-next",
        &[
            (1, "Refusing", backend.url(), "error-page.php", "empty.php"),
            (2, "Good", backend.url(), "garbage.php", "empty.php"),
            (3, "Dead", dead_url(), "garbage.php", "empty.php"),
        ],
    );
    let base = [
        "--local-json",
        list.to_str().unwrap(),
        "--no-icmp",
        "--duration",
        "1",
        "--json",
    ];

    let mut args = base.to_vec();
    args.extend(["--server", "1", "--server", "2"]);
    let out = run(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains(
            "Failed to get download speed: the download request returned HTTP 404 Not Found\n"
        ),
        "{stderr}"
    );
    let reports: serde_json::Value = serde_json::from_str(&stdout_of(&out)).expect("a JSON report");
    let names: Vec<&str> = reports
        .as_array()
        .expect("an array of reports")
        .iter()
        .map(|r| r["server"]["name"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(
        names,
        ["Good"],
        "only the server that gave a result is reported"
    );

    let mut args = base.to_vec();
    args.extend(["--server", "1", "--server", "3"]);
    let out = run(&args);
    assert_eq!(out.status.code(), Some(1));
    let msg = failure(&out);
    assert!(
        msg.starts_with(
            "None of the 2 selected servers gave a result: Refusing (127.0.0.1): the download request returned HTTP 404 Not Found; Dead (127.0.0.1): "
        ),
        "{msg}"
    );
}

/// Serves every request on its own thread with `answer`, which gets the
/// method, the path and the Host header and returns the whole response.
/// Requests are expected without a body.
fn tiny_server<F>(answer: F) -> SocketAddr
where
    F: Fn(&str, &str, &str) -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tiny server");
    let addr = listener.local_addr().expect("tiny server address");
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let answer = answer.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone()?);
                let mut line = String::new();
                reader.read_line(&mut line)?;
                let mut host = String::new();
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header)? == 0 || header.trim_end().is_empty() {
                        break;
                    }
                    if let Some(v) = header.to_ascii_lowercase().strip_prefix("host:") {
                        host = v.trim().to_string();
                    }
                }
                let mut parts = line.split_whitespace();
                let (method, path) = (
                    parts.next().unwrap_or_default(),
                    parts.next().unwrap_or_default(),
                );
                stream.write_all(answer(method, path, &host).as_bytes())?;
                stream.flush()
            });
        }
    });
    addr
}

// A server whose probe is redirected gets its upload where the upload URL
// redirects, but only on the same server. A redirect to another one ends the
// upload test, and not a request of any kind goes there.
#[test]
fn a_redirected_upload_stays_with_its_server() {
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let elsewhere = Arc::new(AtomicUsize::new(0));
    let seen = elsewhere.clone();
    let other = tiny_server(move |_, _, _| {
        seen.fetch_add(1, Ordering::SeqCst);
        OK.to_string()
    });

    // A response without a body, with the given status and headers.
    fn head(status: &str, headers: &str) -> String {
        format!("HTTP/1.1 {status}\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n")
    }
    let posts = Arc::new(AtomicUsize::new(0));
    let counted = posts.clone();
    let front = tiny_server(move |method, path, _| match (method, path) {
        ("POST", _) => {
            counted.fetch_add(1, Ordering::SeqCst);
            let to = format!("Location: http://{other}{path}\r\n");
            head("307 Temporary Redirect", &to)
        }
        (_, "/empty.php") => head("301 Moved Permanently", "Location: /moved.php\r\n"),
        (_, "/getIP.php") => {
            let json = r#"{"processedString":"127.0.0.1 - localhost","rawIspInfo":""}"#;
            let length = json.len();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{json}"
            )
        }
        _ => OK.to_string(),
    });

    let list = write_transfer_list(
        "redirected-upload",
        &[(
            1,
            "Front",
            format!("http://{front}/"),
            "garbage.php",
            "empty.php",
        )],
    );
    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--no-icmp",
        "--no-download",
        "--duration",
        "1",
        "--upload-size",
        "16",
        "--json",
    ]);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(stdout_of(&out), "", "no report");
    let msg = failure(&out);
    assert!(
        msg.ends_with("the upload URL redirects to another server"),
        "{msg}"
    );
    assert_eq!(
        elsewhere.load(Ordering::SeqCst),
        0,
        "a request went to the other server"
    );
    assert_eq!(
        posts.load(Ordering::SeqCst),
        1,
        "one empty POST asked where the upload URL is"
    );
}

/// A whole response to one request.
fn response(status: &str, body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}")
}

/// Runs the client, without a transfer, against a server that answers the IP
/// lookup with `answer`.
fn run_with_ip_answer(answer: &str, args: &[&str]) -> Output {
    let answer = answer.to_string();
    let server = tiny_server(move |_, path, _| {
        if path.starts_with("/getIP.php") {
            answer.clone()
        } else {
            response("200 OK", "")
        }
    });
    let list = write_server_list(
        &format!("ip-answer-{}", server.port()),
        &[(1, "Up", format!("http://{server}/"), "empty.php")],
    );
    let mut all = vec!["--local-json", list.to_str().unwrap(), "--server", "1"];
    all.extend(["--no-icmp", "--no-download", "--no-upload"]);
    all.extend_from_slice(args);
    let out = run(&all);
    let _ = std::fs::remove_file(&list);
    out
}

/// The address and the organisation of the client in a report of one server.
fn client_of(out: &Output) -> (String, String) {
    let reports: serde_json::Value = serde_json::from_str(&stdout_of(out)).expect("valid JSON");
    let field = |key| reports[0]["client"][key].as_str().unwrap_or("").to_string();
    (field("ip"), field("org"))
}

// An error page of the IP lookup is not taken for the client's address,
// whatever its status, and the run goes on without one.
#[test]
fn an_error_page_is_not_the_address_of_the_client() {
    const ERROR_PAGE: &str =
        r#"{"processedString":"192.0.2.1","rawIspInfo":{"ip":"192.0.2.1","org":"Error page"}}"#;
    const REFUSED: &str = "the IP info request returned HTTP 503 Service Unavailable";
    const NO_ADDRESS: &str = "the IP info request did not return an address";
    // The page breaks off, and the status still says what happened.
    let cut = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 64\r\n\r\n<html>";

    for (answer, reason) in [
        (response("503 Service Unavailable", ERROR_PAGE), REFUSED),
        (cut.to_string(), REFUSED),
        (response("200 OK", "<html>503</html>"), NO_ADDRESS),
        (
            response("200 OK", "<b>Warning</b>: Undefined index\n192.0.2.1"),
            NO_ADDRESS,
        ),
        (response("200 OK", r#"{"error":"down"}"#), NO_ADDRESS),
        (
            response("200 OK", r#"[null,{"ip":"192.0.2.1"}]"#),
            NO_ADDRESS,
        ),
        (response("200 OK", ""), NO_ADDRESS),
    ] {
        let line = format!("No IP info: {reason}\n");
        for mode in [&[][..], &["--json", "--debug"]] {
            let out = run_with_ip_answer(&answer, mode);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(0), "{answer:?}: {stderr}");
            assert_eq!(stderr.matches(&line).count(), 1, "{answer:?}: {stderr}");
            assert!(!stderr.contains("testing from"), "{answer:?}: {stderr}");
            if !mode.is_empty() {
                assert_eq!(client_of(&out), (String::new(), String::new()));
            }
        }
    }
}

// What a backend says about the client is shown as it is, also when it sends
// the address as plain text or hides a part of it.
#[test]
fn the_client_is_shown_as_the_backend_names_it() {
    for (answer, said, ip, org) in [
        (
            "\n2001:db8::1 - Example ISP, CZ (20 km)\n",
            "2001:db8::1 - Example ISP, CZ (20 km)",
            "2001:db8::1",
            "",
        ),
        (
            "192.0.2.1, 198.51.100.7 - Example ISP",
            "192.0.2.1, 198.51.100.7 - Example ISP",
            "192.0.2.1",
            "",
        ),
        (
            "\u{feff}{\"processedString\":\"192.0.2.1 - Example ISP\",\"rawIspInfo\":\"\"}",
            "192.0.2.1 - Example ISP",
            "192.0.2.1",
            "",
        ),
        (
            r#"{"processedString":"192.0.2.x - Example ISP","rawIspInfo":{"org":"Example ISP"}}"#,
            "192.0.2.x - Example ISP",
            "",
            "Example ISP",
        ),
    ] {
        let answer = response("200 OK", answer);
        let out = run_with_ip_answer(&answer, &[]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{answer:?}: {stderr}");
        let line = format!("You're testing from: {said}\n");
        assert!(stderr.contains(&line), "{answer:?}: {stderr}");
        assert!(!stderr.contains("No IP info"), "{answer:?}: {stderr}");

        let out = run_with_ip_answer(&answer, &["--json"]);
        assert_eq!(client_of(&out), (ip.into(), org.into()), "{answer:?}");
    }
}

// A backend answering its probe wrongly is down, and the error says what it
// answered: a wrong status (even with an error page), otherwise the body.
#[test]
fn a_server_answering_its_probe_wrongly_fails_the_run_with_what_it_answered() {
    let backend = MockBackend::start();
    for (ping, answered) in [
        ("missing.php", "HTTP 404 Not Found"),
        ("error-page.php", "HTTP 404 Not Found"),
        ("server-error.php", "HTTP 500 Internal Server Error"),
        ("too-large.php", "HTTP 413 Request Entity Too Large"),
        ("unknown-status.php", "HTTP 599"),
        ("no-content.php", "HTTP 204 No Content"),
        ("getIP.php", "a non-empty body"),
    ] {
        let list = write_server_list("probe-wrong", &[(1, "Wrong", backend.url(), ping)]);
        let out = run(&[
            "--local-json",
            list.to_str().unwrap(),
            "--server",
            "1",
            "--no-icmp",
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(1), "{ping}");
        assert_eq!(stdout_of(&out), "", "{ping}");
        assert_eq!(
            failure(&out),
            format!(
                "Selected server Wrong (127.0.0.1) is not responding: the ping request returned {answered}"
            ),
            "{ping}"
        );
    }
}

// A probe answer that breaks off marks the backend down. A wrong status is
// still what the error names, as in the Go client, and only a 200 is reported
// by the read that failed, whether the peer hung up or the timeout ran out.
#[test]
fn a_probe_answer_that_breaks_off_is_named_by_its_status_first() {
    const NOT_FOUND: &str = "the ping request returned HTTP 404 Not Found";
    const TEN: &str = "\"0123456789\"";
    let backend = MockBackend::start();
    for (ping, answered, quoted) in [
        ("truncated-error-page.php", NOT_FOUND, TEN),
        ("cut-error-page.php", NOT_FOUND, "\"\""),
        ("stalled-error-page.php", NOT_FOUND, TEN),
        (
            "stalled-ping.php",
            "reading the ping response: request timed out after 1s",
            TEN,
        ),
    ] {
        let list = write_server_list("probe-broken", &[(1, "Broken", backend.url(), ping)]);
        let out = run(&[
            "--local-json",
            list.to_str().unwrap(),
            "--server",
            "1",
            "--no-icmp",
            "--timeout",
            "1",
            "--json",
            "--debug",
        ]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{ping}: {stderr}");
        assert_eq!(stdout_of(&out), "", "{ping}");
        assert_eq!(
            failure(&out),
            format!("Selected server Broken (127.0.0.1) is not responding: {answered}"),
            "{ping}"
        );
        // What arrived before the break is quoted, whatever the status.
        assert!(
            stderr.contains(&format!("\nFailed when parsing get IP result: {quoted}\n")),
            "{ping}: {stderr}"
        );
    }

    // A hang-up is worded by hyper, so only the prefix is ours. The debug line
    // quotes what arrived, nothing included, as Go's does.
    for (ping, quoted) in [
        ("truncated-ping.php", "\"0123456789\""),
        ("cut-ping.php", "\"\""),
    ] {
        let list = write_server_list("probe-cut", &[(1, "Cut", backend.url(), ping)]);
        let out = run(&[
            "--local-json",
            list.to_str().unwrap(),
            "--server",
            "1",
            "--no-icmp",
            "--json",
            "--debug",
        ]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{ping}: {stderr}");
        let cause = failure(&out)
            .strip_prefix(
                "Selected server Cut (127.0.0.1) is not responding: reading the ping response: ",
            )
            .unwrap_or_else(|| panic!("{ping}: {stderr}"))
            .to_string();
        assert!(!cause.is_empty(), "{ping}: the cause is named: {stderr}");
        assert!(
            stderr.contains(&format!("\nFailed when parsing get IP result: {quoted}\n")),
            "{ping}: {stderr}"
        );
    }
}

// With several servers all down, the error names each one with its own cause,
// not only the last one tried.
#[test]
fn a_run_whose_servers_are_all_down_names_each_with_its_cause() {
    let backend = MockBackend::start();
    let list = write_server_list(
        "all-down",
        &[
            (1, "Dead", dead_url(), "empty.php"),
            (2, "Wrong", backend.url(), "error-page.php"),
        ],
    );
    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--server",
        "2",
        "--duration",
        "1",
        "--no-icmp",
        "--json",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(stdout_of(&out), "", "no report");
    let msg = failure(&out);
    let causes = msg
        .strip_prefix("None of the 2 selected servers is responding: ")
        .unwrap_or_else(|| panic!("{msg}"));
    // Split at the last "; ": the first cause's wording is not ours.
    let (dead, wrong) = causes.rsplit_once("; ").unwrap_or_else(|| panic!("{msg}"));
    let refused = dead
        .strip_prefix("Dead (127.0.0.1): ")
        .unwrap_or_else(|| panic!("{msg}"));
    assert!(!refused.is_empty(), "the refusal is named: {msg}");
    assert_eq!(
        wrong,
        "Wrong (127.0.0.1): the ping request returned HTTP 404 Not Found"
    );
}

// With more than one server, a run that measured any of them reports those and
// succeeds, as the Go client's does.
#[test]
fn a_down_server_among_others_leaves_the_run_to_the_ones_that_answer() {
    let backend = MockBackend::start();
    let list = write_server_list(
        "one-down",
        &[
            (1, "Live", backend.url(), "empty.php"),
            (2, "Dead", dead_url(), "empty.php"),
            (3, "Nowhere", String::new(), "empty.php"),
            (4, "Wrong", WRONG_ADDRESS.into(), "empty.php"),
        ],
    );
    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--server",
        "1",
        "--server",
        "2",
        "--server",
        "3",
        "--server",
        "4",
        "--duration",
        "0",
        "--no-download",
        "--no-upload",
        "--no-icmp",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reports: serde_json::Value = serde_json::from_str(&stdout_of(&out)).expect("valid JSON");
    let names: Vec<&str> = reports
        .as_array()
        .expect("a report array")
        .iter()
        .map(|r| r["server"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Live"]);
}

// A run with no server to test, as with --server -1 and an empty list, fails
// in every mode like one whose servers are all down, without an empty report.
#[test]
fn a_run_with_no_server_to_test_fails() {
    let list = write_server_list("empty", &[]);
    for mode in [
        &[][..],
        &["--json"],
        &["--json-stream"],
        &["--csv"],
        &["--simple"],
    ] {
        let mut args = vec!["--local-json", list.to_str().unwrap(), "--server", "-1"];
        args.extend_from_slice(mode);
        let out = run(&args);

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{mode:?}: {stderr}");
        assert_eq!(stdout_of(&out), "", "{mode:?}: no report");
        assert_eq!(
            failure(&out),
            "No server to test: the server list is empty",
            "{mode:?}"
        );
    }
}

// Without --server the fastest server is picked and a down one skipped, as
// before: with every server down the run fails before any test.
#[test]
fn automatic_selection_with_every_server_down_fails_as_before() {
    let backend = MockBackend::start();
    let list = write_server_list(
        "auto-down",
        &[
            (1, "Dead", dead_url(), "empty.php"),
            (2, "Wrong", backend.url(), "error-page.php"),
        ],
    );
    let out = run(&[
        "--local-json",
        list.to_str().unwrap(),
        "--no-icmp",
        "--json",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(stdout_of(&out), "", "no report");
    assert!(
        stderr.contains("No server is currently available, please try again later.\n"),
        "{stderr}"
    );
}

// A server list that cannot be fetched fails as it always did.
#[test]
fn an_unreachable_server_list_still_fails_the_run() {
    let url = format!("{}servers.json", dead_url());
    let out = run(&["--server-json", &url, "--server", "1", "--json"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(stdout_of(&out), "");
    assert!(
        stderr.contains("Error when fetching server list: "),
        "{stderr}"
    );
    assert!(!failure(&out).is_empty(), "{stderr}");
}
