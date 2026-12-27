#![allow(dead_code)]
//! The matrix: what both clients are asked to do, and what is expected of the
//! comparison.
//!
//! In the arguments `@FIX@` stands for the directory of server lists, and
//! `@LIVE@`, `@DEAD@`, `@HOSTILE@` and `@GARBLED@` for the fixtures' ports. In
//! expected lines the same things read `<FIX>`, `<LIVE>` and so on, measured
//! values are the placeholders `normalize.rs` lists, and `*` is any text.

use crate::compare::View;

/// The commit of librespeed/speedtest-cli the expectations were recorded
/// against. CI builds exactly this one; keep `.github/workflows/ci.yml` in step.
pub const GO_COMMIT: &str = "04206c048740d7163226a8a0c58ed9ac0374e877";

/// Why a difference is there: the words of README.md that explain it, so a
/// difference nobody documented cannot be declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Sanitized,
    CsvFormulas,
    CsvQuoting,
    SchemelessPort,
    WrongAddress,
    SchemeCase,
    NumbersRefused,
    SingleDash,
    JoinedShort,
    DecimalNumbers,
    Positional,
    RepeatedOrSplit,
    BooleanValue,
    CsvDelimiter,
    HelpFirst,
    RarerUsageErrors,
    ListValueCause,
    ErrorCauses,
    Http1Default,
    NoProxy,
    VersionUrl,
}

impl Why {
    /// Text README.md has to contain, compared with white space collapsed.
    pub fn readme(self) -> &'static str {
        match self {
            Why::Sanitized => "**Everything a server says is sanitized.**",
            Why::CsvFormulas => "**CSV formulas are defused.**",
            Why::CsvQuoting => "**CSV quoting follows the csv crate.**",
            Why::SchemelessPort => "**Scheme-less server URLs with a port work.**",
            Why::WrongAddress => "**A wrong address in a server list costs only that server.**",
            Why::SchemeCase => "**A server URL's scheme keeps its case.**",
            Why::NumbersRefused => "**Numbers the Go client cannot act on are refused.**",
            Why::SingleDash => "`-json` is not `--json`, and `--v` is not `-v`:",
            Why::JoinedShort => "Short options can be joined, `-4v` for `-4 -v`.",
            Why::DecimalNumbers => "Numbers are decimal. Go reads `010` as 8",
            Why::Positional => "An argument that is not an option is refused.",
            Why::RepeatedOrSplit => "`--server 1,2` is not split into two servers",
            Why::BooleanValue => "A boolean option takes no value",
            Why::CsvDelimiter => "`--csv-delimiter` must be one ASCII character other than `\"`.",
            Why::HelpFirst => "`--help` is answered as soon as it is seen",
            Why::RarerUsageErrors => "Rarer usage errors read differently",
            Why::ListValueCause => "A malformed or out-of-range `--server` or `--exclude` value",
            Why::ErrorCauses => "**Error causes use this client's libraries' words.**",
            Why::Http1Default => "**HTTP/1.1 by default.**",
            Why::NoProxy => "**Proxy variables are not read.**",
            Why::VersionUrl => "`--version` names this repository instead of the Go one",
        }
    }
}

/// The entries of the README's list that no case here exercises: they need a
/// second origin, a certificate, another operating system, hardware a test
/// does not have or a timestamp the comparison hides -- and the one entry that
/// only heads a group of entries that are exercised. Naming them is what lets
/// the check insist that every other entry of the list has a case behind it.
pub const UNEXERCISED: &[&str] = &[
    "**Response sizes are capped.**",
    "**A request body is not sent on to another origin.**",
    // The fixture backend speaks plaintext HTTP only, so no case here can
    // make either client start a request over https, let alone be redirected
    // off it. `http::request_tests::a_redirect_from_https_to_http_is_refused`
    // covers it against a TLS server of its own.
    "**A redirect may not leave https for http.**",
    // The same two: the version differs only after a redirect to another
    // host, and the fixture asks for no Authorization.
    "**`--http-version` also holds after a redirect.**",
    "**User information in a URL is not sent.**",
    // HTTP/3 needs TLS, which the fixture does not speak, and the parity test
    // runs the default build, which has HTTP/3. tests/h3.rs covers these
    // against a QUIC server of its own.
    "**HTTP/3 only in builds with `http3`.**",
    "**No TLS in the report over HTTP/3.**",
    // It takes a slow link, which the fixture does not shape.
    "**A slow uplink can read higher over HTTP/3.**",
    // It takes root and a fast link, and only the speed differs.
    "**The UDP receive buffer keeps to the system's limit.**",
    "**`--interface` works on macOS**",
    "**TLS verification is stricter.**",
    "**The process exits rather than returning from `main`.**",
    // Timestamps become `<TS>` before the outputs are compared, so no case
    // here sees the clock. `the_report_timestamp_follows_tz` in
    // tests/integration.rs runs a POSIX rule.
    "**A POSIX rule in `TZ` sets the clock.**",
    "**Go's command line quirks are not copied.**",
    // Needs ICMP and a server with an IPv6 address, which the runner may lack.
    // The tests of src/ping.rs cover the choice of the family.
    "**An IPv6 `--source` pings over ICMP.**",
    // The two rules part for a default port written out against a redirect
    // to https, which the plaintext fixture cannot serve, and for a host in
    // another letter case, which no case here sets up.
    // `same_server_keeps_the_host_and_port_and_may_move_to_https` in
    // src/defs/server.rs covers this client's rule.
    "**An upload redirect is compared as a parsed URL.**",
];

type Lines = &'static [&'static str];
/// Every entry of the README's list that accounts for one difference.
type Whys = &'static [Why];

#[derive(Debug)]
pub enum Stream {
    /// Byte for byte the same once measurements are normalized.
    Same,
    /// The lines only one client prints, all of them and in order, and every
    /// documented difference that accounts for them.
    Differs { why: Whys, go: Lines, rust: Lines },
}

impl Stream {
    pub fn label(&self) -> &'static str {
        match self {
            Stream::Same => "same",
            Stream::Differs { .. } => "differs",
        }
    }
}

#[derive(Debug)]
pub enum Exit {
    Same,
    Differs { why: Whys, go: i32, rust: i32 },
}

impl Exit {
    pub fn label(&self) -> &'static str {
        match self {
            Exit::Same => "same",
            Exit::Differs { .. } => "differs",
        }
    }
}

pub struct Case {
    pub name: &'static str,
    pub args: Vec<&'static str>,
    pub view: View,
    pub stdout: Stream,
    pub stderr: Stream,
    pub exit: Exit,
}

impl Case {
    fn view(mut self, view: View) -> Case {
        self.view = view;
        self
    }

    fn stdout(mut self, why: Whys, go: Lines, rust: Lines) -> Case {
        self.stdout = Stream::Differs { why, go, rust };
        self
    }

    fn stderr(mut self, why: Whys, go: Lines, rust: Lines) -> Case {
        self.stderr = Stream::Differs { why, go, rust };
        self
    }

    fn exit(mut self, why: Whys, go: i32, rust: i32) -> Case {
        self.exit = Exit::Differs { why, go, rust };
        self
    }

    pub fn reasons(&self) -> Vec<Why> {
        let mut reasons = Vec::new();
        for stream in [&self.stdout, &self.stderr] {
            if let Stream::Differs { why, .. } = stream {
                reasons.extend_from_slice(why);
            }
        }
        if let Exit::Differs { why, .. } = self.exit {
            reasons.extend_from_slice(why);
        }
        reasons
    }
}

/// A case expected to be the same in every respect until said otherwise.
fn case(name: &'static str, args: &[&'static str]) -> Case {
    Case {
        name,
        args: args.to_vec(),
        view: View::Whole,
        stdout: Stream::Same,
        stderr: Stream::Same,
        exit: Exit::Same,
    }
}

/// A case against a server list in the fixture directory, without ICMP: raw
/// sockets need privileges a test does not have.
fn listed(name: &'static str, list: &'static str, args: &[&'static str]) -> Case {
    let mut all = vec!["--local-json", list, "--no-icmp"];
    all.extend_from_slice(args);
    case(name, &all)
}

const SERVERS: &str = "@FIX@/servers.json";
const SPECIAL: &str = "@FIX@/servers-special.json";
const SCHEMELESS: &str = "@FIX@/servers-schemeless.json";
const SCHEMELESS_PORT: &str = "@FIX@/servers-schemeless-port.json";
const HOSTILE: &str = "@FIX@/servers-hostile.json";
const GARBLED: &str = "@FIX@/servers-garbled.json";
const EMPTY: &str = "@FIX@/servers-empty.json";
const ODD: &str = "@FIX@/servers-odd.json";
const NULL: &str = "@FIX@/servers-null.json";
const WRONG_PORT: &str = "@FIX@/servers-wrong-port.json";
const WRONG_ADDRESS: &str = "@FIX@/servers-wrong-address.json";
const KEYS: &str = "@FIX@/servers-keys.json";

/// Reaches the ping and the report without moving any data.
const NO_TRANSFER: [&str; 6] = [
    "--duration",
    "0",
    "--server",
    "1",
    "--no-download",
    "--no-upload",
];

fn no_transfer(name: &'static str, list: &'static str, args: &[&'static str]) -> Case {
    let mut all = NO_TRANSFER.to_vec();
    all.extend_from_slice(args);
    listed(name, list, &all)
}

pub fn matrix() -> Vec<Case> {
    let mut matrix = Vec::new();
    matrix.extend(reports());
    matrix.extend(http_versions());
    matrix.extend(failures());
    matrix.extend(usage());
    matrix.extend(numbers());
    matrix.extend(files());
    matrix.extend(delimiters());
    matrix.extend(lists());
    matrix.extend(hostile());
    matrix.extend(garbled());
    matrix.extend(texts());
    matrix
}

/// A whole measurement in every output format.
fn reports() -> Vec<Case> {
    const MEASURE: [&str; 4] = ["--duration", "1", "--server", "1"];
    let measured = |name, args: &[&'static str]| {
        let mut all = MEASURE.to_vec();
        all.extend_from_slice(args);
        listed(name, SERVERS, &all)
    };
    vec![
        measured("simple", &["--simple"]),
        measured("csv", &["--csv"]),
        measured("csv_delim_semicolon", &["--csv", "--csv-delimiter", ";"]),
        measured("json", &["--json"]),
        measured("debug", &["--debug"]),
        measured("timeout_0", &["--json", "--timeout", "0"]),
        // Two seconds, so that at least one progress event is certain.
        listed(
            "json_stream",
            SERVERS,
            &["--duration", "2", "--server", "1", "--json-stream"],
        ),
        listed("csv_header", SERVERS, &["--csv-header"]),
        listed("list", SERVERS, &["--list"]),
        no_transfer("nodl_noul_json", SERVERS, &["--json"]),
        listed(
            "duration_0",
            SERVERS,
            &["--duration", "0", "--server", "1", "--json"],
        ),
    ]
}

/// `--http-version` against the fixture, which speaks HTTP/1.1 in plaintext.
fn http_versions() -> Vec<Case> {
    vec![
        no_transfer("http_version_1_1", SERVERS, &["--json", "--debug", "--http-version", "1.1"]),
        no_transfer("http_version_1", SERVERS, &["--json", "--http-version", "1"]),
        no_transfer("http_version_auto", SERVERS, &["--json", "--http-version", "auto"]),
        // HTTP/2 without asking, which the fixture answers as HTTP/1.1. Both
        // clients give up on the probe. Whether the answer or the hang-up
        // reaches them first decides their words, in Go about once in thirty
        // runs.
        no_transfer("http_version_2", SERVERS, &["--json", "--http-version", "2"])
        .stderr(
            &[Why::ErrorCauses],
            &[
                "Terminated due to error: Selected server Fixture Live (127.0.0.1) is not responding: Get \"http://127.0.0.1:<LIVE>/empty.php\": http2: *",
            ],
            &[
                "Terminated due to error: Selected server Fixture Live (127.0.0.1) is not responding: client error (*): *",
            ],
        ),
        // HTTP/3, which plain HTTP cannot carry. Both clients say so in the
        // same words, and the error that ends the run names no URL here.
        no_transfer("http_version_3", SERVERS, &["--json", "--http-version", "3"])
        .stderr(
            &[Why::ErrorCauses],
            &[
                "Terminated due to error: Selected server Fixture Live (127.0.0.1) is not responding: Get \"http://127.0.0.1:<LIVE>/empty.php\": HTTP/3 requires https, try --secure",
            ],
            &[
                "Terminated due to error: Selected server Fixture Live (127.0.0.1) is not responding: HTTP/3 requires https, try --secure",
            ],
        ),
        listed("http_version_unknown", SERVERS, &["--http-version", "1.0", "--list"]),
    ]
}

/// A backend that is not there, and a telemetry server that is not either.
fn failures() -> Vec<Case> {
    // Both clients fail the run without a report and name the cause, each in
    // its own libraries' words.
    let dead = |name, args: &[&'static str]| {
        let mut all = vec!["--duration", "1", "--server", "2"];
        all.extend_from_slice(args);
        listed(name, SERVERS, &all).stderr(
            &[Why::ErrorCauses],
            &[
                "Terminated due to error: Selected server Fixture Dead (127.0.0.1) is not responding: Get \"http://127.0.0.1:<DEAD>/empty.php\": dial tcp 127.0.0.1:<DEAD>: connect: connection refused",
            ],
            &[
                "Terminated due to error: Selected server Fixture Dead (127.0.0.1) is not responding: client error (Connect): Connection refused (os error <ERRNO>)",
            ],
        )
    };
    vec![
        dead("dead_plain", &[]),
        dead("dead_json", &["--json"]),
        dead("dead_json_stream", &["--json-stream"]),
        dead("dead_csv", &["--csv"]),
        // Nothing to test at all: --server -1 takes every server of a list
        // that has none, and without --server there is nothing to pick from.
        listed("empty_list_plain", EMPTY, &["--server", "-1"]),
        listed("empty_list_json", EMPTY, &["--server", "-1", "--json"]),
        listed("empty_list_json_stream", EMPTY, &["--server", "-1", "--json-stream"]),
        listed("empty_list_csv", EMPTY, &["--server", "-1", "--csv"]),
        listed("empty_list_autoselect", EMPTY, &["--json"]),
        listed("server_not_in_list", SERVERS, &["--duration", "1", "--server", "99"]),
        listed("server_not_found_two", SERVERS, &["--server", "99", "--server", "98"]),
        // No --server: every server is probed, and one of them is dead.
        listed(
            "debug_autoselect",
            SERVERS,
            &[
                "--duration",
                "0",
                "--no-download",
                "--no-upload",
                "--json",
                "--debug",
            ],
        )
        .stderr(
            &[Why::ErrorCauses],
            &[
                "Error checking for server status: Get \"http://127.0.0.1:<DEAD>/empty.php\": dial tcp 127.0.0.1:<DEAD>: connect: connection refused",
            ],
            &[
                "Error checking for server status: client error (Connect): Connection refused (os error <ERRNO>)",
            ],
        ),
        no_transfer(
            "telemetry_unreachable",
            SERVERS,
            &["--simple", "--share", "--telemetry-server", "http://127.0.0.1:@DEAD@"],
        )
        .stderr(
            &[Why::ErrorCauses],
            &[
                "Error when sending telemetry data: Post \"http://127.0.0.1:<DEAD>/results/telemetry.php\": dial tcp 127.0.0.1:<DEAD>: connect: connection refused",
            ],
            &[
                "Error when sending telemetry data: client error (Connect): Connection refused (os error <ERRNO>)",
            ],
        ),
    ]
}

/// What either client makes of a command line it cannot use.
fn usage() -> Vec<Case> {
    vec![
        listed("bogus_flag", SERVERS, &["--duration", "1", "--server", "1", "--bogus-flag"]),
        listed("bad_value", SERVERS, &["--concurrent", "abc", "--list"]),
        listed("missing_value", SERVERS, &["--list", "--duration"]),
        listed("bad_bool", SERVERS, &["--list", "--json=foo"])
        .stderr(
            &[Why::BooleanValue],
            &[
                "Terminated due to error: invalid boolean value \"foo\" for -json: parse error",
            ],
            &[
                "error: unexpected value 'foo' for '--json' found; no more were expected",
                "",
                "Usage: librespeed-cli <--help|--version|--ipv4|--ipv6|--no-download|--no-upload|--no-icmp|--concurrent <CONCURRENT>|--bytes|--mebibytes|--distance <DISTANCE>|--share|--simple|--csv|--csv-delimiter <CSV_DELIMITER>|--csv-header|--json|--json-stream|--list|--server <SERVER>|--exclude <EXCLUDE>|--server-json <SERVER_JSON>|--local-json <LOCAL_JSON>|--source <SOURCE>|--interface <INTERFACE>|--timeout <TIMEOUT>|--duration <DURATION>|--chunks <CHUNKS>|--upload-size <UPLOAD_SIZE>|--secure|--insecure|--ca-cert <CA_CERT>|--skip-cert-verify|--no-pre-allocate|--debug|--telemetry-json <TELEMETRY_JSON>|--telemetry-level <TELEMETRY_LEVEL>|--telemetry-server <TELEMETRY_SERVER>|--telemetry-path <TELEMETRY_PATH>|--telemetry-share <TELEMETRY_SHARE>|--telemetry-extra <TELEMETRY_EXTRA>|--fwmark <FWMARK>|--http-version <VERSION>>",
                "",
                "For more information, try '--help'.",
            ],
        ),
        listed("bad_syntax", SERVERS, &["---list"])
        .stderr(
            &[Why::RarerUsageErrors],
            &[
                "Terminated due to error: bad flag syntax: ---list",
            ],
            &[
                "Terminated due to error: flag provided but not defined: -list",
            ],
        ),
        listed("two_forms", SERVERS, &["--ipv4", "-4", "--list"])
        .stderr(
            &[Why::RarerUsageErrors],
            &[
                "Terminated due to error: Cannot use two forms of the same flag: 4 ipv4",
            ],
            &[
                "error: the argument '--ipv4' cannot be used multiple times",
                "",
                "Usage: librespeed-cli [OPTIONS]",
                "",
                "For more information, try '--help'.",
            ],
        ),
        listed("single_dash", SERVERS, &["-list"])
        .stdout(
            &[Why::SingleDash],
            &[
                "1: Fixture Live (http://127.0.0.1:<LIVE>/)  [Sponsor: Fixture Sponsor @ https://example.org]",
                "2: Fixture Dead (http://127.0.0.1:<DEAD>/) ",
            ],
            &[],
        )
        .stderr(
            &[Why::SingleDash],
            &[
                "Using local JSON server list: <FIX>/servers.json",
            ],
            &[
                "Terminated due to error: flag provided but not defined: -l",
            ],
        )
        .exit(&[Why::SingleDash], 0, 1),
        listed("positional_stops", SERVERS, &["--list", "foo", "--bogus"])
        .stdout(
            &[Why::Positional],
            &[
                "1: Fixture Live (http://127.0.0.1:<LIVE>/)  [Sponsor: Fixture Sponsor @ https://example.org]",
                "2: Fixture Dead (http://127.0.0.1:<DEAD>/) ",
            ],
            &[],
        )
        .stderr(
            &[Why::Positional],
            &[
                "Using local JSON server list: <FIX>/servers.json",
            ],
            &[
                "Terminated due to error: unexpected argument: foo",
            ],
        )
        .exit(&[Why::Positional], 0, 1),
        listed("comma_list", SERVERS, &["--server", "1,2", "--list"])
        .stdout(
            &[Why::RepeatedOrSplit],
            &[
                "1: Fixture Live (http://127.0.0.1:<LIVE>/)  [Sponsor: Fixture Sponsor @ https://example.org]",
                "2: Fixture Dead (http://127.0.0.1:<DEAD>/) ",
            ],
            &[],
        )
        .stderr(
            &[Why::RepeatedOrSplit],
            &[
                "Using local JSON server list: <FIX>/servers.json",
            ],
            &[
                "Terminated due to error: invalid value \"1,2\" for flag -server: parse error",
            ],
        )
        .exit(&[Why::RepeatedOrSplit], 0, 1),
        listed("bad_list_value", SERVERS, &["--server", "1,x", "--list"])
        .stderr(
            &[Why::ListValueCause],
            &[
                "Terminated due to error: invalid value \"1,x\" for flag -server: strconv.ParseInt: parsing \"x\": invalid syntax",
            ],
            &[
                "Terminated due to error: invalid value \"1,x\" for flag -server: parse error",
            ],
        ),
        listed("exclude_and_server", SERVERS, &["--server", "1", "--exclude", "2", "--list"])
        .stderr(
            &[Why::RarerUsageErrors],
            &[
                "Using local JSON server list: <FIX>/servers.json",
                "Error when fetching server list: either --exclude or --specific can be used",
                "Terminated due to error: either --exclude or --specific can be used",
            ],
            &[
                "error: the argument '--server <SERVER>' cannot be used with '--exclude <EXCLUDE>'",
                "",
                "Usage: librespeed-cli --local-json <LOCAL_JSON> --no-icmp --server <SERVER> --list",
                "",
                "For more information, try '--help'.",
            ],
        ),
        listed("json_stream_json", SERVERS, &["--json-stream", "--json", "--list"])
        .stderr(
            &[Why::RarerUsageErrors],
            &[
                "Terminated due to error: incompatible options 'json-stream' and 'json'",
            ],
            &[
                "error: the argument '--json-stream' cannot be used with '--json'",
                "",
                "Usage: librespeed-cli --local-json <LOCAL_JSON> --no-icmp --json-stream --list",
                "",
                "For more information, try '--help'.",
            ],
        ),
        listed(
            "source_and_interface",
            SERVERS,
            &["--source", "1.2.3.4", "--interface", "lo0", "--list"],
        ),
        listed(
            "empty_values",
            SERVERS,
            &[
                "--source=",
                "--interface=",
                "--ca-cert=",
                "--server-json=",
                "--telemetry-json=",
                "--telemetry-level=",
                "--telemetry-server=",
                "--telemetry-path=",
                "--telemetry-share=",
                "--telemetry-extra=",
                "--list",
            ],
        ),
        listed("ipv4_and_ipv6", SERVERS, &["--ipv4", "--ipv6", "--list"]),
        listed("secure_and_insecure", SERVERS, &["--secure", "--insecure", "--list"]),
        listed("simple_and_json", SERVERS, &["--simple", "--json", "--list"]),
        listed("simple_and_csv", SERVERS, &["--simple", "--csv", "--list"]),
        listed("simple_and_json_stream", SERVERS, &["--simple", "--json-stream", "--list"]),
        listed("telemetry_level_bad", SERVERS, &["--telemetry-level", "bogus", "--list"]),
        case("help_and_bogus", &["--help", "--bogus-flag"]).view(View::Help)
        .stdout(
            &[Why::HelpFirst],
            &[],
            &[
                "<HELP>",
            ],
        )
        .stderr(
            &[Why::HelpFirst],
            &[
                "Terminated due to error: flag provided but not defined: -bogus-flag",
            ],
            &[],
        )
        .exit(&[Why::HelpFirst], 1, 0),
        case("short_with_two_dashes", &["--h"]).view(View::Help)
        .stdout(
            &[Why::SingleDash],
            &[
                "<HELP>",
            ],
            &[],
        )
        .stderr(
            &[Why::SingleDash],
            &[],
            &[
                "Terminated due to error: flag provided but not defined: -h",
            ],
        )
        .exit(&[Why::SingleDash], 0, 1),
        case("joined_short", &["-4h"]).view(View::Help)
        .stdout(
            &[Why::JoinedShort],
            &[],
            &[
                "<HELP>",
            ],
        )
        .stderr(
            &[Why::JoinedShort],
            &[
                "Terminated due to error: flag provided but not defined: -4h",
            ],
            &[],
        )
        .exit(&[Why::JoinedShort], 1, 0),
    ]
}

/// Numbers at the edge of what either client accepts.
fn numbers() -> Vec<Case> {
    vec![
        listed(
            "concurrent_0",
            SERVERS,
            &["--duration", "1", "--server", "1", "--json", "--concurrent", "0"],
        ),
        listed("concurrent_neg", SERVERS, &["--concurrent", "-1", "--list"])
        .stderr(
            &[Why::NumbersRefused],
            &[
                "Concurrent requests cannot be lower than 1: -1 is given",
                "Terminated due to error: invalid concurrent requests setting",
            ],
            &[
                "Terminated due to error: invalid value \"-1\" for flag -concurrent: value out of range",
            ],
        ),
        listed("fwmark_neg", SERVERS, &["--fwmark", "-1", "--list"])
        .stdout(
            &[Why::NumbersRefused],
            &[
                "1: Fixture Live (http://127.0.0.1:<LIVE>/)  [Sponsor: Fixture Sponsor @ https://example.org]",
                "2: Fixture Dead (http://127.0.0.1:<DEAD>/) ",
            ],
            &[],
        )
        .stderr(
            &[Why::NumbersRefused],
            &[
                "Using local JSON server list: <FIX>/servers.json",
            ],
            &[
                "Terminated due to error: invalid value \"-1\" for flag -fwmark: value out of range",
            ],
        )
        .exit(&[Why::NumbersRefused], 0, 1),
        listed(
            "chunks_0",
            SERVERS,
            &[
                "--duration", "1", "--server", "1", "--chunks", "0", "--no-upload", "--json",
                "--debug",
            ],
        ),
        listed(
            "upload_size_0",
            SERVERS,
            &[
                "--duration", "0", "--server", "1", "--upload-size", "0", "--no-download",
                "--json", "--debug",
            ],
        ),
        listed("upload_size_max", SERVERS, &["--upload-size", "2097152"]),
        listed("upload_size_0_list", SERVERS, &["--upload-size", "0", "--list"]),
        listed(
            "upload_size_0_unused",
            SERVERS,
            &[
                "--duration", "0", "--server", "1", "--upload-size", "0", "--no-upload",
                "--json", "--debug",
            ],
        ),
        listed(
            "chunks_octal",
            SERVERS,
            &[
                "--duration", "0", "--server", "1", "--chunks", "010", "--no-upload", "--json",
                "--debug",
            ],
        )
        .stderr(
            &[Why::DecimalNumbers],
            &[
                "Download test starting: 3 stream(s), 8 chunk(s), up to 0s",
            ],
            &[
                "Download test starting: 3 stream(s), 10 chunk(s), up to 0s",
            ],
        ),
    ]
}

/// A file that is missing, a directory where a file belongs, and a file that
/// is not the JSON it should be.
fn files() -> Vec<Case> {
    const MISSING: &str = "@FIX@/nonexistent";
    const BAD: &str = "@FIX@/bad.json";
    vec![
        listed("telemetry_json_missing", SERVERS, &["--telemetry-json", MISSING, "--list"]),
        listed("telemetry_json_bad", SERVERS, &["--telemetry-json", BAD, "--list"])
        .stderr(
            &[Why::ErrorCauses],
            &[
                "Error parsing <FIX>/bad.json: invalid character 'o' in literal null (expecting 'u')",
                "Terminated due to error: invalid character 'o' in literal null (expecting 'u')",
            ],
            &[
                "Error parsing <FIX>/bad.json: expected ident at line 1 column 2",
                "Terminated due to error: expected ident at line 1 column 2",
            ],
        ),
        listed("ca_cert_missing", SERVERS, &["--ca-cert", MISSING, "--list"]),
        // A server list is a file without a certificate.
        listed("ca_cert_no_certificate", SERVERS, &["--ca-cert", EMPTY, "--list"]),
        // The bundle is read before --source and --http-version are.
        listed("ca_cert_before_source", SERVERS, &["--ca-cert", EMPTY, "--source", "999.1.1.1", "--list"]),
        listed("ca_cert_before_http_version", SERVERS, &["--ca-cert", EMPTY, "--http-version", "1.0", "--list"]),
        case("local_json_missing", &["--local-json", MISSING, "--no-icmp", "--list"]),
        case("local_json_dir", &["--local-json", "@FIX@", "--no-icmp", "--list"]),
        case("local_json_bad", &["--local-json", BAD, "--no-icmp", "--list"])
        .stderr(
            &[Why::ErrorCauses],
            &[
                "Error when fetching server list: invalid character 'o' in literal null (expecting 'u')",
                "Terminated due to error: invalid character 'o' in literal null (expecting 'u')",
            ],
            &[
                "Error when fetching server list: expected ident at line 1 column 2",
                "Terminated due to error: expected ident at line 1 column 2",
            ],
        ),
    ]
}

/// `--csv-delimiter` with values that are not one plain character.
fn delimiters() -> Vec<Case> {
    vec![
        // Column and server names that hold the delimiter are quoted.
        listed("csv_delim_tab", SERVERS, &["--csv-delimiter", "\t", "--csv-header"]),
        listed("csv_delim_space", SERVERS, &["--csv-delimiter", " ", "--csv-header"]),
        no_transfer("csv_delim_space_rows", SERVERS, &["--csv", "--csv-delimiter", " "]),
        listed("csv_delim_letter", SERVERS, &["--csv-delimiter", "e", "--csv-header"]),
        // Both count as not given.
        listed("csv_delim_empty", SERVERS, &["--csv-delimiter", "", "--csv-header"]),
        listed("csv_delim_line_break", SERVERS, &["--csv-delimiter", "\n", "--csv-header"]),
        listed("csv_delim_multi", SERVERS, &["--csv-delimiter", ";;", "--csv-header"])
        .stdout(
            &[Why::CsvDelimiter],
            &[
                "Timestamp;Server Name;Address;Ping;Jitter;Download;Upload;Share;IP",
            ],
            &[],
        )
        .stderr(
            &[Why::CsvDelimiter],
            &[],
            &[
                "Terminated due to error: --csv-delimiter must be a single ASCII character other than '\"', got \";;\"",
            ],
        )
        .exit(&[Why::CsvDelimiter], 0, 1),
        listed("csv_delim_wide", SERVERS, &["--csv-delimiter", "\u{e9}", "--csv-header"])
        .stdout(
            &[Why::CsvDelimiter],
            &[
                "TimestampéServer NameéAddresséPingéJitteréDownloadéUploadéShareéIP",
            ],
            &[],
        )
        .stderr(
            &[Why::CsvDelimiter],
            &[],
            &[
                "Terminated due to error: --csv-delimiter must be a single ASCII character other than '\"', got \"é\"",
            ],
        )
        .exit(&[Why::CsvDelimiter], 0, 1),
        listed("csv_delim_quote", SERVERS, &["--csv-delimiter", "\"", "--csv-header"])
        .stderr(
            &[Why::CsvDelimiter],
            &[
                "Error generating CSV report: csv: invalid field or comment delimiter",
                "Terminated due to error: csv: invalid field or comment delimiter",
            ],
            &[
                "Terminated due to error: --csv-delimiter must be a single ASCII character other than '\"', got \"\\\"\"",
            ],
        ),
        no_transfer(
            "csv_delim_quote_rows",
            SERVERS,
            &["--csv", "--csv-delimiter", "\""],
        )
        .stderr(
            &[Why::CsvDelimiter],
            &[
                "Error generating CSV report: csv: invalid field or comment delimiter",
                "Terminated due to error: csv: invalid field or comment delimiter",
            ],
            &[
                "Terminated due to error: --csv-delimiter must be a single ASCII character other than '\"', got \"\\\"\"",
            ],
        ),
    ]
}

/// Server lists whose names and URLs need care.
fn lists() -> Vec<Case> {
    vec![
        no_transfer("special_json", SPECIAL, &["--json"]),
        listed(
            "special_csv",
            SPECIAL,
            &[
                "--duration", "0", "--server", "1", "--server", "2", "--server", "3", "--server",
                "4", "--server", "5", "--no-download", "--no-upload", "--csv",
            ],
        )
        .stdout(
            &[Why::CsvQuoting, Why::CsvFormulas],
            &[
                "<TS>,\" Leading space\",http://127.0.0.1:<LIVE>/,<NUM>,<NUM>,<NUM>,<NUM>,,127.0.0.1",
                "<TS>,\"\\.\",http://127.0.0.1:<LIVE>/,<NUM>,<NUM>,<NUM>,<NUM>,,127.0.0.1",
                "<TS>,=2+5+cmd|' /C calc'!A0,http://127.0.0.1:<LIVE>/,<NUM>,<NUM>,<NUM>,<NUM>,,127.0.0.1",
            ],
            &[
                "<TS>, Leading space,http://127.0.0.1:<LIVE>/,<NUM>,<NUM>,<NUM>,<NUM>,,127.0.0.1",
                "<TS>,\\.,http://127.0.0.1:<LIVE>/,<NUM>,<NUM>,<NUM>,<NUM>,,127.0.0.1",
                "<TS>,'=2+5+cmd|' /C calc'!A0,http://127.0.0.1:<LIVE>/,<NUM>,<NUM>,<NUM>,<NUM>,,127.0.0.1",
            ],
        ),
        listed("odd_list", ODD, &["--list"]),
        // The second server is a null, so it has no address.
        listed(
            "null_server",
            NULL,
            &["--duration", "0", "--server", "-1", "--no-download", "--no-upload"],
        ),
        // Go takes this port and fails to connect to it.
        listed(
            "wrong_port",
            WRONG_PORT,
            &["--duration", "0", "--server", "-1", "--no-download", "--no-upload"],
        )
        .stderr(
            &[Why::WrongAddress],
            &[
                "Selected server: Wrong port [127.0.0.1]",
                "Selected server Wrong port (127.0.0.1) is not responding at the moment, try again later",
            ],
            &[
                "Selected server: Wrong port []",
                "Selected server Wrong port () is not responding at the moment, try again later",
            ],
        ),
        // Only Go cannot parse the second address, and neither client can parse
        // the third. The backend knows no %zz, so the paths lead out of it.
        listed(
            "wrong_address",
            WRONG_ADDRESS,
            &["--duration", "0", "--server", "-1", "--no-download", "--no-upload", "--csv"],
        )
        .stdout(
            &[Why::WrongAddress],
            &[],
            &[
                "<TS>,Fixture Live,http://127.0.0.1:<LIVE>/,<NUM>,<NUM>,<NUM>,<NUM>,,127.0.0.1",
                "<TS>,Wrong escape,http://127.0.0.1:<LIVE>/%zz,<NUM>,<NUM>,<NUM>,<NUM>,,127.0.0.1",
            ],
        )
        .stderr(
            &[Why::WrongAddress],
            &[
                "Error when fetching server list: parse \"http://127.0.0.1:<LIVE>/%zz\": invalid URL escape \"%zz\"",
                "Terminated due to error: parse \"http://127.0.0.1:<LIVE>/%zz\": invalid URL escape \"%zz\"",
            ],
            &[],
        )
        .exit(&[Why::WrongAddress], 1, 0),
        // Every key in another letter case, and two of them twice. The paths
        // show only in what the backend is asked for, so this is a whole run.
        listed("list_keys", KEYS, &["--duration", "1", "--server", "1"]),
        listed("schemeless_list", SCHEMELESS, &["--list"])
        .stdout(
            &[Why::SchemeCase],
            &[
                "3: Upper (http://Example.COM/x) ",
            ],
            &[
                "3: Upper (HTTP://Example.COM/x) ",
            ],
        ),
        listed("schemeless_port_list", SCHEMELESS_PORT, &["--list"])
        .stdout(
            &[Why::SchemelessPort],
            &[
                "1: S1 (localhost:8080/backend) ",
            ],
            &[
                "1: S1 (http://localhost:8080/backend) ",
            ],
        ),
    ]
}

/// A backend whose name, sponsor and getIP answer are hostile text.
fn hostile() -> Vec<Case> {
    vec![
        listed("hostile_list", HOSTILE, &["--list"])
        .stdout(
            &[Why::Sanitized],
            &[
                "1: Evil[31mRed1m \u{202e}TXEN\u{202c} \u{e0041}\u{e0042}tag \u{61c}\u{ad}\u{180e} & <b> \u{a0}nbsp (http://127.0.0.1:<HOSTILE>/)  [Sponsor: Spon\u{202e}sor]0;title @ https://example.org]",
            ],
            &[
                "1: Evil[31mRed1m TXEN tag  & <b> \u{a0}nbsp (http://127.0.0.1:<HOSTILE>/)  [Sponsor: Sponsor]0;title @ https://example.org]",
            ],
        ),
        no_transfer("hostile_json", HOSTILE, &["--json"])
        .stdout(
            &[Why::Sanitized],
            &[
                "[{\"timestamp\":\"<TS>\",\"server\":{\"name\":\"Evil\\u001b[31mRed\u{9b}1m \u{202e}TXEN\u{202c} \u{e0041}\u{e0042}tag \u{61c}\u{ad}\u{180e} \\u0026 \\u003cb\\u003e \u{a0}nbsp\",\"url\":\"http://127.0.0.1:<HOSTILE>/\"},\"client\":{\"ip\":\"203.0.113.9\\u001b[2J\",\"hostname\":\"h\u{9b}31m.example\",\"city\":\"C\u{200b}ity\",\"region\":\"R\u{61c}egion\",\"country\":\"X\u{ad}X\",\"loc\":\"0,0\u{180e}\",\"org\":\"=Evil\u{e0041}ISP\",\"postal\":\"0\u{7f}\",\"timezone\":\"UTC\\u2028\"},\"bytes_sent\":<NUM>,\"bytes_received\":<NUM>,\"ping\":<NUM>,\"jitter\":<NUM>,\"upload\":<NUM>,\"download\":<NUM>,\"share\":\"\",\"protocol\":\"HTTP/1.1\"}]",
            ],
            &[
                "[{\"timestamp\":\"<TS>\",\"server\":{\"name\":\"Evil[31mRed1m TXEN tag  \\u0026 \\u003cb\\u003e \u{a0}nbsp\",\"url\":\"http://127.0.0.1:<HOSTILE>/\"},\"client\":{\"ip\":\"203.0.113.9[2J\",\"hostname\":\"h31m.example\",\"city\":\"City\",\"region\":\"Region\",\"country\":\"XX\",\"loc\":\"0,0\",\"org\":\"=EvilISP\",\"postal\":\"0\",\"timezone\":\"UTC\"},\"bytes_sent\":<NUM>,\"bytes_received\":<NUM>,\"ping\":<NUM>,\"jitter\":<NUM>,\"upload\":<NUM>,\"download\":<NUM>,\"share\":\"\",\"protocol\":\"HTTP/1.1\"}]",
            ],
        ),
        no_transfer("hostile_csv", HOSTILE, &["--csv"])
        .stdout(
            &[Why::Sanitized],
            &[
                "<TS>,Evil\u{1b}[31mRed\u{9b}1m \u{202e}TXEN\u{202c} \u{e0041}\u{e0042}tag \u{61c}\u{ad}\u{180e} & <b> \u{a0}nbsp,http://127.0.0.1:<HOSTILE>/,<NUM>,<NUM>,<NUM>,<NUM>,,203.0.113.9\u{1b}[2J",
            ],
            &[
                "<TS>,Evil[31mRed1m TXEN tag  & <b> \u{a0}nbsp,http://127.0.0.1:<HOSTILE>/,<NUM>,<NUM>,<NUM>,<NUM>,,203.0.113.9[2J",
            ],
        ),
        no_transfer("hostile_ui", HOSTILE, &[])
        .stderr(
            &[Why::Sanitized],
            &[
                "Selected server: Evil[31mRed1m \u{202e}TXEN\u{202c} \u{e0041}\u{e0042}tag \u{61c}\u{ad}\u{180e} & <b> \u{a0}nbsp [127.0.0.1]",
                "Sponsored by: Spon\u{202e}sor]0;title @ https://example.org",
                "You're testing from: 203.0.113.9[2J - Evil\u{202e}ISP",
            ],
            &[
                "Selected server: Evil[31mRed1m TXEN tag  & <b> \u{a0}nbsp [127.0.0.1]",
                "Sponsored by: Sponsor]0;title @ https://example.org",
                "You're testing from: 203.0.113.9[2J - EvilISP",
            ],
        ),
        no_transfer("hostile_debug", HOSTILE, &["--debug", "--simple"])
        .stderr(
            &[Why::Sanitized],
            &[
                "Testing against Evil[31mRed1m \u{202e}TXEN\u{202c} \u{e0041}\u{e0042}tag \u{61c}\u{ad}\u{180e} & <b> \u{a0}nbsp (http://127.0.0.1:<HOSTILE>/)",
                "IP info: 203.0.113.9[2J - Evil\u{202e}ISP",
                "Skipping ICMP for server Evil[31mRed1m \u{202e}TXEN\u{202c} \u{e0041}\u{e0042}tag \u{61c}\u{ad}\u{180e} & <b> \u{a0}nbsp, will use HTTP ping",
            ],
            &[
                "Testing against Evil[31mRed1m TXEN tag  & <b> \u{a0}nbsp (http://127.0.0.1:<HOSTILE>/)",
                "IP info: 203.0.113.9[2J - EvilISP",
                "Skipping ICMP for server Evil[31mRed1m TXEN tag  & <b> \u{a0}nbsp, will use HTTP ping",
            ],
        ),
    ]
}

/// A backend whose probe, getIP and telemetry answers are not what either
/// client can parse.
fn garbled() -> Vec<Case> {
    let telemetry = |name, path: &'static str| {
        listed(
            name,
            GARBLED,
            &[
                "--duration",
                "0",
                "--server",
                "3",
                "--no-download",
                "--no-upload",
                "--simple",
                "--share",
                "--telemetry-server",
                "http://127.0.0.1:@GARBLED@",
                "--telemetry-path",
                path,
            ],
        )
    };
    // The answers of the IP lookup, as the terminal shows them and as a report
    // and the debug lines do.
    let lookup = |name, server: &'static str, args: &[&'static str]| {
        let mut all = vec!["--duration", "0", "--server", server];
        all.extend(["--no-download", "--no-upload"]);
        all.extend_from_slice(args);
        listed(name, GARBLED, &all)
    };
    vec![
        lookup("getip_503", "12", &[]),
        lookup("getip_503_json", "12", &["--json"]),
        lookup("getip_error", "13", &[]),
        lookup("getip_error_json", "13", &["--json", "--debug"]),
        lookup("getip_text", "14", &[]),
        lookup("getip_text_csv", "14", &["--csv"]),
        lookup("getip_null", "16", &[]),
        lookup("getip_null_json", "16", &["--json"]),
        lookup("getip_list", "18", &[]),
        lookup("getip_list_json", "18", &["--json"]),
        lookup("getip_latin1_json", "17", &["--json", "--debug"]),
        lookup("getip_marked", "15", &[]),
        lookup("getip_marked_json", "15", &["--json", "--debug"]),
        lookup("garbled_getip", "1", &[]),
        listed(
            "garbled_getip_debug",
            GARBLED,
            &[
                "--duration", "0", "--server", "1", "--no-download", "--no-upload", "--debug",
                "--simple",
            ],
        )
        .stderr(
            &[Why::ErrorCauses],
            &[
                "Failed when parsing get IP result: invalid character '<' looking for beginning of value",
            ],
            &[
                "Failed when parsing get IP result: expected value at line 1 column 1",
            ],
        ),
        listed(
            "garbled_probe_debug",
            GARBLED,
            &[
                "--duration", "0", "--server", "2", "--no-download", "--no-upload", "--debug",
                "--simple",
            ],
        ),
        // A probe answer that breaks off: the status still decides, and only
        // a 200 is reported by the read that failed, in each client's words.
        listed("truncated_404_probe", GARBLED, &["--server", "4", "--json", "--debug"]),
        listed("stalled_404_probe", GARBLED, &["--timeout", "1", "--server", "5", "--json", "--debug"]),
        listed("truncated_probe", GARBLED, &["--server", "6", "--json", "--debug"])
        .stderr(
            &[Why::ErrorCauses],
            &[
                "Terminated due to error: Selected server Truncated probe (127.0.0.1) is not responding: reading the ping response: unexpected EOF",
            ],
            &[
                "Terminated due to error: Selected server Truncated probe (127.0.0.1) is not responding: reading the ping response: error reading a body from connection: end of file before message length reached",
            ],
        ),
        listed("stalled_probe", GARBLED, &["--timeout", "1", "--server", "7", "--json", "--debug"])
        .stderr(
            &[Why::ErrorCauses],
            &[
                // Go words this timeout in three ways, depending on which of
                // its parts notices it first.
                "Terminated due to error: Selected server Stalled probe (127.0.0.1) is not responding: reading the ping response: *",
            ],
            &[
                "Terminated due to error: Selected server Stalled probe (127.0.0.1) is not responding: reading the ping response: request timed out after 1s",
            ],
        ),
        listed("no_content_probe", GARBLED, &["--server", "8", "--json", "--debug"]),
        listed("chunked_404_probe", GARBLED, &["--server", "9", "--json", "--debug"]),
        listed("chunked_probe", GARBLED, &["--server", "10", "--json", "--debug"])
        .stderr(
            &[Why::ErrorCauses],
            &[
                "Terminated due to error: Selected server Chunked probe (127.0.0.1) is not responding: reading the ping response: unexpected EOF",
            ],
            &[
                "Terminated due to error: Selected server Chunked probe (127.0.0.1) is not responding: reading the ping response: error reading a body from connection: unexpected EOF during chunk size line",
            ],
        ),
        // Both read 512 bytes of a probe and quote them.
        listed("long_probe", GARBLED, &["--server", "11", "--json", "--debug"]),
        // A result has a share link only when the answer names its ID.
        telemetry("telemetry_500_id", "/telemetry-500-id.php"),
        telemetry("telemetry_500_page", "/telemetry-500-page.php"),
        telemetry("telemetry_marked", "/telemetry-marked.php"),
        telemetry("telemetry_no_id", "/telemetry-no-id.php"),
        telemetry("telemetry_error", "/telemetry-error.php"),
    ]
}

/// The texts the binary carries itself.
fn texts() -> Vec<Case> {
    vec![
        case("help", &["--help"]).view(View::HelpOptions)
        .stdout(
            &[Why::Http1Default, Why::NoProxy],
            &[
                "--http-version (default auto): HTTP VERSION for test servers: 1.1, 2, 3, or auto to switch to HTTP/3 when advertised and fall back if it fails. HTTP/3 needs https (see --secure) and is not used through an HTTP(S)_PROXY",
            ],
            &[
                "--http-version (default 1.1): HTTP VERSION for test servers: 1.1, 2, 3, or auto to switch to HTTP/3 when advertised and fall back if it fails. HTTP/3 needs https (see --secure)",
            ],
        ),
        case("version", &["--version"]).view(View::Version)
        .stdout(
            &[Why::VersionUrl],
            &[
                "https://github.com/librespeed/speedtest-cli",
            ],
            &[
                "https://github.com/librespeed/speedtest-cli-rust",
            ],
        ),
        case("version_v", &["-v"]).view(View::Version)
        .stdout(
            &[Why::VersionUrl],
            &[
                "https://github.com/librespeed/speedtest-cli",
            ],
            &[
                "https://github.com/librespeed/speedtest-cli-rust",
            ],
        ),
        case("version_upper_v", &["-V"]).view(View::Version)
        .stdout(
            &[Why::VersionUrl],
            &[
                "https://github.com/librespeed/speedtest-cli",
            ],
            &[
                "https://github.com/librespeed/speedtest-cli-rust",
            ],
        ),
    ]
}
