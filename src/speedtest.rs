//! Program flow: option handling, server list loading and server selection.

use std::io::Read as _;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use anyhow::Context as _;
use futures_util::stream::{self, StreamExt};

use crate::cli::Cli;
use crate::defs::{self, Server, TelemetryLog, TelemetryServer};
use crate::helper::{self, TestContext};
use crate::http::connector::resolve;
use crate::http::{BindOptions, HttpClient, HttpVersion, IpFamily, TlsConfig, TlsSettings};
use crate::output::Output;
use crate::report;
use crate::util::go_text;
use crate::{output, write_debug, write_error, write_out, write_ui};

/// The default remote server JSON URL.
const SERVER_LIST_URL: &str = "https://librespeed.org/backend-servers/servers.php";

const DEFAULT_TELEMETRY_LEVEL: &str = "basic";
const DEFAULT_TELEMETRY_SERVER: &str = "https://librespeed.org";
const DEFAULT_TELEMETRY_PATH: &str = "/results/telemetry.php";
const DEFAULT_TELEMETRY_SHARE: &str = "/results/";

/// The number of servers pinged in parallel during selection.
const PING_WORKERS: usize = 10;

/// Cap on a server list read from a file or stdin, so a runaway pipe cannot
/// exhaust memory on a router.
const MAX_LOCAL_JSON: u64 = 8 * 1024 * 1024;

/// The largest `--upload-size`, in KiB: the Go client's limit, the most whose
/// byte count fits an `i32`, just under 2 GiB. The same limit holds on every
/// system, so a value that works on one works on another.
const MAX_UPLOAD_SIZE: u32 = i32::MAX as u32 / 1024;

/// Which URL scheme the server list entries are forced to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ForceScheme {
    Nothing,
    Https,
    Http,
}

/// Handles the speed test(s).
pub async fn run(cli: &Cli) -> anyhow::Result<()> {
    // Decided once here and handed down, so nothing about this run reaches
    // the next one.
    let out = Output {
        debug: cli.debug,
        quiet: cli.silent(),
        stream: cli.json_stream,
    };

    if cli.version {
        print_version();
        return Ok(());
    }

    if cli.source.is_some() && cli.interface.is_some() {
        anyhow::bail!("incompatible options 'source' and 'interface'");
    }

    // These pairs contradict each other: only one address family and one
    // scheme can be forced, and --simple would print its lines into the JSON,
    // the CSV or the event stream.
    for (first, second, both) in [
        ("ipv4", "ipv6", cli.ipv4 && cli.ipv6),
        ("secure", "insecure", cli.secure && cli.insecure),
        ("simple", "json", cli.simple && cli.json),
        ("simple", "csv", cli.simple && cli.csv),
        ("simple", "json-stream", cli.simple && cli.json_stream),
    ] {
        if both {
            anyhow::bail!("incompatible options '{first}' and '{second}'");
        }
    }

    let delimiter = cli.csv_delimiter_byte()?;

    // If --csv-header is given, print the header and exit (same behavior as speedtest-cli).
    if cli.csv_header {
        write_out!("{}", report::csv_header(delimiter)?);
        return Ok(());
    }

    let telemetry = resolve_telemetry(cli)?;

    if cli.concurrent == 0 {
        write_error!("Concurrent requests cannot be lower than 1: 0 is given\n");
        anyhow::bail!("invalid concurrent requests setting");
    }

    // The upload payload is allocated in one piece of that many KiB. The size
    // is not used where there is no upload or no payload to allocate, and
    // neither where the run only lists the servers.
    if !cli.no_upload && !cli.no_pre_allocate && !cli.list {
        let size = cli.upload_size;
        if size < 1 {
            write_error!("Upload size cannot be lower than 1 KiB: {size} is given\n");
            anyhow::bail!("invalid upload size setting");
        }
        if size > MAX_UPLOAD_SIZE {
            write_error!(
                "Upload size cannot be more than {MAX_UPLOAD_SIZE} KiB: {size} is given\n"
            );
            anyhow::bail!("invalid upload size setting");
        }
    }

    // Read here rather than left to the TLS backend, so an unreadable bundle
    // is reported the way the Go client reports it: the error from opening
    // the file, after the prefix every other error gets.
    if let Some(path) = &cli.ca_cert {
        if let Err(e) = read_file(path, u64::MAX) {
            anyhow::bail!(e);
        }
    }
    // The bundle is parsed before --source and --http-version, as in the Go
    // client. The system trust store is loaded with the first client, after
    // them.
    let tls = TlsConfig::new(&TlsSettings {
        ca_cert: cli.ca_cert.as_deref(),
        skip_verify: cli.skip_cert_verify,
    })?;

    let family = match (cli.ipv4, cli.ipv6) {
        (true, _) => IpFamily::V4,
        (_, true) => IpFamily::V6,
        _ => IpFamily::Any,
    };

    let source = match &cli.source {
        Some(s) => Some(parse_source(out, s, family).await?),
        None => None,
    };

    let mut no_icmp = cli.no_icmp;
    let bind = BindOptions {
        source,
        interface: cli.interface.clone(),
        fwmark: cli.fwmark,
        family,
    };
    if cli.interface.is_some() || cli.fwmark > 0 {
        bind.validate()?;
        // ICMP ping does not support interface binding.
        no_icmp = true;
    }

    // Checked where the Go client checks it, as it builds its transport.
    let version = HttpVersion::parse(&cli.http_version)?;
    let timeout = Duration::from_secs(cli.timeout);
    let concurrent = cli.concurrent as usize;
    // --http-version is for the test servers. The server list and telemetry
    // go over auto on TCP, as the Go client sends them over its default
    // protocols, never over HTTP/3.
    let control = HttpClient::new(
        bind.clone(),
        &tls,
        HttpVersion::Auto,
        timeout,
        concurrent,
        &defs::user_agent(),
    )?;
    let client = HttpClient::new(
        bind.clone(),
        &tls,
        version,
        timeout,
        concurrent,
        &defs::user_agent(),
    )?
    .for_test_servers(bind, &tls, out)?;

    // No scheme is forced by default; --secure forces https, --insecure forces http.
    let force_scheme = if cli.secure {
        ForceScheme::Https
    } else if cli.insecure {
        ForceScheme::Http
    } else {
        ForceScheme::Nothing
    };

    let servers = match load_servers(out, cli, &control, force_scheme).await {
        Ok(servers) => servers,
        Err(e) => {
            write_error!(
                "Error when fetching server list: {}\n",
                output::error_text(&e)
            );
            return Err(e);
        }
    };

    // If --list is given, list all the servers fetched and exit.
    if cli.list {
        for svr in &servers {
            let sponsor = svr.sponsor(out);
            let sponsor_msg = if sponsor.is_empty() {
                String::new()
            } else {
                format!(" [Sponsor: {}]", output::sanitize(&sponsor))
            };
            // --list goes to stdout, so a newline smuggled into a server name
            // would forge an entry for anything parsing it.
            write_out!(
                "{}: {} ({}) {}\n",
                svr.id,
                output::sanitize(&svr.name),
                output::sanitize(&svr.server),
                sponsor_msg
            );
        }
        return Ok(());
    }

    let ctx = TestContext {
        client: &client,
        control: &control,
        telemetry: &telemetry,
        family,
        source,
        no_icmp,
        out,
    };

    // If --server is given, test against all of them.
    if !cli.server.is_empty() {
        return helper::do_speed_test(cli, &servers, &ctx).await;
    }

    // Otherwise select the fastest server from the list.
    write_ui!(out, "Selecting the fastest server based on ping\n");

    let ping_list = ping_all(&servers, &ctx).await;
    if ping_list.is_empty() {
        output::fatal("No server is currently available, please try again later.");
    }

    let (best_idx, _) = ping_list
        .iter()
        .filter(|(_, ping)| *ping > 0.0)
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .or_else(|| ping_list.first())
        .copied()
        .expect("ping list is not empty");

    helper::do_speed_test(cli, std::slice::from_ref(&servers[best_idx]), &ctx).await
}

fn print_version() {
    // The revision is carried when it is known, which is what tells two builds
    // of the same version apart. A release tarball has no git metadata and no
    // packager-supplied revision, and there the line reads exactly as the Go
    // client's does.
    if defs::REVISION == "unknown" {
        write_out!(
            "{} {} (built on {})\n",
            defs::PROG_NAME,
            defs::PROG_VERSION,
            defs::BUILD_DATE
        );
    } else {
        write_out!(
            "{} {} ({}, built on {})\n",
            defs::PROG_NAME,
            defs::PROG_VERSION,
            defs::REVISION,
            defs::BUILD_DATE
        );
    }
    write_out!("{}\n", env!("CARGO_PKG_REPOSITORY"));
    write_out!("Licensed under GNU Lesser General Public License v3.0\n");
    write_out!("LibreSpeed\tCopyright (C) 2016-2020 Federico Dossena\n");
    write_out!("librespeed-cli\tCopyright (C) 2020 Maddie Zhan\n");
}

/// Reads telemetry settings if --share or any --telemetry option is given.
fn resolve_telemetry(cli: &Cli) -> anyhow::Result<TelemetryServer> {
    let any_telemetry_option = cli.telemetry_json.is_some()
        || cli.telemetry_level.is_some()
        || cli.telemetry_server.is_some()
        || cli.telemetry_path.is_some()
        || cli.telemetry_share.is_some();

    let mut telemetry = TelemetryServer::default();
    if !cli.share && !any_telemetry_option {
        return Ok(telemetry);
    }

    if let Some(path) = &cli.telemetry_json {
        // A readable line naming the file, then the error on its own as the
        // reason the run ended, as the Go client reports both.
        let b = read_file(path, u64::MAX).map_err(|e| {
            write_error!("Cannot read {path}: {e}\n");
            anyhow::anyhow!(e)
        })?;
        telemetry = serde_json::from_slice(&b).map_err(|e| {
            write_error!("Error parsing {path}: {e}\n");
            anyhow::anyhow!(e)
        })?;
    }

    // The options win over the file.
    apply_default(
        &mut telemetry.level,
        &cli.telemetry_level,
        DEFAULT_TELEMETRY_LEVEL,
    );
    // An unknown level would count as disabled and share nothing.
    if !defs::telemetry::LEVELS.contains(&telemetry.level.as_str()) {
        output::fatal(format!("Unsupported telemetry level: {}", telemetry.level));
    }
    apply_default(
        &mut telemetry.server,
        &cli.telemetry_server,
        DEFAULT_TELEMETRY_SERVER,
    );
    apply_default(
        &mut telemetry.path,
        &cli.telemetry_path,
        DEFAULT_TELEMETRY_PATH,
    );
    apply_default(
        &mut telemetry.share,
        &cli.telemetry_share,
        DEFAULT_TELEMETRY_SHARE,
    );

    Ok(telemetry)
}

fn apply_default(field: &mut String, flag: &Option<String>, default: &str) {
    match flag {
        Some(v) => *field = v.clone(),
        None => {
            if field.is_empty() {
                *field = default.to_string();
            }
        }
    }
}

/// Parses `--source` into an address of the requested family.
async fn parse_source(out: Output, src: &str, family: IpFamily) -> anyhow::Result<IpAddr> {
    if let Ok(ip) = IpAddr::from_str(src) {
        let ok = match family {
            IpFamily::Any => true,
            IpFamily::V4 => ip.is_ipv4(),
            IpFamily::V6 => ip.is_ipv6(),
        };
        if !ok {
            let want = if family == IpFamily::V6 {
                "IPv6"
            } else {
                "IPv4"
            };
            anyhow::bail!("Address {src} is not a valid {want} address");
        }
        write_debug!(out, "Using {src} as source IP\n");
        return Ok(ip);
    }

    match resolve(src, 0, family).await {
        Ok(addrs) => {
            let ip = addrs[0].ip();
            write_debug!(out, "Using {ip} as source IP\n");
            Ok(ip)
        }
        Err(e) => Err(anyhow::Error::new(e).context("Error parsing source IP")),
    }
}

/// Loads the server list from the configured source.
async fn load_servers(
    out: Output,
    cli: &Cli,
    client: &HttpClient,
    force_scheme: ForceScheme,
) -> anyhow::Result<Vec<Server>> {
    let filter = !cli.list;

    let raw = match &cli.local_json {
        Some(path) if path == "-" => {
            write_ui!(out, "Using local JSON server list from stdin\n");
            let mut buf = Vec::new();
            std::io::Read::take(std::io::stdin(), MAX_LOCAL_JSON + 1)
                .read_to_end(&mut buf)
                .context("cannot read server list from stdin")?;
            if buf.len() as u64 > MAX_LOCAL_JSON {
                anyhow::bail!("server list from stdin exceeds {MAX_LOCAL_JSON} bytes");
            }
            bytes::Bytes::from(buf)
        }
        Some(path) => {
            write_ui!(out, "Using local JSON server list: {path}\n");
            bytes::Bytes::from(read_file(path, MAX_LOCAL_JSON).map_err(|e| anyhow::anyhow!(e))?)
        }
        None => {
            let server_url = cli.server_json.as_deref().unwrap_or(SERVER_LIST_URL);
            write_ui!(out, "Retrieving server list from {server_url}\n");

            // The whole load is retried, not just the request: a list that
            // arrives but does not parse, or holds none of the requested
            // servers, sends the Go client to the discovery endpoint too.
            return match fetch_servers(client, server_url, cli, force_scheme, filter).await {
                Ok(servers) => Ok(servers),
                Err(_) => {
                    // The discovery endpoint lives at the site root; appending
                    // it to the full list URL would ask for
                    // .../servers.php/.well-known/librespeed, which can never
                    // answer. Build the retry from the origin instead.
                    let retry = url::Url::parse(server_url)
                        .map(|u| {
                            format!(
                                "{}/.well-known/librespeed",
                                u.origin().ascii_serialization()
                            )
                        })
                        .unwrap_or_else(|_| format!("{server_url}/.well-known/librespeed"));

                    write_ui!(out, "Retry with /.well-known/librespeed\n");
                    fetch_servers(client, &retry, cli, force_scheme, filter).await
                }
            };
        }
    };

    let servers = parse_servers(&raw)?;

    preprocess_servers(servers, force_scheme, &cli.exclude, &cli.server, filter)
}

/// Parses a server list as the Go client does. A null leaves what it stands
/// for empty, be it a field, a server or the list.
///
/// A list in UTF-8 is parsed where it is, so it is not held twice. The copy of
/// any other takes at most three times its size.
pub fn parse_servers(raw: &[u8]) -> serde_json::Result<Vec<Server>> {
    let servers: Option<Vec<Option<Server>>> = serde_json::from_str(&go_text(raw))?;
    let servers = servers.unwrap_or_default().into_iter();
    Ok(servers.map(Option::unwrap_or_default).collect())
}

/// Fetches a server list and applies the scheme rules and filters to it.
async fn fetch_servers(
    client: &HttpClient,
    url: &str,
    cli: &Cli,
    force_scheme: ForceScheme,
    filter: bool,
) -> anyhow::Result<Vec<Server>> {
    let url = url::Url::parse(url).with_context(|| format!("invalid server list URL: {url}"))?;
    let (status, body) = client.get_bytes(&url).await?;
    if !status.is_success() {
        anyhow::bail!("server list request returned HTTP {status}");
    }
    let servers = parse_servers(&body)?;
    preprocess_servers(servers, force_scheme, &cli.exclude, &cli.server, filter)
}

/// Rewrites a server URL's scheme, as Go's `url.URL.Scheme` assignment does.
pub fn apply_scheme(raw: &str, force: ForceScheme) -> String {
    let (scheme, rest) = match raw.find("://") {
        Some(i) => (Some(&raw[..i]), &raw[i + 3..]),
        None => (None, raw),
    };

    let new_scheme = match force {
        ForceScheme::Https => "https",
        ForceScheme::Http => "http",
        // If no scheme is defined and none is forced, default to http.
        ForceScheme::Nothing => scheme.unwrap_or("http"),
    };

    format!("{new_scheme}://{rest}")
}

/// Applies the scheme rules and the --server / --exclude filters.
pub fn preprocess_servers(
    mut servers: Vec<Server>,
    force_scheme: ForceScheme,
    excludes: &[i64],
    specific: &[i64],
    filter: bool,
) -> anyhow::Result<Vec<Server>> {
    if !excludes.is_empty() && !specific.is_empty() {
        anyhow::bail!("either --exclude or --server can be used");
    }

    for server in &mut servers {
        server.server = apply_scheme(&server.server, force_scheme);
    }

    if !filter {
        return Ok(servers);
    }

    if !excludes.is_empty() {
        return Ok(servers
            .into_iter()
            .filter(|s| !excludes.contains(&s.id))
            .collect());
    }

    // The special value -1 tests every server.
    if !specific.is_empty() && !specific.contains(&-1) {
        let ret: Vec<Server> = servers
            .into_iter()
            .filter(|s| specific.contains(&s.id))
            .collect();
        if ret.is_empty() {
            // Space separated, the way Go prints a slice of ints.
            let ids: Vec<String> = specific.iter().map(i64::to_string).collect();
            anyhow::bail!("specified server(s) not found: [{}]", ids.join(" "));
        }
        return Ok(ret);
    }

    Ok(servers)
}

/// Pings every server, returning `(index, ping)` for those that responded.
async fn ping_all(servers: &[Server], ctx: &TestContext<'_>) -> Vec<(usize, f64)> {
    let out = ctx.out;
    stream::iter(servers.iter().enumerate())
        .map(|(idx, server)| async move {
            let tlog = TelemetryLog::new();

            let hostname = match server.get_url() {
                Ok(u) => u.host_str().unwrap_or_default().to_string(),
                Err(_) => {
                    write_debug!(
                        out,
                        "Server URL is invalid for {} ({}), skipping\n",
                        output::sanitize(&server.name),
                        output::sanitize(&server.server)
                    );
                    return None;
                }
            };

            // Check the server is up before spending time on a ping.
            if !server.is_up(out, ctx.client, &tlog).await.up() {
                write_debug!(
                    out,
                    "Server {} ({}) doesn't seem to be up, skipping\n",
                    output::sanitize(&server.name),
                    output::sanitize(&hostname)
                );
                return None;
            }

            match server
                .icmp_ping_and_jitter(
                    out,
                    ctx.client,
                    &tlog,
                    1,
                    ctx.source,
                    None,
                    ctx.family,
                    ctx.no_icmp,
                )
                .await
            {
                Ok((ping, _)) => Some((idx, ping)),
                Err(_) => {
                    write_debug!(
                        out,
                        "Can't ping server {} ({}), skipping\n",
                        output::sanitize(&server.name),
                        output::sanitize(&hostname)
                    );
                    None
                }
            }
        })
        .buffer_unordered(PING_WORKERS)
        .filter_map(|r| async move { r })
        .collect()
        .await
}

/// Reads a file of at most `cap` bytes, reporting a failure the way Go's `os`
/// package words it: the operation, the path and the system's message.
fn read_file(path: impl AsRef<std::path::Path>, cap: u64) -> Result<Vec<u8>, String> {
    let path = path.as_ref();
    let shown = path.display();
    let file = std::fs::File::open(path).map_err(|e| format!("open {shown}: {}", go_io(&e)))?;

    let mut buf = Vec::new();
    std::io::Read::take(file, cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {shown}: {}", go_io(&e)))?;
    if buf.len() as u64 > cap {
        return Err(format!("{shown} exceeds {cap} bytes"));
    }
    Ok(buf)
}

/// An I/O error's message without the code Rust appends, lower-cased on Unix
/// where Go's own table of system messages is.
fn go_io(e: &std::io::Error) -> String {
    let text = e.to_string();
    let text = text.split(" (os error ").next().unwrap_or_default();
    if cfg!(unix) {
        let mut chars = text.chars();
        chars.next().map_or_else(String::new, |first| {
            first.to_lowercase().collect::<String>() + chars.as_str()
        })
    } else {
        text.to_string()
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    use serde_json::{json, Value};

    fn server(id: i64, url: &str) -> Server {
        Server {
            id,
            server: url.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn scheme_is_forced_when_requested() {
        assert_eq!(
            apply_scheme("http://example.com", ForceScheme::Https),
            "https://example.com"
        );
        assert_eq!(
            apply_scheme("https://example.com", ForceScheme::Http),
            "http://example.com"
        );
    }

    #[test]
    fn scheme_defaults_to_http_when_absent() {
        assert_eq!(
            apply_scheme("example.com/backend", ForceScheme::Nothing),
            "http://example.com/backend"
        );
        assert_eq!(
            apply_scheme("https://example.com", ForceScheme::Nothing),
            "https://example.com"
        );
    }

    #[test]
    fn exclude_removes_listed_servers() {
        let servers = vec![server(1, "https://a"), server(2, "https://b")];
        let out = preprocess_servers(servers, ForceScheme::Nothing, &[1], &[], true).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, 2);
    }

    #[test]
    fn specific_keeps_only_listed_servers() {
        let servers = vec![server(1, "https://a"), server(2, "https://b")];
        let out = preprocess_servers(servers, ForceScheme::Nothing, &[], &[2], true).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, 2);
    }

    #[test]
    fn specific_minus_one_keeps_everything() {
        let servers = vec![server(1, "https://a"), server(2, "https://b")];
        let out = preprocess_servers(servers, ForceScheme::Nothing, &[], &[-1], true).unwrap();
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn unknown_specific_server_is_an_error() {
        let servers = vec![server(1, "https://a")];
        assert!(preprocess_servers(servers, ForceScheme::Nothing, &[], &[99], true).is_err());
    }

    #[test]
    fn exclude_and_server_are_mutually_exclusive() {
        let servers = vec![server(1, "https://a")];
        assert!(preprocess_servers(servers, ForceScheme::Nothing, &[1], &[2], true).is_err());
    }

    #[test]
    fn list_mode_skips_filtering() {
        let servers = vec![server(1, "https://a"), server(2, "https://b")];
        let out = preprocess_servers(servers, ForceScheme::Nothing, &[], &[2], false).unwrap();
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn unknown_specific_servers_are_listed_the_way_go_prints_a_slice() {
        let servers = vec![server(1, "https://a")];
        let err =
            preprocess_servers(servers, ForceScheme::Nothing, &[], &[99, 98], true).unwrap_err();
        assert_eq!(err.to_string(), "specified server(s) not found: [99 98]");
    }

    /// The results go where they go without the empty options, be that nowhere,
    /// the default server or one of the user's own.
    #[test]
    fn empty_telemetry_options_do_not_change_where_the_results_go() {
        const DEFAULT: Option<&str> = Some("https://librespeed.org/results/telemetry.php");
        const OWN: Option<&str> = Some("https://speed.example/results/telemetry.php");
        let file = std::env::temp_dir().join(format!("librespeed-own-{}", std::process::id()));
        std::fs::write(&file, r#"{"server":"https://speed.example"}"#).unwrap();
        let own_file = format!("--telemetry-json={}", file.display());

        for (given, target) in [
            (&[][..], None),
            (&["--telemetry-extra=hello"], None),
            (&["--share", "--telemetry-level=disabled"], None),
            (&["--share"], DEFAULT),
            (&["--telemetry-level=basic"], DEFAULT),
            (&["--telemetry-server=https://speed.example"], OWN),
            (&[own_file.as_str()], OWN),
        ] {
            // An option can be given only once.
            let empty: Vec<String> = ["json", "level", "server", "path", "share", "extra"]
                .map(|name| format!("--telemetry-{name}="))
                .into_iter()
                .filter(|option| !given.iter().any(|arg| arg.starts_with(option)))
                .collect();
            let empty: Vec<&str> = empty.iter().map(String::as_str).collect();
            for added in empty.chunks(1).chain([&[][..], &empty]) {
                let args = [&["librespeed-cli"], given, added].concat();
                let cli = Cli::try_parse_from(&args).unwrap().without_empty_values();
                let telemetry = resolve_telemetry(&cli).unwrap();
                let sent_to = (telemetry.get_level() > 0).then(|| telemetry.get_path().unwrap());
                assert_eq!(sent_to.as_ref().map(url::Url::as_str), target, "{args:?}");
            }
        }
        std::fs::remove_file(file).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn file_errors_read_the_way_gos_do() {
        assert_eq!(
            read_file("/nonexistent/librespeed-cli", u64::MAX).unwrap_err(),
            "open /nonexistent/librespeed-cli: no such file or directory"
        );
    }

    /// A server with another value in every field.
    fn full_server() -> Value {
        json!({
            "id": 7, "name": "a", "server": "b", "dlURL": "c", "ulURL": "d", "pingURL": "e",
            "getIpURL": "f", "sponsorName": "g", "sponsorURL": "h",
        })
    }

    fn read(list: &str) -> Value {
        let servers = parse_servers(list.as_bytes()).expect("should parse");
        serde_json::to_value(servers).unwrap()
    }

    // The Go client leaves what a null stands for empty and goes on.
    #[test]
    fn a_null_in_the_server_list_reads_as_empty() {
        let full = full_server();
        for key in full.as_object().unwrap().keys() {
            let (mut given, mut want) = (full.clone(), full.clone());
            given[key] = Value::Null;
            want[key] = if key == "id" { json!(0) } else { json!("") };
            let list = json!([given, full]).to_string();
            assert_eq!(read(&list), json!([want, full]), "{key}");
        }
        let list = json!([null, full]).to_string();
        assert_eq!(read(&list), json!([Server::default(), full]));
        assert_eq!(read("null"), json!([]));
    }

    #[test]
    fn a_key_of_the_server_list_matches_in_any_letter_case() {
        let full = full_server();
        for key in full.as_object().unwrap().keys() {
            let (first, rest) = key.split_at(1);
            for other in [
                key.to_lowercase(),
                key.to_uppercase(),
                first.to_uppercase() + rest,
                key.replace("URL", "Url"),
            ] {
                let mut given = full.clone();
                let value = given.as_object_mut().unwrap().remove(key).unwrap();
                given[&other] = value;
                assert_eq!(read(&json!([given]).to_string()), json!([full]), "{other}");
            }
        }
        // To Go the long s is an s, and the dotless i is not an i.
        let servers = read("[{\"\u{17f}erver\":\"b\",\"\u{131}d\":7}]");
        assert_eq!(servers[0]["server"], "b");
        assert_eq!(servers[0]["id"], 0);
    }

    // To the Go client the last one counts, unless it is a null.
    #[test]
    fn a_repeated_key_of_the_server_list_is_read() {
        for (server, id, name) in [
            (r#"{"id":1,"id":2,"name":"a","name":"b"}"#, 2, "b"),
            (r#"{"id":1,"ID":2,"name":"a","Name":"b"}"#, 2, "b"),
            (r#"{"ID":1,"id":2,"Name":"a","name":"b"}"#, 2, "b"),
            (r#"{"id":2,"Id":null,"name":"b","NAME":null}"#, 2, "b"),
        ] {
            let servers = read(&format!("[{server}]"));
            assert_eq!(servers[0]["id"], id, "{server}");
            assert_eq!(servers[0]["name"], name, "{server}");
        }
    }

    #[test]
    fn a_server_list_that_go_refuses_is_refused() {
        for list in [
            r#"[{"name":5}]"#,
            r#"[{"name":"x","Name":5}]"#,
            r#"[{"name":{}}]"#,
            r#"[{"id":"5"}]"#,
            r#"[{"id":5.0}]"#,
            r#"["x"]"#,
            "[[1]]",
            r#"{"id":1}"#,
            "\u{feff}[]",
            "[{},]",
            "[] x",
            "",
        ] {
            assert!(parse_servers(list.as_bytes()).is_err(), "{list}");
        }
    }
}
