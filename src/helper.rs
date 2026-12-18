//! Runs the speed test against the selected servers and reports the results.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rand::RngExt;
use url::Url;

use crate::cli::Cli;
use crate::defs::server::{go_status_text, TransferOptions};
use crate::defs::{GetIPResult, RanOver, Server, TelemetryExtra, TelemetryLog, TelemetryServer};
use crate::http::{HttpClient, IpFamily};
use crate::output::Output;
use crate::report::{self, CSVReport, Client, JSONReport, ReportServer};
use crate::spinner::Spinner;
use crate::util::{go_duration, go_text, round2};
use crate::{output, write_debug, write_error, write_out, write_ui};

/// Renders an elapsed time the way the Go client logs one: `time.Duration`
/// rounded to the millisecond, so a phase reads `3.001s` rather than
/// `3.000841292s`.
fn go_duration_ms(d: Duration) -> String {
    go_duration(Duration::from_millis(
        (d.as_secs_f64() * 1000.0).round() as u64
    ))
}

/// Renders a rate for a debug line the way the report next to it renders one,
/// so the two can never disagree.
fn humanize_rate(mbps: f64, use_bytes: bool, use_mebi: bool) -> String {
    if use_bytes {
        humanize_mbps(mbps, use_mebi)
    } else {
        format!("{mbps:.2} Mbps")
    }
}

/// The number of pings used to measure latency and jitter during a test.
const PING_COUNT: usize = 10;

/// Everything the test needs that is not derived from the CLI struct directly.
pub struct TestContext<'a> {
    /// For the test servers, over `--http-version`.
    pub client: &'a HttpClient,
    /// For telemetry, which goes over auto whatever `--http-version` says, as
    /// the Go client sends it over its default protocols.
    pub control: &'a HttpClient,
    pub telemetry: &'a TelemetryServer,
    pub family: IpFamily,
    pub source: Option<IpAddr>,
    pub no_icmp: bool,
    pub out: Output,
}

/// Where the actual speed test happens.
pub async fn do_speed_test(
    cli: &Cli,
    servers: &[Server],
    ctx: &TestContext<'_>,
) -> anyhow::Result<()> {
    // With nothing to test the report would be empty, like when every server
    // is down (--server -1 with an empty list gets here).
    if servers.is_empty() {
        anyhow::bail!("No server to test: the server list is empty");
    }

    let out = ctx.out;
    if servers.len() > 1 {
        write_ui!(out, "Testing against {} servers\n", servers.len());
    }

    let delimiter = cli.csv_delimiter_byte()?;
    let mut reps_json: Vec<JSONReport> = Vec::new();
    let mut reps_csv: Vec<CSVReport> = Vec::new();
    // Each server that gave no result, and why: it did not answer its probe,
    // or its download or upload test failed.
    let mut down: Vec<DownServer> = Vec::new();

    // A blank line after each server when testing several.
    let separate = || {
        if servers.len() > 1 && !out.quiet {
            output::write_ui_blank();
        }
    };

    for current_server in servers {
        // Every server starts afresh, so the connections to the server tested
        // before, or to those probed to pick this one, are not kept open while
        // it is measured, whether the transfers worked or not.
        ctx.client.forget_connections();

        let tlog = TelemetryLog::new();
        tlog.set_level(ctx.telemetry.get_level());

        let hostname = match current_server.get_url() {
            Ok(url) => url.host_str().unwrap_or_default().to_string(),
            // A server with a wrong address or none fails its probe below.
            Err(_) => String::new(),
        };

        write_ui!(
            out,
            "Selected server: {} [{}]\n",
            output::sanitize(&current_server.name),
            output::sanitize(&hostname)
        );

        // The address as the list gave it: the URL parser would add the
        // trailing slash the Go client's line does not have.
        write_debug!(
            out,
            "Testing against {} ({})\n",
            output::sanitize(&current_server.name),
            output::sanitize(&current_server.server)
        );

        let sponsor_msg = current_server.sponsor(out);
        if !sponsor_msg.is_empty() {
            write_ui!(out, "Sponsored by: {}\n", output::sanitize(&sponsor_msg));
        }

        let status = current_server.is_up(out, ctx.client, &tlog).await;
        if let Some(why) = status.down_reason {
            let label = server_label(current_server, &hostname);
            write_ui!(
                out,
                "Selected server {label} is not responding at the moment, try again later\n"
            );
            separate();
            down.push(DownServer {
                server: label,
                reason: why,
                answered: false,
            });
            continue;
        }

        write_ui!(out, "Protocol: {}\n", status.protocol);
        write_debug!(out, "Fetching IP info\n");
        let isp_info = match current_server
            .get_ip_info(out, ctx.client, &tlog, &cli.distance)
            .await
        {
            Ok(i) => i,
            Err(e) => return Err(report_failure("Failed to get IP info", e)),
        };
        if !isp_info.processed_string.is_empty() {
            let from = output::sanitize(&isp_info.processed_string);
            write_ui!(out, "You're testing from: {from}\n");
            write_debug!(out, "IP info: {from}\n");
        }

        // Latency and jitter.
        let spinner = if out.quiet {
            None
        } else {
            Some(Spinner::start(out, "Pinging server...  ", String::new))
        };

        // The spinner is the only sign of progress, and it is not started in
        // silent mode, so --json, --csv and --simple runs otherwise show
        // nothing at all until they finish. Report each phase under --debug
        // instead, with the timings and counts the spinner cannot carry.
        write_debug!(
            out,
            "Ping test starting: {} pings, ICMP: {}\n",
            PING_COUNT,
            !ctx.no_icmp
        );
        out.stream_event(r#"{"event":"phase","phase":"ping"}"#);
        let ping_start = Instant::now();
        let ping_result = current_server
            .icmp_ping_and_jitter(
                out,
                ctx.client,
                &tlog,
                PING_COUNT,
                ctx.source,
                cli.interface.as_deref(),
                ctx.family,
                ctx.no_icmp,
            )
            .await;

        let (ping, jitter) = match ping_result {
            Ok(v) => v,
            Err(e) => {
                if let Some(s) = spinner {
                    s.stop("").await;
                }
                return Err(report_failure("Failed to get ping and jitter", e));
            }
        };

        write_debug!(
            out,
            "Ping test finished in {}: ping {ping:.2} ms, jitter {jitter:.2} ms\n",
            go_duration_ms(ping_start.elapsed())
        );

        if let Some(s) = spinner {
            s.stop(&format!("Ping: {ping:.2} ms\tJitter: {jitter:.2} ms\n"))
                .await;
        }

        let mut ran_over = RanOver::default();
        let opts = TransferOptions {
            out,
            use_bytes: cli.bytes,
            use_mebi: cli.mebibytes,
            requests: cli.concurrent as usize,
            chunks: cli.chunks as usize,
            upload_size: cli.upload_size as usize,
            no_prealloc: cli.no_pre_allocate,
            duration: Duration::from_secs(cli.duration),
            probe_redirected: status.redirected,
            probe_protocol: status.protocol,
        };

        // Download.
        let (download_value, bytes_read) = if cli.no_download {
            write_ui!(out, "Download test is disabled\n");
            write_debug!(out, "Download test skipped\n");
            (0.0, 0)
        } else {
            write_debug!(
                out,
                "Download test starting: {} stream(s), {} chunk(s), up to {}s\n",
                cli.concurrent,
                cli.chunks,
                cli.duration
            );
            out.stream_event(r#"{"event":"phase","phase":"download"}"#);
            let start = Instant::now();
            let result = current_server.download(ctx.client, &tlog, &opts).await;
            let (mbps, bytes, over) = match result {
                Ok(v) => v,
                Err(e) => {
                    // with one server the error that ends the run says it
                    if servers.len() > 1 {
                        write_error!("Failed to get download speed: {}\n", output::error_text(&e));
                    }
                    down.push(DownServer {
                        server: server_label(current_server, &hostname),
                        reason: output::error_text(&e),
                        answered: true,
                    });
                    separate();
                    continue;
                }
            };
            write_debug!(
                out,
                "Download test finished in {}: {}, {bytes} byte(s) received\n",
                go_duration_ms(start.elapsed()),
                humanize_rate(mbps, cli.bytes, cli.mebibytes)
            );
            ran_over.merge(over);
            (mbps, bytes)
        };

        // Upload.
        let (upload_value, bytes_written) = if cli.no_upload {
            write_ui!(out, "Upload test is disabled\n");
            write_debug!(out, "Upload test skipped\n");
            (0.0, 0)
        } else {
            write_debug!(
                out,
                "Upload test starting: {} stream(s), {} KiB per request, up to {}s\n",
                cli.concurrent,
                cli.upload_size,
                cli.duration
            );
            out.stream_event(r#"{"event":"phase","phase":"upload"}"#);
            let start = Instant::now();
            let result = current_server.upload(ctx.client, &tlog, &opts).await;
            let (mbps, bytes, over) = match result {
                Ok(v) => v,
                Err(e) => {
                    // with one server the error that ends the run says it
                    if servers.len() > 1 {
                        write_error!("Failed to get upload speed: {}\n", output::error_text(&e));
                    }
                    down.push(DownServer {
                        server: server_label(current_server, &hostname),
                        reason: output::error_text(&e),
                        answered: true,
                    });
                    separate();
                    continue;
                }
            };
            write_debug!(
                out,
                "Upload test finished in {}: {}, {bytes} byte(s) sent\n",
                go_duration_ms(start.elapsed()),
                humanize_rate(mbps, cli.bytes, cli.mebibytes)
            );
            ran_over.merge(over);
            (mbps, bytes)
        };

        // What the measurements ran over is reported, which can differ from
        // what the probe above saw: after a redirect, and in auto mode.
        let (protocol, tls) = match ran_over.summary() {
            Some((protocol, tls)) => {
                if protocol != status.protocol {
                    write_ui!(out, "Protocol used by the test: {protocol}\n");
                }
                (protocol, tls)
            }
            None => (status.protocol.to_string(), status.tls.clone()),
        };

        if cli.simple {
            if cli.bytes {
                write_out!(
                    "Ping:\t{ping:.2} ms\tJitter:\t{jitter:.2} ms\nDownload rate:\t{}\nUpload rate:\t{}\n",
                    humanize_mbps(download_value, cli.mebibytes),
                    humanize_mbps(upload_value, cli.mebibytes)
                );
            } else {
                write_out!(
                    "Ping:\t{ping:.2} ms\tJitter:\t{jitter:.2} ms\nDownload rate:\t{download_value:.2} Mbps\nUpload rate:\t{upload_value:.2} Mbps\n"
                );
            }
        }

        // Telemetry and share link.
        let mut share_link = String::new();
        if ctx.telemetry.get_level() > 0 {
            let extra = TelemetryExtra {
                server_name: current_server.name.clone(),
                extra: cli.telemetry_extra.clone().unwrap_or_default(),
            };

            match send_telemetry(
                ctx.control,
                ctx.telemetry,
                &isp_info,
                download_value,
                upload_value,
                ping,
                jitter,
                &tlog.contents(),
                &extra,
            )
            .await
            {
                Ok(link) => {
                    share_link = link.clone();
                    // Only goes to stdout when neither --json nor --csv is used.
                    if !cli.json && !cli.csv {
                        if cli.simple {
                            write_out!("Share your result: {link}\n");
                        } else {
                            write_ui!(out, "Share your result: {link}\n");
                        }
                    }
                }
                Err(e) => write_error!(
                    "Error when sending telemetry data: {}\n",
                    output::error_text(&e)
                ),
            }
        }

        // --csv takes precedence over --json, matching speedtest-cli.
        if cli.csv {
            // The text fields came off the wire; the report sanitizes and
            // defuses them as it renders them.
            reps_csv.push(CSVReport {
                timestamp: report::timestamp_now(),
                name: current_server.name.clone(),
                address: current_server.server.clone(),
                ping: round2(ping),
                jitter: round2(jitter),
                download: round2(download_value),
                upload: round2(upload_value),
                share: share_link.clone(),
                ip: isp_info.ip(),
            });
        } else if cli.json || cli.json_stream {
            let mut ip_info = isp_info.ip_info();
            ip_info.readme = String::new();
            ip_info.ip = isp_info.ip();

            reps_json.push(JSONReport {
                timestamp: report::timestamp_now(),
                server: ReportServer {
                    name: current_server.name.clone(),
                    url: current_server.server.clone(),
                },
                client: Client::new(ip_info),
                tls: tls.map(|t| report::TLSReport {
                    version: t.version,
                    cipher: t.cipher,
                }),
                protocol,
                bytes_sent: bytes_written,
                bytes_received: bytes_read,
                ping: round2(ping),
                jitter: round2(jitter),
                upload: round2(upload_value),
                download: round2(download_value),
                share: share_link,
            });
        }

        separate();
    }

    // No server gave a result: fail instead of printing an empty report, which
    // with exit status 0 would pass for a result. A server that got this far
    // was measured or is in `down`, every other path returns, so the report
    // has something in it whenever this lets the run through.
    if down.len() == servers.len() {
        return Err(none_responding(&down));
    }

    if cli.csv {
        match report::csv_rows(&reps_csv, delimiter) {
            Ok(s) => write_out!("{s}"),
            Err(e) => return Err(report_failure("Error generating CSV report", e)),
        }
    } else if cli.json_stream {
        // The reports are the same array --json prints, wrapped as the final
        // event so a consumer needs one parser for the whole stream.
        match report::to_go_json(&reps_json) {
            Ok(s) => out.stream_event(&format!(r#"{{"event":"result","reports":{s}}}"#)),
            Err(e) => return Err(report_failure("Error generating JSON report", e.into())),
        }
    } else if cli.json {
        match report::to_go_json(&reps_json) {
            // serde_json does not terminate its output, and a document that
            // ends mid-line makes a shell prompt land on top of it and leaves
            // line-oriented tools with an unterminated last line.
            Ok(s) => write_out!("{s}\n"),
            Err(e) => return Err(report_failure("Error generating JSON report", e.into())),
        }
    }

    Ok(())
}

/// Prints what failed and hands the error on, as the Go client does: the step
/// and its cause here, and the cause alone again as the reason the run ended.
fn report_failure(what: &str, e: anyhow::Error) -> anyhow::Error {
    write_error!("{what}: {}\n", output::error_text(&e));
    e
}

/// A selected server that gave no result.
struct DownServer {
    /// Name and host, ready to print.
    server: String,
    reason: String,
    /// Whether it answered its probe and then failed its download or upload
    /// test, rather than not answering at all.
    answered: bool,
}

/// A server's name and host as the errors name it.
fn server_label(server: &Server, hostname: &str) -> String {
    format!(
        "{} ({})",
        output::sanitize(&server.name),
        output::sanitize(hostname)
    )
}

/// The error for a run in which no server gave a result: each one and its
/// cause. A server that answered its probe did respond, so with one of those
/// among them the text speaks of results instead.
fn none_responding(down: &[DownServer]) -> anyhow::Error {
    let answered = down.iter().any(|d| d.answered);
    match down {
        [d] if answered => {
            anyhow::anyhow!("Selected server {} gave no result: {}", d.server, d.reason)
        }
        [d] => anyhow::anyhow!(
            "Selected server {} is not responding: {}",
            d.server,
            d.reason
        ),
        _ => {
            let causes = down
                .iter()
                .map(|d| format!("{}: {}", d.server, d.reason))
                .collect::<Vec<_>>()
                .join("; ");
            if answered {
                anyhow::anyhow!(
                    "None of the {} selected servers gave a result: {causes}",
                    down.len()
                )
            } else {
                anyhow::anyhow!(
                    "None of the {} selected servers is responding: {causes}",
                    down.len()
                )
            }
        }
    }
}

/// Sends the result to the telemetry server and returns the share link.
#[allow(clippy::too_many_arguments)]
async fn send_telemetry(
    client: &HttpClient,
    telemetry: &TelemetryServer,
    isp_info: &GetIPResult,
    download: f64,
    upload: f64,
    ping: f64,
    jitter: f64,
    logs: &str,
    extra: &TelemetryExtra,
) -> anyhow::Result<String> {
    let isp_json = serde_json::to_string(isp_info)?;
    let extra_json = serde_json::to_string(extra)?;

    let (content_type, body) = multipart_form(&[
        ("ispinfo", &isp_json),
        ("dl", &format!("{download:.2}")),
        ("ul", &format!("{upload:.2}")),
        ("ping", &format!("{ping:.2}")),
        ("jitter", &format!("{jitter:.2}")),
        ("log", logs),
        ("extra", &extra_json),
    ]);

    let telemetry_url = telemetry.get_path()?;
    let (status, response) = client
        .post_bytes(&telemetry_url, &content_type, body)
        .await?;
    if !status.is_success() {
        let text = go_status_text(status).unwrap_or_default();
        anyhow::bail!("telemetry server returned HTTP {} {text}", status.as_u16());
    }

    let response = go_text(&response);
    let mut result_url: Url = telemetry.get_share()?;
    result_url
        .query_pairs_mut()
        .append_pair("id", result_id(&response)?);
    Ok(result_url.to_string())
}

/// Takes the ID out of the `id 123` a telemetry server answers with once it has
/// stored a result. When it could not, the ID is missing or the answer is an
/// error text. PHP sends the byte order mark of its files ahead.
fn result_id(answer: &str) -> anyhow::Result<&str> {
    let mut fields = answer
        .strip_prefix('\u{feff}')
        .unwrap_or(answer)
        .split_whitespace();
    if let (Some("id"), Some(id), None) = (fields.next(), fields.next(), fields.next()) {
        return Ok(id);
    }
    // The body is whatever the telemetry server chose to send, and this error
    // is printed unconditionally, so it is sanitized and capped rather than
    // echoed whole.
    let shown: String = output::sanitize(answer).chars().take(200).collect();
    anyhow::bail!("server returned invalid response: {shown}")
}

/// Builds a `multipart/form-data` body, returning the content type and bytes.
fn multipart_form(fields: &[(&str, &str)]) -> (String, Bytes) {
    let boundary: String = {
        let mut rng = rand::rng();
        (0..60)
            .map(|_| char::from(b'a' + rng.random_range(0..26)))
            .collect()
    };

    let mut body: Vec<u8> = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(value.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

    (
        format!("multipart/form-data; boundary={boundary}"),
        Bytes::from(body),
    )
}

/// Renders a Mbps figure as a byte rate, for `--bytes --simple`.
pub fn humanize_mbps(mbps: f64, use_mebi: bool) -> String {
    let base: f64 = if use_mebi { 1024.0 } else { 1000.0 };
    let val = mbps * 125_000.0 / base / base;

    if val < 1.0 {
        let kb = val * base;
        if kb < 1.0 {
            format!("{:.2} bytes/s", kb * base)
        } else {
            format!("{kb:.2} KB/s")
        }
    } else if val > base {
        format!("{:.2} GB/s", val / base)
    } else {
        format!("{val:.2} MB/s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn humanize_mbps_matches_go() {
        for (mbps, mebi, want) in [
            (100.0, false, "12.50 MB/s"),
            (100.0, true, "11.92 MB/s"),
            (4.0, false, "500.00 KB/s"),
            (4.0, true, "488.28 KB/s"),
            (0.004, false, "500.00 bytes/s"),
            (0.004, true, "500.00 bytes/s"),
            (10000.0, false, "1.25 GB/s"),
            (10000.0, true, "1.16 GB/s"),
        ] {
            assert_eq!(humanize_mbps(mbps, mebi), want, "{mbps} Mbps, mebi {mebi}");
        }
    }

    #[test]
    fn a_result_id_needs_a_stored_result() {
        for answer in ["id 42", "id 42\n", "\u{feff}id 42"] {
            assert_eq!(result_id(answer).unwrap(), "42", "{answer:?}");
        }
        for (answer, shown) in [
            ("id ", "id "),
            ("error unavailable", "error unavailable"),
            ("id not found", "id not found"),
            ("id 42\n<br/>Warning", "id 42<br/>Warning"),
        ] {
            assert_eq!(
                result_id(answer).unwrap_err().to_string(),
                format!("server returned invalid response: {shown}")
            );
        }
    }

    #[test]
    fn multipart_form_is_well_formed() {
        let (ct, body) = multipart_form(&[("dl", "1.00")]);
        let boundary = ct.strip_prefix("multipart/form-data; boundary=").unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.starts_with(&format!("--{boundary}\r\n")));
        assert!(body.contains("Content-Disposition: form-data; name=\"dl\"\r\n\r\n1.00\r\n"));
        assert!(body.ends_with(&format!("--{boundary}--\r\n")));
    }
}
