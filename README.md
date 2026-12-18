# librespeed-cli (Rust)

[![CI](https://github.com/librespeed/speedtest-cli-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/librespeed/speedtest-cli-rust/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/librespeed-cli.svg)](https://crates.io/crates/librespeed-cli)
[![License](https://img.shields.io/crates/l/librespeed-cli.svg)](LICENSE)

Command line client for [LibreSpeed](https://github.com/librespeed/speedtest),
a Rust port of the Go [librespeed-cli](https://github.com/librespeed/speedtest-cli)
([issue #105](https://github.com/librespeed/speedtest-cli/issues/105)).

- Same protocol, options and output formats as the Go client.
- Works against any LibreSpeed backend, [Go](https://github.com/librespeed/speedtest-go)
  or [Rust](https://github.com/librespeed/speedtest-rust).
- Runs where Go does not, such as the 32-bit PowerPC in Turris 1.x routers.

## Install

| Where | How |
| --- | --- |
| OpenWrt | `apk add librespeed-cli-rust`, on 24.10 `opkg install librespeed-cli-rust` |
| Cargo | `cargo install --locked librespeed-cli` |
| Linux binaries | [Releases](https://github.com/librespeed/speedtest-cli-rust/releases) for x86_64, aarch64, armv7 and arm (musl) |
| From source | `cargo build --release`, the binary is `target/release/librespeed-cli` |

Set `SOURCE_DATE_EPOCH` for a reproducible build date in `--version`. A value
other than decimal seconds from 1970 to the end of 9999, an empty one included,
fails the build. It fixes only the date and does not make the binary
bit-for-bit reproducible, see [RELEASING.md](RELEASING.md#how-to-release).

The crate is published for the command. Its library exists so the binary, the
tests and the fuzz targets can share code, and its API can change in any
release, a minor or patch one included.

## Usage

```sh
# Test against the automatically selected fastest server
librespeed-cli

# Machine-readable output
librespeed-cli --json
librespeed-cli --csv --csv-header

# Pick servers explicitly
librespeed-cli --list
librespeed-cli --server 51 --server 94

# Use your own backend
librespeed-cli --server-json https://example.com/servers.json
librespeed-cli --local-json ./servers.json
cat servers.json | librespeed-cli --local-json -

# Bind the test to a specific egress path
librespeed-cli --source 192.0.2.10
librespeed-cli --interface eth1
librespeed-cli --fwmark 42          # Linux only
```

> [!TIP]
> `librespeed-cli --help` lists every option.

## TLS backends

| Feature | Crypto | Links against | Architectures |
| --- | --- | --- | --- |
| `rustls-tls` (default) | rustls + aws-lc-rs | nothing, static | what AWS-LC builds for, with assembly on x86, x86_64, aarch64, arm and ppc64le |
| `native-tls` | system OpenSSL | libopenssl | anything OpenSSL builds for |

```sh
cargo build --release --no-default-features --features native-tls,http2
```

HTTP/2 is the `http2` feature, on by default. `--no-default-features` drops it
as well, so name it again if HTTP/2 is wanted. A build without it is smaller,
stays on HTTP/1.1 under `--http-version auto` and refuses `--http-version 2`.

HTTP/3 is the `http3` feature, also on by default. It brings `http2` along and
needs `rustls-tls`, because quinn, the QUIC library, speaks TLS through rustls
only. A build without it refuses `--http-version 3`, and its `auto` never
leaves TCP.

The `rustls-tls` build compiles AWS-LC from the source its crate carries. If
it finds an installed AWS-LC through `OPENSSL_DIR` or pkg-config, it links
that one instead, and `AWS_LC_SYS_USE_SYSTEM=0` turns the search off.
Cross-compiling it with GCC 9.0 to 9.3, 10.0 or 10.1 needs
`CFLAGS=-fno-builtin-memcmp`. Those compilers get the builtin wrong
([GCC bug 95189](https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189)), and
aws-lc-sys can check for that only in a native build. `Cross.toml` sets both
for builds with `cross`.

> [!IMPORTANT]
> AWS-LC, the library behind `aws-lc-rs`, has assembly only for x86, x86_64,
> aarch64, arm and ppc64le. Elsewhere it runs portable C. On a slow core
> without crypto instructions that can cost enough throughput for a speed test
> to measure the CPU instead of the link, and the OpenSSL backend is the better
> choice there.
>
> One measurement, on the e500v2 of a Turris 1.x, from when rustls here still
> used `ring`: an HTTPS run against a backend negotiating AES-256-GCM reached
> 138 Mbps with OpenSSL and 37 Mbps with rustls. AES-128-GCM alone, with 8 KiB
> buffers, did 18.8 MB/s with OpenSSL and 8.5 MB/s with ring. `aws-lc-rs` has
> not been measured there. Other CPUs will give other numbers.

## OpenWrt and Turris

The Go client cannot run on 32-bit PowerPC, because Go targets only `ppc64` and
`ppc64le`. Rust reaches that hardware through the Tier 3 target
`powerpc-unknown-linux-muslspe`, so this port also covers Turris 1.x.

The OpenWrt package `librespeed-cli-rust` builds the `native-tls` backend with
`--no-default-features` and depends on `libopenssl`. That leaves HTTP/2 and
HTTP/3 out, as in the Turris build below, while a plain `cargo build` has both.

To build for Turris 1.x by hand:

```sh
cargo build --release --no-default-features --features native-tls \
  --target powerpc-unknown-linux-muslspe
```

A Tier 3 target has no prebuilt `std`, so this needs a nightly toolchain with
`-Z build-std`, which OpenWrt's Rust packaging arranges. Point the `openssl`
crate at the SDK's OpenSSL with `OPENSSL_DIR`, or let `pkg-config` find it
through the SDK environment.

## Parity with the Go client

Every option of the Go client is implemented, including telemetry and `--share`,
JSON and CSV reports, ICMP and HTTP ping, IPv4 and IPv6 forcing, source address,
interface and firewall mark binding, custom CA bundles and the server list
filters.

> [!NOTE]
> Agreement is a test, not a claim. `tests/parity` runs both binaries against
> the same backend and compares their output, error output and exit status.
> A difference that is not in the list below fails CI, and so does a listed one
> that went away.

| Compared | Result |
| --- | --- |
| Reports and errors | Same: `--list`, `--csv-header`, `--simple`, `--csv`, `--json`, `--json-stream`, the `--debug` lines, usage errors, error lines and the exit status of a failed run |
| `--help` | Every shared option reads the same. `--http-version` has its own default and says what this client supports |
| Only here | `--version` names this repository instead of the Go one |

## Differences from the Go implementation

The protocol, the options and the output formats match. These behaviours are
deliberately different.

### Security

- **Everything a server says is sanitized.** Server names, sponsors, addresses
  and the getIP answer lose their control characters, Unicode format characters
  such as bidi overrides and zero-width joiners, and the invisible tag block,
  in terminal, CSV and JSON output alike. The characters are removed, not
  escaped. Go cleans only C0, DEL and C1, and only in terminal output.
- **CSV formulas are defused.** A field starting with `=`, `+`, `-` or `@` gets
  a leading single quote, because spreadsheets evaluate what is left after
  unquoting.
- **Response sizes are capped.** Go reads a server list, a getIP answer and a
  telemetry reply whole. This client stops at 8 MiB for the first two and at
  64 KiB for the third. The cap bounds memory, not time, and `--timeout 0`
  leaves no time bound.
- **A redirect may not leave https for http.** It is an error here. Without
  `--secure`, Go follows it and leaves out the Referer, except in the upload
  test.
- **A request body is not sent on to another origin.** A 307 or 308 that would
  move the telemetry POST to another scheme, host or port is refused, because
  the POST carries the measurement, the client's address and its ISP. Go sends
  it on. A redirected request also carries no Referer.
- **User information in a URL is not sent.** `user:pass@` is dropped from
  every request. Go sends it as a Basic Authorization header.
- **TLS verification is stricter.** rustls rejects a self-signed certificate
  that is both the leaf and its own trust anchor, even with `--ca-cert`.
  A normal private CA works, and `--skip-cert-verify` covers the other case.

### Behaviour

- **Scheme-less server URLs with a port work.** `example.com:8080/backend`
  becomes an `http://` URL. Go takes `example.com` for the scheme, and
  `127.0.0.1:8080/` makes it reject the whole list.
- **A wrong address in a server list costs only that server.** The server
  counts as not responding and is shown without a host. Go refuses the whole
  list when it cannot parse one address in it, such as `http://[::1/`, even if
  another server is picked. An address that Go cannot parse but this client
  can, such as `http://example.com/%zz`, is measured.
- **`--interface` works on macOS** through `IP_BOUND_IF`. Go binds interfaces
  on Linux only. `--fwmark` stays Linux-only (`SO_MARK`).
- **An IPv6 `--source` pings over ICMP.** The target is looked up in the family
  of the source address. Go takes an IPv4 address of the server first, cannot
  send to it from an IPv6 source and uses HTTP pings instead.
- **Numbers the Go client cannot act on are refused.** A negative value,
  a duration or timeout past the `time.Duration` range, and a count, size or
  mark past 32 bits are out of range. A negative `--server` or `--exclude`
  is still taken, so `--server -1` tests every server as it does in Go.
- **CSV quoting follows the csv crate.** Only the delimiter, a quote or a line
  break causes quoting. Go also quotes a field that starts with a space or is
  exactly `\.`.
- **Error causes use this client's libraries' words.** The prefixes match Go,
  such as `Error when fetching server list:`. The cause after them, a refused
  connection or a JSON syntax error, reads differently.
- **HTTP/1.1 by default.** `--http-version` starts at `1.1` for the test
  servers, where Go starts at `auto`. Uploads to nginx over HTTP/2 measured
  about 30 % slower on 500 Mbit/s and 1 Gbit/s links with 10 to 20 ms of
  delay, in both clients. The server list and telemetry go over `auto` on TCP,
  as in Go.
- **HTTP/3 only in builds with `http3`.** A build without the feature, which
  every `native-tls` build is, refuses `--http-version 3`, its `auto` stays on
  HTTP/2 and HTTP/1.1, and `--help` says so. Go always has HTTP/3.
- **No TLS in the report over HTTP/3.** quinn does not say which cipher the
  handshake agreed on, so a test that ran over HTTP/3 has no `tls` in its JSON
  report. Go reports TLS 1.3 and the cipher.
- **A slow uplink can read higher over HTTP/3.** Both clients count what they
  send, and quinn sends more into a slow link than quic-go does. On a
  500 kbit/s uplink an upload over HTTP/3 read about 0.8 Mbit/s here and 0.5
  to 0.6 in Go. At 10 and 20 Mbit/s it read 5 to 10 % above Go.
- **The UDP receive buffer keeps to the system's limit.** Over HTTP/3 both
  clients ask for 7 MiB, because packets that find the buffer full are lost.
  As root on Linux Go also goes past `net.core.rmem_max`, which this client
  leaves to the administrator. Its default is 4 MiB since Linux 6.18 and about
  200 KiB before, where raising it can speed up a fast download.
- **`--http-version` also holds after a redirect.** A redirect to another host
  or port is followed over the version asked for. Go sends it over its
  default, so under `--http-version 1.1` a test redirected elsewhere can run
  over HTTP/2.
- **Proxy variables are not read.** `HTTPS_PROXY`, `HTTP_PROXY` and
  `NO_PROXY` change nothing, and every request goes straight to its server.
  Go sends the requests through the proxy they name.
- **A server URL's scheme keeps its case.** Go lowercases `HTTP://` when it
  parses the list. It also percent-encodes letters that are not ASCII, and it
  shows a missing address as `http:`, which is `http://` here.
- **An upload redirect is compared as a parsed URL.** The upload follows a
  redirect that stays on the listed host and port. Go compares the two as
  written, so it refuses `http://example.com:80` redirecting to
  `https://example.com`, or a host in another letter case. Both pass here.
- **A POSIX rule in `TZ` sets the clock.** With `TZ=CET-1CEST,M3.5.0,M10.5.0/3`
  the report timestamps and the telemetry log follow the rule, as 1.2.1 did.
  Go takes only a zone name or file from `TZ` and writes UTC for a rule.
- **The process exits rather than returning from `main`.** On 32-bit PowerPC
  musl, dropping the tokio runtime never finished and every run hung after its
  output. `main` ends with `process::exit(0)` as a workaround. Output is flushed
  as it is written, so nothing is lost.

### Command line

- **Go's command line quirks are not copied.** The command line is parsed by
  clap, so:
  - `-json` is not `--json`, and `--v` is not `-v`: long options take two
    dashes and short ones take one.
  - Short options can be joined, `-4v` for `-4 -v`. Go refuses that.
  - Numbers are decimal. Go reads `010` as 8 and accepts `0x10` and `1_000`.
  - An argument that is not an option is refused. Go ignores it, and every
    option after it.
  - An option other than `--server` and `--exclude` given twice is refused,
    and `--server 1,2` is not split into two servers. Go keeps the last value
    and splits the list.
  - A boolean option takes no value, so `--json=false` is refused.
  - `--csv-delimiter` must be one ASCII character other than `"`. Go uses the
    first character of a longer value.
  - `--help` is answered as soon as it is seen, even if an unknown option
    follows. Go reports the unknown option.
  - Rarer usage errors read differently: a repeated option, `--ipv4 -4`,
    `---list`, `--json-stream` with `--json` or `--csv`, and `--server` with
    `--exclude`.
  - A malformed or out-of-range `--server` or `--exclude` value ends in
    `parse error` or `value out of range`. Go prints strconv's message.

## Testing

```sh
cargo test
cargo clippy --all-targets
cargo fmt --check
```

| Suite | What it covers |
| --- | --- |
| `tests/integration.rs` | The whole flow against an in-process backend, with no network: server list, ping, download, upload, telemetry and every output mode |
| `tests/golden.rs` | Report rendering against data the Go standard library wrote |
| `tests/parity` | The differential test against the Go client |
| unit tests | Jitter, path joining, rounding, timestamps, CSV and JSON rendering, server list filters and URL schemes |

<details>
<summary>Running the parity test by hand</summary>

Without `LIBRESPEED_GO_BIN` the comparison is skipped and says why, so a plain
`cargo test` passes. CI sets it.

```sh
# GO_COMMIT is the commit tests/parity/cases.rs names. It is built with the Go
# version its go.mod names, as in CI. Another one can print some output differently.
git clone https://github.com/librespeed/speedtest-cli go-client
git -C go-client checkout "$GO_COMMIT"
(cd go-client && GOTOOLCHAIN=go$(go list -m -f '{{.GoVersion}}') go build -o librespeed-go .)
LIBRESPEED_GO_BIN=$PWD/go-client/librespeed-go cargo test --test parity
```

</details>

<details>
<summary>Regenerating the golden data</summary>

Only the recorded data is needed to run the test. Regenerating it needs Go:

```sh
go run tools/golden/main.go tests/data
```

</details>

## Releasing

[RELEASING.md](RELEASING.md) says when a release goes out, when one goes to
OpenWrt, how dependencies are kept up to date and how a tag becomes a release.

## License

GNU Lesser General Public License v3.0, the same as the Go implementation. See
[LICENSE](LICENSE).

- LibreSpeed, Copyright (C) 2016-2020 Federico Dossena
- librespeed-cli, Copyright (C) 2020 Maddie Zhan
