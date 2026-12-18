//! Core data types shared by the speed test.

pub mod bytes_counter;
pub mod ran_over;
pub mod server;
pub mod telemetry;

pub use ran_over::RanOver;
pub use server::Server;
pub use telemetry::{TelemetryExtra, TelemetryLog, TelemetryServer};

use std::net::{IpAddr, SocketAddrV4};

use serde::{Deserialize, Serialize};

/// The program name, as reported by `--version`.
pub const PROG_NAME: &str = "librespeed-cli";

/// The name reported in the User-Agent header.
///
/// The Go client sends `librespeed-cli`, and this binary installs under that
/// same name, so sharing its User-Agent would leave a server's telemetry unable
/// to tell the two implementations apart. This matches the repository and
/// package name instead.
pub const UA_NAME: &str = "librespeed-cli-rust";

/// The program version.
pub const PROG_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// The build date, filled in by `build.rs`.
pub const BUILD_DATE: &str = env!("LIBRESPEED_BUILD_DATE");

/// The source revision, filled in by `build.rs`.
pub const REVISION: &str = env!("LIBRESPEED_REVISION");

/// The User-Agent sent with every request.
///
/// The platform is named as well as the program, the way a browser does. A
/// server's telemetry stores this header already, so reporting the operating
/// system and architecture is what lets an operator tell which kinds of machine
/// are measuring against them without changing what the client sends.
///
/// It stays coarse on purpose: the kernel version or the hostname would
/// identify the machine rather than describe it.
pub fn user_agent() -> String {
    format!(
        "{UA_NAME}/{PROG_VERSION} ({}; {})",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

/// The JSON returned by a backend server's `getIP.php` endpoint.
#[derive(Debug, Default, Clone, Serialize)]
pub struct GetIPResult {
    #[serde(rename = "processedString")]
    pub processed_string: String,
    // Kept verbatim rather than typed: a backend with ISP detection disabled
    // answers with an empty string here rather than an object, so a typed
    // field would reject the whole document and lose processedString with it.
    // Telemetry also sends this document back, and it should report what the
    // backend originally said, not this client's re-encoding of it. The typed
    // view is available through ip_info().
    #[serde(rename = "rawIspInfo")]
    pub raw_isp_info: serde_json::Value,
}

/// Reads the answer from an object only, as the Go client does. The derived
/// code would take a list as well. A processedString that is not text changes
/// nothing, and the fields the client does not know are skipped.
impl<'de> Deserialize<'de> for GetIPResult {
    fn deserialize<D: serde::Deserializer<'de>>(object: D) -> Result<Self, D::Error> {
        use serde::de::{IgnoredAny, MapAccess, Visitor};

        struct AnswerVisitor;

        impl<'de> Visitor<'de> for AnswerVisitor {
            type Value = GetIPResult;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<GetIPResult, A::Error> {
                let mut answer = GetIPResult::default();
                while let Some(key) = object.next_key::<String>()? {
                    match key.as_str() {
                        "processedString" => {
                            if let serde_json::Value::String(text) = object.next_value()? {
                                answer.processed_string = text;
                            }
                        }
                        "rawIspInfo" => answer.raw_isp_info = object.next_value()?,
                        _ => {
                            object.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(answer)
            }
        }

        object.deserialize_map(AnswerVisitor)
    }
}

impl GetIPResult {
    /// The typed view of rawIspInfo. Anything that is not an object -- an
    /// empty string, null, or an absent field -- reads as no ISP information,
    /// which is also what the Go client settles on.
    pub fn ip_info(&self) -> IPInfoResponse {
        // A field that is missing or not text is empty.
        let field = |key| {
            let text = self.raw_isp_info[key].as_str();
            text.unwrap_or_default().to_string()
        };
        // Current backends use as_name, while older ones use org. It is read
        // here and never serialized back out.
        let mut organization = field("org");
        if organization.is_empty() {
            organization = field("as_name");
        }

        IPInfoResponse {
            ip: field("ip"),
            hostname: field("hostname"),
            city: field("city"),
            region: field("region"),
            country: field("country"),
            location: field("loc"),
            organization,
            postal: field("postal"),
            timezone: field("timezone"),
            readme: field("readme"),
        }
    }

    /// The client address this measurement was made from.
    ///
    /// Taken from rawIspInfo when present, but a backend with ISP detection
    /// disabled puts the address only in processedString -- bare, or at the
    /// start of `<address> - <ISP>` -- so the one it begins with stands in.
    /// The report carries this field, and it is what lets a consumer tell an
    /// IPv4 measurement from an IPv6 one.
    pub fn ip(&self) -> String {
        let from_raw = self.ip_info().ip;
        if !from_raw.is_empty() {
            return from_raw;
        }

        leading_address(&self.processed_string)
            .unwrap_or_default()
            .to_string()
    }
}

/// The IP address a text begins with. It can be in brackets, and a zone, a
/// port or the addresses of proxies can follow it.
fn leading_address(text: &str) -> Option<&str> {
    let text = text.trim();
    let text = text.strip_prefix('[').unwrap_or(text);
    let end = text.find(|c: char| c.is_whitespace() || matches!(c, ',' | '%' | ']'));
    let mut address = &text[..end.unwrap_or(text.len())];
    // An IPv6 address with a port is in brackets, so it has ended above.
    if address.parse::<SocketAddrV4>().is_ok() {
        address = address.split(':').next()?;
    }
    address.parse::<IpAddr>().is_ok().then_some(address)
}

/// The JSON returned by IPInfo.io's API.
#[derive(Debug, Default, Clone, Serialize)]
pub struct IPInfoResponse {
    pub ip: String,
    pub hostname: String,
    pub city: String,
    pub region: String,
    pub country: String,
    #[serde(rename = "loc")]
    pub location: String,
    #[serde(rename = "org")]
    pub organization: String,
    pub postal: String,
    pub timezone: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub readme: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_names_the_program_and_the_platform() {
        let ua = user_agent();
        assert!(
            ua.starts_with(&format!("{UA_NAME}/{PROG_VERSION} (")),
            "unexpected prefix: {ua}"
        );
        assert!(ua.ends_with(')'), "unterminated platform: {ua}");
        assert!(
            ua.contains(std::env::consts::OS),
            "no operating system: {ua}"
        );
        assert!(ua.contains(std::env::consts::ARCH), "no architecture: {ua}");
    }

    // The Go client sends `librespeed-cli/...`, and this binary installs under
    // that same name, so a server telling the two implementations apart in its
    // telemetry has only this prefix to go on. That makes it part of the wire
    // contract rather than a cosmetic choice.
    #[test]
    fn user_agent_stays_distinguishable_from_the_go_client() {
        assert!(
            user_agent().starts_with("librespeed-cli-rust/"),
            "got {}",
            user_agent()
        );
    }

    // A backend with ISP detection disabled answers with an empty string here
    // rather than an object, which is a different JSON type than the field
    // declares.
    #[test]
    fn get_ip_result_tolerates_empty_raw_isp_info() {
        let json = r#"{"processedString":"192.0.2.1","rawIspInfo":""}"#;
        let parsed: Result<GetIPResult, _> = serde_json::from_str(json);
        assert!(parsed.is_ok(), "rejected: {:?}", parsed.err());
        assert_eq!(parsed.unwrap().processed_string, "192.0.2.1");
    }

    #[test]
    fn get_ip_result_keeps_processed_string_whatever_raw_isp_info_holds() {
        for raw in ["\"\"", "123", "null", "[]", "\"unavailable\""] {
            let json = format!(r#"{{"processedString":"192.0.2.1","rawIspInfo":{raw}}}"#);
            let parsed: Result<GetIPResult, _> = serde_json::from_str(&json);
            assert!(parsed.is_ok(), "rejected {raw}: {:?}", parsed.err());
            assert_eq!(parsed.unwrap().processed_string, "192.0.2.1", "for {raw}");
        }
    }

    #[test]
    fn get_ip_result_still_reads_a_real_object() {
        let json = r#"{"processedString":"x","rawIspInfo":{"ip":"192.0.2.1","country":"CZ"}}"#;
        let parsed: GetIPResult = serde_json::from_str(json).expect("should parse");
        assert_eq!(parsed.ip_info().ip, "192.0.2.1");
        assert_eq!(parsed.ip_info().country, "CZ");
        assert_eq!(parsed.ip(), "192.0.2.1");
    }

    #[test]
    fn get_ip_result_keeps_the_fields_beside_one_that_is_not_text() {
        for other in ["null", "5", "[]"] {
            let json = format!(
                r#"{{"processedString":{other},"rawIspInfo":{{"ip":"192.0.2.1","org":{other},"as_name":"Example ISP"}}}}"#
            );
            let parsed: GetIPResult = serde_json::from_str(&json).expect("should parse");
            assert_eq!(parsed.processed_string, "", "{json}");
            assert_eq!(parsed.ip(), "192.0.2.1", "{json}");
            assert_eq!(parsed.ip_info().organization, "Example ISP", "{json}");
        }
    }

    // The last text of a repeated key counts, as in the Go client, and a field
    // nobody reads cannot fail the answer.
    #[test]
    fn get_ip_result_is_read_past_what_does_not_matter() {
        for json in [
            r#"{"processedString":"x","processedString":"192.0.2.1"}"#,
            r#"{"processedString":"192.0.2.1","processedString":null}"#,
            r#"{"processedString":"192.0.2.1","note":"\ud800","count":1e999}"#,
        ] {
            let parsed: GetIPResult = serde_json::from_str(json).expect(json);
            assert_eq!(parsed.processed_string, "192.0.2.1", "{json}");
        }
    }

    #[test]
    fn get_ip_result_is_not_read_from_a_list() {
        for json in [
            r#"[null,{"ip":"192.0.2.1"}]"#,
            r#"["192.0.2.1 - Example ISP",{"ip":"192.0.2.1"}]"#,
            r#"[{"processedString":"192.0.2.1","rawIspInfo":""}]"#,
            "[]",
        ] {
            let parsed: Result<GetIPResult, _> = serde_json::from_str(json);
            assert!(parsed.is_err(), "taken: {json}");
        }
    }

    // The address lives only in processedString whenever rawIspInfo carries
    // none: live backends answer with an empty string, a JSON null, or -- with
    // the current ipinfo schema -- an object that has no ip field at all.
    #[test]
    fn client_address_recovered_from_processed_string() {
        for raw in [
            r#""""#,
            "null",
            r#"{"as_name":"O2 Czech Republic, a.s.","asn":"AS5610"}"#,
        ] {
            for (processed, want) in [
                (
                    "2a00:1028:8388:a84e:8cda:7223:57f8:67a6",
                    "2a00:1028:8388:a84e:8cda:7223:57f8:67a6",
                ),
                ("192.0.2.1 - Example ISP, CZ", "192.0.2.1"),
                ("192.0.2.1, 198.51.100.7 - Example ISP", "192.0.2.1"),
                ("192.0.2.1:49321 - Example ISP", "192.0.2.1"),
                ("[2001:db8::1] - Example ISP", "2001:db8::1"),
                ("fe80::1%eth0 - link-local IPv6 access", "fe80::1"),
                ("[fe80::1%eth0]:49321 - link-local IPv6 access", "fe80::1"),
                (", 198.51.100.7 - Example ISP", ""),
                ("DB::connect() failed", ""),
                ("502: Bad Gateway", ""),
                ("192.0.2.1: connection refused", ""),
                ("no address here", ""),
                ("", ""),
            ] {
                let json = format!(r#"{{"processedString":"{processed}","rawIspInfo":{raw}}}"#);
                let parsed: GetIPResult = serde_json::from_str(&json).expect("should parse");
                assert_eq!(parsed.ip(), want, "for {processed:?} with raw {raw}");
            }
        }
    }

    // as_name is an input alias for org, not a report field: accepting it
    // must not start emitting it.
    #[test]
    fn ip_info_does_not_leak_as_name() {
        let json = r#"{"processedString":"x","rawIspInfo":{"as_name":"O2 Czech Republic, a.s."}}"#;
        let parsed: GetIPResult = serde_json::from_str(json).expect("should parse");
        let out = serde_json::to_string(&parsed.ip_info()).expect("serialize");
        assert!(!out.contains("as_name"), "leaked: {out}");
        assert!(
            out.contains(r#""org":"O2 Czech Republic, a.s.""#),
            "org missing: {out}"
        );
    }

    // org takes precedence over as_name; a backend sending only the current
    // ipinfo schema still yields a filled organisation.
    #[test]
    fn organisation_recovered_from_as_name() {
        for (raw, want) in [
            (
                r#"{"ip":"192.0.2.1","org":"AS64496 Example"}"#,
                "AS64496 Example",
            ),
            (
                r#"{"as_name":"O2 Czech Republic, a.s.","asn":"AS5610"}"#,
                "O2 Czech Republic, a.s.",
            ),
            (r#"{"org":"Old Name","as_name":"New Name"}"#, "Old Name"),
            (r#"{"ip":"192.0.2.1"}"#, ""),
        ] {
            let json = format!(r#"{{"processedString":"x","rawIspInfo":{raw}}}"#);
            let parsed: GetIPResult = serde_json::from_str(&json).expect("should parse");
            assert_eq!(parsed.ip_info().organization, want, "for {raw}");
        }
    }

    // rawIspInfo.ip wins over whatever processedString starts with: the typed
    // field is the backend's own answer, the token is only a stand-in.
    #[test]
    fn raw_address_takes_precedence_over_processed_string() {
        let json = r#"{"processedString":"198.51.100.7 - X","rawIspInfo":{"ip":"192.0.2.1"}}"#;
        let parsed: GetIPResult = serde_json::from_str(json).expect("should parse");
        assert_eq!(parsed.ip(), "192.0.2.1");
    }

    // Telemetry sends the getIP document back to the server; what the backend
    // said must survive the round trip unchanged, not come back re-typed.
    #[test]
    fn raw_isp_info_round_trips_verbatim() {
        for raw in [r#""""#, "null", r#"{"ip":"192.0.2.1"}"#, r#""unavailable""#] {
            let json = format!(r#"{{"processedString":"x","rawIspInfo":{raw}}}"#);
            let parsed: GetIPResult = serde_json::from_str(&json).expect("should parse");
            let back = serde_json::to_value(&parsed).expect("should serialize");
            let orig: serde_json::Value = serde_json::from_str(&json).expect("valid");
            assert_eq!(back["rawIspInfo"], orig["rawIspInfo"], "for {raw}");
        }
    }
}
