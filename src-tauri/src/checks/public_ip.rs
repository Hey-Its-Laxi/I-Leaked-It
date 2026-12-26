//! Public IP lookup through the configured HTTPS echo endpoint.
//! One GET with a 5 second timeout, no retries, no redirects, and no body over 16 KiB.

use super::web::OFFLINE_REASON;
use crate::report::{Finding, NotCheckedItem, Risk, Viewer};
use crate::settings::ScanSettings;
use std::net::IpAddr;
use std::time::Duration;

pub const PUBLIC_IP_ID: &str = "web.public-ip";
pub const PUBLIC_IP_TITLE: &str = "Public IP address";
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ECHO_BODY_BYTES: u64 = 16 * 1024;

/// Result of the public IP check: either a finding with the parsed address or
/// a not-checked item. The address feeds the location and VPN leak checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicIpOutcome {
    Finding { finding: Finding, address: IpAddr },
    NotChecked(NotCheckedItem),
}

/// Runs the public IP check with the production timeout.
pub fn public_ip_check(settings: &ScanSettings) -> PublicIpOutcome {
    public_ip_check_with(settings, LOOKUP_TIMEOUT)
}

/// Runs the public IP check with a caller-supplied timeout.
/// In offline mode no request is made.
pub fn public_ip_check_with(settings: &ScanSettings, timeout: Duration) -> PublicIpOutcome {
    if settings.offline_mode {
        return PublicIpOutcome::NotChecked(not_checked(OFFLINE_REASON));
    }
    match fetch_public_ip(&settings.ip_echo_url, timeout) {
        Ok(address) => PublicIpOutcome::Finding {
            finding: finding_for(address),
            address,
        },
        Err(reason) => PublicIpOutcome::NotChecked(not_checked(&reason)),
    }
}

/// Fetches and validates the public IP from the echo endpoint.
/// The URL must already be validated by the settings layer.
pub fn fetch_public_ip(url: &str, timeout: Duration) -> Result<IpAddr, String> {
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(timeout))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent
        .get(url)
        .call()
        .map_err(|error| describe_fetch_error(&error))?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(format!(
            "The IP echo endpoint answered with HTTP status {status}."
        ));
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_ECHO_BODY_BYTES)
        .read_to_string()
        .map_err(|error| describe_fetch_error(&error))?;
    parse_ip_response(&body)
}

/// Accepts `{"ip":"..."}` or a plain-text IP address.
pub fn parse_ip_response(body: &str) -> Result<IpAddr, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("The IP echo endpoint returned an empty answer.".to_string());
    }
    if trimmed.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| {
            "The IP echo endpoint returned an answer that is not valid JSON.".to_string()
        })?;
        let text = value
            .get("ip")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| "The IP echo endpoint answer has no \"ip\" value.".to_string())?;
        return text.parse::<IpAddr>().map_err(|_| {
            "The IP echo endpoint answer does not contain a valid IP address.".to_string()
        });
    }
    trimmed
        .parse::<IpAddr>()
        .map_err(|_| "The IP echo endpoint answer does not contain a valid IP address.".to_string())
}

fn describe_fetch_error(error: &ureq::Error) -> String {
    match error {
        ureq::Error::StatusCode(code) => {
            format!("The IP echo endpoint answered with HTTP status {code}.")
        }
        ureq::Error::Timeout(_) => "The IP echo endpoint did not answer in time.".to_string(),
        ureq::Error::HostNotFound => {
            "The IP echo endpoint host name could not be found.".to_string()
        }
        ureq::Error::BodyExceedsLimit(_) => {
            "The IP echo endpoint answer was too large.".to_string()
        }
        ureq::Error::BadUri(_) => "The IP echo URL is not valid.".to_string(),
        _ => "Could not reach the IP echo endpoint.".to_string(),
    }
}

fn not_checked(reason: &str) -> NotCheckedItem {
    NotCheckedItem {
        id: PUBLIC_IP_ID.to_string(),
        viewer: Viewer::Website,
        title: PUBLIC_IP_TITLE.to_string(),
        reason: reason.to_string(),
    }
}

fn finding_for(address: IpAddr) -> Finding {
    let family = match address {
        IpAddr::V4(_) => "IPv4",
        IpAddr::V6(_) => "IPv6",
    };
    Finding {
        id: PUBLIC_IP_ID.to_string(),
        viewer: Viewer::Website,
        risk: Risk::Info,
        title: PUBLIC_IP_TITLE.to_string(),
        observed: format!("{address} ({family})"),
        meaning: "Any website you visit sees this address. Anyone can look up its approximate location from public records.".to_string(),
        fix: Some("Use a VPN if you do not want websites to see this address.".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_parse_accepts_json_ip() {
        assert_eq!(
            parse_ip_response(r#"{"ip":"203.0.113.42"}"#),
            Ok("203.0.113.42".parse().expect("valid IP"))
        );
        assert_eq!(
            parse_ip_response(" {\"ip\": \" 2001:db8::1 \"} \n"),
            Ok("2001:db8::1".parse().expect("valid IP"))
        );
    }

    #[test]
    fn public_ip_parse_accepts_plain_text() {
        assert_eq!(
            parse_ip_response("198.51.100.7\n"),
            Ok("198.51.100.7".parse().expect("valid IP"))
        );
        assert_eq!(
            parse_ip_response("  2001:db8::2  "),
            Ok("2001:db8::2".parse().expect("valid IP"))
        );
    }

    #[test]
    fn public_ip_parse_rejects_bad_answers() {
        for (body, expected) in [
            ("", "empty answer"),
            ("   \n", "empty answer"),
            ("not an ip", "does not contain a valid IP address"),
            ("999.1.1.1", "does not contain a valid IP address"),
            ("{invalid json", "not valid JSON"),
            (r#"{"address":"203.0.113.42"}"#, "no \"ip\" value"),
            (r#"{"ip":""}"#, "no \"ip\" value"),
            (r#"{"ip":123}"#, "no \"ip\" value"),
            (
                r#"{"ip":"localhost"}"#,
                "does not contain a valid IP address",
            ),
            (r#"["203.0.113.42"]"#, "does not contain a valid IP address"),
        ] {
            let error = parse_ip_response(body)
                .expect_err("must reject")
                .to_string();
            assert!(
                error.contains(expected),
                "for {body:?} expected {expected:?}, got {error:?}"
            );
        }
    }

    #[test]
    fn public_ip_finding_has_spec_fields() {
        let finding = finding_for("203.0.113.42".parse().expect("valid IP"));
        assert_eq!(finding.id, "web.public-ip");
        assert_eq!(finding.viewer, Viewer::Website);
        assert_eq!(finding.risk, Risk::Info);
        assert_eq!(finding.title, "Public IP address");
        assert_eq!(finding.observed, "203.0.113.42 (IPv4)");
        assert!(finding.meaning.contains("approximate location"));
        assert!(finding.fix.is_some());

        let v6 = finding_for("2001:db8::1".parse().expect("valid IP"));
        assert_eq!(v6.observed, "2001:db8::1 (IPv6)");
    }

    #[test]
    fn public_ip_offline_makes_no_request_and_uses_the_spec_reason() {
        let settings = ScanSettings {
            offline_mode: true,
            ip_echo_url: "http://127.0.0.1:1/never-called".to_string(),
            ..ScanSettings::default()
        };
        match public_ip_check_with(&settings, Duration::from_millis(50)) {
            PublicIpOutcome::NotChecked(item) => {
                assert_eq!(item.id, "web.public-ip");
                assert_eq!(item.viewer, Viewer::Website);
                assert_eq!(item.title, "Public IP address");
                assert_eq!(item.reason, "Offline mode is on.");
            }
            PublicIpOutcome::Finding { .. } => panic!("unexpected finding"),
        }
    }
}
