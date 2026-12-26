//! VPN leak finder: compares what the browser and WebRTC reveal with the
//! normal public IP and its geolocation. Produces findings (risk from
//! `rules.rs`) and display-only signal lines for the dossier.

use super::classify_address;
use super::geo::{flag_labels, format_place, format_utc_minutes, GeoInfo};
use super::web::{non_empty, BrowserResult};
use super::AddressClass;
use crate::report::{Finding, Viewer, VpnSignal, VpnStatus};
use crate::rules::{self, VpnLeakKind};
use std::net::IpAddr;

/// Addresses gathered through WebRTC, sorted by class.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebRtcSummary {
    pub gathered: bool,
    pub has_private_address: bool,
    pub public_addresses: Vec<IpAddr>,
    pub private_addresses: Vec<String>,
    pub local_names: Vec<String>,
    pub other_addresses: Vec<String>,
}

fn push_unique<T: PartialEq>(items: &mut Vec<T>, value: T) {
    if !items.contains(&value) {
        items.push(value);
    }
}

/// Summarizes the WebRTC candidates from the browser result. Offline mode,
/// a skipped check, or missing candidates produce an empty summary.
pub fn webrtc_summary(browser: Option<&BrowserResult>, offline: bool) -> WebRtcSummary {
    let mut summary = WebRtcSummary::default();
    if offline {
        return summary;
    }
    let Some(webrtc) = browser.and_then(|result| result.webrtc.as_ref()) else {
        return summary;
    };
    if webrtc.skipped == Some(true) || webrtc.gathered != Some(true) {
        return summary;
    }
    summary.gathered = true;
    for candidate in webrtc.candidates.as_deref().unwrap_or(&[]) {
        let Some(raw) = non_empty(candidate.address.as_deref()) else {
            continue;
        };
        match classify_address(raw) {
            AddressClass::Private => {
                summary.has_private_address = true;
                push_unique(&mut summary.private_addresses, raw.to_string());
            }
            AddressClass::Public => {
                if let Ok(address) = raw
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                {
                    push_unique(&mut summary.public_addresses, address);
                } else {
                    push_unique(&mut summary.other_addresses, raw.to_string());
                }
            }
            AddressClass::LocalName => {
                push_unique(&mut summary.local_names, raw.to_string());
            }
            AddressClass::Unknown => {
                push_unique(&mut summary.other_addresses, raw.to_string());
            }
        }
    }
    summary
}

/// Public WebRTC addresses that differ from the normal public IP.
pub fn leaked_public_ips(summary: &WebRtcSummary, reference: Option<IpAddr>) -> Vec<IpAddr> {
    let Some(reference) = reference else {
        return Vec::new();
    };
    let mut leaked = Vec::new();
    for address in &summary.public_addresses {
        if *address != reference {
            push_unique(&mut leaked, *address);
        }
    }
    leaked
}

/// Everything the VPN leak finder needs from the rest of the scan.
pub struct VpnInputs<'a> {
    pub browser: Option<&'a BrowserResult>,
    pub echo_ip: Option<IpAddr>,
    pub geo: Option<&'a GeoInfo>,
    pub webrtc_geo: Option<&'a GeoInfo>,
    pub offline: bool,
    pub hostname: Option<&'a str>,
    pub vpn_adapters: &'a [String],
}

/// Findings and signal lines from the VPN leak finder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnOutcome {
    pub findings: Vec<Finding>,
    pub signals: Vec<VpnSignal>,
}

fn signal(id: &str, label: &str, status: VpnStatus, detail: String) -> VpnSignal {
    VpnSignal {
        id: id.to_string(),
        label: label.to_string(),
        status,
        detail,
    }
}

fn joined<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Runs the VPN leak checks and builds the display signals.
pub fn evaluate_vpn(inputs: &VpnInputs<'_>) -> VpnOutcome {
    let summary = webrtc_summary(inputs.browser, inputs.offline);
    let reference = inputs.echo_ip.or_else(|| inputs.geo.map(|geo| geo.ip));
    let leaked = leaked_public_ips(&summary, reference);
    let mut outcome = VpnOutcome::default();

    // 1. WebRTC public IP differs from the normal public IP.
    if !inputs.offline {
        if let Some(reference) = reference {
            if !leaked.is_empty() {
                let webrtc_note = match inputs.webrtc_geo {
                    Some(geo) if leaked.contains(&geo.ip) => {
                        format!("\nWebRTC IP location: {}", format_place(&geo.location))
                    }
                    _ => String::new(),
                };
                outcome.findings.push(Finding {
                id: "vpn.public-ip-mismatch".to_string(),
                viewer: Viewer::Website,
                risk: rules::vpn_leak_risk(VpnLeakKind::PublicIpMismatch),
                title: "WebRTC shows a different public IP".to_string(),
                observed: format!(
                    "Public IP: {reference}\nWebRTC public IP: {}{webrtc_note}",
                    joined(&leaked)
                ),
                meaning: "Your browser's WebRTC feature revealed a different public IP address than your normal connection. This can expose your real address while you use a VPN or proxy.".to_string(),
                    fix: Some("Turn off WebRTC or block it with a browser extension, or use a VPN that supports WebRTC.".to_string()),
                });
            }
        }
    }

    // 2. Browser time zone differs from the public IP location.
    let browser_utc = if inputs.offline {
        None
    } else {
        inputs
            .browser
            .and_then(|browser| browser.time_zone_offset_minutes)
            .filter(|minutes| (-24 * 60..=24 * 60).contains(minutes))
            .map(|minutes| -minutes)
    };
    let geo_utc = if inputs.offline {
        None
    } else {
        inputs
            .geo
            .and_then(|geo| geo.location.utc_offset_minutes)
            .map(i64::from)
    };
    let time_zone_mismatch = match (browser_utc, geo_utc) {
        (Some(browser_utc), Some(geo_utc)) => (browser_utc - geo_utc).abs() > 30,
        _ => false,
    };
    if let (true, Some(browser_utc), Some(geo_utc)) = (time_zone_mismatch, browser_utc, geo_utc) {
        let browser_zone = inputs
            .browser
            .and_then(|browser| non_empty(browser.time_zone.as_deref()));
        let browser_text = match browser_zone {
            Some(zone) => format!("{zone} ({})", format_utc_minutes(browser_utc as i32)),
            None => format!("UTC offset {}", format_utc_minutes(browser_utc as i32)),
        };
        let place = match inputs.geo {
            Some(geo) => format_place(&geo.location),
            None => String::new(),
        };
        outcome.findings.push(Finding {
            id: "vpn.time-zone-mismatch".to_string(),
            viewer: Viewer::Website,
            risk: rules::vpn_leak_risk(VpnLeakKind::TimeZoneMismatch),
            title: "Time zone does not match public IP".to_string(),
            observed: format!(
                "Browser time zone: {browser_text}\nPublic IP location: {place} ({})",
                format_utc_minutes(geo_utc as i32)
            ),
            meaning: "Your browser reports one time zone, but your public IP address is in another. This hints that you use a VPN or proxy, and it can point to where you really are.".to_string(),
            fix: Some("Set your browser or system time zone to match your VPN location, or turn off the VPN if you do not need it.".to_string()),
        });
    }

    // Signal: WebRTC public IP consistency.
    let consistency = if inputs.offline {
        signal(
            "vpn.public-ip-consistency",
            "WebRTC public IP",
            VpnStatus::Unknown,
            super::web::OFFLINE_REASON.to_string(),
        )
    } else if !summary.gathered {
        signal(
            "vpn.public-ip-consistency",
            "WebRTC public IP",
            VpnStatus::Unknown,
            "No WebRTC addresses were gathered.".to_string(),
        )
    } else if let Some(reference) = reference {
        if !leaked.is_empty() {
            signal(
                "vpn.public-ip-consistency",
                "WebRTC public IP",
                VpnStatus::Leak,
                format!(
                    "WebRTC shows {} but your public IP is {reference}.",
                    joined(&leaked)
                ),
            )
        } else if summary.public_addresses.is_empty() {
            signal(
                "vpn.public-ip-consistency",
                "WebRTC public IP",
                VpnStatus::Ok,
                "WebRTC did not reveal a public IP address.".to_string(),
            )
        } else {
            signal(
                "vpn.public-ip-consistency",
                "WebRTC public IP",
                VpnStatus::Ok,
                format!("WebRTC shows the same public IP as your normal connection ({reference})."),
            )
        }
    } else {
        signal(
            "vpn.public-ip-consistency",
            "WebRTC public IP",
            VpnStatus::Unknown,
            "The public IP address is not known, so WebRTC addresses cannot be compared."
                .to_string(),
        )
    };
    outcome.signals.push(consistency);

    // Signal: WebRTC private address.
    let private = if inputs.offline {
        signal(
            "vpn.webrtc-private-address",
            "WebRTC private address",
            VpnStatus::Unknown,
            super::web::OFFLINE_REASON.to_string(),
        )
    } else if !summary.gathered {
        signal(
            "vpn.webrtc-private-address",
            "WebRTC private address",
            VpnStatus::Unknown,
            "No WebRTC addresses were gathered.".to_string(),
        )
    } else if summary.has_private_address {
        signal(
            "vpn.webrtc-private-address",
            "WebRTC private address",
            VpnStatus::Warning,
            format!(
                "WebRTC revealed a private address on your local network: {}.",
                summary.private_addresses.join(", ")
            ),
        )
    } else {
        signal(
            "vpn.webrtc-private-address",
            "WebRTC private address",
            VpnStatus::Ok,
            "No private WebRTC address was revealed.".to_string(),
        )
    };
    outcome.signals.push(private);

    // Signal: browser time zone vs public IP time zone.
    let time_zone = if inputs.offline {
        signal(
            "vpn.time-zone",
            "Time zone vs public IP",
            VpnStatus::Unknown,
            super::web::OFFLINE_REASON.to_string(),
        )
    } else {
        match (browser_utc, inputs.geo, geo_utc) {
            (None, _, _) => signal(
                "vpn.time-zone",
                "Time zone vs public IP",
                VpnStatus::Unknown,
                "The browser time zone offset was not reported.".to_string(),
            ),
            (_, None, _) => signal(
                "vpn.time-zone",
                "Time zone vs public IP",
                VpnStatus::Unknown,
                "The public IP location is not known.".to_string(),
            ),
            (_, _, None) => signal(
                "vpn.time-zone",
                "Time zone vs public IP",
                VpnStatus::Unknown,
                "The public IP location has no time zone offset.".to_string(),
            ),
            (Some(browser_utc), _, Some(geo_utc)) => {
                let browser_text = format_utc_minutes(browser_utc as i32);
                let geo_text = format_utc_minutes(geo_utc as i32);
                if time_zone_mismatch {
                    signal(
                        "vpn.time-zone",
                        "Time zone vs public IP",
                        VpnStatus::Warning,
                        format!("Browser time is {browser_text} but the public IP location is {geo_text}."),
                    )
                } else {
                    signal(
                        "vpn.time-zone",
                        "Time zone vs public IP",
                        VpnStatus::Ok,
                        format!(
                            "Browser time zone matches the public IP location ({browser_text})."
                        ),
                    )
                }
            }
        }
    };
    outcome.signals.push(time_zone);

    // Signal: IP reputation flags.
    let reputation = if inputs.offline {
        signal(
            "vpn.ip-reputation",
            "IP reputation",
            VpnStatus::Unknown,
            super::web::OFFLINE_REASON.to_string(),
        )
    } else {
        match inputs.geo {
            None => signal(
                "vpn.ip-reputation",
                "IP reputation",
                VpnStatus::Unknown,
                "Public IP details are not available.".to_string(),
            ),
            Some(geo) => {
                let labels = flag_labels(geo);
                if geo.is_anonymizer() {
                    signal(
                        "vpn.ip-reputation",
                        "IP reputation",
                        VpnStatus::Warning,
                        format!("The public IP is flagged as {}.", labels.join(", ")),
                    )
                } else if !labels.is_empty() {
                    signal(
                        "vpn.ip-reputation",
                        "IP reputation",
                        VpnStatus::Info,
                        format!(
                            "The public IP is flagged as {} (not an anonymizer, but websites may treat it differently).",
                            labels.join(", ")
                        ),
                    )
                } else {
                    signal(
                        "vpn.ip-reputation",
                        "IP reputation",
                        VpnStatus::Ok,
                        "The public IP has no VPN, proxy, Tor, or data center flags.".to_string(),
                    )
                }
            }
        }
    };
    outcome.signals.push(reputation);

    // Signal: local VPN-like adapters.
    let adapter = if inputs.vpn_adapters.is_empty() {
        signal(
            "vpn.adapter",
            "VPN adapters",
            VpnStatus::Info,
            "No active VPN-like adapters were found.".to_string(),
        )
    } else {
        signal(
            "vpn.adapter",
            "VPN adapters",
            VpnStatus::Info,
            format!(
                "Active VPN-like adapters: {}.",
                inputs.vpn_adapters.join(", ")
            ),
        )
    };
    outcome.signals.push(adapter);

    // Signal: local hostname.
    let hostname = match inputs
        .hostname
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(name) => signal(
            "vpn.local-hostname",
            "Local hostname",
            VpnStatus::Info,
            format!("Local network name: {name}."),
        ),
        None => signal(
            "vpn.local-hostname",
            "Local hostname",
            VpnStatus::Unknown,
            "The device name was not reported.".to_string(),
        ),
    };
    outcome.signals.push(hostname);

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{GeoPoint, Risk};

    const BROWSER_FIXTURE: &str = include_str!("../../tests/fixtures/browser-result.json");
    const GEO_FIXTURE: &str = include_str!("../../tests/fixtures/geo.json");

    fn browser() -> BrowserResult {
        serde_json::from_str(BROWSER_FIXTURE).expect("browser fixture parses")
    }

    fn geo() -> GeoInfo {
        let now = 1_798_279_200; // 2026-12-26T10:00:00Z
        super::super::geo::parse_geo_at(GEO_FIXTURE, now).expect("geo fixture parses")
    }

    fn signal_by_id<'a>(outcome: &'a VpnOutcome, id: &str) -> &'a VpnSignal {
        outcome
            .signals
            .iter()
            .find(|signal| signal.id == id)
            .unwrap_or_else(|| panic!("missing signal {id}"))
    }

    fn finding_by_id<'a>(outcome: &'a VpnOutcome, id: &str) -> &'a Finding {
        outcome
            .findings
            .iter()
            .find(|finding| finding.id == id)
            .unwrap_or_else(|| panic!("missing finding {id}"))
    }

    fn inputs<'a>(
        browser: Option<&'a BrowserResult>,
        echo_ip: Option<IpAddr>,
        geo: Option<&'a GeoInfo>,
        offline: bool,
    ) -> VpnInputs<'a> {
        VpnInputs {
            browser,
            echo_ip,
            geo,
            webrtc_geo: None,
            offline,
            hostname: Some("DESKTOP-EXAMPLE"),
            vpn_adapters: &[],
        }
    }

    #[test]
    fn vpn_summary_classifies_webrtc_candidates_and_skips_offline() {
        let result = browser();
        let summary = webrtc_summary(Some(&result), false);
        assert!(summary.gathered);
        assert!(summary.has_private_address);
        assert_eq!(
            summary.public_addresses,
            vec!["203.0.113.42".parse::<IpAddr>().expect("ip")]
        );
        assert_eq!(summary.private_addresses, vec!["192.168.1.23".to_string()]);
        assert_eq!(summary.local_names, vec!["7d1f3c9a2b4e.local".to_string()]);
        assert!(summary.other_addresses.is_empty());

        let offline = webrtc_summary(Some(&result), true);
        assert_eq!(offline, WebRtcSummary::default());
        assert_eq!(webrtc_summary(None, false), WebRtcSummary::default());
    }

    #[test]
    fn vpn_public_ip_mismatch_is_high_with_leak_signal_and_geo_note() {
        let result = browser();
        let echo_ip: IpAddr = "198.51.100.7".parse().expect("ip");
        let geo = geo();
        let outcome = evaluate_vpn(&inputs(Some(&result), Some(echo_ip), Some(&geo), false));
        let finding = finding_by_id(&outcome, "vpn.public-ip-mismatch");
        assert_eq!(finding.risk, Risk::High);
        assert_eq!(finding.viewer, Viewer::Website);
        assert_eq!(finding.title, "WebRTC shows a different public IP");
        assert_eq!(
            finding.observed,
            "Public IP: 198.51.100.7\nWebRTC public IP: 203.0.113.42"
        );
        assert!(finding.fix.is_some());

        let consistency = signal_by_id(&outcome, "vpn.public-ip-consistency");
        assert_eq!(consistency.status, VpnStatus::Leak);
        assert!(consistency.detail.contains("203.0.113.42"));
        assert!(consistency.detail.contains("198.51.100.7"));

        let mut with_geo = inputs(Some(&result), Some(echo_ip), Some(&geo), false);
        with_geo.webrtc_geo = Some(&geo);
        let outcome = evaluate_vpn(&with_geo);
        let finding = finding_by_id(&outcome, "vpn.public-ip-mismatch");
        assert!(finding
            .observed
            .contains("WebRTC IP location: Phoenix, Arizona, United States (33.4484, -112.0740)"));
    }

    #[test]
    fn vpn_matching_public_ip_is_clean_and_timezone_mismatch_is_medium() {
        let result = browser();
        let geo = geo();
        let outcome = evaluate_vpn(&inputs(Some(&result), None, Some(&geo), false));
        assert!(outcome
            .findings
            .iter()
            .all(|finding| finding.id != "vpn.public-ip-mismatch"));
        let consistency = signal_by_id(&outcome, "vpn.public-ip-consistency");
        assert_eq!(consistency.status, VpnStatus::Ok);
        assert!(consistency.detail.contains("203.0.113.42"));

        let finding = finding_by_id(&outcome, "vpn.time-zone-mismatch");
        assert_eq!(finding.risk, Risk::Medium);
        assert_eq!(finding.viewer, Viewer::Website);
        assert_eq!(finding.title, "Time zone does not match public IP");
        assert_eq!(
            finding.observed,
            "Browser time zone: Europe/Berlin (UTC+01:00)\nPublic IP location: Phoenix, Arizona, United States (33.4484, -112.0740) (UTC-07:00)"
        );
        assert!(finding.fix.is_some());

        let tz = signal_by_id(&outcome, "vpn.time-zone");
        assert_eq!(tz.status, VpnStatus::Warning);
        assert!(tz.detail.contains("UTC+01:00"));
        assert!(tz.detail.contains("UTC-07:00"));
    }

    #[test]
    fn vpn_matching_timezone_and_clean_signals() {
        let result = browser();
        let mut geo = geo();
        geo.location = GeoPoint {
            city: Some("Berlin".to_string()),
            country: Some("Germany".to_string()),
            time_zone: Some("Europe/Berlin".to_string()),
            utc_offset_minutes: Some(60),
            ..GeoPoint::default()
        };
        let outcome = evaluate_vpn(&inputs(Some(&result), None, Some(&geo), false));
        assert!(outcome.findings.is_empty(), "{:?}", outcome.findings);
        assert_eq!(
            signal_by_id(&outcome, "vpn.time-zone").status,
            VpnStatus::Ok
        );
        assert_eq!(
            signal_by_id(&outcome, "vpn.ip-reputation").status,
            VpnStatus::Ok
        );
        assert_eq!(
            signal_by_id(&outcome, "vpn.webrtc-private-address").status,
            VpnStatus::Warning
        );
        assert_eq!(
            signal_by_id(&outcome, "vpn.adapter").status,
            VpnStatus::Info
        );
        assert_eq!(
            signal_by_id(&outcome, "vpn.local-hostname").status,
            VpnStatus::Info
        );
        assert!(signal_by_id(&outcome, "vpn.local-hostname")
            .detail
            .contains("DESKTOP-EXAMPLE"));
    }

    #[test]
    fn vpn_timezone_within_thirty_minutes_is_not_a_mismatch() {
        let result = browser();
        let mut geo = geo();
        // Browser is UTC+01:00; 00:30 is within the 30 minute tolerance.
        geo.location.utc_offset_minutes = Some(30);
        let outcome = evaluate_vpn(&inputs(Some(&result), None, Some(&geo), false));
        assert!(outcome.findings.is_empty(), "{:?}", outcome.findings);
        geo.location.utc_offset_minutes = Some(29);
        let outcome = evaluate_vpn(&inputs(Some(&result), None, Some(&geo), false));
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].id, "vpn.time-zone-mismatch");
    }

    #[test]
    fn vpn_reputation_flags_and_adapters() {
        let result = browser();

        let mut vpn_flag = geo();
        vpn_flag.is_vpn = true;
        let outcome = evaluate_vpn(&inputs(Some(&result), None, Some(&vpn_flag), false));
        let signal = signal_by_id(&outcome, "vpn.ip-reputation");
        assert_eq!(signal.status, VpnStatus::Warning);
        assert!(signal.detail.contains("VPN"));

        let mut datacenter = geo();
        datacenter.is_datacenter = true;
        let outcome = evaluate_vpn(&inputs(Some(&result), None, Some(&datacenter), false));
        let signal = signal_by_id(&outcome, "vpn.ip-reputation");
        assert_eq!(signal.status, VpnStatus::Info);
        assert!(signal.detail.contains("Data center / hosting"));

        let adapters = vec!["Tailscale".to_string(), "WireGuard".to_string()];
        let mut with_adapters = inputs(Some(&result), None, None, false);
        with_adapters.vpn_adapters = &adapters;
        with_adapters.hostname = None;
        let outcome = evaluate_vpn(&with_adapters);
        let adapter = signal_by_id(&outcome, "vpn.adapter");
        assert_eq!(adapter.status, VpnStatus::Info);
        assert!(adapter.detail.contains("Tailscale, WireGuard"));
        assert_eq!(
            signal_by_id(&outcome, "vpn.local-hostname").status,
            VpnStatus::Unknown
        );
        // No geo data: time zone and reputation are unknown.
        assert_eq!(
            signal_by_id(&outcome, "vpn.time-zone").status,
            VpnStatus::Unknown
        );
        assert_eq!(
            signal_by_id(&outcome, "vpn.ip-reputation").status,
            VpnStatus::Unknown
        );
    }

    #[test]
    fn vpn_offline_makes_no_findings_and_marks_web_signals_unknown() {
        let result = browser();
        let geo = geo();
        let outcome = evaluate_vpn(&inputs(Some(&result), None, Some(&geo), true));
        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.signals.len(), 6);
        for id in [
            "vpn.public-ip-consistency",
            "vpn.webrtc-private-address",
            "vpn.time-zone",
            "vpn.ip-reputation",
        ] {
            let signal = signal_by_id(&outcome, id);
            assert_eq!(signal.status, VpnStatus::Unknown, "{id}");
            assert_eq!(signal.detail, "Offline mode is on.", "{id}");
        }
        assert_eq!(
            signal_by_id(&outcome, "vpn.adapter").status,
            VpnStatus::Info
        );
        assert_eq!(
            signal_by_id(&outcome, "vpn.local-hostname").status,
            VpnStatus::Info
        );
    }

    #[test]
    fn vpn_without_browser_or_public_ip_is_unknown_but_safe() {
        let outcome = evaluate_vpn(&inputs(None, None, None, false));
        assert!(outcome.findings.is_empty());
        for id in [
            "vpn.public-ip-consistency",
            "vpn.webrtc-private-address",
            "vpn.time-zone",
            "vpn.ip-reputation",
        ] {
            assert_eq!(
                signal_by_id(&outcome, id).status,
                VpnStatus::Unknown,
                "{id}"
            );
        }
        assert_eq!(outcome.signals.len(), 6);
        assert!(signal_by_id(&outcome, "vpn.public-ip-consistency")
            .detail
            .contains("No WebRTC addresses"));
    }

    #[test]
    fn vpn_webrtc_without_public_address_is_ok_when_ip_known() {
        let mut result = browser();
        if let Some(webrtc) = result.webrtc.as_mut() {
            webrtc.candidates = Some(vec![crate::checks::web::IceCandidate {
                kind: Some("host".to_string()),
                address: Some("7d1f3c9a2b4e.local".to_string()),
                protocol: Some("udp".to_string()),
            }]);
        }
        let geo = geo();
        let outcome = evaluate_vpn(&inputs(Some(&result), None, Some(&geo), false));
        assert!(outcome
            .findings
            .iter()
            .all(|f| f.id != "vpn.public-ip-mismatch"));
        let consistency = signal_by_id(&outcome, "vpn.public-ip-consistency");
        assert_eq!(consistency.status, VpnStatus::Ok);
        assert!(consistency.detail.contains("did not reveal a public IP"));
        assert_eq!(
            signal_by_id(&outcome, "vpn.webrtc-private-address").status,
            VpnStatus::Ok
        );
    }
}
