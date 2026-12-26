//! Builds the structured "you, as seen from outside" exposure profile used by
//! the top dossier, the location map, the VPN leak finder, and the exports.
//! Display only: it never carries risk levels, which stay in findings.

use super::geo::{flag_labels, GeoInfo};
use super::network::{is_adapter_up, is_vpn_like, parse_ip_literal};
use super::vpn::{leaked_public_ips, webrtc_summary};
use super::web::{
    browser_fingerprint, client_hints_lines, describe_platform, format_number, network_hints_lines,
    non_empty, os_from_user_agent, parse_browser, privacy_signals_lines, BrowserResult, ScreenInfo,
    WebGlInfo,
};
use super::windows::WindowsSnapshot;
use crate::report::{
    BrowserExposure, ExposureProfile, Finding, IpExposure, LocalExposure, VpnExposure, VpnSignal,
    WebRtcExposure,
};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Inputs for [`build_exposure`]. Every part except `local` and `vpn_signals`
/// is optional so a partial scan still produces a usable profile.
pub struct ExposureInputs<'a> {
    pub offline: bool,
    pub browser: Option<&'a BrowserResult>,
    pub echo_ip: Option<IpAddr>,
    pub geo: Option<&'a GeoInfo>,
    pub webrtc_geo: Option<&'a GeoInfo>,
    pub local: LocalExposure,
    pub vpn_signals: Vec<VpnSignal>,
}

fn family_name(address: IpAddr) -> &'static str {
    match address {
        IpAddr::V4(_) => "IPv4",
        IpAddr::V6(_) => "IPv6",
    }
}

fn ip_exposure(echo_ip: Option<IpAddr>, geo: Option<&GeoInfo>) -> Option<IpExposure> {
    if let Some(geo) = geo {
        return Some(IpExposure {
            address: geo.ip.to_string(),
            family: family_name(geo.ip).to_string(),
            isp: geo.isp.clone(),
            org: geo.org.clone(),
            asn: geo.asn.clone(),
            connection_type: geo.connection_type.clone(),
            flags: flag_labels(geo),
            location: Some(geo.location.clone()),
        });
    }
    echo_ip.map(|ip| IpExposure {
        address: ip.to_string(),
        family: family_name(ip).to_string(),
        ..IpExposure::default()
    })
}

fn webrtc_exposure(
    browser: Option<&BrowserResult>,
    offline: bool,
    reference: Option<IpAddr>,
    webrtc_geo: Option<&GeoInfo>,
) -> WebRtcExposure {
    let summary = webrtc_summary(browser, offline);
    let leaked = leaked_public_ips(&summary, reference);
    WebRtcExposure {
        public_addresses: summary
            .public_addresses
            .iter()
            .map(ToString::to_string)
            .collect(),
        private_addresses: summary.private_addresses,
        local_names: summary.local_names,
        other_addresses: summary.other_addresses,
        public_location: webrtc_geo.map(|geo| geo.location.clone()),
        public_ip_mismatch: !leaked.is_empty(),
    }
}

fn screen_text(screen: &ScreenInfo) -> Option<String> {
    let width = screen
        .width
        .filter(|value| value.is_finite() && *value > 0.0)?;
    let height = screen
        .height
        .filter(|value| value.is_finite() && *value > 0.0)?;
    let mut parts = vec![format!(
        "{} x {}",
        format_number(width),
        format_number(height)
    )];
    if let Some(ratio) = screen
        .pixel_ratio
        .filter(|value| value.is_finite() && *value > 0.0)
    {
        parts.push(format!("pixel ratio {}", format_number(ratio)));
    }
    if let Some(depth) = screen.color_depth.filter(|value| *value > 0) {
        parts.push(format!("color depth {depth}"));
    }
    Some(parts.join(", "))
}

fn gpu_text(webgl: &WebGlInfo) -> Option<String> {
    let vendor = non_empty(webgl.vendor.as_deref());
    let renderer = non_empty(webgl.renderer.as_deref());
    match (vendor, renderer) {
        (Some(vendor), Some(renderer)) => Some(format!("{vendor} / {renderer}")),
        (Some(vendor), None) => Some(vendor.to_string()),
        (None, Some(renderer)) => Some(renderer.to_string()),
        (None, None) => None,
    }
}

fn browser_exposure(browser: Option<&BrowserResult>) -> BrowserExposure {
    let mut exposure = BrowserExposure::default();
    let Some(browser) = browser else {
        return exposure;
    };

    let user_agent = non_empty(browser.user_agent.as_deref());
    if let Some(user_agent) = user_agent {
        let (name, version) = parse_browser(user_agent);
        exposure.name = Some(name.to_string());
        exposure.version = version;
    }
    exposure.platform = non_empty(browser.platform.as_deref()).map(str::to_string);
    exposure.os = match browser.platform.as_deref().and_then(|p| non_empty(Some(p))) {
        Some(platform) => Some(describe_platform(platform).to_string()),
        None => user_agent.and_then(os_from_user_agent).map(str::to_string),
    };
    exposure.user_agent = user_agent.map(str::to_string);
    exposure.languages = browser
        .languages
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|language| language.trim())
        .filter(|language| !language.is_empty())
        .map(str::to_string)
        .collect();
    exposure.time_zone = non_empty(browser.time_zone.as_deref()).map(str::to_string);
    exposure.time_zone_offset_minutes = browser.time_zone_offset_minutes;
    exposure.screen = browser.screen.as_ref().and_then(screen_text);
    exposure.gpu = browser.webgl.as_ref().and_then(gpu_text);
    exposure.threads = browser.threads.filter(|value| *value > 0);
    exposure.device_memory_gb = browser
        .device_memory_gb
        .filter(|value| value.is_finite() && *value > 0.0);
    exposure.touch_points = browser.touch_points;
    exposure.canvas_hash = browser.canvas.as_ref().and_then(|canvas| {
        if canvas.supported == Some(true) {
            non_empty(canvas.hash.as_deref()).map(str::to_string)
        } else {
            None
        }
    });
    exposure.audio_hash = browser.audio.as_ref().and_then(|audio| {
        if audio.supported == Some(true) {
            non_empty(audio.hash.as_deref()).map(str::to_string)
        } else {
            None
        }
    });
    exposure.fonts = browser
        .fonts
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|font| font.trim())
        .filter(|font| !font.is_empty())
        .map(str::to_string)
        .collect();
    exposure.fingerprint_id = browser_fingerprint(browser).map(|(id, _)| id);
    exposure.client_hints = browser
        .user_agent_data
        .as_ref()
        .map(client_hints_lines)
        .unwrap_or_default();
    exposure.privacy = browser
        .privacy
        .as_ref()
        .map(privacy_signals_lines)
        .unwrap_or_default();
    exposure.network_hints = browser
        .network
        .as_ref()
        .map(network_hints_lines)
        .unwrap_or_default();

    if let Some(data) = browser.user_agent_data.as_ref() {
        exposure.platform_version = non_empty(data.platform_version.as_deref()).map(str::to_string);
        exposure.architecture = non_empty(data.architecture.as_deref()).map(str::to_string);
        exposure.bitness = non_empty(data.bitness.as_deref()).map(str::to_string);
        exposure.device_model = non_empty(data.model.as_deref()).map(str::to_string);
        exposure.mobile = data.mobile;
    }

    exposure
}

/// Local network facts from the Windows snapshot plus counts from the network
/// findings: exposed listeners and the firewall summary.
pub fn local_exposure(snapshot: Option<&WindowsSnapshot>, findings: &[Finding]) -> LocalExposure {
    let mut local = LocalExposure::default();
    if let Some(snapshot) = snapshot {
        if let Some(computer) = snapshot.computer.as_ref() {
            local.hostname = Some(computer.name.trim())
                .filter(|name| !name.is_empty())
                .map(str::to_string);
            local.domain = Some(computer.domain.trim())
                .filter(|domain| !domain.is_empty())
                .map(str::to_string);
            local.part_of_domain = computer.part_of_domain;
        }
        let mut addresses: BTreeSet<String> = BTreeSet::new();
        for adapter in snapshot
            .adapters
            .iter()
            .filter(|adapter| is_adapter_up(adapter))
        {
            if is_vpn_like(adapter) {
                let name = adapter.name.trim();
                if !name.is_empty() {
                    local.vpn_adapters.push(name.to_string());
                }
            }
            for entry in snapshot
                .ip_addresses
                .iter()
                .filter(|entry| entry.interface_index == adapter.if_index)
            {
                if let Some(address) = parse_ip_literal(&entry.address) {
                    let class = if super::is_private_ip(address) {
                        "private"
                    } else {
                        "public"
                    };
                    addresses.insert(format!("{address} ({class})"));
                }
            }
        }
        local.addresses = addresses.into_iter().collect();
    }
    local.exposed_services = findings
        .iter()
        .filter(|finding| {
            finding.id.starts_with("net.listeners.")
                && finding.id != "net.listeners.none"
                && finding.id != "net.listeners.loopback"
        })
        .count();
    local.firewall = findings
        .iter()
        .find(|finding| finding.id == "net.firewall")
        .map(|finding| finding.observed.clone());
    local
}

/// Assembles the exposure profile from the scan parts.
pub fn build_exposure(inputs: ExposureInputs<'_>) -> ExposureProfile {
    let reference = inputs.echo_ip.or_else(|| inputs.geo.map(|geo| geo.ip));
    ExposureProfile {
        ip: ip_exposure(inputs.echo_ip, inputs.geo),
        webrtc: webrtc_exposure(inputs.browser, inputs.offline, reference, inputs.webrtc_geo),
        browser: browser_exposure(inputs.browser),
        local: inputs.local,
        vpn: VpnExposure {
            signals: inputs.vpn_signals,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::geo::parse_geo_at;
    use crate::checks::network::evaluate_network_checks;
    use crate::checks::windows::parse_windows_snapshot;

    const BROWSER_FIXTURE: &str = include_str!("../../tests/fixtures/browser-result.json");
    const GEO_FIXTURE: &str = include_str!("../../tests/fixtures/geo.json");
    const SNAPSHOT_FIXTURE: &str = include_str!("../../tests/fixtures/windows-snapshot.json");
    const NOW: i64 = 1_798_279_200; // 2026-12-26T10:00:00Z

    fn browser() -> BrowserResult {
        serde_json::from_str(BROWSER_FIXTURE).expect("browser fixture parses")
    }

    fn geo() -> GeoInfo {
        parse_geo_at(GEO_FIXTURE, NOW).expect("geo fixture parses")
    }

    #[test]
    fn exposure_profile_carries_every_section_from_the_fixtures() {
        let result = browser();
        let geo = geo();
        let snapshot = parse_windows_snapshot(SNAPSHOT_FIXTURE).expect("snapshot fixture parses");
        let network = evaluate_network_checks(&snapshot);
        let local = local_exposure(Some(&snapshot), &network.findings);

        let profile = build_exposure(ExposureInputs {
            offline: false,
            browser: Some(&result),
            echo_ip: Some("203.0.113.42".parse().expect("ip")),
            geo: Some(&geo),
            webrtc_geo: None,
            local,
            vpn_signals: Vec::new(),
        });

        let ip = profile.ip.as_ref().expect("ip exposure");
        assert_eq!(ip.address, "203.0.113.42");
        assert_eq!(ip.family, "IPv4");
        assert_eq!(ip.isp.as_deref(), Some("Example Hosting"));
        assert_eq!(ip.org.as_deref(), Some("Example Hosting Networks"));
        assert_eq!(ip.asn.as_deref(), Some("AS64500"));
        assert!(ip.flags.is_empty());
        let location = ip.location.as_ref().expect("location");
        assert_eq!(location.city.as_deref(), Some("Phoenix"));
        assert_eq!(location.utc_offset_minutes, Some(-420));

        assert_eq!(profile.webrtc.public_addresses, vec!["203.0.113.42"]);
        assert_eq!(profile.webrtc.private_addresses, vec!["192.168.1.23"]);
        assert_eq!(profile.webrtc.local_names, vec!["7d1f3c9a2b4e.local"]);
        assert!(profile.webrtc.other_addresses.is_empty());
        assert!(!profile.webrtc.public_ip_mismatch);
        assert_eq!(profile.webrtc.public_location, None);

        let browser = &profile.browser;
        assert_eq!(browser.name.as_deref(), Some("Microsoft Edge"));
        assert_eq!(browser.version.as_deref(), Some("131.0.0.0"));
        assert_eq!(browser.os.as_deref(), Some("Windows"));
        assert_eq!(browser.platform.as_deref(), Some("Win32"));
        assert_eq!(browser.platform_version.as_deref(), Some("15.0.0"));
        assert_eq!(browser.architecture.as_deref(), Some("x86"));
        assert_eq!(browser.bitness.as_deref(), Some("64"));
        assert_eq!(browser.device_model, None);
        assert_eq!(browser.mobile, Some(false));
        assert!(browser
            .user_agent
            .as_deref()
            .expect("ua")
            .contains("Edg/131.0.0.0"));
        assert_eq!(browser.languages, vec!["en-US", "en"]);
        assert_eq!(browser.time_zone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(browser.time_zone_offset_minutes, Some(-60));
        assert_eq!(
            browser.screen.as_deref(),
            Some("1920 x 1080, pixel ratio 1.25, color depth 24")
        );
        assert_eq!(
            browser.gpu.as_deref(),
            Some("Google Inc. (Intel) / ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)")
        );
        assert_eq!(browser.threads, Some(8));
        assert_eq!(browser.device_memory_gb, Some(8.0));
        assert_eq!(browser.touch_points, Some(10));
        assert_eq!(browser.canvas_hash.as_deref(), Some("9f2c4b7e1a6d0358"));
        assert_eq!(browser.audio_hash.as_deref(), Some("3c7d1e9a5b2f4068"));
        assert_eq!(
            browser.fonts,
            vec!["Arial", "Calibri", "Segoe UI", "Times New Roman"]
        );
        let fingerprint = browser.fingerprint_id.as_deref().expect("fingerprint");
        assert_eq!(fingerprint.len(), 16);
        assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(browser.client_hints.len(), 5);
        assert_eq!(browser.privacy.len(), 5);
        assert_eq!(browser.network_hints.len(), 4);

        let local = &profile.local;
        assert_eq!(local.hostname.as_deref(), Some("DESKTOP-EXAMPLE"));
        assert_eq!(local.domain.as_deref(), Some("WORKGROUP"));
        assert!(!local.part_of_domain);
        assert_eq!(
            local.addresses,
            vec![
                "100.101.102.103 (public)",
                "192.168.1.23 (private)",
                "fe80::1234:5678:9abc:def0 (private)"
            ]
        );
        assert_eq!(local.vpn_adapters, vec!["Tailscale"]);
        assert_eq!(local.exposed_services, 7);
        assert_eq!(
            local.firewall.as_deref(),
            Some("Private: on, default inbound action: Block\nPublic: on, default inbound action: Block")
        );
    }

    #[test]
    fn local_exposure_adds_flagged_remote_access_vpn_connection() {
        let snapshot = parse_windows_snapshot(
            r#"{
                "computer":{"name":"DESKTOP-EXAMPLE","domain":"WORKGROUP","partOfDomain":false},
                "adapters":[
                    {"name":"Ethernet","description":"Realtek PCIe GbE Family Controller","status":"Up","ifIndex":20},
                    {"name":"Windscribe IKEv2","description":"Remote access VPN connection","status":"Up","ifIndex":49,"isVpn":true}
                ],
                "ipAddresses":[
                    {"interfaceAlias":"Ethernet","interfaceIndex":20,"address":"192.168.1.23","prefixLength":24},
                    {"interfaceAlias":"Windscribe IKEv2","interfaceIndex":49,"address":"10.10.0.25","prefixLength":32}
                ]
            }"#,
        )
        .expect("snapshot parses");
        let local = super::local_exposure(Some(&snapshot), &[]);
        assert_eq!(local.vpn_adapters, vec!["Windscribe IKEv2"]);
        assert_eq!(
            local.addresses,
            vec!["10.10.0.25 (private)", "192.168.1.23 (private)"]
        );
    }

    #[test]
    fn exposure_marks_public_ip_mismatch_and_keeps_webrtc_location() {
        let result = browser();
        let geo = geo();
        let leaked_geo = GeoInfo {
            ip: "203.0.113.42".parse().expect("ip"),
            ..geo.clone()
        };
        let profile = build_exposure(ExposureInputs {
            offline: false,
            browser: Some(&result),
            echo_ip: Some("198.51.100.7".parse().expect("ip")),
            geo: Some(&geo),
            webrtc_geo: Some(&leaked_geo),
            local: LocalExposure::default(),
            vpn_signals: Vec::new(),
        });
        assert!(profile.webrtc.public_ip_mismatch);
        assert_eq!(
            profile
                .webrtc
                .public_location
                .as_ref()
                .and_then(|location| location.city.as_deref()),
            Some("Phoenix")
        );
        let webrtc = profile.webrtc.clone();
        assert_eq!(webrtc.public_addresses, vec!["203.0.113.42"]);
    }

    #[test]
    fn exposure_without_any_data_is_empty() {
        let profile = build_exposure(ExposureInputs {
            offline: true,
            browser: None,
            echo_ip: None,
            geo: None,
            webrtc_geo: None,
            local: local_exposure(None, &[]),
            vpn_signals: Vec::new(),
        });
        assert_eq!(profile, ExposureProfile::default());
    }

    #[test]
    fn exposure_falls_back_to_echo_ip_without_geo_and_skips_webrtc_offline() {
        let result = browser();
        let profile = build_exposure(ExposureInputs {
            offline: false,
            browser: Some(&result),
            echo_ip: Some("198.51.100.7".parse().expect("ip")),
            geo: None,
            webrtc_geo: None,
            local: LocalExposure::default(),
            vpn_signals: Vec::new(),
        });
        let ip = profile.ip.as_ref().expect("ip exposure");
        assert_eq!(ip.address, "198.51.100.7");
        assert_eq!(ip.location, None);
        assert!(ip.isp.is_none());
        assert!(profile.webrtc.public_ip_mismatch);

        let offline = build_exposure(ExposureInputs {
            offline: true,
            browser: Some(&result),
            echo_ip: Some("198.51.100.7".parse().expect("ip")),
            geo: None,
            webrtc_geo: None,
            local: LocalExposure::default(),
            vpn_signals: Vec::new(),
        });
        assert!(offline.webrtc.public_addresses.is_empty());
        assert!(offline.webrtc.private_addresses.is_empty());
        assert!(!offline.webrtc.public_ip_mismatch);
    }
}
