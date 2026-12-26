// Report data model shared with the dashboard and exports.
// JSON uses camelCase keys, viewer/risk use the exact strings from the spec.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Viewer {
    Website,
    InternetPeer,
    LocalNetwork,
    DeviceOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Info,
    Low,
    Medium,
    High,
}

impl Risk {
    /// Sort position used in reports: high first, then medium, low, info.
    pub fn sort_order(self) -> u8 {
        match self {
            Risk::High => 0,
            Risk::Medium => 1,
            Risk::Low => 2,
            Risk::Info => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub viewer: Viewer,
    pub risk: Risk,
    pub title: String,
    pub observed: String,
    pub meaning: String,
    pub fix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotCheckedItem {
    pub id: String,
    pub viewer: Viewer,
    pub title: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub not_checked: usize,
}

impl Summary {
    pub fn count(findings: &[Finding], not_checked: &[NotCheckedItem]) -> Self {
        let mut summary = Summary {
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
            not_checked: not_checked.len(),
        };
        for finding in findings {
            match finding.risk {
                Risk::High => summary.high += 1,
                Risk::Medium => summary.medium += 1,
                Risk::Low => summary.low += 1,
                Risk::Info => summary.info += 1,
            }
        }
        summary
    }
}

/// An approximate place on the map. IP geolocation is coarse and can be wrong.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GeoPoint {
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub time_zone: Option<String>,
    pub utc_offset_minutes: Option<i32>,
}

/// What websites can look up about the public IP address.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IpExposure {
    pub address: String,
    pub family: String,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<String>,
    pub connection_type: Option<String>,
    pub flags: Vec<String>,
    pub location: Option<GeoPoint>,
}

/// Addresses the browser revealed through WebRTC.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WebRtcExposure {
    pub public_addresses: Vec<String>,
    pub private_addresses: Vec<String>,
    pub local_names: Vec<String>,
    pub other_addresses: Vec<String>,
    pub public_location: Option<GeoPoint>,
    pub public_ip_mismatch: bool,
}

/// The browser and hardware profile a website can build from page values.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BrowserExposure {
    pub name: Option<String>,
    pub version: Option<String>,
    pub os: Option<String>,
    pub platform: Option<String>,
    pub architecture: Option<String>,
    pub bitness: Option<String>,
    pub platform_version: Option<String>,
    pub device_model: Option<String>,
    pub mobile: Option<bool>,
    pub user_agent: Option<String>,
    pub languages: Vec<String>,
    pub time_zone: Option<String>,
    pub time_zone_offset_minutes: Option<i64>,
    pub screen: Option<String>,
    pub gpu: Option<String>,
    pub threads: Option<u32>,
    pub device_memory_gb: Option<f64>,
    pub touch_points: Option<u32>,
    pub canvas_hash: Option<String>,
    pub audio_hash: Option<String>,
    pub fonts: Vec<String>,
    pub fingerprint_id: Option<String>,
    pub client_hints: Vec<String>,
    pub privacy: Vec<String>,
    pub network_hints: Vec<String>,
}

/// What devices on the same network can learn, plus local exposure counts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LocalExposure {
    pub hostname: Option<String>,
    pub domain: Option<String>,
    pub part_of_domain: bool,
    pub addresses: Vec<String>,
    pub vpn_adapters: Vec<String>,
    pub exposed_services: usize,
    pub firewall: Option<String>,
}

/// One VPN leak finder line: a check, its status, and a short detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VpnStatus {
    Leak,
    Warning,
    Ok,
    Info,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnSignal {
    pub id: String,
    pub label: String,
    pub status: VpnStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VpnExposure {
    pub signals: Vec<VpnSignal>,
}

/// "You, as seen from outside": structured data for the top dossier, the map,
/// the VPN leak finder, and the exports. Display only; risk stays in findings.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ExposureProfile {
    pub ip: Option<IpExposure>,
    pub webrtc: WebRtcExposure,
    pub browser: BrowserExposure,
    pub local: LocalExposure,
    pub vpn: VpnExposure,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub schema_version: u32,
    pub app_version: String,
    pub generated_at: String,
    pub exposure: ExposureProfile,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub not_checked: Vec<NotCheckedItem>,
}

impl Report {
    /// Builds a report with an empty exposure profile, for tests and simple callers.
    pub fn new(
        app_version: impl Into<String>,
        generated_at: impl Into<String>,
        findings: Vec<Finding>,
        not_checked: Vec<NotCheckedItem>,
    ) -> Self {
        Self::with_exposure(
            app_version,
            generated_at,
            ExposureProfile::default(),
            findings,
            not_checked,
        )
    }

    /// Builds a report in display order: findings by risk (high first), then
    /// by id; not-checked items by id. The summary is counted from the result.
    pub fn with_exposure(
        app_version: impl Into<String>,
        generated_at: impl Into<String>,
        exposure: ExposureProfile,
        mut findings: Vec<Finding>,
        mut not_checked: Vec<NotCheckedItem>,
    ) -> Self {
        findings.sort_by(|a, b| {
            a.risk
                .sort_order()
                .cmp(&b.risk.sort_order())
                .then_with(|| a.id.cmp(&b.id))
        });
        not_checked.sort_by(|a, b| a.id.cmp(&b.id));
        let summary = Summary::count(&findings, &not_checked);
        Report {
            schema_version: SCHEMA_VERSION,
            app_version: app_version.into(),
            generated_at: generated_at.into(),
            exposure,
            summary,
            findings,
            not_checked,
        }
    }
}

/// Formats Unix seconds as a UTC ISO-8601 timestamp, for example
/// `2026-12-26T10:15:30Z`.
pub fn format_utc_iso8601(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64;
    let seconds_of_day = unix_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Current time as a UTC ISO-8601 timestamp. A clock before 1970 reads as the epoch.
pub fn now_utc_iso8601() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    format_utc_iso8601(seconds)
}

// Howard Hinnant's days-from-civil inverse: days since 1970-01-01 to (year, month, day).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, viewer: Viewer, risk: Risk) -> Finding {
        Finding {
            id: id.to_string(),
            viewer,
            risk,
            title: "Title".to_string(),
            observed: "Observed".to_string(),
            meaning: "Meaning".to_string(),
            fix: None,
        }
    }

    fn not_checked(id: &str, viewer: Viewer) -> NotCheckedItem {
        NotCheckedItem {
            id: id.to_string(),
            viewer,
            title: "Title".to_string(),
            reason: "Reason".to_string(),
        }
    }

    #[test]
    fn formats_known_utc_timestamps() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_iso8601(946_684_800), "2000-01-01T00:00:00Z");
        assert_eq!(format_utc_iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_utc_iso8601(1_798_280_130), "2026-12-26T10:15:30Z");
    }

    #[test]
    fn formats_leap_days_and_end_of_year() {
        assert_eq!(format_utc_iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_utc_iso8601(1_735_689_599), "2024-12-31T23:59:59Z");
        assert_eq!(format_utc_iso8601(1_735_689_600), "2025-01-01T00:00:00Z");
    }

    #[test]
    fn formats_the_current_time_as_utc_iso8601() {
        let now = now_utc_iso8601();
        assert_eq!(now.len(), 20, "unexpected timestamp: {now}");
        assert!(now.starts_with("20"), "unexpected timestamp: {now}");
        assert!(now.ends_with('Z'), "unexpected timestamp: {now}");
        assert_eq!(&now[10..11], "T");
    }

    #[test]
    fn serializes_findings_with_camel_case_fields_and_spec_strings() {
        let value = serde_json::to_value(Finding {
            id: "web.webrtc".to_string(),
            viewer: Viewer::InternetPeer,
            risk: Risk::Medium,
            title: "T".to_string(),
            observed: "O".to_string(),
            meaning: "M".to_string(),
            fix: Some("F".to_string()),
        })
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "id": "web.webrtc",
                "viewer": "internet-peer",
                "risk": "medium",
                "title": "T",
                "observed": "O",
                "meaning": "M",
                "fix": "F"
            })
        );
    }

    #[test]
    fn serializes_a_null_fix_as_null() {
        let value = serde_json::to_value(finding("web.x", Viewer::Website, Risk::Info)).unwrap();
        assert!(value.get("fix").unwrap().is_null());
    }

    #[test]
    fn serializes_every_viewer_and_risk_string() {
        let viewers = [
            (Viewer::Website, "website"),
            (Viewer::InternetPeer, "internet-peer"),
            (Viewer::LocalNetwork, "local-network"),
            (Viewer::DeviceOnly, "device-only"),
        ];
        for (variant, text) in viewers {
            assert_eq!(
                serde_json::to_value(variant).unwrap(),
                serde_json::json!(text)
            );
        }
        let risks = [
            (Risk::Info, "info"),
            (Risk::Low, "low"),
            (Risk::Medium, "medium"),
            (Risk::High, "high"),
        ];
        for (variant, text) in risks {
            assert_eq!(
                serde_json::to_value(variant).unwrap(),
                serde_json::json!(text)
            );
        }
    }

    #[test]
    fn serializes_not_checked_items_with_camel_case_fields() {
        let value = serde_json::to_value(not_checked("web.public-ip", Viewer::Website)).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "id": "web.public-ip",
                "viewer": "website",
                "title": "Title",
                "reason": "Reason"
            })
        );
    }

    #[test]
    fn new_report_sorts_findings_by_risk_then_id() {
        let report = Report::new(
            "0.1.0",
            "2026-12-26T10:15:30Z",
            vec![
                finding("b.info", Viewer::Website, Risk::Info),
                finding("z.high", Viewer::Website, Risk::High),
                finding("a.high", Viewer::Website, Risk::High),
                finding("c.low", Viewer::Website, Risk::Low),
                finding("m.medium", Viewer::Website, Risk::Medium),
            ],
            vec![
                not_checked("z.item", Viewer::Website),
                not_checked("a.item", Viewer::DeviceOnly),
            ],
        );
        let ids: Vec<&str> = report.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["a.high", "z.high", "m.medium", "c.low", "b.info"]);
        let not_checked_ids: Vec<&str> = report.not_checked.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(not_checked_ids, vec!["a.item", "z.item"]);
    }

    #[test]
    fn new_report_counts_the_summary() {
        let report = Report::new(
            "0.1.0",
            "2026-12-26T10:15:30Z",
            vec![
                finding("a", Viewer::Website, Risk::High),
                finding("b", Viewer::Website, Risk::High),
                finding("c", Viewer::Website, Risk::Medium),
                finding("d", Viewer::Website, Risk::Low),
                finding("e", Viewer::Website, Risk::Info),
                finding("f", Viewer::Website, Risk::Info),
            ],
            vec![not_checked("x", Viewer::Website)],
        );
        assert_eq!(
            report.summary,
            Summary {
                high: 2,
                medium: 1,
                low: 1,
                info: 2,
                not_checked: 1
            }
        );
    }

    #[test]
    fn serializes_a_report_with_spec_top_level_fields() {
        let report = Report::new(
            "0.1.0",
            "2026-12-26T10:15:30Z",
            vec![finding("web.headers", Viewer::Website, Risk::Info)],
            vec![not_checked("web.public-ip", Viewer::Website)],
        );
        let value = serde_json::to_value(&report).unwrap();
        let object = value.as_object().unwrap();
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "appVersion",
                "exposure",
                "findings",
                "generatedAt",
                "notChecked",
                "schemaVersion",
                "summary"
            ]
        );
        let text = serde_json::to_string(&report).unwrap();
        assert!(text.starts_with(r#"{"schemaVersion":2,"appVersion":"0.1.0","generatedAt":"2026-12-26T10:15:30Z","exposure":"#));
        assert_eq!(object["schemaVersion"], serde_json::json!(2));
        assert!(object["exposure"].is_object());
        assert_eq!(object["appVersion"], serde_json::json!("0.1.0"));
        assert_eq!(
            object["summary"],
            serde_json::json!({ "high": 0, "medium": 0, "low": 0, "info": 1, "notChecked": 1 })
        );
    }

    #[test]
    fn round_trips_through_json() {
        let report = Report::new(
            "0.1.0",
            "2026-12-26T10:15:30Z",
            vec![finding("web.headers", Viewer::Website, Risk::Info)],
            vec![not_checked("web.public-ip", Viewer::Website)],
        );
        let text = serde_json::to_string(&report).unwrap();
        let parsed: Report = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, report);
    }

    #[test]
    fn serializes_the_exposure_profile_with_camel_case_fields() {
        let profile = ExposureProfile {
            ip: Some(IpExposure {
                address: "203.0.113.42".to_string(),
                family: "IPv4".to_string(),
                isp: Some("Example ISP".to_string()),
                flags: vec!["Data center".to_string()],
                location: Some(GeoPoint {
                    city: Some("Phoenix".to_string()),
                    latitude: Some(33.4484),
                    longitude: Some(-112.074),
                    utc_offset_minutes: Some(-420),
                    ..GeoPoint::default()
                }),
                ..IpExposure::default()
            }),
            vpn: VpnExposure {
                signals: vec![VpnSignal {
                    id: "vpn.public-ip-consistency".to_string(),
                    label: "WebRTC public IP".to_string(),
                    status: VpnStatus::Leak,
                    detail: "WebRTC shows a different public IP.".to_string(),
                }],
            },
            ..ExposureProfile::default()
        };
        let report = Report::with_exposure(
            "0.1.0",
            "2026-12-26T10:15:30Z",
            profile,
            Vec::new(),
            Vec::new(),
        );
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(
            value["exposure"]["ip"]["location"]["utcOffsetMinutes"],
            serde_json::json!(-420)
        );
        assert_eq!(
            value["exposure"]["vpn"]["signals"][0]["status"],
            serde_json::json!("leak")
        );
        assert_eq!(
            value["exposure"]["webrtc"]["privateAddresses"],
            serde_json::json!([])
        );
        let parsed: Report = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, report);
    }
}
