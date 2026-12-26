use i_leaked_it_lib::checks::geo::{parse_geo_at, GeoOutcome};
use i_leaked_it_lib::checks::network::network_checks_not_checked;
use i_leaked_it_lib::checks::public_ip::{public_ip_check_with, PublicIpOutcome};
use i_leaked_it_lib::checks::web::BROWSER_TIMEOUT_REASON;
use i_leaked_it_lib::checks::windows::{parse_windows_snapshot, CollectorError, WindowsSnapshot};
use i_leaked_it_lib::report::{Finding, NotCheckedItem, Report, Risk, Viewer};
use i_leaked_it_lib::scan::{
    save_export_file, PreparedScan, ScanEngine, ScanTimeouts, UrlOpener, MAX_EXPORT_BYTES,
};
use i_leaked_it_lib::settings::ScanSettings;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FIXTURE_RESULT: &str = include_str!("fixtures/browser-result.json");
const FIXTURE_SNAPSHOT: &str = include_str!("fixtures/windows-snapshot.json");
const FIXTURE_GEO: &str = include_str!("fixtures/geo.json");
const GEO_FIXTURE_NOW: i64 = 1_798_279_200; // 2026-12-26T10:00:00Z

#[derive(Clone, Default)]
struct RecordingOpener {
    opened: Arc<Mutex<Vec<String>>>,
}

impl UrlOpener for RecordingOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        self.opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(url.to_string());
        Ok(())
    }
}

struct FailingOpener {
    opened: Arc<Mutex<Vec<String>>>,
}

impl UrlOpener for FailingOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        self.opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(url.to_string());
        Err("no default browser is set".to_string())
    }
}

fn fixture_snapshot() -> WindowsSnapshot {
    parse_windows_snapshot(FIXTURE_SNAPSHOT).expect("snapshot fixture parses")
}

fn stub_lookup(_settings: &ScanSettings, _timeout: Duration) -> PublicIpOutcome {
    let address: IpAddr = "203.0.113.42".parse().expect("valid IP");
    PublicIpOutcome::Finding {
        finding: Finding {
            id: "web.public-ip".to_string(),
            viewer: Viewer::Website,
            risk: Risk::Info,
            title: "Public IP address".to_string(),
            observed: format!("{address} (IPv4)"),
            meaning: "Any website you visit sees this address.".to_string(),
            fix: Some("Use a VPN if you do not want websites to see this address.".to_string()),
        },
        address,
    }
}

fn stub_geo(settings: &ScanSettings, ip: Option<IpAddr>, _timeout: Duration) -> GeoOutcome {
    if settings.offline_mode {
        return GeoOutcome::NotChecked(NotCheckedItem {
            id: "web.location".to_string(),
            viewer: Viewer::Website,
            title: "Approximate location".to_string(),
            reason: "Offline mode is on.".to_string(),
        });
    }
    let mut info = parse_geo_at(FIXTURE_GEO, GEO_FIXTURE_NOW).expect("geo fixture parses");
    match ip {
        Some(requested) if requested != info.ip => {
            info.ip = requested;
            info.location.city = Some("Berlin".to_string());
            info.location.region = Some("Berlin".to_string());
            info.location.country = Some("Germany".to_string());
            info.location.country_code = Some("DE".to_string());
            info.location.latitude = Some(52.52);
            info.location.longitude = Some(13.405);
            info.location.time_zone = Some("Europe/Berlin".to_string());
            info.location.utc_offset_minutes = Some(60);
        }
        _ => {}
    }
    GeoOutcome::Info(info)
}

fn stub_collector() -> Result<WindowsSnapshot, CollectorError> {
    Ok(fixture_snapshot())
}

fn fast_timeouts() -> ScanTimeouts {
    ScanTimeouts {
        browser: Duration::from_secs(2),
        collector: Duration::from_secs(2),
        ip_lookup: Duration::from_millis(500),
    }
}

type Lookup = Arc<dyn Fn(&ScanSettings, Duration) -> PublicIpOutcome + Send + Sync>;
type GeoLookup = Arc<dyn Fn(&ScanSettings, Option<IpAddr>, Duration) -> GeoOutcome + Send + Sync>;
type Collector = Arc<dyn Fn() -> Result<WindowsSnapshot, CollectorError> + Send + Sync>;

fn lookup_stub() -> Lookup {
    Arc::new(stub_lookup)
}

fn geo_stub() -> GeoLookup {
    Arc::new(stub_geo)
}

fn collector_stub() -> Collector {
    Arc::new(stub_collector)
}

fn stub_engine(opener: Box<dyn UrlOpener>, timeouts: ScanTimeouts) -> ScanEngine {
    ScanEngine::with_parts(
        opener,
        timeouts,
        lookup_stub(),
        geo_stub(),
        collector_stub(),
    )
}

fn agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    ureq::Agent::new_with_config(config)
}

fn base_and_token(url: &str) -> (String, String) {
    let (base, token) = url.split_once('#').expect("url has a token fragment");
    (base.trim_end_matches('/').to_string(), token.to_string())
}

fn port_from_url(url: &str) -> u16 {
    let (base, _) = base_and_token(url);
    base.strip_prefix("http://127.0.0.1:")
        .expect("loopback url")
        .parse::<u16>()
        .expect("port number")
}

// Simulates the test page: loads the page with a few headers, then posts one result.
fn browser_visit(agent: &ureq::Agent, url: &str, result_json: &str) -> u16 {
    let (base, token) = base_and_token(url);
    let response = agent
        .get(&format!("{base}/"))
        .header("User-Agent", "ScanTest/1.0")
        .header("Accept-Language", "en-US,en;q=0.9")
        .header("Cookie", "session=secret-cookie")
        .header("Authorization", "Bearer secret-auth")
        .call()
        .expect("page request completes");
    assert_eq!(response.status().as_u16(), 200);

    let response = agent
        .post(&format!("{base}/result"))
        .header("X-Scan-Token", token.as_str())
        .header("Content-Type", "application/json")
        .send(result_json)
        .expect("result post completes");
    response.status().as_u16()
}

fn wait_until_refused(port: u16) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&address, Duration::from_millis(300)).is_err() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn finding<'a>(report: &'a Report, id: &str) -> &'a Finding {
    report
        .findings
        .iter()
        .find(|finding| finding.id == id)
        .unwrap_or_else(|| panic!("missing finding {id}"))
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "i-leaked-it-scan-{name}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn scan_success_builds_the_full_sorted_report_and_closes_the_port() {
    let opener = RecordingOpener::default();
    let opened = Arc::clone(&opener.opened);
    let engine = stub_engine(Box::new(opener), fast_timeouts());

    let prepared = engine
        .prepare(ScanSettings::default())
        .expect("prepare succeeds");
    assert_eq!(prepared.scan_id.len(), 32);
    assert!(prepared
        .scan_id
        .chars()
        .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase()));
    assert!(prepared.url.starts_with("http://127.0.0.1:"));
    assert!(prepared.url.contains("/#"));
    assert_eq!(
        opened.lock().expect("lock").as_slice(),
        std::slice::from_ref(&prepared.url)
    );

    let agent = agent();
    assert_eq!(browser_visit(&agent, &prepared.url, FIXTURE_RESULT), 204);

    let report = engine.finish(&prepared.scan_id).expect("finish succeeds");
    assert_eq!(report.schema_version, 2);
    assert_eq!(report.app_version, "0.1.0");
    assert_eq!(report.generated_at.len(), 20);
    assert!(report.generated_at.ends_with('Z'));
    assert!(report.generated_at.contains('T'));
    assert!(report.not_checked.is_empty(), "{:?}", report.not_checked);
    assert_eq!(report.findings.len(), 35);

    // Summary counts match the findings.
    let count = |risk: Risk| report.findings.iter().filter(|f| f.risk == risk).count();
    assert_eq!(report.summary.high, count(Risk::High));
    assert_eq!(report.summary.medium, count(Risk::Medium));
    assert_eq!(report.summary.low, count(Risk::Low));
    assert_eq!(report.summary.info, count(Risk::Info));
    assert_eq!(report.summary.not_checked, 0);
    assert_eq!(report.summary.high, 0);
    assert_eq!(report.summary.medium, 10);
    assert_eq!(report.summary.low, 11);
    assert_eq!(report.summary.info, 14);

    // Findings are sorted by risk order, then by id.
    for pair in report.findings.windows(2) {
        let (first, second) = (&pair[0], &pair[1]);
        assert!(
            first.risk.sort_order() <= second.risk.sort_order(),
            "risk order broken: {} before {}",
            first.id,
            second.id
        );
        if first.risk == second.risk {
            assert!(
                first.id <= second.id,
                "id order broken: {} before {}",
                first.id,
                second.id
            );
        }
    }

    // ureq writes header names in lowercase on the wire, so compare without case.
    let headers_observed = finding(&report, "web.headers")
        .observed
        .to_ascii_lowercase();
    assert!(headers_observed.contains("user-agent: scantest/1.0"));
    assert!(headers_observed.contains("accept-language: en-us,en;q=0.9"));
    assert!(!headers_observed.contains("secret"));
    assert!(!headers_observed.contains("cookie"));
    assert!(!headers_observed.contains("authorization"));
    assert!(!headers_observed.contains(&base_and_token(&prepared.url).1));

    assert!(finding(&report, "web.user-agent")
        .observed
        .contains("Edg/131.0.0.0"));
    assert_eq!(finding(&report, "web.browser").risk, Risk::Info);
    assert_eq!(finding(&report, "web.webrtc").risk, Risk::Medium);
    assert_eq!(
        finding(&report, "web.public-ip").observed,
        "203.0.113.42 (IPv4)"
    );
    assert_eq!(finding(&report, "web.public-ip").risk, Risk::Info);
    assert_eq!(
        finding(&report, "net.hostname").observed,
        "DESKTOP-EXAMPLE (workgroup: WORKGROUP)"
    );
    assert_eq!(
        finding(&report, "net.listeners.tcp.445.all-interfaces").risk,
        Risk::Medium
    );
    assert_eq!(
        finding(&report, "net.p2p-clients.qbittorrent").risk,
        Risk::Medium
    );

    // Geolocation and VPN leak finding from the fixtures.
    assert_eq!(
        finding(&report, "web.location").observed,
        "Phoenix, Arizona, United States (33.4484, -112.0740)"
    );
    assert_eq!(finding(&report, "web.location").risk, Risk::Info);
    assert_eq!(finding(&report, "web.ip-details").risk, Risk::Info);
    assert_eq!(
        finding(&report, "web.ip-details").observed,
        "ISP: Example Hosting\nOrganization: Example Hosting Networks\nASN: AS64500\nFlags: none"
    );
    assert_eq!(
        finding(&report, "vpn.time-zone-mismatch").risk,
        Risk::Medium
    );
    assert!(report
        .findings
        .iter()
        .all(|f| f.id != "vpn.public-ip-mismatch"));

    // Exposure profile mirrors the same data as structured display fields.
    let exposure = &report.exposure;
    let ip = exposure.ip.as_ref().expect("ip exposure");
    assert_eq!(ip.address, "203.0.113.42");
    assert_eq!(ip.family, "IPv4");
    assert_eq!(ip.asn.as_deref(), Some("AS64500"));
    assert_eq!(
        ip.location
            .as_ref()
            .and_then(|location| location.city.as_deref()),
        Some("Phoenix")
    );
    assert_eq!(exposure.webrtc.public_addresses, vec!["203.0.113.42"]);
    assert_eq!(exposure.webrtc.private_addresses, vec!["192.168.1.23"]);
    assert_eq!(exposure.webrtc.local_names, vec!["7d1f3c9a2b4e.local"]);
    assert!(!exposure.webrtc.public_ip_mismatch);
    assert!(exposure.webrtc.public_location.is_none());
    assert_eq!(exposure.browser.name.as_deref(), Some("Microsoft Edge"));
    assert_eq!(exposure.browser.time_zone.as_deref(), Some("Europe/Berlin"));
    assert_eq!(exposure.browser.fonts.len(), 4);
    assert_eq!(exposure.browser.client_hints.len(), 5);
    assert_eq!(exposure.browser.privacy.len(), 5);
    assert_eq!(exposure.browser.network_hints.len(), 4);
    assert!(exposure.browser.fingerprint_id.is_some());
    assert_eq!(exposure.local.hostname.as_deref(), Some("DESKTOP-EXAMPLE"));
    assert_eq!(exposure.local.vpn_adapters, vec!["Tailscale"]);
    assert_eq!(exposure.local.exposed_services, 7);
    assert!(exposure.local.firewall.is_some());
    let signal_ids: Vec<&str> = exposure
        .vpn
        .signals
        .iter()
        .map(|signal| signal.id.as_str())
        .collect();
    assert_eq!(
        signal_ids,
        vec![
            "vpn.public-ip-consistency",
            "vpn.webrtc-private-address",
            "vpn.time-zone",
            "vpn.ip-reputation",
            "vpn.adapter",
            "vpn.local-hostname"
        ]
    );
    let tz_signal = &exposure.vpn.signals[2];
    assert_eq!(
        tz_signal.status,
        i_leaked_it_lib::report::VpnStatus::Warning
    );

    // The server port is closed after finish.
    let port = port_from_url(&prepared.url);
    assert!(
        wait_until_refused(port),
        "port {port} still open after finish"
    );

    // The same scan cannot be finished twice.
    let error = engine
        .finish(&prepared.scan_id)
        .expect_err("second finish fails");
    assert!(error.contains("no longer active"), "{error}");
}

#[test]
fn scan_json_report_keeps_the_spec_contract() {
    let engine = stub_engine(Box::new(RecordingOpener::default()), fast_timeouts());
    let prepared = engine.prepare(ScanSettings::default()).expect("prepare");
    let agent = agent();
    assert_eq!(browser_visit(&agent, &prepared.url, FIXTURE_RESULT), 204);
    let report = engine.finish(&prepared.scan_id).expect("finish");

    let value = serde_json::to_value(&report).expect("serializes");
    let object = value.as_object().expect("object");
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
    assert_eq!(object["schemaVersion"], serde_json::json!(2));
    let exposure = object["exposure"].as_object().expect("exposure object");
    let mut exposure_keys: Vec<&str> = exposure.keys().map(String::as_str).collect();
    exposure_keys.sort_unstable();
    assert_eq!(
        exposure_keys,
        vec!["browser", "ip", "local", "vpn", "webrtc"]
    );
    assert_eq!(
        exposure["vpn"]["signals"]
            .as_array()
            .expect("signals")
            .len(),
        6
    );
    assert_eq!(
        object["summary"]["notChecked"],
        serde_json::json!(report.not_checked.len())
    );
    for finding in object["findings"].as_array().expect("findings array") {
        let mut fields: Vec<&str> = finding
            .as_object()
            .expect("finding object")
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            vec!["fix", "id", "meaning", "observed", "risk", "title", "viewer"]
        );
    }
}

#[test]
fn scan_timeout_marks_18_browser_checks_not_checked() {
    let engine = stub_engine(
        Box::new(RecordingOpener::default()),
        ScanTimeouts {
            browser: Duration::from_millis(250),
            collector: Duration::from_secs(2),
            ip_lookup: Duration::from_millis(500),
        },
    );
    let prepared = engine.prepare(ScanSettings::default()).expect("prepare");

    let started = Instant::now();
    let report = engine.finish(&prepared.scan_id).expect("finish");
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");

    assert_eq!(report.not_checked.len(), 18);
    let mut ids: Vec<&str> = report
        .not_checked
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        vec![
            "web.audio",
            "web.browser",
            "web.canvas",
            "web.client-hints",
            "web.cookies",
            "web.fingerprint",
            "web.fonts",
            "web.hardware",
            "web.headers",
            "web.languages",
            "web.network-hints",
            "web.privacy-signals",
            "web.screen",
            "web.timezone",
            "web.user-agent",
            "web.webgl",
            "web.webgpu",
            "web.webrtc",
        ]
    );
    for item in &report.not_checked {
        assert_eq!(item.viewer, Viewer::Website, "{}", item.id);
        assert_eq!(item.reason, BROWSER_TIMEOUT_REASON, "{}", item.id);
        assert!(!item.title.trim().is_empty());
    }
    assert_eq!(
        BROWSER_TIMEOUT_REASON,
        "The test page did not send a result within 30 seconds."
    );

    // Local checks and the public IP lookup still produce findings.
    assert_eq!(
        finding(&report, "web.public-ip").observed,
        "203.0.113.42 (IPv4)"
    );
    assert_eq!(finding(&report, "net.hostname").risk, Risk::Low);
    assert_eq!(finding(&report, "web.location").risk, Risk::Info);
    assert_eq!(
        finding(&report, "web.ip-details").observed.lines().count(),
        4
    );
    assert_eq!(report.findings.len(), 16);
    assert_eq!(report.summary.not_checked, 18);
    assert!(report.findings.iter().all(|f| !f.id.starts_with("web.")
        || matches!(
            f.id.as_str(),
            "web.public-ip" | "web.location" | "web.ip-details"
        )));
    assert!(report
        .findings
        .iter()
        .all(|f| f.id != "vpn.time-zone-mismatch"));
    assert!(report.exposure.browser.name.is_none());
    assert!(report.exposure.ip.is_some());
    assert_eq!(
        report.exposure.local.hostname.as_deref(),
        Some("DESKTOP-EXAMPLE")
    );
    assert!(wait_until_refused(port_from_url(&prepared.url)));
}

#[test]
fn scan_offline_marks_public_ip_location_and_webrtc_not_checked_and_still_completes() {
    let opener = RecordingOpener::default();
    let lookup: Lookup = Arc::new(public_ip_check_with);
    let engine = ScanEngine::with_parts(
        Box::new(opener),
        fast_timeouts(),
        lookup,
        geo_stub(),
        collector_stub(),
    );
    let settings = ScanSettings {
        offline_mode: true,
        ..ScanSettings::default()
    };
    let prepared = engine.prepare(settings).expect("prepare");

    // The page receives a null STUN URL in offline mode.
    let agent = agent();
    let (base, _) = base_and_token(&prepared.url);
    let mut config = agent
        .get(&format!("{base}/config"))
        .call()
        .expect("config responds");
    let config_body = config.body_mut().read_to_string().expect("config body");
    let config_json: serde_json::Value = serde_json::from_str(&config_body).expect("config JSON");
    assert_eq!(config_json, serde_json::json!({ "stunUrl": null }));

    assert_eq!(browser_visit(&agent, &prepared.url, FIXTURE_RESULT), 204);
    let report = engine.finish(&prepared.scan_id).expect("finish");

    let ids: Vec<&str> = report
        .not_checked
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(ids, vec!["web.location", "web.public-ip", "web.webrtc"]);
    for item in &report.not_checked {
        assert_eq!(item.reason, "Offline mode is on.", "{}", item.id);
    }
    assert!(report.findings.iter().all(|f| !matches!(
        f.id.as_str(),
        "web.public-ip" | "web.location" | "web.ip-details" | "web.webrtc"
    )));
    assert!(report
        .findings
        .iter()
        .all(|f| f.id != "vpn.public-ip-mismatch" && f.id != "vpn.time-zone-mismatch"));
    assert_eq!(report.findings.len(), 30);
    assert!(report.findings.iter().all(|f| f.risk != Risk::High));
    assert_eq!(report.summary.not_checked, 3);
    assert_eq!(report.summary.medium, 8);
    assert_eq!(report.summary.low, 11);
    assert_eq!(report.summary.info, 11);
    // Exposure keeps local and browser facts but no IP location or WebRTC addresses.
    assert!(report.exposure.ip.is_none());
    assert!(report.exposure.webrtc.public_addresses.is_empty());
    assert!(!report.exposure.webrtc.public_ip_mismatch);
    assert_eq!(
        report.exposure.browser.name.as_deref(),
        Some("Microsoft Edge")
    );
    assert_eq!(report.exposure.local.vpn_adapters, vec!["Tailscale"]);
    let signals = &report.exposure.vpn.signals;
    assert_eq!(
        signals[0].status,
        i_leaked_it_lib::report::VpnStatus::Unknown
    );
    assert_eq!(signals[0].detail, "Offline mode is on.");
    assert_eq!(
        signals[2].status,
        i_leaked_it_lib::report::VpnStatus::Unknown
    );
    // Local checks still run offline.
    assert_eq!(finding(&report, "net.hostname").risk, Risk::Low);
    assert!(finding(&report, "web.headers")
        .observed
        .to_ascii_lowercase()
        .contains("user-agent: scantest/1.0"));
}

#[test]
fn scan_replacement_stops_the_previous_server_and_rejects_its_id() {
    let opener = RecordingOpener::default();
    let opened = Arc::clone(&opener.opened);
    let engine = stub_engine(Box::new(opener), fast_timeouts());

    let first = engine
        .prepare(ScanSettings::default())
        .expect("first prepare");
    let first_port = port_from_url(&first.url);
    let second = engine
        .prepare(ScanSettings::default())
        .expect("second prepare");

    assert_ne!(first.scan_id, second.scan_id);
    assert_ne!(first.url, second.url);
    assert!(
        wait_until_refused(first_port),
        "old port still open after replacement"
    );
    assert_eq!(opened.lock().expect("lock").len(), 2);

    let error = engine
        .finish(&first.scan_id)
        .expect_err("replaced scan is gone");
    assert!(error.contains("no longer active"), "{error}");
    assert!(engine.finish("unknown-id").is_err());

    let agent = agent();
    assert_eq!(browser_visit(&agent, &second.url, FIXTURE_RESULT), 204);
    let report = engine.finish(&second.scan_id).expect("second finish");
    assert_eq!(report.findings.len(), 35);
    assert!(wait_until_refused(port_from_url(&second.url)));
}

#[test]
fn scan_prepare_rejects_invalid_settings_without_opening_the_browser() {
    let opener = RecordingOpener::default();
    let opened = Arc::clone(&opener.opened);
    let engine = stub_engine(Box::new(opener), fast_timeouts());

    let bad_echo = ScanSettings {
        ip_echo_url: "http://insecure.example/ip".to_string(),
        ..ScanSettings::default()
    };
    let error = engine.prepare(bad_echo).expect_err("must reject");
    assert!(error.contains("https://"), "{error}");

    let bad_stun = ScanSettings {
        stun_url: "http://stun.example:3478".to_string(),
        ..ScanSettings::default()
    };
    let error = engine.prepare(bad_stun).expect_err("must reject");
    assert!(error.contains("stun:"), "{error}");

    assert!(opened.lock().expect("lock").is_empty());
    assert!(engine.finish("anything").is_err());
}

#[test]
fn scan_opener_failure_cleans_up_the_server() {
    let opened = Arc::new(Mutex::new(Vec::new()));
    let engine = stub_engine(
        Box::new(FailingOpener {
            opened: Arc::clone(&opened),
        }),
        fast_timeouts(),
    );
    let error = engine
        .prepare(ScanSettings::default())
        .expect_err("opener fails");
    assert!(error.contains("Could not open the test page"), "{error}");

    let opened = opened.lock().expect("lock");
    assert_eq!(opened.len(), 1);
    let port = port_from_url(&opened[0]);
    assert!(
        wait_until_refused(port),
        "port still open after opener failure"
    );
}

#[test]
fn scan_collector_timeout_marks_all_network_checks_not_checked() {
    let slow: Collector = Arc::new(|| {
        std::thread::sleep(Duration::from_millis(700));
        Ok(fixture_snapshot())
    });
    let engine = ScanEngine::with_parts(
        Box::new(RecordingOpener::default()),
        ScanTimeouts {
            browser: Duration::from_secs(2),
            collector: Duration::from_millis(120),
            ip_lookup: Duration::from_millis(500),
        },
        lookup_stub(),
        geo_stub(),
        slow,
    );
    let prepared = engine.prepare(ScanSettings::default()).expect("prepare");
    let agent = agent();
    assert_eq!(browser_visit(&agent, &prepared.url, FIXTURE_RESULT), 204);

    let started = Instant::now();
    let report = engine.finish(&prepared.scan_id).expect("finish");
    assert!(started.elapsed() < Duration::from_millis(650));

    let mut ids: Vec<&str> = report
        .not_checked
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        vec![
            "net.dns",
            "net.firewall",
            "net.hostname",
            "net.interfaces",
            "net.listeners",
            "net.p2p-clients"
        ]
    );
    for item in &report.not_checked {
        assert_eq!(item.reason, CollectorError::Timeout.reason(), "{}", item.id);
    }
    assert!(report.findings.iter().all(|f| !f.id.starts_with("net.")));
    assert_eq!(report.findings.len(), 22);
    assert_eq!(report.summary.not_checked, 6);
    assert_eq!(
        finding(&report, "vpn.time-zone-mismatch").risk,
        Risk::Medium
    );
    assert!(report.exposure.local.hostname.is_none());
    assert_eq!(report.exposure.local.exposed_services, 0);
    assert!(report.exposure.local.firewall.is_none());
    assert_eq!(
        report
            .exposure
            .vpn
            .signals
            .iter()
            .find(|signal| signal.id == "vpn.local-hostname")
            .expect("hostname signal")
            .status,
        i_leaked_it_lib::report::VpnStatus::Unknown
    );
}

#[test]
fn scan_collector_error_marks_all_network_checks_not_checked() {
    let failing: Collector = Arc::new(|| Err(CollectorError::BadOutput("not json".to_string())));
    let engine = ScanEngine::with_parts(
        Box::new(RecordingOpener::default()),
        fast_timeouts(),
        lookup_stub(),
        geo_stub(),
        failing,
    );
    let prepared = engine.prepare(ScanSettings::default()).expect("prepare");
    let agent = agent();
    assert_eq!(browser_visit(&agent, &prepared.url, FIXTURE_RESULT), 204);

    let report = engine.finish(&prepared.scan_id).expect("finish");
    assert_eq!(report.not_checked.len(), 6);
    let expected = network_checks_not_checked(&CollectorError::BadOutput("x".to_string()).reason());
    for item in &report.not_checked {
        assert_eq!(item.reason, expected[0].reason, "{}", item.id);
        assert_eq!(
            item.reason,
            "The Windows data collector did not return usable data."
        );
    }
    assert!(report.findings.iter().all(|f| !f.id.starts_with("net.")));
    assert_eq!(report.findings.len(), 22);
    assert!(report.exposure.local.hostname.is_none());
    assert!(report.exposure.local.addresses.is_empty());
}

#[test]
fn scan_malformed_browser_result_marks_the_browser_checks_not_checked() {
    let engine = stub_engine(Box::new(RecordingOpener::default()), fast_timeouts());
    let prepared = engine.prepare(ScanSettings::default()).expect("prepare");
    let agent = agent();
    // Valid JSON with a wrong field type cannot be read as a browser result.
    assert_eq!(
        browser_visit(&agent, &prepared.url, r#"{"userAgent": 42}"#),
        204
    );

    let report = engine.finish(&prepared.scan_id).expect("finish");
    assert_eq!(report.not_checked.len(), 18);
    for item in &report.not_checked {
        assert_eq!(item.viewer, Viewer::Website);
        assert!(
            item.reason.contains("could not be read"),
            "{}: {}",
            item.id,
            item.reason
        );
    }
    assert!(report.findings.iter().all(|f| !f.id.starts_with("web.")
        || matches!(
            f.id.as_str(),
            "web.public-ip" | "web.location" | "web.ip-details"
        )));
    assert_eq!(
        finding(&report, "web.public-ip").observed,
        "203.0.113.42 (IPv4)"
    );
    assert_eq!(report.findings.len(), 16);
    assert!(report.exposure.browser.name.is_none());
    assert!(report.exposure.browser.fingerprint_id.is_none());
    assert!(report.exposure.webrtc.public_addresses.is_empty());
}

#[test]
fn scan_leaked_webrtc_public_ip_is_looked_up_and_rated_high() {
    // Echo returns 198.51.100.7, but WebRTC still reveals 203.0.113.42.
    let lookup: Lookup = Arc::new(|_settings: &ScanSettings, _timeout: Duration| {
        let address: IpAddr = "198.51.100.7".parse().expect("valid IP");
        PublicIpOutcome::Finding {
            finding: Finding {
                id: "web.public-ip".to_string(),
                viewer: Viewer::Website,
                risk: Risk::Info,
                title: "Public IP address".to_string(),
                observed: "198.51.100.7 (IPv4)".to_string(),
                meaning: "Any website you visit sees this address.".to_string(),
                fix: None,
            },
            address,
        }
    });
    let geo_calls: Arc<Mutex<Vec<Option<IpAddr>>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&geo_calls);
    let geo: GeoLookup = Arc::new(move |settings, ip, timeout| {
        recorded.lock().expect("lock").push(ip);
        let mut outcome = stub_geo(settings, ip, timeout);
        if let GeoOutcome::Info(info) = &mut outcome {
            match ip {
                None => info.ip = "198.51.100.7".parse().expect("valid IP"),
                Some(requested) => {
                    info.ip = requested;
                    info.location.city = Some("Berlin".to_string());
                    info.location.region = Some("Berlin".to_string());
                    info.location.country = Some("Germany".to_string());
                    info.location.latitude = Some(52.52);
                    info.location.longitude = Some(13.405);
                    info.location.time_zone = Some("Europe/Berlin".to_string());
                    info.location.utc_offset_minutes = Some(60);
                }
            }
        }
        outcome
    });
    let engine = ScanEngine::with_parts(
        Box::new(RecordingOpener::default()),
        fast_timeouts(),
        lookup,
        geo,
        collector_stub(),
    );
    let prepared = engine.prepare(ScanSettings::default()).expect("prepare");
    let agent = agent();
    assert_eq!(browser_visit(&agent, &prepared.url, FIXTURE_RESULT), 204);
    let report = engine.finish(&prepared.scan_id).expect("finish");

    assert_eq!(
        geo_calls.lock().expect("lock").as_slice(),
        &[None, Some("203.0.113.42".parse().expect("valid IP"))]
    );
    assert!(report.not_checked.is_empty(), "{:?}", report.not_checked);
    assert_eq!(report.findings.len(), 36);
    assert_eq!(report.summary.high, 1);
    assert_eq!(report.summary.medium, 10);
    assert_eq!(report.summary.low, 11);
    assert_eq!(report.summary.info, 14);

    let mismatch = finding(&report, "vpn.public-ip-mismatch");
    assert_eq!(mismatch.risk, Risk::High);
    assert_eq!(mismatch.viewer, Viewer::Website);
    assert_eq!(
        mismatch.observed,
        "Public IP: 198.51.100.7\nWebRTC public IP: 203.0.113.42\nWebRTC IP location: Berlin, Germany (52.5200, 13.4050)"
    );
    assert!(mismatch.fix.is_some());

    let exposure = &report.exposure;
    assert_eq!(
        exposure.ip.as_ref().map(|ip| ip.address.as_str()),
        Some("198.51.100.7")
    );
    assert_eq!(exposure.webrtc.public_addresses, vec!["203.0.113.42"]);
    assert!(exposure.webrtc.public_ip_mismatch);
    let leaked_location = exposure
        .webrtc
        .public_location
        .as_ref()
        .expect("leaked location");
    assert_eq!(leaked_location.city.as_deref(), Some("Berlin"));
    assert_eq!(leaked_location.longitude, Some(13.405));
    let signals = &exposure.vpn.signals;
    assert_eq!(signals[0].status, i_leaked_it_lib::report::VpnStatus::Leak);
    assert!(signals[0].detail.contains("203.0.113.42"));
    assert!(signals[0].detail.contains("198.51.100.7"));
    assert_eq!(
        signals[2].status,
        i_leaked_it_lib::report::VpnStatus::Warning
    );
}

#[test]
fn scan_stops_after_leaked_ip_lookup_when_geo_url_is_empty() {
    // No geolocation: the self lookup is not checked and no leaked IP lookup happens.
    let geo_calls: Arc<Mutex<Vec<Option<IpAddr>>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&geo_calls);
    let geo: GeoLookup = Arc::new(move |settings, ip, timeout| {
        recorded.lock().expect("lock").push(ip);
        if ip.is_some() || settings.geo_url.trim().is_empty() {
            return GeoOutcome::NotChecked(NotCheckedItem {
                id: "web.location".to_string(),
                viewer: Viewer::Website,
                title: "Approximate location".to_string(),
                reason: "No geolocation URL is set.".to_string(),
            });
        }
        stub_geo(settings, ip, timeout)
    });
    let lookup: Lookup = Arc::new(|_settings: &ScanSettings, _timeout: Duration| {
        let address: IpAddr = "198.51.100.7".parse().expect("valid IP");
        PublicIpOutcome::Finding {
            finding: Finding {
                id: "web.public-ip".to_string(),
                viewer: Viewer::Website,
                risk: Risk::Info,
                title: "Public IP address".to_string(),
                observed: "198.51.100.7 (IPv4)".to_string(),
                meaning: "Any website you visit sees this address.".to_string(),
                fix: None,
            },
            address,
        }
    });
    let engine = ScanEngine::with_parts(
        Box::new(RecordingOpener::default()),
        fast_timeouts(),
        lookup,
        geo,
        collector_stub(),
    );
    let settings = ScanSettings {
        geo_url: String::new(),
        ..ScanSettings::default()
    };
    let prepared = engine.prepare(settings).expect("prepare");
    let agent = agent();
    assert_eq!(browser_visit(&agent, &prepared.url, FIXTURE_RESULT), 204);
    let report = engine.finish(&prepared.scan_id).expect("finish");

    assert_eq!(geo_calls.lock().expect("lock").as_slice(), &[None]);
    assert_eq!(report.not_checked.len(), 1);
    assert_eq!(report.not_checked[0].id, "web.location");
    assert_eq!(report.not_checked[0].reason, "No geolocation URL is set.");
    // Echo IP is known, so the WebRTC mismatch is still high without geolocation.
    let mismatch = finding(&report, "vpn.public-ip-mismatch");
    assert_eq!(mismatch.risk, Risk::High);
    assert!(report
        .findings
        .iter()
        .all(|f| f.id != "vpn.time-zone-mismatch" && f.id != "web.location"));
    let ip = report.exposure.ip.as_ref().expect("ip exposure");
    assert_eq!(ip.address, "198.51.100.7");
    assert_eq!(ip.location, None);
    assert!(report.exposure.webrtc.public_ip_mismatch);
    assert!(report.exposure.webrtc.public_location.is_none());
    let signals = &report.exposure.vpn.signals;
    assert_eq!(signals[0].status, i_leaked_it_lib::report::VpnStatus::Leak);
    assert_eq!(
        signals[2].status,
        i_leaked_it_lib::report::VpnStatus::Unknown
    );
    assert_eq!(
        signals[3].status,
        i_leaked_it_lib::report::VpnStatus::Unknown
    );
}

#[test]
fn scan_cancel_active_stops_the_server_and_rejects_finish() {
    let engine = stub_engine(Box::new(RecordingOpener::default()), fast_timeouts());
    let prepared = engine.prepare(ScanSettings::default()).expect("prepare");
    let port = port_from_url(&prepared.url);

    engine.cancel_active();
    assert!(
        wait_until_refused(port),
        "port {port} still open after cancel"
    );
    assert!(engine.finish(&prepared.scan_id).is_err());
    // Cancel is safe when nothing is active.
    engine.cancel_active();
}

#[test]
fn scan_prepared_serializes_with_camel_case() {
    let value = serde_json::to_value(PreparedScan {
        scan_id: "abc123".to_string(),
        url: "http://127.0.0.1:5000/#token".to_string(),
    })
    .expect("serializes");
    assert_eq!(
        value,
        serde_json::json!({
            "scanId": "abc123",
            "url": "http://127.0.0.1:5000/#token"
        })
    );
}

#[test]
fn scan_save_export_writes_the_file() {
    let dir = temp_dir("export-ok");
    let path = dir.join("i-leaked-it-report.html");
    save_export_file(&path, "<!doctype html>\n<p>report</p>\n").expect("writes");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        "<!doctype html>\n<p>report</p>\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_save_export_rejects_oversized_content() {
    let dir = temp_dir("export-big");
    let path = dir.join("big.json");
    let big = "a".repeat(MAX_EXPORT_BYTES + 1);
    let error = save_export_file(&path, &big).expect_err("must reject");
    assert!(error.contains("too large"), "{error}");
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_save_export_accepts_content_at_the_limit() {
    let dir = temp_dir("export-limit");
    let path = dir.join("limit.json");
    let content = "a".repeat(MAX_EXPORT_BYTES);
    save_export_file(&path, &content).expect("limit is allowed");
    let metadata = std::fs::metadata(&path).expect("metadata");
    assert_eq!(metadata.len() as usize, MAX_EXPORT_BYTES);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_save_export_rejects_invalid_paths() {
    let dir = temp_dir("export-invalid");
    assert!(save_export_file(Path::new(""), "x").is_err());
    assert!(save_export_file(&dir, "x").is_err());
    assert!(save_export_file(&dir.join("missing-folder").join("report.html"), "x").is_err());
    assert!(!dir.join("report.html").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
