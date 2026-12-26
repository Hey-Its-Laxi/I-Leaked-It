//! Scan lifecycle: start the loopback server and collector, wait for the
//! browser result, run the public IP lookup, join the collector, and assemble
//! the report. No Tauri types here, so tests run without a window or browser.

use crate::checks::exposure::{build_exposure, local_exposure, ExposureInputs};
use crate::checks::geo::{
    geo_check_for_ip_with, geo_check_with, ip_details_finding, location_finding, GeoInfo,
    GeoOutcome,
};
use crate::checks::network::{evaluate_network_checks, network_checks_not_checked};
use crate::checks::public_ip::{public_ip_check_with, PublicIpOutcome, LOOKUP_TIMEOUT};
use crate::checks::vpn::{evaluate_vpn, leaked_public_ips, webrtc_summary, VpnInputs};
use crate::checks::web::{browser_checks_timeout, evaluate_web_checks, BrowserResult};
use crate::checks::windows::{
    collect_windows_snapshot, CollectorError, WindowsSnapshot, COLLECTOR_TIMEOUT,
};
use crate::report::{now_utc_iso8601, Report};
use crate::settings::ScanSettings;
use crate::test_server::TestServer;
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const BROWSER_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_EXPORT_BYTES: usize = 10 * 1024 * 1024;
const MALFORMED_RESULT_REASON: &str = "The test page sent a result that could not be read.";

/// Opens a URL in the browser. Production uses the Tauri opener plugin; tests use a stub.
pub trait UrlOpener: Send + Sync {
    fn open(&self, url: &str) -> Result<(), String>;
}

/// Injectable time limits. Defaults are the spec values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanTimeouts {
    pub browser: Duration,
    pub collector: Duration,
    pub ip_lookup: Duration,
}

impl Default for ScanTimeouts {
    fn default() -> Self {
        ScanTimeouts {
            browser: BROWSER_TIMEOUT,
            collector: COLLECTOR_TIMEOUT,
            ip_lookup: LOOKUP_TIMEOUT,
        }
    }
}

/// Returned by `prepare_scan`. The token is in the URL fragment only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedScan {
    pub scan_id: String,
    pub url: String,
}

type PublicIpLookup = dyn Fn(&ScanSettings, Duration) -> PublicIpOutcome + Send + Sync;
/// Geolocation lookup. `None` looks up the caller's own IP; `Some(ip)` looks up
/// one specific address, used for a public IP that WebRTC revealed.
type GeoLookup = dyn Fn(&ScanSettings, Option<IpAddr>, Duration) -> GeoOutcome + Send + Sync;
type SnapshotCollector = dyn Fn() -> Result<WindowsSnapshot, CollectorError> + Send + Sync;

/// Owns the one active scan and the dependencies needed to run it.
pub struct ScanEngine {
    opener: Box<dyn UrlOpener>,
    timeouts: ScanTimeouts,
    lookup_public_ip: Arc<PublicIpLookup>,
    lookup_geo: Arc<GeoLookup>,
    collect_snapshot: Arc<SnapshotCollector>,
    app_version: String,
    active: Mutex<Option<ActiveScan>>,
}

struct ActiveScan {
    scan_id: String,
    server: TestServer,
    settings: ScanSettings,
    collector: Option<Receiver<Result<WindowsSnapshot, CollectorError>>>,
}

impl ScanEngine {
    /// Engine with the real lookups, the real Windows collector, and spec timeouts.
    pub fn production(opener: Box<dyn UrlOpener>) -> Self {
        let lookup: Arc<PublicIpLookup> = Arc::new(public_ip_check_with);
        let lookup_geo: Arc<GeoLookup> = Arc::new(|settings, ip, timeout| match ip {
            Some(ip) => geo_check_for_ip_with(settings, ip, timeout),
            None => geo_check_with(settings, timeout),
        });
        let collector: Arc<SnapshotCollector> = Arc::new(collect_windows_snapshot);
        Self::with_parts(
            opener,
            ScanTimeouts::default(),
            lookup,
            lookup_geo,
            collector,
        )
    }

    /// Engine with injected dependencies, for tests.
    pub fn with_parts(
        opener: Box<dyn UrlOpener>,
        timeouts: ScanTimeouts,
        lookup_public_ip: Arc<PublicIpLookup>,
        lookup_geo: Arc<GeoLookup>,
        collect_snapshot: Arc<SnapshotCollector>,
    ) -> Self {
        ScanEngine {
            opener,
            timeouts,
            lookup_public_ip,
            lookup_geo,
            collect_snapshot,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            active: Mutex::new(None),
        }
    }

    /// Validates settings, replaces any active scan, starts the loopback server
    /// and the Windows collector, opens the test page URL, and returns its id.
    pub fn prepare(&self, settings: ScanSettings) -> Result<PreparedScan, String> {
        let settings = settings.validated()?;

        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut previous) = active.take() {
            previous.server.stop();
        }

        let scan_id = random_hex_16()?;
        let stun_url = if settings.offline_mode {
            None
        } else {
            Some(settings.stun_url.clone())
        };
        let server = TestServer::start(stun_url)?;
        let url = server.url();

        let (sender, receiver) = mpsc::channel();
        let collect = Arc::clone(&self.collect_snapshot);
        thread::Builder::new()
            .name("windows-collector".to_string())
            .spawn(move || {
                let _ = sender.send(collect());
            })
            .map_err(|error| {
                format!("Could not start the Windows data collector thread: {error}")
            })?;

        if let Err(error) = self.opener.open(&url) {
            return Err(format!(
                "Could not open the test page in the default browser: {error}"
            ));
        }

        *active = Some(ActiveScan {
            scan_id: scan_id.clone(),
            server,
            settings,
            collector: Some(receiver),
        });
        Ok(PreparedScan { scan_id, url })
    }

    /// Finishes the active scan with the matching id.
    ///
    /// Waits up to the browser timeout for the test page result, runs the
    /// public IP and geolocation lookups, waits up to the collector timeout
    /// for the Windows snapshot, runs the VPN leak finder, then builds the
    /// sorted report with the exposure profile and stops the server.
    pub fn finish(&self, scan_id: &str) -> Result<Report, String> {
        let scan = {
            let mut active = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match active.as_ref() {
                Some(scan) if scan.scan_id == scan_id => active.take(),
                _ => None,
            }
        };
        let Some(mut scan) = scan else {
            return Err("This scan is no longer active. Run a new scan.".to_string());
        };

        let browser_value = scan.server.wait_for_result(self.timeouts.browser);
        let request_headers = scan.server.request_headers();
        scan.server.stop();

        let mut findings = Vec::new();
        let mut not_checked = Vec::new();
        let mut browser_result: Option<BrowserResult> = None;

        match browser_value {
            Some(value) => match serde_json::from_value::<BrowserResult>(value) {
                Ok(result) => {
                    let outcome = evaluate_web_checks(
                        request_headers.as_deref(),
                        Some(&result),
                        scan.settings.offline_mode,
                    );
                    findings.extend(outcome.findings);
                    not_checked.extend(outcome.not_checked);
                    browser_result = Some(result);
                }
                Err(_) => {
                    // A posted result with the wrong shape cannot be trusted per field.
                    let mut items = browser_checks_timeout();
                    for item in &mut items {
                        item.reason = MALFORMED_RESULT_REASON.to_string();
                    }
                    not_checked.extend(items);
                }
            },
            None => {
                let outcome = evaluate_web_checks(None, None, scan.settings.offline_mode);
                findings.extend(outcome.findings);
                not_checked.extend(outcome.not_checked);
            }
        }

        let mut echo_ip: Option<IpAddr> = None;
        match (self.lookup_public_ip)(&scan.settings, self.timeouts.ip_lookup) {
            PublicIpOutcome::Finding { finding, address } => {
                echo_ip = Some(address);
                findings.push(finding);
            }
            PublicIpOutcome::NotChecked(item) => not_checked.push(item),
        }

        let mut geo: Option<GeoInfo> = None;
        match (self.lookup_geo)(&scan.settings, None, self.timeouts.ip_lookup) {
            GeoOutcome::Info(info) => {
                findings.push(location_finding(&info));
                findings.push(ip_details_finding(&info));
                geo = Some(info);
            }
            GeoOutcome::NotChecked(item) => not_checked.push(item),
        }

        let offline = scan.settings.offline_mode;
        let summary = webrtc_summary(browser_result.as_ref(), offline);
        let reference = echo_ip.or_else(|| geo.as_ref().map(|info| info.ip));
        let leaked = leaked_public_ips(&summary, reference);
        let mut webrtc_geo: Option<GeoInfo> = None;
        if let Some(first) = leaked.first() {
            if !offline && !scan.settings.geo_url.trim().is_empty() {
                if let GeoOutcome::Info(info) =
                    (self.lookup_geo)(&scan.settings, Some(*first), self.timeouts.ip_lookup)
                {
                    if info.ip == *first {
                        webrtc_geo = Some(info);
                    }
                }
            }
        }

        let snapshot_result = match scan.collector.take() {
            Some(receiver) => match receiver.recv_timeout(self.timeouts.collector) {
                Ok(result) => result,
                Err(RecvTimeoutError::Timeout) => Err(CollectorError::Timeout),
                Err(RecvTimeoutError::Disconnected) => Err(CollectorError::Failed(
                    "the collector thread ended without data".to_string(),
                )),
            },
            None => Err(CollectorError::Failed(
                "the collector was not started".to_string(),
            )),
        };
        let mut snapshot: Option<WindowsSnapshot> = None;
        match snapshot_result {
            Ok(collected) => {
                let outcome = evaluate_network_checks(&collected);
                findings.extend(outcome.findings);
                not_checked.extend(outcome.not_checked);
                snapshot = Some(collected);
            }
            Err(error) => not_checked.extend(network_checks_not_checked(&error.reason())),
        }

        let local = local_exposure(snapshot.as_ref(), &findings);
        let vpn = evaluate_vpn(&VpnInputs {
            browser: browser_result.as_ref(),
            echo_ip,
            geo: geo.as_ref(),
            webrtc_geo: webrtc_geo.as_ref(),
            offline,
            hostname: local.hostname.as_deref(),
            vpn_adapters: &local.vpn_adapters,
        });
        findings.extend(vpn.findings);

        let exposure = build_exposure(ExposureInputs {
            offline,
            browser: browser_result.as_ref(),
            echo_ip,
            geo: geo.as_ref(),
            webrtc_geo: webrtc_geo.as_ref(),
            local,
            vpn_signals: vpn.signals,
        });

        Ok(Report::with_exposure(
            self.app_version.clone(),
            now_utc_iso8601(),
            exposure,
            findings,
            not_checked,
        ))
    }

    /// Stops the active scan's server, if any. Called on app exit.
    pub fn cancel_active(&self) {
        let previous = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(mut scan) = previous {
            scan.server.stop();
        }
    }
}

fn random_hex_16() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| format!("Could not generate a scan id: {error}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Writes a UTF-8 export to the exact path the user picked in the Save dialog.
/// Rejects content over 10 MiB and unusable paths.
pub fn save_export_file(path: &Path, contents: &str) -> Result<(), String> {
    if contents.len() > MAX_EXPORT_BYTES {
        return Err("The export is too large to save. The limit is 10 MiB.".to_string());
    }
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err("Choose a file to save the export to.".to_string());
    }
    if path.is_dir() {
        return Err("The export path is a folder. Choose a file name.".to_string());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err("The export folder does not exist.".to_string());
        }
    }
    std::fs::write(path, contents.as_bytes())
        .map_err(|error| format!("Could not save the export: {error}"))
}
