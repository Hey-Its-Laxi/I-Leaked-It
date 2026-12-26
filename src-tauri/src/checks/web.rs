//! Website checks: request headers captured by the test server and the JSON
//! result posted by the browser test page. Every check becomes one finding or
//! one "Not checked" item. Risk levels come only from `rules.rs`.

use super::{classify_address, AddressClass};
use crate::report::{Finding, NotCheckedItem, Risk, Viewer};
use crate::rules;
use serde::Deserialize;
use std::collections::HashSet;

pub const BROWSER_TIMEOUT_REASON: &str = "The test page did not send a result within 30 seconds.";
pub const OFFLINE_REASON: &str = "Offline mode is on.";

const TITLE_HEADERS: &str = "Request headers";
const TITLE_USER_AGENT: &str = "User agent";
const TITLE_BROWSER: &str = "Browser and platform";
const TITLE_CLIENT_HINTS: &str = "Browser client hints";
const TITLE_LANGUAGES: &str = "Preferred languages";
const TITLE_TIMEZONE: &str = "Time zone";
const TITLE_SCREEN: &str = "Screen";
const TITLE_HARDWARE: &str = "Hardware";
const TITLE_COOKIES: &str = "Cookies";
const TITLE_PRIVACY_SIGNALS: &str = "Privacy signals and storage";
const TITLE_NETWORK_HINTS: &str = "Connection hints";
const TITLE_CANVAS: &str = "Canvas fingerprint";
const TITLE_WEBGL: &str = "WebGL graphics details";
const TITLE_AUDIO: &str = "Audio fingerprint";
const TITLE_WEBGPU: &str = "WebGPU graphics details";
const TITLE_FONTS: &str = "Installed fonts";
const TITLE_FINGERPRINT: &str = "Combined browser fingerprint";
const TITLE_WEBRTC: &str = "WebRTC connection addresses";

/// The 18 browser-dependent web checks in display order.
const BROWSER_CHECK_TITLES: [(&str, &str); 18] = [
    ("web.headers", TITLE_HEADERS),
    ("web.user-agent", TITLE_USER_AGENT),
    ("web.browser", TITLE_BROWSER),
    ("web.client-hints", TITLE_CLIENT_HINTS),
    ("web.languages", TITLE_LANGUAGES),
    ("web.timezone", TITLE_TIMEZONE),
    ("web.screen", TITLE_SCREEN),
    ("web.hardware", TITLE_HARDWARE),
    ("web.cookies", TITLE_COOKIES),
    ("web.privacy-signals", TITLE_PRIVACY_SIGNALS),
    ("web.network-hints", TITLE_NETWORK_HINTS),
    ("web.canvas", TITLE_CANVAS),
    ("web.webgl", TITLE_WEBGL),
    ("web.audio", TITLE_AUDIO),
    ("web.webgpu", TITLE_WEBGPU),
    ("web.fonts", TITLE_FONTS),
    ("web.fingerprint", TITLE_FINGERPRINT),
    ("web.webrtc", TITLE_WEBRTC),
];

/// JSON result posted by `test-page/page.js`. Every field is optional so a
/// partial result still yields findings for the checks that did run.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BrowserResult {
    pub user_agent: Option<String>,
    pub platform: Option<String>,
    pub languages: Option<Vec<String>>,
    pub time_zone: Option<String>,
    pub time_zone_offset_minutes: Option<i64>,
    pub screen: Option<ScreenInfo>,
    pub threads: Option<u32>,
    pub device_memory_gb: Option<f64>,
    pub touch_points: Option<u32>,
    pub cookie_enabled: Option<bool>,
    pub canvas: Option<CanvasInfo>,
    pub webgl: Option<WebGlInfo>,
    pub webrtc: Option<WebRtcInfo>,
    pub user_agent_data: Option<UserAgentDataInfo>,
    pub privacy: Option<PrivacyInfo>,
    pub network: Option<NetworkHintsInfo>,
    pub fonts: Option<Vec<String>>,
    pub audio: Option<AudioInfo>,
    pub webgpu: Option<WebGpuInfo>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BrandVersion {
    pub brand: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UserAgentDataInfo {
    pub brands: Option<Vec<BrandVersion>>,
    pub mobile: Option<bool>,
    pub platform: Option<String>,
    pub platform_version: Option<String>,
    pub architecture: Option<String>,
    pub bitness: Option<String>,
    pub model: Option<String>,
    pub full_version_list: Option<Vec<BrandVersion>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PrivacyInfo {
    pub do_not_track: Option<String>,
    pub global_privacy_control: Option<bool>,
    pub local_storage: Option<bool>,
    pub indexed_db: Option<bool>,
    pub pdf_viewer_enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NetworkHintsInfo {
    pub effective_type: Option<String>,
    pub downlink_mbps: Option<f64>,
    pub rtt_ms: Option<f64>,
    pub save_data: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AudioInfo {
    pub supported: Option<bool>,
    pub hash: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WebGpuInfo {
    pub available: Option<bool>,
    pub vendor: Option<String>,
    pub architecture: Option<String>,
    pub device: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ScreenInfo {
    pub width: Option<f64>,
    pub height: Option<f64>,
    pub pixel_ratio: Option<f64>,
    pub color_depth: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CanvasInfo {
    pub supported: Option<bool>,
    pub hash: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WebGlInfo {
    pub vendor: Option<String>,
    pub renderer: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WebRtcInfo {
    pub gathered: Option<bool>,
    pub skipped: Option<bool>,
    pub candidates: Option<Vec<IceCandidate>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IceCandidate {
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub address: Option<String>,
    pub protocol: Option<String>,
}

/// Findings and not-checked items produced by the website checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebOutcome {
    pub findings: Vec<Finding>,
    pub not_checked: Vec<NotCheckedItem>,
}

/// All 18 browser-dependent web checks as "Not checked" after a browser timeout.
pub fn browser_checks_timeout() -> Vec<NotCheckedItem> {
    BROWSER_CHECK_TITLES
        .iter()
        .map(|(id, title)| not_checked(id, title, BROWSER_TIMEOUT_REASON))
        .collect()
}

/// Runs the 18 browser-dependent checks.
///
/// `result` is `None` when the browser did not post a result in time, which
/// marks all 18 checks as "Not checked". Missing fields mark only the checks
/// that need them as "Not checked". `web.public-ip` is handled separately.
pub fn evaluate_web_checks(
    request_headers: Option<&[(String, String)]>,
    result: Option<&BrowserResult>,
    offline: bool,
) -> WebOutcome {
    let Some(result) = result else {
        return WebOutcome {
            findings: Vec::new(),
            not_checked: browser_checks_timeout(),
        };
    };

    let mut outcome = WebOutcome::default();
    headers_check(request_headers, &mut outcome);
    user_agent_check(result, &mut outcome);
    browser_check(result, &mut outcome);
    client_hints_check(result, &mut outcome);
    languages_check(result, &mut outcome);
    timezone_check(result, &mut outcome);
    screen_check(result, &mut outcome);
    hardware_check(result, &mut outcome);
    cookies_check(result, &mut outcome);
    privacy_signals_check(result, &mut outcome);
    network_hints_check(result, &mut outcome);
    canvas_check(result, &mut outcome);
    webgl_check(result, &mut outcome);
    audio_check(result, &mut outcome);
    webgpu_check(result, &mut outcome);
    fonts_check(result, &mut outcome);
    fingerprint_check(result, &mut outcome);
    webrtc_check(result, offline, &mut outcome);
    outcome
}

fn finding(
    id: &str,
    risk: Risk,
    title: &str,
    observed: String,
    meaning: &str,
    fix: Option<&str>,
) -> Finding {
    Finding {
        id: id.to_string(),
        viewer: Viewer::Website,
        risk,
        title: title.to_string(),
        observed,
        meaning: meaning.to_string(),
        fix: fix.map(str::to_string),
    }
}

fn not_checked(id: &str, title: &str, reason: &str) -> NotCheckedItem {
    NotCheckedItem {
        id: id.to_string(),
        viewer: Viewer::Website,
        title: title.to_string(),
        reason: reason.to_string(),
    }
}

fn is_redacted_request_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("x-scan-token")
}

fn headers_check(headers: Option<&[(String, String)]>, outcome: &mut WebOutcome) {
    let Some(headers) = headers else {
        outcome.not_checked.push(not_checked(
            "web.headers",
            TITLE_HEADERS,
            "The test server did not receive the page request headers.",
        ));
        return;
    };
    let lines: Vec<String> = headers
        .iter()
        .filter(|(name, _)| !is_redacted_request_header(name))
        .map(|(name, value)| format!("{name}: {value}"))
        .collect();
    if lines.is_empty() {
        outcome.not_checked.push(not_checked(
            "web.headers",
            TITLE_HEADERS,
            "The test server did not receive any request headers.",
        ));
        return;
    }
    outcome.findings.push(finding(
        "web.headers",
        Risk::Info,
        TITLE_HEADERS,
        lines.join("\n"),
        "Your browser sends these headers with every request to a website. They show your browser, language, and system hints.",
        Some("If you want to send less detail, use a browser with privacy protections or an extension that changes request headers."),
    ));
}

pub(crate) fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|text| !text.is_empty())
}

fn user_agent_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(user_agent) = non_empty(result.user_agent.as_deref()) else {
        outcome.not_checked.push(not_checked(
            "web.user-agent",
            TITLE_USER_AGENT,
            "The test page did not report a user agent.",
        ));
        return;
    };
    outcome.findings.push(finding(
        "web.user-agent",
        Risk::Info,
        TITLE_USER_AGENT,
        user_agent.to_string(),
        "Every website receives this user agent string. It names your browser, its version, and your operating system.",
        Some("If you think this is more detail than you want to share, use a browser with privacy protections or an extension that changes your user agent."),
    ));
}

fn browser_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(user_agent) = non_empty(result.user_agent.as_deref()) else {
        outcome.not_checked.push(not_checked(
            "web.browser",
            TITLE_BROWSER,
            "The test page did not report a user agent.",
        ));
        return;
    };
    let (browser_name, version) = parse_browser(user_agent);
    let platform = non_empty(result.platform.as_deref());
    let os = match platform {
        Some(platform) => describe_platform(platform),
        None => os_from_user_agent(user_agent).unwrap_or("an unknown operating system"),
    };
    let browser_text = match version {
        Some(version) => format!("{browser_name} {version}"),
        None => browser_name.to_string(),
    };
    let observed = match platform {
        Some(platform) => format!("{browser_text} on {os} (navigator.platform: {platform})"),
        None => format!("{browser_text} on {os} (platform not reported)"),
    };
    outcome.findings.push(finding(
        "web.browser",
        Risk::Info,
        TITLE_BROWSER,
        observed,
        "A website can tell which browser, version, and operating system you use. This helps track you and target outdated software.",
        Some("Keep your browser updated to the newest version."),
    ));
}

fn token_version(user_agent: &str, marker: &str) -> Option<String> {
    let start = user_agent.find(marker)? + marker.len();
    let version: String = user_agent[start..]
        .chars()
        .take_while(|character| {
            character.is_ascii_digit() || *character == '.' || *character == '_'
        })
        .collect();
    if version.is_empty() {
        None
    } else {
        Some(version.replace('_', "."))
    }
}

pub(crate) fn parse_browser(user_agent: &str) -> (&'static str, Option<String>) {
    // Edge and Opera user agents also contain "Chrome/", so check them first.
    let markers = [
        ("Edg/", "Microsoft Edge"),
        ("EdgA/", "Microsoft Edge"),
        ("EdgiOS/", "Microsoft Edge"),
        ("OPR/", "Opera"),
        ("CriOS/", "Google Chrome"),
        ("Chrome/", "Google Chrome"),
        ("FxiOS/", "Mozilla Firefox"),
        ("Firefox/", "Mozilla Firefox"),
    ];
    for (marker, name) in markers {
        if let Some(version) = token_version(user_agent, marker) {
            return (name, Some(version));
        }
    }
    if user_agent.contains("Safari/") {
        return ("Safari", token_version(user_agent, "Version/"));
    }
    ("Another browser", None)
}

pub(crate) fn describe_platform(platform: &str) -> &str {
    let lower = platform.to_ascii_lowercase();
    if lower == "win32" || lower.starts_with("windows") {
        "Windows"
    } else if lower == "macintel" || lower.starts_with("mac") {
        "macOS"
    } else if lower.starts_with("iphone") {
        "iOS"
    } else if lower.starts_with("ipad") {
        "iPadOS"
    } else if lower.starts_with("android") {
        "Android"
    } else if lower.starts_with("linux") {
        "Linux"
    } else {
        platform
    }
}

pub(crate) fn os_from_user_agent(user_agent: &str) -> Option<&'static str> {
    if user_agent.contains("Windows") {
        Some("Windows")
    } else if user_agent.contains("Android") {
        Some("Android")
    } else if user_agent.contains("CrOS") {
        Some("ChromeOS")
    } else if user_agent.contains("iPhone") || user_agent.contains("iPad") {
        Some("iOS")
    } else if user_agent.contains("Mac OS X") || user_agent.contains("Macintosh") {
        Some("macOS")
    } else if user_agent.contains("Linux") {
        Some("Linux")
    } else {
        None
    }
}

fn languages_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let languages: Vec<&str> = result
        .languages
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|language| language.trim())
        .filter(|language| !language.is_empty())
        .collect();
    if languages.is_empty() {
        outcome.not_checked.push(not_checked(
            "web.languages",
            TITLE_LANGUAGES,
            "The test page did not report preferred languages.",
        ));
        return;
    }
    outcome.findings.push(finding(
        "web.languages",
        Risk::Info,
        TITLE_LANGUAGES,
        languages.join(", "),
        "Websites see your preferred languages in order. They hint at your region and background.",
        Some("If you think your language list is too personal to reveal, change it in your browser language settings."),
    ));
}

/// Converts `Date.getTimezoneOffset()` minutes (UTC minus local) into `UTC+HH:MM`.
pub(crate) fn format_utc_offset(offset_minutes: i64) -> Option<String> {
    if !(-24 * 60..=24 * 60).contains(&offset_minutes) {
        return None;
    }
    let utc_offset = -offset_minutes;
    let sign = if utc_offset < 0 { '-' } else { '+' };
    let absolute = utc_offset.unsigned_abs();
    Some(format!(
        "UTC{sign}{:02}:{:02}",
        absolute / 60,
        absolute % 60
    ))
}

fn timezone_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let zone = non_empty(result.time_zone.as_deref());
    let offset = result.time_zone_offset_minutes.and_then(format_utc_offset);
    let observed = match (zone, offset) {
        (Some(zone), Some(offset)) => format!("{zone} ({offset})"),
        (Some(zone), None) => zone.to_string(),
        (None, Some(offset)) => format!("UTC offset {offset}"),
        (None, None) => {
            outcome.not_checked.push(not_checked(
                "web.timezone",
                TITLE_TIMEZONE,
                "The test page did not report a time zone.",
            ));
            return;
        }
    };
    outcome.findings.push(finding(
        "web.timezone",
        Risk::Info,
        TITLE_TIMEZONE,
        observed,
        "Websites can read your time zone with JavaScript. It narrows down where you are.",
        Some("If you do not want websites to see your time zone, set it in Windows Settings > Time & language, or use a browser that hides it."),
    ));
}

pub(crate) fn format_number(value: f64) -> String {
    if value.fract() == 0.0 {
        format!("{}", value as u64)
    } else {
        format!("{value}")
    }
}

fn screen_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(screen) = result.screen.as_ref() else {
        outcome.not_checked.push(not_checked(
            "web.screen",
            TITLE_SCREEN,
            "The test page did not report screen details.",
        ));
        return;
    };
    let width = screen
        .width
        .filter(|value| value.is_finite() && *value > 0.0);
    let height = screen
        .height
        .filter(|value| value.is_finite() && *value > 0.0);
    let (Some(width), Some(height)) = (width, height) else {
        outcome.not_checked.push(not_checked(
            "web.screen",
            TITLE_SCREEN,
            "The test page did not report the screen size.",
        ));
        return;
    };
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
    outcome.findings.push(finding(
        "web.screen",
        Risk::Low,
        TITLE_SCREEN,
        parts.join(", "),
        "Websites see your screen size and display details. This adds detail to your browser fingerprint.",
        Some("If you do not want to reveal your screen size, use a browser or extension that resists fingerprinting."),
    ));
}

fn hardware_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let mut parts = Vec::new();
    if let Some(threads) = result.threads.filter(|value| *value > 0) {
        parts.push(format!("{threads} CPU threads"));
    }
    if let Some(memory) = result
        .device_memory_gb
        .filter(|value| value.is_finite() && *value > 0.0)
    {
        parts.push(format!("{} GB device memory", format_number(memory)));
    }
    if let Some(touch_points) = result.touch_points {
        parts.push(format!("{touch_points} touch points"));
    }
    if parts.is_empty() {
        outcome.not_checked.push(not_checked(
            "web.hardware",
            TITLE_HARDWARE,
            "The test page did not report hardware details.",
        ));
        return;
    }
    outcome.findings.push(finding(
        "web.hardware",
        Risk::Low,
        TITLE_HARDWARE,
        parts.join(", "),
        "Websites can read hints about your CPU threads, memory, and touch support. These details help fingerprint your device.",
        Some("If you do not want to reveal hardware details, use a browser or extension that resists fingerprinting."),
    ));
}

fn cookies_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(enabled) = result.cookie_enabled else {
        outcome.not_checked.push(not_checked(
            "web.cookies",
            TITLE_COOKIES,
            "The test page did not report the cookie setting.",
        ));
        return;
    };
    let (observed, fix) = if enabled {
        (
            "Cookies are accepted by this browser.".to_string(),
            Some("Block third-party cookies in your browser settings."),
        )
    } else {
        ("Cookies are blocked by this browser.".to_string(), None)
    };
    outcome.findings.push(finding(
        "web.cookies",
        Risk::Info,
        TITLE_COOKIES,
        observed,
        "When cookies are accepted, websites can store identifiers in your browser and recognize you later.",
        fix,
    ));
}

fn canvas_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(canvas) = result.canvas.as_ref() else {
        outcome.not_checked.push(not_checked(
            "web.canvas",
            TITLE_CANVAS,
            "The test page did not report canvas details.",
        ));
        return;
    };
    let Some(supported) = canvas.supported else {
        outcome.not_checked.push(not_checked(
            "web.canvas",
            TITLE_CANVAS,
            "The test page did not report whether canvas readback works.",
        ));
        return;
    };
    if supported {
        let hash = non_empty(canvas.hash.as_deref());
        let observed = match hash {
            Some(hash) => format!("Canvas readback works. Short SHA-256 hash: {hash}"),
            None => "Canvas readback works. The hash is not available.".to_string(),
        };
        outcome.findings.push(finding(
            "web.canvas",
            Risk::Low,
            TITLE_CANVAS,
            observed,
            "A website can draw hidden text and images on a canvas and hash the result. Small differences in your graphics setup make this a fingerprint that can help track you.",
            Some("Use a privacy extension that blocks canvas readback."),
        ));
    } else {
        outcome.findings.push(finding(
            "web.canvas",
            Risk::Low,
            TITLE_CANVAS,
            "Canvas readback is blocked.".to_string(),
            "Your browser blocks reading back drawn images from a canvas. Websites cannot use this fingerprint.",
            None,
        ));
    }
}

fn webgl_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(webgl) = result.webgl.as_ref() else {
        outcome.not_checked.push(not_checked(
            "web.webgl",
            TITLE_WEBGL,
            "The test page did not report WebGL details.",
        ));
        return;
    };
    let vendor = non_empty(webgl.vendor.as_deref());
    let renderer = non_empty(webgl.renderer.as_deref());
    let observed = match (vendor, renderer) {
        (Some(vendor), Some(renderer)) => format!("{vendor} / {renderer}"),
        (Some(vendor), None) => vendor.to_string(),
        (None, Some(renderer)) => renderer.to_string(),
        (None, None) => {
            outcome.not_checked.push(not_checked(
                "web.webgl",
                TITLE_WEBGL,
                "The test page did not report WebGL vendor or renderer.",
            ));
            return;
        }
    };
    outcome.findings.push(finding(
        "web.webgl",
        Risk::Low,
        TITLE_WEBGL,
        observed,
        "WebGL (a browser feature for 3D graphics) exposes your graphics card and driver names. These strings are a strong fingerprinting hint.",
        Some("If you do not want to reveal your graphics card, use a browser or extension that blocks WebGL."),
    ));
}

fn format_brand_list(brands: &[BrandVersion]) -> Option<String> {
    let items: Vec<String> = brands
        .iter()
        .filter_map(|entry| {
            let brand = non_empty(entry.brand.as_deref())?;
            Some(match non_empty(entry.version.as_deref()) {
                Some(version) => format!("{brand} {version}"),
                None => brand.to_string(),
            })
        })
        .collect();
    if items.is_empty() {
        None
    } else {
        Some(items.join(", "))
    }
}

pub(crate) fn client_hints_lines(data: &UserAgentDataInfo) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(brands) = data.brands.as_deref().and_then(format_brand_list) {
        lines.push(format!("Brands: {brands}"));
    }
    if let Some(brands) = data
        .full_version_list
        .as_deref()
        .and_then(format_brand_list)
    {
        lines.push(format!("Full versions: {brands}"));
    }
    let platform = non_empty(data.platform.as_deref());
    let platform_version = non_empty(data.platform_version.as_deref());
    match (platform, platform_version) {
        (Some(platform), Some(version)) => lines.push(format!("Platform: {platform} {version}")),
        (Some(platform), None) => lines.push(format!("Platform: {platform}")),
        (None, Some(version)) => lines.push(format!("Platform version: {version}")),
        (None, None) => {}
    }
    let architecture = non_empty(data.architecture.as_deref());
    let bitness = non_empty(data.bitness.as_deref());
    match (architecture, bitness) {
        (Some(architecture), Some(bitness)) => {
            lines.push(format!("Architecture: {architecture}, bitness: {bitness}"))
        }
        (Some(architecture), None) => lines.push(format!("Architecture: {architecture}")),
        (None, Some(bitness)) => lines.push(format!("Bitness: {bitness}")),
        (None, None) => {}
    }
    if let Some(model) = non_empty(data.model.as_deref()) {
        lines.push(format!("Device model: {model}"));
    }
    if let Some(mobile) = data.mobile {
        lines.push(format!("Mobile: {}", if mobile { "yes" } else { "no" }));
    }
    lines
}

fn client_hints_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(data) = result.user_agent_data.as_ref() else {
        outcome.not_checked.push(not_checked(
            "web.client-hints",
            TITLE_CLIENT_HINTS,
            "The test page did not report browser client hints.",
        ));
        return;
    };
    let lines = client_hints_lines(data);
    if lines.is_empty() {
        outcome.not_checked.push(not_checked(
            "web.client-hints",
            TITLE_CLIENT_HINTS,
            "The test page did not report browser client hints.",
        ));
        return;
    }
    outcome.findings.push(finding(
        "web.client-hints",
        Risk::Info,
        TITLE_CLIENT_HINTS,
        lines.join("\n"),
        "Chromium browsers send these high-detail client hints when a website asks. They show the browser brands, platform version, and CPU architecture.",
        Some("If you do not want to share these hints, use a browser or extension that limits client hints."),
    ));
}

fn describe_on_off(value: bool) -> &'static str {
    if value {
        "on"
    } else {
        "off"
    }
}

pub(crate) fn privacy_signals_lines(privacy: &PrivacyInfo) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(value) = privacy.global_privacy_control {
        lines.push(format!(
            "Global Privacy Control: {}",
            describe_on_off(value)
        ));
    }
    if let Some(dnt) = non_empty(privacy.do_not_track.as_deref()) {
        let label = match dnt {
            "1" => "1 (enabled)",
            "0" => "0 (disabled)",
            other => other,
        };
        lines.push(format!("Do Not Track: {label}"));
    } else if privacy.do_not_track.is_some() {
        lines.push("Do Not Track: not set".to_string());
    }
    if let Some(value) = privacy.local_storage {
        lines.push(format!(
            "localStorage: {}",
            if value { "available" } else { "blocked" }
        ));
    }
    if let Some(value) = privacy.indexed_db {
        lines.push(format!(
            "IndexedDB: {}",
            if value { "available" } else { "blocked" }
        ));
    }
    if let Some(value) = privacy.pdf_viewer_enabled {
        lines.push(format!("Built-in PDF viewer: {}", describe_on_off(value)));
    }
    lines
}

fn privacy_signals_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(privacy) = result.privacy.as_ref() else {
        outcome.not_checked.push(not_checked(
            "web.privacy-signals",
            TITLE_PRIVACY_SIGNALS,
            "The test page did not report privacy signals.",
        ));
        return;
    };
    let lines = privacy_signals_lines(privacy);
    if lines.is_empty() {
        outcome.not_checked.push(not_checked(
            "web.privacy-signals",
            TITLE_PRIVACY_SIGNALS,
            "The test page did not report privacy signals.",
        ));
        return;
    }
    outcome.findings.push(finding(
        "web.privacy-signals",
        Risk::Info,
        TITLE_PRIVACY_SIGNALS,
        lines.join("\n"),
        "Websites can read these browser settings. They show whether you ask sites not to track you, and whether sites can store data in your browser.",
        Some("If you want sites to see a Do Not Track or Global Privacy Control signal, turn it on in your browser privacy settings."),
    ));
}

pub(crate) fn network_hints_lines(network: &NetworkHintsInfo) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(effective_type) = non_empty(network.effective_type.as_deref()) {
        lines.push(format!("Effective connection type: {effective_type}"));
    }
    if let Some(downlink) = network
        .downlink_mbps
        .filter(|value| value.is_finite() && *value >= 0.0)
    {
        lines.push(format!(
            "Downlink estimate: {} Mbps",
            format_number(downlink)
        ));
    }
    if let Some(rtt) = network
        .rtt_ms
        .filter(|value| value.is_finite() && *value >= 0.0)
    {
        lines.push(format!(
            "Round-trip time estimate: {} ms",
            format_number(rtt)
        ));
    }
    if let Some(save_data) = network.save_data {
        lines.push(format!("Data saver: {}", describe_on_off(save_data)));
    }
    lines
}

fn network_hints_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(network) = result.network.as_ref() else {
        outcome.not_checked.push(not_checked(
            "web.network-hints",
            TITLE_NETWORK_HINTS,
            "The test page did not report connection hints.",
        ));
        return;
    };
    let lines = network_hints_lines(network);
    if lines.is_empty() {
        outcome.not_checked.push(not_checked(
            "web.network-hints",
            TITLE_NETWORK_HINTS,
            "The test page did not report connection hints.",
        ));
        return;
    }
    outcome.findings.push(finding(
        "web.network-hints",
        Risk::Low,
        TITLE_NETWORK_HINTS,
        lines.join("\n"),
        "The browser's Network Information API shows a connection type and speed estimates. Websites can use these to fingerprint your connection.",
        Some("If you do not want to reveal connection hints, use a browser or extension that blocks them."),
    ));
}

fn audio_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(audio) = result.audio.as_ref() else {
        outcome.not_checked.push(not_checked(
            "web.audio",
            TITLE_AUDIO,
            "The test page did not report audio fingerprint details.",
        ));
        return;
    };
    match audio.supported {
        Some(true) => {}
        Some(false) => {
            outcome.not_checked.push(not_checked(
                "web.audio",
                TITLE_AUDIO,
                "Audio fingerprinting is blocked in this browser.",
            ));
            return;
        }
        None => {
            outcome.not_checked.push(not_checked(
                "web.audio",
                TITLE_AUDIO,
                "The test page did not report whether audio processing works.",
            ));
            return;
        }
    }
    let observed = match non_empty(audio.hash.as_deref()) {
        Some(hash) => format!("Audio processing works. Short SHA-256 hash: {hash}"),
        None => "Audio processing works. The hash is not available.".to_string(),
    };
    outcome.findings.push(finding(
        "web.audio",
        Risk::Low,
        TITLE_AUDIO,
        observed,
        "A website can process a silent tone with audio filters and hash the result. Small differences in your audio hardware and software make this a fingerprint that can help track you.",
        Some("Use a browser or privacy extension that blocks audio fingerprinting."),
    ));
}

fn webgpu_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(webgpu) = result.webgpu.as_ref() else {
        outcome.not_checked.push(not_checked(
            "web.webgpu",
            TITLE_WEBGPU,
            "The test page did not report WebGPU details.",
        ));
        return;
    };
    match webgpu.available {
        Some(true) => {}
        Some(false) => {
            outcome.not_checked.push(not_checked(
                "web.webgpu",
                TITLE_WEBGPU,
                "No WebGPU adapter is available in this browser.",
            ));
            return;
        }
        None => {
            outcome.not_checked.push(not_checked(
                "web.webgpu",
                TITLE_WEBGPU,
                "The test page did not report whether WebGPU is available.",
            ));
            return;
        }
    }
    let mut lines = Vec::new();
    for (label, value) in [
        ("Vendor", webgpu.vendor.as_deref()),
        ("Architecture", webgpu.architecture.as_deref()),
        ("Device", webgpu.device.as_deref()),
        ("Description", webgpu.description.as_deref()),
    ] {
        if let Some(value) = non_empty(value) {
            lines.push(format!("{label}: {value}"));
        }
    }
    let observed = if lines.is_empty() {
        "WebGPU is available. No adapter details were reported.".to_string()
    } else {
        lines.join("\n")
    };
    outcome.findings.push(finding(
        "web.webgpu",
        Risk::Low,
        TITLE_WEBGPU,
        observed,
        "WebGPU is a newer browser graphics interface. It can expose your graphics adapter's vendor, architecture, and device name, which is a strong fingerprinting hint.",
        Some("If you do not want to reveal your graphics card, use a browser or extension that blocks WebGPU."),
    ));
}

fn fonts_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some(fonts) = result.fonts.as_deref() else {
        outcome.not_checked.push(not_checked(
            "web.fonts",
            TITLE_FONTS,
            "The test page did not report detected fonts.",
        ));
        return;
    };
    let names: Vec<&str> = fonts
        .iter()
        .map(|font| font.trim())
        .filter(|font| !font.is_empty())
        .collect();
    let observed = if names.is_empty() {
        "No common fonts were detected by text width measurement.".to_string()
    } else {
        format!("{} fonts detected: {}", names.len(), names.join(", "))
    };
    outcome.findings.push(finding(
        "web.fonts",
        Risk::Low,
        TITLE_FONTS,
        observed,
        "Websites can measure the width of hidden text to guess which fonts are installed. Your font list is a strong fingerprint that can help track you.",
        Some("Use a browser or privacy extension that limits font fingerprinting."),
    ));
}

fn fnv1a64(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn fingerprint_hints_text(data: &UserAgentDataInfo) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(brands) = data.brands.as_deref().and_then(format_brand_list) {
        parts.push(brands);
    }
    for value in [
        data.platform.as_deref(),
        data.platform_version.as_deref(),
        data.architecture.as_deref(),
        data.bitness.as_deref(),
        data.model.as_deref(),
    ] {
        if let Some(value) = non_empty(value) {
            parts.push(value.to_string());
        }
    }
    if let Some(mobile) = data.mobile {
        parts.push(format!("mobile={mobile}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("|"))
    }
}

/// Builds the combined browser fingerprint ID from the traits the page
/// reported. Returns `None` when fewer than five traits are present, so a
/// thin result cannot produce a misleadingly stable ID.
pub(crate) fn browser_fingerprint(result: &BrowserResult) -> Option<(String, usize)> {
    let mut traits: Vec<String> = Vec::new();
    if let Some(value) = non_empty(result.user_agent.as_deref()) {
        traits.push(format!("ua={value}"));
    }
    if let Some(value) = non_empty(result.platform.as_deref()) {
        traits.push(format!("platform={value}"));
    }
    let languages: Vec<&str> = result
        .languages
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|language| language.trim())
        .filter(|language| !language.is_empty())
        .collect();
    if !languages.is_empty() {
        traits.push(format!("languages={}", languages.join(",")));
    }
    if let Some(value) = non_empty(result.time_zone.as_deref()) {
        traits.push(format!("timezone={value}"));
    }
    if let Some(screen) = result.screen.as_ref() {
        let width = screen
            .width
            .filter(|value| value.is_finite() && *value > 0.0);
        let height = screen
            .height
            .filter(|value| value.is_finite() && *value > 0.0);
        if let (Some(width), Some(height)) = (width, height) {
            traits.push(format!(
                "screen={}x{}",
                format_number(width),
                format_number(height)
            ));
        }
    }
    if let Some(threads) = result.threads.filter(|value| *value > 0) {
        traits.push(format!("threads={threads}"));
    }
    if let Some(memory) = result
        .device_memory_gb
        .filter(|value| value.is_finite() && *value > 0.0)
    {
        traits.push(format!("memory={}", format_number(memory)));
    }
    if let Some(touch_points) = result.touch_points {
        traits.push(format!("touch={touch_points}"));
    }
    if let Some(canvas) = result.canvas.as_ref() {
        if canvas.supported == Some(true) {
            if let Some(hash) = non_empty(canvas.hash.as_deref()) {
                traits.push(format!("canvas={hash}"));
            }
        }
    }
    if let Some(webgl) = result.webgl.as_ref() {
        let vendor = non_empty(webgl.vendor.as_deref());
        let renderer = non_empty(webgl.renderer.as_deref());
        if vendor.is_some() || renderer.is_some() {
            traits.push(format!(
                "webgl={}/{}",
                vendor.unwrap_or(""),
                renderer.unwrap_or("")
            ));
        }
    }
    if let Some(audio) = result.audio.as_ref() {
        if audio.supported == Some(true) {
            if let Some(hash) = non_empty(audio.hash.as_deref()) {
                traits.push(format!("audio={hash}"));
            }
        }
    }
    if let Some(fonts) = result.fonts.as_deref() {
        let names: Vec<&str> = fonts
            .iter()
            .map(|font| font.trim())
            .filter(|font| !font.is_empty())
            .collect();
        if !names.is_empty() {
            traits.push(format!("fonts={}", names.join(",")));
        }
    }
    if let Some(hints) = result
        .user_agent_data
        .as_ref()
        .and_then(fingerprint_hints_text)
    {
        traits.push(format!("hints={hints}"));
    }
    if traits.len() < 5 {
        return None;
    }
    let id = format!("{:016x}", fnv1a64(&traits.join("\n")));
    Some((id, traits.len()))
}

fn fingerprint_check(result: &BrowserResult, outcome: &mut WebOutcome) {
    let Some((id, traits)) = browser_fingerprint(result) else {
        outcome.not_checked.push(not_checked(
            "web.fingerprint",
            TITLE_FINGERPRINT,
            "Too few browser traits were reported to build a fingerprint.",
        ));
        return;
    };
    outcome.findings.push(finding(
        "web.fingerprint",
        Risk::Low,
        TITLE_FINGERPRINT,
        format!("Fingerprint ID: {id} (built from {traits} traits)"),
        "A website can combine these browser and hardware values into one ID. The same ID on two visits suggests the same device, even without cookies.",
        Some("Use a browser with fingerprint protection, or a privacy extension that randomizes these values."),
    ));
}

fn webrtc_check(result: &BrowserResult, offline: bool, outcome: &mut WebOutcome) {
    if offline {
        outcome
            .not_checked
            .push(not_checked("web.webrtc", TITLE_WEBRTC, OFFLINE_REASON));
        return;
    }
    let Some(webrtc) = result.webrtc.as_ref() else {
        outcome.not_checked.push(not_checked(
            "web.webrtc",
            TITLE_WEBRTC,
            "The test page did not report WebRTC results.",
        ));
        return;
    };
    if webrtc.skipped == Some(true) {
        outcome.not_checked.push(not_checked(
            "web.webrtc",
            TITLE_WEBRTC,
            "The test page skipped the WebRTC check.",
        ));
        return;
    }
    if webrtc.gathered != Some(true) {
        outcome.not_checked.push(not_checked(
            "web.webrtc",
            TITLE_WEBRTC,
            "The WebRTC check did not gather any addresses.",
        ));
        return;
    }

    let mut has_private_address = false;
    let mut lines: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for candidate in webrtc.candidates.as_deref().unwrap_or(&[]) {
        let Some(address) = non_empty(candidate.address.as_deref()) else {
            continue;
        };
        let class = classify_address(address);
        if class == AddressClass::Private {
            has_private_address = true;
        }
        let label = match class {
            AddressClass::Private => "private address",
            AddressClass::Public => "public address",
            AddressClass::LocalName => "local name",
            AddressClass::Unknown => "address",
        };
        let mut details = vec![label.to_string()];
        if let Some(protocol) = non_empty(candidate.protocol.as_deref()) {
            details.push(protocol.to_ascii_lowercase());
        }
        if let Some(kind) = non_empty(candidate.kind.as_deref()) {
            details.push(kind.to_ascii_lowercase());
        }
        let line = format!("{address} ({})", details.join(", "));
        if seen.insert(line.clone()) {
            lines.push(line);
        }
    }

    let observed = if lines.is_empty() {
        "No connection addresses were gathered.".to_string()
    } else {
        lines.join("\n")
    };
    let risk = rules::webrtc_risk(has_private_address);
    let (meaning, fix) = if has_private_address {
        (
            "WebRTC (a browser feature for direct connections) lets a website learn your private address on the local network. This helps identify your network and device.",
            Some("Turn off WebRTC in your browser settings or use an extension that blocks it."),
        )
    } else {
        (
            "WebRTC (a browser feature for direct connections) lets a website ask your browser for connection addresses. Only public or masked addresses were found.",
            None,
        )
    };
    outcome.findings.push(finding(
        "web.webrtc",
        risk,
        TITLE_WEBRTC,
        observed,
        meaning,
        fix,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/fixtures/browser-result.json");

    const ALL_BROWSER_IDS: [&str; 18] = [
        "web.headers",
        "web.user-agent",
        "web.browser",
        "web.client-hints",
        "web.languages",
        "web.timezone",
        "web.screen",
        "web.hardware",
        "web.cookies",
        "web.privacy-signals",
        "web.network-hints",
        "web.canvas",
        "web.webgl",
        "web.audio",
        "web.webgpu",
        "web.fonts",
        "web.fingerprint",
        "web.webrtc",
    ];

    fn fixture_result() -> BrowserResult {
        serde_json::from_str(FIXTURE).expect("fixture parses")
    }

    fn sample_headers() -> Vec<(String, String)> {
        vec![
            ("User-Agent".to_string(), "Mozilla/5.0 Test".to_string()),
            ("Accept-Language".to_string(), "en-US,en;q=0.9".to_string()),
            ("Cookie".to_string(), "session=secret-cookie".to_string()),
            (
                "Authorization".to_string(),
                "Bearer secret-auth".to_string(),
            ),
            (
                "Proxy-Authorization".to_string(),
                "Basic secret-proxy".to_string(),
            ),
            (
                "X-Scan-Token".to_string(),
                "0123456789abcdef0123456789abcdef".to_string(),
            ),
            ("DNT".to_string(), "1".to_string()),
        ]
    }

    fn evaluate_fixture() -> WebOutcome {
        let headers = sample_headers();
        let result = fixture_result();
        evaluate_web_checks(Some(&headers), Some(&result), false)
    }

    fn finding_by_id<'a>(outcome: &'a WebOutcome, id: &str) -> &'a Finding {
        outcome
            .findings
            .iter()
            .find(|finding| finding.id == id)
            .unwrap_or_else(|| panic!("missing finding {id}"))
    }

    fn not_checked_by_id<'a>(outcome: &'a WebOutcome, id: &str) -> &'a NotCheckedItem {
        outcome
            .not_checked
            .iter()
            .find(|item| item.id == id)
            .unwrap_or_else(|| panic!("missing not-checked item {id}"))
    }

    #[test]
    fn web_fixture_produces_all_18_findings_with_complete_text() {
        let outcome = evaluate_fixture();
        assert!(outcome.not_checked.is_empty(), "{:?}", outcome.not_checked);
        let ids: Vec<&str> = outcome.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ALL_BROWSER_IDS);

        for finding in &outcome.findings {
            assert_eq!(finding.viewer, Viewer::Website, "{}", finding.id);
            assert!(!finding.id.is_empty());
            assert!(!finding.title.trim().is_empty(), "{}", finding.id);
            assert!(!finding.observed.trim().is_empty(), "{}", finding.id);
            assert!(!finding.meaning.trim().is_empty(), "{}", finding.id);
            if let Some(fix) = &finding.fix {
                assert!(!fix.trim().is_empty(), "{}", finding.id);
            }
        }
    }

    #[test]
    fn web_fixture_risk_levels_follow_the_rules() {
        let outcome = evaluate_fixture();
        let expected = [
            ("web.headers", Risk::Info),
            ("web.user-agent", Risk::Info),
            ("web.browser", Risk::Info),
            ("web.client-hints", Risk::Info),
            ("web.languages", Risk::Info),
            ("web.timezone", Risk::Info),
            ("web.screen", Risk::Low),
            ("web.hardware", Risk::Low),
            ("web.cookies", Risk::Info),
            ("web.privacy-signals", Risk::Info),
            ("web.network-hints", Risk::Low),
            ("web.canvas", Risk::Low),
            ("web.webgl", Risk::Low),
            ("web.audio", Risk::Low),
            ("web.webgpu", Risk::Low),
            ("web.fonts", Risk::Low),
            ("web.fingerprint", Risk::Low),
            ("web.webrtc", Risk::Medium),
        ];
        for (id, risk) in expected {
            assert_eq!(finding_by_id(&outcome, id).risk, risk, "{id}");
        }
    }

    #[test]
    fn web_fixture_values_appear_in_observed_text() {
        let outcome = evaluate_fixture();

        let headers = finding_by_id(&outcome, "web.headers");
        assert!(headers.observed.contains("User-Agent: Mozilla/5.0 Test"));
        assert!(headers.observed.contains("Accept-Language: en-US,en;q=0.9"));
        assert!(headers.observed.contains("DNT: 1"));

        let user_agent = finding_by_id(&outcome, "web.user-agent");
        assert_eq!(
            user_agent.observed,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
        );

        let browser = finding_by_id(&outcome, "web.browser");
        assert_eq!(
            browser.observed,
            "Microsoft Edge 131.0.0.0 on Windows (navigator.platform: Win32)"
        );

        assert_eq!(
            finding_by_id(&outcome, "web.languages").observed,
            "en-US, en"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.timezone").observed,
            "Europe/Berlin (UTC+01:00)"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.screen").observed,
            "1920 x 1080, pixel ratio 1.25, color depth 24"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.hardware").observed,
            "8 CPU threads, 8 GB device memory, 10 touch points"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.cookies").observed,
            "Cookies are accepted by this browser."
        );
        assert_eq!(
            finding_by_id(&outcome, "web.canvas").observed,
            "Canvas readback works. Short SHA-256 hash: 9f2c4b7e1a6d0358"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.webgl").observed,
            "Google Inc. (Intel) / ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)"
        );

        let webrtc = finding_by_id(&outcome, "web.webrtc");
        assert!(webrtc
            .observed
            .contains("192.168.1.23 (private address, udp, host)"));
        assert!(webrtc
            .observed
            .contains("203.0.113.42 (public address, udp, srflx)"));
        assert!(webrtc
            .observed
            .contains("7d1f3c9a2b4e.local (local name, udp, host)"));

        assert_eq!(
            finding_by_id(&outcome, "web.client-hints").observed,
            "Brands: Microsoft Edge 131, Chromium 131, Not_A Brand 24\n\
             Full versions: Microsoft Edge 131.0.0.0, Chromium 131.0.0.0, Not_A Brand 24.0.0.0\n\
             Platform: Windows 15.0.0\n\
             Architecture: x86, bitness: 64\n\
             Mobile: no"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.privacy-signals").observed,
            "Global Privacy Control: off\n\
             Do Not Track: 1 (enabled)\n\
             localStorage: available\n\
             IndexedDB: available\n\
             Built-in PDF viewer: on"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.network-hints").observed,
            "Effective connection type: 4g\n\
             Downlink estimate: 10 Mbps\n\
             Round-trip time estimate: 50 ms\n\
             Data saver: off"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.audio").observed,
            "Audio processing works. Short SHA-256 hash: 3c7d1e9a5b2f4068"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.webgpu").observed,
            "Vendor: intel\n\
             Architecture: gen-12lp\n\
             Device: 0x9a49\n\
             Description: Intel(R) UHD Graphics 620"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.fonts").observed,
            "4 fonts detected: Arial, Calibri, Segoe UI, Times New Roman"
        );
        let fingerprint = &finding_by_id(&outcome, "web.fingerprint").observed;
        assert!(fingerprint.starts_with("Fingerprint ID: "), "{fingerprint}");
        assert!(
            fingerprint.ends_with("(built from 13 traits)"),
            "{fingerprint}"
        );
        let id = fingerprint
            .strip_prefix("Fingerprint ID: ")
            .and_then(|rest| rest.split_whitespace().next())
            .expect("id present");
        assert_eq!(id.len(), 16);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn web_headers_check_redacts_secrets_and_the_scan_token() {
        let outcome = evaluate_fixture();
        let observed = &finding_by_id(&outcome, "web.headers").observed;
        assert!(observed.contains("User-Agent: Mozilla/5.0 Test"));
        assert!(!observed.to_ascii_lowercase().contains("cookie"));
        assert!(!observed.to_ascii_lowercase().contains("authorization"));
        assert!(!observed.to_ascii_lowercase().contains("x-scan-token"));
        assert!(!observed.contains("secret"));
        assert!(!observed.contains("0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn web_headers_missing_is_not_checked() {
        let result = fixture_result();
        let outcome = evaluate_web_checks(None, Some(&result), false);
        let item = not_checked_by_id(&outcome, "web.headers");
        assert_eq!(item.viewer, Viewer::Website);
        assert_eq!(item.title, "Request headers");
        assert!(!item.reason.is_empty());
        assert_eq!(outcome.findings.len(), 17);
        assert_eq!(outcome.not_checked.len(), 1);
    }

    #[test]
    fn web_timeout_marks_all_18_browser_checks_not_checked() {
        let headers = sample_headers();
        let outcome = evaluate_web_checks(Some(&headers), None, false);
        assert!(outcome.findings.is_empty());
        let ids: Vec<&str> = outcome.not_checked.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ALL_BROWSER_IDS);
        for item in &outcome.not_checked {
            assert_eq!(item.viewer, Viewer::Website);
            assert!(!item.title.trim().is_empty());
            assert_eq!(item.reason, BROWSER_TIMEOUT_REASON);
        }
        assert_eq!(
            BROWSER_TIMEOUT_REASON,
            "The test page did not send a result within 30 seconds."
        );
    }

    #[test]
    fn web_timeout_makes_no_findings_even_when_headers_exist() {
        let headers = sample_headers();
        let outcome = evaluate_web_checks(Some(&headers), None, true);
        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.not_checked.len(), 18);
    }

    #[test]
    fn web_missing_user_agent_marks_user_agent_and_browser_not_checked() {
        let headers = sample_headers();
        let mut result = fixture_result();
        result.user_agent = None;
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        let ids: Vec<&str> = outcome.not_checked.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["web.user-agent", "web.browser"]);
        assert_eq!(outcome.findings.len(), 16);
        assert!(outcome.findings.iter().all(|f| f.id != "web.user-agent"));
        assert!(outcome.findings.iter().all(|f| f.id != "web.browser"));
    }

    #[test]
    fn web_missing_platform_still_reports_the_browser() {
        let headers = sample_headers();
        let mut result = fixture_result();
        result.platform = None;
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert!(outcome.not_checked.is_empty());
        let browser = finding_by_id(&outcome, "web.browser");
        assert_eq!(
            browser.observed,
            "Microsoft Edge 131.0.0.0 on Windows (platform not reported)"
        );
    }

    #[test]
    fn web_missing_single_field_marks_only_that_check_not_checked() {
        let headers = sample_headers();

        let mut result = fixture_result();
        result.languages = Some(vec![]);
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(
            not_checked_by_id(&outcome, "web.languages").id,
            "web.languages"
        );
        assert_eq!(outcome.findings.len(), 17);

        let mut result = fixture_result();
        result.time_zone = None;
        result.time_zone_offset_minutes = None;
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.timezone");

        let mut result = fixture_result();
        result.screen = None;
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.screen");

        let mut result = fixture_result();
        result.threads = None;
        result.device_memory_gb = None;
        result.touch_points = None;
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.hardware");

        let mut result = fixture_result();
        result.cookie_enabled = None;
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.cookies");

        let mut result = fixture_result();
        result.canvas = None;
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.canvas");

        let mut result = fixture_result();
        result.webgl = Some(WebGlInfo::default());
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.webgl");

        let mut result = fixture_result();
        result.webrtc = None;
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.webrtc");
    }

    #[test]
    fn web_empty_result_marks_every_check_not_checked() {
        let result = BrowserResult::default();
        let outcome = evaluate_web_checks(None, Some(&result), false);
        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.not_checked.len(), 18);
        assert!(outcome
            .not_checked
            .iter()
            .all(|item| item.reason != BROWSER_TIMEOUT_REASON));
    }

    #[test]
    fn web_browser_parses_common_user_agents() {
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0";
        assert_eq!(
            parse_browser(edge),
            ("Microsoft Edge", Some("131.0.0.0".to_string()))
        );

        let chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.92 Safari/537.36";
        assert_eq!(
            parse_browser(chrome),
            ("Google Chrome", Some("130.0.6723.92".to_string()))
        );

        let firefox =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0";
        assert_eq!(
            parse_browser(firefox),
            ("Mozilla Firefox", Some("133.0".to_string()))
        );

        let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";
        assert_eq!(parse_browser(safari), ("Safari", Some("18.1".to_string())));

        let opera = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 OPR/115.0.0.0";
        assert_eq!(
            parse_browser(opera),
            ("Opera", Some("115.0.0.0".to_string()))
        );

        let other = "curl/8.9.1";
        assert_eq!(parse_browser(other), ("Another browser", None));
    }

    #[test]
    fn web_browser_maps_platforms_and_falls_back_to_the_user_agent() {
        assert_eq!(describe_platform("Win32"), "Windows");
        assert_eq!(describe_platform("MacIntel"), "macOS");
        assert_eq!(describe_platform("Linux x86_64"), "Linux");
        assert_eq!(describe_platform("Linux aarch64"), "Linux");
        assert_eq!(describe_platform("iPhone"), "iOS");
        assert_eq!(describe_platform("iPad"), "iPadOS");
        assert_eq!(describe_platform("Android"), "Android");
        assert_eq!(describe_platform("Something else"), "Something else");

        assert_eq!(
            os_from_user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
            Some("Windows")
        );
        assert_eq!(
            os_from_user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"),
            Some("macOS")
        );
        assert_eq!(
            os_from_user_agent("Mozilla/5.0 (X11; Linux x86_64)"),
            Some("Linux")
        );
        assert_eq!(
            os_from_user_agent("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0)"),
            Some("ChromeOS")
        );
        assert_eq!(os_from_user_agent("curl/8.9.1"), None);
    }

    #[test]
    fn web_browser_without_user_agent_platform_uses_unknown_os() {
        let headers = sample_headers();
        let mut result = fixture_result();
        result.platform = None;
        result.user_agent = Some("curl/8.9.1".to_string());
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        let browser = finding_by_id(&outcome, "web.browser");
        assert_eq!(
            browser.observed,
            "Another browser on an unknown operating system (platform not reported)"
        );
    }

    #[test]
    fn web_timezone_formats_utc_offsets() {
        assert_eq!(format_utc_offset(-60), Some("UTC+01:00".to_string()));
        assert_eq!(format_utc_offset(300), Some("UTC-05:00".to_string()));
        assert_eq!(format_utc_offset(330), Some("UTC-05:30".to_string()));
        assert_eq!(format_utc_offset(0), Some("UTC+00:00".to_string()));
        assert_eq!(format_utc_offset(-345), Some("UTC+05:45".to_string()));
        assert_eq!(format_utc_offset(-540), Some("UTC+09:00".to_string()));
        assert_eq!(format_utc_offset(14 * 60), Some("UTC-14:00".to_string()));
        assert_eq!(format_utc_offset(2000), None);

        let headers = sample_headers();
        let mut result = fixture_result();
        result.time_zone = None;
        result.time_zone_offset_minutes = Some(300);
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(
            finding_by_id(&outcome, "web.timezone").observed,
            "UTC offset UTC-05:00"
        );

        let mut result = fixture_result();
        result.time_zone = None;
        result.time_zone_offset_minutes = None;
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert!(outcome.not_checked.iter().any(|i| i.id == "web.timezone"));
    }

    #[test]
    fn web_screen_without_pixel_ratio_or_color_depth_omits_them() {
        let headers = sample_headers();
        let mut result = fixture_result();
        result.screen = Some(ScreenInfo {
            width: Some(1536.0),
            height: Some(864.0),
            pixel_ratio: None,
            color_depth: None,
        });
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(finding_by_id(&outcome, "web.screen").observed, "1536 x 864");

        let mut result = fixture_result();
        result.screen = Some(ScreenInfo {
            width: Some(0.0),
            height: Some(1080.0),
            pixel_ratio: None,
            color_depth: None,
        });
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert!(outcome.not_checked.iter().any(|i| i.id == "web.screen"));
    }

    #[test]
    fn web_hardware_handles_missing_device_memory_and_touch_points() {
        let headers = sample_headers();
        let mut result = fixture_result();
        result.device_memory_gb = None;
        result.touch_points = Some(0);
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(
            finding_by_id(&outcome, "web.hardware").observed,
            "8 CPU threads, 0 touch points"
        );

        result.threads = None;
        result.touch_points = None;
        result.device_memory_gb = Some(4.0);
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(
            finding_by_id(&outcome, "web.hardware").observed,
            "4 GB device memory"
        );

        result.device_memory_gb = Some(0.0);
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert!(outcome.not_checked.iter().any(|i| i.id == "web.hardware"));
    }

    #[test]
    fn web_cookies_blocked_is_info_without_a_fix() {
        let headers = sample_headers();
        let mut result = fixture_result();
        result.cookie_enabled = Some(false);
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        let cookies = finding_by_id(&outcome, "web.cookies");
        assert_eq!(cookies.risk, Risk::Info);
        assert_eq!(cookies.observed, "Cookies are blocked by this browser.");
        assert_eq!(cookies.fix, None);

        let enabled_outcome = evaluate_fixture();
        let enabled = finding_by_id(&enabled_outcome, "web.cookies");
        assert!(enabled.fix.is_some());
    }

    #[test]
    fn web_canvas_handles_blocked_readback_and_missing_hash() {
        let headers = sample_headers();

        let mut result = fixture_result();
        result.canvas = Some(CanvasInfo {
            supported: Some(false),
            hash: None,
        });
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        let canvas = finding_by_id(&outcome, "web.canvas");
        assert_eq!(canvas.risk, Risk::Low);
        assert_eq!(canvas.observed, "Canvas readback is blocked.");
        assert_eq!(canvas.fix, None);

        result.canvas = Some(CanvasInfo {
            supported: Some(true),
            hash: None,
        });
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        let canvas = finding_by_id(&outcome, "web.canvas");
        assert_eq!(
            canvas.observed,
            "Canvas readback works. The hash is not available."
        );

        result.canvas = Some(CanvasInfo {
            supported: None,
            hash: None,
        });
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert!(outcome.not_checked.iter().any(|i| i.id == "web.canvas"));
    }

    #[test]
    fn web_webgl_handles_partial_strings() {
        let headers = sample_headers();

        let mut result = fixture_result();
        result.webgl = Some(WebGlInfo {
            vendor: Some("Google Inc.".to_string()),
            renderer: None,
        });
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(finding_by_id(&outcome, "web.webgl").observed, "Google Inc.");

        result.webgl = Some(WebGlInfo {
            vendor: None,
            renderer: Some("ANGLE (NVIDIA)".to_string()),
        });
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(
            finding_by_id(&outcome, "web.webgl").observed,
            "ANGLE (NVIDIA)"
        );
    }

    fn webrtc_result(
        gathered: Option<bool>,
        skipped: Option<bool>,
        candidates: &[(&str, &str, &str)],
    ) -> BrowserResult {
        let mut result = fixture_result();
        result.webrtc = Some(WebRtcInfo {
            gathered,
            skipped,
            candidates: Some(
                candidates
                    .iter()
                    .map(|(kind, address, protocol)| IceCandidate {
                        kind: Some((*kind).to_string()),
                        address: Some((*address).to_string()),
                        protocol: Some((*protocol).to_string()),
                    })
                    .collect(),
            ),
        });
        result
    }

    #[test]
    fn web_webrtc_private_addresses_are_medium() {
        let headers = sample_headers();
        for address in [
            "192.168.1.23",
            "10.1.2.3",
            "172.20.0.5",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:192.168.0.10",
        ] {
            let result = webrtc_result(Some(true), Some(false), &[("host", address, "udp")]);
            let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
            let webrtc = finding_by_id(&outcome, "web.webrtc");
            assert_eq!(webrtc.risk, Risk::Medium, "{address}");
            assert!(webrtc.observed.contains("private address"), "{address}");
            assert!(webrtc.fix.is_some(), "{address}");
        }
    }

    #[test]
    fn web_webrtc_local_names_public_addresses_or_none_are_info() {
        let headers = sample_headers();
        let cases: [&[(&str, &str, &str)]; 4] = [
            &[("host", "7d1f3c9a2b4e.local", "udp")],
            &[("srflx", "203.0.113.42", "udp")],
            &[
                ("host", "7d1f3c9a2b4e.local", "udp"),
                ("srflx", "203.0.113.42", "udp"),
                ("srflx", "2606:4700:4700::1111", "udp"),
            ],
            &[],
        ];
        for candidates in cases {
            let result = webrtc_result(Some(true), Some(false), candidates);
            let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
            let webrtc = finding_by_id(&outcome, "web.webrtc");
            assert_eq!(webrtc.risk, Risk::Info, "{candidates:?}");
            assert_eq!(webrtc.fix, None);
        }

        let empty = webrtc_result(Some(true), Some(false), &[]);
        let outcome = evaluate_web_checks(Some(&headers), Some(&empty), false);
        assert_eq!(
            finding_by_id(&outcome, "web.webrtc").observed,
            "No connection addresses were gathered."
        );
    }

    #[test]
    fn web_webrtc_one_private_address_among_public_ones_is_medium() {
        let headers = sample_headers();
        let result = webrtc_result(
            Some(true),
            Some(false),
            &[
                ("srflx", "203.0.113.42", "udp"),
                ("host", "192.168.1.23", "udp"),
            ],
        );
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(finding_by_id(&outcome, "web.webrtc").risk, Risk::Medium);
    }

    #[test]
    fn web_webrtc_not_gathered_or_skipped_is_not_checked() {
        let headers = sample_headers();

        let not_gathered = webrtc_result(Some(false), Some(false), &[]);
        let outcome = evaluate_web_checks(Some(&headers), Some(&not_gathered), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.webrtc");
        assert!(outcome.findings.iter().all(|f| f.id != "web.webrtc"));

        let skipped = webrtc_result(None, Some(true), &[]);
        let outcome = evaluate_web_checks(Some(&headers), Some(&skipped), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.webrtc");

        let missing_gathered = webrtc_result(None, Some(false), &[("host", "192.168.1.23", "udp")]);
        let outcome = evaluate_web_checks(Some(&headers), Some(&missing_gathered), false);
        assert_eq!(outcome.not_checked.len(), 1);
        assert_eq!(outcome.not_checked[0].id, "web.webrtc");
    }

    #[test]
    fn web_webrtc_offline_is_not_checked_even_with_private_candidates() {
        let headers = sample_headers();
        let result = fixture_result();
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), true);
        assert!(outcome.findings.iter().all(|f| f.id != "web.webrtc"));
        let item = not_checked_by_id(&outcome, "web.webrtc");
        assert_eq!(item.reason, "Offline mode is on.");
        assert_eq!(outcome.findings.len(), 17);
        assert_eq!(outcome.not_checked.len(), 1);
    }

    #[test]
    fn web_webrtc_deduplicates_repeated_addresses() {
        let headers = sample_headers();
        let result = webrtc_result(
            Some(true),
            Some(false),
            &[
                ("host", "192.168.1.23", "udp"),
                ("host", "192.168.1.23", "udp"),
            ],
        );
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        let observed = &finding_by_id(&outcome, "web.webrtc").observed;
        assert_eq!(observed.matches("192.168.1.23").count(), 1);
    }

    #[test]
    fn web_new_fields_missing_mark_only_their_checks_not_checked() {
        let headers = sample_headers();
        type FieldMutation = fn(&mut BrowserResult);
        let cases: [(&str, FieldMutation); 7] = [
            ("web.client-hints", |result| result.user_agent_data = None),
            ("web.privacy-signals", |result| result.privacy = None),
            ("web.network-hints", |result| result.network = None),
            ("web.audio", |result| result.audio = None),
            ("web.webgpu", |result| result.webgpu = None),
            ("web.fonts", |result| result.fonts = None),
            ("web.fingerprint", |result| {
                result.user_agent = None;
                result.platform = None;
                result.languages = None;
                result.time_zone = None;
                result.time_zone_offset_minutes = None;
                result.screen = None;
                result.threads = None;
                result.device_memory_gb = None;
                result.touch_points = None;
                result.canvas = None;
                result.webgl = None;
                result.audio = None;
                result.fonts = None;
                result.user_agent_data = None;
            }),
        ];
        for (id, mutate) in cases {
            let mut result = fixture_result();
            mutate(&mut result);
            let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
            assert!(
                outcome.not_checked.iter().any(|item| item.id == id),
                "{id} should be not checked"
            );
            assert!(
                outcome.findings.iter().all(|finding| finding.id != id),
                "{id} should not have a finding"
            );
            // Removing the user agent also removes the user agent and browser checks.
            if id != "web.fingerprint" {
                assert_eq!(outcome.not_checked.len(), 1, "{id}");
                assert_eq!(outcome.findings.len(), 17, "{id}");
            }
        }
    }

    #[test]
    fn web_client_hints_empty_object_is_not_checked() {
        let headers = sample_headers();
        let mut result = fixture_result();
        result.user_agent_data = Some(UserAgentDataInfo::default());
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert!(outcome
            .not_checked
            .iter()
            .any(|item| item.id == "web.client-hints"));
    }

    #[test]
    fn web_privacy_and_network_hints_handle_partial_values() {
        let headers = sample_headers();
        let mut result = fixture_result();
        result.privacy = Some(PrivacyInfo {
            do_not_track: Some(String::new()),
            global_privacy_control: Some(true),
            local_storage: Some(false),
            indexed_db: None,
            pdf_viewer_enabled: None,
        });
        result.network = Some(NetworkHintsInfo {
            effective_type: Some("3g".to_string()),
            downlink_mbps: Some(1.45),
            rtt_ms: None,
            save_data: Some(true),
        });
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(
            finding_by_id(&outcome, "web.privacy-signals").observed,
            "Global Privacy Control: on\nDo Not Track: not set\nlocalStorage: blocked"
        );
        assert_eq!(
            finding_by_id(&outcome, "web.network-hints").observed,
            "Effective connection type: 3g\nDownlink estimate: 1.45 Mbps\nData saver: on"
        );

        result.privacy = Some(PrivacyInfo::default());
        result.network = Some(NetworkHintsInfo::default());
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert!(outcome
            .not_checked
            .iter()
            .any(|item| item.id == "web.privacy-signals"));
        assert!(outcome
            .not_checked
            .iter()
            .any(|item| item.id == "web.network-hints"));
    }

    #[test]
    fn web_audio_webgpu_and_fonts_handle_blocked_and_empty_results() {
        let headers = sample_headers();
        let mut result = fixture_result();

        result.audio = Some(AudioInfo {
            supported: Some(false),
            hash: None,
        });
        result.webgpu = Some(WebGpuInfo {
            available: Some(false),
            ..WebGpuInfo::default()
        });
        result.fonts = Some(vec![]);
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        let audio = not_checked_by_id(&outcome, "web.audio");
        assert!(audio.reason.contains("blocked"));
        let webgpu = not_checked_by_id(&outcome, "web.webgpu");
        assert!(webgpu.reason.contains("No WebGPU adapter"));
        assert_eq!(
            finding_by_id(&outcome, "web.fonts").observed,
            "No common fonts were detected by text width measurement."
        );

        result.audio = Some(AudioInfo {
            supported: Some(true),
            hash: None,
        });
        result.webgpu = Some(WebGpuInfo {
            available: Some(true),
            vendor: Some("nvidia".to_string()),
            ..WebGpuInfo::default()
        });
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert_eq!(
            finding_by_id(&outcome, "web.audio").observed,
            "Audio processing works. The hash is not available."
        );
        assert_eq!(
            finding_by_id(&outcome, "web.webgpu").observed,
            "Vendor: nvidia"
        );

        result.audio = Some(AudioInfo::default());
        result.webgpu = Some(WebGpuInfo::default());
        let outcome = evaluate_web_checks(Some(&headers), Some(&result), false);
        assert!(outcome
            .not_checked
            .iter()
            .any(|item| item.id == "web.audio"));
        assert!(outcome
            .not_checked
            .iter()
            .any(|item| item.id == "web.webgpu"));
    }

    #[test]
    fn web_fingerprint_is_stable_and_changes_when_a_trait_changes() {
        let first = fixture_result();
        let (id_a, traits_a) = browser_fingerprint(&first).expect("fingerprint");
        let (id_b, traits_b) = browser_fingerprint(&fixture_result()).expect("fingerprint");
        assert_eq!(id_a, id_b);
        assert_eq!(traits_a, traits_b);

        let mut changed = fixture_result();
        changed.canvas = Some(CanvasInfo {
            supported: Some(true),
            hash: Some("0000000000000000".to_string()),
        });
        let (id_c, _) = browser_fingerprint(&changed).expect("fingerprint");
        assert_ne!(id_a, id_c);

        let mut thin = BrowserResult {
            user_agent: Some("curl/8.9.1".to_string()),
            platform: Some("Win32".to_string()),
            languages: Some(vec!["en-US".to_string()]),
            time_zone: Some("UTC".to_string()),
            ..BrowserResult::default()
        };
        assert_eq!(browser_fingerprint(&thin), None);
        thin.threads = Some(4);
        assert!(browser_fingerprint(&thin).is_some());
    }
}
