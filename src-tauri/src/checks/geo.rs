//! Approximate IP geolocation through the configured HTTPS endpoint.
//! One GET with a 5 second timeout, no retries, no redirects, and no body over
//! 32 KiB. Nothing is sent except the normal request; offline mode makes no
//! request at all.

use super::web::OFFLINE_REASON;
use crate::report::{Finding, GeoPoint, NotCheckedItem, Risk, Viewer};
use crate::rules;
use crate::settings::ScanSettings;
use serde_json::Value;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const LOCATION_ID: &str = "web.location";
pub const LOCATION_TITLE: &str = "Approximate location";
pub const IP_DETAILS_ID: &str = "web.ip-details";
pub const IP_DETAILS_TITLE: &str = "Public IP details";
pub const GEO_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_GEO_BODY_BYTES: u64 = 32 * 1024;
const NO_GEO_URL_REASON: &str = "No geolocation URL is set.";

/// Parsed geolocation and network reputation for one public IP address.
#[derive(Debug, Clone, PartialEq)]
pub struct GeoInfo {
    pub ip: IpAddr,
    pub location: GeoPoint,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<String>,
    pub connection_type: Option<String>,
    pub is_vpn: bool,
    pub is_proxy: bool,
    pub is_tor: bool,
    pub is_datacenter: bool,
    pub is_mobile: Option<bool>,
}

impl GeoInfo {
    /// True when the IP is flagged as a VPN, proxy, or Tor exit.
    pub fn is_anonymizer(&self) -> bool {
        self.is_vpn || self.is_proxy || self.is_tor
    }
}

/// Result of a geolocation lookup.
#[derive(Debug, Clone, PartialEq)]
pub enum GeoOutcome {
    Info(GeoInfo),
    NotChecked(NotCheckedItem),
}

/// Runs the self location lookup with the production timeout.
pub fn geo_check(settings: &ScanSettings) -> GeoOutcome {
    geo_check_with(settings, GEO_LOOKUP_TIMEOUT)
}

/// Builds the URL for looking up the caller's own IP.
pub fn geo_self_url(geo_url: &str) -> String {
    let trimmed = geo_url.trim();
    if trimmed.contains('?') {
        trimmed.to_string()
    } else {
        format!("{trimmed}?format=json")
    }
}

/// Builds the URL for looking up a specific IP address.
pub fn geo_ip_url(geo_url: &str, ip: IpAddr) -> String {
    let trimmed = geo_url.trim();
    let base = trimmed
        .split('?')
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    format!("{base}/{ip}?format=json")
}

/// Looks up the caller's own public IP. Offline mode makes no request.
pub fn geo_check_with(settings: &ScanSettings, timeout: Duration) -> GeoOutcome {
    if settings.offline_mode {
        return GeoOutcome::NotChecked(not_checked(OFFLINE_REASON));
    }
    if settings.geo_url.trim().is_empty() {
        return GeoOutcome::NotChecked(not_checked(NO_GEO_URL_REASON));
    }
    let url = geo_self_url(&settings.geo_url);
    match fetch_geo(&url, timeout) {
        Ok(info) => GeoOutcome::Info(info),
        Err(reason) => GeoOutcome::NotChecked(not_checked(&reason)),
    }
}

/// Looks up a specific IP address, for example a public address that WebRTC
/// revealed. Offline mode makes no request.
pub fn geo_check_for_ip_with(settings: &ScanSettings, ip: IpAddr, timeout: Duration) -> GeoOutcome {
    if settings.offline_mode {
        return GeoOutcome::NotChecked(not_checked(OFFLINE_REASON));
    }
    if settings.geo_url.trim().is_empty() {
        return GeoOutcome::NotChecked(not_checked(NO_GEO_URL_REASON));
    }
    let url = geo_ip_url(&settings.geo_url, ip);
    match fetch_geo(&url, timeout) {
        Ok(info) => GeoOutcome::Info(info),
        Err(reason) => GeoOutcome::NotChecked(not_checked(&reason)),
    }
}

fn fetch_geo(url: &str, timeout: Duration) -> Result<GeoInfo, String> {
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
            "The geolocation endpoint answered with HTTP status {status}."
        ));
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_GEO_BODY_BYTES)
        .read_to_string()
        .map_err(|error| describe_fetch_error(&error))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    parse_geo_at(&body, now)
}

fn describe_fetch_error(error: &ureq::Error) -> String {
    match error {
        ureq::Error::StatusCode(code) => {
            format!("The geolocation endpoint answered with HTTP status {code}.")
        }
        ureq::Error::Timeout(_) => "The geolocation endpoint did not answer in time.".to_string(),
        ureq::Error::HostNotFound => {
            "The geolocation endpoint host name could not be found.".to_string()
        }
        ureq::Error::BodyExceedsLimit(_) => {
            "The geolocation endpoint answer was too large.".to_string()
        }
        ureq::Error::BadUri(_) => "The geolocation URL is not valid.".to_string(),
        _ => "Could not reach the geolocation endpoint.".to_string(),
    }
}

fn not_checked(reason: &str) -> NotCheckedItem {
    NotCheckedItem {
        id: LOCATION_ID.to_string(),
        viewer: Viewer::Website,
        title: LOCATION_TITLE.to_string(),
        reason: reason.to_string(),
    }
}

/// Accepts the ipquery.io shape, the ipwho.is shape, and flat objects that
/// carry the same fields at the top level.
pub fn parse_geo_response(body: &str) -> Result<GeoInfo, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    parse_geo_at(body, now)
}

/// Parses a geolocation answer. `now_unix` is the current UTC time in seconds
/// and is used to compute the UTC offset from a local wall-clock time.
pub fn parse_geo_at(body: &str, now_unix: i64) -> Result<GeoInfo, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("The geolocation endpoint returned an empty answer.".to_string());
    }
    let value: Value = serde_json::from_str(trimmed).map_err(|_| {
        "The geolocation endpoint returned an answer that is not valid JSON.".to_string()
    })?;
    parse_geo_value(&value, now_unix)
}

fn parse_geo_value(value: &Value, now_unix: i64) -> Result<GeoInfo, String> {
    if !value.is_object() {
        return Err("The geolocation answer is not a JSON object.".to_string());
    }
    let ip_text = value
        .get("ip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| "The geolocation answer has no \"ip\" value.".to_string())?;
    let ip = ip_text
        .parse::<IpAddr>()
        .map_err(|_| "The geolocation answer does not contain a valid IP address.".to_string())?;

    let location_object = value
        .get("location")
        .filter(|nested| nested.is_object())
        .unwrap_or(value);

    let text = |key: &str| -> Option<String> {
        location_object
            .get(key)
            .and_then(Value::as_str)
            .or_else(|| value.get(key).and_then(Value::as_str))
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
    };
    let number = |key: &str| -> Option<f64> {
        location_object
            .get(key)
            .and_then(Value::as_f64)
            .or_else(|| value.get(key).and_then(Value::as_f64))
            .filter(|number| number.is_finite())
    };

    let city = text("city");
    let region = text("region").or_else(|| text("state"));
    let country = text("country");
    let country_code = text("country_code").or_else(|| text("countryCode"));
    let latitude = number("latitude").filter(|value| (-90.0..=90.0).contains(value));
    let longitude = number("longitude").filter(|value| (-180.0..=180.0).contains(value));

    // The time zone can be a plain string (ipquery.io) or an object with an
    // `id` and an `offset` in seconds (ipwho.is).
    let zone_value = location_object
        .get("timezone")
        .or_else(|| value.get("timezone"));
    let time_zone = zone_value
        .and_then(|zone| match zone {
            Value::String(text) => Some(text.trim().to_string()),
            Value::Object(_) => zone
                .get("id")
                .or_else(|| zone.get("name"))
                .and_then(Value::as_str)
                .map(|text| text.trim().to_string()),
            _ => None,
        })
        .filter(|text| !text.is_empty());
    let utc_offset_minutes = zone_value
        .and_then(|zone| match zone {
            Value::Object(_) => zone.get("offset").and_then(Value::as_f64),
            Value::Number(_) => zone.as_f64(),
            _ => None,
        })
        .and_then(|seconds| {
            let minutes = (seconds / 60.0).round() as i64;
            if (-14 * 60..=14 * 60).contains(&minutes) {
                Some(minutes as i32)
            } else {
                None
            }
        })
        .or_else(|| {
            location_object
                .get("localtime")
                .or_else(|| value.get("localtime"))
                .and_then(Value::as_str)
                .and_then(|localtime| offset_minutes_from_localtime(localtime, now_unix))
        });

    // isp is an object on ipquery.io and a string on ipwho.is.
    let isp_object = value.get("isp").filter(|isp| isp.is_object());
    let isp_string = value
        .get("isp")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string);
    let cleaned = |field: &Value| -> Option<String> {
        field
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
    };
    let nested_connection = value.get("connection").filter(|item| item.is_object());
    let isp = isp_string
        .or_else(|| isp_object.and_then(|object| cleaned(&object["isp"])))
        .or_else(|| nested_connection.and_then(|connection| cleaned(&connection["isp"])));
    let org = isp_object
        .and_then(|object| cleaned(&object["org"]))
        .or_else(|| cleaned(&value["org"]))
        .or_else(|| nested_connection.and_then(|connection| cleaned(&connection["org"])));
    let format_asn = |asn: &Value| -> Option<String> {
        match asn {
            Value::Number(number) => Some(format!("AS{number}")),
            Value::String(text) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.to_ascii_uppercase().starts_with("AS") {
                    Some(trimmed.to_string())
                } else {
                    Some(format!("AS{trimmed}"))
                }
            }
            _ => None,
        }
    };
    let asn = isp_object
        .and_then(|object| format_asn(&object["asn"]))
        .or_else(|| format_asn(&value["asn"]))
        .or_else(|| nested_connection.and_then(|connection| format_asn(&connection["asn"])));
    let connection_type = nested_connection
        .and_then(|connection| cleaned(&connection["type"]))
        .or_else(|| cleaned(&value["connectionType"]));

    let risk = value.get("risk").filter(|item| item.is_object());
    let risk_flag = |key: &str| -> bool {
        risk.and_then(|object| object.get(key))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    let is_mobile = risk
        .and_then(|object| object.get("is_mobile"))
        .and_then(Value::as_bool);

    Ok(GeoInfo {
        ip,
        location: GeoPoint {
            city,
            region,
            country,
            country_code,
            latitude,
            longitude,
            time_zone,
            utc_offset_minutes,
        },
        isp,
        org,
        asn,
        connection_type,
        is_vpn: risk_flag("is_vpn"),
        is_proxy: risk_flag("is_proxy"),
        is_tor: risk_flag("is_tor"),
        is_datacenter: risk_flag("is_datacenter"),
        is_mobile,
    })
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Parses a bare local date-time such as `2026-12-26T03:00:00` as a wall-clock
/// time and returns the equivalent seconds, so it can be compared to UTC.
fn parse_local_time_unix(text: &str) -> Option<i64> {
    let text = text.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 16 || (bytes[10] != b'T' && bytes[10] != b' ') {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: i64 = text.get(5..7)?.parse().ok()?;
    let day: i64 = text.get(8..10)?.parse().ok()?;
    let hour: i64 = text.get(11..13)?.parse().ok()?;
    let minute: i64 = text.get(14..16)?.parse().ok()?;
    let second: i64 = if bytes.len() >= 19 {
        text.get(17..19)?.parse().ok()?
    } else {
        0
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Computes the UTC offset in minutes from a local wall-clock time and the
/// current UTC time. Rounded to 15 minutes because some public feeds report
/// local time without seconds.
fn offset_minutes_from_localtime(localtime: &str, now_unix: i64) -> Option<i32> {
    let wall = parse_local_time_unix(localtime)?;
    let difference = wall - now_unix;
    let minutes = ((difference as f64) / 900.0).round() as i64 * 15;
    if (-14 * 60..=14 * 60).contains(&minutes) {
        Some(minutes as i32)
    } else {
        None
    }
}

/// Formats a UTC offset in minutes such as `UTC-07:00`.
pub(crate) fn format_utc_minutes(utc_offset_minutes: i32) -> String {
    let sign = if utc_offset_minutes < 0 { '-' } else { '+' };
    let absolute = utc_offset_minutes.unsigned_abs();
    format!("UTC{sign}{:02}:{:02}", absolute / 60, absolute % 60)
}

/// Formats "City, Region, Country (lat, lon)" with the parts that exist.
pub(crate) fn format_place(location: &GeoPoint) -> String {
    let mut parts = Vec::new();
    for part in [
        location.city.as_deref(),
        location.region.as_deref(),
        location.country.as_deref(),
    ] {
        if let Some(part) = part.map(str::trim).filter(|text| !text.is_empty()) {
            if !parts.contains(&part) {
                parts.push(part);
            }
        }
    }
    let place = parts.join(", ");
    let coordinates = match (location.latitude, location.longitude) {
        (Some(latitude), Some(longitude)) => Some(format!("({latitude:.4}, {longitude:.4})")),
        _ => None,
    };
    let text = match (place.is_empty(), coordinates) {
        (false, Some(coordinates)) => format!("{place} {coordinates}"),
        (false, None) => place,
        (true, Some(coordinates)) => coordinates,
        (true, None) => location
            .time_zone
            .clone()
            .unwrap_or_else(|| "No place details were returned.".to_string()),
    };
    text
}

/// Short labels for the network flags that are set, for the dossier and the
/// VPN leak finder. Data center and mobile are not anonymizer flags.
pub(crate) fn flag_labels(info: &GeoInfo) -> Vec<String> {
    let mut labels = Vec::new();
    if info.is_vpn {
        labels.push("VPN".to_string());
    }
    if info.is_proxy {
        labels.push("Proxy".to_string());
    }
    if info.is_tor {
        labels.push("Tor exit".to_string());
    }
    if info.is_datacenter {
        labels.push("Data center / hosting".to_string());
    }
    if info.is_mobile == Some(true) {
        labels.push("Mobile network".to_string());
    }
    labels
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

/// The "Approximate location" finding for a successful lookup.
pub(crate) fn location_finding(info: &GeoInfo) -> Finding {
    finding(
        LOCATION_ID,
        Risk::Info,
        LOCATION_TITLE,
        format_place(&info.location),
        "Any website can look up this approximate location from your public IP address. It comes from public registration records and is usually near your city or provider, not your exact address.",
        Some("Use a VPN if you do not want websites to estimate your location from your IP address."),
    )
}

/// The "Public IP details" finding for a successful lookup.
pub(crate) fn ip_details_finding(info: &GeoInfo) -> Finding {
    let anonymizer = info.is_anonymizer();
    let mut lines = Vec::new();
    if let Some(isp) = info.isp.as_deref() {
        lines.push(format!("ISP: {isp}"));
    }
    if let Some(org) = info.org.as_deref() {
        if info.isp.as_deref() != Some(org) {
            lines.push(format!("Organization: {org}"));
        }
    }
    if let Some(asn) = info.asn.as_deref() {
        lines.push(format!("ASN: {asn}"));
    }
    if let Some(connection_type) = info.connection_type.as_deref() {
        lines.push(format!("Connection type: {connection_type}"));
    }
    let flags = flag_labels(info);
    if flags.is_empty() {
        lines.push("Flags: none".to_string());
    } else {
        lines.push(format!("Flags: {}", flags.join(", ")));
    }
    let (meaning, fix) = if anonymizer {
        (
            "Your public IP address is listed as a VPN, proxy, or Tor exit. Websites may block it, show more captchas, or treat you as a privacy-focused visitor.",
            Some("Use a VPN or network without an anonymizer flag if websites block this address."),
        )
    } else {
        (
            "Public records link this IP address to the network provider above. Data-center and hosting addresses are common for VPNs and servers, and websites may treat them differently.",
            None,
        )
    };
    finding(
        IP_DETAILS_ID,
        rules::ip_reputation_risk(anonymizer),
        IP_DETAILS_TITLE,
        lines.join("\n"),
        meaning,
        fix,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/fixtures/geo.json");

    fn fixture_now() -> i64 {
        parse_local_time_unix("2026-12-26T10:00:00").expect("valid test time")
    }

    fn fixture_info() -> GeoInfo {
        parse_geo_at(FIXTURE, fixture_now()).expect("fixture parses")
    }

    #[test]
    fn geo_urls_are_built_for_self_and_for_one_ip() {
        assert_eq!(
            geo_self_url("https://api.ipquery.io/"),
            "https://api.ipquery.io/?format=json"
        );
        assert_eq!(
            geo_self_url("https://api.ipquery.io"),
            "https://api.ipquery.io?format=json"
        );
        assert_eq!(
            geo_self_url("https://geo.example.com/lookup?format=json"),
            "https://geo.example.com/lookup?format=json"
        );
        assert_eq!(
            geo_self_url("https://geo.example.com/lookup?key=abc"),
            "https://geo.example.com/lookup?key=abc"
        );
        assert_eq!(
            geo_ip_url(
                "https://api.ipquery.io/",
                "203.0.113.42".parse().expect("valid IP")
            ),
            "https://api.ipquery.io/203.0.113.42?format=json"
        );
        assert_eq!(
            geo_ip_url(
                "https://geo.example.com/lookup?key=abc",
                "2001:db8::1".parse().expect("valid IP")
            ),
            "https://geo.example.com/lookup/2001:db8::1?format=json"
        );
    }

    #[test]
    fn geo_fixture_parses_ipquery_shape_with_offset_from_localtime() {
        let info = fixture_info();
        assert_eq!(info.ip, "203.0.113.42".parse::<IpAddr>().expect("ip"));
        let location = &info.location;
        assert_eq!(location.city.as_deref(), Some("Phoenix"));
        assert_eq!(location.region.as_deref(), Some("Arizona"));
        assert_eq!(location.country.as_deref(), Some("United States"));
        assert_eq!(location.country_code.as_deref(), Some("US"));
        assert_eq!(location.latitude, Some(33.4484));
        assert_eq!(location.longitude, Some(-112.074));
        assert_eq!(location.time_zone.as_deref(), Some("America/Phoenix"));
        assert_eq!(location.utc_offset_minutes, Some(-420));
        assert_eq!(info.isp.as_deref(), Some("Example Hosting"));
        assert_eq!(info.org.as_deref(), Some("Example Hosting Networks"));
        assert_eq!(info.asn.as_deref(), Some("AS64500"));
        assert_eq!(info.connection_type, None);
        assert!(!info.is_vpn);
        assert!(!info.is_proxy);
        assert!(!info.is_tor);
        assert!(!info.is_datacenter);
        assert_eq!(info.is_mobile, Some(false));
        assert!(!info.is_anonymizer());
    }

    #[test]
    fn geo_parses_ipwho_shape_and_anonymizer_flags() {
        let body = r#"{
            "ip": "198.51.100.7",
            "success": true,
            "city": "Zurich",
            "region": "Zurich",
            "country": "Switzerland",
            "country_code": "CH",
            "latitude": 47.3769,
            "longitude": 8.5417,
            "connection": { "asn": 64501, "org": "Example VPN AG", "isp": "Example VPN", "type": "Hosting" },
            "timezone": { "id": "Europe/Zurich", "offset": 3600 },
            "security": { "vpn": true }
        }"#;
        let info = parse_geo_at(body, fixture_now()).expect("ipwho shape parses");
        assert_eq!(info.location.city.as_deref(), Some("Zurich"));
        assert_eq!(info.location.utc_offset_minutes, Some(60));
        assert_eq!(info.location.time_zone.as_deref(), Some("Europe/Zurich"));
        assert_eq!(info.isp.as_deref(), Some("Example VPN"));
        assert_eq!(info.org.as_deref(), Some("Example VPN AG"));
        assert_eq!(info.asn.as_deref(), Some("AS64501"));
        assert_eq!(info.connection_type.as_deref(), Some("Hosting"));
        assert!(!info.is_anonymizer());
        assert!(!info.is_datacenter);

        let mut flagged = info.clone();
        flagged.is_vpn = true;
        flagged.is_datacenter = true;
        assert!(flagged.is_anonymizer());
        assert_eq!(
            flag_labels(&flagged),
            vec!["VPN".to_string(), "Data center / hosting".to_string()]
        );
    }

    #[test]
    fn geo_computes_offsets_from_localtime_and_rounds_to_quarter_hours() {
        let now = parse_local_time_unix("2026-12-26T10:00:00").expect("time");
        assert_eq!(
            offset_minutes_from_localtime("2026-12-26T03:00:00", now),
            Some(-420)
        );
        assert_eq!(
            offset_minutes_from_localtime("2026-12-26T15:30:00", now),
            Some(330)
        );
        assert_eq!(
            offset_minutes_from_localtime("2026-12-26T10:00:00", now),
            Some(0)
        );
        assert_eq!(
            offset_minutes_from_localtime("2026-12-26T05:44:40", now),
            Some(-255)
        );
        assert_eq!(offset_minutes_from_localtime("not a time", now), None);
        assert_eq!(
            offset_minutes_from_localtime("2026-13-40T99:99:99", now),
            None
        );
        assert_eq!(
            offset_minutes_from_localtime("2026-12-27T10:00:00", now),
            None
        );
    }

    #[test]
    fn geo_rejects_bad_answers() {
        for (body, expected) in [
            ("", "empty answer"),
            ("   ", "empty answer"),
            ("not json", "not valid JSON"),
            ("[1, 2]", "not a JSON object"),
            (r#"{"location": {"city": "Phoenix"}}"#, "no \"ip\" value"),
            (r#"{"ip": ""}"#, "no \"ip\" value"),
            (r#"{"ip": "localhost"}"#, "valid IP address"),
        ] {
            let error = parse_geo_at(body, fixture_now())
                .expect_err("must reject")
                .to_string();
            assert!(
                error.contains(expected),
                "for {body:?} expected {expected:?}, got {error:?}"
            );
        }
    }

    #[test]
    fn geo_findings_have_expected_text_and_risk() {
        let info = fixture_info();
        let location = location_finding(&info);
        assert_eq!(location.id, "web.location");
        assert_eq!(location.viewer, Viewer::Website);
        assert_eq!(location.risk, Risk::Info);
        assert_eq!(location.title, "Approximate location");
        assert_eq!(
            location.observed,
            "Phoenix, Arizona, United States (33.4484, -112.0740)"
        );
        assert!(location.meaning.contains("approximate location"));
        assert!(location.fix.is_some());

        let details = ip_details_finding(&info);
        assert_eq!(details.id, "web.ip-details");
        assert_eq!(details.viewer, Viewer::Website);
        assert_eq!(details.risk, Risk::Info);
        assert_eq!(details.title, "Public IP details");
        assert_eq!(
            details.observed,
            "ISP: Example Hosting\nOrganization: Example Hosting Networks\nASN: AS64500\nFlags: none"
        );
        assert_eq!(details.fix, None);

        let mut flagged = info.clone();
        flagged.is_vpn = true;
        flagged.is_proxy = true;
        flagged.is_datacenter = true;
        let details = ip_details_finding(&flagged);
        assert_eq!(details.risk, Risk::Low);
        assert_eq!(
            details.observed,
            "ISP: Example Hosting\nOrganization: Example Hosting Networks\nASN: AS64500\nFlags: VPN, Proxy, Data center / hosting"
        );
        assert!(details.fix.is_some());
        assert!(details.meaning.contains("VPN, proxy, or Tor"));
    }

    #[test]
    fn geo_place_formatting_handles_missing_parts() {
        let empty = GeoPoint::default();
        assert_eq!(format_place(&empty), "No place details were returned.");
        let zone_only = GeoPoint {
            time_zone: Some("UTC".to_string()),
            ..GeoPoint::default()
        };
        assert_eq!(format_place(&zone_only), "UTC");
        let city_only = GeoPoint {
            city: Some("Phoenix".to_string()),
            latitude: Some(33.4484),
            ..GeoPoint::default()
        };
        assert_eq!(format_place(&city_only), "Phoenix");
        let berlin = GeoPoint {
            city: Some("Berlin".to_string()),
            region: Some("Berlin".to_string()),
            country: Some("Germany".to_string()),
            latitude: Some(52.52),
            longitude: Some(13.405),
            ..GeoPoint::default()
        };
        assert_eq!(format_place(&berlin), "Berlin, Germany (52.5200, 13.4050)");
    }

    #[test]
    fn geo_offline_and_empty_url_make_no_request() {
        let offline = ScanSettings {
            offline_mode: true,
            geo_url: "http://127.0.0.1:1/never-called".to_string(),
            ..ScanSettings::default()
        };
        match geo_check_with(&offline, Duration::from_millis(50)) {
            GeoOutcome::NotChecked(item) => {
                assert_eq!(item.id, "web.location");
                assert_eq!(item.viewer, Viewer::Website);
                assert_eq!(item.title, "Approximate location");
                assert_eq!(item.reason, "Offline mode is on.");
            }
            other => panic!("expected not checked, got {other:?}"),
        }
        match geo_check_for_ip_with(
            &offline,
            "203.0.113.42".parse().expect("ip"),
            Duration::from_millis(50),
        ) {
            GeoOutcome::NotChecked(item) => assert_eq!(item.reason, "Offline mode is on."),
            other => panic!("expected not checked, got {other:?}"),
        }

        let empty = ScanSettings {
            geo_url: String::new(),
            ..ScanSettings::default()
        };
        match geo_check_with(&empty, Duration::from_millis(50)) {
            GeoOutcome::NotChecked(item) => {
                assert_eq!(item.reason, "No geolocation URL is set.");
            }
            other => panic!("expected not checked, got {other:?}"),
        }
    }

    #[test]
    fn geo_unreachable_endpoint_is_not_checked_with_a_plain_reason() {
        let settings = ScanSettings {
            geo_url: "https://127.0.0.1:1/".to_string(),
            ..ScanSettings::default()
        };
        match geo_check_with(&settings, Duration::from_millis(200)) {
            GeoOutcome::NotChecked(item) => {
                assert_eq!(item.id, "web.location");
                assert!(!item.reason.trim().is_empty());
                assert_ne!(item.reason, OFFLINE_REASON);
            }
            other => panic!("expected not checked, got {other:?}"),
        }
    }
}
