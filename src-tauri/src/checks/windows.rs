//! Windows collector: runs the embedded read-only PowerShell script and parses
//! its JSON snapshot. Nothing here writes, requests admin rights, or uses the
//! network. Missing sections become empty lists; firewall values accept both
//! booleans and numeric enums.

use serde::de::{DeserializeOwned, Deserializer};
use serde::Deserialize;
use std::fmt;
use std::time::{Duration, Instant};

pub const COLLECTOR_TIMEOUT: Duration = Duration::from_secs(10);
pub const COLLECTOR_SCRIPT: &str = include_str!("collect.ps1");

/// Structured failure from the Windows collector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectorError {
    /// The collector did not finish before the timeout and was killed.
    Timeout,
    /// powershell.exe could not start or exited with an error.
    Failed(String),
    /// The collector output was empty or not valid snapshot JSON.
    BadOutput(String),
}

impl CollectorError {
    /// Plain-language reason shown in "Not checked" network items.
    pub fn reason(&self) -> String {
        match self {
            CollectorError::Timeout => {
                "The Windows data collector did not finish within 10 seconds.".to_string()
            }
            CollectorError::Failed(_) | CollectorError::BadOutput(_) => {
                "The Windows data collector did not return usable data.".to_string()
            }
        }
    }
}

impl fmt::Display for CollectorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CollectorError::Timeout => write!(formatter, "collector timed out"),
            CollectorError::Failed(detail) => write!(formatter, "collector failed: {detail}"),
            CollectorError::BadOutput(detail) => {
                write!(formatter, "collector output was not valid: {detail}")
            }
        }
    }
}

impl std::error::Error for CollectorError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultInboundAction {
    Block,
    Allow,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WindowsSnapshot {
    pub computer: Option<ComputerInfo>,
    #[serde(deserialize_with = "one_or_many")]
    pub adapters: Vec<AdapterInfo>,
    #[serde(deserialize_with = "one_or_many")]
    pub ip_addresses: Vec<IpAddressInfo>,
    #[serde(deserialize_with = "one_or_many")]
    pub default_routes: Vec<RouteInfo>,
    #[serde(deserialize_with = "one_or_many")]
    pub dns_servers: Vec<DnsServerInfo>,
    #[serde(deserialize_with = "one_or_many")]
    pub connection_profiles: Vec<ConnectionProfileInfo>,
    #[serde(deserialize_with = "one_or_many")]
    pub firewall_profiles: Vec<FirewallProfileInfo>,
    #[serde(deserialize_with = "one_or_many")]
    pub tcp_listeners: Vec<EndpointInfo>,
    #[serde(deserialize_with = "one_or_many")]
    pub udp_endpoints: Vec<EndpointInfo>,
    #[serde(deserialize_with = "one_or_many")]
    pub processes: Vec<ProcessInfo>,
}

impl WindowsSnapshot {
    /// Process image name for a PID, without `.exe`.
    pub fn process_name(&self, pid: u32) -> Option<&str> {
        self.processes
            .iter()
            .find(|process| process.pid == pid)
            .map(|process| process.name.as_str())
            .filter(|name| !name.is_empty())
    }

    /// Adapter with the given interface index.
    pub fn adapter(&self, interface_index: u32) -> Option<&AdapterInfo> {
        self.adapters
            .iter()
            .find(|adapter| adapter.if_index == interface_index)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ComputerInfo {
    pub name: String,
    pub domain: String,
    pub part_of_domain: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AdapterInfo {
    pub name: String,
    pub description: String,
    pub status: String,
    pub if_index: u32,
    /// True for a connected Windows remote-access VPN connection that
    /// `Get-NetAdapter` does not list.
    pub is_vpn: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IpAddressInfo {
    pub interface_alias: String,
    pub interface_index: u32,
    pub address: String,
    pub prefix_length: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RouteInfo {
    pub interface_alias: String,
    pub interface_index: u32,
    pub next_hop: String,
    pub destination_prefix: String,
    pub route_metric: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsServerInfo {
    pub interface_alias: String,
    pub interface_index: u32,
    #[serde(deserialize_with = "one_or_many")]
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnectionProfileInfo {
    pub interface_alias: String,
    pub interface_index: u32,
    pub name: String,
    pub network_category: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallProfileInfo {
    pub name: String,
    #[serde(deserialize_with = "option_bool_or_number")]
    pub enabled: Option<bool>,
    #[serde(deserialize_with = "inbound_action")]
    pub default_inbound_action: DefaultInboundAction,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EndpointInfo {
    pub address: String,
    pub port: u16,
    pub pid: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
}

// PowerShell emits a single object instead of a one-element array in some cases.
#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    Many(Vec<T>),
    One(T),
}

fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let value = Option::<OneOrMany<T>>::deserialize(deserializer)?;
    Ok(match value {
        Some(OneOrMany::Many(items)) => items,
        Some(OneOrMany::One(item)) => vec![item],
        None => Vec::new(),
    })
}

// Accepts a boolean or the numeric enums PowerShell 5.1 returns (1 = true, 0 = false).
// Anything else becomes None so one odd value cannot break the whole snapshot.
fn option_bool_or_number<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::Bool(value)) => Some(value),
        Some(serde_json::Value::Number(number)) => match number.as_f64() {
            Some(1.0) => Some(true),
            Some(0.0) => Some(false),
            _ => None,
        },
        _ => None,
    })
}

// Accepts "Block"/"Allow" or the numeric enum PowerShell 5.1 returns (0 = Block, 1 = Allow).
fn inbound_action<'de, D>(deserializer: D) -> Result<DefaultInboundAction, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::String(text)) if text.eq_ignore_ascii_case("block") => {
            DefaultInboundAction::Block
        }
        Some(serde_json::Value::String(text)) if text.eq_ignore_ascii_case("allow") => {
            DefaultInboundAction::Allow
        }
        Some(serde_json::Value::Number(number)) => match number.as_f64() {
            Some(0.0) => DefaultInboundAction::Block,
            Some(1.0) => DefaultInboundAction::Allow,
            _ => DefaultInboundAction::Unknown,
        },
        _ => DefaultInboundAction::Unknown,
    })
}

/// Parses collector JSON. Accepts an optional UTF-8 byte order mark.
pub fn parse_windows_snapshot(json: &str) -> Result<WindowsSnapshot, CollectorError> {
    let trimmed = json.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(CollectorError::BadOutput(
            "the collector printed no data".to_string(),
        ));
    }
    serde_json::from_str(trimmed).map_err(|error| CollectorError::BadOutput(error.to_string()))
}

/// Runs the embedded collector on this PC and parses the snapshot.
pub fn collect_windows_snapshot() -> Result<WindowsSnapshot, CollectorError> {
    let output = run_collector_script(COLLECTOR_SCRIPT, COLLECTOR_TIMEOUT)?;
    parse_windows_snapshot(&output)
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Runs a PowerShell script read-only with no window, a timeout, and piped UTF-8 output.
#[cfg(windows)]
fn run_collector_script(script: &str, timeout: Duration) -> Result<String, CollectorError> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::thread;

    let mut command = Command::new("powershell.exe");
    command
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = command.spawn().map_err(|error| {
        CollectorError::Failed(format!("could not start powershell.exe: {error}"))
    })?;

    // Drain both pipes on their own threads so a full pipe cannot stall the child.
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });
    let stderr_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(CollectorError::Failed(format!(
                    "could not wait for powershell.exe: {error}"
                )));
            }
        }
    };

    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();

    match status {
        None => Err(CollectorError::Timeout),
        Some(status) if !status.success() => Err(CollectorError::Failed(format!(
            "powershell.exe exited with {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        ))),
        Some(_) => Ok(String::from_utf8_lossy(&stdout).into_owned()),
    }
}

#[cfg(not(windows))]
fn run_collector_script(_script: &str, _timeout: Duration) -> Result<String, CollectorError> {
    Err(CollectorError::Failed(
        "the Windows collector runs only on Windows".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/fixtures/windows-snapshot.json");

    #[test]
    fn windows_fixture_parses_into_a_full_snapshot() {
        let snapshot = parse_windows_snapshot(FIXTURE).expect("fixture parses");

        let computer = snapshot.computer.as_ref().expect("computer section");
        assert_eq!(computer.name, "DESKTOP-EXAMPLE");
        assert_eq!(computer.domain, "WORKGROUP");
        assert!(!computer.part_of_domain);

        assert_eq!(snapshot.adapters.len(), 3);
        assert_eq!(snapshot.adapters[0].name, "Wi-Fi");
        assert_eq!(snapshot.adapters[0].status, "Up");
        assert_eq!(snapshot.adapters[0].if_index, 12);
        assert_eq!(
            snapshot.adapters[1].description,
            "Realtek PCIe GbE Family Controller"
        );

        assert_eq!(snapshot.ip_addresses.len(), 4);
        assert_eq!(snapshot.ip_addresses[0].address, "192.168.1.23");
        assert_eq!(snapshot.ip_addresses[0].prefix_length, 24);

        assert_eq!(snapshot.default_routes.len(), 2);
        assert_eq!(snapshot.default_routes[0].next_hop, "192.168.1.1");

        assert_eq!(snapshot.dns_servers.len(), 3);
        assert_eq!(snapshot.dns_servers[0].servers, vec!["192.168.1.1"]);
        assert!(snapshot.dns_servers[2].servers.is_empty());

        assert_eq!(snapshot.connection_profiles.len(), 2);
        assert_eq!(snapshot.connection_profiles[0].network_category, "Private");

        assert_eq!(snapshot.firewall_profiles.len(), 3);
        assert_eq!(snapshot.firewall_profiles[0].name, "Domain");
        assert_eq!(snapshot.firewall_profiles[0].enabled, Some(true));
        assert_eq!(
            snapshot.firewall_profiles[0].default_inbound_action,
            DefaultInboundAction::Block
        );
        assert_eq!(snapshot.firewall_profiles[1].enabled, Some(true));
        assert_eq!(
            snapshot.firewall_profiles[1].default_inbound_action,
            DefaultInboundAction::Block
        );

        assert_eq!(snapshot.tcp_listeners.len(), 8);
        assert_eq!(snapshot.tcp_listeners[0].port, 445);
        assert_eq!(snapshot.tcp_listeners[0].pid, 4);

        assert_eq!(snapshot.udp_endpoints.len(), 3);
        assert_eq!(snapshot.udp_endpoints[0].port, 5353);

        assert_eq!(snapshot.processes.len(), 6);
        assert_eq!(snapshot.process_name(6000), Some("qbittorrent"));
        assert_eq!(snapshot.process_name(9999), None);
        assert_eq!(
            snapshot.adapter(12).map(|adapter| adapter.name.as_str()),
            Some("Wi-Fi")
        );
        assert!(snapshot.adapter(99).is_none());
    }

    #[test]
    fn windows_firewall_accepts_booleans_numbers_and_action_names() {
        let cases = [
            (
                r#"{"name":"A","enabled":true,"defaultInboundAction":"Block"}"#,
                Some(true),
                DefaultInboundAction::Block,
            ),
            (
                r#"{"name":"A","enabled":false,"defaultInboundAction":"Allow"}"#,
                Some(false),
                DefaultInboundAction::Allow,
            ),
            (
                r#"{"name":"A","enabled":1,"defaultInboundAction":0}"#,
                Some(true),
                DefaultInboundAction::Block,
            ),
            (
                r#"{"name":"A","enabled":0,"defaultInboundAction":1}"#,
                Some(false),
                DefaultInboundAction::Allow,
            ),
            (
                r#"{"name":"A","enabled":1,"defaultInboundAction":"allow"}"#,
                Some(true),
                DefaultInboundAction::Allow,
            ),
            (
                r#"{"name":"A","enabled":0,"defaultInboundAction":2}"#,
                Some(false),
                DefaultInboundAction::Unknown,
            ),
            (
                r#"{"name":"A","enabled":2,"defaultInboundAction":null}"#,
                None,
                DefaultInboundAction::Unknown,
            ),
            (r#"{"name":"A"}"#, None, DefaultInboundAction::Unknown),
            (
                r#"{"name":"A","enabled":"yes","defaultInboundAction":true}"#,
                None,
                DefaultInboundAction::Unknown,
            ),
        ];
        for (json, enabled, action) in cases {
            let snapshot = parse_windows_snapshot(&format!(r#"{{"firewallProfiles":[{json}]}}"#))
                .expect("firewall profile parses");
            assert_eq!(snapshot.firewall_profiles.len(), 1, "{json}");
            assert_eq!(snapshot.firewall_profiles[0].enabled, enabled, "{json}");
            assert_eq!(
                snapshot.firewall_profiles[0].default_inbound_action, action,
                "{json}"
            );
        }
    }

    #[test]
    fn windows_single_objects_become_one_element_lists() {
        let json = r#"{
            "adapters": {"name":"Wi-Fi","description":"d","status":"Up","ifIndex":3},
            "ipAddresses": {"interfaceAlias":"Wi-Fi","interfaceIndex":3,"address":"192.168.1.5","prefixLength":24},
            "firewallProfiles": {"name":"Private","enabled":1,"defaultInboundAction":0},
            "tcpListeners": {"address":"0.0.0.0","port":445,"pid":4},
            "dnsServers": {"interfaceAlias":"Wi-Fi","interfaceIndex":3,"servers":"1.1.1.1"},
            "processes": {"pid":4,"name":"System"}
        }"#;
        let snapshot = parse_windows_snapshot(json).expect("parses");
        assert_eq!(snapshot.adapters.len(), 1);
        assert_eq!(snapshot.ip_addresses.len(), 1);
        assert_eq!(snapshot.firewall_profiles.len(), 1);
        assert_eq!(snapshot.tcp_listeners.len(), 1);
        assert_eq!(snapshot.dns_servers.len(), 1);
        assert_eq!(snapshot.dns_servers[0].servers, vec!["1.1.1.1"]);
        assert_eq!(snapshot.processes.len(), 1);
        assert!(snapshot.udp_endpoints.is_empty());
    }

    #[test]
    fn windows_adapter_vpn_flag_parses_and_defaults_to_false() {
        let json = r#"{"adapters":[
            {"name":"Windscribe IKEv2","description":"Remote access VPN connection","status":"Up","ifIndex":49,"isVpn":true},
            {"name":"Ethernet","description":"Realtek PCIe GbE Family Controller","status":"Up","ifIndex":20}
        ]}"#;
        let snapshot = parse_windows_snapshot(json).expect("parses");
        assert_eq!(snapshot.adapters.len(), 2);
        assert!(snapshot.adapters[0].is_vpn);
        assert_eq!(snapshot.adapters[0].if_index, 49);
        assert!(!snapshot.adapters[1].is_vpn);
    }

    #[test]
    fn windows_missing_or_null_sections_become_empty() {
        let snapshot = parse_windows_snapshot("{}").expect("empty object parses");
        assert!(snapshot.computer.is_none());
        assert!(snapshot.adapters.is_empty());
        assert!(snapshot.ip_addresses.is_empty());
        assert!(snapshot.default_routes.is_empty());
        assert!(snapshot.dns_servers.is_empty());
        assert!(snapshot.connection_profiles.is_empty());
        assert!(snapshot.firewall_profiles.is_empty());
        assert!(snapshot.tcp_listeners.is_empty());
        assert!(snapshot.udp_endpoints.is_empty());
        assert!(snapshot.processes.is_empty());

        let snapshot = parse_windows_snapshot(
            r#"{"computer":null,"adapters":null,"firewallProfiles":null,"tcpListeners":null}"#,
        )
        .expect("null sections parse");
        assert!(snapshot.computer.is_none());
        assert!(snapshot.adapters.is_empty());
        assert!(snapshot.firewall_profiles.is_empty());
        assert!(snapshot.tcp_listeners.is_empty());
    }

    #[test]
    fn windows_output_with_bom_and_whitespace_parses() {
        let with_bom = format!("\u{feff}  {FIXTURE}\r\n");
        let snapshot = parse_windows_snapshot(&with_bom).expect("BOM tolerated");
        assert_eq!(snapshot.tcp_listeners.len(), 8);
    }

    #[test]
    fn windows_bad_output_returns_structured_error() {
        for bad in ["", "   ", "not json", "{", r#"{"adapters": 5}"#] {
            let error = parse_windows_snapshot(bad).expect_err("must fail");
            assert!(
                matches!(error, CollectorError::BadOutput(_)),
                "{bad:?} gave {error:?}"
            );
            assert!(!error.reason().trim().is_empty());
        }
    }

    #[test]
    fn windows_error_reasons_are_plain_language() {
        assert_eq!(
            CollectorError::Timeout.reason(),
            "The Windows data collector did not finish within 10 seconds."
        );
        assert_eq!(
            CollectorError::Failed("x".to_string()).reason(),
            "The Windows data collector did not return usable data."
        );
        assert_eq!(
            CollectorError::BadOutput("y".to_string()).reason(),
            "The Windows data collector did not return usable data."
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_collector_timeout_kills_the_process() {
        let started = Instant::now();
        let result = run_collector_script("Start-Sleep -Seconds 10", Duration::from_millis(300));
        let elapsed = started.elapsed();
        assert_eq!(result, Err(CollectorError::Timeout));
        assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_collector_returns_utf8_output() {
        let output =
            run_collector_script("Write-Output 'ok'", Duration::from_secs(5)).expect("script runs");
        assert_eq!(output.trim(), "ok");
    }

    #[test]
    #[ignore = "runs the real PowerShell collector on this PC"]
    fn windows_smoke_collector_prints_json() {
        let output = run_collector_script(COLLECTOR_SCRIPT, COLLECTOR_TIMEOUT)
            .expect("real collector runs on this PC");
        let snapshot = parse_windows_snapshot(&output).expect("real collector output parses");
        let trimmed = output.trim_start_matches('\u{feff}').trim();
        let value: serde_json::Value = serde_json::from_str(trimmed).expect("raw JSON value");
        println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("pretty JSON")
        );
        eprintln!(
            "sections: adapters={} ipAddresses={} routes={} dns={} profiles={} firewall={} tcp={} udp={} processes={}",
            snapshot.adapters.len(),
            snapshot.ip_addresses.len(),
            snapshot.default_routes.len(),
            snapshot.dns_servers.len(),
            snapshot.connection_profiles.len(),
            snapshot.firewall_profiles.len(),
            snapshot.tcp_listeners.len(),
            snapshot.udp_endpoints.len(),
            snapshot.processes.len()
        );
        assert!(
            !snapshot.processes.is_empty(),
            "expected some running processes"
        );
    }
}
