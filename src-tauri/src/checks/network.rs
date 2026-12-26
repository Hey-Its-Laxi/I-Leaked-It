//! Network findings from the Windows snapshot: hostname, interfaces, DNS,
//! firewall, listening services, and P2P clients.
//! Risk levels come only from `rules.rs`.

use super::p2p;
use super::windows::{AdapterInfo, DefaultInboundAction, FirewallProfileInfo, WindowsSnapshot};
use super::AddressClass;
use crate::report::{Finding, NotCheckedItem, Risk, Viewer};
use crate::rules::{self, Scope};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// The network checks as they appear under "Not checked" when the collector fails.
pub const NETWORK_CHECK_ENTRIES: [(&str, Viewer, &str); 6] = [
    ("net.hostname", Viewer::LocalNetwork, "Device name"),
    ("net.interfaces", Viewer::LocalNetwork, "Network interfaces"),
    ("net.dns", Viewer::DeviceOnly, "DNS servers"),
    ("net.firewall", Viewer::DeviceOnly, "Firewall"),
    ("net.listeners", Viewer::LocalNetwork, "Listening services"),
    (
        "net.p2p-clients",
        Viewer::InternetPeer,
        "BitTorrent clients",
    ),
];

const TITLE_HOSTNAME: &str = "Device name";
const TITLE_INTERFACES: &str = "Network interfaces";
const TITLE_DNS: &str = "DNS servers";
const TITLE_FIREWALL: &str = "Firewall";
const TITLE_LISTENERS_NONE: &str = "Listening services";
const TITLE_LOOPBACK: &str = "Loopback-only services";

const WATCHED_UDP_PORTS: [u16; 4] = [137, 1900, 5353, 5355];
const FIREWALL_PROFILE_ORDER: [&str; 3] = ["Domain", "Private", "Public"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkOutcome {
    pub findings: Vec<Finding>,
    pub not_checked: Vec<NotCheckedItem>,
}

/// All six network checks as "Not checked", for example after a collector timeout.
pub fn network_checks_not_checked(reason: &str) -> Vec<NotCheckedItem> {
    NETWORK_CHECK_ENTRIES
        .iter()
        .map(|(id, viewer, title)| NotCheckedItem {
            id: (*id).to_string(),
            viewer: *viewer,
            title: (*title).to_string(),
            reason: reason.to_string(),
        })
        .collect()
}

/// Runs all network checks against a parsed Windows snapshot.
pub fn evaluate_network_checks(snapshot: &WindowsSnapshot) -> NetworkOutcome {
    let mut outcome = NetworkOutcome::default();
    let firewall_on = firewall_state(snapshot);
    hostname_check(snapshot, &mut outcome);
    interfaces_check(snapshot, &mut outcome);
    dns_check(snapshot, &mut outcome);
    firewall_check(snapshot, firewall_on, &mut outcome);
    listeners_check(snapshot, firewall_on, &mut outcome);
    p2p::evaluate_p2p(snapshot, firewall_on, &mut outcome);
    outcome
}

/// Parses an IP literal from Windows, dropping a zone index (`%12`) and IPv6 brackets.
pub fn parse_ip_literal(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    let without_scope = trimmed.split('%').next().unwrap_or(trimmed);
    let unwrapped = without_scope.trim_start_matches('[').trim_end_matches(']');
    unwrapped.parse::<IpAddr>().ok()
}

/// Where a listening socket address can be reached from.
pub fn scope_of_address(raw: &str) -> Scope {
    match parse_ip_literal(raw) {
        Some(IpAddr::V4(address)) if address.is_unspecified() => Scope::AllInterfaces,
        Some(IpAddr::V6(address)) if address.is_unspecified() => Scope::AllInterfaces,
        Some(address) if address.is_loopback() => Scope::Loopback,
        _ => Scope::OneInterface,
    }
}

fn active_profile_names(snapshot: &WindowsSnapshot) -> (Vec<&'static str>, bool) {
    let mut names: Vec<&'static str> = Vec::new();
    let mut has_unknown = false;
    for profile in &snapshot.connection_profiles {
        let name = match profile
            .network_category
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "private" => Some("Private"),
            "public" => Some("Public"),
            "domainauthenticated" | "domain" => Some("Domain"),
            _ => None,
        };
        match name {
            Some(name) => {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            None => has_unknown = true,
        }
    }
    (names, has_unknown)
}

/// Firewall state used by the risk rules.
///
/// `Some(false)` if any active profile is off; `Some(true)` if every active
/// profile is known and on; `None` when the state is unknown (no active
/// profile readable, a profile is missing or unreadable, or a category is
/// unknown). Unknown never counts as on.
pub fn firewall_state(snapshot: &WindowsSnapshot) -> Option<bool> {
    let (active, has_unknown) = active_profile_names(snapshot);
    if active.is_empty() && !has_unknown {
        return None;
    }
    let mut all_known_enabled = !has_unknown;
    for name in &active {
        let enabled = snapshot
            .firewall_profiles
            .iter()
            .find(|profile| profile.name.eq_ignore_ascii_case(name))
            .and_then(|profile| profile.enabled);
        match enabled {
            Some(false) => return Some(false),
            Some(true) => {}
            None => all_known_enabled = false,
        }
    }
    if all_known_enabled {
        Some(true)
    } else {
        None
    }
}

fn not_checked(id: &str, viewer: Viewer, title: &str, reason: &str) -> NotCheckedItem {
    NotCheckedItem {
        id: id.to_string(),
        viewer,
        title: title.to_string(),
        reason: reason.to_string(),
    }
}

fn finding(
    id: &str,
    viewer: Viewer,
    risk: Risk,
    title: &str,
    observed: String,
    meaning: &str,
    fix: Option<&str>,
) -> Finding {
    Finding {
        id: id.to_string(),
        viewer,
        risk,
        title: title.to_string(),
        observed,
        meaning: meaning.to_string(),
        fix: fix.map(str::to_string),
    }
}

fn hostname_check(snapshot: &WindowsSnapshot, outcome: &mut NetworkOutcome) {
    let Some(computer) = snapshot.computer.as_ref() else {
        outcome.not_checked.push(not_checked(
            "net.hostname",
            Viewer::LocalNetwork,
            TITLE_HOSTNAME,
            "The Windows data collector did not report the computer name.",
        ));
        return;
    };
    let name = computer.name.trim();
    if name.is_empty() {
        outcome.not_checked.push(not_checked(
            "net.hostname",
            Viewer::LocalNetwork,
            TITLE_HOSTNAME,
            "The Windows data collector did not report the computer name.",
        ));
        return;
    }
    let domain = computer.domain.trim();
    let observed = if domain.is_empty() {
        name.to_string()
    } else if computer.part_of_domain {
        format!("{name} (domain: {domain})")
    } else {
        format!("{name} (workgroup: {domain})")
    };
    outcome.findings.push(finding(
        "net.hostname",
        Viewer::LocalNetwork,
        Risk::Low,
        TITLE_HOSTNAME,
        observed,
        "Devices on your local network can see this name. It often includes your name, a location, or a device model.",
        Some("If you think this name is too personal to reveal, change it in Settings > System > About."),
    ));
}

pub(crate) fn is_adapter_up(adapter: &AdapterInfo) -> bool {
    adapter.status.trim().eq_ignore_ascii_case("up")
}

pub(crate) fn is_vpn_like(adapter: &AdapterInfo) -> bool {
    if adapter.is_vpn {
        return true;
    }
    const KEYWORDS: [&str; 11] = [
        "vpn",
        "wireguard",
        "wintun",
        "tap-windows",
        "openvpn",
        "tailscale",
        "zerotier",
        "nordlynx",
        "mullvad",
        "proton",
        "windscribe",
    ];
    let haystack = format!("{} {}", adapter.name, adapter.description).to_ascii_lowercase();
    KEYWORDS.iter().any(|keyword| haystack.contains(keyword))
}

fn interfaces_check(snapshot: &WindowsSnapshot, outcome: &mut NetworkOutcome) {
    if snapshot.adapters.is_empty() {
        outcome.not_checked.push(not_checked(
            "net.interfaces",
            Viewer::LocalNetwork,
            TITLE_INTERFACES,
            "The Windows data collector did not report network adapters.",
        ));
        return;
    }
    let active: Vec<&AdapterInfo> = snapshot
        .adapters
        .iter()
        .filter(|adapter| is_adapter_up(adapter))
        .collect();
    let observed = if active.is_empty() {
        "No active network interfaces were found.".to_string()
    } else {
        let mut lines = Vec::new();
        for adapter in &active {
            let mut addresses: Vec<String> = snapshot
                .ip_addresses
                .iter()
                .filter(|address| address.interface_index == adapter.if_index)
                .filter_map(|address| parse_ip_literal(&address.address))
                .map(|address| {
                    let class = if super::is_private_ip(address) {
                        "private"
                    } else {
                        "public"
                    };
                    format!("{address} ({class})")
                })
                .collect();
            addresses.sort();
            addresses.dedup();
            let address_text = if addresses.is_empty() {
                "no addresses reported".to_string()
            } else {
                addresses.join(", ")
            };
            let gateway = snapshot
                .default_routes
                .iter()
                .filter(|route| {
                    route.interface_index == adapter.if_index
                        && route.destination_prefix == "0.0.0.0/0"
                })
                .filter_map(|route| parse_ip_literal(&route.next_hop))
                .find(|address| !address.is_unspecified());
            let vpn_note = if is_vpn_like(adapter) {
                " (VPN-like adapter)"
            } else {
                ""
            };
            let gateway_note = match gateway {
                Some(gateway) => format!("; gateway {gateway}"),
                None => String::new(),
            };
            lines.push(format!(
                "{}{}: {}{}",
                adapter.name, vpn_note, address_text, gateway_note
            ));
        }
        lines.join("\n")
    };
    outcome.findings.push(finding(
        "net.interfaces",
        Viewer::LocalNetwork,
        Risk::Info,
        TITLE_INTERFACES,
        observed,
        "Devices on your local network can reach these addresses. An adapter marked VPN-like may carry a VPN connection, but its name alone does not prove one is active.",
        None,
    ));
}

fn describe_address_class(class: AddressClass) -> &'static str {
    match class {
        AddressClass::Private => "private",
        AddressClass::Public => "public",
        AddressClass::LocalName | AddressClass::Unknown => "unknown",
    }
}

fn dns_check(snapshot: &WindowsSnapshot, outcome: &mut NetworkOutcome) {
    if snapshot.adapters.is_empty() {
        outcome.not_checked.push(not_checked(
            "net.dns",
            Viewer::DeviceOnly,
            TITLE_DNS,
            "The Windows data collector did not report network adapters.",
        ));
        return;
    }
    let active: Vec<&AdapterInfo> = snapshot
        .adapters
        .iter()
        .filter(|adapter| is_adapter_up(adapter))
        .collect();
    let mut lines = Vec::new();
    for adapter in &active {
        let mut servers: BTreeSet<String> = BTreeSet::new();
        for entry in snapshot
            .dns_servers
            .iter()
            .filter(|entry| entry.interface_index == adapter.if_index)
        {
            for server in &entry.servers {
                let raw = server.trim();
                if raw.is_empty() {
                    continue;
                }
                match parse_ip_literal(raw) {
                    Some(address) => {
                        let class =
                            describe_address_class(super::classify_address(&address.to_string()));
                        servers.insert(format!("{address} ({class})"));
                    }
                    None => {
                        servers.insert(format!("{raw} (unknown)"));
                    }
                }
            }
        }
        if !servers.is_empty() {
            lines.push(format!(
                "{}: {}",
                adapter.name,
                servers.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    let observed = if lines.is_empty() {
        "No DNS servers are configured on active interfaces.".to_string()
    } else {
        lines.join("\n")
    };
    outcome.findings.push(finding(
        "net.dns",
        Viewer::DeviceOnly,
        Risk::Low,
        TITLE_DNS,
        observed,
        "Your computer sends every domain lookup to these DNS servers. Private servers are on your local network; public servers are on the internet.",
        Some("If you do not trust these DNS servers, change them in Settings > Network & internet."),
    ));
}

fn describe_firewall_profile(profile: &FirewallProfileInfo) -> String {
    let state = match profile.enabled {
        Some(true) => "on",
        Some(false) => "off",
        None => return format!("{}: not readable", profile.name),
    };
    match profile.default_inbound_action {
        DefaultInboundAction::Block => {
            format!("{}: {state}, default inbound action: Block", profile.name)
        }
        DefaultInboundAction::Allow => {
            format!("{}: {state}, default inbound action: Allow", profile.name)
        }
        DefaultInboundAction::Unknown => {
            format!("{}: {state}, default inbound action: unknown", profile.name)
        }
    }
}

fn firewall_check(
    snapshot: &WindowsSnapshot,
    firewall_on: Option<bool>,
    outcome: &mut NetworkOutcome,
) {
    if snapshot.firewall_profiles.is_empty() {
        outcome.findings.push(finding(
            "net.firewall",
            Viewer::DeviceOnly,
            Risk::Info,
            TITLE_FIREWALL,
            "Firewall state is not readable without admin.".to_string(),
            "Windows did not let the app read the firewall state. Unknown firewall state is treated as not confirmed on, so listening services are rated at least medium.",
            Some("Check that every firewall profile is on in Windows Security > Firewall & network protection."),
        ));
        return;
    }

    let (mut active, has_unknown_active) = active_profile_names(snapshot);
    active.sort_by_key(|name| {
        FIREWALL_PROFILE_ORDER
            .iter()
            .position(|ordered| ordered == name)
            .unwrap_or(usize::MAX)
    });

    let mut lines = Vec::new();
    if active.is_empty() && !has_unknown_active {
        for profile in &snapshot.firewall_profiles {
            lines.push(describe_firewall_profile(profile));
        }
    } else {
        for name in &active {
            match snapshot
                .firewall_profiles
                .iter()
                .find(|profile| profile.name.eq_ignore_ascii_case(name))
            {
                Some(profile) => lines.push(describe_firewall_profile(profile)),
                None => lines.push(format!("{name}: not readable")),
            }
        }
        if has_unknown_active {
            lines.push("Another active network profile: not readable".to_string());
        }
    }

    let any_off = snapshot.firewall_profiles.iter().any(|profile| {
        profile.enabled == Some(false)
            && (active.is_empty()
                || active
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(&profile.name)))
    });
    let any_unreadable = lines.iter().any(|line| line.contains("not readable"));

    let (meaning, fix) = if any_off {
        (
            "One or more active firewall profiles are off, so Windows is not blocking incoming connections on those networks.",
            Some("Turn on the Windows firewall for every network profile in Windows Security."),
        )
    } else if any_unreadable || firewall_on.is_none() {
        (
            "Windows did not let the app read every firewall profile. Unknown firewall state is treated as not confirmed on, so listening services are rated at least medium.",
            Some("Check that every firewall profile is on in Windows Security > Firewall & network protection."),
        )
    } else {
        (
            "The Windows firewall is on for each active network profile. It blocks incoming connections unless a rule allows them.",
            None,
        )
    };

    outcome.findings.push(finding(
        "net.firewall",
        Viewer::DeviceOnly,
        Risk::Info,
        TITLE_FIREWALL,
        lines.join("\n"),
        meaning,
        fix,
    ));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn id(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Transport::Tcp => "TCP",
            Transport::Udp => "UDP",
        }
    }
}

struct MergedListener {
    transport: Transport,
    port: u16,
    scope: Scope,
    addresses: BTreeSet<String>,
    pids: BTreeSet<u32>,
}

fn merge_listener(
    listeners: &mut Vec<MergedListener>,
    transport: Transport,
    port: u16,
    address_raw: &str,
    pid: u32,
) {
    let scope = scope_of_address(address_raw);
    if scope == Scope::Loopback {
        return;
    }
    let display = parse_ip_literal(address_raw)
        .map(|address| address.to_string())
        .unwrap_or_else(|| address_raw.trim().to_string());

    if let Some(existing) = listeners.iter_mut().find(|listener| {
        listener.transport == transport && listener.port == port && listener.scope == scope
    }) {
        existing.addresses.insert(display);
        existing.pids.insert(pid);
        return;
    }

    match scope {
        Scope::AllInterfaces => {
            // An all-interfaces listener replaces one-interface listeners on the same protocol and port.
            let mut pids: BTreeSet<u32> = listeners
                .iter()
                .filter(|listener| {
                    listener.transport == transport
                        && listener.port == port
                        && listener.scope == Scope::OneInterface
                })
                .flat_map(|listener| listener.pids.iter().copied())
                .collect();
            pids.insert(pid);
            listeners.retain(|listener| {
                !(listener.transport == transport
                    && listener.port == port
                    && listener.scope == Scope::OneInterface)
            });
            let mut addresses = BTreeSet::new();
            addresses.insert(display);
            listeners.push(MergedListener {
                transport,
                port,
                scope,
                addresses,
                pids,
            });
        }
        Scope::OneInterface => {
            if let Some(existing) = listeners
                .iter_mut()
                .find(|listener| listener.transport == transport && listener.port == port)
            {
                existing.pids.insert(pid);
                return;
            }
            let mut addresses = BTreeSet::new();
            addresses.insert(display);
            let mut pids = BTreeSet::new();
            pids.insert(pid);
            listeners.push(MergedListener {
                transport,
                port,
                scope,
                addresses,
                pids,
            });
        }
        Scope::Loopback => {}
    }
}

/// Known-service label by port, shared by TCP and UDP listeners.
pub fn known_service_label(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        135 => Some("RPC"),
        137 => Some("NetBIOS name service"),
        139 => Some("NetBIOS session service"),
        445 => Some("SMB file sharing"),
        1900 => Some("SSDP/UPnP discovery"),
        3389 => Some("Remote Desktop (RDP)"),
        5353 => Some("mDNS (device discovery)"),
        5355 => Some("LLMNR (local name lookup)"),
        5357 => Some("Web Services for Devices"),
        5985 => Some("WinRM"),
        7680 => Some("Delivery Optimization"),
        _ => None,
    }
}

fn scope_phrase(scope: Scope) -> &'static str {
    match scope {
        Scope::AllInterfaces => "all interfaces",
        Scope::OneInterface => "one interface",
        Scope::Loopback => "loopback",
    }
}

fn scope_order(scope: Scope) -> u8 {
    match scope {
        Scope::AllInterfaces => 0,
        Scope::OneInterface => 1,
        Scope::Loopback => 2,
    }
}

fn listener_finding(
    snapshot: &WindowsSnapshot,
    listener: &MergedListener,
    firewall_on: Option<bool>,
) -> Finding {
    let scope_slug = match listener.scope {
        Scope::AllInterfaces => "all-interfaces",
        _ => "one-interface",
    };
    let scope_text = scope_phrase(listener.scope);
    let id = format!(
        "net.listeners.{}.{}.{}",
        listener.transport.id(),
        listener.port,
        scope_slug
    );
    let label = known_service_label(listener.port);
    let title = match label {
        Some(label) => format!("{label} listens on {scope_text}"),
        None => format!(
            "{} port {} listens on {scope_text}",
            listener.transport.label(),
            listener.port
        ),
    };
    let port_line = match label {
        Some(label) => format!("Port: {} ({label})", listener.port),
        None => format!("Port: {}", listener.port),
    };

    let mut process_names: Vec<String> = Vec::new();
    for pid in &listener.pids {
        if let Some(name) = snapshot.process_name(*pid) {
            if !process_names.iter().any(|known| known == name) {
                process_names.push(name.to_string());
            }
        }
    }
    let process_text = if process_names.is_empty() {
        "not readable".to_string()
    } else {
        process_names.join(", ")
    };
    let addresses: Vec<&str> = listener.addresses.iter().map(String::as_str).collect();
    let observed = format!(
        "Protocol: {}\n{}\nAddress scope: {}\nAddresses: {}\nProcess: {}",
        listener.transport.label(),
        port_line,
        scope_text,
        addresses.join(", "),
        process_text
    );

    let risk = rules::listener_risk(listener.scope, firewall_on);
    let mut meaning = match listener.scope {
        Scope::AllInterfaces => {
            "Other devices on your local network can try to connect to this port on every network adapter.".to_string()
        }
        _ => {
            "Other devices on your local network can try to connect to this port on one network adapter.".to_string()
        }
    };
    match (risk, firewall_on) {
        (Risk::High, _) => {
            meaning.push_str(" A firewall profile is off, so Windows is not blocking connections.")
        }
        (_, Some(true)) => meaning.push_str(
            " The firewall is on, so it may block incoming connections unless a rule allows them.",
        ),
        (_, None) => {
            meaning.push_str(" The firewall state is unknown, so treat this port as reachable.")
        }
        _ => {}
    }

    Finding {
        id,
        viewer: Viewer::LocalNetwork,
        risk,
        title,
        observed,
        meaning,
        fix: Some("Turn on the Windows firewall for every profile, or stop the service that owns this port.".to_string()),
    }
}

fn listeners_check(
    snapshot: &WindowsSnapshot,
    firewall_on: Option<bool>,
    outcome: &mut NetworkOutcome,
) {
    let mut loopback_ports: BTreeSet<u16> = BTreeSet::new();
    let mut listeners: Vec<MergedListener> = Vec::new();

    for listener in &snapshot.tcp_listeners {
        if scope_of_address(&listener.address) == Scope::Loopback {
            loopback_ports.insert(listener.port);
        } else {
            merge_listener(
                &mut listeners,
                Transport::Tcp,
                listener.port,
                &listener.address,
                listener.pid,
            );
        }
    }
    for endpoint in &snapshot.udp_endpoints {
        if !WATCHED_UDP_PORTS.contains(&endpoint.port) {
            continue;
        }
        // Loopback-only UDP sockets cannot be reached from the network and are not listed.
        if scope_of_address(&endpoint.address) == Scope::Loopback {
            continue;
        }
        merge_listener(
            &mut listeners,
            Transport::Udp,
            endpoint.port,
            &endpoint.address,
            endpoint.pid,
        );
    }

    listeners.sort_by_key(|listener| {
        (
            listener.transport,
            listener.port,
            scope_order(listener.scope),
        )
    });

    if !loopback_ports.is_empty() {
        let count = loopback_ports.len();
        let ports: Vec<String> = loopback_ports.iter().map(u16::to_string).collect();
        let noun = if count == 1 { "listener" } else { "listeners" };
        let port_word = if count == 1 { "port" } else { "ports" };
        outcome.findings.push(finding(
            "net.listeners.loopback",
            Viewer::LocalNetwork,
            Risk::Info,
            TITLE_LOOPBACK,
            format!(
                "{count} loopback-only TCP {noun} on {port_word} {}",
                ports.join(", ")
            ),
            "These services accept connections from this computer only. Other devices on your network cannot reach them.",
            None,
        ));
    }

    for listener in &listeners {
        outcome
            .findings
            .push(listener_finding(snapshot, listener, firewall_on));
    }

    if listeners.is_empty() && loopback_ports.is_empty() {
        outcome.findings.push(finding(
            "net.listeners.none",
            Viewer::LocalNetwork,
            Risk::Info,
            TITLE_LISTENERS_NONE,
            "No listening services were found.".to_string(),
            "No TCP listeners on network addresses and no watched UDP listeners were reported on this computer.",
            None,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::windows::parse_windows_snapshot;
    use crate::report::Finding;

    const FIXTURE: &str = include_str!("../../tests/fixtures/windows-snapshot.json");

    fn fixture() -> WindowsSnapshot {
        parse_windows_snapshot(FIXTURE).expect("fixture parses")
    }

    fn find<'a>(outcome: &'a NetworkOutcome, id: &str) -> &'a Finding {
        outcome
            .findings
            .iter()
            .find(|finding| finding.id == id)
            .unwrap_or_else(|| panic!("missing finding {id}"))
    }

    fn has(outcome: &NetworkOutcome, id: &str) -> bool {
        outcome.findings.iter().any(|finding| finding.id == id)
    }

    #[test]
    fn network_fixture_produces_all_expected_findings() {
        let outcome = evaluate_network_checks(&fixture());
        let mut ids: Vec<&str> = outcome.findings.iter().map(|f| f.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            vec![
                "net.dns",
                "net.firewall",
                "net.hostname",
                "net.interfaces",
                "net.listeners.loopback",
                "net.listeners.tcp.135.all-interfaces",
                "net.listeners.tcp.445.all-interfaces",
                "net.listeners.tcp.5357.one-interface",
                "net.listeners.tcp.6881.all-interfaces",
                "net.listeners.tcp.7680.one-interface",
                "net.listeners.udp.137.all-interfaces",
                "net.listeners.udp.5353.all-interfaces",
                "net.p2p-clients.qbittorrent",
            ]
        );
        assert!(outcome.not_checked.is_empty());

        for finding in &outcome.findings {
            assert!(!finding.title.trim().is_empty(), "{}", finding.id);
            assert!(!finding.observed.trim().is_empty(), "{}", finding.id);
            assert!(!finding.meaning.trim().is_empty(), "{}", finding.id);
            if let Some(fix) = &finding.fix {
                assert!(!fix.trim().is_empty(), "{}", finding.id);
            }
        }
    }

    #[test]
    fn network_fixture_viewers_and_risks() {
        let outcome = evaluate_network_checks(&fixture());
        let expected = [
            ("net.hostname", Viewer::LocalNetwork, Risk::Low),
            ("net.interfaces", Viewer::LocalNetwork, Risk::Info),
            ("net.dns", Viewer::DeviceOnly, Risk::Low),
            ("net.firewall", Viewer::DeviceOnly, Risk::Info),
            ("net.listeners.loopback", Viewer::LocalNetwork, Risk::Info),
            (
                "net.listeners.tcp.135.all-interfaces",
                Viewer::LocalNetwork,
                Risk::Medium,
            ),
            (
                "net.listeners.tcp.445.all-interfaces",
                Viewer::LocalNetwork,
                Risk::Medium,
            ),
            (
                "net.listeners.tcp.5357.one-interface",
                Viewer::LocalNetwork,
                Risk::Medium,
            ),
            (
                "net.listeners.tcp.6881.all-interfaces",
                Viewer::LocalNetwork,
                Risk::Medium,
            ),
            (
                "net.listeners.tcp.7680.one-interface",
                Viewer::LocalNetwork,
                Risk::Medium,
            ),
            (
                "net.listeners.udp.137.all-interfaces",
                Viewer::LocalNetwork,
                Risk::Medium,
            ),
            (
                "net.listeners.udp.5353.all-interfaces",
                Viewer::LocalNetwork,
                Risk::Medium,
            ),
            (
                "net.p2p-clients.qbittorrent",
                Viewer::InternetPeer,
                Risk::Medium,
            ),
        ];
        for (id, viewer, risk) in expected {
            let finding = find(&outcome, id);
            assert_eq!(finding.viewer, viewer, "{id}");
            assert_eq!(finding.risk, risk, "{id}");
        }
    }

    #[test]
    fn network_hostname_reports_workgroup_and_domain() {
        let outcome = evaluate_network_checks(&fixture());
        let finding = find(&outcome, "net.hostname");
        assert_eq!(finding.title, "Device name");
        assert_eq!(finding.observed, "DESKTOP-EXAMPLE (workgroup: WORKGROUP)");
        assert!(finding.fix.is_some());

        let mut snapshot = fixture();
        let computer = snapshot.computer.as_mut().expect("computer");
        computer.domain = "contoso.example".to_string();
        computer.part_of_domain = true;
        let outcome = evaluate_network_checks(&snapshot);
        assert_eq!(
            find(&outcome, "net.hostname").observed,
            "DESKTOP-EXAMPLE (domain: contoso.example)"
        );

        let mut snapshot = fixture();
        snapshot.computer.as_mut().expect("computer").domain = String::new();
        let outcome = evaluate_network_checks(&snapshot);
        assert_eq!(find(&outcome, "net.hostname").observed, "DESKTOP-EXAMPLE");
    }

    #[test]
    fn network_missing_computer_name_is_not_checked() {
        let mut snapshot = fixture();
        snapshot.computer = None;
        let outcome = evaluate_network_checks(&snapshot);
        let item = outcome
            .not_checked
            .iter()
            .find(|item| item.id == "net.hostname")
            .expect("hostname not checked");
        assert_eq!(item.viewer, Viewer::LocalNetwork);
        assert_eq!(item.title, "Device name");
        assert!(!item.reason.trim().is_empty());
        assert!(!has(&outcome, "net.hostname"));

        let mut snapshot = fixture();
        snapshot.computer.as_mut().expect("computer").name = "  ".to_string();
        let outcome = evaluate_network_checks(&snapshot);
        assert!(outcome
            .not_checked
            .iter()
            .any(|item| item.id == "net.hostname"));
    }

    #[test]
    fn network_interfaces_list_only_active_adapters_with_classes_gateway_and_vpn_note() {
        let outcome = evaluate_network_checks(&fixture());
        let finding = find(&outcome, "net.interfaces");
        assert_eq!(finding.title, "Network interfaces");
        assert_eq!(
            finding.observed,
            "Wi-Fi: 192.168.1.23 (private), fe80::1234:5678:9abc:def0 (private); gateway 192.168.1.1\n\
             Tailscale (VPN-like adapter): 100.101.102.103 (public)"
        );
        assert!(!finding.observed.contains("Ethernet"));
        assert!(!finding.observed.contains("169.254.10.20"));
        assert_eq!(finding.fix, None);
    }

    #[test]
    fn network_vpn_like_matches_alias_or_description_keywords() {
        let cases = [
            ("Tailscale", "Tailscale Tunnel", true),
            ("wg0", "WireGuard Tunnel", true),
            ("Ethernet 2", "TAP-Windows Adapter V9", true),
            ("Ethernet 3", "Proton VPN TUN", true),
            ("Local Area Connection", "Wintun Userspace Tunnel", true),
            ("Ethernet 4", "ZeroTier One Virtual Port", true),
            ("Windscribe IKEv2", "Remote access connection", true),
            ("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", false),
            ("Ethernet", "Realtek PCIe GbE Family Controller", false),
        ];
        for (name, description, expected) in cases {
            let adapter = AdapterInfo {
                name: name.to_string(),
                description: description.to_string(),
                status: "Up".to_string(),
                if_index: 1,
                is_vpn: false,
            };
            assert_eq!(is_vpn_like(&adapter), expected, "{name} / {description}");
        }
    }

    #[test]
    fn network_vpn_like_accepts_collector_flag_for_remote_access_connections() {
        let mut adapter = AdapterInfo {
            name: "Acme IKEv2".to_string(),
            description: "Remote access connection".to_string(),
            status: "Up".to_string(),
            if_index: 49,
            is_vpn: true,
        };
        assert!(is_vpn_like(&adapter));
        adapter.is_vpn = false;
        assert!(!is_vpn_like(&adapter));
    }

    #[test]
    fn network_no_active_adapters_is_reported_as_a_finding() {
        let mut snapshot = fixture();
        for adapter in &mut snapshot.adapters {
            adapter.status = "Disconnected".to_string();
        }
        let outcome = evaluate_network_checks(&snapshot);
        let interfaces = find(&outcome, "net.interfaces");
        assert_eq!(
            interfaces.observed,
            "No active network interfaces were found."
        );
        let dns = find(&outcome, "net.dns");
        assert_eq!(
            dns.observed,
            "No DNS servers are configured on active interfaces."
        );
    }

    #[test]
    fn network_missing_adapters_marks_interfaces_and_dns_not_checked() {
        let mut snapshot = fixture();
        snapshot.adapters.clear();
        let outcome = evaluate_network_checks(&snapshot);
        for id in ["net.interfaces", "net.dns"] {
            let item = outcome
                .not_checked
                .iter()
                .find(|item| item.id == id)
                .unwrap_or_else(|| panic!("{id} not checked"));
            assert!(item.reason.contains("network adapters"));
            assert!(!has(&outcome, id));
        }
    }

    #[test]
    fn network_dns_lists_servers_per_active_interface_with_private_public_classes() {
        let outcome = evaluate_network_checks(&fixture());
        let finding = find(&outcome, "net.dns");
        assert_eq!(finding.viewer, Viewer::DeviceOnly);
        assert_eq!(finding.title, "DNS servers");
        assert_eq!(
            finding.observed,
            "Wi-Fi: 192.168.1.1 (private), 2606:4700:4700::1111 (public)"
        );

        let mut snapshot = fixture();
        for adapter in &mut snapshot.adapters {
            adapter.status = "Disconnected".to_string();
        }
        let outcome = evaluate_network_checks(&snapshot);
        assert_eq!(
            find(&outcome, "net.dns").observed,
            "No DNS servers are configured on active interfaces."
        );
    }

    #[test]
    fn network_firewall_state_branches() {
        let snapshot = fixture();
        assert_eq!(firewall_state(&snapshot), Some(true));

        let mut disabled_active = fixture();
        for profile in &mut disabled_active.firewall_profiles {
            if profile.name == "Private" {
                profile.enabled = Some(false);
            }
        }
        assert_eq!(firewall_state(&disabled_active), Some(false));

        let mut disabled_inactive = fixture();
        // Domain is not active in the fixture (active are Private and Public).
        for profile in &mut disabled_inactive.firewall_profiles {
            if profile.name == "Domain" {
                profile.enabled = Some(false);
            }
        }
        assert_eq!(firewall_state(&disabled_inactive), Some(true));

        let mut missing_active = fixture();
        missing_active
            .firewall_profiles
            .retain(|profile| profile.name != "Public");
        assert_eq!(firewall_state(&missing_active), None);

        let mut unreadable_active = fixture();
        for profile in &mut unreadable_active.firewall_profiles {
            if profile.name == "Public" {
                profile.enabled = None;
            }
        }
        assert_eq!(firewall_state(&unreadable_active), None);

        let mut no_profiles = fixture();
        no_profiles.connection_profiles.clear();
        assert_eq!(firewall_state(&no_profiles), None);

        let mut no_firewall = fixture();
        no_firewall.firewall_profiles.clear();
        assert_eq!(firewall_state(&no_firewall), None);

        // Unknown active category: unknown unless another active profile is known off.
        let mut unknown_category = fixture();
        unknown_category
            .connection_profiles
            .push(super::super::windows::ConnectionProfileInfo {
                interface_alias: "Ethernet".to_string(),
                interface_index: 7,
                name: "Odd".to_string(),
                network_category: "SomethingNew".to_string(),
            });
        assert_eq!(firewall_state(&unknown_category), None);

        for profile in &mut unknown_category.firewall_profiles {
            if profile.name == "Private" {
                profile.enabled = Some(false);
            }
        }
        assert_eq!(firewall_state(&unknown_category), Some(false));
    }

    #[test]
    fn network_firewall_maps_domain_authenticated_to_domain() {
        let mut snapshot = fixture();
        snapshot.connection_profiles = vec![super::super::windows::ConnectionProfileInfo {
            interface_alias: "Ethernet".to_string(),
            interface_index: 7,
            name: "Corp".to_string(),
            network_category: "DomainAuthenticated".to_string(),
        }];
        assert_eq!(firewall_state(&snapshot), Some(true));

        for profile in &mut snapshot.firewall_profiles {
            if profile.name == "Domain" {
                profile.enabled = Some(false);
            }
        }
        assert_eq!(firewall_state(&snapshot), Some(false));
        let outcome = evaluate_network_checks(&snapshot);
        let firewall = find(&outcome, "net.firewall");
        assert_eq!(
            firewall.observed,
            "Domain: off, default inbound action: Block"
        );
        assert!(firewall.meaning.contains("are off"));
        assert!(firewall.fix.is_some());
        assert_eq!(firewall.risk, Risk::Info);
    }

    #[test]
    fn network_firewall_readable_reports_active_profiles() {
        let outcome = evaluate_network_checks(&fixture());
        let firewall = find(&outcome, "net.firewall");
        assert_eq!(firewall.viewer, Viewer::DeviceOnly);
        assert_eq!(firewall.title, "Firewall");
        assert_eq!(
            firewall.observed,
            "Private: on, default inbound action: Block\nPublic: on, default inbound action: Block"
        );
        assert!(firewall.observed.contains("default inbound action"));
        assert!(firewall.meaning.contains("is on"));
        assert_eq!(firewall.fix, None);
    }

    #[test]
    fn network_firewall_unreadable_shows_not_readable_without_admin() {
        let mut snapshot = fixture();
        snapshot.firewall_profiles.clear();
        let outcome = evaluate_network_checks(&snapshot);
        let firewall = find(&outcome, "net.firewall");
        assert!(firewall.observed.contains("not readable without admin"));
        assert_eq!(firewall.risk, Risk::Info);
        assert!(firewall.fix.is_some());
        assert!(outcome
            .findings
            .iter()
            .all(|finding| finding.risk != Risk::High));
    }

    #[test]
    fn network_firewall_without_connection_profiles_lists_all_profiles() {
        let mut snapshot = fixture();
        snapshot.connection_profiles.clear();
        let outcome = evaluate_network_checks(&snapshot);
        let firewall = find(&outcome, "net.firewall");
        assert_eq!(
            firewall.observed,
            "Domain: on, default inbound action: Block\nPrivate: on, default inbound action: Block\nPublic: on, default inbound action: Block"
        );
        // Without active profile data the firewall is not confirmed on.
        assert!(firewall.fix.is_some());
        assert!(firewall.meaning.contains("Unknown firewall state"));
    }

    #[test]
    fn network_firewall_allow_action_is_shown() {
        let mut snapshot = fixture();
        for profile in &mut snapshot.firewall_profiles {
            profile.default_inbound_action = DefaultInboundAction::Allow;
        }
        let outcome = evaluate_network_checks(&snapshot);
        let firewall = find(&outcome, "net.firewall");
        assert!(firewall.observed.contains("default inbound action: Allow"));
    }

    #[test]
    fn network_listeners_high_when_all_interfaces_and_an_active_firewall_profile_is_off() {
        let mut snapshot = fixture();
        for profile in &mut snapshot.firewall_profiles {
            profile.enabled = Some(false);
        }
        let outcome = evaluate_network_checks(&snapshot);

        for id in [
            "net.listeners.tcp.135.all-interfaces",
            "net.listeners.tcp.445.all-interfaces",
            "net.listeners.tcp.6881.all-interfaces",
            "net.listeners.udp.137.all-interfaces",
            "net.listeners.udp.5353.all-interfaces",
            "net.p2p-clients.qbittorrent",
        ] {
            assert_eq!(find(&outcome, id).risk, Risk::High, "{id}");
        }
        for id in [
            "net.listeners.tcp.5357.one-interface",
            "net.listeners.tcp.7680.one-interface",
        ] {
            assert_eq!(find(&outcome, id).risk, Risk::Medium, "{id}");
        }
        assert_eq!(find(&outcome, "net.listeners.loopback").risk, Risk::Info);
        assert!(find(&outcome, "net.listeners.tcp.445.all-interfaces")
            .meaning
            .contains("firewall profile is off"));
    }

    #[test]
    fn network_unknown_firewall_never_lowers_listener_risk() {
        let mut snapshot = fixture();
        snapshot.firewall_profiles.clear();
        let outcome = evaluate_network_checks(&snapshot);
        assert!(outcome
            .findings
            .iter()
            .all(|finding| finding.risk != Risk::High));
        for id in [
            "net.listeners.tcp.135.all-interfaces",
            "net.listeners.tcp.445.all-interfaces",
            "net.listeners.tcp.5357.one-interface",
            "net.listeners.udp.5353.all-interfaces",
            "net.p2p-clients.qbittorrent",
        ] {
            assert_eq!(find(&outcome, id).risk, Risk::Medium, "{id}");
        }
        assert!(find(&outcome, "net.listeners.tcp.445.all-interfaces")
            .meaning
            .contains("firewall state is unknown"));
    }

    #[test]
    fn network_listener_findings_show_port_scope_label_addresses_and_process() {
        let outcome = evaluate_network_checks(&fixture());

        let smb = find(&outcome, "net.listeners.tcp.445.all-interfaces");
        assert_eq!(smb.title, "SMB file sharing listens on all interfaces");
        assert_eq!(
            smb.observed,
            "Protocol: TCP\nPort: 445 (SMB file sharing)\nAddress scope: all interfaces\nAddresses: 0.0.0.0\nProcess: System"
        );
        assert!(smb.meaning.contains("local network"));
        assert!(smb.fix.is_some());

        let wsd = find(&outcome, "net.listeners.tcp.5357.one-interface");
        assert_eq!(
            wsd.title,
            "Web Services for Devices listens on one interface"
        );
        assert!(wsd.observed.contains("Address scope: one interface"));
        assert!(wsd.observed.contains("Addresses: 192.168.1.23"));

        let custom = find(&outcome, "net.listeners.tcp.6881.all-interfaces");
        assert_eq!(custom.title, "TCP port 6881 listens on all interfaces");
        assert!(custom.observed.contains("Port: 6881\n"));
        assert!(custom.observed.contains("Process: qbittorrent"));

        let mdns = find(&outcome, "net.listeners.udp.5353.all-interfaces");
        assert_eq!(
            mdns.title,
            "mDNS (device discovery) listens on all interfaces"
        );
        assert!(mdns.observed.contains("Protocol: UDP"));
        assert!(mdns
            .observed
            .contains("Port: 5353 (mDNS (device discovery))"));
        assert!(mdns.observed.contains("Process: svchost"));
    }

    #[test]
    fn network_loopback_tcp_listeners_collapse_into_one_summary() {
        let outcome = evaluate_network_checks(&fixture());
        let loopback = find(&outcome, "net.listeners.loopback");
        assert_eq!(loopback.risk, Risk::Info);
        assert_eq!(loopback.title, "Loopback-only services");
        assert_eq!(
            loopback.observed,
            "3 loopback-only TCP listeners on ports 5000, 8765, 8766"
        );
        assert_eq!(loopback.fix, None);
        assert!(outcome
            .findings
            .iter()
            .filter(|finding| finding.id.starts_with("net.listeners."))
            .all(|finding| {
                !finding.observed.contains("127.0.0.1") && !finding.observed.contains("::1")
            }));
    }

    #[test]
    fn network_loopback_summary_uses_singular_for_one_port() {
        let mut snapshot = fixture();
        snapshot
            .tcp_listeners
            .retain(|listener| listener.port == 8766);
        let outcome = evaluate_network_checks(&snapshot);
        let loopback = find(&outcome, "net.listeners.loopback");
        assert_eq!(
            loopback.observed,
            "1 loopback-only TCP listener on port 8766"
        );
    }

    #[test]
    fn network_all_interfaces_listener_wins_for_the_same_port() {
        let mut snapshot = fixture();
        snapshot
            .tcp_listeners
            .push(super::super::windows::EndpointInfo {
                address: "192.168.1.23".to_string(),
                port: 445,
                pid: 4,
            });
        snapshot
            .tcp_listeners
            .push(super::super::windows::EndpointInfo {
                address: "192.168.1.23".to_string(),
                port: 5357,
                pid: 900,
            });
        let outcome = evaluate_network_checks(&snapshot);

        let tcp445: Vec<&Finding> = outcome
            .findings
            .iter()
            .filter(|finding| finding.id.starts_with("net.listeners.tcp.445."))
            .collect();
        assert_eq!(tcp445.len(), 1);
        assert_eq!(tcp445[0].id, "net.listeners.tcp.445.all-interfaces");
        assert!(tcp445[0].observed.contains("Addresses: 0.0.0.0"));
        assert!(!has(&outcome, "net.listeners.tcp.445.one-interface"));

        // Same scope merges addresses and processes.
        let tcp5357 = find(&outcome, "net.listeners.tcp.5357.one-interface");
        assert_eq!(
            tcp5357.observed,
            "Protocol: TCP\nPort: 5357 (Web Services for Devices)\nAddress scope: one interface\nAddresses: 192.168.1.23\nProcess: System, svchost"
        );
    }

    #[test]
    fn network_udp_listeners_include_only_watched_ports() {
        let mut snapshot = fixture();
        snapshot
            .udp_endpoints
            .push(super::super::windows::EndpointInfo {
                address: "0.0.0.0".to_string(),
                port: 9999,
                pid: 900,
            });
        snapshot
            .udp_endpoints
            .push(super::super::windows::EndpointInfo {
                address: "0.0.0.0".to_string(),
                port: 1900,
                pid: 900,
            });
        snapshot
            .udp_endpoints
            .push(super::super::windows::EndpointInfo {
                address: "0.0.0.0".to_string(),
                port: 5355,
                pid: 900,
            });
        snapshot
            .udp_endpoints
            .push(super::super::windows::EndpointInfo {
                address: "::".to_string(),
                port: 137,
                pid: 4,
            });
        let outcome = evaluate_network_checks(&snapshot);
        assert!(has(&outcome, "net.listeners.udp.1900.all-interfaces"));
        assert!(has(&outcome, "net.listeners.udp.5355.all-interfaces"));
        assert!(!has(&outcome, "net.listeners.udp.9999.all-interfaces"));
        let netbios = find(&outcome, "net.listeners.udp.137.all-interfaces");
        assert!(netbios.observed.contains("Addresses: 0.0.0.0, ::"));
        assert!(netbios.observed.contains("Process: System"));
        assert!(outcome
            .findings
            .iter()
            .all(|finding| finding.id != "net.listeners.udp.1900.one-interface"));
    }

    #[test]
    fn network_loopback_udp_endpoints_are_not_listed() {
        let mut snapshot = fixture();
        for endpoint in &mut snapshot.udp_endpoints {
            endpoint.address = "127.0.0.1".to_string();
        }
        let outcome = evaluate_network_checks(&snapshot);
        assert!(outcome
            .findings
            .iter()
            .all(|finding| !finding.id.starts_with("net.listeners.udp.")));
    }

    #[test]
    fn network_listener_scopes_cover_ipv4_ipv6_and_zone_ids() {
        assert_eq!(scope_of_address("0.0.0.0"), Scope::AllInterfaces);
        assert_eq!(scope_of_address("::"), Scope::AllInterfaces);
        assert_eq!(scope_of_address("127.0.0.1"), Scope::Loopback);
        assert_eq!(scope_of_address("127.8.9.10"), Scope::Loopback);
        assert_eq!(scope_of_address("::1"), Scope::Loopback);
        assert_eq!(scope_of_address("192.168.1.23"), Scope::OneInterface);
        assert_eq!(scope_of_address("fe80::1%12"), Scope::OneInterface);
        assert_eq!(scope_of_address("[::1]"), Scope::Loopback);
        assert_eq!(scope_of_address("[fe80::1%12]"), Scope::OneInterface);
        assert_eq!(scope_of_address("not-an-address"), Scope::OneInterface);

        assert_eq!(
            parse_ip_literal("fe80::1234:5678:9abc:def0%46"),
            Some("fe80::1234:5678:9abc:def0".parse().expect("valid IP"))
        );
        assert_eq!(
            parse_ip_literal(" 192.168.1.23 "),
            Some("192.168.1.23".parse().expect("valid IP"))
        );
        assert_eq!(parse_ip_literal(""), None);
    }

    #[test]
    fn network_listener_scopes_integration() {
        let mut snapshot = fixture();
        snapshot.tcp_listeners = vec![
            super::super::windows::EndpointInfo {
                address: "::".to_string(),
                port: 3389,
                pid: 900,
            },
            super::super::windows::EndpointInfo {
                address: "fe80::1%12".to_string(),
                port: 5985,
                pid: 4,
            },
            super::super::windows::EndpointInfo {
                address: "127.0.0.1".to_string(),
                port: 9000,
                pid: 900,
            },
        ];
        snapshot.udp_endpoints.clear();
        let outcome = evaluate_network_checks(&snapshot);

        let rdp = find(&outcome, "net.listeners.tcp.3389.all-interfaces");
        assert_eq!(rdp.title, "Remote Desktop (RDP) listens on all interfaces");
        let winrm = find(&outcome, "net.listeners.tcp.5985.one-interface");
        assert_eq!(winrm.title, "WinRM listens on one interface");
        assert!(winrm.observed.contains("Addresses: fe80::1"));
        assert_eq!(
            find(&outcome, "net.listeners.loopback").observed,
            "1 loopback-only TCP listener on port 9000"
        );
    }

    #[test]
    fn network_listener_without_process_name_says_not_readable() {
        let mut snapshot = fixture();
        snapshot.processes.retain(|process| process.pid != 4);
        let outcome = evaluate_network_checks(&snapshot);
        let smb = find(&outcome, "net.listeners.tcp.445.all-interfaces");
        assert!(smb.observed.contains("Process: not readable"));
        assert_eq!(smb.risk, Risk::Medium);
    }

    #[test]
    fn network_no_listeners_produces_none_finding() {
        let mut snapshot = fixture();
        snapshot.tcp_listeners.clear();
        snapshot.udp_endpoints.clear();
        let outcome = evaluate_network_checks(&snapshot);
        let none = find(&outcome, "net.listeners.none");
        assert_eq!(none.viewer, Viewer::LocalNetwork);
        assert_eq!(none.risk, Risk::Info);
        assert_eq!(none.title, "Listening services");
        assert!(none.observed.contains("No listening services"));
        assert!(outcome
            .findings
            .iter()
            .all(|finding| !finding.id.starts_with("net.listeners.")
                || finding.id == "net.listeners.none"));
    }

    #[test]
    fn network_service_labels_match_the_plan() {
        let cases = [
            (21, Some("FTP")),
            (22, Some("SSH")),
            (23, Some("Telnet")),
            (135, Some("RPC")),
            (137, Some("NetBIOS name service")),
            (139, Some("NetBIOS session service")),
            (445, Some("SMB file sharing")),
            (1900, Some("SSDP/UPnP discovery")),
            (3389, Some("Remote Desktop (RDP)")),
            (5353, Some("mDNS (device discovery)")),
            (5355, Some("LLMNR (local name lookup)")),
            (5357, Some("Web Services for Devices")),
            (5985, Some("WinRM")),
            (7680, Some("Delivery Optimization")),
            (6881, None),
            (80, None),
            (443, None),
        ];
        for (port, expected) in cases {
            assert_eq!(known_service_label(port), expected, "port {port}");
        }
    }

    #[test]
    fn network_checks_not_checked_lists_all_six_checks_with_viewers() {
        let items =
            network_checks_not_checked("The Windows data collector did not return usable data.");
        let ids: Vec<&str> = items.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "net.hostname",
                "net.interfaces",
                "net.dns",
                "net.firewall",
                "net.listeners",
                "net.p2p-clients"
            ]
        );
        assert_eq!(items[0].viewer, Viewer::LocalNetwork);
        assert_eq!(items[2].viewer, Viewer::DeviceOnly);
        assert_eq!(items[4].viewer, Viewer::LocalNetwork);
        assert_eq!(items[5].viewer, Viewer::InternetPeer);
        for item in &items {
            assert!(!item.title.trim().is_empty());
            assert_eq!(
                item.reason,
                "The Windows data collector did not return usable data."
            );
        }
    }
}
