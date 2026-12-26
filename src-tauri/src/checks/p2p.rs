//! BitTorrent client detection and peer exposure findings.
//! Detection uses process names only. The app never contacts trackers, DHT, or peers.

use super::network::{scope_of_address, NetworkOutcome};
use super::windows::WindowsSnapshot;
use crate::report::{Finding, NotCheckedItem, Risk, Viewer};
use crate::rules::{self, Scope};
use std::collections::{BTreeMap, BTreeSet};

pub const P2P_CLIENTS_ID: &str = "net.p2p-clients";
pub const P2P_CLIENTS_TITLE: &str = "BitTorrent clients";
pub const P2P_NONE_ID: &str = "net.p2p-clients.none";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pClient {
    pub display_name: &'static str,
    pub slug: &'static str,
}

/// Maps a process name (`.exe` optional, case-insensitive) to a known BitTorrent client.
pub fn match_p2p_client(process_name: &str) -> Option<P2pClient> {
    let lower = process_name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    let (display_name, slug) = match stem {
        "qbittorrent" => ("qBittorrent", "qbittorrent"),
        "utorrent" => ("uTorrent", "utorrent"),
        "bittorrent" => ("BitTorrent", "bittorrent"),
        "transmission" | "transmission-qt" => ("Transmission", "transmission"),
        "deluge" => ("Deluge", "deluge"),
        "vuze" | "azureus" => ("Vuze", "vuze"),
        _ => return None,
    };
    Some(P2pClient { display_name, slug })
}

/// Adds P2P findings (or a not-checked item when no process list was collected).
pub fn evaluate_p2p(
    snapshot: &WindowsSnapshot,
    firewall_on: Option<bool>,
    out: &mut NetworkOutcome,
) {
    if snapshot.processes.is_empty() {
        out.not_checked.push(NotCheckedItem {
            id: P2P_CLIENTS_ID.to_string(),
            viewer: Viewer::InternetPeer,
            title: P2P_CLIENTS_TITLE.to_string(),
            reason: "The Windows data collector did not report running processes.".to_string(),
        });
        return;
    }

    let mut clients: Vec<(P2pClient, BTreeSet<u32>)> = Vec::new();
    for process in &snapshot.processes {
        let Some(client) = match_p2p_client(&process.name) else {
            continue;
        };
        match clients
            .iter_mut()
            .find(|(known, _)| known.slug == client.slug)
        {
            Some((_, pids)) => {
                pids.insert(process.pid);
            }
            None => {
                let mut pids = BTreeSet::new();
                pids.insert(process.pid);
                clients.push((client, pids));
            }
        }
    }

    if clients.is_empty() {
        out.findings.push(none_finding());
        return;
    }

    clients.sort_by_key(|(client, _)| client.slug);
    for (client, pids) in clients {
        let ports = client_listeners(snapshot, &pids);
        out.findings
            .push(client_finding(client, &ports, firewall_on));
    }
}

fn none_finding() -> Finding {
    Finding {
        id: P2P_NONE_ID.to_string(),
        viewer: Viewer::InternetPeer,
        risk: Risk::Info,
        title: P2P_CLIENTS_TITLE.to_string(),
        observed: "No known BitTorrent client is running.".to_string(),
        meaning: "If a BitTorrent client accepts direct connections, a peer sees your public IP address, listening port, and client name and version. No known client is running now.".to_string(),
        fix: None,
    }
}

// Listening ports owned by the client PIDs, merged per port. All interfaces wins.
fn client_listeners(snapshot: &WindowsSnapshot, pids: &BTreeSet<u32>) -> Vec<(u16, Scope)> {
    let mut ports: BTreeMap<u16, Scope> = BTreeMap::new();
    let mut add = |port: u16, address: &str| {
        let scope = scope_of_address(address);
        ports
            .entry(port)
            .and_modify(|existing| {
                if scope == Scope::AllInterfaces {
                    *existing = Scope::AllInterfaces;
                }
            })
            .or_insert(scope);
    };
    for listener in &snapshot.tcp_listeners {
        if pids.contains(&listener.pid) {
            add(listener.port, &listener.address);
        }
    }
    for endpoint in &snapshot.udp_endpoints {
        if pids.contains(&endpoint.pid) {
            add(endpoint.port, &endpoint.address);
        }
    }
    ports.into_iter().collect()
}

fn scope_phrase(scope: Scope) -> &'static str {
    match scope {
        Scope::AllInterfaces => "all interfaces",
        Scope::OneInterface => "one interface",
        Scope::Loopback => "loopback",
    }
}

fn firewall_clause(risk: Risk, firewall_on: Option<bool>) -> &'static str {
    match (risk, firewall_on) {
        (Risk::High, _) => " A firewall profile is off, so connections are not blocked.",
        (_, Some(true)) => " The firewall is on, so it may block incoming connections.",
        (_, None) => " The firewall state is unknown, so treat the port as reachable.",
        _ => "",
    }
}

fn client_finding(client: P2pClient, ports: &[(u16, Scope)], firewall_on: Option<bool>) -> Finding {
    let exposed: Vec<(u16, Scope)> = ports
        .iter()
        .copied()
        .filter(|(_, scope)| *scope != Scope::Loopback)
        .collect();
    let loopback_only: Vec<(u16, Scope)> = ports
        .iter()
        .copied()
        .filter(|(_, scope)| *scope == Scope::Loopback)
        .collect();

    if exposed.is_empty() {
        let observed = if loopback_only.is_empty() {
            format!(
                "{} is running but is not listening for peer connections.",
                client.display_name
            )
        } else {
            let port_text: Vec<String> = loopback_only
                .iter()
                .map(|(port, scope)| format!("TCP {port} ({})", scope_phrase(*scope)))
                .collect();
            format!(
                "{} is running and listens only on loopback ({}).",
                client.display_name,
                port_text.join(", ")
            )
        };
        return Finding {
            id: format!("net.p2p-clients.{}", client.slug),
            viewer: Viewer::InternetPeer,
            risk: Risk::Info,
            title: format!("{} is running", client.display_name),
            observed,
            meaning: "If a client accepts direct connections, a peer sees your public IP address, listening port, and client name and version. This client is not reachable from other devices now.".to_string(),
            fix: None,
        };
    }

    let overall_scope = if exposed
        .iter()
        .any(|(_, scope)| *scope == Scope::AllInterfaces)
    {
        Scope::AllInterfaces
    } else {
        Scope::OneInterface
    };
    let risk = rules::p2p_risk(true, overall_scope, firewall_on);
    let port_text: Vec<String> = exposed
        .iter()
        .map(|(port, scope)| format!("TCP {port} ({})", scope_phrase(*scope)))
        .collect();

    Finding {
        id: format!("net.p2p-clients.{}", client.slug),
        viewer: Viewer::InternetPeer,
        risk,
        title: format!("{} is listening for peer connections", client.display_name),
        observed: format!(
            "Client: {}\nListening on: {}",
            client.display_name,
            port_text.join(", ")
        ),
        meaning: format!(
            "If a peer connects directly, it sees your public IP address, your listening port, and the client name and version.{}",
            firewall_clause(risk, firewall_on)
        ),
        fix: Some(format!(
            "Turn off incoming connections in {} or turn on the Windows firewall for every profile.",
            client.display_name
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::network::evaluate_network_checks;
    use crate::checks::windows::{parse_windows_snapshot, EndpointInfo, ProcessInfo};
    use crate::report::Finding;

    const FIXTURE: &str = include_str!("../../tests/fixtures/windows-snapshot.json");

    fn fixture() -> WindowsSnapshot {
        parse_windows_snapshot(FIXTURE).expect("fixture parses")
    }

    fn findings_for(snapshot: &WindowsSnapshot) -> Vec<Finding> {
        evaluate_network_checks(snapshot).findings
    }

    fn p2p_finding<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
        findings
            .iter()
            .find(|finding| finding.id == id)
            .unwrap_or_else(|| panic!("missing finding {id}"))
    }

    #[test]
    fn network_p2p_matches_known_client_process_names() {
        let cases = [
            ("qbittorrent", Some(("qBittorrent", "qbittorrent"))),
            ("qBittorrent.exe", Some(("qBittorrent", "qbittorrent"))),
            ("QBITTORRENT.EXE", Some(("qBittorrent", "qbittorrent"))),
            ("utorrent", Some(("uTorrent", "utorrent"))),
            ("uTorrent.exe", Some(("uTorrent", "utorrent"))),
            ("bittorrent", Some(("BitTorrent", "bittorrent"))),
            ("transmission", Some(("Transmission", "transmission"))),
            ("transmission-qt", Some(("Transmission", "transmission"))),
            (
                "Transmission-Qt.exe",
                Some(("Transmission", "transmission")),
            ),
            ("deluge", Some(("Deluge", "deluge"))),
            ("deluge.exe", Some(("Deluge", "deluge"))),
            ("vuze", Some(("Vuze", "vuze"))),
            ("azureus", Some(("Vuze", "vuze"))),
            ("  qbittorrent  ", Some(("qBittorrent", "qbittorrent"))),
        ];
        for (process_name, expected) in cases {
            let matched = match_p2p_client(process_name);
            match expected {
                Some((display_name, slug)) => {
                    let client = matched.unwrap_or_else(|| panic!("{process_name} must match"));
                    assert_eq!(client.display_name, display_name);
                    assert_eq!(client.slug, slug);
                }
                None => assert!(matched.is_none()),
            }
        }
        for process_name in [
            "qbittorrent_helper",
            "utorrent.exe.bak",
            "transmission-cli",
            "explorer",
            "chrome",
            "deluge-web",
            "",
        ] {
            assert!(match_p2p_client(process_name).is_none(), "{process_name}");
        }
    }

    #[test]
    fn network_p2p_no_client_running_is_info() {
        let mut snapshot = fixture();
        snapshot
            .processes
            .retain(|process| process.name != "qbittorrent");
        snapshot
            .tcp_listeners
            .retain(|listener| listener.port != 6881);
        let findings = findings_for(&snapshot);
        let none = p2p_finding(&findings, "net.p2p-clients.none");
        assert_eq!(none.viewer, Viewer::InternetPeer);
        assert_eq!(none.risk, Risk::Info);
        assert_eq!(none.title, "BitTorrent clients");
        assert!(none
            .observed
            .contains("No known BitTorrent client is running"));
        assert!(none.meaning.contains("public IP"));
        assert!(none.meaning.contains("client name and version"));
        assert_eq!(none.fix, None);
        assert!(findings
            .iter()
            .all(|finding| !finding.id.starts_with("net.p2p-clients.")
                || finding.id == "net.p2p-clients.none"));
    }

    #[test]
    fn network_p2p_running_client_without_listener_is_info() {
        let mut snapshot = fixture();
        snapshot
            .tcp_listeners
            .retain(|listener| listener.pid != 6000);
        let findings = findings_for(&snapshot);
        let finding = p2p_finding(&findings, "net.p2p-clients.qbittorrent");
        assert_eq!(finding.viewer, Viewer::InternetPeer);
        assert_eq!(finding.risk, Risk::Info);
        assert_eq!(finding.title, "qBittorrent is running");
        assert_eq!(
            finding.observed,
            "qBittorrent is running but is not listening for peer connections."
        );
        assert_eq!(finding.fix, None);
        assert!(findings.iter().all(|f| f.id != "net.p2p-clients.none"));
    }

    #[test]
    fn network_p2p_running_client_with_loopback_listener_only_is_info() {
        let mut snapshot = fixture();
        snapshot
            .tcp_listeners
            .retain(|listener| listener.pid != 6000);
        snapshot.tcp_listeners.push(EndpointInfo {
            address: "127.0.0.1".to_string(),
            port: 6881,
            pid: 6000,
        });
        let findings = findings_for(&snapshot);
        let finding = p2p_finding(&findings, "net.p2p-clients.qbittorrent");
        assert_eq!(finding.risk, Risk::Info);
        assert_eq!(finding.title, "qBittorrent is running");
        assert!(finding.observed.contains("listens only on loopback"));
        assert!(finding.observed.contains("TCP 6881 (loopback)"));
    }

    #[test]
    fn network_p2p_listening_with_firewall_on_is_medium() {
        let snapshot = fixture();
        let findings = findings_for(&snapshot);
        let finding = p2p_finding(&findings, "net.p2p-clients.qbittorrent");
        assert_eq!(finding.viewer, Viewer::InternetPeer);
        assert_eq!(finding.risk, Risk::Medium);
        assert_eq!(
            finding.title,
            "qBittorrent is listening for peer connections"
        );
        assert_eq!(
            finding.observed,
            "Client: qBittorrent\nListening on: TCP 6881 (all interfaces)"
        );
        assert!(finding.meaning.contains("public IP"));
        assert!(finding.meaning.contains("listening port"));
        assert!(finding.meaning.contains("client name and version"));
        assert!(finding.meaning.contains("firewall is on"));
        assert!(finding.fix.is_some());
    }

    #[test]
    fn network_p2p_listening_on_all_interfaces_with_firewall_off_is_high() {
        let mut snapshot = fixture();
        for profile in &mut snapshot.firewall_profiles {
            profile.enabled = Some(false);
        }
        let findings = findings_for(&snapshot);
        let finding = p2p_finding(&findings, "net.p2p-clients.qbittorrent");
        assert_eq!(finding.risk, Risk::High);
        assert!(finding.meaning.contains("firewall profile is off"));
    }

    #[test]
    fn network_p2p_one_interface_listener_with_firewall_off_stays_medium() {
        let mut snapshot = fixture();
        for profile in &mut snapshot.firewall_profiles {
            profile.enabled = Some(false);
        }
        for listener in &mut snapshot.tcp_listeners {
            if listener.pid == 6000 {
                listener.address = "192.168.1.23".to_string();
            }
        }
        let findings = findings_for(&snapshot);
        let finding = p2p_finding(&findings, "net.p2p-clients.qbittorrent");
        assert_eq!(finding.risk, Risk::Medium);
        assert!(finding.observed.contains("TCP 6881 (one interface)"));
    }

    #[test]
    fn network_p2p_unknown_firewall_is_medium_with_unknown_firewall_text() {
        let mut snapshot = fixture();
        snapshot.firewall_profiles.clear();
        let findings = findings_for(&snapshot);
        let finding = p2p_finding(&findings, "net.p2p-clients.qbittorrent");
        assert_eq!(finding.risk, Risk::Medium);
        assert!(finding.meaning.contains("firewall state is unknown"));
    }

    #[test]
    fn network_p2p_ports_come_only_from_client_pids() {
        let mut snapshot = fixture();
        snapshot.tcp_listeners.push(EndpointInfo {
            address: "0.0.0.0".to_string(),
            port: 6882,
            pid: 900,
        });
        snapshot.tcp_listeners.push(EndpointInfo {
            address: "0.0.0.0".to_string(),
            port: 6883,
            pid: 6000,
        });
        snapshot.processes.push(ProcessInfo {
            pid: 6100,
            name: "utorrent.exe".to_string(),
        });
        snapshot.tcp_listeners.push(EndpointInfo {
            address: "192.168.1.23".to_string(),
            port: 6884,
            pid: 6100,
        });
        let findings = findings_for(&snapshot);
        let qb = p2p_finding(&findings, "net.p2p-clients.qbittorrent");
        assert!(qb.observed.contains("TCP 6881 (all interfaces)"));
        assert!(qb.observed.contains("TCP 6883 (all interfaces)"));
        assert!(!qb.observed.contains("6882"));
        assert!(!qb.observed.contains("6884"));

        let ut = p2p_finding(&findings, "net.p2p-clients.utorrent");
        assert_eq!(ut.risk, Risk::Medium);
        assert!(ut.observed.contains("TCP 6884 (one interface)"));
        assert_eq!(ut.title, "uTorrent is listening for peer connections");
    }

    #[test]
    fn network_p2p_multiple_clients_each_get_a_finding() {
        let mut snapshot = fixture();
        snapshot.processes.push(ProcessInfo {
            pid: 7000,
            name: "Transmission".to_string(),
        });
        let findings = findings_for(&snapshot);
        let qb = p2p_finding(&findings, "net.p2p-clients.qbittorrent");
        assert_eq!(qb.risk, Risk::Medium);
        let transmission = p2p_finding(&findings, "net.p2p-clients.transmission");
        assert_eq!(transmission.risk, Risk::Info);
        assert_eq!(transmission.title, "Transmission is running");
        assert!(findings.iter().all(|f| f.id != "net.p2p-clients.none"));
    }

    #[test]
    fn network_p2p_empty_process_list_is_not_checked() {
        let mut snapshot = fixture();
        snapshot.processes.clear();
        let outcome = evaluate_network_checks(&snapshot);
        let item = outcome
            .not_checked
            .iter()
            .find(|item| item.id == "net.p2p-clients")
            .expect("p2p not checked");
        assert_eq!(item.viewer, Viewer::InternetPeer);
        assert_eq!(item.title, "BitTorrent clients");
        assert!(item.reason.contains("running processes"));
        assert!(outcome
            .findings
            .iter()
            .all(|finding| !finding.id.starts_with("net.p2p-clients")));
    }
}
