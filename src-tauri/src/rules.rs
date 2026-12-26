// Deterministic risk rules. This is the only module that assigns risk.

use crate::report::Risk;

/// Where a listening socket can be reached from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Reachable only from this computer (loopback address).
    Loopback,
    /// Bound to one specific non-loopback address.
    OneInterface,
    /// Bound to every address (0.0.0.0 or ::).
    AllInterfaces,
}

/// Risk for a listening service.
///
/// Unknown firewall state counts as "not confirmed on", so it never lowers
/// the risk below medium. One-interface listeners are never high.
pub fn listener_risk(scope: Scope, firewall_on: Option<bool>) -> Risk {
    match (scope, firewall_on) {
        (Scope::Loopback, _) => Risk::Info,
        (Scope::AllInterfaces, Some(false)) => Risk::High,
        _ => Risk::Medium,
    }
}

/// Risk for a BitTorrent client.
///
/// No client or no listening socket is info. A listening socket is medium
/// unless it listens on all interfaces while the firewall is known to be off.
pub fn p2p_risk(listening: bool, scope: Scope, firewall_on: Option<bool>) -> Risk {
    if !listening {
        return Risk::Info;
    }
    match (scope, firewall_on) {
        (Scope::AllInterfaces, Some(false)) => Risk::High,
        _ => Risk::Medium,
    }
}

/// Risk for the WebRTC address check.
///
/// A private address on the local network is medium; anything else is info.
pub fn webrtc_risk(has_private_address: bool) -> Risk {
    if has_private_address {
        Risk::Medium
    } else {
        Risk::Info
    }
}

/// The kinds of confirmed VPN or proxy leak signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VpnLeakKind {
    /// WebRTC shows a different public IP than the normal public IP.
    PublicIpMismatch,
    /// The browser time zone does not match the public IP location.
    TimeZoneMismatch,
}

/// Risk for confirmed VPN leak signals.
///
/// A different public IP through WebRTC is high: it can reveal the real
/// address. A time zone mismatch is medium: it hints at a VPN or proxy and can
/// point at the real region.
pub fn vpn_leak_risk(kind: VpnLeakKind) -> Risk {
    match kind {
        VpnLeakKind::PublicIpMismatch => Risk::High,
        VpnLeakKind::TimeZoneMismatch => Risk::Medium,
    }
}

/// Risk for the public IP reputation check.
///
/// VPN, proxy, or Tor flags are low: they do not leak data, but they tell
/// websites that the visitor hides the address. Everything else is info.
pub fn ip_reputation_risk(anonymizer_flag: bool) -> Risk {
    if anonymizer_flag {
        Risk::Low
    } else {
        Risk::Info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_listeners_are_always_info() {
        for firewall in [Some(true), Some(false), None] {
            assert_eq!(listener_risk(Scope::Loopback, firewall), Risk::Info);
        }
    }

    #[test]
    fn all_interface_listener_is_high_only_when_firewall_is_known_off() {
        assert_eq!(listener_risk(Scope::AllInterfaces, Some(false)), Risk::High);
    }

    #[test]
    fn all_interface_listener_is_medium_when_firewall_is_on_or_unknown() {
        assert_eq!(
            listener_risk(Scope::AllInterfaces, Some(true)),
            Risk::Medium
        );
        assert_eq!(listener_risk(Scope::AllInterfaces, None), Risk::Medium);
    }

    #[test]
    fn one_interface_listener_is_medium_and_never_high() {
        assert_eq!(listener_risk(Scope::OneInterface, Some(true)), Risk::Medium);
        assert_eq!(listener_risk(Scope::OneInterface, None), Risk::Medium);
        assert_eq!(
            listener_risk(Scope::OneInterface, Some(false)),
            Risk::Medium
        );
    }

    #[test]
    fn unknown_firewall_never_lowers_listener_risk() {
        for scope in [Scope::OneInterface, Scope::AllInterfaces] {
            assert_eq!(
                listener_risk(scope, None),
                listener_risk(scope, Some(true)),
                "unknown firewall must match firewall on for {scope:?}"
            );
        }
    }

    #[test]
    fn p2p_without_listener_is_info() {
        for scope in [Scope::Loopback, Scope::OneInterface, Scope::AllInterfaces] {
            for firewall in [Some(true), Some(false), None] {
                assert_eq!(p2p_risk(false, scope, firewall), Risk::Info);
            }
        }
    }

    #[test]
    fn p2p_listening_with_firewall_on_or_unknown_is_medium() {
        for scope in [Scope::Loopback, Scope::OneInterface, Scope::AllInterfaces] {
            assert_eq!(p2p_risk(true, scope, Some(true)), Risk::Medium);
            assert_eq!(p2p_risk(true, scope, None), Risk::Medium);
        }
    }

    #[test]
    fn p2p_listening_on_all_interfaces_with_firewall_off_is_high() {
        assert_eq!(
            p2p_risk(true, Scope::AllInterfaces, Some(false)),
            Risk::High
        );
    }

    #[test]
    fn p2p_listening_on_one_interface_with_firewall_off_is_medium() {
        assert_eq!(
            p2p_risk(true, Scope::OneInterface, Some(false)),
            Risk::Medium
        );
    }

    #[test]
    fn webrtc_private_address_is_medium() {
        assert_eq!(webrtc_risk(true), Risk::Medium);
    }

    #[test]
    fn webrtc_without_private_address_is_info() {
        assert_eq!(webrtc_risk(false), Risk::Info);
    }

    #[test]
    fn public_ip_mismatch_is_high_and_time_zone_mismatch_is_medium() {
        assert_eq!(vpn_leak_risk(VpnLeakKind::PublicIpMismatch), Risk::High);
        assert_eq!(vpn_leak_risk(VpnLeakKind::TimeZoneMismatch), Risk::Medium);
    }

    #[test]
    fn anonymizer_ip_flags_are_low_and_clean_ips_are_info() {
        assert_eq!(ip_reputation_risk(true), Risk::Low);
        assert_eq!(ip_reputation_risk(false), Risk::Info);
    }
}
