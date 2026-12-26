//! Read-only checks: web results, public IP, Windows data, and network findings.

pub mod exposure;
pub mod geo;
pub mod network;
pub mod p2p;
pub mod public_ip;
pub mod vpn;
pub mod web;
pub mod windows;

use std::net::{IpAddr, Ipv4Addr};

/// How an address seen in a WebRTC candidate or interface list is classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    /// Private, link-local, loopback, or unspecified address.
    Private,
    /// Any other valid IP address.
    Public,
    /// A masked `.local` name from mDNS candidate hiding.
    LocalName,
    /// Not an IP address and not a `.local` name.
    Unknown,
}

pub fn is_private_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    let is_private = octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168);
    let is_link_local = octets[0] == 169 && octets[1] == 254;
    let is_loopback = octets[0] == 127;
    let is_unspecified = octets == [0, 0, 0, 0];
    is_private || is_link_local || is_loopback || is_unspecified
}

pub fn is_private_ipv6(address: std::net::Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_private_ipv4(mapped);
    }
    if address.is_loopback() || address.is_unspecified() {
        return true;
    }
    let segments = address.segments();
    let is_unique_local = (segments[0] & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80; // fe80::/10
    let is_site_local = (segments[0] & 0xffc0) == 0xfec0; // fec0::/10, deprecated site-local
    is_unique_local || is_link_local || is_site_local
}

pub fn is_private_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

/// Classifies a raw address string from a WebRTC candidate.
pub fn classify_address(raw: &str) -> AddressClass {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return AddressClass::Unknown;
    }
    if trimmed.to_ascii_lowercase().ends_with(".local") {
        return AddressClass::LocalName;
    }
    let unwrapped = trimmed.trim_start_matches('[').trim_end_matches(']');
    match unwrapped.parse::<IpAddr>() {
        Ok(address) if is_private_ip(address) => AddressClass::Private,
        Ok(_) => AddressClass::Public,
        Err(_) => AddressClass::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify(raw: &str) -> AddressClass {
        classify_address(raw)
    }

    #[test]
    fn private_ipv4_ranges() {
        for address in [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.1.23",
            "169.254.10.20",
            "127.0.0.1",
            "127.1.2.3",
            "0.0.0.0",
        ] {
            assert_eq!(classify(address), AddressClass::Private, "{address}");
        }
    }

    #[test]
    fn public_ipv4_ranges() {
        for address in [
            "8.8.8.8",
            "1.1.1.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.167.255.255",
            "192.169.0.1",
            "100.64.0.1",
            "203.0.113.42",
            "169.253.0.1",
        ] {
            assert_eq!(classify(address), AddressClass::Public, "{address}");
        }
    }

    #[test]
    fn private_ipv6_ranges() {
        for address in [
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "febf::1",
            "fec0:0:0:ffff::1",
            "::1",
            "::",
            "::ffff:192.168.1.23",
            "::ffff:10.0.0.5",
            "::ffff:127.0.0.1",
            "[fd00::1]",
        ] {
            assert_eq!(classify(address), AddressClass::Private, "{address}");
        }
    }

    #[test]
    fn public_ipv6_ranges() {
        for address in [
            "2001:db8::1",
            "2606:4700:4700::1111",
            "fe7f::1",
            "fbff::1",
            "::ffff:8.8.8.8",
            "::ffff:203.0.113.42",
        ] {
            assert_eq!(classify(address), AddressClass::Public, "{address}");
        }
    }

    #[test]
    fn local_names_and_unknown_values() {
        assert_eq!(classify("7d1f3c9a2b4e.local"), AddressClass::LocalName);
        assert_eq!(classify("ABCD-1234.LOCAL"), AddressClass::LocalName);
        assert_eq!(classify("not-an-address"), AddressClass::Unknown);
        assert_eq!(classify(""), AddressClass::Unknown);
        assert_eq!(classify("192.168.1"), AddressClass::Unknown);
    }
}
