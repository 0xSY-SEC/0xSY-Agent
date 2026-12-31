//! Address classification and policy helpers for collected assets.
//!
//! Resolved addresses that are private/loopback/link-local or cloud metadata endpoints are
//! kept in the asset store (internal testing targets are legitimate) but explicitly marked
//! as internal addresses. Subsequent active probes follow the same URL policy as the web
//! tools: private/loopback targets are blocked unless the project allows private addresses
//! (`browser_block_private=false`), while metadata/link-local targets stay blocked unless
//! `browser_allow_metadata` is explicitly enabled.

use crate::browser::policy::{BrowserPolicyConfig, check_url_policy};
use serde_json::{Map, Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (octets[1] & 0xc0) == 64
}

fn is_metadata_v4(v4: Ipv4Addr) -> bool {
    v4.is_link_local() || is_cgnat_v4(v4)
}

fn is_metadata_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // AWS IPv6 IMDS fd00:ec2::/32; link-local metadata fe80::/10 is handled as local.
    segs[0] == 0xfd00 && segs[1] == 0x0ec2
}

pub(crate) fn is_metadata_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(v4) => is_metadata_v4(v4),
        IpAddr::V6(v6) => is_metadata_v6(v6),
    }
}

pub(crate) fn is_internal_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || is_cgnat_v4(v4)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || is_metadata_v6(v6)
        }
    }
}

pub(crate) fn is_internal_ip_str(raw: &str) -> bool {
    raw.trim()
        .parse::<IpAddr>()
        .ok()
        .is_some_and(is_internal_ip)
}

pub(crate) fn internal_ips(ips: &[String]) -> Vec<String> {
    ips.iter()
        .filter(|ip| is_internal_ip_str(ip))
        .cloned()
        .collect()
}

/// Mark an asset attribute map as containing an internal address.
pub(crate) fn mark_internal_attributes(attrs: &mut Map<String, Value>, ips: &[String]) -> bool {
    let internal = internal_ips(ips);
    if internal.is_empty() {
        return false;
    }
    attrs.insert("internal".to_string(), json!(true));
    attrs.insert("address_type".to_string(), json!("内网地址"));
    attrs.insert("internal_ips".to_string(), json!(internal));
    true
}

pub(crate) fn mark_internal_ip_attribute(attrs: &mut Map<String, Value>, ip: &str) -> bool {
    mark_internal_attributes(attrs, &[ip.to_string()])
}

fn synthetic_url_for_ip(ip: &str) -> String {
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("http://[{}]/", ip.trim()),
        _ => format!("http://{}/", ip.trim()),
    }
}

/// Whether the project URL policy allows actively probing `ip` (private/loopback/metadata
/// follow the same browser policy rules as direct web requests).
pub(crate) fn policy_allows_ip(policy: &BrowserPolicyConfig, ip: &str) -> bool {
    if ip.trim().is_empty() {
        return false;
    }
    check_url_policy(&synthetic_url_for_ip(ip), policy).is_ok()
}

pub(crate) fn policy_allows_all_ips(policy: &BrowserPolicyConfig, ips: &[String]) -> bool {
    !ips.is_empty() && ips.iter().all(|ip| policy_allows_ip(policy, ip))
}

/// Validate a configured DNS resolver address with the URL safety policy. Cloud metadata /
/// management addresses are always rejected (even if `allow_metadata` is set), and private
/// addresses honor `block_private` when the resolver came from explicit configuration.
pub(crate) fn validate_resolver_address(
    addr: std::net::SocketAddr,
    policy: &BrowserPolicyConfig,
    explicit: bool,
) -> Result<(), String> {
    let ip = addr.ip();
    if is_metadata_ip(ip) {
        return Err(format!(
            "DNS resolver `{addr}` is a cloud metadata / link-local management address and is blocked"
        ));
    }
    let cfg = BrowserPolicyConfig {
        block_private: explicit && policy.block_private,
        allow_metadata: false,
        ..Default::default()
    };
    let url = if addr.is_ipv6() {
        format!("http://[{ip}]:{}/", addr.port())
    } else {
        format!("http://{ip}:{}/", addr.port())
    };
    check_url_policy(&url, &cfg)
        .map_err(|err| format!("DNS resolver `{addr}` blocked by URL policy: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_and_metadata_classification() {
        for ip in ["127.0.0.1", "10.0.0.5", "172.16.1.2", "192.168.1.9", "::1", "fd00::1", "169.254.169.254", "100.100.100.200", "fd00:ec2::254"] {
            assert!(is_internal_ip_str(ip), "{ip}");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(!is_internal_ip_str(ip), "{ip}");
        }
    }

    #[test]
    fn resolver_validation_rejects_metadata_and_private_when_blocked() {
        let open = BrowserPolicyConfig {
            block_private: false,
            allow_metadata: true,
            ..Default::default()
        };
        let metadata: std::net::SocketAddr = "169.254.169.254:53".parse().unwrap();
        assert!(validate_resolver_address(metadata, &open, true).is_err());
        let cgnat: std::net::SocketAddr = "100.100.100.200:53".parse().unwrap();
        assert!(validate_resolver_address(cgnat, &open, false).is_err());
        let private: std::net::SocketAddr = "10.0.0.2:53".parse().unwrap();
        assert!(validate_resolver_address(private, &open, true).is_ok());
        let strict = BrowserPolicyConfig { block_private: true, ..Default::default() };
        assert!(validate_resolver_address(private, &strict, true).is_err());
        assert!(validate_resolver_address(private, &strict, false).is_ok());
        let public: std::net::SocketAddr = "8.8.8.8:53".parse().unwrap();
        assert!(validate_resolver_address(public, &strict, true).is_ok());
    }

    #[test]
    fn policy_allows_internal_addresses_only_when_project_allows_private() {
        let open = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let strict = BrowserPolicyConfig { block_private: true, ..Default::default() };
        assert!(policy_allows_ip(&open, "10.0.0.5"));
        assert!(!policy_allows_ip(&strict, "10.0.0.5"));
        assert!(!policy_allows_ip(&open, "169.254.169.254"));
        assert!(policy_allows_ip(&strict, "8.8.8.8"));
    }
}
