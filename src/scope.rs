//! Project scope hard gate: authoritative-domain / CIDR / port policy for active requests.
//!
//! [`ScopePolicy`] is attached to a project (`Project.scope`), optionally overridden per
//! session (`SessionMeta.scope`) and threaded through `AgentContext` / `ParentAgentState` so
//! every derived subagent inherits it. Active network tools (`browser`, `web_fetch`, `bash`
//! + its capture proxy) call [`ScopePolicy::check_url`] / [`ScopePolicy::check_bash_command`]
//! before sending traffic.
//!
//! An empty policy (`domains` and `cidrs` both empty) is *not enforced*: [`ScopePolicy::is_enforced`]
//! returns `false` and every check trivially succeeds, preserving pre-scope behavior.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::OnceLock;
use url::{Host, Url};

/// Maximum number of entries accepted in `domains` (and `exclude_domains`).
pub const MAX_SCOPE_DOMAINS: usize = 200;

/// Project / session scope policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopePolicy {
    /// Authorized domains or origins: `"example.com"`, `"*.example.com"`,
    /// `"http://127.0.0.1:8787"`, `"192.168.1.10"` (explicit IP).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Excluded domains (checked before `domains`, e.g. third-party CDNs).
    #[serde(default)]
    pub exclude_domains: Vec<String>,
    /// Authorized IPs / CIDRs: `"192.168.111.0/24"`, `"10.0.0.5"`, `"::1/128"`.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Allowed ports (empty = any port; compared after default-port normalization 80/443).
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Whether bare IPs not explicitly listed in `domains`/`cidrs` may be requested
    /// (default `false`). When `domains` contains hostnames, bare IPs stay rejected even with
    /// this flag so a domain-scoped project cannot be bypassed by IP literals.
    #[serde(default)]
    pub allow_ip_direct: bool,
}

/// Scope violation returned by [`ScopePolicy`] checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeError {
    pub host: String,
    pub reason: String,
}

impl std::fmt::Display for ScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "out of scope: host `{}` ({})", self.host, self.reason)
    }
}

impl std::error::Error for ScopeError {}

impl ScopePolicy {
    /// Whether this policy enforces anything (`domains` and `cidrs` both empty = disabled).
    pub fn is_enforced(&self) -> bool {
        !self.domains.is_empty() || !self.cidrs.is_empty()
    }

    /// Whether every field is at its default (used to interpret an empty patch object as
    /// "clear the scope").
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.exclude_domains.is_empty()
            && self.cidrs.is_empty()
            && self.ports.is_empty()
            && !self.allow_ip_direct
    }

    /// Validate the policy for persistence (entry-count caps and CIDR syntax).
    pub fn validate(&self) -> Result<(), String> {
        if self.domains.len() > MAX_SCOPE_DOMAINS {
            return Err(format!(
                "scope.domains must be at most {MAX_SCOPE_DOMAINS} entries"
            ));
        }
        if self.exclude_domains.len() > MAX_SCOPE_DOMAINS {
            return Err(format!(
                "scope.exclude_domains must be at most {MAX_SCOPE_DOMAINS} entries"
            ));
        }
        for cidr in &self.cidrs {
            if parse_cidr(cidr).is_none() {
                return Err(format!("invalid CIDR in scope.cidrs: `{cidr}`"));
            }
        }
        Ok(())
    }

    /// Check a (WHATWG-normalized) URL against this scope. Returns `Ok(())` when the policy is
    /// not enforced.
    ///
    /// Parsing goes through `url::Url` so authority-confusion tricks are resolved the same way
    /// as the rest of the request stack; raw inputs containing `\` are rejected outright
    /// because WHATWG parsers treat `\` as `/` while other consumers may not.
    pub fn check_url(&self, raw_url: &str) -> Result<(), ScopeError> {
        if !self.is_enforced() {
            return Ok(());
        }
        let raw = raw_url.trim();
        if raw.is_empty() {
            return Err(ScopeError { host: String::new(), reason: "empty URL".to_string() });
        }
        if raw.contains('\\') {
            return Err(ScopeError {
                host: raw.to_string(),
                reason: "backslash in URL is not allowed".to_string(),
            });
        }
        let url = Url::parse(raw).map_err(|e| ScopeError {
            host: raw.to_string(),
            reason: format!("invalid URL: {e}"),
        })?;
        let scheme = url.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(ScopeError {
                host: raw.to_string(),
                reason: format!("scheme `{scheme}` is not allowed"),
            });
        }
        let (host, ip_literal) = host_and_ip(&url).ok_or_else(|| ScopeError {
            host: raw.to_string(),
            reason: "missing host".to_string(),
        })?;
        let port = url
            .port_or_known_default()
            .or_else(|| default_port_for_scheme(&scheme));

        // exclude_domains always wins over domains.
        let excludes = parse_rules(&self.exclude_domains);
        if excludes
            .iter()
            .any(|rule| rule_matches_host(rule, &host, ip_literal, port))
        {
            return Err(ScopeError { host, reason: "excluded by scope".to_string() });
        }

        if !self.ports.is_empty() {
            let port_num = port.unwrap_or(0);
            if !self.ports.contains(&port_num) {
                return Err(ScopeError {
                    host,
                    reason: format!("port {port_num} not in allowed ports"),
                });
            }
        }

        let domain_rules = parse_rules(&self.domains);
        let cidrs: Vec<ParsedCidr> = self.cidrs.iter().filter_map(|c| parse_cidr(c)).collect();

        match ip_literal {
            Some(ip) => {
                let in_cidr = cidrs.iter().any(|cidr| cidr.contains(ip));
                let in_domains = domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &host, Some(ip), port));
                if in_cidr || in_domains {
                    return Ok(());
                }
                let in_domains_any_port = domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &host, Some(ip), None));
                if in_domains_any_port {
                    return Err(ScopeError {
                        host,
                        reason: format!("port {} not allowed for host", port.unwrap_or(0)),
                    });
                }
                let has_hostname_rules = domain_rules
                    .iter()
                    .any(|rule| rule.pattern.parse::<IpAddr>().is_err());
                if self.allow_ip_direct && !has_hostname_rules {
                    return Ok(());
                }
                let reason = if self.allow_ip_direct {
                    "bare IP not explicitly in scope".to_string()
                } else {
                    "bare IP direct disabled".to_string()
                };
                Err(ScopeError { host, reason })
            }
            None => {
                if domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &host, None, port))
                {
                    return Ok(());
                }
                let host_matched = domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &host, None, None));
                if host_matched {
                    return Err(ScopeError {
                        host,
                        reason: format!("port {} not allowed for host", port.unwrap_or(0)),
                    });
                }
                Err(ScopeError { host, reason: "domain not in scope".to_string() })
            }
        }
    }

    /// Whether `host` belongs to `domains` / `cidrs` (used for intel `in_scope` labels; ignores
    /// port restrictions and `ports`, but still checks `exclude_domains` and `allow_ip_direct`).
    /// An unenforced policy treats every non-empty host as in scope.
    pub fn host_in_scope(&self, host: &str) -> bool {
        if !self.is_enforced() {
            return true;
        }
        let raw = host.trim();
        if raw.is_empty() || raw.contains('\\') {
            return false;
        }
        let mut normalized = normalize_host(raw);
        // Accept "host:port" shorthand (but not bare IPv6 literals).
        if normalized.parse::<IpAddr>().is_err()
            && let Some((h, p)) = normalized.rsplit_once(':')
            && !h.contains(':')
            && p.parse::<u16>().is_ok()
        {
            normalized = h.to_string();
        }
        let ip_literal = match normalized.parse::<IpAddr>() {
            Ok(ip) => Some(canonical_ip(ip)),
            Err(_) => None,
        };
        let match_host = match ip_literal {
            Some(ip) => ip.to_string(),
            None => normalized.clone(),
        };
        let excludes = parse_rules(&self.exclude_domains);
        if excludes
            .iter()
            .any(|rule| rule_matches_host(rule, &match_host, ip_literal, None))
        {
            return false;
        }
        let domain_rules = parse_rules(&self.domains);
        match ip_literal {
            Some(ip) => {
                let in_cidr = self
                    .cidrs
                    .iter()
                    .filter_map(|c| parse_cidr(c))
                    .any(|cidr| cidr.contains(ip));
                let in_domains = domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &match_host, Some(ip), None));
                let has_hostname_rules = domain_rules
                    .iter()
                    .any(|rule| rule.pattern.parse::<IpAddr>().is_err());
                in_cidr || in_domains || (self.allow_ip_direct && !has_hostname_rules)
            }
            None => domain_rules
                .iter()
                .any(|rule| rule_matches_host(rule, &match_host, None, None)),
        }
    }

    /// Pre-check a shell command: extract every `http(s)://` URL from the command text and
    /// return the first scope violation. Argument values of `--noproxy`, `--bind` and `--listen`
    /// are ignored (e.g. `--noproxy '*'` / `--bind 127.0.0.1` are not outbound targets).
    pub fn check_bash_command(&self, command: &str) -> Result<(), ScopeError> {
        if !self.is_enforced() {
            return Ok(());
        }
        let masked = mask_ignored_bash_args(command);
        let re = url_regex();
        for m in re.find_iter(&masked) {
            if let Err(err) = self.check_url(m.as_str()) {
                return Err(err);
            }
        }
        Ok(())
    }
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_canonical(),
        other => other,
    }
}

/// Extract `(normalized_host, canonical IP literal when the host is an IP address)` from a
/// parsed URL. Hosts are lowercased and trailing FQDN dots stripped; IPv6 values are returned
/// without brackets.
fn host_and_ip(url: &Url) -> Option<(String, Option<IpAddr>)> {
    match url.host()? {
        Host::Domain(domain) => {
            let host = domain.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                None
            } else {
                Some((host, None))
            }
        }
        Host::Ipv4(ip) => Some((ip.to_string(), Some(IpAddr::V4(ip)))),
        Host::Ipv6(ip) => Some((ip.to_string(), Some(canonical_ip(IpAddr::V6(ip))))),
    }
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Clone)]
struct HostRule {
    pattern: String,
    port: Option<u16>,
}

fn parse_rules(entries: &[String]) -> Vec<HostRule> {
    entries.iter().filter_map(|entry| parse_rule(entry)).collect()
}

/// Parse one `domains` / `exclude_domains` entry into a host pattern + optional port.
///
/// * entries with `scheme://` use `url::Url` when possible (falling back to manual authority
///   parsing for wildcard hosts the URL parser rejects); the scheme's default port is used
///   when no explicit port is present;
/// * entries without a scheme have any `/path` stripped and support `host:port`;
/// * a bare `"*"` is treated as invalid (never matches anything).
fn parse_rule(raw: &str) -> Option<HostRule> {
    let raw = raw.trim();
    if raw.is_empty() || raw == "*" {
        return None;
    }
    if let Some(idx) = raw.find("://") {
        let scheme = raw[..idx].trim().to_ascii_lowercase();
        if !raw.contains('*')
            && let Ok(url) = Url::parse(raw)
            && let Some(host) = url.host()
        {
            let pattern = match host {
                Host::Domain(domain) => domain.trim_end_matches('.').to_ascii_lowercase(),
                Host::Ipv4(ip) => ip.to_string(),
                Host::Ipv6(ip) => canonical_ip(IpAddr::V6(ip)).to_string(),
            };
            if pattern.is_empty() {
                return None;
            }
            let port = url.port().or_else(|| default_port_for_scheme(&scheme));
            return Some(HostRule { pattern, port });
        }
        // Manual authority parsing (wildcard hosts like `http://*.example.com:8080`).
        let after = &raw[idx + 3..];
        let authority = after.split(['/', '?', '#']).next().unwrap_or("");
        let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
        let (host, port) = split_authority(authority);
        if host.is_empty() {
            return None;
        }
        let pattern = normalize_pattern_host(&host);
        if pattern.is_empty() {
            return None;
        }
        let port = port.or_else(|| default_port_for_scheme(&scheme));
        return Some(HostRule { pattern, port });
    }
    let authority = raw.split(['/', '?', '#']).next().unwrap_or(raw);
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let (host, port) = split_authority(authority);
    let pattern = normalize_pattern_host(&host);
    if pattern.is_empty() || pattern == "*" {
        return None;
    }
    Some(HostRule { pattern, port })
}

/// Split an authority into `(host, optional_port)`, handling bracketed IPv6 literals.
fn split_authority(authority: &str) -> (String, Option<u16>) {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let after = &rest[end + 1..];
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.trim().parse::<u16>().ok());
            return (host, port);
        }
    }
    if authority.parse::<IpAddr>().is_ok() {
        return (authority.to_string(), None);
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port.trim().parse::<u16>()
    {
        return (host.to_string(), Some(port));
    }
    (authority.to_string(), None)
}

fn normalize_pattern_host(host: &str) -> String {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return canonical_ip(ip).to_string();
    }
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn rule_port_matches(rule: &HostRule, port: Option<u16>) -> bool {
    match (rule.port, port) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => true,
    }
}

fn rule_host_name_matches(pattern: &str, host: &str) -> bool {
    if pattern == "*" || pattern.is_empty() {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        return host == suffix
            || (host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.');
    }
    host == pattern
}

fn rule_matches_host(
    rule: &HostRule,
    host: &str,
    ip_literal: Option<IpAddr>,
    port: Option<u16>,
) -> bool {
    if !rule_port_matches(rule, port) {
        return false;
    }
    if let Some(ip) = ip_literal {
        if let Ok(rule_ip) = rule.pattern.parse::<IpAddr>() {
            return canonical_ip(rule_ip) == canonical_ip(ip);
        }
        // Wildcards never match IP literals; an exact textual match is still accepted.
        if rule.pattern.contains('*') {
            return false;
        }
        return rule.pattern == host;
    }
    if rule.pattern.parse::<IpAddr>().is_ok() {
        return false;
    }
    rule_host_name_matches(&rule.pattern, host)
}

#[derive(Debug, Clone, Copy)]
struct ParsedCidr {
    network: IpAddr,
    prefix: u8,
}

impl ParsedCidr {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, canonical_ip(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn parse_cidr(raw: &str) -> Option<ParsedCidr> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    let (addr_text, prefix_text) = match text.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (text, None),
    };
    let ip: IpAddr = addr_text.trim().parse().ok()?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    let prefix = match prefix_text {
        Some(p) => p.trim().parse::<u8>().ok()?,
        None => max_prefix,
    };
    if prefix > max_prefix {
        return None;
    }
    Some(ParsedCidr { network: ip, prefix })
}

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)https?://[^\s"'`<>|;]+"#).expect("valid URL extraction regex")
    })
}

fn mask_ignored_bash_args(command: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?i)--(?:noproxy|bind|listen)(?:=|\s+)(?:'[^']*'|"[^"]*"|\S+)"#)
            .expect("valid bash argument mask regex")
    });
    re.replace_all(command, |caps: &regex::Captures<'_>| {
        let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
        // Keep the flag itself so a flag-looking cluster cannot merge tokens, blank the value.
        let flag_end = matched.find(['=', ' ', '\t']).unwrap_or(matched.len());
        format!("{} ", &matched[..flag_end])
    })
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(domains: &[&str]) -> ScopePolicy {
        ScopePolicy {
            domains: domains.iter().map(|s| s.to_string()).collect(),
            ..ScopePolicy::default()
        }
    }

    #[test]
    fn unenforced_policy_allows_everything() {
        let empty = ScopePolicy::default();
        assert!(!empty.is_enforced());
        assert!(empty.check_url("https://evil.example/").is_ok());
        assert!(empty.check_url("not a url").is_ok());
        assert!(empty.host_in_scope("anything.example"));
        assert!(empty.check_bash_command("curl https://evil.example").is_ok());
        assert!(empty.is_empty());

        let only_ports = ScopePolicy { ports: vec![443], ..ScopePolicy::default() };
        assert!(!only_ports.is_enforced());
        assert!(only_ports.check_url("http://evil.example/").is_ok());
    }

    #[test]
    fn wildcard_domains_match_root_and_subdomains_but_not_lookalikes() {
        let scope = policy(&["*.example.com"]);
        assert!(scope.check_url("https://example.com/").is_ok());
        assert!(scope.check_url("https://a.example.com/").is_ok());
        assert!(scope.check_url("https://a.b.example.com/path").is_ok());
        assert!(scope.check_url("http://EXAMPLE.COM/").is_ok());

        let err = scope.check_url("https://evil-example.com/").unwrap_err();
        assert_eq!(err.host, "evil-example.com");
        assert_eq!(err.reason, "domain not in scope");
        assert!(err.to_string().contains("out of scope: host `evil-example.com`"));
        assert!(scope.check_url("https://notexample.com/").is_err());
        assert!(scope.check_url("https://example.com.evil.test/").is_err());
    }

    #[test]
    fn bare_domain_matches_exact_domain_only() {
        let scope = policy(&["example.com"]);
        assert!(scope.check_url("https://example.com/").is_ok());
        assert!(scope.check_url("https://a.example.com/").is_err());
        assert!(scope.check_url("https://example.org/").is_err());
    }

    #[test]
    fn trailing_dot_and_case_are_normalized() {
        let scope = policy(&["Example.COM"]);
        assert!(scope.check_url("https://example.com./x").is_ok());
        assert!(scope.check_url("https://EXAMPLE.com.").is_ok());
        assert!(scope.check_url("https://sub.EXAMPLE.com./").is_err());

        let wildcard = policy(&["*.EXAMPLE.com."]);
        assert!(wildcard.check_url("https://A.example.COM.").is_ok());
        assert!(wildcard.check_url("https://example.com./").is_ok());
    }

    #[test]
    fn exclude_domains_take_priority_over_domains() {
        let scope = ScopePolicy {
            domains: vec!["*.example.com".into()],
            exclude_domains: vec!["cdn.example.com".into(), "*.internal.example.com".into()],
            ..ScopePolicy::default()
        };
        assert!(scope.check_url("https://www.example.com/").is_ok());
        let err = scope.check_url("https://cdn.example.com/lib.js").unwrap_err();
        assert_eq!(err.host, "cdn.example.com");
        assert_eq!(err.reason, "excluded by scope");
        assert!(scope.check_url("https://a.internal.example.com/").is_err());
        assert!(scope.check_url("https://internal.example.com/").is_err());
        assert!(!scope.host_in_scope("cdn.example.com"));
        assert!(scope.host_in_scope("www.example.com"));
    }

    #[test]
    fn port_restrictions_include_default_ports() {
        let scope = ScopePolicy {
            domains: vec!["example.com".into()],
            ports: vec![443],
            ..ScopePolicy::default()
        };
        assert!(scope.check_url("https://example.com/").is_ok());
        let err = scope.check_url("https://example.com:8443/").unwrap_err();
        assert_eq!(err.reason, "port 8443 not in allowed ports");
        let err = scope.check_url("http://example.com:8080/").unwrap_err();
        assert_eq!(err.reason, "port 8080 not in allowed ports");
        assert!(scope.check_url("http://example.com/").is_err(), "default port 80 is not 443");

        let both = ScopePolicy {
            domains: vec!["example.com".into()],
            ports: vec![80, 443],
            ..ScopePolicy::default()
        };
        assert!(both.check_url("http://example.com/").is_ok());
        assert!(both.check_url("https://example.com/").is_ok());
    }

    #[test]
    fn domain_entries_with_scheme_and_port_restrict_port() {
        let scope = policy(&["http://127.0.0.1:8787"]);
        assert!(scope.check_url("http://127.0.0.1:8787/api").is_ok());
        let err = scope.check_url("http://127.0.0.1:8788/").unwrap_err();
        assert!(err.reason.contains("port 8788"), "{err}");
        assert!(scope.check_url("http://127.0.0.1/").is_err());

        let https_origin = policy(&["https://example.com"]);
        assert!(https_origin.check_url("https://example.com/").is_ok());
        assert!(https_origin.check_url("https://example.com:443/").is_ok());
        assert!(https_origin.check_url("https://example.com:8443/").is_err());

        let with_path = policy(&["example.com/some/path"]);
        assert!(with_path.check_url("https://example.com/other").is_ok());

        let wildcard_port = policy(&["*.example.com:8443"]);
        assert!(wildcard_port.check_url("https://a.example.com:8443/").is_ok());
        assert!(wildcard_port.check_url("https://a.example.com/").is_err());
    }

    #[test]
    fn wildcard_star_alone_is_not_valid() {
        let scope = policy(&["*"]);
        assert!(scope.is_enforced());
        assert!(scope.check_url("https://example.com/").is_err());
        // "*" in exclude does not exclude everything either.
        let excluded = ScopePolicy {
            domains: vec!["example.com".into()],
            exclude_domains: vec!["*".into()],
            ..ScopePolicy::default()
        };
        assert!(excluded.check_url("https://example.com/").is_ok());
    }

    #[test]
    fn cidr_allows_network_and_rejects_others_and_bare_ip_direct_disabled() {
        let scope = ScopePolicy {
            cidrs: vec!["192.168.111.0/24".into()],
            ..ScopePolicy::default()
        };
        assert!(scope.is_enforced());
        assert!(scope.check_url("http://192.168.111.10/").is_ok());
        assert!(scope.check_url("http://192.168.111.0/").is_ok());
        assert!(scope.check_url("http://192.168.111.255:8080/").is_ok());
        let err = scope.check_url("http://192.168.112.1/").unwrap_err();
        assert_eq!(err.host, "192.168.112.1");
        assert_eq!(err.reason, "bare IP direct disabled");
        assert!(scope.check_url("http://8.8.8.8/").is_err());

        // Bare IP not in CIDR/domains and allow_ip_direct=false → rejected.
        let hostname_scope = policy(&["example.com"]);
        let err = hostname_scope.check_url("http://203.0.113.5/").unwrap_err();
        assert_eq!(err.reason, "bare IP direct disabled");

        // allow_ip_direct=true still rejects bare IPs when domains contains hostnames.
        let direct_with_domains = ScopePolicy {
            domains: vec!["example.com".into()],
            allow_ip_direct: true,
            ..ScopePolicy::default()
        };
        assert!(direct_with_domains.check_url("http://203.0.113.5/").is_err());
        // ...but allows bare IPs in a pure-CIDR scope.
        let cidr_direct = ScopePolicy {
            cidrs: vec!["10.0.0.0/8".into()],
            allow_ip_direct: true,
            ..ScopePolicy::default()
        };
        assert!(cidr_direct.check_url("http://203.0.113.5/").is_ok());
    }

    #[test]
    fn explicit_ip_in_domains_and_ipv6_cidr() {
        let exact = ScopePolicy {
            domains: vec!["10.0.0.5".into()],
            ..ScopePolicy::default()
        };
        assert!(exact.check_url("http://10.0.0.5/").is_ok());
        assert!(exact.check_url("http://10.0.0.6/").is_err());

        let v6 = ScopePolicy {
            cidrs: vec!["::1/128".into(), "fd00::/8".into()],
            ..ScopePolicy::default()
        };
        assert!(v6.check_url("http://[::1]:8080/").is_ok());
        assert!(v6.check_url("http://[fd12:3456::1]/").is_ok());
        assert!(v6.check_url("http://[2001:db8::1]/").is_err());
        // IPv4-mapped IPv6 canonicalizes to the IPv4 address.
        let mapped = ScopePolicy {
            cidrs: vec!["127.0.0.0/8".into()],
            ..ScopePolicy::default()
        };
        assert!(mapped.check_url("http://[::ffff:127.0.0.1]/").is_ok());

        let bad_prefix = ScopePolicy {
            cidrs: vec!["10.0.0.0/33".into()],
            ..ScopePolicy::default()
        };
        assert!(bad_prefix.check_url("http://10.0.0.1/").is_err());
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert!(parse_cidr("not-a-cidr").is_none());
    }

    #[test]
    fn backslash_urls_are_rejected() {
        let scope = policy(&["example.com", "127.0.0.1"]);
        let err = scope.check_url("http://127.0.0.1\\@evil.com/").unwrap_err();
        assert!(err.reason.contains("backslash"), "{err}");
        let err = scope.check_url("http://evil.com\\@example.com/").unwrap_err();
        assert!(err.reason.contains("backslash"), "{err}");
        assert!(scope.check_url("https://example.com/path").is_ok());
    }

    #[test]
    fn non_http_schemes_and_invalid_urls_are_rejected() {
        let scope = policy(&["example.com"]);
        assert!(scope.check_url("file:///etc/passwd").is_err());
        assert!(scope.check_url("ftp://example.com/x").is_err());
        assert!(scope.check_url("not a url").is_err());
        assert!(scope.check_url("").is_err());
    }

    #[test]
    fn host_in_scope_ignores_ports_but_honors_cidrs_and_excludes() {
        let scope = ScopePolicy {
            domains: vec!["*.example.com".into(), "http://127.0.0.1:8787".into()],
            exclude_domains: vec!["bad.example.com".into()],
            cidrs: vec!["192.168.1.0/24".into()],
            ports: vec![443],
            ..ScopePolicy::default()
        };
        assert!(scope.host_in_scope("example.com"));
        assert!(scope.host_in_scope("a.example.com."));
        assert!(scope.host_in_scope("EXAMPLE.COM:8443"));
        assert!(!scope.host_in_scope("bad.example.com"));
        assert!(scope.host_in_scope("127.0.0.1"));
        assert!(scope.host_in_scope("192.168.1.9"));
        assert!(!scope.host_in_scope("192.168.2.9"));
        assert!(!scope.host_in_scope(""));
        assert!(!scope.host_in_scope("evil.test"));
    }

    #[test]
    fn check_bash_command_extracts_urls_and_blocks_out_of_scope() {
        let scope = policy(&["*.example.com"]);
        let err = scope.check_bash_command("curl -sS https://evil.com/").unwrap_err();
        assert_eq!(err.host, "evil.com");
        assert!(scope.check_bash_command("curl https://a.example.com").is_ok());
        assert!(scope.check_bash_command("echo hello").is_ok());
        // Multiple URLs: the first violating one is reported.
        let err = scope
            .check_bash_command("curl https://a.example.com && curl http://evil.test")
            .unwrap_err();
        assert_eq!(err.host, "evil.test");
        // Scheme-relative/backslash tricks are rejected.
        assert!(scope.check_bash_command("curl 'http://example.com\\@evil.com/'").is_err());
        assert!(scope.check_bash_command("wget HTTP://EVIL.COM/x").is_err());
    }

    #[test]
    fn check_bash_command_ignores_noproxy_and_listen_addresses() {
        let scope = policy(&["example.com"]);
        // --noproxy argument is not an outbound target.
        assert!(scope.check_bash_command("curl --noproxy https://evil.com https://example.com/").is_ok());
        assert!(scope.check_bash_command("curl --noproxy=https://evil.com https://example.com/").is_ok());
        assert!(scope.check_bash_command("curl --noproxy '*' https://example.com/").is_ok());
        // --bind / --listen addresses are skipped.
        assert!(scope
            .check_bash_command("python -m http.server --bind https://evil.com --listen=https://evil.com")
            .is_ok());
        assert!(scope.check_bash_command("python -m http.server --bind 127.0.0.1 8000").is_ok());
        // A real outbound URL after the ignored flag is still blocked.
        assert!(scope
            .check_bash_command("curl --noproxy '*' https://evil.com/")
            .is_err());
    }

    #[test]
    fn policy_validation_checks_caps_and_cidrs() {
        assert!(ScopePolicy::default().validate().is_ok());
        let ok = ScopePolicy {
            domains: vec!["example.com".into()],
            cidrs: vec!["10.0.0.0/8".into(), "::1/128".into()],
            ..ScopePolicy::default()
        };
        assert!(ok.validate().is_ok());
        let too_many = ScopePolicy {
            domains: (0..=MAX_SCOPE_DOMAINS).map(|i| format!("d{i}.example.com")).collect(),
            ..ScopePolicy::default()
        };
        assert!(too_many.validate().is_err());
        let bad_cidr = ScopePolicy { cidrs: vec!["10.0.0.0/99".into()], ..ScopePolicy::default() };
        assert!(bad_cidr.validate().unwrap_err().contains("invalid CIDR"));
        let bad_ip = ScopePolicy { cidrs: vec!["not-an-ip".into()], ..ScopePolicy::default() };
        assert!(bad_ip.validate().is_err());
    }

    #[test]
    fn serde_round_trip_and_legacy_empty_object() {
        let scope = ScopePolicy {
            domains: vec!["*.example.com".into()],
            exclude_domains: vec!["cdn.example.com".into()],
            cidrs: vec!["192.168.1.0/24".into()],
            ports: vec![80, 443],
            allow_ip_direct: true,
        };
        let json = serde_json::to_value(&scope).unwrap();
        let back: ScopePolicy = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back, scope);
        let default_from_empty: ScopePolicy = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(default_from_empty, ScopePolicy::default());
        assert!(default_from_empty.is_empty());
    }
}
