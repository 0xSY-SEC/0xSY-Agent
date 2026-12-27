//! Browser URL policy: domain allow/deny lists and SSRF / cloud-metadata blocking (E3).
//!
//! Rules (`src/config.rs` settings + `OXSY_BROWSER_*` env):
//! * Only `http://` and `https://` schemes are allowed (`about:blank` is also allowed internally).
//! * `block_domains` globs win over everything (checked first). When `allow_domains` is non-empty,
//!   the host must match at least one allow glob.
//! * Cloud metadata (`169.254.0.0/16` link-local and `metadata.google.internal`) is **always**
//!   blocked — even when `block_private == false` and even when a host is listed in
//!   `allow_domains` — unless `allow_metadata` is explicitly enabled.
//! * Private / loopback / unspecified ranges (`127/8`, `10/8`, `172.16/12`, `192.168/16`, `0.0.0.0`,
//!   `::1`, `fc00::/7`, `fe80::/10`) are blocked when `block_private == true` (default), unless the
//!   **exact** host is listed (without `*` wildcards) in `allow_domains`. Wildcard allow patterns
//!   (`"*"`, `"*.example.com"`) open general web access but never bypass private/metadata SSRF
//!   protection.
//! * Literal IP URLs are checked immediately (including IPv4-mapped IPv6 like `::ffff:127.0.0.1`);
//!   hostnames are additionally resolved with `tokio::net::lookup_host` (3s timeout) in
//!   [`check_url_policy_async`] / [`resolve_url_policy_async`] so DNS rebinding to private/metadata
//!   IPs is caught. DNS lookup errors/timeouts fail **closed** (blocked) when `block_private` is
//!   enabled or when the strict [`resolve_url_for_connect_async`] helper is used; callers that
//!   need to pin the validated addresses for the actual TCP connection (replay / proxy) use the
//!   returned `SocketAddr` list instead of re-resolving the hostname.

use globset::GlobBuilder;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

/// DNS resolution timeout for hostname policy checks.
const DNS_TIMEOUT: Duration = Duration::from_secs(3);

/// Domain allow/block + SSRF settings shared by browser tool, pool and traffic replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserPolicyConfig {
    pub allow_domains: Vec<String>,
    pub block_domains: Vec<String>,
    pub block_private: bool,
    pub allow_metadata: bool,
}

impl Default for BrowserPolicyConfig {
    fn default() -> Self {
        Self {
            allow_domains: Vec::new(),
            block_domains: Vec::new(),
            block_private: crate::config::DEFAULT_BROWSER_BLOCK_PRIVATE,
            allow_metadata: false,
        }
    }
}

impl From<&crate::config::Config> for BrowserPolicyConfig {
    fn from(cfg: &crate::config::Config) -> Self {
        Self {
            allow_domains: cfg.browser_allow_domains.clone(),
            block_domains: cfg.browser_block_domains.clone(),
            block_private: cfg.browser_block_private,
            allow_metadata: cfg.browser_allow_metadata,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

/// Parse `scheme://authority...` into `(scheme, host, port)` without pulling in a URL crate.
pub fn parse_url_parts(url: &str) -> Result<UrlParts, String> {
    let trimmed = url.trim();
    let scheme_end = trimmed
        .find("://")
        .ok_or_else(|| format!("invalid URL `{trimmed}` (expected http:// or https:// URL)"))?;
    let scheme = trimmed[..scheme_end].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("scheme `{scheme}` is not allowed (only http and https are permitted)"));
    }
    let rest = &trimmed[scheme_end + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let raw_auth = &rest[..auth_end];
    let authority = match raw_auth.rfind('@') {
        Some(at) => &raw_auth[at + 1..],
        None => raw_auth,
    };
    if authority.is_empty() {
        return Err("URL host must not be empty".to_string());
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| "invalid bracketed IPv6 host in URL".to_string())?;
        let host = after_open[..close].to_string();
        let tail = &after_open[close + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| format!("invalid port `{p}` in URL"))?
        } else {
            default_port
        };
        (host, port)
    } else if let Some(colon) = authority.rfind(':') {
        if authority[..colon].contains(':') {
            // Unbracketed IPv6 literal without port.
            (authority.to_string(), default_port)
        } else {
            let p = &authority[colon + 1..];
            let port = p.parse::<u16>().map_err(|_| format!("invalid port `{p}` in URL"))?;
            (authority[..colon].to_string(), port)
        }
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err("URL host must not be empty".to_string());
    }
    Ok(UrlParts { scheme, host, port })
}

fn glob_match(text: &str, pattern: &str) -> bool {
    let pattern = pattern.trim().to_ascii_lowercase();
    if pattern.is_empty() {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Ok(glob) = GlobBuilder::new(&pattern).literal_separator(false).build() {
        let matcher = glob.compile_matcher();
        if matcher.is_match(text) {
            return true;
        }
        // `*.example.com` also matches bare `example.com`.
        if let Some(bare) = pattern.strip_prefix("*.") {
            if let Ok(g2) = GlobBuilder::new(bare).literal_separator(false).build() {
                return g2.compile_matcher().is_match(text);
            }
        }
        false
    } else {
        text == pattern
    }
}

fn normalize_pattern_host(pattern: &str) -> String {
    let p = pattern.trim().to_ascii_lowercase();
    let p = p.strip_prefix("http://").or_else(|| p.strip_prefix("https://")).unwrap_or(&p);
    let p = p.split(['/', '?', '#']).next().unwrap_or(p);
    if let Some(rest) = p.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    if p.matches(':').count() == 1 {
        return p.split(':').next().unwrap_or(p).to_string();
    }
    p.to_string()
}

/// Whether `host` explicitly appears (no `*` wildcards) in `allow_domains`.
pub fn is_exact_allow_host(host: &str, allow_domains: &[String]) -> bool {
    allow_domains.iter().any(|p| {
        let p = p.trim();
        !p.contains('*') && normalize_pattern_host(p) == host.to_ascii_lowercase()
    })
}

fn matches_any_glob(host: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| {
        let p = p.trim();
        glob_match(&host.to_ascii_lowercase(), &normalize_pattern_host(p))
    })
}

fn is_metadata_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "metadata.google.internal" || h.ends_with(".metadata.google.internal")
}

fn is_metadata_ip(ip: &IpAddr) -> bool {
    let canon = match ip {
        IpAddr::V6(v6) => v6.to_canonical(),
        other => *other,
    };
    matches!(canon, IpAddr::V4(v4) if v4.is_link_local())
}

fn check_ip(
    ip: &IpAddr,
    host: &str,
    cfg: &BrowserPolicyConfig,
    exact_allowed: bool,
    metadata_allowed: bool,
) -> Result<(), String> {
    // Canonicalize IPv4-mapped / IPv4-compatible IPv6 (`::ffff:127.0.0.1` -> `127.0.0.1`).
    let canon = match ip {
        IpAddr::V6(v6) => v6.to_canonical(),
        other => *other,
    };
    // Cloud metadata / link-local is always blocked unless allow_metadata is explicitly set;
    // an exact allow_domains entry never opens metadata.
    if is_metadata_ip(&canon) && !metadata_allowed {
        return Err(format!(
            "cloud metadata / link-local address `{ip}` (169.254.0.0/16) is blocked"
        ));
    }
    let private_or_local = match &canon {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            let ula = (s0 & 0xfe00) == 0xfc00;
            let link_local = (s0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || ula || link_local
        }
    };
    if private_or_local && cfg.block_private && !exact_allowed {
        return Err(format!(
            "private/loopback address `{ip}` (host `{host}`) is blocked by browser_block_private"
        ));
    }
    Ok(())
}

/// Synchronous policy check: scheme, domain allow/deny globs, metadata hostnames and literal
/// IPs. Hostname DNS resolution is performed in [`check_url_policy_async`].
pub fn check_url_policy(url: &str, cfg: &BrowserPolicyConfig) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok(());
    }
    let parts = parse_url_parts(trimmed)?;
    let host_lower = parts.host.to_ascii_lowercase();
    let exact_allowed = is_exact_allow_host(&host_lower, &cfg.allow_domains);
    let metadata_allowed = cfg.allow_metadata;

    // Denylist first (wins even if allowlist also matches).
    if !cfg.block_domains.is_empty() && matches_any_glob(&host_lower, &cfg.block_domains) {
        return Err(format!("host `{host_lower}` is blocked by browser_block_domains"));
    }
    if !cfg.allow_domains.is_empty() && !matches_any_glob(&host_lower, &cfg.allow_domains) {
        return Err(format!(
            "host `{host_lower}` is not in browser_allow_domains allowlist"
        ));
    }
    if is_metadata_host(&host_lower) && !metadata_allowed {
        return Err(format!("cloud metadata hostname `{host_lower}` is blocked"));
    }
    if let Ok(ip) = IpAddr::from_str(&host_lower) {
        check_ip(&ip, &host_lower, cfg, exact_allowed, metadata_allowed)?;
    }
    Ok(())
}

/// Resolve and validate a URL against the policy, returning the validated socket addresses.
///
/// * Literal IP URLs return a single [`SocketAddr`] without DNS.
/// * Hostnames are resolved with a 3s timeout and **every** resolved address is checked against
///   the private/metadata rules.
/// * When `fail_closed_dns` is true (or `cfg.block_private` is enabled), DNS errors/timeouts and
///   empty answers are rejected. With `fail_closed_dns == false` and `block_private == false` an
///   unresolvable hostname yields an empty address list so legacy callers can still hand the
///   hostname to the HTTP stack (which will report its own connection error).
pub async fn resolve_url_policy_async(
    url: &str,
    cfg: &BrowserPolicyConfig,
    fail_closed_dns: bool,
) -> Result<Vec<SocketAddr>, String> {
    check_url_policy(url, cfg)?;
    let trimmed = url.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok(Vec::new());
    }
    let parts = parse_url_parts(trimmed)?;
    let host_lower = parts.host.to_ascii_lowercase();
    let exact_allowed = is_exact_allow_host(&host_lower, &cfg.allow_domains);
    let metadata_allowed = cfg.allow_metadata;
    if let Ok(ip) = IpAddr::from_str(&host_lower) {
        return Ok(vec![SocketAddr::new(ip, parts.port)]);
    }
    let strict_dns = fail_closed_dns || cfg.block_private;
    let lookup = tokio::time::timeout(
        DNS_TIMEOUT,
        tokio::net::lookup_host((parts.host.as_str(), parts.port)),
    )
    .await;
    let addrs: Vec<SocketAddr> = match lookup {
        Ok(Ok(iter)) => iter.collect(),
        Ok(Err(err)) => {
            if strict_dns {
                return Err(format!("DNS resolution failed for host `{host_lower}`: {err}"));
            }
            return Ok(Vec::new());
        }
        Err(_) => {
            if strict_dns {
                return Err(format!("DNS resolution timed out for host `{host_lower}`"));
            }
            return Ok(Vec::new());
        }
    };
    if addrs.is_empty() {
        if strict_dns {
            return Err(format!("DNS resolution returned no addresses for host `{host_lower}`"));
        }
        return Ok(Vec::new());
    }
    for addr in &addrs {
        check_ip(&addr.ip(), &host_lower, cfg, exact_allowed, metadata_allowed)?;
    }
    Ok(addrs)
}

/// Full policy check including DNS resolution of non-IP hostnames (3s timeout) to catch DNS
/// rebinding into private / metadata address space.
///
/// DNS failures/timeouts fail closed when `block_private` is enabled (the default); see
/// [`resolve_url_policy_async`] for the strict always-fail-closed variant used by outbound
/// connection code.
pub async fn check_url_policy_async(url: &str, cfg: &BrowserPolicyConfig) -> Result<(), String> {
    resolve_url_policy_async(url, cfg, cfg.block_private)
        .await
        .map(|_| ())
}

/// Strict policy check for outbound connection code: always fails closed on DNS errors/timeouts
/// and returns the validated addresses so the caller can connect to a pinned IP instead of
/// re-resolving the hostname (DNS rebinding TOCTOU protection).
pub async fn resolve_url_for_connect_async(
    url: &str,
    cfg: &BrowserPolicyConfig,
) -> Result<Vec<SocketAddr>, String> {
    resolve_url_policy_async(url, cfg, true).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_always_blocked_unless_allow_metadata() {
        for block_private in [true, false] {
            let cfg = BrowserPolicyConfig { block_private, ..Default::default() };
            assert!(check_url_policy("http://169.254.169.254/latest/meta-data/", &cfg).is_err());
            assert!(check_url_policy("http://169.254.1.2/", &cfg).is_err());
            assert!(check_url_policy("http://metadata.google.internal/computeMetadata/v1/", &cfg).is_err());
        }
        // Wildcard allow `"*"` must NOT open metadata.
        let wildcard = BrowserPolicyConfig {
            allow_domains: vec!["*".into()],
            block_private: false,
            ..Default::default()
        };
        assert!(check_url_policy("http://169.254.169.254/", &wildcard).is_err());

        // An exact host in allow_domains does NOT open metadata either; only allow_metadata does.
        let exact = BrowserPolicyConfig {
            allow_domains: vec!["169.254.169.254".into()],
            block_private: true,
            ..Default::default()
        };
        assert!(check_url_policy("http://169.254.169.254/latest", &exact).is_err());
        let exact_meta_host = BrowserPolicyConfig {
            allow_domains: vec!["metadata.google.internal".into()],
            block_private: true,
            ..Default::default()
        };
        assert!(check_url_policy("http://metadata.google.internal/x", &exact_meta_host).is_err());
        let flag = BrowserPolicyConfig { allow_metadata: true, block_private: false, ..Default::default() };
        assert!(check_url_policy("http://169.254.169.254/latest", &flag).is_ok());
        assert!(check_url_policy("http://metadata.google.internal/x", &flag).is_ok());
    }

    #[test]
    fn wildcard_allow_never_bypasses_private_blocking() {
        for pattern in ["*", "*.example.com", "*.0.0.1"] {
            let cfg = BrowserPolicyConfig {
                allow_domains: vec![pattern.into()],
                block_private: true,
                ..Default::default()
            };
            for url in [
                "http://127.0.0.1:8080/",
                "http://10.1.2.3/",
                "http://192.168.1.1/",
                "http://[::1]/",
            ] {
                assert!(
                    check_url_policy(url, &cfg).is_err(),
                    "wildcard `{pattern}` must not exempt {url}"
                );
            }
        }
    }

    #[test]
    fn private_ranges_and_block_private_rules() {
        let default_cfg = BrowserPolicyConfig::default();
        for url in [
            "http://127.0.0.1:8080/",
            "http://10.1.2.3/",
            "http://172.16.5.4/",
            "http://192.168.1.20/",
            "http://0.0.0.0/",
            "http://[::1]:8080/",
            "http://[fd00::1]/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            assert!(check_url_policy(url, &default_cfg).is_err(), "{url} should be blocked by default");
        }

        let open_local = BrowserPolicyConfig { block_private: false, ..Default::default() };
        assert!(check_url_policy("http://127.0.0.1:18099/", &open_local).is_ok());
        assert!(check_url_policy("http://10.0.0.5/", &open_local).is_ok());
        assert!(check_url_policy("http://[::1]:8080/", &open_local).is_ok());

        // Exact allowlisted host passes even with block_private=true.
        let allowed = BrowserPolicyConfig {
            allow_domains: vec!["10.0.0.5".into(), "127.0.0.1".into()],
            block_private: true,
            ..Default::default()
        };
        assert!(check_url_policy("http://10.0.0.5/", &allowed).is_ok());
        assert!(check_url_policy("http://127.0.0.1:9999/", &allowed).is_ok());
        assert!(check_url_policy("http://10.0.0.6/", &allowed).is_err(), "not in allow_domains");
    }

    #[test]
    fn schemes_domain_lists_and_globs() {
        let cfg = BrowserPolicyConfig::default();
        assert!(check_url_policy("about:blank", &cfg).is_ok());
        assert!(check_url_policy("file:///etc/passwd", &cfg).is_err());
        assert!(check_url_policy("ftp://example.com/a", &cfg).is_err());
        assert!(check_url_policy("javascript:alert(1)", &cfg).is_err());
        assert!(check_url_policy("http://", &cfg).is_err());

        let cfg2 = BrowserPolicyConfig {
            allow_domains: vec!["*.example.com".into()],
            block_domains: vec!["secret.example.com".into()],
            block_private: true,
            allow_metadata: false,
        };
        assert!(check_url_policy("https://sub.example.com/page", &cfg2).is_ok());
        assert!(check_url_policy("https://example.com/page", &cfg2).is_ok());
        assert!(check_url_policy("https://other.test/page", &cfg2).is_err(), "not in allowlist");
        assert!(check_url_policy("https://secret.example.com/page", &cfg2).is_err(), "denylist wins");

        let block_glob = BrowserPolicyConfig { block_domains: vec!["*.internal".into()], ..Default::default() };
        assert!(check_url_policy("https://foo.internal/x", &block_glob).is_err());
    }

    #[tokio::test]
    async fn async_dns_and_localhost_checks() {
        let cfg = BrowserPolicyConfig::default();
        assert!(check_url_policy_async("http://169.254.169.254/", &cfg).await.is_err());
        assert!(check_url_policy_async("http://169.254.169.254/", &BrowserPolicyConfig { block_private: false, ..Default::default() }).await.is_err());
        // localhost resolves via /etc/hosts to loopback -> blocked when block_private=true.
        assert!(check_url_policy_async("http://localhost:18099/", &cfg).await.is_err());
        assert!(check_url_policy_async("http://localhost:18099/", &BrowserPolicyConfig { block_private: false, ..Default::default() }).await.is_ok());
    }

    #[tokio::test]
    async fn dns_failures_fail_closed_for_strict_and_default_policy() {
        // `.invalid` is guaranteed never to resolve (RFC 2606).
        let strict = BrowserPolicyConfig::default();
        assert!(check_url_policy_async("http://no-such-host.invalid/", &strict).await.is_err());
        let err = resolve_url_for_connect_async("http://no-such-host.invalid/", &BrowserPolicyConfig { block_private: false, ..Default::default() })
            .await
            .unwrap_err();
        assert!(err.contains("DNS resolution"), "{err}");

        // Loopback/localhost resolution returns a pinned address when allowed.
        let open = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let addrs = resolve_url_for_connect_async("http://localhost:18099/", &open).await.unwrap();
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|a| a.ip().is_loopback() && a.port() == 18099));
    }
}
