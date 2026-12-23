//! Browser URL policy: domain allow/deny lists and SSRF / cloud-metadata blocking (E3).
//!
//! Rules (`src/config.rs` settings + `OXSY_BROWSER_*` env):
//! * Only `http://` and `https://` schemes are allowed (`about:blank` is also allowed internally).
//! * `block_domains` globs win over everything (checked first). When `allow_domains` is non-empty,
//!   the host must match at least one allow glob.
//! * Cloud metadata (`169.254.0.0/16` link-local and `metadata.google.internal`) is **always**
//!   blocked — even when `block_private == false` — unless `allow_metadata` is explicitly set or
//!   the exact host is listed (without `*`) in `allow_domains`.
//! * Private / loopback / unspecified ranges (`127/8`, `10/8`, `172.16/12`, `192.168/16`, `0.0.0.0`,
//!   `::1`, `fc00::/7`, `fe80::/10`) are blocked when `block_private == true` (default), unless the
//!   exact host is listed (without `*`) in `allow_domains`. A bare `"*"` in `allow_domains` opens
//!   general web access but never bypasses private/metadata SSRF protection.
//! * Literal IP URLs are checked immediately (including IPv4-mapped IPv6 like `::ffff:127.0.0.1`);
//!   hostnames are additionally resolved with `tokio::net::lookup_host` (3s timeout) in
//!   [`check_url_policy_async`] so DNS rebinding to private/metadata IPs is caught. DNS lookup
//!   errors/timeouts do not block the URL here — connection failures are reported by the HTTP
//!   layer (502) or browser navigation error instead of a misleading SSRF 403.

use globset::GlobBuilder;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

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
    if let IpAddr::V4(v4) = &canon {
        if v4.is_link_local() && !metadata_allowed {
            return Err(format!(
                "cloud metadata / link-local address `{ip}` (169.254.0.0/16) is blocked"
            ));
        }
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
    let metadata_allowed = cfg.allow_metadata || exact_allowed;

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

/// Full policy check including DNS resolution of non-IP hostnames (3s timeout) to catch DNS
/// rebinding into private / metadata address space.
pub async fn check_url_policy_async(url: &str, cfg: &BrowserPolicyConfig) -> Result<(), String> {
    check_url_policy(url, cfg)?;
    let trimmed = url.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok(());
    }
    let parts = parse_url_parts(trimmed)?;
    let host_lower = parts.host.to_ascii_lowercase();
    if IpAddr::from_str(&host_lower).is_ok() {
        return Ok(());
    }
    if is_metadata_host(&host_lower) {
        // Already rejected unless metadata_allowed; if allowed skip DNS check.
        let exact_allowed = is_exact_allow_host(&host_lower, &cfg.allow_domains);
        if !(cfg.allow_metadata || exact_allowed) {
            return Err(format!("cloud metadata hostname `{host_lower}` is blocked"));
        }
    }
    let lookup = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((parts.host.as_str(), parts.port)),
    )
    .await;
    if let Ok(Ok(addrs)) = lookup {
        let exact_allowed = is_exact_allow_host(&host_lower, &cfg.allow_domains);
        let metadata_allowed = cfg.allow_metadata || exact_allowed;
        for addr in addrs {
            check_ip(&addr.ip(), &host_lower, cfg, exact_allowed, metadata_allowed)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_always_blocked_unless_explicit() {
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

        // Explicit exact host or allow_metadata allows it.
        let exact = BrowserPolicyConfig {
            allow_domains: vec!["169.254.169.254".into()],
            block_private: true,
            ..Default::default()
        };
        assert!(check_url_policy("http://169.254.169.254/latest", &exact).is_ok());
        let flag = BrowserPolicyConfig { allow_metadata: true, block_private: false, ..Default::default() };
        assert!(check_url_policy("http://169.254.169.254/latest", &flag).is_ok());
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
}
