//! Browser URL policy: domain allow/deny lists and SSRF / cloud-metadata blocking (E3).
//!
//! Rules (`src/config.rs` settings + `OXSY_BROWSER_*` env):
//! * Only `http://` and `https://` schemes are allowed (`about:blank` is also allowed internally).
//! * `block_domains` globs win over everything (checked first). When `allow_domains` is non-empty,
//!   the host must match at least one allow glob. Patterns may carry an explicit port
//!   (`127.0.0.1:8080`, `[::1]:8080`) which then only matches that port; port-less patterns
//!   match every port.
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
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;
use url::{Host, Url};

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

/// Parse `scheme://authority...` into `(scheme, host, port)` using the WHATWG-compliant `url`
/// crate (same parsing rules as Chrome: backslashes are path separators, credentials are
/// stripped from the host, hosts are lowercased / IDNA-normalized, IPv4 shorthands are
/// canonicalized). Hand-rolled authority splitting disagreed with Chrome on inputs such as
/// `http://127.0.0.1\@evil.com/` (SSRF bypass) and `http://evil.com\@allowed.com/` (allowlist
/// bypass), so all URL parsing goes through `url::Url` now.
pub fn parse_url_parts(url: &str) -> Result<UrlParts, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("invalid URL `` (expected http:// or https:// URL)".to_string());
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| format!("invalid URL `{trimmed}` (expected http:// or https:// URL)"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "scheme `{scheme}` is not allowed (only http and https are permitted)"
        ));
    }
    let host = match parsed.host() {
        Some(Host::Domain(domain)) => domain.to_string(),
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => ip.to_string(),
        None => return Err("URL host must not be empty".to_string()),
    };
    if host.is_empty() {
        return Err("URL host must not be empty".to_string());
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| format!("invalid URL `{trimmed}`: missing port"))?;
    Ok(UrlParts { scheme, host, port })
}

/// Parse and return the WHATWG-canonical URL string (what Chrome will actually navigate to).
/// `about:blank` is returned as-is. Callers must still run the policy checks; passing the
/// canonical string (instead of the raw model input) to the sidecar guarantees Rust and Chrome
/// agree on the target that was validated.
pub fn canonicalize_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok("about:blank".to_string());
    }
    parse_url_parts(trimmed)?;
    let parsed = Url::parse(trimmed)
        .map_err(|_| format!("invalid URL `{trimmed}` (expected http:// or https:// URL)"))?;
    Ok(parsed.to_string())
}

/// Normalize a host string for policy matching: lowercase and strip trailing FQDN dots
/// (`metadata.google.internal.` == `metadata.google.internal`).
fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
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

/// An allow/block pattern split into `(host_glob, port_constraint)`.
///
/// An explicit `host:port` entry (`127.0.0.1:8080`, `[::1]:8080`) only matches the URL's
/// resolved port; a pattern without a port keeps matching every port. IPv6 brackets are
/// stripped and the host is canonicalized like URL hosts (`[0:0::1]` -> `::1`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DomainPattern {
    host: String,
    port: Option<u16>,
}

/// Parse the port suffix of a domain pattern: empty / `*` means "any port", a valid `u16`
/// pins that port, and anything else makes the whole pattern unusable (never matches).
fn parse_pattern_port(raw: &str) -> Option<Option<u16>> {
    let raw = raw.trim();
    if raw.is_empty() || raw == "*" {
        return Some(None);
    }
    if !raw.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().map(Some)
}

fn canonicalize_pattern_host(host: &str) -> String {
    let host = normalize_host(host);
    match IpAddr::from_str(&host) {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => v6.to_string(),
        Err(_) => host,
    }
}

fn parse_domain_pattern(pattern: &str) -> Option<DomainPattern> {
    let p = pattern.trim().to_ascii_lowercase();
    let p = p.strip_prefix("http://").or_else(|| p.strip_prefix("https://")).unwrap_or(&p);
    let p = p.split(['/', '?', '#']).next().unwrap_or(p);
    let p = p.rsplit_once('@').map(|(_, host)| host).unwrap_or(p).trim();
    if p.is_empty() {
        return None;
    }
    let (host, port) = if let Some(rest) = p.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let after = &rest[end + 1..];
            let port = if after.is_empty() {
                None
            } else if let Some(port_str) = after.strip_prefix(':') {
                parse_pattern_port(port_str)?
            } else {
                return None;
            };
            (host.to_string(), port)
        } else {
            (p.to_string(), None)
        }
    } else if p.matches(':').count() == 1 {
        let (host, port_str) = p.split_once(':')?;
        (host.to_string(), parse_pattern_port(port_str)?)
    } else {
        // No port, or a bare IPv6 literal (multiple colons).
        (p.to_string(), None)
    };
    let host = canonicalize_pattern_host(&host);
    if host.is_empty() {
        return None;
    }
    Some(DomainPattern { host, port })
}

/// Whether `host` explicitly appears (no `*` wildcards) in `allow_domains` for `port`.
///
/// A port-qualified entry (`10.0.0.5:8080`) is only an exact match for that port; it never
/// exempts other ports from `block_private`.
pub fn is_exact_allow_host(host: &str, port: u16, allow_domains: &[String]) -> bool {
    let host = normalize_host(host);
    allow_domains.iter().any(|p| {
        let p = p.trim();
        if p.contains('*') {
            return false;
        }
        let Some(parsed) = parse_domain_pattern(p) else { return false };
        parsed.host == host && parsed.port.is_none_or(|pattern_port| pattern_port == port)
    })
}

fn matches_any_glob(host: &str, port: u16, patterns: &[String]) -> bool {
    let host = normalize_host(host);
    patterns.iter().any(|p| {
        let p = p.trim();
        let Some(parsed) = parse_domain_pattern(p) else { return false };
        if parsed.port.is_some_and(|pattern_port| pattern_port != port) {
            return false;
        }
        glob_match(&host, &parsed.host)
    })
}

fn is_metadata_host(host: &str) -> bool {
    let h = normalize_host(host);
    h == "metadata.google.internal" || h.ends_with(".metadata.google.internal")
}

/// Shared address space `100.64.0.0/10` (Carrier-Grade NAT; used by Alibaba Cloud metadata
/// endpoint `100.100.100.200`).
fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

fn is_metadata_ip(ip: &IpAddr) -> bool {
    let canon = canonical_ip_for_policy(ip);
    match canon {
        IpAddr::V4(v4) => v4.is_link_local() || is_cgnat_v4(v4),
        IpAddr::V6(v6) => {
            // AWS IPv6 IMDS `fd00:ec2::254` (fd00:ec2::/32).
            let segs = v6.segments();
            segs[0] == 0xfd00 && segs[1] == 0x0ec2
        }
    }
}

/// Canonicalize an address for SSRF / private-range checks: IPv4-mapped IPv6
/// (`::ffff:127.0.0.1`) collapses to IPv4, 6to4 (`2002::/16`) addresses expose their
/// embedded IPv4 address (`2002:0a00:0001::` -> `10.0.0.1`) and NAT64 (`64:ff9b::/96`,
/// `64:ff9b:1::/48`) exposes the embedded IPv4 in the low 32 bits, matching the Python
/// sidecar (`security.py::_canonical_ips`). BUG-17.
fn canonical_ip_for_policy(ip: &IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let canon = v6.to_canonical();
            if let IpAddr::V6(c) = canon {
                let segs = c.segments();
                if segs[0] == 0x2002 {
                    let embedded = Ipv4Addr::new(
                        (segs[1] >> 8) as u8,
                        (segs[1] & 0xff) as u8,
                        (segs[2] >> 8) as u8,
                        (segs[2] & 0xff) as u8,
                    );
                    return IpAddr::V4(embedded);
                }
                if segs[0] == 0x0064 && segs[1] == 0xff9b {
                    let embedded = Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        (segs[6] & 0xff) as u8,
                        (segs[7] >> 8) as u8,
                        (segs[7] & 0xff) as u8,
                    );
                    return IpAddr::V4(embedded);
                }
            }
            canon
        }
        other => *other,
    }
}

fn check_ip(
    ip: &IpAddr,
    host: &str,
    cfg: &BrowserPolicyConfig,
    exact_allowed: bool,
    metadata_allowed: bool,
) -> Result<(), String> {
    // Canonicalize IPv4-mapped / IPv4-compatible IPv6 (`::ffff:127.0.0.1` -> `127.0.0.1`)
    // and 6to4-embedded IPv4 addresses (BUG-17).
    let canon = canonical_ip_for_policy(ip);
    // Cloud metadata / link-local / shared address space is always blocked unless
    // allow_metadata is explicitly set; an exact allow_domains entry never opens metadata.
    if is_metadata_ip(&canon) && !metadata_allowed {
        return Err(format!(
            "cloud metadata / link-local address `{ip}` is blocked"
        ));
    }
    let private_or_local = match &canon {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_unspecified()
                || is_cgnat_v4(*v4)
                || v4.is_link_local()
        }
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
    let host_lower = normalize_host(&parts.host);
    let exact_allowed = is_exact_allow_host(&host_lower, parts.port, &cfg.allow_domains);
    let metadata_allowed = cfg.allow_metadata;

    // Denylist first (wins even if allowlist also matches).
    if !cfg.block_domains.is_empty() && matches_any_glob(&host_lower, parts.port, &cfg.block_domains) {
        return Err(format!("host `{host_lower}` is blocked by browser_block_domains"));
    }
    if !cfg.allow_domains.is_empty() && !matches_any_glob(&host_lower, parts.port, &cfg.allow_domains) {
        return Err(format!(
            "host `{host_lower}` is not in browser_allow_domains allowlist"
        ));
    }
    if is_metadata_host(&host_lower) && !metadata_allowed {
        return Err(format!("cloud metadata hostname `{host_lower}` is blocked"));
    }
    if cfg.block_private
        && !exact_allowed
        && (host_lower == "localhost" || host_lower.ends_with(".localhost"))
    {
        return Err(format!(
            "host `{host_lower}` is a local/private hostname (block_private)"
        ));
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
    let trimmed = url.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok(Vec::new());
    }
    check_url_policy(trimmed, cfg)?;
    let parts = parse_url_parts(trimmed)?;
    let host_lower = normalize_host(&parts.host);
    let exact_allowed = is_exact_allow_host(&host_lower, parts.port, &cfg.allow_domains);
    let metadata_allowed = cfg.allow_metadata;
    if let Ok(ip) = IpAddr::from_str(&host_lower) {
        return Ok(vec![SocketAddr::new(ip, parts.port)]);
    }
    let strict_dns = fail_closed_dns || cfg.block_private;
    let lookup = tokio::time::timeout(
        DNS_TIMEOUT,
        tokio::net::lookup_host((host_lower.as_str(), parts.port)),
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

/// Full async policy check that also returns the WHATWG-canonical URL to navigate to (the same
/// string Chrome will use). Callers that forward a validated URL to the browser sidecar MUST
/// use this canonical form instead of the raw model input.
pub async fn validate_and_normalize_url_async(
    url: &str,
    cfg: &BrowserPolicyConfig,
) -> Result<String, String> {
    let canonical = canonicalize_url(url)?;
    resolve_url_policy_async(&canonical, cfg, cfg.block_private).await?;
    Ok(canonical)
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

    #[test]
    fn six_to_four_embedded_ipv4_uses_private_and_metadata_rules() {
        let strict = BrowserPolicyConfig { block_private: true, ..Default::default() };
        for url in [
            "http://[2002:0a00:0001::]/", // 6to4 -> 10.0.0.1
            "http://[2002:7f00:0001::]/", // 6to4 -> 127.0.0.1
            "http://[2002:c0a8:0001::]/", // 6to4 -> 192.168.0.1
            "http://[2002:a9fe:a9fe::]/", // 6to4 -> 169.254.169.254 (metadata)
            "http://[2002:a9fe:0102::]/", // 6to4 -> 169.254.1.2 (metadata)
            "http://[2002:6440:0100::]/", // 6to4 -> 100.64.1.0 (CGNAT metadata)
            "http://[2002:ac10:0101::]/", // 6to4 -> 172.16.1.1
        ] {
            assert!(check_url_policy(url, &strict).is_err(), "{url} must be blocked");
        }
        // Metadata (169.254/16, 100.64/10) stays blocked even with block_private=false...
        let open_local = BrowserPolicyConfig { block_private: false, ..Default::default() };
        assert!(check_url_policy("http://[2002:a9fe:a9fe::]/", &open_local).is_err());
        assert!(check_url_policy("http://[2002:6440:0100::]/", &open_local).is_err());
        // ...while other embedded private ranges are allowed with block_private=false.
        assert!(check_url_policy("http://[2002:0a00:0001::]/", &open_local).is_ok());
        // Public 6to4 (embedded 8.8.8.8) is not private/metadata.
        assert!(check_url_policy("http://[2002:0808:0808::]/", &strict).is_ok());
        // allow_metadata opens metadata 6to4 addresses; block_private=false still leaves them open.
        let allow_meta = BrowserPolicyConfig {
            allow_metadata: true,
            block_private: false,
            ..Default::default()
        };
        assert!(check_url_policy("http://[2002:a9fe:a9fe::]/", &allow_meta).is_ok());
    }

    #[test]
    fn nat64_embedded_ipv4_uses_private_and_metadata_rules() {
        let strict = BrowserPolicyConfig { block_private: true, ..Default::default() };
        for url in [
            "http://[64:ff9b::7f00:1]/",      // NAT64 -> 127.0.0.1
            "http://[64:ff9b::a00:1]/",       // NAT64 -> 10.0.0.1
            "http://[64:ff9b::a9fe:a9fe]/",   // NAT64 -> 169.254.169.254 (metadata)
            "http://[64:ff9b:1::a9fe:a9fe]/", // local-use NAT64 -> metadata
        ] {
            assert!(check_url_policy(url, &strict).is_err(), "{url} must be blocked");
        }
        // Metadata stays blocked even with block_private=false...
        let open_local = BrowserPolicyConfig { block_private: false, ..Default::default() };
        assert!(check_url_policy("http://[64:ff9b::a9fe:a9fe]/", &open_local).is_err());
        // ...while a public embedded IPv4 is allowed.
        assert!(check_url_policy("http://[64:ff9b::808:808]/", &strict).is_ok());
    }

    #[test]
    fn url_crate_parse_catches_backslash_authority_confusion() {
        // WHATWG/Chrome treat `\` as `/`: host is 127.0.0.1, not evil.com.
        let parts = parse_url_parts("http://127.0.0.1\\@evil.com/").unwrap();
        assert_eq!(parts.host, "127.0.0.1");
        let parts = parse_url_parts("http://evil.com\\@allowed.com/").unwrap();
        assert_eq!(parts.host, "evil.com");

        for block_private in [true, false] {
            let cfg = BrowserPolicyConfig { block_private, ..Default::default() };
            assert!(check_url_policy("http://169.254.169.254\\@evil.com/", &cfg).is_err());
            assert!(check_url_policy("http://metadata.google.internal\\@evil.com/", &cfg).is_err());
        }
        // Loopback is blocked by default (block_private=true); old parser saw host=evil.com
        // and allowed the request while Chrome navigated to 127.0.0.1.
        let strict = BrowserPolicyConfig::default();
        assert!(check_url_policy("http://127.0.0.1\\@evil.com/", &strict).is_err());
        // Reverse allowlist bypass: host is evil.com, NOT allowed.com.
        let allowed = BrowserPolicyConfig {
            allow_domains: vec!["allowed.com".into()],
            block_private: true,
            ..Default::default()
        };
        assert!(check_url_policy("http://evil.com\\@allowed.com/", &allowed).is_err());
    }

    #[test]
    fn metadata_cgnat_ipv6_trailing_dot_and_canonical_url() {
        for block_private in [true, false] {
            let cfg = BrowserPolicyConfig { block_private, ..Default::default() };
            // Alibaba Cloud metadata (100.64.0.0/10) and AWS IPv6 IMDS (fd00:ec2::/32).
            assert!(check_url_policy("http://100.100.100.200/latest/meta-data/", &cfg).is_err());
            assert!(check_url_policy("http://100.64.0.1/", &cfg).is_err());
            assert!(check_url_policy("http://[fd00:ec2::254]/latest/meta-data/", &cfg).is_err());
            // Trailing FQDN dot must not bypass metadata / private hostname checks.
            assert!(check_url_policy("http://metadata.google.internal./x", &cfg).is_err());
            if block_private {
                assert!(check_url_policy("http://localhost./x", &cfg).is_err());
            }
        }
        let open_local = BrowserPolicyConfig { block_private: false, ..Default::default() };
        assert!(check_url_policy("http://100.100.100.200/", &open_local).is_err());
        // Explicit allow_metadata opens metadata addresses (100.64/10 still blocked when block_private).
        let allow_meta = BrowserPolicyConfig {
            allow_metadata: true,
            block_private: false,
            ..Default::default()
        };
        assert!(check_url_policy("http://100.100.100.200/", &allow_meta).is_ok());
        assert!(check_url_policy("http://[fd00:ec2::254]/", &allow_meta).is_ok());

        // Canonical URL is what Chrome will navigate to.
        assert_eq!(
            canonicalize_url("HTTP://Example.COM\\@Path").unwrap(),
            "http://example.com/@Path"
        );
        assert_eq!(canonicalize_url("about:blank").unwrap(), "about:blank");
        assert_eq!(
            canonicalize_url("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080/"
        );
    }

    #[test]
    fn host_port_patterns_restrict_matching_port() {
        let cfg = BrowserPolicyConfig {
            allow_domains: vec!["127.0.0.1:8080".into(), "[::1]:8080".into()],
            block_private: true,
            ..Default::default()
        };
        assert!(check_url_policy("http://127.0.0.1:8080/x", &cfg).is_ok());
        assert!(check_url_policy("https://127.0.0.1:8080/", &cfg).is_ok());
        assert!(check_url_policy("http://127.0.0.1/", &cfg).is_err(), "default port 80 must not match :8080");
        assert!(check_url_policy("http://127.0.0.1:6379/", &cfg).is_err(), "other ports stay blocked");
        assert!(check_url_policy("http://[::1]:8080/", &cfg).is_ok());
        assert!(check_url_policy("http://[::1]:6379/", &cfg).is_err());
        assert!(is_exact_allow_host("127.0.0.1", 8080, &cfg.allow_domains));
        assert!(!is_exact_allow_host("127.0.0.1", 6379, &cfg.allow_domains));
        assert!(is_exact_allow_host("::1", 8080, &cfg.allow_domains));

        // A port-qualified allowance never widens block_private exemption to other ports.
        let port_exempt = BrowserPolicyConfig {
            allow_domains: vec!["10.0.0.5:8080".into()],
            block_private: true,
            ..Default::default()
        };
        assert!(check_url_policy("http://10.0.0.5:8080/", &port_exempt).is_ok());
        assert!(check_url_policy("http://10.0.0.5:6379/", &port_exempt).is_err());

        // block_domains with an explicit port only blocks that port.
        let blocked = BrowserPolicyConfig {
            block_domains: vec!["evil.com:8080".into(), "[::1]:9000".into()],
            block_private: false,
            ..Default::default()
        };
        assert!(check_url_policy("http://evil.com:8080/x", &blocked).is_err());
        assert!(check_url_policy("http://evil.com:9090/x", &blocked).is_ok());
        assert!(check_url_policy("http://[::1]:9000/", &blocked).is_err());
        assert!(check_url_policy("http://[::1]:9001/", &blocked).is_ok());

        // Port-less patterns keep matching every port.
        let any_port = BrowserPolicyConfig {
            allow_domains: vec!["127.0.0.1".into()],
            block_private: true,
            ..Default::default()
        };
        assert!(check_url_policy("http://127.0.0.1:6379/", &any_port).is_ok());
        assert!(check_url_policy("http://127.0.0.1:8080/", &any_port).is_ok());
    }

    #[tokio::test]
    async fn host_port_patterns_pin_validated_port() {
        let cfg = BrowserPolicyConfig {
            allow_domains: vec!["127.0.0.1:8080".into()],
            block_private: true,
            ..Default::default()
        };
        let addrs = resolve_url_for_connect_async("https://127.0.0.1:8080/", &cfg)
            .await
            .unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].port(), 8080);
        assert!(resolve_url_for_connect_async("http://127.0.0.1:6379/", &cfg).await.is_err());
    }

    #[tokio::test]
    async fn validate_and_normalize_returns_canonical_url() {
        let cfg = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let canonical = validate_and_normalize_url_async("http://127.0.0.1:9/a", &cfg)
            .await
            .unwrap();
        assert_eq!(canonical, "http://127.0.0.1:9/a");
        assert!(
            validate_and_normalize_url_async("http://169.254.169.254\\@evil.com/", &cfg)
                .await
                .is_err()
        );
    }
}
