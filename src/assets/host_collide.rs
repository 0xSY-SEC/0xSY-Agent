//! HOST collision: candidate virtual-host generation, baseline comparison, grouping and
//! asset writing.
//!
//! All outbound requests go through [`super::domain::scoped_http_request`] (project scope +
//! URL/SSRF policy on every hop when redirects are followed, pinned resolved addresses and the
//! configured rate limiter). Requests intentionally do not follow redirects so the `Location`
//! target itself can be compared against the default-IP baseline.

use super::domain::{
    normalize_target_domain, resolve_ips_via_cancellable, resolver_for_options_checked,
    scoped_http_request, valid_hostname,
};
use super::{
    AssetDraft, AssetFilter, AssetKind, AssetSource, AssetSourceRecord, AssetStore,
    DEFAULT_RATE_LIMIT_PER_SEC, RateLimiter, address_policy, cancel, now_unix_ms,
};
use crate::browser::policy::BrowserPolicyConfig;
use crate::scope::ScopePolicy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Default ports scanned for every target IP.
pub const DEFAULT_PORTS: [u16; 2] = [80, 443];
/// Default paths probed on the default site and each candidate Host.
pub const DEFAULT_PATHS: [&str; 4] = ["/", "/admin", "/login", "/api"];
/// Default maximum number of HTTP requests per run.
pub const DEFAULT_MAX_REQUESTS: usize = 600;
/// Upper bound accepted for `max_requests`.
pub const MAX_REQUESTS_LIMIT: usize = 2_000;
/// Default per-request timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 8_000;
/// Maximum accepted per-request timeout in milliseconds.
pub const MAX_TIMEOUT_MS: u64 = 120_000;
/// Maximum response body bytes read for content hashing / title / keyword extraction.
pub const DEFAULT_MAX_BODY_BYTES: usize = 128 * 1024;
/// Headers tried for each candidate Host.
pub const HEADER_VARIANTS: [&str; 3] = ["Host", "X-Forwarded-Host", "X-Host"];
/// HTTP methods tried for each path (GET for content features, HEAD for status/headers).
pub const HTTP_METHODS: [&str; 2] = ["GET", "HEAD"];

const MAX_SCOPE_DERIVE_DOMAINS: usize = 64;
const MAX_ASSET_CANDIDATE_HOSTS: usize = 2_000;
const MAX_ERRORS_RETAINED: usize = 100;

/// One parsed target: either a literal IP or a normalized domain name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCollideTarget {
    Ip(IpAddr),
    Domain(String),
}

/// Parse a user-supplied target (`IP` or domain) into a normalized value.
pub fn parse_host_collide_target(raw: &str) -> Result<HostCollideTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("target must not be empty".to_string());
    }
    let bracket_trimmed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bracket_trimmed.parse::<IpAddr>() {
        return Ok(HostCollideTarget::Ip(ip));
    }
    match normalize_target_domain(trimmed) {
        Ok(domain) => Ok(HostCollideTarget::Domain(domain)),
        Err(_) => {
            // Accept single-label local hostnames such as `localhost` (useful for local tests).
            let lower = trimmed.trim_end_matches('.').to_ascii_lowercase();
            let label_ok = !lower.is_empty()
                && lower.len() <= 63
                && lower.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !lower.starts_with('-')
                && !lower.ends_with('-');
            if label_ok {
                Ok(HostCollideTarget::Domain(lower))
            } else {
                Err(format!(
                    "invalid target `{raw}` (expected an IP address or a domain such as example.com)"
                ))
            }
        }
    }
}

/// Normalize one extra candidate Host value (header value). Rejects values that could inject
/// headers (control characters / whitespace) or contain URL syntax.
pub fn normalize_extra_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("candidate host must not be empty".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!(
            "invalid candidate host `{raw}` (must not contain whitespace or control characters)"
        ));
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('@') {
        return Err(format!(
            "invalid candidate host `{raw}` (expected a bare host value, not a URL)"
        ));
    }
    let mut lower = trimmed.to_ascii_lowercase();
    if !lower.contains(':') {
        lower = lower.trim_end_matches('.').to_string();
    }
    if lower.is_empty() {
        return Err("candidate host must not be empty".to_string());
    }
    Ok(lower)
}

/// Normalize one path input (`/admin`, `admin` -> `/admin`).
pub fn normalize_probe_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("/".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "invalid path `{raw}` (must not contain whitespace or control characters)"
        ));
    }
    if trimmed.starts_with('/') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("/{trimmed}"))
    }
}

/// Options for one HOST collision run.
#[derive(Debug, Clone)]
pub struct HostCollideOptions {
    /// Target IPs or domains (required).
    pub targets: Vec<String>,
    /// Extra candidate Host values supplied by the caller.
    pub hosts: Vec<String>,
    /// Ports to probe (default `[80, 443]`).
    pub ports: Vec<u16>,
    /// Paths to probe (default `/`, `/admin`, `/login`, `/api`).
    pub paths: Vec<String>,
    /// Hard cap on HTTP requests sent during this run.
    pub max_requests: usize,
    /// Per-request timeout (ms).
    pub timeout_ms: u64,
    /// Per-target request rate limit (requests/second).
    pub rate_per_sec: f64,
    /// Maximum response body bytes read for hashing / title / keywords.
    pub max_body_bytes: usize,
    /// Optional DNS resolver override (`ip:port`) for domain targets and scope checks.
    pub dns_resolver: Option<SocketAddr>,
    /// Cooperative cancel flag (tool cancellation / background task cancel).
    pub cancel_flag: Option<Arc<AtomicBool>>,
    /// Whether matched HOST collision results are added to the auto-dictionary (default true).
    pub auto_add_dictionary: bool,
}

impl Default for HostCollideOptions {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            hosts: Vec::new(),
            ports: DEFAULT_PORTS.to_vec(),
            paths: DEFAULT_PATHS.iter().map(|p| p.to_string()).collect(),
            max_requests: DEFAULT_MAX_REQUESTS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            rate_per_sec: DEFAULT_RATE_LIMIT_PER_SEC,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            dns_resolver: None,
            cancel_flag: None,
            auto_add_dictionary: true,
        }
    }
}

/// Runtime context for one HOST collision run.
pub struct HostCollideContext {
    pub assets: Arc<AssetStore>,
    pub policy: BrowserPolicyConfig,
    pub scope: Option<ScopePolicy>,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
}

/// Progress report emitted during a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCollideProgress {
    pub done: usize,
    pub total: usize,
    pub message: String,
}

/// Progress callback used by the HTTP background task.
pub type HostCollideProgressCallback = Arc<dyn Fn(HostCollideProgress) + Send + Sync>;

/// Compared response features for one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCollideFeature {
    pub status: u16,
    pub body_size: usize,
    pub body_hash: String,
    pub redirect_target: Option<String>,
    pub cert_domains: Vec<String>,
    pub title: Option<String>,
    pub keywords: Vec<String>,
}

/// One probe result used as baseline for the default site at the same IP/scheme/port/method/path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCollideBaseline {
    pub ip: String,
    pub scheme: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub features: HostCollideFeature,
}

/// One candidate Host request whose response differs from the default-IP baseline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCollideMatch {
    pub target: String,
    pub ip: String,
    pub host: String,
    pub header: String,
    pub scheme: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub url: String,
    pub features: HostCollideFeature,
    pub baseline: HostCollideFeature,
    pub differences: Vec<String>,
}

/// Candidate-hosts group sharing one response feature signature (different from the baseline).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCollideGroup {
    pub target: String,
    pub ip: String,
    pub scheme: String,
    pub port: u16,
    pub features: HostCollideFeature,
    pub baseline: HostCollideFeature,
    pub differences: Vec<String>,
    pub hosts: Vec<String>,
    pub headers: Vec<String>,
    pub matches: Vec<HostCollideMatch>,
}

/// A target skipped before probing (out of scope, unresolvable, policy blocked, ...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCollideSkipped {
    pub target: String,
    pub reason: String,
}

/// A request-level error (network failure, policy rejection, ...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCollideError {
    pub target: String,
    pub host: Option<String>,
    pub header: Option<String>,
    pub url: Option<String>,
    pub message: String,
}

/// Complete result of one HOST collision run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCollideResult {
    pub ok: bool,
    pub targets: Vec<String>,
    pub ips: Vec<String>,
    pub requests_sent: usize,
    pub max_requests: usize,
    pub truncated: bool,
    pub cancelled: bool,
    pub group_count: usize,
    pub groups: Vec<HostCollideGroup>,
    pub baselines: Vec<HostCollideBaseline>,
    pub skipped: Vec<HostCollideSkipped>,
    pub errors: Vec<HostCollideError>,
    pub warnings: Vec<String>,
    pub assets_written: usize,
    pub queried_at: u64,
}

#[derive(Debug, Clone)]
struct TargetSite {
    /// Original target label (domain or IP) this site was derived from.
    target: String,
    ip: IpAddr,
    /// Effective scope for requests to this IP (`None` when scope is unenforced/absent).
    /// For an IP authorized through an in-scope domain this adds the single-IP CIDR so the
    /// URL hard gate accepts the literal IP while preserving all original port/exclude rules.
    scope: Option<ScopePolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BaselineKey {
    ip: IpAddr,
    port: u16,
    scheme: String,
    method: String,
    path: String,
}

fn scheme_for_port(port: u16) -> &'static str {
    if port == 443 { "https" } else { "http" }
}

fn url_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn build_url(scheme: &str, ip: IpAddr, port: u16, path: &str) -> String {
    format!("{scheme}://{}:{port}{path}", url_host(ip))
}

fn scope_with_ip(scope: Option<&ScopePolicy>, ip: IpAddr) -> Option<ScopePolicy> {
    scope.map(|scope| {
        if !scope.is_enforced() {
            return scope.clone();
        }
        let mut effective = scope.clone();
        let cidr = match ip {
            IpAddr::V4(_) => format!("{ip}/32"),
            IpAddr::V6(_) => format!("{ip}/128"),
        };
        if !effective.cidrs.iter().any(|entry| entry.trim() == cidr) {
            effective.cidrs.push(cidr);
        }
        effective
    })
}

fn is_cancelled(options: &HostCollideOptions) -> bool {
    options
        .cancel_flag
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::SeqCst))
}

fn ip_sort_key(ip: IpAddr) -> (u8, String) {
    match ip {
        IpAddr::V4(_) => (0, ip.to_string()),
        IpAddr::V6(_) => (1, ip.to_string()),
    }
}

fn parse_ip_list(ips: &[String]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = ips
        .iter()
        .filter_map(|raw| raw.trim().parse::<IpAddr>().ok())
        .collect();
    out.sort_by_key(|ip| ip_sort_key(*ip));
    out.dedup();
    out
}

/// Resolve a domain to IPs using the configured / environment DNS override when present,
/// otherwise the OS resolver (which also honors local host files).
async fn resolve_domain_ips(
    domain: &str,
    options: &HostCollideOptions,
    rate_limiter: Arc<RateLimiter>,
    policy: &BrowserPolicyConfig,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<Vec<IpAddr>, String> {
    if cancel::is_cancelled(cancel_flag) {
        return Err(cancel::CANCELLED.to_string());
    }
    let explicit_dns = options.dns_resolver.is_some()
        || std::env::var("OXSY_DNS_SERVER")
            .ok()
            .is_some_and(|raw| raw.trim().parse::<SocketAddr>().is_ok());
    if explicit_dns {
        let Some(server) = resolver_for_options_checked(options.dns_resolver, policy)? else {
            return Err("no DNS resolver configured".to_string());
        };
        let timeout = Duration::from_millis(options.timeout_ms.clamp(500, 30_000));
        let parsed = match resolve_ips_via_cancellable(
            server,
            domain,
            timeout,
            rate_limiter,
            cancel_flag,
        )
        .await
        {
            Ok(raw) => parse_ip_list(&raw),
            Err(err) if cancel::is_cancel_error(&err) => {
                return Err(cancel::CANCELLED.to_string());
            }
            Err(err) => return Err(err),
        };
        if !parsed.is_empty() {
            return Ok(parsed);
        }
        return Err(format!("no IP addresses resolved for `{domain}`"));
    }
    let lookup = cancel::race(
        cancel_flag,
        tokio::time::timeout(
            Duration::from_millis(options.timeout_ms.clamp(500, 15_000)),
            tokio::net::lookup_host((domain, 0)),
        ),
    )
    .await
    .map_err(|_| cancel::CANCELLED.to_string())?
    .map_err(|_| format!("DNS resolution for `{domain}` timed out"))?
    .map_err(|err| format!("DNS resolution for `{domain}` failed: {err}"))?;
    let mut ips: Vec<IpAddr> = lookup.map(|addr| addr.ip()).collect();
    ips.sort_by_key(|ip| ip_sort_key(*ip));
    ips.dedup();
    if ips.is_empty() {
        Err(format!("no IP addresses resolved for `{domain}`"))
    } else {
        Ok(ips)
    }
}

fn scope_rule_hostnames(scope: &ScopePolicy) -> Vec<String> {
    let mut out = Vec::new();
    for raw in &scope.domains {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('*') {
            continue;
        }
        let host = if let Some((_, rest)) = trimmed.split_once("://") {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
            let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
            hostport
                .parse::<IpAddr>()
                .map(|_| String::new())
                .unwrap_or_else(|_| {
                    if let Some(rest) = hostport.strip_prefix('[') {
                        rest.split(']').next().unwrap_or("").to_string()
                    } else if let Some((h, p)) = hostport.rsplit_once(':')
                        && p.parse::<u16>().is_ok()
                    {
                        h.to_string()
                    } else {
                        hostport.to_string()
                    }
                })
        } else if let Some((h, p)) = trimmed.rsplit_once(':')
            && !h.contains(':')
            && p.parse::<u16>().is_ok()
        {
            h.to_string()
        } else {
            trimmed.to_string()
        };
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.parse::<IpAddr>().is_ok() || !valid_hostname(&host) {
            continue;
        }
        if !out.contains(&host) {
            out.push(host);
        }
        if out.len() >= MAX_SCOPE_DERIVE_DOMAINS {
            break;
        }
    }
    out
}

/// Build the candidate Host values from explicit hosts, asset subdomains, target names and
/// `host:port` / `ip:port` combinations.
pub fn generate_candidate_hosts(
    target_domains: &[String],
    target_ips: &[IpAddr],
    asset_hosts: &[String],
    extra_hosts: &[String],
    ports: &[u16],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |value: String| {
        if !value.is_empty() && !out.contains(&value) {
            out.push(value);
        }
    };
    for host in extra_hosts {
        push(host.clone());
    }
    let mut hostnames: Vec<String> = Vec::new();
    for domain in target_domains {
        if !hostnames.contains(domain) {
            hostnames.push(domain.clone());
            push(domain.clone());
        }
    }
    for host in asset_hosts {
        if !hostnames.contains(host) {
            hostnames.push(host.clone());
            push(host.clone());
        }
    }
    for host in &hostnames {
        for port in ports {
            push(format!("{host}:{port}"));
        }
    }
    let mut ips: Vec<IpAddr> = target_ips.to_vec();
    ips.sort_by_key(|ip| ip_sort_key(*ip));
    ips.dedup();
    for ip in ips {
        for port in ports {
            push(format!("{}:{port}", url_host(ip)));
        }
    }
    out
}

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *data.get(*pos)?;
    *pos += 1;
    let first = *data.get(*pos)?;
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | *data.get(*pos)? as usize;
            *pos += 1;
        }
        len
    };
    let end = pos.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let value = &data[*pos..end];
    *pos = end;
    Some((tag, value))
}

fn tlv_children(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some((tag, value)) = read_tlv(data, &mut pos) else { break };
        out.push((tag, value));
    }
    out
}

fn cert_domain_ok(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.contains(' ')
        && host.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*')
        })
}

/// Extract DNS names from an X.509 DER certificate's SubjectAltName extension (falling back
/// to the Subject CN when no SAN DNS name is present). Returns sorted, lowercased names.
pub fn extract_certificate_domains(der: &[u8]) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut pos = 0usize;
    let Some((cert_tag, cert_value)) = read_tlv(der, &mut pos) else {
        return Vec::new();
    };
    if cert_tag != 0x30 {
        return Vec::new();
    }
    let cert_children = tlv_children(cert_value);
    let Some((tbs_tag, tbs_value)) = cert_children.first().copied() else {
        return Vec::new();
    };
    if tbs_tag != 0x30 {
        return Vec::new();
    }
    let tbs_children = tlv_children(tbs_value);
    for (tag, value) in &tbs_children {
        if *tag != 0xA3 {
            continue;
        }
        let mut p = 0usize;
        let Some((seq_tag, seq_value)) = read_tlv(value, &mut p) else { continue };
        if seq_tag != 0x30 {
            continue;
        }
        for (ext_tag, ext_value) in tlv_children(seq_value) {
            if ext_tag != 0x30 {
                continue;
            }
            let ext_fields = tlv_children(ext_value);
            if ext_fields.len() < 2 || ext_fields[0].0 != 0x06 {
                continue;
            }
            if ext_fields[0].1 != [0x55, 0x1d, 0x11] {
                continue;
            }
            let Some((_, octet_value)) = ext_fields.iter().find(|(tag, _)| *tag == 0x04) else {
                continue;
            };
            let mut gp = 0usize;
            let Some((gn_tag, gn_value)) = read_tlv(octet_value, &mut gp) else { continue };
            if gn_tag != 0x30 {
                continue;
            }
            for (name_tag, name_value) in tlv_children(gn_value) {
                if name_tag == 0x82 {
                    if let Ok(raw) = std::str::from_utf8(name_value) {
                        let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                        if cert_domain_ok(&host) {
                            names.insert(host);
                        }
                    }
                }
            }
        }
    }
    if names.is_empty() {
        let subject_index = if tbs_children
            .first()
            .is_some_and(|(tag, _)| *tag == 0xA0)
        {
            5
        } else {
            4
        };
        if let Some((subject_tag, subject_value)) = tbs_children.get(subject_index)
            && *subject_tag == 0x30
        {
            for (rdn_tag, rdn_value) in tlv_children(subject_value) {
                if rdn_tag != 0x31 {
                    continue;
                }
                for (atv_tag, atv_value) in tlv_children(rdn_value) {
                    if atv_tag != 0x30 {
                        continue;
                    }
                    let fields = tlv_children(atv_value);
                    if fields.len() < 2 || fields[0].0 != 0x06 {
                        continue;
                    }
                    if fields[0].1 != [0x55, 0x04, 0x03] {
                        continue;
                    }
                    let (str_tag, str_value) = fields[1];
                    if matches!(str_tag, 0x0c | 0x13 | 0x16)
                        && let Ok(raw) = std::str::from_utf8(str_value)
                    {
                        let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                        if cert_domain_ok(&host) {
                            names.insert(host);
                        }
                    }
                }
            }
        }
    }
    names.into_iter().collect()
}

fn extract_title(html: &str) -> Option<String> {
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    let re = TITLE_RE.get_or_init(|| {
        Regex::new(r"(?is)<title\b[^>]*>(.*?)</title>").expect("title regex")
    });
    let raw = re.captures(html)?.get(1)?.as_str();
    let cleaned = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn extract_keywords(html: &str) -> Vec<String> {
    static META_RE: OnceLock<Regex> = OnceLock::new();
    static ATTR_RE: OnceLock<Regex> = OnceLock::new();
    let meta_re = META_RE.get_or_init(|| Regex::new(r"(?is)<meta\b[^>]*>").expect("meta regex"));
    let attr_re = ATTR_RE.get_or_init(|| {
        Regex::new(r#"(?is)([a-z_:][-a-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#)
            .expect("attr regex")
    });
    let mut out: Vec<String> = Vec::new();
    for tag in meta_re.find_iter(html) {
        let tag_text = tag.as_str();
        let mut name = String::new();
        let mut content = String::new();
        for caps in attr_re.captures_iter(tag_text) {
            let key = caps
                .get(1)
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            let val = caps
                .get(2)
                .or_else(|| caps.get(3))
                .or_else(|| caps.get(4))
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            match key.as_str() {
                "name" => name = val.trim().to_ascii_lowercase(),
                "content" => content = val,
                _ => {}
            }
        }
        if name == "keywords" && !content.trim().is_empty() {
            for part in content.split([',', ';', '|']) {
                let keyword = part.trim().to_ascii_lowercase();
                if !keyword.is_empty() && !out.contains(&keyword) {
                    out.push(keyword);
                }
            }
        }
    }
    out
}

fn redirect_target(resp: &super::domain::ScopedHttpResponse) -> Option<String> {
    let location = resp.headers.get("location")?.trim();
    if location.is_empty() {
        return None;
    }
    let resolved = url::Url::parse(&resp.final_url)
        .ok()
        .and_then(|base| base.join(location).ok())
        .map(|mut url| {
            url.set_fragment(None);
            url.to_string()
        });
    Some(resolved.unwrap_or_else(|| location.to_string()))
}

fn feature_from_response(
    method: &str,
    resp: &super::domain::ScopedHttpResponse,
) -> HostCollideFeature {
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let (body_size, body_hash) = if is_head {
        let len = resp
            .headers
            .get("content-length")
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        (len, String::new())
    } else {
        (resp.body_len, resp.body_sha256.clone())
    };
    let cert_domains = resp
        .tls_cert_der
        .as_deref()
        .map(extract_certificate_domains)
        .unwrap_or_default();
    let (title, keywords) = if is_head {
        (None, Vec::new())
    } else {
        (extract_title(&resp.text), extract_keywords(&resp.text))
    };
    HostCollideFeature {
        status: resp.status,
        body_size,
        body_hash,
        redirect_target: redirect_target(resp),
        cert_domains,
        title,
        keywords,
    }
}

fn show_opt(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "none".to_string())
}

/// Compare candidate features against the default-site baseline; returns human-readable
/// differences (empty when the response is identical to the default site).
pub fn diff_host_features(
    baseline: &HostCollideFeature,
    candidate: &HostCollideFeature,
) -> Vec<String> {
    let mut out = Vec::new();
    if baseline.status != candidate.status {
        out.push(format!("status: {} -> {}", baseline.status, candidate.status));
        if matches!(candidate.status, 401 | 403) {
            out.push(format!("status_auth: {}", candidate.status));
        }
    }
    if baseline.body_size != candidate.body_size {
        out.push(format!(
            "body_size: {} -> {}",
            baseline.body_size, candidate.body_size
        ));
    }
    if baseline.body_hash != candidate.body_hash {
        out.push("body_hash".to_string());
    }
    if baseline.redirect_target != candidate.redirect_target {
        out.push(format!(
            "redirect: {} -> {}",
            show_opt(&baseline.redirect_target),
            show_opt(&candidate.redirect_target)
        ));
    }
    if baseline.cert_domains != candidate.cert_domains {
        out.push(format!(
            "cert_domains: [{}] -> [{}]",
            baseline.cert_domains.join(","),
            candidate.cert_domains.join(",")
        ));
    }
    if baseline.title != candidate.title {
        out.push(format!(
            "title: {} -> {}",
            show_opt(&baseline.title),
            show_opt(&candidate.title)
        ));
    }
    if baseline.keywords != candidate.keywords {
        out.push(format!(
            "keywords: [{}] -> [{}]",
            baseline.keywords.join(","),
            candidate.keywords.join(",")
        ));
    }
    out
}

fn feature_signature(features: &HostCollideFeature) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        features.status,
        features.body_size,
        features.body_hash,
        features.redirect_target.clone().unwrap_or_default(),
        features.cert_domains.join(","),
        features.title.clone().unwrap_or_default(),
        features.keywords.join(",")
    )
}

fn policy_blocked_reason(error: &str) -> String {
    format!(
        "{error}；目标被内网/URL 策略拦截，如确需测试内网目标，请将目标加入允许的范围（项目范围的网段/域名或目标允许列表）后再试"
    )
}

fn is_scope_error(error: &str) -> bool {
    error.starts_with("out of scope")
}

fn is_policy_error(error: &str) -> bool {
    error.starts_with("blocked by policy")
}

fn build_feature_request_headers(header: Option<(&str, &str)>) -> Vec<(String, String)> {
    match header {
        Some((name, value)) => vec![(name.to_string(), value.to_string())],
        None => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn probe_feature(
    ip: IpAddr,
    scheme: &str,
    port: u16,
    method: &str,
    path: &str,
    header: Option<(&str, &str)>,
    scope: Option<&ScopePolicy>,
    policy: &BrowserPolicyConfig,
    options: &HostCollideOptions,
    rate_limiter: &RateLimiter,
) -> Result<HostCollideFeature, String> {
    let url = build_url(scheme, ip, port, path);
    let headers = build_feature_request_headers(header);
    let rate_key = format!("hostcollide:{}:{}", url_host(ip), port);
    let resp = cancel::race(
        options.cancel_flag.as_ref(),
        scoped_http_request(
            method,
            &url,
            &headers,
            policy,
            scope,
            &[],
            options.timeout_ms,
            options.max_body_bytes,
            Some(rate_limiter),
            Some(&rate_key),
            false,
        ),
    )
    .await
    .map_err(|_| cancel::CANCELLED.to_string())?
    .map_err(|err| {
        if cancel::is_cancelled(options.cancel_flag.as_ref()) {
            cancel::CANCELLED.to_string()
        } else {
            err
        }
    })?;
    if cancel::is_cancelled(options.cancel_flag.as_ref()) {
        return Err(cancel::CANCELLED.to_string());
    }
    Ok(feature_from_response(method, &resp))
}

fn asset_candidate_hosts(
    assets: &AssetStore,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> Vec<String> {
    let filter = AssetFilter {
        project_id: project_id.map(str::to_string),
        session_id: session_id.map(str::to_string),
        limit: 100_000,
        ..Default::default()
    };
    let (nodes, _) = assets.list(&filter);
    let mut hosts: Vec<String> = Vec::new();
    for node in nodes {
        if !matches!(node.kind, AssetKind::Domain | AssetKind::Subdomain) {
            continue;
        }
        let host = node
            .value
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if valid_hostname(&host) && !hosts.contains(&host) {
            hosts.push(host);
            if hosts.len() >= MAX_ASSET_CANDIDATE_HOSTS {
                break;
            }
        }
    }
    hosts
}

fn write_hit_assets(
    assets: &AssetStore,
    groups: &[HostCollideGroup],
    project_id: Option<&str>,
    session_id: Option<&str>,
    queried_at: u64,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> usize {
    let mut written: HashSet<u64> = HashSet::new();
    for group in groups {
        if cancel::is_cancelled(cancel_flag) {
            break;
        }
        for host in &group.hosts {
            if cancel::is_cancelled(cancel_flag) {
                break;
            }
            let group_matches: Vec<&HostCollideMatch> = group
                .matches
                .iter()
                .filter(|m| &m.host == host)
                .collect();
            let headers: Vec<String> = group_matches
                .iter()
                .map(|m| m.header.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let paths: Vec<String> = group_matches
                .iter()
                .map(|m| m.path.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let methods: Vec<String> = group_matches
                .iter()
                .map(|m| m.method.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let summary = format!(
                "HOST 碰撞命中：{} {}://{}:{} status {}",
                group.target, group.scheme, host, group.port, group.features.status
            );
            let mut attributes = Map::new();
            attributes.insert("target".to_string(), json!(group.target));
            attributes.insert("ip".to_string(), json!(group.ip));
            address_policy::mark_internal_ip_attribute(&mut attributes, &group.ip);
            attributes.insert("scheme".to_string(), json!(group.scheme));
            attributes.insert("port".to_string(), json!(group.port));
            attributes.insert("status".to_string(), json!(group.features.status));
            attributes.insert("body_size".to_string(), json!(group.features.body_size));
            attributes.insert("body_hash".to_string(), json!(group.features.body_hash));
            attributes.insert(
                "redirect_target".to_string(),
                json!(group.features.redirect_target),
            );
            attributes.insert("cert_domains".to_string(), json!(group.features.cert_domains));
            attributes.insert("title".to_string(), json!(group.features.title));
            attributes.insert("keywords".to_string(), json!(group.features.keywords));
            attributes.insert(
                "baseline_status".to_string(),
                json!(group.baseline.status),
            );
            attributes.insert("differences".to_string(), json!(group.differences));
            attributes.insert("headers".to_string(), json!(headers));
            attributes.insert("paths".to_string(), json!(paths));
            attributes.insert("methods".to_string(), json!(methods));
            attributes.insert(
                "baseline".to_string(),
                serde_json::to_value(&group.baseline).unwrap_or(Value::Null),
            );
            attributes.insert(
                "features".to_string(),
                serde_json::to_value(&group.features).unwrap_or(Value::Null),
            );
            let draft = AssetDraft::new(
                AssetKind::VirtualHost,
                host.clone(),
                AssetSourceRecord {
                    source: AssetSource::HostCollision,
                    detail: Some("host_collide".to_string()),
                    queried_at,
                    summary,
                },
            )
            .with_owner(project_id.map(str::to_string), session_id.map(str::to_string))
            .with_label(host.clone())
            .with_attributes(attributes)
            .with_seen_at(queried_at);
            if let Some(node) = assets.upsert(draft) {
                written.insert(node.id);
            }
        }
    }
    written.len()
}

/// Run a full HOST collision scan. Returns the grouped hits, skip/error explanations and writes
/// each hit virtual host to the asset store with `AssetSource::HostCollision`.
pub async fn run_host_collide(
    ctx: HostCollideContext,
    options: HostCollideOptions,
    progress: Option<HostCollideProgressCallback>,
) -> Result<HostCollideResult, String> {
    let queried_at = now_unix_ms();
    let max_requests = options
        .max_requests
        .clamp(1, MAX_REQUESTS_LIMIT);
    let timeout_ms = if options.timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        options.timeout_ms.clamp(200, MAX_TIMEOUT_MS)
    };
    let rate_per_sec = if options.rate_per_sec.is_finite() && options.rate_per_sec > 0.0 {
        options.rate_per_sec
    } else {
        DEFAULT_RATE_LIMIT_PER_SEC
    };
    let ports: Vec<u16> = if options.ports.is_empty() {
        DEFAULT_PORTS.to_vec()
    } else {
        let mut p: Vec<u16> = options.ports.iter().copied().filter(|port| *port > 0).collect();
        p.sort_unstable();
        p.dedup();
        p
    };
    let paths: Vec<String> = if options.paths.is_empty() {
        DEFAULT_PATHS.iter().map(|p| p.to_string()).collect()
    } else {
        let mut out: Vec<String> = Vec::new();
        for raw in &options.paths {
            let path = normalize_probe_path(raw)?;
            if !out.contains(&path) {
                out.push(path);
            }
        }
        out
    };
    let options = HostCollideOptions {
        ports: ports.clone(),
        paths: paths.clone(),
        max_requests,
        timeout_ms,
        rate_per_sec,
        ..options
    };

    if options.targets.is_empty() {
        return Err("`targets` is required (a non-empty list of IPs or domains)".to_string());
    }

    // Parse + dedup targets while preserving order.
    let mut parsed_targets: Vec<HostCollideTarget> = Vec::new();
    let mut target_labels: Vec<String> = Vec::new();
    for raw in &options.targets {
        let parsed = parse_host_collide_target(raw)?;
        let label = match &parsed {
            HostCollideTarget::Ip(ip) => ip.to_string(),
            HostCollideTarget::Domain(domain) => domain.clone(),
        };
        if !parsed_targets.contains(&parsed) {
            parsed_targets.push(parsed);
            target_labels.push(label);
        }
    }
    let mut extra_hosts: Vec<String> = Vec::new();
    for raw in &options.hosts {
        let host = normalize_extra_host(raw)?;
        if !extra_hosts.contains(&host) {
            extra_hosts.push(host);
        }
    }
    let mut target_domains: Vec<String> = Vec::new();
    let mut target_ips_literal: Vec<IpAddr> = Vec::new();
    for parsed in &parsed_targets {
        match parsed {
            HostCollideTarget::Domain(domain) => {
                if !target_domains.contains(domain) {
                    target_domains.push(domain.clone());
                }
            }
            HostCollideTarget::Ip(ip) => {
                if !target_ips_literal.contains(ip) {
                    target_ips_literal.push(*ip);
                }
            }
        }
    }
    let asset_hosts = asset_candidate_hosts(
        &ctx.assets,
        ctx.project_id.as_deref(),
        ctx.session_id.as_deref(),
    );

    let rate_limiter = Arc::new(RateLimiter::new(rate_per_sec));
    let scope_enforced = ctx.scope.as_ref().is_some_and(|s| s.is_enforced());
    let mut skipped: Vec<HostCollideSkipped> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut skipped_keys: HashSet<String> = HashSet::new();
    let mut push_skipped = |target: &str, reason: String| {
        let key = format!("{target}\u{1f}{reason}");
        if skipped_keys.insert(key) {
            skipped.push(HostCollideSkipped {
                target: target.to_string(),
                reason,
            });
        }
    };

    // Resolve in-scope target domains first; their resolved IPs are authorized by the scope
    // rule "IP resolved from an in-scope domain".
    let mut target_domain_ips: HashSet<IpAddr> = HashSet::new();
    let mut resolved_domains: Vec<(String, Vec<IpAddr>)> = Vec::new();
    for domain in &target_domains {
        if is_cancelled(&options) {
            break;
        }
        if scope_enforced
            && !ctx
                .scope
                .as_ref()
                .is_some_and(|scope| scope.host_in_scope(domain))
        {
            push_skipped(
                domain,
                format!("out of scope: domain `{domain}` is not in the authorized scope"),
            );
            continue;
        }
        match resolve_domain_ips(
            domain,
            &options,
            Arc::clone(&rate_limiter),
            &ctx.policy,
            options.cancel_flag.as_ref(),
        )
        .await
        {
            Ok(ips) if !ips.is_empty() => {
                target_domain_ips.extend(ips.iter().copied());
                resolved_domains.push((domain.clone(), ips));
            }
            Ok(_) => push_skipped(
                domain,
                format!("cannot resolve domain `{domain}`: no IP addresses found"),
            ),
            Err(err) if cancel::is_cancel_error(&err) || is_cancelled(&options) => break,
            Err(err) => push_skipped(
                domain,
                format!("cannot resolve domain `{domain}`: {err}"),
            ),
        }
    }

    // Authorize literal IP targets: explicit CIDR/domain IP in scope, or resolved from an
    // in-scope domain (target domain, collected asset domain, or an exact scope domain rule).
    let mut derived_ip_cache: Option<HashSet<IpAddr>> = None;
    let mut authorized_literal_ips: Vec<IpAddr> = Vec::new();
    for ip in &target_ips_literal {
        if is_cancelled(&options) {
            break;
        }
        let ip_text = ip.to_string();
        let allowed_directly = !scope_enforced
            || ctx
                .scope
                .as_ref()
                .is_some_and(|scope| scope.host_in_scope(&ip_text));
        let mut allowed = allowed_directly || target_domain_ips.contains(ip);
        if !allowed && scope_enforced {
            if derived_ip_cache.is_none() {
                let mut derived: HashSet<IpAddr> = HashSet::new();
                let mut candidates: Vec<String> = Vec::new();
                if let Some(scope) = ctx.scope.as_ref() {
                    for host in scope_rule_hostnames(scope) {
                        if !candidates.contains(&host) {
                            candidates.push(host);
                        }
                    }
                }
                for host in &asset_hosts {
                    if candidates.len() >= MAX_SCOPE_DERIVE_DOMAINS {
                        break;
                    }
                    if ctx
                        .scope
                        .as_ref()
                        .is_some_and(|scope| scope.host_in_scope(host))
                        && !candidates.contains(host)
                    {
                        candidates.push(host.clone());
                    }
                }
                for host in candidates {
                    if is_cancelled(&options) {
                        break;
                    }
                    if let Ok(ips) = resolve_domain_ips(
                        &host,
                        &options,
                        Arc::clone(&rate_limiter),
                        &ctx.policy,
                        options.cancel_flag.as_ref(),
                    )
                    .await
                    {
                        derived.extend(ips);
                    }
                    if is_cancelled(&options) {
                        break;
                    }
                }
                derived_ip_cache = Some(derived);
            }
            allowed = derived_ip_cache
                .as_ref()
                .is_some_and(|set| set.contains(ip));
            if !allowed {
                push_skipped(
                    &ip_text,
                    format!(
                        "out of scope: IP `{ip}` is not in an authorized CIDR and is not resolved from an in-scope domain"
                    ),
                );
                continue;
            }
        }
        if allowed_directly || target_domain_ips.contains(ip) || allowed {
            authorized_literal_ips.push(*ip);
        }
    }
    if is_cancelled(&options) {
        warnings.push("HOST 碰撞已取消，结果为已完成的探测".to_string());
        return Ok(HostCollideResult {
            ok: true,
            targets: target_labels,
            ips: Vec::new(),
            requests_sent: 0,
            max_requests,
            truncated: false,
            cancelled: true,
            group_count: 0,
            groups: Vec::new(),
            baselines: Vec::new(),
            skipped,
            errors: Vec::new(),
            warnings,
            assets_written: 0,
            queried_at,
        });
    }

    // Build unique target sites (dedup by IP; prefer the first target label).
    let scope_ref = ctx.scope.as_ref();
    let mut sites: Vec<TargetSite> = Vec::new();
    let mut site_ips: HashSet<IpAddr> = HashSet::new();
    for (domain, ips) in &resolved_domains {
        for ip in ips {
            if site_ips.insert(*ip) {
                sites.push(TargetSite {
                    target: domain.clone(),
                    ip: *ip,
                    scope: scope_with_ip(scope_ref, *ip),
                });
            }
        }
    }
    for ip in authorized_literal_ips {
        if site_ips.insert(ip) {
            sites.push(TargetSite {
                target: ip.to_string(),
                ip,
                scope: scope_with_ip(scope_ref, ip),
            });
        }
    }

    if sites.is_empty() {
        let result = HostCollideResult {
            ok: true,
            targets: target_labels,
            ips: Vec::new(),
            requests_sent: 0,
            max_requests,
            truncated: false,
            cancelled: is_cancelled(&options),
            group_count: 0,
            groups: Vec::new(),
            baselines: Vec::new(),
            skipped,
            errors: Vec::new(),
            warnings,
            assets_written: 0,
            queried_at,
        };
        if let Some(cb) = progress.as_ref() {
            cb(HostCollideProgress {
                done: 0,
                total: 0,
                message: "没有可探测的目标".to_string(),
            });
        }
        return Ok(result);
    }

    let site_ips_vec: Vec<IpAddr> = sites.iter().map(|site| site.ip).collect();
    let authorized_target_domains: Vec<String> = resolved_domains
        .iter()
        .map(|(domain, _)| domain.clone())
        .collect();
    // Build dictionary + built-in common prefix candidate hosts (`<word>.<base>`), project
    // dictionary words before global dictionary words.
    const MAX_DICTIONARY_HOSTS: usize = 2_000;
    let mut dictionary_bases: Vec<String> = authorized_target_domains.clone();
    for host in &asset_hosts {
        if !dictionary_bases.contains(host) {
            dictionary_bases.push(host.clone());
        }
    }
    let mut dictionary_words = super::dictionary::candidate_dictionary_words(ctx.project_id.as_deref());
    for prefix in super::brute::BUILTIN_PREFIXES {
        if !dictionary_words.iter().any(|w| w == prefix) {
            dictionary_words.push((*prefix).to_string());
        }
    }
    let mut extra_hosts_for_candidates = extra_hosts.clone();
    'dict_hosts: for word in &dictionary_words {
        for base in &dictionary_bases {
            if extra_hosts_for_candidates.len() >= extra_hosts.len() + MAX_DICTIONARY_HOSTS {
                break 'dict_hosts;
            }
            let host = format!("{word}.{base}");
            if normalize_extra_host(&host).is_ok() && !extra_hosts_for_candidates.contains(&host) {
                extra_hosts_for_candidates.push(host);
            }
        }
    }
    let candidate_hosts = generate_candidate_hosts(
        &authorized_target_domains,
        &site_ips_vec,
        &asset_hosts,
        &extra_hosts_for_candidates,
        &ports,
    );

    // Estimate total planned requests (baseline + candidate combinations, capped by max_requests).
    let baseline_per_site = ports.len() * HTTP_METHODS.len() * paths.len();
    let candidate_per_host = HEADER_VARIANTS.len() * HTTP_METHODS.len() * paths.len() * ports.len();
    let planned_total = sites
        .len()
        .saturating_mul(baseline_per_site)
        .saturating_add(
            candidate_hosts
                .len()
                .saturating_mul(candidate_per_host)
                .saturating_mul(sites.len()),
        );
    let progress_total = planned_total.min(max_requests);
    let report_progress = |done: usize, total: usize, message: &str| {
        if let Some(cb) = progress.as_ref() {
            cb(HostCollideProgress {
                done: done.min(total),
                total,
                message: message.to_string(),
            });
        }
    };
    report_progress(0, progress_total, "正在准备默认站点基线");

    let mut requests_sent = 0usize;
    let mut truncated = false;
    let mut cancelled = false;
    let mut errors: Vec<HostCollideError> = Vec::new();
    let mut dropped_errors = 0usize;
    let push_error = |entry: HostCollideError, errors: &mut Vec<HostCollideError>, dropped: &mut usize| {
        if errors.len() < MAX_ERRORS_RETAINED {
            errors.push(entry);
        } else {
            *dropped += 1;
        }
    };

    let mut baseline_map: HashMap<BaselineKey, HostCollideFeature> = HashMap::new();
    let mut baselines_out: Vec<HostCollideBaseline> = Vec::new();
    let mut pending_matches: Vec<(String, HostCollideMatch)> = Vec::new();

    'sites: for site in &sites {
        for &port in &ports {
            let scheme = scheme_for_port(port);
            let mut port_blocked = false;
            for &method in &HTTP_METHODS {
                if port_blocked {
                    break;
                }
                for path in &paths {
                    if cancelled || is_cancelled(&options) {
                        cancelled = true;
                        break 'sites;
                    }
                    if requests_sent >= max_requests {
                        truncated = true;
                        break 'sites;
                    }
                    let key = BaselineKey {
                        ip: site.ip,
                        port,
                        scheme: scheme.to_string(),
                        method: method.to_string(),
                        path: path.clone(),
                    };
                    requests_sent += 1;
                    let outcome = probe_feature(
                        site.ip,
                        scheme,
                        port,
                        method,
                        path,
                        None,
                        site.scope.as_ref(),
                        &ctx.policy,
                        &options,
                        rate_limiter.as_ref(),
                    )
                    .await;
                    match outcome {
                        Ok(features) => {
                            baseline_map.insert(key, features.clone());
                            baselines_out.push(HostCollideBaseline {
                                ip: site.ip.to_string(),
                                scheme: scheme.to_string(),
                                port,
                                method: method.to_string(),
                                path: path.clone(),
                                features,
                            });
                        }
                        Err(err) => {
                            if cancel::is_cancel_error(&err) || is_cancelled(&options) {
                                cancelled = true;
                                break 'sites;
                            }
                            if is_policy_error(&err) {
                                push_skipped(&site.target, policy_blocked_reason(&err));
                                // Skip only this target/site; subsequent targets must still be
                                // probed even when this one is blocked by the private/URL policy.
                                continue 'sites;
                            }
                            if is_scope_error(&err) {
                                push_skipped(&site.target, err);
                                // Port/scheme not allowed for this host; skip remaining
                                // baseline/candidate requests for this port.
                                baseline_map.retain(|k, _| {
                                    !(k.ip == site.ip && k.port == port)
                                });
                                warnings.push(format!(
                                    "跳过 {} {}://{}:{} 的探测（超出授权范围）",
                                    site.target, scheme, site.ip, port
                                ));
                                port_blocked = true;
                                break;
                            }
                            push_error(
                                HostCollideError {
                                    target: site.target.clone(),
                                    host: None,
                                    header: None,
                                    url: Some(build_url(scheme, site.ip, port, path)),
                                    message: err,
                                },
                                &mut errors,
                                &mut dropped_errors,
                            );
                        }
                    }
                    report_progress(requests_sent, progress_total, "正在获取默认站点基线");
                }
            }
            if port_blocked {
                continue;
            }
            // If the first baseline for this site/port failed, skip candidates for it.
            let port_has_baseline = baseline_map
                .keys()
                .any(|k| k.ip == site.ip && k.port == port);
            if !port_has_baseline {
                continue;
            }
            // Candidate requests for this site/port.
            for host in &candidate_hosts {
                for &variant in &HEADER_VARIANTS {
                    for &method in &HTTP_METHODS {
                        for path in &paths {
                            if cancelled || is_cancelled(&options) {
                                cancelled = true;
                                break 'sites;
                            }
                            let key = BaselineKey {
                                ip: site.ip,
                                port,
                                scheme: scheme.to_string(),
                                method: method.to_string(),
                                path: path.clone(),
                            };
                            let Some(baseline_features) = baseline_map.get(&key) else {
                                continue;
                            };
                            if requests_sent >= max_requests {
                                truncated = true;
                                break 'sites;
                            }
                            requests_sent += 1;
                            let outcome = probe_feature(
                                site.ip,
                                scheme,
                                port,
                                method,
                                path,
                                Some((variant, host.as_str())),
                                site.scope.as_ref(),
                                &ctx.policy,
                                &options,
                                rate_limiter.as_ref(),
                            )
                            .await;
                            match outcome {
                                Ok(features) => {
                                    let differences =
                                        diff_host_features(baseline_features, &features);
                                    if !differences.is_empty() {
                                        let match_entry = HostCollideMatch {
                                            target: site.target.clone(),
                                            ip: site.ip.to_string(),
                                            host: host.clone(),
                                            header: variant.to_string(),
                                            scheme: scheme.to_string(),
                                            port,
                                            method: method.to_string(),
                                            path: path.clone(),
                                            url: build_url(scheme, site.ip, port, path),
                                            features: features.clone(),
                                            baseline: baseline_features.clone(),
                                            differences: differences.clone(),
                                        };
                                        let group_key = format!(
                                            "{}\u{1f}{}\u{1f}{}\u{1f}{}",
                                            site.ip,
                                            scheme,
                                            port,
                                            feature_signature(&features)
                                        );
                                        // Stash matches for grouping after the loops.
                                        pending_matches.push((group_key, match_entry));
                                    }
                                }
                                Err(err) => {
                                    if cancel::is_cancel_error(&err) || is_cancelled(&options) {
                                        cancelled = true;
                                        break 'sites;
                                    }
                                    push_error(
                                        HostCollideError {
                                            target: site.target.clone(),
                                            host: Some(host.clone()),
                                            header: Some(variant.to_string()),
                                            url: Some(build_url(scheme, site.ip, port, path)),
                                            message: err,
                                        },
                                        &mut errors,
                                        &mut dropped_errors,
                                    );
                                }
                            }
                            report_progress(requests_sent, progress_total, "正在探测候选 Host");
                        }
                    }
                }
            }
        }
    }
    if dropped_errors > 0 {
        warnings.push(format!("另有 {dropped_errors} 个请求错误未列出"));
    }
    if truncated {
        warnings.push(format!(
            "已达到最大请求数上限 {max_requests}，剩余探测已跳过"
        ));
    }
    if cancelled {
        warnings.push("HOST 碰撞已取消，结果为已完成的探测".to_string());
    }

    // Group matches by (ip, scheme, port, response feature signature).
    let mut groups: Vec<HostCollideGroup> = Vec::new();
    let mut group_index: HashMap<String, usize> = HashMap::new();
    for (group_key, match_entry) in pending_matches {
        let index = match group_index.get(&group_key) {
            Some(index) => *index,
            None => {
                let index = groups.len();
                group_index.insert(group_key, index);
                groups.push(HostCollideGroup {
                    target: match_entry.target.clone(),
                    ip: match_entry.ip.clone(),
                    scheme: match_entry.scheme.clone(),
                    port: match_entry.port,
                    features: match_entry.features.clone(),
                    baseline: match_entry.baseline.clone(),
                    differences: match_entry.differences.clone(),
                    hosts: Vec::new(),
                    headers: Vec::new(),
                    matches: Vec::new(),
                });
                index
            }
        };
        let group = &mut groups[index];
        if !group.hosts.contains(&match_entry.host) {
            group.hosts.push(match_entry.host.clone());
        }
        if !group.headers.contains(&match_entry.header) {
            group.headers.push(match_entry.header.clone());
        }
        for difference in &match_entry.differences {
            if !group.differences.contains(difference) {
                group.differences.push(difference.clone());
            }
        }
        group.matches.push(match_entry);
    }
    report_progress(requests_sent, progress_total, "正在写入资产结果");
    let assets_written = if cancelled || is_cancelled(&options) {
        0
    } else {
        write_hit_assets(
            &ctx.assets,
            &groups,
            ctx.project_id.as_deref(),
            ctx.session_id.as_deref(),
            queried_at,
            options.cancel_flag.as_ref(),
        )
    };
    if !groups.is_empty() && !cancelled && !is_cancelled(&options) {
        let mut matched_hosts: Vec<String> = Vec::new();
        for group in &groups {
            for host in &group.hosts {
                if !matched_hosts.contains(host) {
                    matched_hosts.push(host.clone());
                }
            }
        }
        for root in &authorized_target_domains {
            let subset: Vec<String> = matched_hosts
                .iter()
                .filter(|host| {
                    let lower = host.to_ascii_lowercase();
                    lower == *root || lower.ends_with(&format!(".{root}"))
                })
                .cloned()
                .collect();
            if !subset.is_empty() {
                let _ = super::dictionary::record_extraction(
                    ctx.project_id.as_deref(),
                    root,
                    &subset,
                    "host_collision",
                    options.auto_add_dictionary,
                );
            }
        }
    }
    report_progress(requests_sent, progress_total, "完成");

    Ok(HostCollideResult {
        ok: true,
        targets: target_labels,
        ips: sites.iter().map(|site| site.ip.to_string()).collect(),
        requests_sent,
        max_requests,
        truncated,
        cancelled,
        group_count: groups.len(),
        groups,
        baselines: baselines_out,
        skipped,
        errors,
        warnings,
        assets_written,
        queried_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::browser::policy::BrowserPolicyConfig;
    use crate::scope::ScopePolicy;
    use crate::{assets::AssetStoreConfig};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::Response;

    fn local_policy() -> BrowserPolicyConfig {
        BrowserPolicyConfig {
            block_private: false,
            ..Default::default()
        }
    }

    struct TestServer {
        addr: SocketAddr,
        handle: tokio::task::JoinHandle<()>,
        requests: Arc<std::sync::Mutex<Vec<(String, String, String, String)>>>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    /// Local HTTP server capturing (method, path, host_header, x_forwarded_host/x_host).
    async fn start_server<F>(handler: F) -> TestServer
    where
        F: Fn(&str, &str, &str, &str) -> (u16, String, Vec<(String, String)>)
            + Send
            + Sync
            + 'static,
    {
        start_server_on("127.0.0.1:0", handler).await
    }

    async fn start_server_on<F>(bind: &str, handler: F) -> TestServer
    where
        F: Fn(&str, &str, &str, &str) -> (u16, String, Vec<(String, String)>)
            + Send
            + Sync
            + 'static,
    {
        let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let rec = Arc::clone(&requests);
        let handler = Arc::new(handler);
        let app = Router::new().fallback(
            move |method: axum::http::Method,
                  uri: axum::http::Uri,
                  headers: HeaderMap,
                  _body: Body| {
                let rec = Arc::clone(&rec);
                let handler = Arc::clone(&handler);
                async move {
                    let method_s = method.as_str().to_string();
                    let path = uri.path().to_string();
                    let host = headers
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let xfh = headers
                        .get("x-forwarded-host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let xh = headers
                        .get("x-host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    rec.lock().unwrap().push((
                        method_s.clone(),
                        path.clone(),
                        host.clone(),
                        format!("{xfh}|{xh}"),
                    ));
                    let (status, body, extra) = handler(&method_s, &path, &host, &format!("{xfh}|{xh}"));
                    let mut builder = Response::builder()
                        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8");
                    for (k, v) in extra {
                        builder = builder.header(k, v);
                    }
                    if method_s == "HEAD" {
                        builder.body(Body::empty()).unwrap()
                    } else {
                        builder.body(Body::from(body)).unwrap()
                    }
                }
            },
        );
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        TestServer { addr, handle, requests }
    }

    fn context(scope: Option<ScopePolicy>) -> (TempDir, HostCollideContext, Arc<AssetStore>) {
        let dir = TempDir::new("assets-host-collide");
        let assets = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        let ctx = HostCollideContext {
            assets: Arc::clone(&assets),
            policy: local_policy(),
            scope,
            project_id: Some("proj-a".to_string()),
            session_id: Some("sess-a".to_string()),
        };
        (dir, ctx, assets)
    }

    fn options(target: &str, port: u16, host: &str) -> HostCollideOptions {
        HostCollideOptions {
            targets: vec![target.to_string()],
            hosts: vec![host.to_string()],
            ports: vec![port],
            paths: vec!["/".to_string()],
            max_requests: 500,
            timeout_ms: 2_000,
            rate_per_sec: 1_000.0,
            ..Default::default()
        }
    }

    #[test]
    fn candidate_generation_covers_assets_ports_ips_and_extra_hosts() {
        let ips = vec![
            "10.0.0.5".parse::<IpAddr>().unwrap(),
            "2001:db8::1".parse::<IpAddr>().unwrap(),
        ];
        let hosts = generate_candidate_hosts(
            &["example.test".to_string()],
            &ips,
            &["api.example.test".to_string()],
            &["extra.example.test".to_string()],
            &[80, 8080],
        );
        for expected in [
            "extra.example.test",
            "example.test",
            "example.test:8080",
            "api.example.test",
            "api.example.test:80",
            "10.0.0.5:80",
            "10.0.0.5:8080",
            "[2001:db8::1]:8080",
        ] {
            assert!(hosts.iter().any(|h| h == expected), "missing {expected}: {hosts:?}");
        }
        assert_eq!(hosts.iter().filter(|h| *h == "example.test").count(), 1);
    }

    #[test]
    fn target_and_path_validation() {
        assert_eq!(
            parse_host_collide_target("Example.COM.").unwrap(),
            HostCollideTarget::Domain("example.com".into())
        );
        assert_eq!(
            parse_host_collide_target("127.0.0.1").unwrap(),
            HostCollideTarget::Ip("127.0.0.1".parse().unwrap())
        );
        assert_eq!(
            parse_host_collide_target("localhost").unwrap(),
            HostCollideTarget::Domain("localhost".into())
        );
        assert!(parse_host_collide_target("http://example.com").is_err());
        assert!(parse_host_collide_target("not a host").is_err());
        assert!(normalize_extra_host("evil\r\nX: y").is_err());
        assert!(normalize_extra_host("https://a.test/").is_err());
        assert_eq!(normalize_probe_path("admin").unwrap(), "/admin");
        assert!(normalize_probe_path("/a b").is_err());
    }

    #[test]
    fn feature_diff_covers_all_compared_signals() {
        let base = HostCollideFeature {
            status: 200,
            body_size: 10,
            body_hash: "aaa".into(),
            redirect_target: None,
            cert_domains: vec!["default.test".into()],
            title: Some("Default".into()),
            keywords: vec!["home".into()],
        };
        assert!(diff_host_features(&base, &base).is_empty());
        let mut status = base.clone();
        status.status = 403;
        let diff = diff_host_features(&base, &status);
        assert!(diff.iter().any(|d| d.contains("status: 200 -> 403")), "{diff:?}");
        assert!(diff.iter().any(|d| d.contains("status_auth: 403")), "{diff:?}");
        let mut size = base.clone();
        size.body_size = 20;
        assert!(diff_host_features(&base, &size).iter().any(|d| d.starts_with("body_size")));
        let mut hash = base.clone();
        hash.body_hash = "bbb".into();
        assert!(diff_host_features(&base, &hash).iter().any(|d| d == "body_hash"));
        let mut redirect = base.clone();
        redirect.redirect_target = Some("https://login.test/".into());
        assert!(diff_host_features(&base, &redirect).iter().any(|d| d.starts_with("redirect:")));
        let mut cert = base.clone();
        cert.cert_domains = vec!["admin.test".into()];
        assert!(diff_host_features(&base, &cert).iter().any(|d| d.starts_with("cert_domains")));
        let mut title = base.clone();
        title.title = Some("Admin".into());
        assert!(diff_host_features(&base, &title).iter().any(|d| d.starts_with("title:")));
        let mut keywords = base.clone();
        keywords.keywords = vec!["admin".into()];
        assert!(diff_host_features(&base, &keywords).iter().any(|d| d.starts_with("keywords")));
    }

    #[test]
    fn certificate_san_and_cn_extraction() {
        // Minimal DER: Certificate -> TBSCertificate -> [3] Extensions -> SAN dNSName.
        fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if value.len() < 128 {
                out.push(value.len() as u8);
            } else {
                let mut len = value.len();
                let mut bytes = Vec::new();
                while len > 0 {
                    bytes.push((len & 0xff) as u8);
                    len >>= 8;
                }
                bytes.reverse();
                out.push(0x80 | bytes.len() as u8);
                out.extend_from_slice(&bytes);
            }
            out.extend_from_slice(value);
            out
        }
        let san_dns = tlv(0x82, b"Admin.Example.Test");
        let san_seq = tlv(0x30, &san_dns);
        let oid_san = tlv(0x06, &[0x55, 0x1d, 0x11]);
        let octet = tlv(0x04, &san_seq);
        let ext = tlv(0x30, &[oid_san, octet].concat());
        let exts = tlv(0x30, &ext);
        let ext_wrapper = tlv(0xA3, &exts);
        let tbs = tlv(0x30, &ext_wrapper);
        let cert = tlv(0x30, &[tbs.clone(), tlv(0x30, &[])].concat());
        assert_eq!(extract_certificate_domains(&cert), vec!["admin.example.test"]);
        assert!(extract_certificate_domains(b"not der").is_empty());
        assert!(extract_certificate_domains(&[]).is_empty());
    }

    #[test]
    fn title_and_keywords_extraction() {
        let html = r#"<html><head><title>  Admin   Panel </title>
            <meta content="admin, login; internal" name="keywords"></head></html>"#;
        assert_eq!(extract_title(html).as_deref(), Some("Admin Panel"));
        assert_eq!(extract_keywords(html), vec!["admin", "login", "internal"]);
        assert!(extract_title("<html></html>").is_none());
    }

    #[tokio::test]
    async fn detects_host_xfh_xhost_methods_paths_and_groups_identical_feature_hosts() {
        let server = start_server(|method, path, host, forwarded| {
            let host_only = host.split(':').next().unwrap_or(host);
            let fwd = forwarded.split('|').next().unwrap_or("");
            let xh = forwarded.split('|').nth(1).unwrap_or("");
            let candidate = if host_only == "a.collide.test"
                || fwd == "a.collide.test"
                || xh == "a.collide.test"
            {
                Some("a.collide.test")
            } else if host_only == "b.collide.test"
                || fwd == "b.collide.test"
                || xh == "b.collide.test"
            {
                Some("b.collide.test")
            } else if host_only == "admin.collide.test"
                || fwd == "admin.collide.test"
                || xh == "admin.collide.test"
            {
                Some("admin.collide.test")
            } else {
                None
            };
            match candidate {
                None => {
                    if path == "/admin" && method == "GET" {
                        (200, "<title>Default Admin</title>default".into(), vec![])
                    } else if path == "/login" {
                        (302, "".into(), vec![("Location".to_string(), "https://default.test/login".into())])
                    } else {
                        (200, "<title>Default</title>default".into(), vec![])
                    }
                }
                Some("a.collide.test") | Some("b.collide.test") => {
                    if path == "/admin" && method == "GET" {
                        (401, "<title>Secret</title>auth required".into(), vec![])
                    } else {
                        let body = "<title>Secret</title>auth required";
                        (401, body.into(), vec![])
                    }
                }
                Some("admin.collide.test") => {
                    (302, "".into(), vec![("Location".to_string(), "https://admin.collide.test/login".into())])
                }
                _ => (200, "default".into(), vec![]),
            }
        })
        .await;
        let (_dir, ctx, assets) = context(Some(ScopePolicy {
            domains: vec!["collide.test".into(), "*.collide.test".into()],
            cidrs: vec!["127.0.0.0/8".into()],
            ..Default::default()
        }));
        let port = server.addr.port();
        let opts = HostCollideOptions {
            targets: vec![server.addr.ip().to_string()],
            hosts: vec![
                "a.collide.test".into(),
                "b.collide.test".into(),
                "admin.collide.test".into(),
            ],
            ports: vec![port],
            paths: vec!["/".into(), "/admin".into()],
            max_requests: 500,
            timeout_ms: 2_000,
            rate_per_sec: 1_000.0,
            ..Default::default()
        };
        let result = run_host_collide(ctx, opts, None).await.unwrap();
        assert!(result.requests_sent > 0);
        // All three header variants were attempted for some candidate.
        let requests = server.requests.lock().unwrap().clone();
        assert!(requests.iter().any(|r| r.0 == "GET" && r.2.split(':').next() == Some("a.collide.test")));
        assert!(requests.iter().any(|r| r.3.contains("a.collide.test")), "{requests:?}");
        assert!(requests.iter().any(|r| r.0 == "HEAD"));
        assert!(requests.iter().any(|r| r.1 == "/admin"));
        assert!(requests.iter().any(|r| r.3.split('|').nth(1) == Some("a.collide.test")), "{requests:?}");
        // a and b share the exact same custom response -> one group with both hosts; admin -> another.
        let admin_group = result
            .groups
            .iter()
            .find(|g| g.hosts.contains(&"admin.collide.test".to_string()))
            .expect("admin group");
        assert!(admin_group
            .differences
            .iter()
            .any(|d| d.starts_with("redirect:")));
        let ab_group = result
            .groups
            .iter()
            .find(|g| g.hosts.contains(&"a.collide.test".to_string()))
            .expect("a group");
        assert!(ab_group.hosts.contains(&"b.collide.test".to_string()), "{:?}", ab_group.hosts);
        assert!(ab_group.differences.iter().any(|d| d.contains("401")), "{:?}", ab_group.differences);
        // Hit sites written as VirtualHost assets with project/session ownership.
        assert!(result.assets_written >= 2);
        let (nodes, _) = assets.list(&AssetFilter {
            project_id: Some("proj-a".into()),
            session_id: Some("sess-a".into()),
            limit: 100,
            ..Default::default()
        });
        let host_nodes: Vec<_> = nodes
            .iter()
            .filter(|n| n.kind == AssetKind::VirtualHost)
            .collect();
        assert!(host_nodes.iter().any(|n| n.value == "a.collide.test"));
        assert!(host_nodes.iter().any(|n| n.value == "admin.collide.test"));
        assert!(host_nodes.iter().all(|n| n.sources.iter().any(|s| s.source == AssetSource::HostCollision)));
        assert!(host_nodes.iter().any(|n| n.project_id.as_deref() == Some("proj-a")
            && n.session_id.as_deref() == Some("sess-a")));
    }

    #[tokio::test]
    async fn out_of_scope_target_is_skipped_without_requests() {
        let server = start_server(|_, _, _, _| (200, "ok".into(), vec![])).await;
        let (_dir, ctx, _assets) = context(Some(ScopePolicy {
            domains: vec!["allowed.test".into()],
            ..Default::default()
        }));
        let mut opts = options(&server.addr.ip().to_string(), server.addr.port(), "x.allowed.test");
        opts.hosts = vec![];
        let result = run_host_collide(ctx, opts, None).await.unwrap();
        assert_eq!(result.requests_sent, 0);
        assert_eq!(result.group_count, 0);
        assert!(result.skipped.iter().any(|s| s.target == server.addr.ip().to_string()
            && s.reason.contains("out of scope")), "{:?}", result.skipped);
        assert_eq!(server.requests.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn private_target_blocked_by_policy_is_reported_with_hint() {
        let server = start_server(|_, _, _, _| (200, "ok".into(), vec![])).await;
        let dir = TempDir::new("assets-host-collide-policy");
        let assets = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        let ctx = HostCollideContext {
            assets,
            // Default policy blocks loopback/private.
            policy: BrowserPolicyConfig::default(),
            scope: Some(ScopePolicy {
                cidrs: vec!["127.0.0.0/8".into()],
                ..Default::default()
            }),
            project_id: None,
            session_id: None,
        };
        let opts = options(&server.addr.ip().to_string(), server.addr.port(), "x.allowed.test");
        let result = run_host_collide(ctx, opts, None).await.unwrap();
        assert!(result.requests_sent > 0, "baseline attempt should be counted");
        assert!(result.groups.is_empty());
        let skipped = result
            .skipped
            .iter()
            .find(|s| s.target == server.addr.ip().to_string())
            .expect("skipped entry");
        assert!(skipped.reason.contains("blocked by policy"), "{}", skipped.reason);
        assert!(skipped.reason.contains("允许"), "{}", skipped.reason);
        assert_eq!(server.requests.lock().unwrap().len(), 0);
        let _ = dir;
    }

    #[tokio::test]
    async fn policy_blocked_target_does_not_stop_subsequent_targets() {
        let server = start_server_on("0.0.0.0:0", |_, _, _, _| (200, "ok".into(), vec![])).await;
        let dir = TempDir::new("assets-host-collide-policy-continue");
        let assets = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        let ctx = HostCollideContext {
            assets,
            // Exact allowlist only opens 127.0.0.2; 127.0.0.1 stays blocked by block_private.
            policy: BrowserPolicyConfig {
                allow_domains: vec!["127.0.0.2".into()],
                block_private: true,
                ..Default::default()
            },
            scope: Some(ScopePolicy {
                cidrs: vec!["127.0.0.0/8".into()],
                ..Default::default()
            }),
            project_id: None,
            session_id: None,
        };
        let opts = HostCollideOptions {
            targets: vec!["127.0.0.1".into(), "127.0.0.2".into()],
            hosts: Vec::new(),
            ports: vec![server.addr.port()],
            paths: vec!["/".into()],
            max_requests: 100,
            timeout_ms: 2_000,
            rate_per_sec: 1_000.0,
            ..Default::default()
        };
        let result = run_host_collide(ctx, opts, None).await.unwrap();
        let skipped = result
            .skipped
            .iter()
            .find(|s| s.target == "127.0.0.1")
            .expect("first target skipped by policy");
        assert!(skipped.reason.contains("blocked by policy"), "{}", skipped.reason);
        assert!(
            !result.skipped.iter().any(|s| s.target == "127.0.0.2"),
            "second target must not be skipped: {:?}",
            result.skipped
        );
        let requests = server.requests.lock().unwrap().clone();
        assert!(
            !requests.is_empty(),
            "second target must still be probed after the first is policy-blocked: {result:?}"
        );
        let _ = dir;
    }

    #[tokio::test]
    async fn rate_limit_is_enforced_between_requests() {
        let server = start_server(|_, _, _, _| (200, "ok".into(), vec![])).await;
        let (_dir, ctx, _assets) = context(None);
        let mut opts = options(&server.addr.ip().to_string(), server.addr.port(), "a.test");
        opts.hosts = vec![];
        opts.paths = vec!["/".into()];
        opts.paths.truncate(1);
        opts.ports = vec![server.addr.port()];
        // 2 paths x 2 methods = 4 baseline requests; plus candidate Host IP:port etc. Use a
        // distinct host list with 1 extra host so we can measure spacing.
        opts.hosts = vec!["a.test".into()];
        opts.rate_per_sec = 5.0; // 200ms interval per target
        opts.max_requests = 8;
        let start = std::time::Instant::now();
        let result = run_host_collide(ctx, opts, None).await.unwrap();
        let elapsed = start.elapsed();
        assert!(result.requests_sent >= 4, "{result:?}");
        // 4 requests spaced 200ms apart needs at least ~600ms.
        assert!(elapsed >= Duration::from_millis(550), "elapsed {elapsed:?} requests={}", result.requests_sent);
    }

    #[tokio::test]
    async fn host_headers_fork_and_fallback_redirects_and_title_detection() {
        let server = start_server(|_method, _path, host, forwarded| {
            let host_only = host.split(':').next().unwrap_or(host);
            let fwd = forwarded.split('|').next().unwrap_or("");
            if host_only == "title.collide.test" || fwd == "title.collide.test" {
                (
                    200,
                    "<html><head><title>Custom Title</title><meta name=\"keywords\" content=\"alpha,beta\"></head><body>different body</body></html>".into(),
                    vec![],
                )
            } else {
                (200, "<html><head><title>Default Title</title></head></html>".into(), vec![])
            }
        })
        .await;
        let (_dir, ctx, _assets) = context(None);
        let opts = HostCollideOptions {
            targets: vec![server.addr.ip().to_string()],
            hosts: vec!["title.collide.test".into()],
            ports: vec![server.addr.port()],
            paths: vec!["/".into()],
            max_requests: 50,
            timeout_ms: 2_000,
            rate_per_sec: 1_000.0,
            ..Default::default()
        };
        let result = run_host_collide(ctx, opts, None).await.unwrap();
        let group = result
            .groups
            .iter()
            .find(|g| g.hosts.contains(&"title.collide.test".to_string()))
            .expect("title group");
        assert!(group.differences.iter().any(|d| d.contains("title:")), "{:?}", group.differences);
        assert!(group.differences.iter().any(|d| d.contains("keywords")), "{:?}", group.differences);
        assert_eq!(group.features.title.as_deref(), Some("Custom Title"));
        assert_eq!(group.features.keywords, vec!["alpha", "beta"]);
    }

    #[tokio::test]
    async fn cancel_flag_stops_run_and_marks_cancelled() {
        let server = start_server(|_, _, _, _| (200, "ok".into(), vec![])).await;
        let (_dir, ctx, _assets) = context(None);
        let flag = Arc::new(AtomicBool::new(true));
        let mut opts = options(&server.addr.ip().to_string(), server.addr.port(), "a.test");
        opts.cancel_flag = Some(flag);
        opts.hosts = vec!["a.test".into()];
        opts.paths = vec!["/".into(), "/admin".into()];
        let result = run_host_collide(ctx, opts, None).await.unwrap();
        assert!(result.cancelled);
        assert_eq!(result.requests_sent, 0);
        assert!(result.warnings.iter().any(|w| w.contains("取消")));
        assert_eq!(server.requests.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn hidden_body_difference_triggers_hash_hit() {
        let server = start_server(|_method, _path, host, _forwarded| {
            if host.split(':').next() == Some("hash.collide.test") {
                (200, "same length A".into(), vec![])
            } else {
                (200, "same length B".into(), vec![])
            }
        })
        .await;
        let (_dir, ctx, _assets) = context(None);
        let opts = HostCollideOptions {
            targets: vec![server.addr.ip().to_string()],
            hosts: vec!["hash.collide.test".into()],
            ports: vec![server.addr.port()],
            paths: vec!["/".into()],
            max_requests: 50,
            timeout_ms: 2_000,
            rate_per_sec: 1_000.0,
            ..Default::default()
        };
        let result = run_host_collide(ctx, opts, None).await.unwrap();
        assert!(result.groups.iter().any(|g| g.hosts.contains(&"hash.collide.test".to_string())
            && g.differences.iter().any(|d| d == "body_hash")));
    }

    #[tokio::test]
    async fn cancel_aborts_inflight_slow_request_promptly() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_clone = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                accepted_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                });
            }
        });
        let flag = Arc::new(AtomicBool::new(false));
        let mut opts = options("127.0.0.1", addr.port(), "a.test");
        opts.ports = vec![addr.port()];
        opts.hosts = vec![];
        opts.paths = vec!["/".into()];
        opts.timeout_ms = 5_000;
        opts.rate_per_sec = 1_000.0;
        opts.max_requests = 1;
        opts.cancel_flag = Some(Arc::clone(&flag));
        let (_dir, ctx, assets) = context(None);
        let trigger = Arc::clone(&flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            trigger.store(true, Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        let result = run_host_collide(ctx, opts, None).await.unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1500),
            "cancel should abort request promptly: {elapsed:?}"
        );
        assert!(result.cancelled);
        assert_eq!(result.assets_written, 0);
        assert!(result.groups.is_empty());
        let (_, total) = assets.list(&AssetFilter {
            project_id: None,
            limit: 20,
            ..Default::default()
        });
        assert_eq!(total, 0);
        assert!(accepted.load(Ordering::SeqCst) >= 1, "request should have started before cancel");
        server.abort();
    }
}
