//! Domain report collection: DNS / certificate transparency / existing data sources,
//! wildcard baseline comparison, domain status classification, and Whois lookup.
//!
//! All outbound HTTP(S) requests go through [`scoped_http_get`], which validates every redirect
//! hop against [`crate::browser::policy`] (pinned to the validated IPs) and, for direct target
//! requests, the project [`ScopePolicy`]. Third-party public-data sources (certificate
//! transparency, mapping platforms, company info) are allowed for out-of-scope targets per the
//! spec (§0.2) but still pass the URL/SSRF policy; direct target probes are only issued for
//! in-scope domains.

use super::{
    AssetDraft, AssetKind, AssetSource, AssetSourceRecord, AssetStore, DEFAULT_QUERY_BUDGET,
    DEFAULT_RATE_LIMIT_PER_SEC, DomainSource, address_policy, all_domain_sources, cancel, now_unix_ms,
    try_consume_query_budget,
};
use crate::browser::policy::{BrowserPolicyConfig, resolve_url_for_connect_async};
use crate::fetch::http::{CHROME_UA, decode_text};
use crate::scope::ScopePolicy;
use async_trait::async_trait;
use base64::Engine as _;
use regex::Regex;
use reqwest::header::{ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, LOCATION, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use url::Url;

const MAX_HTTP_REDIRECTS: usize = 10;
const DEFAULT_TIMEOUT_MS: u64 = 8_000;
/// Minimum timeout for the certificate transparency query: crt.sh commonly takes 15-20s for a
/// large domain, so the short default request timeout caused the CT source to return 0 rows.
const CT_MIN_TIMEOUT_MS: u64 = 45_000;
const DEFAULT_MAX_DOMAINS: usize = 5_000;
/// crt.sh JSON responses for large domains can exceed 4 MiB (thousands of certificate rows);
/// keep a generous body cap so the JSON is not truncated mid-document.
const MAX_CT_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_WHOIS_BYTES: usize = 64 * 1024;
const MAX_PROBE_BODY_BYTES: usize = 64 * 1024;
const MAX_EXISTING_SCRIPTS: usize = 200;
const MAX_TXT_RECORD_BYTES: usize = 4096;
const DEFAULT_CRT_BASE: &str = "https://crt.sh";
/// Fixed official certificate transparency host(s) treated as trusted third-party public
/// sources (exact host match, https only). Only applied while the default `https://crt.sh`
/// base URL is in effect; an overridden `crt_base_url` (local mock or custom endpoint) always
/// goes through the full project scope check on every hop.
pub(crate) const CRT_TRUSTED_HOSTS: &[&str] = &["crt.sh"];
const DEFAULT_WHOIS_SERVER: &str = "whois.iana.org:43";
/// Fixed official IANA registration-data (RDAP) host treated as a trusted third-party public
/// source. The trusted-host exemption only applies to encrypted `https` requests whose host
/// exactly equals this list (see `scoped_http_get`); raw TCP port-43 Whois is not encrypted and
/// therefore never receives the trusted-host exemption. IANA's public RDAP endpoint is the
/// official machine-readable successor to Whois and is queried over HTTPS when the project
/// scope does not explicitly authorize the plain Whois server.
pub(crate) const WHOIS_TRUSTED_HOSTS: &[&str] = &["rdap.iana.org"];
const WHOIS_RDAP_TIMEOUT_MS: u64 = 10_000;
const MAX_WHOIS_RDAP_BYTES: usize = 512 * 1024;

// ---------------------------------------------------------------------------
// Rate limiter (per-target token interval, default 20 req/s)
// ---------------------------------------------------------------------------

/// Simple per-target async rate limiter: each key gets slots spaced `1 / rate_per_sec`.
pub struct RateLimiter {
    rate_per_sec: f64,
    next_allowed: StdMutex<HashMap<String, Instant>>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter").field("rate_per_sec", &self.rate_per_sec).finish()
    }
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64) -> Self {
        let rate = if rate_per_sec.is_finite() && rate_per_sec > 0.0 {
            rate_per_sec
        } else {
            DEFAULT_RATE_LIMIT_PER_SEC
        };
        Self {
            rate_per_sec: rate,
            next_allowed: StdMutex::new(HashMap::new()),
        }
    }

    pub fn rate_per_sec(&self) -> f64 {
        self.rate_per_sec
    }

    /// Wait until the next request slot for `key` is available.
    pub async fn acquire(&self, key: &str) {
        let interval = Duration::from_secs_f64(1.0 / self.rate_per_sec.max(0.000_001));
        let wait = {
            let mut guard = self.next_allowed.lock().unwrap_or_else(|p| p.into_inner());
            if guard.len() > 2048 {
                guard.clear();
            }
            let now = Instant::now();
            let slot = guard
                .get(key)
                .copied()
                .map(|next| next.max(now))
                .unwrap_or(now);
            guard.insert(key.to_string(), slot + interval);
            slot.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Scoped HTTP helper (policy + optional scope on every redirect hop, pinned IPs)
// ---------------------------------------------------------------------------

/// Response of [`scoped_http_get`] / [`scoped_http_request`].
#[derive(Debug, Clone)]
pub struct ScopedHttpResponse {
    pub status: u16,
    pub final_url: String,
    pub content_type: String,
    pub text: String,
    pub truncated: bool,
    /// Lowercased response header names mapped to comma-joined values.
    pub headers: BTreeMap<String, String>,
    /// Raw captured response body byte length (up to `max_bytes`).
    pub body_len: usize,
    /// SHA-256 hex of the captured raw response body bytes.
    pub body_sha256: String,
    /// DER-encoded leaf certificate for HTTPS responses when TLS info is available.
    pub tls_cert_der: Option<Vec<u8>>,
}

/// Redact all query-string values (and userinfo) from a URL for logs / error messages. Used so
/// credential-bearing URLs (e.g. `apikey=...`) never leak into errors or model-visible text.
pub fn redact_url_query(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            if url.query().is_some() {
                let pairs: Vec<(String, String)> = url
                    .query_pairs()
                    .map(|(k, _)| (k.to_string(), "REDACTED".to_string()))
                    .collect();
                url.query_pairs_mut().clear().extend_pairs(pairs);
            }
            url.to_string()
        }
        Err(_) => match raw.split_once('?') {
            Some((base, _)) => format!("{base}?REDACTED"),
            None => raw.to_string(),
        },
    }
}

fn build_pinned_client(
    url: &Url,
    addrs: &[SocketAddr],
    timeout: Duration,
    connect_timeout: Duration,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent(CHROME_UA)
        .timeout(timeout)
        .connect_timeout(connect_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(true)
        .no_proxy()
        .gzip(true);
    if let Some(host) = url.host_str() {
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        if bare_host.parse::<IpAddr>().is_err() && !addrs.is_empty() {
            builder = builder.resolve_to_addrs(host, addrs);
        }
    }
    builder
        .build()
        .map_err(|err| format!("failed to build pinned HTTP client: {}", err.without_url()))
}

/// Per-hop scope check for [`scoped_http_request`]: every hop (the initial request and each
/// redirect target) must first pass [`ScopePolicy::check_url`]. When the project scope rejects
/// the URL, only an `https` URL whose host *exactly* matches one of `trusted_hosts` (fixed
/// official third-party hosts hard-coded by the caller, e.g. `["crt.sh"]`) is allowed through;
/// every other out-of-scope host — including any redirect target — is rejected with an error.
/// Only consulted while the caller's `scope` is enforced.
fn check_scope_hop(
    url: &Url,
    scope: &ScopePolicy,
    trusted_hosts: &[&str],
    redirect: bool,
) -> Result<(), String> {
    match scope.check_url(url.as_str()) {
        Ok(()) => Ok(()),
        Err(err) => {
            let trusted = url.scheme().eq_ignore_ascii_case("https")
                && url.host_str().is_some_and(|host| {
                    let host = host.trim().trim_matches(['[', ']']);
                    trusted_hosts.iter().any(|allowed| {
                        let allowed = allowed.trim().trim_matches(['[', ']']);
                        !allowed.is_empty() && allowed.eq_ignore_ascii_case(host)
                    })
                });
            if trusted {
                Ok(())
            } else if redirect {
                Err(format!("out of scope on redirect: {err}"))
            } else {
                Err(format!("out of scope: {err}"))
            }
        }
    }
}

/// Policy-checked, rate-limited HTTP GET with manual redirect handling. When `scope` is
/// enforced, both the initial URL and every redirect target must pass `scope.check_url`
/// (except fixed `trusted_hosts` over https, see [`check_scope_hop`]).
/// Every hop is resolved once and pinned for the connection (`resolve_url_for_connect_async`).
#[allow(clippy::too_many_arguments)]
pub async fn scoped_http_get(
    url: &str,
    headers: &[(String, String)],
    policy: &BrowserPolicyConfig,
    scope: Option<&ScopePolicy>,
    trusted_hosts: &[&str],
    timeout_ms: u64,
    max_bytes: usize,
    rate_limiter: Option<&RateLimiter>,
    rate_key: Option<&str>,
) -> Result<ScopedHttpResponse, String> {
    scoped_http_request(
        "GET",
        url,
        headers,
        policy,
        scope,
        trusted_hosts,
        timeout_ms,
        max_bytes,
        rate_limiter,
        rate_key,
        true,
    )
    .await
}

/// Policy-checked, rate-limited HTTP request supporting `GET` / `HEAD`. When `scope` is
/// enforced, the initial URL and every redirect hop (when `follow_redirects` is true) must pass
/// `scope.check_url` — including the fixed `trusted_hosts` exception (https + exact host match,
/// see [`check_scope_hop`]). Every hop is resolved once and pinned for the connection
/// (`resolve_url_for_connect_async`). When `follow_redirects` is false a 3xx response is
/// returned as-is together with its `Location` header (used by HOST collision comparison).
#[allow(clippy::too_many_arguments)]
pub async fn scoped_http_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    policy: &BrowserPolicyConfig,
    scope: Option<&ScopePolicy>,
    trusted_hosts: &[&str],
    timeout_ms: u64,
    max_bytes: usize,
    rate_limiter: Option<&RateLimiter>,
    rate_key: Option<&str>,
    follow_redirects: bool,
) -> Result<ScopedHttpResponse, String> {
    let method_token = reqwest::Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
        .map_err(|err| format!("invalid HTTP method `{method}`: {err}"))?;
    if method_token != reqwest::Method::GET && method_token != reqwest::Method::HEAD {
        return Err(format!(
            "blocked by policy: HTTP method `{}` is not allowed (only GET and HEAD are permitted)",
            method.trim()
        ));
    }
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let connect_timeout = timeout.min(Duration::from_secs(10));
    let mut current = Url::parse(url).map_err(|e| format!("invalid URL `{}`: {e}", redact_url_query(url)))?;
    if current.scheme() != "http" && current.scheme() != "https" {
        return Err(format!(
            "blocked by policy: scheme `{}` is not allowed (only http and https are permitted)",
            current.scheme()
        ));
    }
    let mut redirects = 0usize;
    loop {
        if current.scheme() != "http" && current.scheme() != "https" {
            return Err(format!(
                "blocked by policy on redirect: scheme `{}` is not allowed",
                current.scheme()
            ));
        }
        if let Some(scope) = scope
            && scope.is_enforced()
        {
            check_scope_hop(&current, scope, trusted_hosts, redirects > 0)?;
        }
        let addrs = resolve_url_for_connect_async(current.as_str(), policy)
            .await
            .map_err(|reason| {
                if redirects == 0 {
                    format!("blocked by policy: {reason}")
                } else {
                    format!("blocked by policy on redirect: {reason}")
                }
            })?;
        if let Some(limiter) = rate_limiter {
            let key = rate_key
                .map(str::to_string)
                .or_else(|| current.host_str().map(str::to_string))
                .unwrap_or_else(|| "default".to_string());
            limiter.acquire(&key).await;
        }
        let client = build_pinned_client(&current, &addrs, timeout, connect_timeout)?;
        let mut header_map = reqwest::header::HeaderMap::new();
        header_map.insert(
            ACCEPT,
            reqwest::header::HeaderValue::from_static("application/json,text/plain,*/*;q=0.5"),
        );
        header_map.insert(
            ACCEPT_LANGUAGE,
            reqwest::header::HeaderValue::from_static("en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7"),
        );
        header_map.insert(USER_AGENT, reqwest::header::HeaderValue::from_static(CHROME_UA));
        for (k, v) in headers {
            if let (Ok(name), Ok(val)) = (
                reqwest::header::HeaderName::from_bytes(k.as_bytes()),
                reqwest::header::HeaderValue::from_str(v),
            ) {
                header_map.insert(name, val);
            }
        }
        let mut resp = client
            .request(method_token.clone(), current.clone())
            .headers(header_map)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "request failed for {}: {}",
                    redact_url_query(current.as_str()),
                    e.without_url()
                )
            })?;
        let status = resp.status().as_u16();
        if follow_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            {
                if redirects >= MAX_HTTP_REDIRECTS {
                    return Err(format!(
                        "too many redirects (max {MAX_HTTP_REDIRECTS}) for {}",
                        redact_url_query(url)
                    ));
                }
                let next = current
                    .join(&location)
                    .map_err(|e| format!("invalid redirect location: {e}"))?;
                if next.scheme() != "http" && next.scheme() != "https" {
                    return Err(format!(
                        "blocked by policy on redirect: scheme `{}` is not allowed",
                        next.scheme()
                    ));
                }
                current = next;
                redirects += 1;
                continue;
            }
        }
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let mut response_headers: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in resp.headers().iter() {
            let key = name.as_str().to_ascii_lowercase();
            let val = value.to_str().unwrap_or("").to_string();
            response_headers
                .entry(key)
                .and_modify(|existing| {
                    if !existing.is_empty() {
                        existing.push_str(", ");
                    }
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
        let tls_cert_der = resp
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|info| info.peer_certificate())
            .map(|der| der.to_vec());
        let mut body: Vec<u8> = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            format!(
                "failed reading {}: {}",
                redact_url_query(current.as_str()),
                e.without_url()
            )
        })? {
            if body.len().saturating_add(chunk.len()) > max_bytes {
                let remain = max_bytes.saturating_sub(body.len());
                body.extend_from_slice(&chunk[..remain]);
                truncated = true;
                break;
            }
            body.extend_from_slice(&chunk);
        }
        let body_sha256 = {
            let digest = Sha256::digest(&body);
            let mut out = String::with_capacity(digest.len() * 2);
            for byte in digest {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "{byte:02x}");
            }
            out
        };
        let text = decode_text(&body, &content_type);
        return Ok(ScopedHttpResponse {
            status,
            final_url: current.to_string(),
            content_type,
            text,
            truncated,
            headers: response_headers,
            body_len: body.len(),
            body_sha256,
            tls_cert_der,
        });
    }
}

// ---------------------------------------------------------------------------
// Domain source context & options
// ---------------------------------------------------------------------------

/// Something that can probe a domain over HTTP(S) and report the HTTP status code. The default
/// implementation routes through [`scoped_http_get`] with the project scope + policy on every
/// hop; tests can inject a counting/fake prober via [`DomainCollectOptions::probe`].
#[async_trait]
pub trait HttpProber: Send + Sync {
    async fn probe(&self, domain: &str, ctx: &DomainSourceContext) -> Result<u16, String>;
}

/// Options for one domain collection run. Credentials / endpoints of external sources
/// (mapping platforms, company info) are read by those modules themselves; tests can point the
/// built-in DNS / CT / Whois sources at local mock services here.
#[derive(Clone)]
pub struct DomainCollectOptions {
    /// Source ids to run (empty = all built-in + registered sources).
    pub sources: Vec<String>,
    /// Classify domains with HTTP probes (only for in-scope domains; out-of-scope domains stay
    /// `dns_only` without any direct request).
    pub status_probe: bool,
    /// Run the Whois lookup for the apex domain.
    pub whois: bool,
    pub timeout_ms: u64,
    pub rate_per_sec: f64,
    pub max_domains: usize,
    /// Query budget for sources with per-run quotas (mapping platforms, default 100).
    pub query_budget: usize,
    /// DNS resolver override (`ip:port`); defaults to the system resolver.
    pub dns_resolver: Option<SocketAddr>,
    /// Certificate transparency base URL override (default `https://crt.sh`).
    pub crt_base_url: Option<String>,
    /// Whois server override (`host` or `host:port`); defaults to IANA referral.
    pub whois_server: Option<String>,
    /// Random label used for the wildcard-baseline query (tests can pin it).
    pub wildcard_random_label: Option<String>,
    /// HTTP prober override (tests).
    pub probe: Option<Arc<dyn HttpProber>>,
    /// Whether extracted dictionary words are written to the dictionary (default true).
    pub auto_add_dictionary: bool,
    /// Whether this run records dictionary extractions at all (default true; full collection
    /// disables it here because its dedicated dictionary step records aggregated words).
    pub extract_dictionary: bool,
    /// Optional task id attached to structured logs written by this run.
    pub task_id: Option<String>,
}

impl std::fmt::Debug for DomainCollectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainCollectOptions")
            .field("sources", &self.sources)
            .field("status_probe", &self.status_probe)
            .field("whois", &self.whois)
            .field("timeout_ms", &self.timeout_ms)
            .field("rate_per_sec", &self.rate_per_sec)
            .field("max_domains", &self.max_domains)
            .field("query_budget", &self.query_budget)
            .field("dns_resolver", &self.dns_resolver)
            .field("crt_base_url", &self.crt_base_url)
            .field("whois_server", &self.whois_server)
            .finish()
    }
}

impl Default for DomainCollectOptions {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            status_probe: true,
            whois: true,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            rate_per_sec: DEFAULT_RATE_LIMIT_PER_SEC,
            max_domains: DEFAULT_MAX_DOMAINS,
            query_budget: DEFAULT_QUERY_BUDGET,
            dns_resolver: None,
            crt_base_url: None,
            whois_server: None,
            wildcard_random_label: None,
            probe: None,
            auto_add_dictionary: true,
            extract_dictionary: true,
            task_id: None,
        }
    }
}

/// Everything a [`DomainSource`] needs for one collection run.
pub struct DomainSourceContext {
    pub target_domain: String,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub scope: Option<Arc<ScopePolicy>>,
    pub policy: BrowserPolicyConfig,
    pub traffic: Option<Arc<crate::traffic::TrafficStore>>,
    pub assets: Arc<AssetStore>,
    pub options: DomainCollectOptions,
    pub rate_limiter: Arc<RateLimiter>,
    pub query_budget: Arc<AtomicUsize>,
    pub cancel_flag: Option<Arc<AtomicBool>>,
}

impl std::fmt::Debug for DomainSourceContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainSourceContext")
            .field("target_domain", &self.target_domain)
            .field("project_id", &self.project_id)
            .field("session_id", &self.session_id)
            .field("scope_enforced", &self.scope.as_ref().is_some_and(|s| s.is_enforced()))
            .field("options", &self.options)
            .finish()
    }
}

impl DomainSourceContext {
    /// Consume one query from the per-run budget (returns `false` once exhausted).
    pub fn try_consume_query(&self) -> bool {
        try_consume_query_budget(&self.query_budget)
    }

    pub fn is_cancelled(&self) -> bool {
        cancel::is_cancelled(self.cancel_flag.as_ref())
    }

    /// Resolve the DNS server for this run and validate its address against the URL safety
    /// policy (explicitly configured resolvers also honor `block_private`; cloud metadata /
    /// management addresses are always rejected).
    pub fn checked_resolver(&self) -> Result<Option<SocketAddr>, String> {
        resolver_for_options_checked(self.options.dns_resolver, &self.policy)
    }

    /// Whether a direct HTTP request to `host` is allowed by the effective project scope.
    pub fn host_in_scope(&self, host: &str) -> bool {
        match self.scope.as_deref() {
            Some(scope) if scope.is_enforced() => scope.host_in_scope(host),
            _ => true,
        }
    }

    /// Policy-checked, rate-limited GET for a source. The project scope is enforced on every
    /// hop (initial request and each redirect). `trusted_hosts` is an optional fixed list of
    /// official third-party hosts (https + exact host name) that may still be queried while out
    /// of the project scope; it only applies to third-party public-data queries
    /// (`direct_target=false`). Direct target requests (`direct_target=true`) never receive a
    /// trusted-host exemption and are always checked strictly against the project scope.
    pub async fn http_get(
        &self,
        url: &str,
        headers: &[(String, String)],
        direct_target: bool,
        trusted_hosts: &[&str],
        max_bytes: usize,
    ) -> Result<ScopedHttpResponse, String> {
        self.http_get_with_timeout(
            url,
            headers,
            direct_target,
            trusted_hosts,
            max_bytes,
            self.options.timeout_ms,
        )
        .await
    }

    /// Same as [`DomainSourceContext::http_get`] with an explicit per-request timeout (used by
    /// slow third-party sources such as crt.sh).
    pub async fn http_get_with_timeout(
        &self,
        url: &str,
        headers: &[(String, String)],
        direct_target: bool,
        trusted_hosts: &[&str],
        max_bytes: usize,
        timeout_ms: u64,
    ) -> Result<ScopedHttpResponse, String> {
        let scope = self.scope.as_deref();
        let trusted: &[&str] = if direct_target { &[] } else { trusted_hosts };
        cancel::race(
            self.cancel_flag.as_ref(),
            scoped_http_get(
                url,
                headers,
                &self.policy,
                scope,
                trusted,
                timeout_ms,
                max_bytes,
                Some(&self.rate_limiter),
                None,
            ),
        )
        .await
        .unwrap_or_else(|_| Err(cancel::CANCELLED.to_string()))
    }
}

/// One domain candidate returned by a [`DomainSource`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainCandidate {
    pub domain: String,
    pub source: AssetSource,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub attributes: Map<String, Value>,
    /// IPs already known from the source (optional; the collector still verifies via DNS).
    #[serde(default)]
    pub resolved_ips: Vec<String>,
}

impl DomainCandidate {
    pub fn new(domain: impl Into<String>, source: AssetSource) -> Self {
        Self {
            domain: domain.into(),
            source,
            detail: None,
            summary: String::new(),
            attributes: Map::new(),
            resolved_ips: Vec::new(),
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = summary.into();
        self
    }
}

// ---------------------------------------------------------------------------
// DNS wire client (A / AAAA / MX / TXT / NS)
// ---------------------------------------------------------------------------

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_NS: u16 = 2;
const DNS_TYPE_MX: u16 = 15;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_AAAA: u16 = 28;

#[derive(Debug, Default)]
struct DnsResponse {
    rcode: u8,
    ips: Vec<String>,
    hostnames: Vec<String>,
    txt: Vec<String>,
}

fn encode_dns_name(name: &str, out: &mut Vec<u8>) {
    for label in name.trim().trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            continue;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
}

fn read_dns_name(msg: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut idx = start;
    let mut next_idx = start;
    let mut jumped = false;
    let mut hops = 0usize;
    loop {
        if idx >= msg.len() {
            return Err("dns name out of bounds".to_string());
        }
        let len = msg[idx] as usize;
        if len == 0 {
            if !jumped {
                next_idx = idx + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if idx + 1 >= msg.len() {
                return Err("dns pointer out of bounds".to_string());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | msg[idx + 1] as usize;
            if !jumped {
                next_idx = idx + 2;
                jumped = true;
            }
            hops += 1;
            if hops > 32 || ptr >= msg.len() {
                return Err("dns pointer loop".to_string());
            }
            idx = ptr;
            continue;
        }
        if idx + 1 + len > msg.len() {
            return Err("dns label out of bounds".to_string());
        }
        let label = String::from_utf8_lossy(&msg[idx + 1..idx + 1 + len]).to_string();
        labels.push(label);
        idx += 1 + len;
        if !jumped {
            next_idx = idx;
        }
    }
    Ok((labels.join(".").to_ascii_lowercase(), next_idx))
}

fn parse_dns_response(msg: &[u8], expected_id: u16, qtype: u16) -> Result<DnsResponse, String> {
    if msg.len() < 12 {
        return Err("short DNS response".to_string());
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    if id != expected_id {
        return Err("DNS response id mismatch".to_string());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS packet is not a response".to_string());
    }
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut idx = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(msg, idx)?;
        idx = next + 4;
        if idx > msg.len() {
            return Err("DNS question out of bounds".to_string());
        }
    }
    let mut out = DnsResponse { rcode, ..Default::default() };
    for _ in 0..ancount {
        let (_, next) = read_dns_name(msg, idx)?;
        idx = next;
        if idx + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[idx], msg[idx + 1]]);
        let class = u16::from_be_bytes([msg[idx + 2], msg[idx + 3]]);
        let rdlen = u16::from_be_bytes([msg[idx + 8], msg[idx + 9]]) as usize;
        idx += 10;
        if idx + rdlen > msg.len() {
            break;
        }
        let rdata = &msg[idx..idx + rdlen];
        if class == 1 {
            match rtype {
                DNS_TYPE_A if rtype == qtype && rdlen == 4 => {
                    out.ips.push(IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]]).to_string());
                }
                DNS_TYPE_AAAA if rtype == qtype && rdlen == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    out.ips.push(IpAddr::from(octets).to_string());
                }
                DNS_TYPE_MX if rtype == qtype && rdlen >= 3 => {
                    if let Ok((name, _)) = read_dns_name(&msg[..idx + rdlen], idx + 2) {
                        out.hostnames.push(name);
                    }
                }
                DNS_TYPE_NS if rtype == qtype => {
                    if let Ok((name, _)) = read_dns_name(&msg[..idx + rdlen], idx) {
                        out.hostnames.push(name);
                    }
                }
                DNS_TYPE_TXT if rtype == qtype => {
                    let mut pos = 0usize;
                    let mut text = String::new();
                    while pos < rdata.len() {
                        let len = rdata[pos] as usize;
                        pos += 1;
                        if pos + len > rdata.len() || text.len() + len > MAX_TXT_RECORD_BYTES {
                            break;
                        }
                        text.push_str(&String::from_utf8_lossy(&rdata[pos..pos + len]));
                        pos += len;
                    }
                    if !text.is_empty() {
                        out.txt.push(text);
                    }
                }
                _ => {}
            }
        }
        idx += rdlen;
    }
    Ok(out)
}

async fn dns_query(
    server: SocketAddr,
    name: &str,
    qtype: u16,
    timeout: Duration,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<DnsResponse, String> {
    if address_policy::is_metadata_ip(server.ip()) {
        return Err(format!(
            "DNS resolver `{server}` is a cloud metadata / link-local management address and is blocked"
        ));
    }
    if cancel::is_cancelled(cancel_flag) {
        return Err(cancel::CANCELLED.to_string());
    }
    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
    let id = (NEXT_ID.fetch_add(1, Ordering::SeqCst) & 0xFFFF) as u16;
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    encode_dns_name(name, &mut packet);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN

    let bind_addr = if server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("DNS socket bind failed: {e}"))?;
    socket
        .connect(server)
        .await
        .map_err(|e| format!("DNS connect failed: {e}"))?;
    cancel::race(cancel_flag, socket.send(&packet))
        .await
        .map_err(|_| cancel::CANCELLED.to_string())?
        .map_err(|e| format!("DNS send failed: {e}"))?;
    let mut buf = vec![0u8; 4096];
    let received = cancel::race(
        cancel_flag,
        tokio::time::timeout(timeout.max(Duration::from_millis(200)), socket.recv(&mut buf)),
    )
    .await
    .map_err(|_| cancel::CANCELLED.to_string())?;
    let n = received
        .map_err(|_| format!("DNS query timed out for {name}"))?
        .map_err(|e| format!("DNS receive failed: {e}"))?;
    parse_dns_response(&buf[..n], id, qtype)
}

fn explicit_env_dns_server() -> Option<SocketAddr> {
    std::env::var("OXSY_DNS_SERVER")
        .ok()
        .and_then(|raw| raw.trim().parse::<SocketAddr>().ok())
}

fn system_dns_server() -> Option<SocketAddr> {
    if let Some(addr) = explicit_env_dns_server() {
        return Some(addr);
    }
    let content = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    for line in content.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("nameserver") else { continue };
        let addr = rest.trim().split_whitespace().next().unwrap_or("");
        if let Ok(ip) = addr.parse::<IpAddr>() {
            return Some(SocketAddr::new(ip, 53));
        }
    }
    None
}

/// Resolve the DNS server for a run: explicit override, then `OXSY_DNS_SERVER`, then the
/// system `/etc/resolv.conf` nameserver.
pub fn resolver_for_options(dns_resolver: Option<SocketAddr>) -> Option<SocketAddr> {
    dns_resolver.or_else(system_dns_server)
}

/// Resolve and validate the DNS resolver against the URL safety policy. Cloud metadata /
/// management addresses are always rejected; explicitly configured resolvers also honor
/// `block_private`. The system resolver read from `/etc/resolv.conf` (often a private WSL
/// gateway address such as 10.255.255.254) is only checked for metadata addresses so default
/// system resolution keeps working.
pub fn resolver_for_options_checked(
    dns_resolver: Option<SocketAddr>,
    policy: &BrowserPolicyConfig,
) -> Result<Option<SocketAddr>, String> {
    let explicit = dns_resolver.is_some() || explicit_env_dns_server().is_some();
    let Some(server) = resolver_for_options(dns_resolver) else {
        return Ok(None);
    };
    address_policy::validate_resolver_address(server, policy, explicit)?;
    Ok(Some(server))
}

/// Resolve A + AAAA records for `domain` through `server`, rate-limited per resolver.
pub async fn resolve_ips_via(
    server: SocketAddr,
    domain: &str,
    timeout: Duration,
    rate_limiter: Arc<RateLimiter>,
) -> Result<Vec<String>, String> {
    resolve_ips_via_cancellable(server, domain, timeout, rate_limiter, None).await
}

/// Cancellable variant of [`resolve_ips_via`]: aborts waiting for the rate limiter, the UDP
/// send and the response as soon as `cancel_flag` is set.
pub async fn resolve_ips_via_cancellable(
    server: SocketAddr,
    domain: &str,
    timeout: Duration,
    rate_limiter: Arc<RateLimiter>,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<Vec<String>, String> {
    if cancel::is_cancelled(cancel_flag) {
        return Err(cancel::CANCELLED.to_string());
    }
    let mut ips: Vec<String> = Vec::new();
    let mut last_err: Option<String> = None;
    for qtype in [DNS_TYPE_A, DNS_TYPE_AAAA] {
        if cancel::is_cancelled(cancel_flag) {
            return Err(cancel::CANCELLED.to_string());
        }
        cancel::race(
            cancel_flag,
            rate_limiter.acquire(&format!("dns:{}", server)),
        )
        .await
        .map_err(|_| cancel::CANCELLED.to_string())?;
        match dns_query(server, domain, qtype, timeout, cancel_flag).await {
            Ok(resp) if resp.rcode == 0 || resp.rcode == 3 => {
                for ip in resp.ips {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
            Ok(resp) => {
                last_err = Some(format!("DNS rcode {} for {domain}", resp.rcode));
            }
            Err(err) if cancel::is_cancel_error(&err) => {
                return Err(cancel::CANCELLED.to_string());
            }
            Err(err) => last_err = Some(err),
        }
    }
    if ips.is_empty()
        && let Some(err) = last_err
    {
        return Err(err);
    }
    ips.sort();
    Ok(ips)
}

/// Wildcard DNS baseline: resolve a random label under `domain` and return its sorted unique
/// IP set. Subdomains resolving to exactly this set are wildcard noise.
pub async fn compute_wildcard_baseline(
    server: SocketAddr,
    domain: &str,
    random_label: Option<&str>,
    timeout_ms: u64,
    rate_limiter: Arc<RateLimiter>,
) -> Result<Vec<String>, String> {
    compute_wildcard_baseline_cancellable(
        server,
        domain,
        random_label,
        timeout_ms,
        rate_limiter,
        None,
    )
    .await
}

pub async fn compute_wildcard_baseline_cancellable(
    server: SocketAddr,
    domain: &str,
    random_label: Option<&str>,
    timeout_ms: u64,
    rate_limiter: Arc<RateLimiter>,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<Vec<String>, String> {
    let label = random_label
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("oxsy-wild-{}", uuid::Uuid::new_v4().simple()));
    let host = format!("{label}.{domain}");
    let timeout = Duration::from_millis(timeout_ms.max(200));
    let mut ips = resolve_ips_via_cancellable(server, &host, timeout, rate_limiter, cancel_flag).await?;
    ips.sort();
    ips.dedup();
    Ok(ips)
}

// ---------------------------------------------------------------------------
// Input normalization / hostname helpers
// ---------------------------------------------------------------------------

/// Validate a bare DNS hostname (labels `[a-z0-9-]`, at least one dot, length <=253).
pub fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Normalize a user-supplied target domain (strip whitespace/trailing dot, lowercase, reject
/// schemes/paths/wildcards).
pub fn normalize_target_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("domain is required".to_string());
    }
    if trimmed.contains('/') || trimmed.contains(':') || trimmed.contains('*') || trimmed.contains(' ') {
        return Err(format!("invalid domain `{raw}` (expected a bare hostname such as example.com)"));
    }
    if !valid_hostname(&trimmed) {
        return Err(format!("invalid domain `{raw}` (expected a hostname such as example.com)"));
    }
    Ok(trimmed)
}

/// Whether `host` equals `domain` or is a subdomain of it.
pub fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Extract hostname-like tokens from free-form text (TXT records), keeping only those under
/// `domain`.
fn extract_hosts_from_text(text: &str, domain: &str) -> Vec<String> {
    static HOST_RE: OnceLock<Regex> = OnceLock::new();
    let re = HOST_RE.get_or_init(|| {
        Regex::new(r"(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
            .expect("hostname extraction regex")
    });
    re.find_iter(text)
        .map(|m| m.as_str().trim_end_matches('.').to_ascii_lowercase())
        .filter(|host| host_matches_domain(host, domain) && valid_hostname(host))
        .collect()
}

// ---------------------------------------------------------------------------
// Built-in domain sources
// ---------------------------------------------------------------------------

/// DNS source: queries MX, TXT and NS records of the target domain and extracts hostnames.
pub struct DnsDomainSource;

impl DnsDomainSource {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DnsDomainSource {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DomainSource for DnsDomainSource {
    fn id(&self) -> &str {
        "dns"
    }

    fn label(&self) -> &str {
        "DNS (MX/TXT/NS)"
    }

    async fn collect(&self, ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
        let Some(server) = ctx.checked_resolver()? else {
            return Err("no DNS resolver configured (set dns_resolver or /etc/resolv.conf)".to_string());
        };
        let timeout = Duration::from_millis(ctx.options.timeout_ms.max(200));
        let mut candidates: Vec<DomainCandidate> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut push_candidate = |host: String, detail: &str, summary: String, candidates: &mut Vec<DomainCandidate>| {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if !valid_hostname(&host) || !host_matches_domain(&host, &ctx.target_domain) {
                return;
            }
            if host == ctx.target_domain {
                return;
            }
            if seen.insert(format!("{detail}:{host}")) {
                candidates.push(
                    DomainCandidate::new(host, AssetSource::Dns)
                        .with_detail(detail)
                        .with_summary(summary),
                );
            }
        };

        // MX
        cancel::race(
            ctx.cancel_flag.as_ref(),
            ctx.rate_limiter.acquire(&format!("dns:{}", server)),
        )
        .await
        .map_err(|_| cancel::CANCELLED.to_string())?;
        match dns_query(server, &ctx.target_domain, DNS_TYPE_MX, timeout, ctx.cancel_flag.as_ref()).await {
            Ok(resp) if resp.rcode == 0 || resp.rcode == 3 => {
                for host in resp.hostnames {
                    let summary = format!("MX {}", host);
                    push_candidate(host, "mx", summary, &mut candidates);
                }
            }
            Ok(resp) => errors.push(format!("MX rcode {}", resp.rcode)),
            Err(err) if cancel::is_cancel_error(&err) => return Err(cancel::CANCELLED.to_string()),
            Err(err) => errors.push(format!("MX: {err}")),
        }
        if ctx.is_cancelled() {
            return Err(cancel::CANCELLED.to_string());
        }
        // NS
        cancel::race(
            ctx.cancel_flag.as_ref(),
            ctx.rate_limiter.acquire(&format!("dns:{}", server)),
        )
        .await
        .map_err(|_| cancel::CANCELLED.to_string())?;
        match dns_query(server, &ctx.target_domain, DNS_TYPE_NS, timeout, ctx.cancel_flag.as_ref()).await {
            Ok(resp) if resp.rcode == 0 || resp.rcode == 3 => {
                for host in resp.hostnames {
                    let summary = format!("NS {}", host);
                    push_candidate(host, "ns", summary, &mut candidates);
                }
            }
            Ok(resp) => errors.push(format!("NS rcode {}", resp.rcode)),
            Err(err) if cancel::is_cancel_error(&err) => return Err(cancel::CANCELLED.to_string()),
            Err(err) => errors.push(format!("NS: {err}")),
        }
        if ctx.is_cancelled() {
            return Err(cancel::CANCELLED.to_string());
        }
        // TXT
        cancel::race(
            ctx.cancel_flag.as_ref(),
            ctx.rate_limiter.acquire(&format!("dns:{}", server)),
        )
        .await
        .map_err(|_| cancel::CANCELLED.to_string())?;
        match dns_query(server, &ctx.target_domain, DNS_TYPE_TXT, timeout, ctx.cancel_flag.as_ref()).await {
            Ok(resp) if resp.rcode == 0 || resp.rcode == 3 => {
                for txt in resp.txt {
                    for host in extract_hosts_from_text(&txt, &ctx.target_domain) {
                        let summary = format!("TXT {}", host);
                        push_candidate(host, "txt", summary, &mut candidates);
                    }
                }
            }
            Ok(resp) => errors.push(format!("TXT rcode {}", resp.rcode)),
            Err(err) if cancel::is_cancel_error(&err) => return Err(cancel::CANCELLED.to_string()),
            Err(err) => errors.push(format!("TXT: {err}")),
        }
        if ctx.is_cancelled() {
            return Err(cancel::CANCELLED.to_string());
        }
        if candidates.is_empty() && !errors.is_empty() && errors.len() == 3 {
            return Err(errors.join("; "));
        }
        Ok(candidates)
    }
}

/// Certificate transparency source (crt.sh-compatible JSON endpoint).
pub struct CertTransparencySource;

impl CertTransparencySource {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CertTransparencySource {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DomainSource for CertTransparencySource {
    fn id(&self) -> &str {
        "ct"
    }

    fn label(&self) -> &str {
        "Certificate Transparency (crt.sh)"
    }

    async fn collect(&self, ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
        let base = ctx
            .options
            .crt_base_url
            .as_deref()
            .unwrap_or(DEFAULT_CRT_BASE)
            .trim_end_matches('/');
        let url = format!("{base}/?q=%25.{}&output=json", ctx.target_domain);
        // The default official `https://crt.sh` endpoint is a fixed trusted third-party public
        // source: the project scope check still runs on every hop (initial request and each
        // redirect), and only https URLs whose host exactly equals a hard-coded trusted host
        // (`crt.sh`) are allowed through when the project scope rejects them. Any overridden
        // `crt_base_url` (local mock or custom endpoint) receives an empty trusted list and is
        // checked strictly against the project scope on every hop.
        let trusted_hosts: &[&str] = if ctx.options.crt_base_url.is_none() {
            CRT_TRUSTED_HOSTS
        } else {
            &[]
        };
        let resp = ctx
            .http_get_with_timeout(
                &url,
                &[("Accept".to_string(), "application/json".to_string())],
                false,
                trusted_hosts,
                MAX_CT_BODY_BYTES,
                ctx.options.timeout_ms.max(CT_MIN_TIMEOUT_MS),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("crt.sh returned HTTP {}", resp.status));
        }
        if resp.truncated {
            return Err(format!(
                "crt.sh response exceeded the {} byte body limit and was truncated; cannot parse JSON",
                MAX_CT_BODY_BYTES
            ));
        }
        let rows: Vec<Value> = serde_json::from_str(&resp.text)
            .map_err(|e| format!("invalid crt.sh JSON response: {e}"))?;
        let mut out: Vec<DomainCandidate> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for row in rows {
            let mut names: Vec<String> = Vec::new();
            for key in ["name_value", "common_name"] {
                if let Some(raw) = row.get(key).and_then(Value::as_str) {
                    names.extend(raw.split(['\n', ',']).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string));
                }
            }
            let not_before = row
                .get("not_before")
                .and_then(Value::as_str)
                .map(str::to_string);
            for raw in names {
                let host = raw
                    .trim()
                    .trim_start_matches("*.")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if host == ctx.target_domain
                    || !host_matches_domain(&host, &ctx.target_domain)
                    || !valid_hostname(&host)
                {
                    continue;
                }
                if seen.insert(host.clone()) {
                    let mut cand = DomainCandidate::new(host.clone(), AssetSource::CertificateTransparency)
                        .with_detail("crt.sh")
                        .with_summary(format!("certificate entry for {host}"));
                    if let Some(nb) = &not_before {
                        cand.attributes.insert("not_before".to_string(), json!(nb));
                    }
                    out.push(cand);
                }
            }
        }
        Ok(out)
    }
}

/// Existing-data source: reuses `jsintel::config::extract_domains` over the caller scope's
/// captured JS traffic and previously extracted endpoint assets.
pub struct ExistingDataDomainSource;

impl ExistingDataDomainSource {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ExistingDataDomainSource {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DomainSource for ExistingDataDomainSource {
    fn id(&self) -> &str {
        "existing"
    }

    fn label(&self) -> &str {
        "Existing JS/traffic data"
    }

    async fn collect(&self, ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
        let mut hosts: BTreeMap<String, (AssetSourceRecord, String)> = BTreeMap::new();
        let mut record_host = |raw: &str, detail: &str, summary: String| {
            let host = raw.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
            if !valid_hostname(&host) || !host_matches_domain(&host, &ctx.target_domain) {
                return;
            }
            if host == ctx.target_domain {
                return;
            }
            hosts.entry(host).or_insert_with(|| {
                (
                    AssetSourceRecord::new(AssetSource::ExistingData, Some(detail.to_string()), summary),
                    detail.to_string(),
                )
            });
        };

        if let Some(traffic) = ctx.traffic.as_ref() {
            let filter = crate::traffic::TrafficFilter {
                session_id: ctx.session_id.clone(),
                project_id: ctx.project_id.clone(),
                limit: MAX_EXISTING_SCRIPTS,
                ..Default::default()
            };
            for summary in traffic.query(&filter) {
                let looks_js = summary
                    .resource_type
                    .as_deref()
                    .is_some_and(|r| r.eq_ignore_ascii_case("Script"))
                    || summary
                        .mime
                        .as_deref()
                        .is_some_and(|m| m.to_ascii_lowercase().contains("javascript"))
                    || summary.url.split('?').next().unwrap_or("").to_ascii_lowercase().ends_with(".js");
                if !looks_js {
                    continue;
                }
                let Some(detail) = traffic.get(summary.id) else { continue };
                let Some(body) = detail.response.as_ref().and_then(|r| r.body.as_ref()) else {
                    continue;
                };
                let text = match detail.response.as_ref().map(|r| r.body_encoding) {
                    Some(crate::traffic::BodyEncoding::Base64) => {
                        match base64::engine::general_purpose::STANDARD.decode(body) {
                            Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                            Err(_) => continue,
                        }
                    }
                    _ => body.clone(),
                };
                let domains = crate::jsintel::config::extract_domains(&text, &summary.url);
                for d in domains {
                    record_host(
                        &d.host,
                        "traffic",
                        format!("extracted from captured JS {}", summary.url),
                    );
                }
            }
        }
        // Previously extracted endpoint assets in the caller scope.
        let (assets, _) = ctx.assets.list(&super::AssetFilter {
            kind: Some(AssetKind::Endpoint),
            project_id: ctx.project_id.clone(),
            session_id: ctx.session_id.clone(),
            limit: 2000,
            ..Default::default()
        });
        for asset in assets {
            if let Some(host) = Url::parse(&asset.value).ok().and_then(|u| u.host_str().map(str::to_string)) {
                record_host(&host, "assets", format!("endpoint asset {}", asset.value));
            }
        }

        Ok(hosts
            .into_iter()
            .map(|(host, (record, detail))| {
                let mut cand = DomainCandidate::new(host, AssetSource::ExistingData)
                    .with_detail(detail)
                    .with_summary(record.summary);
                cand.attributes.insert("found_at".to_string(), json!(record.queried_at));
                cand
            })
            .collect())
    }
}

/// Built-in domain sources in deterministic order.
pub fn default_domain_sources() -> Vec<Arc<dyn DomainSource>> {
    vec![
        Arc::new(DnsDomainSource::new()),
        Arc::new(CertTransparencySource::new()),
        Arc::new(ExistingDataDomainSource::new()),
    ]
}

/// External (runtime-registered) domain sources, e.g. mapping-platform adapters and company
/// info. Built-ins are not included.
pub fn registered_domain_sources() -> Vec<Arc<dyn DomainSource>> {
    let all = all_domain_sources();
    let builtin_ids: HashSet<String> = default_domain_sources().iter().map(|s| s.id().to_string()).collect();
    all.into_iter().filter(|s| !builtin_ids.contains(s.id())).collect()
}

// ---------------------------------------------------------------------------
// Domain status / wildcard baseline / report
// ---------------------------------------------------------------------------

/// Domain status classification (spec §3.3): accessible over HTTP, resolves but HTTP has no
/// response, or only DNS resolution (not probed — out of scope / unresolved / probe disabled).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    Accessible,
    ResolvedNoResponse,
    DnsOnly,
}

impl DomainStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DomainStatus::Accessible => "accessible",
            DomainStatus::ResolvedNoResponse => "resolved_no_response",
            DomainStatus::DnsOnly => "dns_only",
        }
    }
}

/// One valid domain in a [`DomainReport`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainReportEntry {
    pub domain: String,
    pub status: DomainStatus,
    #[serde(default)]
    pub resolved_ips: Vec<String>,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub sources: Vec<AssetSourceRecord>,
}

/// Whois lookup result (spec §3.4).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhoisInfo {
    #[serde(default)]
    pub queried_at: u64,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub registrar: Option<String>,
    #[serde(default)]
    pub creation_date: Option<String>,
    #[serde(default)]
    pub updated_date: Option<String>,
    #[serde(default)]
    pub expiry_date: Option<String>,
    #[serde(default)]
    pub name_servers: Vec<String>,
    #[serde(default)]
    pub statuses: Vec<String>,
    #[serde(default)]
    pub raw_excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainSourceError {
    pub source: String,
    pub message: String,
}

/// Complete domain report returned by `domain_collect` (and written to the asset store).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainReport {
    pub ok: bool,
    pub domain: String,
    #[serde(default)]
    pub wildcard_baseline_ips: Vec<String>,
    #[serde(default)]
    pub entries: Vec<DomainReportEntry>,
    #[serde(default)]
    pub wildcard_filtered: usize,
    #[serde(default)]
    pub whois: Option<WhoisInfo>,
    /// Filing/ICP info is reserved for a later batch and always `null` in v1.
    #[serde(default)]
    pub icp: Option<Value>,
    #[serde(default)]
    pub sources_used: Vec<String>,
    #[serde(default)]
    pub sources_skipped: Vec<String>,
    #[serde(default)]
    pub source_errors: Vec<DomainSourceError>,
    #[serde(default)]
    pub query_budget_remaining: usize,
    #[serde(default)]
    pub assets_written: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub queried_at: u64,
}

/// Default HTTP prober: tries HTTPS then HTTP for an in-scope domain via [`scoped_http_get`]
/// (project scope + URL policy on every hop, rate-limited). Returns the first HTTP status.
async fn default_http_probe(ctx: &DomainSourceContext, domain: &str) -> Result<u16, String> {
    let mut last_err = String::from("probe failed");
    for scheme in ["https", "http"] {
        if ctx.is_cancelled() {
            return Err(cancel::CANCELLED.to_string());
        }
        let url = format!("{scheme}://{domain}/");
        let outcome = cancel::race(
            ctx.cancel_flag.as_ref(),
            scoped_http_get(
                &url,
                &[("Accept".to_string(), "*/*".to_string())],
                &ctx.policy,
                ctx.scope.as_deref(),
                &[],
                ctx.options.timeout_ms,
                MAX_PROBE_BODY_BYTES,
                Some(&ctx.rate_limiter),
                Some(&ctx.target_domain),
            ),
        )
        .await
        .unwrap_or_else(|_| Err(cancel::CANCELLED.to_string()));
        match outcome {
            Ok(resp) => return Ok(resp.status),
            Err(err) if cancel::is_cancel_error(&err) => return Err(cancel::CANCELLED.to_string()),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Probe one domain (uses `options.probe` override when set, otherwise the scoped default).
pub async fn probe_domain_status(ctx: &DomainSourceContext, domain: &str) -> Result<u16, String> {
    if ctx.is_cancelled() {
        return Err(cancel::CANCELLED.to_string());
    }
    if let Some(prober) = ctx.options.probe.as_ref() {
        // Custom probers (tests / embedders) still share the per-target rate limit.
        let outcome = cancel::race(ctx.cancel_flag.as_ref(), async {
            ctx.rate_limiter.acquire(&ctx.target_domain).await;
            prober.probe(domain, ctx).await
        })
        .await
        .unwrap_or_else(|_| Err(cancel::CANCELLED.to_string()));
        return outcome;
    }
    default_http_probe(ctx, domain).await
}

// ---------------------------------------------------------------------------
// Whois over TCP port 43
// ---------------------------------------------------------------------------

fn parse_whois_host(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty whois server".to_string());
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            return Ok((host.trim().to_string(), port));
        }
    }
    Ok((trimmed.to_string(), 43))
}

fn whois_synthetic_url(host: &str, port: u16) -> String {
    let host = host.trim();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if host.contains(':') {
        format!("http://[{host}]:{port}/")
    } else {
        format!("http://{host}:{port}/")
    }
}

/// Authorize a TCP Whois server connection: first the project scope, then the URL/SSRF policy
/// (cloud metadata / link-local management addresses are always rejected). The raw port-43
/// Whois transport is unencrypted, so it never receives the trusted-host exemption; out-of-scope
/// TCP servers are rejected (the official IANA RDAP HTTPS endpoint is used separately as the
/// encrypted trusted fallback).
async fn authorize_whois_server(
    host: &str,
    port: u16,
    scope: Option<&ScopePolicy>,
    policy: &BrowserPolicyConfig,
) -> Result<Vec<SocketAddr>, String> {
    let synthetic = whois_synthetic_url(host, port);
    if let Some(scope) = scope.filter(|scope| scope.is_enforced()) {
        scope.check_url(&synthetic).map_err(|err| {
            format!("whois server `{host}:{port}` out of scope: {err}")
        })?;
    }
    let mut cfg = policy.clone();
    cfg.allow_metadata = false;
    let addrs = resolve_url_for_connect_async(&synthetic, &cfg)
        .await
        .map_err(|reason| format!("whois server `{host}:{port}` blocked by policy: {reason}"))?;
    if addrs.is_empty() {
        return Err(format!("whois server `{host}:{port}` has no resolved address"));
    }
    Ok(addrs)
}

#[allow(clippy::too_many_arguments)]
async fn whois_query_server(
    server: &str,
    domain: &str,
    scope: Option<&ScopePolicy>,
    policy: &BrowserPolicyConfig,
    timeout: Duration,
    rate_limiter: &RateLimiter,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<String, String> {
    let (host, port) = parse_whois_host(server)?;
    if cancel::is_cancelled(cancel_flag) {
        return Err(cancel::CANCELLED.to_string());
    }
    let addrs = authorize_whois_server(&host, port, scope, policy).await?;
    let Some(addr) = addrs.first().copied() else {
        return Err(format!("whois server `{host}` has no resolved address"));
    };
    cancel::race(
        cancel_flag,
        rate_limiter.acquire(&format!("whois:{host}")),
    )
    .await
    .map_err(|_| cancel::CANCELLED.to_string())?;
    let connect = cancel::race(
        cancel_flag,
        tokio::time::timeout(timeout, TcpStream::connect(addr)),
    )
    .await
    .map_err(|_| cancel::CANCELLED.to_string())?;
    let mut stream = connect
        .map_err(|_| format!("whois connect to {host}:{port} timed out"))?
        .map_err(|e| format!("whois connect to {host}:{port} failed: {e}"))?;
    let query = format!("{domain}\r\n");
    cancel::race(cancel_flag, stream.write_all(query.as_bytes()))
        .await
        .map_err(|_| cancel::CANCELLED.to_string())?
        .map_err(|e| format!("whois write failed: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read_fut = tokio::time::timeout(timeout, stream.read(&mut chunk));
        let read_result = cancel::race(cancel_flag, read_fut)
            .await
            .map_err(|_| cancel::CANCELLED.to_string())?;
        let read = read_result
            .map_err(|_| format!("whois read from {host} timed out"))?
            .map_err(|e| format!("whois read failed: {e}"))?;
        if read == 0 {
            break;
        }
        let remain = MAX_WHOIS_BYTES.saturating_sub(buf.len());
        if remain == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read.min(remain)]);
        if buf.len() >= MAX_WHOIS_BYTES {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

fn parse_whois_text(text: &str, server: Option<String>) -> WhoisInfo {
    let mut info = WhoisInfo {
        queried_at: now_unix_ms(),
        server,
        ..Default::default()
    };
    let mut name_servers: Vec<String> = Vec::new();
    let mut statuses: Vec<String> = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().trim_end_matches('.').to_string();
        if value.is_empty() {
            continue;
        }
        match key.as_str() {
            "registrar" | "sponsoring registrar" if info.registrar.is_none() => info.registrar = Some(value),
            "creation date" | "created" | "registered on" if info.creation_date.is_none() => {
                info.creation_date = Some(value)
            }
            "updated date" | "last updated" | "changed" if info.updated_date.is_none() => {
                info.updated_date = Some(value)
            }
            "registry expiry date" | "expiry date" | "expiration date" | "registrar registration expiration date"
                if info.expiry_date.is_none() =>
            {
                info.expiry_date = Some(value)
            }
            "name server" | "nserver" => {
                let ns = value.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
                if !ns.is_empty() && !name_servers.contains(&ns) {
                    name_servers.push(ns);
                }
            }
            "domain status" | "status" => {
                let st = value.split_whitespace().next().unwrap_or("").to_string();
                if !st.is_empty() && !statuses.contains(&st) && statuses.len() < 16 {
                    statuses.push(st);
                }
            }
            _ => {}
        }
    }
    info.name_servers = name_servers;
    info.statuses = statuses;
    info.raw_excerpt = text.chars().take(2000).collect();
    info
}

fn rdap_vcard_fn(entity: &Value) -> Option<String> {
    let items = entity
        .get("vcardArray")
        .and_then(Value::as_array)
        .and_then(|arr| arr.get(1))
        .and_then(Value::as_array)?;
    for item in items {
        if item.get(0).and_then(Value::as_str) == Some("fn")
            && let Some(name) = item.get(3).and_then(Value::as_str)
            && !name.trim().is_empty()
        {
            return Some(name.trim().to_string());
        }
    }
    None
}

fn rdap_find_registrar(entities: &Value) -> Option<String> {
    let list = entities.as_array()?;
    for entity in list {
        let is_registrar = entity
            .get("roles")
            .and_then(Value::as_array)
            .is_some_and(|roles| {
                roles
                    .iter()
                    .any(|role| role.as_str().is_some_and(|r| r.eq_ignore_ascii_case("registrar")))
            });
        if is_registrar
            && let Some(name) = rdap_vcard_fn(entity)
        {
            return Some(name);
        }
        if let Some(nested) = entity.get("entities")
            && let Some(name) = rdap_find_registrar(nested)
        {
            return Some(name);
        }
    }
    None
}

fn parse_rdap_domain(raw: &str, domain: &str) -> Result<WhoisInfo, String> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|err| format!("invalid RDAP JSON response for {domain}: {err}"))?;
    let mut info = WhoisInfo {
        queried_at: now_unix_ms(),
        server: Some("rdap.iana.org".to_string()),
        ..Default::default()
    };
    if let Some(name) = value.get("ldhName").and_then(Value::as_str) {
        info.raw_excerpt.push_str(name);
    }
    if let Some(statuses) = value.get("status").and_then(Value::as_array) {
        for status in statuses.iter().filter_map(Value::as_str).take(16) {
            info.statuses.push(status.to_string());
        }
    }
    if let Some(events) = value.get("events").and_then(Value::as_array) {
        for event in events {
            let action = event
                .get("eventAction")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let date = event
                .get("eventDate")
                .and_then(Value::as_str)
                .map(str::to_string);
            let Some(date) = date else { continue };
            match action.as_str() {
                "registration" if info.creation_date.is_none() => info.creation_date = Some(date),
                "expiration" if info.expiry_date.is_none() => info.expiry_date = Some(date),
                "last changed" | "last update of rdap database" if info.updated_date.is_none() => {
                    info.updated_date = Some(date)
                }
                _ => {}
            }
        }
    }
    if let Some(nameservers) = value.get("nameservers").and_then(Value::as_array) {
        for ns in nameservers {
            if let Some(name) = ns
                .get("ldhName")
                .and_then(Value::as_str)
                .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
                && !name.is_empty()
                && !info.name_servers.contains(&name)
            {
                info.name_servers.push(name);
            }
        }
    }
    if let Some(entities) = value.get("entities") {
        info.registrar = rdap_find_registrar(entities);
    }
    if info.raw_excerpt.len() < 2000 {
        info.raw_excerpt.push_str(&raw.chars().take(2000).collect::<String>());
    }
    info.raw_excerpt = info.raw_excerpt.chars().take(2000).collect();
    Ok(info)
}

/// Fixed official IANA RDAP endpoint over HTTPS. Used when the project scope does not
/// explicitly authorize the plaintext port-43 IANA Whois server: the fixed official host is
/// allowed through `WHOIS_TRUSTED_HOSTS` only for an encrypted `https` connection (exact host
/// match), and still passes the URL/SSRF policy check.
async fn rdap_lookup_official(
    domain: &str,
    scope: Option<&ScopePolicy>,
    policy: &BrowserPolicyConfig,
    timeout_ms: u64,
    rate_limiter: &RateLimiter,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<WhoisInfo, String> {
    if cancel::is_cancelled(cancel_flag) {
        return Err(cancel::CANCELLED.to_string());
    }
    let url = format!("https://rdap.iana.org/domain/{domain}");
    let timeout_ms = timeout_ms.max(WHOIS_RDAP_TIMEOUT_MS);
    let resp = cancel::race(
        cancel_flag,
        scoped_http_get(
            &url,
            &[("Accept".to_string(), "application/rdap+json, application/json".to_string())],
            policy,
            scope,
            WHOIS_TRUSTED_HOSTS,
            timeout_ms,
            MAX_WHOIS_RDAP_BYTES,
            Some(rate_limiter),
            Some("whois:rdap.iana.org"),
        ),
    )
    .await
    .map_err(|_| cancel::CANCELLED.to_string())?
    .map_err(|err| format!("official RDAP lookup failed for {domain}: {err}"))?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("official RDAP lookup returned HTTP {} for {domain}", resp.status));
    }
    parse_rdap_domain(&resp.text, domain)
}

/// Parse a referral (`refer:` / `whois:`) from an IANA reply and connect to it only after the
/// same scope + URL policy authorization as the initial server. An out-of-scope or
/// policy-blocked referral is not contacted (returns `Ok(None)`); cancellation returns
/// `Err(CANCELLED)`.
#[allow(clippy::too_many_arguments)]
async fn query_whois_referral(
    iana: &str,
    domain: &str,
    scope: Option<&ScopePolicy>,
    policy: &BrowserPolicyConfig,
    timeout: Duration,
    rate_limiter: &RateLimiter,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<Option<(String, String)>, String> {
    let referral = iana.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        let key = key.trim().to_ascii_lowercase();
        if key == "refer" || key == "whois" {
            let v = value.trim();
            (!v.is_empty()).then(|| v.to_string())
        } else {
            None
        }
    });
    let Some(server) = referral else {
        return Ok(None);
    };
    if cancel::is_cancelled(cancel_flag) {
        return Err(cancel::CANCELLED.to_string());
    }
    match whois_query_server(
        &server,
        domain,
        scope,
        policy,
        timeout,
        rate_limiter,
        cancel_flag,
    )
    .await
    {
        Ok(text) => Ok(Some((server, text))),
        Err(err) if cancel::is_cancel_error(&err) => Err(cancel::CANCELLED.to_string()),
        Err(err) if err.contains("out of scope") || err.contains("blocked by policy") => {
            tracing::warn!(referral = %server, %err, "whois referral server skipped by scope/policy");
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Whois lookup for `domain`. Uses `server_override` when given; otherwise queries IANA first
/// and follows the `refer:`/`whois:` referral server after scope + URL policy authorization.
#[allow(clippy::too_many_arguments)]
pub async fn whois_lookup(
    domain: &str,
    server_override: Option<&str>,
    scope: Option<&ScopePolicy>,
    policy: &BrowserPolicyConfig,
    timeout_ms: u64,
    rate_limiter: &RateLimiter,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<WhoisInfo, String> {
    let timeout = Duration::from_millis(timeout_ms.max(500));
    if cancel::is_cancelled(cancel_flag) {
        return Err(cancel::CANCELLED.to_string());
    }
    if let Some(server) = server_override {
        let text = whois_query_server(
            server,
            domain,
            scope,
            policy,
            timeout,
            rate_limiter,
            cancel_flag,
        )
        .await?;
        return Ok(parse_whois_text(&text, Some(server.to_string())));
    }
    let scope_enforced = scope.is_some_and(ScopePolicy::is_enforced);
    if scope_enforced
        && authorize_whois_server("whois.iana.org", 43, scope, policy)
            .await
            .is_err()
    {
        // Out-of-scope plaintext Whois: use the fixed official encrypted IANA RDAP endpoint.
        return rdap_lookup_official(domain, scope, policy, timeout_ms, rate_limiter, cancel_flag)
            .await;
    }
    let iana = whois_query_server(
        DEFAULT_WHOIS_SERVER,
        domain,
        scope,
        policy,
        timeout,
        rate_limiter,
        cancel_flag,
    )
    .await?;
    match query_whois_referral(
        &iana,
        domain,
        scope,
        policy,
        timeout,
        rate_limiter,
        cancel_flag,
    )
    .await?
    {
        Some((server, text)) => Ok(parse_whois_text(&text, Some(server))),
        None => Ok(parse_whois_text(&iana, Some(DEFAULT_WHOIS_SERVER.to_string()))),
    }
}

// ---------------------------------------------------------------------------
// Collection orchestration
// ---------------------------------------------------------------------------

struct MergedCandidate {
    sources: Vec<AssetSourceRecord>,
    attributes: Map<String, Value>,
    source_ips: Vec<String>,
}

/// Progress callback for domain collection: `(done_sources, total_sources, message)`. Called
/// once before source collection starts and again after each selected source finishes (including
/// selected sources that are unconfigured and skipped). `total_sources` is the number of sources
/// actually selected for this run, not the global source registry size.
pub type DomainCollectProgressFn = Arc<dyn Fn(usize, usize, &str) + Send + Sync>;

/// Select the domain sources that would run for `sources` (empty = every registered source),
/// preserving registry order. Shared by [`collect_domain_report_with_progress`] and the HTTP task
/// starter so the initial `progress.total` matches the actual run.
pub fn select_domain_sources(sources: &[String]) -> Vec<Arc<dyn DomainSource>> {
    let requested: HashSet<String> = sources
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    all_domain_sources()
        .into_iter()
        .filter(|source| {
            requested.is_empty() || requested.contains(&source.id().to_ascii_lowercase())
        })
        .collect()
}

fn dictionary_channel_for_source(id: &str) -> &str {
    match id.to_ascii_lowercase().as_str() {
        "ct" => "certificate_transparency",
        "dns" => "dns",
        "fofa" | "quake" | "yingtu" | "shodan" => "mapping_platform",
        "existing" => "existing_data",
        _ => "sources",
    }
}

fn source_log_context(ctx: &DomainSourceContext) -> crate::logs::LogContext {
    let mut log_ctx = crate::logs::LogContext::new();
    if let Some(pid) = ctx.project_id.as_deref() {
        log_ctx = log_ctx.with_project(pid);
    }
    if let Some(sid) = ctx.session_id.as_deref() {
        log_ctx = log_ctx.with_session(sid);
    }
    if let Some(tid) = ctx.options.task_id.as_deref() {
        log_ctx = log_ctx.with_task(tid);
    }
    log_ctx
}

/// Run the domain report for `ctx.target_domain`: collect candidates from the selected domain
/// sources, compare against a wildcard DNS baseline, classify status (HTTP probes only for
/// in-scope domains, rate-limited), optionally query Whois, and write domain / subdomain nodes
/// into `ctx.assets`.
pub async fn collect_domain_report(ctx: &DomainSourceContext) -> Result<DomainReport, String> {
    collect_domain_report_with_progress(ctx, None).await
}

/// Same as [`collect_domain_report`], reporting per-source progress through `progress`.
pub async fn collect_domain_report_with_progress(
    ctx: &DomainSourceContext,
    progress: Option<&DomainCollectProgressFn>,
) -> Result<DomainReport, String> {
    let target = normalize_target_domain(&ctx.target_domain)?;
    let queried_at = now_unix_ms();
    let mut report = DomainReport {
        ok: true,
        domain: target.clone(),
        wildcard_baseline_ips: Vec::new(),
        entries: Vec::new(),
        wildcard_filtered: 0,
        whois: None,
        icp: None,
        sources_used: Vec::new(),
        sources_skipped: Vec::new(),
        source_errors: Vec::new(),
        query_budget_remaining: ctx.query_budget.load(Ordering::SeqCst),
        assets_written: 0,
        warnings: Vec::new(),
        queried_at,
    };

    // 1. Run sources: `progress.total` is the number of selected sources only.
    let all_sources = all_domain_sources();
    let requested: HashSet<String> = ctx
        .options
        .sources
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut merged: BTreeMap<String, MergedCandidate> = BTreeMap::new();
    let mut source_ids_known: HashSet<String> = HashSet::new();
    for source in &all_sources {
        source_ids_known.insert(source.id().to_string());
    }
    for unknown in &requested {
        if !source_ids_known.contains(unknown) {
            report.warnings.push(format!("unknown domain source `{unknown}` ignored"));
        }
    }
    let selected_sources: Vec<Arc<dyn DomainSource>> = all_sources
        .into_iter()
        .filter(|source| {
            requested.is_empty() || requested.contains(&source.id().to_ascii_lowercase())
        })
        .collect();
    let total_sources = selected_sources.len();
    let mut completed_sources = 0usize;
    if let Some(cb) = progress {
        cb(0, total_sources, "正在收集域名来源");
    }
    for source in selected_sources {
        let id = source.id().to_string();
        let log_ctx = source_log_context(ctx);
        if ctx.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) {
            report.warnings.push("domain collection cancelled".to_string());
            break;
        }
        if !source.configured() {
            report.sources_skipped.push(id.clone());
            crate::logs::log_asset_source_query(
                &log_ctx,
                crate::logs::AssetSourceQuery {
                    source: &id,
                    query: &ctx.target_domain,
                    request_count: 0,
                    result_count: 0,
                    duration_ms: 0,
                    success: false,
                    skipped: true,
                    reason: Some("未配置凭证或来源已跳过"),
                },
            );
            completed_sources += 1;
            if let Some(cb) = progress {
                let message = format!("已跳过未配置来源 {id}");
                cb(completed_sources, total_sources, &message);
            }
            continue;
        }
        report.sources_used.push(id.clone());
        let source_started = Instant::now();
        match source.collect(ctx).await {
            Ok(candidates) => {
                let duration_ms = source_started.elapsed().as_millis() as u64;
                let returned_count = candidates.len();
                let raw_for_log = if matches!(
                    id.to_ascii_lowercase().as_str(),
                    "fofa" | "quake" | "yingtu" | "shodan"
                ) {
                    let items: Vec<Value> = candidates
                        .iter()
                        .take(200)
                        .map(|cand| {
                            json!({
                                "domain": cand.domain,
                                "source": cand.source.as_str(),
                                "detail": cand.detail,
                                "summary": cand.summary,
                                "attributes": cand.attributes,
                                "resolved_ips": cand.resolved_ips,
                            })
                        })
                        .collect();
                    Some(json!({
                        "truncated": returned_count > 200,
                        "total": returned_count,
                        "items": items,
                    }))
                } else {
                    None
                };
                if let Some(raw) = raw_for_log.as_ref() {
                    crate::logs::log_asset_platform_raw_response(
                        &log_ctx,
                        &id,
                        &ctx.target_domain,
                        raw,
                    );
                }
                crate::logs::log_asset_source_query(
                    &log_ctx,
                    crate::logs::AssetSourceQuery {
                        source: &id,
                        query: &ctx.target_domain,
                        request_count: 1,
                        result_count: returned_count,
                        duration_ms,
                        success: true,
                        skipped: false,
                        reason: None,
                    },
                );
                let mut source_domains: Vec<String> = Vec::new();
                for cand in candidates {
                    let host = cand
                        .domain
                        .trim()
                        .trim_start_matches("*.")
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if !valid_hostname(&host) || !host_matches_domain(&host, &target) {
                        continue;
                    }
                    if !source_domains.contains(&host) {
                        source_domains.push(host.clone());
                    }
                    let entry = merged.entry(host.clone()).or_insert_with(|| MergedCandidate {
                        sources: Vec::new(),
                        attributes: Map::new(),
                        source_ips: Vec::new(),
                    });
                    let record = AssetSourceRecord {
                        source: cand.source,
                        detail: cand.detail.or_else(|| Some(id.clone())),
                        queried_at,
                        summary: cand.summary,
                    };
                    if !entry.sources.iter().any(|s| {
                        s.source == record.source && s.detail == record.detail && s.summary == record.summary
                    }) {
                        entry.sources.push(record);
                    }
                    for (k, v) in cand.attributes {
                        entry.attributes.insert(k, v);
                    }
                    for ip in cand.resolved_ips {
                        if !entry.source_ips.contains(&ip) {
                            entry.source_ips.push(ip);
                        }
                    }
                }
                if ctx.is_cancelled() {
                    report.warnings.push("domain collection cancelled".to_string());
                    return Ok(report);
                }
                if ctx.options.extract_dictionary && !source_domains.is_empty() {
                    let channel = dictionary_channel_for_source(&id);
                    let _ = super::dictionary::record_extraction(
                        ctx.project_id.as_deref(),
                        &target,
                        &source_domains,
                        channel,
                        ctx.options.auto_add_dictionary,
                    );
                }
                if ctx.is_cancelled() {
                    report.warnings.push("domain collection cancelled".to_string());
                    return Ok(report);
                }
            }
            Err(err) => {
                if ctx.is_cancelled() || cancel::is_cancel_error(&err) {
                    report.warnings.push("domain collection cancelled".to_string());
                    return Ok(report);
                }
                let duration_ms = source_started.elapsed().as_millis() as u64;
                crate::logs::log_asset_source_query(
                    &log_ctx,
                    crate::logs::AssetSourceQuery {
                        source: &id,
                        query: &ctx.target_domain,
                        request_count: 1,
                        result_count: 0,
                        duration_ms,
                        success: false,
                        skipped: false,
                        reason: Some(err.as_str()),
                    },
                );
                report.source_errors.push(DomainSourceError {
                    source: id.clone(),
                    message: err,
                });
            }
        }
        completed_sources += 1;
        if let Some(cb) = progress {
            let message = format!("已完成来源 {id}");
            cb(completed_sources, total_sources, &message);
        }
    }

    if ctx.is_cancelled() {
        if !report.warnings.iter().any(|w| w.contains("cancelled")) {
            report.warnings.push("domain collection cancelled".to_string());
        }
        return Ok(report);
    }

    // 2. Wildcard baseline (random subdomain resolution) + per-candidate resolution.
    let resolver = match ctx.checked_resolver() {
        Ok(resolver) => resolver,
        Err(err) => {
            report.warnings.push(format!("DNS resolver rejected: {err}") );
            None
        }
    };
    let timeout = Duration::from_millis(ctx.options.timeout_ms.max(200));
    let mut baseline_ips: Vec<String> = Vec::new();
    if let Some(server) = resolver {
        match compute_wildcard_baseline_cancellable(
            server,
            &target,
            ctx.options.wildcard_random_label.as_deref(),
            ctx.options.timeout_ms,
            Arc::clone(&ctx.rate_limiter),
            ctx.cancel_flag.as_ref(),
        )
        .await
        {
            Ok(ips) => baseline_ips = ips,
            Err(err) if ctx.is_cancelled() || cancel::is_cancel_error(&err) => {
                report.warnings.push("domain collection cancelled".to_string());
                return Ok(report);
            }
            Err(err) => report.warnings.push(format!("wildcard baseline query failed: {err}")),
        }
    } else {
        report.warnings.push("no DNS resolver available; wildcard baseline skipped".to_string());
    }
    baseline_ips.sort();
    baseline_ips.dedup();
    report.wildcard_baseline_ips = baseline_ips.clone();
    if ctx.is_cancelled() {
        report.warnings.push("domain collection cancelled".to_string());
        return Ok(report);
    }

    // Candidate list: apex first, then sorted subdomains.
    let mut candidate_domains: Vec<String> = vec![target.clone()];
    for host in merged.keys() {
        if host != &target {
            candidate_domains.push(host.clone());
        }
    }

    let mut valid_candidates: Vec<(String, Vec<String>, Vec<AssetSourceRecord>, Map<String, Value>)> = Vec::new();
    for domain in candidate_domains {
        if ctx.is_cancelled() {
            report.warnings.push("domain collection cancelled".to_string());
            return Ok(report);
        }
        let mut resolved: Vec<String> = merged
            .get(&domain)
            .map(|m| m.source_ips.clone())
            .unwrap_or_default();
        if let Some(server) = resolver {
            match resolve_ips_via_cancellable(
                server,
                &domain,
                timeout,
                Arc::clone(&ctx.rate_limiter),
                ctx.cancel_flag.as_ref(),
            )
            .await
            {
                Ok(ips) => {
                    if !ips.is_empty() || resolved.is_empty() {
                        resolved = ips;
                    }
                }
                Err(err) if ctx.is_cancelled() || cancel::is_cancel_error(&err) => {
                    report.warnings.push("domain collection cancelled".to_string());
                    return Ok(report);
                }
                Err(_) => {}
            }
        }
        if ctx.is_cancelled() {
            report.warnings.push("domain collection cancelled".to_string());
            return Ok(report);
        }
        resolved.sort();
        resolved.dedup();
        let is_apex = domain == target;
        // A subdomain that resolves to no address is never a valid discovery (except the apex
        // itself); otherwise an empty set differs from a non-empty wildcard baseline and would
        // be misclassified as a valid subdomain.
        let valid = is_apex || (!resolved.is_empty() && resolved != baseline_ips);
        if !valid {
            report.wildcard_filtered += 1;
            continue;
        }
        let (sources, attributes) = match merged.remove(&domain) {
            Some(m) => (m.sources, m.attributes),
            None => (
                vec![AssetSourceRecord {
                    source: AssetSource::Manual,
                    detail: Some("target".to_string()),
                    queried_at,
                    summary: format!("collection target {domain}"),
                }],
                Map::new(),
            ),
        };
        valid_candidates.push((domain, resolved, sources, attributes));
        if !is_apex && valid_candidates.len() >= ctx.options.max_domains.max(1) {
            report.warnings.push(format!("candidate list truncated at {} domains", ctx.options.max_domains.max(1)));
            break;
        }
    }

    // 3. Status classification (HTTP probes only for in-scope domains unless disabled).
    for (domain, resolved_ips, sources, mut attributes) in valid_candidates {
        if ctx.is_cancelled() {
            report.warnings.push("domain collection cancelled".to_string());
            return Ok(report);
        }
        let mut status = DomainStatus::DnsOnly;
        let mut http_status: Option<u16> = None;
        let mut probe_error: Option<String> = None;
        let resolved_allowed = !resolved_ips.is_empty()
            && address_policy::policy_allows_all_ips(&ctx.policy, &resolved_ips);
        if ctx.options.status_probe && ctx.host_in_scope(&domain) && resolved_allowed {
            match probe_domain_status(ctx, &domain).await {
                Ok(code) => {
                    status = DomainStatus::Accessible;
                    http_status = Some(code);
                }
                Err(err) if ctx.is_cancelled() || cancel::is_cancel_error(&err) => {
                    report.warnings.push("domain collection cancelled".to_string());
                    return Ok(report);
                }
                Err(err) => {
                    status = DomainStatus::ResolvedNoResponse;
                    probe_error = Some(err);
                }
            }
        } else if ctx.options.status_probe && !ctx.host_in_scope(&domain) {
            attributes.insert("probe_skipped".to_string(), json!("out_of_scope"));
        } else if ctx.options.status_probe
            && !resolved_ips.is_empty()
            && !resolved_allowed
        {
            attributes.insert("probe_skipped".to_string(), json!("internal_address"));
        }
        if ctx.is_cancelled() {
            report.warnings.push("domain collection cancelled".to_string());
            return Ok(report);
        }
        let entry = DomainReportEntry {
            domain: domain.clone(),
            status,
            resolved_ips: resolved_ips.clone(),
            http_status,
            error: probe_error,
            sources: sources.clone(),
        };
        report.entries.push(entry);
        // Keep attributes for asset write later: stash in a side map.
        merged.insert(
            domain,
            MergedCandidate {
                sources: Vec::new(),
                attributes,
                source_ips: resolved_ips,
            },
        );
    }
    // Rebuild entry list with stashed attributes (BTreeMap order: apex + sorted domains).
    report.entries.sort_by(|a, b| {
        let a_apex = a.domain == target;
        let b_apex = b.domain == target;
        b_apex.cmp(&a_apex).then_with(|| a.domain.cmp(&b.domain))
    });

    // 4. Whois (apex).
    if ctx.is_cancelled() {
        report.warnings.push("domain collection cancelled".to_string());
        return Ok(report);
    }
    if ctx.options.whois {
        match whois_lookup(
            &target,
            ctx.options.whois_server.as_deref(),
            ctx.scope.as_deref(),
            &ctx.policy,
            ctx.options.timeout_ms,
            &ctx.rate_limiter,
            ctx.cancel_flag.as_ref(),
        )
        .await
        {
            Ok(info) => report.whois = Some(info),
            Err(err) if ctx.is_cancelled() || cancel::is_cancel_error(&err) => {
                report.warnings.push("domain collection cancelled".to_string());
                return Ok(report);
            }
            Err(err) => {
                report.source_errors.push(DomainSourceError {
                    source: "whois".to_string(),
                    message: err,
                });
            }
        }
    }
    if ctx.is_cancelled() {
        report.warnings.push("domain collection cancelled".to_string());
        return Ok(report);
    }

    // 5. Write assets (domain / subdomain nodes with sources, status, IPs, whois; icp reserved).
    if ctx.is_cancelled() {
        report.warnings.push("domain collection cancelled".to_string());
        return Ok(report);
    }
    let mut written_ids: HashSet<u64> = HashSet::new();
    let project_id = ctx.project_id.clone();
    let session_id = ctx.session_id.clone();
    let write_cancel_flag = ctx.cancel_flag.clone();
    let write_entry = |domain: &str,
                           entry: &DomainReportEntry,
                           attributes: &Map<String, Value>,
                           extra_sources: &[AssetSourceRecord],
                           store: &AssetStore|
     -> Vec<u64> {
        let kind = if domain == target { AssetKind::Domain } else { AssetKind::Subdomain };
        let mut attrs = attributes.clone();
        attrs.insert("status".to_string(), json!(entry.status.as_str()));
        attrs.insert("resolved_ips".to_string(), json!(entry.resolved_ips));
        address_policy::mark_internal_attributes(&mut attrs, &entry.resolved_ips);
        if let Some(code) = entry.http_status {
            attrs.insert("http_status".to_string(), json!(code));
        }
        if let Some(err) = &entry.error {
            attrs.insert("error".to_string(), json!(err));
        }
        if domain == target {
            attrs.insert("wildcard_baseline_ips".to_string(), json!(baseline_ips));
            // Filing/ICP info is reserved for a later batch.
            attrs.entry("icp".to_string()).or_insert(Value::Null);
            if let Some(whois) = &report.whois {
                attrs.insert("whois".to_string(), serde_json::to_value(whois).unwrap_or(Value::Null));
            }
        }
        let mut records = entry.sources.clone();
        records.extend(extra_sources.iter().cloned());
        if records.is_empty() {
            records.push(AssetSourceRecord {
                source: AssetSource::Manual,
                detail: Some("target".to_string()),
                queried_at,
                summary: format!("collection target {domain}"),
            });
        }
        let mut ids = Vec::new();
        for record in records {
            if cancel::is_cancelled(write_cancel_flag.as_ref()) {
                break;
            }
            let draft = AssetDraft::new(kind, domain.to_string(), record)
                .with_owner(project_id.clone(), session_id.clone())
                .with_attributes(attrs.clone());
            if let Some(node) = store.upsert(draft) {
                ids.push(node.id);
            }
        }
        ids
    };

    // Apex.
    if let Some(apex_entry) = report.entries.iter().find(|e| e.domain == target) {
        let attrs = merged.get(&target).map(|m| m.attributes.clone()).unwrap_or_default();
        let mut extra = Vec::new();
        if let Some(whois) = &report.whois {
            extra.push(AssetSourceRecord {
                source: AssetSource::Whois,
                detail: whois.server.clone(),
                queried_at: whois.queried_at.max(queried_at),
                summary: whois
                    .registrar
                    .clone()
                    .map(|r| format!("registrar: {r}"))
                    .unwrap_or_else(|| "whois record".to_string()),
            });
        }
        if !ctx.is_cancelled() {
            for id in write_entry(&target, apex_entry, &attrs, &extra, &ctx.assets) {
                written_ids.insert(id);
            }
        }
        for sub in report.entries.iter().filter(|e| e.domain != target) {
            if ctx.is_cancelled() {
                report.warnings.push("domain collection cancelled".to_string());
                break;
            }
            let attrs = merged.get(&sub.domain).map(|m| m.attributes.clone()).unwrap_or_default();
            for id in write_entry(&sub.domain, sub, &attrs, &[], &ctx.assets) {
                written_ids.insert(id);
            }
        }
    }
    report.assets_written = written_ids.len();
    report.query_budget_remaining = ctx.query_budget.load(Ordering::SeqCst);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::{TrafficConfig, TrafficStore};
    use std::sync::atomic::AtomicUsize as TestAtomicUsize;

    struct TestContext {
        ctx: DomainSourceContext,
        _dir: crate::agents::testing::TempDir,
        assets: Arc<AssetStore>,
    }

    fn test_context(target: &str, options: DomainCollectOptions, scope: Option<ScopePolicy>) -> TestContext {
        let dir = crate::agents::testing::TempDir::new("assets-domain");
        let store = Arc::new(
            AssetStore::new(super::super::AssetStoreConfig::default())
                .with_persist_path(dir.path().join("assets").join("assets.jsonl")),
        );
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let ctx = DomainSourceContext {
            target_domain: target.to_string(),
            project_id: Some("proj-1".to_string()),
            session_id: Some("sess-1".to_string()),
            scope: scope.map(Arc::new),
            policy: BrowserPolicyConfig { block_private: false, ..Default::default() },
            traffic: Some(traffic),
            assets: Arc::clone(&store),
            options,
            rate_limiter: Arc::new(RateLimiter::new(1000.0)),
            query_budget: Arc::new(TestAtomicUsize::new(100)),
            cancel_flag: None,
        };
        TestContext { ctx, _dir: dir, assets: store }
    }

    // Minimal DNS mock server: answers A/AAAA/MX/TXT/NS from a static table keyed by (name, qtype).
    struct MockDns {
        addr: SocketAddr,
    }

    impl MockDns {
        async fn start(records: Vec<(String, u16, Vec<u8>)>) -> Self {
            Self::start_with_hook(records, None).await
        }

        async fn start_with_hook(
            records: Vec<(String, u16, Vec<u8>)>,
            hook: Option<Arc<dyn Fn(&str, u16) + Send + Sync>>,
        ) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let table = Arc::new(records);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok((n, peer)) = socket.recv_from(&mut buf).await else { break };
                    let query = &buf[..n];
                    if n < 12 {
                        continue;
                    }
                    let id = [query[0], query[1]];
                    let (qname, after) = match read_dns_name(query, 12) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if after + 4 > n {
                        continue;
                    }
                    let qtype = u16::from_be_bytes([query[after], query[after + 1]]);
                    if let Some(hook) = hook.as_ref() {
                        hook(&qname, qtype);
                    }
                    let question = &query[12..after + 4];
                    let matching: Vec<&(String, u16, Vec<u8>)> = table
                        .iter()
                        .filter(|(name, typ, _)| *typ == qtype && name.eq_ignore_ascii_case(&qname))
                        .collect();
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&id);
                    let flags: u16 = 0x8180 | if matching.is_empty() { 3 } else { 0 };
                    resp.extend_from_slice(&flags.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&(matching.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(question);
                    for (name, typ, rdata) in matching {
                        encode_dns_name(name, &mut resp);
                        resp.extend_from_slice(&typ.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&60u32.to_be_bytes());
                        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                        resp.extend_from_slice(rdata);
                    }
                    let _ = socket.send_to(&resp, peer).await;
                }
            });
            Self { addr }
        }
    }

    fn a_rdata(ip: [u8; 4]) -> Vec<u8> {
        ip.to_vec()
    }

    fn name_rdata(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        encode_dns_name(name, &mut out);
        out
    }

    fn mx_rdata(preference: u16, name: &str) -> Vec<u8> {
        let mut out = preference.to_be_bytes().to_vec();
        encode_dns_name(name, &mut out);
        out
    }

    fn txt_rdata(text: &str) -> Vec<u8> {
        let mut out = vec![text.len() as u8];
        out.extend_from_slice(text.as_bytes());
        out
    }

    #[tokio::test]
    async fn dns_source_parses_mx_txt_ns_and_filters_outside_hosts() {
        let dns = MockDns::start(vec![
            ("example.test".into(), DNS_TYPE_MX, mx_rdata(10, "mail.example.test")),
            ("example.test".into(), DNS_TYPE_NS, name_rdata("ns1.example.test")),
            (
                "example.test".into(),
                DNS_TYPE_TXT,
                txt_rdata("v=spf1 include:spf.other.test a:api.example.test ~all"),
            ),
        ])
        .await;
        let mut options = DomainCollectOptions {
            sources: vec!["dns".to_string()],
            status_probe: false,
            whois: false,
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("rand".to_string()),
            ..Default::default()
        };
        options.rate_per_sec = 1000.0;
        let tc = test_context("example.test", options, None);
        let source = DnsDomainSource::new();
        let candidates = source.collect(&tc.ctx).await.unwrap();
        let domains: Vec<&str> = candidates.iter().map(|c| c.domain.as_str()).collect();
        assert!(domains.contains(&"mail.example.test"), "{domains:?}");
        assert!(domains.contains(&"ns1.example.test"), "{domains:?}");
        assert!(domains.contains(&"api.example.test"), "{domains:?}");
        assert!(!domains.iter().any(|d| d.contains("other.test")), "outside hosts filtered: {domains:?}");
    }

    #[tokio::test]
    async fn wildcard_baseline_filters_same_ips_and_keeps_different_ip_and_apex() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _home = crate::config::test_support::IsolatedOxsyHome::new("domain-wildcard").await;
        let dns = MockDns::start(vec![
            ("example.test".into(), DNS_TYPE_A, a_rdata([1, 2, 3, 4])),
            ("rand.example.test".into(), DNS_TYPE_A, a_rdata([9, 9, 9, 9])),
            ("sub.example.test".into(), DNS_TYPE_A, a_rdata([9, 9, 9, 9])),
            ("real.example.test".into(), DNS_TYPE_A, a_rdata([5, 6, 7, 8])),
        ])
        .await;
        // Fake source returning both subdomains.
        struct FixedSource;
        #[async_trait]
        impl DomainSource for FixedSource {
            fn id(&self) -> &str {
                "fixed"
            }
            async fn collect(&self, ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
                assert_eq!(ctx.target_domain, "example.test");
                Ok(vec![
                    DomainCandidate::new("sub.example.test", AssetSource::Dns),
                    DomainCandidate::new("real.example.test", AssetSource::Dns),
                ])
            }
        }
        sources_guard.register(Arc::new(FixedSource));
        let options = DomainCollectOptions {
            sources: vec!["fixed".to_string()],
            status_probe: false,
            whois: false,
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("rand".to_string()),
            ..Default::default()
        };
        let tc = test_context("example.test", options, None);
        let report = collect_domain_report(&tc.ctx).await.unwrap();
        sources_guard.unregister("fixed");
        assert_eq!(report.wildcard_baseline_ips, vec!["9.9.9.9"]);
        let domains: Vec<&str> = report.entries.iter().map(|e| e.domain.as_str()).collect();
        assert_eq!(domains, vec!["example.test", "real.example.test"], "wildcard sub filtered: {domains:?}");
        assert_eq!(report.wildcard_filtered, 1);
        assert_eq!(report.entries[0].resolved_ips, vec!["1.2.3.4"]);
        assert_eq!(report.entries[1].resolved_ips, vec!["5.6.7.8"]);
        assert_eq!(report.assets_written, 2);
        // Assets written with ownership.
        let (nodes, total) = tc.assets.list(&super::super::AssetFilter {
            project_id: Some("proj-1".into()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 2);
        assert!(nodes.iter().any(|n| n.kind == AssetKind::Domain && n.value == "example.test"));
        assert!(nodes.iter().any(|n| n.kind == AssetKind::Subdomain && n.value == "real.example.test"));
        let sub = nodes.iter().find(|n| n.value == "real.example.test").unwrap();
        assert_eq!(sub.sources[0].source, AssetSource::Dns);
        assert_eq!(sub.attributes.get("status").and_then(Value::as_str), Some("dns_only"));
    }

    struct CountingProber {
        calls: Arc<StdMutex<Vec<String>>>,
        status: u16,
    }

    #[async_trait]
    impl HttpProber for CountingProber {
        async fn probe(&self, domain: &str, _ctx: &DomainSourceContext) -> Result<u16, String> {
            self.calls.lock().unwrap().push(domain.to_string());
            if domain == "fail.example.test" {
                return Err("connection refused".to_string());
            }
            Ok(self.status)
        }
    }

    #[tokio::test]
    async fn status_probe_only_requests_in_scope_domains_and_classifies_statuses() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _home = crate::config::test_support::IsolatedOxsyHome::new("domain-status-probe").await;
        let dns = MockDns::start(vec![
            ("example.test".into(), DNS_TYPE_A, a_rdata([1, 2, 3, 4])),
            ("rand.example.test".into(), DNS_TYPE_A, a_rdata([9, 9, 9, 9])),
            ("in.example.test".into(), DNS_TYPE_A, a_rdata([5, 6, 7, 8])),
            ("out.example.test".into(), DNS_TYPE_A, a_rdata([6, 6, 6, 6])),
            ("fail.example.test".into(), DNS_TYPE_A, a_rdata([7, 7, 7, 7])),
        ])
        .await;
        struct FixedSource;
        #[async_trait]
        impl DomainSource for FixedSource {
            fn id(&self) -> &str {
                "fixed2"
            }
            async fn collect(&self, _ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
                Ok(vec![
                    DomainCandidate::new("in.example.test", AssetSource::Dns),
                    DomainCandidate::new("out.example.test", AssetSource::Dns),
                    DomainCandidate::new("fail.example.test", AssetSource::Dns),
                ])
            }
        }
        sources_guard.register(Arc::new(FixedSource));
        let calls = Arc::new(StdMutex::new(Vec::new()));
        let options = DomainCollectOptions {
            sources: vec!["fixed2".to_string()],
            status_probe: true,
            whois: false,
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("rand".to_string()),
            probe: Some(Arc::new(CountingProber { calls: Arc::clone(&calls), status: 200 })),
            ..Default::default()
        };
        let scope = ScopePolicy {
            domains: vec![
                "in.example.test".to_string(),
                "fail.example.test".to_string(),
                "example.test".to_string(),
            ],
            ..Default::default()
        };
        let tc = test_context("example.test", options, Some(scope));
        let report = collect_domain_report(&tc.ctx).await.unwrap();
        sources_guard.unregister("fixed2");
        let probed = calls.lock().unwrap().clone();
        assert!(probed.contains(&"in.example.test".to_string()), "{probed:?}");
        assert!(probed.contains(&"example.test".to_string()), "{probed:?}");
        assert!(
            !probed.contains(&"out.example.test".to_string()),
            "out-of-scope domain must not receive a direct HTTP request: {probed:?}"
        );
        let in_entry = report.entries.iter().find(|e| e.domain == "in.example.test").unwrap();
        assert_eq!(in_entry.status, DomainStatus::Accessible);
        assert_eq!(in_entry.http_status, Some(200));
        let out_entry = report.entries.iter().find(|e| e.domain == "out.example.test").unwrap();
        assert_eq!(out_entry.status, DomainStatus::DnsOnly);
        let fail_entry = report.entries.iter().find(|e| e.domain == "fail.example.test").unwrap();
        assert_eq!(fail_entry.status, DomainStatus::ResolvedNoResponse);
        assert!(fail_entry.error.as_deref().unwrap_or("").contains("connection refused"));
        assert_eq!(fail_entry.http_status, None);
        assert_eq!(out_entry.http_status, None);
        assert_eq!(
            tc.assets.list(&super::super::AssetFilter { q: Some("out.example.test".into()), limit: 10, ..Default::default() }).0[0]
                .attributes
                .get("probe_skipped")
                .and_then(Value::as_str),
            Some("out_of_scope")
        );
    }

    #[tokio::test]
    async fn ct_source_parses_crtsh_json_from_local_mock_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let body = r#"[
                        {"name_value":"*.api.example.test\nwww.example.test","common_name":"example.test","not_before":"2024-01-01"},
                        {"name_value":"other.test","common_name":"other.test"}
                    ]"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let options = DomainCollectOptions {
            sources: vec!["ct".to_string()],
            status_probe: false,
            whois: false,
            crt_base_url: Some(format!("http://127.0.0.1:{}", addr.port())),
            ..Default::default()
        };
        let tc = test_context("example.test", options, None);
        let candidates = CertTransparencySource::new().collect(&tc.ctx).await.unwrap();
        let domains: Vec<&str> = candidates.iter().map(|c| c.domain.as_str()).collect();
        assert!(domains.contains(&"api.example.test"), "{domains:?}");
        assert!(domains.contains(&"www.example.test"), "{domains:?}");
        assert!(!domains.iter().any(|d| d.contains("other.test")), "{domains:?}");
    }

    #[tokio::test]
    async fn existing_data_source_extracts_domains_from_traffic_js() {
        let dir = crate::agents::testing::TempDir::new("assets-existing");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let req = json!({
            "key": "js1", "phase": "request",
            "request": {"method":"GET","url":"https://app.example.test/static/app.js","headers":{},"timestamp_ms":100}
        });
        let body = r#"fetch("https://api.example.test/v1/users"); const other = "https://evil.other.test/x";"#;
        let res = json!({
            "key": "js1", "phase": "response",
            "response": {
                "status":200,"status_text":"OK",
                "headers":{"Content-Type":"application/javascript"},
                "mime":"application/javascript","resource_type":"Script",
                "body": body, "body_encoding":"text", "body_truncated": false,
                "encoded_data_length": body.len(),
                "timing":{"duration_ms":1.0,"ttfb_ms":0.5}
            }
        });
        assert!(traffic.handle_notification_for_project(&req, Some("sess-1"), Some("inst"), Some("proj-1")));
        assert!(traffic.handle_notification_for_project(&res, Some("sess-1"), Some("inst"), Some("proj-1")));
        let store = Arc::new(AssetStore::new(super::super::AssetStoreConfig::default()));
        let ctx = DomainSourceContext {
            target_domain: "example.test".to_string(),
            project_id: Some("proj-1".to_string()),
            session_id: Some("sess-1".to_string()),
            scope: None,
            policy: BrowserPolicyConfig { block_private: false, ..Default::default() },
            traffic: Some(traffic),
            assets: store,
            options: DomainCollectOptions::default(),
            rate_limiter: Arc::new(RateLimiter::new(100.0)),
            query_budget: Arc::new(TestAtomicUsize::new(100)),
            cancel_flag: None,
        };
        let candidates = ExistingDataDomainSource::new().collect(&ctx).await.unwrap();
        let domains: Vec<&str> = candidates.iter().map(|c| c.domain.as_str()).collect();
        assert!(domains.contains(&"api.example.test"), "{domains:?}");
        assert!(!domains.iter().any(|d| d.contains("other.test")), "{domains:?}");
        let _ = dir;
    }

    #[tokio::test]
    async fn whois_lookup_parses_fields_from_local_mock_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf).await;
            let body = "Domain Name: EXAMPLE.TEST\r\nRegistrar: Mock Registrar\r\nCreation Date: 2020-01-01\r\nRegistry Expiry Date: 2030-01-01\r\nName Server: NS1.EXAMPLE.TEST\r\nDomain Status: clientTransferProhibited\r\n";
            let _ = sock.write_all(body.as_bytes()).await;
        });
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let limiter = RateLimiter::new(1000.0);
        let info = whois_lookup(
            "example.test",
            Some(&format!("127.0.0.1:{}", addr.port())),
            None,
            &policy,
            2000,
            &limiter,
            None,
        )
        .await
        .unwrap();
        assert_eq!(info.registrar.as_deref(), Some("Mock Registrar"));
        assert_eq!(info.creation_date.as_deref(), Some("2020-01-01"));
        assert_eq!(info.expiry_date.as_deref(), Some("2030-01-01"));
        assert_eq!(info.name_servers, vec!["ns1.example.test"]);
        assert!(info.statuses.iter().any(|s| s == "clientTransferProhibited"));
    }

    #[tokio::test]
    async fn rate_limiter_spaces_requests_per_key() {
        let limiter = RateLimiter::new(100.0); // 10ms interval
        let start = Instant::now();
        for _ in 0..4 {
            limiter.acquire("target.test").await;
        }
        assert!(start.elapsed() >= Duration::from_millis(25), "elapsed {:?}", start.elapsed());
    }

    #[tokio::test]
    async fn ct_source_uses_long_timeout_for_slow_crtsh_responses() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            // Longer than the configured short timeout (50ms) but far below the CT minimum.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let body = r#"[{"name_value":"slow.example.test","common_name":"slow.example.test"}]"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        let options = DomainCollectOptions {
            sources: vec!["ct".to_string()],
            status_probe: false,
            whois: false,
            timeout_ms: 50,
            crt_base_url: Some(format!("http://127.0.0.1:{}", addr.port())),
            ..Default::default()
        };
        let tc = test_context("example.test", options, None);
        let candidates = CertTransparencySource::new().collect(&tc.ctx).await.unwrap();
        assert!(candidates.iter().any(|c| c.domain == "slow.example.test"), "{candidates:?}");
    }

    #[tokio::test]
    async fn ct_source_reads_large_crtsh_responses_over_4mib() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let pad = "a".repeat(5 * 1024 * 1024);
            let body = format!(
                r#"[{{"name_value":"large.example.test","common_name":"large.example.test","pad":"{pad}"}}]"#
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        let options = DomainCollectOptions {
            sources: vec!["ct".to_string()],
            status_probe: false,
            whois: false,
            crt_base_url: Some(format!("http://127.0.0.1:{}", addr.port())),
            ..Default::default()
        };
        let tc = test_context("example.test", options, None);
        let candidates = CertTransparencySource::new().collect(&tc.ctx).await.unwrap();
        assert!(candidates.iter().any(|c| c.domain == "large.example.test"), "{candidates:?}");
        assert!(
            DEFAULT_MAX_DOMAINS >= 1_000,
            "domain collection cap must not truncate large CT result sets: {DEFAULT_MAX_DOMAINS}"
        );
    }

    #[test]
    fn crt_trusted_hosts_require_https_and_exact_host_match() {
        let narrow = ScopePolicy {
            domains: vec!["baidu.com".into()],
            ..Default::default()
        };
        // The official default https://crt.sh query is outside the project scope, yet passes
        // the fixed trusted-host list (same mechanism as the mapping-platform transport).
        let crt_url = Url::parse("https://crt.sh/?q=%25.baidu.com&output=json").unwrap();
        assert!(narrow.check_url(crt_url.as_str()).is_err());
        assert!(check_scope_hop(&crt_url, &narrow, CRT_TRUSTED_HOSTS, false).is_ok());
        assert!(check_scope_hop(&crt_url, &narrow, &[], false).is_err());

        // Non-https is never trusted (plain http crt.sh stays rejected).
        let http_crt = Url::parse("http://crt.sh/?q=%25.baidu.com").unwrap();
        let err = check_scope_hop(&http_crt, &narrow, CRT_TRUSTED_HOSTS, false).unwrap_err();
        assert!(err.contains("out of scope"), "{err}");

        // Subdomain / lookalike hosts are not trusted (exact host match only, no `ends_with`).
        for url in [
            "https://sub.crt.sh/?q=x",
            "https://crt.sh.evil.example/?q=x",
            "https://evil.example/?q=x",
            "https://crt.sh@evil.example/?q=x",
        ] {
            let parsed = Url::parse(url).unwrap();
            assert!(
                check_scope_hop(&parsed, &narrow, CRT_TRUSTED_HOSTS, false).is_err(),
                "{url}"
            );
        }

        // A redirect hop from crt.sh to a non-trusted out-of-scope host must be rejected.
        let evil = Url::parse("https://evil.example/").unwrap();
        let err = check_scope_hop(&evil, &narrow, CRT_TRUSTED_HOSTS, true).unwrap_err();
        assert!(err.contains("out of scope on redirect"), "{err}");

        // Hosts explicitly inside the project scope pass normally without the trusted list.
        let in_scope = ScopePolicy {
            domains: vec!["crt.sh".into()],
            ..Default::default()
        };
        assert!(check_scope_hop(&crt_url, &in_scope, &[], false).is_ok());
    }

    #[tokio::test]
    async fn scoped_http_rejects_redirect_to_out_of_scope_host_on_later_hop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Out-of-scope redirect target: must never receive a request.
        let evil_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_addr = evil_listener.local_addr().unwrap();
        let evil_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&evil_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = evil_listener.accept().await else { break };
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            }
        });
        // In-scope host/port answering with a redirect to the out-of-scope port.
        let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let location = format!("http://127.0.0.1:{}/evil", evil_addr.port());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = redirect_listener.accept().await else { break };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        // Only the redirecting origin is authorized; the redirect target (same IP, other port)
        // is out of scope.
        let scope = ScopePolicy {
            domains: vec![format!("127.0.0.1:{}", redirect_addr.port())],
            ..Default::default()
        };
        let policy = BrowserPolicyConfig {
            block_private: false,
            ..Default::default()
        };
        let url = format!("http://127.0.0.1:{}/start", redirect_addr.port());
        let err = scoped_http_get(&url, &[], &policy, Some(&scope), &[], 2_000, 4096, None, None)
            .await
            .unwrap_err();
        assert!(err.contains("out of scope on redirect"), "{err}");
        assert_eq!(
            evil_hits.load(Ordering::SeqCst),
            0,
            "redirect target outside the project scope must not be requested"
        );
    }

    #[tokio::test]
    async fn ct_source_custom_base_url_is_checked_against_project_scope() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_for_task = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                hits_for_task.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"[{"name_value":"api.baidu.com","common_name":"baidu.com"}]"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        // Custom crt_base_url (local mock) gets an empty trusted list: out-of-scope mock host
        // is rejected before any request is sent.
        let options = DomainCollectOptions {
            sources: vec!["ct".to_string()],
            status_probe: false,
            whois: false,
            crt_base_url: Some(format!("http://127.0.0.1:{}", addr.port())),
            ..Default::default()
        };
        let scope = ScopePolicy {
            domains: vec!["baidu.com".into()],
            ..Default::default()
        };
        let tc = test_context("baidu.com", options, Some(scope));
        let err = CertTransparencySource::new()
            .collect(&tc.ctx)
            .await
            .unwrap_err();
        assert!(err.contains("out of scope"), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // When the mock host is inside the project scope, the request succeeds.
        let options = DomainCollectOptions {
            sources: vec!["ct".to_string()],
            status_probe: false,
            whois: false,
            crt_base_url: Some(format!("http://127.0.0.1:{}", addr.port())),
            ..Default::default()
        };
        let scope = ScopePolicy {
            domains: vec![format!("127.0.0.1:{}", addr.port())],
            ..Default::default()
        };
        let tc = test_context("baidu.com", options, Some(scope));
        let candidates = CertTransparencySource::new()
            .collect(&tc.ctx)
            .await
            .unwrap();
        assert!(candidates.iter().any(|c| c.domain == "api.baidu.com"), "{candidates:?}");
        assert!(hits.load(Ordering::SeqCst) >= 1);
    }

    #[test]
    fn whois_trusted_host_requires_https_and_exact_host() {
        let narrow = ScopePolicy {
            domains: vec!["authorized.test".into()],
            ..Default::default()
        };
        let https = Url::parse("https://rdap.iana.org/domain/example.test").unwrap();
        assert!(check_scope_hop(&https, &narrow, WHOIS_TRUSTED_HOSTS, false).is_ok());
        let http = Url::parse("http://rdap.iana.org/domain/example.test").unwrap();
        assert!(
            check_scope_hop(&http, &narrow, WHOIS_TRUSTED_HOSTS, false).is_err(),
            "plaintext http must not be treated as a trusted whois/RDAP source"
        );
        let lookalike = Url::parse("https://rdap.iana.org.evil.test/domain/example.test").unwrap();
        assert!(check_scope_hop(&lookalike, &narrow, WHOIS_TRUSTED_HOSTS, false).is_err());
        let other = Url::parse("https://whois.evil.test/").unwrap();
        assert!(check_scope_hop(&other, &narrow, WHOIS_TRUSTED_HOSTS, false).is_err());
        assert_eq!(WHOIS_TRUSTED_HOSTS, &["rdap.iana.org"]);
    }

    #[tokio::test]
    async fn whois_out_of_scope_server_and_referral_are_not_contacted() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let referral_addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_clone = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                accepted_clone.fetch_add(1, Ordering::SeqCst);
                let _ = sock.read(&mut [0u8; 64]).await;
                let _ = sock.write_all(b"Registrar: Referral\r\n").await;
            }
        });
        let policy = BrowserPolicyConfig {
            block_private: false,
            ..Default::default()
        };
        let limiter = RateLimiter::new(1000.0);
        // Only port 1 is allowed, so every real local whois server port is out of scope.
        let scope = ScopePolicy {
            cidrs: vec!["127.0.0.1/32".into()],
            ports: vec![1],
            ..Default::default()
        };
        let server_text = format!("{}", referral_addr);
        let err = whois_query_server(
            &server_text,
            "example.test",
            Some(&scope),
            &policy,
            Duration::from_millis(500),
            &limiter,
            None,
        )
        .await
        .unwrap_err();
        assert!(err.contains("out of scope"), "{err}");
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "out-of-scope server must not be contacted");

        // A referral returned by IANA pointing to an out-of-scope server is skipped too.
        let iana_reply = format!("refer: {}\r\n", server_text);
        let outcome = query_whois_referral(
            &iana_reply,
            "example.test",
            Some(&scope),
            &policy,
            Duration::from_millis(500),
            &limiter,
            None,
        )
        .await
        .unwrap();
        assert!(outcome.is_none(), "out-of-scope referral must be skipped: {outcome:?}");
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "out-of-scope referral must not be contacted");

        // Cloud metadata / link-local management address is always rejected by policy.
        let open = BrowserPolicyConfig {
            block_private: false,
            allow_metadata: true,
            ..Default::default()
        };
        assert!(authorize_whois_server("169.254.169.254", 43, None, &open).await.is_err());
        assert!(authorize_whois_server("100.100.100.200", 43, None, &open).await.is_err());
        let narrow = ScopePolicy {
            domains: vec!["authorized.test".into()],
            ..Default::default()
        };
        assert!(
            authorize_whois_server("rdap.iana.org", 43, Some(&narrow), &open)
                .await
                .is_err(),
            "plaintext (unencrypted) whois must not receive the trusted-host exemption"
        );
        server.abort();
    }

    #[test]
    fn dns_resolver_requires_policy_check_and_rejects_metadata_always() {
        let open = BrowserPolicyConfig {
            block_private: false,
            allow_metadata: true,
            ..Default::default()
        };
        let metadata: SocketAddr = "169.254.169.254:53".parse().unwrap();
        assert!(resolver_for_options_checked(Some(metadata), &open).is_err());
        let cgnat: SocketAddr = "100.100.100.200:53".parse().unwrap();
        assert!(resolver_for_options_checked(Some(cgnat), &open).is_err());
        let private: SocketAddr = "10.0.0.2:53".parse().unwrap();
        assert!(resolver_for_options_checked(Some(private), &open).is_ok());
        let strict = BrowserPolicyConfig { block_private: true, ..Default::default() };
        assert!(resolver_for_options_checked(Some(private), &strict).is_err());
        // The system resolver on WSL (private address) stays usable when not explicitly configured.
        assert!(resolver_for_options_checked(None, &strict).is_ok());
        let public: SocketAddr = "8.8.8.8:53".parse().unwrap();
        assert!(resolver_for_options_checked(Some(public), &strict).is_ok());
    }

    #[tokio::test]
    async fn dns_source_rejects_metadata_resolver_before_sending() {
        let metadata: SocketAddr = "169.254.169.254:53".parse().unwrap();
        let options = DomainCollectOptions {
            dns_resolver: Some(metadata),
            ..Default::default()
        };
        let tc = test_context("example.test", options, None);
        let err = DnsDomainSource::new().collect(&tc.ctx).await.unwrap_err();
        assert!(err.contains("blocked") || err.contains("metadata"), "{err}");
    }

    #[tokio::test]
    async fn domain_collect_marks_internal_addresses_and_skips_probe_unless_allowed() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        struct InternalSource {
            id: String,
        }
        #[async_trait]
        impl DomainSource for InternalSource {
            fn id(&self) -> &str {
                &self.id
            }
            async fn collect(&self, ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
                assert_eq!(ctx.target_domain, "example.test");
                let mut apex = DomainCandidate::new("example.test", AssetSource::Dns)
                    .with_summary("apex internal");
                apex.resolved_ips = vec!["10.0.0.5".to_string()];
                let mut api = DomainCandidate::new("api.example.test", AssetSource::Dns)
                    .with_summary("internal api");
                api.resolved_ips = vec!["10.0.0.5".to_string()];
                Ok(vec![apex, api])
            }
        }
        let source_id = format!("internal-src-{}", uuid::Uuid::new_v4().simple());
        sources_guard.register(Arc::new(InternalSource {
            id: source_id.clone(),
        }));

        // Blocked by project URL policy: assets are still written and marked internal, but no
        // HTTP probe is sent.
        let strict_calls = Arc::new(StdMutex::new(Vec::<String>::new()));
        let options = DomainCollectOptions {
            sources: vec![source_id.clone()],
            status_probe: true,
            whois: false,
            auto_add_dictionary: false,
            extract_dictionary: false,
            probe: Some(Arc::new(CountingProber {
                calls: Arc::clone(&strict_calls),
                status: 200,
            })),
            ..Default::default()
        };
        let mut tc = test_context("example.test", options, None);
        tc.ctx.policy = BrowserPolicyConfig { block_private: true, ..Default::default() };
        let report = collect_domain_report(&tc.ctx).await.unwrap();
        assert!(strict_calls.lock().unwrap().is_empty(), "internal address must not be probed when private blocked");
        let api_entry = report.entries.iter().find(|e| e.domain == "api.example.test").expect("internal subdomain kept");
        assert_eq!(api_entry.status, DomainStatus::DnsOnly);
        let (nodes, _) = tc.assets.list(&super::super::AssetFilter {
            project_id: Some("proj-1".into()),
            limit: 20,
            ..Default::default()
        });
        let api_node = nodes.iter().find(|n| n.value == "api.example.test").expect("api asset written");
        assert_eq!(api_node.attributes.get("internal").and_then(Value::as_bool), Some(true));
        assert_eq!(
            api_node.attributes.get("address_type").and_then(Value::as_str),
            Some("内网地址")
        );
        assert_eq!(
            api_node.attributes.get("probe_skipped").and_then(Value::as_str),
            Some("internal_address")
        );

        // Project allows private addresses: the same internal target is probed, still marked.
        let open_calls = Arc::new(StdMutex::new(Vec::<String>::new()));
        let options = DomainCollectOptions {
            sources: vec![source_id.clone()],
            status_probe: true,
            whois: false,
            auto_add_dictionary: false,
            extract_dictionary: false,
            probe: Some(Arc::new(CountingProber {
                calls: Arc::clone(&open_calls),
                status: 200,
            })),
            ..Default::default()
        };
        let tc_open = test_context("example.test", options, None);
        let report_open = collect_domain_report(&tc_open.ctx).await.unwrap();
        assert!(open_calls.lock().unwrap().iter().any(|h| h == "api.example.test"));
        let open_entry = report_open
            .entries
            .iter()
            .find(|e| e.domain == "api.example.test")
            .unwrap();
        assert_eq!(open_entry.status, DomainStatus::Accessible);
        let (nodes_open, _) = tc_open.assets.list(&super::super::AssetFilter {
            project_id: Some("proj-1".into()),
            limit: 20,
            ..Default::default()
        });
        let node_open = nodes_open.iter().find(|n| n.value == "api.example.test").unwrap();
        assert_eq!(node_open.attributes.get("internal").and_then(Value::as_bool), Some(true));
        sources_guard.unregister(&source_id);
    }

    #[tokio::test]
    async fn wildcard_baseline_does_not_mark_unresolved_subdomain_valid() {
        let dns = MockDns::start(vec![
            ("example.test".into(), DNS_TYPE_MX, mx_rdata(10, "ghost.example.test")),
            ("example.test".into(), DNS_TYPE_A, a_rdata([9, 9, 9, 9])),
            ("wild.example.test".into(), DNS_TYPE_A, a_rdata([9, 9, 9, 9])),
        ])
        .await;
        let options = DomainCollectOptions {
            sources: vec!["dns".to_string()],
            status_probe: false,
            whois: false,
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("wild".to_string()),
            auto_add_dictionary: false,
            extract_dictionary: false,
            ..Default::default()
        };
        let tc = test_context("example.test", options, None);
        let report = collect_domain_report(&tc.ctx).await.unwrap();
        assert_eq!(report.wildcard_baseline_ips, vec!["9.9.9.9"]);
        let domains: Vec<&str> = report.entries.iter().map(|e| e.domain.as_str()).collect();
        assert_eq!(domains, vec!["example.test"], "unresolved ghost subdomain must not be valid: {domains:?}");
        let (nodes, _) = tc.assets.list(&super::super::AssetFilter {
            project_id: Some("proj-1".into()),
            limit: 20,
            ..Default::default()
        });
        assert!(!nodes.iter().any(|n| n.value == "ghost.example.test"));
    }

    #[tokio::test]
    async fn domain_collect_aborts_slow_http_request_on_cancel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]")
                        .await;
                });
            }
        });
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let options = DomainCollectOptions {
            sources: vec!["ct".to_string()],
            status_probe: false,
            whois: false,
            timeout_ms: 5000,
            auto_add_dictionary: false,
            extract_dictionary: false,
            crt_base_url: Some(format!("http://127.0.0.1:{}", addr.port())),
            ..Default::default()
        };
        let mut tc = test_context("example.test", options, None);
        tc.ctx.cancel_flag = Some(Arc::clone(&cancel_flag));
        let trigger = Arc::clone(&cancel_flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            trigger.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let report = collect_domain_report(&tc.ctx).await.unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1500),
            "cancel must abort the in-flight request promptly, elapsed={elapsed:?}"
        );
        assert_eq!(report.assets_written, 0);
        assert!(report.warnings.iter().any(|w| w.contains("cancelled")), "{:?}", report.warnings);
        server.abort();
    }

    #[tokio::test]
    async fn cancel_during_dns_resolution_skips_probes_whois_and_asset_writes() {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&cancel_flag);
        let dns = MockDns::start_with_hook(
            vec![
                ("example.test".into(), DNS_TYPE_MX, mx_rdata(10, "api.example.test")),
                ("example.test".into(), DNS_TYPE_A, a_rdata([1, 2, 3, 4])),
                ("wild.example.test".into(), DNS_TYPE_A, a_rdata([9, 9, 9, 9])),
                ("api.example.test".into(), DNS_TYPE_A, a_rdata([5, 6, 7, 8])),
            ],
            Some(Arc::new(move |name, qtype| {
                if qtype == DNS_TYPE_A && name.eq_ignore_ascii_case("api.example.test") {
                    hook_flag.store(true, Ordering::SeqCst);
                }
            })),
        )
        .await;
        let whois_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let whois_addr = whois_listener.local_addr().unwrap();
        let whois_accepts = Arc::new(AtomicUsize::new(0));
        let accepts = Arc::clone(&whois_accepts);
        let whois_server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = whois_listener.accept().await {
                accepts.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 128];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(b"Registrar: Should Not Query\r\n").await;
            }
        });
        let probe_calls = Arc::new(StdMutex::new(Vec::<String>::new()));
        let options = DomainCollectOptions {
            sources: vec!["dns".to_string()],
            status_probe: true,
            whois: true,
            whois_server: Some(format!("{}", whois_addr)),
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("wild".to_string()),
            auto_add_dictionary: false,
            extract_dictionary: false,
            probe: Some(Arc::new(CountingProber {
                calls: Arc::clone(&probe_calls),
                status: 200,
            })),
            ..Default::default()
        };
        let mut tc = test_context("example.test", options, None);
        tc.ctx.cancel_flag = Some(Arc::clone(&cancel_flag));
        let report = collect_domain_report(&tc.ctx).await.unwrap();
        assert!(report.warnings.iter().any(|w| w.contains("cancelled")), "{:?}", report.warnings);
        assert_eq!(report.assets_written, 0);
        assert!(probe_calls.lock().unwrap().is_empty(), "no probe after cancel: {:?}", probe_calls.lock().unwrap());
        assert_eq!(whois_accepts.load(Ordering::SeqCst), 0, "whois must not be queried after cancel");
        let (_, total) = tc.assets.list(&super::super::AssetFilter {
            project_id: Some("proj-1".into()),
            limit: 20,
            ..Default::default()
        });
        assert_eq!(total, 0, "no assets written after cancel");
        whois_server.abort();
    }

    #[tokio::test]
    async fn whois_query_aborts_slow_server_response_on_cancel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 128];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let _ = sock.write_all(b"Registrar: Late\r\n").await;
                });
            }
        });
        let flag = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            trigger.store(true, Ordering::SeqCst);
        });
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let limiter = RateLimiter::new(1000.0);
        let started = Instant::now();
        let err = whois_query_server(
            &addr.to_string(),
            "example.test",
            None,
            &policy,
            Duration::from_secs(5),
            &limiter,
            Some(&flag),
        )
        .await
        .unwrap_err();
        assert!(cancel::is_cancel_error(&err), "{err}");
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "whois cancel must not wait for response timeout: {:?}",
            started.elapsed()
        );
        server.abort();
    }

}
