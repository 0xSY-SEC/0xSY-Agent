//! Client and merge logic for the 0xSY Recon asset/scope sync API.
//!
//! 0xSY Recon exposes:
//! * `GET /api/projects` → `{items: [{id, name, ...}], ...}`
//! * `GET /api/sync/scope?project_id=<id>` → project + scope (`domains`, `ips`, `cidr`)
//! * `GET /api/sync/assets?project_id=<id>&offset=&limit=` → paged assets
//!
//! The HTTP transport is behind [`ReconClient`] so web handlers can be tested without any
//! network access. Scope merging/validation is kept pure in [`apply_recon_sync`].

use crate::scope::{MAX_SCOPE_DOMAINS, ScopePolicy};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// Per-request timeout for calls to 0xSY Recon.
pub const RECON_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Overall deadline for one `fetch_scope + fetch_all_assets` sync operation.
pub const RECON_SYNC_DEADLINE: Duration = Duration::from_secs(60);
/// Maximum response body size accepted from 0xSY Recon (single response).
pub const RECON_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of `skipped_invalid` entries returned to the caller.
pub const MAX_SKIPPED_INVALID_ENTRIES: usize = 200;
/// Maximum number of assets requested per page.
pub const RECON_ASSET_PAGE_LIMIT: usize = 2000;
/// Page limits tried in order when a single asset page exceeds the response size limit.
const RECON_ASSET_PAGE_LIMIT_STEPS: [usize; 4] = [RECON_ASSET_PAGE_LIMIT, 1000, 500, 200];
/// Hard cap on asset pages fetched for one sync operation.
pub const RECON_ASSET_MAX_PAGES: usize = 50;
/// Asset kinds that can contribute to project scope syncing.
pub const RECON_SYNC_ASSET_KINDS: [&str; 3] = ["domain", "subdomain", "ip"];

/// Structured error returned by [`ReconClient`] implementations.
///
/// Keeping categories separate lets the web layer map upstream 4xx, timeouts, size limits and
/// pagination caps to distinct readable errors instead of collapsing everything into
/// "recon unreachable". Upstream response bodies are never included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconClientError {
    /// Upstream returned a non-2xx HTTP status.
    HttpStatus(u16),
    /// The shared sync deadline elapsed before or during a request.
    DeadlineExceeded,
    /// A single HTTP request timed out.
    RequestTimeout,
    /// A single response body exceeded [`RECON_MAX_RESPONSE_BYTES`].
    ResponseTooLarge,
    /// Asset pagination exceeded [`RECON_ASSET_MAX_PAGES`].
    PaginationLimit,
    /// A 2xx response body was not valid JSON.
    InvalidJson,
    /// Connection, DNS or protocol failure (safe message, no upstream body).
    Transport(String),
    /// Generic client error (used by test doubles and URL validation).
    Other(String),
}

impl fmt::Display for ReconClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpStatus(code) => write!(f, "recon returned HTTP {code}"),
            Self::DeadlineExceeded => f.write_str("recon sync deadline exceeded"),
            Self::RequestTimeout => f.write_str("request timed out"),
            Self::ResponseTooLarge => f.write_str("recon response exceeded size limit"),
            Self::PaginationLimit => write!(
                f,
                "asset pagination exceeded {RECON_ASSET_MAX_PAGES} pages (limit {RECON_ASSET_PAGE_LIMIT}/page)"
            ),
            Self::InvalidJson => f.write_str("invalid JSON response from recon"),
            Self::Transport(message) | Self::Other(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ReconClientError {}

impl From<String> for ReconClientError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<&str> for ReconClientError {
    fn from(message: &str) -> Self {
        Self::Other(message.to_string())
    }
}

/// Minimal project identity returned by Recon (extra fields are ignored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconProject {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ReconProjectsResponse {
    #[serde(default)]
    items: Vec<ReconProject>,
}

/// Scope block returned by Recon's `/api/sync/scope`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReconScope {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default, alias = "cidrs")]
    pub cidr: Vec<String>,
}

/// Asset counts returned by Recon's `/api/sync/scope` (`counts.by_kind`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReconCounts {
    #[serde(default)]
    pub by_kind: std::collections::HashMap<String, usize>,
}

/// Response body of Recon's `/api/sync/scope`.
#[derive(Debug, Clone, Deserialize)]
pub struct ReconScopeResponse {
    pub project: ReconProject,
    #[serde(default)]
    pub scope: ReconScope,
    #[serde(default)]
    pub counts: Option<ReconCounts>,
}

/// One asset row needed by sync (other fields are ignored).
#[derive(Debug, Clone, Deserialize)]
pub struct ReconAsset {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub value: String,
}

/// One page returned by Recon's `/api/sync/assets`.
#[derive(Debug, Clone, Deserialize)]
pub struct ReconAssetsPage {
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub assets: Vec<ReconAsset>,
}

/// Injectable 0xSY Recon HTTP client.
#[async_trait]
pub trait ReconClient: Send + Sync {
    /// Fetch and normalize Recon's project list.
    async fn list_projects(&self, base_url: &str) -> Result<Vec<ReconProject>, ReconClientError>;
    /// Fetch one Recon project and its configured scope, bounded by `timeout`.
    async fn fetch_scope(
        &self,
        base_url: &str,
        project_id: &str,
        timeout: Duration,
    ) -> Result<ReconScopeResponse, ReconClientError>;
    /// Fetch one page of Recon assets for `project_id`, optionally filtered by `kind`.
    async fn fetch_assets(
        &self,
        base_url: &str,
        project_id: &str,
        kind: Option<&str>,
        offset: usize,
        limit: usize,
        timeout: Duration,
    ) -> Result<ReconAssetsPage, ReconClientError>;

    /// Generic GET returning raw JSON from Recon (used by the `recon_platform` tool for task,
    /// asset, site and summary APIs). Injections may override this for tests.
    async fn get_json_value(
        &self,
        _base_url: &str,
        _path: &str,
        _query: &[(&str, String)],
    ) -> Result<serde_json::Value, ReconClientError> {
        Err(ReconClientError::Other(
            "this recon client does not support generic GET requests".to_string(),
        ))
    }

    /// Generic POST JSON returning raw JSON from Recon (used by `recon_platform` to dispatch
    /// tasks and cancel tasks).
    async fn post_json_value(
        &self,
        _base_url: &str,
        _path: &str,
        _body: &serde_json::Value,
    ) -> Result<serde_json::Value, ReconClientError> {
        Err(ReconClientError::Other(
            "this recon client does not support generic POST requests".to_string(),
        ))
    }
}

/// Hostname resolver used by [`HttpReconClient`] at connection time.
///
/// Tests inject a deterministic resolver so DNS pinning / blocked-range checks never touch the
/// real network.
#[async_trait]
pub trait ReconHostResolver: Send + Sync {
    /// Resolve `host` to one or more IP addresses (order preserved, duplicates allowed).
    async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, ReconClientError>;
}

struct SystemReconHostResolver;

#[async_trait]
impl ReconHostResolver for SystemReconHostResolver {
    async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, ReconClientError> {
        let iter = tokio::net::lookup_host((host, 0u16))
            .await
            .map_err(|_| ReconClientError::Transport("lookup failed".to_string()))?;
        let mut ips = Vec::new();
        for addr in iter {
            if !ips.contains(&addr.ip()) {
                ips.push(addr.ip());
            }
        }
        Ok(ips)
    }
}

struct ReconDnsResolver {
    resolver: Arc<dyn ReconHostResolver>,
}

fn boxed_recon_transport_error(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(ReconClientError::Transport(message.into()))
}

impl reqwest::dns::Resolve for ReconDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = Arc::clone(&self.resolver);
        let host = name.as_str().to_string();
        Box::pin(async move {
            let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if matches!(normalized.as_str(), "metadata.google.internal" | "metadata") {
                return Err(boxed_recon_transport_error(
                    "recon URL must not target cloud metadata hostnames",
                ));
            }
            let ips = resolver.resolve_host(&host).await.map_err(|err| {
                boxed_recon_transport_error(format!("recon host resolution failed: {err}"))
            })?;
            if ips.is_empty() {
                return Err(boxed_recon_transport_error(
                    "recon host resolved to no addresses",
                ));
            }
            if let Some(blocked) = ips.iter().find(|ip| crate::config::recon_url_ip_blocked(**ip)) {
                return Err(boxed_recon_transport_error(format!(
                    "recon host resolves to blocked address {blocked}"
                )));
            }
            let addrs: Vec<SocketAddr> = ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 0))
                .collect();
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Real reqwest-backed Recon client with a bounded timeout, redirects disabled, environment
/// proxies disabled and connection-time DNS validation/pinning.
#[derive(Debug, Clone)]
pub struct HttpReconClient {
    client: reqwest::Client,
}

impl HttpReconClient {
    /// Build the client fail-fast; never falls back to an unbounded/default reqwest client.
    pub fn new() -> Result<Self, String> {
        Self::with_host_resolver(Arc::new(SystemReconHostResolver))
    }

    /// Build a client with an injected hostname resolver (used by tests, no real DNS).
    pub(crate) fn with_host_resolver(resolver: Arc<dyn ReconHostResolver>) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(RECON_REQUEST_TIMEOUT)
            .connect_timeout(RECON_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(ReconDnsResolver { resolver })
            .build()
            .map_err(|_| "failed to build recon HTTP client".to_string())?;
        Ok(Self { client })
    }

    fn endpoint(base_url: &str, path: &str) -> String {
        format!("{}/{}", base_url.trim_end_matches('/'), path.trim_start_matches('/'))
    }

    fn find_resolver_error(err: &reqwest::Error) -> Option<ReconClientError> {
        let mut source: Option<&(dyn std::error::Error + 'static)> =
            Some(err as &(dyn std::error::Error + 'static));
        while let Some(current) = source {
            if let Some(found) = current.downcast_ref::<ReconClientError>()
                && matches!(found, ReconClientError::Transport(_))
            {
                return Some((*found).clone());
            }
            let text = current.to_string();
            if text.contains("recon host ") || text.contains("recon URL ") {
                return Some(ReconClientError::Transport(text));
            }
            source = current.source();
        }
        None
    }

    fn map_send_error(err: reqwest::Error) -> ReconClientError {
        if let Some(resolver_error) = Self::find_resolver_error(&err) {
            return resolver_error;
        }
        if err.is_timeout() {
            ReconClientError::RequestTimeout
        } else if err.is_connect() {
            ReconClientError::Transport("connection failed".to_string())
        } else {
            ReconClientError::Transport("request failed".to_string())
        }
    }

    fn request_url(
        base_url: &str,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<String, ReconClientError> {
        // Re-validate the base URL before every request (defense against config bypass).
        let base = crate::config::normalize_recon_base_url(base_url)
            .map_err(ReconClientError::Other)?;
        let mut url = url::Url::parse(&Self::endpoint(&base, path))
            .map_err(|_| ReconClientError::Other("invalid recon URL".to_string()))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url.to_string())
    }

    async fn read_body_limited(
        mut response: reqwest::Response,
    ) -> Result<Vec<u8>, ReconClientError> {
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(Self::map_send_error)? {
            if body.len().saturating_add(chunk.len()) > RECON_MAX_RESPONSE_BYTES {
                return Err(ReconClientError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        timeout: Option<Duration>,
    ) -> Result<T, ReconClientError> {
        let mut request = self.client.get(url);
        if let Some(timeout) = timeout {
            if timeout.is_zero() {
                return Err(ReconClientError::DeadlineExceeded);
            }
            request = request.timeout(timeout);
        }
        let response = request.send().await.map_err(Self::map_send_error)?;
        let status = response.status();
        if !status.is_success() {
            // Never echo upstream body content in errors or logs.
            return Err(ReconClientError::HttpStatus(status.as_u16()));
        }
        let body = Self::read_body_limited(response).await?;
        serde_json::from_slice::<T>(&body).map_err(|_| ReconClientError::InvalidJson)
    }
}

impl Default for HttpReconClient {
    fn default() -> Self {
        Self::new().expect("failed to build recon HTTP client")
    }
}

#[async_trait]
impl ReconClient for HttpReconClient {
    async fn list_projects(&self, base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
        let url = Self::request_url(base_url, "/api/projects", &[])?;
        let response: ReconProjectsResponse = self.get_json(&url, None).await?;
        Ok(response.items)
    }

    async fn fetch_scope(
        &self,
        base_url: &str,
        project_id: &str,
        timeout: Duration,
    ) -> Result<ReconScopeResponse, ReconClientError> {
        let url = Self::request_url(
            base_url,
            "/api/sync/scope",
            &[("project_id", project_id.to_string())],
        )?;
        self.get_json(&url, Some(timeout)).await
    }

    async fn fetch_assets(
        &self,
        base_url: &str,
        project_id: &str,
        kind: Option<&str>,
        offset: usize,
        limit: usize,
        timeout: Duration,
    ) -> Result<ReconAssetsPage, ReconClientError> {
        let mut query = vec![("project_id", project_id.to_string())];
        if let Some(kind) = kind {
            query.push(("kind", kind.to_string()));
        }
        query.push(("offset", offset.to_string()));
        query.push(("limit", limit.to_string()));
        let url = Self::request_url(base_url, "/api/sync/assets", &query)?;
        self.get_json(&url, Some(timeout)).await
    }

    async fn get_json_value(
        &self,
        base_url: &str,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<serde_json::Value, ReconClientError> {
        let url = Self::request_url(base_url, path, query)?;
        self.get_json(&url, None).await
    }

    async fn post_json_value(
        &self,
        base_url: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ReconClientError> {
        let url = Self::request_url(base_url, path, &[])?;
        let request = self.client.post(url).json(body);
        let response = request.send().await.map_err(Self::map_send_error)?;
        let status = response.status();
        if !status.is_success() {
            return Err(ReconClientError::HttpStatus(status.as_u16()));
        }
        let body = Self::read_body_limited(response).await?;
        serde_json::from_slice::<serde_json::Value>(&body)
            .map_err(|_| ReconClientError::InvalidJson)
    }
}

fn remaining_until(deadline: tokio::time::Instant) -> Result<Duration, ReconClientError> {
    let now = tokio::time::Instant::now();
    if deadline <= now {
        return Err(ReconClientError::DeadlineExceeded);
    }
    Ok(deadline - now)
}

/// Fetch the Recon scope while honoring the shared sync deadline.
pub async fn fetch_scope_with_deadline(
    client: &dyn ReconClient,
    base_url: &str,
    project_id: &str,
    deadline: tokio::time::Instant,
) -> Result<ReconScopeResponse, ReconClientError> {
    let remaining = remaining_until(deadline)?;
    match tokio::time::timeout_at(
        deadline,
        client.fetch_scope(base_url, project_id, remaining),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(ReconClientError::DeadlineExceeded),
    }
}

/// Select only the asset kinds that can contribute to scope, using Recon's `counts.by_kind`.
///
/// A kind is skipped only when its count is explicitly present and zero. Missing keys or an
/// empty `by_kind` map fall back to fetching the kind (safe against response-shape drift).
pub fn sync_asset_kinds(counts: Option<&ReconCounts>) -> Vec<&'static str> {
    match counts {
        Some(counts) => RECON_SYNC_ASSET_KINDS
            .iter()
            .copied()
            .filter(|kind| match counts
                .by_kind
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(kind))
            {
                Some((_, count)) => *count > 0,
                None => true,
            })
            .collect(),
        None => RECON_SYNC_ASSET_KINDS.to_vec(),
    }
}

/// Fetch pages for the selected asset `kinds`, bounded by [`RECON_ASSET_MAX_PAGES`] across
/// all kinds and by the shared `deadline`.
///
/// When a single page exceeds the response size limit, the page `limit` is reduced
/// (`2000 -> 1000 -> 500 -> 200`) and the same offset is retried before failing.
pub async fn fetch_all_assets_for_kinds(
    client: &dyn ReconClient,
    base_url: &str,
    project_id: &str,
    kinds: &[&str],
    deadline: tokio::time::Instant,
) -> Result<Vec<ReconAsset>, ReconClientError> {
    let mut assets = Vec::new();
    let mut pages_used = 0usize;
    for kind in kinds {
        let mut offset = 0usize;
        let mut limit_index = 0usize;
        loop {
            if pages_used >= RECON_ASSET_MAX_PAGES {
                return Err(ReconClientError::PaginationLimit);
            }
            let remaining = remaining_until(deadline)?;
            let limit = RECON_ASSET_PAGE_LIMIT_STEPS[limit_index];
            let result = tokio::time::timeout_at(
                deadline,
                client.fetch_assets(
                    base_url,
                    project_id,
                    Some(kind),
                    offset,
                    limit,
                    remaining,
                ),
            )
            .await;
            let response = match result {
                Ok(Ok(response)) => response,
                Ok(Err(ReconClientError::ResponseTooLarge))
                    if limit_index + 1 < RECON_ASSET_PAGE_LIMIT_STEPS.len() =>
                {
                    limit_index += 1;
                    continue;
                }
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err(ReconClientError::DeadlineExceeded),
            };
            pages_used += 1;
            let received = response.assets.len();
            assets.extend(response.assets);
            if received == 0 {
                break;
            }
            offset = offset.saturating_add(received);
            if offset >= response.total {
                break;
            }
        }
    }
    Ok(assets)
}

/// Fetch all scope-relevant asset pages for a project (domain / subdomain / ip only).
pub async fn fetch_all_assets(
    client: &dyn ReconClient,
    base_url: &str,
    project_id: &str,
) -> Result<Vec<ReconAsset>, ReconClientError> {
    let deadline = tokio::time::Instant::now() + RECON_SYNC_DEADLINE;
    fetch_all_assets_for_kinds(
        client,
        base_url,
        project_id,
        &RECON_SYNC_ASSET_KINDS,
        deadline,
    )
    .await
}

/// Sync mode for the three Recon-managed scope fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconSyncMode {
    Merge,
    Replace,
}

impl ReconSyncMode {
    /// Parse an optional mode (`None` / blank? omitted defaults to merge; explicit blank is invalid).
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw {
            None => Ok(Self::Merge),
            Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "merge" => Ok(Self::Merge),
                "replace" => Ok(Self::Replace),
                _ => Err("mode must be \"merge\" or \"replace\"".to_string()),
            },
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Replace => "replace",
        }
    }
}

/// An invalid or filtered Recon scope value that was skipped during sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedInvalid {
    pub field: String,
    pub value: String,
    pub reason: String,
}

/// Valid entries rejected because a scope field reached its entry cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OverLimit {
    pub field: String,
    pub count: usize,
}

/// Counts of valid, unique entries supplied by Recon and accepted into the resulting scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScopeSyncCounts {
    pub domains: usize,
    pub ips: usize,
    pub cidrs: usize,
}

/// Asset IP classification counts for one sync.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct IpCounts {
    pub public: usize,
    pub private_excluded: usize,
    pub unsafe_excluded: usize,
}

/// Result of merging Recon scope/assets into an existing project policy.
#[derive(Debug, Clone)]
pub struct ScopeSyncResult {
    pub scope: ScopePolicy,
    pub synced: ScopeSyncCounts,
    pub skipped_invalid: Vec<SkippedInvalid>,
    pub skipped_invalid_total: usize,
    pub over_limit: Vec<OverLimit>,
    pub ip_counts: IpCounts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ScopeField {
    Domains,
    Ips,
    Cidrs,
}

impl ScopeField {
    fn name(self) -> &'static str {
        match self {
            Self::Domains => "scope.domains",
            Self::Ips => "scope.ips",
            Self::Cidrs => "scope.cidrs",
        }
    }
}

/// Reusable per-field validator: reuses one [`ScopePolicy`] per field instead of constructing a
/// temporary policy for every incoming entry.
struct ScopeValueValidator {
    domains_policy: ScopePolicy,
    ips_policy: ScopePolicy,
    cidrs_policy: ScopePolicy,
}

impl ScopeValueValidator {
    fn new() -> Self {
        Self {
            domains_policy: ScopePolicy {
                domains: vec![String::new()],
                ..Default::default()
            },
            ips_policy: ScopePolicy {
                ips: vec![String::new()],
                ..Default::default()
            },
            cidrs_policy: ScopePolicy {
                cidrs: vec![String::new()],
                ..Default::default()
            },
        }
    }

    fn validate_domain(&mut self, value: &str) -> Result<(), String> {
        {
            let slot = &mut self.domains_policy.domains[0];
            slot.clear();
            slot.push_str(value);
        }
        self.domains_policy.validate()
    }

    fn validate_ip(&mut self, value: &str) -> Result<(), String> {
        {
            let slot = &mut self.ips_policy.ips[0];
            slot.clear();
            slot.push_str(value);
        }
        self.ips_policy.validate()
    }

    fn validate_cidr(&mut self, value: &str) -> Result<(), String> {
        {
            let slot = &mut self.cidrs_policy.cidrs[0];
            slot.clear();
            slot.push_str(value);
        }
        self.cidrs_policy.validate()
    }
}

fn record_invalid(
    skipped: &mut Vec<SkippedInvalid>,
    seen: &mut HashSet<(ScopeField, String)>,
    field: ScopeField,
    value: &str,
    reason: String,
) {
    let key = (field, value.to_string());
    if seen.insert(key) {
        skipped.push(SkippedInvalid {
            field: field.name().to_string(),
            value: value.to_string(),
            reason,
        });
    }
}

fn record_over_limit(over_limit: &mut Vec<OverLimit>, field: ScopeField, count: usize) {
    if count == 0 {
        return;
    }
    if let Some(existing) = over_limit.iter_mut().find(|entry| entry.field == field.name()) {
        existing.count += count;
    } else {
        over_limit.push(OverLimit { field: field.name().to_string(), count });
    }
}

fn apply_field(
    existing: Vec<String>,
    incoming: &[String],
    field: ScopeField,
    mode: ReconSyncMode,
    max_entries: Option<usize>,
    public_values: Option<&HashSet<String>>,
    over_limit: &mut Vec<OverLimit>,
) -> (Vec<String>, usize, usize) {
    let mut out = if matches!(mode, ReconSyncMode::Merge) { existing } else { Vec::new() };
    let mut seen: HashSet<String> = out.iter().cloned().collect();
    let mut overflow = 0usize;
    let mut in_scope = 0usize;
    let mut public_in_scope = 0usize;
    for value in incoming {
        if seen.contains(value) {
            // `incoming` is already deduplicated, so a hit here is an entry that already
            // existed in the merged scope (or was added just before) and stays in scope.
            in_scope += 1;
            if public_values.is_some_and(|public| public.contains(value)) {
                public_in_scope += 1;
            }
            continue;
        }
        if let Some(max) = max_entries
            && out.len() >= max
        {
            overflow += 1;
            continue;
        }
        seen.insert(value.clone());
        out.push(value.clone());
        in_scope += 1;
        if public_values.is_some_and(|public| public.contains(value)) {
            public_in_scope += 1;
        }
    }
    record_over_limit(over_limit, field, overflow);
    (out, in_scope, public_in_scope)
}

/// Whether a validated domain entry is an IP literal (with or without port).
fn is_domain_entry_ip_literal(text: &str) -> bool {
    if text.starts_with('[') || text.parse::<IpAddr>().is_ok() {
        return true;
    }
    if let Some((host, _port)) = text.rsplit_once(':')
        && !host.contains(':')
        && host.parse::<IpAddr>().is_ok()
    {
        return true;
    }
    false
}

/// Convert one validated Recon domain entry into an Agent scope rule while preserving Recon's
/// suffix semantics.
///
/// Recon treats `example.com` as matching `api.example.com`; the Agent treats bare hostnames as
/// exact matches and only `*.example.com` as suffix matches (which covers the apex too). Plain
/// hostnames are therefore mapped to `*.host`; existing wildcard entries and IP literals keep
/// their explicit form. Port suffixes (`example.com:8443`) are preserved.
fn map_recon_domain_entry(raw: &str) -> String {
    let text = raw.trim();
    if text.starts_with("*.") || is_domain_entry_ip_literal(text) {
        return text.to_string();
    }
    if let Some((host, port)) = text.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return format!("*.{host}:{port}");
    }
    format!("*.{text}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconIpClass {
    Public,
    Private,
    Unsafe,
}

/// Classify an IP (asset or Recon-declared scope) for scope inclusion:
/// * `Unsafe`: loopback / link-local / cloud metadata / unspecified / multicast — always excluded.
/// * `Private`: RFC1918 / IPv6 ULA — excluded unless `include_private_ips=true`.
/// * `Public`: accepted into scope.
fn classify_recon_asset_ip(ip: IpAddr) -> ReconIpClass {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(_) => ip,
    };
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let unsafe_ip = octets[0] == 127
                || (octets[0] == 169 && octets[1] == 254)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
                || octets[0] == 0
                || (224..=239).contains(&octets[0]);
            if unsafe_ip {
                return ReconIpClass::Unsafe;
            }
            let private = octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168);
            if private { ReconIpClass::Private } else { ReconIpClass::Public }
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let unsafe_ip = v6 == Ipv6Addr::LOCALHOST
                || v6 == Ipv6Addr::UNSPECIFIED
                || (first & 0xffc0) == 0xfe80
                || (first & 0xff00) == 0xff00
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            if unsafe_ip {
                return ReconIpClass::Unsafe;
            }
            let private = (first & 0xfe00) == 0xfc00;
            if private { ReconIpClass::Private } else { ReconIpClass::Public }
        }
    }
}

fn parse_recon_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    let (addr_text, prefix_text) = match text.split_once('/') {
        Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
        None => (text, None),
    };
    let ip: IpAddr = addr_text.parse().ok()?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    let prefix = match prefix_text {
        Some(prefix) => prefix.parse::<u8>().ok()?,
        None => max_prefix,
    };
    if prefix > max_prefix {
        return None;
    }
    Some((ip, prefix))
}

fn cidr_fully_within(inner_net: IpAddr, inner_prefix: u8, outer_net: IpAddr, outer_prefix: u8) -> bool {
    fn matches(inner: u128, inner_prefix: u8, outer: u128, outer_prefix: u8, bits: u32) -> bool {
        if inner_prefix < outer_prefix {
            return false;
        }
        let outer_mask = if outer_prefix == 0 {
            0u128
        } else {
            u128::MAX << (bits - u32::from(outer_prefix))
        };
        let inner_mask = if inner_prefix == 0 {
            0u128
        } else {
            u128::MAX << (bits - u32::from(inner_prefix))
        };
        ((inner & inner_mask) & outer_mask) == (outer & outer_mask)
    }
    match (inner_net, outer_net) {
        (IpAddr::V4(inner), IpAddr::V4(outer)) => matches(
            u128::from(u32::from(inner)),
            inner_prefix,
            u128::from(u32::from(outer)),
            outer_prefix,
            32,
        ),
        (IpAddr::V6(inner), IpAddr::V6(outer)) => matches(
            u128::from(inner),
            inner_prefix,
            u128::from(outer),
            outer_prefix,
            128,
        ),
        _ => false,
    }
}

/// Whether a CIDR lies completely within the unsafe (loopback / link-local / metadata /
/// unspecified / multicast) ranges. Private RFC1918 / ULA ranges stay allowed here (Recon's
/// declared `scope.cidr` is explicit authorization; `include_private_ips` governs IP entries
/// such as `scope.ips` and asset IPs).
fn recon_cidr_fully_unsafe(raw: &str) -> bool {
    let Some((network, prefix)) = parse_recon_cidr(raw) else {
        return false;
    };
    let (network, prefix) = match network {
        IpAddr::V6(v6) if prefix >= 96 => match v6.to_ipv4_mapped() {
            Some(v4) => (IpAddr::V4(v4), prefix - 96),
            None => (IpAddr::V6(v6), prefix),
        },
        other => (other, prefix),
    };
    const V4_UNSAFE: [(Ipv4Addr, u8); 5] = [
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(100, 100, 100, 200), 32),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
    ];
    const V6_UNSAFE: [(Ipv6Addr, u8); 5] = [
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
        (Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), 128),
    ];
    match network {
        IpAddr::V4(_) => V4_UNSAFE.iter().any(|(outer, outer_prefix)| {
            cidr_fully_within(network, prefix, IpAddr::V4(*outer), *outer_prefix)
        }),
        IpAddr::V6(_) => V6_UNSAFE.iter().any(|(outer, outer_prefix)| {
            cidr_fully_within(network, prefix, IpAddr::V6(*outer), *outer_prefix)
        }),
    }
}

/// Validated/classified Recon inputs, computed independently of the project's current scope so
/// the expensive work can run outside the project write lock.
#[derive(Debug, Clone)]
pub struct PreparedReconSync {
    domains: Vec<String>,
    ips: Vec<String>,
    cidrs: Vec<String>,
    public_ips: HashSet<String>,
    skipped_invalid: Vec<SkippedInvalid>,
    skipped_invalid_total: usize,
    private_excluded: usize,
    unsafe_excluded: usize,
}

impl PreparedReconSync {
    /// Whether the incoming data contains at least one valid domain/IP/CIDR entry.
    pub fn has_scope_entries(&self) -> bool {
        !self.domains.is_empty() || !self.ips.is_empty() || !self.cidrs.is_empty()
    }
}

/// Validate, classify, convert and deduplicate Recon scope + assets without touching any project
/// state. [`apply_prepared_recon_sync`] then merges the prepared entries into the current scope.
pub fn prepare_recon_sync(
    recon_scope: &ReconScope,
    assets: &[ReconAsset],
    include_private_ips: bool,
) -> PreparedReconSync {
    let mut validator = ScopeValueValidator::new();
    let mut skipped_invalid = Vec::new();
    let mut seen_invalid = HashSet::new();

    let mut raw_domains = recon_scope.domains.clone();
    let mut raw_ips = recon_scope.ips.clone();
    for asset in assets {
        match asset.kind.trim().to_ascii_lowercase().as_str() {
            "domain" | "subdomain" => raw_domains.push(asset.value.clone()),
            "ip" => raw_ips.push(asset.value.clone()),
            _ => {}
        }
    }

    let mut domains = Vec::new();
    let mut seen_domains = HashSet::new();
    for value in raw_domains {
        if let Err(reason) = validator.validate_domain(&value) {
            record_invalid(
                &mut skipped_invalid,
                &mut seen_invalid,
                ScopeField::Domains,
                &value,
                reason,
            );
            continue;
        }
        let mapped = map_recon_domain_entry(&value);
        if seen_domains.insert(mapped.clone()) {
            domains.push(mapped);
        }
    }

    let mut ips = Vec::new();
    let mut public_ips = HashSet::new();
    let mut seen_ips = HashSet::new();
    let mut private_excluded = 0usize;
    let mut unsafe_excluded = 0usize;
    for value in raw_ips {
        if let Err(reason) = validator.validate_ip(&value) {
            record_invalid(
                &mut skipped_invalid,
                &mut seen_invalid,
                ScopeField::Ips,
                &value,
                reason,
            );
            continue;
        }
        if !seen_ips.insert(value.clone()) {
            continue;
        }
        let ip = match value.trim().parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => continue,
        };
        match classify_recon_asset_ip(ip) {
            ReconIpClass::Unsafe => {
                unsafe_excluded += 1;
                record_invalid(
                    &mut skipped_invalid,
                    &mut seen_invalid,
                    ScopeField::Ips,
                    &value,
                    "unsafe IP address excluded from scope.ips".to_string(),
                );
            }
            ReconIpClass::Private if !include_private_ips => {
                private_excluded += 1;
                record_invalid(
                    &mut skipped_invalid,
                    &mut seen_invalid,
                    ScopeField::Ips,
                    &value,
                    "private IP address excluded from scope.ips (set include_private_ips=true to include)"
                        .to_string(),
                );
            }
            ReconIpClass::Private => ips.push(value),
            ReconIpClass::Public => {
                public_ips.insert(value.clone());
                ips.push(value);
            }
        }
    }

    let mut cidrs = Vec::new();
    let mut seen_cidrs = HashSet::new();
    for value in &recon_scope.cidr {
        if let Err(reason) = validator.validate_cidr(value) {
            record_invalid(
                &mut skipped_invalid,
                &mut seen_invalid,
                ScopeField::Cidrs,
                value,
                reason,
            );
            continue;
        }
        if recon_cidr_fully_unsafe(value) {
            record_invalid(
                &mut skipped_invalid,
                &mut seen_invalid,
                ScopeField::Cidrs,
                value,
                "unsafe CIDR excluded from scope.cidrs".to_string(),
            );
            continue;
        }
        if seen_cidrs.insert(value.clone()) {
            cidrs.push(value.clone());
        }
    }

    let skipped_invalid_total = skipped_invalid.len();
    skipped_invalid.truncate(MAX_SKIPPED_INVALID_ENTRIES);

    PreparedReconSync {
        domains,
        ips,
        cidrs,
        public_ips,
        skipped_invalid,
        skipped_invalid_total,
        private_excluded,
        unsafe_excluded,
    }
}

/// Merge prepared Recon entries into `existing` according to `mode` using O(N) set lookups.
///
/// `merge` unions with the existing three fields while `replace` replaces only those three
/// fields and preserves every other project scope field (`exclude_domains`, `ports`,
/// `allow_ip_direct`). `synced` and `ip_counts.public` count only entries that ended up in the
/// resulting scope (after dedup and per-field caps).
pub fn apply_prepared_recon_sync(
    existing: Option<&ScopePolicy>,
    prepared: &PreparedReconSync,
    mode: ReconSyncMode,
) -> ScopeSyncResult {
    let mut scope = existing.cloned().unwrap_or_default();
    let mut over_limit = Vec::new();

    let base_domains = std::mem::take(&mut scope.domains);
    let base_ips = std::mem::take(&mut scope.ips);
    let base_cidrs = std::mem::take(&mut scope.cidrs);
    let (domains, domains_in_scope, _) = apply_field(
        base_domains,
        &prepared.domains,
        ScopeField::Domains,
        mode,
        Some(MAX_SCOPE_DOMAINS),
        None,
        &mut over_limit,
    );
    let (ips, ips_in_scope, public_ips_in_scope) = apply_field(
        base_ips,
        &prepared.ips,
        ScopeField::Ips,
        mode,
        Some(MAX_SCOPE_DOMAINS),
        Some(&prepared.public_ips),
        &mut over_limit,
    );
    let (cidrs, cidrs_in_scope, _) = apply_field(
        base_cidrs,
        &prepared.cidrs,
        ScopeField::Cidrs,
        mode,
        None,
        None,
        &mut over_limit,
    );
    scope.domains = domains;
    scope.ips = ips;
    scope.cidrs = cidrs;

    let synced = ScopeSyncCounts {
        domains: domains_in_scope,
        ips: ips_in_scope,
        cidrs: cidrs_in_scope,
    };
    let ip_counts = IpCounts {
        public: public_ips_in_scope,
        private_excluded: prepared.private_excluded,
        unsafe_excluded: prepared.unsafe_excluded,
    };

    ScopeSyncResult {
        scope,
        synced,
        skipped_invalid: prepared.skipped_invalid.clone(),
        skipped_invalid_total: prepared.skipped_invalid_total,
        over_limit,
        ip_counts,
    }
}

/// Merge Recon scope (and optional assets) into `existing` according to `mode`.
///
/// * `domains` ← Recon `scope.domains` + assets of kind `domain` / `subdomain`, converted to
///   Agent suffix rules (`example.com` → `*.example.com`; IP literals and existing wildcards are
///   kept as-is)
/// * `ips` ← Recon `scope.ips` + assets of kind `ip`, both classified by
///   [`classify_recon_asset_ip`]: unsafe addresses are always excluded and reported, private
///   addresses are included only when `include_private_ips=true`
/// * `cidrs` ← Recon `scope.cidr`, excluding and reporting entries fully inside unsafe ranges;
///   private CIDRs are kept as explicitly declared by Recon (independent of `include_private_ips`)
///
/// Each entry is validated individually through [`ScopePolicy::validate`]; invalid values are
/// skipped and reported instead of failing the whole sync. `merge` unions with the existing
/// three fields, while `replace` replaces only those three fields and preserves every other
/// project scope field (`exclude_domains`, `ports`, `allow_ip_direct`).
pub fn apply_recon_sync(
    existing: Option<&ScopePolicy>,
    recon_scope: &ReconScope,
    assets: &[ReconAsset],
    mode: ReconSyncMode,
) -> ScopeSyncResult {
    apply_recon_sync_with_options(existing, recon_scope, assets, mode, false)
}

/// Same as [`apply_recon_sync`], with explicit control over whether private/ULA IPs (declared
/// `scope.ips` and asset IPs) are included (`include_private_ips=false` excludes them by
/// default).
pub fn apply_recon_sync_with_options(
    existing: Option<&ScopePolicy>,
    recon_scope: &ReconScope,
    assets: &[ReconAsset],
    mode: ReconSyncMode,
    include_private_ips: bool,
) -> ScopeSyncResult {
    let prepared = prepare_recon_sync(recon_scope, assets, include_private_ips);
    apply_prepared_recon_sync(existing, &prepared, mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    fn test_asset(kind: &str, value: &str) -> ReconAsset {
        ReconAsset { kind: kind.to_string(), value: value.to_string() }
    }

    #[test]
    fn apply_recon_sync_merges_dedups_and_skips_invalid() {
        let existing = ScopePolicy {
            domains: vec!["old.example.com".into()],
            exclude_domains: vec!["cdn.example.com".into()],
            cidrs: vec!["10.0.0.0/24".into()],
            ips: vec!["10.0.0.1".into()],
            ports: vec![443],
            allow_ip_direct: true,
        };
        let recon = ReconScope {
            domains: vec!["example.com".into(), "bad domain".into(), "example.com".into()],
            ips: vec!["192.168.1.10".into(), "999.1.1.1".into()],
            cidr: vec!["192.168.2.0/24".into(), "10.0.0.0/33".into()],
        };
        let assets = vec![
            test_asset("domain", "example.com"),
            test_asset("subdomain", "api.example.com"),
            test_asset("subdomain", "not a host"),
            test_asset("ip", "::1"),
            test_asset("ip", "not-an-ip"),
            test_asset("url", "https://ignored.example.com"),
        ];

        let result = apply_recon_sync(Some(&existing), &recon, &assets, ReconSyncMode::Merge);

        assert_eq!(
            result.scope.domains,
            vec!["old.example.com", "*.example.com", "*.api.example.com"]
        );
        assert_eq!(result.scope.ips, vec!["10.0.0.1"]);
        assert_eq!(result.scope.cidrs, vec!["10.0.0.0/24", "192.168.2.0/24"]);
        assert_eq!(result.scope.exclude_domains, vec!["cdn.example.com"]);
        assert_eq!(result.scope.ports, vec![443]);
        assert!(result.scope.allow_ip_direct);
        assert_eq!(result.synced, ScopeSyncCounts { domains: 2, ips: 0, cidrs: 1 });
        assert_eq!(result.skipped_invalid.len(), 7);
        assert_eq!(result.skipped_invalid_total, 7);
        assert_eq!(result.ip_counts, IpCounts { public: 0, private_excluded: 1, unsafe_excluded: 1 });
        assert!(result.skipped_invalid.iter().any(|s| s.field == "scope.domains"
            && s.value == "bad domain"
            && s.reason.contains("scope.domains")));
        assert!(result.skipped_invalid.iter().any(|s| s.field == "scope.ips"
            && s.value == "999.1.1.1"));
        assert!(result.skipped_invalid.iter().any(|s| s.field == "scope.ips"
            && s.value == "192.168.1.10"
            && s.reason.contains("private")));
        assert!(result.skipped_invalid.iter().any(|s| s.field == "scope.cidrs"
            && s.value == "10.0.0.0/33"));
        assert!(result.skipped_invalid.iter().any(|s| s.field == "scope.ips"
            && s.value == "::1"
            && s.reason.contains("unsafe")));
    }

    #[test]
    fn apply_recon_sync_replace_replaces_only_synced_fields() {
        let existing = ScopePolicy {
            domains: vec!["old.example.com".into()],
            exclude_domains: vec!["cdn.example.com".into()],
            cidrs: vec!["10.0.0.0/24".into()],
            ips: vec!["10.0.0.1".into()],
            ports: vec![80, 443],
            allow_ip_direct: true,
        };
        let recon = ReconScope {
            domains: vec!["new.example.com".into()],
            ips: vec!["192.0.2.10".into()],
            cidr: vec!["192.0.2.0/24".into()],
        };
        let result = apply_recon_sync(Some(&existing), &recon, &[], ReconSyncMode::Replace);
        assert_eq!(result.scope.domains, vec!["*.new.example.com"]);
        assert_eq!(result.scope.ips, vec!["192.0.2.10"]);
        assert_eq!(result.scope.cidrs, vec!["192.0.2.0/24"]);
        assert_eq!(result.scope.exclude_domains, vec!["cdn.example.com"]);
        assert_eq!(result.scope.ports, vec![80, 443]);
        assert!(result.scope.allow_ip_direct);
        assert!(result.skipped_invalid.is_empty());
        assert_eq!(result.skipped_invalid_total, 0);
        assert!(result.over_limit.is_empty());
        assert_eq!(
            result.ip_counts,
            IpCounts { public: 1, private_excluded: 0, unsafe_excluded: 0 }
        );
    }

    #[test]
    fn apply_recon_sync_enforces_entry_caps_for_replace() {
        let recon = ReconScope {
            domains: (0..=MAX_SCOPE_DOMAINS)
                .map(|i| format!("d{i}.example.com"))
                .collect(),
            ips: Vec::new(),
            cidr: Vec::new(),
        };
        let result = apply_recon_sync(None, &recon, &[], ReconSyncMode::Replace);
        assert_eq!(result.scope.domains.len(), MAX_SCOPE_DOMAINS);
        assert_eq!(result.synced.domains, MAX_SCOPE_DOMAINS);
        assert!(result.scope.validate().is_ok());
        assert!(result.skipped_invalid.is_empty());
        assert_eq!(result.skipped_invalid_total, 0);
        assert_eq!(
            result.over_limit,
            vec![OverLimit { field: "scope.domains".to_string(), count: 1 }]
        );
    }

    #[test]
    fn apply_recon_sync_truncates_skipped_invalid_and_reports_total() {
        let recon = ReconScope {
            domains: (0..250).map(|i| format!("bad domain {i}")).collect(),
            ips: Vec::new(),
            cidr: Vec::new(),
        };
        let result = apply_recon_sync(None, &recon, &[], ReconSyncMode::Merge);
        assert_eq!(result.skipped_invalid.len(), MAX_SKIPPED_INVALID_ENTRIES);
        assert_eq!(result.skipped_invalid_total, 250);
        assert_eq!(result.skipped_invalid[0].value, "bad domain 0");
        assert_eq!(
            result.skipped_invalid[MAX_SKIPPED_INVALID_ENTRIES - 1].value,
            "bad domain 199"
        );
        assert!(result.over_limit.is_empty());
    }

    #[test]
    fn apply_recon_sync_filters_asset_ips_by_private_and_unsafe() {
        let assets = vec![
            test_asset("ip", "203.0.113.5"),
            test_asset("ip", "198.51.100.7"),
            test_asset("ip", "203.0.113.5"),
            test_asset("ip", "10.1.2.3"),
            test_asset("ip", "172.16.5.4"),
            test_asset("ip", "192.168.1.2"),
            test_asset("ip", "fc00::1"),
            test_asset("ip", "127.0.0.1"),
            test_asset("ip", "169.254.169.254"),
            test_asset("ip", "100.100.100.200"),
            test_asset("ip", "fd00:ec2::254"),
            test_asset("ip", "fe80::1"),
            test_asset("ip", "0.0.0.0"),
            test_asset("ip", "::"),
            test_asset("ip", "224.0.0.1"),
            test_asset("ip", "ff02::1"),
            test_asset("ip", "::1"),
            test_asset("ip", "::ffff:127.0.0.1"),
            test_asset("ip", "not-an-ip"),
        ];

        let filtered = apply_recon_sync_with_options(
            None,
            &ReconScope::default(),
            &assets,
            ReconSyncMode::Merge,
            false,
        );
        assert_eq!(filtered.scope.ips, vec!["203.0.113.5", "198.51.100.7"]);
        assert_eq!(
            filtered.ip_counts,
            IpCounts { public: 2, private_excluded: 4, unsafe_excluded: 11 }
        );
        assert_eq!(filtered.skipped_invalid_total, 16);
        assert!(filtered.skipped_invalid.iter().filter(|entry| entry.field == "scope.ips").all(|entry| {
            entry.reason.contains("private") || entry.reason.contains("unsafe") || entry.reason.contains("invalid")
        }));
        assert!(filtered.skipped_invalid.iter().any(|s| s.value == "10.1.2.3" && s.reason.contains("private")));
        assert!(filtered.skipped_invalid.iter().any(|s| s.value == "127.0.0.1" && s.reason.contains("unsafe")));
        assert!(!filtered.skipped_invalid.iter().any(|s| s.value == "203.0.113.5"));

        let included = apply_recon_sync_with_options(
            None,
            &ReconScope::default(),
            &assets,
            ReconSyncMode::Merge,
            true,
        );
        assert_eq!(
            included.scope.ips,
            vec!["203.0.113.5", "198.51.100.7", "10.1.2.3", "172.16.5.4", "192.168.1.2", "fc00::1"]
        );
        assert_eq!(
            included.ip_counts,
            IpCounts { public: 2, private_excluded: 0, unsafe_excluded: 11 }
        );
        assert_eq!(included.skipped_invalid_total, 12);
        assert!(!included.skipped_invalid.iter().any(|s| s.value == "10.1.2.3"));
        assert!(included.skipped_invalid.iter().any(|s| s.value == "169.254.169.254"));
        assert!(included.skipped_invalid.iter().any(|s| s.value == "fd00:ec2::254"));
    }

    #[tokio::test]
    async fn http_recon_client_calls_contract_endpoints_and_maps_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .route(
                "/api/projects",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "items": [
                            {"id": "proj-1", "name": "Demo", "created_at": "ignored"},
                            {"id": "proj-2", "name": "Second"}
                        ],
                        "total": 2
                    }))
                }),
            )
            .route(
                "/api/sync/scope",
                axum::routing::get(
                    |axum::extract::Query(query): axum::extract::Query<
                        std::collections::HashMap<String, String>,
                    >| async move {
                        if query.get("project_id").map(String::as_str) != Some("proj-1") {
                            return (
                                axum::http::StatusCode::NOT_FOUND,
                                axum::Json(json!({"error": "upstream-secret-body"})),
                            );
                        }
                        (
                            axum::http::StatusCode::OK,
                            axum::Json(json!({
                                "project": {"id": "proj-1", "name": "Demo"},
                                "scope": {
                                    "domains": ["example.com"],
                                    "ips": ["192.0.2.1"],
                                    "cidr": ["192.0.2.0/24"]
                                },
                                "counts": {
                                    "by_kind": {
                                        "domain": 0,
                                        "subdomain": 1,
                                        "ip": 1,
                                        "url": 100000,
                                        "endpoint": 100000
                                    }
                                }
                            })),
                        )
                    },
                ),
            )
            .route(
                "/api/sync/assets",
                axum::routing::get(
                    |axum::extract::Query(query): axum::extract::Query<
                        std::collections::HashMap<String, String>,
                    >| async move {
                        let kind = query.get("kind").cloned().unwrap_or_default();
                        let offset: usize = query
                            .get("offset")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        let limit: usize = query
                            .get("limit")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        let (total, assets) = match kind.as_str() {
                            "subdomain" if offset == 0 => (
                                1,
                                json!([{"id": "a1", "kind": "subdomain", "value": "a.example.com"}]),
                            ),
                            "ip" if offset == 0 => (
                                1,
                                json!([{"id": "a2", "kind": "ip", "value": "192.0.2.2"}]),
                            ),
                            _ => (0, json!([])),
                        };
                        axum::Json(json!({
                            "project_id": "proj-1",
                            "total": total,
                            "offset": offset,
                            "limit": limit,
                            "assets": assets
                        }))
                    },
                ),
            );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = format!("http://{addr}/");
        let client = HttpReconClient::new().unwrap();

        let projects = client.list_projects(&base).await.unwrap();
        assert_eq!(
            projects,
            vec![
                ReconProject { id: "proj-1".into(), name: "Demo".into() },
                ReconProject { id: "proj-2".into(), name: "Second".into() },
            ]
        );

        let scope = client.fetch_scope(&base, "proj-1", Duration::from_secs(5)).await.unwrap();
        assert_eq!(scope.project.id, "proj-1");
        assert_eq!(scope.scope.domains, vec!["example.com"]);
        assert_eq!(scope.scope.ips, vec!["192.0.2.1"]);
        assert_eq!(scope.scope.cidr, vec!["192.0.2.0/24"]);
        let counts = scope.counts.as_ref().unwrap();
        assert_eq!(sync_asset_kinds(Some(counts)), vec!["subdomain", "ip"]);

        let assets = fetch_all_assets(&client, &base, "proj-1").await.unwrap();
        assert_eq!(assets.len(), 2);
        assert_eq!(assets[0].kind, "subdomain");
        assert_eq!(assets[1].value, "192.0.2.2");

        let missing = client
            .fetch_scope(&base, "proj-missing", Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(missing, ReconClientError::HttpStatus(404));
        let missing_text = missing.to_string();
        assert!(!missing_text.contains("upstream-secret-body"), "{missing_text}");

        server.abort();
    }

    #[tokio::test]
    async fn http_recon_client_hides_upstream_body_and_caps_response_size() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .route(
                "/api/projects",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::BAD_GATEWAY,
                        "UPSTREAM_SECRET_502_BODY".to_string(),
                    )
                }),
            )
            .route(
                "/api/sync/scope",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::OK,
                        "not-json-UPSTREAM_SECRET_200".to_string(),
                    )
                }),
            )
            .route(
                "/api/sync/assets",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::OK,
                        vec![b'a'; RECON_MAX_RESPONSE_BYTES + 1],
                    )
                }),
            );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = format!("http://{addr}");
        let client = HttpReconClient::new().unwrap();
        let err = client.list_projects(&base).await.unwrap_err();
        assert_eq!(err, ReconClientError::HttpStatus(502));
        assert!(!err.to_string().contains("UPSTREAM_SECRET"));

        let err = client
            .fetch_scope(&base, "p", Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err, ReconClientError::InvalidJson);
        assert!(!err.to_string().contains("UPSTREAM_SECRET"));

        let err = client
            .fetch_assets(&base, "p", Some("domain"), 0, 2000, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err, ReconClientError::ResponseTooLarge);

        server.abort();
    }

    #[tokio::test]
    async fn http_recon_client_rejects_blocked_metadata_targets_before_sending() {
        let client = HttpReconClient::new().unwrap();
        for base in [
            "http://169.254.169.254:18090",
            "http://100.100.100.200:18090",
            "http://[fd00:ec2::254]:18090",
            "http://[fe80::1]:18090",
            "http://0.0.0.0:18090",
            "http://[::]:18090",
            "http://224.0.0.1:18090",
            "http://[ff02::1]:18090",
            "http://192.0.2.1:18090",
            "http://198.18.0.1:18090",
            "http://240.0.0.1:18090",
            "http://metadata.google.internal:18090",
            "http://metadata:18090",
        ] {
            let err = client.list_projects(base).await.unwrap_err();
            assert!(err.to_string().contains("must not target"), "{base}: {err}");
        }
    }

    #[tokio::test]
    async fn http_recon_client_dns_resolution_blocks_forbidden_and_empty_targets() {
        struct StaticResolver {
            entries: HashMap<String, Vec<IpAddr>>,
        }
        #[async_trait]
        impl ReconHostResolver for StaticResolver {
            async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, ReconClientError> {
                let key = host.trim_end_matches('.').to_ascii_lowercase();
                match self.entries.get(&key) {
                    Some(ips) => Ok(ips.clone()),
                    None => Err(ReconClientError::Other("unknown test host".to_string())),
                }
            }
        }

        let resolver = StaticResolver {
            entries: HashMap::from([
                ("metadata-alias.example".to_string(), vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]),
                ("aliyun-alias.example".to_string(), vec![IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))]),
                (
                    "mixed.example".to_string(),
                    vec![
                        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                    ],
                ),
                ("empty.example".to_string(), Vec::new()),
                ("169.254.169.254.nip.io".to_string(), vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]),
                ("localhost".to_string(), vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
            ]),
        };
        let client = HttpReconClient::with_host_resolver(Arc::new(resolver)).unwrap();

        for (base, needle) in [
            ("http://metadata-alias.example:18090", "blocked address"),
            ("http://aliyun-alias.example:18090", "blocked address"),
            ("http://mixed.example:18090", "blocked address"),
            ("http://empty.example:18090", "no addresses"),
            ("http://169.254.169.254.nip.io:18090", "blocked address"),
            ("http://metadata.google.internal.:18090", "must not target"),
            ("http://unknown.example:18090", "resolution failed"),
        ] {
            let err = client.list_projects(base).await.unwrap_err();
            let text = err.to_string();
            assert!(text.contains(needle), "{base}: {text}");
        }

        // Trailing-dot hostnames resolve through the injected resolver (no real DNS) and use
        // the resolved address directly.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/api/projects",
            axum::routing::get(|| async { axum::Json(json!({"items": []})) }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let port = addr.port();
        let projects = client
            .list_projects(&format!("http://localhost.:{port}"))
            .await
            .unwrap();
        assert!(projects.is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn recon_sync_deadline_bounds_scope_and_asset_requests() {
        struct SlowClient {
            observed: Mutex<Vec<Duration>>,
        }
        #[async_trait]
        impl ReconClient for SlowClient {
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                timeout: Duration,
            ) -> Result<ReconScopeResponse, ReconClientError> {
                self.observed.lock().unwrap().push(timeout);
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(ReconScopeResponse {
                    project: ReconProject { id: "p".into(), name: "P".into() },
                    scope: ReconScope::default(),
                    counts: None,
                })
            }
            async fn fetch_assets(
                &self,
                _base_url: &str,
                _project_id: &str,
                _kind: Option<&str>,
                _offset: usize,
                _limit: usize,
                timeout: Duration,
            ) -> Result<ReconAssetsPage, ReconClientError> {
                self.observed.lock().unwrap().push(timeout);
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(ReconAssetsPage { total: 0, assets: Vec::new() })
            }
        }

        let client = SlowClient { observed: Mutex::new(Vec::new()) };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(30);
        let err = fetch_scope_with_deadline(&client, "http://127.0.0.1:1", "p", deadline)
            .await
            .unwrap_err();
        assert_eq!(err, ReconClientError::DeadlineExceeded);
        assert!(err.to_string().contains("deadline"), "{err}");

        let deadline = tokio::time::Instant::now() + Duration::from_millis(30);
        let err = fetch_all_assets_for_kinds(
            &client,
            "http://127.0.0.1:1",
            "p",
            &["domain"],
            deadline,
        )
        .await
        .unwrap_err();
        assert_eq!(err, ReconClientError::DeadlineExceeded);
        assert!(err.to_string().contains("deadline"), "{err}");
        let observed = client.observed.lock().unwrap().clone();
        assert_eq!(observed.len(), 2);
        assert!(observed.iter().all(|timeout| *timeout <= Duration::from_millis(50)), "{observed:?}");
    }

    #[tokio::test]
    async fn fetch_all_assets_only_requests_scope_contributing_kinds() {
        struct KindClient {
            calls: Mutex<Vec<Option<String>>>,
        }
        #[async_trait]
        impl ReconClient for KindClient {
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                _timeout: Duration,
            ) -> Result<ReconScopeResponse, ReconClientError> {
                Err("unused".into())
            }
            async fn fetch_assets(
                &self,
                _base_url: &str,
                _project_id: &str,
                kind: Option<&str>,
                offset: usize,
                _limit: usize,
                _timeout: Duration,
            ) -> Result<ReconAssetsPage, ReconClientError> {
                let kind_name = kind.unwrap_or("").to_string();
                self.calls.lock().unwrap().push(kind.clone().map(str::to_string));
                if matches!(kind_name.as_str(), "url" | "endpoint") {
                    return Ok(ReconAssetsPage {
                        total: usize::MAX,
                        assets: vec![test_asset(&kind_name, "noise")],
                    });
                }
                if offset > 0 {
                    return Ok(ReconAssetsPage { total: 1, assets: Vec::new() });
                }
                let asset = match kind_name.as_str() {
                    "domain" => test_asset("domain", "example.com"),
                    "subdomain" => test_asset("subdomain", "api.example.com"),
                    "ip" => test_asset("ip", "203.0.113.5"),
                    _ => return Ok(ReconAssetsPage { total: 0, assets: Vec::new() }),
                };
                Ok(ReconAssetsPage { total: 1, assets: vec![asset] })
            }
        }

        let client = KindClient { calls: Mutex::new(Vec::new()) };
        let counts = ReconCounts {
            by_kind: HashMap::from([
                ("domain".to_string(), 1usize),
                ("subdomain".to_string(), 0),
                ("ip".to_string(), 1),
                ("url".to_string(), 500_000),
                ("endpoint".to_string(), 500_000),
            ]),
        };
        let kinds = sync_asset_kinds(Some(&counts));
        assert_eq!(kinds, vec!["domain", "ip"]);
        let deadline = tokio::time::Instant::now() + RECON_SYNC_DEADLINE;
        let assets = fetch_all_assets_for_kinds(
            &client,
            "http://127.0.0.1:1",
            "p",
            &kinds,
            deadline,
        )
        .await
        .unwrap();
        assert_eq!(assets.len(), 2);
        assert_eq!(
            *client.calls.lock().unwrap(),
            vec![Some("domain".to_string()), Some("ip".to_string())]
        );

        client.calls.lock().unwrap().clear();
        let assets = fetch_all_assets(&client, "http://127.0.0.1:1", "p").await.unwrap();
        assert_eq!(assets.len(), 3);
        assert_eq!(
            *client.calls.lock().unwrap(),
            vec![
                Some("domain".to_string()),
                Some("subdomain".to_string()),
                Some("ip".to_string())
            ]
        );
    }

    #[tokio::test]
    async fn fetch_all_assets_stops_at_page_cap() {
        struct EndlessClient;
        #[async_trait]
        impl ReconClient for EndlessClient {
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                _timeout: Duration,
            ) -> Result<ReconScopeResponse, ReconClientError> {
                Err("unused".into())
            }
            async fn fetch_assets(
                &self,
                _base_url: &str,
                _project_id: &str,
                _kind: Option<&str>,
                offset: usize,
                _limit: usize,
                _timeout: Duration,
            ) -> Result<ReconAssetsPage, ReconClientError> {
                Ok(ReconAssetsPage {
                    total: usize::MAX,
                    assets: vec![test_asset("ip", &format!("10.0.0.{}", offset % 250))],
                })
            }
        }
        let err = fetch_all_assets(&EndlessClient, "http://127.0.0.1:1", "p")
            .await
            .unwrap_err();
        assert_eq!(err, ReconClientError::PaginationLimit);
        assert!(err.to_string().contains("exceeded 50 pages"), "{err}");
    }

    #[tokio::test]
    async fn fetch_all_assets_reduces_page_limit_after_response_too_large() {
        struct ShrinkClient {
            calls: Mutex<Vec<(usize, usize)>>,
            always_too_large: bool,
        }
        #[async_trait]
        impl ReconClient for ShrinkClient {
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                _timeout: Duration,
            ) -> Result<ReconScopeResponse, ReconClientError> {
                Err("unused".into())
            }
            async fn fetch_assets(
                &self,
                _base_url: &str,
                _project_id: &str,
                _kind: Option<&str>,
                offset: usize,
                limit: usize,
                _timeout: Duration,
            ) -> Result<ReconAssetsPage, ReconClientError> {
                self.calls.lock().unwrap().push((offset, limit));
                if self.always_too_large || limit > 500 {
                    return Err(ReconClientError::ResponseTooLarge);
                }
                if offset == 0 {
                    Ok(ReconAssetsPage {
                        total: 1,
                        assets: vec![test_asset("ip", "203.0.113.5")],
                    })
                } else {
                    Ok(ReconAssetsPage { total: 1, assets: Vec::new() })
                }
            }
        }

        let client = ShrinkClient { calls: Mutex::new(Vec::new()), always_too_large: false };
        let deadline = tokio::time::Instant::now() + RECON_SYNC_DEADLINE;
        let assets = fetch_all_assets_for_kinds(&client, "http://127.0.0.1:1", "p", &["ip"], deadline)
            .await
            .unwrap();
        assert_eq!(assets.len(), 1);
        assert_eq!(
            *client.calls.lock().unwrap(),
            vec![(0, 2000), (0, 1000), (0, 500)]
        );

        let client = ShrinkClient { calls: Mutex::new(Vec::new()), always_too_large: true };
        let deadline = tokio::time::Instant::now() + RECON_SYNC_DEADLINE;
        let err = fetch_all_assets_for_kinds(&client, "http://127.0.0.1:1", "p", &["ip"], deadline)
            .await
            .unwrap_err();
        assert_eq!(err, ReconClientError::ResponseTooLarge);
        assert_eq!(
            *client.calls.lock().unwrap(),
            vec![(0, 2000), (0, 1000), (0, 500), (0, 200)]
        );
    }

    #[test]
    fn sync_asset_kinds_only_skips_explicit_zero_counts() {
        assert_eq!(sync_asset_kinds(None), vec!["domain", "subdomain", "ip"]);
        // Empty by_kind (shape drift) falls back to fetching all scope kinds.
        assert_eq!(
            sync_asset_kinds(Some(&ReconCounts { by_kind: HashMap::new() })),
            vec!["domain", "subdomain", "ip"]
        );
        // Missing keys are fetched; only explicit zero counts are skipped.
        let partial = ReconCounts {
            by_kind: HashMap::from([
                ("domain".to_string(), 0usize),
                ("ip".to_string(), 3),
            ]),
        };
        assert_eq!(sync_asset_kinds(Some(&partial)), vec!["subdomain", "ip"]);
        // Case-insensitive kind lookup.
        let mixed_case = ReconCounts {
            by_kind: HashMap::from([
                ("DOMAIN".to_string(), 0usize),
                ("SubDomain".to_string(), 0),
                ("IP".to_string(), 0),
            ]),
        };
        assert!(sync_asset_kinds(Some(&mixed_case)).is_empty());
    }

    #[test]
    fn synced_recon_domains_authorize_subdomains_and_apex_in_agent_scope() {
        let recon = ReconScope {
            domains: vec!["example.com".into()],
            ips: Vec::new(),
            cidr: Vec::new(),
        };
        let result = apply_recon_sync(None, &recon, &[], ReconSyncMode::Replace);
        assert_eq!(result.scope.domains, vec!["*.example.com"]);
        assert!(result.scope.validate().is_ok());
        assert!(result.scope.check_url("https://api.example.com/").is_ok());
        assert!(result.scope.check_url("https://example.com/").is_ok());
        assert!(result.scope.check_url("https://deep.api.example.com:8443/").is_ok());
        assert!(result.scope.check_url("https://notexample.com/").is_err());
        assert!(!result.scope.domains.iter().any(|entry| entry.starts_with('.')));
    }

    #[test]
    fn recon_domain_mapping_keeps_wildcards_ip_literals_and_ports() {
        assert_eq!(map_recon_domain_entry("example.com"), "*.example.com");
        assert_eq!(map_recon_domain_entry("Example.COM."), "*.Example.COM.");
        assert_eq!(map_recon_domain_entry("*.example.com"), "*.example.com");
        assert_eq!(map_recon_domain_entry("example.com:8443"), "*.example.com:8443");
        assert_eq!(map_recon_domain_entry("192.168.1.10"), "192.168.1.10");
        assert_eq!(map_recon_domain_entry("192.168.1.10:8080"), "192.168.1.10:8080");
        assert_eq!(map_recon_domain_entry("::1"), "::1");
        assert_eq!(map_recon_domain_entry("[::1]:443"), "[::1]:443");
        let scope = ScopePolicy {
            domains: vec![
                map_recon_domain_entry("example.com"),
                map_recon_domain_entry("192.168.1.10"),
            ],
            ..Default::default()
        };
        assert!(scope.validate().is_ok());
        assert!(scope.check_url("https://a.b.example.com/").is_ok());
        assert!(scope.check_url("http://192.168.1.10/").is_ok());
        assert!(scope.check_url("http://10.0.0.1/").is_err());
    }

    #[test]
    fn apply_recon_sync_filters_declared_scope_ips_and_unsafe_cidrs() {
        let recon = ReconScope {
            domains: Vec::new(),
            ips: vec![
                "203.0.113.5".into(),
                "198.51.100.7".into(),
                "10.0.0.2".into(),
                "172.16.1.2".into(),
                "127.0.0.1".into(),
                "169.254.169.254".into(),
                "203.0.113.5".into(),
            ],
            cidr: vec![
                "127.0.0.0/8".into(),
                "169.254.0.0/16".into(),
                "::1/128".into(),
                "fe80::/10".into(),
                "ff00::/8".into(),
                "::ffff:127.0.0.0/104".into(),
                "10.0.0.0/24".into(),
                "192.168.1.0/24".into(),
            ],
        };
        let filtered = apply_recon_sync_with_options(
            None,
            &recon,
            &[],
            ReconSyncMode::Merge,
            false,
        );
        assert_eq!(filtered.scope.ips, vec!["203.0.113.5", "198.51.100.7"]);
        assert_eq!(filtered.scope.cidrs, vec!["10.0.0.0/24", "192.168.1.0/24"]);
        assert_eq!(
            filtered.ip_counts,
            IpCounts { public: 2, private_excluded: 2, unsafe_excluded: 2 }
        );
        assert_eq!(filtered.skipped_invalid_total, 10);
        assert!(filtered.skipped_invalid.iter().any(|s| s.field == "scope.ips"
            && s.value == "10.0.0.2"
            && s.reason.contains("private")));
        assert!(filtered.skipped_invalid.iter().any(|s| s.field == "scope.ips"
            && s.value == "127.0.0.1"
            && s.reason.contains("unsafe")));
        assert!(filtered.skipped_invalid.iter().any(|s| s.field == "scope.cidrs"
            && s.value == "127.0.0.0/8"
            && s.reason.contains("unsafe")));
        assert!(filtered.skipped_invalid.iter().any(|s| s.field == "scope.cidrs"
            && s.value == "::1/128"));
        assert!(filtered.skipped_invalid.iter().any(|s| s.field == "scope.cidrs"
            && s.value == "::ffff:127.0.0.0/104"));
        assert!(!filtered.skipped_invalid.iter().any(|s| s.value == "10.0.0.0/24"));

        let included = apply_recon_sync_with_options(
            None,
            &recon,
            &[],
            ReconSyncMode::Merge,
            true,
        );
        assert_eq!(
            included.scope.ips,
            vec!["203.0.113.5", "198.51.100.7", "10.0.0.2", "172.16.1.2"]
        );
        assert_eq!(
            included.ip_counts,
            IpCounts { public: 2, private_excluded: 0, unsafe_excluded: 2 }
        );
        assert_eq!(included.skipped_invalid_total, 8);
    }

    #[test]
    fn apply_recon_sync_ip_counts_are_post_limit_and_dedup() {
        let mut assets: Vec<ReconAsset> = (0..230)
            .map(|i| test_asset("ip", &format!("203.0.113.{}", i + 1)))
            .collect();
        assets.push(test_asset("ip", "203.0.113.1"));
        let result = apply_recon_sync(None, &ReconScope::default(), &assets, ReconSyncMode::Replace);
        assert_eq!(result.scope.ips.len(), MAX_SCOPE_DOMAINS);
        assert_eq!(result.synced.ips, MAX_SCOPE_DOMAINS);
        assert_eq!(
            result.ip_counts,
            IpCounts { public: MAX_SCOPE_DOMAINS, private_excluded: 0, unsafe_excluded: 0 }
        );
        assert_eq!(
            result.over_limit,
            vec![OverLimit { field: "scope.ips".to_string(), count: 30 }]
        );
        assert!(result.skipped_invalid.is_empty());
        assert_eq!(result.skipped_invalid_total, 0);
    }

    #[test]
    fn apply_recon_sync_handles_large_input_lists() {
        let recon = ReconScope {
            domains: (0..20_000).map(|i| format!("host{i}.example.com")).collect(),
            ips: (0..20_000)
                .map(|i| format!("203.0.{}.{}", (i / 250) % 250 + 1, i % 250 + 1))
                .collect(),
            cidr: (0..500).map(|i| format!("10.{}.{}.0/24", i / 250, i % 250)).collect(),
        };
        let prepared = prepare_recon_sync(&recon, &[], false);
        let result = apply_prepared_recon_sync(None, &prepared, ReconSyncMode::Replace);
        assert_eq!(result.scope.domains.len(), MAX_SCOPE_DOMAINS);
        assert_eq!(result.scope.ips.len(), MAX_SCOPE_DOMAINS);
        assert_eq!(result.scope.cidrs.len(), 500);
        assert_eq!(result.synced.domains, MAX_SCOPE_DOMAINS);
        assert_eq!(result.synced.ips, MAX_SCOPE_DOMAINS);
        assert_eq!(result.synced.cidrs, 500);
        assert_eq!(result.ip_counts.public, MAX_SCOPE_DOMAINS);
        assert!(result.skipped_invalid.is_empty());
        assert_eq!(
            result.over_limit,
            vec![
                OverLimit { field: "scope.domains".to_string(), count: 20_000 - MAX_SCOPE_DOMAINS },
                OverLimit { field: "scope.ips".to_string(), count: 20_000 - MAX_SCOPE_DOMAINS },
            ]
        );
        assert!(result.scope.validate().is_ok());
    }
}
