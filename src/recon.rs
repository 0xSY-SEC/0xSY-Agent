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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
/// Hard cap on asset pages fetched for one sync operation.
pub const RECON_ASSET_MAX_PAGES: usize = 50;
/// Asset kinds that can contribute to project scope syncing.
pub const RECON_SYNC_ASSET_KINDS: [&str; 3] = ["domain", "subdomain", "ip"];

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
    async fn list_projects(&self, base_url: &str) -> Result<Vec<ReconProject>, String>;
    /// Fetch one Recon project and its configured scope, bounded by `timeout`.
    async fn fetch_scope(
        &self,
        base_url: &str,
        project_id: &str,
        timeout: Duration,
    ) -> Result<ReconScopeResponse, String>;
    /// Fetch one page of Recon assets for `project_id`, optionally filtered by `kind`.
    async fn fetch_assets(
        &self,
        base_url: &str,
        project_id: &str,
        kind: Option<&str>,
        offset: usize,
        limit: usize,
        timeout: Duration,
    ) -> Result<ReconAssetsPage, String>;
}

/// Real reqwest-backed Recon client with a bounded timeout and redirects disabled.
#[derive(Debug, Clone)]
pub struct HttpReconClient {
    client: reqwest::Client,
}

impl HttpReconClient {
    /// Build the client fail-fast; never falls back to an unbounded/default reqwest client.
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(RECON_REQUEST_TIMEOUT)
            .connect_timeout(RECON_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "failed to build recon HTTP client".to_string())?;
        Ok(Self { client })
    }

    fn endpoint(base_url: &str, path: &str) -> String {
        format!("{}/{}", base_url.trim_end_matches('/'), path.trim_start_matches('/'))
    }

    fn map_send_error(err: reqwest::Error) -> String {
        if err.is_timeout() {
            "request timed out".to_string()
        } else if err.is_connect() {
            "connection failed".to_string()
        } else {
            "request failed".to_string()
        }
    }

    fn request_url(
        base_url: &str,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<String, String> {
        // Re-validate the base URL before every request (defense against config bypass).
        let base = crate::config::normalize_recon_base_url(base_url)?;
        let mut url = url::Url::parse(&Self::endpoint(&base, path))
            .map_err(|_| "invalid recon URL".to_string())?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url.to_string())
    }

    async fn read_body_limited(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(Self::map_send_error)? {
            if body.len().saturating_add(chunk.len()) > RECON_MAX_RESPONSE_BYTES {
                return Err("recon response exceeded size limit".to_string());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        timeout: Option<Duration>,
    ) -> Result<T, String> {
        let mut request = self.client.get(url);
        if let Some(timeout) = timeout {
            if timeout.is_zero() {
                return Err("recon sync deadline exceeded".to_string());
            }
            request = request.timeout(timeout);
        }
        let response = request.send().await.map_err(Self::map_send_error)?;
        let status = response.status();
        if !status.is_success() {
            // Never echo upstream body content in errors or logs.
            return Err(format!("recon returned HTTP {}", status.as_u16()));
        }
        let body = Self::read_body_limited(response).await?;
        serde_json::from_slice::<T>(&body)
            .map_err(|_| "invalid JSON response from recon".to_string())
    }
}

impl Default for HttpReconClient {
    fn default() -> Self {
        Self::new().expect("failed to build recon HTTP client")
    }
}

#[async_trait]
impl ReconClient for HttpReconClient {
    async fn list_projects(&self, base_url: &str) -> Result<Vec<ReconProject>, String> {
        let url = Self::request_url(base_url, "/api/projects", &[])?;
        let response: ReconProjectsResponse = self.get_json(&url, None).await?;
        Ok(response.items)
    }

    async fn fetch_scope(
        &self,
        base_url: &str,
        project_id: &str,
        timeout: Duration,
    ) -> Result<ReconScopeResponse, String> {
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
    ) -> Result<ReconAssetsPage, String> {
        let mut query = vec![("project_id", project_id.to_string())];
        if let Some(kind) = kind {
            query.push(("kind", kind.to_string()));
        }
        query.push(("offset", offset.to_string()));
        query.push(("limit", limit.to_string()));
        let url = Self::request_url(base_url, "/api/sync/assets", &query)?;
        self.get_json(&url, Some(timeout)).await
    }
}

fn remaining_until(deadline: tokio::time::Instant) -> Result<Duration, String> {
    let now = tokio::time::Instant::now();
    if deadline <= now {
        return Err("recon sync deadline exceeded".to_string());
    }
    Ok(deadline - now)
}

/// Fetch the Recon scope while honoring the shared sync deadline.
pub async fn fetch_scope_with_deadline(
    client: &dyn ReconClient,
    base_url: &str,
    project_id: &str,
    deadline: tokio::time::Instant,
) -> Result<ReconScopeResponse, String> {
    let remaining = remaining_until(deadline)?;
    match tokio::time::timeout_at(
        deadline,
        client.fetch_scope(base_url, project_id, remaining),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err("recon sync deadline exceeded".to_string()),
    }
}

/// Select only the asset kinds that can contribute to scope, using Recon's `counts.by_kind`.
/// When counts are unavailable, fetch all three scope-contributing kinds.
pub fn sync_asset_kinds(counts: Option<&ReconCounts>) -> Vec<&'static str> {
    match counts {
        Some(counts) => RECON_SYNC_ASSET_KINDS
            .iter()
            .copied()
            .filter(|kind| {
                counts
                    .by_kind
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(kind))
                    .is_some_and(|(_, count)| *count > 0)
            })
            .collect(),
        None => RECON_SYNC_ASSET_KINDS.to_vec(),
    }
}

/// Fetch pages for the selected asset `kinds`, bounded by [`RECON_ASSET_MAX_PAGES`] across
/// all kinds and by the shared `deadline`.
pub async fn fetch_all_assets_for_kinds(
    client: &dyn ReconClient,
    base_url: &str,
    project_id: &str,
    kinds: &[&str],
    deadline: tokio::time::Instant,
) -> Result<Vec<ReconAsset>, String> {
    let mut assets = Vec::new();
    let mut pages_used = 0usize;
    for kind in kinds {
        let mut offset = 0usize;
        loop {
            if pages_used >= RECON_ASSET_MAX_PAGES {
                return Err(format!(
                    "asset pagination exceeded {RECON_ASSET_MAX_PAGES} pages (limit {RECON_ASSET_PAGE_LIMIT}/page)"
                ));
            }
            let remaining = remaining_until(deadline)?;
            let response = match tokio::time::timeout_at(
                deadline,
                client.fetch_assets(
                    base_url,
                    project_id,
                    Some(kind),
                    offset,
                    RECON_ASSET_PAGE_LIMIT,
                    remaining,
                ),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) => return Err("recon sync deadline exceeded".to_string()),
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
) -> Result<Vec<ReconAsset>, String> {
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

#[derive(Debug, Clone, Copy)]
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

    fn validate(self, value: &str) -> Result<(), String> {
        let policy = match self {
            Self::Domains => ScopePolicy { domains: vec![value.to_string()], ..Default::default() },
            Self::Ips => ScopePolicy { ips: vec![value.to_string()], ..Default::default() },
            Self::Cidrs => ScopePolicy { cidrs: vec![value.to_string()], ..Default::default() },
        };
        policy.validate()
    }
}

fn record_invalid(
    skipped: &mut Vec<SkippedInvalid>,
    seen: &mut HashSet<(String, String)>,
    field: ScopeField,
    value: &str,
    reason: String,
) {
    let key = (field.name().to_string(), value.to_string());
    if seen.insert(key) {
        skipped.push(SkippedInvalid {
            field: field.name().to_string(),
            value: value.to_string(),
            reason,
        });
    }
}

fn collect_valid(
    field: ScopeField,
    raw_values: Vec<String>,
    skipped: &mut Vec<SkippedInvalid>,
    seen_invalid: &mut HashSet<(String, String)>,
) -> Vec<String> {
    let mut valid = Vec::new();
    let mut seen = HashSet::new();
    for value in raw_values {
        match field.validate(&value) {
            Ok(()) => {
                if seen.insert(value.clone()) {
                    valid.push(value);
                }
            }
            Err(reason) => record_invalid(skipped, seen_invalid, field, &value, reason),
        }
    }
    valid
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
    over_limit: &mut Vec<OverLimit>,
) -> Vec<String> {
    let mut out = if matches!(mode, ReconSyncMode::Merge) { existing } else { Vec::new() };
    let mut seen: HashSet<String> = out.iter().cloned().collect();
    let mut overflow = 0usize;
    for value in incoming {
        if seen.contains(value) {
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
    }
    record_over_limit(over_limit, field, overflow);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconIpClass {
    Public,
    Private,
    Unsafe,
}

/// Classify an asset IP for scope inclusion:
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

/// Merge Recon scope (and optional assets) into `existing` according to `mode`.
///
/// * `domains` ← Recon `scope.domains` + assets of kind `domain` / `subdomain`
/// * `ips` ← Recon `scope.ips` + assets of kind `ip`
/// * `cidrs` ← Recon `scope.cidr`
///
/// Each entry is validated individually through [`ScopePolicy::validate`]; invalid values are
/// skipped and reported instead of failing the whole sync. Asset IPs are filtered by
/// [`classify_recon_asset_ip`] before merging. `merge` unions with the existing three fields,
/// while `replace` replaces only those three fields and preserves every other project scope
/// field (`exclude_domains`, `ports`, `allow_ip_direct`).
pub fn apply_recon_sync(
    existing: Option<&ScopePolicy>,
    recon_scope: &ReconScope,
    assets: &[ReconAsset],
    mode: ReconSyncMode,
) -> ScopeSyncResult {
    apply_recon_sync_with_options(existing, recon_scope, assets, mode, false)
}

/// Same as [`apply_recon_sync`], with explicit control over whether private/ULA asset IPs are
/// included (`include_private_ips=false` excludes them by default).
pub fn apply_recon_sync_with_options(
    existing: Option<&ScopePolicy>,
    recon_scope: &ReconScope,
    assets: &[ReconAsset],
    mode: ReconSyncMode,
    include_private_ips: bool,
) -> ScopeSyncResult {
    let base = existing.cloned().unwrap_or_default();
    let mut skipped_invalid = Vec::new();
    let mut seen_invalid = HashSet::new();
    let mut over_limit = Vec::new();
    let mut ip_counts = IpCounts::default();

    let mut raw_domains = recon_scope.domains.clone();
    let mut asset_domains = Vec::new();
    let mut raw_ips = recon_scope.ips.clone();
    let mut seen_asset_ips = HashSet::new();
    for asset in assets {
        match asset.kind.trim().to_ascii_lowercase().as_str() {
            "domain" | "subdomain" => asset_domains.push(asset.value.clone()),
            "ip" => {
                let value = &asset.value;
                if let Err(reason) = ScopeField::Ips.validate(value) {
                    record_invalid(
                        &mut skipped_invalid,
                        &mut seen_invalid,
                        ScopeField::Ips,
                        value,
                        reason,
                    );
                    continue;
                }
                if !seen_asset_ips.insert(value.clone()) {
                    continue;
                }
                let ip = match value.trim().parse::<IpAddr>() {
                    Ok(ip) => ip,
                    Err(_) => continue,
                };
                match classify_recon_asset_ip(ip) {
                    ReconIpClass::Unsafe => {
                        ip_counts.unsafe_excluded += 1;
                        record_invalid(
                            &mut skipped_invalid,
                            &mut seen_invalid,
                            ScopeField::Ips,
                            value,
                            "unsafe IP address excluded from scope.ips".to_string(),
                        );
                    }
                    ReconIpClass::Private if !include_private_ips => {
                        ip_counts.private_excluded += 1;
                        record_invalid(
                            &mut skipped_invalid,
                            &mut seen_invalid,
                            ScopeField::Ips,
                            value,
                            "private IP address excluded from scope.ips (set include_private_ips=true to include)"
                                .to_string(),
                        );
                    }
                    ReconIpClass::Private => raw_ips.push(value.clone()),
                    ReconIpClass::Public => {
                        ip_counts.public += 1;
                        raw_ips.push(value.clone());
                    }
                }
            }
            _ => {}
        }
    }
    raw_domains.extend(asset_domains);

    let domains = collect_valid(
        ScopeField::Domains,
        raw_domains,
        &mut skipped_invalid,
        &mut seen_invalid,
    );
    let ips = collect_valid(ScopeField::Ips, raw_ips, &mut skipped_invalid, &mut seen_invalid);
    let cidrs = collect_valid(
        ScopeField::Cidrs,
        recon_scope.cidr.clone(),
        &mut skipped_invalid,
        &mut seen_invalid,
    );

    let mut scope = base.clone();
    scope.domains = apply_field(
        base.domains,
        &domains,
        ScopeField::Domains,
        mode,
        Some(MAX_SCOPE_DOMAINS),
        &mut over_limit,
    );
    scope.ips = apply_field(
        base.ips,
        &ips,
        ScopeField::Ips,
        mode,
        Some(MAX_SCOPE_DOMAINS),
        &mut over_limit,
    );
    scope.cidrs = apply_field(
        base.cidrs,
        &cidrs,
        ScopeField::Cidrs,
        mode,
        None,
        &mut over_limit,
    );

    let synced = ScopeSyncCounts {
        domains: domains.iter().filter(|value| scope.domains.contains(value)).count(),
        ips: ips.iter().filter(|value| scope.ips.contains(value)).count(),
        cidrs: cidrs.iter().filter(|value| scope.cidrs.contains(value)).count(),
    };

    let skipped_invalid_total = skipped_invalid.len();
    skipped_invalid.truncate(MAX_SKIPPED_INVALID_ENTRIES);

    ScopeSyncResult {
        scope,
        synced,
        skipped_invalid,
        skipped_invalid_total,
        over_limit,
        ip_counts,
    }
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
            vec!["old.example.com", "example.com", "api.example.com"]
        );
        assert_eq!(result.scope.ips, vec!["10.0.0.1", "192.168.1.10"]);
        assert_eq!(result.scope.cidrs, vec!["10.0.0.0/24", "192.168.2.0/24"]);
        assert_eq!(result.scope.exclude_domains, vec!["cdn.example.com"]);
        assert_eq!(result.scope.ports, vec![443]);
        assert!(result.scope.allow_ip_direct);
        assert_eq!(result.synced, ScopeSyncCounts { domains: 2, ips: 1, cidrs: 1 });
        assert_eq!(result.skipped_invalid.len(), 6);
        assert_eq!(result.skipped_invalid_total, 6);
        assert_eq!(result.ip_counts, IpCounts { public: 0, private_excluded: 0, unsafe_excluded: 1 });
        assert!(result.skipped_invalid.iter().any(|s| s.field == "scope.domains"
            && s.value == "bad domain"
            && s.reason.contains("scope.domains")));
        assert!(result.skipped_invalid.iter().any(|s| s.field == "scope.ips"
            && s.value == "999.1.1.1"));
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
        assert_eq!(result.scope.domains, vec!["new.example.com"]);
        assert_eq!(result.scope.ips, vec!["192.0.2.10"]);
        assert_eq!(result.scope.cidrs, vec!["192.0.2.0/24"]);
        assert_eq!(result.scope.exclude_domains, vec!["cdn.example.com"]);
        assert_eq!(result.scope.ports, vec![80, 443]);
        assert!(result.scope.allow_ip_direct);
        assert!(result.skipped_invalid.is_empty());
        assert_eq!(result.skipped_invalid_total, 0);
        assert!(result.over_limit.is_empty());
        assert_eq!(result.ip_counts, IpCounts::default());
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
        assert_eq!(missing, "recon returned HTTP 404");
        assert!(!missing.contains("upstream-secret-body"), "{missing}");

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
        assert_eq!(err, "recon returned HTTP 502");
        assert!(!err.contains("UPSTREAM_SECRET"));

        let err = client
            .fetch_scope(&base, "p", Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err, "invalid JSON response from recon");
        assert!(!err.contains("UPSTREAM_SECRET"));

        let err = client
            .fetch_assets(&base, "p", Some("domain"), 0, 2000, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err, "recon response exceeded size limit");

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
            "http://metadata.google.internal:18090",
            "http://metadata:18090",
        ] {
            let err = client.list_projects(base).await.unwrap_err();
            assert!(err.contains("must not target"), "{base}: {err}");
        }
    }

    #[tokio::test]
    async fn recon_sync_deadline_bounds_scope_and_asset_requests() {
        struct SlowClient {
            observed: Mutex<Vec<Duration>>,
        }
        #[async_trait]
        impl ReconClient for SlowClient {
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, String> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                timeout: Duration,
            ) -> Result<ReconScopeResponse, String> {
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
            ) -> Result<ReconAssetsPage, String> {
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
        assert!(err.contains("deadline"), "{err}");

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
        assert!(err.contains("deadline"), "{err}");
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
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, String> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                _timeout: Duration,
            ) -> Result<ReconScopeResponse, String> {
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
            ) -> Result<ReconAssetsPage, String> {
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
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, String> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                _timeout: Duration,
            ) -> Result<ReconScopeResponse, String> {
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
            ) -> Result<ReconAssetsPage, String> {
                Ok(ReconAssetsPage {
                    total: usize::MAX,
                    assets: vec![test_asset("ip", &format!("10.0.0.{}", offset % 250))],
                })
            }
        }
        let err = fetch_all_assets(&EndlessClient, "http://127.0.0.1:1", "p")
            .await
            .unwrap_err();
        assert!(err.contains("exceeded 50 pages"), "{err}");
    }
}
