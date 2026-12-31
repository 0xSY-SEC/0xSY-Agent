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
use std::time::Duration;

/// Per-request timeout for calls to 0xSY Recon.
pub const RECON_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum number of assets requested per page.
pub const RECON_ASSET_PAGE_LIMIT: usize = 2000;
/// Hard cap on asset pages fetched for one sync operation.
pub const RECON_ASSET_MAX_PAGES: usize = 50;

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

/// Response body of Recon's `/api/sync/scope`.
#[derive(Debug, Clone, Deserialize)]
pub struct ReconScopeResponse {
    pub project: ReconProject,
    #[serde(default)]
    pub scope: ReconScope,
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
    /// Fetch one Recon project and its configured scope.
    async fn fetch_scope(
        &self,
        base_url: &str,
        project_id: &str,
    ) -> Result<ReconScopeResponse, String>;
    /// Fetch one page of Recon assets for `project_id`.
    async fn fetch_assets(
        &self,
        base_url: &str,
        project_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<ReconAssetsPage, String>;
}

/// Real reqwest-backed Recon client with a bounded timeout.
#[derive(Debug, Clone)]
pub struct HttpReconClient {
    client: reqwest::Client,
}

impl HttpReconClient {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(RECON_REQUEST_TIMEOUT)
            .connect_timeout(RECON_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }

    fn endpoint(base_url: &str, path: &str) -> String {
        format!("{}/{}", base_url.trim_end_matches('/'), path.trim_start_matches('/'))
    }

    fn map_send_error(err: reqwest::Error) -> String {
        if err.is_timeout() {
            format!("request timed out after {}s: {err}", RECON_REQUEST_TIMEOUT.as_secs())
        } else if err.is_connect() {
            format!("connection failed: {err}")
        } else {
            err.to_string()
        }
    }

    fn request_url(
        base_url: &str,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<String, String> {
        let mut url = url::Url::parse(&Self::endpoint(base_url, path))
            .map_err(|err| format!("invalid recon URL: {err}"))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url.to_string())
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, String> {
        let response = self.client.get(url).send().await.map_err(Self::map_send_error)?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let snippet: String = body.trim().chars().take(200).collect();
            return Err(if snippet.is_empty() {
                format!("HTTP {}", status.as_u16())
            } else {
                format!("HTTP {}: {snippet}", status.as_u16())
            });
        }
        response
            .json::<T>()
            .await
            .map_err(|err| format!("invalid JSON response: {err}"))
    }
}

impl Default for HttpReconClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ReconClient for HttpReconClient {
    async fn list_projects(&self, base_url: &str) -> Result<Vec<ReconProject>, String> {
        let url = Self::request_url(base_url, "/api/projects", &[])?;
        let response: ReconProjectsResponse = self.get_json(&url).await?;
        Ok(response.items)
    }

    async fn fetch_scope(
        &self,
        base_url: &str,
        project_id: &str,
    ) -> Result<ReconScopeResponse, String> {
        let url = Self::request_url(
            base_url,
            "/api/sync/scope",
            &[("project_id", project_id.to_string())],
        )?;
        self.get_json(&url).await
    }

    async fn fetch_assets(
        &self,
        base_url: &str,
        project_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<ReconAssetsPage, String> {
        let url = Self::request_url(
            base_url,
            "/api/sync/assets",
            &[
                ("project_id", project_id.to_string()),
                ("offset", offset.to_string()),
                ("limit", limit.to_string()),
            ],
        )?;
        self.get_json(&url).await
    }
}

/// Fetch every asset page for a project, bounded by [`RECON_ASSET_MAX_PAGES`].
pub async fn fetch_all_assets(
    client: &dyn ReconClient,
    base_url: &str,
    project_id: &str,
) -> Result<Vec<ReconAsset>, String> {
    let mut assets = Vec::new();
    let mut offset = 0usize;
    for page in 0..RECON_ASSET_MAX_PAGES {
        let response = client
            .fetch_assets(base_url, project_id, offset, RECON_ASSET_PAGE_LIMIT)
            .await?;
        let received = response.assets.len();
        assets.extend(response.assets);
        if received == 0 {
            return Ok(assets);
        }
        offset = offset.saturating_add(received);
        if offset >= response.total {
            return Ok(assets);
        }
        if page + 1 == RECON_ASSET_MAX_PAGES {
            return Err(format!(
                "asset pagination exceeded {RECON_ASSET_MAX_PAGES} pages (limit {RECON_ASSET_PAGE_LIMIT}/page)"
            ));
        }
    }
    Ok(assets)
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

/// An invalid Recon scope value that was skipped during sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedInvalid {
    pub field: String,
    pub value: String,
    pub reason: String,
}

/// Counts of valid, unique entries supplied by Recon and accepted into the resulting scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScopeSyncCounts {
    pub domains: usize,
    pub ips: usize,
    pub cidrs: usize,
}

/// Result of merging Recon scope/assets into an existing project policy.
#[derive(Debug, Clone)]
pub struct ScopeSyncResult {
    pub scope: ScopePolicy,
    pub synced: ScopeSyncCounts,
    pub skipped_invalid: Vec<SkippedInvalid>,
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
            Self::Domains => "domains",
            Self::Ips => "ips",
            Self::Cidrs => "cidrs",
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

fn apply_field(
    existing: Vec<String>,
    incoming: &[String],
    field: ScopeField,
    mode: ReconSyncMode,
    max_entries: Option<usize>,
    skipped: &mut Vec<SkippedInvalid>,
    seen_invalid: &mut HashSet<(String, String)>,
) -> Vec<String> {
    let mut out = if matches!(mode, ReconSyncMode::Merge) { existing } else { Vec::new() };
    let mut seen: HashSet<String> = out.iter().cloned().collect();
    for value in incoming {
        if seen.contains(value) {
            continue;
        }
        if let Some(max) = max_entries
            && out.len() >= max
        {
            record_invalid(
                skipped,
                seen_invalid,
                field,
                value,
                format!("scope.{} limit of {max} entries exceeded", field.name()),
            );
            continue;
        }
        seen.insert(value.clone());
        out.push(value.clone());
    }
    out
}

/// Merge Recon scope (and optional assets) into `existing` according to `mode`.
///
/// * `domains` ← Recon `scope.domains` + assets of kind `domain` / `subdomain`
/// * `ips` ← Recon `scope.ips` + assets of kind `ip`
/// * `cidrs` ← Recon `scope.cidr`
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
    let base = existing.cloned().unwrap_or_default();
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
        &mut skipped_invalid,
        &mut seen_invalid,
    );
    scope.ips = apply_field(
        base.ips,
        &ips,
        ScopeField::Ips,
        mode,
        Some(MAX_SCOPE_DOMAINS),
        &mut skipped_invalid,
        &mut seen_invalid,
    );
    scope.cidrs = apply_field(
        base.cidrs,
        &cidrs,
        ScopeField::Cidrs,
        mode,
        None,
        &mut skipped_invalid,
        &mut seen_invalid,
    );

    let synced = ScopeSyncCounts {
        domains: domains.iter().filter(|value| scope.domains.contains(value)).count(),
        ips: ips.iter().filter(|value| scope.ips.contains(value)).count(),
        cidrs: cidrs.iter().filter(|value| scope.cidrs.contains(value)).count(),
    };

    ScopeSyncResult { scope, synced, skipped_invalid }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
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
        assert_eq!(result.scope.ips, vec!["10.0.0.1", "192.168.1.10", "::1"]);
        assert_eq!(result.scope.cidrs, vec!["10.0.0.0/24", "192.168.2.0/24"]);
        assert_eq!(result.scope.exclude_domains, vec!["cdn.example.com"]);
        assert_eq!(result.scope.ports, vec![443]);
        assert!(result.scope.allow_ip_direct);
        assert_eq!(result.synced, ScopeSyncCounts { domains: 2, ips: 2, cidrs: 1 });
        assert_eq!(result.skipped_invalid.len(), 5);
        assert!(result.skipped_invalid.iter().any(|s| s.field == "domains"
            && s.value == "bad domain"
            && s.reason.contains("scope.domains")));
        assert!(result.skipped_invalid.iter().any(|s| s.field == "ips"
            && s.value == "999.1.1.1"));
        assert!(result.skipped_invalid.iter().any(|s| s.field == "cidrs"
            && s.value == "10.0.0.0/33"));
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
        assert_eq!(result.skipped_invalid.len(), 1);
        assert!(result.skipped_invalid[0].reason.contains("limit"));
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
                                axum::Json(json!({"error": "missing project"})),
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
                        let offset: usize = query
                            .get("offset")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        let limit: usize = query
                            .get("limit")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        if offset == 0 && limit == RECON_ASSET_PAGE_LIMIT {
                            axum::Json(json!({
                                "project_id": "proj-1",
                                "total": 2,
                                "offset": 0,
                                "limit": RECON_ASSET_PAGE_LIMIT,
                                "assets": [{"id": "a1", "kind": "subdomain", "value": "a.example.com"}]
                            }))
                        } else {
                            axum::Json(json!({
                                "project_id": "proj-1",
                                "total": 2,
                                "offset": offset,
                                "limit": limit,
                                "assets": [{"id": "a2", "kind": "ip", "value": "192.0.2.2"}]
                            }))
                        }
                    },
                ),
            );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = format!("http://{addr}/");
        let client = HttpReconClient::new();

        let projects = client.list_projects(&base).await.unwrap();
        assert_eq!(
            projects,
            vec![
                ReconProject { id: "proj-1".into(), name: "Demo".into() },
                ReconProject { id: "proj-2".into(), name: "Second".into() },
            ]
        );

        let scope = client.fetch_scope(&base, "proj-1").await.unwrap();
        assert_eq!(scope.project.id, "proj-1");
        assert_eq!(scope.scope.domains, vec!["example.com"]);
        assert_eq!(scope.scope.ips, vec!["192.0.2.1"]);
        assert_eq!(scope.scope.cidr, vec!["192.0.2.0/24"]);

        let assets = fetch_all_assets(&client, &base, "proj-1").await.unwrap();
        assert_eq!(assets.len(), 2);
        assert_eq!(assets[0].kind, "subdomain");
        assert_eq!(assets[1].value, "192.0.2.2");

        let missing = client.fetch_scope(&base, "proj-missing").await.unwrap_err();
        assert!(missing.contains("HTTP 404"), "{missing}");
        assert!(missing.contains("missing project"), "{missing}");

        server.abort();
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
            ) -> Result<ReconScopeResponse, String> {
                Err("unused".into())
            }
            async fn fetch_assets(
                &self,
                _base_url: &str,
                _project_id: &str,
                offset: usize,
                _limit: usize,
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
