//! 0xSY Recon sync proxy API.
//!
//! * `GET /api/recon/projects` — proxy Recon `GET /api/projects` and normalize to
//!   `{projects: [{id, name}]}`. Upstream 404/400 map to their own readable errors, timeouts map
//!   to 504, and connection/DNS/protocol failures map to `502 {"error": "recon unreachable: ..."}`.
//! * `POST /api/projects/{id}/recon-sync` — pull a Recon project's scope (and optionally all
//!   assets, paginated at 2000/page with a 50-page cap and adaptive page-size reduction when a
//!   page exceeds the 8 MiB response limit), merge/replace the project's `domains` / `ips` /
//!   `cidrs`, persist the updated scope and return the sync summary. Unknown 0xSY-Agent project
//!   → 404; invalid body/params or upstream 400 → 400; upstream 404 project → 404; empty replace
//!   guard → 409 with the skipped/over-limit summary; timeout → 504; other Recon failures → 502.
//!   The sync is transactional: any Recon fetch/parse failure leaves the project unchanged.

use super::api::json_error;
use super::project_api::{project_error_response, validate_project_id};
use super::WebState;
use crate::projects::ProjectError;
use crate::recon::{
    RECON_SYNC_DEADLINE, ReconClientError, ReconSyncMode, ScopeSyncResult,
    apply_prepared_recon_sync, fetch_all_assets_for_kinds, fetch_scope_with_deadline,
    prepare_recon_sync, sync_asset_kinds,
};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

const MAX_RECON_PROJECT_ID_CHARS: usize = 200;
const EMPTY_REPLACE_CONFLICT: &str = "Recon 项目 scope/资产为空，替换会清空授权范围，已中止";

/// Routes owned by the Recon sync API (merged before `api`'s catch-all).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/recon/projects", get(list_recon_projects))
        .route("/api/projects/{id}/recon-sync", post(sync_project_recon))
}

#[derive(Debug, Deserialize)]
struct ReconSyncRequest {
    #[serde(default)]
    recon_project_id: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    include_assets: Option<bool>,
    #[serde(default)]
    include_private_ips: Option<bool>,
    #[serde(default)]
    allow_empty_scope: Option<bool>,
}

fn recon_error_response(err: ReconClientError) -> Response {
    match err {
        ReconClientError::HttpStatus(404) => json_error(
            StatusCode::NOT_FOUND,
            "recon endpoint not found (HTTP 404)".to_string(),
        ),
        ReconClientError::HttpStatus(400) => json_error(
            StatusCode::BAD_REQUEST,
            "recon rejected request (HTTP 400): invalid parameters".to_string(),
        ),
        ReconClientError::HttpStatus(code) => {
            json_error(StatusCode::BAD_GATEWAY, format!("recon returned HTTP {code}"))
        }
        ReconClientError::DeadlineExceeded => json_error(
            StatusCode::GATEWAY_TIMEOUT,
            "recon timed out: recon sync deadline exceeded".to_string(),
        ),
        ReconClientError::RequestTimeout => json_error(
            StatusCode::GATEWAY_TIMEOUT,
            "recon timed out: request timed out".to_string(),
        ),
        ReconClientError::ResponseTooLarge => json_error(
            StatusCode::BAD_GATEWAY,
            "recon response exceeded 8 MiB size limit".to_string(),
        ),
        ReconClientError::PaginationLimit => json_error(
            StatusCode::BAD_GATEWAY,
            format!("recon asset sync failed: {}", ReconClientError::PaginationLimit),
        ),
        ReconClientError::InvalidJson => json_error(
            StatusCode::BAD_GATEWAY,
            "recon protocol error: invalid JSON response from recon".to_string(),
        ),
        ReconClientError::Transport(message) | ReconClientError::Other(message) => {
            json_error(StatusCode::BAD_GATEWAY, format!("recon unreachable: {message}"))
        }
    }
}

fn recon_sync_error_response(err: ReconClientError, recon_project_id: &str) -> Response {
    match err {
        ReconClientError::HttpStatus(404) => json_error(
            StatusCode::NOT_FOUND,
            format!("recon project not found: {recon_project_id}"),
        ),
        ReconClientError::HttpStatus(400) => json_error(
            StatusCode::BAD_REQUEST,
            "recon rejected sync request (HTTP 400): invalid parameters".to_string(),
        ),
        other => recon_error_response(other),
    }
}

fn recon_conflict_response(message: String, preview: Option<&ScopeSyncResult>) -> Response {
    match preview {
        Some(preview) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": message,
                "synced": &preview.synced,
                "ip_counts": &preview.ip_counts,
                "over_limit": &preview.over_limit,
                "skipped_invalid": &preview.skipped_invalid,
                "skipped_invalid_total": preview.skipped_invalid_total,
            })),
        )
            .into_response(),
        None => json_error(StatusCode::CONFLICT, message),
    }
}

fn normalize_recon_project_id(raw: Option<&str>) -> Result<String, String> {
    let Some(raw) = raw else {
        return Err("recon_project_id is required".to_string());
    };
    let id = raw.trim();
    if id.is_empty() {
        return Err("recon_project_id must not be empty".to_string());
    }
    if id.len() > MAX_RECON_PROJECT_ID_CHARS {
        return Err(format!(
            "recon_project_id must be at most {MAX_RECON_PROJECT_ID_CHARS} characters"
        ));
    }
    if id.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || !id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err("recon_project_id contains invalid characters".to_string());
    }
    Ok(id.to_string())
}

/// Re-validate the runtime `recon_base_url` before every Recon request so a hand-edited
/// config or bypassed validation cannot reach blocked endpoints.
fn validated_recon_base_url(state: &WebState) -> Result<String, Response> {
    crate::config::normalize_recon_base_url(&state.config_snapshot().recon_base_url)
        .map_err(|err| json_error(StatusCode::BAD_REQUEST, format!("recon_base_url {err}")))
}

async fn list_recon_projects(State(state): State<Arc<WebState>>) -> Response {
    let base_url = match validated_recon_base_url(&state) {
        Ok(url) => url,
        Err(response) => return response,
    };
    match state.recon.list_projects(&base_url).await {
        Ok(projects) => Json(json!({ "projects": projects })).into_response(),
        Err(err) => recon_error_response(err),
    }
}

async fn sync_project_recon(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<ReconSyncRequest>, JsonRejection>,
) -> Response {
    if let Err(response) = validate_project_id(&id) {
        return response;
    }
    let Json(body) = match payload {
        Ok(body) => body,
        Err(rejection) => return json_error(StatusCode::BAD_REQUEST, rejection.body_text()),
    };
    let recon_project_id = match normalize_recon_project_id(body.recon_project_id.as_deref()) {
        Ok(id) => id,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let mode = match ReconSyncMode::parse(body.mode.as_deref()) {
        Ok(mode) => mode,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let include_assets = body.include_assets.unwrap_or(false);
    let include_private_ips = body.include_private_ips.unwrap_or(false);
    let allow_empty_scope = body.allow_empty_scope.unwrap_or(false);

    // Validate project ownership/existence before touching Recon.
    if state.projects.get(&id).is_none() {
        return json_error(StatusCode::NOT_FOUND, format!("project not found: {id}"));
    }

    let base_url = match validated_recon_base_url(&state) {
        Ok(url) => url,
        Err(response) => return response,
    };
    let deadline = tokio::time::Instant::now() + RECON_SYNC_DEADLINE;
    let scope_response = match fetch_scope_with_deadline(
        state.recon.as_ref(),
        &base_url,
        &recon_project_id,
        deadline,
    )
    .await
    {
        Ok(response) => response,
        Err(err) => return recon_sync_error_response(err, &recon_project_id),
    };
    let assets = if include_assets {
        let kinds = sync_asset_kinds(scope_response.counts.as_ref());
        match fetch_all_assets_for_kinds(
            state.recon.as_ref(),
            &base_url,
            &recon_project_id,
            &kinds,
            deadline,
        )
        .await
        {
            Ok(assets) => assets,
            Err(err) => return recon_sync_error_response(err, &recon_project_id),
        }
    } else {
        Vec::new()
    };

    let projects = Arc::clone(&state.projects);
    let project_id = id.clone();
    let updated = tokio::task::spawn_blocking(move || {
        // Validation, IP classification, domain mapping and dedup happen before taking the
        // project write lock inside `modify_project`.
        let prepared = prepare_recon_sync(&scope_response.scope, &assets, include_private_ips);
        let replace_preview = if matches!(mode, ReconSyncMode::Replace)
            && !allow_empty_scope
            && !prepared.has_scope_entries()
        {
            Some(apply_prepared_recon_sync(None, &prepared, ReconSyncMode::Replace))
        } else {
            None
        };
        let outcome = projects.modify_project(&project_id, |current| {
            let result = apply_prepared_recon_sync(current.scope.as_ref(), &prepared, mode);
            if matches!(mode, ReconSyncMode::Replace)
                && !allow_empty_scope
                && !result.scope.is_enforced()
            {
                return Err(ProjectError::Conflict(EMPTY_REPLACE_CONFLICT.to_string()));
            }
            let mut updated = current.clone();
            updated.scope = Some(result.scope.clone());
            Ok((updated, result))
        });
        (outcome, replace_preview)
    })
    .await;

    match updated {
        Ok((Ok((project, result)), _)) => {
            // Persisted empty scopes normalize to `None`; the sync response still returns the
            // resulting scope object with all fields (matching the documented response shape).
            let scope = project.scope.unwrap_or_else(|| result.scope.clone());
            Json(json!({
                "ok": true,
                "recon_project": {
                    "id": scope_response.project.id,
                    "name": scope_response.project.name,
                },
                "mode": mode.as_str(),
                "synced": result.synced,
                "ip_counts": result.ip_counts,
                "over_limit": result.over_limit,
                "skipped_invalid": result.skipped_invalid,
                "skipped_invalid_total": result.skipped_invalid_total,
                "scope": scope,
            }))
            .into_response()
        }
        Ok((Err(ProjectError::Conflict(message)), preview))
            if message == EMPTY_REPLACE_CONFLICT && preview.is_some() =>
        {
            recon_conflict_response(message, preview.as_ref())
        }
        Ok((Err(err), _)) => project_error_response(err),
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("recon sync task failed: {err}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::recon::{
        ReconAsset, ReconAssetsPage, ReconClient, ReconClientError, ReconCounts, ReconProject,
        ReconScope, ReconScopeResponse,
    };
    use crate::tools::ToolRegistry;
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::collections::{HashMap, VecDeque};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tower::ServiceExt;

    #[derive(Clone)]
    enum AssetMode {
        Pages(Vec<Result<ReconAssetsPage, ReconClientError>>),
        Repeat(Result<ReconAssetsPage, ReconClientError>),
        ByKind(HashMap<String, Vec<ReconAsset>>),
    }

    #[derive(Clone)]
    struct FakeRecon {
        inner: Arc<FakeReconInner>,
    }

    struct FakeReconInner {
        projects: Result<Vec<ReconProject>, ReconClientError>,
        scope: Result<ReconScopeResponse, ReconClientError>,
        asset_mode: AssetMode,
        project_calls: Mutex<Vec<String>>,
        scope_calls: Mutex<Vec<(String, String)>>,
        asset_calls: Mutex<Vec<(String, String, Option<String>, usize, usize)>>,
    }

    impl FakeRecon {
        fn new(scope: ReconScopeResponse) -> Self {
            Self {
                inner: Arc::new(FakeReconInner {
                    projects: Ok(Vec::new()),
                    scope: Ok(scope),
                    asset_mode: AssetMode::Pages(vec![Ok(ReconAssetsPage {
                        total: 0,
                        assets: Vec::new(),
                    })]),
                    project_calls: Mutex::new(Vec::new()),
                    scope_calls: Mutex::new(Vec::new()),
                    asset_calls: Mutex::new(Vec::new()),
                }),
            }
        }

        fn with_projects(mut self, projects: Result<Vec<ReconProject>, ReconClientError>) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .projects = projects;
            self
        }

        fn with_scope_error(mut self, err: &str) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .scope = Err(ReconClientError::Other(err.to_string()));
            self
        }

        fn with_scope_client_error(mut self, err: ReconClientError) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .scope = Err(err);
            self
        }

        fn with_assets(mut self, pages: Vec<Result<ReconAssetsPage, ReconClientError>>) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .asset_mode = AssetMode::Pages(pages);
            self
        }

        fn with_repeated_assets(mut self, page: Result<ReconAssetsPage, ReconClientError>) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .asset_mode = AssetMode::Repeat(page);
            self
        }

        fn with_assets_by_kind(
            mut self,
            assets: HashMap<String, Vec<ReconAsset>>,
        ) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .asset_mode = AssetMode::ByKind(assets);
            self
        }

        fn project_calls(&self) -> Vec<String> {
            self.inner.project_calls.lock().unwrap().clone()
        }

        fn scope_call_count(&self) -> usize {
            self.inner.scope_calls.lock().unwrap().len()
        }

        fn asset_calls(&self) -> Vec<(String, String, Option<String>, usize, usize)> {
            self.inner.asset_calls.lock().unwrap().clone()
        }
    }

    fn ok_page(
        total: usize,
        assets: Vec<(&str, &str)>,
    ) -> Result<ReconAssetsPage, ReconClientError> {
        Ok(ReconAssetsPage {
            total,
            assets: assets
                .into_iter()
                .map(|(kind, value)| ReconAsset { kind: kind.into(), value: value.into() })
                .collect(),
        })
    }

    fn kind_map(entries: Vec<(&str, Vec<(&str, &str)>)>) -> HashMap<String, Vec<ReconAsset>> {
        entries
            .into_iter()
            .map(|(kind, assets)| {
                (
                    kind.to_string(),
                    assets
                        .into_iter()
                        .map(|(kind, value)| ReconAsset {
                            kind: kind.into(),
                            value: value.into(),
                        })
                        .collect(),
                )
            })
            .collect()
    }

    #[async_trait]
    impl ReconClient for FakeRecon {
        async fn list_projects(&self, base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
            self.inner.project_calls.lock().unwrap().push(base_url.to_string());
            self.inner.projects.clone()
        }

        async fn fetch_scope(
            &self,
            base_url: &str,
            project_id: &str,
            _timeout: Duration,
        ) -> Result<ReconScopeResponse, ReconClientError> {
            self.inner
                .scope_calls
                .lock()
                .unwrap()
                .push((base_url.to_string(), project_id.to_string()));
            self.inner.scope.clone()
        }

        async fn fetch_assets(
            &self,
            base_url: &str,
            project_id: &str,
            kind: Option<&str>,
            offset: usize,
            limit: usize,
            _timeout: Duration,
        ) -> Result<ReconAssetsPage, ReconClientError> {
            let index = {
                let mut calls = self.inner.asset_calls.lock().unwrap();
                calls.push((
                    base_url.to_string(),
                    project_id.to_string(),
                    kind.map(str::to_string),
                    offset,
                    limit,
                ));
                calls.len() - 1
            };
            match &self.inner.asset_mode {
                AssetMode::Pages(pages) => pages.get(index).cloned().unwrap_or(Ok(
                    ReconAssetsPage { total: 0, assets: Vec::new() },
                )),
                AssetMode::Repeat(page) => page.clone(),
                AssetMode::ByKind(map) => {
                    let list = map.get(kind.unwrap_or_default()).cloned().unwrap_or_default();
                    let total = list.len();
                    let assets = if offset >= total {
                        Vec::new()
                    } else {
                        list.into_iter().skip(offset).take(limit).collect()
                    };
                    Ok(ReconAssetsPage { total, assets })
                }
            }
        }
    }

    fn scope_response() -> ReconScopeResponse {
        ReconScopeResponse {
            project: ReconProject { id: "recon-1".into(), name: "Recon Demo".into() },
            scope: ReconScope {
                domains: vec!["example.com".into()],
                ips: vec!["192.0.2.10".into()],
                cidr: vec!["192.0.2.0/24".into()],
            },
            counts: None,
        }
    }

    fn make_state_with_client(
        dir: &TempDir,
        recon: Arc<dyn ReconClient>,
        recon_base_url: &str,
    ) -> Arc<WebState> {
        let mut cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
            recon_base_url: recon_base_url.into(),
            ..Config::default()
        };
        cfg.project_env_enabled = false;
        Arc::new(
            WebState::new(
                cfg,
                Arc::new(ScriptedProvider::new(vec![])),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_recon_client(recon),
        )
    }

    fn make_state_with_url(
        dir: &TempDir,
        fake: FakeRecon,
        recon_base_url: &str,
    ) -> Arc<WebState> {
        make_state_with_client(dir, Arc::new(fake), recon_base_url)
    }

    fn make_state(dir: &TempDir, fake: FakeRecon) -> Arc<WebState> {
        make_state_with_url(dir, fake, "http://recon.test:18090")
    }

    fn app_for(state: &Arc<WebState>) -> Router {
        crate::web::router_with_guard(Arc::clone(state), Vec::new(), None)
    }

    async fn send(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        let body = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&value).unwrap())
            }
            None => Body::empty(),
        };
        let response = app.clone().oneshot(builder.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    async fn create_project(app: &Router, state: &Arc<WebState>, scope: Value) -> String {
        let (status, created) = send(
            app,
            "POST",
            "/api/projects",
            Some(json!({"name": "Sync Target", "scope": scope})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{created}");
        let id = created["project"]["id"].as_str().unwrap().to_string();
        assert!(state.projects.get(&id).is_some());
        id
    }

    #[tokio::test]
    async fn list_recon_projects_proxies_normalized_projects_and_maps_errors() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-list").await;
        let dir = TempDir::new("recon-list");
        let fake = FakeRecon::new(scope_response()).with_projects(Ok(vec![
            ReconProject { id: "recon-1".into(), name: "Recon Demo".into() },
        ]));
        let handle = fake.clone();
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let (status, body) = send(&app, "GET", "/api/recon/projects", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({"projects": [{"id": "recon-1", "name": "Recon Demo"}]})
        );
        assert_eq!(handle.project_calls(), vec!["http://recon.test:18090"]);

        let err_fake = FakeRecon::new(scope_response())
            .with_projects(Err("connection refused".into()));
        let err_state = make_state(&dir, err_fake);
        let err_app = app_for(&err_state);
        let (status, body) = send(&err_app, "GET", "/api/recon/projects", None).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "recon unreachable: connection refused");
    }

    #[tokio::test]
    async fn recon_sync_merge_with_assets_preserves_other_fields_and_accepts_public_asset_ips() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-merge").await;
        let dir = TempDir::new("recon-merge");
        let fake = FakeRecon::new(scope_response()).with_assets_by_kind(kind_map(vec![
            ("domain", vec![("domain", "example.com")]),
            (
                "subdomain",
                vec![("subdomain", "api.example.com"), ("subdomain", "dev.example.com")],
            ),
            ("ip", vec![("ip", "198.51.100.7")]),
        ]));
        let handle = fake.clone();
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let existing_scope = json!({
            "domains": ["old.example.com", "example.com"],
            "exclude_domains": ["cdn.example.com"],
            "ips": ["203.0.113.1"],
            "cidrs": ["10.0.0.0/24"],
            "ports": [443],
            "allow_ip_direct": true
        });
        let project_id = create_project(&app, &state, existing_scope).await;

        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1", "include_assets": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["recon_project"], json!({"id": "recon-1", "name": "Recon Demo"}));
        assert_eq!(body["mode"], "merge");
        assert_eq!(body["synced"], json!({"domains": 3, "ips": 2, "cidrs": 1}));
        assert_eq!(
            body["ip_counts"],
            json!({"public": 2, "private_excluded": 0, "unsafe_excluded": 0})
        );
        assert_eq!(body["over_limit"], json!([]));
        assert_eq!(body["skipped_invalid"], json!([]));
        assert_eq!(body["skipped_invalid_total"], 0);
        assert_eq!(
            body["scope"]["domains"],
            json!([
                "old.example.com",
                "example.com",
                "*.example.com",
                "*.api.example.com",
                "*.dev.example.com"
            ])
        );
        assert_eq!(
            body["scope"]["ips"],
            json!(["203.0.113.1", "192.0.2.10", "198.51.100.7"])
        );
        assert_eq!(body["scope"]["cidrs"], json!(["10.0.0.0/24", "192.0.2.0/24"]));
        assert_eq!(body["scope"]["exclude_domains"], json!(["cdn.example.com"]));
        assert_eq!(body["scope"]["ports"], json!([443]));
        assert_eq!(body["scope"]["allow_ip_direct"], true);

        let stored = state.projects.get(&project_id).unwrap().scope.unwrap();
        assert_eq!(
            stored.domains,
            vec![
                "old.example.com",
                "example.com",
                "*.example.com",
                "*.api.example.com",
                "*.dev.example.com"
            ]
        );
        assert!(stored.check_url("https://api.example.com/").is_ok());
        assert!(stored.check_url("https://example.com/").is_ok());
        assert!(stored.check_url("https://deep.api.example.com/").is_ok());
        assert_eq!(stored.ips, vec!["203.0.113.1", "192.0.2.10", "198.51.100.7"]);
        assert_eq!(stored.cidrs, vec!["10.0.0.0/24", "192.0.2.0/24"]);
        assert_eq!(stored.exclude_domains, vec!["cdn.example.com"]);
        assert_eq!(stored.ports, vec![443]);
        assert!(stored.allow_ip_direct);

        let calls = handle.asset_calls();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert_eq!(
            calls.iter().map(|call| call.2.clone()).collect::<Vec<_>>(),
            vec![
                Some("domain".to_string()),
                Some("subdomain".to_string()),
                Some("ip".to_string())
            ]
        );
        for call in &calls {
            assert_eq!(call.0, "http://recon.test:18090");
            assert_eq!(call.1, "recon-1");
            assert_eq!(call.3, 0);
            assert_eq!(call.4, 2000);
        }
        assert_eq!(handle.scope_call_count(), 1);
    }

    #[tokio::test]
    async fn recon_sync_replace_replaces_scope_fields_and_keeps_other_scope_fields() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-replace").await;
        let dir = TempDir::new("recon-replace");
        let mut scope = scope_response();
        scope.scope = ReconScope {
            domains: vec!["example.org".into()],
            ips: vec!["203.0.113.5".into()],
            cidr: vec!["203.0.113.0/24".into()],
        };
        let fake = FakeRecon::new(scope).with_assets(vec![ok_page(0, vec![])]);
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(
            &app,
            &state,
            json!({
                "domains": ["old.example.com"],
                "exclude_domains": ["skip.example.com"],
                "ips": ["10.0.0.1"],
                "cidrs": ["10.0.0.0/24"],
                "ports": [80, 8443],
                "allow_ip_direct": true
            }),
        )
        .await;

        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({
                "recon_project_id": "recon-1",
                "mode": "replace",
                "include_assets": false
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["mode"], "replace");
        assert_eq!(body["scope"]["domains"], json!(["*.example.org"]));
        assert_eq!(body["scope"]["ips"], json!(["203.0.113.5"]));
        assert_eq!(body["scope"]["cidrs"], json!(["203.0.113.0/24"]));
        assert_eq!(body["scope"]["exclude_domains"], json!(["skip.example.com"]));
        assert_eq!(body["scope"]["ports"], json!([80, 8443]));
        assert_eq!(body["scope"]["allow_ip_direct"], true);
        assert_eq!(
            body["ip_counts"],
            json!({"public": 1, "private_excluded": 0, "unsafe_excluded": 0})
        );
        assert_eq!(body["over_limit"], json!([]));
        assert_eq!(body["skipped_invalid_total"], 0);

        let stored = state.projects.get(&project_id).unwrap().scope.unwrap();
        assert_eq!(stored.domains, vec!["*.example.org"]);
        assert_eq!(stored.ips, vec!["203.0.113.5"]);
        assert_eq!(stored.cidrs, vec!["203.0.113.0/24"]);
        assert_eq!(stored.exclude_domains, vec!["skip.example.com"]);
        assert_eq!(stored.ports, vec![80, 8443]);
        assert!(stored.allow_ip_direct);
    }

    #[tokio::test]
    async fn recon_sync_defaults_to_scope_only_without_asset_calls() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-no-assets").await;
        let dir = TempDir::new("recon-no-assets");
        let fake = FakeRecon::new(scope_response())
            .with_repeated_assets(Err("assets must not be requested".into()));
        let handle = fake.clone();
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;

        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["scope"]["domains"], json!(["*.example.com"]));
        assert_eq!(body["scope"]["ips"], json!(["192.0.2.10"]));
        assert_eq!(body["scope"]["cidrs"], json!(["192.0.2.0/24"]));
        assert_eq!(body["synced"], json!({"domains": 1, "ips": 1, "cidrs": 1}));
        assert_eq!(
            body["ip_counts"],
            json!({"public": 1, "private_excluded": 0, "unsafe_excluded": 0})
        );
        let calls = handle.asset_calls();
        assert!(calls.is_empty(), "asset endpoint must not be called: {calls:?}");
    }

    #[tokio::test]
    async fn recon_sync_include_assets_filters_private_and_unsafe_ips_by_default() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-ip-filter").await;
        let dir = TempDir::new("recon-ip-filter");
        let mut scope = scope_response();
        scope.scope = ReconScope {
            domains: vec!["declared.example.com".into()],
            ips: Vec::new(),
            cidr: Vec::new(),
        };
        scope.counts = Some(ReconCounts {
            by_kind: HashMap::from([
                ("domain".to_string(), 0usize),
                ("subdomain".to_string(), 0),
                ("ip".to_string(), 8),
                ("url".to_string(), 999_999),
                ("endpoint".to_string(), 999_999),
            ]),
        });
        let asset_ips = vec![
            ("ip", "203.0.113.9"),
            ("ip", "10.0.0.5"),
            ("ip", "192.168.1.7"),
            ("ip", "fc00::1"),
            ("ip", "127.0.0.1"),
            ("ip", "169.254.169.254"),
            ("ip", "::1"),
            ("ip", "100.100.100.200"),
        ];
        let fake = FakeRecon::new(scope).with_assets_by_kind(kind_map(vec![("ip", asset_ips)]));
        let handle = fake.clone();
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let uri = format!("/api/projects/{project_id}/recon-sync");

        let (status, body) = send(
            &app,
            "POST",
            &uri,
            Some(json!({"recon_project_id": "recon-1", "include_assets": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["scope"]["domains"],
            json!(["*.declared.example.com"])
        );
        assert_eq!(body["scope"]["ips"], json!(["203.0.113.9"]));
        assert_eq!(
            body["ip_counts"],
            json!({"public": 1, "private_excluded": 3, "unsafe_excluded": 4})
        );
        assert_eq!(body["synced"], json!({"domains": 1, "ips": 1, "cidrs": 0}));
        assert_eq!(body["skipped_invalid_total"], 7);
        let skipped = body["skipped_invalid"].as_array().unwrap();
        assert_eq!(skipped.len(), 7, "{skipped:?}");
        for entry in skipped {
            assert_eq!(entry["field"], "scope.ips");
            let reason = entry["reason"].as_str().unwrap();
            assert!(
                reason.contains("private") || reason.contains("unsafe"),
                "{entry}"
            );
        }
        assert!(skipped.iter().any(|entry| entry["value"] == "10.0.0.5"
            && entry["reason"].as_str().unwrap().contains("private")));
        assert!(skipped.iter().any(|entry| entry["value"] == "127.0.0.1"
            && entry["reason"].as_str().unwrap().contains("unsafe")));
        let calls = handle.asset_calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].2.as_deref(), Some("ip"));

        let (status, body) = send(
            &app,
            "POST",
            &uri,
            Some(json!({
                "recon_project_id": "recon-1",
                "mode": "replace",
                "include_assets": true,
                "include_private_ips": true
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["scope"]["ips"],
            json!(["203.0.113.9", "10.0.0.5", "192.168.1.7", "fc00::1"])
        );
        assert_eq!(
            body["ip_counts"],
            json!({"public": 1, "private_excluded": 0, "unsafe_excluded": 4})
        );
        assert_eq!(body["skipped_invalid_total"], 4);
        let skipped = body["skipped_invalid"].as_array().unwrap();
        assert!(skipped.iter().all(|entry| entry["reason"].as_str().unwrap().contains("unsafe")));
        assert!(!skipped.iter().any(|entry| entry["value"] == "10.0.0.5"));
        assert!(skipped.iter().any(|entry| entry["value"] == "169.254.169.254"));
    }

    #[tokio::test]
    async fn recon_sync_skips_invalid_entries_without_failing() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-invalid").await;
        let dir = TempDir::new("recon-invalid");
        let mut scope = scope_response();
        scope.scope = ReconScope {
            domains: vec!["good.example.com".into(), "http://bad.example.com".into()],
            ips: vec!["192.0.2.1".into(), "999.1.1.1".into()],
            cidr: vec!["192.0.2.0/24".into(), "192.0.2.0/33".into()],
        };
        let fake = FakeRecon::new(scope).with_assets_by_kind(kind_map(vec![
            (
                "subdomain",
                vec![("subdomain", "api.good.example.com"), ("subdomain", "bad domain")],
            ),
            ("ip", vec![("ip", "not-an-ip")]),
        ]));
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;

        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1", "include_assets": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["scope"]["domains"],
            json!(["*.good.example.com", "*.api.good.example.com"])
        );
        assert_eq!(body["scope"]["ips"], json!(["192.0.2.1"]));
        assert_eq!(body["scope"]["cidrs"], json!(["192.0.2.0/24"]));
        assert_eq!(body["synced"], json!({"domains": 2, "ips": 1, "cidrs": 1}));
        assert_eq!(body["over_limit"], json!([]));
        assert_eq!(body["skipped_invalid_total"], 5);

        let skipped = body["skipped_invalid"].as_array().unwrap();
        assert_eq!(skipped.len(), 5, "{skipped:?}");
        for (field, value) in [
            ("scope.domains", "http://bad.example.com"),
            ("scope.ips", "999.1.1.1"),
            ("scope.cidrs", "192.0.2.0/33"),
            ("scope.domains", "bad domain"),
            ("scope.ips", "not-an-ip"),
        ] {
            assert!(
                skipped
                    .iter()
                    .any(|entry| entry["field"] == field && entry["value"] == value),
                "missing skipped {field}={value}: {skipped:?}"
            );
        }
        assert!(skipped.iter().all(|entry| entry["reason"].as_str().is_some_and(|r| !r.is_empty())));
    }

    #[tokio::test]
    async fn recon_sync_asset_pagination_caps_and_maps_recon_failures_to_502() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-errors").await;
        let dir = TempDir::new("recon-errors");

        let endless = FakeRecon::new(scope_response()).with_repeated_assets(ok_page(
            usize::MAX,
            vec![("ip", "192.0.2.5")],
        ));
        let endless_handle = endless.clone();
        let state = make_state(&dir, endless);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1", "include_assets": true})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(
            error.contains("recon asset sync failed") && error.contains("exceeded 50 pages"),
            "{body}"
        );
        assert!(!error.contains("recon unreachable"), "{body}");
        assert_eq!(endless_handle.asset_calls().len(), 50);
        assert!(state.projects.get(&project_id).unwrap().scope.is_none(), "failed sync must not persist scope");

        let scope_err = FakeRecon::new(scope_response()).with_scope_error("scope timeout");
        let state = make_state(&dir, scope_err);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({"domains": ["keep.example.com"]})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "recon unreachable: scope timeout");
        assert_eq!(
            state.projects.get(&project_id).unwrap().scope.unwrap().domains,
            vec!["keep.example.com"]
        );

        let assets_err = FakeRecon::new(scope_response())
            .with_assets(vec![Err("assets down".into())]);
        let state = make_state(&dir, assets_err);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({"domains": ["keep.example.com"]})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1", "include_assets": true})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "recon unreachable: assets down");
        assert_eq!(
            state.projects.get(&project_id).unwrap().scope.unwrap().domains,
            vec!["keep.example.com"]
        );
    }

    #[tokio::test]
    async fn recon_sync_empty_replace_returns_409_and_keeps_original_scope() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-empty-replace").await;
        let dir = TempDir::new("recon-empty-replace");
        let mut scope = scope_response();
        scope.scope = ReconScope::default();
        let fake = FakeRecon::new(scope);
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(
            &app,
            &state,
            json!({
                "domains": ["keep.example.com"],
                "ips": ["203.0.113.4"],
                "cidrs": ["203.0.113.0/24"],
                "ports": [443],
                "allow_ip_direct": true
            }),
        )
        .await;
        let uri = format!("/api/projects/{project_id}/recon-sync");

        let (status, body) = send(
            &app,
            "POST",
            &uri,
            Some(json!({"recon_project_id": "recon-1", "mode": "replace"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body["error"].as_str().unwrap().contains("Recon 项目 scope/资产为空，替换会清空授权范围，已中止"));
        assert_eq!(body["synced"], json!({"domains": 0, "ips": 0, "cidrs": 0}));
        assert_eq!(
            body["ip_counts"],
            json!({"public": 0, "private_excluded": 0, "unsafe_excluded": 0})
        );
        assert_eq!(body["over_limit"], json!([]));
        assert_eq!(body["skipped_invalid"], json!([]));
        assert_eq!(body["skipped_invalid_total"], 0);
        let stored = state.projects.get(&project_id).unwrap().scope.unwrap();
        assert_eq!(stored.domains, vec!["keep.example.com"]);
        assert_eq!(stored.ips, vec!["203.0.113.4"]);
        assert_eq!(stored.cidrs, vec!["203.0.113.0/24"]);
        assert_eq!(stored.ports, vec![443]);
        assert!(stored.allow_ip_direct);
        assert!(stored.is_enforced());

        let (status, body) = send(
            &app,
            "POST",
            &uri,
            Some(json!({
                "recon_project_id": "recon-1",
                "mode": "replace",
                "allow_empty_scope": true
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let stored = state.projects.get(&project_id).unwrap().scope.unwrap();
        assert!(!stored.is_enforced());
        assert!(stored.domains.is_empty());
        assert!(stored.ips.is_empty());
        assert!(stored.cidrs.is_empty());
    }

    #[tokio::test]
    async fn recon_sync_validates_parameters_and_project_ownership() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-validation").await;
        let dir = TempDir::new("recon-validation");
        let fake = FakeRecon::new(scope_response()).with_repeated_assets(ok_page(0, vec![]));
        let handle = fake.clone();
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let sync_uri = format!("/api/projects/{project_id}/recon-sync");

        for body in [
            json!({}),
            json!({"recon_project_id": ""}),
            json!({"recon_project_id": "   "}),
            json!({"recon_project_id": "bad/id"}),
            json!({"recon_project_id": "bad id"}),
            json!({"recon_project_id": "x".repeat(201)}),
            json!({"recon_project_id": 123}),
            json!({"recon_project_id": "recon-1", "mode": "overwrite"}),
            json!({"recon_project_id": "recon-1", "mode": ""}),
            json!({"recon_project_id": "recon-1", "mode": 1}),
            json!({"recon_project_id": "recon-1", "include_assets": "yes"}),
            json!({"recon_project_id": "recon-1", "include_assets": 1}),
            json!({"recon_project_id": "recon-1", "include_private_ips": "yes"}),
            json!({"recon_project_id": "recon-1", "include_private_ips": 1}),
            json!({"recon_project_id": "recon-1", "allow_empty_scope": "yes"}),
            json!({"recon_project_id": "recon-1", "allow_empty_scope": 1}),
        ] {
            let (status, err) = send(&app, "POST", &sync_uri, Some(body.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {err}");
        }
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&sync_uri)
                    .header("content-type", "application/json")
                    .body(Body::from("not json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let (status, body) = send(
            &app,
            "POST",
            "/api/projects/no-such-project/recon-sync",
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body["error"].as_str().unwrap().contains("project not found"));

        let (status, _) = send(
            &app,
            "POST",
            "/api/projects/bad%20id/recon-sync",
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        assert_eq!(handle.scope_call_count(), 0);
        assert_eq!(handle.asset_calls().len(), 0);
    }

    #[tokio::test]
    async fn recon_api_rejects_blocked_base_url_without_calling_recon() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-blocked-url").await;
        let dir = TempDir::new("recon-blocked-url");
        let fake = FakeRecon::new(scope_response());
        let handle = fake.clone();
        let state = make_state_with_url(&dir, fake, "http://169.254.169.254:18090");
        let app = app_for(&state);

        let (status, body) = send(&app, "GET", "/api/recon/projects", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("recon_base_url"));
        assert!(handle.project_calls().is_empty());

        let project_id = create_project(&app, &state, json!({"domains": ["keep.example.com"]})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("recon_base_url"));
        assert_eq!(handle.scope_call_count(), 0);
        assert!(handle.asset_calls().is_empty());
        assert_eq!(
            state.projects.get(&project_id).unwrap().scope.unwrap().domains,
            vec!["keep.example.com"]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_recon_merge_syncs_keep_both_updates() {
        struct BarrierRecon {
            barrier: Arc<tokio::sync::Barrier>,
            scopes: Mutex<VecDeque<ReconScopeResponse>>,
        }
        #[async_trait]
        impl ReconClient for BarrierRecon {
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                _timeout: Duration,
            ) -> Result<ReconScopeResponse, ReconClientError> {
                self.barrier.wait().await;
                Ok(self.scopes.lock().unwrap().pop_front().expect("scope response"))
            }
            async fn fetch_assets(
                &self,
                _base_url: &str,
                _project_id: &str,
                _kind: Option<&str>,
                _offset: usize,
                _limit: usize,
                _timeout: Duration,
            ) -> Result<ReconAssetsPage, ReconClientError> {
                Ok(ReconAssetsPage { total: 0, assets: Vec::new() })
            }
        }

        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-concurrent").await;
        let dir = TempDir::new("recon-concurrent");
        let mut scope_a = scope_response();
        scope_a.scope = ReconScope {
            domains: vec!["a.example.com".into()],
            ips: Vec::new(),
            cidr: Vec::new(),
        };
        let mut scope_b = scope_response();
        scope_b.scope = ReconScope {
            domains: vec!["b.example.com".into()],
            ips: Vec::new(),
            cidr: Vec::new(),
        };
        let client = Arc::new(BarrierRecon {
            barrier: Arc::new(tokio::sync::Barrier::new(2)),
            scopes: Mutex::new(VecDeque::from(vec![scope_a, scope_b])),
        });
        let state = make_state_with_client(&dir, client, "http://recon.test:18090");
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let uri = format!("/api/projects/{project_id}/recon-sync");

        let ((s1, b1), (s2, b2)) = tokio::join!(
            send(&app, "POST", &uri, Some(json!({"recon_project_id": "recon-1"}))),
            send(&app, "POST", &uri, Some(json!({"recon_project_id": "recon-2"})))
        );
        assert_eq!(s1, StatusCode::OK, "{b1}");
        assert_eq!(s2, StatusCode::OK, "{b2}");
        let stored = state.projects.get(&project_id).unwrap().scope.unwrap();
        assert!(stored.domains.contains(&"*.a.example.com".to_string()), "{stored:?}");
        assert!(stored.domains.contains(&"*.b.example.com".to_string()), "{stored:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recon_sync_and_project_patch_race_does_not_lose_updates() {
        struct GatedRecon {
            scope: ReconScopeResponse,
            entered_assets: Arc<tokio::sync::Semaphore>,
            release_assets: Arc<tokio::sync::Semaphore>,
        }
        #[async_trait]
        impl ReconClient for GatedRecon {
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                _timeout: Duration,
            ) -> Result<ReconScopeResponse, ReconClientError> {
                Ok(self.scope.clone())
            }
            async fn fetch_assets(
                &self,
                _base_url: &str,
                _project_id: &str,
                _kind: Option<&str>,
                _offset: usize,
                _limit: usize,
                _timeout: Duration,
            ) -> Result<ReconAssetsPage, ReconClientError> {
                self.entered_assets.add_permits(1);
                let _permit = self
                    .release_assets
                    .acquire()
                    .await
                    .map_err(|_| "release closed".to_string())?;
                Ok(ReconAssetsPage { total: 0, assets: Vec::new() })
            }
        }

        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-sync-patch").await;
        let dir = TempDir::new("recon-sync-patch");
        let entered = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let client = Arc::new(GatedRecon {
            scope: scope_response(),
            entered_assets: Arc::clone(&entered),
            release_assets: Arc::clone(&release),
        });
        let state = make_state_with_client(&dir, client, "http://recon.test:18090");
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({"domains": ["initial.example.com"]})).await;
        let sync_uri = format!("/api/projects/{project_id}/recon-sync");
        let patch_uri = format!("/api/projects/{project_id}");

        let sync_app = app.clone();
        let sync_uri_clone = sync_uri.clone();
        let sync_task = tokio::spawn(async move {
            send(
                &sync_app,
                "POST",
                &sync_uri_clone,
                Some(json!({"recon_project_id": "recon-1", "include_assets": true})),
            )
            .await
        });
        let permit = tokio::time::timeout(Duration::from_secs(2), entered.acquire())
            .await
            .expect("sync should reach asset fetch")
            .expect("semaphore open");
        drop(permit);
        let (patch_status, patch_body) = send(
            &app,
            "PATCH",
            &patch_uri,
            Some(json!({
                "description": "patched while syncing",
                "scope": {"domains": ["manual.example.com"]}
            })),
        )
        .await;
        assert_eq!(patch_status, StatusCode::OK, "{patch_body}");
        release.add_permits(1);
        let (sync_status, sync_body) = sync_task.await.unwrap();
        assert_eq!(sync_status, StatusCode::OK, "{sync_body}");
        let stored = state.projects.get(&project_id).unwrap();
        assert_eq!(stored.description, "patched while syncing");
        let scope = stored.scope.unwrap();
        assert!(scope.domains.contains(&"manual.example.com".to_string()), "{scope:?}");
        assert!(scope.domains.contains(&"*.example.com".to_string()), "{scope:?}");
    }

    #[tokio::test]
    async fn recon_sync_fetches_only_scope_kinds_and_ignores_noisy_assets() {
        struct KindAwareRecon {
            scope: ReconScopeResponse,
            calls: Mutex<Vec<Option<String>>>,
        }
        #[async_trait]
        impl ReconClient for KindAwareRecon {
            async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
                Ok(Vec::new())
            }
            async fn fetch_scope(
                &self,
                _base_url: &str,
                _project_id: &str,
                _timeout: Duration,
            ) -> Result<ReconScopeResponse, ReconClientError> {
                Ok(self.scope.clone())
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
                let kind_name = kind.unwrap_or_default();
                self.calls.lock().unwrap().push(kind.map(str::to_string));
                if matches!(kind_name, "url" | "endpoint") {
                    return Ok(ReconAssetsPage {
                        total: usize::MAX,
                        assets: vec![ReconAsset {
                            kind: kind_name.to_string(),
                            value: "noisy-asset".to_string(),
                        }],
                    });
                }
                if offset > 0 {
                    return Ok(ReconAssetsPage { total: 1, assets: Vec::new() });
                }
                let value = match kind_name {
                    "domain" => "d.example.com",
                    "subdomain" => "s.example.com",
                    "ip" => "203.0.113.5",
                    _ => return Ok(ReconAssetsPage { total: 0, assets: Vec::new() }),
                };
                Ok(ReconAssetsPage {
                    total: 1,
                    assets: vec![ReconAsset { kind: kind_name.to_string(), value: value.to_string() }],
                })
            }
        }

        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-kinds").await;
        let dir = TempDir::new("recon-kinds");
        let mut scope = scope_response();
        scope.scope = ReconScope::default();
        scope.counts = Some(ReconCounts {
            by_kind: HashMap::from([
                ("domain".to_string(), 1usize),
                ("subdomain".to_string(), 1),
                ("ip".to_string(), 1),
                ("port_service".to_string(), 900_000),
                ("url".to_string(), 900_000),
                ("endpoint".to_string(), 900_000),
                ("js_file".to_string(), 900_000),
                ("certificate".to_string(), 900_000),
            ]),
        });
        let client = Arc::new(KindAwareRecon { scope, calls: Mutex::new(Vec::new()) });
        let state = make_state_with_client(&dir, Arc::clone(&client) as Arc<dyn ReconClient>, "http://recon.test:18090");
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1", "include_assets": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["scope"]["domains"],
            json!(["*.d.example.com", "*.s.example.com"])
        );
        assert_eq!(body["scope"]["ips"], json!(["203.0.113.5"]));
        assert_eq!(*client.calls.lock().unwrap(), vec![
            Some("domain".to_string()),
            Some("subdomain".to_string()),
            Some("ip".to_string())
        ]);
    }

    #[tokio::test]
    async fn recon_sync_filters_declared_scope_ips_and_unsafe_cidrs() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-scope-filter").await;
        let dir = TempDir::new("recon-scope-filter");
        let mut scope = scope_response();
        scope.scope = ReconScope {
            domains: vec!["example.com".into()],
            ips: vec![
                "203.0.113.5".into(),
                "10.0.0.2".into(),
                "127.0.0.1".into(),
            ],
            cidr: vec!["127.0.0.0/8".into(), "10.0.0.0/24".into()],
        };
        let fake = FakeRecon::new(scope);
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["scope"]["domains"], json!(["*.example.com"]));
        assert_eq!(body["scope"]["ips"], json!(["203.0.113.5"]));
        assert_eq!(body["scope"]["cidrs"], json!(["10.0.0.0/24"]));
        assert_eq!(
            body["ip_counts"],
            json!({"public": 1, "private_excluded": 1, "unsafe_excluded": 1})
        );
        assert_eq!(body["skipped_invalid_total"], 3);
        assert_eq!(body["synced"], json!({"domains": 1, "ips": 1, "cidrs": 1}));
        let skipped = body["skipped_invalid"].as_array().unwrap();
        assert!(skipped.iter().any(|entry| entry["field"] == "scope.ips"
            && entry["value"] == "10.0.0.2"
            && entry["reason"].as_str().unwrap().contains("private")));
        assert!(skipped.iter().any(|entry| entry["field"] == "scope.ips"
            && entry["value"] == "127.0.0.1"
            && entry["reason"].as_str().unwrap().contains("unsafe")));
        assert!(skipped.iter().any(|entry| entry["field"] == "scope.cidrs"
            && entry["value"] == "127.0.0.0/8"
            && entry["reason"].as_str().unwrap().contains("unsafe")));
    }

    #[tokio::test]
    async fn recon_sync_empty_replace_409_includes_skipped_summary() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-409-summary").await;
        let dir = TempDir::new("recon-409-summary");
        let mut scope = scope_response();
        scope.scope = ReconScope {
            domains: vec!["bad domain".into()],
            ips: vec!["127.0.0.1".into(), "10.0.0.2".into()],
            cidr: vec!["127.0.0.0/8".into()],
        };
        let fake = FakeRecon::new(scope);
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({"domains": ["keep.example.com"]})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1", "mode": "replace"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body["error"].as_str().unwrap().contains("Recon 项目 scope/资产为空"));
        assert_eq!(body["synced"], json!({"domains": 0, "ips": 0, "cidrs": 0}));
        assert_eq!(
            body["ip_counts"],
            json!({"public": 0, "private_excluded": 1, "unsafe_excluded": 1})
        );
        assert_eq!(body["over_limit"], json!([]));
        assert_eq!(body["skipped_invalid_total"], 4);
        let skipped = body["skipped_invalid"].as_array().unwrap();
        assert_eq!(skipped.len(), 4, "{skipped:?}");
        assert!(skipped.iter().any(|entry| entry["field"] == "scope.domains"
            && entry["value"] == "bad domain"));
        assert!(skipped.iter().any(|entry| entry["field"] == "scope.ips"
            && entry["value"] == "10.0.0.2"));
        assert!(skipped.iter().any(|entry| entry["field"] == "scope.ips"
            && entry["value"] == "127.0.0.1"));
        assert!(skipped.iter().any(|entry| entry["field"] == "scope.cidrs"
            && entry["value"] == "127.0.0.0/8"));
        assert_eq!(
            state.projects.get(&project_id).unwrap().scope.unwrap().domains,
            vec!["keep.example.com"]
        );
    }

    #[tokio::test]
    async fn recon_sync_maps_upstream_status_timeout_and_size_errors() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-error-map").await;
        let dir = TempDir::new("recon-error-map");

        // Upstream 404 (Recon project missing) → 404 with a project-specific hint.
        let fake = FakeRecon::new(scope_response())
            .with_scope_client_error(ReconClientError::HttpStatus(404));
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("recon project not found") && error.contains("recon-1"), "{body}");
        assert!(state.projects.get(&project_id).unwrap().scope.is_none());

        // Upstream 400 → 400 with parameter-error hint.
        let fake = FakeRecon::new(scope_response())
            .with_scope_client_error(ReconClientError::HttpStatus(400));
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("HTTP 400") && error.contains("invalid parameters"), "{body}");

        // Upstream 5xx stays 502 but keeps the HTTP status and does not say "unreachable".
        let fake = FakeRecon::new(scope_response())
            .with_scope_client_error(ReconClientError::HttpStatus(500));
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "recon returned HTTP 500");

        // Deadline/timeout → 504 with readable timeout message.
        let fake = FakeRecon::new(scope_response())
            .with_scope_client_error(ReconClientError::DeadlineExceeded);
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("recon timed out") && error.contains("deadline"), "{body}");

        // Response over 8 MiB after all page-size retries → readable 502, no scope persisted.
        let fake = FakeRecon::new(scope_response())
            .with_repeated_assets(Err(ReconClientError::ResponseTooLarge));
        let handle = fake.clone();
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({"domains": ["keep.example.com"]})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1", "include_assets": true})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("8 MiB") && !error.contains("recon unreachable"), "{body}");
        let calls = handle.asset_calls();
        assert_eq!(calls.len(), 4, "{calls:?}");
        assert!(calls.iter().all(|call| call.2.as_deref() == Some("domain")));
        assert_eq!(
            calls.iter().map(|call| call.4).collect::<Vec<_>>(),
            vec![2000, 1000, 500, 200]
        );
        assert_eq!(
            state.projects.get(&project_id).unwrap().scope.unwrap().domains,
            vec!["keep.example.com"]
        );
    }

    #[tokio::test]
    async fn list_recon_projects_maps_upstream_status_and_timeout_errors() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-list-errors").await;
        let dir = TempDir::new("recon-list-errors");

        let fake = FakeRecon::new(scope_response())
            .with_projects(Err(ReconClientError::HttpStatus(404)));
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let (status, body) = send(&app, "GET", "/api/recon/projects", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body["error"].as_str().unwrap().contains("recon endpoint not found"));

        let fake = FakeRecon::new(scope_response())
            .with_projects(Err(ReconClientError::HttpStatus(400)));
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let (status, body) = send(&app, "GET", "/api/recon/projects", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("HTTP 400"));

        let fake = FakeRecon::new(scope_response())
            .with_projects(Err(ReconClientError::RequestTimeout));
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let (status, body) = send(&app, "GET", "/api/recon/projects", None).await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");
        assert!(body["error"].as_str().unwrap().contains("timed out"));
    }

    #[tokio::test]
    async fn recon_sync_fetches_all_kinds_when_counts_by_kind_is_empty() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-empty-counts").await;
        let dir = TempDir::new("recon-empty-counts");
        let mut scope = scope_response();
        scope.scope = ReconScope::default();
        scope.counts = Some(ReconCounts { by_kind: HashMap::new() });
        let fake = FakeRecon::new(scope).with_assets_by_kind(kind_map(vec![
            ("domain", vec![("domain", "example.com")]),
            ("subdomain", vec![("subdomain", "api.example.com")]),
            ("ip", vec![("ip", "203.0.113.9")]),
        ]));
        let handle = fake.clone();
        let state = make_state(&dir, fake);
        let app = app_for(&state);
        let project_id = create_project(&app, &state, json!({})).await;
        let (status, body) = send(
            &app,
            "POST",
            &format!("/api/projects/{project_id}/recon-sync"),
            Some(json!({"recon_project_id": "recon-1", "include_assets": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["scope"]["domains"],
            json!(["*.example.com", "*.api.example.com"])
        );
        assert_eq!(body["scope"]["ips"], json!(["203.0.113.9"]));
        assert_eq!(
            handle
                .asset_calls()
                .iter()
                .map(|call| call.2.clone())
                .collect::<Vec<_>>(),
            vec![
                Some("domain".to_string()),
                Some("subdomain".to_string()),
                Some("ip".to_string())
            ]
        );
    }
}
