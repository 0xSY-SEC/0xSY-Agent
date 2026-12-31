//! 0xSY Recon sync proxy API.
//!
//! * `GET /api/recon/projects` — proxy Recon `GET /api/projects` and normalize to
//!   `{projects: [{id, name}]}`. Unreachable/timeout/non-2xx/malformed Recon responses return
//!   `502 {"error": "recon unreachable: ..."}`.
//! * `POST /api/projects/{id}/recon-sync` — pull a Recon project's scope (and optionally all
//!   assets, paginated at 2000/page with a 50-page cap), merge/replace the project's
//!   `domains` / `ips` / `cidrs`, persist the updated scope and return the sync summary.
//!   Unknown 0xSY-Agent project → 404; invalid body/params → 400; Recon failures → 502.

use super::api::json_error;
use super::project_api::{project_error_response, validate_project_id};
use super::WebState;
use crate::projects::{Project, ProjectError, ProjectPatch};
use crate::recon::{ReconSyncMode, ScopeSyncResult, apply_recon_sync, fetch_all_assets};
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
}

fn recon_unavailable(err: impl Into<String>) -> Response {
    json_error(
        StatusCode::BAD_GATEWAY,
        format!("recon unreachable: {}", err.into()),
    )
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

async fn list_recon_projects(State(state): State<Arc<WebState>>) -> Response {
    let base_url = state.config_snapshot().recon_base_url;
    match state.recon.list_projects(&base_url).await {
        Ok(projects) => Json(json!({ "projects": projects })).into_response(),
        Err(err) => recon_unavailable(err),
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
    let include_assets = body.include_assets.unwrap_or(true);

    // Validate project ownership/existence before touching Recon.
    if state.projects.get(&id).is_none() {
        return json_error(StatusCode::NOT_FOUND, format!("project not found: {id}"));
    }

    let base_url = state.config_snapshot().recon_base_url;
    let scope_response = match state.recon.fetch_scope(&base_url, &recon_project_id).await {
        Ok(response) => response,
        Err(err) => return recon_unavailable(err),
    };
    let assets = if include_assets {
        match fetch_all_assets(state.recon.as_ref(), &base_url, &recon_project_id).await {
            Ok(assets) => assets,
            Err(err) => return recon_unavailable(err),
        }
    } else {
        Vec::new()
    };

    let projects = Arc::clone(&state.projects);
    let project_id = id.clone();
    let updated = tokio::task::spawn_blocking(move || -> Result<(Project, ScopeSyncResult), ProjectError> {
        let current = projects.get(&project_id).ok_or_else(|| {
            ProjectError::NotFound(format!("project not found: {project_id}"))
        })?;
        let result = apply_recon_sync(current.scope.as_ref(), &scope_response.scope, &assets, mode);
        let patch = ProjectPatch { scope: Some(result.scope.clone()), ..Default::default() };
        let updated = projects.update(&project_id, &patch)?;
        Ok((updated, result))
    })
    .await;

    match updated {
        Ok(Ok((project, result))) => {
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
                "skipped_invalid": result.skipped_invalid,
                "scope": scope,
            }))
            .into_response()
        }
        Ok(Err(err)) => project_error_response(err),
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
        ReconAsset, ReconAssetsPage, ReconClient, ReconProject, ReconScope, ReconScopeResponse,
    };
    use crate::tools::ToolRegistry;
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::sync::Mutex;
    use tower::ServiceExt;

    #[derive(Clone)]
    enum AssetPages {
        Pages(Vec<Result<ReconAssetsPage, String>>),
        Repeat(Result<ReconAssetsPage, String>),
    }

    #[derive(Clone)]
    struct FakeRecon {
        inner: Arc<FakeReconInner>,
    }

    struct FakeReconInner {
        projects: Result<Vec<ReconProject>, String>,
        scope: Result<ReconScopeResponse, String>,
        asset_pages: AssetPages,
        project_calls: Mutex<Vec<String>>,
        scope_calls: Mutex<Vec<(String, String)>>,
        asset_calls: Mutex<Vec<(String, String, usize, usize)>>,
    }

    impl FakeRecon {
        fn new(scope: ReconScopeResponse) -> Self {
            Self {
                inner: Arc::new(FakeReconInner {
                    projects: Ok(Vec::new()),
                    scope: Ok(scope),
                    asset_pages: AssetPages::Pages(vec![Ok(ReconAssetsPage {
                        total: 0,
                        assets: Vec::new(),
                    })]),
                    project_calls: Mutex::new(Vec::new()),
                    scope_calls: Mutex::new(Vec::new()),
                    asset_calls: Mutex::new(Vec::new()),
                }),
            }
        }

        fn with_projects(mut self, projects: Result<Vec<ReconProject>, String>) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .projects = projects;
            self
        }

        fn with_scope_error(mut self, err: &str) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .scope = Err(err.to_string());
            self
        }

        fn with_assets(mut self, pages: Vec<Result<ReconAssetsPage, String>>) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .asset_pages = AssetPages::Pages(pages);
            self
        }

        fn with_repeated_assets(mut self, page: Result<ReconAssetsPage, String>) -> Self {
            Arc::get_mut(&mut self.inner)
                .expect("fake recon builder called after clone")
                .asset_pages = AssetPages::Repeat(page);
            self
        }

        fn project_calls(&self) -> Vec<String> {
            self.inner.project_calls.lock().unwrap().clone()
        }

        fn scope_call_count(&self) -> usize {
            self.inner.scope_calls.lock().unwrap().len()
        }

        fn asset_calls(&self) -> Vec<(String, String, usize, usize)> {
            self.inner.asset_calls.lock().unwrap().clone()
        }
    }

    fn ok_page(total: usize, assets: Vec<(&str, &str)>) -> Result<ReconAssetsPage, String> {
        Ok(ReconAssetsPage {
            total,
            assets: assets
                .into_iter()
                .map(|(kind, value)| ReconAsset { kind: kind.into(), value: value.into() })
                .collect(),
        })
    }

    #[async_trait]
    impl ReconClient for FakeRecon {
        async fn list_projects(&self, base_url: &str) -> Result<Vec<ReconProject>, String> {
            self.inner.project_calls.lock().unwrap().push(base_url.to_string());
            self.inner.projects.clone()
        }

        async fn fetch_scope(
            &self,
            base_url: &str,
            project_id: &str,
        ) -> Result<ReconScopeResponse, String> {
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
            offset: usize,
            limit: usize,
        ) -> Result<ReconAssetsPage, String> {
            let index = {
                let mut calls = self.inner.asset_calls.lock().unwrap();
                calls.push((
                    base_url.to_string(),
                    project_id.to_string(),
                    offset,
                    limit,
                ));
                calls.len() - 1
            };
            match &self.inner.asset_pages {
                AssetPages::Pages(pages) => pages.get(index).cloned().unwrap_or(Ok(
                    ReconAssetsPage { total: 0, assets: Vec::new() },
                )),
                AssetPages::Repeat(page) => page.clone(),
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
        }
    }

    fn make_state(dir: &TempDir, fake: FakeRecon) -> Arc<WebState> {
        let mut cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
            recon_base_url: "http://recon.test:18090".into(),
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
            .with_recon_client(Arc::new(fake)),
        )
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
    async fn recon_sync_merge_defaults_to_merge_with_assets_and_preserves_other_fields() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("recon-merge").await;
        let dir = TempDir::new("recon-merge");
        let fake = FakeRecon::new(scope_response()).with_assets(vec![
            ok_page(6, vec![
                ("domain", "example.com"),
                ("subdomain", "api.example.com"),
                ("ip", "198.51.100.7"),
            ]),
            ok_page(
                6,
                vec![
                    ("subdomain", "dev.example.com"),
                    ("ip", "198.51.100.7"),
                    ("url", "https://ignored.example.com"),
                ],
            ),
        ]);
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
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["recon_project"], json!({"id": "recon-1", "name": "Recon Demo"}));
        assert_eq!(body["mode"], "merge");
        assert_eq!(body["synced"], json!({"domains": 3, "ips": 2, "cidrs": 1}));
        assert_eq!(body["skipped_invalid"], json!([]));
        assert_eq!(
            body["scope"]["domains"],
            json!(["old.example.com", "example.com", "api.example.com", "dev.example.com"])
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
        assert_eq!(stored.domains, vec!["old.example.com", "example.com", "api.example.com", "dev.example.com"]);
        assert_eq!(stored.ips, vec!["203.0.113.1", "192.0.2.10", "198.51.100.7"]);
        assert_eq!(stored.cidrs, vec!["10.0.0.0/24", "192.0.2.0/24"]);
        assert_eq!(stored.exclude_domains, vec!["cdn.example.com"]);
        assert_eq!(stored.ports, vec![443]);
        assert!(stored.allow_ip_direct);

        // Two asset pages were requested with the documented limit, and scope used the
        // configured base URL.
        let calls = handle.asset_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], ("http://recon.test:18090".into(), "recon-1".into(), 0, 2000));
        assert_eq!(calls[1], ("http://recon.test:18090".into(), "recon-1".into(), 3, 2000));
        assert_eq!(
            handle.scope_call_count(),
            1,
            "scope endpoint must be called once"
        );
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
        assert_eq!(body["scope"]["domains"], json!(["example.org"]));
        assert_eq!(body["scope"]["ips"], json!(["203.0.113.5"]));
        assert_eq!(body["scope"]["cidrs"], json!(["203.0.113.0/24"]));
        assert_eq!(body["scope"]["exclude_domains"], json!(["skip.example.com"]));
        assert_eq!(body["scope"]["ports"], json!([80, 8443]));
        assert_eq!(body["scope"]["allow_ip_direct"], true);

        let stored = state.projects.get(&project_id).unwrap().scope.unwrap();
        assert_eq!(stored.domains, vec!["example.org"]);
        assert_eq!(stored.ips, vec!["203.0.113.5"]);
        assert_eq!(stored.cidrs, vec!["203.0.113.0/24"]);
        assert_eq!(stored.exclude_domains, vec!["skip.example.com"]);
        assert_eq!(stored.ports, vec![80, 8443]);
        assert!(stored.allow_ip_direct);
    }

    #[tokio::test]
    async fn recon_sync_include_assets_false_uses_scope_only_and_skips_asset_calls() {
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
            Some(json!({"recon_project_id": "recon-1", "include_assets": false})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["scope"]["domains"], json!(["example.com"]));
        assert_eq!(body["scope"]["ips"], json!(["192.0.2.10"]));
        assert_eq!(body["scope"]["cidrs"], json!(["192.0.2.0/24"]));
        assert_eq!(body["synced"], json!({"domains": 1, "ips": 1, "cidrs": 1}));
        let calls = handle.asset_calls();
        assert!(calls.is_empty(), "asset endpoint must not be called: {calls:?}");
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
        let fake = FakeRecon::new(scope).with_assets(vec![ok_page(
            5,
            vec![
                ("subdomain", "api.good.example.com"),
                ("subdomain", "bad domain"),
                ("ip", "not-an-ip"),
            ],
        )]);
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
        assert_eq!(
            body["scope"]["domains"],
            json!(["good.example.com", "api.good.example.com"])
        );
        assert_eq!(body["scope"]["ips"], json!(["192.0.2.1"]));
        assert_eq!(body["scope"]["cidrs"], json!(["192.0.2.0/24"]));
        assert_eq!(body["synced"], json!({"domains": 2, "ips": 1, "cidrs": 1}));

        let skipped = body["skipped_invalid"].as_array().unwrap();
        assert_eq!(skipped.len(), 5, "{skipped:?}");
        for (field, value) in [
            ("domains", "http://bad.example.com"),
            ("ips", "999.1.1.1"),
            ("cidrs", "192.0.2.0/33"),
            ("domains", "bad domain"),
            ("ips", "not-an-ip"),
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

        // Endless asset pagination stops cleanly at 50 pages and reports a 502.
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
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|e| e.starts_with("recon unreachable:") && e.contains("exceeded 50 pages")),
            "{body}"
        );
        assert_eq!(endless_handle.asset_calls().len(), 50);
        assert!(state.projects.get(&project_id).unwrap().scope.is_none(), "failed sync must not persist scope");

        // Scope request failure → 502 and no asset calls / no mutation.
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

        // Asset request failure → 502 and existing scope unchanged.
        let assets_err = FakeRecon::new(scope_response())
            .with_assets(vec![Err("assets down".into())]);
        let state = make_state(&dir, assets_err);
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
        assert_eq!(body["error"], "recon unreachable: assets down");
        assert_eq!(
            state.projects.get(&project_id).unwrap().scope.unwrap().domains,
            vec!["keep.example.com"]
        );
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
        ] {
            let (status, err) = send(&app, "POST", &sync_uri, Some(body.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {err}");
        }
        // Invalid JSON / non-object bodies are 400 too.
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

        // Unknown target project -> 404 without touching Recon.
        let (status, body) = send(
            &app,
            "POST",
            "/api/projects/no-such-project/recon-sync",
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body["error"].as_str().unwrap().contains("project not found"));

        // Invalid target project id -> 400.
        let (status, _) = send(
            &app,
            "POST",
            "/api/projects/bad%20id/recon-sync",
            Some(json!({"recon_project_id": "recon-1"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // No Recon scope/asset calls were made for invalid requests or unknown projects.
        assert_eq!(handle.scope_call_count(), 0);
        assert_eq!(handle.asset_calls().len(), 0);
    }
}
