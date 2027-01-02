//! HTTP + SSE routes for the site/JS URL roadmap (`/api/sitemap/*`).

use crate::sitemap::index::{
    ChildrenParams, TreeParams, validate_category_tag_filter,
};
use crate::web::WebState;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

/// Build the sitemap router merged into `crate::web::router`.
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/sitemap/overview", get(overview))
        .route("/api/sitemap/children", get(children))
        .route("/api/sitemap/tree", get(tree))
        .route("/api/sitemap/detail", get(detail))
        .route("/api/sitemap/clear", post(clear))
        .route("/api/sitemap/stream", get(stream))
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn clean_param(q: &HashMap<String, String>, key: &str) -> Option<String> {
    q.get(key).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Parse and validate the optional `category_tag` query parameter (`empty`/`all` -> `None`).
fn parse_category_tag_param(q: &HashMap<String, String>) -> Result<Option<String>, String> {
    validate_category_tag_filter(clean_param(q, "category_tag").as_deref())
}

fn parse_usize_param(q: &HashMap<String, String>, key: &str) -> Result<Option<usize>, String> {
    match q.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<usize>()
            .map(Some)
            .map_err(|_| format!("invalid `{key}` `{raw}` (expected a non-negative integer)")),
    }
}

fn parse_flag_param(
    q: &HashMap<String, String>,
    key: &str,
    default_true: bool,
) -> Result<bool, String> {
    match q.get(key).map(|s| s.trim()) {
        None => Ok(default_true),
        Some(raw) if raw.is_empty() => Ok(default_true),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(format!(
                "invalid `{key}` `{raw}` (expected `true` or `false`)"
            )),
        },
    }
}

/// Parse an optional body field: absent/null/blank -> `None`; non-string -> error.
fn body_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

async fn overview(
    State(state): State<Arc<WebState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let project_id = clean_param(&q, "project_id");
    let session_id = clean_param(&q, "session_id");
    if let Err(response) = crate::web::api::validate_scope_filter(
        &state,
        project_id.as_deref(),
        session_id.as_deref(),
    ) {
        return response;
    }
    let store = state.browser_pool.sitemap_store();
    let v = store.overview_json_filtered(
        &state.browser_pool,
        clean_param(&q, "browser_instance").as_deref(),
        session_id.as_deref(),
        clean_param(&q, "site").as_deref(),
        project_id.as_deref(),
    );
    Json(v).into_response()
}

async fn children(
    State(state): State<Arc<WebState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let offset = match parse_usize_param(&q, "offset") {
        Ok(v) => v.unwrap_or(0),
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let limit = match parse_usize_param(&q, "limit") {
        Ok(v) => v.unwrap_or(120).min(500),
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let include_assets = match parse_flag_param(&q, "include_assets", false) {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let hide_third_party = match parse_flag_param(&q, "hide_third_party", true) {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let category_tag = match parse_category_tag_param(&q) {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let params = ChildrenParams {
        parent_kind: q.get("parent_kind").cloned().unwrap_or_default(),
        browser_instance: q.get("browser_instance").cloned().unwrap_or_default(),
        site: q.get("site").cloned().unwrap_or_default(),
        script: clean_param(&q, "script"),
        view: clean_param(&q, "view").unwrap_or_else(|| "js".to_string()),
        offset,
        limit,
        q: clean_param(&q, "q"),
        source: clean_param(&q, "source").unwrap_or_else(|| "all".to_string()),
        include_assets,
        hide_third_party,
        project_id: clean_param(&q, "project_id"),
    };
    let store = state.browser_pool.sitemap_store();
    match store.children_json_with_category_tag(
        Some(&state.browser_pool),
        &params,
        category_tag.as_deref(),
    ) {
        Ok(v) => Json(v).into_response(),
        Err(msg) => json_error(StatusCode::BAD_REQUEST, msg),
    }
}

async fn tree(
    State(state): State<Arc<WebState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let offset = match parse_usize_param(&q, "offset") {
        Ok(v) => v.unwrap_or(0),
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let limit = match parse_usize_param(&q, "limit") {
        Ok(v) => v.unwrap_or(100).min(500),
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let flat = match parse_flag_param(&q, "flat", false) {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let include_assets = match parse_flag_param(&q, "include_assets", false) {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let category_tag = match parse_category_tag_param(&q) {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let params = TreeParams {
        browser_instance: q.get("browser_instance").cloned().unwrap_or_default(),
        site: q.get("site").cloned().unwrap_or_default(),
        prefix: clean_param(&q, "prefix").unwrap_or_default(),
        script: clean_param(&q, "script"),
        q: clean_param(&q, "q"),
        flat,
        source: clean_param(&q, "source").unwrap_or_else(|| "all".to_string()),
        include_assets,
        sort: clean_param(&q, "sort").unwrap_or_else(|| "count".to_string()),
        offset,
        limit,
        project_id: clean_param(&q, "project_id"),
    };
    let store = state.browser_pool.sitemap_store();
    match store.tree_json_with_category_tag(
        Some(&state.browser_pool),
        &params,
        category_tag.as_deref(),
    ) {
        Ok(v) => Json(v).into_response(),
        Err(msg) => json_error(StatusCode::BAD_REQUEST, msg),
    }
}

async fn detail(
    State(state): State<Arc<WebState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(node_id) = clean_param(&q, "node_id") else {
        return json_error(StatusCode::BAD_REQUEST, "`node_id` is required");
    };
    let project_id = clean_param(&q, "project_id");
    let session_id = clean_param(&q, "session_id");
    let store = state.browser_pool.sitemap_store();
    match store.detail_json_scoped(
        &state.traffic,
        &node_id,
        project_id.as_deref(),
        session_id.as_deref(),
    ) {
        Some(v) => {
            // BUG-57: enforce project/session ownership like the other sitemap endpoints.
            if !detail_in_scope(
                &store,
                &state.traffic,
                &v,
                project_id.as_deref(),
                session_id.as_deref(),
            ) {
                return json_error(StatusCode::NOT_FOUND, "node not found");
            }
            Json(v).into_response()
        }
        None => json_error(StatusCode::NOT_FOUND, "node not found"),
    }
}

/// Resolve the owning `(browser_instance_key, site_origin)` for a detail payload. Browser
/// nodes have no site origin (`None`). Returns `None` when the node hierarchy cannot be
/// resolved (fail closed when filters are present).
fn detail_site_identity(
    store: &crate::sitemap::index::SiteMapStore,
    traffic: &crate::traffic::TrafficStore,
    detail: &Value,
) -> Option<(String, Option<String>)> {
    let node = detail.get("node")?;
    match node.get("kind")?.as_str()? {
        "browser" => {
            let inst = node
                .get("browser")?
                .get("instance_key")?
                .as_str()?
                .trim()
                .to_string();
            Some((inst, None))
        }
        "site" => {
            let origin = node.get("url")?.as_str()?.trim().to_string();
            let browser_id = node.get("parent_id")?.as_str()?;
            let browser = store.detail_json(traffic, browser_id)?;
            let inst = browser
                .get("node")?
                .get("browser")?
                .get("instance_key")?
                .as_str()?
                .trim()
                .to_string();
            Some((inst, Some(origin)))
        }
        "script" | "endpoint" => {
            let site_id = node.get("parent_id")?.as_str()?;
            let site = store.detail_json(traffic, site_id)?;
            let site_node = site.get("node")?;
            let origin = site_node.get("url")?.as_str()?.trim().to_string();
            let browser_id = site_node.get("parent_id")?.as_str()?;
            let browser = store.detail_json(traffic, browser_id)?;
            let inst = browser
                .get("node")?
                .get("browser")?
                .get("instance_key")?
                .as_str()?
                .trim()
                .to_string();
            Some((inst, Some(origin)))
        }
        _ => None,
    }
}

/// Whether a detail payload belongs to the requested project/session scope. With no filters
/// this is always true (backwards compatible); with filters the owning site must match the
/// same ownership rules as `overview`/`children`/`tree` (including the per-session project
/// guard that rejects cross-project deep links).
fn detail_in_scope(
    store: &crate::sitemap::index::SiteMapStore,
    traffic: &crate::traffic::TrafficStore,
    detail: &Value,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> bool {
    let project_id = project_id.map(str::trim).filter(|value| !value.is_empty());
    let session_id = session_id.map(str::trim).filter(|value| !value.is_empty());
    if project_id.is_none() && session_id.is_none() {
        return true;
    }
    let Some((inst_key, origin)) = detail_site_identity(store, traffic, detail) else {
        return false;
    };
    let summaries = store.site_summaries_filtered(None, session_id, None, project_id);
    summaries.iter().any(|summary| {
        summary.browser_instance_key == inst_key
            && origin
                .as_deref()
                .is_none_or(|origin| summary.origin == origin)
    })
}

async fn clear(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let obj: Map<String, Value> = if body.iter().all(|b| b.is_ascii_whitespace()) {
        Map::new()
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(map)) => map,
            Ok(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "request body must be a JSON object",
                );
            }
            Err(e) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("invalid JSON body: {e}"),
                );
            }
        }
    };
    let bi = match body_string(&obj, "browser_instance") {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let site = match body_string(&obj, "site") {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let project_id = match body_string(&obj, "project_id") {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let session_id = match body_string(&obj, "session_id") {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let all = match obj.get("all") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "`all` must be a boolean",
            );
        }
    };
    if let Some(sid) = session_id.as_deref()
        && crate::session::validate_session_id(sid).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid session_id `{sid}`"),
        );
    }
    let has_filter = bi.is_some()
        || site.is_some()
        || project_id.is_some()
        || session_id.is_some();
    // `all: true` is an explicit full wipe: combining it with any scope/filter field is
    // ambiguous and previously cleared everything while silently ignoring those filters.
    if all && has_filter {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`all: true` cannot be combined with `browser_instance`, `site`, `project_id`, or `session_id`; pass `all` alone for a full clear or use a scoped filter without `all`",
        );
    }
    // Hard constraint: a scoped clear must always carry `project_id` or `session_id`;
    // `browser_instance` and `site` are only additional filters. `all: true` alone is the
    // only way to wipe every project's roadmap.
    if !all && project_id.is_none() && session_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "refusing to clear all sitemap data: specify `project_id` or `session_id`, or pass `all` to confirm (`browser_instance` and `site` are only additional filters)",
        );
    }
    if let Some(pid) = project_id.as_deref()
        && state.projects.get(pid).is_none()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown project_id `{pid}`"),
        );
    }
    if let (Some(pid), Some(sid)) = (project_id.as_deref(), session_id.as_deref()) {
        let owner = state
            .projects
            .project_for_session(&state.session_dir, sid);
        match owner.as_deref() {
            Some(sp) if sp == pid => {}
            Some(sp) => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` belongs to project `{sp}`, not `{pid}`"),
                );
            }
            None => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` does not belong to project `{pid}`"),
                );
            }
        }
    }
    let store = state.browser_pool.sitemap_store();
    let cleared = if all {
        store.clear_with_pool_filtered(&state.browser_pool, None, None, None, None)
    } else {
        store.clear_with_pool_filtered(
            &state.browser_pool,
            bi.as_deref(),
            site.as_deref(),
            session_id.as_deref(),
            project_id.as_deref(),
        )
    };
    Json(json!({ "ok": true, "cleared": cleared })).into_response()
}

async fn stream(State(state): State<Arc<WebState>>) -> Response {
    let store = state.browser_pool.sitemap_store();
    let rev_rx = store.subscribe_revisions();
    let initial_rev = store.revision();
    let weak_store = Arc::downgrade(&store);
    drop(store);

    let (out_tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(64);
    tokio::spawn(forward_sitemap_revisions(weak_store, rev_rx, initial_rev, out_tx));

    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Forward sitemap revision notifications to one SSE subscriber. Stops promptly when the
/// client disconnects (`out_tx.closed()`), even when no revisions are arriving (BUG-57).
async fn forward_sitemap_revisions(
    weak_store: std::sync::Weak<crate::sitemap::index::SiteMapStore>,
    mut rev_rx: broadcast::Receiver<u64>,
    initial_rev: u64,
    out_tx: mpsc::Sender<Result<Event, Infallible>>,
) {
    let hello = json!({
        "type": "sitemap",
        "action": "hello",
        "revision": initial_rev,
    })
    .to_string();
    if out_tx.send(Ok(Event::default().data(hello))).await.is_err() {
        return;
    }

    'outer: loop {
        let mut rev_hint: u64 = tokio::select! {
            biased;
            // Client disconnected: stop immediately even when no revisions arrive.
            _ = out_tx.closed() => break 'outer,
            result = rev_rx.recv() => match result {
                Ok(r) => r,
                Err(broadcast::error::RecvError::Lagged(_)) => match weak_store.upgrade() {
                    Some(s) => s.revision(),
                    None => break 'outer,
                },
                Err(broadcast::error::RecvError::Closed) => break 'outer,
            },
        };

        // Coalesce bursts into at most one frame every 400ms.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
        let mut closed = false;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let wait = tokio::select! {
                biased;
                _ = out_tx.closed() => {
                    closed = true;
                    break;
                }
                result = tokio::time::timeout(deadline - now, rev_rx.recv()) => result,
            };
            match wait {
                Ok(Ok(r)) => rev_hint = rev_hint.max(r),
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                    if let Some(s) = weak_store.upgrade() {
                        rev_hint = rev_hint.max(s.revision());
                    }
                }
                Ok(Err(broadcast::error::RecvError::Closed)) => {
                    closed = true;
                    break;
                }
                Err(_) => break,
            }
        }
        if closed {
            break 'outer;
        }

        let rev_now = match weak_store.upgrade() {
            Some(s) => s.revision().max(rev_hint),
            None => break 'outer,
        };
        let frame = json!({
            "type": "sitemap",
            "action": "changed",
            "revision": rev_now,
        })
        .to_string();
        if out_tx.send(Ok(Event::default().data(frame))).await.is_err() {
            break 'outer;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use crate::traffic::{TrafficConfig, TrafficFilter, TrafficStore};
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[test]
    fn category_tag_query_param_is_validated_and_normalized() {
        let mut q = HashMap::new();
        assert_eq!(parse_category_tag_param(&q), Ok(None));
        q.insert("category_tag".to_string(), "".to_string());
        assert_eq!(parse_category_tag_param(&q), Ok(None));
        q.insert("category_tag".to_string(), "all".to_string());
        assert_eq!(parse_category_tag_param(&q), Ok(None));
        q.insert("category_tag".to_string(), " Export ".to_string());
        assert_eq!(parse_category_tag_param(&q), Ok(Some("export".to_string())));
        q.insert("category_tag".to_string(), "bogus".to_string());
        let err = parse_category_tag_param(&q).unwrap_err();
        assert!(err.contains("invalid `category_tag`"), "{err}");
    }

    #[tokio::test]
    async fn sitemap_stream_forwarder_stops_when_client_disconnects() {
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let store = crate::sitemap::index::SiteMapStore::new(
            crate::sitemap::SitemapConfig::default(),
            traffic,
        );
        let rev_rx = store.subscribe_revisions();
        let initial_rev = store.revision();
        let weak_store = Arc::downgrade(&store);
        let (out_tx, mut out_rx) = mpsc::channel::<Result<Event, Infallible>>(8);
        let handle = tokio::spawn(forward_sitemap_revisions(
            weak_store,
            rev_rx,
            initial_rev,
            out_tx,
        ));

        // Read the hello frame, then disconnect (drop the receiver) without any revision.
        let hello = out_rx.recv().await.expect("hello frame");
        assert!(hello.is_ok());
        drop(out_rx);

        // The forwarder must exit promptly on `out_tx.closed()` instead of hanging on
        // `rev_rx.recv().await` forever (BUG-57).
        let joined = tokio::time::timeout(Duration::from_millis(500), handle)
            .await
            .expect("sitemap stream forwarder leaked after client disconnect");
        assert!(joined.is_ok(), "forwarder task panicked: {joined:?}");
    }

    fn req_phase(key: &str, method: &str, url: &str, ts: u64) -> Value {
        json!({
            "key": key,
            "phase": "request",
            "tab_id": "tab-1",
            "owner": "main",
            "request": {
                "method": method,
                "url": url,
                "headers": { "Accept": "*/*" },
                "body": "",
                "body_encoding": "text",
                "timestamp_ms": ts,
            }
        })
    }

    fn res_phase(key: &str, status: u16, rt: &str, mime: &str, body: &str) -> Value {
        json!({
            "key": key,
            "phase": "response",
            "tab_id": "tab-1",
            "owner": "main",
            "response": {
                "status": status,
                "status_text": "OK",
                "headers": { "Content-Type": mime },
                "mime": mime,
                "resource_type": rt,
                "body": body,
                "body_encoding": "text",
                "body_truncated": false,
                "encoded_data_length": body.len(),
                "timing": { "duration_ms": 10.0, "ttfb_ms": 2.0 },
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_traffic(
        traffic: &TrafficStore,
        key: &str,
        method: &str,
        url: &str,
        rt: &str,
        mime: &str,
        status: u16,
        body: &str,
        session_id: &str,
        instance_key: &str,
        project_id: Option<&str>,
        ts: u64,
    ) -> u64 {
        assert!(traffic.handle_notification_for_project(
            &req_phase(key, method, url, ts),
            Some(session_id),
            Some(instance_key),
            project_id,
        ));
        assert!(traffic.handle_notification_for_project(
            &res_phase(key, status, rt, mime, body),
            Some(session_id),
            Some(instance_key),
            project_id,
        ));
        traffic
            .query(&TrafficFilter { limit: 1000, ..TrafficFilter::default() })
            .into_iter()
            .find(|summary| summary.key == key)
            .unwrap_or_else(|| panic!("traffic key {key} not found"))
            .id
    }

    async fn http_json(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let builder = Request::builder().method(method).uri(uri);
        let request = match body {
            Some(value) => builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&value).unwrap()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let response = app.clone().oneshot(request).await.expect("oneshot");
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
            panic!(
                "non-JSON response {status} ({err}): {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, value)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sitemap_detail_enforces_project_and_session_ownership() {
        let dir = TempDir::new("sitemap-http-detail-scope");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            sitemap_enabled: true,
            wait_background_on_end: false,
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        // One site shared by two project/session pairs.
        ingest_traffic(
            &state.traffic,
            "scope-js",
            "GET",
            "https://scope.test/app.js",
            "Script",
            "application/javascript",
            200,
            "fetch('/api/secret');",
            "sess-a",
            "inst-a",
            Some("proj-a"),
            1000,
        );
        ingest_traffic(
            &state.traffic,
            "scope-xhr",
            "GET",
            "https://scope.test/api/secret",
            "XHR",
            "application/json",
            200,
            "{}",
            "sess-b",
            "inst-a",
            Some("proj-b"),
            1010,
        );
        let store = state.browser_pool.sitemap_store();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ov = store.overview_json(&state.browser_pool, None, None, None);
                if ov["totals"]["sites"] == json!(1)
                    && ov["totals"]["scripts"].as_u64().unwrap_or(0) >= 1
                    && ov["totals"]["endpoints"].as_u64().unwrap_or(0) >= 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("sitemap did not index traffic");

        let ov = store.overview_json(&state.browser_pool, None, None, None);
        let browser_id = ov["browsers"][0]["id"].as_str().unwrap().to_string();
        let site_id = ov["browsers"][0]["sites"][0]["id"].as_str().unwrap().to_string();
        let app = crate::web::router(Arc::clone(&state));
        let (status, scripts) = http_json(
            &app,
            "GET",
            "/api/sitemap/children?parent_kind=site&browser_instance=inst-a&site=scope.test&view=js",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{scripts}");
        let script_id = scripts["nodes"][0]["id"].as_str().expect("script node").to_string();
        let (status, paths) = http_json(
            &app,
            "GET",
            "/api/sitemap/children?parent_kind=site&browser_instance=inst-a&site=scope.test&view=paths",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{paths}");
        let endpoint_id = paths["nodes"][0]["id"].as_str().expect("endpoint node").to_string();

        // The script was observed by proj-a/sess-a only: project/session isolation hides it
        // from proj-b/sess-b, while the site and the endpoint (hit by both projects' traffic)
        // remain visible to both projects.
        for node_id in [&site_id, &script_id, &endpoint_id] {
            let base = format!("/api/sitemap/detail?node_id={node_id}");
            // Unfiltered detail stays backwards compatible.
            let (status, body) = http_json(&app, "GET", &base, None).await;
            assert_eq!(status, StatusCode::OK, "{base}: {body}");

            let visible: &[&str] = if node_id == &script_id {
                &["project_id=proj-a", "session_id=sess-a"]
            } else {
                &[
                    "project_id=proj-a",
                    "project_id=proj-b",
                    "session_id=sess-a",
                    "session_id=sess-b",
                ]
            };
            for query in visible {
                let uri = format!("{base}&{query}");
                let (status, body) = http_json(&app, "GET", &uri, None).await;
                assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            }
            let hidden: &[&str] = if node_id == &script_id {
                &["project_id=proj-b", "session_id=sess-b"]
            } else {
                &[]
            };
            for query in hidden {
                let uri = format!("{base}&{query}");
                let (status, body) = http_json(&app, "GET", &uri, None).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
                assert_eq!(body, json!({"error": "node not found"}));
            }
            for query in [
                "project_id=proj-c",
                "session_id=sess-c",
                "session_id=sess-a&project_id=proj-b",
                "session_id=sess-b&project_id=proj-a",
            ] {
                let uri = format!("{base}&{query}");
                let (status, body) = http_json(&app, "GET", &uri, None).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
                assert_eq!(body, json!({"error": "node not found"}));
            }
        }

        // Browser-level detail nodes are scoped through their sites too.
        let base = format!("/api/sitemap/detail?node_id={browser_id}");
        let (status, _) = http_json(&app, "GET", &format!("{base}&project_id=proj-a"), None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = http_json(&app, "GET", &format!("{base}&project_id=proj-c"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = http_json(&app, "GET", &format!("{base}&session_id=sess-b"), None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = http_json(&app, "GET", &format!("{base}&session_id=sess-c"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sitemap_children_and_tree_limit_zero_returns_metadata_only() {
        let dir = TempDir::new("sitemap-http-limit-zero");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            sitemap_enabled: true,
            wait_background_on_end: false,
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        ingest_traffic(
            &state.traffic,
            "limit-js",
            "GET",
            "https://limit.test/app.js",
            "Script",
            "application/javascript",
            200,
            "fetch('/api/limit');",
            "sess-limit",
            "inst-limit",
            Some("proj-limit"),
            1000,
        );
        let store = state.browser_pool.sitemap_store();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ov = store.overview_json(&state.browser_pool, None, None, None);
                if ov["totals"]["scripts"].as_u64().unwrap_or(0) >= 1
                    && ov["totals"]["endpoints"].as_u64().unwrap_or(0) >= 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("sitemap did not index traffic");
        let app = crate::web::router(Arc::clone(&state));

        let children_uri = "/api/sitemap/children?parent_kind=site&browser_instance=inst-limit&site=limit.test&view=js&limit=0";
        let (status, children) = http_json(&app, "GET", children_uri, None).await;
        assert_eq!(status, StatusCode::OK, "{children}");
        assert_eq!(children["limit"], json!(0), "{children}");
        assert_eq!(children["nodes"], json!([]), "limit=0 returns metadata only: {children}");
        assert!(children["total"].as_u64().unwrap_or(0) >= 1, "{children}");
        assert_eq!(children["has_more"], json!(true), "{children}");

        let tree_uri = "/api/sitemap/tree?browser_instance=inst-limit&site=limit.test&limit=0";
        let (status, tree) = http_json(&app, "GET", tree_uri, None).await;
        assert_eq!(status, StatusCode::OK, "{tree}");
        assert_eq!(tree["limit"], json!(0), "{tree}");
        assert_eq!(tree["entries"], json!([]), "limit=0 returns metadata only: {tree}");
        assert!(tree["total"].as_u64().unwrap_or(0) >= 1, "{tree}");
        assert_eq!(tree["has_more"], json!(true), "{tree}");

        // Values above 500 clamp to 500; negative/non-numeric values are 400.
        let (status, clamped) = http_json(
            &app,
            "GET",
            "/api/sitemap/children?parent_kind=site&browser_instance=inst-limit&site=limit.test&view=js&limit=9999",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{clamped}");
        assert_eq!(clamped["limit"], json!(500), "{clamped}");
        let (status, _) = http_json(
            &app,
            "GET",
            "/api/sitemap/children?parent_kind=site&browser_instance=inst-limit&site=limit.test&view=js&limit=-1",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
