//! HTTP + SSE routes for the site/JS URL roadmap (`/api/sitemap/*`).

use crate::sitemap::index::{ChildrenParams, TreeParams};
use crate::web::WebState;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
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

fn parse_usize_param(q: &HashMap<String, String>, key: &str) -> Result<Option<usize>, String> {
    match q.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<usize>()
            .map(Some)
            .map_err(|_| format!("invalid `{key}` `{raw}` (expected a non-negative integer)")),
    }
}

fn param_flag(q: &HashMap<String, String>, key: &str, default_true: bool) -> bool {
    match q.get(key).map(|s| s.trim().to_ascii_lowercase()) {
        None => default_true,
        Some(v) if v.is_empty() => default_true,
        Some(v) if v == "1" || v == "true" => true,
        Some(v) if v == "0" || v == "false" => false,
        Some(_) => default_true,
    }
}

async fn overview(
    State(state): State<Arc<WebState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let store = state.browser_pool.sitemap_store();
    let v = store.overview_json_filtered(
        &state.browser_pool,
        clean_param(&q, "browser_instance").as_deref(),
        clean_param(&q, "session_id").as_deref(),
        clean_param(&q, "site").as_deref(),
        clean_param(&q, "project_id").as_deref(),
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
        Ok(v) => v.unwrap_or(120).clamp(1, 500),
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
        include_assets: param_flag(&q, "include_assets", false),
        hide_third_party: param_flag(&q, "hide_third_party", true),
        project_id: clean_param(&q, "project_id"),
    };
    let store = state.browser_pool.sitemap_store();
    match store.children_json(Some(&state.browser_pool), &params) {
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
        Ok(v) => v.unwrap_or(100).clamp(1, 500),
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let params = TreeParams {
        browser_instance: q.get("browser_instance").cloned().unwrap_or_default(),
        site: q.get("site").cloned().unwrap_or_default(),
        prefix: clean_param(&q, "prefix").unwrap_or_default(),
        script: clean_param(&q, "script"),
        q: clean_param(&q, "q"),
        flat: param_flag(&q, "flat", false),
        source: clean_param(&q, "source").unwrap_or_else(|| "all".to_string()),
        include_assets: param_flag(&q, "include_assets", false),
        sort: clean_param(&q, "sort").unwrap_or_else(|| "count".to_string()),
        offset,
        limit,
        project_id: clean_param(&q, "project_id"),
    };
    let store = state.browser_pool.sitemap_store();
    match store.tree_json(Some(&state.browser_pool), &params) {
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
    let store = state.browser_pool.sitemap_store();
    match store.detail_json(&state.traffic, &node_id) {
        Some(v) => Json(v).into_response(),
        None => json_error(StatusCode::NOT_FOUND, "node not found"),
    }
}

async fn clear(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let parsed: Option<Value> = if body.is_empty() {
        None
    } else {
        serde_json::from_slice(&body).ok().filter(Value::is_object)
    };
    let bi = parsed
        .as_ref()
        .and_then(|v| v.get("browser_instance"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let site = parsed
        .as_ref()
        .and_then(|v| v.get("site"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let store = state.browser_pool.sitemap_store();
    let cleared = store.clear_with_pool(&state.browser_pool, bi.as_deref(), site.as_deref());
    Json(json!({ "ok": true, "cleared": cleared })).into_response()
}

async fn stream(State(state): State<Arc<WebState>>) -> Response {
    let store = state.browser_pool.sitemap_store();
    let mut rev_rx = store.subscribe_revisions();
    let initial_rev = store.revision();
    let weak_store = Arc::downgrade(&store);
    drop(store);

    let (out_tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(64);
    tokio::spawn(async move {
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
            let mut rev_hint: u64 = match rev_rx.recv().await {
                Ok(r) => r,
                Err(broadcast::error::RecvError::Lagged(_)) => match weak_store.upgrade() {
                    Some(s) => s.revision(),
                    None => break 'outer,
                },
                Err(broadcast::error::RecvError::Closed) => break 'outer,
            };

            // Coalesce bursts into at most one frame every 400ms.
            let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
            let mut closed = false;
            loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                match tokio::time::timeout(deadline - now, rev_rx.recv()).await {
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
            if out_tx.send(Ok(Event::default().data(frame))).await.is_err() || closed {
                break 'outer;
            }
        }
    });

    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}
