//! HTTP + SSE routes for network traffic (P3 + E5).
//!
//! * `GET /api/traffic` — newest-first summaries (`?since&limit&method&status&host&q&session_id&project_id&unassigned&owner&source`).
//!   Invalid numeric query values -> `400 {"error":"..."}` (`status` is numeric HTTP status only).
//!   `unassigned` accepts `true`/`false`/`1`/`0`/`yes`/`no`/`on`/`off` (invalid -> 400); when
//!   true it selects entries with `project_id = null` and takes precedence over `project_id`
//!   (matching `GET /api/vulns?unassigned=true`). `source` is an exact match
//!   (`agent` / `browser` / `repeater`).
//!   `limit` defaults to 500, capped at 2000. Response: `{entries, next, total, has_more, skipped}`
//!   (`skipped` = matching entries omitted by `limit`; `has_more` = `skipped > 0`).
//! * `GET /api/traffic/export.har` — HAR 1.2 download (`?session_id=&project_id=&unassigned=&source=`
//!   and all other list filters supported; `_source` / `_owner` extension fields included),
//!   with `Content-Disposition: attachment; filename="traffic.har"`.
//! * `GET /api/traffic/{id}` — `TrafficDetail` (all Summary fields + `request` + `response` +
//!   `error` + `frames` + `replayed_from`); non-numeric id -> 400, unknown id -> 404.
//! * `GET /api/traffic/{id}/export?format=curl|python|har` — `200 {"format":...,"content":"..."}`
//!   for all three formats (unknown format -> 400).
//! * `POST /api/traffic/replay` — Repeater (`reqwest` or in-page `browser` fetch); writes a new
//!   `source:"repeater"` entry and emits SSE `new` on success.
//! * `DELETE /api/traffic` — clears store + JSONL, emits SSE `clear`, returns `{"ok":true}`.
//! * `GET /api/traffic/stream` — SSE `KeepAlive::default()`, unnamed `data:` frames. On a
//!   broadcast lag (`RecvError::Lagged`) the stream re-syncs with `clear` + `update` frames for
//!   the current snapshot; the forwarder exits when the client disconnects.

use super::WebState;
use crate::traffic::{TrafficFilter, TrafficStreamEvent, export, replay};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_stream::wrappers::ReceiverStream;

const DEFAULT_TRAFFIC_LIMIT: usize = 500;
const MAX_TRAFFIC_LIMIT: usize = 2_000;

pub(super) fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/traffic", get(list_traffic).delete(clear_traffic))
        .route("/api/traffic/replay", post(replay_traffic))
        .route("/api/traffic/export.har", get(export_har))
        .route("/api/traffic/stream", get(traffic_stream))
        .route("/api/traffic/{id}", get(get_traffic_detail))
        .route("/api/traffic/{id}/export", get(export_traffic_entry))
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

/// Make the pool's configured `sensitive_data` values known to the traffic store's redaction
/// registry (covers captures made before any agent tool ran).
fn register_state_secrets(state: &WebState) {
    let extra: Vec<String> = state
        .browser_pool
        .base_config()
        .sensitive_data
        .values()
        .filter(|v| !v.is_empty())
        .cloned()
        .collect();
    if !extra.is_empty() {
        crate::traffic::register_redaction_secrets(extra);
    }
}

fn parse_query_u64(query: &HashMap<String, String>, key: &str) -> Result<Option<u64>, String> {
    match query.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("invalid `{key}` `{raw}` (expected a non-negative integer)")),
    }
}

fn parse_query_bool(query: &HashMap<String, String>, key: &str) -> Result<bool, String> {
    match query.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(false),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            _ => Err(format!(
                "invalid `{key}` `{raw}` (expected `true` or `false`)"
            )),
        },
    }
}

fn parse_traffic_filters(
    query: &HashMap<String, String>,
    limit: usize,
) -> Result<TrafficFilter, String> {
    let since = parse_query_u64(query, "since")?;
    let status = match query.get("status").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => Some(
            raw.parse::<u16>()
                .map_err(|_| format!("invalid `status` `{raw}` (expected an HTTP status code 0..=65535)"))?,
        ),
    };
    let unassigned = parse_query_bool(query, "unassigned")?;
    let clean_str = |key: &str| {
        query
            .get(key)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    Ok(TrafficFilter {
        since,
        limit,
        method: clean_str("method"),
        status,
        host: clean_str("host"),
        q: clean_str("q"),
        session_id: clean_str("session_id"),
        project_id: clean_str("project_id"),
        unassigned,
        owner: clean_str("owner"),
        source: clean_str("source"),
    })
}

/// Build the `GET /api/traffic` JSON body. `skipped` counts matching entries omitted by
/// `limit`; `has_more` mirrors `skipped > 0` and `total` is the full match count.
fn list_payload(entries: Vec<crate::traffic::TrafficSummary>, skipped: usize) -> serde_json::Value {
    let next = entries.first().map(|e| e.id).unwrap_or(0);
    let total = entries.len().saturating_add(skipped);
    json!({
        "entries": entries,
        "next": next,
        "total": total,
        "has_more": skipped > 0,
        "skipped": skipped,
    })
}

async fn list_traffic(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    register_state_secrets(&state);
    let limit = match query.get("limit").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => DEFAULT_TRAFFIC_LIMIT,
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) => n.min(MAX_TRAFFIC_LIMIT),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("invalid `limit` `{raw}` (expected a non-negative integer)"),
                );
            }
        },
    };
    let filter = match parse_traffic_filters(&query, limit) {
        Ok(f) => f,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let (entries, skipped) = state.traffic.query_page(&filter);
    Json(list_payload(entries, skipped)).into_response()
}

async fn export_har(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    register_state_secrets(&state);
    let filter = match parse_traffic_filters(&query, usize::MAX) {
        Ok(f) => f,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    // HAR entries are chronological (oldest first).
    let mut details = state.traffic.query_details(&filter);
    details.reverse();
    let har_entries: Vec<_> = details.iter().map(export::har_entry).collect();
    let doc = export::har_document(har_entries);
    let bytes = match serde_json::to_vec(&doc) {
        Ok(b) => b,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("cannot serialize HAR: {e}")),
    };
    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"traffic.har\""),
    );
    response
}

async fn export_traffic_entry(
    State(state): State<Arc<WebState>>,
    Path(raw_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    register_state_secrets(&state);
    let id = match raw_id.trim().parse::<u64>() {
        Ok(id) => id,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid traffic id `{raw_id}` (expected an unsigned integer)"),
            );
        }
    };
    let fmt = query.get("format").map(String::as_str).unwrap_or("");
    let Some(detail) = state.traffic.get(id) else {
        return json_error(StatusCode::NOT_FOUND, "traffic entry not found");
    };
    match export::export_content(&detail, fmt) {
        // `curl`/`python` content already carries `# WARNING:`/`# NOTE:` comments for incomplete
        // captures or an undecodable base64 body (see `traffic::export`), so no extra wrapper is
        // added here (it would duplicate the warnings).
        Some((format_name, content)) => Json(json!({
            "format": format_name,
            "content": content,
        }))
        .into_response(),
        None => json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid `format` `{fmt}` (expected `curl`, `python` or `har`)"),
        ),
    }
}

async fn replay_traffic(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    register_state_secrets(&state);
    let value: serde_json::Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")),
        }
    };
    let input = match replay::parse_replay_input(&value) {
        Ok(i) => i,
        Err(e) => {
            return json_error(
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST),
                e.message,
            );
        }
    };
    if let Some(project_id) = input.project_id.as_deref()
        && state.projects.get(project_id).is_none()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown project_id `{project_id}`"),
        );
    }
    // Caller scope comes from the request's explicit `project_id` or from the project that owns
    // `session_id` — NEVER from the original entry being replayed (auto-filling the original
    // project into `input.project_id` used to bypass the cross-project check).
    let session_project = input
        .session_id
        .as_deref()
        .and_then(|sid| state.projects.project_for_session(&state.session_dir, sid));
    if let (Some(explicit), Some(from_session)) =
        (input.project_id.as_deref(), session_project.as_deref())
        && explicit != from_session
    {
        return json_error(
            StatusCode::FORBIDDEN,
            format!(
                "cross-project replay denied: session_id belongs to project `{from_session}`, not `{explicit}`"
            ),
        );
    }
    let caller_project = input
        .project_id
        .clone()
        .or_else(|| session_project.clone());
    // The replay engine authorizes against `caller` (never `input.project_id`); when the caller
    // is unscoped the engine falls back to the original entry's project only for recording
    // attribution, not for authorization.
    let caller = replay::ReplayCaller {
        project_id: caller_project,
        session_id: input.session_id.clone(),
        owner: None,
    };
    match replay::execute_replay(&state.browser_pool, &input, &caller).await {
        Ok(success) => Json(success.to_json()).into_response(),
        Err(e) => json_error(
            StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            e.message,
        ),
    }
}

async fn get_traffic_detail(
    State(state): State<Arc<WebState>>,
    Path(raw_id): Path<String>,
) -> Response {
    register_state_secrets(&state);
    let id = match raw_id.trim().parse::<u64>() {
        Ok(id) => id,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid traffic id `{raw_id}` (expected an unsigned integer)"),
            );
        }
    };
    match state.traffic.get(id) {
        Some(detail) => Json(detail).into_response(),
        None => json_error(StatusCode::NOT_FOUND, "traffic entry not found"),
    }
}

async fn clear_traffic(State(state): State<Arc<WebState>>) -> Response {
    state.traffic.clear();
    Json(json!({ "ok": true })).into_response()
}

async fn traffic_stream(State(state): State<Arc<WebState>>) -> Response {
    let rx = state.traffic.subscribe();
    let store = Arc::clone(&state.traffic);
    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(256);
    tokio::spawn(forward_traffic_events(store, rx, out_tx));
    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Forward traffic broadcast events to the SSE client.
///
/// * exits promptly when the client disconnects (`out_tx.closed()`), even while idle;
/// * on `RecvError::Lagged`, discards the stale buffered suffix and emits a full reset using
///   only actions the frontend already handles: `clear` followed by an `update` for every
///   current entry (same convention as `vuln_stream` / `TrafficStore::emit_reset_events`).
async fn forward_traffic_events(
    store: Arc<crate::traffic::TrafficStore>,
    mut rx: broadcast::Receiver<TrafficStreamEvent>,
    out_tx: tokio::sync::mpsc::Sender<Result<Event, Infallible>>,
) {
    loop {
        let received = tokio::select! {
            biased;
            // Client disconnected: stop even when no new traffic events arrive.
            _ = out_tx.closed() => return,
            result = rx.recv() => result,
        };
        match received {
            Ok(ev) => {
                let Ok(text) = serde_json::to_string(&ev) else { continue };
                if out_tx.send(Ok(Event::default().data(text))).await.is_err() {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::warn!(skipped, "traffic stream lagged; sending full snapshot reset");
                // Drop events still buffered from before the gap: the snapshot below already
                // reflects them, and replaying old events after the reset could resurrect
                // entries evicted from the store ring buffer or regress their state.
                loop {
                    match rx.try_recv() {
                        Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                        Err(
                            broadcast::error::TryRecvError::Empty
                            | broadcast::error::TryRecvError::Closed,
                        ) => break,
                    }
                }
                let clear = TrafficStreamEvent {
                    event_type: "traffic".to_string(),
                    action: "clear".to_string(),
                    entry: None,
                };
                let Ok(text) = serde_json::to_string(&clear) else { continue };
                if out_tx.send(Ok(Event::default().data(text))).await.is_err() {
                    return;
                }
                let entries = store.query(&TrafficFilter {
                    limit: usize::MAX,
                    ..TrafficFilter::default()
                });
                for entry in entries {
                    let ev = TrafficStreamEvent {
                        event_type: "traffic".to_string(),
                        action: "update".to_string(),
                        entry: Some(entry),
                    };
                    let Ok(text) = serde_json::to_string(&ev) else { continue };
                    if out_tx.send(Ok(Event::default().data(text))).await.is_err() {
                        return;
                    }
                }
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::{TrafficConfig, TrafficFilter, TrafficStore};
    use serde_json::Value;

    #[test]
    fn list_payload_reports_total_has_more_and_skipped() {
        let store = TrafficStore::new(TrafficConfig::default());
        for i in 0..3u64 {
            store.handle_notification(&json!({
                "key": format!("k{i}"), "phase": "request",
                "request": {
                    "method": "GET", "url": format!("http://h.test/{i}"),
                    "headers": {}, "timestamp_ms": 10 + i
                }
            }));
        }
        let filter = TrafficFilter { limit: 2, ..TrafficFilter::default() };
        let (entries, skipped) = store.query_page(&filter);
        assert_eq!(entries.len(), 2);
        assert_eq!(skipped, 1);
        let v = list_payload(entries, skipped);
        assert_eq!(v["entries"].as_array().unwrap().len(), 2);
        assert_eq!(v["next"], 3);
        assert_eq!(v["total"], 3);
        assert_eq!(v["has_more"], true);
        assert_eq!(v["skipped"], 1);

        let all = list_payload(store.query(&TrafficFilter::default()), 0);
        assert_eq!(all["has_more"], false);
        assert_eq!(all["skipped"], 0);
        assert_eq!(all["total"], 3);

        let empty = list_payload(Vec::new(), 0);
        assert_eq!(empty["entries"], json!([]));
        assert_eq!(empty["next"], 0);
        assert_eq!(empty["has_more"], false);
        assert_eq!(empty["skipped"], 0);
    }

    #[test]
    fn parse_traffic_filters_includes_exact_source_and_preserves_other_filters() {
        let query = HashMap::from([
            ("source".to_string(), "  agent  ".to_string()),
            ("owner".to_string(), "main:bash-proxy".to_string()),
            ("q".to_string(), "api".to_string()),
            ("unassigned".to_string(), "true".to_string()),
        ]);
        let filter = parse_traffic_filters(&query, 42).unwrap();
        assert_eq!(filter.source.as_deref(), Some("agent"));
        assert_eq!(filter.owner.as_deref(), Some("main:bash-proxy"));
        assert_eq!(filter.q.as_deref(), Some("api"));
        assert!(filter.unassigned);
        assert_eq!(filter.limit, 42);

        let empty = parse_traffic_filters(&HashMap::from([("source".to_string(), "   ".to_string())]), 10).unwrap();
        assert_eq!(empty.source, None);

        // Source filters the store the same way for list and HAR export (shared parser).
        let store = TrafficStore::new(TrafficConfig::default());
        store.record_exchange(crate::traffic::NewTrafficExchange {
            url: "https://agent.test/a".into(),
            method: "GET".into(),
            status: Some(200),
            owner: Some("main:web-fetch".into()),
            ..Default::default()
        });
        store.handle_notification(&json!({
            "key": "b1", "phase": "request",
            "request": {"method": "GET", "url": "https://browser.test/b", "headers": {}, "timestamp_ms": 1}
        }));
        let agent_only = parse_traffic_filters(&HashMap::from([("source".to_string(), "agent".to_string())]), 100).unwrap();
        let rows = store.query(&agent_only);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].source, "agent");
        let details = store.query_details(&agent_only);
        assert_eq!(details.len(), 1);
        assert_eq!(details[0].summary.url, "https://agent.test/a");
    }

    #[test]
    fn export_content_warnings_are_emitted_once_for_incomplete_captures() {
        use crate::traffic::{BodyEncoding, TrafficBody, TrafficDetail, TrafficState, TrafficSummary};
        let mut detail = TrafficDetail {
            summary: TrafficSummary {
                id: 1,
                key: "k".into(),
                time: 1,
                method: "POST".into(),
                url: "https://x.test/a".into(),
                host: "x.test".into(),
                path: "/a".into(),
                status: Some(200),
                status_text: None,
                mime: None,
                size: 0,
                body_bytes: 0,
                wire_bytes: 0,
                duration_ms: None,
                ttfb_ms: None,
                resource_type: None,
                state: TrafficState::Complete,
                session_id: None,
                project_id: None,
                instance_key: None,
                source: "browser".into(),
                owner: None,
                tab_id: None,
            },
            request: Some(TrafficBody {
                headers: std::collections::BTreeMap::new(),
                body: Some("!!not-base64".into()),
                body_encoding: BodyEncoding::Base64,
                body_truncated: true,
                body_unavailable: false,
                body_partial: true,
            }),
            response: Some(TrafficBody {
                headers: std::collections::BTreeMap::new(),
                body: None,
                body_encoding: BodyEncoding::Text,
                body_truncated: false,
                body_unavailable: true,
                body_partial: false,
            }),
            error: None,
            frames: Vec::new(),
            replayed_from: None,
        };
        for fmt in ["curl", "python"] {
            let (_, content) = export::export_content(&detail, fmt).unwrap();
            assert_eq!(
                content.matches("# WARNING: 抓包请求体不完整或未捕获").count(),
                1,
                "{fmt}: {content}"
            );
            assert_eq!(
                content.matches("# WARNING: 抓包请求体已被截断").count(),
                1,
                "{fmt}: {content}"
            );
            assert_eq!(
                content.matches("# WARNING: 请求体 base64 解码失败").count(),
                1,
                "{fmt}: {content}"
            );
            assert_eq!(
                content.matches("# WARNING: 抓包响应体不完整或未捕获").count(),
                1,
                "{fmt}: {content}"
            );
            assert!(!content.contains("--data-binary '!!not-base64'"), "{fmt}: {content}");
            assert!(!content.contains("data=\"!!not-base64\""), "{fmt}: {content}");
        }
        let (_, har) = export::export_content(&detail, "har").unwrap();
        assert!(!har.contains("# WARNING:"), "HAR carries structured fields, not shell comments");

        // Complete capture -> no warnings.
        if let Some(req) = detail.request.as_mut() {
            req.body = Some("b2s=".into());
            req.body_truncated = false;
            req.body_partial = false;
        }
        detail.response = None;
        for fmt in ["curl", "python"] {
            let (_, content) = export::export_content(&detail, fmt).unwrap();
            assert!(!content.contains("# WARNING:"), "{fmt}: {content}");
            assert!(!content.contains("# NOTE:"), "{fmt}: {content}");
        }
    }

    #[tokio::test]
    async fn export_endpoint_warns_once_without_duplicate_prefix() {
        use crate::agents::testing::{ScriptedProvider, TempDir};
        use crate::config::Config;
        use crate::mcp::McpManager;
        use crate::tools::ToolRegistry;
        use crate::web::{WebState, router};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = TempDir::new("traffic-export-warn");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        state.traffic.handle_notification(&json!({
            "key": "warn-1", "phase": "request",
            "request": {
                "method": "POST", "url": "https://w.test/upload", "headers": {},
                "body": "aGVsbG8=", "body_encoding": "base64",
                "body_truncated": true, "body_partial": true, "body_unavailable": false,
                "timestamp_ms": 1
            }
        }));
        let id = state.traffic.query(&TrafficFilter::default())[0].id;
        let app = router(state.clone());
        for fmt in ["curl", "python"] {
            let req = Request::builder()
                .uri(format!("/api/traffic/{id}/export?format={fmt}"))
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            let content = v["content"].as_str().unwrap();
            assert_eq!(
                content.matches("# WARNING: 抓包请求体不完整或未捕获").count(),
                1,
                "{fmt}: {content}"
            );
            assert_eq!(
                content.matches("# WARNING: 抓包请求体已被截断").count(),
                1,
                "{fmt}: {content}"
            );
        }
    }

    #[tokio::test]
    async fn traffic_stream_lagged_resyncs_with_clear_and_snapshot_and_keeps_streaming() {
        use crate::agents::testing::{ScriptedProvider, TempDir};
        use crate::config::Config;
        use crate::mcp::McpManager;
        use crate::tools::ToolRegistry;
        use crate::web::{WebState, router};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = TempDir::new("traffic-stream-lag");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            traffic_max_entries: 8,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let app = router(state.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/traffic/stream")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();

        async fn next_data_frame(body: &mut axum::body::Body) -> Value {
            let mut raw = String::new();
            loop {
                let frame = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
                    .await
                    .expect("timed out waiting for SSE frame")
                    .expect("stream ended unexpectedly")
                    .expect("body error");
                let data = frame.into_data().map(|d| d.to_vec()).unwrap_or_default();
                raw.push_str(&String::from_utf8_lossy(&data));
                if let Some(pos) = raw.find("\n\n") {
                    let chunk = raw[..pos].to_string();
                    let data_lines: Vec<&str> = chunk
                        .lines()
                        .filter_map(|l| l.strip_prefix("data:").map(str::trim_start))
                        .collect();
                    if !data_lines.is_empty() {
                        return serde_json::from_str(&data_lines.join("\n")).unwrap();
                    }
                    raw.clear();
                }
            }
        }

        // Flood more events than the broadcast channel capacity (at least 256) in one
        // synchronous burst: the spawned forwarder cannot poll before the ring overflows, so its
        // next recv returns `Lagged`.
        for i in 0..320u64 {
            state.traffic.handle_notification(&json!({
                "key": format!("lag-{i}"), "phase": "request",
                "request": {
                    "method": "GET",
                    "url": format!("http://lag.test/{i}"),
                    "headers": {},
                    "timestamp_ms": 1_000 + i
                }
            }));
        }

        // Existing stream actions only: `clear` resets the list, then one `update` per entry in
        // the current snapshot (newest 8 retained by `max_entries = 8`).
        let clear = next_data_frame(&mut body).await;
        assert_eq!(clear["type"], "traffic");
        assert_eq!(clear["action"], "clear", "{clear}");
        assert!(clear.get("entry").is_none() || clear["entry"].is_null(), "{clear}");
        let mut ids = Vec::new();
        for _ in 0..8 {
            let update = next_data_frame(&mut body).await;
            assert_eq!(update["type"], "traffic");
            assert_eq!(update["action"], "update", "{update}");
            ids.push(update["entry"]["id"].as_u64().unwrap());
        }
        ids.sort_unstable();
        assert_eq!(
            ids,
            vec![313, 314, 315, 316, 317, 318, 319, 320],
            "reset snapshot must contain exactly the entries still in the store"
        );

        // Stale buffered events were discarded: the next frame is the fresh live event (not an
        // old `new`/`update` from before the snapshot).
        state.traffic.handle_notification(&json!({
            "key": "after-lag", "phase": "request",
            "request": {
                "method": "GET", "url": "http://lag.test/after",
                "headers": {}, "timestamp_ms": 9_999
            }
        }));
        let live = next_data_frame(&mut body).await;
        assert_eq!(live["type"], "traffic");
        assert_eq!(live["action"], "new", "{live}");
        assert_eq!(live["entry"]["url"], "http://lag.test/after", "{live}");
    }

    #[tokio::test]
    async fn traffic_stream_forwarder_exits_when_client_disconnects() {
        let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let rx = store.subscribe();
        let (out_tx, out_rx) = tokio::sync::mpsc::channel(4);
        let handle = tokio::spawn(forward_traffic_events(store, rx, out_tx));
        tokio::task::yield_now().await;
        // Drop the SSE receiver with no traffic events pending; the forwarder must still notice
        // `out_tx.closed()` and exit instead of leaking on `rx.recv()`.
        drop(out_rx);
        let joined = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        assert!(joined.is_ok(), "forwarder must exit after the SSE receiver is dropped");
        joined.unwrap().unwrap();
    }

    #[tokio::test]
    async fn replay_http_uses_caller_project_scope_not_original_entry() {
        use crate::agents::testing::{ScriptedProvider, TempDir};
        use crate::config::Config;
        use crate::mcp::McpManager;
        use crate::tools::ToolRegistry;
        use crate::web::{WebState, router};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = TempDir::new("traffic-replay-http-scope");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        state.traffic.handle_notification_for_project(
            &json!({
                "key": "ka", "phase": "request",
                "request": {
                    "method": "GET", "url": "http://a.test/private",
                    "headers": {}, "timestamp_ms": 1
                }
            }),
            None,
            None,
            Some("proj-a-other"),
        );
        let id = state.traffic.query(&TrafficFilter::default())[0].id;
        let default_id = state.projects.default_project_id().unwrap();
        assert_ne!(default_id, "proj-a-other");
        let app = router(state.clone());

        let post = |body: serde_json::Value| {
            Request::builder()
                .method("POST")
                .uri("/api/traffic/replay")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap()
        };
        // Explicit caller project different from the entry's project -> 403 before any request.
        let res = app.clone().oneshot(post(json!({"id": id, "project_id": default_id}))).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("cross-project"), "{body}");

        // Session-derived caller project (no explicit project_id) is also enforced: omitting
        // project_id no longer inherits the original entry's project to bypass the check.
        let res = app.clone().oneshot(post(json!({"id": id, "session_id": "sess-unknown"}))).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("cross-project"), "{body}");

        // Unknown explicit project still -> 400.
        let res = app.clone().oneshot(post(json!({"id": id, "project_id": "missing"}))).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
}
