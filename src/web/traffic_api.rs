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
//!   `error` + `frames` + `frames_truncated` + `replayed_from`); `frames_truncated` is true when
//!   the connection exceeded the 500-frame retention cap and oldest frames were dropped.
//!   Non-numeric id -> 400, unknown id -> 404. Optional
//!   `?project_id=` / `?session_id=` scope: when given, the entry must belong to it, otherwise
//!   404 `traffic entry not found` (same "not found" answer as `/api/sitemap/detail`).
//! * `GET /api/traffic/{id}/export?format=curl|python|har` — `200 {"format":...,"content":"..."}`
//!   for all three formats (unknown format -> 400); same optional scope rule as the detail route.
//! * `POST /api/traffic/replay` — Repeater (`reqwest` or in-page `browser` fetch); writes a new
//!   `source:"repeater"` entry and emits SSE `new` on success.
//! * `DELETE /api/traffic` — requires an explicit scope: `project_id`, `session_id`, or
//!   `all=true`; otherwise `400 {"error":"..."}`. Scope deletes remove matching entries only
//!   (`{"ok":true,"deleted":N}`) and emit SSE reset events; `all=true` clears the store + JSONL
//!   and emits SSE `clear`.
//! * `GET /api/traffic/stream` — SSE `KeepAlive::default()`, unnamed `data:` frames. Supports the
//!   same query filters as `GET /api/traffic` (`project_id`, `session_id`, `owner`, `unassigned`,
//!   `source`, `q`, `method`, `status`, `host`; invalid values -> 400) and filters both live
//!   events and resync snapshots server-side. On a broadcast lag (`RecvError::Lagged`) or a
//!   `clear` event the stream re-syncs with `clear` + chunked `update` frames for the matching
//!   snapshot (`out_tx.is_closed()` checked between chunks); the forwarder exits when the client
//!   disconnects.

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
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio_stream::wrappers::ReceiverStream;

const DEFAULT_TRAFFIC_LIMIT: usize = 500;
const MAX_TRAFFIC_LIMIT: usize = 2_000;
/// Stable caller owner for replays triggered from the Web console/HTTP API (there is no agent
/// identity on this route): recorded on the repeater entry and used for isolated browser tabs.
const WEB_REPLAY_OWNER: &str = "web";
/// Entries per snapshot chunk before yielding to the runtime / checking client liveness.
const SNAPSHOT_CHUNK_SIZE: usize = 200;
/// Upper bound on the per-stream outbound mpsc buffer (sized from `max_entries` + headroom).
const MAX_STREAM_OUT_CAP: usize = 16_384;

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

/// Validate the optional `project_id` / `session_id` list scope: unknown project or malformed
/// session -> 400; a session that does not belong to the named project -> 403.
fn validate_traffic_scope_filter(
    state: &WebState,
    query: &HashMap<String, String>,
) -> Result<(), Response> {
    let project_id = query
        .get("project_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let session_id = query
        .get("session_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    super::api::validate_scope_filter(state, project_id.as_deref(), session_id.as_deref())
        .map(|_| ())
}

fn parse_traffic_filters(
    query: &HashMap<String, String>,
    limit: usize,
) -> Result<TrafficFilter, String> {    let since = parse_query_u64(query, "since")?;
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

const TRAFFIC_NOT_FOUND: &str = "traffic entry not found";

/// Load traffic entry `id` and, when the request names an ownership scope
/// (`?project_id=` / `?session_id=` / `?unassigned=`), make sure the entry belongs to it.
/// `None` covers both "no such entry" and "entry belongs to another scope": both answer 404 so a
/// caller cannot tell whether an id outside its scope exists (same as `/api/sitemap/detail`).
/// Only the ownership fields of [`TrafficFilter`] are honoured here; `q`, `method`, `status`,
/// `host`, `owner`, `source` and `since` are list filters and are ignored.
fn get_traffic_in_scope(
    store: &crate::traffic::TrafficStore,
    id: u64,
    query: &HashMap<String, String>,
) -> Result<Option<crate::traffic::TrafficDetail>, String> {
    // Reuse the list parser for validation, then keep only the ownership fields so list-only
    // filters (`status`, `method`, `q`, ...) passed to a detail URL cannot change the answer.
    let scope = TrafficFilter {
        session_id: clean_query_str(query, "session_id"),
        project_id: clean_query_str(query, "project_id"),
        unassigned: parse_query_bool(query, "unassigned")?,
        ..TrafficFilter::default()
    };
    let Some(detail) = store.get(id) else {
        return Ok(None);
    };
    let scoped = scope.project_id.is_some() || scope.session_id.is_some() || scope.unassigned;
    if scoped && !scope.matches_summary(&detail.summary) {
        return Ok(None);
    }
    Ok(Some(detail))
}

fn clean_query_str(query: &HashMap<String, String>, key: &str) -> Option<String> {
    query
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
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
    if let Err(response) = validate_traffic_scope_filter(&state, &query) {
        return response;
    }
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
    if let Err(response) = validate_traffic_scope_filter(&state, &query) {
        return response;
    }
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
    let detail = match get_traffic_in_scope(&state.traffic, id, &query) {
        Ok(Some(detail)) => detail,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, TRAFFIC_NOT_FOUND),
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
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
    // An explicit `session_id` must name an existing session; previously unknown ids silently
    // fell back to the default project / unscoped caller.
    if let Some(session_id) = input.session_id.as_deref() {
        if crate::session::validate_session_id(session_id).is_err() {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid session_id `{session_id}`"),
            );
        }
        if !super::api::session_exists(&state, session_id) {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("unknown session_id `{session_id}`"),
            );
        }
    }
    // Caller scope comes from the request's explicit `project_id`, else the project that owns
    // the valid `session_id`, else (when the request carries no project ownership, including a
    // valid session without one) the project that owns the traffic entry being replayed so its
    // project Scope still applies.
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
    // Use the entry's own project when the caller has no project ownership: no explicit
    // `project_id`, and either no `session_id` or a valid session that has no project
    // attribution (e.g. its project was deleted / a CLI session without a project). A session
    // id alone must not skip the replayed entry's project scope and cross-project checks.
    let entry_project = if input.project_id.is_none() && session_project.is_none() {
        input
            .id
            .and_then(|id| state.traffic.get(id))
            .and_then(|detail| detail.summary.project_id)
            .map(|project_id| project_id.trim().to_string())
            .filter(|project_id| !project_id.is_empty())
    } else {
        None
    };
    let caller_project = input
        .project_id
        .clone()
        .or_else(|| session_project.clone())
        .or(entry_project);
    // Project/session authorization scope (same resolution as agent runs: a session-level scope
    // can only narrow the owning project's scope). The Web repeater must enforce it on the
    // resolved URL and every redirect hop, like `traffic_replay` does.
    let project_scope = caller_project
        .as_deref()
        .and_then(|pid| state.projects.get(pid))
        .and_then(|project| project.scope);
    let session_scope = input
        .session_id
        .as_deref()
        .and_then(|sid| crate::session_meta::load(&state.session_dir, sid))
        .and_then(|meta| meta.scope);
    let scope = super::runner::effective_session_scope(session_scope.as_ref(), project_scope.as_ref());
    // The replay engine authorizes against `caller` (never `input.project_id`). When the
    // request had no ownership fields, `caller.project_id` is the replayed entry's project (so
    // its Scope is enforced and the cross-project check still runs); it is never used to widen
    // an explicit caller's scope.
    let caller = replay::ReplayCaller {
        project_id: caller_project,
        session_id: input.session_id.clone(),
        // The HTTP route has no agent caller id; use one stable owner so Web-driven replays are
        // attributable/filterable, do not inherit another entry's owner, and get isolated
        // browser tabs (`web:replay`). Authorization still depends only on caller project/session.
        owner: Some(WEB_REPLAY_OWNER.to_string()),
    };
    match replay::execute_replay_with_scope(&state.browser_pool, &input, &caller, scope.as_ref()).await {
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
    match get_traffic_in_scope(&state.traffic, id, &query) {
        Ok(Some(detail)) => Json(detail).into_response(),
        Ok(None) => json_error(StatusCode::NOT_FOUND, TRAFFIC_NOT_FOUND),
        Err(e) => json_error(StatusCode::BAD_REQUEST, e),
    }
}

async fn clear_traffic(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let all = match parse_query_bool(&query, "all") {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let clean_str = |key: &str| {
        query
            .get(key)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let project_id = clean_str("project_id");
    let session_id = clean_str("session_id");
    // `all` must stand alone: combining it with a scope silently ignored the scope and wiped
    // every project's traffic.
    if all && (project_id.is_some() || session_id.is_some()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`all=true` cannot be combined with `project_id` or `session_id`; pass `all=true` alone for a full clear or use a scoped filter without `all`",
        );
    }
    if !all && project_id.is_none() && session_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "refusing to delete all traffic records: specify `project_id` or `session_id`, or pass `all=true` to confirm",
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
    if let Some(sid) = session_id.as_deref()
        && crate::session::validate_session_id(sid).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid `session_id` `{sid}`"),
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
    let deleted = if all {
        let deleted = state.traffic.len();
        state.traffic.clear();
        deleted
    } else {
        state
            .traffic
            .remove_matching(project_id.as_deref(), session_id.as_deref())
    };
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

async fn traffic_stream(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let filter = match parse_traffic_filters(&query, usize::MAX) {
        Ok(f) => f,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    if let Err(response) = validate_traffic_scope_filter(&state, &query) {
        return response;
    }
    let rx = state.traffic.subscribe();
    let store = Arc::clone(&state.traffic);
    // Size the outbound buffer so a full resync snapshot (bounded by `max_entries`) can be
    // queued without stalling the forwarder on a slow client.
    let out_cap = store
        .config()
        .max_entries
        .saturating_add(256)
        .clamp(256, MAX_STREAM_OUT_CAP);
    let (out_tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(out_cap);
    tokio::spawn(forward_traffic_events(store, rx, out_tx, filter));
    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Send one traffic event as an SSE frame. Returns `false` once the client disconnected.
async fn send_event_frame(
    out_tx: &mpsc::Sender<Result<Event, Infallible>>,
    ev: TrafficStreamEvent,
) -> bool {
    if out_tx.is_closed() {
        return false;
    }
    let Ok(text) = serde_json::to_string(&ev) else {
        return true;
    };
    let frame = Ok(Event::default().data(text));
    match out_tx.try_send(frame) {
        Ok(()) => true,
        Err(TrySendError::Closed(_)) => false,
        Err(TrySendError::Full(frame)) => {
            tokio::select! {
                biased;
                _ = out_tx.closed() => false,
                permit = out_tx.reserve() => match permit {
                    Ok(permit) => {
                        permit.send(frame);
                        true
                    }
                    Err(_) => false,
                },
            }
        }
    }
}

/// Emit `clear` followed by chunked `update` frames for the current snapshot matching `filter`.
/// Yields between chunks and checks `out_tx.is_closed()` so a stale/slow client cannot keep the
/// forwarder blocked mid-snapshot. Returns `false` when the client disconnected.
async fn resync_traffic_snapshot(
    store: &crate::traffic::TrafficStore,
    out_tx: &mpsc::Sender<Result<Event, Infallible>>,
    filter: &TrafficFilter,
) -> bool {
    let clear = TrafficStreamEvent {
        event_type: "traffic".to_string(),
        action: "clear".to_string(),
        entry: None,
    };
    if !send_event_frame(out_tx, clear).await {
        return false;
    }
    let mut snapshot_filter = filter.clone();
    snapshot_filter.limit = usize::MAX;
    let entries = store.query(&snapshot_filter);
    for (index, entry) in entries.into_iter().enumerate() {
        if out_tx.is_closed() {
            return false;
        }
        let ev = TrafficStreamEvent {
            event_type: "traffic".to_string(),
            action: "update".to_string(),
            entry: Some(entry),
        };
        if !send_event_frame(out_tx, ev).await {
            return false;
        }
        if (index + 1) % SNAPSHOT_CHUNK_SIZE == 0 {
            tokio::task::yield_now().await;
            if out_tx.is_closed() {
                return false;
            }
        }
    }
    true
}

/// Forward traffic broadcast events to the SSE client, applying `filter` server-side.
///
/// * exits promptly when the client disconnects (`out_tx.is_closed()`), even while idle;
/// * only forwards entries matching `filter` (same semantics as `GET /api/traffic`);
/// * on `RecvError::Lagged` or a `clear` event, discards the stale buffered suffix and emits
///   `clear` followed by chunked `update` frames for the filtered snapshot (same action set the
///   frontend already handles).
async fn forward_traffic_events(
    store: Arc<crate::traffic::TrafficStore>,
    mut rx: broadcast::Receiver<TrafficStreamEvent>,
    out_tx: mpsc::Sender<Result<Event, Infallible>>,
    filter: TrafficFilter,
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
                if ev.action == "clear" {
                    // A clear may be scoped (project/session removal) or global: resync with
                    // the filtered snapshot so matching entries are restored.
                    if !resync_traffic_snapshot(&store, &out_tx, &filter).await {
                        return;
                    }
                    continue;
                }
                let Some(entry) = ev.entry.as_ref() else { continue };
                if !filter.matches_summary(entry) {
                    continue;
                }
                if !send_event_frame(&out_tx, ev).await {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::warn!(skipped, "traffic stream lagged; sending filtered snapshot reset");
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
                if !resync_traffic_snapshot(&store, &out_tx, &filter).await {
                    return;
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
            frames_truncated: false,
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
            sitemap_persist: false,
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
            sitemap_persist: false,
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
        let handle = tokio::spawn(forward_traffic_events(
            store,
            rx,
            out_tx,
            TrafficFilter::default(),
        ));
        tokio::task::yield_now().await;
        // Drop the SSE receiver with no traffic events pending; the forwarder must still notice
        // `out_tx.closed()` and exit instead of leaking on `rx.recv()`.
        drop(out_rx);
        let joined = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        assert!(joined.is_ok(), "forwarder must exit after the SSE receiver is dropped");
        joined.unwrap().unwrap();
    }

    #[tokio::test]
    async fn traffic_stream_filters_by_project_and_owner_server_side() {
        use crate::agents::testing::{ScriptedProvider, TempDir};
        use crate::config::Config;
        use crate::mcp::McpManager;
        use crate::tools::ToolRegistry;
        use crate::web::{WebState, router};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = TempDir::new("traffic-stream-filter");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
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
        let cwd = dir.path().to_string_lossy().into_owned();
        let proj_a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Stream A".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap()
            .id;
        let proj_b = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Stream B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        let app = router(state.clone());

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

        // Invalid stream filter values are rejected with 400.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/traffic/stream?unassigned=maybe")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Filtered stream: only matching project + owner entries are forwarded.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&format!(
                        "/api/traffic/stream?project_id={proj_a}&owner=worker-1"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();

        let push = |key: &str, url: &str, project: Option<&str>, session: &str, owner: &str| {
            state.traffic.handle_notification_for_project(
                &json!({
                    "key": key, "phase": "request", "owner": owner,
                    "request": {
                        "method": "GET", "url": url, "headers": {},
                        "timestamp_ms": 1
                    }
                }),
                Some(session),
                Some("inst"),
                project,
            );
        };
        // Wrong project, wrong owner and unassigned entries must never leak into this stream.
        push("other-project", "http://b.test/secret", Some(&proj_b), "s2", "worker-1");
        push("other-owner", "http://a.test/other-owner", Some(&proj_a), "s1", "main");
        push("unassigned", "http://loose.test/manual", None, "s1", "worker-1");
        push("match", "http://a.test/match", Some(&proj_a), "s1", "worker-1");
        let frame = next_data_frame(&mut body).await;
        assert_eq!(frame["action"], "new", "{frame}");
        assert_eq!(frame["entry"]["url"], "http://a.test/match", "{frame}");

        // A filtered resync snapshot also contains only matching entries. Flood past the
        // broadcast ring capacity (max_entries = 8 -> ring 256) to force `Lagged`.
        for i in 0..320u64 {
            let project = if i % 2 == 0 { Some(proj_a.as_str()) } else { Some(proj_b.as_str()) };
            let owner = if i % 3 == 0 { "worker-1" } else { "main" };
            push(
                &format!("flood-{i}"),
                &format!("http://a.test/flood/{i}"),
                project,
                "s1",
                owner,
            );
        }
        let expected_ids: Vec<u64> = state
            .traffic
            .query(
                &parse_traffic_filters(
                    &HashMap::from([
                        ("project_id".to_string(), proj_a.clone()),
                        ("owner".to_string(), "worker-1".to_string()),
                    ]),
                    usize::MAX,
                )
                .unwrap(),
            )
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(expected_ids.len(), 2, "fixture must keep matching entries");
        let clear = next_data_frame(&mut body).await;
        assert_eq!(clear["action"], "clear", "{clear}");
        let mut snapshot_ids = Vec::new();
        for _ in 0..expected_ids.len() {
            let snapshot = next_data_frame(&mut body).await;
            assert_eq!(snapshot["action"], "update", "{snapshot}");
            assert_eq!(snapshot["entry"]["project_id"], proj_a, "{snapshot}");
            assert_eq!(snapshot["entry"]["owner"], "worker-1", "{snapshot}");
            snapshot_ids.push(snapshot["entry"]["id"].as_u64().unwrap());
        }
        snapshot_ids.sort_unstable();
        let mut expected_sorted = expected_ids;
        expected_sorted.sort_unstable();
        assert_eq!(snapshot_ids, expected_sorted);

        // Live events after the resync remain filtered server-side.
        push("post-resync-match", "http://a.test/after", Some(&proj_a), "s1", "worker-1");
        push("post-resync-other", "http://b.test/after", Some(&proj_b), "s1", "worker-1");
        let live = next_data_frame(&mut body).await;
        assert_eq!(live["entry"]["url"], "http://a.test/after", "{live}");
    }

    #[tokio::test]
    async fn traffic_stream_resync_handles_many_entries_with_small_channel() {
        use axum::response::IntoResponse;
        use http_body_util::BodyExt;

        let store = Arc::new(TrafficStore::new(TrafficConfig {
            max_entries: 150,
            ..TrafficConfig::default()
        }));
        for i in 0..150u64 {
            store.handle_notification(&json!({
                "key": format!("c-{i}"), "phase": "request",
                "request": {
                    "method": "GET", "url": format!("http://chunk.test/{i}"),
                    "headers": {}, "timestamp_ms": 1 + i
                }
            }));
        }
        let rx = store.subscribe();
        // Tiny outbound channel: snapshot delivery must use backpressure instead of hanging.
        let (out_tx, out_rx) = tokio::sync::mpsc::channel(2);
        let handle = tokio::spawn(forward_traffic_events(
            Arc::clone(&store),
            rx,
            out_tx,
            TrafficFilter::default(),
        ));
        // Flood past the broadcast ring (150 + 64 = 214) to force a `Lagged` resync snapshot.
        for i in 0..400u64 {
            store.handle_notification(&json!({
                "key": format!("flood-{i}"), "phase": "request",
                "request": {
                    "method": "GET", "url": format!("http://chunk.test/flood/{i}"),
                    "headers": {}, "timestamp_ms": 2 + i
                }
            }));
        }
        let response = Sse::new(ReceiverStream::new(out_rx)).into_response();
        let mut body = response.into_body();
        async fn next_json(body: &mut axum::body::Body) -> Value {
            let mut raw = String::new();
            loop {
                let frame = tokio::time::timeout(std::time::Duration::from_secs(10), body.frame())
                    .await
                    .expect("timed out reading resync frame")
                    .expect("stream ended early")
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
        let clear = next_json(&mut body).await;
        assert_eq!(clear["action"], "clear", "{clear}");
        let mut updates = 0usize;
        while updates < 150 {
            let frame = next_json(&mut body).await;
            assert_eq!(frame["action"], "update", "{frame}");
            updates += 1;
        }
        // Forwarder stays alive and delivers live events after the snapshot.
        store.handle_notification(&json!({
            "key": "after-chunk", "phase": "request",
            "request": {
                "method": "GET", "url": "http://chunk.test/after",
                "headers": {}, "timestamp_ms": 999
            }
        }));
        let live = next_json(&mut body).await;
        assert_eq!(live["action"], "new", "{live}");
        assert_eq!(live["entry"]["url"], "http://chunk.test/after", "{live}");
        drop(body);
        let joined = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        assert!(joined.is_ok(), "forwarder must exit after client disconnect");
    }

    #[tokio::test]
    async fn clear_traffic_requires_explicit_scope_and_deletes_only_matching() {
        use crate::agents::testing::{ScriptedProvider, TempDir};
        use crate::config::Config;
        use crate::mcp::McpManager;
        use crate::tools::ToolRegistry;
        use crate::web::{WebState, router};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = TempDir::new("traffic-delete-scope");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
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
        let default_project = state.projects.default_project_id().unwrap();
        for (key, project, session) in [
            ("a1", Some(default_project.as_str()), "sess-111111"),
            ("a2", Some(default_project.as_str()), "sess-222222"),
            ("b1", None, "sess-111111"),
        ] {
            state.traffic.handle_notification_for_project(
                &json!({
                    "key": key, "phase": "request",
                    "request": {
                        "method": "GET", "url": format!("http://d.test/{key}"),
                        "headers": {}, "timestamp_ms": 1
                    }
                }),
                Some(session),
                Some("inst"),
                project,
            );
        }
        assert_eq!(state.traffic.len(), 3);
        let app = router(state.clone());
        let delete = |uri: &str| {
            Request::builder()
                .method("DELETE")
                .uri(uri)
                .body(Body::empty())
                .unwrap()
        };
        let body_of = |res: axum::response::Response| async move {
            res.into_body().collect().await.unwrap().to_bytes()
        };

        // No scope: 400, nothing deleted.
        let res = app.clone().oneshot(delete("/api/traffic")).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body: Value = serde_json::from_slice(&body_of(res).await).unwrap();
        assert!(body["error"].as_str().unwrap().contains("all=true"), "{body}");
        assert_eq!(state.traffic.len(), 3);

        // Unknown project / invalid session: 400.
        for uri in [
            "/api/traffic?project_id=0x0x0x0x0x0x0x0x",
            "/api/traffic?session_id=../evil",
        ] {
            let res = app.clone().oneshot(delete(uri)).await.unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{uri}");
        }

        // Session-scoped delete removes only that session's entries.
        let res = app
            .clone()
            .oneshot(delete("/api/traffic?session_id=sess-111111"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&body_of(res).await).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["deleted"], 2);
        assert_eq!(state.traffic.len(), 1);
        let remaining = state.traffic.query(&TrafficFilter::default());
        assert_eq!(remaining[0].key, "a2");

        // Project-scoped delete removes the remaining project entry.
        let res = app
            .clone()
            .oneshot(delete(&format!("/api/traffic?project_id={default_project}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&body_of(res).await).unwrap();
        assert_eq!(body["deleted"], 1);
        assert!(state.traffic.is_empty());

        // all=true clears everything.
        state.traffic.handle_notification(&json!({
            "key": "again", "phase": "request",
            "request": {"method": "GET", "url": "http://d.test/again", "headers": {}, "timestamp_ms": 2}
        }));
        let res = app.clone().oneshot(delete("/api/traffic?all=true")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&body_of(res).await).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["deleted"], 1);
        assert!(state.traffic.is_empty());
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
            sitemap_persist: false,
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

        // Session-derived caller project (no explicit project_id) is also enforced: a valid
        // session belonging to another project is rejected before any outbound request.
        crate::session_meta::save(
            &state.session_dir,
            &{
                let mut meta = crate::session_meta::SessionMeta::fresh(
                    "sess-default",
                    "Default session",
                    state.cwd.to_string_lossy().into_owned(),
                );
                meta.project_id = Some(default_id.clone());
                meta
            },
        )
        .unwrap();
        let res = app.clone().oneshot(post(json!({"id": id, "session_id": "sess-default"}))).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("cross-project"), "{body}");

        // A session_id that does not exist is a 400 instead of silently degrading to the
        // default project / unscoped caller.
        let res = app.clone().oneshot(post(json!({"id": id, "session_id": "sess-unknown"}))).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("session_id"), "{body}");

        // Unknown explicit project still -> 400.
        let res = app.clone().oneshot(post(json!({"id": id, "project_id": "missing"}))).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_replay_records_stable_web_owner_and_caller_owner_beats_input() {
        use crate::agents::testing::{ScriptedProvider, TempDir};
        use crate::browser::fake::FakeSidecar;
        use crate::browser::pool::BrowserPool;
        use crate::config::Config;
        use crate::mcp::McpManager;
        use crate::tools::ToolRegistry;
        use crate::web::{WebState, router};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = TempDir::new("traffic-http-replay-owner");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
            ..Config::default()
        };
        let base_state = WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        );
        let traffic = Arc::clone(&base_state.traffic);
        let fake = FakeSidecar::new("traffic-http-replay-owner");
        let pool = Arc::new(BrowserPool::new(
            fake.config(),
            Arc::clone(&traffic),
            dir.path().join("browser-profiles"),
            dir.path().join("browser-shots"),
        ));
        let state = Arc::new(base_state.with_browser_pool(pool));
        let app = router(Arc::clone(&state));

        // Browser transport avoids any real network while still exercising the full HTTP
        // replay handler, engine resolution, and traffic recording path.
        let body = json!({
            "url": "http://fetch-target.test/owned",
            "method": "GET",
            "via": "browser",
            "owner": "spoofed-input-owner",
            "timeout_ms": 5000
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/traffic/replay")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let payload: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status, StatusCode::OK, "{payload}");

        let entries = state.traffic.query(&TrafficFilter::default());
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].source, "repeater");
        assert_eq!(
            entries[0].owner.as_deref(),
            Some("web"),
            "HTTP replay entries use the stable web caller owner"
        );
        assert_ne!(entries[0].owner.as_deref(), Some("spoofed-input-owner"));

        for inst in state.browser_pool.all_instances() {
            inst.manager.shutdown().await;
        }
    }

    #[tokio::test]
    async fn replay_http_enforces_project_scope_before_any_request() {
        use crate::agents::testing::{ScriptedProvider, TempDir};
        use crate::config::Config;
        use crate::mcp::McpManager;
        use crate::scope::ScopePolicy;
        use crate::tools::ToolRegistry;
        use crate::web::{WebState, router};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = TempDir::new("traffic-replay-http-scope-gate");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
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
        let cwd_str = dir.path().join("cwd").to_string_lossy().into_owned();
        std::fs::create_dir_all(&cwd_str).unwrap();
        let project = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Scoped Replay".into(),
                description: None,
                color: None,
                cwd: Some(cwd_str),
                scope: Some(ScopePolicy {
                    domains: vec!["allowed.test".into()],
                    ..Default::default()
                }),
            })
            .unwrap();
        let app = router(state.clone());
        let post = |body: serde_json::Value| {
            Request::builder()
                .method("POST")
                .uri("/api/traffic/replay")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap()
        };

        // Out-of-scope target is rejected with 403 `out of scope` before any network activity.
        let res = app
            .clone()
            .oneshot(post(json!({
                "url": "http://out-of-scope.test/secret",
                "method": "GET",
                "project_id": project.id,
                "timeout_ms": 2000
            })))
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("out of scope"), "{body}");
        assert!(state.traffic.is_empty(), "rejected replay must not record traffic");

        // No ownership fields at all: the caller scope is resolved from the replayed entry's
        // own project, so that project's Scope still rejects an out-of-scope URL before any
        // network activity (previously the whole check was skipped).
        state.traffic.handle_notification_for_project(
            &json!({
                "key": "scoped-entry",
                "phase": "request",
                "request": {
                    "method": "GET",
                    "url": "http://out-of-scope.test/from-entry",
                    "headers": {},
                    "timestamp_ms": 1
                }
            }),
            Some("sess-entry-owner"),
            None,
            Some(&project.id),
        );
        let entry_id = state.traffic.query(&TrafficFilter::default())[0].id;
        assert_eq!(
            state.traffic.get(entry_id).unwrap().summary.project_id.as_deref(),
            Some(project.id.as_str())
        );
        let res = app
            .clone()
            .oneshot(post(json!({"id": entry_id, "timeout_ms": 2000})))
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("out of scope"), "{body}");
        assert_eq!(state.traffic.len(), 1, "rejected replay must not record a new entry");

        // A valid `session_id` whose session has no project attribution (e.g. a CLI-created
        // session or one whose project was deleted) must not skip the replayed entry's own
        // project scope: replaying another project's out-of-scope entry is still rejected.
        let mut orphan_meta = crate::session_meta::SessionMeta::fresh(
            "sess-cli-orphan",
            "CLI session without project",
            state.cwd.to_string_lossy().into_owned(),
        );
        orphan_meta.project_id = Some("deleted-project".into());
        crate::session_meta::save(&state.session_dir, &orphan_meta).unwrap();
        assert_eq!(
            state.projects.project_for_session(&state.session_dir, "sess-cli-orphan"),
            None,
            "session has no project attribution"
        );
        let res = app
            .clone()
            .oneshot(post(json!({
                "id": entry_id,
                "session_id": "sess-cli-orphan",
                "timeout_ms": 2000
            })))
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("out of scope"), "{body}");
        assert_eq!(state.traffic.len(), 1, "rejected replay must not record a new entry");
    }

    #[tokio::test]
    async fn clear_traffic_scope_matrix_rejects_conflicts_and_isolates_projects() {
        use crate::agents::testing::{ScriptedProvider, TempDir};
        use crate::config::Config;
        use crate::mcp::McpManager;
        use crate::projects::ProjectInput;
        use crate::tools::ToolRegistry;
        use crate::web::{WebState, router};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = TempDir::new("traffic-clear-scope-matrix");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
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
        let cwd = dir.path().to_string_lossy().into_owned();
        let proj_a = state
            .projects
            .create(&ProjectInput {
                name: "Traffic Clear A".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap();
        let proj_b = state
            .projects
            .create(&ProjectInput {
                name: "Traffic Clear B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap();
        for (sid, pid) in [("sess-a", proj_a.id.as_str()), ("sess-b", proj_b.id.as_str())] {
            let mut meta = crate::session_meta::SessionMeta::fresh(
                sid,
                "traffic clear session",
                state.session_dir.to_string_lossy().into_owned(),
            );
            meta.project_id = Some(pid.to_string());
            crate::session_meta::save(&state.session_dir, &meta).unwrap();
        }
        let seed = |key: &str, project: &str, session: &str| {
            state.traffic.handle_notification_for_project(
                &json!({
                    "key": key, "phase": "request",
                    "request": {
                        "method": "GET", "url": format!("http://traffic-clear.test/{key}"),
                        "headers": {}, "timestamp_ms": 1
                    }
                }),
                Some(session),
                Some("inst"),
                Some(project),
            );
        };
        seed("a1", &proj_a.id, "sess-a");
        seed("b1", &proj_b.id, "sess-b");
        assert_eq!(state.traffic.len(), 2);
        let app = router(state.clone());
        let send = |uri: String| {
            let app = app.clone();
            async move {
                let req = Request::builder()
                    .method("DELETE")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap();
                let res = app.oneshot(req).await.unwrap();
                let status = res.status();
                let bytes = res.into_body().collect().await.unwrap().to_bytes();
                let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                (status, body)
            }
        };

        // Nothing specified -> 400 and nothing deleted.
        let (st, body) = send("/api/traffic".to_string()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(state.traffic.len(), 2);

        // all=true combined with project_id -> 400 and nothing deleted.
        let (st, body) = send(format!("/api/traffic?all=true&project_id={}", proj_a.id)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap_or("").contains("cannot be combined"), "{body}");
        assert_eq!(state.traffic.len(), 2);

        // all=true combined with session_id -> 400 and nothing deleted.
        let (st, body) = send("/api/traffic?all=true&session_id=sess-a".to_string()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap_or("").contains("cannot be combined"), "{body}");
        assert_eq!(state.traffic.len(), 2);

        // Conflicting project_id/session_id -> 403 and nothing deleted.
        let (st, body) = send(format!(
            "/api/traffic?project_id={}&session_id=sess-b",
            proj_a.id
        ))
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(state.traffic.len(), 2);

        // Project-scoped clear removes only that project's entries.
        let (st, body) = send(format!("/api/traffic?project_id={}", proj_a.id)).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["deleted"], 1, "{body}");
        assert_eq!(state.traffic.len(), 1);
        let remaining = state.traffic.query(&TrafficFilter::default());
        assert_eq!(remaining[0].key, "b1");

        // all=true alone clears everything that remains.
        seed("a2", &proj_a.id, "sess-a");
        assert_eq!(state.traffic.len(), 2);
        let (st, body) = send("/api/traffic?all=true".to_string()).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["deleted"], 2, "{body}");
        assert!(state.traffic.is_empty());
    }

    #[tokio::test]
    async fn traffic_list_and_export_reject_invalid_scope_identifiers() {
        use crate::agents::testing::{ScriptedProvider, TempDir};
        use crate::config::Config;
        use crate::mcp::McpManager;
        use crate::tools::ToolRegistry;
        use crate::web::{WebState, router};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = TempDir::new("traffic-list-scope-validation");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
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
        let cwd = dir.path().to_string_lossy().into_owned();
        let proj_a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Traffic List A".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap()
            .id;
        let proj_b = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Traffic List B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        for (sid, pid) in [("sess-a", proj_a.as_str()), ("sess-b", proj_b.as_str())] {
            let mut meta = crate::session_meta::SessionMeta::fresh(
                sid,
                "traffic scope session",
                state.session_dir.to_string_lossy().into_owned(),
            );
            meta.project_id = Some(pid.to_string());
            crate::session_meta::save(&state.session_dir, &meta).unwrap();
        }
        let app = router(state.clone());
        let get_status = |uri: String| {
            let app = app.clone();
            async move {
                let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
                let res = app.oneshot(req).await.unwrap();
                let status = res.status();
                let bytes = res.into_body().collect().await.unwrap().to_bytes();
                (status, serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null))
            }
        };

        for uri in [
            "/api/traffic?project_id=../evil".to_string(),
            "/api/traffic?project_id=no-such-project".to_string(),
            "/api/traffic?session_id=bad%20id".to_string(),
            format!("/api/traffic?project_id={proj_a}&session_id=sess-b"),
            "/api/traffic/export.har?project_id=no-such-project".to_string(),
            format!("/api/traffic/export.har?project_id={proj_b}&session_id=sess-a"),
            "/api/traffic/stream?project_id=no-such-project".to_string(),
        ] {
            let (st, body) = get_status(uri.clone()).await;
            let expected = if uri.contains("sess-b") || uri.contains("sess-a") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(st, expected, "{uri}: {body}");
        }
        // Valid scopes succeed.
        for uri in [
            format!("/api/traffic?project_id={proj_a}"),
            format!("/api/traffic?session_id=sess-a"),
            format!("/api/traffic?project_id={proj_a}&session_id=sess-a"),
            format!("/api/traffic/export.har?project_id={proj_a}"),
        ] {
            let (st, body) = get_status(uri.clone()).await;
            assert_eq!(st, StatusCode::OK, "{uri}: {body}");
        }
    }
}
