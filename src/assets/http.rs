//! HTTP + SSE routes for the asset collection data layer (`/api/assets/*`).
//!
//! * `GET /api/assets` — list assets newest-first. Filters: `kind`, `project_id`, `session_id`,
//!   `unassigned` (true selects `project_id = null`, takes precedence over `project_id`), `q`
//!   (case-insensitive substring over value/label), `offset`, `limit` (default 100, capped at
//!   1000). Response: `{assets, total, offset, limit, has_more}`.
//! * `GET /api/assets/summary` — `{ok, total, by_kind}` counts (same ownership filters).
//! * `GET /api/assets/{id}` — single asset node with its provenance records. Optional ownership
//!   scope `?project_id=` / `?session_id=` / `?unassigned=`; an asset outside the scope answers
//!   `404 asset not found` (same answer as a missing id, so ids outside the scope cannot be
//!   probed).
//! * `DELETE /api/assets` — requires `project_id`, `session_id` or `all=true`; `all=true` cannot
//!   be combined with scope filters. Deletes matching nodes only and emits an SSE `clear`.
//! * `GET /api/assets/stream` — SSE asset change stream (`hello`, `new`, `update`, `delete`,
//!   `clear` events); accepts the same ownership / `kind` filters as the list route and filters
//!   events and resync snapshots server-side.
//! * `GET /api/assets/providers/status` — `{providers:[{key,label,configured}]}` for the fixed
//!   keys `fofa`, `quake`, `yingtu`, `shodan`, `fengniao`; only booleans are returned (no
//!   credential values or lengths).
//! * `POST /api/assets/collect/domain` — start a background domain collection task. Body:
//!   `{domain (required), sources?: string[], status_probe?: bool = true, whois?: bool,
//!   project_id?, session_id?}`. Requires at least one of `project_id` / `session_id`
//!   (`400` when missing, `403` when the session belongs to another project); immediately
//!   returns the task snapshot `{id,status,progress,domain,error,created_at,updated_at}` where
//!   `status` is `pending|running|completed|failed|cancelled` and `progress` is
//!   `{done,total,percent,message}`. Tasks persist under the session directory and unfinished
//!   tasks become `failed` with `服务重启，任务中断` after a restart. At most 100 mapping-platform
//!   queries per task; exhausting the budget fails the task with a confirmation hint.
//! * `GET /api/assets/collect/domain/{task_id}` — task snapshot; requires `?project_id=` and/or
//!   `?session_id=` (missing -> `400`, conflicting session/project -> `403`, unknown or
//!   out-of-scope task -> `404 task not found`).
//! * `POST /api/assets/collect/domain/{task_id}/cancel` — request cancellation (same ownership
//!   rules as GET) and return the task snapshot; terminal tasks are returned unchanged.
//! * `POST /api/assets/collide/host` — start a background HOST collision task. Body mirrors the
//!   `host_collide` tool: `{targets (required string[]), hosts?, ports?, paths?, max_requests?,
//!   timeout_ms?, project_id?, session_id?}`; at least one ownership field is required (same
//!   validation as domain collection). Returns the same task snapshot structure; progress and
//!   cancellation reuse the task query handlers (also exposed under
//!   `/api/assets/collide/host/{task_id}` and `.../cancel`).

use super::{
    AssetFilter, AssetKind, AssetScope, AssetStore, AssetStreamEvent, asset_matches_scope,
    BruteProgress, BruteProgressFn, DEFAULT_MAX_CANDIDATES, DEFAULT_BRUTE_TIMEOUT_MS,
    DomainBruteOptions, DomainCollectOptions, DomainReport, DomainSourceContext,
    MAX_CANDIDATES_HARD, RateLimiter, collect_domain_report_with_progress,
    normalize_brute_sources, now_unix_ms, run_domain_brute,
};
use crate::browser::BrowserPool;
use crate::web::WebState;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::sync::broadcast;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio_stream::wrappers::ReceiverStream;

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1_000;
const SNAPSHOT_CHUNK_SIZE: usize = 200;
const STREAM_OUT_CAP: usize = 512;
const COLLECT_TASKS_FILE: &str = "asset_collect_tasks.json";
const COLLECT_TASK_MAX_RETAINED: usize = 200;
const TASK_RESTART_ERROR: &str = "服务重启，任务中断";

pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/assets", get(list_assets).delete(clear_assets))
        .route("/api/assets/summary", get(assets_summary))
        .route("/api/assets/stream", get(assets_stream))
        .route("/api/assets/providers/status", get(providers_status))
        .route("/api/assets/collect/domain", post(start_domain_collect))
        .route(
            "/api/assets/collect/full",
            post(start_full_collect),
        )
        .route(
            "/api/assets/collect/full/{task_id}",
            get(get_domain_collect_task),
        )
        .route(
            "/api/assets/collect/full/{task_id}/cancel",
            post(cancel_domain_collect_task),
        )
        .route("/api/assets/collect/domain/{task_id}", get(get_domain_collect_task))
        .route(
            "/api/assets/collect/domain/{task_id}/cancel",
            post(cancel_domain_collect_task),
        )
        // Domain brute-force task (same snapshot structure / registry; progress & cancel reuse
        // the existing task query handlers, also exposed under the brute-specific path).
        .route("/api/assets/brute/domain", post(start_domain_brute))
        .route("/api/assets/brute/domain/{task_id}", get(get_domain_collect_task))
        .route(
            "/api/assets/brute/domain/{task_id}/cancel",
            post(cancel_domain_collect_task),
        )
        .route("/api/assets/scan/port", post(start_port_scan))
        // HOST collision background task (same snapshot/registry; progress & cancel reuse the
        // existing task query handlers).
        .route("/api/assets/collide/host", post(start_host_collide))
        .route("/api/assets/collide/host/{task_id}", get(get_domain_collect_task))
        .route(
            "/api/assets/collide/host/{task_id}/cancel",
            post(cancel_domain_collect_task),
        )
        .route("/api/assets/{id}", get(get_asset))
        .merge(super::dictionary_api::router())
        // Asset report export + due diligence report/task routes (batch 3, appended only).
        .route("/api/assets/export", get(export_assets))
        .route("/api/assets/due-diligence", post(start_due_diligence))
        .route(
            "/api/assets/due-diligence/tasks/{task_id}",
            get(get_domain_collect_task),
        )
        .route(
            "/api/assets/due-diligence/tasks/{task_id}/cancel",
            post(cancel_domain_collect_task),
        )
        .route(
            "/api/assets/due-diligence/{report_id}",
            get(get_due_diligence_report),
        )
        .route(
            "/api/assets/due-diligence/{report_id}/export",
            get(export_due_diligence_report),
        )
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn clean_query(query: &HashMap<String, String>, key: &str) -> Option<String> {
    query
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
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

fn parse_usize_query(query: &HashMap<String, String>, key: &str) -> Result<Option<usize>, String> {
    match clean_query(query, key) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<usize>()
            .map(Some)
            .map_err(|_| format!("invalid `{key}` `{raw}` (expected a non-negative integer)")),
    }
}

fn parse_kind_query(query: &HashMap<String, String>) -> Result<Option<AssetKind>, String> {
    match clean_query(query, "kind") {
        None => Ok(None),
        Some(raw) => AssetKind::parse(&raw)
            .map(Some)
            .ok_or_else(|| {
                let allowed: Vec<&str> = AssetKind::ALL.iter().map(|k| k.as_str()).collect();
                format!(
                    "invalid `kind` `{raw}` (expected one of: {})",
                    allowed.join(", ")
                )
            }),
    }
}

struct AssetScopeQuery {
    project_id: Option<String>,
    session_id: Option<String>,
    unassigned: bool,
    kind: Option<AssetKind>,
}

fn parse_scope(query: &HashMap<String, String>, with_kind: bool) -> Result<AssetScopeQuery, String> {
    Ok(AssetScopeQuery {
        project_id: clean_query(query, "project_id"),
        session_id: clean_query(query, "session_id"),
        unassigned: parse_query_bool(query, "unassigned")?,
        kind: if with_kind { parse_kind_query(query)? } else { None },
    })
}

async fn list_assets(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let scope = match parse_scope(&query, true) {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let offset = match parse_usize_query(&query, "offset") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let limit = match parse_usize_query(&query, "limit") {
        Ok(v) => v.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let filter = AssetFilter {
        kind: scope.kind,
        q: clean_query(&query, "q"),
        project_id: scope.project_id,
        session_id: scope.session_id,
        unassigned: scope.unassigned,
        offset,
        limit,
    };
    let store = state.browser_pool.assets_store();
    let (assets, total) = store.list(&filter);
    let has_more = offset.saturating_add(assets.len()) < total;
    Json(json!({
        "assets": assets,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
    }))
    .into_response()
}

async fn assets_summary(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let scope = match parse_scope(&query, false) {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let store = state.browser_pool.assets_store();
    let summary = store.summary(&AssetScope {
        project_id: scope.project_id,
        session_id: scope.session_id,
        unassigned: scope.unassigned,
    });
    Json(json!({
        "ok": true,
        "total": summary.total,
        "by_kind": summary.by_kind,
    }))
    .into_response()
}

async fn get_asset(
    State(state): State<Arc<WebState>>,
    Path(raw_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let id = match raw_id.trim().parse::<u64>() {
        Ok(id) => id,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid asset id `{raw_id}` (expected an unsigned integer)"),
            );
        }
    };
    let scope = match parse_scope(&query, false) {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let store = state.browser_pool.assets_store();
    match store.get(id) {
        Some(node)
            if asset_matches_scope(
                &node,
                scope.project_id.as_deref(),
                scope.session_id.as_deref(),
                scope.unassigned,
            ) =>
        {
            Json(node).into_response()
        }
        _ => json_error(StatusCode::NOT_FOUND, "asset not found"),
    }
}

async fn clear_assets(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let all = match parse_query_bool(&query, "all") {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let project_id = clean_query(&query, "project_id");
    let session_id = clean_query(&query, "session_id");
    if all && (project_id.is_some() || session_id.is_some()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`all=true` cannot be combined with `project_id` or `session_id`; pass `all=true` alone for a full clear or use a scoped filter without `all`",
        );
    }
    if !all && project_id.is_none() && session_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "refusing to delete all assets: specify `project_id` or `session_id`, or pass `all=true` to confirm",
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
    let store = state.browser_pool.assets_store();
    let deleted = if all {
        store.clear_matching(None, None)
    } else {
        store.clear_matching(project_id.as_deref(), session_id.as_deref())
    };
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

async fn assets_stream(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let scope = match parse_scope(&query, true) {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let store = state.browser_pool.assets_store();
    let rx = store.subscribe();
    let (out_tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(STREAM_OUT_CAP);
    tokio::spawn(forward_asset_events(store, rx, out_tx, scope));
    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

fn event_matches(scope: &AssetScopeQuery, asset: &super::AssetNode) -> bool {
    if scope.kind.is_some_and(|k| asset.kind != k) {
        return false;
    }
    asset_matches_scope(
        asset,
        scope.project_id.as_deref(),
        scope.session_id.as_deref(),
        scope.unassigned,
    )
}

async fn send_asset_frame(
    out_tx: &mpsc::Sender<Result<Event, Infallible>>,
    ev: AssetStreamEvent,
) -> bool {
    if out_tx.is_closed() {
        return false;
    }
    let Ok(text) = serde_json::to_string(&ev) else { return true };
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

async fn resync_assets(
    store: &AssetStore,
    out_tx: &mpsc::Sender<Result<Event, Infallible>>,
    scope: &AssetScopeQuery,
) -> bool {
    if !send_asset_frame(
        out_tx,
        AssetStreamEvent {
            event_type: "asset".to_string(),
            action: "clear".to_string(),
            asset: None,
        },
    )
    .await
    {
        return false;
    }
    let (nodes, _) = store.list(&AssetFilter {
        kind: scope.kind,
        project_id: scope.project_id.clone(),
        session_id: scope.session_id.clone(),
        unassigned: scope.unassigned,
        limit: usize::MAX / 2,
        ..Default::default()
    });
    for (index, node) in nodes.into_iter().enumerate() {
        if out_tx.is_closed() {
            return false;
        }
        if !send_asset_frame(
            out_tx,
            AssetStreamEvent {
                event_type: "asset".to_string(),
                action: "update".to_string(),
                asset: Some(node),
            },
        )
        .await
        {
            return false;
        }
        if (index + 1) % SNAPSHOT_CHUNK_SIZE == 0 {
            tokio::task::yield_now().await;
        }
    }
    true
}

async fn forward_asset_events(
    store: Arc<AssetStore>,
    mut rx: broadcast::Receiver<AssetStreamEvent>,
    out_tx: mpsc::Sender<Result<Event, Infallible>>,
    scope: AssetScopeQuery,
) {
    if !send_asset_frame(
        &out_tx,
        AssetStreamEvent {
            event_type: "asset".to_string(),
            action: "hello".to_string(),
            asset: None,
        },
    )
    .await
    {
        return;
    }
    loop {
        tokio::select! {
            biased;
            _ = out_tx.closed() => return,
            result = rx.recv() => match result {
                Ok(ev) => {
                    // `clear`/`delete` rules: a clear is forwarded to every scoped subscriber
                    // (they resync); updates/deletes are filtered server-side so another
                    // project's asset never leaks into this stream.
                    if ev.action == "clear" {
                        if !send_asset_frame(&out_tx, ev).await {
                            return;
                        }
                        continue;
                    }
                    if let Some(asset) = ev.asset.as_ref() {
                        if !event_matches(&scope, asset) {
                            continue;
                        }
                    }
                    if !send_asset_frame(&out_tx, ev).await {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    if !resync_assets(&store, &out_tx, &scope).await {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Provider configuration status
// ---------------------------------------------------------------------------

/// Shared on-demand CE settings source per project cwd. Each `statuses()` / lookup call
/// re-reads the settings files + environment (changes take effect without restart); reusing the
/// source keeps its last-good fallback semantics on transient read errors, matching the CE
/// query adapters.
fn ce_settings_source(state: &WebState) -> Arc<super::ce_sources::CeSettingsSource> {
    static SOURCES: OnceLock<
        StdMutex<HashMap<PathBuf, Arc<super::ce_sources::CeSettingsSource>>>,
    > = OnceLock::new();
    let cwd = state.cwd.clone();
    let sources = SOURCES.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut guard = sources.lock().unwrap_or_else(|p| p.into_inner());
    Arc::clone(
        guard
            .entry(cwd.clone())
            .or_insert_with(|| Arc::new(super::ce_sources::CeSettingsSource::new(cwd))),
    )
}

async fn providers_status(State(state): State<Arc<WebState>>) -> Response {
    // Four mapping platforms: call the CE module's on-demand config status directly so every
    // request reflects the current settings files/env (no startup snapshot).
    let statuses = ce_settings_source(&state).statuses();
    let mut providers: Vec<Value> = statuses
        .into_iter()
        .map(|status| {
            // `CePlatformStatus.config_error` contains only the CE module's sanitized explanation
            // (never a credential value or length).
            json!({
                "key": status.id,
                "label": status.display_name,
                "configured": status.configured,
                "config_error": status.config_error,
            })
        })
        .collect();
    let fengniao_configured = super::company::is_configured_for_cwd(&state.cwd);
    providers.push(json!({
        "key": "fengniao",
        "label": "风鸟企业信息",
        "configured": fengniao_configured,
        "config_error": null,
    }));
    Json(json!({ "providers": providers })).into_response()
}

// ---------------------------------------------------------------------------
// Domain collection background tasks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AssetCollectStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl AssetCollectStatus {
    fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AssetCollectProgress {
    done: usize,
    total: usize,
    percent: u32,
    message: String,
}

impl AssetCollectProgress {
    fn new(total: usize, message: impl Into<String>) -> Self {
        Self { done: 0, total, percent: 0, message: message.into() }
    }
}

fn default_true() -> bool {
    true
}

/// One structured candidate company attached to a due-diligence task snapshot when the enterprise
/// search matched multiple companies and the user must pick an `entid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AssetTaskCandidate {
    name: String,
    entid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AssetCollectTask {
    id: String,
    status: AssetCollectStatus,
    progress: AssetCollectProgress,
    domain: String,
    error: Option<String>,
    created_at: u64,
    updated_at: u64,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default = "default_true")]
    status_probe: bool,
    #[serde(default = "default_true")]
    whois: bool,
    /// Task kind (`domain_collect` | `domain_brute`); defaults for tasks persisted before the
    /// brute task type existed. Kept out of `snapshot_json` so both task types share the same
    /// snapshot shape.
    #[serde(default = "default_task_kind")]
    kind: String,
    /// Structured candidate companies (only due-diligence tasks whose enterprise search matched
    /// multiple candidates). Missing in older persisted records -> `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    candidates: Option<Vec<AssetTaskCandidate>>,
    /// Step records for one-click full collection tasks (only present for that kind).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    steps: Option<Vec<super::full_collect::FullCollectStep>>,
    /// Structured log entries collected for logging integration (persisted with the task).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    logs: Option<Vec<Value>>,
}

fn default_task_kind() -> String {
    "domain_collect".to_string()
}

impl AssetCollectTask {
    fn snapshot_json(&self) -> Value {
        let mut snapshot = json!({
            "id": self.id,
            "status": self.status.as_str(),
            "progress": &self.progress,
            "domain": self.domain,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        });
        if let Some(candidates) = self.candidates.as_ref().filter(|list| !list.is_empty()) {
            snapshot["candidates"] =
                serde_json::to_value(candidates).unwrap_or_else(|_| json!([]));
        }
        if let Some(steps) = self.steps.as_ref() {
            snapshot["steps"] = serde_json::to_value(steps).unwrap_or_else(|_| json!([]));
        }
        snapshot
    }

    /// Whether the task belongs to the requested project/session scope (each provided filter
    /// must match the task's stored attribution).
    fn matches_owner(&self, project_id: Option<&str>, session_id: Option<&str>) -> bool {
        if let Some(pid) = project_id
            && self.project_id.as_deref() != Some(pid)
        {
            return false;
        }
        if let Some(sid) = session_id
            && self.session_id.as_deref() != Some(sid)
        {
            return false;
        }
        true
    }
}

fn asset_task_log_context(task: &AssetCollectTask) -> crate::logs::LogContext {
    crate::logs::LogContext {
        project_id: task.project_id.clone(),
        session_id: task.session_id.clone(),
        task_id: Some(task.id.clone()),
    }
}

fn asset_task_log_detail(task: &AssetCollectTask) -> Value {
    json!({
        "kind": task.kind,
        "domain": task.domain,
        "status": task.status.as_str(),
        "error": task.error,
        "progress": {
            "done": task.progress.done,
            "total": task.progress.total,
            "percent": task.progress.percent,
            "message": task.progress.message,
        },
    })
}

fn log_asset_task_event(
    task: &AssetCollectTask,
    level: crate::logs::LogLevel,
    event: &str,
    message: impl Into<String>,
) {
    crate::logs::log(
        crate::logs::LogCategory::Asset,
        level,
        event,
        message,
        &asset_task_log_context(task),
        asset_task_log_detail(task),
    );
}

#[derive(Default)]
struct CollectRegistryInner {
    tasks: HashMap<String, AssetCollectTask>,
    order: Vec<String>,
    cancel_flags: HashMap<String, Arc<AtomicBool>>,
    /// Shared one-shot flags preventing duplicate `task_step_end` logs when a full-collection
    /// task is cancelled between the cancel endpoint and the background runner.
    cancel_step_logged: HashMap<String, Arc<AtomicBool>>,
}

/// Persistent registry of domain collection tasks (`<session_dir>/asset_collect_tasks.json`).
/// Unfinished tasks are marked failed on load (process restart).
struct AssetCollectRegistry {
    path: PathBuf,
    inner: StdMutex<CollectRegistryInner>,
}

#[derive(Deserialize)]
struct PersistedCollectTasks {
    #[serde(default)]
    tasks: Vec<AssetCollectTask>,
}

impl AssetCollectRegistry {
    fn load(path: PathBuf) -> Self {
        let mut persisted: Vec<AssetCollectTask> = Vec::new();
        if let Ok(text) = std::fs::read_to_string(&path)
            && !text.trim().is_empty()
        {
            match serde_json::from_str::<PersistedCollectTasks>(&text) {
                Ok(parsed) => persisted = parsed.tasks,
                Err(err) => {
                    tracing::warn!(path = %path.display(), %err, "ignoring unreadable asset collection task store");
                }
            }
        }
        let now = now_unix_ms();
        let mut changed = false;
        for task in &mut persisted {
            if !task.status.is_terminal() {
                task.status = AssetCollectStatus::Failed;
                task.error = Some(TASK_RESTART_ERROR.to_string());
                task.progress.message = TASK_RESTART_ERROR.to_string();
                task.updated_at = now;
                changed = true;
            }
        }
        let mut inner = CollectRegistryInner::default();
        for task in persisted {
            inner.order.push(task.id.clone());
            inner.tasks.insert(task.id.clone(), task);
        }
        let registry = Self { path, inner: StdMutex::new(inner) };
        if changed {
            let guard = registry.lock();
            registry.persist_locked(&guard);
        }
        registry
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CollectRegistryInner> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn persist_locked(&self, inner: &CollectRegistryInner) {
        let tasks: Vec<&AssetCollectTask> = inner
            .order
            .iter()
            .filter_map(|id| inner.tasks.get(id))
            .collect();
        let payload = json!({ "version": 1, "tasks": tasks });
        let Ok(bytes) = serde_json::to_vec(&payload) else { return };
        if let Some(parent) = self.path.parent()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            tracing::warn!(path = %parent.display(), %err, "cannot create asset collection task directory");
            return;
        }
        let tmp = self.path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
        let result = (|| -> std::io::Result<()> {
            use std::io::Write as _;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp, &self.path)?;
            Ok(())
        })();
        if let Err(err) = result {
            let _ = std::fs::remove_file(&tmp);
            tracing::warn!(path = %self.path.display(), %err, "failed to persist asset collection tasks");
        }
    }

    fn insert(&self, task: AssetCollectTask, cancel_flag: Arc<AtomicBool>) {
        let mut inner = self.lock();
        let id = task.id.clone();
        let log_task = task.clone();
        inner.order.push(id.clone());
        inner.tasks.insert(id.clone(), task);
        inner.cancel_flags.insert(id, cancel_flag);
        while inner.order.len() > COLLECT_TASK_MAX_RETAINED {
            let Some(pos) = inner
                .order
                .iter()
                .position(|tid| inner.tasks.get(tid).is_some_and(|t| t.status.is_terminal()))
            else {
                break;
            };
            let old_id = inner.order.remove(pos);
            inner.tasks.remove(&old_id);
            inner.cancel_flags.remove(&old_id);
            inner.cancel_step_logged.remove(&old_id);
        }
        self.persist_locked(&inner);
        drop(inner);
        log_asset_task_event(
            &log_task,
            crate::logs::LogLevel::Info,
            "task_start",
            format!(
                "资产收集任务开始：{}（{}）",
                log_task.kind, log_task.domain
            ),
        );
    }

    fn get(&self, id: &str) -> Option<AssetCollectTask> {
        self.lock().tasks.get(id).cloned()
    }

    /// Shared one-shot flag for the cancelled-step `task_step_end` log of `id`.
    fn cancel_step_logged_flag(&self, id: &str) -> Arc<AtomicBool> {
        let mut inner = self.lock();
        Arc::clone(
            inner
                .cancel_step_logged
                .entry(id.to_string())
                .or_insert_with(|| Arc::new(AtomicBool::new(false))),
        )
    }

    fn mark_running(&self, id: &str, message: &str) -> Option<AssetCollectTask> {
        let mut inner = self.lock();
        let updated = {
            let task = inner.tasks.get_mut(id)?;
            if task.status != AssetCollectStatus::Pending {
                return None;
            }
            task.status = AssetCollectStatus::Running;
            task.progress.message = message.to_string();
            task.updated_at = now_unix_ms();
            task.clone()
        };
        self.persist_locked(&inner);
        Some(updated)
    }

    fn complete_if_active(&self, id: &str, total: usize) {
        let mut inner = self.lock();
        let updated = {
            let Some(task) = inner.tasks.get_mut(id) else { return };
            if task.status.is_terminal() {
                return;
            }
            task.status = AssetCollectStatus::Completed;
            task.progress.total = total;
            task.progress.done = total;
            task.progress.percent = 100;
            task.progress.message = "收集完成".to_string();
            task.error = None;
            task.updated_at = now_unix_ms();
            task.clone()
        };
        self.persist_locked(&inner);
        drop(inner);
        log_asset_task_event(
            &updated,
            crate::logs::LogLevel::Info,
            "task_complete",
            format!("资产收集任务完成：{}（{}）", updated.kind, updated.domain),
        );
    }

    /// Update progress of an active task (used by the brute-force runner). Terminal tasks are
    /// left untouched. Pending tasks transition to running.
    fn update_progress(&self, id: &str, done: usize, total: usize, message: &str) {
        let mut inner = self.lock();
        let changed = {
            let Some(task) = inner.tasks.get_mut(id) else { return };
            if task.status.is_terminal() {
                false
            } else {
                if task.status == AssetCollectStatus::Pending {
                    task.status = AssetCollectStatus::Running;
                }
                let total = total.max(done);
                task.progress.total = total;
                task.progress.done = done;
                task.progress.percent = if total == 0 {
                    if done > 0 { 100 } else { 0 }
                } else {
                    ((done as u64).saturating_mul(100) / total as u64).min(100) as u32
                };
                task.progress.message = message.to_string();
                task.updated_at = now_unix_ms();
                true
            }
        };
        if changed {
            self.persist_locked(&inner);
        }
    }

    fn fail_if_active(&self, id: &str, error: String, message: &str) {
        let mut inner = self.lock();
        let updated = {
            let Some(task) = inner.tasks.get_mut(id) else { return };
            if task.status.is_terminal() {
                return;
            }
            task.status = AssetCollectStatus::Failed;
            task.error = Some(error);
            task.progress.message = message.to_string();
            task.updated_at = now_unix_ms();
            task.clone()
        };
        self.persist_locked(&inner);
        drop(inner);
        log_asset_task_event(
            &updated,
            crate::logs::LogLevel::Error,
            "task_fail",
            format!(
                "资产收集任务失败：{}（{}）：{}",
                updated.kind,
                updated.domain,
                updated.error.as_deref().unwrap_or(message)
            ),
        );
    }

    /// Fail an active task and attach structured candidate companies (due-diligence tasks whose
    /// enterprise search matched multiple companies). Terminal tasks are left untouched. The
    /// candidates are persisted together with the task and exposed in its snapshot.
    fn fail_with_candidates_if_active(
        &self,
        id: &str,
        error: String,
        message: &str,
        candidates: Vec<AssetTaskCandidate>,
    ) {
        let mut inner = self.lock();
        let updated = {
            let Some(task) = inner.tasks.get_mut(id) else { return };
            if task.status.is_terminal() {
                return;
            }
            task.status = AssetCollectStatus::Failed;
            task.error = Some(error);
            task.progress.message = message.to_string();
            task.candidates = if candidates.is_empty() { None } else { Some(candidates) };
            task.updated_at = now_unix_ms();
            task.clone()
        };
        self.persist_locked(&inner);
        drop(inner);
        log_asset_task_event(
            &updated,
            crate::logs::LogLevel::Error,
            "task_fail",
            format!(
                "资产收集任务失败：{}（{}）：{}",
                updated.kind,
                updated.domain,
                updated.error.as_deref().unwrap_or(message)
            ),
        );
    }

    /// Persist step/log progress pushed by a running one-click full collection task.
    fn update_full_progress(&self, id: &str, update: super::full_collect::FullCollectUpdate) {
        let mut inner = self.lock();
        let changed = {
            let Some(task) = inner.tasks.get_mut(id) else { return };
            if task.status.is_terminal() {
                false
            } else {
                if task.status == AssetCollectStatus::Pending {
                    task.status = AssetCollectStatus::Running;
                }
                let total = update.total.max(update.done).max(1);
                task.progress.total = total;
                task.progress.done = update.done.min(total);
                task.progress.percent = (((update.done.min(total) as u64) * 100) / total as u64)
                    .min(100) as u32;
                task.progress.message = update.message;
                task.steps = Some(update.steps);
                task.logs = Some(update.logs);
                task.updated_at = now_unix_ms();
                true
            }
        };
        if changed {
            self.persist_locked(&inner);
        }
    }

    /// Finish a full collection task with its final step/log records.
    fn finish_full_collect(
        &self,
        id: &str,
        steps: Vec<super::full_collect::FullCollectStep>,
        logs: Vec<Value>,
        cancelled: bool,
        message: &str,
    ) {
        let steps = Some(steps);
        let logs = Some(logs);
        let mut inner = self.lock();
        let (updated, already_cancelled) = {
            let Some(task) = inner.tasks.get_mut(id) else { return };
            if task.status.is_terminal() {
                // A user cancellation (cancel endpoint) may have already finalized the task
                // before the runner observed its cancel flag. Keep the cancelled status but
                // merge the runner's final step/log records.
                if task.status == AssetCollectStatus::Cancelled && task.kind == "full_collect" {
                    task.steps = steps;
                    task.logs = logs;
                    task.updated_at = now_unix_ms();
                    (Some(task.clone()), true)
                } else {
                    (None, false)
                }
            } else {
                let total = 7usize;
                task.status = if cancelled {
                    AssetCollectStatus::Cancelled
                } else {
                    AssetCollectStatus::Completed
                };
                task.progress.total = total;
                task.progress.done = total;
                task.progress.percent = 100;
                task.progress.message = if cancelled {
                    "任务已取消".to_string()
                } else {
                    message.to_string()
                };
                task.error = None;
                task.steps = steps;
                task.logs = logs;
                task.updated_at = now_unix_ms();
                (Some(task.clone()), false)
            }
        };
        if let Some(updated) = updated {
            self.persist_locked(&inner);
            drop(inner);
            if already_cancelled {
                // task_cancel was already logged by the cancel endpoint.
            } else if cancelled {
                log_asset_task_event(
                    &updated,
                    crate::logs::LogLevel::Warn,
                    "task_cancel",
                    format!("资产收集任务已取消：{}（{}）", updated.kind, updated.domain),
                );
            } else {
                log_asset_task_event(
                    &updated,
                    crate::logs::LogLevel::Info,
                    "task_complete",
                    format!("资产收集任务完成：{}（{}）", updated.kind, updated.domain),
                );
            }
        }
    }

    fn cancel_in_scope(
        &self,
        id: &str,
        project_id: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<AssetCollectTask> {
        let mut inner = self.lock();
        let flag = inner.cancel_flags.get(id).cloned();
        let step_flag = inner
            .cancel_step_logged
            .entry(id.to_string())
            .or_insert_with(|| Arc::new(AtomicBool::new(false)))
            .clone();
        let changed = {
            let task = inner.tasks.get_mut(id)?;
            if !task.matches_owner(project_id, session_id) {
                return None;
            }
            if task.status.is_terminal() {
                false
            } else {
                task.status = AssetCollectStatus::Cancelled;
                task.progress.message = "任务已取消".to_string();
                task.updated_at = now_unix_ms();
                if let Some(flag) = flag {
                    flag.store(true, Ordering::SeqCst);
                }
                // Full-collection tasks: finalize the running step (cancelled) and pending
                // steps (skipped) immediately so the UI never observes a stuck "running" step.
                if task.kind == "full_collect" {
                    let log_ctx = crate::logs::LogContext {
                        project_id: task.project_id.clone(),
                        session_id: task.session_id.clone(),
                        task_id: Some(task.id.clone()),
                    };
                    if let Some(steps) = task.steps.as_mut() {
                        let logs = task.logs.get_or_insert_with(Vec::new);
                        super::full_collect::finalize_cancelled_steps(
                            steps,
                            logs,
                            &log_ctx,
                            Some(&step_flag),
                        );
                    }
                }
                true
            }
        };
        let snapshot = inner.tasks.get(id).cloned();
        if changed {
            self.persist_locked(&inner);
            if let Some(task) = snapshot.as_ref() {
                drop(inner);
                log_asset_task_event(
                    task,
                    crate::logs::LogLevel::Warn,
                    "task_cancel",
                    format!("资产收集任务已取消：{}（{}）", task.kind, task.domain),
                );
            }
        }
        snapshot
    }

    fn mark_cancelled_if_active(&self, id: &str) {
        let mut inner = self.lock();
        let flag = inner.cancel_flags.get(id).cloned();
        let updated = {
            let Some(task) = inner.tasks.get_mut(id) else { return };
            if task.status.is_terminal() {
                None
            } else {
                task.status = AssetCollectStatus::Cancelled;
                task.progress.message = "任务已取消".to_string();
                task.updated_at = now_unix_ms();
                if let Some(flag) = flag {
                    flag.store(true, Ordering::SeqCst);
                }
                Some(task.clone())
            }
        };
        if let Some(updated) = updated {
            self.persist_locked(&inner);
            drop(inner);
            log_asset_task_event(
                &updated,
                crate::logs::LogLevel::Warn,
                "task_cancel",
                format!("资产收集任务已取消：{}（{}）", updated.kind, updated.domain),
            );
        }
    }
}

fn collect_registry(state: &WebState) -> Arc<AssetCollectRegistry> {
    // Weak map: while a task is active its spawned runner holds the only strong reference, so
    // concurrent requests share the live registry; once all tasks are finished (or the process
    // runtime was dropped mid-run) the next request reloads from disk and unfinished tasks are
    // marked failed as after a restart.
    static REGISTRIES: OnceLock<StdMutex<HashMap<PathBuf, std::sync::Weak<AssetCollectRegistry>>>> =
        OnceLock::new();
    let path = state.session_dir.join(COLLECT_TASKS_FILE);
    let registries = REGISTRIES.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut guard = registries.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(existing) = guard.get(&path).and_then(std::sync::Weak::upgrade) {
        return existing;
    }
    let registry = Arc::new(AssetCollectRegistry::load(path.clone()));
    guard.insert(path, Arc::downgrade(&registry));
    registry
}

/// Whether `session_id` names an existing session (metadata/transcript on disk or a live slot).
/// Used when a task start request supplies only `session_id` so unknown sessions are rejected
/// with 400 instead of silently creating tasks attributed to a nonexistent session.
fn session_exists(state: &WebState, session_id: &str) -> bool {
    if crate::session_meta::load(&state.session_dir, session_id).is_some() {
        return true;
    }
    if crate::session::transcript_path(&state.session_dir, session_id)
        .map(|path| path.is_file())
        .unwrap_or(false)
    {
        return true;
    }
    let sessions = state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    sessions.get(session_id).is_some_and(|slot| !slot.is_deleted())
}

/// Reject task starts that supplied only `session_id` (no `project_id`) when the session does not
/// exist (`400`). Requests carrying a `project_id` keep the normal project/session ownership
/// validation from `validate_owner_scope`.
fn require_existing_session_for_session_only(
    state: &WebState,
    project_was_provided: bool,
    session_id: Option<&str>,
) -> Result<(), Response> {
    if !project_was_provided
        && let Some(sid) = session_id
        && !session_exists(state, sid)
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown session_id `{sid}`"),
        ));
    }
    Ok(())
}

struct OwnerScope {
    project_id: Option<String>,
    session_id: Option<String>,
}

/// Validate a requested ownership scope shared by the three collection-task routes:
/// at least one of `project_id` / `session_id`, existing project (on task creation),
/// well-formed session id, and (when both are given) the session must belong to the project
/// (403 otherwise).
fn validate_owner_scope(
    state: &WebState,
    raw_project: Option<String>,
    raw_session: Option<String>,
    require_project_exists: bool,
) -> Result<OwnerScope, Response> {
    let project_id = raw_project
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let session_id = raw_session
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if project_id.is_none() && session_id.is_none() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "`project_id` or `session_id` is required",
        ));
    }
    if let Some(pid) = project_id.as_deref()
        && require_project_exists
        && state.projects.get(pid).is_none()
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown project_id `{pid}`"),
        ));
    }
    if let Some(sid) = session_id.as_deref()
        && crate::session::validate_session_id(sid).is_err()
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid `session_id` `{sid}`"),
        ));
    }
    let session_project = session_id
        .as_deref()
        .and_then(|sid| state.projects.project_for_session(&state.session_dir, sid));
    if let (Some(pid), Some(sid)) = (project_id.as_deref(), session_id.as_deref()) {
        match session_project.as_deref() {
            Some(sp) if sp == pid => {}
            Some(sp) => {
                return Err(json_error(
                    StatusCode::FORBIDDEN,
                    format!(
                        "session_id `{sid}` belongs to project `{sp}`, not `{pid}`"
                    ),
                ));
            }
            None => {
                return Err(json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` does not belong to project `{pid}`"),
                ));
            }
        }
    }
    // A session-only scope is attributed to the session's project (when one exists) so the
    // task's project filter and asset ownership stay consistent with the rest of the app.
    let project_id = project_id.or(session_project);
    Ok(OwnerScope { project_id, session_id })
}

fn clean_body_owner(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn clean_query_owner(query: &HashMap<String, String>, key: &str) -> Option<String> {
    query
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn opt_body_bool(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(v)) => Ok(*v),
        Some(_) => Err(format!("`{key}` must be a boolean")),
    }
}

struct DomainCollectRequest {
    domain: String,
    sources: Vec<String>,
    status_probe: bool,
    whois: bool,
    project_id: Option<String>,
    session_id: Option<String>,
}

fn parse_domain_collect_request(value: &Value) -> Result<DomainCollectRequest, String> {
    let Some(obj) = value.as_object() else {
        return Err("request body must be a JSON object".to_string());
    };
    let domain_raw = obj
        .get("domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "`domain` is required and must be a non-empty string".to_string())?;
    let domain = super::domain::normalize_target_domain(domain_raw)?;
    let mut sources: Vec<String> = Vec::new();
    match obj.get("sources") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err("`sources` must be an array of strings".to_string());
                };
                let source = raw.trim().to_ascii_lowercase();
                if !source.is_empty() && !sources.contains(&source) {
                    sources.push(source);
                }
            }
        }
        Some(_) => return Err("`sources` must be an array of strings".to_string()),
    }
    let status_probe = opt_body_bool(obj, "status_probe", true)?;
    let whois = opt_body_bool(obj, "whois", true)?;
    let project_id = clean_body_owner(obj, "project_id")?;
    let session_id = clean_body_owner(obj, "session_id")?;
    Ok(DomainCollectRequest {
        domain,
        sources,
        status_probe,
        whois,
        project_id,
        session_id,
    })
}

fn resolved_asset_rate_per_sec(state: &WebState) -> f64 {
    // Preserve the existing `OXSY_ASSET_RATE_PER_SEC` override (float values included). Otherwise
    // re-read the settings files on every task start (`Config::load`, same as the tools) so edits
    // to `asset_rate_per_sec` take effect without restarting; fall back to the default rate.
    if let Some(rate) = std::env::var("OXSY_ASSET_RATE_PER_SEC")
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|rate| rate.is_finite() && *rate > 0.0)
    {
        return rate;
    }
    match crate::config::Config::load(&state.cwd) {
        Ok(cfg) if cfg.asset_rate_per_sec > 0 => cfg.asset_rate_per_sec as f64,
        _ => super::DEFAULT_RATE_LIMIT_PER_SEC,
    }
}

#[cfg(test)]
fn write_project_asset_rate_settings(cwd: &std::path::Path, rate: u32) {
    let dir = cwd.join(".0xsy");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("settings.json"),
        serde_json::json!({ "asset_rate_per_sec": rate }).to_string(),
    )
    .unwrap();
}

fn effective_scope_for_owner(
    state: &WebState,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> Option<crate::scope::ScopePolicy> {
    let project_scope = project_id
        .and_then(|pid| state.projects.get(pid))
        .and_then(|project| project.scope);
    let session_scope = session_id
        .and_then(|sid| crate::session_meta::load(&state.session_dir, sid))
        .and_then(|meta| meta.scope);
    crate::web::runner::effective_session_scope(session_scope.as_ref(), project_scope.as_ref())
}

async fn start_domain_collect(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let value: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
            }
        }
    };
    let request = match parse_domain_collect_request(&value) {
        Ok(req) => req,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let project_was_provided = request.project_id.is_some();
    let owner = match validate_owner_scope(&state, request.project_id, request.session_id, true) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    // A session-only request must reference an existing session; otherwise reject it with 400.
    if let Err(resp) = require_existing_session_for_session_only(
        &state,
        project_was_provided,
        owner.session_id.as_deref(),
    ) {
        return resp;
    }
    let registry = collect_registry(&state);
    let now = now_unix_ms();
    let total = super::domain::select_domain_sources(&request.sources).len();
    let task_id = uuid::Uuid::new_v4().simple().to_string();
    let task = AssetCollectTask {
        id: task_id.clone(),
        status: AssetCollectStatus::Pending,
        progress: AssetCollectProgress::new(total, "等待开始"),
        domain: request.domain.clone(),
        error: None,
        created_at: now,
        updated_at: now,
        project_id: owner.project_id.clone(),
        session_id: owner.session_id.clone(),
        sources: request.sources.clone(),
        status_probe: request.status_probe,
        whois: request.whois,
        kind: "domain_collect".to_string(),
        candidates: None,
        steps: None,
        logs: None,
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    registry.insert(task.clone(), Arc::clone(&cancel_flag));

    let mut options = DomainCollectOptions::default();
    options.sources = request.sources;
    options.status_probe = request.status_probe;
    options.whois = request.whois;
    options.rate_per_sec = resolved_asset_rate_per_sec(&state);
    options.auto_add_dictionary = super::dictionary::auto_add_dictionary_enabled(&state.cwd);
    options.query_budget = super::DEFAULT_QUERY_BUDGET;
    let scope = effective_scope_for_owner(
        &state,
        owner.project_id.as_deref(),
        owner.session_id.as_deref(),
    );
    let pool = Arc::clone(&state.browser_pool);
    tokio::spawn(async move {
        run_domain_collect_task(
            pool,
            registry,
            task_id,
            cancel_flag,
            options,
            scope,
            owner.project_id,
            owner.session_id,
            request.domain,
        )
        .await;
    });
    Json(task.snapshot_json()).into_response()
}

async fn get_domain_collect_task(
    State(state): State<Arc<WebState>>,
    Path(task_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let owner = match validate_owner_scope(
        &state,
        clean_query_owner(&query, "project_id"),
        clean_query_owner(&query, "session_id"),
        false,
    ) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    let registry = collect_registry(&state);
    match registry.get(task_id.trim()) {
        Some(task)
            if task.matches_owner(owner.project_id.as_deref(), owner.session_id.as_deref()) =>
        {
            Json(task.snapshot_json()).into_response()
        }
        _ => json_error(StatusCode::NOT_FOUND, "task not found"),
    }
}

async fn cancel_domain_collect_task(
    State(state): State<Arc<WebState>>,
    Path(task_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let owner = match validate_owner_scope(
        &state,
        clean_query_owner(&query, "project_id"),
        clean_query_owner(&query, "session_id"),
        false,
    ) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    let registry = collect_registry(&state);
    match registry.cancel_in_scope(
        task_id.trim(),
        owner.project_id.as_deref(),
        owner.session_id.as_deref(),
    ) {
        Some(task) => Json(task.snapshot_json()).into_response(),
        None => json_error(StatusCode::NOT_FOUND, "task not found"),
    }
}

fn budget_exhausted_error(
    source_ctx: &DomainSourceContext,
    report: &DomainReport,
    budget_limit: usize,
) -> Option<String> {
    let remaining = source_ctx.query_budget.load(Ordering::SeqCst);
    if remaining == 0 {
        return Some(format!(
            "已达到单次任务查询上限（{budget_limit} 次），继续查询需要用户确认后才能继续"
        ));
    }
    for err in &report.source_errors {
        let message = err.message.trim();
        if message.contains("需要用户确认")
            || message.contains("查询上限")
            || message.contains("查询预算")
            || message.contains("配额已用完")
            || message.contains("额度用完")
        {
            return Some(if message.contains("需要用户确认") {
                message.to_string()
            } else {
                format!("{message}；继续查询需要用户确认后才能继续")
            });
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn run_domain_collect_task(
    pool: Arc<BrowserPool>,
    registry: Arc<AssetCollectRegistry>,
    task_id: String,
    cancel_flag: Arc<AtomicBool>,
    options: DomainCollectOptions,
    scope: Option<crate::scope::ScopePolicy>,
    project_id: Option<String>,
    session_id: Option<String>,
    domain: String,
) {
    let mut options = options;
    options.task_id = Some(task_id.clone());
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    if registry.mark_running(&task_id, "正在收集域名").is_none() {
        return;
    }
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    let budget_limit = options.query_budget.max(1);
    let query_budget = Arc::new(AtomicUsize::new(budget_limit));
    let rate_limiter = Arc::new(RateLimiter::new(options.rate_per_sec));
    let source_ctx = DomainSourceContext {
        target_domain: domain,
        project_id,
        session_id,
        scope: scope.map(Arc::new),
        policy: pool.policy_config(),
        traffic: Some(pool.traffic_store()),
        assets: pool.assets_store(),
        options,
        rate_limiter,
        query_budget,
        cancel_flag: Some(Arc::clone(&cancel_flag)),
    };
    let progress_registry = Arc::clone(&registry);
    let progress_task_id = task_id.clone();
    let progress: super::domain::DomainCollectProgressFn = Arc::new(move |done, total, message| {
        progress_registry.update_progress(&progress_task_id, done, total, message);
    });
    let result = collect_domain_report_with_progress(&source_ctx, Some(&progress)).await;
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    match result {
        Ok(report) => {
            if let Some(error) = budget_exhausted_error(&source_ctx, &report, budget_limit) {
                registry.fail_if_active(&task_id, error, "查询预算已用尽");
            } else {
                let total = registry
                    .get(&task_id)
                    .map(|task| task.progress.total)
                    .unwrap_or(0);
                registry.complete_if_active(&task_id, total);
            }
        }
        Err(err) => {
            registry.fail_if_active(
                &task_id,
                format!("域名收集失败：{err}"),
                "域名收集失败",
            );
        }
    }
}


// ---------------------------------------------------------------------------
// Domain brute-force background tasks (POST /api/assets/brute/domain)
// ---------------------------------------------------------------------------

struct DomainBruteRequest {
    domain: String,
    words: Vec<String>,
    sources: Vec<String>,
    status_probe: bool,
    max_candidates: usize,
    project_id: Option<String>,
    session_id: Option<String>,
}

fn parse_domain_brute_request(value: &Value) -> Result<DomainBruteRequest, String> {
    let Some(obj) = value.as_object() else {
        return Err("request body must be a JSON object".to_string());
    };
    let domain_raw = obj
        .get("domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "`domain` is required and must be a non-empty string".to_string())?;
    let domain = super::domain::normalize_target_domain(domain_raw)?;
    let words = match obj.get("words") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > 200 {
                return Err("`words` accepts at most 200 entries".to_string());
            }
            let mut out: Vec<String> = Vec::new();
            for item in items {
                let raw = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "`words` must be an array of non-empty strings".to_string())?;
                if raw.len() > 200 {
                    return Err("`words` entries must be at most 200 characters".to_string());
                }
                if !out.iter().any(|w| w == raw) {
                    out.push(raw.to_string());
                }
            }
            out
        }
        Some(_) => return Err("`words` must be an array of strings".to_string()),
    };
    let sources = match obj.get("sources") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > 16 {
                return Err("`sources` accepts at most 16 entries".to_string());
            }
            let mut raw_list: Vec<String> = Vec::new();
            for item in items {
                let raw = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "`sources` must be an array of non-empty strings".to_string())?;
                raw_list.push(raw.to_string());
            }
            normalize_brute_sources(&raw_list)?
        }
        Some(_) => return Err("`sources` must be an array of strings".to_string()),
    };
    let status_probe = opt_body_bool(obj, "status_probe", true)?;
    let max_candidates = match obj.get("max_candidates") {
        None | Some(Value::Null) => DEFAULT_MAX_CANDIDATES,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                format!("`max_candidates` must be an integer between 1 and {MAX_CANDIDATES_HARD}")
            })?;
            if n == 0 || n as usize > MAX_CANDIDATES_HARD {
                return Err(format!(
                    "`max_candidates` must be an integer between 1 and {MAX_CANDIDATES_HARD}"
                ));
            }
            n as usize
        }
    };
    let project_id = clean_body_owner(obj, "project_id")?;
    let session_id = clean_body_owner(obj, "session_id")?;
    Ok(DomainBruteRequest {
        domain,
        words,
        sources,
        status_probe,
        max_candidates,
        project_id,
        session_id,
    })
}

async fn start_domain_brute(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let value: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
            }
        }
    };
    let request = match parse_domain_brute_request(&value) {
        Ok(req) => req,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let project_was_provided = request.project_id.is_some();
    let owner = match validate_owner_scope(&state, request.project_id, request.session_id, true) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_existing_session_for_session_only(
        &state,
        project_was_provided,
        owner.session_id.as_deref(),
    ) {
        return resp;
    }
    let registry = collect_registry(&state);
    let now = now_unix_ms();
    let task_id = uuid::Uuid::new_v4().simple().to_string();
    let task = AssetCollectTask {
        id: task_id.clone(),
        status: AssetCollectStatus::Pending,
        progress: AssetCollectProgress::new(0, "等待开始"),
        domain: request.domain.clone(),
        error: None,
        created_at: now,
        updated_at: now,
        project_id: owner.project_id.clone(),
        session_id: owner.session_id.clone(),
        sources: request.sources.clone(),
        status_probe: request.status_probe,
        whois: false,
        kind: "domain_brute".to_string(),
        candidates: None,
        steps: None,
        logs: None,
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    registry.insert(task.clone(), Arc::clone(&cancel_flag));

    let options = DomainBruteOptions {
        words: request.words,
        sources: request.sources,
        status_probe: request.status_probe,
        max_candidates: request.max_candidates,
        timeout_ms: DEFAULT_BRUTE_TIMEOUT_MS,
        rate_per_sec: resolved_asset_rate_per_sec(&state),
        dns_resolver: None,
        wildcard_random_label: None,
        probe: None,
        auto_add_dictionary: super::dictionary::auto_add_dictionary_enabled(&state.cwd),
    };
    let scope = effective_scope_for_owner(
        &state,
        owner.project_id.as_deref(),
        owner.session_id.as_deref(),
    );
    let pool = Arc::clone(&state.browser_pool);
    tokio::spawn(async move {
        run_domain_brute_task(
            pool,
            registry,
            task_id,
            cancel_flag,
            options,
            scope,
            owner.project_id,
            owner.session_id,
            request.domain,
        )
        .await;
    });
    Json(task.snapshot_json()).into_response()
}

#[allow(clippy::too_many_arguments)]
async fn run_domain_brute_task(
    pool: Arc<BrowserPool>,
    registry: Arc<AssetCollectRegistry>,
    task_id: String,
    cancel_flag: Arc<AtomicBool>,
    options: DomainBruteOptions,
    scope: Option<crate::scope::ScopePolicy>,
    project_id: Option<String>,
    session_id: Option<String>,
    domain: String,
) {
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    if registry.mark_running(&task_id, "正在生成候选域名").is_none() {
        return;
    }
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    let last_total = Arc::new(AtomicUsize::new(0));
    let progress_registry = Arc::clone(&registry);
    let progress_task_id = task_id.clone();
    let progress_total = Arc::clone(&last_total);
    let progress: BruteProgressFn = Arc::new(move |p: BruteProgress| {
        progress_total.store(p.total.max(p.done), Ordering::SeqCst);
        progress_registry.update_progress(&progress_task_id, p.done, p.total, &p.message);
    });
    let result = run_domain_brute(
        &domain,
        project_id,
        session_id,
        pool.assets_store(),
        pool.policy_config(),
        scope.map(Arc::new),
        options,
        Some(Arc::clone(&cancel_flag)),
        Some(progress),
    )
    .await;
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    match result {
        Ok(res) if res.cancelled => {
            registry.mark_cancelled_if_active(&task_id);
        }
        Ok(res) => {
            let total = last_total.load(Ordering::SeqCst).max(res.discovered_count);
            registry.complete_if_active(&task_id, total);
        }
        Err(err) => {
            registry.fail_if_active(&task_id, format!("域名爆破失败：{err}"), "域名爆破失败");
        }
    }
}

// ---------------------------------------------------------------------------
// Port scan background task (`POST /api/assets/scan/port`, naabu)
// ---------------------------------------------------------------------------
//
// Task snapshots reuse the same `AssetCollectTask` structure and the same registry/routes as
// domain collection (`GET /api/assets/collect/domain/{task_id}` and
// `POST /api/assets/collect/domain/{task_id}/cancel`), so progress polling and cancellation
// work unchanged. Request body: `{mode (required: import|verify|both), targets?: string[],
// ports?: string, verify_out_of_scope?: bool = false, max_hosts?: int, project_id?,
// session_id?}`; at least one of `project_id` / `session_id` is required. Setting
// `verify_out_of_scope=true` additionally requires the user-confirmation header
// `X-Asset-Confirm-Out-Of-Scope: true` (added by the frontend confirmation dialog after the
// user explicitly confirms); requests without it are rejected with 400. The confirmation is
// never inferred from previously stored assets and must be repeated for every task.

/// Header proving that the user explicitly confirmed out-of-scope active scanning in the UI.
const PORT_SCAN_CONFIRM_HEADER: &str = "x-asset-confirm-out-of-scope";

fn port_scan_out_of_scope_confirmed(headers: &HeaderMap) -> bool {
    headers
        .get(PORT_SCAN_CONFIRM_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1")
}

impl AssetCollectRegistry {
    fn complete_if_active_with_message(&self, id: &str, total: usize, message: &str) {
        let mut inner = self.lock();
        let updated = {
            let Some(task) = inner.tasks.get_mut(id) else { return };
            if task.status.is_terminal() {
                return;
            }
            let total = total.max(1);
            task.status = AssetCollectStatus::Completed;
            task.progress.total = total;
            task.progress.done = total;
            task.progress.percent = 100;
            task.progress.message = message.to_string();
            task.error = None;
            task.updated_at = now_unix_ms();
            task.clone()
        };
        self.persist_locked(&inner);
        drop(inner);
        log_asset_task_event(
            &updated,
            crate::logs::LogLevel::Info,
            "task_complete",
            format!("资产收集任务完成：{}（{}）", updated.kind, updated.domain),
        );
    }
}

async fn start_port_scan(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let value: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
            }
        }
    };
    let request = match super::port_scan::parse_port_scan_input(&value) {
        Ok(req) => req,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    if request.verify_out_of_scope && !port_scan_out_of_scope_confirmed(&headers) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`verify_out_of_scope=true` 需要用户在界面上确认后由前端携带 `X-Asset-Confirm-Out-Of-Scope: true` 请求头发起；服务端不接受模型或程序自行声明的范围外确认，每次启动任务都需要重新确认",
        );
    }
    let project_was_provided = request.project_id.is_some();
    let owner = match validate_owner_scope(&state, request.project_id, request.session_id, true) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_existing_session_for_session_only(
        &state,
        project_was_provided,
        owner.session_id.as_deref(),
    ) {
        return resp;
    }
    let registry = collect_registry(&state);
    let now = now_unix_ms();
    let initial_total = if request.mode == super::port_scan::PortScanMode::Both { 2 } else { 1 };
    let target_display = if request.targets.is_empty() {
        "imported".to_string()
    } else {
        let joined = request.targets.join(",");
        joined.chars().take(500).collect()
    };
    let task_id = uuid::Uuid::new_v4().simple().to_string();
    let task = AssetCollectTask {
        id: task_id.clone(),
        status: AssetCollectStatus::Pending,
        progress: AssetCollectProgress::new(initial_total, "等待开始"),
        domain: target_display,
        error: None,
        created_at: now,
        updated_at: now,
        project_id: owner.project_id.clone(),
        session_id: owner.session_id.clone(),
        sources: Vec::new(),
        status_probe: false,
        whois: false,
        kind: "port_scan".to_string(),
        candidates: None,
        steps: None,
        logs: None,
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    registry.insert(task.clone(), Arc::clone(&cancel_flag));

    let scope = effective_scope_for_owner(
        &state,
        owner.project_id.as_deref(),
        owner.session_id.as_deref(),
    );
    let store = state.browser_pool.assets_store();
    let policy = state.browser_pool.policy_config();
    let rate = resolved_asset_rate_per_sec(&state);
    let progress_registry = Arc::clone(&registry);
    let progress_task_id = task_id.clone();
    let last_total = Arc::new(AtomicUsize::new(initial_total));
    let progress_total = Arc::clone(&last_total);
    let progress: super::port_scan::ProgressCallback = Arc::new(move |p| {
        progress_total.store(p.total.max(p.done), Ordering::SeqCst);
        progress_registry.update_progress(&progress_task_id, p.done, p.total, &p.message);
    });
    let options = super::port_scan::PortScanOptions {
        targets: request.targets,
        ports: request.ports,
        mode: request.mode,
        verify_out_of_scope: request.verify_out_of_scope,
        max_hosts: request.max_hosts,
        rate_per_sec: rate,
        project_id: owner.project_id,
        session_id: owner.session_id,
        scope,
        policy,
        cancel_flag: Some(Arc::clone(&cancel_flag)),
        progress: Some(progress),
    };
    let executor: Arc<dyn super::port_scan::NaabuExecutor> =
        Arc::new(super::port_scan::SystemNaabu::new());
    let runner_registry = Arc::clone(&registry);
    let runner_task_id = task_id.clone();
    let runner_total = Arc::clone(&last_total);
    tokio::spawn(async move {
        run_port_scan_task(
            runner_registry,
            runner_task_id,
            cancel_flag,
            store,
            executor,
            options,
            runner_total,
        )
        .await;
    });
    Json(task.snapshot_json()).into_response()
}

#[allow(clippy::too_many_arguments)]
async fn run_port_scan_task(
    registry: Arc<AssetCollectRegistry>,
    task_id: String,
    cancel_flag: Arc<AtomicBool>,
    store: Arc<AssetStore>,
    executor: Arc<dyn super::port_scan::NaabuExecutor>,
    options: super::port_scan::PortScanOptions,
    last_total: Arc<AtomicUsize>,
) {
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    if registry.mark_running(&task_id, "正在扫描端口").is_none() {
        return;
    }
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    let result = super::port_scan::run_port_scan(&store, executor.as_ref(), &options).await;
    if cancel_flag.load(Ordering::SeqCst)
        || matches!(result, Err(super::port_scan::PortScanError::Cancelled))
    {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    match result {
        Ok(_summary) => {
            let total = last_total.load(Ordering::SeqCst).max(1);
            registry.complete_if_active_with_message(&task_id, total, "端口扫描完成");
        }
        Err(err) => {
            registry.fail_if_active(
                &task_id,
                format!("端口扫描失败：{err}"),
                "端口扫描失败",
            );
        }
    }
}

// ---------------------------------------------------------------------------
// HOST collision background task (`POST /api/assets/collide/host`)
// ---------------------------------------------------------------------------

async fn start_host_collide(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let value: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
            }
        }
    };
    let request = match super::host_collide_tool::parse_host_collide_input(&value) {
        Ok(req) => req,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let project_was_provided = request.project_id.is_some();
    let owner = match validate_owner_scope(
        &state,
        request.project_id.clone(),
        request.session_id.clone(),
        true,
    ) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_existing_session_for_session_only(
        &state,
        project_was_provided,
        owner.session_id.as_deref(),
    ) {
        return resp;
    }
    let registry = collect_registry(&state);
    let now = now_unix_ms();
    let target_display: String = request.targets.join(",").chars().take(500).collect();
    let initial_total = request.targets.len().max(1);
    let task_id = uuid::Uuid::new_v4().simple().to_string();
    let task = AssetCollectTask {
        id: task_id.clone(),
        status: AssetCollectStatus::Pending,
        progress: AssetCollectProgress::new(initial_total, "等待开始"),
        domain: target_display,
        error: None,
        created_at: now,
        updated_at: now,
        project_id: owner.project_id.clone(),
        session_id: owner.session_id.clone(),
        sources: Vec::new(),
        status_probe: false,
        whois: false,
        kind: "host_collide".to_string(),
        candidates: None,
        steps: None,
        logs: None,
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    registry.insert(task.clone(), Arc::clone(&cancel_flag));

    let options = super::host_collide::HostCollideOptions {
        targets: request.targets,
        hosts: request.hosts,
        ports: request
            .ports
            .unwrap_or_else(|| super::host_collide::DEFAULT_PORTS.to_vec()),
        paths: request.paths.unwrap_or_else(|| {
            super::host_collide::DEFAULT_PATHS
                .iter()
                .map(|path| path.to_string())
                .collect()
        }),
        max_requests: request
            .max_requests
            .unwrap_or(super::host_collide::DEFAULT_MAX_REQUESTS),
        timeout_ms: request
            .timeout_ms
            .unwrap_or(super::host_collide::DEFAULT_TIMEOUT_MS),
        rate_per_sec: resolved_asset_rate_per_sec(&state),
        max_body_bytes: super::host_collide::DEFAULT_MAX_BODY_BYTES,
        dns_resolver: None,
        cancel_flag: Some(Arc::clone(&cancel_flag)),
        auto_add_dictionary: super::dictionary::auto_add_dictionary_enabled(&state.cwd),
    };
    let scope = effective_scope_for_owner(
        &state,
        owner.project_id.as_deref(),
        owner.session_id.as_deref(),
    );
    let pool = Arc::clone(&state.browser_pool);
    let last_total = Arc::new(AtomicUsize::new(initial_total));
    tokio::spawn(async move {
        run_host_collide_task(
            pool,
            registry,
            task_id,
            cancel_flag,
            options,
            scope,
            owner.project_id,
            owner.session_id,
            last_total,
        )
        .await;
    });
    Json(task.snapshot_json()).into_response()
}

#[allow(clippy::too_many_arguments)]
async fn run_host_collide_task(
    pool: Arc<BrowserPool>,
    registry: Arc<AssetCollectRegistry>,
    task_id: String,
    cancel_flag: Arc<AtomicBool>,
    options: super::host_collide::HostCollideOptions,
    scope: Option<crate::scope::ScopePolicy>,
    project_id: Option<String>,
    session_id: Option<String>,
    last_total: Arc<AtomicUsize>,
) {
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    if registry.mark_running(&task_id, "正在进行 HOST 碰撞").is_none() {
        return;
    }
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    let progress_registry = Arc::clone(&registry);
    let progress_task_id = task_id.clone();
    let progress_total = Arc::clone(&last_total);
    let progress: super::host_collide::HostCollideProgressCallback =
        Arc::new(move |p: super::host_collide::HostCollideProgress| {
            progress_total.store(p.total.max(p.done), Ordering::SeqCst);
            progress_registry.update_progress(&progress_task_id, p.done, p.total, &p.message);
        });
    let ctx = super::host_collide::HostCollideContext {
        assets: pool.assets_store(),
        policy: pool.policy_config(),
        scope,
        project_id,
        session_id,
    };
    let result = super::host_collide::run_host_collide(ctx, options, Some(progress)).await;
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    match result {
        Ok(res) if res.cancelled => registry.mark_cancelled_if_active(&task_id),
        Ok(res) => {
            let total = last_total.load(Ordering::SeqCst).max(res.requests_sent).max(1);
            registry.complete_if_active_with_message(&task_id, total, "HOST 碰撞完成");
        }
        Err(err) => {
            registry.fail_if_active(
                &task_id,
                format!("HOST 碰撞失败：{err}"),
                "HOST 碰撞失败",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AssetCollectProgress, AssetCollectRegistry, AssetCollectStatus, AssetCollectTask,
    };
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::assets::{
        AssetDraft, AssetKind, AssetSource, AssetSourceRecord, AssetStore, AssetStoreConfig,
        DomainCandidate, DomainSource, DomainSourceContext,
    };
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use crate::web::{WebState, router as web_router};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::Value;
    use std::ffi::OsString;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;
    use tower::ServiceExt;

    fn make_state(dir: &TempDir) -> (Arc<WebState>, Arc<AssetStore>, Router, String, String) {
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            // Local mock HTTP servers listen on loopback; tests that exercise the real
            // outbound path (HOST collision) need the test policy to allow loopback.
            browser_block_private: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let store = Arc::new(
            AssetStore::new(AssetStoreConfig::default())
                .with_persist_path(dir.path().join("assets-data").join("assets.jsonl")),
        );
        assert!(state.browser_pool.install_assets_store(Arc::clone(&store)));
        let cwd = dir.path().to_string_lossy().into_owned();
        let proj_a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Assets A".into(),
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
                name: "Assets B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        let app = web_router(Arc::clone(&state));
        (state, store, app, proj_a, proj_b)
    }

    fn seed(store: &AssetStore, kind: AssetKind, value: &str, project: Option<&str>, session: Option<&str>) -> u64 {
        let mut draft = AssetDraft::new(
            kind,
            value,
            AssetSourceRecord::new(AssetSource::Dns, Some("test".to_string()), "seed"),
        );
        draft.project_id = project.map(str::to_string);
        draft.session_id = session.map(str::to_string);
        store.upsert(draft).unwrap().id
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", String::from_utf8_lossy(&bytes)));
        (status, v)
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn delete(uri: &str) -> Request<Body> {
        Request::builder().method("DELETE").uri(uri).body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn assets_list_summary_and_detail_enforce_filters_and_scope() {
        let dir = TempDir::new("assets-http-list");
        let (_state, store, app, proj_a, proj_b) = make_state(&dir);
        let a_domain = seed(&store, AssetKind::Domain, "a.example.test", Some(&proj_a), Some("s1"));
        seed(&store, AssetKind::Subdomain, "api.example.test", Some(&proj_a), Some("s1"));
        let c_domain = seed(&store, AssetKind::Domain, "c.example.test", Some(&proj_b), Some("s2"));
        let unassigned_ip = seed(&store, AssetKind::Ip, "1.1.1.1", None, Some("s1"));

        // No filter: everything, newest first, paginated.
        let (st, v) = send(&app, get("/api/assets?limit=2&offset=0")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 4);
        assert_eq!(v["assets"].as_array().unwrap().len(), 2);
        assert_eq!(v["has_more"], true);
        let (st, v2) = send(&app, get("/api/assets?limit=2&offset=2")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v2["assets"].as_array().unwrap().len(), 2);
        assert_eq!(v2["has_more"], false);

        // Project / session / kind / q filters.
        let (st, v) = send(&app, get(&format!("/api/assets?project_id={proj_a}"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 2);
        let (st, v) = send(&app, get(&format!("/api/assets?project_id={proj_a}&kind=domain"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1);
        assert_eq!(v["assets"][0]["value"], "a.example.test");
        let (st, v) = send(&app, get("/api/assets?session_id=s2")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1);
        assert_eq!(v["assets"][0]["value"], "c.example.test");
        let (st, v) = send(&app, get("/api/assets?q=API.EXAMPLE")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1);
        let (st, v) = send(&app, get(&format!("/api/assets?unassigned=true&project_id={proj_b}"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1, "unassigned takes precedence over project_id");
        assert_eq!(v["assets"][0]["value"], "1.1.1.1");

        // Summary counts (all known kinds present).
        let (st, v) = send(&app, get(&format!("/api/assets/summary?project_id={proj_a}"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true);
        assert_eq!(v["total"], 2);
        assert_eq!(v["by_kind"]["domain"], 1);
        assert_eq!(v["by_kind"]["subdomain"], 1);
        assert_eq!(v["by_kind"]["ip"], 0);
        assert_eq!(v["by_kind"].as_object().unwrap().len(), 10);

        // Detail includes provenance; scope mismatch answers the same 404 as unknown ids.
        let (st, v) = send(&app, get(&format!("/api/assets/{a_domain}"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["value"], "a.example.test");
        assert_eq!(v["sources"][0]["source"], "dns");
        let (st, v) = send(&app, get(&format!("/api/assets/{a_domain}?project_id={proj_a}"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (st, v) = send(&app, get(&format!("/api/assets/{a_domain}?project_id={proj_b}"))).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{v}");
        assert_eq!(v["error"], "asset not found");
        let (st, _) = send(&app, get(&format!("/api/assets/{c_domain}?session_id=s1"))).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _) = send(&app, get(&format!("/api/assets/{unassigned_ip}?unassigned=true"))).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = send(&app, get("/api/assets/999999")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _) = send(&app, get("/api/assets/not-a-number")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Invalid query values -> 400.
        for uri in [
            "/api/assets?kind=bogus",
            "/api/assets?unassigned=maybe",
            "/api/assets?limit=abc",
            "/api/assets?offset=-1",
            "/api/assets/summary?unassigned=maybe",
        ] {
            let (st, v) = send(&app, get(uri)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}: {v}");
        }
    }

    #[tokio::test]
    async fn assets_clear_requires_explicit_scope_and_deletes_only_matching() {
        let dir = TempDir::new("assets-http-clear");
        let (_state, store, app, proj_a, proj_b) = make_state(&dir);
        seed(&store, AssetKind::Domain, "a.example.test", Some(&proj_a), Some("s1"));
        seed(&store, AssetKind::Subdomain, "api.example.test", Some(&proj_a), Some("s1"));
        seed(&store, AssetKind::Domain, "c.example.test", Some(&proj_b), Some("s2"));
        assert_eq!(store.len(), 3);

        // Missing scope -> 400, nothing cleared.
        for uri in ["/api/assets", "/api/assets?all=false", "/api/assets?project_id=%20"] {
            let (st, v) = send(&app, delete(uri)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}: {v}");
            assert!(v["error"].as_str().unwrap_or("").contains("refusing to delete"), "{v}");
        }
        assert_eq!(store.len(), 3);
        // all=true combined with scope filters -> 400.
        let (st, v) = send(&app, delete(&format!("/api/assets?all=true&project_id={proj_a}"))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("cannot be combined"), "{v}");
        // Unknown project / invalid session id -> 400.
        let (st, _) = send(&app, delete("/api/assets?project_id=no-such-project")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = send(&app, delete("/api/assets?session_id=bad%20id")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(store.len(), 3);

        // Scoped delete removes only that project's assets.
        let (st, v) = send(&app, delete(&format!("/api/assets?project_id={proj_a}"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true);
        assert_eq!(v["deleted"], 2);
        assert_eq!(store.len(), 1);
        // all=true alone clears everything else.
        let (st, v) = send(&app, delete("/api/assets?all=true")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 1);
        assert_eq!(store.len(), 0);
    }

    async fn next_sse_json(body: &mut Body) -> Value {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut raw = String::new();
            loop {
                let frame = body.frame().await.expect("stream ended").expect("frame ok");
                let bytes = frame.into_data().map(|d| d.to_vec()).unwrap_or_default();
                raw.push_str(&String::from_utf8_lossy(&bytes));
                while let Some(pos) = raw.find("\n\n") {
                    let chunk = raw[..pos].to_string();
                    raw = raw[pos + 2..].to_string();
                    let data: Vec<String> = chunk
                        .lines()
                        .filter_map(|l| l.strip_prefix("data:").map(|s| s.trim_start().to_string()))
                        .collect();
                    if !data.is_empty() {
                        return serde_json::from_str(&data.join("\n")).expect("SSE JSON");
                    }
                }
            }
        })
        .await
        .expect("SSE frame within timeout")
    }

    #[tokio::test]
    async fn assets_stream_sends_hello_and_filters_events_by_scope() {
        let dir = TempDir::new("assets-http-stream");
        let (state, store, app, proj_a, proj_b) = make_state(&dir);
        let res = app
            .clone()
            .oneshot(get(&format!("/api/assets/stream?project_id={proj_a}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let mut body = res.into_body();
        let hello = next_sse_json(&mut body).await;
        assert_eq!(hello["type"], "asset");
        assert_eq!(hello["action"], "hello");

        // Event for another project is filtered out; event for the subscribed project arrives.
        seed(&store, AssetKind::Domain, "other.example.test", Some(&proj_b), Some("s2"));
        seed(&store, AssetKind::Domain, "mine.example.test", Some(&proj_a), Some("s1"));
        let frame = next_sse_json(&mut body).await;
        assert_eq!(frame["action"], "new", "{frame}");
        assert_eq!(frame["asset"]["value"], "mine.example.test", "{frame}");
        assert_eq!(frame["asset"]["project_id"], proj_a.as_str());
        let _ = state;
    }

    // -----------------------------------------------------------------------
    // Asset collection task / provider status tests
    // -----------------------------------------------------------------------

    pub(super) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvRestore {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvRestore {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            // SAFETY: tests hold ENV_LOCK while mutating process environment variables.
            unsafe { std::env::set_var(key, value) };
            Self { key, previous }
        }

        fn remove(key: &'static str) -> Self {
            let previous = std::env::var_os(key);
            // SAFETY: tests hold ENV_LOCK while mutating process environment variables.
            unsafe { std::env::remove_var(key) };
            Self { key, previous }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            // SAFETY: tests hold ENV_LOCK until after the guard drops.
            match &self.previous {
                Some(value) => unsafe { std::env::set_var(self.key, value) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    struct MockDns {
        addr: std::net::SocketAddr,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockDns {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    /// Minimal local UDP DNS server: answers every query with NOERROR and no records so
    /// collection never touches a real resolver.
    async fn start_mock_dns() -> MockDns {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else { break };
                if n < 12 {
                    continue;
                }
                let mut idx = 12usize;
                while idx < n && buf[idx] != 0 {
                    idx += 1 + buf[idx] as usize;
                }
                if idx >= n || idx + 5 > n {
                    continue;
                }
                let qend = idx + 5;
                let mut response = Vec::with_capacity(qend);
                response.extend_from_slice(&buf[..2]);
                response.extend_from_slice(&[0x81, 0x80]);
                response.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
                response.extend_from_slice(&buf[12..qend]);
                let _ = socket.send_to(&response, peer).await;
            }
        });
        MockDns { addr, handle }
    }

    struct ScriptedDomainSource {
        id: String,
        delay: Duration,
        consume_budget: bool,
    }

    #[async_trait::async_trait]
    impl DomainSource for ScriptedDomainSource {
        fn id(&self) -> &str {
            &self.id
        }

        fn label(&self) -> &str {
            "脚本化测试来源"
        }

        async fn collect(&self, ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
            if self.consume_budget {
                while ctx.try_consume_query() {}
            }
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if self.consume_budget {
                return Ok(Vec::new());
            }
            Ok(vec![DomainCandidate::new(
                format!("sub.{}", ctx.target_domain),
                AssetSource::Dns,
            )])
        }
    }

    fn register_fake_source(
        guard: &mut crate::assets::test_support::DomainSourceTestGuard,
        label: &str,
        delay: Duration,
        consume_budget: bool,
    ) -> String {
        let id = format!("fake-{label}-{}", uuid::Uuid::new_v4().simple());
        guard.register(Arc::new(ScriptedDomainSource {
            id: id.clone(),
            delay,
            consume_budget,
        }))
    }

    fn post_json(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn post_empty(uri: &str) -> Request<Body> {
        Request::builder().method("POST").uri(uri).body(Body::empty()).unwrap()
    }

    async fn send_raw(app: &Router, req: Request<Body>) -> (StatusCode, Value, String) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let value: Value = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): {text}"));
        (status, value, text)
    }

    async fn wait_task_terminal(app: &Router, id: &str, scope_query: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let uri = format!("/api/assets/collect/domain/{id}?{scope_query}");
                let (st, v, _) = send_raw(app, get(&uri)).await;
                assert_eq!(st, StatusCode::OK, "{uri}: {v}");
                let status = v["status"].as_str().unwrap_or("");
                if matches!(status, "completed" | "failed" | "cancelled") {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("collect task did not reach a terminal state in time")
    }

    fn save_session(state: &Arc<WebState>, session_id: &str, project_id: &str) {
        let mut meta = crate::session_meta::SessionMeta::fresh(
            session_id,
            "collect-test",
            state.cwd.to_string_lossy().into_owned(),
        );
        meta.project_id = Some(project_id.to_string());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }

    #[tokio::test]
    async fn domain_collect_routes_validate_scope_ownership_and_complete() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("domain-collect-routes").await;
        let dns = start_mock_dns().await;
        let _dns_env = EnvRestore::set("OXSY_DNS_SERVER", &dns.addr.to_string());
        let _rate_env = EnvRestore::remove("OXSY_ASSET_RATE_PER_SEC");

        let dir = TempDir::new("assets-collect-http-complete");
        let (state, _store, app, proj_a, proj_b) = make_state(&dir);
        super::write_project_asset_rate_settings(dir.path(), 1_000);
        save_session(&state, "sess-a", &proj_a);
        save_session(&state, "sess-b", &proj_b);
        let source_id = register_fake_source(&mut sources_guard, "complete", Duration::ZERO, false);

        // No ownership scope -> 400.
        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({"domain": "example.test", "sources": [source_id]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("project_id"), "{v}");

        // Invalid domain -> 400.
        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({
                    "domain": "not a domain",
                    "sources": [source_id],
                    "project_id": proj_a
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        // Session belongs to another project -> 403.
        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({
                    "domain": "example.test",
                    "sources": [source_id],
                    "project_id": proj_a,
                    "session_id": "sess-b"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("sess-b"), "{v}");

        // Valid task starts in the background and returns a snapshot immediately.
        let (st, started, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({
                    "domain": "Example.Test.",
                    "sources": [source_id],
                    "status_probe": false,
                    "whois": false,
                    "project_id": proj_a,
                    "session_id": "sess-a"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().expect("task id").to_string();
        assert!(!task_id.is_empty());
        assert_eq!(started["domain"], "example.test");
        assert!(matches!(started["status"].as_str(), Some("pending" | "running")), "{started}");
        assert!(started["created_at"].as_u64().unwrap_or(0) > 0);
        assert!(started["updated_at"].as_u64().unwrap_or(0) > 0);
        assert!(started["error"].is_null(), "{started}");
        let progress = started["progress"].as_object().expect("progress object");
        for key in ["done", "total", "percent", "message"] {
            assert!(progress.contains_key(key), "progress missing {key}: {started}");
        }
        assert!(started["progress"]["total"].as_u64().unwrap_or(0) >= 1, "{started}");
        assert!(
            started.get("candidates").is_none(),
            "non-due-diligence task must not include candidates: {started}"
        );

        // GET requires an ownership scope, and out-of-scope queries answer 404.
        let (st, v, _) = send_raw(
            &app,
            get(&format!("/api/assets/collect/domain/{task_id}")),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v, _) = send_raw(
            &app,
            get(&format!("/api/assets/collect/domain/{task_id}?project_id={proj_b}")),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{v}");
        assert_eq!(v["error"], "task not found");
        let (st, _, _) = send_raw(
            &app,
            get(&format!("/api/assets/collect/domain/{task_id}?session_id=sess-b")),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        // Conflicting session/project scope on query -> 403.
        let (st, v, _) = send_raw(
            &app,
            get(&format!(
                "/api/assets/collect/domain/{task_id}?project_id={proj_b}&session_id=sess-a"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        let (st, _, _) = send_raw(
            &app,
            get(&format!("/api/assets/collect/domain/unknown-task?project_id={proj_a}")),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // The task completes; final progress has done == total and percent == 100.
        let done = wait_task_terminal(&app, &task_id, &format!("project_id={proj_a}")).await;
        assert_eq!(done["status"], "completed", "{done}");
        assert!(done["error"].is_null(), "{done}");
        let done_n = done["progress"]["done"].as_u64().unwrap();
        let total_n = done["progress"]["total"].as_u64().unwrap();
        assert_eq!(done_n, total_n, "{done}");
        assert_eq!(done["progress"]["percent"], 100, "{done}");
        assert!(
            done["progress"]["message"]
                .as_str()
                .is_some_and(|m| !m.is_empty() && m.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))),
            "{done}"
        );
        // Project-only and session-only queries both resolve the same task.
        let (st, _, _) = send_raw(
            &app,
            get(&format!("/api/assets/collect/domain/{task_id}?session_id=sess-a")),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = send_raw(
            &app,
            get(&format!(
                "/api/assets/collect/domain/{task_id}?project_id={proj_a}&session_id=sess-a"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        // Collected domains are written to the asset store with the task's ownership.
        let (st, assets, _) = send_raw(&app, get(&format!("/api/assets?project_id={proj_a}"))).await;
        assert_eq!(st, StatusCode::OK, "{assets}");
        assert!(
            assets["assets"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["value"] == "example.test"
                    && a["kind"] == "domain"
                    && a["project_id"] == proj_a.as_str()
                    && a["session_id"] == "sess-a"),
            "{assets}"
        );

        // A project-only task is not visible through a session scope.
        let (st, project_only, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({
                    "domain": "example.test",
                    "sources": [source_id],
                    "status_probe": false,
                    "whois": false,
                    "project_id": proj_a
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{project_only}");
        let project_task_id = project_only["id"].as_str().unwrap().to_string();
        let (st, _, _) = send_raw(
            &app,
            get(&format!(
                "/api/assets/collect/domain/{project_task_id}?session_id=sess-a"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn domain_collect_task_cancel_stays_cancelled() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("domain-collect-cancel").await;
        let dns = start_mock_dns().await;
        let _dns_env = EnvRestore::set("OXSY_DNS_SERVER", &dns.addr.to_string());
        let _rate_env = EnvRestore::remove("OXSY_ASSET_RATE_PER_SEC");

        let dir = TempDir::new("assets-collect-http-cancel");
        let (_state, _store, app, proj_a, proj_b) = make_state(&dir);
        super::write_project_asset_rate_settings(dir.path(), 1_000);
        let source_id = register_fake_source(&mut sources_guard, "slow", Duration::from_millis(400), false);

        let (st, started, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({
                    "domain": "cancel.test",
                    "sources": [source_id],
                    "status_probe": false,
                    "whois": false,
                    "project_id": proj_a
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().unwrap().to_string();

        // Wait until the runner is inside the slow source.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (_, v, _) = send_raw(
                    &app,
                    get(&format!("/api/assets/collect/domain/{task_id}?project_id={proj_a}")),
                )
                .await;
                if v["status"] == "running" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("task never reached running state");

        // Cancel requires scope and ownership (wrong project -> 404, missing -> 400).
        let (st, _, _) = send_raw(
            &app,
            post_empty(&format!("/api/assets/collect/domain/{task_id}/cancel")),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = send_raw(
            &app,
            post_empty(&format!(
                "/api/assets/collect/domain/{task_id}/cancel?project_id={proj_b}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, cancelled, _) = send_raw(
            &app,
            post_empty(&format!(
                "/api/assets/collect/domain/{task_id}/cancel?project_id={proj_a}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cancelled}");
        assert_eq!(cancelled["status"], "cancelled", "{cancelled}");
        assert_eq!(cancelled["id"], task_id.as_str());

        // Let the slow source finish and verify the runner does not overwrite the cancellation.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let (st, after, _) = send_raw(
            &app,
            get(&format!("/api/assets/collect/domain/{task_id}?project_id={proj_a}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(after["status"], "cancelled", "{after}");
        assert!(after["error"].is_null(), "{after}");
    }

    #[tokio::test]
    async fn domain_collect_task_fails_when_query_budget_is_exhausted() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dns = start_mock_dns().await;
        let _dns_env = EnvRestore::set("OXSY_DNS_SERVER", &dns.addr.to_string());
        let _rate_env = EnvRestore::remove("OXSY_ASSET_RATE_PER_SEC");

        let dir = TempDir::new("assets-collect-http-budget");
        let (_state, _store, app, proj_a, _proj_b) = make_state(&dir);
        super::write_project_asset_rate_settings(dir.path(), 1_000);
        let source_id = register_fake_source(&mut sources_guard, "budget", Duration::ZERO, true);

        let (st, started, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({
                    "domain": "budget.test",
                    "sources": [source_id],
                    "status_probe": false,
                    "whois": false,
                    "project_id": proj_a
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().unwrap().to_string();
        let done = wait_task_terminal(&app, &task_id, &format!("project_id={proj_a}")).await;
        assert_eq!(done["status"], "failed", "{done}");
        let error = done["error"].as_str().unwrap_or("");
        assert!(error.contains("需要用户确认"), "{done}");
        assert!(error.contains("100"), "error should name the query budget: {done}");
        assert!(done["progress"]["percent"].as_u64().unwrap_or(0) <= 100);
    }

    fn clear_ce_key_env() -> Vec<EnvRestore> {
        [
            "OXSY_FOFA_KEY",
            "FOFA_KEY",
            "OXSY_QUAKE_KEY",
            "QUAKE_KEY",
            "OXSY_YINGTU_KEY",
            "YINGTU_KEY",
            "OXSY_SHODAN_KEY",
            "SHODAN_KEY",
            "FN_API_KEY",
        ]
        .into_iter()
        .map(EnvRestore::remove)
        .collect()
    }

    #[tokio::test]
    async fn providers_status_rereads_config_hot_add_delete_and_corrupt() {
        use crate::assets::ce_sources::test_support::{settings_json_with_key, write_settings_file};

        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _oxsy_lock = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        let dir = TempDir::new("assets-providers-hot");
        let _home = EnvRestore::set("OXSY_HOME", &dir.path().join("oxsy-home").to_string_lossy());
        let _env_guards = clear_ce_key_env();
        let (state, _store, app, _proj_a, _proj_b) = make_state(&dir);
        let project_settings = dir.path().join(".0xsy").join("settings.json");

        // Initially unconfigured with no config errors.
        let (st, v, _) = send_raw(&app, get("/api/assets/providers/status")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let providers = v["providers"].as_array().expect("providers array");
        assert_eq!(providers.len(), 5, "{v}");
        assert!(
            providers[..4]
                .iter()
                .all(|p| p["configured"] == false && p["config_error"].is_null()),
            "{v}"
        );
        assert_eq!(providers[4]["configured"], false, "{v}");
        // Fengniao uses the company module's placeholder-aware parser: the literal
        // `YOUR_API_KEY` placeholder means "not configured".
        {
            let _placeholder = EnvRestore::set("FN_API_KEY", "YOUR_API_KEY");
            let (st, v, _) = send_raw(&app, get("/api/assets/providers/status")).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            assert_eq!(v["providers"][4]["configured"], false, "{v}");
        }

        // Adding a key while the server is running takes effect on the next request.
        let key1 = "SENTINEL_HOT_FOFA_KEY_1a2b3c4d";
        write_settings_file(&project_settings, &settings_json_with_key("fofa_key", key1));
        let (st, v, text) = send_raw(&app, get("/api/assets/providers/status")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["providers"][0]["key"], "fofa");
        assert_eq!(v["providers"][0]["configured"], true, "{v}");
        assert!(
            v["providers"].as_array().unwrap()[..4]
                .iter()
                .all(|p| p["config_error"].is_null()),
            "{v}"
        );
        assert!(!text.contains(key1), "{text}");

        // Corrupted settings file: still 200 with the CE module's explanation, no crash/leak.
        write_settings_file(&project_settings, "{broken");
        let (st, v, text) = send_raw(&app, get("/api/assets/providers/status")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let err = v["providers"][0]["config_error"]
            .as_str()
            .expect("config_error on corruption");
        assert!(err.contains("配置读取失败"), "{err}");
        assert_eq!(
            v["providers"][0]["configured"], true,
            "CE module falls back to the last good key: {v}"
        );
        assert!(!text.contains(key1), "{text}");
        assert!(!text.contains("SENTINEL"), "{text}");

        // Deleting the key takes effect immediately and clears the config error.
        write_settings_file(&project_settings, "{}");
        let (st, v, _) = send_raw(&app, get("/api/assets/providers/status")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["providers"][0]["configured"], false, "{v}");
        assert!(
            v["providers"].as_array().unwrap()[..4]
                .iter()
                .all(|p| p["config_error"].is_null()),
            "{v}"
        );

        // Another platform's key added later is also picked up immediately.
        let key2 = "SENTINEL_HOT_SHODAN_KEY_9f8e7d6c";
        write_settings_file(&project_settings, &settings_json_with_key("shodan_key", key2));
        let (st, v, text) = send_raw(&app, get("/api/assets/providers/status")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let configured: Vec<bool> = v["providers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["configured"] == true)
            .collect();
        assert_eq!(configured, vec![false, false, false, true, false], "{v}");
        assert!(!text.contains(key2), "{text}");
        let _ = state;
    }

    #[tokio::test]
    async fn providers_status_uses_module_labels_and_never_leaks_credentials() {
        use crate::assets::ce_sources::test_support::write_settings_file;

        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _oxsy_lock = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        let dir = TempDir::new("assets-providers-secrets");
        let _home = EnvRestore::set("OXSY_HOME", &dir.path().join("oxsy-home").to_string_lossy());
        let _env_guards = clear_ce_key_env();
        let (state, _store, app, _proj_a, _proj_b) = make_state(&dir);
        let project_settings = dir.path().join(".0xsy").join("settings.json");

        let secrets = [
            "SENTINEL_FOFA_CREDENTIAL_7f3a9c1d2b",
            "SENTINEL_QUAKE_CREDENTIAL_4e8b0d6a1f",
            "SENTINEL_YINGTU_CREDENTIAL_2c9d5e7f8a",
            "SENTINEL_SHODAN_CREDENTIAL_6a1b3c5d7e",
            "SENTINEL_FENGNIAO_CREDENTIAL_9d2e4f6a8b",
        ];
        write_settings_file(
            &project_settings,
            &serde_json::json!({
                "fofa_key": secrets[0],
                "quake_key": secrets[1],
                "yingtu_key": secrets[2],
                "shodan_key": secrets[3]
            })
            .to_string(),
        );
        let _fn_env = EnvRestore::set("FN_API_KEY", secrets[4]);

        let (st, v, text) = send_raw(&app, get("/api/assets/providers/status")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let providers = v["providers"].as_array().expect("providers array");
        let keys: Vec<&str> = providers
            .iter()
            .map(|p| p["key"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(keys, vec!["fofa", "quake", "yingtu", "shodan", "fengniao"]);
        let labels: Vec<&str> = providers
            .iter()
            .map(|p| p["label"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(
            labels,
            vec!["FOFA", "360 Quake", "鹰图（Hunter）", "Shodan", "风鸟企业信息"]
        );
        for p in providers {
            let obj = p.as_object().expect("provider object");
            let mut field_names: Vec<&str> = obj.keys().map(String::as_str).collect();
            field_names.sort_unstable();
            assert_eq!(
                field_names,
                vec!["config_error", "configured", "key", "label"],
                "{p}"
            );
            assert_eq!(p["configured"], true, "{p}");
            assert!(p["config_error"].is_null(), "{p}");
        }
        for secret in secrets {
            assert!(!text.contains(secret), "provider status leaked a credential: {text}");
            let len = secret.len().to_string();
            assert!(
                !text.contains(&format!("\"length\":{len}"))
                    && !text.contains(&format!("\"len\":{len}"))
                    && !text.contains(&format!("\"value_length\":{len}")),
                "provider status leaked a credential length: {text}"
            );
        }
        assert!(!text.contains("SENTINEL"), "{text}");
        let _ = state;
    }

    /// The domain sources used by background collection tasks are the dynamically reading CE
    /// wrappers (not a startup snapshot): key changes on disk take effect for later checks.
    #[tokio::test]
    async fn registered_ce_domain_source_rereads_config_for_tasks() {
        use crate::assets::ce_sources::test_support::{settings_json_with_key, write_settings_file};

        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _oxsy_lock = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        let dir = TempDir::new("assets-providers-task-dynamic");
        let home = dir.path().join("oxsy-home");
        let _home = EnvRestore::set("OXSY_HOME", &home.to_string_lossy());
        let _env_guards = clear_ce_key_env();
        let user_settings = home.join("settings.json");
        // Ensure the CE adapters are registered by the same hook the collector uses.
        let fofa = crate::assets::all_domain_sources()
            .into_iter()
            .find(|s| s.id() == "fofa")
            .expect("registered fofa domain source");
        assert!(!fofa.configured(), "no key configured yet");
        let key = "SENTINEL_TASK_FOFA_KEY_5a6b7c8d";
        write_settings_file(&user_settings, &settings_json_with_key("fofa_key", key));
        assert!(fofa.configured(), "registered source must re-read the current config");
        write_settings_file(&user_settings, "{}");
        assert!(!fofa.configured(), "deleting the key must take effect without restart");
    }

    #[test]
    fn collect_task_registry_marks_unfinished_tasks_failed_after_restart() {
        let dir = TempDir::new("assets-collect-restart");
        let path = dir.path().join("asset_collect_tasks.json");
        let make_task = |id: &str| AssetCollectTask {
            id: id.to_string(),
            status: AssetCollectStatus::Pending,
            progress: AssetCollectProgress::new(5, "等待开始"),
            domain: "restart.test".to_string(),
            error: None,
            created_at: 1,
            updated_at: 1,
            project_id: Some("proj-a".to_string()),
            session_id: None,
            sources: vec!["fake".to_string()],
            status_probe: false,
            whois: false,
            kind: "domain_collect".to_string(),
            candidates: None,
            steps: None,
            logs: None,
        };
        {
            let registry = AssetCollectRegistry::load(path.clone());
            registry.insert(make_task("pending-task"), Arc::new(AtomicBool::new(false)));
            registry.insert(make_task("running-task"), Arc::new(AtomicBool::new(false)));
            assert!(registry.mark_running("running-task", "正在收集域名").is_some());
            registry.insert(make_task("done-task"), Arc::new(AtomicBool::new(false)));
            registry.complete_if_active("done-task", 5);
        }
        let restored = AssetCollectRegistry::load(path);
        let pending = restored.get("pending-task").expect("pending task persisted");
        assert_eq!(pending.status, AssetCollectStatus::Failed);
        assert_eq!(pending.error.as_deref(), Some("服务重启，任务中断"));
        assert_eq!(pending.progress.message, "服务重启，任务中断");
        let running = restored.get("running-task").expect("running task persisted");
        assert_eq!(running.status, AssetCollectStatus::Failed);
        assert_eq!(running.error.as_deref(), Some("服务重启，任务中断"));
        let done = restored.get("done-task").expect("completed task persisted");
        assert_eq!(done.status, AssetCollectStatus::Completed);
        assert_eq!(done.progress.done, 5);
        assert_eq!(done.progress.percent, 100);
        assert!(done.error.is_none());
    }

    #[test]
    fn persisted_tasks_without_candidates_field_load_as_no_candidates() {
        let dir = TempDir::new("assets-collect-legacy-task");
        let path = dir.path().join("asset_collect_tasks.json");
        let legacy = serde_json::json!({
            "version": 1,
            "tasks": [{
                "id": "legacy-task",
                "status": "completed",
                "progress": {"done": 1, "total": 1, "percent": 100, "message": "done"},
                "domain": "legacy.test",
                "error": null,
                "created_at": 1,
                "updated_at": 1
            }]
        });
        std::fs::write(&path, legacy.to_string()).unwrap();
        let registry = AssetCollectRegistry::load(path);
        let task = registry.get("legacy-task").expect("legacy task loaded");
        assert!(task.candidates.is_none());
        let snapshot = task.snapshot_json();
        assert!(
            snapshot.get("candidates").is_none(),
            "legacy record must not gain a candidates field: {snapshot}"
        );
    }

    #[test]
    fn background_task_rate_rereads_settings_file_on_each_resolution() {
        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _rate_env = EnvRestore::remove("OXSY_ASSET_RATE_PER_SEC");
        let dir = TempDir::new("assets-http-rate-dynamic");
        let (state, _store, _app, _proj_a, _proj_b) = make_state(&dir);
        super::write_project_asset_rate_settings(dir.path(), 33);
        assert_eq!(super::resolved_asset_rate_per_sec(&state), 33.0);
        super::write_project_asset_rate_settings(dir.path(), 47);
        assert_eq!(super::resolved_asset_rate_per_sec(&state), 47.0);
        std::fs::remove_file(dir.path().join(".0xsy").join("settings.json")).unwrap();
        assert_eq!(
            super::resolved_asset_rate_per_sec(&state),
            super::super::DEFAULT_RATE_LIMIT_PER_SEC
        );
    }

    #[tokio::test]
    async fn domain_collect_session_only_requires_existing_session() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("domain-collect-session-only").await;
        let dns = start_mock_dns().await;
        let _dns_env = EnvRestore::set("OXSY_DNS_SERVER", &dns.addr.to_string());
        let _rate_env = EnvRestore::remove("OXSY_ASSET_RATE_PER_SEC");
        let dir = TempDir::new("assets-collect-session-only");
        let (state, _store, app, proj_a, _proj_b) = make_state(&dir);
        super::write_project_asset_rate_settings(dir.path(), 1_000);
        save_session(&state, "sess-a", &proj_a);
        let source_id = register_fake_source(&mut sources_guard, "session-only", Duration::ZERO, false);

        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({
                    "domain": "example.test",
                    "sources": [source_id],
                    "status_probe": false,
                    "whois": false,
                    "session_id": "sess-missing"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"].as_str().unwrap_or("").contains("unknown session_id"),
            "{v}"
        );

        let (st, started, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({
                    "domain": "example.test",
                    "sources": [source_id],
                    "status_probe": false,
                    "whois": false,
                    "session_id": "sess-a"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().unwrap().to_string();
        let done = wait_task_terminal(&app, &task_id, "session_id=sess-a").await;
        assert_eq!(done["status"], "completed", "{done}");
    }

    #[tokio::test]
    async fn domain_brute_session_only_start_requires_existing_session() {
        let dir = TempDir::new("assets-brute-session-only");
        let (_state, _store, app, _proj_a, _proj_b) = make_state(&dir);
        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/brute/domain",
                serde_json::json!({
                    "domain": "example.test",
                    "sources": ["builtin"],
                    "status_probe": false,
                    "session_id": "sess-missing"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"].as_str().unwrap_or("").contains("unknown session_id"),
            "{v}"
        );
    }

    #[tokio::test]
    async fn host_collide_session_only_start_requires_existing_session() {
        let dir = TempDir::new("assets-host-session-only");
        let (_state, _store, app, _proj_a, _proj_b) = make_state(&dir);
        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collide/host",
                serde_json::json!({
                    "targets": ["127.0.0.1"],
                    "session_id": "sess-missing"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"].as_str().unwrap_or("").contains("unknown session_id"),
            "{v}"
        );
    }

    #[tokio::test]
    async fn port_scan_session_only_start_requires_existing_session() {
        let dir = TempDir::new("assets-port-session-only");
        let (_state, _store, app, _proj_a, _proj_b) = make_state(&dir);
        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/scan/port",
                serde_json::json!({
                    "mode": "verify",
                    "targets": ["127.0.0.1"],
                    "session_id": "sess-missing"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"].as_str().unwrap_or("").contains("unknown session_id"),
            "{v}"
        );
    }

    #[tokio::test]
    async fn domain_collect_progress_tracks_selected_sources_only() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("domain-collect-progress").await;
        let dns = start_mock_dns().await;
        let _dns_env = EnvRestore::set("OXSY_DNS_SERVER", &dns.addr.to_string());
        let _rate_env = EnvRestore::remove("OXSY_ASSET_RATE_PER_SEC");
        let dir = TempDir::new("assets-collect-progress");
        let (_state, _store, app, proj_a, _proj_b) = make_state(&dir);
        super::write_project_asset_rate_settings(dir.path(), 1_000);
        let source_a =
            register_fake_source(&mut sources_guard, "progress-a", Duration::from_millis(300), false);
        let source_b =
            register_fake_source(&mut sources_guard, "progress-b", Duration::from_millis(300), false);

        let (st, started, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collect/domain",
                serde_json::json!({
                    "domain": "progress.test",
                    "sources": [source_a, source_b],
                    "status_probe": false,
                    "whois": false,
                    "project_id": proj_a
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        assert_eq!(started["progress"]["total"], 2, "{started}");
        let task_id = started["id"].as_str().unwrap().to_string();

        let mut saw_half = false;
        let terminal = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let (st, v, _) = send_raw(
                    &app,
                    get(&format!("/api/assets/collect/domain/{task_id}?project_id={proj_a}")),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{v}");
                assert_eq!(v["progress"]["total"], 2, "selected sources only: {v}");
                if v["progress"]["done"] == 1 && v["progress"]["percent"] == 50 {
                    saw_half = true;
                }
                if matches!(
                    v["status"].as_str(),
                    Some("completed" | "failed" | "cancelled")
                ) {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("task did not finish in time");
        assert_eq!(terminal["status"], "completed", "{terminal}");
        assert!(saw_half, "progress must update per completed source: {terminal}");
        assert_eq!(terminal["progress"]["done"], 2, "{terminal}");
        assert_eq!(terminal["progress"]["percent"], 100, "{terminal}");
    }

    #[tokio::test]
    async fn host_collide_route_runs_task_and_writes_virtual_host_assets() {
        use axum::response::IntoResponse;
        let _env_lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _rate_env = EnvRestore::remove("OXSY_ASSET_RATE_PER_SEC");
        let dir = TempDir::new("assets-host-collide-http");
        let (_state, store, app, proj_a, proj_b) = make_state(&dir);
        super::write_project_asset_rate_settings(dir.path(), 1_000);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = axum::Router::new().fallback(
            |_method: axum::http::Method,
             _uri: axum::http::Uri,
             headers: axum::http::HeaderMap| async move {
                let host = headers
                    .get(axum::http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if host.split(':').next() == Some("vhost.test") {
                    (StatusCode::FORBIDDEN, "<title>Secret</title>auth required")
                        .into_response()
                } else {
                    (StatusCode::OK, "<title>Default</title>default").into_response()
                }
            },
        );
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, server).await;
        });
        let port = addr.port();
        let valid_body = serde_json::json!({
            "targets": ["127.0.0.1"],
            "hosts": ["vhost.test"],
            "ports": [port],
            "paths": ["/"],
            "max_requests": 200,
            "timeout_ms": 2_000,
            "project_id": proj_a
        });

        // Missing ownership / invalid targets / unknown project -> 400.
        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collide/host",
                serde_json::json!({"targets": ["127.0.0.1"], "ports": [port]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collide/host",
                serde_json::json!({"targets": [], "project_id": proj_a}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v, _) = send_raw(
            &app,
            post_json(
                "/api/assets/collide/host",
                serde_json::json!({"targets": ["127.0.0.1"], "ports": [port], "project_id": "missing"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        let (st, started, _) =
            send_raw(&app, post_json("/api/assets/collide/host", valid_body)).await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().expect("task id").to_string();
        assert_eq!(started["domain"], "127.0.0.1", "{started}");
        assert_eq!(started["progress"]["total"], 1, "{started}");
        // Polling through the collide-specific path requires ownership.
        let (st, _, _) = send_raw(
            &app,
            get(&format!("/api/assets/collide/host/{task_id}?project_id={proj_b}")),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let done = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let (st, v, _) = send_raw(
                    &app,
                    get(&format!("/api/assets/collide/host/{task_id}?project_id={proj_a}")),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{v}");
                if matches!(
                    v["status"].as_str(),
                    Some("completed" | "failed" | "cancelled")
                ) {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("host collide task did not finish in time");
        server_handle.abort();
        assert_eq!(done["status"], "completed", "{done}");
        assert!(done["error"].is_null(), "{done}");
        assert_eq!(done["progress"]["percent"], 100, "{done}");

        let nodes = store
            .list(&crate::assets::AssetFilter {
                kind: Some(AssetKind::VirtualHost),
                project_id: Some(proj_a.clone()),
                limit: 100,
                ..Default::default()
            })
            .0;
        let vhost = nodes
            .iter()
            .find(|n| n.value == "vhost.test")
            .unwrap_or_else(|| panic!("virtual host asset written: {nodes:?}"));
        assert_eq!(vhost.project_id.as_deref(), Some(proj_a.as_str()));
        assert!(
            vhost
                .sources
                .iter()
                .any(|s| s.source == crate::assets::AssetSource::HostCollision)
        );
    }

    #[tokio::test]
    async fn deleting_project_and_session_cleans_up_assets() {
        let dir = TempDir::new("assets-delete-cleanup");
        let (state, store, app, proj_a, proj_b) = make_state(&dir);
        save_session(&state, "sess-del", &proj_a);
        let sess_asset = seed(
            &store,
            AssetKind::Domain,
            "sess-del.test",
            Some(&proj_a),
            Some("sess-del"),
        );
        let project_asset = seed(
            &store,
            AssetKind::Domain,
            "detach.test",
            Some(&proj_a),
            None,
        );
        let purge_asset = seed(
            &store,
            AssetKind::Domain,
            "purge.test",
            Some(&proj_b),
            None,
        );

        // Deleting a session detaches its assets (session_id cleared, node kept).
        let (st, v, _) = send_raw(&app, delete("/api/sessions/sess-del")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let node = store.get(sess_asset).expect("session asset kept");
        assert_eq!(node.session_id, None, "{node:?}");
        assert_eq!(node.project_id.as_deref(), Some(proj_a.as_str()));

        // Plain project deletion detaches project attribution instead of deleting evidence.
        let (st, v, _) =
            send_raw(&app, delete(&format!("/api/projects/{proj_a}?force=true"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["data"]["assets"], 2, "{v}");
        for id in [sess_asset, project_asset] {
            let node = store.get(id).expect("detached asset kept");
            assert_eq!(node.project_id, None, "{node:?}");
        }

        // Purge physically deletes the project's assets.
        let (st, v, _) = send_raw(
            &app,
            delete(&format!("/api/projects/{proj_b}?force=true&purge=true")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["data"]["assets"], 1, "{v}");
        assert!(store.get(purge_asset).is_none());
    }

    #[test]
    fn csv_escape_field_neutralizes_spreadsheet_formula_prefixes() {
        assert_eq!(super::csv_escape_field("=1+1"), "'=1+1");
        assert_eq!(super::csv_escape_field("+SUM(A1)"), "'+SUM(A1)");
        assert_eq!(super::csv_escape_field("-2+3"), "'-2+3");
        assert_eq!(super::csv_escape_field("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(super::csv_escape_field("\t=cmd"), "'\t=cmd");
        assert_eq!(super::csv_escape_field("\r=evil"), "\"'\r=evil\"");
        assert_eq!(super::csv_escape_field("=1,2"), "\"'=1,2\"");
        assert_eq!(super::csv_escape_field("a,b"), "\"a,b\"");
        assert_eq!(super::csv_escape_field("normal.example.test"), "normal.example.test");
    }

    #[tokio::test]
    async fn assets_csv_export_prefixes_formula_cells_with_single_quote() {
        async fn raw_get(app: &Router, uri: &str) -> (StatusCode, String) {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = res.status();
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }
        let dir = TempDir::new("assets-export-csv-formula");
        let (_state, store, app, proj_a, _proj_b) = make_state(&dir);
        let seen = 1_700_000_000_000u64;
        // Domain/Subdomain asset values are normalized (trimmed + lowercased) by the store;
        // leading TAB/CR cases are covered by the csv_escape_field unit test above.
        let cases = ["=1+1", "+SUM(A1)", "-2+3", "@SUM(A1)", "=1,2"];
        for (idx, value) in cases.iter().enumerate() {
            let draft = AssetDraft::new(
                AssetKind::Subdomain,
                *value,
                AssetSourceRecord::new(AssetSource::Dns, Some("seed".to_string()), "seed"),
            )
            .with_owner(Some(proj_a.clone()), Some("s1".to_string()))
            .with_seen_at(seen + idx as u64);
            store.upsert(draft).unwrap();
        }
        let (st, csv) = raw_get(
            &app,
            &format!("/api/assets/export?format=csv&project_id={proj_a}&session_id=s1"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{csv}");
        for expected in [
            "'=1+1",
            "'+sum(a1)",
            "'-2+3",
            "'@sum(a1)",
            "\"'=1,2\"",
        ] {
            assert!(csv.contains(expected), "missing guarded cell {expected:?} in CSV:\n{csv}");
        }
        // JSON export is intentionally unchanged (raw values, no formula prefix).
        let (st, json_text) = raw_get(
            &app,
            &format!("/api/assets/export?format=json&project_id={proj_a}&session_id=s1"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{json_text}");
        let v: Value = serde_json::from_str(&json_text).unwrap();
        let values: Vec<&str> = v["assets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["value"].as_str().unwrap())
            .collect();
        assert!(values.contains(&"=1+1"), "{values:?}");
    }

    #[tokio::test]
    async fn clear_assets_scope_matrix_rejects_conflicts_and_isolates_projects() {
        let dir = TempDir::new("assets-http-clear-matrix");
        let (state, store, app, proj_a, proj_b) = make_state(&dir);
        for (sid, pid) in [("sess-a", proj_a.as_str()), ("sess-b", proj_b.as_str())] {
            let mut meta = crate::session_meta::SessionMeta::fresh(
                sid,
                "assets clear session",
                state.session_dir.to_string_lossy().into_owned(),
            );
            meta.project_id = Some(pid.to_string());
            crate::session_meta::save(&state.session_dir, &meta).unwrap();
        }
        seed(&store, AssetKind::Domain, "a.example.test", Some(&proj_a), Some("sess-a"));
        seed(&store, AssetKind::Domain, "b.example.test", Some(&proj_b), Some("sess-b"));
        assert_eq!(store.len(), 2);

        // Nothing specified -> 400 and nothing deleted.
        let (st, v) = send(&app, delete("/api/assets")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(store.len(), 2);

        // all=true combined with project_id -> 400 and nothing deleted.
        let (st, v) = send(&app, delete(&format!("/api/assets?all=true&project_id={proj_a}"))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("cannot be combined"), "{v}");
        assert_eq!(store.len(), 2);

        // all=true combined with session_id -> 400 and nothing deleted.
        let (st, v) = send(&app, delete("/api/assets?all=true&session_id=sess-a")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("cannot be combined"), "{v}");
        assert_eq!(store.len(), 2);

        // Conflicting project_id/session_id -> 403 and nothing deleted.
        let (st, v) = send(
            &app,
            delete(&format!("/api/assets?project_id={proj_a}&session_id=sess-b")),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        assert_eq!(store.len(), 2);

        // Project-scoped clear removes only that project's assets.
        let (st, v) = send(&app, delete(&format!("/api/assets?project_id={proj_a}"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 1, "{v}");
        assert_eq!(store.len(), 1);
        let (_, remaining) = send(&app, get(&format!("/api/assets?project_id={proj_b}"))).await;
        assert_eq!(remaining["total"], 1, "{remaining}");

        // all=true alone clears everything that remains.
        seed(&store, AssetKind::Domain, "a2.example.test", Some(&proj_a), Some("sess-a"));
        assert_eq!(store.len(), 2);
        let (st, v) = send(&app, delete("/api/assets?all=true")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 2, "{v}");
        assert_eq!(store.len(), 0);
    }
}

#[cfg(test)]
mod brute_http_tests {
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::assets::{AssetKind, AssetStore, AssetStoreConfig};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use crate::web::{WebState, router as web_router};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    struct EnvRestore {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvRestore {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            // SAFETY: tests hold the shared ENV_LOCK while mutating process env.
            unsafe { std::env::set_var(key, value) };
            Self { key, previous }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            // SAFETY: ENV_LOCK is still held until after this guard drops.
            match &self.previous {
                Some(value) => unsafe { std::env::set_var(self.key, value) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    async fn spawn_dns_a(name: &'static str, ip: [u8; 4]) -> std::net::SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else { break };
                if n < 12 {
                    continue;
                }
                let query = &buf[..n];
                let mut idx = 12usize;
                let mut labels = Vec::new();
                while idx < n && query[idx] != 0 {
                    let len = query[idx] as usize;
                    if idx + 1 + len > n {
                        break;
                    }
                    labels.push(String::from_utf8_lossy(&query[idx + 1..idx + 1 + len]).to_string());
                    idx += 1 + len;
                }
                let qend = (idx + 1 + 4).min(n);
                let qtype = if idx + 1 + 2 <= n {
                    u16::from_be_bytes([query[idx + 1], query[idx + 2]])
                } else {
                    0
                };
                let qname = labels.join(".").to_ascii_lowercase();
                let answer = qname == name && qtype == 1;
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[0..2]);
                let flags: u16 = if answer { 0x8180 } else { 0x8183 };
                resp.extend_from_slice(&flags.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(if answer { 1u16 } else { 0u16 }).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&query[12..qend]);
                if answer {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&ip);
                }
                let _ = socket.send_to(&resp, peer).await;
            }
        });
        addr
    }

    fn make_state(dir: &TempDir) -> (Arc<WebState>, Arc<AssetStore>, Router, String, String) {
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            browser_block_private: false,
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        assert!(state.browser_pool.install_assets_store(Arc::clone(&store)));
        let cwd = dir.path().to_string_lossy().into_owned();
        let proj_a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Brute A".into(),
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
                name: "Brute B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        let app = web_router(Arc::clone(&state));
        (state, store, app, proj_a, proj_b)
    }

    fn save_session(state: &Arc<WebState>, session_id: &str, project_id: &str) {
        let mut meta = crate::session_meta::SessionMeta::fresh(
            session_id,
            "brute-test",
            state.cwd.to_string_lossy().into_owned(),
        );
        meta.project_id = Some(project_id.to_string());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }

    fn post_json(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", String::from_utf8_lossy(&bytes)));
        (status, v)
    }

    #[tokio::test]
    async fn domain_brute_http_validates_scope_runs_task_and_writes_assets() {
        let _env_lock = super::tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("domain-brute-http").await;
        let dns = spawn_dns_a("api.brute.test", [1, 2, 3, 4]).await;
        let _dns_env = EnvRestore::set("OXSY_DNS_SERVER", &dns.to_string());
        let dir = TempDir::new("brute-http");
        let (state, _store, app, proj_a, proj_b) = make_state(&dir);
        super::write_project_asset_rate_settings(dir.path(), 1_000);
        save_session(&state, "sess-a", &proj_a);

        // Ownership is mandatory and validated like domain collection.
        let (st, v) = send(
            &app,
            post_json(
                "/api/assets/brute/domain",
                json!({"domain": "brute.test", "sources": ["builtin"], "status_probe": false}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("project_id"), "{v}");
        let (st, v) = send(
            &app,
            post_json(
                "/api/assets/brute/domain",
                json!({"domain": "bad domain", "project_id": proj_a}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v) = send(
            &app,
            post_json(
                "/api/assets/brute/domain",
                json!({"domain": "brute.test", "sources": ["bogus"], "project_id": proj_a}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("invalid brute source"), "{v}");
        let (st, v) = send(
            &app,
            post_json(
                "/api/assets/brute/domain",
                json!({"domain": "brute.test", "max_candidates": 0, "project_id": proj_a}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v) = send(
            &app,
            post_json(
                "/api/assets/brute/domain",
                json!({"domain": "brute.test", "project_id": proj_b, "session_id": "sess-a"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");

        // Valid start -> pending snapshot with the same shape as domain collection tasks.
        let (st, started) = send(
            &app,
            post_json(
                "/api/assets/brute/domain",
                json!({
                    "domain": "brute.test",
                    "sources": ["builtin"],
                    "max_candidates": 10,
                    "status_probe": false,
                    "project_id": proj_a,
                    "session_id": "sess-a"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        for key in ["id", "status", "progress", "domain", "error", "created_at", "updated_at"] {
            assert!(started.get(key).is_some(), "snapshot missing {key}: {started}");
        }
        assert_eq!(started["domain"], "brute.test");
        assert!(
            started.get("candidates").is_none(),
            "non-due-diligence task must not include candidates: {started}"
        );
        let task_id = started["id"].as_str().unwrap().to_string();

        // Out-of-scope polling answers 404.
        let (st, _) = send(
            &app,
            get(&format!("/api/assets/collect/domain/{task_id}?project_id={proj_b}")),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Poll through the existing task query route until completed.
        let done = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let (st, v) = send(
                    &app,
                    get(&format!("/api/assets/collect/domain/{task_id}?project_id={proj_a}")),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{v}");
                if matches!(v["status"].as_str(), Some("completed" | "failed" | "cancelled")) {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("brute task did not finish in time");
        assert_eq!(done["status"], "completed", "{done}");
        assert!(done["error"].is_null(), "{done}");
        assert_eq!(done["progress"]["percent"], 100, "{done}");
        assert_eq!(done["progress"]["done"], done["progress"]["total"], "{done}");

        // Alias query/cancel routes reuse the same registry and ownership rules.
        let (st, v) = send(
            &app,
            get(&format!("/api/assets/brute/domain/{task_id}?project_id={proj_a}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["status"], "completed");
        let (st, v) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/assets/brute/domain/{task_id}/cancel?project_id={proj_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["status"], "completed", "terminal task stays unchanged on cancel");

        // Discovered subdomain written with domain_brute source + ownership + probe skip reason.
        let (st, assets) = send(
            &app,
            get(&format!(
                "/api/assets?project_id={proj_a}&session_id=sess-a&kind=subdomain"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{assets}");
        let rows = assets["assets"].as_array().unwrap();
        let hit = rows
            .iter()
            .find(|a| a["value"] == "api.brute.test")
            .unwrap_or_else(|| panic!("missing api.brute.test asset: {assets}"));
        assert_eq!(hit["kind"], "subdomain");
        assert_eq!(hit["project_id"], proj_a.as_str());
        assert_eq!(hit["session_id"], "sess-a");
        assert_eq!(hit["sources"][0]["source"], "domain_brute");
        assert_eq!(hit["attributes"]["probed"], false);
        assert_eq!(hit["attributes"]["probe_skipped_reason"], "status_probe_disabled");
        assert_eq!(hit["attributes"]["resolved_ips"], json!(["1.2.3.4"]));
        let _ = AssetKind::Subdomain;
    }
}


#[cfg(test)]
mod port_scan_http_tests {
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::assets::port_scan::MAX_HOSTS_HARD_LIMIT;
    use crate::assets::{
        AssetDraft, AssetFilter, AssetKind, AssetSource, AssetSourceRecord, AssetStore,
        AssetStoreConfig,
    };
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use crate::web::{WebState, router as web_router};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::ffi::OsString;
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    static PORT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvRestore {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvRestore {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            // SAFETY: tests hold PORT_ENV_LOCK while mutating process env.
            unsafe { std::env::set_var(key, value) };
            Self { key, previous }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            // SAFETY: tests hold PORT_ENV_LOCK until after the guard drops.
            match &self.previous {
                Some(value) => unsafe { std::env::set_var(self.key, value) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    fn make_state(dir: &TempDir) -> (Arc<WebState>, Arc<AssetStore>, Router, String) {
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            browser_block_private: false,
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        assert!(state.browser_pool.install_assets_store(Arc::clone(&store)));
        let cwd = dir.path().to_string_lossy().into_owned();
        let project = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "PortScan".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        let app = web_router(Arc::clone(&state));
        (state, store, app, project)
    }

    fn save_session(state: &Arc<WebState>, session_id: &str, project_id: &str) {
        let mut meta = crate::session_meta::SessionMeta::fresh(
            session_id,
            "port-scan-test",
            state.cwd.to_string_lossy().into_owned(),
        );
        meta.project_id = Some(project_id.to_string());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }

    fn post_json(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn post_json_with_header(uri: &str, body: Value, name: &str, value: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header(name, value)
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn post_empty(uri: &str) -> Request<Body> {
        Request::builder().method("POST").uri(uri).body(Body::empty()).unwrap()
    }

    fn get_req(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", String::from_utf8_lossy(&bytes)));
        (status, value)
    }

    async fn wait_port_task_terminal(app: &Router, id: &str, scope_query: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let uri = format!("/api/assets/collect/domain/{id}?{scope_query}");
                let (st, v) = send(app, get_req(&uri)).await;
                assert_eq!(st, StatusCode::OK, "{uri}: {v}");
                let status = v["status"].as_str().unwrap_or("");
                if matches!(status, "completed" | "failed" | "cancelled") {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("port scan task did not reach a terminal state in time")
    }

    #[cfg(unix)]
    fn write_fake_naabu(dir: &TempDir, body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join(format!("fake-naabu-{}", uuid::Uuid::new_v4().simple()));
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[tokio::test]
    async fn port_scan_route_validates_input_ownership_and_missing_naabu() {
        let _lock = PORT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new("assets-port-http-validate");
        let (state, store, app, project) = make_state(&dir);
        save_session(&state, "sess-a", &project);
        // Uninstalled naabu: a nonexistent override path deterministically reports the hint.
        let _bin = EnvRestore::set(
            "OXSY_NAABU_BIN",
            &dir.path().join("missing-naabu").to_string_lossy(),
        );

        // Missing ownership scope -> 400.
        let (st, v) = send(
            &app,
            post_json("/api/assets/scan/port", json!({"mode": "import", "targets": ["10.0.0.5"]})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("project_id"), "{v}");

        // Invalid body fields -> 400.
        for body in [
            json!({"project_id": project}),
            json!({"project_id": project, "mode": "bogus"}),
            json!({"project_id": project, "mode": "verify", "targets": ["10.0.0.5;id"]}),
            json!({"project_id": project, "mode": "verify", "ports": "80;id"}),
            json!({"project_id": project, "mode": "verify", "max_hosts": 0}),
            json!({"project_id": project, "mode": "verify", "max_hosts": MAX_HOSTS_HARD_LIMIT + 1}),
            json!({"project_id": project, "mode": "verify", "verify_out_of_scope": "yes"}),
        ] {
            let (st, v) = send(&app, post_json("/api/assets/scan/port", body)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        }

        // Session belongs to another project -> 403.
        let other = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Other".into(),
                description: None,
                color: None,
                cwd: Some(state.cwd.to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap()
            .id;
        let (st, v) = send(
            &app,
            post_json(
                "/api/assets/scan/port",
                json!({
                    "mode": "import",
                    "targets": ["10.0.0.5"],
                    "project_id": other,
                    "session_id": "sess-a"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");

        // Valid request: task snapshot matches the domain-collect snapshot shape, then fails with
        // the explicit naabu install hint (no assets written, no automatic download).
        let (st, started) = send(
            &app,
            post_json(
                "/api/assets/scan/port",
                json!({
                    "mode": "import",
                    "targets": ["10.0.0.5"],
                    "project_id": project,
                    "session_id": "sess-a"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        for key in [
            "id", "status", "progress", "domain", "error", "created_at", "updated_at",
        ] {
            assert!(started.get(key).is_some(), "snapshot missing {key}: {started}");
        }
        let task_id = started["id"].as_str().unwrap().to_string();
        let progress = started["progress"].as_object().expect("progress object");
        for key in ["done", "total", "percent", "message"] {
            assert!(progress.contains_key(key), "progress missing {key}: {started}");
        }

        // Polling requires an ownership scope and respects ownership.
        let (st, _) = send(
            &app,
            get_req(&format!("/api/assets/collect/domain/{task_id}")),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = send(
            &app,
            get_req(&format!("/api/assets/collect/domain/{task_id}?project_id={other}")),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        let done = wait_port_task_terminal(
            &app,
            &task_id,
            &format!("project_id={project}&session_id=sess-a"),
        )
        .await;
        assert_eq!(done["status"], "failed", "{done}");
        let error = done["error"].as_str().unwrap_or("");
        assert!(error.contains("naabu"), "{done}");
        assert!(error.contains("安装"), "{done}");
        assert!(error.contains("go install"), "{done}");
        assert!(error.contains("不会自动下载安装"), "{done}");
        assert!(store.is_empty());

        // Cancelling a terminal task leaves it unchanged.
        let (st, v) = send(
            &app,
            post_empty(&format!(
                "/api/assets/collect/domain/{task_id}/cancel?project_id={project}&session_id=sess-a"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["status"], "failed");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn port_scan_route_runs_import_task_and_writes_assets() {
        let _lock = PORT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new("assets-port-http-import");
        let (state, store, app, project) = make_state(&dir);
        save_session(&state, "sess-a", &project);
        let script = write_fake_naabu(
            &dir,
            "#!/bin/sh\ncase \"$*\" in\n  *-passive*) echo '{\"ip\":\"10.0.0.5\",\"port\":443}' ;;\n  *) exit 1 ;;\nesac\n",
        );
        let _bin = EnvRestore::set("OXSY_NAABU_BIN", &script.to_string_lossy());

        let (st, started) = send(
            &app,
            post_json(
                "/api/assets/scan/port",
                json!({
                    "mode": "import",
                    "targets": ["10.0.0.5"],
                    "project_id": project,
                    "session_id": "sess-a"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().unwrap().to_string();
        let done = wait_port_task_terminal(
            &app,
            &task_id,
            &format!("project_id={project}&session_id=sess-a"),
        )
        .await;
        assert_eq!(done["status"], "completed", "{done}");
        assert!(done["error"].is_null(), "{done}");
        assert_eq!(done["progress"]["percent"], 100, "{done}");
        assert_eq!(done["progress"]["done"], done["progress"]["total"], "{done}");

        let nodes = store
            .list(&AssetFilter {
                kind: Some(AssetKind::PortService),
                project_id: Some(project.clone()),
                session_id: Some("sess-a".to_string()),
                limit: 50,
                ..Default::default()
            })
            .0;
        assert_eq!(nodes.len(), 1, "{nodes:?}");
        assert_eq!(nodes[0].value, "10.0.0.5:443");
        assert_eq!(nodes[0].attributes["status"], "unverified");
        assert_eq!(nodes[0].attributes["import_source"], "shodan");
        assert_eq!(nodes[0].sources[0].source, AssetSource::PortScan);
        assert_eq!(nodes[0].sources[0].detail.as_deref(), Some("shodan"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn port_scan_route_cancel_reuses_existing_task_cancel_and_stops_naabu() {
        let _lock = PORT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new("assets-port-http-cancel");
        let (state, store, app, project) = make_state(&dir);
        save_session(&state, "sess-a", &project);
        let script = write_fake_naabu(
            &dir,
            "#!/bin/sh\ncase \"$*\" in\n  *-passive*) echo '{\"ip\":\"127.0.0.1\",\"port\":80}' ;;\n  *) sleep 30 ;;\nesac\n",
        );
        let _bin = EnvRestore::set("OXSY_NAABU_BIN", &script.to_string_lossy());

        // Verify mode on 127.0.0.1 with an explicit port: no project scope -> authorized.
        let (st, started) = send(
            &app,
            post_json(
                "/api/assets/scan/port",
                json!({
                    "mode": "verify",
                    "targets": ["127.0.0.1"],
                    "ports": "80",
                    "project_id": project,
                    "session_id": "sess-a"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().unwrap().to_string();

        // Wait until the active naabu invocation is running (progress callback fired first).
        let scope_query = format!("project_id={project}&session_id=sess-a");
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let (st, v) = send(
                    &app,
                    get_req(&format!("/api/assets/collect/domain/{task_id}?{scope_query}")),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{v}");
                if v["status"] == "running"
                    && v["progress"]["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("验证"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("verify task did not reach running state");

        let (st, cancelled) = send(
            &app,
            post_empty(&format!(
                "/api/assets/collect/domain/{task_id}/cancel?{scope_query}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cancelled}");
        assert_eq!(cancelled["status"], "cancelled", "{cancelled}");

        // The runner notices the cancel flag and the naabu process group is terminated.
        let done = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let (st, v) = send(
                    &app,
                    get_req(&format!("/api/assets/collect/domain/{task_id}?{scope_query}")),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{v}");
                if v["status"] == "cancelled" {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("cancelled task did not stay cancelled");
        assert_eq!(done["status"], "cancelled");
        assert!(store.is_empty(), "cancelled verify must not write verified assets");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn port_scan_route_requires_user_confirmation_header_for_out_of_scope() {
        let _lock = PORT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new("assets-port-http-confirm");
        let (state, store, app, project) = make_state(&dir);
        save_session(&state, "sess-a", &project);
        let script = write_fake_naabu(
            &dir,
            "#!/bin/sh\ncase \"$*\" in\n  *-passive*) exit 0 ;;\n  *) echo '{\"ip\":\"127.0.0.1\",\"port\":80}' ;;\nesac\n",
        );
        let _bin = EnvRestore::set("OXSY_NAABU_BIN", &script.to_string_lossy());

        // Seed an asset that records an earlier user-confirmed out-of-scope scan: it must NOT
        // authorize a new task without a fresh confirmation header.
        let attrs = serde_json::json!({
            "ip": "203.0.113.30",
            "port": 443,
            "status": "open",
            "verified": true,
            "in_scope": false,
            "verified_out_of_scope": true
        });
        let draft = AssetDraft::new(
            AssetKind::PortService,
            "203.0.113.30:443",
            AssetSourceRecord::new(AssetSource::PortScan, Some("naabu"), "previous confirmation"),
        )
        .with_attributes(attrs.as_object().cloned().unwrap_or_default())
        .with_owner(Some(project.clone()), Some("sess-a".to_string()));
        store.upsert(draft).unwrap();

        let out_of_scope_body = json!({
            "mode": "verify",
            "targets": ["203.0.113.30"],
            "ports": "443",
            "verify_out_of_scope": true,
            "project_id": project,
            "session_id": "sess-a"
        });

        // No confirmation header -> 400 with a clear UI-confirmation message; no task/asset change.
        let (st, v) = send(&app, post_json("/api/assets/scan/port", out_of_scope_body.clone())).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let error = v["error"].as_str().unwrap_or("");
        assert!(error.contains("X-Asset-Confirm-Out-Of-Scope"), "{v}");
        assert!(error.contains("界面"), "{v}");
        assert!(error.contains("确认"), "{v}");
        let (_, total) = store.list(&AssetFilter {
            kind: Some(AssetKind::PortService),
            project_id: Some(project.clone()),
            session_id: Some("sess-a".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1, "rejected request must not create assets");

        // Wrong header value -> 400.
        let (st, v) = send(
            &app,
            post_json_with_header(
                "/api/assets/scan/port",
                out_of_scope_body.clone(),
                "X-Asset-Confirm-Out-Of-Scope",
                "false",
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("确认"), "{v}");

        // Explicit UI confirmation header -> accepted and the task runs normally.
        let (st, started) = send(
            &app,
            post_json_with_header(
                "/api/assets/scan/port",
                json!({
                    "mode": "verify",
                    "targets": ["127.0.0.1"],
                    "ports": "80",
                    "verify_out_of_scope": true,
                    "project_id": project,
                    "session_id": "sess-a"
                }),
                "X-Asset-Confirm-Out-Of-Scope",
                "true",
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().unwrap().to_string();
        let done = wait_port_task_terminal(
            &app,
            &task_id,
            &format!("project_id={project}&session_id=sess-a"),
        )
        .await;
        assert_eq!(done["status"], "completed", "{done}");
        let (_, total) = store.list(&AssetFilter {
            kind: Some(AssetKind::PortService),
            project_id: Some(project.clone()),
            session_id: Some("sess-a".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 2, "confirmed task should record the verified open port");
    }
}


// ---------------------------------------------------------------------------
// Asset report export + due diligence reports/tasks (batch 3)
// ---------------------------------------------------------------------------

fn csv_escape_field(raw: &str) -> String {
    // Spreadsheet formula injection protection: prefix a single quote when the cell starts with
    // a formula trigger character (`=`, `+`, `-`, `@`, TAB or CR) before RFC 4180 escaping.
    let guarded = if raw
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
    {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if guarded.chars().any(|c| matches!(c, ',' | '"' | '\n' | '\r')) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn attachment_response(
    status: StatusCode,
    content_type: &'static str,
    filename: String,
    body: String,
) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(content_type),
    );
    let disposition = format!("attachment; filename=\"{filename}\"");
    resp.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        axum::http::HeaderValue::from_str(&disposition)
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("attachment")),
    );
    resp
}

/// `GET /api/assets/export?format=json|csv&project_id=&session_id=&unassigned=&kind=&q=`
///
/// Exports every asset matching the requested ownership scope (same scope filters as
/// `GET /api/assets`). JSON returns `{ok, format, exported_at, exported_at_iso, scope, total,
/// assets}`; CSV's first row is `资产类型,标识值,来源,首次发现时间,最后确认时间` with RFC 4180
/// quoting and ISO-8601 UTC timestamps.
async fn export_assets(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let format = clean_query(&query, "format")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "json".to_string());
    if format != "json" && format != "csv" {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid `format` `{format}` (expected `json` or `csv`)"),
        );
    }
    let scope = match parse_scope(&query, true) {
        Ok(scope) => scope,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    if scope.project_id.is_none() && scope.session_id.is_none() && !scope.unassigned {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`project_id` or `session_id` is required (pass `unassigned=true` for unattributed assets)",
        );
    }
    let store = state.browser_pool.assets_store();
    let (assets, total) = store.list(&AssetFilter {
        kind: scope.kind,
        q: clean_query(&query, "q"),
        project_id: scope.project_id.clone(),
        session_id: scope.session_id.clone(),
        unassigned: scope.unassigned,
        offset: 0,
        limit: usize::MAX / 2,
    });
    let exported_at = now_unix_ms();
    if format == "csv" {
        let mut text = String::from("资产类型,标识值,来源,首次发现时间,最后确认时间\n");
        for node in &assets {
            let mut sources: Vec<&str> = Vec::new();
            for record in &node.sources {
                let name = record.source.as_str();
                if !sources.contains(&name) {
                    sources.push(name);
                }
            }
            let row = [
                node.kind.as_str().to_string(),
                node.value.clone(),
                sources.join(";"),
                super::due_diligence::format_datetime_utc(node.first_seen),
                super::due_diligence::format_datetime_utc(node.last_seen),
            ];
            text.push_str(
                &row.iter()
                    .map(|field| csv_escape_field(field))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            text.push('\n');
        }
        return attachment_response(
            StatusCode::OK,
            "text/csv; charset=utf-8",
            format!("assets-export-{exported_at}.csv"),
            text,
        );
    }
    let body = json!({
        "ok": true,
        "format": "json",
        "exported_at": exported_at,
        "exported_at_iso": super::due_diligence::format_datetime_utc(exported_at),
        "scope": {
            "project_id": scope.project_id,
            "session_id": scope.session_id,
            "unassigned": scope.unassigned,
            "kind": scope.kind.map(|k| k.as_str()),
        },
        "total": total,
        "assets": assets,
    });
    let text = serde_json::to_string_pretty(&body).unwrap_or_else(|_| "{}".to_string());
    attachment_response(
        StatusCode::OK,
        "application/json; charset=utf-8",
        format!("assets-export-{exported_at}.json"),
        text,
    )
}

fn due_diligence_report_scope(
    query: &HashMap<String, String>,
) -> Result<AssetScopeQuery, Response> {
    let scope = parse_scope(query, false).map_err(|err| json_error(StatusCode::BAD_REQUEST, err))?;
    if scope.project_id.is_none() && scope.session_id.is_none() && !scope.unassigned {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "`project_id` or `session_id` is required",
        ));
    }
    Ok(scope)
}

fn find_due_diligence_report(
    store: &AssetStore,
    report_id: &str,
    scope: &AssetScopeQuery,
) -> Option<super::AssetNode> {
    let id = report_id.trim();
    if id.is_empty() {
        return None;
    }
    // Numeric asset id is accepted as well as the report id (UUID) stored in the asset value.
    if let Ok(numeric_id) = id.parse::<u64>()
        && let Some(node) = store.get(numeric_id)
        && node.kind == super::AssetKind::DueDiligenceReport
        && asset_matches_scope(
            &node,
            scope.project_id.as_deref(),
            scope.session_id.as_deref(),
            scope.unassigned,
        )
    {
        return Some(node);
    }
    let (nodes, _) = store.list(&AssetFilter {
        kind: Some(super::AssetKind::DueDiligenceReport),
        q: Some(id.to_string()),
        project_id: scope.project_id.clone(),
        session_id: scope.session_id.clone(),
        unassigned: scope.unassigned,
        offset: 0,
        limit: 50,
    });
    nodes.into_iter().find(|node| {
        node.value == id
            || node
                .attributes
                .get("report_id")
                .and_then(Value::as_str)
                == Some(id)
    })
}

async fn get_due_diligence_report(
    State(state): State<Arc<WebState>>,
    Path(report_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let scope = match due_diligence_report_scope(&query) {
        Ok(scope) => scope,
        Err(resp) => return resp,
    };
    let store = state.browser_pool.assets_store();
    let Some(node) = find_due_diligence_report(&store, &report_id, &scope) else {
        return json_error(StatusCode::NOT_FOUND, "due diligence report not found");
    };
    let mut body = match node.attributes.get("report") {
        Some(Value::Object(map)) => Value::Object(map.clone()),
        Some(other) => other.clone(),
        None => json!({}),
    };
    if let Some(obj) = body.as_object_mut() {
        obj.insert("ok".to_string(), json!(true));
        obj.insert("asset_id".to_string(), json!(node.id));
        obj.insert("project_id".to_string(), json!(node.project_id));
        obj.insert("session_id".to_string(), json!(node.session_id));
        if let Some(markdown) = node.attributes.get("markdown") {
            obj.entry("markdown".to_string())
                .or_insert_with(|| markdown.clone());
        }
    }
    Json(body).into_response()
}

async fn export_due_diligence_report(
    State(state): State<Arc<WebState>>,
    Path(report_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let scope = match due_diligence_report_scope(&query) {
        Ok(scope) => scope,
        Err(resp) => return resp,
    };
    let store = state.browser_pool.assets_store();
    let Some(node) = find_due_diligence_report(&store, &report_id, &scope) else {
        return json_error(StatusCode::NOT_FOUND, "due diligence report not found");
    };
    let markdown = node
        .attributes
        .get("markdown")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            super::due_diligence::report_from_asset_node(&node).map(|report| report.to_markdown())
        });
    let Some(markdown) = markdown else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "report markdown is unavailable",
        );
    };
    let safe_id: String = report_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    let filename = if safe_id.is_empty() {
        "due-diligence.md".to_string()
    } else {
        format!("due-diligence-{safe_id}.md")
    };
    attachment_response(
        StatusCode::OK,
        "text/markdown; charset=utf-8",
        filename,
        markdown,
    )
}

struct DueDiligenceRequest {
    company: String,
    entid: Option<String>,
    max_queries: usize,
    project_id: Option<String>,
    session_id: Option<String>,
}

fn parse_due_diligence_request(value: &Value) -> Result<DueDiligenceRequest, String> {
    let Some(obj) = value.as_object() else {
        return Err("request body must be a JSON object".to_string());
    };
    let company = obj
        .get("company")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "`company` is required and must be a non-empty Chinese company name".to_string())?;
    if company.chars().count() > 100 {
        return Err("`company` supports at most 100 characters".to_string());
    }
    if company.chars().any(|c| c.is_control()) {
        return Err("`company` contains control characters".to_string());
    }
    let entid = match obj.get("entid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > 128
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err("`entid` is invalid (use the entid returned by the company search)".to_string());
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(_) => return Err("`entid` must be a string".to_string()),
    };
    let max_queries = match obj.get("max_queries") {
        None | Some(Value::Null) => super::due_diligence::DEFAULT_DUE_DILIGENCE_MAX_QUERIES,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                format!(
                    "`max_queries` must be an integer between 1 and {}",
                    super::due_diligence::MAX_DUE_DILIGENCE_QUERIES
                )
            })?;
            if n == 0 || n as usize > super::due_diligence::MAX_DUE_DILIGENCE_QUERIES {
                return Err(format!(
                    "`max_queries` must be an integer between 1 and {}",
                    super::due_diligence::MAX_DUE_DILIGENCE_QUERIES
                ));
            }
            n as usize
        }
    };
    let project_id = clean_body_owner(obj, "project_id")?;
    let session_id = clean_body_owner(obj, "session_id")?;
    Ok(DueDiligenceRequest {
        company: company.to_string(),
        entid,
        max_queries,
        project_id,
        session_id,
    })
}

async fn start_due_diligence(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let value: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
            }
        }
    };
    let request = match parse_due_diligence_request(&value) {
        Ok(req) => req,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let project_was_provided = request.project_id.is_some();
    let owner = match validate_owner_scope(&state, request.project_id, request.session_id, true) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    if !project_was_provided
        && let Some(sid) = owner.session_id.as_deref()
        && !session_exists(&state, sid)
    {
        return json_error(StatusCode::BAD_REQUEST, format!("unknown session_id `{sid}`"));
    }
    let client = super::company::CompanyClient::from_env();
    if !client.is_configured() {
        return json_error(
            StatusCode::BAD_REQUEST,
            super::company::CompanyError::NotConfigured.to_string(),
        );
    }
    let registry = collect_registry(&state);
    let now = now_unix_ms();
    let total = if request.entid.is_some() { 11 } else { 12 };
    let task_id = uuid::Uuid::new_v4().simple().to_string();
    let task = AssetCollectTask {
        id: task_id.clone(),
        status: AssetCollectStatus::Pending,
        progress: AssetCollectProgress::new(total, "等待开始"),
        domain: request.company.clone(),
        error: None,
        created_at: now,
        updated_at: now,
        project_id: owner.project_id.clone(),
        session_id: owner.session_id.clone(),
        sources: Vec::new(),
        status_probe: false,
        whois: false,
        kind: "due_diligence".to_string(),
        candidates: None,
        steps: None,
        logs: None,
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    registry.insert(task.clone(), Arc::clone(&cancel_flag));
    let scope = effective_scope_for_owner(
        &state,
        owner.project_id.as_deref(),
        owner.session_id.as_deref(),
    );
    let policy = state.browser_pool.policy_config();
    let store = state.browser_pool.assets_store();
    let wait_for_search = request.entid.is_none();
    let (ready_tx, mut ready_rx) = tokio::sync::watch::channel(false);
    let runner_registry = Arc::clone(&registry);
    let runner_task_id = task_id.clone();
    tokio::spawn(async move {
        run_due_diligence_task(
            client,
            store,
            policy,
            scope,
            runner_registry,
            runner_task_id,
            cancel_flag,
            owner.project_id,
            owner.session_id,
            request.company,
            request.entid,
            request.max_queries,
            ready_tx,
        )
        .await;
    });
    // When no entid was supplied the task first searches for the enterprise. Wait for that
    // search phase to resolve (or a timeout) so a multi-candidate result can be returned with
    // structured `candidates` directly in the start snapshot; otherwise the task keeps running
    // in the background.
    if wait_for_search {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if *ready_rx.borrow() {
                    break;
                }
                if ready_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
    }
    let snapshot = registry
        .get(&task_id)
        .map(|task| task.snapshot_json())
        .unwrap_or_else(|| task.snapshot_json());
    Json(snapshot).into_response()
}

// ---------------------------------------------------------------------------
// One-click full collection (`POST /api/assets/collect/full`)
// ---------------------------------------------------------------------------

async fn start_full_collect(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let value: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
            }
        }
    };
    let request = match super::full_collect::parse_full_collect_request(&value) {
        Ok(req) => req,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let Some(project_id) = request.project_id.clone() else {
        return json_error(StatusCode::BAD_REQUEST, "`project_id` is required");
    };
    let owner = match validate_owner_scope(&state, Some(project_id.clone()), None, true) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    let Some(project) = state.projects.get(&project_id) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown project_id `{project_id}`"),
        );
    };
    let targets = if request.targets.is_empty() {
        super::full_collect::targets_from_scope(project.scope.as_ref())
    } else {
        request.targets.clone()
    };
    if targets.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "no targets: provide `targets` or configure a project scope",
        );
    }
    if let Err(err) = super::full_collect::validate_full_collect_targets(&targets) {
        return json_error(StatusCode::BAD_REQUEST, err);
    }
    let registry = collect_registry(&state);
    let now = now_unix_ms();
    let steps = super::full_collect::initial_steps();
    let total = steps.len();
    let task_id = uuid::Uuid::new_v4().simple().to_string();
    let target_display: String = targets.join(",").chars().take(500).collect();
    let task = AssetCollectTask {
        id: task_id.clone(),
        status: AssetCollectStatus::Pending,
        progress: AssetCollectProgress::new(total, "等待开始"),
        domain: target_display,
        error: None,
        created_at: now,
        updated_at: now,
        project_id: owner.project_id.clone(),
        session_id: owner.session_id.clone(),
        sources: Vec::new(),
        status_probe: false,
        whois: false,
        kind: "full_collect".to_string(),
        candidates: None,
        steps: Some(steps),
        logs: Some(Vec::new()),
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    registry.insert(task.clone(), Arc::clone(&cancel_flag));
    let rate_per_sec = request
        .rate_per_sec
        .unwrap_or_else(|| resolved_asset_rate_per_sec(&state));
    let options = super::full_collect::FullCollectOptions {
        targets,
        steps: request.steps,
        rate_per_sec,
        concurrency: request.concurrency,
        timeout_ms: request.timeout_ms,
        max_candidates: 300,
        dns_resolver: None,
        crt_base_url: std::env::var("OXSY_CRT_BASE_URL")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        auto_add_dictionary: super::dictionary::auto_add_dictionary_enabled(&state.cwd),
        cert_fetcher: None,
        port_scan_executor: None,
        task_id: Some(task_id.clone()),
        cancel_step_logged: Some(registry.cancel_step_logged_flag(&task_id)),
    };
    let scope = effective_scope_for_owner(&state, owner.project_id.as_deref(), None);
    let pool = Arc::clone(&state.browser_pool);
    tokio::spawn(async move {
        run_full_collect_task(
            pool,
            registry,
            task_id,
            cancel_flag,
            options,
            scope,
            owner.project_id,
        )
        .await;
    });
    Json(task.snapshot_json()).into_response()
}

async fn run_full_collect_task(
    pool: Arc<BrowserPool>,
    registry: Arc<AssetCollectRegistry>,
    task_id: String,
    cancel_flag: Arc<AtomicBool>,
    options: super::full_collect::FullCollectOptions,
    scope: Option<crate::scope::ScopePolicy>,
    project_id: Option<String>,
) {
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    if registry.mark_running(&task_id, "正在一键收集").is_none() {
        return;
    }
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        return;
    }
    let progress_registry = Arc::clone(&registry);
    let progress_task_id = task_id.clone();
    let on_update: super::full_collect::FullCollectUpdateFn =
        Arc::new(move |update: super::full_collect::FullCollectUpdate| {
            progress_registry.update_full_progress(&progress_task_id, update);
        });
    let project_id_string = project_id.clone().unwrap_or_default();
    let ctx = super::full_collect::FullCollectContext {
        assets: pool.assets_store(),
        policy: pool.policy_config(),
        scope,
        project_id: project_id_string,
        session_id: None,
        traffic: Some(pool.traffic_store()),
        cancel_flag: Arc::clone(&cancel_flag),
        options,
        on_update: Some(on_update),
    };
    match super::full_collect::run_full_collect(ctx).await {
        Ok(outcome) => {
            let message = if outcome.cancelled {
                "任务已取消"
            } else if outcome.steps.iter().any(|s| s.status == "failed") {
                "一键收集完成（部分步骤失败）"
            } else {
                "一键收集完成"
            };
            registry.finish_full_collect(
                &task_id,
                outcome.steps,
                outcome.logs,
                outcome.cancelled || cancel_flag.load(Ordering::SeqCst),
                message,
            );
        }
        Err(err) => {
            registry.fail_if_active(
                &task_id,
                format!("一键收集失败：{err}"),
                "一键收集失败",
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_due_diligence_task(
    client: super::company::CompanyClient,
    store: Arc<AssetStore>,
    policy: crate::browser::policy::BrowserPolicyConfig,
    scope: Option<crate::scope::ScopePolicy>,
    registry: Arc<AssetCollectRegistry>,
    task_id: String,
    cancel_flag: Arc<AtomicBool>,
    project_id: Option<String>,
    session_id: Option<String>,
    company: String,
    entid: Option<String>,
    max_queries: usize,
    ready_tx: tokio::sync::watch::Sender<bool>,
) {
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        let _ = ready_tx.send(true);
        return;
    }
    if registry.mark_running(&task_id, "正在确认企业主体").is_none() {
        let _ = ready_tx.send(true);
        return;
    }
    let query_ctx = super::ce_sources::CeQueryContext::new(&policy, scope.as_ref());
    let progress_registry = Arc::clone(&registry);
    let progress_task_id = task_id.clone();
    let progress_ready = ready_tx.clone();
    let progress: super::due_diligence::DueDiligenceProgressFn =
        Arc::new(move |done: usize, total: usize, message: &str| {
            progress_registry.update_progress(&progress_task_id, done, total, message);
            // The dimension phase starts only after the enterprise search resolved to a single
            // candidate (or an explicit entid was supplied): the start request no longer needs
            // to wait for this task.
            if message.starts_with("正在查询：") {
                let _ = progress_ready.send(true);
            }
        });
    let result = super::due_diligence::run_due_diligence(
        &client,
        &query_ctx,
        &store,
        &company,
        entid.as_deref(),
        max_queries,
        project_id.as_deref(),
        session_id.as_deref(),
        Some(&progress),
        Some(&cancel_flag),
    )
    .await;
    if cancel_flag.load(Ordering::SeqCst) {
        registry.mark_cancelled_if_active(&task_id);
        let _ = ready_tx.send(true);
        return;
    }
    match result {
        Ok(super::due_diligence::DueDiligenceOutcome::NeedsSelection { candidates, .. }) => {
            let list = candidates
                .iter()
                .take(10)
                .map(|c| format!("{}({})", c.name, c.entid))
                .collect::<Vec<_>>()
                .join("；");
            let structured: Vec<AssetTaskCandidate> = candidates
                .into_iter()
                .map(|c| AssetTaskCandidate {
                    name: c.name,
                    entid: c.entid,
                })
                .collect();
            registry.fail_with_candidates_if_active(
                &task_id,
                format!("企业搜索返回多个候选，请选择 entid 后重试：{list}"),
                "需要选择企业",
                structured,
            );
            let _ = ready_tx.send(true);
        }
        Ok(super::due_diligence::DueDiligenceOutcome::Completed { report, .. }) => {
            let total = registry
                .get(&task_id)
                .map(|task| task.progress.total.max(1))
                .unwrap_or(1);
            registry.complete_if_active_with_message(
                &task_id,
                total,
                &format!(
                    "尽调完成，报告 ID：{}（风险评级：{}）",
                    report.report_id, report.risk_rating
                ),
            );
            let _ = ready_tx.send(true);
        }
        Err(super::due_diligence::DueDiligenceError::Cancelled) => {
            registry.mark_cancelled_if_active(&task_id);
            let _ = ready_tx.send(true);
        }
        Err(err) => {
            registry.fail_if_active(&task_id, format!("尽调失败：{err}"), "尽调失败");
            let _ = ready_tx.send(true);
        }
    }
}

#[cfg(test)]
mod due_diligence_http_tests {
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::assets::ce_sources::test_support::{start_mock, MockReply, MockRequest};
    use crate::assets::{
        AssetDraft, AssetKind, AssetSource, AssetSourceRecord, AssetStore, AssetStoreConfig,
    };
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use crate::web::{WebState, router as web_router};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    struct EnvRestore {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvRestore {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            // SAFETY: tests hold the shared ENV_LOCK while mutating process env.
            unsafe { std::env::set_var(key, value) };
            Self { key, previous }
        }

        fn remove(key: &'static str) -> Self {
            let previous = std::env::var_os(key);
            // SAFETY: tests hold the shared ENV_LOCK while mutating process env.
            unsafe { std::env::remove_var(key) };
            Self { key, previous }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            // SAFETY: ENV_LOCK is still held until after this guard drops.
            match &self.previous {
                Some(value) => unsafe { std::env::set_var(self.key, value) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    fn make_state(dir: &TempDir) -> (Arc<WebState>, Arc<AssetStore>, Router, String, String) {
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            browser_block_private: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let store = Arc::new(
            AssetStore::new(AssetStoreConfig::default())
                .with_persist_path(dir.path().join("assets-data").join("assets.jsonl")),
        );
        assert!(state.browser_pool.install_assets_store(Arc::clone(&store)));
        let cwd = dir.path().to_string_lossy().into_owned();
        let proj_a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Due Diligence A".into(),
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
                name: "Due Diligence B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        let app = web_router(Arc::clone(&state));
        (state, store, app, proj_a, proj_b)
    }

    fn save_session(state: &Arc<WebState>, session_id: &str, project_id: &str) {
        let mut meta = crate::session_meta::SessionMeta::fresh(
            session_id,
            "dd-test",
            state.cwd.to_string_lossy().into_owned(),
        );
        meta.project_id = Some(project_id.to_string());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }

    fn post_json(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    async fn send_raw(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let (status, _, text) = send_raw(app, req).await;
        let v: Value = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): {text}"));
        (status, v)
    }

    fn dd_mock_reply(req: &MockRequest) -> MockReply {
        match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"entid":"ENTID001","name":"腾讯科技（深圳）有限公司","creditCode":"91440300708461136T","legalPerson":"马化腾","status":"存续"}]}"#,
            ),
            "/prod-qbb-api/skills/dataDimension" => match req.query_value("version").unwrap_or("") {
                "B1" => MockReply::json(
                    r#"{"code":200,"msg":"ok","success":true,"data":[{"entName":"腾讯科技（深圳）有限公司","creditCode":"91440300708461136T","legalPerson":"马化腾","status":"存续","establishDate":"1998-11-11"}]}"#,
                ),
                "B2" => MockReply::json(
                    r#"{"code":200,"msg":"ok","success":true,"data":[{"shareholderName":"张三","shareRatio":"60%"}]}"#,
                ),
                "B3" => MockReply::json(
                    r#"{"code":200,"msg":"ok","success":true,"data":[{"name":"马化腾","position":"董事长"}]}"#,
                ),
                "B4" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "B5" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "D1" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "D2" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "D11" => MockReply::json(
                    r#"{"code":200,"msg":"ok","success":true,"data":[{"penaltyNo":"罚字[2025]1号","reason":"广告违规"}]}"#,
                ),
                "C2" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "C3" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "C4" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                other => MockReply::status(400, format!("unexpected version {other}")),
            },
            other => MockReply::status(404, format!("unexpected path {other}")),
        }
    }

    #[tokio::test]
    async fn due_diligence_task_creates_report_and_endpoints_enforce_ownership() {
        let _env_lock = super::tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mock = start_mock(dd_mock_reply).await;
        let _key = EnvRestore::set("FN_API_KEY", "TEST_FN_DD_HTTP_KEY");
        let _base = EnvRestore::set("FN_API_BASE_URL", &format!("{}/prod-qbb-api", mock.base));

        let dir = TempDir::new("dd-http");
        let (state, store, app, proj_a, proj_b) = make_state(&dir);
        save_session(&state, "sess-dd", &proj_a);

        // Validation: ownership mandatory, company required, max_queries bounds, session ownership.
        let (st, v) = send(
            &app,
            post_json("/api/assets/due-diligence", json!({"company": "腾讯科技"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("project_id"), "{v}");
        let (st, v) = send(
            &app,
            post_json("/api/assets/due-diligence", json!({"project_id": proj_a})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("company"), "{v}");
        let (st, v) = send(
            &app,
            post_json(
                "/api/assets/due-diligence",
                json!({"company": "腾讯科技", "max_queries": 0, "project_id": proj_a}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v) = send(
            &app,
            post_json(
                "/api/assets/due-diligence",
                json!({"company": "腾讯科技", "project_id": proj_b, "session_id": "sess-dd"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        let (st, v) = send(
            &app,
            post_json(
                "/api/assets/due-diligence",
                json!({"company": "腾讯科技", "session_id": "unknown-session"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("unknown session_id"), "{v}");

        // Missing FN_API_KEY fails fast with a clear message and creates no task/asset.
        {
            let _missing = EnvRestore::remove("FN_API_KEY");
            let (st, v) = send(
                &app,
                post_json(
                    "/api/assets/due-diligence",
                    json!({"company": "腾讯科技", "project_id": proj_a}),
                ),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
            assert!(v["error"].as_str().unwrap_or("").contains("FN_API_KEY"), "{v}");
        }
        assert!(store.is_empty());
        assert_eq!(mock.request_count(), 0);

        // Start the background task; snapshot has exactly the same 7 fields as domain collection.
        let (st, snapshot) = send(
            &app,
            post_json(
                "/api/assets/due-diligence",
                json!({"company": "腾讯科技", "project_id": proj_a, "session_id": "sess-dd"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{snapshot}");
        let keys: Vec<&str> = snapshot.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys.len(),
            7,
            "snapshot structure must match domain collection: {snapshot}"
        );
        for key in ["id", "status", "progress", "domain", "error", "created_at", "updated_at"] {
            assert!(snapshot.get(key).is_some(), "missing {key}: {snapshot}");
        }
        assert!(
            snapshot.get("candidates").is_none(),
            "single-candidate due diligence must not include candidates: {snapshot}"
        );
        assert_eq!(snapshot["domain"], "腾讯科技");
        let task_id = snapshot["id"].as_str().unwrap().to_string();

        // Poll through the due-diligence task alias until completed.
        let terminal = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let (st, v) = send(
                    &app,
                    get(&format!(
                        "/api/assets/due-diligence/tasks/{task_id}?project_id={proj_a}&session_id=sess-dd"
                    )),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{v}");
                if matches!(
                    v["status"].as_str(),
                    Some("completed" | "failed" | "cancelled")
                ) {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("due diligence task did not finish in time");
        assert_eq!(terminal["status"], "completed", "{terminal}");
        assert!(
            terminal.get("candidates").is_none(),
            "single-candidate due diligence must not include candidates: {terminal}"
        );
        assert_eq!(terminal["progress"]["percent"], 100, "{terminal}");
        let message = terminal["progress"]["message"].as_str().unwrap_or("");
        assert!(message.contains("尽调完成，报告 ID："), "{terminal}");
        let report_id = message
            .split("报告 ID：")
            .nth(1)
            .unwrap_or("")
            .split('（')
            .next()
            .unwrap_or("")
            .to_string();
        assert!(!report_id.is_empty());

        // Existing task query route works for the same registry task too.
        let (st, v) = send(
            &app,
            get(&format!(
                "/api/assets/collect/domain/{task_id}?project_id={proj_a}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["status"], "completed");

        // The report is stored as a new asset kind with owner/company/time/source.
        let (nodes, total) = store.list(&super::AssetFilter {
            kind: Some(AssetKind::DueDiligenceReport),
            project_id: Some(proj_a.clone()),
            session_id: Some("sess-dd".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        assert_eq!(nodes[0].value, report_id);
        assert_eq!(nodes[0].label.as_deref(), Some("腾讯科技（深圳）有限公司"));
        assert_eq!(nodes[0].sources[0].source, AssetSource::DueDiligence);
        let asset_id = nodes[0].id;

        // GET structured report (by report id and by numeric asset id), ownership enforced.
        let (st, report) = send(
            &app,
            get(&format!(
                "/api/assets/due-diligence/{report_id}?project_id={proj_a}&session_id=sess-dd"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{report}");
        assert_eq!(report["ok"], true);
        assert_eq!(report["report_id"], report_id);
        assert_eq!(report["company_name"], "腾讯科技（深圳）有限公司");
        assert_eq!(report["risk_rating"], "需要关注");
        assert_eq!(report["risk_score"], 5);
        assert!(report["rating_basis"].as_array().unwrap().len() == 6);
        assert!(report["markdown"].as_str().unwrap().contains("风险评级与依据"));
        assert_eq!(report["asset_id"], asset_id);
        let (st, by_numeric) = send(
            &app,
            get(&format!(
                "/api/assets/due-diligence/{asset_id}?project_id={proj_a}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{by_numeric}");
        assert_eq!(by_numeric["report_id"], report_id);

        // Ownership: other project -> 404; missing scope -> 400; unknown id -> 404.
        let (st, v) = send(
            &app,
            get(&format!("/api/assets/due-diligence/{report_id}?project_id={proj_b}")),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{v}");
        let (st, v) = send(&app, get(&format!("/api/assets/due-diligence/{report_id}"))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v) = send(
            &app,
            get(&format!(
                "/api/assets/due-diligence/no-such-report?project_id={proj_a}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{v}");

        // Markdown export: content type, attachment filename, body; ownership enforced.
        let (st, headers, markdown) = send_raw(
            &app,
            get(&format!(
                "/api/assets/due-diligence/{report_id}/export?project_id={proj_a}&session_id=sess-dd"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{markdown}");
        assert!(headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/markdown")));
        assert!(headers
            .get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("attachment") && v.ends_with(".md\"")));
        assert!(markdown.contains("# 腾讯科技（深圳）有限公司 尽调报告"), "{markdown}");
        assert!(markdown.contains("## 风险评级与依据"));
        assert!(markdown.contains("## 八、建议"));
        assert!(!markdown.contains("TEST_FN_DD_HTTP_KEY"));
        let (st, v) = send(
            &app,
            get(&format!(
                "/api/assets/due-diligence/{report_id}/export?project_id={proj_b}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{v}");
        let (st, v) = send(
            &app,
            get(&format!("/api/assets/due-diligence/{report_id}/export")),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(mock.request_count(), 12);
    }

    fn seed_asset(
        store: &AssetStore,
        kind: AssetKind,
        value: &str,
        project: Option<&str>,
        session: Option<&str>,
        sources: &[AssetSource],
        seen_at: u64,
    ) {
        let mut draft = AssetDraft::new(
            kind,
            value,
            AssetSourceRecord::new(sources[0], Some("seed".to_string()), "seed"),
        )
        .with_owner(project.map(str::to_string), session.map(str::to_string))
        .with_seen_at(seen_at);
        store.upsert(draft.clone()).unwrap();
        for extra in sources.iter().skip(1) {
            draft.source = AssetSourceRecord::new(*extra, Some("seed2".to_string()), "seed2");
            store.upsert(draft.clone()).unwrap();
        }
    }

    #[tokio::test]
    async fn assets_export_json_and_csv_respect_scope_and_escape_csv_fields() {
        let dir = TempDir::new("assets-export");
        let (_state, store, app, proj_a, proj_b) = make_state(&dir);
        let seen = 1_700_000_000_000u64;
        seed_asset(
            &store,
            AssetKind::Domain,
            "a.example.test",
            Some(&proj_a),
            Some("s1"),
            &[AssetSource::Dns, AssetSource::CertificateTransparency],
            seen,
        );
        seed_asset(
            &store,
            AssetKind::Subdomain,
            "q\"uote,sub.example.test",
            Some(&proj_a),
            Some("s1"),
            &[AssetSource::Dns],
            seen,
        );
        seed_asset(
            &store,
            AssetKind::Domain,
            "b.other.test",
            Some(&proj_b),
            Some("s2"),
            &[AssetSource::Dns],
            seen,
        );
        seed_asset(
            &store,
            AssetKind::Ip,
            "10.0.0.1",
            None,
            Some("s1"),
            &[AssetSource::Manual],
            seen,
        );

        // JSON export scoped to project+session.
        let (st, headers, text) = send_raw(
            &app,
            get(&format!(
                "/api/assets/export?format=json&project_id={proj_a}&session_id=s1"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{text}");
        assert!(headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/json")));
        assert!(headers
            .get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("assets-export-")));
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["format"], "json");
        assert_eq!(v["total"], 2);
        assert_eq!(v["assets"].as_array().unwrap().len(), 2);
        let values: Vec<&str> = v["assets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["value"].as_str().unwrap())
            .collect();
        assert!(values.contains(&"a.example.test"));
        assert!(values.contains(&"q\"uote,sub.example.test"));
        assert_eq!(v["scope"]["project_id"], proj_a);

        // CSV export: exact header, 2 data rows, RFC 4180 escaping, ISO UTC timestamps.
        let (st, headers, csv) = send_raw(
            &app,
            get(&format!(
                "/api/assets/export?format=csv&project_id={proj_a}&session_id=s1"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{csv}");
        assert!(headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/csv")));
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 3, "{csv}");
        assert_eq!(lines[0], "资产类型,标识值,来源,首次发现时间,最后确认时间");
        assert!(
            lines.iter().any(|line| *line
                == "domain,a.example.test,dns;certificate_transparency,2023-11-14T22:13:20Z,2023-11-14T22:13:20Z"),
            "unexpected CSV:\n{csv}"
        );
        assert!(
            lines.iter().any(|line| *line
                == "subdomain,\"q\"\"uote,sub.example.test\",dns,2023-11-14T22:13:20Z,2023-11-14T22:13:20Z"),
            "quoted field not escaped:\n{csv}"
        );

        // Ownership scope is mandatory; unassigned scope works; kind filter narrows; invalid format rejects.
        let (st, v) = send(&app, get("/api/assets/export?format=json")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("project_id"), "{v}");
        let (st, v) = send(&app, get("/api/assets/export?format=json&unassigned=true")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1);
        assert_eq!(v["assets"][0]["value"], "10.0.0.1");
        let (st, v) = send(
            &app,
            get(&format!("/api/assets/export?format=json&project_id={proj_a}&kind=domain")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1);
        let (st, v) = send(&app, get("/api/assets/export?format=xml")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("format"), "{v}");
    }
    #[tokio::test]
    async fn due_diligence_task_reports_multiple_candidates_without_guessing() {
        let _env_lock = super::tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mock = start_mock(|req| match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"entid":"E1","name":"示例科技有限公司"},{"entid":"E2","name":"示例网络科技有限公司"}]}"#,
            ),
            other => MockReply::status(404, format!("unexpected path {other}")),
        })
        .await;
        let _key = EnvRestore::set("FN_API_KEY", "TEST_FN_DD_HTTP_KEY");
        let _base = EnvRestore::set("FN_API_BASE_URL", &format!("{}/prod-qbb-api", mock.base));
        let dir = TempDir::new("dd-http-multi");
        let (_state, store, app, proj_a, _proj_b) = make_state(&dir);
        let (st, snapshot) = send(
            &app,
            post_json(
                "/api/assets/due-diligence",
                json!({"company": "示例科技", "project_id": proj_a}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{snapshot}");
        let task_id = snapshot["id"].as_str().unwrap().to_string();
        let terminal = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (st, v) = send(
                    &app,
                    get(&format!(
                        "/api/assets/due-diligence/tasks/{task_id}?project_id={proj_a}"
                    )),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{v}");
                if matches!(
                    v["status"].as_str(),
                    Some("completed" | "failed" | "cancelled")
                ) {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("task did not reach terminal state");
        assert_eq!(terminal["status"], "failed", "{terminal}");
        let error = terminal["error"].as_str().unwrap_or("");
        assert!(error.contains("多个候选"), "{terminal}");
        assert!(error.contains("E1") && error.contains("E2"), "{terminal}");
        assert!(error.contains("示例科技有限公司") && error.contains("示例网络科技有限公司"));
        assert_eq!(mock.request_count(), 1, "no dimension query before user selection");
        let (_, total) = store.list(&super::AssetFilter {
            kind: Some(AssetKind::DueDiligenceReport),
            project_id: Some(proj_a),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 0);
    }

    #[tokio::test]
    async fn due_diligence_candidates_are_structured_in_start_query_and_persisted() {
        let _env_lock = super::tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mock = start_mock(|req| match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"entid":"E1","name":"示例;科技;有限公司"},{"entid":"E2","name":"示例网络科技有限公司"}]}"#,
            ),
            other => MockReply::status(404, format!("unexpected path {other}")),
        })
        .await;
        let _key = EnvRestore::set("FN_API_KEY", "TEST_FN_DD_HTTP_KEY");
        let _base = EnvRestore::set("FN_API_BASE_URL", &format!("{}/prod-qbb-api", mock.base));
        let dir = TempDir::new("dd-http-candidates-structured");
        let (state, _store, app, proj_a, _proj_b) = make_state(&dir);

        let expected = json!([
            {"name": "示例;科技;有限公司", "entid": "E1"},
            {"name": "示例网络科技有限公司", "entid": "E2"}
        ]);
        let (st, started) = send(
            &app,
            post_json(
                "/api/assets/due-diligence",
                json!({"company": "示例科技", "project_id": proj_a}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        assert_eq!(started["status"], "failed", "{started}");
        assert_eq!(
            started["candidates"], expected,
            "start snapshot must carry structured candidates: {started}"
        );
        let task_id = started["id"].as_str().unwrap().to_string();

        // Progress query returns the same structured candidates.
        let (st, queried) = send(
            &app,
            get(&format!(
                "/api/assets/due-diligence/tasks/{task_id}?project_id={proj_a}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{queried}");
        assert_eq!(queried["status"], "failed", "{queried}");
        assert_eq!(
            queried["candidates"], expected,
            "progress snapshot must carry structured candidates: {queried}"
        );
        // Legacy error text is preserved (including names containing semicolons).
        let error = queried["error"].as_str().unwrap_or("");
        assert!(error.contains("多个候选"), "{queried}");
        assert!(error.contains("示例;科技;有限公司(E1)"), "{queried}");
        assert!(error.contains("示例网络科技有限公司(E2)"), "{queried}");
        assert_eq!(mock.request_count(), 1);

        // Candidates are persisted with the task and survive a registry reload.
        let path = state.session_dir.join(super::COLLECT_TASKS_FILE);
        let raw = std::fs::read_to_string(&path).expect("task persistence file");
        assert!(raw.contains("\"candidates\""), "persisted file missing candidates: {raw}");
        let reloaded = super::AssetCollectRegistry::load(path);
        let task = reloaded.get(&task_id).expect("task reloaded from disk");
        assert_eq!(task.candidates.as_deref(), Some(expected.as_array().unwrap().iter().map(|c| {
            super::AssetTaskCandidate {
                name: c["name"].as_str().unwrap().to_string(),
                entid: c["entid"].as_str().unwrap().to_string(),
            }
        }).collect::<Vec<_>>().as_slice()));
        let snapshot = task.snapshot_json();
        assert_eq!(snapshot["candidates"], expected, "{snapshot}");
    }
}

#[cfg(test)]
mod full_collect_http_tests {
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::assets::{AssetSource, DomainCandidate, DomainSource, DomainSourceContext, AssetStore, AssetStoreConfig};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use crate::web::{WebState, router as web_router};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    struct EnvRestore {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvRestore {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            unsafe { std::env::set_var(key, value) };
            Self { key, previous }
        }
        fn remove(key: &'static str) -> Self {
            let previous = std::env::var_os(key);
            unsafe { std::env::remove_var(key) };
            Self { key, previous }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => unsafe { std::env::set_var(self.key, value) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    struct FnSource {
        id: String,
        domains: Vec<String>,
    }

    #[async_trait::async_trait]
    impl DomainSource for FnSource {
        fn id(&self) -> &str {
            &self.id
        }
        async fn collect(&self, _ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
            Ok(self
                .domains
                .iter()
                .map(|d| {
                    let mut c = DomainCandidate::new(d.clone(), AssetSource::MappingPlatform);
                    c.resolved_ips = vec!["127.0.0.1".to_string()];
                    c
                })
                .collect())
        }
    }

    async fn start_dns() -> std::net::SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else { break };
                if n < 12 {
                    continue;
                }
                let mut idx = 12usize;
                while idx < n && buf[idx] != 0 {
                    idx += 1 + buf[idx] as usize;
                }
                if idx >= n || idx + 5 > n {
                    continue;
                }
                let qend = idx + 5;
                let mut response = Vec::with_capacity(qend);
                response.extend_from_slice(&buf[..2]);
                response.extend_from_slice(&[0x81, 0x80]);
                response.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
                response.extend_from_slice(&buf[12..qend]);
                let _ = socket.send_to(&response, peer).await;
            }
        });
        addr
    }

    async fn start_empty_ct() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().fallback(|| async { "[]" });
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    fn make_state(dir: &TempDir) -> (Arc<WebState>, Arc<AssetStore>, Router, String) {
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let store = Arc::new(
            AssetStore::new(AssetStoreConfig::default())
                .with_persist_path(dir.path().join("assets-data").join("assets.jsonl")),
        );
        assert!(state.browser_pool.install_assets_store(Arc::clone(&store)));
        let cwd = dir.path().to_string_lossy().into_owned();
        let project = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Full Collect".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        let app = web_router(Arc::clone(&state));
        (state, store, app, project)
    }

    fn post_json(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value, String) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let text = String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
        let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
        (status, value, text)
    }

    #[tokio::test]
    async fn full_collect_http_validates_runs_and_returns_step_snapshot() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _env_lock = super::tests::ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _home = crate::config::test_support::IsolatedOxsyHome::new("full-collect-http").await;
        let dns = start_dns().await;
        let (ct_addr, ct_handle) = start_empty_ct().await;
        let _dns_env = EnvRestore::set("OXSY_DNS_SERVER", &dns.to_string());
        let _ct_env = EnvRestore::set(
            "OXSY_CRT_BASE_URL",
            &format!("http://127.0.0.1:{}", ct_addr.port()),
        );
        let _fofa = EnvRestore::remove("FOFA_KEY");
        let _quake = EnvRestore::remove("QUAKE_KEY");
        let _yingtu = EnvRestore::remove("YINGTU_KEY");
        let _shodan = EnvRestore::remove("SHODAN_KEY");
        let _fn_key = EnvRestore::remove("FN_API_KEY");
        let source_id = format!("full-http-fake-{}", uuid::Uuid::new_v4().simple());
        sources_guard.register(Arc::new(FnSource {
            id: source_id,
            domains: vec!["api.full.test".into()],
        }));
        let dir = TempDir::new("full-collect-http");
        let (state, _store, app, project) = make_state(&dir);

        // Validation.
        let (st, v, _) = send(
            &app,
            post_json("/api/assets/collect/full", json!({"targets": ["full.test"]})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("project_id"), "{v}");
        let (st, v, _) = send(
            &app,
            post_json("/api/assets/collect/full", json!({"project_id": project})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v, _) = send(
            &app,
            post_json(
                "/api/assets/collect/full",
                json!({"project_id": project, "targets": ["bad domain"]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        // Start with network-heavy steps disabled so tests stay fully local.
        let (st, started, _) = send(
            &app,
            post_json(
                "/api/assets/collect/full",
                json!({
                    "project_id": project,
                    "targets": ["full.test"],
                    "steps": {
                        "sources": true,
                        "dictionary": true,
                        "brute": false,
                        "resolve": false,
                        "port_scan": false,
                        "certificate": false,
                        "js": true
                    },
                    "rate_per_sec": 1000,
                    "timeout_ms": 2000
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().unwrap().to_string();
        let steps = started["steps"].as_array().expect("steps array");
        assert_eq!(steps.len(), 7, "{started}");
        for (idx, name) in crate::assets::full_collect::FULL_COLLECT_STEP_NAMES.iter().enumerate() {
            assert_eq!(steps[idx]["name"], *name, "{started}");
        }
        assert_eq!(steps[2]["status"], "pending", "{started}");
        assert_eq!(started["progress"]["total"], 7, "{started}");

        let terminal = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let (st, v, _) = send(
                    &app,
                    get(&format!(
                        "/api/assets/collect/full/{task_id}?project_id={project}"
                    )),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{v}");
                if matches!(
                    v["status"].as_str(),
                    Some("completed" | "failed" | "cancelled")
                ) {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("full collect task did not terminate");
        ct_handle.abort();
        assert_eq!(terminal["status"], "completed", "{terminal}");
        let steps = terminal["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 7, "{terminal}");
        assert_eq!(steps[0]["status"], "completed", "{terminal}");
        assert_eq!(steps[1]["status"], "completed", "{terminal}");
        assert_eq!(steps[2]["status"], "skipped", "{terminal}");
        assert_eq!(steps[4]["status"], "skipped", "{terminal}");
        assert_eq!(steps[6]["status"], "completed", "{terminal}");
        assert!(steps[0]["started_at"].as_u64().is_some(), "{terminal}");
        assert!(steps[0]["finished_at"].as_u64().is_some(), "{terminal}");
        // Persisted task record contains the step records.
        let path = state.session_dir.join(super::COLLECT_TASKS_FILE);
        let raw = std::fs::read_to_string(&path).expect("task persistence");
        assert!(raw.contains("\"steps\""), "{raw}");
        let reloaded = super::AssetCollectRegistry::load(path);
        let task = reloaded.get(&task_id).expect("task reloaded");
        assert_eq!(task.steps.as_ref().map(|s| s.len()), Some(7));
        assert_eq!(task.snapshot_json()["steps"].as_array().unwrap().len(), 7);
    }

    struct SlowSource {
        id: String,
        delay: Duration,
    }

    #[async_trait::async_trait]
    impl DomainSource for SlowSource {
        fn id(&self) -> &str {
            &self.id
        }
        async fn collect(&self, _ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
            tokio::time::sleep(self.delay).await;
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn full_collect_cancel_finalizes_running_step_as_cancelled_and_logs_step_end() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _env_lock = super::tests::ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _home = crate::config::test_support::IsolatedOxsyHome::new("full-collect-cancel").await;
        let _log_guard = crate::logs::test_support::GlobalLogGuard::new("full-collect-cancel").await;
        let source_id = format!("full-slow-{}", uuid::Uuid::new_v4().simple());
        sources_guard.register(Arc::new(SlowSource {
            id: source_id,
            delay: Duration::from_secs(5),
        }));
        let dns = start_dns().await;
        let _dns_env = EnvRestore::set("OXSY_DNS_SERVER", &dns.to_string());
        let _fofa = EnvRestore::remove("FOFA_KEY");
        let _quake = EnvRestore::remove("QUAKE_KEY");
        let _yingtu = EnvRestore::remove("YINGTU_KEY");
        let _shodan = EnvRestore::remove("SHODAN_KEY");
        let _fn_key = EnvRestore::remove("FN_API_KEY");
        let dir = TempDir::new("full-collect-cancel");
        let (state, _store, app, project) = make_state(&dir);

        let (st, started, _) = send(
            &app,
            post_json(
                "/api/assets/collect/full",
                json!({
                    "project_id": project,
                    "targets": ["cancel.full.test"],
                    "steps": {
                        "sources": true,
                        "dictionary": false,
                        "brute": false,
                        "resolve": false,
                        "port_scan": false,
                        "certificate": false,
                        "js": false
                    },
                    "rate_per_sec": 1000,
                    "timeout_ms": 2000
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let task_id = started["id"].as_str().unwrap().to_string();

        // Wait until step 0 (source_query) is running.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (st, v, _) = send(
                    &app,
                    get(&format!(
                        "/api/assets/collect/full/{task_id}?project_id={project}"
                    )),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{v}");
                if v["steps"][0]["status"] == "running" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("source_query step never reached running state");

        // Cancel while the source query is still in flight.
        let (st, cancelled, _) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/assets/collect/full/{task_id}/cancel?project_id={project}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cancelled}");
        assert_eq!(cancelled["status"], "cancelled", "{cancelled}");
        let steps = cancelled["steps"].as_array().unwrap();
        assert_eq!(steps[0]["status"], "cancelled", "{cancelled}");
        assert!(steps[0]["finished_at"].as_u64().is_some(), "{cancelled}");
        assert!(
            steps[0]["error"].as_str().unwrap_or("").contains("取消"),
            "{cancelled}"
        );
        for step in &steps[1..] {
            assert_eq!(step["status"], "skipped", "{cancelled}");
            assert_eq!(step["error"], "任务已取消", "{cancelled}");
        }

        // Wait past the slow source delay so the background runner exits, then confirm the
        // running step is not left in "running" and pending steps stay skipped.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let (st, after, _) = send(
            &app,
            get(&format!(
                "/api/assets/collect/full/{task_id}?project_id={project}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{after}");
        assert_eq!(after["status"], "cancelled", "{after}");
        let steps = after["steps"].as_array().unwrap();
        assert_eq!(steps[0]["status"], "cancelled", "{after}");
        for step in &steps[1..] {
            assert_eq!(step["status"], "skipped", "{after}");
        }
        assert!(
            steps.iter().all(|s| s["status"] != "running" && s["status"] != "pending"),
            "{after}"
        );

        // Exactly one task_step_end log for the cancelled running step, with success=false and a
        // cancellation message.
        let logs = crate::logs::default_store().query(
            &crate::logs::LogFilter {
                task_id: Some(task_id.clone()),
                event: Some("task_step_end".to_string()),
                ..Default::default()
            },
            0,
            100,
            None,
        );
        let step_end_logs: Vec<_> = logs
            .items
            .iter()
            .filter(|r| r.detail.get("step").and_then(|v| v.as_str()) == Some("source_query"))
            .collect();
        assert_eq!(step_end_logs.len(), 1, "{:?}", logs.items);
        let record = step_end_logs[0];
        assert_eq!(record.detail["success"], false, "{}", record.detail);
        assert_eq!(record.level, crate::logs::LogLevel::Error, "{:?}", record.level);
        assert!(
            record.message.contains("取消") && record.message.contains("来源查询"),
            "{}",
            record.message
        );
        let _ = &state;
    }

}
