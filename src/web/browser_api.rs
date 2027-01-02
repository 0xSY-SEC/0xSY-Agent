//! Browser pool HTTP + SSE routes (P2 + E2 / E4).
//!
//! * `GET /api/browser/status` — cached status (`available`, `running`, `url`, `title`, `cdp_url`,
//!   `error`) plus `instances` array; supports `?session=<id>&browser_session=<handle>` filtering
//!   (`session_id` query alias also accepted). Optional ownership scope `?project_id=` /
//!   `?session_id=` returns only instances owned by that project/session; pairing a session
//!   with another project's id answers `403`. Never starts Chrome/sidecar.
//! * `POST /api/browser/takeover` — `{session_id?, browser_session?, mode:"human"|"agent"}`; invalid
//!   mode -> 400; `human` lazily starts the instance and switches to human control.
//! * `GET /api/browser/view/stream` — SSE screencast stream (`?session_id=...&browser_session=...`),
//!   unnamed `data:` frames: initial `{"type":"control","mode":...}`, `{"type":"frame",...}`, periodic
//!   `{"type":"page",...}` page url/title/tabs snapshots (~1.5s), live
//!   `control` updates on takeover change; reference-counted `screencast_start` / `screencast_stop`
//!   when the last viewer disconnects.
//! * `POST /api/browser/view/input` — forwards `event` object to sidecar `input` RPC only when the
//!   instance `control_mode == "human"` (otherwise 409; invalid `event` 400).
//! * `POST /api/browser/view/action` — page state (`state`, never starts Chrome, 200 `running:false`
//!   when not running) or human navigation/tab actions (`navigate`, `back`, `forward`, `reload`,
//!   `new_tab`, `activate_tab`, `close_tab`) via sidecar `view` RPC with URL policy pre-checks.
//! * `POST /api/browser/instances/stop` — stops (and removes from pool) one pooled instance.
//! * `GET /api/tool-files/browser/{filename}` — strict filename validation, looks in the browser
//!   root dir and instance subdirectories.

use super::WebState;
use crate::browser::policy::validate_and_normalize_url_async;
use crate::browser::pool::{BrowserInstance, is_valid_browser_session_handle};
use crate::session;
use crate::session_meta;
use axum::body::Bytes;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

const MAX_SCREENSHOT_FILENAME_CHARS: usize = 200;
/// Aligned with the sidecar view RPC total deadline (20s write budget + 5s grace).
const VIEW_WRITE_TIMEOUT: Duration = Duration::from_secs(25);
const VIEW_STATE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/browser/status", get(browser_status))
        .route("/api/browser/takeover", post(browser_takeover))
        .route("/api/browser/view/stream", get(browser_view_stream))
        .route("/api/browser/view/input", post(browser_view_input))
        .route("/api/browser/view/action", post(browser_view_action))
        .route("/api/browser/instances/stop", post(browser_instances_stop))
        .route("/api/tool-files/browser/{filename}", get(browser_tool_file))
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn parse_json_object(bytes: &[u8]) -> Result<Value, Response> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(v) if v.is_object() => Ok(v),
        Ok(_) => Err(json_error(StatusCode::BAD_REQUEST, "request body must be a JSON object")),
        Err(e) => Err(json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}"))),
    }
}

fn opt_string_field(v: &Value, key: &str) -> Result<Option<String>, Response> {
    match v.get(key).filter(|x| !x.is_null()) {
        None => Ok(None),
        Some(Value::String(s)) => {
            let t = s.trim();
            Ok(if t.is_empty() { None } else { Some(t.to_string()) })
        }
        Some(_) => Err(json_error(StatusCode::BAD_REQUEST, format!("`{key}` must be a string or null"))),
    }
}

/// Browser endpoints only accept safe session ids: `[A-Za-z0-9_-]{1,128}` (session ids are
/// UUIDs; legacy ids share this shape). Rejects path separators, dots, spaces and overlong ids.
fn is_valid_browser_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= 128
        && session_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// A session exists when its metadata file or transcript file is present.
fn session_exists(state: &WebState, session_id: &str) -> bool {
    if !is_valid_browser_session_id(session_id) {
        return false;
    }
    session_meta::meta_path(&state.session_dir, session_id).is_file()
        || session::transcript_path(&state.session_dir, session_id)
            .map(|path| path.is_file())
            .unwrap_or(false)
}

/// Validate an optional `session_id` parameter (format + existence).
fn validate_session_id_param(state: &WebState, session_id: Option<&str>) -> Result<(), Response> {
    let Some(session_id) = session_id else {
        return Ok(());
    };
    if !is_valid_browser_session_id(session_id) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid session_id: {session_id}"),
        ));
    }
    if !session_exists(state, session_id) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown session_id: {session_id}"),
        ));
    }
    Ok(())
}

/// Validate an optional `browser_session` handle (`[A-Za-z0-9._-]{1,128}`; no `:` collisions).
fn validate_browser_session_param(browser_session: Option<&str>) -> Result<(), Response> {
    let Some(bs) = browser_session else {
        return Ok(());
    };
    if !is_valid_browser_session_handle(bs) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid browser_session: must be 1-128 characters of [A-Za-z0-9._-] (no `:` or whitespace)",
        ));
    }
    Ok(())
}

/// Validate an optional `project_id` parameter: it must name an existing project.
fn validate_project_id_param(state: &WebState, project_id: Option<&str>) -> Result<(), Response> {
    let Some(project_id) = project_id else {
        return Ok(());
    };
    if state.projects.get(project_id).is_none() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown project_id: {project_id}"),
        ));
    }
    Ok(())
}

/// Browser mutation/input endpoints must name the owning project or session; an unscoped
/// request must never fall back to the most recent instance (which may belong to another
/// project).
fn require_browser_scope(
    session_id: Option<&str>,
    project_id: Option<&str>,
) -> Result<(), Response> {
    if session_id.is_none() && project_id.is_none() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "project_id or session_id is required",
        ));
    }
    Ok(())
}

fn validate_browser_target(
    state: &WebState,
    session_id: Option<&str>,
    project_id: Option<&str>,
) -> Result<(), Response> {
    validate_project_id_param(state, project_id)?;
    validate_session_id_param(state, session_id)?;
    // Hard constraint: a session belongs to exactly one project. Reject a request that pairs a
    // session recorded under one project with a different project instead of letting it tag the
    // browser (and its captured traffic) under the wrong project. Legacy sessions without a
    // recorded project stay unattributed and may be tagged explicitly.
    if let (Some(session_id), Some(project_id)) = (session_id, project_id) {
        let owner = session_meta::load(&state.session_dir, session_id)
            .and_then(|meta| meta.project_id)
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        if let Some(owner) = owner
            && owner != project_id
        {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                format!("session_id `{session_id}` and project_id `{project_id}` conflict"),
            ));
        }
    }
    Ok(())
}

/// Reject a request that resolved an instance owned by a different session or project.
fn verify_instance_ownership(
    inst: &BrowserInstance,
    session_id: Option<&str>,
    project_id: Option<&str>,
) -> Result<(), Response> {
    if let Some(session_id) = session_id
        && inst
            .session_id
            .as_deref()
            .is_some_and(|owner| owner != session_id)
    {
        return Err(json_error(
            StatusCode::CONFLICT,
            "browser instance belongs to another session",
        ));
    }
    if let Some(project_id) = project_id
        && inst
            .manager
            .project_id()
            .as_deref()
            .is_some_and(|owner| owner != project_id)
    {
        return Err(json_error(
            StatusCode::CONFLICT,
            "browser instance belongs to another project",
        ));
    }
    Ok(())
}

/// Resolve the effective project/session authorization scope for a browser request (same
/// narrowing rules as agent runs: a session-level scope can only narrow the project scope).
fn resolve_browser_scope(
    state: &WebState,
    session_id: Option<&str>,
    project_id: Option<&str>,
) -> Option<crate::scope::ScopePolicy> {
    let meta = session_id.and_then(|sid| session_meta::load(&state.session_dir, sid));
    let effective_project = project_id
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .or_else(|| state.session_project_id(meta.as_ref()));
    let project_scope = effective_project
        .as_deref()
        .and_then(|pid| state.projects.get(pid))
        .and_then(|project| project.scope);
    let session_scope = meta.and_then(|meta| meta.scope);
    super::runner::effective_session_scope(session_scope.as_ref(), project_scope.as_ref())
}

/// Scope for an already-resolved instance: the request's session/project when present, else the
/// instance's own recorded owner (covers explicit `key` lookups and unnamed requests).
fn scope_for_instance(
    state: &WebState,
    inst: &BrowserInstance,
    session_id: Option<&str>,
    project_id: Option<&str>,
) -> Option<crate::scope::ScopePolicy> {
    let sid = session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| inst.session_id.clone());
    let pid = project_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| inst.manager.project_id());
    resolve_browser_scope(state, sid.as_deref(), pid.as_deref())
}

/// Forward the resolved scope to the sidecar (`start.scope` on the next start / `set_policy`
/// when already running). An empty/unenforced policy stays `None` (legacy behaviour).
fn apply_scope_to_instance(inst: &BrowserInstance, scope: Option<&crate::scope::ScopePolicy>) {
    inst.manager
        .set_scope(scope.filter(|policy| policy.is_enforced()).cloned());
}

/// Most recently used instance owned by `project_id` (never another project's instance).
fn most_recent_instance_for_project(
    pool: &crate::browser::pool::BrowserPool,
    project_id: &str,
) -> Option<Arc<BrowserInstance>> {
    pool.all_instances()
        .into_iter()
        .find(|inst| inst.manager.project_id().as_deref() == Some(project_id))
}

/// Reject a navigation target outside the effective project/session scope.
fn check_navigation_scope(
    scope: Option<&crate::scope::ScopePolicy>,
    url: &str,
) -> Result<(), Response> {
    let Some(scope) = scope.filter(|policy| policy.is_enforced()) else {
        return Ok(());
    };
    if url.eq_ignore_ascii_case("about:blank") {
        return Ok(());
    }
    scope
        .check_url(url)
        .map_err(|err| json_error(StatusCode::FORBIDDEN, err.to_string()))
}

// ---------------------------------------------------------------------------
// Status & takeover
// ---------------------------------------------------------------------------

fn instance_to_json(inst: &BrowserInstance) -> Value {
    let s = inst.manager.status();
    json!({
        "session_id": inst.session_id,
        "project_id": inst.manager.project_id(),
        "browser_session": inst.browser_session,
        "key": inst.key,
        "url": s.url,
        "title": s.title,
        "cdp_url": s.cdp_url,
        "running": s.running,
        "control_mode": inst.manager.control_mode(),
        "idle_ms": inst.idle_ms(),
        "tabs": inst.manager.tabs_snapshot(),
    })
}

async fn browser_status(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let clean = |key: &str| {
        query
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let legacy_session_filter = clean("session");
    let session_id_filter = clean("session_id");
    let project_id_filter = clean("project_id");
    let bs_filter = clean("browser_session");

    // Optional ownership scope: validate the session/project pair exactly like the mutating
    // browser endpoints (unknown ids -> 400, session recorded under another project -> 403).
    if let Err(response) = validate_browser_target(
        &state,
        session_id_filter.as_deref(),
        project_id_filter.as_deref(),
    ) {
        return response;
    }

    let filtered: Vec<Arc<BrowserInstance>> = state
        .browser_pool
        .all_instances()
        .into_iter()
        .filter(|inst| match legacy_session_filter.as_deref() {
            None => true,
            Some(sf) => inst.session_id.as_deref() == Some(sf) || inst.key == sf,
        })
        .filter(|inst| match session_id_filter.as_deref() {
            None => true,
            Some(sid) => inst.session_id.as_deref() == Some(sid),
        })
        .filter(|inst| match project_id_filter.as_deref() {
            None => true,
            Some(pid) => inst.manager.project_id().as_deref() == Some(pid),
        })
        .filter(|inst| match bs_filter.as_deref() {
            None => true,
            Some(bf) => inst.browser_session.as_deref() == Some(bf),
        })
        .collect();

    let instances_json: Vec<Value> = filtered.iter().map(|i| instance_to_json(i)).collect();

    // Legacy aggregate fields: first running instance (or first instance's cached url/title).
    let mut running = false;
    let mut url: Option<String> = None;
    let mut title: Option<String> = None;
    let mut cdp_url: Option<String> = None;
    let mut error: Option<String> = None;
    for inst in &filtered {
        let s = inst.manager.status();
        if s.error.is_some() && error.is_none() {
            error = s.error.clone();
        }
        if !running && s.running {
            running = true;
            url = s.url.clone();
            title = s.title.clone();
            cdp_url = s.cdp_url.clone();
        }
    }
    if !running {
        if let Some(first) = filtered.first() {
            let s = first.manager.status();
            url = s.url;
            title = s.title;
            cdp_url = s.cdp_url;
        }
    }

    Json(json!({
        "available": state.browser_pool.is_available(),
        "running": running,
        "url": url,
        "title": title,
        "cdp_url": cdp_url,
        "error": error,
        "instances": instances_json,
    }))
    .into_response()
}

async fn browser_takeover(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let v = match parse_json_object(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mode = match v.get("mode").and_then(Value::as_str) {
        Some("human") => "human",
        Some("agent") => "agent",
        _ => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "mode is required and must be \"human\" or \"agent\"",
            );
        }
    };
    let session_id = match opt_string_field(&v, "session_id") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let browser_session = match opt_string_field(&v, "browser_session") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let explicit_key = match opt_string_field(&v, "key") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let project_id = match opt_string_field(&v, "project_id") {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = validate_browser_session_param(browser_session.as_deref()) {
        return r;
    }
    if let Err(r) = require_browser_scope(session_id.as_deref(), project_id.as_deref()) {
        return r;
    }
    if let Err(r) = validate_browser_target(&state, session_id.as_deref(), project_id.as_deref()) {
        return r;
    }
    let pool = &state.browser_pool;
    let inst_result = if let Some(k) = explicit_key {
        match pool.find_by_key(&k) {
            Some(existing) => {
                // `key` lookup must not hijack an instance owned by another session/project.
                if let Some(sid) = session_id.as_deref()
                    && existing.session_id.as_deref() != Some(sid)
                {
                    return json_error(
                        StatusCode::CONFLICT,
                        "browser instance key belongs to another session",
                    );
                }
                if let Some(pid) = project_id.as_deref()
                    && existing
                        .manager
                        .project_id()
                        .as_deref()
                        .is_some_and(|p| p != pid)
                {
                    return json_error(
                        StatusCode::CONFLICT,
                        "browser instance key belongs to another project",
                    );
                }
                Ok(existing)
            }
            None => {
                pool.get_or_create_checked_with_project(
                    session_id.as_deref(),
                    browser_session.as_deref(),
                    project_id.as_deref(),
                )
                .await
            }
        }
    } else {
        pool.get_or_create_checked_with_project(
            session_id.as_deref(),
            browser_session.as_deref(),
            project_id.as_deref(),
        )
        .await
    };
    let inst = match inst_result {
        Ok(i) => i,
        Err(msg) => return json_error(StatusCode::CONFLICT, msg),
    };
    if let Some(p) = project_id.as_deref() {
        // Only adopt an unattributed instance; never re-tag an existing owner project.
        if inst.manager.project_id().is_none() {
            inst.manager.set_project_id(p);
        }
    }
    if let Err(r) = verify_instance_ownership(&inst, None, project_id.as_deref()) {
        return r;
    }
    let scope = scope_for_instance(&state, &inst, session_id.as_deref(), project_id.as_deref());
    apply_scope_to_instance(&inst, scope.as_ref());
    inst.touch();

    if mode == "human" {
        match inst.manager.takeover("human").await {
            Ok(_) => Json(json!({
                "ok": true,
                "mode": "human",
                "control_mode": inst.manager.control_mode(),
            }))
            .into_response(),
            Err(e) => json_error(StatusCode::BAD_GATEWAY, format!("failed to enter human takeover: {e}")),
        }
    } else {
        // Switch back to agent: call sidecar RPC when running (refreshes state); otherwise set locally.
        let result = if inst.manager.is_running() {
            inst.manager.takeover("agent").await.map(|_| ())
        } else {
            inst.manager.set_control_mode("agent");
            Ok(())
        };
        match result {
            Ok(()) => Json(json!({
                "ok": true,
                "mode": "agent",
                "control_mode": inst.manager.control_mode(),
            }))
            .into_response(),
            Err(e) => json_error(StatusCode::BAD_GATEWAY, format!("failed to release human takeover: {e}")),
        }
    }
}

async fn browser_instances_stop(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let v = match parse_json_object(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let session_id = match opt_string_field(&v, "session_id") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let browser_session = match opt_string_field(&v, "browser_session") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let project_id = match opt_string_field(&v, "project_id") {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = validate_browser_session_param(browser_session.as_deref()) {
        return r;
    }
    if let Err(r) = require_browser_scope(session_id.as_deref(), project_id.as_deref()) {
        return r;
    }
    if let Err(r) = validate_browser_target(&state, session_id.as_deref(), project_id.as_deref()) {
        return r;
    }
    let found = if let Some(k) = v.get("key").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        match state.browser_pool.find_by_key(k) {
            Some(existing) => {
                // `key` lookup must not stop an instance owned by another session/project.
                if let Some(sid) = session_id.as_deref()
                    && existing.session_id.as_deref() != Some(sid)
                {
                    return json_error(
                        StatusCode::CONFLICT,
                        "browser instance key belongs to another session",
                    );
                }
                if let Some(pid) = project_id.as_deref()
                    && existing
                        .manager
                        .project_id()
                        .as_deref()
                        .is_some_and(|p| p != pid)
                {
                    return json_error(
                        StatusCode::CONFLICT,
                        "browser instance key belongs to another project",
                    );
                }
                Some(existing)
            }
            None => None,
        }
    } else {
        match state
            .browser_pool
            .find(session_id.as_deref(), browser_session.as_deref())
        {
            Some(existing) => {
                if let Err(r) =
                    verify_instance_ownership(&existing, None, project_id.as_deref())
                {
                    return r;
                }
                Some(existing)
            }
            None => match project_id.as_deref() {
                Some(pid) if session_id.is_none() && browser_session.is_none() => {
                    most_recent_instance_for_project(&state.browser_pool, pid)
                }
                _ => None,
            },
        }
    };
    match found {
        Some(inst) => {
            let key = inst.key.clone();
            // Reject new requests and remove from the pool BEFORE stopping so a concurrent
            // lookup cannot restart Chrome on an instance that is being shut down.
            inst.manager.mark_stopping();
            state.browser_pool.remove_by_key(&key);
            inst.manager.stop().await;
            Json(json!({ "ok": true, "stopped": true, "key": key })).into_response()
        }
        None => Json(json!({ "ok": true, "stopped": false })).into_response(),
    }
}

// ---------------------------------------------------------------------------
// View stream (SSE screencast) & human input
// ---------------------------------------------------------------------------

struct ScreencastLease {
    mgr: Arc<crate::browser::BrowserManager>,
}

impl Drop for ScreencastLease {
    fn drop(&mut self) {
        if self.mgr.remove_screencast_subscriber() == 0 {
            let mgr = Arc::clone(&self.mgr);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    mgr.stop_screencast_if_idle().await;
                });
            }
        }
    }
}

async fn browser_view_stream(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let clean_q = |k: &str| {
        query.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };
    let session_id = clean_q("session_id").or_else(|| clean_q("session"));
    let browser_session = clean_q("browser_session");
    let project_id = clean_q("project_id");
    if let Err(r) = validate_browser_session_param(browser_session.as_deref()) {
        return r;
    }
    if let Err(r) = require_browser_scope(session_id.as_deref(), project_id.as_deref()) {
        return r;
    }
    if let Err(r) = validate_browser_target(&state, session_id.as_deref(), project_id.as_deref()) {
        return r;
    }

    let inst_res = if session_id.is_some() || browser_session.is_some() {
        match state
            .browser_pool
            .find(session_id.as_deref(), browser_session.as_deref())
        {
            Some(existing) => {
                if let Err(r) =
                    verify_instance_ownership(&existing, None, project_id.as_deref())
                {
                    return r;
                }
                // Read-only stream: never re-tag an existing instance just because the request
                // carried a `project_id`; ownership is set only on explicit create/takeover.
                existing.touch();
                Ok(existing)
            }
            None => {
                state
                    .browser_pool
                    .get_or_create_checked_with_project(
                        session_id.as_deref(),
                        browser_session.as_deref(),
                        project_id.as_deref(),
                    )
                    .await
            }
        }
    } else if let Some(pid) = project_id.as_deref() {
        // Project-only request: never borrow another project's most recent instance.
        match most_recent_instance_for_project(&state.browser_pool, pid) {
            Some(existing) => {
                existing.touch();
                Ok(existing)
            }
            None => {
                state
                    .browser_pool
                    .get_or_create_checked_with_project(None, None, Some(pid))
                    .await
            }
        }
    } else {
        // Unscoped stream requests are rejected by `require_browser_scope`; never fall back to
        // the globally most-recent instance (which may belong to another project/session).
        return json_error(
            StatusCode::BAD_REQUEST,
            "project_id or session_id is required",
        );
    };
    let inst = match inst_res {
        Ok(i) => i,
        Err(msg) => return json_error(StatusCode::CONFLICT, msg),
    };
    if let Err(r) = verify_instance_ownership(&inst, None, project_id.as_deref()) {
        return r;
    }
    let scope = scope_for_instance(&state, &inst, session_id.as_deref(), project_id.as_deref());
    apply_scope_to_instance(&inst, scope.as_ref());
    let stream_scope = scope.filter(|policy| policy.is_enforced());
    let mgr = inst.manager.clone();

    // Subscribe before starting screencast so no early frames are lost.
    let mut screencast_rx = mgr.subscribe_screencast();
    let mut control_rx = mgr.subscribe_control_mode();

    if let Err(e) = mgr.ensure_running().await {
        return json_error(
            StatusCode::BAD_GATEWAY,
            format!("failed to start browser instance for view stream: {e}"),
        );
    }

    mgr.add_screencast_subscriber();
    if let Err(e) = mgr
        .request("screencast_start", json!({}), Some(Duration::from_secs(20)))
        .await
    {
        if mgr.remove_screencast_subscriber() == 0 {
            let mgr_cleanup = mgr.clone();
            tokio::spawn(async move {
                mgr_cleanup.stop_screencast_if_idle().await;
            });
        }
        return json_error(
            StatusCode::BAD_GATEWAY,
            format!("failed to start sidecar screencast: {e}"),
        );
    }

    let (out_tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(128);
    tokio::spawn(async move {
        let _lease = ScreencastLease { mgr: mgr.clone() };
        // Initial control frame (mode from latest watch value so it is in sync).
        let initial_mode = control_rx.borrow_and_update().clone();
        let ctrl_payload = json!({ "type": "control", "mode": initial_mode }).to_string();
        if out_tx.send(Ok(Event::default().data(ctrl_payload))).await.is_err() {
            return;
        }

        let mut page_tick = tokio::time::interval(Duration::from_millis(1500));
        page_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        page_tick.tick().await;

        loop {
            tokio::select! {
                _ = out_tx.closed() => break,
                _ = page_tick.tick() => {
                    if !mgr.is_running() {
                        continue;
                    }
                    if let Ok(val) = mgr
                        .request("view", json!({"action": "state"}), Some(Duration::from_secs(3)))
                        .await
                    {
                        // Never surface page URLs outside the project/session scope.
                        if let Some(scope) = &stream_scope
                            && scope.check_reported_urls(&val).is_err()
                        {
                            continue;
                        }
                        let payload = json!({
                            "type": "page",
                            "running": true,
                            "url": val.get("url"),
                            "title": val.get("title"),
                            "tabs": val.get("tabs").cloned().unwrap_or_else(|| json!([])),
                            "active_target_id": val.get("active_target_id"),
                            "screencast_target": val.get("screencast_target"),
                            "can_go_back": val.get("can_go_back").and_then(Value::as_bool).unwrap_or(false),
                            "can_go_forward": val.get("can_go_forward").and_then(Value::as_bool).unwrap_or(false),
                        })
                        .to_string();
                        if out_tx.send(Ok(Event::default().data(payload))).await.is_err() {
                            break;
                        }
                    }
                }
                recv = screencast_rx.recv() => {
                    match recv {
                        Ok(params) => {
                            let data = params.get("data").and_then(Value::as_str).unwrap_or("");
                            let target_id = params.get("target_id").and_then(Value::as_str).unwrap_or("");
                            let meta = params.get("metadata");
                            let width = params
                                .get("width")
                                .and_then(Value::as_u64)
                                .or_else(|| meta.and_then(|m| m.get("width")).and_then(Value::as_u64))
                                .or_else(|| meta.and_then(|m| m.get("deviceWidth")).and_then(Value::as_u64))
                                .unwrap_or(0);
                            let height = params
                                .get("height")
                                .and_then(Value::as_u64)
                                .or_else(|| meta.and_then(|m| m.get("height")).and_then(Value::as_u64))
                                .or_else(|| meta.and_then(|m| m.get("deviceHeight")).and_then(Value::as_u64))
                                .unwrap_or(0);
                            let payload = json!({
                                "type": "frame",
                                "data": data,
                                "width": width,
                                "height": height,
                                "target_id": if target_id.is_empty() { Value::Null } else { json!(target_id) },
                            })
                            .to_string();
                            if out_tx.send(Ok(Event::default().data(payload))).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                changed = control_rx.changed() => {
                    match changed {
                        Ok(()) => {
                            let mode = control_rx.borrow_and_update().clone();
                            let payload = json!({ "type": "control", "mode": mode }).to_string();
                            if out_tx.send(Ok(Event::default().data(payload))).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn browser_view_input(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let v = match parse_json_object(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let event = match v.get("event") {
        Some(ev @ Value::Object(_)) => {
            let kind = ev.get("kind").and_then(Value::as_str);
            match kind {
                Some("mouse" | "key" | "text") => ev.clone(),
                _ => {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        "invalid `event`: `kind` must be one of \"mouse\", \"key\", \"text\"",
                    );
                }
            }
        }
        _ => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "missing or invalid `event` (expected object with `kind`)",
            );
        }
    };

    let session_id = match opt_string_field(&v, "session_id") {
        Ok(s) => s.or_else(|| opt_string_field(&v, "session").ok().flatten()),
        Err(r) => return r,
    };
    let browser_session = match opt_string_field(&v, "browser_session") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let project_id = match opt_string_field(&v, "project_id") {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = validate_browser_session_param(browser_session.as_deref()) {
        return r;
    }
    if let Err(r) = require_browser_scope(session_id.as_deref(), project_id.as_deref()) {
        return r;
    }
    if let Err(r) = validate_browser_target(&state, session_id.as_deref(), project_id.as_deref()) {
        return r;
    }

    let pool = &state.browser_pool;
    let inst = if session_id.is_some() || browser_session.is_some() {
        pool.find(session_id.as_deref(), browser_session.as_deref())
    } else if let Some(pid) = project_id.as_deref() {
        most_recent_instance_for_project(pool, pid)
    } else {
        pool.most_recent_instance()
    };

    let Some(inst) = inst else {
        return json_error(
            StatusCode::CONFLICT,
            "browser instance is not in human control mode",
        );
    };
    if let Err(r) = verify_instance_ownership(&inst, None, project_id.as_deref()) {
        return r;
    }
    let scope = scope_for_instance(&state, &inst, session_id.as_deref(), project_id.as_deref());
    apply_scope_to_instance(&inst, scope.as_ref());
    if inst.manager.control_mode() != "human" {
        return json_error(
            StatusCode::CONFLICT,
            format!(
                "browser input rejected: instance control_mode is `{}` (expected `human` — call takeover mode human first)",
                inst.manager.control_mode()
            ),
        );
    }

    inst.touch();
    match inst
        .manager
        .request("input", event, Some(Duration::from_secs(15)))
        .await
    {
        Ok(_) => Json(json!({ "ok": true })).into_response(),
        Err(e) => json_error(StatusCode::BAD_GATEWAY, format!("failed to dispatch input event: {e}")),
    }
}

// ---------------------------------------------------------------------------
// View page action (`view` RPC): state / navigate / back / forward / reload / tabs
// ---------------------------------------------------------------------------

const VIEW_ACTIONS: [&str; 8] = [
    "state",
    "navigate",
    "back",
    "forward",
    "reload",
    "new_tab",
    "activate_tab",
    "close_tab",
];

/// Normalize a user-entered address-bar URL to http/https/about:blank. Mirrors the sidecar
/// `_normalize_view_url` rules so both layers reject unsupported schemes identically.
fn normalize_view_navigation_url(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("url must not be empty".to_string());
    }
    if text.eq_ignore_ascii_case("about:blank") {
        return Ok("about:blank".to_string());
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Ok(text.to_string());
    }
    let host_part = text.split(|c: char| c == '/' || c.is_whitespace()).next().unwrap_or("");
    let host_only = host_part.split(':').next().unwrap_or("");
    let is_ipv4 = host_only.parse::<std::net::Ipv4Addr>().is_ok();
    // Bare `localhost:8080/...` must be treated as host:port, not a `localhost:` scheme.
    if host_part.to_ascii_lowercase().starts_with("localhost") || host_part.starts_with('[') || is_ipv4 {
        return Ok(format!("http://{text}"));
    }
    let bytes = text.as_bytes();
    if bytes.first().is_some_and(|b| b.is_ascii_alphabetic()) {
        let mut i = 1usize;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'+' | b'.' | b'-'))
        {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b':' {
            return Err("unsupported url scheme: only http/https/about:blank allowed".to_string());
        }
    }
    Ok(format!("https://{text}"))
}

fn view_not_running_json() -> Value {
    json!({
        "ok": true,
        "running": false,
        "url": null,
        "title": null,
        "active_target_id": null,
        "screencast_target": null,
        "can_go_back": false,
        "can_go_forward": false,
        "tabs": [],
    })
}

async fn browser_view_action(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let v = match parse_json_object(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let action = match v.get("action") {
        Some(Value::String(s)) if VIEW_ACTIONS.contains(&s.as_str()) => s.as_str(),
        _ => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "action is required and must be one of state, navigate, back, forward, reload, new_tab, activate_tab, close_tab",
            );
        }
    };

    let session_id_main = match opt_string_field(&v, "session_id") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let session_alias = match opt_string_field(&v, "session") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let session_id = session_id_main.or(session_alias);
    let browser_session = match opt_string_field(&v, "browser_session") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let explicit_key = match opt_string_field(&v, "key") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let project_id = match opt_string_field(&v, "project_id") {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = validate_browser_session_param(browser_session.as_deref()) {
        return r;
    }
    if let Err(r) = require_browser_scope(session_id.as_deref(), project_id.as_deref()) {
        return r;
    }
    if let Err(r) = validate_browser_target(&state, session_id.as_deref(), project_id.as_deref()) {
        return r;
    }
    let url = match opt_string_field(&v, "url") {
        Ok(u) => u,
        Err(r) => return r,
    };
    let tab_id = match opt_string_field(&v, "tab_id") {
        Ok(t) => t,
        Err(r) => return r,
    };
    let ignore_cache: Option<bool> = match v.get("ignore_cache").filter(|x| !x.is_null()) {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "`ignore_cache` must be a boolean or null",
            );
        }
    };

    if action == "navigate" && url.as_deref().is_none_or(|u| u.trim().is_empty()) {
        return json_error(StatusCode::BAD_REQUEST, "navigate requires a non-empty `url`");
    }
    if action == "activate_tab" && tab_id.as_deref().is_none_or(|t| t.trim().is_empty()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "activate_tab requires a non-empty `tab_id`",
        );
    }

    let pool = &state.browser_pool;
    let request_scope = resolve_browser_scope(&state, session_id.as_deref(), project_id.as_deref());

    // Normalize + policy check before creating or launching any browser instance.
    let mut norm_url: Option<String> = None;
    if action == "navigate" || action == "new_tab" {
        if let Some(raw) = url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            match normalize_view_navigation_url(raw) {
                Ok(nu) => norm_url = Some(nu),
                Err(_) => {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        "unsupported url scheme: only http/https/about:blank allowed",
                    );
                }
            }
        } else if action == "new_tab" {
            norm_url = Some("about:blank".to_string());
        }
    }
    if let Some(nu) = norm_url.as_deref().filter(|u| *u != "about:blank") {
        // Project/session scope is checked first (no DNS resolution for out-of-scope hosts).
        if let Err(r) = check_navigation_scope(request_scope.as_ref(), nu) {
            return r;
        }
        match validate_and_normalize_url_async(nu, &pool.policy_config()).await {
            Ok(canonical) => {
                if let Err(r) = check_navigation_scope(request_scope.as_ref(), &canonical) {
                    return r;
                }
                norm_url = Some(canonical);
            }
            Err(reason) if reason.starts_with("invalid URL") => {
                return json_error(StatusCode::BAD_REQUEST, reason);
            }
            Err(reason) => {
                return json_error(StatusCode::FORBIDDEN, format!("blocked by policy: {reason}"));
            }
        }
    }

    let found = if let Some(k) = explicit_key.as_deref() {
        match pool.find_by_key(k) {
            Some(existing) => {
                // `key` lookup must not act on an instance owned by another session/project.
                if let Some(sid) = session_id.as_deref()
                    && existing.session_id.as_deref() != Some(sid)
                {
                    return json_error(
                        StatusCode::CONFLICT,
                        "browser instance key belongs to another session",
                    );
                }
                if let Some(pid) = project_id.as_deref()
                    && existing
                        .manager
                        .project_id()
                        .as_deref()
                        .is_some_and(|p| p != pid)
                {
                    return json_error(
                        StatusCode::CONFLICT,
                        "browser instance key belongs to another project",
                    );
                }
                Some(existing)
            }
            None => None,
        }
    } else if session_id.is_some() || browser_session.is_some() {
        pool.find(session_id.as_deref(), browser_session.as_deref())
    } else if let Some(pid) = project_id.as_deref() {
        most_recent_instance_for_project(pool, pid)
    } else {
        pool.most_recent_instance()
    };

    if action == "state" {
        match found.as_ref() {
            Some(inst) if inst.manager.is_running() => {}
            _ => return Json(view_not_running_json()).into_response(),
        }
    }

    let inst = match found {
        Some(i) => i,
        None => match pool
            .get_or_create_checked_with_project(
                session_id.as_deref(),
                browser_session.as_deref(),
                project_id.as_deref(),
            )
            .await
        {
            Ok(i) => i,
            Err(msg) => return json_error(StatusCode::CONFLICT, msg),
        },
    };
    if let Err(r) = verify_instance_ownership(&inst, None, project_id.as_deref()) {
        return r;
    }
    // Existing instances keep their ownership: view/action is not an explicit takeover and
    // must not re-tag an instance just because the request carried `project_id`.
    let scope = scope_for_instance(&state, &inst, session_id.as_deref(), project_id.as_deref());
    apply_scope_to_instance(&inst, scope.as_ref());
    // The instance-derived scope (e.g. an explicit `key` lookup without session/project params)
    // applies to the navigation target as well.
    if let Some(nu) = norm_url.as_deref().filter(|u| *u != "about:blank") {
        if let Err(r) = check_navigation_scope(scope.as_ref(), nu) {
            return r;
        }
    }
    inst.touch();

    // Human view write actions (navigate/back/forward/reload/new_tab/activate_tab/close_tab)
    // are only allowed while the instance is under explicit human takeover. `state` is
    // read-only and remains available in agent mode.
    if action != "state" && inst.manager.is_running() && inst.manager.control_mode() != "human" {
        return json_error(
            StatusCode::CONFLICT,
            "browser view write actions require human takeover (call /api/browser/takeover mode human first)",
        );
    }

    let mut params = json!({ "action": action });
    if let Some(u) = norm_url.as_deref() {
        params["url"] = json!(u);
    }
    if let Some(tid) = tab_id.as_deref() {
        params["tab_id"] = json!(tid);
    }
    if let Some(ic) = ignore_cache {
        params["ignore_cache"] = json!(ic);
    }
    let timeout = if action == "state" {
        VIEW_STATE_TIMEOUT
    } else {
        VIEW_WRITE_TIMEOUT
    };

    match inst.manager.request("view", params, Some(timeout)).await {
        Ok(val) => {
            // Defense in depth: never surface view state whose URL violates the project/session
            // scope or the URL/SSRF policy (e.g. after back/forward/reload or an external
            // navigation).
            if let Some(scope) = scope.as_ref().filter(|policy| policy.is_enforced())
                && let Err(err) = scope.check_reported_urls(&val)
            {
                return json_error(StatusCode::FORBIDDEN, err.to_string());
            }
            if let Some(resp_url) = val
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case("about:blank"))
            {
                if let Err(reason) =
                    crate::browser::policy::check_url_policy_async(resp_url, &pool.policy_config()).await
                {
                    return json_error(
                        StatusCode::FORBIDDEN,
                        format!("blocked by policy: {reason}"),
                    );
                }
            }
            let mut obj = match val {
                Value::Object(m) => m,
                _ => serde_json::Map::new(),
            };
            obj.entry("ok").or_insert_with(|| json!(true));
            obj.entry("running").or_insert_with(|| json!(true));
            obj.entry("url").or_insert(Value::Null);
            obj.entry("title").or_insert(Value::Null);
            obj.entry("active_target_id").or_insert(Value::Null);
            obj.entry("screencast_target").or_insert(Value::Null);
            obj.entry("can_go_back").or_insert_with(|| json!(false));
            obj.entry("can_go_forward").or_insert_with(|| json!(false));
            obj.entry("tabs").or_insert_with(|| json!([]));
            Json(Value::Object(obj)).into_response()
        }
        Err(e) => {
            let err_text = e.to_string();
            let lower = err_text.to_ascii_lowercase();
            let msg = format!("browser view action failed: {err_text}");
            if (lower.contains("blocked") && lower.contains("policy")) || lower.contains("out of scope") {
                json_error(StatusCode::FORBIDDEN, msg)
            } else if lower.contains("human")
                && (lower.contains("takeover") || lower.contains("control"))
            {
                json_error(
                    StatusCode::CONFLICT,
                    format!(
                        "{msg} (call /api/browser/takeover mode human first)"
                    ),
                )
            } else {
                json_error(StatusCode::BAD_GATEWAY, msg)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Screenshot files (searches root + instance subdirectories)
// ---------------------------------------------------------------------------

pub fn is_valid_screenshot_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name.chars().count() <= MAX_SCREENSHOT_FILENAME_CHARS
        && !name.starts_with("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn screenshot_content_type(filename: &str) -> &'static str {
    let ext = FsPath::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        _ => "application/octet-stream",
    }
}

fn instance_owner_project(state: &WebState, inst: &BrowserInstance) -> Option<String> {
    inst.manager
        .project_id()
        .or_else(|| inst.project_id.clone())
        .or_else(|| {
            let session_id = inst.session_id.as_deref()?;
            let meta = session_meta::load(&state.session_dir, session_id);
            state.session_project_id(meta.as_ref())
        })
}

/// Candidate screenshot directories for a scoped lookup: only the shared root (unscoped,
/// legacy files without an owning instance) plus instance directories owned by the requested
/// project/session. Unscoped lookups are limited to the implicit default project and
/// unattributed instances so they can never read another project's screenshots.
fn candidate_dirs(
    state: &WebState,
    session_id: Option<&str>,
    project_id: Option<&str>,
) -> Vec<PathBuf> {
    let explicit_scope = session_id.is_some() || project_id.is_some();
    let implicit_project = if explicit_scope {
        None
    } else {
        state.projects.default_project_id()
    };
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_dir = |d: PathBuf| {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    };
    if !explicit_scope {
        push_dir(state.browser_files_dir.clone());
    }
    for inst in state.browser_pool.all_instances() {
        let owner_project = instance_owner_project(state, &inst);
        let matches = if let Some(session_id) = session_id {
            let session_ok = inst.session_id.as_deref() == Some(session_id);
            let project_ok =
                project_id.is_none_or(|pid| owner_project.as_deref() == Some(pid));
            session_ok && project_ok
        } else if let Some(project_id) = project_id {
            owner_project.as_deref() == Some(project_id)
        } else {
            match owner_project.as_deref() {
                Some(owner) => implicit_project.as_deref() == Some(owner),
                None => true,
            }
        };
        if matches {
            push_dir(inst.manager.screenshot_dir().to_path_buf());
        }
    }
    dirs
}

async fn browser_tool_file(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let filename = match path {
        Ok(Path(name)) => name,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, format!("invalid filename: {err}")),
    };
    if !is_valid_screenshot_filename(&filename) {
        return json_error(StatusCode::BAD_REQUEST, "invalid screenshot filename");
    }
    let clean_q = |key: &str| {
        query
            .get(key)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let session_id = clean_q("session_id").or_else(|| clean_q("session"));
    let project_id = clean_q("project_id");
    if let Err(response) =
        validate_browser_target(&state, session_id.as_deref(), project_id.as_deref())
    {
        return response;
    }

    for dir in candidate_dirs(&state, session_id.as_deref(), project_id.as_deref()) {
        let full_path = dir.join(&filename);
        match tokio::fs::metadata(&full_path).await {
            Ok(meta) if meta.is_file() => {
                match tokio::fs::read(&full_path).await {
                    Ok(bytes) => {
                        let mut response = (StatusCode::OK, bytes).into_response();
                        let headers = response.headers_mut();
                        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(screenshot_content_type(&filename)));
                        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                        return response;
                    }
                    Err(_) => continue,
                }
            }
            _ => continue,
        }
    }
    json_error(StatusCode::NOT_FOUND, "file not found")
}


#[cfg(test)]
mod view_tests {
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::browser::fake::FakeSidecar;
    use crate::browser::{BrowserManagerConfig, BrowserPool, BrowserPolicyConfig};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use crate::traffic::{TrafficConfig, TrafficStore};
    use crate::web::{WebState, router};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    use super::normalize_view_navigation_url;

    fn make_state(
        dir: &TempDir,
        fake_cfg: &BrowserManagerConfig,
        policy: BrowserPolicyConfig,
    ) -> Arc<WebState> {
        let mut cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            browser_python: Some(dir.path().join("missing-python").join("python")),
            ..Config::default()
        };
        cfg.browser_block_private = policy.block_private;
        cfg.browser_allow_domains = policy.allow_domains.clone();
        cfg.browser_block_domains = policy.block_domains.clone();

        let mut bcfg = fake_cfg.clone();
        bcfg.policy = policy;
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = Arc::new(BrowserPool::new(
            bcfg,
            traffic,
            dir.path().join("profiles"),
            dir.path().join("screenshots"),
        ));
        let state = WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        )
        .with_browser_pool(pool);
        // Browser endpoints require the referenced chat session to exist (meta or transcript).
        let _ = std::fs::create_dir_all(&state.session_dir);
        for id in ["v1", "s-off", "s-shell", "bp1", "bp2", "vn1", "th1", "vs-page"] {
            std::fs::write(state.session_dir.join(format!("{id}.jsonl")), "").unwrap();
        }
        Arc::new(state)
    }

    fn seed_session(state: &WebState, id: &str) {
        let _ = std::fs::create_dir_all(&state.session_dir);
        std::fs::write(state.session_dir.join(format!("{id}.jsonl")), "").unwrap();
    }

    fn seed_session_in_project(state: &WebState, id: &str, project_id: Option<&str>) {
        let _ = std::fs::create_dir_all(&state.session_dir);
        let mut meta = crate::session_meta::SessionMeta::fresh(
            id,
            "Test Session",
            state.cwd.to_string_lossy().into_owned(),
        );
        meta.project_id = project_id.map(str::to_string);
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }

    async fn create_project_via_http(app: &Router, name: &str) -> String {
        let (st, body) = send(
            app,
            post_json("/api/projects", json!({"name": name})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        parse_body(&body)["project"]["id"].as_str().unwrap().to_string()
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, bytes)
    }

    fn post_json(uri: &str, v: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&v).unwrap()))
            .unwrap()
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn parse_body(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).unwrap_or_else(|e| {
            panic!("invalid JSON body ({e}): {}", String::from_utf8_lossy(bytes))
        })
    }

    #[test]
    fn view_url_normalization_rules() {
        let cases: [(&str, &str); 12] = [
            ("example.com", "https://example.com"),
            ("  example.com/path?q=1 ", "https://example.com/path?q=1"),
            ("localhost:8080/x", "http://localhost:8080/x"),
            ("localhost", "http://localhost"),
            ("LOCALHOST:3000", "http://LOCALHOST:3000"),
            ("192.168.1.2:9000", "http://192.168.1.2:9000"),
            ("10.0.0.5", "http://10.0.0.5"),
            ("[::1]:8080", "http://[::1]:8080"),
            ("http://a.com", "http://a.com"),
            ("HTTPS://A.com/Path", "HTTPS://A.com/Path"),
            ("about:blank", "about:blank"),
            ("ABOUT:BLANK", "about:blank"),
        ];
        for (raw, expected) in cases {
            assert_eq!(
                normalize_view_navigation_url(raw).as_deref(),
                Ok(expected),
                "input {raw:?}"
            );
        }
        for bad in [
            "",
            "   ",
            "file:///etc/passwd",
            "javascript:1",
            "javascript:alert(1)",
            "data:text/html,x",
            "chrome://settings",
            "about:config",
            "ftp://example.com",
            "ws://127.0.0.1:1234",
        ] {
            assert!(
                normalize_view_navigation_url(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn view_action_validation_rejects_bad_input_without_starting() {
        let dir = TempDir::new("view-val");
        let fake = FakeSidecar::new("view-val-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());

        let bad_bodies: Vec<Value> = vec![
            json!({}),
            json!({"action": "bogus", "session_id": "v1"}),
            json!({"action": 123, "session_id": "v1"}),
            json!({"action": "navigate", "session_id": "v1"}),
            json!({"action": "navigate", "session_id": "v1", "url": ""}),
            json!({"action": "navigate", "session_id": "v1", "url": "   "}),
            json!({"action": "navigate", "session_id": "v1", "url": 123}),
            json!({"action": "navigate", "session_id": "v1", "url": "javascript:alert(1)"}),
            json!({"action": "navigate", "session_id": "v1", "url": "file:///etc/passwd"}),
            json!({"action": "navigate", "session_id": "v1", "url": "data:text/html,x"}),
            json!({"action": "new_tab", "session_id": "v1", "url": "chrome://settings"}),
            json!({"action": "activate_tab", "session_id": "v1"}),
            json!({"action": "activate_tab", "session_id": "v1", "tab_id": "  "}),
            json!({"action": "reload", "session_id": "v1", "ignore_cache": "yes"}),
        ];
        for body in bad_bodies {
            let (st, b) = send(&app, post_json("/api/browser/view/action", body.clone())).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "body={body} resp={}", String::from_utf8_lossy(&b));
            assert!(state.browser_pool.is_empty(), "invalid request must not create instance");
        }

        // Non-object JSON body also 400.
        let req = Request::builder()
            .method("POST")
            .uri("/api/browser/view/action")
            .header("content-type", "application/json")
            .body(Body::from("[1,2]"))
            .unwrap();
        let (st, _) = send(&app, req).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let (_, sb) = send(&app, get("/api/browser/status")).await;
        assert_eq!(parse_body(&sb)["running"], false);
        assert!(state.browser_pool.is_empty());
    }

    #[tokio::test]
    async fn view_action_state_not_running_never_starts_chrome() {
        let dir = TempDir::new("view-state-off");
        let fake = FakeSidecar::new("view-state-off-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());

        // Missing project_id/session_id is rejected (400): an unscoped request must not
        // resolve another project's instance.
        let (st0, b0) = send(&app, post_json("/api/browser/view/action", json!({"action": "state"}))).await;
        assert_eq!(st0, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b0));
        assert!(
            parse_body(&b0)["error"].as_str().unwrap_or("").contains("project_id or session_id is required"),
            "{}",
            String::from_utf8_lossy(&b0)
        );
        assert!(state.browser_pool.is_empty(), "state must not create pool instance");

        let (st2, b2) = send(
            &app,
            post_json("/api/browser/view/action", json!({"action": "state", "session_id": "s-off"})),
        )
        .await;
        assert_eq!(st2, StatusCode::OK);
        assert_eq!(
            parse_body(&b2),
            json!({
                "ok": true, "running": false, "url": null, "title": null,
                "active_target_id": null, "screencast_target": null,
                "can_go_back": false, "can_go_forward": false, "tabs": []
            })
        );
        assert!(state.browser_pool.is_empty());

        // Pre-existing shell instance that is not running: still 200 running:false, never spawned.
        let inst = state.browser_pool.get_or_create(Some("s-shell"), None);
        assert!(!inst.manager.is_running());
        let (st3, b3) = send(
            &app,
            post_json("/api/browser/view/action", json!({"action": "state", "session_id": "s-shell"})),
        )
        .await;
        assert_eq!(st3, StatusCode::OK);
        assert_eq!(parse_body(&b3)["running"], false);
        assert!(!inst.manager.is_running());
        assert!(!inst.manager.screenshot_dir().join("rpc_log.jsonl").exists());
    }

    #[tokio::test]
    async fn view_action_policy_blocks_urls_with_403() {
        // block_private=true blocks loopback private IPs.
        let dir_a = TempDir::new("view-pol-priv");
        let fake_a = FakeSidecar::new("view-pol-priv-fake");
        let state_a = make_state(
            &dir_a,
            &fake_a.config(),
            BrowserPolicyConfig { block_private: true, ..Default::default() },
        );
        let app_a = router(state_a.clone());
        for body in [
            json!({"session_id": "bp1", "action": "navigate", "url": "http://127.0.0.1:1/"}),
            json!({"session_id": "bp1", "action": "new_tab", "url": "http://127.0.0.1:1/"}),
        ] {
            let (st, b) = send(&app_a, post_json("/api/browser/view/action", body)).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
            assert!(parse_body(&b)["error"].as_str().unwrap_or("").contains("blocked by policy"));
        }
        assert!(state_a.browser_pool.find(Some("bp1"), None).is_none());
        assert!(state_a.browser_pool.is_empty());

        // Cloud metadata IP blocked even when block_private=false.
        let dir_b = TempDir::new("view-pol-meta");
        let fake_b = FakeSidecar::new("view-pol-meta-fake");
        let state_b = make_state(
            &dir_b,
            &fake_b.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app_b = router(state_b.clone());
        let (st, b) = send(
            &app_b,
            post_json(
                "/api/browser/view/action",
                json!({"session_id": "bp2", "action": "navigate", "url": "http://169.254.169.254/"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        assert!(parse_body(&b)["error"].as_str().unwrap_or("").contains("blocked by policy"));
        assert!(state_b.browser_pool.is_empty());
    }

    #[tokio::test]
    async fn view_action_navigate_and_tab_actions_work_with_fake() {
        let dir = TempDir::new("view-fake-ok");
        let fake = FakeSidecar::new("view-fake-ok-sidecar");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());
        let p1 = "http://127.0.0.1:9/page1";
        let p2 = "http://127.0.0.1:9/page2";

        // View write actions require explicit human takeover.
        let (st_h, bh) = send(
            &app,
            post_json("/api/browser/takeover", json!({"session_id": "vn1", "mode": "human"})),
        )
        .await;
        assert_eq!(st_h, StatusCode::OK, "{}", String::from_utf8_lossy(&bh));

        let (st, b) = send(
            &app,
            post_json("/api/browser/view/action", json!({"session_id": "vn1", "action": "navigate", "url": p1})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v = parse_body(&b);
        assert_eq!(v["ok"], true);
        assert_eq!(v["running"], true);
        assert_eq!(v["url"], p1);
        assert!(v["title"].is_string());
        assert!(v["active_target_id"].is_string());
        assert!(v["can_go_back"].is_boolean());
        assert!(v["can_go_forward"].is_boolean());
        assert!(v["screencast_target"].is_null() || v["screencast_target"].is_string());
        let tabs = v["tabs"].as_array().expect("tabs array");
        assert!(!tabs.is_empty());
        assert!(tabs[0]["target_id"].is_string());
        assert!(tabs[0]["active"].is_boolean());

        // `/api/browser/status` cache updated by view navigate.
        let (_, sb) = send(&app, get("/api/browser/status")).await;
        let sv = parse_body(&sb);
        assert_eq!(sv["running"], true);
        assert_eq!(sv["url"], p1);
        assert_eq!(sv["instances"][0]["url"], p1);
        let status_tabs = sv["instances"][0]["tabs"].as_array().unwrap();
        assert!(!status_tabs.is_empty());
        assert!(status_tabs.iter().any(|t| t["url"] == p1 && t["target_id"].as_str().is_some_and(|s| !s.is_empty())));

        // History navigation via view back / forward / reload.
        let (_, b2) = send(
            &app,
            post_json("/api/browser/view/action", json!({"session_id": "vn1", "action": "navigate", "url": p2})),
        )
        .await;
        assert_eq!(parse_body(&b2)["url"], p2);

        let (_, bb) = send(&app, post_json("/api/browser/view/action", json!({"session_id": "vn1", "action": "back"}))).await;
        let vb = parse_body(&bb);
        assert_eq!(vb["url"], p1);
        assert_eq!(vb["can_go_forward"], true);

        let (_, bf) = send(&app, post_json("/api/browser/view/action", json!({"session_id": "vn1", "action": "forward"}))).await;
        assert_eq!(parse_body(&bf)["url"], p2);

        let (st_r, br) = send(
            &app,
            post_json("/api/browser/view/action", json!({"session_id": "vn1", "action": "reload", "ignore_cache": true})),
        )
        .await;
        assert_eq!(st_r, StatusCode::OK);
        assert_eq!(parse_body(&br)["url"], p2);

        // new_tab -> activate_tab -> close_tab -> close last tab (auto replacement).
        let (_, bn) = send(&app, post_json("/api/browser/view/action", json!({"session_id": "vn1", "action": "new_tab"}))).await;
        let vn = parse_body(&bn);
        let tabs_n = vn["tabs"].as_array().unwrap();
        assert!(tabs_n.len() >= 2, "new_tab must add a tab: {vn}");
        let new_tid = vn["active_target_id"].as_str().unwrap().to_string();
        assert!(tabs_n.iter().any(|t| t["target_id"] == new_tid && t["active"] == true));

        let first_tid = tabs_n.iter().find(|t| t["target_id"] != new_tid).unwrap()["target_id"].as_str().unwrap().to_string();
        let (_, ba) = send(
            &app,
            post_json("/api/browser/view/action", json!({"session_id": "vn1", "action": "activate_tab", "tab_id": first_tid})),
        )
        .await;
        assert_eq!(parse_body(&ba)["active_target_id"], first_tid);

        let (_, bc1) = send(&app, post_json("/api/browser/view/action", json!({"session_id": "vn1", "action": "close_tab"}))).await;
        assert_eq!(parse_body(&bc1)["tabs"].as_array().unwrap().len(), 1);
        let (_, bc2) = send(&app, post_json("/api/browser/view/action", json!({"session_id": "vn1", "action": "close_tab"}))).await;
        let st_bc2 = parse_body(&bc2);
        assert!(!st_bc2["tabs"].as_array().unwrap().is_empty(), "closing last tab must keep one tab");

        // Lookup by `key` works when scoped to the owning session; unknown key for state
        // returns running:false without creating.
        let inst = state.browser_pool.find(Some("vn1"), None).unwrap();
        let (stk, bk) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"session_id": "vn1", "key": inst.key, "action": "state"}),
            ),
        )
        .await;
        assert_eq!(stk, StatusCode::OK);
        assert_eq!(parse_body(&bk)["running"], true);

        let pool_len_before = state.browser_pool.len();
        let (_, bku) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"session_id": "vn1", "key": "nonexistent-key-xyz", "action": "state"}),
            ),
        )
        .await;
        assert_eq!(parse_body(&bku)["running"], false);
        assert_eq!(state.browser_pool.len(), pool_len_before);

        inst.manager.stop().await;
    }

    #[tokio::test]
    async fn view_action_after_takeover_human_and_status_cache() {
        let dir = TempDir::new("view-takeover-http");
        let fake = FakeSidecar::new("view-takeover-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());

        let (st, b) = send(&app, post_json("/api/browser/takeover", json!({"session_id": "th1", "mode": "human"}))).await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));

        let (_, sb) = send(&app, get("/api/browser/status")).await;
        let sv = parse_body(&sb);
        assert_eq!(sv["running"], true);
        assert!(sv["url"].is_string(), "takeover human must populate cached url: {sv}");
        assert!(!sv["instances"][0]["tabs"].as_array().unwrap().is_empty());

        // `view` navigate is allowed during human takeover and refreshes status.
        let url = "http://127.0.0.1:9/hitl-page";
        let (stn, bn) = send(
            &app,
            post_json("/api/browser/view/action", json!({"session_id": "th1", "action": "navigate", "url": url})),
        )
        .await;
        assert_eq!(stn, StatusCode::OK, "{}", String::from_utf8_lossy(&bn));
        assert_eq!(parse_body(&bn)["url"], url);
        let (_, sb2) = send(&app, get("/api/browser/status")).await;
        assert_eq!(parse_body(&sb2)["url"], url);

        if let Some(inst) = state.browser_pool.find(Some("th1"), None) {
            inst.manager.stop().await;
        }
    }

    fn drain_sse_events(buf: &mut Vec<u8>) -> Vec<Value> {
        let mut out = Vec::new();
        loop {
            let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") else {
                break;
            };
            let chunk: Vec<u8> = buf.drain(..pos + 2).collect();
            let text = String::from_utf8_lossy(&chunk);
            let data_lines: Vec<&str> = text
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(|s| s.trim_start())
                .collect();
            if data_lines.is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(&data_lines.join("\n")) {
                out.push(v);
            }
        }
        out
    }

    #[tokio::test]
    async fn view_stream_emits_periodic_page_events_alongside_frames() {
        let dir = TempDir::new("view-sse-page");
        let fake = FakeSidecar::new("view-sse-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());

        let (st_h, _) = send(
            &app,
            post_json("/api/browser/takeover", json!({"session_id": "vs-page", "mode": "human"})),
        )
        .await;
        assert_eq!(st_h, StatusCode::OK);

        let target_url = "http://127.0.0.1:9/sse-page";
        let (st, _) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"session_id": "vs-page", "action": "navigate", "url": target_url}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let res = app.clone().oneshot(get("/api/browser/view/stream?session_id=vs-page")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let ct = res.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(ct.starts_with("text/event-stream"), "{ct}");
        let mut body = res.into_body();

        let mut buf: Vec<u8> = Vec::new();
        let mut saw_control = false;
        let mut saw_frame = false;
        let mut saw_frame_target = false;
        let mut page_ev: Option<Value> = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);

        while tokio::time::Instant::now() < deadline {
            for ev in drain_sse_events(&mut buf) {
                match ev["type"].as_str() {
                    Some("control") => saw_control = true,
                    Some("frame") => {
                        if ev["data"].as_str().is_some_and(|s| !s.is_empty()) {
                            saw_frame = true;
                        }
                        if ev["target_id"].as_str().is_some_and(|s| !s.is_empty()) {
                            saw_frame_target = true;
                        }
                    }
                    Some("page") => page_ev = Some(ev),
                    _ => {}
                }
            }
            if saw_control && saw_frame && saw_frame_target && page_ev.is_some() {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let slice = remaining.min(Duration::from_millis(500));
            if let Ok(Some(Ok(frame))) = tokio::time::timeout(slice, body.frame()).await {
                if let Ok(data) = frame.into_data() {
                    buf.extend_from_slice(&data);
                }
            }
        }
        drop(body);

        assert!(saw_control, "initial control frame still emitted");
        assert!(saw_frame, "screencast frame frames still emitted");
        assert!(saw_frame_target, "frame payload binds target_id");
        let pe = page_ev.expect("expected at least one periodic page SSE event");
        assert_eq!(pe["running"], true);
        assert!(pe["url"].is_string(), "page url field: {pe}");
        assert_eq!(pe["url"], target_url);
        assert!(pe["tabs"].is_array());
        assert!(!pe["tabs"].as_array().unwrap().is_empty());
        assert!(pe["can_go_back"].is_boolean());
        assert!(pe["can_go_forward"].is_boolean());
        assert!(pe.as_object().unwrap().contains_key("active_target_id"));
        assert!(pe.as_object().unwrap().contains_key("screencast_target"));

        if let Some(inst) = state.browser_pool.find(Some("vs-page"), None) {
            inst.manager.stop().await;
        }
    }

    #[tokio::test]
    async fn browser_endpoints_validate_project_id_and_session_id() {
        let dir = TempDir::new("view-id-validation");
        let fake = FakeSidecar::new("view-id-validation-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());
        seed_session(&state, "valid-sess");
        let default_id = state.projects.default_project_id().unwrap();

        // Unknown project_id -> 400 `unknown project_id`, no instance created.
        for req in [
            post_json(
                "/api/browser/takeover",
                json!({"session_id": "valid-sess", "mode": "agent", "project_id": "missing-project"}),
            ),
            post_json(
                "/api/browser/view/action",
                json!({"action": "state", "session_id": "valid-sess", "project_id": "missing-project"}),
            ),
            get("/api/browser/view/stream?session_id=valid-sess&project_id=missing-project"),
        ] {
            let (st, b) = send(&app, req).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
            assert!(
                parse_body(&b)["error"].as_str().unwrap_or("").contains("unknown project_id"),
                "{}",
                String::from_utf8_lossy(&b)
            );
            assert!(state.browser_pool.is_empty(), "invalid project must not create instance");
        }

        // Malformed session_id -> 400.
        let overlong = "a".repeat(129);
        for bad_id in ["../etc", "bad id", "a.b", overlong.as_str()] {
            let (st, b) = send(
                &app,
                post_json(
                    "/api/browser/takeover",
                    json!({"session_id": bad_id, "mode": "agent"}),
                ),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_id}: {}", String::from_utf8_lossy(&b));
            assert!(
                parse_body(&b)["error"].as_str().unwrap_or("").contains("invalid session_id"),
                "{}",
                String::from_utf8_lossy(&b)
            );
            assert!(state.browser_pool.is_empty());
        }

        // Valid-format but non-existent session -> 400 across endpoints.
        for req in [
            post_json("/api/browser/takeover", json!({"session_id": "ghost-sess", "mode": "agent"})),
            post_json(
                "/api/browser/view/action",
                json!({"action": "state", "session_id": "ghost-sess"}),
            ),
            get("/api/browser/view/stream?session_id=ghost-sess"),
            post_json(
                "/api/browser/view/input",
                json!({"session_id": "ghost-sess", "event": {"kind": "mouse", "x": 1, "y": 2}}),
            ),
            post_json("/api/browser/instances/stop", json!({"session_id": "ghost-sess"})),
        ] {
            let (st, b) = send(&app, req).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
            assert!(
                parse_body(&b)["error"].as_str().unwrap_or("").contains("unknown session_id"),
                "{}",
                String::from_utf8_lossy(&b)
            );
            assert!(state.browser_pool.is_empty(), "unknown session must not create instance");
        }

        // Existing session + existing project pass validation.
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/takeover",
                json!({"session_id": "valid-sess", "mode": "agent", "project_id": default_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let inst = state.browser_pool.find(Some("valid-sess"), None).expect("instance");
        assert_eq!(inst.manager.project_id().as_deref(), Some(default_id.as_str()));
        inst.manager.stop().await;
    }

    #[tokio::test]
    async fn view_stream_and_view_action_do_not_retag_existing_instance() {
        let dir = TempDir::new("view-no-retag");
        let fake = FakeSidecar::new("view-no-retag-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());
        let default_id = state.projects.default_project_id().unwrap();
        let other_id = create_project_via_http(&app, "Other Project").await;
        // Two sessions in two different projects.
        seed_session_in_project(&state, "lock-sess", Some(&default_id));
        seed_session_in_project(&state, "other-sess", Some(&other_id));

        // Each session's takeover creates its own project-owned instance.
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/takeover",
                json!({"session_id": "lock-sess", "mode": "agent", "project_id": default_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let inst = state.browser_pool.find(Some("lock-sess"), None).unwrap();
        assert_eq!(inst.manager.project_id().as_deref(), Some(default_id.as_str()));
        let (st, _) = send(
            &app,
            post_json(
                "/api/browser/takeover",
                json!({"session_id": "other-sess", "mode": "agent", "project_id": other_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let other_inst = state.browser_pool.find(Some("other-sess"), None).unwrap();
        assert_eq!(other_inst.manager.project_id().as_deref(), Some(other_id.as_str()));

        // Pairing a session with a different project is rejected (403) on every endpoint.
        let res = app
            .clone()
            .oneshot(get(&format!(
                "/api/browser/view/stream?session_id=lock-sess&project_id={other_id}"
            )))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"action": "state", "session_id": "lock-sess", "project_id": other_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        assert!(
            parse_body(&b)["error"].as_str().unwrap_or("").contains("conflict"),
            "{}",
            String::from_utf8_lossy(&b)
        );
        assert_eq!(inst.manager.project_id().as_deref(), Some(default_id.as_str()));

        // Consistent session + project works and keeps ownership unchanged.
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"action": "state", "session_id": "lock-sess", "project_id": default_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(inst.manager.project_id().as_deref(), Some(default_id.as_str()));

        // Project-only requests select that project's own instance (never another project's
        // most-recent one) and never re-tag it.
        let res = app
            .clone()
            .oneshot(get(&format!("/api/browser/view/stream?project_id={other_id}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        drop(res.into_body());
        assert_eq!(state.browser_pool.len(), 2, "project-only stream must not create an extra instance");
        assert_eq!(inst.manager.project_id().as_deref(), Some(default_id.as_str()));
        assert_eq!(other_inst.manager.project_id().as_deref(), Some(other_id.as_str()));

        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"action": "state", "project_id": other_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(state.browser_pool.len(), 2);

        inst.manager.stop().await;
        other_inst.manager.stop().await;
    }

    #[tokio::test]
    async fn browser_endpoints_enforce_scope_project_ownership_and_key_ownership() {
        let dir = TempDir::new("browser-scope-gate");
        let fake = FakeSidecar::new("browser-scope-gate-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());
        let cwd = dir.path().join("proj-cwd");
        std::fs::create_dir_all(&cwd).unwrap();
        let scoped = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Browser Scoped".into(),
                description: None,
                color: None,
                cwd: Some(cwd.to_string_lossy().into_owned()),
                scope: Some(crate::scope::ScopePolicy {
                    domains: vec!["localhost".into()],
                    ..Default::default()
                }),
            })
            .unwrap();
        let other_id = create_project_via_http(&app, "Browser Other").await;
        seed_session_in_project(&state, "scoped-sess", Some(&scoped.id));
        seed_session_in_project(&state, "other-sess", Some(&other_id));

        // Takeover with a conflicting project_id is rejected before any instance is created.
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/takeover",
                json!({"session_id": "scoped-sess", "mode": "human", "project_id": other_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        assert!(state.browser_pool.is_empty());

        // Valid takeover forwards the project scope to the sidecar (`start.scope`).
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/takeover",
                json!({"session_id": "scoped-sess", "mode": "human", "project_id": scoped.id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let inst = state.browser_pool.find(Some("scoped-sess"), None).unwrap();
        let start_params: Value = serde_json::from_str(
            &std::fs::read_to_string(inst.manager.screenshot_dir().join("start_params.json"))
                .expect("start_params.json written by fake sidecar"),
        )
        .unwrap();
        assert_eq!(
            start_params["scope"]["domains"],
            json!(["localhost"]),
            "project scope must be forwarded to the sidecar: {start_params}"
        );

        // Out-of-scope navigation is rejected with 403 `out of scope` (before URL policy/DNS).
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"session_id": "scoped-sess", "action": "navigate", "url": "http://evil.example/x"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        assert!(
            parse_body(&b)["error"].as_str().unwrap_or("").contains("out of scope"),
            "{}",
            String::from_utf8_lossy(&b)
        );

        // In-scope navigation passes both the scope and the URL policy.
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"session_id": "scoped-sess", "action": "navigate", "url": "http://localhost:9/ok"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(parse_body(&b)["url"], "http://localhost:9/ok");

        // Wrong key: an instance owned by another session/project cannot be acted on or stopped.
        let (st, _) = send(
            &app,
            post_json(
                "/api/browser/takeover",
                json!({"session_id": "other-sess", "mode": "agent", "project_id": other_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let other_inst = state.browser_pool.find(Some("other-sess"), None).unwrap();
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({
                    "session_id": "scoped-sess",
                    "project_id": scoped.id,
                    "key": other_inst.key,
                    "action": "state"
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/instances/stop",
                json!({
                    "session_id": "scoped-sess",
                    "project_id": scoped.id,
                    "key": other_inst.key
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        assert!(
            state.browser_pool.find(Some("other-sess"), None).is_some(),
            "another session's instance must not be stopped through a forged key"
        );

        // An explicit key without project_id/session_id is rejected (400): unscoped requests
        // must not resolve another project's instance.
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"key": inst.key, "action": "navigate", "url": "http://evil.example/x"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        assert!(
            parse_body(&b)["error"].as_str().unwrap_or("").contains("project_id or session_id is required"),
            "{}",
            String::from_utf8_lossy(&b)
        );
        // With the owning session named, the same key lookup enforces its scope and rejects
        // out-of-scope navigation.
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"session_id": "scoped-sess", "key": inst.key, "action": "navigate", "url": "http://evil.example/x"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        assert!(
            parse_body(&b)["error"].as_str().unwrap_or("").contains("out of scope"),
            "{}",
            String::from_utf8_lossy(&b)
        );

        inst.manager.stop().await;
        other_inst.manager.stop().await;
    }

    #[tokio::test]
    async fn view_write_requires_human_takeover_and_forwards_canonical_url() {
        let dir = TempDir::new("view-human-gate");
        let fake = FakeSidecar::new("view-human-gate-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());
        seed_session(&state, "gate-sess");

        // Start the instance in agent mode (read-only state is allowed).
        let (st, b) = send(
            &app,
            post_json("/api/browser/takeover", json!({"session_id": "gate-sess", "mode": "agent"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let inst = state.browser_pool.find(Some("gate-sess"), None).unwrap();
        inst.manager.ensure_running().await.unwrap();
        assert_eq!(inst.manager.control_mode(), "agent");
        let (st, b) = send(
            &app,
            post_json("/api/browser/view/action", json!({"session_id": "gate-sess", "action": "state"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));

        // Running instance in agent mode rejects view write actions with 409.
        for action in ["navigate", "reload", "new_tab", "close_tab"] {
            let mut body = json!({"session_id": "gate-sess", "action": action});
            if action == "navigate" {
                body["url"] = json!("http://127.0.0.1:9/x");
            }
            let (st, b) = send(&app, post_json("/api/browser/view/action", body)).await;
            assert_eq!(st, StatusCode::CONFLICT, "{action}: {}", String::from_utf8_lossy(&b));
        }

        // Invalid browser_session charset (colon) -> 400.
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"session_id": "gate-sess", "browser_session": "A:B", "action": "state"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));

        // Human takeover enables write actions; the sidecar receives the WHATWG canonical URL.
        let (st, _) = send(
            &app,
            post_json("/api/browser/takeover", json!({"session_id": "gate-sess", "mode": "human"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/action",
                json!({"session_id": "gate-sess", "action": "navigate", "url": "HTTP://127.0.0.1:9/a\\b"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let log = std::fs::read_to_string(inst.manager.screenshot_dir().join("rpc_log.jsonl")).unwrap();
        let nav = log
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["method"] == "view" && v["params"]["action"] == "navigate")
            .last()
            .expect("view navigate RPC logged");
        assert_eq!(nav["params"]["url"], "http://127.0.0.1:9/a/b");

        inst.manager.stop().await;
    }

    #[tokio::test]
    async fn status_scope_filters_by_project_and_session_and_rejects_conflict() {
        let dir = TempDir::new("status-scope");
        let fake = FakeSidecar::new("status-scope-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());
        let cwd = state.cwd.to_string_lossy().into_owned();
        let make_project = |name: &str| {
            state
                .projects
                .create(&crate::projects::ProjectInput {
                    name: name.to_string(),
                    description: None,
                    color: None,
                    cwd: Some(cwd.clone()),
                    scope: None,
                })
                .unwrap()
                .id
        };
        let proj_a = make_project("Status A");
        let proj_b = make_project("Status B");
        seed_session_in_project(&state, "status-a", Some(&proj_a));
        seed_session_in_project(&state, "status-b", Some(&proj_b));

        state
            .browser_pool
            .get_or_create_with_project(Some("status-a"), None, Some(&proj_a));
        state
            .browser_pool
            .get_or_create_with_project(Some("status-b"), None, Some(&proj_b));
        // Project-owned instance without a chat session.
        state
            .browser_pool
            .get_or_create_with_project(None, None, Some(&proj_a));

        let keys_of = |v: &Value| -> Vec<String> {
            let mut keys: Vec<String> = v["instances"]
                .as_array()
                .expect("instances array")
                .iter()
                .filter_map(|i| i["key"].as_str().map(str::to_string))
                .collect();
            keys.sort();
            keys
        };
        async fn fetch_status(app: &Router, uri: &str) -> (StatusCode, Value) {
            let (st, body) = send(app, get(uri)).await;
            (st, parse_body(&body))
        }

        // No scope parameters keeps the existing behavior: every instance is returned.
        let (st, all) = fetch_status(&app, "/api/browser/status").await;
        assert_eq!(st, StatusCode::OK, "{all}");
        assert_eq!(keys_of(&all), vec!["default", "status-a", "status-b"], "{all}");

        // project_id filter returns only instances owned by that project.
        let (st, only_a) = fetch_status(&app, &format!("/api/browser/status?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{only_a}");
        assert_eq!(keys_of(&only_a), vec!["default", "status-a"], "{only_a}");
        let (st, only_b) = fetch_status(&app, &format!("/api/browser/status?project_id={proj_b}")).await;
        assert_eq!(st, StatusCode::OK, "{only_b}");
        assert_eq!(keys_of(&only_b), vec!["status-b"], "{only_b}");

        // session_id filter returns only the instance owned by that session.
        let (st, sess_a) = fetch_status(&app, "/api/browser/status?session_id=status-a").await;
        assert_eq!(st, StatusCode::OK, "{sess_a}");
        assert_eq!(keys_of(&sess_a), vec!["status-a"], "{sess_a}");
        let (st, both) = fetch_status(
            &app,
            &format!("/api/browser/status?session_id=status-a&project_id={proj_a}"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{both}");
        assert_eq!(keys_of(&both), vec!["status-a"], "{both}");

        // session + foreign project -> 403 (the session is recorded under project A).
        let (st, conflict) = fetch_status(
            &app,
            &format!("/api/browser/status?session_id=status-a&project_id={proj_b}"),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{conflict}");
        assert!(
            conflict["error"].as_str().unwrap_or("").contains("conflict"),
            "{conflict}"
        );

        // Unknown project / session and malformed session id -> 400.
        let (st, _) = fetch_status(&app, "/api/browser/status?project_id=no-such-project").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = fetch_status(&app, "/api/browser/status?session_id=no-such-session").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = fetch_status(&app, "/api/browser/status?session_id=bad%24id").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Legacy `?session=` filter (unvalidated, matches session_id or key) still works.
        let (st, legacy) = fetch_status(&app, "/api/browser/status?session=status-b").await;
        assert_eq!(st, StatusCode::OK, "{legacy}");
        assert_eq!(keys_of(&legacy), vec!["status-b"], "{legacy}");
        let (st, unknown) = fetch_status(&app, "/api/browser/status?session=nope").await;
        assert_eq!(st, StatusCode::OK, "{unknown}");
        assert!(keys_of(&unknown).is_empty(), "{unknown}");
        assert_eq!(unknown["running"], false);
    }

    #[tokio::test]
    async fn browser_mutation_endpoints_require_scope_and_do_not_touch_other_projects() {
        let dir = TempDir::new("browser-scope-required");
        let fake = FakeSidecar::new("browser-scope-required-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());

        // Missing project_id/session_id -> 400 on every mutating/input endpoint.
        for (uri, body) in [
            ("/api/browser/takeover", json!({"mode": "agent"})),
            ("/api/browser/instances/stop", json!({})),
            ("/api/browser/view/input", json!({"event": {"kind": "mouse", "x": 1, "y": 2}})),
            ("/api/browser/view/action", json!({"action": "state"})),
        ] {
            let (st, b) = send(&app, post_json(uri, body)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}: {}", String::from_utf8_lossy(&b));
            assert!(
                parse_body(&b)["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("project_id or session_id is required"),
                "{uri}: {}",
                String::from_utf8_lossy(&b)
            );
        }
        assert!(state.browser_pool.is_empty(), "unscoped requests must not create/use instances");

        // Two projects with their own session/instance.
        let proj_a = create_project_via_http(&app, "Scope Required A").await;
        let proj_b = create_project_via_http(&app, "Scope Required B").await;
        seed_session_in_project(&state, "req-a", Some(&proj_a));
        seed_session_in_project(&state, "req-b", Some(&proj_b));
        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/takeover",
                json!({"session_id": "req-a", "project_id": proj_a, "mode": "agent"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let inst = state.browser_pool.find(Some("req-a"), None).expect("instance");
        assert_eq!(inst.manager.project_id().as_deref(), Some(proj_a.as_str()));

        // Project B cannot stop, send input to, or act on project A's instance.
        let (st, b) = send(
            &app,
            post_json("/api/browser/instances/stop", json!({"project_id": proj_b})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(parse_body(&b)["stopped"], false);
        assert!(
            state.browser_pool.find(Some("req-a"), None).is_some(),
            "project A instance must survive"
        );

        let (st, b) = send(
            &app,
            post_json(
                "/api/browser/view/input",
                json!({"project_id": proj_b, "event": {"kind": "mouse", "x": 1, "y": 2}}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));

        let (st, b) = send(
            &app,
            post_json("/api/browser/view/action", json!({"project_id": proj_b, "action": "state"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(parse_body(&b)["running"], false, "project B must not see project A's page");

        // Conflicting session/project pair is rejected (403) on every endpoint.
        for (uri, body) in [
            ("/api/browser/takeover", json!({"session_id": "req-a", "project_id": proj_b, "mode": "agent"})),
            ("/api/browser/instances/stop", json!({"session_id": "req-a", "project_id": proj_b})),
            (
                "/api/browser/view/input",
                json!({"session_id": "req-a", "project_id": proj_b, "event": {"kind": "mouse", "x": 1, "y": 2}}),
            ),
            ("/api/browser/view/action", json!({"session_id": "req-a", "project_id": proj_b, "action": "state"})),
        ] {
            let (st, b) = send(&app, post_json(uri, body)).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{uri}: {}", String::from_utf8_lossy(&b));
        }
        assert!(state.browser_pool.find(Some("req-a"), None).is_some());

        inst.manager.stop().await;
    }

    #[tokio::test]
    async fn tool_files_and_view_stream_enforce_owner_scope() {
        let dir = TempDir::new("tool-file-scope");
        let fake = FakeSidecar::new("tool-file-scope-fake");
        let state = make_state(
            &dir,
            &fake.config(),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
        );
        let app = router(state.clone());
        let proj_a = create_project_via_http(&app, "Screenshot A").await;
        let proj_b = create_project_via_http(&app, "Screenshot B").await;
        seed_session_in_project(&state, "sess-a", Some(&proj_a));
        seed_session_in_project(&state, "sess-b", Some(&proj_b));
        let inst_a =
            state
                .browser_pool
                .get_or_create_with_project(Some("sess-a"), None, Some(&proj_a));
        let inst_b =
            state
                .browser_pool
                .get_or_create_with_project(Some("sess-b"), None, Some(&proj_b));
        std::fs::create_dir_all(inst_a.manager.screenshot_dir()).unwrap();
        std::fs::create_dir_all(inst_b.manager.screenshot_dir()).unwrap();
        std::fs::write(inst_a.manager.screenshot_dir().join("shot-a.png"), b"A").unwrap();
        std::fs::write(inst_b.manager.screenshot_dir().join("shot-b.png"), b"B").unwrap();
        std::fs::create_dir_all(&state.browser_files_dir).unwrap();
        std::fs::write(state.browser_files_dir.join("root.png"), b"R").unwrap();

        // Legacy root files remain readable without scope, but another project's instance
        // screenshot is not.
        let res = app
            .clone()
            .oneshot(get("/api/tool-files/browser/root.png"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let res = app
            .clone()
            .oneshot(get("/api/tool-files/browser/shot-b.png"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Matching project/session scope can read the owner's screenshot.
        for uri in [
            format!("/api/tool-files/browser/shot-b.png?project_id={proj_b}"),
            "/api/tool-files/browser/shot-b.png?session_id=sess-b".to_string(),
        ] {
            let res = app.clone().oneshot(get(&uri)).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{uri}");
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&bytes[..], b"B");
        }

        // Wrong project/session (or conflicting pair) never returns the other owner's file.
        for uri in [
            format!("/api/tool-files/browser/shot-b.png?project_id={proj_a}"),
            "/api/tool-files/browser/shot-b.png?session_id=sess-a".to_string(),
        ] {
            let res = app.clone().oneshot(get(&uri)).await.unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{uri}");
        }
        let res = app
            .clone()
            .oneshot(get(&format!(
                "/api/tool-files/browser/shot-b.png?session_id=sess-a&project_id={proj_b}"
            )))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let res = app
            .clone()
            .oneshot(get("/api/tool-files/browser/shot-b.png?project_id=missing"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Unscoped view stream no longer falls back to the globally most-recent instance.
        let res = app
            .clone()
            .oneshot(get("/api/browser/view/stream"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
}
