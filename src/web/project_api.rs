//! Project CRUD API and project-scoped session creation.
//!
//! * `GET /api/projects` — list projects with `session_count` (computed from session files),
//!   `vuln_count` / `traffic_count` (real project-scoped aggregates), sorted by `is_default`
//!   then `updated_at_ms`.
//! * `POST /api/projects` — create a project (`cwd` defaults to the server cwd).
//! * `GET /api/projects/{id}` — project detail.
//! * `PATCH /api/projects/{id}` — update `name` / `description` / `color` / `cwd`;
//!   existing sessions keep their own `SessionMeta.cwd`.
//! * `DELETE /api/projects/{id}?force=&purge=` — any project (including the default) can be
//!   deleted; a non-empty project returns 409 unless `force=true` (which refuses when any
//!   session is running, otherwise reuses the regular session deletion path to clean
//!   transcript / meta / attachments / background tasks). When the default project is deleted
//!   while other projects remain, one remaining project is promoted to default; deleting the
//!   last project leaves an intentionally empty list. Associated vulnerabilities / traffic /
//!   site-map records are detached (`project_id` cleared → "unattributed") by default;
//!   `purge=true` physically deletes them via the data stores.
//! * `POST /api/projects/{id}/sessions` — create a session under a project: writes
//!   `.meta.json` immediately (`project_id`, `cwd = project.cwd`, `title = "新对话"`,
//!   timestamps) without creating a `.jsonl`, so the session appears in the list only after
//!   the first message.

use super::api::{delete_session_core, json_error, DEFAULT_TITLE};
use super::WebState;
use crate::engagement::EngagementMode;
use crate::projects::{Project, ProjectError, ProjectInput, ProjectPatch};
use crate::scope::ScopePolicy;
use crate::session;
use crate::session_meta::{self, SessionMeta};
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

/// Routes owned by the project API (merged by [`super::router`] before `api`'s catch-all).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/projects", get(list_projects).post(create_project))
        .route(
            "/api/projects/{id}",
            get(get_project).patch(update_project).delete(delete_project),
        )
        .route("/api/projects/{id}/sessions", post(create_project_session))
        .route("/api/projects/{id}/env", get(project_env_get))
        .route("/api/projects/{id}/env/start", post(project_env_start))
        .route("/api/projects/{id}/env/stop", post(project_env_stop))
        .route("/api/projects/{id}/env/restart", post(project_env_restart))
        .route("/api/projects/{id}/env/logs", get(project_env_logs))
        .route("/api/project-env/status", get(project_env_status))
        .route("/api/project-env/build", post(project_env_build_start))
        .route("/api/project-env/build/{task_id}", get(project_env_build_get))
}

fn validate_project_id(id: &str) -> Result<(), Response> {
    let valid = !id.is_empty()
        && id.len() <= 200
        && id != "."
        && id != ".."
        && id.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_');
    if valid {
        Ok(())
    } else {
        Err(json_error(StatusCode::BAD_REQUEST, "invalid project id"))
    }
}

pub(crate) fn project_error_response(err: ProjectError) -> Response {
    let status = match &err {
        ProjectError::Validation(_) => StatusCode::BAD_REQUEST,
        ProjectError::NotFound(_) => StatusCode::NOT_FOUND,
        ProjectError::Conflict(_) | ProjectError::DefaultProject(_) => StatusCode::CONFLICT,
        ProjectError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_error(status, err.to_string())
}

#[derive(Debug, Deserialize)]
struct CreateProjectRequest {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    scope: Option<ScopePolicy>,
    #[serde(default)]
    env_enabled: Option<bool>,
}

fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::Null => Ok(Some(None)),
        serde_json::Value::String(text) => Ok(Some(Some(text))),
        other => Err(serde::de::Error::custom(format!(
            "color must be a string or null, got {other}"
        ))),
    }
}

fn deserialize_double_option_cwd<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::Null => Ok(Some(None)),
        serde_json::Value::String(text) => Ok(Some(Some(text))),
        other => Err(serde::de::Error::custom(format!(
            "cwd must be a string or null, got {other}"
        ))),
    }
}

#[derive(Debug, Deserialize)]
struct UpdateProjectRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    color: Option<Option<String>>,
    /// Absent → unchanged; `null` or blank string → reset to the server default cwd;
    /// a string → validated against the allowed cwd roots.
    #[serde(default, deserialize_with = "deserialize_double_option_cwd")]
    cwd: Option<Option<String>>,
    /// Absent → unchanged; `null` or an empty policy object → clear the scope; an object →
    /// validated and stored.
    #[serde(default, deserialize_with = "deserialize_scope_patch")]
    scope: Option<Option<ScopePolicy>>,
}

/// Accept either `null` (clear → `Some(None)`) or a scope policy object (`Some(Some(policy))`).
fn deserialize_scope_patch<'de, D>(deserializer: D) -> Result<Option<Option<ScopePolicy>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::Null => Ok(Some(None)),
        other => serde_json::from_value::<ScopePolicy>(other)
            .map(|scope| Some(Some(scope)))
            .map_err(serde::de::Error::custom),
    }
}

/// JSON summary of a project with dynamic statistics.
pub(crate) fn project_summary(state: &WebState, project: &Project) -> Value {
    let session_count = project_session_ids(state, &project.id).len();
    project_summary_with_session_count(state, project, session_count)
}

fn project_summary_with_session_count(
    state: &WebState,
    project: &Project,
    session_count: usize,
) -> Value {
    let vuln_count = state.browser_pool.vuln_store().count_by_project(&project.id);
    let traffic_count = state.traffic.count_by_project(&project.id);
    json!({
        "id": project.id,
        "name": project.name,
        "description": project.description,
        "color": project.color,
        "cwd": project.cwd,
        "is_default": project.is_default,
        "created_at_ms": project.created_at_ms,
        "updated_at_ms": project.updated_at_ms,
        "scope": project.scope,
        "session_count": session_count,
        "vuln_count": vuln_count,
        "traffic_count": traffic_count,
        "env": state.project_env.status(&project.id),
    })
}

/// Scan the session directory once and count sessions per effective project id (O(S) instead
/// of re-reading the directory for every project in `GET /api/projects`).
fn session_project_counts(state: &WebState) -> HashMap<String, usize> {
    let mut ids = BTreeSet::new();
    if let Ok(read_dir) = std::fs::read_dir(&state.session_dir) {
        for entry in read_dir.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if session::is_precompact_archive_file_name(&name) {
                continue;
            }
            let id = name
                .strip_suffix(".meta.json")
                .or_else(|| name.strip_suffix(".jsonl"));
            let Some(id) = id else { continue };
            if session::validate_session_id(id).is_err() {
                continue;
            }
            ids.insert(id.to_string());
        }
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    for id in ids {
        let meta = session_meta::load(&state.session_dir, &id);
        if let Some(project_id) = state.session_project_id(meta.as_ref()) {
            *counts.entry(project_id).or_insert(0) += 1;
        }
    }
    counts
}

/// All session ids (transcript or meta-only) whose effective project is `project_id`.
pub(crate) fn project_session_ids(state: &WebState, project_id: &str) -> Vec<String> {
    let mut ids = BTreeSet::new();
    if let Ok(read_dir) = std::fs::read_dir(&state.session_dir) {
        for entry in read_dir.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if session::is_precompact_archive_file_name(&name) {
                continue;
            }
            let id = name
                .strip_suffix(".meta.json")
                .or_else(|| name.strip_suffix(".jsonl"));
            let Some(id) = id else { continue };
            if session::validate_session_id(id).is_err() {
                continue;
            }
            ids.insert(id.to_string());
        }
    }
    ids.into_iter()
        .filter(|id| {
            let meta = session_meta::load(&state.session_dir, id);
            state.session_project_id(meta.as_ref()).as_deref() == Some(project_id)
        })
        .collect()
}

/// Create a session under `project`: validate inputs are already done by the caller, write the
/// `.meta.json` immediately (no `.jsonl` yet) and return the meta.
pub(crate) fn create_session_for_project(
    state: &WebState,
    project: &Project,
    mode: EngagementMode,
) -> Result<SessionMeta, String> {
    let id = session::new_session_id();
    let cwd = if project.cwd.trim().is_empty() {
        state.cwd.to_string_lossy().into_owned()
    } else {
        project.cwd.clone()
    };
    let meta = SessionMeta::fresh(id, DEFAULT_TITLE, cwd)
        .with_project_id(Some(project.id.clone()))
        .with_engagement_mode(mode);
    let _guard = super::lock_meta_io();
    session_meta::save(&state.session_dir, &meta)?;
    Ok(meta)
}

async fn list_projects(State(state): State<Arc<WebState>>) -> Response {
    // Session-directory scan + per-session meta loads are blocking filesystem I/O; keep them
    // off the async workers and scan the session directory only once for all projects.
    match tokio::task::spawn_blocking(move || {
        let projects = state.projects.list();
        let counts = session_project_counts(&state);
        let rows: Vec<Value> = projects
            .iter()
            .map(|project| {
                let session_count = counts.get(&project.id).copied().unwrap_or(0);
                project_summary_with_session_count(&state, project, session_count)
            })
            .collect();
        Json(json!({ "projects": rows })).into_response()
    })
    .await
    {
        Ok(response) => response,
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("project list task failed: {err}"),
        ),
    }
}

async fn create_project(
    State(state): State<Arc<WebState>>,
    payload: Result<Json<CreateProjectRequest>, JsonRejection>,
) -> Response {
    let Json(body) = match payload {
        Ok(json) => json,
        Err(rejection) => return json_error(StatusCode::BAD_REQUEST, rejection.body_text()),
    };
    let cwd = body
        .cwd
        .as_deref()
        .map(str::trim)
        .filter(|cwd| !cwd.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| state.cwd.to_string_lossy().into_owned());
    let env_enabled = body.env_enabled;
    let input = ProjectInput {
        name: body.name,
        description: body.description,
        color: body.color,
        cwd: Some(cwd),
        scope: body.scope,
    };
    let projects = Arc::clone(&state.projects);
    let created = tokio::task::spawn_blocking(move || projects.create(&input)).await;
    match created {
        Ok(Ok(project)) => {
            let store = state.browser_pool.assets_store();
            crate::assets::project_scope::sync_project_scope_assets(
                &store,
                &project.id,
                project.scope.as_ref(),
            );
            crate::assets::project_scope::sync_project_scope_dictionary(
                &project.id,
                project.scope.as_ref(),
                &state.cwd,
            );
            let project_cwd = if project.cwd.trim().is_empty() {
                state.cwd.clone()
            } else {
                std::path::PathBuf::from(&project.cwd)
            };
            if let Err(err) = state
                .project_env
                .register_new_project(
                    &project.id,
                    &project_cwd,
                    project.scope.as_ref(),
                    env_enabled,
                )
                .await
            {
                tracing::warn!(project_id = %project.id, %err, "failed to register project environment");
            }
            Json(json!({ "ok": true, "project": project_summary(&state, &project) })).into_response()
        }
        Ok(Err(err)) => project_error_response(err),
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("project create task failed: {err}"),
        ),
    }
}

async fn get_project(State(state): State<Arc<WebState>>, Path(id): Path<String>) -> Response {
    if let Err(response) = validate_project_id(&id) {
        return response;
    }
    let state_for_summary = Arc::clone(&state);
    match state.projects.get(&id) {
        Some(project) => {
            match tokio::task::spawn_blocking(move || {
                Json(project_summary(&state_for_summary, &project)).into_response()
            })
            .await
            {
                Ok(response) => response,
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("project summary task failed: {err}"),
                ),
            }
        }
        None => json_error(StatusCode::NOT_FOUND, format!("project not found: {id}")),
    }
}

async fn update_project(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<UpdateProjectRequest>, JsonRejection>,
) -> Response {
    if let Err(response) = validate_project_id(&id) {
        return response;
    }
    let Json(body) = match payload {
        Ok(json) => json,
        Err(rejection) => return json_error(StatusCode::BAD_REQUEST, rejection.body_text()),
    };
    // `cwd: null` and `cwd: ""` both reset the project to the server default cwd.
    let cwd = body.cwd.map(|cwd| match cwd {
        Some(raw) if !raw.trim().is_empty() => raw,
        _ => String::new(),
    });
    let patch = ProjectPatch {
        name: body.name,
        description: body.description,
        color: body.color,
        cwd,
        // `scope: null` or an empty policy object clears the scope; absent leaves it untouched.
        scope: match body.scope {
            None => None,
            Some(None) => Some(ScopePolicy::default()),
            Some(Some(scope)) => Some(scope),
        },
    };
    let projects = Arc::clone(&state.projects);
    let updated = tokio::task::spawn_blocking(move || projects.update(&id, &patch)).await;
    match updated {
        Ok(Ok(project)) => {
            let store = state.browser_pool.assets_store();
            crate::assets::project_scope::sync_project_scope_assets(
                &store,
                &project.id,
                project.scope.as_ref(),
            );
            crate::assets::project_scope::sync_project_scope_dictionary(
                &project.id,
                project.scope.as_ref(),
                &state.cwd,
            );
            Json(json!({ "ok": true, "project": project_summary(&state, &project) })).into_response()
        }
        Ok(Err(err)) => project_error_response(err),
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("project update task failed: {err}"),
        ),
    }
}

/// Parse an optional boolean query parameter (`force` / `purge`) with the same semantics as
/// the usage API: absent/blank → `false`; `true`/`1`/`yes`/`on` → `true`;
/// `false`/`0`/`no`/`off` → `false`; anything else is rejected with a 400 message.
fn parse_bool_query(query: &HashMap<String, String>, key: &str) -> Result<bool, String> {
    match query.get(key).map(|value| value.trim()).filter(|value| !value.is_empty()) {
        None => Ok(false),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            _ => Err(format!("invalid `{key}` `{raw}` (expected `true` or `false`)")),
        },
    }
}

async fn delete_project(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_project_id(&id) {
        return response;
    }
    let force = match parse_bool_query(&query, "force") {
        Ok(force) => force,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let purge = match parse_bool_query(&query, "purge") {
        Ok(purge) => purge,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    if state.projects.get(&id).is_none() {
        return json_error(StatusCode::NOT_FOUND, format!("project not found: {id}"));
    }
    // Captured before `projects.delete` promotes another project to default: pre-ownership
    // subagent transcripts belong to the default project and are purged only with it.
    let removing_default = state.projects.get(&id).is_some_and(|project| project.is_default);
    let state_for_scan = Arc::clone(&state);
    let id_for_scan = id.clone();
    let session_ids = match tokio::task::spawn_blocking(move || {
        project_session_ids(&state_for_scan, &id_for_scan)
    })
    .await
    {
        Ok(ids) => ids,
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("project session scan failed: {err}"),
            )
        }
    };
    if !session_ids.is_empty() && !force {
        return json_error(
            StatusCode::CONFLICT,
            format!(
                "project is not empty ({} session(s)); pass force=true to delete its sessions",
                session_ids.len()
            ),
        );
    }
    if force && !session_ids.is_empty() {
        // Ownership pre-flight: only delete sessions that still belong to this project.
        for session_id in &session_ids {
            if !session_owned_by_project(&state, session_id, &id) {
                return json_error(
                    StatusCode::CONFLICT,
                    format!("session {session_id} no longer belongs to project {id}"),
                );
            }
        }
        // Refuse the whole operation when any session is running or still has active
        // background tasks; no partial deletion.
        let running: Vec<String> = {
            let sessions = state
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            session_ids
                .iter()
                .filter(|session_id| {
                    sessions.get(session_id.as_str()).is_some_and(|slot| {
                        slot.is_busy() || slot.tasks.running_count() > 0
                    })
                })
                .cloned()
                .collect()
        };
        if !running.is_empty() {
            return json_error(
                StatusCode::CONFLICT,
                format!("session is already running: {}", running.join(", ")),
            );
        }
        for session_id in &session_ids {
            // Re-check ownership immediately before each deletion.
            if !session_owned_by_project(&state, session_id, &id) {
                return json_error(
                    StatusCode::CONFLICT,
                    format!("session {session_id} no longer belongs to project {id}"),
                );
            }
            if let Err(response) = delete_session_core(&state, session_id).await {
                return response;
            }
            // Session deletion stops its pooled browser instance(s) (Chrome/sidecar) too.
            let _ = state.browser_pool.stop_session(session_id).await;
        }
    }
    // Delete the project record (atomic `projects.json` write) before any destructive data
    // cleanup: if persisting projects.json fails, sessions/records of other projects and the
    // associated vulnerabilities/traffic/sitemap stay untouched.
    if let Err(err) = state.projects.delete(&id) {
        return project_error_response(err);
    }
    // Stop any remaining browser instances attributed to the deleted project.
    let _ = state.browser_pool.stop_project(&id).await;
    if let Err(err) = state.project_env.remove_project(&id).await {
        tracing::warn!(project_id = %id, %err, "failed to remove project environment");
    }
    // Associated vulnerabilities / traffic / site-map records: by default detach them from the
    // project (move to "unattributed") so historical evidence is never silently destroyed.
    // `purge=true` physically deletes them instead (matches the removed project id only).
    let mut detached = if purge {
        let vulns = state.browser_pool.vuln_store().remove_by_project(&id);
        let traffic = state.traffic.remove_by_project(&id);
        let sites = state.browser_pool.sitemap_store().remove_by_project(&id);
        let assets = state.browser_pool.assets_store().remove_by_project(&id);
        json!({
            "vulns": vulns,
            "traffic": traffic,
            "sites": sites,
            "assets": assets,
            "purged": true,
        })
    } else {
        let vulns = state.browser_pool.vuln_store().clear_project(&id);
        let traffic = state.traffic.clear_project(&id);
        let sites = state.browser_pool.sitemap_store().clear_project(&id);
        let assets = state.browser_pool.assets_store().clear_project(&id);
        json!({
            "vulns": vulns,
            "traffic": traffic,
            "sites": sites,
            "assets": assets,
            "purged": false,
        })
    };
    // Purge also removes the project's derived data kept outside the session directory:
    // subagent transcripts that record this project but no session, background Bash commands
    // attributed to the project without a session, and the project's usage ledger entries.
    // (Sessions that belonged to the project — and their session-owned records — were already
    // removed by `delete_session_core` above.) Without `purge` these are kept, matching the
    // "detach, never silently destroy" rule for evidence.
    let (transcripts, tasks, usage) = if purge {
        (
            remove_project_transcripts(&state, &id, removing_default),
            crate::tasks::remove_bash_task_files(crate::tasks::BashTaskOwner::Project(&id)),
            state.usage.remove_project(&id),
        )
    } else {
        (0, 0, 0)
    };
    let data = match detached.as_object_mut() {
        Some(obj) => {
            obj.insert("transcripts".into(), json!(transcripts));
            obj.insert("tasks".into(), json!(tasks));
            obj.insert("usage".into(), json!(usage));
            detached
        }
        None => detached,
    };
    Json(json!({ "ok": true, "data": data })).into_response()
}

/// Remove persisted subagent transcripts (`<transcript_dir>/<agent_id>.*`) whose recorded
/// owner is `project_id` and that record no session. Session-owned transcripts are removed
/// with their session (see `delete_session_core`), never here.
///
/// Pre-ownership records (no `session_id` / `project_id`) are attributed to the default
/// project, so when the project being purged *was* the default project (`purge_legacy=true`)
/// they are removed as well; purging any other project leaves them alone. Returns the number
/// removed.
fn remove_project_transcripts(state: &WebState, project_id: &str, purge_legacy: bool) -> usize {
    let dir = state.transcript_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else { return 0 };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let is_transcript = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| matches!(ext, "jsonl" | "json"));
        if !is_transcript {
            continue;
        }
        let Some(agent_id) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if agent_id.is_empty()
            || agent_id.len() > 128
            || !agent_id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        {
            continue;
        }
        let owned = crate::agents::runtime::read_transcript_owner(&dir, agent_id).is_some_and(|owner| {
            owner.session_id.is_none()
                && match owner.project_id.as_deref() {
                    Some(owner_project) => owner_project == project_id,
                    // Legacy record without attribution: owned by the default project.
                    None => purge_legacy,
                }
        });
        if owned {
            crate::agents::runtime::remove_transcript_files(&dir, agent_id);
            removed += 1;
        }
    }
    removed
}

/// Whether `session_id`'s effective project is still `project_id` (ownership check before
/// force-deleting a project's sessions).
fn session_owned_by_project(state: &WebState, session_id: &str, project_id: &str) -> bool {
    let meta = session_meta::load(&state.session_dir, session_id);
    state.session_project_id(meta.as_ref()).as_deref() == Some(project_id)
}

#[derive(Debug, Deserialize, Default)]
struct CreateProjectSessionRequest {
    #[serde(default)]
    mode: Option<String>,
}

async fn create_project_session(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    if let Err(response) = validate_project_id(&id) {
        return response;
    }
    let Some(project) = state.projects.get(&id) else {
        return json_error(StatusCode::NOT_FOUND, format!("project not found: {id}"));
    };
    let parsed: CreateProjectSessionRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        CreateProjectSessionRequest::default()
    } else {
        match serde_json::from_slice::<CreateProjectSessionRequest>(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
            }
        }
    };
    let raw_mode = parsed
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .or_else(|| {
            query
                .get("mode")
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty())
        });
    let mode = match raw_mode {
        Some(raw) => match raw.parse::<EngagementMode>() {
            Ok(mode) => mode,
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("invalid mode `{raw}` (expected red_team or src)"),
                );
            }
        },
        None => state.config_snapshot().engagement_mode,
    };
    match create_session_for_project(&state, &project, mode) {
        Ok(meta) => Json(json!({
            "ok": true,
            "id": meta.id,
            "title": meta.title,
            "project_id": meta.project_id,
            "cwd": meta.cwd,
            "engagement_mode": meta.engagement_mode.as_str(),
        }))
        .into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

fn project_env_cwd(state: &WebState, project: &Project) -> std::path::PathBuf {
    if project.cwd.trim().is_empty() {
        state.cwd.clone()
    } else {
        std::path::PathBuf::from(&project.cwd)
    }
}

fn project_env_error_response(err: crate::project_env::ProjectEnvError) -> Response {
    use crate::project_env::ProjectEnvError;
    let status = match &err {
        ProjectEnvError::InvalidProjectId(_) => StatusCode::BAD_REQUEST,
        ProjectEnvError::NotFound(_)
        | ProjectEnvError::MissingDockerfile(_)
        | ProjectEnvError::BuildNotFound(_) => StatusCode::NOT_FOUND,
        ProjectEnvError::NotEnabled(_)
        | ProjectEnvError::Conflict(_)
        | ProjectEnvError::Unavailable(_)
        | ProjectEnvError::BuildInProgress(_) => StatusCode::CONFLICT,
        ProjectEnvError::Failed(_) | ProjectEnvError::Internal(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    json_error(status, err.to_string())
}

fn require_env_project(state: &WebState, id: &str) -> Result<Project, Response> {
    validate_project_id(id)?;
    state
        .projects
        .get(id)
        .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("project not found: {id}")))
}

async fn project_env_get(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Response {
    match require_env_project(&state, &id) {
        Ok(project) => Json(state.project_env.status(&project.id)).into_response(),
        Err(response) => response,
    }
}

async fn project_env_start(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Response {
    let project = match require_env_project(&state, &id) {
        Ok(project) => project,
        Err(response) => return response,
    };
    let cwd = project_env_cwd(&state, &project);
    match state
        .project_env
        .start_project(&project.id, &cwd, project.scope.as_ref())
        .await
    {
        Ok(env) => Json(json!({ "ok": true, "env": env })).into_response(),
        Err(err) => project_env_error_response(err),
    }
}

async fn project_env_stop(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Response {
    let project = match require_env_project(&state, &id) {
        Ok(project) => project,
        Err(response) => return response,
    };
    match state.project_env.stop_project(&project.id).await {
        Ok(env) => Json(json!({ "ok": true, "env": env })).into_response(),
        Err(err) => project_env_error_response(err),
    }
}

async fn project_env_restart(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Response {
    let project = match require_env_project(&state, &id) {
        Ok(project) => project,
        Err(response) => return response,
    };
    let cwd = project_env_cwd(&state, &project);
    match state
        .project_env
        .restart_project(&project.id, &cwd, project.scope.as_ref())
        .await
    {
        Ok(env) => Json(json!({ "ok": true, "env": env })).into_response(),
        Err(err) => project_env_error_response(err),
    }
}

async fn project_env_logs(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Response {
    let project = match require_env_project(&state, &id) {
        Ok(project) => project,
        Err(response) => return response,
    };
    match state.project_env.container_logs(&project.id).await {
        Ok(logs) => Json(logs).into_response(),
        Err(err) => project_env_error_response(err),
    }
}

async fn project_env_status(State(state): State<Arc<WebState>>) -> Response {
    Json(state.project_env.global_status().await).into_response()
}

async fn project_env_build_start(State(state): State<Arc<WebState>>) -> Response {
    match state.project_env.start_build().await {
        Ok(task) => (StatusCode::ACCEPTED, Json(task)).into_response(),
        Err(err) => project_env_error_response(err),
    }
}

async fn project_env_build_get(
    State(state): State<Arc<WebState>>,
    Path(task_id): Path<String>,
) -> Response {
    match state.project_env.build_task(&task_id) {
        Ok(task) => Json(task).into_response(),
        Err(err) => project_env_error_response(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::runtime::{ParentAgentState, derive_child_context};
    use crate::agents::testing::{ScriptedProvider, TempDir, end_turn_reply};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use anthropic::types::messages::MessageParam;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use tower::ServiceExt;

    fn test_config(dir: &TempDir) -> Config {
        Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
            ..Config::default()
        }
    }

    fn state_with(
        dir: &TempDir,
        provider: Arc<dyn crate::providers::LlmProvider>,
        tools: ToolRegistry,
    ) -> Arc<WebState> {
        Arc::new(WebState::new(
            test_config(dir),
            provider,
            Arc::new(tools),
            Arc::new(McpManager::empty()),
            None,
        ))
    }

    /// State whose subagent transcript dir lives under the temp dir (never the real home).
    fn state_with_transcripts(dir: &TempDir, transcripts: &Path) -> Arc<WebState> {
        Arc::new(
            WebState::new(
                test_config(dir),
                Arc::new(ScriptedProvider::new(vec![])),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_transcript_dir(transcripts),
        )
    }

    fn write_agent_transcript(
        transcripts: &Path,
        agent_id: &str,
        session_id: Option<&str>,
        project_id: Option<&str>,
    ) {
        std::fs::create_dir_all(transcripts).unwrap();
        std::fs::write(
            transcripts.join(format!("{agent_id}.jsonl")),
            "{\"role\":\"user\",\"content\":\"secret\"}\n",
        )
        .unwrap();
        std::fs::write(
            transcripts.join(format!("{agent_id}.json")),
            serde_json::to_vec(&json!({
                "agent_id": agent_id,
                "session_id": session_id,
                "project_id": project_id,
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn project_purge_removes_project_owned_transcripts_and_usage_but_plain_delete_keeps_them() {
        let dir = TempDir::new("project-api-purge-derived");
        let transcripts = dir.path().join("agents");
        let state = state_with_transcripts(&dir, &transcripts);
        let app = crate::web::router(Arc::clone(&state));

        let doomed = create_project(&app, "待清理", None).await;
        let doomed_id = doomed["id"].as_str().unwrap().to_string();
        let kept = create_project(&app, "保留", None).await;
        let kept_id = kept["id"].as_str().unwrap().to_string();

        write_agent_transcript(&transcripts, "a-purge-doomed", None, Some(&doomed_id));
        write_agent_transcript(&transcripts, "a-purge-kept", None, Some(&kept_id));
        write_agent_transcript(&transcripts, "a-purge-legacy", None, None);
        let record = |project_id: &str, tokens: i64| {
            let meta = crate::usage::UsageMeta {
                store: Arc::clone(&state.usage),
                source: crate::usage::UsageSource::ChatMain,
                actor_id: None,
                project_id: Some(project_id.to_string()),
                project_name: None,
                session_id: None,
                session_title: None,
                run_id: None,
                agent_id: Some("main".into()),
                agent_type: Some("main".into()),
                parent_agent_id: None,
                task_id: None,
                turn: Some(1),
                requested_model: "test-model".into(),
                provider_hint: None,
            };
            state.usage.record(
                &meta,
                "test-model",
                "test",
                &crate::core::events::UsageTotals {
                    input_tokens: tokens,
                    output_tokens: 1,
                    cache_read_input_tokens: 0,
                    cache_creation_input_tokens: 0,
                },
            );
        };
        record(&doomed_id, 7);
        record(&kept_id, 9);
        state.usage.flush();

        // Plain delete (no purge) detaches evidence and keeps derived data; the response
        // still reports the (zero) derived-data counts so clients can rely on the shape.
        let temp = create_project(&app, "普通删除", None).await;
        let temp_id = temp["id"].as_str().unwrap().to_string();
        write_agent_transcript(&transcripts, "a-purge-temp", None, Some(&temp_id));
        let (st, body) = send(&app, delete(&format!("/api/projects/{temp_id}"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["purged"], false);
        assert_eq!(body["data"]["transcripts"], 0);
        assert_eq!(body["data"]["tasks"], 0);
        assert_eq!(body["data"]["usage"], 0);
        assert!(transcripts.join("a-purge-temp.jsonl").is_file(), "plain delete keeps transcripts");

        // Purge physically removes only this project's unattributed-to-session data.
        let (st, body) = send(&app, delete(&format!("/api/projects/{doomed_id}?purge=true"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["purged"], true);
        assert_eq!(body["data"]["transcripts"], 1);
        assert_eq!(body["data"]["usage"], 1);
        assert!(!transcripts.join("a-purge-doomed.jsonl").exists());
        assert!(!transcripts.join("a-purge-doomed.json").exists());
        assert!(transcripts.join("a-purge-kept.jsonl").is_file(), "other project survives");
        assert!(
            transcripts.join("a-purge-legacy.jsonl").is_file(),
            "unattributed legacy record belongs to the default project, not to the purged one"
        );

        state.usage.flush();
        let remaining = state.usage.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(remaining.len(), 1, "{remaining:?}");
        assert_eq!(remaining[0].project_id.as_deref(), Some(kept_id.as_str()));
    }

    /// Pre-ownership transcripts (no `session_id` / `project_id`) are attributed to the default
    /// project: purging the default project removes them, purging any other project keeps
    /// them, and the promoted successor does not inherit them retroactively once they are gone.
    #[tokio::test]
    async fn purging_default_project_removes_legacy_transcripts_but_purging_others_keeps_them() {
        let dir = TempDir::new("project-api-purge-legacy-transcripts");
        let transcripts = dir.path().join("agents");
        let state = state_with_transcripts(&dir, &transcripts);
        let app = crate::web::router(Arc::clone(&state));
        let default_id = state.projects.default_project_id().expect("default project exists");
        assert!(state.projects.get(&default_id).expect("default readable").is_default);

        let other = create_project(&app, "另一个项目", None).await;
        let other_id = other["id"].as_str().unwrap().to_string();
        assert_ne!(other_id, default_id, "created project must not steal the default flag");

        write_agent_transcript(&transcripts, "a-legacy-default", None, None);
        write_agent_transcript(&transcripts, "a-legacy-other", None, None);
        write_agent_transcript(&transcripts, "a-own-other", None, Some(&other_id));

        // Purging a non-default project leaves legacy records (owned by the default project)
        // and removes only its own project-owned records.
        let (st, body) = send(&app, delete(&format!("/api/projects/{other_id}?purge=true"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["transcripts"], 1, "only a-own-other removed: {body}");
        assert!(!transcripts.join("a-own-other.jsonl").exists());
        assert!(transcripts.join("a-legacy-default.jsonl").is_file(), "legacy survives other purge");
        assert!(transcripts.join("a-legacy-other.jsonl").is_file(), "legacy survives other purge");

        // Purging the default project removes its legacy records too.
        let (st, body) = send(&app, delete(&format!("/api/projects/{default_id}?purge=true"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["transcripts"], 2, "both legacy records removed: {body}");
        assert!(!transcripts.join("a-legacy-default.jsonl").exists());
        assert!(!transcripts.join("a-legacy-default.json").exists());
        assert!(!transcripts.join("a-legacy-other.jsonl").exists());
        assert!(!transcripts.join("a-legacy-other.json").exists());

        // The directory is now empty of transcripts and the project list is empty.
        let remaining: Vec<_> = std::fs::read_dir(&transcripts)
            .map(|entries| entries.flatten().collect())
            .unwrap_or_default();
        assert!(remaining.is_empty(), "{remaining:?}");
        assert!(state.projects.list().is_empty(), "last project deleted leaves an empty list");
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn post_empty(uri: &str) -> Request<Body> {
        Request::builder().method("POST").uri(uri).body(Body::empty()).unwrap()
    }

    fn post_json(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn patch_json(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("PATCH")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn delete(uri: &str) -> Request<Body> {
        Request::builder().method("DELETE").uri(uri).body(Body::empty()).unwrap()
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let val: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
        (status, val)
    }

    async fn create_project(app: &Router, name: &str, cwd: Option<&Path>) -> Value {
        let mut body = json!({"name": name});
        if let Some(cwd) = cwd {
            body["cwd"] = json!(cwd.to_string_lossy());
        }
        let (st, res) = send(app, post_json("/api/projects", body)).await;
        assert_eq!(st, StatusCode::OK, "{res}");
        assert_eq!(res["ok"], true);
        // Ensure strictly increasing `updated_at_ms` across successive creates so list ordering
        // (default first, then updated_at desc) is deterministic even on a fast machine.
        tokio::time::sleep(Duration::from_millis(3)).await;
        res["project"].clone()
    }

    async fn create_project_session(app: &Router, project_id: &str) -> Value {
        let (st, res) = send(app, post_empty(&format!("/api/projects/{project_id}/sessions"))).await;
        assert_eq!(st, StatusCode::OK, "{res}");
        assert_eq!(res["ok"], true);
        res
    }

    fn make_dir(dir: &TempDir, name: &str) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    async fn wait_for_done(state: &Arc<WebState>, id: &str, after_seq: u64) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let events = state.slot(id).events.replay_since(after_seq);
            if events.iter().any(|e| e["type"] == "done") {
                return;
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for done: {events:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn project_crud_orders_validates_and_enforces_delete_rules() {
        let dir = TempDir::new("project-api-crud");
        let other_dir = make_dir(&dir, "other-cwd");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));

        // Default project exists with stats placeholders.
        let (st, list) = send(&app, get("/api/projects")).await;
        assert_eq!(st, StatusCode::OK, "{list}");
        let projects = list["projects"].as_array().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0]["name"], "默认项目");
        assert_eq!(projects[0]["is_default"], true);
        assert_eq!(projects[0]["cwd"], dir.path().display().to_string());
        assert_eq!(projects[0]["session_count"], 0);
        assert_eq!(projects[0]["vuln_count"], 0);
        assert_eq!(projects[0]["traffic_count"], 0);
        let default_id = projects[0]["id"].as_str().unwrap().to_string();

        // Validation failures → 400.
        for bad in [
            json!({"name": "   "}),
            json!({"name": "字".repeat(81)}),
            json!({"name": "A", "description": "字".repeat(501)}),
            json!({"name": "A", "color": "not a color"}),
            json!({"name": "A", "cwd": "relative/path"}),
            json!({"name": "A", "cwd": dir.path().join("missing").to_string_lossy()}),
        ] {
            let (st, body) = send(&app, post_json("/api/projects", bad.clone())).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {body}");
        }

        // Create with default cwd (server cwd) and explicit values.
        let project_a = create_project(&app, "  项目 A  ", None).await;
        let project_a_id = project_a["id"].as_str().unwrap().to_string();
        assert_eq!(project_a["name"], "项目 A");
        assert_eq!(project_a["is_default"], false);
        assert_eq!(project_a["cwd"], dir.path().display().to_string());

        let project_b = create_project(&app, "项目 B", Some(&other_dir)).await;
        let project_b_id = project_b["id"].as_str().unwrap().to_string();
        assert_eq!(project_b["cwd"], other_dir.display().to_string());

        // List ordering: default first, then updated_at desc (B created after A).
        let (st, list) = send(&app, get("/api/projects")).await;
        assert_eq!(st, StatusCode::OK);
        let ids: Vec<&str> = list["projects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec![default_id.as_str(), project_b_id.as_str(), project_a_id.as_str()]);

        // Detail.
        let (st, detail) = send(&app, get(&format!("/api/projects/{project_a_id}"))).await;
        assert_eq!(st, StatusCode::OK, "{detail}");
        assert_eq!(detail["id"], project_a_id);
        assert_eq!(detail["session_count"], 0);
        let (st, _) = send(&app, get("/api/projects/missing-id")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _) = send(&app, get("/api/projects/bad%20id")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Create a session under A before changing A's cwd.
        let session = create_project_session(&app, &project_a_id).await;
        let session_id = session["id"].as_str().unwrap().to_string();
        let meta_before = session_meta::load(&state.session_dir, &session_id).unwrap();
        assert_eq!(meta_before.cwd, dir.path().display().to_string());
        let (st, detail_with_session) = send(&app, get(&format!("/api/projects/{project_a_id}"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(detail_with_session["session_count"], 1, "meta-only session counted");

        // PATCH updates fields; existing session cwd is untouched, new sessions use new cwd.
        let (st, patched) = send(
            &app,
            patch_json(
                &format!("/api/projects/{project_a_id}"),
                json!({"name": "项目 A2", "description": "desc", "color": "#3b82f6", "cwd": other_dir.to_string_lossy()}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        assert_eq!(patched["project"]["name"], "项目 A2");
        assert_eq!(patched["project"]["description"], "desc");
        assert_eq!(patched["project"]["color"], "#3b82f6");
        assert_eq!(patched["project"]["cwd"], other_dir.display().to_string());
        assert_eq!(
            session_meta::load(&state.session_dir, &session_id).unwrap().cwd,
            dir.path().display().to_string()
        );
        let newer = create_project_session(&app, &project_a_id).await;
        assert_eq!(newer["cwd"], other_dir.display().to_string());

        // Clear color via explicit null.
        let (st, cleared) = send(
            &app,
            patch_json(&format!("/api/projects/{project_a_id}"), json!({"color": null})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cleared}");
        assert!(cleared["project"]["color"].is_null());

        // PATCH validation failures.
        let (st, _) = send(&app, patch_json(&format!("/api/projects/{project_a_id}"), json!({"cwd": "relative"}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = send(&app, patch_json(&format!("/api/projects/{project_a_id}"), json!({"name": ""}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = send(&app, patch_json("/api/projects/missing-id", json!({"name": "x"}))).await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Invalid boolean query values are rejected with 400 and do not delete anything
        // (same semantics as the usage API; absent/blank still means false).
        for (query, key) in [("force=maybe", "force"), ("purge=maybe", "purge"), ("force=true&purge=nope", "purge")] {
            let (st, body) = send(&app, delete(&format!("/api/projects/{default_id}?{query}"))).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{query}: {body}");
            let err = body["error"].as_str().unwrap();
            assert!(err.contains(key) && err.contains("expected `true` or `false`"), "{query}: {err}");
            assert!(state.projects.get(&default_id).is_some(), "{query} must not delete");
        }
        // Blank boolean values still mean false: an empty project deletes with `?force=`.
        let temp = create_project(&app, "临时项目", None).await;
        let temp_id = temp["id"].as_str().unwrap().to_string();
        let (st, body) = send(&app, delete(&format!("/api/projects/{temp_id}?force="))).await;
        assert_eq!(st, StatusCode::OK, "blank force still means false: {body}");
        assert!(state.projects.get(&temp_id).is_none());

        // Default project can be deleted when empty; one remaining project becomes default.
        let (st, body) = send(&app, delete(&format!("/api/projects/{default_id}"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert!(state.projects.get(&default_id).is_none());
        assert!(state.projects.list().iter().any(|project| project.is_default));

        // Non-empty project returns 409 unless forced; explicit `force=false` keeps the
        // existing error text the frontend relies on.
        for uri in [
            format!("/api/projects/{project_a_id}"),
            format!("/api/projects/{project_a_id}?force=false"),
            format!("/api/projects/{project_a_id}?force=0"),
        ] {
            let (st, body) = send(&app, delete(&uri)).await;
            assert_eq!(st, StatusCode::CONFLICT, "{uri}: {body}");
            assert!(body["error"].as_str().unwrap().contains("not empty"), "{uri}: {body}");
        }

        // Empty project deletes cleanly; purge param is accepted.
        let (st, body) = send(&app, delete(&format!("/api/projects/{project_b_id}?purge=true"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        let (st, _) = send(&app, get(&format!("/api/projects/{project_b_id}"))).await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Force refuses while a session is running and leaves everything intact.
        state.slot(&session_id).running.store(true, std::sync::atomic::Ordering::SeqCst);
        let (st, body) = send(&app, delete(&format!("/api/projects/{project_a_id}?force=true"))).await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        let running_err = body["error"].as_str().unwrap();
        assert!(
            running_err.starts_with("session is already running: ") && running_err.contains(&session_id),
            "running-session 409 keeps its distinguishable message: {running_err}"
        );
        assert!(state.projects.get(&project_a_id).is_some());
        assert!(session_meta::load(&state.session_dir, &session_id).is_some());
        state.slot(&session_id).running.store(false, std::sync::atomic::Ordering::SeqCst);

        // Force deletes its sessions (including meta-only ones) and the project itself.
        let newer_id = newer["id"].as_str().unwrap().to_string();
        session::save_session(&state.session_dir, &session_id, &[MessageParam::user("hi")]).unwrap();
        let memory = session::memory_path(&state.session_dir, &session_id).unwrap();
        std::fs::write(&memory, b"memory").unwrap();
        let (st, body) = send(&app, delete(&format!("/api/projects/{project_a_id}?force=true"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert!(state.projects.get(&project_a_id).is_none());
        assert!(!session_meta::meta_path(&state.session_dir, &session_id).exists());
        assert!(!session::transcript_path(&state.session_dir, &session_id).unwrap().exists());
        assert!(!memory.exists());
        assert!(!session_meta::meta_path(&state.session_dir, &newer_id).exists());
    }

    #[tokio::test]
    async fn project_session_creation_alias_list_filter_and_detail_fields() {
        let dir = TempDir::new("project-api-sessions");
        let dir_a = make_dir(&dir, "cwd-a");
        let dir_b = make_dir(&dir, "cwd-b");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));

        let project_a = create_project(&app, "A", Some(&dir_a)).await;
        let project_a_id = project_a["id"].as_str().unwrap().to_string();
        let project_b = create_project(&app, "B", Some(&dir_b)).await;
        let project_b_id = project_b["id"].as_str().unwrap().to_string();

        // POST /api/projects/{id}/sessions: writes meta only, not listed yet.
        let created = create_project_session(&app, &project_a_id).await;
        let a1 = created["id"].as_str().unwrap().to_string();
        assert_eq!(created["title"], "新对话");
        assert_eq!(created["project_id"], project_a_id);
        assert_eq!(created["cwd"], dir_a.display().to_string());
        let meta = session_meta::load(&state.session_dir, &a1).unwrap();
        assert_eq!(meta.project_id.as_deref(), Some(project_a_id.as_str()));
        assert_eq!(meta.cwd, dir_a.display().to_string());
        assert!(!meta.custom_title);
        assert!(!meta.title_auto);
        assert!(meta.created_at_ms > 0 && meta.updated_at_ms > 0);
        assert!(!session::transcript_path(&state.session_dir, &a1).unwrap().exists());

        let (st, list) = send(&app, get("/api/sessions")).await;
        assert_eq!(st, StatusCode::OK);
        let listed = list["sessions"].as_array().unwrap();
        assert_eq!(listed.len(), 1, "meta-only session is listed immediately");
        assert_eq!(listed[0]["id"], a1);
        assert_eq!(listed[0]["message_count"], 0);
        assert_eq!(listed[0]["project_id"], project_a_id);

        // Detail works for a meta-only session and exposes project info + cwd.
        let (st, detail) = send(&app, get(&format!("/api/sessions/{a1}"))).await;
        assert_eq!(st, StatusCode::OK, "{detail}");
        assert_eq!(detail["title"], "新对话");
        assert_eq!(detail["project_id"], project_a_id);
        assert_eq!(detail["project_name"], "A");
        assert_eq!(detail["cwd"], dir_a.display().to_string());
        assert_eq!(detail["messages"], json!([]));
        assert_eq!(detail["interrupted"], false);
        assert!(detail["updated_at"].as_u64().is_some());

        // A valid-looking id with neither transcript nor meta is a genuine 404.
        let (st, body) = send(&app, get("/api/sessions/really-missing-session")).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "session not found");

        // Legacy POST /api/sessions requires project_id.
        let (st, body) = send(&app, post_empty("/api/sessions")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "project_id is required; create a project first");
        for bad in [json!({}), json!({"project_id": "  "})] {
            let (st, body) = send(&app, post_json("/api/sessions", bad.clone())).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {body}");
            assert_eq!(body["error"], "project_id is required; create a project first");
        }
        let (st, body) = send(&app, post_json("/api/sessions", json!({"project_id": "missing-project"}))).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

        // Alias creates a session under the project with the same shape.
        let (st, alias) = send(&app, post_json("/api/sessions", json!({"project_id": project_a_id}))).await;
        assert_eq!(st, StatusCode::OK, "{alias}");
        let a2 = alias["id"].as_str().unwrap().to_string();
        assert_eq!(alias["ok"], true);
        assert_eq!(alias["title"], "新对话");
        assert_eq!(alias["project_id"], project_a_id);
        assert_eq!(alias["cwd"], dir_a.display().to_string());

        // Unknown project path → 404; invalid id → 400.
        let (st, _) = send(&app, post_empty("/api/projects/no-such-project/sessions")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _) = send(&app, post_empty("/api/projects/bad%20id/sessions")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Persist transcripts for two A sessions and one B session.
        session::save_session(&state.session_dir, &a1, &[MessageParam::user("alpha one"), MessageParam::assistant("ok")]).unwrap();
        session::save_session(&state.session_dir, &a2, &[MessageParam::user("alpha two"), MessageParam::assistant("ok")]).unwrap();
        let b1_created = create_project_session(&app, &project_b_id).await;
        let b1 = b1_created["id"].as_str().unwrap().to_string();
        session::save_session(&state.session_dir, &b1, &[MessageParam::user("beta one"), MessageParam::assistant("ok")]).unwrap();

        // Unfiltered list returns everything with project fields.
        let (st, list) = send(&app, get("/api/sessions")).await;
        assert_eq!(st, StatusCode::OK);
        let rows = list["sessions"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        for row in rows {
            let id = row["id"].as_str().unwrap();
            let (expected_id, expected_name) = if id == b1 {
                (project_b_id.as_str(), "B")
            } else {
                (project_a_id.as_str(), "A")
            };
            assert_eq!(row["project_id"], expected_id, "{row}");
            assert_eq!(row["project_name"], expected_name, "{row}");
        }

        // project_id filter.
        let (st, filtered) = send(&app, get(&format!("/api/sessions?project_id={project_a_id}"))).await;
        assert_eq!(st, StatusCode::OK);
        let ids: Vec<&str> = filtered["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&a1.as_str()) && ids.contains(&a2.as_str()));
        let (st, filtered_b) = send(&app, get(&format!("/api/sessions?project_id={project_b_id}"))).await;
        assert_eq!(st, StatusCode::OK);
        let ids_b: Vec<&str> = filtered_b["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids_b, vec![b1.as_str()]);
        let (st, unknown) = send(&app, get("/api/sessions?project_id=nope")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{unknown}");

        // Detail fields.
        let (st, detail) = send(&app, get(&format!("/api/sessions/{b1}"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(detail["project_id"], project_b_id);
        assert_eq!(detail["project_name"], "B");
        assert_eq!(detail["cwd"], dir_b.display().to_string());
        assert_eq!(detail["messages"].as_array().unwrap().len(), 2);

        // Project stats: session_count counts real sessions (union of transcript/meta files).
        let (st, list) = send(&app, get("/api/projects")).await;
        assert_eq!(st, StatusCode::OK);
        let projects = list["projects"].as_array().unwrap();
        let a_row = projects.iter().find(|p| p["id"] == project_a_id.as_str()).unwrap();
        let b_row = projects.iter().find(|p| p["id"] == project_b_id.as_str()).unwrap();
        let default_row = projects.iter().find(|p| p["is_default"] == true).unwrap();
        assert_eq!(a_row["session_count"], 2);
        assert_eq!(b_row["session_count"], 1);
        assert_eq!(default_row["session_count"], 0);
        assert_eq!(a_row["vuln_count"], 0);
        assert_eq!(a_row["traffic_count"], 0);
    }

    #[tokio::test]
    async fn post_message_requires_session_meta_and_supports_project_id_compat_body() {
        let dir = TempDir::new("project-api-messages");
        let dir_a = make_dir(&dir, "cwd-a");
        let dir_b = make_dir(&dir, "cwd-b");
        let provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("reply one"),
            end_turn_reply("reply two"),
            end_turn_reply("unused title 1"),
            end_turn_reply("unused title 2"),
            end_turn_reply("unused title 3"),
            end_turn_reply("unused title 4"),
        ]));
        let state = state_with(&dir, provider, ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));
        let project_a = create_project(&app, "A", Some(&dir_a)).await;
        let project_a_id = project_a["id"].as_str().unwrap().to_string();
        let project_b = create_project(&app, "B", Some(&dir_b)).await;
        let project_b_id = project_b["id"].as_str().unwrap().to_string();

        // Unknown session without meta and without body project_id → 400.
        let (st, body) = send(
            &app,
            post_json("/api/sessions/unknown-session/messages", json!({"content": "hello"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("project_id is required"), "{body}");

        // Compatibility path: explicit body project_id creates meta with project cwd/project.
        let compat_id = "compat-session";
        let seq = state.slot(compat_id).events.last_seq();
        let (st, body) = send(
            &app,
            post_json(
                &format!("/api/sessions/{compat_id}/messages"),
                json!({"content": "compat hello", "project_id": project_a_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "started");
        wait_for_done(&state, compat_id, seq).await;
        let compat_meta = session_meta::load(&state.session_dir, compat_id).unwrap();
        assert_eq!(compat_meta.project_id.as_deref(), Some(project_a_id.as_str()));
        assert_eq!(compat_meta.cwd, dir_a.display().to_string());
        assert_eq!(compat_meta.title, "compat hello");

        // Unknown body project_id → 404 before creating meta.
        let (st, body) = send(
            &app,
            post_json(
                "/api/sessions/no-project-msg/messages",
                json!({"content": "hi", "project_id": "missing-project"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(session_meta::load(&state.session_dir, "no-project-msg").is_none());
        // Existing meta (created under B) rejects a body project_id naming another project.
        let created = create_project_session(&app, &project_b_id).await;
        let b_id = created["id"].as_str().unwrap().to_string();
        let before_meta = session_meta::load(&state.session_dir, &b_id).unwrap();
        let (st, body) = send(
            &app,
            post_json(
                &format!("/api/sessions/{b_id}/messages"),
                json!({"content": "existing meta", "project_id": project_a_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let unchanged_meta = session_meta::load(&state.session_dir, &b_id).unwrap();
        assert_eq!(unchanged_meta.project_id.as_deref(), Some(project_b_id.as_str()));
        assert_eq!(unchanged_meta.cwd, dir_b.display().to_string());

        // Matching body project_id is accepted and keeps project_id/cwd unchanged.
        let seq = state.slot(&b_id).events.last_seq();
        let (st, body) = send(
            &app,
            post_json(
                &format!("/api/sessions/{b_id}/messages"),
                json!({"content": "existing meta", "project_id": project_b_id}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        wait_for_done(&state, &b_id, seq).await;
        let after_meta = session_meta::load(&state.session_dir, &b_id).unwrap();
        assert_eq!(after_meta.project_id.as_deref(), Some(project_b_id.as_str()));
        assert_eq!(after_meta.cwd, dir_b.display().to_string());
        assert_eq!(after_meta.created_at_ms, before_meta.created_at_ms);

        // The completed sessions are listed with the right projects.
        let (st, list) = send(&app, get("/api/sessions")).await;
        assert_eq!(st, StatusCode::OK);
        let rows = list["sessions"].as_array().unwrap();
        let compat_row = rows.iter().find(|r| r["id"] == compat_id).unwrap();
        assert_eq!(compat_row["project_id"], project_a_id);
        let b_row = rows.iter().find(|r| r["id"] == b_id.as_str()).unwrap();
        assert_eq!(b_row["project_id"], project_b_id);
    }

    #[tokio::test]
    async fn fork_inherits_project_and_cwd_and_search_filters_by_project() {
        let dir = TempDir::new("project-api-fork");
        let dir_a = make_dir(&dir, "cwd-a");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));
        let project_a = create_project(&app, "A", Some(&dir_a)).await;
        let project_a_id = project_a["id"].as_str().unwrap().to_string();
        let project_b = create_project(&app, "B", None).await;
        let project_b_id = project_b["id"].as_str().unwrap().to_string();

        let orig = create_project_session(&app, &project_a_id).await;
        let orig_id = orig["id"].as_str().unwrap().to_string();
        session::save_session(
            &state.session_dir,
            &orig_id,
            &[
                MessageParam::user("find ZEBRA_TOKEN in project"),
                MessageParam::assistant("found"),
            ],
        )
        .unwrap();

        // Search supports project_id filtering and returns project fields.
        let (st, body) = send(
            &app,
            get(&format!("/api/sessions/search?q=ZEBRA_TOKEN&project_id={project_a_id}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "{body}");
        assert_eq!(results[0]["id"], orig_id);
        assert_eq!(results[0]["project_id"], project_a_id);
        assert_eq!(results[0]["project_name"], "A");
        let (st, other) = send(
            &app,
            get(&format!("/api/sessions/search?q=ZEBRA_TOKEN&project_id={project_b_id}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(other["results"].as_array().unwrap().len(), 0);
        let (st, unfiltered) = send(&app, get("/api/sessions/search?q=ZEBRA_TOKEN")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(unfiltered["results"].as_array().unwrap().len(), 1);

        // Fork inherits project_id and cwd.
        let (st, forked) = send(
            &app,
            post_json(&format!("/api/sessions/{orig_id}/fork"), json!({"message_index": 1})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{forked}");
        let fork_id = forked["session_id"].as_str().unwrap().to_string();
        assert_eq!(forked["project_id"], project_a_id);
        assert_eq!(forked["cwd"], dir_a.display().to_string());
        let fork_meta = session_meta::load(&state.session_dir, &fork_id).unwrap();
        assert_eq!(fork_meta.project_id.as_deref(), Some(project_a_id.as_str()));
        assert_eq!(fork_meta.cwd, dir_a.display().to_string());
        assert_eq!(fork_meta.forked_from.as_deref(), Some(orig_id.as_str()));

        let (st, filtered) = send(&app, get(&format!("/api/sessions?project_id={project_a_id}"))).await;
        assert_eq!(st, StatusCode::OK);
        let ids: Vec<&str> = filtered["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&orig_id.as_str()) && ids.contains(&fork_id.as_str()), "{ids:?}");
    }

    #[tokio::test]
    async fn build_context_uses_project_cwd_and_sets_tool_project_id() {
        let dir = TempDir::new("project-api-context");
        let dir_a = make_dir(&dir, "cwd-a");
        let dir_b = make_dir(&dir, "cwd-b");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));
        let project_a = create_project(&app, "A", Some(&dir_a)).await;
        let project_a_id = project_a["id"].as_str().unwrap().to_string();
        let session = create_project_session(&app, &project_a_id).await;
        let session_id = session["id"].as_str().unwrap().to_string();

        let slot = state.slot(&session_id);
        let ctx = super::super::runner::build_context(&state, &session_id, &slot).unwrap();
        assert_eq!(ctx.cwd, dir_a);
        assert_eq!(ctx.tool_ctx.cwd, dir_a);
        assert_eq!(ctx.tool_ctx.project_id.as_deref(), Some(project_a_id.as_str()));
        assert!(
            ctx.system_prompt.render().contains(&dir_a.display().to_string()),
            "system prompt carries project cwd: {}",
            ctx.system_prompt.render()
        );
        assert_eq!(ctx.tool_ctx.session_id.as_deref(), Some(session_id.as_str()));
        // Web-layer usage attribution: shared ledger + main agent type + project name.
        assert!(ctx.usage_store.is_some(), "build_context wires the shared usage store");
        assert_eq!(ctx.agent_type.as_deref(), Some("main"));
        assert_eq!(ctx.project_name.as_deref(), Some("A"));
        assert!(ctx.session_title.is_none(), "placeholder default title is not snapshotted");

        // Tool execution environment keeps project_id/cwd; subagents inherit via clone.
        let env = ctx.execution_env();
        assert_eq!(env.tool_ctx.project_id.as_deref(), Some(project_a_id.as_str()));
        assert_eq!(env.tool_ctx.cwd, dir_a);
        let parent = ParentAgentState::from_context(&ctx);
        let def = ctx.agents.get("general-purpose").expect("builtin general-purpose agent");
        let child = derive_child_context(&parent, def, "do work", "agent-child");
        assert_eq!(child.tool_ctx.project_id.as_deref(), Some(project_a_id.as_str()));
        assert_eq!(child.tool_ctx.cwd, dir_a);
        assert_eq!(child.cwd, dir_a);
        assert_eq!(child.project_name.as_deref(), Some("A"));
        assert!(child.session_title.is_none());

        // Changing project cwd does not alter existing session meta or its context.
        let (st, patched) = send(
            &app,
            patch_json(&format!("/api/projects/{project_a_id}"), json!({"cwd": dir_b.to_string_lossy()})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        assert_eq!(
            session_meta::load(&state.session_dir, &session_id).unwrap().cwd,
            dir_a.display().to_string()
        );
        let ctx_existing = super::super::runner::build_context(&state, &session_id, &slot).unwrap();
        assert_eq!(ctx_existing.cwd, dir_a, "meta.cwd wins over project.cwd");
        assert_eq!(ctx_existing.tool_ctx.cwd, dir_a);
        assert_eq!(ctx_existing.tool_ctx.project_id.as_deref(), Some(project_a_id.as_str()));

        // New session under A uses the updated project cwd.
        let newer = create_project_session(&app, &project_a_id).await;
        let newer_id = newer["id"].as_str().unwrap().to_string();
        let slot_new = state.slot(&newer_id);
        let ctx_new = super::super::runner::build_context(&state, &newer_id, &slot_new).unwrap();
        assert_eq!(ctx_new.cwd, dir_b);
        assert_eq!(ctx_new.tool_ctx.cwd, dir_b);
        assert_eq!(ctx_new.tool_ctx.project_id.as_deref(), Some(project_a_id.as_str()));

        // Empty meta.cwd falls back to the owning project's cwd.
        let mut meta = session_meta::load(&state.session_dir, &newer_id).unwrap();
        meta.cwd.clear();
        session_meta::save(&state.session_dir, &meta).unwrap();
        let ctx_proj_cwd = super::super::runner::build_context(&state, &newer_id, &slot_new).unwrap();
        assert_eq!(ctx_proj_cwd.cwd, dir_b, "project.cwd used when meta.cwd is empty");
        assert_eq!(ctx_proj_cwd.tool_ctx.cwd, dir_b);

        // configure_ctx on a reused context keeps its cwd and sets project id.
        let mut reused = ctx_existing;
        super::super::runner::configure_ctx(&state, &session_id, &slot, &mut reused);
        assert_eq!(reused.cwd, dir_a);
        assert_eq!(reused.tool_ctx.cwd, dir_a);
        assert_eq!(reused.tool_ctx.project_id.as_deref(), Some(project_a_id.as_str()));
        assert!(reused.usage_store.is_some());
        assert_eq!(reused.agent_type.as_deref(), Some("main"));
        assert_eq!(reused.project_name.as_deref(), Some("A"));

        // A real session title is snapshotted on the next configure_ctx and inherited by
        // derived subagent contexts.
        let mut titled = session_meta::load(&state.session_dir, &session_id).unwrap();
        titled.title = "项目 A 会话标题".into();
        session_meta::save(&state.session_dir, &titled).unwrap();
        super::super::runner::configure_ctx(&state, &session_id, &slot, &mut reused);
        assert_eq!(reused.session_title.as_deref(), Some("项目 A 会话标题"));
        let titled_parent = ParentAgentState::from_context(&reused);
        let titled_child = derive_child_context(
            &titled_parent,
            reused.agents.get("general-purpose").expect("builtin general-purpose agent"),
            "do work",
            "agent-titled",
        );
        assert_eq!(titled_child.project_name.as_deref(), Some("A"));
        assert_eq!(titled_child.session_title.as_deref(), Some("项目 A 会话标题"));
    }

    #[tokio::test]
    async fn web_state_migrates_legacy_sessions_to_default_project() {
        let dir = TempDir::new("project-api-migrate");
        let session_dir = dir.path().join("sessions");
        std::fs::create_dir_all(&session_dir).unwrap();

        // 4 legacy sessions with old meta files (project_id absent), 4 with no meta at all.
        let mut legacy_ids = Vec::new();
        for index in 0..4 {
            let id = format!("legacy-meta-{index}");
            session::save_session(
                &session_dir,
                &id,
                &[MessageParam::user(format!("legacy question {index}")), MessageParam::assistant("ok")],
            )
            .unwrap();
            // Simulate a pre-project meta file (no project_id key at all).
            let legacy_meta = json!({
                "id": id,
                "title": format!("Legacy {index}"),
                "custom_title": index == 0,
                "title_auto": true,
                "title_user_messages": 0,
                "cwd": "",
                "created_at_ms": 1000,
                "updated_at_ms": 2000,
                "forked_from": null,
            });
            std::fs::write(
                session_meta::meta_path(&session_dir, &id),
                serde_json::to_vec_pretty(&legacy_meta).unwrap(),
            )
            .unwrap();
            let parsed = session_meta::load(&session_dir, &id).unwrap();
            assert!(parsed.project_id.is_none(), "old meta deserializes with project_id=None");
            legacy_ids.push(id);
        }
        for index in 0..4 {
            let id = format!("legacy-nometa-{index}");
            session::save_session(
                &session_dir,
                &id,
                &[MessageParam::user(format!("derive question {index}")), MessageParam::assistant("ok")],
            )
            .unwrap();
            legacy_ids.push(id);
        }

        // Constructing WebState initializes the default project and migrates all 8 sessions.
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let default_id = state
            .projects
            .default_project_id()
            .expect("default project initialized");
        assert_eq!(state.projects.list().len(), 1);
        assert!(session_dir.join("projects.json").exists());

        for id in &legacy_ids {
            let meta = session_meta::load(&session_dir, id).expect("migrated meta exists");
            assert_eq!(meta.project_id.as_deref(), Some(default_id.as_str()), "{id}");
            assert_eq!(meta.cwd, dir.path().display().to_string(), "{id}");
            assert!(session::transcript_path(&session_dir, id).unwrap().exists());
        }
        let first = session_meta::load(&session_dir, "legacy-meta-0").unwrap();
        assert_eq!(first.title, "Legacy 0");
        assert!(first.custom_title);
        assert_eq!(first.created_at_ms, 1000, "existing timestamps preserved");
        let derived = session_meta::load(&session_dir, "legacy-nometa-0").unwrap();
        assert_eq!(derived.title, "derive question 0");
        assert!(derived.title_auto);

        // List exposes migrated sessions under the default project.
        let app = crate::web::router(Arc::clone(&state));
        let (st, filtered) = send(&app, get(&format!("/api/sessions?project_id={default_id}"))).await;
        assert_eq!(st, StatusCode::OK, "{filtered}");
        assert_eq!(filtered["sessions"].as_array().unwrap().len(), 8);
        for row in filtered["sessions"].as_array().unwrap() {
            assert_eq!(row["project_id"], default_id);
            assert_eq!(row["project_name"], "默认项目");
        }

        // Migration is idempotent across restarts.
        let state_again = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        assert_eq!(state_again.projects.default_project_id().as_deref(), Some(default_id.as_str()));
        for id in &legacy_ids {
            let meta = session_meta::load(&session_dir, id).unwrap();
            assert_eq!(meta.project_id.as_deref(), Some(default_id.as_str()), "{id}");
            assert_eq!(meta.cwd, dir.path().display().to_string(), "{id}");
        }
        assert_eq!(session_meta::load(&session_dir, "legacy-meta-0").unwrap().created_at_ms, 1000);
    }

    #[tokio::test]
    async fn first_project_created_after_deleting_all_projects_is_default_and_survives_restart() {
        let dir = TempDir::new("project-api-recreate-default");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));

        // Delete every project (the only one is the default) → intentionally empty list.
        let (st, list) = send(&app, get("/api/projects")).await;
        assert_eq!(st, StatusCode::OK, "{list}");
        let old_default_id = list["projects"][0]["id"].as_str().unwrap().to_string();
        let (st, body) = send(&app, delete(&format!("/api/projects/{old_default_id}"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert!(state.projects.list().is_empty());

        // Restarting while empty keeps zero projects (nothing is implicitly re-created).
        let empty_restart = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        assert!(empty_restart.projects.list().is_empty());
        drop(empty_restart);

        // The first project created through the API becomes the default.
        let created = create_project(&app, "新默认项目", None).await;
        assert_eq!(created["is_default"], true, "{created}");
        assert_eq!(created["name"], "新默认项目");
        let new_id = created["id"].as_str().unwrap().to_string();
        assert_eq!(state.projects.default_project_id().as_deref(), Some(new_id.as_str()));

        // A second created project stays non-default (exactly one default remains).
        let second = create_project(&app, "第二个项目", None).await;
        assert_eq!(second["is_default"], false);

        // Restart: no extra default project is created.
        let restarted = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let projects = restarted.projects.list();
        assert_eq!(projects.len(), 2, "{projects:?}");
        let defaults: Vec<&Project> = projects.iter().filter(|project| project.is_default).collect();
        assert_eq!(defaults.len(), 1);
        assert_eq!(defaults[0].id, new_id);
        assert_eq!(defaults[0].name, "新默认项目");
    }

    #[tokio::test]
    async fn session_creation_accepts_engagement_mode_and_defaults_to_config() {
        use crate::engagement::EngagementMode;

        let dir = TempDir::new("project-api-mode");
        // Global default from config: SRC when configured.
        let mut cfg = test_config(&dir);
        cfg.engagement_mode = EngagementMode::Src;
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "M", None).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        // No mode → config default (src).
        let created = create_project_session(&app, &project_id).await;
        assert_eq!(created["engagement_mode"], "src", "{created}");
        let default_id = created["id"].as_str().unwrap().to_string();
        let meta = session_meta::load(&state.session_dir, &default_id).unwrap();
        assert_eq!(meta.engagement_mode, EngagementMode::Src);

        // Explicit body mode wins over the config default.
        let (st, red) = send(
            &app,
            post_json(&format!("/api/projects/{project_id}/sessions"), json!({"mode": "red_team"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{red}");
        assert_eq!(red["engagement_mode"], "red_team", "{red}");
        let red_id = red["id"].as_str().unwrap().to_string();
        assert_eq!(
            session_meta::load(&state.session_dir, &red_id).unwrap().engagement_mode,
            EngagementMode::RedTeam
        );

        // Query parameter also selects the mode.
        let (st, q) = send(
            &app,
            post_empty(&format!("/api/projects/{project_id}/sessions?mode=src")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{q}");
        assert_eq!(q["engagement_mode"], "src", "{q}");
        let sr_id = q["id"].as_str().unwrap().to_string();

        // Invalid mode → 400.
        let (st, bad) = send(
            &app,
            post_json(&format!("/api/projects/{project_id}/sessions"), json!({"mode": "bogus"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
        assert!(bad["error"].as_str().unwrap().contains("invalid mode"), "{bad}");

        // Legacy POST /api/sessions alias also accepts mode.
        let (st, alias) = send(
            &app,
            post_json("/api/sessions", json!({"project_id": project_id, "mode": "src"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{alias}");
        assert_eq!(alias["engagement_mode"], "src", "{alias}");

        // The alias also accepts the mode as a query parameter when the body omits it.
        let (st, alias_q) = send(
            &app,
            post_json("/api/sessions?mode=src", json!({"project_id": project_id})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{alias_q}");
        assert_eq!(alias_q["engagement_mode"], "src", "{alias_q}");

        // Malformed JSON is rejected instead of silently falling back to the default mode.
        let (st, bad_json) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/sessions")
                .header("content-type", "application/json")
                .body(Body::from("{not json"))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_json}");
        assert!(bad_json["error"].as_str().unwrap().contains("invalid JSON"), "{bad_json}");

        // List and detail expose engagement_mode.
        session::save_session(
            &state.session_dir,
            &red_id,
            &[MessageParam::user("hi"), MessageParam::assistant("ok")],
        )
        .unwrap();
        let (st, list) = send(&app, get("/api/sessions")).await;
        assert_eq!(st, StatusCode::OK, "{list}");
        let rows = list["sessions"].as_array().unwrap();
        let row_red = rows.iter().find(|r| r["id"] == red_id.as_str()).unwrap();
        assert_eq!(row_red["engagement_mode"], "red_team", "{row_red}");
        let row_src = rows.iter().find(|r| r["id"] == default_id.as_str()).unwrap();
        assert_eq!(row_src["engagement_mode"], "src", "{row_src}");
        let (st, detail) = send(&app, get(&format!("/api/sessions/{red_id}"))).await;
        assert_eq!(st, StatusCode::OK, "{detail}");
        assert_eq!(detail["engagement_mode"], "red_team", "{detail}");
        let (st, detail_src) = send(&app, get(&format!("/api/sessions/{default_id}"))).await;
        assert_eq!(st, StatusCode::OK, "{detail_src}");
        assert_eq!(detail_src["engagement_mode"], "src", "{detail_src}");

        // Fork inherits the source session mode (red-team and SRC).
        let (st, forked) = send(
            &app,
            post_json(&format!("/api/sessions/{red_id}/fork"), json!({"message_index": 1})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{forked}");
        assert_eq!(forked["engagement_mode"], "red_team", "{forked}");
        let fork_id = forked["session_id"].as_str().unwrap().to_string();
        assert_eq!(
            session_meta::load(&state.session_dir, &fork_id).unwrap().engagement_mode,
            EngagementMode::RedTeam
        );
        session::save_session(
            &state.session_dir,
            &sr_id,
            &[MessageParam::user("src q"), MessageParam::assistant("ok")],
        )
        .unwrap();
        let (st, forked_src) = send(
            &app,
            post_json(&format!("/api/sessions/{sr_id}/fork"), json!({"message_index": 1})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{forked_src}");
        assert_eq!(forked_src["engagement_mode"], "src", "{forked_src}");
    }

    #[tokio::test]
    async fn patch_cwd_null_or_blank_resets_to_server_default() {
        let dir = TempDir::new("project-api-cwd-reset");
        let other_dir = make_dir(&dir, "other-cwd");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));

        // System/root cwd is rejected on create.
        let (st, body) = send(
            &app,
            post_json("/api/projects", json!({"name": "root", "cwd": "/"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

        let project = create_project(&app, "A", Some(&other_dir)).await;
        let project_id = project["id"].as_str().unwrap().to_string();
        assert_eq!(project["cwd"], other_dir.display().to_string());
        let existing = create_project_session(&app, &project_id).await;
        let existing_id = existing["id"].as_str().unwrap().to_string();
        assert_eq!(existing["cwd"], other_dir.display().to_string());

        // `cwd: null` resets the project to the server default cwd ("" sentinel); existing
        // session meta keeps its own cwd.
        let (st, patched) = send(
            &app,
            patch_json(&format!("/api/projects/{project_id}"), json!({"cwd": null})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        assert_eq!(patched["project"]["cwd"], "");
        assert_eq!(state.projects.get(&project_id).unwrap().cwd, "");
        assert_eq!(
            session_meta::load(&state.session_dir, &existing_id).unwrap().cwd,
            other_dir.display().to_string()
        );
        let newer = create_project_session(&app, &project_id).await;
        assert_eq!(newer["cwd"], dir.path().display().to_string());

        // A valid cwd can be set again, and a blank string also resets to default.
        let (st, patched) = send(
            &app,
            patch_json(
                &format!("/api/projects/{project_id}"),
                json!({"cwd": other_dir.to_string_lossy()}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        assert_eq!(patched["project"]["cwd"], other_dir.display().to_string());
        let (st, patched) = send(
            &app,
            patch_json(&format!("/api/projects/{project_id}"), json!({"cwd": ""})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        assert_eq!(patched["project"]["cwd"], "");

        // Clearing an unrelated field leaves cwd unchanged (absent cwd ≠ null).
        let (st, patched) = send(
            &app,
            patch_json(
                &format!("/api/projects/{project_id}"),
                json!({"cwd": other_dir.to_string_lossy(), "description": "d"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        let (st, patched) = send(
            &app,
            patch_json(&format!("/api/projects/{project_id}"), json!({"name": "A2"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        assert_eq!(patched["project"]["cwd"], other_dir.display().to_string());

        // Wrong JSON type and disallowed cwd targets are rejected with 400.
        for body in [json!({"cwd": 123}), json!({"cwd": "/"}), json!({"cwd": "relative"})] {
            let (st, resp) = send(
                &app,
                patch_json(&format!("/api/projects/{project_id}"), body.clone()),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{body}: {resp}");
        }
    }

    #[tokio::test]
    async fn force_delete_refuses_active_background_tasks_and_stays_scoped_to_project() {
        let dir = TempDir::new("project-api-delete-scope");
        let dir_a = make_dir(&dir, "cwd-a");
        let dir_b = make_dir(&dir, "cwd-b");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));

        let project_a = create_project(&app, "A", Some(&dir_a)).await;
        let project_a_id = project_a["id"].as_str().unwrap().to_string();
        let project_b = create_project(&app, "B", Some(&dir_b)).await;
        let project_b_id = project_b["id"].as_str().unwrap().to_string();
        let session_a = create_project_session(&app, &project_a_id).await;
        let session_a_id = session_a["id"].as_str().unwrap().to_string();

        // An active background task blocks force deletion with the same 409 contract and
        // leaves everything intact.
        let slot = state.slot(&session_a_id);
        let mut task = crate::tasks::TaskState::new_agent(
            "bg-task-1",
            "background work",
            "explore",
            "test-model",
            dir.path().join("bg-task-1.jsonl"),
        );
        task.status = crate::tasks::TaskStatus::Running;
        slot.tasks.register(task);
        let (st, body) = send(
            &app,
            delete(&format!("/api/projects/{project_a_id}?force=true")),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        let err = body["error"].as_str().unwrap();
        assert!(
            err.starts_with("session is already running: ") && err.contains(&session_a_id),
            "{err}"
        );
        assert!(state.projects.get(&project_a_id).is_some());
        assert!(session_meta::load(&state.session_dir, &session_a_id).is_some());

        // Deleting another project with force never touches A's session.
        let (st, body) = send(
            &app,
            delete(&format!("/api/projects/{project_b_id}?force=true&purge=true")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert!(state.projects.get(&project_b_id).is_none());
        assert!(state.projects.get(&project_a_id).is_some());
        assert!(session_meta::load(&state.session_dir, &session_a_id).is_some());

        // Once the background task is terminal, force deletion succeeds.
        slot.tasks.kill("bg-task-1");
        assert_eq!(slot.tasks.running_count(), 0);
        let (st, body) = send(
            &app,
            delete(&format!("/api/projects/{project_a_id}?force=true")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert!(state.projects.get(&project_a_id).is_none());
        assert!(session_meta::load(&state.session_dir, &session_a_id).is_none());
    }

    #[tokio::test]
    async fn project_api_scope_create_patch_clear_and_validate() {
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("project-api-scope").await;
        let dir = TempDir::new("project-api-scope");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));

        // Default project exposes scope: null.
        let (st, list) = send(&app, get("/api/projects")).await;
        assert_eq!(st, StatusCode::OK, "{list}");
        assert!(list["projects"][0]["scope"].is_null(), "{list}");

        // Create with a full scope policy.
        let scope_json = json!({
            "domains": ["example.com", "*.example.com"],
            "exclude_domains": ["cdn.example.com"],
            "cidrs": ["192.168.111.0/24"],
            "ports": [80, 443],
            "allow_ip_direct": false
        });
        let (st, created) = send(
            &app,
            post_json("/api/projects", json!({"name": "Scoped", "scope": scope_json})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{created}");
        let project_id = created["project"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["project"]["scope"], scope_json, "{created}");
        let stored = state.projects.get(&project_id).unwrap();
        let stored_scope = stored.scope.expect("scope persisted");
        assert_eq!(stored_scope.domains, vec!["example.com", "*.example.com"]);
        assert_eq!(stored_scope.ports, vec![80, 443]);

        // Detail and list return the scope.
        let (st, detail) = send(&app, get(&format!("/api/projects/{project_id}"))).await;
        assert_eq!(st, StatusCode::OK, "{detail}");
        assert_eq!(detail["scope"]["cidrs"][0], "192.168.111.0/24");

        // PATCH replaces scope; absent scope leaves it unchanged.
        let (st, patched) = send(
            &app,
            patch_json(&format!("/api/projects/{project_id}"), json!({"description": "d"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        assert_eq!(patched["project"]["scope"], scope_json, "absent scope unchanged");

        let new_scope = json!({"domains": ["only.example.org"], "cidrs": [], "ports": [], "exclude_domains": [], "allow_ip_direct": true});
        let (st, patched) = send(
            &app,
            patch_json(&format!("/api/projects/{project_id}"), json!({"scope": new_scope})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        assert_eq!(patched["project"]["scope"], new_scope);

        // Invalid CIDR → 400 and scope unchanged.
        let (st, bad) = send(
            &app,
            patch_json(&format!("/api/projects/{project_id}"), json!({"scope": {"cidrs": ["10.0.0.0/33"]}})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
        assert!(bad["error"].as_str().unwrap().contains("invalid CIDR"), "{bad}");
        assert_eq!(
            state.projects.get(&project_id).unwrap().scope.unwrap().domains,
            vec!["only.example.org"]
        );
        let (st, bad_create) = send(
            &app,
            post_json("/api/projects", json!({"name": "BadScope", "scope": {"cidrs": ["nope"]}})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_create}");

        // Clearing with an empty policy object and with null.
        let (st, cleared) = send(
            &app,
            patch_json(
                &format!("/api/projects/{project_id}"),
                json!({"scope": {"domains": [], "cidrs": []}}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cleared}");
        assert!(cleared["project"]["scope"].is_null(), "{cleared}");
        assert_eq!(state.projects.get(&project_id).unwrap().scope, None);

        let (st, _) = send(
            &app,
            patch_json(&format!("/api/projects/{project_id}"), json!({"scope": scope_json})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, cleared_null) = send(
            &app,
            patch_json(&format!("/api/projects/{project_id}"), json!({"scope": null})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cleared_null}");
        assert!(cleared_null["project"]["scope"].is_null(), "{cleared_null}");
        assert_eq!(state.projects.get(&project_id).unwrap().scope, None);

        // Wrong JSON type → 400.
        let (st, bad_type) = send(
            &app,
            patch_json(&format!("/api/projects/{project_id}"), json!({"scope": "example.com"})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_type}");
    }

    #[tokio::test]
    async fn sessions_list_unassigned_filter_takes_precedence_and_validates() {
        let dir = TempDir::new("sessions-unassigned");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));

        let project_a = create_project(&app, "A", None).await;
        let project_a_id = project_a["id"].as_str().unwrap().to_string();
        let created = create_project_session(&app, &project_a_id).await;
        let a1 = created["id"].as_str().unwrap().to_string();

        let save_meta = |id: &str, project_id: Option<&str>| {
            let mut meta = session_meta::SessionMeta::fresh(id, id, dir.path().to_string_lossy());
            meta.project_id = project_id.map(str::to_string);
            session_meta::save(&state.session_dir, &meta).unwrap();
        };
        // Dangling project id -> effective project_id is null (unassigned).
        save_meta("sess-dangling", Some("gone-project"));
        // Legacy session without a project id -> default project (assigned).
        save_meta("sess-legacy", None);
        assert!(state.projects.default_project_id().is_some());

        let ids_for = |body: &Value| -> Vec<String> {
            body["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["id"].as_str().unwrap().to_string())
                .collect()
        };

        // unassigned=true returns only sessions whose effective project_id is null.
        for query in ["unassigned=true", "unassigned=1"] {
            let (st, body) = send(&app, get(&format!("/api/sessions?{query}"))).await;
            assert_eq!(st, StatusCode::OK, "{query}: {body}");
            assert_eq!(ids_for(&body), vec!["sess-dangling".to_string()], "{query}: {body}");
            assert!(body["sessions"][0]["project_id"].is_null(), "{body}");
        }

        // unassigned=true takes precedence over project_id.
        let (st, body) = send(
            &app,
            get(&format!("/api/sessions?unassigned=true&project_id={project_a_id}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(ids_for(&body), vec!["sess-dangling".to_string()], "{body}");

        // unassigned=false keeps the normal project_id filter (and the full list without it).
        let (st, body) = send(
            &app,
            get(&format!("/api/sessions?unassigned=false&project_id={project_a_id}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(ids_for(&body), vec![a1.clone()], "{body}");
        let (st, body) = send(&app, get("/api/sessions?unassigned=false")).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let all = ids_for(&body);
        assert_eq!(all.len(), 3, "{body}");
        assert!(all.contains(&a1) && all.contains(&"sess-dangling".to_string()) && all.contains(&"sess-legacy".to_string()));

        // Invalid unassigned values are rejected with 400.
        let (st, body) = send(&app, get("/api/sessions?unassigned=maybe")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().is_some_and(|err| err.contains("unassigned")), "{body}");
    }

    #[tokio::test]
    async fn project_scope_single_ips_are_saved_and_synced_to_assets() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("project-scope-ips").await;
        let dir = TempDir::new("project-api-scope-ips");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])), ToolRegistry::new());
        let app = crate::web::router(Arc::clone(&state));
        let scope_json = json!({
            "domains": ["dev-shop.example.com"],
            "ips": ["10.0.0.8"],
            "cidrs": ["192.168.10.0/24"]
        });
        let (st, created) = send(
            &app,
            post_json("/api/projects", json!({"name": "Single IP Scope", "scope": scope_json})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{created}");
        let project_id = created["project"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["project"]["scope"]["ips"], json!(["10.0.0.8"]));
        assert_eq!(
            state.projects.get(&project_id).unwrap().scope.unwrap().ips,
            vec!["10.0.0.8".to_string()]
        );
        // Invalid single IP is rejected while CIDR entries stay in cidrs.
        let (st, bad) = send(
            &app,
            post_json(
                "/api/projects",
                json!({"name": "BadIP", "scope": {"ips": ["not-an-ip"]}}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
        assert!(bad["error"].as_str().unwrap_or("").contains("ips"), "{bad}");

        // Scope entries were written into the project's asset list with source project_scope.
        let store = state.browser_pool.assets_store();
        let (nodes, total) = store.list(&crate::assets::AssetFilter {
            project_id: Some(project_id.clone()),
            limit: 100,
            ..Default::default()
        });
        assert_eq!(total, 3, "{nodes:?}");
        for node in &nodes {
            assert!(node.sources.iter().any(|s| s.source == crate::assets::AssetSource::ProjectScope));
            assert_eq!(node.attributes.get("out_of_scope").and_then(|v| v.as_bool()), Some(false));
        }
        assert!(nodes.iter().any(|n| n.value == "dev-shop.example.com"
            && n.kind == crate::assets::AssetKind::Domain));
        assert!(nodes.iter().any(|n| n.value == "10.0.0.8"
            && n.kind == crate::assets::AssetKind::Ip));
        assert!(nodes.iter().any(|n| n.value == "192.168.10.0/24"));

        // Remove single IP and domain via PATCH: assets remain but are marked out_of_scope.
        let (st, patched) = send(
            &app,
            patch_json(
                &format!("/api/projects/{project_id}"),
                json!({"scope": {"domains": [], "ips": [], "cidrs": ["192.168.10.0/24"]}}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{patched}");
        let (nodes, total) = store.list(&crate::assets::AssetFilter {
            project_id: Some(project_id.clone()),
            limit: 100,
            ..Default::default()
        });
        assert_eq!(total, 3);
        let ip_node = nodes.iter().find(|n| n.value == "10.0.0.8").unwrap();
        assert_eq!(ip_node.attributes.get("out_of_scope").and_then(|v| v.as_bool()), Some(true));
        let cidr_node = nodes.iter().find(|n| n.value == "192.168.10.0/24").unwrap();
        assert_eq!(cidr_node.attributes.get("out_of_scope").and_then(|v| v.as_bool()), Some(false));
    }

    #[tokio::test]
    async fn project_env_api_validates_ownership_and_create_flag() {
        let dir = TempDir::new("project-api-env");
        let mut cfg = test_config(&dir);
        cfg.project_env_enabled = true;
        cfg.project_env_image = "oxsy-test-missing-image-for-api".into();
        let manager = Arc::new(crate::project_env::ProjectEnvManager::new(
            crate::project_env::ProjectEnvConfig {
                enabled: true,
                image: cfg.project_env_image.clone(),
                idle_minutes: 30,
                state_path: dir.path().join("project_env.json"),
                container_prefix: crate::project_env::DEFAULT_CONTAINER_PREFIX.to_string(),
                docker_program: "docker".to_string(),
                docker_config_dir: Some(dir.path().join("docker-config")),
                iptables_program: "iptables".to_string(),
                dockerfile_path: dir.path().join("Dockerfile"),
                build_context_dir: dir.path().to_path_buf(),
                platform_ports: Vec::new(),
                exec_shell: vec!["sh".to_string(), "-c".to_string()],
                exec_ready_timeout: Duration::from_secs(5),
            },
        ));
        let state = Arc::new(
            WebState::new(
                cfg,
                Arc::new(ScriptedProvider::new(vec![])),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_project_env_manager(manager),
        );
        let app = crate::web::router(Arc::clone(&state));

        // Explicit env_enabled=false -> not_enabled.
        let (st, a) = send(
            &app,
            post_json(
                "/api/projects",
                json!({"name": "EnvOff", "cwd": dir.path().to_string_lossy(), "env_enabled": false}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{a}");
        let a_id = a["project"]["id"].as_str().unwrap().to_string();
        assert_eq!(a["project"]["env"]["project_id"], a_id);
        assert_eq!(a["project"]["env"]["enabled"], false);
        assert_eq!(a["project"]["env"]["status"], "not_enabled");

        // Omitted env_enabled with a missing base image -> unavailable with reason.
        let (st, b) = send(
            &app,
            post_json(
                "/api/projects",
                json!({"name": "EnvAuto", "cwd": dir.path().to_string_lossy()}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
        let b_id = b["project"]["id"].as_str().unwrap().to_string();
        assert_eq!(b["project"]["env"]["enabled"], false);
        assert_eq!(b["project"]["env"]["status"], "unavailable");
        assert!(
            b["project"]["env"]["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("oxsy-test-missing-image-for-api")),
            "{b}"
        );

        // GET env returns the project-scoped status object (ownership by project id).
        let (st, env_a) = send(&app, get(&format!("/api/projects/{a_id}/env"))).await;
        assert_eq!(st, StatusCode::OK, "{env_a}");
        assert_eq!(env_a["project_id"], a_id);
        assert_eq!(env_a["status"], "not_enabled");
        assert_eq!(env_a["container_name"], format!("oxsy-project-{a_id}"));
        assert!(env_a.get("last_executed_at_ms").is_some());
        let (st, env_b) = send(&app, get(&format!("/api/projects/{b_id}/env"))).await;
        assert_eq!(st, StatusCode::OK, "{env_b}");
        assert_eq!(env_b["project_id"], b_id);
        assert_eq!(env_b["status"], "unavailable");

        // Unknown project -> 404, invalid id -> 400.
        let (st, _) = send(&app, get("/api/projects/no-such-project/env")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _) = send(&app, get("/api/projects/bad%20id/env")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Mutating endpoints require an enabled environment.
        for route in ["start", "stop", "restart"] {
            let (st, body) = send(
                &app,
                post_empty(&format!("/api/projects/{a_id}/env/{route}")),
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "{route}: {body}");
            assert!(body["error"].is_string());
        }
        let (st, _) = send(&app, get(&format!("/api/projects/{a_id}/env/logs"))).await;
        assert_eq!(st, StatusCode::CONFLICT);

        let (st, global) = send(&app, get("/api/project-env/status")).await;
        assert_eq!(st, StatusCode::OK, "{global}");
        assert!(global["docker_available"].is_boolean());
        assert_eq!(global["image"], "oxsy-test-missing-image-for-api");
        assert_eq!(global["image_built"], false);
        assert!(global["enabled_projects"].is_u64());
        assert!(global.get("reason").is_some());

        let (st, _) = send(&app, get("/api/project-env/build/build-missing")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Deleting the project clears its environment record.
        let (st, body) = send(&app, delete(&format!("/api/projects/{a_id}"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let (st, _) = send(&app, get(&format!("/api/projects/{a_id}/env"))).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

}
