//! Aggregated background task HTTP API across all session slots (design doc §14.2):
//!
//! * `GET /api/tasks` — merges every [`crate::web::SessionSlot`]'s in-memory
//!   [`crate::tasks::TaskRegistry`] with persisted Bash manifests (`<tasks_dir>/*.json`),
//!   sorted by `started_at` descending, with optional `kind` / `status` / `session_id` filters.
//! * `GET /api/tasks/{task_id}/output?offset=<u64>` — incremental log read for Bash tasks,
//!   `{result, next_offset, eof, status}` view for Agent tasks. Alias:
//!   `GET /api/sessions/{id}/tasks/{task_id}/output`.
//! * `POST /api/tasks/{task_id}/stop` — stops a task across all slots (process-group kill for
//!   Bash tasks, cooperative cancel + `TaskRegistry::kill` for Agent tasks).

use super::{SessionSlot, WebState};
use crate::tasks::{TaskKind, TaskRegistry, TaskState, TaskStatus, now_ms};
use crate::tools::task_output::{
    DEFAULT_BASH_LIMIT_BYTES, read_bash_log, read_bash_log_once,
};
use crate::tools::task_stop::stop_bash_task_process;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Build the router for the cross-session task endpoints (mounted under `/api`).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/tasks", get(list_tasks))
        .route("/api/tasks/{task_id}/output", get(get_task_output))
        .route("/api/sessions/{id}/tasks/{task_id}/output", get(get_session_task_output))
        .route("/api/tasks/{task_id}/stop", post(stop_task))
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

/// Non-empty, <= 128 chars, only `[A-Za-z0-9_-]` (rejects `/`, `.`, spaces, traversal, etc.).
fn is_valid_task_id(task_id: &str) -> bool {
    !task_id.is_empty()
        && task_id.len() <= 128
        && task_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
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

fn snapshot_slots(state: &WebState) -> Vec<(String, Arc<SessionSlot>)> {
    let sessions = state.sessions.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    sessions.iter().map(|(key, slot)| (key.clone(), Arc::clone(slot))).collect()
}

/// Serialize one task for `GET /api/tasks`. Every key is always present in the object.
fn task_row_json(task: &TaskState, session_id: Option<String>, project_id: Option<String>) -> Value {
    let is_agent = task.kind == TaskKind::Agent;
    let duration_ms = if task.status.is_terminal() {
        if task.duration_ms > 0 { task.duration_ms } else { task.elapsed_ms() }
    } else {
        now_ms().saturating_sub(task.start_time)
    };
    json!({
        "id": task.id,
        "kind": task.kind.as_str(),
        "session_id": session_id,
        "project_id": project_id,
        "status": task.status.as_str(),
        "description": task.description,
        "agent_type": task.agent_type,
        "model": task.model,
        "command": task.command,
        "cwd": task.cwd.as_ref().map(|p| p.display().to_string()),
        "started_at": task.start_time,
        "ended_at": task.end_time,
        "duration_ms": duration_ms,
        "elapsed_ms": task.elapsed_ms(),
        "turns": if is_agent { Some(task.turns) } else { None },
        "input_tokens": if is_agent { Some(task.input_tokens) } else { None },
        "output_tokens": if is_agent { Some(task.output_tokens) } else { None },
        "pid": task.pid,
        "error": task.error,
    })
}

/// Resolve a task's owning project id with the same attribution semantics as
/// `GET /api/sessions`: an explicit task project wins only when that project still exists;
/// otherwise derive it from the task's session metadata via [`WebState::session_project_id`]
/// (legacy sessions without a project id fall back to the default project, while a dangling
/// explicit project id yields `None` = unattributed). `None` when the task has no session and
/// no explicit project.
fn task_project_id(state: &WebState, task: &TaskState, session_id: Option<&str>) -> Option<String> {
    if let Some(project_id) = task
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|project_id| !project_id.is_empty())
    {
        return state.projects.get(project_id).map(|project| project.id);
    }
    let session_id = session_id?.trim();
    if session_id.is_empty() {
        return None;
    }
    let meta = crate::session_meta::load(&state.session_dir, session_id);
    state.session_project_id(meta.as_ref())
}

async fn list_tasks(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let unassigned = match parse_query_bool(&query, "unassigned") {
        Ok(value) => value,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    let slots = snapshot_slots(&state);
    let mut in_memory_ids: HashSet<String> = HashSet::new();
    // (started_at, id, row) for deterministic descending sort.
    let mut rows: Vec<(u64, String, Value)> = Vec::new();

    for (session_key, slot) in &slots {
        if slot.is_deleted() {
            continue;
        }
        let session_id = if session_key.is_empty() {
            None
        } else {
            Some(session_key.clone())
        };
        for task in slot.tasks.list() {
            in_memory_ids.insert(task.id.clone());
            let task_session = task.session_id.clone().or_else(|| session_id.clone());
            let project_id = task_project_id(&state, &task, task_session.as_deref());
            rows.push((
                task.start_time,
                task.id.clone(),
                task_row_json(&task, task_session, project_id),
            ));
        }
    }

    // Merge persisted shell manifests (in-memory record wins for the same id).
    rows.extend(merge_manifest_rows(
        crate::tasks::load_bash_manifests(),
        &in_memory_ids,
        &state,
    ));

    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let kind_filter = query.get("kind").map(|s| s.trim()).filter(|s| !s.is_empty());
    let status_filter = query.get("status").map(|s| s.trim()).filter(|s| !s.is_empty());
    let raw_session_filter = query
        .get("session_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let raw_project_filter = query
        .get("project_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // Unknown project / malformed session -> 400; a session that does not belong to the named
    // project -> 403 (instead of silently returning an empty list).
    let (project_filter, session_filter) = match super::api::validate_scope_filter(
        &state,
        raw_project_filter.as_deref(),
        raw_session_filter.as_deref(),
    ) {
        Ok((project, session)) => (project, session),
        Err(response) => return response,
    };
    let session_filter = session_filter.as_deref();
    let project_filter = project_filter.as_deref();

    let tasks: Vec<Value> = rows
        .into_iter()
        .map(|(_, _, row)| row)
        .filter(|row| kind_filter.map_or(true, |k| row["kind"].as_str() == Some(k)))
        .filter(|row| status_filter.map_or(true, |s| row["status"].as_str() == Some(s)))
        .filter(|row| session_filter.map_or(true, |s| row["session_id"].as_str() == Some(s)))
        .filter(|row| {
            if unassigned {
                // `unassigned=true` selects only tasks with no project and takes precedence
                // over `project_id` (matching the usage / vulns / traffic APIs).
                row["project_id"].is_null()
            } else {
                project_filter.map_or(true, |p| row["project_id"].as_str() == Some(p))
            }
        })
        .collect();

    Json(json!({ "tasks": tasks })).into_response()
}

/// Convert on-disk manifests into task rows, skipping ids already present in memory.
/// Manifests left in a non-terminal status without an in-memory monitor are marked `failed`
/// with `"interrupted by server restart"`.
fn merge_manifest_rows(
    manifests: Vec<crate::tasks::InnerManifest>,
    in_memory_ids: &HashSet<String>,
    state: &WebState,
) -> Vec<(u64, String, Value)> {
    manifests
        .into_iter()
        .filter(|m| !in_memory_ids.contains(&m.id))
        .map(|manifest| {
            let interrupted = matches!(manifest.status.as_str(), "pending" | "running");
            let session_id = manifest.session_id.clone();
            let task = manifest.to_task_state(interrupted);
            let project_id = task_project_id(state, &task, session_id.as_deref());
            (
                task.start_time,
                task.id.clone(),
                task_row_json(&task, session_id, project_id),
            )
        })
        .collect()
}

struct FoundTask {
    registry: Arc<TaskRegistry>,
    task: TaskState,
}

fn find_task_in_slots(state: &WebState, task_id: &str) -> Option<FoundTask> {
    for (_key, slot) in snapshot_slots(state) {
        if slot.is_deleted() {
            continue;
        }
        if let Some(task) = slot.tasks.get(task_id) {
            return Some(FoundTask { registry: Arc::clone(&slot.tasks), task });
        }
    }
    None
}

/// Look up a historical (not in any live slot) task from its persisted Bash manifest
/// (`<tasks_dir>/<task_id>.json`) or, when the manifest is missing, from its log file
/// (`<tasks_dir>/<task_id>.log`). Returns `None` when neither exists.
pub(crate) fn find_historical_task(task_id: &str) -> Option<TaskState> {
    let dir = crate::tasks::bash_tasks_dir();
    let manifest_path = dir.join(format!("{task_id}.json"));
    if let Ok(bytes) = std::fs::read(&manifest_path)
        && let Ok(mut manifest) =
            serde_json::from_slice::<crate::tasks::InnerManifest>(&bytes)
    {
        if manifest.id.is_empty() {
            manifest.id = task_id.to_string();
        }
        if manifest.id == task_id {
            let interrupted = matches!(manifest.status.as_str(), "pending" | "running");
            return Some(manifest.to_task_state(interrupted));
        }
    }
    let log_path = dir.join(format!("{task_id}.log"));
    if log_path.is_file() {
        let mut task = TaskState::new_bash(task_id, "", dir, "", log_path);
        // No manifest: treat the retained log as a finished historical task.
        task.status = TaskStatus::Completed;
        task.notified = true;
        task.end_time = Some(now_ms());
        return Some(task);
    }
    None
}

/// Session-scoped task routes require the task to belong to that session explicitly; tasks
/// without a `session_id` are only readable through the global `/api/tasks/{id}/output` route.
pub(crate) fn session_owner_matches(task: &TaskState, requested_session: Option<&str>) -> bool {
    match requested_session {
        None => true,
        Some(session_id) => task.session_id.as_deref() == Some(session_id),
    }
}

/// Optional ownership scope for the global task routes (`?project_id=` / `?session_id=`).
/// Both filters are optional; when given the task must belong to that session / effective
/// project (the same attribution shown by `GET /api/tasks`), otherwise the route answers
/// `404 task not found` just like the session-scoped routes.
#[derive(Debug, Default)]
struct TaskOwnerScope {
    session_id: Option<String>,
    project_id: Option<String>,
    unassigned: bool,
}

fn parse_task_owner_scope(
    state: &WebState,
    query: &HashMap<String, String>,
    path_session: Option<&str>,
) -> Result<TaskOwnerScope, Response> {
    let raw_session = query
        .get("session_id")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let raw_project = query
        .get("project_id")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let (project_id, session_id) = super::api::validate_scope_filter(
        state,
        raw_project.as_deref(),
        raw_session.as_deref(),
    )?;
    let unassigned = match parse_query_bool(query, "unassigned") {
        Ok(value) => value,
        Err(message) => return Err(json_error(StatusCode::BAD_REQUEST, message)),
    };
    if let (Some(sid), Some(pid)) = (path_session, project_id.as_deref())
        && let Err(response) = super::api::validate_session_project_scope(state, sid, Some(pid))
    {
        return Err(response);
    }
    if project_id.is_none() && session_id.is_none() && path_session.is_none() && !unassigned {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "project_id or session_id is required",
        ));
    }
    Ok(TaskOwnerScope {
        session_id,
        project_id,
        unassigned,
    })
}

fn task_owner_matches(state: &WebState, task: &TaskState, scope: &TaskOwnerScope) -> bool {
    if let Some(session_id) = scope.session_id.as_deref()
        && !session_owner_matches(task, Some(session_id))
    {
        return false;
    }
    let effective = task_project_id(state, task, task.session_id.as_deref());
    if scope.unassigned {
        if effective.is_some() {
            return false;
        }
    } else if let Some(project_id) = scope.project_id.as_deref()
        && effective.as_deref() != Some(project_id)
    {
        return false;
    }
    true
}

fn parse_offset(query: &HashMap<String, String>) -> Result<u64, String> {
    match query.get("offset").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(0),
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| format!("invalid `offset` `{raw}` (expected a non-negative integer)")),
    }
}

async fn get_task_output(
    State(state): State<Arc<WebState>>,
    Path(task_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    task_output_response(&state, &task_id, &query, None).await
}

async fn get_session_task_output(
    State(state): State<Arc<WebState>>,
    Path((session_id, task_id)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(err) = crate::session::validate_session_id(&session_id) {
        return json_error(StatusCode::BAD_REQUEST, err.to_string());
    }
    task_output_response(&state, &task_id, &query, Some(&session_id)).await
}

async fn task_output_response(
    state: &WebState,
    task_id: &str,
    query: &HashMap<String, String>,
    requested_session: Option<&str>,
) -> Response {
    if !is_valid_task_id(task_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid task id");
    }
    let offset = match parse_offset(query) {
        Ok(offset) => offset,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    let scope = match parse_task_owner_scope(state, query, requested_session) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let owned = |task: &TaskState| {
        session_owner_matches(task, requested_session) && task_owner_matches(state, task, &scope)
    };
    if let Some(found) = find_task_in_slots(state, task_id) {
        if !owned(&found.task) {
            return json_error(StatusCode::NOT_FOUND, "task not found");
        }
        if found.task.kind == TaskKind::Bash {
            let slice = read_bash_log(
                &found.registry,
                &found.task,
                offset,
                DEFAULT_BASH_LIMIT_BYTES,
                false,
                0,
                None,
            )
            .await;
            return Json(json!({
                "text": slice.text,
                "next_offset": slice.next_offset,
                "eof": slice.is_eof(),
                "status": slice.status.as_str(),
            }))
            .into_response();
        }
        return Json(json!({
            "text": found.task.result.clone().unwrap_or_default(),
            "next_offset": 0,
            "eof": found.task.status.is_terminal(),
            "status": found.task.status.as_str(),
        }))
        .into_response();
    }
    // Historical tasks (e.g. after a server restart) are served from their persisted
    // manifest / log file instead of 404.
    let Some(task) = find_historical_task(task_id) else {
        return json_error(StatusCode::NOT_FOUND, "task not found");
    };
    if !owned(&task) {
        return json_error(StatusCode::NOT_FOUND, "task not found");
    }
    let slice = read_bash_log_once(&task, offset, DEFAULT_BASH_LIMIT_BYTES);
    Json(json!({
        "text": slice.text,
        "next_offset": slice.next_offset,
        "eof": slice.is_eof(),
        "status": slice.status.as_str(),
    }))
    .into_response()
}

async fn stop_task(
    State(state): State<Arc<WebState>>,
    Path(task_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !is_valid_task_id(&task_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid task id");
    }
    let scope = match parse_task_owner_scope(&state, &query, None) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let Some(found) = find_task_in_slots(&state, &task_id) else {
        if let Some(task) = find_historical_task(&task_id) {
            if !task_owner_matches(&state, &task, &scope) {
                return json_error(StatusCode::NOT_FOUND, "task not found");
            }
            // Persisted-only tasks have no live monitor/process in this server process.
            return json_error(StatusCode::CONFLICT, "task is not running");
        }
        return json_error(StatusCode::NOT_FOUND, "task not found");
    };
    if !task_owner_matches(&state, &found.task, &scope) {
        return json_error(StatusCode::NOT_FOUND, "task not found");
    }
    let was_running = !found.task.status.is_terminal();
    if let Some(flag) = &found.task.cancel_flag {
        flag.store(true, Ordering::SeqCst);
    }
    if found.task.kind == TaskKind::Bash {
        // Only signal the process group while the task is still non-terminal (avoid PID reuse).
        if was_running {
            stop_bash_task_process(&found.task).await;
        }
    }
    let _ = found.registry.kill(&task_id);
    Json(json!({ "ok": true, "was_running": was_running })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tasks::TaskStatus;
    use crate::tools::{BashTool, Tool, ToolRegistry};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;
    use tower::ServiceExt;

    struct TestEnv {
        dir: TempDir,
        state: Arc<WebState>,
        app: Router,
        bash_ids: Vec<String>,
        /// Isolates `$OXSY_HOME` (`bash_tasks_dir()`) per test. Declared last so `Drop`
        /// (which reads `bash_tasks_dir()`) runs while the isolated home is still active.
        _home: crate::config::test_support::IsolatedOxsyHome,
    }

    impl TestEnv {
        async fn new() -> Self {
            let home = crate::config::test_support::IsolatedOxsyHome::new("tasks-api").await;
            let dir = TempDir::new("tasks-api");
            let cfg = Config {
                model: "test-model".into(),
                cwd: dir.path().to_path_buf(),
                session_dir: Some(dir.path().join("sessions")),
                traffic_persist: false,
                sitemap_persist: false,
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
            let app = crate::web::router(Arc::clone(&state));
            Self { dir, state, app, bash_ids: Vec::new(), _home: home }
        }

        fn track_bash(&mut self, id: &str) {
            self.bash_ids.push(id.to_string());
        }

        async fn send(&self, method: &str, uri: &str) -> (StatusCode, Value) {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let res = self.app.clone().oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            let value: Value = serde_json::from_slice(&bytes)
                .unwrap_or_else(|e| panic!("expected JSON from {method} {uri}, got error {e}: {}", String::from_utf8_lossy(&bytes)));
            (status, value)
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let tasks_dir = crate::tasks::bash_tasks_dir();
            for id in &self.bash_ids {
                let _ = std::fs::remove_file(tasks_dir.join(format!("{id}.json")));
                let _ = std::fs::remove_file(tasks_dir.join(format!("{id}.log")));
            }
        }
    }

    const REQUIRED_KEYS: [&str; 19] = [
        "id",
        "kind",
        "session_id",
        "project_id",
        "status",
        "description",
        "agent_type",
        "model",
        "command",
        "cwd",
        "started_at",
        "ended_at",
        "duration_ms",
        "elapsed_ms",
        "turns",
        "input_tokens",
        "output_tokens",
        "pid",
        "error",
    ];

    fn assert_has_all_keys(row: &Value) {
        let obj = row.as_object().expect("task row is object");
        for key in REQUIRED_KEYS {
            assert!(obj.contains_key(key), "missing key `{key}` in {row}");
        }
        assert!(obj.len() >= REQUIRED_KEYS.len());
        assert!(row["status"].is_string());
        assert!(row["kind"] == "agent" || row["kind"] == "bash");
        assert!(row["duration_ms"].is_number());
        assert!(row["started_at"].is_number());
    }

    fn insert_slot(state: &WebState, session_id: &str) -> Arc<SessionSlot> {
        let slot = Arc::new(SessionSlot::new());
        state
            .sessions
            .lock()
            .unwrap()
            .insert(session_id.to_string(), Arc::clone(&slot));
        slot
    }

    fn make_bash_task(id: &str, desc: &str, log: &std::path::Path, status: TaskStatus) -> TaskState {
        let mut t = TaskState::new_bash(id, format!("echo {id}"), std::env::temp_dir(), desc, log);
        t.status = status;
        if status.is_terminal() {
            t.end_time = Some(now_ms());
            t.duration_ms = 120;
        }
        t
    }

    #[tokio::test]
    async fn get_tasks_aggregates_slots_and_filters_kind_status_session() {
        let mut env = TestEnv::new().await;
        let slot_a = insert_slot(&env.state, "sess-alpha");
        let slot_b = insert_slot(&env.state, "sess-beta");

        let log_a = env.dir.path().join("a.log");
        let log_b = env.dir.path().join("b.log");
        std::fs::write(&log_a, b"hello A\n").unwrap();
        std::fs::write(&log_b, b"hello B\n").unwrap();

        // Slot A: one running agent (started 500ms ago) + one running bash.
        let mut agent1 = TaskState::new_agent("ag-alpha-1", "alpha agent", "explore", "m", env.dir.path().join("ag1.jsonl"));
        agent1.status = TaskStatus::Running;
        agent1.start_time = now_ms() - 500;
        agent1.turns = 2;
        agent1.input_tokens = 40;
        agent1.output_tokens = 20;
        slot_a.tasks.register(agent1);

        let mut bash1 = make_bash_task("b-alpha1", "alpha cmd", &log_a, TaskStatus::Running);
        bash1.pid = Some(4242);
        env.track_bash("b-alpha1");
        slot_a.tasks.register(bash1);

        // Slot B: one completed agent + one completed bash.
        let mut agent2 = TaskState::new_agent("ag-beta-1", "beta agent", "general-purpose", "m", env.dir.path().join("ag2.jsonl"));
        agent2.status = TaskStatus::Completed;
        agent2.result = Some("agent beta result".to_string());
        agent2.turns = 5;
        agent2.input_tokens = 300;
        agent2.output_tokens = 100;
        agent2.start_time = now_ms() - 10_000;
        agent2.end_time = Some(now_ms() - 9_000);
        agent2.duration_ms = 1_000;
        slot_b.tasks.register(agent2);

        let mut bash2 = make_bash_task("b-beta1", "beta cmd", &log_b, TaskStatus::Completed);
        bash2.start_time = now_ms() - 8_000;
        bash2.end_time = Some(now_ms() - 7_900);
        slot_b.tasks.register(bash2);
        env.track_bash("b-beta1");

        let (status, body) = env.send("GET", "/api/tasks").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tasks = body["tasks"].as_array().expect("tasks array");
        let ours: Vec<&Value> = tasks
            .iter()
            .filter(|r| {
                matches!(
                    r["id"].as_str().unwrap_or(""),
                    "ag-alpha-1" | "b-alpha1" | "ag-beta-1" | "b-beta1"
                )
            })
            .collect();
        assert_eq!(ours.len(), 4, "four in-memory tasks aggregated (dedup vs manifests), got {ours:?}");
        for row in &ours {
            assert_has_all_keys(row);
        }

        // Sorted by started_at descending across all returned rows.
        let starts: Vec<u64> = tasks.iter().map(|r| r["started_at"].as_u64().unwrap()).collect();
        for w in starts.windows(2) {
            assert!(w[0] >= w[1], "started_at sorted descending: {starts:?}");
        }

        // Running agent has live duration_ms, session_id from slot, numeric tokens/turns.
        let row_a1 = ours.iter().find(|r| r["id"] == "ag-alpha-1").unwrap();
        assert_eq!(row_a1["kind"], "agent");
        assert_eq!(row_a1["session_id"], "sess-alpha");
        assert_eq!(row_a1["status"], "running");
        assert_eq!(row_a1["turns"], 2);
        assert_eq!(row_a1["input_tokens"], 40);
        assert_eq!(row_a1["output_tokens"], 20);
        assert_eq!(row_a1["agent_type"], "explore");
        assert_eq!(row_a1["model"], "m");
        assert!(row_a1["pid"].is_null());
        assert!(row_a1["elapsed_ms"].as_u64().is_some_and(|ms| ms >= 400), "{row_a1}");
        assert!(row_a1["command"].is_null() && row_a1["ended_at"].is_null());
        assert!(row_a1["duration_ms"].as_u64().unwrap() >= 400, "live duration_ms: {row_a1}");

        // Bash row has null turns/tokens, command and cwd strings, and carries its pid.
        let row_b1 = ours.iter().find(|r| r["id"] == "b-alpha1").unwrap();
        assert_eq!(row_b1["kind"], "bash");
        assert_eq!(row_b1["session_id"], "sess-alpha");
        assert_eq!(row_b1["agent_type"], "bash");
        assert_eq!(row_b1["model"], "");
        assert_eq!(row_b1["pid"], 4242);
        assert!(row_b1["elapsed_ms"].as_u64().is_some(), "{row_b1}");
        assert_eq!(row_b1["command"], "echo b-alpha1");
        assert!(row_b1["cwd"].is_string());
        assert!(row_b1["turns"].is_null() && row_b1["input_tokens"].is_null() && row_b1["output_tokens"].is_null());

        // Filters.
        let (_, filtered) = env.send("GET", "/api/tasks?kind=bash").await;
        assert!(filtered["tasks"].as_array().unwrap().iter().all(|r| r["kind"] == "bash"));
        assert!(filtered["tasks"].as_array().unwrap().iter().any(|r| r["id"] == "b-alpha1"));

        let (_, filtered) = env.send("GET", "/api/tasks?status=completed&kind=bash").await;
        let arr = filtered["tasks"].as_array().unwrap();
        assert!(arr.iter().all(|r| r["status"] == "completed" && r["kind"] == "bash"));
        assert!(arr.iter().any(|r| r["id"] == "b-beta1"));
        assert!(!arr.iter().any(|r| r["id"] == "b-alpha1"));

        let (_, filtered) = env.send("GET", "/api/tasks?session_id=sess-beta").await;
        let arr = filtered["tasks"].as_array().unwrap();
        assert!(arr.iter().all(|r| r["session_id"] == "sess-beta"));
        let ids: Vec<&str> = arr.iter().filter_map(|r| r["id"].as_str()).collect();
        assert!(ids.contains(&"ag-beta-1") && ids.contains(&"b-beta1"));
        assert!(!ids.contains(&"ag-alpha-1"));
    }

    #[tokio::test]
    async fn output_and_stop_endpoints_behave_across_slots() {
        let mut env = TestEnv::new().await;
        let slot_a = insert_slot(&env.state, "sess-out-a");
        let slot_b = insert_slot(&env.state, "sess-out-b");

        // Agent task living in slot B.
        let mut agent = TaskState::new_agent("ag-out-agent", "agent out", "explore", "m", env.dir.path().join("ag.jsonl"));
        agent.status = TaskStatus::Completed;
        agent.result = Some("final report text".to_string());
        agent.session_id = Some("sess-out-b".to_string());
        let flag = Arc::new(AtomicBool::new(false));
        slot_b.tasks.register(agent);

        let mut running_agent = TaskState::new_agent("ag-out-live", "agent live", "explore", "m", env.dir.path().join("ag2.jsonl"));
        running_agent.status = TaskStatus::Running;
        running_agent.cancel_flag = Some(Arc::clone(&flag));
        running_agent.session_id = Some("sess-out-b".to_string());
        slot_b.tasks.register(running_agent);

        // Bash task in slot A with a real UTF-8 log file.
        let log_path = env.dir.path().join("b-out.log");
        let content = "first line\n中文第二行\n";
        std::fs::write(&log_path, content.as_bytes()).unwrap();
        let mut bt = make_bash_task("b-out-bash", "read me", &log_path, TaskStatus::Completed);
        bt.result = Some("summary".to_string());
        bt.session_id = Some("sess-out-a".to_string());
        slot_a.tasks.register(bt);
        env.track_bash("b-out-bash");

        // Agent output (global route requires an ownership scope).
        let (status, body) = env
            .send("GET", "/api/tasks/ag-out-agent/output?offset=0&session_id=sess-out-b")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["text"], "final report text");
        assert_eq!(body["next_offset"], 0);
        assert_eq!(body["eof"], true);
        assert_eq!(body["status"], "completed");

        // Bash output full then incremental from offset (alias route too).
        let first_line_len = "first line\n".len() as u64;
        let total_len = content.len() as u64;
        let (status, full) = env
            .send("GET", "/api/tasks/b-out-bash/output?offset=0&session_id=sess-out-a")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(full["text"], content);
        assert_eq!(full["next_offset"].as_u64().unwrap(), total_len);
        assert_eq!(full["eof"], true);
        assert_eq!(full["status"], "completed");

        let (status, inc) = env.send(
            "GET",
            &format!("/api/sessions/sess-out-a/tasks/b-out-bash/output?offset={first_line_len}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(inc["text"], "中文第二行\n");
        assert_eq!(inc["next_offset"].as_u64().unwrap(), total_len);
        assert_eq!(inc["eof"], true);

        // Errors: missing scope 400, 404, invalid offset 400, invalid task_id 400, invalid session_id 400.
        let (status, body) = env.send("GET", "/api/tasks/b-missing99/output").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = env
            .send("GET", "/api/tasks/b-missing99/output?session_id=sess-out-a")
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, json!({"error": "task not found"}));

        let (status, body) = env
            .send(
                "GET",
                "/api/tasks/b-out-bash/output?offset=notanumber&session_id=sess-out-a",
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].is_string());

        let (status, _) = env
            .send("GET", "/api/tasks/bad!id/output?session_id=sess-out-a")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = env
            .send("GET", "/api/sessions/bad%24id/tasks/b-out-bash/output")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Agent stop via global endpoint.
        let (status, body) = env
            .send("POST", "/api/tasks/ag-out-live/stop?session_id=sess-out-b")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"ok": true, "was_running": true}));
        assert!(flag.load(Ordering::SeqCst));
        assert_eq!(slot_b.tasks.get("ag-out-live").unwrap().status, TaskStatus::Killed);

        // Second stop -> was_running false, still 200.
        let (status, body) = env
            .send("POST", "/api/tasks/ag-out-live/stop?session_id=sess-out-b")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"ok": true, "was_running": false}));

        // Stop errors: unknown -> 404 (with scope); missing scope / bad task_id -> 400.
        let (status, body) = env
            .send("POST", "/api/tasks/b-unknown-404/stop?session_id=sess-out-a")
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, json!({"error": "task not found"}));
        let (status, _) = env.send("POST", "/api/tasks/b-unknown-404/stop").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = env
            .send("POST", "/api/tasks/bad%24id/stop?session_id=sess-out-a")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Real background process in slot B stopped via global stop endpoint kills the OS process.
        let ctx = crate::tools::ToolContext {
            caller_id: None,
            session_id: Some("sess-out-b".to_string()),
            project_id: None,
            cwd: env.dir.path().to_path_buf(),
            bash_timeout_ms: 5_000,
            max_result_size_chars: 30_000,
            tool_output_dir: env.dir.path().join("tool-out"),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: Some(Arc::clone(&slot_b.tasks)),
            tools: None,
            traffic: None,
        };
        let launched = BashTool::new()
            .call(json!({"command": "sleep 30", "run_in_background": true, "description": "http sleeper"}), &ctx)
            .await
            .unwrap();
        assert!(!launched.is_error, "{}", launched.content);
        let real_id = launched
            .content
            .lines()
            .find_map(|l| l.strip_prefix("task_id: "))
            .unwrap()
            .trim()
            .to_string();
        env.track_bash(&real_id);
        let pid = slot_b.tasks.get(&real_id).unwrap().pid.unwrap();

        let (status, body) = env
            .send("POST", &format!("/api/tasks/{real_id}/stop?session_id=sess-out-b"))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"ok": true, "was_running": true}));
        assert_eq!(slot_b.tasks.get(&real_id).unwrap().status, TaskStatus::Killed);

        #[cfg(unix)]
        {
            let p = nix::unistd::Pid::from_raw(pid as i32);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while nix::sys::signal::kill(p, None).is_ok() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(nix::sys::signal::kill(p, None).is_err(), "background sleep process {pid} is dead");
        }

        // Also verify the pre-existing session-scoped stop endpoint still works.
        let mut live2 = TaskState::new_agent("ag-legacy-stop", "legacy", "explore", "m", env.dir.path().join("leg.jsonl"));
        live2.status = TaskStatus::Running;
        slot_a.tasks.register(live2);
        let (status, body) = env.send("POST", "/api/sessions/sess-out-a/tasks/ag-legacy-stop/stop").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["was_running"], true);
    }

    #[test]
    fn manifest_merge_dedups_memory_and_marks_orphans_interrupted() {
        let dir = TempDir::new("tasks-api-manifest");
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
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
        let mut running = crate::tasks::InnerManifest::default();
        running.id = "b-disk-run".to_string();
        running.status = "running".to_string();
        running.start_time = 1_000;
        running.command = Some("sleep 30".to_string());
        running.session_id = Some("sess-disk".to_string());

        let mut done = crate::tasks::InnerManifest::default();
        done.id = "b-disk-done".to_string();
        done.status = "completed".to_string();
        done.start_time = 500;
        done.end_time = Some(700);
        done.duration_ms = 200;

        let mut dup = crate::tasks::InnerManifest::default();
        dup.id = "b-in-memory".to_string();
        dup.status = "running".to_string();
        dup.start_time = 2_000;

        let mut mem_ids = HashSet::new();
        mem_ids.insert("b-in-memory".to_string());
        let rows = merge_manifest_rows(vec![running, done, dup], &mem_ids, &state);
        assert_eq!(rows.len(), 2, "in-memory id skipped");
        let orphan = rows.iter().find(|(_, id, _)| id == "b-disk-run").unwrap();
        assert_eq!(orphan.2["status"], "failed");
        assert_eq!(orphan.2["error"], "interrupted by server restart");
        assert_eq!(orphan.2["session_id"], "sess-disk");
        assert_eq!(orphan.2["command"], "sleep 30");

        let finished = rows.iter().find(|(_, id, _)| id == "b-disk-done").unwrap();
        assert_eq!(finished.2["status"], "completed");
        assert_eq!(finished.2["duration_ms"], 200);
        assert_eq!(finished.2["ended_at"], 700);
        assert_has_all_keys(&orphan.2);
        assert_has_all_keys(&finished.2);
    }

    #[tokio::test]
    async fn historical_task_output_and_stop_use_persisted_manifest_and_log() {
        let mut env = TestEnv::new().await;
        let tasks_dir = crate::tasks::bash_tasks_dir();
        std::fs::create_dir_all(&tasks_dir).unwrap();

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let hist_id = format!("b-hist-{suffix}");
        let log_id = format!("b-histlog-{suffix}");
        let running_id = format!("b-histrun-{suffix}");
        env.track_bash(&hist_id);
        env.track_bash(&log_id);
        env.track_bash(&running_id);

        // 1. Manifest + log: a completed historical Bash task.
        let log_path = tasks_dir.join(format!("{hist_id}.log"));
        std::fs::write(&log_path, "historical output\n中文第二行\n".as_bytes()).unwrap();
        let manifest = json!({
            "id": hist_id,
            "command": "echo historical",
            "cwd": env.dir.path(),
            "description": "historical cmd",
            "session_id": "sess-hist",
            "project_id": null,
            "start_time": 1_000u64,
            "end_time": 2_000u64,
            "duration_ms": 1_000u64,
            "status": "completed",
            "exit_code": 0
        });
        std::fs::write(
            tasks_dir.join(format!("{hist_id}.json")),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        let (status, body) = env
            .send("GET", &format!("/api/tasks/{hist_id}/output?offset=0&session_id=sess-hist"))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["text"], "historical output\n中文第二行\n");
        assert_eq!(body["status"], "completed");
        assert_eq!(body["eof"], true);

        // Session-scoped alias succeeds for the owning session and 404s for others.
        let (status, body) = env
            .send("GET", &format!("/api/sessions/sess-hist/tasks/{hist_id}/output"))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["text"], "historical output\n中文第二行\n");
        let (status, _) = env
            .send("GET", &format!("/api/sessions/sess-other/tasks/{hist_id}/output"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Filtering /api/tasks by session_id includes the persisted manifest row.
        let (_, filtered) = env.send("GET", "/api/tasks?kind=bash&session_id=sess-hist").await;
        let rows = filtered["tasks"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["id"] == hist_id), "{filtered}");
        assert!(rows.iter().all(|r| r["session_id"] == "sess-hist"));
        let (_, other) = env.send("GET", "/api/tasks?session_id=sess-other").await;
        assert!(!other["tasks"].as_array().unwrap().iter().any(|r| r["id"] == hist_id));

        // Stopping a historical (non-running) task -> 409 "task is not running", not 404.
        let (status, body) = env
            .send("POST", &format!("/api/tasks/{hist_id}/stop?session_id=sess-hist"))
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body, json!({"error": "task is not running"}));

        // Session-scoped stop mirrors the global endpoint for historical tasks: the owning
        // session gets 409 "task is not running", a different session gets 404.
        let (status, body) = env
            .send("POST", &format!("/api/sessions/sess-hist/tasks/{hist_id}/stop"))
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body, json!({"error": "task is not running"}));
        let (status, _) = env
            .send("POST", &format!("/api/sessions/sess-other/tasks/{hist_id}/stop"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // 2. Log file without manifest: still readable globally via unassigned=true (200),
        // never via a session route.
        let log_only_path = tasks_dir.join(format!("{log_id}.log"));
        std::fs::write(&log_only_path, "log only output\n").unwrap();
        let (status, body) = env
            .send("GET", &format!("/api/tasks/{log_id}/output?unassigned=true"))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["text"], "log only output\n");
        assert_eq!(body["eof"], true);
        let (status, _) = env
            .send("GET", &format!("/api/sessions/sess-hist/tasks/{log_id}/output"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "task without session_id is global-only");
        let (status, body) = env
            .send("POST", &format!("/api/tasks/{log_id}/stop?unassigned=true"))
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body, json!({"error": "task is not running"}));

        // 3. Stale running manifest (server restarted) -> status failed, readable, stop 409.
        let run_log = tasks_dir.join(format!("{running_id}.log"));
        std::fs::write(&run_log, "partial\n").unwrap();
        let running_manifest = json!({
            "id": running_id,
            "command": "sleep 30",
            "description": "interrupted cmd",
            "session_id": "sess-hist",
            "start_time": 3_000u64,
            "status": "running"
        });
        std::fs::write(
            tasks_dir.join(format!("{running_id}.json")),
            serde_json::to_vec(&running_manifest).unwrap(),
        )
        .unwrap();
        let (status, body) = env
            .send("GET", &format!("/api/tasks/{running_id}/output?session_id=sess-hist"))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["text"], "partial\n");
        assert_eq!(body["status"], "failed");
        assert_eq!(body["eof"], true);
        let (status, _) = env
            .send("POST", &format!("/api/tasks/{running_id}/stop?session_id=sess-hist"))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);

        // Unknown task still 404s on both routes.
        let (status, _) = env
            .send("GET", &format!("/api/tasks/b-missing-{suffix}/output?session_id=sess-hist"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = env
            .send("POST", &format!("/api/tasks/b-missing-{suffix}/stop?session_id=sess-hist"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn session_scoped_output_requires_matching_task_session_id() {
        let env = TestEnv::new().await;
        let slot_a = insert_slot(&env.state, "sess-owner-a");
        let log_path = env.dir.path().join("scoped.log");
        std::fs::write(&log_path, b"scoped output\n").unwrap();

        let mut owned = make_bash_task("b-scoped-owned", "owned", &log_path, TaskStatus::Completed);
        owned.session_id = Some("sess-owner-a".to_string());
        slot_a.tasks.register(owned);

        let mut orphan = make_bash_task("b-scoped-orphan", "orphan", &log_path, TaskStatus::Completed);
        orphan.session_id = None;
        slot_a.tasks.register(orphan);

        // Matching session_id -> 200; mismatched session -> 404; global -> 200.
        let (status, body) = env
            .send("GET", "/api/sessions/sess-owner-a/tasks/b-scoped-owned/output")
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["text"], "scoped output\n");
        let (status, _) = env
            .send("GET", "/api/sessions/sess-other/tasks/b-scoped-owned/output")
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = env
            .send("GET", "/api/tasks/b-scoped-owned/output")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "global output route requires a scope");
        let (status, _) = env
            .send("GET", &format!("/api/tasks/b-scoped-owned/output?session_id=sess-owner-a"))
            .await;
        assert_eq!(status, StatusCode::OK);

        // Task without a session_id is readable only through the global route (as unassigned).
        let (status, _) = env
            .send("GET", "/api/sessions/sess-owner-a/tasks/b-scoped-orphan/output")
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, body) = env
            .send("GET", "/api/tasks/b-scoped-orphan/output?unassigned=true")
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["text"], "scoped output\n");
    }

    #[tokio::test]
    async fn tasks_unassigned_filter_and_dangling_project_attribution() {
        let env = TestEnv::new().await;
        let cwd = env.dir.path().to_string_lossy().into_owned();
        let project_a = env
            .state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Task Project A".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap()
            .id;
        let project_b = env
            .state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Task Project B".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap()
            .id;
        let default_id = env.state.projects.default_project_id();
        assert!(default_id.is_some(), "test state has a default project");

        let save_meta = |id: &str, project_id: Option<&str>| {
            let mut meta =
                crate::session_meta::SessionMeta::fresh(id, id, cwd.clone());
            meta.project_id = project_id.map(str::to_string);
            crate::session_meta::save(&env.state.session_dir, &meta).unwrap();
        };
        let register = |slot_session: &str, task_id: &str, explicit_project: Option<&str>| {
            let slot = env.state.slot(slot_session);
            let mut task = TaskState::new_agent(
                task_id,
                task_id,
                "explore",
                "test-model",
                env.dir.path().join(format!("{task_id}.jsonl")),
            );
            task.status = TaskStatus::Running;
            task.project_id = explicit_project.map(str::to_string);
            slot.tasks.register(task);
        };

        save_meta("sess-a", Some(&project_a));
        register("sess-a", "ag-a", None);
        save_meta("sess-b", Some(&project_b));
        register("sess-b", "ag-b", None);
        // Session meta pointing at a nonexistent project -> unattributed (null), not default.
        save_meta("sess-dangling", Some("gone-project"));
        register("sess-dangling", "ag-dangling", None);
        // Legacy session without a project id -> default project (compat).
        save_meta("sess-legacy", None);
        register("sess-legacy", "ag-legacy", None);
        // Explicit task project that no longer exists -> unattributed.
        register("sess-x", "ag-explicit-gone", Some("gone-project"));

        let find_row = |body: &Value, id: &str| -> Value {
            body["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap_or_else(|| panic!("missing task {id} in {body}"))
                .clone()
        };

        let (status, body) = env.send("GET", "/api/tasks").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(find_row(&body, "ag-a")["project_id"], project_a.as_str());
        assert_eq!(find_row(&body, "ag-b")["project_id"], project_b.as_str());
        assert!(
            find_row(&body, "ag-dangling")["project_id"].is_null(),
            "dangling session project must be unattributed: {body}"
        );
        assert!(
            find_row(&body, "ag-explicit-gone")["project_id"].is_null(),
            "dangling explicit task project must be unattributed: {body}"
        );
        assert_eq!(
            find_row(&body, "ag-legacy")["project_id"],
            default_id.as_deref().unwrap()
        );

        // Delete project A: its session meta now has a dangling project id -> unattributed.
        env.state.projects.delete(&project_a).unwrap();
        let (status, body) = env.send("GET", "/api/tasks?unassigned=true").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let ids: Vec<&str> = body["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["id"].as_str())
            .filter(|id| id.starts_with("ag-"))
            .collect();
        for expected in ["ag-a", "ag-dangling", "ag-explicit-gone"] {
            assert!(ids.contains(&expected), "unassigned should include {expected}: {ids:?}");
        }
        assert!(!ids.contains(&"ag-b"), "assigned task must not be unassigned: {ids:?}");
        assert!(
            !ids.contains(&"ag-legacy"),
            "legacy default-project task is assigned to the default project: {ids:?}"
        );
        let rows = body["tasks"].as_array().unwrap();
        assert!(
            rows.iter()
                .all(|row| row["id"].as_str().is_none_or(|id| !id.starts_with("ag-") || row["project_id"].is_null())),
            "unassigned=true must return only project_id=null rows: {body}"
        );

        // project_id filter still works and unassigned=true takes precedence over it.
        let (status, body) = env.send("GET", &format!("/api/tasks?project_id={project_b}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let ids: Vec<&str> = body["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["id"].as_str())
            .filter(|id| id.starts_with("ag-"))
            .collect();
        assert_eq!(ids, vec!["ag-b"]);
        let (status, body) = env
            .send("GET", &format!("/api/tasks?unassigned=true&project_id={project_b}"))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["id"].as_str().is_some_and(|id| id.starts_with("ag-")))
                .all(|row| row["project_id"].is_null()),
            "unassigned=true must ignore project_id: {body}"
        );
        let (status, body) = env.send("GET", "/api/tasks?unassigned=maybe").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"].as_str().is_some_and(|err| err.contains("unassigned")),
            "{body}"
        );
    }

    #[tokio::test]
    async fn global_task_routes_enforce_optional_session_and_project_scope() {
        let env = TestEnv::new().await;
        let cwd = env.dir.path().to_string_lossy().into_owned();
        let project_a = env
            .state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Task Scope A".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap()
            .id;
        let project_b = env
            .state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Task Scope B".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap()
            .id;
        let save_meta = |id: &str, project_id: &str| {
            let mut meta = crate::session_meta::SessionMeta::fresh(id, id, cwd.clone());
            meta.project_id = Some(project_id.to_string());
            crate::session_meta::save(&env.state.session_dir, &meta).unwrap();
        };
        save_meta("sess-scope-a", &project_a);
        save_meta("sess-scope-b", &project_b);

        let slot_a = insert_slot(&env.state, "sess-scope-a");
        let slot_b = insert_slot(&env.state, "sess-scope-b");
        let mut done = TaskState::new_agent(
            "ag-scope-a",
            "done task",
            "explore",
            "test-model",
            env.dir.path().join("ag-scope-a.jsonl"),
        );
        done.session_id = Some("sess-scope-a".to_string());
        done.status = TaskStatus::Completed;
        done.result = Some("alpha output".to_string());
        slot_a.tasks.register(done);
        let flag_b = Arc::new(AtomicBool::new(false));
        let mut live = TaskState::new_agent(
            "ag-scope-b",
            "live task",
            "explore",
            "test-model",
            env.dir.path().join("ag-scope-b.jsonl"),
        );
        live.session_id = Some("sess-scope-b".to_string());
        live.status = TaskStatus::Running;
        live.cancel_flag = Some(Arc::clone(&flag_b));
        slot_b.tasks.register(live);

        // Output: matching scope (session, project, or both) is allowed.
        for query in [
            "session_id=sess-scope-a".to_string(),
            format!("project_id={project_a}"),
            format!("session_id=sess-scope-a&project_id={project_a}"),
        ] {
            let (status, body) = env
                .send("GET", &format!("/api/tasks/ag-scope-a/output?{query}"))
                .await;
            assert_eq!(status, StatusCode::OK, "{query}: {body}");
            assert_eq!(body["text"], "alpha output", "{query}: {body}");
        }
        // Mismatched (but well-formed and existing) scope for a valid task answers 404
        // `task not found` like the session routes.
        for query in [
            "session_id=sess-scope-b".to_string(),
            format!("project_id={project_b}"),
        ] {
            let (status, body) = env
                .send("GET", &format!("/api/tasks/ag-scope-a/output?{query}"))
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{query}: {body}");
            assert_eq!(body["error"], "task not found", "{query}: {body}");
        }
        // Invalid identifiers are request errors: unknown project -> 400, conflicting
        // session/project pair -> 403, missing scope -> 400.
        let (status, body) = env
            .send("GET", "/api/tasks/ag-scope-a/output?project_id=no-such-project")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = env
            .send(
                "GET",
                &format!("/api/tasks/ag-scope-a/output?session_id=sess-scope-a&project_id={project_b}"),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, body) = env.send("GET", "/api/tasks/ag-scope-a/output").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = env
            .send("POST", "/api/tasks/ag-scope-b/stop")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        // Invalid session_id filter -> 400.
        let (status, _) = env
            .send("GET", "/api/tasks/ag-scope-a/output?session_id=bad%24id")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Stop: mismatched scope -> 404 and the task is untouched.
        let (status, body) = env
            .send("POST", "/api/tasks/ag-scope-b/stop?session_id=sess-scope-a")
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "task not found", "{body}");
        let (status, body) = env
            .send("POST", &format!("/api/tasks/ag-scope-b/stop?project_id={project_a}"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(!flag_b.load(Ordering::SeqCst));
        assert_eq!(slot_b.tasks.get("ag-scope-b").unwrap().status, TaskStatus::Running);
        // Matching scope stops the task.
        let (status, body) = env
            .send(
                "POST",
                &format!("/api/tasks/ag-scope-b/stop?session_id=sess-scope-b&project_id={project_b}"),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"ok": true, "was_running": true}));
        assert!(flag_b.load(Ordering::SeqCst));
        assert_eq!(slot_b.tasks.get("ag-scope-b").unwrap().status, TaskStatus::Killed);
        let (status, _) = env
            .send("POST", "/api/tasks/ag-scope-b/stop?session_id=bad%24id")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Historical manifest: the same optional scope applies (project derived from session meta).
        let tasks_dir = crate::tasks::bash_tasks_dir();
        std::fs::create_dir_all(&tasks_dir).unwrap();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let hist_id = format!("b-scope-hist-{suffix}");
        std::fs::write(tasks_dir.join(format!("{hist_id}.log")), "hist scope output\n").unwrap();
        let manifest = json!({
            "id": hist_id,
            "command": "echo hist",
            "cwd": env.dir.path(),
            "description": "hist",
            "session_id": "sess-scope-a",
            "project_id": null,
            "start_time": 1_000u64,
            "end_time": 2_000u64,
            "duration_ms": 1_000u64,
            "status": "completed",
            "exit_code": 0
        });
        std::fs::write(
            tasks_dir.join(format!("{hist_id}.json")),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let (status, body) = env
            .send("GET", &format!("/api/tasks/{hist_id}/output?project_id={project_a}"))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["text"], "hist scope output\n");
        let (status, _) = env
            .send("GET", &format!("/api/tasks/{hist_id}/output?project_id={project_b}"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = env
            .send("GET", &format!("/api/tasks/{hist_id}/output?session_id=sess-scope-b"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, body) = env
            .send("POST", &format!("/api/tasks/{hist_id}/stop?session_id=sess-scope-a"))
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let (status, body) = env
            .send("POST", &format!("/api/tasks/{hist_id}/stop?session_id=sess-scope-b"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, body) = env
            .send("POST", &format!("/api/tasks/{hist_id}/stop?project_id={project_b}"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "task not found", "{body}");
    }

    #[tokio::test]
    async fn list_tasks_rejects_invalid_and_conflicting_scope_identifiers() {
        let env = TestEnv::new().await;
        let cwd = env.dir.path().to_string_lossy().into_owned();
        let project_a = env
            .state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Task List A".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap()
            .id;
        let project_b = env
            .state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Task List B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        for (sid, pid) in [("sess-la", project_a.as_str()), ("sess-lb", project_b.as_str())] {
            let mut meta = crate::session_meta::SessionMeta::fresh(
                sid,
                "task list scope session",
                env.state.session_dir.to_string_lossy().into_owned(),
            );
            meta.project_id = Some(pid.to_string());
            crate::session_meta::save(&env.state.session_dir, &meta).unwrap();
        }

        for (uri, expected) in [
            ("/api/tasks?project_id=../evil".to_string(), StatusCode::BAD_REQUEST),
            ("/api/tasks?project_id=no-such-project".to_string(), StatusCode::BAD_REQUEST),
            ("/api/tasks?session_id=bad%24id".to_string(), StatusCode::BAD_REQUEST),
            (
                format!("/api/tasks?project_id={project_a}&session_id=sess-lb"),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let (status, body) = env.send("GET", &uri).await;
            assert_eq!(status, expected, "{uri}: {body}");
        }
        for uri in [
            format!("/api/tasks?project_id={project_a}"),
            format!("/api/tasks?session_id=sess-lb"),
            format!("/api/tasks?project_id={project_a}&session_id=sess-la"),
        ] {
            let (status, body) = env.send("GET", &uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        }
    }
}
