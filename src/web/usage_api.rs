//! HTTP routes for the Token usage ledger (`/api/usage*`, Token 用量监测方案 §5).
//!
//! * `GET /api/usage/overview` — filtered aggregated totals + `by_model` / `by_project` /
//!   `by_session` / `by_agent` / `by_source` / `by_day`, plus `by_session_total` /
//!   `by_agent_total` (true group counts before the Top-100 cap). Every `by_project` row
//!   carries `project_exists`; every `by_session` / `by_agent` row carries `session_exists`
//!   and `project_exists` so the UI can mark deleted targets. `by_session.project_id` is
//!   attributed from the newest matching record. Response:
//!   `{"ok":true,"totals":{...},"by_model":[...],...,"by_session_total":N,"by_agent_total":N}`.
//! * `GET /api/usage/records` — filtered detail records, newest first, paginated
//!   (`?offset=&limit=`, default 50, max 500). Response:
//!   `{"ok":true,"items":[...],"total":N,"offset":O,"limit":L}`.
//! * `GET /api/usage/filters` — distinct projects / models / sources / agents for filter
//!   dropdowns. Response: `{"ok":true,"projects":[...],"models":[...],"sources":[...],"agents":[...]}`.
//! * `GET /api/usage/export.csv` — filtered RFC 4180 CSV download
//!   (`Content-Type: text/csv; charset=utf-8`,
//!   `Content-Disposition: attachment; filename="usage.csv"`).
//!
//! Filter query parameters (shared by overview / records / export.csv):
//! `from`, `to` (unix milliseconds, inclusive; `from > to` -> 400), `project_id`,
//! `unassigned` (bool), `session_id`, `agent_id`, `agent_type`, `model`, `source`
//! (`chat.main` / `chat.subagent` / `memory.extract` / `memory.consolidate` /
//! `title.auto` / `context.compact` / `other`). Invalid numeric, boolean or source values
//! return `400 {"ok":false,"error":"..."}`.
//!
//! Live names: when a record's project / session still exists, overview rows (`by_project`,
//! `by_session`), filter project options and record items show its current project name /
//! session title (a non-empty session title that is not the default `新对话`); when it no
//! longer exists they fall back to the name snapshot stored in the ledger record, and to
//! `null` when neither exists. CSV export applies the same current-name preference.
//!
//! Every record item in `GET /api/usage/records` additionally exposes `project_exists: bool`
//! and `session_exists: bool` (derived, not persisted on [`UsageRecord`]) so the UI can
//! disable links to deleted projects / sessions.

use super::WebState;
use crate::session;
use crate::session_meta;
use crate::usage::{
    TOP_GROUP_LIMIT, UNKNOWN_AGENT, UsageFilter, UsageOverview, UsageRecord, UsageSource,
};
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const DEFAULT_RECORD_LIMIT: usize = 50;
const MAX_RECORD_LIMIT: usize = 500;

/// Routes owned by the usage API (merged by [`super::router`] before `api`'s catch-all).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/usage/overview", get(usage_overview))
        .route("/api/usage/records", get(usage_records))
        .route("/api/usage/filters", get(usage_filters))
        .route("/api/usage/export.csv", get(export_usage_csv))
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "ok": false, "error": message.into() }))).into_response()
}

fn clean_str(query: &HashMap<String, String>, key: &str) -> Option<String> {
    query
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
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

fn parse_query_usize(query: &HashMap<String, String>, key: &str) -> Result<Option<usize>, String> {
    match query.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<usize>()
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

fn parse_filter(query: &HashMap<String, String>) -> Result<UsageFilter, String> {
    let from_ms = parse_query_u64(query, "from")?;
    let to_ms = parse_query_u64(query, "to")?;
    if let (Some(from), Some(to)) = (from_ms, to_ms)
        && from > to
    {
        return Err(format!(
            "invalid time range: `from` ({from}) must be less than or equal to `to` ({to})"
        ));
    }
    let source = match clean_str(query, "source") {
        Some(raw) => {
            let parsed = raw.parse::<UsageSource>().map_err(|_| {
                let valid = UsageSource::ALL
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("invalid `source` `{raw}` (expected one of: {valid})")
            })?;
            Some(parsed)
        }
        None => None,
    };
    Ok(UsageFilter {
        from_ms,
        to_ms,
        project_id: clean_str(query, "project_id"),
        unassigned: parse_query_bool(query, "unassigned")?,
        session_id: clean_str(query, "session_id"),
        agent_id: clean_str(query, "agent_id"),
        agent_type: clean_str(query, "agent_type"),
        model: clean_str(query, "model"),
        source,
    })
}

fn validate_usage_scope(
    state: &WebState,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> Result<(), Response> {
    let project_id = project_id.map(str::trim).filter(|s| !s.is_empty());
    let session_id = session_id.map(str::trim).filter(|s| !s.is_empty());
    if let Some(pid) = project_id
        && state.projects.get(pid).is_none()
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown project_id `{pid}`"),
        ));
    }
    if let Some(sid) = session_id
        && session::validate_session_id(sid).is_err()
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid `session_id` `{sid}`"),
        ));
    }
    if let (Some(pid), Some(sid)) = (project_id, session_id) {
        match state
            .projects
            .project_for_session(&state.session_dir, sid)
            .as_deref()
        {
            Some(owner) if owner == pid => {}
            Some(owner) => {
                return Err(json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` belongs to project `{owner}`, not `{pid}`"),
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
    Ok(())
}

/// Derived existence / current-title info for one session id.
#[derive(Debug, Default)]
struct ResolvedSession {
    exists: bool,
    /// Current display title when the session meta exists with a non-empty title that is not
    /// the placeholder `新对话`; `None` means "keep the ledger snapshot".
    title: Option<String>,
}

/// Per-request snapshot of current project names / session titles and existence. The usage
/// ledger only knows the name snapshots recorded at call time; the web layer overlays live
/// names here without mutating persisted records.
struct CurrentNames {
    /// project id → current name (`None` when the project no longer exists).
    projects: HashMap<String, Option<String>>,
    sessions: HashMap<String, ResolvedSession>,
}

impl CurrentNames {
    fn resolve<'a>(
        state: &WebState,
        project_ids: impl IntoIterator<Item = &'a str>,
        session_ids: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut projects = HashMap::new();
        for id in project_ids {
            let id = id.trim();
            if id.is_empty() {
                continue;
            }
            projects
                .entry(id.to_string())
                .or_insert_with(|| state.projects.get(id).map(|project| project.name));
        }
        let mut sessions = HashMap::new();
        for id in session_ids {
            let id = id.trim();
            if id.is_empty() {
                continue;
            }
            sessions.entry(id.to_string()).or_insert_with(|| {
                if session::validate_session_id(id).is_err() {
                    return ResolvedSession::default();
                }
                let meta_exists = session_meta::meta_path(&state.session_dir, id).is_file();
                let transcript_exists = session::transcript_path(&state.session_dir, id)
                    .map(|path| path.is_file())
                    .unwrap_or(false);
                let title = session_meta::load(&state.session_dir, id)
                    .map(|meta| meta.title.trim().to_string())
                    .filter(|title| !title.is_empty() && title != session_meta::DEFAULT_TITLE);
                ResolvedSession {
                    exists: meta_exists || transcript_exists,
                    title,
                }
            });
        }
        Self { projects, sessions }
    }

    /// Current project name when the project still exists (`None` → keep ledger snapshot).
    fn project_name(&self, project_id: Option<&str>) -> Option<String> {
        let id = non_blank_id(project_id)?;
        self.projects.get(id).cloned().flatten()
    }

    /// Current session title when the session meta still carries a real title.
    fn session_title(&self, session_id: Option<&str>) -> Option<String> {
        let id = non_blank_id(session_id)?;
        self.sessions.get(id).and_then(|session| session.title.clone())
    }

    fn project_exists(&self, project_id: Option<&str>) -> bool {
        let Some(id) = non_blank_id(project_id) else {
            return false;
        };
        self.projects.get(id).is_some_and(|name| name.is_some())
    }

    fn session_exists(&self, session_id: Option<&str>) -> bool {
        let Some(id) = non_blank_id(session_id) else {
            return false;
        };
        self.sessions.get(id).is_some_and(|session| session.exists)
    }

    /// Overlay current project / session names onto an overview response.
    fn apply_overview(&self, overview: &mut UsageOverview) {
        for project in &mut overview.by_project {
            if let Some(name) = self.project_name(project.project_id.as_deref()) {
                project.project_name = Some(name);
            }
        }
        for session in &mut overview.by_session {
            if let Some(title) = self.session_title(session.session_id.as_deref()) {
                session.session_title = Some(title);
            }
        }
    }
}

fn non_blank_id(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|id| !id.is_empty())
}

/// Serialize one ledger record for the API: keep every persisted field, overlay current
/// project / session names when they still exist, and attach derived `session_exists` /
/// `project_exists` flags (never persisted on [`UsageRecord`]).
fn record_json_with_current_names(record: &UsageRecord, names: &CurrentNames) -> Value {
    let mut value = serde_json::to_value(record).unwrap_or(Value::Null);
    if let Some(object) = value.as_object_mut() {
        if let Some(name) = names.project_name(record.project_id.as_deref()) {
            object.insert("project_name".to_string(), Value::String(name));
        }
        if let Some(title) = names.session_title(record.session_id.as_deref()) {
            object.insert("session_title".to_string(), Value::String(title));
        }
        object.insert(
            "session_exists".to_string(),
            Value::Bool(names.session_exists(record.session_id.as_deref())),
        );
        object.insert(
            "project_exists".to_string(),
            Value::Bool(names.project_exists(record.project_id.as_deref())),
        );
    }
    value
}

/// True group counts (before the Top-100 cap) and newest-record project attribution per
/// session, computed from the filtered records. `UsageStore::query_all` returns records
/// sorted by `ts_ms` descending with equal timestamps keeping newest-appended first, so the
/// first record seen for a session is its newest attribution.
fn overview_group_stats(
    state: &WebState,
    filter: &UsageFilter,
) -> (usize, usize, HashMap<String, Option<String>>) {
    let records = state.usage.query_all(filter);
    let mut latest_project: HashMap<String, Option<String>> = HashMap::new();
    let mut sessions: HashSet<Option<String>> = HashSet::new();
    let mut agents: HashSet<(String, String, Option<String>)> = HashSet::new();
    for record in &records {
        let session_id = non_blank_id(record.session_id.as_deref()).map(str::to_string);
        if let Some(session_key) = &session_id {
            latest_project.entry(session_key.clone()).or_insert_with(|| {
                non_blank_id(record.project_id.as_deref()).map(str::to_string)
            });
        }
        sessions.insert(session_id.clone());
        let agent_id = non_blank_id(record.agent_id.as_deref())
            .unwrap_or(UNKNOWN_AGENT)
            .to_string();
        let agent_type = non_blank_id(record.agent_type.as_deref())
            .unwrap_or(UNKNOWN_AGENT)
            .to_string();
        agents.insert((agent_id, agent_type, session_id));
    }
    (sessions.len(), agents.len(), latest_project)
}

fn insert_row_bool(row: &mut Value, key: &str, value: bool) {
    if let Some(object) = row.as_object_mut() {
        object.insert(key.to_string(), Value::Bool(value));
    }
}

async fn usage_overview(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let filter = match parse_filter(&query) {
        Ok(filter) => filter,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    if let Err(response) = validate_usage_scope(
        &state,
        filter.project_id.as_deref(),
        filter.session_id.as_deref(),
    ) {
        return response;
    }
    let mut overview = state.usage.overview(&filter);
    // `UsageStore::overview` caps by_session/by_agent at TOP_GROUP_LIMIT and keeps the first
    // non-empty project_id per session. Recompute the true group totals and the newest
    // project attribution from the filtered records when either can differ (any attributed
    // session row, or a capped group list).
    let has_attributed_sessions = overview
        .by_session
        .iter()
        .any(|row| non_blank_id(row.session_id.as_deref()).is_some());
    let maybe_truncated = overview.by_session.len() >= TOP_GROUP_LIMIT
        || overview.by_agent.len() >= TOP_GROUP_LIMIT;
    let (by_session_total, by_agent_total, latest_projects) =
        if has_attributed_sessions || maybe_truncated {
            overview_group_stats(&state, &filter)
        } else {
            (
                overview.by_session.len(),
                overview.by_agent.len(),
                HashMap::new(),
            )
        };
    if !latest_projects.is_empty() {
        for row in &mut overview.by_session {
            if let Some(session_id) = non_blank_id(row.session_id.as_deref())
                && let Some(project_id) = latest_projects.get(session_id)
            {
                row.project_id = project_id.clone();
            }
        }
    }
    let names = CurrentNames::resolve(
        &state,
        overview
            .by_project
            .iter()
            .filter_map(|project| project.project_id.as_deref())
            .chain(
                overview
                    .by_session
                    .iter()
                    .filter_map(|session| session.project_id.as_deref()),
            )
            .chain(
                overview
                    .by_agent
                    .iter()
                    .filter_map(|agent| agent.project_id.as_deref()),
            ),
        overview
            .by_session
            .iter()
            .filter_map(|session| session.session_id.as_deref())
            .chain(
                overview
                    .by_agent
                    .iter()
                    .filter_map(|agent| agent.session_id.as_deref()),
            ),
    );
    names.apply_overview(&mut overview);
    let mut body = serde_json::to_value(&overview).unwrap_or_else(|_| json!({}));
    if let Some(object) = body.as_object_mut() {
        if let Some(rows) = object.get_mut("by_project").and_then(Value::as_array_mut) {
            for row in rows {
                let exists = names.project_exists(row.get("project_id").and_then(Value::as_str));
                insert_row_bool(row, "project_exists", exists);
            }
        }
        if let Some(rows) = object.get_mut("by_session").and_then(Value::as_array_mut) {
            for row in rows {
                let session_id = row.get("session_id").and_then(Value::as_str);
                let project_id = row.get("project_id").and_then(Value::as_str);
                let session_exists = names.session_exists(session_id);
                let project_exists = names.project_exists(project_id);
                insert_row_bool(row, "session_exists", session_exists);
                insert_row_bool(row, "project_exists", project_exists);
            }
        }
        if let Some(rows) = object.get_mut("by_agent").and_then(Value::as_array_mut) {
            for row in rows {
                let session_id = row.get("session_id").and_then(Value::as_str);
                let project_id = row.get("project_id").and_then(Value::as_str);
                let session_exists = names.session_exists(session_id);
                let project_exists = names.project_exists(project_id);
                insert_row_bool(row, "session_exists", session_exists);
                insert_row_bool(row, "project_exists", project_exists);
            }
        }
        object.insert("ok".to_string(), Value::Bool(true));
        object.insert("by_session_total".to_string(), json!(by_session_total));
        object.insert("by_agent_total".to_string(), json!(by_agent_total));
    }
    Json(body).into_response()
}

async fn usage_records(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let filter = match parse_filter(&query) {
        Ok(filter) => filter,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    if let Err(response) = validate_usage_scope(
        &state,
        filter.project_id.as_deref(),
        filter.session_id.as_deref(),
    ) {
        return response;
    }
    let offset = match parse_query_usize(&query, "offset") {
        Ok(value) => value.unwrap_or(0),
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let limit = match query.get("limit").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => DEFAULT_RECORD_LIMIT,
        Some(raw) => match raw.parse::<usize>() {
            Ok(0) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid `limit` `0` (expected an integer between 1 and 500)",
                );
            }
            Ok(n) => n.min(MAX_RECORD_LIMIT),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("invalid `limit` `{raw}` (expected an integer between 1 and 500)"),
                );
            }
        },
    };
    let result = state.usage.query(&filter, offset, limit);
    let names = CurrentNames::resolve(
        &state,
        result
            .items
            .iter()
            .filter_map(|record| record.project_id.as_deref()),
        result
            .items
            .iter()
            .filter_map(|record| record.session_id.as_deref()),
    );
    let items: Vec<Value> = result
        .items
        .iter()
        .map(|record| record_json_with_current_names(record, &names))
        .collect();
    Json(json!({
        "ok": true,
        "items": items,
        "total": result.total,
        "offset": result.offset,
        "limit": result.limit,
    }))
    .into_response()
}

async fn usage_filters(State(state): State<Arc<WebState>>) -> Response {
    let mut options = state.usage.filters();
    let names = CurrentNames::resolve(
        &state,
        options.projects.iter().map(|project| project.id.as_str()),
        std::iter::empty(),
    );
    for project in &mut options.projects {
        if let Some(name) = names.project_name(Some(project.id.as_str())) {
            project.name = name;
        }
    }
    Json(json!({
        "ok": true,
        "projects": options.projects,
        "models": options.models,
        "sources": options.sources,
        "agents": options.agents,
    }))
    .into_response()
}

async fn export_usage_csv(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let filter = match parse_filter(&query) {
        Ok(filter) => filter,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    if let Err(response) = validate_usage_scope(
        &state,
        filter.project_id.as_deref(),
        filter.session_id.as_deref(),
    ) {
        return response;
    }
    let all = state.usage.query_all(&filter);
    let names = CurrentNames::resolve(
        &state,
        all.iter()
            .filter_map(|record| record.project_id.as_deref()),
        all.iter()
            .filter_map(|record| record.session_id.as_deref()),
    );
    let csv = state.usage.export_csv_with(
        &filter,
        |record| names.project_name(record.project_id.as_deref()),
        |record| names.session_title(record.session_id.as_deref()),
    );
    let mut response = (StatusCode::OK, csv).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"usage.csv\""),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use crate::usage::{CSV_HEADER, UsageRecord, usage_file_path};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request, header};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::path::Path;
    use tower::ServiceExt;

    fn test_config(dir: &TempDir) -> Config {
        Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            sitemap_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        }
    }

    fn make_state(dir: &TempDir) -> Arc<WebState> {
        Arc::new(WebState::new(
            test_config(dir),
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ))
    }

    /// Unix-ms timestamp of noon UTC+8 on the current local day: deterministic `by_day` bucket
    /// and close enough to "now" that startup retention never prunes it.
    fn base_ts() -> u64 {
        const OFFSET_MS: u64 = 8 * 60 * 60 * 1000;
        const DAY_MS: u64 = 24 * 60 * 60 * 1000;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let day_start_utc8 = ((now + OFFSET_MS) / DAY_MS) * DAY_MS;
        day_start_utc8 + 12 * 60 * 60 * 1000 - OFFSET_MS
    }

    fn base_record(ts_ms: u64) -> UsageRecord {
        UsageRecord {
            id: format!("id-{ts_ms}"),
            ts_ms,
            source: UsageSource::ChatMain,
            actor_id: None,
            project_id: Some("p1".into()),
            project_name: Some("Alpha".into()),
            session_id: Some("s1".into()),
            session_title: Some("Session One".into()),
            run_id: Some("r1".into()),
            agent_id: Some("main".into()),
            agent_type: Some("main".into()),
            parent_agent_id: None,
            task_id: None,
            turn: Some(1),
            model: "model-a".into(),
            requested_model: "model-a".into(),
            provider: "anthropic".into(),
            input_tokens: 100,
            output_tokens: 50,
            cache_read_input_tokens: 0,
            cache_creation_input_tokens: 0,
        }
    }

    /// Five records covering two projects, two sessions, three models, four sources, one
    /// unassigned record and one subagent:
    /// * r1: p1/Alpha, s1, main, model-a anthropic, chat.main, 100/50/0/0 (total 150)
    /// * r2: p1/Alpha, s1, agent-1/explore (parent main), model-b openai, chat.subagent,
    ///   200/10/100/0 (total 310)
    /// * r3: p2/Beta, s2, main, model-a anthropic, title.auto, 10/20/30/40 (total 100)
    /// * r4: unassigned project+session, memory-extractor, model-c openai, memory.extract,
    ///   5/5/5/5 (total 20)
    /// * r5: p2/Beta, s2, main, model-b openai, chat.main, 1/1/0/0 (total 2)
    fn fixture(base: u64) -> Vec<UsageRecord> {
        let mut r2 = base_record(base + 1_000);
        r2.id = "r2".into();
        r2.source = UsageSource::ChatSubagent;
        r2.agent_id = Some("agent-1".into());
        r2.agent_type = Some("explore".into());
        r2.parent_agent_id = Some("main".into());
        r2.task_id = Some("agent-1".into());
        r2.model = "model-b".into();
        r2.requested_model = "model-b".into();
        r2.provider = "openai".into();
        r2.input_tokens = 200;
        r2.output_tokens = 10;
        r2.cache_read_input_tokens = 100;
        r2.cache_creation_input_tokens = 0;

        let mut r3 = base_record(base + 2_000);
        r3.id = "r3".into();
        r3.source = UsageSource::TitleAuto;
        r3.project_id = Some("p2".into());
        r3.project_name = Some("Beta".into());
        r3.session_id = Some("s2".into());
        r3.session_title = Some("Session Two".into());
        r3.input_tokens = 10;
        r3.output_tokens = 20;
        r3.cache_read_input_tokens = 30;
        r3.cache_creation_input_tokens = 40;

        let mut r4 = base_record(base + 3_000);
        r4.id = "r4".into();
        r4.source = UsageSource::MemoryExtract;
        r4.project_id = None;
        r4.project_name = None;
        r4.session_id = None;
        r4.session_title = None;
        r4.agent_id = Some("memory-extractor".into());
        r4.agent_type = Some("memory-extractor".into());
        r4.model = "model-c".into();
        r4.requested_model = "model-c".into();
        r4.provider = "openai".into();
        r4.input_tokens = 5;
        r4.output_tokens = 5;
        r4.cache_read_input_tokens = 5;
        r4.cache_creation_input_tokens = 5;

        let mut r5 = base_record(base + 4_000);
        r5.id = "r5".into();
        r5.source = UsageSource::ChatMain;
        r5.project_id = Some("p2".into());
        r5.project_name = Some("Beta".into());
        r5.session_id = Some("s2".into());
        r5.session_title = Some("Session Two".into());
        r5.model = "model-b".into();
        r5.requested_model = "model-b".into();
        r5.provider = "openai".into();
        r5.input_tokens = 1;
        r5.output_tokens = 1;
        r5.cache_read_input_tokens = 0;
        r5.cache_creation_input_tokens = 0;

        let mut r1 = base_record(base);
        r1.id = "r1".into();

        vec![r1, r2, r3, r4, r5]
    }

    fn seed_records(session_dir: &Path, records: &[UsageRecord]) {
        let path = usage_file_path(session_dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut content = String::new();
        for record in records {
            content.push_str(&serde_json::to_string(record).unwrap());
            content.push('\n');
        }
        std::fs::write(&path, content).unwrap();
    }

    /// Seed `projects.json` with the fixture's project ids (`p1` default, `p2`) so scoped
    /// filters validate against real projects.
    fn write_test_projects(dir: &TempDir) {
        let session_dir = dir.path().join("sessions");
        std::fs::create_dir_all(&session_dir).unwrap();
        let cwd = dir.path().to_string_lossy().into_owned();
        let projects = json!({
            "version": 1,
            "projects": [
                {"id": "p1", "name": "Alpha", "description": "", "color": null, "cwd": cwd, "is_default": true, "created_at_ms": 1, "updated_at_ms": 1},
                {"id": "p2", "name": "Beta", "description": "", "color": null, "cwd": cwd, "is_default": false, "created_at_ms": 1, "updated_at_ms": 1}
            ]
        });
        std::fs::write(session_dir.join("projects.json"), projects.to_string()).unwrap();
    }

    fn state_with_records(dir: &TempDir, records: &[UsageRecord]) -> Arc<WebState> {
        write_test_projects(dir);
        seed_records(&dir.path().join("sessions"), records);
        make_state(dir)
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn header_str(headers: &HeaderMap, name: axum::http::HeaderName) -> String {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string()
    }

    fn body_json(body: &str) -> Value {
        serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"))
    }

    #[tokio::test]
    async fn empty_ledger_overview_records_filters_and_csv() {
        let dir = TempDir::new("usage-api-empty");
        let app = crate::web::router(make_state(&dir));

        // Empty overview still returns every top-level section.
        let (status, headers, body) = send(&app, get("/api/usage/overview")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(header_str(&headers, header::CONTENT_TYPE).contains("application/json"));
        let value = body_json(&body);
        assert_eq!(value["ok"], true);
        assert_eq!(value["totals"]["calls"], 0);
        assert_eq!(value["totals"]["input_tokens"], 0);
        assert_eq!(value["totals"]["output_tokens"], 0);
        assert_eq!(value["totals"]["cache_read_input_tokens"], 0);
        assert_eq!(value["totals"]["cache_creation_input_tokens"], 0);
        assert_eq!(value["totals"]["total_tokens"], 0);
        assert_eq!(value["totals"]["cache_hit_rate"], 0.0);
        for key in ["by_model", "by_project", "by_session", "by_agent", "by_source", "by_day"] {
            assert_eq!(value[key], json!([]), "{key}");
        }

        // Empty records page.
        let (status, _, body) = send(&app, get("/api/usage/records")).await;
        assert_eq!(status, StatusCode::OK);
        let value = body_json(&body);
        assert_eq!(
            value,
            json!({"ok": true, "items": [], "total": 0, "offset": 0, "limit": 50})
        );

        // Empty filter options.
        let (status, _, body) = send(&app, get("/api/usage/filters")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body_json(&body),
            json!({"ok": true, "projects": [], "models": [], "sources": [], "agents": []})
        );

        // CSV header only, with download headers.
        let (status, headers, body) = send(&app, get("/api/usage/export.csv")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(header_str(&headers, header::CONTENT_TYPE), "text/csv; charset=utf-8");
        assert_eq!(
            header_str(&headers, header::CONTENT_DISPOSITION),
            "attachment; filename=\"usage.csv\""
        );
        assert_eq!(body, format!("\u{feff}{CSV_HEADER}\r\n"));
    }

    #[tokio::test]
    async fn overview_aggregates_and_applies_every_filter() {
        let dir = TempDir::new("usage-api-overview");
        let base = base_ts();
        let app = crate::web::router(state_with_records(&dir, &fixture(base)));

        // Unfiltered overview: totals + every breakdown.
        let (status, _, body) = send(&app, get("/api/usage/overview")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["ok"], true);
        assert_eq!(value["totals"]["calls"], 5);
        assert_eq!(value["totals"]["input_tokens"], 316);
        assert_eq!(value["totals"]["output_tokens"], 86);
        assert_eq!(value["totals"]["cache_read_input_tokens"], 135);
        assert_eq!(value["totals"]["cache_creation_input_tokens"], 45);
        assert_eq!(value["totals"]["total_tokens"], 582);
        let expected_rate = 135.0 / (316.0 + 135.0 + 45.0);
        assert!((value["totals"]["cache_hit_rate"].as_f64().unwrap() - expected_rate).abs() < 1e-9);

        // by_model: model-b (312) > model-a (250) > model-c (20).
        let models = value["by_model"].as_array().unwrap();
        assert_eq!(models.len(), 3);
        assert_eq!(models[0]["model"], "model-b");
        assert_eq!(models[0]["provider"], "openai");
        assert_eq!(models[0]["calls"], 2);
        assert_eq!(models[0]["total_tokens"], 312);
        assert_eq!(models[0]["last_ts_ms"], base + 4_000);
        assert_eq!(models[1]["model"], "model-a");
        assert_eq!(models[1]["provider"], "anthropic");
        assert_eq!(models[1]["calls"], 2);
        assert_eq!(models[1]["total_tokens"], 250);
        assert_eq!(models[2]["model"], "model-c");
        assert_eq!(models[2]["total_tokens"], 20);

        // by_project: p1 (460) > p2 (102) > unassigned (20).
        let projects = value["by_project"].as_array().unwrap();
        assert_eq!(projects.len(), 3);
        assert_eq!(projects[0]["project_id"], "p1");
        assert_eq!(projects[0]["project_name"], "Alpha");
        assert_eq!(projects[0]["calls"], 2);
        assert_eq!(projects[0]["total_tokens"], 460);
        assert_eq!(projects[1]["project_id"], "p2");
        assert_eq!(projects[1]["project_name"], "Beta");
        assert_eq!(projects[1]["total_tokens"], 102);
        assert!(projects[2]["project_id"].is_null());
        assert!(projects[2]["project_name"].is_null());
        assert_eq!(projects[2]["total_tokens"], 20);

        // by_session: s1 (460) > s2 (102) > unknown/None (20).
        let sessions = value["by_session"].as_array().unwrap();
        assert_eq!(sessions.len(), 3);
        assert_eq!(sessions[0]["session_id"], "s1");
        assert_eq!(sessions[0]["session_title"], "Session One");
        assert_eq!(sessions[0]["project_id"], "p1");
        assert_eq!(sessions[0]["models"], json!(["model-a", "model-b"]));
        assert_eq!(sessions[0]["total_tokens"], 460);
        assert_eq!(sessions[1]["session_id"], "s2");
        assert_eq!(sessions[1]["total_tokens"], 102);
        assert!(sessions[2]["session_id"].is_null());
        assert_eq!(sessions[2]["total_tokens"], 20);

        // by_agent: agent-1 (310) > main@s1 (150) > main@s2 (102) > memory-extractor (20).
        let agents = value["by_agent"].as_array().unwrap();
        assert_eq!(agents.len(), 4);
        assert_eq!(agents[0]["agent_id"], "agent-1");
        assert_eq!(agents[0]["agent_type"], "explore");
        assert_eq!(agents[0]["parent_agent_id"], "main");
        assert_eq!(agents[0]["session_id"], "s1");
        assert_eq!(agents[0]["total_tokens"], 310);
        assert_eq!(agents[1]["agent_id"], "main");
        assert_eq!(agents[1]["session_id"], "s1");
        assert_eq!(agents[1]["total_tokens"], 150);
        assert_eq!(agents[2]["agent_id"], "main");
        assert_eq!(agents[2]["session_id"], "s2");
        assert_eq!(agents[2]["total_tokens"], 102);
        assert_eq!(agents[3]["agent_id"], "memory-extractor");
        assert_eq!(agents[3]["total_tokens"], 20);

        // by_source: chat.subagent (310) > chat.main (152) > title.auto (100) > memory.extract (20).
        let sources = value["by_source"].as_array().unwrap();
        assert_eq!(sources.len(), 4);
        assert_eq!(sources[0]["source"], "chat.subagent");
        assert_eq!(sources[0]["calls"], 1);
        assert_eq!(sources[0]["total_tokens"], 310);
        assert_eq!(sources[1]["source"], "chat.main");
        assert_eq!(sources[1]["calls"], 2);
        assert_eq!(sources[1]["total_tokens"], 152);
        assert_eq!(sources[2]["source"], "title.auto");
        assert_eq!(sources[2]["total_tokens"], 100);
        assert_eq!(sources[3]["source"], "memory.extract");
        assert_eq!(sources[3]["total_tokens"], 20);

        // by_day: all five records fall on the same UTC+8 day.
        let days = value["by_day"].as_array().unwrap();
        assert_eq!(days.len(), 1);
        assert_eq!(days[0]["calls"], 5);
        assert_eq!(days[0]["input_tokens"], 316);
        assert_eq!(days[0]["output_tokens"], 86);
        assert_eq!(days[0]["cache_read_input_tokens"], 135);
        assert_eq!(days[0]["cache_creation_input_tokens"], 45);
        assert_eq!(days[0]["total_tokens"], 582);

        // project_id filter.
        let (status, _, body) = send(&app, get("/api/usage/overview?project_id=p1")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["totals"]["calls"], 2);
        assert_eq!(value["totals"]["total_tokens"], 460);
        assert_eq!(value["by_project"].as_array().unwrap().len(), 1);
        assert_eq!(value["by_project"][0]["project_id"], "p1");
        assert_eq!(value["by_model"][0]["model"], "model-b");
        assert_eq!(value["by_model"][0]["total_tokens"], 310);
        assert_eq!(value["by_model"][1]["model"], "model-a");
        assert_eq!(value["by_model"][1]["total_tokens"], 150);

        // unassigned=true.
        let (status, _, body) = send(&app, get("/api/usage/overview?unassigned=true")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["totals"]["calls"], 1);
        assert_eq!(value["totals"]["total_tokens"], 20);
        assert_eq!(value["by_project"].as_array().unwrap().len(), 1);
        assert!(value["by_project"][0]["project_id"].is_null());

        // source filter (dotted enum string).
        let (status, _, body) = send(&app, get("/api/usage/overview?source=title.auto")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["totals"]["calls"], 1);
        assert_eq!(value["totals"]["total_tokens"], 100);
        assert_eq!(value["by_source"].as_array().unwrap().len(), 1);
        assert_eq!(value["by_source"][0]["source"], "title.auto");

        // model filter.
        let (status, _, body) = send(&app, get("/api/usage/overview?model=model-a")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["totals"]["calls"], 2);
        assert_eq!(value["totals"]["total_tokens"], 250);
        assert_eq!(value["by_model"].as_array().unwrap().len(), 1);
        assert_eq!(value["by_model"][0]["model"], "model-a");

        // session_id / agent_id / agent_type filters.
        for (uri, calls, total) in [
            ("/api/usage/overview?session_id=s2", 2, 102),
            ("/api/usage/overview?agent_id=agent-1", 1, 310),
            ("/api/usage/overview?agent_type=explore", 1, 310),
        ] {
            let (status, _, body) = send(&app, get(uri)).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            let value = body_json(&body);
            assert_eq!(value["totals"]["calls"], calls, "{uri}");
            assert_eq!(value["totals"]["total_tokens"], total, "{uri}");
        }

        // Time range filter (inclusive bounds): r2 (base+1000), r3 (+2000), r4 (+3000).
        let uri = format!("/api/usage/overview?from={}&to={}", base + 1_000, base + 3_000);
        let (status, _, body) = send(&app, get(&uri)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["totals"]["calls"], 3);
        assert_eq!(value["totals"]["input_tokens"], 215);
        assert_eq!(value["totals"]["output_tokens"], 35);
        assert_eq!(value["totals"]["total_tokens"], 430);

        // Combined filters: project + source + model + session.
        let (status, _, body) = send(
            &app,
            get("/api/usage/overview?project_id=p1&source=chat.subagent&session_id=s1&model=model-b&agent_id=agent-1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["totals"]["calls"], 1);
        assert_eq!(value["totals"]["total_tokens"], 310);

        // Unknown query parameters are ignored.
        let (status, _, body) = send(&app, get("/api/usage/overview?bogus=1&unassigned=false")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body_json(&body)["totals"]["calls"], 5);

        // Filter dropdown options aggregated from records.
        let (status, _, body) = send(&app, get("/api/usage/filters")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body_json(&body),
            json!({
                "ok": true,
                "projects": [
                    {"id": "p1", "name": "Alpha"},
                    {"id": "p2", "name": "Beta"}
                ],
                "models": ["model-a", "model-b", "model-c"],
                "sources": ["chat.main", "chat.subagent", "memory.extract", "title.auto"],
                "agents": [
                    {"id": "agent-1", "type": "explore"},
                    {"id": "main", "type": "main"},
                    {"id": "memory-extractor", "type": "memory-extractor"}
                ]
            })
        );
    }

    #[tokio::test]
    async fn records_pagination_filters_and_validation() {
        let dir = TempDir::new("usage-api-records");
        let base = base_ts();
        let app = crate::web::router(state_with_records(&dir, &fixture(base)));

        // Default page: 5 newest-first records, limit 50, full fields.
        let (status, headers, body) = send(&app, get("/api/usage/records")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(header_str(&headers, header::CONTENT_TYPE).contains("application/json"));
        let value = body_json(&body);
        assert_eq!(value["ok"], true);
        assert_eq!(value["total"], 5);
        assert_eq!(value["offset"], 0);
        assert_eq!(value["limit"], 50);
        let items = value["items"].as_array().unwrap();
        assert_eq!(items.len(), 5);
        assert_eq!(
            items.iter().map(|item| item["id"].as_str().unwrap()).collect::<Vec<_>>(),
            vec!["r5", "r4", "r3", "r2", "r1"],
            "ts_ms descending"
        );
        assert_eq!(items[0]["ts_ms"], base + 4_000);
        assert_eq!(items[0]["source"], "chat.main");
        assert_eq!(items[0]["model"], "model-b");
        assert_eq!(items[0]["provider"], "openai");
        assert_eq!(items[0]["project_name"], "Beta");
        assert_eq!(items[0]["turn"], 1);
        assert!(items[0].get("requested_model").is_some());
        assert_eq!(items[3]["agent_id"], "agent-1");
        assert_eq!(items[3]["agent_type"], "explore");
        assert_eq!(items[3]["parent_agent_id"], "main");
        assert_eq!(items[3]["task_id"], "agent-1");
        assert_eq!(items[3]["source"], "chat.subagent");
        assert!(items[1]["project_id"].is_null());

        // Pagination: offset/limit do not alter total.
        let (status, _, body) = send(&app, get("/api/usage/records?limit=2&offset=1")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["total"], 5);
        assert_eq!(value["offset"], 1);
        assert_eq!(value["limit"], 2);
        let ids: Vec<&str> = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["r4", "r3"]);

        // Offset past the end yields an empty page with the original total.
        let (_, _, body) = send(&app, get("/api/usage/records?offset=99")).await;
        let value = body_json(&body);
        assert_eq!(value["total"], 5);
        assert_eq!(value["items"], json!([]));

        // limit > 500 clamps to 500; limit=500 keeps records.
        let (_, _, body) = send(&app, get("/api/usage/records?limit=9999")).await;
        let value = body_json(&body);
        assert_eq!(value["limit"], 500);
        assert_eq!(value["total"], 5);
        assert_eq!(value["items"].as_array().unwrap().len(), 5);

        // Filters on records: project / unassigned / source / model / session / time range.
        let cases: &[(&str, Vec<&str>)] = &[
            ("project_id=p1", vec!["r2", "r1"]),
            ("project_id=p2", vec!["r5", "r3"]),
            ("unassigned=true", vec!["r4"]),
            ("project_id=p1&unassigned=true", vec!["r4"]),
            ("source=chat.main", vec!["r5", "r1"]),
            ("source=memory.extract", vec!["r4"]),
            ("model=model-b", vec!["r5", "r2"]),
            ("session_id=s1&agent_type=explore", vec!["r2"]),
            ("agent_id=main&model=model-a", vec!["r3", "r1"]),
        ];
        for (query, expected) in cases {
            let uri = format!("/api/usage/records?{query}");
            let (status, _, body) = send(&app, get(&uri)).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            let value = body_json(&body);
            let ids: Vec<&str> = value["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["id"].as_str().unwrap())
                .collect();
            assert_eq!(&ids, expected, "{uri}");
            assert_eq!(value["total"], expected.len(), "{uri}");
        }
        let range_uri = format!("/api/usage/records?from={}&to={}", base + 1_000, base + 3_000);
        let (_, _, body) = send(&app, get(&range_uri)).await;
        let value = body_json(&body);
        let ids: Vec<&str> = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["r4", "r3", "r2"]);

        // Project filter combined with source across history (p1 + chat.main → r1 only).
        let (_, _, body) = send(&app, get("/api/usage/records?project_id=p1&source=chat.main&limit=10")).await;
        let value = body_json(&body);
        assert_eq!(value["total"], 1);
        assert_eq!(value["items"][0]["id"], "r1");

        // Validation failures -> 400 JSON with an `error` message.
        for uri in [
            "/api/usage/records?limit=0",
            "/api/usage/records?limit=abc",
            "/api/usage/records?limit=-1",
            "/api/usage/records?offset=-1",
            "/api/usage/records?offset=abc",
            "/api/usage/records?from=abc",
            "/api/usage/records?to=abc",
            "/api/usage/records?from=2000&to=1000",
            "/api/usage/records?source=bogus",
            "/api/usage/records?unassigned=maybe",
            "/api/usage/overview?source=bogus",
            "/api/usage/overview?from=abc",
            "/api/usage/overview?to=abc",
            "/api/usage/overview?from=2000&to=1000",
            "/api/usage/overview?unassigned=maybe",
            "/api/usage/export.csv?source=bogus",
            "/api/usage/export.csv?from=500&to=100",
        ] {
            let (status, headers, body) = send(&app, get(uri)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert!(
                header_str(&headers, header::CONTENT_TYPE).contains("application/json"),
                "{uri}: {}",
                header_str(&headers, header::CONTENT_TYPE)
            );
            let value = body_json(&body);
            assert_eq!(value["ok"], false, "{uri}");
            assert!(value["error"].as_str().is_some_and(|err| !err.is_empty()), "{uri}: {body}");
        }
    }

    #[tokio::test]
    async fn csv_export_headers_body_and_filtering() {
        let dir = TempDir::new("usage-api-csv");
        let base = base_ts();
        let app = crate::web::router(state_with_records(&dir, &fixture(base)));

        let (status, headers, body) = send(&app, get("/api/usage/export.csv")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(header_str(&headers, header::CONTENT_TYPE), "text/csv; charset=utf-8");
        assert_eq!(
            header_str(&headers, header::CONTENT_DISPOSITION),
            "attachment; filename=\"usage.csv\""
        );
        let body = body.strip_prefix('\u{feff}').expect("CSV export starts with a UTF-8 BOM").to_string();
        let lines: Vec<&str> = body.split("\r\n").collect();
        assert_eq!(lines[0], CSV_HEADER, "first line is the CSV header");
        assert_eq!(lines.last(), Some(&""), "CRLF terminated rows");
        assert_eq!(lines.len(), 7, "header + 5 rows + trailing empty");
        // Newest first (r5 … r1); fields follow CSV_HEADER order.
        let row5: Vec<&str> = lines[1].split(',').collect();
        assert_eq!(row5[0], (base + 4_000).to_string());
        assert_eq!(row5[1], "Beta");
        assert_eq!(row5[2], "Session Two");
        assert_eq!(row5[3], "main");
        assert_eq!(row5[4], "main");
        assert_eq!(row5[5], "chat.main");
        assert_eq!(row5[6], "model-b");
        assert_eq!(row5[7], "openai");
        assert_eq!(row5[8], "r1");
        assert_eq!(row5[9], "1");
        assert_eq!(row5[14], "2");
        let row4: Vec<&str> = lines[2].split(',').collect();
        assert_eq!(row4[1], "");
        assert_eq!(row4[2], "");
        assert_eq!(row4[3], "memory-extractor");
        assert_eq!(row4[5], "memory.extract");
        assert_eq!(row4[14], "20");
        let row1: Vec<&str> = lines[5].split(',').collect();
        assert_eq!(row1[0], base.to_string());
        assert_eq!(row1[6], "model-a");
        assert_eq!(row1[14], "150");

        // Filters apply to CSV export too.
        let (status, _, body) = send(&app, get("/api/usage/export.csv?project_id=p1")).await;
        assert_eq!(status, StatusCode::OK);
        let lines: Vec<&str> = body.split("\r\n").collect();
        assert_eq!(lines.len(), 4, "header + r2 + r1 + trailing");
        assert!(lines[1].starts_with(&format!("{},", base + 1_000)));
        assert!(lines[2].starts_with(&format!("{},", base)));

        let (status, _, body) = send(&app, get("/api/usage/export.csv?unassigned=true")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.split("\r\n").filter(|line| !line.is_empty()).count(), 2);

        let (status, _, body) = send(&app, get("/api/usage/export.csv?source=chat.subagent&model=model-b")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.split("\r\n").filter(|line| !line.is_empty()).count(), 2);
        assert!(body.contains("agent-1,explore,chat.subagent,model-b"));
    }

    #[tokio::test]
    async fn overview_filters_records_and_csv_prefer_current_names_and_fall_back_to_snapshots() {
        let dir = TempDir::new("usage-api-current-names");
        let state = make_state(&dir);
        let cwd = dir.path().to_string_lossy().into_owned();
        let project = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Current Project".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap();
        let project_id = project.id.clone();

        let session_id = "live-session-1";
        let meta = crate::session_meta::SessionMeta::fresh(session_id, "Current Session", cwd.clone())
            .with_project_id(Some(project_id.clone()));
        crate::session_meta::save(&state.session_dir, &meta).unwrap();

        // The persisted record carries stale name snapshots.
        let usage_meta = crate::usage::UsageMeta {
            store: Arc::clone(&state.usage),
            source: UsageSource::ChatMain,
            actor_id: None,
            project_id: Some(project_id.clone()),
            project_name: Some("Old Project".into()),
            session_id: Some(session_id.into()),
            session_title: Some("Old Session".into()),
            run_id: Some("run-1".into()),
            agent_id: Some("main".into()),
            agent_type: Some("main".into()),
            parent_agent_id: None,
            task_id: None,
            turn: Some(1),
            requested_model: "model-a".into(),
            provider_hint: None,
        };
        state.usage.record(
            &usage_meta,
            "model-a",
            "anthropic",
            &crate::core::events::UsageTotals {
                input_tokens: 100,
                output_tokens: 50,
                cache_read_input_tokens: 0,
                cache_creation_input_tokens: 0,
            },
        );
        // A transcript-only session (no meta) still counts as existing and keeps its snapshot.
        crate::session::save_session(
            &state.session_dir,
            "transcript-only",
            &[anthropic::types::messages::MessageParam::user("hello")],
        )
        .unwrap();
        let mut transcript_meta = usage_meta.clone();
        transcript_meta.project_id = Some(project_id.clone());
        transcript_meta.project_name = Some("Old Project".into());
        transcript_meta.session_id = Some("transcript-only".into());
        transcript_meta.session_title = Some("Transcript Snapshot".into());
        state.usage.record(
            &transcript_meta,
            "model-a",
            "anthropic",
            &crate::core::events::UsageTotals {
                input_tokens: 1,
                output_tokens: 1,
                cache_read_input_tokens: 0,
                cache_creation_input_tokens: 0,
            },
        );

        let app = crate::web::router(Arc::clone(&state));

        // 1) Live project + session: current names override snapshots everywhere.
        let (status, _, body) = send(&app, get("/api/usage/overview")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["by_project"][0]["project_name"], "Current Project");
        let sessions = value["by_session"].as_array().unwrap();
        let live_session = sessions.iter().find(|s| s["session_id"] == session_id).unwrap();
        assert_eq!(live_session["session_title"], "Current Session");
        let transcript_session = sessions.iter().find(|s| s["session_id"] == "transcript-only").unwrap();
        assert_eq!(transcript_session["session_title"], "Transcript Snapshot");

        let (status, _, body) = send(&app, get("/api/usage/filters")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["projects"], json!([{"id": project_id, "name": "Current Project"}]));

        let (status, _, body) = send(&app, get("/api/usage/records")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        let live = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] != json!(null) && item["session_id"] == session_id)
            .unwrap();
        assert_eq!(live["project_name"], "Current Project");
        assert_eq!(live["session_title"], "Current Session");
        assert_eq!(live["project_exists"], true);
        assert_eq!(live["session_exists"], true);
        let transcript_only = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["session_id"] == "transcript-only")
            .unwrap();
        assert_eq!(transcript_only["session_title"], "Transcript Snapshot");
        assert_eq!(transcript_only["session_exists"], true);
        assert_eq!(transcript_only["project_exists"], true);

        // The persisted UsageRecord itself has no derived existence fields.
        let persisted: Value = serde_json::to_value(&state.usage.query(&UsageFilter::default(), 0, 10).items[0]).unwrap();
        assert!(persisted.get("session_exists").is_none());
        assert!(persisted.get("project_exists").is_none());

        let (status, _, body) = send(&app, get("/api/usage/export.csv")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.starts_with('\u{feff}'));
        assert!(body.contains("Current Project"), "{body}");
        assert!(body.contains("Current Session"), "{body}");

        // 2) Renaming the project / session is reflected immediately.
        state
            .projects
            .update(
                &project_id,
                &crate::projects::ProjectPatch {
                    name: Some("Renamed Project".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut renamed_meta = crate::session_meta::load(&state.session_dir, session_id).unwrap();
        renamed_meta.title = "Renamed Session".into();
        crate::session_meta::save(&state.session_dir, &renamed_meta).unwrap();

        let (_, _, body) = send(&app, get("/api/usage/overview")).await;
        let value = body_json(&body);
        assert_eq!(value["by_project"][0]["project_name"], "Renamed Project");
        let live = value["by_session"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["session_id"] == session_id)
            .unwrap();
        assert_eq!(live["session_title"], "Renamed Session");
        let (_, _, body) = send(&app, get("/api/usage/filters")).await;
        assert_eq!(body_json(&body)["projects"][0]["name"], "Renamed Project");
        let (_, _, body) = send(&app, get("/api/usage/records")).await;
        let value = body_json(&body);
        let live = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["session_id"] == session_id)
            .unwrap();
        assert_eq!(live["project_name"], "Renamed Project");
        assert_eq!(live["session_title"], "Renamed Session");

        // 3) Deleting the session meta: title falls back to snapshot, session_exists=false,
        //    while the project is still live.
        std::fs::remove_file(crate::session_meta::meta_path(&state.session_dir, session_id)).unwrap();
        let (_, _, body) = send(&app, get("/api/usage/records")).await;
        let value = body_json(&body);
        let live = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["session_id"] == session_id)
            .unwrap();
        assert_eq!(live["session_title"], "Old Session", "deleted session falls back to snapshot");
        assert_eq!(live["session_exists"], false);
        assert_eq!(live["project_exists"], true);
        assert_eq!(live["project_name"], "Renamed Project");

        // 4) Deleting the project: project name falls back to snapshot, project_exists=false.
        //    Remove the other session too so only deleted targets remain.
        std::fs::remove_file(crate::session::transcript_path(&state.session_dir, "transcript-only").unwrap()).unwrap();
        state.projects.delete(&project_id).unwrap();
        let (status, _, body) = send(&app, get("/api/usage/overview")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["by_project"][0]["project_name"], "Old Project");
        let live = value["by_session"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["session_id"] == session_id)
            .unwrap();
        assert_eq!(live["session_title"], "Old Session");

        let (_, _, body) = send(&app, get("/api/usage/filters")).await;
        let value = body_json(&body);
        assert!(
            value["projects"]
                .as_array()
                .unwrap()
                .iter()
                .all(|project| project["name"] == "Old Project"),
            "{value}"
        );

        let (_, _, body) = send(&app, get("/api/usage/records")).await;
        let value = body_json(&body);
        for item in value["items"].as_array().unwrap() {
            assert_eq!(item["project_name"], "Old Project", "{item}");
            assert_eq!(item["project_exists"], false, "{item}");
            assert_eq!(item["session_exists"], false, "{item}");
        }
        let (_, _, body) = send(&app, get("/api/usage/export.csv")).await;
        assert!(body.starts_with('\u{feff}'));
        assert!(body.contains("Old Project"), "{body}");
        assert!(body.contains("Old Session"), "{body}");
    }

    #[tokio::test]
    async fn overview_rows_expose_existence_totals_and_latest_session_project() {
        let dir = TempDir::new("usage-api-flags");
        let state = make_state(&dir);
        let cwd = dir.path().to_string_lossy().into_owned();
        let project = |name: &str| {
            state
                .projects
                .create(&crate::projects::ProjectInput {
                    name: name.into(),
                    description: None,
                    color: None,
                    cwd: Some(cwd.clone()),
                    scope: None,
                })
                .unwrap()
                .id
        };
        let p1 = project("Project One");
        let p2 = project("Project Two");
        let live_session = "usage-live-session";
        let live_meta =
            crate::session_meta::SessionMeta::fresh(live_session, "Live Session", cwd.clone())
                .with_project_id(Some(p2.clone()));
        crate::session_meta::save(&state.session_dir, &live_meta).unwrap();
        drop(state);

        let base = base_ts();
        let mut records = Vec::new();
        // Same session attributed first to p1, then (newer) to p2.
        let mut r1 = base_record(base);
        r1.id = "r1".into();
        r1.project_id = Some(p1.clone());
        r1.project_name = Some("Project One".into());
        r1.session_id = Some(live_session.into());
        r1.session_title = Some("Old title".into());
        records.push(r1);
        let mut r2 = base_record(base + 1_000);
        r2.id = "r2".into();
        r2.project_id = Some(p2.clone());
        r2.project_name = Some("Project Two".into());
        r2.session_id = Some(live_session.into());
        r2.session_title = Some("Live Session".into());
        records.push(r2);
        // Deleted session (no meta/transcript) whose project still exists.
        let mut r3 = base_record(base + 2_000);
        r3.id = "r3".into();
        r3.project_id = Some(p1.clone());
        r3.project_name = Some("Project One".into());
        r3.session_id = Some("deleted-session".into());
        r3.session_title = Some("Deleted Snapshot".into());
        r3.agent_id = Some("agent-x".into());
        r3.agent_type = Some("explore".into());
        records.push(r3);
        // Record whose project and session are both gone.
        let mut r4 = base_record(base + 3_000);
        r4.id = "r4".into();
        r4.project_id = Some("gone-project".into());
        r4.project_name = Some("Gone Project".into());
        r4.session_id = Some("gone-session".into());
        r4.session_title = Some("Gone Session".into());
        r4.agent_id = Some("gone-agent".into());
        r4.agent_type = Some("explore".into());
        records.push(r4);
        // Unassigned record (null session/project bucket).
        let mut r5 = base_record(base + 4_000);
        r5.id = "r5".into();
        r5.project_id = None;
        r5.project_name = None;
        r5.session_id = None;
        r5.session_title = None;
        r5.agent_id = Some("memory-extractor".into());
        r5.agent_type = Some("memory-extractor".into());
        records.push(r5);
        seed_records(&dir.path().join("sessions"), &records);
        let state = make_state(&dir);

        let app = crate::web::router(Arc::clone(&state));
        let (status, _, body) = send(&app, get("/api/usage/overview")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        assert_eq!(value["ok"], true);
        assert_eq!(value["by_session_total"], 4, "{value}");
        assert_eq!(value["by_agent_total"], 4, "{value}");

        // by_project rows carry project_exists.
        let projects = value["by_project"].as_array().unwrap();
        let row_p1 = projects.iter().find(|row| row["project_id"] == p1.as_str()).unwrap();
        assert_eq!(row_p1["project_exists"], true, "{row_p1}");
        let row_p2 = projects.iter().find(|row| row["project_id"] == p2.as_str()).unwrap();
        assert_eq!(row_p2["project_exists"], true, "{row_p2}");
        let row_gone = projects
            .iter()
            .find(|row| row["project_id"] == "gone-project")
            .unwrap();
        assert_eq!(row_gone["project_exists"], false, "{row_gone}");
        let row_null = projects.iter().find(|row| row["project_id"].is_null()).unwrap();
        assert_eq!(row_null["project_exists"], false, "{row_null}");

        // by_session: newest record attribution (p2, not the earliest p1), live names and flags.
        let sessions = value["by_session"].as_array().unwrap();
        let live = sessions
            .iter()
            .find(|row| row["session_id"] == live_session)
            .unwrap();
        assert_eq!(live["project_id"], p2, "newest record attribution wins: {live}");
        assert_eq!(live["session_title"], "Live Session", "{live}");
        assert_eq!(live["session_exists"], true, "{live}");
        assert_eq!(live["project_exists"], true, "{live}");
        let deleted = sessions
            .iter()
            .find(|row| row["session_id"] == "deleted-session")
            .unwrap();
        assert_eq!(deleted["session_exists"], false, "{deleted}");
        assert_eq!(deleted["project_exists"], true, "{deleted}");
        let gone = sessions
            .iter()
            .find(|row| row["session_id"] == "gone-session")
            .unwrap();
        assert_eq!(gone["session_exists"], false, "{gone}");
        assert_eq!(gone["project_exists"], false, "{gone}");
        let null_session = sessions.iter().find(|row| row["session_id"].is_null()).unwrap();
        assert_eq!(null_session["session_exists"], false, "{null_session}");
        assert_eq!(null_session["project_exists"], false, "{null_session}");

        // by_agent rows also carry both existence flags.
        let agents = value["by_agent"].as_array().unwrap();
        let main_agent = agents
            .iter()
            .find(|row| row["agent_id"] == "main" && row["session_id"] == live_session)
            .unwrap();
        assert_eq!(main_agent["session_exists"], true, "{main_agent}");
        assert_eq!(main_agent["project_exists"], true, "{main_agent}");
        let gone_agent = agents.iter().find(|row| row["agent_id"] == "gone-agent").unwrap();
        assert_eq!(gone_agent["session_exists"], false, "{gone_agent}");
        assert_eq!(gone_agent["project_exists"], false, "{gone_agent}");

        // Delete the live session meta and project p2 -> flags flip to false while the
        // latest ledger attribution (p2) is still reported so the UI can mark it deleted.
        std::fs::remove_file(crate::session_meta::meta_path(&state.session_dir, live_session)).unwrap();
        state.projects.delete(&p2).unwrap();
        let (_, _, body) = send(&app, get("/api/usage/overview")).await;
        let value = body_json(&body);
        let live = value["by_session"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["session_id"] == live_session)
            .unwrap();
        assert_eq!(live["project_id"], p2, "{live}");
        assert_eq!(live["session_exists"], false, "{live}");
        assert_eq!(live["project_exists"], false, "{live}");
        let row_p2 = value["by_project"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["project_id"] == p2.as_str())
            .unwrap();
        assert_eq!(row_p2["project_exists"], false, "{row_p2}");
    }

    #[tokio::test]
    async fn overview_reports_true_group_totals_beyond_top_100_cap() {
        let dir = TempDir::new("usage-api-totals-cap");
        let base = base_ts();
        let mut records = Vec::new();
        for index in 0..105u64 {
            let mut record = base_record(base + index);
            record.id = format!("cap-{index}");
            record.session_id = Some(format!("cap-session-{index}"));
            record.session_title = Some(format!("Cap Session {index}"));
            record.agent_id = Some(format!("cap-agent-{index}"));
            record.agent_type = Some("explore".into());
            records.push(record);
        }
        let app = crate::web::router(state_with_records(&dir, &records));
        let (status, _, body) = send(&app, get("/api/usage/overview")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value = body_json(&body);
        let sessions = value["by_session"].as_array().unwrap();
        let agents = value["by_agent"].as_array().unwrap();
        assert_eq!(sessions.len(), crate::usage::TOP_GROUP_LIMIT, "rows stay capped");
        assert_eq!(agents.len(), crate::usage::TOP_GROUP_LIMIT, "rows stay capped");
        assert_eq!(value["by_session_total"], 105, "{value}");
        assert_eq!(value["by_agent_total"], 105, "{value}");
        let totals: Vec<u64> = sessions
            .iter()
            .map(|row| row["total_tokens"].as_u64().unwrap())
            .collect();
        assert!(totals.windows(2).all(|pair| pair[0] >= pair[1]), "rows sorted by tokens desc");
        let agent_totals: Vec<u64> = agents
            .iter()
            .map(|row| row["total_tokens"].as_u64().unwrap())
            .collect();
        assert!(
            agent_totals.windows(2).all(|pair| pair[0] >= pair[1]),
            "agent rows sorted by tokens desc"
        );
    }

    #[tokio::test]
    async fn usage_endpoints_reject_invalid_and_conflicting_scope_identifiers() {
        let dir = TempDir::new("usage-scope-validation");
        let state = state_with_records(&dir, &fixture(base_ts()));
        let mut meta = session_meta::SessionMeta::fresh(
            "s2",
            "Session Two",
            dir.path().to_string_lossy().into_owned(),
        );
        meta.project_id = Some("p2".into());
        session_meta::save(&state.session_dir, &meta).unwrap();
        let app = crate::web::router(state);

        for (uri, expected) in [
            ("/api/usage/overview?project_id=../evil", StatusCode::BAD_REQUEST),
            ("/api/usage/overview?project_id=no-such-project", StatusCode::BAD_REQUEST),
            ("/api/usage/records?session_id=bad%20id", StatusCode::BAD_REQUEST),
            ("/api/usage/export.csv?project_id=no-such-project", StatusCode::BAD_REQUEST),
            ("/api/usage/overview?project_id=p1&session_id=s2", StatusCode::FORBIDDEN),
            ("/api/usage/records?project_id=p1&session_id=s2", StatusCode::FORBIDDEN),
            ("/api/usage/export.csv?project_id=p1&session_id=s2", StatusCode::FORBIDDEN),
        ] {
            let (status, _, body) = send(&app, get(uri)).await;
            assert_eq!(status, expected, "{uri}: {body}");
            assert_eq!(body_json(&body)["ok"], false, "{uri}: {body}");
        }
        for uri in [
            "/api/usage/overview?project_id=p2",
            "/api/usage/records?project_id=p2&session_id=s2",
            "/api/usage/export.csv?project_id=p2",
            "/api/usage/overview?session_id=s2",
        ] {
            let (status, _, body) = send(&app, get(uri)).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        }
    }
}
