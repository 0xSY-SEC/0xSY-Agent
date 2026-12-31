//! 日志中心 HTTP + SSE 接口（`/api/logs*`）。
//!
//! * `GET /api/logs` — 查询列表。参数：`project_id`、`session_id`、`task_id`、`category`
//!   (`asset|pentest|model|system`)、`level` (`debug|info|warn|error`)、`event`、`q`
//!   （大小写不敏感匹配 `message` 与 `detail`）、`since`/`until`（毫秒时间戳，含边界）、
//!   `offset`、`limit`（默认 100，上限 1000）。返回
//!   `{items, total, offset, limit, has_more}`，按时间倒序。
//! * `GET /api/logs/facets` — 返回 `{categories, levels, events}`（支持与列表相同的筛选参数）。
//! * `GET /api/logs/export` — 按当前筛选条件导出 JSONL 文件流（`Content-Type:
//!   application/x-ndjson`，`Content-Disposition: attachment`）；导出前再次应用敏感信息遮盖。
//! * `DELETE /api/logs` — 清空。必须带 `project_id`、`session_id` 或 `all=true`，否则 `400`；
//!   `all=true` 不能与 `project_id`/`session_id` 同时使用。返回 `{ok, deleted}`。
//! * `GET /api/logs/stream` — SSE 实时流：首帧 `{"type":"hello"}`，新日志为
//!   `{"type":"log","record":{...}}`，清空为 `{"type":"clear"}`；按与列表相同的筛选/归属
//!   条件在服务端过滤。
//!
//! 归属校验：`project_id` 必须存在（否则 `400`）；`session_id` 必须格式合法（否则 `400`）；
//! 同时提供时，会话必须属于该项目（否则 `403`）。列表/流/导出严格按给定项目/会话过滤；
//! 不带项目/会话范围的查询只返回系统类日志、未归属日志以及属于当前存在项目的日志
//! （已删除/不存在项目的孤立日志不会出现在无范围查询中）。

use crate::logs::{
    LogCategory, LogFilter, LogLevel, LogRecord, LogStoreEvent, record_matches, sanitize_record,
};
use crate::web::WebState;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tokio::sync::mpsc::error::TrySendError;
use tokio_stream::wrappers::ReceiverStream;

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1_000;
const STREAM_OUT_CAP: usize = 256;

/// 日志中心路由。
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/logs", get(list_logs).delete(clear_logs))
        .route("/api/logs/facets", get(log_facets))
        .route("/api/logs/export", get(export_logs))
        .route("/api/logs/stream", get(stream_logs))
}

pub(crate) fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

pub(crate) fn clean_query(query: &HashMap<String, String>, key: &str) -> Option<String> {
    query
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(crate) fn parse_usize_query(query: &HashMap<String, String>, key: &str) -> Result<Option<usize>, String> {
    match clean_query(query, key) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<usize>()
            .map(Some)
            .map_err(|_| format!("invalid `{key}` `{raw}` (expected a non-negative integer)")),
    }
}

pub(crate) fn parse_u64_query(query: &HashMap<String, String>, key: &str) -> Result<Option<u64>, String> {
    match clean_query(query, key) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("invalid `{key}` `{raw}` (expected a millisecond timestamp)")),
    }
}

fn parse_bool_query(query: &HashMap<String, String>, key: &str) -> Result<bool, String> {
    match clean_query(query, key) {
        None => Ok(false),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            _ => Err(format!("invalid `{key}` `{raw}` (expected `true` or `false`)")),
        },
    }
}

/// 校验并规范化归属范围参数：项目必须存在、会话格式合法、同时提供时会话必须属于该项目。
#[derive(Debug, Clone)]
pub(crate) struct ScopeOwner {
    pub(crate) project_id: Option<String>,
    pub(crate) session_id: Option<String>,
    pub(crate) task_id: Option<String>,
}

pub(crate) fn validate_log_owner(
    state: &WebState,
    query: &HashMap<String, String>,
) -> Result<ScopeOwner, Response> {
    let project_id = clean_query(query, "project_id");
    let session_id = clean_query(query, "session_id");
    if let Some(pid) = project_id.as_deref()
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
    if let (Some(pid), Some(sid)) = (project_id.as_deref(), session_id.as_deref()) {
        let owner = state
            .projects
            .project_for_session(&state.session_dir, sid);
        match owner.as_deref() {
            Some(sp) if sp == pid => {}
            Some(sp) => {
                return Err(json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` belongs to project `{sp}`, not `{pid}`"),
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
    Ok(ScopeOwner {
        project_id,
        session_id,
        task_id: clean_query(query, "task_id"),
    })
}

fn parse_filter(
    state: &WebState,
    query: &HashMap<String, String>,
) -> Result<(LogFilter, ScopeOwner), Response> {
    let owner = validate_log_owner(state, query)?;
    let category = match clean_query(query, "category") {
        None => None,
        Some(raw) => Some(LogCategory::parse(&raw).ok_or_else(|| {
            json_error(
                StatusCode::BAD_REQUEST,
                format!(
                    "invalid `category` `{raw}` (expected one of: asset, pentest, model, system)"
                ),
            )
        })?),
    };
    let level = match clean_query(query, "level") {
        None => None,
        Some(raw) => Some(LogLevel::parse(&raw).ok_or_else(|| {
            json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid `level` `{raw}` (expected one of: debug, info, warn, error)"),
            )
        })?),
    };
    let since = parse_u64_query(query, "since")
        .map_err(|err| json_error(StatusCode::BAD_REQUEST, err))?;
    let until = parse_u64_query(query, "until")
        .map_err(|err| json_error(StatusCode::BAD_REQUEST, err))?;
    if let (Some(since), Some(until)) = (since, until)
        && since > until
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "`since` must be less than or equal to `until`",
        ));
    }
    let filter = LogFilter {
        project_id: owner.project_id.clone(),
        session_id: owner.session_id.clone(),
        task_id: owner.task_id.clone(),
        category,
        level,
        event: clean_query(query, "event"),
        q: clean_query(query, "q"),
        since,
        until,
    };
    Ok((filter, owner))
}

/// 无项目/会话范围时的可见性：系统类日志始终可见；带项目归属的日志只在其项目仍存在时
/// 可见；无项目归属的日志（CLI/未归属操作）属于当前本机用户，可见。
pub(crate) fn record_visible_for_owner(state: &WebState, owner: &ScopeOwner, record: &LogRecord) -> bool {
    if owner.project_id.is_some() || owner.session_id.is_some() {
        return true;
    }
    if record.category == LogCategory::System {
        return true;
    }
    match record.project_id.as_deref() {
        Some(pid) => state.projects.get(pid).is_some(),
        None => true,
    }
}

async fn list_logs(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (filter, owner) = match parse_filter(&state, &query) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    let offset = match parse_usize_query(&query, "offset") {
        Ok(value) => value.unwrap_or(0),
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let limit = match parse_usize_query(&query, "limit") {
        Ok(value) => value.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let include = |record: &LogRecord| record_visible_for_owner(&state, &owner, record);
    let page = state.logs.query(&filter, offset, limit, Some(&include));
    let has_more = offset.saturating_add(page.items.len()) < page.total;
    Json(json!({
        "items": page.items,
        "total": page.total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
    }))
    .into_response()
}

async fn log_facets(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (filter, owner) = match parse_filter(&state, &query) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    let include = |record: &LogRecord| record_visible_for_owner(&state, &owner, record);
    let events = state.logs.events(&filter, Some(&include));
    Json(json!({
        "categories": LogCategory::ALL.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
        "levels": LogLevel::ALL.iter().map(|l| l.as_str()).collect::<Vec<_>>(),
        "events": events,
    }))
    .into_response()
}

pub(crate) fn export_filename(prefix: &str, now_ms: u64) -> String {
    let day_ms = 86_400_000u64;
    let secs_of_day = (now_ms % day_ms) / 1000;
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    format!(
        "{prefix}-{}-{:02}{:02}{:02}.jsonl",
        crate::logs::utc_date_string(now_ms),
        hh,
        mm,
        ss
    )
}

async fn export_logs(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (filter, owner) = match parse_filter(&state, &query) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    let include = |record: &LogRecord| record_visible_for_owner(&state, &owner, record);
    let records = state.logs.export(&filter, Some(&include));
    let mut body = String::new();
    for mut record in records {
        // Defensive re-sanitization on export (records are already sanitized at write time).
        sanitize_record(&mut record);
        if let Ok(line) = serde_json::to_string(&record) {
            body.push_str(&line);
            body.push('\n');
        }
    }
    let filename = export_filename("logs", crate::logs::now_unix_ms());
    let mut response = Response::new(axum::body::Body::from(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson; charset=utf-8"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        response.headers_mut().insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

async fn clear_logs(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let all = match parse_bool_query(&query, "all") {
        Ok(value) => value,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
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
            "refusing to delete all logs: specify `project_id` or `session_id`, or pass `all=true` to confirm",
        );
    }
    if let Err(resp) = validate_log_owner(&state, &query) {
        return resp;
    }
    let store = Arc::clone(&state.logs);
    let deleted = tokio::task::spawn_blocking(move || {
        store.clear(all, project_id.as_deref(), session_id.as_deref())
    })
    .await
    .unwrap_or(0);
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

async fn stream_logs(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (filter, owner) = match parse_filter(&state, &query) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    let rx = state.logs.subscribe();
    let (out_tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(STREAM_OUT_CAP);
    tokio::spawn(forward_log_events(Arc::clone(&state), rx, out_tx, filter, owner));
    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn send_log_frame(out_tx: &mpsc::Sender<Result<Event, Infallible>>, value: Value) -> bool {
    if out_tx.is_closed() {
        return false;
    }
    let Ok(text) = serde_json::to_string(&value) else { return true };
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

/// 一次清空是否与当前订阅范围有交集。`all` 始终有交集；订阅未限定项目/会话时可见日志
/// 覆盖所有现有项目，任何范围内的清空都会改变其列表，因此也视为有交集。限定范围时按
/// 项目/会话约束求交集，并用会话归属判断跨项目/会话的约束是否可能同时成立。
fn clear_intersects_scope(
    state: &WebState,
    filter: &LogFilter,
    clear_project: Option<&str>,
    clear_session: Option<&str>,
    all: bool,
) -> bool {
    if all {
        return true;
    }
    let sub_project = filter.project_id.as_deref();
    let sub_session = filter.session_id.as_deref();
    if let (Some(sp), Some(cp)) = (sub_project, clear_project)
        && sp != cp
    {
        return false;
    }
    if let (Some(ss), Some(cs)) = (sub_session, clear_session)
        && ss != cs
    {
        return false;
    }
    if let (Some(sp), Some(cs)) = (sub_project, clear_session)
        && let Some(owner) = state.projects.project_for_session(&state.session_dir, cs)
        && owner != sp
    {
        return false;
    }
    if let (Some(cp), Some(ss)) = (clear_project, sub_session)
        && let Some(owner) = state.projects.project_for_session(&state.session_dir, ss)
        && owner != cp
    {
        return false;
    }
    true
}

async fn forward_log_events(
    state: Arc<WebState>,
    mut rx: broadcast::Receiver<LogStoreEvent>,
    out_tx: mpsc::Sender<Result<Event, Infallible>>,
    filter: LogFilter,
    owner: ScopeOwner,
) {
    if !send_log_frame(&out_tx, json!({ "type": "hello" })).await {
        return;
    }
    loop {
        tokio::select! {
            biased;
            _ = out_tx.closed() => return,
            result = rx.recv() => match result {
                Ok(LogStoreEvent::New(record)) => {
                    if record_matches(&record, &filter)
                        && record_visible_for_owner(&state, &owner, &record)
                        && !send_log_frame(&out_tx, json!({ "type": "log", "record": record })).await
                    {
                        return;
                    }
                }
                Ok(LogStoreEvent::Clear { project_id, session_id, all }) => {
                    if clear_intersects_scope(
                        &state,
                        &filter,
                        project_id.as_deref(),
                        session_id.as_deref(),
                        all,
                    ) && !send_log_frame(&out_tx, json!({ "type": "clear" })).await
                    {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::debug!(skipped, "log stream subscriber lagged");
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::logs::LogStore;
    use crate::mcp::McpManager;
    use crate::projects::ProjectInput;
    use crate::tools::ToolRegistry;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn make_state(dir: &TempDir) -> (Arc<WebState>, axum::Router, String, String) {
        let logs = Arc::new(LogStore::open(dir.path().join("logs")));
        let config = Config {
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            browser_python: Some(dir.path().join("no-python").join("bin/python")),
            ..Config::default()
        };
        let state = Arc::new(
            WebState::new(
                config,
                Arc::new(ScriptedProvider::new(vec![])),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_logs(logs),
        );
        let projects = Arc::clone(&state.projects);
        let proj_a = projects
            .create(&ProjectInput {
                name: "project-a".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap();
        let proj_b = projects
            .create(&ProjectInput {
                name: "project-b".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap();
        let app = router().with_state(Arc::clone(&state));
        (state, app, proj_a.id, proj_b.id)
    }

    fn save_session(state: &WebState, session_id: &str, project_id: &str) {
        let mut meta = crate::session_meta::SessionMeta::fresh(
            session_id,
            "test session",
            state.session_dir.to_string_lossy().into_owned(),
        );
        meta.project_id = Some(project_id.to_string());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }

    fn seed(
        state: &WebState,
        id: &str,
        time: u64,
        category: LogCategory,
        level: LogLevel,
        event: &str,
        message: &str,
        project: Option<&str>,
        session: Option<&str>,
        detail: Value,
    ) {
        let _ = state.logs.publish(LogRecord {
            id: id.to_string(),
            time,
            category,
            level,
            event: event.to_string(),
            message: message.to_string(),
            project_id: project.map(str::to_string),
            session_id: session.map(str::to_string),
            task_id: None,
            detail,
        });
    }

    async fn get_json(app: &axum::Router, uri: &str) -> (StatusCode, Value) {
        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    async fn delete_json(app: &axum::Router, uri: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method("DELETE")
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn list_filters_are_isolated_by_project_and_session() {
        let dir = TempDir::new("logs-http-list");
        let (state, app, proj_a, proj_b) = make_state(&dir);
        save_session(&state, "sess-a1", &proj_a);
        save_session(&state, "sess-b1", &proj_b);
        let t = 1_700_000_000_000u64;
        seed(
            &state,
            "a1",
            t,
            LogCategory::Pentest,
            LogLevel::Info,
            "source_query",
            "来源 fofa 查询 alpha 完成",
            Some(&proj_a),
            Some("sess-a1"),
            json!({"source": "fofa", "query": "needle-detail-alpha"}),
        );
        seed(
            &state,
            "b1",
            t + 10,
            LogCategory::Model,
            LogLevel::Warn,
            "tool_call",
            "工具调用 beta 失败",
            Some(&proj_b),
            Some("sess-b1"),
            json!({"tool": "bash", "params": {"command": "curl beta"}}),
        );
        seed(
            &state,
            "sys1",
            t + 20,
            LogCategory::System,
            LogLevel::Info,
            "service_start",
            "服务启动",
            None,
            None,
            json!({"host": "127.0.0.1"}),
        );
        seed(
            &state,
            "orphan",
            t + 30,
            LogCategory::Model,
            LogLevel::Info,
            "llm_request",
            "已删除项目的日志",
            Some("deleted-project"),
            None,
            json!({}),
        );

        // Project-scoped query only returns that project's logs.
        let (st, v) = get_json(&app, &format!("/api/logs?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1, "{v}");
        assert_eq!(v["items"][0]["id"], "a1");
        assert_eq!(v["items"][0]["project_id"], proj_a.as_str());
        assert!(v["items"].as_array().unwrap().iter().all(|r| r["project_id"] != proj_b.as_str()));

        // Other project sees only its own log.
        let (st, v) = get_json(&app, &format!("/api/logs?project_id={proj_b}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["id"], "b1");

        // Session-scoped query returns only that session's logs.
        let (st, v) = get_json(&app, "/api/logs?session_id=sess-a1").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["id"], "a1");

        // Conflicting session/project pair is rejected (no cross-project leakage).
        let (st, v) = get_json(
            &app,
            &format!("/api/logs?project_id={proj_a}&session_id=sess-b1"),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        // Matching pair succeeds.
        let (st, v) = get_json(
            &app,
            &format!("/api/logs?project_id={proj_a}&session_id=sess-a1"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1);
        // Unknown project / invalid session id are rejected.
        let (st, _) = get_json(&app, "/api/logs?project_id=no-such-project").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = get_json(&app, "/api/logs?session_id=bad%20id").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Unscoped query: system + unattributed + logs of existing projects; orphan hidden.
        let (st, v) = get_json(&app, "/api/logs").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let ids: Vec<&str> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["id"].as_str())
            .collect();
        assert_eq!(v["total"], 3, "{v}");
        assert!(ids.contains(&"a1") && ids.contains(&"b1") && ids.contains(&"sys1"), "{ids:?}");
        assert!(!ids.contains(&"orphan"), "orphan project logs hidden from unscoped query");

        // Category / level / event / q / time filters + pagination.
        let (st, v) = get_json(&app, "/api/logs?category=pentest").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["id"], "a1");
        let (_, v) = get_json(&app, "/api/logs?level=warn").await;
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["id"], "b1");
        let (_, v) = get_json(&app, "/api/logs?event=tool_call").await;
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["id"], "b1");
        let (_, v) = get_json(&app, "/api/logs?q=needle-detail-alpha").await;
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["id"], "a1");
        let (_, v) = get_json(&app, "/api/logs?q=BETA").await;
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["id"], "b1");
        let (_, v) = get_json(&app, &format!("/api/logs?since={}&until={}", t + 10, t + 20)).await;
        assert_eq!(v["total"], 2);
        let (_, v) = get_json(&app, "/api/logs?limit=1&offset=1").await;
        assert_eq!(v["total"], 3);
        assert_eq!(v["items"].as_array().unwrap().len(), 1);
        assert_eq!(v["has_more"], true);
        // Invalid filter values -> 400.
        let (st, _) = get_json(&app, "/api/logs?category=bogus").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = get_json(&app, "/api/logs?level=bogus").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = get_json(&app, "/api/logs?since=10&until=5").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = get_json(&app, "/api/logs?limit=abc").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn facets_and_export_apply_filters_and_sanitization() {
        let dir = TempDir::new("logs-http-export");
        let (state, app, proj_a, _proj_b) = make_state(&dir);
        let t = 1_700_000_000_000u64;
        seed(
            &state,
            "a1",
            t,
            LogCategory::Pentest,
            LogLevel::Info,
            "source_query",
            "查询 https://x.test/?apikey=PLACEHOLDER_EXPORT_KEY 完成",
            Some(&proj_a),
            None,
            json!({"fofa_key": "PLACEHOLDER_FOFA_EXPORT_KEY", "headers": {"Authorization": "{{SECRET_8kwo3xmr}}"}}),
        );
        seed(
            &state,
            "b1",
            t + 1,
            LogCategory::Pentest,
            LogLevel::Warn,
            "scope_reject",
            "范围拒绝",
            None,
            None,
            json!({}),
        );

        let (st, facets) = get_json(&app, &format!("/api/logs/facets?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{facets}");
        assert_eq!(
            facets["categories"],
            json!(["pentest", "model", "system"])
        );
        assert_eq!(facets["levels"], json!(["debug", "info", "warn", "error"]));
        assert_eq!(facets["events"], json!(["source_query"]));

        let req = Request::builder()
            .uri(&format!("/api/logs/export?project_id={proj_a}"))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/x-ndjson; charset=utf-8")
        );
        let disposition = res
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(disposition.contains("attachment"), "{disposition}");
        assert!(disposition.contains(".jsonl"), "{disposition}");
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        let record: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(record["id"], "a1");
        assert!(!text.contains("PLACEHOLDER_EXPORT_KEY"), "{text}");
        assert!(!text.contains("PLACEHOLDER_FOFA_EXPORT_KEY"), "{text}");
        assert!(!text.contains("PLACEHOLDER_AUTH_EXPORT_KEY"), "{text}");
        assert!(text.contains("apikey=PLAC****"), "{text}");
        assert!(text.contains("\"fofa_key\":\"PLAC****\""), "{text}");

        // Export with q matching nothing yields an empty file body.
        let req = Request::builder()
            .uri("/api/logs/export?q=does-not-exist")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn clear_requires_scope_and_removes_only_matching_logs() {
        let dir = TempDir::new("logs-http-clear");
        let (state, app, proj_a, proj_b) = make_state(&dir);
        let t = 1_700_000_000_000u64;
        seed(&state, "a1", t, LogCategory::Pentest, LogLevel::Info, "e", "a", Some(&proj_a), Some("sess-a"), json!({}));
        seed(&state, "b1", t, LogCategory::Pentest, LogLevel::Info, "e", "b", Some(&proj_b), Some("sess-b"), json!({}));
        seed(&state, "s1", t, LogCategory::System, LogLevel::Info, "e", "s", None, None, json!({}));

        // Missing scope -> 400; all + scope -> 400; unknown project -> 400.
        let (st, v) = delete_json(&app, "/api/logs").await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v) = delete_json(&app, &format!("/api/logs?all=true&project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v) = delete_json(&app, "/api/logs?project_id=no-such-project").await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        // Project scope clears only that project's logs.
        let (st, v) = delete_json(&app, &format!("/api/logs?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true);
        assert_eq!(v["deleted"], 1, "{v}");
        let (_, v) = get_json(&app, &format!("/api/logs?project_id={proj_a}")).await;
        assert_eq!(v["total"], 0);
        let (_, v) = get_json(&app, &format!("/api/logs?project_id={proj_b}")).await;
        assert_eq!(v["total"], 1);
        let (_, v) = get_json(&app, "/api/logs?category=system").await;
        assert_eq!(v["total"], 1);

        // Session scope clears only that session.
        let (st, v) = delete_json(&app, "/api/logs?session_id=sess-b").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 1, "{v}");
        let (_, v) = get_json(&app, "/api/logs?category=system").await;
        assert_eq!(v["total"], 1);

        // Full clear.
        let (st, v) = delete_json(&app, "/api/logs?all=true").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 1, "{v}");
        let (_, v) = get_json(&app, "/api/logs").await;
        assert_eq!(v["total"], 0);
    }

    async fn next_sse_json(body: &mut Body) -> Value {
        let mut buf = Vec::new();
        loop {
            let frame = body.frame().await.unwrap().unwrap();
            if let Ok(data) = frame.into_data() {
                buf.extend_from_slice(&data);
                if let Some(text) = String::from_utf8(buf.clone()).ok()
                    && let Some(line) = text.lines().find_map(|l| l.strip_prefix("data: "))
                {
                    if let Ok(value) = serde_json::from_str::<Value>(line) {
                        return value;
                    }
                    buf.clear();
                }
            }
        }
    }

    #[tokio::test]
    async fn stream_sends_hello_and_filters_new_logs_by_scope() {
        let dir = TempDir::new("logs-http-stream");
        let (state, app, proj_a, proj_b) = make_state(&dir);
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&format!("/api/logs/stream?project_id={proj_a}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let mut body = res.into_body();
        let hello = next_sse_json(&mut body).await;
        assert_eq!(hello["type"], "hello");

        // Log for another project is filtered out; log for the subscribed project arrives.
        let t = 1_700_000_000_000u64;
        seed(&state, "other", t, LogCategory::Pentest, LogLevel::Info, "e", "other", Some(&proj_b), None, json!({}));
        seed(&state, "mine", t + 1, LogCategory::Pentest, LogLevel::Info, "e", "mine", Some(&proj_a), None, json!({}));
        let frame = next_sse_json(&mut body).await;
        assert_eq!(frame["type"], "log", "{frame}");
        assert_eq!(frame["record"]["id"], "mine");
        assert_eq!(frame["record"]["project_id"], proj_a.as_str());

        // Conflicting stream scope is rejected before opening the stream.
        let (st, _) = get_json(
            &app,
            &format!("/api/logs/stream?project_id={proj_a}&session_id=sess-of-b"),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn stream_clear_is_scoped_to_matching_projects() {
        let dir = TempDir::new("logs-http-stream-clear");
        let (state, app, proj_a, proj_b) = make_state(&dir);
        let t = 1_700_000_000_000u64;
        seed(&state, "a1", t, LogCategory::Pentest, LogLevel::Info, "e", "a", Some(&proj_a), None, json!({}));
        seed(&state, "b1", t + 1, LogCategory::Pentest, LogLevel::Info, "e", "b", Some(&proj_b), None, json!({}));

        let res_a = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&format!("/api/logs/stream?project_id={proj_a}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut body_a = res_a.into_body();
        assert_eq!(next_sse_json(&mut body_a).await["type"], "hello");
        let res_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&format!("/api/logs/stream?project_id={proj_b}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut body_b = res_b.into_body();
        assert_eq!(next_sse_json(&mut body_b).await["type"], "hello");

        // Clearing project A notifies the project-A subscriber...
        let (st, v) = delete_json(&app, &format!("/api/logs?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 1, "{v}");
        let frame_a = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            next_sse_json(&mut body_a),
        )
        .await
        .expect("project A stream must receive clear");
        assert_eq!(frame_a["type"], "clear", "{frame_a}");

        // ...but project B's stream must not receive it: its next frame is the next B log.
        seed(&state, "b2", t + 2, LogCategory::Pentest, LogLevel::Info, "e", "b2", Some(&proj_b), None, json!({}));
        let frame_b = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            next_sse_json(&mut body_b),
        )
        .await
        .expect("project B stream must receive its next log");
        assert_eq!(frame_b["type"], "log", "{frame_b}");
        assert_eq!(frame_b["record"]["id"], "b2", "{frame_b}");
    }

    #[tokio::test]
    async fn stream_clear_session_scope_notifies_only_intersecting_subscribers() {
        let dir = TempDir::new("logs-http-stream-clear-session");
        let (state, app, proj_a, proj_b) = make_state(&dir);
        save_session(&state, "sess-a1", &proj_a);
        save_session(&state, "sess-a2", &proj_a);
        save_session(&state, "sess-b1", &proj_b);

        async fn open_stream(app: &axum::Router, uri: &str) -> Body {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let mut body = res.into_body();
            assert_eq!(next_sse_json(&mut body).await["type"], "hello");
            body
        }

        let mut a1_body = open_stream(&app, "/api/logs/stream?session_id=sess-a1").await;
        let mut proj_a_body =
            open_stream(&app, &format!("/api/logs/stream?project_id={proj_a}")).await;
        let mut a2_body = open_stream(&app, "/api/logs/stream?session_id=sess-a2").await;
        let mut b_body = open_stream(
            &app,
            &format!("/api/logs/stream?project_id={proj_b}"),
        )
        .await;

        let (st, v) = delete_json(&app, "/api/logs?session_id=sess-a1").await;
        assert_eq!(st, StatusCode::OK, "{v}");

        // Session A1 subscriber and overlapping project A subscriber both receive `clear`.
        for (label, body) in [("sess-a1", &mut a1_body), ("proj-a", &mut proj_a_body)] {
            let frame = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                next_sse_json(body),
            )
            .await
            .unwrap_or_else(|_| panic!("{label} stream must receive clear"));
            assert_eq!(frame["type"], "clear", "{label}: {frame}");
        }

        // Non-overlapping session A2 and project B subscribers do not receive `clear`.
        let t = 1_700_000_000_000u64;
        seed(&state, "a2-next", t, LogCategory::Pentest, LogLevel::Info, "e", "a2", Some(&proj_a), Some("sess-a2"), json!({}));
        seed(&state, "b-next", t + 1, LogCategory::Pentest, LogLevel::Info, "e", "b", Some(&proj_b), Some("sess-b1"), json!({}));
        let frame_a2 = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            next_sse_json(&mut a2_body),
        )
        .await
        .expect("session A2 stream must receive its next log");
        assert_eq!(frame_a2["type"], "log", "{frame_a2}");
        assert_eq!(frame_a2["record"]["id"], "a2-next", "{frame_a2}");
        let frame_b = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            next_sse_json(&mut b_body),
        )
        .await
        .expect("project B stream must receive its next log");
        assert_eq!(frame_b["type"], "log", "{frame_b}");
        assert_eq!(frame_b["record"]["id"], "b-next", "{frame_b}");
    }
}
