//! 危险操作拦截记录查询接口（`/api/intercepts*`）。
//!
//! * `GET /api/intercepts` — 合并 `risk_block` 与关联的 `approval` 日志，支持归属范围、
//!   结果、级别、类别、关键词、时间与分页筛选。
//! * `GET /api/intercepts/stats` — 与列表相同的筛选条件返回汇总统计。
//! * `GET /api/intercepts/export` — 按当前筛选条件导出 JSONL，导出前再次遮盖敏感信息。
//!
//! 拦截记录与日志中心使用同一份数据（内存 + 磁盘日志），不另建存储。

use crate::logs::{LogCategory, LogFilter, LogRecord};
use crate::web::WebState;
use crate::web::logs_api::{
    ScopeOwner, clean_query, export_filename, json_error, parse_u64_query, parse_usize_query,
    record_visible_for_owner, validate_log_owner,
};
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1_000;

const OUTCOMES: [&str; 5] = ["pending", "allowed", "denied", "timeout", "cancelled"];
const LEVELS: [&str; 3] = ["high", "medium", "uncertain"];
const CATEGORIES: [&str; 9] = [
    "delete",
    "move",
    "overwrite",
    "disk",
    "remote_destructive",
    "sql",
    "vcs",
    "permissions",
    "interpreted",
];

/// 拦截记录路由。
pub(crate) fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/intercepts", get(list_intercepts))
        .route("/api/intercepts/stats", get(intercept_stats))
        .route("/api/intercepts/export", get(export_intercepts))
}

/// 一条合并后的拦截记录（`risk_block` + 同一 `request_id` 的最新审批结果）。
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct InterceptItem {
    pub id: String,
    pub time: u64,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub tool: String,
    pub operation: Value,
    pub target: String,
    pub reason: String,
    pub level: String,
    pub category: String,
    pub action: String,
    pub outcome: String,
    pub decided_at: Option<u64>,
    pub decision: Option<String>,
    pub actor: Option<String>,
    pub channel: Option<String>,
    pub reused: bool,
}

/// 解析后的拦截记录筛选条件（不含分页）。
#[derive(Debug, Clone, Default)]
struct InterceptFilter {
    outcome: Option<String>,
    level: Option<String>,
    category: Option<String>,
    q: Option<String>,
    since: Option<u64>,
    until: Option<u64>,
}

fn validate_enum_query(
    query: &HashMap<String, String>,
    key: &str,
    allowed: &[&str],
) -> Result<Option<String>, Response> {
    match clean_query(query, key) {
        None => Ok(None),
        Some(raw) => {
            let normalized = raw.to_ascii_lowercase();
            if allowed.contains(&normalized.as_str()) {
                Ok(Some(normalized))
            } else {
                Err(json_error(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "invalid `{key}` `{raw}` (expected one of: {})",
                        allowed.join(", ")
                    ),
                ))
            }
        }
    }
}

fn parse_intercept_filter(
    query: &HashMap<String, String>,
) -> Result<InterceptFilter, Response> {
    let outcome = validate_enum_query(query, "outcome", &OUTCOMES)?;
    let level = validate_enum_query(query, "level", &LEVELS)?;
    let category = validate_enum_query(query, "category", &CATEGORIES)?;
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
    Ok(InterceptFilter {
        outcome,
        level,
        category,
        q: clean_query(query, "q"),
        since,
        until,
    })
}

fn detail_string(detail: &Value, key: &str) -> String {
    detail
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn detail_option_string(detail: &Value, key: &str) -> Option<String> {
    detail
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn outcome_for(action: &str, decision: Option<&str>) -> &'static str {
    if action == "denied" {
        return "denied";
    }
    match decision {
        None => "pending",
        Some("allow") | Some("allow_session") => "allowed",
        Some("deny") => "denied",
        Some("timeout") => "timeout",
        Some("cancelled") => "cancelled",
        Some(_) => "denied",
    }
}

/// 审批记录是否属于同一条拦截（防跨项目/会话伪造 `request_id` 串联）；缺失归属字段
/// 不再视为通配，避免把其他范围或未归属的审批结果挂到当前拦截项。
fn approval_matches_block(approval: &LogRecord, block: &LogRecord) -> bool {
    approval.project_id == block.project_id && approval.session_id == block.session_id
}

/// 读取全部 `risk_block` 与关联审批，按 `request_id` 关联并生成合并记录（已按筛选条件过滤，
/// 按时间倒序）。
fn collect_intercepts(
    state: &WebState,
    owner: &ScopeOwner,
    filter: &InterceptFilter,
) -> Vec<InterceptItem> {
    let include = |record: &LogRecord| record_visible_for_owner(state, owner, record);
    let block_filter = LogFilter {
        project_id: owner.project_id.clone(),
        session_id: owner.session_id.clone(),
        task_id: owner.task_id.clone(),
        category: Some(LogCategory::Pentest),
        event: Some("risk_block".to_string()),
        ..LogFilter::default()
    };
    let blocks = state.logs.export(&block_filter, Some(&include));
    if blocks.is_empty() {
        return Vec::new();
    }
    let approval_filter = LogFilter {
        project_id: owner.project_id.clone(),
        session_id: owner.session_id.clone(),
        task_id: owner.task_id.clone(),
        category: Some(LogCategory::Pentest),
        event: Some("approval".to_string()),
        ..LogFilter::default()
    };
    let approvals = state.logs.export(&approval_filter, Some(&include));
    // Records are returned newest first, so keep the latest approval for each request id.
    let mut by_request: HashMap<String, LogRecord> = HashMap::new();
    for record in approvals {
        if record.detail.get("risk").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let Some(request_id) = record
            .detail
            .get("request_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        by_request.entry(request_id.to_string()).or_insert(record);
    }

    let needle = filter
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_lowercase);
    let mut items: Vec<InterceptItem> = Vec::new();
    for block in blocks {
        let request_id = detail_option_string(&block.detail, "request_id");
        let approval = request_id
            .as_deref()
            .and_then(|rid| by_request.get(rid))
            .filter(|approval| approval_matches_block(approval, &block));
        let action = detail_string(&block.detail, "action");
        let decision = approval
            .and_then(|record| detail_option_string(&record.detail, "decision"));
        let outcome = outcome_for(&action, decision.as_deref());
        let item = InterceptItem {
            id: block.id.clone(),
            time: block.time,
            project_id: block.project_id.clone(),
            session_id: block.session_id.clone(),
            task_id: block.task_id.clone(),
            tool: detail_string(&block.detail, "tool"),
            operation: block
                .detail
                .get("operation")
                .cloned()
                .unwrap_or(Value::Null),
            target: detail_string(&block.detail, "target"),
            reason: detail_string(&block.detail, "reason"),
            level: detail_string(&block.detail, "risk_level"),
            category: detail_string(&block.detail, "category"),
            action,
            outcome: outcome.to_string(),
            decided_at: approval.map(|record| record.time),
            decision,
            actor: approval
                .and_then(|record| detail_option_string(&record.detail, "actor")),
            channel: approval
                .and_then(|record| detail_option_string(&record.detail, "channel")),
            reused: approval
                .and_then(|record| record.detail.get("reused").and_then(Value::as_bool))
                .unwrap_or(false),
        };
        if let Some(expected) = filter.outcome.as_deref()
            && item.outcome != expected
        {
            continue;
        }
        if let Some(expected) = filter.level.as_deref()
            && item.level != expected
        {
            continue;
        }
        if let Some(expected) = filter.category.as_deref()
            && item.category != expected
        {
            continue;
        }
        if let Some(since) = filter.since
            && item.time < since
        {
            continue;
        }
        if let Some(until) = filter.until
            && item.time > until
        {
            continue;
        }
        if let Some(needle) = needle.as_deref() {
            let operation_text = match &item.operation {
                Value::String(text) => text.clone(),
                other => serde_json::to_string(other).unwrap_or_default(),
            };
            let matched = operation_text.to_lowercase().contains(needle)
                || item.reason.to_lowercase().contains(needle)
                || item.target.to_lowercase().contains(needle);
            if !matched {
                continue;
            }
        }
        items.push(item);
    }
    items.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
    items
}

async fn list_intercepts(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let owner = match validate_log_owner(&state, &query) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    let filter = match parse_intercept_filter(&query) {
        Ok(filter) => filter,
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
    let items = collect_intercepts(&state, &owner, &filter);
    let total = items.len();
    let page: Vec<InterceptItem> = items.into_iter().skip(offset).take(limit).collect();
    let has_more = offset.saturating_add(page.len()) < total;
    Json(json!({
        "items": page,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
    }))
    .into_response()
}

async fn intercept_stats(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let owner = match validate_log_owner(&state, &query) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    let filter = match parse_intercept_filter(&query) {
        Ok(filter) => filter,
        Err(resp) => return resp,
    };
    let items = collect_intercepts(&state, &owner, &filter);
    let mut counts: HashMap<&'static str, usize> =
        OUTCOMES.iter().map(|outcome| (*outcome, 0)).collect();
    let mut by_level: BTreeMap<String, usize> =
        LEVELS.iter().map(|level| ((*level).to_string(), 0)).collect();
    let mut by_category: BTreeMap<String, usize> = BTreeMap::new();
    for item in &items {
        if let Some(count) = counts.get_mut(item.outcome.as_str()) {
            *count += 1;
        }
        *by_level.entry(item.level.clone()).or_insert(0) += 1;
        *by_category.entry(item.category.clone()).or_insert(0) += 1;
    }
    let by_level: Map<String, Value> = by_level
        .into_iter()
        .map(|(level, count)| (level, json!(count)))
        .collect();
    let by_category: Map<String, Value> = by_category
        .into_iter()
        .map(|(category, count)| (category, json!(count)))
        .collect();
    Json(json!({
        "total": items.len(),
        "pending": counts["pending"],
        "allowed": counts["allowed"],
        "denied": counts["denied"],
        "timeout": counts["timeout"],
        "cancelled": counts["cancelled"],
        "by_level": by_level,
        "by_category": by_category,
    }))
    .into_response()
}

async fn export_intercepts(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let owner = match validate_log_owner(&state, &query) {
        Ok(owner) => owner,
        Err(resp) => return resp,
    };
    let filter = match parse_intercept_filter(&query) {
        Ok(filter) => filter,
        Err(resp) => return resp,
    };
    let items = collect_intercepts(&state, &owner, &filter);
    let mut body = String::new();
    for item in items {
        let value = serde_json::to_value(&item).unwrap_or(Value::Null);
        // Defensive re-sanitization on export (records are already sanitized at write time).
        let value = crate::logs::redact_value(&value);
        if let Ok(line) = serde_json::to_string(&value) {
            body.push_str(&line);
            body.push('\n');
        }
    }
    let filename = export_filename("intercepts", crate::logs::now_unix_ms());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::logs::{LogLevel, LogStore};
    use crate::mcp::McpManager;
    use crate::projects::ProjectInput;
    use crate::tools::ToolRegistry;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn make_state(dir: &TempDir) -> (Arc<WebState>, axum::Router, String, String) {
        make_state_with_logs(dir, Arc::new(LogStore::memory()))
    }

    fn make_state_with_logs(
        dir: &TempDir,
        logs: Arc<LogStore>,
    ) -> (Arc<WebState>, axum::Router, String, String) {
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
                name: "intercepts-a".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap();
        let proj_b = projects
            .create(&ProjectInput {
                name: "intercepts-b".into(),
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
            "intercept session",
            state.session_dir.to_string_lossy().into_owned(),
        );
        meta.project_id = Some(project_id.to_string());
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
    }

    fn seed_record(
        state: &WebState,
        id: &str,
        time: u64,
        event: &str,
        project: Option<&str>,
        session: Option<&str>,
        task: Option<&str>,
        detail: Value,
    ) {
        let level = if event == "risk_block" { LogLevel::Warn } else { LogLevel::Info };
        let _ = state.logs.publish(LogRecord {
            id: id.to_string(),
            time,
            category: LogCategory::Pentest,
            level,
            event: event.to_string(),
            message: format!("{event} {id}"),
            project_id: project.map(str::to_string),
            session_id: session.map(str::to_string),
            task_id: task.map(str::to_string),
            detail,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn seed_block(
        state: &WebState,
        id: &str,
        time: u64,
        request_id: &str,
        project: Option<&str>,
        session: Option<&str>,
        task: Option<&str>,
        action: &str,
        level: &str,
        category: &str,
        target: &str,
        command: &str,
        reason: &str,
    ) {
        seed_record(
            state,
            id,
            time,
            "risk_block",
            project,
            session,
            task,
            json!({
                "tool": "bash",
                "operation": {"command": command},
                "reason": reason,
                "risk_level": level,
                "category": category,
                "target": target,
                "action": action,
                "request_id": request_id,
            }),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn seed_approval(
        state: &WebState,
        id: &str,
        time: u64,
        request_id: Option<&str>,
        decision: &str,
        reused: bool,
        project: Option<&str>,
        session: Option<&str>,
        task: Option<&str>,
    ) {
        let approved = matches!(decision, "allow" | "allow_session");
        let actor = if matches!(decision, "allow" | "allow_session" | "deny") {
            "user"
        } else {
            "system"
        };
        let mut detail = json!({
            "actor": actor,
            "channel": "web",
            "tool": "bash",
            "operation": "rm -rf /tmp/x",
            "reason": "危险操作",
            "decision": decision,
            "approved": approved,
            "request_id": request_id,
        });
        if request_id.is_some() {
            detail["risk"] = json!(true);
        }
        if reused {
            detail["reused"] = json!(true);
        }
        seed_record(state, id, time, "approval", project, session, task, detail);
    }

    async fn get_json(app: &axum::Router, uri: &str) -> (StatusCode, Value) {
        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    fn item_by_id<'a>(items: &'a [Value], id: &str) -> &'a Value {
        items
            .iter()
            .find(|item| item["id"] == id)
            .unwrap_or_else(|| panic!("missing item {id} in {items:?}"))
    }

    #[tokio::test]
    async fn approval_linked_intercept_is_merged_once_with_request_id() {
        let dir = TempDir::new("intercepts-merge");
        let (state, app, proj_a, _proj_b) = make_state(&dir);
        save_session(&state, "sess-a1", &proj_a);
        seed_block(
            &state,
            "rb1",
            1_000,
            "req-1",
            Some(&proj_a),
            Some("sess-a1"),
            None,
            "requires_approval",
            "high",
            "delete",
            "/tmp/x",
            "rm -rf /tmp/x",
            "递归删除",
        );
        seed_approval(
            &state,
            "ap1",
            2_000,
            Some("req-1"),
            "allow",
            false,
            Some(&proj_a),
            Some("sess-a1"),
            None,
        );

        let (st, v) = get_json(&app, &format!("/api/intercepts?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1, "{v}");
        assert_eq!(v["offset"], 0);
        assert_eq!(v["limit"], 100);
        assert_eq!(v["has_more"], false);
        let items = v["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{v}");
        let item = &items[0];
        assert_eq!(item["id"], "rb1");
        assert_eq!(item["time"], 1_000);
        assert_eq!(item["project_id"], proj_a.as_str());
        assert_eq!(item["session_id"], "sess-a1");
        assert!(item["task_id"].is_null());
        assert_eq!(item["tool"], "bash");
        assert_eq!(item["operation"], json!({"command": "rm -rf /tmp/x"}));
        assert_eq!(item["target"], "/tmp/x");
        assert_eq!(item["reason"], "递归删除");
        assert_eq!(item["level"], "high");
        assert_eq!(item["category"], "delete");
        assert_eq!(item["action"], "requires_approval");
        assert_eq!(item["outcome"], "allowed");
        assert_eq!(item["decided_at"], 2_000);
        assert_eq!(item["decision"], "allow");
        assert_eq!(item["actor"], "user");
        assert_eq!(item["channel"], "web");
        assert_eq!(item["reused"], false);
    }

    #[tokio::test]
    async fn direct_denial_and_unlinked_request_have_expected_outcomes() {
        let dir = TempDir::new("intercepts-deny-pending");
        let (state, app, proj_a, _) = make_state(&dir);
        seed_block(
            &state, "rb-deny", 1_000, "req-deny", Some(&proj_a), None, None,
            "denied", "high", "delete", "/", "rm -rf /", "递归删除",
        );
        seed_block(
            &state, "rb-pending", 2_000, "req-pending", Some(&proj_a), None, None,
            "requires_approval", "high", "delete", "/tmp/wait", "rm -rf /tmp/wait", "递归删除",
        );

        let (st, v) = get_json(&app, "/api/intercepts").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 2, "{v}");
        let items = v["items"].as_array().unwrap();
        let denied = item_by_id(items, "rb-deny");
        assert_eq!(denied["outcome"], "denied");
        assert!(denied["decided_at"].is_null());
        assert!(denied["decision"].is_null());
        assert!(denied["actor"].is_null());
        assert_eq!(denied["reused"], false);
        let pending = item_by_id(items, "rb-pending");
        assert_eq!(pending["outcome"], "pending");
        assert!(pending["decided_at"].is_null());

        let (_, only_denied) = get_json(&app, "/api/intercepts?outcome=denied").await;
        assert_eq!(only_denied["total"], 1);
        assert_eq!(only_denied["items"][0]["id"], "rb-deny");
        let (_, only_pending) = get_json(&app, "/api/intercepts?outcome=pending").await;
        assert_eq!(only_pending["total"], 1);
        assert_eq!(only_pending["items"][0]["id"], "rb-pending");
    }

    #[tokio::test]
    async fn reused_session_allow_timeout_and_cancelled_outcomes_are_preserved() {
        let dir = TempDir::new("intercepts-outcomes");
        let (state, app, proj_a, _) = make_state(&dir);
        seed_block(
            &state, "rb-reuse", 1_000, "req-reuse", Some(&proj_a), None, None,
            "requires_approval", "high", "delete", "/tmp/reuse", "rm -rf /tmp/reuse", "递归删除",
        );
        seed_approval(
            &state, "ap-reuse", 1_500, Some("req-reuse"), "allow_session", true,
            Some(&proj_a), None, None,
        );
        seed_block(
            &state, "rb-timeout", 2_000, "req-timeout", Some(&proj_a), None, None,
            "requires_approval", "high", "delete", "/tmp/timeout", "rm -rf /tmp/timeout", "递归删除",
        );
        seed_approval(
            &state, "ap-timeout", 2_500, Some("req-timeout"), "timeout", false,
            Some(&proj_a), None, None,
        );
        seed_block(
            &state, "rb-cancel", 3_000, "req-cancel", Some(&proj_a), None, None,
            "requires_approval", "high", "delete", "/tmp/cancel", "rm -rf /tmp/cancel", "递归删除",
        );
        seed_approval(
            &state, "ap-cancel", 3_500, Some("req-cancel"), "cancelled", false,
            Some(&proj_a), None, None,
        );

        let (_, v) = get_json(&app, "/api/intercepts").await;
        let items = v["items"].as_array().unwrap();
        let reuse = item_by_id(items, "rb-reuse");
        assert_eq!(reuse["outcome"], "allowed");
        assert_eq!(reuse["decision"], "allow_session");
        assert_eq!(reuse["reused"], true);
        assert_eq!(reuse["decided_at"], 1_500);

        let timeout = item_by_id(items, "rb-timeout");
        assert_eq!(timeout["outcome"], "timeout");
        assert_eq!(timeout["decision"], "timeout");
        assert_eq!(timeout["actor"], "system");
        assert_eq!(timeout["reused"], false);

        let cancel = item_by_id(items, "rb-cancel");
        assert_eq!(cancel["outcome"], "cancelled");
        assert_eq!(cancel["decision"], "cancelled");
        assert_eq!(cancel["actor"], "system");

        for (outcome, id) in [("timeout", "rb-timeout"), ("cancelled", "rb-cancel")] {
            let (_, filtered) = get_json(&app, &format!("/api/intercepts?outcome={outcome}")).await;
            assert_eq!(filtered["total"], 1, "{filtered}");
            assert_eq!(filtered["items"][0]["id"], id);
        }
    }

    #[tokio::test]
    async fn ordinary_approvals_are_not_shown_as_intercepts() {
        let dir = TempDir::new("intercepts-ordinary");
        let (state, app, proj_a, _) = make_state(&dir);
        seed_approval(
            &state, "ap-ordinary", 1_000, None, "allow", false,
            Some(&proj_a), None, None,
        );
        let (st, v) = get_json(&app, "/api/intercepts").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 0, "{v}");
        assert!(v["items"].as_array().unwrap().is_empty());
        let (_, stats) = get_json(&app, "/api/intercepts/stats").await;
        assert_eq!(stats["total"], 0, "{stats}");
    }

    #[tokio::test]
    async fn approval_linking_uses_owner_filter_and_strict_project_session_match() {
        let dir = TempDir::new("intercepts-approval-scope");
        let (state, app, proj_a, proj_b) = make_state(&dir);
        save_session(&state, "sess-a1", &proj_a);
        save_session(&state, "sess-b1", &proj_b);
        seed_block(
            &state,
            "rb-shared",
            1_000,
            "req-shared",
            Some(&proj_a),
            Some("sess-a1"),
            None,
            "requires_approval",
            "high",
            "delete",
            "/tmp/shared",
            "rm -rf /tmp/shared",
            "递归删除",
        );
        // Forged/unrelated approvals with the same request_id from another project, missing
        // attribution, and the same project but another session.
        seed_approval(
            &state, "ap-foreign", 2_000, Some("req-shared"), "allow", false,
            Some(&proj_b), Some("sess-b1"), None,
        );
        seed_approval(
            &state, "ap-unowned", 3_000, Some("req-shared"), "allow", false,
            None, None, None,
        );
        seed_approval(
            &state, "ap-other-session", 4_000, Some("req-shared"), "allow", false,
            Some(&proj_a), Some("sess-other"), None,
        );

        let (st, v) = get_json(&app, &format!("/api/intercepts?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let items = v["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{v}");
        assert_eq!(items[0]["id"], "rb-shared");
        assert_eq!(items[0]["outcome"], "pending", "foreign approvals must not link: {v}");
        assert!(items[0]["decision"].is_null(), "{v}");
        assert!(items[0]["decided_at"].is_null(), "{v}");

        // A correctly-scoped approval for the same request links normally.
        seed_approval(
            &state, "ap-owner", 5_000, Some("req-shared"), "allow", false,
            Some(&proj_a), Some("sess-a1"), None,
        );
        let (st, v) = get_json(&app, &format!("/api/intercepts?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let item = &v["items"][0];
        assert_eq!(item["outcome"], "allowed", "{v}");
        assert_eq!(item["decision"], "allow", "{v}");
        assert_eq!(item["decided_at"], 5_000, "{v}");
    }

    #[tokio::test]
    async fn project_and_session_isolation_is_enforced() {
        let dir = TempDir::new("intercepts-isolation");
        let (state, app, proj_a, proj_b) = make_state(&dir);
        save_session(&state, "sess-a1", &proj_a);
        save_session(&state, "sess-b1", &proj_b);
        seed_block(
            &state, "rb-a", 1_000, "req-a", Some(&proj_a), Some("sess-a1"), None,
            "requires_approval", "high", "delete", "/tmp/a", "rm -rf /tmp/a", "递归删除",
        );
        seed_block(
            &state, "rb-b", 2_000, "req-b", Some(&proj_b), Some("sess-b1"), None,
            "requires_approval", "high", "delete", "/tmp/b", "rm -rf /tmp/b", "递归删除",
        );
        seed_block(
            &state, "rb-orphan", 3_000, "req-orphan", Some("missing-project"), None, None,
            "requires_approval", "high", "delete", "/tmp/o", "rm -rf /tmp/o", "递归删除",
        );

        let (st, a) = get_json(&app, &format!("/api/intercepts?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{a}");
        assert_eq!(a["total"], 1);
        assert_eq!(a["items"][0]["id"], "rb-a");
        let (st, b) = get_json(&app, &format!("/api/intercepts?project_id={proj_b}")).await;
        assert_eq!(st, StatusCode::OK, "{b}");
        assert_eq!(b["total"], 1);
        assert_eq!(b["items"][0]["id"], "rb-b");

        let (st, v) = get_json(
            &app,
            &format!("/api/intercepts?project_id={proj_a}&session_id=sess-b1"),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        let (st, v) = get_json(&app, "/api/intercepts?project_id=no-such-project").await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v) = get_json(&app, "/api/intercepts?session_id=bad%20id").await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, s) = get_json(&app, "/api/intercepts?session_id=sess-a1").await;
        assert_eq!(st, StatusCode::OK, "{s}");
        assert_eq!(s["total"], 1);
        assert_eq!(s["items"][0]["id"], "rb-a");

        // Stats and export apply the exact same owner validation and isolation.
        for path in ["/api/intercepts/stats", "/api/intercepts/export"] {
            let (st, _) = get_json(
                &app,
                &format!("{path}?project_id={proj_a}&session_id=sess-b1"),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{path} must reject mismatched session");
            let (st, _) = get_json(
                &app,
                &format!("{path}?project_id=no-such-project"),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{path} must reject unknown project");
            let (st, a_stats) =
                get_json(&app, &format!("{path}?project_id={proj_a}")).await;
            assert_eq!(st, StatusCode::OK, "{path}");
            if path.ends_with("/stats") {
                assert_eq!(a_stats["total"], 1, "{a_stats}");
                assert_eq!(a_stats["pending"], 1, "{a_stats}");
            }
        }

        // Unscoped query sees existing projects' logs but hides orphaned project logs.
        let (st, all) = get_json(&app, "/api/intercepts").await;
        assert_eq!(st, StatusCode::OK, "{all}");
        let ids: Vec<&str> = all["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["id"].as_str())
            .collect();
        assert!(ids.contains(&"rb-a") && ids.contains(&"rb-b"), "{ids:?}");
        assert!(!ids.contains(&"rb-orphan"), "{ids:?}");
    }

    #[tokio::test]
    async fn filters_and_stats_match_list_under_same_criteria() {
        let dir = TempDir::new("intercepts-filters");
        let (state, app, proj_a, _) = make_state(&dir);
        let t = 1_700_000_000_000u64;
        seed_block(
            &state, "rb1", t, "r1", Some(&proj_a), None, None,
            "requires_approval", "high", "delete", "/tmp/target-needle",
            "rm -rf /tmp/target-needle", "递归删除",
        );
        seed_approval(&state, "ap1", t + 1, Some("r1"), "allow", false, Some(&proj_a), None, None);
        seed_block(
            &state, "rb2", t + 10, "r2", Some(&proj_a), None, None,
            "requires_approval", "high", "delete", "/tmp/denied",
            "rm -rf /tmp/denied", "递归删除",
        );
        seed_approval(&state, "ap2", t + 11, Some("r2"), "deny", false, Some(&proj_a), None, None);
        seed_block(
            &state, "rb3", t + 20, "r3", Some(&proj_a), None, None,
            "requires_approval", "medium", "move", "/tmp/moved",
            "mv file /tmp/moved", "移动文件",
        );
        seed_block(
            &state, "rb4", t + 30, "r4", Some(&proj_a), None, None,
            "requires_approval", "high", "disk", "/dev/sda",
            "mkfs.ext4 /dev/sda", "格式化磁盘",
        );
        seed_approval(&state, "ap4", t + 31, Some("r4"), "timeout", false, Some(&proj_a), None, None);
        seed_block(
            &state, "rb5", t + 40, "r5", Some(&proj_a), None, None,
            "requires_approval", "medium", "sql", "db",
            "mysql -e 'drop table users'", "SQL 删除",
        );
        seed_approval(&state, "ap5", t + 41, Some("r5"), "cancelled", false, Some(&proj_a), None, None);
        seed_block(
            &state, "rb6", t + 50, "r6", Some(&proj_a), None, None,
            "denied", "uncertain", "interpreted", "script",
            "echo $(cat dirs.txt)", "无法解析的命令",
        );

        let (st, list) = get_json(&app, "/api/intercepts?limit=1000").await;
        assert_eq!(st, StatusCode::OK, "{list}");
        assert_eq!(list["total"], 6, "{list}");
        let (st, stats) = get_json(&app, "/api/intercepts/stats").await;
        assert_eq!(st, StatusCode::OK, "{stats}");
        assert_eq!(stats["total"], 6, "{stats}");
        assert_eq!(stats["allowed"], 1);
        assert_eq!(stats["denied"], 2);
        assert_eq!(stats["pending"], 1);
        assert_eq!(stats["timeout"], 1);
        assert_eq!(stats["cancelled"], 1);
        assert_eq!(stats["by_level"], json!({"high": 3, "medium": 2, "uncertain": 1}));
        assert_eq!(stats["by_category"]["delete"], 2);
        assert_eq!(stats["by_category"]["move"], 1);
        assert_eq!(stats["by_category"]["disk"], 1);
        assert_eq!(stats["by_category"]["sql"], 1);
        assert_eq!(stats["by_category"]["interpreted"], 1);
        let sum_outcomes: u64 = ["pending", "allowed", "denied", "timeout", "cancelled"]
            .iter()
            .map(|key| stats[*key].as_u64().unwrap())
            .sum();
        assert_eq!(sum_outcomes, stats["total"].as_u64().unwrap());
        let sum_levels: u64 = stats["by_level"]
            .as_object()
            .unwrap()
            .values()
            .map(|value| value.as_u64().unwrap())
            .sum();
        assert_eq!(sum_levels, stats["total"].as_u64().unwrap());
        let sum_categories: u64 = stats["by_category"]
            .as_object()
            .unwrap()
            .values()
            .map(|value| value.as_u64().unwrap())
            .sum();
        assert_eq!(sum_categories, stats["total"].as_u64().unwrap());

        // Outcome / level / category / keyword / time filters.
        for (query, expected_ids) in [
            ("outcome=denied".to_string(), vec!["rb6", "rb2"]),
            ("level=high".to_string(), vec!["rb4", "rb2", "rb1"]),
            ("level=medium".to_string(), vec!["rb5", "rb3"]),
            ("category=move".to_string(), vec!["rb3"]),
            ("category=delete&outcome=denied".to_string(), vec!["rb2"]),
            ("q=target-needle".to_string(), vec!["rb1"]),
            ("q=格式化".to_string(), vec!["rb4"]),
            ("q=DROP%20TABLE".to_string(), vec!["rb5"]),
            ("outcome=denied&level=uncertain&category=interpreted".to_string(), vec!["rb6"]),
        ] {
            let (st, filtered) = get_json(&app, &format!("/api/intercepts?{query}")).await;
            assert_eq!(st, StatusCode::OK, "{query}: {filtered}");
            let ids: Vec<&str> = filtered["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|item| item["id"].as_str())
                .collect();
            assert_eq!(ids, expected_ids, "{query}: {filtered}");
            assert_eq!(filtered["total"], expected_ids.len(), "{query}: {filtered}");
            let (_, filtered_stats) =
                get_json(&app, &format!("/api/intercepts/stats?{query}")).await;
            assert_eq!(
                filtered_stats["total"], filtered["total"],
                "{query}: stats and list totals must match"
            );
        }

        let (_, time_filtered) = get_json(
            &app,
            &format!("/api/intercepts?since={}&until={}", t + 20, t + 40),
        )
        .await;
        assert_eq!(time_filtered["total"], 3);
        let ids: Vec<&str> = time_filtered["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["id"].as_str())
            .collect();
        assert_eq!(ids, vec!["rb5", "rb4", "rb3"]);

        let (_, page) = get_json(&app, "/api/intercepts?limit=2&offset=1").await;
        assert_eq!(page["total"], 6);
        assert_eq!(page["items"].as_array().unwrap().len(), 2);
        assert_eq!(page["has_more"], true);
        assert_eq!(page["items"][0]["id"], "rb5");
    }

    #[tokio::test]
    async fn invalid_intercept_parameters_return_bad_request() {
        let dir = TempDir::new("intercepts-invalid");
        let (_state, app, _proj_a, _) = make_state(&dir);
        for uri in [
            "/api/intercepts?outcome=foo",
            "/api/intercepts?category=bar",
            "/api/intercepts?level=bogus",
            "/api/intercepts?limit=abc",
            "/api/intercepts?offset=xyz",
            "/api/intercepts?since=abc",
            "/api/intercepts?since=10&until=5",
            "/api/intercepts/stats?outcome=foo",
            "/api/intercepts/export?category=bar",
        ] {
            let (st, v) = get_json(&app, uri).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}: {v}");
            assert!(v["error"].is_string(), "{uri}: {v}");
        }
    }

    #[tokio::test]
    async fn export_returns_filtered_jsonl_and_resanitizes() {
        let dir = TempDir::new("intercepts-export");
        let (state, app, proj_a, proj_b) = make_state(&dir);
        seed_block(
            &state, "rb-export", 1_000, "req-export", Some(&proj_a), None, None,
            "requires_approval", "high", "delete",
            "/tmp/x?token=PLACEHOLDER_TARGET_EXPORT_TOKEN",
            "curl -H 'Authorization: Bearer export-secret-token-123456' https://x.test/?token=PLACEHOLDER_QUERY_EXPORT_TOKEN",
            "递归删除",
        );
        seed_approval(
            &state, "ap-export", 1_500, Some("req-export"), "allow", false,
            Some(&proj_a), None, None,
        );
        seed_block(
            &state, "rb-other-project", 2_000, "req-other", Some(&proj_b), None, None,
            "requires_approval", "high", "delete", "/tmp/other",
            "rm -rf /tmp/other", "递归删除",
        );

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&format!(
                        "/api/intercepts/export?project_id={proj_a}&outcome=allowed"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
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
        assert!(disposition.contains("intercepts-"), "{disposition}");
        assert!(disposition.contains(".jsonl"), "{disposition}");
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        let record: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(record["id"], "rb-export");
        assert_eq!(record["outcome"], "allowed");
        assert!(
            record["target"]
                .as_str()
                .is_some_and(|target| target.starts_with("/tmp/x?token=")
                    && !target.contains("PLACEHOLDER_TARGET_EXPORT_TOKEN")),
            "{record}"
        );
        assert!(!text.contains("PLACEHOLDER_TARGET_EXPORT_TOKEN"), "{text}");
        assert!(!text.contains("PLACEHOLDER_QUERY_EXPORT_TOKEN"), "{text}");
        assert!(!text.contains("export-secret-token-123456"), "{text}");
        assert!(!text.contains("rb-other-project"), "{text}");

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/intercepts/export?q=does-not-exist")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert!(bytes.is_empty());
    }

    fn risk_e2e_tool_ctx(
        dir: &TempDir,
        project_id: &str,
        session_id: &str,
    ) -> crate::tools::contract::ToolContext {
        crate::tools::contract::ToolContext {
            caller_id: None,
            session_id: Some(session_id.to_string()),
            project_id: Some(project_id.to_string()),
            cwd: dir.path().to_path_buf(),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 30_000,
            tool_output_dir: dir.path().to_path_buf(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        }
    }

    fn find_block_by_request(store: &LogStore, request_id: &str) -> LogRecord {
        store
            .recent()
            .into_iter()
            .find(|r| r.event == "risk_block" && r.detail["request_id"] == request_id)
            .unwrap_or_else(|| panic!("missing risk_block for request_id {request_id}"))
    }

    async fn resolve_web_prompt(
        prompter: &Arc<super::super::runner::WebApprovalPrompter>,
        broker: &crate::permissions::ApprovalBroker,
        session_id: &str,
        request: crate::permissions::PermissionRequest,
        decision: crate::permissions::ApprovalDecision,
    ) -> crate::permissions::PermissionDecision {
        use crate::permissions::PermissionPrompter;
        let p = Arc::clone(prompter);
        let handle = tokio::spawn(async move { p.decide_async(request).await });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let pending = loop {
            let ids = broker.pending_ids(session_id);
            if !ids.is_empty() {
                break ids;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for pending approval"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        broker.resolve(session_id, &pending[0], decision).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("prompter task finishes")
            .unwrap()
    }

    /// End-to-end pipeline: real `PermissionChecker` writes `risk_block` via `log_risk_block`,
    /// real `WebApprovalPrompter` writes `approval` via `log_approval`, and `/api/intercepts*`
    /// reads the same `LogStore` and merges them by `request_id`.
    #[tokio::test]
    async fn end_to_end_gate_and_prompter_pipeline_produces_expected_intercepts() {
        use crate::permissions::{
            ApprovalBroker, ApprovalDecision, PermissionChecker, PermissionDecision,
            PermissionEvaluation, PermissionMode, PermissionPrompter, PermissionSettings,
        };
        use crate::tools::risk::RiskGateSettings;

        let log_guard = crate::logs::test_support::GlobalLogGuard::new("intercepts-e2e").await;
        let log_store = log_guard.store();
        let dir = TempDir::new("intercepts-e2e");
        let (state, app, proj_a, _proj_b) = make_state_with_logs(&dir, Arc::clone(&log_store));
        save_session(&state, "sess-e2e", &proj_a);

        let gate = RiskGateSettings::default();
        let checker = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &PermissionSettings {
                allow: vec!["*".to_string()],
                ask: vec![],
                deny: vec![],
            },
            Some(gate.clone()),
        );
        let bash = crate::tools::bash::BashTool::new();
        let tctx = risk_e2e_tool_ctx(&dir, &proj_a, "sess-e2e");
        let broker = Arc::new(ApprovalBroker::new(std::time::Duration::from_secs(5)));
        let slot = crate::web::SessionSlot::new();
        let prompter = Arc::new(
            super::super::runner::WebApprovalPrompter::new(
                Arc::clone(&broker),
                "sess-e2e".to_string(),
                Arc::clone(&slot.events),
                Arc::clone(&slot.cancel),
            )
            .with_log_context(Some(proj_a.clone()), None),
        );

        // 1) Gate-raised prompt approved -> outcome `allowed`, decision `allow`, reused=false.
        let target_allow = format!(
            "/tmp/oxsy-e2e-allow-{}",
            uuid::Uuid::new_v4().simple()
        );
        let input_allow = json!({"command": format!("rm -rf {target_allow}")});
        let PermissionEvaluation::Ask(req_allow) = checker.evaluate_request(&bash, &input_allow, &tctx)
        else {
            panic!("delete must require approval");
        };
        let rid_allow = req_allow.risk_request_id.clone().expect("risk request id");
        assert!(matches!(
            resolve_web_prompt(
                &prompter,
                &broker,
                "sess-e2e",
                req_allow,
                ApprovalDecision::Allow
            )
            .await,
            PermissionDecision::Allow
        ));
        let block_allow = find_block_by_request(&log_store, &rid_allow);
        assert_eq!(block_allow.detail["target"].as_str(), Some(target_allow.as_str()));
        assert_eq!(block_allow.detail["category"], "delete");
        assert_eq!(block_allow.detail["action"], "requires_approval");

        // 2) Gate-raised prompt denied by user -> outcome `denied`.
        let target_deny = format!(
            "/tmp/oxsy-e2e-deny-{}",
            uuid::Uuid::new_v4().simple()
        );
        let input_deny = json!({"command": format!("rm -rf {target_deny}")});
        let PermissionEvaluation::Ask(req_deny) = checker.evaluate_request(&bash, &input_deny, &tctx)
        else {
            panic!("delete must require approval");
        };
        let rid_deny = req_deny.risk_request_id.clone().expect("risk request id");
        assert!(matches!(
            resolve_web_prompt(
                &prompter,
                &broker,
                "sess-e2e",
                req_deny,
                ApprovalDecision::Deny
            )
            .await,
            PermissionDecision::Deny(_)
        ));
        let block_deny = find_block_by_request(&log_store, &rid_deny);

        // 3) Plan-mode direct denial -> outcome `denied` with no linked approval record.
        let target_plan = format!(
            "/tmp/oxsy-e2e-plan-{}",
            uuid::Uuid::new_v4().simple()
        );
        let plan_checker = PermissionChecker::with_risk_gate(
            PermissionMode::Plan,
            &PermissionSettings::default(),
            Some(gate.clone()),
        );
        assert!(matches!(
            plan_checker.evaluate_request(
                &bash,
                &json!({"command": format!("rm -rf {target_plan}")}),
                &tctx
            ),
            PermissionEvaluation::Deny(_)
        ));
        let block_plan = log_store
            .recent()
            .into_iter()
            .find(|r| {
                r.event == "risk_block"
                    && r.detail["action"] == "denied"
                    && r.detail["target"].as_str() == Some(target_plan.as_str())
            })
            .expect("plan denial risk_block");

        // 4) Session allow + repeat -> second block is allowed via reuse with reused=true.
        let target_reuse = format!(
            "/tmp/oxsy-e2e-reuse-{}",
            uuid::Uuid::new_v4().simple()
        );
        let input_reuse = json!({"command": format!("rm -rf {target_reuse}")});
        let PermissionEvaluation::Ask(req_reuse_1) = checker.evaluate_request(&bash, &input_reuse, &tctx)
        else {
            panic!("first delete must require approval");
        };
        let rid_reuse_1 = req_reuse_1.risk_request_id.clone().unwrap();
        assert!(
            !req_reuse_1.session_key.is_empty(),
            "concrete target must be session-allow eligible"
        );
        assert!(matches!(
            resolve_web_prompt(
                &prompter,
                &broker,
                "sess-e2e",
                req_reuse_1,
                ApprovalDecision::AllowSession
            )
            .await,
            PermissionDecision::Allow
        ));
        let block_reuse_1 = find_block_by_request(&log_store, &rid_reuse_1);

        let events_before_reuse = slot.events.replay_since(0).len();
        let PermissionEvaluation::Ask(req_reuse_2) = checker.evaluate_request(&bash, &input_reuse, &tctx)
        else {
            panic!("gate still evaluates second occurrence");
        };
        let rid_reuse_2 = req_reuse_2.risk_request_id.clone().unwrap();
        assert_ne!(rid_reuse_1, rid_reuse_2);
        assert_eq!(
            Arc::clone(&prompter).decide_async(req_reuse_2).await,
            PermissionDecision::Allow
        );
        assert_eq!(
            slot.events.replay_since(0).len(),
            events_before_reuse,
            "reused session allow must not publish a new prompt"
        );
        let block_reuse_2 = find_block_by_request(&log_store, &rid_reuse_2);

        // 5) Timeout -> outcome `timeout`, actor `system`.
        let timeout_broker = Arc::new(ApprovalBroker::new(std::time::Duration::from_millis(60)));
        let slot_timeout = crate::web::SessionSlot::new();
        let timeout_prompter = Arc::new(
            super::super::runner::WebApprovalPrompter::new(
                Arc::clone(&timeout_broker),
                "sess-e2e".to_string(),
                Arc::clone(&slot_timeout.events),
                Arc::clone(&slot_timeout.cancel),
            )
            .with_log_context(Some(proj_a.clone()), None),
        );
        let target_timeout = format!(
            "/tmp/oxsy-e2e-timeout-{}",
            uuid::Uuid::new_v4().simple()
        );
        let input_timeout = json!({"command": format!("rm -rf {target_timeout}")});
        let PermissionEvaluation::Ask(req_timeout) =
            checker.evaluate_request(&bash, &input_timeout, &tctx)
        else {
            panic!("timeout target must require approval");
        };
        let rid_timeout = req_timeout.risk_request_id.clone().unwrap();
        let timeout_result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            timeout_prompter.decide_async(req_timeout),
        )
        .await
        .expect("timeout prompter returns");
        assert!(matches!(timeout_result, PermissionDecision::Deny(_)));
        let block_timeout = find_block_by_request(&log_store, &rid_timeout);

        // 6) Cancelled before prompting -> outcome `cancelled`.
        let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let slot_cancel = crate::web::SessionSlot::new();
        let cancel_prompter = Arc::new(
            super::super::runner::WebApprovalPrompter::new(
                Arc::clone(&broker),
                "sess-e2e".to_string(),
                Arc::clone(&slot_cancel.events),
                cancel_flag,
            )
            .with_log_context(Some(proj_a.clone()), None),
        );
        let target_cancel = format!(
            "/tmp/oxsy-e2e-cancel-{}",
            uuid::Uuid::new_v4().simple()
        );
        let input_cancel = json!({"command": format!("rm -rf {target_cancel}")});
        let PermissionEvaluation::Ask(req_cancel) =
            checker.evaluate_request(&bash, &input_cancel, &tctx)
        else {
            panic!("cancel target must require approval");
        };
        let rid_cancel = req_cancel.risk_request_id.clone().unwrap();
        assert!(matches!(
            cancel_prompter.decide_async(req_cancel).await,
            PermissionDecision::Deny(_)
        ));
        let block_cancel = find_block_by_request(&log_store, &rid_cancel);

        // 7) Ordinary non-gate approval (mode-based ask, risk_request_id None) is never listed.
        let default_checker = PermissionChecker::with_risk_gate(
            PermissionMode::Default,
            &PermissionSettings::default(),
            Some(gate),
        );
        let ordinary_cmd = format!(
            "echo hello-{}",
            uuid::Uuid::new_v4().simple()
        );
        let PermissionEvaluation::Ask(req_ordinary) =
            default_checker.evaluate_request(&bash, &json!({"command": ordinary_cmd}), &tctx)
        else {
            panic!("default mode bash must ask");
        };
        assert!(req_ordinary.risk_request_id.is_none());
        assert!(matches!(
            resolve_web_prompt(
                &prompter,
                &broker,
                "sess-e2e",
                req_ordinary,
                ApprovalDecision::Allow
            )
            .await,
            PermissionDecision::Allow
        ));
        let ordinary_approval_logged = log_store.recent().into_iter().any(|r| {
            r.event == "approval"
                && r.session_id.as_deref() == Some("sess-e2e")
                && r.detail.get("risk").and_then(Value::as_bool) != Some(true)
                && r.detail["decision"] == "allow"
        });
        assert!(ordinary_approval_logged, "ordinary approval must still be logged");

        // Only the 7 risk_block records appear; the ordinary approval is excluded.
        let (st, list) =
            get_json(&app, &format!("/api/intercepts?project_id={proj_a}&limit=1000")).await;
        assert_eq!(st, StatusCode::OK, "{list}");
        assert_eq!(list["total"], 7, "{list:#}");
        let items = list["items"].as_array().unwrap().as_slice();

        let a1 = item_by_id(items, &block_allow.id);
        assert_eq!(a1["outcome"], "allowed");
        assert_eq!(a1["decision"], "allow");
        assert_eq!(a1["actor"], "user");
        assert_eq!(a1["channel"], "web");
        assert_eq!(a1["reused"], false);
        assert_eq!(a1["target"], target_allow.as_str());
        assert_eq!(a1["category"], "delete");
        assert_eq!(a1["level"], "high");

        let d1 = item_by_id(items, &block_deny.id);
        assert_eq!(d1["outcome"], "denied");
        assert_eq!(d1["decision"], "deny");
        assert_eq!(d1["reused"], false);

        let p1 = item_by_id(items, &block_plan.id);
        assert_eq!(p1["outcome"], "denied");
        assert!(p1["decision"].is_null());
        assert!(p1["actor"].is_null());
        assert!(p1["decided_at"].is_null());
        let plan_rid = block_plan.detail["request_id"].as_str().unwrap();
        assert!(!plan_rid.is_empty());
        assert!(
            log_store.recent().iter().all(|r| {
                r.event != "approval" || r.detail["request_id"] != plan_rid
            }),
            "direct denial must not write an approval record"
        );

        let r1 = item_by_id(items, &block_reuse_1.id);
        assert_eq!(r1["outcome"], "allowed");
        assert_eq!(r1["decision"], "allow_session");
        assert_eq!(r1["reused"], false);
        let r2 = item_by_id(items, &block_reuse_2.id);
        assert_eq!(r2["outcome"], "allowed");
        assert_eq!(r2["decision"], "allow_session");
        assert_eq!(r2["reused"], true);

        let t1 = item_by_id(items, &block_timeout.id);
        assert_eq!(t1["outcome"], "timeout");
        assert_eq!(t1["decision"], "timeout");
        assert_eq!(t1["actor"], "system");

        let c1 = item_by_id(items, &block_cancel.id);
        assert_eq!(c1["outcome"], "cancelled");
        assert_eq!(c1["decision"], "cancelled");
        assert_eq!(c1["actor"], "system");

        let (st, stats) = get_json(&app, &format!("/api/intercepts/stats?project_id={proj_a}")).await;
        assert_eq!(st, StatusCode::OK, "{stats}");
        assert_eq!(stats["total"], 7);
        assert_eq!(stats["allowed"], 3);
        assert_eq!(stats["denied"], 2);
        assert_eq!(stats["timeout"], 1);
        assert_eq!(stats["cancelled"], 1);
        assert_eq!(stats["pending"], 0);
    }
}
